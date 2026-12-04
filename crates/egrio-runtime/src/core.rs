use egrio_core::{
    CoreSessionManager, CoreStartInputs, NativeCoreDevice, NativeCoreEgressConfig,
    NativeCoreStatus, PreparedCoreProfile, RuntimeProfile,
};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use tokio::time::Duration;

const CORE_STOP_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RuntimeCoreGeneration(u64);

impl RuntimeCoreGeneration {
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Where a telemetry poll left off: the Core generation it read, the newest
/// terminal records it received, and the device stamp observed at that poll.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TelemetryCursor {
    generation: Option<u64>,
    finished: egrio_core::FinishedSessionCursor,
    stamp: Option<egrio_core::TelemetryStamp>,
}

#[derive(Debug, Default)]
struct RuntimeCoreLifecycle {
    next_generation: u64,
    active_generation: Option<RuntimeCoreGeneration>,
}

#[derive(Debug, Default)]
/// Serializes lifecycle mutations for the in-process Core listener.
///
/// Each generation compiles one `NativeCoreDevice` and starts the listener
/// session on it (`start_on_device`), so the packet data plane, the inbound
/// listener, DNS answering, and fake-IP reverse mapping all share one engine
/// and one session registry — there is no second Core to fall out of sync
/// with. The device handle is held here and closed when the generation stops.
///
/// This type deliberately exposes only read-only projections outside its
/// lifecycle methods. It does not track independent consumer leases, but each
/// started Core generation receives an opaque token so delayed cleanup cannot
/// stop a newer generation.
pub struct RuntimeCore {
    session: std::sync::Arc<CoreSessionManager>,
    lifecycle: tokio::sync::Mutex<RuntimeCoreLifecycle>,
    /// The active generation and its device, mirrored outside the async
    /// lifecycle lock so synchronous read and targeted connection-close paths
    /// can reach them without blocking on lifecycle mutations. Written only by
    /// the lifecycle methods, under their lock.
    device: std::sync::RwLock<Option<(RuntimeCoreGeneration, NativeCoreDevice)>>,
    /// Dedicated worker pool for Core listener, probe, and carrier tasks; when
    /// unset, tasks run on the caller's Tokio runtime.
    executors: Option<crate::CoreExecutors>,
}

#[derive(Debug, Clone)]
pub struct RuntimeCoreEnsureReport {
    pub status: NativeCoreStatus,
    pub listen_addr: Option<SocketAddr>,
    pub dns_listen_addr: Option<SocketAddr>,
    pub generation: RuntimeCoreGeneration,
    /// True when this call opened the generation's ordinary listeners. The
    /// surrounding start transaction owns cleanup if activation fails.
    pub started_by_call: bool,
}

struct CoreStartRollback<'a> {
    owner: &'a RuntimeCore,
    lifecycle: &'a mut RuntimeCoreLifecycle,
    device: NativeCoreDevice,
    start_gate: Option<std::sync::Arc<std::sync::Mutex<bool>>>,
    abort_handle: Option<tokio::task::AbortHandle>,
    armed: bool,
}

impl CoreStartRollback<'_> {
    fn track_spawned(
        &mut self,
        start_gate: std::sync::Arc<std::sync::Mutex<bool>>,
        abort_handle: tokio::task::AbortHandle,
    ) {
        self.start_gate = Some(start_gate);
        self.abort_handle = Some(abort_handle);
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CoreStartRollback<'_> {
    fn drop(&mut self) {
        if self.armed {
            if let Some(gate) = &self.start_gate {
                *gate.lock().expect("core start gate") = true;
            }
            if let Some(abort) = &self.abort_handle {
                abort.abort();
            }
            self.owner.session.stop();
            self.lifecycle.active_generation = None;
            self.owner.replace_device_slot(None);
            // The listener session does not own the device
            // (`start_on_device`), so a failed start must close it here or
            // its TCP engine and probe loop would leak past the rollback.
            self.device.close();
        }
    }
}

impl RuntimeCore {
    #[doc(hidden)]
    #[must_use]
    pub fn with_executors(executors: crate::CoreExecutors) -> Self {
        let mut core = Self::default();
        core.executors = Some(executors);
        core
    }

    fn primary_executor(&self) -> Result<Option<tokio::runtime::Handle>, String> {
        match &self.executors {
            None => Ok(None),
            Some(pool) => pool.handle(0).map(Some),
        }
    }

    pub(crate) fn listener_cleanup_complete(&self) -> bool {
        self.session.listener_cleanup_complete()
    }
    pub(crate) async fn rebind_listener(
        &self,
        address: SocketAddr,
    ) -> Result<egrio_core::ListenerBindingReport, String> {
        let _lifecycle = self.lifecycle.lock().await;
        match self.primary_executor()? {
            Some(executor) => {
                let session = std::sync::Arc::clone(&self.session);
                executor
                    .spawn(async move { session.rebind_listener(address).await })
                    .await
                    .map_err(|error| format!("Runtime Core listener rebind task failed: {error}"))?
            }
            None => self.session.rebind_listener(address).await,
        }
    }
    #[must_use]
    pub fn status(&self) -> NativeCoreStatus {
        self.session.status()
    }

    #[must_use]
    pub fn listen_addr(&self) -> Option<SocketAddr> {
        self.session.listen_addr()
    }

    #[must_use]
    pub fn dns_listen_addr(&self) -> Option<SocketAddr> {
        self.session.dns_listen_addr()
    }

    #[must_use]
    pub fn bound_inbounds(&self) -> Vec<egrio_core::BoundInboundStatus> {
        self.session.bound_inbounds()
    }

    #[must_use]
    pub fn subscribe_state(&self) -> tokio::sync::watch::Receiver<egrio_core::NativeCoreState> {
        self.session.subscribe_state()
    }

    /// The active generation's device, when one is running. The single Core
    /// behind both the listener session and the packet data plane.
    #[must_use]
    pub(crate) fn packet_device(&self) -> Option<NativeCoreDevice> {
        self.device
            .read()
            .expect("runtime core device slot")
            .as_ref()
            .map(|(_, device)| device.clone())
    }

    /// Closes the live connections named by `ids` (`core-<generation>-…`) on
    /// the active Core generation, returning the ids that matched a live
    /// session. Ids belonging to an earlier generation or already finished
    /// sessions are ignored.
    pub fn close_connections(&self, ids: &[String]) -> Vec<String> {
        let Some((generation, device)) = self
            .device
            .read()
            .expect("runtime core device slot")
            .clone()
        else {
            return Vec::new();
        };
        let prefix = format!("core-{}-", generation.get());
        let mut closed = Vec::new();
        for id in ids {
            if let Some(core_id) = id.strip_prefix(&prefix) {
                if device.close_connection(core_id) {
                    closed.push(id.clone());
                }
            }
        }
        closed
    }

    /// Closes every live TCP and UDP session on the active Core generation
    /// without stopping the Core or touching platform capture.
    pub fn close_all_connections(&self) -> usize {
        let Some((_, device)) = self
            .device
            .read()
            .expect("runtime core device slot")
            .clone()
        else {
            return 0;
        };
        let report = device.close_all_connections();
        report.tcp_relay_sessions + report.udp_sessions
    }

    /// Bytes the running Core generation has relayed; `None` while no Core
    /// runs. Takes no lifecycle lock, so a rate sampler can poll it often.
    pub fn traffic_volume(&self) -> Option<egrio_core::TrafficVolume> {
        self.session.traffic_volume()
    }

    /// Recent 1-second rate buckets and cumulative volume of the running Core
    /// generation; `None` while no Core runs.
    pub fn traffic_rate_history(&self) -> Option<egrio_core::TrafficRateHistory> {
        self.session.traffic_rate_history()
    }

    /// Returns `Ok(None)` in O(1) without locking lifecycle or cloning session
    /// tables when the running Core generation's telemetry stamp matches
    /// `cursor`; otherwise returns `Ok(Some((snapshot, next_cursor)))`.
    pub async fn traffic_telemetry_if_changed(
        &self,
        cursor: TelemetryCursor,
    ) -> Option<(egrio_core::TrafficTelemetrySnapshot, TelemetryCursor)> {
        if let Some((active_gen, device)) = self
            .device
            .read()
            .expect("runtime core device slot")
            .as_ref()
            .map(|(g, d)| (*g, d.clone()))
        {
            if cursor.generation == Some(active_gen.get())
                && cursor.stamp == Some(device.telemetry_stamp())
            {
                return None;
            }
        }
        Some(self.traffic_telemetry_since(cursor).await)
    }

    /// The telemetry with only the terminal records the cursor has not
    /// seen, and the cursor for the next poll. A cursor from another Core
    /// generation starts over.
    pub async fn traffic_telemetry_since(
        &self,
        cursor: TelemetryCursor,
    ) -> (egrio_core::TrafficTelemetrySnapshot, TelemetryCursor) {
        self.sample_telemetry_since(cursor, || {}, || {}).await
    }

    async fn sample_telemetry_since(
        &self,
        cursor: TelemetryCursor,
        after_stamp: impl FnOnce(),
        after_snapshot: impl FnOnce(),
    ) -> (egrio_core::TrafficTelemetrySnapshot, TelemetryCursor) {
        let lifecycle = self.lifecycle.lock().await;
        // Sample the device stamp before reading listener counters and session
        // tables so a connection closing during the sample leaves the returned
        // cursor behind the post-close stamp rather than pairing a stale
        // `Active` snapshot with the newest stamp.
        let stamp = self.packet_device().map(|device| device.telemetry_stamp());
        after_stamp();
        let status = self.session.status();
        let generation = lifecycle
            .active_generation
            .map(|generation| generation.get());
        let after = if cursor.generation == generation {
            cursor.finished
        } else {
            egrio_core::FinishedSessionCursor::default()
        };
        let (mut snapshot, finished) = self.session.traffic_telemetry_since(after);
        after_snapshot();
        // Active connections come from the device's live TCP/UDP tables.
        // Keep cumulative listener counters, including sessions that fail
        // before the device registry creates a row.
        snapshot.accepted_connections = status.accepted_sessions;
        snapshot.completed_connections = status.completed_sessions;
        snapshot.failed_connections = status.failed_sessions;
        if let Some(generation) = lifecycle.active_generation {
            prefix_connection_ids(&mut snapshot, generation);
        }
        (
            snapshot,
            TelemetryCursor {
                generation,
                finished,
                stamp,
            },
        )
    }

    #[cfg(test)]
    pub(crate) async fn ensure_with<F>(
        &self,
        start_inputs: F,
    ) -> Result<RuntimeCoreEnsureReport, String>
    where
        F: FnOnce() -> Result<CoreStartInputs, String>,
    {
        self.ensure_with_listener(start_inputs, None, None, false)
            .await
    }

    /// Ensures the Core is running, binding its listener endpoints when this
    /// call starts a new generation. The generation's device is compiled
    /// here, the listener session starts on it without owning it, and the
    /// packet data plane later runs on the same device. `port_fallback` lets
    /// a free port stand in for a taken or reserved `listen_addr`.
    pub async fn ensure_with_listener<F>(
        &self,
        start_inputs: F,
        listen_addr: Option<SocketAddr>,
        dns_listen_addr: Option<SocketAddr>,
        port_fallback: bool,
    ) -> Result<RuntimeCoreEnsureReport, String>
    where
        F: FnOnce() -> Result<CoreStartInputs, String>,
    {
        let mut lifecycle = self.lifecycle.lock().await;
        let status = self.wait_settled().await?;
        if status.state == egrio_core::NativeCoreState::Running {
            let generation = lifecycle
                .active_generation
                .ok_or_else(|| "running Runtime Core has no active generation".to_string())?;
            return Ok(RuntimeCoreEnsureReport {
                status,
                listen_addr: self.session.listen_addr(),
                dns_listen_addr: self.session.dns_listen_addr(),
                generation,
                started_by_call: false,
            });
        }

        let handle = self.primary_executor()?;
        let (generation, device) = self.prepare_locked(start_inputs, &mut lifecycle)?;
        let mut rollback = CoreStartRollback {
            owner: self,
            lifecycle: &mut lifecycle,
            device: device.clone(),
            start_gate: None,
            abort_handle: None,
            armed: true,
        };
        let status = match handle {
            Some(executor) => {
                let session = std::sync::Arc::clone(&self.session);
                let session_device = device.clone();
                let gate = std::sync::Arc::new(std::sync::Mutex::new(false));
                let gate_for_task = std::sync::Arc::clone(&gate);
                let task = executor.spawn(async move {
                    if *gate_for_task.lock().expect("core start gate") {
                        return Err(
                            "Runtime Core listener start cancelled before execution".to_string()
                        );
                    }
                    let result = session
                        .start_on_device(
                            session_device,
                            listen_addr,
                            dns_listen_addr,
                            port_fallback,
                        )
                        .await;
                    if *gate_for_task.lock().expect("core start gate") {
                        session.stop();
                        return Err("Runtime Core listener start cancelled".to_string());
                    }
                    result
                });
                rollback.track_spawned(gate, task.abort_handle());
                task.await.map_err(|error| {
                    format!("Runtime Core listener start task failed: {error}")
                })??
            }
            None => {
                self.session
                    .start_on_device(device.clone(), listen_addr, dns_listen_addr, port_fallback)
                    .await?
            }
        };
        validate_started_status(&status)?;
        let bound_listen_addr = self.session.listen_addr();
        let bound_dns_listen_addr = self.session.dns_listen_addr();
        rollback.disarm();
        Ok(RuntimeCoreEnsureReport {
            status,
            listen_addr: bound_listen_addr,
            dns_listen_addr: bound_dns_listen_addr,
            generation,
            started_by_call: true,
        })
    }

    /// Creates the generation's device without opening ordinary listeners.
    /// A generation already prepared is kept as it was made: `start_inputs`
    /// is read only for a new one.
    pub async fn prepare_with<F>(&self, start_inputs: F) -> Result<RuntimeCoreGeneration, String>
    where
        F: FnOnce() -> Result<CoreStartInputs, String>,
    {
        let mut lifecycle = self.lifecycle.lock().await;
        self.prepare_locked(start_inputs, &mut lifecycle)
            .map(|(generation, _)| generation)
    }

    /// The active generation and its device, made here when there is none.
    /// Both are written together under the lifecycle lock.
    fn prepare_locked<F>(
        &self,
        start_inputs: F,
        lifecycle: &mut RuntimeCoreLifecycle,
    ) -> Result<(RuntimeCoreGeneration, NativeCoreDevice), String>
    where
        F: FnOnce() -> Result<CoreStartInputs, String>,
    {
        if let Some(active) = lifecycle.active_generation.zip(self.packet_device()) {
            return Ok(active);
        }
        let handle = self.primary_executor()?;
        let inputs = start_inputs()?;
        inputs.capture.validate()?;
        lifecycle.next_generation = lifecycle
            .next_generation
            .checked_add(1)
            .ok_or("Runtime Core generation counter exhausted")?;
        let generation = RuntimeCoreGeneration(lifecycle.next_generation);
        let _entered = handle.as_ref().map(tokio::runtime::Handle::enter);
        let device = NativeCoreDevice::from_start_inputs(inputs);
        drop(device.spawn_health_probe_loop());
        drop(_entered);
        self.replace_device_slot(Some((generation, device.clone())));
        lifecycle.active_generation = Some(generation);
        Ok((generation, device))
    }

    fn replace_device_slot(&self, device: Option<(RuntimeCoreGeneration, NativeCoreDevice)>) {
        *self.device.write().expect("runtime core device slot") = device;
    }

    pub async fn apply_with<F>(&self, load: F) -> Result<bool, String>
    where
        F: FnOnce() -> Result<(RuntimeProfile, NativeCoreEgressConfig), String>,
    {
        let _lifecycle = self.lifecycle.lock().await;
        let status = self.wait_settled().await?;
        if status.state != egrio_core::NativeCoreState::Running {
            return Ok(false);
        }
        let executor = self
            .primary_executor()?
            .unwrap_or_else(tokio::runtime::Handle::current);
        let (profile, egress) = load()?;
        let device = self
            .packet_device()
            .ok_or("running Runtime Core has no device")?;
        let prepared = compile_profile(&executor, device, profile, Some(egress)).await?;
        let _entered = executor.enter();
        self.session.apply_prepared_profile(prepared)?;
        Ok(true)
    }

    pub async fn stop(&self) -> Result<NativeCoreStatus, String> {
        self.stop_matching_generation(None).await
    }

    pub async fn stop_generation(
        &self,
        generation: RuntimeCoreGeneration,
    ) -> Result<Option<NativeCoreStatus>, String> {
        let mut lifecycle = self.lifecycle.lock().await;
        if lifecycle.active_generation != Some(generation) {
            return Ok(None);
        }
        self.stop_locked(&mut lifecycle).await.map(Some)
    }

    async fn stop_matching_generation(
        &self,
        generation: Option<RuntimeCoreGeneration>,
    ) -> Result<NativeCoreStatus, String> {
        let mut lifecycle = self.lifecycle.lock().await;
        if generation.is_some() && lifecycle.active_generation != generation {
            return Ok(self.session.status());
        }
        self.stop_locked(&mut lifecycle).await
    }

    async fn stop_locked(
        &self,
        lifecycle: &mut RuntimeCoreLifecycle,
    ) -> Result<NativeCoreStatus, String> {
        let status = self.wait_settled().await?;
        if status.state == egrio_core::NativeCoreState::Stopped {
            lifecycle.active_generation = None;
            self.close_device_slot();
            return Ok(status);
        }
        self.session.stop();
        let status = self.wait_settled().await?;
        if status.state == egrio_core::NativeCoreState::Stopped {
            lifecycle.active_generation = None;
            self.close_device_slot();
            Ok(status)
        } else {
            Err(status
                .last_error
                .unwrap_or_else(|| format!("native core stopped in {:?} state", status.state)))
        }
    }

    /// Closes and releases the generation device once its listener session
    /// has stopped. The session does not own the device (`start_on_device`),
    /// so this is where the TCP engine, probe loop, and remaining sessions end.
    fn close_device_slot(&self) {
        if let Some((_, device)) = self
            .device
            .write()
            .expect("runtime core device slot")
            .take()
        {
            device.close();
        }
    }

    async fn wait_settled(&self) -> Result<NativeCoreStatus, String> {
        let mut state_rx = self.session.subscribe_state();
        let settled = tokio::time::timeout(CORE_STOP_TIMEOUT, async {
            loop {
                if *state_rx.borrow_and_update() != egrio_core::NativeCoreState::Stopping {
                    return;
                }
                if state_rx.changed().await.is_err() {
                    return;
                }
            }
        })
        .await;
        if settled.is_err() {
            let status = self.session.status();
            if status.state == egrio_core::NativeCoreState::Stopping {
                return Err("timed out waiting for the Runtime Core to stop".into());
            }
            return Ok(status);
        }
        Ok(self.session.status())
    }
}

fn validate_started_status(status: &NativeCoreStatus) -> Result<(), String> {
    if status.state == egrio_core::NativeCoreState::Running {
        Ok(())
    } else {
        Err(status
            .last_error
            .clone()
            .unwrap_or_else(|| format!("native core start completed in {:?} state", status.state)))
    }
}

fn prefix_connection_ids(
    snapshot: &mut egrio_core::TrafficTelemetrySnapshot,
    generation: RuntimeCoreGeneration,
) {
    for connection in &mut snapshot.connections {
        connection.id = format!("core-{}-{}", generation.get(), connection.id).into();
    }
}

/// Only compilation leaves the serving thread. Cancelling the caller drops
/// the unpublished candidate even if the blocking job has already started.
pub(crate) async fn compile_profile(
    executor: &tokio::runtime::Handle,
    device: NativeCoreDevice,
    profile: RuntimeProfile,
    egress: Option<NativeCoreEgressConfig>,
) -> Result<PreparedCoreProfile, String> {
    executor
        .spawn_blocking(move || device.prepare_profile(&profile, egress))
        .await
        .map_err(|error| format!("Core profile compilation failed: {error}"))
}

impl Drop for RuntimeCore {
    fn drop(&mut self) {
        self.session.stop();
        // The session does not own the generation device; close it so a
        // dropped RuntimeCore cannot leak its TCP engine or probe loop.
        if let Ok(mut slot) = self.device.write() {
            if let Some((_, device)) = slot.take() {
                device.close();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use egrio_core::{
        NativeCoreState, TrafficConnectionProtocol, TrafficConnectionSnapshot,
        TrafficConnectionState, TrafficTelemetrySnapshot,
    };

    use super::*;

    #[tokio::test]
    async fn concurrent_ensure_reports_exactly_one_starter() {
        let runtime_core = RuntimeCore::default();
        let (first, second) = tokio::join!(
            runtime_core.ensure_with(|| Ok(test_inputs("first"))),
            runtime_core.ensure_with(|| Ok(test_inputs("second"))),
        );

        let first = first.expect("first ensure");
        let second = second.expect("second ensure");
        assert_ne!(first.started_by_call, second.started_by_call);
        assert_eq!(first.generation, second.generation);
        assert_eq!(runtime_core.status().state, NativeCoreState::Running);
        runtime_core.stop().await.expect("stop listener");
    }

    #[tokio::test]
    async fn stopped_core_skips_apply_loader() {
        let runtime_core = RuntimeCore::default();
        let applied = runtime_core
            .apply_with(|| panic!("stopped Core must not load apply inputs"))
            .await
            .expect("stopped apply is a no-op");
        assert!(!applied);
    }

    #[test]
    fn queued_profile_compilation_keeps_serving_and_cancellation_discards_it() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let executor = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        executor.block_on(async {
            let core = RuntimeCore::default();
            let running = core
                .ensure_with(|| Ok(test_inputs("serving")))
                .await
                .unwrap();
            let (release, held) = std::sync::mpsc::channel::<()>();
            let occupied = tokio::task::spawn_blocking(move || {
                let _ = held.recv();
            });
            let loaded = std::cell::Cell::new(false);
            let mut apply = Box::pin(core.apply_with(|| {
                loaded.set(true);
                Ok((RuntimeProfile::new("cancelled"), Default::default()))
            }));
            tokio::select! {
                biased;
                result = &mut apply => panic!("published while compilation was queued: {result:?}"),
                _ = std::future::ready(()) => {}
            }
            assert!(loaded.get());
            tokio::time::timeout(Duration::from_secs(2), async {
                let mut stream = tokio::net::TcpStream::connect(running.listen_addr.unwrap())
                    .await
                    .unwrap();
                stream.write_all(&[5, 1, 0]).await.unwrap();
                let mut reply = [0; 2];
                stream.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply, [5, 0]);
            })
            .await
            .unwrap();
            drop(apply);
            drop(release);
            occupied.await.unwrap();
            // Wait behind the discarded compilation on the same blocking pool.
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            assert_eq!(
                core.packet_device().unwrap().observe_policy().profile_id,
                "serving"
            );
            assert!(core
                .apply_with(|| Ok((RuntimeProfile::new("next"), Default::default())))
                .await
                .unwrap());
            assert_eq!(
                core.packet_device().unwrap().observe_policy().profile_id,
                "next"
            );
            core.stop().await.unwrap();
        });
    }

    #[tokio::test]
    async fn stop_is_idempotent() {
        let runtime_core = RuntimeCore::default();

        let first = runtime_core.stop().await.expect("first stop");
        let second = runtime_core.stop().await.expect("second stop");

        assert_eq!(first.state, NativeCoreState::Stopped);
        assert_eq!(second.state, NativeCoreState::Stopped);
    }

    #[test]
    fn start_status_must_be_running() {
        let mut failed = NativeCoreStatus {
            state: NativeCoreState::Failed,
            listen_addr: None,
            listener_fallback: None,
            dns_listen_addr: None,
            started_at_unix: None,
            updated_at_unix: 0,
            active_sessions: 0,
            accepted_sessions: 0,
            completed_sessions: 0,
            failed_sessions: 0,
            last_error: Some("listener exited immediately".into()),
        };
        assert_eq!(
            validate_started_status(&failed).expect_err("failed start status must fail"),
            "listener exited immediately"
        );
        failed.state = NativeCoreState::Stopping;
        failed.last_error = None;
        assert!(validate_started_status(&failed)
            .expect_err("stopping start status must fail")
            .contains("Stopping"));
    }

    #[test]
    fn connection_ids_are_namespaced_by_core_generation() {
        let mut snapshot = TrafficTelemetrySnapshot {
            sampled_at_unix: 1,
            active_connections: 1,
            accepted_connections: 1,
            completed_connections: 0,
            failed_connections: 0,
            upload_bytes: 0,
            download_bytes: 0,
            connections: vec![TrafficConnectionSnapshot {
                id: "tcp-1".into(),
                profile_id: None,
                protocol: TrafficConnectionProtocol::Tcp,
                process_name: None,
                process_path: None,
                client: None,
                source: None,
                destination: "example.com:443".into(),
                host: None,
                rule: None,
                inbound: "http-connect".into(),
                outbound: "DIRECT".into(),
                egress_interface: None,
                upload_bytes: 0,
                download_bytes: 0,
                opened_at_unix: 1,
                updated_at_unix: 1,
                state: TrafficConnectionState::Active,
                termination: None,
                closed_at_unix: None,
            }],
        };

        prefix_connection_ids(&mut snapshot, RuntimeCoreGeneration(7));

        assert_eq!(&*snapshot.connections[0].id, "core-7-tcp-1");
    }

    #[tokio::test]
    async fn running_telemetry_uses_the_device_projection() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::time::timeout;

        let runtime_core = RuntimeCore::default();
        runtime_core
            .ensure_with(|| Ok(test_inputs("telemetry")))
            .await
            .expect("start listener");

        let (snapshot, _) = runtime_core
            .traffic_telemetry_since(TelemetryCursor::default())
            .await;

        assert_eq!(snapshot.active_connections, 0);
        assert_eq!(snapshot.accepted_connections, 0);

        let device = runtime_core.packet_device().unwrap();
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let mut data = [0; 8];

        let mut listener_client = tokio::net::TcpStream::connect(
            runtime_core.status().listen_addr.expect("listener address"),
        )
        .await
        .unwrap();
        listener_client
            .write_all(format!("CONNECT {target_addr} HTTP/1.1\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let (mut listener_upstream, _) = timeout(Duration::from_secs(3), target.accept())
            .await
            .unwrap()
            .unwrap();
        let mut reply = [0; 128];
        let read = listener_client.read(&mut reply).await.unwrap();
        assert!(reply[..read].starts_with(b"HTTP/1.1 200"));
        listener_client.write_all(b"listener").await.unwrap();
        listener_upstream.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"listener");

        let (snapshot, _) = runtime_core
            .traffic_telemetry_since(TelemetryCursor::default())
            .await;
        assert_eq!(runtime_core.status().active_sessions, 1);
        assert_eq!(snapshot.active_connections, 1);
        assert_eq!(snapshot.accepted_connections, 1);
        assert_eq!(snapshot.completed_connections, 0);
        assert_eq!(snapshot.failed_connections, 0);

        device
            .cutover_sessions_and_wait(Duration::from_secs(3))
            .await
            .unwrap();
        let (snapshot, _) = runtime_core
            .traffic_telemetry_since(TelemetryCursor::default())
            .await;
        assert_eq!(snapshot.active_connections, 0);
        assert!(!snapshot.connections.is_empty());
        assert!(snapshot
            .connections
            .iter()
            .all(|connection| connection.state != TrafficConnectionState::Active));
        runtime_core.stop().await.expect("stop listener");
    }

    #[tokio::test]
    async fn stale_generation_cannot_stop_a_replacement() {
        let runtime_core = RuntimeCore::default();
        let first = runtime_core
            .ensure_with(|| Ok(test_inputs("first-generation")))
            .await
            .expect("start first generation");
        runtime_core.stop().await.expect("stop first generation");
        let second = runtime_core
            .ensure_with(|| Ok(test_inputs("second-generation")))
            .await
            .expect("start second generation");

        let stopped = runtime_core
            .stop_generation(first.generation)
            .await
            .expect("stale stop is safe");

        assert!(stopped.is_none());
        assert_ne!(first.generation, second.generation);
        assert_eq!(runtime_core.status().state, NativeCoreState::Running);
        runtime_core
            .stop_generation(second.generation)
            .await
            .expect("stop current generation")
            .expect("current generation matched");
    }

    #[tokio::test]
    async fn immediate_restart_waits_for_generation_release() {
        let runtime_core = RuntimeCore::default();
        runtime_core
            .ensure_with(|| Ok(test_inputs("before-stop")))
            .await
            .expect("start first listener");

        assert_eq!(runtime_core.session.stop().state, NativeCoreState::Stopping);
        let restarted = runtime_core
            .ensure_with(|| Ok(test_inputs("after-stop")))
            .await
            .expect("restart after stopping");

        assert!(restarted.started_by_call);
        let listen_addr = restarted
            .status
            .listen_addr
            .as_deref()
            .expect("restarted listen address")
            .parse::<SocketAddr>()
            .expect("valid listen address");
        tokio::net::TcpStream::connect(listen_addr)
            .await
            .expect("restarted listener accepts connections");
        runtime_core.stop().await.expect("stop restarted listener");
    }

    #[tokio::test]
    async fn cancelled_stop_does_not_wedge_the_lifecycle() {
        let runtime_core = Arc::new(RuntimeCore::default());
        runtime_core
            .ensure_with(|| Ok(test_inputs("before-cancelled-stop")))
            .await
            .expect("start listener");

        let stopping_core = runtime_core.clone();
        let stop = tokio::spawn(async move { stopping_core.stop().await });
        tokio::task::yield_now().await;
        stop.abort();

        let running = runtime_core
            .ensure_with(|| Ok(test_inputs("after-cancelled-stop")))
            .await
            .expect("ensure after cancelled stop");
        assert_eq!(running.status.state, NativeCoreState::Running);
        let listen_addr = running
            .status
            .listen_addr
            .as_deref()
            .expect("running listen address")
            .parse::<SocketAddr>()
            .expect("valid listen address");
        tokio::net::TcpStream::connect(listen_addr)
            .await
            .expect("listener remains usable after cancelled stop");
        runtime_core.stop().await.expect("stop running listener");
    }

    #[tokio::test]
    async fn drop_requests_listener_cleanup() {
        let listen_addr = {
            let runtime_core = RuntimeCore::default();
            let started = runtime_core
                .ensure_with(|| Ok(test_inputs("drop-cleanup")))
                .await
                .expect("start listener");
            started
                .status
                .listen_addr
                .as_deref()
                .expect("listen address")
                .parse::<SocketAddr>()
                .expect("valid listen address")
        };

        for _ in 0..100 {
            if tokio::net::TcpStream::connect(listen_addr).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("RuntimeCore drop left listener {listen_addr} reachable");
    }

    #[tokio::test]
    async fn close_connections_matches_generation_prefix_and_closes_live_sessions() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind echo server");
        let upstream_addr = upstream.local_addr().expect("echo addr");
        let echo_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = upstream.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0_u8; 64];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let runtime_core = RuntimeCore::default();
        let started = runtime_core
            .ensure_with(|| Ok(test_inputs("close-prefix")))
            .await
            .expect("start listener");
        let listen_addr: SocketAddr = started
            .status
            .listen_addr
            .as_deref()
            .expect("listen addr")
            .parse()
            .expect("socket addr");

        let connect_via_http = || async move {
            let mut client = tokio::net::TcpStream::connect(listen_addr)
                .await
                .expect("connect proxy");
            let req = format!("CONNECT {upstream_addr} HTTP/1.1\r\nHost: {upstream_addr}\r\n\r\n");
            client
                .write_all(req.as_bytes())
                .await
                .expect("write CONNECT");
            let mut resp = [0_u8; 64];
            let n = client.read(&mut resp).await.expect("read CONNECT reply");
            assert!(
                std::str::from_utf8(&resp[..n])
                    .unwrap_or_default()
                    .starts_with("HTTP/1.1 200"),
                "CONNECT succeeded"
            );
            client.write_all(b"hi").await.expect("write payload");
            let mut echo = [0_u8; 2];
            client.read_exact(&mut echo).await.expect("read echo");
            assert_eq!(&echo, b"hi");
            client
        };

        let mut first = connect_via_http().await;
        let mut second = connect_via_http().await;

        let (snapshot, _) = runtime_core
            .traffic_telemetry_since(TelemetryCursor::default())
            .await;
        let active_ids: Vec<String> = snapshot
            .connections
            .iter()
            .filter(|c| c.state == egrio_core::TrafficConnectionState::Active)
            .map(|c| c.id.to_string())
            .collect();
        assert_eq!(active_ids.len(), 2);

        // Stale generation prefix must not close a current-generation session.
        let stale = format!("core-{}-tcp-1", started.generation.get().saturating_add(99));
        assert!(runtime_core.close_connections(&[stale]).is_empty());

        // Close only the first connection.
        let closed = runtime_core.close_connections(&[active_ids[0].clone()]);
        assert_eq!(closed, vec![active_ids[0].clone()]);

        // The other client keeps relaying while the closed one reaches EOF.
        let mut probe = [0_u8; 2];
        let mut closed_seen = false;
        if first.write_all(b"ok").await.is_err() || first.read_exact(&mut probe).await.is_err() {
            closed_seen = true;
            second.write_all(b"ok").await.expect("sibling writes");
            second.read_exact(&mut probe).await.expect("sibling reads");
            assert_eq!(&probe, b"ok");
        } else {
            assert_eq!(&probe, b"ok");
            if second.write_all(b"ok").await.is_err()
                || second.read_exact(&mut probe).await.is_err()
            {
                closed_seen = true;
            }
        }
        assert!(closed_seen, "one of the two sessions closed");

        // Close all remaining live sessions.
        assert_eq!(runtime_core.close_all_connections(), 1);
        runtime_core.stop().await.expect("stop");
        echo_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn last_connection_closing_during_sample_is_not_missed_when_idle() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::time::{timeout, Instant};

        let runtime_core = RuntimeCore::default();
        runtime_core
            .ensure_with(|| Ok(test_inputs("telemetry-last-close")))
            .await
            .expect("start listener");
        let listen_addr: SocketAddr = runtime_core
            .status()
            .listen_addr
            .expect("listener address")
            .parse()
            .expect("valid socket addr");
        let device = runtime_core.packet_device().expect("running device");

        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();

        let open_connection = || async {
            let mut client = tokio::net::TcpStream::connect(listen_addr).await.unwrap();
            client
                .write_all(format!("CONNECT {target_addr} HTTP/1.1\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let (mut upstream, _) = timeout(Duration::from_secs(3), target.accept())
                .await
                .unwrap()
                .unwrap();
            let mut reply = [0_u8; 128];
            let read = client.read(&mut reply).await.unwrap();
            assert!(reply[..read].starts_with(b"HTTP/1.1 200"));
            client.write_all(b"ping").await.unwrap();
            let mut data = [0_u8; 4];
            upstream.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"ping");
            (client, upstream)
        };

        let wait_drained = |device: &NativeCoreDevice| {
            let deadline = Instant::now() + Duration::from_secs(3);
            while device.state_audit().tcp_relay_sessions.active > 0 {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for closed TCP session to deregister"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
        };

        // Window 1: the last connection closes right after the snapshot is read
        // (where sampling the stamp second previously paired the stale `Active`
        // snapshot with the post-close stamp).
        let (client, upstream) = open_connection().await;
        let mut handles = Some((client, upstream));
        let (first_snapshot, cursor) = runtime_core
            .sample_telemetry_since(
                TelemetryCursor::default(),
                || {},
                || {
                    drop(handles.take());
                    wait_drained(&device);
                },
            )
            .await;
        assert_eq!(first_snapshot.active_connections, 1);

        // With zero further traffic (completely idle), the next poll must still
        // observe the close and converge to idle on the following poll.
        let (idle_snapshot, idle_cursor) = runtime_core
            .traffic_telemetry_if_changed(cursor)
            .await
            .expect("post-snapshot close must not be suppressed when idle");
        assert_eq!(idle_snapshot.active_connections, 0);
        assert_eq!(idle_snapshot.connections.len(), 1);
        assert_eq!(
            idle_snapshot.connections[0].state,
            TrafficConnectionState::Completed
        );
        assert!(
            runtime_core
                .traffic_telemetry_if_changed(idle_cursor)
                .await
                .is_none(),
            "subsequent idle poll skips once converged"
        );

        // Window 2: the last connection closes between reading the stamp and
        // reading the snapshot; the follow-up poll must not duplicate finished
        // records and must converge to None.
        let (client, upstream) = open_connection().await;
        let mut handles = Some((client, upstream));
        let (mid_snapshot, mid_cursor) = runtime_core
            .sample_telemetry_since(
                idle_cursor,
                || {
                    drop(handles.take());
                    wait_drained(&device);
                },
                || {},
            )
            .await;
        assert_eq!(mid_snapshot.active_connections, 0);
        assert_eq!(mid_snapshot.connections.len(), 1);
        assert_eq!(
            mid_snapshot.connections[0].state,
            TrafficConnectionState::Completed
        );

        let (catchup_snapshot, settled_cursor) = runtime_core
            .traffic_telemetry_if_changed(mid_cursor)
            .await
            .expect("pre-close stamp triggers one idempotent catch-up poll");
        assert_eq!(catchup_snapshot.active_connections, 0);
        assert!(
            catchup_snapshot.connections.is_empty(),
            "terminal record already delivered by cursor.finished must not repeat"
        );
        assert!(runtime_core
            .traffic_telemetry_if_changed(settled_cursor)
            .await
            .is_none());

        runtime_core.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn with_executors_runs_listener_and_health_probes_on_core_executor_thread() {
        use std::cell::Cell;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::time::timeout;

        thread_local! {
            static PROMOTED_WORKER: Cell<bool> = const { Cell::new(false) };
        }

        #[derive(Debug, Default)]
        struct ExecutorAuditGuard {
            dials: std::sync::Mutex<Vec<(String, bool)>>,
        }

        impl egrio_core::EgressSocketGuard for ExecutorAuditGuard {
            fn protect_socket(
                &self,
                _descriptor: egrio_core::EgressSocketDescriptor,
                _context: egrio_core::EgressSocketContext,
            ) -> Result<egrio_core::EgressBinding, String> {
                let name = std::thread::current().name().unwrap_or("<unnamed>").into();
                let promoted = PROMOTED_WORKER.with(Cell::get);
                self.dials
                    .lock()
                    .expect("dials mutex")
                    .push((name, promoted));
                Ok(egrio_core::EgressBinding::unbound())
            }
        }

        assert!(
            !PROMOTED_WORKER.with(Cell::get),
            "caller test thread must not carry CoreExecutors worker state"
        );

        let probe_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind probe proxy");
        let probe_addr = probe_listener.local_addr().expect("probe addr");
        let (probe_tx, probe_rx) = tokio::sync::oneshot::channel();
        let probe_server = tokio::spawn(async move {
            let mut notify = Some(probe_tx);
            while let Ok((mut stream, _)) = probe_listener.accept().await {
                let mut buf = [0_u8; 512];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                if let Some(tx) = notify.take() {
                    let _ = tx.send(());
                }
            }
        });

        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind relay target");
        let target_addr = target_listener.local_addr().expect("target addr");
        let target_server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = target_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4];
                    if stream.read_exact(&mut buf).await.is_ok() {
                        let _ = stream.write_all(&buf).await;
                    }
                });
            }
        });

        let guard = Arc::new(ExecutorAuditGuard::default());
        let executors = crate::CoreExecutors::with_thread_init(
            1,
            Some(|| PROMOTED_WORKER.with(|flag| flag.set(true))),
        );
        let runtime_core = RuntimeCore::with_executors(executors);

        let guard_for_start = Arc::clone(&guard);
        let started = runtime_core
            .ensure_with_listener(
                move || {
                    let mut profile = RuntimeProfile::new("executor-affinity");
                    profile.proxies.push(egrio_core::ProxyNode::http(
                        "probe-node",
                        "probe-node",
                        probe_addr.ip().to_string(),
                        probe_addr.port(),
                        Default::default(),
                    ));
                    profile.groups.push(egrio_core::PolicyGroup {
                        id: "auto".into(),
                        name: "AUTO".into(),
                        kind: egrio_core::PolicyGroupKind::UrlTest,
                        members: vec!["probe-node".into()].into(),
                        interval_seconds: Some(60),
                        test_url: Some("http://probe.example/generate_204".into()),
                        selected: None,
                    });
                    profile.rules = vec![
                        egrio_core::RouteRule {
                            kind: egrio_core::RuleKind::Domain,
                            payload: Some("probed.example"),
                            outbound: "AUTO",
                            no_resolve: true,
                        },
                        egrio_core::RouteRule {
                            kind: egrio_core::RuleKind::Match,
                            payload: None,
                            outbound: "DIRECT",
                            no_resolve: true,
                        },
                    ]
                    .into();
                    Ok(CoreStartInputs {
                        capture: Default::default(),
                        profile,
                        egress: NativeCoreEgressConfig::default(),
                        egress_socket_guard: Some(guard_for_start),
                        flow_scanner: None,
                        fake_ip_mappings: None,
                    })
                },
                None,
                None,
                true,
            )
            .await
            .expect("start RuntimeCore on CoreExecutors");

        timeout(Duration::from_secs(3), probe_rx)
            .await
            .expect("health probe loop should dial promptly")
            .expect("probe proxy observed health probe");
        {
            let dials = guard.dials.lock().expect("dials mutex");
            assert!(
                !dials.is_empty(),
                "health probe must protect its egress socket"
            );
            assert!(
                dials
                    .iter()
                    .all(|(name, promoted)| name == "egrio-core-0" && *promoted),
                "health probe dial ran off CoreExecutors: {dials:?}"
            );
        }

        let relay_once = |listen_addr: SocketAddr| async move {
            let mut client = tokio::net::TcpStream::connect(listen_addr)
                .await
                .expect("connect listener");
            client
                .write_all(format!("CONNECT {target_addr} HTTP/1.1\r\n\r\n").as_bytes())
                .await
                .expect("write CONNECT");
            let mut reply = [0_u8; 128];
            let n = client.read(&mut reply).await.expect("read CONNECT reply");
            assert!(reply[..n].starts_with(b"HTTP/1.1 200"));
            client.write_all(b"ping").await.expect("write ping");
            let mut pong = [0_u8; 4];
            client.read_exact(&mut pong).await.expect("read pong");
            assert_eq!(&pong, b"ping");
        };

        let initial_addr = started.listen_addr.expect("bound listener");
        let before_relay = guard.dials.lock().expect("dials mutex").len();
        relay_once(initial_addr).await;
        let after_relay = guard.dials.lock().expect("dials mutex").len();
        assert!(
            after_relay > before_relay,
            "listener relay must dial outbound"
        );

        let next_addr = std::net::TcpListener::bind("127.0.0.1:0")
            .expect("reserve free port")
            .local_addr()
            .expect("free addr");
        let rebound = runtime_core
            .rebind_listener(next_addr)
            .await
            .expect("rebind listener")
            .effective_addr
            .expect("rebound listener addr");
        relay_once(rebound).await;

        {
            let dials = guard.dials.lock().expect("dials mutex");
            assert!(dials.len() > after_relay);
            assert!(
                dials
                    .iter()
                    .all(|(name, promoted)| name == "egrio-core-0" && *promoted),
                "every probe and listener dial must execute on promoted egrio-core-0: {dials:?}"
            );
        }

        runtime_core.stop().await.expect("stop RuntimeCore");
        probe_server.abort();
        target_server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelling_queued_executor_start_before_it_runs_never_binds_ports_after_rollback() {
        use std::future::Future;
        use std::sync::{Arc, Barrier};
        use std::task::{Context, Waker};

        let executors = crate::CoreExecutors::new(1);
        let handle = executors.handle(0).expect("executor 0");
        let runtime_core = RuntimeCore::with_executors(executors);

        let reserved = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve port");
        let target_listen_addr = reserved.local_addr().expect("local addr");
        drop(reserved);

        // Hold the single CoreExecutors worker thread busy so the spawned
        // listener-start task stays queued without polling until after the
        // caller cancels `ensure_with_listener` and `CoreStartRollback::drop` runs.
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let entered_worker = Arc::clone(&entered);
        let release_worker = Arc::clone(&release);
        let blocker = handle.spawn(async move {
            entered_worker.wait();
            release_worker.wait();
        });
        entered.wait();

        {
            let mut start_fut = std::pin::pin!(runtime_core.ensure_with_listener(
                || Ok(test_inputs("queued-cancel")),
                Some(target_listen_addr),
                None,
                false,
            ));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(
                start_fut.as_mut().poll(&mut cx).is_pending(),
                "start future should park waiting on queued CoreExecutors task"
            );
            // Drop `start_fut` here while the worker is still blocked!
        }

        // Unblock the CoreExecutors worker and flush a follow-up task on it so
        // any detached queued task would have executed by now.
        release.wait();
        blocker.await.expect("blocker finishes");
        handle.spawn(async {}).await.expect("flush executor queue");

        assert_eq!(
            runtime_core.status().state,
            egrio_core::NativeCoreState::Stopped,
            "cancelled queued start must leave CoreSessionManager Stopped"
        );
        assert_eq!(
            runtime_core.listen_addr(),
            None,
            "cancelled queued start must not bind listener after rollback"
        );
        let rebind_check = std::net::TcpListener::bind(target_listen_addr)
            .expect("requested port must still be free after cancelled queued start");
        drop(rebind_check);
    }

    fn test_inputs(id: &str) -> CoreStartInputs {
        CoreStartInputs {
            capture: Default::default(),
            profile: RuntimeProfile::new(id),
            egress: NativeCoreEgressConfig::default(),
            egress_socket_guard: None,
            flow_scanner: None,
            fake_ip_mappings: None,
        }
    }
}
