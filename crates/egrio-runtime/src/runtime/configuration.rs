//! Runtime-owned configuration operations. Product persistence is a callback;
//! this layer neither reads YAML nor permits a live update to restart resources.
use super::*;
use egrio_core::{CorePolicyState, CorePolicyUpdate, RetirementTicket};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use uuid::Uuid;

const RETIRE_LIMIT: usize = 16;
const RETIRE_WAIT: Duration = Duration::from_secs(3);

/// What a running Runtime takes without starting again.
#[derive(Debug, Clone)]
pub enum RuntimeConfigurationChange {
    /// A change of the Core's policy: a selection, the mode, the rules or
    /// IPv6.
    Policy(CorePolicyUpdate),
    /// The address the Core's listener serves: another scope on its port,
    /// or another port.
    Listener(SocketAddr),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConfigurationPhase {
    NoChange,
    SavedStopped,
    Rejected,
    PendingApply,
    Applied,
    AppliedCleanupPending,
    Degraded,
}
impl ConfigurationPhase {
    pub fn is_applied(self) -> bool {
        matches!(
            self,
            Self::NoChange | Self::Applied | Self::AppliedCleanupPending
        )
    }
    fn blocks_updates(self) -> bool {
        matches!(self, Self::PendingApply | Self::Degraded)
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeConfigurationReport {
    pub operation_id: String,
    pub phase: ConfigurationPhase,
    pub generation: RuntimeGeneration,
    pub effective_policy: Option<CorePolicyState>,
    pub effective_listener: Option<SocketAddr>,
    pub error: Option<String>,
}
impl RuntimeConfigurationReport {
    fn fail(mut self, phase: ConfigurationPhase, error: impl ToString) -> Self {
        self.phase = phase;
        self.error = Some(error.to_string());
        self
    }
}
#[derive(Debug, Default)]
pub(super) struct ConfigurationState {
    pub last: Option<RuntimeConfigurationReport>,
    retired: BTreeMap<String, RetirementTicket>,
}
pub(super) struct ConfigurationStopCompletion<'a>(pub(super) &'a Runtime);
impl Drop for ConfigurationStopCompletion<'_> {
    fn drop(&mut self) {
        let error = (self.0.status().state != RuntimeState::Stopped)
            .then(|| "Runtime stop did not finish restoring its resources".to_string());
        // Declared after the operation guard, so this publishes before that
        // guard is released and a later start can establish a new generation.
        self.0.configuration_stopped(error);
    }
}

struct ConfigurationPanicCompletion<'a> {
    runtime: &'a Runtime,
    report: RuntimeConfigurationReport,
}
impl Drop for ConfigurationPanicCompletion<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            // Publish before the transaction gate unwinds. The caller's
            // JoinError may be delivered after a later stop/start, so it must
            // never mutate the then-current generation's status.
            self.runtime
                .publish_configuration_report(self.report.clone().fail(
                    ConfigurationPhase::Degraded,
                    "configuration task panicked before completing its operation",
                ));
        }
    }
}

impl Runtime {
    /// Called under the operation gate by every path that can mutate the
    /// live Core or its participants. A retained reconciliation candidate
    /// must not race another public mutation entry point.
    pub(super) fn configuration_update_admission(&self) -> Result<(), String> {
        let status = self.status();
        if status.state != RuntimeState::Running {
            return Ok(());
        }
        let state = self.configuration.lock().expect("configuration state");
        if let Some(last) = state
            .last
            .as_ref()
            .filter(|last| last.generation == status.generation && last.phase.blocks_updates())
        {
            return Err(format!(
                "configuration operation {} requires reconciliation: {:?}",
                last.operation_id, last.phase
            ));
        }
        Ok(())
    }
    /// Whether a configuration operation of the running generation is left
    /// unconfirmed. Until a stop settles it the Runtime takes no live
    /// update, no change of its Core's profile and no reload, so a host
    /// brings such a Runtime to another configuration by starting it again.
    #[must_use]
    pub fn configuration_unsettled(&self) -> bool {
        self.configuration_update_admission().is_err()
    }
    pub(super) fn configuration_stopped(&self, error: Option<String>) {
        let mut state = self.configuration.lock().expect("configuration state");
        if error.is_none() {
            state.retired.clear();
        }
        if let Some(last) = state.last.as_mut() {
            last.phase = if error.is_some() {
                ConfigurationPhase::Degraded
            } else {
                ConfigurationPhase::SavedStopped
            };
            last.error = error;
            last.effective_policy = None;
            last.effective_listener = None;
            self.configuration_events.send_replace(Some(last.clone()));
        }
    }
    pub fn configuration_status(&self) -> Option<RuntimeConfigurationReport> {
        self.configuration
            .lock()
            .expect("configuration state")
            .last
            .clone()
    }
    pub fn configuration_events(
        &self,
    ) -> tokio::sync::watch::Receiver<Option<RuntimeConfigurationReport>> {
        self.configuration_events.subscribe()
    }
    pub fn effective_core_policy(&self) -> Option<CorePolicyState> {
        self.policy_device().map(|device| device.observe_policy())
    }

    pub fn automatic_group_members(
        &self,
    ) -> Option<(String, std::collections::BTreeMap<String, String>)> {
        self.policy_device()
            .map(|device| device.automatic_group_members())
    }

    fn policy_device(&self) -> Option<egrio_core::NativeCoreDevice> {
        if !matches!(
            self.status().state,
            RuntimeState::Preparing | RuntimeState::Running
        ) {
            return None;
        }
        self.core.packet_device()
    }
    fn configuration_report(&self) -> RuntimeConfigurationReport {
        RuntimeConfigurationReport {
            operation_id: Uuid::new_v4().to_string(),
            phase: ConfigurationPhase::Rejected,
            generation: self.status().generation,
            effective_policy: self.effective_core_policy(),
            effective_listener: self.core_listener_addr(),
            error: None,
        }
    }
    fn publish_configuration_report(
        &self,
        mut report: RuntimeConfigurationReport,
    ) -> RuntimeConfigurationReport {
        report.effective_policy = self.effective_core_policy();
        report.effective_listener = self.core_listener_addr();
        self.configuration.lock().expect("configuration state").last = Some(report.clone());
        self.configuration_events.send_replace(Some(report.clone()));
        report
    }
    /// Once admitted, the operation belongs to the Runtime even if its caller
    /// closes a window or abandons the response future.
    pub async fn configure<F>(
        self: &Arc<Self>,
        change: RuntimeConfigurationChange,
        persist: F,
    ) -> RuntimeConfigurationReport
    where
        F: FnOnce() -> Result<(), String> + Send + 'static,
    {
        let permit = match self.configuration_admission.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                return self.configuration_report().fail(
                    ConfigurationPhase::Rejected,
                    "configuration request queue is full",
                )
            }
        };
        let runtime = Arc::clone(self);
        let expected_generation = self.status().generation;
        let expected_core_generation = self.domain_status().core.map(|core| core.generation);
        let fallback = self.configuration_report();
        let operation_id = fallback.operation_id.clone();
        match self
            .spawn(async move {
                let _permit = permit;
                runtime
                    .configure_transaction(
                        change,
                        persist,
                        expected_generation,
                        expected_core_generation,
                        operation_id,
                    )
                    .await
            })
            .await
        {
            Ok(report) => report,
            Err(error) => fallback.fail(ConfigurationPhase::Degraded, error),
        }
    }
    async fn configure_transaction<F>(
        self: &Arc<Self>,
        change: RuntimeConfigurationChange,
        persist: F,
        expected_generation: RuntimeGeneration,
        expected_core_generation: Option<crate::RuntimeCoreGeneration>,
        operation_id: String,
    ) -> RuntimeConfigurationReport
    where
        F: FnOnce() -> Result<(), String> + Send + 'static,
    {
        let _operation = self.operation.lock().await;
        let mut report = self.configuration_report();
        report.operation_id = operation_id;
        let _panic_completion = ConfigurationPanicCompletion {
            runtime: self,
            report: report.clone(),
        };
        if report.generation != expected_generation
            || self.domain_status().core.map(|core| core.generation) != expected_core_generation
        {
            return report.fail(
                ConfigurationPhase::Rejected,
                "Runtime/Core generation changed while configuration was queued",
            );
        }
        if let Err(error) = self.configuration_update_admission() {
            // Preserve the operation whose uncertainty blocks admission.
            return report.fail(ConfigurationPhase::Rejected, error);
        }
        let backlog_full = {
            let mut state = self.configuration.lock().expect("configuration state");
            state.retired.retain(|_, ticket| !ticket.is_complete());
            state.retired.len() >= RETIRE_LIMIT
        };
        if backlog_full {
            return report.fail(
                ConfigurationPhase::Rejected,
                "configuration cleanup backlog is full",
            );
        }
        match self.core_update_admission() {
            Ok(false) => {
                return self.publish_configuration_report(match persist_blocking(persist).await {
                    Ok(()) => {
                        let mut report = report;
                        report.phase = ConfigurationPhase::SavedStopped;
                        report
                    }
                    Err(error) => report.fail(ConfigurationPhase::Rejected, error),
                })
            }
            Err(error) => {
                return self
                    .publish_configuration_report(report.fail(ConfigurationPhase::Rejected, error))
            }
            Ok(true) => {}
        }
        let Some(device) = self.core.packet_device() else {
            return self.publish_configuration_report(
                report.fail(ConfigurationPhase::Rejected, "running Core is unavailable"),
            );
        };
        match change {
            RuntimeConfigurationChange::Listener(address) => {
                self.configure_listener(address, persist, report).await
            }
            RuntimeConfigurationChange::Policy(update) => {
                let prepared = match device.prepare_policy_update(&[update.clone()]) {
                    Ok(value) => value,
                    Err(error) => {
                        return self.publish_configuration_report(
                            report.fail(ConfigurationPhase::Rejected, error),
                        )
                    }
                };
                if let Err(error) = persist_blocking(persist).await {
                    return self.publish_configuration_report(
                        report.fail(ConfigurationPhase::Rejected, error),
                    );
                }
                if !prepared.is_changed() {
                    let mut report = report;
                    report.phase = ConfigurationPhase::NoChange;
                    return self.publish_configuration_report(report);
                }
                match device.apply_policy_update(prepared) {
                    Ok(value) => self.complete_configuration(report, value.retirement).await,
                    Err(error) => self.publish_configuration_report(
                        report.fail(ConfigurationPhase::PendingApply, error),
                    ),
                }
            }
        }
    }

    async fn complete_configuration(
        self: &Arc<Self>,
        mut report: RuntimeConfigurationReport,
        retirement: RetirementTicket,
    ) -> RuntimeConfigurationReport {
        report.phase = ConfigurationPhase::Applied;
        if !retirement.wait(RETIRE_WAIT).await {
            report.phase = ConfigurationPhase::AppliedCleanupPending;
            report.error =
                Some("configuration applied; previous connections are still draining".into());
            self.retain_retirement(&report.operation_id, retirement);
        }
        self.publish_configuration_report(report)
    }

    fn retain_retirement(self: &Arc<Self>, operation_id: &str, ticket: RetirementTicket) {
        self.configuration
            .lock()
            .expect("configuration state")
            .retired
            .insert(operation_id.to_owned(), ticket.clone());
        let operation_id = operation_id.to_owned();
        let owner = Arc::downgrade(self);
        self.spawn(async move {
            loop {
                let complete = ticket.wait(Duration::from_secs(1)).await;
                let Some(runtime) = owner.upgrade() else {
                    return;
                };
                // The foreground transaction publishes cleanup-pending while
                // still holding this gate. Completion must publish after it,
                // even if the final writer finishes immediately after timeout.
                let _operation = runtime.operation.lock().await;
                if matches!(
                    runtime.status().state,
                    RuntimeState::Created | RuntimeState::Stopped
                ) {
                    return;
                }
                if complete {
                    let mut state = runtime.configuration.lock().expect("configuration state");
                    state.retired.remove(&operation_id);
                    if let Some(last) = state.last.as_mut().filter(|last| {
                        last.operation_id == operation_id
                            && last.phase == ConfigurationPhase::AppliedCleanupPending
                    }) {
                        last.phase = ConfigurationPhase::Applied;
                        last.error = None;
                        runtime
                            .configuration_events
                            .send_replace(Some(last.clone()));
                    }
                    return;
                }
            }
        });
    }
}

impl Runtime {
    /// The spec records the listener address asked for: while a stand-in
    /// port serves, that is the bound scope on the requested port, so a
    /// later start asks for the requested port again.
    fn requested_listener(&self, bound: SocketAddr) -> SocketAddr {
        match self
            .core
            .status()
            .listener_fallback
            .as_ref()
            .and_then(egrio_core::ListenerFallback::requested_port)
        {
            Some(port) => SocketAddr::new(bound.ip(), port),
            None => bound,
        }
    }

    /// Records in the spec what the listener bound to `bound` is asked for.
    fn record_listener(&self, bound: SocketAddr) -> SocketAddr {
        let recorded = self.requested_listener(bound);
        if let Some(core) = self
            .control
            .lock()
            .expect("runtime control mutex")
            .spec
            .core
            .as_mut()
        {
            core.listen_addr = Some(recorded);
        }
        recorded
    }

    /// Has the Core's listener serve `address`: another scope on its port,
    /// or another port, which a stand-in serves for where the start's port
    /// would get one. A system proxy that names the listener follows it to
    /// where it serves now.
    async fn configure_listener<F>(
        self: &Arc<Self>,
        address: SocketAddr,
        persist: F,
        mut report: RuntimeConfigurationReport,
    ) -> RuntimeConfigurationReport
    where
        F: FnOnce() -> Result<(), String> + Send + 'static,
    {
        let Some(previous) = self.core_listener_addr() else {
            return self.publish_configuration_report(
                report.fail(ConfigurationPhase::Rejected, "Core listener is unavailable"),
            );
        };
        if !self.core.listener_cleanup_complete() {
            return self.publish_configuration_report(report.fail(
                ConfigurationPhase::Rejected,
                "previous listener connections are still draining",
            ));
        }
        let asked_before = self.requested_listener(previous);
        if let Err(error) = persist_blocking(persist).await {
            return self
                .publish_configuration_report(report.fail(ConfigurationPhase::Rejected, error));
        }
        let result = match self.core.rebind_listener(address).await {
            Ok(value) => value,
            Err(error) => {
                return self.publish_configuration_report(
                    report.fail(ConfigurationPhase::PendingApply, error),
                )
            }
        };
        // The listener serves the request once it is asked for `address`,
        // on that port or on its stand-in.
        let effective = match result.effective_addr {
            Some(effective) if self.record_listener(effective) == address => effective,
            unreached => {
                let phase = if unreached.is_some() {
                    ConfigurationPhase::PendingApply
                } else {
                    ConfigurationPhase::Degraded
                };
                return self.publish_configuration_report(report.fail(
                    phase,
                    result.error.unwrap_or_else(|| {
                        "listener binding did not reach the requested address".into()
                    }),
                ));
            }
        };
        if effective == previous {
            report.phase = ConfigurationPhase::NoChange;
            return self.publish_configuration_report(report);
        }
        if let Err((phase, error)) = self
            .system_proxy_follows_listener(previous, asked_before, effective)
            .await
        {
            return self.publish_configuration_report(report.fail(phase, error));
        }
        report.phase = if result.cleanup_complete {
            ConfigurationPhase::Applied
        } else {
            ConfigurationPhase::AppliedCleanupPending
        };
        report.error = result.error;
        let report = self.publish_configuration_report(report);
        if !result.cleanup_complete {
            let owner = Arc::downgrade(self);
            let operation_id = report.operation_id.clone();
            let generation = report.generation;
            self.spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    let Some(runtime) = owner.upgrade() else {
                        return;
                    };
                    let _operation = runtime.operation.lock().await;
                    if runtime.status().generation != generation
                        || runtime.status().state != RuntimeState::Running
                    {
                        return;
                    }
                    if runtime.core.listener_cleanup_complete() {
                        let mut state = runtime.configuration.lock().expect("configuration state");
                        if let Some(last) = state.last.as_mut().filter(|last| {
                            last.operation_id == operation_id
                                && last.phase == ConfigurationPhase::AppliedCleanupPending
                        }) {
                            last.phase = ConfigurationPhase::Applied;
                            last.error = None;
                            runtime
                                .configuration_events
                                .send_replace(Some(last.clone()));
                        }
                        return;
                    }
                }
            });
        }
        report
    }

    /// Points a system proxy that names the Core listener at `effective`,
    /// where the listener moved from `previous`. The checkpoint learns the
    /// proxy's way back before the proxy is written. A proxy that cannot
    /// follow is put back, and the listener returns to `previous` by being
    /// asked for what it was asked for before.
    async fn system_proxy_follows_listener(
        &self,
        previous: SocketAddr,
        asked_before: SocketAddr,
        effective: SocketAddr,
    ) -> Result<(), (ConfigurationPhase, String)> {
        let Some(proxy) = self.spec().platform.system_proxy else {
            return Ok(());
        };
        let settings = match (
            proxy.resolve(Some(previous)),
            proxy.resolve(Some(effective)),
        ) {
            (Ok(before), Ok(after)) if before == after => return Ok(()),
            (Ok(_), Ok(after)) => after,
            (Err(error), _) | (_, Err(error)) => {
                return Err(self
                    .listener_returns(previous, asked_before, error.to_string())
                    .await)
            }
        };
        let adapter = self
            .ports
            .system_proxy
            .as_ref()
            .expect("validated system proxy adapter");
        let original = self
            .control
            .lock()
            .expect("runtime control mutex")
            .checkpoint
            .clone();
        let transition = async {
            let original = original.ok_or("system proxy ownership checkpoint is unavailable")?;
            let prepared = adapter
                .prepare(&settings)
                .await
                .map_err(|error| error.to_string())?;
            if prepared.lease_key != PlatformLeaseKey::system_proxy()
                || prepared.schema_version == 0
            {
                return Err("invalid system proxy checkpoint".to_string());
            }
            let mut checkpoint = original.checkpoint.clone();
            let existing = checkpoint
                .capabilities
                .iter_mut()
                .find(|capability| capability.lease_key == PlatformLeaseKey::system_proxy())
                .ok_or("system proxy checkpoint does not contain its owned resource")?;
            let applying_cap = adapter
                .applying_checkpoint(existing, &prepared)
                .map_err(|error| error.to_string())?;
            if applying_cap.lease_key != PlatformLeaseKey::system_proxy()
                || applying_cap.schema_version == 0
            {
                return Err("invalid applying system proxy checkpoint".to_string());
            }
            *existing = applying_cap.clone();
            checkpoint.phase = CheckpointPhase::Applying;
            checkpoint.operation = CheckpointOperation::Reload;
            let applying = self
                .checkpoint_store
                .replace(original.revision, checkpoint)
                .await
                .map_err(|error| error.to_string())?;
            self.control
                .lock()
                .expect("runtime control mutex")
                .checkpoint = Some(applying.clone());
            Ok((original, prepared, applying, applying_cap))
        };
        let (original, prepared, applying, applying_cap) = match transition.await {
            Ok(transition) => transition,
            Err(error) => return Err(self.listener_returns(previous, asked_before, error).await),
        };
        let applied = match adapter.apply(&settings).await {
            Ok(applied) if applied.verified => Ok(()),
            Ok(_) => Err(CapabilityError::new(
                CapabilityKind::SystemProxy,
                crate::CapabilityErrorCode::ApplyFailed,
                "system proxy update was not verified",
            )),
            Err(error) => Err(error),
        };
        let committed = match applied {
            Ok(()) => {
                let committed_cap = match adapter.committed_checkpoint(&applying_cap, &prepared) {
                    Ok(updated)
                        if updated.lease_key == PlatformLeaseKey::system_proxy()
                            && updated.schema_version != 0 =>
                    {
                        updated
                    }
                    Ok(_) => {
                        let message = "invalid committed system proxy checkpoint".to_string();
                        self.degrade_system_proxy_update(applying, &message).await;
                        return Err((ConfigurationPhase::Degraded, message));
                    }
                    Err(error) => {
                        let message = error.to_string();
                        self.degrade_system_proxy_update(applying, &message).await;
                        return Err((ConfigurationPhase::Degraded, message));
                    }
                };
                let mut checkpoint = applying.checkpoint.clone();
                if let Some(slot) = checkpoint
                    .capabilities
                    .iter_mut()
                    .find(|capability| capability.lease_key == PlatformLeaseKey::system_proxy())
                {
                    *slot = committed_cap;
                }
                checkpoint.phase = CheckpointPhase::Committed;
                checkpoint
            }
            Err(error) => {
                let proxy_back = adapter
                    .restore(&prepared)
                    .await
                    .is_ok_and(|restored| restored.verified);
                let (phase, error) = self
                    .listener_returns(previous, asked_before, error.to_string())
                    .await;
                if !proxy_back {
                    let message = if phase == ConfigurationPhase::Degraded {
                        error
                    } else {
                        format!("{error}; system proxy recovery incomplete")
                    };
                    self.degrade_system_proxy_update(applying, &message).await;
                    return Err((ConfigurationPhase::Degraded, message));
                }
                return match self
                    .checkpoint_store
                    .replace(applying.revision, original.checkpoint.clone())
                    .await
                {
                    Ok(restored) => {
                        self.control
                            .lock()
                            .expect("runtime control mutex")
                            .checkpoint = Some(restored.clone());
                        if phase == ConfigurationPhase::Degraded {
                            self.degrade_system_proxy_update(restored, &error).await;
                        }
                        Err((phase, error))
                    }
                    Err(store_error) => {
                        let message = format!("{error}; checkpoint recovery failed: {store_error}");
                        self.degrade_system_proxy_update(applying, &message).await;
                        Err((ConfigurationPhase::Degraded, message))
                    }
                };
            }
        };
        match self
            .checkpoint_store
            .replace(applying.revision, committed)
            .await
        {
            Ok(stored) => {
                self.control
                    .lock()
                    .expect("runtime control mutex")
                    .checkpoint = Some(stored);
                Ok(())
            }
            Err(error) => {
                let message = error.to_string();
                self.degrade_system_proxy_update(applying, &message).await;
                Err((ConfigurationPhase::Degraded, message))
            }
        }
    }

    async fn degrade_system_proxy_update(&self, mut stored: StoredCheckpoint, message: &str) {
        stored.checkpoint.phase = CheckpointPhase::RecoveryRequired;
        let stored = self
            .checkpoint_store
            .replace(stored.revision, stored.checkpoint.clone())
            .await
            .unwrap_or(stored);
        let grant = self
            .control
            .lock()
            .expect("runtime control mutex")
            .lease_grant
            .take();
        self.retain_recovery(grant, stored, message);
        self.cancel_health_watcher();
    }

    /// Sends the listener back to `previous` after a change that what
    /// follows the listener could not complete, for `error`: it is asked for
    /// what it was asked for before, so a stand-in stands in again.
    async fn listener_returns(
        &self,
        previous: SocketAddr,
        asked_before: SocketAddr,
        error: String,
    ) -> (ConfigurationPhase, String) {
        let returned = match self.core.rebind_listener(asked_before).await {
            Ok(result) => result.effective_addr.is_some_and(|effective| {
                self.record_listener(effective);
                effective == previous
            }),
            Err(_) => false,
        };
        if returned {
            (ConfigurationPhase::PendingApply, error)
        } else {
            (
                ConfigurationPhase::Degraded,
                format!("{error}; listener recovery incomplete"),
            )
        }
    }
}

/// Runs the host's persistence of a configuration change on the blocking
/// pool: it writes files, and the transaction runs on the thread the Core's
/// traffic runs on.
async fn persist_blocking<F>(persist: F) -> Result<(), String>
where
    F: FnOnce() -> Result<(), String> + Send + 'static,
{
    match tokio::task::spawn_blocking(persist).await {
        Ok(persisted) => persisted,
        // A panic may leave the save half done: it unwinds the transaction,
        // whose panic completion fences later updates.
        Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
        Err(error) => Err(format!("configuration persistence did not finish: {error}")),
    }
}
