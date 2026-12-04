//! The desktop's fixed Runtime: one per process, driven by the GUI through
//! capture-layer switches, profile configuration and lifecycle transitions.
//! This module holds what every platform shares; each platform supplies a
//! [`DesktopHost`] with its SDK assembly, Runtime topology and recovery.
use std::fmt;
use std::future::Future;
use std::sync::Arc;

mod host_lifecycle;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
mod node_probe;
pub use node_probe::NodeProbeBatch;
mod rule_preparation;
pub use rule_preparation::CorePreparation;
#[cfg(test)]
mod tests;
#[cfg(windows)]
mod windows;

use crate::user_error::UserError;
use egrio_core::TrafficPolicyMode;
use egrio_platform::{CaptureLayer, CaptureLayers};
use egrio_runtime::{
    CheckpointStore, IpPrefix, Runtime, RuntimeDomainStatus, RuntimeReloadError, RuntimeSpec,
    RuntimeState, RuntimeStopError, SystemProxyEndpoint, SystemProxySpec,
};
use egrio_sdk::FileCheckpointStore;
use host_lifecycle::HostLifecycle;
pub use host_lifecycle::HostTransition;

#[cfg(target_os = "linux")]
pub type PlatformHost = linux::Host;
#[cfg(target_os = "macos")]
pub type PlatformHost = macos::Host;
#[cfg(windows)]
pub type PlatformHost = windows::Host;

/// What a platform supplies to the desktop Runtime: the SDK assembly behind
/// its fixed Runtime topology, recovery of what a previous process left and
/// the bookkeeping of Core egress.
pub trait DesktopHost: Send + Sync + 'static {
    /// Held while a capture layer is active: on macOS, the activity that
    /// keeps App Nap from suspending the process; on Windows, the 1 ms timer
    /// resolution and exemption from hidden-window timer throttling.
    type Activity: Send + 'static;

    fn begin_activity() -> Self::Activity;

    /// Creates the fixed Runtime with no capture layer, once recovery is done.
    fn create_runtime(&self) -> impl Future<Output = Result<Arc<Runtime>, String>> + Send;

    /// The fixed Runtime topology carrying `layers`, once the Runtime exists.
    fn runtime_spec(&self, layers: CaptureLayers) -> Result<RuntimeSpec, String>;

    /// The capture MTU a Core is prepared with while the TUN layer is off.
    fn default_capture_mtu(&self) -> Result<u32, String>;

    /// Whether a Core dial went out without egress protection since the last
    /// call; the TUN layer would capture its connection.
    fn take_unprotected_dials(&self) -> bool {
        false
    }

    /// Restores every unresolved checkpoint. Reads no configuration.
    fn recover_unresolved(&self) -> impl Future<Output = Result<(), String>> + Send;

    /// The egress of an endpoint probe while no Core runs.
    fn standalone_probe_egress(&self) -> impl Future<Output = Result<ProbeEgress, String>> + Send;
}

pub type ProbeEgress = (
    egrio_core::NativeCoreEgressConfig,
    Option<Arc<dyn egrio_core::EgressSocketGuard>>,
);

pub struct DesktopRuntime<H: DesktopHost = PlatformHost> {
    host: Arc<H>,
    lifecycle: HostLifecycle<H::Activity>,
    /// The fixed desktop Runtime, created after recovery on first use.
    runtime: Arc<tokio::sync::OnceCell<Arc<Runtime>>>,
    checkpoints: Arc<dyn CheckpointStore>,
    file_checkpoints: Option<FileCheckpointStore>,
    /// Whether what a previous process left behind is restored; see
    /// [`Self::recover`].
    recovered: Arc<tokio::sync::Mutex<bool>>,
    user_transition: Arc<tokio::sync::Mutex<()>>,
    configuration_admission: Arc<tokio::sync::Semaphore>,
    configuration: Arc<EffectiveConfigurationLoader>,
    /// Downloads a profile's missing rule sets through a Runtime's Core.
    rule_sets: Arc<rule_preparation::RuleSetDownload>,
    rule_download: Arc<std::sync::Mutex<rule_preparation::RuleDownload>>,
    prepared_configuration: Arc<PreparedCoreConfiguration>,
    /// Why TUN mode stopped working on its own while it is being restored, or
    /// after it could not be; `None` otherwise. Not persisted.
    tun_interruption: Arc<std::sync::Mutex<Option<UserError>>>,
    /// Latest platform loss superseded by a user capture request.
    capture_requests: tokio::sync::watch::Sender<u64>,
}

type ConfigurationLoad = std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = Result<Option<crate::configuration::EffectiveConfigSnapshot>, UserError>,
            > + Send,
    >,
>;
type EffectiveConfigurationLoader = dyn Fn() -> ConfigurationLoad + Send + Sync;

/// GUI-owned preparation slot: the reading of the active profile the Core
/// was last given, at the start that made it or in place since. The
/// listener, the capture layers' routes and the Core's inputs come from that
/// one reading; reusable Runtime contracts contain no source state.
#[derive(Debug, Default)]
struct PreparedCoreConfiguration {
    inputs: std::sync::RwLock<Option<Arc<PreparedProfile>>>,
}

/// One reading of the active profile, for the Core it is given to: the one
/// the start that follows it makes, or the running one that takes it in
/// place. The Core takes the profile itself: it is compiled from it and
/// nothing reads it again, and with every rule provider's entries and the
/// GEODATA its rules name it is larger than the Core it becomes. What stays
/// answers for the Core that runs it.
#[derive(Debug)]
struct PreparedProfile {
    profile_id: String,
    /// The revision of the profile's source the Core runs: the one it was
    /// given, or one written since in a way it did not need the profile
    /// again for.
    source_revision: std::sync::Mutex<String>,
    fake_ip_range: egrio_core::FakeIpRange,
    network: crate::profile_network_settings::ProfileNetworkConfig,
    capture_mtu: u32,
    /// Which GEODATA files the rules the Core runs read: those of the
    /// profile it was given, or those of the rules it took in place since.
    geodata: std::sync::Mutex<crate::geodata::GeoDataUse>,
    profile: std::sync::Mutex<Option<egrio_core::RuntimeProfile>>,
}

impl PreparedProfile {
    fn new(snapshot: crate::configuration::EffectiveConfigSnapshot, capture_mtu: u32) -> Self {
        Self {
            profile_id: snapshot.profile.id.clone(),
            source_revision: std::sync::Mutex::new(snapshot.source_revision),
            fake_ip_range: snapshot.profile.dns.fake_ip_range,
            network: snapshot.network,
            capture_mtu,
            geodata: std::sync::Mutex::new(snapshot.geodata),
            profile: std::sync::Mutex::new(Some(snapshot.profile)),
        }
    }

    /// The profile, once. Another Core start is prepared again, which reads
    /// the profile as it is by then; a start that found this one already
    /// taken would otherwise have run the profile of an earlier preparation.
    fn take_profile(&self) -> Result<egrio_core::RuntimeProfile, String> {
        self.profile
            .lock()
            .map_err(|_| "configuration preparation lock poisoned".to_string())?
            .take()
            .ok_or_else(|| "the prepared configuration already started a Core".into())
    }

    /// The egress configuration of the Core that runs the profile.
    fn egress(&self) -> egrio_core::NativeCoreEgressConfig {
        egrio_core::NativeCoreEgressConfig {
            ipv6_enabled: self.network.ipv6,
            ..Default::default()
        }
    }

    /// Whether the Core this reading was given to runs the revision
    /// `revision` of the source of the profile `profile_id`.
    fn runs(&self, profile_id: &str, revision: &str) -> bool {
        self.profile_id == profile_id
            && *self.source_revision.lock().expect("source revision") == revision
    }

    /// The source went on from the revision `from` to `to` by a write the
    /// Core did not need the profile again for: one that ran `from` runs
    /// `to`.
    fn source_written(&self, from: &str, to: String) {
        let mut revision = self.source_revision.lock().expect("source revision");
        if *revision == from {
            *revision = to;
        }
    }
}

impl PreparedCoreConfiguration {
    fn set(&self, prepared: Option<Arc<PreparedProfile>>) -> Result<(), String> {
        *self
            .inputs
            .write()
            .map_err(|_| "configuration preparation lock poisoned".to_string())? = prepared;
        Ok(())
    }

    fn get(&self) -> Result<Arc<PreparedProfile>, String> {
        self.inputs
            .read()
            .map_err(|_| "configuration preparation lock poisoned".to_string())?
            .clone()
            .ok_or_else(|| "no configuration was prepared for this Core start".into())
    }
}

/// The Core start inputs every platform shares; its host adds the capture
/// configuration, the egress socket guard and the flow scanner.
fn core_start_inputs(
    configuration: &PreparedCoreConfiguration,
    capture: egrio_core::NativeCoreCaptureConfig,
    egress_socket_guard: Arc<dyn egrio_core::EgressSocketGuard>,
    flow_scanner: Arc<dyn egrio_core::FlowScanner>,
) -> Result<egrio_core::CoreStartInputs, String> {
    // A client can hold a fake IP across a Core restart; the next Core
    // sends it to the same name.
    let fake_ip_mappings = crate::app_paths::app_data_dir()?.join("fake-ip-mappings");
    Ok(egrio_core::CoreStartInputs {
        egress_socket_guard: Some(egress_socket_guard),
        flow_scanner: Some(flow_scanner),
        fake_ip_mappings: Some(fake_ip_mappings),
        ..prepared_core_inputs(configuration, capture)?
    })
}

/// What the preparation gives the Core start it was made for: the profile,
/// its IPv6 posture and the capture MTU. The profile is taken last, so a
/// start refused before it leaves the preparation whole.
fn prepared_core_inputs(
    configuration: &PreparedCoreConfiguration,
    capture: egrio_core::NativeCoreCaptureConfig,
) -> Result<egrio_core::CoreStartInputs, String> {
    let prepared = configuration.get()?;
    let capture = capture.with_mtu(prepared.capture_mtu)?;
    Ok(egrio_core::CoreStartInputs {
        capture,
        profile: prepared.take_profile()?,
        egress: prepared.egress(),
        egress_socket_guard: None,
        flow_scanner: None,
        fake_ip_mappings: None,
    })
}

/// The active profile for a Core start: complete, with the GEODATA its rules
/// name, or still awaiting rule sets, which the Core prepared from it
/// downloads before its listeners open. Missing GEODATA does not hold the
/// start: once the Core serves, [`crate::geodata::init`]'s upkeep downloads
/// it, and the running profile takes it when it arrives.
///
/// Reading a profile parses its source, its rule sets and that GEODATA, on
/// the blocking pool: a running Core's traffic shares this runtime's workers.
fn load_active_configuration() -> ConfigurationLoad {
    Box::pin(async {
        crate::async_runtime::spawn_blocking(|| {
            let store = crate::profile_store::ProfileStore::open()?;
            let mut snapshot = store
                .active_start_snapshot()?
                .ok_or(UserError::NoActiveProfile)?;
            if !snapshot.awaiting_rule_sets {
                let (content, reads) = crate::geodata::read_for(&snapshot.profile);
                snapshot.profile.geodata = content;
                snapshot.geodata = reads;
            }
            Ok(Some(snapshot))
        })
        .await
        .map_err(|error| format!("read the active profile: {error}"))?
    })
}

/// What a Core on a spec takes from the active profile.
struct CoreStart {
    /// The spec with the profile's listener, routes and fake-IP pool.
    spec: RuntimeSpec,
    /// The reading of the profile, for the Core that takes it.
    prepared: Option<Arc<PreparedProfile>>,
    /// The profile's source while its rule sets are still to download: the
    /// Core is prepared from it and opens to traffic once they arrive.
    awaiting_rule_sets: Option<rule_preparation::ProfileSource>,
}

impl CoreStart {
    /// The reading the Core of a running Runtime takes in place, once the
    /// profile is complete. Whatever a profile asks of the Runtime it runs
    /// under changes with the Runtime running: a reload moves the
    /// destinations kept outside the TUN and the fake-IP pool kept inside
    /// it, and the listener moves to another address.
    fn in_place(&self) -> Option<Arc<PreparedProfile>> {
        self.prepared
            .clone()
            .filter(|_| self.awaiting_rule_sets.is_none())
    }
}

impl DesktopRuntime {
    /// The process's Runtime host. The launch makes it once and hands it to
    /// the work that runs beside the interface.
    pub fn new() -> Result<Self, String> {
        Self::with_checkpoint_directory(
            crate::app_paths::app_data_dir()?.join("runtime-checkpoints"),
        )
    }

    /// The Runtime host that keeps its checkpoints in `checkpoint_directory`:
    /// the app's own in [`Self::new`], a directory of its own for a test.
    pub fn with_checkpoint_directory(
        checkpoint_directory: std::path::PathBuf,
    ) -> Result<Self, String> {
        let file_checkpoints = FileCheckpointStore::new(checkpoint_directory);
        // No capture layer turns on before what the records describe is
        // restored. A record no build can decode would fail every restore
        // from here on, with nothing in the app to clear it, and it restores
        // nothing either way. So the app runs without it, and the session
        // it recorded stays unrestored, which the log says.
        for path in file_checkpoints
            .set_aside_unreadable()
            .map_err(|error| format!("read the Runtime checkpoints: {error}"))?
        {
            log::error!(
                "a Runtime checkpoint could not be read, so the session it recorded is not \
                 restored; it was set aside as {}",
                path.display()
            );
        }
        let checkpoints: Arc<dyn CheckpointStore> = Arc::new(file_checkpoints.clone());
        let prepared_configuration = Arc::new(PreparedCoreConfiguration::default());
        let host = PlatformHost::new(&checkpoints, &prepared_configuration)?;
        let mut desktop = Self::with_host(
            host,
            checkpoints,
            prepared_configuration,
            Arc::new(load_active_configuration),
        );
        desktop.file_checkpoints = Some(file_checkpoints);
        Ok(desktop)
    }
}

impl<H: DesktopHost> DesktopRuntime<H> {
    fn with_host(
        host: H,
        checkpoints: Arc<dyn CheckpointStore>,
        prepared_configuration: Arc<PreparedCoreConfiguration>,
        configuration: Arc<EffectiveConfigurationLoader>,
    ) -> Self {
        Self {
            host: Arc::new(host),
            lifecycle: HostLifecycle::default(),
            runtime: Arc::default(),
            checkpoints,
            file_checkpoints: None,
            recovered: Arc::default(),
            user_transition: Arc::new(tokio::sync::Mutex::new(())),
            configuration_admission: Arc::new(tokio::sync::Semaphore::new(16)),
            configuration,
            rule_sets: Arc::new(|profile_id, runtime| {
                Box::pin(crate::rule_provider_fetch::prepare_via_core(
                    profile_id, runtime,
                ))
            }),
            rule_download: Arc::default(),
            prepared_configuration,
            tun_interruption: Arc::default(),
            capture_requests: tokio::sync::watch::Sender::new(0),
        }
    }

    /// Why TUN mode stopped working on its own, while it is being restored
    /// or after it could not be.
    pub fn tun_interruption(&self) -> Option<UserError> {
        self.tun_interruption
            .lock()
            .expect("TUN interruption mutex")
            .clone()
    }

    fn set_tun_interruption(&self, interruption: Option<UserError>) {
        *self
            .tun_interruption
            .lock()
            .expect("TUN interruption mutex") = interruption;
    }

    /// Restores TUN mode whenever the desktop Runtime loses its platform
    /// session (the Windows service stopped or crashed). Installed once, when
    /// the Runtime is created.
    fn watch_session_loss(&self, runtime: &Arc<Runtime>) {
        let mut losses = runtime.subscribe_session_loss();
        let sdk = self.clone();
        crate::async_runtime::spawn(async move {
            while losses.changed().await.is_ok() {
                let loss = *losses.borrow_and_update();
                sdk.recover_lost_session(loss, crate::tun_environment::ensure_for_recovery)
                    .await;
            }
        });
    }

    /// Readies the TUN environment and re-applies the committed layers until
    /// TUN is back, a few times with growing pauses. The degraded Runtime
    /// recovers in place, so the system proxy and the Core keep serving
    /// throughout; a user switch in the meantime ends the attempts.
    async fn recover_lost_session<F: Future<Output = crate::tun_environment::TunEnvironment>>(
        &self,
        loss: u64,
        ready: impl Fn() -> F,
    ) {
        const RETRY_DELAYS: [std::time::Duration; 4] = [
            std::time::Duration::ZERO,
            std::time::Duration::from_secs(2),
            std::time::Duration::from_secs(5),
            std::time::Duration::from_secs(15),
        ];
        let mut requests = self.capture_requests.subscribe();
        let target = {
            let _transition = self.begin_user_transition().await;
            let Some(status) = self.domain_status() else {
                return;
            };
            let target = spec_capture_layers(&status.spec);
            if self.lifecycle.is_closing().await
                || loss <= *requests.borrow()
                || requests.has_changed().unwrap_or(true)
                || status.runtime.state != RuntimeState::Degraded
                || !target.tun
            {
                return;
            }
            self.set_tun_interruption(Some(UserError::TunSessionEnded));
            target
        };
        log::warn!(target: "network", "TUN session lost");
        crate::events::notify_tun_session(crate::events::TunSessionNotice::Interrupted);
        crate::events::notify_native_state_changed();
        let mut failure = UserError::TunSessionEnded;
        for delay in RETRY_DELAYS {
            tokio::select! {
                _ = requests.changed() => return,
                _ = tokio::time::sleep(delay) => {}
            }
            let _transition = self.begin_user_transition().await;
            if self.lifecycle.is_closing().await || requests.has_changed().unwrap_or(true) {
                return;
            }
            if self.tun_interruption().as_ref() != Some(&UserError::TunSessionEnded) {
                return;
            }
            match ready().await {
                crate::tun_environment::TunEnvironment::Ready => {}
                crate::tun_environment::TunEnvironment::Blocked { error } => {
                    failure = error;
                    continue;
                }
                crate::tun_environment::TunEnvironment::ApprovalRequired => {
                    failure = UserError::LoginItemsApprovalRequired;
                    continue;
                }
            }
            if requests.has_changed().unwrap_or(true) {
                return;
            }
            match self.apply_capture_layers(target).await {
                Ok(()) if self.core_preparation().is_some() => return,
                Ok(()) => {
                    log::info!(target: "network", "TUN session recovered");
                    crate::events::notify_tun_session(crate::events::TunSessionNotice::Recovered);
                    crate::events::notify_native_state_changed();
                    return;
                }
                Err(error) => failure = error,
            }
        }
        let _transition = self.begin_user_transition().await;
        if requests.has_changed().unwrap_or(true) || self.lifecycle.is_closing().await {
            return;
        }
        log::warn!(target: "network", "TUN session recovery failed: {failure}");
        self.set_tun_interruption(Some(UserError::TunRecoveryFailed(Box::new(
            failure.clone(),
        ))));
        crate::events::notify_tun_session(crate::events::TunSessionNotice::Failed(failure));
        crate::events::notify_native_state_changed();
    }

    pub async fn begin_user_transition(&self) -> tokio::sync::OwnedMutexGuard<()> {
        self.user_transition.clone().lock_owned().await
    }

    pub(crate) fn supersede_tun_recovery(&self) {
        let last_loss = self
            .existing_desktop_runtime()
            .map_or(0, |runtime| *runtime.subscribe_session_loss().borrow());
        self.capture_requests.send_replace(last_loss);
    }

    /// Admits a host mutation; a host that is shutting down rejects it
    /// before any configuration or OS work.
    pub async fn begin_host_transition(&self) -> Result<HostTransition<H::Activity>, String> {
        self.lifecycle.admit().await
    }

    /// Reads the active profile for the Core of a Runtime on `spec`. A
    /// running Core first downloads the rule sets the profile still lacks,
    /// so that it, or the start that follows, finds them.
    async fn core_start_spec(&self, spec: RuntimeSpec) -> Result<CoreStart, UserError> {
        let capture_mtu = match spec.platform.packet_capture.as_ref() {
            Some(capture) => capture.mtu,
            None => self.host.default_capture_mtu()?,
        };
        egrio_core::NativeCoreCaptureConfig::default().with_mtu(capture_mtu)?;
        let mut snapshot = (self.configuration)().await?;
        let awaiting = snapshot
            .as_ref()
            .filter(|snapshot| snapshot.awaiting_rule_sets);
        let running = self
            .existing_desktop_runtime()
            .filter(|runtime| runtime.status().state == RuntimeState::Running);
        if let (Some(awaiting), Some(runtime)) = (awaiting, running) {
            (self.rule_sets)(awaiting.profile.id.clone(), runtime).await?;
            snapshot = (self.configuration)().await?;
        }
        let spec = runtime_spec_with_profile(spec, snapshot.as_ref())?;
        let awaiting_rule_sets = snapshot
            .as_ref()
            .filter(|snapshot| snapshot.awaiting_rule_sets)
            .map(rule_preparation::ProfileSource::of);
        Ok(CoreStart {
            spec,
            prepared: snapshot
                .map(|snapshot| Arc::new(PreparedProfile::new(snapshot, capture_mtu))),
            awaiting_rule_sets,
        })
    }

    /// Starts a stopped or preparing Runtime on `spec` with the active
    /// profile.
    async fn start_runtime(
        &self,
        runtime: &Arc<Runtime>,
        spec: RuntimeSpec,
    ) -> Result<LayerSwitch, UserError> {
        let start = self.core_start_spec(spec).await?;
        self.begin_core_start(runtime, start)
            .await
            .map_err(UserError::message)
    }

    /// Starts the Runtime at once with a complete profile. One whose rule
    /// sets are still to download gets a prepared Core instead, which
    /// downloads them and only then opens to traffic. A Core prepared from
    /// another source, or no longer needed, is stopped first: it never
    /// serves a profile it was not made from.
    async fn begin_core_start(
        &self,
        runtime: &Arc<Runtime>,
        start: CoreStart,
    ) -> Result<LayerSwitch, String> {
        let prepared = runtime.status().state == RuntimeState::Preparing;
        let kept = start
            .awaiting_rule_sets
            .as_ref()
            .is_some_and(|source| self.rule_download_serves(source));
        if prepared && !kept {
            self.cancel_rule_download();
            runtime.stop().await.map_err(|error| error.to_string())?;
        }
        // From here on the Core that runs, if any, is the one this start
        // makes.
        self.prepared_configuration.set(start.prepared)?;
        let Some(source) = start.awaiting_rule_sets else {
            runtime
                .start_with_spec(start.spec)
                .await
                .map_err(|error| error.to_string())?;
            return Ok(LayerSwitch::Started);
        };
        let generation = runtime.prepare_core(start.spec).await?;
        self.download_rule_sets(runtime.clone(), generation, source);
        Ok(LayerSwitch::Preparing)
    }

    /// The host's spec for `layers`, keeping the running Core's excluded
    /// destinations outside the TUN and its fake-IP pool inside.
    fn runtime_spec(&self, layers: CaptureLayers) -> Result<RuntimeSpec, String> {
        let spec = self.host.runtime_spec(layers)?;
        let Ok(prepared) = self.prepared_configuration.get() else {
            return Ok(spec);
        };
        let excluded = self
            .effective_core_policy()
            .map(|policy| route_exclusions(&prepared.network, policy.traffic_policy_mode))
            .unwrap_or_default();
        Ok(with_fake_ip_prefixes(
            with_route_exclusions(spec, excluded),
            IpPrefix::fake_ip_pool(prepared.fake_ip_range),
        ))
    }

    /// Reloads a running TUN layer whose exclusions differ from those of the
    /// running Core's profile in `mode`.
    async fn reload_route_exclusions(
        &self,
        runtime: &Arc<Runtime>,
        mode: TrafficPolicyMode,
    ) -> Result<(), String> {
        if runtime.status().state != RuntimeState::Running {
            return Ok(());
        }
        let Ok(prepared) = self.prepared_configuration.get() else {
            return Ok(());
        };
        let pool = spec_fake_ip_prefixes(&runtime.spec()).to_vec();
        reload_tunnel_prefixes(runtime, route_exclusions(&prepared.network, mode), pool).await
    }

    pub(crate) fn existing_desktop_runtime(&self) -> Option<Arc<Runtime>> {
        self.runtime.get().cloned()
    }

    async fn desktop_runtime(&self) -> Result<Arc<Runtime>, String> {
        self.recover_first().await?;
        self.runtime
            .get_or_try_init(|| async {
                let runtime = self.host.create_runtime().await?;
                self.watch_session_loss(&runtime);
                Ok(runtime)
            })
            .await
            .cloned()
    }

    fn domain_status(&self) -> Option<RuntimeDomainStatus> {
        self.existing_desktop_runtime()
            .map(|runtime| runtime.domain_status())
    }

    /// The capture layers the committed Runtime spec carries, none while the
    /// Runtime is stopped. The spec is the only record of which layers are on.
    pub fn capture_layers(&self) -> CaptureLayers {
        self.domain_status()
            .filter(|status| {
                !matches!(
                    status.runtime.state,
                    RuntimeState::Created | RuntimeState::Preparing | RuntimeState::Stopped
                )
            })
            .map_or(CaptureLayers::NONE, |status| {
                spec_capture_layers(&status.spec)
            })
    }

    pub fn core_status(&self) -> Option<egrio_core::NativeCoreStatus> {
        self.existing_desktop_runtime()
            .map(|runtime| runtime.core_status())
    }

    /// The Core's traffic volume; `None` while no Core serves. What the
    /// Core answers is asked of the Core, whatever the Runtime does with the
    /// capture layers around it: a switch of a layer reloads the Runtime
    /// while the same Core goes on serving, and a TUN session that was lost
    /// leaves the system proxy's Core serving in a degraded Runtime.
    pub fn traffic_volume(&self) -> Option<egrio_core::TrafficVolume> {
        self.existing_desktop_runtime()?.core_traffic_volume()
    }

    /// The running Core's cumulative volume, uptime, and recent 1-second rate
    /// buckets for immediate window-open backfill; `None` while no Core serves.
    pub fn traffic_rate_history(&self) -> Option<egrio_core::TrafficRateHistory> {
        self.existing_desktop_runtime()?.core_traffic_rate_history()
    }

    /// The Core's telemetry with only the terminal records `cursor` has not
    /// seen, and the cursor for the next poll; it lists no connection while
    /// no Core serves. `None` before the Runtime exists.
    pub async fn traffic_telemetry_since(
        &self,
        cursor: egrio_runtime::TelemetryCursor,
    ) -> Option<(
        egrio_core::TrafficTelemetrySnapshot,
        egrio_runtime::TelemetryCursor,
    )> {
        let runtime = self.existing_desktop_runtime()?;
        Some(runtime.core_traffic_telemetry_since(cursor).await)
    }

    /// Like [`Self::traffic_telemetry_since`], returning `Some(None)` in O(1)
    /// when the Core's live session revisions and terminal cursors match `cursor`.
    pub async fn traffic_telemetry_if_changed(
        &self,
        cursor: egrio_runtime::TelemetryCursor,
    ) -> Option<
        Option<(
            egrio_core::TrafficTelemetrySnapshot,
            egrio_runtime::TelemetryCursor,
        )>,
    > {
        let runtime = self.existing_desktop_runtime()?;
        Some(runtime.core_traffic_telemetry_if_changed(cursor).await)
    }

    /// Closes the live connections named by `ids` (`core-<generation>-…`) on
    /// the running Core generation. Returns the ids that matched a live session.
    pub fn close_connections(&self, ids: &[String]) -> Vec<String> {
        self.existing_desktop_runtime()
            .map_or_else(Vec::new, |runtime| runtime.close_core_connections(ids))
    }

    /// Closes every live connection on the running Core generation without
    /// stopping capture. Returns how many live sessions were closed.
    pub fn close_all_connections(&self) -> usize {
        self.existing_desktop_runtime()
            .map_or(0, |runtime| runtime.close_all_core_connections())
    }

    /// The profile of the Core the Runtime holds, from the start that made
    /// it until it has stopped.
    pub fn running_profile_id(&self) -> Option<String> {
        let runtime = self.existing_desktop_runtime()?;
        if matches!(
            runtime.status().state,
            RuntimeState::Created | RuntimeState::Stopped
        ) {
            return None;
        }
        let prepared = self.prepared_configuration.get().ok()?;
        Some(prepared.profile_id.clone())
    }

    pub async fn evaluate_core_route(
        &self,
        input: &egrio_core::RouteMatchInput,
    ) -> Result<Option<egrio_core::RouteEvaluation>, String> {
        let Some(runtime) = self.existing_desktop_runtime() else {
            return Ok(None);
        };
        runtime.evaluate_core_route(input).await
    }

    pub fn effective_core_policy(&self) -> Option<egrio_core::CorePolicyState> {
        self.existing_desktop_runtime()
            .and_then(|runtime| runtime.effective_core_policy())
    }

    /// The Core that serves and the policy it has: its generation and its
    /// policy's epoch. What the host sends through the Core's outbounds
    /// takes the node that policy chose.
    pub(crate) fn core_policy(&self) -> Option<(egrio_runtime::RuntimeCoreGeneration, u64)> {
        let runtime = self.existing_desktop_runtime()?;
        let policy = runtime.effective_core_policy()?;
        Some((runtime.domain_status().core?.generation, policy.epoch))
    }

    /// Which GEODATA files the rules of the Core's profile read; none
    /// without a Core that runs a complete profile.
    pub(crate) fn geodata_use(&self) -> crate::geodata::GeoDataUse {
        self.running_profile_id()
            .and_then(|_| self.prepared_configuration.get().ok())
            .map(|prepared| *prepared.geodata.lock().expect("GEODATA use"))
            .unwrap_or_default()
    }

    pub fn effective_listener(&self) -> Option<std::net::SocketAddr> {
        self.existing_desktop_runtime()
            .and_then(|runtime| runtime.domain_status().core)
            .and_then(|core| core.listen_addr)
            .and_then(|address| address.parse().ok())
    }

    /// Holds product/lifecycle serialization in an owned task. Closing the
    /// invoking window cannot drop a persisted-but-unapplied operation.
    pub(crate) async fn configure_profile(
        &self,
        profile_id: String,
        intent: crate::profile_configuration::ProfileConfigurationIntent,
    ) -> Result<
        crate::profile_configuration::ProfileConfigurationUpdateReport,
        crate::user_error::UserError,
    > {
        use crate::user_error::UserError;
        let permit = self
            .configuration_admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| UserError::message("configuration request queue is full"))?;
        let sdk = self.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _transition = sdk.begin_user_transition().await;
            let _host = sdk
                .begin_host_transition()
                .await
                .map_err(UserError::message)?;
            let _notify = crate::events::notify_profiles_on_return();
            // A network switch writes the source from this revision on.
            let written_from = match &intent {
                crate::profile_configuration::ProfileConfigurationIntent::Network {
                    expected_source_revision,
                    ..
                } => Some(expected_source_revision.clone()),
                _ => None,
            };
            let runtime = sdk.existing_desktop_runtime();
            let has_runtime = runtime.is_some();
            let pid = profile_id.clone();
            let maybe_prepared = crate::async_runtime::spawn_blocking(move || {
                let store = crate::profile_store::ProfileStore::open()?;
                let active = store
                    .active_profile()?
                    .is_some_and(|profile| profile.id == pid);
                let prepared = crate::profile_configuration::prepare(store, pid, intent)?;
                if !active {
                    (prepared.persist)()?;
                    return Ok::<_, UserError>(Err(
                        crate::profile_configuration::ProfileConfigurationUpdateReport::saved(true),
                    ));
                }
                if !has_runtime {
                    (prepared.persist)()?;
                    return Ok(Err(
                        crate::profile_configuration::ProfileConfigurationUpdateReport::saved(
                            false,
                        ),
                    ));
                }
                Ok(Ok(prepared))
            })
            .await
            .map_err(|error| {
                UserError::message(format!("prepare profile configuration failed: {error}"))
            })??;
            let prepared = match maybe_prepared {
                Ok(prepared) => prepared,
                Err(report) => return Ok(report),
            };
            let runtime = runtime.expect("checked has_runtime");
            if sdk.rule_download_running() {
                return Err(UserError::message(
                    "rule sets are downloading through the chosen node; it cannot change until they arrive",
                ));
            }
            if let Some(policy) = runtime.effective_core_policy() {
                if policy.profile_id != profile_id {
                    return Err(UserError::message(
                        "running Core belongs to another profile; wait for the configuration switch",
                    ));
                }
            }
            // In global mode every connection goes through the Core: excluded
            // destinations re-enter the TUN before the Core switches to it and
            // leave it again only once the Core has left it.
            let mode = match &prepared.change {
                egrio_runtime::RuntimeConfigurationChange::Policy(
                    egrio_core::CorePolicyUpdate::TrafficPolicy { mode, .. },
                ) => Some(*mode),
                _ => None,
            };
            if mode == Some(TrafficPolicyMode::Global) {
                sdk.reload_route_exclusions(&runtime, TrafficPolicyMode::Global)
                    .await
                    .map_err(UserError::message)?;
            }
            let mut events = runtime.configuration_events();
            let (failure, mut save_error) = tokio::sync::oneshot::channel();
            let mut report = runtime.configure(prepared.change, move || {
                (prepared.persist)().map_err(|error| {
                    let diagnostic = error.to_string();
                    let _ = failure.send(error);
                    diagnostic
                })
            }).await;
            if report.phase.is_applied() {
                if let Some(written_from) = written_from {
                    sdk.source_written_in_place(&profile_id, &written_from).await;
                }
                // The node a failed rule set download went through changed.
                sdk.retry_rule_download(&runtime);
            }
            if let (Some(_), Some(policy)) = (mode, runtime.effective_core_policy()) {
                if let Err(error) = sdk
                    .reload_route_exclusions(&runtime, policy.traffic_policy_mode)
                    .await
                {
                    log::warn!(target: "network", "TUN exclusions not updated: {error}");
                    report.phase = egrio_runtime::ConfigurationPhase::PendingApply;
                    report.error = Some(error);
                }
            }
            crate::events::notify_native_state_changed();
            if report.phase == egrio_runtime::ConfigurationPhase::AppliedCleanupPending {
                let operation_id = report.operation_id.clone();
                tokio::spawn(async move {
                    loop {
                        let observed = events.borrow_and_update().clone();
                        if let Some(observed) = observed {
                            if observed.operation_id != operation_id {
                                break;
                            }
                            if observed.phase
                                != egrio_runtime::ConfigurationPhase::AppliedCleanupPending
                            {
                                drop(crate::events::notify_profiles_on_return());
                                crate::events::notify_native_state_changed();
                                break;
                            }
                        }
                        if events.changed().await.is_err() {
                            break;
                        }
                    }
                });
            }
            let mut report = crate::profile_configuration::ProfileConfigurationUpdateReport::from_runtime(report);
            if report.phase == crate::profile_configuration::ProfileConfigurationPhase::Rejected {
                if let Ok(error) = save_error.try_recv() { report.error = Some(error); }
            }
            Ok(report)
        })
        .await
        .map_err(|error| UserError::message(format!("configuration operation failed: {error}")))?
    }

    /// Whole-profile changes use the same product serialization as local intents.
    /// The update validates and durably saves a target, which a running
    /// Runtime then takes whole (see [`Self::apply_active_profile`]).
    pub async fn configure_profile_document<T: Send + 'static>(
        &self,
        profile_id: String,
        update: impl FnOnce(
                &crate::profile_store::ProfileStore,
            ) -> Result<T, crate::profile_store::ProfileStoreError>
            + Send
            + 'static,
    ) -> Result<
        (
            T,
            crate::profile_configuration::ProfileConfigurationUpdateReport,
        ),
        crate::user_error::UserError,
    > {
        use crate::user_error::UserError;
        let permit = self
            .configuration_admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| UserError::message("configuration request queue is full"))?;
        let sdk = self.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _transition = sdk.begin_user_transition().await;
            let mut host = sdk
                .begin_host_transition()
                .await
                .map_err(UserError::message)?;
            let _notify = crate::events::notify_profiles_on_return();
            let (value, active) = crate::async_runtime::spawn_blocking(move || {
                let store = crate::profile_store::ProfileStore::open()?;
                let value = update(&store)?;
                let active = store
                    .active_profile()?
                    .is_some_and(|profile| profile.id == profile_id);
                Ok::<_, UserError>((value, active))
            })
            .await
            .map_err(|error| {
                UserError::message(format!("persist profile document failed: {error}"))
            })??;
            if !active {
                return Ok((
                    value,
                    crate::profile_configuration::ProfileConfigurationUpdateReport::saved(true),
                ));
            }
            use crate::profile_configuration::{
                ProfileConfigurationPhase, ProfileConfigurationUpdateReport,
            };
            let result = sdk.apply_active_profile_locked(&mut host).await;
            crate::events::notify_native_state_changed();
            let application = match result {
                Ok(false) => ProfileConfigurationUpdateReport::saved(false),
                Ok(true) if sdk.core_preparation().is_some() => ProfileConfigurationUpdateReport {
                    phase: ProfileConfigurationPhase::PendingApply,
                    error: None,
                },
                Ok(true) => ProfileConfigurationUpdateReport {
                    phase: ProfileConfigurationPhase::Applied,
                    error: None,
                },
                Err(error) => ProfileConfigurationUpdateReport {
                    phase: ProfileConfigurationPhase::PendingApply,
                    error: Some(error),
                },
            };
            Ok((value, application))
        })
        .await
        .map_err(|error| UserError::message(format!("configuration operation failed: {error}")))?
    }

    /// The one path every desktop platform switches its capture layers
    /// through; see [`switch_capture_layers`].
    pub async fn apply_capture_layers(&self, target: CaptureLayers) -> Result<(), UserError> {
        let mut host = self.begin_host_transition().await?;
        let runtime = self.desktop_runtime().await?;
        if target.any() {
            // Held before Core or capture changes so a switch never opens an
            // App Nap window.
            host.begin_background_activity(H::begin_activity);
        } else {
            self.cancel_rule_download();
        }
        let switched = switch_capture_layers(
            &runtime,
            target,
            |layers| self.runtime_spec(layers),
            |spec| self.start_runtime(&runtime, spec),
        )
        .await;
        match switched {
            // The Core that carries TUN now dialed before it opened.
            Ok(LayerSwitch::Reloaded) if target.tun => {
                self.renew_unprotected_dials(&runtime).await;
            }
            // A new Core has no such connection; those of the Core before
            // it are gone with it.
            Ok(LayerSwitch::Started) if target.tun => drop(self.host.take_unprotected_dials()),
            _ => {}
        }
        if !self.capture_active() {
            host.end_background_activity();
        }
        if switched.is_ok() {
            self.set_tun_interruption(None);
        }
        crate::events::notify_native_state_changed();
        switched.map(drop)
    }

    /// Ends the Core connections dialed without egress protection, so they
    /// dial again protected. The TUN that just opened would capture them: on
    /// macOS one left unbound while the tunnel was closed (XNU routes it by
    /// destination), on Linux one the service could not mark.
    async fn renew_unprotected_dials(&self, runtime: &Arc<Runtime>) {
        if !self.host.take_unprotected_dials() {
            return;
        }
        if let Err(error) = runtime.cutover_core_sessions().await {
            log::warn!(target: "network", "renew unprotected Core connections after enabling TUN: {error}");
        }
    }

    /// Whether the Runtime holds a capture layer.
    fn capture_active(&self) -> bool {
        self.domain_status().is_some_and(|status| {
            !matches!(
                status.runtime.state,
                RuntimeState::Created | RuntimeState::Preparing | RuntimeState::Stopped
            ) && spec_capture_layers(&status.spec).any()
        })
    }

    /// The rule-set contents or the GEODATA the active profile's rules read
    /// changed. A running Core that runs the profile's source as it is now
    /// takes its rules compiled again and routes by them at once: only the
    /// connections they route somewhere else end. Any other Core takes the
    /// profile whole, as [`Self::apply_active_profile`] has it: one still
    /// waiting for rule sets takes it at its start, and one that runs
    /// another version of the source has no place for these rules alone.
    /// Returns `false` when no Runtime is running.
    pub async fn apply_rule_data(&self) -> Result<bool, UserError> {
        self.apply_rules(None).await
    }

    /// The active profile's rules were written over the revision `from` of
    /// its source: one added, changed, removed or moved, and nothing else.
    /// A running Core that ran `from` takes the rules as they are now, as
    /// [`Self::apply_rule_data`] has it, and runs the source as it was
    /// written from then on; any other Core takes the profile whole. The
    /// caller holds the user transition since that write. Returns `false`
    /// when no Runtime is running.
    pub(crate) async fn apply_rules_written(&self, from: &str) -> Result<bool, UserError> {
        self.apply_rules(Some(from)).await
    }

    /// Compiles the active profile's rules as they are now and gives them
    /// to the running Core, which must run the source they belong to: the
    /// one that was `written_from` before the rules were written, the one
    /// as it is now otherwise.
    async fn apply_rules(&self, written_from: Option<&str>) -> Result<bool, UserError> {
        let mut host = self.begin_host_transition().await?;
        let running = self
            .existing_desktop_runtime()
            .filter(|runtime| runtime.status().state == RuntimeState::Running);
        let prepared = self.prepared_configuration.get().ok();
        let current = match (&running, &prepared) {
            (Some(_), Some(prepared)) => (self.configuration)().await?.filter(|snapshot| {
                let revision = written_from.unwrap_or(&snapshot.source_revision);
                !snapshot.awaiting_rule_sets && prepared.runs(&snapshot.profile.id, revision)
            }),
            _ => None,
        };
        let (Some(runtime), Some(prepared), Some(snapshot)) = (running, prepared, current) else {
            return self.apply_active_profile_locked(&mut host).await;
        };
        let written = snapshot.source_revision.clone();
        let geodata = snapshot.geodata;
        // The Core's traffic shares this runtime's workers.
        let rules = crate::async_runtime::spawn_blocking(move || {
            Arc::new(egrio_core::RuleEngine::compile(&snapshot.profile))
        })
        .await
        .map_err(|error| format!("compile the rules: {error}"))?;
        let report = runtime
            .configure(
                egrio_runtime::RuntimeConfigurationChange::Policy(
                    egrio_core::CorePolicyUpdate::Rules(rules),
                ),
                || Ok(()),
            )
            .await;
        match report.phase {
            phase if phase.is_applied() => {
                if let Some(from) = written_from {
                    prepared.source_written(from, written);
                }
                *prepared.geodata.lock().expect("GEODATA use") = geodata;
                crate::events::notify_native_state_changed();
                Ok(true)
            }
            // It stopped on its own meanwhile; its next start reads the
            // profile.
            egrio_runtime::ConfigurationPhase::SavedStopped => Ok(false),
            phase => Err(UserError::message(report.error.unwrap_or_else(|| {
                format!("the running Core did not take the rules: {phase:?}")
            }))),
        }
    }

    /// The profile's source went on from the revision `from` by a write the
    /// running Core does not need the profile again for: a network switch it
    /// took live, an order it does not dial by. A Core that ran `from` runs
    /// the source as it is now. The caller holds the user transition since
    /// that write.
    pub(crate) async fn source_written_in_place(&self, profile_id: &str, from: &str) {
        let Ok(prepared) = self.prepared_configuration.get() else {
            return;
        };
        if prepared.profile_id != profile_id {
            return;
        }
        // Without it the Core takes the whole profile for its next rule
        // data.
        let pid = profile_id.to_owned();
        if let Ok(Ok(written)) = crate::async_runtime::spawn_blocking(move || {
            crate::profile_store::ProfileStore::open().and_then(|store| store.source_revision(&pid))
        })
        .await
        {
            self.rule_download_source_written(profile_id, from, &written);
            prepared.source_written(from, written);
        }
    }

    /// Brings the active profile, as it is now, to the running Runtime on
    /// the capture layers it has. Returns `false` when no Runtime is
    /// running.
    ///
    /// The running Core takes the profile in place where it can (see
    /// [`CoreStart::in_place`]): the capture layers stay up throughout, so
    /// nothing that connects meanwhile leaves the machine outside them.
    /// Otherwise the Runtime stops and starts again with it; so does one
    /// with a configuration operation left unconfirmed, which only a stop
    /// settles.
    pub async fn apply_active_profile(&self) -> Result<bool, UserError> {
        let mut host = self.begin_host_transition().await?;
        self.apply_active_profile_locked(&mut host).await
    }

    async fn apply_active_profile_locked(
        &self,
        host: &mut HostTransition<H::Activity>,
    ) -> Result<bool, UserError> {
        let Some(runtime) = self.existing_desktop_runtime() else {
            return Ok(false);
        };
        if runtime.status().state == RuntimeState::Preparing {
            // Nothing is captured yet: the waiting start takes the profile
            // as it is now.
            host.begin_background_activity(H::begin_activity);
            let started = self.start_runtime(&runtime, runtime.spec()).await;
            if !self.capture_active() {
                host.end_background_activity();
            }
            crate::events::notify_native_state_changed();
            return started.map(|_| true);
        }
        if !runtime_core_update_available(&runtime)? {
            return Ok(false);
        }
        let spec = runtime.spec();
        // Resolve and fetch required source dependencies while the existing
        // network is still usable. A preparation failure does not stop it.
        let start = self.core_start_spec(spec.clone()).await?;
        let in_place = start
            .in_place()
            .filter(|_| !runtime.configuration_unsettled());
        if let Some(prepared) = in_place {
            let replaced = self.replace_profile(&runtime, &start.spec, prepared).await;
            crate::events::notify_native_state_changed();
            return replaced.map(|()| true).map_err(UserError::message);
        }
        self.stop_user_runtime_locked(host).await?;
        if spec_capture_layers(&spec).any() {
            host.begin_background_activity(H::begin_activity);
        }
        let started = self.begin_core_start(&runtime, start).await;
        crate::events::notify_native_state_changed();
        match started {
            Ok(_) => Ok(true),
            Err(error) => {
                let cleanup = self.stop_user_runtime_locked(host).await;
                Err(UserError::message(match cleanup {
                    Ok(()) => format!("{error}; the requested configuration is stopped"),
                    Err(recovery) => format!("{error}; network recovery is incomplete: {recovery}"),
                }))
            }
        }
    }

    /// Gives the running Core the profile `prepared` read: the Core and the
    /// capture layers stay, every connection the profile before it made
    /// ends, and what connects next is captured as before and routed by
    /// this one.
    ///
    /// A destination leaves the TUN only while a profile that keeps it
    /// outside serves, and a fake IP is refused outside the TUN for as long
    /// as a profile that hands it out serves. So the TUN first drops the
    /// exclusions the new profile does not have and takes its fake-IP pool
    /// beside the one in force, the Core then takes the profile, and the
    /// TUN last adds the exclusions the profile before it did not have and
    /// lets the pool before it go, which is `target`. The listener then
    /// moves to the address this profile names, when that is another.
    ///
    /// A profile the capture at `target` cannot hold (its pool or what it
    /// keeps outside collides with the TUN's own addresses or with each
    /// other) is refused before the TUN changes, so the profile that goes
    /// on serving keeps its own exclusions and its own pool.
    async fn replace_profile(
        &self,
        runtime: &Arc<Runtime>,
        target: &RuntimeSpec,
        prepared: Arc<PreparedProfile>,
    ) -> Result<(), String> {
        let current = runtime.spec();
        let wanted = spec_route_exclusions(target);
        let shared = spec_route_exclusions(&current)
            .iter()
            .filter(|prefix| wanted.contains(prefix))
            .copied()
            .collect();
        let pool = spec_fake_ip_prefixes(target);
        let mut pools = spec_fake_ip_prefixes(&current).to_vec();
        for prefix in pool {
            if !pools.contains(prefix) {
                pools.push(*prefix);
            }
        }
        let profile = prepared.take_profile()?;
        runtime.validate_tunnel_prefixes(target, &profile.dns)?;
        reload_tunnel_prefixes(runtime, shared, pools).await?;
        let egress = prepared.egress();
        let applied = runtime.apply_core_with(move || Ok((profile, egress))).await;
        if !matches!(applied, Ok(true)) {
            let _ = reload_tunnel_prefixes(
                runtime,
                spec_route_exclusions(&current).to_vec(),
                spec_fake_ip_prefixes(&current).to_vec(),
            )
            .await;
            return match applied {
                Err(error) => Err(error),
                Ok(false) => Err("the Core stopped before it took the profile".into()),
                Ok(true) => unreachable!(),
            };
        }
        self.prepared_configuration.set(Some(prepared))?;
        reload_tunnel_prefixes(runtime, wanted.to_vec(), pool.to_vec()).await?;
        move_listener(runtime, target).await
    }

    /// Closes all user connections and OS flows before restoring capture resources.
    pub async fn stop_user_runtime(&self) -> Result<(), String> {
        self.supersede_tun_recovery();
        let mut host = self.lifecycle.lock().await;
        self.stop_user_runtime_locked(&mut host).await
    }

    async fn stop_user_runtime_locked(
        &self,
        host: &mut HostTransition<H::Activity>,
    ) -> Result<(), String> {
        self.cancel_rule_download();
        let runtime = self.existing_desktop_runtime();
        let stopped = if let Some(runtime) = runtime.as_ref() {
            let quiesced = runtime.quiesce_core().await;
            match runtime.stop().await {
                Ok(report) => quiesced.map_err(|message| RuntimeStopError::Cleanup {
                    message: format!("Core was closed but its connection drain was not verified: {message}"),
                    capabilities_restored: report.restored,
                }),
                Err(error) => Err(match quiesced {
                    Ok(()) => error,
                    Err(message) => RuntimeStopError::Cleanup {
                        message: format!("Core connection drain failed: {message}; Runtime cleanup failed: {error}"),
                        capabilities_restored: error.capabilities_restored(),
                    },
                }),
            }
        } else {
            Ok(())
        };
        // The Runtime restores what it can behind the closed Core, so a stop
        // that failed leaves the network up and TUN mode carrying nothing
        // while its switch stays on. The interruption says so until a stop
        // goes through.
        match &stopped {
            Ok(()) => self.set_tun_interruption(None),
            Err(error) if self.capture_layers().tun => {
                self.set_tun_interruption(Some(UserError::message(error.to_string())));
            }
            Err(_) => {}
        }
        // The activity protects live OS resources; verified-restored
        // capabilities release it even when checkpoint cleanup failed.
        if stopped
            .as_ref()
            .map_or_else(RuntimeStopError::capabilities_restored, |_| true)
            || !self.capture_active()
        {
            host.end_background_activity();
        }
        crate::events::notify_native_state_changed();
        stopped.map_err(|error| error.to_string())?;
        if runtime.is_none()
            && !self
                .checkpoints
                .list_unresolved()
                .await
                .map_err(|error| error.to_string())?
                .is_empty()
        {
            return Err(
                "Core is stopped but unresolved Runtime checkpoints still require recovery".into(),
            );
        }
        Ok(())
    }

    /// Restores what a previous process left changed in the OS: the
    /// checkpoints of a session that did not end by a quit. It reads no
    /// configuration, so the network is restored before anything reads or
    /// fetches one, and it starts no capture. Once a call has restored
    /// them, later calls do nothing. A restore that fails leaves its
    /// checkpoints for the next call: the launch goes on without it, and no
    /// Runtime is created until one succeeds, so every switch of a capture
    /// layer tries again first.
    pub async fn recover(&self) -> Result<(), String> {
        let mut recovered = self.recovered.lock().await;
        if *recovered {
            return Ok(());
        }
        let unresolved = self
            .checkpoints
            .list_unresolved()
            .await
            .map_err(|error| error.to_string())?;
        if !unresolved.is_empty() {
            if unresolved.iter().any(|stored| {
                egrio_sdk::privileged_service::checkpoint_uses_remote_ports(&stored.checkpoint)
            }) {
                let _ = crate::tun_environment::ensure_for_recovery().await;
            }
            if let Err(error) = self.host.recover_unresolved().await {
                log::error!(target: "network", "previous session restore failed: {error}");
                return Err(error);
            }
            let quarantined = self
                .file_checkpoints
                .as_ref()
                .map_or_else(Vec::new, FileCheckpointStore::take_quarantined_paths);
            for path in &quarantined {
                log::error!(
                    target: "network",
                    "a Runtime checkpoint used an unsupported capability schema, so the session \
                     it recorded is not restored; it was set aside as {}",
                    path.display()
                );
            }
            let count = unresolved.len().saturating_sub(quarantined.len());
            if count > 0 {
                let noun = if count == 1 {
                    "checkpoint"
                } else {
                    "checkpoints"
                };
                log::info!(target: "network", "previous session restored ({count} {noun})");
            }
        }
        *recovered = true;
        Ok(())
    }

    /// [`Self::recover`] as the first step of an operation, whose failure
    /// then says which step it was.
    async fn recover_first(&self) -> Result<(), String> {
        self.recover()
            .await
            .map_err(|error| format!("restore the previous session's network: {error}"))
    }

    /// Stops the Runtime for application exit and closes admission, so no
    /// later transition can start capture again.
    pub async fn shutdown(&self) -> Result<(), String> {
        let mut host = self.lifecycle.shutdown().await;
        self.supersede_tun_recovery();
        self.cancel_rule_download();
        self.recover_first().await?;
        let stopped = match self.existing_desktop_runtime() {
            Some(runtime)
                if !matches!(
                    runtime.status().state,
                    RuntimeState::Created | RuntimeState::Stopped
                ) =>
            {
                runtime
                    .stop()
                    .await
                    .map(drop)
                    .map_err(|error| error.to_string())
            }
            _ => Ok(()),
        };
        // A failed restore keeps the activity for the retry to release.
        if stopped.is_ok() {
            host.end_background_activity();
        }
        stopped
    }
}

fn spec_capture_layers(spec: &RuntimeSpec) -> CaptureLayers {
    CaptureLayers {
        system_proxy: spec.platform.system_proxy.is_some(),
        tun: spec.platform.packet_capture.is_some(),
    }
}

/// What switching the capture layers did to the Runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LayerSwitch {
    Unchanged,
    Started,
    /// The running Core generation now carries the target layers.
    Reloaded,
    /// The layers turn on once the profile's rule sets are downloaded.
    Preparing,
    Stopped,
}

/// Starts, reloads or stops `runtime` so its committed spec carries exactly
/// `target`; `start` starts a Runtime that is not running on a spec. A
/// running Runtime reloads: the Core generation, listener, DNS
/// cache, fake-IP pool and the unchanged layer's OS resources stay, and the
/// Runtime compensates a failed reload back to the committed layers. A
/// Degraded Runtime is first brought back to a committed state.
async fn switch_capture_layers<Start, Started>(
    runtime: &Arc<Runtime>,
    target: CaptureLayers,
    spec_for: impl Fn(CaptureLayers) -> Result<RuntimeSpec, String>,
    start: Start,
) -> Result<LayerSwitch, UserError>
where
    Start: FnOnce(RuntimeSpec) -> Started,
    Started: Future<Output = Result<LayerSwitch, UserError>>,
{
    let recovered = runtime.status().state == RuntimeState::Degraded;
    if recovered {
        recover_degraded_runtime(runtime, &spec_for).await?;
    }
    match runtime.status().state {
        RuntimeState::Preparing if !target.any() => {
            runtime.stop().await.map_err(|error| error.to_string())?;
            Ok(LayerSwitch::Stopped)
        }
        RuntimeState::Created | RuntimeState::Stopped if !target.any() => Ok(if recovered {
            LayerSwitch::Stopped
        } else {
            LayerSwitch::Unchanged
        }),
        RuntimeState::Created | RuntimeState::Stopped | RuntimeState::Preparing => {
            start(spec_for(target)?).await
        }
        RuntimeState::Running if !target.any() => {
            runtime.stop().await.map_err(|error| error.to_string())?;
            Ok(LayerSwitch::Stopped)
        }
        RuntimeState::Running => {
            let current = runtime.spec();
            if spec_capture_layers(&current) == target {
                return Ok(if recovered {
                    LayerSwitch::Reloaded
                } else {
                    LayerSwitch::Unchanged
                });
            }
            let next = runtime_spec_retaining_core_listener(spec_for(target)?, &current);
            runtime
                .reload(next)
                .await
                .map_err(|error| error.to_string())?;
            Ok(LayerSwitch::Reloaded)
        }
        state => Err(UserError::message(format!(
            "capture layers cannot change while the Runtime is {state:?}"
        ))),
    }
}

/// `spec` with the profile's listener, the destinations its TUN mode keeps
/// outside the tunnel in the profile's traffic mode and its fake-IP pool.
fn runtime_spec_with_profile(
    mut spec: RuntimeSpec,
    snapshot: Option<&crate::configuration::EffectiveConfigSnapshot>,
) -> Result<RuntimeSpec, UserError> {
    if let Some(core) = spec.core.as_mut() {
        core.listen_addr = snapshot
            .map(|snapshot| snapshot.network.listen_addr())
            .transpose()?;
    }
    let excluded = snapshot
        .map(|snapshot| route_exclusions(&snapshot.network, snapshot.profile.traffic_policy_mode))
        .unwrap_or_default();
    let spec = with_route_exclusions(spec, excluded);
    Ok(match snapshot {
        Some(snapshot) => with_fake_ip_prefixes(
            spec,
            IpPrefix::fake_ip_pool(snapshot.profile.dns.fake_ip_range),
        ),
        None => spec,
    })
}

/// The destinations TUN mode leaves to the system routes: the profile's
/// `tun.route-exclude-address`, except in global mode, where every
/// connection goes through the Core.
fn route_exclusions(
    network: &crate::profile_network_settings::ProfileNetworkConfig,
    mode: TrafficPolicyMode,
) -> Vec<IpPrefix> {
    if mode == TrafficPolicyMode::Global {
        return Vec::new();
    }
    network.tun.route_exclude_address.clone()
}

/// Puts `excluded` on the capability that installs the default route, a
/// separate Route capability or a capture that routes itself, and lets the
/// kill switch through to the same destinations.
fn with_route_exclusions(mut spec: RuntimeSpec, excluded: Vec<IpPrefix>) -> RuntimeSpec {
    let platform = &mut spec.platform;
    if let Some(route) = platform.route.as_mut().filter(|route| route.default_route) {
        if let Some(firewall) = platform.firewall.as_mut() {
            firewall.excluded_prefixes = excluded.clone();
        }
        route.excluded_prefixes = excluded;
    } else if let Some(capture) = platform
        .packet_capture
        .as_mut()
        .filter(|capture| capture.install_default_route)
    {
        capture.excluded_prefixes = excluded;
    }
    spec
}

/// The destinations `spec` keeps outside the TUN: what
/// [`with_route_exclusions`] put there.
fn spec_route_exclusions(spec: &RuntimeSpec) -> &[IpPrefix] {
    let platform = &spec.platform;
    if let Some(route) = platform.route.as_ref().filter(|route| route.default_route) {
        &route.excluded_prefixes
    } else if let Some(capture) = platform
        .packet_capture
        .as_ref()
        .filter(|capture| capture.install_default_route)
    {
        &capture.excluded_prefixes
    } else {
        &[]
    }
}

/// Reloads a running Runtime to keep `excluded` outside its TUN and
/// `fake_ip` inside it, when it does not already.
async fn reload_tunnel_prefixes(
    runtime: &Arc<Runtime>,
    excluded: Vec<IpPrefix>,
    fake_ip: Vec<IpPrefix>,
) -> Result<(), String> {
    let current = runtime.spec();
    let next = with_fake_ip_prefixes(with_route_exclusions(current.clone(), excluded), fake_ip);
    if next == current {
        return Ok(());
    }
    runtime.reload(next).await.map(drop).map_err(|error| {
        format!("update what the TUN keeps outside and the fake-IP pool it keeps inside: {error}")
    })
}

/// Has a running Runtime's listener serve the address `target` names, when
/// it is asked for another: the listener moves, and the Core with what it
/// captures stays.
async fn move_listener(runtime: &Arc<Runtime>, target: &RuntimeSpec) -> Result<(), String> {
    let listener = |spec: &RuntimeSpec| spec.core.as_ref().and_then(|core| core.listen_addr);
    let Some(wanted) = listener(target).filter(|wanted| listener(&runtime.spec()) != Some(*wanted))
    else {
        return Ok(());
    };
    let moved = runtime
        .configure(
            egrio_runtime::RuntimeConfigurationChange::Listener(wanted),
            || Ok(()),
        )
        .await;
    if moved.phase.is_applied() {
        return Ok(());
    }
    Err(format!(
        "move the listener to {wanted}: {}",
        moved.error.as_deref().unwrap_or("the Runtime stopped")
    ))
}

/// Keeps `prefixes`, a fake-IP pool with its IPv6 projection, addresses only
/// the Core answers, inside the tunnel: the kill switch does where there is
/// one, else the capture itself (macOS rejects them on the physical
/// interfaces).
fn with_fake_ip_prefixes(mut spec: RuntimeSpec, prefixes: Vec<IpPrefix>) -> RuntimeSpec {
    if let Some(firewall) = spec.platform.firewall.as_mut() {
        firewall.fake_ip_prefixes = prefixes;
    } else if let Some(capture) = spec.platform.packet_capture.as_mut() {
        capture.fake_ip_prefixes = prefixes;
    }
    spec
}

/// The fake-IP prefixes `spec` keeps inside the tunnel: what
/// [`with_fake_ip_prefixes`] put there.
fn spec_fake_ip_prefixes(spec: &RuntimeSpec) -> &[IpPrefix] {
    let platform = &spec.platform;
    if let Some(firewall) = platform.firewall.as_ref() {
        &firewall.fake_ip_prefixes
    } else if let Some(capture) = platform.packet_capture.as_ref() {
        &capture.fake_ip_prefixes
    } else {
        &[]
    }
}

/// Brings a Degraded Runtime back to a committed state. After a lost
/// platform session it recovers in place: a reload to its layers without TUN
/// restores what lived in that session and keeps the system proxy and the
/// Core. Any other degradation no longer matches its spec and is stopped. A
/// failed in-place recovery keeps the Runtime degraded for the next attempt.
async fn recover_degraded_runtime(
    runtime: &Arc<Runtime>,
    spec_for: &impl Fn(CaptureLayers) -> Result<RuntimeSpec, String>,
) -> Result<(), String> {
    let current = runtime.spec();
    let kept = spec_capture_layers(&current).with(CaptureLayer::Tun, false);
    let kept_spec = runtime_spec_retaining_core_listener(spec_for(kept)?, &current);
    match runtime.reload(kept_spec).await {
        Ok(_) => Ok(()),
        Err(RuntimeReloadError::UnsupportedSpec(_)) => runtime
            .stop()
            .await
            .map(drop)
            .map_err(|error| format!("recover the degraded Runtime: {error}")),
        Err(error) => Err(format!("recover the degraded Runtime: {error}")),
    }
}

fn runtime_spec_retaining_core_listener(
    mut next: RuntimeSpec,
    current: &RuntimeSpec,
) -> RuntimeSpec {
    // Layer changes retain the running Core. Listener changes need stop/start.
    if next.core.is_some() && current.core.is_some() {
        next.core = current.core.clone();
    }
    next
}

/// The system-proxy layer: HTTP and HTTPS point at the Core listener.
fn core_listener_system_proxy_spec() -> SystemProxySpec {
    SystemProxySpec {
        http_proxy: Some(SystemProxyEndpoint::CoreListener),
        https_proxy: Some(SystemProxyEndpoint::CoreListener),
        bypass: egrio_platform::DEFAULT_SYSTEM_PROXY_BYPASS_DOMAINS
            .iter()
            .map(|domain| (*domain).into())
            .collect(),
    }
}

fn runtime_core_update_available(runtime: &Runtime) -> Result<bool, String> {
    let state = runtime.status().state;
    let core_state = runtime.core_status().state;
    if matches!(state, RuntimeState::Created | RuntimeState::Stopped)
        && core_state == egrio_core::NativeCoreState::Stopped
        && runtime.domain_status().core.is_none()
    {
        return Ok(false);
    }
    if state != RuntimeState::Running || core_state != egrio_core::NativeCoreState::Running {
        return Err(format!(
            "Core update requires a healthy running Runtime (runtime={state:?}, core={core_state:?})"
        ));
    }
    Ok(true)
}

impl<H: DesktopHost> Clone for DesktopRuntime<H> {
    fn clone(&self) -> Self {
        Self {
            host: self.host.clone(),
            lifecycle: self.lifecycle.clone(),
            runtime: self.runtime.clone(),
            checkpoints: self.checkpoints.clone(),
            file_checkpoints: self.file_checkpoints.clone(),
            recovered: self.recovered.clone(),
            user_transition: self.user_transition.clone(),
            configuration_admission: self.configuration_admission.clone(),
            configuration: self.configuration.clone(),
            rule_sets: self.rule_sets.clone(),
            rule_download: self.rule_download.clone(),
            prepared_configuration: self.prepared_configuration.clone(),
            tun_interruption: self.tun_interruption.clone(),
            capture_requests: self.capture_requests.clone(),
        }
    }
}

impl<H: DesktopHost> fmt::Debug for DesktopRuntime<H> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DesktopRuntime")
            .finish_non_exhaustive()
    }
}
