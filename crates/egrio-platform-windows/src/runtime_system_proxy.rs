use std::collections::VecDeque;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use egrio_platform::{
    snapshot_setting_value as setting_value, SystemProxyApplyReport, SystemProxyBackendKind,
    SystemProxyConfig, SystemProxyDriver, SystemProxyRestoreReport, SystemProxySession,
    SystemProxySnapshot,
};
use tokio::sync::mpsc;

const CHECKPOINT_SCHEMA_VERSION: u16 = 3;
const DEFAULT_WATCH_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_FLAP_WINDOW: Duration = Duration::from_secs(10);
const DEFAULT_FLAP_LIMIT: usize = 3;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WindowsSystemProxyGuardEvent {
    Reasserted { attempt: usize },
    Yielded { reason: String },
}

trait Backend: Send + Sync + fmt::Debug + 'static {
    fn status(&self) -> Result<SystemProxySnapshot, String>;
    fn apply(
        &self,
        config: &SystemProxyConfig,
        baseline: &SystemProxySnapshot,
    ) -> Result<SystemProxyApplyReport, String>;
    fn restore(&self, snapshot: &SystemProxySnapshot) -> Result<SystemProxyRestoreReport, String>;
    fn reassert(&self, config: &SystemProxyConfig) -> Result<(), String>;
}

#[derive(Debug)]
struct NativeBackend;

impl Backend for NativeBackend {
    fn status(&self) -> Result<SystemProxySnapshot, String> {
        super::system_proxy_status()
    }

    fn apply(
        &self,
        config: &SystemProxyConfig,
        baseline: &SystemProxySnapshot,
    ) -> Result<SystemProxyApplyReport, String> {
        super::system_proxy::apply_system_proxy(config, baseline)
    }

    fn restore(&self, snapshot: &SystemProxySnapshot) -> Result<SystemProxyRestoreReport, String> {
        super::system_proxy::restore_system_proxy(snapshot)
    }

    fn reassert(&self, config: &SystemProxyConfig) -> Result<(), String> {
        super::system_proxy::reassert_system_proxy(config)
    }
}

pub(crate) trait WatchStop: Send + Sync + fmt::Debug {
    fn signal(&self);
}

pub(crate) trait WatchDriver: Send + fmt::Debug {
    fn wait_for_change(&mut self, timeout: Duration) -> Result<WatchOutcome, String>;
}

trait WatchFactory: Send + Sync + fmt::Debug + 'static {
    fn open(&self) -> Result<OpenedWatch, String>;
}

// Constructed by the native (windows) driver and the scripted test driver;
// cross-compiled host builds only see the trait signature.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WatchOutcome {
    Changed,
    Stopped,
    TimedOut,
}

struct OpenedWatch {
    driver: Box<dyn WatchDriver>,
    stop: Arc<dyn WatchStop>,
}

impl fmt::Debug for OpenedWatch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpenedWatch")
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct NativeWatchFactory;

#[cfg(windows)]
impl WatchFactory for NativeWatchFactory {
    fn open(&self) -> Result<OpenedWatch, String> {
        let watcher = crate::system_proxy_watch::WindowsSystemProxyChangeWatcher::open()?;
        let stop = Arc::new(watcher.stop_handle());
        Ok(OpenedWatch {
            driver: Box::new(watcher),
            stop,
        })
    }
}

#[cfg(not(windows))]
impl WatchFactory for NativeWatchFactory {
    fn open(&self) -> Result<OpenedWatch, String> {
        Err("Windows system proxy watcher is only available on Windows".into())
    }
}

struct LiveWatch {
    stop: Arc<dyn WatchStop>,
    thread: JoinHandle<()>,
}

impl fmt::Debug for LiveWatch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("LiveWatch").finish_non_exhaustive()
    }
}

struct WindowsProxyDriver {
    backend: Arc<dyn Backend>,
    watches: Arc<dyn WatchFactory>,
    events: Option<mpsc::UnboundedSender<WindowsSystemProxyGuardEvent>>,
    watch: Mutex<Option<LiveWatch>>,
    watch_timeout: Duration,
    flap_window: Duration,
    flap_limit: usize,
}

impl fmt::Debug for WindowsProxyDriver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WindowsProxyDriver")
            .field(
                "watch_active",
                &self.watch.lock().ok().is_some_and(|watch| watch.is_some()),
            )
            .finish_non_exhaustive()
    }
}

impl Drop for WindowsProxyDriver {
    fn drop(&mut self) {
        if let Some(live) = self.watch.get_mut().ok().and_then(Option::take) {
            live.stop.signal();
            let _ = live.thread.join();
        }
    }
}

impl WindowsProxyDriver {
    fn stop_watch(&self) -> Result<(), String> {
        let live = self
            .watch
            .lock()
            .map_err(|_| "Windows system proxy adapter state mutex poisoned".to_string())?
            .take();
        let Some(live) = live else {
            return Ok(());
        };
        live.stop.signal();
        live.thread
            .join()
            .map_err(|_| "Windows system proxy watch thread panicked".to_string())
    }

    fn start_watch(&self, expected: SystemProxyConfig) -> Result<(), String> {
        let opened = self.watches.open()?;
        let stop = opened.stop.clone();
        let backend = Arc::clone(&self.backend);
        let events = self.events.clone();
        let watch_timeout = self.watch_timeout;
        let flap_window = self.flap_window;
        let flap_limit = self.flap_limit;
        let thread = std::thread::Builder::new()
            .name("egrio-system-proxy-watch".into())
            .spawn(move || {
                run_watch_loop(
                    opened.driver,
                    backend,
                    expected,
                    events,
                    watch_timeout,
                    flap_window,
                    flap_limit,
                );
            })
            .map_err(|error| format!("failed to spawn Windows system proxy watch: {error}"))?;

        let mut slot = self
            .watch
            .lock()
            .map_err(|_| "Windows system proxy adapter state mutex poisoned".to_string())?;
        if slot.is_some() {
            drop(slot);
            stop.signal();
            let _ = thread.join();
            return Err("Windows system proxy watch is already active".into());
        }
        *slot = Some(LiveWatch { stop, thread });
        Ok(())
    }
}

impl SystemProxyDriver for WindowsProxyDriver {
    fn schema_version(&self) -> u16 {
        CHECKPOINT_SCHEMA_VERSION
    }

    fn validate_snapshot(&self, snapshot: &SystemProxySnapshot) -> Result<(), String> {
        if snapshot.backend != SystemProxyBackendKind::WindowsWinInet {
            Err("Windows system proxy checkpoint contains a foreign backend baseline".into())
        } else {
            Ok(())
        }
    }

    fn before_mutate(&self) -> Result<(), String> {
        self.stop_watch()
    }

    fn after_expected_change(&self, expected: Option<&SystemProxyConfig>) -> Result<(), String> {
        match expected {
            Some(config) => self.start_watch(config.clone()),
            None => Ok(()),
        }
    }

    fn status(&self) -> Result<SystemProxySnapshot, String> {
        self.backend.status()
    }

    fn apply(
        &self,
        config: &SystemProxyConfig,
        baseline: &SystemProxySnapshot,
    ) -> Result<SystemProxyApplyReport, String> {
        self.backend.apply(config, baseline)
    }

    fn snapshots_have_same_complete_settings(
        &self,
        left: &SystemProxySnapshot,
        right: &SystemProxySnapshot,
    ) -> bool {
        left.backend == right.backend && left.settings == right.settings
    }

    fn snapshot_matches_config(
        &self,
        snapshot: &SystemProxySnapshot,
        config: &SystemProxyConfig,
    ) -> bool {
        snapshot_matches_listener(snapshot, &config.proxy_server)
    }

    fn restore_live(
        &self,
        live: &SystemProxySnapshot,
        baseline: &SystemProxySnapshot,
        owned_targets: &[SystemProxyConfig],
        allow_partial: bool,
    ) -> Result<bool, String> {
        let owned = snapshot_matches_any_listener(live, owned_targets)
            || (allow_partial && !snapshots_have_same_effective_settings(live, baseline));
        if !owned || self.snapshots_have_same_complete_settings(live, baseline) {
            return Ok(false);
        }
        let report = self.backend.restore(baseline)?;
        if !report.restored {
            return Err(
                "Windows system proxy backend did not restore the checkpoint baseline".into(),
            );
        }
        Ok(true)
    }

    fn verify_restored(
        &self,
        final_snapshot: &SystemProxySnapshot,
        baseline: &SystemProxySnapshot,
        owned_targets: &[SystemProxyConfig],
        allow_partial: bool,
        changed: bool,
        already_baseline: bool,
    ) -> bool {
        if changed || already_baseline || allow_partial {
            snapshots_have_same_effective_settings(final_snapshot, baseline)
        } else {
            !snapshot_matches_any_listener(final_snapshot, owned_targets)
        }
    }
}

/// The system-proxy layer: the user's WinINET proxy, re-asserted while a
/// watch sees another program change it. `events` hears what that guard did.
#[must_use]
pub fn system_proxy_session(
    events: Option<mpsc::UnboundedSender<WindowsSystemProxyGuardEvent>>,
) -> SystemProxySession {
    SystemProxySession::new(Arc::new(WindowsProxyDriver {
        backend: Arc::new(NativeBackend),
        watches: Arc::new(NativeWatchFactory),
        events,
        watch: Mutex::new(None),
        watch_timeout: DEFAULT_WATCH_TIMEOUT,
        flap_window: DEFAULT_FLAP_WINDOW,
        flap_limit: DEFAULT_FLAP_LIMIT,
    }))
}

fn snapshot_matches_any_listener(
    snapshot: &SystemProxySnapshot,
    owned_targets: &[SystemProxyConfig],
) -> bool {
    owned_targets
        .iter()
        .any(|expected| snapshot_matches_listener(snapshot, &expected.proxy_server))
}

fn snapshot_matches_listener(snapshot: &SystemProxySnapshot, expected: &str) -> bool {
    if snapshot.backend != SystemProxyBackendKind::WindowsWinInet
        || setting_value(snapshot, "ProxyEnable") != Some("1")
    {
        return false;
    }
    let endpoints =
        proxy_server_endpoints(setting_value(snapshot, "ProxyServer").unwrap_or_default());
    !endpoints.is_empty()
        && endpoints
            .iter()
            .all(|endpoint| *endpoint == expected && endpoint_is_loopback(endpoint))
}

/// Compares two WinINET snapshots by *effective* proxy state, not raw
/// setting bytes. The per-connection options API cannot delete the inert
/// registry text behind a disabled source: restoring a baseline whose
/// `ProxyServer` was absent leaves the previously applied listener string
/// in the registry next to `ProxyEnable=0`, exactly like the Windows
/// Settings UI keeps the manual-proxy fields populated after the toggle
/// goes off. Values are therefore only compared for the sources that are
/// actually on in either snapshot.
fn snapshots_have_same_effective_settings(
    left: &SystemProxySnapshot,
    right: &SystemProxySnapshot,
) -> bool {
    if left.backend != right.backend {
        return false;
    }
    let enabled = |snapshot| setting_value(snapshot, "ProxyEnable") == Some("1");
    let auto_detect = |snapshot| setting_value(snapshot, "AutoDetect") == Some("1");
    let pac = |snapshot| {
        (setting_value(snapshot, "AutoConfigUrlEnabled") == Some("1"))
            .then(|| setting_value(snapshot, "AutoConfigURL"))
            .flatten()
            .filter(|url| !url.is_empty())
    };

    if enabled(left) != enabled(right)
        || auto_detect(left) != auto_detect(right)
        || pac(left) != pac(right)
    {
        return false;
    }
    if enabled(left)
        && (setting_value(left, "ProxyServer") != setting_value(right, "ProxyServer")
            || setting_value(left, "ProxyOverride") != setting_value(right, "ProxyOverride"))
    {
        return false;
    }
    true
}

fn proxy_server_endpoints(proxy_server: &str) -> Vec<&str> {
    proxy_server
        .split(';')
        .filter_map(|part| {
            let part = part.trim();
            (!part.is_empty()).then(|| part.split_once('=').map(|(_, value)| value).unwrap_or(part))
        })
        .collect()
}

fn endpoint_is_loopback(endpoint: &str) -> bool {
    let host = proxy_endpoint_host(endpoint);
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

fn proxy_endpoint_host(endpoint: &str) -> &str {
    let endpoint = endpoint.trim();
    if let Some(rest) = endpoint.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    match endpoint.rsplit_once(':') {
        Some((host, port))
            if !host.contains(':')
                && !port.is_empty()
                && port.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            host
        }
        _ => endpoint,
    }
}

fn run_watch_loop(
    mut driver: Box<dyn WatchDriver>,
    backend: Arc<dyn Backend>,
    expected: SystemProxyConfig,
    events: Option<mpsc::UnboundedSender<WindowsSystemProxyGuardEvent>>,
    watch_timeout: Duration,
    flap_window: Duration,
    flap_limit: usize,
) {
    let mut policy = FlapPolicy::new(flap_window, flap_limit);
    loop {
        match driver.wait_for_change(watch_timeout) {
            Ok(WatchOutcome::Stopped) => break,
            Ok(WatchOutcome::Changed | WatchOutcome::TimedOut) => {
                let live = match backend.status() {
                    Ok(snapshot) => snapshot,
                    Err(error) => {
                        send_event(
                            &events,
                            WindowsSystemProxyGuardEvent::Yielded {
                                reason: format!(
                                    "failed to observe Windows system proxy guard state: {error}"
                                ),
                            },
                        );
                        break;
                    }
                };
                if snapshot_matches_listener(&live, &expected.proxy_server) {
                    continue;
                }
                let attempt = policy.record(Instant::now());
                if attempt <= policy.limit {
                    match backend.reassert(&expected) {
                        Ok(()) => send_event(
                            &events,
                            WindowsSystemProxyGuardEvent::Reasserted { attempt },
                        ),
                        Err(error) => {
                            send_event(
                                &events,
                                WindowsSystemProxyGuardEvent::Yielded {
                                    reason: format!(
                                        "failed to reassert Windows system proxy listener: {error}"
                                    ),
                                },
                            );
                            break;
                        }
                    }
                } else {
                    send_event(
                        &events,
                        WindowsSystemProxyGuardEvent::Yielded {
                            reason: format!(
                                "Windows system proxy was overwritten more than {} times within {}s",
                                policy.limit,
                                policy.window.as_secs()
                            ),
                        },
                    );
                    break;
                }
            }
            Err(error) => {
                send_event(
                    &events,
                    WindowsSystemProxyGuardEvent::Yielded {
                        reason: format!("Windows system proxy watcher failed: {error}"),
                    },
                );
                break;
            }
        }
    }
}

fn send_event(
    sender: &Option<mpsc::UnboundedSender<WindowsSystemProxyGuardEvent>>,
    event: WindowsSystemProxyGuardEvent,
) {
    if let Some(sender) = sender {
        let _ = sender.send(event);
    }
}

struct FlapPolicy {
    window: Duration,
    limit: usize,
    changes: VecDeque<Instant>,
}

impl FlapPolicy {
    fn new(window: Duration, limit: usize) -> Self {
        Self {
            window,
            limit,
            changes: VecDeque::new(),
        }
    }

    fn record(&mut self, now: Instant) -> usize {
        while self
            .changes
            .front()
            .is_some_and(|first| now.duration_since(*first) > self.window)
        {
            self.changes.pop_front();
        }
        self.changes.push_back(now);
        self.changes.len()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Condvar;

    use egrio_platform::{SystemProxySettingKind, SystemProxySettingSnapshot};
    use egrio_runtime::{CapabilityErrorCode, SystemProxyControl, SystemProxySettings};

    use super::*;

    #[derive(Debug)]
    struct MockBackend {
        state: Mutex<MockBackendState>,
        log: Arc<Mutex<Vec<String>>>,
    }

    #[derive(Debug)]
    struct MockBackendState {
        snapshot: SystemProxySnapshot,
        reassert_calls: usize,
    }

    impl MockBackend {
        fn new(snapshot: SystemProxySnapshot, log: Arc<Mutex<Vec<String>>>) -> Self {
            Self {
                state: Mutex::new(MockBackendState {
                    snapshot,
                    reassert_calls: 0,
                }),
                log,
            }
        }

        fn set_snapshot(&self, snapshot: SystemProxySnapshot) {
            self.state.lock().unwrap().snapshot = snapshot;
        }

        fn snapshot(&self) -> SystemProxySnapshot {
            self.state.lock().unwrap().snapshot.clone()
        }

        fn reassert_calls(&self) -> usize {
            self.state.lock().unwrap().reassert_calls
        }

        fn record(&self, event: &str) {
            self.log.lock().unwrap().push(event.into());
        }
    }

    impl Backend for MockBackend {
        fn status(&self) -> Result<SystemProxySnapshot, String> {
            self.record("status");
            Ok(self.snapshot())
        }

        fn apply(
            &self,
            config: &SystemProxyConfig,
            baseline: &SystemProxySnapshot,
        ) -> Result<SystemProxyApplyReport, String> {
            self.record("apply");
            let current = self.snapshot();
            if current.settings != baseline.settings {
                return Err("baseline changed after prepare".into());
            }
            self.set_snapshot(active_snapshot(&config.proxy_server));
            Ok(SystemProxyApplyReport {
                applied: true,
                config: config.clone(),
                snapshot: baseline.clone(),
                warnings: Vec::new(),
            })
        }

        fn restore(
            &self,
            snapshot: &SystemProxySnapshot,
        ) -> Result<SystemProxyRestoreReport, String> {
            self.record("restore");
            self.set_snapshot(snapshot.clone());
            Ok(SystemProxyRestoreReport {
                restored: true,
                snapshot: snapshot.clone(),
                warnings: Vec::new(),
            })
        }

        fn reassert(&self, config: &SystemProxyConfig) -> Result<(), String> {
            self.record("reassert");
            let mut state = self.state.lock().unwrap();
            state.reassert_calls += 1;
            state.snapshot = active_snapshot(&config.proxy_server);
            Ok(())
        }
    }

    #[derive(Debug)]
    struct ScriptedWatch {
        state: Mutex<ScriptedWatchState>,
        changed: Condvar,
        log: Arc<Mutex<Vec<String>>>,
    }

    #[derive(Debug, Default)]
    struct ScriptedWatchState {
        outcomes: VecDeque<Result<WatchOutcome, String>>,
        stopped: bool,
    }

    impl ScriptedWatch {
        fn new(log: Arc<Mutex<Vec<String>>>) -> Self {
            Self {
                state: Mutex::new(ScriptedWatchState::default()),
                changed: Condvar::new(),
                log,
            }
        }

        fn push(&self, outcome: WatchOutcome) {
            self.state.lock().unwrap().outcomes.push_back(Ok(outcome));
            self.changed.notify_all();
        }
    }

    #[derive(Debug)]
    struct ScriptedWatchDriver(Arc<ScriptedWatch>);

    impl WatchDriver for ScriptedWatchDriver {
        fn wait_for_change(&mut self, timeout: Duration) -> Result<WatchOutcome, String> {
            let mut state = self.0.state.lock().unwrap();
            loop {
                if state.stopped {
                    self.0.log.lock().unwrap().push("watch.exit".into());
                    return Ok(WatchOutcome::Stopped);
                }
                if let Some(outcome) = state.outcomes.pop_front() {
                    return outcome;
                }
                let (next, wait) = self.0.changed.wait_timeout(state, timeout).unwrap();
                state = next;
                if wait.timed_out() {
                    return Ok(WatchOutcome::TimedOut);
                }
            }
        }
    }

    #[derive(Debug)]
    struct ScriptedWatchStop(Arc<ScriptedWatch>);

    impl WatchStop for ScriptedWatchStop {
        fn signal(&self) {
            self.0.log.lock().unwrap().push("watch.stop".into());
            self.0.state.lock().unwrap().stopped = true;
            self.0.changed.notify_all();
        }
    }

    #[derive(Debug)]
    struct ScriptedWatchFactory(Arc<ScriptedWatch>);

    impl WatchFactory for ScriptedWatchFactory {
        fn open(&self) -> Result<OpenedWatch, String> {
            Ok(OpenedWatch {
                driver: Box::new(ScriptedWatchDriver(self.0.clone())),
                stop: Arc::new(ScriptedWatchStop(self.0.clone())),
            })
        }
    }

    /// The session under test beside its driver, whose watch the tests read.
    struct TestAdapter {
        driver: Arc<WindowsProxyDriver>,
        session: SystemProxySession<WindowsProxyDriver>,
    }

    impl std::ops::Deref for TestAdapter {
        type Target = SystemProxySession<WindowsProxyDriver>;

        fn deref(&self) -> &Self::Target {
            &self.session
        }
    }

    type AdapterParts = (
        TestAdapter,
        Arc<MockBackend>,
        Arc<ScriptedWatch>,
        mpsc::UnboundedReceiver<WindowsSystemProxyGuardEvent>,
        Arc<Mutex<Vec<String>>>,
    );

    fn adapter_parts() -> AdapterParts {
        let log = Arc::new(Mutex::new(Vec::new()));
        let backend = Arc::new(MockBackend::new(disabled_snapshot(), log.clone()));
        let watch = Arc::new(ScriptedWatch::new(log.clone()));
        let (events, receiver) = mpsc::unbounded_channel();
        let driver = Arc::new(WindowsProxyDriver {
            backend: backend.clone(),
            watches: Arc::new(ScriptedWatchFactory(watch.clone())),
            events: Some(events),
            watch: Mutex::new(None),
            watch_timeout: Duration::from_secs(60),
            flap_window: Duration::from_secs(10),
            flap_limit: 3,
        });
        let adapter = TestAdapter {
            session: SystemProxySession::new(driver.clone()),
            driver,
        };
        (adapter, backend, watch, receiver, log)
    }

    fn settings() -> SystemProxySettings {
        SystemProxySettings {
            http_proxy: Some("127.0.0.1:7890".parse().unwrap()),
            https_proxy: Some("127.0.0.1:7890".parse().unwrap()),
            bypass: vec!["localhost".into(), "<local>".into()],
        }
    }

    fn disabled_snapshot() -> SystemProxySnapshot {
        wininet_snapshot("0", None)
    }

    fn active_snapshot(listener: &str) -> SystemProxySnapshot {
        wininet_snapshot("1", Some(listener))
    }

    fn wininet_snapshot(enabled: &str, listener: Option<&str>) -> SystemProxySnapshot {
        SystemProxySnapshot {
            os: "windows".into(),
            backend: SystemProxyBackendKind::WindowsWinInet,
            captured_at_unix: 0,
            settings: vec![
                SystemProxySettingSnapshot {
                    name: "ProxyEnable".into(),
                    kind: SystemProxySettingKind::Dword,
                    value: Some(enabled.into()),
                },
                SystemProxySettingSnapshot {
                    name: "ProxyServer".into(),
                    kind: SystemProxySettingKind::String,
                    value: listener.map(str::to_string),
                },
            ],
            warnings: Vec::new(),
        }
    }

    #[tokio::test]
    async fn watcher_reasserts_three_times_then_yields_non_blockingly() {
        let (adapter, backend, watch, mut events, _log) = adapter_parts();
        adapter.prepare(&settings()).await.unwrap();
        adapter.apply(&settings()).await.unwrap();

        for attempt in 1..=3 {
            backend.set_snapshot(active_snapshot("127.0.0.1:10809"));
            watch.push(WatchOutcome::Changed);
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), events.recv())
                    .await
                    .unwrap()
                    .unwrap(),
                WindowsSystemProxyGuardEvent::Reasserted { attempt }
            );
        }
        backend.set_snapshot(active_snapshot("127.0.0.1:10809"));
        watch.push(WatchOutcome::Changed);
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), events.recv())
                .await
                .unwrap()
                .unwrap(),
            WindowsSystemProxyGuardEvent::Yielded { .. }
        ));
        assert_eq!(backend.reassert_calls(), 3);
    }

    #[tokio::test]
    async fn restore_stops_and_joins_the_watcher_before_observe_and_write() {
        let (adapter, _backend, _watch, _events, log) = adapter_parts();
        let checkpoint = adapter.prepare(&settings()).await.unwrap();
        adapter.apply(&settings()).await.unwrap();
        log.lock().unwrap().clear();

        adapter.restore(&checkpoint).await.unwrap();

        let log = log.lock().unwrap().clone();
        let exited = log.iter().position(|event| event == "watch.exit").unwrap();
        let observed = log.iter().position(|event| event == "status").unwrap();
        let restored = log.iter().position(|event| event == "restore").unwrap();
        assert!(exited < observed);
        assert!(observed < restored);
    }

    #[tokio::test]
    async fn in_place_transition_rollback_keeps_previous_listener_active_and_watched() {
        let (adapter, backend, _watch, _events, log) = adapter_parts();
        let first = settings();
        let second = SystemProxySettings {
            http_proxy: Some("127.0.0.1:7891".parse().unwrap()),
            https_proxy: Some("127.0.0.1:7891".parse().unwrap()),
            bypass: vec!["localhost".into()],
        };
        let original = adapter.prepare(&first).await.unwrap();
        adapter.apply(&first).await.unwrap();

        let transition = adapter.prepare(&second).await.unwrap();
        adapter.apply(&second).await.unwrap();
        log.lock().unwrap().clear();

        let rolled_back = adapter.restore(&transition).await.unwrap();
        assert!(rolled_back.changed);
        assert!(rolled_back.verified);
        assert_eq!(
            backend.snapshot(),
            active_snapshot("127.0.0.1:7890"),
            "rolling back an in-place transition keeps the previous listener active"
        );
        assert!(
            adapter.driver.watch.lock().unwrap().is_some(),
            "rolling back an in-place transition restarts the WinINET drift watch"
        );

        let mut legacy = original.clone();
        legacy.schema_version = 1;
        assert_eq!(
            adapter.restore(&legacy).await.unwrap_err().code,
            CapabilityErrorCode::UnsupportedCheckpoint
        );

        let torn_down = adapter.restore(&original).await.unwrap();
        assert!(torn_down.changed);
        assert!(torn_down.verified);
        assert_eq!(backend.snapshot(), disabled_snapshot());
        assert!(adapter.driver.watch.lock().unwrap().is_none());
    }

    #[test]
    fn listener_matching_is_exact_and_rejects_non_loopback_endpoints() {
        assert!(snapshot_matches_listener(
            &active_snapshot("127.0.0.1:7890"),
            "127.0.0.1:7890"
        ));
        assert!(!snapshot_matches_listener(
            &active_snapshot("127.0.0.1:10809"),
            "127.0.0.1:7890"
        ));
        assert!(!snapshot_matches_listener(
            &active_snapshot("proxy.example:8080"),
            "proxy.example:8080"
        ));
        assert!(!snapshot_matches_listener(
            &active_snapshot("http=127.0.0.1:7890;https=127.0.0.1:10809"),
            "127.0.0.1:7890"
        ));
    }

    #[test]
    fn effective_settings_ignore_inert_values_behind_disabled_sources() {
        // The real backend cannot delete the applied listener string when it
        // restores a baseline without `ProxyServer`; the text stays inert
        // next to `ProxyEnable=0` and must not fail restore verification.
        assert!(snapshots_have_same_effective_settings(
            &wininet_snapshot("0", Some("127.0.0.1:7890")),
            &disabled_snapshot(),
        ));
        // An empty PAC value or a PAC URL with AutoConfigUrlEnabled=0 is off.
        let mut with_disabled_pac = disabled_snapshot();
        with_disabled_pac.settings.push(SystemProxySettingSnapshot {
            name: "AutoConfigURL".into(),
            kind: SystemProxySettingKind::String,
            value: Some("http://pac.example/proxy.pac".into()),
        });
        with_disabled_pac.settings.push(SystemProxySettingSnapshot {
            name: "AutoConfigUrlEnabled".into(),
            kind: SystemProxySettingKind::Dword,
            value: Some("0".into()),
        });
        assert!(snapshots_have_same_effective_settings(
            &with_disabled_pac,
            &disabled_snapshot(),
        ));

        // Sources that are on still compare by value.
        assert!(!snapshots_have_same_effective_settings(
            &active_snapshot("127.0.0.1:7890"),
            &disabled_snapshot(),
        ));
        assert!(!snapshots_have_same_effective_settings(
            &active_snapshot("127.0.0.1:7890"),
            &active_snapshot("127.0.0.1:10809"),
        ));
        let mut with_pac = disabled_snapshot();
        with_pac.settings.push(SystemProxySettingSnapshot {
            name: "AutoConfigURL".into(),
            kind: SystemProxySettingKind::String,
            value: Some("http://pac.example/proxy.pac".into()),
        });
        with_pac.settings.push(SystemProxySettingSnapshot {
            name: "AutoConfigUrlEnabled".into(),
            kind: SystemProxySettingKind::Dword,
            value: Some("1".into()),
        });
        assert!(!snapshots_have_same_effective_settings(
            &with_pac,
            &disabled_snapshot(),
        ));
        assert!(!snapshots_have_same_effective_settings(
            &with_pac,
            &with_disabled_pac,
        ));
        let mut with_auto_detect = disabled_snapshot();
        with_auto_detect.settings.push(SystemProxySettingSnapshot {
            name: "AutoDetect".into(),
            kind: SystemProxySettingKind::Dword,
            value: Some("1".into()),
        });
        assert!(!snapshots_have_same_effective_settings(
            &with_auto_detect,
            &disabled_snapshot(),
        ));
    }
}
