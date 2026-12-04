//! The desktop Runtime's shared behavior, on every platform: layer switching
//! against an in-memory platform, and the lifecycle against a test host whose
//! system proxy is a snapshot adapter.
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use egrio_runtime::{
    CapabilityCheckpoint, CapabilityError, CapabilityErrorCode, CapabilityFuture, CapabilityKind,
    CapabilityOperationReport, CheckpointFuture, CheckpointId, CheckpointRevision,
    CheckpointStoreError, CheckpointStoreErrorCode, CoreConfigSource, PacketCaptureSettings,
    PacketCaptureSource, PlatformLeaseKey, RecoveryCheckpoint, RuntimeCoreSpec, RuntimeId,
    RuntimePlatformSpec, StoredCheckpoint, SystemProxyControl, SystemProxySettings,
};
use egrio_sdk::{EgrioSdk, InMemoryCheckpointStore, InMemoryPlatform};

use super::*;

const TEST_RUNTIME_ID: RuntimeId = RuntimeId::from_uuid(uuid::Uuid::from_u128(
    0x4c61_7965_7253_7769_7463_6854_6573_74,
));

#[derive(Debug)]
struct TestCore;

impl CoreConfigSource for TestCore {
    fn load(&self) -> Result<egrio_core::CoreStartInputs, String> {
        Ok(egrio_core::CoreStartInputs {
            capture: egrio_core::NativeCoreCaptureConfig::default(),
            profile: egrio_core::RuntimeProfile::new("runtime-sdk-test"),
            egress: egrio_core::NativeCoreEgressConfig::default(),
            egress_socket_guard: None,
            flow_scanner: None,
            fake_ip_mappings: None,
        })
    }
}

fn spec(layers: CaptureLayers) -> Result<RuntimeSpec, String> {
    RuntimeSpec::with_core(
        TEST_RUNTIME_ID,
        Some(RuntimeCoreSpec::default()),
        RuntimePlatformSpec {
            packet_capture: layers.tun.then_some(PacketCaptureSettings {
                source: PacketCaptureSource::Tun,
                mtu: 1500,
                install_default_route: false,
                install_dns: false,
                excluded_prefixes: Vec::new(),
                fake_ip_prefixes: Vec::new(),
            }),
            route: layers.tun.then_some(egrio_runtime::RouteSettings {
                default_route: true,
                excluded_prefixes: Vec::new(),
            }),
            system_proxy: layers.system_proxy.then(core_listener_system_proxy_spec),
            ..RuntimePlatformSpec::default()
        },
    )
    .map_err(|error| error.to_string())
}

/// A Runtime with the SDK that created it: the SDK's Core executor runs the
/// Runtime's work, so it must outlive the Runtime.
async fn runtime() -> (Arc<Runtime>, Arc<InMemoryPlatform>, EgrioSdk) {
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(Arc::new(InMemoryCheckpointStore::new()))
        .platform(platform.clone())
        .core_config(Arc::new(TestCore))
        .build()
        .unwrap();
    let runtime = sdk
        .create_runtime(spec(CaptureLayers::NONE).unwrap())
        .await
        .unwrap();
    (runtime, platform, sdk)
}

async fn switch(
    runtime: &Arc<Runtime>,
    system_proxy: bool,
    tun: bool,
) -> Result<LayerSwitch, String> {
    switch_capture_layers(
        runtime,
        CaptureLayers { system_proxy, tun },
        spec,
        |spec| async {
            runtime
                .start_with_spec(spec)
                .await
                .map(|_| LayerSwitch::Started)
                .map_err(|error| UserError::message(error.to_string()))
        },
    )
    .await
    .map_err(|error| error.to_string())
}

fn core_generation(runtime: &Runtime) -> Option<u64> {
    runtime
        .domain_status()
        .core
        .map(|core| core.generation.get())
}

#[tokio::test]
async fn one_core_generation_carries_every_layer_combination() {
    let (runtime, _, _sdk) = runtime().await;
    assert_eq!(
        switch(&runtime, true, false).await.unwrap(),
        LayerSwitch::Started
    );
    let core = core_generation(&runtime);
    assert!(core.is_some());
    for (system_proxy, tun) in [(true, true), (false, true), (true, true), (true, false)] {
        assert_eq!(
            switch(&runtime, system_proxy, tun).await.unwrap(),
            LayerSwitch::Reloaded
        );
        assert_eq!(
            spec_capture_layers(&runtime.spec()),
            CaptureLayers { system_proxy, tun }
        );
        assert_eq!(
            core_generation(&runtime),
            core,
            "switching one layer must keep the Core"
        );
    }
    assert_eq!(
        switch(&runtime, true, false).await.unwrap(),
        LayerSwitch::Unchanged
    );
    assert_eq!(
        switch(&runtime, false, false).await.unwrap(),
        LayerSwitch::Stopped
    );
    assert_eq!(runtime.status().state, RuntimeState::Stopped);
    assert_eq!(
        switch(&runtime, false, false).await.unwrap(),
        LayerSwitch::Unchanged
    );
}

#[tokio::test]
async fn a_failed_switch_keeps_the_committed_layers_and_a_degraded_runtime_recovers() {
    let (runtime, platform, _sdk) = runtime().await;
    switch(&runtime, true, false).await.unwrap();
    let core = core_generation(&runtime);

    platform.fail_next_apply(CapabilityKind::Route, "injected TUN route failure");
    assert!(switch(&runtime, true, true).await.is_err());
    assert_eq!(runtime.status().state, RuntimeState::Running);
    assert_eq!(
        spec_capture_layers(&runtime.spec()),
        CaptureLayers {
            system_proxy: true,
            tun: false
        }
    );
    assert_eq!(
        core_generation(&runtime),
        core,
        "a failed TUN switch must not take down the system proxy's Core"
    );

    platform.fail_next_restore(CapabilityKind::SystemProxy, "injected restore failure");
    assert!(switch(&runtime, false, true).await.is_err());
    assert_eq!(runtime.status().state, RuntimeState::Degraded);
    assert_eq!(
        switch(&runtime, false, true).await.unwrap(),
        LayerSwitch::Started
    );
    assert_eq!(
        spec_capture_layers(&runtime.spec()),
        CaptureLayers {
            system_proxy: false,
            tun: true
        }
    );
    runtime.stop().await.unwrap();
}

/// The platform session's connection health, switched by the test.
#[derive(Debug)]
struct SessionHealth(tokio::sync::watch::Receiver<bool>);

impl egrio_runtime::ConnectionHealth for SessionHealth {
    fn wait_disconnected<'a>(&'a self) -> egrio_runtime::ConnectionHealthFuture<'a> {
        let mut lost = self.0.clone();
        Box::pin(async move {
            let _ = lost.wait_for(|lost| *lost).await;
        })
    }
}

#[tokio::test]
async fn a_lost_platform_session_recovers_in_place_and_keeps_the_system_proxy() {
    let platform = Arc::new(InMemoryPlatform::new());
    let checkpoints = Arc::new(InMemoryCheckpointStore::new());
    let (lost, health) = tokio::sync::watch::channel(false);
    let sdk = EgrioSdk::builder()
        .checkpoint_store(checkpoints.clone())
        .platform(platform.clone())
        .core_config(Arc::new(TestCore))
        .connection_health(Arc::new(SessionHealth(health)))
        .build()
        .unwrap();
    let runtime = sdk
        .create_runtime(spec(CaptureLayers::NONE).unwrap())
        .await
        .unwrap();
    let host = host_over(sdk, checkpoints);
    host.recover().await.unwrap();
    host.runtime.set(runtime.clone()).unwrap();
    switch(&runtime, true, true).await.unwrap();
    let core = core_generation(&runtime);
    let mut losses = runtime.subscribe_session_loss();

    lost.send_replace(true);
    tokio::time::timeout(std::time::Duration::from_secs(5), losses.changed())
        .await
        .expect("the lost session degrades the Runtime")
        .unwrap();
    assert_eq!(runtime.status().state, RuntimeState::Degraded);

    lost.send_replace(false);
    platform.fail_next_apply(CapabilityKind::Route, "first reopen failed");
    let attempts = AtomicUsize::new(0);
    let loss = *losses.borrow_and_update();
    host.recover_lost_session(loss, || {
        if attempts.fetch_add(1, Ordering::SeqCst) == 1 {
            assert_eq!(runtime.status().state, RuntimeState::Running);
            assert!(!host.capture_layers().tun);
        }
        std::future::ready(crate::tun_environment::TunEnvironment::Ready)
    })
    .await;
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(runtime.status().state, RuntimeState::Running);
    assert_eq!(
        spec_capture_layers(&runtime.spec()),
        CaptureLayers {
            system_proxy: true,
            tun: true
        }
    );
    assert_eq!(
        core_generation(&runtime),
        core,
        "recovering TUN keeps the system proxy's Core"
    );
    assert!(platform.is_active(CapabilityKind::SystemProxy));

    // The next loss notification is already queued when the user stops. A
    // failed stop leaves the Runtime degraded, with its own reason on screen.
    lost.send_replace(true);
    tokio::time::timeout(std::time::Duration::from_secs(5), losses.changed())
        .await
        .unwrap()
        .unwrap();
    lost.send_replace(false);
    platform.fail_next_restore(CapabilityKind::Route, "stop route restore failed");
    assert!(host.stop_user_runtime().await.is_err());
    let stop_error = host.tun_interruption().unwrap();
    assert!(stop_error.to_string().contains("stop route restore failed"));
    let loss = *losses.borrow_and_update();
    host.recover_lost_session(loss, || async {
        panic!("a stale loss must not reopen TUN")
    })
    .await;
    assert_eq!(host.tun_interruption(), Some(stop_error));
    host.stop_user_runtime().await.unwrap();
}

#[test]
fn a_layer_reload_keeps_the_running_core_listener() {
    let mut current = spec(CaptureLayers::NONE).unwrap();
    current.core.as_mut().unwrap().listen_addr = Some("127.0.0.1:7890".parse().unwrap());
    let next = runtime_spec_retaining_core_listener(
        spec(CaptureLayers {
            system_proxy: true,
            tun: true,
        })
        .unwrap(),
        &current,
    );
    assert_eq!(next.core, current.core);
    assert!(next.platform.system_proxy.is_some() && next.platform.packet_capture.is_some());
    let proxy = core_listener_system_proxy_spec();
    assert_eq!(proxy.http_proxy, Some(SystemProxyEndpoint::CoreListener));
    assert_eq!(proxy.https_proxy, Some(SystemProxyEndpoint::CoreListener));
}

/// A host over an injected SDK with the test topology.
struct TestHost {
    sdk: EgrioSdk,
    /// A Core connection was dialed without egress protection.
    unprotected: AtomicBool,
}

impl DesktopHost for TestHost {
    type Activity = ();

    fn begin_activity() {}

    async fn create_runtime(&self) -> Result<Arc<Runtime>, String> {
        self.sdk
            .create_runtime(spec(CaptureLayers::NONE)?)
            .await
            .map_err(|error| error.to_string())
    }

    fn runtime_spec(&self, layers: CaptureLayers) -> Result<RuntimeSpec, String> {
        spec(layers)
    }

    fn default_capture_mtu(&self) -> Result<u32, String> {
        Ok(egrio_core::NativeCoreCaptureConfig::default().mtu)
    }

    fn take_unprotected_dials(&self) -> bool {
        self.unprotected.swap(false, Ordering::SeqCst)
    }

    async fn recover_unresolved(&self) -> Result<(), String> {
        self.sdk
            .recover_unresolved()
            .await
            .map(drop)
            .map_err(|error| error.to_string())
    }

    async fn standalone_probe_egress(&self) -> Result<ProbeEgress, String> {
        Ok((Default::default(), None))
    }
}

#[derive(Debug, Default)]
struct RestartCoreConfig {
    loads: AtomicUsize,
    fail: AtomicBool,
}

impl CoreConfigSource for RestartCoreConfig {
    fn load(&self) -> Result<egrio_core::CoreStartInputs, String> {
        let load = self.loads.fetch_add(1, Ordering::SeqCst) + 1;
        if self.fail.load(Ordering::SeqCst) {
            return Err("requested profile is invalid".into());
        }
        let mut profile = egrio_core::RuntimeProfile::new(format!("restart-profile-{load}"));
        if load > 1 {
            profile.traffic_policy_mode = egrio_core::TrafficPolicyMode::Global;
            profile.global_outbound = Some("DIRECT".into());
        }
        Ok(egrio_core::CoreStartInputs {
            capture: egrio_core::NativeCoreCaptureConfig::default(),
            profile,
            egress: egrio_core::NativeCoreEgressConfig::default(),
            egress_socket_guard: None,
            flow_scanner: None,
            fake_ip_mappings: None,
        })
    }
}

#[derive(Debug, Default)]
struct SnapshotAdapter {
    active: AtomicBool,
    fail_restore: AtomicBool,
}

impl SystemProxyControl for SnapshotAdapter {
    fn prepare<'a>(
        &'a self,
        _settings: &'a SystemProxySettings,
    ) -> CapabilityFuture<'a, CapabilityCheckpoint> {
        Box::pin(async move {
            Ok(CapabilityCheckpoint {
                lease_key: PlatformLeaseKey::system_proxy(),
                schema_version: 3,
                payload: serde_json::to_value(egrio_platform::unsupported_system_proxy_status(
                    "test",
                ))
                .unwrap(),
            })
        })
    }

    fn apply<'a>(
        &'a self,
        _settings: &'a SystemProxySettings,
    ) -> CapabilityFuture<'a, CapabilityOperationReport> {
        Box::pin(async move {
            self.active.store(true, Ordering::SeqCst);
            Ok(CapabilityOperationReport {
                capability: CapabilityKind::SystemProxy,
                changed: true,
                verified: true,
            })
        })
    }

    fn restore<'a>(
        &'a self,
        checkpoint: &'a CapabilityCheckpoint,
    ) -> CapabilityFuture<'a, CapabilityOperationReport> {
        Box::pin(async move {
            if checkpoint.schema_version != 3 {
                return Err(CapabilityError::new(
                    CapabilityKind::SystemProxy,
                    CapabilityErrorCode::UnsupportedCheckpoint,
                    format!(
                        "snapshot adapter checkpoint schema version {} is unsupported",
                        checkpoint.schema_version
                    ),
                ));
            }
            if self.fail_restore.load(Ordering::SeqCst) {
                return Err(CapabilityError::new(
                    CapabilityKind::SystemProxy,
                    CapabilityErrorCode::RestoreFailed,
                    "injected restore failure",
                ));
            }
            self.active.store(false, Ordering::SeqCst);
            Ok(CapabilityOperationReport {
                capability: CapabilityKind::SystemProxy,
                changed: true,
                verified: true,
            })
        })
    }
}

#[derive(Debug)]
struct FailOnceDeleteStore {
    inner: InMemoryCheckpointStore,
    delete_calls: AtomicUsize,
}

impl CheckpointStore for FailOnceDeleteStore {
    fn create<'a>(
        &'a self,
        checkpoint: RecoveryCheckpoint,
    ) -> CheckpointFuture<'a, StoredCheckpoint> {
        self.inner.create(checkpoint)
    }

    fn replace<'a>(
        &'a self,
        revision: CheckpointRevision,
        checkpoint: RecoveryCheckpoint,
    ) -> CheckpointFuture<'a, StoredCheckpoint> {
        self.inner.replace(revision, checkpoint)
    }

    fn list_unresolved<'a>(&'a self) -> CheckpointFuture<'a, Vec<StoredCheckpoint>> {
        self.inner.list_unresolved()
    }

    fn delete<'a>(
        &'a self,
        id: CheckpointId,
        revision: CheckpointRevision,
    ) -> CheckpointFuture<'a, ()> {
        if self.delete_calls.fetch_add(1, Ordering::SeqCst) == 0 {
            Box::pin(async {
                Err(CheckpointStoreError::new(
                    CheckpointStoreErrorCode::Unavailable,
                    "injected delete failure",
                ))
            })
        } else {
            self.inner.delete(id, revision)
        }
    }
}

type TestSdk = DesktopRuntime<TestHost>;

fn test_host(checkpoints: Arc<dyn CheckpointStore>, platform: Arc<SnapshotAdapter>) -> TestSdk {
    test_host_with_core(checkpoints, platform, Arc::new(TestCore))
}

fn test_host_with_core<C: CoreConfigSource + 'static>(
    checkpoints: Arc<dyn CheckpointStore>,
    platform: Arc<SnapshotAdapter>,
    core: Arc<C>,
) -> TestSdk {
    let sdk = EgrioSdk::builder()
        .checkpoint_store(checkpoints.clone())
        .core_config(core)
        .system_proxy(platform)
        .build()
        .unwrap();
    host_over(sdk, checkpoints)
}

fn host_over(sdk: EgrioSdk, checkpoints: Arc<dyn CheckpointStore>) -> TestSdk {
    DesktopRuntime::with_host(
        TestHost {
            sdk,
            unprotected: AtomicBool::new(false),
        },
        checkpoints,
        Arc::default(),
        Arc::new(|| Box::pin(std::future::ready(Ok(None)))),
    )
}

async fn apply_test_layers(host: &TestSdk, system_proxy: bool, tun: bool) -> Result<(), String> {
    host.apply_capture_layers(CaptureLayers { system_proxy, tun })
        .await
        .map_err(|error| error.to_string())
}

async fn holds_background_activity(host: &TestSdk) -> bool {
    host.lifecycle.lock().await.holds_background_activity()
}

fn sdk_core_generation(host: &TestSdk) -> u64 {
    host.domain_status().unwrap().core.unwrap().generation.get()
}

fn profile_network_settings(
    profile_id: &str,
    mixed_port: u16,
    allow_lan: bool,
    bind_address: &str,
) -> crate::configuration::EffectiveConfigSnapshot {
    let mut snapshot =
        crate::configuration::compose_profile(profile_id, profile_id, "{}", &Default::default())
            .expect("fixture configuration");
    snapshot.network = crate::profile_network_settings::ProfileNetworkConfig {
        mixed_port,
        allow_lan,
        bind_address: bind_address.into(),
        ipv6: false,
        tun: Default::default(),
    };
    snapshot
}

#[test]
fn every_core_topology_refreshes_the_profile_listener_on_start_and_restart() {
    for (system_proxy, tun) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut current = spec(CaptureLayers { system_proxy, tun }).unwrap();
        let dns_listener = "127.0.0.1:5353".parse().unwrap();
        current.core.as_mut().unwrap().dns_listen_addr = Some(dns_listener);
        let topology = current.clone();
        let settings = Arc::new(std::sync::Mutex::new(None));
        let loader = {
            let settings = settings.clone();
            move || Ok::<_, String>(settings.lock().unwrap().clone())
        };

        for (next, expected) in [
            (
                profile_network_settings("profile-a", 7890, false, "*"),
                "127.0.0.1:7890",
            ),
            (
                profile_network_settings("profile-a", 7891, true, "*"),
                "0.0.0.0:7891",
            ),
            (
                profile_network_settings("profile-b", 7892, true, "192.0.2.10"),
                "192.0.2.10:7892",
            ),
        ] {
            *settings.lock().unwrap() = Some(next);
            // Restart begins with the previous generation's spec, just like production.
            current = runtime_spec_with_profile(current, loader().unwrap().as_ref()).unwrap();
            let core = current.core.as_ref().unwrap();
            assert_eq!(core.listen_addr, Some(expected.parse().unwrap()));
            assert_eq!(core.dns_listen_addr, Some(dns_listener));
            // The capture also takes the profile's fake-IP pool, there being
            // no firewall layer here to keep it inside the tunnel.
            let mut platform = current.platform.clone();
            if let Some(capture) = platform.packet_capture.as_mut() {
                capture.fake_ip_prefixes.clear();
            }
            assert_eq!(platform, topology.platform);
        }
    }
}

#[tokio::test]
async fn core_preparation_pins_the_same_snapshot_as_the_listener() {
    let mut host = test_host(
        Arc::new(InMemoryCheckpointStore::new()),
        Arc::new(SnapshotAdapter::default()),
    );
    let source = Arc::new(std::sync::Mutex::new(profile_network_settings(
        "a", 7890, false, "*",
    )));
    let loads = Arc::new(AtomicUsize::new(0));
    host.configuration = Arc::new({
        let source = source.clone();
        let loads = loads.clone();
        move || {
            loads.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::ready(Ok(Some(source.lock().unwrap().clone()))))
        }
    });
    let started = host
        .core_start_spec(spec(CaptureLayers::NONE).unwrap())
        .await
        .unwrap();
    *source.lock().unwrap() = profile_network_settings("b", 7999, true, "*");
    let prepared = started.prepared.unwrap();
    assert_eq!(loads.load(Ordering::SeqCst), 1);
    assert_eq!(prepared.profile_id, "a");
    assert_eq!(prepared.capture_mtu, 1500);
    assert_eq!(
        started.spec.core.unwrap().listen_addr,
        Some(prepared.network.listen_addr().unwrap())
    );
    let next = host
        .core_start_spec(spec(CaptureLayers::NONE).unwrap())
        .await
        .unwrap();
    assert_eq!(next.prepared.unwrap().profile_id, "b");
    assert_eq!(loads.load(Ordering::SeqCst), 2);
    // A reading is given to no Core yet: the host answers for the one that
    // runs, and none does.
    assert!(host.prepared_configuration.get().is_err());
}

#[tokio::test]
async fn a_core_start_takes_the_prepared_profile_and_the_next_prepares_its_own() {
    let mut host = test_host(
        Arc::new(InMemoryCheckpointStore::new()),
        Arc::new(SnapshotAdapter::default()),
    );
    let source = Arc::new(std::sync::Mutex::new(profile_network_settings(
        "a", 7890, false, "*",
    )));
    host.configuration = Arc::new({
        let source = source.clone();
        move || Box::pin(std::future::ready(Ok(Some(source.lock().unwrap().clone()))))
    });
    let started = host
        .core_start_spec(spec(CaptureLayers::NONE).unwrap())
        .await
        .unwrap();
    let prepared = started.prepared.unwrap();
    assert_eq!(prepared.take_profile().unwrap().id, "a");
    // The start holds the profile now. A second start from the same
    // preparation would run a profile that may have changed since.
    assert!(prepared.take_profile().is_err());
    // What the running generation is asked about stays.
    assert_eq!(prepared.profile_id, "a");
    assert_eq!(prepared.network.mixed_port, 7890);

    *source.lock().unwrap() = profile_network_settings("b", 7891, false, "*");
    let next = host
        .core_start_spec(spec(CaptureLayers::NONE).unwrap())
        .await
        .unwrap();
    assert_eq!(next.prepared.unwrap().take_profile().unwrap().id, "b");
}

/// The Core source every platform host is, without its capture
/// configuration, guard and scanner.
#[derive(Debug)]
struct PreparedTestCore(Arc<PreparedCoreConfiguration>);

impl CoreConfigSource for PreparedTestCore {
    fn load(&self) -> Result<egrio_core::CoreStartInputs, String> {
        prepared_core_inputs(&self.0, egrio_core::NativeCoreCaptureConfig::default())
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn host_reading_with_sdk(
    source: &Arc<std::sync::Mutex<crate::configuration::EffectiveConfigSnapshot>>,
    build_sdk: impl FnOnce(egrio_sdk::EgrioSdkBuilder) -> EgrioSdk,
) -> (TestSdk, Arc<PreparedCoreConfiguration>) {
    let checkpoints: Arc<dyn CheckpointStore> = Arc::new(InMemoryCheckpointStore::new());
    let prepared = Arc::new(PreparedCoreConfiguration::default());
    let builder = EgrioSdk::builder()
        .checkpoint_store(checkpoints.clone())
        .core_config(Arc::new(PreparedTestCore(prepared.clone())));
    let sdk = build_sdk(builder);
    let host = DesktopRuntime::with_host(
        TestHost {
            sdk,
            unprotected: AtomicBool::new(false),
        },
        checkpoints,
        prepared.clone(),
        Arc::new({
            let source = source.clone();
            move || Box::pin(std::future::ready(Ok(Some(source.lock().unwrap().clone()))))
        }),
    );
    (host, prepared)
}

/// A host whose Core starts are given the profile read for them, the active
/// profile reading as `source` holds it.
fn host_reading(
    source: &Arc<std::sync::Mutex<crate::configuration::EffectiveConfigSnapshot>>,
) -> (TestSdk, Arc<PreparedCoreConfiguration>) {
    host_reading_with_sdk(source, |builder| {
        builder
            .system_proxy(Arc::new(SnapshotAdapter::default()))
            .build()
            .unwrap()
    })
}

#[tokio::test]
async fn every_core_start_runs_the_profile_read_for_it() {
    let source = Arc::new(std::sync::Mutex::new(profile_network_settings(
        "a",
        free_port(),
        false,
        "*",
    )));
    let (host, prepared) = host_reading(&source);

    apply_test_layers(&host, true, false).await.unwrap();
    assert_eq!(host.effective_core_policy().unwrap().profile_id, "a");
    assert_eq!(host.running_profile_id().as_deref(), Some("a"));
    // The start holds the profile; the preparation answers for the
    // generation with what it kept.
    assert!(prepared.get().unwrap().take_profile().is_err());

    // A restart reads the profile as it is by then.
    *source.lock().unwrap() = profile_network_settings("b", free_port(), false, "*");
    assert!(host.apply_active_profile().await.unwrap());
    assert_eq!(host.effective_core_policy().unwrap().profile_id, "b");
    assert_eq!(host.running_profile_id().as_deref(), Some("b"));

    // So does a start after the layers were switched off.
    apply_test_layers(&host, false, false).await.unwrap();
    assert_eq!(host.running_profile_id(), None);
    *source.lock().unwrap() = profile_network_settings("c", free_port(), false, "*");
    apply_test_layers(&host, true, false).await.unwrap();
    assert_eq!(host.effective_core_policy().unwrap().profile_id, "c");
    assert_eq!(host.running_profile_id().as_deref(), Some("c"));

    // A start nothing prepared is refused: it would have run the profile of
    // the preparation before it, whatever the profile is by now.
    host.stop_user_runtime().await.unwrap();
    let unprepared = host
        .runtime
        .get()
        .unwrap()
        .start_with_spec(
            spec(CaptureLayers {
                system_proxy: true,
                tun: false,
            })
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert!(
        unprepared.to_string().contains("already started a Core"),
        "{unprepared}"
    );
}

/// A host over an in-memory platform, whose Core is given the profile read
/// for it, the active profile reading as `source` holds it; with the
/// platform and with what its capture was asked to do.
fn capturing_host_reading(
    source: &Arc<std::sync::Mutex<crate::configuration::EffectiveConfigSnapshot>>,
) -> (
    TestSdk,
    Arc<InMemoryPlatform>,
    Arc<std::sync::Mutex<Vec<&'static str>>>,
) {
    let capture = Arc::new(std::sync::Mutex::new(Vec::new()));
    let platform = Arc::new(InMemoryPlatform::with_event_log(capture.clone()));
    let (host, _) = host_reading_with_sdk(source, |builder| {
        builder.platform(platform.clone()).build().unwrap()
    });
    (host, platform, capture)
}

const OPEN: &str = "  - MATCH,DIRECT\n";
const BLOCKING: &str = "  - DOMAIN,blocked.example,REJECT\n  - MATCH,DIRECT\n";

/// The profile `id` with `rules`, which keeps `excluded` outside the TUN.
fn profile_excluding(
    id: &str,
    port: u16,
    rules: &str,
    excluded: &[&str],
) -> crate::configuration::EffectiveConfigSnapshot {
    let mut snapshot = ruled_profile(port, "one", rules);
    snapshot.profile.id = id.into();
    snapshot.network.tun.route_exclude_address = prefixes(excluded);
    snapshot
}

fn prefixes(prefixes: &[&str]) -> Vec<IpPrefix> {
    prefixes
        .iter()
        .map(|prefix| prefix.parse().unwrap())
        .collect()
}

/// The destinations the Runtime keeps outside its TUN.
fn kept_outside(host: &TestSdk) -> Vec<IpPrefix> {
    let spec = host.existing_desktop_runtime().unwrap().spec();
    spec.platform.route.unwrap().excluded_prefixes
}

/// A whole-profile change reaches the running Runtime in place: the same Core
/// goes on under the same capture, which is never closed, so nothing
/// connects outside it meanwhile. Afterwards the profile's policy, its
/// routes and the destinations it keeps outside the TUN are in force, and
/// the host answers for it.
#[tokio::test]
async fn a_profile_on_the_running_topology_replaces_the_one_the_core_runs() {
    let port = free_port();
    let source = Arc::new(std::sync::Mutex::new(profile_excluding(
        "first",
        port,
        OPEN,
        &["192.168.0.0/16", "10.0.0.0/8"],
    )));
    let (host, _platform, capture) = capturing_host_reading(&source);
    apply_test_layers(&host, true, true).await.unwrap();
    let core = sdk_core_generation(&host);
    assert_eq!(routed(&host, "blocked.example").await, "DIRECT");
    capture.lock().unwrap().clear();

    *source.lock().unwrap() =
        profile_excluding("second", port, BLOCKING, &["10.0.0.0/8", "172.16.0.0/12"]);
    assert!(host.apply_active_profile().await.unwrap());
    assert_eq!(sdk_core_generation(&host), core, "the same Core");
    assert!(
        capture.lock().unwrap().is_empty(),
        "the capture stays as it was opened: {:?}",
        capture.lock().unwrap()
    );
    assert_eq!(
        host.capture_layers(),
        CaptureLayers {
            system_proxy: true,
            tun: true
        }
    );
    assert_eq!(host.effective_core_policy().unwrap().profile_id, "second");
    assert_eq!(host.running_profile_id().as_deref(), Some("second"));
    assert_eq!(routed(&host, "blocked.example").await, "REJECT");
    assert_eq!(
        kept_outside(&host),
        prefixes(&["10.0.0.0/8", "172.16.0.0/12"])
    );
    host.stop_user_runtime().await.unwrap();
}

/// A destination is outside the TUN only while a profile that keeps it
/// there serves. What the new profile no longer excludes comes back into
/// the TUN before the Core takes the profile, and what it newly excludes
/// leaves only afterwards.
#[tokio::test]
async fn a_replaced_profile_leaves_no_more_outside_the_tun_than_the_one_serving() {
    let port = free_port();
    let source = Arc::new(std::sync::Mutex::new(profile_excluding(
        "first",
        port,
        OPEN,
        &["192.168.0.0/16", "10.0.0.0/8"],
    )));
    let (host, platform, _capture) = capturing_host_reading(&source);
    apply_test_layers(&host, false, true).await.unwrap();
    let serving = |host: &TestSdk| host.effective_core_policy().unwrap().profile_id;

    // Fewer: the routes come first, and without them the first profile
    // goes on.
    *source.lock().unwrap() = profile_excluding("second", port, OPEN, &["10.0.0.0/8"]);
    platform.fail_next_apply(CapabilityKind::Route, "injected route failure");
    assert!(host.apply_active_profile().await.is_err());
    assert_eq!(serving(&host), "first");
    assert_eq!(host.running_profile_id().as_deref(), Some("first"));
    assert_eq!(
        kept_outside(&host),
        prefixes(&["192.168.0.0/16", "10.0.0.0/8"])
    );
    assert!(host.apply_active_profile().await.unwrap());
    assert_eq!(serving(&host), "second");
    assert_eq!(kept_outside(&host), prefixes(&["10.0.0.0/8"]));

    // More: the Core takes the profile first, and without the routes the
    // TUN goes on capturing what the profile would keep outside.
    *source.lock().unwrap() =
        profile_excluding("third", port, OPEN, &["10.0.0.0/8", "172.16.0.0/12"]);
    platform.fail_next_apply(CapabilityKind::Route, "injected route failure");
    assert!(host.apply_active_profile().await.is_err());
    assert_eq!(serving(&host), "third");
    assert_eq!(host.running_profile_id().as_deref(), Some("third"));
    assert_eq!(kept_outside(&host), prefixes(&["10.0.0.0/8"]));
    assert!(host.apply_active_profile().await.unwrap());
    assert_eq!(
        kept_outside(&host),
        prefixes(&["10.0.0.0/8", "172.16.0.0/12"])
    );
    host.stop_user_runtime().await.unwrap();
}

/// A profile that names another listener reaches the running Runtime in
/// place as well: the same Core goes on under the same capture, its
/// listener moves to the profile's port, and the system proxy follows it
/// there.
#[tokio::test]
async fn a_profile_with_another_listener_moves_the_listener_under_the_same_capture() {
    let listener = |port: u16| std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let proxied_to = |platform: &InMemoryPlatform| platform.system_proxy_settings()?.http_proxy;
    let port = free_port();
    let source = Arc::new(std::sync::Mutex::new(profile_excluding(
        "first",
        port,
        OPEN,
        &[],
    )));
    let (host, platform, capture) = capturing_host_reading(&source);
    apply_test_layers(&host, true, true).await.unwrap();
    let core = sdk_core_generation(&host);
    assert_eq!(host.effective_listener(), Some(listener(port)));
    assert_eq!(proxied_to(&platform), Some(listener(port)));
    capture.lock().unwrap().clear();

    let moved = free_port();
    *source.lock().unwrap() = profile_excluding("second", moved, BLOCKING, &[]);
    assert!(host.apply_active_profile().await.unwrap());
    assert_eq!(sdk_core_generation(&host), core, "the same Core");
    assert!(
        capture.lock().unwrap().is_empty(),
        "the capture stays as it was opened: {:?}",
        capture.lock().unwrap()
    );
    assert_eq!(host.running_profile_id().as_deref(), Some("second"));
    assert_eq!(routed(&host, "blocked.example").await, "REJECT");
    assert_eq!(host.effective_listener(), Some(listener(moved)));
    assert_eq!(proxied_to(&platform), Some(listener(moved)));
    drop(
        tokio::net::TcpStream::connect(listener(moved))
            .await
            .unwrap(),
    );
    assert!(tokio::net::TcpStream::connect(listener(port))
        .await
        .is_err());
    host.stop_user_runtime().await.unwrap();
}

/// A profile that asks under a TUN for another fake-IP pool reaches the
/// running Runtime in place as well: the same Core goes on under the same
/// capture, which is never closed. A fake IP is refused outside the TUN for
/// as long as a profile that hands it out serves: the capture takes the new
/// pool beside the one in force before the Core takes the profile, and lets
/// the pool before it go afterwards. A pool that hands out an address of
/// the capture's own is refused, and the profile before it goes on.
#[tokio::test]
async fn a_profile_with_another_fake_ip_pool_is_taken_under_the_same_capture() {
    let pooled = |id: &str, port: u16, pool: &str| {
        let mut snapshot = profile_excluding(id, port, OPEN, &[]);
        snapshot.profile.dns.fake_ip_range = pool.parse().unwrap();
        snapshot
    };
    let pool = |range: &str| IpPrefix::fake_ip_pool(range.parse().unwrap());
    let kept_inside =
        |platform: &InMemoryPlatform| platform.packet_capture_settings().unwrap().fake_ip_prefixes;
    let serving = |host: &TestSdk| host.effective_core_policy().unwrap().profile_id;
    let port = free_port();
    let source = Arc::new(std::sync::Mutex::new(pooled("first", port, "10.41.0.1/16")));
    let (host, platform, capture) = capturing_host_reading(&source);
    apply_test_layers(&host, false, true).await.unwrap();
    let core = sdk_core_generation(&host);
    assert_eq!(kept_inside(&platform), pool("10.41.0.1/16"));
    capture.lock().unwrap().clear();

    *source.lock().unwrap() = pooled("second", port, "10.42.0.1/16");
    assert!(host.apply_active_profile().await.unwrap());
    assert_eq!(sdk_core_generation(&host), core, "the same Core");
    assert_eq!(
        capture.lock().unwrap().as_slice(),
        ["capture.update", "capture.update"],
        "the open capture takes the pools"
    );
    assert_eq!(serving(&host), "second");
    assert_eq!(host.running_profile_id().as_deref(), Some("second"));
    assert_eq!(kept_inside(&platform), pool("10.42.0.1/16"));

    // A pool that hands out an address of the capture is refused before
    // the capture is asked for anything: it keeps the pool of the profile
    // that goes on serving, and that one alone.
    *source.lock().unwrap() = pooled("third", port, "10.43.0.1/16");
    platform.set_reserved_addresses(vec!["10.43.7.7".parse().unwrap()]);
    capture.lock().unwrap().clear();
    let refused = host.apply_active_profile().await.unwrap_err();
    assert!(refused.to_string().contains("fake-IP pool"), "{refused}");
    assert_eq!(sdk_core_generation(&host), core, "the same Core");
    assert_eq!(serving(&host), "second");
    assert!(capture.lock().unwrap().is_empty(), "the capture as it was");
    assert_eq!(kept_inside(&platform), pool("10.42.0.1/16"));
    platform.set_reserved_addresses(Vec::new());
    assert!(host.apply_active_profile().await.unwrap());
    assert_eq!(serving(&host), "third");
    assert_eq!(kept_inside(&platform), pool("10.43.0.1/16"));

    // Without a TUN nothing of the Runtime holds the pool.
    apply_test_layers(&host, true, false).await.unwrap();
    let core = sdk_core_generation(&host);
    *source.lock().unwrap() = pooled("fourth", port, "10.44.0.1/16");
    assert!(host.apply_active_profile().await.unwrap());
    assert_eq!(sdk_core_generation(&host), core, "the same Core");
    assert_eq!(host.running_profile_id().as_deref(), Some("fourth"));
    host.stop_user_runtime().await.unwrap();
}

/// Nor does the running Core take a pool that covers a destination its
/// profile keeps outside the TUN: an address handed out of that pool would
/// be routed past the Core that answers for it. The profile is refused
/// whether the one before it kept that destination outside or not, and
/// the TUN is left as the profile that goes on serving has it: what that
/// one keeps outside stays outside, and the refused pool is not refused on
/// the way there.
#[tokio::test]
async fn a_pool_over_a_destination_kept_outside_the_tun_is_refused() {
    let pooled = |id: &str, port: u16, pool: &str, excluded: &[&str]| {
        let mut snapshot = profile_excluding(id, port, OPEN, excluded);
        snapshot.profile.dns.fake_ip_range = pool.parse().unwrap();
        snapshot
    };
    let first = IpPrefix::fake_ip_pool("10.41.0.1/16".parse().unwrap());
    let port = free_port();
    let source = Arc::new(std::sync::Mutex::new(pooled(
        "first",
        port,
        "10.41.0.1/16",
        &["10.60.0.0/16", "10.61.0.0/16"],
    )));
    let (host, platform, capture) = capturing_host_reading(&source);
    apply_test_layers(&host, false, true).await.unwrap();
    capture.lock().unwrap().clear();

    for excluded in [
        // Both profiles keep it outside.
        &["10.60.0.0/16"][..],
        // Only the refused profile does.
        &["10.62.0.0/16"][..],
    ] {
        let colliding = format!("{}/16", excluded[0].replace(".0.0/16", ".0.1"));
        *source.lock().unwrap() = pooled("second", port, &colliding, excluded);
        let refused = host.apply_active_profile().await.unwrap_err();
        assert!(
            refused.to_string().contains("overlaps the fake-IP pool"),
            "{refused}"
        );
        assert_eq!(host.effective_core_policy().unwrap().profile_id, "first");
        assert!(capture.lock().unwrap().is_empty(), "the capture as it was");
        assert_eq!(
            kept_outside(&host),
            prefixes(&["10.60.0.0/16", "10.61.0.0/16"])
        );
        assert_eq!(
            platform.packet_capture_settings().unwrap().fake_ip_prefixes,
            first
        );
    }
    host.stop_user_runtime().await.unwrap();
}

/// Nor is a profile taken that keeps one of the TUN's own addresses outside
/// it. The exclusions a profile adds reach the TUN after the Core has the
/// profile, which is too late to refuse it: it is refused before the TUN
/// changes, with the profile before it serving as it did.
#[tokio::test]
async fn a_profile_that_keeps_the_tuns_own_address_outside_is_refused() {
    let port = free_port();
    let source = Arc::new(std::sync::Mutex::new(profile_excluding(
        "first",
        port,
        OPEN,
        &["10.61.0.0/16"],
    )));
    let (host, platform, capture) = capturing_host_reading(&source);
    platform.set_reserved_addresses(vec!["10.70.0.1".parse().unwrap()]);
    apply_test_layers(&host, false, true).await.unwrap();
    let pool = platform.packet_capture_settings().unwrap().fake_ip_prefixes;
    capture.lock().unwrap().clear();

    let mut second = profile_excluding("second", port, OPEN, &["10.70.0.0/16"]);
    second.profile.dns.fake_ip_range = "10.42.0.1/16".parse().unwrap();
    *source.lock().unwrap() = second;
    let refused = host.apply_active_profile().await.unwrap_err();
    assert!(
        refused.to_string().contains("covers the capture address"),
        "{refused}"
    );
    assert_eq!(host.effective_core_policy().unwrap().profile_id, "first");
    assert!(capture.lock().unwrap().is_empty(), "the capture as it was");
    assert_eq!(kept_outside(&host), prefixes(&["10.61.0.0/16"]));
    assert_eq!(
        platform.packet_capture_settings().unwrap().fake_ip_prefixes,
        pool
    );
    host.stop_user_runtime().await.unwrap();
}

/// A system proxy whose `apply` waits while the test holds it, which keeps
/// the Runtime in the reload that asked for it.
#[derive(Debug)]
struct HeldProxy {
    proxy: SnapshotAdapter,
    held: tokio::sync::watch::Sender<bool>,
    /// An `apply` has begun.
    applying: tokio::sync::watch::Sender<bool>,
}

impl Default for HeldProxy {
    fn default() -> Self {
        Self {
            proxy: SnapshotAdapter::default(),
            held: tokio::sync::watch::Sender::new(false),
            applying: tokio::sync::watch::Sender::new(false),
        }
    }
}

impl SystemProxyControl for HeldProxy {
    fn prepare<'a>(
        &'a self,
        settings: &'a SystemProxySettings,
    ) -> CapabilityFuture<'a, CapabilityCheckpoint> {
        self.proxy.prepare(settings)
    }

    fn apply<'a>(
        &'a self,
        settings: &'a SystemProxySettings,
    ) -> CapabilityFuture<'a, CapabilityOperationReport> {
        Box::pin(async move {
            self.applying.send_replace(true);
            let _ = self.held.subscribe().wait_for(|held| !held).await;
            self.proxy.apply(settings).await
        })
    }

    fn restore<'a>(
        &'a self,
        checkpoint: &'a CapabilityCheckpoint,
    ) -> CapabilityFuture<'a, CapabilityOperationReport> {
        self.proxy.restore(checkpoint)
    }
}

/// What the Core answers is asked of the Core, whatever the capture layers
/// around it are doing. A switch of a layer reloads the Runtime while the
/// same Core goes on serving: its traffic, its connections and the profile
/// it runs read as before, so the connections it carries are not taken for
/// lost and the rate chart does not fall to zero.
#[tokio::test]
async fn a_reloading_runtime_still_answers_for_its_core() {
    let source = Arc::new(std::sync::Mutex::new(profile_network_settings(
        "a",
        free_port(),
        false,
        "*",
    )));
    let proxy = Arc::new(HeldProxy::default());
    let (host, _) = host_reading_with_sdk(&source, |builder| {
        builder
            .platform(Arc::new(InMemoryPlatform::new()))
            .system_proxy(proxy.clone())
            .build()
            .unwrap()
    });
    assert!(host.traffic_volume().is_none(), "no Runtime yet");

    apply_test_layers(&host, false, true).await.unwrap();
    let (_, cursor) = host
        .traffic_telemetry_since(Default::default())
        .await
        .expect("a Runtime");

    proxy.held.send_replace(true);
    let switching = tokio::spawn({
        let host = host.clone();
        async move { apply_test_layers(&host, true, true).await }
    });
    proxy
        .applying
        .subscribe()
        .wait_for(|applying| *applying)
        .await
        .unwrap();
    let runtime = host.existing_desktop_runtime().unwrap();
    assert_eq!(runtime.status().state, RuntimeState::Reloading);
    assert!(host.traffic_volume().is_some(), "the Core's traffic");
    assert_eq!(host.running_profile_id().as_deref(), Some("a"));
    let (_, during) = host
        .traffic_telemetry_since(cursor)
        .await
        .expect("the Core's connections");
    assert_eq!(during, cursor, "the same Core generation");

    proxy.held.send_replace(false);
    switching.await.unwrap().unwrap();
    assert_eq!(runtime.status().state, RuntimeState::Running);

    // Without a Core there is nothing to read.
    host.stop_user_runtime().await.unwrap();
    assert!(host.traffic_volume().is_none());
    assert_eq!(host.running_profile_id(), None);
}

/// A profile that refuses the names its rule set lists, at one revision of
/// its source.
fn refusing_profile(
    port: u16,
    revision: &str,
    listed: &[&str],
) -> crate::configuration::EffectiveConfigSnapshot {
    let mut snapshot = crate::configuration::compose_profile(
        "refusing",
        "refusing",
        "rules:\n  - RULE-SET,refused,REJECT\n  - MATCH,DIRECT\n",
        &Default::default(),
    )
    .expect("fixture configuration");
    snapshot.network = profile_network_settings("refusing", port, false, "*").network;
    snapshot.source_revision = revision.into();
    snapshot.profile.rule_sets = vec![egrio_core::RuleSetContent {
        name: "refused".into(),
        behavior: egrio_core::RuleSetBehavior::Domain,
        entries: listed.iter().copied().collect(),
    }];
    snapshot
}

async fn routed(host: &TestSdk, name: &str) -> String {
    let input = egrio_core::RouteMatchInput {
        host: Some(name.into()),
        ..Default::default()
    };
    let route = host.evaluate_core_route(&input).await.unwrap();
    route.expect("a running Core").resolved_outbound
}

/// New rule-set contents reach the Core that runs the profile's source as it
/// is now, as rules alone; a Core that runs another version of the source
/// takes the profile whole, with the source and the contents as they are by
/// then.
#[tokio::test]
async fn new_rule_data_reaches_the_running_core_in_place() {
    let port = free_port();
    let source = Arc::new(std::sync::Mutex::new(refusing_profile(
        port,
        "one",
        &["listed.example"],
    )));
    let (host, prepared) = host_reading(&source);
    assert!(
        !host.apply_rule_data().await.unwrap(),
        "no Runtime runs yet"
    );

    apply_test_layers(&host, true, false).await.unwrap();
    let core = sdk_core_generation(&host);
    assert_eq!(routed(&host, "added.example").await, "DIRECT");

    *source.lock().unwrap() = refusing_profile(port, "one", &["listed.example", "added.example"]);
    assert!(host.apply_rule_data().await.unwrap());
    assert_eq!(sdk_core_generation(&host), core, "the same Core");
    assert_eq!(routed(&host, "added.example").await, "REJECT");
    assert_eq!(routed(&host, "other.example").await, "DIRECT");

    // A write the Core needed no restart for leaves it running the source.
    prepared.get().unwrap().source_written("one", "two".into());
    *source.lock().unwrap() = refusing_profile(port, "two", &["other.example"]);
    assert!(host.apply_rule_data().await.unwrap());
    assert_eq!(sdk_core_generation(&host), core);
    assert_eq!(routed(&host, "other.example").await, "REJECT");
    assert_eq!(routed(&host, "added.example").await, "DIRECT");

    // One that went on from another revision is not this Core's.
    prepared
        .get()
        .unwrap()
        .source_written("one", "three".into());
    *source.lock().unwrap() = refusing_profile(port, "three", &["listed.example"]);
    assert!(host.apply_rule_data().await.unwrap());
    assert_eq!(
        sdk_core_generation(&host),
        core,
        "the same Core, given the source as it is now"
    );
    assert_eq!(routed(&host, "listed.example").await, "REJECT");
    assert_eq!(routed(&host, "other.example").await, "DIRECT");
    // Which it runs from then on: its next rule data are rules alone again.
    assert!(prepared.get().unwrap().runs("refusing", "three"));
    host.stop_user_runtime().await.unwrap();
}

/// A profile with `rules`, at one revision of its source.
fn ruled_profile(
    port: u16,
    revision: &str,
    rules: &str,
) -> crate::configuration::EffectiveConfigSnapshot {
    let mut snapshot = crate::configuration::compose_profile(
        "ruled",
        "ruled",
        &format!("rules:\n{rules}"),
        &Default::default(),
    )
    .expect("fixture configuration");
    snapshot.network = profile_network_settings("ruled", port, false, "*").network;
    snapshot.source_revision = revision.into();
    snapshot
}

/// Rules written over the source a Core runs reach that Core as rules
/// alone, and it runs the source as written from then on. Rules written
/// over another revision are not the only thing the Core lacks, so it takes
/// the profile whole.
#[tokio::test]
async fn a_rule_edit_reaches_the_core_that_ran_the_source_before_it() {
    let port = free_port();
    let source = Arc::new(std::sync::Mutex::new(ruled_profile(port, "one", OPEN)));
    let (host, _prepared) = host_reading(&source);
    assert!(
        !host.apply_rules_written("one").await.unwrap(),
        "no Runtime runs yet"
    );

    apply_test_layers(&host, true, false).await.unwrap();
    let core = sdk_core_generation(&host);
    assert_eq!(routed(&host, "blocked.example").await, "DIRECT");

    *source.lock().unwrap() = ruled_profile(port, "two", BLOCKING);
    assert!(host.apply_rules_written("one").await.unwrap());
    assert_eq!(sdk_core_generation(&host), core, "the same Core");
    assert_eq!(routed(&host, "blocked.example").await, "REJECT");
    assert_eq!(routed(&host, "other.example").await, "DIRECT");

    // The next edit and new rule data find the Core at the source as
    // written.
    *source.lock().unwrap() = ruled_profile(port, "three", OPEN);
    assert!(host.apply_rules_written("two").await.unwrap());
    assert_eq!(routed(&host, "blocked.example").await, "DIRECT");
    assert!(host.apply_rule_data().await.unwrap());
    assert_eq!(sdk_core_generation(&host), core);

    *source.lock().unwrap() = ruled_profile(port, "five", BLOCKING);
    assert!(host.apply_rules_written("four").await.unwrap());
    assert_eq!(
        sdk_core_generation(&host),
        core,
        "the same Core, given the source as it is now"
    );
    assert_eq!(routed(&host, "blocked.example").await, "REJECT");
    host.stop_user_runtime().await.unwrap();
}

/// `snapshot` as the reading for a Core start hands it over: saying which
/// GEODATA files its rules read.
fn reading_geodata(
    mut snapshot: crate::configuration::EffectiveConfigSnapshot,
) -> crate::configuration::EffectiveConfigSnapshot {
    snapshot.geodata =
        crate::geodata::GeoDataUse::of(&egrio_core::referenced_codes(&snapshot.profile));
    snapshot
}

/// The host answers for the Core that serves: which GEODATA files its rules
/// read, those it started with and then those it took in place, and which
/// policy it has, which moves with every change of it.
#[tokio::test]
async fn the_host_knows_what_the_serving_core_reads_and_which_policy_it_has() {
    const BY_COUNTRY: &str = "  - GEOIP,CN,DIRECT\n  - MATCH,DIRECT\n";
    let none = crate::geodata::GeoDataUse::default();
    let port = free_port();
    let source = Arc::new(std::sync::Mutex::new(reading_geodata(ruled_profile(
        port, "one", BY_COUNTRY,
    ))));
    let (host, _prepared) = host_reading(&source);
    assert_eq!(host.geodata_use(), none, "no Core serves");
    assert_eq!(host.core_policy(), None);

    apply_test_layers(&host, true, false).await.unwrap();
    let by_country = host.geodata_use();
    assert_ne!(by_country, none, "the rules the Core started with");
    let started = host.core_policy().expect("a Core serves");

    *source.lock().unwrap() = reading_geodata(ruled_profile(port, "two", OPEN));
    assert!(host.apply_rules_written("one").await.unwrap());
    assert_eq!(host.geodata_use(), none, "the rules it took in place");
    let edited = host.core_policy().expect("a Core serves");
    assert_eq!(edited.0, started.0, "the same Core");
    assert_ne!(edited.1, started.1, "with another policy");

    *source.lock().unwrap() = reading_geodata(ruled_profile(port, "three", BY_COUNTRY));
    assert!(host.apply_rules_written("two").await.unwrap());
    assert_eq!(host.geodata_use(), by_country);

    host.stop_user_runtime().await.unwrap();
    assert_eq!(host.geodata_use(), none);
    assert_eq!(host.core_policy(), None);
}

#[tokio::test]
async fn core_preparation_pins_capture_mtu_and_rejects_invalid_input() {
    let mut host = test_host(
        Arc::new(InMemoryCheckpointStore::new()),
        Arc::new(SnapshotAdapter::default()),
    );
    let snapshot = profile_network_settings("mtu", 7890, false, "*");
    host.configuration = Arc::new(move || Box::pin(std::future::ready(Ok(Some(snapshot.clone())))));
    let mut tun = spec(CaptureLayers {
        system_proxy: false,
        tun: true,
    })
    .unwrap();
    tun.platform.packet_capture.as_mut().unwrap().mtu = 1420;
    let started = host.core_start_spec(tun.clone()).await.unwrap();
    assert_eq!(started.prepared.unwrap().capture_mtu, 1420);
    tun.platform.packet_capture.as_mut().unwrap().mtu = 1279;
    assert!(host.core_start_spec(tun).await.is_err());
}

#[test]
fn profile_listener_loading_skips_absent_core_and_preserves_explicit_none_semantics() {
    let with_core = spec(CaptureLayers::NONE).unwrap();
    assert_eq!(
        runtime_spec_with_profile(with_core.clone(), None)
            .unwrap()
            .core
            .unwrap()
            .listen_addr,
        None
    );
    let mut no_core = with_core;
    no_core.core = None;
    assert_eq!(
        runtime_spec_with_profile(no_core.clone(), None).unwrap(),
        no_core
    );
}

fn excluding_snapshot(prefixes: &[&str]) -> crate::configuration::EffectiveConfigSnapshot {
    // A port nothing listens on, since the test Runtime binds it.
    let port = free_port();
    let mut snapshot = profile_network_settings("excluding", port, false, "*");
    snapshot.network.tun.route_exclude_address = prefixes
        .iter()
        .map(|prefix| prefix.parse().unwrap())
        .collect();
    snapshot
}

#[test]
fn exclusions_sit_on_the_capability_that_installs_the_default_route() {
    let excluded: Vec<IpPrefix> = vec!["192.168.0.0/16".parse().unwrap()];
    let tun = CaptureLayers {
        system_proxy: false,
        tun: true,
    };
    // Windows and Linux: the Route capability, and the kill switch lets the
    // same destinations through.
    let mut routed = spec(tun).unwrap();
    routed.platform.firewall = Some(egrio_runtime::FirewallSettings {
        kill_switch: true,
        allow_lan: true,
        excluded_prefixes: Vec::new(),
        fake_ip_prefixes: Vec::new(),
    });
    let routed = with_route_exclusions(routed, excluded.clone());
    assert_eq!(
        routed.platform.route.as_ref().unwrap().excluded_prefixes,
        excluded
    );
    assert_eq!(
        routed.platform.firewall.as_ref().unwrap().excluded_prefixes,
        excluded
    );
    assert!(routed
        .platform
        .packet_capture
        .as_ref()
        .unwrap()
        .excluded_prefixes
        .is_empty());
    routed.validate().unwrap();
    // Routes without a default route have nothing to exclude from.
    let mut partial = spec(tun).unwrap();
    partial.platform.route.as_mut().unwrap().default_route = false;
    assert_eq!(
        with_route_exclusions(partial.clone(), excluded.clone()),
        partial
    );
    // A capture that installs its own default route (macOS) carries them.
    let tunnel = RuntimeSpec::with_core(
        TEST_RUNTIME_ID,
        Some(RuntimeCoreSpec::default()),
        RuntimePlatformSpec {
            packet_capture: Some(PacketCaptureSettings {
                source: PacketCaptureSource::Tun,
                mtu: 1500,
                install_default_route: true,
                install_dns: true,
                excluded_prefixes: Vec::new(),
                fake_ip_prefixes: Vec::new(),
            }),
            ..RuntimePlatformSpec::default()
        },
    )
    .unwrap();
    let tunnel = with_route_exclusions(tunnel, excluded.clone());
    assert_eq!(
        tunnel.platform.packet_capture.unwrap().excluded_prefixes,
        excluded
    );
}

/// Switching a profile's DNS section off or on leaves what the Runtime is
/// asked for as it is, the fake-IP pool included, so the running Core
/// takes the change in place under the capture it has.
#[test]
fn the_dns_switch_asks_the_runtime_for_the_same_spec() {
    let composed = |enable: bool| {
        let yaml = format!(
            "mixed-port: 7890\ndns:\n  enable: {enable}\n  enhanced-mode: fake-ip\n  fake-ip-range: 10.42.0.1/16\nproxies: []\nrules: ['MATCH,DIRECT']\n"
        );
        crate::configuration::compose_profile("profile", "Profile", &yaml, &Default::default())
            .unwrap()
    };
    let tun = spec(CaptureLayers {
        system_proxy: true,
        tun: true,
    })
    .unwrap();
    let on = runtime_spec_with_profile(tun.clone(), Some(&composed(true))).unwrap();
    let off = runtime_spec_with_profile(tun, Some(&composed(false))).unwrap();
    assert_eq!(on, off);
    assert_eq!(
        on.platform.packet_capture.unwrap().fake_ip_prefixes[0],
        "10.42.0.0/16".parse().unwrap()
    );
}

#[test]
fn the_profile_fake_ip_pool_stays_inside_the_tunnel() {
    let mut snapshot = excluding_snapshot(&[]);
    snapshot.profile.dns.fake_ip_range = "10.42.0.1/16".parse().unwrap();
    let mut tun = spec(CaptureLayers {
        system_proxy: false,
        tun: true,
    })
    .unwrap();
    let expected: Vec<IpPrefix> = ["10.42.0.0/16", "fd11:5ca1:ab1e:1::a2a:0/112"]
        .iter()
        .map(|prefix| prefix.parse().unwrap())
        .collect();
    // Without a firewall layer the capture keeps them (macOS).
    let captured = runtime_spec_with_profile(tun.clone(), Some(&snapshot)).unwrap();
    assert_eq!(captured.platform.firewall, None);
    assert_eq!(
        captured.platform.packet_capture.unwrap().fake_ip_prefixes,
        expected
    );
    tun.platform.firewall = Some(egrio_runtime::FirewallSettings {
        kill_switch: true,
        allow_lan: true,
        excluded_prefixes: Vec::new(),
        fake_ip_prefixes: Vec::new(),
    });
    let firewalled = runtime_spec_with_profile(tun.clone(), Some(&snapshot)).unwrap();
    assert!(firewalled
        .platform
        .packet_capture
        .unwrap()
        .fake_ip_prefixes
        .is_empty());
    assert_eq!(
        runtime_spec_with_profile(tun.clone(), Some(&snapshot))
            .unwrap()
            .platform
            .firewall
            .unwrap()
            .fake_ip_prefixes,
        expected
    );
    assert!(runtime_spec_with_profile(tun, None)
        .unwrap()
        .platform
        .firewall
        .unwrap()
        .fake_ip_prefixes
        .is_empty());
}

#[test]
fn global_mode_keeps_every_destination_in_the_tunnel() {
    let snapshot = excluding_snapshot(&["192.168.0.0/16"]);
    for (mode, excluded) in [
        (TrafficPolicyMode::Rule, 1),
        (TrafficPolicyMode::Direct, 1),
        (TrafficPolicyMode::Global, 0),
    ] {
        assert_eq!(route_exclusions(&snapshot.network, mode).len(), excluded);
    }
    // A start takes the profile's own mode.
    let tun = spec(CaptureLayers {
        system_proxy: false,
        tun: true,
    })
    .unwrap();
    let excluded = |snapshot| {
        runtime_spec_with_profile(tun.clone(), Some(snapshot))
            .unwrap()
            .platform
            .route
            .unwrap()
            .excluded_prefixes
            .len()
    };
    assert_eq!(excluded(&snapshot), 1);
    let mut global = snapshot.clone();
    global.profile.traffic_policy_mode = TrafficPolicyMode::Global;
    assert_eq!(excluded(&global), 0);
}

#[tokio::test]
async fn the_running_tun_layer_takes_the_exclusions_of_the_core_mode_in_place() {
    let platform = Arc::new(InMemoryPlatform::new());
    let checkpoints: Arc<dyn CheckpointStore> = Arc::new(InMemoryCheckpointStore::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(checkpoints.clone())
        .platform(platform.clone())
        .core_config(Arc::new(TestCore))
        .build()
        .unwrap();
    let snapshot = excluding_snapshot(&["192.168.0.0/16", "fd7a:115c:a1e0::/48"]);
    let host = DesktopRuntime::with_host(
        TestHost {
            sdk,
            unprotected: AtomicBool::new(false),
        },
        checkpoints,
        Arc::default(),
        Arc::new(move || Box::pin(std::future::ready(Ok(Some(snapshot.clone()))))),
    );
    apply_test_layers(&host, false, true).await.unwrap();
    let runtime = host.existing_desktop_runtime().unwrap();
    let excluded = |runtime: &Runtime| {
        runtime
            .spec()
            .platform
            .route
            .unwrap()
            .excluded_prefixes
            .len()
    };
    assert_eq!(excluded(&runtime), 2);
    let core = sdk_core_generation(&host);
    host.reload_route_exclusions(&runtime, TrafficPolicyMode::Global)
        .await
        .unwrap();
    assert_eq!(excluded(&runtime), 0);
    host.reload_route_exclusions(&runtime, TrafficPolicyMode::Direct)
        .await
        .unwrap();
    assert_eq!(excluded(&runtime), 2);
    // Another layer's switch keeps the running mode's exclusions.
    apply_test_layers(&host, true, true).await.unwrap();
    assert_eq!(excluded(&runtime), 2);
    assert_eq!(sdk_core_generation(&host), core);
    apply_test_layers(&host, false, false).await.unwrap();
}

fn system_proxy_checkpoint() -> RecoveryCheckpoint {
    RecoveryCheckpoint::new(
        CheckpointId::new(),
        TEST_RUNTIME_ID,
        egrio_runtime::RuntimeGeneration::new(1),
        egrio_runtime::CheckpointOperation::Start,
        egrio_runtime::CheckpointPhase::Committed,
        vec![CapabilityCheckpoint {
            lease_key: PlatformLeaseKey::system_proxy(),
            schema_version: 3,
            payload: serde_json::Value::Null,
        }],
    )
    .unwrap()
}

#[tokio::test]
async fn legacy_outer_and_inner_checkpoints_are_quarantined_without_locking_startup() {
    let directory =
        std::env::temp_dir().join(format!("egrio-desktop-quarantine-{}", uuid::Uuid::new_v4()));
    let file_store = FileCheckpointStore::new(&directory);

    // 1. Legacy v2 outer checkpoint written by an older build.
    let outer_v2_id = CheckpointId::new();
    let mut outer_v2 = serde_json::to_value(StoredCheckpoint {
        checkpoint: system_proxy_checkpoint(),
        revision: CheckpointRevision::new(0),
    })
    .unwrap();
    outer_v2["checkpoint"]["id"] = serde_json::json!(outer_v2_id);
    outer_v2["checkpoint"]["schema_version"] = serde_json::json!(2);
    std::fs::create_dir_all(&directory).unwrap();
    let outer_v2_path = directory.join(format!("{}.json", outer_v2_id.as_uuid()));
    std::fs::write(&outer_v2_path, serde_json::to_vec(&outer_v2).unwrap()).unwrap();

    // 2. Outer v3 checkpoint containing a legacy v2 inner capability schema.
    let inner_v2_id = CheckpointId::new();
    let inner_v2 = RecoveryCheckpoint::new(
        inner_v2_id,
        TEST_RUNTIME_ID,
        egrio_runtime::RuntimeGeneration::new(1),
        egrio_runtime::CheckpointOperation::Start,
        egrio_runtime::CheckpointPhase::Committed,
        vec![CapabilityCheckpoint {
            lease_key: PlatformLeaseKey::system_proxy(),
            schema_version: 2,
            payload: serde_json::Value::Null,
        }],
    )
    .unwrap();
    file_store.create(inner_v2).await.unwrap();

    // Startup quarantine sets aside the outer-v2 checkpoint before listing.
    let set_aside = file_store.set_aside_unreadable().unwrap();
    assert_eq!(
        set_aside,
        vec![outer_v2_path.with_extension("json.unreadable")]
    );

    let checkpoints: Arc<dyn CheckpointStore> = Arc::new(file_store.clone());
    let platform = Arc::new(SnapshotAdapter::default());
    let mut host = test_host(checkpoints.clone(), platform.clone());
    host.file_checkpoints = Some(file_store.clone());

    // Desktop recovery quarantines the inner-v2 checkpoint and releases the lease
    // so capture layers turn on normally instead of locking into RecoveryRequired.
    host.recover().await.unwrap();
    assert!(checkpoints.list_unresolved().await.unwrap().is_empty());
    assert!(directory
        .join(format!("{}.json.unreadable", inner_v2_id.as_uuid()))
        .exists());

    apply_test_layers(&host, true, false).await.unwrap();
    assert!(host.capture_layers().system_proxy);
    apply_test_layers(&host, false, false).await.unwrap();

    let _ = std::fs::remove_dir_all(directory);
}

#[tokio::test]
async fn recovery_reads_no_configuration_and_restores_a_previous_session_once() {
    let checkpoints = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(SnapshotAdapter::default());
    platform.active.store(true, Ordering::SeqCst);
    checkpoints.create(system_proxy_checkpoint()).await.unwrap();
    let mut host = test_host(checkpoints.clone(), platform.clone());
    host.configuration = Arc::new(|| panic!("recovery must not load a profile"));

    host.recover().await.unwrap();
    assert!(!platform.active.load(Ordering::SeqCst));
    assert!(checkpoints.list_unresolved().await.unwrap().is_empty());
    assert!(host.runtime.get().is_none());

    // What is checkpointed from here on is this process's own session,
    // which a later call leaves alone.
    platform.active.store(true, Ordering::SeqCst);
    checkpoints.create(system_proxy_checkpoint()).await.unwrap();
    host.recover().await.unwrap();
    assert!(platform.active.load(Ordering::SeqCst));
    assert_eq!(checkpoints.list_unresolved().await.unwrap().len(), 1);
}

#[tokio::test]
async fn no_layer_turns_on_until_a_failed_recovery_succeeds() {
    let checkpoints = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(SnapshotAdapter::default());
    platform.active.store(true, Ordering::SeqCst);
    checkpoints.create(system_proxy_checkpoint()).await.unwrap();
    let host = test_host(checkpoints.clone(), platform.clone());

    // The launch goes on over a restore that failed.
    platform.fail_restore.store(true, Ordering::SeqCst);
    assert!(host.recover().await.is_err());
    assert_eq!(checkpoints.list_unresolved().await.unwrap().len(), 1);

    // Every switch tries it again first, and creates no Runtime over what
    // is not restored.
    let refused = apply_test_layers(&host, true, false).await.unwrap_err();
    assert!(
        refused.starts_with("restore the previous session's network: "),
        "{refused}"
    );
    assert!(host.runtime.get().is_none());
    assert_eq!(checkpoints.list_unresolved().await.unwrap().len(), 1);

    // The switch that finds the restore possible goes on to turn its layer on.
    platform.fail_restore.store(false, Ordering::SeqCst);
    apply_test_layers(&host, true, false).await.unwrap();
    assert!(host.capture_layers().system_proxy);
    apply_test_layers(&host, false, false).await.unwrap();
    assert!(checkpoints.list_unresolved().await.unwrap().is_empty());
}

#[tokio::test]
async fn passive_route_evaluation_does_not_initialize_the_runtime() {
    let host = test_host(
        Arc::new(InMemoryCheckpointStore::new()),
        Arc::new(SnapshotAdapter::default()),
    );

    assert!(host
        .evaluate_core_route(&egrio_core::RouteMatchInput::default())
        .await
        .unwrap()
        .is_none());
    assert_eq!(host.capture_layers(), CaptureLayers::NONE);
    assert!(host.runtime.get().is_none());
}

#[tokio::test]
async fn user_transition_is_shared_by_clones_and_independent_of_the_host_gate() {
    let host = test_host(
        Arc::new(InMemoryCheckpointStore::new()),
        Arc::new(SnapshotAdapter::default()),
    );
    let user = host.begin_user_transition().await;
    let transition = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        host.begin_host_transition(),
    )
    .await
    .unwrap()
    .unwrap();
    drop(transition);
    let waiting_host = host.clone();
    let waiting = tokio::spawn(async move { waiting_host.begin_user_transition().await });
    tokio::task::yield_now().await;
    assert!(!waiting.is_finished());
    drop(user);
    drop(waiting.await.unwrap());
}

#[tokio::test]
async fn user_restart_replaces_the_core_generation_and_applies_the_new_policy() {
    let checkpoints = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(SnapshotAdapter::default());
    let config = Arc::new(RestartCoreConfig::default());
    let host = test_host_with_core(checkpoints.clone(), platform.clone(), config.clone());
    apply_test_layers(&host, true, false).await.unwrap();
    let before = sdk_core_generation(&host);
    let _user = host.begin_user_transition().await;

    assert!(host.apply_active_profile().await.unwrap());

    assert!(sdk_core_generation(&host) > before);
    assert_eq!(config.loads.load(Ordering::SeqCst), 2);
    assert!(platform.active.load(Ordering::SeqCst));
    assert!(holds_background_activity(&host).await);
    assert_eq!(
        host.capture_layers(),
        CaptureLayers {
            system_proxy: true,
            tun: false
        }
    );
    assert_eq!(
        host.effective_core_policy().unwrap().traffic_policy_mode,
        egrio_core::TrafficPolicyMode::Global
    );
    assert_eq!(checkpoints.list_unresolved().await.unwrap().len(), 1);
    host.stop_user_runtime().await.unwrap();
}

#[tokio::test]
async fn user_restart_keeps_old_runtime_when_configuration_preparation_fails() {
    let config = Arc::new(RestartCoreConfig::default());
    let mut host = test_host_with_core(
        Arc::new(InMemoryCheckpointStore::new()),
        Arc::new(SnapshotAdapter::default()),
        config.clone(),
    );
    let settings = Arc::new(std::sync::Mutex::new(None));
    let loads = Arc::new(AtomicUsize::new(0));
    host.configuration = Arc::new({
        let settings = settings.clone();
        let loads = loads.clone();
        move || {
            loads.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::ready(Ok(settings.lock().unwrap().clone())))
        }
    });
    apply_test_layers(&host, true, false).await.unwrap();
    assert_eq!(loads.load(Ordering::SeqCst), 1);
    *settings.lock().unwrap() = Some(profile_network_settings("edited", 0, false, "*"));

    let error = host.apply_active_profile().await.unwrap_err();

    assert_eq!(error, UserError::MixedPortZero);
    assert_eq!(loads.load(Ordering::SeqCst), 2);
    assert_eq!(config.loads.load(Ordering::SeqCst), 1);
    assert_eq!(
        host.domain_status().unwrap().runtime.state,
        RuntimeState::Running
    );
    assert!(holds_background_activity(&host).await);
    host.stop_user_runtime().await.unwrap();
}

#[tokio::test]
async fn user_restart_never_revives_the_old_configuration_after_stop_or_start_failure() {
    for restore_failure in [false, true] {
        let checkpoints = Arc::new(InMemoryCheckpointStore::new());
        let platform = Arc::new(SnapshotAdapter::default());
        let config = Arc::new(RestartCoreConfig::default());
        let host = test_host_with_core(checkpoints.clone(), platform.clone(), config.clone());
        apply_test_layers(&host, true, false).await.unwrap();
        platform
            .fail_restore
            .store(restore_failure, Ordering::SeqCst);
        config.fail.store(!restore_failure, Ordering::SeqCst);

        assert!(host.apply_active_profile().await.is_err());

        let runtime = host.runtime.get().unwrap();
        if restore_failure {
            assert_eq!(
                config.loads.load(Ordering::SeqCst),
                1,
                "failed stop must not attempt the new start"
            );
            assert_eq!(runtime.status().state, RuntimeState::Degraded);
            assert!(holds_background_activity(&host).await);
            assert!(runtime
                .apply_core_with(|| panic!("old configuration must stay quiesced"))
                .await
                .is_err());
            platform.fail_restore.store(false, Ordering::SeqCst);
        } else {
            assert_eq!(config.loads.load(Ordering::SeqCst), 2);
            assert_eq!(runtime.status().state, RuntimeState::Stopped);
            assert_eq!(
                runtime.core_status().state,
                egrio_core::NativeCoreState::Stopped
            );
            assert!(!platform.active.load(Ordering::SeqCst));
            assert!(!holds_background_activity(&host).await);
        }
        host.stop_user_runtime().await.unwrap();
        assert!(checkpoints.list_unresolved().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn failed_user_stop_quiesces_the_core_and_retains_restore_evidence() {
    let checkpoints = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(SnapshotAdapter::default());
    let host = test_host(checkpoints.clone(), platform.clone());
    assert!(!host.apply_active_profile().await.unwrap());
    apply_test_layers(&host, true, false).await.unwrap();
    let runtime = host.runtime.get().unwrap().clone();
    platform.fail_restore.store(true, Ordering::SeqCst);

    assert!(host.stop_user_runtime().await.is_err());
    assert_eq!(runtime.status().state, RuntimeState::Degraded);
    assert!(host.apply_active_profile().await.is_err());
    assert!(runtime
        .apply_core_with(|| panic!("quiesced Core must not accept an update"))
        .await
        .is_err());
    assert!(holds_background_activity(&host).await);
    assert_eq!(checkpoints.list_unresolved().await.unwrap().len(), 1);

    platform.fail_restore.store(false, Ordering::SeqCst);
    host.stop_user_runtime().await.unwrap();
    assert_eq!(runtime.status().state, RuntimeState::Stopped);
    assert_eq!(
        runtime.core_status().state,
        egrio_core::NativeCoreState::Stopped
    );
    assert!(!holds_background_activity(&host).await);
    assert!(checkpoints.list_unresolved().await.unwrap().is_empty());
    // Failure cleanup never sets the terminal application-exit latch.
    apply_test_layers(&host, true, false).await.unwrap();
    host.shutdown().await.unwrap();
}

/// A user stop closes the Core first. When a restore then fails, the Runtime
/// takes down the rest of the capture, so the network stays up; TUN mode
/// carries nothing while its switch stays on, and the interruption says why
/// until a stop goes through.
#[tokio::test]
async fn a_failed_user_stop_takes_the_capture_down_and_says_tun_is_interrupted() {
    let checkpoints = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(checkpoints.clone())
        .platform(platform.clone())
        .core_config(Arc::new(TestCore))
        .build()
        .unwrap();
    let host = host_over(sdk, checkpoints.clone());
    apply_test_layers(&host, false, true).await.unwrap();
    assert!(platform.is_active(CapabilityKind::PacketCapture));
    // The route is restored before the capture.
    platform.fail_next_restore(CapabilityKind::Route, "injected route restore failure");

    assert!(host.stop_user_runtime().await.is_err());
    assert!(!platform.is_active(CapabilityKind::PacketCapture));
    assert!(host.capture_layers().tun);
    assert!(host.tun_interruption().is_some_and(|reason| reason
        .to_string()
        .contains("injected route restore failure")));

    host.stop_user_runtime().await.unwrap();
    assert_eq!(host.capture_layers(), CaptureLayers::NONE);
    assert_eq!(host.tun_interruption(), None);
    assert!(checkpoints.list_unresolved().await.unwrap().is_empty());
}

#[tokio::test]
async fn failed_user_stop_releases_activity_after_verified_restore_with_metadata_residue() {
    let checkpoints = Arc::new(FailOnceDeleteStore {
        inner: InMemoryCheckpointStore::new(),
        delete_calls: AtomicUsize::new(0),
    });
    let platform = Arc::new(SnapshotAdapter::default());
    let host = test_host(checkpoints.clone(), platform.clone());
    apply_test_layers(&host, true, false).await.unwrap();

    assert!(host.stop_user_runtime().await.is_err());
    assert!(!platform.active.load(Ordering::SeqCst));
    assert!(!holds_background_activity(&host).await);

    host.stop_user_runtime().await.unwrap();
    assert!(checkpoints.list_unresolved().await.unwrap().is_empty());
    assert_eq!(
        host.runtime.get().unwrap().core_status().state,
        egrio_core::NativeCoreState::Stopped
    );
}

#[tokio::test]
async fn shutdown_waits_for_a_transition_and_closes_future_admission() {
    let host = test_host(
        Arc::new(InMemoryCheckpointStore::new()),
        Arc::new(SnapshotAdapter::default()),
    );
    let transition = host.begin_host_transition().await.unwrap();
    let shutdown_host = host.clone();
    let shutdown = tokio::spawn(async move { shutdown_host.shutdown().await });

    tokio::task::yield_now().await;
    assert!(!shutdown.is_finished());
    drop(transition);
    assert!(shutdown.await.unwrap().is_ok());
    assert!(host.begin_host_transition().await.is_err());
    assert!(apply_test_layers(&host, true, false).await.is_err());
    assert!(host.runtime.get().is_none());
    // Stopping stays possible while the host shuts down.
    host.stop_user_runtime().await.unwrap();
}

#[tokio::test]
async fn system_proxy_layer_add_and_remove_drive_one_fixed_runtime() {
    let platform = Arc::new(SnapshotAdapter::default());
    let host = test_host(Arc::new(InMemoryCheckpointStore::new()), platform.clone());

    apply_test_layers(&host, true, false).await.unwrap();
    assert!(holds_background_activity(&host).await);
    let running = host.domain_status().unwrap();
    assert_eq!(running.runtime.id, TEST_RUNTIME_ID);
    assert!(running.spec.platform.system_proxy.is_some());
    assert!(platform.active.load(Ordering::SeqCst));
    apply_test_layers(&host, false, false).await.unwrap();
    assert!(!holds_background_activity(&host).await);
    assert!(!platform.active.load(Ordering::SeqCst));
    assert_eq!(
        host.domain_status().unwrap().runtime.state,
        RuntimeState::Stopped
    );
    assert_eq!(host.capture_layers(), CaptureLayers::NONE);
}

#[tokio::test]
async fn failed_system_proxy_restore_retains_the_runtime_for_retry() {
    let checkpoints = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(SnapshotAdapter::default());
    let host = test_host(checkpoints.clone(), platform.clone());

    apply_test_layers(&host, true, false).await.unwrap();
    assert!(holds_background_activity(&host).await);
    platform.fail_restore.store(true, Ordering::SeqCst);
    assert!(apply_test_layers(&host, false, false).await.is_err());
    assert!(holds_background_activity(&host).await);
    assert_eq!(checkpoints.list_unresolved().await.unwrap().len(), 1);
    platform.fail_restore.store(false, Ordering::SeqCst);
    apply_test_layers(&host, false, false).await.unwrap();
    assert!(!holds_background_activity(&host).await);
    assert!(checkpoints.list_unresolved().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_failed_shutdown_can_be_retried_and_releases_the_activity() {
    let platform = Arc::new(SnapshotAdapter::default());
    let host = test_host(Arc::new(InMemoryCheckpointStore::new()), platform.clone());

    apply_test_layers(&host, true, false).await.unwrap();
    assert!(holds_background_activity(&host).await);

    // Exit with the OS restore failing: the activity is deliberately kept so
    // a retry has something to release.
    platform.fail_restore.store(true, Ordering::SeqCst);
    host.shutdown()
        .await
        .expect_err("restore failure must surface");
    assert!(holds_background_activity(&host).await);

    // The retry must be able to run — a shutdown that latched itself shut
    // would strand the activity for the rest of the process's life.
    platform.fail_restore.store(false, Ordering::SeqCst);
    host.shutdown()
        .await
        .expect("shutdown retry after a restore failure");
    assert!(!holds_background_activity(&host).await);
}

mod rule_download;
