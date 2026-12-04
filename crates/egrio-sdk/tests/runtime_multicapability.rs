mod support;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use egrio_runtime::{
    CapabilityErrorCode, CapabilityKind, CheckpointPhase, CheckpointStore, ConfigurationPhase,
    DnsSettings, FirewallSettings, PacketCaptureSettings, PacketCaptureSource, PlatformLeaseKey,
    PlatformLeaseState, RouteSettings, Runtime, RuntimeConfigurationChange, RuntimeCoreSpec,
    RuntimeId, RuntimePlatformSpec, RuntimeReloadError, RuntimeResource, RuntimeResourceOutcome,
    RuntimeSpec, RuntimeStartError, RuntimeState, SystemProxyEndpoint, SystemProxySettings,
    SystemProxySpec,
};
use egrio_sdk::{EgrioSdk, InMemoryCheckpointStore, InMemoryPlatform};
use support::TestCoreConfig;
use uuid::Uuid;

fn core_config() -> Arc<TestCoreConfig> {
    Arc::new(TestCoreConfig("multicapability-test"))
}

fn spec(id: u128, revision: u16) -> RuntimeSpec {
    RuntimeSpec::new(
        RuntimeId::from_uuid(Uuid::from_u128(id)),
        RuntimePlatformSpec {
            system_proxy: Some(SystemProxySpec::from_settings(SystemProxySettings {
                http_proxy: Some(SocketAddr::from(([127, 0, 0, 1], 7000 + revision))),
                https_proxy: None,
                bypass: vec![format!("revision-{revision}")],
            })),
            route: Some(RouteSettings {
                default_route: true,
                excluded_prefixes: Vec::new(),
            }),
            dns: Some(DnsSettings {
                servers: vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, revision as u8))],
                search_domains: Vec::new(),
            }),
            firewall: Some(FirewallSettings {
                kill_switch: true,
                allow_lan: revision.is_multiple_of(2),
                excluded_prefixes: Vec::new(),
                fake_ip_prefixes: Vec::new(),
            }),
            ..RuntimePlatformSpec::default()
        },
    )
    .unwrap()
}

fn spec_without_system_proxy(id: u128, revision: u16) -> RuntimeSpec {
    let mut value = spec(id, revision);
    value.platform.system_proxy = None;
    value
}

fn system_proxy_only_spec(id: u128, revision: u16) -> RuntimeSpec {
    RuntimeSpec::new(
        RuntimeId::from_uuid(Uuid::from_u128(id)),
        RuntimePlatformSpec {
            system_proxy: Some(SystemProxySpec::from_settings(SystemProxySettings {
                http_proxy: Some(SocketAddr::from(([127, 0, 0, 1], 7000 + revision))),
                https_proxy: None,
                bypass: vec![format!("revision-{revision}")],
            })),
            ..RuntimePlatformSpec::default()
        },
    )
    .unwrap()
}

fn empty_spec(id: u128) -> RuntimeSpec {
    RuntimeSpec::new(
        RuntimeId::from_uuid(Uuid::from_u128(id)),
        RuntimePlatformSpec::default(),
    )
    .unwrap()
}

fn core_only_spec(id: u128) -> RuntimeSpec {
    RuntimeSpec::with_core(
        RuntimeId::from_uuid(Uuid::from_u128(id)),
        Some(RuntimeCoreSpec::default()),
        RuntimePlatformSpec::default(),
    )
    .unwrap()
}

fn core_system_proxy_spec(id: u128) -> RuntimeSpec {
    RuntimeSpec::with_core(
        RuntimeId::from_uuid(Uuid::from_u128(id)),
        Some(RuntimeCoreSpec::default()),
        RuntimePlatformSpec {
            system_proxy: Some(SystemProxySpec {
                http_proxy: Some(SystemProxyEndpoint::CoreListener),
                https_proxy: None,
                bypass: Vec::new(),
            }),
            ..RuntimePlatformSpec::default()
        },
    )
    .unwrap()
}

fn packet_spec(id: u128) -> RuntimeSpec {
    RuntimeSpec::with_core(
        RuntimeId::from_uuid(Uuid::from_u128(id)),
        Some(egrio_runtime::RuntimeCoreSpec::default()),
        RuntimePlatformSpec {
            packet_capture: Some(PacketCaptureSettings {
                mtu: 1500,
                source: PacketCaptureSource::Tun,
                install_default_route: true,
                install_dns: false,
                excluded_prefixes: Vec::new(),
                fake_ip_prefixes: Vec::new(),
            }),
            ..RuntimePlatformSpec::default()
        },
    )
    .unwrap()
}

fn all_active(platform: &InMemoryPlatform) -> bool {
    platform.is_active(CapabilityKind::SystemProxy)
        && platform.is_active(CapabilityKind::Route)
        && platform.is_active(CapabilityKind::Dns)
        && platform.is_active(CapabilityKind::Firewall)
}

#[tokio::test]
async fn one_runtime_transaction_starts_and_stops_all_mutable_capabilities() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(spec(100, 1)).await.unwrap();

    runtime.start().await.unwrap();
    assert!(all_active(platform.as_ref()));
    let checkpoints = store.list_unresolved().await.unwrap();
    assert_eq!(checkpoints.len(), 1);
    assert_eq!(checkpoints[0].checkpoint.capabilities.len(), 4);

    runtime.stop().await.unwrap();
    assert!(!platform.is_active(CapabilityKind::SystemProxy));
    assert!(!platform.is_active(CapabilityKind::Route));
    assert!(!platform.is_active(CapabilityKind::Dns));
    assert!(!platform.is_active(CapabilityKind::Firewall));
    assert!(store.list_unresolved().await.unwrap().is_empty());
}

#[tokio::test]
async fn partial_start_is_rolled_back_in_one_runtime_transaction() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    platform.fail_next_apply(CapabilityKind::Route, "injected partial apply");
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(spec(101, 1)).await.unwrap();

    assert!(runtime.start().await.is_err());
    assert_eq!(runtime.status().state, RuntimeState::Created);
    assert!(!platform.is_active(CapabilityKind::SystemProxy));
    assert!(!platform.is_active(CapabilityKind::Route));
    assert!(store.list_unresolved().await.unwrap().is_empty());
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::Available
    );
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::default_route()).state,
        PlatformLeaseState::Available
    );
}

#[tokio::test]
async fn unverified_start_apply_is_rolled_back_without_committing() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    platform.unverify_next_apply(CapabilityKind::Route);
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(spec(115, 1)).await.unwrap();

    assert!(matches!(
        runtime.start().await.unwrap_err(),
        RuntimeStartError::Capability(error) if error.code == CapabilityErrorCode::ApplyFailed
    ));
    assert_eq!(runtime.status().state, RuntimeState::Created);
    assert_eq!(runtime.status().generation.get(), 0);
    assert!(!platform.is_active(CapabilityKind::SystemProxy));
    assert!(!platform.is_active(CapabilityKind::Route));
    assert!(!platform.is_active(CapabilityKind::Dns));
    assert!(!platform.is_active(CapabilityKind::Firewall));
    assert!(store.list_unresolved().await.unwrap().is_empty());
    for key in [
        PlatformLeaseKey::kill_switch(),
        PlatformLeaseKey::default_route(),
        PlatformLeaseKey::system_dns(),
        PlatformLeaseKey::system_proxy(),
    ] {
        assert_eq!(sdk.lease_status(&key).state, PlatformLeaseState::Available);
    }
}

#[tokio::test]
async fn multi_capability_reload_publishes_one_generation_or_keeps_the_old_one() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store)
        .platform(platform.clone())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(spec(102, 1)).await.unwrap();
    runtime.start().await.unwrap();

    runtime.reload(spec(102, 2)).await.unwrap();
    assert_eq!(runtime.status().generation.get(), 2);
    assert_eq!(runtime.spec(), spec(102, 2));

    platform.fail_next_apply(CapabilityKind::Dns, "injected uncertain reload");
    assert!(matches!(
        runtime.reload(spec(102, 3)).await.unwrap_err(),
        RuntimeReloadError::Capability { .. }
    ));
    assert_eq!(runtime.status().state, RuntimeState::Running);
    assert_eq!(runtime.status().generation.get(), 2);
    assert_eq!(runtime.spec(), spec(102, 2));
}

#[tokio::test]
async fn reload_can_restore_and_release_only_the_system_proxy_capability() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(spec(104, 1)).await.unwrap();
    runtime.start().await.unwrap();

    let report = runtime
        .reload(spec_without_system_proxy(104, 1))
        .await
        .unwrap();

    assert!(report.committed);
    assert_eq!(report.generation.get(), 2);
    assert_eq!(runtime.spec(), spec_without_system_proxy(104, 1));
    assert!(!platform.is_active(CapabilityKind::SystemProxy));
    assert!(platform.is_active(CapabilityKind::Route));
    assert!(platform.is_active(CapabilityKind::Dns));
    assert!(platform.is_active(CapabilityKind::Firewall));
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::Available
    );
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::default_route()).state,
        PlatformLeaseState::Held
    );
    let stored = store.list_unresolved().await.unwrap().pop().unwrap();
    assert!(!stored
        .checkpoint
        .leases
        .contains(&PlatformLeaseKey::system_proxy()));
    assert!(!stored
        .checkpoint
        .capabilities
        .iter()
        .any(|capability| capability.lease_key == PlatformLeaseKey::system_proxy()));

    runtime.stop().await.unwrap();
}

#[tokio::test]
async fn reload_acquires_and_expands_leases_for_added_capabilities() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(empty_spec(108)).await.unwrap();
    runtime.start().await.unwrap();

    runtime
        .reload(system_proxy_only_spec(108, 1))
        .await
        .expect("add the first platform capability");
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::Held
    );

    let report = runtime
        .reload(spec(108, 1))
        .await
        .expect("expand the existing grant atomically");

    assert!(report.committed);
    assert!(report.resources.resources.iter().any(|change| {
        change.resource
            == RuntimeResource::Platform {
                capability: CapabilityKind::SystemProxy,
            }
            && change.outcome == RuntimeResourceOutcome::Retained
    }));
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::default_route()).state,
        PlatformLeaseState::Held
    );
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_dns()).state,
        PlatformLeaseState::Held
    );
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::kill_switch()).state,
        PlatformLeaseState::Held
    );
    assert_eq!(
        store
            .list_unresolved()
            .await
            .unwrap()
            .pop()
            .unwrap()
            .checkpoint
            .capabilities
            .len(),
        4
    );
    runtime.stop().await.unwrap();
}

#[tokio::test]
async fn failed_added_capability_rolls_back_expanded_lease_and_old_generation() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .build()
        .unwrap();
    let runtime = sdk
        .create_runtime(system_proxy_only_spec(113, 1))
        .await
        .unwrap();
    runtime.start().await.unwrap();
    platform.fail_next_apply(CapabilityKind::Route, "injected added route failure");

    let error = runtime.reload(spec(113, 1)).await.unwrap_err();

    assert!(matches!(error, RuntimeReloadError::Capability { .. }));
    assert_eq!(runtime.status().state, RuntimeState::Running);
    assert_eq!(runtime.status().generation.get(), 1);
    assert_eq!(runtime.spec(), system_proxy_only_spec(113, 1));
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::Held
    );
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::default_route()).state,
        PlatformLeaseState::Available
    );
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_dns()).state,
        PlatformLeaseState::Available
    );
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::kill_switch()).state,
        PlatformLeaseState::Available
    );
    assert_eq!(
        store
            .list_unresolved()
            .await
            .unwrap()
            .pop()
            .unwrap()
            .checkpoint
            .capabilities
            .len(),
        1
    );
    runtime.stop().await.unwrap();
}

#[tokio::test]
async fn reload_adds_and_removes_the_runtime_owned_core_topology() {
    let sdk = EgrioSdk::builder()
        .checkpoint_store(Arc::new(InMemoryCheckpointStore::new()))
        .core_config(core_config())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(empty_spec(109)).await.unwrap();
    runtime.start().await.unwrap();

    let added = runtime.reload(core_only_spec(109)).await.unwrap();
    assert!(added.committed);
    assert_eq!(
        runtime.core_status().state,
        egrio_core::NativeCoreState::Running
    );
    assert_eq!(runtime.status().generation.get(), 2);

    let removed = runtime.reload(empty_spec(109)).await.unwrap();
    assert!(removed.committed);
    assert_eq!(
        runtime.core_status().state,
        egrio_core::NativeCoreState::Stopped
    );
    assert_eq!(runtime.status().generation.get(), 3);
    runtime.stop().await.unwrap();
}

#[tokio::test]
async fn a_core_started_alone_survives_network_capability_add_and_restore() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .core_config(core_config())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(core_only_spec(110)).await.unwrap();
    runtime.start().await.unwrap();
    let listener = runtime.core_status().listen_addr.clone();

    runtime.reload(core_system_proxy_spec(110)).await.unwrap();
    assert!(platform.is_active(CapabilityKind::SystemProxy));
    runtime.reload(core_only_spec(110)).await.unwrap();

    assert_eq!(
        runtime.core_status().state,
        egrio_core::NativeCoreState::Running
    );
    assert_eq!(runtime.core_status().listen_addr, listener);
    assert!(!platform.is_active(CapabilityKind::SystemProxy));
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::Available
    );
    assert!(store.list_unresolved().await.unwrap().is_empty());
    runtime.stop().await.unwrap();
}

#[tokio::test]
async fn runtime_owned_core_stops_after_complete_restore() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .core_config(core_config())
        .build()
        .unwrap();
    let runtime = sdk
        .create_runtime(core_system_proxy_spec(111))
        .await
        .unwrap();
    runtime.start().await.unwrap();

    runtime.stop().await.unwrap();

    assert_eq!(
        runtime.core_status().state,
        egrio_core::NativeCoreState::Stopped
    );
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::Available
    );
    assert!(store.list_unresolved().await.unwrap().is_empty());
}

#[tokio::test]
async fn os_restore_failure_retains_core_checkpoint_and_lease() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .core_config(core_config())
        .build()
        .unwrap();
    let runtime = sdk
        .create_runtime(core_system_proxy_spec(112))
        .await
        .unwrap();
    runtime.start().await.unwrap();
    platform.fail_next_restore(CapabilityKind::SystemProxy, "injected restore failure");

    assert!(matches!(
        runtime.reload(core_only_spec(112)).await.unwrap_err(),
        RuntimeReloadError::RecoveryRequired { .. }
    ));

    assert_eq!(runtime.status().state, RuntimeState::Degraded);
    assert_eq!(runtime.status().generation.get(), 1);
    assert_eq!(
        runtime.core_status().state,
        egrio_core::NativeCoreState::Running
    );
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::RecoveryRequired
    );
    assert_eq!(
        store
            .list_unresolved()
            .await
            .unwrap()
            .pop()
            .unwrap()
            .checkpoint
            .phase,
        CheckpointPhase::RecoveryRequired
    );
}

#[tokio::test]
async fn reload_can_restore_and_release_the_complete_platform_topology() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .build()
        .unwrap();
    let runtime = sdk
        .create_runtime(system_proxy_only_spec(107, 1))
        .await
        .unwrap();
    runtime.start().await.unwrap();
    assert!(platform.is_active(CapabilityKind::SystemProxy));

    let report = runtime.reload(empty_spec(107)).await.unwrap();

    assert!(report.committed);
    assert_eq!(runtime.status().state, RuntimeState::Running);
    assert_eq!(runtime.status().generation.get(), 2);
    assert_eq!(runtime.spec(), empty_spec(107));
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::Available
    );
    assert!(!platform.is_active(CapabilityKind::SystemProxy));
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::Available
    );
    assert!(store.list_unresolved().await.unwrap().is_empty());
    runtime.stop().await.unwrap();
}

/// The Core with its listener as the system proxy, DNS, the route and the
/// firewall: a stop restores them in that order.
fn core_capture_spec(id: u128) -> RuntimeSpec {
    let mut platform = spec(id, 1).platform;
    platform.system_proxy = Some(SystemProxySpec {
        http_proxy: Some(SystemProxyEndpoint::CoreListener),
        https_proxy: None,
        bypass: Vec::new(),
    });
    RuntimeSpec::with_core(
        RuntimeId::from_uuid(Uuid::from_u128(id)),
        Some(RuntimeCoreSpec::default()),
        platform,
    )
    .unwrap()
}

fn active(platform: &InMemoryPlatform) -> [bool; 4] {
    [
        platform.is_active(CapabilityKind::SystemProxy),
        platform.is_active(CapabilityKind::Dns),
        platform.is_active(CapabilityKind::Route),
        platform.is_active(CapabilityKind::Firewall),
    ]
}

/// While the Core serves, the stop ends at the restore that fails: what it
/// has not reached stays applied and goes on working, and the next stop
/// restores it.
#[tokio::test]
async fn a_failed_restore_under_a_serving_core_ends_the_stop_there() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .core_config(core_config())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(core_capture_spec(113)).await.unwrap();
    runtime.start().await.unwrap();
    platform.fail_next_restore(CapabilityKind::Dns, "injected DNS restore failure");

    let error = runtime.stop().await.unwrap_err();
    assert!(
        error.to_string().contains("injected DNS restore failure"),
        "{error}"
    );
    assert_eq!(runtime.status().state, RuntimeState::Degraded);
    assert_eq!(
        runtime.core_status().state,
        egrio_core::NativeCoreState::Running
    );
    assert_eq!(active(platform.as_ref()), [false, true, true, true]);

    runtime.stop().await.unwrap();
    assert_eq!(runtime.status().state, RuntimeState::Stopped);
    assert_eq!(active(platform.as_ref()), [false; 4]);
    assert!(store.list_unresolved().await.unwrap().is_empty());
}

/// A host that closed the Core left nobody to read what stays applied, so
/// the stop restores what comes after the restore that fails all the same.
#[tokio::test]
async fn a_failed_restore_behind_a_closed_core_does_not_keep_the_rest_applied() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .core_config(core_config())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(core_capture_spec(114)).await.unwrap();
    runtime.start().await.unwrap();
    runtime.quiesce_core().await.unwrap();
    platform.fail_next_restore(CapabilityKind::Dns, "injected DNS restore failure");

    let error = runtime.stop().await.unwrap_err();
    assert!(
        error.to_string().contains("injected DNS restore failure"),
        "{error}"
    );
    assert_eq!(runtime.status().state, RuntimeState::Degraded);
    assert_eq!(active(platform.as_ref()), [false, true, false, false]);
    let pending = store
        .list_unresolved()
        .await
        .unwrap()
        .pop()
        .unwrap()
        .checkpoint;
    assert_eq!(pending.phase, CheckpointPhase::RecoveryRequired);
    assert_eq!(pending.leases, [PlatformLeaseKey::system_dns()]);
    assert_eq!(pending.capabilities.len(), 1);
    platform.fail_next_restore(CapabilityKind::Route, "already restored");

    runtime.stop().await.unwrap();
    assert_eq!(runtime.status().state, RuntimeState::Stopped);
    assert_eq!(active(platform.as_ref()), [false; 4]);
    assert!(store.list_unresolved().await.unwrap().is_empty());
}

/// The platform session's connection health, ended by the test.
#[derive(Debug)]
struct SessionHealth(tokio::sync::watch::Receiver<bool>);

impl egrio_runtime::ConnectionHealth for SessionHealth {
    fn wait_disconnected<'a>(&'a self) -> egrio_runtime::ConnectionHealthFuture<'a> {
        let mut ended = self.0.clone();
        Box::pin(async move {
            let _ = ended.wait_for(|ended| *ended).await;
        })
    }
}

/// Behind a closed Core too, a restore that fails with the platform session
/// gone is the last one asked of that session: the service behind it released
/// what it held.
#[tokio::test]
async fn a_restore_that_fails_with_the_session_gone_asks_it_for_nothing_more() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let (end_session, session) = tokio::sync::watch::channel(false);
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .core_config(core_config())
        .connection_health(Arc::new(SessionHealth(session)))
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(core_capture_spec(115)).await.unwrap();
    runtime.start().await.unwrap();
    runtime.quiesce_core().await.unwrap();
    end_session.send_replace(true);
    platform.fail_next_restore(CapabilityKind::Dns, "the service is gone");

    runtime.stop().await.unwrap_err();
    assert_eq!(runtime.status().state, RuntimeState::Degraded);
    assert_eq!(active(platform.as_ref()), [false, true, true, true]);

    end_session.send_replace(false);
    runtime.stop().await.unwrap();
    assert_eq!(runtime.status().state, RuntimeState::Stopped);
    assert_eq!(active(platform.as_ref()), [false; 4]);
    assert!(store.list_unresolved().await.unwrap().is_empty());
}

/// A Core whose listener may take a stand-in port, with a system proxy that
/// names the listener.
fn listener_proxy_spec(id: u128) -> RuntimeSpec {
    RuntimeSpec::with_core(
        RuntimeId::from_uuid(Uuid::from_u128(id)),
        Some(RuntimeCoreSpec {
            listen_port_fallback: true,
            ..RuntimeCoreSpec::default()
        }),
        core_system_proxy_spec(id).platform,
    )
    .unwrap()
}

fn listener(runtime: &Runtime) -> SocketAddr {
    let bound = runtime.core_status().listen_addr.unwrap();
    bound.parse().unwrap()
}

/// Where the platform's system proxy points.
fn proxied_to(platform: &InMemoryPlatform) -> Option<SocketAddr> {
    platform.system_proxy_settings()?.http_proxy
}

/// A loopback port nothing listens on.
async fn free_port() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap()
}

/// Held by the tests that have a taken port stood in for and by those that
/// free a port to ask for it: a stand-in is the next free port above the
/// taken one, which is where a port just freed lies.
static PORT_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn a_listener_that_moves_to_another_port_takes_the_system_proxy_along() {
    let _ports = PORT_TESTS.lock().await;
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .core_config(core_config())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(listener_proxy_spec(140)).await.unwrap();
    let started = runtime.start().await.unwrap();
    let before = listener(&runtime);
    assert_eq!(proxied_to(&platform), Some(before));
    let next = free_port().await;

    let moved = runtime
        .configure(RuntimeConfigurationChange::Listener(next), || Ok(()))
        .await;

    assert_eq!(moved.phase, ConfigurationPhase::Applied, "{moved:?}");
    assert_eq!(moved.generation, started.generation);
    assert_eq!(listener(&runtime), next);
    assert_eq!(proxied_to(&platform), Some(next));
    assert_eq!(runtime.spec().core.unwrap().listen_addr, Some(next));
    assert!(tokio::net::TcpStream::connect(before).await.is_err());
    let stored = store.list_unresolved().await.unwrap().pop().unwrap();
    assert_eq!(stored.checkpoint.phase, CheckpointPhase::Committed);

    runtime.stop().await.unwrap();
    assert_eq!(proxied_to(&platform), None);
    assert!(store.list_unresolved().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_port_another_program_holds_is_stood_in_for_and_the_system_proxy_names_the_stand_in() {
    let _ports = PORT_TESTS.lock().await;
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(Arc::new(InMemoryCheckpointStore::new()))
        .platform(platform.clone())
        .core_config(core_config())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(listener_proxy_spec(141)).await.unwrap();
    runtime.start().await.unwrap();
    let holder = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let taken = holder.local_addr().unwrap();

    let moved = runtime
        .configure(RuntimeConfigurationChange::Listener(taken), || Ok(()))
        .await;

    assert_eq!(moved.phase, ConfigurationPhase::Applied, "{moved:?}");
    let serving = listener(&runtime);
    assert_ne!(serving.port(), taken.port());
    assert_eq!(proxied_to(&platform), Some(serving));
    // The spec keeps asking for the port the profile names.
    assert_eq!(runtime.spec().core.unwrap().listen_addr, Some(taken));
    let fallback = runtime.core_status().listener_fallback.unwrap();
    assert_eq!(fallback.requested, taken.to_string());
    runtime.stop().await.unwrap();
}

#[tokio::test]
async fn a_system_proxy_that_cannot_follow_sends_the_listener_back() {
    let _ports = PORT_TESTS.lock().await;
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .core_config(core_config())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(listener_proxy_spec(142)).await.unwrap();
    runtime.start().await.unwrap();
    let before = listener(&runtime);
    let committed = store.list_unresolved().await.unwrap().pop().unwrap();
    platform.fail_next_apply(CapabilityKind::SystemProxy, "the settings refuse the write");

    let failed = runtime
        .configure(
            RuntimeConfigurationChange::Listener(free_port().await),
            || Ok(()),
        )
        .await;

    assert_eq!(failed.phase, ConfigurationPhase::PendingApply, "{failed:?}");
    assert_eq!(listener(&runtime), before);
    assert_eq!(proxied_to(&platform), Some(before));
    assert_eq!(runtime.spec().core.unwrap().listen_addr, Some(before));
    drop(tokio::net::TcpStream::connect(before).await.unwrap());
    let stored = store.list_unresolved().await.unwrap().pop().unwrap();
    assert_eq!(stored.checkpoint, committed.checkpoint);

    runtime.stop().await.unwrap();
    assert_eq!(proxied_to(&platform), None);
    assert!(store.list_unresolved().await.unwrap().is_empty());
}

#[derive(Debug)]
struct StealOldPortOnApplyProxy {
    inner: Arc<InMemoryPlatform>,
    old_port: SocketAddr,
    stolen: std::sync::Mutex<Option<std::net::TcpListener>>,
}

impl egrio_runtime::SystemProxyControl for StealOldPortOnApplyProxy {
    fn prepare<'a>(
        &'a self,
        settings: &'a egrio_runtime::SystemProxySettings,
    ) -> egrio_runtime::CapabilityFuture<'a, egrio_runtime::CapabilityCheckpoint> {
        egrio_runtime::SystemProxyControl::prepare(self.inner.as_ref(), settings)
    }
    fn apply<'a>(
        &'a self,
        settings: &'a egrio_runtime::SystemProxySettings,
    ) -> egrio_runtime::CapabilityFuture<'a, egrio_runtime::CapabilityOperationReport> {
        Box::pin(async move {
            if settings.http_proxy != Some(self.old_port) {
                let holder = std::net::TcpListener::bind(self.old_port).unwrap();
                *self.stolen.lock().unwrap() = Some(holder);
                return Err(egrio_runtime::CapabilityError::new(
                    CapabilityKind::SystemProxy,
                    egrio_runtime::CapabilityErrorCode::ApplyFailed,
                    "injected proxy move failure",
                ));
            }
            egrio_runtime::SystemProxyControl::apply(self.inner.as_ref(), settings).await
        })
    }
    fn restore<'a>(
        &'a self,
        checkpoint: &'a egrio_runtime::CapabilityCheckpoint,
    ) -> egrio_runtime::CapabilityFuture<'a, egrio_runtime::CapabilityOperationReport> {
        egrio_runtime::SystemProxyControl::restore(self.inner.as_ref(), checkpoint)
    }
    fn applying_checkpoint(
        &self,
        current: &egrio_runtime::CapabilityCheckpoint,
        prepared: &egrio_runtime::CapabilityCheckpoint,
    ) -> Result<egrio_runtime::CapabilityCheckpoint, egrio_runtime::CapabilityError> {
        egrio_runtime::SystemProxyControl::applying_checkpoint(
            self.inner.as_ref(),
            current,
            prepared,
        )
    }
    fn committed_checkpoint(
        &self,
        applying: &egrio_runtime::CapabilityCheckpoint,
        prepared: &egrio_runtime::CapabilityCheckpoint,
    ) -> Result<egrio_runtime::CapabilityCheckpoint, egrio_runtime::CapabilityError> {
        egrio_runtime::SystemProxyControl::committed_checkpoint(
            self.inner.as_ref(),
            applying,
            prepared,
        )
    }
}

#[tokio::test]
async fn failed_listener_return_after_proxy_rollback_restores_original_checkpoint_and_degrades() {
    let _ports = PORT_TESTS.lock().await;
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let initial_port = free_port().await;
    let proxy = Arc::new(StealOldPortOnApplyProxy {
        inner: platform.clone(),
        old_port: initial_port,
        stolen: std::sync::Mutex::new(None),
    });
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .system_proxy(proxy.clone())
        .core_config(core_config())
        .build()
        .unwrap();
    let spec = RuntimeSpec::with_core(
        RuntimeId::from_uuid(Uuid::from_u128(143)),
        Some(RuntimeCoreSpec {
            listen_addr: Some(initial_port),
            dns_listen_addr: None,
            listen_port_fallback: false,
        }),
        core_system_proxy_spec(143).platform,
    )
    .unwrap();
    let runtime = sdk.create_runtime(spec).await.unwrap();
    runtime.start().await.unwrap();
    assert_eq!(listener(&runtime), initial_port);
    let committed = store.list_unresolved().await.unwrap().pop().unwrap();
    let next_port = free_port().await;

    let failed = runtime
        .configure(RuntimeConfigurationChange::Listener(next_port), || Ok(()))
        .await;

    assert_eq!(failed.phase, ConfigurationPhase::Degraded, "{failed:?}");
    assert_eq!(runtime.status().state, RuntimeState::Degraded);
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::RecoveryRequired
    );
    let stored = store.list_unresolved().await.unwrap().pop().unwrap();
    assert_eq!(stored.checkpoint.phase, CheckpointPhase::RecoveryRequired);
    assert_eq!(
        stored.checkpoint.capabilities, committed.checkpoint.capabilities,
        "checkpoint must keep original rollback ownership rather than the abandoned new port"
    );
    assert_eq!(proxied_to(&platform), Some(initial_port));

    runtime.stop().await.unwrap();
    assert_eq!(runtime.status().state, RuntimeState::Stopped);
    assert_eq!(proxied_to(&platform), None);
    assert!(store.list_unresolved().await.unwrap().is_empty());
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::Available
    );
}

#[tokio::test]
async fn failed_system_proxy_topology_shrink_keeps_recovery_ownership() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(spec(105, 1)).await.unwrap();
    runtime.start().await.unwrap();
    platform.fail_next_restore(
        CapabilityKind::SystemProxy,
        "injected proxy restore failure",
    );

    assert!(matches!(
        runtime
            .reload(spec_without_system_proxy(105, 1))
            .await
            .unwrap_err(),
        RuntimeReloadError::RecoveryRequired { .. }
    ));
    assert_eq!(runtime.status().state, RuntimeState::Degraded);
    assert_eq!(runtime.status().generation.get(), 1);
    assert_eq!(runtime.spec(), spec(105, 1));
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::RecoveryRequired
    );
    let stored = store.list_unresolved().await.unwrap().pop().unwrap();
    assert!(stored
        .checkpoint
        .capabilities
        .iter()
        .any(|capability| capability.lease_key == PlatformLeaseKey::system_proxy()));
}

#[tokio::test]
async fn packet_capture_uses_the_same_runtime_transaction_and_persists_all_leases() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .core_config(core_config())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(packet_spec(103)).await.unwrap();

    runtime.start().await.unwrap();
    assert!(platform.is_active(CapabilityKind::PacketCapture));
    let checkpoint = store.list_unresolved().await.unwrap().pop().unwrap();
    assert_eq!(
        checkpoint.checkpoint.leases,
        vec![
            PlatformLeaseKey::packet_capture(),
            PlatformLeaseKey::default_route(),
        ]
    );

    runtime.stop().await.unwrap();
    assert!(!platform.is_active(CapabilityKind::PacketCapture));
}
