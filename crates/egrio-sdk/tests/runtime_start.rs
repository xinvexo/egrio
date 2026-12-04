mod support;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use egrio_runtime::{
    CapabilityCheckpoint, CapabilityErrorCode, CapabilityFuture, CapabilityKind,
    CapabilityOperationReport, CheckpointPhase, CheckpointStore, PlatformLeaseKey,
    PlatformLeaseState, RuntimeId, RuntimePlatformSpec, RuntimeReloadError, RuntimeSpec,
    RuntimeStartError, RuntimeState, RuntimeStopError, SystemProxyControl, SystemProxySettings,
    SystemProxySpec,
};
use egrio_sdk::{
    EgrioSdk, InMemoryCheckpointStore, InMemoryPlatform, InMemorySystemProxyCheckpoint,
};
use support::{BlockingCheckpointStore, CheckpointBlockPoint, ScriptedCheckpointStore};
use uuid::Uuid;

fn spec(id: u128, port: u16) -> RuntimeSpec {
    RuntimeSpec::new(
        RuntimeId::from_uuid(Uuid::from_u128(id)),
        RuntimePlatformSpec {
            system_proxy: Some(SystemProxySpec::from_settings(SystemProxySettings {
                http_proxy: Some(SocketAddr::from(([127, 0, 0, 1], port))),
                https_proxy: None,
                bypass: Vec::new(),
            })),
            ..RuntimePlatformSpec::default()
        },
    )
    .unwrap()
}

#[derive(Debug)]
struct SchemaTwoSystemProxy {
    inner: Arc<InMemoryPlatform>,
}

#[derive(Clone, Copy, Debug)]
enum InvalidCheckpointContract {
    Unversioned,
    ForeignLease,
}

#[derive(Debug)]
struct InvalidCheckpointSystemProxy {
    inner: Arc<InMemoryPlatform>,
    contract: InvalidCheckpointContract,
}

#[derive(Debug)]
struct ToggleInvalidSystemProxy {
    inner: Arc<InMemoryPlatform>,
    invalid: AtomicBool,
}

impl SystemProxyControl for InvalidCheckpointSystemProxy {
    fn prepare<'a>(
        &'a self,
        settings: &'a SystemProxySettings,
    ) -> CapabilityFuture<'a, CapabilityCheckpoint> {
        Box::pin(async move {
            let mut checkpoint = SystemProxyControl::prepare(self.inner.as_ref(), settings).await?;
            match self.contract {
                InvalidCheckpointContract::Unversioned => checkpoint.schema_version = 0,
                InvalidCheckpointContract::ForeignLease => {
                    checkpoint.lease_key = PlatformLeaseKey::system_dns();
                }
            }
            Ok(checkpoint)
        })
    }

    fn apply<'a>(
        &'a self,
        settings: &'a SystemProxySettings,
    ) -> CapabilityFuture<'a, CapabilityOperationReport> {
        SystemProxyControl::apply(self.inner.as_ref(), settings)
    }

    fn restore<'a>(
        &'a self,
        checkpoint: &'a CapabilityCheckpoint,
    ) -> CapabilityFuture<'a, CapabilityOperationReport> {
        SystemProxyControl::restore(self.inner.as_ref(), checkpoint)
    }
}

impl SystemProxyControl for ToggleInvalidSystemProxy {
    fn prepare<'a>(
        &'a self,
        settings: &'a SystemProxySettings,
    ) -> CapabilityFuture<'a, CapabilityCheckpoint> {
        Box::pin(async move {
            let mut checkpoint = SystemProxyControl::prepare(self.inner.as_ref(), settings).await?;
            if self.invalid.load(Ordering::SeqCst) {
                checkpoint.schema_version = 0;
            }
            Ok(checkpoint)
        })
    }

    fn apply<'a>(
        &'a self,
        settings: &'a SystemProxySettings,
    ) -> CapabilityFuture<'a, CapabilityOperationReport> {
        SystemProxyControl::apply(self.inner.as_ref(), settings)
    }

    fn restore<'a>(
        &'a self,
        checkpoint: &'a CapabilityCheckpoint,
    ) -> CapabilityFuture<'a, CapabilityOperationReport> {
        SystemProxyControl::restore(self.inner.as_ref(), checkpoint)
    }
}

impl SystemProxyControl for SchemaTwoSystemProxy {
    fn prepare<'a>(
        &'a self,
        settings: &'a SystemProxySettings,
    ) -> CapabilityFuture<'a, CapabilityCheckpoint> {
        Box::pin(async move {
            let mut checkpoint = SystemProxyControl::prepare(self.inner.as_ref(), settings).await?;
            checkpoint.schema_version = 2;
            Ok(checkpoint)
        })
    }

    fn apply<'a>(
        &'a self,
        settings: &'a SystemProxySettings,
    ) -> CapabilityFuture<'a, CapabilityOperationReport> {
        SystemProxyControl::apply(self.inner.as_ref(), settings)
    }

    fn restore<'a>(
        &'a self,
        checkpoint: &'a CapabilityCheckpoint,
    ) -> CapabilityFuture<'a, CapabilityOperationReport> {
        let mut checkpoint = checkpoint.clone();
        checkpoint.schema_version = 1;
        Box::pin(async move { SystemProxyControl::restore(self.inner.as_ref(), &checkpoint).await })
    }
}

async fn wait_for_state(runtime: &egrio_runtime::Runtime, expected: RuntimeState) {
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            if runtime.status().state == expected {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("Runtime transaction reached its terminal state");
}

async fn current_proxy(platform: &InMemoryPlatform) -> Option<SystemProxySettings> {
    platform.system_proxy_settings()
}

#[tokio::test]
async fn start_acquires_lease_prewrites_checkpoint_and_is_idempotent() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(spec(1, 7890)).await.unwrap();

    let first = runtime.start().await.unwrap();
    assert!(first.changed);
    assert_eq!(first.generation.get(), 1);
    assert_eq!(runtime.status().state, RuntimeState::Running);
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::Held
    );
    assert_eq!(store.list_unresolved().await.unwrap().len(), 1);
    assert!(platform.is_active(CapabilityKind::SystemProxy));

    let second = runtime.start().await.unwrap();
    assert!(!second.changed);
    assert_eq!(store.list_unresolved().await.unwrap().len(), 1);
}

#[tokio::test]
async fn conflicting_start_fails_before_writing_a_second_checkpoint() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform)
        .build()
        .unwrap();
    let first = sdk.create_runtime(spec(2, 7890)).await.unwrap();
    let second = sdk.create_runtime(spec(3, 7891)).await.unwrap();
    first.start().await.unwrap();

    assert!(matches!(
        second.start().await.unwrap_err(),
        RuntimeStartError::LeaseConflict(_)
    ));
    assert_eq!(second.status().state, RuntimeState::Created);
    assert_eq!(store.list_unresolved().await.unwrap().len(), 1);
}

#[tokio::test]
async fn store_transition_failure_is_fail_closed_and_retains_recovery_ownership() {
    let store = Arc::new(ScriptedCheckpointStore::failing_replaces());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store)
        .platform(platform)
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(spec(4, 7890)).await.unwrap();

    assert!(matches!(
        runtime.start().await.unwrap_err(),
        RuntimeStartError::Store(_)
    ));
    assert_eq!(runtime.status().state, RuntimeState::Degraded);
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::RecoveryRequired
    );
}

#[tokio::test]
async fn stop_restores_proxy_releases_lease_and_deletes_checkpoint_idempotently() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(spec(5, 7890)).await.unwrap();
    runtime.start().await.unwrap();

    let first = runtime.stop().await.unwrap();
    assert!(first.changed);
    assert!(first.restored);
    assert_eq!(runtime.status().state, RuntimeState::Stopped);
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::Available
    );
    assert!(store.list_unresolved().await.unwrap().is_empty());
    assert!(!platform.is_active(CapabilityKind::SystemProxy));

    assert!(!runtime.stop().await.unwrap().changed);
}

#[tokio::test]
async fn stop_retries_after_checkpoint_delete_failure() {
    let store = Arc::new(ScriptedCheckpointStore::failing_once_on_delete());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(spec(50, 7890)).await.unwrap();
    runtime.start().await.unwrap();

    assert!(matches!(
        runtime.stop().await.unwrap_err(),
        RuntimeStopError::Store(_)
    ));
    assert_eq!(runtime.status().state, RuntimeState::Degraded);
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::RecoveryRequired
    );
    assert!(current_proxy(platform.as_ref()).await.is_none());
    assert_eq!(store.list_unresolved().await.unwrap().len(), 1);

    assert!(runtime.stop().await.unwrap().restored);
    assert_eq!(runtime.status().state, RuntimeState::Stopped);
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::Available
    );
    assert!(store.list_unresolved().await.unwrap().is_empty());
}

#[tokio::test]
async fn reload_retries_after_checkpoint_delete_failure() {
    let store = Arc::new(ScriptedCheckpointStore::failing_once_on_delete());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(spec(51, 7890)).await.unwrap();
    runtime.start().await.unwrap();
    let empty_spec = RuntimeSpec::new(
        RuntimeId::from_uuid(Uuid::from_u128(51)),
        RuntimePlatformSpec::default(),
    )
    .unwrap();

    assert!(matches!(
        runtime.reload(empty_spec.clone()).await.unwrap_err(),
        RuntimeReloadError::Store { .. }
    ));
    assert_eq!(runtime.status().state, RuntimeState::Degraded);
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::RecoveryRequired
    );
    assert!(current_proxy(platform.as_ref()).await.is_none());

    let retry = runtime.reload(empty_spec).await.unwrap();
    assert!(retry.committed);
    assert_eq!(runtime.status().state, RuntimeState::Running);
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::Available
    );
    assert!(store.list_unresolved().await.unwrap().is_empty());

    assert!(runtime.stop().await.unwrap().restored);
    assert_eq!(runtime.status().state, RuntimeState::Stopped);
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::Available
    );
    assert!(store.list_unresolved().await.unwrap().is_empty());
}

#[tokio::test]
async fn reload_commits_next_generation_but_stop_keeps_the_original_baseline() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(spec(6, 7890)).await.unwrap();
    runtime.start().await.unwrap();

    let report = runtime.reload(spec(6, 7891)).await.unwrap();
    assert!(report.committed);
    assert_eq!(report.generation.get(), 2);
    assert_eq!(runtime.status().generation.get(), 2);
    assert_eq!(
        runtime.spec().platform.system_proxy,
        spec(6, 7891).platform.system_proxy
    );
    let checkpoints = store.list_unresolved().await.unwrap();
    assert_eq!(checkpoints.len(), 1);
    let ownership = serde_json::from_value::<InMemorySystemProxyCheckpoint>(
        checkpoints[0].checkpoint.capabilities[0].payload.clone(),
    )
    .unwrap();
    assert_eq!(ownership.baseline, None);
    assert_eq!(
        ownership.owned_targets,
        vec![spec(6, 7891)
            .platform
            .system_proxy
            .unwrap()
            .resolve(None)
            .unwrap()]
    );

    runtime.reload(spec(6, 7892)).await.unwrap();
    let checkpoints = store.list_unresolved().await.unwrap();
    let ownership = serde_json::from_value::<InMemorySystemProxyCheckpoint>(
        checkpoints[0].checkpoint.capabilities[0].payload.clone(),
    )
    .unwrap();
    assert_eq!(ownership.baseline, None);
    assert_eq!(
        ownership.owned_targets,
        vec![spec(6, 7892)
            .platform
            .system_proxy
            .unwrap()
            .resolve(None)
            .unwrap()]
    );

    runtime.stop().await.unwrap();
    assert!(!platform.is_active(CapabilityKind::SystemProxy));
    assert!(store.list_unresolved().await.unwrap().is_empty());
}

/// A Running runtime with no capabilities holds no checkpoint. Reloading it
/// (same empty topology — the only reload its topology guard permits) must be
/// a clean no-op, not an `unwrap` on the absent checkpoint that panics while
/// holding the control mutex and bricks the runtime for the process lifetime.
#[tokio::test]
async fn reload_of_an_empty_capability_runtime_is_a_clean_no_op() {
    fn empty_spec(id: u128) -> RuntimeSpec {
        RuntimeSpec::new(
            RuntimeId::from_uuid(Uuid::from_u128(id)),
            RuntimePlatformSpec::default(),
        )
        .unwrap()
    }
    let sdk = EgrioSdk::builder()
        .checkpoint_store(Arc::new(InMemoryCheckpointStore::new()))
        .platform(Arc::new(InMemoryPlatform::new()))
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(empty_spec(42)).await.unwrap();
    runtime.start().await.unwrap();

    let report = runtime.reload(empty_spec(42)).await.unwrap();
    assert!(
        !report.committed,
        "an empty-topology reload applies nothing"
    );
    assert!(!report.recovery_required);
    // The runtime stays usable — a poisoned control mutex would panic here.
    assert_eq!(runtime.status().state, RuntimeState::Running);
    runtime.stop().await.unwrap();
    assert_eq!(runtime.status().state, RuntimeState::Stopped);
}

#[tokio::test]
async fn reload_accepts_an_adapter_owned_capability_schema_version() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .system_proxy(Arc::new(SchemaTwoSystemProxy {
            inner: platform.clone(),
        }))
        .build()
        .unwrap();
    let id = RuntimeId::from_uuid(Uuid::from_u128(43));
    let runtime = sdk
        .create_runtime(RuntimeSpec::new(id, RuntimePlatformSpec::default()).unwrap())
        .await
        .unwrap();
    runtime.start().await.unwrap();

    let report = runtime.reload(spec(43, 7890)).await.unwrap();

    assert!(report.committed);
    let checkpoints = store.list_unresolved().await.unwrap();
    assert_eq!(checkpoints.len(), 1);
    assert_eq!(checkpoints[0].checkpoint.capabilities[0].schema_version, 2);
    runtime.stop().await.unwrap();
    assert!(store.list_unresolved().await.unwrap().is_empty());
}

#[tokio::test]
async fn invalid_adapter_checkpoints_do_not_strand_start_or_reload_transactions() {
    for (index, contract) in [
        InvalidCheckpointContract::Unversioned,
        InvalidCheckpointContract::ForeignLease,
    ]
    .into_iter()
    .enumerate()
    {
        let start_store = Arc::new(InMemoryCheckpointStore::new());
        let start_platform = Arc::new(InMemoryPlatform::new());
        let start_sdk = EgrioSdk::builder()
            .checkpoint_store(start_store.clone())
            .system_proxy(Arc::new(InvalidCheckpointSystemProxy {
                inner: start_platform.clone(),
                contract,
            }))
            .build()
            .unwrap();
        let start_runtime = start_sdk
            .create_runtime(spec(440 + index as u128, 7890))
            .await
            .unwrap();

        let error = start_runtime.start().await.unwrap_err();
        let RuntimeStartError::Capability(error) = error else {
            panic!("invalid adapter checkpoint must be a capability error: {error}");
        };
        assert_eq!(error.code, CapabilityErrorCode::InvalidRequest);
        assert_eq!(start_runtime.status().state, RuntimeState::Created);
        assert_eq!(
            start_sdk
                .lease_status(&PlatformLeaseKey::system_proxy())
                .state,
            PlatformLeaseState::Available
        );
        assert_eq!(
            start_sdk
                .lease_status(&PlatformLeaseKey::system_dns())
                .state,
            PlatformLeaseState::Available
        );
        assert!(start_store.list_unresolved().await.unwrap().is_empty());
        assert!(current_proxy(start_platform.as_ref()).await.is_none());

        let reload_store = Arc::new(InMemoryCheckpointStore::new());
        let reload_platform = Arc::new(InMemoryPlatform::new());
        let reload_sdk = EgrioSdk::builder()
            .checkpoint_store(reload_store.clone())
            .system_proxy(Arc::new(InvalidCheckpointSystemProxy {
                inner: reload_platform.clone(),
                contract,
            }))
            .build()
            .unwrap();
        let runtime_id = RuntimeId::from_uuid(Uuid::from_u128(450 + index as u128));
        let reload_runtime = reload_sdk
            .create_runtime(RuntimeSpec::new(runtime_id, RuntimePlatformSpec::default()).unwrap())
            .await
            .unwrap();
        reload_runtime.start().await.unwrap();

        let error = reload_runtime
            .reload(spec(450 + index as u128, 7890))
            .await
            .unwrap_err();
        let RuntimeReloadError::Capability { error, .. } = error else {
            panic!("invalid adapter checkpoint must be a capability error: {error}");
        };
        assert_eq!(error.code, CapabilityErrorCode::InvalidRequest);
        assert_eq!(reload_runtime.status().state, RuntimeState::Running);
        assert_eq!(reload_runtime.status().generation.get(), 1);
        assert!(reload_runtime.spec().platform.system_proxy.is_none());
        assert_eq!(
            reload_sdk
                .lease_status(&PlatformLeaseKey::system_proxy())
                .state,
            PlatformLeaseState::Available
        );
        assert_eq!(
            reload_sdk
                .lease_status(&PlatformLeaseKey::system_dns())
                .state,
            PlatformLeaseState::Available
        );
        assert!(reload_store.list_unresolved().await.unwrap().is_empty());
        assert!(current_proxy(reload_platform.as_ref()).await.is_none());
        reload_runtime.stop().await.unwrap();
    }
}

#[tokio::test]
async fn invalid_reload_checkpoint_keeps_existing_grant_and_original_checkpoint() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let system_proxy = Arc::new(ToggleInvalidSystemProxy {
        inner: platform.clone(),
        invalid: AtomicBool::new(false),
    });
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .system_proxy(system_proxy.clone())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(spec(461, 7890)).await.unwrap();
    runtime.start().await.unwrap();
    let original = store.list_unresolved().await.unwrap().pop().unwrap();
    system_proxy.invalid.store(true, Ordering::SeqCst);

    let error = runtime.reload(spec(461, 7891)).await.unwrap_err();

    assert!(matches!(error, RuntimeReloadError::Capability { .. }));
    assert_eq!(runtime.status().state, RuntimeState::Running);
    assert_eq!(runtime.status().generation.get(), 1);
    assert_eq!(runtime.spec(), spec(461, 7890));
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::Held
    );
    assert_eq!(
        store.list_unresolved().await.unwrap(),
        vec![original.clone()]
    );
    assert_eq!(
        runtime.domain_status().checkpoint.unwrap().id,
        original.checkpoint.id
    );

    runtime.stop().await.unwrap();
}

#[tokio::test]
async fn reload_rejects_non_running_and_foreign_runtime_specs_without_mutation() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(spec(7, 7890)).await.unwrap();

    assert!(matches!(
        runtime.reload(spec(7, 7890)).await.unwrap_err(),
        RuntimeReloadError::InvalidState(RuntimeState::Created)
    ));
    assert!(matches!(
        runtime.reload(spec(7, 7891)).await.unwrap_err(),
        RuntimeReloadError::InvalidState(RuntimeState::Created)
    ));
    assert_eq!(runtime.status().generation.get(), 0);
    assert!(current_proxy(platform.as_ref()).await.is_none());
    assert!(store.list_unresolved().await.unwrap().is_empty());

    runtime.start().await.unwrap();
    assert!(matches!(
        runtime.reload(spec(8, 7891)).await.unwrap_err(),
        RuntimeReloadError::InvalidRuntimeId
    ));
    assert_eq!(runtime.status().state, RuntimeState::Running);
    assert_eq!(runtime.status().generation.get(), 1);
    assert_eq!(
        current_proxy(platform.as_ref()).await,
        spec(7, 7890)
            .platform
            .system_proxy
            .map(|value| value.resolve(None).unwrap())
    );
}

#[tokio::test]
async fn reload_apply_failure_rolls_back_and_keeps_the_committed_generation() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(spec(9, 7890)).await.unwrap();
    runtime.start().await.unwrap();
    platform.fail_next_apply(CapabilityKind::SystemProxy, "injected uncertain apply");

    let error = runtime.reload(spec(9, 7891)).await.unwrap_err();
    assert!(matches!(&error, RuntimeReloadError::Capability { .. }));
    assert!(error
        .report()
        .unwrap()
        .resources
        .iter()
        .any(|change| { change.outcome == egrio_runtime::RuntimeResourceOutcome::RolledBack }));
    assert_eq!(runtime.status().state, RuntimeState::Running);
    assert_eq!(runtime.status().generation.get(), 1);
    assert_eq!(
        runtime.spec().platform.system_proxy,
        spec(9, 7890).platform.system_proxy
    );
    assert_eq!(
        current_proxy(platform.as_ref()).await,
        spec(9, 7890)
            .platform
            .system_proxy
            .map(|value| value.resolve(None).unwrap())
    );
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::Held
    );
    let checkpoints = store.list_unresolved().await.unwrap();
    assert_eq!(checkpoints.len(), 1);
    assert_eq!(checkpoints[0].checkpoint.phase, CheckpointPhase::Committed);
    let ownership = serde_json::from_value::<InMemorySystemProxyCheckpoint>(
        checkpoints[0].checkpoint.capabilities[0].payload.clone(),
    )
    .unwrap();
    assert_eq!(
        ownership.owned_targets,
        vec![spec(9, 7890)
            .platform
            .system_proxy
            .unwrap()
            .resolve(None)
            .unwrap()]
    );
}

#[tokio::test]
async fn reload_rollback_failure_retains_recovery_checkpoint_and_lease() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(spec(10, 7890)).await.unwrap();
    runtime.start().await.unwrap();
    platform.fail_next_apply(CapabilityKind::SystemProxy, "injected uncertain apply");
    platform.fail_next_restore(CapabilityKind::SystemProxy, "injected rollback failure");

    let error = runtime.reload(spec(10, 7891)).await.unwrap_err();
    assert!(matches!(
        &error,
        RuntimeReloadError::RecoveryRequired { .. }
    ));
    assert!(error.report().unwrap().resources.iter().any(|change| {
        change.outcome == egrio_runtime::RuntimeResourceOutcome::RecoveryRequired
    }));
    assert_eq!(runtime.status().state, RuntimeState::Degraded);
    assert_eq!(runtime.status().generation.get(), 1);
    assert_eq!(
        runtime.spec().platform.system_proxy,
        spec(10, 7890).platform.system_proxy
    );
    assert_eq!(
        current_proxy(platform.as_ref()).await,
        spec(10, 7891)
            .platform
            .system_proxy
            .map(|value| value.resolve(None).unwrap())
    );
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::RecoveryRequired
    );
    let checkpoints = store.list_unresolved().await.unwrap();
    assert_eq!(checkpoints.len(), 1);
    assert_eq!(
        checkpoints[0].checkpoint.phase,
        CheckpointPhase::RecoveryRequired
    );
    let ownership = serde_json::from_value::<InMemorySystemProxyCheckpoint>(
        checkpoints[0].checkpoint.capabilities[0].payload.clone(),
    )
    .unwrap();
    assert_eq!(ownership.baseline, None);
    assert_eq!(
        ownership.owned_targets,
        vec![
            spec(10, 7890)
                .platform
                .system_proxy
                .unwrap()
                .resolve(None)
                .unwrap(),
            spec(10, 7891)
                .platform
                .system_proxy
                .unwrap()
                .resolve(None)
                .unwrap(),
        ]
    );

    // Degraded stop on the same Runtime restores B0 cleanly without InvalidRequest.
    let stopped = runtime.stop().await.unwrap();
    assert!(stopped.restored);
    assert_eq!(runtime.status().state, RuntimeState::Stopped);
    assert!(!platform.is_active(CapabilityKind::SystemProxy));
    assert!(store.list_unresolved().await.unwrap().is_empty());
}

#[tokio::test]
async fn crash_during_applying_reload_before_proxy_apply_restores_baseline() {
    let store = Arc::new(BlockingCheckpointStore::new(
        CheckpointBlockPoint::AfterReplacePhase {
            phase: CheckpointPhase::Applying,
            call: 1,
        },
    ));
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(spec(30, 7890)).await.unwrap();
    runtime.start().await.unwrap();

    let entered = store.entered.notified();
    let reload_handle = tokio::spawn({
        let runtime = runtime.clone();
        async move { runtime.reload(spec(30, 7891)).await }
    });
    entered.await;

    // Simulate process crash right after Applying [7890, 7891] reaches disk,
    // before SystemProxy::apply(7891) runs (OS still holds 7890).
    assert_eq!(
        current_proxy(platform.as_ref()).await,
        spec(30, 7890)
            .platform
            .system_proxy
            .map(|value| value.resolve(None).unwrap())
    );
    let persisted_applying = store.list_unresolved().await.unwrap();
    assert_eq!(persisted_applying.len(), 1);
    assert_eq!(
        persisted_applying[0].checkpoint.phase,
        CheckpointPhase::Applying
    );
    let ownership = serde_json::from_value::<InMemorySystemProxyCheckpoint>(
        persisted_applying[0].checkpoint.capabilities[0]
            .payload
            .clone(),
    )
    .unwrap();
    assert_eq!(ownership.baseline, None);
    assert_eq!(ownership.owned_targets.len(), 2);

    // Snapshot the persisted Applying store and OS state as a fresh restarted process sees it.
    let crashed_store = Arc::new(InMemoryCheckpointStore::new());
    crashed_store
        .create(persisted_applying[0].checkpoint.clone())
        .await
        .unwrap();
    let crashed_platform = Arc::new(InMemoryPlatform::new());
    SystemProxyControl::apply(
        crashed_platform.as_ref(),
        &spec(30, 7890)
            .platform
            .system_proxy
            .unwrap()
            .resolve(None)
            .unwrap(),
    )
    .await
    .unwrap();

    let restarted_sdk = EgrioSdk::builder()
        .checkpoint_store(crashed_store.clone())
        .platform(crashed_platform.clone())
        .build()
        .unwrap();
    let reports = restarted_sdk.recover_unresolved().await.unwrap();
    assert_eq!(reports.len(), 1);
    assert!(reports[0].restored);
    assert!(!crashed_platform.is_active(CapabilityKind::SystemProxy));
    assert!(crashed_store.list_unresolved().await.unwrap().is_empty());

    // Clean up the parked in-memory reload task.
    store.release.notify_waiters();
    let _ = reload_handle.await;
    let _ = runtime.stop().await;
}

#[tokio::test]
async fn reload_checkpoint_transition_failure_is_fail_closed() {
    let store = Arc::new(ScriptedCheckpointStore::failing_replace_on(3));
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(spec(11, 7890)).await.unwrap();
    runtime.start().await.unwrap();

    assert!(matches!(
        runtime.reload(spec(11, 7891)).await.unwrap_err(),
        RuntimeReloadError::Store { .. }
    ));
    assert_eq!(runtime.status().state, RuntimeState::Degraded);
    assert_eq!(runtime.status().generation.get(), 1);
    assert_eq!(
        runtime.spec().platform.system_proxy,
        spec(11, 7890).platform.system_proxy
    );
    assert_eq!(
        current_proxy(platform.as_ref()).await,
        spec(11, 7891)
            .platform
            .system_proxy
            .map(|value| value.resolve(None).unwrap())
    );
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::RecoveryRequired
    );
    let checkpoints = store.list_unresolved().await.unwrap();
    assert_eq!(checkpoints.len(), 1);
    assert_eq!(checkpoints[0].checkpoint.phase, CheckpointPhase::Applying);
}

#[tokio::test]
async fn cancelled_start_future_does_not_abort_the_started_transaction() {
    let store = Arc::new(BlockingCheckpointStore::new(
        CheckpointBlockPoint::ReplaceCall(1),
    ));
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(spec(20, 7890)).await.unwrap();
    let entered = store.entered.notified();
    let caller = tokio::spawn({
        let runtime = runtime.clone();
        async move { runtime.start().await }
    });

    entered.await;
    caller.abort();
    store.release.notify_waiters();
    wait_for_state(runtime.as_ref(), RuntimeState::Running).await;

    assert!(platform.is_active(CapabilityKind::SystemProxy));
    assert_eq!(
        store
            .list_unresolved()
            .await
            .unwrap()
            .pop()
            .unwrap()
            .checkpoint
            .phase,
        CheckpointPhase::Committed
    );
    runtime.stop().await.unwrap();
}

#[tokio::test]
async fn cancelled_reload_future_does_not_abort_the_started_transaction() {
    let store = Arc::new(BlockingCheckpointStore::new(
        CheckpointBlockPoint::ReplaceCall(2),
    ));
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(spec(21, 7890)).await.unwrap();
    runtime.start().await.unwrap();
    let entered = store.entered.notified();
    let caller = tokio::spawn({
        let runtime = runtime.clone();
        async move { runtime.reload(spec(21, 7891)).await }
    });

    entered.await;
    caller.abort();
    store.release.notify_waiters();
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            if runtime.status().generation.get() == 2
                && runtime.status().state == RuntimeState::Running
            {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("reload transaction committed after caller cancellation");

    assert_eq!(
        current_proxy(platform.as_ref()).await,
        spec(21, 7891)
            .platform
            .system_proxy
            .map(|value| value.resolve(None).unwrap())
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
        CheckpointPhase::Committed
    );
    runtime.stop().await.unwrap();
}

#[tokio::test]
async fn cancelled_stop_future_does_not_abort_the_started_transaction() {
    let store = Arc::new(BlockingCheckpointStore::new(CheckpointBlockPoint::Delete));
    let platform = Arc::new(InMemoryPlatform::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(spec(22, 7890)).await.unwrap();
    runtime.start().await.unwrap();
    let entered = store.entered.notified();
    let caller = tokio::spawn({
        let runtime = runtime.clone();
        async move { runtime.stop().await }
    });

    entered.await;
    caller.abort();
    store.release.notify_waiters();
    wait_for_state(runtime.as_ref(), RuntimeState::Stopped).await;

    assert!(!platform.is_active(CapabilityKind::SystemProxy));
    assert_eq!(
        sdk.lease_status(&PlatformLeaseKey::system_proxy()).state,
        PlatformLeaseState::Available
    );
    assert!(store.list_unresolved().await.unwrap().is_empty());
}
