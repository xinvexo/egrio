//! The baseline-verified system-proxy transaction machine (`prepare` ->
//! `apply` -> `restore`): Runtime's system-proxy capability on every OS. A
//! platform supplies the [`SystemProxyDriver`] that reads and writes its
//! settings store.
use std::fmt;
use std::sync::{Arc, Mutex};

use egrio_runtime::{
    CapabilityCheckpoint, CapabilityError, CapabilityErrorCode, CapabilityFuture, CapabilityKind,
    CapabilityOperationReport, PlatformLeaseKey, SystemProxyControl, SystemProxySettings,
};
use tokio::sync::Mutex as AsyncMutex;

use crate::{
    decode_system_proxy_checkpoint_payload, system_proxy_config_from_endpoints,
    transition_applying_system_proxy_payload, transition_committed_system_proxy_payload,
    SystemProxyApplyReport, SystemProxyCheckpointPayload, SystemProxyConfig, SystemProxySnapshot,
};

fn failure(code: CapabilityErrorCode, message: String) -> CapabilityError {
    CapabilityError::new(CapabilityKind::SystemProxy, code, message)
}

fn invalid_request(message: String) -> CapabilityError {
    failure(CapabilityErrorCode::InvalidRequest, message)
}

fn unsupported_checkpoint(message: String) -> CapabilityError {
    failure(CapabilityErrorCode::UnsupportedCheckpoint, message)
}

fn observe_failed(message: String) -> CapabilityError {
    failure(CapabilityErrorCode::ObserveFailed, message)
}

fn apply_failed(message: String) -> CapabilityError {
    failure(CapabilityErrorCode::ApplyFailed, message)
}

fn restore_failed(message: String) -> CapabilityError {
    failure(CapabilityErrorCode::RestoreFailed, message)
}

pub trait SystemProxyDriver: Send + Sync + fmt::Debug + 'static {
    fn schema_version(&self) -> u16 {
        3
    }

    fn reject_zero_port(&self) -> bool {
        false
    }

    fn validate_config(&self, _config: &SystemProxyConfig) -> Result<(), String> {
        Ok(())
    }

    fn validate_snapshot(&self, snapshot: &SystemProxySnapshot) -> Result<(), String>;

    fn validate_prepare_baseline(&self, baseline: &SystemProxySnapshot) -> Result<(), String> {
        self.validate_snapshot(baseline)
    }

    fn before_mutate(&self) -> Result<(), String> {
        Ok(())
    }

    fn after_expected_change(&self, _expected: Option<&SystemProxyConfig>) -> Result<(), String> {
        Ok(())
    }

    fn status(&self) -> Result<SystemProxySnapshot, String>;

    fn apply(
        &self,
        config: &SystemProxyConfig,
        baseline: &SystemProxySnapshot,
    ) -> Result<SystemProxyApplyReport, String>;

    fn snapshots_have_same_complete_settings(
        &self,
        left: &SystemProxySnapshot,
        right: &SystemProxySnapshot,
    ) -> bool;

    fn snapshot_matches_config(
        &self,
        snapshot: &SystemProxySnapshot,
        config: &SystemProxyConfig,
    ) -> bool;

    fn restore_live(
        &self,
        live: &SystemProxySnapshot,
        baseline: &SystemProxySnapshot,
        owned_targets: &[SystemProxyConfig],
        allow_partial: bool,
    ) -> Result<bool, String>;

    fn verify_restored(
        &self,
        final_snapshot: &SystemProxySnapshot,
        baseline: &SystemProxySnapshot,
        owned_targets: &[SystemProxyConfig],
        allow_partial: bool,
        changed: bool,
        already_baseline: bool,
    ) -> bool;
}

#[derive(Debug, Default)]
struct SessionState {
    owned_targets: Vec<SystemProxyConfig>,
    previous_active: Option<SystemProxyConfig>,
    prepared: Option<SystemProxyCheckpointPayload>,
    apply_incomplete: bool,
}

pub struct SystemProxySession<D: ?Sized = dyn SystemProxyDriver> {
    driver: Arc<D>,
    lifecycle: Arc<AsyncMutex<()>>,
    state: Arc<Mutex<SessionState>>,
}

impl<D: ?Sized> Clone for SystemProxySession<D> {
    fn clone(&self) -> Self {
        Self {
            driver: Arc::clone(&self.driver),
            lifecycle: Arc::clone(&self.lifecycle),
            state: Arc::clone(&self.state),
        }
    }
}

impl<D: ?Sized + fmt::Debug> fmt::Debug for SystemProxySession<D> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SystemProxySession")
            .field("driver", &self.driver)
            .finish_non_exhaustive()
    }
}

impl<D: ?Sized + SystemProxyDriver> SystemProxySession<D> {
    #[must_use]
    pub fn new(driver: Arc<D>) -> Self {
        Self {
            driver,
            lifecycle: Arc::new(AsyncMutex::new(())),
            state: Arc::new(Mutex::new(SessionState::default())),
        }
    }

    fn parse_config(
        &self,
        settings: &SystemProxySettings,
    ) -> Result<SystemProxyConfig, CapabilityError> {
        let config = system_proxy_config_from_endpoints(
            settings.http_proxy,
            settings.https_proxy,
            &settings.bypass,
            self.driver.reject_zero_port(),
        )
        .map_err(invalid_request)?;
        self.driver
            .validate_config(&config)
            .map_err(invalid_request)?;
        Ok(config)
    }

    /// A checkpoint this session can read: the system-proxy lease at the
    /// driver's payload version.
    fn accept(&self, checkpoint: &CapabilityCheckpoint) -> Result<(), CapabilityError> {
        if checkpoint.lease_key != PlatformLeaseKey::system_proxy() {
            return Err(invalid_request(
                "checkpoint does not match the system proxy contract".into(),
            ));
        }
        let expected = self.driver.schema_version();
        if checkpoint.schema_version != expected {
            return Err(unsupported_checkpoint(format!(
                "system proxy checkpoint schema version {} is unsupported; expected {expected}",
                checkpoint.schema_version
            )));
        }
        Ok(())
    }

    fn checkpoint(&self, payload: serde_json::Value) -> CapabilityCheckpoint {
        CapabilityCheckpoint {
            lease_key: PlatformLeaseKey::system_proxy(),
            schema_version: self.driver.schema_version(),
            payload,
        }
    }
}

impl<D: ?Sized + SystemProxyDriver> SystemProxyControl for SystemProxySession<D> {
    fn prepare<'a>(
        &'a self,
        settings: &'a SystemProxySettings,
    ) -> CapabilityFuture<'a, CapabilityCheckpoint> {
        Box::pin(async move {
            let _lifecycle = self.lifecycle.lock().await;
            let expected = self.parse_config(settings)?;
            let driver = Arc::clone(&self.driver);
            let baseline = tokio::task::spawn_blocking(move || driver.status())
                .await
                .map_err(|error| observe_failed(error.to_string()))?
                .map_err(observe_failed)?;
            self.driver
                .validate_prepare_baseline(&baseline)
                .map_err(observe_failed)?;

            let checkpoint = SystemProxyCheckpointPayload {
                baseline,
                owned_targets: vec![expected],
            };
            self.state
                .lock()
                .map_err(|_| observe_failed("system proxy state mutex poisoned".into()))?
                .prepared = Some(checkpoint.clone());
            let payload = serde_json::to_value(checkpoint)
                .map_err(|error| observe_failed(error.to_string()))?;
            Ok(self.checkpoint(payload))
        })
    }

    fn applying_checkpoint(
        &self,
        current: &CapabilityCheckpoint,
        prepared: &CapabilityCheckpoint,
    ) -> Result<CapabilityCheckpoint, CapabilityError> {
        self.accept(current)?;
        self.accept(prepared)?;
        let payload = transition_applying_system_proxy_payload(
            &current.payload,
            &prepared.payload,
            self.driver.reject_zero_port(),
            |config| self.driver.validate_config(config),
            |baseline| self.driver.validate_snapshot(baseline),
        )
        .map_err(invalid_request)?;
        Ok(self.checkpoint(payload))
    }

    fn committed_checkpoint(
        &self,
        applying: &CapabilityCheckpoint,
        prepared: &CapabilityCheckpoint,
    ) -> Result<CapabilityCheckpoint, CapabilityError> {
        self.accept(applying)?;
        self.accept(prepared)?;
        let payload = transition_committed_system_proxy_payload(
            &applying.payload,
            &prepared.payload,
            self.driver.reject_zero_port(),
            |config| self.driver.validate_config(config),
            |baseline| self.driver.validate_snapshot(baseline),
        )
        .map_err(invalid_request)?;
        Ok(self.checkpoint(payload))
    }

    fn apply<'a>(
        &'a self,
        settings: &'a SystemProxySettings,
    ) -> CapabilityFuture<'a, CapabilityOperationReport> {
        Box::pin(async move {
            let _lifecycle = self.lifecycle.lock().await;
            let config = self.parse_config(settings)?;
            let prepared = {
                let mut state = self
                    .state
                    .lock()
                    .map_err(|_| apply_failed("system proxy state mutex poisoned".into()))?;
                if state.apply_incomplete {
                    return Err(apply_failed(
                        "system proxy has an incomplete apply that must be restored first".into(),
                    ));
                }
                let prepared = state.prepared.take().ok_or_else(|| {
                    apply_failed(
                        "system proxy apply requires the checkpoint prepared for this transaction"
                            .into(),
                    )
                })?;
                if prepared.primary_expected() != &config {
                    state.prepared = Some(prepared);
                    return Err(apply_failed(
                        "system proxy apply settings do not match the prepared checkpoint".into(),
                    ));
                }
                let previous = state.owned_targets.last().cloned();
                let mut next_owned = Vec::with_capacity(2);
                if let Some(active) = previous.as_ref() {
                    if active != &config {
                        next_owned.push(active.clone());
                    }
                }
                next_owned.push(config.clone());
                state.previous_active = previous;
                state.owned_targets = next_owned;
                state.apply_incomplete = true;
                prepared
            };

            let driver = Arc::clone(&self.driver);
            let apply_config = config.clone();
            let apply_baseline = prepared.baseline.clone();
            let report: SystemProxyApplyReport = tokio::task::spawn_blocking(move || {
                driver.before_mutate()?;
                driver.apply(&apply_config, &apply_baseline)
            })
            .await
            .map_err(|error| apply_failed(error.to_string()))?
            .map_err(apply_failed)?;
            if !report.applied || report.config != config {
                return Err(apply_failed(
                    "system proxy backend did not apply the requested listener".into(),
                ));
            }
            if !self
                .driver
                .snapshots_have_same_complete_settings(&report.snapshot, &prepared.baseline)
            {
                return Err(apply_failed(
                    "system proxy backend did not apply from the prepared baseline".into(),
                ));
            }

            let driver = Arc::clone(&self.driver);
            let observed = tokio::task::spawn_blocking(move || driver.status())
                .await
                .map_err(|error| apply_failed(error.to_string()))?
                .map_err(apply_failed)?;
            self.driver
                .validate_snapshot(&observed)
                .map_err(apply_failed)?;
            if !self.driver.snapshot_matches_config(&observed, &config) {
                return Err(apply_failed(
                    "system proxy observation did not match the requested listener".into(),
                ));
            }

            let driver = Arc::clone(&self.driver);
            let watch_config = config.clone();
            tokio::task::spawn_blocking(move || driver.after_expected_change(Some(&watch_config)))
                .await
                .map_err(|error| apply_failed(error.to_string()))?
                .map_err(apply_failed)?;

            let mut state = self
                .state
                .lock()
                .map_err(|_| apply_failed("system proxy state mutex poisoned".into()))?;
            state.owned_targets = vec![config];
            state.apply_incomplete = false;
            Ok(CapabilityOperationReport {
                capability: CapabilityKind::SystemProxy,
                changed: report.applied,
                verified: report.applied,
            })
        })
    }

    fn restore<'a>(
        &'a self,
        checkpoint: &'a CapabilityCheckpoint,
    ) -> CapabilityFuture<'a, CapabilityOperationReport> {
        Box::pin(async move {
            let _lifecycle = self.lifecycle.lock().await;
            self.accept(checkpoint)?;
            let decoded = decode_system_proxy_checkpoint_payload(
                &checkpoint.payload,
                self.driver.reject_zero_port(),
                |config| self.driver.validate_config(config),
                |baseline| self.driver.validate_snapshot(baseline),
            )
            .map_err(invalid_request)?;

            let (allow_partial, current_owned) = {
                let state = self
                    .state
                    .lock()
                    .map_err(|_| restore_failed("system proxy state mutex poisoned".into()))?;
                (state.apply_incomplete, state.owned_targets.clone())
            };
            if let Some(latest) = current_owned.last() {
                if !decoded.owned_targets.contains(latest) {
                    return Err(invalid_request(
                        "checkpoint owned targets do not match the active adapter transaction"
                            .into(),
                    ));
                }
            }
            let owned_targets = decoded.owned_targets;
            let baseline = decoded.baseline;

            let driver = Arc::clone(&self.driver);
            let live = tokio::task::spawn_blocking(move || {
                driver.before_mutate()?;
                driver.status()
            })
            .await
            .map_err(|error| restore_failed(error.to_string()))?
            .map_err(restore_failed)?;
            self.driver
                .validate_snapshot(&live)
                .map_err(restore_failed)?;
            let already_baseline = self
                .driver
                .snapshots_have_same_complete_settings(&live, &baseline);

            let driver = Arc::clone(&self.driver);
            let restore_live = live.clone();
            let restore_baseline = baseline.clone();
            let restore_owned = owned_targets.clone();
            let changed = tokio::task::spawn_blocking(move || {
                driver.restore_live(
                    &restore_live,
                    &restore_baseline,
                    &restore_owned,
                    allow_partial,
                )
            })
            .await
            .map_err(|error| restore_failed(error.to_string()))?
            .map_err(restore_failed)?;

            let driver = Arc::clone(&self.driver);
            let final_snapshot = tokio::task::spawn_blocking(move || driver.status())
                .await
                .map_err(|error| restore_failed(error.to_string()))?
                .map_err(restore_failed)?;
            self.driver
                .validate_snapshot(&final_snapshot)
                .map_err(restore_failed)?;
            if !self.driver.verify_restored(
                &final_snapshot,
                &baseline,
                &owned_targets,
                allow_partial,
                changed,
                already_baseline,
            ) {
                return Err(restore_failed(
                    "system proxy restore verification failed".into(),
                ));
            }

            let restored_expected = {
                let mut state = self
                    .state
                    .lock()
                    .map_err(|_| restore_failed("system proxy state mutex poisoned".into()))?;
                let next = state.previous_active.take().filter(|prev| {
                    !owned_targets.contains(prev)
                        && self.driver.snapshot_matches_config(&baseline, prev)
                        && self.driver.snapshot_matches_config(&final_snapshot, prev)
                });
                state.owned_targets = next.iter().cloned().collect();
                state.prepared = None;
                state.apply_incomplete = false;
                next
            };
            let driver = Arc::clone(&self.driver);
            tokio::task::spawn_blocking(move || {
                driver.after_expected_change(restored_expected.as_ref())
            })
            .await
            .map_err(|error| restore_failed(error.to_string()))?
            .map_err(restore_failed)?;
            Ok(CapabilityOperationReport {
                capability: CapabilityKind::SystemProxy,
                changed,
                verified: true,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;
    use crate::{
        snapshot_setting_value, system_proxy_config_from_listen_addr,
        validate_ascii_bypass_domains, SystemProxyBackendKind, SystemProxySettingKind,
        SystemProxySettingSnapshot,
    };

    #[derive(Debug)]
    struct MockDriver {
        live: Mutex<SystemProxySnapshot>,
        applied: Mutex<Vec<SystemProxyConfig>>,
        hooks: Mutex<Vec<String>>,
        fail_partial_apply: AtomicBool,
        forbid_access: bool,
    }

    impl MockDriver {
        fn new(initial: SystemProxySnapshot) -> Arc<Self> {
            Arc::new(Self {
                live: Mutex::new(initial),
                applied: Mutex::new(Vec::new()),
                hooks: Mutex::new(Vec::new()),
                fail_partial_apply: AtomicBool::new(false),
                forbid_access: false,
            })
        }

        fn forbidden() -> Arc<Self> {
            Arc::new(Self {
                live: Mutex::new(snapshot("0", "10.0.0.1:8080", "baseline.local")),
                applied: Mutex::new(Vec::new()),
                hooks: Mutex::new(Vec::new()),
                fail_partial_apply: AtomicBool::new(false),
                forbid_access: true,
            })
        }
    }

    fn settings(listener: SocketAddr, bypass: &[String]) -> SystemProxySettings {
        SystemProxySettings {
            http_proxy: Some(listener),
            https_proxy: None,
            bypass: bypass.to_vec(),
        }
    }

    fn snapshot(enabled: &str, endpoint: &str, bypass: &str) -> SystemProxySnapshot {
        SystemProxySnapshot {
            os: "test".into(),
            backend: SystemProxyBackendKind::LinuxDesktopProxy,
            captured_at_unix: 1,
            settings: vec![
                SystemProxySettingSnapshot {
                    name: "enabled".into(),
                    kind: SystemProxySettingKind::String,
                    value: Some(enabled.into()),
                },
                SystemProxySettingSnapshot {
                    name: "endpoint".into(),
                    kind: SystemProxySettingKind::String,
                    value: Some(endpoint.into()),
                },
                SystemProxySettingSnapshot {
                    name: "bypass".into(),
                    kind: SystemProxySettingKind::String,
                    value: Some(bypass.into()),
                },
            ],
            warnings: Vec::new(),
        }
    }

    impl SystemProxyDriver for MockDriver {
        fn schema_version(&self) -> u16 {
            3
        }

        fn reject_zero_port(&self) -> bool {
            true
        }

        fn validate_config(&self, config: &SystemProxyConfig) -> Result<(), String> {
            validate_ascii_bypass_domains(&config.bypass)
        }

        fn validate_snapshot(&self, snap: &SystemProxySnapshot) -> Result<(), String> {
            if snap.backend != SystemProxyBackendKind::LinuxDesktopProxy || snap.settings.len() != 3
            {
                return Err("invalid mock snapshot".into());
            }
            Ok(())
        }

        fn status(&self) -> Result<SystemProxySnapshot, String> {
            assert!(
                !self.forbid_access,
                "invalid input must fail before backend access"
            );
            self.hooks.lock().unwrap().push("status".into());
            Ok(self.live.lock().unwrap().clone())
        }

        fn before_mutate(&self) -> Result<(), String> {
            self.hooks.lock().unwrap().push("before_mutate".into());
            Ok(())
        }

        fn after_expected_change(
            &self,
            expected: Option<&SystemProxyConfig>,
        ) -> Result<(), String> {
            let label = match expected {
                Some(config) => format!("after_expected:{}", config.proxy_server),
                None => "after_expected:none".into(),
            };
            self.hooks.lock().unwrap().push(label);
            Ok(())
        }

        fn apply(
            &self,
            config: &SystemProxyConfig,
            baseline: &SystemProxySnapshot,
        ) -> Result<SystemProxyApplyReport, String> {
            assert!(!self.forbid_access);
            self.hooks.lock().unwrap().push("apply".into());
            let current = self.live.lock().unwrap().clone();
            if !self.snapshots_have_same_complete_settings(&current, baseline) {
                return Err("baseline changed after prepare".into());
            }
            self.applied.lock().unwrap().push(config.clone());
            if self.fail_partial_apply.load(Ordering::SeqCst) {
                let mut partial = baseline.clone();
                partial.settings[0].value = Some("1".into());
                partial.settings[1].value = Some(config.proxy_server.clone());
                *self.live.lock().unwrap() = partial;
                return Err("injected partial apply failure".into());
            }
            *self.live.lock().unwrap() =
                snapshot("1", &config.proxy_server, &config.bypass.join(","));
            Ok(SystemProxyApplyReport {
                applied: true,
                config: config.clone(),
                snapshot: baseline.clone(),
                warnings: Vec::new(),
            })
        }

        fn snapshots_have_same_complete_settings(
            &self,
            left: &SystemProxySnapshot,
            right: &SystemProxySnapshot,
        ) -> bool {
            left.settings == right.settings
        }

        fn snapshot_matches_config(
            &self,
            snap: &SystemProxySnapshot,
            config: &SystemProxyConfig,
        ) -> bool {
            snapshot_setting_value(snap, "enabled") == Some("1")
                && snapshot_setting_value(snap, "endpoint") == Some(config.proxy_server.as_str())
                && snapshot_setting_value(snap, "bypass") == Some(config.bypass.join(",").as_str())
        }

        fn restore_live(
            &self,
            live: &SystemProxySnapshot,
            baseline: &SystemProxySnapshot,
            owned_targets: &[SystemProxyConfig],
            allow_partial: bool,
        ) -> Result<bool, String> {
            let owned = owned_targets
                .iter()
                .any(|expected| self.snapshot_matches_config(live, expected))
                || (allow_partial
                    && owned_targets.iter().any(|expected| {
                        snapshot_setting_value(live, "endpoint")
                            == Some(expected.proxy_server.as_str())
                    }));
            if !owned || self.snapshots_have_same_complete_settings(live, baseline) {
                return Ok(false);
            }
            *self.live.lock().unwrap() = baseline.clone();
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
            if allow_partial {
                owned_targets.iter().all(|expected| {
                    snapshot_setting_value(final_snapshot, "endpoint")
                        != Some(expected.proxy_server.as_str())
                })
            } else if changed || already_baseline {
                self.snapshots_have_same_complete_settings(final_snapshot, baseline)
            } else {
                owned_targets
                    .iter()
                    .all(|expected| !self.snapshot_matches_config(final_snapshot, expected))
            }
        }
    }

    #[tokio::test]
    async fn round_trip_reload_rollback_and_foreign_takeover() {
        let base = snapshot("0", "10.0.0.1:8080", "baseline.local");
        let driver = MockDriver::new(base.clone());
        let session = SystemProxySession::new(driver.clone());
        let addr_a: SocketAddr = "127.0.0.1:7890".parse().unwrap();
        let addr_b: SocketAddr = "127.0.0.1:7891".parse().unwrap();
        let addr_c: SocketAddr = "127.0.0.1:7892".parse().unwrap();
        let bypass_a = vec!["a.local".to_string()];
        let bypass_b = vec!["b.local".to_string()];
        let bypass_c = vec!["c.local".to_string()];

        let cp_a = session.prepare(&settings(addr_a, &bypass_a)).await.unwrap();
        assert_eq!(cp_a.schema_version, 3);
        let applied = session.apply(&settings(addr_a, &bypass_a)).await.unwrap();
        assert!(applied.changed && applied.verified);
        assert_eq!(
            *driver.live.lock().unwrap(),
            snapshot("1", "127.0.0.1:7890", "a.local")
        );

        let cp_b = session.prepare(&settings(addr_b, &bypass_b)).await.unwrap();
        driver.fail_partial_apply.store(true, Ordering::SeqCst);
        driver.hooks.lock().unwrap().clear();
        assert_eq!(
            session
                .apply(&settings(addr_b, &bypass_b))
                .await
                .unwrap_err()
                .code,
            CapabilityErrorCode::ApplyFailed
        );
        assert!(session.restore(&cp_b).await.unwrap().changed);
        assert_eq!(
            *driver.hooks.lock().unwrap(),
            vec![
                "before_mutate",
                "apply",
                "before_mutate",
                "status",
                "status",
                "after_expected:127.0.0.1:7890",
            ]
        );
        assert_eq!(
            *driver.live.lock().unwrap(),
            snapshot("1", "127.0.0.1:7890", "a.local")
        );

        driver.fail_partial_apply.store(false, Ordering::SeqCst);
        let cp_b = session.prepare(&settings(addr_b, &bypass_b)).await.unwrap();
        let applying_ab = session.applying_checkpoint(&cp_a, &cp_b).unwrap();
        // Crash before apply(B) when OS still has A restores B0 from Applying [A, B].
        let crashed_before_apply = SystemProxySession::new(driver.clone());
        assert!(
            crashed_before_apply
                .restore(&applying_ab)
                .await
                .unwrap()
                .changed
        );
        assert_eq!(*driver.live.lock().unwrap(), base);

        // Multi-reload A -> B -> C converges owned_targets to [C] while preserving B0.
        let cp_a = session.prepare(&settings(addr_a, &bypass_a)).await.unwrap();
        session.apply(&settings(addr_a, &bypass_a)).await.unwrap();
        let cp_b = session.prepare(&settings(addr_b, &bypass_b)).await.unwrap();
        let applying_ab = session.applying_checkpoint(&cp_a, &cp_b).unwrap();
        session.apply(&settings(addr_b, &bypass_b)).await.unwrap();
        let committed_b = session.committed_checkpoint(&applying_ab, &cp_b).unwrap();
        let cp_c = session.prepare(&settings(addr_c, &bypass_c)).await.unwrap();
        let applying_bc = session.applying_checkpoint(&committed_b, &cp_c).unwrap();
        session.apply(&settings(addr_c, &bypass_c)).await.unwrap();
        let committed_c = session.committed_checkpoint(&applying_bc, &cp_c).unwrap();
        let restarted = SystemProxySession::new(driver.clone());
        assert!(restarted.restore(&committed_c).await.unwrap().changed);
        assert_eq!(*driver.live.lock().unwrap(), base);

        // Degraded stop on live session after failed apply(B) restores B0 from Applying [A, B].
        let live_degraded = SystemProxySession::new(driver.clone());
        let cp_a = live_degraded
            .prepare(&settings(addr_a, &bypass_a))
            .await
            .unwrap();
        live_degraded
            .apply(&settings(addr_a, &bypass_a))
            .await
            .unwrap();
        let cp_b = live_degraded
            .prepare(&settings(addr_b, &bypass_b))
            .await
            .unwrap();
        let applying_ab = live_degraded.applying_checkpoint(&cp_a, &cp_b).unwrap();
        driver.fail_partial_apply.store(true, Ordering::SeqCst);
        assert!(live_degraded
            .apply(&settings(addr_b, &bypass_b))
            .await
            .is_err());
        driver.fail_partial_apply.store(false, Ordering::SeqCst);
        assert!(live_degraded.restore(&applying_ab).await.unwrap().changed);
        assert_eq!(*driver.live.lock().unwrap(), base);

        let cp_d = session.prepare(&settings(addr_a, &bypass_a)).await.unwrap();
        session.apply(&settings(addr_a, &bypass_a)).await.unwrap();
        let foreign = snapshot("1", "127.0.0.1:10809", "foreign.local");
        *driver.live.lock().unwrap() = foreign.clone();
        assert!(!session.restore(&cp_d).await.unwrap().changed);
        assert_eq!(*driver.live.lock().unwrap(), foreign);
    }

    #[tokio::test]
    async fn malformed_inputs_and_checkpoints_fail_before_backend_access() {
        let session = SystemProxySession::new(MockDriver::forbidden());
        for bad_addr in ["192.0.2.1:7890", "127.0.0.1:0"] {
            let endpoint = bad_addr.parse().unwrap();
            assert_eq!(
                session
                    .prepare(&settings(endpoint, &[]))
                    .await
                    .unwrap_err()
                    .code,
                CapabilityErrorCode::InvalidRequest
            );
        }
        let ok_addr = "127.0.0.1:7890".parse().unwrap();
        assert_eq!(
            session
                .prepare(&settings(ok_addr, &["bad domain".into()]))
                .await
                .unwrap_err()
                .code,
            CapabilityErrorCode::InvalidRequest
        );
        for legacy_schema in [1_u16, 2_u16] {
            let legacy = CapabilityCheckpoint {
                schema_version: legacy_schema,
                ..session.checkpoint(serde_json::json!({}))
            };
            assert_eq!(
                session.restore(&legacy).await.unwrap_err().code,
                CapabilityErrorCode::UnsupportedCheckpoint
            );
        }
        let foreign_lease = CapabilityCheckpoint {
            lease_key: PlatformLeaseKey::default_route(),
            ..session.checkpoint(serde_json::json!({}))
        };
        assert_eq!(
            session.restore(&foreign_lease).await.unwrap_err().code,
            CapabilityErrorCode::InvalidRequest
        );
        let mut bad_expected = system_proxy_config_from_listen_addr("127.0.0.1:7890").unwrap();
        bad_expected.port = 7891;
        let payload = serde_json::to_value(SystemProxyCheckpointPayload {
            baseline: snapshot("0", "10.0.0.1:8080", "baseline.local"),
            owned_targets: vec![bad_expected],
        })
        .unwrap();
        assert_eq!(
            session
                .restore(&session.checkpoint(payload))
                .await
                .unwrap_err()
                .code,
            CapabilityErrorCode::InvalidRequest
        );
    }
}
