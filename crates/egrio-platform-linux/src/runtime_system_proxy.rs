use std::sync::Arc;

use egrio_platform::{
    SystemProxyApplyReport, SystemProxyConfig, SystemProxyDriver, SystemProxySession,
    SystemProxySnapshot,
};

const CHECKPOINT_SCHEMA_VERSION: u16 = 3;

#[derive(Debug)]
struct NativeDriver;

impl SystemProxyDriver for NativeDriver {
    fn schema_version(&self) -> u16 {
        CHECKPOINT_SCHEMA_VERSION
    }

    fn validate_snapshot(&self, snapshot: &SystemProxySnapshot) -> Result<(), String> {
        super::system_proxy::validate_system_proxy_snapshot(snapshot)
    }

    fn status(&self) -> Result<SystemProxySnapshot, String> {
        super::system_proxy_status()
    }

    fn apply(
        &self,
        config: &SystemProxyConfig,
        baseline: &SystemProxySnapshot,
    ) -> Result<SystemProxyApplyReport, String> {
        super::system_proxy::apply_system_proxy_from_baseline(config, baseline)
    }

    fn snapshots_have_same_complete_settings(
        &self,
        left: &SystemProxySnapshot,
        right: &SystemProxySnapshot,
    ) -> bool {
        super::system_proxy::snapshots_have_same_complete_settings(left, right)
    }

    fn snapshot_matches_config(
        &self,
        snapshot: &SystemProxySnapshot,
        config: &SystemProxyConfig,
    ) -> bool {
        super::system_proxy::snapshot_matches_config(snapshot, config)
    }

    fn restore_live(
        &self,
        live: &SystemProxySnapshot,
        baseline: &SystemProxySnapshot,
        owned_targets: &[SystemProxyConfig],
        allow_partial: bool,
    ) -> Result<bool, String> {
        super::system_proxy::restore_owned_system_proxy(
            live,
            baseline,
            owned_targets,
            allow_partial,
        )
    }

    fn verify_restored(
        &self,
        final_snapshot: &SystemProxySnapshot,
        baseline: &SystemProxySnapshot,
        owned_targets: &[SystemProxyConfig],
        allow_partial: bool,
        _changed: bool,
        _already_baseline: bool,
    ) -> bool {
        !super::system_proxy::snapshot_has_owned_residue(
            final_snapshot,
            baseline,
            owned_targets,
            allow_partial,
        )
    }
}

/// The system-proxy layer: GNOME's proxy settings in the desktop session.
#[must_use]
pub fn system_proxy_session() -> SystemProxySession {
    SystemProxySession::new(Arc::new(NativeDriver))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use egrio_platform::{
        snapshot_setting_value, SystemProxyBackendKind, SystemProxySettingKind,
        SystemProxySettingSnapshot,
    };
    use egrio_runtime::{CapabilityErrorCode, SystemProxyControl, SystemProxySettings};

    use super::*;

    #[derive(Debug)]
    struct MockGnomeDriver {
        live: Mutex<SystemProxySnapshot>,
    }

    impl SystemProxyDriver for MockGnomeDriver {
        fn schema_version(&self) -> u16 {
            CHECKPOINT_SCHEMA_VERSION
        }

        fn validate_snapshot(&self, snapshot: &SystemProxySnapshot) -> Result<(), String> {
            super::super::system_proxy::validate_system_proxy_snapshot(snapshot)
        }

        fn status(&self) -> Result<SystemProxySnapshot, String> {
            Ok(self.live.lock().unwrap().clone())
        }

        fn apply(
            &self,
            config: &SystemProxyConfig,
            baseline: &SystemProxySnapshot,
        ) -> Result<SystemProxyApplyReport, String> {
            *self.live.lock().unwrap() =
                snapshot_from_values(&super::super::system_proxy::expected_setting_values(config));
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
            super::super::system_proxy::snapshots_have_same_complete_settings(left, right)
        }

        fn snapshot_matches_config(
            &self,
            snapshot: &SystemProxySnapshot,
            config: &SystemProxyConfig,
        ) -> bool {
            super::super::system_proxy::snapshot_matches_config(snapshot, config)
        }

        fn restore_live(
            &self,
            live: &SystemProxySnapshot,
            baseline: &SystemProxySnapshot,
            owned_targets: &[SystemProxyConfig],
            allow_partial: bool,
        ) -> Result<bool, String> {
            let (target, changed) = super::super::system_proxy::selectively_restored_snapshot(
                live,
                baseline,
                owned_targets,
                allow_partial,
            )?;
            if changed {
                *self.live.lock().unwrap() = target;
            }
            Ok(changed)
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
            NativeDriver.verify_restored(
                final_snapshot,
                baseline,
                owned_targets,
                allow_partial,
                changed,
                already_baseline,
            )
        }
    }

    fn snapshot_from_values(values: &BTreeMap<String, String>) -> SystemProxySnapshot {
        SystemProxySnapshot {
            os: "linux".into(),
            backend: SystemProxyBackendKind::LinuxDesktopProxy,
            captured_at_unix: 1,
            settings: super::super::system_proxy::GNOME_PROXY_SETTINGS
                .iter()
                .map(|(schema, key)| {
                    let name = format!("{schema}:{key}");
                    SystemProxySettingSnapshot {
                        value: Some(
                            values
                                .get(&name)
                                .cloned()
                                .unwrap_or_else(|| "'baseline'".into()),
                        ),
                        name,
                        kind: SystemProxySettingKind::String,
                    }
                })
                .collect(),
            warnings: Vec::new(),
        }
    }

    #[tokio::test]
    async fn gnome_adapter_preserves_foreign_mode_takeover_and_restores_owned() {
        let baseline = snapshot_from_values(&BTreeMap::from([(
            "org.gnome.system.proxy:mode".into(),
            "'none'".into(),
        )]));
        let driver = Arc::new(MockGnomeDriver {
            live: Mutex::new(baseline.clone()),
        });
        let adapter = SystemProxySession::new(driver.clone());
        let settings = SystemProxySettings {
            http_proxy: Some("127.0.0.1:51820".parse().unwrap()),
            https_proxy: Some("127.0.0.1:51820".parse().unwrap()),
            bypass: vec!["localhost".into()],
        };
        let checkpoint = adapter.prepare(&settings).await.unwrap();
        assert_eq!(checkpoint.schema_version, CHECKPOINT_SCHEMA_VERSION);
        assert!(adapter.apply(&settings).await.unwrap().verified);

        let mut legacy = checkpoint.clone();
        legacy.schema_version = 1;
        assert_eq!(
            adapter.restore(&legacy).await.unwrap_err().code,
            CapabilityErrorCode::UnsupportedCheckpoint
        );

        // User edits ignore-hosts during session; normal close restores proxy while preserving tweak.
        driver
            .live
            .lock()
            .unwrap()
            .settings
            .iter_mut()
            .find(|s| s.name == "org.gnome.system.proxy:ignore-hosts")
            .unwrap()
            .value = Some("['localhost', 'edited.local']".into());

        let restored = adapter.restore(&checkpoint).await.unwrap();
        assert!(restored.changed);
        assert!(restored.verified);
        let after = driver.live.lock().unwrap().clone();
        assert_eq!(
            snapshot_setting_value(&after, "org.gnome.system.proxy:mode"),
            Some("'none'")
        );
        assert_eq!(
            snapshot_setting_value(&after, "org.gnome.system.proxy:ignore-hosts"),
            Some("['localhost', 'edited.local']")
        );
    }
}
