use std::sync::Arc;

use egrio_platform::{
    validate_ascii_bypass_domains, SystemProxyApplyReport, SystemProxyConfig, SystemProxyDriver,
    SystemProxySession, SystemProxySnapshot,
};

const CHECKPOINT_SCHEMA_VERSION: u16 = 3;

#[derive(Debug)]
struct NativeDriver;

impl SystemProxyDriver for NativeDriver {
    fn schema_version(&self) -> u16 {
        CHECKPOINT_SCHEMA_VERSION
    }

    fn reject_zero_port(&self) -> bool {
        true
    }

    fn validate_config(&self, config: &SystemProxyConfig) -> Result<(), String> {
        validate_ascii_bypass_domains(&config.bypass)
    }

    fn validate_snapshot(&self, snapshot: &SystemProxySnapshot) -> Result<(), String> {
        super::system_proxy::validate_system_proxy_snapshot(snapshot)
    }

    fn validate_prepare_baseline(&self, baseline: &SystemProxySnapshot) -> Result<(), String> {
        self.validate_snapshot(baseline)?;
        if super::system_proxy::snapshot_has_enabled_authenticated_proxy(baseline) {
            return Err(
                "macOS system proxy takeover refuses an enabled authenticated baseline".into(),
            );
        }
        Ok(())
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

/// The system-proxy layer: proxies on every network service. Egrio's tunnel
/// leaves the physical service primary, so they apply with TUN on as well.
#[must_use]
pub fn system_proxy_session() -> SystemProxySession {
    SystemProxySession::new(Arc::new(NativeDriver))
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Mutex;

    use egrio_platform::{
        system_proxy_config_from_listen_addr, SystemProxyBackendKind, SystemProxySettingKind,
        SystemProxySettingSnapshot,
    };
    use egrio_runtime::{CapabilityErrorCode, SystemProxyControl, SystemProxySettings};

    use super::*;
    use crate::system_proxy;

    #[derive(Debug)]
    struct MockMacosDriver {
        snapshot: Mutex<SystemProxySnapshot>,
    }

    impl SystemProxyDriver for MockMacosDriver {
        fn schema_version(&self) -> u16 {
            CHECKPOINT_SCHEMA_VERSION
        }

        fn reject_zero_port(&self) -> bool {
            true
        }

        fn validate_config(&self, config: &SystemProxyConfig) -> Result<(), String> {
            NativeDriver.validate_config(config)
        }

        fn validate_snapshot(&self, snapshot: &SystemProxySnapshot) -> Result<(), String> {
            NativeDriver.validate_snapshot(snapshot)
        }

        fn validate_prepare_baseline(&self, baseline: &SystemProxySnapshot) -> Result<(), String> {
            NativeDriver.validate_prepare_baseline(baseline)
        }

        fn status(&self) -> Result<SystemProxySnapshot, String> {
            Ok(self.snapshot.lock().unwrap().clone())
        }

        fn apply(
            &self,
            config: &SystemProxyConfig,
            baseline: &SystemProxySnapshot,
        ) -> Result<SystemProxyApplyReport, String> {
            if !system_proxy::snapshots_have_same_complete_settings(&self.status()?, baseline) {
                return Err("system proxy baseline changed after prepare".into());
            }
            *self.snapshot.lock().unwrap() =
                proxy_snapshot(&config.host, config.port, true, &config.bypass);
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
            system_proxy::snapshots_have_same_complete_settings(left, right)
        }

        fn snapshot_matches_config(
            &self,
            snapshot: &SystemProxySnapshot,
            config: &SystemProxyConfig,
        ) -> bool {
            system_proxy::snapshot_matches_config(snapshot, config)
        }

        fn restore_live(
            &self,
            live: &SystemProxySnapshot,
            baseline: &SystemProxySnapshot,
            owned_targets: &[SystemProxyConfig],
            allow_partial: bool,
        ) -> Result<bool, String> {
            let (restored, changed) = system_proxy::selectively_restored_snapshot(
                live,
                baseline,
                owned_targets,
                allow_partial,
            );
            *self.snapshot.lock().unwrap() = restored;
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

    fn proxy_snapshot(
        host: &str,
        port: u16,
        enabled: bool,
        bypass: &[String],
    ) -> SystemProxySnapshot {
        let service = "Wi-Fi";
        let mut settings = vec![SystemProxySettingSnapshot {
            name: "macos:services".into(),
            kind: SystemProxySettingKind::String,
            value: Some(service.into()),
        }];
        for kind in ["web", "secure-web", "socks"] {
            settings.push(SystemProxySettingSnapshot {
                name: format!("macos:{service}:{kind}"),
                kind: SystemProxySettingKind::String,
                value: Some(format!(
                    "Enabled: {}\nServer: {host}\nPort: {port}\nAuthenticated Proxy Enabled: 0\n",
                    if enabled { "Yes" } else { "No" }
                )),
            });
        }
        settings.push(SystemProxySettingSnapshot {
            name: format!("macos:{service}:bypass"),
            kind: SystemProxySettingKind::String,
            value: Some(bypass.join("\n")),
        });
        SystemProxySnapshot {
            os: "macos".into(),
            backend: SystemProxyBackendKind::MacosNetworkSetup,
            captured_at_unix: 0,
            settings,
            warnings: Vec::new(),
        }
    }

    #[tokio::test]
    async fn macos_contract_refuses_authenticated_baselines_and_restores_partial_takeovers() {
        let mut authenticated = proxy_snapshot("10.0.0.1", 8080, true, &[]);
        for setting in authenticated.settings.iter_mut().filter(|setting| {
            setting.name.ends_with(":web")
                || setting.name.ends_with(":secure-web")
                || setting.name.ends_with(":socks")
        }) {
            setting.value = setting.value.as_ref().map(|value| {
                value.replace(
                    "Authenticated Proxy Enabled: 0",
                    "Authenticated Proxy Enabled: 1\nUsername: user",
                )
            });
        }
        let settings = SystemProxySettings {
            http_proxy: Some(SocketAddr::from(([127, 0, 0, 1], 7890))),
            https_proxy: Some(SocketAddr::from(([127, 0, 0, 1], 7890))),
            bypass: vec!["localhost".into()],
        };
        let auth_adapter = SystemProxySession::new(Arc::new(MockMacosDriver {
            snapshot: Mutex::new(authenticated),
        }));
        let auth_error = auth_adapter.prepare(&settings).await.unwrap_err();
        assert_eq!(auth_error.code, CapabilityErrorCode::ObserveFailed);
        assert!(auth_error
            .message
            .contains("macOS system proxy takeover refuses an enabled authenticated baseline"));

        let baseline = proxy_snapshot(
            "10.0.0.1",
            8080,
            false,
            &["localhost, 127.0.0.1".into(), "内网.local".into()],
        );
        let driver = Arc::new(MockMacosDriver {
            snapshot: Mutex::new(baseline.clone()),
        });
        let adapter = SystemProxySession::new(driver.clone());
        let checkpoint = adapter.prepare(&settings).await.unwrap();
        assert_eq!(checkpoint.schema_version, CHECKPOINT_SCHEMA_VERSION);
        assert!(adapter.apply(&settings).await.unwrap().verified);

        let mut legacy = checkpoint.clone();
        legacy.schema_version = 2;
        assert_eq!(
            adapter.restore(&legacy).await.unwrap_err().code,
            CapabilityErrorCode::UnsupportedCheckpoint
        );

        let mut partial_takeover = driver.snapshot.lock().unwrap().clone();
        partial_takeover
            .settings
            .iter_mut()
            .find(|setting| setting.name.ends_with(":secure-web"))
            .unwrap()
            .value = Some(
            "Enabled: Yes\nServer: 127.0.0.1\nPort: 10809\nAuthenticated Proxy Enabled: 0\n".into(),
        );
        *driver.snapshot.lock().unwrap() = partial_takeover.clone();

        let restored = adapter.restore(&checkpoint).await.unwrap();
        assert!(restored.changed);
        assert!(restored.verified);
        let mut expected = system_proxy_config_from_listen_addr("127.0.0.1:7890").unwrap();
        expected.bypass = vec!["localhost".into()];
        assert!(!system_proxy::snapshot_has_owned_residue(
            &driver.snapshot.lock().unwrap(),
            &baseline,
            std::slice::from_ref(&expected),
            false
        ));
    }
}
