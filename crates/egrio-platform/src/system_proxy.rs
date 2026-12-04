use std::net::{IpAddr, SocketAddr};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const DEFAULT_SYSTEM_PROXY_BYPASS_DOMAINS: &[&str] =
    &["localhost", "127.0.0.1", "::1", "<local>"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum SystemProxyBackendKind {
    WindowsWinInet,
    MacosNetworkSetup,
    LinuxDesktopProxy,
    Unsupported,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum SystemProxySettingKind {
    Dword,
    String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SystemProxySettingSnapshot {
    pub name: String,
    pub kind: SystemProxySettingKind,
    pub value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SystemProxyConfig {
    pub listen_addr: String,
    pub host: String,
    pub port: u16,
    pub proxy_server: String,
    pub bypass: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SystemProxySnapshot {
    pub os: String,
    pub backend: SystemProxyBackendKind,
    pub captured_at_unix: i64,
    pub settings: Vec<SystemProxySettingSnapshot>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SystemProxyCheckpointPayload {
    pub baseline: SystemProxySnapshot,
    pub owned_targets: Vec<SystemProxyConfig>,
}

impl SystemProxyCheckpointPayload {
    #[must_use]
    pub fn primary_expected(&self) -> &SystemProxyConfig {
        self.owned_targets
            .last()
            .expect("validated system proxy checkpoint has at least one owned target")
    }

    #[must_use]
    pub fn matches_any(&self, predicate: impl Fn(&SystemProxyConfig) -> bool) -> bool {
        self.owned_targets.iter().any(predicate)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SystemProxyApplyReport {
    pub applied: bool,
    pub config: SystemProxyConfig,
    pub snapshot: SystemProxySnapshot,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SystemProxyRestoreReport {
    pub restored: bool,
    pub snapshot: SystemProxySnapshot,
    pub warnings: Vec<String>,
}

pub fn snapshot_setting_value<'a>(
    snapshot: &'a SystemProxySnapshot,
    name: &str,
) -> Option<&'a str> {
    snapshot
        .settings
        .iter()
        .find(|setting| setting.name == name)
        .and_then(|setting| setting.value.as_deref())
}

pub fn validate_ascii_bypass_domains(domains: &[String]) -> Result<(), String> {
    if let Some(value) = domains.iter().find(|value| {
        value.is_empty()
            || !value.is_ascii()
            || value.chars().any(char::is_whitespace)
            || value.chars().any(char::is_control)
    }) {
        return Err(format!("invalid system proxy bypass domain: {value}"));
    }
    Ok(())
}

pub fn system_proxy_config_from_endpoints(
    http_proxy: Option<SocketAddr>,
    https_proxy: Option<SocketAddr>,
    bypass: &[String],
    reject_zero_port: bool,
) -> Result<SystemProxyConfig, String> {
    let endpoint = http_proxy
        .or(https_proxy)
        .ok_or_else(|| "system proxy settings require an HTTP or HTTPS endpoint".to_string())?;
    if http_proxy
        .zip(https_proxy)
        .is_some_and(|(http, https)| http != https)
    {
        return Err("system proxy backend requires one shared HTTP/HTTPS proxy endpoint".into());
    }
    if !endpoint.ip().is_loopback() || (reject_zero_port && endpoint.port() == 0) {
        return Err("system proxy endpoint must be a local Core loopback listener".into());
    }
    let mut config = system_proxy_config_from_listen_addr(&endpoint.to_string())?;
    config.bypass = bypass.to_vec();
    Ok(config)
}

pub fn validate_expected_system_proxy_config(
    config: &SystemProxyConfig,
    reject_zero_port: bool,
) -> Result<(), String> {
    let parsed = system_proxy_config_from_listen_addr(&config.listen_addr)?;
    if !parsed
        .host
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
        || (reject_zero_port && parsed.port == 0)
        || parsed.proxy_server != config.proxy_server
        || parsed.host != config.host
        || parsed.port != config.port
    {
        return Err("system proxy checkpoint contains an invalid expected listener".into());
    }
    Ok(())
}

pub fn decode_system_proxy_checkpoint_payload(
    payload: &serde_json::Value,
    reject_zero_port: bool,
    validate_config: impl Fn(&SystemProxyConfig) -> Result<(), String>,
    validate_baseline: impl Fn(&SystemProxySnapshot) -> Result<(), String>,
) -> Result<SystemProxyCheckpointPayload, String> {
    let decoded: SystemProxyCheckpointPayload =
        serde_json::from_value(payload.clone()).map_err(|error| error.to_string())?;
    if !(1..=2).contains(&decoded.owned_targets.len()) {
        return Err("system proxy checkpoint must contain one or two owned targets".into());
    }
    if decoded.owned_targets.len() == 2 && decoded.owned_targets[0] == decoded.owned_targets[1] {
        return Err("system proxy checkpoint contains duplicate owned targets".into());
    }
    for target in &decoded.owned_targets {
        validate_expected_system_proxy_config(target, reject_zero_port)?;
        validate_config(target)?;
    }
    validate_baseline(&decoded.baseline)?;
    Ok(decoded)
}

pub fn transition_applying_system_proxy_payload(
    current_payload: &serde_json::Value,
    candidate_payload: &serde_json::Value,
    reject_zero_port: bool,
    validate_config: impl Fn(&SystemProxyConfig) -> Result<(), String>,
    validate_baseline: impl Fn(&SystemProxySnapshot) -> Result<(), String>,
) -> Result<serde_json::Value, String> {
    let current = decode_system_proxy_checkpoint_payload(
        current_payload,
        reject_zero_port,
        &validate_config,
        &validate_baseline,
    )?;
    let candidate = decode_system_proxy_checkpoint_payload(
        candidate_payload,
        reject_zero_port,
        &validate_config,
        &validate_baseline,
    )?;
    if candidate.owned_targets.len() != 1 {
        return Err(
            "prepared system proxy candidate checkpoint must contain a single target".into(),
        );
    }
    let active = current.primary_expected().clone();
    let next = candidate.primary_expected().clone();
    let owned_targets = if active == next {
        vec![active]
    } else {
        vec![active, next]
    };
    serde_json::to_value(SystemProxyCheckpointPayload {
        baseline: current.baseline,
        owned_targets,
    })
    .map_err(|error| error.to_string())
}

pub fn transition_committed_system_proxy_payload(
    applying_payload: &serde_json::Value,
    candidate_payload: &serde_json::Value,
    reject_zero_port: bool,
    validate_config: impl Fn(&SystemProxyConfig) -> Result<(), String>,
    validate_baseline: impl Fn(&SystemProxySnapshot) -> Result<(), String>,
) -> Result<serde_json::Value, String> {
    let applying = decode_system_proxy_checkpoint_payload(
        applying_payload,
        reject_zero_port,
        &validate_config,
        &validate_baseline,
    )?;
    let candidate = decode_system_proxy_checkpoint_payload(
        candidate_payload,
        reject_zero_port,
        &validate_config,
        &validate_baseline,
    )?;
    if candidate.owned_targets.len() != 1 {
        return Err(
            "prepared system proxy candidate checkpoint must contain a single target".into(),
        );
    }
    let committed = candidate.primary_expected().clone();
    if !applying.matches_any(|target| target == &committed) {
        return Err("applying system proxy checkpoint does not cover the committed target".into());
    }
    serde_json::to_value(SystemProxyCheckpointPayload {
        baseline: applying.baseline,
        owned_targets: vec![committed],
    })
    .map_err(|error| error.to_string())
}

pub fn system_proxy_config_from_listen_addr(
    listen_addr: &str,
) -> Result<SystemProxyConfig, String> {
    let addr = listen_addr
        .parse::<SocketAddr>()
        .map_err(|error| format!("native core listen address must be host:port: {error}"))?;
    let addr = egrio_core::local_listener_address(addr);
    let host = addr.ip().to_string();
    let port = addr.port();
    // A single `host:port` (no `http=`/`https=`/`socks=` scheme prefixes) is
    // what the Windows Settings "manual proxy" address/port fields render.
    // WinINET applies it to every protocol, and the native core's mixed
    // inbound already serves HTTP CONNECT and SOCKS on the one port, so the
    // per-scheme form only broke the Settings UI display without buying
    // anything.
    let proxy_server = proxy_endpoint(&host, port);

    Ok(SystemProxyConfig {
        listen_addr: addr.to_string(),
        host,
        port,
        proxy_server,
        bypass: DEFAULT_SYSTEM_PROXY_BYPASS_DOMAINS
            .iter()
            .map(|value| (*value).into())
            .collect(),
    })
}

pub fn unsupported_system_proxy_status(os: impl Into<String>) -> SystemProxySnapshot {
    SystemProxySnapshot {
        os: os.into(),
        backend: SystemProxyBackendKind::Unsupported,
        captured_at_unix: system_proxy_now_unix(),
        settings: Vec::new(),
        warnings: vec!["system proxy status is not implemented on this OS yet".into()],
    }
}

fn proxy_endpoint(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub fn system_proxy_now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_proxy_config_targets_native_core_listener() {
        let config = system_proxy_config_from_listen_addr("127.0.0.1:51820").expect("config");

        assert_eq!(config.host, "127.0.0.1");
        assert_eq!(config.port, 51820);
        assert_eq!(config.proxy_server, "127.0.0.1:51820");
        assert!(config.bypass.contains(&"<local>".into()));
    }

    #[test]
    fn system_proxy_config_formats_ipv6_endpoint_for_proxy_string() {
        let config = system_proxy_config_from_listen_addr("[::1]:51820").expect("config");

        assert_eq!(config.proxy_server, "[::1]:51820");
    }

    #[test]
    fn wildcard_listener_uses_loopback_for_system_proxy_clients() {
        for (bound, expected) in [
            ("0.0.0.0:7890", "127.0.0.1:7890"),
            ("[::]:7891", "[::1]:7891"),
        ] {
            let config = system_proxy_config_from_listen_addr(bound).unwrap();
            assert_eq!(config.listen_addr, expected);
            assert_eq!(config.proxy_server, expected);
        }
    }

    #[test]
    fn invalid_listen_addr_is_rejected() {
        let error = system_proxy_config_from_listen_addr("not-a-listener")
            .expect_err("invalid listener should fail");

        assert!(error.contains("host:port"));
    }

    #[test]
    fn unsupported_snapshot_keeps_warning() {
        let snapshot = unsupported_system_proxy_status("unknown");

        assert_eq!(snapshot.backend, SystemProxyBackendKind::Unsupported);
        assert_eq!(
            snapshot.warnings,
            vec!["system proxy status is not implemented on this OS yet"]
        );
    }

    #[test]
    fn payload_transitions_bound_owned_targets_and_preserve_baseline() {
        let b0 = unsupported_system_proxy_status("test");
        let a = system_proxy_config_from_listen_addr("127.0.0.1:7890").unwrap();
        let b = system_proxy_config_from_listen_addr("127.0.0.1:7891").unwrap();
        let c = system_proxy_config_from_listen_addr("127.0.0.1:7892").unwrap();

        let cp_a = serde_json::to_value(SystemProxyCheckpointPayload {
            baseline: b0.clone(),
            owned_targets: vec![a.clone()],
        })
        .unwrap();
        let cand_b = serde_json::to_value(SystemProxyCheckpointPayload {
            baseline: unsupported_system_proxy_status("live-a"),
            owned_targets: vec![b.clone()],
        })
        .unwrap();

        let applying_ab =
            transition_applying_system_proxy_payload(&cp_a, &cand_b, true, |_| Ok(()), |_| Ok(()))
                .unwrap();
        let decoded_ab =
            decode_system_proxy_checkpoint_payload(&applying_ab, true, |_| Ok(()), |_| Ok(()))
                .unwrap();
        assert_eq!(decoded_ab.baseline, b0);
        assert_eq!(decoded_ab.owned_targets, vec![a.clone(), b.clone()]);
        assert_eq!(decoded_ab.primary_expected(), &b);

        let committed_b = transition_committed_system_proxy_payload(
            &applying_ab,
            &cand_b,
            true,
            |_| Ok(()),
            |_| Ok(()),
        )
        .unwrap();
        let decoded_b =
            decode_system_proxy_checkpoint_payload(&committed_b, true, |_| Ok(()), |_| Ok(()))
                .unwrap();
        assert_eq!(decoded_b.baseline, b0);
        assert_eq!(decoded_b.owned_targets, vec![b.clone()]);

        let cand_c = serde_json::to_value(SystemProxyCheckpointPayload {
            baseline: unsupported_system_proxy_status("live-b"),
            owned_targets: vec![c.clone()],
        })
        .unwrap();
        let applying_bc = transition_applying_system_proxy_payload(
            &committed_b,
            &cand_c,
            true,
            |_| Ok(()),
            |_| Ok(()),
        )
        .unwrap();
        let committed_c = transition_committed_system_proxy_payload(
            &applying_bc,
            &cand_c,
            true,
            |_| Ok(()),
            |_| Ok(()),
        )
        .unwrap();
        let decoded_c =
            decode_system_proxy_checkpoint_payload(&committed_c, true, |_| Ok(()), |_| Ok(()))
                .unwrap();
        assert_eq!(decoded_c.baseline, b0);
        assert_eq!(decoded_c.owned_targets, vec![c.clone()]);

        for invalid_targets in [vec![], vec![a.clone(), a.clone()], vec![a, b, c]] {
            let bad = serde_json::to_value(SystemProxyCheckpointPayload {
                baseline: b0.clone(),
                owned_targets: invalid_targets,
            })
            .unwrap();
            assert!(
                decode_system_proxy_checkpoint_payload(&bad, true, |_| Ok(()), |_| Ok(())).is_err()
            );
        }
    }
}
