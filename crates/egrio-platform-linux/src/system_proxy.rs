use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

use egrio_platform::{
    snapshot_setting_value, system_proxy_now_unix, SystemProxyApplyReport, SystemProxyBackendKind,
    SystemProxyConfig, SystemProxySettingKind, SystemProxySettingSnapshot, SystemProxySnapshot,
};

const GNOME_PROXY_SCHEMA: &str = "org.gnome.system.proxy";
const GNOME_PROXY_SUBPROTOCOLS: &[&str] = &[
    "org.gnome.system.proxy.http",
    "org.gnome.system.proxy.https",
    "org.gnome.system.proxy.ftp",
    "org.gnome.system.proxy.socks",
];
pub(crate) const GNOME_PROXY_SETTINGS: &[(&str, &str)] = &[
    ("org.gnome.system.proxy", "mode"),
    ("org.gnome.system.proxy", "autoconfig-url"),
    ("org.gnome.system.proxy", "ignore-hosts"),
    ("org.gnome.system.proxy", "use-same-proxy"),
    ("org.gnome.system.proxy.http", "enabled"),
    ("org.gnome.system.proxy.http", "host"),
    ("org.gnome.system.proxy.http", "port"),
    ("org.gnome.system.proxy.http", "use-authentication"),
    ("org.gnome.system.proxy.http", "authentication-user"),
    ("org.gnome.system.proxy.http", "authentication-password"),
    ("org.gnome.system.proxy.https", "host"),
    ("org.gnome.system.proxy.https", "port"),
    ("org.gnome.system.proxy.ftp", "host"),
    ("org.gnome.system.proxy.ftp", "port"),
    ("org.gnome.system.proxy.socks", "host"),
    ("org.gnome.system.proxy.socks", "port"),
];

pub fn system_proxy_status() -> Result<SystemProxySnapshot, String> {
    snapshot_linux_gsettings()
}

pub(crate) fn apply_system_proxy_from_baseline(
    config: &SystemProxyConfig,
    baseline: &SystemProxySnapshot,
) -> Result<SystemProxyApplyReport, String> {
    validate_system_proxy_snapshot(baseline)?;
    let live = system_proxy_status()?;
    validate_system_proxy_snapshot(&live)?;
    if !snapshots_have_same_complete_settings(&live, baseline) {
        return Err(
            "Linux system proxy settings changed after the Runtime checkpoint was prepared".into(),
        );
    }

    if let Err(error) = apply_linux_gsettings(config) {
        return Err(rollback_apply_error(error, baseline));
    }

    Ok(SystemProxyApplyReport {
        applied: true,
        config: config.clone(),
        snapshot: baseline.clone(),
        warnings: vec![
            "Linux system proxy mode uses GNOME GSettings and only covers applications that honor org.gnome.system.proxy"
                .into(),
        ],
    })
}

fn snapshot_linux_gsettings() -> Result<SystemProxySnapshot, String> {
    let recursive = Command::new("gsettings")
        .args(["list-recursively", GNOME_PROXY_SCHEMA])
        .output();
    let parsed_recursive = match recursive {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(unavailable_snapshot(
                "gsettings command is not available; Linux desktop proxy settings cannot be inspected",
            ));
        }
        Err(error) => {
            return Err(format!(
                "failed to run gsettings list-recursively {GNOME_PROXY_SCHEMA}: {error}"
            ));
        }
        Ok(output) if output.status.success() => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            Some(parse_gsettings_recursive_output(&stdout))
        }
        Ok(_) => None,
    };

    if parsed_recursive.is_none() && !gnome_proxy_schema_available()? {
        return Ok(unavailable_snapshot(
            "GNOME system proxy schema org.gnome.system.proxy is not available",
        ));
    }

    let settings = GNOME_PROXY_SETTINGS
        .iter()
        .map(|(schema, key)| {
            let name = gsettings_snapshot_name(schema, key);
            let value = match parsed_recursive.as_ref().and_then(|map| map.get(&name)) {
                Some(value) => value.clone(),
                None => run_gsettings(&["get".into(), (*schema).into(), (*key).into()])?,
            };
            Ok(SystemProxySettingSnapshot {
                name,
                kind: SystemProxySettingKind::String,
                value: Some(value),
            })
        })
        .collect::<Result<Vec<_>, String>>()?;

    Ok(SystemProxySnapshot {
        os: "linux".into(),
        backend: SystemProxyBackendKind::LinuxDesktopProxy,
        captured_at_unix: system_proxy_now_unix(),
        settings,
        warnings: Vec::new(),
    })
}

fn parse_gsettings_recursive_output(output: &str) -> BTreeMap<String, String> {
    let wanted: BTreeSet<(&str, &str)> = GNOME_PROXY_SETTINGS.iter().copied().collect();
    let mut values = BTreeMap::new();
    for line in output.lines() {
        let Some((schema, rest)) = line.split_once(' ') else {
            continue;
        };
        let Some((key, value)) = rest.split_once(' ') else {
            continue;
        };
        if wanted.contains(&(schema, key)) {
            values.insert(
                gsettings_snapshot_name(schema, key),
                value.trim().to_string(),
            );
        }
    }
    values
}

fn unavailable_snapshot(warning: impl Into<String>) -> SystemProxySnapshot {
    SystemProxySnapshot {
        os: "linux".into(),
        backend: SystemProxyBackendKind::LinuxDesktopProxy,
        captured_at_unix: system_proxy_now_unix(),
        settings: Vec::new(),
        warnings: vec![warning.into()],
    }
}

pub(crate) fn validate_system_proxy_snapshot(snapshot: &SystemProxySnapshot) -> Result<(), String> {
    if snapshot.os != "linux" || snapshot.backend != SystemProxyBackendKind::LinuxDesktopProxy {
        return Err("system proxy snapshot does not use the Linux GNOME GSettings contract".into());
    }
    if !snapshot.warnings.is_empty() {
        return Err(format!(
            "Linux system proxy snapshot is unavailable: {}",
            snapshot.warnings.join("; ")
        ));
    }
    let expected = GNOME_PROXY_SETTINGS
        .iter()
        .map(|(schema, key)| gsettings_snapshot_name(schema, key))
        .collect::<Vec<_>>();
    if snapshot.settings.len() != expected.len() {
        return Err(format!(
            "Linux system proxy snapshot has {} settings; expected {}",
            snapshot.settings.len(),
            expected.len()
        ));
    }
    let mut names = BTreeSet::new();
    for setting in &snapshot.settings {
        if setting.kind != SystemProxySettingKind::String || setting.value.is_none() {
            return Err(format!(
                "Linux system proxy snapshot setting '{}' is not a persisted string",
                setting.name
            ));
        }
        if !names.insert(setting.name.clone()) {
            return Err(format!(
                "Linux system proxy snapshot contains duplicate setting '{}'",
                setting.name
            ));
        }
    }
    for name in expected {
        if !names.contains(&name) {
            return Err(format!(
                "Linux system proxy snapshot is missing setting '{name}'"
            ));
        }
    }
    Ok(())
}

pub(crate) fn expected_setting_values(config: &SystemProxyConfig) -> BTreeMap<String, String> {
    linux_apply_gsettings_commands(config)
        .into_iter()
        .filter_map(|command| {
            (command.len() == 4).then(|| {
                (
                    gsettings_snapshot_name(&command[1], &command[2]),
                    command[3].clone(),
                )
            })
        })
        .collect()
}

pub(crate) fn snapshot_matches_config(
    snapshot: &SystemProxySnapshot,
    config: &SystemProxyConfig,
) -> bool {
    if validate_system_proxy_snapshot(snapshot).is_err() {
        return false;
    }
    let expected = expected_setting_values(config);
    expected.iter().all(|(name, value)| {
        snapshot_setting_value(snapshot, name).is_some_and(|actual| actual == value)
    })
}

pub(crate) fn snapshots_have_same_complete_settings(
    left: &SystemProxySnapshot,
    right: &SystemProxySnapshot,
) -> bool {
    if validate_system_proxy_snapshot(left).is_err()
        || validate_system_proxy_snapshot(right).is_err()
    {
        return false;
    }
    let values = |snapshot: &SystemProxySnapshot| {
        snapshot
            .settings
            .iter()
            .map(|setting| {
                (
                    setting.name.clone(),
                    (setting.kind.clone(), setting.value.clone()),
                )
            })
            .collect::<BTreeMap<_, _>>()
    };
    values(left) == values(right)
}

pub(crate) fn snapshot_has_owned_residue(
    snapshot: &SystemProxySnapshot,
    baseline: &SystemProxySnapshot,
    owned_targets: &[SystemProxyConfig],
    allow_partial: bool,
) -> bool {
    selectively_restored_snapshot(snapshot, baseline, owned_targets, allow_partial)
        .map(|(_, changed)| changed)
        .unwrap_or(true)
}

pub(crate) fn restore_owned_system_proxy(
    live: &SystemProxySnapshot,
    baseline: &SystemProxySnapshot,
    owned_targets: &[SystemProxyConfig],
    allow_partial: bool,
) -> Result<bool, String> {
    let (target, changed) =
        selectively_restored_snapshot(live, baseline, owned_targets, allow_partial)?;
    if changed {
        for command in linux_restore_changed_gsettings_commands(live, &target)? {
            run_gsettings(&command)?;
        }
    }
    Ok(changed)
}

pub(crate) fn selectively_restored_snapshot(
    live: &SystemProxySnapshot,
    baseline: &SystemProxySnapshot,
    owned_targets: &[SystemProxyConfig],
    allow_partial: bool,
) -> Result<(SystemProxySnapshot, bool), String> {
    validate_system_proxy_snapshot(live)?;
    validate_system_proxy_snapshot(baseline)?;
    let expected_maps: Vec<BTreeMap<String, String>> =
        owned_targets.iter().map(expected_setting_values).collect();
    let matches_any_expected = |name: &str, actual: &str| {
        expected_maps
            .iter()
            .any(|expected| expected.get(name).map(String::as_str) == Some(actual))
    };

    let is_owned_endpoint = |schema: &str| -> bool {
        let host_key = gsettings_snapshot_name(schema, "host");
        let port_key = gsettings_snapshot_name(schema, "port");
        let live_host = snapshot_setting_value(live, &host_key);
        let live_port = snapshot_setting_value(live, &port_key);
        let base_host = snapshot_setting_value(baseline, &host_key);
        let base_port = snapshot_setting_value(baseline, &port_key);
        expected_maps.iter().any(|expected| {
            expected.get(&host_key).map(String::as_str) == live_host
                && expected.get(&port_key).map(String::as_str) == live_port
        }) || ((live_port == base_port
            && live_host != base_host
            && live_host.is_some_and(|host| matches_any_expected(&host_key, host)))
            || (live_host == base_host
                && live_port != base_port
                && live_port.is_some_and(|port| matches_any_expected(&port_key, port))))
    };
    let is_baseline_endpoint = |schema: &str| -> bool {
        let host_key = gsettings_snapshot_name(schema, "host");
        let port_key = gsettings_snapshot_name(schema, "port");
        snapshot_setting_value(live, &host_key) == snapshot_setting_value(baseline, &host_key)
            && snapshot_setting_value(live, &port_key)
                == snapshot_setting_value(baseline, &port_key)
    };

    let any_owned_endpoint = GNOME_PROXY_SUBPROTOCOLS
        .iter()
        .any(|schema| is_owned_endpoint(schema));
    let live_mode = snapshot_setting_value(live, "org.gnome.system.proxy:mode");
    let has_foreign_manual_endpoint = live_mode == Some("'manual'")
        && GNOME_PROXY_SUBPROTOCOLS
            .iter()
            .any(|schema| !is_owned_endpoint(schema) && !is_baseline_endpoint(schema));
    // Detect an interrupted `apply` recovered in a fresh process (where
    // `allow_partial` is false): if no foreign manual endpoint exists and
    // every live setting either still matches `baseline` or already equals one
    // of Egrio's `owned_targets` settings (e.g. `mode` switched from `'auto'`
    // to `'manual'` and `autoconfig-url` cleared to `''` right before a crash
    // prior to writing endpoints), Egrio owns those half-applied mode/HTTP keys
    // and must restore them to `baseline`.
    let crash_prefix_without_foreign_changes = !has_foreign_manual_endpoint
        && live.settings.iter().all(|setting| {
            let Some(live_val) = setting.value.as_deref() else {
                return false;
            };
            snapshot_setting_value(baseline, &setting.name) == Some(live_val)
                || matches_any_expected(&setting.name, live_val)
        })
        && !snapshots_have_same_complete_settings(live, baseline);
    let owns_proxy_mode = !has_foreign_manual_endpoint
        && (any_owned_endpoint
            || crash_prefix_without_foreign_changes
            || (allow_partial && live_mode == Some("'manual'")));
    let http_owned = is_owned_endpoint("org.gnome.system.proxy.http")
        || crash_prefix_without_foreign_changes
        || (allow_partial && owns_proxy_mode);

    let mut target = baseline.clone();
    for setting in &mut target.settings {
        let live_setting = live
            .settings
            .iter()
            .find(|candidate| candidate.name == setting.name)
            .ok_or_else(|| format!("Linux system proxy snapshot is missing {}", setting.name))?;
        if live_setting.kind != SystemProxySettingKind::String {
            return Err(format!(
                "Linux system proxy foreign setting {} has an unsupported kind",
                setting.name
            ));
        }
        let Some(live_value) = live_setting.value.as_deref() else {
            return Err(format!(
                "Linux system proxy setting {} has no value",
                setting.name
            ));
        };
        let (schema, key) = parse_gsettings_snapshot_name(&setting.name)?;
        let restore_to_baseline = match (schema, key) {
            (
                "org.gnome.system.proxy.http"
                | "org.gnome.system.proxy.https"
                | "org.gnome.system.proxy.ftp"
                | "org.gnome.system.proxy.socks",
                "host" | "port",
            ) => is_owned_endpoint(schema),
            (
                "org.gnome.system.proxy.http",
                "enabled"
                | "use-authentication"
                | "authentication-user"
                | "authentication-password",
            ) => http_owned && matches_any_expected(&setting.name, live_value),
            ("org.gnome.system.proxy", "mode" | "autoconfig-url" | "use-same-proxy") => {
                owns_proxy_mode && matches_any_expected(&setting.name, live_value)
            }
            ("org.gnome.system.proxy", "ignore-hosts") => {
                (owns_proxy_mode || any_owned_endpoint)
                    && matches_any_expected(&setting.name, live_value)
            }
            _ => false,
        };
        if !restore_to_baseline {
            setting.value = live_setting.value.clone();
        }
    }
    let changed = !snapshots_have_same_complete_settings(&target, live);
    Ok((target, changed))
}

fn apply_linux_gsettings(config: &SystemProxyConfig) -> Result<(), String> {
    for command in linux_apply_gsettings_commands(config) {
        run_gsettings(&command)?;
    }
    Ok(())
}

fn restore_linux_gsettings(snapshot: &SystemProxySnapshot) -> Result<(), String> {
    for command in linux_restore_gsettings_commands(snapshot)? {
        run_gsettings(&command)?;
    }
    Ok(())
}

fn rollback_apply_error(error: String, snapshot: &SystemProxySnapshot) -> String {
    match restore_linux_gsettings(snapshot) {
        Ok(()) => format!("{error}; previous Linux GNOME proxy settings were restored"),
        Err(rollback_error) => format!(
            "{error}; attempted to restore previous Linux GNOME proxy settings but rollback failed: {rollback_error}"
        ),
    }
}

fn linux_apply_gsettings_commands(config: &SystemProxyConfig) -> Vec<Vec<String>> {
    let port = config.port.to_string();
    // Write endpoints and auxiliary fields before flipping `mode` to `'manual'`
    // and clearing `autoconfig-url` so concurrent readers never observe an
    // unconfigured manual mode mid-apply.
    vec![
        gsettings_set(
            "org.gnome.system.proxy",
            "ignore-hosts",
            &gvariant_string_array(&config.bypass),
        ),
        gsettings_set("org.gnome.system.proxy", "use-same-proxy", "false"),
        gsettings_set("org.gnome.system.proxy.http", "enabled", "true"),
        gsettings_set(
            "org.gnome.system.proxy.http",
            "host",
            &gvariant_string(&config.host),
        ),
        gsettings_set("org.gnome.system.proxy.http", "port", &port),
        gsettings_set("org.gnome.system.proxy.http", "use-authentication", "false"),
        gsettings_set("org.gnome.system.proxy.http", "authentication-user", "''"),
        gsettings_set(
            "org.gnome.system.proxy.http",
            "authentication-password",
            "''",
        ),
        gsettings_set(
            "org.gnome.system.proxy.https",
            "host",
            &gvariant_string(&config.host),
        ),
        gsettings_set("org.gnome.system.proxy.https", "port", &port),
        gsettings_set(
            "org.gnome.system.proxy.ftp",
            "host",
            &gvariant_string(&config.host),
        ),
        gsettings_set("org.gnome.system.proxy.ftp", "port", &port),
        gsettings_set(
            "org.gnome.system.proxy.socks",
            "host",
            &gvariant_string(&config.host),
        ),
        gsettings_set("org.gnome.system.proxy.socks", "port", &port),
        gsettings_set("org.gnome.system.proxy", "mode", "'manual'"),
        gsettings_set("org.gnome.system.proxy", "autoconfig-url", "''"),
    ]
}

fn linux_restore_changed_gsettings_commands(
    live: &SystemProxySnapshot,
    target: &SystemProxySnapshot,
) -> Result<Vec<Vec<String>>, String> {
    target
        .settings
        .iter()
        .filter(|setting| snapshot_setting_value(live, &setting.name) != setting.value.as_deref())
        .map(|setting| {
            let (schema, key) = parse_gsettings_snapshot_name(&setting.name)?;
            let value = setting
                .value
                .as_deref()
                .ok_or_else(|| format!("Linux GSettings snapshot {} has no value", setting.name))?;
            Ok(gsettings_set(schema, key, value))
        })
        .collect()
}

fn linux_restore_gsettings_commands(
    snapshot: &SystemProxySnapshot,
) -> Result<Vec<Vec<String>>, String> {
    snapshot
        .settings
        .iter()
        .map(|setting| {
            let (schema, key) = parse_gsettings_snapshot_name(&setting.name)?;
            let value = setting
                .value
                .as_deref()
                .ok_or_else(|| format!("Linux GSettings snapshot {} has no value", setting.name))?;
            Ok(gsettings_set(schema, key, value))
        })
        .collect()
}

fn gsettings_set(schema: &str, key: &str, value: &str) -> Vec<String> {
    vec!["set".into(), schema.into(), key.into(), value.into()]
}

fn gsettings_snapshot_name(schema: &str, key: &str) -> String {
    format!("{schema}:{key}")
}

fn parse_gsettings_snapshot_name(name: &str) -> Result<(&str, &str), String> {
    name.split_once(':')
        .filter(|(schema, key)| !schema.is_empty() && !key.is_empty())
        .ok_or_else(|| format!("invalid Linux GSettings snapshot key '{name}'"))
}

fn gvariant_string(value: &str) -> String {
    format!("'{}'", escape_gvariant_string(value))
}

fn gvariant_string_array(values: &[String]) -> String {
    if values.is_empty() {
        return "@as []".into();
    }
    let values = values
        .iter()
        .map(|value| gvariant_string(value))
        .collect::<Vec<_>>()
        .join(", ");
    format!("[{values}]")
}

fn escape_gvariant_string(value: &str) -> String {
    value.replace('\\', "\\\\").replace('\'', "\\'")
}

fn gnome_proxy_schema_available() -> Result<bool, String> {
    let output = match run_gsettings(&["list-schemas".into()]) {
        Ok(output) => output,
        Err(_) => return Ok(false),
    };
    Ok(output
        .lines()
        .map(str::trim)
        .any(|schema| schema == GNOME_PROXY_SCHEMA))
}

fn run_gsettings(args: &[String]) -> Result<String, String> {
    let output = Command::new("gsettings")
        .args(args)
        .output()
        .map_err(|error| format!("failed to run gsettings {}: {error}", args.join(" ")))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();

    if output.status.success() {
        Ok(stdout)
    } else {
        Err(format!(
            "gsettings {} failed: {}{}{}",
            args.join(" "),
            stdout,
            if stdout.is_empty() || stderr.is_empty() {
                ""
            } else {
                "\n"
            },
            stderr
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egrio_platform::system_proxy_config_from_listen_addr;

    #[test]
    fn gvariant_string_array_escapes_values() {
        assert_eq!(gvariant_string_array(&[]), "@as []");
        let values = vec![
            "localhost".to_string(),
            "*.example.com".to_string(),
            "dev's-box".to_string(),
        ];

        assert_eq!(
            gvariant_string_array(&values),
            "['localhost', '*.example.com', 'dev\\'s-box']"
        );
    }

    #[test]
    fn linux_apply_commands_follow_gnome_proxy_schema() {
        let config = system_proxy_config_from_listen_addr("127.0.0.1:51820").expect("config");
        let commands = linux_apply_gsettings_commands(&config);

        assert!(commands.contains(&gsettings_set("org.gnome.system.proxy", "mode", "'manual'")));
        assert!(commands.contains(&gsettings_set(
            "org.gnome.system.proxy.http",
            "host",
            "'127.0.0.1'"
        )));
        assert!(commands.contains(&gsettings_set(
            "org.gnome.system.proxy.http",
            "port",
            "51820"
        )));
        assert!(commands.contains(&gsettings_set(
            "org.gnome.system.proxy.socks",
            "host",
            "'127.0.0.1'"
        )));
    }

    #[test]
    fn linux_restore_commands_replay_snapshot_values() {
        let snapshot = SystemProxySnapshot {
            os: "linux".into(),
            backend: SystemProxyBackendKind::LinuxDesktopProxy,
            captured_at_unix: 1,
            settings: vec![SystemProxySettingSnapshot {
                name: gsettings_snapshot_name("org.gnome.system.proxy", "mode"),
                kind: SystemProxySettingKind::String,
                value: Some("'none'".into()),
            }],
            warnings: Vec::new(),
        };

        let commands = linux_restore_gsettings_commands(&snapshot).expect("restore commands");

        assert_eq!(
            commands,
            vec![gsettings_set("org.gnome.system.proxy", "mode", "'none'")]
        );
    }

    #[test]
    fn parses_recursive_gsettings_output_in_single_pass() {
        let output = "\
org.gnome.system.proxy mode 'manual'
org.gnome.system.proxy ignore-hosts ['localhost', '127.0.0.1', '::1']
org.gnome.system.proxy.http host '127.0.0.1'
org.gnome.system.proxy.http port 7890
org.gnome.desktop.interface color-scheme 'prefer-dark'
";
        let parsed = parse_gsettings_recursive_output(output);
        assert_eq!(
            parsed
                .get("org.gnome.system.proxy:mode")
                .map(String::as_str),
            Some("'manual'")
        );
        assert_eq!(
            parsed
                .get("org.gnome.system.proxy:ignore-hosts")
                .map(String::as_str),
            Some("['localhost', '127.0.0.1', '::1']")
        );
        assert_eq!(
            parsed
                .get("org.gnome.system.proxy.http:port")
                .map(String::as_str),
            Some("7890")
        );
        assert!(!parsed.contains_key("org.gnome.desktop.interface:color-scheme"));
    }

    #[test]
    fn selective_restore_recovers_proxy_when_user_edited_ignore_hosts() {
        let config_a = system_proxy_config_from_listen_addr("127.0.0.1:7890").unwrap();
        let config_b = system_proxy_config_from_listen_addr("127.0.0.1:7891").unwrap();
        let baseline = SystemProxySnapshot {
            os: "linux".into(),
            backend: SystemProxyBackendKind::LinuxDesktopProxy,
            captured_at_unix: 1,
            settings: GNOME_PROXY_SETTINGS
                .iter()
                .map(|(schema, key)| {
                    let name = gsettings_snapshot_name(schema, key);
                    let value = match (*schema, *key) {
                        ("org.gnome.system.proxy", "mode") => "'none'",
                        ("org.gnome.system.proxy", "ignore-hosts") => "['localhost']",
                        (_, "port") => "0",
                        (_, "enabled" | "use-same-proxy" | "use-authentication") => "false",
                        _ => "''",
                    };
                    SystemProxySettingSnapshot {
                        name,
                        kind: SystemProxySettingKind::String,
                        value: Some(value.into()),
                    }
                })
                .collect(),
            warnings: Vec::new(),
        };

        let applied_values = expected_setting_values(&config_a);
        let mut live = baseline.clone();
        for setting in &mut live.settings {
            if let Some(val) = applied_values.get(&setting.name) {
                setting.value = Some(val.clone());
            }
        }
        // User tweaks ignore-hosts while Egrio is running.
        live.settings
            .iter_mut()
            .find(|s| s.name == "org.gnome.system.proxy:ignore-hosts")
            .unwrap()
            .value = Some("['localhost', 'corp.internal']".into());

        let (restored, changed) = selectively_restored_snapshot(
            &live,
            &baseline,
            &[config_a.clone(), config_b.clone()],
            false,
        )
        .unwrap();
        assert!(changed);
        assert_eq!(
            snapshot_setting_value(&restored, "org.gnome.system.proxy:mode"),
            Some("'none'")
        );
        assert_eq!(
            snapshot_setting_value(&restored, "org.gnome.system.proxy.http:host"),
            Some("''")
        );
        assert_eq!(
            snapshot_setting_value(&restored, "org.gnome.system.proxy.http:port"),
            Some("0")
        );
        assert_eq!(
            snapshot_setting_value(&restored, "org.gnome.system.proxy:ignore-hosts"),
            Some("['localhost', 'corp.internal']")
        );
        assert!(!snapshot_has_owned_residue(
            &restored,
            &baseline,
            &[config_a, config_b],
            false
        ));
    }

    #[test]
    fn crash_after_switching_auto_to_manual_and_clearing_pac_before_endpoints_is_restored_on_cold_recovery(
    ) {
        let config = system_proxy_config_from_listen_addr("127.0.0.1:7890").expect("config");
        let baseline = SystemProxySnapshot {
            os: "linux".into(),
            backend: SystemProxyBackendKind::LinuxDesktopProxy,
            captured_at_unix: 1,
            settings: GNOME_PROXY_SETTINGS
                .iter()
                .map(|(schema, key)| {
                    let name = gsettings_snapshot_name(schema, key);
                    let value = match (*schema, *key) {
                        ("org.gnome.system.proxy", "mode") => "'auto'",
                        ("org.gnome.system.proxy", "autoconfig-url") => {
                            "'http://pac.example/proxy.pac'"
                        }
                        ("org.gnome.system.proxy", "ignore-hosts") => "['localhost']",
                        (_, "port") => "0",
                        (_, "enabled" | "use-same-proxy" | "use-authentication") => "false",
                        _ => "''",
                    };
                    SystemProxySettingSnapshot {
                        name,
                        kind: SystemProxySettingKind::String,
                        value: Some(value.into()),
                    }
                })
                .collect(),
            warnings: Vec::new(),
        };

        // Simulate a crash after switching `mode` from `'auto'` to `'manual'`
        // and clearing `autoconfig-url` to `''`, before any host/port endpoint
        // was written, followed by recovery in a fresh process (`allow_partial = false`).
        let mut crashed_live = baseline.clone();
        for (name, val) in [
            ("org.gnome.system.proxy:mode", "'manual'"),
            ("org.gnome.system.proxy:autoconfig-url", "''"),
        ] {
            crashed_live
                .settings
                .iter_mut()
                .find(|s| s.name == name)
                .unwrap()
                .value = Some(val.into());
        }

        assert!(
            snapshot_has_owned_residue(
                &crashed_live,
                &baseline,
                std::slice::from_ref(&config),
                false
            ),
            "unrestored mid-apply crash state must report residue instead of passing verification"
        );

        let (restored, changed) = selectively_restored_snapshot(
            &crashed_live,
            &baseline,
            std::slice::from_ref(&config),
            false,
        )
        .expect("selective restore");
        assert!(changed, "recovery must restore mode and autoconfig-url");
        assert_eq!(
            snapshot_setting_value(&restored, "org.gnome.system.proxy:mode"),
            Some("'auto'")
        );
        assert_eq!(
            snapshot_setting_value(&restored, "org.gnome.system.proxy:autoconfig-url"),
            Some("'http://pac.example/proxy.pac'")
        );
        assert!(!snapshot_has_owned_residue(
            &restored,
            &baseline,
            &[config],
            false
        ));
    }
}
