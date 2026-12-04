use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

#[cfg(not(target_os = "macos"))]
use egrio_platform::system_proxy_now_unix;
#[cfg(any(test, not(target_os = "macos")))]
use egrio_platform::SystemProxySettingSnapshot;
use egrio_platform::{
    snapshot_setting_value as setting_value, SystemProxyApplyReport, SystemProxyBackendKind,
    SystemProxyConfig, SystemProxySettingKind, SystemProxySnapshot,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MacosProxyKind {
    Web,
    SecureWeb,
    Socks,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct MacosProxyState {
    enabled: bool,
    server: Option<String>,
    port: Option<u16>,
    authenticated: bool,
    username: Option<String>,
    password: Option<String>,
}

impl MacosProxyKind {
    fn all() -> [Self; 3] {
        [Self::Web, Self::SecureWeb, Self::Socks]
    }

    fn snapshot_key(&self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::SecureWeb => "secure-web",
            Self::Socks => "socks",
        }
    }

    #[cfg(any(test, not(target_os = "macos")))]
    fn get_command(&self) -> &'static str {
        match self {
            Self::Web => "-getwebproxy",
            Self::SecureWeb => "-getsecurewebproxy",
            Self::Socks => "-getsocksfirewallproxy",
        }
    }

    fn set_command(&self) -> &'static str {
        match self {
            Self::Web => "-setwebproxy",
            Self::SecureWeb => "-setsecurewebproxy",
            Self::Socks => "-setsocksfirewallproxy",
        }
    }

    fn state_command(&self) -> &'static str {
        match self {
            Self::Web => "-setwebproxystate",
            Self::SecureWeb => "-setsecurewebproxystate",
            Self::Socks => "-setsocksfirewallproxystate",
        }
    }
}

#[cfg(target_os = "macos")]
pub fn system_proxy_status() -> Result<SystemProxySnapshot, String> {
    sc_reader::snapshot_macos_settings_in_process()
}

#[cfg(not(target_os = "macos"))]
pub fn system_proxy_status() -> Result<SystemProxySnapshot, String> {
    let services = macos_network_services()?;
    snapshot_macos_settings(&services)
}

pub(crate) fn apply_system_proxy_from_baseline(
    config: &SystemProxyConfig,
    baseline: &SystemProxySnapshot,
) -> Result<SystemProxyApplyReport, String> {
    validate_system_proxy_snapshot(baseline)?;
    let live = system_proxy_status()?;
    // Takeover requires the exact prepared ownership baseline, including inert
    // disabled endpoint metadata that restore verification intentionally ignores.
    if !snapshots_have_same_complete_settings(&live, baseline) {
        return Err(
            "macOS system proxy settings changed after the Runtime checkpoint was prepared".into(),
        );
    }
    let services = services_from_snapshot(baseline);

    for service in &services {
        for command in macos_apply_commands_for_service(service, config) {
            run_networksetup(&command)?;
        }
    }

    Ok(SystemProxyApplyReport {
        applied: true,
        config: config.clone(),
        snapshot: baseline.clone(),
        warnings: vec![
            "macOS system proxy mode applies to enabled Network Services that honor System Configuration proxy settings"
                .into(),
        ],
    })
}

pub(crate) fn restore_owned_system_proxy(
    live: &SystemProxySnapshot,
    baseline: &SystemProxySnapshot,
    owned_targets: &[SystemProxyConfig],
    allow_partial: bool,
) -> Result<bool, String> {
    if live.backend != SystemProxyBackendKind::MacosNetworkSetup
        || baseline.backend != SystemProxyBackendKind::MacosNetworkSetup
    {
        return Err("selective macOS system proxy restore requires networksetup snapshots".into());
    }
    validate_system_proxy_snapshot(live)?;
    validate_system_proxy_snapshot(baseline)?;
    let commands = macos_owned_restore_commands(live, baseline, owned_targets, allow_partial)?;
    for command in &commands {
        run_networksetup(command)?;
    }
    Ok(!commands.is_empty())
}

#[cfg(test)]
pub(crate) fn selectively_restored_snapshot(
    live: &SystemProxySnapshot,
    baseline: &SystemProxySnapshot,
    owned_targets: &[SystemProxyConfig],
    allow_partial: bool,
) -> (SystemProxySnapshot, bool) {
    if validate_system_proxy_snapshot(live).is_err()
        || validate_system_proxy_snapshot(baseline).is_err()
    {
        return (live.clone(), false);
    }
    let Ok(plan) = owned_restore_plan(live, baseline, owned_targets, allow_partial) else {
        return (live.clone(), false);
    };
    if plan.is_empty() {
        return (live.clone(), false);
    }
    let mut result = live.clone();
    for (name, _) in plan {
        if let Some(setting) = result.settings.iter_mut().find(|s| s.name == name) {
            setting.value = setting_value(baseline, &name).map(str::to_string);
        }
    }
    (result, true)
}

#[cfg(not(target_os = "macos"))]
fn macos_network_services() -> Result<Vec<String>, String> {
    let output = run_networksetup(&["-listallnetworkservices".into()])?;
    let services = parse_macos_network_services(&output);
    if services.is_empty() {
        Err("networksetup did not report any enabled network services".into())
    } else {
        Ok(services)
    }
}

#[cfg(not(target_os = "macos"))]
fn snapshot_macos_settings(services: &[String]) -> Result<SystemProxySnapshot, String> {
    let mut settings = vec![SystemProxySettingSnapshot {
        name: macos_services_snapshot_name(),
        kind: SystemProxySettingKind::String,
        value: Some(services.join("\n")),
    }];

    for service in services {
        for kind in MacosProxyKind::all() {
            settings.push(SystemProxySettingSnapshot {
                name: macos_proxy_snapshot_name(service, kind),
                kind: SystemProxySettingKind::String,
                value: Some(run_networksetup(&[
                    kind.get_command().into(),
                    service.clone(),
                ])?),
            });
        }
        settings.push(SystemProxySettingSnapshot {
            name: macos_bypass_snapshot_name(service),
            kind: SystemProxySettingKind::String,
            value: Some(run_networksetup(&[
                "-getproxybypassdomains".into(),
                service.clone(),
            ])?),
        });
    }

    let snapshot = SystemProxySnapshot {
        os: "macos".into(),
        backend: SystemProxyBackendKind::MacosNetworkSetup,
        captured_at_unix: system_proxy_now_unix(),
        settings,
        warnings: Vec::new(),
    };
    validate_system_proxy_snapshot(&snapshot)?;
    Ok(snapshot)
}

#[cfg(target_os = "macos")]
mod sc_reader {
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::path::Path;
    use std::sync::OnceLock;

    use core_foundation::array::CFArray;
    use core_foundation::base::{CFRelease, CFType, TCFType};
    use core_foundation::boolean::CFBoolean;
    use core_foundation::dictionary::CFDictionary;
    use core_foundation::number::CFNumber;
    use core_foundation::string::CFString;
    use egrio_platform::{
        system_proxy_now_unix, SystemProxyBackendKind, SystemProxySettingKind,
        SystemProxySettingSnapshot, SystemProxySnapshot,
    };
    use system_configuration::sys::network_configuration::{
        SCNetworkProtocolGetConfiguration, SCNetworkProtocolGetEnabled, SCNetworkServiceCopyAll,
        SCNetworkServiceCopyProtocol, SCNetworkServiceGetEnabled, SCNetworkServiceGetName,
        SCNetworkServiceGetServiceID, SCNetworkServiceRef, SCNetworkSetCopyCurrent,
        SCNetworkSetCopyServices, SCNetworkSetGetServiceOrder,
    };
    use system_configuration::sys::preferences::{SCPreferencesCreate, SCPreferencesGetValue};
    use system_configuration::sys::schema_definitions::{
        kSCEntNetInterface, kSCEntNetProxies, kSCPrefNetworkServices, kSCPropUserDefinedName,
    };

    use super::{
        macos_bypass_snapshot_name, macos_proxy_snapshot_name, macos_services_snapshot_name,
        parse_legacy_en_service_upgrades, resolve_networksetup_service_name,
        validate_system_proxy_snapshot, MacosProxyKind,
    };

    const SC_NETWORK_INTERFACE_LOCTABLE: &str =
        "/System/Library/Frameworks/SystemConfiguration.framework/Resources/NetworkInterface.loctable";

    fn legacy_en_service_upgrades() -> &'static [(String, String)] {
        static UPGRADES: OnceLock<Vec<(String, String)>> = OnceLock::new();
        UPGRADES.get_or_init(|| {
            plist::Value::from_file(Path::new(SC_NETWORK_INTERFACE_LOCTABLE))
                .map(|loctable| parse_legacy_en_service_upgrades(&loctable))
                .unwrap_or_default()
        })
    }

    fn cf_as_string_dict(value: &CFType) -> Option<CFDictionary<CFString, CFType>> {
        let untyped = value.downcast::<CFDictionary>()?;
        Some(unsafe {
            CFDictionary::<CFString, CFType>::wrap_under_get_rule(untyped.as_concrete_TypeRef())
        })
    }

    struct CfOwned(*const c_void);

    impl Drop for CfOwned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CFRelease(self.0) };
            }
        }
    }

    pub(super) fn snapshot_macos_settings_in_process() -> Result<SystemProxySnapshot, String> {
        let app_name = CFString::from_static_string("egrio");
        let prefs = unsafe {
            SCPreferencesCreate(
                std::ptr::null(),
                app_name.as_concrete_TypeRef(),
                std::ptr::null(),
            )
        };
        if prefs.is_null() {
            return Err(
                "SCPreferencesCreate failed to open SystemConfiguration preferences".into(),
            );
        }
        let _prefs_guard = CfOwned(prefs.cast());

        let current_set = unsafe { SCNetworkSetCopyCurrent(prefs) };
        let _set_guard = CfOwned(current_set.cast());

        let (services_array, order_rank) = if !current_set.is_null() {
            let services_ref = unsafe { SCNetworkSetCopyServices(current_set) };
            if services_ref.is_null() {
                return Err("SCNetworkSetCopyServices returned null".into());
            }
            let services = unsafe { CFArray::<CFType>::wrap_under_create_rule(services_ref) };
            let order_ref = unsafe { SCNetworkSetGetServiceOrder(current_set) };
            let mut rank = HashMap::new();
            if !order_ref.is_null() {
                let order = unsafe { CFArray::<CFString>::wrap_under_get_rule(order_ref) };
                for (idx, id) in order.iter().enumerate() {
                    rank.insert(id.to_string(), idx);
                }
            }
            (services, rank)
        } else {
            let services_ref = unsafe { SCNetworkServiceCopyAll(prefs) };
            if services_ref.is_null() {
                return Err("SCNetworkServiceCopyAll returned null".into());
            }
            let services = unsafe { CFArray::<CFType>::wrap_under_create_rule(services_ref) };
            (services, HashMap::new())
        };

        let network_services = unsafe {
            let raw = SCPreferencesGetValue(prefs, kSCPrefNetworkServices);
            if raw.is_null() {
                None
            } else {
                cf_as_string_dict(&CFType::wrap_under_get_rule(raw))
            }
        };

        let mut enabled_services: Vec<(usize, usize, String, SCNetworkServiceRef)> = Vec::new();
        for (raw_idx, entry) in services_array.iter().enumerate() {
            let service = entry.as_CFTypeRef() as SCNetworkServiceRef;
            if service.is_null() || unsafe { SCNetworkServiceGetEnabled(service) } == 0 {
                continue;
            }
            let service_id = unsafe {
                let id_ref = SCNetworkServiceGetServiceID(service);
                if id_ref.is_null() {
                    None
                } else {
                    Some(CFString::wrap_under_get_rule(id_ref).to_string())
                }
            };
            let service_entity = service_id.as_deref().and_then(|id| {
                let key = CFString::new(id);
                network_services
                    .as_ref()
                    .and_then(|dict| dict.find(&key))
                    .and_then(|val| cf_as_string_dict(&val))
            });
            // `networksetup -listallnetworkservices` filters internal companion
            // adapters whose `Interface` dictionary sets `HiddenConfiguration`.
            if let Some(iface_entity) = service_entity.as_ref().and_then(|entity| {
                let key = unsafe { CFString::wrap_under_get_rule(kSCEntNetInterface) };
                entity.find(&key).and_then(|val| cf_as_string_dict(&val))
            }) {
                if dict_bool(&iface_entity, "HiddenConfiguration") == Some(true) {
                    continue;
                }
            }
            let name_ref = unsafe { SCNetworkServiceGetName(service) };
            if name_ref.is_null() {
                continue;
            }
            let localized_name = unsafe { CFString::wrap_under_get_rule(name_ref) }.to_string();
            let stored_name = service_entity.as_ref().and_then(|entity| {
                let key = unsafe { CFString::wrap_under_get_rule(kSCPropUserDefinedName) };
                entity
                    .find(&key)
                    .and_then(|val| val.downcast::<CFString>())
                    .map(|s| s.to_string())
            });
            let name = resolve_networksetup_service_name(
                &localized_name,
                stored_name.as_deref(),
                legacy_en_service_upgrades(),
            );
            if name.is_empty() {
                continue;
            }
            let id_rank = service_id
                .as_deref()
                .and_then(|id| order_rank.get(id).copied())
                .unwrap_or(usize::MAX);
            enabled_services.push((id_rank, raw_idx, name, service));
        }

        let enabled_services = super::dedup_ranked_services(enabled_services);
        if enabled_services.is_empty() {
            return Err("SystemConfiguration did not report any enabled network services".into());
        }

        let service_names: Vec<String> = enabled_services
            .iter()
            .map(|(_, _, name, _)| name.clone())
            .collect();
        let mut settings = vec![SystemProxySettingSnapshot {
            name: macos_services_snapshot_name(),
            kind: SystemProxySettingKind::String,
            value: Some(service_names.join("\n")),
        }];

        for (_, _, service_name, service_ref) in &enabled_services {
            let protocol = unsafe { SCNetworkServiceCopyProtocol(*service_ref, kSCEntNetProxies) };
            let _protocol_guard = CfOwned(protocol.cast());
            let dict =
                if !protocol.is_null() && unsafe { SCNetworkProtocolGetEnabled(protocol) } != 0 {
                    let config_ref = unsafe { SCNetworkProtocolGetConfiguration(protocol) };
                    if config_ref.is_null() {
                        None
                    } else {
                        Some(unsafe {
                            CFDictionary::<CFString, CFType>::wrap_under_get_rule(config_ref)
                        })
                    }
                } else {
                    None
                };
            append_service_proxy_settings(&mut settings, service_name, dict.as_ref());
        }

        let snapshot = SystemProxySnapshot {
            os: "macos".into(),
            backend: SystemProxyBackendKind::MacosNetworkSetup,
            captured_at_unix: system_proxy_now_unix(),
            settings,
            warnings: Vec::new(),
        };
        validate_system_proxy_snapshot(&snapshot)?;
        Ok(snapshot)
    }

    pub(super) fn append_service_proxy_settings(
        settings: &mut Vec<SystemProxySettingSnapshot>,
        service: &str,
        dict: Option<&CFDictionary<CFString, CFType>>,
    ) {
        for kind in MacosProxyKind::all() {
            let (enable_key, server_key, port_key, user_key, auth_key) = match kind {
                MacosProxyKind::Web => (
                    "HTTPEnable",
                    "HTTPProxy",
                    "HTTPPort",
                    "HTTPUser",
                    "HTTPProxyAuthenticated",
                ),
                MacosProxyKind::SecureWeb => (
                    "HTTPSEnable",
                    "HTTPSProxy",
                    "HTTPSPort",
                    "HTTPSUser",
                    "HTTPSProxyAuthenticated",
                ),
                MacosProxyKind::Socks => (
                    "SOCKSEnable",
                    "SOCKSProxy",
                    "SOCKSPort",
                    "SOCKSUser",
                    "SOCKSProxyAuthenticated",
                ),
            };
            let enabled = dict.and_then(|d| dict_bool(d, enable_key)).unwrap_or(false);
            let server = dict
                .and_then(|d| dict_string(d, server_key))
                .unwrap_or_default();
            let port = dict
                .and_then(|d| dict_i64(d, port_key))
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(0);
            let authenticated = dict.and_then(|d| dict_bool(d, auth_key)).unwrap_or(false);
            let username = if authenticated {
                dict.and_then(|d| dict_string(d, user_key))
            } else {
                None
            };
            let mut formatted = format!(
                "Enabled: {}\nServer: {server}\nPort: {port}\nAuthenticated Proxy Enabled: {}\n",
                if enabled { "Yes" } else { "No" },
                usize::from(authenticated),
            );
            if let Some(user) = username {
                formatted.push_str(&format!("Username: {user}\n"));
            }
            settings.push(SystemProxySettingSnapshot {
                name: macos_proxy_snapshot_name(service, kind),
                kind: SystemProxySettingKind::String,
                value: Some(formatted),
            });
        }

        let bypass = dict
            .map(|d| dict_string_array(d, "ExceptionsList"))
            .unwrap_or_default();
        let bypass_value = if bypass.is_empty() {
            format!("There aren't any bypass domains set on {service}.\n")
        } else {
            format!("{}\n", bypass.join("\n"))
        };
        settings.push(SystemProxySettingSnapshot {
            name: macos_bypass_snapshot_name(service),
            kind: SystemProxySettingKind::String,
            value: Some(bypass_value),
        });
    }

    fn dict_i64(dict: &CFDictionary<CFString, CFType>, key: &str) -> Option<i64> {
        let key = CFString::new(key);
        let value = dict.find(&key)?;
        if let Some(num) = value.downcast::<CFNumber>() {
            return num.to_i64();
        }
        if let Some(flag) = value.downcast::<CFBoolean>() {
            return Some(i64::from(bool::from(flag)));
        }
        if let Some(text) = value.downcast::<CFString>() {
            return text.to_string().trim().parse::<i64>().ok();
        }
        None
    }

    fn dict_bool(dict: &CFDictionary<CFString, CFType>, key: &str) -> Option<bool> {
        let key = CFString::new(key);
        let value = dict.find(&key)?;
        if let Some(flag) = value.downcast::<CFBoolean>() {
            return Some(bool::from(flag));
        }
        if let Some(num) = value.downcast::<CFNumber>() {
            return num.to_i64().map(|v| v != 0);
        }
        if let Some(text) = value.downcast::<CFString>() {
            return match text.to_string().trim().to_ascii_lowercase().as_str() {
                "1" | "yes" | "on" | "true" => Some(true),
                "0" | "no" | "off" | "false" => Some(false),
                _ => None,
            };
        }
        None
    }

    fn dict_string(dict: &CFDictionary<CFString, CFType>, key: &str) -> Option<String> {
        let key = CFString::new(key);
        let value = dict.find(&key)?;
        let text = value.downcast::<CFString>()?.to_string();
        let trimmed = text.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    fn dict_string_array(dict: &CFDictionary<CFString, CFType>, key: &str) -> Vec<String> {
        let key = CFString::new(key);
        let Some(value) = dict.find(&key) else {
            return Vec::new();
        };
        let Some(array) = value.downcast::<CFArray>() else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(array.len().max(0) as usize);
        for item in array.iter() {
            if (*item).is_null() {
                continue;
            }
            let cf = unsafe { CFType::wrap_under_get_rule(*item) };
            if let Some(s) = cf.downcast::<CFString>() {
                let trimmed = s.to_string().trim().to_string();
                if !trimmed.is_empty() {
                    out.push(trimmed);
                }
            }
        }
        out
    }
}

fn services_from_snapshot(snapshot: &SystemProxySnapshot) -> Vec<String> {
    setting_value(snapshot, &macos_services_snapshot_name())
        .map(parse_macos_network_services)
        .unwrap_or_default()
}

pub(crate) fn validate_system_proxy_snapshot(snapshot: &SystemProxySnapshot) -> Result<(), String> {
    if snapshot.os != "macos" || snapshot.backend != SystemProxyBackendKind::MacosNetworkSetup {
        return Err("system proxy snapshot does not use the macOS networksetup contract".into());
    }

    let mut names = BTreeSet::new();
    for setting in &snapshot.settings {
        if !names.insert(setting.name.as_str()) {
            return Err(format!(
                "macOS system proxy snapshot contains duplicate setting '{}'",
                setting.name
            ));
        }
        if setting.kind != SystemProxySettingKind::String || setting.value.is_none() {
            return Err(format!(
                "macOS system proxy snapshot setting '{}' is not a persisted string",
                setting.name
            ));
        }
    }

    let services_raw = setting_value(snapshot, &macos_services_snapshot_name())
        .ok_or_else(|| "macOS system proxy snapshot has no Network Service list".to_string())?;
    let services = parse_macos_network_services(services_raw);
    if services.is_empty() {
        return Err("macOS system proxy snapshot has no enabled Network Services".into());
    }
    if normalized_strings(&services).len() != services.len() {
        return Err("macOS system proxy snapshot contains duplicate Network Services".into());
    }

    for service in &services {
        for kind in MacosProxyKind::all() {
            let name = macos_proxy_snapshot_name(service, kind);
            let raw = setting_value(snapshot, &name).ok_or_else(|| {
                format!("macOS system proxy snapshot is missing setting '{name}'")
            })?;
            parse_macos_proxy_state(raw).map_err(|error| format!("{name}: {error}"))?;
        }
        let name = macos_bypass_snapshot_name(service);
        let raw = setting_value(snapshot, &name)
            .ok_or_else(|| format!("macOS system proxy snapshot is missing setting '{name}'"))?;
        parse_macos_bypass_domains(raw).map_err(|error| format!("{name}: {error}"))?;
    }
    Ok(())
}

pub(crate) fn snapshot_has_enabled_authenticated_proxy(snapshot: &SystemProxySnapshot) -> bool {
    validate_system_proxy_snapshot(snapshot).is_ok()
        && services_from_snapshot(snapshot).iter().any(|service| {
            MacosProxyKind::all().iter().any(|kind| {
                setting_value(snapshot, &macos_proxy_snapshot_name(service, *kind))
                    .and_then(|raw| parse_macos_proxy_state(raw).ok())
                    .is_some_and(|state| state.enabled && state.authenticated)
            })
        })
}

pub(crate) fn snapshot_matches_config(
    snapshot: &SystemProxySnapshot,
    config: &SystemProxyConfig,
) -> bool {
    if validate_system_proxy_snapshot(snapshot).is_err() {
        return false;
    }
    let services = services_from_snapshot(snapshot);
    !services.is_empty()
        && services.iter().all(|service| {
            MacosProxyKind::all().iter().all(|kind| {
                setting_value(snapshot, &macos_proxy_snapshot_name(service, *kind))
                    .and_then(|raw| parse_macos_proxy_state(raw).ok())
                    .is_some_and(|state| proxy_state_matches_config(&state, config))
            }) && setting_value(snapshot, &macos_bypass_snapshot_name(service))
                .and_then(|raw| parse_macos_bypass_domains(raw).ok())
                .is_some_and(|domains| {
                    normalized_strings(&domains) == normalized_strings(&config.bypass)
                })
        })
}

pub(crate) fn snapshot_has_owned_residue(
    snapshot: &SystemProxySnapshot,
    baseline: &SystemProxySnapshot,
    owned_targets: &[SystemProxyConfig],
    allow_partial: bool,
) -> bool {
    validate_system_proxy_snapshot(snapshot).is_err()
        || validate_system_proxy_snapshot(baseline).is_err()
        || !owned_restore_plan(snapshot, baseline, owned_targets, allow_partial)
            .is_ok_and(|plan| plan.is_empty())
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
    let left_services = normalized_strings(&services_from_snapshot(left));
    let right_services = normalized_strings(&services_from_snapshot(right));
    left_services == right_services
        && left_services.iter().all(|service| {
            MacosProxyKind::all().iter().all(|kind| {
                let name = macos_proxy_snapshot_name(service, *kind);
                setting_value(left, &name)
                    .and_then(|raw| parse_macos_proxy_state(raw).ok())
                    .zip(
                        setting_value(right, &name)
                            .and_then(|raw| parse_macos_proxy_state(raw).ok()),
                    )
                    .is_some_and(|(left, right)| left == right)
            }) && {
                let name = macos_bypass_snapshot_name(service);
                let left_domains = setting_value(left, &name)
                    .and_then(|raw| parse_macos_bypass_domains(raw).ok())
                    .unwrap_or_default();
                let right_domains = setting_value(right, &name)
                    .and_then(|raw| parse_macos_bypass_domains(raw).ok())
                    .unwrap_or_default();
                normalized_strings(&left_domains) == normalized_strings(&right_domains)
            }
        })
}

fn normalized_strings(values: &[String]) -> BTreeSet<String> {
    values.iter().cloned().collect()
}

fn run_networksetup(args: &[String]) -> Result<String, String> {
    let output = Command::new("networksetup")
        .args(args)
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .output()
        .map_err(|error| format!("failed to run networksetup {}: {error}", args.join(" ")))?;
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    if output.status.success() {
        Ok(stdout)
    } else {
        Err(format!(
            "networksetup {} failed: {}{}",
            args.join(" "),
            stdout,
            stderr
        ))
    }
}

#[cfg(any(target_os = "macos", test))]
fn dedup_ranked_services<T>(
    mut entries: Vec<(usize, usize, String, T)>,
) -> Vec<(usize, usize, String, T)> {
    entries.sort_by(|left, right| (left.0, left.1).cmp(&(right.0, right.1)));
    let mut seen = BTreeSet::new();
    entries.retain(|(_, _, name, _)| seen.insert(name.clone()));
    entries
}

/// Extracts English legacy (`X-*` / `Y-*`) interface display-name upgrades from
/// `SystemConfiguration.framework`'s `NetworkInterface.loctable` (for example
/// `X-iPhone` `"iPhone"` -> `"iPhone USB"`, `X-ether` `"Built-in Ethernet"` ->
/// `"Ethernet"`). `/usr/sbin/networksetup` is an unbundled CLI executable and
/// therefore resolves `SCNetworkServiceGetName` against `"en"` rather than the
/// calling `.app` bundle's UI localization.
#[cfg(any(target_os = "macos", test))]
fn parse_legacy_en_service_upgrades(loctable: &plist::Value) -> Vec<(String, String)> {
    let Some(en) = loctable
        .as_dictionary()
        .and_then(|root| root.get("en"))
        .and_then(plist::Value::as_dictionary)
    else {
        return Vec::new();
    };
    let mut upgrades = Vec::new();
    for (key, old_val) in en {
        let Some(base_key) = key.strip_prefix("X-").or_else(|| key.strip_prefix("Y-")) else {
            continue;
        };
        let (Some(old_str), Some(new_str)) = (
            old_val.as_string(),
            en.get(base_key).and_then(plist::Value::as_string),
        ) else {
            continue;
        };
        let (old_prefix, new_prefix) =
            match (old_str.strip_suffix("%@"), new_str.strip_suffix("%@")) {
                (Some(old_p), Some(new_p)) => (old_p, new_p),
                (None, None) => (old_str, new_str),
                _ => continue,
            };
        if !old_prefix.is_empty()
            && !old_prefix.contains("%@")
            && !new_prefix.contains("%@")
            && old_prefix != new_prefix
        {
            let pair = (old_prefix.to_string(), new_prefix.to_string());
            if !upgrades.contains(&pair) {
                upgrades.push(pair);
            }
        }
    }
    upgrades.sort_by(|left, right| {
        right
            .0
            .len()
            .cmp(&left.0.len())
            .then_with(|| left.0.cmp(&right.0))
    });
    upgrades
}

/// Resolves the unlocalized Network Service name expected by `/usr/sbin/networksetup`.
///
/// Per `configd` `SCNetworkService.c` (`__SCNetworkServiceGetName` /
/// `SCNetworkServiceSetName`), default hardware service names are persisted in
/// English under `/NetworkServices/<id>/UserDefinedName` (`kSCPropUserDefinedName`),
/// whereas `SCNetworkServiceGetName` translates matching default/legacy names
/// into the calling `.app` bundle's active `CFBundleLocalizations` language
/// (for example `"Ethernet"` -> `"以太网"` under `zh-Hans`). When
/// `SCNetworkServiceGetName` leaves `stored_service_name` unchanged, it is
/// already custom or unlocalized; when it differs, `networksetup` resolves
/// `stored_service_name` through the `"en"` table (checking current `"en"`
/// display names before `X-*` legacy upgrades).
#[cfg(any(target_os = "macos", test))]
fn resolve_networksetup_service_name(
    localized_name: &str,
    stored_service_name: Option<&str>,
    legacy_en_upgrades: &[(String, String)],
) -> String {
    let localized = localized_name.trim();
    let Some(stored) = stored_service_name
        .map(str::trim)
        .filter(|name| !name.is_empty())
    else {
        return localized.to_string();
    };
    if localized == stored {
        return localized.to_string();
    }
    for (old_prefix, new_prefix) in legacy_en_upgrades {
        if !stored.starts_with(new_prefix.as_str()) {
            if let Some(suffix) = stored.strip_prefix(old_prefix.as_str()) {
                return format!("{new_prefix}{suffix}");
            }
        }
    }
    stored.to_string()
}

fn parse_macos_network_services(output: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut services = Vec::new();
    for line in output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter(|line| !line.starts_with("An asterisk"))
        .filter(|line| !line.starts_with('*'))
    {
        if seen.insert(line.to_string()) {
            services.push(line.to_string());
        }
    }
    services
}

fn parse_macos_proxy_state(output: &str) -> Result<MacosProxyState, String> {
    let mut fields = BTreeMap::new();
    for line in output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let (key, value) = line
            .split_once(':')
            .ok_or_else(|| format!("networksetup proxy line has no field separator: {line}"))?;
        let key = key.trim();
        if fields.insert(key, value.trim()).is_some() {
            return Err(format!("networksetup proxy field is duplicated: {key}"));
        }
    }

    let required = |key: &str| {
        fields
            .get(key)
            .copied()
            .ok_or_else(|| format!("networksetup proxy field is missing: {key}"))
    };
    let enabled = parse_macos_bool(required("Enabled")?, "Enabled")?;
    let server = match required("Server")? {
        "" => None,
        value => Some(value.into()),
    };
    let port_raw = required("Port")?;
    if port_raw.is_empty() || !port_raw.bytes().all(|value| value.is_ascii_digit()) {
        return Err(format!("networksetup proxy port is invalid: {port_raw}"));
    }
    let port = port_raw
        .parse::<u16>()
        .map_err(|_| format!("networksetup proxy port is out of range: {port_raw}"))?;
    let authenticated = parse_macos_bool(
        required("Authenticated Proxy Enabled")?,
        "Authenticated Proxy Enabled",
    )?;
    if enabled && (server.is_none() || port == 0) {
        return Err("enabled networksetup proxy has no complete endpoint".into());
    }
    let username = fields
        .get("Username")
        .filter(|value| !value.is_empty())
        .map(|value| (*value).into());
    let password = fields
        .get("Password")
        .filter(|value| !value.is_empty())
        .map(|value| (*value).into());
    Ok(MacosProxyState {
        enabled,
        server,
        port: Some(port),
        authenticated,
        username,
        password,
    })
}

fn parse_macos_bypass_domains(output: &str) -> Result<Vec<String>, String> {
    if output.contains('\0') {
        return Err("macOS proxy bypass domain contains control characters".into());
    }
    if output
        .to_ascii_lowercase()
        .contains("there aren't any bypass domains")
    {
        return Ok(Vec::new());
    }

    let mut domains = Vec::new();
    for raw_line in output.split('\n') {
        let raw_line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.chars().any(char::is_control) {
            return Err(format!(
                "invalid macOS proxy bypass domain containing control characters: {line:?}"
            ));
        }
        domains.push(line.to_string());
    }
    Ok(domains)
}

fn macos_apply_commands_for_service(service: &str, config: &SystemProxyConfig) -> Vec<Vec<String>> {
    let port = config.port.to_string();
    let mut commands = Vec::with_capacity(4);
    // `networksetup -set*proxy` atomically writes the endpoint and turns the
    // proxy state on (matching `macos_restore_proxy_commands`), avoiding three
    // redundant `-set*proxystate on` subprocess spawns per Network Service.
    for kind in MacosProxyKind::all() {
        commands.push(vec![
            kind.set_command().into(),
            service.into(),
            config.host.clone(),
            port.clone(),
        ]);
    }
    commands.push(macos_bypass_command_for_service(service, &config.bypass));
    commands
}

fn macos_owned_restore_commands(
    live: &SystemProxySnapshot,
    baseline: &SystemProxySnapshot,
    owned_targets: &[SystemProxyConfig],
    allow_partial: bool,
) -> Result<Vec<Vec<String>>, String> {
    Ok(
        owned_restore_plan(live, baseline, owned_targets, allow_partial)?
            .into_iter()
            .flat_map(|(_, commands)| commands)
            .collect(),
    )
}

fn owned_restore_plan(
    live: &SystemProxySnapshot,
    baseline: &SystemProxySnapshot,
    owned_targets: &[SystemProxyConfig],
    allow_partial: bool,
) -> Result<Vec<(String, Vec<Vec<String>>)>, String> {
    let live_services = normalized_strings(&services_from_snapshot(live));
    let mut plan = Vec::new();
    for service in services_from_snapshot(baseline) {
        if !live_services.contains(&service) {
            continue;
        }
        for kind in MacosProxyKind::all() {
            let name = macos_proxy_snapshot_name(&service, kind);
            let Some(live_raw) = setting_value(live, &name) else {
                continue;
            };
            let Some(baseline_raw) = setting_value(baseline, &name) else {
                continue;
            };
            let live_state = parse_macos_proxy_state(live_raw)?;
            let baseline_state = parse_macos_proxy_state(baseline_raw)?;
            if !proxy_states_have_same_effective_settings(&live_state, &baseline_state)
                && proxy_state_is_owned(&live_state, &baseline_state, owned_targets, allow_partial)
            {
                plan.push((
                    name,
                    macos_restore_proxy_commands(&service, kind, &baseline_state)?,
                ));
            }
        }

        let name = macos_bypass_snapshot_name(&service);
        let live_domains = setting_value(live, &name)
            .map(parse_macos_bypass_domains)
            .transpose()?
            .unwrap_or_default();
        let baseline_domains = setting_value(baseline, &name)
            .map(parse_macos_bypass_domains)
            .transpose()?
            .unwrap_or_default();
        if normalized_strings(&live_domains) != normalized_strings(&baseline_domains)
            && owned_targets.iter().any(|expected| {
                normalized_strings(&live_domains) == normalized_strings(&expected.bypass)
            })
        {
            plan.push((
                name,
                vec![macos_bypass_command_for_service(
                    &service,
                    &baseline_domains,
                )],
            ));
        }
    }
    Ok(plan)
}

fn proxy_state_matches_config(state: &MacosProxyState, config: &SystemProxyConfig) -> bool {
    state.enabled
        && !state.authenticated
        && state.server.as_deref() == Some(config.host.as_str())
        && state.port == Some(config.port)
}

fn proxy_states_have_same_effective_settings(
    left: &MacosProxyState,
    right: &MacosProxyState,
) -> bool {
    (!left.enabled && !right.enabled) || left == right
}

fn proxy_state_is_owned(
    live: &MacosProxyState,
    baseline: &MacosProxyState,
    owned_targets: &[SystemProxyConfig],
    allow_partial: bool,
) -> bool {
    if owned_targets
        .iter()
        .any(|expected| proxy_state_matches_config(live, expected))
    {
        return true;
    }
    let endpoint_matches = (live.server == baseline.server && live.port == baseline.port)
        || owned_targets.iter().any(|expected| {
            live.server.as_deref() == Some(expected.host.as_str())
                && live.port == Some(expected.port)
        });
    allow_partial
        && (live.enabled == baseline.enabled || live.enabled)
        && endpoint_matches
        && (live.authenticated == baseline.authenticated || !live.authenticated)
        && (live.username == baseline.username || live.username.is_none())
        && (live.password == baseline.password || live.password.is_none())
}

fn macos_restore_proxy_commands(
    service: &str,
    kind: MacosProxyKind,
    state: &MacosProxyState,
) -> Result<Vec<Vec<String>>, String> {
    let mut commands = Vec::new();
    if state.enabled {
        let (Some(server), Some(port)) = (&state.server, state.port.filter(|port| *port != 0))
        else {
            return Err(format!(
                "enabled {} proxy baseline for {service} has no complete endpoint",
                kind.snapshot_key()
            ));
        };
        let mut set_command = vec![
            kind.set_command().into(),
            service.into(),
            server.clone(),
            port.to_string(),
        ];
        if state.authenticated {
            let (Some(username), Some(password)) = (&state.username, &state.password) else {
                return Err(format!(
                    "authenticated {} proxy baseline for {service} has incomplete credentials",
                    kind.snapshot_key()
                ));
            };
            set_command.push("on".into());
            set_command.push(username.clone());
            set_command.push(password.clone());
        }
        commands.push(set_command);
    } else {
        commands.push(vec![
            kind.state_command().into(),
            service.into(),
            "off".into(),
        ]);
    }
    Ok(commands)
}

fn macos_bypass_command_for_service(service: &str, domains: &[String]) -> Vec<String> {
    let mut command = vec!["-setproxybypassdomains".into(), service.into()];
    if domains.is_empty() {
        command.push("Empty".into());
    } else {
        command.extend(domains.iter().cloned());
    }
    command
}

fn macos_services_snapshot_name() -> String {
    "macos:services".into()
}

fn macos_proxy_snapshot_name(service: &str, kind: MacosProxyKind) -> String {
    format!("macos:{service}:{}", kind.snapshot_key())
}

fn macos_bypass_snapshot_name(service: &str) -> String {
    format!("macos:{service}:bypass")
}

fn parse_macos_bool(value: &str, field: &str) -> Result<bool, String> {
    match value.to_ascii_lowercase().as_str() {
        "yes" | "on" | "1" | "true" => Ok(true),
        "no" | "off" | "0" | "false" => Ok(false),
        _ => Err(format!("networksetup proxy {field} is invalid: {value}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egrio_platform::system_proxy_config_from_listen_addr;

    #[test]
    fn parses_macos_enabled_network_services() {
        let services = parse_macos_network_services(
            r#"
An asterisk (*) denotes that a network service is disabled.
Wi-Fi
*Disabled Network
Example Ethernet
"#,
        );

        assert_eq!(services, vec!["Wi-Fi", "Example Ethernet"]);
    }

    #[test]
    fn parses_macos_proxy_state_output() {
        let state = parse_macos_proxy_state(
            r#"
Enabled: Yes
Server: 127.0.0.1
Port: 7890
Authenticated Proxy Enabled: 0
"#,
        )
        .unwrap();

        assert!(state.enabled);
        assert_eq!(state.server.as_deref(), Some("127.0.0.1"));
        assert_eq!(state.port, Some(7890));
        assert!(!state.authenticated);
    }

    #[test]
    fn strict_snapshot_validation_rejects_missing_or_ambiguous_proxy_state() {
        let mut missing_service =
            proxy_snapshot("127.0.0.1", 7890, true, &["localhost".to_string()]);
        missing_service.settings[0].value = Some(String::new());
        assert!(validate_system_proxy_snapshot(&missing_service).is_err());

        let mut missing_protocol =
            proxy_snapshot("127.0.0.1", 7890, true, &["localhost".to_string()]);
        missing_protocol
            .settings
            .retain(|setting| !setting.name.ends_with(":socks"));
        assert!(validate_system_proxy_snapshot(&missing_protocol).is_err());

        let mut invalid_boolean =
            proxy_snapshot("127.0.0.1", 7890, true, &["localhost".to_string()]);
        invalid_boolean
            .settings
            .iter_mut()
            .find(|setting| setting.name.ends_with(":web"))
            .unwrap()
            .value = Some(
            "Enabled: Maybe\nServer: 127.0.0.1\nPort: 7890\nAuthenticated Proxy Enabled: 0\n"
                .into(),
        );
        assert!(validate_system_proxy_snapshot(&invalid_boolean).is_err());

        let mut duplicate = proxy_snapshot("127.0.0.1", 7890, true, &["localhost".to_string()]);
        duplicate.settings.push(duplicate.settings[1].clone());
        assert!(validate_system_proxy_snapshot(&duplicate).is_err());
    }

    #[test]
    fn macos_apply_commands_cover_http_https_socks_and_bypass() {
        let config = system_proxy_config_from_listen_addr("127.0.0.1:51820").expect("config");
        let commands = macos_apply_commands_for_service("Wi-Fi", &config);

        assert!(commands.contains(&strings(&["-setwebproxy", "Wi-Fi", "127.0.0.1", "51820"])));
        assert!(commands.contains(&strings(&[
            "-setsecurewebproxy",
            "Wi-Fi",
            "127.0.0.1",
            "51820",
        ])));
        assert!(commands.contains(&strings(&[
            "-setsocksfirewallproxy",
            "Wi-Fi",
            "127.0.0.1",
            "51820",
        ])));
        assert!(commands.contains(&strings(&[
            "-setproxybypassdomains",
            "Wi-Fi",
            "localhost",
            "127.0.0.1",
            "::1",
            "<local>",
        ])));
    }

    #[test]
    fn macos_restore_commands_never_enable_a_disabled_baseline_endpoint() {
        let state = parse_macos_proxy_state(
            r#"
Enabled: No
Server: 10.0.0.1
Port: 8080
Authenticated Proxy Enabled: 0
"#,
        )
        .unwrap();

        let commands = macos_restore_proxy_commands("Wi-Fi", MacosProxyKind::Web, &state).unwrap();

        assert_eq!(
            commands,
            vec![strings(&["-setwebproxystate", "Wi-Fi", "off"])]
        );
    }

    #[test]
    fn macos_restore_commands_enable_an_active_baseline_atomically() {
        let state = parse_macos_proxy_state(
            r#"
Enabled: Yes
Server: 10.0.0.1
Port: 8080
Authenticated Proxy Enabled: 0
"#,
        )
        .unwrap();

        let commands = macos_restore_proxy_commands("Wi-Fi", MacosProxyKind::Web, &state).unwrap();

        assert_eq!(
            commands,
            vec![strings(&["-setwebproxy", "Wi-Fi", "10.0.0.1", "8080"])]
        );
    }

    #[test]
    fn macos_restore_commands_reject_incomplete_enabled_baselines() {
        let missing_endpoint = parse_macos_proxy_state(
            "Enabled: Yes\nServer: \nPort: 0\nAuthenticated Proxy Enabled: 0\n",
        );
        assert!(missing_endpoint.is_err());

        let zero_port = parse_macos_proxy_state(
            "Enabled: Yes\nServer: proxy.example\nPort: 0\nAuthenticated Proxy Enabled: 0\n",
        );
        assert!(zero_port.is_err());

        let missing_credentials = parse_macos_proxy_state(
            "Enabled: Yes\nServer: proxy.example\nPort: 8080\nAuthenticated Proxy Enabled: 1\nUsername: alice\n",
        )
        .unwrap();
        assert!(missing_credentials.authenticated);
        assert_eq!(missing_credentials.username.as_deref(), Some("alice"));
        assert!(missing_credentials.password.is_none());
        assert!(
            macos_restore_proxy_commands("Wi-Fi", MacosProxyKind::Web, &missing_credentials)
                .is_err()
        );
    }

    #[test]
    fn macos_snapshot_helpers_are_stable() {
        assert_eq!(MacosProxyKind::Web.get_command(), "-getwebproxy");
        assert_eq!(macos_services_snapshot_name(), "macos:services");
        assert_eq!(
            macos_proxy_snapshot_name("Wi-Fi", MacosProxyKind::SecureWeb),
            "macos:Wi-Fi:secure-web"
        );
        assert_eq!(macos_bypass_snapshot_name("Wi-Fi"), "macos:Wi-Fi:bypass");
        assert_eq!(
            parse_macos_bypass_domains("localhost\n*.local\n").unwrap(),
            vec!["localhost", "*.local"]
        );
        assert_eq!(
            parse_macos_bypass_domains("localhost, 127.0.0.1\n内网.local\n").unwrap(),
            vec!["localhost, 127.0.0.1", "内网.local"]
        );
        assert!(
            parse_macos_bypass_domains("There aren't any bypass domains set on Wi-Fi.")
                .unwrap()
                .is_empty()
        );
        assert!(parse_macos_bypass_domains("bad\x07domain\n").is_err());
        assert!(parse_macos_bypass_domains("bad\0domain\n").is_err());
    }

    #[test]
    fn duplicate_network_service_names_keep_highest_priority_entry() {
        let services = parse_macos_network_services(
            "An asterisk (*) denotes that a network service is disabled.\n\
             Wi-Fi\n\
             USB 10/100/1000 LAN\n\
             USB 10/100/1000 LAN\n\
             Thunderbolt Bridge\n",
        );
        assert_eq!(
            services,
            vec!["Wi-Fi", "USB 10/100/1000 LAN", "Thunderbolt Bridge"]
        );

        let ranked = dedup_ranked_services(vec![
            (5, 0, "USB 10/100/1000 LAN".to_string(), "secondary-usb"),
            (1, 1, "USB 10/100/1000 LAN".to_string(), "primary-usb"),
            (0, 2, "Wi-Fi".to_string(), "wifi"),
        ]);
        assert_eq!(
            ranked,
            vec![
                (0, 2, "Wi-Fi".to_string(), "wifi"),
                (1, 1, "USB 10/100/1000 LAN".to_string(), "primary-usb"),
            ]
        );
    }

    #[test]
    fn runtime_snapshot_matches_only_the_expected_listener_and_bypass() {
        let config = system_proxy_config_from_listen_addr("127.0.0.1:51820").expect("config");
        let expected = proxy_snapshot("127.0.0.1", 51820, true, &config.bypass);
        assert!(snapshot_matches_config(&expected, &config));

        let foreign = proxy_snapshot("127.0.0.1", 10809, true, &config.bypass);
        assert!(!snapshot_matches_config(&foreign, &config));

        let disabled = proxy_snapshot("127.0.0.1", 51820, false, &config.bypass);
        assert!(!snapshot_matches_config(&disabled, &config));
    }

    #[test]
    fn disabled_proxy_metadata_is_not_an_owned_residue() {
        let config = system_proxy_config_from_listen_addr("127.0.0.1:51820").expect("config");
        let baseline = proxy_snapshot("10.0.0.1", 8080, false, &["baseline.local".into()]);
        let disabled_expected =
            proxy_snapshot("127.0.0.1", 51820, false, &["baseline.local".into()]);

        assert!(!snapshot_has_owned_residue(
            &disabled_expected,
            &baseline,
            std::slice::from_ref(&config),
            false
        ));
        assert!(!snapshot_has_owned_residue(
            &disabled_expected,
            &baseline,
            std::slice::from_ref(&config),
            true
        ));
        assert!(macos_owned_restore_commands(
            &disabled_expected,
            &baseline,
            std::slice::from_ref(&config),
            true
        )
        .unwrap()
        .is_empty());
    }

    #[test]
    fn complete_snapshot_comparison_ignores_capture_time_and_order() {
        let bypass = vec!["localhost".to_string(), "*.local".to_string()];
        let left = proxy_snapshot("127.0.0.1", 7890, true, &bypass);
        let mut right = proxy_snapshot(
            "127.0.0.1",
            7890,
            true,
            &["*.local".to_string(), "localhost".to_string()],
        );
        right.captured_at_unix = 42;
        right.settings.reverse();

        assert!(snapshots_have_same_complete_settings(&left, &right));
    }

    #[test]
    fn selective_restore_cleans_a_partial_apply_and_is_idempotent() {
        let config = system_proxy_config_from_listen_addr("127.0.0.1:7890").expect("config");
        let baseline = proxy_snapshot("10.0.0.1", 8080, false, &["baseline.local".into()]);
        let expected = proxy_snapshot("127.0.0.1", 7890, true, &config.bypass);
        let mut partial = baseline.clone();
        for suffix in [":web", ":socks"] {
            let mut expected_value = expected
                .settings
                .iter()
                .find(|setting| setting.name.ends_with(suffix))
                .and_then(|setting| setting.value.clone())
                .unwrap();
            if suffix == ":web" {
                expected_value = expected_value.replace("Enabled: Yes", "Enabled: No");
            }
            partial
                .settings
                .iter_mut()
                .find(|setting| setting.name.ends_with(suffix))
                .unwrap()
                .value = Some(expected_value);
        }

        let (restored, changed) =
            selectively_restored_snapshot(&partial, &baseline, std::slice::from_ref(&config), true);
        let (retried, retry_changed) = selectively_restored_snapshot(
            &restored,
            &baseline,
            std::slice::from_ref(&config),
            true,
        );

        assert!(changed);
        assert!(!snapshot_has_owned_residue(
            &restored,
            &baseline,
            std::slice::from_ref(&config),
            true
        ));
        assert!(!retry_changed);
        assert!(!snapshot_has_owned_residue(
            &retried,
            &baseline,
            std::slice::from_ref(&config),
            true
        ));
    }

    #[test]
    fn selective_restore_ignores_a_service_added_after_the_checkpoint() {
        let config = system_proxy_config_from_listen_addr("127.0.0.1:7890").expect("config");
        let baseline = proxy_snapshot("10.0.0.1", 8080, false, &["baseline.local".into()]);
        let mut live = proxy_snapshot("127.0.0.1", 7890, true, &config.bypass);
        let added_service = "Example Ethernet";
        let foreign = proxy_snapshot_for_service(
            added_service,
            "127.0.0.1",
            10809,
            true,
            &["foreign.local".into()],
        );
        live.settings
            .iter_mut()
            .find(|setting| setting.name == macos_services_snapshot_name())
            .unwrap()
            .value = Some(format!("Wi-Fi\n{added_service}"));
        live.settings.extend(foreign.settings.into_iter().skip(1));

        let (restored, changed) =
            selectively_restored_snapshot(&live, &baseline, std::slice::from_ref(&config), false);
        let expected_foreign = proxy_snapshot_for_service(
            added_service,
            "127.0.0.1",
            10809,
            true,
            &["foreign.local".into()],
        );

        assert!(changed);
        assert_eq!(
            setting_value(
                &restored,
                &macos_proxy_snapshot_name(added_service, MacosProxyKind::Web)
            ),
            setting_value(
                &expected_foreign,
                &macos_proxy_snapshot_name(added_service, MacosProxyKind::Web)
            )
        );
        assert!(!snapshot_has_owned_residue(
            &restored,
            &baseline,
            std::slice::from_ref(&config),
            false
        ));
    }

    fn proxy_snapshot(
        host: &str,
        port: u16,
        enabled: bool,
        bypass: &[String],
    ) -> SystemProxySnapshot {
        proxy_snapshot_for_service("Wi-Fi", host, port, enabled, bypass)
    }

    fn proxy_snapshot_for_service(
        service: &str,
        host: &str,
        port: u16,
        enabled: bool,
        bypass: &[String],
    ) -> SystemProxySnapshot {
        let mut settings = vec![SystemProxySettingSnapshot {
            name: macos_services_snapshot_name(),
            kind: SystemProxySettingKind::String,
            value: Some(service.into()),
        }];
        for kind in MacosProxyKind::all() {
            settings.push(SystemProxySettingSnapshot {
                name: macos_proxy_snapshot_name(service, kind),
                kind: SystemProxySettingKind::String,
                value: Some(format!(
                    "Enabled: {}\nServer: {host}\nPort: {port}\nAuthenticated Proxy Enabled: 0\n",
                    if enabled { "Yes" } else { "No" }
                )),
            });
        }
        settings.push(SystemProxySettingSnapshot {
            name: macos_bypass_snapshot_name(service),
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

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).into()).collect()
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn sc_dictionary_formatter_preserves_networksetup_contract_and_auth_detection() {
        use core_foundation::array::CFArray;
        use core_foundation::base::{CFType, TCFType};
        use core_foundation::dictionary::CFDictionary;
        use core_foundation::number::CFNumber;
        use core_foundation::string::CFString;

        let bypass = CFArray::from_CFTypes(&[
            CFString::from_static_string("localhost, 127.0.0.1"),
            CFString::from_static_string("内网.local"),
        ]);
        let dict = CFDictionary::<CFString, CFType>::from_CFType_pairs(&[
            (
                CFString::from_static_string("HTTPEnable"),
                CFNumber::from(1_i32).into_CFType(),
            ),
            (
                CFString::from_static_string("HTTPProxy"),
                CFString::from_static_string("127.0.0.1").into_CFType(),
            ),
            (
                CFString::from_static_string("HTTPPort"),
                CFNumber::from(7890_i32).into_CFType(),
            ),
            (
                CFString::from_static_string("HTTPProxyAuthenticated"),
                CFNumber::from(0_i32).into_CFType(),
            ),
            (
                CFString::from_static_string("HTTPUser"),
                CFString::from_static_string("stale-http-user").into_CFType(),
            ),
            (
                CFString::from_static_string("HTTPSEnable"),
                CFNumber::from(1_i32).into_CFType(),
            ),
            (
                CFString::from_static_string("HTTPSProxy"),
                CFString::from_static_string("127.0.0.1").into_CFType(),
            ),
            (
                CFString::from_static_string("HTTPSPort"),
                CFNumber::from(7890_i32).into_CFType(),
            ),
            (
                CFString::from_static_string("SOCKSEnable"),
                CFNumber::from(0_i32).into_CFType(),
            ),
            (
                CFString::from_static_string("SOCKSUser"),
                CFString::from_static_string("corp-user").into_CFType(),
            ),
            (
                CFString::from_static_string("ExceptionsList"),
                bypass.into_CFType(),
            ),
        ]);

        let mut settings = vec![SystemProxySettingSnapshot {
            name: macos_services_snapshot_name(),
            kind: SystemProxySettingKind::String,
            value: Some("Wi-Fi".into()),
        }];
        sc_reader::append_service_proxy_settings(&mut settings, "Wi-Fi", Some(&dict));
        let snapshot = SystemProxySnapshot {
            os: "macos".into(),
            backend: SystemProxyBackendKind::MacosNetworkSetup,
            captured_at_unix: 0,
            settings,
            warnings: Vec::new(),
        };
        validate_system_proxy_snapshot(&snapshot).expect("valid SC-derived snapshot");
        assert!(!snapshot_has_enabled_authenticated_proxy(&snapshot));

        let http = parse_macos_proxy_state(
            setting_value(&snapshot, "macos:Wi-Fi:web").expect("web entry"),
        )
        .unwrap();
        assert!(http.enabled);
        assert!(
            !http.authenticated,
            "stale HTTPUser must be ignored when HTTPProxyAuthenticated is 0"
        );
        assert!(http.username.is_none());

        let socks = parse_macos_proxy_state(
            setting_value(&snapshot, "macos:Wi-Fi:socks").expect("socks entry"),
        )
        .unwrap();
        assert!(!socks.enabled);
        assert!(
            !socks.authenticated,
            "stale SOCKSUser must be ignored when SOCKSProxyAuthenticated is absent"
        );
        assert_eq!(
            parse_macos_bypass_domains(
                setting_value(&snapshot, "macos:Wi-Fi:bypass").expect("bypass entry")
            )
            .unwrap(),
            vec!["localhost, 127.0.0.1", "内网.local"]
        );

        // When an authenticated proxy is enabled in SCPreferences (password in
        // Keychain), status/snapshot validation succeeds and takeover detection flags it.
        let auth_enabled = CFDictionary::<CFString, CFType>::from_CFType_pairs(&[
            (
                CFString::from_static_string("HTTPEnable"),
                CFNumber::from(1_i32).into_CFType(),
            ),
            (
                CFString::from_static_string("HTTPProxy"),
                CFString::from_static_string("10.0.0.1").into_CFType(),
            ),
            (
                CFString::from_static_string("HTTPPort"),
                CFNumber::from(8080_i32).into_CFType(),
            ),
            (
                CFString::from_static_string("HTTPProxyAuthenticated"),
                CFNumber::from(1_i32).into_CFType(),
            ),
            (
                CFString::from_static_string("HTTPUser"),
                CFString::from_static_string("alice").into_CFType(),
            ),
        ]);
        let mut auth_settings = vec![SystemProxySettingSnapshot {
            name: macos_services_snapshot_name(),
            kind: SystemProxySettingKind::String,
            value: Some("Wi-Fi".into()),
        }];
        sc_reader::append_service_proxy_settings(&mut auth_settings, "Wi-Fi", Some(&auth_enabled));
        let auth_snapshot = SystemProxySnapshot {
            os: "macos".into(),
            backend: SystemProxyBackendKind::MacosNetworkSetup,
            captured_at_unix: 0,
            settings: auth_settings,
            warnings: Vec::new(),
        };
        validate_system_proxy_snapshot(&auth_snapshot)
            .expect("Keychain-backed authenticated snapshot remains observable");
        assert!(snapshot_has_enabled_authenticated_proxy(&auth_snapshot));
        let auth_web = parse_macos_proxy_state(
            setting_value(&auth_snapshot, "macos:Wi-Fi:web").expect("auth web entry"),
        )
        .unwrap();
        assert!(auth_web.authenticated);
        assert_eq!(auth_web.username.as_deref(), Some("alice"));
        assert!(auth_web.password.is_none());
    }

    #[test]
    fn resolves_unlocalized_networksetup_service_names_across_locales_and_tethering() {
        let mut en = plist::Dictionary::new();
        en.insert("ether".into(), plist::Value::String("Ethernet".into()));
        en.insert(
            "X-ether".into(),
            plist::Value::String("Built-in Ethernet".into()),
        );
        en.insert(
            "multiether".into(),
            plist::Value::String("Ethernet %@".into()),
        );
        en.insert(
            "X-multiether".into(),
            plist::Value::String("Built-in Ethernet %@".into()),
        );
        en.insert("iPhone".into(), plist::Value::String("iPhone USB".into()));
        en.insert("X-iPhone".into(), plist::Value::String("iPhone".into()));
        en.insert("airport".into(), plist::Value::String("Wi-Fi".into()));
        en.insert("X-airport".into(), plist::Value::String("AirPort".into()));
        let mut root = plist::Dictionary::new();
        root.insert("en".into(), plist::Value::Dictionary(en));
        let upgrades = parse_legacy_en_service_upgrades(&plist::Value::Dictionary(root));

        // Localized `.app` bundles (`zh-Hans`, `ca`, etc.) translate hardware names,
        // while `networksetup` expects the English `UserDefinedName` / `en` upgrade.
        assert_eq!(
            resolve_networksetup_service_name("以太网", Some("Ethernet"), &upgrades),
            "Ethernet"
        );
        assert_eq!(
            resolve_networksetup_service_name("以太网 2", Some("Ethernet 2"), &upgrades),
            "Ethernet 2"
        );
        assert_eq!(
            resolve_networksetup_service_name("USB以太网", Some("USB Ethernet"), &upgrades),
            "USB Ethernet"
        );
        assert_eq!(
            resolve_networksetup_service_name("雷雳网桥", Some("Thunderbolt Bridge"), &upgrades),
            "Thunderbolt Bridge"
        );
        // USB phone tethering (`en7` `iPhone` -> `iPhone USB`) in both `zh-Hans`/`en` and `ca`.
        assert_eq!(
            resolve_networksetup_service_name("iPhone USB", Some("iPhone"), &upgrades),
            "iPhone USB"
        );
        assert_eq!(
            resolve_networksetup_service_name("USB de l’iPhone", Some("iPhone"), &upgrades),
            "iPhone USB"
        );
        // Already-upgraded `iPhone USB` must not double-append ` USB` under non-English locales.
        assert_eq!(
            resolve_networksetup_service_name("USB de l’iPhone", Some("iPhone USB"), &upgrades),
            "iPhone USB"
        );
        assert_eq!(
            resolve_networksetup_service_name("以太网 1", Some("Built-in Ethernet 1"), &upgrades),
            "Ethernet 1"
        );
        // Custom user names and VPN/non-matching services named `iPhone` stay untouched.
        assert_eq!(
            resolve_networksetup_service_name("手机热点", Some("手机热点"), &upgrades),
            "手机热点"
        );
        assert_eq!(
            resolve_networksetup_service_name("iPhone", Some("iPhone"), &upgrades),
            "iPhone"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn in_process_system_proxy_status_reads_live_preferences_without_mutating_host() {
        let snapshot = system_proxy_status().expect("in-process SCPreferences proxy read");
        validate_system_proxy_snapshot(&snapshot).expect("snapshot contract holds");
        let in_process_services = services_from_snapshot(&snapshot);
        assert!(!in_process_services.is_empty());

        let cli_services = parse_macos_network_services(
            &run_networksetup(&["-listallnetworkservices".into()]).unwrap(),
        );
        assert_eq!(in_process_services, cli_services);
    }
}
