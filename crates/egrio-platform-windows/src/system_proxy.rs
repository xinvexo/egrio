#[cfg(windows)]
use egrio_platform::{
    system_proxy_now_unix, SystemProxyBackendKind, SystemProxySettingKind,
    SystemProxySettingSnapshot,
};
use egrio_platform::{
    SystemProxyApplyReport, SystemProxyConfig, SystemProxyRestoreReport, SystemProxySnapshot,
};
#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use windows_sys::Win32::Networking::WinInet::{
    InternetQueryOptionW, InternetSetOptionW, INTERNET_OPTION_PER_CONNECTION_OPTION,
    INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_PER_CONN_AUTOCONFIG_URL,
    INTERNET_PER_CONN_FLAGS, INTERNET_PER_CONN_FLAGS_UI, INTERNET_PER_CONN_OPTIONW,
    INTERNET_PER_CONN_OPTIONW_0, INTERNET_PER_CONN_OPTION_LISTW, INTERNET_PER_CONN_PROXY_BYPASS,
    INTERNET_PER_CONN_PROXY_SERVER, PROXY_TYPE_AUTO_DETECT, PROXY_TYPE_AUTO_PROXY_URL,
    PROXY_TYPE_DIRECT, PROXY_TYPE_PROXY,
};
#[cfg(windows)]
use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};
#[cfg(windows)]
use winreg::RegKey;

#[cfg(windows)]
pub(crate) const WINDOWS_INTERNET_SETTINGS: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
/// What WinINET keeps of the default connection as values of the Internet
/// Settings key. Automatic detection is not among them: it is only a bit of
/// the connection type.
#[cfg(windows)]
const REGISTRY_SETTINGS: &[(&str, SystemProxySettingKind)] = &[
    ("ProxyEnable", SystemProxySettingKind::Dword),
    ("ProxyServer", SystemProxySettingKind::String),
    ("ProxyOverride", SystemProxySettingKind::String),
    ("AutoConfigURL", SystemProxySettingKind::String),
];

#[cfg(windows)]
pub fn system_proxy_status() -> Result<SystemProxySnapshot, String> {
    snapshot_windows_settings()
}

#[cfg(not(windows))]
pub fn system_proxy_status() -> Result<SystemProxySnapshot, String> {
    Ok(egrio_platform::unsupported_system_proxy_status("windows"))
}

#[cfg(windows)]
pub(super) fn apply_system_proxy(
    config: &SystemProxyConfig,
    baseline: &SystemProxySnapshot,
) -> Result<SystemProxyApplyReport, String> {
    let snapshot = snapshot_windows_settings()?;
    if snapshot.backend != baseline.backend || snapshot.settings != baseline.settings {
        return Err(
            "Windows system proxy settings changed after the Runtime checkpoint was prepared"
                .into(),
        );
    }
    if let Err(error) = apply_windows_settings(config) {
        return Err(rollback_apply_error(error, &snapshot));
    }

    Ok(SystemProxyApplyReport {
        applied: true,
        config: config.clone(),
        snapshot,
        warnings: vec![
            "Windows system proxy mode only covers applications that honor WinINET/system proxy settings"
                .into(),
        ],
    })
}

#[cfg(not(windows))]
pub(super) fn apply_system_proxy(
    config: &SystemProxyConfig,
    _baseline: &SystemProxySnapshot,
) -> Result<SystemProxyApplyReport, String> {
    Ok(SystemProxyApplyReport {
        applied: false,
        config: config.clone(),
        snapshot: system_proxy_status()?,
        warnings: vec!["Windows WinINET system proxy apply is only available on Windows".into()],
    })
}

#[cfg(windows)]
pub(super) fn restore_system_proxy(
    snapshot: &SystemProxySnapshot,
) -> Result<SystemProxyRestoreReport, String> {
    if snapshot.backend != SystemProxyBackendKind::WindowsWinInet {
        return Err(format!(
            "cannot restore {:?} snapshot with Windows WinINET backend",
            snapshot.backend
        ));
    }

    restore_windows_settings(snapshot)?;

    Ok(SystemProxyRestoreReport {
        restored: true,
        snapshot: snapshot.clone(),
        warnings: Vec::new(),
    })
}

#[cfg(not(windows))]
pub(super) fn restore_system_proxy(
    snapshot: &SystemProxySnapshot,
) -> Result<SystemProxyRestoreReport, String> {
    Ok(SystemProxyRestoreReport {
        restored: false,
        snapshot: snapshot.clone(),
        warnings: vec!["Windows WinINET system proxy restore is only available on Windows".into()],
    })
}

/// Re-applies the Egrio WinINET proxy settings without taking a new backup
/// snapshot: the guard's re-assert after an external overwrite must not
/// capture the foreign state as the session's restore point.
#[cfg(windows)]
pub(super) fn reassert_system_proxy(config: &SystemProxyConfig) -> Result<(), String> {
    apply_windows_settings(config)
}

#[cfg(not(windows))]
pub(super) fn reassert_system_proxy(config: &SystemProxyConfig) -> Result<(), String> {
    let _ = config;
    Err("Windows WinINET system proxy re-assert is only available on Windows".into())
}

#[cfg(windows)]
fn apply_windows_settings(config: &SystemProxyConfig) -> Result<(), String> {
    set_wininet_proxy(&desired_apply_from_config(config))
}

/// Restores the exact pre-apply WinINET state captured in `snapshot`, back
/// through the per-connection API so the Windows Settings UI reflects it.
/// `AutoConfigUrlEnabled=1` with a non-empty `AutoConfigURL` restores an
/// active PAC, while `AutoConfigUrlEnabled=0` preserves the inert URL string
/// without enabling `PROXY_TYPE_AUTO_PROXY_URL`; `AutoDetect=1` restores WPAD.
/// The bypass list always goes back, an empty one for a baseline that had
/// none: the list Egrio applied would otherwise stay beside the user's own
/// proxy.
#[cfg(windows)]
fn restore_windows_settings(snapshot: &SystemProxySnapshot) -> Result<(), String> {
    set_wininet_proxy(&desired_restore_from_snapshot(snapshot))
}

#[cfg(windows)]
fn rollback_apply_error(error: String, snapshot: &SystemProxySnapshot) -> String {
    match restore_windows_settings(snapshot) {
        Ok(()) => {
            format!("{error}; previous Windows system proxy settings were restored")
        }
        Err(rollback_error) => format!(
            "{error}; attempted to restore previous Windows system proxy settings but rollback failed: {rollback_error}"
        ),
    }
}

#[cfg(windows)]
fn snapshot_windows_settings() -> Result<SystemProxySnapshot, String> {
    let key = internet_settings_key(KEY_READ)?;
    let mut settings = REGISTRY_SETTINGS
        .iter()
        .map(|(name, kind)| snapshot_setting(&key, name, kind.clone()))
        .collect::<Result<Vec<_>, _>>()?;
    let flags = connection_type()?;
    let auto_detect = flags & PROXY_TYPE_AUTO_DETECT != 0;
    let auto_config_url_enabled = flags & PROXY_TYPE_AUTO_PROXY_URL != 0;
    settings.push(SystemProxySettingSnapshot {
        name: "AutoDetect".into(),
        kind: SystemProxySettingKind::Dword,
        value: Some(u32::from(auto_detect).to_string()),
    });
    settings.push(SystemProxySettingSnapshot {
        name: "AutoConfigUrlEnabled".into(),
        kind: SystemProxySettingKind::Dword,
        value: Some(u32::from(auto_config_url_enabled).to_string()),
    });

    Ok(SystemProxySnapshot {
        os: "windows".into(),
        backend: SystemProxyBackendKind::WindowsWinInet,
        captured_at_unix: system_proxy_now_unix(),
        settings,
        warnings: Vec::new(),
    })
}

#[cfg(windows)]
fn snapshot_setting(
    key: &RegKey,
    name: &str,
    kind: SystemProxySettingKind,
) -> Result<SystemProxySettingSnapshot, String> {
    let value = match kind {
        SystemProxySettingKind::Dword => match key.get_value::<u32, _>(name) {
            Ok(value) => Some(value.to_string()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(format!("failed to read {name}: {error}")),
        },
        SystemProxySettingKind::String => match key.get_value::<String, _>(name) {
            Ok(value) => Some(value),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(format!("failed to read {name}: {error}")),
        },
    };

    Ok(SystemProxySettingSnapshot {
        name: name.into(),
        kind,
        value,
    })
}

/// The default connection's type as the settings pages show it. Microsoft's
/// [`INTERNET_PER_CONN_OPTION`](https://learn.microsoft.com/windows/win32/api/wininet/ns-wininet-internet_per_conn_optionw)
/// reference asks for `INTERNET_PER_CONN_FLAGS_UI`, and for
/// `INTERNET_PER_CONN_FLAGS` where that query fails.
#[cfg(windows)]
fn connection_type() -> Result<u32, String> {
    for option in [INTERNET_PER_CONN_FLAGS_UI, INTERNET_PER_CONN_FLAGS] {
        let mut asked = INTERNET_PER_CONN_OPTIONW {
            dwOption: option,
            Value: INTERNET_PER_CONN_OPTIONW_0 { dwValue: 0 },
        };
        let mut list = INTERNET_PER_CONN_OPTION_LISTW {
            dwSize: std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
            pszConnection: std::ptr::null_mut(),
            dwOptionCount: 1,
            dwOptionError: 0,
            pOptions: &mut asked,
        };
        let mut size = list.dwSize;
        let answered = unsafe {
            InternetQueryOptionW(
                std::ptr::null_mut(),
                INTERNET_OPTION_PER_CONNECTION_OPTION,
                &mut list as *mut INTERNET_PER_CONN_OPTION_LISTW as *mut c_void,
                &mut size,
            )
        };
        if answered != 0 {
            return Ok(unsafe { asked.Value.dwValue });
        }
    }
    Err(format!(
        "InternetQueryOption(PER_CONNECTION_OPTION) failed: {}",
        std::io::Error::last_os_error()
    ))
}

#[cfg(windows)]
fn internet_settings_key(access: u32) -> Result<RegKey, String> {
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(WINDOWS_INTERNET_SETTINGS, access)
        .map_err(|error| format!("failed to open Windows Internet Settings registry key: {error}"))
}

#[cfg(windows)]
fn refresh_wininet_proxy_settings() {
    unsafe {
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null_mut(),
            0,
        );
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null_mut(),
            0,
        );
    }
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) const WININET_PROXY_TYPE_DIRECT: u32 = 0x0000_0001;
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) const WININET_PROXY_TYPE_PROXY: u32 = 0x0000_0002;
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) const WININET_PROXY_TYPE_AUTO_PROXY_URL: u32 = 0x0000_0004;
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) const WININET_PROXY_TYPE_AUTO_DETECT: u32 = 0x0000_0008;

#[cfg(windows)]
const _: () = {
    assert!(WININET_PROXY_TYPE_DIRECT == PROXY_TYPE_DIRECT);
    assert!(WININET_PROXY_TYPE_PROXY == PROXY_TYPE_PROXY);
    assert!(WININET_PROXY_TYPE_AUTO_PROXY_URL == PROXY_TYPE_AUTO_PROXY_URL);
    assert!(WININET_PROXY_TYPE_AUTO_DETECT == PROXY_TYPE_AUTO_DETECT);
};

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct WinInetProxyDesired {
    pub(crate) use_proxy: bool,
    pub(crate) use_auto_detect: bool,
    pub(crate) use_autoconfig_url: bool,
    pub(crate) proxy_server: Option<String>,
    /// Sent as it is: WinINET takes an empty list and drops `ProxyOverride`.
    pub(crate) bypass: String,
    pub(crate) autoconfig_url: Option<String>,
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
impl WinInetProxyDesired {
    pub(crate) fn connection_flags(&self) -> u32 {
        let mut flags = WININET_PROXY_TYPE_DIRECT;
        if self.use_proxy {
            flags |= WININET_PROXY_TYPE_PROXY;
        }
        if self.use_autoconfig_url && self.autoconfig_url.is_some() {
            flags |= WININET_PROXY_TYPE_AUTO_PROXY_URL;
        }
        if self.use_auto_detect {
            flags |= WININET_PROXY_TYPE_AUTO_DETECT;
        }
        flags
    }
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn desired_apply_from_config(config: &SystemProxyConfig) -> WinInetProxyDesired {
    WinInetProxyDesired {
        use_proxy: true,
        use_auto_detect: false,
        use_autoconfig_url: false,
        proxy_server: Some(config.proxy_server.clone()),
        bypass: bypass_value(config),
        autoconfig_url: None,
    }
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn desired_restore_from_snapshot(snapshot: &SystemProxySnapshot) -> WinInetProxyDesired {
    let value = |name: &str| {
        snapshot
            .settings
            .iter()
            .find(|setting| setting.name == name)
            .and_then(|setting| setting.value.clone())
    };

    WinInetProxyDesired {
        use_proxy: value("ProxyEnable").as_deref() == Some("1"),
        use_auto_detect: value("AutoDetect").as_deref() == Some("1"),
        use_autoconfig_url: value("AutoConfigUrlEnabled").as_deref() == Some("1"),
        proxy_server: value("ProxyServer"),
        bypass: value("ProxyOverride").unwrap_or_default(),
        autoconfig_url: value("AutoConfigURL").filter(|url| !url.is_empty()),
    }
}

/// Applies a WinINET proxy configuration through the per-connection options API
/// (`INTERNET_OPTION_PER_CONNECTION_OPTION`) — the same path the Windows Settings
/// "manual proxy" page and WinHTTP read. Writing the `ProxyEnable`/`ProxyServer`
/// registry values directly does not reliably surface in that UI; this does.
/// Targets the LAN / default connection (`pszConnection = null`). Documented at
/// <https://learn.microsoft.com/windows/win32/wininet/setting-and-retrieving-internet-options>.
#[cfg(windows)]
fn set_wininet_proxy(desired: &WinInetProxyDesired) -> Result<(), String> {
    let flags = desired.connection_flags();

    // These UTF-16 buffers must outlive the option list handed to WinINET.
    let mut server_w = desired.proxy_server.as_deref().map(to_wide);
    let mut bypass_w = to_wide(&desired.bypass);
    let mut pac_w = desired.autoconfig_url.as_deref().map(to_wide);

    let mut options = vec![INTERNET_PER_CONN_OPTIONW {
        dwOption: INTERNET_PER_CONN_FLAGS,
        Value: INTERNET_PER_CONN_OPTIONW_0 { dwValue: flags },
    }];
    if let Some(server) = server_w.as_mut() {
        options.push(INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_PROXY_SERVER,
            Value: INTERNET_PER_CONN_OPTIONW_0 {
                pszValue: server.as_mut_ptr(),
            },
        });
    }
    options.push(INTERNET_PER_CONN_OPTIONW {
        dwOption: INTERNET_PER_CONN_PROXY_BYPASS,
        Value: INTERNET_PER_CONN_OPTIONW_0 {
            pszValue: bypass_w.as_mut_ptr(),
        },
    });
    if let Some(pac) = pac_w.as_mut() {
        options.push(INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_AUTOCONFIG_URL,
            Value: INTERNET_PER_CONN_OPTIONW_0 {
                pszValue: pac.as_mut_ptr(),
            },
        });
    }

    let mut list = INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        pszConnection: std::ptr::null_mut(),
        dwOptionCount: options.len() as u32,
        dwOptionError: 0,
        pOptions: options.as_mut_ptr(),
    };

    let applied = unsafe {
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            &mut list as *mut INTERNET_PER_CONN_OPTION_LISTW as *const c_void,
            list.dwSize,
        )
    };
    if applied == 0 {
        return Err(format!(
            "InternetSetOption(PER_CONNECTION_OPTION) failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    refresh_wininet_proxy_settings();
    Ok(())
}

#[cfg(windows)]
fn to_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn bypass_value(config: &SystemProxyConfig) -> String {
    // WinINET's per-connection bypass list is ";"-separated host patterns. A raw
    // IPv6 entry like "::1" makes InternetSetOption reject the whole option list
    // with ERROR_INVALID_PARAMETER (87), so drop colon-bearing entries here;
    // "localhost" and "<local>" already cover loopback.
    config
        .bypass
        .iter()
        .filter(|entry| !entry.contains(':'))
        .map(|entry| entry.as_str())
        .collect::<Vec<_>>()
        .join(";")
}

#[cfg(test)]
mod tests {
    use super::*;
    use egrio_platform::{
        SystemProxyBackendKind, SystemProxySettingKind, SystemProxySettingSnapshot,
    };

    #[cfg(not(windows))]
    #[test]
    fn non_windows_build_reports_unsupported_wininet_proxy() {
        let snapshot = system_proxy_status().expect("status");

        assert_eq!(snapshot.os, "windows");
        assert_eq!(snapshot.backend, SystemProxyBackendKind::Unsupported);
        assert!(!snapshot.warnings.is_empty());
    }

    #[test]
    fn restore_desired_does_not_reenable_disabled_pac_url() {
        let disabled_pac = SystemProxySnapshot {
            os: "windows".into(),
            backend: SystemProxyBackendKind::WindowsWinInet,
            captured_at_unix: 0,
            settings: vec![
                SystemProxySettingSnapshot {
                    name: "ProxyEnable".into(),
                    kind: SystemProxySettingKind::Dword,
                    value: Some("0".into()),
                },
                SystemProxySettingSnapshot {
                    name: "AutoConfigURL".into(),
                    kind: SystemProxySettingKind::String,
                    value: Some("http://pac.example/proxy.pac".into()),
                },
                SystemProxySettingSnapshot {
                    name: "AutoDetect".into(),
                    kind: SystemProxySettingKind::Dword,
                    value: Some("0".into()),
                },
                SystemProxySettingSnapshot {
                    name: "AutoConfigUrlEnabled".into(),
                    kind: SystemProxySettingKind::Dword,
                    value: Some("0".into()),
                },
            ],
            warnings: Vec::new(),
        };
        let desired_off = desired_restore_from_snapshot(&disabled_pac);
        assert!(!desired_off.use_autoconfig_url);
        assert_eq!(
            desired_off.autoconfig_url.as_deref(),
            Some("http://pac.example/proxy.pac")
        );
        assert_eq!(desired_off.connection_flags(), WININET_PROXY_TYPE_DIRECT);

        let mut enabled_pac = disabled_pac;
        enabled_pac
            .settings
            .iter_mut()
            .find(|s| s.name == "AutoConfigUrlEnabled")
            .unwrap()
            .value = Some("1".into());
        let desired_on = desired_restore_from_snapshot(&enabled_pac);
        assert!(desired_on.use_autoconfig_url);
        assert_eq!(
            desired_on.connection_flags(),
            WININET_PROXY_TYPE_DIRECT | WININET_PROXY_TYPE_AUTO_PROXY_URL
        );

        let apply_cfg = SystemProxyConfig {
            listen_addr: "127.0.0.1:7890".into(),
            host: "127.0.0.1".into(),
            port: 7890,
            proxy_server: "127.0.0.1:7890".into(),
            bypass: vec!["localhost".into(), "::1".into()],
        };
        let applied = desired_apply_from_config(&apply_cfg);
        assert!(!applied.use_autoconfig_url);
        assert!(applied.autoconfig_url.is_none());
        assert_eq!(
            applied.connection_flags(),
            WININET_PROXY_TYPE_DIRECT | WININET_PROXY_TYPE_PROXY
        );
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use egrio_platform::SystemProxyConfig;

    #[test]
    fn bypass_value_drops_ipv6_entries_wininet_rejects() {
        // WinINET's InternetSetOption rejects a per-connection bypass list that
        // contains a raw IPv6 entry (`::1`) with ERROR_INVALID_PARAMETER, so the
        // Windows bypass string must drop colon-bearing entries.
        let config = SystemProxyConfig {
            listen_addr: "127.0.0.1:7890".into(),
            host: "127.0.0.1".into(),
            port: 7890,
            proxy_server: "127.0.0.1:7890".into(),
            bypass: vec![
                "localhost".into(),
                "127.0.0.1".into(),
                "::1".into(),
                "<local>".into(),
            ],
        };

        assert_eq!(bypass_value(&config), "localhost;127.0.0.1;<local>");
    }

    /// One test, because both halves write the same settings of this user.
    #[test]
    #[ignore = "changes this user's automatic proxy detection and bypass list, then puts both back"]
    fn a_snapshot_reads_back_what_a_restore_set() {
        let found = snapshot_windows_settings().expect("snapshot");
        let read = |snapshot: &SystemProxySnapshot, name: &str| {
            snapshot
                .settings
                .iter()
                .find(|setting| setting.name == name)
                .and_then(|setting| setting.value.clone())
        };
        let read_after = |name: &str, value: Option<&str>| {
            let mut wanted = found.clone();
            for setting in &mut wanted.settings {
                if setting.name == name {
                    setting.value = value.map(str::to_string);
                }
            }
            restore_windows_settings(&wanted).expect("restore");
            read(&snapshot_windows_settings().expect("snapshot"), name)
        };

        let detecting = read_after("AutoDetect", Some("1"));
        let not_detecting = read_after("AutoDetect", Some("0"));
        let listed = read_after("ProxyOverride", Some("egrio.invalid;<local>"));
        let bare = read_after("ProxyOverride", None);
        restore_windows_settings(&found).expect("restore");
        let back = snapshot_windows_settings().expect("snapshot");

        assert_eq!(detecting.as_deref(), Some("1"));
        assert_eq!(not_detecting.as_deref(), Some("0"));
        assert_eq!(listed.as_deref(), Some("egrio.invalid;<local>"));
        assert_eq!(bare, None);
        for name in ["AutoDetect", "ProxyOverride"] {
            assert_eq!(read(&back, name), read(&found, name));
        }
    }
}
