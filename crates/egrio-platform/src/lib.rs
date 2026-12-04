mod layers;
#[cfg(unix)]
mod ping;
mod process_display;
mod system_proxy;
mod system_proxy_session;

pub use layers::{capture_support_for_os, CaptureLayer, CaptureLayers, CaptureSupport};
#[cfg(unix)]
pub use ping::ping_socket_echo;
pub use process_display::{ProcessDisplayIdentity, ProcessDisplayQuery, ProcessIdentityCache};
pub use system_proxy::{
    decode_system_proxy_checkpoint_payload, snapshot_setting_value,
    system_proxy_config_from_endpoints, system_proxy_config_from_listen_addr,
    system_proxy_now_unix, transition_applying_system_proxy_payload,
    transition_committed_system_proxy_payload, unsupported_system_proxy_status,
    validate_ascii_bypass_domains, validate_expected_system_proxy_config, SystemProxyApplyReport,
    SystemProxyBackendKind, SystemProxyCheckpointPayload, SystemProxyConfig,
    SystemProxyRestoreReport, SystemProxySettingKind, SystemProxySettingSnapshot,
    SystemProxySnapshot, DEFAULT_SYSTEM_PROXY_BYPASS_DOMAINS,
};
pub use system_proxy_session::{SystemProxyDriver, SystemProxySession};

pub fn format_uplink(index: Option<u32>) -> String {
    let Some(index) = index else {
        return "none".into();
    };
    #[cfg(unix)]
    {
        let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
        if !unsafe { libc::if_indextoname(index, name.as_mut_ptr()) }.is_null() {
            let name = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }.to_string_lossy();
            if !name.is_empty() {
                return format!("{name} (#{index})");
            }
        }
    }
    format!("#{index}")
}
