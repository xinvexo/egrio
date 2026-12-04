mod app_identity;
mod config;
mod dns;
#[cfg(windows)]
mod egress_binding;
mod firewall;
#[cfg(windows)]
mod hotspot;
#[cfg(windows)]
mod icmp_echo;
mod ipv6;
mod packet_loop;
mod process_attribution;
#[cfg(any(windows, test))]
mod routes;
mod runtime_system_proxy;
#[cfg(windows)]
mod scm;
mod service_layout;
mod system_proxy;
#[cfg(windows)]
mod system_proxy_watch;
#[cfg(windows)]
mod timer_resolution;
#[cfg(windows)]
mod wintun;

pub use app_identity::resolve_app_display_identities;
pub use config::{windows_wintun_config_from_env, WindowsIpv6Policy, WindowsWintunConfig};
pub use dns::windows_runtime_interface_dns_servers;
#[cfg(windows)]
pub use egress_binding::{WindowsEgressInterfaceBinder, WindowsTunEgress};
pub use firewall::*;
#[cfg(windows)]
pub use hotspot::{WindowsTunnelHotspot, WindowsTunnelHotspotHost};
pub use ipv6::resolve_windows_ipv6_mode;
pub use packet_loop::{RawPacketSend, RawWaitHandle, WindowsRawPacketSession};
#[cfg(windows)]
pub use process_attribution::WindowsFlowScanner;
pub use runtime_system_proxy::{system_proxy_session, WindowsSystemProxyGuardEvent};
#[cfg(windows)]
pub use scm::{
    query_windows_service_binary_path, query_windows_service_state, start_windows_service,
    wide_null, wide_ptr_to_string, ServiceHandle,
};
pub use service_layout::{
    is_windows_service_command_line, windows_service_command_line, windows_service_name,
    windows_service_program, WINDOWS_APP_EXECUTABLE, WINDOWS_SERVICE_BOOTSTRAP_COMMAND,
    WINDOWS_SERVICE_DISPLAY_NAME, WINDOWS_SERVICE_NAME, WINDOWS_SERVICE_RUN_COMMAND,
    WINDOWS_SERVICE_UNINSTALL_COMMAND,
};
pub use system_proxy::system_proxy_status;
#[cfg(windows)]
pub use timer_resolution::{promote_core_worker_qos, FineTimerResolution};
#[cfg(windows)]
pub use wintun::{
    apply_windows_runtime_dns, apply_windows_runtime_routes, open_windows_raw_packet_session,
    restore_windows_runtime_dns, restore_windows_runtime_routes,
    windows_wintun_observe_capture_dns_servers, windows_wintun_observe_capture_route_keys,
    WindowsRawWintunSession,
};
