//! Client-side controls for the privileged service: its status, whether it
//! runs the copy beside this host, starting it, the one-time install (UAC on
//! Windows, polkit through `pkexec` on Linux, an SMAppService registration
//! the user allows in Login Items on macOS) and its removal, which asks the
//! same way where the install did. The Windows and Linux services register and
//! remove themselves (`egrio-service bootstrap-windows-service`,
//! `install-linux-service` and their uninstall commands); runtime capability
//! execution (TUN, routes, DNS, firewall) lives in `egrio-service` and is
//! reached through [`crate::EgrioSdk`], never through this module.

pub use crate::bootstrap::checkpoint_uses_remote_ports;
use serde::Serialize;
use std::fmt;

#[cfg(all(target_os = "linux", feature = "platform-linux"))]
mod linux;
#[cfg(all(target_os = "macos", feature = "platform-macos"))]
mod macos;
#[cfg(not(any(
    all(windows, feature = "platform-windows"),
    all(target_os = "linux", feature = "platform-linux"),
    all(target_os = "macos", feature = "platform-macos")
)))]
mod unsupported;
#[cfg(all(windows, feature = "platform-windows"))]
mod windows;

#[cfg(all(target_os = "linux", feature = "platform-linux"))]
use linux as platform;
#[cfg(all(target_os = "linux", feature = "platform-linux"))]
pub use linux::{
    await_privileged_service, bootstrap_privileged_service_elevated,
    privileged_service_installed_for_host, privileged_service_serves,
    uninstall_privileged_service_elevated,
};
#[cfg(all(target_os = "macos", feature = "platform-macos"))]
use macos as platform;
#[cfg(all(target_os = "macos", feature = "platform-macos"))]
pub use macos::{
    bootstrap_macos_daemon_elevated, macos_daemon_disabled_in_login_items,
    macos_daemon_executable_matches, macos_daemon_is_installed, macos_daemon_job_is_loaded,
    macos_service_registration, macos_service_serves, macos_uses_sm_app_service,
    open_login_items_settings, register_macos_service, uninstall_macos_daemon_elevated,
    unregister_macos_service, MacosDaemonBootstrap, MacosServiceRegistration,
};
#[cfg(not(any(
    all(windows, feature = "platform-windows"),
    all(target_os = "linux", feature = "platform-linux"),
    all(target_os = "macos", feature = "platform-macos")
)))]
use unsupported as platform;
#[cfg(all(windows, feature = "platform-windows"))]
use windows as platform;
#[cfg(all(windows, feature = "platform-windows"))]
pub use windows::{
    bootstrap_privileged_service_elevated, current_process_can_control_service,
    privileged_service_executable, start_privileged_service, uninstall_privileged_service_elevated,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PrivilegedServiceState {
    NotInstalled,
    Stopped,
    Running,
    Unhealthy,
}

/// Failure of an interactive privileged-service install or removal command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivilegedServiceElevationError {
    /// The user dismissed or declined the OS elevation prompt (`pkexec` 126,
    /// Windows `ERROR_CANCELLED`, macOS AppleScript `-128`).
    Cancelled,
    /// Authorization was refused or no authentication agent is available in the
    /// caller's session (`pkexec` 127).
    NotAuthorized,
    /// `pkexec` is not installed on this Linux system.
    PkexecMissing,
    /// Elevation succeeded, but the service did not reach the running state
    /// within the startup budget.
    ServiceDidNotStart,
    /// Command or OS error diagnostic.
    Failed(String),
}

impl fmt::Display for PrivilegedServiceElevationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("administrator approval was cancelled"),
            Self::NotAuthorized => f.write_str("administrator authorization was not granted"),
            Self::PkexecMissing => f.write_str("pkexec is not installed"),
            Self::ServiceDidNotStart => f.write_str("the Egrio service did not start"),
            Self::Failed(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for PrivilegedServiceElevationError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PrivilegedServiceStatus {
    pub state: PrivilegedServiceState,
    /// Where clients reach the service.
    pub endpoint: Option<String>,
    /// Why the service is not running.
    pub detail: Option<String>,
}

impl PrivilegedServiceStatus {
    pub fn running(&self) -> bool {
        self.state == PrivilegedServiceState::Running
    }
}

pub fn privileged_service_status() -> PrivilegedServiceStatus {
    platform::privileged_service_status()
}
