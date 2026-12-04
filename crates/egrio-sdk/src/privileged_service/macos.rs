//! The macOS service as the desktop sees it.
//!
//! Two tracks share [`MACOS_SERVICE_SOCKET`]:
//! - Team-signed builds (`macos_uses_sm_app_service() == true`) register the
//!   bundled daemon through `SMAppService` (`daemonServiceWithPlistName:`);
//!   the user allows it once in System Settings > General > Login Items &
//!   Extensions.
//! - Ad-hoc builds (`macos_uses_sm_app_service() == false`) carry no
//!   `TeamIdentifier`, so they install and update a root-owned LaunchDaemon
//!   copy (`egrio-service install-macos-service --allow-uid <uid>`) with
//!   administrator consent (`osascript` `do shell script ... with
//!   administrator privileges`, Apple TN2065).

use std::fs;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;

pub use egrio_platform_macos::{macos_daemon_disabled_in_login_items, macos_daemon_job_is_loaded};
use egrio_platform_macos::{
    macos_daemon_plist_executable, macos_effective_uid_is_root, macos_process_team_identifier,
    macos_real_uid, MACOS_DAEMON_EXECUTABLE, MACOS_DAEMON_PLIST_PATH,
    MACOS_SERVICE_INSTALL_COMMAND, MACOS_SERVICE_PLIST, MACOS_SERVICE_SOCKET,
    MACOS_SERVICE_UNINSTALL_COMMAND,
};
use egrio_service::macos::MACOS_DAEMON_BTM_DISABLED_MARKER;
use objc2::rc::Retained;
use objc2_foundation::NSString;
use objc2_service_management::{SMAppService, SMAppServiceStatus};
use serde::Serialize;

use super::{PrivilegedServiceElevationError, PrivilegedServiceState, PrivilegedServiceStatus};

/// Where launchd's registration of the service stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum MacosServiceRegistration {
    Enabled,
    /// Registered; launchd runs it once the user allows it in Login Items.
    RequiresApproval,
    NotRegistered,
}

/// Outcome of an elevated LaunchDaemon install or upgrade for an ad-hoc build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacosDaemonBootstrap {
    Started,
    /// Installed on disk, but the user disabled Egrio in System Settings >
    /// General > Login Items & Extensions.
    ApprovalRequired,
}

/// Whether this running `Egrio` process is signed by an Apple Developer team
/// and therefore uses `SMAppService` instead of the root LaunchDaemon copy.
pub fn macos_uses_sm_app_service() -> bool {
    macos_process_team_identifier().is_some()
}

fn daemon() -> Retained<SMAppService> {
    // SAFETY: a plain constructor taking the property list's name.
    unsafe { SMAppService::daemonServiceWithPlistName(&NSString::from_str(MACOS_SERVICE_PLIST)) }
}

/// A service never registered reads as not found rather than not registered
/// (macOS 27), so both count as not registered; registering then reports
/// what is really missing.
pub fn macos_service_registration() -> MacosServiceRegistration {
    if !macos_uses_sm_app_service() {
        return if !macos_daemon_is_installed() {
            MacosServiceRegistration::NotRegistered
        } else if macos_daemon_disabled_in_login_items() {
            MacosServiceRegistration::RequiresApproval
        } else {
            MacosServiceRegistration::Enabled
        };
    }
    // SAFETY: reads the service's registration.
    match unsafe { daemon().status() } {
        SMAppServiceStatus::Enabled => MacosServiceRegistration::Enabled,
        SMAppServiceStatus::RequiresApproval => MacosServiceRegistration::RequiresApproval,
        _ => MacosServiceRegistration::NotRegistered,
    }
}

/// Registers the bundled service with launchd (`SMAppService`), which loads it
/// once the user has allowed it; registering an enabled service that launchd
/// has not loaded loads it.
pub fn register_macos_service() -> Result<MacosServiceRegistration, String> {
    // SAFETY: registers the service from this app's bundle.
    if let Err(error) = unsafe { daemon().registerAndReturnError() } {
        let registration = macos_service_registration();
        // A registration awaiting approval reports an error too, and so may
        // one already in place (`kSMErrorAlreadyRegistered`).
        if registration == MacosServiceRegistration::NotRegistered {
            return Err(format!(
                "register the Egrio service: {}",
                error.localizedDescription()
            ));
        }
    }
    Ok(macos_service_registration())
}

/// Removes the `SMAppService` registration; launchd stops the service.
pub fn unregister_macos_service() -> Result<(), String> {
    // SAFETY: unregisters the service of this app's bundle.
    unsafe { daemon().unregisterAndReturnError() }.map_err(|error| {
        format!(
            "unregister the Egrio service: {}",
            error.localizedDescription()
        )
    })
}

/// Opens System Settings at Login Items, where the user allows the service.
pub fn open_login_items_settings() {
    // SAFETY: opens a System Settings pane.
    unsafe { SMAppService::openSystemSettingsLoginItems() };
}

/// Whether the service socket accepts connections now.
pub fn macos_service_serves() -> Result<(), String> {
    UnixStream::connect(MACOS_SERVICE_SOCKET)
        .map(drop)
        .map_err(|error| {
            format!("the Egrio service does not answer at {MACOS_SERVICE_SOCKET}: {error}")
        })
}

/// Whether the root LaunchDaemon plist is installed on disk and points to
/// [`MACOS_DAEMON_EXECUTABLE`].
pub fn macos_daemon_is_installed() -> bool {
    fs::read_to_string(MACOS_DAEMON_PLIST_PATH)
        .is_ok_and(|text| macos_daemon_plist_executable(&text) == Some(MACOS_DAEMON_EXECUTABLE))
}

/// Whether the installed LaunchDaemon executable at [`MACOS_DAEMON_EXECUTABLE`]
/// matches `bundled_service` byte for byte.
pub fn macos_daemon_executable_matches(bundled_service: &Path) -> Result<bool, String> {
    if !macos_daemon_is_installed() {
        return Ok(false);
    }
    let read = |path: &Path| {
        fs::read(path).map_err(|error| format!("failed to read {}: {error}", path.display()))
    };
    Ok(read(Path::new(MACOS_DAEMON_EXECUTABLE))? == read(bundled_service)?)
}

/// Installs or updates the root LaunchDaemon copy from `bundled_service` and
/// authorizes the current user UID.
pub fn bootstrap_macos_daemon_elevated(
    bundled_service: &Path,
) -> Result<MacosDaemonBootstrap, PrivilegedServiceElevationError> {
    let uid = caller_user_uid().to_string();
    match run_service_elevated(
        bundled_service,
        &[MACOS_SERVICE_INSTALL_COMMAND, "--allow-uid", &uid],
        "installing",
    ) {
        Ok(()) => Ok(MacosDaemonBootstrap::Started),
        Err(PrivilegedServiceElevationError::Failed(error))
            if error.contains(MACOS_DAEMON_BTM_DISABLED_MARKER) =>
        {
            Ok(MacosDaemonBootstrap::ApprovalRequired)
        }
        Err(error) => Err(error),
    }
}

/// Stops and removes the root LaunchDaemon installation.
pub fn uninstall_macos_daemon_elevated(
    bundled_service: &Path,
) -> Result<(), PrivilegedServiceElevationError> {
    run_service_elevated(
        bundled_service,
        &[MACOS_SERVICE_UNINSTALL_COMMAND],
        "removing",
    )
}

fn caller_user_uid() -> u32 {
    if process_is_root() {
        std::env::var("SUDO_UID")
            .ok()
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or(0)
    } else {
        macos_real_uid()
    }
}

/// Runs `bundled_service <arguments...>` as `root`. When the caller is already
/// `root` (e.g. headless CLI / test invocation under `sudo`), runs directly;
/// otherwise prompts the interactive administrator through `/usr/bin/osascript`
/// using static AppleScript and `quoted form of` (`argv`), preventing shell or
/// AppleScript injection.
fn run_service_elevated(
    bundled_service: &Path,
    arguments: &[&str],
    doing: &str,
) -> Result<(), PrivilegedServiceElevationError> {
    let service_str = bundled_service.to_str().ok_or_else(|| {
        PrivilegedServiceElevationError::Failed(
            "service executable path is not valid UTF-8".to_string(),
        )
    })?;
    let command_label = arguments.first().copied().unwrap_or("command");
    let output = if process_is_root() {
        Command::new(bundled_service).args(arguments).output()
    } else {
        let mut command = Command::new("/usr/bin/osascript");
        command.args([
            "-e",
            "on run argv",
            "-e",
            "set cmd to quoted form of item 1 of argv",
            "-e",
            "repeat with i from 2 to count of argv",
            "-e",
            "set cmd to cmd & \" \" & (quoted form of item i of argv)",
            "-e",
            "end repeat",
            "-e",
            "do shell script cmd with administrator privileges",
            "-e",
            "end run",
            "--",
            service_str,
        ]);
        command.args(arguments);
        command.output()
    }
    .map_err(|error| {
        PrivilegedServiceElevationError::Failed(format!(
            "failed to launch elevated egrio-service {command_label}: {error}"
        ))
    })?;

    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let detail = if !stderr.is_empty() { stderr } else { stdout };
    // AppleScript `userCanceledErr` (-128) when the user dismisses the prompt.
    if detail.contains("(-128)") {
        return Err(PrivilegedServiceElevationError::Cancelled);
    }
    if detail.is_empty() {
        return Err(PrivilegedServiceElevationError::Failed(format!(
            "{doing} the Egrio service failed ({})",
            output.status
        )));
    }
    Err(PrivilegedServiceElevationError::Failed(format!(
        "{doing} the Egrio service failed: {detail}"
    )))
}

fn process_is_root() -> bool {
    macos_effective_uid_is_root()
}

pub fn privileged_service_status() -> PrivilegedServiceStatus {
    let endpoint = Some(MACOS_SERVICE_SOCKET.to_string());
    let (state, detail) = match macos_service_registration() {
        MacosServiceRegistration::Enabled => match macos_service_serves() {
            Ok(()) => (PrivilegedServiceState::Running, None),
            Err(error) => (PrivilegedServiceState::Stopped, Some(error)),
        },
        MacosServiceRegistration::RequiresApproval => (
            PrivilegedServiceState::Stopped,
            Some("the user has not allowed the Egrio service in Login Items yet".into()),
        ),
        MacosServiceRegistration::NotRegistered => (PrivilegedServiceState::NotInstalled, None),
    };
    PrivilegedServiceStatus {
        state,
        endpoint,
        detail,
    }
}
