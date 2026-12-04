//! The one-time environment TUN mode needs before it can start: the
//! privileged service on Windows, the launchd service on macOS, the root
//! helper on Linux. Checking it never opens a TUN device; the platform capture
//! does that when TUN starts. The user installs it and may remove it again.

use crate::user_error::UserError;

/// Current installation and readiness state of TUN mode's environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunEnvironmentState {
    /// Not installed for this app.
    NotInstalled,
    /// Installed on the system, but not ready to serve this process right now
    /// (stopped, awaiting Login Items approval, speaking another protocol, or
    /// not yet authorized for this user): it can be repaired/updated or removed.
    NeedsSetup,
    /// Installed and ready to open a TUN session without asking the user.
    Ready,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunEnvironment {
    Ready,
    /// The OS parked the install until the user approves it; System
    /// Settings is open where they do.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    ApprovalRequired,
    Blocked {
        error: UserError,
    },
}

/// Checks installation and readiness without prompting. A macOS handshake can
/// hand an installed daemon its publisher-signed update.
pub async fn state() -> TunEnvironmentState {
    platform::state().await
}

/// Readies the environment, prompting the user where the platform requires
/// it: UAC for the Windows service install, allowing the macOS service in
/// Login Items or administrator credentials for the LaunchDaemon, polkit
/// consent for the Linux helper install.
pub async fn ensure() -> TunEnvironment {
    platform::ensure().await
}

/// Readies an already-installed environment during startup restore, teardown
/// or background session recovery without opening interactive elevation prompts
/// or system settings.
pub async fn ensure_for_recovery() -> TunEnvironment {
    platform::ensure_for_recovery().await
}

/// Removes the environment this app installed, asking where the install
/// did: UAC on Windows, administrator credentials for the ad-hoc LaunchDaemon
/// on macOS (none for `SMAppService`), polkit consent on Linux. TUN mode is
/// off when this runs: its session lives in the service.
pub async fn remove() -> Result<(), UserError> {
    platform::remove().await
}

/// The privileged service executable staged beside the app executable.
/// Nothing else names it: what this returns is installed and run elevated.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn bundled_service_executable(file_name: &str) -> Option<std::path::PathBuf> {
    let sibling = std::env::current_exe().ok()?.parent()?.join(file_name);
    sibling.is_file().then_some(sibling)
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn elevation_error(
    error: egrio_sdk::privileged_service::PrivilegedServiceElevationError,
) -> UserError {
    use egrio_sdk::privileged_service::PrivilegedServiceElevationError;
    match error {
        PrivilegedServiceElevationError::Cancelled => UserError::ElevationCancelled,
        PrivilegedServiceElevationError::NotAuthorized => UserError::ElevationNotAuthorized,
        PrivilegedServiceElevationError::PkexecMissing => UserError::PkexecMissing,
        PrivilegedServiceElevationError::ServiceDidNotStart => UserError::ServiceDidNotStart,
        PrivilegedServiceElevationError::Failed(message) => UserError::Message(message),
    }
}

#[cfg(windows)]
mod platform {
    use std::path::{Path, PathBuf};

    use egrio_sdk::privileged_service::{
        bootstrap_privileged_service_elevated, current_process_can_control_service,
        privileged_service_executable, privileged_service_status, start_privileged_service,
        uninstall_privileged_service_elevated,
    };

    use super::{TunEnvironment, TunEnvironmentState, UserError};

    pub(super) async fn state() -> TunEnvironmentState {
        crate::async_runtime::spawn_blocking(|| {
            let Ok(service) = bundled_service() else {
                return TunEnvironmentState::NotInstalled;
            };
            if !registered_here(&service) {
                return TunEnvironmentState::NotInstalled;
            }
            if privileged_service_status().running() {
                TunEnvironmentState::Ready
            } else {
                TunEnvironmentState::NeedsSetup
            }
        })
        .await
        .unwrap_or(TunEnvironmentState::NotInstalled)
    }

    pub(super) async fn ensure() -> TunEnvironment {
        crate::async_runtime::spawn_blocking(ensure_service)
            .await
            .unwrap_or_else(|error| TunEnvironment::Blocked {
                error: UserError::message(format!("TUN environment task failed: {error}")),
            })
    }

    pub(super) async fn ensure_for_recovery() -> TunEnvironment {
        crate::async_runtime::spawn_blocking(ensure_service_for_recovery)
            .await
            .unwrap_or_else(|error| TunEnvironment::Blocked {
                error: UserError::message(format!("TUN environment task failed: {error}")),
            })
    }

    fn ensure_service_for_recovery() -> TunEnvironment {
        let service = match bundled_service() {
            Ok(service) => service,
            Err(error) => return TunEnvironment::Blocked { error },
        };
        if service_serves(&service).is_ok() {
            return TunEnvironment::Ready;
        }
        if registered_here(&service) && current_process_can_control_service() {
            let _ = start_privileged_service();
        }
        match service_serves(&service) {
            Ok(()) => TunEnvironment::Ready,
            Err(error) => TunEnvironment::Blocked { error },
        }
    }

    fn ensure_service() -> TunEnvironment {
        let service = match bundled_service() {
            Ok(service) => service,
            Err(error) => return TunEnvironment::Blocked { error },
        };
        if service_serves(&service).is_ok() {
            return TunEnvironment::Ready;
        }
        // A stopped service already registered here starts without UAC.
        if registered_here(&service) && current_process_can_control_service() {
            let _ = start_privileged_service();
            if service_serves(&service).is_ok() {
                return TunEnvironment::Ready;
            }
        }
        // One UAC prompt installs or re-points, repairs and starts it.
        if let Err(error) = bootstrap_privileged_service_elevated(&service) {
            return TunEnvironment::Blocked {
                error: super::elevation_error(error),
            };
        }
        match service_serves(&service) {
            Ok(()) => TunEnvironment::Ready,
            Err(error) => TunEnvironment::Blocked { error },
        }
    }

    pub(super) async fn remove() -> Result<(), UserError> {
        crate::async_runtime::spawn_blocking(remove_service)
            .await
            .map_err(|error| UserError::message(format!("TUN environment task failed: {error}")))?
    }

    /// One UAC prompt stops the service and removes its registration. The
    /// service's command removes an Egrio registration wherever it points,
    /// and another copy's is not this app's to remove.
    fn remove_service() -> Result<(), UserError> {
        let service = bundled_service()?;
        if !registered_here(&service) {
            return Err(UserError::ServiceNotRegisteredFromThisApp);
        }
        uninstall_privileged_service_elevated(&service).map_err(super::elevation_error)
    }

    /// The service executable beside this app, with the driver it loads.
    fn bundled_service() -> Result<PathBuf, UserError> {
        let service = super::bundled_service_executable("egrio-service.exe")
            .ok_or_else(|| UserError::ServiceExecutableMissing("egrio-service.exe".into()))?;
        if !service.with_file_name("wintun.dll").is_file() {
            return Err(UserError::WintunMissing);
        }
        Ok(service)
    }

    /// The service admits only clients from its own directory, so TUN needs
    /// the installed service running this app's copy.
    fn service_serves(service: &Path) -> Result<(), UserError> {
        if !privileged_service_status().running() {
            return Err(UserError::ServiceNotRunning);
        }
        match privileged_service_executable() {
            Some(registered) if same_path(&registered, service) => Ok(()),
            Some(registered) => Err(UserError::message(format!(
                "the Egrio service runs {} instead of the copy beside this app",
                registered.display()
            ))),
            None => Err(UserError::message(
                "the Egrio service registration is unreadable",
            )),
        }
    }

    fn registered_here(service: &Path) -> bool {
        privileged_service_executable().is_some_and(|registered| same_path(&registered, service))
    }

    fn same_path(left: &Path, right: &Path) -> bool {
        left.as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&right.as_os_str().to_string_lossy())
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use std::path::PathBuf;
    use std::time::Duration;

    use egrio_sdk::privileged_service::{
        bootstrap_macos_daemon_elevated, macos_daemon_executable_matches,
        macos_daemon_is_installed, macos_daemon_job_is_loaded, macos_service_registration,
        macos_service_serves, macos_uses_sm_app_service, open_login_items_settings,
        register_macos_service, uninstall_macos_daemon_elevated, unregister_macos_service,
        MacosDaemonBootstrap, MacosServiceRegistration,
    };
    use egrio_sdk::MacosServiceHello;

    use super::{TunEnvironment, TunEnvironmentState, UserError};

    /// How long a just-allowed service, or the copy replacing an older one,
    /// may take to answer: launchd spawns it at most every two seconds.
    const START_BUDGET: Duration = Duration::from_secs(8);
    /// Grace window for `launchd` (`KeepAlive`, `ThrottleInterval = 2`) to
    /// respawn an already-installed LaunchDaemon before asking for elevation.
    const RESTART_BUDGET: Duration = Duration::from_secs(3);

    /// How long launchd may take to stop an unregistered service.
    const STOP_BUDGET: Duration = Duration::from_secs(8);

    pub(super) async fn state() -> TunEnvironmentState {
        let team_signed = macos_uses_sm_app_service();
        // Keep installation ownership on its own track. A compatible ad-hoc
        // daemon can answer while the team-signed app still needs registration.
        if team_signed {
            match registration().await {
                MacosServiceRegistration::NotRegistered => {
                    return if crate::async_runtime::spawn_blocking(macos_daemon_is_installed)
                        .await
                        .unwrap_or(false)
                    {
                        TunEnvironmentState::NeedsSetup
                    } else {
                        TunEnvironmentState::NotInstalled
                    };
                }
                MacosServiceRegistration::RequiresApproval => {
                    return TunEnvironmentState::NeedsSetup
                }
                MacosServiceRegistration::Enabled => {}
            }
        } else if !crate::async_runtime::spawn_blocking(macos_daemon_is_installed)
            .await
            .unwrap_or(false)
        {
            return TunEnvironmentState::NotInstalled;
        }
        match egrio_sdk::macos_service_hello().await {
            Ok(()) => return TunEnvironmentState::Ready,
            Err(MacosServiceHello::Refused(_)) => return TunEnvironmentState::NeedsSetup,
            Err(_) => {}
        }
        let loaded = team_signed
            || crate::async_runtime::spawn_blocking(macos_daemon_job_is_loaded)
                .await
                .unwrap_or(false);
        if loaded && wait_for_hello(RESTART_BUDGET).await.is_ok() {
            TunEnvironmentState::Ready
        } else {
            TunEnvironmentState::NeedsSetup
        }
    }

    async fn registration() -> MacosServiceRegistration {
        crate::async_runtime::spawn_blocking(macos_service_registration)
            .await
            .unwrap_or(MacosServiceRegistration::NotRegistered)
    }

    pub(super) async fn ensure() -> TunEnvironment {
        if macos_uses_sm_app_service() {
            ensure_sm_app_service(true).await
        } else {
            ensure_launch_daemon(true).await
        }
    }

    pub(super) async fn ensure_for_recovery() -> TunEnvironment {
        if macos_uses_sm_app_service() {
            ensure_sm_app_service(false).await
        } else {
            ensure_launch_daemon(false).await
        }
    }

    /// Team-signed track (`SMAppService`): if an ad-hoc LaunchDaemon was left
    /// installed on the machine, remove it first so the shared launchd label
    /// is free.
    async fn ensure_sm_app_service(interactive: bool) -> TunEnvironment {
        if egrio_sdk::macos_service_hello().await.is_ok() {
            return TunEnvironment::Ready;
        }
        if !interactive {
            match registration().await {
                MacosServiceRegistration::Enabled => {}
                MacosServiceRegistration::RequiresApproval => {
                    return TunEnvironment::ApprovalRequired
                }
                MacosServiceRegistration::NotRegistered => {
                    return TunEnvironment::Blocked {
                        error: UserError::ServiceNotInstalled,
                    }
                }
            }
        } else if crate::async_runtime::spawn_blocking(macos_daemon_is_installed)
            .await
            .unwrap_or(false)
        {
            let cleaned = crate::async_runtime::spawn_blocking(|| {
                let service = bundled_service()?;
                uninstall_macos_daemon_elevated(&service).map_err(super::elevation_error)
            })
            .await
            .unwrap_or_else(|error| {
                Err(UserError::message(format!(
                    "TUN environment task failed: {error}"
                )))
            });
            if let Err(error) = cleaned {
                return TunEnvironment::Blocked { error };
            }
        }
        let registration = crate::async_runtime::spawn_blocking(|| {
            register_macos_service().map_err(UserError::message)
        })
        .await
        .unwrap_or_else(|error| {
            Err(UserError::message(format!(
                "TUN environment task failed: {error}"
            )))
        });
        match registration {
            Ok(MacosServiceRegistration::Enabled) => answering(START_BUDGET).await,
            Ok(MacosServiceRegistration::RequiresApproval) => {
                if interactive {
                    open_login_items_settings();
                }
                TunEnvironment::ApprovalRequired
            }
            Ok(_) => TunEnvironment::Blocked {
                error: UserError::ServiceRegistrationFailed,
            },
            Err(error) => TunEnvironment::Blocked { error },
        }
    }

    /// Ad-hoc track (`/Library/LaunchDaemons`): reuses an installed, compatible
    /// LaunchDaemon that authorizes this user, and elevates only when missing,
    /// disabled, speaking another protocol, or not yet authorized for this user.
    async fn ensure_launch_daemon(interactive: bool) -> TunEnvironment {
        match registration().await {
            MacosServiceRegistration::Enabled => {
                if !interactive {
                    return answering(START_BUDGET).await;
                }
                match wait_for_hello(RESTART_BUDGET).await {
                    Ok(()) => return TunEnvironment::Ready,
                    Err(MacosServiceHello::OtherProtocol(_)) => {
                        // The old process can still hold a tunnel after staging this helper.
                        let staged = crate::async_runtime::spawn_blocking(|| {
                            macos_daemon_executable_matches(
                                &bundled_service().map_err(|e| e.to_string())?,
                            )
                        })
                        .await
                        .is_ok_and(|result| matches!(result, Ok(true)));
                        if staged {
                            return TunEnvironment::Blocked {
                                error: UserError::ServiceRestartPending,
                            };
                        }
                    }
                    Err(_) => {}
                }
            }
            MacosServiceRegistration::RequiresApproval if !interactive => {
                return TunEnvironment::ApprovalRequired
            }
            MacosServiceRegistration::NotRegistered if !interactive => {
                return TunEnvironment::Blocked {
                    error: UserError::ServiceNotInstalled,
                }
            }
            _ => {}
        }
        let bootstrap = crate::async_runtime::spawn_blocking(|| {
            bootstrap_macos_daemon_elevated(&bundled_service()?).map_err(super::elevation_error)
        })
        .await
        .unwrap_or_else(|error| {
            Err(UserError::message(format!(
                "TUN environment task failed: {error}"
            )))
        });
        match bootstrap {
            Ok(MacosDaemonBootstrap::Started) => answering(START_BUDGET).await,
            Ok(MacosDaemonBootstrap::ApprovalRequired) => {
                open_login_items_settings();
                TunEnvironment::ApprovalRequired
            }
            Err(error) => TunEnvironment::Blocked { error },
        }
    }

    async fn answering(budget: Duration) -> TunEnvironment {
        match wait_for_hello(budget).await {
            Ok(()) => TunEnvironment::Ready,
            Err(
                MacosServiceHello::Refused(error)
                | MacosServiceHello::OtherProtocol(error)
                | MacosServiceHello::Unreachable(error),
            ) => TunEnvironment::Blocked {
                error: UserError::message(error),
            },
        }
    }

    async fn wait_for_hello(budget: Duration) -> Result<(), MacosServiceHello> {
        let deadline = tokio::time::Instant::now() + budget;
        loop {
            match egrio_sdk::macos_service_hello().await {
                Err(MacosServiceHello::Unreachable(_) | MacosServiceHello::OtherProtocol(_))
                    if tokio::time::Instant::now() < deadline =>
                {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                result => return result,
            }
        }
    }

    pub(super) async fn remove() -> Result<(), UserError> {
        if macos_uses_sm_app_service() {
            crate::async_runtime::spawn_blocking(|| {
                if macos_service_registration() != MacosServiceRegistration::NotRegistered {
                    unregister_macos_service().map_err(UserError::message)
                } else if macos_daemon_is_installed() {
                    let service = bundled_service()?;
                    uninstall_macos_daemon_elevated(&service).map_err(super::elevation_error)
                } else {
                    Err(UserError::ServiceNotInstalled)
                }
            })
            .await
            .map_err(|error| {
                UserError::message(format!("TUN environment task failed: {error}"))
            })??;
        } else {
            crate::async_runtime::spawn_blocking(|| {
                let service = bundled_service()?;
                if !macos_daemon_is_installed() {
                    return Err(UserError::ServiceNotInstalled);
                }
                uninstall_macos_daemon_elevated(&service).map_err(super::elevation_error)
            })
            .await
            .map_err(|error| {
                UserError::message(format!("TUN environment task failed: {error}"))
            })??;
        }
        let deadline = tokio::time::Instant::now() + STOP_BUDGET;
        while crate::async_runtime::spawn_blocking(|| macos_service_serves().is_ok())
            .await
            .unwrap_or(false)
        {
            if tokio::time::Instant::now() >= deadline {
                return Err(UserError::ServiceStillAnswers);
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        Ok(())
    }

    fn bundled_service() -> Result<PathBuf, UserError> {
        super::bundled_service_executable("egrio-service")
            .ok_or_else(|| UserError::ServiceExecutableMissing("egrio-service".into()))
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::path::PathBuf;

    use egrio_sdk::privileged_service::{
        await_privileged_service, bootstrap_privileged_service_elevated,
        privileged_service_installed_for_host, privileged_service_serves,
        uninstall_privileged_service_elevated,
    };

    use super::{TunEnvironment, TunEnvironmentState, UserError};

    pub(super) async fn state() -> TunEnvironmentState {
        crate::async_runtime::spawn_blocking(|| {
            let Ok(service) = bundled_service() else {
                return TunEnvironmentState::NotInstalled;
            };
            if privileged_service_serves(&service).is_ok() {
                TunEnvironmentState::Ready
            } else if privileged_service_installed_for_host(&service) {
                TunEnvironmentState::NeedsSetup
            } else {
                TunEnvironmentState::NotInstalled
            }
        })
        .await
        .unwrap_or(TunEnvironmentState::NotInstalled)
    }

    pub(super) async fn ensure() -> TunEnvironment {
        crate::async_runtime::spawn_blocking(ensure_service)
            .await
            .unwrap_or_else(|error| TunEnvironment::Blocked {
                error: UserError::message(format!("TUN environment task failed: {error}")),
            })
    }

    pub(super) async fn ensure_for_recovery() -> TunEnvironment {
        crate::async_runtime::spawn_blocking(ensure_service_for_recovery)
            .await
            .unwrap_or_else(|error| TunEnvironment::Blocked {
                error: UserError::message(format!("TUN environment task failed: {error}")),
            })
    }

    fn ensure_service_for_recovery() -> TunEnvironment {
        let service = match bundled_service() {
            Ok(service) => service,
            Err(error) => return TunEnvironment::Blocked { error },
        };
        match await_privileged_service(&service) {
            Ok(()) => TunEnvironment::Ready,
            Err(error) => TunEnvironment::Blocked {
                error: UserError::message(error),
            },
        }
    }

    fn ensure_service() -> TunEnvironment {
        let service = match bundled_service() {
            Ok(service) => service,
            Err(error) => return TunEnvironment::Blocked { error },
        };
        // systemd restarts a crashed helper on its own; consent is only for a
        // helper that is missing, outdated, not serving this user or stopped.
        if await_privileged_service(&service).is_ok() {
            return TunEnvironment::Ready;
        }
        // One polkit prompt installs or updates the helper for this user and
        // restarts it.
        if let Err(error) = bootstrap_privileged_service_elevated(&service) {
            return TunEnvironment::Blocked {
                error: super::elevation_error(error),
            };
        }
        match privileged_service_serves(&service) {
            Ok(()) => TunEnvironment::Ready,
            Err(error) => TunEnvironment::Blocked {
                error: UserError::message(error),
            },
        }
    }

    pub(super) async fn remove() -> Result<(), UserError> {
        crate::async_runtime::spawn_blocking(remove_service)
            .await
            .map_err(|error| UserError::message(format!("TUN environment task failed: {error}")))?
    }

    /// One polkit prompt stops the helper and removes what it keeps. An
    /// installation owned by another package is not this app's to remove.
    fn remove_service() -> Result<(), UserError> {
        let service = bundled_service()?;
        if !privileged_service_installed_for_host(&service) {
            return Err(UserError::ServiceNotRegisteredFromThisApp);
        }
        uninstall_privileged_service_elevated(&service).map_err(super::elevation_error)
    }

    fn bundled_service() -> Result<PathBuf, UserError> {
        super::bundled_service_executable("egrio-service")
            .ok_or_else(|| UserError::ServiceExecutableMissing("egrio-service".into()))
    }
}
