//! Headless controls for the macOS service registration. They must run
//! inside `Egrio.app`: team-signed builds register the bundled service via
//! `SMAppService`, while ad-hoc builds install or remove the root-owned
//! LaunchDaemon copy using the sibling `egrio-service`.

use std::path::PathBuf;

use egrio_sdk::privileged_service::{
    bootstrap_macos_daemon_elevated, macos_daemon_executable_matches, macos_service_registration,
    macos_uses_sm_app_service, privileged_service_status, register_macos_service,
    uninstall_macos_daemon_elevated, unregister_macos_service,
};

fn bundled_service() -> Result<PathBuf, String> {
    let sibling = std::env::current_exe()
        .map_err(|error| format!("failed to locate current executable: {error}"))?
        .parent()
        .ok_or_else(|| "current executable has no parent directory".to_string())?
        .join("egrio-service");
    sibling
        .is_file()
        .then_some(sibling)
        .ok_or_else(|| "egrio-service is missing beside Egrio".into())
}

/// Runs a one-shot macOS service registration command selected by the
/// `EGRIO_MACOS_SERVICE` environment variable (`status`, `register` or
/// `unregister`), prints the resulting state as JSON, and returns `true` so
/// the caller skips launching the GUI. Returns `false` when the variable is
/// unset.
pub fn run_from_environment() -> bool {
    let action = match std::env::var("EGRIO_MACOS_SERVICE") {
        Ok(action) => action,
        Err(_) => return false,
    };
    let sm_app_service = macos_uses_sm_app_service();
    let result = match (sm_app_service, action.as_str()) {
        (_, "status") => Ok(()),
        (true, "register") => register_macos_service().map(drop),
        (true, "unregister") => unregister_macos_service(),
        (false, "register") => bundled_service().and_then(|service| {
            bootstrap_macos_daemon_elevated(&service)
                .map(drop)
                .map_err(|error| error.to_string())
        }),
        (false, "unregister") => bundled_service().and_then(|service| {
            uninstall_macos_daemon_elevated(&service).map_err(|error| error.to_string())
        }),
        (_, other) => {
            eprintln!("EGRIO_MACOS_SERVICE must be status|register|unregister, got '{other}'");
            std::process::exit(2);
        }
    };
    let binary_matches = if sm_app_service {
        None
    } else {
        Some(
            bundled_service()
                .and_then(|service| macos_daemon_executable_matches(&service))
                .unwrap_or(false),
        )
    };
    let report = serde_json::json!({
        "action": action,
        "mode": if sm_app_service { "sm-app-service" } else { "launch-daemon" },
        "binary_matches": binary_matches,
        "error": result.err(),
        "registration": macos_service_registration(),
        "status": privileged_service_status(),
    });
    match serde_json::to_string_pretty(&report) {
        Ok(json) => println!("{json}"),
        Err(error) => {
            eprintln!("failed to encode the service report: {error}");
            std::process::exit(1);
        }
    }
    true
}
