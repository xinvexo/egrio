use std::mem::size_of;
use std::path::{Path, PathBuf};

use egrio_platform_windows::{
    query_windows_service_binary_path, query_windows_service_state, start_windows_service,
    wide_null, windows_service_name, windows_service_program, ServiceHandle,
    WINDOWS_SERVICE_BOOTSTRAP_COMMAND, WINDOWS_SERVICE_UNINSTALL_COMMAND,
};
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::System::Services::{
    SC_MANAGER_CONNECT, SERVICE_CONTINUE_PENDING, SERVICE_PAUSED, SERVICE_PAUSE_PENDING,
    SERVICE_QUERY_CONFIG, SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING, SERVICE_STOP,
    SERVICE_STOPPED, SERVICE_STOP_PENDING,
};

use super::{PrivilegedServiceElevationError, PrivilegedServiceState, PrivilegedServiceStatus};

const SERVICE_START_WAIT_ATTEMPTS: usize = 25;

pub fn privileged_service_status() -> PrivilegedServiceStatus {
    let service_name = windows_service_name();
    match query_windows_service_state(&service_name) {
        Ok(Some(current_state)) => status_from_service_state(&service_name, current_state),
        Ok(None) => PrivilegedServiceStatus {
            state: PrivilegedServiceState::NotInstalled,
            endpoint: Some(service_endpoint(&service_name)),
            detail: Some(format!("Windows service '{service_name}' is not installed")),
        },
        Err(error) => PrivilegedServiceStatus {
            state: PrivilegedServiceState::Unhealthy,
            endpoint: Some(service_endpoint(&service_name)),
            detail: Some(error),
        },
    }
}

fn service_endpoint(service_name: &str) -> String {
    format!("windows-service:{service_name}")
}

/// Starts the installed service and waits until it runs.
pub fn start_privileged_service() -> Result<(), String> {
    start_windows_service(&windows_service_name(), SERVICE_START_WAIT_ATTEMPTS)
}

/// Whether the current (possibly non-elevated) process can start and stop
/// the installed service, which the elevated install grants the interactive
/// user. `false` too when the service is not installed or the SCM cannot be
/// opened.
pub fn current_process_can_control_service() -> bool {
    let Ok(scm) = ServiceHandle::open_scm(SC_MANAGER_CONNECT) else {
        return false;
    };
    matches!(
        scm.open_service(&windows_service_name(), SERVICE_START | SERVICE_STOP),
        Ok(Some(_))
    )
}

/// The executable the installed service is registered to run; `None` when
/// it is not installed or its registration cannot be read. The service admits
/// only clients from its own directory, so a host compares this with the copy
/// beside itself.
pub fn privileged_service_executable() -> Option<PathBuf> {
    let scm = ServiceHandle::open_scm(SC_MANAGER_CONNECT).ok()?;
    let service = scm
        .open_service(&windows_service_name(), SERVICE_QUERY_CONFIG)
        .ok()??;
    windows_service_program(&query_windows_service_binary_path(&service).ok()??)
}

fn status_from_service_state(service_name: &str, current_state: u32) -> PrivilegedServiceStatus {
    let (state, detail) = match current_state {
        SERVICE_RUNNING => (PrivilegedServiceState::Running, None),
        SERVICE_STOPPED => (PrivilegedServiceState::Stopped, Some("is stopped".into())),
        SERVICE_START_PENDING => (PrivilegedServiceState::Stopped, Some("is starting".into())),
        SERVICE_STOP_PENDING => (
            PrivilegedServiceState::Unhealthy,
            Some("is stopping".into()),
        ),
        SERVICE_PAUSED => (PrivilegedServiceState::Unhealthy, Some("is paused".into())),
        SERVICE_PAUSE_PENDING | SERVICE_CONTINUE_PENDING => (
            PrivilegedServiceState::Unhealthy,
            Some(format!("is transitioning state {current_state}")),
        ),
        _ => (
            PrivilegedServiceState::Unhealthy,
            Some(format!("reported unknown state {current_state}")),
        ),
    };
    PrivilegedServiceStatus {
        state,
        endpoint: Some(service_endpoint(service_name)),
        detail: detail.map(|detail: String| format!("Windows service '{service_name}' {detail}")),
    }
}

/// Installs or re-points, then starts, the service through one elevated
/// `egrio-service bootstrap-windows-service` process.
pub fn bootstrap_privileged_service_elevated(
    service_executable_path: &Path,
) -> Result<(), PrivilegedServiceElevationError> {
    match run_service_elevated(service_executable_path, WINDOWS_SERVICE_BOOTSTRAP_COMMAND)? {
        0 => Ok(()),
        exit_code => Err(PrivilegedServiceElevationError::Failed(format!(
            "elevated privileged service bootstrap exited with code {exit_code}"
        ))),
    }
}

/// Stops the service and removes its registration through one elevated
/// `egrio-service uninstall-windows-service` process. The command removes an
/// Egrio registration wherever it points, so a host first reads that it
/// runs the copy beside itself.
pub fn uninstall_privileged_service_elevated(
    service_executable_path: &Path,
) -> Result<(), PrivilegedServiceElevationError> {
    match run_service_elevated(service_executable_path, WINDOWS_SERVICE_UNINSTALL_COMMAND)? {
        0 => Ok(()),
        exit_code => Err(PrivilegedServiceElevationError::Failed(format!(
            "elevated privileged service removal exited with code {exit_code}"
        ))),
    }
}

/// Runs one `egrio-service` command elevated and waits for its exit code:
/// the user sees a single UAC prompt and the desktop app never runs
/// elevated.
fn run_service_elevated(
    service_executable_path: &Path,
    command: &str,
) -> Result<u32, PrivilegedServiceElevationError> {
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, WaitForSingleObject, INFINITE,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let executable = service_executable_path.to_str().ok_or_else(|| {
        PrivilegedServiceElevationError::Failed(
            "service executable path is not valid UTF-8".to_string(),
        )
    })?;
    let verb = wide_null("runas");
    let file = wide_null(executable);
    let parameters = wide_null(command);

    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = parameters.as_ptr();
    // SW_HIDE keeps the elevated console helper from flashing a window.
    info.nShow = SW_HIDE as i32;

    let launched = unsafe { ShellExecuteExW(&mut info) };
    if launched == 0 {
        let error = unsafe { GetLastError() };
        // ERROR_CANCELLED (1223) is the user declining the UAC prompt.
        if error == 1223 {
            return Err(PrivilegedServiceElevationError::Cancelled);
        }
        return Err(PrivilegedServiceElevationError::Failed(format!(
            "failed to launch elevated egrio-service {command}: {}",
            os_error_message(error)
        )));
    }

    if info.hProcess.is_null() {
        return Err(PrivilegedServiceElevationError::Failed(format!(
            "elevated egrio-service {command} did not return a process handle"
        )));
    }

    unsafe {
        let wait = WaitForSingleObject(info.hProcess, INFINITE);
        let mut code = 0u32;
        let read_code = GetExitCodeProcess(info.hProcess, &mut code);
        CloseHandle(info.hProcess);
        if wait != WAIT_OBJECT_0 {
            return Err(PrivilegedServiceElevationError::Failed(format!(
                "failed to wait for elevated egrio-service {command}"
            )));
        }
        if read_code == 0 {
            return Err(PrivilegedServiceElevationError::Failed(format!(
                "failed to read the exit code of elevated egrio-service {command}"
            )));
        }
        Ok(code)
    }
}

fn os_error_message(error: u32) -> String {
    std::io::Error::from_raw_os_error(error as i32).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_running_service_is_ready() {
        let status = status_from_service_state("EgrioService", SERVICE_RUNNING);

        assert!(status.running());
        assert_eq!(
            status.endpoint.as_deref(),
            Some("windows-service:EgrioService")
        );
        assert!(status.detail.is_none());
    }

    #[test]
    fn a_stopped_service_says_so() {
        let status = status_from_service_state("EgrioService", SERVICE_STOPPED);

        assert_eq!(status.state, PrivilegedServiceState::Stopped);
        assert_eq!(
            status.detail.as_deref(),
            Some("Windows service 'EgrioService' is stopped")
        );
    }

    #[test]
    fn an_unknown_state_is_unhealthy() {
        let status = status_from_service_state("EgrioService", 999);

        assert_eq!(status.state, PrivilegedServiceState::Unhealthy);
        assert!(status
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("unknown state 999")));
    }
}
