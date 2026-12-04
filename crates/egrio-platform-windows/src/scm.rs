//! Shared Win32 Service Control Manager (SCM) and wide-string helpers used
//! by `egrio-service` and `egrio-daemon`.

use std::mem::size_of;
use std::ptr::{null, null_mut};
use std::thread;
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_INSUFFICIENT_BUFFER, ERROR_SERVICE_ALREADY_RUNNING,
    ERROR_SERVICE_DOES_NOT_EXIST,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfigW, QueryServiceStatusEx,
    StartServiceW, QUERY_SERVICE_CONFIGW, SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING,
    SERVICE_STATUS_PROCESS, SERVICE_STOPPED, SERVICE_STOP_PENDING,
};

/// Owned Win32 `SC_HANDLE` that closes itself on `Drop`.
pub struct ServiceHandle(SC_HANDLE);

impl ServiceHandle {
    pub fn open_scm(desired_access: u32) -> Result<Self, String> {
        let handle = unsafe { OpenSCManagerW(null(), null(), desired_access) };
        if handle.is_null() {
            Err(format!(
                "failed to open Windows Service Control Manager: {}",
                last_os_error()
            ))
        } else {
            Ok(Self(handle))
        }
    }

    pub fn open_service(
        &self,
        service_name: &str,
        desired_access: u32,
    ) -> Result<Option<Self>, String> {
        let name = wide_null(service_name);
        let handle = unsafe { OpenServiceW(self.0, name.as_ptr(), desired_access) };
        if !handle.is_null() {
            return Ok(Some(Self(handle)));
        }
        let error = unsafe { GetLastError() };
        if error == ERROR_SERVICE_DOES_NOT_EXIST {
            Ok(None)
        } else {
            Err(format!(
                "failed to open Windows service '{service_name}': {}",
                os_error(error)
            ))
        }
    }

    /// Takes ownership of a non-null `SC_HANDLE` returned by a Win32 API such
    /// as `CreateServiceW`.
    ///
    /// # Safety
    /// `handle` must be a valid open `SC_HANDLE` owned by the caller.
    pub unsafe fn from_raw(handle: SC_HANDLE) -> Self {
        Self(handle)
    }

    pub fn raw(&self) -> SC_HANDLE {
        self.0
    }
}

impl Drop for ServiceHandle {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

/// Queries `dwCurrentState` of `service_name` via `QueryServiceStatusEx`, or
/// returns `Ok(None)` when the service is not installed.
pub fn query_windows_service_state(service_name: &str) -> Result<Option<u32>, String> {
    let scm = ServiceHandle::open_scm(SC_MANAGER_CONNECT)?;
    let Some(service) = scm.open_service(service_name, SERVICE_QUERY_STATUS)? else {
        return Ok(None);
    };
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut bytes_needed = 0_u32;
    let ok = unsafe {
        QueryServiceStatusEx(
            service.raw(),
            SC_STATUS_PROCESS_INFO,
            (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut bytes_needed,
        )
    };
    if ok == 0 {
        Err(format!(
            "failed to query Windows service '{service_name}' status: {}",
            last_os_error()
        ))
    } else {
        Ok(Some(status.dwCurrentState))
    }
}

/// Starts `service_name` via `StartServiceW` (if not already running) and polls
/// every 200 ms up to `max_attempts` until `SERVICE_RUNNING`.
pub fn start_windows_service(service_name: &str, max_attempts: usize) -> Result<(), String> {
    if matches!(
        query_windows_service_state(service_name),
        Ok(Some(SERVICE_RUNNING))
    ) {
        return Ok(());
    }

    let scm = ServiceHandle::open_scm(SC_MANAGER_CONNECT)?;
    let service = scm
        .open_service(service_name, SERVICE_QUERY_STATUS | SERVICE_START)?
        .ok_or_else(|| format!("Windows service '{service_name}' is not installed"))?;
    let ok = unsafe { StartServiceW(service.raw(), 0, null()) };
    if ok == 0 {
        let error = unsafe { GetLastError() };
        if error != ERROR_SERVICE_ALREADY_RUNNING {
            return Err(format!(
                "failed to start Windows service '{service_name}': {}",
                os_error(error)
            ));
        }
    }

    for _ in 0..max_attempts {
        match query_windows_service_state(service_name)? {
            Some(SERVICE_RUNNING) => return Ok(()),
            Some(SERVICE_START_PENDING) | Some(SERVICE_STOP_PENDING) => {
                thread::sleep(Duration::from_millis(200));
            }
            Some(SERVICE_STOPPED) => {
                return Err(format!(
                    "Windows service '{service_name}' stopped while waiting for startup"
                ));
            }
            None => return Err(format!("Windows service '{service_name}' is not installed")),
            Some(state) => {
                return Err(format!(
                    "Windows service '{service_name}' entered state {state} while waiting for startup"
                ));
            }
        }
    }

    Err(format!(
        "timed out waiting for Windows service '{service_name}' to start"
    ))
}

/// Reads an installed service's registered `lpBinaryPathName` through the
/// two-call `QueryServiceConfigW` size probe; returns `Ok(None)` when empty.
pub fn query_windows_service_binary_path(
    service: &ServiceHandle,
) -> Result<Option<String>, String> {
    let mut needed = 0u32;
    let probe = unsafe { QueryServiceConfigW(service.raw(), null_mut(), 0, &mut needed) };
    if probe == 0 {
        let error = unsafe { GetLastError() };
        if error != ERROR_INSUFFICIENT_BUFFER {
            return Err(format!(
                "failed to read Windows service configuration: {}",
                os_error(error)
            ));
        }
    }
    if needed == 0 {
        return Ok(None);
    }
    // Over-align to `u64` because `QUERY_SERVICE_CONFIGW` holds pointers.
    let mut buffer = vec![0u64; (needed as usize).div_ceil(size_of::<u64>())];
    let config = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    let ok = unsafe { QueryServiceConfigW(service.raw(), config, needed, &mut needed) };
    if ok == 0 {
        return Err(format!(
            "failed to read Windows service configuration: {}",
            last_os_error()
        ));
    }
    let binary_path = unsafe { (*config).lpBinaryPathName };
    if binary_path.is_null() {
        return Ok(None);
    }
    Ok(Some(unsafe { wide_ptr_to_string(binary_path) }))
}

pub fn wide_null(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Reads a NUL-terminated UTF-16 string from `pointer` into an owned `String`
/// (lossy on invalid UTF-16). Returns an empty string when `pointer` is null.
///
/// # Safety
/// When non-null, `pointer` must point to a valid NUL-terminated `u16` buffer.
pub unsafe fn wide_ptr_to_string(pointer: *const u16) -> String {
    if pointer.is_null() {
        return String::new();
    }
    let mut length = 0usize;
    while *pointer.add(length) != 0 {
        length += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(pointer, length))
}

fn last_os_error() -> String {
    os_error(unsafe { GetLastError() })
}

fn os_error(error: u32) -> String {
    std::io::Error::from_raw_os_error(error as i32).to_string()
}
