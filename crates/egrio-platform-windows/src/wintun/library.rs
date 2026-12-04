//! `wintun.dll` and the adapter in it: loading the library from beside the
//! service, and telling an adapter that is absent from one that could not
//! be opened.

use libloading::os::windows::{
    Library as WindowsLibrary, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
};

use super::*;

pub(super) fn load_wintun(config: &WindowsWintunConfig) -> Result<wintun::Wintun, String> {
    static CACHE: std::sync::Mutex<Option<BTreeMap<PathBuf, wintun::Wintun>>> =
        std::sync::Mutex::new(None);
    let path = resolve_wintun_dll_path(config)?;
    {
        let guard = CACHE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(loaded) = guard.as_ref().and_then(|map| map.get(&path)) {
            return Ok(loaded.clone());
        }
    }
    let library = unsafe {
        WindowsLibrary::load_with_flags(
            &path,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    }
    .map_err(|error| format!("failed to load '{}': {error}", path.display()))?;
    let loaded = unsafe {
        wintun::load_from_library(libloading::Library::from(library))
            .map_err(|error| error.to_string())
    }?;
    CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get_or_insert_with(BTreeMap::new)
        .insert(path, loaded.clone());
    Ok(loaded)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WintunAdapterOpenErrorKind {
    NotFound,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WintunWrapperOpenErrorKind {
    NativeOpenFailed,
    Uncertain,
}

pub(super) const WINTUN_WRAPPER_NATIVE_OPEN_FAILED: &str = "WintunOpenAdapter failed";

pub(super) fn classify_wintun_wrapper_open_error(
    error: &wintun::Error,
) -> WintunWrapperOpenErrorKind {
    match error {
        wintun::Error::String(message) if message == WINTUN_WRAPPER_NATIVE_OPEN_FAILED => {
            WintunWrapperOpenErrorKind::NativeOpenFailed
        }
        _ => WintunWrapperOpenErrorKind::Uncertain,
    }
}

pub(super) fn classify_wintun_adapter_open_error(last_error: u32) -> WintunAdapterOpenErrorKind {
    if last_error == ERROR_NOT_FOUND {
        WintunAdapterOpenErrorKind::NotFound
    } else {
        WintunAdapterOpenErrorKind::Failed
    }
}

fn probe_wintun_adapter_presence(
    wintun: &wintun::Wintun,
    adapter_name: &str,
) -> Result<bool, String> {
    let adapter_name_wide = adapter_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let adapter = unsafe { (wintun.WintunOpenAdapter)(adapter_name_wide.as_ptr()) };
    if adapter.is_null() {
        let last_error = unsafe { GetLastError() };
        return match classify_wintun_adapter_open_error(last_error) {
            WintunAdapterOpenErrorKind::NotFound => Ok(false),
            WintunAdapterOpenErrorKind::Failed => Err(format!(
                "failed to probe Wintun adapter '{adapter_name}': GetLastError={last_error} ({})",
                std::io::Error::from_raw_os_error(last_error as i32)
            )),
        };
    }

    unsafe { (wintun.WintunCloseAdapter)(adapter) };
    Ok(true)
}

pub(super) fn open_wintun_adapter_if_present(
    wintun: &wintun::Wintun,
    adapter_name: &str,
) -> Result<Option<Arc<wintun::Adapter>>, String> {
    match wintun::Adapter::open(wintun, adapter_name) {
        Ok(adapter) => Ok(Some(adapter)),
        Err(error) => match classify_wintun_wrapper_open_error(&error) {
            WintunWrapperOpenErrorKind::NativeOpenFailed => {
                match probe_wintun_adapter_presence(wintun, adapter_name) {
                    Ok(false) => Ok(None),
                    Ok(true) => Err(format!(
                        "Wintun adapter '{adapter_name}' was present during native confirmation but the Rust wrapper could not open it: {error}"
                    )),
                    Err(probe_error) => Err(format!(
                        "failed to open Wintun adapter '{adapter_name}' through the Rust wrapper: {error}; native confirmation also failed: {probe_error}"
                    )),
                }
            }
            WintunWrapperOpenErrorKind::Uncertain => Err(format!(
                "failed to open Wintun adapter '{adapter_name}' through the Rust wrapper without its native-open failure sentinel; refusing to reopen it or treat it as absent: {error}"
            )),
        },
    }
}

/// Resolves the fully qualified `wintun.dll` path to load: an explicit absolute
/// `dll_path` (`EGRIO_WINTUN_DLL`), else the copy shipped beside the current
/// executable. Relative or bare names are never used so `LoadLibraryExW` can
/// restrict dependency resolution to the DLL's own directory and `System32`.
pub(super) fn resolve_wintun_dll_path(config: &WindowsWintunConfig) -> Result<PathBuf, String> {
    if let Some(path) = &config.dll_path {
        let candidate = PathBuf::from(path);
        if !candidate.is_absolute() {
            return Err(format!(
                "configured Wintun DLL path '{}' must be an absolute path",
                candidate.display()
            ));
        }
        return Ok(candidate);
    }
    wintun_dll_beside_current_exe().ok_or_else(|| {
        "failed to resolve the directory of the current executable for wintun.dll".into()
    })
}

/// The `wintun.dll` path next to the current executable, when the executable
/// path resolves.
pub(super) fn wintun_dll_beside_current_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(exe.parent()?.join("wintun.dll"))
}
