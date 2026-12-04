//! Where the main window and the editor window were, saved when a window
//! closes or the app quits and used when it opens again (`window-state.json`
//! in the app data directory): a window's restored bounds and whether it was
//! maximized, read and set through its placement (`GetWindowPlacement`,
//! `SetWindowPlacement`, which moves a window that would lie off every
//! display back onto one). The bounds are workspace coordinates in device
//! pixels, as the placement keeps them.

use serde::{Deserialize, Serialize};

use super::bindings::{
    GetWindowPlacement, SetWindowPlacement, Window, HWND, RECT, SW_HIDE, SW_SHOWMAXIMIZED,
    SW_SHOWMINIMIZED, WINDOWPLACEMENT, WPF_RESTORETOMAXIMIZED,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Placement {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
    #[serde(default)]
    pub maximized: bool,
}

impl Placement {
    pub fn width(&self) -> i32 {
        self.right - self.left
    }

    pub fn height(&self) -> i32 {
        self.bottom - self.top
    }
}

/// Logical size of the editor window in device-independent pixels, and whether
/// it was maximized, so reopening over a monitor at another DPI scale preserves
/// the intended restored size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditorSize {
    pub width: i32,
    pub height: i32,
    #[serde(default)]
    pub maximized: bool,
}

/// The main window's last place, if it had one with a size.
pub fn saved_main() -> Option<Placement> {
    crate::window_state::load_main()
        .filter(|placement: &Placement| placement.width() > 0 && placement.height() > 0)
}

/// The editor window's last logical size in DIPs.
pub fn saved_editor() -> Option<EditorSize> {
    crate::window_state::load_editor::<EditorSize>()
        .filter(|size| size.width > 0 && size.height > 0)
}

/// Saves where the main `window` is now.
pub fn remember_main(window: &Window) {
    if let Some(placement) = super::hwnd::handle(window).ok().and_then(placement) {
        crate::window_state::save_main(placement);
    }
}

/// Saves the editor window's current normal size in device-independent pixels,
/// together with whether it is maximized.
pub fn remember_editor(window: &Window) {
    let Ok(hwnd) = super::hwnd::handle(window) else {
        return;
    };
    let Some(bounds) = placement(hwnd) else {
        return;
    };
    let scale = super::hwnd::scale(window).unwrap_or(1.0).max(0.25);
    let width = (f64::from(bounds.width()) / scale).round() as i32;
    let height = (f64::from(bounds.height()) / scale).round() as i32;
    if width > 0 && height > 0 {
        crate::window_state::save_editor(EditorSize {
            width,
            height,
            maximized: bounds.maximized,
        });
    }
}

fn placement(hwnd: HWND) -> Option<Placement> {
    let mut placement = WINDOWPLACEMENT {
        length: std::mem::size_of::<WINDOWPLACEMENT>() as u32,
        ..Default::default()
    };
    // SAFETY: a window of this process and a placement of the given length.
    if !unsafe { GetWindowPlacement(hwnd, &mut placement) }.as_bool() {
        return None;
    }
    let bounds = placement.rcNormalPosition;
    // A minimized window remembers whether it comes back maximized.
    let maximized = placement.showCmd == SW_SHOWMAXIMIZED as u32
        || (placement.showCmd == SW_SHOWMINIMIZED as u32
            && placement.flags & WPF_RESTORETOMAXIMIZED as u32 != 0);
    Some(Placement {
        left: bounds.left,
        top: bounds.top,
        right: bounds.right,
        bottom: bounds.bottom,
        maximized,
    })
}

/// Puts the hidden `window` back where `placement` says, on a display; the
/// window shows when it is activated, and maximizes then if it was.
pub fn restore(window: &Window, placement: Placement) {
    let Ok(hwnd) = super::hwnd::handle(window) else {
        return;
    };
    let placement = WINDOWPLACEMENT {
        length: std::mem::size_of::<WINDOWPLACEMENT>() as u32,
        showCmd: SW_HIDE as u32,
        rcNormalPosition: RECT {
            left: placement.left,
            top: placement.top,
            right: placement.right,
            bottom: placement.bottom,
        },
        ..Default::default()
    };
    // SAFETY: a window of this process and a filled placement.
    if !unsafe { SetWindowPlacement(hwnd, &placement) }.as_bool() {
        log::warn!(
            "couldn't put the window back: {}",
            std::io::Error::last_os_error()
        );
    }
}
