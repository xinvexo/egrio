//! The main window's and the editor window's size, and whether the main
//! window was maximized, saved when a window closes and used when it opens
//! again (`window-state.json` in the app data directory). Wayland does not
//! tell an app where its windows are, so no position is kept.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowSize {
    pub width: i32,
    pub height: i32,
    #[serde(default)]
    pub maximized: bool,
}

/// A size the window can open at: never below the least it takes.
fn usable(size: WindowSize) -> Option<WindowSize> {
    (size.width > 0 && size.height > 0).then_some(size)
}

pub fn main() -> Option<WindowSize> {
    crate::window_state::load_main().and_then(usable)
}

pub fn editor() -> Option<WindowSize> {
    crate::window_state::load_editor().and_then(usable)
}

pub fn save_main(size: WindowSize) {
    crate::window_state::save_main(size);
}

pub fn save_editor(size: WindowSize) {
    crate::window_state::save_editor(size);
}
