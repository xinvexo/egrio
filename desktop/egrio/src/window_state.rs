//! Persisting the main window's and the editor window's geometry in
//! `window-state.json` under the application data directory. Each platform
//! chooses the per-window record it saves (Win32 `WINDOWPLACEMENT` bounds for
//! the main window and DIP size for the editor on Windows, logical size and
//! maximized flag on Linux). The two slots are stored as independent JSON
//! values so differing types or schema changes in one never clobber the other.

use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

const FILE: &str = "window-state.json";

#[derive(Debug, Default, Serialize, Deserialize)]
struct Saved {
    main: Option<serde_json::Value>,
    editor: Option<serde_json::Value>,
}

fn path() -> Option<PathBuf> {
    egrio_desktop::app_paths::app_data_dir()
        .ok()
        .map(|directory| directory.join(FILE))
}

fn load_at(path: &Path) -> Saved {
    std::fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn store_at(path: &Path, change: impl FnOnce(&mut Saved)) {
    let mut saved = load_at(path);
    change(&mut saved);
    let written = serde_json::to_vec_pretty(&saved)
        .map_err(|error| error.to_string())
        .and_then(|bytes| {
            // A new data directory exists only once something is saved in it.
            if let Some(directory) = path.parent() {
                std::fs::create_dir_all(directory).map_err(|error| error.to_string())?;
            }
            std::fs::write(path, bytes).map_err(|error| error.to_string())
        });
    if let Err(error) = written {
        log::warn!("couldn't remember the window state: {error}");
    }
}

pub(crate) fn load_main<T: DeserializeOwned>() -> Option<T> {
    path()
        .and_then(|path| load_at(&path).main)
        .and_then(|value| serde_json::from_value(value).ok())
}

pub(crate) fn load_editor<T: DeserializeOwned>() -> Option<T> {
    path()
        .and_then(|path| load_at(&path).editor)
        .and_then(|value| serde_json::from_value(value).ok())
}

pub(crate) fn save_main<T: Serialize>(state: T) {
    let Some(path) = path() else { return };
    store_at(&path, |saved| saved.main = serde_json::to_value(state).ok());
}

pub(crate) fn save_editor<T: Serialize>(state: T) {
    let Some(path) = path() else { return };
    store_at(&path, |saved| {
        saved.editor = serde_json::to_value(state).ok()
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct MainPlacement {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
        maximized: bool,
    }

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct EditorLogical {
        width: i32,
        height: i32,
        #[serde(default)]
        maximized: bool,
    }

    #[test]
    fn independent_main_and_editor_schemas_do_not_clobber_each_other() {
        let dir = std::env::temp_dir().join(format!(
            "egrio-window-state-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let file = dir.join(FILE);
        let main = MainPlacement {
            left: 100,
            top: 120,
            right: 1220,
            bottom: 840,
            maximized: true,
        };
        let editor = EditorLogical {
            width: 820,
            height: 640,
            maximized: false,
        };

        store_at(&file, |saved| saved.main = serde_json::to_value(&main).ok());
        store_at(&file, |saved| {
            saved.editor = serde_json::to_value(&editor).ok()
        });

        let loaded = load_at(&file);
        assert_eq!(
            loaded.main.and_then(|v| serde_json::from_value(v).ok()),
            Some(main)
        );
        assert_eq!(
            loaded.editor.and_then(|v| serde_json::from_value(v).ok()),
            Some(editor)
        );

        // Legacy editor record (Placement) fails EditorLogical cleanly without
        // wiping main on the next editor save.
        store_at(&file, |saved| {
            saved.editor = Some(serde_json::json!({
                "left": 10, "top": 20, "right": 830, "bottom": 660, "maximized": true
            }));
        });
        let loaded = load_at(&file);
        assert!(loaded
            .editor
            .and_then(|v| serde_json::from_value::<EditorLogical>(v).ok())
            .is_none());
        assert!(loaded
            .main
            .and_then(|v| serde_json::from_value::<MainPlacement>(v).ok())
            .is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
