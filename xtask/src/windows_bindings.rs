//! The checked-in bindings windows-bindgen generates, each from the filter
//! `bindings.txt` beside it: the app's WinUI bindings from the Windows App
//! SDK's metadata, and the platform crate's mobile hotspot bindings from the
//! Windows metadata windows-bindgen carries.

use std::path::Path;
use std::process::Command;

use super::{root, run, windows_app_sdk};

/// Regenerates both; `sdk` is the unpacked Windows App SDK.
pub fn generate(sdk: &Path) -> Result<(), String> {
    let app = root().join("desktop/egrio/src/windows");
    eprintln!("xtask: generating {}", app.join("bindings.rs").display());
    windows_bindgen::builder()
        .input(sdk.join("microsoft.windowsappsdk.foundation/metadata"))
        .input(sdk.join("microsoft.windowsappsdk.winui/metadata"))
        .input(
            sdk.join("microsoft.windowsappsdk.interactiveexperiences")
                .join(windows_app_sdk::INTERACTIVE_METADATA),
        )
        .input_default()
        .output(app.join("bindings.rs"))
        // The app's own WinUI application and the list virtualization
        // implement these.
        .implements([
            "Microsoft.UI.Xaml.IApplicationOverrides",
            "Microsoft.UI.Xaml.Markup.IXamlMetadataProvider",
        ])
        .compose("Microsoft.UI.Xaml.Application")
        .minimal()
        .flat()
        .filter_file(app.join("bindings.txt"))
        .write();
    formatted(&app.join("bindings.rs"))?;

    let hotspot = root().join("crates/egrio-platform-windows/src/hotspot");
    eprintln!(
        "xtask: generating {}",
        hotspot.join("bindings.rs").display()
    );
    windows_bindgen::builder()
        .input_default()
        .output(hotspot.join("bindings.rs"))
        .minimal()
        .flat()
        .filter_file(hotspot.join("bindings.txt"))
        .write();
    formatted(&hotspot.join("bindings.rs"))
}

/// Formats generated bindings as `cargo fmt` does the crate they belong to:
/// windows-bindgen formats without the workspace's edition.
fn formatted(bindings: &Path) -> Result<(), String> {
    run(Command::new("rustfmt")
        .args(["--edition", "2021"])
        .arg(bindings))
}
