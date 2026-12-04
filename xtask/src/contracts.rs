//! The platform packaging contracts every host checks:
//! - macOS: the launchd service the app bundle carries matches the constants
//!   the Rust side reaches it by, the app's Info.plist names the app the
//!   service trusts and carries `@VERSION@` placeholders, and the package
//!   carries the service where SMAppService looks for it, with no
//!   entitlements that would need a provisioning profile.
//! - Windows: the Windows App SDK version pinned in `windows_app_sdk.rs`
//!   matches the runtime version `desktop/egrio/src/windows/bootstrap.rs`
//!   asks the bootstrapper for.

use std::path::Path;

use regex::Regex;

const BUNDLE_FILES: &str = "desktop/egrio/macos";

pub fn run(root: &Path) -> Result<(), String> {
    let failures = check(root)?;
    if failures.is_empty() {
        eprintln!("platform contracts: macOS launchd bundle and Windows App SDK version match");
        Ok(())
    } else {
        Err(failures
            .iter()
            .map(|failure| format!("platform contract gate: {failure}"))
            .collect::<Vec<_>>()
            .join("\n"))
    }
}

fn read(root: &Path, relative: &str) -> Result<String, String> {
    super::read_text(&root.join(relative))
}

/// A `<key>` followed by its `<string>` in a property list.
fn plist_string(plist: &str, key: &str) -> Option<String> {
    Regex::new(&format!(r"<key>{key}</key>\s*<string>([^<]*)</string>"))
        .ok()?
        .captures(plist)
        .map(|captures| captures[1].to_string())
}

/// The strings of a `<key>`'s `<array>` in a property list.
fn plist_array(plist: &str, key: &str) -> Vec<String> {
    let Some(array) = Regex::new(&format!(r"<key>{key}</key>\s*<array>([\s\S]*?)</array>"))
        .ok()
        .and_then(|pattern| pattern.captures(plist))
    else {
        return Vec::new();
    };
    Regex::new(r"<string>([^<]*)</string>")
        .expect("a valid pattern")
        .captures_iter(&array[1])
        .map(|captures| captures[1].to_string())
        .collect()
}

pub fn check(root: &Path) -> Result<Vec<String>, String> {
    let mut failures = Vec::new();
    let mut require = |condition: bool, message: &str| {
        if !condition {
            failures.push(message.to_string());
        }
    };
    let layout = read(root, "crates/egrio-platform-macos/src/service_layout.rs")?;
    let constant = |name: &str| {
        Regex::new(&format!(r#"pub const {name}: &str =\s*"([^"]+)";"#))
            .ok()
            .and_then(|pattern| pattern.captures(&layout))
            .map(|captures| captures[1].to_string())
    };
    let (
        Some(label),
        Some(plist_name),
        Some(program),
        Some(run_command),
        Some(install_command),
        Some(uninstall_command),
        Some(app),
        Some(daemon_plist),
        Some(daemon_executable),
        Some(daemon_allowed_uids),
        Some(daemon_trusted_keys),
        Some(attest_command),
        Some(attestation_rel_path),
    ) = (
        constant("MACOS_SERVICE_LABEL"),
        constant("MACOS_SERVICE_PLIST"),
        constant("MACOS_SERVICE_BUNDLE_PROGRAM"),
        constant("MACOS_SERVICE_RUN_COMMAND"),
        constant("MACOS_SERVICE_INSTALL_COMMAND"),
        constant("MACOS_SERVICE_UNINSTALL_COMMAND"),
        constant("MACOS_APP_IDENTIFIER"),
        constant("MACOS_DAEMON_PLIST_PATH"),
        constant("MACOS_DAEMON_EXECUTABLE"),
        constant("MACOS_DAEMON_ALLOWED_UIDS"),
        constant("MACOS_DAEMON_TRUSTED_KEYS"),
        constant("MACOS_SERVICE_ATTEST_COMMAND"),
        constant("MACOS_BUNDLE_ATTESTATION_REL_PATH"),
    )
    else {
        return Ok(vec![
            "service_layout.rs must define the bundled SMAppService and root LaunchDaemon layout constants".into(),
        ]);
    };

    require(
        daemon_plist == format!("/Library/LaunchDaemons/{plist_name}"),
        "MACOS_DAEMON_PLIST_PATH must live under /Library/LaunchDaemons with MACOS_SERVICE_PLIST",
    );
    require(
        daemon_executable.starts_with("/Library/PrivilegedHelperTools/"),
        "MACOS_DAEMON_EXECUTABLE must live under root-owned /Library/PrivilegedHelperTools",
    );
    require(
        daemon_allowed_uids.starts_with("/Library/Application Support/Egrio/")
            && daemon_trusted_keys.starts_with("/Library/Application Support/Egrio/"),
        "MACOS_DAEMON_ALLOWED_UIDS and MACOS_DAEMON_TRUSTED_KEYS must live under root-owned /Library/Application Support/Egrio",
    );
    require(
        !attest_command.is_empty() && attestation_rel_path == "Contents/Resources/Base.lproj/locversion.plist",
        "service_layout.rs must place the ad-hoc publisher attestation at the codesign-omitted locversion.plist path",
    );
    require(
        !install_command.is_empty()
            && !uninstall_command.is_empty()
            && install_command != uninstall_command,
        "service_layout.rs must define distinct install and uninstall commands",
    );

    let plist = read(root, &format!("{BUNDLE_FILES}/{plist_name}"))?;
    require(
        plist_name == format!("{label}.plist"),
        "the property list is named after its launchd label",
    );
    require(
        plist_string(&plist, "Label").as_deref() == Some(label.as_str()),
        "the property list's Label must be MACOS_SERVICE_LABEL",
    );
    require(
        plist_string(&plist, "BundleProgram").as_deref() == Some(program.as_str()),
        "the property list must run the bundled service",
    );
    require(
        plist_array(&plist, "ProgramArguments") == [program.clone(), run_command],
        "the property list must start the service with its run command",
    );
    require(
        plist_array(&plist, "AssociatedBundleIdentifiers").contains(&app),
        "Login Items must attribute the service to the app",
    );
    for key in ["RunAtLoad", "KeepAlive"] {
        let kept = Regex::new(&format!(r"<key>{key}</key>\s*<true/>"))
            .expect("a valid pattern")
            .is_match(&plist);
        require(
            kept,
            &format!("launchd must keep the service running ({key})"),
        );
    }

    let info = read(root, &format!("{BUNDLE_FILES}/Info.plist"))?;
    require(
        plist_string(&info, "CFBundleIdentifier").as_deref() == Some(app.as_str()),
        "the app's identifier must be MACOS_APP_IDENTIFIER, which the service requires of its peers",
    );
    require(
        plist_string(&info, "CFBundleExecutable").as_deref() == Some("egrio"),
        "Info.plist CFBundleExecutable must be egrio",
    );
    require(
        plist_string(&info, "CFBundleShortVersionString").as_deref() == Some("@VERSION@")
            && plist_string(&info, "CFBundleVersion").as_deref() == Some("@VERSION@"),
        "Info.plist version fields must carry @VERSION@ placeholders",
    );
    require(
        plist_array(&info, "CFBundleLocalizations") == ["en", "zh-Hans"],
        "Info.plist must declare en and zh-Hans in CFBundleLocalizations so AppKit localizes system panels",
    );
    let minimum = plist_string(&info, "LSMinimumSystemVersion")
        .and_then(|version| {
            version
                .split('.')
                .next()
                .and_then(|major| major.parse::<u32>().ok())
        })
        .unwrap_or(0);
    require(minimum >= 13, "SMAppService needs macOS 13 or later");

    let packaging = read(root, "xtask/src/macos.rs")?;
    require(
        packaging.contains(&format!(r#"const SERVICE_PLIST: &str = "{plist_name}";"#)),
        "xtask/src/macos.rs SERVICE_PLIST must match MACOS_SERVICE_PLIST",
    );
    require(
        packaging.contains(r#""Contents/Library/LaunchDaemons""#)
            && packaging.contains(r#""Contents/MacOS/egrio-service""#),
        "the package must carry the service and its property list where SMAppService looks for them",
    );
    require(
        !packaging.contains("--entitlements"),
        "the app needs no entitlements, so no provisioning profile",
    );
    require(
        read(root, "desktop/egrio-desktop/src/runtime/macos.rs")?.contains(".macos_service("),
        "the desktop must run TUN through the macOS service",
    );

    let deb_control = read(root, "desktop/egrio/linux/package/deb-control")?;
    require(
        deb_control.contains("Version: @VERSION@")
            && deb_control.contains("Architecture: @ARCH@")
            && deb_control.contains("Installed-Size: @INSTALLED_SIZE@")
            && deb_control.contains("libc6 (>= @GLIBC@)"),
        "deb-control must carry @VERSION@, @ARCH@, @INSTALLED_SIZE@ and @GLIBC@ placeholders",
    );

    check_windows_sdk_version(root, &mut failures)?;
    Ok(failures)
}

fn parse_hex_const(source: &str, name: &str) -> Option<u64> {
    let pattern = format!(r"const {name}: u(?:32|64) = 0x([0-9A-Fa-f_]+);");
    let raw = Regex::new(&pattern)
        .ok()?
        .captures(source)?
        .get(1)?
        .as_str()
        .replace('_', "");
    u64::from_str_radix(&raw, 16).ok()
}

fn check_windows_sdk_version(root: &Path, failures: &mut Vec<String>) -> Result<(), String> {
    let version = super::windows_app_sdk::VERSION;
    let parts: Vec<u64> = version
        .split('.')
        .map(|part| part.parse::<u64>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("windows_app_sdk::VERSION {version}: {error}"))?;
    let [major, minor, patch] = parts.as_slice() else {
        failures.push(format!(
            "windows_app_sdk::VERSION must be major.minor.patch, not {version}"
        ));
        return Ok(());
    };
    let bootstrap = read(root, "desktop/egrio/src/windows/bootstrap.rs")?;
    let expected_major_minor = (major << 16) | minor;
    if parse_hex_const(&bootstrap, "RELEASE_MAJOR_MINOR") != Some(expected_major_minor) {
        failures.push(format!(
            "windows/bootstrap.rs RELEASE_MAJOR_MINOR must match windows_app_sdk::VERSION {version} (0x{expected_major_minor:08X})"
        ));
    }
    let expected_min = (major << 48) | (minor << 32) | (patch << 16);
    if parse_hex_const(&bootstrap, "MIN_RUNTIME_VERSION") != Some(expected_min) {
        failures.push(format!(
            "windows/bootstrap.rs MIN_RUNTIME_VERSION must match windows_app_sdk::VERSION {version} (0x{expected_min:016X})"
        ));
    }
    if !bootstrap.contains(&format!("Windows App Runtime {version}")) {
        failures.push(format!(
            "windows/bootstrap.rs error message must name Windows App Runtime {version}"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_repository_meets_its_macos_contracts() {
        let root = crate::root();
        assert_eq!(check(&root).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn property_list_values_are_read_by_key() {
        let plist = "<key>Label</key>\n\t<string>a.b</string>\n<key>ProgramArguments</key>\n<array>\n<string>x</string>\n<string>y</string>\n</array>";
        assert_eq!(plist_string(plist, "Label").as_deref(), Some("a.b"));
        assert_eq!(plist_array(plist, "ProgramArguments"), ["x", "y"]);
        assert!(plist_array(plist, "Missing").is_empty());
    }
}
