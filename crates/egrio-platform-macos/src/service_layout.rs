//! Where the macOS privileged service lives and how the desktop reaches it.
//!
//! Two installations run the same service label and control socket:
//! - A team-signed app bundle carries the service executable and launchd
//!   property list that `SMAppService` registers (ServiceManagement
//!   `SMAppService.h`, `daemonServiceWithPlistName:`), and authorizes peers by
//!   its own `TeamIdentifier`.
//! - An ad-hoc app bundle (no `TeamIdentifier`) installs a root-owned copy of
//!   the service under `/Library/PrivilegedHelperTools`, a launchd property
//!   list under `/Library/LaunchDaemons`, and the list of authorized user UIDs
//!   under `/Library/Application Support/Egrio`, never running a root daemon
//!   out of a user-writable application directory.

/// The launchd label; both property lists use it.
pub const MACOS_SERVICE_LABEL: &str = "com.xinvexo.egrio.service";
pub const MACOS_SERVICE_PLIST: &str = "com.xinvexo.egrio.service.plist";
/// The control socket the service listens on. Every local user can connect;
/// each connection is authorized by the peer's UID and code signature.
pub const MACOS_SERVICE_SOCKET: &str = "/var/run/com.xinvexo.egrio.service.sock";
/// The service executable inside the app bundle, relative to its root
/// (launchd `BundleProgram`).
pub const MACOS_SERVICE_BUNDLE_PROGRAM: &str = "Contents/MacOS/egrio-service";
pub const MACOS_SERVICE_RUN_COMMAND: &str = "run-macos-service";
/// Installs or updates the root-owned LaunchDaemon for an ad-hoc app bundle;
/// run as root from the bundled `egrio-service`.
pub const MACOS_SERVICE_INSTALL_COMMAND: &str = "install-macos-service";
/// Stops and removes the root-owned LaunchDaemon installation; run as root.
pub const MACOS_SERVICE_UNINSTALL_COMMAND: &str = "uninstall-macos-service";
/// Signs and writes the publisher attestation into an ad-hoc `Egrio.app`
/// bundle during `cargo xtask package`.
pub const MACOS_SERVICE_ATTEST_COMMAND: &str = "attest-macos-bundle";
/// Bundle-relative path storing the publisher Ed25519 attestation (`codesign`
/// `rules2` explicitly omits `^Resources/.*\.lproj/locversion.plist$`, so this
/// regular file leaves `Egrio.app`'s `cdhash` intact and survives `xattr -cr`).
pub const MACOS_BUNDLE_ATTESTATION_REL_PATH: &str =
    "Contents/Resources/Base.lproj/locversion.plist";
/// The app's code-signing identifier, which the service requires of every
/// non-root peer.
pub const MACOS_APP_IDENTIFIER: &str = "com.xinvexo.egrio";
/// The LaunchDaemon property list installed for an ad-hoc app bundle.
pub const MACOS_DAEMON_PLIST_PATH: &str = "/Library/LaunchDaemons/com.xinvexo.egrio.service.plist";
/// The root-owned copy of `egrio-service` that [`MACOS_DAEMON_PLIST_PATH`] runs.
pub const MACOS_DAEMON_EXECUTABLE: &str =
    "/Library/PrivilegedHelperTools/com.xinvexo.egrio.service";
/// The root-owned list of local user UIDs authorized to control the ad-hoc
/// LaunchDaemon, one UID per line.
pub const MACOS_DAEMON_ALLOWED_UIDS: &str = "/Library/Application Support/Egrio/allowed-uids";
/// Additional root-owned Ed25519 public keys trusted when an administrator
/// explicitly installs a local developer ad-hoc build, one 64-hex key per line.
pub const MACOS_DAEMON_TRUSTED_KEYS: &str =
    "/Library/Application Support/Egrio/trusted-public-keys";

/// Builds the `/Library/LaunchDaemons` property list that runs `executable` as
/// root, at load and whenever it exits, attributed to [`MACOS_APP_IDENTIFIER`]
/// in System Settings > Login Items (`launchd.plist(5)`
/// `AssociatedBundleIdentifiers`).
pub fn macos_daemon_plist(executable: &str) -> String {
    let executable = escape_plist_string(executable);
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
\t<key>Label</key>\n\
\t<string>{MACOS_SERVICE_LABEL}</string>\n\
\t<key>ProgramArguments</key>\n\
\t<array>\n\
\t\t<string>{executable}</string>\n\
\t\t<string>{MACOS_SERVICE_RUN_COMMAND}</string>\n\
\t</array>\n\
\t<key>AssociatedBundleIdentifiers</key>\n\
\t<array>\n\
\t\t<string>{MACOS_APP_IDENTIFIER}</string>\n\
\t</array>\n\
\t<key>RunAtLoad</key>\n\
\t<true/>\n\
\t<key>KeepAlive</key>\n\
\t<true/>\n\
\t<key>ThrottleInterval</key>\n\
\t<integer>2</integer>\n\
\t<key>StandardErrorPath</key>\n\
\t<string>/var/log/egrio-service.log</string>\n\
</dict>\n\
</plist>\n"
    )
}

/// Returns the service executable path named by a LaunchDaemon property list
/// written for [`MACOS_SERVICE_LABEL`].
pub fn macos_daemon_plist_executable(plist: &str) -> Option<&str> {
    let label = plist_key_string(plist, "Label")?;
    if label != MACOS_SERVICE_LABEL {
        return None;
    }
    if plist.contains("<key>BundleProgram</key>") {
        return None;
    }
    let (_, after_key) = plist.split_once("<key>ProgramArguments</key>")?;
    let (_, after_array) = after_key.split_once("<array>")?;
    let (array_body, _) = after_array.split_once("</array>")?;
    let (_, after_open) = array_body.split_once("<string>")?;
    let (executable, rest) = after_open.split_once("</string>")?;
    let (_, after_second_open) = rest.split_once("<string>")?;
    let (command, _) = after_second_open.split_once("</string>")?;
    (!executable.is_empty() && command == MACOS_SERVICE_RUN_COMMAND).then_some(executable)
}

/// Code requirement for a peer signed by the same Apple Developer `team`.
pub fn macos_team_client_requirement(team: &str) -> String {
    format!(
        "anchor apple generic and identifier \"{MACOS_APP_IDENTIFIER}\" and certificate leaf[subject.OU] = \"{team}\""
    )
}

/// Code requirement for an ad-hoc signed `Egrio` peer running under an
/// authorized user UID: must carry [`MACOS_APP_IDENTIFIER`] in a valid
/// signature (hardened runtime is verified alongside it).
pub fn macos_adhoc_client_requirement() -> String {
    format!("identifier \"{MACOS_APP_IDENTIFIER}\"")
}

/// Parses UIDs from a file formatted like [`MACOS_DAEMON_ALLOWED_UIDS`]; lines
/// that are not a UID are ignored.
pub fn macos_service_allowed_uids(list: &str) -> Vec<u32> {
    list.lines()
        .filter_map(|line| line.trim().parse().ok())
        .collect()
}

/// Formats `uids` for [`MACOS_DAEMON_ALLOWED_UIDS`], one UID per line.
pub fn macos_service_allowed_uids_list(uids: &[u32]) -> String {
    uids.iter().map(|uid| format!("{uid}\n")).collect()
}

fn plist_key_string<'a>(plist: &'a str, key: &str) -> Option<&'a str> {
    let marker = format!("<key>{key}</key>");
    let (_, after_key) = plist.split_once(&marker)?;
    let trimmed = after_key.trim_start();
    let after_open = trimmed.strip_prefix("<string>")?;
    let (value, _) = after_open.split_once("</string>")?;
    Some(value)
}

fn escape_plist_string(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            other => escaped.push(other),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The property list the app bundle carries runs the bundled service as
    /// root, at load and again whenever it exits.
    #[test]
    fn the_bundled_property_list_runs_the_bundled_service() {
        // A checkout that converts line endings (Git's `core.autocrlf` on
        // Windows) hands this file over with carriage returns.
        let plist = include_str!("../../../desktop/egrio/macos/com.xinvexo.egrio.service.plist")
            .replace("\r\n", "\n");
        assert!(plist.contains("<string>com.xinvexo.egrio.service</string>"));
        assert!(plist
            .contains("<key>BundleProgram</key>\n\t<string>Contents/MacOS/egrio-service</string>"));
        assert!(plist.contains("<string>run-macos-service</string>"));
        assert!(plist.contains("<key>RunAtLoad</key>\n\t<true/>"));
        assert!(plist.contains("<key>KeepAlive</key>\n\t<true/>"));
        assert_eq!(MACOS_SERVICE_PLIST, format!("{MACOS_SERVICE_LABEL}.plist"));
    }

    #[test]
    fn daemon_plist_names_the_root_helper_without_bundle_program() {
        let plist = macos_daemon_plist(MACOS_DAEMON_EXECUTABLE);
        assert!(!plist.contains("BundleProgram"));
        assert!(plist.contains("<key>RunAtLoad</key>\n\t<true/>"));
        assert!(plist.contains("<key>KeepAlive</key>\n\t<true/>"));
        assert!(plist.contains("<string>com.xinvexo.egrio</string>"));
        assert_eq!(
            macos_daemon_plist_executable(&plist),
            Some(MACOS_DAEMON_EXECUTABLE)
        );
        let bundled = include_str!("../../../desktop/egrio/macos/com.xinvexo.egrio.service.plist")
            .replace("\r\n", "\n");
        assert_eq!(macos_daemon_plist_executable(&bundled), None);
    }

    #[test]
    fn adhoc_requirement_and_allowed_uids_round_trip() {
        assert_eq!(
            macos_adhoc_client_requirement(),
            "identifier \"com.xinvexo.egrio\""
        );
        let list = macos_service_allowed_uids_list(&[501, 502]);
        assert_eq!(list, "501\n502\n");
        assert_eq!(macos_service_allowed_uids(&list), vec![501, 502]);
        assert_eq!(
            macos_service_allowed_uids("501\ninvalid\n\n 503 \n"),
            vec![501, 503]
        );
    }
}
