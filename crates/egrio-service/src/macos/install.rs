//! Root installation, removal, and verified binary staging for the LaunchDaemon
//! used by ad-hoc macOS builds (`install-macos-service --allow-uid <uid>`,
//! `uninstall-macos-service`, and `attest-macos-bundle`).
//!
//! Team-signed builds register their bundled daemon directly through
//! `SMAppService`. Ad-hoc builds carry no `TeamIdentifier`, so an elevated
//! invocation of the bundled `egrio-service` validates its enclosing
//! `Egrio.app` and publisher Ed25519 attestation, stages and verifies
//! [`MACOS_DAEMON_EXECUTABLE`], records `<uid>` in [`MACOS_DAEMON_ALLOWED_UIDS`],
//! registers non-official developer public keys in [`MACOS_DAEMON_TRUSTED_KEYS`],
//! writes [`MACOS_DAEMON_PLIST_PATH`], and bootstraps or kickstarts
//! `system/com.xinvexo.egrio.service`.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{fchown, lchown, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use egrio_platform_macos::{
    generate_ed25519_seed, macos_attest_bundle, macos_daemon_disabled_in_login_items,
    macos_daemon_plist, macos_daemon_plist_executable, macos_read_bundle_attestation,
    macos_service_allowed_uids, macos_service_allowed_uids_list, macos_trusted_public_keys,
    macos_trusted_public_keys_list, macos_verify_static_adhoc_code, parse_ed25519_seed_hex,
    sha256_bytes, MacosPublisherAttestation, MacosTunSession, MACOS_APP_IDENTIFIER,
    MACOS_DAEMON_ALLOWED_UIDS, MACOS_DAEMON_EXECUTABLE, MACOS_DAEMON_PLIST_PATH,
    MACOS_DAEMON_TRUSTED_KEYS, MACOS_PUBLISHER_PUBLIC_KEY, MACOS_SERVICE_INSTALL_COMMAND,
    MACOS_SERVICE_LABEL, MACOS_SERVICE_SOCKET, MACOS_SERVICE_UNINSTALL_COMMAND,
};
use tempfile::NamedTempFile;

const LAUNCHD_WAIT: Duration = Duration::from_secs(5);
const LEGACY_CLIENT_REQUIREMENT_PATH: &str =
    "/Library/Application Support/Egrio/client.requirement";
const MAX_SERVICE_EXECUTABLE_BYTES: u64 = 64 * 1024 * 1024;
/// Prefix emitted when `backgroundtaskmanagementd` has the daemon disabled in
/// System Settings > General > Login Items & Extensions.
pub const MACOS_DAEMON_BTM_DISABLED_MARKER: &str = "MACOS_DAEMON_DISABLED_IN_LOGIN_ITEMS:";

pub(super) fn attest_macos_bundle_command(
    bundle_path: &Path,
    version: &str,
    require_publisher_key: bool,
) -> Result<(), String> {
    let seed = resolve_signing_seed(require_publisher_key)?;
    let attestation = macos_attest_bundle(bundle_path, &seed, version, require_publisher_key)?;
    let key_kind = if attestation.public_key == MACOS_PUBLISHER_PUBLIC_KEY {
        "official publisher key"
    } else {
        "local developer key"
    };
    eprintln!(
        "egrio-service: signed bundle attestation ({key_kind} {})",
        hex::encode(attestation.public_key)
    );
    Ok(())
}

fn resolve_signing_seed(require_publisher_key: bool) -> Result<[u8; 32], String> {
    if let Ok(raw) = std::env::var("EGRIO_MACOS_PUBLISHER_KEY") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return parse_ed25519_seed_hex(trimmed);
        }
    }
    if require_publisher_key {
        return Err(
            "EGRIO_MACOS_PUBLISHER_KEY must be set when --require-publisher-key is specified"
                .into(),
        );
    }
    load_or_create_local_dev_seed()
}

fn load_or_create_local_dev_seed() -> Result<[u8; 32], String> {
    let home = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| {
            "HOME is unset and EGRIO_MACOS_PUBLISHER_KEY was not provided".to_string()
        })?;
    let dir = home.join(".config/egrio");
    fs::create_dir_all(&dir)
        .map_err(|error| format!("failed to create {}: {error}", dir.display()))?;
    let key_path = dir.join("macos-dev-signing.key");
    match fs::read_to_string(&key_path) {
        Ok(existing) => return parse_ed25519_seed_hex(&existing),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(format!("failed to read {}: {error}", key_path.display())),
    }
    let seed = generate_ed25519_seed()?;
    let mut file =
        NamedTempFile::new_in(&dir).map_err(|error| format!("stage developer key: {error}"))?;
    writeln!(file, "{}", hex::encode(seed))
        .map_err(|error| format!("write developer key: {error}"))?;
    match file.persist_noclobber(&key_path) {
        Ok(_) => Ok(seed),
        Err(error) if error.error.kind() == ErrorKind::AlreadyExists => {
            let existing = fs::read_to_string(&key_path)
                .map_err(|read_err| format!("failed to read {}: {read_err}", key_path.display()))?;
            parse_ed25519_seed_hex(&existing)
        }
        Err(error) => Err(format!("failed to create {}: {error}", key_path.display())),
    }
}

pub(super) fn install_macos_service(uid: u32) -> Result<(), String> {
    require_root(MACOS_SERVICE_INSTALL_COMMAND)?;
    let source = fs::canonicalize(
        std::env::current_exe()
            .map_err(|error| format!("failed to resolve this executable: {error}"))?,
    )
    .map_err(|error| format!("failed to canonicalize this executable: {error}"))?;

    let bundle = enclosing_app_bundle(&source)?;
    let app = macos_verify_static_adhoc_code(&bundle, Some(MACOS_APP_IDENTIFIER))?;
    let attestation = macos_read_bundle_attestation(&app.path)?;
    // An administrator explicitly installing this bundle trusts its publisher.
    attestation.verify_app(&app.cdhash, &[attestation.public_key])?;

    let service_target = format!("system/{MACOS_SERVICE_LABEL}");
    let current_job = launchctl_print(&service_target);
    if current_job
        .as_deref()
        .is_some_and(job_managed_by_sm_app_service)
    {
        return Err(format!(
            "{MACOS_SERVICE_LABEL} is registered through Login Items (SMAppService) by a signed Egrio app; \
             remove its TUN environment or disable it in System Settings > General > Login Items first"
        ));
    }

    let executable_changed = install_verified_service_binary(
        &source,
        Path::new(MACOS_DAEMON_EXECUTABLE),
        0,
        0,
        &attestation,
    )?;
    allow_uid(uid)?;
    if attestation.public_key != MACOS_PUBLISHER_PUBLIC_KEY {
        allow_public_key(&attestation.public_key)?;
    }
    let _ = remove_file(Path::new(LEGACY_CLIENT_REQUIREMENT_PATH));
    let plist_changed = replace_owned_file(
        Path::new(MACOS_DAEMON_PLIST_PATH),
        0,
        0,
        macos_daemon_plist(MACOS_DAEMON_EXECUTABLE).as_bytes(),
        0o644,
        |_| Ok(()),
    )?;

    let _ = Command::new("launchctl")
        .args(["enable", &service_target])
        .output();

    let loaded_from_daemon_plist = current_job
        .as_deref()
        .is_some_and(|job| job.contains(&format!("path = {MACOS_DAEMON_PLIST_PATH}")));

    if current_job.is_some() && (!loaded_from_daemon_plist || plist_changed) {
        bootout_and_wait(&service_target, LAUNCHD_WAIT)?;
        bootstrap_daemon(&service_target)?;
    } else if !loaded_from_daemon_plist {
        bootstrap_daemon(&service_target)?;
    } else if executable_changed {
        run_launchctl(&["kickstart", "-k", &service_target])?;
    } else {
        run_launchctl(&["kickstart", &service_target])?;
    }

    wait_for_socket(LAUNCHD_WAIT)
}

pub(super) fn uninstall_macos_service() -> Result<(), String> {
    require_root(MACOS_SERVICE_UNINSTALL_COMMAND)?;
    let service_target = format!("system/{MACOS_SERVICE_LABEL}");
    if let Some(job) = launchctl_print(&service_target) {
        if job_managed_by_sm_app_service(&job) {
            return Err(format!(
                "{MACOS_SERVICE_LABEL} is managed by SMAppService; unregister it from the signed Egrio app"
            ));
        }
        bootout_and_wait(&service_target, LAUNCHD_WAIT)?;
    }

    MacosTunSession::remove_leftovers()?;

    let plist_path = Path::new(MACOS_DAEMON_PLIST_PATH);
    let is_ours = fs::read_to_string(plist_path)
        .is_ok_and(|text| macos_daemon_plist_executable(&text) == Some(MACOS_DAEMON_EXECUTABLE));
    if is_ours {
        remove_file(plist_path)?;
    }
    remove_file(Path::new(MACOS_DAEMON_EXECUTABLE))?;
    let allowed_uids = Path::new(MACOS_DAEMON_ALLOWED_UIDS);
    remove_file(allowed_uids)?;
    remove_file(Path::new(MACOS_DAEMON_TRUSTED_KEYS))?;
    remove_file(Path::new(LEGACY_CLIENT_REQUIREMENT_PATH))?;
    remove_own_directory(allowed_uids);
    let _ = fs::remove_file(MACOS_SERVICE_SOCKET);
    Ok(())
}

/// Reads `path` without following symlinks and enforces `max_bytes`.
fn read_bounded_no_follow(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| format!("cannot open {}: {error}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|error| format!("cannot inspect {}: {error}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.len() > max_bytes {
        return Err(format!("{} exceeds the size limit", path.display()));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    if bytes.len() as u64 > max_bytes {
        return Err(format!("{} grew past the size limit", path.display()));
    }
    Ok(bytes)
}

/// Installs the exact helper named by the signed attestation. The static
/// signature check runs on the file that will become the launchd executable.
pub(super) fn install_verified_service_binary(
    source: &Path,
    target_path: &Path,
    owner_uid: u32,
    owner_gid: u32,
    attestation: &MacosPublisherAttestation,
) -> Result<bool, String> {
    let bytes = read_bounded_no_follow(source, MAX_SERVICE_EXECUTABLE_BYTES)?;
    if sha256_bytes(&bytes) != attestation.service_sha256 {
        return Err("candidate egrio-service SHA-256 does not match verified attestation".into());
    }
    replace_owned_file(target_path, owner_uid, owner_gid, &bytes, 0o755, |path| {
        let code = macos_verify_static_adhoc_code(path, None)?;
        if code.cdhash != attestation.service_cdhash {
            return Err("staged egrio-service cdhash does not match verified attestation".into());
        }
        Ok(())
    })
}

/// Ensures `MACOS_DAEMON_ALLOWED_UIDS` exists (root-owned `0644`) and lists
/// `uid` when `uid != 0`.
fn allow_uid(uid: u32) -> Result<(), String> {
    let path = Path::new(MACOS_DAEMON_ALLOWED_UIDS);
    let mut uids = read_existing_root_text(path)
        .map(|list| macos_service_allowed_uids(&list))
        .unwrap_or_default();
    if uid != 0 && !uids.contains(&uid) {
        uids.push(uid);
    }
    replace_owned_file(
        path,
        0,
        0,
        macos_service_allowed_uids_list(&uids).as_bytes(),
        0o644,
        |_| Ok(()),
    )
    .map(|_| ())
}

fn allow_public_key(public_key: &[u8; 32]) -> Result<(), String> {
    let path = Path::new(MACOS_DAEMON_TRUSTED_KEYS);
    let mut keys = read_existing_root_text(path)
        .map(|list| macos_trusted_public_keys(&list))
        .unwrap_or_default();
    if !keys.contains(public_key) {
        keys.push(*public_key);
    }
    replace_owned_file(
        path,
        0,
        0,
        macos_trusted_public_keys_list(&keys).as_bytes(),
        0o644,
        |_| Ok(()),
    )
    .map(|_| ())
}

/// Reads an existing state file only when it is a regular file owned by `root`
/// and not writable by group or others.
fn read_existing_root_text(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
        return None;
    }
    fs::read_to_string(path).ok()
}

fn require_root(command: &str) -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(format!("{command} must run as root"));
    }
    Ok(())
}

/// Resolves `<Bundle>/Contents/MacOS/egrio-service` back to `<Bundle>` and
/// verifies that the sibling `egrio` executable and `Info.plist` exist.
fn enclosing_app_bundle(service_executable: &Path) -> Result<PathBuf, String> {
    let macos_dir = service_executable
        .parent()
        .filter(|dir| dir.file_name().is_some_and(|name| name == "MacOS"));
    let contents_dir = macos_dir
        .and_then(Path::parent)
        .filter(|dir| dir.file_name().is_some_and(|name| name == "Contents"));
    let Some(bundle) = contents_dir.and_then(Path::parent) else {
        return Err(format!(
            "{} is not inside an Egrio.app/Contents/MacOS bundle",
            service_executable.display()
        ));
    };
    if !bundle.join("Contents/MacOS/egrio").is_file()
        || !bundle.join("Contents/Info.plist").is_file()
    {
        return Err(format!(
            "{} is missing Contents/MacOS/egrio or Contents/Info.plist",
            bundle.display()
        ));
    }
    Ok(bundle.to_path_buf())
}

fn bootstrap_daemon(service_target: &str) -> Result<(), String> {
    if let Err(error) = run_launchctl(&["bootstrap", "system", MACOS_DAEMON_PLIST_PATH]) {
        if macos_daemon_disabled_in_login_items() {
            return Err(format!(
                "{MACOS_DAEMON_BTM_DISABLED_MARKER} allow Egrio in System Settings > General > Login Items & Extensions"
            ));
        }
        // If `bootstrap` raced an already-bootstrapped job, `kickstart -k` brings it up.
        if launchctl_print(service_target)
            .as_deref()
            .is_some_and(|job| job.contains(&format!("path = {MACOS_DAEMON_PLIST_PATH}")))
        {
            return run_launchctl(&["kickstart", "-k", service_target]);
        }
        return Err(error);
    }
    Ok(())
}

fn bootout_and_wait(service_target: &str, timeout: Duration) -> Result<(), String> {
    let _ = Command::new("launchctl")
        .args(["bootout", service_target])
        .output();
    let deadline = Instant::now() + timeout;
    while launchctl_print(service_target).is_some() {
        if Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for launchd to unload {service_target}"
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

fn wait_for_socket(timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        if UnixStream::connect(MACOS_SERVICE_SOCKET).is_ok() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            if macos_daemon_disabled_in_login_items() {
                return Err(format!(
                    "{MACOS_DAEMON_BTM_DISABLED_MARKER} allow Egrio in System Settings > General > Login Items & Extensions"
                ));
            }
            return Err(format!(
                "the Egrio service did not answer at {MACOS_SERVICE_SOCKET}"
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Detects whether `launchctl print` reports a job submitted by `SMAppService`:
/// macOS 26+ prints `managed_by = com.apple.xpc.ServiceManagement`, while
/// macOS 13 prints `path = (submitted by smd.<pid>)` and `type = Submitted`.
fn job_managed_by_sm_app_service(job_print: &str) -> bool {
    job_print.contains("managed_by = com.apple.xpc.ServiceManagement")
        || job_print.contains("path = (submitted by smd.")
}

fn launchctl_print(service_target: &str) -> Option<String> {
    let output = Command::new("launchctl")
        .args(["print", service_target])
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

fn run_launchctl(arguments: &[&str]) -> Result<(), String> {
    let output = Command::new("launchctl")
        .args(arguments)
        .output()
        .map_err(|error| format!("failed to run launchctl: {error}"))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let detail = if stderr.is_empty() {
        output.status.to_string()
    } else {
        stderr
    };
    Err(format!(
        "launchctl {} failed: {detail}",
        arguments.join(" ")
    ))
}

fn remove_file(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != ErrorKind::NotFound => {
            Err(format!("failed to remove {}: {error}", path.display()))
        }
        _ => Ok(()),
    }
}

fn remove_own_directory(file: &Path) {
    if let Some(directory) = file.parent() {
        let _ = fs::remove_dir(directory);
    }
}

fn ensure_owned_directory(directory: &Path, owner_uid: u32, owner_gid: u32) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(directory) {
        if !meta.file_type().is_dir() {
            return Err(format!("{} is not a directory", directory.display()));
        }
        if meta.uid() != owner_uid || (meta.mode() & 0o022) != 0 {
            set_owner_and_mode_path(directory, owner_uid, owner_gid, 0o755)?;
        }
        return Ok(());
    }
    fs::create_dir(directory)
        .map_err(|error| format!("failed to create {}: {error}", directory.display()))?;
    set_owner_and_mode_path(directory, owner_uid, owner_gid, 0o755)
}

fn set_owner_and_mode_path(
    path: &Path,
    owner_uid: u32,
    owner_gid: u32,
    mode: u32,
) -> Result<(), String> {
    lchown(path, Some(owner_uid), Some(owner_gid))
        .map_err(|error| format!("failed to chown {}: {error}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|error| format!("failed to chmod {}: {error}", path.display()))
}

/// Atomically writes `path` owned by `owner_uid:owner_gid` with `mode` and
/// returns whether the file contents or permissions changed.
fn replace_owned_file(
    path: &Path,
    owner_uid: u32,
    owner_gid: u32,
    contents: &[u8],
    mode: u32,
    verify: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<bool, String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_file()
            && meta.uid() == owner_uid
            && meta.gid() == owner_gid
            && (meta.mode() & 0o777) == mode
            && fs::read(path).is_ok_and(|current| current == contents)
        {
            verify(path)?;
            return Ok(false);
        }
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    ensure_owned_directory(parent, owner_uid, owner_gid)?;
    let stage = || -> std::io::Result<tempfile::TempPath> {
        let mut file = NamedTempFile::new_in(parent)?;
        file.write_all(contents)?;
        fchown(file.as_file(), Some(owner_uid), Some(owner_gid))?;
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(mode))?;
        file.as_file().sync_all()?;
        Ok(file.into_temp_path())
    };
    let temporary =
        stage().map_err(|error| format!("failed to stage {}: {error}", path.display()))?;
    verify(&temporary)?;
    temporary
        .persist(path)
        .map_err(|error| format!("failed to install {}: {error}", path.display()))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enclosing_bundle_requires_standard_macos_app_layout() {
        let dir =
            std::env::temp_dir().join(format!("egrio-bundle-layout-{}", uuid::Uuid::new_v4()));
        let macos = dir.join("Egrio.app/Contents/MacOS");
        fs::create_dir_all(&macos).unwrap();
        let service = macos.join("egrio-service");
        fs::write(&service, b"service").unwrap();

        assert!(
            enclosing_app_bundle(&service).is_err(),
            "missing egrio and Info.plist must fail"
        );
        fs::write(macos.join("egrio"), b"app").unwrap();
        fs::write(dir.join("Egrio.app/Contents/Info.plist"), b"plist").unwrap();
        assert_eq!(
            enclosing_app_bundle(&service).unwrap(),
            dir.join("Egrio.app")
        );

        let standalone = dir.join("egrio-service");
        fs::write(&standalone, b"service").unwrap();
        assert!(enclosing_app_bundle(&standalone).is_err());

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn detects_sm_app_service_jobs_across_macos_13_and_macos_27() {
        let macos_13 = "system/com.xinvexo.egrio.service = {\n\tactive count = 1\n\tpath = (submitted by smd.73)\n\ttype = Submitted\n\tstate = running\n}";
        let macos_27 = "system/com.xinvexo.egrio.service = {\n\tpath = (submitted by smd.100)\n\ttype = Submitted\n\tmanaged_by = com.apple.xpc.ServiceManagement\n}";
        let daemon = "system/com.xinvexo.egrio.service = {\n\tpath = /Library/LaunchDaemons/com.xinvexo.egrio.service.plist\n\ttype = LaunchDaemon\n}";
        assert!(job_managed_by_sm_app_service(macos_13));
        assert!(job_managed_by_sm_app_service(macos_27));
        assert!(!job_managed_by_sm_app_service(daemon));
    }
}
