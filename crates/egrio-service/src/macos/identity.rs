//! Who may control the macOS service, and verified self-updating of the
//! installed LaunchDaemon binary:
//! - `root` (`uid == 0`), which could make the network changes itself.
//! - When the service is signed by an Apple Developer team (`SMAppService`),
//!   the `Egrio` app signed by that same team.
//! - When the service is ad-hoc signed and running from the root-owned
//!   LaunchDaemon path ([`MACOS_DAEMON_EXECUTABLE`]), an `Egrio` app running
//!   under a listed UID ([`MACOS_DAEMON_ALLOWED_UIDS`]) whose live dynamic
//!   `cdhash` (`LOCAL_PEERTOKEN` -> `kSecCodeInfoUnique`) matches a valid
//!   Ed25519 [`egrio_platform_macos::MacosPublisherAttestation`] signed by
//!   [`egrio_platform_macos::MACOS_PUBLISHER_PUBLIC_KEY`] (or an
//!   administrator-registered developer key in [`MACOS_DAEMON_TRUSTED_KEYS`]).
//!
//! When an admitted ad-hoc bundle carries a verified `egrio-service` binary
//! whose SHA-256 differs from the installed LaunchDaemon (at a version `>=`
//! this service's version), the service reads, hashes, stages, signature-checks
//! and atomically replaces [`MACOS_DAEMON_EXECUTABLE`] so `host.rs` can exit
//! cleanly once idle and let `launchd` start the updated copy without prompting.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use egrio_platform_macos::{
    macos_adhoc_client_requirement, macos_process_team_identifier, macos_read_bundle_attestation,
    macos_service_allowed_uids, macos_team_client_requirement, macos_trusted_public_keys,
    macos_verify_audit_token_guest, release_version_allows_update, sha256_bytes,
    MACOS_AUDIT_TOKEN_BYTES, MACOS_DAEMON_ALLOWED_UIDS, MACOS_DAEMON_EXECUTABLE,
    MACOS_DAEMON_TRUSTED_KEYS, MACOS_SERVICE_BUNDLE_PROGRAM,
};

use super::install::install_verified_service_binary;
use crate::unix::{PeerCredentials, PeerPolicy};

/// `sys/un.h`
const LOCAL_PEERTOKEN: libc::c_int = 0x006;
const MAX_STATE_FILE_BYTES: u64 = 16 * 1024;

#[derive(Debug)]
struct DaemonPolicyConfig {
    allowed_uids_path: PathBuf,
    trusted_keys_path: PathBuf,
    daemon_executable_path: PathBuf,
    owner_uid: u32,
    owner_gid: u32,
    running_version: String,
    /// Digest of the running helper. Once it stages a replacement, it leaves
    /// further updates to the next process, even if a tunnel keeps it alive.
    running_service_sha256: Mutex<Option<[u8; 32]>>,
}

#[derive(Debug)]
enum PolicySource {
    Team(String),
    LaunchDaemon(DaemonPolicyConfig),
    RootOnly,
}

#[derive(Debug)]
pub struct SignedPeers {
    source: PolicySource,
}

impl SignedPeers {
    /// Builds the peer policy for the running service process.
    pub fn of_this_service() -> Self {
        if let Some(team) = macos_process_team_identifier() {
            return Self {
                source: PolicySource::Team(macos_team_client_requirement(team)),
            };
        }
        if running_as_root_daemon() {
            let current_sha256 = fs::read(MACOS_DAEMON_EXECUTABLE)
                .ok()
                .map(|bytes| sha256_bytes(&bytes));
            return Self {
                source: PolicySource::LaunchDaemon(DaemonPolicyConfig {
                    allowed_uids_path: PathBuf::from(MACOS_DAEMON_ALLOWED_UIDS),
                    trusted_keys_path: PathBuf::from(MACOS_DAEMON_TRUSTED_KEYS),
                    daemon_executable_path: PathBuf::from(MACOS_DAEMON_EXECUTABLE),
                    owner_uid: 0,
                    owner_gid: 0,
                    running_version: env!("CARGO_PKG_VERSION").to_string(),
                    running_service_sha256: Mutex::new(current_sha256),
                }),
            };
        }
        eprintln!(
            "egrio-service: no team signature and not running from {MACOS_DAEMON_EXECUTABLE}; only root may connect"
        );
        Self {
            source: PolicySource::RootOnly,
        }
    }

    #[cfg(test)]
    fn launch_daemon_for_test(
        allowed_uids_path: PathBuf,
        trusted_keys_path: PathBuf,
        daemon_executable_path: PathBuf,
        owner_uid: u32,
        owner_gid: u32,
        running_version: &str,
    ) -> Self {
        let current_sha256 = fs::read(&daemon_executable_path)
            .ok()
            .map(|bytes| sha256_bytes(&bytes));
        Self {
            source: PolicySource::LaunchDaemon(DaemonPolicyConfig {
                allowed_uids_path,
                trusted_keys_path,
                daemon_executable_path,
                owner_uid,
                owner_gid,
                running_version: running_version.to_string(),
                running_service_sha256: Mutex::new(current_sha256),
            }),
        }
    }
}

impl PeerPolicy for SignedPeers {
    fn authorize(&self, stream: &UnixStream, peer: &PeerCredentials) -> Result<(), String> {
        if peer.uid == 0 {
            return Ok(());
        }
        let refused = |why: String| {
            format!(
                "process {} may not control the Egrio service: {why}",
                peer.pid
            )
        };
        let token = match audit_token(stream) {
            Ok(token) => token,
            Err(error) => return Err(refused(format!("its audit token is unreadable: {error}"))),
        };
        match &self.source {
            PolicySource::Team(requirement) => {
                macos_verify_audit_token_guest(&token, requirement, false)
                    .map(drop)
                    .map_err(refused)
            }
            PolicySource::LaunchDaemon(config) => {
                authorize_and_maybe_self_update(&token, peer, config).map_err(refused)
            }
            PolicySource::RootOnly => Err(refused(
                "the service is neither team-signed nor running as the installed LaunchDaemon"
                    .into(),
            )),
        }
    }
}

fn authorize_and_maybe_self_update(
    token: &[u8; MACOS_AUDIT_TOKEN_BYTES],
    peer: &PeerCredentials,
    config: &DaemonPolicyConfig,
) -> Result<(), String> {
    let allowed_text = read_owned_state_file(&config.allowed_uids_path, config.owner_uid, false)?
        .unwrap_or_default();
    if !macos_service_allowed_uids(&allowed_text).contains(&peer.uid) {
        return Err(format!(
            "uid {} is not allowed to control the Egrio service",
            peer.uid
        ));
    }

    let extra_keys = read_owned_state_file(&config.trusted_keys_path, config.owner_uid, true)?
        .map(|text| macos_trusted_public_keys(&text))
        .unwrap_or_default();

    let guest = macos_verify_audit_token_guest(token, &macos_adhoc_client_requirement(), true)?;
    let attestation = macos_read_bundle_attestation(&guest.path)?;
    attestation.verify_app(&guest.cdhash, &extra_keys)?;

    maybe_self_update_service(config, &guest.path, &attestation);
    Ok(())
}

fn maybe_self_update_service(
    config: &DaemonPolicyConfig,
    bundle_path: &Path,
    attestation: &egrio_platform_macos::MacosPublisherAttestation,
) {
    let mut running_sha = config
        .running_service_sha256
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if running_sha.is_none_or(|digest| digest == attestation.service_sha256)
        || !release_version_allows_update(&config.running_version, &attestation.version)
    {
        return;
    }

    let candidate_path = bundle_path.join(MACOS_SERVICE_BUNDLE_PROGRAM);
    match install_verified_service_binary(
        &candidate_path,
        &config.daemon_executable_path,
        config.owner_uid,
        config.owner_gid,
        attestation,
    ) {
        Ok(changed) => {
            *running_sha = None;
            if changed {
                eprintln!(
                    "egrio-service: verified and staged updated service binary (version {})",
                    attestation.version
                );
            }
        }
        Err(error) => {
            eprintln!("egrio-service: rejected bundled service update: {error}");
        }
    }
}

fn running_as_root_daemon() -> bool {
    let Ok(current) = std::env::current_exe() else {
        return false;
    };
    let (Ok(current_meta), Ok(daemon_meta)) =
        (fs::metadata(current), fs::metadata(MACOS_DAEMON_EXECUTABLE))
    else {
        return false;
    };
    current_meta.dev() == daemon_meta.dev()
        && current_meta.ino() == daemon_meta.ino()
        && daemon_meta.uid() == 0
        && (daemon_meta.mode() & 0o022) == 0
}

fn read_owned_state_file(
    path: &Path,
    owner_uid: u32,
    optional: bool,
) -> Result<Option<String>, String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    let parent_meta = fs::symlink_metadata(parent)
        .map_err(|error| format!("cannot inspect {}: {error}", parent.display()))?;
    if !parent_meta.file_type().is_dir() {
        return Err(format!("{} is not a directory", parent.display()));
    }
    if parent_meta.uid() != owner_uid {
        return Err(format!(
            "{} is owned by uid {}, expected {owner_uid}",
            parent.display(),
            parent_meta.uid()
        ));
    }
    if (parent_meta.mode() & 0o022) != 0 {
        return Err(format!(
            "{} is writable by group or others",
            parent.display()
        ));
    }

    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if optional && error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("cannot open {}: {error}", path.display())),
    };
    let meta = file
        .metadata()
        .map_err(|error| format!("cannot inspect {}: {error}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.uid() != owner_uid {
        return Err(format!(
            "{} is owned by uid {}, expected {owner_uid}",
            path.display(),
            meta.uid()
        ));
    }
    if (meta.mode() & 0o022) != 0 {
        return Err(format!("{} is writable by group or others", path.display()));
    }
    if meta.len() > MAX_STATE_FILE_BYTES {
        return Err(format!("{} exceeds the size limit", path.display()));
    }

    let mut text = String::new();
    file.take(MAX_STATE_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    Ok(Some(text))
}

fn audit_token(stream: &UnixStream) -> std::io::Result<[u8; MACOS_AUDIT_TOKEN_BYTES]> {
    let mut token = [0u8; MACOS_AUDIT_TOKEN_BYTES];
    let mut length = MACOS_AUDIT_TOKEN_BYTES as libc::socklen_t;
    // SAFETY: getsockopt writes at most `length` bytes into `token`.
    let got = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            LOCAL_PEERTOKEN,
            token.as_mut_ptr().cast(),
            &mut length,
        )
    };
    if got != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if length as usize != MACOS_AUDIT_TOKEN_BYTES {
        return Err(std::io::Error::other("short audit token"));
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    use egrio_platform_macos::{
        generate_ed25519_seed, macos_attest_bundle, macos_service_allowed_uids_list,
        macos_trusted_public_keys_list, MACOS_APP_IDENTIFIER, MACOS_BUNDLE_ATTESTATION_REL_PATH,
    };

    use super::*;
    use crate::unix::peer_credentials;

    const CHILD_CONNECT_ENV: &str = "EGRIO_TEST_ADHOC_PEER_SOCKET";

    fn stage_adhoc_test_bundle(
        dir: &Path,
        name: &str,
        identifier: &str,
        extra_resource: &[u8],
        service_sign_id: &str,
    ) -> PathBuf {
        let app = dir.join(format!("{name}.app"));
        let macos = app.join("Contents/MacOS");
        let resources = app.join("Contents/Resources");
        fs::create_dir_all(&macos).unwrap();
        fs::create_dir_all(&resources).unwrap();
        fs::copy(std::env::current_exe().unwrap(), macos.join("egrio")).unwrap();
        fs::copy("/usr/bin/true", macos.join("egrio-service")).unwrap();
        fs::write(resources.join("stamp.bin"), extra_resource).unwrap();
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\"><dict>\n\
<key>CFBundleExecutable</key><string>egrio</string>\n\
<key>CFBundleIdentifier</key><string>{identifier}</string>\n\
</dict></plist>\n"
        );
        fs::write(app.join("Contents/Info.plist"), plist).unwrap();
        let status_svc = Command::new("codesign")
            .args([
                "--force",
                "--sign",
                "-",
                "--options",
                "runtime",
                "--identifier",
                service_sign_id,
            ])
            .arg(macos.join("egrio-service"))
            .status()
            .unwrap();
        assert!(status_svc.success());
        let status_app = Command::new("codesign")
            .args(["--force", "--sign", "-", "--options", "runtime"])
            .arg(&app)
            .status()
            .unwrap();
        assert!(status_app.success());
        app
    }

    #[test]
    fn adhoc_peer_child_entry() {
        let Ok(socket) = std::env::var(CHILD_CONNECT_ENV) else {
            return;
        };
        let mut stream = UnixStream::connect(socket).unwrap();
        let mut reply = [0u8; 2];
        let n = stream.read(&mut reply).unwrap();
        assert_eq!(&reply[..n], b"ok");
    }

    #[test]
    fn publisher_attestation_verifies_dynamic_cdhash_blocks_forgeries_and_self_updates_daemon() {
        let own_uid = unsafe { libc::geteuid() };
        let own_gid = unsafe { libc::getegid() };
        if own_uid == 0 {
            return;
        }
        let root = std::env::temp_dir().join(format!("egrio-macos-peer-{}", uuid::Uuid::new_v4()));
        let state_dir = root.join("state");
        let helper_dir = root.join("helper");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&helper_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&helper_dir, fs::Permissions::from_mode(0o755)).unwrap();

        let trusted_seed = generate_ed25519_seed().unwrap();
        let rogue_seed = generate_ed25519_seed().unwrap();

        // V1 (0.1.0) and V2 (0.2.0) signed by trusted publisher key; forged apps try to spoof com.xinvexo.egrio!
        let app_v1 = stage_adhoc_test_bundle(
            &root,
            "EgrioV1",
            MACOS_APP_IDENTIFIER,
            b"v1",
            "com.xinvexo.egrio.service.v1",
        );
        let att_v1 = macos_attest_bundle(&app_v1, &trusted_seed, "0.1.0", false).unwrap();

        let app_v2 = stage_adhoc_test_bundle(
            &root,
            "EgrioV2",
            MACOS_APP_IDENTIFIER,
            b"v2-upgraded",
            "com.xinvexo.egrio.service.v2",
        );
        let att_v2 = macos_attest_bundle(&app_v2, &trusted_seed, "0.2.0", false).unwrap();
        assert_ne!(att_v1.app_cdhash, att_v2.app_cdhash);
        assert_ne!(att_v1.service_sha256, att_v2.service_sha256);

        // Forged 1: signed with rogue Ed25519 key
        let app_rogue_key = stage_adhoc_test_bundle(
            &root,
            "EgrioRogueKey",
            MACOS_APP_IDENTIFIER,
            b"rogue-key",
            "com.xinvexo.egrio.service.rogue",
        );
        macos_attest_bundle(&app_rogue_key, &rogue_seed, "0.2.0", false).unwrap();

        // Forged 2: steals V1's valid publisher locversion.plist into a different ad-hoc com.xinvexo.egrio app!
        let app_stolen_sig = stage_adhoc_test_bundle(
            &root,
            "EgrioStolenSig",
            MACOS_APP_IDENTIFIER,
            b"attacker-payload",
            "com.xinvexo.egrio.service.v1",
        );
        let stolen_dest = app_stolen_sig.join(MACOS_BUNDLE_ATTESTATION_REL_PATH);
        fs::create_dir_all(stolen_dest.parent().unwrap()).unwrap();
        fs::copy(app_v1.join(MACOS_BUNDLE_ATTESTATION_REL_PATH), &stolen_dest).unwrap();

        // Downgrade bundle (0.0.9 < running 0.1.0): admitted as valid peer, must NOT overwrite newer daemon!
        let app_downgrade = stage_adhoc_test_bundle(
            &root,
            "EgrioOld",
            MACOS_APP_IDENTIFIER,
            b"old-0.0.9",
            "com.xinvexo.egrio.service.old",
        );
        macos_attest_bundle(&app_downgrade, &trusted_seed, "0.0.9", false).unwrap();

        // Seed initial V1 daemon binary on disk
        let daemon_bin = helper_dir.join("com.xinvexo.egrio.service");
        fs::copy(app_v1.join("Contents/MacOS/egrio-service"), &daemon_bin).unwrap();
        fs::set_permissions(&daemon_bin, fs::Permissions::from_mode(0o755)).unwrap();
        let initial_ino = fs::metadata(&daemon_bin).unwrap().ino();

        let uids_file = state_dir.join("allowed-uids");
        fs::write(&uids_file, macos_service_allowed_uids_list(&[own_uid])).unwrap();
        fs::set_permissions(&uids_file, fs::Permissions::from_mode(0o644)).unwrap();

        let keys_file = state_dir.join("trusted-public-keys");
        fs::write(
            &keys_file,
            macos_trusted_public_keys_list(&[att_v1.public_key]),
        )
        .unwrap();
        fs::set_permissions(&keys_file, fs::Permissions::from_mode(0o644)).unwrap();

        let socket_path = PathBuf::from(format!("/tmp/egrio-peer-{}.sock", std::process::id()));
        let _ = fs::remove_file(&socket_path);
        let listener = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
        let policy = SignedPeers::launch_daemon_for_test(
            uids_file,
            keys_file,
            daemon_bin.clone(),
            own_uid,
            own_gid,
            "0.1.0",
        );

        let check_bundle = |app: &Path| -> Result<(), String> {
            let exe = app.join("Contents/MacOS/egrio");
            let mut child = Command::new(exe)
                .args(["--exact", "macos::identity::tests::adhoc_peer_child_entry"])
                .env(CHILD_CONNECT_ENV, &socket_path)
                .spawn()
                .unwrap();
            let (mut stream, _) = listener.accept().unwrap();
            let peer = peer_credentials(&stream).unwrap();
            let outcome = policy.authorize(&stream, &peer);
            let _ = std::io::Write::write_all(&mut stream, b"ok");
            drop(stream);
            let status = child.wait().unwrap();
            assert!(status.success());
            outcome
        };

        // 1. V1 admitted; daemon binary unchanged.
        check_bundle(&app_v1).expect("V1 must be admitted");
        assert_eq!(fs::metadata(&daemon_bin).unwrap().ino(), initial_ino);

        // 2. Rogue key rejected!
        let err = check_bundle(&app_rogue_key).expect_err("rogue key must be rejected");
        assert!(err.contains("not trusted"), "{err}");

        // 3. Stolen publisher attestation in modified com.xinvexo.egrio bundle rejected!
        let err = check_bundle(&app_stolen_sig)
            .expect_err("forged bundle with stolen attestation must be rejected");
        assert!(err.contains("cdhash does not match"), "{err}");

        // 4. Older 0.0.9 bundle admitted, but does NOT downgrade the 0.1.0 daemon binary!
        check_bundle(&app_downgrade).expect("valid older bundle is admitted");
        assert_eq!(
            sha256_bytes(&fs::read(&daemon_bin).unwrap()),
            att_v1.service_sha256,
            "older version must never downgrade installed daemon"
        );

        // 5. Upgraded V2 (0.2.0) admitted AND atomically self-updates daemon_bin to V2's egrio-service!
        check_bundle(&app_v2).expect("upgraded V2 must be admitted");
        let updated_meta = fs::metadata(&daemon_bin).unwrap();
        assert_ne!(
            updated_meta.ino(),
            initial_ino,
            "daemon binary inode must rotate via atomic rename"
        );
        assert_eq!(
            sha256_bytes(&fs::read(&daemon_bin).unwrap()),
            att_v2.service_sha256,
            "installed daemon must now match V2's verified egrio-service"
        );

        // An active tunnel can keep V1 running until after another V1 client connects.
        check_bundle(&app_v1).expect("V1 may still use the running service");
        assert_eq!(
            fs::metadata(&daemon_bin).unwrap().ino(),
            updated_meta.ino(),
            "the pending V2 binary must survive an older client's connection"
        );

        let _ = fs::remove_file(&socket_path);
        let _ = fs::remove_dir_all(root);
    }
}
