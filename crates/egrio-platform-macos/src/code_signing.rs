//! Code-signing queries, bundle attestation, and dynamic peer verification
//! backed by `Security.framework` (`SecCode.h`, `SecStaticCode.h`,
//! `SecRequirement.h`, `CSCommon.h`).
//!
//! Team-signed builds (`Developer ID Application`, `Apple Development`) carry a
//! `kSecCodeInfoTeamIdentifier`, use `SMAppService`, and omit self-updates.
//! Ad-hoc builds (`codesign --sign - --options runtime`) carry no team
//! identifier, embed a publisher-signed [`MacosPublisherAttestation`] at
//! [`MACOS_BUNDLE_ATTESTATION_REL_PATH`], and verify both the peer's live
//! dynamic `cdhash` (`LOCAL_PEERTOKEN` -> `kSecCodeInfoUnique`) and bundled
//! `egrio-service` binary against that Ed25519 attestation.

use std::ffi::c_void;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr;
use std::sync::OnceLock;

use core_foundation::base::{CFRelease, CFType, TCFType};
use core_foundation::data::CFData;
use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
use core_foundation::number::CFNumber;
use core_foundation::string::{CFString, CFStringRef};
use core_foundation::url::{CFURLRef, CFURL};

use crate::attestation::{
    sha256_bytes, MacosPublisherAttestation, MACOS_PUBLISHER_PUBLIC_KEY, MAX_ATTESTATION_FILE_BYTES,
};
use crate::service_layout::{
    MACOS_APP_IDENTIFIER, MACOS_BUNDLE_ATTESTATION_REL_PATH, MACOS_SERVICE_BUNDLE_PROGRAM,
    MACOS_SERVICE_LABEL,
};

const DEFAULT_FLAGS: u32 = 0;
/// `Security/CSCommon.h` `kSecCSCheckAllArchitectures`
const CHECK_ALL_ARCHITECTURES: u32 = 1 << 0;
/// `Security/CSCommon.h` `kSecCSSigningInformation`
const SIGNING_INFORMATION: u32 = 1 << 1;
/// `Security/CSCommon.h` `SecCodeSignatureFlags::kSecCodeSignatureRuntime`
const HARDENED_RUNTIME_FLAG: u32 = 0x0001_0000;
/// `bsm/audit.h` `audit_token_t`: eight 32-bit words.
pub const MACOS_AUDIT_TOKEN_BYTES: usize = 32;

/// Verified identity and `cdhash` of an on-disk or live Mach-O / bundle object.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MacosVerifiedCode {
    pub path: PathBuf,
    pub identifier: String,
    pub cdhash: Vec<u8>,
}

#[link(name = "Security", kind = "framework")]
extern "C" {
    fn SecCodeCopySelf(flags: u32, self_code: *mut *const c_void) -> i32;
    fn SecCodeCopyGuestWithAttributes(
        host: *const c_void,
        attributes: CFDictionaryRef,
        flags: u32,
        guest: *mut *const c_void,
    ) -> i32;
    fn SecCodeCheckValidity(code: *const c_void, flags: u32, requirement: *const c_void) -> i32;
    fn SecCodeCopyPath(static_code: *const c_void, flags: u32, path: *mut CFURLRef) -> i32;
    fn SecStaticCodeCreateWithPath(
        path: CFURLRef,
        flags: u32,
        static_code: *mut *const c_void,
    ) -> i32;
    fn SecStaticCodeCheckValidity(
        static_code: *const c_void,
        flags: u32,
        requirement: *const c_void,
    ) -> i32;
    fn SecCodeCopySigningInformation(
        code: *const c_void,
        flags: u32,
        information: *mut CFDictionaryRef,
    ) -> i32;
    fn SecRequirementCreateWithString(
        text: CFStringRef,
        flags: u32,
        requirement: *mut *const c_void,
    ) -> i32;

    static kSecGuestAttributeAudit: CFStringRef;
    static kSecCodeInfoEntitlements: CFStringRef;
    static kSecCodeInfoFlags: CFStringRef;
    static kSecCodeInfoIdentifier: CFStringRef;
    static kSecCodeInfoTeamIdentifier: CFStringRef;
    static kSecCodeInfoUnique: CFStringRef;
}

struct CfObject(*const c_void);

impl CfObject {
    fn from_created(ptr: *const c_void, status: i32, what: &str) -> Result<Self, String> {
        if status != 0 {
            return Err(format!("{what} failed (OSStatus {status})"));
        }
        if ptr.is_null() {
            return Err(format!("{what} returned null"));
        }
        Ok(Self(ptr))
    }

    fn as_ptr(&self) -> *const c_void {
        self.0
    }
}

impl Drop for CfObject {
    fn drop(&mut self) {
        // SAFETY: `self.0` came from a `Create`/`Copy` Security.framework call.
        unsafe { CFRelease(self.0) };
    }
}

/// Whether the running process has effective `uid == 0`.
pub fn macos_effective_uid_is_root() -> bool {
    // SAFETY: `geteuid(2)` has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// Real user ID (`getuid(2)`) of the running process.
pub fn macos_real_uid() -> u32 {
    // SAFETY: `getuid(2)` has no preconditions.
    unsafe { libc::getuid() }
}

/// Whether `launchctl print-disabled system` reports [`MACOS_SERVICE_LABEL`]
/// disabled by the user in System Settings > General > Login Items & Extensions.
pub fn macos_daemon_disabled_in_login_items() -> bool {
    let Ok(output) = Command::new("launchctl")
        .args(["print-disabled", "system"])
        .output()
    else {
        return false;
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let needle = format!("\"{MACOS_SERVICE_LABEL}\" => disabled");
    text.lines().any(|line| line.trim() == needle)
}

/// Whether `launchctl print system/com.xinvexo.egrio.service` reports a loaded
/// launchd job (including one currently respawning across `ThrottleInterval`).
pub fn macos_daemon_job_is_loaded() -> bool {
    let target = format!("system/{MACOS_SERVICE_LABEL}");
    Command::new("launchctl")
        .args(["print", &target])
        .output()
        .is_ok_and(|output| output.status.success())
}

/// Returns the running process's `TeamIdentifier`, or `None` when unsigned or
/// ad-hoc signed (`--sign -`).
pub fn macos_process_team_identifier() -> Option<&'static str> {
    static TEAM: OnceLock<Option<String>> = OnceLock::new();
    TEAM.get_or_init(|| {
        let code = self_code().ok()?;
        let dict = signing_dictionary(code.as_ptr()).ok()?;
        dictionary_string(&dict, unsafe { kSecCodeInfoTeamIdentifier })
    })
    .as_deref()
}

/// Validates the static signature at `path` and returns its `TeamIdentifier`,
/// or `None` when it is ad-hoc signed.
pub fn macos_static_team_identifier(path: &Path) -> Result<Option<String>, String> {
    let (code, _) = validated_static_code(path)?;
    let dict = signing_dictionary(code.as_ptr())?;
    Ok(dictionary_string(&dict, unsafe {
        kSecCodeInfoTeamIdentifier
    }))
}

/// Validates an ad-hoc Mach-O executable or `.app` bundle on disk: checks static
/// signature validity across all architectures, absence of a team identifier,
/// `expected_identifier` (when provided), Hardened Runtime
/// (`kSecCodeSignatureRuntime`), absence of entitlements, and returns its
/// canonical path, identifier, and `kSecCodeInfoUnique` `cdhash`.
pub fn macos_verify_static_adhoc_code(
    path: &Path,
    expected_identifier: Option<&str>,
) -> Result<MacosVerifiedCode, String> {
    let (code, clean) = validated_static_code(path)?;
    let subject = clean.display().to_string();
    let dict = signing_dictionary(code.as_ptr())?;
    if let Some(team) = dictionary_string(&dict, unsafe { kSecCodeInfoTeamIdentifier }) {
        return Err(format!(
            "{subject} carries TeamIdentifier '{team}', expected ad-hoc signature"
        ));
    }
    let identifier = dictionary_string(&dict, unsafe { kSecCodeInfoIdentifier })
        .ok_or_else(|| format!("{subject} carries no code-signing identifier"))?;
    if let Some(expected) = expected_identifier {
        if identifier != expected {
            return Err(format!(
                "{subject} has code-signing identifier '{identifier}', expected '{expected}'"
            ));
        }
    }
    ensure_hardened_and_unentitled(&dict, &subject)?;
    let cdhash = dictionary_cdhash(&dict, &subject)?;
    Ok(MacosVerifiedCode {
        path: clean,
        identifier,
        cdhash,
    })
}

/// Signs and writes the publisher Ed25519 attestation into `bundle_path` at
/// [`MACOS_BUNDLE_ATTESTATION_REL_PATH`], then re-verifies the bundle's static
/// code signature and attestation end-to-end.
pub fn macos_attest_bundle(
    bundle_path: &Path,
    seed: &[u8; 32],
    version: &str,
    require_official_publisher_key: bool,
) -> Result<MacosPublisherAttestation, String> {
    let app_code = macos_verify_static_adhoc_code(bundle_path, Some(MACOS_APP_IDENTIFIER))?;
    let service_path = app_code.path.join(MACOS_SERVICE_BUNDLE_PROGRAM);
    let service_code = macos_verify_static_adhoc_code(&service_path, None)?;
    let service_bytes = fs::read(&service_path)
        .map_err(|error| format!("failed to read {}: {error}", service_path.display()))?;
    let service_sha256 = sha256_bytes(&service_bytes);

    let attestation = MacosPublisherAttestation::sign(
        seed,
        version,
        &app_code.cdhash,
        &service_code.cdhash,
        service_sha256,
    )?;
    if require_official_publisher_key && attestation.public_key != MACOS_PUBLISHER_PUBLIC_KEY {
        return Err(
            "EGRIO_MACOS_PUBLISHER_KEY does not match the compiled-in MACOS_PUBLISHER_PUBLIC_KEY"
                .into(),
        );
    }

    let attestation_path = app_code.path.join(MACOS_BUNDLE_ATTESTATION_REL_PATH);
    if let Some(parent) = attestation_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("failed to create {}: {error}", parent.display()))?;
    }
    let xml = attestation.to_plist_xml()?;
    fs::write(&attestation_path, xml)
        .map_err(|error| format!("failed to write {}: {error}", attestation_path.display()))?;

    // Verify that writing the omitted plist left the strict bundle signature and cdhash intact.
    let read_back = macos_read_bundle_attestation(&app_code.path)?;
    let app = macos_verify_static_adhoc_code(&app_code.path, Some(MACOS_APP_IDENTIFIER))?;
    read_back.verify_app(&app.cdhash, &[attestation.public_key])?;
    if read_back != attestation {
        return Err("publisher attestation read-back mismatch".into());
    }
    Ok(attestation)
}

/// Reads `<bundle_path>/Contents/Resources/Base.lproj/locversion.plist` without
/// following symlinks and parses its fields (caller verifies the signature).
pub fn macos_read_bundle_attestation(
    bundle_path: &Path,
) -> Result<MacosPublisherAttestation, String> {
    let path = bundle_path.join(MACOS_BUNDLE_ATTESTATION_REL_PATH);
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|error| {
            format!(
                "missing or unreadable publisher attestation {}: {error}",
                path.display()
            )
        })?;
    let meta = file
        .metadata()
        .map_err(|error| format!("cannot inspect {}: {error}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.len() > MAX_ATTESTATION_FILE_BYTES {
        return Err(format!("{} exceeds the size limit", path.display()));
    }
    let mut xml = String::new();
    file.take(MAX_ATTESTATION_FILE_BYTES + 1)
        .read_to_string(&mut xml)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    MacosPublisherAttestation::from_plist_xml(&xml)
}

/// Validates an ad-hoc `Egrio.app` bundle on disk together with its publisher
/// attestation (`app_cdhash`, `service_cdhash`, `service_sha256`, and Ed25519
/// signature).
pub fn macos_verify_bundle_attestation(
    bundle_path: &Path,
    extra_trusted_keys: &[[u8; 32]],
) -> Result<MacosPublisherAttestation, String> {
    let app_code = macos_verify_static_adhoc_code(bundle_path, Some(MACOS_APP_IDENTIFIER))?;
    let service_path = app_code.path.join(MACOS_SERVICE_BUNDLE_PROGRAM);
    let service_code = macos_verify_static_adhoc_code(&service_path, None)?;
    let service_bytes = fs::read(&service_path)
        .map_err(|error| format!("failed to read {}: {error}", service_path.display()))?;
    let service_sha256 = sha256_bytes(&service_bytes);

    let attestation = macos_read_bundle_attestation(&app_code.path)?;
    attestation.verify_app(&app_code.cdhash, extra_trusted_keys)?;
    if service_code.cdhash != attestation.service_cdhash {
        return Err("egrio-service cdhash does not match its publisher attestation".into());
    }
    if service_sha256 != attestation.service_sha256 {
        return Err("egrio-service SHA-256 does not match its publisher attestation".into());
    }
    Ok(attestation)
}

/// Resolves the live peer process from its kernel `audit_token`
/// (`LOCAL_PEERTOKEN`), verifies its dynamic validity against `requirement_text`
/// (`SecCodeCheckValidity`), optionally enforces Hardened Runtime and empty
/// entitlements, and returns the guest's on-disk bundle/code path, identifier,
/// and live dynamic `cdhash` (`kSecCodeInfoUnique`).
pub fn macos_verify_audit_token_guest(
    audit_token: &[u8; MACOS_AUDIT_TOKEN_BYTES],
    requirement_text: &str,
    require_hardened_unentitled: bool,
) -> Result<MacosVerifiedCode, String> {
    let requirement_cf = CFString::new(requirement_text);
    let mut raw_requirement = ptr::null();
    // SAFETY: `requirement_cf` is a live `CFString`; `raw_requirement` receives a retained ref.
    let req_status = unsafe {
        SecRequirementCreateWithString(
            requirement_cf.as_concrete_TypeRef(),
            DEFAULT_FLAGS,
            &mut raw_requirement,
        )
    };
    let requirement = CfObject::from_created(
        raw_requirement,
        req_status,
        "SecRequirementCreateWithString",
    )
    .map_err(|error| format!("the code requirement is invalid: {error}"))?;

    // SAFETY: `kSecGuestAttributeAudit` is a static `CFStringRef` exported by Security.framework.
    let audit_key = unsafe { CFString::wrap_under_get_rule(kSecGuestAttributeAudit) };
    let audit_data = CFData::from_buffer(audit_token);
    let attributes = CFDictionary::from_CFType_pairs(&[(audit_key, audit_data.as_CFType())]);

    let mut raw_guest = ptr::null();
    // SAFETY: null host queries system-wide guest processes; `attributes` is a live dictionary.
    let guest_status = unsafe {
        SecCodeCopyGuestWithAttributes(
            ptr::null(),
            attributes.as_concrete_TypeRef(),
            DEFAULT_FLAGS,
            &mut raw_guest,
        )
    };
    let guest = CfObject::from_created(raw_guest, guest_status, "SecCodeCopyGuestWithAttributes")
        .map_err(|error| format!("its code is unknown: {error}"))?;

    // SAFETY: `guest` and `requirement` are valid Security.framework objects.
    let validity =
        unsafe { SecCodeCheckValidity(guest.as_ptr(), DEFAULT_FLAGS, requirement.as_ptr()) };
    if validity != 0 {
        return Err(format!(
            "it does not satisfy the authorized Egrio code requirement (OSStatus {validity})"
        ));
    }

    let dict = signing_dictionary(guest.as_ptr())?;
    if require_hardened_unentitled {
        ensure_hardened_and_unentitled(&dict, "it")?;
    }
    let identifier = dictionary_string(&dict, unsafe { kSecCodeInfoIdentifier })
        .ok_or_else(|| "it carries no code-signing identifier".to_string())?;
    let cdhash = dictionary_cdhash(&dict, "it")?;
    let path = code_path(guest.as_ptr())?;
    Ok(MacosVerifiedCode {
        path,
        identifier,
        cdhash,
    })
}

fn self_code() -> Result<CfObject, String> {
    let mut code = ptr::null();
    // SAFETY: `SecCodeCopySelf` writes a retained `SecCodeRef` on success.
    let status = unsafe { SecCodeCopySelf(DEFAULT_FLAGS, &mut code) };
    CfObject::from_created(code, status, "SecCodeCopySelf")
}

fn code_path(code: *const c_void) -> Result<PathBuf, String> {
    let mut raw_url: CFURLRef = ptr::null();
    // SAFETY: `code` is a valid `SecCodeRef` or `SecStaticCodeRef`.
    let status = unsafe { SecCodeCopyPath(code, DEFAULT_FLAGS, &mut raw_url) };
    if status != 0 || raw_url.is_null() {
        return Err(format!("SecCodeCopyPath failed (OSStatus {status})"));
    }
    // SAFETY: `raw_url` was created by `SecCodeCopyPath`.
    let url = unsafe { CFURL::wrap_under_create_rule(raw_url) };
    url.to_path()
        .ok_or_else(|| "SecCodeCopyPath returned a non-filesystem URL".to_string())
}

fn validated_static_code(path: &Path) -> Result<(CfObject, PathBuf), String> {
    // `SecStaticCode.h` requires cleaning embedded `..` or symlinks first.
    let clean = std::fs::canonicalize(path)
        .map_err(|error| format!("failed to resolve {}: {error}", path.display()))?;
    let is_dir = clean.is_dir();
    let url = CFURL::from_path(&clean, is_dir)
        .ok_or_else(|| format!("failed to build CFURL for {}", clean.display()))?;
    let mut static_code = ptr::null();
    // SAFETY: `url` is a live file URL; `static_code` receives a retained ref.
    let status = unsafe {
        SecStaticCodeCreateWithPath(url.as_concrete_TypeRef(), DEFAULT_FLAGS, &mut static_code)
    };
    let code = CfObject::from_created(
        static_code,
        status,
        &format!("SecStaticCodeCreateWithPath({})", clean.display()),
    )?;
    // SAFETY: `code` is a valid `SecStaticCodeRef`.
    let validity =
        unsafe { SecStaticCodeCheckValidity(code.as_ptr(), CHECK_ALL_ARCHITECTURES, ptr::null()) };
    if validity != 0 {
        return Err(format!(
            "{} does not carry a valid code signature (OSStatus {validity})",
            clean.display()
        ));
    }
    Ok((code, clean))
}

fn signing_dictionary(code: *const c_void) -> Result<CFDictionary<CFString, CFType>, String> {
    let mut raw: CFDictionaryRef = ptr::null();
    // SAFETY: `code` is a live `SecCodeRef`/`SecStaticCodeRef` already checked for validity.
    let status = unsafe { SecCodeCopySigningInformation(code, SIGNING_INFORMATION, &mut raw) };
    if status != 0 || raw.is_null() {
        return Err(format!(
            "SecCodeCopySigningInformation failed (OSStatus {status})"
        ));
    }
    // SAFETY: `raw` was created by `SecCodeCopySigningInformation`.
    Ok(unsafe { CFDictionary::wrap_under_create_rule(raw) })
}

fn dictionary_string(
    dictionary: &CFDictionary<CFString, CFType>,
    key_ref: CFStringRef,
) -> Option<String> {
    // SAFETY: `key_ref` is a static `CFStringRef` exported by Security.framework.
    let key = unsafe { CFString::wrap_under_get_rule(key_ref) };
    dictionary
        .find(&key)
        .and_then(|value| value.downcast::<CFString>())
        .map(|value| value.to_string())
        .filter(|value| !value.trim().is_empty())
}

fn dictionary_cdhash(
    dictionary: &CFDictionary<CFString, CFType>,
    subject: &str,
) -> Result<Vec<u8>, String> {
    // SAFETY: `kSecCodeInfoUnique` is a static `CFStringRef` exported by Security.framework.
    let key = unsafe { CFString::wrap_under_get_rule(kSecCodeInfoUnique) };
    let data = dictionary
        .find(&key)
        .and_then(|value| value.downcast::<CFData>())
        .ok_or_else(|| format!("{subject} carries no kSecCodeInfoUnique cdhash"))?;
    Ok(data.bytes().to_vec())
}

fn ensure_hardened_and_unentitled(
    dictionary: &CFDictionary<CFString, CFType>,
    subject: &str,
) -> Result<(), String> {
    // SAFETY: `kSecCodeInfoFlags` is a static `CFStringRef` exported by Security.framework.
    let flags_key = unsafe { CFString::wrap_under_get_rule(kSecCodeInfoFlags) };
    let flags = dictionary
        .find(&flags_key)
        .and_then(|value| value.downcast::<CFNumber>())
        .and_then(|number| number.to_i64())
        .ok_or_else(|| format!("{subject} omitted kSecCodeInfoFlags"))?;
    if ((flags as u32) & HARDENED_RUNTIME_FLAG) == 0 {
        return Err(format!(
            "{subject} is not signed with Hardened Runtime (kSecCodeSignatureRuntime)"
        ));
    }
    // SAFETY: `kSecCodeInfoEntitlements` is a static `CFStringRef` exported by Security.framework.
    let ent_key = unsafe { CFString::wrap_under_get_rule(kSecCodeInfoEntitlements) };
    if let Some(entitlements) = dictionary
        .find(&ent_key)
        .and_then(|value| value.downcast::<CFData>())
    {
        if !entitlements.bytes().is_empty() {
            return Err(format!("{subject} carries unexpected code entitlements"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::generate_ed25519_seed;

    fn stage_adhoc_app_bundle(identifier: &str, hardened_runtime: bool) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("egrio-codesign-{}", uuid::Uuid::new_v4()));
        let app = dir.join("Egrio.app");
        let macos = app.join("Contents/MacOS");
        let resources = app.join("Contents/Resources");
        std::fs::create_dir_all(&macos).unwrap();
        std::fs::create_dir_all(&resources).unwrap();
        std::fs::copy("/usr/bin/true", macos.join("egrio")).unwrap();
        std::fs::copy("/usr/bin/true", macos.join("egrio-service")).unwrap();
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\"><dict>\n\
<key>CFBundleExecutable</key><string>egrio</string>\n\
<key>CFBundleIdentifier</key><string>{identifier}</string>\n\
</dict></plist>\n"
        );
        std::fs::write(app.join("Contents/Info.plist"), plist).unwrap();
        let sign = |target: &Path| {
            let mut command = Command::new("codesign");
            command.args(["--force", "--sign", "-"]);
            if hardened_runtime {
                command.args(["--options", "runtime"]);
            }
            let status = command.arg(target).status().unwrap();
            assert!(status.success(), "codesign ad-hoc failed");
        };
        sign(&macos.join("egrio-service"));
        sign(&app);
        dir
    }

    #[test]
    fn bundle_attestation_preserves_strict_codesign_and_detects_any_tampering() {
        let dir = stage_adhoc_app_bundle(MACOS_APP_IDENTIFIER, true);
        let app = dir.join("Egrio.app");
        let seed = generate_ed25519_seed().unwrap();

        assert_eq!(macos_static_team_identifier(&app).unwrap(), None);
        let att = macos_attest_bundle(&app, &seed, "0.1.0", false).unwrap();

        // Strict codesign verification continues to pass with locversion.plist present.
        let strict = Command::new("codesign")
            .args(["--verify", "--deep", "--strict", "--verbose=2"])
            .arg(&app)
            .status()
            .unwrap();
        assert!(strict.success());

        // Untrusted key fails; matching key passes.
        assert!(macos_verify_bundle_attestation(&app, &[]).is_err());
        macos_verify_bundle_attestation(&app, &[att.public_key]).unwrap();

        // Re-signing Egrio.app changes its cdhash, so the old attestation no longer matches!
        std::fs::write(app.join("Contents/Resources/injected.txt"), "tamper").unwrap();
        Command::new("codesign")
            .args(["--force", "--sign", "-", "--options", "runtime"])
            .arg(&app)
            .status()
            .unwrap();
        let err = macos_verify_bundle_attestation(&app, &[att.public_key]).unwrap_err();
        assert!(err.contains("cdhash does not match"), "{err}");

        let _ = std::fs::remove_dir_all(dir);

        let no_runtime = stage_adhoc_app_bundle(MACOS_APP_IDENTIFIER, false);
        let err =
            macos_attest_bundle(&no_runtime.join("Egrio.app"), &seed, "0.1.0", false).unwrap_err();
        assert!(err.contains("Hardened Runtime"), "{err}");
        let _ = std::fs::remove_dir_all(no_runtime);
    }

    #[test]
    fn bundle_with_wrong_identifier_is_rejected() {
        let dir = stage_adhoc_app_bundle("com.example.other", true);
        let app = dir.join("Egrio.app");
        let seed = generate_ed25519_seed().unwrap();

        let error = macos_attest_bundle(&app, &seed, "0.1.0", false).unwrap_err();
        assert!(error.contains("com.example.other"), "{error}");

        let _ = std::fs::remove_dir_all(dir);
    }
}
