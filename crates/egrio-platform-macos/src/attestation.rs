//! Cryptographic publisher attestation for ad-hoc macOS `Egrio.app` bundles.
//!
//! Public macOS releases are ad-hoc signed (`codesign --sign - --options
//! runtime`) without an Apple Developer certificate, so `TeamIdentifier` is
//! absent and every build produces a fresh `cdhash` (`kSecCodeInfoUnique`).
//! During `cargo xtask package --identity -`, the build signs a canonical
//! Ed25519 statement binding the bundle's version, `Egrio.app` `cdhash`,
//! `egrio-service` `cdhash`, and `egrio-service` SHA-256, and writes it to
//! [`crate::service_layout::MACOS_BUNDLE_ATTESTATION_REL_PATH`] (an Apple
//! `CodeResources` `omit` path that neither alters `Egrio.app`'s `cdhash` nor
//! depends on extended attributes that `xattr -cr` would strip).
//!
//! At connection time, the root LaunchDaemon extracts the peer's live dynamic
//! `cdhash` from the kernel `LOCAL_PEERTOKEN` audit token, verifies this
//! Ed25519 attestation against [`MACOS_PUBLISHER_PUBLIC_KEY`] (plus any
//! administrator-registered developer keys), and—when the verified bundle
//! carries a newer or rebuilt `egrio-service`—validates and atomically
//! self-updates `/Library/PrivilegedHelperTools/com.xinvexo.egrio.service`.

use aws_lc_rs::digest::{digest, SHA256};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use hex::FromHex;
use semver::Version;
use serde::{Deserialize, Serialize};

use crate::service_layout::MACOS_APP_IDENTIFIER;

/// Official Ed25519 public key corresponding to the repository's
/// `MACOS_PUBLISHER_SIGNING_KEY` GitHub Actions secret.
pub const MACOS_PUBLISHER_PUBLIC_KEY: [u8; 32] = [
    0x62, 0x5c, 0x48, 0xd3, 0xe2, 0xf7, 0xc2, 0xa7, 0x38, 0x94, 0x27, 0x46, 0x67, 0x5d, 0x7c, 0x83,
    0xef, 0x5d, 0xcf, 0x9c, 0x77, 0x2b, 0xf3, 0x75, 0x33, 0x28, 0xc1, 0x87, 0xae, 0xc9, 0x0b, 0x5f,
];

const ATTESTATION_DOMAIN: &str = "egrio-macos-attestation-v1";
const MIN_CDHASH_BYTES: usize = 20;
const MAX_CDHASH_BYTES: usize = 64;
pub const MAX_ATTESTATION_FILE_BYTES: u64 = 16 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MacosPublisherAttestation {
    pub version: String,
    #[serde(with = "hex")]
    pub public_key: [u8; 32],
    #[serde(with = "hex")]
    pub app_cdhash: Vec<u8>,
    #[serde(with = "hex")]
    pub service_cdhash: Vec<u8>,
    #[serde(with = "hex")]
    pub service_sha256: [u8; 32],
    #[serde(with = "hex")]
    pub signature: [u8; 64],
}

// Installed daemons read a JSON string under this plist key.
#[derive(Serialize, Deserialize)]
struct AttestationPlist {
    #[serde(rename = "EgrioPublisherAttestation")]
    payload: String,
}

impl MacosPublisherAttestation {
    /// Signs a canonical bundle attestation using a 32-byte Ed25519 private seed.
    pub fn sign(
        seed: &[u8; 32],
        version: &str,
        app_cdhash: &[u8],
        service_cdhash: &[u8],
        service_sha256: [u8; 32],
    ) -> Result<Self, String> {
        let message = canonical_message(version, app_cdhash, service_cdhash, &service_sha256)?;
        let key_pair = Ed25519KeyPair::from_seed_unchecked(seed)
            .map_err(|error| format!("invalid Ed25519 signing seed: {error}"))?;
        let public_key: [u8; 32] = key_pair
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| "unexpected Ed25519 public key length".to_string())?;
        let sig = key_pair.sign(&message);
        let signature: [u8; 64] = sig
            .as_ref()
            .try_into()
            .map_err(|_| "unexpected Ed25519 signature length".to_string())?;
        Ok(Self {
            version: version.to_string(),
            public_key,
            app_cdhash: app_cdhash.to_vec(),
            service_cdhash: service_cdhash.to_vec(),
            service_sha256,
            signature,
        })
    }

    /// Verifies that `public_key` is either [`MACOS_PUBLISHER_PUBLIC_KEY`] or in
    /// `extra_trusted_keys`, and that `signature` is a valid Ed25519 signature
    /// over the canonical transcript.
    pub fn verify_signature(&self, extra_trusted_keys: &[[u8; 32]]) -> Result<(), String> {
        if self.public_key != MACOS_PUBLISHER_PUBLIC_KEY
            && !extra_trusted_keys.contains(&self.public_key)
        {
            return Err(format!(
                "publisher key {} is not trusted by this Egrio service",
                hex::encode(self.public_key)
            ));
        }
        let message = canonical_message(
            &self.version,
            &self.app_cdhash,
            &self.service_cdhash,
            &self.service_sha256,
        )?;
        UnparsedPublicKey::new(&ED25519, self.public_key)
            .verify(&message, &self.signature)
            .map_err(|_| "publisher Ed25519 signature verification failed".to_string())
    }

    pub fn verify_app(&self, cdhash: &[u8], trusted_keys: &[[u8; 32]]) -> Result<(), String> {
        self.verify_signature(trusted_keys)?;
        if self.app_cdhash != cdhash {
            return Err("Egrio.app cdhash does not match its publisher attestation".into());
        }
        Ok(())
    }

    /// Encodes the attestation as a valid Apple XML Property List for
    /// `Contents/Resources/Base.lproj/locversion.plist`.
    pub fn to_plist_xml(&self) -> Result<String, String> {
        let payload = serde_json::to_string(self)
            .map_err(|error| format!("serialize attestation JSON: {error}"))?;
        let mut xml = Vec::new();
        plist::to_writer_xml(&mut xml, &AttestationPlist { payload })
            .map_err(|error| format!("serialize attestation plist: {error}"))?;
        Ok(String::from_utf8(xml).expect("plist XML is UTF-8"))
    }

    /// Parses a [`MacosPublisherAttestation`] from the XML Property List stored
    /// at `Contents/Resources/Base.lproj/locversion.plist`.
    pub fn from_plist_xml(plist: &str) -> Result<Self, String> {
        if plist.len() as u64 > MAX_ATTESTATION_FILE_BYTES {
            return Err("publisher attestation plist exceeds size limit".into());
        }
        let wrapper: AttestationPlist = plist::from_reader_xml(plist.as_bytes())
            .map_err(|error| format!("invalid publisher attestation plist: {error}"))?;
        serde_json::from_str(&wrapper.payload)
            .map_err(|error| format!("invalid publisher attestation payload: {error}"))
    }
}

/// Computes `SHA-256(data)`.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let sum = digest(&SHA256, data);
    sum.as_ref()
        .try_into()
        .expect("SHA-256 digest is always 32 bytes")
}

/// Parses hex-encoded 32-byte Ed25519 public keys, one per line; blank or
/// malformed lines are skipped.
pub fn macos_trusted_public_keys(list: &str) -> Vec<[u8; 32]> {
    list.lines()
        .filter_map(|line| <[u8; 32]>::from_hex(line.trim()).ok())
        .collect()
}

/// Formats 32-byte Ed25519 public keys, one lowercase hex key per line.
pub fn macos_trusted_public_keys_list(keys: &[[u8; 32]]) -> String {
    keys.iter()
        .map(|key| format!("{}\n", hex::encode(key)))
        .collect()
}

/// Parses a 64-character hex Ed25519 private seed.
pub fn parse_ed25519_seed_hex(hex: &str) -> Result<[u8; 32], String> {
    <[u8; 32]>::from_hex(hex.trim())
        .map_err(|error| format!("invalid Ed25519 signing seed: {error}"))
}

/// Generates a fresh random 32-byte Ed25519 seed from the OS CSPRNG.
pub fn generate_ed25519_seed() -> Result<[u8; 32], String> {
    let mut seed = [0u8; 32];
    aws_lc_rs::rand::fill(&mut seed)
        .map_err(|error| format!("OS random generator failed: {error}"))?;
    Ok(seed)
}

/// Whether `candidate_version` is allowed to self-update a running daemon at
/// `running_version` (`candidate >= running`, preventing older signed bundles
/// from downgrading a newer installed service while permitting upgrades and
/// same-version rebuilds).
pub fn release_version_allows_update(running_version: &str, candidate_version: &str) -> bool {
    let (Ok(running), Ok(candidate)) = (
        Version::parse(running_version),
        Version::parse(candidate_version),
    ) else {
        return false;
    };
    candidate.cmp_precedence(&running).is_ge()
}

fn canonical_message(
    version: &str,
    app_cdhash: &[u8],
    service_cdhash: &[u8],
    service_sha256: &[u8; 32],
) -> Result<Vec<u8>, String> {
    if version.len() > 64 {
        return Err("attestation version exceeds 64 bytes".into());
    }
    Version::parse(version).map_err(|error| format!("invalid attestation version: {error}"))?;
    validate_cdhash(app_cdhash, "app_cdhash")?;
    validate_cdhash(service_cdhash, "service_cdhash")?;
    Ok(format!(
        "{ATTESTATION_DOMAIN}\n\
identifier:{MACOS_APP_IDENTIFIER}\n\
version:{version}\n\
app-cdhash:{}\n\
service-cdhash:{}\n\
service-sha256:{}\n",
        hex::encode(app_cdhash),
        hex::encode(service_cdhash),
        hex::encode(service_sha256),
    )
    .into_bytes())
}

fn validate_cdhash(cdhash: &[u8], field: &str) -> Result<(), String> {
    if !(MIN_CDHASH_BYTES..=MAX_CDHASH_BYTES).contains(&cdhash.len()) {
        return Err(format!(
            "{field} length {} is outside {MIN_CDHASH_BYTES}..={MAX_CDHASH_BYTES}",
            cdhash.len()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex::encode as encode_hex;

    /// Exact byte-for-byte verification against RFC 8032 §7.1 Ed25519 official
    /// Known-Answer Test vectors (TEST 1 and TEST 3) and NIST FIPS 180-4 SHA-256
    /// official vectors.
    #[test]
    fn ed25519_and_sha256_match_official_rfc8032_and_fips180_vectors() {
        // NIST FIPS 180-4 SHA-256 KATs
        assert_eq!(
            encode_hex(&sha256_bytes(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            encode_hex(&sha256_bytes(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        // RFC 8032 §7.1 TEST 1 (empty message)
        let seed_1 = parse_ed25519_seed_hex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        )
        .unwrap();
        let kp_1 = Ed25519KeyPair::from_seed_unchecked(&seed_1).unwrap();
        assert_eq!(
            encode_hex(kp_1.public_key().as_ref()),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        let sig_1 = kp_1.sign(b"");
        assert_eq!(
            encode_hex(sig_1.as_ref()),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
        UnparsedPublicKey::new(&ED25519, kp_1.public_key().as_ref())
            .verify(b"", sig_1.as_ref())
            .unwrap();

        // RFC 8032 §7.1 TEST 3 (2-byte message 0xaf82)
        let seed_3 = parse_ed25519_seed_hex(
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        )
        .unwrap();
        let kp_3 = Ed25519KeyPair::from_seed_unchecked(&seed_3).unwrap();
        assert_eq!(
            encode_hex(kp_3.public_key().as_ref()),
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"
        );
        let sig_3 = kp_3.sign(&[0xaf, 0x82]);
        assert_eq!(
            encode_hex(sig_3.as_ref()),
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
        );
        UnparsedPublicKey::new(&ED25519, kp_3.public_key().as_ref())
            .verify(&[0xaf, 0x82], sig_3.as_ref())
            .unwrap();
    }

    #[test]
    fn attestation_plist_round_trips_and_rejects_tampering_or_untrusted_keys() {
        let seed = parse_ed25519_seed_hex(
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        )
        .unwrap();
        let app_cdhash = [0x11u8; 20];
        let svc_cdhash = [0x22u8; 20];
        let svc_sha256 = [0x33u8; 32];

        let att =
            MacosPublisherAttestation::sign(&seed, "0.2.0", &app_cdhash, &svc_cdhash, svc_sha256)
                .unwrap();
        let xml = att.to_plist_xml().unwrap();
        let parsed = MacosPublisherAttestation::from_plist_xml(&xml).unwrap();
        assert_eq!(parsed, att);

        // Untrusted key is rejected when extra_trusted_keys is empty.
        let err = parsed.verify_signature(&[]).unwrap_err();
        assert!(err.contains("not trusted"), "{err}");

        // Trusted developer key succeeds.
        parsed.verify_signature(&[att.public_key]).unwrap();

        // Any mutation of app_cdhash, service_cdhash, service_sha256, version, or signature fails verification.
        let mut bad_app = parsed.clone();
        bad_app.app_cdhash[0] ^= 0x01;
        assert!(bad_app.verify_signature(&[att.public_key]).is_err());

        let mut bad_svc_cdhash = parsed.clone();
        bad_svc_cdhash.service_cdhash[0] ^= 0x01;
        assert!(bad_svc_cdhash.verify_signature(&[att.public_key]).is_err());

        let mut bad_svc_sha = parsed.clone();
        bad_svc_sha.service_sha256[0] ^= 0x01;
        assert!(bad_svc_sha.verify_signature(&[att.public_key]).is_err());

        let mut bad_ver = parsed.clone();
        bad_ver.version = "0.2.1".into();
        assert!(bad_ver.verify_signature(&[att.public_key]).is_err());

        let mut bad_sig = parsed;
        bad_sig.signature[63] ^= 0x80;
        assert!(bad_sig.verify_signature(&[att.public_key]).is_err());
    }

    #[test]
    fn semver_monotonicity_allows_upgrades_and_rebuilds_but_blocks_downgrades() {
        assert!(release_version_allows_update("0.1.0", "0.1.0"));
        assert!(release_version_allows_update("0.1.0", "0.1.1"));
        assert!(release_version_allows_update("0.1.9", "0.2.0"));
        assert!(release_version_allows_update("0.2.0", "1.0.0"));
        assert!(!release_version_allows_update("0.2.0", "0.1.9"));
        assert!(!release_version_allows_update("1.0.0", "0.9.9"));
        assert!(!release_version_allows_update("0.2.0", "invalid"));
        assert!(!release_version_allows_update("0.2.0", "0.2.0-rc.1"));
        assert!(!release_version_allows_update("0.2.0-rc.10", "0.2.0-rc.2"));
        assert!(release_version_allows_update("0.2.0+local", "0.2.0+build"));
    }
}
