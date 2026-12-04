//! Pure-Rust RFC 8446 TLS 1.3 REALITY client and record stream over `aws-lc-rs`,
//! implementing [`SpliceableStream`] with exact single-record decryption
//! boundaries (no `rustls` fork, no `unsafe`).
//!
//! Wire references:
//! - RFC 8446 (TLS 1.3 handshake, key schedule §7.1, record protection §5.2,
//!   record padding §5.4, KeyUpdate §4.6.3, middlebox compatibility §D.4)
//! - draft-ietf-tls-ecdhe-mlkem (`X25519MLKEM768`, group `0x11EC`)
//! - XTLS/REALITY (`tls.go`, `handshake_server_tls13.go`):
//!   - `ClientHello` `key_share` offers `X25519MLKEM768` (`1184B ML-KEM-768 ek || 32B X25519`)
//!     followed by `X25519` (`32B`), as required by Xray-core 26.x REALITY servers.
//!   - `auth_key = HKDF-SHA256(ikm = X25519(client_ephem_priv, server_reality_pub),
//!     salt = client_random[0..20], info = "REALITY")` (32 bytes)
//!   - `session_id[0..16] = [26, 3, 27, 0, unix_secs_be32, short_id_padded_8]`
//!   - `session_id[0..32] = AES-256-GCM(key = auth_key, nonce = client_random[20..32],
//!     aad = client_hello_with_zeroed_session_id, plaintext = session_id[0..16])`
//!   - Server authenticates by presenting an Ed25519 leaf X.509 certificate whose
//!     64-byte `signatureValue` equals `HMAC-SHA512(auth_key, ed25519_pubkey)`,
//!     followed by a valid Ed25519 TLS 1.3 `CertificateVerify` and `Finished`.

use std::fmt;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, PrivateKey as AgreementPrivateKey, UnparsedPublicKey};
use aws_lc_rs::digest;
use aws_lc_rs::hkdf;
use aws_lc_rs::hmac;
use aws_lc_rs::kem;
use aws_lc_rs::signature;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use bytes::{Buf, BytesMut};
use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::profile::RealityNodeOptions;
use crate::tls::splice::{poll_write_out, SpliceableStream};

/// Client version encoded into REALITY `session_id[0..3]` (satisfies Xray-core
/// v26.7.11+ default `minClientVer = "26.3.27"`).
const REALITY_CLIENT_VERSION: [u8; 3] = [26, 3, 27];

// TLS record content types (RFC 8446 §5.1).
const CONTENT_CHANGE_CIPHER_SPEC: u8 = 0x14;
const CONTENT_ALERT: u8 = 0x15;
pub(super) const CONTENT_HANDSHAKE: u8 = 0x16;
const CONTENT_APP_DATA: u8 = 0x17;

// TLS 1.3 handshake message types (RFC 8446 §4).
pub(super) const HS_CLIENT_HELLO: u8 = 0x01;
pub(super) const HS_SERVER_HELLO: u8 = 0x02;
pub(super) const HS_NEW_SESSION_TICKET: u8 = 0x04;
pub(super) const HS_ENCRYPTED_EXTENSIONS: u8 = 0x08;
pub(super) const HS_CERTIFICATE: u8 = 0x0b;
pub(super) const HS_CERTIFICATE_VERIFY: u8 = 0x0f;
pub(super) const HS_FINISHED: u8 = 0x14;
const HS_KEY_UPDATE: u8 = 0x18;

// TLS 1.3 cipher suites (RFC 8446 §B.4).
const CS_AES_128_GCM_SHA256: u16 = 0x1301;
const CS_AES_256_GCM_SHA384: u16 = 0x1302;
const CS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

// Named group / signature scheme / extension IDs.
pub(super) const GROUP_X25519: u16 = 0x001d;
pub(super) const GROUP_X25519_MLKEM768: u16 = 0x11ec;
pub(super) const ML_KEM_768_EK_LEN: usize = 1184;
pub(super) const ML_KEM_768_CT_LEN: usize = 1088;
pub(super) const SIG_ED25519: u16 = 0x0807;
pub(super) const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_STATUS_REQUEST: u16 = 0x0005;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_EC_POINT_FORMATS: u16 = 0x000b;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
pub(super) const EXT_ALPN: u16 = 0x0010;
const EXT_SCT: u16 = 0x0012;
const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
pub(super) const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
pub(super) const EXT_KEY_SHARE: u16 = 0x0033;

/// RFC 8446 §4.1.3 HelloRetryRequest magic random value.
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// RFC 8446 §5.1 / §5.2 record bounds.
const MAX_PLAINTEXT_RECORD: usize = 16 * 1024;
pub(super) const MAX_CIPHERTEXT_RECORD: usize = 16 * 1024 + 256;
const AEAD_TAG_LEN: usize = 16;
pub(super) const RAW_READ_CHUNK: usize = 8 * 1024;

/// Maximum `ChangeCipherSpec` compatibility records accepted in a single TLS 1.3 handshake.
const MAX_HANDSHAKE_CCS_RECORDS: usize = 2;
/// Maximum buffered post-handshake handshake bytes (`NewSessionTicket` / `KeyUpdate`).
const MAX_POST_HS_BUF: usize = 16 * 1024;
/// Maximum consecutive `KeyUpdate` messages permitted without intervening application data.
const MAX_CONSECUTIVE_KEY_UPDATES: u8 = 4;

/// OID 1.3.101.112 (`id-Ed25519`, RFC 8410).
pub(super) const OID_ED25519: [u8; 3] = [0x2b, 0x65, 0x70];

/// `ChangeCipherSpec` middlebox compatibility record (RFC 8446 §D.4).
pub(super) const CLIENT_CCS_RECORD: [u8; 6] =
    [CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01];

/// Error returned by [`RealityClient::connect`], distinguishing REALITY
/// authentication rejection (wrong key / short-id / camouflage fallback cert)
/// from transport or protocol failures so connectors classify it as
/// `OutboundStage::HopAuth`.
#[derive(Debug)]
pub(crate) enum RealityError {
    AuthFailed(String),
    Handshake(String),
    Io(io::Error),
}

impl fmt::Display for RealityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthFailed(msg) => write!(f, "REALITY authentication failed: {msg}"),
            Self::Handshake(msg) => write!(f, "REALITY TLS 1.3 handshake failed: {msg}"),
            Self::Io(err) => write!(f, "REALITY I/O error: {err}"),
        }
    }
}

impl From<io::Error> for RealityError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Validates `reality-opts` in a profile node for both `proxy_support_issue`
/// and [`RealityClient::new`].
pub(crate) fn unsupported_reality_option(
    reality: Option<&RealityNodeOptions>,
    tls_enabled: bool,
) -> Option<String> {
    let reality = reality?;
    if !tls_enabled {
        return Some("REALITY requires 'tls: true'".into());
    }
    parse_reality_key_and_short_id(reality).err()
}

fn parse_reality_key_and_short_id(
    opts: &RealityNodeOptions,
) -> Result<([u8; 32], [u8; 8]), String> {
    let trimmed = opts.public_key.trim();
    if trimmed.is_empty() {
        return Err("reality-opts.public-key is required".into());
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .map_err(|error| format!("invalid reality-opts.public-key base64url: {error}"))?;
    let public_key: [u8; 32] = decoded.try_into().map_err(|bytes: Vec<u8>| {
        format!(
            "reality-opts.public-key must decode to 32 bytes (got {})",
            bytes.len()
        )
    })?;

    let mut short_id = [0_u8; 8];
    if let Some(raw_sid) = &opts.short_id {
        let hex = raw_sid.trim();
        if !hex.is_empty() {
            if hex.len() > 16 || hex.len() % 2 != 0 {
                return Err(format!(
                    "reality-opts.short-id must be an even-length hex string of at most 16 chars (got '{}')",
                    hex
                ));
            }
            for (idx, pair) in hex.as_bytes().chunks_exact(2).enumerate() {
                let hi = hex_nibble(pair[0]).ok_or_else(|| {
                    format!("reality-opts.short-id contains non-hex character in '{hex}'")
                })?;
                let lo = hex_nibble(pair[1]).ok_or_else(|| {
                    format!("reality-opts.short-id contains non-hex character in '{hex}'")
                })?;
                short_id[idx] = (hi << 4) | lo;
            }
        }
    }
    Ok((public_key, short_id))
}

pub(super) fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Compiled REALITY client configuration for one proxy node.
#[derive(Clone)]
pub(crate) struct RealityClient {
    server_name: String,
    public_key: [u8; 32],
    short_id: [u8; 8],
    alpn: Vec<Vec<u8>>,
}

impl fmt::Debug for RealityClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityClient")
            .field("server_name", &self.server_name)
            .field("alpn_count", &self.alpn.len())
            .finish_non_exhaustive()
    }
}

impl RealityClient {
    pub(crate) fn new(
        host: &str,
        server_name: Option<String>,
        alpn: Vec<Vec<u8>>,
        opts: &RealityNodeOptions,
    ) -> Result<Self, String> {
        super::warm_crypto_rng();
        let (public_key, short_id) = parse_reality_key_and_short_id(opts)?;
        let sni = server_name
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| host.to_string());
        if sni.is_empty() {
            return Err("REALITY server name (servername/sni) cannot be empty".into());
        }
        Ok(Self {
            server_name: sni,
            public_key,
            short_id,
            alpn,
        })
    }

    pub(crate) fn server_name(&self) -> &str {
        &self.server_name
    }

    #[cfg(test)]
    pub(crate) fn alpn(&self) -> &[Vec<u8>] {
        &self.alpn
    }

    /// Pre-computes ephemeral `ML-KEM-768` and `X25519` key shares plus the
    /// static-ephemeral REALITY ECDH shared secret *before* dialing the remote
    /// TCP socket, so no post-SYN keygen pause ever appears on the wire or
    /// risks tripping the server's `ClientHello` read deadline.
    pub(crate) fn prepare(&self) -> Result<PreparedRealityClient<'_>, RealityError> {
        let mlkem_dk = kem::DecapsulationKey::generate(&kem::ML_KEM_768)
            .map_err(|_| RealityError::Handshake("ML-KEM-768 key generation failed".into()))?;
        let mlkem_ek_obj = mlkem_dk
            .encapsulation_key()
            .and_then(|ek| ek.key_bytes())
            .map_err(|_| RealityError::Handshake("ML-KEM-768 public key export failed".into()))?;
        if mlkem_ek_obj.as_ref().len() != ML_KEM_768_EK_LEN {
            return Err(RealityError::Handshake(
                "unexpected ML-KEM-768 pubkey length".into(),
            ));
        }
        let mut mlkem_ek = Box::new([0_u8; ML_KEM_768_EK_LEN]);
        mlkem_ek.copy_from_slice(mlkem_ek_obj.as_ref());

        let pq_x25519_priv = AgreementPrivateKey::generate(&agreement::X25519)
            .map_err(|_| RealityError::Handshake("X25519 PQ key generation failed".into()))?;
        let pq_x25519_pub_obj = pq_x25519_priv
            .compute_public_key()
            .map_err(|_| RealityError::Handshake("X25519 PQ public key failed".into()))?;
        let pq_x25519_pub: [u8; 32] = pq_x25519_pub_obj
            .as_ref()
            .try_into()
            .map_err(|_| RealityError::Handshake("unexpected X25519 PQ pubkey length".into()))?;

        let ephem_priv = AgreementPrivateKey::generate(&agreement::X25519)
            .map_err(|_| RealityError::Handshake("X25519 key generation failed".into()))?;
        let ephem_pub_obj = ephem_priv
            .compute_public_key()
            .map_err(|_| RealityError::Handshake("X25519 public key failed".into()))?;
        let ephem_pub: [u8; 32] = ephem_pub_obj
            .as_ref()
            .try_into()
            .map_err(|_| RealityError::Handshake("unexpected X25519 pubkey length".into()))?;

        let shared_auth = agreement::agree(
            &ephem_priv,
            UnparsedPublicKey::new(&agreement::X25519, &self.public_key[..]),
            RealityError::Handshake("X25519 agreement with REALITY public key failed".into()),
            |secret| Ok(secret.to_vec()),
        )?;

        Ok(PreparedRealityClient {
            client: self,
            mlkem_dk,
            mlkem_ek,
            pq_x25519_priv,
            pq_x25519_pub,
            ephem_priv,
            ephem_pub,
            shared_auth,
        })
    }

    /// Performs the REALITY TLS 1.3 handshake over `io`, verifies the server's
    /// HMAC-SHA512 Ed25519 certificate signature, `CertificateVerify`, and
    /// `Finished`, and returns a spliceable [`RealityTlsStream`].
    #[cfg(test)]
    pub(crate) async fn connect<IO>(&self, io: IO) -> Result<RealityTlsStream<IO>, RealityError>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        self.prepare()?.connect(io).await
    }
}

/// Pre-generated ephemeral REALITY key shares ready to stamp a fresh timestamp
/// and send `ClientHello` immediately once the TCP socket connects.
pub(crate) struct PreparedRealityClient<'a> {
    client: &'a RealityClient,
    mlkem_dk: kem::DecapsulationKey<kem::AlgorithmId>,
    mlkem_ek: Box<[u8; ML_KEM_768_EK_LEN]>,
    pq_x25519_priv: AgreementPrivateKey,
    pq_x25519_pub: [u8; 32],
    ephem_priv: AgreementPrivateKey,
    ephem_pub: [u8; 32],
    shared_auth: Vec<u8>,
}

impl PreparedRealityClient<'_> {
    pub(crate) async fn connect<IO>(self, mut io: IO) -> Result<RealityTlsStream<IO>, RealityError>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let Self {
            client,
            mlkem_dk,
            mlkem_ek,
            pq_x25519_priv,
            pq_x25519_pub,
            ephem_priv,
            ephem_pub,
            shared_auth,
        } = self;

        let mut client_random = [0_u8; 32];
        rand::rng().fill_bytes(&mut client_random);

        // Derive REALITY auth_key = HKDF-SHA256(shared, salt=random[0..20], info="REALITY").
        let auth_key =
            hkdf_extract_and_expand_sha256(&client_random[..20], &shared_auth, b"REALITY")?;

        // Build ClientHello with 32 zero bytes at session_id [39..71] for AEAD AAD.
        let mut client_hello = build_client_hello(
            &client_random,
            &mlkem_ek,
            &pq_x25519_pub,
            &ephem_pub,
            &client.server_name,
            &client.alpn,
        );
        debug_assert_eq!(&client_hello[39..71], &[0_u8; 32]);

        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;
        let mut sid_buf = Vec::with_capacity(32);
        sid_buf.extend_from_slice(&REALITY_CLIENT_VERSION);
        sid_buf.push(0); // reserved
        sid_buf.extend_from_slice(&now_secs.to_be_bytes());
        sid_buf.extend_from_slice(&client.short_id);
        debug_assert_eq!(sid_buf.len(), 16);

        let unbound = UnboundKey::new(&aead::AES_256_GCM, &auth_key)
            .map_err(|_| RealityError::Handshake("AES-256-GCM init failed".into()))?;
        let seal_key = LessSafeKey::new(unbound);
        let nonce = Nonce::try_assume_unique_for_key(&client_random[20..32])
            .map_err(|_| RealityError::Handshake("invalid REALITY nonce".into()))?;
        seal_key
            .seal_in_place_append_tag(nonce, Aad::from(&client_hello[..]), &mut sid_buf)
            .map_err(|_| RealityError::Handshake("REALITY session_id encryption failed".into()))?;
        debug_assert_eq!(sid_buf.len(), 32);
        client_hello[39..71].copy_from_slice(&sid_buf);
        let expected_session_id: [u8; 32] = sid_buf.try_into().expect("32-byte session_id");

        // Feed ClientHello into both SHA-256 and SHA-384 transcripts until ServerHello chooses the suite.
        let mut transcript256 = digest::Context::new(&digest::SHA256);
        let mut transcript384 = digest::Context::new(&digest::SHA384);
        transcript256.update(&client_hello);
        transcript384.update(&client_hello);

        // Send ClientHello wrapped in TLS 1.0 legacy record header (RFC 8446 §5.1).
        let mut hello_record = Vec::new();
        push_plaintext_record(&mut hello_record, CONTENT_HANDSHAKE, 0x0301, &client_hello);
        io.write_all(&hello_record).await?;
        io.flush().await?;

        // Read ServerHello (plaintext Handshake record(s)).
        let mut raw_in = BytesMut::with_capacity(RAW_READ_CHUNK);
        let mut hs_buf = BytesMut::new();
        let server_hello_raw = loop {
            if let Some((msg_type, raw_msg)) = take_handshake_message(&mut hs_buf)? {
                if msg_type != HS_SERVER_HELLO {
                    return Err(RealityError::Handshake(format!(
                        "expected ServerHello, got handshake type {msg_type}"
                    )));
                }
                break raw_msg;
            }
            let (rec_type, payload) = read_raw_record(&mut io, &mut raw_in).await?;
            match rec_type {
                CONTENT_HANDSHAKE => hs_buf.extend_from_slice(&payload),
                CONTENT_ALERT => {
                    return Err(RealityError::Handshake(format_alert(&payload)));
                }
                other => {
                    return Err(RealityError::Handshake(format!(
                        "unexpected record type {other} waiting for ServerHello"
                    )));
                }
            }
        };

        let sh = parse_server_hello(&server_hello_raw, &expected_session_id)?;
        let suite = sh.suite;
        let mut transcript = match suite {
            CipherSuite::Aes128GcmSha256 | CipherSuite::ChaCha20Poly1305Sha256 => {
                Transcript::new_from(transcript256, suite)
            }
            CipherSuite::Aes256GcmSha384 => Transcript::new_from(transcript384, suite),
        };
        transcript.update(&server_hello_raw);

        // Key agreement with server's selected key share (X25519MLKEM768 or X25519).
        let shared_tls = match sh.key_share {
            ServerKeyShare::X25519(server_x25519_pub) => agreement::agree(
                &ephem_priv,
                UnparsedPublicKey::new(&agreement::X25519, &server_x25519_pub[..]),
                RealityError::Handshake("X25519 TLS 1.3 key agreement failed".into()),
                |secret| Ok(secret.to_vec()),
            )?,
            ServerKeyShare::X25519Mlkem768 {
                mlkem_ct,
                x25519_pub,
            } => {
                let mlkem_ss = mlkem_dk
                    .decapsulate(kem::Ciphertext::from(mlkem_ct.as_slice()))
                    .map_err(|_| {
                        RealityError::Handshake("ML-KEM-768 decapsulation failed".into())
                    })?;
                let x25519_ss = agreement::agree(
                    &pq_x25519_priv,
                    UnparsedPublicKey::new(&agreement::X25519, &x25519_pub[..]),
                    RealityError::Handshake("X25519MLKEM768 X25519 key agreement failed".into()),
                    |secret| Ok(secret.to_vec()),
                )?;
                // draft-ietf-tls-ecdhe-mlkem: shared_secret = mlkem_ss || x25519_ss.
                let mut combined = Vec::with_capacity(mlkem_ss.as_ref().len() + x25519_ss.len());
                combined.extend_from_slice(mlkem_ss.as_ref());
                combined.extend_from_slice(&x25519_ss);
                combined
            }
        };

        // TLS 1.3 Handshake key schedule (RFC 8446 §7.1).
        let hash_len = suite.hash_len();
        let (handshake_secret, client_hs_secret, server_hs_secret) =
            derive_handshake_secrets(suite, &shared_tls, &transcript.current_hash())?;

        let mut server_hs_cipher = RecordCipher::from_secret(suite, &server_hs_secret)?;
        let mut client_hs_cipher = RecordCipher::from_secret(suite, &client_hs_secret)?;

        // Read encrypted server flight: EncryptedExtensions, Certificate, CertificateVerify, Finished.
        hs_buf.clear();
        let mut ccs_count = 0_usize;
        let ee_raw = read_encrypted_hs_msg(
            &mut io,
            &mut raw_in,
            &mut hs_buf,
            &mut server_hs_cipher,
            HS_ENCRYPTED_EXTENSIONS,
            &mut ccs_count,
        )
        .await?;
        let negotiated_alpn = parse_encrypted_extensions_alpn(&ee_raw)?;
        transcript.update(&ee_raw);

        let cert_raw = read_encrypted_hs_msg(
            &mut io,
            &mut raw_in,
            &mut hs_buf,
            &mut server_hs_cipher,
            HS_CERTIFICATE,
            &mut ccs_count,
        )
        .await?;
        let leaf_der = parse_leaf_certificate_der(&cert_raw)?;
        let (ed25519_pub, cert_sig) =
            extract_ed25519_pubkey_and_sig(&leaf_der).map_err(RealityError::AuthFailed)?;

        // REALITY authentication: HMAC-SHA512(auth_key, ed25519_pub) == leaf cert signature.
        let mac_key = hmac::Key::new(hmac::HMAC_SHA512, &auth_key);
        hmac::verify(&mac_key, &ed25519_pub, &cert_sig).map_err(|_| {
            RealityError::AuthFailed(
                "server certificate HMAC-SHA512 mismatch (bad public-key, short-id, or fallback site)"
                    .into(),
            )
        })?;
        transcript.update(&cert_raw);

        let cv_raw = read_encrypted_hs_msg(
            &mut io,
            &mut raw_in,
            &mut hs_buf,
            &mut server_hs_cipher,
            HS_CERTIFICATE_VERIFY,
            &mut ccs_count,
        )
        .await?;
        let transcript_before_cv = transcript.current_hash();
        verify_certificate_verify(&cv_raw, &ed25519_pub, &transcript_before_cv)?;
        transcript.update(&cv_raw);

        let fin_raw = read_encrypted_hs_msg(
            &mut io,
            &mut raw_in,
            &mut hs_buf,
            &mut server_hs_cipher,
            HS_FINISHED,
            &mut ccs_count,
        )
        .await?;
        let transcript_before_fin = transcript.current_hash();
        verify_finished(suite, &server_hs_secret, &transcript_before_fin, &fin_raw)?;
        transcript.update(&fin_raw);

        if !hs_buf.is_empty() {
            return Err(RealityError::Handshake(
                "trailing unconsumed handshake bytes after server Finished".into(),
            ));
        }

        // Application traffic keys (RFC 8446 §7.1).
        let server_fin_hash = transcript.current_hash();
        let (client_app_secret, server_app_secret) =
            derive_application_secrets(suite, &handshake_secret, &server_fin_hash)?;

        // Send Client ChangeCipherSpec + encrypted Client Finished.
        let client_fin_key =
            hkdf_expand_label(suite, &client_hs_secret, b"finished", &[], hash_len)?;
        let fin_mac = hmac::sign(
            &hmac::Key::new(suite.hmac_alg(), &client_fin_key),
            &server_fin_hash,
        );
        let mut client_fin_msg = Vec::with_capacity(4 + hash_len);
        client_fin_msg.push(HS_FINISHED);
        client_fin_msg.extend_from_slice(&[0, 0, hash_len as u8]);
        client_fin_msg.extend_from_slice(fin_mac.as_ref());

        let mut client_flight = Vec::with_capacity(CLIENT_CCS_RECORD.len() + 4 + hash_len + 32);
        client_flight.extend_from_slice(&CLIENT_CCS_RECORD);
        client_hs_cipher.encrypt_record(CONTENT_HANDSHAKE, &client_fin_msg, &mut client_flight)?;
        io.write_all(&client_flight).await?;
        io.flush().await?;

        let read_cipher = RecordCipher::from_secret(suite, &server_app_secret)?;
        let write_cipher = RecordCipher::from_secret(suite, &client_app_secret)?;

        Ok(RealityTlsStream {
            io,
            suite,
            is_server: false,
            negotiated_alpn,
            read_secret: server_app_secret,
            write_secret: client_app_secret,
            read_cipher,
            write_cipher,
            raw_in,
            plain_out: BytesMut::new(),
            post_hs_buf: BytesMut::new(),
            raw_out: BytesMut::new(),
            read_direct: false,
            write_direct: false,
            peer_closed: false,
            io_eof: false,
            close_notify_queued: false,
            key_update_owed: false,
            consecutive_key_updates: 0,
        })
    }
}

/// Active TLS 1.3 REALITY byte stream supporting exact single-record
/// decryption boundaries and bidirectional [`SpliceableStream`] passthrough.
pub(crate) struct RealityTlsStream<IO> {
    io: IO,
    suite: CipherSuite,
    is_server: bool,
    negotiated_alpn: Option<Vec<u8>>,
    read_secret: Vec<u8>,
    write_secret: Vec<u8>,
    read_cipher: RecordCipher,
    write_cipher: RecordCipher,
    raw_in: BytesMut,
    plain_out: BytesMut,
    post_hs_buf: BytesMut,
    /// Sealed records queued for writing to `io`. A write, a flush or a
    /// shutdown sends them and a read never does (see [`poll_write_out`]).
    raw_out: BytesMut,
    read_direct: bool,
    write_direct: bool,
    peer_closed: bool,
    io_eof: bool,
    close_notify_queued: bool,
    /// The peer asked for this side's next key and has not been answered:
    /// the answer goes out ahead of the next record this side seals.
    key_update_owed: bool,
    consecutive_key_updates: u8,
}

impl<IO> RealityTlsStream<IO> {
    /// The ALPN protocol negotiated in `EncryptedExtensions`, if any.
    pub(crate) fn alpn_protocol(&self) -> Option<&[u8]> {
        self.negotiated_alpn.as_deref()
    }

    fn handle_post_handshake_messages(&mut self) -> io::Result<()> {
        while self.post_hs_buf.len() >= 4 {
            let msg_type = self.post_hs_buf[0];
            let body_len = ((self.post_hs_buf[1] as usize) << 16)
                | ((self.post_hs_buf[2] as usize) << 8)
                | (self.post_hs_buf[3] as usize);

            if self.is_server {
                if msg_type != HS_KEY_UPDATE {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected client post-handshake TLS 1.3 message {msg_type}"),
                    ));
                }
                if body_len != 1 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid TLS 1.3 KeyUpdate body length {body_len}"),
                    ));
                }
            } else {
                if msg_type != HS_NEW_SESSION_TICKET && msg_type != HS_KEY_UPDATE {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected server post-handshake TLS 1.3 message {msg_type}"),
                    ));
                }
                if msg_type == HS_KEY_UPDATE && body_len != 1 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid TLS 1.3 KeyUpdate body length {body_len}"),
                    ));
                }
            }

            if 4 + body_len > MAX_POST_HS_BUF {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "post-handshake TLS 1.3 message length {} exceeds 16 KiB limit",
                        4 + body_len
                    ),
                ));
            }
            if self.post_hs_buf.len() < 4 + body_len {
                break;
            }

            let raw_msg = self.post_hs_buf.split_to(4 + body_len);
            match msg_type {
                HS_NEW_SESSION_TICKET => {
                    // Tickets are ignored for REALITY.
                }
                HS_KEY_UPDATE => {
                    if !self.post_hs_buf.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "TLS 1.3 KeyUpdate cannot share a record with trailing handshake bytes",
                        ));
                    }
                    let request_update = raw_msg[4];
                    if request_update > 1 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid TLS 1.3 KeyUpdate value {request_update}"),
                        ));
                    }
                    self.consecutive_key_updates = self.consecutive_key_updates.saturating_add(1);
                    if self.consecutive_key_updates > MAX_CONSECUTIVE_KEY_UPDATES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "too many consecutive TLS 1.3 KeyUpdate messages without application data",
                        ));
                    }

                    // RFC 8446 §4.6.3: update peer read traffic secret immediately.
                    self.read_secret = hkdf_expand_label(
                        self.suite,
                        &self.read_secret,
                        b"traffic upd",
                        &[],
                        self.suite.hash_len(),
                    )
                    .map_err(reality_to_io)?;
                    self.read_cipher = RecordCipher::from_secret(self.suite, &self.read_secret)
                        .map_err(reality_to_io)?;

                    // RFC 8446 §4.6.3: the answer is due before this side's
                    // next record, and one answers every request that came
                    // while it was silent. Past the splice it seals no more.
                    if request_update == 1 && !self.write_direct {
                        self.key_update_owed = true;
                    }
                }
                _ => unreachable!("validated post-handshake message type"),
            }
        }
        if self.post_hs_buf.is_empty() {
            self.post_hs_buf = BytesMut::new();
        }
        Ok(())
    }

    /// Seals one record into `raw_out`. The `KeyUpdate` this side owes its
    /// peer goes ahead of it under the key in use, and the record under the
    /// next one.
    fn seal_record(&mut self, content_type: u8, payload: &[u8]) -> io::Result<()> {
        if self.key_update_owed {
            self.key_update_owed = false;
            let update_not_requested = [HS_KEY_UPDATE, 0x00, 0x00, 0x01, 0x00];
            self.write_cipher
                .encrypt_record_into_bytes(
                    CONTENT_HANDSHAKE,
                    &update_not_requested,
                    &mut self.raw_out,
                )
                .map_err(reality_to_io)?;
            self.write_secret = hkdf_expand_label(
                self.suite,
                &self.write_secret,
                b"traffic upd",
                &[],
                self.suite.hash_len(),
            )
            .map_err(reality_to_io)?;
            self.write_cipher =
                RecordCipher::from_secret(self.suite, &self.write_secret).map_err(reality_to_io)?;
        }
        self.write_cipher
            .encrypt_record_into_bytes(content_type, payload, &mut self.raw_out)
            .map_err(reality_to_io)
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> RealityTlsStream<IO> {
    fn poll_drain_raw_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        poll_write_out(&mut self.io, &mut self.raw_out, cx)
    }
}

impl<IO: AsyncRead + AsyncWrite + Send + Unpin> SpliceableStream for RealityTlsStream<IO> {
    fn enter_read_direct(&mut self) {
        self.read_direct = true;
        self.read_secret = Vec::new();
        self.post_hs_buf = BytesMut::new();
        if self.raw_in.is_empty() {
            self.raw_in = BytesMut::new();
        }
    }

    fn enter_write_direct(&mut self) {
        self.write_direct = true;
        self.write_secret = Vec::new();
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for RealityTlsStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if !this.plain_out.is_empty() {
            let take = this.plain_out.len().min(buf.remaining());
            buf.put_slice(&this.plain_out[..take]);
            this.plain_out.advance(take);
            if this.plain_out.is_empty() {
                this.plain_out = BytesMut::new();
            }
            return Poll::Ready(Ok(()));
        }

        if this.read_direct {
            if !this.raw_in.is_empty() {
                let take = this.raw_in.len().min(buf.remaining());
                buf.put_slice(&this.raw_in.split_to(take));
                if this.raw_in.is_empty() {
                    this.raw_in = BytesMut::new();
                }
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut this.io).poll_read(cx, buf);
        }

        if this.peer_closed {
            return Poll::Ready(Ok(()));
        }

        loop {
            // Check if a complete TLS record header is buffered in `raw_in`.
            if this.raw_in.len() >= 5 {
                let rec_type = this.raw_in[0];
                if rec_type != CONTENT_APP_DATA {
                    // RFC 8446 §5 / §6: once application traffic keys are active,
                    // every valid TLS 1.3 record MUST use outer type 0x17
                    // (ApplicationData). Reject unauthenticated outer Alert (0x15),
                    // ChangeCipherSpec (0x14), or Handshake (0x16) immediately.
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "unexpected post-handshake TLS 1.3 outer record type 0x{rec_type:02x}"
                        ),
                    )));
                }
                let rec_len = u16::from_be_bytes([this.raw_in[3], this.raw_in[4]]) as usize;
                if rec_len > MAX_CIPHERTEXT_RECORD {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("TLS 1.3 record length {rec_len} exceeds RFC 8446 limit"),
                    )));
                }
                if this.raw_in.len() >= 5 + rec_len {
                    // Consume EXACTLY one record so any subsequent bytes stay
                    // untouched in `raw_in` if the caller switches to direct mode.
                    let mut record = this.raw_in.split_to(5 + rec_len);
                    let (inner_type, plaintext) = this
                        .read_cipher
                        .decrypt_record_in_place(&mut record)
                        .map_err(reality_to_io)?;
                    match inner_type {
                        CONTENT_APP_DATA => {
                            if !plaintext.is_empty() {
                                this.consecutive_key_updates = 0;
                                let direct = plaintext.len().min(buf.remaining());
                                buf.put_slice(&plaintext[..direct]);
                                if direct < plaintext.len() {
                                    this.plain_out.extend_from_slice(&plaintext[direct..]);
                                }
                                return Poll::Ready(Ok(()));
                            }
                            continue;
                        }
                        CONTENT_HANDSHAKE => {
                            if plaintext.is_empty() {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "empty TLS 1.3 inner handshake record",
                                )));
                            }
                            if this.post_hs_buf.len() + plaintext.len() > MAX_POST_HS_BUF {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "post-handshake TLS 1.3 buffer exceeds 16 KiB limit",
                                )));
                            }
                            this.post_hs_buf.extend_from_slice(plaintext);
                            this.handle_post_handshake_messages()?;
                            continue;
                        }
                        CONTENT_ALERT => {
                            if plaintext.len() >= 2 && plaintext[1] == 0 {
                                this.peer_closed = true;
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format_alert(plaintext),
                            )));
                        }
                        other => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unexpected TLS 1.3 inner content type {other}"),
                            )));
                        }
                    }
                }
            }

            if this.io_eof {
                if this.raw_in.is_empty() {
                    this.peer_closed = true;
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated TLS 1.3 record at EOF",
                )));
            }

            let mut chunk = crate::buffer_pool::acquire_io_read_buffer();
            let mut rb = ReadBuf::new(&mut chunk);
            match Pin::new(&mut this.io).poll_read(cx, &mut rb) {
                Poll::Pending => {
                    // The stream waits for its peer. With none of the peer's
                    // bytes in hand it keeps no buffer for the next of them:
                    // the buffer is as large as the largest read it has held,
                    // and a connection waits for far longer than it reads.
                    if this.raw_in.is_empty() {
                        this.raw_in = BytesMut::new();
                    }
                    return Poll::Pending;
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        this.io_eof = true;
                    } else {
                        this.raw_in.extend_from_slice(filled);
                    }
                }
            }
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RealityTlsStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this.poll_drain_raw_out(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }

        if this.write_direct {
            return Pin::new(&mut this.io).poll_write(cx, buf);
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let take = buf.len().min(MAX_PLAINTEXT_RECORD);
        this.seal_record(CONTENT_APP_DATA, &buf[..take])?;
        // Best-effort write immediately; `poll_flush` drains anything left.
        if let Poll::Ready(Err(error)) = this.poll_drain_raw_out(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(take))
    }

    fn is_write_vectored(&self) -> bool {
        self.write_direct && self.raw_out.is_empty() && self.io.is_write_vectored()
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this.poll_drain_raw_out(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        if this.write_direct {
            return Pin::new(&mut this.io).poll_write_vectored(cx, bufs);
        }
        let first = bufs
            .iter()
            .find(|slice| !slice.is_empty())
            .map_or(&[][..], |slice| &**slice);
        Pin::new(this).poll_write(cx, first)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_raw_out(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_raw_out(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }

        if !this.write_direct && !this.close_notify_queued {
            this.close_notify_queued = true;
            // Alert(warning=1, close_notify=0).
            if this.seal_record(CONTENT_ALERT, &[1, 0]).is_ok() {
                match this.poll_drain_raw_out(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => {}
                }
            }
        }

        match Pin::new(&mut this.io).poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        if !this.write_direct {
            // The `close_notify` is this side's end; the transport stays open
            // until the stream is dropped (see `Transport::poll_shutdown` in
            // `tls/mod.rs`).
            return Poll::Ready(Ok(()));
        }
        // Past the splice there is no record to say it with: the transport's
        // own close is the only end the peer can see.
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

fn reality_to_io(error: RealityError) -> io::Error {
    match error {
        RealityError::Io(err) => err,
        other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
    }
}

// ---- TLS 1.3 cipher suite, transcript, HKDF, and record AEAD primitives ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CipherSuite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl CipherSuite {
    pub(super) fn from_id(id: u16) -> Result<Self, RealityError> {
        match id {
            CS_AES_128_GCM_SHA256 => Ok(Self::Aes128GcmSha256),
            CS_AES_256_GCM_SHA384 => Ok(Self::Aes256GcmSha384),
            CS_CHACHA20_POLY1305_SHA256 => Ok(Self::ChaCha20Poly1305Sha256),
            other => Err(RealityError::Handshake(format!(
                "unsupported TLS 1.3 cipher suite 0x{other:04x}"
            ))),
        }
    }

    #[cfg(any(test, feature = "server"))]
    pub(super) fn id(self) -> u16 {
        match self {
            Self::Aes128GcmSha256 => CS_AES_128_GCM_SHA256,
            Self::Aes256GcmSha384 => CS_AES_256_GCM_SHA384,
            Self::ChaCha20Poly1305Sha256 => CS_CHACHA20_POLY1305_SHA256,
        }
    }

    fn aead_alg(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128GcmSha256 => &aead::AES_128_GCM,
            Self::Aes256GcmSha384 => &aead::AES_256_GCM,
            Self::ChaCha20Poly1305Sha256 => &aead::CHACHA20_POLY1305,
        }
    }

    fn hkdf_alg(self) -> hkdf::Algorithm {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => hkdf::HKDF_SHA256,
            Self::Aes256GcmSha384 => hkdf::HKDF_SHA384,
        }
    }

    pub(super) fn hmac_alg(self) -> hmac::Algorithm {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => hmac::HMAC_SHA256,
            Self::Aes256GcmSha384 => hmac::HMAC_SHA384,
        }
    }

    pub(super) fn hash_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => 32,
            Self::Aes256GcmSha384 => 48,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn empty_hash(self) -> Vec<u8> {
        let alg = match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => &digest::SHA256,
            Self::Aes256GcmSha384 => &digest::SHA384,
        };
        digest::digest(alg, &[]).as_ref().to_vec()
    }
}

pub(super) struct Transcript {
    ctx: digest::Context,
}

impl Transcript {
    pub(super) fn new_from(ctx: digest::Context, _suite: CipherSuite) -> Self {
        Self { ctx }
    }

    pub(super) fn update(&mut self, msg: &[u8]) {
        self.ctx.update(msg);
    }

    pub(super) fn current_hash(&self) -> Vec<u8> {
        self.ctx.clone().finish().as_ref().to_vec()
    }
}

struct HkdfLen(usize);

impl hkdf::KeyType for HkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

pub(super) fn hkdf_extract_and_expand_sha256(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
) -> Result<[u8; 32], RealityError> {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(ikm);
    let mut out = [0_u8; 32];
    prk.expand(&[info], HkdfLen(32))
        .and_then(|okm| okm.fill(&mut out))
        .map_err(|_| RealityError::Handshake("HKDF-SHA256 failed".into()))?;
    Ok(out)
}

fn hkdf_extract(suite: CipherSuite, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(suite.hmac_alg(), salt);
    hmac::sign(&key, ikm).as_ref().to_vec()
}

pub(super) fn hkdf_expand_label(
    suite: CipherSuite,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    length: usize,
) -> Result<Vec<u8>, RealityError> {
    let mut hkdf_label = Vec::with_capacity(2 + 1 + 6 + label.len() + 1 + context.len());
    hkdf_label.extend_from_slice(&(length as u16).to_be_bytes());
    let full_label_len = 6 + label.len();
    hkdf_label.push(full_label_len as u8);
    hkdf_label.extend_from_slice(b"tls13 ");
    hkdf_label.extend_from_slice(label);
    hkdf_label.push(context.len() as u8);
    hkdf_label.extend_from_slice(context);

    let prk = hkdf::Prk::new_less_safe(suite.hkdf_alg(), secret);
    let mut out = vec![0_u8; length];
    prk.expand(&[&hkdf_label], HkdfLen(length))
        .and_then(|okm| okm.fill(&mut out))
        .map_err(|_| RealityError::Handshake("TLS 1.3 HKDF-Expand-Label failed".into()))?;
    Ok(out)
}

pub(super) fn derive_handshake_secrets(
    suite: CipherSuite,
    shared_tls: &[u8],
    ch_sh_hash: &[u8],
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), RealityError> {
    let hash_len = suite.hash_len();
    let zero_key = vec![0_u8; hash_len];
    let zero_hash = suite.empty_hash();
    let early_secret = hkdf_extract(suite, &zero_key, &zero_key);
    let derived_early = hkdf_expand_label(suite, &early_secret, b"derived", &zero_hash, hash_len)?;
    let handshake_secret = hkdf_extract(suite, &derived_early, shared_tls);
    let client_hs_secret = hkdf_expand_label(
        suite,
        &handshake_secret,
        b"c hs traffic",
        ch_sh_hash,
        hash_len,
    )?;
    let server_hs_secret = hkdf_expand_label(
        suite,
        &handshake_secret,
        b"s hs traffic",
        ch_sh_hash,
        hash_len,
    )?;
    Ok((handshake_secret, client_hs_secret, server_hs_secret))
}

pub(super) fn derive_application_secrets(
    suite: CipherSuite,
    handshake_secret: &[u8],
    server_fin_hash: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), RealityError> {
    let hash_len = suite.hash_len();
    let zero_key = vec![0_u8; hash_len];
    let zero_hash = suite.empty_hash();
    let derived_hs = hkdf_expand_label(suite, handshake_secret, b"derived", &zero_hash, hash_len)?;
    let master_secret = hkdf_extract(suite, &derived_hs, &zero_key);
    let client_app_secret = hkdf_expand_label(
        suite,
        &master_secret,
        b"c ap traffic",
        server_fin_hash,
        hash_len,
    )?;
    let server_app_secret = hkdf_expand_label(
        suite,
        &master_secret,
        b"s ap traffic",
        server_fin_hash,
        hash_len,
    )?;
    Ok((client_app_secret, server_app_secret))
}

pub(super) struct RecordCipher {
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl RecordCipher {
    pub(super) fn from_secret(suite: CipherSuite, secret: &[u8]) -> Result<Self, RealityError> {
        let key_bytes = hkdf_expand_label(suite, secret, b"key", &[], suite.key_len())?;
        let iv_bytes = hkdf_expand_label(suite, secret, b"iv", &[], 12)?;
        let unbound = UnboundKey::new(suite.aead_alg(), &key_bytes)
            .map_err(|_| RealityError::Handshake("TLS 1.3 AEAD key init failed".into()))?;
        let iv: [u8; 12] = iv_bytes
            .try_into()
            .map_err(|_| RealityError::Handshake("invalid TLS 1.3 IV length".into()))?;
        Ok(Self {
            key: LessSafeKey::new(unbound),
            iv,
            seq: 0,
        })
    }

    fn next_nonce(&mut self) -> Result<Nonce, RealityError> {
        if self.seq == u64::MAX {
            return Err(RealityError::Handshake(
                "TLS 1.3 record sequence number exhausted".into(),
            ));
        }
        let mut nonce = self.iv;
        let seq_bytes = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        self.seq += 1;
        Nonce::try_assume_unique_for_key(&nonce)
            .map_err(|_| RealityError::Handshake("invalid TLS 1.3 nonce".into()))
    }

    fn encrypt_record(
        &mut self,
        inner_type: u8,
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), RealityError> {
        self.encrypt_record_padded(inner_type, plaintext, 0, out)
    }

    /// Encrypts `plaintext || inner_type || zeros[padding_len]` (RFC 8446 §5.4)
    /// into `out` in place.
    pub(super) fn encrypt_record_padded(
        &mut self,
        inner_type: u8,
        plaintext: &[u8],
        padding_len: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), RealityError> {
        if plaintext.len() + padding_len > MAX_PLAINTEXT_RECORD {
            return Err(RealityError::Handshake(
                "TLS 1.3 padded plaintext exceeds record limit".into(),
            ));
        }
        let encrypted_len = plaintext.len() + 1 + padding_len + AEAD_TAG_LEN;
        let header = [
            CONTENT_APP_DATA,
            0x03,
            0x03,
            (encrypted_len >> 8) as u8,
            encrypted_len as u8,
        ];
        let nonce = self.next_nonce()?;
        let start = out.len();
        out.reserve(5 + encrypted_len);
        out.extend_from_slice(&header);
        let body_start = out.len();
        out.extend_from_slice(plaintext);
        out.push(inner_type);
        out.resize(out.len() + padding_len, 0);
        match self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(&header), &mut out[body_start..])
        {
            Ok(tag) => {
                out.extend_from_slice(tag.as_ref());
                Ok(())
            }
            Err(_) => {
                out.truncate(start);
                Err(RealityError::Handshake(
                    "TLS 1.3 record encryption failed".into(),
                ))
            }
        }
    }

    fn encrypt_record_into_bytes(
        &mut self,
        inner_type: u8,
        plaintext: &[u8],
        out: &mut BytesMut,
    ) -> Result<(), RealityError> {
        let encrypted_len = plaintext.len() + 1 + AEAD_TAG_LEN;
        if encrypted_len > MAX_CIPHERTEXT_RECORD {
            return Err(RealityError::Handshake(
                "TLS 1.3 plaintext exceeds record limit".into(),
            ));
        }
        let header = [
            CONTENT_APP_DATA,
            0x03,
            0x03,
            (encrypted_len >> 8) as u8,
            encrypted_len as u8,
        ];
        let nonce = self.next_nonce()?;
        let start = out.len();
        out.reserve(5 + encrypted_len);
        out.extend_from_slice(&header);
        let body_start = out.len();
        out.extend_from_slice(plaintext);
        out.extend_from_slice(&[inner_type]);
        match self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(&header), &mut out[body_start..])
        {
            Ok(tag) => {
                out.extend_from_slice(tag.as_ref());
                Ok(())
            }
            Err(_) => {
                out.truncate(start);
                Err(RealityError::Handshake(
                    "TLS 1.3 record encryption failed".into(),
                ))
            }
        }
    }

    /// Decrypts a complete `[5B header][ciphertext+tag]` TLS 1.3 record in
    /// place and returns `(inner_content_type, inner_plaintext_slice)`.
    fn decrypt_record_in_place<'a>(
        &mut self,
        record: &'a mut [u8],
    ) -> Result<(u8, &'a [u8]), RealityError> {
        if record.len() < 5 + AEAD_TAG_LEN + 1 {
            return Err(RealityError::Handshake(
                "TLS 1.3 encrypted record is too short".into(),
            ));
        }
        let mut aad_bytes = [0_u8; 5];
        aad_bytes.copy_from_slice(&record[..5]);
        let nonce = self.next_nonce()?;
        let plaintext = self
            .key
            .open_in_place(nonce, Aad::from(&aad_bytes), &mut record[5..])
            .map_err(|_| {
                RealityError::Handshake("TLS 1.3 record decryption failed (bad record MAC)".into())
            })?;
        // Strip trailing zero padding (RFC 8446 §5.4) to locate inner content type.
        let Some(pos) = plaintext.iter().rposition(|&b| b != 0) else {
            return Err(RealityError::Handshake(
                "TLS 1.3 inner plaintext contains no content type".into(),
            ));
        };
        let inner_type = plaintext[pos];
        if pos > MAX_PLAINTEXT_RECORD {
            return Err(RealityError::Handshake(
                "TLS 1.3 decrypted plaintext exceeds 16 KiB".into(),
            ));
        }
        Ok((inner_type, &plaintext[..pos]))
    }
}

// ---- TLS 1.3 handshake wire helpers ----

/// Constructs a modern browser-style TLS 1.3 ClientHello handshake message
/// (excluding the 5-byte record header) with 32 zero bytes at `session_id`
/// (`[39..71]`) ready for REALITY AEAD AAD computation.
///
/// Offers `X25519MLKEM768` (`0x11EC`) before `X25519` (`0x001D`) in both
/// `supported_groups` and `key_share`, as required by Xray-core 26.x REALITY.
fn build_client_hello(
    client_random: &[u8; 32],
    mlkem768_ek: &[u8; ML_KEM_768_EK_LEN],
    pq_x25519_pub: &[u8; 32],
    x25519_pub: &[u8; 32],
    server_name: &str,
    alpn: &[Vec<u8>],
) -> Vec<u8> {
    let mut exts = Vec::with_capacity(1536);

    // 1. server_name (RFC 6066 §3: omit literal IPs).
    if !server_name.is_empty() && server_name.parse::<IpAddr>().is_err() {
        let name_bytes = server_name.as_bytes();
        let list_len = 1 + 2 + name_bytes.len();
        push_ext_header(&mut exts, EXT_SERVER_NAME, 2 + list_len);
        exts.extend_from_slice(&(list_len as u16).to_be_bytes());
        exts.push(0x00); // host_name
        exts.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
        exts.extend_from_slice(name_bytes);
    }

    // 2. ec_point_formats: uncompressed (0x00).
    push_ext_header(&mut exts, EXT_EC_POINT_FORMATS, 2);
    exts.extend_from_slice(&[0x01, 0x00]);

    // 3. supported_groups: X25519MLKEM768 then X25519.
    push_ext_header(&mut exts, EXT_SUPPORTED_GROUPS, 6);
    exts.extend_from_slice(&4_u16.to_be_bytes());
    exts.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
    exts.extend_from_slice(&GROUP_X25519.to_be_bytes());

    // 4. ALPN (only when non-empty).
    if !alpn.is_empty() {
        let list_len: usize = alpn.iter().map(|p| 1 + p.len()).sum();
        push_ext_header(&mut exts, EXT_ALPN, 2 + list_len);
        exts.extend_from_slice(&(list_len as u16).to_be_bytes());
        for proto in alpn {
            exts.push(proto.len() as u8);
            exts.extend_from_slice(proto);
        }
    }

    // 5. status_request (OCSP).
    push_ext_header(&mut exts, EXT_STATUS_REQUEST, 5);
    exts.extend_from_slice(&[0x01, 0x00, 0x00, 0x00, 0x00]);

    // 6. signature_algorithms (include Ed25519 for REALITY plus common browser schemes).
    let sig_algs: &[u16] = &[
        SIG_ED25519,
        0x0403, // ecdsa_secp256r1_sha256
        0x0804, // rsa_pss_rsae_sha256
        0x0503, // ecdsa_secp384r1_sha384
        0x0805, // rsa_pss_rsae_sha384
        0x0806, // rsa_pss_rsae_sha512
        0x0401, // rsa_pkcs1_sha256
        0x0501, // rsa_pkcs1_sha384
        0x0601, // rsa_pkcs1_sha512
    ];
    push_ext_header(&mut exts, EXT_SIGNATURE_ALGORITHMS, 2 + sig_algs.len() * 2);
    exts.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
    for &alg in sig_algs {
        exts.extend_from_slice(&alg.to_be_bytes());
    }

    // 7. signed_certificate_timestamp.
    push_ext_header(&mut exts, EXT_SCT, 0);

    // 8. key_share: X25519MLKEM768 (1184B ek || 32B x25519) first, then X25519 (32B).
    let pq_key_len = ML_KEM_768_EK_LEN + 32;
    let shares_len = (2 + 2 + pq_key_len) + (2 + 2 + 32);
    push_ext_header(&mut exts, EXT_KEY_SHARE, 2 + shares_len);
    exts.extend_from_slice(&(shares_len as u16).to_be_bytes());
    exts.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
    exts.extend_from_slice(&(pq_key_len as u16).to_be_bytes());
    exts.extend_from_slice(mlkem768_ek);
    exts.extend_from_slice(pq_x25519_pub);
    exts.extend_from_slice(&GROUP_X25519.to_be_bytes());
    exts.extend_from_slice(&32_u16.to_be_bytes());
    exts.extend_from_slice(x25519_pub);

    // 9. psk_key_exchange_modes: psk_dhe_ke (1).
    push_ext_header(&mut exts, EXT_PSK_KEY_EXCHANGE_MODES, 2);
    exts.extend_from_slice(&[0x01, 0x01]);

    // 10. supported_versions: TLS 1.3 (0x0304).
    push_ext_header(&mut exts, EXT_SUPPORTED_VERSIONS, 3);
    exts.extend_from_slice(&[0x02, 0x03, 0x04]);

    let mut body = Vec::with_capacity(96 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version = TLS 1.2
    body.extend_from_slice(client_random);
    body.push(32); // legacy_session_id len = 32
    body.extend_from_slice(&[0_u8; 32]); // zeroed placeholder for REALITY AAD

    let suites: &[u16] = &[
        CS_AES_128_GCM_SHA256,
        CS_AES_256_GCM_SHA384,
        CS_CHACHA20_POLY1305_SHA256,
    ];
    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for &s in suites {
        body.extend_from_slice(&s.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // legacy_compression_methods: null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut msg = Vec::with_capacity(4 + body.len());
    msg.push(HS_CLIENT_HELLO);
    let len = body.len();
    msg.push(((len >> 16) & 0xff) as u8);
    msg.push(((len >> 8) & 0xff) as u8);
    msg.push((len & 0xff) as u8);
    msg.extend_from_slice(&body);
    msg
}

pub(super) fn push_ext_header(out: &mut Vec<u8>, ext_type: u16, len: usize) {
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(len as u16).to_be_bytes());
}

/// Appends `payload` to `out` as one record that is not encrypted.
pub(super) fn push_plaintext_record(
    out: &mut Vec<u8>,
    content_type: u8,
    legacy_version: u16,
    payload: &[u8],
) {
    out.reserve(5 + payload.len());
    out.push(content_type);
    out.extend_from_slice(&legacy_version.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
}

/// Reads available wire bytes into `raw_in` borrowing from `TLS_READ_BUFFERS`
/// only during the synchronous `poll_read` step so parked handshake futures
/// hold neither an 8 KiB stack array nor a pooled buffer across `.await`.
pub(super) async fn read_wire_chunk<IO: AsyncRead + Unpin>(
    io: &mut IO,
    raw_in: &mut BytesMut,
    max_len: usize,
) -> io::Result<usize> {
    std::future::poll_fn(|cx| {
        let mut chunk = crate::buffer_pool::acquire_io_read_buffer();
        let cap = max_len.min(chunk.len());
        let mut rb = ReadBuf::new(&mut chunk[..cap]);
        match Pin::new(&mut *io).poll_read(cx, &mut rb) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                let filled = rb.filled();
                let len = filled.len();
                if len > 0 {
                    raw_in.extend_from_slice(filled);
                }
                Poll::Ready(Ok(len))
            }
        }
    })
    .await
}

pub(super) async fn read_raw_record<IO: AsyncRead + Unpin>(
    io: &mut IO,
    raw_in: &mut BytesMut,
) -> Result<(u8, BytesMut), RealityError> {
    loop {
        if raw_in.len() >= 5 {
            let rec_type = raw_in[0];
            let rec_len = u16::from_be_bytes([raw_in[3], raw_in[4]]) as usize;
            if rec_len > MAX_CIPHERTEXT_RECORD {
                return Err(RealityError::Handshake(format!(
                    "TLS record length {rec_len} exceeds RFC 8446 limit"
                )));
            }
            if raw_in.len() >= 5 + rec_len {
                let mut rec = raw_in.split_to(5 + rec_len);
                let payload = rec.split_off(5);
                return Ok((rec_type, payload));
            }
        }
        let read = read_wire_chunk(io, raw_in, RAW_READ_CHUNK).await?;
        if read == 0 {
            return Err(RealityError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer closed during REALITY TLS 1.3 handshake",
            )));
        }
    }
}

fn take_handshake_message(buf: &mut BytesMut) -> Result<Option<(u8, Vec<u8>)>, RealityError> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let msg_type = buf[0];
    let body_len = ((buf[1] as usize) << 16) | ((buf[2] as usize) << 8) | (buf[3] as usize);
    if body_len > 256 * 1024 {
        return Err(RealityError::Handshake(format!(
            "handshake message length {body_len} exceeds 256 KiB"
        )));
    }
    if buf.len() < 4 + body_len {
        return Ok(None);
    }
    let raw = buf.split_to(4 + body_len).to_vec();
    Ok(Some((msg_type, raw)))
}

pub(super) async fn read_encrypted_hs_msg<IO: AsyncRead + Unpin>(
    io: &mut IO,
    raw_in: &mut BytesMut,
    hs_buf: &mut BytesMut,
    cipher: &mut RecordCipher,
    expected_type: u8,
    ccs_count: &mut usize,
) -> Result<Vec<u8>, RealityError> {
    loop {
        if let Some((msg_type, raw)) = take_handshake_message(hs_buf)? {
            if msg_type != expected_type {
                return Err(RealityError::Handshake(format!(
                    "expected handshake message {expected_type}, got {msg_type}"
                )));
            }
            return Ok(raw);
        }
        loop {
            if raw_in.len() >= 5 {
                let rec_type = raw_in[0];
                let rec_len = u16::from_be_bytes([raw_in[3], raw_in[4]]) as usize;
                if rec_len > MAX_CIPHERTEXT_RECORD {
                    return Err(RealityError::Handshake(format!(
                        "TLS record length {rec_len} exceeds RFC 8446 limit"
                    )));
                }
                if raw_in.len() >= 5 + rec_len {
                    let mut record = raw_in.split_to(5 + rec_len);
                    match rec_type {
                        CONTENT_CHANGE_CIPHER_SPEC => {
                            if rec_len != 1 || record[5] != 0x01 {
                                return Err(RealityError::Handshake(
                                    "malformed TLS 1.3 ChangeCipherSpec record".into(),
                                ));
                            }
                            *ccs_count += 1;
                            if *ccs_count > MAX_HANDSHAKE_CCS_RECORDS {
                                return Err(RealityError::Handshake(
                                    "too many ChangeCipherSpec records during TLS 1.3 handshake"
                                        .into(),
                                ));
                            }
                            continue;
                        }
                        CONTENT_ALERT => {
                            return Err(RealityError::Handshake(format_alert(&record[5..])));
                        }
                        CONTENT_APP_DATA => {
                            let (inner_type, plaintext) =
                                cipher.decrypt_record_in_place(&mut record)?;
                            match inner_type {
                                CONTENT_HANDSHAKE => {
                                    if plaintext.is_empty() {
                                        return Err(RealityError::Handshake(
                                            "empty encrypted handshake record".into(),
                                        ));
                                    }
                                    hs_buf.extend_from_slice(plaintext);
                                    break;
                                }
                                CONTENT_ALERT => {
                                    return Err(RealityError::Handshake(format_alert(plaintext)));
                                }
                                other => {
                                    return Err(RealityError::Handshake(format!(
                                        "unexpected encrypted handshake inner type {other}"
                                    )));
                                }
                            }
                        }
                        other => {
                            return Err(RealityError::Handshake(format!(
                                "unexpected record type {other} during encrypted handshake"
                            )));
                        }
                    }
                }
            }
            let read = read_wire_chunk(io, raw_in, RAW_READ_CHUNK).await?;
            if read == 0 {
                return Err(RealityError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer closed during encrypted REALITY handshake",
                )));
            }
        }
    }
}

enum ServerKeyShare {
    X25519([u8; 32]),
    X25519Mlkem768 {
        mlkem_ct: Box<[u8; ML_KEM_768_CT_LEN]>,
        x25519_pub: [u8; 32],
    },
}

struct ParsedServerHello {
    suite: CipherSuite,
    key_share: ServerKeyShare,
}

fn parse_server_hello(
    raw: &[u8],
    expected_session_id: &[u8; 32],
) -> Result<ParsedServerHello, RealityError> {
    if raw.len() < 4 + 2 + 32 + 1 {
        return Err(RealityError::Handshake("truncated ServerHello".into()));
    }
    let body = &raw[4..];
    if body[0] != 0x03 || body[1] != 0x03 {
        return Err(RealityError::Handshake(
            "invalid ServerHello legacy_version".into(),
        ));
    }
    if body[2..34] == HELLO_RETRY_REQUEST_RANDOM {
        return Err(RealityError::Handshake(
            "unexpected HelloRetryRequest from server".into(),
        ));
    }
    let sid_len = body[34] as usize;
    let mut pos = 35;
    if body.len() < pos + sid_len + 2 + 1 + 2 {
        return Err(RealityError::Handshake(
            "truncated ServerHello fields".into(),
        ));
    }
    if &body[pos..pos + sid_len] != expected_session_id {
        return Err(RealityError::Handshake(
            "ServerHello session_id echo mismatch".into(),
        ));
    }
    pos += sid_len;
    let suite_id = u16::from_be_bytes([body[pos], body[pos + 1]]);
    let suite = CipherSuite::from_id(suite_id)?;
    pos += 2;
    if body[pos] != 0x00 {
        return Err(RealityError::Handshake(
            "non-null ServerHello compression method".into(),
        ));
    }
    pos += 1;
    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if body.len() != pos + exts_len {
        return Err(RealityError::Handshake(
            "ServerHello extensions length mismatch".into(),
        ));
    }
    let mut exts = &body[pos..];
    let mut tls13_version = false;
    let mut key_share: Option<ServerKeyShare> = None;

    while !exts.is_empty() {
        if exts.len() < 4 {
            return Err(RealityError::Handshake(
                "truncated ServerHello extension".into(),
            ));
        }
        let ext_type = u16::from_be_bytes([exts[0], exts[1]]);
        let ext_len = u16::from_be_bytes([exts[2], exts[3]]) as usize;
        if exts.len() < 4 + ext_len {
            return Err(RealityError::Handshake(
                "truncated ServerHello extension body".into(),
            ));
        }
        let ext_data = &exts[4..4 + ext_len];
        exts = &exts[4 + ext_len..];
        match ext_type {
            EXT_SUPPORTED_VERSIONS => {
                if ext_data == [0x03, 0x04] {
                    tls13_version = true;
                }
            }
            EXT_KEY_SHARE => {
                if ext_data.len() < 4 {
                    return Err(RealityError::Handshake(
                        "truncated ServerHello key_share".into(),
                    ));
                }
                let group = u16::from_be_bytes([ext_data[0], ext_data[1]]);
                let key_len = u16::from_be_bytes([ext_data[2], ext_data[3]]) as usize;
                if ext_data.len() != 4 + key_len {
                    return Err(RealityError::Handshake(
                        "ServerHello key_share length mismatch".into(),
                    ));
                }
                let share = &ext_data[4..];
                match (group, key_len) {
                    (GROUP_X25519, 32) => {
                        let mut key = [0_u8; 32];
                        key.copy_from_slice(share);
                        key_share = Some(ServerKeyShare::X25519(key));
                    }
                    (GROUP_X25519_MLKEM768, len) if len == ML_KEM_768_CT_LEN + 32 => {
                        let mut mlkem_ct = Box::new([0_u8; ML_KEM_768_CT_LEN]);
                        mlkem_ct.copy_from_slice(&share[..ML_KEM_768_CT_LEN]);
                        let mut x25519_pub = [0_u8; 32];
                        x25519_pub.copy_from_slice(&share[ML_KEM_768_CT_LEN..]);
                        key_share = Some(ServerKeyShare::X25519Mlkem768 {
                            mlkem_ct,
                            x25519_pub,
                        });
                    }
                    _ => {
                        return Err(RealityError::Handshake(format!(
                            "unsupported ServerHello key_share group 0x{group:04x} (len {key_len})"
                        )));
                    }
                }
            }
            _ => {}
        }
    }

    if !tls13_version {
        return Err(RealityError::Handshake(
            "server did not negotiate TLS 1.3".into(),
        ));
    }
    let key_share =
        key_share.ok_or_else(|| RealityError::Handshake("ServerHello missing key_share".into()))?;
    Ok(ParsedServerHello { suite, key_share })
}

fn parse_encrypted_extensions_alpn(raw: &[u8]) -> Result<Option<Vec<u8>>, RealityError> {
    if raw.len() < 6 {
        return Err(RealityError::Handshake(
            "truncated EncryptedExtensions".into(),
        ));
    }
    let exts_len = u16::from_be_bytes([raw[4], raw[5]]) as usize;
    if raw.len() != 6 + exts_len {
        return Err(RealityError::Handshake(
            "EncryptedExtensions length mismatch".into(),
        ));
    }
    let mut exts = &raw[6..];
    while !exts.is_empty() {
        if exts.len() < 4 {
            return Err(RealityError::Handshake(
                "truncated EncryptedExtensions entry".into(),
            ));
        }
        let ext_type = u16::from_be_bytes([exts[0], exts[1]]);
        let ext_len = u16::from_be_bytes([exts[2], exts[3]]) as usize;
        if exts.len() < 4 + ext_len {
            return Err(RealityError::Handshake(
                "truncated EncryptedExtensions entry body".into(),
            ));
        }
        let data = &exts[4..4 + ext_len];
        exts = &exts[4 + ext_len..];
        if ext_type == EXT_ALPN {
            if data.len() < 3 {
                return Err(RealityError::Handshake("invalid ALPN extension".into()));
            }
            let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
            let proto_len = data[2] as usize;
            if data.len() != 2 + list_len || list_len != 1 + proto_len || proto_len == 0 {
                return Err(RealityError::Handshake("malformed ALPN extension".into()));
            }
            return Ok(Some(data[3..3 + proto_len].to_vec()));
        }
    }
    Ok(None)
}

fn parse_leaf_certificate_der(raw: &[u8]) -> Result<Vec<u8>, RealityError> {
    if raw.len() < 4 + 1 + 3 {
        return Err(RealityError::Handshake(
            "truncated Certificate message".into(),
        ));
    }
    let body = &raw[4..];
    let ctx_len = body[0] as usize;
    let pos = 1 + ctx_len;
    if body.len() < pos + 3 {
        return Err(RealityError::Handshake("truncated Certificate list".into()));
    }
    let list_len =
        ((body[pos] as usize) << 16) | ((body[pos + 1] as usize) << 8) | (body[pos + 2] as usize);
    let list = body
        .get(pos + 3..pos + 3 + list_len)
        .ok_or_else(|| RealityError::Handshake("Certificate list length mismatch".into()))?;
    if list.len() < 3 {
        return Err(RealityError::AuthFailed(
            "server presented empty certificate list".into(),
        ));
    }
    let cert_len = ((list[0] as usize) << 16) | ((list[1] as usize) << 8) | (list[2] as usize);
    let cert = list
        .get(3..3 + cert_len)
        .ok_or_else(|| RealityError::Handshake("truncated leaf certificate".into()))?;
    Ok(cert.to_vec())
}

fn verify_certificate_verify(
    raw: &[u8],
    ed25519_pub: &[u8; 32],
    transcript_hash: &[u8],
) -> Result<(), RealityError> {
    if raw.len() < 4 + 4 {
        return Err(RealityError::Handshake(
            "truncated CertificateVerify".into(),
        ));
    }
    let body = &raw[4..];
    let scheme = u16::from_be_bytes([body[0], body[1]]);
    let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
    if scheme != SIG_ED25519 {
        return Err(RealityError::AuthFailed(format!(
            "REALITY CertificateVerify used scheme 0x{scheme:04x} instead of Ed25519"
        )));
    }
    if body.len() != 4 + sig_len {
        return Err(RealityError::Handshake(
            "CertificateVerify signature length mismatch".into(),
        ));
    }
    let sig = &body[4..];

    // RFC 8446 §4.4.3 signed content.
    let mut content = Vec::with_capacity(64 + 34 + transcript_hash.len());
    content.extend_from_slice(&[0x20_u8; 64]);
    content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
    content.extend_from_slice(transcript_hash);

    signature::UnparsedPublicKey::new(&signature::ED25519, ed25519_pub)
        .verify(&content, sig)
        .map_err(|_| RealityError::AuthFailed("invalid Ed25519 CertificateVerify signature".into()))
}

pub(super) fn verify_finished(
    suite: CipherSuite,
    hs_secret: &[u8],
    transcript_hash: &[u8],
    raw: &[u8],
) -> Result<(), RealityError> {
    let hash_len = suite.hash_len();
    if raw.len() != 4 + hash_len {
        return Err(RealityError::Handshake("invalid Finished length".into()));
    }
    let finished_key = hkdf_expand_label(suite, hs_secret, b"finished", &[], hash_len)?;
    let mac_key = hmac::Key::new(suite.hmac_alg(), &finished_key);
    hmac::verify(&mac_key, transcript_hash, &raw[4..])
        .map_err(|_| RealityError::Handshake("Finished MAC mismatch".into()))
}

fn format_alert(body: &[u8]) -> String {
    if body.len() >= 2 {
        format!("peer sent TLS alert (level={}, desc={})", body[0], body[1])
    } else {
        "peer sent malformed TLS alert".into()
    }
}

// ---- Minimal ASN.1 DER X.509 parser (Ed25519 public key + signatureValue) ----

pub(super) fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    let (&tag, rest) = input
        .split_first()
        .ok_or_else(|| "truncated DER element".to_string())?;
    let (&len_byte, rest) = rest
        .split_first()
        .ok_or_else(|| "truncated DER length".to_string())?;
    let (len, rest) = if len_byte < 0x80 {
        (len_byte as usize, rest)
    } else {
        let count = (len_byte & 0x7f) as usize;
        if count == 0 || count > 4 || rest.len() < count {
            return Err("unsupported or truncated DER length".into());
        }
        let mut len = 0usize;
        for &b in &rest[..count] {
            len = (len << 8) | (b as usize);
        }
        (len, &rest[count..])
    };
    if rest.len() < len {
        return Err("DER value exceeds buffer".into());
    }
    Ok((tag, &rest[..len], &rest[len..]))
}

/// Extracts the 32-byte Ed25519 subject public key and 64-byte X.509
/// `signatureValue` from a DER-encoded X.509 certificate (RFC 5280 §4.1).
fn extract_ed25519_pubkey_and_sig(cert_der: &[u8]) -> Result<([u8; 32], [u8; 64]), String> {
    let (tag, cert_seq, trailing) = read_der_tlv(cert_der)?;
    if tag != 0x30 || !trailing.is_empty() {
        return Err("certificate is not a single DER SEQUENCE".into());
    }

    let (tbs_tag, tbs_seq, rest) = read_der_tlv(cert_seq)?;
    if tbs_tag != 0x30 {
        return Err("TBSCertificate is not a SEQUENCE".into());
    }
    let (sig_alg_tag, _sig_alg, rest) = read_der_tlv(rest)?;
    if sig_alg_tag != 0x30 {
        return Err("signatureAlgorithm is not a SEQUENCE".into());
    }
    let (sig_val_tag, sig_bits, rest) = read_der_tlv(rest)?;
    if sig_val_tag != 0x03 || !rest.is_empty() || sig_bits.len() != 65 || sig_bits[0] != 0 {
        return Err("certificate signatureValue is not a 64-byte BIT STRING".into());
    }
    let mut cert_sig = [0_u8; 64];
    cert_sig.copy_from_slice(&sig_bits[1..65]);

    // Walk TBSCertificate fields to SubjectPublicKeyInfo:
    // [0] EXPLICIT version (optional), serialNumber, signature, issuer, validity, subject, spki.
    let mut cursor = tbs_seq;
    if cursor.first() == Some(&0xa0) {
        let (_, _, next) = read_der_tlv(cursor)?;
        cursor = next;
    }
    for _ in 0..5 {
        let (_, _, next) = read_der_tlv(cursor)?;
        cursor = next;
    }
    let (spki_tag, spki_seq, _) = read_der_tlv(cursor)?;
    if spki_tag != 0x30 {
        return Err("SubjectPublicKeyInfo is not a SEQUENCE".into());
    }
    let (alg_tag, alg_seq, rest) = read_der_tlv(spki_seq)?;
    if alg_tag != 0x30 {
        return Err("SubjectPublicKeyInfo.algorithm is not a SEQUENCE".into());
    }
    let (oid_tag, oid_val, _) = read_der_tlv(alg_seq)?;
    if oid_tag != 0x06 || oid_val != OID_ED25519 {
        return Err("leaf certificate public key is not Ed25519".into());
    }
    let (pk_tag, pk_bits, _) = read_der_tlv(rest)?;
    if pk_tag != 0x03 || pk_bits.len() != 33 || pk_bits[0] != 0 {
        return Err("Ed25519 subjectPublicKey is not a 32-byte BIT STRING".into());
    }
    let mut pubkey = [0_u8; 32];
    pubkey.copy_from_slice(&pk_bits[1..33]);
    Ok((pubkey, cert_sig))
}

#[cfg(any(test, feature = "server"))]
impl<IO> RealityTlsStream<IO> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new_server(
        io: IO,
        suite: CipherSuite,
        negotiated_alpn: Option<Vec<u8>>,
        read_secret: Vec<u8>,
        write_secret: Vec<u8>,
        read_cipher: RecordCipher,
        write_cipher: RecordCipher,
        raw_in: BytesMut,
    ) -> Self {
        Self {
            io,
            suite,
            is_server: true,
            negotiated_alpn,
            read_secret,
            write_secret,
            read_cipher,
            write_cipher,
            raw_in,
            plain_out: BytesMut::new(),
            post_hs_buf: BytesMut::new(),
            raw_out: BytesMut::new(),
            read_direct: false,
            write_direct: false,
            peer_closed: false,
            io_eof: false,
            close_notify_queued: false,
            key_update_owed: false,
            consecutive_key_updates: 0,
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// Generates an X25519 REALITY keypair `(private_b64, (), public_b64)` via
    /// [`crate::inbound::listener::RealityServerConfig::generate_keypair`].
    pub(crate) fn generate_reality_keypair() -> (String, (), String) {
        let (priv_b64, pub_b64) = crate::inbound::listener::RealityServerConfig::generate_keypair();
        (priv_b64, (), pub_b64)
    }

    pub(crate) use crate::tls::reality_server::test_support::{
        accept_reality, accept_reality_hybrid, accept_tls13_for_test, ServerRealityTestConfig,
    };

    impl<IO> RealityTlsStream<IO> {
        /// What the stream has allocated for the peer's bytes, when it has
        /// none of them.
        pub(crate) fn read_buffers_for_test(&mut self) -> usize {
            crate::test_support::allocated(&mut self.raw_in)
                + crate::test_support::allocated(&mut self.plain_out)
        }
    }

    impl<IO: AsyncRead + AsyncWrite + Unpin> RealityTlsStream<IO> {
        pub(crate) async fn drain_into_sink_for_test(mut self) {
            self.io.shutdown().await.unwrap();
            let mut sink = tokio::io::sink();
            let _ = tokio::io::copy(&mut self.io, &mut sink).await;
        }
    }

    impl<IO: AsyncWrite + Unpin> RealityTlsStream<IO> {
        pub(crate) async fn send_raw_handshake_for_test(
            &mut self,
            msg: &[u8],
        ) -> Result<(), String> {
            let mut extra = Vec::new();
            self.write_cipher
                .encrypt_record(CONTENT_HANDSHAKE, msg, &mut extra)
                .map_err(|e| e.to_string())?;
            self.io.write_all(&extra).await.map_err(|e| e.to_string())?;
            self.io.flush().await.map_err(|e| e.to_string())
        }

        pub(crate) async fn send_key_update_for_test(
            &mut self,
            request_update: bool,
        ) -> Result<(), String> {
            let ku = [HS_KEY_UPDATE, 0x00, 0x00, 0x01, u8::from(request_update)];
            self.send_raw_handshake_for_test(&ku).await?;
            self.update_write_key_for_test()
        }

        /// What follows a `KeyUpdate` this side has sent: its next records
        /// are under the next key.
        pub(crate) fn update_write_key_for_test(&mut self) -> Result<(), String> {
            let hash_len = self.suite.hash_len();
            self.write_secret = hkdf_expand_label(
                self.suite,
                &self.write_secret,
                b"traffic upd",
                &[],
                hash_len,
            )
            .map_err(|e| e.to_string())?;
            self.write_cipher = RecordCipher::from_secret(self.suite, &self.write_secret)
                .map_err(|e| e.to_string())?;
            Ok(())
        }

        pub(super) fn write_raw_wire_for_test<'a>(
            &'a mut self,
            bytes: &'a [u8],
        ) -> impl std::future::Future<Output = io::Result<()>> + 'a {
            async move {
                self.io.write_all(bytes).await?;
                self.io.flush().await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    use super::test_support::{
        accept_reality, accept_reality_hybrid, generate_reality_keypair, ServerRealityTestConfig,
    };
    use super::*;

    #[test]
    fn validates_reality_options_public_key_and_short_id() {
        let (_, _, pub_b64) = generate_reality_keypair();
        let padded = URL_SAFE.encode(URL_SAFE_NO_PAD.decode(&pub_b64).unwrap());
        for key in [&pub_b64, &padded] {
            let opts = RealityNodeOptions {
                public_key: key.clone(),
                short_id: Some("01ab".into()),
                spider_x: Some("/".into()),
            };
            assert_eq!(unsupported_reality_option(Some(&opts), true), None);
            assert!(RealityClient::new("1.2.3.4", Some("sni.test".into()), vec![], &opts).is_ok());
        }

        assert!(unsupported_reality_option(
            Some(&RealityNodeOptions {
                public_key: pub_b64.clone(),
                ..Default::default()
            }),
            false
        )
        .is_some_and(|e| e.contains("tls: true")));

        assert!(unsupported_reality_option(
            Some(&RealityNodeOptions {
                public_key: "AAAA".into(),
                ..Default::default()
            }),
            true
        )
        .is_some());
        assert!(unsupported_reality_option(
            Some(&RealityNodeOptions {
                public_key: pub_b64.clone(),
                short_id: Some("abc".into()),
                ..Default::default()
            }),
            true
        )
        .is_some());
        assert!(unsupported_reality_option(
            Some(&RealityNodeOptions {
                public_key: pub_b64,
                short_id: Some("zzzz".into()),
                ..Default::default()
            }),
            true
        )
        .is_some());
    }

    #[tokio::test]
    async fn reality_handshakes_across_all_three_tls13_ciphers_and_handles_key_update() {
        for suite in [
            CS_AES_128_GCM_SHA256,
            CS_AES_256_GCM_SHA384,
            CS_CHACHA20_POLY1305_SHA256,
        ] {
            let (priv_b64, _, pub_b64) = generate_reality_keypair();
            let (client_io, server_io) = duplex(64 * 1024);

            let server = tokio::spawn(async move {
                let mut stream = accept_reality(
                    server_io,
                    &ServerRealityTestConfig {
                        private_key: &priv_b64,
                        short_id: "01234567",
                        cipher_suite: suite,
                        alpn: Some(b"h2".to_vec()),
                        forge_cert_sig: false,
                        send_nst_and_key_update: true,
                    },
                )
                .await
                .expect("server reality accept");

                stream.write_all(b"after-key-update").await.unwrap();
                stream.flush().await.unwrap();

                let mut back = [0_u8; 11];
                stream.read_exact(&mut back).await.unwrap();
                assert_eq!(&back, b"client-post");
            });

            let client_cfg = RealityClient::new(
                "127.0.0.1",
                Some("www.example.com".into()),
                vec![b"h2".to_vec()],
                &RealityNodeOptions {
                    public_key: pub_b64,
                    short_id: Some("01234567".into()),
                    ..Default::default()
                },
            )
            .unwrap();
            let mut client = client_cfg
                .connect(client_io)
                .await
                .expect("client reality connect");
            assert_eq!(client.alpn_protocol(), Some(b"h2".as_slice()));

            let mut msg = [0_u8; 16];
            client.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"after-key-update");

            client.write_all(b"client-post").await.unwrap();
            client.flush().await.unwrap();
            client.shutdown().await.unwrap();
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn reality_rejects_wrong_short_id_wrong_key_and_forged_cert_as_auth_failed() {
        for (wrong_short_id, wrong_key, forge) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            let (priv_b64, _, pub_b64) = generate_reality_keypair();
            let (_, _, other_pub_b64) = generate_reality_keypair();
            let (client_io, server_io) = duplex(32 * 1024);

            let _server = tokio::spawn(async move {
                let _ = accept_reality(
                    server_io,
                    &ServerRealityTestConfig {
                        private_key: &priv_b64,
                        short_id: "aabb",
                        cipher_suite: CS_AES_128_GCM_SHA256,
                        alpn: None,
                        forge_cert_sig: forge,
                        send_nst_and_key_update: false,
                    },
                )
                .await;
            });

            let client_cfg = RealityClient::new(
                "127.0.0.1",
                Some("www.example.com".into()),
                vec![],
                &RealityNodeOptions {
                    public_key: if wrong_key { other_pub_b64 } else { pub_b64 },
                    short_id: Some(if wrong_short_id { "ccdd" } else { "aabb" }.into()),
                    ..Default::default()
                },
            )
            .unwrap();

            let err = match client_cfg.connect(client_io).await {
                Ok(_) => panic!("invalid REALITY credentials must fail"),
                Err(error) => error,
            };
            assert!(
                matches!(err, RealityError::AuthFailed(_)),
                "expected AuthFailed, got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn reality_exact_record_boundary_splice_preserves_coalesced_raw_bytes() {
        let (priv_b64, _, pub_b64) = generate_reality_keypair();
        let (client_io, server_io) = duplex(64 * 1024);

        let server = tokio::spawn(async move {
            let mut tls = accept_reality(
                server_io,
                &ServerRealityTestConfig {
                    private_key: &priv_b64,
                    short_id: "",
                    cipher_suite: CS_CHACHA20_POLY1305_SHA256,
                    alpn: None,
                    forge_cert_sig: false,
                    send_nst_and_key_update: false,
                },
            )
            .await
            .unwrap();

            tls.write_all(b"SPLICE").await.unwrap();
            tls.flush().await.unwrap();
            tls.enter_write_direct();
            tls.write_all(b"\x17\x03\x03coalesced-raw-data")
                .await
                .unwrap();
            tls.flush().await.unwrap();

            tls.enter_read_direct();
            let mut reply = [0_u8; 9];
            tls.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"raw-reply");
        });

        let client_cfg = RealityClient::new(
            "127.0.0.1",
            Some("www.example.com".into()),
            vec![],
            &RealityNodeOptions {
                public_key: pub_b64,
                ..Default::default()
            },
        )
        .unwrap();
        let mut client = client_cfg.connect(client_io).await.unwrap();
        tokio::task::yield_now().await;

        let mut marker = [0_u8; 6];
        client.read_exact(&mut marker).await.unwrap();
        assert_eq!(&marker, b"SPLICE");
        client.enter_read_direct();
        client.enter_write_direct();

        let mut raw = [0_u8; 21];
        client.read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, b"\x17\x03\x03coalesced-raw-data");

        client.write_all(b"raw-reply").await.unwrap();
        client.flush().await.unwrap();
        client.shutdown().await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn reality_handshake_supports_x25519_mlkem768_server_share() {
        let (priv_b64, _, pub_b64) = generate_reality_keypair();
        let (client_io, server_io) = duplex(64 * 1024);

        let server = tokio::spawn(async move {
            let mut stream = accept_reality_hybrid(
                server_io,
                &ServerRealityTestConfig {
                    private_key: &priv_b64,
                    short_id: "01020304",
                    cipher_suite: CS_AES_256_GCM_SHA384,
                    alpn: Some(b"h2".to_vec()),
                    forge_cert_sig: false,
                    send_nst_and_key_update: true,
                },
            )
            .await
            .expect("hybrid server reality accept");

            stream.write_all(b"pq-hybrid-ok").await.unwrap();
            stream.flush().await.unwrap();
            let mut back = [0_u8; 7];
            stream.read_exact(&mut back).await.unwrap();
            assert_eq!(&back, b"pq-echo");
        });

        let client_cfg = RealityClient::new(
            "127.0.0.1",
            Some("www.example.com".into()),
            vec![b"h2".to_vec()],
            &RealityNodeOptions {
                public_key: pub_b64,
                short_id: Some("01020304".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let mut client = client_cfg
            .connect(client_io)
            .await
            .expect("hybrid client reality connect");
        assert_eq!(client.alpn_protocol(), Some(b"h2".as_slice()));

        let mut msg = [0_u8; 12];
        client.read_exact(&mut msg).await.unwrap();
        assert_eq!(&msg, b"pq-hybrid-ok");
        client.write_all(b"pq-echo").await.unwrap();
        client.flush().await.unwrap();
        client.shutdown().await.unwrap();
        server.await.unwrap();
    }

    /// INB-1: Post-handshake outer plaintext Alert (`0x15`) and outer plaintext
    /// CCS (`0x14`) MUST fail immediately with `InvalidData` instead of
    /// truncating the stream as clean EOF or spinning.
    #[tokio::test]
    async fn post_handshake_rejects_outer_plaintext_alert_and_ccs() {
        for injected in [
            // 7-byte unauthenticated plaintext close_notify MITM truncation attempt
            &[CONTENT_ALERT, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00][..],
            // 6-byte unauthenticated plaintext ChangeCipherSpec
            &CLIENT_CCS_RECORD[..],
        ] {
            let (priv_b64, _, pub_b64) = generate_reality_keypair();
            let (client_io, server_io) = duplex(16 * 1024);

            let injected = injected.to_vec();
            let server = tokio::spawn(async move {
                let mut stream = accept_reality(
                    server_io,
                    &ServerRealityTestConfig {
                        private_key: &priv_b64,
                        short_id: "",
                        cipher_suite: CS_AES_128_GCM_SHA256,
                        alpn: None,
                        forge_cert_sig: false,
                        send_nst_and_key_update: false,
                    },
                )
                .await
                .unwrap();
                stream.write_all(b"head").await.unwrap();
                stream.flush().await.unwrap();
                stream.write_raw_wire_for_test(&injected).await.unwrap();
            });

            let client_cfg = RealityClient::new(
                "127.0.0.1",
                Some("www.example.com".into()),
                vec![],
                &RealityNodeOptions {
                    public_key: pub_b64,
                    ..Default::default()
                },
            )
            .unwrap();
            let mut client = client_cfg.connect(client_io).await.unwrap();

            let mut head = [0_u8; 4];
            client.read_exact(&mut head).await.unwrap();
            assert_eq!(&head, b"head");

            let mut next = [0_u8; 8];
            let err = client
                .read(&mut next)
                .await
                .expect_err("outer plaintext record after handshake must fail");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            server.await.unwrap();
        }
    }

    /// INB-1: Handshake CCS validation enforces `rec_len == 1 && byte == 0x01`
    /// and caps CCS records per handshake at 2.
    #[tokio::test]
    async fn handshake_enforces_strict_ccs_format_and_cap_of_two() {
        let mut cipher =
            RecordCipher::from_secret(CipherSuite::Aes128GcmSha256, &[0x11; 32]).unwrap();
        let mut sender =
            RecordCipher::from_secret(CipherSuite::Aes128GcmSha256, &[0x11; 32]).unwrap();

        // 1. Two valid CCS records followed by encrypted Finished succeed.
        let mut wire = Vec::new();
        wire.extend_from_slice(&CLIENT_CCS_RECORD);
        wire.extend_from_slice(&CLIENT_CCS_RECORD);
        sender
            .encrypt_record(CONTENT_HANDSHAKE, &[HS_FINISHED, 0, 0, 1, 0xaa], &mut wire)
            .unwrap();
        let (mut reader, mut writer) = duplex(4096);
        writer.write_all(&wire).await.unwrap();
        drop(writer);
        let mut raw_in = BytesMut::new();
        let mut hs_buf = BytesMut::new();
        let mut ccs_count = 0;
        let msg = read_encrypted_hs_msg(
            &mut reader,
            &mut raw_in,
            &mut hs_buf,
            &mut cipher,
            HS_FINISHED,
            &mut ccs_count,
        )
        .await
        .unwrap();
        assert_eq!(ccs_count, 2);
        assert_eq!(msg, vec![HS_FINISHED, 0, 0, 1, 0xaa]);

        // 2. Third CCS record in the same handshake is rejected.
        let mut wire3 = Vec::new();
        for _ in 0..3 {
            wire3.extend_from_slice(&CLIENT_CCS_RECORD);
        }
        let (mut reader, mut writer) = duplex(4096);
        writer.write_all(&wire3).await.unwrap();
        drop(writer);
        let mut raw_in = BytesMut::new();
        let mut hs_buf = BytesMut::new();
        let mut ccs_count = 0;
        let mut dummy =
            RecordCipher::from_secret(CipherSuite::Aes128GcmSha256, &[0x22; 32]).unwrap();
        let err = read_encrypted_hs_msg(
            &mut reader,
            &mut raw_in,
            &mut hs_buf,
            &mut dummy,
            HS_FINISHED,
            &mut ccs_count,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, RealityError::Handshake(_)), "{err:?}");

        // 3. Malformed CCS (`rec_len != 1` or payload `!= 0x01`) is rejected.
        for bad_ccs in [
            &[CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x02][..],
            &[
                CONTENT_CHANGE_CIPHER_SPEC,
                0x03,
                0x03,
                0x00,
                0x02,
                0x01,
                0x01,
            ][..],
        ] {
            let (mut reader, mut writer) = duplex(4096);
            writer.write_all(bad_ccs).await.unwrap();
            drop(writer);
            let mut raw_in = BytesMut::new();
            let mut hs_buf = BytesMut::new();
            let mut ccs_count = 0;
            let mut dummy =
                RecordCipher::from_secret(CipherSuite::Aes128GcmSha256, &[0x33; 32]).unwrap();
            assert!(matches!(
                read_encrypted_hs_msg(
                    &mut reader,
                    &mut raw_in,
                    &mut hs_buf,
                    &mut dummy,
                    HS_FINISHED,
                    &mut ccs_count,
                )
                .await,
                Err(RealityError::Handshake(_))
            ));
        }
    }

    /// INB-3: Enforces `<= 4` consecutive KeyUpdates without application data
    /// and immediately rejects client-sent non-`KeyUpdate` post-handshake
    /// headers at 4 bytes on the server side.
    #[tokio::test]
    async fn enforces_post_handshake_key_update_caps_and_server_header_guard() {
        // Part A: 4 consecutive KeyUpdates succeed; 5th without app data fails;
        // app data resets the consecutive counter.
        {
            let (priv_b64, _, pub_b64) = generate_reality_keypair();
            let (client_io, server_io) = duplex(64 * 1024);

            let server = tokio::spawn(async move {
                let mut srv = accept_reality(
                    server_io,
                    &ServerRealityTestConfig {
                        private_key: &priv_b64,
                        short_id: "",
                        cipher_suite: CS_AES_128_GCM_SHA256,
                        alpn: None,
                        forge_cert_sig: false,
                        send_nst_and_key_update: false,
                    },
                )
                .await
                .unwrap();

                for _ in 0..4 {
                    srv.send_key_update_for_test(false).await.unwrap();
                }
                srv.write_all(b"reset").await.unwrap();
                srv.flush().await.unwrap();

                // Now 5 consecutive KeyUpdates without app data -> 5th triggers rejection!
                for _ in 0..5 {
                    srv.send_key_update_for_test(false).await.unwrap();
                }
            });

            let client_cfg = RealityClient::new(
                "127.0.0.1",
                Some("www.example.com".into()),
                vec![],
                &RealityNodeOptions {
                    public_key: pub_b64,
                    ..Default::default()
                },
            )
            .unwrap();
            let mut client = client_cfg.connect(client_io).await.unwrap();

            let mut msg = [0_u8; 5];
            client.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"reset");

            let err = client.read(&mut msg).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(err.to_string().contains("KeyUpdate"), "{err}");
            server.await.unwrap();
        }

        // Part B: Server instance immediately rejects a 4-byte `NewSessionTicket`
        // header sent by a malicious client without buffering a 64 KiB body.
        {
            let (priv_b64, _, pub_b64) = generate_reality_keypair();
            let (client_io, server_io) = duplex(16 * 1024);

            let server = tokio::spawn(async move {
                let mut srv = accept_reality(
                    server_io,
                    &ServerRealityTestConfig {
                        private_key: &priv_b64,
                        short_id: "",
                        cipher_suite: CS_AES_128_GCM_SHA256,
                        alpn: None,
                        forge_cert_sig: false,
                        send_nst_and_key_update: false,
                    },
                )
                .await
                .unwrap();
                let mut buf = [0_u8; 16];
                let err = srv.read(&mut buf).await.unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::InvalidData);
                assert!(err.to_string().contains("post-handshake"), "{err}");
            });

            let client_cfg = RealityClient::new(
                "127.0.0.1",
                Some("www.example.com".into()),
                vec![],
                &RealityNodeOptions {
                    public_key: pub_b64,
                    ..Default::default()
                },
            )
            .unwrap();
            let mut client = client_cfg.connect(client_io).await.unwrap();
            // Send ONLY 4 header bytes claiming a 64 KiB NewSessionTicket!
            client
                .send_raw_handshake_for_test(&[HS_NEW_SESSION_TICKET, 0x01, 0x00, 0x00])
                .await
                .unwrap();
            server.await.unwrap();
        }
    }

    /// Requests for this side's next key, each behind a byte of data, while
    /// its transport takes nothing from it. Reading them queues nothing for
    /// the transport, and the next write answers them all with one
    /// `KeyUpdate` ahead of its record (RFC 8446 §4.6.3).
    #[tokio::test]
    async fn key_update_requests_are_answered_once_with_the_next_write() {
        struct GatedIo<S> {
            inner: S,
            block_writes: Arc<AtomicBool>,
        }
        impl<S: AsyncRead + Unpin> AsyncRead for GatedIo<S> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }
        impl<S: AsyncWrite + Unpin> AsyncWrite for GatedIo<S> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.block_writes.load(Ordering::Acquire) {
                    return Poll::Pending;
                }
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }
            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let (priv_b64, _, pub_b64) = generate_reality_keypair();
        let (client_io, server_raw) = duplex(512 * 1024);
        let block_writes = Arc::new(AtomicBool::new(false));
        let server_io = GatedIo {
            inner: server_raw,
            block_writes: Arc::clone(&block_writes),
        };
        let srv_task = tokio::spawn(async move {
            accept_reality(
                server_io,
                &ServerRealityTestConfig {
                    private_key: &priv_b64,
                    short_id: "",
                    cipher_suite: CS_AES_128_GCM_SHA256,
                    alpn: None,
                    forge_cert_sig: false,
                    send_nst_and_key_update: false,
                },
            )
            .await
            .unwrap()
        });
        let client_cfg = RealityClient::new(
            "127.0.0.1",
            Some("www.example.com".into()),
            vec![],
            &RealityNodeOptions {
                public_key: pub_b64,
                ..Default::default()
            },
        )
        .unwrap();
        let mut client = client_cfg.connect(client_io).await.unwrap();
        let mut srv = srv_task.await.unwrap();

        block_writes.store(true, Ordering::Release);
        for _ in 0..1400 {
            client.write_all(b"a").await.unwrap();
            client.flush().await.unwrap();
            client.send_key_update_for_test(true).await.unwrap();
        }
        let mut byte = [0_u8; 1];
        for _ in 0..1400 {
            srv.read_exact(&mut byte).await.unwrap();
            assert_eq!(&byte, b"a");
        }
        assert!(srv.raw_out.is_empty());
        assert_eq!(srv.raw_out.capacity(), 0);

        // The client reads the answer under the server's next key, which it
        // has after one `KeyUpdate` and no other number of them.
        block_writes.store(false, Ordering::Release);
        srv.write_all(b"answer").await.unwrap();
        srv.flush().await.unwrap();
        let mut answer = [0_u8; 6];
        client.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"answer");
        assert_eq!(srv.raw_out.capacity(), 0);
    }

    #[tokio::test]
    async fn a_writer_that_waits_is_woken_beside_a_task_that_reads() {
        let (priv_b64, _, pub_b64) = generate_reality_keypair();
        let (client_io, server_io) = duplex(64);
        let server = tokio::spawn(async move {
            accept_reality(
                server_io,
                &ServerRealityTestConfig {
                    private_key: &priv_b64,
                    short_id: "",
                    cipher_suite: CS_AES_128_GCM_SHA256,
                    alpn: None,
                    forge_cert_sig: false,
                    send_nst_and_key_update: false,
                },
            )
            .await
            .unwrap()
        });
        let client = RealityClient::new(
            "127.0.0.1",
            Some("www.example.com".into()),
            vec![],
            &RealityNodeOptions {
                public_key: pub_b64,
                ..Default::default()
            },
        )
        .unwrap()
        .connect(client_io)
        .await
        .unwrap();
        let srv = server.await.unwrap();
        // The server's end is the one a datagram face splits.
        crate::test_support::assert_a_waiting_writer_is_woken_beside_a_reader(srv, client).await;
    }

    #[tokio::test]
    async fn pre_dial_prepared_client_completes_handshake_within_tight_deadline() {
        let (priv_b64, _, pub_b64) = generate_reality_keypair();
        let client_cfg = RealityClient::new(
            "127.0.0.1",
            Some("www.example.com".into()),
            vec![b"h2".to_vec()],
            &RealityNodeOptions {
                public_key: pub_b64,
                short_id: Some("01ab".into()),
                spider_x: None,
            },
        )
        .unwrap();

        // Pre-generate ML-KEM-768 + X25519 key shares before opening the transport.
        let prepared = client_cfg.prepare().unwrap();

        let (client_io, server_io) = duplex(32 * 1024);
        let srv_task = tokio::spawn(async move {
            accept_reality(
                server_io,
                &ServerRealityTestConfig {
                    private_key: &priv_b64,
                    short_id: "01ab",
                    cipher_suite: CS_AES_128_GCM_SHA256,
                    alpn: Some(b"h2".to_vec()),
                    forge_cert_sig: false,
                    send_nst_and_key_update: false,
                },
            )
            .await
            .unwrap()
        });

        let mut client = prepared.connect(client_io).await.unwrap();
        assert_eq!(client.alpn_protocol(), Some(&b"h2"[..]));
        let mut srv = srv_task.await.unwrap();

        client.write_all(b"ping").await.unwrap();
        client.flush().await.unwrap();
        let mut out = [0_u8; 4];
        srv.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"ping");
    }
}
