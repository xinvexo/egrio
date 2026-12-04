//! Pure-Rust + `aws-lc-rs` SIP022/SIP023 UDP packet wire codec.
//!
//! Replaces `shadowsocks::relay::udprelay::aead_2022` so UDP header encryption,
//! EIH encoding, timestamp bounds, padding bounds, and SOCKS5 address parsing
//! run without unaligned pointer casts, unchecked cursor seeks, or global
//! pointer-keyed cipher caches.

use std::ops::Range;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::cipher::{
    Algorithm, DecryptingKey, DecryptionContext, EncryptingKey, EncryptionContext,
    UnboundCipherKey, AES_128, AES_256,
};
use bytes::Bytes;
use shadowsocks_crypto::{utils::random_iv_or_salt, v2::udp::UdpCipher, CipherKind};

use crate::target::{parse_socks_address, ConnectTarget};

pub(super) const CLIENT_SOCKET_TYPE: u8 = 0;
pub(super) const SERVER_SOCKET_TYPE: u8 = 1;
pub(super) const MAX_TIMESTAMP_DIFF_SECS: u64 = 30;
pub(super) const MAX_PADDING_LEN: usize = 900;
const AES_BLOCK_LEN: usize = 16;
const CHACHA_NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const SESSION_PACKET_HEADER_LEN: usize = 16;
const CLIENT_BODY_FIXED_LEN: usize = 1 + 8 + 2;
const SERVER_BODY_FIXED_LEN: usize = 1 + 8 + 8 + 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ClientPacketMeta {
    pub(super) client_session_id: u64,
    pub(super) packet_id: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ServerPacketMeta {
    pub(super) server_session_id: u64,
    pub(super) packet_id: u64,
}

pub(in crate::protocols::shadowsocks) struct AesEihHop {
    ipsk_enc: EncryptingKey,
    next_psk_hash: [u8; AES_BLOCK_LEN],
}

/// Outbound per-profile UDP cipher configuration.
pub(in crate::protocols::shadowsocks) enum ClientConfigCrypto {
    Aes {
        method: CipherKind,
        user_key: Box<[u8]>,
        header_enc: EncryptingKey,
        header_dec: DecryptingKey,
        eih: Vec<AesEihHop>,
    },
    ChaCha20 {
        cipher: Arc<UdpCipher>,
    },
}

impl ClientConfigCrypto {
    pub(super) fn new(
        method: CipherKind,
        user_key: &[u8],
        identity_keys: &[Bytes],
    ) -> Result<Self, String> {
        match method {
            CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305 => {
                if !identity_keys.is_empty() {
                    return Err(
                        "Shadowsocks 2022 ChaCha20-Poly1305 does not support identity headers"
                            .into(),
                    );
                }
                Ok(Self::ChaCha20 {
                    cipher: Arc::new(UdpCipher::new(method, user_key, 0)),
                })
            }
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM | CipherKind::AEAD2022_BLAKE3_AES_256_GCM => {
                let header_key = identity_keys.first().map_or(user_key, AsRef::as_ref);
                let header_enc = new_aes_enc(method, header_key)?;
                let header_dec = new_aes_dec(method, user_key)?;
                let mut eih = Vec::with_capacity(identity_keys.len());
                for (ipsk, next_psk) in identity_keys.iter().map(AsRef::as_ref).zip(
                    identity_keys
                        .iter()
                        .map(AsRef::as_ref)
                        .skip(1)
                        .chain(std::iter::once(user_key)),
                ) {
                    let ipsk_enc = new_aes_enc(method, ipsk)?;
                    let digest = blake3::hash(next_psk);
                    let mut next_psk_hash = [0_u8; AES_BLOCK_LEN];
                    next_psk_hash.copy_from_slice(&digest.as_bytes()[..AES_BLOCK_LEN]);
                    eih.push(AesEihHop {
                        ipsk_enc,
                        next_psk_hash,
                    });
                }
                Ok(Self::Aes {
                    method,
                    user_key: user_key.into(),
                    header_enc,
                    header_dec,
                    eih,
                })
            }
            _ => Err(format!(
                "unsupported Shadowsocks 2022 UDP cipher '{method}'"
            )),
        }
    }

    pub(super) fn new_uplink_cipher(&self, client_session_id: u64) -> Arc<UdpCipher> {
        match self {
            Self::Aes {
                method, user_key, ..
            } => Arc::new(UdpCipher::new(*method, user_key, client_session_id)),
            Self::ChaCha20 { cipher } => Arc::clone(cipher),
        }
    }
}

/// Inbound per-user precomputed UDP cipher material stored in `ShadowsocksUser`.
pub(in crate::protocols::shadowsocks) enum UdpUserCrypto {
    Aes {
        method: CipherKind,
        header_enc: Arc<EncryptingKey>,
        header_dec: DecryptingKey,
    },
    ChaCha20 {
        cipher: Arc<UdpCipher>,
    },
}

impl UdpUserCrypto {
    pub(in crate::protocols::shadowsocks) fn new(
        method: CipherKind,
        user_key: &[u8],
    ) -> Result<Self, String> {
        match method {
            CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305 => Ok(Self::ChaCha20 {
                cipher: Arc::new(UdpCipher::new(method, user_key, 0)),
            }),
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM | CipherKind::AEAD2022_BLAKE3_AES_256_GCM => {
                Ok(Self::Aes {
                    method,
                    header_enc: Arc::new(new_aes_enc(method, user_key)?),
                    header_dec: new_aes_dec(method, user_key)?,
                })
            }
            _ => Err(format!(
                "unsupported Shadowsocks 2022 UDP cipher '{method}'"
            )),
        }
    }

    pub(super) fn new_session_cipher(&self, user_key: &[u8], session_id: u64) -> Arc<UdpCipher> {
        match self {
            Self::Aes { method, .. } => Arc::new(UdpCipher::new(*method, user_key, session_id)),
            Self::ChaCha20 { cipher } => Arc::clone(cipher),
        }
    }

    pub(super) fn aes_header_enc(&self) -> Option<Arc<EncryptingKey>> {
        match self {
            Self::Aes { header_enc, .. } => Some(Arc::clone(header_enc)),
            Self::ChaCha20 { .. } => None,
        }
    }
}

fn aes_algorithm(method: CipherKind) -> Result<&'static Algorithm, String> {
    match method {
        CipherKind::AEAD2022_BLAKE3_AES_128_GCM => Ok(&AES_128),
        CipherKind::AEAD2022_BLAKE3_AES_256_GCM => Ok(&AES_256),
        _ => Err(format!(
            "cipher '{method}' does not use AES-ECB UDP headers"
        )),
    }
}

pub(super) fn new_aes_enc(method: CipherKind, key: &[u8]) -> Result<EncryptingKey, String> {
    let alg = aes_algorithm(method)?;
    let unbound = UnboundCipherKey::new(alg, key)
        .map_err(|_| "invalid Shadowsocks 2022 AES header key length".to_string())?;
    EncryptingKey::ecb(unbound)
        .map_err(|_| "failed to initialize Shadowsocks 2022 AES header encryptor".to_string())
}

fn new_aes_dec(method: CipherKind, key: &[u8]) -> Result<DecryptingKey, String> {
    let alg = aes_algorithm(method)?;
    let unbound = UnboundCipherKey::new(alg, key)
        .map_err(|_| "invalid Shadowsocks 2022 AES header key length".to_string())?;
    DecryptingKey::ecb(unbound)
        .map_err(|_| "failed to initialize Shadowsocks 2022 AES header decryptor".to_string())
}

#[inline]
pub(super) fn encrypt_aes_block(key: &EncryptingKey, block: &mut [u8]) {
    debug_assert_eq!(block.len(), AES_BLOCK_LEN);
    key.less_safe_encrypt(block, EncryptionContext::None)
        .expect("16-byte AES-ECB block encryption cannot fail");
}

#[inline]
fn decrypt_aes_block(key: &DecryptingKey, block: &mut [u8]) {
    debug_assert_eq!(block.len(), AES_BLOCK_LEN);
    key.decrypt(block, DecryptionContext::None)
        .expect("16-byte AES-ECB block decryption cannot fail");
}

#[inline]
pub(super) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[inline]
fn udp_padding_len(port: u16, payload_len: usize) -> usize {
    if payload_len == 0 {
        rand::random_range(1..=MAX_PADDING_LEN)
    } else if port == 53 && payload_len < MAX_PADDING_LEN {
        rand::random_range(1..=MAX_PADDING_LEN - payload_len)
    } else {
        0
    }
}

#[inline]
fn port_from_socks_addr(socks_addr: &[u8]) -> u16 {
    if socks_addr.len() >= 2 {
        u16::from_be_bytes([
            socks_addr[socks_addr.len() - 2],
            socks_addr[socks_addr.len() - 1],
        ])
    } else {
        0
    }
}

/// Seals a `Client -> Server` SS2022 UDP packet (`socks_addr` already validated).
pub(super) fn seal_client_packet_raw_addr(
    crypto: &ClientConfigCrypto,
    uplink_cipher: &UdpCipher,
    client_session_id: u64,
    packet_id: u64,
    socks_addr: &[u8],
    payload: &[u8],
    now_secs: u64,
) -> Vec<u8> {
    let padding_len = udp_padding_len(port_from_socks_addr(socks_addr), payload.len());
    match crypto {
        ClientConfigCrypto::Aes {
            header_enc, eih, ..
        } => {
            let eih_len = eih.len() * AES_BLOCK_LEN;
            let total_len = SESSION_PACKET_HEADER_LEN
                + eih_len
                + CLIENT_BODY_FIXED_LEN
                + padding_len
                + socks_addr.len()
                + payload.len()
                + TAG_LEN;
            let mut out = Vec::with_capacity(total_len);
            out.extend_from_slice(&client_session_id.to_be_bytes());
            out.extend_from_slice(&packet_id.to_be_bytes());

            for hop in eih {
                let mut block = hop.next_psk_hash;
                for (dst, &hdr) in block.iter_mut().zip(&out[..AES_BLOCK_LEN]) {
                    *dst ^= hdr;
                }
                encrypt_aes_block(&hop.ipsk_enc, &mut block);
                out.extend_from_slice(&block);
            }

            let body_offset = SESSION_PACKET_HEADER_LEN + eih_len;
            out.push(CLIENT_SOCKET_TYPE);
            out.extend_from_slice(&now_secs.to_be_bytes());
            out.extend_from_slice(&(padding_len as u16).to_be_bytes());
            if padding_len > 0 {
                out.resize(out.len() + padding_len, 0);
            }
            out.extend_from_slice(socks_addr);
            out.extend_from_slice(payload);
            out.resize(out.len() + TAG_LEN, 0);

            let (header_and_eih, body_and_tag) = out.split_at_mut(body_offset);
            uplink_cipher.encrypt_packet(&header_and_eih[4..AES_BLOCK_LEN], body_and_tag);
            encrypt_aes_block(header_enc, &mut header_and_eih[..AES_BLOCK_LEN]);
            out
        }
        ClientConfigCrypto::ChaCha20 { .. } => {
            let total_len = CHACHA_NONCE_LEN
                + SESSION_PACKET_HEADER_LEN
                + CLIENT_BODY_FIXED_LEN
                + padding_len
                + socks_addr.len()
                + payload.len()
                + TAG_LEN;
            let mut out = Vec::with_capacity(total_len);
            out.resize(CHACHA_NONCE_LEN, 0);
            random_iv_or_salt(&mut out[..CHACHA_NONCE_LEN]);
            out.extend_from_slice(&client_session_id.to_be_bytes());
            out.extend_from_slice(&packet_id.to_be_bytes());
            out.push(CLIENT_SOCKET_TYPE);
            out.extend_from_slice(&now_secs.to_be_bytes());
            out.extend_from_slice(&(padding_len as u16).to_be_bytes());
            if padding_len > 0 {
                out.resize(out.len() + padding_len, 0);
            }
            out.extend_from_slice(socks_addr);
            out.extend_from_slice(payload);
            out.resize(out.len() + TAG_LEN, 0);

            let (nonce, message_and_tag) = out.split_at_mut(CHACHA_NONCE_LEN);
            uplink_cipher.encrypt_packet(nonce, message_and_tag);
            out
        }
    }
}

/// Seals a `Server -> Client` SS2022 UDP response packet.
#[allow(clippy::too_many_arguments)]
pub(super) fn seal_server_packet(
    server_cipher: &UdpCipher,
    aes_header_enc: Option<&EncryptingKey>,
    server_session_id: u64,
    packet_id: u64,
    client_session_id: u64,
    source_endpoint: &ConnectTarget,
    payload: &[u8],
    now_secs: u64,
) -> Result<Vec<u8>, String> {
    let mut socks_addr = Vec::with_capacity(1 + 16 + 2);
    source_endpoint.push_socks_address(&mut socks_addr)?;
    let padding_len = udp_padding_len(source_endpoint.port, payload.len());

    match aes_header_enc {
        Some(header_enc) => {
            let total_len = SESSION_PACKET_HEADER_LEN
                + SERVER_BODY_FIXED_LEN
                + padding_len
                + socks_addr.len()
                + payload.len()
                + TAG_LEN;
            let mut out = Vec::with_capacity(total_len);
            out.extend_from_slice(&server_session_id.to_be_bytes());
            out.extend_from_slice(&packet_id.to_be_bytes());
            out.push(SERVER_SOCKET_TYPE);
            out.extend_from_slice(&now_secs.to_be_bytes());
            out.extend_from_slice(&client_session_id.to_be_bytes());
            out.extend_from_slice(&(padding_len as u16).to_be_bytes());
            if padding_len > 0 {
                out.resize(out.len() + padding_len, 0);
            }
            out.extend_from_slice(&socks_addr);
            out.extend_from_slice(payload);
            out.resize(out.len() + TAG_LEN, 0);

            let (packet_header, body_and_tag) = out.split_at_mut(SESSION_PACKET_HEADER_LEN);
            server_cipher.encrypt_packet(&packet_header[4..AES_BLOCK_LEN], body_and_tag);
            encrypt_aes_block(header_enc, packet_header);
            Ok(out)
        }
        None => {
            let total_len = CHACHA_NONCE_LEN
                + SESSION_PACKET_HEADER_LEN
                + SERVER_BODY_FIXED_LEN
                + padding_len
                + socks_addr.len()
                + payload.len()
                + TAG_LEN;
            let mut out = Vec::with_capacity(total_len);
            out.resize(CHACHA_NONCE_LEN, 0);
            random_iv_or_salt(&mut out[..CHACHA_NONCE_LEN]);
            out.extend_from_slice(&server_session_id.to_be_bytes());
            out.extend_from_slice(&packet_id.to_be_bytes());
            out.push(SERVER_SOCKET_TYPE);
            out.extend_from_slice(&now_secs.to_be_bytes());
            out.extend_from_slice(&client_session_id.to_be_bytes());
            out.extend_from_slice(&(padding_len as u16).to_be_bytes());
            if padding_len > 0 {
                out.resize(out.len() + padding_len, 0);
            }
            out.extend_from_slice(&socks_addr);
            out.extend_from_slice(payload);
            out.resize(out.len() + TAG_LEN, 0);

            let (nonce, message_and_tag) = out.split_at_mut(CHACHA_NONCE_LEN);
            server_cipher.encrypt_packet(nonce, message_and_tag);
            Ok(out)
        }
    }
}

enum CandidateCipher {
    Cached(Arc<UdpCipher>),
    Fresh(UdpCipher),
}

impl CandidateCipher {
    #[inline]
    fn decrypt_packet(&self, nonce: &[u8], buf: &mut [u8]) -> bool {
        match self {
            Self::Cached(cipher) => cipher.decrypt_packet(nonce, buf),
            Self::Fresh(cipher) => cipher.decrypt_packet(nonce, buf),
        }
    }

    #[inline]
    fn into_arc(self) -> Arc<UdpCipher> {
        match self {
            Self::Cached(cipher) => cipher,
            Self::Fresh(cipher) => Arc::new(cipher),
        }
    }
}

/// Decrypts a `Server -> Client` packet in place and validates its fixed fields
/// (`type == 1`, `|now - timestamp| <= 30`, `client_session_id`, `padding_len`),
/// returning `(meta, socks_addr_and_payload_range, session_cipher)`.
pub(super) fn decrypt_server_frame(
    crypto: &ClientConfigCrypto,
    expected_client_session_id: u64,
    now_secs: u64,
    datagram: &mut [u8],
    lookup_session_cipher: impl FnOnce(u64) -> Option<Arc<UdpCipher>>,
) -> Result<(ServerPacketMeta, Range<usize>, Arc<UdpCipher>), String> {
    let (server_session_id, packet_id, body_start, body_end, cipher) = match crypto {
        ClientConfigCrypto::Aes {
            method,
            user_key,
            header_dec,
            ..
        } => {
            let min_len = SESSION_PACKET_HEADER_LEN + SERVER_BODY_FIXED_LEN + TAG_LEN;
            if datagram.len() < min_len {
                return Err("Shadowsocks 2022 UDP server packet is too short".into());
            }
            let mut header = [0_u8; AES_BLOCK_LEN];
            header.copy_from_slice(&datagram[..AES_BLOCK_LEN]);
            decrypt_aes_block(header_dec, &mut header);

            let server_session_id = u64::from_be_bytes([
                header[0], header[1], header[2], header[3], header[4], header[5], header[6],
                header[7],
            ]);
            let packet_id = u64::from_be_bytes([
                header[8], header[9], header[10], header[11], header[12], header[13], header[14],
                header[15],
            ]);

            let candidate = match lookup_session_cipher(server_session_id) {
                Some(cached) => CandidateCipher::Cached(cached),
                None => {
                    CandidateCipher::Fresh(UdpCipher::new(*method, user_key, server_session_id))
                }
            };
            if !candidate.decrypt_packet(
                &header[4..AES_BLOCK_LEN],
                &mut datagram[SESSION_PACKET_HEADER_LEN..],
            ) {
                return Err("failed to decrypt Shadowsocks 2022 UDP server packet".into());
            }
            (
                server_session_id,
                packet_id,
                SESSION_PACKET_HEADER_LEN,
                datagram.len() - TAG_LEN,
                candidate.into_arc(),
            )
        }
        ClientConfigCrypto::ChaCha20 { cipher } => {
            let min_len =
                CHACHA_NONCE_LEN + SESSION_PACKET_HEADER_LEN + SERVER_BODY_FIXED_LEN + TAG_LEN;
            if datagram.len() < min_len {
                return Err("Shadowsocks 2022 UDP server packet is too short".into());
            }
            let total_len = datagram.len();
            let (nonce, sealed) = datagram.split_at_mut(CHACHA_NONCE_LEN);
            if !cipher.decrypt_packet(nonce, sealed) {
                return Err("failed to decrypt Shadowsocks 2022 UDP server packet".into());
            }
            let server_session_id = u64::from_be_bytes([
                sealed[0], sealed[1], sealed[2], sealed[3], sealed[4], sealed[5], sealed[6],
                sealed[7],
            ]);
            let packet_id = u64::from_be_bytes([
                sealed[8], sealed[9], sealed[10], sealed[11], sealed[12], sealed[13], sealed[14],
                sealed[15],
            ]);
            (
                server_session_id,
                packet_id,
                CHACHA_NONCE_LEN + SESSION_PACKET_HEADER_LEN,
                total_len - TAG_LEN,
                Arc::clone(cipher),
            )
        }
    };

    let body = &datagram[body_start..body_end];
    if body.len() < SERVER_BODY_FIXED_LEN {
        return Err("Shadowsocks 2022 UDP server body is truncated".into());
    }
    if body[0] != SERVER_SOCKET_TYPE {
        return Err("Shadowsocks 2022 UDP server packet has invalid header type".into());
    }
    let timestamp = u64::from_be_bytes([
        body[1], body[2], body[3], body[4], body[5], body[6], body[7], body[8],
    ]);
    if now_secs.abs_diff(timestamp) > MAX_TIMESTAMP_DIFF_SECS {
        return Err("Shadowsocks 2022 UDP server packet timestamp is out of window".into());
    }
    let client_session_id = u64::from_be_bytes([
        body[9], body[10], body[11], body[12], body[13], body[14], body[15], body[16],
    ]);
    if client_session_id != expected_client_session_id {
        return Err("Shadowsocks 2022 UDP response belongs to another client session".into());
    }
    let padding_len = u16::from_be_bytes([body[17], body[18]]) as usize;
    let addr_start = body_start
        .checked_add(SERVER_BODY_FIXED_LEN)
        .and_then(|pos| pos.checked_add(padding_len))
        .filter(|&pos| pos <= body_end)
        .ok_or_else(|| "Shadowsocks 2022 UDP server padding exceeds packet".to_string())?;

    Ok((
        ServerPacketMeta {
            server_session_id,
            packet_id,
        },
        addr_start..body_end,
        cipher,
    ))
}

pub(super) enum ClientOpenOutcome {
    /// Packet was too short or failed AEAD tag verification for this user key.
    Unauthenticated,
    /// AEAD tag authenticated this user's key, so no other user key can match,
    /// but the decrypted frame violated header/timestamp/padding/address rules.
    InvalidAuthenticated,
    /// Fully authenticated and parsed client datagram; `scratch[payload_range]`
    /// holds the plaintext payload.
    Authenticated {
        meta: ClientPacketMeta,
        target: ConnectTarget,
        payload_range: Range<usize>,
        client_cipher: Arc<UdpCipher>,
    },
}

/// Minimum wire length before a `Client -> Server` packet can carry a fixed
/// header + tag for `method`.
#[inline]
pub(super) fn min_client_wire_len(method: CipherKind) -> usize {
    let nonce_len = match method {
        CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305 => CHACHA_NONCE_LEN,
        _ => 0,
    };
    nonce_len + SESSION_PACKET_HEADER_LEN + CLIENT_BODY_FIXED_LEN + TAG_LEN
}

/// Trial-decrypts and validates one `Client -> Server` packet against a single
/// inbound user, reusing `scratch` for the decrypted body.
pub(super) fn open_client_packet_for_user(
    user_crypto: &UdpUserCrypto,
    user_key: &[u8],
    ciphertext: &[u8],
    scratch: &mut Vec<u8>,
    now_secs: u64,
    lookup_session_cipher: impl FnOnce(u64) -> Option<Arc<UdpCipher>>,
) -> ClientOpenOutcome {
    let (client_session_id, packet_id, body_start, body_end, client_cipher) = match user_crypto {
        UdpUserCrypto::Aes {
            method, header_dec, ..
        } => {
            if ciphertext.len() < SESSION_PACKET_HEADER_LEN + CLIENT_BODY_FIXED_LEN + TAG_LEN {
                return ClientOpenOutcome::Unauthenticated;
            }
            let mut header = [0_u8; AES_BLOCK_LEN];
            header.copy_from_slice(&ciphertext[..AES_BLOCK_LEN]);
            decrypt_aes_block(header_dec, &mut header);

            let client_session_id = u64::from_be_bytes([
                header[0], header[1], header[2], header[3], header[4], header[5], header[6],
                header[7],
            ]);
            let packet_id = u64::from_be_bytes([
                header[8], header[9], header[10], header[11], header[12], header[13], header[14],
                header[15],
            ]);

            let candidate = match lookup_session_cipher(client_session_id) {
                Some(cached) => CandidateCipher::Cached(cached),
                None => {
                    CandidateCipher::Fresh(UdpCipher::new(*method, user_key, client_session_id))
                }
            };
            scratch.clear();
            scratch.extend_from_slice(&ciphertext[SESSION_PACKET_HEADER_LEN..]);
            if !candidate.decrypt_packet(&header[4..AES_BLOCK_LEN], scratch) {
                return ClientOpenOutcome::Unauthenticated;
            }
            (
                client_session_id,
                packet_id,
                0,
                scratch.len() - TAG_LEN,
                candidate.into_arc(),
            )
        }
        UdpUserCrypto::ChaCha20 { cipher } => {
            if ciphertext.len()
                < CHACHA_NONCE_LEN + SESSION_PACKET_HEADER_LEN + CLIENT_BODY_FIXED_LEN + TAG_LEN
            {
                return ClientOpenOutcome::Unauthenticated;
            }
            let (nonce, sealed) = ciphertext.split_at(CHACHA_NONCE_LEN);
            scratch.clear();
            scratch.extend_from_slice(sealed);
            if !cipher.decrypt_packet(nonce, scratch) {
                return ClientOpenOutcome::Unauthenticated;
            }
            let client_session_id = u64::from_be_bytes([
                scratch[0], scratch[1], scratch[2], scratch[3], scratch[4], scratch[5], scratch[6],
                scratch[7],
            ]);
            let packet_id = u64::from_be_bytes([
                scratch[8],
                scratch[9],
                scratch[10],
                scratch[11],
                scratch[12],
                scratch[13],
                scratch[14],
                scratch[15],
            ]);
            (
                client_session_id,
                packet_id,
                SESSION_PACKET_HEADER_LEN,
                scratch.len() - TAG_LEN,
                Arc::clone(cipher),
            )
        }
    };

    let body = &scratch[body_start..body_end];
    if body.len() < CLIENT_BODY_FIXED_LEN || body[0] != CLIENT_SOCKET_TYPE {
        return ClientOpenOutcome::InvalidAuthenticated;
    }
    let timestamp = u64::from_be_bytes([
        body[1], body[2], body[3], body[4], body[5], body[6], body[7], body[8],
    ]);
    if now_secs.abs_diff(timestamp) > MAX_TIMESTAMP_DIFF_SECS {
        return ClientOpenOutcome::InvalidAuthenticated;
    }
    let padding_len = u16::from_be_bytes([body[9], body[10]]) as usize;
    let Some(addr_start) = body_start
        .checked_add(CLIENT_BODY_FIXED_LEN)
        .and_then(|pos| pos.checked_add(padding_len))
        .filter(|&pos| pos <= body_end)
    else {
        return ClientOpenOutcome::InvalidAuthenticated;
    };
    let Ok((target, addr_len)) = parse_socks_address(&scratch[addr_start..body_end]) else {
        return ClientOpenOutcome::InvalidAuthenticated;
    };
    let payload_start = addr_start + addr_len;
    ClientOpenOutcome::Authenticated {
        meta: ClientPacketMeta {
            client_session_id,
            packet_id,
        },
        target,
        payload_range: payload_start..body_end,
        client_cipher,
    }
}
