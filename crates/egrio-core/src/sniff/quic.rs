//! RFC 9000 / RFC 9001 / RFC 9369 QUIC Initial ClientHello SNI extraction.
//!
//! Apps with built-in HTTPDNS (e.g. Douyin / TTNet, Cronet) resolve domestic or
//! CDN hostnames out-of-band and open QUIC (`UDP 443`/`8443`) directly to bare
//! IP addresses, bypassing Fake-IP mappings. QUIC Initial packets protect their
//! `CRYPTO` frames with deterministic keys derived from the plaintext
//! Destination Connection ID and a public RFC-specified salt, allowing Core to
//! recover the TLS 1.3 ClientHello SNI on the opening datagram without holding
//! flow state or touching subsequent 1-RTT packets.

use aws_lc_rs::aead::quic::{HeaderProtectionKey, AES_128};
use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
use aws_lc_rs::hkdf;

use super::{sniff_tls_client_hello_handshake, SniffStatus, SNIFF_MAX_PREFIX_BYTES};

const QUIC_V1: u32 = 0x0000_0001;
const QUIC_V2: u32 = 0x6b33_43cf;
const QUIC_DRAFT_29: u32 = 0xff00_001d;

/// RFC 9001 §5.2 Initial salt for QUIC v1.
const INITIAL_SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// RFC 9369 §3.3.1 Initial salt for QUIC v2.
const INITIAL_SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// draft-ietf-quic-tls-29 Initial salt.
const INITIAL_SALT_DRAFT_29: [u8; 20] = [
    0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0,
    0x43, 0x90, 0xa8, 0x99,
];

const AEAD_TAG_LEN: usize = 16;
const SAMPLE_LEN: usize = 16;
const MAX_CID_LEN: usize = 20;
const MAX_COALESCED_PACKETS: usize = 4;

struct HkdfLen(usize);

impl hkdf::KeyType for HkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

struct QuicVersionSpec {
    salt: &'static [u8; 20],
    key_label: &'static [u8],
    iv_label: &'static [u8],
    hp_label: &'static [u8],
}

fn version_spec(first_byte: u8, version: u32) -> Option<QuicVersionSpec> {
    let packet_type = (first_byte & 0x30) >> 4;
    match (version, packet_type) {
        (QUIC_V1, 0x00) => Some(QuicVersionSpec {
            salt: &INITIAL_SALT_V1,
            key_label: b"tls13 quic key",
            iv_label: b"tls13 quic iv",
            hp_label: b"tls13 quic hp",
        }),
        // RFC 9369 §3.2 encodes Initial as Long Packet Type 0b01 in QUIC v2.
        (QUIC_V2, 0x01) => Some(QuicVersionSpec {
            salt: &INITIAL_SALT_V2,
            key_label: b"tls13 quicv2 key",
            iv_label: b"tls13 quicv2 iv",
            hp_label: b"tls13 quicv2 hp",
        }),
        (QUIC_DRAFT_29, 0x00) => Some(QuicVersionSpec {
            salt: &INITIAL_SALT_DRAFT_29,
            key_label: b"tls13 quic key",
            iv_label: b"tls13 quic iv",
            hp_label: b"tls13 quic hp",
        }),
        _ => None,
    }
}

/// Fast header check (`< 5 ns`) for whether `datagram` begins with a supported
/// QUIC Long Header Initial packet. Rejects 1-RTT short-header QUIC packets,
/// STUN, DNS, and arbitrary UDP payloads without allocating or running crypto.
#[inline]
pub(crate) fn is_quic_initial_candidate(datagram: &[u8]) -> bool {
    if datagram.len() < 64 {
        return false;
    }
    let first = datagram[0];
    if first & 0xc0 != 0xc0 {
        return false;
    }
    let version = u32::from_be_bytes([datagram[1], datagram[2], datagram[3], datagram[4]]);
    version_spec(first, version).is_some()
}

/// Outcome of inspecting QUIC Initial `CRYPTO` frames in a UDP datagram.
#[derive(Debug)]
pub(crate) enum QuicInitialOutcome {
    /// Extracted the TLS ClientHello SNI hostname.
    Domain(String),
    /// Decrypted valid QUIC Initial `CRYPTO` data, but the ClientHello spans
    /// another Initial datagram before reaching `server_name` (common with
    /// post-quantum `X25519MLKEM768` + permuted TLS extensions).
    Partial(Vec<(usize, Vec<u8>)>),
    /// Not a supported QUIC Initial packet, or ClientHello is conclusive
    /// without a valid domain SNI.
    Miss,
}

/// Inspects a single UDP datagram for QUIC Initial `CRYPTO` frames.
pub(crate) fn inspect_quic_datagram(mut datagram: &[u8]) -> QuicInitialOutcome {
    if !is_quic_initial_candidate(datagram) {
        return QuicInitialOutcome::Miss;
    }

    let mut crypto_fragments: Vec<(usize, Vec<u8>)> = Vec::new();
    for _ in 0..MAX_COALESCED_PACKETS {
        if datagram.len() < 7 || datagram[0] & 0xc0 != 0xc0 {
            break;
        }
        let Some((consumed, decrypted)) = decrypt_one_long_packet(datagram) else {
            break;
        };
        if let Some(plaintext) = decrypted {
            collect_crypto_frames(&plaintext, &mut crypto_fragments);
            match classify_fragments(&crypto_fragments) {
                SniffStatus::Domain(domain) => return QuicInitialOutcome::Domain(domain),
                SniffStatus::Unrecognized => return QuicInitialOutcome::Miss,
                SniffStatus::NeedMoreData => {}
            }
        }
        if consumed == 0 || consumed >= datagram.len() {
            break;
        }
        datagram = &datagram[consumed..];
    }
    if crypto_fragments.is_empty() {
        QuicInitialOutcome::Miss
    } else {
        QuicInitialOutcome::Partial(crypto_fragments)
    }
}

/// Merges additional `CRYPTO` fragments from a subsequent QUIC Initial datagram
/// of the same flight and re-evaluates the reassembled ClientHello prefix.
pub(crate) fn merge_quic_fragments(
    acc: &mut Vec<(usize, Vec<u8>)>,
    more: Vec<(usize, Vec<u8>)>,
) -> QuicInitialOutcome {
    const MAX_FRAGMENTS: usize = 16;
    for fragment in more {
        if acc.len() >= MAX_FRAGMENTS {
            return QuicInitialOutcome::Miss;
        }
        acc.push(fragment);
    }
    match classify_fragments(acc) {
        SniffStatus::Domain(domain) => QuicInitialOutcome::Domain(domain),
        SniffStatus::NeedMoreData if acc.len() < MAX_FRAGMENTS => {
            QuicInitialOutcome::Partial(Vec::new())
        }
        _ => QuicInitialOutcome::Miss,
    }
}

/// Attempts to extract the TLS ClientHello SNI hostname from a single QUIC
/// Initial UDP datagram. Returns `None` for non-Initial, partial, malformed, or
/// SNI-less datagrams.
#[cfg(test)]
pub(crate) fn sniff_quic_datagram(datagram: &[u8]) -> Option<String> {
    match inspect_quic_datagram(datagram) {
        QuicInitialOutcome::Domain(domain) => Some(domain),
        QuicInitialOutcome::Partial(_) | QuicInitialOutcome::Miss => None,
    }
}

/// Parses one QUIC Long Header packet from the front of `input`. Returns the
/// byte length of the packet in `input` alongside `Some(plaintext)` when it is
/// a valid supported Initial packet, or `None` plaintext when it is another
/// coalesced Long Header packet (e.g. 0-RTT) that should be skipped.
fn decrypt_one_long_packet(input: &[u8]) -> Option<(usize, Option<Vec<u8>>)> {
    let first = *input.first()?;
    if first & 0xc0 != 0xc0 || input.len() < 7 {
        return None;
    }
    let version = u32::from_be_bytes([input[1], input[2], input[3], input[4]]);
    if version == 0 {
        // Version Negotiation packet carries no Length field and ends the datagram.
        return None;
    }

    let mut pos = 5;
    let dcid_len = usize::from(*input.get(pos)?);
    pos += 1;
    if dcid_len > MAX_CID_LEN {
        return None;
    }
    let dcid = input.get(pos..pos + dcid_len)?;
    pos += dcid_len;

    let scid_len = usize::from(*input.get(pos)?);
    pos += 1;
    if scid_len > MAX_CID_LEN {
        return None;
    }
    let _scid = input.get(pos..pos + scid_len)?;
    pos += scid_len;

    let spec = match version_spec(first, version) {
        Some(spec) => spec,
        None => {
            // Non-Initial Long Header packet (0-RTT / Handshake): skip by Length varint.
            let (len, len_bytes) = read_varint(input.get(pos..)?)?;
            pos += len_bytes;
            let total = pos.checked_add(usize::try_from(len).ok()?)?;
            if total > input.len() {
                return None;
            }
            return Some((total, None));
        }
    };

    let (token_len, token_varint_bytes) = read_varint(input.get(pos..)?)?;
    pos += token_varint_bytes;
    let token_len = usize::try_from(token_len).ok()?;
    if pos.checked_add(token_len)? > input.len() {
        return None;
    }
    pos += token_len;

    let (length, len_varint_bytes) = read_varint(input.get(pos..)?)?;
    pos += len_varint_bytes;
    let length = usize::try_from(length).ok()?;
    let pn_offset = pos;
    let packet_end = pn_offset.checked_add(length)?;
    if length < 4 + SAMPLE_LEN || packet_end > input.len() {
        return None;
    }

    let (key_bytes, iv_bytes, hp_bytes) = derive_client_initial_keys(&spec, dcid)?;
    let sample: &[u8; SAMPLE_LEN] = input
        .get(pn_offset + 4..pn_offset + 4 + SAMPLE_LEN)?
        .try_into()
        .ok()?;
    let hp_key = HeaderProtectionKey::new(&AES_128, &hp_bytes).ok()?;
    let mask = hp_key.new_mask(sample).ok()?;

    let unprotected_first = first ^ (mask[0] & 0x0f);
    let pn_len = usize::from(unprotected_first & 0x03) + 1;
    if length < pn_len + AEAD_TAG_LEN {
        return None;
    }

    let mut header = input[..pn_offset + pn_len].to_vec();
    header[0] = unprotected_first;
    let mut packet_number = 0_u64;
    for i in 0..pn_len {
        let unmasked = input[pn_offset + i] ^ mask[1 + i];
        header[pn_offset + i] = unmasked;
        packet_number = (packet_number << 8) | u64::from(unmasked);
    }

    let mut nonce = iv_bytes;
    let pn_be = packet_number.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_be[i];
    }

    let mut ciphertext = input[pn_offset + pn_len..packet_end].to_vec();
    let unbound = UnboundKey::new(&AES_128_GCM, &key_bytes).ok()?;
    let aead_key = LessSafeKey::new(unbound);
    let plaintext_len = aead_key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&header),
            &mut ciphertext,
        )
        .ok()?
        .len();
    ciphertext.truncate(plaintext_len);
    Some((packet_end, Some(ciphertext)))
}

fn derive_client_initial_keys(
    spec: &QuicVersionSpec,
    dcid: &[u8],
) -> Option<([u8; 16], [u8; 12], [u8; 16])> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, spec.salt);
    let initial_secret = salt.extract(dcid);

    let mut client_secret = [0_u8; 32];
    hkdf_expand_label(&initial_secret, b"tls13 client in", &mut client_secret)?;

    let client_prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &client_secret);
    let mut key = [0_u8; 16];
    let mut iv = [0_u8; 12];
    let mut hp = [0_u8; 16];
    hkdf_expand_label(&client_prk, spec.key_label, &mut key)?;
    hkdf_expand_label(&client_prk, spec.iv_label, &mut iv)?;
    hkdf_expand_label(&client_prk, spec.hp_label, &mut hp)?;
    Some((key, iv, hp))
}

fn hkdf_expand_label(prk: &hkdf::Prk, full_label: &[u8], out: &mut [u8]) -> Option<()> {
    let out_len = u16::try_from(out.len()).ok()?.to_be_bytes();
    let label_len = [u8::try_from(full_label.len()).ok()?];
    let context_len = [0_u8];
    let info: [&[u8]; 4] = [&out_len, &label_len, full_label, &context_len];
    prk.expand(&info, HkdfLen(out.len())).ok()?.fill(out).ok()
}

fn collect_crypto_frames(mut payload: &[u8], fragments: &mut Vec<(usize, Vec<u8>)>) {
    while !payload.is_empty() {
        let Some((frame_type, type_bytes)) = read_varint(payload) else {
            break;
        };
        payload = &payload[type_bytes..];
        match frame_type {
            // PADDING: skip contiguous zero bytes in one slice operation.
            0x00 => {
                let zeros = payload.iter().take_while(|&&b| b == 0).count();
                payload = &payload[zeros..];
            }
            // PING: no fields.
            0x01 => {}
            // ACK / ACK_ECN (RFC 9000 §19.3).
            0x02 | 0x03 => {
                let Some(rest) = skip_ack_frame(payload, frame_type == 0x03) else {
                    break;
                };
                payload = rest;
            }
            // CRYPTO (RFC 9000 §19.6): Offset (i), Length (i), Crypto Data (..).
            0x06 => {
                let Some((offset, off_bytes)) = read_varint(payload) else {
                    break;
                };
                payload = &payload[off_bytes..];
                let Some((len, len_bytes)) = read_varint(payload) else {
                    break;
                };
                payload = &payload[len_bytes..];
                let Ok(len) = usize::try_from(len) else {
                    break;
                };
                let Some(data) = payload.get(..len) else {
                    break;
                };
                payload = &payload[len..];
                if let Ok(offset) = usize::try_from(offset) {
                    if offset < SNIFF_MAX_PREFIX_BYTES {
                        let keep = data.len().min(SNIFF_MAX_PREFIX_BYTES - offset);
                        fragments.push((offset, data[..keep].to_vec()));
                    }
                }
            }
            // Any other frame stops Initial frame walking safely.
            _ => break,
        }
    }
}

fn skip_ack_frame(mut payload: &[u8], ecn: bool) -> Option<&[u8]> {
    for _ in 0..2 {
        let (_, n) = read_varint(payload)?;
        payload = &payload[n..];
    }
    let (range_count, n) = read_varint(payload)?;
    payload = &payload[n..];
    let (_, n) = read_varint(payload)?;
    payload = &payload[n..];
    for _ in 0..range_count {
        for _ in 0..2 {
            let (_, n) = read_varint(payload)?;
            payload = &payload[n..];
        }
    }
    if ecn {
        for _ in 0..3 {
            let (_, n) = read_varint(payload)?;
            payload = &payload[n..];
        }
    }
    Some(payload)
}

fn classify_fragments(fragments: &[(usize, Vec<u8>)]) -> SniffStatus {
    if fragments.is_empty() {
        return SniffStatus::Unrecognized;
    }
    if fragments.len() == 1 && fragments[0].0 == 0 {
        return sniff_tls_client_hello_handshake(&fragments[0].1, false);
    }
    let mut sorted: Vec<&(usize, Vec<u8>)> = fragments.iter().collect();
    sorted.sort_by_key(|(offset, _)| *offset);
    let mut assembled = Vec::new();
    for (offset, data) in sorted {
        if *offset > assembled.len() {
            // Waiting on an earlier CRYPTO range (e.g. reordered Initial datagram).
            return SniffStatus::NeedMoreData;
        }
        let end = offset + data.len();
        if end > assembled.len() {
            assembled.extend_from_slice(&data[assembled.len() - offset..]);
        }
    }
    sniff_tls_client_hello_handshake(&assembled, false)
}

/// RFC 9000 §16 variable-length integer decoder.
fn read_varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let first = *bytes.first()?;
    let len = 1_usize << (first >> 6);
    let raw = bytes.get(..len)?;
    let mut value = u64::from(raw[0] & 0x3f);
    for &byte in &raw[1..] {
        value = (value << 8) | u64::from(byte);
    }
    Some((value, len))
}

#[cfg(test)]
pub(crate) fn build_quic_initial_for_test(
    version: u32,
    sni: &str,
    out_of_order_crypto: bool,
) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let mut sni_ext = Vec::new();
    let list_len = (3 + sni_bytes.len()) as u16;
    sni_ext.extend_from_slice(&0_u16.to_be_bytes());
    sni_ext.extend_from_slice(&(2 + list_len).to_be_bytes());
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0);
    sni_ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(sni_bytes);

    let mut body = Vec::new();
    body.extend_from_slice(&0x0303_u16.to_be_bytes());
    body.extend_from_slice(&[0x11_u8; 32]);
    body.push(0);
    body.extend_from_slice(&2_u16.to_be_bytes());
    body.extend_from_slice(&0x1301_u16.to_be_bytes());
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&sni_ext);

    let mut ch = Vec::with_capacity(4 + body.len());
    ch.push(0x01);
    let ch_len = body.len() as u32;
    ch.extend_from_slice(&ch_len.to_be_bytes()[1..4]);
    ch.extend_from_slice(&body);

    let encode_varint_2b = |v: usize| -> [u8; 2] {
        let v = u16::try_from(v).unwrap() | 0x4000;
        v.to_be_bytes()
    };
    let mut plaintext = Vec::new();
    if out_of_order_crypto {
        let mid = ch.len() / 2;
        for (offset, part) in [(mid, &ch[mid..]), (0, &ch[..mid])] {
            plaintext.push(0x06);
            plaintext.extend_from_slice(&encode_varint_2b(offset));
            plaintext.extend_from_slice(&encode_varint_2b(part.len()));
            plaintext.extend_from_slice(part);
        }
    } else {
        plaintext.push(0x06);
        plaintext.push(0x00);
        plaintext.extend_from_slice(&encode_varint_2b(ch.len()));
        plaintext.extend_from_slice(&ch);
    }
    while plaintext.len() < 1150 {
        plaintext.push(0x00);
    }

    let first_unprotected = if version == QUIC_V2 { 0xd1 } else { 0xc1 };
    let dcid: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let spec = version_spec(first_unprotected, version).expect("supported test QUIC version");
    let (key_bytes, iv_bytes, hp_bytes) = derive_client_initial_keys(&spec, &dcid).unwrap();

    let pn_len = 2_usize;
    let payload_wire_len = pn_len + plaintext.len() + AEAD_TAG_LEN;
    let mut header = Vec::new();
    header.push(first_unprotected);
    header.extend_from_slice(&version.to_be_bytes());
    header.push(dcid.len() as u8);
    header.extend_from_slice(&dcid);
    header.push(0); // SCID len
    header.push(0); // Token len
    header.extend_from_slice(&encode_varint_2b(payload_wire_len));
    let pn_offset = header.len();
    let packet_number: u16 = 2;
    header.extend_from_slice(&packet_number.to_be_bytes());

    let mut nonce = iv_bytes;
    let pn_be = u64::from(packet_number).to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_be[i];
    }

    let unbound = UnboundKey::new(&AES_128_GCM, &key_bytes).unwrap();
    let aead_key = LessSafeKey::new(unbound);
    let mut in_out = plaintext;
    aead_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&header),
            &mut in_out,
        )
        .unwrap();

    let mut packet = header;
    packet.extend_from_slice(&in_out);
    let sample: &[u8; SAMPLE_LEN] = packet[pn_offset + 4..pn_offset + 4 + SAMPLE_LEN]
        .try_into()
        .unwrap();
    let hp_key = HeaderProtectionKey::new(&AES_128, &hp_bytes).unwrap();
    let mask = hp_key.new_mask(sample).unwrap();
    packet[0] ^= mask[0] & 0x0f;
    for i in 0..pn_len {
        packet[pn_offset + i] ^= mask[1 + i];
    }
    packet
}

#[cfg(test)]
pub(crate) fn build_two_datagram_quic_initial_for_test(sni: &str) -> (Vec<u8>, Vec<u8>) {
    let sni_bytes = sni.as_bytes();
    let mut extensions = Vec::new();
    // Place a 1216-byte post-quantum-sized key_share extension ahead of
    // server_name so SNI deterministically lands in the second Initial datagram.
    let pq_key_share = [0x42_u8; 1216];
    extensions.extend_from_slice(&0x0033_u16.to_be_bytes());
    extensions.extend_from_slice(&(pq_key_share.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&pq_key_share);

    let list_len = (3 + sni_bytes.len()) as u16;
    extensions.extend_from_slice(&0_u16.to_be_bytes());
    extensions.extend_from_slice(&(2 + list_len).to_be_bytes());
    extensions.extend_from_slice(&list_len.to_be_bytes());
    extensions.push(0);
    extensions.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    extensions.extend_from_slice(sni_bytes);

    let mut body = Vec::new();
    body.extend_from_slice(&0x0303_u16.to_be_bytes());
    body.extend_from_slice(&[0x22_u8; 32]);
    body.push(0);
    body.extend_from_slice(&2_u16.to_be_bytes());
    body.extend_from_slice(&0x1301_u16.to_be_bytes());
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut ch = Vec::with_capacity(4 + body.len());
    ch.push(0x01);
    let ch_len = body.len() as u32;
    ch.extend_from_slice(&ch_len.to_be_bytes()[1..4]);
    ch.extend_from_slice(&body);

    let seal_crypto_slice = |pn: u16, offset: usize, chunk: &[u8]| -> Vec<u8> {
        let encode_varint_2b =
            |v: usize| -> [u8; 2] { (u16::try_from(v).unwrap() | 0x4000).to_be_bytes() };
        let mut plaintext = Vec::new();
        plaintext.push(0x06);
        plaintext.extend_from_slice(&encode_varint_2b(offset));
        plaintext.extend_from_slice(&encode_varint_2b(chunk.len()));
        plaintext.extend_from_slice(chunk);
        while plaintext.len() < 1150 {
            plaintext.push(0x00);
        }
        let dcid: [u8; 8] = [0x91, 0xa2, 0xb3, 0xc4, 0xd5, 0xe6, 0xf7, 0x08];
        let spec = version_spec(0xc1, QUIC_V1).unwrap();
        let (key_bytes, iv_bytes, hp_bytes) = derive_client_initial_keys(&spec, &dcid).unwrap();
        let pn_len = 2_usize;
        let payload_wire_len = pn_len + plaintext.len() + AEAD_TAG_LEN;
        let mut header = Vec::new();
        header.push(0xc1);
        header.extend_from_slice(&QUIC_V1.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend_from_slice(&dcid);
        header.push(0);
        header.push(0);
        header.extend_from_slice(&encode_varint_2b(payload_wire_len));
        let pn_offset = header.len();
        header.extend_from_slice(&pn.to_be_bytes());

        let mut nonce = iv_bytes;
        let pn_be = u64::from(pn).to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= pn_be[i];
        }
        let aead_key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key_bytes).unwrap());
        let mut in_out = plaintext;
        aead_key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&header),
                &mut in_out,
            )
            .unwrap();
        let mut packet = header;
        packet.extend_from_slice(&in_out);
        let sample: &[u8; SAMPLE_LEN] = packet[pn_offset + 4..pn_offset + 4 + SAMPLE_LEN]
            .try_into()
            .unwrap();
        let hp_key = HeaderProtectionKey::new(&AES_128, &hp_bytes).unwrap();
        let mask = hp_key.new_mask(sample).unwrap();
        packet[0] ^= mask[0] & 0x0f;
        for i in 0..pn_len {
            packet[pn_offset + i] ^= mask[1 + i];
        }
        packet
    };

    (
        seal_crypto_slice(0, 0, &ch[..1100]),
        seal_crypto_slice(1, 1100, &ch[1100..]),
    )
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    use super::*;

    #[test]
    fn extracts_sni_from_quic_v1_and_v2_initial_packets_including_out_of_order_crypto() {
        let v1 = build_quic_initial_for_test(QUIC_V1, "example.com", false);
        assert_eq!(sniff_quic_datagram(&v1).as_deref(), Some("example.com"));

        let v2 = build_quic_initial_for_test(QUIC_V2, "v26-web.douyinvod.com", true);
        assert_eq!(
            sniff_quic_datagram(&v2).as_deref(),
            Some("v26-web.douyinvod.com")
        );
    }

    #[test]
    fn reassembles_two_datagram_post_quantum_initial_in_order_and_reordered() {
        let (dgram1, dgram2) = build_two_datagram_quic_initial_for_test("v26-web.douyinvod.com");
        let QuicInitialOutcome::Partial(mut acc) = inspect_quic_datagram(&dgram1) else {
            panic!("first datagram before SNI must report Partial");
        };
        let QuicInitialOutcome::Partial(second) = inspect_quic_datagram(&dgram2) else {
            panic!("second datagram starting at offset 1100 must report Partial");
        };
        assert!(matches!(
            merge_quic_fragments(&mut acc, second),
            QuicInitialOutcome::Domain(ref d) if d == "v26-web.douyinvod.com"
        ));

        // Reordered arrival (Datagram #2 arrives over Wi-Fi before Datagram #1).
        let QuicInitialOutcome::Partial(mut reordered) = inspect_quic_datagram(&dgram2) else {
            panic!("second datagram alone must wait for offset 0");
        };
        let QuicInitialOutcome::Partial(first) = inspect_quic_datagram(&dgram1) else {
            panic!("first datagram must report Partial");
        };
        assert!(matches!(
            merge_quic_fragments(&mut reordered, first),
            QuicInitialOutcome::Domain(ref d) if d == "v26-web.douyinvod.com"
        ));
    }

    /// Real `quinn` client Initial flight (carrying rustls + aws-lc-rs
    /// post-quantum `X25519MLKEM768` ClientHello with randomized extension
    /// order across 1–2 UDP datagrams) must deterministically yield the SNI.
    #[tokio::test]
    async fn extracts_sni_from_live_quinn_post_quantum_initial_datagram() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let server_sock = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let server_addr: SocketAddr = server_sock.local_addr().unwrap();

        let roots = rustls::RootCertStore::empty();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));

        let mut endpoint = quinn::Endpoint::client((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        endpoint.set_default_client_config(client_cfg);
        let connecting = endpoint
            .connect(server_addr, "v26-web.douyinvod.com")
            .unwrap();

        let mut buf = [0_u8; 4096];
        let mut fragments: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut extracted = None;
        for _ in 0..4 {
            let (len, _) = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                server_sock.recv_from(&mut buf),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(is_quic_initial_candidate(&buf[..len]));
            match inspect_quic_datagram(&buf[..len]) {
                QuicInitialOutcome::Domain(domain) => {
                    extracted = Some(domain);
                    break;
                }
                QuicInitialOutcome::Partial(more) => {
                    if let QuicInitialOutcome::Domain(domain) =
                        merge_quic_fragments(&mut fragments, more)
                    {
                        extracted = Some(domain);
                        break;
                    }
                }
                QuicInitialOutcome::Miss => break,
            }
        }
        drop(connecting);
        endpoint.wait_idle().await;

        assert_eq!(extracted.as_deref(), Some("v26-web.douyinvod.com"));
    }

    #[test]
    fn non_quic_and_short_header_packets_fast_reject() {
        assert!(!is_quic_initial_candidate(&[]));
        assert!(!is_quic_initial_candidate(&[0x40; 1200])); // 1-RTT short header
        assert!(!is_quic_initial_candidate(&[0x00; 1200])); // STUN / zero header
        assert_eq!(sniff_quic_datagram(&[0xc0; 1200]), None);
    }
}
