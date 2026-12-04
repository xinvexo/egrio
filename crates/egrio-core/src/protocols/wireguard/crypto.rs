//! Cryptographic primitives for WireGuard (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`
//! + `XChaCha20-Poly1305` cookie replies):
//! - Pure safe RFC 7693 `BLAKE2s-256` and keyed `BLAKE2s-128` MAC
//! - RFC 2104 `HMAC-BLAKE2s` and WireGuard HKDF (`KDF1`, `KDF2`, `KDF3`)
//! - `X25519` static/ephemeral agreement and `ChaCha20-Poly1305` AEAD via `aws-lc-rs`
//! - Pure safe `HChaCha20` + `aws-lc-rs` `ChaCha20-Poly1305` for `XChaCha20-Poly1305`

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use aws_lc_rs::agreement::{self, PrivateKey as AgreementPrivateKey, UnparsedPublicKey};
use aws_lc_rs::constant_time::verify_slices_are_equal;

pub(super) const TAG_LEN: usize = 16;

const BLAKE2S_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const BLAKE2S_SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

#[inline]
pub(super) fn scrub(bytes: &mut [u8]) {
    bytes.fill(0);
    let _ = std::hint::black_box(&*bytes);
}

#[inline]
pub(super) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    verify_slices_are_equal(a, b).is_ok()
}

#[inline]
fn blake2s_g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

fn blake2s_compress(h: &mut [u32; 8], block: &[u8; 64], t: u64, last: bool) {
    let mut m = [0_u32; 16];
    for (idx, chunk) in block.chunks_exact(4).enumerate() {
        m[idx] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }

    let mut v = [0_u32; 16];
    v[..8].copy_from_slice(h);
    v[8..16].copy_from_slice(&BLAKE2S_IV);
    v[12] ^= t as u32;
    v[13] ^= (t >> 32) as u32;
    if last {
        v[14] = !v[14];
    }

    for s in &BLAKE2S_SIGMA {
        blake2s_g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        blake2s_g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        blake2s_g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        blake2s_g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        blake2s_g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        blake2s_g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        blake2s_g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        blake2s_g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }

    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

struct Blake2s {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total: u64,
}

impl Blake2s {
    fn new(out_len: usize, key: &[u8]) -> Self {
        debug_assert!((1..=32).contains(&out_len));
        debug_assert!(key.len() <= 32);
        let mut h = BLAKE2S_IV;
        h[0] ^= 0x0101_0000 ^ ((key.len() as u32) << 8) ^ (out_len as u32);
        let mut buf = [0_u8; 64];
        let (buf_len, total) = if key.is_empty() {
            (0, 0)
        } else {
            buf[..key.len()].copy_from_slice(key);
            (64, 64)
        };
        Self {
            h,
            buf,
            buf_len,
            total,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.buf_len == 64 {
                blake2s_compress(&mut self.h, &self.buf, self.total, false);
                self.buf_len = 0;
            }
            let take = data.len().min(64 - self.buf_len);
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            self.total += take as u64;
            data = &data[take..];
        }
    }

    fn finalize_words(mut self) -> [u8; 32] {
        self.buf[self.buf_len..64].fill(0);
        blake2s_compress(&mut self.h, &self.buf, self.total, true);
        scrub(&mut self.buf);
        let mut out = [0_u8; 32];
        for (idx, word) in self.h.iter().enumerate() {
            out[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

/// Unkeyed RFC 7693 `BLAKE2s-256` over concatenated `parts`.
pub(super) fn blake2s_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut state = Blake2s::new(32, &[]);
    for part in parts {
        state.update(part);
    }
    state.finalize_words()
}

/// Keyed RFC 7693 `BLAKE2s-128` (`MAC(key, input)` in WireGuard §5.4).
pub(super) fn blake2s_mac_128(key: &[u8], input: &[u8]) -> [u8; 16] {
    let mut state = Blake2s::new(16, key);
    state.update(input);
    let mut full = state.finalize_words();
    let mut mac = [0_u8; 16];
    mac.copy_from_slice(&full[..16]);
    scrub(&mut full);
    mac
}

/// RFC 2104 `HMAC-BLAKE2s` (`B = 64` bytes, `L = 32` bytes).
pub(super) fn hmac_blake2s(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut key_block = [0_u8; 64];
    if key.len() > 64 {
        let hashed = blake2s_256(&[key]);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36_u8; 64];
    let mut opad = [0x5c_u8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    scrub(&mut key_block);

    let mut inner = Blake2s::new(32, &[]);
    inner.update(&ipad);
    for part in parts {
        inner.update(part);
    }
    let mut inner_digest = inner.finalize_words();
    scrub(&mut ipad);

    let outer = blake2s_256(&[&opad, &inner_digest]);
    scrub(&mut opad);
    scrub(&mut inner_digest);
    outer
}

pub(super) fn kdf1(chaining_key: &[u8; 32], ikm: &[u8]) -> [u8; 32] {
    let mut temp = hmac_blake2s(chaining_key, &[ikm]);
    let out1 = hmac_blake2s(&temp, &[&[0x01]]);
    scrub(&mut temp);
    out1
}

pub(super) fn kdf2(chaining_key: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut temp = hmac_blake2s(chaining_key, &[ikm]);
    let out1 = hmac_blake2s(&temp, &[&[0x01]]);
    let out2 = hmac_blake2s(&temp, &[&out1, &[0x02]]);
    scrub(&mut temp);
    (out1, out2)
}

pub(super) fn kdf3(chaining_key: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut temp = hmac_blake2s(chaining_key, &[ikm]);
    let out1 = hmac_blake2s(&temp, &[&[0x01]]);
    let out2 = hmac_blake2s(&temp, &[&out1, &[0x02]]);
    let out3 = hmac_blake2s(&temp, &[&out2, &[0x03]]);
    scrub(&mut temp);
    (out1, out2, out3)
}

/// Reusable static X25519 private key paired with its derived 32-byte public key.
pub(crate) struct StaticKey {
    private: AgreementPrivateKey,
    public: [u8; 32],
}

impl StaticKey {
    pub(crate) fn from_bytes(mut raw: [u8; 32]) -> Result<Self, String> {
        crate::tls::warm_crypto_rng();
        let private = AgreementPrivateKey::from_private_key(&agreement::X25519, &raw)
            .map_err(|_| "invalid WireGuard X25519 private key".to_string());
        scrub(&mut raw);
        let private = private?;
        let pub_obj = private
            .compute_public_key()
            .map_err(|_| "failed to compute WireGuard X25519 public key".to_string())?;
        let public: [u8; 32] = pub_obj
            .as_ref()
            .try_into()
            .map_err(|_| "unexpected X25519 public key length".to_string())?;
        Ok(Self { private, public })
    }

    #[cfg(test)]
    pub(crate) fn generate_for_test() -> ([u8; 32], Self) {
        let raw: [u8; 32] = rand::random();
        let key = Self::from_bytes(raw).expect("valid random X25519 key");
        (raw, key)
    }

    pub(crate) fn public_bytes(&self) -> &[u8; 32] {
        &self.public
    }

    pub(super) fn dh(&self, peer_public: &[u8; 32]) -> Option<[u8; 32]> {
        dh_agree(&self.private, peer_public)
    }
}

/// Single-handshake ephemeral X25519 keypair.
pub(super) struct EphemeralKey {
    private: AgreementPrivateKey,
    pub(super) public: [u8; 32],
}

impl EphemeralKey {
    pub(super) fn generate() -> Option<Self> {
        let private = AgreementPrivateKey::generate(&agreement::X25519).ok()?;
        let pub_obj = private.compute_public_key().ok()?;
        let public: [u8; 32] = pub_obj.as_ref().try_into().ok()?;
        Some(Self { private, public })
    }

    pub(super) fn dh(&self, peer_public: &[u8; 32]) -> Option<[u8; 32]> {
        dh_agree(&self.private, peer_public)
    }
}

fn dh_agree(private: &AgreementPrivateKey, peer_public: &[u8; 32]) -> Option<[u8; 32]> {
    let secret = agreement::agree(
        private,
        UnparsedPublicKey::new(&agreement::X25519, &peer_public[..]),
        (),
        |shared| {
            let out: [u8; 32] = shared.try_into().map_err(|_| ())?;
            if ct_eq(&out, &[0_u8; 32]) {
                return Err(());
            }
            Ok(out)
        },
    )
    .ok()?;
    Some(secret)
}

#[inline]
pub(super) fn aead_key(raw: &[u8; 32]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, raw).expect("32-byte ChaCha20 key"))
}

#[inline]
pub(super) fn wg_nonce(counter: u64) -> Nonce {
    let mut bytes = [0_u8; 12];
    bytes[4..12].copy_from_slice(&counter.to_le_bytes());
    Nonce::assume_unique_for_key(bytes)
}

/// `AEAD(key, counter, plain, aad)` into fixed-size `out` (`plain.len() + 16`).
pub(super) fn aead_seal_into(
    raw_key: &[u8; 32],
    counter: u64,
    plain: &[u8],
    aad: &[u8],
    out: &mut [u8],
) -> Option<()> {
    debug_assert_eq!(out.len(), plain.len() + TAG_LEN);
    let key = aead_key(raw_key);
    out[..plain.len()].copy_from_slice(plain);
    let (body, tag_slot) = out.split_at_mut(plain.len());
    let tag = key
        .seal_in_place_separate_tag(wg_nonce(counter), Aad::from(aad), body)
        .ok()?;
    tag_slot.copy_from_slice(tag.as_ref());
    Some(())
}

/// `AEAD_OPEN(key, counter, cipher_and_tag, aad)` into `out` (`cipher_and_tag.len() - 16`).
pub(super) fn aead_open_into(
    raw_key: &[u8; 32],
    counter: u64,
    cipher_and_tag: &[u8],
    aad: &[u8],
    out: &mut [u8],
) -> Option<()> {
    if cipher_and_tag.len() < TAG_LEN || out.len() != cipher_and_tag.len() - TAG_LEN {
        return None;
    }
    let key = aead_key(raw_key);
    let plain_len = out.len();
    out.copy_from_slice(&cipher_and_tag[..plain_len]);
    key.open_in_place_separate_tag(
        wg_nonce(counter),
        Aad::from(aad),
        &cipher_and_tag[plain_len..],
        out,
    )
    .ok()
    .map(drop)
}

#[inline]
fn chacha_quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(12);
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(7);
}

/// Pure safe 20-round `HChaCha20` subkey derivation (draft-irtf-cfrg-xchacha §2.2).
fn hchacha20(key: &[u8; 32], nonce16: &[u8; 16]) -> [u8; 32] {
    let mut state = [0_u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for (idx, chunk) in key.chunks_exact(4).enumerate() {
        state[4 + idx] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    for (idx, chunk) in nonce16.chunks_exact(4).enumerate() {
        state[12 + idx] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }

    for _ in 0..10 {
        chacha_quarter_round(&mut state, 0, 4, 8, 12);
        chacha_quarter_round(&mut state, 1, 5, 9, 13);
        chacha_quarter_round(&mut state, 2, 6, 10, 14);
        chacha_quarter_round(&mut state, 3, 7, 11, 15);
        chacha_quarter_round(&mut state, 0, 5, 10, 15);
        chacha_quarter_round(&mut state, 1, 6, 11, 12);
        chacha_quarter_round(&mut state, 2, 7, 8, 13);
        chacha_quarter_round(&mut state, 3, 4, 9, 14);
    }

    let mut subkey = [0_u8; 32];
    for (idx, &word) in state[..4].iter().chain(&state[12..16]).enumerate() {
        subkey[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    state.fill(0);
    let _ = std::hint::black_box(&state);
    subkey
}

/// Opens an `XChaCha20-Poly1305` ciphertext (`CookieReply`, WireGuard §5.4.7).
pub(super) fn xaead_open_into(
    key: &[u8; 32],
    nonce24: &[u8; 24],
    cipher_and_tag: &[u8],
    aad: &[u8],
    out: &mut [u8],
) -> Option<()> {
    if cipher_and_tag.len() < TAG_LEN || out.len() != cipher_and_tag.len() - TAG_LEN {
        return None;
    }
    let nonce16: &[u8; 16] = nonce24[..16].try_into().ok()?;
    let mut subkey = hchacha20(key, nonce16);
    let mut nonce12 = [0_u8; 12];
    nonce12[4..12].copy_from_slice(&nonce24[16..24]);
    let plain_len = out.len();
    out.copy_from_slice(&cipher_and_tag[..plain_len]);
    let aead = aead_key(&subkey);
    scrub(&mut subkey);
    aead.open_in_place_separate_tag(
        Nonce::assume_unique_for_key(nonce12),
        Aad::from(aad),
        &cipher_and_tag[plain_len..],
        out,
    )
    .ok()
    .map(drop)
}

#[cfg(test)]
pub(super) fn xaead_seal_into(
    key: &[u8; 32],
    nonce24: &[u8; 24],
    plain: &[u8],
    aad: &[u8],
    out: &mut [u8],
) -> Option<()> {
    debug_assert_eq!(out.len(), plain.len() + TAG_LEN);
    let nonce16: &[u8; 16] = nonce24[..16].try_into().ok()?;
    let mut subkey = hchacha20(key, nonce16);
    let mut nonce12 = [0_u8; 12];
    nonce12[4..12].copy_from_slice(&nonce24[16..24]);
    out[..plain.len()].copy_from_slice(plain);
    let (body, tag_slot) = out.split_at_mut(plain.len());
    let aead = aead_key(&subkey);
    scrub(&mut subkey);
    let tag = aead
        .seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce12), Aad::from(aad), body)
        .ok()?;
    tag_slot.copy_from_slice(tag.as_ref());
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_encode(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    fn hex_decode(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0);
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn blake2s_matches_rfc7693_unkeyed_keyed_and_multi_block_vectors() {
        // RFC 7693 Appendix B / BLAKE2 official KAT vectors.
        assert_eq!(
            hex_encode(&blake2s_256(&[])),
            "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"
        );
        assert_eq!(
            hex_encode(&blake2s_256(&[b"abc"])),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );

        // Multi-block split invariance around the 64-byte block boundary.
        for len in [63_usize, 64, 65, 128, 193] {
            let data: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
            let whole = blake2s_256(&[&data]);
            for split in [0, 1, 17, len / 2, len] {
                assert_eq!(blake2s_256(&[&data[..split], &data[split..]]), whole);
            }
        }

        // The first two entries of the BLAKE2s keyed KAT (`blake2s-kat.txt`
        // of the BLAKE2 reference): key 00..1f, 32-byte output.
        let key: [u8; 32] = std::array::from_fn(|i| i as u8);
        for (input, expected) in [
            (
                &[][..],
                "48a8997da407876b3d79c0d92325ad3b89cbb754d86ab71aee047ad345fd2c49",
            ),
            (
                &[0_u8][..],
                "40d15fee7c328830166ac3f918650f807e7e01e177258cdc0a39b11f598066f1",
            ),
        ] {
            let mut state = Blake2s::new(32, &key);
            state.update(input);
            assert_eq!(hex_encode(&state.finalize_words()), expected);
        }

        // The 16-byte MAC is a digest of its own, not the first half of the
        // 32-byte one: the output length is part of what is hashed. In the
        // sizes WireGuard asks for, a 32-byte key over a message of 116
        // bytes (`mac1`) and a 16-byte key over one of 132 (`mac2`), as
        // CPython's `hashlib.blake2s(data, key=key, digest_size=16)` gives
        // them.
        let message: Vec<u8> = (0..132).collect();
        assert_eq!(
            hex_encode(&blake2s_mac_128(&key, &[])),
            "9536f9b267655743dee97b8a670f9f53"
        );
        assert_eq!(
            hex_encode(&blake2s_mac_128(&key, &message[..116])),
            "072e94ffbfc684bd8ab2a1b9dade2fd5"
        );
        assert_eq!(
            hex_encode(&blake2s_mac_128(&key[..16], &message)),
            "b03d1196bdcfaad40f911db86b79ac7e"
        );
    }

    #[test]
    fn xchacha20_poly1305_matches_ietf_draft_vectors() {
        // draft-irtf-cfrg-xchacha §2.2.1 HChaCha20 test vector.
        let key: [u8; 32] =
            hex_decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .try_into()
                .unwrap();
        let nonce16: [u8; 16] = hex_decode("000000090000004a0000000031415927")
            .try_into()
            .unwrap();
        assert_eq!(
            hex_encode(&hchacha20(&key, &nonce16)),
            "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"
        );

        // draft-irtf-cfrg-xchacha Appendix A.3.1 AEAD_XChaCha20_Poly1305 vector.
        let aead_key_bytes: [u8; 32] =
            hex_decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
                .try_into()
                .unwrap();
        let nonce24: [u8; 24] = hex_decode("404142434445464748494a4b4c4d4e4f5051525354555657")
            .try_into()
            .unwrap();
        let aad = hex_decode("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_cipher = hex_decode(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
             731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
             2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
             21f9664c97637da9768812f615c68b13b52e\
             c0875924c1c7987947deafd8780acf49",
        );

        let mut sealed = vec![0_u8; plaintext.len() + TAG_LEN];
        xaead_seal_into(&aead_key_bytes, &nonce24, plaintext, &aad, &mut sealed).unwrap();
        assert_eq!(sealed, expected_cipher);

        let mut opened = vec![0_u8; plaintext.len()];
        xaead_open_into(&aead_key_bytes, &nonce24, &sealed, &aad, &mut opened).unwrap();
        assert_eq!(&opened[..], &plaintext[..]);
    }

    #[test]
    fn x25519_matches_rfc7748_and_rejects_low_order_peer_keys() {
        let alice_priv: [u8; 32] =
            hex_decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .try_into()
                .unwrap();
        let bob_priv: [u8; 32] =
            hex_decode("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
                .try_into()
                .unwrap();
        let alice = StaticKey::from_bytes(alice_priv).unwrap();
        let bob = StaticKey::from_bytes(bob_priv).unwrap();
        assert_eq!(
            hex_encode(alice.public_bytes()),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        assert_eq!(
            hex_encode(bob.public_bytes()),
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        );
        let shared = alice.dh(bob.public_bytes()).unwrap();
        assert_eq!(
            hex_encode(&shared),
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        );
        assert_eq!(bob.dh(alice.public_bytes()), Some(shared));

        // All-zero / small-order X25519 point must be rejected.
        assert!(alice.dh(&[0_u8; 32]).is_none());
    }
}
