//! Hysteria2 Salamander UDP obfuscator (`apernet/hysteria` `extras/obfs/salamander.go`)
//! backed by pure safe RFC 7693 `BLAKE2b-256`.
//!
//! Wire format:
//! - Outbound UDP datagram: `[salt: 8 random bytes][payload XOR cyclic(BLAKE2b-256(psk || salt))]`
//! - Multi-segment GSO `Transmit` (`segment_size = Some(seg_size)`): up to 48
//!   segments are obfuscated sequentially as `[8B salt_i][XORed seg_i]` into a
//!   thread-local scratch buffer without redundant zero-filling and handed to
//!   the inner socket in a single `try_send` with `segment_size = Some(seg_size + 8)`.
//! - Inbound UDP datagram: packets with `<= 8` bytes are silently dropped; valid
//!   packets strip the 8-byte salt and XOR the body in place in 32-byte `4 × u64`
//!   blocks with the 32-byte `BLAKE2b-256(psk || salt)` digest.

use std::cell::Cell;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use quinn::udp::{RecvMeta, Transmit};
#[cfg(feature = "server")]
use quinn::Runtime;
use quinn::{AsyncUdpSocket, UdpPoller};
use rand::Rng;

pub(crate) const SALAMANDER_MIN_PSK_LEN: usize = 4;
pub(crate) const SALAMANDER_SALT_LEN: usize = 8;
/// Cap GSO batches at 48 segments: `48 × (1200 + 8) = 57,984` bytes (and even
/// `48 × (1350 + 8) = 65,184` bytes), strictly below Linux `UDP_SEGMENT`'s
/// `65,507`-byte IPv4 UDP payload ceiling so adding the 8-byte per-segment
/// salt never triggers `EMSGSIZE`.
const SALAMANDER_MAX_GSO_SEGMENTS: usize = 48;
/// Maximum concatenated UDP payload size accepted by IPv4 `UDP_SEGMENT`
/// (`u16::MAX - 20B IPv4 header - 8B UDP header`).
const MAX_UDP_PAYLOAD: usize = 65_507;
const SCRATCH_DEFAULT_CAP: usize = 65_536;

thread_local! {
    /// Reusable per-thread transmit buffer initialized once on first send so
    /// neither single packets nor 48-segment GSO bursts pay per-call zeroing
    /// or heap allocation.
    static SEND_SCRATCH: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
}

struct ScratchGuard {
    buf: Vec<u8>,
}

impl ScratchGuard {
    #[inline]
    fn acquire(min_len: usize) -> Self {
        let mut buf = SEND_SCRATCH.with(Cell::take);
        if buf.len() < min_len {
            buf.resize(min_len.max(SCRATCH_DEFAULT_CAP), 0);
        }
        Self { buf }
    }
}

impl Drop for ScratchGuard {
    #[inline]
    fn drop(&mut self) {
        let buf = std::mem::take(&mut self.buf);
        SEND_SCRATCH.with(|slot| slot.set(buf));
    }
}

const BLAKE2B_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const BLAKE2B_SIGMA: [[usize; 16]; 10] = [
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
fn blake2b_g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

fn blake2b_compress(h: &mut [u64; 8], block: &[u8; 128], t: u128, last: bool) {
    let mut m = [0_u64; 16];
    for (idx, chunk) in block.chunks_exact(8).enumerate() {
        m[idx] = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
    }

    let mut v = [0_u64; 16];
    v[..8].copy_from_slice(h);
    v[8..16].copy_from_slice(&BLAKE2B_IV);
    v[12] ^= t as u64;
    v[13] ^= (t >> 64) as u64;
    if last {
        v[14] = !v[14];
    }

    for round in 0..12 {
        let s = &BLAKE2B_SIGMA[round % 10];
        blake2b_g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        blake2b_g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        blake2b_g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        blake2b_g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        blake2b_g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        blake2b_g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        blake2b_g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        blake2b_g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }

    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

struct Blake2b256 {
    h: [u64; 8],
    buf: [u8; 128],
    buf_len: usize,
    total: u128,
}

impl Blake2b256 {
    fn new() -> Self {
        let mut h = BLAKE2B_IV;
        // Parameter block: fanout=1, depth=1, digest_length=32 (0x20).
        h[0] ^= 0x0101_0020;
        Self {
            h,
            buf: [0_u8; 128],
            buf_len: 0,
            total: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.buf_len == 128 {
                blake2b_compress(&mut self.h, &self.buf, self.total, false);
                self.buf_len = 0;
            }
            let take = data.len().min(128 - self.buf_len);
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            self.total += take as u128;
            data = &data[take..];
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        self.buf[self.buf_len..128].fill(0);
        blake2b_compress(&mut self.h, &self.buf, self.total, true);
        let mut out = [0_u8; 32];
        for (idx, word) in self.h[..4].iter().enumerate() {
            out[idx * 8..(idx + 1) * 8].copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

/// Computes RFC 7693 `BLAKE2b-256(a || b)` with zero heap allocation.
#[inline]
pub(super) fn blake2b_256_two(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut state = Blake2b256::new();
    state.update(a);
    state.update(b);
    state.finalize()
}

/// Validates a Salamander pre-shared password (`>= 4` bytes, matching
/// `apernet/hysteria` `smMinPSKLen`).
pub(crate) fn validate_salamander_psk(psk: &str) -> Result<Arc<[u8]>, String> {
    if psk.len() < SALAMANDER_MIN_PSK_LEN {
        return Err(format!(
            "hysteria2 salamander obfs-password must be at least {SALAMANDER_MIN_PSK_LEN} bytes"
        ));
    }
    Ok(Arc::from(psk.as_bytes()))
}

#[inline]
fn key_words(key: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_ne_bytes(key[0..8].try_into().unwrap()),
        u64::from_ne_bytes(key[8..16].try_into().unwrap()),
        u64::from_ne_bytes(key[16..24].try_into().unwrap()),
        u64::from_ne_bytes(key[24..32].try_into().unwrap()),
    ]
}

/// XORs `src` with cyclic 32-byte `key` into `dst` (`dst.len() == src.len()`)
/// using 32-byte (`4 × u64`) blocks for SIMD auto-vectorization.
#[inline]
fn xor_keystream(dst: &mut [u8], src: &[u8], key: &[u8; 32]) {
    debug_assert_eq!(dst.len(), src.len());
    let [k0, k1, k2, k3] = key_words(key);
    for (d, s) in dst.chunks_exact_mut(32).zip(src.chunks_exact(32)) {
        let w0 = u64::from_ne_bytes(s[0..8].try_into().unwrap()) ^ k0;
        let w1 = u64::from_ne_bytes(s[8..16].try_into().unwrap()) ^ k1;
        let w2 = u64::from_ne_bytes(s[16..24].try_into().unwrap()) ^ k2;
        let w3 = u64::from_ne_bytes(s[24..32].try_into().unwrap()) ^ k3;
        d[0..8].copy_from_slice(&w0.to_ne_bytes());
        d[8..16].copy_from_slice(&w1.to_ne_bytes());
        d[16..24].copy_from_slice(&w2.to_ne_bytes());
        d[24..32].copy_from_slice(&w3.to_ne_bytes());
    }
    let rem_start = src.len() & !31;
    for (idx, (&byte, out)) in src[rem_start..]
        .iter()
        .zip(&mut dst[rem_start..])
        .enumerate()
    {
        *out = byte ^ key[idx];
    }
}

/// XORs `buf[src_offset..src_offset + plain_len]` into
/// `buf[dst_offset..dst_offset + plain_len]` (`dst_offset <= src_offset`) in
/// 32-byte (`4 × u64`) blocks. Reading all 32 bytes of each block into
/// registers before writing makes overlapping shifts (`dst_offset + 8 == src_offset`)
/// completely safe.
#[inline]
fn xor_keystream_in_place(
    buf: &mut [u8],
    dst_offset: usize,
    src_offset: usize,
    plain_len: usize,
    key: &[u8; 32],
) {
    debug_assert!(dst_offset <= src_offset);
    let [k0, k1, k2, k3] = key_words(key);
    let mut offset = 0;
    let blocks_end = plain_len & !31;
    while offset < blocks_end {
        let s = &buf[src_offset + offset..src_offset + offset + 32];
        let w0 = u64::from_ne_bytes(s[0..8].try_into().unwrap()) ^ k0;
        let w1 = u64::from_ne_bytes(s[8..16].try_into().unwrap()) ^ k1;
        let w2 = u64::from_ne_bytes(s[16..24].try_into().unwrap()) ^ k2;
        let w3 = u64::from_ne_bytes(s[24..32].try_into().unwrap()) ^ k3;
        let d = &mut buf[dst_offset + offset..dst_offset + offset + 32];
        d[0..8].copy_from_slice(&w0.to_ne_bytes());
        d[8..16].copy_from_slice(&w1.to_ne_bytes());
        d[16..24].copy_from_slice(&w2.to_ne_bytes());
        d[24..32].copy_from_slice(&w3.to_ne_bytes());
        offset += 32;
    }
    let tail_len = plain_len - blocks_end;
    for idx in 0..tail_len {
        buf[dst_offset + blocks_end + idx] = buf[src_offset + blocks_end + idx] ^ key[idx];
    }
}

#[inline]
fn obfuscate_into(psk: &[u8], salt: &[u8; SALAMANDER_SALT_LEN], payload: &[u8], out: &mut [u8]) {
    debug_assert_eq!(out.len(), SALAMANDER_SALT_LEN + payload.len());
    let key = blake2b_256_two(psk, salt);
    out[..SALAMANDER_SALT_LEN].copy_from_slice(salt);
    xor_keystream(&mut out[SALAMANDER_SALT_LEN..], payload, &key);
}

/// Obfuscates one UDP payload into `[8B random salt][XORed payload]`.
pub(super) fn obfuscate_packet(psk: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut salt = [0_u8; SALAMANDER_SALT_LEN];
    rand::rng().fill_bytes(&mut salt);
    let mut out = vec![0_u8; SALAMANDER_SALT_LEN + payload.len()];
    obfuscate_into(psk, &salt, payload, &mut out);
    out
}

/// Deobfuscates `packet` in place into `packet[..packet.len() - 8]`, returning
/// the plaintext length or `None` when `packet.len() <= 8`.
#[inline]
pub(super) fn deobfuscate_in_place(psk: &[u8], packet: &mut [u8]) -> Option<usize> {
    if packet.len() <= SALAMANDER_SALT_LEN {
        return None;
    }
    let key = blake2b_256_two(psk, &packet[..SALAMANDER_SALT_LEN]);
    let plain_len = packet.len() - SALAMANDER_SALT_LEN;
    xor_keystream_in_place(packet, 0, SALAMANDER_SALT_LEN, plain_len, &key);
    Some(plain_len)
}

/// Deobfuscates a `poll_recv` buffer slot (handling both single-datagram and
/// GRO multi-segment slots), updating `meta` in place. Returns `false` if every
/// segment in the slot was shorter than 9 bytes and must be discarded.
fn deobfuscate_recv_slot(psk: &[u8], buf: &mut [u8], meta: &mut RecvMeta) -> bool {
    let total_len = meta.len.min(buf.len());
    if total_len <= SALAMANDER_SALT_LEN {
        return false;
    }
    let orig_stride = meta.stride;
    if orig_stride == 0 || total_len <= orig_stride {
        let Some(plain_len) = deobfuscate_in_place(psk, &mut buf[..total_len]) else {
            return false;
        };
        meta.len = plain_len;
        meta.stride = plain_len;
        return true;
    }

    // GRO coalesced multiple UDP datagrams of `orig_stride` into `buf[..total_len]`.
    if orig_stride <= SALAMANDER_SALT_LEN {
        return false;
    }
    let new_stride = orig_stride - SALAMANDER_SALT_LEN;
    let mut read_pos = 0;
    let mut write_pos = 0;
    while read_pos < total_len {
        let seg_len = (total_len - read_pos).min(orig_stride);
        if seg_len > SALAMANDER_SALT_LEN {
            let key = blake2b_256_two(psk, &buf[read_pos..read_pos + SALAMANDER_SALT_LEN]);
            let plain_len = seg_len - SALAMANDER_SALT_LEN;
            xor_keystream_in_place(
                buf,
                write_pos,
                read_pos + SALAMANDER_SALT_LEN,
                plain_len,
                &key,
            );
            write_pos += plain_len;
        }
        read_pos += seg_len;
    }
    if write_pos == 0 {
        return false;
    }
    meta.len = write_pos;
    meta.stride = new_stride;
    true
}

/// `AsyncUdpSocket` adapter applying Hysteria2 Salamander UDP obfuscation to
/// every outgoing and incoming datagram on a client or server QUIC endpoint.
pub(super) struct SalamanderSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    psk: Arc<[u8]>,
}

impl SalamanderSocket {
    pub(super) fn new(inner: Arc<dyn AsyncUdpSocket>, psk: Arc<[u8]>) -> Self {
        Self { inner, psk }
    }

    #[cfg(feature = "server")]
    pub(super) fn wrap_server_socket(
        socket: std::net::UdpSocket,
        psk: Arc<[u8]>,
    ) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        socket.set_nonblocking(true)?;
        let inner = quinn::TokioRuntime.wrap_udp_socket(socket)?;
        Ok(Arc::new(Self::new(inner, psk)))
    }
}

impl fmt::Debug for SalamanderSocket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SalamanderSocket")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for SalamanderSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let payload = transmit.contents;
        let seg_size = match transmit.segment_size {
            Some(seg_size) if seg_size > 0 && payload.len() > seg_size => seg_size,
            _ => {
                let wire_len = SALAMANDER_SALT_LEN + payload.len();
                let mut scratch = ScratchGuard::acquire(wire_len);
                let mut salt = [0_u8; SALAMANDER_SALT_LEN];
                rand::rng().fill_bytes(&mut salt);
                let out = &mut scratch.buf[..wire_len];
                obfuscate_into(&self.psk, &salt, payload, out);
                let out_tx = Transmit {
                    destination: transmit.destination,
                    ecn: transmit.ecn,
                    contents: out,
                    segment_size: None,
                    src_ip: transmit.src_ip,
                };
                return self.inner.try_send(&out_tx);
            }
        };

        let wire_seg_size = SALAMANDER_SALT_LEN + seg_size;
        let max_batch_segs = (MAX_UDP_PAYLOAD / wire_seg_size)
            .clamp(1, SALAMANDER_MAX_GSO_SEGMENTS)
            .min(self.max_transmit_segments());
        let total_segs = payload.len().div_ceil(seg_size);
        let needed = payload.len() + total_segs.min(max_batch_segs) * SALAMANDER_SALT_LEN;
        let mut scratch = ScratchGuard::acquire(needed);
        let mut salts = [0_u8; SALAMANDER_MAX_GSO_SEGMENTS * SALAMANDER_SALT_LEN];
        let mut rng = rand::rng();

        for batch in payload.chunks(seg_size * max_batch_segs) {
            let batch_segs = batch.len().div_ceil(seg_size);
            rng.fill_bytes(&mut salts[..batch_segs * SALAMANDER_SALT_LEN]);
            let mut write_pos = 0;
            for (idx, segment) in batch.chunks(seg_size).enumerate() {
                let salt: &[u8; SALAMANDER_SALT_LEN] = salts
                    [idx * SALAMANDER_SALT_LEN..(idx + 1) * SALAMANDER_SALT_LEN]
                    .try_into()
                    .unwrap();
                let end = write_pos + SALAMANDER_SALT_LEN + segment.len();
                obfuscate_into(&self.psk, salt, segment, &mut scratch.buf[write_pos..end]);
                write_pos = end;
            }
            let out_tx = Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: &scratch.buf[..write_pos],
                segment_size: (batch_segs > 1).then_some(wire_seg_size),
                src_ip: transmit.src_ip,
            };
            self.inner.try_send(&out_tx)?;
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            let count = ready!(self.inner.poll_recv(cx, bufs, meta))?;
            let mut valid = 0;
            for idx in 0..count {
                let mut slot_meta = meta[idx];
                if deobfuscate_recv_slot(&self.psk, &mut bufs[idx], &mut slot_meta) {
                    if valid != idx {
                        let len = slot_meta.len;
                        let (left, right) = bufs.split_at_mut(idx);
                        left[valid][..len].copy_from_slice(&right[0][..len]);
                    }
                    meta[valid] = slot_meta;
                    valid += 1;
                }
            }
            if valid > 0 {
                return Poll::Ready(Ok(valid));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner
            .max_transmit_segments()
            .min(SALAMANDER_MAX_GSO_SEGMENTS)
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Mutex;

    use super::*;

    fn hex_encode(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    #[derive(Debug)]
    struct RecordingGsoSocket {
        max_segments: usize,
        sent: Mutex<Vec<(Vec<u8>, Option<usize>)>>,
    }

    #[derive(Debug)]
    struct ReadyPoller;

    impl UdpPoller for ReadyPoller {
        fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncUdpSocket for RecordingGsoSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(ReadyPoller)
        }

        fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
            self.sent
                .lock()
                .unwrap()
                .push((transmit.contents.to_vec(), transmit.segment_size));
            Ok(())
        }

        fn poll_recv(
            &self,
            _cx: &mut Context,
            _bufs: &mut [IoSliceMut<'_>],
            _meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, 4433)))
        }

        fn max_transmit_segments(&self) -> usize {
            self.max_segments
        }
    }

    #[test]
    fn blake2b_256_matches_official_vectors_and_block_boundaries() {
        assert_eq!(
            hex_encode(&blake2b_256_two(b"", b"")),
            "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"
        );
        assert_eq!(
            hex_encode(&blake2b_256_two(b"a", b"bc")),
            "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
        );

        // Exact 128B block boundary and 300B multi-block splits produce identical digests.
        for len in [127_usize, 128, 129, 256, 300] {
            let full: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let whole = blake2b_256_two(&full, b"");
            for split in [0, 1, 8, len / 2, len] {
                assert_eq!(blake2b_256_two(&full[..split], &full[split..]), whole);
            }
        }
    }

    #[test]
    fn salamander_roundtrips_every_tail_length_and_gro_slot() {
        assert!(validate_salamander_psk("123").is_err());
        let psk = validate_salamander_psk("salamander-secret").unwrap();

        // Exercise every 32-byte block and sub-block tail length `1..=160` plus MTU size.
        for len in (1..=160).chain(std::iter::once(1350)) {
            let payload: Vec<u8> = (0..len).map(|i| (i * 13 + 7) as u8).collect();
            let mut wire1 = obfuscate_packet(&psk, &payload);
            let wire2 = obfuscate_packet(&psk, &payload);
            assert_eq!(wire1.len(), SALAMANDER_SALT_LEN + payload.len());
            assert_ne!(
                wire1, wire2,
                "random 8-byte salt diversifies identical payloads"
            );
            let plain_len = deobfuscate_in_place(&psk, &mut wire1).expect("valid packet");
            assert_eq!(&wire1[..plain_len], &payload[..], "len={len}");
        }

        // Short packets (<= 8 bytes) are silently dropped.
        for len in 0..=SALAMANDER_SALT_LEN {
            let mut short = vec![0xaa_u8; len];
            assert!(deobfuscate_in_place(&psk, &mut short).is_none());
        }

        // GRO multi-segment slot deobfuscates both segments and updates stride.
        let seg_a = obfuscate_packet(&psk, &[0x11; 100]);
        let seg_b = obfuscate_packet(&psk, &[0x22; 60]);
        let mut gro = Vec::new();
        gro.extend_from_slice(&seg_a);
        gro.extend_from_slice(&seg_b);
        let mut meta = RecvMeta {
            len: gro.len(),
            stride: seg_a.len(),
            ..RecvMeta::default()
        };
        assert!(deobfuscate_recv_slot(&psk, &mut gro, &mut meta));
        assert_eq!(meta.stride, 100);
        assert_eq!(meta.len, 160);
        assert_eq!(&gro[..100], &[0x11; 100]);
        assert_eq!(&gro[100..160], &[0x22; 60]);
    }

    #[test]
    fn salamander_socket_coalesces_48_gso_segments_in_one_try_send() {
        let psk = validate_salamander_psk("gso-salamander-psk").unwrap();
        let inner = Arc::new(RecordingGsoSocket {
            max_segments: 64,
            sent: Mutex::new(Vec::new()),
        });
        let socket = SalamanderSocket::new(
            Arc::clone(&inner) as Arc<dyn AsyncUdpSocket>,
            Arc::clone(&psk),
        );
        assert_eq!(socket.max_transmit_segments(), 48);

        // 47 full 1200-byte segments + 1 trailing 533-byte segment.
        let seg_size = 1200;
        let plain_len = 47 * seg_size + 533;
        let plaintext: Vec<u8> = (0..plain_len).map(|i| (i * 29 + 3) as u8).collect();
        let destination = SocketAddr::from((Ipv4Addr::LOCALHOST, 9443));
        socket
            .try_send(&Transmit {
                destination,
                ecn: None,
                contents: &plaintext,
                segment_size: Some(seg_size),
                src_ip: None,
            })
            .expect("GSO send succeeds");

        let sent = inner.sent.lock().unwrap();
        assert_eq!(
            sent.len(),
            1,
            "all 48 segments submitted in a single try_send"
        );
        let (ref wire, wire_seg_size) = sent[0];
        assert_eq!(wire_seg_size, Some(seg_size + SALAMANDER_SALT_LEN));
        assert_eq!(wire.len(), plain_len + 48 * SALAMANDER_SALT_LEN);
        assert!(
            wire.len() <= MAX_UDP_PAYLOAD,
            "wire batch {} stays below 65,507B UDP_SEGMENT ceiling",
            wire.len()
        );

        // Feed the entire GSO train into GRO receive deobfuscation and verify byte-exact recovery.
        let mut gro_buf = wire.clone();
        let mut meta = RecvMeta {
            addr: destination,
            len: gro_buf.len(),
            stride: seg_size + SALAMANDER_SALT_LEN,
            ..RecvMeta::default()
        };
        assert!(deobfuscate_recv_slot(&psk, &mut gro_buf, &mut meta));
        assert_eq!(meta.stride, seg_size);
        assert_eq!(meta.len, plain_len);
        assert_eq!(&gro_buf[..meta.len], &plaintext[..]);
    }
}
