//! The Shadowsocks AEAD wire codec: the frame format, address vocabulary,
//! and key derivation both halves of the protocol share, written once. The
//! connector
//! (client half) and acceptor (server half) differ only in which side runs
//! the request handshake; the steady-state duplex — [`ShadowsocksStream`] —
//! is identical for both, because a Shadowsocks session is symmetric once the
//! salts are exchanged.
//!
//! This module owns classic AEAD v1 framing. SS2022 has its own handshake
//! and session codec in `aead2022`; the two wire formats are never mixed.

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use bytes::{Buf, BytesMut};
use shadowsocks_crypto::{
    utils::random_iv_or_salt,
    v1::{openssl_bytes_to_key, Cipher},
    CipherKind,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::target::{parse_socks_address, ConnectTarget};

/// Plaintext cap on one AEAD TCP chunk (Shadowsocks spec: the 2-byte length
/// field is masked to 0x3fff so a chunk carries at most this many bytes).
pub(crate) const SHADOWSOCKS_MAX_TCP_CHUNK: usize = 0x3fff;

/// Maximum plaintext coalesced into a single transport write batch (`64 KiB`,
/// matching `RELAY_BUFFER_SIZE` so a full relay read seals in one write without
/// leaving a runt tail).
pub(super) const SHADOWSOCKS_MAX_WRITE_BATCH: usize = 64 * 1024;

/// Worst-case ciphertext size for one [`SHADOWSOCKS_MAX_WRITE_BATCH`]: the
/// salt that leads a stream's first batch, 32 bytes at most, and five
/// `<= 0x3fff` AEAD chunks with 16-byte tags (`65,738` bytes; also covers a
/// full 64 KiB AEAD-2022 response header + two 32 KiB chunks = `65,677` B).
const SHADOWSOCKS_MAX_SEALED_BATCH: usize = 32 + SHADOWSOCKS_MAX_WRITE_BATCH + 5 * (2 + 2 * 16);

pub(super) static SHADOWSOCKS_WRITE_BUFFERS: crate::buffer_pool::BufferPool =
    crate::buffer_pool::BufferPool::adaptive(SHADOWSOCKS_MAX_SEALED_BATCH, 4, 64);

/// Sealed bytes a stream's transport has not taken. A batch is sealed in a
/// pooled buffer and written from there; what the transport leaves of it is
/// copied here, so that the pooled buffer goes back with the write, and goes
/// out ahead of the next batch: a stream whose transport is full takes no
/// more from the relay's source. Written, the storage goes with them: a
/// stream waits for far longer than it writes, and kept up to a frame's worth
/// (16 KiB, 32 KiB under AEAD-2022) from the last time it was held back.
#[derive(Default)]
pub(super) struct Unwritten {
    bytes: Vec<u8>,
    written: usize,
}

impl Unwritten {
    /// Writes what is kept; ready once the transport has all of it.
    pub(super) fn poll_write_out<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        transport: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        while self.written < self.bytes.len() {
            let rest = &self.bytes[self.written..];
            match ready!(Pin::new(&mut *transport).poll_write(cx, rest))? {
                0 => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                written => self.written += written,
            }
        }
        *self = Self::default();
        Poll::Ready(Ok(()))
    }

    /// Writes `sealed`, of which nothing is kept yet, and keeps what the
    /// transport does not take now.
    pub(super) fn write_or_keep<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        transport: &mut W,
        cx: &mut Context<'_>,
        sealed: &[u8],
    ) -> io::Result<()> {
        let mut written = 0;
        while written < sealed.len() {
            match Pin::new(&mut *transport).poll_write(cx, &sealed[written..]) {
                Poll::Ready(Ok(0)) => return Err(io::ErrorKind::WriteZero.into()),
                Poll::Ready(Ok(count)) => written += count,
                Poll::Ready(Err(error)) => return Err(error),
                Poll::Pending => {
                    self.bytes.extend_from_slice(&sealed[written..]);
                    break;
                }
            }
        }
        Ok(())
    }

    /// Writes what is kept, then has the transport send what it buffers.
    pub(super) fn poll_flush<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        transport: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.poll_write_out(transport, cx))?;
        Pin::new(transport).poll_flush(cx)
    }

    /// Writes what is kept, then ends the transport's write side: neither
    /// AEAD framing has a close frame, and the transport's own end is the
    /// stream's.
    pub(super) fn poll_shutdown<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        transport: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.poll_write_out(transport, cx))?;
        Pin::new(transport).poll_shutdown(cx)
    }
}

/// Parses a Clash cipher name (`aes-128-gcm`, `chacha20-ietf-poly1305`, …)
/// into the AEAD method both halves key against.
pub(crate) fn parse_cipher(name: &str) -> Result<CipherKind, String> {
    match name {
        "aes-128-gcm"
        | "aes-256-gcm"
        | "chacha20-ietf-poly1305"
        | "2022-blake3-aes-128-gcm"
        | "2022-blake3-aes-256-gcm"
        | "2022-blake3-chacha20-poly1305" => name
            .parse::<CipherKind>()
            .map_err(|_| format!("unsupported Shadowsocks cipher '{name}'")),
        _ => Err(format!("unsupported Shadowsocks cipher '{name}'")),
    }
}

/// Derives the master key from the password with EVP_BytesToKey, as the
/// Shadowsocks AEAD v1 key schedule specifies.
pub(crate) fn shadowsocks_key(method: CipherKind, password: &str) -> Vec<u8> {
    let mut key = vec![0_u8; method.key_len()];
    openssl_bytes_to_key(password.as_bytes(), &mut key);
    key
}

/// A fresh random per-direction salt of the method's salt length.
pub(crate) fn random_salt(method: CipherKind) -> Vec<u8> {
    let mut salt = vec![0_u8; method.salt_len()];
    random_iv_or_salt(&mut salt);
    salt
}

/// Seals the first `take` bytes of `bufs` into `out` as AEAD TCP chunks of
/// at most [`SHADOWSOCKS_MAX_TCP_CHUNK`] bytes — a sealed 2-byte length
/// record, then the sealed payload record, two nonces of the cipher each —
/// and returns how much of `out` they fill. Each record is sealed where it
/// lands, so the plaintext is copied once. This is the one place the frame
/// layout is written.
fn seal_batch(
    cipher: &mut Cipher,
    tag_len: usize,
    bufs: &[IoSlice<'_>],
    take: usize,
    out: &mut [u8],
) -> usize {
    let mut out_pos = 0;
    let mut remaining = take;
    let mut slice_idx = 0;
    let mut slice_off = 0;
    while remaining > 0 {
        let chunk_len = remaining.min(SHADOWSOCKS_MAX_TCP_CHUNK);
        let length_record = out_pos;
        out[length_record..length_record + 2].copy_from_slice(&(chunk_len as u16).to_be_bytes());
        let length_end = length_record + 2 + tag_len;
        cipher.encrypt_packet(&mut out[length_record..length_end]);
        out_pos = length_end;

        let payload_record = out_pos;
        let mut left = chunk_len;
        while left > 0 {
            let slice = &bufs[slice_idx][slice_off..];
            if slice.is_empty() {
                slice_idx += 1;
                slice_off = 0;
                continue;
            }
            let n = slice.len().min(left);
            out[out_pos..out_pos + n].copy_from_slice(&slice[..n]);
            out_pos += n;
            left -= n;
            if n == slice.len() {
                slice_idx += 1;
                slice_off = 0;
            } else {
                slice_off += n;
            }
        }
        let payload_end = payload_record + chunk_len + tag_len;
        cipher.encrypt_packet(&mut out[payload_record..payload_end]);
        out_pos = payload_end;

        remaining -= chunk_len;
    }
    out_pos
}

/// Runs the client handshake on `transport` and returns the plaintext duplex:
/// the stream's first write is a fresh salt in the clear and, sealed under
/// it, `request` (the SOCKS target header with any folded early data). Keeps
/// `Cipher` construction inside the codec so the connector speaks only in
/// plaintext bytes.
pub(crate) async fn connect_client_stream<S: AsyncRead + AsyncWrite + Unpin>(
    transport: S,
    method: CipherKind,
    key: &[u8],
    request: &[u8],
) -> Result<ShadowsocksStream<S>, String> {
    let mut stream = ShadowsocksStream::client(transport, method, key);
    stream
        .write_all(request)
        .await
        .map_err(|error| error.to_string())?;
    // A carrier may buffer its writes, so the request reaches the node before
    // anything waits for its answer (see the Core document's outbound
    // handshakes); a bare socket flushes to nothing.
    stream.flush().await.map_err(|error| error.to_string())?;
    Ok(stream)
}

// ---- Server-handshake primitives. The acceptor
// authenticates a peer by trial-decrypting the request's first length record
// against each user key: only the right key produces a valid AEAD tag, which
// both proves the user and yields the decryptor for the rest of the stream.
// These keep `Cipher` inside the codec so the acceptor speaks in keys and
// plaintext, never crypto state.

/// Tries to open a sealed length record with `key`: `Some((cipher, len))`
/// when the AEAD tag is valid (the peer holds this key), where `cipher` is
/// advanced past the record and `len` is the announced payload length; `None`
/// when the tag fails (wrong key). A valid tag with a nonsense length is still
/// `Some` — authentication succeeded, so the caller reports a protocol error,
/// not an auth failure.
pub(crate) fn try_open_length(
    method: CipherKind,
    key: &[u8],
    salt: &[u8],
    length_record: &[u8],
) -> Option<(Cipher, usize)> {
    let mut cipher = Cipher::new(method, key, salt);
    let mut probe = length_record.to_vec();
    if !cipher.decrypt_packet(&mut probe) {
        return None;
    }
    let payload_len = u16::from_be_bytes([probe[0], probe[1]]) as usize;
    Some((cipher, payload_len))
}

/// Opens a sealed payload record in place with the (already-advanced)
/// `cipher`, returning the plaintext with the tag stripped.
pub(crate) fn open_payload(
    cipher: &mut Cipher,
    tag_len: usize,
    mut record: Vec<u8>,
) -> Result<Vec<u8>, String> {
    if !cipher.decrypt_packet(&mut record) {
        return Err("Shadowsocks request payload auth failed".into());
    }
    record.truncate(record.len() - tag_len);
    Ok(record)
}

// ---- UDP packet codec: each Shadowsocks UDP packet is
// independently keyed — `salt || sealed(socks_address || payload)` — so both
// halves seal and open whole datagrams rather than a stream of chunks.

/// A UDP packet under construction: the fresh random salt, with room for
/// `capacity` more bytes. The plaintext, a SOCKS address and the payload,
/// follows it, and [`seal_udp_in_place`] seals it.
pub(crate) fn begin_udp_packet(method: CipherKind, capacity: usize) -> Vec<u8> {
    let mut packet = Vec::with_capacity(method.salt_len() + capacity + method.tag_len());
    packet.resize(method.salt_len(), 0);
    random_iv_or_salt(&mut packet);
    packet
}

/// Seals the plaintext after the salt of a packet from [`begin_udp_packet`]
/// in place, appending the tag.
pub(crate) fn seal_udp_in_place(method: CipherKind, key: &[u8], packet: &mut Vec<u8>) {
    packet.resize(packet.len() + method.tag_len(), 0);
    let (salt, sealed) = packet.split_at_mut(method.salt_len());
    Cipher::new(method, key, salt).encrypt_packet(sealed);
}

/// Seals one UDP payload for `target` into a Shadowsocks UDP packet.
pub(crate) fn seal_udp_packet(
    method: CipherKind,
    key: &[u8],
    target: &ConnectTarget,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let address = target.socks_address()?;
    let mut packet = begin_udp_packet(method, address.len() + payload.len());
    packet.extend_from_slice(&address);
    packet.extend_from_slice(payload);
    seal_udp_in_place(method, key, &mut packet);
    Ok(packet)
}

/// Opens a Shadowsocks UDP packet in place: where in `packet` its plaintext,
/// the SOCKS address of the origin and then the payload, now lies.
pub(crate) fn open_udp_in_place(
    method: CipherKind,
    key: &[u8],
    packet: &mut [u8],
) -> Result<std::ops::Range<usize>, String> {
    let salt_len = method.salt_len();
    let tag_len = method.tag_len();
    if packet.len() < salt_len + tag_len {
        return Err("Shadowsocks UDP packet is too short".into());
    }
    let end = packet.len() - tag_len;
    let (salt, sealed) = packet.split_at_mut(salt_len);
    if !Cipher::new(method, key, salt).decrypt_packet(sealed) {
        return Err("failed to decrypt Shadowsocks UDP packet".into());
    }
    Ok(salt_len..end)
}

/// Opens a Shadowsocks UDP packet, returning the origin target it names and
/// the payload after it.
pub(crate) fn open_udp_packet(
    method: CipherKind,
    key: &[u8],
    packet: &[u8],
) -> Result<(ConnectTarget, Vec<u8>), String> {
    let mut packet = packet.to_vec();
    let plaintext = open_udp_in_place(method, key, &mut packet)?;
    let plaintext = &packet[plaintext];
    let (target, address_len) = parse_socks_address(plaintext)?;
    Ok((target, plaintext[address_len..].to_vec()))
}

// ---- The steady-state duplex both halves relay through.

/// The write (encrypt) half state: seals plaintext into AEAD chunks, up to
/// [`SHADOWSOCKS_MAX_WRITE_BATCH`] across `<= 0x3fff` chunks in one
/// contiguous write.
struct EncryptState {
    cipher: Cipher,
    tag_len: usize,
    /// The salt `cipher` is keyed under, until the first batch takes it
    /// along: the peer needs it ahead of the first sealed byte and no
    /// sooner. Written on its own it is a stream's first packet, of the
    /// salt's length exactly, and from a server an answer to a request
    /// whose target has not answered.
    salt: Vec<u8>,
    unwritten: Unwritten,
}

impl EncryptState {
    /// The write half of a stream, under a fresh salt.
    fn new(method: CipherKind, key: &[u8]) -> Self {
        let salt = random_salt(method);
        Self {
            cipher: Cipher::new(method, key, &salt),
            tag_len: method.tag_len(),
            salt,
            unwritten: Unwritten::default(),
        }
    }

    /// Seals up to [`SHADOWSOCKS_MAX_WRITE_BATCH`] (64 KiB) of `bufs` across
    /// one or more `<= 0x3fff` AEAD chunks in a single buffer, flushing all of
    /// them together in one transport write.
    fn poll_write<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        transport: &mut W,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        ready!(self.unwritten.poll_write_out(transport, cx))?;
        let take = bufs
            .iter()
            .map(|buf| buf.len())
            .fold(0_usize, usize::saturating_add)
            .min(SHADOWSOCKS_MAX_WRITE_BATCH);
        if take == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut scratch = SHADOWSOCKS_WRITE_BUFFERS.take();
        let salt = std::mem::take(&mut self.salt);
        scratch[..salt.len()].copy_from_slice(&salt);
        let total_sealed = salt.len()
            + seal_batch(
                &mut self.cipher,
                self.tag_len,
                bufs,
                take,
                &mut scratch[salt.len()..],
            );

        self.unwritten
            .write_or_keep(transport, cx, &scratch[..total_sealed])?;
        Poll::Ready(Ok(take))
    }
}

/// Which record the read half is currently assembling.
enum ReadStage {
    /// Reading the peer salt to build the decryptor (client half only; the
    /// acceptor starts past this with the decryptor already keyed).
    Salt,
    /// Reading a sealed 2-byte length record.
    Length,
    /// Reading a sealed payload record of `payload_len + tag_len` bytes.
    Payload(usize),
}

/// The read (decrypt) half state: coalesces ciphertext reads into `raw_in`,
/// opens AEAD records in place, and delivers the plaintext while releasing
/// buffer storage whenever a burst drains.
struct DecryptState {
    method: CipherKind,
    /// Master key, used only to build the decryptor when the salt arrives
    /// (client half); cleared once `decryptor` is set.
    key: Vec<u8>,
    tag_len: usize,
    decryptor: Option<Cipher>,
    stage: ReadStage,
    /// Unopened wire bytes coalesced from the transport.
    raw_in: BytesMut,
    /// Decrypted plaintext remainder when the caller's read buffer was smaller
    /// than the opened chunk.
    plaintext: BytesMut,
    eof: bool,
}

impl DecryptState {
    fn needed_bytes(&self) -> usize {
        match self.stage {
            ReadStage::Salt => self.method.salt_len(),
            ReadStage::Length => 2 + self.tag_len,
            ReadStage::Payload(payload_len) => payload_len + self.tag_len,
        }
    }

    fn release_if_drained(&mut self) {
        if self.raw_in.is_empty() {
            self.raw_in = BytesMut::new();
        }
        if self.plaintext.is_empty() {
            self.plaintext = BytesMut::new();
        }
    }

    fn poll_read<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        transport: &mut R,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.plaintext.is_empty() {
                let take = self.plaintext.len().min(buf.remaining());
                buf.put_slice(&self.plaintext.split_to(take));
                self.release_if_drained();
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }

            let need = self.needed_bytes();
            while self.raw_in.len() < need {
                let mut pooled = crate::buffer_pool::acquire_io_read_buffer();
                let mut rb = ReadBuf::new(&mut pooled);
                match Pin::new(&mut *transport).poll_read(cx, &mut rb) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                }
                let filled = rb.filled();
                if filled.is_empty() {
                    if self.raw_in.is_empty()
                        && matches!(self.stage, ReadStage::Salt | ReadStage::Length)
                    {
                        self.eof = true;
                        self.release_if_drained();
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Shadowsocks stream closed mid-record",
                    )));
                }
                self.raw_in.extend_from_slice(filled);
            }

            match self.stage {
                ReadStage::Salt => {
                    let salt_len = self.method.salt_len();
                    self.decryptor = Some(Cipher::new(
                        self.method,
                        &self.key,
                        &self.raw_in[..salt_len],
                    ));
                    self.key = Vec::new();
                    self.raw_in.advance(salt_len);
                    self.stage = ReadStage::Length;
                }
                ReadStage::Length => {
                    let len_record_bytes = 2 + self.tag_len;
                    let decryptor = self
                        .decryptor
                        .as_mut()
                        .expect("decryptor keyed before length record");
                    if !decryptor.decrypt_packet(&mut self.raw_in[..len_record_bytes]) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Shadowsocks chunk length auth failed",
                        )));
                    }
                    let payload_len = u16::from_be_bytes([self.raw_in[0], self.raw_in[1]]) as usize;
                    self.raw_in.advance(len_record_bytes);
                    if payload_len == 0 || payload_len > SHADOWSOCKS_MAX_TCP_CHUNK {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Shadowsocks chunk length out of range",
                        )));
                    }
                    self.stage = ReadStage::Payload(payload_len);
                }
                ReadStage::Payload(payload_len) => {
                    let mut record = self.raw_in.split_to(payload_len + self.tag_len);
                    let decryptor = self
                        .decryptor
                        .as_mut()
                        .expect("decryptor keyed before payload record");
                    if !decryptor.decrypt_packet(&mut record) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Shadowsocks chunk payload auth failed",
                        )));
                    }
                    record.truncate(payload_len);
                    self.stage = ReadStage::Length;
                    let direct = record.len().min(buf.remaining());
                    buf.put_slice(&record[..direct]);
                    if direct < record.len() {
                        record.advance(direct);
                        self.plaintext = record;
                    }
                    self.release_if_drained();
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

/// A Shadowsocks AEAD session as a plaintext duplex stream: reads decrypt the
/// peer's chunks, writes seal into chunks, and the relay stage
/// (`copy_bidirectional`) drives it exactly like a bare socket. Both halves
/// build one after their handshake — the connector after writing its request,
/// the acceptor after authenticating it — so the frame logic lives here once.
pub(crate) struct ShadowsocksStream<S> {
    transport: S,
    encrypt: EncryptState,
    decrypt: DecryptState,
}

impl<S> ShadowsocksStream<S> {
    /// The client half's stream, whose first write is its request; the read
    /// half learns the server salt on the first downlink read.
    fn client(transport: S, method: CipherKind, key: &[u8]) -> Self {
        let tag_len = method.tag_len();
        Self {
            transport,
            encrypt: EncryptState::new(method, key),
            decrypt: DecryptState {
                method,
                key: key.to_vec(),
                tag_len,
                decryptor: None,
                stage: ReadStage::Salt,
                raw_in: BytesMut::new(),
                plaintext: BytesMut::new(),
                eof: false,
            },
        }
    }

    /// The server half's stream: the acceptor already read the client salt and
    /// the request's first chunk, so `decryptor` is keyed and advanced and
    /// `leftover` is the relay bytes that trailed the request address. Its
    /// own salt, under the user's `key`, leaves with its first write.
    pub(crate) fn server(
        transport: S,
        method: CipherKind,
        key: &[u8],
        decryptor: Cipher,
        leftover: Vec<u8>,
    ) -> Self {
        let tag_len = method.tag_len();
        let plaintext = if leftover.is_empty() {
            BytesMut::new()
        } else {
            BytesMut::from(&leftover[..])
        };
        Self {
            transport,
            encrypt: EncryptState::new(method, key),
            decrypt: DecryptState {
                method,
                key: Vec::new(),
                tag_len,
                decryptor: Some(decryptor),
                stage: ReadStage::Length,
                raw_in: BytesMut::new(),
                plaintext,
                eof: false,
            },
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ShadowsocksStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.decrypt.poll_read(&mut this.transport, cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ShadowsocksStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.encrypt
            .poll_write(&mut this.transport, cx, &[IoSlice::new(buf)])
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.encrypt.poll_write(&mut this.transport, cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.encrypt.unwritten.poll_flush(&mut this.transport, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.encrypt
            .unwritten
            .poll_shutdown(&mut this.transport, cx)
    }
}

/// Bench-only handles over the Shadowsocks AEAD codec (`--features
/// bench-internals`). The `outbound_hot_paths` criterion bench measures the
/// production crypto sequences without sockets: the connector's per-datagram
/// UDP seal/open — whose per-salt subkey derivation + cipher setup is the
/// protocol-mandated floor — and the established stream's per-chunk seal/open.
#[cfg(feature = "bench-internals")]
pub mod bench {
    use std::io::IoSlice;

    use shadowsocks_crypto::{v1::Cipher, CipherKind};

    use super::{
        open_udp_packet, parse_cipher, random_salt, seal_batch, seal_udp_packet, shadowsocks_key,
    };
    use crate::target::ConnectTarget;

    /// Plaintext cap on one AEAD TCP chunk, re-exposed so the bench can seal
    /// full-size relay chunks.
    pub const SHADOWSOCKS_MAX_TCP_CHUNK: usize = super::SHADOWSOCKS_MAX_TCP_CHUNK;

    /// The connector's per-node UDP crypto state: the cipher method and the
    /// master key it derives once at profile compile time. Each datagram is
    /// independently keyed on the wire (`salt || AEAD(...)`), so seal and
    /// open iterate freely with no shared state between iterations.
    pub struct BenchShadowsocksUdpCodec {
        method: CipherKind,
        key: Vec<u8>,
        target: ConnectTarget,
    }

    impl BenchShadowsocksUdpCodec {
        pub fn new(cipher: &str, password: &str) -> Self {
            let method = parse_cipher(cipher).expect("bench cipher parses");
            let key = shadowsocks_key(method, password);
            Self {
                method,
                key,
                target: ConnectTarget {
                    host: "203.0.113.9".into(),
                    port: 4_500,
                },
            }
        }

        /// Master-key derivation alone (EVP_BytesToKey): once per profile in
        /// production, benched to bound what deriving it per datagram would
        /// cost (the decision-2 hypothesis this bench falsified).
        pub fn master_key(&self, password: &str) -> Vec<u8> {
            shadowsocks_key(self.method, password)
        }

        /// The uplink per-datagram seal ([`seal_udp_packet`]): fresh salt,
        /// per-salt subkey derivation + cipher setup, in-place AEAD seal.
        pub fn seal(&self, payload: &[u8]) -> Vec<u8> {
            seal_udp_packet(self.method, &self.key, &self.target, payload)
                .expect("bench seal succeeds")
        }

        /// The downlink per-datagram open ([`open_udp_packet`]): salt split,
        /// per-salt subkey derivation + cipher setup, in-place AEAD open,
        /// SOCKS address parse. Returns the payload the relay would forward.
        pub fn open(&self, packet: &[u8]) -> Vec<u8> {
            let (_origin, payload) =
                open_udp_packet(self.method, &self.key, packet).expect("bench open succeeds");
            payload
        }
    }

    /// One direction of an established Shadowsocks TCP session, both ends in
    /// one handle: the encryptor seals relay chunks exactly as
    /// `ShadowsocksStream`'s write half does, and the paired decryptor opens
    /// them as the peer's read half does, the two advancing in nonce
    /// lockstep. Seal-only advances just the encryptor, so a measurement
    /// mixes seal-only and roundtrip on separate instances.
    pub struct BenchShadowsocksStreamCodec {
        tag_len: usize,
        encryptor: Cipher,
        decryptor: Cipher,
        /// Reused like the stream's pooled write buffer: not reallocated
        /// per chunk.
        sealed: Vec<u8>,
    }

    impl BenchShadowsocksStreamCodec {
        pub fn new(cipher: &str, password: &str) -> Self {
            let method = parse_cipher(cipher).expect("bench cipher parses");
            let key = shadowsocks_key(method, password);
            let salt = random_salt(method);
            Self {
                tag_len: method.tag_len(),
                encryptor: Cipher::new(method, &key, &salt),
                decryptor: Cipher::new(method, &key, &salt),
                sealed: Vec::new(),
            }
        }

        /// Seals one relay chunk (sealed length record + sealed payload
        /// record, [`seal_batch`]) into the reused buffer, returning the
        /// ciphertext length. Advances the encryptor two nonces, like one
        /// `poll_write` of the stream.
        pub fn seal_chunk(&mut self, payload: &[u8]) -> usize {
            self.sealed
                .resize(2 + self.tag_len + payload.len() + self.tag_len, 0);
            seal_batch(
                &mut self.encryptor,
                self.tag_len,
                &[IoSlice::new(payload)],
                payload.len(),
                &mut self.sealed,
            )
        }

        /// One steady-state chunk roundtrip: seal, then open both records
        /// the way the peer's `DecryptState` does (fresh per-record scratch,
        /// in-place decrypt). Returns the recovered plaintext length.
        pub fn roundtrip_chunk(&mut self, payload: &[u8]) -> usize {
            self.seal_chunk(payload);
            let record_split = 2 + self.tag_len;
            let mut length_record = self.sealed[..record_split].to_vec();
            assert!(
                self.decryptor.decrypt_packet(&mut length_record),
                "bench length record opens"
            );
            let payload_len = u16::from_be_bytes([length_record[0], length_record[1]]) as usize;
            let mut payload_record = self.sealed[record_split..].to_vec();
            assert!(
                self.decryptor.decrypt_packet(&mut payload_record),
                "bench payload record opens"
            );
            payload_record.truncate(payload_len);
            payload_record.len()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn method() -> CipherKind {
        parse_cipher("aes-256-gcm").expect("known cipher")
    }

    #[test]
    fn udp_packet_seals_and_opens_byte_exact() {
        let method = method();
        let key = shadowsocks_key(method, "pre-shared");
        let target = ConnectTarget {
            host: "example.com".into(),
            port: 443,
        };
        let payload = b"udp-body-that-round-trips";

        let packet = seal_udp_packet(method, &key, &target, payload).expect("seal");
        let (opened_target, opened_payload) = open_udp_packet(method, &key, &packet).expect("open");

        assert_eq!(opened_target, target);
        assert_eq!(opened_payload, payload);
    }

    #[test]
    fn udp_packet_open_rejects_a_wrong_key() {
        let method = method();
        let target = ConnectTarget {
            host: "10.0.0.1".into(),
            port: 53,
        };
        let sealed = seal_udp_packet(method, &shadowsocks_key(method, "right"), &target, b"q")
            .expect("seal");

        assert!(open_udp_packet(method, &shadowsocks_key(method, "wrong"), &sealed).is_err());
    }

    /// A vectored write batches up to 64 KiB across the slices it is given,
    /// slicing into `<= 0x3fff` AEAD chunks on the wire in a single write.
    #[tokio::test]
    async fn vectored_writes_seal_whole_chunks_across_slices() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let method = method();
        let key = shadowsocks_key(method, "pre-shared");
        let (client, mut server) = tokio::io::duplex(1 << 20);
        let mut stream = connect_client_stream(client, method, &key, b"header")
            .await
            .expect("client handshake");
        assert!(stream.is_write_vectored());
        let parts = [vec![1_u8; 10_000], vec![2_u8; 10_000], vec![3_u8; 5]];
        let written = parts.concat();
        let slices = parts
            .iter()
            .map(|part| IoSlice::new(part))
            .collect::<Vec<_>>();
        let first = stream
            .write_vectored(&slices)
            .await
            .expect("vectored write");
        assert_eq!(
            first,
            written.len(),
            "all 20_005 bytes coalesce across two <= 0x3fff chunks in one write"
        );
        stream.flush().await.expect("flush");
        drop(stream);

        let mut wire = Vec::new();
        server.read_to_end(&mut wire).await.expect("read the wire");
        let (salt, mut frames) = wire.split_at(method.salt_len());
        let mut decryptor = Cipher::new(method, &key, salt);
        let tag = method.tag_len();
        let mut opened = Vec::new();
        let mut frame_lengths = Vec::new();
        while !frames.is_empty() {
            let mut length = frames[..2 + tag].to_vec();
            assert!(decryptor.decrypt_packet(&mut length), "length record opens");
            let len = usize::from(u16::from_be_bytes([length[0], length[1]]));
            assert!(len <= SHADOWSOCKS_MAX_TCP_CHUNK);
            frame_lengths.push(len);
            let mut payload = frames[2 + tag..2 + tag + len + tag].to_vec();
            assert!(
                decryptor.decrypt_packet(&mut payload),
                "payload record opens"
            );
            opened.extend_from_slice(&payload[..len]);
            frames = &frames[2 + tag + len + tag..];
        }
        assert_eq!(
            frame_lengths,
            [
                6,
                SHADOWSOCKS_MAX_TCP_CHUNK,
                written.len() - SHADOWSOCKS_MAX_TCP_CHUNK
            ]
        );
        assert_eq!(&opened[..6], b"header");
        assert_eq!(&opened[6..], &written[..]);
    }

    #[tokio::test]
    async fn single_64k_write_coalesces_into_one_transport_write() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};
        use tokio::io::AsyncWriteExt;

        struct CountingWriter {
            writes: Arc<AtomicUsize>,
            wire: Arc<Mutex<Vec<u8>>>,
        }

        impl AsyncRead for CountingWriter {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }

        impl AsyncWrite for CountingWriter {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.writes.fetch_add(1, Ordering::Relaxed);
                self.wire.lock().expect("wire mutex").extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let method = method();
        let key = shadowsocks_key(method, "pre-shared");
        let writes = Arc::new(AtomicUsize::new(0));
        let wire = Arc::new(Mutex::new(Vec::new()));
        let mut stream = connect_client_stream(
            CountingWriter {
                writes: Arc::clone(&writes),
                wire: Arc::clone(&wire),
            },
            method,
            &key,
            b"hdr",
        )
        .await
        .expect("handshake");

        writes.store(0, Ordering::Relaxed);
        let payload: Vec<u8> = (0..SHADOWSOCKS_MAX_WRITE_BATCH)
            .map(|i| (i * 31) as u8)
            .collect();
        let accepted = stream.write(&payload).await.expect("64k write");
        assert_eq!(accepted, SHADOWSOCKS_MAX_WRITE_BATCH);
        assert_eq!(
            writes.load(Ordering::Relaxed),
            1,
            "64 KiB batch must flush in one underlying poll_write rather than 5 separate writes"
        );

        let wire = wire.lock().expect("wire mutex").clone();
        let (salt, mut frames) = wire.split_at(method.salt_len());
        let mut decryptor = Cipher::new(method, &key, salt);
        let tag = method.tag_len();
        let mut opened = Vec::new();
        while !frames.is_empty() {
            let mut length = frames[..2 + tag].to_vec();
            assert!(decryptor.decrypt_packet(&mut length));
            let len = usize::from(u16::from_be_bytes([length[0], length[1]]));
            assert!(len > 0 && len <= SHADOWSOCKS_MAX_TCP_CHUNK);
            let mut record = frames[2 + tag..2 + tag + len + tag].to_vec();
            assert!(decryptor.decrypt_packet(&mut record));
            opened.extend_from_slice(&record[..len]);
            frames = &frames[2 + tag + len + tag..];
        }
        assert_eq!(&opened[..3], b"hdr");
        assert_eq!(&opened[3..], &payload[..]);
    }

    /// A record the reader has taken is storage nothing reuses, so it goes
    /// with the record rather than waiting out the connection's idle hours.
    #[tokio::test]
    async fn a_delivered_record_leaves_no_storage_behind() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let method = method();
        let key = shadowsocks_key(method, "pre-shared");
        let (client, mut server) = tokio::io::duplex(1 << 20);
        let mut stream = connect_client_stream(client, method, &key, b"header")
            .await
            .expect("client handshake");

        // The downlink's salt, then one whole chunk sealed under it.
        let salt = random_salt(method);
        let mut cipher = Cipher::new(method, &key, &salt);
        let payload = vec![7_u8; SHADOWSOCKS_MAX_TCP_CHUNK];
        let mut wire = salt;
        let sealed = wire.len();
        wire.resize(sealed + 2 + payload.len() + 2 * method.tag_len(), 0);
        seal_batch(
            &mut cipher,
            method.tag_len(),
            &[IoSlice::new(&payload)],
            payload.len(),
            &mut wire[sealed..],
        );
        server.write_all(&wire).await.expect("write the downlink");

        let mut taken = vec![0_u8; payload.len()];
        stream.read_exact(&mut taken).await.expect("read the chunk");

        assert_eq!(taken, payload);
        assert_eq!(
            stream.decrypt.plaintext.capacity(),
            0,
            "the record's storage went with the record"
        );
    }

    #[test]
    fn try_open_length_authenticates_only_the_matching_key() {
        let method = method();
        let right = shadowsocks_key(method, "right");
        let wrong = shadowsocks_key(method, "wrong");
        let salt = random_salt(method);
        // Seal a length record for a 7-byte payload under the right key.
        let mut encryptor = Cipher::new(method, &right, &salt);
        let mut length_record = vec![0_u8; 2 + method.tag_len()];
        length_record[..2].copy_from_slice(&7_u16.to_be_bytes());
        encryptor.encrypt_packet(&mut length_record);

        assert!(try_open_length(method, &wrong, &salt, &length_record).is_none());
        let (_cipher, payload_len) =
            try_open_length(method, &right, &salt, &length_record).expect("right key opens");
        assert_eq!(payload_len, 7);
    }
    /// What a full transport leaves of a batch is kept, goes out in order
    /// once there is room, and is then not kept: a stream held back once --
    /// any bulk transfer -- kept up to a frame's worth for the rest of its
    /// life.
    #[tokio::test]
    async fn what_a_transport_left_and_then_took_is_not_kept() {
        use tokio::io::AsyncReadExt;

        let (mut near, mut far) = tokio::io::duplex(1024);
        let sealed: Vec<u8> = (0..10_000).map(|index| (index % 251) as u8).collect();
        let mut unwritten = Unwritten::default();
        std::future::poll_fn(|cx| Poll::Ready(unwritten.write_or_keep(&mut near, cx, &sealed)))
            .await
            .unwrap();
        assert_eq!(unwritten.bytes.len(), sealed.len() - 1024);

        let read = tokio::spawn(async move {
            let mut read = vec![0_u8; 10_000];
            far.read_exact(&mut read).await.unwrap();
            read
        });
        std::future::poll_fn(|cx| unwritten.poll_write_out(&mut near, cx))
            .await
            .unwrap();
        assert_eq!(read.await.unwrap(), sealed);
        assert_eq!(unwritten.bytes.capacity(), 0);
    }

    /// The salt leaves with the request it keys. Written on its own it was
    /// the stream's first packet, 32 bytes with this cipher, and no other
    /// protocol's stream begins with so much and no more. A request of more
    /// than one batch fills the first to the last byte of its buffer.
    #[tokio::test]
    async fn the_salt_leaves_with_the_request_it_keys() {
        let method = method();
        let key = shadowsocks_key(method, "pre-shared");
        let tag = method.tag_len();
        let chunk = 2 + 2 * tag;
        for (request, written) in [
            (14, vec![method.salt_len() + 14 + chunk]),
            (
                70_000,
                vec![
                    SHADOWSOCKS_MAX_SEALED_BATCH,
                    70_000 - SHADOWSOCKS_MAX_WRITE_BATCH + chunk,
                ],
            ),
        ] {
            let (near, _far) = tokio::io::duplex(1 << 20);
            let (transport, writes) = crate::test_support::Recording::new(near);
            let _stream = connect_client_stream(transport, method, &key, &vec![7_u8; request])
                .await
                .expect("the handshake completes");
            let writes: Vec<usize> = writes
                .lock()
                .expect("writes")
                .iter()
                .map(Vec::len)
                .collect();
            assert_eq!(writes, written, "a request of {request} bytes");
        }
    }

    /// A carrier that buffers its writes until flushed, as a TLS or QUIC hop
    /// does; the bytes a `write_all` gave it are not on the wire yet.
    #[derive(Default)]
    struct Wire {
        wire: Vec<u8>,
        held: Vec<u8>,
    }

    struct Buffering(std::sync::Arc<std::sync::Mutex<Wire>>);

    impl tokio::io::AsyncWrite for Buffering {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buffer: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.0.lock().expect("wire").held.extend_from_slice(buffer);
            std::task::Poll::Ready(Ok(buffer.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let mut state = self.0.lock().expect("wire");
            let held = std::mem::take(&mut state.held);
            state.wire.extend_from_slice(&held);
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl tokio::io::AsyncRead for Buffering {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    /// The request reaches the node before anything waits for its answer: a
    /// carrier that buffers would otherwise hold the tail of the handshake
    /// while the node, and then the first-byte budget, waited.
    #[tokio::test]
    async fn the_client_handshake_reaches_a_buffering_carrier_s_wire() {
        let method = method();
        let key = shadowsocks_key(method, "pre-shared");
        let wire = std::sync::Arc::new(std::sync::Mutex::new(Wire::default()));
        let _stream = connect_client_stream(
            Buffering(std::sync::Arc::clone(&wire)),
            method,
            &key,
            b"request header",
        )
        .await
        .expect("the handshake completes");
        let state = wire.lock().expect("wire");
        assert!(
            state.held.is_empty(),
            "nothing of the handshake is still held"
        );
        assert!(
            state.wire.len() > b"request header".len(),
            "the salt and the sealed request are on the wire"
        );
    }
}
