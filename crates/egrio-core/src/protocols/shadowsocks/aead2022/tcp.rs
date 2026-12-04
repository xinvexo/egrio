//! Pure-Rust SIP022/SIP023 TCP stream handshake and chunked AEAD duplex.
//!
//! Key protocol invariants:
//! - Empty initial payload (`early_data.is_empty()`) ALWAYS samples `padding_len`
//!   uniformly from `1..=900` zero bytes (never `0`, satisfying SIP022 §3.1.2).
//! - Both server request-header reads and client response-header reads assemble
//!   full records across arbitrary TCP segment boundaries while preserving
//!   SIP022 §3.1.4 anti-probing hold-until-peer-FIN semantics on the server.
//! - Client verifies `type == 1`, `abs_diff(now, ts) <= 30`, and constant-time
//!   equality between the response header's `request_salt` and the sent salt.
//! - Steady-state reads coalesce through [`crate::buffer_pool::acquire_io_read_buffer`]
//!   (64 KiB) and steady-state writes batch up to 64 KiB in place inside
//!   [`SHADOWSOCKS_WRITE_BUFFERS`], holding zero idle buffers per connection.

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{ready, Context, Poll};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use bytes::{Buf, Bytes, BytesMut};
use shadowsocks_crypto::{utils::random_iv_or_salt, v2::tcp::TcpCipher, CipherKind};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::udp_wire::{
    encrypt_aes_block, new_aes_enc, now_unix_secs, CLIENT_SOCKET_TYPE, MAX_PADDING_LEN,
    MAX_TIMESTAMP_DIFF_SECS, SERVER_SOCKET_TYPE,
};
use super::Config;
use crate::attribution::ClientOwner;
use crate::inbound::acceptor::{AcceptedStream, BoxedInboundStream, InboundReplyPlan};
use crate::outbound::BoxedOutboundStream;
use crate::protocols::shadowsocks::acceptor::{SaltFilter, ShadowsocksUserTable};
use crate::protocols::shadowsocks::codec::{
    Unwritten, SHADOWSOCKS_MAX_WRITE_BATCH, SHADOWSOCKS_WRITE_BUFFERS,
};
use crate::protocols::shadowsocks::discard_until_closed;
use crate::target::{parse_socks_address, ConnectTarget};

const MAX_SIP022_CHUNK: usize = 0xFFFF;
const SPLIT_BATCH_CHUNK: usize = 32 * 1024;
const CLIENT_FIXED_HDR_LEN: usize = 1 + 8 + 2;
const MIN_CLIENT_VAR_HDR_LEN: usize = 1 + 4 + 2 + 2;
const EIH_SUBKEY_CONTEXT: &str = "shadowsocks 2022 identity subkey";

fn append_tcp_eih_chain(
    method: CipherKind,
    request_salt: &[u8],
    identity_keys: &[Bytes],
    user_key: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if identity_keys.is_empty() {
        return Ok(());
    }
    let key_len = method.key_len();
    let mut sub_key: Option<[u8; blake3::OUT_LEN]> = None;
    for ipsk in identity_keys {
        if let Some(prev_sub) = &sub_key {
            write_one_eih(method, &prev_sub[..key_len], ipsk, out)?;
        }
        let mut hasher = blake3::Hasher::new_derive_key(EIH_SUBKEY_CONTEXT);
        hasher.update(ipsk);
        hasher.update(request_salt);
        sub_key = Some(*hasher.finalize().as_bytes());
    }
    if let Some(last_sub) = &sub_key {
        write_one_eih(method, &last_sub[..key_len], user_key, out)?;
    }
    Ok(())
}

fn write_one_eih(
    method: CipherKind,
    enc_sub_key: &[u8],
    next_psk: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let aes_enc = new_aes_enc(method, enc_sub_key)?;
    let hash = blake3::hash(next_psk);
    let mut block = [0_u8; 16];
    block.copy_from_slice(&hash.as_bytes()[..16]);
    encrypt_aes_block(&aes_enc, &mut block);
    out.extend_from_slice(&block);
    Ok(())
}

pub(in crate::protocols::shadowsocks) async fn connect<
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
>(
    mut transport: S,
    config: &Config,
    target: &ConnectTarget,
    early_data: &[u8],
) -> Result<BoxedOutboundStream, String> {
    let method = config.method();
    let salt_len = method.salt_len();
    let tag_len = method.tag_len();
    let socks_addr = target.socks_address()?;

    let mut request_salt = vec![0_u8; salt_len];
    random_iv_or_salt(&mut request_salt);

    let padding_len = if early_data.is_empty() {
        rand::random_range(1..=MAX_PADDING_LEN)
    } else {
        0
    };
    let var_prefix_len = socks_addr.len() + 2 + padding_len;
    let first_early_len = early_data
        .len()
        .min(MAX_SIP022_CHUNK.saturating_sub(var_prefix_len));
    let var_plain_len = var_prefix_len + first_early_len;

    let eih_bytes = config.identity_keys().len() * 16;
    let rest_early = &early_data[first_early_len..];
    let extra_chunks = rest_early.len().div_ceil(MAX_SIP022_CHUNK);
    let total_wire = salt_len
        + eih_bytes
        + (CLIENT_FIXED_HDR_LEN + tag_len)
        + (var_plain_len + tag_len)
        + rest_early.len()
        + extra_chunks * (2 + 2 * tag_len);

    let mut wire = Vec::with_capacity(total_wire);
    wire.extend_from_slice(&request_salt);
    append_tcp_eih_chain(
        method,
        &request_salt,
        config.identity_keys(),
        config.key(),
        &mut wire,
    )?;

    let mut encryptor = TcpCipher::new(method, config.key(), &request_salt);

    // Nonce 0: fixed-length request header `[type=0 (1B), unix_secs (8B), var_len (2B)]`.
    let fixed_start = wire.len();
    wire.push(CLIENT_SOCKET_TYPE);
    wire.extend_from_slice(&now_unix_secs().to_be_bytes());
    wire.extend_from_slice(&(var_plain_len as u16).to_be_bytes());
    wire.resize(fixed_start + CLIENT_FIXED_HDR_LEN + tag_len, 0);
    encryptor.encrypt_packet(&mut wire[fixed_start..]);

    // Nonce 1: variable-length request header `[socks_addr, padding_len, zero_padding, initial_payload]`.
    let var_start = wire.len();
    wire.extend_from_slice(&socks_addr);
    wire.extend_from_slice(&(padding_len as u16).to_be_bytes());
    if padding_len > 0 {
        wire.resize(wire.len() + padding_len, 0);
    }
    wire.extend_from_slice(&early_data[..first_early_len]);
    wire.resize(var_start + var_plain_len + tag_len, 0);
    encryptor.encrypt_packet(&mut wire[var_start..]);

    // Nonces 2+: overflow `early_data` chunks when `early_data` exceeded `u16::MAX - hdr`.
    for chunk in rest_early.chunks(MAX_SIP022_CHUNK) {
        let len_start = wire.len();
        wire.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        wire.resize(len_start + 2 + tag_len, 0);
        encryptor.encrypt_packet(&mut wire[len_start..]);

        let data_start = wire.len();
        wire.extend_from_slice(chunk);
        wire.resize(data_start + chunk.len() + tag_len, 0);
        encryptor.encrypt_packet(&mut wire[data_start..]);
    }

    transport
        .write_all(&wire)
        .await
        .map_err(|error| error.to_string())?;
    transport.flush().await.map_err(|error| error.to_string())?;

    Ok(Box::new(Aead2022Stream::client(
        transport,
        method,
        config.key().into(),
        request_salt.into_boxed_slice(),
        encryptor,
    )))
}

async fn read_exact_counting<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
    buf: &mut [u8],
) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = reader.read(&mut buf[filled..]).await?;
        if n == 0 {
            return Ok(filled);
        }
        filled += n;
    }
    Ok(filled)
}

pub(in crate::protocols::shadowsocks) async fn accept(
    mut transport: BoxedInboundStream,
    table: &ShadowsocksUserTable,
    salts: &SaltFilter,
    auth_failures: &AtomicU64,
) -> Result<AcceptedStream, String> {
    let method = table.method();
    let salt_len = method.salt_len();
    let tag_len = method.tag_len();
    let prefix_len = salt_len + CLIENT_FIXED_HDR_LEN + tag_len;
    let mut prefix = vec![0_u8; prefix_len];

    let read = match read_exact_counting(&mut transport, &mut prefix).await {
        Ok(n) => n,
        Err(error) => {
            discard_until_closed(&mut transport).await;
            return Err(error.to_string());
        }
    };
    if read < prefix_len {
        if read > 0 {
            auth_failures.fetch_add(1, Ordering::Relaxed);
        }
        discard_until_closed(&mut transport).await;
        return Err("Shadowsocks 2022 connection closed before fixed header completed".into());
    }

    let request_salt = &prefix[..salt_len];
    let Some((user, mut decryptor, fixed_plain)) = table.users.iter().find_map(|user| {
        let mut probe = prefix[salt_len..].to_vec();
        let mut cipher = TcpCipher::new(method, &user.key, request_salt);
        cipher
            .decrypt_packet(&mut probe)
            .then_some((user, cipher, probe))
    }) else {
        auth_failures.fetch_add(1, Ordering::Relaxed);
        discard_until_closed(&mut transport).await;
        return Err("shadowsocks 2022: no user key authenticated the request".into());
    };

    if fixed_plain[0] != CLIENT_SOCKET_TYPE {
        discard_until_closed(&mut transport).await;
        return Err("shadowsocks 2022: invalid client stream header type".into());
    }
    let timestamp = u64::from_be_bytes([
        fixed_plain[1],
        fixed_plain[2],
        fixed_plain[3],
        fixed_plain[4],
        fixed_plain[5],
        fixed_plain[6],
        fixed_plain[7],
        fixed_plain[8],
    ]);
    if now_unix_secs().abs_diff(timestamp) > MAX_TIMESTAMP_DIFF_SECS {
        discard_until_closed(&mut transport).await;
        return Err("shadowsocks 2022: request timestamp out of window".into());
    }
    let var_len = u16::from_be_bytes([fixed_plain[9], fixed_plain[10]]) as usize;
    if var_len < MIN_CLIENT_VAR_HDR_LEN {
        discard_until_closed(&mut transport).await;
        return Err("shadowsocks 2022: variable header length too short".into());
    }
    if salts.is_replay(request_salt) {
        discard_until_closed(&mut transport).await;
        return Err("shadowsocks 2022: replayed request salt".into());
    }

    let mut var_record = vec![0_u8; var_len + tag_len];
    if let Err(error) = transport.read_exact(&mut var_record).await {
        discard_until_closed(&mut transport).await;
        return Err(error.to_string());
    }
    if !decryptor.decrypt_packet(&mut var_record) {
        discard_until_closed(&mut transport).await;
        return Err("shadowsocks 2022: variable header authentication failed".into());
    }
    var_record.truncate(var_len);

    let (target, addr_len) = match parse_socks_address(&var_record) {
        Ok(parsed) => parsed,
        Err(error) => {
            discard_until_closed(&mut transport).await;
            return Err(error);
        }
    };
    if var_record.len() < addr_len + 2 {
        discard_until_closed(&mut transport).await;
        return Err("shadowsocks 2022: truncated padding length".into());
    }
    let padding_len = u16::from_be_bytes([var_record[addr_len], var_record[addr_len + 1]]) as usize;
    if padding_len > MAX_PADDING_LEN || addr_len + 2 + padding_len > var_record.len() {
        discard_until_closed(&mut transport).await;
        return Err("shadowsocks 2022: invalid request padding length".into());
    }
    let initial_payload = &var_record[addr_len + 2 + padding_len..];
    if padding_len == 0 && initial_payload.is_empty() {
        discard_until_closed(&mut transport).await;
        return Err("shadowsocks 2022: empty initial payload requires non-zero padding".into());
    }

    let stream = Aead2022Stream::server(
        transport,
        method,
        user.key.as_ref().into(),
        request_salt.into(),
        decryptor,
        initial_payload,
    );

    Ok(AcceptedStream {
        inbound: "shadowsocks",
        user: Some(user.name.clone()),
        process: ClientOwner::Known(None),
        target,
        io: Box::new(stream),
        replies: InboundReplyPlan::default(),
        reset: None,
    }
    .with_user_cancel(user.cancel.clone()))
}

enum EncryptMode {
    ServerHeader {
        key: Box<[u8]>,
        request_salt: Box<[u8]>,
    },
    Ready(TcpCipher),
}

struct EncryptState {
    method: CipherKind,
    tag_len: usize,
    mode: EncryptMode,
    unwritten: Unwritten,
}

impl EncryptState {
    fn copy_from_slices(
        bufs: &[IoSlice<'_>],
        slice_idx: &mut usize,
        slice_off: &mut usize,
        dst: &mut [u8],
    ) {
        let mut out = 0;
        while out < dst.len() {
            let slice = &bufs[*slice_idx][*slice_off..];
            if slice.is_empty() {
                *slice_idx += 1;
                *slice_off = 0;
                continue;
            }
            let n = slice.len().min(dst.len() - out);
            dst[out..out + n].copy_from_slice(&slice[..n]);
            out += n;
            if n == slice.len() {
                *slice_idx += 1;
                *slice_off = 0;
            } else {
                *slice_off += n;
            }
        }
    }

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

        let max_chunk = if take > MAX_SIP022_CHUNK {
            SPLIT_BATCH_CHUNK
        } else {
            MAX_SIP022_CHUNK
        };
        let mut scratch = SHADOWSOCKS_WRITE_BUFFERS.take();
        let mut out_pos = 0;
        let mut remaining = take;
        let mut slice_idx = 0;
        let mut slice_off = 0;

        if let EncryptMode::ServerHeader { key, request_salt } = &self.mode {
            let salt_len = self.method.salt_len();
            random_iv_or_salt(&mut scratch[..salt_len]);
            let mut cipher = TcpCipher::new(self.method, key, &scratch[..salt_len]);
            out_pos = salt_len;

            let first_len = remaining.min(max_chunk);
            let hdr_start = out_pos;
            scratch[out_pos] = SERVER_SOCKET_TYPE;
            out_pos += 1;
            scratch[out_pos..out_pos + 8].copy_from_slice(&now_unix_secs().to_be_bytes());
            out_pos += 8;
            scratch[out_pos..out_pos + salt_len].copy_from_slice(request_salt);
            out_pos += salt_len;
            scratch[out_pos..out_pos + 2].copy_from_slice(&(first_len as u16).to_be_bytes());
            out_pos += 2;
            let hdr_end = out_pos + self.tag_len;
            cipher.encrypt_packet(&mut scratch[hdr_start..hdr_end]);
            out_pos = hdr_end;

            let data_start = out_pos;
            Self::copy_from_slices(
                bufs,
                &mut slice_idx,
                &mut slice_off,
                &mut scratch[data_start..data_start + first_len],
            );
            let data_end = data_start + first_len + self.tag_len;
            cipher.encrypt_packet(&mut scratch[data_start..data_end]);
            out_pos = data_end;
            remaining -= first_len;

            self.mode = EncryptMode::Ready(cipher);
        }

        let EncryptMode::Ready(cipher) = &mut self.mode else {
            unreachable!("EncryptMode transitioned to Ready");
        };

        while remaining > 0 {
            let chunk_len = remaining.min(max_chunk);
            let len_start = out_pos;
            scratch[len_start..len_start + 2].copy_from_slice(&(chunk_len as u16).to_be_bytes());
            let len_end = len_start + 2 + self.tag_len;
            cipher.encrypt_packet(&mut scratch[len_start..len_end]);
            out_pos = len_end;

            let data_start = out_pos;
            Self::copy_from_slices(
                bufs,
                &mut slice_idx,
                &mut slice_off,
                &mut scratch[data_start..data_start + chunk_len],
            );
            let data_end = data_start + chunk_len + self.tag_len;
            cipher.encrypt_packet(&mut scratch[data_start..data_end]);
            out_pos = data_end;
            remaining -= chunk_len;
        }

        self.unwritten
            .write_or_keep(transport, cx, &scratch[..out_pos])?;
        Poll::Ready(Ok(take))
    }
}

enum ReadStage {
    ResponseHeader {
        key: Box<[u8]>,
        request_salt: Box<[u8]>,
    },
    Length,
    Payload {
        len: usize,
        allow_empty: bool,
    },
}

struct DecryptState {
    method: CipherKind,
    tag_len: usize,
    decryptor: Option<TcpCipher>,
    stage: ReadStage,
    raw_in: BytesMut,
    plaintext: BytesMut,
    eof: bool,
}

impl DecryptState {
    fn needed_bytes(&self) -> usize {
        match &self.stage {
            ReadStage::ResponseHeader { .. } => {
                let salt_len = self.method.salt_len();
                salt_len + (1 + 8 + salt_len + 2) + self.tag_len
            }
            ReadStage::Length => 2 + self.tag_len,
            ReadStage::Payload { len, .. } => *len + self.tag_len,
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
                        && matches!(
                            self.stage,
                            ReadStage::ResponseHeader { .. } | ReadStage::Length
                        )
                    {
                        self.eof = true;
                        self.release_if_drained();
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Shadowsocks 2022 stream closed mid-record",
                    )));
                }
                self.raw_in.extend_from_slice(filled);
            }

            match &self.stage {
                ReadStage::ResponseHeader { key, request_salt } => {
                    let salt_len = self.method.salt_len();
                    let fixed_plain_len = 1 + 8 + salt_len + 2;
                    let total_hdr = salt_len + fixed_plain_len + self.tag_len;

                    let mut cipher = TcpCipher::new(self.method, key, &self.raw_in[..salt_len]);
                    let fixed = &mut self.raw_in[salt_len..total_hdr];
                    if !cipher.decrypt_packet(fixed) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Shadowsocks 2022 response header auth failed",
                        )));
                    }
                    if fixed[0] != SERVER_SOCKET_TYPE {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Shadowsocks 2022 invalid response stream type",
                        )));
                    }
                    let ts = u64::from_be_bytes([
                        fixed[1], fixed[2], fixed[3], fixed[4], fixed[5], fixed[6], fixed[7],
                        fixed[8],
                    ]);
                    if now_unix_secs().abs_diff(ts) > MAX_TIMESTAMP_DIFF_SECS {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Shadowsocks 2022 response timestamp out of window",
                        )));
                    }
                    if verify_slices_are_equal(&fixed[9..9 + salt_len], request_salt).is_err() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Shadowsocks 2022 response request-salt mismatch",
                        )));
                    }
                    let first_len =
                        u16::from_be_bytes([fixed[9 + salt_len], fixed[10 + salt_len]]) as usize;

                    self.raw_in.advance(total_hdr);
                    self.decryptor = Some(cipher);
                    self.stage = ReadStage::Payload {
                        len: first_len,
                        allow_empty: true,
                    };
                }
                ReadStage::Length => {
                    let len_bytes = 2 + self.tag_len;
                    let decryptor = self
                        .decryptor
                        .as_mut()
                        .expect("decryptor keyed before length record");
                    if !decryptor.decrypt_packet(&mut self.raw_in[..len_bytes]) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Shadowsocks 2022 chunk length auth failed",
                        )));
                    }
                    let payload_len = u16::from_be_bytes([self.raw_in[0], self.raw_in[1]]) as usize;
                    self.raw_in.advance(len_bytes);
                    if payload_len == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Shadowsocks 2022 empty data chunk",
                        )));
                    }
                    self.stage = ReadStage::Payload {
                        len: payload_len,
                        allow_empty: false,
                    };
                }
                ReadStage::Payload { len, allow_empty } => {
                    let len = *len;
                    let allow_empty = *allow_empty;
                    let mut record = self.raw_in.split_to(len + self.tag_len);
                    let decryptor = self
                        .decryptor
                        .as_mut()
                        .expect("decryptor keyed before payload record");
                    if !decryptor.decrypt_packet(&mut record) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Shadowsocks 2022 chunk payload auth failed",
                        )));
                    }
                    record.truncate(len);
                    self.stage = ReadStage::Length;
                    if len == 0 && allow_empty {
                        self.release_if_drained();
                        continue;
                    }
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

struct Aead2022Stream<S> {
    transport: S,
    read: DecryptState,
    write: EncryptState,
}

impl<S> Aead2022Stream<S> {
    fn client(
        transport: S,
        method: CipherKind,
        key: Box<[u8]>,
        request_salt: Box<[u8]>,
        encryptor: TcpCipher,
    ) -> Self {
        let tag_len = method.tag_len();
        Self {
            transport,
            read: DecryptState {
                method,
                tag_len,
                decryptor: None,
                stage: ReadStage::ResponseHeader { key, request_salt },
                raw_in: BytesMut::new(),
                plaintext: BytesMut::new(),
                eof: false,
            },
            write: EncryptState {
                method,
                tag_len,
                mode: EncryptMode::Ready(encryptor),
                unwritten: Unwritten::default(),
            },
        }
    }

    fn server(
        transport: S,
        method: CipherKind,
        key: Box<[u8]>,
        request_salt: Box<[u8]>,
        decryptor: TcpCipher,
        initial_payload: &[u8],
    ) -> Self {
        let tag_len = method.tag_len();
        let plaintext = if initial_payload.is_empty() {
            BytesMut::new()
        } else {
            BytesMut::from(initial_payload)
        };
        Self {
            transport,
            read: DecryptState {
                method,
                tag_len,
                decryptor: Some(decryptor),
                stage: ReadStage::Length,
                raw_in: BytesMut::new(),
                plaintext,
                eof: false,
            },
            write: EncryptState {
                method,
                tag_len,
                mode: EncryptMode::ServerHeader { key, request_salt },
                unwritten: Unwritten::default(),
            },
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Aead2022Stream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Self {
            transport, read, ..
        } = &mut *self;
        read.poll_read(transport, cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Aead2022Stream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Self {
            transport, write, ..
        } = &mut *self;
        write.poll_write(transport, cx, &[IoSlice::new(buf)])
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let Self {
            transport, write, ..
        } = &mut *self;
        write.poll_write(transport, cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Self {
            transport, write, ..
        } = &mut *self;
        write.unwritten.poll_flush(transport, cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Self {
            transport, write, ..
        } = &mut *self;
        write.unwritten.poll_shutdown(transport, cx)
    }
}
