//! Minimal RFC 6455 WebSocket client transport over any stream carrier, and
//! the framed stream both ends of a WebSocket connection speak through
//! ([`WsStream`]; the server's upgrade is `inbound/carrier/ws.rs`).
//!
//! Used by stream protocols (Trojan, VLESS) when `network: ws` is configured.
//! Reuses `aws-lc-rs` (SHA-1 for `Sec-WebSocket-Accept`), `base64`, and the
//! HTTP header reader + `PrefixedStream` already in this crate, adding no
//! external WebSocket dependency.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll, Waker};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{digest, SHA1_FOR_LEGACY_USE_ONLY};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::outbound::{BoxedOutboundStream, OutboundError, OutboundResultExt, OutboundStage};
use crate::prefixed::PrefixedStream;
use crate::profile::WsTransportOptions;
use crate::protocols::http::read_http_header;

/// RFC 6455 §1.3 WebSocket handshake GUID.
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Default HTTP header carrying base64url early data when `max-early-data > 0`.
pub(crate) const DEFAULT_EARLY_DATA_HEADER: &str = "Sec-WebSocket-Protocol";

/// Maximum payload per outgoing WebSocket Binary frame (matches `relay::copy`
/// 64 KiB buffer so each relay write maps to one frame).
const MAX_FRAME_PAYLOAD: usize = 64 * 1024;

/// Maximum early data length accepted in an HTTP Upgrade header so the
/// request never exceeds typical HTTP server header limits.
pub(crate) const MAX_EARLY_DATA_CAP: usize = 8 * 1024;

const OPCODE_CONTINUATION: u8 = 0x00;
const OPCODE_TEXT: u8 = 0x01;
const OPCODE_BINARY: u8 = 0x02;
const OPCODE_CLOSE: u8 = 0x08;
const OPCODE_PING: u8 = 0x09;
const OPCODE_PONG: u8 = 0x0a;

/// Compiled WebSocket client settings for one proxy node.
#[derive(Debug, Clone)]
pub(crate) struct WsConfig {
    pub(crate) path: String,
    pub(crate) host: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) max_early_data: usize,
    pub(crate) early_data_header_name: String,
}

/// Extracts `ws-opts.headers.Host` (case-insensitive) when present, so the
/// carrier can use it as the fallback TLS SNI when `servername`/`sni` is unset.
pub(crate) fn ws_host_header(ws_opts: &WsTransportOptions) -> Option<String> {
    ws_opts.headers.iter().find_map(|(name, value)| {
        (name.eq_ignore_ascii_case("host") && !value.is_empty()).then(|| value.clone())
    })
}

impl WsConfig {
    pub(crate) fn from_options(
        server_host: &str,
        sni: Option<&str>,
        ws_opts: &WsTransportOptions,
    ) -> Result<Self, String> {
        let raw_path = ws_opts
            .path
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("/");
        if raw_path
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
        {
            return Err(format!(
                "invalid ws-opts.path {raw_path:?}: contains whitespace or control characters"
            ));
        }
        let normalized_path = if raw_path.starts_with('/') {
            raw_path.to_owned()
        } else {
            format!("/{raw_path}")
        };

        let explicit_ed = ws_opts.max_early_data;
        let (path, path_ed) = split_path_early_data(&normalized_path)?;
        let max_early_data = explicit_ed.or(path_ed).unwrap_or(0);
        if max_early_data > MAX_EARLY_DATA_CAP {
            return Err(format!(
                "ws-opts.max-early-data ({max_early_data}) exceeds {MAX_EARLY_DATA_CAP}"
            ));
        }

        let early_data_header_name = ws_opts
            .early_data_header_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_EARLY_DATA_HEADER)
            .to_owned();
        validate_header_name(&early_data_header_name, "ws-opts.early-data-header-name")?;

        let mut host_header = None;
        let mut headers = Vec::new();
        for (name, text) in &ws_opts.headers {
            validate_header_name(name, "ws-opts.headers")?;
            validate_header_value(text, name)?;
            if name.eq_ignore_ascii_case("host") {
                if !text.is_empty() {
                    host_header = Some(text.clone());
                }
            } else {
                headers.push((name.clone(), text.clone()));
            }
        }

        let host = host_header
            .or_else(|| sni.map(str::to_owned))
            .unwrap_or_else(|| server_host.to_owned());
        validate_header_value(&host, "Host")?;

        Ok(Self {
            path,
            host,
            headers,
            max_early_data,
            early_data_header_name,
        })
    }
}

/// Strips `?ed=<N>` / `&ed=<N>` from a WebSocket request path when present.
pub(crate) fn split_path_early_data(path: &str) -> Result<(String, Option<usize>), String> {
    let Some((base, query)) = path.split_once('?') else {
        return Ok((path.to_owned(), None));
    };
    let mut kept = Vec::new();
    let mut ed = None;
    for pair in query.split('&') {
        if let Some(raw) = pair.strip_prefix("ed=") {
            if !raw.is_empty() {
                let parsed = raw.parse::<usize>().map_err(|_| {
                    format!("invalid early-data query value in ws path: 'ed={raw}'")
                })?;
                ed = Some(parsed);
                continue;
            }
        }
        kept.push(pair);
    }
    if ed.is_none() {
        return Ok((path.to_owned(), None));
    }
    let clean = if kept.is_empty() {
        base.to_owned()
    } else {
        format!("{base}?{}", kept.join("&"))
    };
    Ok((clean, ed))
}

pub(crate) fn validate_header_name(name: &str, context: &str) -> Result<(), String> {
    if name.is_empty() || name.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b':') {
        return Err(format!("invalid HTTP header name {name:?} in {context}"));
    }
    Ok(())
}

pub(crate) fn validate_header_value(value: &str, name: &str) -> Result<(), String> {
    if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(format!(
            "invalid HTTP header value for {name:?}: contains CR, LF or NUL"
        ));
    }
    Ok(())
}

/// Performs the RFC 6455 HTTP/1.1 Upgrade handshake over `stream`, folding up
/// to `config.max_early_data` bytes of `initial_data` into the configured
/// early-data header and sending any remaining initial bytes as the first
/// masked Binary frame.
pub(crate) async fn connect_ws(
    mut stream: BoxedOutboundStream,
    config: &WsConfig,
    initial_data: &[u8],
    label: &'static str,
) -> Result<BoxedOutboundStream, OutboundError> {
    let key_bytes: [u8; 16] = rand::random();
    let key = STANDARD.encode(key_bytes);
    let expected_accept = expected_accept_key(&key);

    let early_split = if config.max_early_data > 0 && !initial_data.is_empty() {
        initial_data.len().min(config.max_early_data)
    } else {
        0
    };

    let mut request = String::with_capacity(256 + early_split * 2);
    request.push_str("GET ");
    request.push_str(&config.path);
    request.push_str(" HTTP/1.1\r\n");
    request.push_str("Host: ");
    request.push_str(&config.host);
    request.push_str("\r\n");
    request.push_str("Upgrade: websocket\r\n");
    request.push_str("Connection: Upgrade\r\n");
    request.push_str("Sec-WebSocket-Key: ");
    request.push_str(&key);
    request.push_str("\r\n");
    request.push_str("Sec-WebSocket-Version: 13\r\n");
    if early_split > 0 {
        request.push_str(&config.early_data_header_name);
        request.push_str(": ");
        request.push_str(&URL_SAFE_NO_PAD.encode(&initial_data[..early_split]));
        request.push_str("\r\n");
    }
    for (name, value) in &config.headers {
        if is_managed_header(name)
            || (early_split > 0 && name.eq_ignore_ascii_case(&config.early_data_header_name))
        {
            continue;
        }
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");

    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|error| {
            OutboundError::new(
                OutboundStage::HopConnect,
                format!("{label} WebSocket upgrade write failed: {error}"),
            )
        })?;
    stream.flush().await.map_err(|error| {
        OutboundError::new(
            OutboundStage::HopConnect,
            format!("{label} WebSocket upgrade flush failed: {error}"),
        )
    })?;

    let (response_header, leftover) = read_http_header(&mut stream).await.map_err(|error| {
        OutboundError::new(
            OutboundStage::HopConnect,
            format!("{label} WebSocket upgrade response failed: {error}"),
        )
    })?;
    verify_upgrade_response(&response_header, &expected_accept).map_err(|error| {
        OutboundError::new(
            OutboundStage::HopConnect,
            format!("{label} WebSocket upgrade rejected: {error}"),
        )
    })?;

    let inner: BoxedOutboundStream = if leftover.is_empty() {
        stream
    } else {
        Box::new(PrefixedStream::new(leftover, stream))
    };
    let mut ws = WsStream::client(inner);

    let remaining = &initial_data[early_split..];
    if !remaining.is_empty() {
        ws.write_all(remaining)
            .await
            .at(OutboundStage::HopConnect)?;
        ws.flush().await.at(OutboundStage::HopConnect)?;
    }

    Ok(Box::new(ws))
}

fn is_managed_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("upgrade")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("sec-websocket-key")
        || name.eq_ignore_ascii_case("sec-websocket-version")
}

pub(crate) fn expected_accept_key(key: &str) -> String {
    let mut material = Vec::with_capacity(key.len() + WS_GUID.len());
    material.extend_from_slice(key.as_bytes());
    material.extend_from_slice(WS_GUID.as_bytes());
    let sha1 = digest(&SHA1_FOR_LEGACY_USE_ONLY, &material);
    STANDARD.encode(sha1.as_ref())
}

fn verify_upgrade_response(header: &str, expected_accept: &str) -> Result<(), String> {
    let mut lines = header.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    let status = parts.next().unwrap_or_default();
    if !version.eq_ignore_ascii_case("HTTP/1.1") || status != "101" {
        return Err(format!("expected HTTP/1.1 101, got '{status_line}'"));
    }

    let mut has_upgrade = false;
    let mut has_connection = false;
    let mut accept: Option<&str> = None;

    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("upgrade") {
            has_upgrade |= value.eq_ignore_ascii_case("websocket");
        } else if name.eq_ignore_ascii_case("connection") {
            has_connection |= value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"));
        } else if name.eq_ignore_ascii_case("sec-websocket-accept") {
            accept = Some(value);
        }
    }

    if !has_upgrade {
        return Err("missing 'Upgrade: websocket' header".into());
    }
    if !has_connection {
        return Err("missing 'Connection: Upgrade' header".into());
    }
    let Some(accept) = accept else {
        return Err("missing 'Sec-WebSocket-Accept' header".into());
    };
    if verify_slices_are_equal(accept.as_bytes(), expected_accept.as_bytes()).is_err() {
        return Err("Sec-WebSocket-Accept mismatch".into());
    }
    Ok(())
}

/// Pings left unanswered while the transport takes nothing; the oldest gives
/// way to a newer one.
const MAX_PENDING_PONGS: usize = 8;
/// What `write_buf` may keep allocated once it has been written out.
const IDLE_WRITE_BUF_CAP: usize = 8 * 1024;
/// The longest frame header: two bytes, a 64-bit length and a masking key.
const MAX_HEADER: usize = 14;

/// An RFC 6455 framed byte stream over `S`, for either end of a connection:
/// what is written goes out in Binary frames, and what is read is the payload
/// of the peer's data frames. A `Ping` is answered, by no task of its own.
pub(crate) struct WsStream<S> {
    inner: S,
    /// Which end this is. A client masks the frames it sends and takes
    /// unmasked ones, a server the reverse (RFC 6455 §5.1).
    client: bool,
    read_state: ReadState,
    /// Whole frames that `inner` has not taken; allocated while it holds any,
    /// or no more than `IDLE_WRITE_BUF_CAP`.
    write_buf: BytesMut,
    /// The payloads of Pings that have not been answered.
    pending_pongs: VecDeque<Vec<u8>>,
    /// A Pong has gone into `write_buf` and `inner` has not been flushed
    /// since: reads keep at it until it has left.
    pong_unflushed: bool,
    /// The task a write keeps waiting for `inner`, for the read that takes
    /// its place there (see `poll_send_pongs`).
    write_waiter: Option<Waker>,
    /// A server's Close frame has been queued.
    close_sent: bool,
}

enum ReadState {
    /// The frame header: two bytes, then the extended length and the masking
    /// key they call for.
    Header {
        buf: [u8; MAX_HEADER],
        have: usize,
        need: usize,
    },
    /// The payload of a Binary, Text or Continuation frame, passed on as it
    /// arrives.
    Payload {
        remaining: u64,
        mask: [u8; 4],
        mask_offset: usize,
    },
    /// The payload of a control frame, at most 125 bytes (RFC 6455 §5.5).
    Control {
        opcode: u8,
        mask: [u8; 4],
        payload: Vec<u8>,
        have: usize,
    },
    /// The peer closed: a Close frame, or the transport's end between frames.
    Eof,
}

impl ReadState {
    /// Before a frame. The first read asks for the shortest header the peer
    /// can send: a client's frames carry a masking key behind their two bytes.
    fn header(client: bool) -> Self {
        Self::Header {
            buf: [0; MAX_HEADER],
            have: 0,
            need: if client { 2 } else { 6 },
        }
    }
}

impl<S> WsStream<S> {
    /// The client's end of a connection that has been upgraded.
    pub(crate) fn client(inner: S) -> Self {
        Self::new(inner, true)
    }

    /// The server's end of a connection that has been upgraded.
    #[cfg(any(test, feature = "server"))]
    pub(crate) fn server(inner: S) -> Self {
        Self::new(inner, false)
    }

    fn new(inner: S, client: bool) -> Self {
        Self {
            inner,
            client,
            read_state: ReadState::header(client),
            write_buf: BytesMut::new(),
            pending_pongs: VecDeque::new(),
            pong_unflushed: false,
            write_waiter: None,
            close_sent: false,
        }
    }
}

/// Appends one unfragmented frame of `opcode` to `out`: the first `total_len`
/// bytes of `slices`, masked when this end is a client.
fn encode_frame(
    out: &mut BytesMut,
    client: bool,
    opcode: u8,
    slices: &[io::IoSlice<'_>],
    total_len: usize,
) {
    let mask: Option<[u8; 4]> = client.then(rand::random);
    let mask_bit = if client { 0x80 } else { 0x00 };
    let length_len = if total_len < 126 {
        1
    } else if total_len <= u16::MAX as usize {
        3
    } else {
        9
    };
    out.reserve(1 + length_len + if client { 4 } else { 0 } + total_len);
    out.extend_from_slice(&[0x80 | (opcode & 0x0f)]);
    if total_len < 126 {
        out.extend_from_slice(&[mask_bit | total_len as u8]);
    } else if total_len <= u16::MAX as usize {
        out.extend_from_slice(&[mask_bit | 126]);
        out.extend_from_slice(&(total_len as u16).to_be_bytes());
    } else {
        out.extend_from_slice(&[mask_bit | 127]);
        out.extend_from_slice(&(total_len as u64).to_be_bytes());
    }
    if let Some(mask) = mask {
        out.extend_from_slice(&mask);
    }
    let start = out.len();
    let mut left = total_len;
    for slice in slices {
        if left == 0 {
            break;
        }
        let take = slice.len().min(left);
        out.extend_from_slice(&slice[..take]);
        left -= take;
    }
    if let Some(mask) = mask {
        apply_mask_at(&mut out[start..], mask, 0);
    }
}

/// Masks or unmasks `bytes`, which begin `offset` bytes into their frame's
/// payload.
fn apply_mask_at(bytes: &mut [u8], mask: [u8; 4], offset: usize) {
    let rotated = [
        mask[offset & 3],
        mask[(offset + 1) & 3],
        mask[(offset + 2) & 3],
        mask[(offset + 3) & 3],
    ];
    let mask32 = u32::from_ne_bytes(rotated) as u64;
    let mask64 = mask32 | (mask32 << 32);
    let mut chunks = bytes.chunks_exact_mut(8);
    for chunk in chunks.by_ref() {
        let word = u64::from_ne_bytes(chunk.try_into().expect("8-byte slice")) ^ mask64;
        chunk.copy_from_slice(&word.to_ne_bytes());
    }
    for (index, byte) in chunks.into_remainder().iter_mut().enumerate() {
        *byte ^= rotated[index & 3];
    }
}

fn invalid_frame(reason: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason.into())
}

fn closed_within(part: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        format!("WebSocket stream closed mid-{part}"),
    )
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsStream<S> {
    /// Writes `write_buf` out to `inner`, and then the Pongs that are owed:
    /// each goes behind the frames queued ahead of it, so none lands inside
    /// a frame.
    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.write_buf.is_empty() {
                if let Some(payload) = self.pending_pongs.pop_front() {
                    self.write_buf.clear();
                    encode_frame(
                        &mut self.write_buf,
                        self.client,
                        OPCODE_PONG,
                        &[io::IoSlice::new(&payload)],
                        payload.len(),
                    );
                    self.pong_unflushed = true;
                } else {
                    self.write_buf.clear();
                    if self.write_buf.try_reclaim(IDLE_WRITE_BUF_CAP + 1)
                        || self.write_buf.capacity() > IDLE_WRITE_BUF_CAP
                    {
                        self.write_buf = BytesMut::new();
                    }
                    return Poll::Ready(Ok(()));
                }
            }
            while !self.write_buf.is_empty() {
                let written = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.write_buf))?;
                if written == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "WebSocket underlying stream closed on write",
                    )));
                }
                self.write_buf.advance(written);
            }
        }
    }

    /// Sends the Pongs that reads owe the peer, behind the frames queued
    /// ahead of them, and flushes them out of `inner`. A read sends them
    /// because nothing else may: the stream has no task of its own, and
    /// whoever writes it may have nothing to write. It is the one thing a
    /// read writes. The frames a write left behind are that write's to send,
    /// with its flush or the next write, and a read with no Pong on its hands
    /// leaves `inner`'s write side alone.
    ///
    /// `inner` keeps one task to wake for room. One task may read the stream
    /// while another writes it, as the two halves of a datagram face do, and
    /// the read that asks for room here takes the place of a writer that
    /// waits there: it would be woken in the writer's stead and write the
    /// bytes out, and the writer would wait for good. So it wakes that
    /// writer, which asks again and has its place back; what the read could
    /// not send goes out with the writer's bytes.
    fn poll_send_pongs(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.pending_pongs.is_empty() && !self.pong_unflushed {
            return Ok(());
        }
        let sent = match self.poll_drain_write(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            unsent => unsent,
        };
        if let Some(writer) = self.write_waiter.take() {
            if !writer.will_wake(cx.waker()) {
                writer.wake();
            }
        }
        match sent {
            Poll::Ready(Ok(())) => {
                self.pong_unflushed = false;
                Ok(())
            }
            Poll::Ready(Err(error)) => Err(error),
            Poll::Pending => Ok(()),
        }
    }

    /// Notes whether a write keeps `cx`'s task waiting for `inner`, for the
    /// read that takes its place there (see [`Self::poll_send_pongs`]).
    fn note_writer<T>(&mut self, cx: &Context<'_>, poll: Poll<T>) -> Poll<T> {
        match (&poll, &mut self.write_waiter) {
            (Poll::Ready(_), waiter) => *waiter = None,
            (Poll::Pending, Some(waiter)) => waiter.clone_from(cx.waker()),
            (Poll::Pending, waiter) => *waiter = Some(cx.waker().clone()),
        }
        poll
    }

    /// Queues one Binary frame of at most `MAX_FRAME_PAYLOAD` bytes from
    /// `slices` behind the frames `inner` has taken, and says how many bytes
    /// it holds.
    fn poll_write_frame(
        &mut self,
        cx: &mut Context<'_>,
        slices: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_drain_write(cx))?;
        let total: usize = slices.iter().map(|slice| slice.len()).sum();
        if total == 0 {
            return Poll::Ready(Ok(0));
        }
        let accept = total.min(MAX_FRAME_PAYLOAD);
        encode_frame(
            &mut self.write_buf,
            self.client,
            OPCODE_BINARY,
            slices,
            accept,
        );
        // Try writing immediately; any remaining tail stays in `write_buf` and
        // is drained by the next `poll_write` or `poll_flush`.
        if let Poll::Ready(Err(error)) = self.poll_drain_write(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(accept))
    }

    /// Writes everything out and flushes `inner`.
    fn poll_flush_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_write(cx))?;
        ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
        self.pong_unflushed = false;
        Poll::Ready(Ok(()))
    }

    /// Ends this side's writes. A client sends what is written and nothing
    /// else. WebSocket cannot end one direction and leave the other open: a
    /// Close frame ends both (the gorilla/websocket server Xray uses echoes
    /// it and refuses every write after it), and closing the transport ends
    /// the tunnel at a reverse proxy or CDN in front of the server. Either
    /// way the peer's remaining reply is lost, so the peer hears of the end
    /// when the stream is dropped, as it does from Xray's own client.
    ///
    /// A server sends a Close frame behind what is written and ends the
    /// transport's write side.
    fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.client {
            return self.poll_flush_out(cx);
        }
        ready!(self.poll_drain_write(cx))?;
        if !self.close_sent {
            encode_frame(&mut self.write_buf, false, OPCODE_CLOSE, &[], 0);
            self.close_sent = true;
        }
        ready!(self.poll_flush_out(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        this.poll_send_pongs(cx)?;

        loop {
            match &mut this.read_state {
                ReadState::Eof => return Poll::Ready(Ok(())),

                ReadState::Payload {
                    remaining,
                    mask,
                    mask_offset,
                } => {
                    let start = buf.filled().len();
                    let to_read = (*remaining).min(buf.remaining() as u64) as usize;
                    let mut limited = ReadBuf::new(buf.initialize_unfilled_to(to_read));
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut limited))?;
                    let got = limited.filled().len();
                    if got == 0 {
                        return Poll::Ready(Err(closed_within("frame")));
                    }
                    buf.advance(got);
                    if !this.client {
                        apply_mask_at(
                            &mut buf.filled_mut()[start..start + got],
                            *mask,
                            *mask_offset,
                        );
                        *mask_offset = (*mask_offset + got) & 3;
                    }
                    *remaining -= got as u64;
                    if *remaining == 0 {
                        this.read_state = ReadState::header(this.client);
                    }
                    return Poll::Ready(Ok(()));
                }

                ReadState::Control {
                    opcode,
                    mask,
                    payload,
                    have,
                } => {
                    while *have < payload.len() {
                        let mut target = ReadBuf::new(&mut payload[*have..]);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut target))?;
                        let got = target.filled().len();
                        if got == 0 {
                            return Poll::Ready(Err(closed_within("control-frame")));
                        }
                        *have += got;
                    }
                    match *opcode {
                        OPCODE_CLOSE => {
                            this.read_state = ReadState::Eof;
                            return Poll::Ready(Ok(()));
                        }
                        OPCODE_PING => {
                            if !this.client {
                                apply_mask_at(payload, *mask, 0);
                            }
                            if this.pending_pongs.len() >= MAX_PENDING_PONGS {
                                this.pending_pongs.pop_front();
                            }
                            this.pending_pongs.push_back(std::mem::take(payload));
                            this.read_state = ReadState::header(this.client);
                            this.poll_send_pongs(cx)?;
                        }
                        OPCODE_PONG => {
                            this.read_state = ReadState::header(this.client);
                        }
                        _ => unreachable!("validated control opcode"),
                    }
                }

                ReadState::Header {
                    buf: hdr,
                    have,
                    need,
                } => {
                    let mut target = ReadBuf::new(&mut hdr[*have..*need]);
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut target))?;
                    let got = target.filled().len();
                    if got == 0 {
                        if *have == 0 {
                            this.read_state = ReadState::Eof;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(closed_within("header")));
                    }
                    *have += got;
                    if *have < 2 {
                        continue;
                    }

                    // The first two bytes say how long the header is, and are
                    // judged as soon as they are here: a frame that is not
                    // one is refused without waiting for the rest of a header
                    // that may never come.
                    let b0 = hdr[0];
                    let b1 = hdr[1];
                    // RFC 6455 §5.2: RSV1-3 must be 0 when no extension is negotiated.
                    if b0 & 0x70 != 0 {
                        return Poll::Ready(Err(invalid_frame(
                            "WebSocket frame has non-zero RSV bits",
                        )));
                    }
                    // RFC 6455 §5.1: a client masks every frame it sends and a
                    // server none.
                    let masked = b1 & 0x80 != 0;
                    if masked == this.client {
                        return Poll::Ready(Err(invalid_frame(if masked {
                            "WebSocket server frame must not be masked"
                        } else {
                            "WebSocket client frame must be masked"
                        })));
                    }
                    let len_code = b1 & 0x7f;
                    let mask_at = match len_code {
                        126 => 2 + 2,
                        127 => 2 + 8,
                        _ => 2,
                    };
                    let whole = mask_at + if masked { 4 } else { 0 };
                    if *have < whole {
                        *need = whole;
                        continue;
                    }

                    let fin = b0 & 0x80 != 0;
                    let opcode = b0 & 0x0f;
                    let payload_len = match len_code {
                        126 => u64::from(u16::from_be_bytes([hdr[2], hdr[3]])),
                        127 => {
                            let len = u64::from_be_bytes([
                                hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7], hdr[8], hdr[9],
                            ]);
                            if len & (1 << 63) != 0 {
                                return Poll::Ready(Err(invalid_frame(
                                    "WebSocket 64-bit frame length has MSB set",
                                )));
                            }
                            len
                        }
                        short => u64::from(short),
                    };
                    let mask = if masked {
                        [
                            hdr[mask_at],
                            hdr[mask_at + 1],
                            hdr[mask_at + 2],
                            hdr[mask_at + 3],
                        ]
                    } else {
                        [0; 4]
                    };

                    match opcode {
                        OPCODE_CONTINUATION | OPCODE_TEXT | OPCODE_BINARY => {
                            this.read_state = if payload_len == 0 {
                                ReadState::header(this.client)
                            } else {
                                ReadState::Payload {
                                    remaining: payload_len,
                                    mask,
                                    mask_offset: 0,
                                }
                            };
                        }
                        OPCODE_CLOSE | OPCODE_PING | OPCODE_PONG => {
                            // RFC 6455 §5.5: control frames cannot be fragmented or > 125 bytes.
                            if !fin || payload_len > 125 {
                                return Poll::Ready(Err(invalid_frame(
                                    "invalid WebSocket control frame",
                                )));
                            }
                            this.read_state = ReadState::Control {
                                opcode,
                                mask,
                                payload: vec![0; payload_len as usize],
                                have: 0,
                            };
                        }
                        other => {
                            return Poll::Ready(Err(invalid_frame(format!(
                                "unsupported WebSocket opcode {other}"
                            ))));
                        }
                    }
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let written = this.poll_write_frame(cx, &[io::IoSlice::new(buf)]);
        this.note_writer(cx, written)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let written = this.poll_write_frame(cx, bufs);
        this.note_writer(cx, written)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let flushed = this.poll_flush_out(cx);
        this.note_writer(cx, flushed)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let closed = this.poll_close(cx);
        this.note_writer(cx, closed)
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use tokio::io::{duplex, split, AsyncReadExt};

    /// Accepts one RFC 6455 client upgrade on `stream`, returns the decoded
    /// request path, `Host` header, optional early data decoded from
    /// `Sec-WebSocket-Protocol`, and a server-side frame reader/writer.
    pub(crate) async fn accept_ws_upgrade<S: AsyncRead + AsyncWrite + Unpin>(
        mut stream: S,
    ) -> Result<(String, String, Vec<u8>, ServerWsStream<S>), String> {
        let (header, leftover) = read_http_header(&mut stream).await?;
        let mut lines = header.split("\r\n");
        let req_line = lines.next().unwrap_or_default();
        let path = req_line
            .split_whitespace()
            .nth(1)
            .ok_or("missing request path")?
            .to_owned();
        let mut host = String::new();
        let mut key = None;
        let mut early_data = Vec::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                let name = name.trim();
                let value = value.trim();
                if name.eq_ignore_ascii_case("host") {
                    host = value.to_owned();
                } else if name.eq_ignore_ascii_case("sec-websocket-key") {
                    key = Some(value.to_owned());
                } else if name.eq_ignore_ascii_case(DEFAULT_EARLY_DATA_HEADER) {
                    early_data = URL_SAFE_NO_PAD
                        .decode(value)
                        .map_err(|error| format!("bad early-data header: {error}"))?;
                }
            }
        }
        let key = key.ok_or("missing Sec-WebSocket-Key")?;
        let accept = expected_accept_key(&key);
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        stream
            .write_all(response.as_bytes())
            .await
            .map_err(|error| error.to_string())?;
        stream.flush().await.map_err(|error| error.to_string())?;
        Ok((
            path,
            host,
            early_data,
            ServerWsStream {
                inner: PrefixedStream::new(leftover, stream),
            },
        ))
    }

    async fn read_ws_frame<R: AsyncRead + Unpin>(
        reader: &mut R,
    ) -> io::Result<Option<(u8, Vec<u8>)>> {
        let mut hdr = [0_u8; 2];
        match reader.read(&mut hdr[..1]).await? {
            0 => return Ok(None),
            1 => {
                reader.read_exact(&mut hdr[1..2]).await?;
            }
            _ => unreachable!(),
        }
        let opcode = hdr[0] & 0x0f;
        let masked = hdr[1] & 0x80 != 0;
        let len = match hdr[1] & 0x7f {
            n @ 0..=125 => n as usize,
            126 => {
                let mut b = [0_u8; 2];
                reader.read_exact(&mut b).await?;
                u16::from_be_bytes(b) as usize
            }
            127 => {
                let mut b = [0_u8; 8];
                reader.read_exact(&mut b).await?;
                u64::from_be_bytes(b) as usize
            }
            _ => unreachable!(),
        };
        let mut mask = [0_u8; 4];
        if masked {
            reader.read_exact(&mut mask).await?;
        }
        let mut payload = vec![0_u8; len];
        reader.read_exact(&mut payload).await?;
        if masked {
            apply_mask_at(&mut payload, mask, 0);
        }
        Ok(Some((opcode, payload)))
    }

    async fn write_ws_frame<W: AsyncWrite + Unpin>(
        writer: &mut W,
        fin: bool,
        opcode: u8,
        payload: &[u8],
    ) -> io::Result<()> {
        let mut frame = Vec::with_capacity(10 + payload.len());
        frame.push((if fin { 0x80 } else { 0x00 }) | (opcode & 0x0f));
        let len = payload.len();
        if len < 126 {
            frame.push(len as u8);
        } else if len <= u16::MAX as usize {
            frame.push(126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        frame.extend_from_slice(payload);
        writer.write_all(&frame).await?;
        writer.flush().await
    }

    /// Minimal RFC 6455 server-side stream for loopback tests: unmasks
    /// client-masked frames and writes unmasked server frames back.
    pub(crate) struct ServerWsStream<S> {
        pub(super) inner: PrefixedStream<S>,
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> ServerWsStream<S> {
        pub(crate) async fn read_frame(&mut self) -> io::Result<Option<(u8, Vec<u8>)>> {
            read_ws_frame(&mut self.inner).await
        }

        pub(crate) async fn write_server_frame(
            &mut self,
            fin: bool,
            opcode: u8,
            payload: &[u8],
        ) -> io::Result<()> {
            write_ws_frame(&mut self.inner, fin, opcode, payload).await
        }
    }

    /// Bridges [`ServerWsStream`] into an `AsyncRead + AsyncWrite` byte stream
    /// (prepending `early_data` via [`PrefixedStream`] when non-empty) so
    /// protocol handlers run directly on top of it in loopback tests.
    pub(crate) fn accepted_to_stream<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        early_data: Vec<u8>,
        server: ServerWsStream<S>,
    ) -> BoxedOutboundStream {
        let (local, peer) = duplex(64 * 1024);
        let (mut peer_read, mut peer_write) = split(peer);
        let (mut ws_read, mut ws_write) = split(server.inner);
        let reader = tokio::spawn(async move {
            while let Ok(Some((opcode, payload))) = read_ws_frame(&mut ws_read).await {
                if opcode == OPCODE_CLOSE {
                    break;
                }
                if opcode == OPCODE_PING || opcode == OPCODE_PONG {
                    continue;
                }
                if peer_write.write_all(&payload).await.is_err() {
                    break;
                }
            }
            let _ = peer_write.shutdown().await;
        });
        let reader_abort = reader.abort_handle();
        tokio::spawn(async move {
            let mut buf = vec![0_u8; MAX_FRAME_PAYLOAD];
            loop {
                match peer_read.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if write_ws_frame(&mut ws_write, true, OPCODE_BINARY, &buf[..n])
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            let _ = write_ws_frame(&mut ws_write, true, OPCODE_CLOSE, &[]).await;
            let _ = ws_write.shutdown().await;
            reader_abort.abort();
        });
        if early_data.is_empty() {
            Box::new(local)
        } else {
            Box::new(PrefixedStream::new(early_data, local))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;

    use tokio::io::{duplex, AsyncReadExt};

    use super::test_support::accept_ws_upgrade;
    use super::*;

    #[test]
    fn parses_ws_options_path_early_data_and_host_fallback() {
        let cfg = WsConfig::from_options(
            "origin.example",
            Some("sni.example"),
            &WsTransportOptions {
                path: Some("/vless?foo=1&ed=2048&bar=2".into()),
                headers: vec![
                    ("Host".into(), "cdn.example".into()),
                    ("User-Agent".into(), "egrio-test".into()),
                ],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(cfg.path, "/vless?foo=1&bar=2");
        assert_eq!(cfg.max_early_data, 2048);
        assert_eq!(cfg.early_data_header_name, "Sec-WebSocket-Protocol");
        assert_eq!(cfg.host, "cdn.example");
        assert_eq!(
            cfg.headers,
            vec![("User-Agent".into(), "egrio-test".into())]
        );

        let fallback = WsConfig::from_options(
            "origin.example",
            Some("sni.example"),
            &WsTransportOptions {
                path: Some("ws?ed=512".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(fallback.path, "/ws");
        assert_eq!(fallback.max_early_data, 512);
        assert_eq!(fallback.host, "sni.example");
    }

    #[test]
    fn rejects_invalid_ws_path_early_data_and_headers() {
        assert!(WsConfig::from_options(
            "origin.example",
            None,
            &WsTransportOptions {
                path: Some("/bad path".into()),
                ..Default::default()
            },
        )
        .unwrap_err()
        .contains("ws-opts.path"));

        assert!(WsConfig::from_options(
            "origin.example",
            None,
            &WsTransportOptions {
                max_early_data: Some(MAX_EARLY_DATA_CAP + 1),
                ..Default::default()
            },
        )
        .unwrap_err()
        .contains("max-early-data"));
    }

    #[test]
    fn rfc_6455_accept_key_matches_spec_vector() {
        // RFC 6455 §1.3 example vector.
        assert_eq!(
            expected_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[tokio::test]
    async fn upgrades_with_early_data_streams_fragments_and_answers_pings() {
        let (client_io, server_io) = duplex(128 * 1024);
        let config = WsConfig::from_options(
            "origin.example",
            None,
            &WsTransportOptions {
                path: Some("/tunnel?ed=8".into()),
                headers: vec![("Host".into(), "front.example".into())],
                ..Default::default()
            },
        )
        .unwrap();

        let server = tokio::spawn(async move {
            let (path, host, early, mut ws) = accept_ws_upgrade(server_io).await.unwrap();
            assert_eq!(path, "/tunnel");
            assert_eq!(host, "front.example");
            assert_eq!(early, b"01234567");

            // Remainder of initial_data arrives as the first masked Binary frame.
            let (op, first) = ws.read_frame().await.unwrap().unwrap();
            assert_eq!(op, OPCODE_BINARY);
            assert_eq!(first, b"89abcdef");

            // Send Ping + fragmented Binary + large (>126B) frame + Close.
            ws.write_server_frame(true, OPCODE_PING, b"ping-1")
                .await
                .unwrap();
            ws.write_server_frame(false, OPCODE_BINARY, b"frag-")
                .await
                .unwrap();
            ws.write_server_frame(true, OPCODE_CONTINUATION, b"done")
                .await
                .unwrap();
            let big = vec![b'A'; 4096];
            ws.write_server_frame(true, OPCODE_BINARY, &big)
                .await
                .unwrap();

            // Client must answer the Ping with a Pong echoing its payload.
            let (op, pong) = ws.read_frame().await.unwrap().unwrap();
            assert_eq!(op, OPCODE_PONG);
            assert_eq!(pong, b"ping-1");

            // Client writes a large payload (> 64 KiB) split into two frames.
            let mut got = Vec::new();
            while got.len() < 70_000 {
                let (op, frame) = ws.read_frame().await.unwrap().unwrap();
                assert_eq!(op, OPCODE_BINARY);
                got.extend_from_slice(&frame);
            }
            assert_eq!(got, vec![b'Z'; 70_000]);

            ws.write_server_frame(true, OPCODE_CLOSE, &[])
                .await
                .unwrap();
        });

        let mut ws = connect_ws(Box::new(client_io), &config, b"0123456789abcdef", "test")
            .await
            .unwrap();

        let mut received = vec![0_u8; 9 + 4096];
        ws.read_exact(&mut received).await.unwrap();
        assert_eq!(&received[..9], b"frag-done");
        assert_eq!(&received[9..], &vec![b'A'; 4096]);

        ws.write_all(&vec![b'Z'; 70_000]).await.unwrap();
        ws.flush().await.unwrap();

        let mut eof = [0_u8; 8];
        assert_eq!(ws.read(&mut eof).await.unwrap(), 0);
        server.await.unwrap();
    }

    /// A client that has sent its request and closed its side still gets the
    /// answer. WebSocket cannot end one direction: a Close frame ends both
    /// (gorilla/websocket, which Xray serves with, echoes it and refuses every
    /// write after it), and closing the transport ends the tunnel at a reverse
    /// proxy. Against Xray 26.11.9 three such requests of three got nothing
    /// back ("failed to process response > websocket: close sent").
    #[tokio::test]
    async fn a_reply_still_arrives_after_the_write_side_is_closed() {
        let (client_io, server_io) = duplex(64 * 1024);
        let config =
            WsConfig::from_options("origin.example", None, &WsTransportOptions::default()).unwrap();
        let (closed, client_closed) = tokio::sync::oneshot::channel();

        let server = tokio::spawn(async move {
            let (_, _, _, mut ws) = accept_ws_upgrade(server_io).await.unwrap();
            let (_, request) = ws.read_frame().await.unwrap().unwrap();
            assert_eq!(request, b"request");
            client_closed.await.unwrap();
            let arrived = {
                let mut next = std::pin::pin!(ws.read_frame());
                next.as_mut()
                    .poll(&mut Context::from_waker(std::task::Waker::noop()))
            };
            match arrived {
                Poll::Pending => ws
                    .write_server_frame(true, OPCODE_BINARY, b"reply")
                    .await
                    .unwrap(),
                // What gorilla does with one: nothing is written after it.
                Poll::Ready(Ok(Some((OPCODE_CLOSE, _)))) => {}
                other => panic!("the client's side ended as {other:?}"),
            }
            ws.write_server_frame(true, OPCODE_CLOSE, &[])
                .await
                .unwrap();
        });

        let mut ws = connect_ws(Box::new(client_io), &config, b"", "test")
            .await
            .unwrap();
        ws.write_all(b"request").await.unwrap();
        ws.shutdown().await.unwrap();
        closed.send(()).unwrap();
        let mut reply = Vec::new();
        ws.read_to_end(&mut reply).await.unwrap();

        assert_eq!(reply, b"reply");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_frames_masked_the_wrong_way_and_bad_accept_key() {
        let (client_io, mut server_io) = duplex(4096);
        let config =
            WsConfig::from_options("origin.example", None, &WsTransportOptions::default()).unwrap();
        let bad = tokio::spawn(async move {
            let _ = read_http_header(&mut server_io).await.unwrap();
            server_io
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\n\
                      Upgrade: websocket\r\n\
                      Connection: Upgrade\r\n\
                      Sec-WebSocket-Accept: wrong\r\n\r\n",
                )
                .await
                .unwrap();
        });
        let Err(error) = connect_ws(Box::new(client_io), &config, &[], "test").await else {
            panic!("wrong accept key must fail");
        };
        assert_eq!(error.stage, OutboundStage::HopConnect);
        assert!(error.to_string().contains("Sec-WebSocket-Accept"));
        bad.await.unwrap();

        let (client_io, mut server_io) = duplex(4096);
        // Masked server frame violates RFC 6455 §5.1.
        server_io
            .write_all(&[0x82, 0x81, 1, 2, 3, 4, 0xaa])
            .await
            .unwrap();
        let mut ws = WsStream::client(client_io);
        let mut buf = [0_u8; 8];
        let error = ws.read(&mut buf).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);

        // Unmasked client frame violates RFC 6455 §5.1.
        let (mut raw_client, server_raw) = duplex(1024);
        raw_client
            .write_all(&[0x82, 0x03, b'a', b'b', b'c'])
            .await
            .unwrap();
        let mut ws = WsStream::server(server_raw);
        let mut out = [0_u8; 8];
        let error = ws.read(&mut out).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn client_ws_flushes_backpressured_pongs_from_read_only_idle_and_releases_write_buf() {
        let (client_io, server_io) = duplex(32);
        let mut ws = WsStream::client(client_io);
        let mut server = super::test_support::ServerWsStream {
            inner: PrefixedStream::new(Vec::new(), server_io),
        };

        // 1. Drain a 64 KiB write and confirm `write_buf` capacity is released.
        let drain = tokio::spawn(async move {
            let (op, body) = server.read_frame().await.unwrap().unwrap();
            assert_eq!(op, OPCODE_BINARY);
            assert_eq!(body.len(), 64 * 1024);
            server
        });
        ws.write_all(&vec![0x24; 64 * 1024]).await.unwrap();
        ws.flush().await.unwrap();
        let mut server = drain.await.unwrap();
        assert_eq!(ws.write_buf.capacity(), 0);

        // 2. Backpressure client->server write, then deliver two server Pings while
        //    the client task only awaits `ws.read(...)`.
        let _ = ws.write(&[b'Q'; 40]).await.unwrap();
        assert!(!ws.write_buf.is_empty());

        let client_read = tokio::spawn(async move {
            let mut out = [0_u8; 16];
            let n = ws.read(&mut out).await.unwrap();
            out[..n].to_vec()
        });

        server
            .write_server_frame(true, OPCODE_PING, b"k1")
            .await
            .unwrap();
        server
            .write_server_frame(true, OPCODE_PING, b"k2")
            .await
            .unwrap();
        tokio::task::yield_now().await;

        let (op0, data0) = server.read_frame().await.unwrap().unwrap();
        assert_eq!(op0, OPCODE_BINARY);
        assert_eq!(data0, vec![b'Q'; 40]);

        let (op1, pong1) = server.read_frame().await.unwrap().unwrap();
        assert_eq!(op1, OPCODE_PONG);
        assert_eq!(pong1, b"k1");

        let (op2, pong2) = server.read_frame().await.unwrap().unwrap();
        assert_eq!(op2, OPCODE_PONG);
        assert_eq!(pong2, b"k2");

        server
            .write_server_frame(true, OPCODE_BINARY, b"ok")
            .await
            .unwrap();
        assert_eq!(client_read.await.unwrap(), b"ok");
    }

    #[tokio::test]
    async fn server_ws_flushes_backpressured_pongs_from_read_only_idle_and_releases_write_buf() {
        // Tiny 32-byte duplex buffer forces write backpressure until the peer drains it.
        let (mut raw_client, server_io) = duplex(32);
        let mut ws = WsStream::server(server_io);

        // 1. Write a 64 KiB frame (10-byte 64-bit length header) while client drains ->
        //    once flushed, write_buf releases memory.
        let reader_drain = tokio::spawn(async move {
            let mut sink = vec![0_u8; 10 + 64 * 1024];
            raw_client.read_exact(&mut sink).await.unwrap();
            raw_client
        });
        ws.write_all(&vec![0x42; 64 * 1024]).await.unwrap();
        ws.flush().await.unwrap();
        let mut raw_client = reader_drain.await.unwrap();
        assert_eq!(ws.write_buf.capacity(), 0);

        // 2. Fill the 32-byte server->client pipe with a queued write, then send two masked
        //    Ping frames while the server is ONLY awaiting `ws.read(...)` (never calling write/flush).
        let _ = ws.write(&[b'X'; 40]).await.unwrap();
        assert!(!ws.write_buf.is_empty());

        let server_read = tokio::spawn(async move {
            let mut app_buf = [0_u8; 16];
            let n = ws.read(&mut app_buf).await.unwrap();
            (ws, app_buf[..n].to_vec())
        });

        let write_masked_client_frame = |opcode: u8, payload: &[u8]| -> Vec<u8> {
            let mask = [0x12, 0x34, 0x56, 0x78];
            let mut frame = vec![0x80 | opcode, 0x80 | (payload.len() as u8)];
            frame.extend_from_slice(&mask);
            let mut body = payload.to_vec();
            apply_mask_at(&mut body, mask, 0);
            frame.extend_from_slice(&body);
            frame
        };
        raw_client
            .write_all(&write_masked_client_frame(OPCODE_PING, b"p1"))
            .await
            .unwrap();
        raw_client
            .write_all(&write_masked_client_frame(OPCODE_PING, b"p2"))
            .await
            .unwrap();
        // Give `server_read` a turn to read both Pings while write direction is still backpressured.
        tokio::task::yield_now().await;

        // Now drain the 42-byte Binary frame + both 4-byte Pong frames on raw_client, WITHOUT
        // sending any more client bytes until both Pongs arrive!
        let mut expected_wire = vec![0_u8; 2 + 40 + 4 + 4];
        raw_client.read_exact(&mut expected_wire).await.unwrap();
        assert_eq!(&expected_wire[42..46], &[0x80 | OPCODE_PONG, 2, b'p', b'1']);
        assert_eq!(&expected_wire[46..50], &[0x80 | OPCODE_PONG, 2, b'p', b'2']);

        // Finally send application data to complete `server_read`.
        raw_client
            .write_all(&write_masked_client_frame(OPCODE_BINARY, b"done"))
            .await
            .unwrap();
        let (_ws, got) = server_read.await.unwrap();
        assert_eq!(got, b"done");
    }

    #[tokio::test]
    async fn a_writer_that_waits_is_woken_beside_a_task_that_reads() {
        let (client_io, server_io) = duplex(64);
        crate::test_support::assert_a_waiting_writer_is_woken_beside_a_reader(
            WsStream::client(client_io),
            WsStream::server(server_io),
        )
        .await;
        // The server's end is the one a datagram face splits.
        let (client_io, server_io) = duplex(64);
        crate::test_support::assert_a_waiting_writer_is_woken_beside_a_reader(
            WsStream::server(server_io),
            WsStream::client(client_io),
        )
        .await;
    }

    /// The read that answers a Ping has to ask the transport for room, in its
    /// own task's name, and so takes the place of a writer that waits there
    /// in another task. The writer must still hear of the room.
    #[tokio::test]
    async fn a_writer_that_waits_is_woken_though_a_read_answered_a_ping_meanwhile() {
        async fn settle() {
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
        }
        let (mut client_io, server_io) = duplex(64);
        let (mut read, mut write) = tokio::io::split(WsStream::server(server_io));
        let writer = tokio::spawn(async move {
            write.write_all(&[7_u8; 4096]).await.unwrap();
            write.flush().await.unwrap();
        });
        // The writer runs until the transport is full and waits for it.
        settle().await;
        let reader = tokio::spawn(async move {
            let mut byte = [0_u8; 1];
            let _ = read.read(&mut byte).await;
        });
        settle().await;
        // A masked Ping: the read takes it and tries to send the Pong behind
        // the writer's frame.
        client_io
            .write_all(&[0x80 | OPCODE_PING, 0x80 | 2, 0, 0, 0, 0, b'h', b'i'])
            .await
            .unwrap();
        settle().await;

        // The frame, a 4-byte header ahead of its payload, and the Pong.
        let mut wire = vec![0_u8; 4 + 4096 + 4];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client_io.read_exact(&mut wire),
        )
        .await
        .expect("the frame and the Pong arrive")
        .unwrap();
        assert_eq!(&wire[4 + 4096..], &[0x80 | OPCODE_PONG, 2, b'h', b'i']);
        tokio::time::timeout(std::time::Duration::from_secs(5), writer)
            .await
            .expect("the writer hears that the transport took its bytes")
            .unwrap();
        reader.abort();
    }

    /// A Pong that a read sends goes out behind the frame a write left
    /// queued, and both leave a transport that keeps its writes until it is
    /// flushed (a `TlsStream` holds ciphertext so): the read flushes it.
    #[tokio::test]
    async fn a_pong_takes_the_frame_ahead_of_it_out_of_a_buffered_transport() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        struct BufferedGateIo<S> {
            inner: S,
            blocked: Arc<AtomicBool>,
            staging: Vec<u8>,
        }

        impl<S: AsyncRead + Unpin> AsyncRead for BufferedGateIo<S> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }

        impl<S: AsyncWrite + Unpin> AsyncWrite for BufferedGateIo<S> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.blocked.load(Ordering::Acquire) {
                    return Poll::Pending;
                }
                // Buffer internally without touching `self.inner` until `poll_flush`!
                self.staging.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                let this = &mut *self;
                while !this.staging.is_empty() {
                    match Pin::new(&mut this.inner).poll_write(cx, &this.staging) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(n)) => {
                            this.staging.drain(..n);
                        }
                    }
                }
                Pin::new(&mut this.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let (client_raw, server_raw) = duplex(4096);
        let blocked = Arc::new(AtomicBool::new(true));
        let mut ws = WsStream::client(BufferedGateIo {
            inner: client_raw,
            blocked: Arc::clone(&blocked),
            staging: Vec::new(),
        });
        let mut server = super::test_support::ServerWsStream {
            inner: PrefixedStream::new(Vec::new(), server_raw),
        };

        // Queue a data frame while transport write is blocked (`write_buf` holds frame).
        let n = ws.write(b"backpressured-payload").await.unwrap();
        assert_eq!(n, 21);
        assert!(!ws.write_buf.is_empty());

        // Unblock transport and drive ONLY `ws.read(...)`: the Ping below has
        // the read drain `write_buf` AND call `poll_flush`, so `server`
        // receives the frame and the Pong behind it.
        blocked.store(false, Ordering::Release);
        let read_task = tokio::spawn(async move {
            let mut reply = [0_u8; 3];
            ws.read_exact(&mut reply).await.unwrap();
            reply
        });

        // The Ping whose Pong the read has to send; the data frame arrives on
        // `server` ahead of it, before the `"ack"` reply is sent.
        server
            .write_server_frame(true, OPCODE_PING, b"w")
            .await
            .unwrap();
        let (op0, payload0) =
            tokio::time::timeout(std::time::Duration::from_secs(1), server.read_frame())
                .await
                .expect("the frame ahead of the Pong is flushed during ws.read")
                .unwrap()
                .unwrap();
        assert_eq!(op0, OPCODE_BINARY);
        assert_eq!(payload0, b"backpressured-payload");

        let (op1, pong1) = server.read_frame().await.unwrap().unwrap();
        assert_eq!(op1, OPCODE_PONG);
        assert_eq!(pong1, b"w");

        server
            .write_server_frame(true, OPCODE_BINARY, b"ack")
            .await
            .unwrap();
        assert_eq!(&read_task.await.unwrap(), b"ack");
    }
}
