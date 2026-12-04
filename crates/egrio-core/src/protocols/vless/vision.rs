//! XTLS Vision (`xtls-rprx-vision`) framing and lossless outer-TLS splice over
//! any [`SpliceableStream`] (`UnbufferedTlsStream` / `UnbufferedServerTlsStream`
//! for standard TLS 1.3 or `RealityTlsStream` for REALITY).
//!
//! Wire reference: XTLS/Xray-core `proxy/proxy.go` (`XtlsFilterTls`,
//! `XtlsPadding`, `XtlsUnpadding`, `ReshapeMultiBuffer`):
//! - First Vision frame in each direction is prefixed with the 16-byte user
//!   UUID (validated in constant time on the first read).
//! - Each padded frame is `[cmd: 1B][content_len: u16 BE][padding_len: u16 BE][content][padding]`.
//!   - `0x00` (`CMD_PADDING_CONTINUE`): keep reading Vision frames.
//!   - `0x01` (`CMD_PADDING_END`): stop Vision framing; stay on outer TLS.
//!   - `0x02` (`CMD_PADDING_DIRECT`): stop Vision framing AND splice outer TLS
//!     to raw passthrough on the exact outer TLS record boundary.
//! - `TlsFilter` inspects up to 8 packets for non-direct fallback while
//!   reassembling up to 2048 bytes of `ServerHello` bounded strictly by the TLS
//!   Handshake `u24` length (`u24(buf[6..9]) + 9`) to detect hybrid
//!   post-quantum TLS 1.3 (`supported_versions == 0x0304`, non-CCM-8 cipher).
//! - Write-side `InnerRecordTracker` tracks inner TLS `0x14`/`0x15`/`0x16`/`0x17`
//!   record boundaries across arbitrarily fragmented `poll_write` calls so
//!   `CMD_PADDING_DIRECT` splices at the exact end of the first determined TLS
//!   1.3 `0x17 0x03 0x03` record, while fragmented TLS 1.2, plaintext, or
//!   desynchronized streams reliably exit via `CMD_PADDING_END` once
//!   `packets_to_filter` reaches zero.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use bytes::{Buf, BytesMut};
use rand::{Rng, RngExt};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::outbound::{OutboundError, OutboundResultExt, OutboundStage};
use crate::protocols::vless::codec::VLESS_VERSION;
use crate::tls::SpliceableStream;

pub(crate) const CMD_PADDING_CONTINUE: u8 = 0x00;
pub(crate) const CMD_PADDING_END: u8 = 0x01;
pub(crate) const CMD_PADDING_DIRECT: u8 = 0x02;

/// Xray-core Vision buffer limit (`8192`) and worst-case Vision header (`16 + 5 = 21`).
const XRAY_BUF_SIZE: usize = 8192;
const VISION_MAX_HEADER: usize = 16 + 5;
const MAX_VISION_CHUNK: usize = XRAY_BUF_SIZE - VISION_MAX_HEADER; // 8171

/// Bounded input consumed per `poll_write` while Vision padding is active so a
/// large caller buffer never triggers an unbounded intermediate allocation.
const MAX_PADDING_WRITE_BYTES: usize = 32 * 1024;

/// Maximum `ServerHello` prefix accumulated across split reads (covers ~1.2 KiB
/// `X25519MLKEM768` hybrid post-quantum `ServerHello` messages with headroom).
const MAX_SERVER_HELLO_BUF: usize = 2048;
/// RFC 8446 upper bound on a single TLS `ServerHello` handshake body.
const MAX_SERVER_HELLO_BODY: usize = 16 * 1024;

const TLS_CLIENT_HELLO_START: [u8; 2] = [0x16, 0x03];
const TLS_SERVER_HELLO_START: [u8; 3] = [0x16, 0x03, 0x03];
const TLS_APP_DATA_START: [u8; 3] = [0x17, 0x03, 0x03];
const TLS13_SUPPORTED_VERSIONS: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];

const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_HANDSHAKE_SERVER_HELLO: u8 = 0x02;

/// Bidirectional inner-TLS detector. `packets_to_filter` counts down across up
/// to 8 packets as a reliable fallback exit budget; `server_hello_seen` and
/// `determined` track handshake recognition independently without zeroing
/// `packets_to_filter`.
#[derive(Debug)]
struct TlsFilter {
    packets_to_filter: u8,
    is_tls: bool,
    is_tls12_or_above: bool,
    enable_xtls: bool,
    server_hello_seen: bool,
    determined: bool,
    cipher: u16,
    server_hello_read: usize,
    server_hello_total: Option<usize>,
    server_hello_buf: Vec<u8>,
}

impl Default for TlsFilter {
    fn default() -> Self {
        Self {
            packets_to_filter: 8,
            is_tls: false,
            is_tls12_or_above: false,
            enable_xtls: false,
            server_hello_seen: false,
            determined: false,
            cipher: 0,
            server_hello_read: 0,
            server_hello_total: None,
            server_hello_buf: Vec::new(),
        }
    }
}

impl TlsFilter {
    fn mark_determined(&mut self) {
        self.determined = true;
        self.server_hello_buf = Vec::new();
    }

    fn needs_read_inspection(&self) -> bool {
        !self.determined && (self.packets_to_filter > 0 || self.server_hello_seen)
    }

    fn filter(&mut self, buf: &[u8]) {
        if buf.is_empty() {
            return;
        }
        if self.packets_to_filter > 0 {
            self.packets_to_filter -= 1;
        } else if !(self.server_hello_seen && !self.determined) {
            return;
        }

        if !self.determined && !self.server_hello_seen && buf.len() >= 6 {
            if buf[..3] == TLS_SERVER_HELLO_START && buf[5] == TLS_HANDSHAKE_SERVER_HELLO {
                self.server_hello_seen = true;
                self.is_tls = true;
                self.is_tls12_or_above = true;
                self.server_hello_read = 0;
                self.server_hello_total = None;
                self.server_hello_buf.clear();
            } else if buf[..2] == TLS_CLIENT_HELLO_START && buf[5] == TLS_HANDSHAKE_CLIENT_HELLO {
                self.is_tls = true;
            }
        }

        if self.server_hello_seen && !self.determined {
            let mut rest = buf;
            if self.server_hello_total.is_none() {
                let need = (9 - self.server_hello_buf.len()).min(rest.len());
                self.server_hello_buf.extend_from_slice(&rest[..need]);
                self.server_hello_read += need;
                rest = &rest[need..];
                if self.server_hello_buf.len() < 9 {
                    return;
                }
                let hs_len = ((self.server_hello_buf[6] as usize) << 16)
                    | ((self.server_hello_buf[7] as usize) << 8)
                    | (self.server_hello_buf[8] as usize);
                if hs_len == 0 || hs_len > MAX_SERVER_HELLO_BODY {
                    self.mark_determined();
                    return;
                }
                self.server_hello_total = Some(hs_len + 9);
            }

            let hs_total = self
                .server_hello_total
                .expect("ServerHello length initialized");
            let rem = hs_total.saturating_sub(self.server_hello_read);
            let take = rem.min(rest.len());
            let sh_slice = &rest[..take];
            self.server_hello_read += take;

            let room = MAX_SERVER_HELLO_BUF.saturating_sub(self.server_hello_buf.len());
            if room > 0 {
                self.server_hello_buf
                    .extend_from_slice(&sh_slice[..sh_slice.len().min(room)]);
            }

            let mut cipher_ready = false;
            let mut ext_offset = self.server_hello_buf.len();
            if self.server_hello_buf.len() >= 44 {
                let sid_len = self.server_hello_buf[43] as usize;
                if sid_len > 32 {
                    self.mark_determined();
                    return;
                }
                let cipher_pos = 44 + sid_len;
                if self.server_hello_buf.len() >= cipher_pos + 2 {
                    self.cipher = u16::from_be_bytes([
                        self.server_hello_buf[cipher_pos],
                        self.server_hello_buf[cipher_pos + 1],
                    ]);
                    cipher_ready = true;
                    ext_offset = (cipher_pos + 3).min(self.server_hello_buf.len());
                }
            }

            if cipher_ready
                && (contains_subslice(
                    &self.server_hello_buf[ext_offset..],
                    &TLS13_SUPPORTED_VERSIONS,
                ) || contains_subslice(sh_slice, &TLS13_SUPPORTED_VERSIONS))
            {
                // Allow all RFC 8446 TLS 1.3 ciphers except TLS_AES_128_CCM_8_SHA256 (0x1305).
                if matches!(self.cipher, 0x1301 | 0x1302 | 0x1303 | 0x1304) {
                    self.enable_xtls = true;
                }
                self.mark_determined();
            } else if self.server_hello_read >= hs_total {
                // Reached exact end of ServerHello without TLS 1.3 supported_versions.
                self.mark_determined();
            }
        } else if self.packets_to_filter == 0 {
            self.server_hello_buf = Vec::new();
        }
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Write-side streaming cursor over inner TLS record headers (`0x14..=0x17`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InnerRecordTracker {
    Header {
        buf: [u8; 5],
        len: u8,
    },
    Body {
        content_type: u8,
        is_v33: bool,
        remaining: usize,
    },
    Unsynced,
}

impl Default for InnerRecordTracker {
    fn default() -> Self {
        Self::Header {
            buf: [0; 5],
            len: 0,
        }
    }
}

enum CursorDecision {
    /// Encode all of `input` as `CMD_PADDING_CONTINUE`.
    ContinueAll,
    /// Inner TLS 1.3 `0x17 0x03 0x03` record completed at `end` (`1..=input.len()`),
    /// preceded within `input` by `0..pre_end` non-`0x17` record bytes (e.g. CCS).
    SpliceDirect { pre_end: usize, end: usize },
    /// Determined non-XTLS `0x17 0x03 0x03` record completed at `end`: emit
    /// `CMD_PADDING_END` at `end` and send any trailing `&input[end..]` unpadded.
    EndAtRecord { pre_end: usize, end: usize },
    /// Fallback exit (`packets_to_filter == 0` outside active XTLS `0x17`
    /// tracking): emit `CMD_PADDING_END` on the first reshaped chunk and send
    /// the remainder unpadded.
    FallbackEnd,
}

/// Checks whether `buf` consists solely of one or more complete inner TLS
/// ApplicationData records (`0x17 0x03 0x03 [len: u16 BE][body]`).
#[cfg(test)]
pub(crate) fn is_complete_tls_app_record(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return false;
    }
    let mut pos = 0;
    while pos < buf.len() {
        if buf.len() - pos < 5 || buf[pos..pos + 3] != TLS_APP_DATA_START {
            return false;
        }
        let rec_len = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
        if rec_len == 0 || buf.len() - pos - 5 < rec_len {
            return false;
        }
        pos += 5 + rec_len;
    }
    pos == buf.len()
}

/// Splits a write slice into chunks smaller than `MAX_VISION_CHUNK` (8171B),
/// preferring to cut right before the last inner TLS ApplicationData header
/// (`0x17 0x03 0x03`) within `[21..=8171]`, matching Xray-core's
/// `ReshapeMultiBuffer`.
pub(crate) fn reshape_chunks(mut data: &[u8]) -> Vec<&[u8]> {
    if data.len() < MAX_VISION_CHUNK {
        return vec![data];
    }
    let mut chunks = Vec::new();
    while data.len() >= MAX_VISION_CHUNK {
        let search_end = data.len().min(MAX_VISION_CHUNK + 2);
        let cut = find_last_subslice(&data[..search_end], &TLS_APP_DATA_START)
            .filter(|&idx| (VISION_MAX_HEADER..=MAX_VISION_CHUNK).contains(&idx))
            .unwrap_or(XRAY_BUF_SIZE / 2);
        chunks.push(&data[..cut]);
        data = &data[cut..];
    }
    if !data.is_empty() {
        chunks.push(data);
    }
    chunks
}

fn find_last_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    (0..=haystack.len() - needle.len())
        .rev()
        .find(|&i| &haystack[i..i + needle.len()] == needle)
}

fn append_vision_frame(
    out: &mut BytesMut,
    write_uuid_pending: &mut bool,
    uuid: &[u8; 16],
    command: u8,
    content: &[u8],
    long_padding: bool,
) {
    let content_len = content.len();
    debug_assert!(content_len <= MAX_VISION_CHUNK);

    let mut rng = rand::rng();
    let raw_padding = if content_len < 900 && long_padding {
        rng.random_range(0..500usize) + (900 - content_len)
    } else {
        rng.random_range(0..256usize)
    };
    let padding_len = raw_padding.min(MAX_VISION_CHUNK - content_len);
    let uuid_len = if *write_uuid_pending { 16 } else { 0 };
    out.reserve(uuid_len + 5 + content_len + padding_len);

    if *write_uuid_pending {
        out.extend_from_slice(uuid);
        *write_uuid_pending = false;
    }
    out.extend_from_slice(&[
        command,
        (content_len >> 8) as u8,
        content_len as u8,
        (padding_len >> 8) as u8,
        padding_len as u8,
    ]);
    out.extend_from_slice(content);
    let start = out.len();
    out.resize(start + padding_len, 0);
    rng.fill_bytes(&mut out[start..]);
}

enum ReadPhase {
    VlessRespHeader {
        buf: [u8; 2],
        read: usize,
    },
    VlessRespAddons {
        remaining: usize,
    },
    VisionHeader {
        buf: [u8; VISION_MAX_HEADER],
        read: usize,
        need: usize,
        expect_uuid: bool,
    },
    VisionContent {
        remaining_content: usize,
        remaining_padding: usize,
        cmd: u8,
    },
    VisionPadding {
        remaining_padding: usize,
        cmd: u8,
    },
    PassThrough,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteMode {
    Padding,
    Unpadded,
    Direct,
}

/// Client- or server-side VLESS + XTLS Vision byte stream over a [`SpliceableStream`].
pub(crate) struct VisionStream<S> {
    inner: S,
    uuid: [u8; 16],
    filter: TlsFilter,
    inner_tracker: InnerRecordTracker,
    read_phase: ReadPhase,
    /// Buffered content bytes when a small caller buffer reads part of a
    /// Vision content chunk that we pulled whole for `TlsFilter`.
    read_content_buf: BytesMut,
    write_mode: WriteMode,
    write_vless_resp_pending: bool,
    write_uuid_pending: bool,
    write_pending: BytesMut,
    switch_write_direct_after_flush: bool,
    shutdown_flushed: bool,
}

impl<S: SpliceableStream> VisionStream<S> {
    /// Server-side constructor: expects the client's 16-byte UUID on the first
    /// incoming Vision frame (immediately following the VLESS request header)
    /// and lazily prepends `[VLESS_VERSION (0x00), 0x00]` ahead of the server's
    /// first outgoing Vision frame (or on zero-byte `poll_shutdown`).
    #[cfg(any(feature = "server", test))]
    pub(crate) fn accept(inner: S, uuid: [u8; 16]) -> Self {
        Self {
            inner,
            uuid,
            filter: TlsFilter::default(),
            inner_tracker: InnerRecordTracker::default(),
            read_phase: ReadPhase::VisionHeader {
                buf: [0; VISION_MAX_HEADER],
                read: 0,
                need: VISION_MAX_HEADER,
                expect_uuid: true,
            },
            read_content_buf: BytesMut::new(),
            write_mode: WriteMode::Padding,
            write_vless_resp_pending: true,
            write_uuid_pending: true,
            write_pending: BytesMut::new(),
            switch_write_direct_after_flush: false,
            shutdown_flushed: false,
        }
    }

    /// Writes the VLESS v0 request header plus the first Vision frame (with
    /// `early_data`, or a long-padded empty frame when `early_data` is empty)
    /// and flushes outer TLS, returning the ready Vision stream.
    pub(crate) async fn connect(
        inner: S,
        uuid: [u8; 16],
        vless_header: &[u8],
        early_data: &[u8],
    ) -> Result<Self, OutboundError> {
        let mut stream = Self {
            inner,
            uuid,
            filter: TlsFilter::default(),
            inner_tracker: InnerRecordTracker::default(),
            read_phase: ReadPhase::VlessRespHeader {
                buf: [0; 2],
                read: 0,
            },
            read_content_buf: BytesMut::new(),
            write_mode: WriteMode::Padding,
            write_vless_resp_pending: false,
            write_uuid_pending: true,
            write_pending: BytesMut::with_capacity(
                vless_header.len() + early_data.len().min(MAX_PADDING_WRITE_BYTES) + 1450,
            ),
            switch_write_direct_after_flush: false,
            shutdown_flushed: false,
        };

        stream.write_pending.extend_from_slice(vless_header);
        if early_data.is_empty() {
            // Long-pad an empty initial frame to hide the VLESS header while
            // still flushing the request immediately for server-speaks-first
            // targets and XUDP.
            append_vision_frame(
                &mut stream.write_pending,
                &mut stream.write_uuid_pending,
                &stream.uuid,
                CMD_PADDING_CONTINUE,
                &[],
                true,
            );
        } else {
            let mut offset = 0;
            while offset < early_data.len() {
                match stream.write_mode {
                    WriteMode::Padding => {
                        let end = (offset + MAX_PADDING_WRITE_BYTES).min(early_data.len());
                        offset += stream.encode_padded_slice(&early_data[offset..end]);
                        if stream.switch_write_direct_after_flush {
                            stream
                                .inner
                                .write_all(&stream.write_pending)
                                .await
                                .at(OutboundStage::HopConnect)?;
                            stream.inner.flush().await.at(OutboundStage::HopConnect)?;
                            stream.write_pending = BytesMut::new();
                            stream.switch_write_direct_after_flush = false;
                            stream.inner.enter_write_direct();
                            stream.write_mode = WriteMode::Direct;
                        }
                    }
                    WriteMode::Unpadded | WriteMode::Direct => {
                        stream
                            .write_pending
                            .extend_from_slice(&early_data[offset..]);
                        break;
                    }
                }
            }
        }

        if !stream.write_pending.is_empty() {
            stream
                .inner
                .write_all(&stream.write_pending)
                .await
                .at(OutboundStage::HopConnect)?;
            stream.write_pending = BytesMut::new();
        }
        stream.inner.flush().await.at(OutboundStage::HopConnect)?;
        Ok(stream)
    }

    /// What the stream's buffers, empty, have allocated.
    #[cfg(test)]
    fn held(&mut self) -> usize {
        crate::test_support::allocated(&mut self.write_pending)
            + crate::test_support::allocated(&mut self.read_content_buf)
    }

    fn is_tracking_xtls_app_data(&self) -> bool {
        self.filter.determined
            && self.filter.enable_xtls
            && match self.inner_tracker {
                InnerRecordTracker::Body {
                    content_type: 0x17,
                    is_v33: true,
                    ..
                } => true,
                InnerRecordTracker::Header { buf, len } if len > 0 => {
                    let check = (len as usize).min(TLS_APP_DATA_START.len());
                    buf[..check] == TLS_APP_DATA_START[..check]
                }
                _ => false,
            }
    }

    fn step_write_cursor(&mut self, input: &[u8]) -> CursorDecision {
        let mut pos = 0usize;
        let mut rec_start_in_input = 0usize;

        while pos < input.len() {
            match self.inner_tracker {
                InnerRecordTracker::Unsynced => break,
                InnerRecordTracker::Header { mut buf, mut len } => {
                    if len == 0 {
                        rec_start_in_input = pos;
                    }
                    let need = (5 - len as usize).min(input.len() - pos);
                    buf[len as usize..len as usize + need].copy_from_slice(&input[pos..pos + need]);
                    len += need as u8;
                    pos += need;

                    if (len >= 1 && !matches!(buf[0], 0x14..=0x17))
                        || (len >= 2 && buf[1] != 0x03)
                        || (len >= 3 && buf[2] > 0x04)
                    {
                        self.inner_tracker = InnerRecordTracker::Unsynced;
                        break;
                    }
                    if len < 5 {
                        self.inner_tracker = InnerRecordTracker::Header { buf, len };
                        break;
                    }

                    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
                    if rec_len == 0 {
                        self.inner_tracker = InnerRecordTracker::Unsynced;
                        break;
                    }
                    self.inner_tracker = InnerRecordTracker::Body {
                        content_type: buf[0],
                        is_v33: buf[1] == 0x03 && buf[2] == 0x03,
                        remaining: rec_len,
                    };
                }
                InnerRecordTracker::Body {
                    content_type,
                    is_v33,
                    remaining,
                } => {
                    let avail = input.len() - pos;
                    if avail < remaining {
                        self.inner_tracker = InnerRecordTracker::Body {
                            content_type,
                            is_v33,
                            remaining: remaining - avail,
                        };
                        break;
                    }

                    pos += remaining;
                    self.inner_tracker = InnerRecordTracker::Header {
                        buf: [0; 5],
                        len: 0,
                    };

                    // Before `ServerHello` is determined, inner `0x17` records
                    // (e.g. TLS 1.3 0-RTT Early Data) stay on `CMD_PADDING_CONTINUE`
                    // so uplink does not forfeit XTLS direct splice prematurely.
                    if content_type == 0x17 && is_v33 && self.filter.determined {
                        if self.filter.enable_xtls {
                            return CursorDecision::SpliceDirect {
                                pre_end: rec_start_in_input,
                                end: pos,
                            };
                        }
                        return CursorDecision::EndAtRecord {
                            pre_end: rec_start_in_input,
                            end: pos,
                        };
                    }
                }
            }
        }

        if self.filter.packets_to_filter == 0 && !self.is_tracking_xtls_app_data() {
            CursorDecision::FallbackEnd
        } else {
            CursorDecision::ContinueAll
        }
    }

    fn emit_reshaped_frames(&mut self, slice: &[u8], final_cmd: u8, long_padding: bool) {
        if slice.is_empty() {
            return;
        }
        let chunks = reshape_chunks(slice);
        let last = chunks.len() - 1;
        for (idx, &chunk) in chunks.iter().enumerate() {
            let cmd = if idx == last {
                final_cmd
            } else {
                CMD_PADDING_CONTINUE
            };
            append_vision_frame(
                &mut self.write_pending,
                &mut self.write_uuid_pending,
                &self.uuid,
                cmd,
                chunk,
                long_padding,
            );
        }
    }

    /// Encodes up to `input.len()` bytes in place onto `self.write_pending`,
    /// returning the exact byte count consumed (`1..=input.len()`).
    fn encode_padded_slice(&mut self, input: &[u8]) -> usize {
        debug_assert!(!input.is_empty());
        if self.write_vless_resp_pending {
            self.write_pending.extend_from_slice(&[VLESS_VERSION, 0x00]);
            self.write_vless_resp_pending = false;
        }

        self.filter.filter(input);
        let long_padding = self.filter.is_tls;

        match self.step_write_cursor(input) {
            CursorDecision::ContinueAll => {
                self.emit_reshaped_frames(input, CMD_PADDING_CONTINUE, long_padding);
                input.len()
            }
            CursorDecision::SpliceDirect { pre_end, end } => {
                if pre_end > 0 {
                    self.emit_reshaped_frames(&input[..pre_end], CMD_PADDING_CONTINUE, true);
                }
                self.emit_reshaped_frames(&input[pre_end..end], CMD_PADDING_DIRECT, true);
                self.switch_write_direct_after_flush = true;
                end
            }
            CursorDecision::EndAtRecord { pre_end, end } => {
                if pre_end > 0 {
                    self.emit_reshaped_frames(
                        &input[..pre_end],
                        CMD_PADDING_CONTINUE,
                        long_padding,
                    );
                }
                self.emit_reshaped_frames(&input[pre_end..end], CMD_PADDING_END, long_padding);
                self.write_mode = WriteMode::Unpadded;
                if end < input.len() {
                    self.write_pending.extend_from_slice(&input[end..]);
                }
                input.len()
            }
            CursorDecision::FallbackEnd => {
                let chunks = reshape_chunks(input);
                append_vision_frame(
                    &mut self.write_pending,
                    &mut self.write_uuid_pending,
                    &self.uuid,
                    CMD_PADDING_END,
                    chunks[0],
                    long_padding,
                );
                self.write_mode = WriteMode::Unpadded;
                for &tail in &chunks[1..] {
                    self.write_pending.extend_from_slice(tail);
                }
                input.len()
            }
        }
    }

    fn finalize_read_cmd(&mut self, cmd: u8) -> io::Result<()> {
        match cmd {
            CMD_PADDING_CONTINUE => {
                self.read_phase = ReadPhase::VisionHeader {
                    buf: [0; VISION_MAX_HEADER],
                    read: 0,
                    need: 5,
                    expect_uuid: false,
                };
                Ok(())
            }
            CMD_PADDING_END => {
                // Do NOT reset `self.filter`: peer ending downlink padding early
                // must never wipe this side's write-direction XTLS filter state.
                self.read_phase = ReadPhase::PassThrough;
                Ok(())
            }
            CMD_PADDING_DIRECT => {
                self.inner.enter_read_direct();
                self.read_phase = ReadPhase::PassThrough;
                Ok(())
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown XTLS Vision command {other}"),
            )),
        }
    }

    fn poll_drain_write_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_pending.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_pending) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "outer stream closed during Vision write",
                    )));
                }
                Poll::Ready(Ok(written)) => self.write_pending.advance(written),
            }
        }
        // Written, and so let go of: a stream pads its first few writes and
        // may then wait for as long as it lives, and what it kept was as
        // large as the largest of them.
        self.write_pending = BytesMut::new();
        if self.switch_write_direct_after_flush {
            match Pin::new(&mut self.inner).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    self.switch_write_direct_after_flush = false;
                    self.inner.enter_write_direct();
                    self.write_mode = WriteMode::Direct;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: SpliceableStream> AsyncRead for VisionStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if !this.read_content_buf.is_empty() {
            let take = this.read_content_buf.len().min(buf.remaining());
            buf.put_slice(&this.read_content_buf[..take]);
            this.read_content_buf.advance(take);
            if this.read_content_buf.is_empty() {
                this.read_content_buf = BytesMut::new();
            }
            return Poll::Ready(Ok(()));
        }

        loop {
            match &mut this.read_phase {
                ReadPhase::PassThrough => {
                    if matches!(this.write_mode, WriteMode::Padding)
                        && this.filter.needs_read_inspection()
                    {
                        let before = buf.filled().len();
                        let poll = Pin::new(&mut this.inner).poll_read(cx, buf);
                        if let Poll::Ready(Ok(())) = &poll {
                            let filled = &buf.filled()[before..];
                            if !filled.is_empty() {
                                this.filter.filter(filled);
                            }
                        }
                        return poll;
                    }
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
                ReadPhase::VlessRespHeader { buf: hdr, read } => {
                    while *read < 2 {
                        let mut rb = ReadBuf::new(&mut hdr[*read..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Ready(Ok(())) => {
                                let got = rb.filled().len();
                                if got == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "EOF before VLESS Vision response header",
                                    )));
                                }
                                *read += got;
                            }
                        }
                    }
                    if hdr[0] != VLESS_VERSION {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unexpected VLESS response version {}", hdr[0]),
                        )));
                    }
                    let addons_len = hdr[1] as usize;
                    this.read_phase = if addons_len == 0 {
                        ReadPhase::VisionHeader {
                            buf: [0; VISION_MAX_HEADER],
                            read: 0,
                            need: VISION_MAX_HEADER,
                            expect_uuid: true,
                        }
                    } else {
                        ReadPhase::VlessRespAddons {
                            remaining: addons_len,
                        }
                    };
                }
                ReadPhase::VlessRespAddons { remaining } => {
                    let mut discard = [0_u8; 256];
                    while *remaining > 0 {
                        let want = (*remaining).min(discard.len());
                        let mut rb = ReadBuf::new(&mut discard[..want]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Ready(Ok(())) => {
                                let got = rb.filled().len();
                                if got == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated VLESS Vision response addons",
                                    )));
                                }
                                *remaining -= got;
                            }
                        }
                    }
                    this.read_phase = ReadPhase::VisionHeader {
                        buf: [0; VISION_MAX_HEADER],
                        read: 0,
                        need: VISION_MAX_HEADER,
                        expect_uuid: true,
                    };
                }
                ReadPhase::VisionHeader {
                    buf: hdr,
                    read,
                    need,
                    expect_uuid,
                } => {
                    let need_val = *need;
                    let check_uuid = *expect_uuid;
                    while *read < need_val {
                        let mut rb = ReadBuf::new(&mut hdr[*read..need_val]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Ready(Ok(())) => {
                                let got = rb.filled().len();
                                if got == 0 {
                                    if *read == 0 {
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated XTLS Vision frame header",
                                    )));
                                }
                                *read += got;
                            }
                        }
                    }

                    let offset = if check_uuid {
                        if verify_slices_are_equal(&hdr[..16], &this.uuid).is_err() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "XTLS Vision peer presented mismatched UUID",
                            )));
                        }
                        16
                    } else {
                        0
                    };
                    let cmd = hdr[offset];
                    if !matches!(
                        cmd,
                        CMD_PADDING_CONTINUE | CMD_PADDING_END | CMD_PADDING_DIRECT
                    ) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unknown XTLS Vision command {cmd}"),
                        )));
                    }
                    let content_len =
                        u16::from_be_bytes([hdr[offset + 1], hdr[offset + 2]]) as usize;
                    let padding_len =
                        u16::from_be_bytes([hdr[offset + 3], hdr[offset + 4]]) as usize;

                    if content_len > 0 {
                        this.read_phase = ReadPhase::VisionContent {
                            remaining_content: content_len,
                            remaining_padding: padding_len,
                            cmd,
                        };
                    } else if padding_len > 0 {
                        this.read_phase = ReadPhase::VisionPadding {
                            remaining_padding: padding_len,
                            cmd,
                        };
                    } else {
                        this.finalize_read_cmd(cmd)?;
                    }
                }
                ReadPhase::VisionContent {
                    remaining_content,
                    remaining_padding,
                    cmd,
                } => {
                    let rem_c = *remaining_content;
                    let rem_p = *remaining_padding;
                    let cmd_val = *cmd;

                    if this.filter.needs_read_inspection() && buf.remaining() < rem_c {
                        // Pull up to a whole Vision chunk so `TlsFilter` sees a
                        // complete `ServerHello` even if caller passed a tiny slice.
                        let want = rem_c.min(XRAY_BUF_SIZE);
                        let mut scratch = [0_u8; XRAY_BUF_SIZE];
                        let mut rb = ReadBuf::new(&mut scratch[..want]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Ready(Ok(())) => {
                                let filled = rb.filled();
                                if filled.is_empty() {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated XTLS Vision frame content",
                                    )));
                                }
                                let got = filled.len();
                                this.filter.filter(filled);
                                let new_rem = rem_c - got;
                                if new_rem > 0 {
                                    this.read_phase = ReadPhase::VisionContent {
                                        remaining_content: new_rem,
                                        remaining_padding: rem_p,
                                        cmd: cmd_val,
                                    };
                                } else if rem_p > 0 {
                                    this.read_phase = ReadPhase::VisionPadding {
                                        remaining_padding: rem_p,
                                        cmd: cmd_val,
                                    };
                                } else {
                                    this.finalize_read_cmd(cmd_val)?;
                                }

                                let direct_copy = got.min(buf.remaining());
                                buf.put_slice(&filled[..direct_copy]);
                                if direct_copy < got {
                                    this.read_content_buf
                                        .extend_from_slice(&filled[direct_copy..]);
                                }
                                return Poll::Ready(Ok(()));
                            }
                        }
                    } else {
                        let want = rem_c.min(buf.remaining());
                        let before = buf.filled().len();
                        let slice = buf.initialize_unfilled_to(want);
                        let mut limited = ReadBuf::new(slice);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut limited) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Ready(Ok(())) => {
                                let got = limited.filled().len();
                                if got == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated XTLS Vision frame content",
                                    )));
                                }
                                buf.advance(got);
                                if this.filter.needs_read_inspection() {
                                    this.filter.filter(&buf.filled()[before..before + got]);
                                }
                                let new_rem = rem_c - got;
                                if new_rem > 0 {
                                    this.read_phase = ReadPhase::VisionContent {
                                        remaining_content: new_rem,
                                        remaining_padding: rem_p,
                                        cmd: cmd_val,
                                    };
                                } else if rem_p > 0 {
                                    this.read_phase = ReadPhase::VisionPadding {
                                        remaining_padding: rem_p,
                                        cmd: cmd_val,
                                    };
                                } else {
                                    this.finalize_read_cmd(cmd_val)?;
                                }
                                return Poll::Ready(Ok(()));
                            }
                        }
                    }
                }
                ReadPhase::VisionPadding {
                    remaining_padding,
                    cmd,
                } => {
                    let cmd_val = *cmd;
                    let mut discard = [0_u8; 2048];
                    while *remaining_padding > 0 {
                        let want = (*remaining_padding).min(discard.len());
                        let mut rb = ReadBuf::new(&mut discard[..want]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Ready(Ok(())) => {
                                let got = rb.filled().len();
                                if got == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated XTLS Vision frame padding",
                                    )));
                                }
                                *remaining_padding -= got;
                            }
                        }
                    }
                    this.finalize_read_cmd(cmd_val)?;
                }
            }
        }
    }
}

impl<S: SpliceableStream> AsyncWrite for VisionStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this.poll_drain_write_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }

        match this.write_mode {
            WriteMode::Direct | WriteMode::Unpadded => {
                Pin::new(&mut this.inner).poll_write(cx, buf)
            }
            WriteMode::Padding => {
                if buf.is_empty() {
                    return Poll::Ready(Ok(0));
                }
                let capped = &buf[..buf.len().min(MAX_PADDING_WRITE_BYTES)];
                let consumed = this.encode_padded_slice(capped);
                // Best-effort drain immediately; any remainder drains on flush/next write.
                match this.poll_drain_write_pending(cx) {
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) | Poll::Pending => {}
                }
                Poll::Ready(Ok(consumed))
            }
        }
    }

    fn is_write_vectored(&self) -> bool {
        matches!(self.write_mode, WriteMode::Direct | WriteMode::Unpadded)
            && self.write_pending.is_empty()
            && self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this.poll_drain_write_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        match this.write_mode {
            WriteMode::Direct | WriteMode::Unpadded => {
                Pin::new(&mut this.inner).poll_write_vectored(cx, bufs)
            }
            WriteMode::Padding => {
                let first = bufs
                    .iter()
                    .find(|slice| !slice.is_empty())
                    .map_or(&[][..], |slice| &**slice);
                Pin::new(this).poll_write(cx, first)
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_write_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_vless_resp_pending {
            // Upstream closed cleanly with 0 downlink bytes: still emit the
            // `[0x00, 0x00]` VLESS response header + an authenticated empty
            // `CMD_PADDING_END` frame so the client distinguishes a valid
            // 0-byte response from an unauthenticated / failed-dial disconnect.
            this.write_vless_resp_pending = false;
            this.write_pending.extend_from_slice(&[VLESS_VERSION, 0x00]);
            append_vision_frame(
                &mut this.write_pending,
                &mut this.write_uuid_pending,
                &this.uuid,
                CMD_PADDING_END,
                &[],
                true,
            );
            this.write_mode = WriteMode::Unpadded;
        }
        match this.poll_drain_write_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        if !this.shutdown_flushed {
            match Pin::new(&mut this.inner).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => this.shutdown_flushed = true,
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use tokio::io::{duplex, AsyncReadExt, DuplexStream};

    use super::*;

    #[derive(Clone, Default)]
    struct SpliceFlags {
        read_direct: Arc<AtomicBool>,
        write_direct: Arc<AtomicBool>,
    }

    struct MockSpliceable {
        io: DuplexStream,
        flags: SpliceFlags,
    }

    impl MockSpliceable {
        fn pair(buf_size: usize) -> ((Self, SpliceFlags), (Self, SpliceFlags)) {
            let (a, b) = duplex(buf_size);
            let fa = SpliceFlags::default();
            let fb = SpliceFlags::default();
            (
                (
                    Self {
                        io: a,
                        flags: fa.clone(),
                    },
                    fa,
                ),
                (
                    Self {
                        io: b,
                        flags: fb.clone(),
                    },
                    fb,
                ),
            )
        }
    }

    impl SpliceableStream for MockSpliceable {
        fn enter_read_direct(&mut self) {
            self.flags.read_direct.store(true, Ordering::SeqCst);
        }

        fn enter_write_direct(&mut self) {
            self.flags.write_direct.store(true, Ordering::SeqCst);
        }
    }

    impl AsyncRead for MockSpliceable {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for MockSpliceable {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.io).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_shutdown(cx)
        }
    }

    fn make_server_hello(total_sh_body: usize, cipher: u16, tls13: bool) -> Vec<u8> {
        assert!(total_sh_body >= 81);
        let rec_len = 4 + total_sh_body;
        let mut sh = vec![0_u8; 5 + rec_len];
        sh[0..3].copy_from_slice(&TLS_SERVER_HELLO_START);
        sh[3..5].copy_from_slice(&(rec_len as u16).to_be_bytes());
        sh[5] = TLS_HANDSHAKE_SERVER_HELLO;
        sh[6] = ((total_sh_body >> 16) & 0xff) as u8;
        sh[7] = ((total_sh_body >> 8) & 0xff) as u8;
        sh[8] = (total_sh_body & 0xff) as u8;
        sh[9..11].copy_from_slice(&[0x03, 0x03]);
        sh[43] = 32; // session_id_len = 32 -> cipher at 76..78
        sh[76..78].copy_from_slice(&cipher.to_be_bytes());
        let ext_len = total_sh_body - 2 - 32 - 1 - 32 - 2 - 1 - 2;
        sh[79..81].copy_from_slice(&(ext_len as u16).to_be_bytes());
        if tls13 {
            let at = sh.len() - TLS13_SUPPORTED_VERSIONS.len();
            sh[at..].copy_from_slice(&TLS13_SUPPORTED_VERSIONS);
        }
        sh
    }

    #[test]
    fn is_complete_tls_app_record_validates_single_multi_and_partial_records() {
        let mut single = vec![0x17, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4];
        assert!(is_complete_tls_app_record(&single));
        assert!(!is_complete_tls_app_record(&single[..8]));
        single.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x02, 5, 6]);
        assert!(is_complete_tls_app_record(&single));
        let ccs = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
        assert!(!is_complete_tls_app_record(&ccs));
    }

    #[test]
    fn reshape_chunks_splits_over_8171_preferring_tls_app_data_boundary() {
        let mut buf = vec![0x11_u8; 10_000];
        buf[6000] = 0x17;
        buf[6001] = 0x03;
        buf[6002] = 0x03;
        let chunks = reshape_chunks(&buf);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].len(), 6000);
        assert_eq!(chunks[1].len(), 4000);
        assert!(chunks[1].starts_with(&TLS_APP_DATA_START));

        let plain = vec![0x22_u8; 9000];
        let chunks = reshape_chunks(&plain);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].len(), 4096);
        assert_eq!(chunks[1].len(), 4904);

        let bigger = vec![0x33_u8; 13_000];
        let chunks = reshape_chunks(&bigger);
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].len(), 4096);
        assert_eq!(chunks[1].len(), 4096);
        assert_eq!(chunks[2].len(), 4808);
    }

    #[test]
    fn tls_filter_supports_pq_server_hello_u24_bounds_and_preserves_packet_counter() {
        // 1. ~1.35 KiB hybrid PQ (`X25519MLKEM768`) TLS 1.3 ServerHello split
        //    across 7 chunks (with `supported_versions` past byte 1300) is
        //    detected cleanly and does NOT zero `packets_to_filter`.
        let pq_sh = make_server_hello(1350, 0x1301, true);
        let mut f_pq = TlsFilter::default();
        for piece in pq_sh.chunks(200) {
            f_pq.filter(piece);
        }
        assert!(f_pq.is_tls && f_pq.is_tls12_or_above && f_pq.determined && f_pq.enable_xtls);
        assert_eq!(f_pq.packets_to_filter, 1, "must not zero packets_to_filter");
        assert_eq!(f_pq.server_hello_buf.capacity(), 0);

        // 2. TLS 1.3 CCM-8 (0x1305) is rejected for XTLS splice.
        let mut f_ccm8 = TlsFilter::default();
        f_ccm8.filter(&make_server_hello(86, 0x1305, true));
        assert!(f_ccm8.determined && !f_ccm8.enable_xtls);
        assert_eq!(f_ccm8.packets_to_filter, 7);

        // 3. Coalesced outer TLS record containing a TLS 1.2 ServerHello
        //    followed immediately by a `Certificate` handshake message that
        //    happens to contain `00 2b 00 02 03 04`: `u24(buf[6..9]) + 9`
        //    stops strictly at ServerHello's end!
        let mut coalesced = make_server_hello(86, 0xc02f, false);
        coalesced.extend_from_slice(&[0x0b, 0x00, 0x00, 0x0a, 1, 2, 3, 4]);
        coalesced.extend_from_slice(&TLS13_SUPPORTED_VERSIONS);
        let new_rec_len = (coalesced.len() - 5) as u16;
        coalesced[3..5].copy_from_slice(&new_rec_len.to_be_bytes());

        let mut f12 = TlsFilter::default();
        f12.filter(&coalesced);
        assert!(f12.is_tls && f12.is_tls12_or_above && f12.determined && !f12.enable_xtls);
        assert_eq!(f12.packets_to_filter, 7);
    }

    #[tokio::test]
    async fn vision_stream_tracks_fragmented_tls13_ccs_and_early_0rtt_without_losing_splice() {
        let uuid = [0x33_u8; 16];
        let ((client_io, client_flags), (mut server_raw, _)) = MockSpliceable::pair(128 * 1024);

        let mut ch = vec![0x16, 0x03, 0x01, 0x00, 0x10, 0x01];
        ch.resize(5 + 16, 0xaa);

        let server_task = tokio::spawn(async move {
            // Drain empty vless_header + ClientHello Vision frame.
            let mut uuid_got = [0_u8; 16];
            server_raw.read_exact(&mut uuid_got).await.unwrap();
            assert_eq!(uuid_got, uuid);
            let mut hdr = [0_u8; 5];
            server_raw.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], CMD_PADDING_CONTINUE);
            let c_len = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
            let p_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            let mut skip = vec![0_u8; c_len + p_len];
            server_raw.read_exact(&mut skip).await.unwrap();

            // Read 0-RTT Early Data (`0x17`) sent BEFORE ServerHello -> must be CONTINUE!
            server_raw.read_exact(&mut hdr).await.unwrap();
            assert_eq!(
                hdr[0], CMD_PADDING_CONTINUE,
                "0-RTT 0x17 before ServerHello must stay CMD_PADDING_CONTINUE"
            );
            let c_len = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
            let p_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            skip.resize(c_len + p_len, 0);
            server_raw.read_exact(&mut skip).await.unwrap();

            // Peer sends VLESS response header + an early `CMD_PADDING_END` frame
            // FIRST, followed by a 1.3 KiB PQ ServerHello in PassThrough!
            let mut resp = vec![VLESS_VERSION, 0x00];
            resp.extend_from_slice(&uuid);
            resp.extend_from_slice(&[CMD_PADDING_END, 0x00, 0x00, 0x00, 0x00]);
            resp.extend_from_slice(&make_server_hello(1300, 0x1301, true));
            server_raw.write_all(&resp).await.unwrap();
            server_raw.flush().await.unwrap();

            // Now read client uplink Vision frames until `CMD_PADDING_DIRECT`,
            // then verify coalesced raw bytes follow immediately!
            let mut unpadded = Vec::new();
            loop {
                server_raw.read_exact(&mut hdr).await.unwrap();
                let cmd = hdr[0];
                let c_len = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
                let p_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                let mut content = vec![0_u8; c_len];
                server_raw.read_exact(&mut content).await.unwrap();
                unpadded.extend_from_slice(&content);
                let mut pad = vec![0_u8; p_len];
                server_raw.read_exact(&mut pad).await.unwrap();
                if cmd == CMD_PADDING_DIRECT {
                    break;
                }
                assert_eq!(cmd, CMD_PADDING_CONTINUE);
            }
            let mut raw_tail = Vec::new();
            server_raw.read_to_end(&mut raw_tail).await.unwrap();
            (unpadded, raw_tail)
        });

        let mut client = VisionStream::connect(client_io, uuid, &[], &ch)
            .await
            .unwrap();

        // Send TLS 1.3 0-RTT Early Data (`0x17 0x03 0x03`) BEFORE ServerHello arrives.
        let early_0rtt = [0x17, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4];
        client.write_all(&early_0rtt).await.unwrap();
        client.flush().await.unwrap();
        assert_eq!(client.write_mode, WriteMode::Padding);

        // Read the peer's early `CMD_PADDING_END` + PQ TLS 1.3 ServerHello.
        let mut sh_sink = vec![0_u8; 1309];
        client.read_exact(&mut sh_sink).await.unwrap();
        assert!(client.filter.enable_xtls && client.filter.determined);

        // Build `[0x14 CCS (6B)] + [0x17 AppData1 (600B body)] + [0x17 AppData2 (20B body)]`.
        // Drip the first 605 bytes in 11 small fragments (> 8 packets!) and coalesce
        // the end of AppData1 with AppData2 in the final write!
        let mut flight = vec![0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
        flight.extend_from_slice(&[0x17, 0x03, 0x03, 0x02, 0x58]); // 600B
        flight.extend((0..600usize).map(|i| (i % 251) as u8));
        let first_app_end = flight.len();
        let mut second_app = vec![0x17, 0x03, 0x03, 0x00, 0x14];
        second_app.extend_from_slice(&[0xee_u8; 20]);
        flight.extend_from_slice(&second_app);

        let split_point = first_app_end - 12;
        for frag in flight[..split_point].chunks(50) {
            client.write_all(frag).await.unwrap();
            assert!(!client_flags.write_direct.load(Ordering::SeqCst));
        }
        // Final write straddles exact end of AppData1 + entire AppData2!
        client.write_all(&flight[split_point..]).await.unwrap();
        client.flush().await.unwrap();
        assert!(client_flags.write_direct.load(Ordering::SeqCst));
        assert_eq!(client.write_mode, WriteMode::Direct);
        assert_eq!(client.held(), 0);
        client.shutdown().await.unwrap();

        let (padded_part, raw_tail) = server_task.await.unwrap();
        assert_eq!(padded_part, &flight[..first_app_end]);
        assert_eq!(raw_tail, second_app);
    }

    /// A stream pads the first few packets of each direction, and most
    /// streams then wait: for a response, for the next request, for as long
    /// as a kept-alive connection lives. A stream held what it had padded
    /// until it stopped padding, so one that fell quiet first -- a request and
    /// a short answer, of anything but TLS 1.3 -- kept a buffer the size of
    /// its largest write, and one whose reader had less room than a frame
    /// kept the frame it had read ahead.
    #[tokio::test]
    async fn a_stream_that_waits_while_it_still_pads_holds_no_buffer() {
        let uuid = [0x42_u8; 16];
        let ((client_io, _), (server_io, _)) = MockSpliceable::pair(256 * 1024);
        // A frame each, so neither end has counted its eight packets.
        let request = vec![0x5a_u8; 8000];
        let response = vec![0xa5_u8; 6000];

        let mut client = VisionStream::connect(client_io, uuid, &[], &request)
            .await
            .unwrap();
        let mut server = VisionStream::accept(server_io, uuid);
        let mut taken = vec![0_u8; request.len()];
        server.read_exact(&mut taken).await.unwrap();
        assert_eq!(taken, request);
        server.write_all(&response).await.unwrap();
        server.flush().await.unwrap();

        // A reader with less room than the frame holds.
        let mut answered = Vec::new();
        let mut few = [0_u8; 100];
        while answered.len() < response.len() {
            let read = client.read(&mut few).await.unwrap();
            answered.extend_from_slice(&few[..read]);
        }
        assert_eq!(answered, response);
        client.write_all(&request).await.unwrap();
        client.flush().await.unwrap();
        server.read_exact(&mut taken).await.unwrap();

        for stream in [&mut client, &mut server] {
            assert_eq!(stream.write_mode, WriteMode::Padding);
            assert_eq!(stream.held(), 0);
        }
    }

    #[tokio::test]
    async fn fragmented_tls12_exits_padding_and_zero_byte_shutdown_distinguishes_clean_from_drop() {
        let uuid = [0x77_u8; 16];
        let ((client_io, client_flags), (server_io, server_flags)) =
            MockSpliceable::pair(128 * 1024);

        let server_task = tokio::spawn(async move {
            let mut server = VisionStream::accept(server_io, uuid);
            let mut ch = [0_u8; 21];
            server.read_exact(&mut ch).await.unwrap();
            // Send TLS 1.2 ServerHello.
            let sh12 = make_server_hello(86, 0xc02f, false);
            server.write_all(&sh12).await.unwrap();
            server.flush().await.unwrap();

            let mut received = Vec::new();
            server.read_to_end(&mut received).await.unwrap();
            assert!(!server_flags.read_direct.load(Ordering::SeqCst));
            received
        });

        let mut ch = vec![0x16, 0x03, 0x01, 0x00, 0x10, 0x01];
        ch.resize(21, 0xbb);
        let mut client = VisionStream::connect(client_io, uuid, &[], &ch)
            .await
            .unwrap();
        let mut sh_buf = [0_u8; 95];
        client.read_exact(&mut sh_buf).await.unwrap();
        assert!(client.filter.is_tls12_or_above && !client.filter.enable_xtls);

        // Continuously fragment a large TLS 1.2 record across 10 small writes so
        // no single write contains a complete record: must STILL exit Padding
        // via `CMD_PADDING_END` as soon as `packets_to_filter` hits 0!
        let mut tls12_rec = vec![0x17, 0x03, 0x03, 0x01, 0x90]; // 400B
        tls12_rec.extend_from_slice(&[0x5c_u8; 400]);
        for part in tls12_rec.chunks(35) {
            client.write_all(part).await.unwrap();
        }
        client.flush().await.unwrap();
        assert_eq!(client.write_mode, WriteMode::Unpadded);
        assert!(!client_flags.write_direct.load(Ordering::SeqCst));
        assert_eq!(client.held(), 0);
        client.shutdown().await.unwrap();

        let got = server_task.await.unwrap();
        assert_eq!(got, tls12_rec);

        // Zero-downlink clean `VisionStream::accept` shutdown emits `[0x00, 0x00]`
        // + authenticated `CMD_PADDING_END` so client reads clean `Ok(0)`.
        let ((c_io, _), (mut s_io, _)) = MockSpliceable::pair(16 * 1024);
        let s_zero = tokio::spawn(async move {
            // Drain client's empty initial frame first (`21B` + padding).
            let mut hdr = [0_u8; 21];
            s_io.read_exact(&mut hdr).await.unwrap();
            let pad_len = u16::from_be_bytes([hdr[19], hdr[20]]) as usize;
            let mut pad = vec![0_u8; pad_len];
            s_io.read_exact(&mut pad).await.unwrap();

            let mut accepted = VisionStream::accept(s_io, uuid);
            accepted.shutdown().await.unwrap();
        });
        let mut c_zero = VisionStream::connect(c_io, uuid, &[], &[]).await.unwrap();
        let mut out = Vec::new();
        c_zero.read_to_end(&mut out).await.unwrap();
        assert!(out.is_empty());
        s_zero.await.unwrap();

        // Conversely, an abrupt 0-byte outer EOF before VLESS response header
        // MUST fail with `UnexpectedEof` instead of masquerading as clean EOF.
        let ((c_drop_io, _), (s_drop_io, _)) = MockSpliceable::pair(16 * 1024);
        drop(s_drop_io);
        let ((c_eof_io, _), (s_eof_io, _)) = MockSpliceable::pair(16 * 1024);
        let s_dropper = tokio::spawn(async move {
            // Accept client connect write then drop without writing response header.
            let mut s_eof_io = s_eof_io;
            let mut drain = [0_u8; 2048];
            let _ = s_eof_io.read(&mut drain).await;
            drop(s_eof_io);
        });
        let mut c_eof = VisionStream::connect(c_eof_io, uuid, &[], &[])
            .await
            .unwrap();
        let mut probe = [0_u8; 8];
        let err = c_eof.read(&mut probe).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        s_dropper.await.unwrap();
        drop(c_drop_io);
    }
}
