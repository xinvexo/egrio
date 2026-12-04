//! AnyTLS session framing and the stream that borrows a session exclusively.
//!
//! Design invariants:
//! - Exclusive stream checkout: AnyTLS carries no per-stream `WINDOW_UPDATE`, so
//!   an active [`AnyTlsStream`] owns its [`SessionIo`] directly with zero channel
//!   copies or per-stream background tasks, returning healthy sessions to
//!   [`AnyTlsPool`] once the stream closes.
//! - Exact initial TLS record sizing (`pkt < stop`): each planned segment is
//!   sealed and flushed as an individual TLS record; once `pkt >= stop`, writes
//!   coalesce directly and release buffers above 8 KiB when drained.
//! - Concurrent read/write waker isolation: `poll_read` only touches the write
//!   half when answering a `cmdHeartRequest`, waking any parked writer via
//!   `write_waiter` so `tokio::io::split` halves never lose wakeups.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{ready, Context, Poll, Waker};
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::Sleep;

use super::codec::{
    append_data_frames, append_frame, append_frame_header, parse_server_version, FrameHeader,
    CMD_ALERT, CMD_FIN, CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_PSH, CMD_SERVER_SETTINGS,
    CMD_SETTINGS, CMD_SYN, CMD_SYNACK, CMD_UPDATE_PADDING_SCHEME, CMD_WASTE, HEADER_LEN,
    MAX_FRAME_PAYLOAD,
};
use super::padding::{PaddingScheme, PlannedAction, MAX_PADDING_SCHEME_BYTES};
use super::pool::AnyTlsPool;
use crate::egress::{EgressBinding, EgressRuntime};
use crate::outbound::{BoxedOutboundStream, ServerStream};
use crate::tls::ClientTlsStream;

const READ_CHUNK: usize = 8 * 1024;
const IDLE_WRITE_BUF_CAP: usize = 8 * 1024;
const MAX_PENDING_HEARTBEATS: usize = 8;
const MAX_ERROR_TEXT_BYTES: usize = 2048;

/// Externalized timeouts for deterministic testing without long wall-clock waits.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AnyTlsTimers {
    pub(crate) idle_check_interval: Duration,
    pub(crate) idle_timeout: Duration,
    pub(crate) synack_timeout: Duration,
    pub(crate) half_frame_timeout: Duration,
    pub(crate) recycle_fin_timeout: Duration,
}

impl Default for AnyTlsTimers {
    fn default() -> Self {
        Self {
            idle_check_interval: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(30),
            synack_timeout: Duration::from_secs(3),
            half_frame_timeout: Duration::from_secs(30),
            recycle_fin_timeout: Duration::from_secs(5),
        }
    }
}

/// Underlying carrier transport capable of re-registering bare `TcpStream`s onto
/// the current Tokio executor's I/O driver when a pooled session crosses queues.
pub(crate) enum MovableServerStream {
    Tcp(Option<TcpStream>),
    Chained(BoxedOutboundStream),
}

impl MovableServerStream {
    pub(crate) fn new(server: ServerStream) -> Self {
        match server {
            ServerStream::Tcp(tcp) => Self::Tcp(Some(tcp)),
            ServerStream::Chained(stream) => Self::Chained(stream),
        }
    }

    fn move_here(&mut self) -> io::Result<()> {
        if let Self::Tcp(slot) = self {
            let tcp = slot.take().ok_or(io::ErrorKind::NotConnected)?;
            *slot = Some(TcpStream::from_std(tcp.into_std()?)?);
        }
        Ok(())
    }
}

impl AsyncRead for MovableServerStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(Some(tcp)) => Pin::new(tcp).poll_read(cx, buf),
            Self::Tcp(None) => Poll::Ready(Err(io::ErrorKind::NotConnected.into())),
            Self::Chained(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MovableServerStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(Some(tcp)) => Pin::new(tcp).poll_write(cx, buf),
            Self::Tcp(None) => Poll::Ready(Err(io::ErrorKind::NotConnected.into())),
            Self::Chained(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(Some(tcp)) => Pin::new(tcp).poll_write_vectored(cx, bufs),
            Self::Tcp(None) => Poll::Ready(Err(io::ErrorKind::NotConnected.into())),
            Self::Chained(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Tcp(Some(tcp)) => tcp.is_write_vectored(),
            Self::Tcp(None) => false,
            Self::Chained(stream) => stream.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(Some(tcp)) => Pin::new(tcp).poll_flush(cx),
            Self::Tcp(None) => Poll::Ready(Err(io::ErrorKind::NotConnected.into())),
            Self::Chained(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(Some(tcp)) => Pin::new(tcp).poll_shutdown(cx),
            Self::Tcp(None) => Poll::Ready(Err(io::ErrorKind::NotConnected.into())),
            Self::Chained(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum FrameBodyState {
    /// Stream payload for `sid`.
    Data { sid: u32, remaining: usize },
    /// Discard `remaining` bytes (`CMD_WASTE` or stale `sid` data).
    Discard { remaining: usize },
    /// Accumulate bounded control payload (`cap_limit`), discarding any excess.
    Control {
        cmd: u8,
        sid: u32,
        remaining: usize,
        cap_limit: usize,
    },
}

pub(crate) struct SessionIo {
    pub(crate) io: ClientTlsStream<MovableServerStream>,
    pub(crate) seq: u64,
    pub(crate) next_sid: u32,
    pub(crate) peer_version: u8,
    /// Whether a complete AnyTLS frame header has arrived. A carrier that
    /// closes before its first frame is the protocol's authentication failure
    /// path and is reported as an ordinary truncated session.
    received_frame: bool,
    pub(crate) pkt_counter: u32,
    pub(crate) send_padding: bool,
    pub(crate) pinned_padding: bool,
    pub(crate) padding: Arc<ArcSwap<PaddingScheme>>,
    pub(crate) pending_settings: Option<Vec<u8>>,
    pub(crate) binding: EgressBinding,
    pub(super) network: u64,
    pub(crate) runtime_id: Option<tokio::runtime::Id>,
    pub(crate) awake: i64,
    pub(crate) poisoned: bool,

    read_buf: BytesMut,
    body_state: Option<FrameBodyState>,
    control_buf: Vec<u8>,

    /// Planned TLS records during `pkt < stop`; each entry is written completely
    /// and flushed before the next so its TLS record boundary is preserved.
    write_records: VecDeque<BytesMut>,
    record_needs_flush: bool,
    /// Unsplit coalescing write buffer used once `pkt >= stop`.
    write_buf: BytesMut,
    plan_scratch: Vec<PlannedAction>,

    pending_heartbeats: VecDeque<u32>,
    heartbeat_unflushed: bool,
    write_waiter: Option<Waker>,
}

impl SessionIo {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        io: ClientTlsStream<MovableServerStream>,
        seq: u64,
        pinned_padding: bool,
        padding: Arc<ArcSwap<PaddingScheme>>,
        settings_payload: Vec<u8>,
        binding: EgressBinding,
        network: u64,
    ) -> Self {
        Self {
            io,
            seq,
            next_sid: 0,
            peer_version: 0,
            received_frame: false,
            pkt_counter: 0,
            send_padding: true,
            pinned_padding,
            padding,
            pending_settings: Some(settings_payload),
            binding,
            network,
            runtime_id: tokio::runtime::Handle::try_current().ok().map(|h| h.id()),
            awake: crate::suspension::mark(),
            poisoned: false,
            read_buf: BytesMut::new(),
            body_state: None,
            control_buf: Vec::new(),
            write_records: VecDeque::new(),
            record_needs_flush: false,
            write_buf: BytesMut::new(),
            plan_scratch: Vec::new(),
            pending_heartbeats: VecDeque::new(),
            heartbeat_unflushed: false,
            write_waiter: None,
        }
    }

    fn has_unwritten_bytes(&self) -> bool {
        !self.write_records.is_empty() || self.record_needs_flush || !self.write_buf.is_empty()
    }

    fn enqueue_fin(&mut self, sid: u32) {
        let mut fin = BytesMut::with_capacity(HEADER_LEN);
        append_frame_header(&mut fin, CMD_FIN, sid, 0);
        self.enqueue_burst(fin);
    }

    fn at_clean_read_boundary(&self) -> bool {
        self.read_buf.is_empty() && self.body_state.is_none()
    }

    fn release_drained_read_buf(&mut self) {
        if self.read_buf.is_empty() && self.body_state.is_none() {
            self.read_buf = BytesMut::new();
        }
    }

    /// Formats one logical AnyTLS write burst through the active `PaddingScheme`
    /// (while `pkt < stop`) or appends directly to `write_buf` (`pkt >= stop`).
    pub(crate) fn enqueue_burst(&mut self, mut burst: BytesMut) {
        if let Some(settings) = self.pending_settings.take() {
            let mut combined = BytesMut::with_capacity(HEADER_LEN + settings.len() + burst.len());
            append_frame(&mut combined, CMD_SETTINGS, 0, &settings);
            combined.extend_from_slice(&burst);
            burst = combined;
        }
        if burst.is_empty() {
            return;
        }

        if self.send_padding {
            self.pkt_counter = self.pkt_counter.saturating_add(1);
            let pkt = self.pkt_counter;
            let scheme = self.padding.load();
            if pkt < scheme.stop() {
                scheme.sample_packet_plan(pkt, &mut self.plan_scratch);
                if self.plan_scratch.is_empty() {
                    self.write_records.push_back(burst);
                    return;
                }
                for idx in 0..self.plan_scratch.len() {
                    match self.plan_scratch[idx] {
                        PlannedAction::CheckMark => {
                            if burst.is_empty() {
                                break;
                            }
                        }
                        PlannedAction::Chunk(target_len) => {
                            let rem = burst.len();
                            if rem > target_len {
                                self.write_records.push_back(burst.split_to(target_len));
                            } else if rem > 0 {
                                let mut record = std::mem::take(&mut burst);
                                if target_len > rem + HEADER_LEN {
                                    let pad_len = target_len - rem - HEADER_LEN;
                                    let pad_u16 = pad_len.min(u16::MAX as usize) as u16;
                                    append_frame_header(&mut record, CMD_WASTE, 0, pad_u16);
                                    record.resize(record.len() + usize::from(pad_u16), 0);
                                }
                                self.write_records.push_back(record);
                            } else {
                                let pad_u16 = target_len.min(u16::MAX as usize) as u16;
                                let mut record =
                                    BytesMut::with_capacity(HEADER_LEN + usize::from(pad_u16));
                                append_frame_header(&mut record, CMD_WASTE, 0, pad_u16);
                                record.resize(HEADER_LEN + usize::from(pad_u16), 0);
                                self.write_records.push_back(record);
                            }
                        }
                    }
                }
                if !burst.is_empty() {
                    self.write_records.push_back(burst);
                }
                return;
            }
            self.send_padding = false;
            self.plan_scratch = Vec::new();
        }

        // Every burst follows the preceding drain. Its buffer can go straight
        // to TLS, including the first burst that no longer requires padding.
        debug_assert!(self.write_buf.is_empty());
        self.write_buf = burst;
    }

    fn poll_drain_writes(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.record_needs_flush {
                ready!(Pin::new(&mut self.io).poll_flush(cx)).inspect_err(|_| {
                    self.poisoned = true;
                })?;
                self.record_needs_flush = false;
            }
            if let Some(front) = self.write_records.front_mut() {
                while !front.is_empty() {
                    let n = match Pin::new(&mut self.io).poll_write(cx, front) {
                        Poll::Ready(Ok(n)) => n,
                        Poll::Ready(Err(err)) => {
                            self.poisoned = true;
                            return Poll::Ready(Err(err));
                        }
                        Poll::Pending => return Poll::Pending,
                    };
                    if n == 0 {
                        self.poisoned = true;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "AnyTLS underlying TLS stream closed on write",
                        )));
                    }
                    front.advance(n);
                }
                self.write_records.pop_front();
                self.record_needs_flush = true;
                continue;
            }

            while !self.write_buf.is_empty() {
                let n = match Pin::new(&mut self.io).poll_write(cx, &self.write_buf) {
                    Poll::Ready(Ok(n)) => n,
                    Poll::Ready(Err(err)) => {
                        self.poisoned = true;
                        return Poll::Ready(Err(err));
                    }
                    Poll::Pending => return Poll::Pending,
                };
                if n == 0 {
                    self.poisoned = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "AnyTLS underlying TLS stream closed on write",
                    )));
                }
                self.write_buf.advance(n);
            }

            if let Some(hb_sid) = self.pending_heartbeats.pop_front() {
                let mut frame = BytesMut::with_capacity(HEADER_LEN);
                append_frame_header(&mut frame, CMD_HEART_RESPONSE, hb_sid, 0);
                self.enqueue_burst(frame);
                self.heartbeat_unflushed = true;
                continue;
            }

            if self.write_buf.is_empty()
                && (self.write_buf.try_reclaim(IDLE_WRITE_BUF_CAP + 1)
                    || self.write_buf.capacity() > IDLE_WRITE_BUF_CAP)
            {
                self.write_buf = BytesMut::new();
            }
            return Poll::Ready(Ok(()));
        }
    }

    fn poll_send_heartbeats(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.pending_heartbeats.is_empty() && !self.heartbeat_unflushed {
            return Ok(());
        }
        let sent = match self.poll_drain_writes(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.io).poll_flush(cx),
            unsent => unsent,
        };
        if let Some(writer) = self.write_waiter.take() {
            if !writer.will_wake(cx.waker()) {
                writer.wake();
            }
        }
        match sent {
            Poll::Ready(Ok(())) => {
                self.heartbeat_unflushed = false;
                Ok(())
            }
            Poll::Pending => Ok(()),
            Poll::Ready(Err(err)) => {
                self.poisoned = true;
                Err(err)
            }
        }
    }

    fn queue_heartbeat_reply(&mut self, sid: u32) {
        if self.pending_heartbeats.len() >= MAX_PENDING_HEARTBEATS {
            self.pending_heartbeats.pop_front();
        }
        self.pending_heartbeats.push_back(sid);
    }

    /// Processes a completed control frame payload. Returns `Some(Err)` when the
    /// active stream `active_sid` (or the whole session) must fail.
    fn finish_control_frame(
        &mut self,
        cmd: u8,
        sid: u32,
        active_sid: Option<u32>,
        cleared_synack: &mut bool,
    ) -> Option<io::Error> {
        let payload = std::mem::take(&mut self.control_buf);
        match cmd {
            CMD_SERVER_SETTINGS => {
                if let Some(ver) = parse_server_version(&payload) {
                    self.peer_version = ver;
                }
                None
            }
            CMD_UPDATE_PADDING_SCHEME => {
                if !self.pinned_padding {
                    if let Ok(updated) = PaddingScheme::parse(&payload) {
                        self.padding.store(Arc::new(updated));
                    }
                }
                None
            }
            CMD_SYNACK => {
                if active_sid == Some(sid) {
                    *cleared_synack = true;
                    if !payload.is_empty() {
                        let text = String::from_utf8_lossy(&payload);
                        return Some(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            format!("AnyTLS remote: {text}"),
                        ));
                    }
                }
                None
            }
            CMD_ALERT => {
                self.poisoned = true;
                let text = String::from_utf8_lossy(&payload);
                log::warn!("AnyTLS server alert: {text}");
                Some(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("AnyTLS server alert: {text}"),
                ))
            }
            _ => None,
        }
    }

    fn poll_fill_read_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        self.read_buf.reserve(READ_CHUNK);
        let spare = self.read_buf.spare_capacity_mut();
        let limit = spare.len().min(READ_CHUNK);
        let mut rb = ReadBuf::uninit(&mut spare[..limit]);
        match Pin::new(&mut self.io).poll_read(cx, &mut rb) {
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                // SAFETY: `poll_read` initialized `n` bytes at the start of `spare`.
                unsafe { self.read_buf.set_len(self.read_buf.len() + n) };
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(err)) => {
                self.poisoned = true;
                Poll::Ready(Err(err))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    /// Non-blocking liveness & control-frame drain before reusing an idle session
    /// from [`AnyTlsPool`]: consumes any late `CMD_SERVER_SETTINGS`,
    /// `CMD_UPDATE_PADDING_SCHEME`, `CMD_WASTE`, or closed-stream `CMD_FIN`/`CMD_PSH`,
    /// and rejects sessions that received EOF, `CMD_ALERT`, or a partial stalled frame.
    pub(super) fn ready_for_reuse(&mut self) -> bool {
        if crate::suspension::slept_since(self.awake) {
            return false;
        }
        let current = tokio::runtime::Handle::current().id();
        if self.runtime_id != Some(current) {
            if self.io.transport_mut().move_here().is_err() {
                return false;
            }
            self.runtime_id = Some(current);
        }
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            while let Some(state) = self.body_state {
                match state {
                    FrameBodyState::Data { remaining, .. }
                    | FrameBodyState::Discard { remaining } => {
                        let take = self.read_buf.len().min(remaining);
                        self.read_buf.advance(take);
                        let left = remaining - take;
                        self.body_state =
                            (left > 0).then_some(FrameBodyState::Discard { remaining: left });
                        if left > 0 {
                            break;
                        }
                    }
                    FrameBodyState::Control {
                        cmd,
                        sid,
                        remaining,
                        cap_limit,
                    } => {
                        let take = self.read_buf.len().min(remaining);
                        let keep = take.min(cap_limit.saturating_sub(self.control_buf.len()));
                        self.control_buf.extend_from_slice(&self.read_buf[..keep]);
                        self.read_buf.advance(take);
                        let left = remaining - take;
                        if left > 0 {
                            self.body_state = Some(FrameBodyState::Control {
                                cmd,
                                sid,
                                remaining: left,
                                cap_limit,
                            });
                            break;
                        }
                        self.body_state = None;
                        let mut dummy = false;
                        if self
                            .finish_control_frame(cmd, sid, None, &mut dummy)
                            .is_some()
                        {
                            return false;
                        }
                    }
                }
            }

            if self.body_state.is_none() && self.read_buf.len() >= HEADER_LEN {
                let mut hdr_bytes = [0_u8; HEADER_LEN];
                hdr_bytes.copy_from_slice(&self.read_buf[..HEADER_LEN]);
                self.read_buf.advance(HEADER_LEN);
                let hdr = FrameHeader::decode(hdr_bytes);
                let len = usize::from(hdr.len);
                match hdr.cmd {
                    CMD_WASTE | CMD_PSH | CMD_FIN | CMD_SYNACK | CMD_HEART_RESPONSE => {
                        if len > 0 {
                            self.body_state = Some(FrameBodyState::Discard { remaining: len });
                        }
                    }
                    CMD_HEART_REQUEST => {
                        if len != 0 {
                            return false;
                        }
                        self.queue_heartbeat_reply(hdr.sid);
                    }
                    CMD_SERVER_SETTINGS => {
                        self.control_buf.clear();
                        if len == 0 {
                            continue;
                        }
                        self.body_state = Some(FrameBodyState::Control {
                            cmd: hdr.cmd,
                            sid: hdr.sid,
                            remaining: len,
                            cap_limit: 1024,
                        });
                    }
                    CMD_UPDATE_PADDING_SCHEME => {
                        self.control_buf.clear();
                        if len == 0 {
                            continue;
                        }
                        self.body_state = Some(FrameBodyState::Control {
                            cmd: hdr.cmd,
                            sid: hdr.sid,
                            remaining: len,
                            cap_limit: MAX_PADDING_SCHEME_BYTES,
                        });
                    }
                    _ => return false,
                }
                continue;
            }

            match self.poll_fill_read_buf(&mut cx) {
                Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => return false,
                Poll::Ready(Ok(_)) => continue,
                Poll::Pending => {
                    // Checkout only inspects the read side. The opening task
                    // owns the write waker for any heartbeat replies we owe.
                    let clean = self.at_clean_read_boundary() && !self.poisoned;
                    if clean {
                        self.release_drained_read_buf();
                    }
                    return clean;
                }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteState {
    Open,
    /// Local writes have ended. The peer can still send its response.
    Shutdown,
    FinQueued,
    FinFlushed,
}

/// Active multiplexed stream checked out from an [`AnyTlsPool`] session.
pub(crate) struct AnyTlsStream {
    sid: u32,
    session: Option<Box<SessionIo>>,
    pool: Weak<AnyTlsPool>,
    egress: EgressRuntime,
    timers: AnyTlsTimers,
    write_state: WriteState,
    remote_eof: bool,
    synack_deadline: Option<Pin<Box<Sleep>>>,
    half_frame_deadline: Option<Pin<Box<Sleep>>>,
}

impl AnyTlsStream {
    /// Opens a new stream on `session`, immediately sending `cmdSYN(sid)` +
    /// `cmdPSH(sid, open_payload)` and optionally a separate padded burst.
    pub(super) async fn open(
        mut session: Box<SessionIo>,
        pool: Weak<AnyTlsPool>,
        egress: EgressRuntime,
        timers: AnyTlsTimers,
        open_payload: &[u8],
        early_data: &[u8],
    ) -> io::Result<Self> {
        session.next_sid = session.next_sid.checked_add(1).ok_or_else(|| {
            io::Error::other("AnyTLS session exhausted 32-bit stream identifier space")
        })?;
        let sid = session.next_sid;
        let expect_synack = sid >= 2 && session.peer_version >= 2;

        // Checkout queued these replies. Send them before SYN in the same
        // logical write so they share the opening burst's padding slot.
        let mut first_burst = BytesMut::with_capacity(
            (session.pending_heartbeats.len() + 2) * HEADER_LEN + open_payload.len(),
        );
        for heartbeat_sid in session.pending_heartbeats.drain(..) {
            append_frame_header(&mut first_burst, CMD_HEART_RESPONSE, heartbeat_sid, 0);
        }
        append_frame_header(&mut first_burst, CMD_SYN, sid, 0);
        append_data_frames(&mut first_burst, sid, open_payload);
        session.enqueue_burst(first_burst);
        flush_session(&mut session).await?;

        if !early_data.is_empty() {
            let mut second_burst = BytesMut::with_capacity(HEADER_LEN + early_data.len());
            append_data_frames(&mut second_burst, sid, early_data);
            session.enqueue_burst(second_burst);
            flush_session(&mut session).await?;
        }

        let synack_deadline =
            expect_synack.then(|| Box::pin(tokio::time::sleep(timers.synack_timeout)));

        Ok(Self {
            sid,
            session: Some(session),
            pool,
            egress,
            timers,
            write_state: WriteState::Open,
            remote_eof: false,
            synack_deadline,
            half_frame_deadline: None,
        })
    }

    fn arm_or_clear_half_frame_timer(&mut self, partial: bool) {
        if partial {
            if self.half_frame_deadline.is_none() {
                self.half_frame_deadline =
                    Some(Box::pin(tokio::time::sleep(self.timers.half_frame_timeout)));
            }
        } else {
            self.half_frame_deadline = None;
        }
    }
}

async fn flush_session(session: &mut SessionIo) -> io::Result<()> {
    std::future::poll_fn(|cx| session.poll_drain_writes(cx)).await?;
    Pin::new(&mut session.io).flush().await.inspect_err(|_| {
        session.poisoned = true;
    })?;
    session.heartbeat_unflushed = false;
    Ok(())
}

impl AsyncRead for AnyTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        caller_buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.remote_eof || caller_buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let sid = this.sid;
        let initial_filled = caller_buf.filled().len();

        loop {
            let session = this
                .session
                .as_mut()
                .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;

            // Drain all already-buffered frames in a single wakeup.
            loop {
                if let Some(state) = session.body_state {
                    match state {
                        FrameBodyState::Data {
                            sid: frame_sid,
                            remaining,
                        } => {
                            debug_assert_eq!(frame_sid, sid);
                            if caller_buf.remaining() == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            if session.read_buf.is_empty() {
                                break;
                            }
                            let take = session
                                .read_buf
                                .len()
                                .min(remaining)
                                .min(caller_buf.remaining());
                            caller_buf.put_slice(&session.read_buf[..take]);
                            session.read_buf.advance(take);
                            let left = remaining - take;
                            session.body_state = (left > 0).then_some(FrameBodyState::Data {
                                sid: frame_sid,
                                remaining: left,
                            });
                            if left == 0 {
                                this.half_frame_deadline = None;
                            }
                            if caller_buf.remaining() == 0 {
                                session.release_drained_read_buf();
                                return Poll::Ready(Ok(()));
                            }
                        }
                        FrameBodyState::Discard { remaining } => {
                            if session.read_buf.is_empty() {
                                break;
                            }
                            let take = session.read_buf.len().min(remaining);
                            session.read_buf.advance(take);
                            let left = remaining - take;
                            session.body_state =
                                (left > 0).then_some(FrameBodyState::Discard { remaining: left });
                            if left == 0 {
                                this.half_frame_deadline = None;
                            }
                        }
                        FrameBodyState::Control {
                            cmd,
                            sid: frame_sid,
                            remaining,
                            cap_limit,
                        } => {
                            if session.read_buf.is_empty() {
                                break;
                            }
                            let take = session.read_buf.len().min(remaining);
                            let keep =
                                take.min(cap_limit.saturating_sub(session.control_buf.len()));
                            session
                                .control_buf
                                .extend_from_slice(&session.read_buf[..keep]);
                            session.read_buf.advance(take);
                            let left = remaining - take;
                            if left > 0 {
                                session.body_state = Some(FrameBodyState::Control {
                                    cmd,
                                    sid: frame_sid,
                                    remaining: left,
                                    cap_limit,
                                });
                                break;
                            }
                            session.body_state = None;
                            this.half_frame_deadline = None;
                            let mut cleared_synack = false;
                            let err = session.finish_control_frame(
                                cmd,
                                frame_sid,
                                Some(sid),
                                &mut cleared_synack,
                            );
                            if cleared_synack {
                                this.synack_deadline = None;
                            }
                            if let Some(err) = err {
                                if cmd == CMD_SYNACK {
                                    this.remote_eof = true;
                                }
                                if caller_buf.filled().len() > initial_filled {
                                    return Poll::Ready(Ok(()));
                                }
                                return Poll::Ready(Err(err));
                            }
                        }
                    }
                    continue;
                }

                if session.read_buf.len() < HEADER_LEN {
                    break;
                }

                session.received_frame = true;

                let mut hdr_bytes = [0_u8; HEADER_LEN];
                hdr_bytes.copy_from_slice(&session.read_buf[..HEADER_LEN]);
                session.read_buf.advance(HEADER_LEN);
                let hdr = FrameHeader::decode(hdr_bytes);
                let len = usize::from(hdr.len);

                match hdr.cmd {
                    CMD_PSH => {
                        if len == 0 {
                            this.half_frame_deadline = None;
                            continue;
                        }
                        if hdr.sid == sid {
                            session.body_state = Some(FrameBodyState::Data {
                                sid,
                                remaining: len,
                            });
                        } else {
                            session.body_state = Some(FrameBodyState::Discard { remaining: len });
                        }
                    }
                    CMD_FIN => {
                        if len > 0 {
                            session.body_state = Some(FrameBodyState::Discard { remaining: len });
                        }
                        if hdr.sid == sid {
                            this.remote_eof = true;
                            this.synack_deadline = None;
                            this.half_frame_deadline = None;
                            session.release_drained_read_buf();
                            return Poll::Ready(Ok(()));
                        }
                    }
                    CMD_WASTE => {
                        if len > 0 {
                            session.body_state = Some(FrameBodyState::Discard { remaining: len });
                        } else {
                            this.half_frame_deadline = None;
                        }
                    }
                    CMD_SYNACK => {
                        if hdr.sid == sid {
                            this.synack_deadline = None;
                        }
                        if len == 0 {
                            this.half_frame_deadline = None;
                        } else if hdr.sid == sid {
                            session.control_buf.clear();
                            session.body_state = Some(FrameBodyState::Control {
                                cmd: CMD_SYNACK,
                                sid: hdr.sid,
                                remaining: len,
                                cap_limit: MAX_ERROR_TEXT_BYTES,
                            });
                        } else {
                            session.body_state = Some(FrameBodyState::Discard { remaining: len });
                        }
                    }
                    CMD_SERVER_SETTINGS => {
                        if len == 0 {
                            this.half_frame_deadline = None;
                        } else {
                            session.control_buf.clear();
                            session.body_state = Some(FrameBodyState::Control {
                                cmd: CMD_SERVER_SETTINGS,
                                sid: hdr.sid,
                                remaining: len,
                                cap_limit: 1024,
                            });
                        }
                    }
                    CMD_UPDATE_PADDING_SCHEME => {
                        if len == 0 {
                            this.half_frame_deadline = None;
                        } else {
                            session.control_buf.clear();
                            session.body_state = Some(FrameBodyState::Control {
                                cmd: CMD_UPDATE_PADDING_SCHEME,
                                sid: hdr.sid,
                                remaining: len,
                                cap_limit: MAX_PADDING_SCHEME_BYTES,
                            });
                        }
                    }
                    CMD_ALERT => {
                        session.control_buf.clear();
                        if len == 0 {
                            session.poisoned = true;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "AnyTLS server alert",
                            )));
                        }
                        session.body_state = Some(FrameBodyState::Control {
                            cmd: CMD_ALERT,
                            sid: hdr.sid,
                            remaining: len,
                            cap_limit: MAX_ERROR_TEXT_BYTES,
                        });
                    }
                    CMD_HEART_REQUEST => {
                        if len != 0 {
                            session.poisoned = true;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "AnyTLS HeartRequest must not carry payload",
                            )));
                        }
                        this.half_frame_deadline = None;
                        session.queue_heartbeat_reply(hdr.sid);
                    }
                    CMD_HEART_RESPONSE => {
                        if len != 0 {
                            session.poisoned = true;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "AnyTLS HeartResponse must not carry payload",
                            )));
                        }
                        this.half_frame_deadline = None;
                    }
                    unknown => {
                        if len != 0 {
                            session.poisoned = true;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unknown AnyTLS command {unknown} with payload"),
                            )));
                        }
                        this.half_frame_deadline = None;
                    }
                }
            }

            session.poll_send_heartbeats(cx)?;

            if caller_buf.filled().len() > initial_filled {
                session.release_drained_read_buf();
                return Poll::Ready(Ok(()));
            }

            match session.poll_fill_read_buf(cx) {
                Poll::Ready(Ok(0)) => {
                    // Underlying TLS closed before receiving `CMD_FIN(self.sid)`
                    // (e.g. server rejected password or dropped mid-stream).
                    session.poisoned = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "AnyTLS session closed before stream FIN",
                    )));
                }
                Poll::Ready(Ok(_)) => continue,
                Poll::Ready(Err(err)) => {
                    session.poisoned = true;
                    if !session.received_frame
                        && matches!(
                            err.kind(),
                            io::ErrorKind::ConnectionReset
                                | io::ErrorKind::BrokenPipe
                                | io::ErrorKind::UnexpectedEof
                        )
                    {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "AnyTLS session closed before its first frame",
                        )));
                    }
                    return Poll::Ready(Err(err));
                }
                Poll::Pending => {
                    let partial = !session.at_clean_read_boundary();
                    if !partial {
                        session.release_drained_read_buf();
                    }
                    this.arm_or_clear_half_frame_timer(partial);

                    if let Some(timer) = this.synack_deadline.as_mut() {
                        if timer.as_mut().poll(cx).is_ready() {
                            if let Some(s) = this.session.as_mut() {
                                s.poisoned = true;
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "AnyTLS stream SYNACK timed out",
                            )));
                        }
                    }
                    if let Some(timer) = this.half_frame_deadline.as_mut() {
                        if timer.as_mut().poll(cx).is_ready() {
                            if let Some(s) = this.session.as_mut() {
                                s.poisoned = true;
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "AnyTLS frame read stalled mid-frame",
                            )));
                        }
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

impl AsyncWrite for AnyTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_vectored(cx, &[io::IoSlice::new(buf)])
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let total: usize = bufs.iter().map(|s| s.len()).sum();
        if total == 0 {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        if this.write_state != WriteState::Open || this.remote_eof {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS stream already shut down for writing",
            )));
        }
        let sid = this.sid;
        let session = this
            .session
            .as_mut()
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
        session.write_waiter = None;

        if let Poll::Pending = session.poll_drain_writes(cx)? {
            session.write_waiter = Some(cx.waker().clone());
            return Poll::Pending;
        }

        let accept = total.min(MAX_FRAME_PAYLOAD);
        let mut framed = std::mem::take(&mut session.write_buf);
        framed.reserve(HEADER_LEN + accept);
        append_frame_header(&mut framed, CMD_PSH, sid, accept as u16);
        let mut remaining = accept;
        for slice in bufs {
            if remaining == 0 {
                break;
            }
            let take = slice.len().min(remaining);
            framed.extend_from_slice(&slice[..take]);
            remaining -= take;
        }
        session.enqueue_burst(framed);

        if let Poll::Ready(Err(err)) = session.poll_drain_writes(cx) {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(accept))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let session = this
            .session
            .as_mut()
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
        session.write_waiter = None;

        if let Poll::Pending = session.poll_drain_writes(cx)? {
            session.write_waiter = Some(cx.waker().clone());
            return Poll::Pending;
        }
        match Pin::new(&mut session.io).poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                session.heartbeat_unflushed = false;
                if this.write_state == WriteState::FinQueued {
                    this.write_state = WriteState::FinFlushed;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => {
                session.poisoned = true;
                Poll::Ready(Err(err))
            }
            Poll::Pending => {
                session.write_waiter = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_state == WriteState::Open {
            this.write_state = WriteState::Shutdown;
        }
        // AnyTLS has no half-close frame: upstream `anytls-go` handles `cmdFIN`
        // by deleting `sid` and calling `stream.closeLocally()` (`s.dieErr =
        // net.ErrClosed`), immediately aborting any remaining server-to-client
        // download bytes. Only emit `CMD_FIN` here when the server has already
        // ended its side (`remote_eof`); otherwise flush pending writes and
        // defer `CMD_FIN` until `Drop` after reading completes.
        if this.remote_eof && this.write_state == WriteState::Shutdown {
            let sid = this.sid;
            let session = this
                .session
                .as_mut()
                .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
            session.write_waiter = None;
            if let Poll::Pending = session.poll_drain_writes(cx)? {
                session.write_waiter = Some(cx.waker().clone());
                return Poll::Pending;
            }
            session.enqueue_fin(sid);
            this.write_state = WriteState::FinQueued;
        }
        Pin::new(this).poll_flush(cx)
    }
}

impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        let Some(mut session) = self.session.take() else {
            return;
        };
        session.write_waiter = None;
        let Some(pool) = self.pool.upgrade() else {
            return;
        };
        if session.poisoned || crate::suspension::slept_since(session.awake) {
            return;
        }
        let send_fin = match self.write_state {
            WriteState::FinFlushed => return pool.put_idle(session, &self.egress),
            // TLS may still hold the upload and FIN after a cancelled shutdown.
            WriteState::FinQueued => false,
            WriteState::Open | WriteState::Shutdown => {
                if session.has_unwritten_bytes() {
                    return;
                }
                true
            }
        };
        let sid = self.sid;
        let pool = Arc::downgrade(&pool);
        let egress = self.egress.clone();
        let deadline = tokio::time::Instant::now() + self.timers.recycle_fin_timeout;
        let _ = self.egress.spawn_policy_task(async move {
            if send_fin {
                session.enqueue_fin(sid);
            }
            if matches!(
                tokio::time::timeout_at(deadline, flush_session(&mut session)).await,
                Ok(Ok(()))
            ) {
                if let Some(pool) = pool.upgrade() {
                    pool.put_idle(session, &egress);
                }
            }
        });
    }
}
