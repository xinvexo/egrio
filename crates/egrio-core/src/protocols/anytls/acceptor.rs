//! AnyTLS server session multiplexer, per-stream duplex adapter, UoT v1/v2
//! datagram face, and hot-reloadable SHA-256 user table (`server` feature).
//!
//! Design invariants:
//! - Two-stage pre-auth isolation: TLS/REALITY handshake and packet `0`
//!   (`[SHA256(password): 32B][padding0_len: u16 BE][padding0]`) execute under
//!   `ListenerQuotas::pre_auth` and `auth_timeout` without pre-allocating
//!   `padding0_len` or pinning `RuntimeSnapshot`; unauthenticated REALITY probes
//!   divert to `ListenerQuotas::camouflage`, and bad passwords close silently
//!   without sending AnyTLS frames while incrementing `auth_failures`.
//! - Explicit per-session and per-stream bounds: each session caps concurrent
//!   open streams (`max_streams_per_session`), bounds per-stream unread payload
//!   via an `OwnedSemaphorePermit` byte window (`stream_read_window`, slicing
//!   incoming `CMD_PSH` frames as bytes arrive rather than trusting the `u16`
//!   length header upfront), and bounds total queued outbound bytes across the
//!   session (`session_write_window`) with ordered flush acknowledgements.
//! - Complete waker isolation: `AnyTlsServerStream`'s read and write halves use
//!   disjoint channels/semaphores, satisfying concurrent `tokio::io::split`
//!   usage (`assert_a_waiting_writer_is_woken_beside_a_reader`).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::Poll;
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{timeout, Instant};
use tokio_util::sync::CancellationToken;

use super::codec::{
    parse_client_settings, password_sha256, FrameHeader, CMD_ALERT, CMD_FIN, CMD_HEART_REQUEST,
    CMD_HEART_RESPONSE, CMD_PSH, CMD_SERVER_SETTINGS, CMD_SETTINGS, CMD_SYN, CMD_SYNACK,
    CMD_UPDATE_PADDING_SCHEME, CMD_WASTE, HEADER_LEN,
};
use super::padding::PaddingScheme;
use crate::attribution::ClientOwner;
use crate::device::NativeCoreDevice;
use crate::inbound::acceptor::{
    AcceptedStream, BoxedInboundStream, InboundReplyPlan, InboundSession,
};
use crate::inbound::carrier::ServerStreamSecurity;
use crate::inbound::dispatch::{
    prepare_accepted_stream, prepare_session, run_session, InboundSessionError, PreparedSession,
    PreparedStream,
};
use crate::inbound::listener::accept::{
    acquire_session_permit, lost_one_connection, prepare_inbound_socket, AcceptPause,
    ActiveSessionAccount, ListenerQuotas, AUTH_HANDSHAKE_TIMEOUT,
};
use crate::inbound::listener::state::{mark_listener_error, CoreSessionManagerInner};
use crate::inbound::listener::{wait_for_shutdown, AnyTlsServerOptions};
use crate::tcp_flow::TcpFlowFailure;
use crate::tls::reality_server::RealityAcceptOutcome;
use crate::tls::ServerTlsStream;

mod stream;
mod udp;
use stream::{AnyTlsServerStream, ReadChunk, SessionWriter, MIN_PERMIT_CHARGE};
use udp::{read_stream_request, StreamOpenRequest};

const MAX_CLIENT_SETTINGS_PARSE_BYTES: usize = 4 * 1024;
const MAX_SYNACK_ERROR_BYTES: usize = 256;

/// Tunable timeouts and memory/concurrency caps for an AnyTLS server listener;
/// parameterized so unit tests can exercise idle expiry, stalls, and backpressure
/// deterministically without multi-minute wall-clock sleeps.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AnyTlsServerLimits {
    pub(crate) auth_timeout: Duration,
    pub(crate) stream_open_timeout: Duration,
    pub(crate) half_frame_timeout: Duration,
    pub(crate) idle_session_timeout: Duration,
    pub(crate) max_streams_per_session: usize,
    pub(crate) stream_read_window: usize,
    pub(crate) session_write_window: usize,
}

impl Default for AnyTlsServerLimits {
    fn default() -> Self {
        Self {
            auth_timeout: AUTH_HANDSHAKE_TIMEOUT,
            stream_open_timeout: AUTH_HANDSHAKE_TIMEOUT,
            half_frame_timeout: Duration::from_secs(30),
            idle_session_timeout: Duration::from_secs(300),
            max_streams_per_session: 256,
            stream_read_window: 256 * 1024,
            session_write_window: 512 * 1024,
        }
    }
}

#[derive(Clone)]
struct AnyTlsUserEntry {
    name: Arc<str>,
    cancel: CancellationToken,
}

/// Static `(name, password)` user table keyed by `SHA256(password)`.
pub(crate) struct AnyTlsUserTable {
    users: HashMap<[u8; 32], AnyTlsUserEntry>,
}

impl AnyTlsUserTable {
    pub(crate) fn from_users(entries: &[(String, String)]) -> Result<Self, String> {
        if entries.is_empty() {
            return Err("AnyTLS inbound requires at least one user".into());
        }
        let mut names = HashSet::with_capacity(entries.len());
        let mut users = HashMap::<_, AnyTlsUserEntry>::with_capacity(entries.len());
        for (name, password) in entries {
            if name.trim().is_empty() {
                return Err("AnyTLS user name must not be empty".into());
            }
            if password.is_empty() {
                return Err(format!(
                    "AnyTLS password for user '{name}' must not be empty"
                ));
            }
            if !names.insert(name.as_str()) {
                return Err(format!("duplicate AnyTLS user '{name}'"));
            }
            let hash = password_sha256(password);
            if let Some(existing) = users.get(&hash) {
                return Err(format!(
                    "duplicate AnyTLS password for user '{name}' (already used by '{}')",
                    existing.name
                ));
            }
            users.insert(
                hash,
                AnyTlsUserEntry {
                    name: Arc::from(name.as_str()),
                    cancel: CancellationToken::new(),
                },
            );
        }
        Ok(Self { users })
    }

    pub(crate) fn reload_from(
        &self,
        entries: &[(String, String)],
    ) -> Result<(Self, Vec<CancellationToken>), String> {
        let mut next = Self::from_users(entries)?;
        let mut revoked = Vec::new();
        for (hash, old) in &self.users {
            match next
                .users
                .get_mut(hash)
                .filter(|kept| kept.name == old.name)
            {
                Some(kept) => kept.cancel = old.cancel.clone(),
                None => revoked.push(old.cancel.clone()),
            }
        }
        Ok((next, revoked))
    }

    pub(crate) fn authenticate(&self, hash: &[u8; 32]) -> Option<(Arc<str>, CancellationToken)> {
        self.users
            .get(hash)
            .map(|entry| (Arc::clone(&entry.name), entry.cancel.clone()))
    }
}

pub(crate) fn parse_server_padding(options: &AnyTlsServerOptions) -> Result<PaddingScheme, String> {
    match options
        .padding_scheme
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(custom) => PaddingScheme::parse(custom.as_bytes()),
        None => Ok(PaddingScheme::default()),
    }
}

/// Server-side AnyTLS connection acceptor over standard TLS or REALITY.
pub(crate) struct AnyTlsAcceptor {
    security: Arc<ArcSwap<ServerStreamSecurity>>,
    users: ArcSwap<AnyTlsUserTable>,
    padding: ArcSwap<PaddingScheme>,
    auth_failures: Arc<AtomicU64>,
    max_connections: usize,
    limits: AnyTlsServerLimits,
}

impl fmt::Debug for AnyTlsAcceptor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AnyTlsAcceptor")
            .field("users", &self.users.load().users.len())
            .field("max_connections", &self.max_connections)
            .finish_non_exhaustive()
    }
}

impl AnyTlsAcceptor {
    pub(crate) fn new(
        security: Arc<ArcSwap<ServerStreamSecurity>>,
        users: AnyTlsUserTable,
        padding: PaddingScheme,
        auth_failures: Arc<AtomicU64>,
        max_connections: usize,
    ) -> Self {
        Self {
            security,
            users: ArcSwap::from_pointee(users),
            padding: ArcSwap::from_pointee(padding),
            auth_failures,
            max_connections: max_connections.max(1),
            limits: AnyTlsServerLimits::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_limits(mut self, limits: AnyTlsServerLimits) -> Self {
        self.limits = limits;
        self
    }

    #[cfg(test)]
    pub(crate) fn auth_failures_handle(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.auth_failures)
    }

    pub(crate) fn max_connections(&self) -> usize {
        self.max_connections
    }

    pub(crate) fn prepare_reload(
        &self,
        users: &[(String, String)],
        options: &AnyTlsServerOptions,
    ) -> Result<(AnyTlsUserTable, PaddingScheme, Vec<CancellationToken>), String> {
        let padding = parse_server_padding(options)?;
        let (table, revoked) = self.users.load().reload_from(users)?;
        Ok((table, padding, revoked))
    }

    pub(crate) fn commit_reload(&self, users: AnyTlsUserTable, padding: PaddingScheme) {
        self.users.store(Arc::new(users));
        self.padding.store(Arc::new(padding));
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn serve_connection(
        self: Arc<Self>,
        client: TcpStream,
        peer: SocketAddr,
        pre_auth_permit: OwnedSemaphorePermit,
        conn_slots: Arc<Semaphore>,
        inner: Arc<StdMutex<CoreSessionManagerInner>>,
        generation: u64,
        device: NativeCoreDevice,
        quotas: ListenerQuotas,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let limits = self.limits;
        let admission_cancel = device.admission_cancellation();

        let pre_auth = async {
            let security = self.security.load_full();
            let mut io: BoxedInboundStream = match security.as_ref() {
                ServerStreamSecurity::Tls(tls) => {
                    match ServerTlsStream::accept(tls, client).await {
                        Ok(stream) => Box::new(stream),
                        Err(_) => return PreAuthOutcome::Drop,
                    }
                }
                ServerStreamSecurity::Reality(reality) => match reality.accept(client).await {
                    Ok(RealityAcceptOutcome::Authenticated(stream)) => Box::new(stream),
                    Ok(RealityAcceptOutcome::Camouflage(relay)) => {
                        return PreAuthOutcome::Camouflage(relay);
                    }
                    Err(_) => return PreAuthOutcome::Drop,
                },
                ServerStreamSecurity::Plain | ServerStreamSecurity::SpliceableTls(_) => {
                    return PreAuthOutcome::Drop;
                }
            };

            match read_auth_preamble(&mut io, &self.users, &self.auth_failures).await {
                Ok(Some((user, user_cancel, leftover))) => PreAuthOutcome::Authenticated {
                    io,
                    leftover,
                    user,
                    user_cancel,
                },
                Ok(None) | Err(_) => PreAuthOutcome::Drop,
            }
        };

        let outcome = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => PreAuthOutcome::Drop,
            _ = admission_cancel.cancelled() => PreAuthOutcome::Drop,
            res = timeout(limits.auth_timeout, pre_auth) => res.unwrap_or(PreAuthOutcome::Drop),
        };
        drop(pre_auth_permit);

        match outcome {
            PreAuthOutcome::Drop => {}
            PreAuthOutcome::Camouflage(relay) => {
                let Ok(_camo_permit) = Arc::clone(&quotas.camouflage).try_acquire_owned() else {
                    return;
                };
                let egress = device.egress();
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown(&mut shutdown_rx) => {}
                    () = relay.run(&egress) => {}
                }
            }
            PreAuthOutcome::Authenticated {
                io,
                leftover,
                user,
                user_cancel,
            } => {
                let Ok(_conn_permit) = conn_slots.try_acquire_owned() else {
                    return;
                };
                serve_authenticated_session(
                    Arc::clone(&self),
                    io,
                    leftover,
                    user,
                    user_cancel,
                    peer,
                    inner,
                    generation,
                    device,
                    quotas,
                    shutdown_rx,
                )
                .await;
            }
        }
    }
}

enum PreAuthOutcome {
    Drop,
    Camouflage(crate::tls::reality_server::CamouflageRelay),
    Authenticated {
        io: BoxedInboundStream,
        leftover: BytesMut,
        user: Arc<str>,
        user_cancel: CancellationToken,
    },
}

/// Reads up to 64 KiB from `io` into `dst` using a pooled scratch buffer held
/// only inside `poll_read` (zero bytes retained in the caller's `Future` while
/// parked across `.await`).
async fn read_pooled_into<R: AsyncRead + Unpin + ?Sized>(
    io: &mut R,
    dst: &mut BytesMut,
) -> io::Result<usize> {
    std::future::poll_fn(|cx| {
        let mut pooled = crate::buffer_pool::acquire_io_read_buffer();
        let mut rb = ReadBuf::new(&mut pooled);
        match Pin::new(&mut *io).poll_read(cx, &mut rb) {
            Poll::Ready(Ok(())) => {
                let filled = rb.filled();
                if !filled.is_empty() {
                    dst.extend_from_slice(filled);
                }
                Poll::Ready(Ok(filled.len()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

/// Discards up to `max_bytes` from `io` using a pooled scratch buffer held only
/// inside `poll_read`.
async fn discard_pooled<R: AsyncRead + Unpin + ?Sized>(
    io: &mut R,
    max_bytes: usize,
) -> io::Result<usize> {
    std::future::poll_fn(|cx| {
        let mut pooled = crate::buffer_pool::acquire_io_read_buffer();
        let cap = max_bytes.min(pooled.len());
        let mut rb = ReadBuf::new(&mut pooled[..cap]);
        match Pin::new(&mut *io).poll_read(cx, &mut rb) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(rb.filled().len())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

/// Reads packet `0`: `[sha256(password): 32B][padding0_len: u16 BE][padding0]`,
/// discarding `padding0` in bounded chunks while preserving any trailing bytes
/// from packet `1` in the returned `BytesMut`.
async fn read_auth_preamble(
    io: &mut BoxedInboundStream,
    users: &ArcSwap<AnyTlsUserTable>,
    auth_failures: &AtomicU64,
) -> io::Result<Option<(Arc<str>, CancellationToken, BytesMut)>> {
    let mut buf = BytesMut::new();
    while buf.len() < 34 {
        let n = read_pooled_into(io, &mut buf).await?;
        if n == 0 {
            if !buf.is_empty() {
                auth_failures.fetch_add(1, Ordering::Relaxed);
            }
            return Ok(None);
        }
    }

    let mut hash = [0_u8; 32];
    hash.copy_from_slice(&buf[..32]);
    let pad_len = usize::from(u16::from_be_bytes([buf[32], buf[33]]));
    buf.advance(34);

    let Some((user, user_cancel)) = users.load().authenticate(&hash) else {
        auth_failures.fetch_add(1, Ordering::Relaxed);
        return Ok(None);
    };

    let mut rem_pad = pad_len;
    while rem_pad > 0 {
        if !buf.is_empty() {
            let take = buf.len().min(rem_pad);
            buf.advance(take);
            rem_pad -= take;
            continue;
        }
        let n = discard_pooled(io, rem_pad).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "AnyTLS client closed mid-padding0",
            ));
        }
        rem_pad -= n;
    }
    if buf.is_empty() {
        buf = BytesMut::new();
    }

    Ok(Some((user, user_cancel, buf)))
}

#[allow(clippy::too_many_arguments)]
async fn serve_authenticated_session(
    acceptor: Arc<AnyTlsAcceptor>,
    io: BoxedInboundStream,
    initial_buf: BytesMut,
    user: Arc<str>,
    user_cancel: CancellationToken,
    peer: SocketAddr,
    inner: Arc<StdMutex<CoreSessionManagerInner>>,
    generation: u64,
    device: NativeCoreDevice,
    quotas: ListenerQuotas,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let (rd, wr) = tokio::io::split(io);
    let session_cancel = user_cancel.child_token();
    let device_cancel = device.session_cancellation();
    let (writer, write_frames) = SessionWriter::new(
        acceptor.limits.session_write_window,
        session_cancel.clone(),
        wr,
    );
    let relay = Arc::new(SessionRelay {
        user,
        peer,
        inner,
        generation,
        device,
        slots: quotas.authenticated,
        open_timeout: acceptor.limits.stream_open_timeout,
        writer,
    });
    let mut tasks = JoinSet::new();
    tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => {}
        () = device_cancel.cancelled() => {}
        () = session_cancel.cancelled() => {}
        _ = write_frames => {}
        () = run_session_reader(&acceptor, rd, initial_buf, relay, &session_cancel, &mut tasks) => {}
    };
    tasks.shutdown().await;
}

struct StreamRxHandle {
    task: AbortHandle,
    tx: mpsc::UnboundedSender<ReadChunk>,
    window: Arc<Semaphore>,
    fin: Arc<AtomicBool>,
}

#[derive(Clone, Copy)]
enum ServerBodyState {
    StreamData {
        sid: u32,
        remaining: usize,
    },
    Discard {
        remaining: usize,
    },
    Control {
        cmd: u8,
        remaining: usize,
        cap: usize,
    },
}

async fn run_session_reader<R: AsyncRead + Unpin>(
    acceptor: &AnyTlsAcceptor,
    mut rd: R,
    mut read_buf: BytesMut,
    relay: Arc<SessionRelay>,
    session_cancel: &CancellationToken,
    tasks: &mut JoinSet<u32>,
) {
    let limits = acceptor.limits;
    let mut streams = HashMap::<u32, StreamRxHandle>::new();
    let _cancel_streams = session_cancel.drop_guard_ref();
    let mut received_settings = false;
    let mut peer_version: u8 = 0;
    let mut body_state: Option<ServerBodyState> = None;
    let mut control_buf = Vec::new();
    let mut half_frame_deadline = None;

    loop {
        // Process all frames / chunks already in `read_buf` before touching I/O.
        loop {
            if let Some(state) = body_state {
                match state {
                    ServerBodyState::StreamData { sid, remaining } => {
                        if read_buf.is_empty() {
                            break;
                        }
                        let take = read_buf
                            .len()
                            .min(remaining)
                            .min(limits.stream_read_window.max(1024));
                        let chunk = read_buf.split_to(take);
                        let left = remaining - take;
                        body_state = (left > 0).then_some(ServerBodyState::StreamData {
                            sid,
                            remaining: left,
                        });
                        if left == 0 {
                            half_frame_deadline = None;
                        }

                        if let Some(entry) = streams.get(&sid) {
                            let cost = take.max(MIN_PERMIT_CHARGE) as u32;
                            let permit = entry
                                .window
                                .clone()
                                .acquire_many_owned(cost)
                                .await
                                .expect("read window stays open");
                            let _ = entry.tx.send((chunk, permit));
                        }
                    }
                    ServerBodyState::Discard { remaining } => {
                        if read_buf.is_empty() {
                            break;
                        }
                        let take = read_buf.len().min(remaining);
                        read_buf.advance(take);
                        let left = remaining - take;
                        body_state =
                            (left > 0).then_some(ServerBodyState::Discard { remaining: left });
                        if left == 0 {
                            half_frame_deadline = None;
                        }
                    }
                    ServerBodyState::Control {
                        cmd,
                        remaining,
                        cap,
                    } => {
                        if read_buf.is_empty() {
                            break;
                        }
                        let take = read_buf.len().min(remaining);
                        let keep = take.min(cap.saturating_sub(control_buf.len()));
                        control_buf.extend_from_slice(&read_buf[..keep]);
                        read_buf.advance(take);
                        let left = remaining - take;
                        if left > 0 {
                            body_state = Some(ServerBodyState::Control {
                                cmd,
                                remaining: left,
                                cap,
                            });
                            break;
                        }
                        body_state = None;
                        half_frame_deadline = None;
                        let payload = std::mem::take(&mut control_buf);
                        match cmd {
                            CMD_SETTINGS => {
                                if !received_settings {
                                    received_settings = true;
                                    peer_version =
                                        handle_client_settings(acceptor, &payload, &relay.writer);
                                }
                            }
                            CMD_ALERT => return,
                            _ => {}
                        }
                    }
                }
                continue;
            }

            if read_buf.len() < HEADER_LEN {
                break;
            }

            let mut hdr_bytes = [0_u8; HEADER_LEN];
            hdr_bytes.copy_from_slice(&read_buf[..HEADER_LEN]);
            read_buf.advance(HEADER_LEN);
            let hdr = FrameHeader::decode(hdr_bytes);
            let len = usize::from(hdr.len);
            if len == 0 {
                half_frame_deadline = None;
            }

            match hdr.cmd {
                CMD_WASTE => {
                    if len > 0 {
                        body_state = Some(ServerBodyState::Discard { remaining: len });
                    }
                }
                CMD_SETTINGS => {
                    control_buf.clear();
                    if len == 0 {
                        received_settings = true;
                    } else {
                        body_state = Some(ServerBodyState::Control {
                            cmd: CMD_SETTINGS,
                            remaining: len,
                            cap: MAX_CLIENT_SETTINGS_PARSE_BYTES,
                        });
                    }
                }
                CMD_HEART_REQUEST => {
                    if len != 0 {
                        return;
                    }
                    relay.writer.control(CMD_HEART_RESPONSE, hdr.sid, &[]);
                }
                CMD_HEART_RESPONSE => {
                    if len != 0 {
                        return;
                    }
                }
                CMD_ALERT => {
                    if len == 0 {
                        return;
                    }
                    control_buf.clear();
                    body_state = Some(ServerBodyState::Control {
                        cmd: CMD_ALERT,
                        remaining: len,
                        cap: 512,
                    });
                }
                CMD_SYN => {
                    if len != 0 {
                        return;
                    }
                    if !received_settings {
                        relay
                            .writer
                            .control(CMD_ALERT, 0, b"client did not send its settings");
                        if let Ok(flush) = relay.writer.flush() {
                            let _ = timeout(limits.auth_timeout.min(Duration::from_secs(1)), flush)
                                .await;
                        }
                        return;
                    }

                    let sid = hdr.sid;
                    if streams.contains_key(&sid) {
                        continue;
                    }
                    if streams.len() >= limits.max_streams_per_session {
                        relay.synack(peer_version, sid, b"session stream limit reached");
                        relay.writer.control(CMD_FIN, sid, &[]);
                        continue;
                    }
                    let (tx, rx) = mpsc::unbounded_channel();
                    let stream = AnyTlsServerStream::new(sid, rx, relay.writer.clone());
                    let fin = Arc::clone(&stream.fin);
                    let task_fin = Arc::clone(&fin);
                    let stream_cancel = session_cancel.clone();
                    let relay = Arc::clone(&relay);
                    let task = tasks.spawn(async move {
                        relay
                            .serve(stream, peer_version, stream_cancel, &task_fin)
                            .await;
                        relay.writer.finish(sid, &task_fin);
                        sid
                    });
                    streams.insert(
                        sid,
                        StreamRxHandle {
                            task,
                            tx,
                            window: Arc::new(Semaphore::new(limits.stream_read_window.max(1024))),
                            fin,
                        },
                    );
                }
                CMD_PSH => {
                    if len == 0 {
                        continue;
                    }
                    let known = streams.contains_key(&hdr.sid);
                    body_state = Some(if known {
                        ServerBodyState::StreamData {
                            sid: hdr.sid,
                            remaining: len,
                        }
                    } else {
                        ServerBodyState::Discard { remaining: len }
                    });
                }
                CMD_FIN => {
                    if len > 0 {
                        body_state = Some(ServerBodyState::Discard { remaining: len });
                    }
                    if let Some(stream) = streams.remove(&hdr.sid) {
                        // Dropping tx puts EOF behind every PSH already in the queue.
                        stream.fin.store(true, Ordering::Release);
                    }
                }
                _ => {
                    if len != 0 {
                        return;
                    }
                }
            }
        }

        let partial = !read_buf.is_empty() || body_state.is_some();
        if read_buf.is_empty() {
            read_buf = BytesMut::new();
        }
        let frame_deadline = partial.then(|| {
            *half_frame_deadline.get_or_insert_with(|| Instant::now() + limits.half_frame_timeout)
        });

        tokio::select! {
            biased;
            Some(done) = tasks.join_next_with_id(), if !tasks.is_empty() => {
                let Ok((task, sid)) = done else { return };
                if streams.get(&sid).is_some_and(|stream| stream.task.id() == task) {
                    streams.remove(&sid);
                }
            }
            () = async { tokio::time::sleep_until(frame_deadline.unwrap()).await }, if partial => return,
            () = tokio::time::sleep(limits.idle_session_timeout), if tasks.is_empty() => return,
            res = read_pooled_into(&mut rd, &mut read_buf) => {
                if matches!(res, Ok(0) | Err(_)) {
                    if matches!(res, Ok(0)) && !partial {
                        // A clean carrier EOF can immediately follow the last stream FIN.
                        // Streams still in the map never received their own end marker.
                        for (_, stream) in streams.drain() {
                            stream.task.abort();
                        }
                        while tasks.join_next().await.is_some() {}
                    }
                    return;
                }
            }
        }
    }
}

fn handle_client_settings(acceptor: &AnyTlsAcceptor, payload: &[u8], writer: &SessionWriter) -> u8 {
    let settings = parse_client_settings(payload);
    let scheme = acceptor.padding.load();
    if settings.padding_md5 != Some(scheme.md5_str()) {
        writer.control(CMD_UPDATE_PADDING_SCHEME, 0, scheme.raw_bytes());
    }
    if settings.version >= 2 {
        writer.control(CMD_SERVER_SETTINGS, 0, b"v=2");
    }
    settings.version
}

struct SessionRelay {
    user: Arc<str>,
    peer: SocketAddr,
    inner: Arc<StdMutex<CoreSessionManagerInner>>,
    generation: u64,
    device: NativeCoreDevice,
    slots: Arc<Semaphore>,
    open_timeout: Duration,
    writer: SessionWriter,
}

impl SessionRelay {
    fn synack(&self, version: u8, sid: u32, reason: &[u8]) {
        if version >= 2 {
            self.writer.control(
                CMD_SYNACK,
                sid,
                &reason[..reason.len().min(MAX_SYNACK_ERROR_BYTES)],
            );
        }
    }

    async fn serve(
        &self,
        mut stream: AnyTlsServerStream,
        version: u8,
        cancel: CancellationToken,
        fin: &AtomicBool,
    ) {
        let sid = stream.sid;
        let synack = |reason: &[u8]| {
            if !fin.load(Ordering::Acquire) {
                self.synack(version, sid, reason);
            }
        };
        let open = tokio::select! {
            biased;
            () = cancel.cancelled() => return,
            result = timeout(self.open_timeout, read_stream_request(&mut stream)) => result,
        };
        let parsed = match open {
            Ok(Ok(parsed)) => parsed,
            Ok(Err(err)) => {
                synack(err.as_bytes());
                return;
            }
            Err(_) => return,
        };

        let Some(_permit) = acquire_session_permit(&self.inner, self.generation, &self.slots)
        else {
            synack(b"server session limit reached");
            return;
        };

        let account = ActiveSessionAccount::open(Arc::clone(&self.inner), self.generation);
        let setup = self.device.tracked_session(|runtime| async move {
            match parsed {
                StreamOpenRequest::Tcp(target) => {
                    let accepted = AcceptedStream {
                        inbound: "anytls",
                        user: Some(Arc::clone(&self.user)),
                        process: ClientOwner::Known(None),
                        target,
                        io: Box::new(stream),
                        replies: InboundReplyPlan::default(),
                        reset: None,
                    }
                    .with_user_cancel(cancel);
                    match prepare_accepted_stream(runtime, Some(self.peer), accepted).await {
                        Ok(PreparedStream::Relay(established)) => {
                            synack(&[]);
                            Ok(PreparedSession::Stream(PreparedStream::Relay(established)))
                        }
                        Ok(PreparedStream::Terminal(outcome)) => {
                            synack(b"connection rejected by rule");
                            Ok(PreparedSession::Stream(PreparedStream::Terminal(outcome)))
                        }
                        Err(err) => {
                            if !matches!(err.cause, TcpFlowFailure::Cancelled) {
                                synack(err.cause.to_string().as_bytes());
                            }
                            Err(InboundSessionError::Tcp(err))
                        }
                    }
                }
                StreamOpenRequest::Uot(mode) => {
                    synack(&[]);
                    let face = mode
                        .face(stream, Arc::clone(&self.user))
                        .with_user_cancel(cancel);
                    prepare_session(runtime, Some(self.peer), InboundSession::Datagrams(face)).await
                }
            }
        });
        account.finish(run_session(Box::pin(setup)).await);
    }
}

/// Runs the TCP accept loop for an AnyTLS inbound listener.
pub(crate) async fn run_anytls_listener(
    inner: Arc<StdMutex<CoreSessionManagerInner>>,
    generation: u64,
    listener: TcpListener,
    device: NativeCoreDevice,
    quotas: ListenerQuotas,
    mut shutdown_rx: watch::Receiver<bool>,
    acceptor: Arc<AnyTlsAcceptor>,
) {
    let conn_slots = Arc::new(Semaphore::new(acceptor.max_connections()));
    let mut connections = JoinSet::new();
    let mut accept_pause = AcceptPause::default();

    loop {
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            accepted = async {
                accept_pause.wait().await;
                listener.accept().await
            } => {
                match accepted {
                    Ok((client, peer)) => {
                        accept_pause.accepted();
                        if conn_slots.available_permits() == 0 {
                            continue;
                        }
                        let Ok(pre_auth_permit) = Arc::clone(&quotas.pre_auth).try_acquire_owned() else {
                            continue;
                        };
                        prepare_inbound_socket(&client);
                        connections.spawn(Arc::clone(&acceptor).serve_connection(
                            client,
                            peer,
                            pre_auth_permit,
                            Arc::clone(&conn_slots),
                            Arc::clone(&inner),
                            generation,
                            device.clone(),
                            quotas.clone(),
                            shutdown_rx.clone(),
                        ));
                    }
                    Err(error) if lost_one_connection(&error) => {}
                    Err(error) => {
                        mark_listener_error(&inner, generation, "anytls accept", &error);
                        accept_pause.failed();
                    }
                }
            }
        }
    }

    drop(listener);
    while connections.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests;
