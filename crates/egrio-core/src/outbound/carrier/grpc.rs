//! Shared gRPC (`gun`) HTTP/2 stream carrier for proxy protocols (Trojan,
//! VLESS) when `network: grpc` is configured.
//!
//! Wire format follows Xray-core's `gun` transport over HTTP/2 (RFC 9113):
//! each stream is an HTTP/2 `POST /<serviceName>/Tun` (or custom path starting
//! with `/`) with `content-type: application/grpc` and `te: trailers`; every
//! chunk in the request/response body is framed as
//! `[0x00][grpc_len: u32 BE][0x0a][data_len: uleb128][payload]`.
//!
//! A direct node's flows share multiplexed HTTP/2 connections: each rides
//! the first with room for a stream under its server's limit, and one more
//! is opened, for all the flows that wait, when none has room. A shared
//! connection is watched by its socket (`egress::watch_carrier`), closed
//! once no stream has been on it for a time, and retired -- it takes no more
//! streams and goes with its last -- when its server says it is closing it,
//! the host has slept or the uplink has moved off it. Chained
//! (`dialer-proxy`) and probe dials use a dedicated HTTP/2 connection so
//! dynamic hops re-resolve per dial and probes time a real handshake.

use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use h2::client::{ResponseFuture, SendRequest};
use h2::{RecvStream, SendStream};
use http::{Method, Request, StatusCode, Uri, Version};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::runtime::Handle;
use tokio::task::AbortHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::egress::{EgressBinding, EgressRuntime, NetworkChange};
use crate::outbound::carrier::stream::SecurityLayer;
use crate::outbound::carrier::{dial_server, ServerStream};
use crate::outbound::{
    BoxedOutboundStream, Dialer, OutboundError, OutboundResultExt, OutboundStage, Shared,
    SharedHandle, OUTBOUND_DIAL_BUDGET, STOPPED_FLOWS_PER_CARRIER,
};
use crate::profile::GrpcTransportOptions;
#[cfg(test)]
use crate::tls::TlsClient;

/// Default gRPC service name when `grpc-opts.grpc-service-name` is omitted.
pub(crate) const DEFAULT_SERVICE_NAME: &str = "GunService";

/// Default User-Agent for gRPC requests.
const GRPC_USER_AGENT: &str = "grpc-go/1.65.0";

/// Max plaintext bytes packed into one outgoing gRPC+protobuf frame (`64 KiB`,
/// matching `RELAY_BUFFER_SIZE` so `copy_bidirectional` drains a full relay
/// buffer in one write without leaving a runt tail).
const MAX_GRPC_FRAME_PAYLOAD: usize = 64 * 1024;

/// One HTTP/2 stream's initial flow-control window, at either end.
pub(crate) const H2_STREAM_WINDOW: u32 = 4 * 1024 * 1024;
/// The connection's: what its streams together may hold that their readers
/// have not taken (see [`STOPPED_FLOWS_PER_CARRIER`]). At eight streams'
/// worth, a download in eight parts held to a speed limit held every other
/// flow of the node to that limit with it.
pub(crate) const H2_CONN_WINDOW: u32 = STOPPED_FLOWS_PER_CARRIER * H2_STREAM_WINDOW;
/// The largest HTTP/2 `DATA` frame (RFC 9113 section 6.5.2): 128 KiB, so that
/// a full 64 KiB `gun` frame (65,536 bytes of payload and 9 of header) fits
/// one `DATA` frame without splitting off a 9-byte runt.
pub(crate) const H2_MAX_FRAME_SIZE: u32 = 128 * 1024;

/// How long a shared HTTP/2 connection is kept with no stream on it.
const H2_IDLE_TIMEOUT: Duration = Duration::from_secs(600);

/// The streams a connection is taken to allow at a time until its server's
/// `SETTINGS` say: the least RFC 9113 section 6.5.2 recommends a server
/// allow. The library's own start is no limit, with which every flow that
/// came in a new connection's first round trip was sent on it, whatever
/// the server was about to say.
const H2_STREAMS_BEFORE_SETTINGS: usize = 100;

/// Compiled gRPC request parameters for one proxy node.
#[derive(Debug, Clone)]
pub(crate) struct GrpcConfig {
    uri: Uri,
}

impl GrpcConfig {
    pub(crate) fn from_options(
        server_host: &str,
        sni: Option<&str>,
        grpc_opts: &GrpcTransportOptions,
        encrypted: bool,
    ) -> Result<Self, String> {
        let service_name = grpc_opts.service_name.as_deref().unwrap_or_default();
        if service_name
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
        {
            return Err(format!(
                "invalid grpc-opts.grpc-service-name {service_name:?}"
            ));
        }

        let path = if service_name.is_empty() {
            format!("/{DEFAULT_SERVICE_NAME}/Tun")
        } else if service_name.starts_with('/') {
            service_name.to_owned()
        } else {
            format!("/{service_name}/Tun")
        };

        let raw_authority = sni.unwrap_or(server_host);
        let authority = match raw_authority.parse::<IpAddr>() {
            Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
            _ => raw_authority.to_owned(),
        };
        let scheme = if encrypted { "https" } else { "http" };
        let uri = Uri::builder()
            .scheme(scheme)
            .authority(authority.as_str())
            .path_and_query(path.as_str())
            .build()
            .map_err(|error| format!("invalid gRPC URI ({scheme}://{authority}{path}): {error}"))?;

        Ok(Self { uri })
    }

    fn build_request(&self) -> Request<()> {
        Request::builder()
            .method(Method::POST)
            .uri(self.uri.clone())
            .version(Version::HTTP_2)
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .header("user-agent", GRPC_USER_AGENT)
            .body(())
            .expect("validated gRPC request builds")
    }
}

/// One proxy node's gRPC transport, with the HTTP/2 connections its flows
/// share.
pub(crate) struct GrpcCarrier {
    node: Arc<Node>,
    /// The connections of direct, non-probe dials.
    pool: Shared<Pool>,
}

/// Where the node is and how a connection to it is made.
struct Node {
    host: String,
    port: u16,
    dialer: Dialer,
    label: &'static str,
    security: SecurityLayer,
    config: GrpcConfig,
}

/// The connections a node's flows share, oldest first: a flow rides the
/// first with room for its stream, so that the ones after it empty and
/// close.
#[derive(Default)]
struct Pool {
    conns: Vec<Conn>,
    /// Connections kept so far, which numbers them.
    kept: u64,
}

/// One shared connection, which ends when the pool drops it.
struct Conn {
    id: u64,
    sender: SendRequest<Bytes>,
    /// Ends its driver, and the connection with it.
    cancel: CancellationToken,
    policy_id: u64,
    binding: EgressBinding,
    /// [`crate::suspension::mark`] before it was dialed.
    awake: i64,
    runtime: tokio::runtime::Id,
    /// The streams of flows on it.
    streams: usize,
    /// When the last of them left.
    unused_since: Instant,
    /// It takes no more streams, and goes with the last on it.
    retired: bool,
}

impl Drop for Conn {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// A connection just made, closed again unless the pool keeps it.
struct Opened {
    sender: SendRequest<Bytes>,
    conn: h2::client::Connection<BoxedOutboundStream, Bytes>,
    /// The egress that dialed it, which recorded where from.
    egress: EgressRuntime,
    awake: i64,
}

impl Pool {
    /// A stream for a flow of `egress` on the first connection with room for
    /// one, and that connection's number.
    ///
    /// Room is what the server's `SETTINGS_MAX_CONCURRENT_STREAMS` leaves:
    /// nginx allows a connection 128 streams, Egrio's own inbound 256. A
    /// stream past it is one HTTP/2 does not open until another ends, and
    /// the flow that was given it waited there until its dial's budget ran
    /// out.
    fn take(
        &mut self,
        request: &GrpcConfig,
        egress: &EgressRuntime,
    ) -> Option<(ResponseFuture, SendStream<Bytes>, u64)> {
        let policy_id = egress.policy_id();
        let mut taken = None;
        for conn in &mut self.conns {
            // Another policy's connection carries that policy's flows, and
            // ends with it.
            if conn.retired || conn.policy_id != policy_id {
                continue;
            }
            if crate::suspension::slept_since(conn.awake) {
                conn.retired = true;
                continue;
            }
            if conn.streams >= conn.sender.current_max_send_streams() {
                continue;
            }
            // On a handle of its own: one whose last stream still waits to
            // be opened refuses the next.
            match conn
                .sender
                .clone()
                .send_request(request.build_request(), false)
            {
                Ok((response, send)) => {
                    conn.streams += 1;
                    egress.record_binding(conn.binding);
                    taken = Some((response, send, conn.id));
                    break;
                }
                // Its server is closing it (`GOAWAY`), or it is over.
                Err(_) => conn.retired = true,
            }
        }
        self.sweep();
        taken
    }

    /// A stream has left connection `id`.
    fn left(&mut self, id: u64) {
        if let Some(conn) = self.conns.iter_mut().find(|conn| conn.id == id) {
            conn.streams -= 1;
            conn.unused_since = Instant::now();
        }
        self.sweep();
    }

    /// Takes a connection just made into the pool, with a task of its egress
    /// policy's to drive it. A policy retired meanwhile has no task for it,
    /// and it is closed instead.
    fn keep(&mut self, opened: Opened, pool: SharedHandle<Pool>) {
        let Opened {
            sender,
            conn,
            egress,
            awake,
        } = opened;
        self.kept += 1;
        let id = self.kept;
        let cancel = CancellationToken::new();
        let driver = drive(conn, cancel.clone(), egress.policy_cancel(), pool, id);
        if egress.spawn_policy_task(driver).is_err() {
            return;
        }
        self.conns.push(Conn {
            id,
            sender,
            cancel,
            policy_id: egress.policy_id(),
            binding: egress.recorded_binding(),
            awake,
            runtime: Handle::current().id(),
            streams: 0,
            unused_since: Instant::now(),
            retired: false,
        });
    }

    /// Retires the connections `which` names.
    fn retire(&mut self, which: impl Fn(&Conn) -> bool) {
        for conn in &mut self.conns {
            if which(conn) {
                conn.retired = true;
            }
        }
        self.sweep();
    }

    /// Drops the retired connections no stream is on.
    fn sweep(&mut self) {
        self.conns.retain(|conn| !conn.retired || conn.streams > 0);
    }

    fn remove(&mut self, id: u64) {
        self.conns.retain(|conn| conn.id != id);
    }
}

fn check_h2_alpn(label: &'static str, alpn: Option<&[u8]>) -> Result<(), OutboundError> {
    if let Some(proto) = alpn {
        if proto != b"h2" {
            return Err(OutboundError::new(
                OutboundStage::HopConnect,
                format!(
                    "{label} gRPC requires HTTP/2 ALPN 'h2', server negotiated '{}'",
                    String::from_utf8_lossy(proto)
                ),
            ));
        }
    }
    Ok(())
}

impl GrpcCarrier {
    pub(super) fn new(
        host: String,
        port: u16,
        dialer: Dialer,
        label: &'static str,
        security: SecurityLayer,
        config: GrpcConfig,
    ) -> Self {
        Self {
            node: Arc::new(Node {
                host,
                port,
                dialer,
                label,
                security,
                config,
            }),
            pool: Shared::new(Pool::default()),
        }
    }

    pub(crate) fn sni(&self) -> Option<&str> {
        self.node.security.sni()
    }

    #[cfg(test)]
    pub(crate) fn tls(&self) -> Option<&TlsClient> {
        self.node.security.tls()
    }

    /// The host's network changed. A shared connection whose socket the
    /// change stranded ends now with the streams on it, as every one does
    /// when the change asks all connections to start over. One the uplink
    /// has moved off still carries its streams, as a flow's own connection
    /// does (see `egress::network`): it is retired, and the flows after
    /// ride one dialed where dials go now. An opening in flight that would
    /// come out as either is given up (see [`Shared`]).
    pub(crate) fn network_changed(&self, change: &NetworkChange) {
        let mut pool = self.pool.lock();
        pool.network_changed(change);
        pool.conns
            .retain(|conn| !change.is_untargeted() && !change.strands(&conn.binding));
        pool.retire(|conn| change.moves(&conn.binding));
    }

    /// The runtime that drives the shared connection flows ride first.
    pub(crate) fn carrier_runtime(&self) -> Option<tokio::runtime::Id> {
        let pool = self.pool.lock();
        let first = pool.conns.iter().find(|conn| !conn.retired)?;
        Some(first.runtime)
    }

    /// Opens one gRPC stream and writes `initial_data` as its first frame.
    pub(crate) async fn dial_stream(
        &self,
        egress: &EgressRuntime,
        initial_data: &[u8],
    ) -> Result<BoxedOutboundStream, OutboundError> {
        let mut stream = if self.node.dialer.is_chained() || egress.is_probe() {
            self.node.dial_dedicated(egress).await?
        } else {
            self.dial_shared(egress).await?
        };

        if !initial_data.is_empty() {
            stream
                .write_all(initial_data)
                .await
                .at(OutboundStage::HopConnect)?;
            stream.flush().await.at(OutboundStage::HopConnect)?;
        }
        Ok(Box::new(stream))
    }

    /// A stream on a shared connection: the first with room for it, or one
    /// opened now for all the flows that find none (see [`Shared`]). The
    /// opening has a dial's budget of its own, since the flow whose budget
    /// it began in may have left it.
    async fn dial_shared(&self, egress: &EgressRuntime) -> Result<GrpcStream, OutboundError> {
        loop {
            let opening = {
                let mut pool = self.pool.lock();
                if let Some((response, send, id)) = pool.take(&self.node.config, egress) {
                    let lifetime = StreamLifetime::Shared {
                        pool: self.pool.handle(),
                        id,
                    };
                    return Ok(GrpcStream::client(response, send, lifetime));
                }
                let node = Arc::clone(&self.node);
                let handle = self.pool.handle();
                pool.opening(
                    egress,
                    |egress| async move {
                        let awake = crate::suspension::mark();
                        let handshake = node.handshake_h2(&egress, true);
                        let (sender, conn) = tokio::time::timeout(OUTBOUND_DIAL_BUDGET, handshake)
                            .await
                            .map_err(|_| {
                                OutboundError::new(
                                    OutboundStage::HopConnect,
                                    format!("{} gRPC connection timed out", node.label),
                                )
                            })??;
                        Ok(Opened {
                            sender,
                            conn,
                            egress,
                            awake,
                        })
                    },
                    move |pool, opened| pool.keep(opened, handle),
                )?
            };
            opening.wait(egress).await?;
        }
    }
}

/// The node is gone and no flow comes for its connections any more: each
/// goes with the last stream on it.
impl Drop for GrpcCarrier {
    fn drop(&mut self) {
        self.pool.lock().retire(|_| true);
    }
}

impl Node {
    /// Dials one underlying transport (TCP or dialer-proxy + optional TLS) and
    /// performs the HTTP/2 client handshake. `shared` is for a connection
    /// the node's flows ride together: it is dialed as one held for long is,
    /// and watched as a carrier's is (see `egress::watch_carrier`).
    async fn handshake_h2(
        &self,
        egress: &EgressRuntime,
        shared: bool,
    ) -> Result<
        (
            SendRequest<Bytes>,
            h2::client::Connection<BoxedOutboundStream, Bytes>,
        ),
        OutboundError,
    > {
        let prepared = self.security.prepare(self.label)?;
        let server: ServerStream = dial_server(
            egress,
            &self.dialer,
            &self.host,
            self.port,
            self.label,
            shared,
        )
        .await?;
        if shared {
            server.watch();
        }
        let io = prepared
            .connect_stream_checked(server, self.label, |alpn| check_h2_alpn(self.label, alpn))
            .await?;

        let mut builder = h2::client::Builder::new();
        builder
            .enable_push(false)
            .initial_max_send_streams(H2_STREAMS_BEFORE_SETTINGS)
            .max_frame_size(H2_MAX_FRAME_SIZE)
            .initial_window_size(H2_STREAM_WINDOW)
            .initial_connection_window_size(H2_CONN_WINDOW);

        builder.handshake(io).await.map_err(|error| {
            OutboundError::new(
                OutboundStage::HopConnect,
                format!("{} gRPC HTTP/2 handshake failed: {error}", self.label),
            )
        })
    }

    /// A stream on a connection of its own, which ends with it.
    async fn dial_dedicated(&self, egress: &EgressRuntime) -> Result<GrpcStream, OutboundError> {
        let (mut sender, conn) = self.handshake_h2(egress, false).await?;
        let (response, send) = sender
            .send_request(self.config.build_request(), false)
            .map_err(|error| {
                OutboundError::new(
                    OutboundStage::HopConnect,
                    format!("{} gRPC stream open failed: {error}", self.label),
                )
            })?;
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(GrpcStream::client(
            response,
            send,
            StreamLifetime::Dedicated(driver.abort_handle()),
        ))
    }
}

/// Drives shared connection `id` until it ends, its policy does, the pool
/// drops it or no stream has been on it for [`H2_IDLE_TIMEOUT`], and takes
/// it out of the pool. It sends no HTTP/2 PING: whether the path still
/// answers is its socket's to tell (`egress::watch_carrier`, which says why
/// a PING cannot be).
async fn drive(
    conn: h2::client::Connection<BoxedOutboundStream, Bytes>,
    cancel: CancellationToken,
    policy_cancel: CancellationToken,
    pool: SharedHandle<Pool>,
    id: u64,
) {
    let unused = async {
        loop {
            // Under the lock a flow takes its stream under, so that none is
            // given a stream on a connection that is going.
            let until = {
                let mut held = pool.lock();
                let Some(kept) = held.conns.iter().find(|kept| kept.id == id) else {
                    return;
                };
                let (streams, unused_since) = (kept.streams, kept.unused_since);
                if streams > 0 {
                    Instant::now() + H2_IDLE_TIMEOUT
                } else if unused_since.elapsed() < H2_IDLE_TIMEOUT {
                    unused_since + H2_IDLE_TIMEOUT
                } else {
                    held.remove(id);
                    return;
                }
            };
            tokio::time::sleep_until(until).await;
        }
    };
    tokio::select! {
        biased;
        () = cancel.cancelled() => {}
        () = policy_cancel.cancelled() => {}
        _ = conn => {}
        () = unused => {}
    }
    pool.lock().remove(id);
}

enum StreamLifetime {
    Dedicated(AbortHandle),
    /// On shared connection `id` of the pool.
    Shared {
        pool: SharedHandle<Pool>,
        id: u64,
    },
    #[cfg(any(test, feature = "server"))]
    Server,
}

impl Drop for StreamLifetime {
    fn drop(&mut self) {
        match self {
            Self::Dedicated(driver) => driver.abort(),
            Self::Shared { pool, id } => pool.lock().left(*id),
            #[cfg(any(test, feature = "server"))]
            Self::Server => {}
        }
    }
}

/// One bidirectional gRPC (`gun`) stream wrapped as `AsyncRead + AsyncWrite`.
pub(crate) struct GrpcStream {
    read: GrpcReadState,
    send: SendStream<Bytes>,
    pending_write: Bytes,
    shutdown_sent: bool,
    _lifetime: StreamLifetime,
}

enum GrpcReadState {
    AwaitResponse(ResponseFuture),
    Reading {
        recv: RecvStream,
        current: Bytes,
        /// Inline scratch holding at most 16 bytes when a `gun` frame header
        /// (`7..=11` bytes) straddles two HTTP/2 `DATA` chunks, so incoming
        /// 64 KiB `DATA` chunks always stay zero-copy in `current` without
        /// allocating a heap buffer.
        hdr_buf: [u8; 16],
        hdr_pos: u8,
        hdr_len: u8,
        frame: FrameReadState,
        eof: bool,
    },
}

enum FrameReadState {
    Header,
    Payload { remaining: usize },
}

impl GrpcStream {
    fn client(response: ResponseFuture, send: SendStream<Bytes>, lifetime: StreamLifetime) -> Self {
        Self {
            read: GrpcReadState::AwaitResponse(response),
            send,
            pending_write: Bytes::new(),
            shutdown_sent: false,
            _lifetime: lifetime,
        }
    }

    #[cfg(any(test, feature = "server"))]
    pub(crate) fn server(recv: RecvStream, send: SendStream<Bytes>) -> Self {
        Self {
            read: GrpcReadState::Reading {
                recv,
                current: Bytes::new(),
                hdr_buf: [0; 16],
                hdr_pos: 0,
                hdr_len: 0,
                frame: FrameReadState::Header,
                eof: false,
            },
            send,
            pending_write: Bytes::new(),
            shutdown_sent: false,
            _lifetime: StreamLifetime::Server,
        }
    }

    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending_write.is_empty() {
            self.send.reserve_capacity(self.pending_write.len());
            match self.send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "gRPC send stream closed",
                    )));
                }
                Poll::Ready(Some(Err(error))) => {
                    return Poll::Ready(Err(h2_io_error("gRPC write capacity", error)));
                }
                Poll::Ready(Some(Ok(0))) => continue,
                Poll::Ready(Some(Ok(cap))) => {
                    let take = cap.min(self.pending_write.len());
                    let chunk = self.pending_write.split_to(take);
                    self.send
                        .send_data(chunk, false)
                        .map_err(|error| h2_io_error("gRPC send data", error))?;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// Encodes `payload` into one Xray `gun` gRPC+protobuf frame:
/// `[0x00][grpc_len: u32 BE][0x0a][uleb128 data_len][payload]`.
pub(crate) fn encode_gun_frame(payload: &[u8]) -> Bytes {
    encode_gun_frame_slices(&[io::IoSlice::new(payload)], payload.len())
}

fn encode_gun_frame_slices(slices: &[io::IoSlice<'_>], total_len: usize) -> Bytes {
    let mut varint = [0_u8; 10];
    let varint_len = encode_uvarint(total_len as u64, &mut varint);
    let grpc_len = (1 + varint_len + total_len) as u32;
    let mut buf = BytesMut::with_capacity(5 + 1 + varint_len + total_len);
    buf.put_u8(0x00);
    buf.put_u32(grpc_len);
    buf.put_u8(0x0a);
    buf.put_slice(&varint[..varint_len]);
    let mut left = total_len;
    for slice in slices {
        if left == 0 {
            break;
        }
        let take = slice.len().min(left);
        buf.put_slice(&slice[..take]);
        left -= take;
    }
    buf.freeze()
}

fn encode_uvarint(mut value: u64, out: &mut [u8; 10]) -> usize {
    let mut index = 0;
    while value >= 0x80 {
        out[index] = (value as u8) | 0x80;
        value >>= 7;
        index += 1;
    }
    out[index] = value as u8;
    index + 1
}

/// Attempts to parse one `gun` frame header at the front of `buf`.
/// Returns `Ok(Some((header_bytes, payload_len)))` when complete, `Ok(None)`
/// when more bytes are needed, or `Err` on malformed framing.
pub(crate) fn parse_gun_header(buf: &[u8]) -> io::Result<Option<(usize, usize)>> {
    if buf.len() < 7 {
        return Ok(None);
    }
    if buf[0] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported gRPC compression flag {}", buf[0]),
        ));
    }
    let grpc_len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    if grpc_len < 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("gRPC frame length {grpc_len} too short"),
        ));
    }
    if buf[5] != 0x0a {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected gRPC protobuf field tag 0x{:02x}", buf[5]),
        ));
    }
    let mut payload_len: u64 = 0;
    let mut shift = 0_u32;
    let mut consumed = 0_usize;
    for &byte in &buf[6..] {
        consumed += 1;
        payload_len |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            let payload_len = usize::try_from(payload_len).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "gRPC payload length overflow")
            })?;
            if 1 + consumed + payload_len != grpc_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "gRPC frame length mismatch: header={grpc_len}, protobuf={}",
                        1 + consumed + payload_len
                    ),
                ));
            }
            return Ok(Some((6 + consumed, payload_len)));
        }
        shift += 7;
        if shift >= 35 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "gRPC protobuf varint too long",
            ));
        }
    }
    Ok(None)
}

fn h2_io_error(context: &str, error: h2::Error) -> io::Error {
    if let Some(reason) = error.reason() {
        let kind = match reason {
            h2::Reason::NO_ERROR | h2::Reason::CANCEL => io::ErrorKind::ConnectionReset,
            _ => io::ErrorKind::Other,
        };
        return io::Error::new(kind, format!("{context}: {error}"));
    }
    io::Error::other(format!("{context}: {error}"))
}

impl AsyncRead for GrpcStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            match &mut this.read {
                GrpcReadState::AwaitResponse(future) => match Pin::new(future).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => {
                        return Poll::Ready(Err(h2_io_error("gRPC response", error)));
                    }
                    Poll::Ready(Ok(response)) => {
                        if response.status() != StatusCode::OK {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                format!("gRPC server returned HTTP {}", response.status()),
                            )));
                        }
                        this.read = GrpcReadState::Reading {
                            recv: response.into_body(),
                            current: Bytes::new(),
                            hdr_buf: [0; 16],
                            hdr_pos: 0,
                            hdr_len: 0,
                            frame: FrameReadState::Header,
                            eof: false,
                        };
                    }
                },
                GrpcReadState::Reading {
                    recv,
                    current,
                    hdr_buf,
                    hdr_pos,
                    hdr_len,
                    frame,
                    eof,
                } => {
                    let mut released = 0_usize;
                    let res = poll_reading(
                        recv,
                        current,
                        hdr_buf,
                        hdr_pos,
                        hdr_len,
                        frame,
                        eof,
                        cx,
                        out,
                        &mut released,
                    );
                    if released > 0 {
                        let _ = recv.flow_control().release_capacity(released);
                    }
                    return res;
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn poll_reading(
    recv: &mut RecvStream,
    current: &mut Bytes,
    hdr_buf: &mut [u8; 16],
    hdr_pos: &mut u8,
    hdr_len: &mut u8,
    frame: &mut FrameReadState,
    eof: &mut bool,
    cx: &mut Context<'_>,
    out: &mut ReadBuf<'_>,
    released: &mut usize,
) -> Poll<io::Result<()>> {
    loop {
        match frame {
            FrameReadState::Payload { remaining } if *hdr_pos < *hdr_len => {
                let avail = (*hdr_len - *hdr_pos) as usize;
                let take = (*remaining).min(avail).min(out.remaining());
                let start = *hdr_pos as usize;
                out.put_slice(&hdr_buf[start..start + take]);
                *hdr_pos += take as u8;
                if *hdr_pos == *hdr_len {
                    *hdr_pos = 0;
                    *hdr_len = 0;
                }
                *released += take;
                *remaining -= take;
                if *remaining == 0 {
                    *frame = FrameReadState::Header;
                    return Poll::Ready(Ok(()));
                }
                if !current.is_empty() && out.remaining() > 0 {
                    let more = (*remaining).min(current.len()).min(out.remaining());
                    out.put_slice(&current[..more]);
                    current.advance(more);
                    *released += more;
                    *remaining -= more;
                    if *remaining == 0 {
                        *frame = FrameReadState::Header;
                    }
                }
                return Poll::Ready(Ok(()));
            }
            FrameReadState::Payload { remaining } if !current.is_empty() => {
                let take = (*remaining).min(current.len()).min(out.remaining());
                out.put_slice(&current[..take]);
                current.advance(take);
                *released += take;
                *remaining -= take;
                if *remaining == 0 {
                    *frame = FrameReadState::Header;
                }
                return Poll::Ready(Ok(()));
            }
            FrameReadState::Header if *hdr_pos < *hdr_len => {
                if *hdr_pos > 0 {
                    hdr_buf.copy_within(*hdr_pos as usize..*hdr_len as usize, 0);
                    *hdr_len -= *hdr_pos;
                    *hdr_pos = 0;
                }
                if !current.is_empty() && (*hdr_len as usize) < hdr_buf.len() {
                    let pull = (hdr_buf.len() - *hdr_len as usize).min(current.len());
                    let dst_start = *hdr_len as usize;
                    hdr_buf[dst_start..dst_start + pull].copy_from_slice(&current.split_to(pull));
                    *hdr_len += pull as u8;
                }
                if let Some((hdr_bytes, payload_len)) =
                    parse_gun_header(&hdr_buf[..*hdr_len as usize])?
                {
                    *hdr_pos = hdr_bytes as u8;
                    if *hdr_pos == *hdr_len {
                        *hdr_pos = 0;
                        *hdr_len = 0;
                    }
                    *released += hdr_bytes;
                    if payload_len > 0 {
                        *frame = FrameReadState::Payload {
                            remaining: payload_len,
                        };
                    }
                    continue;
                }
            }
            FrameReadState::Header if !current.is_empty() => match parse_gun_header(current)? {
                Some((hdr_bytes, payload_len)) => {
                    current.advance(hdr_bytes);
                    *released += hdr_bytes;
                    if payload_len > 0 {
                        *frame = FrameReadState::Payload {
                            remaining: payload_len,
                        };
                    }
                    continue;
                }
                None => {
                    let rem = current.len();
                    hdr_buf[..rem].copy_from_slice(current);
                    *current = Bytes::new();
                    *hdr_pos = 0;
                    *hdr_len = rem as u8;
                }
            },
            _ => {}
        }

        if *eof {
            return match frame {
                FrameReadState::Header if *hdr_pos == *hdr_len && current.is_empty() => {
                    Poll::Ready(Ok(()))
                }
                _ => Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "gRPC stream closed mid-frame",
                ))),
            };
        }

        // Nothing of the peer's is in hand, and the stream may be about to
        // wait for more. A chunk read to its end still holds the block the
        // connection read it in, which other streams' chunks share and which
        // is free only when the last of them lets go: up to 64 KiB, for as
        // long as this stream then waits.
        *current = Bytes::new();
        match recv.poll_data(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Some(Err(error))) => {
                return Poll::Ready(Err(h2_io_error("gRPC recv data", error)));
            }
            Poll::Ready(Some(Ok(chunk))) => {
                if !chunk.is_empty() {
                    *current = chunk;
                }
            }
            Poll::Ready(None) => {
                *eof = true;
            }
        }
    }
}

impl AsyncWrite for GrpcStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this.poll_drain_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let accept = buf.len().min(MAX_GRPC_FRAME_PAYLOAD);
        this.pending_write = encode_gun_frame(&buf[..accept]);
        // Try sending immediately; any tail left by HTTP/2 flow control is
        // drained on the next `poll_write` or `poll_flush`.
        if let Poll::Ready(Err(error)) = this.poll_drain_write(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(accept))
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
        match this.poll_drain_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        let total: usize = bufs.iter().map(|slice| slice.len()).sum();
        if total == 0 {
            return Poll::Ready(Ok(0));
        }
        let accept = total.min(MAX_GRPC_FRAME_PAYLOAD);
        this.pending_write = encode_gun_frame_slices(bufs, accept);
        if let Poll::Ready(Err(error)) = this.poll_drain_write(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(accept))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_drain_write(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        if !this.shutdown_sent {
            this.shutdown_sent = true;
            match &this._lifetime {
                #[cfg(any(test, feature = "server"))]
                StreamLifetime::Server => {
                    let mut trailers = http::HeaderMap::with_capacity(1);
                    trailers.insert(
                        http::header::HeaderName::from_static("grpc-status"),
                        http::HeaderValue::from_static("0"),
                    );
                    let _ = this.send.send_trailers(trailers);
                }
                StreamLifetime::Dedicated(_) | StreamLifetime::Shared { .. } => {
                    // Best-effort half-close: the peer may have already ended the stream.
                    let _ = this.send.send_data(Bytes::new(), true);
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// Accepted HTTP/2 gRPC (`gun`) server stream reusing [`GrpcStream`]
    /// initialized directly in [`GrpcReadState::Reading`].
    pub(crate) type ServerGrpcStream = GrpcStream;

    impl GrpcStream {
        pub(crate) fn new(recv: RecvStream, send: SendStream<Bytes>) -> Self {
            Self::server(recv, send)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    use super::test_support::ServerGrpcStream;
    use super::*;

    #[test]
    fn formats_default_named_and_custom_service_paths() {
        let default = GrpcConfig::from_options(
            "proxy.example",
            None,
            &GrpcTransportOptions::default(),
            true,
        )
        .unwrap();
        assert_eq!(
            default.uri.to_string(),
            "https://proxy.example/GunService/Tun"
        );

        let named = GrpcConfig::from_options(
            "198.51.100.1",
            Some("sni.example"),
            &GrpcTransportOptions {
                service_name: Some("my-gun".into()),
            },
            true,
        )
        .unwrap();
        assert_eq!(named.uri.to_string(), "https://sni.example/my-gun/Tun");

        let custom = GrpcConfig::from_options(
            "2001:db8::1",
            None,
            &GrpcTransportOptions {
                service_name: Some("/custom/path/tun".into()),
            },
            false,
        )
        .unwrap();
        assert_eq!(
            custom.uri.to_string(),
            "http://[2001:db8::1]/custom/path/tun"
        );
    }

    #[test]
    fn gun_frame_roundtrips_small_and_large_payloads() {
        for size in [0, 1, 127, 128, 16384, 65536] {
            let payload = vec![0xab; size];
            let frame = encode_gun_frame(&payload);
            let (hdr_len, decoded_len) = parse_gun_header(&frame).unwrap().unwrap();
            assert_eq!(decoded_len, size);
            assert_eq!(&frame[hdr_len..], &payload[..]);
        }
    }

    /// An HTTP/2 server on loopback that sends each stream back what it
    /// reads.
    struct EchoServer {
        addr: std::net::SocketAddr,
        /// The connections it has taken, and those of them that have ended.
        taken: Arc<AtomicUsize>,
        ended: Arc<AtomicUsize>,
    }

    impl EchoServer {
        fn taken(&self) -> usize {
            self.taken.load(Ordering::SeqCst)
        }

        /// Waits for `count` of its connections to have ended.
        async fn ended(&self, count: usize) {
            timeout(Duration::from_secs(5), async {
                while self.ended.load(Ordering::SeqCst) < count {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("the connection ends");
        }
    }

    /// An [`EchoServer`] that takes `limit` streams on a connection at a
    /// time, when it has one.
    async fn echo_server(limit: Option<u32>) -> EchoServer {
        serve_echo(limit, false).await
    }

    /// One that says it is closing its first connection (`GOAWAY`) as soon
    /// as a stream is on it.
    async fn echo_server_closing_its_first() -> EchoServer {
        serve_echo(None, true).await
    }

    async fn serve_echo(limit: Option<u32>, closing_first: bool) -> EchoServer {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let taken = Arc::new(AtomicUsize::new(0));
        let ended = Arc::new(AtomicUsize::new(0));
        let server = EchoServer {
            addr,
            taken: Arc::clone(&taken),
            ended: Arc::clone(&ended),
        };
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let first = taken.fetch_add(1, Ordering::SeqCst) == 0;
                let closing = closing_first && first;
                let ended = Arc::clone(&ended);
                tokio::spawn(async move {
                    // However it ends.
                    struct Ended(Arc<AtomicUsize>);
                    impl Drop for Ended {
                        fn drop(&mut self) {
                            self.0.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                    let _ended = Ended(ended);
                    let mut builder = h2::server::Builder::new();
                    if let Some(limit) = limit {
                        builder.max_concurrent_streams(limit);
                    }
                    let Ok(mut conn) = builder.handshake::<_, Bytes>(tcp).await else {
                        return;
                    };
                    let mut streams = 0;
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        streams += 1;
                        if closing && streams == 1 {
                            conn.graceful_shutdown();
                        }
                        tokio::spawn(async move {
                            let response = http::Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/grpc")
                                .body(())
                                .unwrap();
                            let Ok(send) = respond.send_response(response, false) else {
                                return;
                            };
                            let mut stream = ServerGrpcStream::new(req.into_body(), send);
                            let mut buf = [0_u8; 4096];
                            while let Ok(n @ 1..) = stream.read(&mut buf).await {
                                if stream.write_all(&buf[..n]).await.is_err()
                                    || stream.flush().await.is_err()
                                {
                                    break;
                                }
                            }
                            let _ = stream.shutdown().await;
                        });
                    }
                });
            }
        });
        server
    }

    fn carrier_to(addr: std::net::SocketAddr) -> GrpcCarrier {
        let config =
            GrpcConfig::from_options("127.0.0.1", None, &GrpcTransportOptions::default(), false)
                .unwrap();
        GrpcCarrier::new(
            addr.ip().to_string(),
            addr.port(),
            Dialer::default(),
            "test grpc",
            SecurityLayer::Plain,
            config,
        )
    }

    /// A flow's stream through `carrier`, dialed with `word` to send first
    /// as a proxy protocol's request is, once the server has sent it back.
    async fn echoed(
        carrier: &GrpcCarrier,
        egress: &EgressRuntime,
        word: &[u8],
    ) -> BoxedOutboundStream {
        let mut stream = timeout(Duration::from_secs(5), carrier.dial_stream(egress, word))
            .await
            .expect("the flow has its stream")
            .unwrap();
        read_back(&mut stream, word).await;
        stream
    }

    /// Sends `word` on a flow's stream and reads it back.
    async fn echo(stream: &mut BoxedOutboundStream, word: &[u8]) {
        let sent = async {
            stream.write_all(word).await?;
            stream.flush().await
        };
        timeout(Duration::from_secs(5), sent)
            .await
            .expect("the stream takes it")
            .expect("the stream carries it");
        read_back(stream, word).await;
    }

    async fn read_back(stream: &mut BoxedOutboundStream, word: &[u8]) {
        let mut back = vec![0_u8; word.len()];
        timeout(Duration::from_secs(5), stream.read_exact(&mut back))
            .await
            .expect("the server answers on the stream")
            .expect("the stream carries it");
        assert_eq!(back, word);
    }

    /// A server says how many streams one connection may carry at a time:
    /// 128 for nginx, 256 for Egrio's own inbound. The flow past that many
    /// rides another connection. Sent on the full one, its stream was not
    /// opened before another ended, and its dial waited its whole budget.
    #[tokio::test]
    async fn a_connection_with_no_room_for_a_stream_is_joined_by_another() {
        let server = echo_server(Some(2)).await;
        let carrier = carrier_to(server.addr);
        let egress = EgressRuntime::default();

        let first = echoed(&carrier, &egress, b"first").await;
        let second = echoed(&carrier, &egress, b"second").await;
        assert_eq!(server.taken(), 1);
        let third = echoed(&carrier, &egress, b"third").await;
        assert_eq!(server.taken(), 2, "the third stream has another connection");

        // A stream that ends leaves its place to the next flow.
        drop(first);
        let fourth = echoed(&carrier, &egress, b"fourth").await;
        assert_eq!(server.taken(), 2);
        drop((second, third, fourth));
    }

    /// The uplink moves -- an Ethernet cable goes in beside the Wi-Fi -- and
    /// what was dialed over the old one still works. The flows on the shared
    /// connection keep it, as a flow keeps a connection of its own, and the
    /// flows after them ride one dialed where dials go now. Ended at once,
    /// it took every flow through the node with it.
    #[tokio::test]
    async fn a_connection_off_the_uplink_keeps_its_streams_and_takes_no_more() {
        use crate::egress::{
            EgressNetwork, EgressSocketContext, EgressSocketDescriptor, EgressSocketGuard,
            NativeCoreEgressConfig, NetworkChange,
        };

        #[derive(Debug)]
        struct Interface(u32);
        impl EgressSocketGuard for Interface {
            fn protect_socket(
                &self,
                _: EgressSocketDescriptor,
                _: EgressSocketContext,
            ) -> Result<EgressBinding, String> {
                Ok(EgressBinding::bound(self.0))
            }
        }
        let network = |uplink: u32, addresses: &[(u32, &str)]| EgressNetwork {
            ipv4_uplink: Some(uplink),
            ipv6_uplink: None,
            addresses: addresses
                .iter()
                .map(|(index, ip)| (*index, ip.parse().unwrap()))
                .collect(),
            link_generations: Vec::new(),
        };

        let server = echo_server(None).await;
        let carrier = carrier_to(server.addr);
        let egress = EgressRuntime::with_socket_guard(
            NativeCoreEgressConfig::default(),
            Some(Arc::new(Interface(3))),
        );
        let mut before = echoed(&carrier, &egress, b"on the wireless").await;

        // The socket's own address stands in for the wireless interface's.
        let wireless = network(3, &[(3, "127.0.0.1")]);
        let wired = network(2, &[(2, "192.0.2.10"), (3, "127.0.0.1")]);
        carrier.network_changed(&NetworkChange::between(&wireless, &wired));

        echo(&mut before, b"and still on it").await;
        let after = echoed(&carrier, &egress, b"on the wire").await;
        assert_eq!(
            server.taken(),
            2,
            "the next flow has a connection dialed now"
        );

        drop(before);
        server.ended(1).await;
        drop(after);
    }

    #[tokio::test]
    async fn shared_h2_multiplexes_streams_and_reconnects_after_network_change() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let h2_conns = Arc::new(AtomicUsize::new(0));
        let seen_conns = Arc::clone(&h2_conns);

        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                seen_conns.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let Ok(mut conn) = h2::server::handshake(tcp).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        assert_eq!(req.uri().path(), "/secret/Tun");
                        assert_eq!(
                            req.headers()
                                .get("content-type")
                                .and_then(|v| v.to_str().ok()),
                            Some("application/grpc")
                        );
                        tokio::spawn(async move {
                            let recv = req.into_body();
                            let response = http::Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/grpc")
                                .body(())
                                .unwrap();
                            let Ok(send) = respond.send_response(response, false) else {
                                return;
                            };
                            let mut stream = ServerGrpcStream::new(recv, send);
                            let mut buf = [0_u8; 4096];
                            while let Ok(n) = stream.read(&mut buf).await {
                                if n == 0 {
                                    break;
                                }
                                if stream.write_all(&buf[..n]).await.is_err()
                                    || stream.flush().await.is_err()
                                {
                                    break;
                                }
                            }
                            let _ = stream.shutdown().await;
                        });
                    }
                });
            }
        });

        let config = GrpcConfig::from_options(
            "127.0.0.1",
            None,
            &GrpcTransportOptions {
                service_name: Some("secret".into()),
            },
            false,
        )
        .unwrap();
        let carrier = GrpcCarrier::new(
            addr.ip().to_string(),
            addr.port(),
            Dialer::default(),
            "test grpc",
            SecurityLayer::Plain,
            config,
        );
        let egress = EgressRuntime::default();

        // Two concurrent streams share a single HTTP/2 connection. The
        // server has taken a connection once a stream on it was echoed, and
        // may not have before: its connections are counted after the echoes.
        let mut s1 = carrier.dial_stream(&egress, b"stream-one").await.unwrap();
        let mut s2 = carrier.dial_stream(&egress, b"stream-two").await.unwrap();
        assert!(carrier.carrier_runtime().is_some());

        let mut out1 = [0_u8; 10];
        let mut out2 = [0_u8; 10];
        timeout(Duration::from_secs(5), s1.read_exact(&mut out1))
            .await
            .unwrap()
            .unwrap();
        timeout(Duration::from_secs(5), s2.read_exact(&mut out2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&out1, b"stream-one");
        assert_eq!(&out2, b"stream-two");
        assert_eq!(h2_conns.load(Ordering::SeqCst), 1);

        // A network change tears down the old H2 carrier so the next stream dials fresh.
        carrier.network_changed(&crate::egress::NetworkChange::default());
        let mut s3 = carrier.dial_stream(&egress, b"after-change").await.unwrap();
        let mut out3 = [0_u8; 12];
        timeout(Duration::from_secs(5), s3.read_exact(&mut out3))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&out3, b"after-change");
        assert_eq!(h2_conns.load(Ordering::SeqCst), 2);
    }

    /// A download whose client has stopped reading keeps its stream's window
    /// full. The node's other flows share the connection with it and must
    /// not wait for it: eight such streams were the whole connection window,
    /// and here there are nine.
    #[tokio::test]
    async fn streams_whose_readers_stopped_do_not_hold_up_the_connection() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut builder = h2::server::Builder::new();
                    builder
                        .max_frame_size(H2_MAX_FRAME_SIZE)
                        .initial_window_size(H2_STREAM_WINDOW)
                        .initial_connection_window_size(H2_CONN_WINDOW);
                    let Ok(mut conn) = builder.handshake::<_, Bytes>(tcp).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        tokio::spawn(async move {
                            let response = http::Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/grpc")
                                .body(())
                                .unwrap();
                            let Ok(send) = respond.send_response(response, false) else {
                                return;
                            };
                            let mut stream = ServerGrpcStream::new(req.into_body(), send);
                            // The first message says which: a flow that is
                            // sent data for as long as it takes it, or one
                            // that is sent a megabyte.
                            let mut first = [0_u8; 4];
                            if stream.read_exact(&mut first).await.is_err() {
                                return;
                            }
                            let chunk = vec![0x5a_u8; 64 * 1024];
                            let mut left = if &first == b"more" { usize::MAX } else { 16 };
                            while left > 0
                                && stream.write_all(&chunk).await.is_ok()
                                && stream.flush().await.is_ok()
                            {
                                left -= 1;
                            }
                            let _ = stream.shutdown().await;
                        });
                    }
                });
            }
        });

        let config =
            GrpcConfig::from_options("127.0.0.1", None, &GrpcTransportOptions::default(), false)
                .unwrap();
        let carrier = GrpcCarrier::new(
            addr.ip().to_string(),
            addr.port(),
            Dialer::default(),
            "test grpc",
            SecurityLayer::Plain,
            config,
        );
        let egress = EgressRuntime::default();

        let mut stopped = Vec::new();
        for _ in 0..9 {
            let mut download = carrier.dial_stream(&egress, b"more").await.unwrap();
            let mut first = [0_u8; 1];
            timeout(Duration::from_secs(5), download.read_exact(&mut first))
                .await
                .expect("the download starts")
                .unwrap();
            stopped.push(download);
        }
        // Long enough on loopback for each to be sent all it may be.
        tokio::time::sleep(Duration::from_secs(1)).await;

        let mut flow = carrier.dial_stream(&egress, b"once").await.unwrap();
        let mut reply = vec![0_u8; 1024 * 1024];
        timeout(Duration::from_secs(5), flow.read_exact(&mut reply))
            .await
            .expect("a flow beside the stopped ones is sent its data")
            .unwrap();
        drop(stopped);
    }

    /// INB-2: Server-side `GrpcStream::poll_shutdown` sends HTTP/2 trailers
    /// carrying `grpc-status: 0` required by `grpc-go` / Xray-core clients.
    #[tokio::test]
    async fn server_grpc_shutdown_sends_grpc_status_zero_trailers() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            let response = http::Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let send = respond.send_response(response, false).unwrap();
            let mut stream = ServerGrpcStream::new(req.into_body(), send);
            stream.write_all(b"hello-xray").await.unwrap();
            stream.flush().await.unwrap();
            stream.shutdown().await.unwrap();
            while conn.accept().await.is_some() {}
        });

        let (client, h2_conn) = h2::client::handshake(client_io).await.unwrap();
        tokio::spawn(async move {
            let _ = h2_conn.await;
        });
        let mut ready = client.ready().await.unwrap();
        let req = Request::builder()
            .method(Method::POST)
            .uri("http://localhost/GunService/Tun")
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .unwrap();
        let (resp_fut, _send) = ready.send_request(req, true).unwrap();
        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let mut body = resp.into_body();
        let mut raw = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            let _ = body.flow_control().release_capacity(chunk.len());
            raw.extend_from_slice(&chunk);
        }
        let (hdr_len, payload_len) = parse_gun_header(&raw).unwrap().unwrap();
        assert_eq!(&raw[hdr_len..hdr_len + payload_len], b"hello-xray");

        let trailers = body
            .trailers()
            .await
            .unwrap()
            .expect("server shutdown must emit gRPC trailers");
        assert_eq!(
            trailers.get("grpc-status").and_then(|v| v.to_str().ok()),
            Some("0")
        );
        drop((body, _send, ready));
        server_task.await.unwrap();
    }

    /// A stream's chunks are cut from the block its connection read them in,
    /// and the block is free when the last of them is let go. A stream kept
    /// the chunk it had read to its end until the next arrived, so one that
    /// then waited -- a kept-alive connection, for as long as it lives -- held
    /// a block of up to 64 KiB that every other stream had long finished with.
    #[tokio::test]
    async fn a_stream_that_waits_for_its_peer_holds_none_of_what_its_connection_read() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (accepted, stream) = tokio::sync::oneshot::channel();
        let connection = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let (request, mut respond) = conn.accept().await.unwrap().unwrap();
            let send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            let _ = accepted.send(ServerGrpcStream::new(request.into_body(), send));
            while conn.accept().await.is_some() {}
        });
        let (client, driver) = h2::client::handshake(client_io).await.unwrap();
        tokio::spawn(driver);
        let request = Request::post("http://localhost/GunService/Tun")
            .body(())
            .unwrap();
        let (_response, mut body) = client
            .ready()
            .await
            .unwrap()
            .send_request(request, false)
            .unwrap();
        let word = b"a request, and then nothing for a long time";
        body.send_data(encode_gun_frame(word), false).unwrap();

        let mut stream = stream.await.unwrap();
        let mut read = [0_u8; 64];
        stream.read_exact(&mut read[..word.len()]).await.unwrap();
        assert_eq!(&read[..word.len()], word);
        let waits = std::future::poll_fn(|cx| {
            let mut more = ReadBuf::new(&mut read);
            Poll::Ready(Pin::new(&mut stream).poll_read(cx, &mut more).is_pending())
        })
        .await;
        assert!(waits, "the stream waits for its peer");

        // Without its connection, what the connection read is held by the
        // chunks cut from it alone.
        connection.abort();
        let _ = connection.await;
        let GrpcReadState::Reading { current, .. } = &stream.read else {
            unreachable!("a server's stream reads from the start");
        };
        assert!(current.is_empty());
        assert!(
            !current.is_unique(),
            "the stream is the last holder of a block its connection read"
        );
    }

    /// RTE-9: When `gun` frame headers straddle HTTP/2 `DATA` chunk boundaries
    /// ahead of 64 KiB payloads, `GrpcStream::poll_read` decodes seamlessly
    /// using the 16-byte inline header scratch without allocating a heap `buf`.
    #[tokio::test]
    async fn grpc_stream_split_gun_header_preserves_zero_copy_payload_across_chunks() {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);

        let payload1: Vec<u8> = (0..65_536).map(|i| (i % 251) as u8).collect();
        let payload2: Vec<u8> = (0..65_536).map(|i| ((i * 7) % 253) as u8).collect();
        let expected1 = payload1.clone();
        let expected2 = payload2.clone();

        let server_task = tokio::spawn(async move {
            let mut conn = h2::server::Builder::new()
                .max_frame_size(H2_MAX_FRAME_SIZE)
                .initial_window_size(H2_STREAM_WINDOW)
                .initial_connection_window_size(H2_CONN_WINDOW)
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            let (_req, mut respond) = conn.accept().await.unwrap().unwrap();
            let response = http::Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let mut send = respond.send_response(response, false).unwrap();

            let frame1 = encode_gun_frame(&payload1);
            let frame2 = encode_gun_frame(&payload2);
            // Split 9-byte gun header of frame1 at byte 4, and coalesce frame1 tail
            // with the first 6 header bytes of frame2!
            send.send_data(frame1.slice(..4), false).unwrap();
            let mut middle = BytesMut::with_capacity(frame1.len() - 4 + 6);
            middle.extend_from_slice(&frame1[4..]);
            middle.extend_from_slice(&frame2[..6]);
            send.send_data(middle.freeze(), false).unwrap();
            send.send_data(frame2.slice(6..), true).unwrap();
            while conn.accept().await.is_some() {}
        });

        let mut builder = h2::client::Builder::new();
        builder
            .max_frame_size(H2_MAX_FRAME_SIZE)
            .initial_window_size(H2_STREAM_WINDOW)
            .initial_connection_window_size(H2_CONN_WINDOW);
        let (client, h2_conn) = builder.handshake::<_, Bytes>(client_io).await.unwrap();
        let driver = tokio::spawn(async move {
            let _ = h2_conn.await;
        });
        let mut ready = client.ready().await.unwrap();
        let req = Request::builder()
            .method(Method::POST)
            .uri("http://localhost/GunService/Tun")
            .body(())
            .unwrap();
        let (resp_fut, send) = ready.send_request(req, true).unwrap();
        let mut stream = GrpcStream::client(
            resp_fut,
            send,
            StreamLifetime::Dedicated(driver.abort_handle()),
        );

        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got.len(), 131_072);
        assert_eq!(&got[..65_536], &expected1[..]);
        assert_eq!(&got[65_536..], &expected2[..]);
        drop((stream, ready));
        server_task.await.unwrap();
    }

    /// A node's connector goes while flows still ride its connection: a
    /// profile read again builds another. The connection carries them to
    /// their end and goes with the last, and one with no stream on it goes
    /// with the connector.
    #[tokio::test]
    async fn a_connection_its_node_has_left_goes_with_its_last_stream() {
        let server = echo_server(None).await;
        let egress = EgressRuntime::default();

        let carrier = carrier_to(server.addr);
        let mut stream = echoed(&carrier, &egress, b"with the node").await;
        drop(carrier);
        echo(&mut stream, b"and after it").await;
        drop(stream);
        server.ended(1).await;

        let carrier = carrier_to(server.addr);
        drop(echoed(&carrier, &egress, b"a flow that ends").await);
        assert_eq!(server.taken(), 2);
        drop(carrier);
        server.ended(2).await;
    }

    /// Flows that come to a node together wait for one connection and ride
    /// it together.
    #[tokio::test]
    async fn flows_that_come_together_ride_one_connection() {
        let server = echo_server(None).await;
        let carrier = carrier_to(server.addr);
        let egress = EgressRuntime::default();

        let flows = tokio::join!(
            echoed(&carrier, &egress, b"one"),
            echoed(&carrier, &egress, b"two"),
            echoed(&carrier, &egress, b"three"),
            echoed(&carrier, &egress, b"four"),
        );
        assert_eq!(server.taken(), 1);
        drop(flows);
    }

    /// A server that is closing a connection says so (`GOAWAY`) and lets the
    /// streams on it finish: nginx does after a thousand streams. The flows
    /// after that ride another connection.
    #[tokio::test]
    async fn a_connection_its_server_is_closing_takes_no_more_streams() {
        let server = echo_server_closing_its_first().await;
        let carrier = carrier_to(server.addr);
        let egress = EgressRuntime::default();

        let mut first = echoed(&carrier, &egress, b"before it says so").await;
        // The server has said so by now, and the word is on its way.
        let mut later = Vec::new();
        timeout(Duration::from_secs(5), async {
            while server.taken() < 2 {
                later.push(echoed(&carrier, &egress, b"a flow after").await);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("a flow has another connection");
        echo(&mut first, b"and it finishes there").await;

        drop(first);
        drop(later);
    }

    /// A shared connection sends no HTTP/2 PING, with a stream on it or
    /// without one: a gRPC server counts PINGs against the connection (see
    /// `egress::watch_carrier`), and Xray's closed one two minutes into a
    /// quiet spell, with every flow on it. Left unused, the connection goes
    /// after `H2_IDLE_TIMEOUT`.
    #[tokio::test(start_paused = true)]
    async fn a_shared_connection_sends_no_ping_and_goes_once_unused() {
        let (client_io, near) = tokio::io::duplex(64 * 1024);
        let (far, server_io) = tokio::io::duplex(64 * 1024);
        let (mut from_client, mut to_client) = tokio::io::split(near);
        let (mut from_server, mut to_server) = tokio::io::split(far);
        let pings = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&pings);
        // What the client writes passes here frame by frame on its way to the
        // server.
        tokio::spawn(async move {
            let mut unparsed = Vec::new();
            // The connection preface comes before the first frame.
            let mut skip = 24;
            let mut buf = [0_u8; 4096];
            while let Ok(n @ 1..) = from_client.read(&mut buf).await {
                if to_server.write_all(&buf[..n]).await.is_err() {
                    return;
                }
                unparsed.extend_from_slice(&buf[..n]);
                loop {
                    let cut = skip.min(unparsed.len());
                    unparsed.drain(..cut);
                    skip -= cut;
                    if skip > 0 || unparsed.len() < 9 {
                        break;
                    }
                    if unparsed[3] == 0x6 {
                        counted.fetch_add(1, Ordering::SeqCst);
                    }
                    let payload = u32::from_be_bytes([0, unparsed[0], unparsed[1], unparsed[2]]);
                    skip = 9 + payload as usize;
                }
            }
        });
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut from_server, &mut to_client).await;
        });
        tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let mut held = Vec::new();
            while let Some(Ok((request, mut respond))) = conn.accept().await {
                let response = http::Response::builder()
                    .status(StatusCode::OK)
                    .body(())
                    .unwrap();
                held.push((request, respond.send_response(response, false).unwrap()));
            }
        });

        let (sender, conn) = h2::client::handshake(Box::new(client_io) as BoxedOutboundStream)
            .await
            .unwrap();
        let egress = EgressRuntime::default();
        let pool = Shared::new(Pool::default());
        pool.lock().keep(
            Opened {
                sender,
                conn,
                egress: egress.clone(),
                awake: crate::suspension::mark(),
            },
            pool.handle(),
        );
        let config =
            GrpcConfig::from_options("node.test", None, &GrpcTransportOptions::default(), false)
                .unwrap();
        let (response, send, id) = pool
            .lock()
            .take(&config, &egress)
            .expect("the connection has room");
        let stream = GrpcStream::client(
            response,
            send,
            StreamLifetime::Shared {
                pool: pool.handle(),
                id,
            },
        );

        // A stream on which nothing passes for an hour.
        tokio::time::sleep(Duration::from_secs(3600)).await;
        assert_eq!(
            pool.lock().conns.len(),
            1,
            "a connection with a stream on it stays"
        );

        drop(stream);
        tokio::time::sleep(H2_IDLE_TIMEOUT - Duration::from_secs(1)).await;
        assert_eq!(
            pool.lock().conns.len(),
            1,
            "and is kept for the idle timeout"
        );
        assert!(
            pool.lock().take(&config, &egress).is_some(),
            "for the flow that comes then"
        );
        pool.lock().left(id);
        tokio::time::sleep(H2_IDLE_TIMEOUT - Duration::from_secs(1)).await;
        assert_eq!(pool.lock().conns.len(), 1, "which it starts over");
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(pool.lock().conns.is_empty(), "then it goes");
        assert!(pool.lock().take(&config, &egress).is_none());
        assert_eq!(
            pings.load(Ordering::SeqCst),
            0,
            "no PING went to the server"
        );
    }

    #[tokio::test]
    async fn full_64k_write_fits_single_h2_data_frame_without_runt_split() {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);

        let server_task = tokio::spawn(async move {
            let mut conn = h2::server::Builder::new()
                .max_frame_size(H2_MAX_FRAME_SIZE)
                .initial_window_size(H2_STREAM_WINDOW)
                .initial_connection_window_size(H2_CONN_WINDOW)
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            let response = http::Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let send = respond.send_response(response, false).unwrap();
            let mut stream = ServerGrpcStream::new(req.into_body(), send);
            let relay_buf = vec![0x5a_u8; 64 * 1024];
            let accepted = tokio::io::AsyncWriteExt::write(&mut stream, &relay_buf)
                .await
                .unwrap();
            assert_eq!(accepted, MAX_GRPC_FRAME_PAYLOAD);
            stream.flush().await.unwrap();
            stream.shutdown().await.unwrap();
            while conn.accept().await.is_some() {}
        });

        let mut builder = h2::client::Builder::new();
        builder
            .max_frame_size(H2_MAX_FRAME_SIZE)
            .initial_window_size(H2_STREAM_WINDOW)
            .initial_connection_window_size(H2_CONN_WINDOW);
        let (client, h2_conn) = builder.handshake::<_, Bytes>(client_io).await.unwrap();
        tokio::spawn(async move {
            let _ = h2_conn.await;
        });
        let mut ready = client.ready().await.unwrap();
        let req = Request::builder()
            .method(Method::POST)
            .uri("http://localhost/GunService/Tun")
            .body(())
            .unwrap();
        let (resp_fut, _send) = ready.send_request(req, true).unwrap();
        let mut body = resp_fut.await.unwrap().into_body();

        let mut data_frames = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            let _ = body.flow_control().release_capacity(chunk.len());
            if !chunk.is_empty() {
                data_frames.push(chunk.len());
            }
        }
        assert_eq!(
            data_frames,
            vec![9 + MAX_GRPC_FRAME_PAYLOAD],
            "one max gRPC write must arrive in a single H2 DATA frame without a 9-byte runt tail"
        );
        drop((body, _send, ready));
        server_task.await.unwrap();
    }
}
