use crate::outbound::{DatagramError, DatagramFuture};
use crate::profile::Hysteria2NodeOptions;
use crate::tls::TlsClientOptions;
use std::collections::HashMap;
use std::fmt;
use std::io::{self, Write as _};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{BufMut, BytesMut};
use quinn::{
    AsyncUdpSocket, ClientConfig, Endpoint, EndpointConfig, IdleTimeout, Runtime, TokioRuntime,
    VarInt,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::codec::{
    get_varint, parse_strict_bandwidth_bps, put_varint, random_padding, random_padding_string,
    send_udp_message, Hysteria2UdpDefragger, Hysteria2UdpMessage, UdpSendError, AUTH_OK_STATUS,
    HYSTERIA2_CONNECTION_RECEIVE_WINDOW, HYSTERIA2_QUEUED_DATAGRAMS, HYSTERIA2_SEND_WINDOW,
    HYSTERIA2_STREAM_RECEIVE_WINDOW, HYSTERIA2_TCP_REQUEST_FRAME_TYPE, MAX_DATAGRAM_FRAME_SIZE,
    MAX_MESSAGE_LENGTH, MAX_PADDING_LENGTH, TCP_PADDING_MAX, TCP_PADDING_MIN,
};
use super::congestion::{RateControlFactory, SendRate};
use super::hop_socket::{remote_address, HopSocket};
use super::pacer::PacedSocket;
use super::paths::{self, ProbedSocket};
use super::salamander::{validate_salamander_psk, SalamanderSocket};
use super::socket::client_socket;
use super::turns::{SendTurns, TurnSend};
use crate::egress::dial::{race_connections, AttemptError, AttemptFailure, RaceFailure};
use crate::egress::pending::Pending;
use crate::egress::{EgressBinding, EgressRuntime, NetworkChange};
use crate::outbound::{
    write_early_data, BoxedOutboundStream, Dialer, Hop, OutboundConnector,
    OutboundDatagramReceiver, OutboundDatagramSender, OutboundDatagramTransport, OutboundError,
    OutboundFuture, OutboundResultExt, OutboundStage, PumpDatagrams, PumpFrom, PumpTo, Shared,
    SharedHandle,
};
use crate::prefixed::PrefixedStream;
use crate::target::{parse_connect_authority, ConnectTarget};

/// Datagrams one UDP session's reader may have waiting. Each entry is one
/// QUIC datagram, so the count bounds the bytes too (a fragment is at most a
/// packet's worth, and defragmenting happens past this channel, one message
/// at a time). It matches the Core's own per-association mailbox, which sits
/// right behind it: a deeper queue here only moves the drop further from the
/// source, and the session's consumer is a task woken per datagram. At 1024 a
/// thousand sessions against a client that stopped reading came to over a
/// gigabyte of datagrams nobody would take.
const HYSTERIA2_UDP_SESSION_CHANNEL: usize = 64;
/// Whole-dial budget (DNS + QUIC handshake + HTTP/3 auth) shared by every
/// resolved address. Without it a black-holed server holds every new
/// connection on this hop until QUIC's 30 s idle timeout fires; this fails
/// fast at the same scale as the egress TCP dial budget.
const HYSTERIA2_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const AUTH_PADDING_MIN: usize = 256;
const AUTH_PADDING_MAX: usize = 2048;
/// QUIC handshakes a carrier dial starts at once to one address, each from a
/// socket of its own. A network that spreads flows over paths by their ports
/// gives each socket its own path, and the carrier keeps the first to finish
/// its handshake, so a slow path no longer holds every stream for the
/// carrier's life.
const PATH_CANDIDATES: usize = 3;
/// Fresh sockets a carrier's path check probes, and probes it sends from
/// the carrier's own socket to compare them with (see [`paths`]).
const PATH_PROBES: usize = 3;
/// How long a path check waits for its probes' answers.
const PROBE_WAIT: Duration = Duration::from_secs(1);
/// How much shorter a probed path's round trip must be, besides under two
/// thirds of the carrier's own path's, for the carrier to move to it.
const PATH_GAIN: Duration = Duration::from_millis(25);
/// When a carrier's path is first checked, once its round-trip estimate has
/// samples, and how often after.
const PATH_CHECK_AFTER_DIAL: Duration = Duration::from_secs(5);
const PATH_CHECK_EVERY: Duration = Duration::from_secs(300);
/// How long a migrated QUIC carrier waits for at least one packet back from
/// the server (answering `rebind_abstract`'s immediate QUIC `PING` / PTO
/// retries) before retiring as dead on the new network instead of blackholing
/// dials until the 30 s idle timeout.
const MIGRATION_VERIFY_TIMEOUT: Duration = Duration::from_millis(1800);
/// How long an unused shared QUIC carrier stays open with zero active streams
/// or UDP sessions before retiring its keep-alive socket and background tasks.
const HYSTERIA2_IDLE_TIMEOUT: Duration = Duration::from_secs(600);

/// Hysteria2 proxy hop: QUIC/H3 authentication plus one bidirectional QUIC
/// stream per proxied TCP connection.
pub(crate) struct Hysteria2Connector {
    node: Arc<Node>,
    carriers: Shared<Carriers>,
    idle_timeout: Duration,
}

/// What the node's carriers are dialed with.
struct Node {
    config: Hysteria2Config,
    quic_config: OnceLock<Result<ClientConfig, String>>,
}

/// The carriers of one node.
#[derive(Default)]
struct Carriers {
    /// The one new flows ride, with the policy that dialed it.
    riding: Option<(u64, Arc<Hysteria2Client>)>,
    /// Every carrier dialed, with its policy. A network change moves the live
    /// ones, ridden by new flows or not, for the streams that ride them.
    dialed: Vec<(u64, Weak<Hysteria2Client>)>,
}

/// A carrier just dialed, closed again unless the node keeps it.
struct Dialed {
    carrier: Arc<Hysteria2Client>,
    /// The egress that dialed it.
    egress: EgressRuntime,
}

impl Carriers {
    /// Takes a carrier just dialed as the one the node's flows ride, with
    /// the tasks of its egress policy's that end it and keep its path. A
    /// policy retired meanwhile has no task to end it, and it is closed
    /// instead.
    fn keep(&mut self, dialed: Dialed, carriers: SharedHandle<Carriers>, idle_timeout: Duration) {
        let Dialed { carrier, egress } = dialed;
        let policy_id = egress.policy_id();
        let ending = end_carrier(
            &carrier,
            carriers,
            policy_id,
            egress.policy_cancel(),
            idle_timeout,
        );
        if egress.spawn_policy_task(ending).is_err() {
            carrier
                .connection
                .close(0x100_u32.into(), b"egress policy retired");
            carrier.h3_driver.abort();
            return;
        }
        // A keeper that cannot start leaves the carrier on the path it drew;
        // a chained carrier's path is its hop's.
        if carrier.socket.is_some() {
            let _ =
                egress.spawn_policy_task(keep_path(Arc::downgrade(&carrier), egress.detached()));
        }
        self.dialed
            .retain(|(_, carrier)| carrier.strong_count() > 0);
        self.dialed.push((policy_id, Arc::downgrade(&carrier)));
        self.riding = Some((policy_id, carrier));
    }

    /// Whether `carrier`, dialed under policy `policy_id`, is the one new
    /// flows ride.
    fn rides(&self, policy_id: u64, carrier: &Weak<Hysteria2Client>) -> bool {
        self.riding
            .as_ref()
            .is_some_and(|(id, riding)| *id == policy_id && Arc::as_ptr(riding) == carrier.as_ptr())
    }
}

/// Ends a carrier the node keeps: when its policy retires, its connection
/// closes, or no stream or UDP session has ridden it for `idle_timeout`, it
/// is new flows' carrier no more, and its connection and endpoint close.
fn end_carrier(
    carrier: &Arc<Hysteria2Client>,
    carriers: SharedHandle<Carriers>,
    policy_id: u64,
    cancel: CancellationToken,
    idle_timeout: Duration,
) -> impl std::future::Future<Output = ()> + Send + 'static {
    let connection = carrier.connection.clone();
    let endpoint = carrier.endpoint.clone();
    let h3_abort = carrier.h3_driver.abort_handle();
    let carrier = Arc::downgrade(carrier);
    async move {
        let unused = async {
            loop {
                // Under the lock a flow takes the carrier under, so that none
                // takes one that is going.
                let until = {
                    let mut held = carriers.lock();
                    let Some(live) = carrier.upgrade() else {
                        return;
                    };
                    let last_active = *live.last_active.lock().expect("Hysteria2 last_active");
                    if live.active_leases.load(Ordering::Acquire) > 0 {
                        tokio::time::Instant::now() + idle_timeout
                    } else if last_active.elapsed() < idle_timeout {
                        last_active + idle_timeout
                    } else {
                        if held.rides(policy_id, &carrier) {
                            held.riding = None;
                        }
                        return;
                    }
                };
                tokio::time::sleep_until(until).await;
            }
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {}
            _ = connection.closed() => {}
            () = unused => {}
        }
        let ridden = {
            let mut held = carriers.lock();
            if held.rides(policy_id, &carrier) {
                held.riding.take()
            } else {
                None
            }
        };
        drop(ridden);
        connection.close(0x100_u32.into(), b"carrier retired");
        h3_abort.abort();
        endpoint.close(0x100_u32.into(), b"carrier retired");
        endpoint.wait_idle().await;
    }
}

impl Hysteria2Connector {
    pub(crate) fn new(
        host: String,
        port: u16,
        dialer: Dialer,
        options: &Hysteria2NodeOptions,
    ) -> Self {
        Self {
            node: Arc::new(Node {
                config: Hysteria2Config::from_options(host, port, dialer, options),
                quic_config: OnceLock::new(),
            }),
            carriers: Shared::new(Carriers::default()),
            idle_timeout: HYSTERIA2_IDLE_TIMEOUT,
        }
    }

    /// One QUIC handshake to an address, for the tests that count sockets.
    #[cfg(test)]
    fn one_path(&mut self) {
        Arc::get_mut(&mut self.node)
            .expect("a connector that has not dialed")
            .config
            .paths = 1;
    }

    /// The fixed send rate the carrier connection agreed at authentication,
    /// 0 when it kept congestion control.
    #[cfg(all(test, feature = "server"))]
    pub(super) async fn agreed_send_rate(&self, egress: &EgressRuntime) -> u64 {
        let client = self.client(egress).await.expect("carrier connects");
        client
            .connection
            .congestion_state()
            .into_any()
            .downcast::<super::congestion::RateControl>()
            .expect("Hysteria2 connections use the rate controller")
            .fixed_rate()
    }

    /// The carrier a flow of `egress` rides: the node's, or one dialed now
    /// for every flow that waits for it (see [`Shared`]). The dial is no
    /// flow's own: run by the flow that came first with the rest waiting at
    /// a lock, a server that did not answer failed them one dial after
    /// another, each from the start, and a flow that gave up took the
    /// handshake with it.
    async fn client(&self, egress: &EgressRuntime) -> Result<Arc<Hysteria2Client>, OutboundError> {
        let retired = || OutboundError::new(OutboundStage::Local, "egress policy retired");
        let cancel = egress.policy_cancel();
        // A timed probe measures handshake + request end-to-end (like WarmCarriers
        // and GrpcCarrier) without caching a background QUIC carrier or path-probe
        // tasks for nodes that carry no user traffic.
        if egress.is_probe() {
            if cancel.is_cancelled() {
                return Err(retired());
            }
            let node = &*self.node;
            let deadline = tokio::time::Instant::now() + HYSTERIA2_CONNECT_TIMEOUT;
            let connected = Arc::new(tokio::select! { biased;
                _ = cancel.cancelled() => return Err(retired()),
                connected = Hysteria2Client::connect(&node.config, &node.quic_config, egress, deadline) => connected?,
            });
            egress.record_binding(connected.binding().carried());
            return Ok(connected);
        }
        loop {
            if cancel.is_cancelled() {
                return Err(retired());
            }
            let (slept, opening) = {
                let mut carriers = self.carriers.lock();
                // A carrier from before the host slept is not reused: the
                // server has likely dropped it, and its idle timeout would
                // only notice after as long again in waking time. It is
                // closed, so that the UDP flows on it notice now.
                let slept = carriers
                    .riding
                    .take_if(|(_, carrier)| crate::suspension::slept_since(carrier.awake));
                let riding = carriers.riding.as_ref().filter(|(policy, carrier)| {
                    *policy == egress.policy_id()
                        && carrier.is_open()
                        && !carrier.parked.load(Ordering::Acquire)
                });
                if let Some((_, carrier)) = riding {
                    *carrier.last_active.lock().expect("Hysteria2 last_active") =
                        tokio::time::Instant::now();
                    egress.record_binding(carrier.binding().carried());
                    return Ok(Arc::clone(carrier));
                }
                let node = Arc::clone(&self.node);
                let handle = self.carriers.handle();
                let idle_timeout = self.idle_timeout;
                let opening = carriers.opening(
                    egress,
                    |egress| async move {
                        let deadline = tokio::time::Instant::now() + HYSTERIA2_CONNECT_TIMEOUT;
                        let carrier = Hysteria2Client::connect(
                            &node.config,
                            &node.quic_config,
                            &egress,
                            deadline,
                        )
                        .await?;
                        Ok(Dialed {
                            carrier: Arc::new(carrier),
                            egress,
                        })
                    },
                    move |carriers, dialed| carriers.keep(dialed, handle, idle_timeout),
                );
                (slept, opening)
            };
            if let Some((_, slept)) = slept {
                slept.connection.close(0x100_u32.into(), b"host slept");
            }
            opening?.wait(egress).await?;
        }
    }
}

/// The node is gone: the carrier its flows rode goes on for the streams
/// and sessions still on it, and no longer for the node.
impl Drop for Hysteria2Connector {
    fn drop(&mut self) {
        let riding = self.carriers.lock().riding.take();
        drop(riding);
    }
}

impl fmt::Debug for Hysteria2Connector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Hysteria2Connector")
            .field("server_addr", &self.node.config.server_addr())
            .field("server_name", &self.node.config.server_name())
            .field("insecure", &self.node.config.insecure)
            .finish_non_exhaustive()
    }
}

impl OutboundConnector for Hysteria2Connector {
    fn carrier_runtime(&self) -> Option<tokio::runtime::Id> {
        let carriers = self.carriers.lock();
        let (_, carrier) = carriers.riding.as_ref()?;
        carrier.is_open().then_some(carrier.runtime)
    }

    fn connect_stream<'a>(
        &'a self,
        egress: &'a EgressRuntime,
        target: &'a ConnectTarget,
        early_data: &'a [u8],
    ) -> OutboundFuture<'a, BoxedOutboundStream> {
        Box::pin(async move {
            let client = self.client(egress).await?;
            egress.note_hop_established();
            let mut stream = client.tcp_connect(&target.authority()).await?;
            // Without fast-open the server already confirmed the target.
            let stage = if client.fast_open {
                OutboundStage::HopConnect
            } else {
                OutboundStage::Target
            };
            write_early_data(&mut stream, early_data).await.at(stage)?;
            Ok(Box::new(stream) as BoxedOutboundStream)
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        egress: &'a EgressRuntime,
        _target: &'a ConnectTarget,
    ) -> OutboundFuture<'a, OutboundDatagramTransport> {
        Box::pin(async move {
            let client = self.client(egress).await?;
            let session = client.udp_session().at(OutboundStage::HopProtocol)?;
            let io = Arc::new(Hysteria2UdpSessionIo {
                connection: client.connection.clone(),
                first_close: Arc::clone(&client.first_close),
                session_id: session.id,
                next_packet_id: AtomicU16::new(0),
                receive: StdMutex::new(Hysteria2UdpReceive {
                    receiver: session.receiver,
                    defragger: Hysteria2UdpDefragger::default(),
                    stashed: None,
                }),
                pump: OnceLock::new(),
                manager: Arc::downgrade(
                    client
                        .udp_manager
                        .as_ref()
                        .expect("UDP session only exists when manager exists"),
                ),
                _lease: CarrierLease::acquire(client),
            });
            Ok(OutboundDatagramTransport {
                sender: Box::new(Hysteria2DatagramSender(Arc::clone(&io))),
                receiver: Box::new(Hysteria2DatagramReceiver(io)),
            })
        })
    }

    fn supports_udp(&self) -> bool {
        true
    }

    /// The carriers follow the network (QUIC connection migration, RFC 9000
    /// §9): one whose socket the change stranded, or that is bound off the
    /// uplink new dials take now, moves to a new socket on that uplink, and
    /// the streams and UDP sessions on it carry on. A stranded carrier with
    /// no uplink to move to is parked, out of new dials, until a later change
    /// brings one or its idle timeout closes it. A chained carrier has no
    /// socket of this host to move; its hop follows the network itself. A
    /// dial in flight has nothing yet to move, and is given up for one on
    /// the network there is now when the change took its own away (see
    /// [`Shared`]).
    fn network_changed(&self, change: &NetworkChange, egress: &EgressRuntime) {
        let (slept, carriers) = {
            let mut carriers = self.carriers.lock();
            carriers.network_changed(change);
            let slept = carriers.riding.take_if(|(policy, carrier)| {
                *policy == egress.policy_id() && crate::suspension::slept_since(carrier.awake)
            });
            carriers
                .dialed
                .retain(|(_, carrier)| carrier.strong_count() > 0);
            let live: Vec<_> = carriers
                .dialed
                .iter()
                .filter(|(policy, _)| *policy == egress.policy_id())
                .filter_map(|(_, carrier)| carrier.upgrade())
                .collect();
            (slept, live)
        };
        if let Some((_, slept)) = slept {
            let _ = slept.first_close.set(quinn::ConnectionError::LocallyClosed);
            slept.connection.close(0x100_u32.into(), b"host slept");
        }
        for carrier in carriers {
            if !carrier.is_open() {
                continue;
            }
            if crate::suspension::slept_since(carrier.awake) {
                let _ = carrier
                    .first_close
                    .set(quinn::ConnectionError::LocallyClosed);
                carrier.connection.close(0x100_u32.into(), b"host slept");
                continue;
            }
            if carrier.socket.is_none() {
                continue;
            }
            let binding = carrier.binding();
            let was_parked = carrier.parked.load(Ordering::Acquire);
            let newly_stranded = change.strands(&binding);
            if newly_stranded {
                // Park synchronously before spawning the async move task so
                // concurrent dials do not ride the dead socket and any rapid
                // same-interface recovery arriving while path probes are still
                // in flight observes `parked == true` and schedules a move.
                carrier.parked.store(true, Ordering::Release);
            }
            let stranded = was_parked || newly_stranded;
            if stranded || change.moves(&binding) {
                let target_gen = carrier.move_gen.fetch_add(1, Ordering::AcqRel) + 1;
                let policy = egress.clone();
                // A retired policy closes its carriers itself.
                let _ = egress.spawn_policy_task(async move {
                    if let Some(rx_before) =
                        carrier.move_to_uplink(&policy, stranded, target_gen).await
                    {
                        let verify = carrier.verify_moved_path(
                            rx_before,
                            target_gen,
                            MIGRATION_VERIFY_TIMEOUT,
                        );
                        if stranded
                            && carrier.negotiates.load(Ordering::Relaxed)
                            && carrier.active_leases.load(Ordering::Relaxed) > 0
                        {
                            let (_, ()) = tokio::join!(carrier.check_path(&policy), verify);
                        } else {
                            verify.await;
                        }
                    }
                });
            }
        }
    }
}

/// Parses Hysteria2 UDP obfuscation options (`obfs` + `obfs-password`).
fn parse_obfs_config(
    obfs: Option<&str>,
    obfs_password: Option<&str>,
) -> Result<Option<Arc<[u8]>>, String> {
    let psk = obfs_password.filter(|s| !s.is_empty());
    match obfs.map(str::trim) {
        None | Some("") => {
            if psk.is_some() {
                Err("hysteria2 obfs-password requires obfs: salamander".into())
            } else {
                Ok(None)
            }
        }
        Some(kind) if kind.eq_ignore_ascii_case("none") => {
            if psk.is_some() {
                Err("hysteria2 obfs-password requires obfs: salamander".into())
            } else {
                Ok(None)
            }
        }
        Some(kind) if kind.eq_ignore_ascii_case("salamander") => {
            let Some(psk) = psk else {
                return Err("hysteria2 obfs: salamander requires obfs-password".into());
            };
            validate_salamander_psk(psk).map(Some)
        }
        Some(other) => Err(format!(
            "hysteria2 obfs '{other}' is not supported (expected 'salamander')"
        )),
    }
}

/// Why a node with these options cannot connect, if it cannot.
pub(crate) fn unsupported_option(options: &Hysteria2NodeOptions) -> Option<String> {
    if let Err(error) = parse_obfs_config(options.obfs.as_deref(), options.obfs_password.as_deref())
    {
        return Some(error);
    }
    if let Err(error) = parse_strict_bandwidth_bps("up", options.up.as_deref()) {
        return Some(error);
    }
    if let Err(error) = parse_strict_bandwidth_bps("down", options.down.as_deref()) {
        return Some(error);
    }
    None
}

#[derive(Debug, Clone)]
struct Hysteria2Config {
    host: String,
    port: u16,
    auth: String,
    sni: Option<String>,
    insecure: bool,
    alpn: Vec<Vec<u8>>,
    fast_open: bool,
    obfs: Result<Option<Arc<[u8]>>, String>,
    bandwidth_error: Option<String>,
    /// Client download bandwidth in bytes/second, sent as `Hysteria-CC-RX` so
    /// the server can send at this rate. 0 means "unknown" — the server keeps
    /// congestion control (protocol default).
    recv_bps: u64,
    /// Client upload bandwidth in bytes/second. Bounded by the server's
    /// receive rate, it becomes the connection's fixed send rate after
    /// authentication; 0 keeps congestion control.
    send_bps: u64,
    /// QUIC handshakes a carrier dial starts at once to an address:
    /// [`PATH_CANDIDATES`]; tests that count sockets start one.
    paths: usize,
    /// How the carrier reaches the server: from this host, or over the
    /// datagrams of the hop the node's `dialer-proxy` names.
    dialer: Dialer,
}

impl Hysteria2Config {
    fn from_options(
        host: String,
        port: u16,
        dialer: Dialer,
        options: &Hysteria2NodeOptions,
    ) -> Self {
        let auth = options.password.clone();
        let TlsClientOptions {
            server_name: sni,
            insecure,
            mut alpn,
        } = TlsClientOptions::from_node(&options.tls);
        if alpn.is_empty() {
            alpn.push(b"h3".to_vec());
        }
        let fast_open = options.fast_open;
        let obfs = parse_obfs_config(options.obfs.as_deref(), options.obfs_password.as_deref());
        let mut bandwidth_error = None;
        let send_bps = match parse_strict_bandwidth_bps("up", options.up.as_deref()) {
            Ok(bps) => bps,
            Err(error) => {
                bandwidth_error.get_or_insert(error);
                0
            }
        };
        let recv_bps = match parse_strict_bandwidth_bps("down", options.down.as_deref()) {
            Ok(bps) => bps,
            Err(error) => {
                bandwidth_error.get_or_insert(error);
                0
            }
        };
        Self {
            host,
            port,
            auth,
            sni,
            insecure,
            alpn,
            fast_open,
            obfs,
            bandwidth_error,
            recv_bps,
            send_bps,
            paths: PATH_CANDIDATES,
            dialer,
        }
    }

    fn server_addr(&self) -> String {
        crate::target::authority(&self.host, self.port)
    }

    fn server_name(&self) -> &str {
        self.sni.as_deref().unwrap_or(&self.host)
    }
}

struct Hysteria2Client {
    connection: quinn::Connection,
    first_close: Arc<OnceLock<quinn::ConnectionError>>,
    endpoint: Endpoint,
    /// Where the carrier's socket leaves the host; a move replaces it.
    binding: StdMutex<EgressBinding>,
    /// The agreed send rate, which the pacer of every socket the carrier
    /// moves to reads as well.
    send_rate: Arc<SendRate>,
    /// Stranded, with no uplink to move to.
    parked: AtomicBool,
    /// The server has answered a path probe, so a move probes for its path.
    negotiates: AtomicBool,
    /// One move at a time, superseded by newer network-change generations.
    moving: Mutex<()>,
    move_gen: AtomicU64,
    /// The suspension mark when the carrier connected.
    awake: i64,
    fast_open: bool,
    obfs: Option<Arc<[u8]>>,
    udp_manager: Option<Arc<Hysteria2UdpSessionManager>>,
    /// The proxied-TCP streams' turns at the connection's send space.
    turns: Arc<SendTurns>,
    /// Drives the HTTP/3 connection for the tunnel's lifetime and holds the
    /// control/QPACK streams open. Aborted on drop; see
    /// [`authenticate_hysteria2_connection`] for why it must outlive auth.
    h3_driver: JoinHandle<()>,
    /// The runtime the endpoint and connection drivers run on: the one that
    /// dialed the carrier.
    runtime: tokio::runtime::Id,
    /// The socket of this host the carrier rides, which a move replaces.
    /// None for a chained carrier: it rides a hop's datagrams until it
    /// closes, with no socket of this host to move or to probe paths with.
    socket: Option<StdMutex<Arc<ProbedSocket>>>,
    /// Open TCP streams and UDP sessions currently riding this carrier.
    active_leases: AtomicUsize,
    /// Last moment a dial took this carrier or its last active lease dropped.
    last_active: StdMutex<tokio::time::Instant>,
}

/// Keeps a shared `Hysteria2Client` alive and out of idle retirement while a
/// proxied TCP stream or UDP session rides it.
struct CarrierLease(Arc<Hysteria2Client>);

impl CarrierLease {
    fn acquire(client: Arc<Hysteria2Client>) -> Self {
        client.active_leases.fetch_add(1, Ordering::AcqRel);
        Self(client)
    }
}

impl Drop for CarrierLease {
    fn drop(&mut self) {
        *self.0.last_active.lock().expect("Hysteria2 last_active") = tokio::time::Instant::now();
        self.0.active_leases.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Hysteria2Client {
    /// Connects to the first of the server's resolved addresses that
    /// completes the QUIC handshake and HTTP/3 authentication by `deadline`,
    /// or, for a chained node, through its hop.
    async fn connect(
        config: &Hysteria2Config,
        quic_config: &OnceLock<Result<ClientConfig, String>>,
        egress: &EgressRuntime,
        deadline: tokio::time::Instant,
    ) -> Result<Self, OutboundError> {
        if config.auth.is_empty() {
            return Err(OutboundError::new(
                OutboundStage::Config,
                "hysteria2 password/auth is required",
            ));
        }
        if let Err(error) = &config.obfs {
            return Err(OutboundError::new(OutboundStage::Config, error.clone()));
        }
        if let Some(error) = &config.bandwidth_error {
            return Err(OutboundError::new(OutboundStage::Config, error.clone()));
        }

        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        }
        let server = ConnectTarget {
            host: config.host.as_str().into(),
            port: config.port,
        };
        let recording = egress.with_binding_recorder();
        if let Some(hop) = config.dialer.hop(&recording, &server)? {
            let chained = Self::connect_via(config, quic_config, egress, &recording, hop, server);
            return tokio::time::timeout_at(deadline, chained)
                .await
                .unwrap_or_else(|_| {
                    Err(OutboundError::new(
                        OutboundStage::HopConnect,
                        "Hysteria2 dial through the dialer-proxy timed out",
                    ))
                });
        }
        let candidates = egress
            .resolve_candidates(
                &config.host,
                config.port,
                crate::dns::service::QueryPurpose::ProxyEndpoint,
            )
            .at(OutboundStage::Local)?;
        Self::connect_candidates(config, quic_config, egress, candidates, deadline).await
    }

    /// Races the candidates with the egress TCP dial's pacing: a staggered
    /// attempt per address, families alternating, all sharing `deadline`. A
    /// bound UDP socket proves nothing about the server, so an attempt counts
    /// only once the server authenticated it; the losers are dropped, which
    /// closes their endpoints.
    async fn connect_candidates(
        config: &Hysteria2Config,
        quic_config: &OnceLock<Result<ClientConfig, String>>,
        egress: &EgressRuntime,
        candidates: Pending<'_, Result<Vec<SocketAddr>, String>>,
        deadline: tokio::time::Instant,
    ) -> Result<Self, OutboundError> {
        race_connections(candidates, deadline, |server_addr| async move {
            Self::connect_addr(config, quic_config, egress, server_addr)
                .await
                .map_err(CarrierAttempt)
        })
        .await
        .map(|(_, client)| client)
        .map_err(|failure| carrier_failure(config, failure))
    }

    async fn connect_addr(
        config: &Hysteria2Config,
        quic_config: &OnceLock<Result<ClientConfig, String>>,
        egress: &EgressRuntime,
        server_addr: SocketAddr,
    ) -> Result<Self, OutboundError> {
        egress
            .check_udp_remote(server_addr)
            .map_err(OutboundError::hop_dial)?;
        let handshaken =
            handshake_on_fastest_path(config, quic_config, egress, server_addr).await?;
        Self::authenticated(config, egress, handshaken).await
    }

    /// Connects through `hop`, the outbound the node's dialer-proxy resolved
    /// to: one QUIC handshake over the hop's datagrams to the server, whose
    /// name only the hop resolves. `recording` records where the hop's own
    /// socket leaves this host.
    async fn connect_via(
        config: &Hysteria2Config,
        quic_config: &OnceLock<Result<ClientConfig, String>>,
        egress: &EgressRuntime,
        recording: &EgressRuntime,
        hop: Hop,
        server: ConnectTarget,
    ) -> Result<Self, OutboundError> {
        let datagrams = hop.datagrams(&server).await?;
        // Where the dial leaves from, as a dial from this host records it.
        egress.record_binding(recording.recorded_binding());
        let remote = remote_address(&server);
        let send_rate = Arc::new(SendRate::default());
        let hop_sock: Arc<dyn AsyncUdpSocket> = Arc::new(HopSocket::new(datagrams, server, remote));
        let obfs = config.obfs.as_ref().ok().and_then(Clone::clone);
        let raw_sock: Arc<dyn AsyncUdpSocket> = match obfs {
            Some(psk) => Arc::new(SalamanderSocket::new(hop_sock, psk)),
            None => hop_sock,
        };
        let socket = Arc::new(PacedSocket::new(raw_sock, Arc::clone(&send_rate)));
        let endpoint = quic_endpoint(socket)?;
        let connecting = begin_quic_dial(config, quic_config, &endpoint, remote, &send_rate)?;
        let handshaken = Handshaken {
            connection: finish_quic_dial(connecting).await?,
            endpoint,
            binding: recording.recorded_binding(),
            send_rate,
            socket: None,
        };
        Self::authenticated(config, egress, handshaken).await
    }

    /// The carrier once the server authenticated its QUIC connection.
    async fn authenticated(
        config: &Hysteria2Config,
        egress: &EgressRuntime,
        handshaken: Handshaken,
    ) -> Result<Self, OutboundError> {
        let Handshaken {
            connection,
            endpoint,
            binding,
            send_rate,
            socket,
        } = handshaken;
        let (auth, h3_driver, first_close) =
            authenticate_hysteria2_connection(&connection, config, egress).await?;
        send_rate.set(auth.server_rx.send_rate(config.send_bps));
        let udp_manager = auth
            .udp_enabled
            .then(|| Hysteria2UdpSessionManager::new(connection.clone(), egress))
            .transpose()
            .at(OutboundStage::Local)?;
        let turns = SendTurns::of(&connection, &send_rate);

        Ok(Self {
            connection,
            first_close,
            endpoint,
            binding: StdMutex::new(binding),
            send_rate,
            parked: AtomicBool::new(false),
            negotiates: AtomicBool::new(false),
            moving: Mutex::new(()),
            move_gen: AtomicU64::new(0),
            awake: crate::suspension::mark(),
            fast_open: config.fast_open,
            obfs: config.obfs.as_ref().ok().and_then(Clone::clone),
            udp_manager,
            turns,
            h3_driver,
            runtime: tokio::runtime::Handle::current().id(),
            socket: socket.map(StdMutex::new),
            active_leases: AtomicUsize::new(0),
            last_active: StdMutex::new(tokio::time::Instant::now()),
        })
    }

    fn is_open(&self) -> bool {
        self.connection.close_reason().is_none()
    }

    fn binding(&self) -> EgressBinding {
        *self.binding.lock().expect("Hysteria2 carrier binding")
    }

    /// The socket of this host the carrier rides; none for a chained one.
    fn own_socket(&self) -> Option<Arc<ProbedSocket>> {
        self.socket
            .as_ref()
            .map(|socket| Arc::clone(&socket.lock().expect("Hysteria2 carrier socket")))
    }

    /// Moves the connection to a new socket on the current uplink: of
    /// [`PATH_PROBES`] fresh ones, the first whose probe the server answers
    /// if it has answered probes before, else any. quinn keeps reading the
    /// old socket until the server answers on the new one, and the server
    /// takes the new address as the client's once it has validated the path.
    /// A stranded carrier that cannot move is parked. Returns the pre-rebind
    /// inbound datagram count when a rebind occurred.
    async fn move_to_uplink(
        &self,
        egress: &EgressRuntime,
        stranded: bool,
        target_gen: u64,
    ) -> Option<u64> {
        let _moving = self.moving.lock().await;
        if self.move_gen.load(Ordering::Acquire) != target_gen {
            return None;
        }
        // When already parked (`stranded`), rebind immediately onto one fresh
        // socket so waiting streams and new dials resume with zero probe
        // round-trip or ARP-warmup stall; path optimization runs afterwards.
        let probing = !stranded && self.negotiates.load(Ordering::Relaxed);
        let mut sockets = self
            .fresh_sockets(egress, if probing { PATH_PROBES } else { 1 })
            .await;
        let chosen = if probing && !sockets.is_empty() {
            self.fastest(&sockets).await.map_or(0, |(index, _)| index)
        } else {
            0
        };
        if self.move_gen.load(Ordering::Acquire) != target_gen {
            return None;
        }
        let rx_before = self.connection.stats().udp_rx.datagrams;
        let moved = chosen < sockets.len() && {
            let (socket, binding) = sockets.swap_remove(chosen);
            self.rebind(socket, binding)
        };
        if moved {
            self.parked.store(false, Ordering::Release);
            Some(rx_before)
        } else {
            if stranded {
                self.parked.store(true, Ordering::Release);
            }
            None
        }
    }

    /// Confirms that a migrated QUIC connection actually hears back from the
    /// server within `budget` (answering `rebind_abstract`'s QUIC `PING` or
    /// PTO retransmissions). If the server dropped the session or the new
    /// network blackholes the old peer/CID, closes the carrier immediately so
    /// new dials reconnect cleanly instead of stalling until the 30 s idle
    /// timeout.
    async fn verify_moved_path(&self, rx_before: u64, target_gen: u64, budget: Duration) {
        let deadline = tokio::time::Instant::now() + budget;
        loop {
            if !self.is_open()
                || self.move_gen.load(Ordering::Acquire) != target_gen
                || self.parked.load(Ordering::Acquire)
                || self.connection.stats().udp_rx.datagrams > rx_before
            {
                return;
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                let _ = self.first_close.set(quinn::ConnectionError::LocallyClosed);
                self.connection
                    .close(0x100_u32.into(), b"carrier migration unacknowledged");
                return;
            }
            let step = (deadline - now).min(Duration::from_millis(50));
            tokio::select! {
                biased;
                _ = self.connection.closed() => return,
                () = tokio::time::sleep(step) => {}
            }
        }
    }

    /// Moves the carrier to a faster path if probing [`PATH_PROBES`] fresh
    /// sockets finds one: its round trip under two thirds of what as many
    /// probes sent from the carrier's own socket at the same moment take,
    /// and at least [`PATH_GAIN`] shorter. Both sides are the first answer
    /// to the same packet at the same time, so a delay every path has, or
    /// one that has passed and still weighs on the connection's smoothed
    /// estimate, moves nothing; nor does a carrier whose own probes go
    /// unanswered. Whether it moved.
    async fn check_path(&self, egress: &EgressRuntime) -> bool {
        let _moving = self.moving.lock().await;
        let Some(own) = self.own_socket() else {
            return false;
        };
        let mut sockets = self.fresh_sockets(egress, PATH_PROBES).await;
        let server = self.connection.remote_address();
        let (current, fastest) = tokio::join!(
            own.round_trip(server, PATH_PROBES, PROBE_WAIT),
            self.fastest(&sockets)
        );
        let (Some(current), Some((index, rtt))) = (current, fastest) else {
            return false;
        };
        if rtt.mul_f64(1.5) >= current || current.saturating_sub(rtt) < PATH_GAIN {
            return false;
        }
        let (socket, binding) = sockets.swap_remove(index);
        self.rebind(socket, binding)
    }

    /// Up to `count` sockets for the carrier on the current uplink.
    async fn fresh_sockets(
        &self,
        egress: &EgressRuntime,
        count: usize,
    ) -> Vec<(tokio::net::UdpSocket, EgressBinding)> {
        let server = self.connection.remote_address();
        let mut sockets = Vec::new();
        for _ in 0..count {
            if let Ok(bound) = bind_carrier_socket(egress, server).await {
                sockets.push(bound);
            }
        }
        sockets
    }

    /// The first of `sockets` whose path probe the server answers within
    /// [`PROBE_WAIT`], with its round trip (see [`paths`]).
    async fn fastest(
        &self,
        sockets: &[(tokio::net::UdpSocket, EgressBinding)],
    ) -> Option<(usize, Duration)> {
        let probed: Vec<_> = sockets.iter().map(|(socket, _)| socket).collect();
        let fastest = paths::fastest(
            &probed,
            self.connection.remote_address(),
            PROBE_WAIT,
            self.obfs.as_deref(),
        )
        .await;
        if fastest.is_some() {
            self.negotiates.store(true, Ordering::Relaxed);
        }
        fastest
    }

    /// Moves the connection onto `socket`; whether it moved.
    fn rebind(&self, socket: tokio::net::UdpSocket, binding: EgressBinding) -> bool {
        let server = self.connection.remote_address();
        let (Some(own), Ok(socket)) = (
            &self.socket,
            quinn_socket(socket, server, &self.send_rate, self.obfs.as_ref()),
        ) else {
            return false;
        };
        let binding = binding.at(socket.local_addr());
        if self.endpoint.rebind_abstract(socket.clone()).is_err() {
            return false;
        }
        // What the controller learned describes the path left behind: a
        // policer's rate, say, on the 2.4 GHz band the host just left.
        self.send_rate.moved();
        *self.binding.lock().expect("Hysteria2 carrier binding") = binding;
        *own.lock().expect("Hysteria2 carrier socket") = socket;
        true
    }

    async fn tcp_connect(
        self: &Arc<Self>,
        address: &str,
    ) -> Result<Hysteria2TcpStream, OutboundError> {
        let carrier = |what: &str, error: &dyn fmt::Display| {
            OutboundError::new(
                OutboundStage::HopConnect,
                format!("failed to {what} Hysteria2 TCP stream: {error}"),
            )
        };
        let (send, recv) = self
            .connection
            .open_bi()
            .await
            .map_err(|error| carrier("open", &error))?;
        let mut send = self.turns.stream(send);
        send.write_all(&encode_tcp_request(address))
            .await
            .map_err(|error| carrier("send the request on a", &error))?;
        send.flush()
            .await
            .map_err(|error| carrier("flush the request on a", &error))?;
        let mut stream =
            Hysteria2TcpStream::new(send, recv, CarrierLease::acquire(Arc::clone(self)));
        if !self.fast_open {
            stream.establish().await.map_err(|error| {
                // `poll_establish` marks the server's verdict on the target
                // as refused and a response it cannot parse as invalid data.
                let stage = match error.kind() {
                    io::ErrorKind::ConnectionRefused => OutboundStage::Target,
                    io::ErrorKind::InvalidData => OutboundStage::HopProtocol,
                    _ => OutboundStage::HopConnect,
                };
                OutboundError::new(stage, error.to_string())
            })?;
        }
        Ok(stream)
    }

    fn udp_session(&self) -> Result<Hysteria2UdpSession, String> {
        self.udp_manager
            .as_ref()
            .ok_or_else(|| "Hysteria2 server did not enable UDP relay".to_string())?
            .new_session()
    }
}

impl Drop for Hysteria2Client {
    fn drop(&mut self) {
        // Close the QUIC connection first so the driver task's `poll_close`
        // resolves and quinn suppresses the control/QPACK stream FINs, then
        // abort in case it is parked elsewhere.
        if let Some(reason) = self.connection.close_reason() {
            let _ = self.first_close.set(reason);
        } else {
            let _ = self.first_close.set(quinn::ConnectionError::LocallyClosed);
            self.connection.close(0x100_u32.into(), b"");
        }
        self.h3_driver.abort();
    }
}

/// One Hysteria2 UDP session: what the session actor's halves and the packet
/// pump share. Messages to the session arrive on `receive`, demultiplexed
/// from the connection's datagrams by the session manager.
struct Hysteria2UdpSessionIo {
    connection: quinn::Connection,
    first_close: Arc<OnceLock<quinn::ConnectionError>>,
    session_id: u32,
    /// Monotonic per-session packet id. Fragments of one datagram share it so
    /// the peer's defragger groups them; a wrapping counter (never a random
    /// draw) keeps consecutive datagrams from colliding on the same id.
    next_packet_id: AtomicU16,
    receive: StdMutex<Hysteria2UdpReceive>,
    /// Set once the packet pump reads the session (see
    /// [`PumpDatagrams::hand_reads_to`]).
    pump: OnceLock<std::task::Waker>,
    manager: Weak<Hysteria2UdpSessionManager>,
    /// Keeps the QUIC connection the session rides alive while it is in use.
    _lease: CarrierLease,
}

struct Hysteria2UdpReceive {
    receiver: mpsc::Receiver<Hysteria2UdpMessage>,
    defragger: Hysteria2UdpDefragger,
    /// A message taken while registering the pump's wakeup, read next.
    stashed: Option<Hysteria2UdpMessage>,
}

impl Hysteria2UdpSessionIo {
    /// The target address rides every message (Hysteria2 UDP carries it in
    /// the datagram header), so one session relays to every remote the client
    /// addresses (EIM). All fragment enqueues are synchronous.
    fn send(&self, target: &str, payload: &[u8]) -> Result<(), UdpSendError> {
        let packet_id = self.next_packet_id.fetch_add(1, Ordering::Relaxed);
        send_udp_message(
            &self.connection,
            self.session_id,
            packet_id,
            target,
            payload,
        )
        .map(|_| ())
    }
}

impl Drop for Hysteria2UdpSessionIo {
    fn drop(&mut self) {
        if let Some(manager) = self.manager.upgrade() {
            manager.remove(self.session_id);
        }
    }
}

impl PumpDatagrams for Hysteria2UdpSessionIo {
    fn try_send(&self, to: &PumpTo, payload: &[u8]) -> io::Result<()> {
        let result = match to {
            PumpTo::Addr(remote) => {
                // A socket address prints in at most 58 bytes
                // ("[v6%scope]:port"): written on the stack, the send
                // allocates only the buffer quinn takes.
                let mut text = [0_u8; 64];
                let mut cursor = io::Cursor::new(&mut text[..]);
                write!(cursor, "{remote}")?;
                let length = cursor.position() as usize;
                let target = std::str::from_utf8(&text[..length]).map_err(io::Error::other)?;
                self.send(target, payload)
            }
            PumpTo::Name(authority) => self.send(authority, payload),
        };
        result.map_err(|error| match error {
            UdpSendError::ConnectionClosed(message) => {
                io::Error::new(io::ErrorKind::NotConnected, message)
            }
            UdpSendError::PacketTooLarge(message) => {
                io::Error::new(io::ErrorKind::InvalidInput, message)
            }
        })
    }

    fn hand_reads_to(&self, waker: std::task::Waker) {
        if self.pump.set(waker.clone()).is_ok() {
            // Whatever already waits is read on the first wakeup.
            waker.wake();
        }
    }

    fn try_recv(&self, buffer: &mut [u8]) -> io::Result<(usize, PumpFrom, usize)> {
        let mut receive = self.receive.lock().expect("Hysteria2 UDP session receive");
        loop {
            let message = match receive.stashed.take() {
                Some(message) => message,
                None => match receive.receiver.try_recv() {
                    Ok(message) => message,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        return Err(io::ErrorKind::ConnectionAborted.into())
                    }
                    Err(mpsc::error::TryRecvError::Empty) => {
                        let Some(waker) = self.pump.get() else {
                            return Err(io::ErrorKind::WouldBlock.into());
                        };
                        match receive.receiver.poll_recv(&mut Context::from_waker(waker)) {
                            Poll::Ready(Some(message)) => message,
                            Poll::Ready(None) => {
                                return Err(io::ErrorKind::ConnectionAborted.into())
                            }
                            Poll::Pending => return Err(io::ErrorKind::WouldBlock.into()),
                        }
                    }
                },
            };
            let Some(message) = receive.defragger.feed(message) else {
                continue;
            };
            // The message's own address is the reply origin (EIF); one that
            // names nothing is skipped.
            let Some(from) = pump_from(&message.addr) else {
                continue;
            };
            let length = message.data.len().min(buffer.len());
            buffer[..length].copy_from_slice(&message.data[..length]);
            return Ok((length, from, length));
        }
    }
}

/// Who a reply message names as its sender: an address, or the host name a
/// server answers a datagram sent to a name with.
fn pump_from(addr: &str) -> Option<PumpFrom> {
    match addr.parse::<SocketAddr>() {
        Ok(remote) => Some(PumpFrom::Addr(remote)),
        Err(_) => parse_connect_authority(addr).ok().map(PumpFrom::Name),
    }
}

fn classify_carrier_close(closed: quinn::ConnectionError) -> Result<(), DatagramError> {
    match &closed {
        quinn::ConnectionError::LocallyClosed => Ok(()),
        quinn::ConnectionError::ApplicationClosed(close)
            if close.error_code == VarInt::from_u32(0)
                || close.error_code == VarInt::from_u32(0x100) =>
        {
            Ok(())
        }
        quinn::ConnectionError::ConnectionClosed(close)
            if close.error_code == quinn::TransportErrorCode::NO_ERROR =>
        {
            Ok(())
        }
        _ => Err(DatagramError::Carrier(io::Error::from(closed))),
    }
}

struct Hysteria2DatagramSender(Arc<Hysteria2UdpSessionIo>);

impl OutboundDatagramSender for Hysteria2DatagramSender {
    fn send_cancellation(&self) -> crate::outbound::DatagramSendCancellation {
        // All fragment enqueues are synchronous within one poll; this send
        // has no await at which a partially submitted batch can be cancelled.
        crate::outbound::DatagramSendCancellation::AtomicDatagram
    }

    fn send<'a>(&'a self, target: &'a ConnectTarget, payload: &'a [u8]) -> DatagramFuture<'a, ()> {
        Box::pin(async move {
            self.0
                .send(&target.authority(), payload)
                .map_err(|error| match error {
                    UdpSendError::PacketTooLarge(message) => DatagramError::Rejected(format!(
                        "failed to send Hysteria2 UDP datagram: {message}"
                    )),
                    UdpSendError::ConnectionClosed(message) => {
                        DatagramError::Carrier(io::Error::new(
                            io::ErrorKind::NotConnected,
                            format!("failed to send Hysteria2 UDP datagram: {message}"),
                        ))
                    }
                })
        })
    }
}

struct Hysteria2DatagramReceiver(Arc<Hysteria2UdpSessionIo>);

impl OutboundDatagramReceiver for Hysteria2DatagramReceiver {
    fn pump_datagrams(&self) -> Option<Arc<dyn PumpDatagrams>> {
        Some(Arc::clone(&self.0) as Arc<dyn PumpDatagrams>)
    }

    fn ended(&mut self) -> DatagramFuture<'_, ()> {
        Box::pin(async move {
            let closed = self.0.connection.closed().await;
            let reason = self.0.first_close.get().cloned().unwrap_or(closed);
            classify_carrier_close(reason)
        })
    }

    fn recv(&mut self) -> DatagramFuture<'_, Option<(ConnectTarget, Vec<u8>)>> {
        Box::pin(async move {
            loop {
                let message = std::future::poll_fn(|cx| {
                    let mut receive = self
                        .0
                        .receive
                        .lock()
                        .expect("Hysteria2 UDP session receive");
                    if let Some(message) = receive.stashed.take() {
                        return Poll::Ready(Some(message));
                    }
                    receive.receiver.poll_recv(cx)
                })
                .await;
                let Some(message) = message else {
                    return Ok(None);
                };
                let full_message = self
                    .0
                    .receive
                    .lock()
                    .expect("Hysteria2 UDP session receive")
                    .defragger
                    .feed(message);
                if let Some(full_message) = full_message {
                    // The message's own address is the reply origin (EIF), the
                    // framing source for the client. A malformed address skips
                    // the datagram rather than tearing down the session.
                    let Ok(remote) = parse_connect_authority(&full_message.addr) else {
                        continue;
                    };
                    return Ok(Some((remote, Vec::from(full_message.data))));
                }
            }
        })
    }
}

struct Hysteria2UdpSession {
    id: u32,
    receiver: mpsc::Receiver<Hysteria2UdpMessage>,
}

struct UdpSessionTable {
    closed: bool,
    map: HashMap<u32, mpsc::Sender<Hysteria2UdpMessage>>,
}

struct Hysteria2UdpSessionManager {
    connection: quinn::Connection,
    sessions: StdMutex<UdpSessionTable>,
    next_id: AtomicU32,
}

impl Hysteria2UdpSessionManager {
    fn new(connection: quinn::Connection, egress: &EgressRuntime) -> Result<Arc<Self>, String> {
        let manager = Arc::new(Self {
            connection: connection.clone(),
            sessions: StdMutex::new(UdpSessionTable {
                closed: false,
                map: HashMap::new(),
            }),
            next_id: AtomicU32::new(1),
        });
        let weak = Arc::downgrade(&manager);
        let cancel = egress.policy_cancel();
        egress.spawn_policy_task(async move {
            tokio::select! { biased;
                _ = cancel.cancelled() => {},
                _ = receive_hysteria2_udp_messages(connection, Weak::clone(&weak)) => {},
            }
            if let Some(manager) = weak.upgrade() {
                manager.clear();
            }
        })?;
        Ok(manager)
    }

    fn new_session(&self) -> Result<Hysteria2UdpSession, String> {
        let mut sessions = self.sessions.lock().expect("hysteria2 UDP session map");
        if sessions.closed || self.connection.close_reason().is_some() {
            sessions.closed = true;
            sessions.map.clear();
            return Err("Hysteria2 QUIC connection is closed".into());
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (sender, receiver) = mpsc::channel(HYSTERIA2_UDP_SESSION_CHANNEL);
        sessions.map.insert(id, sender);
        Ok(Hysteria2UdpSession { id, receiver })
    }

    fn dispatch(&self, message: Hysteria2UdpMessage) {
        let sessions = self.sessions.lock().expect("hysteria2 UDP session map");
        if !sessions.closed {
            if let Some(sender) = sessions.map.get(&message.session_id) {
                let _ = sender.try_send(message);
            }
        }
    }

    fn remove(&self, session_id: u32) {
        self.sessions
            .lock()
            .expect("hysteria2 UDP session map")
            .map
            .remove(&session_id);
    }

    /// Marks the session table closed and drops every session sender so each
    /// receiver observes end-of-stream and no late `new_session` can strand an
    /// orphaned sender after the reader task exits.
    fn clear(&self) {
        let mut sessions = self.sessions.lock().expect("hysteria2 UDP session map");
        sessions.closed = true;
        sessions.map.clear();
    }
}

async fn receive_hysteria2_udp_messages(
    connection: quinn::Connection,
    manager: Weak<Hysteria2UdpSessionManager>,
) {
    loop {
        match connection.read_datagram().await {
            Ok(datagram) => {
                if let Some(message) = Hysteria2UdpMessage::parse(datagram) {
                    let Some(manager) = manager.upgrade() else {
                        return;
                    };
                    manager.dispatch(message);
                }
            }
            // The connection is gone: end every session so receive-only flows
            // stop waiting and the session actor rebuilds on the next datagram.
            Err(_) => {
                if let Some(manager) = manager.upgrade() {
                    manager.clear();
                }
                return;
            }
        }
    }
}

enum Hysteria2ClientRecv {
    Handshaking {
        recv: quinn::RecvStream,
        scratch: Vec<u8>,
    },
    Established(PrefixedStream<quinn::RecvStream>),
    Invalid,
}

struct Hysteria2TcpStream {
    send: TurnSend,
    recv: Hysteria2ClientRecv,
    /// Keeps the QUIC connection the stream rides alive while it is in use.
    _lease: CarrierLease,
}

impl Hysteria2TcpStream {
    fn new(send: TurnSend, recv: quinn::RecvStream, lease: CarrierLease) -> Self {
        Self {
            send,
            recv: Hysteria2ClientRecv::Handshaking {
                recv,
                scratch: Vec::new(),
            },
            _lease: lease,
        }
    }

    async fn establish(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| Pin::new(&mut *self).poll_establish(cx)).await
    }

    fn poll_establish(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = &mut *self;
        loop {
            let Hysteria2ClientRecv::Handshaking { recv, scratch } = &mut stream.recv else {
                return Poll::Ready(Ok(()));
            };
            match parse_tcp_response(scratch) {
                TcpResponseParse::Done { ok, consumed } => {
                    if !ok {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            "Hysteria2 server rejected TCP request",
                        )));
                    }
                    let Hysteria2ClientRecv::Handshaking { recv, mut scratch } =
                        std::mem::replace(&mut stream.recv, Hysteria2ClientRecv::Invalid)
                    else {
                        unreachable!()
                    };
                    let prefix = if consumed == scratch.len() {
                        Vec::new()
                    } else {
                        scratch.split_off(consumed)
                    };
                    stream.recv =
                        Hysteria2ClientRecv::Established(PrefixedStream::new(prefix, recv));
                    return Poll::Ready(Ok(()));
                }
                TcpResponseParse::Invalid => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Hysteria2 TCP response is malformed",
                    )));
                }
                TcpResponseParse::NeedMore => {
                    let mut temporary = [0_u8; 512];
                    let mut buffer = ReadBuf::new(&mut temporary);
                    match Pin::new(recv).poll_read(cx, &mut buffer) {
                        Poll::Ready(Ok(())) => {
                            let filled = buffer.filled();
                            if filled.is_empty() {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "Hysteria2 stream closed before TCP response",
                                )));
                            }
                            scratch.extend_from_slice(filled);
                        }
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }
        }
    }
}

impl AsyncRead for Hysteria2TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if matches!(self.recv, Hysteria2ClientRecv::Handshaking { .. }) {
            match self.as_mut().poll_establish(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        match &mut self.get_mut().recv {
            Hysteria2ClientRecv::Established(prefixed) => Pin::new(prefixed).poll_read(cx, buffer),
            Hysteria2ClientRecv::Handshaking { .. } | Hysteria2ClientRecv::Invalid => Poll::Ready(
                Err(io::Error::other("Hysteria2 TCP stream not established")),
            ),
        }
    }
}

impl AsyncWrite for Hysteria2TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send).poll_write(cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

/// The connector's QUIC client config. Clones retain the TLS session and QUIC
/// validation-token stores across carrier reconnects, within this compiled
/// connector only.
fn base_client_config(
    config: &Hysteria2Config,
    quic_config: &OnceLock<Result<ClientConfig, String>>,
) -> Result<ClientConfig, OutboundError> {
    quic_config
        .get_or_init(|| {
            let tls = crate::tls::node_client_config(config.insecure, &config.alpn);
            Ok(ClientConfig::new(Arc::new(
                quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|error| {
                    format!("failed to build Hysteria2 QUIC TLS config: {error}")
                })?,
            )))
        })
        .as_ref()
        .map_err(|error| OutboundError::new(OutboundStage::Config, error.clone()))
        .cloned()
}

/// A QUIC connection whose handshake finished, with its endpoint, where its
/// socket leaves the host, and the send rate its controller and pacer share.
struct Handshaken {
    connection: quinn::Connection,
    endpoint: Endpoint,
    binding: EgressBinding,
    send_rate: Arc<SendRate>,
    /// The socket of this host under the endpoint, if it has one.
    socket: Option<Arc<ProbedSocket>>,
}

/// Starts `config.paths` QUIC handshakes with `server_addr` at once, each
/// from a socket of its own, and keeps the first to finish; dropping the
/// rest closes them and their endpoints. Every handshake failing fails with
/// the first failure.
async fn handshake_on_fastest_path(
    config: &Hysteria2Config,
    quic_config: &OnceLock<Result<ClientConfig, String>>,
    egress: &EgressRuntime,
    server_addr: SocketAddr,
) -> Result<Handshaken, OutboundError> {
    let mut handshakes = Pending::new();
    let mut failure = None;
    for _ in 0..config.paths.max(1) {
        match start_handshake(config, quic_config, egress, server_addr).await {
            Ok(handshake) => handshakes.push(handshake),
            Err(error) => {
                failure.get_or_insert(error);
            }
        }
    }
    while let Some(handshake) = handshakes.next().await {
        match handshake {
            Ok(handshaken) => return Ok(handshaken),
            Err(error) => {
                failure.get_or_insert(error);
            }
        }
    }
    Err(failure.expect("a handshake was tried"))
}

/// Binds an endpoint for `server_addr` and begins a QUIC handshake on it;
/// the future returned finishes it.
async fn start_handshake(
    config: &Hysteria2Config,
    quic_config: &OnceLock<Result<ClientConfig, String>>,
    egress: &EgressRuntime,
    server_addr: SocketAddr,
) -> Result<impl std::future::Future<Output = Result<Handshaken, OutboundError>>, OutboundError> {
    // The connection's controller and its socket's pacer share the send
    // rate authentication settles, so each connection gets its own
    // transport config. The endpoint binds a UDP socket of the candidate's
    // family.
    let send_rate = Arc::new(SendRate::default());
    let obfs = config.obfs.as_ref().ok().and_then(Clone::clone);
    let (socket, binding) = carrier_socket(egress, server_addr, &send_rate, obfs.as_ref()).await?;
    // Where the dial leaves from, for a network change to tell whether it
    // took that away; the flow that rides the carrier records the carrier's.
    egress.record_binding(binding);
    let endpoint = quic_endpoint(socket.clone())?;
    let connecting = begin_quic_dial(config, quic_config, &endpoint, server_addr, &send_rate)?;
    Ok(async move {
        Ok(Handshaken {
            connection: finish_quic_dial(connecting).await?,
            endpoint,
            binding,
            send_rate,
            socket: Some(socket),
        })
    })
}

/// A carrier's endpoint over `socket`.
fn quic_endpoint(socket: Arc<dyn AsyncUdpSocket>) -> Result<Endpoint, OutboundError> {
    let runtime: Arc<dyn Runtime> = Arc::new(TokioRuntime);
    Endpoint::new_with_abstract_socket(EndpointConfig::default(), None, socket, runtime).map_err(
        |error| {
            OutboundError::new(
                OutboundStage::Local,
                format!("failed to create Hysteria2 QUIC endpoint: {error}"),
            )
        },
    )
}

/// Begins the QUIC handshake with `server_addr` on `endpoint`, with the
/// connection's own transport config: its controller and its socket's pacer
/// share `send_rate`.
fn begin_quic_dial(
    config: &Hysteria2Config,
    quic_config: &OnceLock<Result<ClientConfig, String>>,
    endpoint: &Endpoint,
    server_addr: SocketAddr,
    send_rate: &Arc<SendRate>,
) -> Result<quinn::Connecting, OutboundError> {
    let mut client_config = base_client_config(config, quic_config)?;
    client_config.transport_config(Arc::new(transport_config(send_rate)));
    endpoint
        .connect_with(client_config, server_addr, config.server_name())
        .map_err(|error| {
            OutboundError::new(
                OutboundStage::Config,
                format!("failed to begin Hysteria2 QUIC dial: {error}"),
            )
        })
}

async fn finish_quic_dial(
    connecting: quinn::Connecting,
) -> Result<quinn::Connection, OutboundError> {
    connecting.await.map_err(|error| {
        OutboundError::new(
            OutboundStage::HopConnect,
            format!("failed to connect Hysteria2 QUIC session: {error}"),
        )
    })
}

/// A UDP socket of a carrier to `server`, guarded like every egress socket,
/// with where it leaves the host. The carrier owns that binding: the socket
/// of a losing attempt or of a move must not overwrite the caller's, and
/// later streams report it even when a caller without a per-flow recorder
/// created the carrier. A socket connected to the server keeps the source
/// address it got, so the binding names that address, and a network change
/// that takes it away strands the carrier.
async fn carrier_socket(
    egress: &EgressRuntime,
    server: SocketAddr,
    send_rate: &Arc<SendRate>,
    obfs: Option<&Arc<[u8]>>,
) -> Result<(Arc<ProbedSocket>, EgressBinding), OutboundError> {
    let (socket, binding) = bind_carrier_socket(egress, server).await?;
    let socket = quinn_socket(socket, server, send_rate, obfs)?;
    let binding = binding.at(socket.local_addr());
    Ok((socket, binding))
}

/// A guarded UDP socket for a carrier to `server` and the egress the guard
/// reported for it, not yet naming its source address.
async fn bind_carrier_socket(
    egress: &EgressRuntime,
    server: SocketAddr,
) -> Result<(tokio::net::UdpSocket, EgressBinding), OutboundError> {
    let egress = egress.with_binding_recorder();
    let socket = egress
        .bind_multiplexed_udp_for_remote(server.ip(), "Hysteria2 QUIC UDP socket")
        .await
        .map_err(OutboundError::hop_dial)?;
    Ok((socket, egress.recorded_binding()))
}

/// `socket` as quinn takes it: connected to `server` unless the platform
/// offloads segmentation, optionally Salamander-obfuscated, paced at the
/// carrier's send rate, and timing the probes of its own path.
fn quinn_socket(
    socket: tokio::net::UdpSocket,
    server: SocketAddr,
    send_rate: &Arc<SendRate>,
    obfs: Option<&Arc<[u8]>>,
) -> Result<Arc<ProbedSocket>, OutboundError> {
    let local = |what: &str, error: io::Error| {
        OutboundError::new(
            OutboundStage::Local,
            format!("failed to {what} Hysteria2 UDP socket: {error}"),
        )
    };
    let socket = socket.into_std().map_err(|error| local("convert", error))?;
    let socket = client_socket(socket, server).map_err(|error| local("set up", error))?;
    let socket: Arc<dyn AsyncUdpSocket> = match obfs {
        Some(psk) => Arc::new(SalamanderSocket::new(socket, Arc::clone(psk))),
        None => socket,
    };
    let paced = PacedSocket::new(socket, Arc::clone(send_rate));
    Ok(Arc::new(ProbedSocket::new(Arc::new(paced))))
}

/// Checks a carrier's path [`PATH_CHECK_AFTER_DIAL`] after its dial and
/// every [`PATH_CHECK_EVERY`] after that, until it closes or its policy
/// retires. Its first path is the fastest of a few drawn at once, and a live
/// flow keeps its path, but all of them can have been slow, and routes
/// change.
async fn keep_path(carrier: Weak<Hysteria2Client>, egress: EgressRuntime) {
    let cancel = egress.policy_cancel();
    let mut wait = PATH_CHECK_AFTER_DIAL;
    loop {
        tokio::select! { biased;
            _ = cancel.cancelled() => return,
            () = tokio::time::sleep(wait) => {}
        }
        let Some(carrier) = carrier.upgrade().filter(|carrier| carrier.is_open()) else {
            return;
        };
        if carrier.active_leases.load(Ordering::Relaxed) > 0 {
            carrier.check_path(&egress).await;
        }
        wait = PATH_CHECK_EVERY;
    }
}

fn transport_config(send_rate: &Arc<SendRate>) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(10)));
    transport.max_idle_timeout(Some(
        IdleTimeout::try_from(Duration::from_secs(30)).expect("valid idle timeout"),
    ));
    transport.initial_rtt(Duration::from_millis(100));
    // Send with BBR or the agreed fixed rate, so the high-BDP, lossy links
    // hysteria2 targets are not throttled by quinn's conservative Cubic
    // default.
    transport.stream_receive_window(VarInt::from_u32(HYSTERIA2_STREAM_RECEIVE_WINDOW));
    transport.receive_window(VarInt::from_u32(HYSTERIA2_CONNECTION_RECEIVE_WINDOW));
    transport.send_window(HYSTERIA2_SEND_WINDOW);
    transport
        .congestion_controller_factory(Arc::new(RateControlFactory::new(Arc::clone(send_rate))));
    transport
        .datagram_receive_buffer_size(Some(MAX_DATAGRAM_FRAME_SIZE * HYSTERIA2_QUEUED_DATAGRAMS));
    transport.datagram_send_buffer_size(MAX_DATAGRAM_FRAME_SIZE * HYSTERIA2_QUEUED_DATAGRAMS);
    transport
}

struct Hysteria2AuthResponse {
    udp_enabled: bool,
    server_rx: ServerReceiveRate,
}

/// The server's `Hysteria-CC-RX` answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerReceiveRate {
    /// `auto`: the client must use congestion control.
    Auto,
    /// Bytes per second; 0 means no limit.
    Limit(u64),
}

impl ServerReceiveRate {
    /// Only `auto` asks for congestion control. A missing or malformed value
    /// states no limit, as 0 does, so the client's own rate stands.
    fn from_header(value: Option<&str>) -> Self {
        match value.map(str::trim) {
            Some("auto") => Self::Auto,
            value => Self::Limit(value.and_then(|value| value.parse().ok()).unwrap_or(0)),
        }
    }

    /// The client's fixed send rate for its own `up` rate: the lower of the
    /// two, or 0 (congestion control) when the server asks for it or the
    /// client's rate is unknown.
    fn send_rate(self, up: u64) -> u64 {
        match self {
            Self::Auto => 0,
            Self::Limit(0) => up,
            Self::Limit(limit) => up.min(limit),
        }
    }
}

async fn authenticate_hysteria2_connection(
    connection: &quinn::Connection,
    config: &Hysteria2Config,
    egress: &EgressRuntime,
) -> Result<
    (
        Hysteria2AuthResponse,
        JoinHandle<()>,
        Arc<OnceLock<quinn::ConnectionError>>,
    ),
    OutboundError,
> {
    let carrier = |message: String| OutboundError::new(OutboundStage::HopConnect, message);
    let h3_connection = h3_quinn::Connection::new(connection.clone());
    let (mut driver, mut request_sender) = h3::client::new(h3_connection)
        .await
        .map_err(|error| carrier(format!("failed to start Hysteria2 HTTP/3 client: {error}")))?;
    // `:authority` comes from the URI host; the reference client sends no
    // extra `Host` header, so neither do we. `Hysteria-CC-RX` carries the
    // client's download bandwidth (bytes/s), which the server may use as its
    // send rate.
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri("https://hysteria/auth")
        .header("Hysteria-Auth", &config.auth)
        .header("Hysteria-CC-RX", config.recv_bps.to_string())
        .header(
            "Hysteria-Padding",
            random_padding_string(AUTH_PADDING_MIN, AUTH_PADDING_MAX),
        )
        .body(())
        .map_err(|error| {
            OutboundError::new(
                OutboundStage::Config,
                format!("failed to build Hysteria2 auth request: {error}"),
            )
        })?;

    let mut stream = request_sender
        .send_request(request)
        .await
        .map_err(|error| carrier(format!("failed to send Hysteria2 auth request: {error}")))?;
    stream
        .finish()
        .await
        .map_err(|error| carrier(format!("failed to finish Hysteria2 auth request: {error}")))?;
    let response = stream
        .recv_response()
        .await
        .map_err(|error| carrier(format!("failed to read Hysteria2 auth response: {error}")))?;

    let status = response.status().as_u16();
    if status != AUTH_OK_STATUS {
        return Err(OutboundError::new(
            OutboundStage::HopAuth,
            format!("Hysteria2 authentication failed with HTTP/3 status {status}"),
        ));
    }

    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
    };
    let udp_enabled = header("Hysteria-UDP") == Some("true");
    let server_rx = ServerReceiveRate::from_header(header("Hysteria-CC-RX"));

    // Keep the HTTP/3 driver and request sender alive for the whole tunnel.
    // Dropping them finishes (FIN) the H3 control and QPACK streams, which a
    // strict server treats as H3_CLOSED_CRITICAL_STREAM (RFC 9114 §6.2.1) and
    // tears the connection down. Polling `poll_close`
    // also processes the server control stream (e.g. GOAWAY). The driver never
    // reads QUIC datagrams, so the raw-datagram UDP relay is unaffected.
    let first_close = Arc::new(OnceLock::new());
    let close_slot = Arc::clone(&first_close);
    let conn_watch = connection.clone();
    let cancel = egress.policy_cancel();
    let driver_task = egress
        .spawn_policy_task(async move {
            let _request_sender = request_sender;
            tokio::select! { biased;
                _ = cancel.cancelled() => {
                    let _ = close_slot.set(quinn::ConnectionError::LocallyClosed);
                },
                reason = conn_watch.closed() => {
                    let _ = close_slot.set(reason);
                },
                _ = std::future::poll_fn(|cx| driver.poll_close(cx)) => {
                    if let Some(reason) = conn_watch.close_reason() {
                        let _ = close_slot.set(reason);
                    }
                },
            }
        })
        .at(OutboundStage::Local)?;

    Ok((
        Hysteria2AuthResponse {
            udp_enabled,
            server_rx,
        },
        driver_task,
        first_close,
    ))
}

/// One carrier attempt as the address race sees it. Every candidate is an
/// address of the same server, so only a verdict that holds for all of them
/// (rejected credentials, unusable configuration) ends the race; a
/// connection failure leaves the other addresses worth trying.
struct CarrierAttempt(OutboundError);

impl fmt::Display for CarrierAttempt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl AttemptError for CarrierAttempt {
    fn ends_race(&self) -> bool {
        matches!(self.0.stage, OutboundStage::HopAuth | OutboundStage::Config)
    }
}

/// The carrier failure across every address: the verdict that ended the
/// race, unresolved addresses, or the node failing to accept.
fn carrier_failure(
    config: &Hysteria2Config,
    failure: RaceFailure<CarrierAttempt>,
) -> OutboundError {
    let stage = if let Some((_, CarrierAttempt(error))) = &failure.ended_by {
        error.stage
    } else if failure.launched == 0 {
        OutboundStage::HopResolve
    } else if failure.only_local(|CarrierAttempt(error)| error.stage == OutboundStage::Local) {
        OutboundStage::Local
    } else {
        failure
            .attempts
            .iter()
            .find_map(|(_, attempt)| match attempt {
                AttemptFailure::Failed(CarrierAttempt(error)) if error.stage.charges_node() => {
                    Some(error.stage)
                }
                _ => None,
            })
            .unwrap_or(OutboundStage::HopConnect)
    };
    OutboundError::new(
        stage,
        format!(
            "failed to connect Hysteria2 server {}: {failure}",
            config.server_addr()
        ),
    )
}

fn encode_tcp_request(address: &str) -> Vec<u8> {
    let padding = random_padding(TCP_PADDING_MIN, TCP_PADDING_MAX);
    let mut request = BytesMut::with_capacity(16 + address.len() + padding.len());
    put_varint(&mut request, HYSTERIA2_TCP_REQUEST_FRAME_TYPE);
    put_varint(&mut request, address.len() as u64);
    request.put_slice(address.as_bytes());
    put_varint(&mut request, padding.len() as u64);
    request.put_slice(&padding);
    request.to_vec()
}

enum TcpResponseParse {
    NeedMore,
    Done { ok: bool, consumed: usize },
    Invalid,
}

fn parse_tcp_response(buffer: &[u8]) -> TcpResponseParse {
    let mut cursor = 0;
    let Some(status) = buffer.get(cursor) else {
        return TcpResponseParse::NeedMore;
    };
    cursor += 1;

    let Some((message_length, used)) = buffer.get(cursor..).and_then(get_varint) else {
        return TcpResponseParse::NeedMore;
    };
    if message_length > MAX_MESSAGE_LENGTH {
        return TcpResponseParse::Invalid;
    }
    cursor += used + message_length as usize;
    if buffer.len() < cursor {
        return TcpResponseParse::NeedMore;
    }

    let Some((padding_length, used)) = buffer.get(cursor..).and_then(get_varint) else {
        return TcpResponseParse::NeedMore;
    };
    if padding_length > MAX_PADDING_LENGTH {
        return TcpResponseParse::Invalid;
    }
    cursor += used + padding_length as usize;
    if buffer.len() < cursor {
        return TcpResponseParse::NeedMore;
    }

    TcpResponseParse::Done {
        ok: *status == 0,
        consumed: cursor,
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;

    use super::*;
    use crate::egress::{
        EgressNetwork, EgressRuntime, EgressSocketDescriptor, EgressSocketGuard,
        NativeCoreEgressConfig,
    };
    use crate::profile::{NodeTlsOptions, ProxyNode, RouteRule, RuleKind, RuntimeProfile};
    use crate::runtime::NativeCoreRuntime;

    fn test_hy2_options(password: &str) -> Hysteria2NodeOptions {
        Hysteria2NodeOptions {
            password: password.into(),
            tls: NodeTlsOptions {
                server_name: Some("localhost".into()),
                insecure: true,
                alpn: None,
            },
            ..Default::default()
        }
    }

    #[test]
    fn a_reply_names_an_address_or_the_host_it_was_sent_to() {
        assert_eq!(
            pump_from("203.0.113.7:443"),
            Some(PumpFrom::Addr("203.0.113.7:443".parse().unwrap()))
        );
        assert_eq!(
            pump_from("[2001:db8::7]:443"),
            Some(PumpFrom::Addr("[2001:db8::7]:443".parse().unwrap()))
        );
        assert_eq!(
            pump_from("a.example:53"),
            Some(PumpFrom::Name(ConnectTarget {
                host: "a.example".into(),
                port: 53,
            }))
        );
        assert_eq!(pump_from("no port"), None);
    }

    /// Binds the n-th socket it protects to interface 41 + n, and none while
    /// the uplink is down.
    #[derive(Debug, Default)]
    struct RecordingSocketGuard {
        seen: AtomicUsize,
        down: AtomicBool,
    }

    impl EgressSocketGuard for RecordingSocketGuard {
        fn protect_socket(
            &self,
            _descriptor: EgressSocketDescriptor,
            _context: crate::egress::EgressSocketContext,
        ) -> Result<crate::egress::EgressBinding, String> {
            if self.down.load(Ordering::Relaxed) {
                return Err("no physical uplink".into());
            }
            let index = self.seen.fetch_add(1, Ordering::Relaxed) as u32;
            Ok(crate::egress::EgressBinding::bound(41 + index))
        }
    }

    /// The physical network with these interfaces, each holding one IPv4
    /// address, and new IPv4 dials bound to `uplink`.
    fn network(uplink: Option<u32>, interfaces: &[u32]) -> EgressNetwork {
        EgressNetwork {
            ipv4_uplink: uplink,
            ipv6_uplink: None,
            addresses: interfaces
                .iter()
                .map(|index| (*index, Ipv4Addr::new(192, 0, 2, *index as u8).into()))
                .collect(),
            link_generations: Vec::new(),
        }
    }

    /// Until the server takes the carrier's current socket as the client's
    /// address.
    async fn served_from_current_socket(server: &quinn::Connection, carrier: &Hysteria2Client) {
        let port = carrier.endpoint.local_addr().unwrap().port();
        tokio::time::timeout(Duration::from_secs(3), async {
            while server.remote_address().port() != port {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the server follows the carrier to its new socket");
    }

    #[test]
    fn reads_common_clash_hysteria2_options() {
        let config = Hysteria2Config::from_options(
            "proxy.example.com".into(),
            443,
            Dialer::default(),
            &Hysteria2NodeOptions {
                password: "secret".into(),
                tls: NodeTlsOptions {
                    server_name: Some("front.example.com".into()),
                    insecure: true,
                    alpn: Some(vec!["h3".into()]),
                },
                fast_open: false,
                up: Some("20 Mbps".into()),
                down: Some("100 Mbps".into()),
                ..Default::default()
            },
        );

        assert_eq!(config.auth, "secret");
        assert_eq!(config.server_addr(), "proxy.example.com:443");
        assert_eq!(config.server_name(), "front.example.com");
        assert!(config.insecure);
        assert_eq!(config.alpn, vec![b"h3".to_vec()]);
        assert!(!config.fast_open);
        assert_eq!(config.recv_bps, 12_500_000);
        assert_eq!(config.send_bps, 2_500_000);
    }

    #[test]
    fn the_send_rate_is_the_lower_of_up_and_the_server_receive_rate() {
        use ServerReceiveRate::{Auto, Limit};
        assert_eq!(ServerReceiveRate::from_header(Some("auto")), Auto);
        assert_eq!(
            ServerReceiveRate::from_header(Some("12500000")),
            Limit(12_500_000)
        );
        assert_eq!(ServerReceiveRate::from_header(None), Limit(0));
        assert_eq!(ServerReceiveRate::from_header(Some("fast")), Limit(0));
        assert_eq!(Auto.send_rate(2_500_000), 0);
        assert_eq!(Limit(0).send_rate(2_500_000), 2_500_000);
        assert_eq!(Limit(1_000_000).send_rate(2_500_000), 1_000_000);
        assert_eq!(Limit(12_500_000).send_rate(2_500_000), 2_500_000);
        assert_eq!(Limit(12_500_000).send_rate(0), 0);
    }

    #[test]
    fn validates_hysteria2_salamander_obfs_options() {
        let config = Hysteria2Config::from_options(
            "proxy.example.com".into(),
            443,
            Dialer::default(),
            &Hysteria2NodeOptions {
                password: "secret".into(),
                obfs: Some("salamander".into()),
                obfs_password: Some("obfs-secret".into()),
                ..Default::default()
            },
        );
        assert!(config.obfs.as_ref().unwrap().is_some());

        // Missing or short obfs-password or unknown obfs type is rejected by unsupported_option.
        assert!(unsupported_option(&Hysteria2NodeOptions {
            password: "secret".into(),
            obfs: Some("salamander".into()),
            ..Default::default()
        })
        .is_some_and(|e| e.contains("obfs-password")));
        assert!(unsupported_option(&Hysteria2NodeOptions {
            password: "secret".into(),
            obfs: Some("salamander".into()),
            obfs_password: Some("123".into()),
            ..Default::default()
        })
        .is_some_and(|e| e.contains("at least 4")));
        assert!(unsupported_option(&Hysteria2NodeOptions {
            password: "secret".into(),
            obfs: Some("xor".into()),
            obfs_password: Some("abcd".into()),
            ..Default::default()
        })
        .is_some_and(|e| e.contains("xor")));
    }

    #[test]
    fn parses_and_strictly_validates_hysteria2_bandwidth_options() {
        use super::super::codec::parse_bandwidth_bps;

        assert_eq!(parse_bandwidth_bps("100 Mbps"), 12_500_000);
        assert_eq!(parse_bandwidth_bps("100Mbps"), 12_500_000);
        assert_eq!(parse_bandwidth_bps("1 Gbps"), 125_000_000);
        assert_eq!(parse_bandwidth_bps("100 MBps"), 100_000_000);
        assert_eq!(parse_bandwidth_bps("512 Kbps"), 64_000);
        assert_eq!(parse_bandwidth_bps("8 bps"), 1);
        assert_eq!(parse_bandwidth_bps("50"), 6_250_000);
        assert_eq!(parse_bandwidth_bps(""), 0);
        assert_eq!(parse_bandwidth_bps("fast"), 0);
        assert_eq!(parse_bandwidth_bps("100 mbps"), 0);

        assert_eq!(
            unsupported_option(&Hysteria2NodeOptions {
                password: "secret".into(),
                up: Some("100".into()),
                down: Some("200 Mbps".into()),
                ..Default::default()
            }),
            None
        );

        // Malformed unit strings fail explicitly instead of silently falling back to BBR.
        for bad in ["100m", "fast", "100 mbps", "-50", "12.5"] {
            assert!(
                unsupported_option(&Hysteria2NodeOptions {
                    password: "secret".into(),
                    up: Some(bad.into()),
                    ..Default::default()
                })
                .is_some_and(|e| e.contains("up bandwidth")),
                "up={bad} must be rejected by unsupported_option"
            );
            assert!(
                unsupported_option(&Hysteria2NodeOptions {
                    password: "secret".into(),
                    down: Some(bad.into()),
                    ..Default::default()
                })
                .is_some_and(|e| e.contains("down bandwidth")),
                "down={bad} must be rejected by unsupported_option"
            );
        }
    }

    #[test]
    fn carrier_close_classification_distinguishes_graceful_retirement_from_faults() {
        assert!(classify_carrier_close(quinn::ConnectionError::LocallyClosed).is_ok());
        assert!(
            classify_carrier_close(quinn::ConnectionError::ApplicationClosed(
                quinn_proto::ApplicationClose {
                    error_code: VarInt::from_u32(0),
                    reason: bytes::Bytes::new(),
                }
            ))
            .is_ok()
        );
        assert!(
            classify_carrier_close(quinn::ConnectionError::ApplicationClosed(
                quinn_proto::ApplicationClose {
                    error_code: VarInt::from_u32(0x100),
                    reason: bytes::Bytes::new(),
                }
            ))
            .is_ok()
        );
        assert!(matches!(
            classify_carrier_close(quinn::ConnectionError::TimedOut),
            Err(DatagramError::Carrier(err)) if err.kind() == io::ErrorKind::TimedOut
        ));
        assert!(matches!(
            classify_carrier_close(quinn::ConnectionError::Reset),
            Err(DatagramError::Carrier(err)) if err.kind() == io::ErrorKind::ConnectionReset
        ));
        assert!(matches!(
            classify_carrier_close(quinn::ConnectionError::ApplicationClosed(
                quinn_proto::ApplicationClose {
                    error_code: VarInt::from_u32(0x102),
                    reason: bytes::Bytes::from_static(b"internal"),
                }
            )),
            Err(DatagramError::Carrier(_))
        ));
    }

    #[tokio::test]
    async fn closed_quic_connection_prevents_zombie_udp_sessions_and_maps_pump_and_sender_errors() {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        }
        let (address, peer, mut accepted) = serve_hysteria2_auth(1);
        let mut connector = Hysteria2Connector::new(
            address.ip().to_string(),
            address.port(),
            Dialer::default(),
            &test_hy2_options("test"),
        );
        connector.one_path();
        let egress = EgressRuntime::default();
        let target = ConnectTarget {
            host: "127.0.0.1".into(),
            port: 5353,
        };

        let mut transport = connector.connect_datagram(&egress, &target).await.unwrap();
        let pump = transport.receiver.pump_datagrams().expect("pump handle");
        let server_conn = accepted.recv().await.unwrap();

        // Oversized single packet (> 255 QUIC fragments, e.g. 400 KiB):
        // - Pump `try_send` returns `ErrorKind::InvalidInput` (single-packet drop, not Stale)
        // - Actor `sender.send` returns `DatagramError::Rejected`
        let oversized = vec![0x7a_u8; 400 * 1024];
        let pump_err = pump
            .try_send(&PumpTo::Addr("127.0.0.1:5353".parse().unwrap()), &oversized)
            .expect_err("oversized datagram must fail");
        assert_eq!(pump_err.kind(), io::ErrorKind::InvalidInput);
        let sender_err = transport
            .sender
            .send(&target, &oversized)
            .await
            .expect_err("oversized datagram rejected");
        assert!(matches!(sender_err, DatagramError::Rejected(_)));

        // Grab a direct reference to the carrier before abnormal server disconnect.
        let carrier = connector.client(&egress).await.unwrap();
        // Server aborts with non-zero error code -> abnormal carrier disconnect.
        server_conn.close(VarInt::from_u32(0x102), b"server crashed");

        let ended = tokio::time::timeout(Duration::from_secs(3), transport.receiver.ended())
            .await
            .expect("ended() resolves promptly on QUIC close");
        assert!(
            matches!(ended, Err(DatagramError::Carrier(_))),
            "abnormal server close maps to DatagramError::Carrier, got {ended:?}"
        );

        // Pump `try_send` on the dead connection immediately returns `NotConnected` (triggering `PumpSend::Stale`).
        let closed_send = pump
            .try_send(&PumpTo::Addr("127.0.0.1:5353".parse().unwrap()), b"ping")
            .expect_err("dead QUIC connection must fail try_send");
        assert_eq!(closed_send.kind(), io::ErrorKind::NotConnected);

        // Racing `udp_session()` / `new_session()` on the dead carrier fails immediately without stranding senders.
        assert!(carrier.udp_session().is_err());

        drop((pump, transport, carrier));
        tokio::time::timeout(Duration::from_secs(3), peer)
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn encodes_hysteria2_tcp_request_frame() {
        let request = encode_tcp_request("example.com:443");
        let (frame_type, used) = get_varint(&request).expect("frame type");
        assert_eq!(frame_type, HYSTERIA2_TCP_REQUEST_FRAME_TYPE);
        let (address_length, address_length_used) =
            get_varint(&request[used..]).expect("address length");
        let address_start = used + address_length_used;
        let address_end = address_start + address_length as usize;
        assert_eq!(&request[address_start..address_end], b"example.com:443");
        let (padding_length, padding_length_used) =
            get_varint(&request[address_end..]).expect("padding length");
        assert!((TCP_PADDING_MIN..TCP_PADDING_MAX).contains(&(padding_length as usize)));
        assert_eq!(
            request.len(),
            address_end + padding_length_used + padding_length as usize
        );
    }

    #[test]
    fn parses_hysteria2_tcp_response_and_leftover_payload() {
        let mut response = BytesMut::new();
        response.put_u8(0);
        put_varint(&mut response, 2);
        response.put_slice(b"ok");
        put_varint(&mut response, 3);
        response.put_slice(b"pad");
        response.put_slice(b"payload");

        match parse_tcp_response(&response) {
            TcpResponseParse::Done { ok, consumed } => {
                assert!(ok);
                assert_eq!(&response[consumed..], b"payload");
            }
            TcpResponseParse::NeedMore | TcpResponseParse::Invalid => {
                panic!("response should parse")
            }
        }
    }

    #[tokio::test]
    async fn quic_reconnect_reuses_config_and_protects_each_new_socket() {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        }
        let guard = Arc::new(RecordingSocketGuard::default());
        let egress = EgressRuntime::with_socket_guard(
            NativeCoreEgressConfig::default(),
            Some(Arc::clone(&guard) as Arc<dyn EgressSocketGuard>),
        );
        let config = Hysteria2Config::from_options(
            "127.0.0.1".into(),
            443,
            Dialer::default(),
            &Hysteria2NodeOptions {
                password: "secret".into(),
                ..Default::default()
            },
        );

        let quic_config = OnceLock::new();
        let server = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
        base_client_config(&config, &quic_config).expect("client config builds");
        let send_rate = Arc::new(SendRate::default());
        let (socket, _) = carrier_socket(&egress, server, &send_rate, None)
            .await
            .expect("socket binds");
        let endpoint = quic_endpoint(socket).expect("endpoint builds");

        let cached = quic_config.get().unwrap().as_ref().unwrap();
        drop(endpoint);
        base_client_config(&config, &quic_config).expect("cached client config");
        let (socket, _) = carrier_socket(&egress, server, &send_rate, None)
            .await
            .expect("new socket binds");
        let _reconnected = quic_endpoint(socket).expect("new endpoint builds");

        assert!(std::ptr::eq(
            cached,
            quic_config.get().unwrap().as_ref().unwrap()
        ));
        assert_eq!(guard.seen.load(Ordering::Relaxed), 2);
        let fresh = Hysteria2Connector::new(
            "127.0.0.1".into(),
            443,
            Dialer::default(),
            &Hysteria2NodeOptions {
                password: "secret".into(),
                ..Default::default()
            },
        );
        assert!(fresh.node.quic_config.get().is_none());
    }

    /// A QUIC/HTTP/3 server on 127.0.0.1 that authenticates `carriers`
    /// Hysteria2 connections, hands its side of each to the receiver and keeps
    /// it open until the client closes it. Connections that close before
    /// authenticating, a carrier dial's losing handshakes, count for nothing.
    fn serve_hysteria2_auth(
        carriers: usize,
    ) -> (
        SocketAddr,
        JoinHandle<()>,
        mpsc::UnboundedReceiver<quinn::Connection>,
    ) {
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let mut tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let server_config = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
        ));
        let server = Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let address = server.local_addr().unwrap();
        let (connections, accepted) = mpsc::unbounded_channel();
        let peer = tokio::spawn(async move {
            let (closed, mut closings) = mpsc::unbounded_channel();
            let mut ended = 0;
            while ended < carriers {
                tokio::select! {
                    incoming = server.accept() => {
                        let incoming = incoming.expect("the server endpoint stays open");
                        let (connections, closed) = (connections.clone(), closed.clone());
                        tokio::spawn(async move {
                            if authenticate(incoming, &connections).await.is_some() {
                                let _ = closed.send(());
                            }
                        });
                    }
                    Some(()) = closings.recv() => ended += 1,
                }
            }
            let _ = tokio::time::timeout(Duration::from_millis(200), server.wait_idle()).await;
            server.close(0u32.into(), b"test complete");
        });
        (address, peer, accepted)
    }

    /// Authenticates one Hysteria2 connection, hands it over and returns once
    /// the client closed it; none if it closed first.
    async fn authenticate(
        incoming: quinn::Incoming,
        connections: &mpsc::UnboundedSender<quinn::Connection>,
    ) -> Option<()> {
        let connection = incoming.await.ok()?;
        let mut h3 = h3::server::Connection::<_, bytes::Bytes>::new(h3_quinn::Connection::new(
            connection.clone(),
        ))
        .await
        .ok()?;
        let request = h3.accept().await.ok()??;
        let (_, mut stream) = request.resolve_request().await.ok()?;
        stream
            .send_response(
                http::Response::builder()
                    .status(AUTH_OK_STATUS)
                    .header("Hysteria-UDP", "true")
                    .body(())
                    .unwrap(),
            )
            .await
            .ok()?;
        stream.finish().await.ok()?;
        let _ = connections.send(connection.clone());
        connection.closed().await;
        drop(h3);
        Some(())
    }

    /// Relays UDP between its clients and `server`, each client through a
    /// socket of its own, holding back both ways by `delay` the packets of
    /// the clients whose order of arrival `slow` lists: a network whose paths
    /// differ by flow.
    async fn uneven_paths(server: SocketAddr, slow: &[usize], delay: Duration) -> SocketAddr {
        let slow = slow.to_vec();
        held_paths(server, move |flow| {
            if slow.contains(&flow) {
                delay
            } else {
                Duration::ZERO
            }
        })
        .await
    }

    /// Relays UDP between its clients and `server`, each client through a
    /// socket of its own, holding back each packet, both ways, by what `hold`
    /// says then for the client's order of arrival.
    async fn held_paths(
        server: SocketAddr,
        hold: impl Fn(usize) -> Duration + Send + Sync + 'static,
    ) -> SocketAddr {
        let hold = Arc::new(hold);
        let front = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let address = front.local_addr().unwrap();
        tokio::spawn(async move {
            let mut flows = HashMap::new();
            let mut buffer = vec![0_u8; 65536];
            loop {
                // Windows reports the ICMP error for a datagram relayed to a
                // client socket already closed (a losing probe's, a carrier's
                // old one) on the next receive; the other flows go on.
                let (length, client) = match front.recv_from(&mut buffer).await {
                    Ok(received) => received,
                    Err(error) if error.kind() == io::ErrorKind::ConnectionReset => continue,
                    Err(_) => return,
                };
                if !flows.contains_key(&client) {
                    let back = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
                    back.connect(server).await.unwrap();
                    let flow = flows.len();
                    let (front, returning) = (Arc::clone(&front), Arc::clone(&back));
                    let held = Arc::clone(&hold);
                    tokio::spawn(async move {
                        let mut buffer = vec![0_u8; 65536];
                        while let Ok(length) = returning.recv(&mut buffer).await {
                            let hold = held(flow);
                            if hold.is_zero() {
                                let _ = front.send_to(&buffer[..length], client).await;
                                continue;
                            }
                            let (front, packet) = (Arc::clone(&front), buffer[..length].to_vec());
                            tokio::spawn(async move {
                                tokio::time::sleep(hold).await;
                                let _ = front.send_to(&packet, client).await;
                            });
                        }
                    });
                    flows.insert(client, (back, flow));
                }
                let (back, flow) = flows[&client].clone();
                let hold = hold(flow);
                if hold.is_zero() {
                    let _ = back.send(&buffer[..length]).await;
                    continue;
                }
                let packet = buffer[..length].to_vec();
                tokio::spawn(async move {
                    tokio::time::sleep(hold).await;
                    let _ = back.send(&packet).await;
                });
            }
        });
        address
    }

    #[tokio::test]
    async fn a_carrier_keeps_the_fastest_of_its_paths() {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        }
        let (address, peer, _) = serve_hysteria2_auth(1);
        // Every path but the last a dial starts adds 300 ms a round trip.
        let front = uneven_paths(address, &[0, 1], Duration::from_millis(150)).await;
        let config = Hysteria2Config::from_options(
            front.ip().to_string(),
            front.port(),
            Dialer::default(),
            &test_hy2_options("test"),
        );
        let started = tokio::time::Instant::now();
        let client = Hysteria2Client::connect_addr(
            &config,
            &OnceLock::new(),
            &EgressRuntime::default(),
            front,
        )
        .await
        .expect("a path authenticates");

        assert!(
            started.elapsed() < Duration::from_millis(300),
            "authenticated after {:?}",
            started.elapsed()
        );
        assert!(
            client.connection.rtt() < Duration::from_millis(150),
            "the carrier's round trip is {:?}",
            client.connection.rtt()
        );
        drop(client);
        tokio::time::timeout(Duration::from_secs(3), peer)
            .await
            .unwrap()
            .unwrap();
    }

    /// Writes on a stream until the carrier's round-trip estimate drops under
    /// `bound`, or gives up after a while.
    async fn rtt_settles_under(client: &Hysteria2Client, bound: Duration) -> Duration {
        let mut stream = client.connection.open_uni().await.unwrap();
        for _ in 0..100 {
            if client.connection.rtt() < bound {
                break;
            }
            stream.write_all(b"ping").await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        client.connection.rtt()
    }

    #[tokio::test]
    async fn a_carrier_on_a_slow_path_moves_to_a_faster_one() {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        }
        let (address, peer, _) = serve_hysteria2_auth(1);
        // Every path the dial draws adds 300 ms a round trip; the ones the
        // check probes after do not.
        let front = uneven_paths(address, &[0, 1, 2], Duration::from_millis(150)).await;
        let config = Hysteria2Config::from_options(
            front.ip().to_string(),
            front.port(),
            Dialer::default(),
            &test_hy2_options("test"),
        );
        let egress = EgressRuntime::default();
        let client = Hysteria2Client::connect_addr(&config, &OnceLock::new(), &egress, front)
            .await
            .expect("a slow path authenticates");
        assert!(client.connection.rtt() >= Duration::from_millis(250));

        assert!(client.check_path(&egress).await, "a faster path was found");
        let rtt = rtt_settles_under(&client, Duration::from_millis(20)).await;
        assert!(rtt < Duration::from_millis(20), "the round trip is {rtt:?}");
        assert!(client.is_open());
        // Already on the fastest path, the next check stays.
        assert!(!client.check_path(&egress).await);

        drop(client);
        tokio::time::timeout(Duration::from_secs(3), peer)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn a_carrier_stays_once_the_delay_it_met_has_passed() {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        }
        let (address, peer, _) = serve_hysteria2_auth(1);
        // Every path adds 300 ms a round trip until the delay passes: what a
        // queue in front of all of them does for a while.
        let delayed = Arc::new(AtomicBool::new(true));
        let front = held_paths(address, {
            let delayed = Arc::clone(&delayed);
            move |_| {
                if delayed.load(Ordering::Relaxed) {
                    Duration::from_millis(150)
                } else {
                    Duration::ZERO
                }
            }
        })
        .await;
        let config = Hysteria2Config::from_options(
            front.ip().to_string(),
            front.port(),
            Dialer::default(),
            &test_hy2_options("test"),
        );
        let egress = EgressRuntime::default();
        let client = Hysteria2Client::connect_addr(&config, &OnceLock::new(), &egress, front)
            .await
            .expect("a delayed path authenticates");
        delayed.store(false, Ordering::Relaxed);
        // The carrier's estimate still holds the delay, which no path has
        // now: a fresh socket's probe is no faster than the carrier's own.
        assert!(client.connection.rtt() >= Duration::from_millis(250));
        assert!(!client.check_path(&egress).await, "no path is faster");

        drop(client);
        tokio::time::timeout(Duration::from_secs(3), peer)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn a_move_takes_the_fastest_path_on_the_new_uplink() {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        }
        let (address, peer, _) = serve_hysteria2_auth(1);
        // The dial draws three fast paths; the first socket the move binds
        // meets a slow one.
        let front = uneven_paths(address, &[PATH_CANDIDATES], Duration::from_millis(150)).await;
        let config = Hysteria2Config::from_options(
            front.ip().to_string(),
            front.port(),
            Dialer::default(),
            &test_hy2_options("test"),
        );
        let egress = EgressRuntime::default();
        let client = Hysteria2Client::connect_addr(&config, &OnceLock::new(), &egress, front)
            .await
            .expect("a fast path authenticates");
        // The server has answered probes before.
        client.negotiates.store(true, Ordering::Relaxed);

        client.move_to_uplink(&egress, false, 0).await;
        // Taking the first socket would have doubled the round trip by now.
        let mut stream = client.connection.open_uni().await.unwrap();
        for _ in 0..40 {
            stream.write_all(b"ping").await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let rtt = client.connection.rtt();
        assert!(
            rtt < Duration::from_millis(100),
            "the round trip is {rtt:?}"
        );
        assert!(client.is_open());

        drop((stream, client));
        tokio::time::timeout(Duration::from_secs(3), peer)
            .await
            .unwrap()
            .unwrap();
    }

    /// A server that takes the dial's packets and never answers, as when a
    /// network drops UDP, fails the flows that wait for the carrier when
    /// the one dial fails. Each of them ran a dial of its own behind the
    /// one before, and they failed after 8, 16 and 24 seconds.
    #[tokio::test(start_paused = true)]
    async fn flows_that_wait_for_a_silent_server_fail_together() {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        }
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = silent.local_addr().unwrap();
        let mut connector = Hysteria2Connector::new(
            address.ip().to_string(),
            address.port(),
            Dialer::default(),
            &test_hy2_options("test"),
        );
        connector.one_path();
        let egress = EgressRuntime::default();

        let started = tokio::time::Instant::now();
        let flow = || async {
            let failed = connector.client(&egress).await.is_err();
            (failed, started.elapsed())
        };
        let (first, second, third) = tokio::join!(flow(), flow(), flow());
        assert!(first.0 && first.1 <= HYSTERIA2_CONNECT_TIMEOUT);
        assert_eq!(
            (second, third),
            (first, first),
            "each flow fails with the one dial, when it does"
        );

        // A flow that gives up leaves the dial to the flow after it, which
        // began one of its own.
        let started = tokio::time::Instant::now();
        let gave_up = tokio::time::timeout(Duration::from_secs(3), connector.client(&egress)).await;
        assert!(gave_up.is_err());
        assert!(connector.client(&egress).await.is_err());
        assert_eq!(
            started.elapsed(),
            first.1,
            "the next flow has the rest of the same dial to wait"
        );
    }

    #[tokio::test]
    async fn a_silent_first_address_fails_over_to_the_next_candidate() {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        }
        let (address, peer, _) = serve_hysteria2_auth(1);
        // Takes the QUIC Initial and never answers, like a blackholed address
        // of a dual-homed server.
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();
        let mut config = Hysteria2Config::from_options(
            address.ip().to_string(),
            address.port(),
            Dialer::default(),
            &test_hy2_options("test"),
        );
        config.paths = 1;
        let guard = Arc::new(RecordingSocketGuard::default());
        let egress = EgressRuntime::with_socket_guard(
            NativeCoreEgressConfig::default(),
            Some(guard.clone() as Arc<dyn EgressSocketGuard>),
        );
        let mut candidates = Pending::new();
        candidates.push(async move { Ok(vec![silent_addr, address]) });

        let started = tokio::time::Instant::now();
        let client = Hysteria2Client::connect_candidates(
            &config,
            &OnceLock::new(),
            &egress,
            candidates,
            started + HYSTERIA2_CONNECT_TIMEOUT,
        )
        .await
        .expect("the live address authenticates");

        assert_eq!(client.connection.remote_address(), address);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "the live address starts after the dial stagger, not after the silent one's budget"
        );
        let mut initial = [0_u8; 1500];
        assert!(
            silent.try_recv(&mut initial).is_ok(),
            "the silent address was tried first"
        );
        // The silent attempt's socket took binding 41; the carrier keeps its own.
        assert_eq!(client.binding().interface_index, Some(42));
        drop(client);
        tokio::time::timeout(Duration::from_secs(3), peer)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn ipv6_policy_retires_cached_carrier_and_reuses_static_tls() {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        }
        let (address, peer, _) = serve_hysteria2_auth(2);
        let mut connector = Hysteria2Connector::new(
            address.ip().to_string(),
            address.port(),
            Dialer::default(),
            &test_hy2_options("test"),
        );
        connector.one_path();
        let guard = Arc::new(RecordingSocketGuard::default());
        let old_policy = EgressRuntime::with_socket_guard(
            NativeCoreEgressConfig::default(),
            Some(guard.clone()),
        );
        // The first caller deliberately has no recorder, as a configured DNS
        // transport may initialize a carrier before an application flow.
        let first = connector.client(&old_policy).await.unwrap();
        assert_eq!(first.binding().interface_index, Some(41));
        let attempt_a = old_policy.with_binding_recorder();
        let attempt_b = old_policy.with_binding_recorder();
        let (reused_a, reused_b) =
            tokio::join!(connector.client(&attempt_a), connector.client(&attempt_b),);
        assert!(Arc::ptr_eq(&first, &reused_a.unwrap()));
        assert!(Arc::ptr_eq(&first, &reused_b.unwrap()));
        // Streams on a carrier report its interface but no local address: the
        // carrier moves them when the network changes.
        assert_eq!(attempt_a.recorded_binding(), EgressBinding::bound(41));
        assert_eq!(attempt_b.recorded_binding(), EgressBinding::bound(41));
        assert_eq!(guard.seen.load(Ordering::Relaxed), 1);
        let tls_config = connector.node.quic_config.get().unwrap().as_ref().unwrap() as *const _;
        let retired = old_policy.retire_policy();
        tokio::time::timeout(Duration::from_secs(3), retired.wait())
            .await
            .unwrap();
        assert!(!first.is_open());
        assert!(connector.carriers.lock().riding.is_none());
        assert!(connector.client(&old_policy).await.is_err());
        let new_policy = old_policy.with_ipv6_policy(true);
        let next_attempt = new_policy.with_binding_recorder();
        let second = connector.client(&next_attempt).await.unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        assert_eq!(second.binding().interface_index, Some(42));
        assert_eq!(next_attempt.recorded_binding(), EgressBinding::bound(42));
        assert_eq!(guard.seen.load(Ordering::Relaxed), 2);
        assert_eq!(
            tls_config,
            connector.node.quic_config.get().unwrap().as_ref().unwrap() as *const _
        );
        let retired = new_policy.retire_policy();
        tokio::time::timeout(Duration::from_secs(3), retired.wait())
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), peer)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn the_carrier_follows_the_uplink_and_keeps_its_connection() {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        }
        let (address, peer, mut accepted) = serve_hysteria2_auth(1);
        let mut connector = Hysteria2Connector::new(
            address.ip().to_string(),
            address.port(),
            Dialer::default(),
            &test_hy2_options("test"),
        );
        connector.one_path();
        let guard = Arc::new(RecordingSocketGuard::default());
        let egress = EgressRuntime::with_socket_guard(
            NativeCoreEgressConfig::default(),
            Some(guard.clone()),
        );
        let carrier = connector.client(&egress).await.unwrap();
        let server = accepted.recv().await.unwrap();
        assert_eq!(carrier.binding().interface_index, Some(41));

        // A new link that does not take the uplink moves nothing.
        connector.network_changed(
            &NetworkChange::between(&network(Some(41), &[41]), &network(Some(41), &[41, 99])),
            &egress,
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(guard.seen.load(Ordering::Relaxed), 1);

        // The uplink moves to the new link: so does the carrier, and the server
        // follows it to the new socket.
        connector.network_changed(
            &NetworkChange::between(&network(Some(41), &[41, 99]), &network(Some(99), &[41, 99])),
            &egress,
        );
        tokio::time::timeout(Duration::from_secs(3), async {
            while carrier.binding().interface_index != Some(42) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the carrier moves to a socket on the uplink");
        served_from_current_socket(&server, &carrier).await;
        assert!(carrier.is_open());
        assert!(Arc::ptr_eq(
            &carrier,
            &connector.client(&egress).await.unwrap()
        ));

        drop(carrier);
        drop(connector);
        tokio::time::timeout(Duration::from_secs(3), peer)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn a_stranded_carrier_waits_parked_for_an_uplink() {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        }
        let (address, peer, mut accepted) = serve_hysteria2_auth(1);
        let mut connector = Hysteria2Connector::new(
            address.ip().to_string(),
            address.port(),
            Dialer::default(),
            &test_hy2_options("test"),
        );
        connector.one_path();
        let guard = Arc::new(RecordingSocketGuard::default());
        let egress = EgressRuntime::with_socket_guard(
            NativeCoreEgressConfig::default(),
            Some(guard.clone()),
        );
        let carrier = connector.client(&egress).await.unwrap();
        let server = accepted.recv().await.unwrap();

        // The carrier's link goes away and no other takes over.
        guard.down.store(true, Ordering::Relaxed);
        connector.network_changed(
            &NetworkChange::between(&network(Some(41), &[41]), &network(None, &[])),
            &egress,
        );
        tokio::time::timeout(Duration::from_secs(3), async {
            while !carrier.parked.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the stranded carrier parks");
        assert!(carrier.is_open());
        assert!(
            connector.client(&egress).await.is_err(),
            "new dials do not take the parked carrier"
        );

        // A link comes up: the parked carrier moves onto it.
        guard.down.store(false, Ordering::Relaxed);
        connector.network_changed(
            &NetworkChange::between(&network(None, &[]), &network(Some(99), &[99])),
            &egress,
        );
        tokio::time::timeout(Duration::from_secs(3), async {
            while carrier.parked.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the carrier moves once there is an uplink");
        assert_eq!(carrier.binding().interface_index, Some(42));
        served_from_current_socket(&server, &carrier).await;
        assert!(Arc::ptr_eq(
            &carrier,
            &connector.client(&egress).await.unwrap()
        ));

        drop(carrier);
        drop(connector);
        tokio::time::timeout(Duration::from_secs(3), peer)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn a_same_interface_recovery_during_in_flight_path_probes_still_unparks_the_carrier() {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        }
        let (address, peer, mut accepted) = serve_hysteria2_auth(1);
        let mut connector = Hysteria2Connector::new(
            address.ip().to_string(),
            address.port(),
            Dialer::default(),
            &test_hy2_options("test"),
        );
        connector.one_path();
        let guard = Arc::new(RecordingSocketGuard::default());
        let egress = EgressRuntime::with_socket_guard(
            NativeCoreEgressConfig::default(),
            Some(guard.clone()),
        );
        let carrier = connector.client(&egress).await.unwrap();
        let server = accepted.recv().await.unwrap();
        // Server has answered probes before, so a move with bound sockets enters
        // `fastest()` (`PROBE_WAIT = 1s`).
        carrier.negotiates.store(true, Ordering::Relaxed);

        // 1. Torn teardown snapshot (`S1`): addresses are already gone while
        //    interface 41 momentarily still binds sockets (which will time out
        //    waiting on probes when we block guard right after).
        connector.network_changed(
            &NetworkChange::between(&network(Some(41), &[41]), &network(Some(41), &[])),
            &egress,
        );
        assert!(
            carrier.parked.load(Ordering::Acquire),
            "stranding parks the carrier synchronously before async probes finish"
        );

        // 2. While the first move's probes are still in flight (`< 1s`), the
        //    same interface 41 comes back up (`S1 -> S2` has empty `removed`
        //    and `moves == false`).
        tokio::time::sleep(Duration::from_millis(20)).await;
        connector.network_changed(
            &NetworkChange::between(&network(None, &[]), &network(Some(41), &[41])),
            &egress,
        );
        tokio::time::timeout(Duration::from_secs(3), async {
            while carrier.parked.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the recovery event schedules a superseding move and unparks the carrier");
        served_from_current_socket(&server, &carrier).await;
        assert!(carrier.is_open());

        drop(carrier);
        drop(connector);
        tokio::time::timeout(Duration::from_secs(3), peer)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn an_unacknowledged_migration_closes_the_stale_carrier_so_new_dials_reconnect() {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        }
        let (address, peer, mut accepted) = serve_hysteria2_auth(2);
        let mut connector = Hysteria2Connector::new(
            address.ip().to_string(),
            address.port(),
            Dialer::default(),
            &test_hy2_options("test"),
        );
        connector.one_path();
        let guard = Arc::new(RecordingSocketGuard::default());
        let egress = EgressRuntime::with_socket_guard(
            NativeCoreEgressConfig::default(),
            Some(guard.clone()),
        );
        let first = connector.client(&egress).await.unwrap();
        let first_server = accepted.recv().await.unwrap();
        // Simulate the remote peer dropping the old QUIC session silently
        // (e.g. server restart or NAT blackhole with no stateless reset/close
        // frame reaching the client) by blackholing by rebinding to an address
        // before testing `verify_moved_path` directly with a short budget.
        drop(first_server);
        let rx_before = u64::MAX - 1;
        let target_gen = first.move_gen.load(Ordering::Acquire);
        first
            .verify_moved_path(rx_before, target_gen, Duration::from_millis(120))
            .await;
        assert!(
            !first.is_open(),
            "a migrated carrier receiving zero server datagrams closes promptly"
        );

        let second = connector.client(&egress).await.unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        assert!(second.is_open());
        let _second_server = accepted.recv().await.unwrap();

        drop(second);
        drop(connector);
        tokio::time::timeout(Duration::from_secs(3), peer)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn a_parked_carrier_unparks_without_waiting_on_path_probes_and_clears_policer() {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        }
        let (address, peer, mut accepted) = serve_hysteria2_auth(1);
        let mut connector = Hysteria2Connector::new(
            address.ip().to_string(),
            address.port(),
            Dialer::default(),
            &test_hy2_options("test"),
        );
        connector.one_path();
        let guard = Arc::new(RecordingSocketGuard::default());
        let egress = EgressRuntime::with_socket_guard(
            NativeCoreEgressConfig::default(),
            Some(guard.clone()),
        );
        let carrier = connector.client(&egress).await.unwrap();
        let server = accepted.recv().await.unwrap();
        // `serve_hysteria2_auth` drops unknown-version probes (quinn server
        // with default config answers Version Negotiation quickly, so also
        // verify policer reset and fast unpark).
        carrier.negotiates.store(true, Ordering::Relaxed);
        carrier.send_rate.set_policed(1_000_000);

        guard.down.store(true, Ordering::Relaxed);
        connector.network_changed(
            &NetworkChange::between(&network(Some(41), &[41]), &network(None, &[])),
            &egress,
        );
        assert!(carrier.parked.load(Ordering::Acquire));

        let started = tokio::time::Instant::now();
        guard.down.store(false, Ordering::Relaxed);
        connector.network_changed(
            &NetworkChange::between(&network(None, &[]), &network(Some(41), &[41])),
            &egress,
        );
        tokio::time::timeout(Duration::from_millis(300), async {
            while carrier.parked.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("parked carrier rebinds immediately without probe stall");
        assert!(started.elapsed() < Duration::from_millis(200));
        assert_eq!(
            carrier.send_rate.policed(),
            0,
            "rebind clears stale path-policer ceiling from the previous band"
        );
        served_from_current_socket(&server, &carrier).await;

        drop(carrier);
        drop(connector);
        tokio::time::timeout(Duration::from_secs(3), peer)
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn runtime_compiles_hysteria2_proxy_to_outbound() {
        let mut profile = RuntimeProfile::new("hysteria2-runtime");
        profile.proxies = vec![ProxyNode::hysteria2(
            "hy2",
            "Hy2",
            "proxy.example.com",
            443,
            Hysteria2NodeOptions {
                password: "secret".into(),
                ..Default::default()
            },
        )];
        profile.rules = vec![RouteRule {
            kind: RuleKind::Match,
            payload: None,
            outbound: "Hy2",
            no_resolve: false,
        }]
        .into();

        let runtime = NativeCoreRuntime::compile(&profile);
        let target = ConnectTarget {
            host: "example.com".into(),
            port: 443,
        };
        let resolved = runtime
            .resolve_outbound("Hy2", &target)
            .expect("hysteria2 outbound resolves");

        assert!(resolved.connector.supports_tcp());
        assert!(resolved.connector.supports_udp());
    }

    #[tokio::test]
    async fn probes_do_not_cache_carriers_and_idle_shared_carriers_retire() {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        }
        let (address, peer, _) = serve_hysteria2_auth(2);
        let mut connector = Hysteria2Connector::new(
            address.ip().to_string(),
            address.port(),
            Dialer::default(),
            &test_hy2_options("test"),
        );
        connector.one_path();
        connector.idle_timeout = Duration::from_millis(120);
        let egress = EgressRuntime::default();

        // 1. A timed probe opens a dedicated connection without caching it.
        let clock = crate::egress::LookupClock::default();
        let probe_egress = egress.with_lookup_clock(&clock);
        let probed = connector.client(&probe_egress).await.unwrap();
        assert!(connector.carriers.lock().riding.is_none());
        drop(probed);

        // 2. A shared carrier stays alive while leased, then retires once idle.
        let shared = connector.client(&egress).await.unwrap();
        assert!(connector.carriers.lock().riding.is_some());
        let lease = CarrierLease::acquire(Arc::clone(&shared));
        tokio::time::sleep(Duration::from_millis(180)).await;
        assert!(
            shared.is_open() && connector.carriers.lock().riding.is_some(),
            "an active lease keeps the carrier out of idle retirement"
        );
        drop(lease);
        drop(shared);
        tokio::time::timeout(Duration::from_secs(2), async {
            while connector.carriers.lock().riding.is_some() {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("idle carrier retires from cache and closes");

        tokio::time::timeout(Duration::from_secs(3), peer)
            .await
            .unwrap()
            .unwrap();
    }
}
