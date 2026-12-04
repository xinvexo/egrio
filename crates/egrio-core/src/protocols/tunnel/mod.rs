//! Shared userspace IP-tunnel session, single-flight lifecycle, in-tunnel DNS
//! resolution (`DnsCache` + EDNS0 + UDP backoff + TCP `TC=1` fallback), and
//! TCP/UDP outbound adapters for IP-carrying client protocols (OpenVPN and
//! WireGuard).

pub(crate) mod link;
pub(crate) mod stack;
#[cfg(test)]
pub(crate) mod test_peer;

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use hickory_proto::op::{Edns, Message, ResponseCode};
use hickory_proto::rr::RecordType;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use self::stack::{Addresses, Stack, UdpPort, UdpPorts};
use crate::dns::cache::{DnsCache, QuerySharing};
use crate::dns::wire;
use crate::egress::{EgressRuntime, NetworkChange};
use crate::outbound::{
    write_early_data, BoxedOutboundStream, DatagramError, DatagramFuture, OutboundDatagramReceiver,
    OutboundDatagramSender, OutboundDatagramTransport, OutboundError, OutboundResultExt,
    OutboundStage, Shared,
};
use crate::packet::tcp::CapturedTcpStream;
use crate::target::ConnectTarget;

/// Idle reclamation window for a newly opened tunnel session that has never
/// carried a stream or UDP association (e.g. when every waiting dial gave up
/// before the handshake completed).
pub(crate) const INITIAL_IDLE_CLOSE: Duration = Duration::from_secs(30);
/// A tunnel that has carried traffic and then sits idle for this long ends.
pub(crate) const IDLE_CLOSE: Duration = Duration::from_secs(300);
/// Packets taken from the link per turn of the tunnel task. The stack
/// acknowledges each flow's data once a turn, so an ACK covers at most about
/// 64 KiB, as a Linux receiver's GRO aggregate does.
pub(crate) const LINK_BATCH: usize = 48;
/// IP packets the node's UDP associations have waiting for the task, all of
/// them together: at most the tunnel's MTU each.
pub(crate) const DATAGRAM_QUEUE: usize = 128;
/// How recently a cached tunnel must have received an authenticated packet to
/// immediately attest that the tunnel hop itself is alive before target dial.
pub(crate) const RECENT_HOP_ACTIVITY: Duration = Duration::from_secs(15);

/// How long one DNS server through the tunnel has to answer.
const DNS_TIMEOUT: Duration = Duration::from_secs(2);
/// Initial retransmission interval for UDP DNS queries inside the tunnel.
const DNS_INITIAL_RETRANSMIT: Duration = Duration::from_millis(250);
/// EDNS0 UDP payload size advertised on tunnel DNS queries.
const DNS_EDNS_PAYLOAD: u16 = 1232;

/// `at` as a non-zero count of milliseconds (`0` is reserved for "no recent
/// authenticated packet"). The session's task has the time of the packets it
/// takes, so marking one reads no clock.
pub(crate) fn activity_tick(at: Instant) -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    let base = *EPOCH.get_or_init(|| at);
    1 + at.saturating_duration_since(base).as_millis() as u64
}

pub(crate) fn earliest(
    deadline: Option<Instant>,
    candidate: impl Into<Option<Instant>>,
) -> Option<Instant> {
    match (deadline, candidate.into()) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Parses one tunnel DNS server token (`<ip>`, `[<ipv6>]`, `<ipv4>:<port>`, or
/// `[<ipv6>]:<port>`), defaulting the port to 53 and rejecting scope IDs.
pub(crate) fn parse_dns_addr(raw: &str) -> Option<SocketAddr> {
    let raw = raw.trim();
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        if addr.port() == 0 || matches!(addr, SocketAddr::V6(v6) if v6.scope_id() != 0) {
            return None;
        }
        return Some(addr);
    }
    let ip_str = raw
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(raw);
    let ip = ip_str.parse::<IpAddr>().ok()?;
    Some(SocketAddr::new(ip, 53))
}

pub(crate) fn push_dns(dns: &mut Vec<SocketAddr>, addr: SocketAddr) {
    if !dns.contains(&addr) {
        dns.push(addr);
    }
}

/// Fairly drains up to `room` inner IP packets from `datagrams` and `stack`:
/// UDP associations take up to half the room first, TCP takes what it needs
/// from the remainder, and any room TCP left unused is offered back to waiting
/// UDP datagrams.
pub(crate) fn drain_outbound_packets(
    datagrams: &mut mpsc::Receiver<Vec<u8>>,
    stack: &mut Stack,
    now: Instant,
    room: usize,
) -> Vec<Vec<u8>> {
    let share = (room / 2).max(room.min(1));
    let mut packets = Vec::new();
    while packets.len() < share {
        let Ok(packet) = datagrams.try_recv() else {
            break;
        };
        packets.push(packet);
    }
    packets.extend(stack.poll(now, room - packets.len()));
    while packets.len() < room {
        let Ok(packet) = datagrams.try_recv() else {
            break;
        };
        packets.push(packet);
    }
    packets
}

/// A dial through the tunnel, answered with the connection the stack opens
/// for it.
pub(crate) struct Connect {
    pub(crate) peer: SocketAddr,
    pub(crate) reply: oneshot::Sender<io::Result<CapturedTcpStream>>,
}

/// A tunnel session that is up, as a protocol connector holds it.
pub(crate) struct IpTunnel {
    connects: mpsc::UnboundedSender<Connect>,
    datagrams: mpsc::Sender<Vec<u8>>,
    pub(crate) addresses: Addresses,
    pub(crate) mtu: usize,
    pub(crate) dns: Vec<SocketAddr>,
    pub(crate) udp: UdpPorts,
    /// What the tunnel's DNS servers answered the node's own questions, each
    /// kept for as long as it says: by server, name and record type.
    pub(crate) names: DnsCache<(SocketAddr, String, RecordType)>,
    /// The physical egress binding of this tunnel's transport socket.
    pub(crate) binding: crate::egress::EgressBinding,
    /// The egress policy under which this tunnel was opened.
    pub(crate) policy_id: u64,
    /// The suspension mark when the tunnel came up.
    pub(crate) awake: i64,
    verified_recv_tick: Arc<AtomicU64>,
    closed: CancellationToken,
    /// The runtime the session's tasks run on: the one that opened it.
    pub(crate) runtime: tokio::runtime::Id,
    label: &'static str,
}

impl IpTunnel {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        label: &'static str,
        connects: mpsc::UnboundedSender<Connect>,
        datagrams: mpsc::Sender<Vec<u8>>,
        addresses: Addresses,
        mtu: usize,
        dns: Vec<SocketAddr>,
        udp: UdpPorts,
        binding: crate::egress::EgressBinding,
        policy_id: u64,
        verified_recv_tick: Arc<AtomicU64>,
        closed: CancellationToken,
    ) -> Arc<Self> {
        Arc::new(Self {
            connects,
            datagrams,
            addresses,
            mtu,
            dns,
            udp,
            names: DnsCache::default(),
            binding,
            policy_id,
            awake: crate::suspension::mark(),
            verified_recv_tick,
            closed,
            runtime: tokio::runtime::Handle::current().id(),
            label,
        })
    }

    fn gone(&self) -> io::Error {
        io::Error::new(
            io::ErrorKind::NotConnected,
            format!("the {} tunnel closed", self.label),
        )
    }

    pub(crate) fn is_open(&self) -> bool {
        !self.closed.is_cancelled()
    }

    /// Ends the session.
    pub(crate) fn close(&self) {
        self.closed.cancel();
        self.udp.close();
    }

    /// Whether an authenticated packet arrived from the server within `window`.
    pub(crate) fn has_recent_activity(&self, window: Duration) -> bool {
        let last = self.verified_recv_tick.load(Ordering::Relaxed);
        last != 0 && activity_tick(Instant::now()).saturating_sub(last) <= window.as_millis() as u64
    }

    #[cfg(test)]
    pub(crate) fn clear_recent_activity_for_test(&self) {
        self.verified_recv_tick.store(0, Ordering::Relaxed);
    }

    /// Frames a UDP datagram from `port` to `to` bounded by this session's MTU.
    pub(crate) fn udp_packet(
        &self,
        port: u16,
        to: SocketAddr,
        payload: &[u8],
    ) -> io::Result<Vec<u8>> {
        self.addresses.udp_packet(port, to, payload, self.mtu)
    }

    /// A TCP connection to `peer` through the tunnel, once established.
    pub(crate) async fn connect(&self, peer: SocketAddr) -> io::Result<CapturedTcpStream> {
        let (reply, answer) = oneshot::channel();
        self.connects
            .send(Connect { peer, reply })
            .map_err(|_| self.gone())?;
        let stream = answer.await.map_err(|_| self.gone())??;
        stream.established().await?;
        Ok(stream)
    }

    /// Queues one IP packet of a UDP association for the tunnel, without
    /// waiting. `WouldBlock` when the queue is full: the packet is lost and
    /// the tunnel is none the worse.
    pub(crate) fn try_send(&self, packet: Vec<u8>) -> io::Result<()> {
        self.datagrams
            .try_send(packet)
            .map_err(|refused| match refused {
                mpsc::error::TrySendError::Full(_) => io::Error::new(
                    io::ErrorKind::WouldBlock,
                    format!("the {} tunnel's datagram queue is full", self.label),
                ),
                mpsc::error::TrySendError::Closed(_) => self.gone(),
            })
    }

    /// Queues one IP packet for the tunnel once the queue has a place for
    /// it, ahead of the datagrams that only try: for a packet whose loss
    /// fails more than itself, as a dial's DNS query does.
    pub(crate) async fn send(&self, packet: Vec<u8>) -> io::Result<()> {
        self.datagrams.send(packet).await.map_err(|_| self.gone())
    }

    pub(crate) fn reaches(&self, ip: IpAddr) -> bool {
        self.addresses.local_for(ip).is_some()
    }
}

/// A session just opened, closed again unless the node keeps it: the opening
/// may have been given up while it ran.
struct Opened(Option<Arc<IpTunnel>>);

impl Drop for Opened {
    fn drop(&mut self) {
        if let Some(tunnel) = self.0.take() {
            tunnel.close();
        }
    }
}

/// Policy-owned single-flight [`IpTunnel`] holder shared by a node's flows.
pub(crate) struct TunnelSession {
    session: Shared<Option<Arc<IpTunnel>>>,
}

impl Default for TunnelSession {
    fn default() -> Self {
        Self::new()
    }
}

impl TunnelSession {
    pub(crate) fn new() -> Self {
        Self {
            session: Shared::new(None),
        }
    }

    /// The session, unless it has closed or is from before the host slept.
    pub(crate) fn current(&self) -> Option<Arc<IpTunnel>> {
        let stale = {
            let mut session = self.session.lock();
            match session.take() {
                Some(tunnel)
                    if tunnel.is_open() && !crate::suspension::slept_since(tunnel.awake) =>
                {
                    *session = Some(Arc::clone(&tunnel));
                    return Some(tunnel);
                }
                stale => stale,
            }
        };
        if let Some(tunnel) = stale {
            tunnel.close();
        }
        None
    }

    #[cfg(test)]
    pub(crate) fn clear_cached_activity_for_test(&self) {
        if let Some(tunnel) = self.current() {
            tunnel.clear_recent_activity_for_test();
        }
    }

    /// Acquires `(tunnel, fresh)`, where `fresh` is `true` when this call
    /// awaited a newly opened session rather than taking an already-cached one.
    pub(crate) async fn acquire<F, Fut>(
        &self,
        egress: &EgressRuntime,
        mut make_open: F,
    ) -> Result<(Arc<IpTunnel>, bool), OutboundError>
    where
        F: FnMut(EgressRuntime) -> Fut,
        Fut: Future<Output = Result<Arc<IpTunnel>, OutboundError>> + Send + 'static,
    {
        let policy_id = egress.policy_id();
        let mut fresh = false;
        loop {
            if egress.policy_cancel().is_cancelled() {
                return Err(OutboundError::new(
                    OutboundStage::Local,
                    "egress policy retired",
                ));
            }
            let (stale, opening) = {
                let mut session = self.session.lock();
                match session.take() {
                    Some(tunnel)
                        if tunnel.policy_id == policy_id
                            && tunnel.is_open()
                            && !crate::suspension::slept_since(tunnel.awake) =>
                    {
                        *session = Some(Arc::clone(&tunnel));
                        drop(session);
                        egress.record_binding(tunnel.binding.carried());
                        return Ok((tunnel, fresh));
                    }
                    stale => {
                        // Kept even when every dial that waited has given up:
                        // the next dial rides it (`INITIAL_IDLE_CLOSE` ends a
                        // session nobody uses, and `network_changed` sees it).
                        let opening = session.opening(
                            egress,
                            |egress| {
                                let fut = make_open(egress);
                                async move {
                                    let tunnel = fut.await?;
                                    Ok(Opened(Some(tunnel)))
                                }
                            },
                            |session, mut opened: Opened| *session = opened.0.take(),
                        );
                        (stale, opening)
                    }
                }
            };
            if let Some(tunnel) = stale {
                tunnel.close();
            }
            fresh = opening?.wait(egress).await?;
        }
    }

    pub(crate) async fn connect_stream<F, Fut>(
        &self,
        egress: &EgressRuntime,
        target: &ConnectTarget,
        early_data: &[u8],
        make_open: F,
    ) -> Result<BoxedOutboundStream, OutboundError>
    where
        F: FnMut(EgressRuntime) -> Fut,
        Fut: Future<Output = Result<Arc<IpTunnel>, OutboundError>> + Send + 'static,
    {
        let (tunnel, fresh) = self.acquire(egress, make_open).await?;
        if fresh || tunnel.has_recent_activity(RECENT_HOP_ACTIVITY) {
            egress.note_hop_established();
        }
        let peer = resolve(&tunnel, egress, target).await?;
        let mut stream = tunnel.connect(peer).await.at(OutboundStage::Target)?;
        egress.note_hop_established();
        write_early_data(&mut stream, early_data)
            .await
            .at(OutboundStage::Target)?;
        Ok(Box::new(stream) as BoxedOutboundStream)
    }

    pub(crate) async fn connect_datagram<F, Fut>(
        &self,
        egress: &EgressRuntime,
        make_open: F,
    ) -> Result<OutboundDatagramTransport, OutboundError>
    where
        F: FnMut(EgressRuntime) -> Fut,
        Fut: Future<Output = Result<Arc<IpTunnel>, OutboundError>> + Send + 'static,
    {
        let (tunnel, _) = self.acquire(egress, make_open).await?;
        let port = tunnel.udp.open().at(OutboundStage::Local)?;
        Ok(OutboundDatagramTransport {
            sender: Box::new(DatagramSender {
                tunnel,
                egress: egress.detached(),
                port: port.port(),
            }),
            receiver: Box::new(DatagramReceiver(port)),
        })
    }

    /// Closes the session when the change stranded its socket, and one that
    /// is closed, another policy's or from before the host slept. A session
    /// cannot move, so one the change merely left off the uplink stays while
    /// its socket works; one still opening there is given up with the rest
    /// (see [`Shared`]), and opens where dials go now.
    pub(crate) fn network_changed(&self, change: &NetworkChange, egress: &EgressRuntime) {
        let stale = {
            let mut session = self.session.lock();
            session.network_changed(change);
            match session.take() {
                Some(tunnel)
                    if tunnel.is_open()
                        && tunnel.policy_id == egress.policy_id()
                        && !egress.policy_cancel().is_cancelled()
                        && !change.strands(&tunnel.binding)
                        && !crate::suspension::slept_since(tunnel.awake) =>
                {
                    *session = Some(tunnel);
                    None
                }
                stale => stale,
            }
        };
        if let Some(tunnel) = stale {
            tunnel.close();
        }
    }

    /// Every flow through the node goes through its one session.
    pub(crate) fn carrier_runtime(&self) -> Option<tokio::runtime::Id> {
        self.current().map(|tunnel| tunnel.runtime)
    }
}

impl Drop for TunnelSession {
    fn drop(&mut self) {
        let open = self.session.lock().take();
        if let Some(tunnel) = open {
            tunnel.close();
        }
    }
}

enum QueryOutcome {
    Addresses(Vec<IpAddr>),
    NxDomain(String),
    Timeout(String),
    Failed(String),
}

/// Resolves `target` through `tunnel`'s configured DNS servers (or `egress`
/// when `tunnel.dns` is empty).
pub(crate) async fn resolve(
    tunnel: &IpTunnel,
    egress: &EgressRuntime,
    target: &ConnectTarget,
) -> Result<SocketAddr, OutboundError> {
    if let Some(ip) = target.ip() {
        return Ok(SocketAddr::new(ip, target.port));
    }
    let unresolved = |reason: String| {
        OutboundError::new(
            OutboundStage::TargetResolve,
            format!(
                "{} did not resolve through the tunnel: {reason}",
                target.host
            ),
        )
    };
    if tunnel.dns.is_empty() {
        let addresses = egress
            .lookup_host(&target.host, target.port)
            .await
            .map_err(unresolved)?;
        return addresses
            .into_iter()
            .find(|address| tunnel.reaches(address.ip()))
            .ok_or_else(|| unresolved("no address the tunnel reaches".into()));
    }
    let mut failure = String::from("no DNS server answered");
    for &server in &tunnel.dns {
        if !tunnel.reaches(server.ip()) {
            continue;
        }
        for (reachable, kind) in [
            (tunnel.addresses.ipv4.is_some(), RecordType::A),
            (tunnel.addresses.ipv6.is_some(), RecordType::AAAA),
        ] {
            if !reachable {
                continue;
            }
            match query(tunnel, server, &target.host, kind).await {
                QueryOutcome::Addresses(addresses) => {
                    if let Some(ip) = addresses.into_iter().find(|ip| tunnel.reaches(*ip)) {
                        return Ok(SocketAddr::new(ip, target.port));
                    }
                    failure = format!("{server}: no address the tunnel reaches");
                }
                QueryOutcome::NxDomain(reason) => return Err(unresolved(reason)),
                QueryOutcome::Timeout(reason) => {
                    failure = reason;
                    // Do not burn another 2s budget on the second record family
                    // against a server that just timed out.
                    break;
                }
                QueryOutcome::Failed(reason) => {
                    failure = reason;
                }
            }
        }
    }
    Err(unresolved(failure))
}

/// Asks `server` one DNS question through `tunnel`, sharing in-flight lookups
/// and caching answers by `(SocketAddr, name, RecordType)`.
async fn query(
    tunnel: &IpTunnel,
    server: SocketAddr,
    host: &str,
    kind: RecordType,
) -> QueryOutcome {
    let mut request = match wire::query(host, kind) {
        Ok(request) => request,
        Err(reason) => return QueryOutcome::Failed(reason),
    };
    let mut edns = Edns::new();
    edns.set_max_payload(DNS_EDNS_PAYLOAD);
    request.set_edns(edns);

    let deadline = tokio::time::Instant::now() + DNS_TIMEOUT;
    let answer = match tunnel
        .names
        .resolve(
            (server, host.to_ascii_lowercase(), kind),
            request.id,
            deadline,
            QuerySharing::Shared,
            ask(tunnel, server, &request),
        )
        .await
    {
        Ok(answer) => answer,
        Err(reason) if reason.contains("deadline") => {
            return QueryOutcome::Timeout(format!("{server}: {reason}"));
        }
        Err(reason) => return QueryOutcome::Failed(format!("{server}: {reason}")),
    };
    if answer.response_code == ResponseCode::NXDomain {
        return QueryOutcome::NxDomain(format!(
            "{server}: DNS response returned {}",
            answer.response_code
        ));
    }
    match wire::addresses(&answer) {
        Ok(addresses) => QueryOutcome::Addresses(addresses),
        Err(reason) => QueryOutcome::Failed(format!("{server}: {reason}")),
    }
}

/// Sends `request` to `server` through the tunnel with exponential-backoff UDP
/// retransmission (`250ms` initial), falling back to TCP (`exchange_tcp`) when
/// the UDP response has `TC=1` (`truncation`).
async fn ask(tunnel: &IpTunnel, server: SocketAddr, request: &Message) -> Result<Message, String> {
    let mut port = tunnel.udp.open().map_err(|error| error.to_string())?;
    let encoded = wire::encode(request)?;
    let packet = tunnel
        .udp_packet(port.port(), server, &encoded)
        .map_err(|error| error.to_string())?;
    tunnel
        .send(packet)
        .await
        .map_err(|error| error.to_string())?;

    let mut wait = DNS_INITIAL_RETRANSMIT;
    let mut resend = tokio::time::Instant::now() + wait;
    let answer = loop {
        tokio::select! {
            biased;
            received = port.recv() => {
                let (from, payload) = received.ok_or("the tunnel closed")?;
                if from != server {
                    continue;
                }
                let Ok(answer) = wire::decode(&payload) else {
                    continue;
                };
                if wire::validate_response(request, &answer).is_ok() {
                    break answer;
                }
            }
            () = tokio::time::sleep_until(resend) => {
                let retry = tunnel
                    .udp_packet(port.port(), server, &encoded)
                    .map_err(|error| error.to_string())?;
                tunnel
                    .send(retry)
                    .await
                    .map_err(|error| error.to_string())?;
                wait = wait.saturating_mul(2);
                resend = tokio::time::Instant::now() + wait;
            }
        }
    };
    drop(port);
    if !answer.truncation {
        return Ok(answer);
    }
    let mut stream: BoxedOutboundStream = Box::new(
        tunnel
            .connect(server)
            .await
            .map_err(|error| error.to_string())?,
    );
    crate::dns::transport::exchange_tcp(&mut stream, request).await
}

struct DatagramSender {
    tunnel: Arc<IpTunnel>,
    egress: EgressRuntime,
    port: u16,
}

impl OutboundDatagramSender for DatagramSender {
    fn send_cancellation(&self) -> crate::outbound::DatagramSendCancellation {
        crate::outbound::DatagramSendCancellation::AtomicDatagram
    }

    fn send<'a>(&'a self, target: &'a ConnectTarget, payload: &'a [u8]) -> DatagramFuture<'a, ()> {
        Box::pin(async move {
            let to = resolve(&self.tunnel, &self.egress, target)
                .await
                .map_err(|error| DatagramError::Rejected(error.to_string()))?;
            let packet = self
                .tunnel
                .udp_packet(self.port, to, payload)
                .map_err(|error| DatagramError::Rejected(error.to_string()))?;
            self.tunnel
                .try_send(packet)
                .map_err(|error| match error.kind() {
                    io::ErrorKind::WouldBlock => DatagramError::Rejected(error.to_string()),
                    _ => DatagramError::Carrier(error),
                })
        })
    }
}

struct DatagramReceiver(UdpPort);

impl OutboundDatagramReceiver for DatagramReceiver {
    fn recv(&mut self) -> DatagramFuture<'_, Option<(ConnectTarget, Vec<u8>)>> {
        Box::pin(async move {
            Ok(self.0.recv().await.map(|(from, payload)| {
                (
                    ConnectTarget::from_ip(from.ip(), from.port()),
                    Vec::from(payload),
                )
            }))
        })
    }
}
