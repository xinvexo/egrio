use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use serde::{Deserialize, Serialize};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::time::{timeout, timeout_at, Duration, Instant};

pub(crate) mod dial;
mod echo;
mod failure;
mod network;
pub(crate) mod pending;
mod resolver;
pub(crate) use failure::{DialError, DialFailureKind};
pub use network::EgressNetwork;
pub(crate) use network::NetworkChange;

use crate::target::{authority, literal_socket_addr, ConnectTarget};

/// Local routing constraints that reject a target before a connector dials.
/// These do not describe the health of the selected outbound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EgressPolicyRejection {
    ScopedTargetRequiresDirect,
    UnresolvedIpv6Scope,
}

impl std::fmt::Display for EgressPolicyRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ScopedTargetRequiresDirect => {
                "interface-scoped IPv6 target requires a DIRECT outbound"
            }
            Self::UnresolvedIpv6Scope => {
                "IPv6 interface scope must be normalized before local egress"
            }
        })
    }
}

impl std::error::Error for EgressPolicyRejection {}

/// OS descriptor handed to [`EgressSocketGuard`]: a raw fd on Unix, a raw
/// SOCKET on Windows.
#[cfg(unix)]
pub type EgressSocketDescriptor = std::os::fd::RawFd;
#[cfg(windows)]
pub type EgressSocketDescriptor = std::os::windows::io::RawSocket;

/// Address family of one egress socket, carried to [`EgressSocketGuard`]
/// implementations that need family-specific socket options (Windows
/// `IP_UNICAST_IF` vs `IPV6_UNICAST_IF`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressAddressFamily {
    Ipv4,
    Ipv6,
}

impl EgressAddressFamily {
    fn of(ip: IpAddr) -> Self {
        if ip.is_ipv4() {
            Self::Ipv4
        } else {
            Self::Ipv6
        }
    }
}

/// What the guard knows about one egress socket at protect time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressSocketContext {
    pub family: EgressAddressFamily,
    /// The single remote the socket will talk to, when known pre-connect;
    /// `None` for multi-destination sockets (UDP NAT sessions). Guards use it
    /// to skip binding loopback-destined sockets and to pick the egress
    /// interface per destination.
    pub remote: Option<IpAddr>,
}

impl EgressSocketContext {
    pub fn for_remote(ip: IpAddr) -> Self {
        Self {
            family: EgressAddressFamily::of(ip),
            remote: Some(ip),
        }
    }

    pub fn multi_destination(family: EgressAddressFamily) -> Self {
        Self {
            family,
            remote: None,
        }
    }
}

/// Pre-connect hook over every physical egress socket the core creates.
///
/// This is the universal loop-protection contract: platform hosts that must
/// exempt egress traffic from their own capture at the socket layer see each
/// socket after creation and before connect. Windows binds the socket to the
/// physical egress interface (`IP_UNICAST_IF` / `IPV6_UNICAST_IF`) so a bound socket cannot
/// re-enter the Wintun capture routes regardless of the route table. macOS
/// binds IP_BOUND_IF / IPV6_BOUND_IF to physical interface-scoped routes;
/// Linux assigns the SO_MARK excluded by its TUN policy-routing rules.
///
/// A guard failure fails the dial: an unguarded egress socket would relay
/// captured traffic back into the capture device.
///
/// A desktop Core outlives TUN sessions: the same Core serves the system proxy
/// alone, TUN alone, or both. A guard therefore protects according to whether
/// its platform's TUN layer is active right now, and reports the egress
/// settings that hold only while it is.
pub trait EgressSocketGuard: Send + Sync + std::fmt::Debug {
    fn protect_socket(
        &self,
        descriptor: EgressSocketDescriptor,
        context: EgressSocketContext,
    ) -> Result<EgressBinding, String>;

    /// Egress settings that replace the Core's start configuration while the
    /// platform's TUN layer is active; `None` while it is not.
    fn capture_overlay(&self) -> Option<Arc<CaptureEgressOverlay>> {
        None
    }

    /// The physical network as the platform observes it, updated on every
    /// change; the Core ends the connections a change strands. `None` from a
    /// guard that does not watch the network.
    fn network(&self) -> Option<tokio::sync::watch::Receiver<EgressNetwork>> {
        None
    }

    /// Remaining hold window when a physical link transition just occurred and
    /// `family`'s default route / DHCP lease is still settling; `None` in
    /// steady state so permanently single-stack or offline hosts fail fast.
    fn uplink_wait_budget(&self, _family: EgressAddressFamily) -> Option<std::time::Duration> {
        None
    }

    /// Whether the guard sends ICMP echo over the physical uplink
    /// ([`echo`](Self::echo)); the Core relays echo routed DIRECT only then.
    fn sends_echo(&self) -> bool {
        false
    }

    /// Sends one ICMP echo request carrying `payload` to `target` over the
    /// physical uplink and waits up to `wait` for its reply: from a ping
    /// socket the guard protects on macOS and Linux, through the IP Helper
    /// API on Windows once the privileged service lets it past the kill
    /// switch. Blocks; the Core calls it off its async threads.
    fn echo(
        &self,
        _target: IpAddr,
        _payload: &[u8],
        _wait: std::time::Duration,
    ) -> Result<(), String> {
        Err("this egress guard sends no ICMP echo".into())
    }

    /// Turns on receive coalescing for the UDP socket `descriptor` where the
    /// platform has it: datagrams from one sender that arrive together are
    /// then read as one buffer by [`recv_coalesced`](Self::recv_coalesced).
    /// Whether it is on; without it the Core reads one datagram at a time.
    fn coalesce_datagrams(&self, _descriptor: EgressSocketDescriptor) -> bool {
        false
    }

    /// Reads, without blocking, one datagram or the datagrams coalesced into
    /// one buffer from a socket [`coalesce_datagrams`](Self::coalesce_datagrams)
    /// turned it on for: the bytes read, their sender, and the size of each
    /// datagram but the last. `WouldBlock` when none is waiting.
    fn recv_coalesced(
        &self,
        _descriptor: EgressSocketDescriptor,
        _buffer: &mut [u8],
    ) -> std::io::Result<(usize, SocketAddr, usize)> {
        Err(std::io::ErrorKind::Unsupported.into())
    }

    /// Sends `payload` from the UDP socket `descriptor` to `remote` as
    /// datagrams of `segment` bytes each, the last one shorter, in one call
    /// where the platform segments UDP sends: the number of datagrams sent.
    /// `Unsupported` where it does not; the Core then sends them one by one.
    fn send_segmented(
        &self,
        _descriptor: EgressSocketDescriptor,
        _payload: &[u8],
        _segment: usize,
        _remote: SocketAddr,
    ) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

/// Egress settings that hold only while a TUN layer is active. The TUN points
/// the system resolver at Egrio, so Core resolves its own egress through the
/// physical resolvers captured before the TUN applied its DNS; the TUN's IPv6
/// posture can also forbid IPv6 egress the profile would otherwise allow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureEgressOverlay {
    pub dns_servers: Vec<SocketAddr>,
    pub ipv6_enabled: bool,
    /// Names the system itself connects to past the TUN layer, from a
    /// socket it binds to a physical interface, while it asks the system
    /// resolver, and so the Core, for their addresses: the host of
    /// NetworkManager's connectivity check on Linux. Lowercase, without a
    /// trailing dot. The Core answers them with their real addresses in
    /// every mode (see `DnsService::prepare_application_query`).
    pub uncaptured_hosts: Vec<String>,
}

/// Where one physical egress socket leaves the host: the interface the guard
/// bound it to, which also names the egress in the connection row, and the
/// local address the socket got. A guard that only exempts the socket, naming
/// no interface, reports none; the dial funnel fills in the address, which a
/// network change may take away (see [`NetworkChange`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EgressBinding {
    pub interface_index: Option<u32>,
    /// The connected socket's source address; the unspecified address of
    /// its family for an unconnected UDP socket.
    pub local_address: Option<IpAddr>,
}

impl EgressBinding {
    /// A guard that protected the socket without binding it to a named
    /// interface.
    pub fn unbound() -> Self {
        Self::default()
    }

    /// A socket bound to physical egress interface `interface_index`.
    pub fn bound(interface_index: u32) -> Self {
        Self {
            interface_index: Some(interface_index),
            local_address: None,
        }
    }

    pub(crate) fn at(self, local: std::io::Result<SocketAddr>) -> Self {
        Self {
            local_address: local.ok().map(|address| address.ip()),
            ..self
        }
    }

    /// The egress of a connection multiplexed on a carrier that moves itself
    /// to the current uplink: the interface still names it, but no local
    /// address can strand it.
    pub(crate) fn carried(self) -> Self {
        Self {
            local_address: None,
            ..self
        }
    }
}

/// When one operation first had an address to dial: the first address any
/// of its lookups gave (`resolve_candidates`), whether from an answer that
/// came now, from a cache, or a literal. A latency test counts from there,
/// so the lookup of a node's server, which later connections take from the
/// cache, is not part of the node's latency.
#[derive(Debug, Clone, Default)]
pub(crate) struct LookupClock(Arc<std::sync::OnceLock<std::time::Instant>>);

impl LookupClock {
    fn answered(&self) {
        let _ = self.0.set(std::time::Instant::now());
    }

    /// The time since `started`, or since the first address when it came
    /// after `started`.
    pub(crate) fn elapsed_since(&self, started: std::time::Instant) -> Duration {
        self.0
            .get()
            .map_or(started, |answered| (*answered).max(started))
            .elapsed()
    }
}

/// Shared binding telemetry without retaining DNS policy, socket guards or
/// resolver caches. Only the egress socket funnel can write this record.
#[derive(Debug, Clone, Default)]
pub(crate) struct EgressBindingRecorder(Option<Arc<Mutex<EgressBinding>>>);

impl EgressBindingRecorder {
    fn enabled() -> Self {
        Self(Some(Arc::new(Mutex::new(EgressBinding::default()))))
    }

    pub(crate) fn current(&self) -> EgressBinding {
        self.0
            .as_ref()
            .map(|cell| *cell.lock().expect("egress binding recorder mutex"))
            .unwrap_or_default()
    }

    fn record(&self, binding: EgressBinding) {
        if let Some(cell) = &self.0 {
            *cell.lock().expect("egress binding recorder mutex") = binding;
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NativeCoreEgressConfig {
    pub dns_servers: Vec<SocketAddr>,
    /// IPv6 DNS policy. When false — the default — AAAA answers are suppressed
    /// and domain resolution selects only IPv4 addresses. Numeric IPv6 targets
    /// remain dialable, including DIRECT destinations and proxy endpoints.
    #[serde(default)]
    pub ipv6_enabled: bool,
    /// Server-assembly open-proxy safety floor. When
    /// true, egress dials whose resolved destination is loopback, private,
    /// link-local, unique-local, unspecified, or multicast/broadcast are
    /// refused, so a public untrusted inbound cannot pivot into the server's
    /// own host or LAN. The server host sets it (it is built into the server
    /// assembly, not a user knob); clients leave it false — the default — and
    /// reach private targets normally. Applied at the dial funnels, so it
    /// covers literal-IP targets and DNS-rebind targets alike.
    #[serde(default)]
    pub refuse_private_destinations: bool,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct EgressRuntime {
    config: NativeCoreEgressConfig,
    socket_guard: Option<Arc<dyn EgressSocketGuard>>,
    /// Per-dial sink for the egress binding the guard reports. `None` on the
    /// shared runtime instance; a dial clones a fresh cell via
    /// [`with_binding_recorder`](Self::with_binding_recorder) so concurrent
    /// dials never share it.
    binding_recorder: EgressBindingRecorder,
    /// Per-dial witness set once the proxy hop itself has connected and
    /// authenticated, distinguishing a blackholed remote target from a dead
    /// proxy hop when the outer dial budget expires.
    hop_established: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// The operation's lookup clock; `None` on the shared runtime instance.
    lookup_clock: Option<LookupClock>,
    dns_service: Option<Weak<crate::dns::service::DnsService>>,
    dns_context: crate::dns::service::QueryContext,
    policy: Arc<EgressPolicyLease>,
    /// The outbounds a chained node's dial goes through; weak, as the
    /// snapshot that holds them holds this.
    hops: Option<Weak<crate::outbound::Hops>>,
    /// How many hops of a chain this dial has gone through.
    hop_depth: u8,
}

#[derive(Debug)]
struct EgressPolicyLease {
    id: u64,
    cancel: CancellationToken,
    tasks: TaskTracker,
    gate: Mutex<()>,
    handshakes: dial::Handshakes,
}
impl Default for EgressPolicyLease {
    fn default() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self {
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            cancel: CancellationToken::new(),
            tasks: TaskTracker::new(),
            gate: Mutex::new(()),
            handshakes: dial::Handshakes::default(),
        }
    }
}

/// TCP keepalive on every egress connection: the first probe after this long
/// without traffic, then one every [`EGRESS_KEEPALIVE_INTERVAL`] until the
/// peer answers or the OS gives up. A captured client's own keepalive probes
/// end at the TUN's TCP engine, which answers them, so an idle upstream
/// connection would otherwise send nothing at all; carrier NATs drop idle
/// mappings far sooner than the two hours and four minutes RFC 5382 asks
/// (REQ-5), and a server's push into a dropped mapping is lost while the
/// client still believes the connection alive.
const EGRESS_KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
const EGRESS_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// A connection that carries a node's flows together -- the HTTP/2
/// connection of a gRPC carrier -- is watched more closely than
/// [`EGRESS_KEEPALIVE_IDLE`] watches one flow's. Every new flow of the node
/// rides it, so one whose path has died takes them all until the OS gives it
/// up, and the OS left to itself retransmits what was sent for minutes: a
/// minute and a half on macOS at a 100 ms round trip, a quarter of an hour
/// on Linux. Having heard nothing for [`CARRIER_PROBE_AFTER`], the connection
/// is probed every [`CARRIER_PROBE_EVERY`], and [`CARRIER_PROBES`] probes
/// unanswered end it: forty seconds of silence, where a Hysteria2 carrier's
/// idle timeout gives its path thirty. Six probes rather than three twice as
/// far apart: a dead path is given up as late, and a lossy one that still
/// answers has twice the chances to say so.
///
/// The watch is TCP's because TCP's is the one every server allows. HTTP/2
/// has a PING for this, and gRPC servers ration it: grpc-go counts a PING
/// that comes within five minutes of the one before, while it had nothing to
/// send between them, and at the third closes the connection with GOAWAY
/// `too_many_pings` (Xray's gRPC inbound is grpc-go with that default).
const CARRIER_PROBE_AFTER: Duration = Duration::from_secs(10);
const CARRIER_PROBE_EVERY: Duration = Duration::from_secs(5);
const CARRIER_PROBES: u32 = 6;

/// Puts `stream` under the watch a carrier's connection is kept under (see
/// [`CARRIER_PROBE_AFTER`]). Best effort, as the keepalive every egress
/// connection has is: a socket that refuses is watched as any other is.
pub(crate) fn watch_carrier(stream: &TcpStream) {
    let socket = socket2::SockRef::from(stream);
    let _ = socket.set_tcp_keepalive(
        &socket2::TcpKeepalive::new()
            .with_time(CARRIER_PROBE_AFTER)
            .with_interval(CARRIER_PROBE_EVERY)
            .with_retries(CARRIER_PROBES),
    );
    // The probes are the whole watch where the OS counts the silence whatever
    // is in flight, as macOS does, and Windows gives a segment up after five
    // retransmissions as it is (twenty seconds at a 100 ms round trip).
    // Linux probes only a connection with nothing in flight
    // (`tcp_keepalive_timer`, net/ipv4/tcp_timer.c: "It is alive without
    // keepalive") and retransmits what is `tcp_retries2` times over; this is
    // its one limit for both, a probe or a segment unanswered, and for a
    // peer that keeps its window shut (`tcp_probe_timer`).
    #[cfg(target_os = "linux")]
    let _ = socket.set_tcp_user_timeout(Some(
        CARRIER_PROBE_AFTER + CARRIER_PROBE_EVERY * CARRIER_PROBES,
    ));
}

impl EgressRuntime {
    #[cfg(test)]
    pub(crate) fn new(config: NativeCoreEgressConfig) -> Self {
        Self::with_socket_guard(config, None)
    }

    pub(crate) fn with_socket_guard(
        config: NativeCoreEgressConfig,
        socket_guard: Option<Arc<dyn EgressSocketGuard>>,
    ) -> Self {
        Self {
            config,
            socket_guard,
            binding_recorder: Default::default(),
            hop_established: None,
            lookup_clock: None,
            dns_service: None,
            dns_context: Default::default(),
            policy: Arc::default(),
            hops: None,
            hop_depth: 0,
        }
    }

    pub(crate) fn with_ipv6_policy(&self, enabled: bool) -> Self {
        let mut config = self.config.clone();
        config.ipv6_enabled = enabled;
        Self {
            hops: self.hops.clone(),
            ..Self::with_socket_guard(config, self.socket_guard.clone())
        }
    }

    pub(crate) fn with_hops(&self, hops: &Arc<crate::outbound::Hops>) -> Self {
        let mut view = self.clone();
        view.hops = Some(Arc::downgrade(hops));
        view
    }

    /// The outbounds a chained node's dial goes through, while the snapshot
    /// that holds them lives.
    pub(crate) fn hops(&self) -> Option<Arc<crate::outbound::Hops>> {
        self.hops.as_ref().and_then(Weak::upgrade)
    }

    pub(crate) fn hop_depth(&self) -> u8 {
        self.hop_depth
    }

    /// This egress as a hop of a chain dials through it.
    pub(crate) fn one_hop_on(&self) -> Self {
        let mut view = self.clone();
        view.hop_depth += 1;
        view.hop_established = None;
        view
    }

    pub(crate) fn with_dns_service(
        &self,
        service: Arc<crate::dns::service::DnsService>,
        context: crate::dns::service::QueryContext,
    ) -> Self {
        let mut view = self.clone();
        view.dns_service = Some(Arc::downgrade(&service));
        view.dns_context = context;
        view
    }

    pub(crate) fn with_dns_context(&self, context: crate::dns::service::QueryContext) -> Self {
        let mut view = self.clone();
        view.dns_context = context;
        view
    }

    pub(crate) fn physical_dns_view(&self) -> Self {
        let mut view = self.clone();
        view.dns_service = None;
        view.dns_context = Default::default();
        view.binding_recorder = Default::default();
        view.hop_established = None;
        view.lookup_clock = None;
        view
    }

    /// A clone of this runtime stripped of per-dial state (`binding_recorder`
    /// and `lookup_clock`), for background tasks and shared carriers that
    /// outlive the triggering dial.
    pub(crate) fn detached(&self) -> Self {
        let mut view = self.clone();
        view.binding_recorder = Default::default();
        view.hop_established = None;
        view.lookup_clock = None;
        view
    }

    pub(crate) fn with_hop_witness(&self, witness: &Arc<std::sync::atomic::AtomicBool>) -> Self {
        let mut view = self.clone();
        view.hop_established = Some(Arc::clone(witness));
        view
    }

    pub(crate) fn note_hop_established(&self) {
        if let Some(witness) = &self.hop_established {
            witness.store(true, Ordering::Relaxed);
        }
    }

    /// A clone of this runtime whose lookups tell `clock` when the first
    /// address came.
    pub(crate) fn with_lookup_clock(&self, clock: &LookupClock) -> Self {
        let mut view = self.clone();
        view.lookup_clock = Some(clock.clone());
        view
    }

    /// Whether this dial is a timed probe carrying a [`LookupClock`].
    pub(crate) fn is_probe(&self) -> bool {
        self.lookup_clock.is_some()
    }

    fn dns_service(&self) -> Result<Option<Arc<crate::dns::service::DnsService>>, String> {
        match &self.dns_service {
            None => Ok(None),
            Some(service) => service
                .upgrade()
                .map(Some)
                .ok_or_else(|| "DNS service generation retired".into()),
        }
    }

    pub(crate) fn binding_recorder(&self) -> EgressBindingRecorder {
        self.binding_recorder.clone()
    }

    pub(crate) fn policy_id(&self) -> u64 {
        self.policy.id
    }

    fn handshakes(&self) -> &dial::Handshakes {
        &self.policy.handshakes
    }

    /// The host's network changed, and what this egress learned on the old
    /// one goes: how fast each proxy address shook hands, which timed a path
    /// that is no longer the one dials take.
    pub(crate) fn network_changed(&self) {
        self.policy.handshakes.clear();
    }
    pub(crate) fn policy_cancel(&self) -> CancellationToken {
        self.policy.cancel.clone()
    }

    pub(crate) fn spawn_policy_task<F>(
        &self,
        task: F,
    ) -> Result<tokio::task::JoinHandle<()>, String>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let _gate = self.policy.gate.lock().expect("egress policy admission");
        if self.policy.cancel.is_cancelled() {
            return Err("egress policy retired".into());
        }
        Ok(self.policy.tasks.spawn(task))
    }

    pub(crate) fn retire_policy(&self) -> TaskTracker {
        let _gate = self.policy.gate.lock().expect("egress policy admission");
        self.policy.cancel.cancel();
        self.policy.tasks.close();
        self.policy.tasks.clone()
    }

    /// A clone of this runtime that records the egress binding of the next
    /// dial's physical socket into a fresh, private cell. The dial funnel reads
    /// it back with [`recorded_binding`](Self::recorded_binding) after the
    /// connector returns, then stamps the session row.
    pub(crate) fn with_binding_recorder(&self) -> Self {
        Self {
            config: self.config.clone(),
            socket_guard: self.socket_guard.clone(),
            binding_recorder: EgressBindingRecorder::enabled(),
            hop_established: self.hop_established.clone(),
            lookup_clock: self.lookup_clock.clone(),
            dns_service: self.dns_service.clone(),
            dns_context: self.dns_context.clone(),
            policy: self.policy.clone(),
            hops: self.hops.clone(),
            hop_depth: self.hop_depth,
        }
    }

    /// The binding the guard reported for this dial's physical egress socket,
    /// or the unbound default when no guard bound one (or none was recording).
    pub(crate) fn recorded_binding(&self) -> EgressBinding {
        self.binding_recorder.current()
    }

    pub(crate) fn socket_guard(&self) -> Option<&Arc<dyn EgressSocketGuard>> {
        self.socket_guard.as_ref()
    }

    pub(crate) fn config(&self) -> &NativeCoreEgressConfig {
        &self.config
    }

    fn capture_overlay(&self) -> Option<Arc<CaptureEgressOverlay>> {
        self.socket_guard
            .as_ref()
            .and_then(|guard| guard.capture_overlay())
    }

    /// Whether a platform capture layer is active. While it is, the
    /// configuration's fake-IP pool is routed into the tunnel, and on macOS
    /// refused on the physical interfaces, so no address inside the pool can
    /// be dialled (see `DnsService::pool_claimed`).
    pub(crate) fn capture_active(&self) -> bool {
        self.capture_overlay().is_some()
    }

    /// Whether the system connects to `host` past the active capture layer
    /// (see [`CaptureEgressOverlay::uncaptured_hosts`]). `host` is
    /// normalized.
    pub(crate) fn uncaptured_host(&self, host: &str) -> bool {
        self.capture_overlay()
            .is_some_and(|overlay| overlay.uncaptured_hosts.iter().any(|name| name == host))
    }

    /// The physical resolvers egress resolution uses: the active TUN's
    /// pre-capture resolvers, else the configured ones. Empty means the
    /// system resolver.
    pub(crate) fn dns_servers(&self) -> Vec<SocketAddr> {
        match self.capture_overlay() {
            Some(overlay) => overlay.dns_servers.clone(),
            None => self.config.dns_servers.clone(),
        }
    }

    /// The server-assembly safety floor's verdict for one resolved
    /// destination: `true` = refuse this dial. Always
    /// `false` unless the host armed `refuse_private_destinations`, so the
    /// dial funnels pay only a bool load on the common client path.
    pub(crate) fn refuses_destination(&self, ip: IpAddr) -> bool {
        self.config.refuse_private_destinations && is_forbidden_direct_destination(ip)
    }

    /// Hands a socket to the platform's guard before it is used, and gives
    /// the binding the guard reports. A guard that refuses while the uplink
    /// is changing is asked once more as soon as the platform reports an
    /// uplink for the socket's family, within `max_wait`
    /// ([`Self::wait_for_uplink`]).
    async fn guard_egress_socket(
        &self,
        socket: EgressSocketDescriptor,
        context: EgressSocketContext,
        socket_label: &str,
        max_wait: Duration,
    ) -> Result<EgressBinding, DialError> {
        let Some(guard) = &self.socket_guard else {
            return Ok(EgressBinding::unbound());
        };
        let refused = |error| {
            DialError::local(format!(
                "egress socket guard refused {socket_label}: {error}"
            ))
        };
        match guard.protect_socket(socket, context) {
            Ok(binding) => Ok(binding),
            Err(_) if self.wait_for_uplink(context.family, max_wait).await => {
                guard.protect_socket(socket, context).map_err(refused)
            }
            Err(error) => Err(refused(error)),
        }
    }

    /// Waits on the platform network feed when `protect_socket` failed during
    /// an active physical link transition (for example, macOS DHCPv4 ARP
    /// probing right after Wi-Fi association) so foreground dials proceed the
    /// instant the uplink settles instead of immediately resetting the client.
    /// The platform is asked for its budget again each time one runs out,
    /// within `max_wait`: a transition that went on past it is still one.
    async fn wait_for_uplink(&self, family: EgressAddressFamily, max_wait: Duration) -> bool {
        if self.is_probe() {
            return false;
        }
        let Some(guard) = &self.socket_guard else {
            return false;
        };
        let Some(mut feed) = guard.network() else {
            return false;
        };
        let has_uplink = |net: &EgressNetwork| match family {
            EgressAddressFamily::Ipv4 => net.ipv4_uplink.is_some(),
            EgressAddressFamily::Ipv6 => net.ipv6_uplink.is_some(),
        };
        let deadline = Instant::now() + max_wait;
        while let Some(budget) = guard
            .uplink_wait_budget(family)
            .filter(|budget| !budget.is_zero())
        {
            if has_uplink(&feed.borrow_and_update()) {
                return true;
            }
            let until = deadline.min(Instant::now() + budget);
            let settled = timeout_at(until, async {
                while feed.changed().await.is_ok() {
                    if has_uplink(&feed.borrow_and_update()) {
                        return true;
                    }
                }
                false
            })
            .await;
            match settled {
                Ok(settled) => return settled,
                Err(_) if until == deadline => return false,
                Err(_) => {}
            }
        }
        false
    }

    /// Turns on receive coalescing for a UDP socket where the platform's
    /// guard offers it; whether it is on.
    pub(crate) fn coalesce_datagrams(&self, socket: &UdpSocket) -> bool {
        self.socket_guard
            .as_ref()
            .is_some_and(|guard| guard.coalesce_datagrams(descriptor_of(socket)))
    }

    /// One read from a socket [`Self::coalesce_datagrams`] turned coalescing
    /// on for: bytes, sender and the size of each datagram but the last.
    pub(crate) fn recv_coalesced(
        &self,
        socket: &UdpSocket,
        buffer: &mut [u8],
    ) -> std::io::Result<(usize, SocketAddr, usize)> {
        match &self.socket_guard {
            Some(guard) => guard.recv_coalesced(descriptor_of(socket), buffer),
            None => Err(std::io::ErrorKind::Unsupported.into()),
        }
    }

    /// Sends `payload` to `remote` as datagrams of `segment` bytes in one call
    /// where the platform's guard segments UDP sends; `Unsupported` otherwise.
    pub(crate) fn send_segmented(
        &self,
        socket: &UdpSocket,
        payload: &[u8],
        segment: usize,
        remote: SocketAddr,
    ) -> std::io::Result<usize> {
        match &self.socket_guard {
            Some(guard) => guard.send_segmented(descriptor_of(socket), payload, segment, remote),
            None => Err(std::io::ErrorKind::Unsupported.into()),
        }
    }

    /// Stashes the guard's reported binding into the per-dial recorder, if this
    /// runtime clone is recording one. A no-op on the shared instance.
    pub(crate) fn record_binding(&self, binding: EgressBinding) {
        self.binding_recorder.record(binding);
    }

    pub(crate) fn ipv6_enabled(&self) -> bool {
        self.config.ipv6_enabled
            && self
                .capture_overlay()
                .is_none_or(|overlay| overlay.ipv6_enabled)
    }

    pub(crate) fn validate_outbound_target(
        &self,
        target: &ConnectTarget,
        is_direct: bool,
    ) -> Result<(), EgressPolicyRejection> {
        if !is_direct {
            return if target.has_ipv6_scope() {
                Err(EgressPolicyRejection::ScopedTargetRequiresDirect)
            } else {
                Ok(())
            };
        }
        if target.has_ipv6_scope() && literal_socket_addr(&target.host, target.port).is_none() {
            return Err(EgressPolicyRejection::UnresolvedIpv6Scope);
        }
        Ok(())
    }

    pub(crate) async fn connect_target_tcp(
        &self,
        target: &ConnectTarget,
    ) -> Result<TcpStream, DialError> {
        let (stream, _) = self
            .connect_tcp_host_for(
                &target.host,
                target.port,
                "upstream",
                crate::dns::service::QueryPurpose::DirectTarget,
            )
            .await?;
        Ok(stream)
    }

    /// Binds and connects a per-association UDP socket for one relay target.
    /// Hostname targets resolve through the egress lookup path (configured
    /// egress DNS first), never through the OS connect resolver, and the local
    /// bind follows the resolved address family.
    pub(crate) async fn connect_udp_host(
        &self,
        host: &str,
        port: u16,
        socket_label: &str,
    ) -> Result<UdpSocket, DialError> {
        self.connect_udp_host_sized(host, port, socket_label, false)
            .await
    }

    /// Binds and connects a shared multiplexed tunnel UDP socket (OpenVPN,
    /// WireGuard), sizing its buffers for multi-flow bursts.
    pub(crate) async fn connect_multiplexed_udp_host(
        &self,
        host: &str,
        port: u16,
        socket_label: &str,
    ) -> Result<UdpSocket, DialError> {
        self.connect_udp_host_sized(host, port, socket_label, true)
            .await
    }

    async fn connect_udp_host_sized(
        &self,
        host: &str,
        port: u16,
        socket_label: &str,
        multiplexed: bool,
    ) -> Result<UdpSocket, DialError> {
        let remote_addr = self.udp_remote_addr_for_host(host, port).await?;
        let (socket, binding) = self
            .open_udp_socket(
                EgressSocketContext::for_remote(remote_addr.ip()),
                multiplexed,
                socket_label,
            )
            .await?;
        // Connecting a UDP socket only fixes its peer: a failure here is the
        // local stack (no route), never the remote answering.
        socket.connect(remote_addr).await.map_err(|error| {
            DialError::local(format!(
                "failed to connect UDP endpoint {}: {error}",
                authority(host, port)
            ))
        })?;
        self.record_binding(binding.at(socket.local_addr()));
        Ok(socket)
    }

    /// Dials one resolved address through an explicitly created socket so
    /// the egress socket guard sees the descriptor before connect
    /// (interface-binding and `protect()`-style hosts must exempt the socket
    /// pre-connect). Every TCP dial path funnels through here so the connect
    /// budget and the guard are universal.
    async fn connect_tcp_addr(
        &self,
        remote_addr: SocketAddr,
        connect_budget: Duration,
    ) -> Result<(TcpStream, EgressBinding), DialError> {
        // Open-proxy safety floor. This is the universal
        // TCP dial funnel, so one check here covers DIRECT targets and every
        // proxy-hop path; the flag is off for clients, so the check is a bool
        // load on their hot path.
        if self.refuses_destination(remote_addr.ip()) {
            return Err(DialError::local(format!(
                "refused private/loopback destination {} (server open-proxy safety floor)",
                remote_addr.ip()
            )));
        }
        self.connect_tcp_endpoint(remote_addr, connect_budget).await
    }

    // Physical TCP primitive shared by application dials and configured DNS.
    // The latter is trusted resolver infrastructure, not an untrusted target
    // subject to the server assembly's private-destination policy.
    pub(crate) async fn connect_tcp_endpoint(
        &self,
        remote_addr: SocketAddr,
        connect_budget: Duration,
    ) -> Result<(TcpStream, EgressBinding), DialError> {
        let socket = if remote_addr.is_ipv4() {
            TcpSocket::new_v4()
        } else {
            TcpSocket::new_v6()
        }
        .map_err(|error| DialError::local(format!("failed to create TCP socket: {error}")))?;
        // Before the SYN: the window scale it offers follows the buffer.
        // Best effort, like the options set once it connects.
        if let Some(size) = tcp_receive_buffer() {
            let _ = socket.set_recv_buffer_size(size);
        }
        if let Some(size) = tcp_send_buffer() {
            let _ = socket.set_send_buffer_size(size);
        }
        let guard_started = tokio::time::Instant::now();
        let context = EgressSocketContext::for_remote(remote_addr.ip());
        let binding = self
            .guard_egress_socket(
                descriptor_of(&socket),
                context,
                "egress TCP socket",
                connect_budget,
            )
            .await?;
        let connect_budget = connect_budget.saturating_sub(guard_started.elapsed());
        // Bounded connect: every pipeline step has a budget.
        // Without it a black-holed address holds the session task for the
        // OS retry timeout and
        // a burst of such dials piles every relay up in the Dialing phase.
        // The caller carries the address context, so the error stays bare.
        let stream = timeout(connect_budget, socket.connect(remote_addr))
            .await
            .map_err(|_| {
                DialError::connect(format!(
                    "connect timed out after {:.1}s",
                    connect_budget.as_secs_f64()
                ))
            })?
            .map_err(|error| DialError::connect(error.to_string()))?;
        // Disable Nagle on every egress socket, as on the inbound side. The
        // relay carries small, latency-sensitive
        // control frames — an HTTP/2 WINDOW_UPDATE during an upload, a TLS
        // record boundary — and Nagle coalescing them against the peer's
        // delayed ACK stalls the flow for up to 200 ms per round, which
        // collapses upload throughput. Best effort: a socket that refuses the
        // option still relays.
        let _ = stream.set_nodelay(true);
        // Best effort too: a socket that refuses keepalive still relays.
        let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(
            &socket2::TcpKeepalive::new()
                .with_time(EGRESS_KEEPALIVE_IDLE)
                .with_interval(EGRESS_KEEPALIVE_INTERVAL),
        );
        let binding = binding.at(stream.local_addr());
        Ok((stream, binding))
    }

    /// Resolves `host:port` to one UDP-reachable address for a single-socket
    /// UDP relay, so the bound socket and the remote address never disagree
    /// on address family.
    pub(crate) async fn udp_remote_addr_for_host(
        &self,
        host: &str,
        port: u16,
    ) -> Result<SocketAddr, DialError> {
        let remote_addr = self
            .lookup_host(host, port)
            .await
            .map_err(DialError::resolve)?
            .into_iter()
            .next()
            .ok_or_else(|| {
                DialError::resolve(format!(
                    "no addresses resolved for {}",
                    authority(host, port)
                ))
            })?;
        self.check_udp_remote(remote_addr)?;
        Ok(remote_addr)
    }

    /// The open-proxy safety floor for one resolved UDP remote, checked by
    /// every UDP-based outbound: the relay funnel above and each Hysteria2
    /// QUIC candidate.
    pub(crate) fn check_udp_remote(&self, remote: SocketAddr) -> Result<(), DialError> {
        if self.refuses_destination(remote.ip()) {
            return Err(DialError::local(format!(
                "refused private/loopback UDP destination {} (server open-proxy safety floor)",
                remote.ip()
            )));
        }
        Ok(())
    }

    pub(crate) async fn udp_direct_addr_for_target(
        &self,
        target: &ConnectTarget,
    ) -> Result<SocketAddr, String> {
        self.validate_outbound_target(target, true)
            .map_err(|error| error.to_string())?;
        let address = if let Some(address) = literal_socket_addr(&target.host, target.port) {
            address
        } else if let Some(service) = self.dns_service()? {
            let resolved = service
                .resolve_target(
                    target,
                    crate::dns::service::QueryPurpose::DirectTarget,
                    self.dns_context.clone(),
                )
                .await?;
            literal_socket_addr(&resolved.host, resolved.port)
                .ok_or("DNS did not produce a numeric UDP address")?
        } else {
            self.udp_remote_addr_for_host(&target.host, target.port)
                .await
                .map_err(|error| error.to_string())?
        };
        if self.refuses_destination(address.ip()) {
            return Err(
                "refused private/loopback UDP destination (server open-proxy safety floor)".into(),
            );
        }
        Ok(address)
    }

    /// A UDP socket that talks to `remote` alone and is not connected yet,
    /// sized for one association: a query to a DNS server.
    pub(crate) async fn bind_udp_for_remote(
        &self,
        remote: IpAddr,
        socket_label: &str,
    ) -> Result<UdpSocket, DialError> {
        self.bind_udp(EgressSocketContext::for_remote(remote), false, socket_label)
            .await
    }

    /// A UDP socket that talks to `remote` alone and is not connected yet,
    /// sized for a carrier many flows share: a QUIC connection.
    pub(crate) async fn bind_multiplexed_udp_for_remote(
        &self,
        remote: IpAddr,
        socket_label: &str,
    ) -> Result<UdpSocket, DialError> {
        self.bind_udp(EgressSocketContext::for_remote(remote), true, socket_label)
            .await
    }

    /// A UDP socket of `family` that sends to any destination, sized for one
    /// association.
    pub(crate) async fn bind_udp_for_family(
        &self,
        family: EgressAddressFamily,
        socket_label: &str,
    ) -> Result<UdpSocket, DialError> {
        self.bind_udp(
            EgressSocketContext::multi_destination(family),
            false,
            socket_label,
        )
        .await
    }

    async fn bind_udp(
        &self,
        context: EgressSocketContext,
        multiplexed: bool,
        socket_label: &str,
    ) -> Result<UdpSocket, DialError> {
        let (socket, binding) = self
            .open_udp_socket(context, multiplexed, socket_label)
            .await?;
        self.record_binding(binding.at(socket.local_addr()));
        Ok(socket)
    }

    /// One UDP socket on the wildcard address of the context's family, its
    /// buffers sized for one association or for a carrier many flows share,
    /// and what the socket guard bound it to. Every UDP egress socket is
    /// made here; its caller records the binding once the socket has the
    /// local address it keeps.
    async fn open_udp_socket(
        &self,
        context: EgressSocketContext,
        multiplexed: bool,
        socket_label: &str,
    ) -> Result<(UdpSocket, EgressBinding), DialError> {
        let wildcard = match context.family {
            EgressAddressFamily::Ipv4 => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            EgressAddressFamily::Ipv6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        let socket = UdpSocket::bind(SocketAddr::new(wildcard, 0))
            .await
            .map_err(|error| DialError::local(format!("failed to bind {socket_label}: {error}")))?;
        if multiplexed {
            size_udp_socket_buffers(socket2::SockRef::from(&socket))
        } else {
            size_association_udp_socket(socket2::SockRef::from(&socket))
        }
        .map_err(DialError::local)?;
        let binding = self
            .guard_egress_socket(
                descriptor_of(&socket),
                context,
                socket_label,
                UDP_UPLINK_WAIT,
            )
            .await?;
        Ok((socket, binding))
    }
}

#[cfg(unix)]
fn descriptor_of(socket: &impl std::os::fd::AsRawFd) -> EgressSocketDescriptor {
    socket.as_raw_fd()
}

#[cfg(windows)]
fn descriptor_of(socket: &impl std::os::windows::io::AsRawSocket) -> EgressSocketDescriptor {
    socket.as_raw_socket()
}

/// How long a UDP socket waits to be bound to an uplink that is changing;
/// a TCP dial waits within its connect budget.
const UDP_UPLINK_WAIT: Duration = Duration::from_secs(4);

/// The receive and send buffer a shared/multiplexed UDP carrier socket asks
/// for (Hysteria2 QUIC client & server, OpenVPN UDP link, Shadowsocks UDP
/// server listener). Datagrams that arrive while the task draining a socket is
/// not running wait in its receive buffer, and the kernel drops whatever of a
/// burst does not fit; QUIC takes such a drop for congestion and slows down.
/// Windows gives a UDP socket 64 KiB, under a millisecond of a fast QUIC
/// download, while Wi-Fi hands frames over in bursts; 8 MiB holds about 60 ms
/// at 1 Gbit/s.
pub(crate) const UDP_SOCKET_BUFFER_BYTES: usize = 8 * 1024 * 1024;

/// The smallest size [`size_udp_socket_buffers`] retries with after the host
/// refuses a larger one.
const UDP_SOCKET_BUFFER_FLOOR: usize = 1024 * 1024;

/// Per-association UDP buffer ceiling (`DIRECT`, `SOCKS5`, `Shadowsocks`
/// client relay, and single-query `DNS` UDP sockets). Avoids locking 8 MiB of
/// `sk_buff` budget per socket across up to 16,384 concurrent server UDP
/// associations while lifting Windows' 64 KiB default and macOS's 9 KiB
/// `sendspace` enough to absorb single-flow bursts and full-size datagrams.
pub(crate) const UDP_ASSOCIATION_BUFFER_BYTES: usize = 256 * 1024;
const UDP_ASSOCIATION_BUFFER_FLOOR: usize = 128 * 1024;

/// The size the host accepted for a UDP receive and send buffer, 0 until a
/// socket learns it, and whether a send buffer of that size was seen to hold
/// the largest datagram. A new socket asks for the accepted size at once,
/// avoiding repeated negotiation with the host's limits.
static ACCEPTED_RECV_BUFFER: AtomicUsize = AtomicUsize::new(0);
static ACCEPTED_SEND_BUFFER: AtomicUsize = AtomicUsize::new(0);
static SEND_BUFFER_HOLDS_DATAGRAM: AtomicBool = AtomicBool::new(false);

static ACCEPTED_ASSOC_RECV_BUFFER: AtomicUsize = AtomicUsize::new(0);
static ACCEPTED_ASSOC_SEND_BUFFER: AtomicUsize = AtomicUsize::new(0);
static ASSOC_SEND_BUFFER_HOLDS_DATAGRAM: AtomicBool = AtomicBool::new(false);

/// Grows one shared/multiplexed UDP socket's buffers toward
/// [`UDP_SOCKET_BUFFER_BYTES`]. A size the host refuses is halved down to
/// 1 MiB (macOS refuses a buffer above `kern.ipc.maxsockbuf`), Linux caps it
/// at `net.core.rmem_max` and `wmem_max` without an error, and a larger buffer
/// the host already gives is kept. Only this socket changes, never a system
/// setting. A send buffer that cannot hold the largest datagram fails the
/// socket.
pub(crate) fn size_udp_socket_buffers(socket: socket2::SockRef<'_>) -> Result<(), String> {
    size_udp_socket_toward(
        socket,
        UDP_SOCKET_BUFFER_BYTES,
        UDP_SOCKET_BUFFER_FLOOR,
        &ACCEPTED_RECV_BUFFER,
        &ACCEPTED_SEND_BUFFER,
        &SEND_BUFFER_HOLDS_DATAGRAM,
    )
}

/// Sizes a per-association or single-query UDP socket toward
/// [`UDP_ASSOCIATION_BUFFER_BYTES`] without shrinking larger kernel defaults.
pub(crate) fn size_association_udp_socket(socket: socket2::SockRef<'_>) -> Result<(), String> {
    size_udp_socket_toward(
        socket,
        UDP_ASSOCIATION_BUFFER_BYTES,
        UDP_ASSOCIATION_BUFFER_FLOOR,
        &ACCEPTED_ASSOC_RECV_BUFFER,
        &ACCEPTED_ASSOC_SEND_BUFFER,
        &ASSOC_SEND_BUFFER_HOLDS_DATAGRAM,
    )
}

fn size_udp_socket_toward(
    socket: socket2::SockRef<'_>,
    target: usize,
    floor: usize,
    accepted_recv: &AtomicUsize,
    accepted_send: &AtomicUsize,
    holds_datagram: &AtomicBool,
) -> Result<(), String> {
    grow_socket_buffer_toward(
        accepted_recv,
        target,
        floor,
        || socket.recv_buffer_size(),
        |size| socket.set_recv_buffer_size(size),
    );
    let reused = grow_socket_buffer_toward(
        accepted_send,
        target,
        floor,
        || socket.send_buffer_size(),
        |size| socket.set_send_buffer_size(size),
    );
    if reused && holds_datagram.load(Ordering::Relaxed) {
        return Ok(());
    }
    let minimum = crate::outbound::UDP_DATAGRAM_CAPACITY;
    let send = socket
        .send_buffer_size()
        .map_err(|error| format!("failed to read UDP send buffer: {error}"))?;
    if send < minimum {
        holds_datagram.store(false, Ordering::Relaxed);
        socket
            .set_send_buffer_size(minimum)
            .map_err(|error| format!("failed to size UDP send buffer: {error}"))?;
    } else if reused || accepted_send.load(Ordering::Relaxed) != 0 {
        holds_datagram.store(true, Ordering::Relaxed);
    }
    Ok(())
}

/// Sets the size `accepted` holds when there is one; otherwise grows the
/// buffer as [`size_udp_socket_buffers`] says and records the size the host
/// takes. Whether the known size was set.
#[cfg(test)]
fn grow_socket_buffer(
    accepted: &AtomicUsize,
    current: impl Fn() -> std::io::Result<usize>,
    set: impl Fn(usize) -> std::io::Result<()>,
) -> bool {
    grow_socket_buffer_toward(
        accepted,
        UDP_SOCKET_BUFFER_BYTES,
        UDP_SOCKET_BUFFER_FLOOR,
        current,
        set,
    )
}

fn grow_socket_buffer_toward(
    accepted: &AtomicUsize,
    target: usize,
    floor: usize,
    current: impl Fn() -> std::io::Result<usize>,
    set: impl Fn(usize) -> std::io::Result<()>,
) -> bool {
    let known = accepted.load(Ordering::Relaxed);
    if known != 0 && set(known).is_ok() {
        return true;
    }
    if current().is_ok_and(|size| size >= target) {
        return false;
    }
    let mut size = target;
    while size >= floor {
        if set(size).is_ok() {
            accepted.store(size, Ordering::Relaxed);
            return false;
        }
        size /= 2;
    }
    false
}

/// Target for a physical TCP connection's receive buffer, covering the
/// path's bandwidth-delay product up to the host's buffer limits.
const TCP_RECEIVE_BUFFER_TARGET: usize = 32 * 1024 * 1024;

/// How large a host lets a TCP receive buffer grow: by its own tuning, and
/// when a socket fixes the size itself before it connects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TcpReceiveLimits {
    tuned: usize,
    fixed: usize,
}

/// The receive buffer every physical TCP socket fixes before it connects:
/// where the host lets a socket hold more than its own tuning grows to, the
/// most it allows up to [`TCP_RECEIVE_BUFFER_TARGET`]; elsewhere `None`, and
/// the host tunes the buffer itself. Fixing a buffer turns the host's tuning
/// off for that socket, so a fixed size smaller than the tuned one would
/// only lose. Read from the host once.
///
/// macOS compares `net.inet.tcp.autorcvbufmax` with `kern.ipc.maxsockbuf`;
/// Linux compares `tcp_rmem[2]` with the fixed-buffer limit derived from
/// `net.core.rmem_max`. Values come from the running host rather than
/// assumed defaults. Windows keeps its own receive-window auto-tuning because
/// setting `SO_RCVBUF` disables `tcpip.sys` auto-tuning.
fn tcp_receive_buffer() -> Option<u32> {
    static SIZE: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();
    *SIZE.get_or_init(|| {
        receive_buffer_for(host_tcp_receive_limits()?).and_then(|size| u32::try_from(size).ok())
    })
}

/// Send-buffer high-water quota for physical TCP sockets (both outbound dials
/// and accepted inbound connections) where the host does not auto-tune
/// non-overlapped sends.
///
/// macOS (`net.inet.tcp.doautosndbuf`) and Linux (`tcp_should_expand_sndbuf`)
/// grow `SO_SNDBUF` in the kernel, so `None` preserves host auto-tuning.
/// Windows (`afd.sys`) starts every TCP socket at 64 KiB (`SO_SNDBUF = 65536`)
/// and only auto-grows when overlapped `WSASend` calls queue more bytes or the
/// caller updates `SO_SNDBUF` (`SIO_IDEAL_SEND_BACKLOG_QUERY`); under Tokio's
/// readiness-polled non-blocking `send()`, `SO_SNDBUF` otherwise stays at
/// 64 KiB and caps both high-RTT uploads and local/server listener downloads.
/// `SO_SNDBUF` in `afd.sys` is a quota ceiling rather than a pre-allocation,
/// so idle connections hold no buffer.
pub(crate) const fn tcp_send_buffer() -> Option<u32> {
    #[cfg(windows)]
    {
        Some(4 * 1024 * 1024)
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// What [`tcp_receive_buffer`] fixes for `limits`.
fn receive_buffer_for(limits: TcpReceiveLimits) -> Option<usize> {
    let fixed = limits.fixed.min(TCP_RECEIVE_BUFFER_TARGET);
    (fixed > limits.tuned).then_some(fixed)
}

/// XNU: a set `SO_RCVBUF` clears the socket's `SB_AUTOSIZE`
/// (`sosetoptlock`, bsd/kern/uipc_socket.c), `sbreserve`
/// (bsd/kern/uipc_socket2.c) grants it up to `sb_max`, the
/// `kern.ipc.maxsockbuf` sysctl, and `tcp_get_max_rwinscale`
/// (bsd/netinet/tcp_subr.c) offers the window scale for the size set when
/// the socket connects, for `net.inet.tcp.autorcvbufmax` when none was set.
#[cfg(target_os = "macos")]
fn host_tcp_receive_limits() -> Option<TcpReceiveLimits> {
    fn sysctl(name: &std::ffi::CStr) -> Option<usize> {
        let mut value = 0u64;
        let mut size = std::mem::size_of_val(&value);
        let read = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                std::ptr::from_mut(&mut value).cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        // Little-endian: a 4-byte value fills the low half.
        (read == 0 && (size == 4 || size == 8)).then(|| {
            usize::try_from(if size == 4 {
                value & 0xffff_ffff
            } else {
                value
            })
            .unwrap_or(usize::MAX)
        })
    }
    let tuned = if sysctl(c"net.inet.tcp.doautorcvbuf")? != 0 {
        sysctl(c"net.inet.tcp.autorcvbufmax")?
    } else {
        sysctl(c"net.inet.tcp.recvspace")?
    };
    Some(TcpReceiveLimits {
        tuned,
        fixed: sysctl(c"kern.ipc.maxsockbuf")?,
    })
}

/// Linux: `sk_setsockopt` (net/core/sock.c) caps `SO_RCVBUF` at
/// `net.core.rmem_max` and `__sock_set_rcvbuf` doubles it for the kernel's
/// overhead and locks it, which `tcp_rcvbuf_grow` (net/ipv4/tcp_input.c)
/// then leaves alone; its tuning grows to `tcp_rmem[2]` while
/// `tcp_moderate_rcvbuf` is on, see `tcp(7)`.
#[cfg(target_os = "linux")]
fn host_tcp_receive_limits() -> Option<TcpReceiveLimits> {
    let read = |path: &str| std::fs::read_to_string(path).ok();
    let rmem: Vec<usize> = read("/proc/sys/net/ipv4/tcp_rmem")?
        .split_whitespace()
        .filter_map(|field| field.parse().ok())
        .collect();
    let tuning = read("/proc/sys/net/ipv4/tcp_moderate_rcvbuf").is_none_or(|on| on.trim() != "0");
    let rmem_max: usize = read("/proc/sys/net/core/rmem_max")?.trim().parse().ok()?;
    Some(TcpReceiveLimits {
        tuned: *rmem.get(if tuning { 2 } else { 1 })?,
        fixed: rmem_max.saturating_mul(2),
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn host_tcp_receive_limits() -> Option<TcpReceiveLimits> {
    None
}

/// The server-assembly open-proxy safety floor's forbidden set: destinations
/// an untrusted public inbound must never reach
/// through DIRECT, because dialing them pivots into the server's own host or
/// LAN. Deliberately conservative — loopback, RFC1918 private, link-local,
/// CGNAT shared space, IPv6 unique-local/link-local, unspecified, and
/// multicast/broadcast — and it unwraps IPv4-mapped IPv6 so `::ffff:127.0.0.1`
/// cannot slip a loopback dial past the v6 arm.
///
/// Public because the same question — "would dialing this address pivot into
/// the host or its LAN?" — is asked by hosts fetching caller-supplied URLs
/// (subscriptions, rule providers). One definition, not a second copy that
/// drifts.
pub fn is_forbidden_direct_destination(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                // Shared address space / CGNAT, 100.64.0.0/10 (RFC 6598).
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 0x40)
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_direct_destination(IpAddr::V4(mapped));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // Unique-local fc00::/7 (RFC 4193).
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                // Link-local fe80::/10 (RFC 4291).
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn ipv6_policy_has_fresh_policy_and_retirement_tracks_carriers() {
        let old = super::EgressRuntime::new(super::NativeCoreEgressConfig::default());
        let next = old.with_ipv6_policy(true);
        assert_ne!(old.policy_id(), next.policy_id());
        assert_eq!(old.policy_id(), old.with_binding_recorder().policy_id());
        let cancel = old.policy_cancel();
        let (signal, wait) = tokio::sync::oneshot::channel();
        old.spawn_policy_task(async move {
            cancel.cancelled().await;
            let _ = wait.await;
        })
        .unwrap();
        let retired = old.retire_policy();
        assert!(old.policy_cancel().is_cancelled());
        assert!(!next.policy_cancel().is_cancelled());
        assert!(!retired.is_empty());
        assert!(old.spawn_policy_task(async {}).is_err());
        signal.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), retired.wait())
            .await
            .unwrap();
    }
    use super::*;
    const DNS_TYPE_A: u16 = 1;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn egress_udp_sockets_get_buffers_for_bursts() {
        let egress = EgressRuntime::new(NativeCoreEgressConfig::default());
        let assoc = egress
            .bind_udp_for_family(EgressAddressFamily::Ipv4, "test UDP socket")
            .await
            .unwrap();
        let assoc = socket2::SockRef::from(&assoc);
        // Hosts cap the size differently; every one of them gives more than
        // the 64 KiB a Windows UDP socket starts with.
        assert!(assoc.recv_buffer_size().unwrap() > 64 * 1024);
        assert!(assoc.send_buffer_size().unwrap() > 64 * 1024);

        let mux = egress
            .bind_multiplexed_udp_for_remote(Ipv4Addr::LOCALHOST.into(), "test mux UDP socket")
            .await
            .unwrap();
        let mux = socket2::SockRef::from(&mux);
        assert!(mux.recv_buffer_size().unwrap() >= assoc.recv_buffer_size().unwrap());
        assert!(mux.send_buffer_size().unwrap() >= assoc.send_buffer_size().unwrap());
    }

    #[test]
    fn a_tcp_receive_buffer_is_fixed_only_where_that_reaches_past_the_hosts_tuning() {
        const MIB: usize = 1024 * 1024;
        let limits = |tuned, fixed| TcpReceiveLimits { tuned, fixed };
        // macOS's defaults: tuning stops at 4 MiB, a socket may fix 8 MiB.
        assert_eq!(receive_buffer_for(limits(4 * MIB, 8 * MIB)), Some(8 * MIB));
        // Linux's: tuning reaches 6 or 32 MiB, a fixed buffer 2 x 208 KiB.
        assert_eq!(receive_buffer_for(limits(6 * MIB, 2 * 212_992)), None);
        assert_eq!(receive_buffer_for(limits(32 * MIB, 2 * 212_992)), None);
        // A host that lets a socket fix more gives it the target, no more,
        // and never less than its own tuning would.
        assert_eq!(
            receive_buffer_for(limits(4 * MIB, 64 * MIB)),
            Some(32 * MIB)
        );
        assert_eq!(receive_buffer_for(limits(64 * MIB, 128 * MIB)), None);
        assert_eq!(receive_buffer_for(limits(32 * MIB, 32 * MIB)), None);
    }

    #[tokio::test]
    async fn a_dialed_tcp_socket_takes_the_receive_buffer_before_it_connects() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let egress = EgressRuntime::new(NativeCoreEgressConfig::default());
        let (stream, _) = egress
            .connect_tcp_endpoint(
                listener.local_addr().unwrap(),
                std::time::Duration::from_secs(5),
            )
            .await
            .unwrap();
        let socket = socket2::SockRef::from(&stream);
        if let Some(send) = tcp_send_buffer() {
            assert!(socket.send_buffer_size().unwrap() >= send as usize);
        }
        let Some(fixed) = tcp_receive_buffer() else {
            // The host tunes the buffer itself.
            return;
        };
        assert!(socket.recv_buffer_size().unwrap() >= fixed as usize);
        // The SYN offered the scale the fixed size needs, not the one for
        // the 4 MiB macOS tunes to (6): 65535 << 7 covers 8 MiB.
        #[cfg(target_os = "macos")]
        {
            use std::os::fd::AsRawFd;
            let mut info: libc::tcp_connection_info = unsafe { std::mem::zeroed() };
            let mut size = std::mem::size_of_val(&info) as libc::socklen_t;
            assert_eq!(
                unsafe {
                    libc::getsockopt(
                        stream.as_raw_fd(),
                        libc::IPPROTO_TCP,
                        libc::TCP_CONNECTION_INFO,
                        std::ptr::from_mut(&mut info).cast(),
                        &mut size,
                    )
                },
                0
            );
            assert!(
                (usize::from(u16::MAX) + 1) << info.tcpi_rcv_wscale >= fixed as usize,
                "window scale {} for a {fixed}-byte buffer",
                info.tcpi_rcv_wscale
            );
        }
    }

    #[test]
    fn a_refused_buffer_size_is_halved_and_a_larger_one_kept() {
        let size = std::cell::Cell::new(64 * 1024);
        let tried = std::cell::RefCell::new(Vec::new());
        let set = |requested: usize| {
            tried.borrow_mut().push(requested);
            if requested > 2 * 1024 * 1024 {
                return Err(std::io::Error::from(std::io::ErrorKind::OutOfMemory));
            }
            size.set(requested);
            Ok(())
        };
        let accepted = AtomicUsize::new(0);
        assert!(!grow_socket_buffer(&accepted, || Ok(size.get()), set));
        assert_eq!(size.get(), 2 * 1024 * 1024);
        assert_eq!(*tried.borrow(), [8 << 20, 4 << 20, 2 << 20]);

        tried.borrow_mut().clear();
        size.set(64 * 1024);
        assert!(grow_socket_buffer(&accepted, || panic!("not read"), set));
        assert_eq!(
            *tried.borrow(),
            [2 << 20],
            "the next socket asks for what was taken"
        );

        tried.borrow_mut().clear();
        size.set(16 * 1024 * 1024);
        assert!(!grow_socket_buffer(
            &AtomicUsize::new(0),
            || Ok(size.get()),
            set
        ));
        assert!(tried.borrow().is_empty(), "a larger buffer is never shrunk");

        tried.borrow_mut().clear();
        size.set(64 * 1024);
        let accepted = AtomicUsize::new(0);
        grow_socket_buffer(
            &accepted,
            || Ok(size.get()),
            |requested| {
                tried.borrow_mut().push(requested);
                Err(std::io::Error::from(std::io::ErrorKind::OutOfMemory))
            },
        );
        assert_eq!(size.get(), 64 * 1024, "the default stays when nothing fits");
        assert_eq!(*tried.borrow(), [8 << 20, 4 << 20, 2 << 20, 1 << 20]);
        assert_eq!(accepted.load(Ordering::Relaxed), 0);
    }

    /// A guard whose TUN layer is switched by the test.
    #[derive(Debug, Default)]
    struct SwitchedTunGuard(std::sync::Mutex<Option<Arc<CaptureEgressOverlay>>>);

    impl EgressSocketGuard for SwitchedTunGuard {
        fn protect_socket(
            &self,
            _: EgressSocketDescriptor,
            _: EgressSocketContext,
        ) -> Result<EgressBinding, String> {
            Ok(EgressBinding::unbound())
        }

        fn capture_overlay(&self) -> Option<Arc<CaptureEgressOverlay>> {
            self.0.lock().unwrap().clone()
        }
    }

    #[test]
    fn tun_overlay_replaces_resolvers_and_can_only_narrow_ipv6() {
        let configured: SocketAddr = "203.0.113.53:53".parse().unwrap();
        let physical: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let guard = Arc::new(SwitchedTunGuard::default());
        for (profile_ipv6, tun_ipv6, expected) in [
            (false, false, false),
            (false, true, false),
            (true, false, false),
            (true, true, true),
        ] {
            let egress = EgressRuntime::with_socket_guard(
                NativeCoreEgressConfig {
                    dns_servers: vec![configured],
                    ipv6_enabled: profile_ipv6,
                    refuse_private_destinations: false,
                },
                Some(guard.clone()),
            );
            *guard.0.lock().unwrap() = None;
            assert_eq!(egress.dns_servers(), vec![configured]);
            assert_eq!(egress.ipv6_enabled(), profile_ipv6);

            *guard.0.lock().unwrap() = Some(Arc::new(CaptureEgressOverlay {
                dns_servers: vec![physical],
                ipv6_enabled: tun_ipv6,
                uncaptured_hosts: Vec::new(),
            }));
            assert_eq!(egress.dns_servers(), vec![physical]);
            assert_eq!(egress.ipv6_enabled(), expected);
        }
    }

    #[derive(Debug, Default)]
    struct RecordingSocketGuard {
        seen: std::sync::Mutex<Vec<(EgressSocketDescriptor, EgressSocketContext)>>,
        refuse: bool,
        binding: EgressBinding,
    }

    impl RecordingSocketGuard {
        fn refusing() -> Self {
            Self {
                refuse: true,
                ..Self::default()
            }
        }

        fn binding_to(interface_index: u32) -> Self {
            Self {
                binding: EgressBinding::bound(interface_index),
                ..Self::default()
            }
        }

        fn seen(&self) -> Vec<(EgressSocketDescriptor, EgressSocketContext)> {
            self.seen.lock().expect("guard log").clone()
        }
    }

    impl EgressSocketGuard for RecordingSocketGuard {
        fn protect_socket(
            &self,
            descriptor: EgressSocketDescriptor,
            context: EgressSocketContext,
        ) -> Result<EgressBinding, String> {
            if self.refuse {
                return Err("guard refused for test".into());
            }
            self.seen
                .lock()
                .expect("guard log")
                .push((descriptor, context));
            Ok(self.binding)
        }
    }

    #[tokio::test]
    async fn a_guarded_dial_records_the_egress_interface_binding() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind listener");
        let listener_addr = listener.local_addr().expect("listener addr");
        let accept = tokio::spawn(async move { listener.accept().await.map(|_| ()) });
        let guard = Arc::new(RecordingSocketGuard::binding_to(42));
        let egress = EgressRuntime::with_socket_guard(
            NativeCoreEgressConfig::default(),
            Some(Arc::clone(&guard) as Arc<dyn EgressSocketGuard>),
        )
        .with_binding_recorder();

        let _stream = egress
            .connect_tcp_host("127.0.0.1", listener_addr.port(), "recorder target")
            .await
            .expect("guarded dial succeeds");

        // The dial funnel reads this back and stamps the session with the
        // interface the guard bound and the address the socket got.
        assert_eq!(
            egress.recorded_binding(),
            EgressBinding {
                interface_index: Some(42),
                local_address: Some(Ipv4Addr::LOCALHOST.into()),
            }
        );
        accept.await.expect("accept join").expect("accept ok");
    }

    #[tokio::test]
    async fn socket_guard_sees_tcp_egress_descriptor_and_remote_before_connect() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind listener");
        let listener_addr = listener.local_addr().expect("listener addr");
        let accept = tokio::spawn(async move { listener.accept().await.map(|_| ()) });
        let guard = Arc::new(RecordingSocketGuard::default());
        let egress = EgressRuntime::with_socket_guard(
            NativeCoreEgressConfig::default(),
            Some(Arc::clone(&guard) as Arc<dyn EgressSocketGuard>),
        );

        let _stream = egress
            .connect_tcp_host("127.0.0.1", listener_addr.port(), "guarded target")
            .await
            .expect("guarded connect succeeds");

        let seen = guard.seen();
        assert_eq!(seen.len(), 1, "one dial, one guarded descriptor");
        assert_eq!(
            seen[0].1,
            EgressSocketContext {
                family: EgressAddressFamily::Ipv4,
                remote: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            },
            "the guard must see the dial's remote and family"
        );
        accept.await.expect("accept task").expect("accept");
    }

    #[tokio::test]
    async fn egress_tcp_streams_disable_nagle_and_keep_alive() {
        // Nagle on an egress socket delays the small, latency-sensitive control
        // frames the relay carries (e.g. an HTTP/2 WINDOW_UPDATE), which stalls
        // uploads; every egress dial must disable it, and keep the connection
        // alive through NATs while it idles.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind listener");
        let listener_addr = listener.local_addr().expect("listener addr");
        let accept = tokio::spawn(async move { listener.accept().await.map(|_| ()) });
        let egress = EgressRuntime::new(NativeCoreEgressConfig::default());

        let stream = egress
            .connect_tcp_host("127.0.0.1", listener_addr.port(), "nodelay target")
            .await
            .expect("connect succeeds");

        assert!(
            stream.nodelay().expect("read TCP_NODELAY"),
            "egress TCP stream must disable Nagle (TCP_NODELAY)"
        );
        assert!(
            socket2::SockRef::from(&stream)
                .keepalive()
                .expect("read SO_KEEPALIVE"),
            "egress TCP stream must keep itself alive (SO_KEEPALIVE)"
        );
        accept.await.expect("accept task").expect("accept");
    }

    /// The watch a carrier's connection is put under is the socket's, set
    /// the way each OS takes it.
    #[tokio::test]
    async fn a_carrier_connection_is_watched_by_its_socket() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind listener");
        let stream = TcpStream::connect(listener.local_addr().expect("listener addr"))
            .await
            .expect("connect");
        watch_carrier(&stream);

        let socket = socket2::SockRef::from(&stream);
        assert!(socket.keepalive().expect("read SO_KEEPALIVE"));
        assert_eq!(
            socket
                .tcp_keepalive_retries()
                .expect("read the probe count"),
            CARRIER_PROBES
        );
        #[cfg(unix)]
        {
            assert_eq!(
                socket.tcp_keepalive_time().expect("read the idle time"),
                CARRIER_PROBE_AFTER
            );
            assert_eq!(
                socket.tcp_keepalive_interval().expect("read the interval"),
                CARRIER_PROBE_EVERY
            );
        }
        #[cfg(target_os = "linux")]
        assert_eq!(
            socket.tcp_user_timeout().expect("read TCP_USER_TIMEOUT"),
            Some(Duration::from_secs(40))
        );
    }

    #[tokio::test]
    async fn socket_guard_sees_udp_egress_descriptor() {
        let target = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind udp target");
        let target_addr = target.local_addr().expect("target addr");
        let guard = Arc::new(RecordingSocketGuard::default());
        let egress = EgressRuntime::with_socket_guard(
            NativeCoreEgressConfig::default(),
            Some(Arc::clone(&guard) as Arc<dyn EgressSocketGuard>),
        );

        let _socket = egress
            .connect_udp_host("127.0.0.1", target_addr.port(), "guarded UDP socket")
            .await
            .expect("guarded UDP connect succeeds");

        assert_eq!(guard.seen().len(), 1);
    }

    #[tokio::test]
    async fn refusing_socket_guard_fails_the_dial() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind listener");
        let listener_addr = listener.local_addr().expect("listener addr");
        let egress = EgressRuntime::with_socket_guard(
            NativeCoreEgressConfig::default(),
            Some(Arc::new(RecordingSocketGuard::refusing()) as Arc<dyn EgressSocketGuard>),
        );

        let error = egress
            .connect_tcp_host("127.0.0.1", listener_addr.port(), "guarded target")
            .await
            .expect_err("refused guard must fail the dial");

        assert_eq!(error.kind, DialFailureKind::Local, "{error}");
        assert!(
            error.message.contains("egress socket guard refused"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn forbidden_direct_destination_covers_loopback_private_and_v6_bypass() {
        for forbidden in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "::1",
            "::",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
        ] {
            assert!(
                is_forbidden_direct_destination(forbidden.parse().expect("ip")),
                "{forbidden} should be forbidden"
            );
        }
        for allowed in ["8.8.8.8", "1.1.1.1", "9.9.9.9", "2606:4700::1111"] {
            assert!(
                !is_forbidden_direct_destination(allowed.parse().expect("ip")),
                "{allowed} should be allowed"
            );
        }
    }

    #[tokio::test]
    async fn safety_floor_refuses_direct_tcp_dial_to_loopback() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind listener");
        let listener_addr = listener.local_addr().expect("listener addr");
        let egress = EgressRuntime::new(NativeCoreEgressConfig {
            refuse_private_destinations: true,
            ..NativeCoreEgressConfig::default()
        });

        let error = egress
            .connect_target_tcp(&ConnectTarget {
                host: "127.0.0.1".into(),
                port: listener_addr.port(),
            })
            .await
            .expect_err("safety floor must refuse the loopback dial");

        assert_eq!(error.kind, DialFailureKind::Local, "{error}");
        assert!(
            error.message.contains("open-proxy safety floor"),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn safety_floor_off_allows_the_same_direct_dial() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind listener");
        let listener_addr = listener.local_addr().expect("listener addr");
        let accept = tokio::spawn(async move { listener.accept().await.map(|_| ()) });
        // Default config leaves the floor off, so a client reaches loopback.
        let egress = EgressRuntime::new(NativeCoreEgressConfig::default());

        let _stream = egress
            .connect_target_tcp(&ConnectTarget {
                host: "127.0.0.1".into(),
                port: listener_addr.port(),
            })
            .await
            .expect("client dial to loopback succeeds with the floor off");

        accept.await.expect("accept task").expect("accept");
    }

    #[tokio::test]
    async fn safety_floor_refuses_direct_udp_dial_to_loopback() {
        let target = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind udp target");
        let target_addr = target.local_addr().expect("target addr");
        let egress = EgressRuntime::new(NativeCoreEgressConfig {
            refuse_private_destinations: true,
            ..NativeCoreEgressConfig::default()
        });

        let error = egress
            .connect_udp_host("127.0.0.1", target_addr.port(), "guarded UDP socket")
            .await
            .expect_err("safety floor must refuse the loopback UDP dial");

        assert_eq!(error.kind, DialFailureKind::Local, "{error}");
        assert!(
            error.message.contains("open-proxy safety floor"),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn udp_numeric_ipv6_scope_is_preserved_without_dns_resolution() {
        let egress = EgressRuntime::new(NativeCoreEgressConfig {
            ipv6_enabled: true,
            dns_servers: vec!["127.0.0.1:1".parse().unwrap()],
            ..Default::default()
        });
        let remote = egress
            .udp_remote_addr_for_host("fe80::1234%7", 4242)
            .await
            .unwrap();
        assert_eq!(remote, "[fe80::1234%7]:4242".parse::<SocketAddr>().unwrap());
        assert_eq!(authority("fe80::1234%7", 4242), "[fe80::1234%7]:4242");
    }

    #[tokio::test]
    async fn a_udp_socket_for_one_remote_is_of_the_remotes_family() {
        for ipv6_enabled in [false, true] {
            let egress = EgressRuntime::new(NativeCoreEgressConfig {
                ipv6_enabled,
                ..Default::default()
            });
            let socket = egress
                .bind_udp_for_remote("2001:db8::1".parse().unwrap(), "test UDP socket")
                .await
                .expect("IPv6 target binds an IPv6 socket");
            assert!(socket.local_addr().unwrap().is_ipv6());
            let socket = egress
                .bind_udp_for_remote("203.0.113.8".parse().unwrap(), "test UDP socket")
                .await
                .unwrap();
            assert!(socket.local_addr().unwrap().is_ipv4());
        }
    }

    #[tokio::test]
    async fn configured_dns_server_resolves_without_system_lookup() {
        let dns_server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind DNS server");
        let dns_server_addr = dns_server.local_addr().expect("DNS server addr");
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let mut query = [0_u8; 512];
                let (len, peer) = dns_server.recv_from(&mut query).await.expect("DNS query");
                let response = dns_a_response(&query[..len], Ipv4Addr::new(127, 0, 0, 42));
                dns_server
                    .send_to(&response, peer)
                    .await
                    .expect("send DNS response");
            }
        });

        let egress = EgressRuntime::new(NativeCoreEgressConfig {
            dns_servers: vec![dns_server_addr],
            ipv6_enabled: true,
            ..NativeCoreEgressConfig::default()
        });
        let addresses = egress
            .lookup_host("example.com", 443)
            .await
            .expect("configured DNS resolves");
        server.await.expect("DNS server task");

        assert!(addresses.contains(&SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 42)),
            443
        )));
    }

    #[tokio::test]
    async fn connect_udp_host_resolves_hostname_via_configured_dns() {
        let dns_server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind DNS server");
        let dns_server_addr = dns_server.local_addr().expect("DNS server addr");
        let dns_task = tokio::spawn(async move {
            for _ in 0..2 {
                let mut query = [0_u8; 512];
                let (len, peer) = dns_server.recv_from(&mut query).await.expect("DNS query");
                let response = dns_a_response(&query[..len], Ipv4Addr::LOCALHOST);
                dns_server
                    .send_to(&response, peer)
                    .await
                    .expect("send DNS response");
            }
        });
        let echo_server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind UDP echo server");
        let echo_addr = echo_server.local_addr().expect("echo addr");
        let echo_task = tokio::spawn(async move {
            let mut datagram = [0_u8; 64];
            let (len, peer) = echo_server
                .recv_from(&mut datagram)
                .await
                .expect("echo request");
            echo_server
                .send_to(&datagram[..len], peer)
                .await
                .expect("echo response");
        });

        let egress = EgressRuntime::new(NativeCoreEgressConfig {
            dns_servers: vec![dns_server_addr],
            ipv6_enabled: true,
            ..NativeCoreEgressConfig::default()
        });
        let socket = egress
            .connect_udp_host("udp-relay.example.com", echo_addr.port(), "test UDP relay")
            .await
            .expect("hostname UDP target connects via configured DNS");
        socket.send(b"via-egress-dns").await.expect("send datagram");
        let mut response = [0_u8; 64];
        let received = socket.recv(&mut response).await.expect("recv echo");

        assert_eq!(&response[..received], b"via-egress-dns");
        dns_task.await.expect("DNS server task");
        echo_task.await.expect("echo server task");
    }

    #[tokio::test]
    async fn tcp_connect_resolves_hostname_via_configured_dns() {
        let dns_server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind DNS server");
        let dns_server_addr = dns_server.local_addr().expect("DNS server addr");
        let dns_task = tokio::spawn(async move {
            for _ in 0..2 {
                let mut query = [0_u8; 512];
                let (len, peer) = dns_server.recv_from(&mut query).await.expect("DNS query");
                let response = dns_a_response(&query[..len], Ipv4Addr::LOCALHOST);
                dns_server
                    .send_to(&response, peer)
                    .await
                    .expect("send DNS response");
            }
        });
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind listener");
        let listener_addr = listener.local_addr().expect("listener addr");
        let accept = tokio::spawn(async move {
            let (_stream, peer_addr) = listener.accept().await.expect("accept");
            peer_addr.ip()
        });

        let egress = EgressRuntime::new(NativeCoreEgressConfig {
            dns_servers: vec![dns_server_addr],
            ipv6_enabled: true,
            ..NativeCoreEgressConfig::default()
        });
        let _stream = egress
            .connect_tcp_host("tcp-upstream.example.com", listener_addr.port(), "upstream")
            .await
            .expect("hostname TCP target connects via configured DNS");

        assert_eq!(
            accept.await.expect("accept task"),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        dns_task.await.expect("DNS server task");
    }

    #[tokio::test]
    async fn named_ipv6_scope_is_rejected_before_dns() {
        let egress = EgressRuntime::new(NativeCoreEgressConfig {
            dns_servers: vec!["127.0.0.1:1".parse().unwrap()],
            ..Default::default()
        });
        let error = egress
            .lookup_host("fe80::1%test-interface", 443)
            .await
            .unwrap_err();
        assert!(
            error.contains("interface scope must be normalized"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn lookup_host_returns_ipv6_literal_regardless_of_dns_ipv6_policy() {
        for ipv6_enabled in [false, true] {
            let egress = EgressRuntime::new(NativeCoreEgressConfig {
                ipv6_enabled,
                dns_servers: vec!["127.0.0.1:1".parse().unwrap()],
                ..Default::default()
            });
            let addresses = egress
                .lookup_host("2001:db8::1", 443)
                .await
                .expect("IPv6 literal resolves to itself without DNS");
            assert_eq!(addresses, vec!["[2001:db8::1]:443".parse().unwrap()]);
        }
    }

    #[tokio::test]
    async fn tcp_connect_dials_ipv6_literal_regardless_of_dns_ipv6_policy() {
        for ipv6_enabled in [false, true] {
            let listener = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap();
            let listener_addr = listener.local_addr().unwrap();
            let egress = EgressRuntime::new(NativeCoreEgressConfig {
                ipv6_enabled,
                ..Default::default()
            });
            let stream = egress
                .connect_tcp_host("::1", listener_addr.port(), "test target")
                .await
                .expect("numeric IPv6 remains dialable");
            let (_, peer) = listener.accept().await.unwrap();
            assert_eq!(peer, stream.local_addr().unwrap());
        }
    }

    #[tokio::test]
    async fn configured_dns_skips_aaaa_query_when_ipv6_disabled() {
        let dns_server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind DNS server");
        let dns_server_addr = dns_server.local_addr().expect("DNS server addr");
        let server = tokio::spawn(async move {
            let mut seen_qtypes = Vec::new();
            loop {
                let mut query = [0_u8; 512];
                let received =
                    timeout(Duration::from_millis(300), dns_server.recv_from(&mut query)).await;
                let Ok(Ok((len, peer))) = received else {
                    return seen_qtypes;
                };
                let decoded = crate::dns::wire::decode(&query[..len]).expect("valid DNS query");
                seen_qtypes.push(u16::from(decoded.queries[0].query_type()));
                let response = dns_a_response(&query[..len], Ipv4Addr::new(127, 0, 0, 42));
                dns_server
                    .send_to(&response, peer)
                    .await
                    .expect("send DNS response");
            }
        });

        let core = crate::NativeCoreDevice::compile_with_egress(
            &crate::RuntimeProfile::new("test"),
            NativeCoreEgressConfig {
                dns_servers: vec![dns_server_addr],
                ..NativeCoreEgressConfig::default()
            },
        );
        let pinned = core.pinned_runtime();
        let egress = pinned.egress();
        let addresses = egress
            .lookup_host("example.com", 443)
            .await
            .expect("configured DNS resolves");

        assert_eq!(server.await.expect("DNS server task"), vec![DNS_TYPE_A]);
        assert_eq!(
            addresses,
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 42)),
                443
            )]
        );
    }

    #[tokio::test]
    async fn configured_dns_lookups_are_cached_across_dials() {
        let dns_server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind stub DNS server");
        let dns_server_addr = dns_server.local_addr().expect("stub DNS addr");
        let queries_served = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&queries_served);
        tokio::spawn(async move {
            let mut query = [0_u8; 512];
            loop {
                let Ok((len, peer)) = dns_server.recv_from(&mut query).await else {
                    return;
                };
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let response = dns_a_response(&query[..len], Ipv4Addr::new(10, 1, 2, 3));
                let _ = dns_server.send_to(&response, peer).await;
            }
        });

        let core = crate::NativeCoreDevice::compile_with_egress(
            &crate::RuntimeProfile::new("test"),
            NativeCoreEgressConfig {
                dns_servers: vec![dns_server_addr],
                ..NativeCoreEgressConfig::default()
            },
        );
        let pinned = core.pinned_runtime();
        let egress = pinned.egress();

        let first = egress
            .lookup_host("node.example.com", 443)
            .await
            .expect("first lookup resolves");
        // Different port on the second dial: the cache stores addresses, not
        // host:port pairs.
        let second = egress
            .lookup_host("node.example.com", 8443)
            .await
            .expect("second lookup resolves");

        assert_eq!(
            first,
            vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)), 443)]
        );
        assert_eq!(
            second,
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
                8443
            )]
        );
        assert_eq!(
            queries_served.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the second dial must be served from the cache, not the resolver"
        );
    }

    fn dns_a_response(query: &[u8], ip: Ipv4Addr) -> Vec<u8> {
        use hickory_proto::op::ResponseCode;
        use hickory_proto::rr::{rdata::A, RData, Record, RecordType};

        let request = crate::dns::wire::decode(query).expect("valid DNS query");
        let mut reply = crate::dns::wire::response(&request, ResponseCode::NoError);
        let question = request.queries.first().expect("DNS question");
        if question.query_type() == RecordType::A {
            reply.add_answer(Record::from_rdata(
                question.name().clone(),
                60,
                RData::A(A(ip)),
            ));
        }
        crate::dns::wire::encode(&reply).expect("encode DNS response")
    }

    #[tokio::test]
    async fn active_link_transition_holds_foreground_dials_until_uplink_settles() {
        #[derive(Debug)]
        struct SettlingGuard {
            down: AtomicBool,
            transitioning: AtomicBool,
            feed: tokio::sync::watch::Sender<EgressNetwork>,
        }

        impl EgressSocketGuard for SettlingGuard {
            fn protect_socket(
                &self,
                _: EgressSocketDescriptor,
                _: EgressSocketContext,
            ) -> Result<EgressBinding, String> {
                if self.down.load(Ordering::Acquire) {
                    Err("no physical route yet".into())
                } else {
                    Ok(EgressBinding::bound(11))
                }
            }

            fn network(&self) -> Option<tokio::sync::watch::Receiver<EgressNetwork>> {
                Some(self.feed.subscribe())
            }

            fn uplink_wait_budget(&self, _: EgressAddressFamily) -> Option<Duration> {
                self.transitioning
                    .load(Ordering::Acquire)
                    .then_some(Duration::from_secs(2))
            }
        }

        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind test listener");
        let peer = listener.local_addr().expect("listener addr");
        let accept = tokio::spawn(async move { listener.accept().await.expect("accept") });

        let (tx, _rx) = tokio::sync::watch::channel(EgressNetwork::default());
        let guard = Arc::new(SettlingGuard {
            down: AtomicBool::new(true),
            transitioning: AtomicBool::new(true),
            feed: tx.clone(),
        });
        let egress = EgressRuntime::with_socket_guard(
            NativeCoreEgressConfig::default(),
            Some(guard.clone()),
        );

        // Timed probes never inflate latency by waiting on DHCP settle.
        let clock = LookupClock::default();
        let probe_err = egress
            .with_lookup_clock(&clock)
            .connect_tcp_endpoint(peer, Duration::from_secs(1))
            .await;
        assert!(probe_err.is_err());

        // Foreground dial during active transition waits for the uplink and succeeds.
        let guard_up = Arc::clone(&guard);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            guard_up.down.store(false, Ordering::Release);
            tx.send_replace(EgressNetwork {
                ipv4_uplink: Some(11),
                ipv6_uplink: None,
                addresses: vec![(11, IpAddr::V4(Ipv4Addr::new(192, 168, 3, 25)))],
                link_generations: vec![((11, false), 2)],
            });
        });
        let (_, binding) = egress
            .connect_tcp_endpoint(peer, Duration::from_secs(2))
            .await
            .expect("foreground dial waits for uplink and succeeds");
        assert_eq!(binding.interface_index, Some(11));
        let _ = accept.await.expect("accepted");

        // Outside transition (steady-state offline), dials fail immediately.
        guard.down.store(true, Ordering::Release);
        guard.transitioning.store(false, Ordering::Release);
        let started = tokio::time::Instant::now();
        assert!(egress
            .connect_tcp_endpoint(peer, Duration::from_secs(2))
            .await
            .is_err());
        assert!(started.elapsed() < Duration::from_millis(100));
    }

    #[tokio::test]
    async fn a_transition_that_outlasts_its_budget_is_still_waited_for() {
        /// A platform whose transition goes on: it gives a short budget
        /// each time it is asked, `budgets` times.
        #[derive(Debug)]
        struct ExtendingGuard {
            down: AtomicBool,
            budgets: AtomicUsize,
            feed: tokio::sync::watch::Sender<EgressNetwork>,
        }

        impl EgressSocketGuard for ExtendingGuard {
            fn protect_socket(
                &self,
                _: EgressSocketDescriptor,
                _: EgressSocketContext,
            ) -> Result<EgressBinding, String> {
                if self.down.load(Ordering::Acquire) {
                    Err("no physical route yet".into())
                } else {
                    Ok(EgressBinding::bound(11))
                }
            }

            fn network(&self) -> Option<tokio::sync::watch::Receiver<EgressNetwork>> {
                Some(self.feed.subscribe())
            }

            fn uplink_wait_budget(&self, _: EgressAddressFamily) -> Option<Duration> {
                self.budgets
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |left| {
                        left.checked_sub(1)
                    })
                    .ok()
                    .map(|_| Duration::from_millis(40))
            }
        }

        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind test listener");
        let peer = listener.local_addr().expect("listener addr");
        let accept = tokio::spawn(async move { listener.accept().await.expect("accept") });
        let (feed, _keep) = tokio::sync::watch::channel(EgressNetwork::default());
        let guard = Arc::new(ExtendingGuard {
            down: AtomicBool::new(true),
            budgets: AtomicUsize::new(5),
            feed: feed.clone(),
        });
        let egress = EgressRuntime::with_socket_guard(
            NativeCoreEgressConfig::default(),
            Some(guard.clone()),
        );

        // The uplink settles inside the third budget.
        let settling = Arc::clone(&guard);
        let settled = feed.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            settling.down.store(false, Ordering::Release);
            settled.send_replace(EgressNetwork {
                ipv4_uplink: Some(11),
                ..EgressNetwork::default()
            });
        });
        let (_, binding) = egress
            .connect_tcp_endpoint(peer, Duration::from_secs(2))
            .await
            .expect("the dial waits through the budgets the transition takes");
        assert_eq!(binding.interface_index, Some(11));
        let _ = accept.await.expect("accepted");

        // A transition that ends without the uplink ends the dial with it,
        // not at the dial's own limit.
        guard.down.store(true, Ordering::Release);
        guard.budgets.store(2, Ordering::Release);
        feed.send_replace(EgressNetwork::default());
        let started = tokio::time::Instant::now();
        assert!(egress
            .connect_tcp_endpoint(peer, Duration::from_secs(2))
            .await
            .is_err());
        let waited = started.elapsed();
        assert!(
            (Duration::from_millis(70)..Duration::from_millis(500)).contains(&waited),
            "{waited:?}"
        );
    }
}
