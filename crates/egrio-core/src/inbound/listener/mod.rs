//! The listener session a host starts: one generation's TCP and DNS sockets,
//! the inbound composed behind them, and the control surface over their
//! state. Inbound composition, the accept loop, the DNS listener, the local
//! listener's binding and the generation state each have a submodule.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch, Semaphore};
use tokio::task::JoinSet;

use crate::device::{CoreStartInputs, NativeCoreDevice, PreparedCoreProfile};
use crate::egress::{EgressSocketGuard, NativeCoreEgressConfig};
use crate::profile::RuntimeProfile;
use crate::protocols::shadowsocks::udp::serve_shadowsocks_udp_with_capacity;
use crate::status::{now_unix, NativeCoreState, NativeCoreStatus};

pub(crate) mod accept;
mod compose;

// The Hysteria2 acceptor serves its own QUIC endpoint, so its streams never
// pass the accept loop and it arms this budget itself.
#[cfg(all(feature = "server", not(test)))]
pub(crate) use accept::INBOUND_HANDSHAKE_TIMEOUT;
mod binding;
mod dns;
pub(crate) mod state;
#[cfg(test)]
mod tests;

/// How far above an unusable port the listener looks for a free one before
/// the system picks any: near enough to recognise, and the same port again
/// at the next start while the cause lasts.
const LISTENER_FALLBACK_SPAN: u16 = 64;

/// Held by the tests that have a taken port stood in for and by those that
/// free a port to ask for it: a stand-in is the next free port above the
/// taken one, which is where a port just freed lies.
#[cfg(test)]
pub(crate) static PORT_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Binds the mixed listener. A port that is taken or reserved fails the
/// start unless `port_fallback` lets the next free port above it, or else
/// one the system picks, stand in; the second value then says which address
/// was asked for and why it was refused.
async fn bind_listener(
    requested: SocketAddr,
    port_fallback: bool,
) -> Result<(TcpListener, Option<crate::ListenerFallback>), String> {
    let error = match TcpListener::bind(requested).await {
        Ok(listener) => return Ok((listener, None)),
        Err(error) => error,
    };
    let Some(cause) = port_unavailable(&error) else {
        return Err(bind_failure(requested, &error));
    };
    if !port_fallback || requested.port() == 0 {
        return Err(bind_failure(requested, &error));
    }
    let candidates = (1..=LISTENER_FALLBACK_SPAN)
        .filter_map(|offset| requested.port().checked_add(offset))
        .chain(std::iter::once(0));
    for port in candidates {
        let mut candidate = requested;
        candidate.set_port(port);
        if let Ok(listener) = TcpListener::bind(candidate).await {
            let fallback = crate::ListenerFallback {
                requested: requested.to_string(),
                cause,
                detail: error.to_string(),
            };
            return Ok((listener, Some(fallback)));
        }
    }
    Err(bind_failure(requested, &error))
}

/// Whether a bind error means the port itself is unusable. Windows answers
/// WSAEACCES (Rust's `PermissionDenied`) for a port another program holds
/// exclusively and for ports in its excluded ranges, which Hyper-V and WSL
/// reserve in blocks (`netsh interface ipv4 show excludedportrange`); other
/// systems answer it for privileged ports.
fn port_unavailable(error: &std::io::Error) -> Option<crate::PortUnavailable> {
    match error.kind() {
        std::io::ErrorKind::AddrInUse => Some(crate::PortUnavailable::InUse),
        std::io::ErrorKind::PermissionDenied => Some(crate::PortUnavailable::Reserved),
        _ => None,
    }
}

/// A listener that cannot bind, said so that a user can act on it: which
/// address, the likely cause, and that another port is the way out.
fn bind_failure(addr: SocketAddr, error: &std::io::Error) -> String {
    let cause = match port_unavailable(error) {
        Some(crate::PortUnavailable::InUse) => "another program already uses this port",
        Some(crate::PortUnavailable::Reserved) => {
            "the system reserves this port or another program holds it exclusively"
        }
        None => return format!("cannot listen on {addr}: {error}"),
    };
    format!("cannot listen on {addr}: {cause}; choose another port ({error})")
}

use accept::{run_listener, ListenerQuotas};
use binding::BindingChange;
pub use binding::ListenerBindingReport;
use compose::{
    compose_inbound_listener, ComposedInboundListener, ComposedListenerKind, InboundStrategy,
};
pub use compose::{
    AnyTlsServerOptions, CoreInbound, CoreInboundListener, Hysteria2ServerOptions,
    RealityServerConfig, ServerSecurityConfig, ServerTransportConfig, VlessInboundUser,
};
use dns::run_dns_listener;
use state::{
    finish_listener_generation, mark_failed, BoundInboundHandle, CoreSessionManagerInner,
    CoreSessionStartReservation, InboundHandles,
};

/// Live control-surface snapshot of one bound inbound listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundInboundStatus {
    pub tag: Option<String>,
    pub listen_addr: SocketAddr,
    pub fallback: Option<crate::ListenerFallback>,
    /// Failed authentication attempts on this inbound, or `None` when the
    /// inbound does not authenticate peers.
    pub auth_failures: Option<u64>,
}

/// Converts a bound local listener into an address a local client can dial.
/// Wildcard binds are not destinations; explicit interface addresses remain intact.
pub fn local_listener_address(address: SocketAddr) -> SocketAddr {
    match address.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            SocketAddr::from((Ipv4Addr::LOCALHOST, address.port()))
        }
        IpAddr::V6(ip) if ip.is_unspecified() => {
            SocketAddr::from((Ipv6Addr::LOCALHOST, address.port()))
        }
        _ => address,
    }
}

#[derive(Debug)]
pub struct CoreSessionManager {
    inner: Arc<Mutex<CoreSessionManagerInner>>,
}

#[derive(Debug, Clone)]
pub struct CoreSessionStartConfig {
    pub profile: RuntimeProfile,
    pub egress: NativeCoreEgressConfig,
    /// Inbound listeners to bind and serve in this generation. Every listener
    /// shares the compiled `NativeCoreDevice`, DNS service, routing table, and
    /// session ledger.
    pub inbounds: Vec<CoreInboundListener>,
    pub dns_listen_addr: Option<SocketAddr>,
    /// Optional physical egress socket guard compiled into the device. A
    /// listener whose host also runs a capture session must bind its upstream
    /// dials to the physical uplink, or the capture routes steer the relay's
    /// own dials back into the tunnel.
    pub socket_guard: Option<Arc<dyn EgressSocketGuard>>,
    /// Capacity and concurrency budgets for the compiled Core and its bound
    /// listeners.
    pub capacities: crate::CoreCapacityConfig,
}

impl Default for CoreSessionManager {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(CoreSessionManagerInner::default())),
        }
    }
}

impl CoreSessionManager {
    /// Whether the cleanup a listener change reported pending has released all old
    /// LAN tasks. The accept actor keeps ownership while callers observe it.
    pub fn listener_cleanup_complete(&self) -> bool {
        self.inner
            .lock()
            .expect("native core manager mutex")
            .binding_cleanup
            .as_ref()
            .is_none_or(tokio_util::task::TaskTracker::is_empty)
    }

    /// Moves the local mixed listener to another address: another scope on
    /// its port, or another port, which binds before the current one is
    /// released and gets a stand-in where the start's port would. Once
    /// accepted, the actor owns completion even if this caller is cancelled.
    /// A scope that cannot be bound restores the prior listener when
    /// possible; a port that cannot be had leaves it as it was.
    pub async fn rebind_listener(
        &self,
        address: SocketAddr,
    ) -> Result<ListenerBindingReport, String> {
        let sender = {
            let inner = self.inner.lock().expect("native core manager mutex");
            if inner.status.state != NativeCoreState::Running {
                return Err("the listener changes its address only while the Core runs".into());
            }
            inner.binding_changes.clone().ok_or_else(|| {
                "only the local mixed listener changes its address while it runs".to_string()
            })?
        };
        let (reply, result) = oneshot::channel();
        sender
            .try_send(BindingChange { address, reply })
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => {
                    "another listener change is under way".to_string()
                }
                mpsc::error::TrySendError::Closed(_) => "the listener stopped".into(),
            })?;
        result
            .await
            .map_err(|_| "the listener stopped before reporting the result".to_string())?
    }

    pub fn status(&self) -> NativeCoreStatus {
        self.inner
            .lock()
            .expect("native core manager mutex")
            .status
            .clone()
    }

    /// Subscribes to listener lifecycle state transitions without polling.
    pub fn subscribe_state(&self) -> watch::Receiver<NativeCoreState> {
        self.inner
            .lock()
            .expect("native core manager mutex")
            .state_tx
            .subscribe()
    }

    /// Bound primary listener endpoint of the running generation, without
    /// formatting or re-parsing text.
    pub fn listen_addr(&self) -> Option<SocketAddr> {
        self.inner
            .lock()
            .expect("native core manager mutex")
            .inbound
            .listeners
            .first()
            .map(|entry| entry.listen_addr)
    }

    /// Bound DNS listener endpoint of the running generation, without
    /// formatting or re-parsing text.
    pub fn dns_listen_addr(&self) -> Option<SocketAddr> {
        self.inner
            .lock()
            .expect("native core manager mutex")
            .inbound
            .dns_listen_addr
    }

    /// Bound addresses and authentication-failure counters of every running
    /// inbound listener, in the order they were configured. Empty when the
    /// manager is not running.
    pub fn bound_inbounds(&self) -> Vec<BoundInboundStatus> {
        self.inner
            .lock()
            .expect("native core manager mutex")
            .inbound
            .listeners
            .iter()
            .map(|entry| BoundInboundStatus {
                tag: entry.tag.clone(),
                listen_addr: entry.listen_addr,
                fallback: entry.fallback.clone(),
                auth_failures: entry
                    .auth_failures
                    .as_ref()
                    .map(|counter| counter.load(Ordering::Relaxed)),
            })
            .collect()
    }

    /// Total auth-failure count summed across all running authenticated
    /// inbounds; `None` when the session is not running or serves only
    /// unauthenticated inbounds.
    pub fn inbound_auth_failures(&self) -> Option<u64> {
        let inner = self.inner.lock().expect("native core manager mutex");
        let mut total = 0_u64;
        let mut any = false;
        for entry in &inner.inbound.listeners {
            if let Some(counter) = &entry.auth_failures {
                any = true;
                total = total.saturating_add(counter.load(Ordering::Relaxed));
            }
        }
        any.then_some(total)
    }

    /// Auth-failure count of the running inbound listener matching `tag`;
    /// `None` when no running inbound carries `tag` or that inbound does not
    /// authenticate peers.
    pub fn inbound_auth_failures_for(&self, tag: &str) -> Option<u64> {
        self.inner
            .lock()
            .expect("native core manager mutex")
            .inbound
            .listeners
            .iter()
            .find(|entry| entry.tag.as_deref() == Some(tag))
            .and_then(|entry| entry.auth_failures.as_ref())
            .map(|counter| counter.load(Ordering::Relaxed))
    }

    /// Read-only projection of the running core's live connection table (the
    /// session-registry snapshot the UI renders). Empty when the core is not
    /// running. Adds no hot-path state: it clones the device handle and reads
    /// the existing registry snapshot, exactly like `status()` reads the
    /// manager counters — the routing path is untouched.
    #[cfg(test)]
    pub(crate) fn connections_snapshot(&self) -> Vec<crate::TrafficConnectionSnapshot> {
        let device = {
            let inner = self.inner.lock().expect("native core manager mutex");
            inner.device.clone()
        };
        device
            .map(|device| device.connections_snapshot())
            .unwrap_or_default()
    }

    /// Terminal records from the running core's finished-session history
    /// ring; empty when the core is not running. The UI's connection
    /// history concatenates this with the live table.
    #[cfg(test)]
    pub(crate) fn finished_connections_snapshot(&self) -> Vec<crate::TrafficConnectionSnapshot> {
        let device = {
            let inner = self.inner.lock().expect("native core manager mutex");
            inner.device.clone()
        };
        device
            .map(|device| device.finished_connections_snapshot())
            .unwrap_or_default()
    }

    /// Full UI traffic projection of the running Core (session-registry
    /// counters + live connection table + finished-session ring), for a host
    /// that serves or merges this Core's telemetry. Falls back to the
    /// counter-only (not-ready) shape when the Core is not running. Adds no
    /// hot-path state: it clones the device handle and reads existing snapshots.
    pub fn traffic_telemetry_snapshot(&self) -> crate::TrafficTelemetrySnapshot {
        self.traffic_telemetry_since(crate::FinishedSessionCursor::default())
            .0
    }

    /// [`Self::traffic_telemetry_snapshot`] with only the terminal records
    /// newer than `after`, and the cursor to ask after next time.
    pub fn traffic_telemetry_since(
        &self,
        after: crate::FinishedSessionCursor,
    ) -> (
        crate::TrafficTelemetrySnapshot,
        crate::FinishedSessionCursor,
    ) {
        let device = {
            let inner = self.inner.lock().expect("native core manager mutex");
            inner.device.clone()
        };
        device.map_or_else(
            || {
                (
                    crate::traffic_telemetry_snapshot(&self.status()),
                    crate::FinishedSessionCursor::default(),
                )
            },
            |device| device.traffic_telemetry_since(after),
        )
    }

    /// Bytes the running Core has relayed since it started; `None` when the
    /// listener is not running. Two atomic loads: cheap enough to poll many
    /// times a second for a rate chart.
    pub fn traffic_volume(&self) -> Option<crate::TrafficVolume> {
        let device = {
            let inner = self.inner.lock().expect("native core manager mutex");
            inner.device.clone()
        };
        device.map(|device| device.traffic_volume())
    }

    /// Snapshot of cumulative volume, uptime, and recent 1-second rate buckets
    /// of the running Core; `None` when not running.
    pub fn traffic_rate_history(&self) -> Option<crate::TrafficRateHistory> {
        let device = {
            let inner = self.inner.lock().expect("native core manager mutex");
            inner.device.clone()
        };
        device.map(|device| device.traffic_rate_history())
    }

    /// Monotonic cumulative and live per-user traffic accounting across TCP
    /// relays and UDP flows. Empty when the Core is not running or when no
    /// authenticated user has opened a session.
    pub fn per_user_traffic(&self) -> Vec<crate::PerUserTraffic> {
        let device = {
            let inner = self.inner.lock().expect("native core manager mutex");
            inner.device.clone()
        };
        device
            .map(|device| device.per_user_traffic())
            .unwrap_or_default()
    }

    pub async fn start(&self, profile: RuntimeProfile) -> Result<NativeCoreStatus, String> {
        self.start_with_egress(profile, NativeCoreEgressConfig::default(), None)
            .await
    }

    pub(crate) async fn start_with_egress(
        &self,
        profile: RuntimeProfile,
        egress_config: NativeCoreEgressConfig,
        socket_guard: Option<Arc<dyn EgressSocketGuard>>,
    ) -> Result<NativeCoreStatus, String> {
        self.start_with_config(CoreSessionStartConfig {
            profile,
            egress: egress_config,
            inbounds: vec![CoreInboundListener::new(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                CoreInbound::Mixed,
            )],
            dns_listen_addr: None,
            socket_guard,
            capacities: crate::CoreCapacityConfig::default(),
        })
        .await
    }

    pub async fn start_with_config(
        &self,
        config: CoreSessionStartConfig,
    ) -> Result<NativeCoreStatus, String> {
        let capacities = config.capacities.sanitized();
        let reservation = match self.reserve_listener_start()? {
            Some(reservation) => reservation,
            None => return Ok(self.status()),
        };
        let device = NativeCoreDevice::from_start_inputs_with_capacities(
            CoreStartInputs {
                profile: config.profile,
                egress: config.egress,
                egress_socket_guard: config.socket_guard,
                capture: Default::default(),
                flow_scanner: None,
                fake_ip_mappings: None,
            },
            capacities,
        );
        self.start_listeners(
            device,
            true,
            config.inbounds,
            false,
            config.dns_listen_addr,
            capacities,
            reservation,
        )
        .await
    }

    /// Starts the listener session over an already-compiled device instead
    /// of compiling one. The Runtime serves this mixed listener and its
    /// packet data plane from one generation Core, so fake-IP allocations,
    /// reverse lookups, process attribution and the session registry are
    /// shared; the caller keeps ownership of the device, and `stop` only
    /// ends the listener session. With `port_fallback`, a requested port that
    /// is taken or reserved gives way to a free one (see [`bind_listener`]),
    /// and the status reports the switch.
    pub async fn start_on_device(
        &self,
        device: NativeCoreDevice,
        listen_addr: Option<SocketAddr>,
        dns_listen_addr: Option<SocketAddr>,
        port_fallback: bool,
    ) -> Result<NativeCoreStatus, String> {
        let reservation = match self.reserve_listener_start()? {
            Some(reservation) => reservation,
            None => return Ok(self.status()),
        };
        let addr = listen_addr.unwrap_or_else(|| SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
        self.start_listeners(
            device,
            false,
            vec![CoreInboundListener::new(addr, CoreInbound::Mixed)],
            port_fallback,
            dns_listen_addr,
            crate::CoreCapacityConfig::default(),
            reservation,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_listeners(
        &self,
        device: NativeCoreDevice,
        owns_device: bool,
        inbounds: Vec<CoreInboundListener>,
        port_fallback: bool,
        dns_listen_addr: Option<SocketAddr>,
        capacities: crate::CoreCapacityConfig,
        mut reservation: CoreSessionStartReservation,
    ) -> Result<NativeCoreStatus, String> {
        struct DeviceCloseOnDrop {
            device: Option<NativeCoreDevice>,
        }
        impl Drop for DeviceCloseOnDrop {
            fn drop(&mut self) {
                if let Some(device) = self.device.take() {
                    device.close();
                }
            }
        }

        let mut device_guard = DeviceCloseOnDrop {
            device: owns_device.then(|| device.clone()),
        };
        let capacities = capacities.sanitized();
        enum BoundListener {
            Stream {
                listener: TcpListener,
                fallback: Option<crate::ListenerFallback>,
                port_fallback: bool,
                strategy: InboundStrategy,
                shadowsocks_udp: Option<(
                    Arc<UdpSocket>,
                    Arc<crate::protocols::shadowsocks::acceptor::ShadowsocksReloadableUsers>,
                    Arc<std::sync::atomic::AtomicU64>,
                )>,
            },
            #[cfg(feature = "server")]
            Grpc {
                listener: TcpListener,
                inbound: crate::inbound::carrier::ComposedGrpcInbound,
            },
            #[cfg(feature = "server")]
            Hysteria2 {
                acceptor: Arc<crate::protocols::hysteria2::Hysteria2Acceptor>,
                endpoint: quinn::Endpoint,
            },
            #[cfg(feature = "server")]
            AnyTls {
                listener: TcpListener,
                acceptor: Arc<crate::protocols::anytls::acceptor::AnyTlsAcceptor>,
            },
        }

        let generation = reservation.generation;
        if inbounds.is_empty() {
            return Err("at least one inbound listener is required".into());
        }

        let mut seen_tags = std::collections::HashSet::new();
        let mut composed = Vec::with_capacity(inbounds.len());
        for listener in inbounds {
            if let Some(tag) = &listener.tag {
                if !seen_tags.insert(tag.clone()) {
                    return Err(format!("duplicate inbound listener tag '{tag}'"));
                }
            }
            composed.push(compose_inbound_listener(listener, capacities)?);
        }

        let rebind_supported = composed.len() == 1
            && matches!(
                &composed[0].kind,
                ComposedListenerKind::Stream {
                    strategy: InboundStrategy::Mixed,
                    ..
                }
            );

        let mut bound_listeners: Vec<(BoundInboundHandle, BoundListener)> =
            Vec::with_capacity(composed.len());
        for (
            index,
            ComposedInboundListener {
                tag,
                listen_addr: requested_addr,
                auth_failures,
                reload,
                kind,
            },
        ) in composed.into_iter().enumerate()
        {
            let allow_fallback = port_fallback && index == 0;
            match kind {
                ComposedListenerKind::Stream {
                    strategy,
                    shadowsocks_udp,
                } => {
                    let (listener, fallback) =
                        bind_listener(requested_addr, allow_fallback).await?;
                    let bound_addr = listener.local_addr().map_err(|error| {
                        format!("failed to read native core listener addr: {error}")
                    })?;
                    let shadowsocks_udp = match shadowsocks_udp {
                        Some((users, udp_auth_failures)) => {
                            let socket = UdpSocket::bind(bound_addr)
                                .await
                                .map_err(|error| bind_failure(bound_addr, &error))?;
                            crate::egress::size_udp_socket_buffers(socket2::SockRef::from(
                                &socket,
                            ))?;
                            Some((Arc::new(socket), users, udp_auth_failures))
                        }
                        None => None,
                    };
                    bound_listeners.push((
                        BoundInboundHandle {
                            tag,
                            requested_addr,
                            listen_addr: bound_addr,
                            fallback: fallback.clone(),
                            auth_failures,
                            reload,
                        },
                        BoundListener::Stream {
                            listener,
                            fallback,
                            port_fallback: allow_fallback,
                            strategy,
                            shadowsocks_udp,
                        },
                    ));
                }
                #[cfg(feature = "server")]
                ComposedListenerKind::Grpc { inbound } => {
                    let (listener, fallback) =
                        bind_listener(requested_addr, allow_fallback).await?;
                    let bound_addr = listener.local_addr().map_err(|error| {
                        format!("failed to read native core gRPC listener addr: {error}")
                    })?;
                    bound_listeners.push((
                        BoundInboundHandle {
                            tag,
                            requested_addr,
                            listen_addr: bound_addr,
                            fallback,
                            auth_failures,
                            reload,
                        },
                        BoundListener::Grpc { listener, inbound },
                    ));
                }
                #[cfg(feature = "server")]
                ComposedListenerKind::Hysteria2 { acceptor } => {
                    let endpoint = acceptor.bind(requested_addr)?;
                    let bound_addr = endpoint.local_addr().map_err(|error| {
                        format!("failed to read Hysteria2 QUIC listener addr: {error}")
                    })?;
                    bound_listeners.push((
                        BoundInboundHandle {
                            tag,
                            requested_addr,
                            listen_addr: bound_addr,
                            fallback: None,
                            auth_failures,
                            reload,
                        },
                        BoundListener::Hysteria2 { acceptor, endpoint },
                    ));
                }
                #[cfg(feature = "server")]
                ComposedListenerKind::AnyTls { acceptor } => {
                    let (listener, fallback) =
                        bind_listener(requested_addr, allow_fallback).await?;
                    let bound_addr = listener
                        .local_addr()
                        .map_err(|error| format!("failed to read AnyTLS listener addr: {error}"))?;
                    bound_listeners.push((
                        BoundInboundHandle {
                            tag,
                            requested_addr,
                            listen_addr: bound_addr,
                            fallback,
                            auth_failures,
                            reload,
                        },
                        BoundListener::AnyTls { listener, acceptor },
                    ));
                }
            }
        }

        let requested_dns_addr =
            dns_listen_addr.unwrap_or_else(|| SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
        let dns_listener = dns::DnsListener::bind(requested_dns_addr).await?;
        let dns_listen_addr = dns_listener.addr;

        let primary_listen_addr = bound_listeners[0].0.listen_addr;
        let primary_fallback = bound_listeners[0].0.fallback.clone();

        let (shutdown_tx, _) = watch::channel(false);
        let dns_shutdown_rx = shutdown_tx.subscribe();
        let (binding_tx, mut binding_rx) = if rebind_supported {
            let (tx, rx) = mpsc::channel(1);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        let mut handles = Vec::with_capacity(bound_listeners.len());
        let mut runnable = Vec::with_capacity(bound_listeners.len());
        for (handle, bound) in bound_listeners {
            handles.push(handle);
            runnable.push(bound);
        }

        {
            let mut inner = self.inner.lock().expect("native core manager mutex");
            if inner.starting_generation != Some(generation) {
                return Err("native core listener start was cancelled".into());
            }
            inner.starting_generation = None;
            inner.generation = generation;
            inner.pending_failure = None;
            inner.status = NativeCoreStatus {
                state: NativeCoreState::Running,
                listen_addr: Some(primary_listen_addr.to_string()),
                listener_fallback: primary_fallback,
                dns_listen_addr: Some(dns_listen_addr.to_string()),
                started_at_unix: Some(now_unix()),
                updated_at_unix: now_unix(),
                active_sessions: 0,
                accepted_sessions: 0,
                completed_sessions: 0,
                failed_sessions: 0,
                last_error: None,
            };
            inner.shutdown_tx = Some(shutdown_tx.clone());
            inner.binding_changes = binding_tx;
            inner.binding_cleanup = None;
            inner.device = Some(device.clone());
            inner.owns_device = owns_device;
            inner.inbound = InboundHandles {
                listeners: handles,
                requested_dns_listen_addr: Some(requested_dns_addr),
                dns_listen_addr: Some(dns_listen_addr),
            };
            inner.publish_state();
        }
        reservation.commit();
        device_guard.device = None;

        let generation_authenticated =
            Arc::new(Semaphore::new(capacities.listener_active_sessions));
        let mut generation_tasks = JoinSet::new();
        for bound in runnable {
            match bound {
                BoundListener::Stream {
                    listener,
                    fallback,
                    port_fallback: listener_port_fallback,
                    strategy,
                    shadowsocks_udp,
                } => {
                    generation_tasks.spawn(run_listener(
                        self.inner.clone(),
                        generation,
                        listener,
                        device.clone(),
                        ListenerQuotas::new(
                            capacities.listener_pre_auth,
                            Arc::clone(&generation_authenticated),
                            #[cfg(feature = "server")]
                            capacities.listener_camouflage,
                            #[cfg(feature = "server")]
                            capacities.listener_h2_connections,
                        ),
                        shutdown_tx.subscribe(),
                        strategy,
                        fallback,
                        listener_port_fallback,
                        binding_rx.take(),
                    ));
                    if let Some((socket, users, auth_failures)) = shadowsocks_udp {
                        generation_tasks.spawn(serve_shadowsocks_udp_with_capacity(
                            socket,
                            device.clone(),
                            users,
                            auth_failures,
                            capacities.shadowsocks_udp_max_sessions,
                            shutdown_tx.subscribe(),
                        ));
                    }
                }
                #[cfg(feature = "server")]
                BoundListener::Grpc { listener, inbound } => {
                    generation_tasks.spawn(crate::inbound::carrier::run_grpc_listener(
                        self.inner.clone(),
                        generation,
                        listener,
                        device.clone(),
                        ListenerQuotas::new(
                            capacities.listener_pre_auth,
                            Arc::clone(&generation_authenticated),
                            capacities.listener_camouflage,
                            capacities.listener_h2_connections,
                        ),
                        shutdown_tx.subscribe(),
                        inbound,
                    ));
                }
                #[cfg(feature = "server")]
                BoundListener::Hysteria2 { acceptor, endpoint } => {
                    let serve_device = device.clone();
                    let mut hy2_shutdown_rx = shutdown_tx.subscribe();
                    let shutdown_endpoint = endpoint.clone();
                    generation_tasks.spawn(async move {
                        let serve = acceptor.serve(endpoint, serve_device);
                        tokio::pin!(serve);
                        tokio::select! {
                            _ = &mut serve => {}
                            _ = wait_for_shutdown(&mut hy2_shutdown_rx) => {
                                shutdown_endpoint
                                    .close(quinn::VarInt::from_u32(0), b"server shutdown");
                                serve.await;
                            }
                        }
                    });
                }
                #[cfg(feature = "server")]
                BoundListener::AnyTls { listener, acceptor } => {
                    generation_tasks.spawn(
                        crate::protocols::anytls::acceptor::run_anytls_listener(
                            self.inner.clone(),
                            generation,
                            listener,
                            device.clone(),
                            ListenerQuotas::new(
                                capacities.listener_pre_auth,
                                Arc::clone(&generation_authenticated),
                                capacities.listener_camouflage,
                                capacities.listener_h2_connections,
                            ),
                            shutdown_tx.subscribe(),
                            acceptor,
                        ),
                    );
                }
            }
        }
        if owns_device {
            drop(device.spawn_health_probe_loop());
        }
        let generation_device = device.clone();
        generation_tasks.spawn(run_dns_listener(
            self.inner.clone(),
            generation,
            dns_listener,
            device,
            Arc::new(Semaphore::new(capacities.listener_active_dns_queries)),
            dns_shutdown_rx,
        ));
        tokio::spawn(finalize_listener_generation(
            self.inner.clone(),
            generation,
            generation_tasks,
            generation_device,
            owns_device,
        ));

        Ok(self.status())
    }

    /// Replaces the running listener's profile and closes its old connections.
    pub fn apply_profile(&self, profile: &RuntimeProfile) -> Result<NativeCoreStatus, String> {
        self.replace_profile(profile, None)
    }

    /// Replaces the running listener's profile and egress configuration together.
    pub fn apply_profile_and_egress(
        &self,
        profile: &RuntimeProfile,
        egress_config: NativeCoreEgressConfig,
    ) -> Result<NativeCoreStatus, String> {
        self.replace_profile(profile, Some(egress_config))
    }

    fn replace_profile(
        &self,
        profile: &RuntimeProfile,
        egress: Option<NativeCoreEgressConfig>,
    ) -> Result<NativeCoreStatus, String> {
        let device = {
            let inner = self.inner.lock().expect("native core manager mutex");
            inner
                .device
                .clone()
                .ok_or_else(|| "native core listener is not running".to_string())?
        };
        self.apply_prepared_profile(device.prepare_profile(profile, egress))
    }

    /// Commits a replacement compiled outside the listener's serving thread.
    pub fn apply_prepared_profile(
        &self,
        prepared: PreparedCoreProfile,
    ) -> Result<NativeCoreStatus, String> {
        let mut inner = self.inner.lock().expect("native core manager mutex");
        let device = inner
            .device
            .as_ref()
            .ok_or("native core listener is not running")?;
        device.apply_prepared_profile(prepared)?;
        inner.status.updated_at_unix = now_unix();
        Ok(inner.status.clone())
    }

    /// Hot-reloads TLS certificates, inbound user tables, and the Core
    /// routing/egress profile in place with zero listener socket rebinds and
    /// zero interruption to active sessions whose routes stay unchanged.
    /// Rejects incompatible inbound topology changes or invalid credentials/PEM
    /// atomically before mutating any running state.
    pub fn reload_inbounds_and_profile(
        &self,
        inbounds: Vec<CoreInboundListener>,
        profile: &RuntimeProfile,
        egress_config: NativeCoreEgressConfig,
        dns_listen_addr: Option<SocketAddr>,
    ) -> Result<NativeCoreStatus, String> {
        if inbounds.is_empty() {
            return Err("at least one inbound listener is required".into());
        }
        let mut seen_tags = std::collections::HashSet::new();
        for listener in &inbounds {
            if let Some(tag) = &listener.tag {
                if tag.trim().is_empty() {
                    return Err("inbound listener tag must not be empty".into());
                }
                if !seen_tags.insert(tag.clone()) {
                    return Err(format!("duplicate inbound listener tag '{tag}'"));
                }
            }
        }

        let (generation, device, prepared) = {
            let inner = self.inner.lock().expect("native core manager mutex");
            if inner.status.state != NativeCoreState::Running {
                return Err("native core listener is not running".into());
            }
            let device = inner
                .device
                .clone()
                .ok_or_else(|| "native core listener is not running".to_string())?;
            let next_dns =
                dns_listen_addr.unwrap_or_else(|| SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
            if Some(next_dns) != inner.inbound.requested_dns_listen_addr
                && Some(next_dns) != inner.inbound.dns_listen_addr
            {
                return Err("changing `dns_listen_addr` requires a server restart".into());
            }
            if inbounds.len() != inner.inbound.listeners.len() {
                return Err(format!(
                    "changing inbound listener count ({} -> {}) requires a server restart",
                    inner.inbound.listeners.len(),
                    inbounds.len()
                ));
            }
            let mut prepared = Vec::with_capacity(inbounds.len());
            for (index, (handle, next)) in inner
                .inbound
                .listeners
                .iter()
                .zip(inbounds.iter())
                .enumerate()
            {
                let label = handle
                    .tag
                    .as_deref()
                    .map(|tag| format!("inbound '{tag}'"))
                    .unwrap_or_else(|| format!("inbound #{index}"));
                if handle.tag != next.tag {
                    return Err(format!(
                        "{label}: changing inbound tag requires a server restart"
                    ));
                }
                if next.listen_addr != handle.listen_addr
                    && next.listen_addr != handle.requested_addr
                {
                    return Err(format!(
                        "{label}: changing listen_addr ({} -> {}) requires a server restart",
                        handle.listen_addr, next.listen_addr
                    ));
                }
                let reload = handle
                    .reload
                    .prepare_reload(&next.inbound)
                    .map_err(|error| format!("{label}: {error}"))?;
                prepared.push(reload);
            }
            (inner.generation, device, prepared)
        };

        {
            let mut inner = self.inner.lock().expect("native core manager mutex");
            if inner.generation != generation || inner.status.state != NativeCoreState::Running {
                return Err("native core listener stopped during reload".into());
            }
            for item in prepared {
                item.commit();
            }
            inner.status.updated_at_unix = now_unix();
        }
        device.reload_profile_and_egress(profile, egress_config);
        Ok(self.status())
    }

    pub fn stop(&self) -> NativeCoreStatus {
        let (shutdown_tx, device, owns_device) = {
            let mut inner = self.inner.lock().expect("native core manager mutex");
            inner.starting_generation = None;
            if inner.active_generation.is_none()
                && inner.shutdown_tx.is_none()
                && inner.device.is_none()
            {
                inner.pending_failure = None;
                inner.status = NativeCoreStatus::stopped();
                inner.publish_state();
                return inner.status.clone();
            }
            inner.pending_failure = None;
            inner.status.state = NativeCoreState::Stopping;
            inner.status.updated_at_unix = now_unix();
            inner.status.last_error = None;
            inner.inbound = InboundHandles::default();
            inner.binding_changes = None;
            inner.publish_state();
            (
                inner.shutdown_tx.take(),
                inner.device.take(),
                inner.owns_device,
            )
        };

        if let Some(shutdown_tx) = shutdown_tx {
            let _ = shutdown_tx.send(true);
        }
        if owns_device {
            if let Some(device) = device {
                device.close();
            }
        }

        self.status()
    }

    #[doc(hidden)]
    pub fn fail_generation_for_test(&self, error: impl Into<String>) {
        let generation = self
            .inner
            .lock()
            .expect("native core manager mutex")
            .generation;
        mark_failed(&self.inner, generation, error.into());
    }

    fn reserve_listener_start(&self) -> Result<Option<CoreSessionStartReservation>, String> {
        let generation = {
            let mut inner = self.inner.lock().expect("native core manager mutex");
            if matches!(
                inner.status.state,
                NativeCoreState::Running | NativeCoreState::Stopping
            ) {
                return Ok(None);
            }
            if inner.starting_generation.is_some() {
                return Err("native core listener start is already in progress".into());
            }
            if inner.active_generation.is_some() {
                return Err("native core listener generation is still draining".into());
            }
            inner.next_generation = inner.next_generation.wrapping_add(1);
            inner.starting_generation = Some(inner.next_generation);
            inner.active_generation = Some(inner.next_generation);
            inner.next_generation
        };
        Ok(Some(CoreSessionStartReservation::new(
            self.inner.clone(),
            generation,
        )))
    }
}

async fn finalize_listener_generation(
    inner: Arc<Mutex<CoreSessionManagerInner>>,
    generation: u64,
    mut tasks: JoinSet<()>,
    device: NativeCoreDevice,
    owns_device: bool,
) {
    while let Some(result) = tasks.join_next().await {
        let task_failed = result.is_err();
        let task_ended_while_running = {
            let inner = inner.lock().expect("native core manager mutex");
            inner.generation == generation && inner.status.state == NativeCoreState::Running
        };
        if task_failed || task_ended_while_running {
            let error = match result {
                Ok(()) => "native core listener task exited unexpectedly".to_string(),
                Err(error) => format!("native core listener task failed: {error}"),
            };
            mark_failed(&inner, generation, error);
        }
    }
    if owns_device {
        device.close();
    }
    finish_listener_generation(&inner, generation);
}

pub(crate) async fn wait_for_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    if *shutdown_rx.borrow() {
        return;
    }
    loop {
        if shutdown_rx.changed().await.is_err() {
            return;
        }
        if *shutdown_rx.borrow() {
            return;
        }
    }
}
