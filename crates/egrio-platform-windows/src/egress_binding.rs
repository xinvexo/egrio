//! Interface-bound egress: the Windows implementation of the core's
//! [`EgressSocketGuard`].
//!
//! The real egress interface is *maintained network state*, not something
//! re-derived per socket. [`WindowsNetworkState`] holds the physical uplink
//! (one interface index per family) and is kept current by the network-change
//! monitor; this binder is a pure reader of it. Every physical egress socket
//! the capture core creates is bound to the state's current interface for its
//! family via the documented `IP_UNICAST_IF` / `IPV6_UNICAST_IF` socket options
//! (ws2ipdef.h; the IPv4 option takes the interface index in network byte
//! order, the IPv6 option in host order). A bound socket cannot re-enter the
//! Wintun capture routes for any destination or family — this replaces the
//! deleted per-proxy-endpoint loop-protection host routes and egress source-IP
//! bindings.
//!
//! The binder never queries the route table itself: the underlying interface is
//! whatever [`WindowsNetworkState`] currently records, so a Wi-Fi→Ethernet
//! switch that the monitor has folded into the state is picked up by the next
//! dial with no work here. Loop protection lives in the state's selection (it
//! excludes our own Wintun by index), not in this reader.
//!
//! Loopback destinations are skipped: loopback is never captured (no capture
//! route covers it, WFP permits it), and an interface-bound loopback dial would
//! fail.
//!
//! Binding follows the TUN layer, not the Core's lifetime: the same Core serves
//! the system proxy alone, TUN alone, or both. [`WindowsTunEgress`] is
//! activated by the desktop packet-capture adapter with the interface index the
//! privileged service reports for the adapter it holds, and deactivated when
//! the capture capability is restored. While it is inactive there are no Egrio
//! capture routes, so dials pass through unbound. The desktop never opens the
//! Wintun adapter itself: that needs administrator rights the desktop does not
//! have.
//!
//! One network-change monitor, registered on first use and kept for the life
//! of the [`WindowsTunEgress`], re-derives the active session's uplink and
//! resolvers and publishes the physical network (each family's uplink and the
//! physical interfaces' addresses) that the Core follows to end stranded
//! connections, with or without TUN.
//!
//! ICMP echo to a DIRECT destination leaves from the uplink's address through
//! the IP Helper API while a TUN session is active.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

use egrio_core::{
    CaptureEgressOverlay, EgressAddressFamily, EgressBinding, EgressNetwork, EgressSocketContext,
    EgressSocketDescriptor, EgressSocketGuard,
};
use egrio_platform::format_uplink;
use tokio::sync::watch;
use windows_sys::Win32::Networking::WinSock::{
    setsockopt, WSAGetLastError, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF, SOCKET,
};

use crate::config::WindowsWintunConfig;
use crate::wintun::network_state::{
    physical_uplinks, WindowsNetworkChangeMonitor, WindowsNetworkState,
};
use crate::wintun::{physical_interface_addresses, read_interface_dns_servers};

/// The live TUN egress state: the physical-uplink network state and egress
/// overlay of the current TUN session, shared by the packet-capture adapter
/// (writer) and the Core's egress binder (reader). Each activation captures a
/// fresh network state that excludes that session's adapter, because the
/// service creates a new adapter (with a new LUID) for every packet session.
#[derive(Debug)]
pub struct WindowsTunEgress {
    shared: Arc<TunEgressShared>,
    /// Keeps `shared` following the network; registered on first use. A
    /// failed registration is not fatal: the uplink then stays at what each
    /// TUN session captured, and the Core sees no network changes.
    monitor: OnceLock<Option<WindowsNetworkChangeMonitor>>,
}

struct TunEgressShared {
    config: WindowsWintunConfig,
    next_generation: AtomicU64,
    active: RwLock<Option<Arc<EgressBinderState>>>,
    /// Set by a non-loopback dial left unbound while TUN was inactive:
    /// unconnected UDP sockets stay unbound and would otherwise loop into
    /// Wintun once its capture routes are installed.
    unbound: AtomicBool,
    /// The physical network the Core follows.
    network: watch::Sender<EgressNetwork>,
    /// Callbacks of different subscriptions can run at once; each derivation
    /// reads the live state, so serialized the last one publishes the truth.
    following: Mutex<()>,
}

impl Default for WindowsTunEgress {
    fn default() -> Self {
        Self::new(WindowsWintunConfig::default())
    }
}

impl WindowsTunEgress {
    pub fn new(config: WindowsWintunConfig) -> Self {
        Self {
            shared: Arc::new(TunEgressShared {
                config,
                next_generation: AtomicU64::new(0),
                active: RwLock::default(),
                unbound: AtomicBool::new(false),
                network: watch::Sender::new(EgressNetwork::default()),
                following: Mutex::new(()),
            }),
            monitor: OnceLock::new(),
        }
    }

    /// Whether a non-loopback dial went out unbound while TUN was inactive
    /// since the last call.
    pub fn take_unbound(&self) -> bool {
        self.shared.unbound.swap(false, Ordering::AcqRel)
    }

    fn mark_unbound(&self) {
        self.shared.unbound.store(true, Ordering::Release);
    }

    /// Starts binding egress to the physical uplink that excludes the TUN
    /// adapter at `tun_interface_index`, and takes that uplink's resolvers and
    /// the packet session's IPv6 posture (`tunnels_ipv6`, as the service that
    /// opened the session decided it) as the Core's egress overlay. The
    /// network-change monitor keeps the uplink and its resolvers current; the
    /// posture is the session's, as the adapter, the capture routes and the
    /// firewall were set up for it. Fails when the host has no physical IPv4
    /// uplink or resolver, so the TUN layer fails to apply instead of every
    /// later dial.
    pub fn activate(&self, tun_interface_index: u32, tunnels_ipv6: bool) -> Result<u64, String> {
        let network_state = Arc::new(WindowsNetworkState::capture(tun_interface_index)?);
        let uplink = network_state
            .underlying_ipv4()
            .ok_or("the physical IPv4 uplink disappeared while TUN egress activated")?;
        let overlay = CaptureEgressOverlay {
            dns_servers: uplink_resolvers(&self.shared.config, uplink)?,
            ipv6_enabled: tunnels_ipv6,
            uncaptured_hosts: Vec::new(),
        };
        let generation = self.shared.next_generation.fetch_add(1, Ordering::Relaxed) + 1;
        self.set(Some(Arc::new(EgressBinderState {
            generation,
            network_state,
            overlay: RwLock::new(Arc::new(overlay)),
        })));
        self.follow();
        Ok(generation)
    }

    /// The overlay of the active TUN session, if any.
    pub fn overlay(&self) -> Option<Arc<CaptureEgressOverlay>> {
        self.current().map(|state| state.overlay())
    }

    /// The physical network as the monitor last derived it, updated on every
    /// change.
    pub fn network(&self) -> watch::Receiver<EgressNetwork> {
        self.monitor();
        self.shared.network.subscribe()
    }

    /// Core's capture configuration for this adapter: its configured MTU, every
    /// UDP/53 query answered, TCP/53 answered at the virtual resolvers, and
    /// nothing addressed into the adapter's own subnets relayed.
    pub fn core_capture_config(&self) -> egrio_core::NativeCoreCaptureConfig {
        let config = &self.shared.config;
        let prefix_len = u32::from(config.adapter_netmask).leading_ones() as u8;
        let mut virtual_dns = config.dns_servers.clone();
        if let Some(next) = u128::from(config.adapter_address6).checked_add(1) {
            virtual_dns.push(IpAddr::V6(next.into()));
        }
        let base = egrio_core::NativeCoreCaptureConfig::with_dns_hijack(
            egrio_core::NativeCoreDnsHijackConfig::capture_udp_port_with_virtual_tcp_targets(
                53,
                virtual_dns,
            ),
        )
        .with_interface_networks([
            egrio_core::NativeCoreInterfaceNetwork::new(config.adapter_address, prefix_len),
            egrio_core::NativeCoreInterfaceNetwork::new(
                config.adapter_address6,
                config.adapter_prefix_length6,
            ),
        ]);
        base.clone().with_mtu(u32::from(config.mtu)).unwrap_or(base)
    }

    /// The adapter and virtual DNS addresses the Wintun session occupies.
    pub fn reserved_addresses(&self) -> Vec<IpAddr> {
        let config = &self.shared.config;
        let mut addresses = vec![
            IpAddr::V4(config.adapter_address),
            IpAddr::V6(config.adapter_address6),
        ];
        addresses.extend(config.dns_servers.iter().copied());
        if let Some(next) = u128::from(config.adapter_address6).checked_add(1) {
            addresses.push(IpAddr::V6(next.into()));
        }
        addresses
    }

    /// Stops binding: the TUN routes are gone, so unbound dials cannot loop.
    pub fn deactivate(&self) {
        self.set(None);
        self.follow();
    }

    /// Stops binding iff `generation` is still the active session's generation.
    pub fn deactivate_generation(&self, generation: u64) -> bool {
        let cleared = {
            let mut active = self.shared.active.write().expect("TUN egress state lock");
            if active
                .as_ref()
                .is_some_and(|state| state.generation == generation)
            {
                *active = None;
                true
            } else {
                false
            }
        };
        if cleared {
            self.follow();
        }
        cleared
    }

    /// The physical uplink's address in the family of `ipv6`, for an echo to
    /// leave from.
    fn echo_source(&self, ipv6: bool) -> Option<IpAddr> {
        let network = self.shared.network.borrow();
        let uplink = if ipv6 {
            network.ipv6_uplink
        } else {
            network.ipv4_uplink
        }?;
        network
            .addresses
            .iter()
            .find(|(index, address)| *index == uplink && address.is_ipv6() == ipv6)
            .map(|(_, address)| *address)
    }

    fn set(&self, state: Option<Arc<EgressBinderState>>) {
        *self.shared.active.write().expect("TUN egress state lock") = state;
    }

    fn current(&self) -> Option<Arc<EgressBinderState>> {
        self.shared.current()
    }

    /// Re-derives the network now, registering the monitor first if needed.
    fn follow(&self) {
        if self.monitor.get().is_some() {
            follow_network(&self.shared);
        } else {
            self.monitor();
        }
    }

    fn monitor(&self) {
        self.monitor.get_or_init(|| {
            follow_network(&self.shared);
            WindowsNetworkChangeMonitor::register({
                let shared = Arc::clone(&self.shared);
                move || follow_network(&shared)
            })
            .map_err(|error| log::warn!("Windows egress will not follow network changes: {error}"))
            .ok()
        });
    }
}

impl std::fmt::Debug for TunEgressShared {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TunEgressShared")
            .field("config", &self.config)
            .field("active", &self.active)
            .field("network", &self.network)
            .finish_non_exhaustive()
    }
}

impl TunEgressShared {
    fn current(&self) -> Option<Arc<EgressBinderState>> {
        self.active.read().expect("TUN egress state lock").clone()
    }
}

/// [`EgressSocketGuard`] implementation that binds each egress socket to the
/// physical uplink interface the active TUN session's [`WindowsNetworkState`]
/// records for its family.
pub struct WindowsEgressInterfaceBinder {
    tun: Arc<WindowsTunEgress>,
    record_unbound: bool,
}

#[derive(Debug)]
struct EgressBinderState {
    generation: u64,
    network_state: Arc<WindowsNetworkState>,
    /// Replaced when the uplink changes: resolvers belong to the network the
    /// uplink is on, and the old network's are usually unreachable from the
    /// new one. Its IPv6 decision stays the one the session started with.
    overlay: RwLock<Arc<CaptureEgressOverlay>>,
}

impl EgressBinderState {
    fn overlay(&self) -> Arc<CaptureEgressOverlay> {
        Arc::clone(&self.overlay.read().expect("TUN egress overlay lock"))
    }
}

/// Re-derives the active session's uplink and resolvers, then publishes the
/// physical network. Without the addresses the Core keeps the network it
/// has: an empty one would read as every connection stranded.
fn follow_network(shared: &TunEgressShared) {
    let _following = shared.following.lock().expect("TUN egress follow lock");
    let (ipv4_uplink, ipv6_uplink) = match shared.current() {
        Some(state) => {
            follow_uplink(&state.network_state, &state.overlay, &shared.config);
            (
                state.network_state.underlying_ipv4(),
                state.network_state.underlying_ipv6(),
            )
        }
        None => physical_uplinks(None),
    };
    let Some(addresses) = physical_interface_addresses() else {
        return;
    };
    let network = EgressNetwork {
        ipv4_uplink,
        ipv6_uplink,
        addresses,
        link_generations: Vec::new(),
    };
    let changed = shared.network.send_if_modified(|current| {
        let changed = *current != network;
        if changed {
            *current = network.clone();
        }
        changed
    });
    if changed {
        log::info!(
            "Windows egress uplinks: IPv4 {}, IPv6 {} ({} physical addresses)",
            format_uplink(ipv4_uplink),
            format_uplink(ipv6_uplink),
            network.addresses.len()
        );
    }
}

/// Recomputes the uplink and takes the resolvers of the one now in use. An
/// uplink without a usable resolver keeps the previous ones: an empty set
/// would send DIRECT resolution back into the tunnel.
fn follow_uplink(
    network_state: &WindowsNetworkState,
    overlay: &RwLock<Arc<CaptureEgressOverlay>>,
    config: &WindowsWintunConfig,
) {
    let previous = network_state.underlying_ipv4();
    network_state.recompute();
    let Some(uplink) = network_state.underlying_ipv4() else {
        return;
    };
    match uplink_resolvers(config, uplink) {
        Ok(dns_servers) => {
            let mut current = overlay.write().expect("TUN egress overlay lock");
            if current.dns_servers != dns_servers {
                let list = dns_servers
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                log::info!(
                    "Windows TUN egress uplink changed to #{uplink} (was {}); resolvers: {list}",
                    format_uplink(previous),
                );
                *current = Arc::new(CaptureEgressOverlay {
                    dns_servers,
                    ipv6_enabled: current.ipv6_enabled,
                    uncaptured_hosts: Vec::new(),
                });
            }
        }
        Err(error) => log::warn!("kept the previous TUN egress resolvers: {error}"),
    }
}

impl std::fmt::Debug for WindowsEgressInterfaceBinder {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WindowsEgressInterfaceBinder")
            .field("tun_active", &self.tun.current().is_some())
            .finish()
    }
}

impl WindowsEgressInterfaceBinder {
    pub fn new(tun: Arc<WindowsTunEgress>) -> Self {
        Self {
            tun,
            record_unbound: true,
        }
    }

    /// Guard for ephemeral standalone node probes: binds sockets to the
    /// physical uplink while TUN is active without marking Core's `unbound`
    /// cutover flag when TUN is inactive.
    pub fn for_probe(tun: Arc<WindowsTunEgress>) -> Self {
        Self {
            tun,
            record_unbound: false,
        }
    }

    fn bind_to_interface(
        &self,
        descriptor: EgressSocketDescriptor,
        family: EgressAddressFamily,
        interface_index: u32,
    ) -> Result<(), String> {
        // IP_UNICAST_IF wants the index in network byte order; IPV6_UNICAST_IF
        // wants host order (documented in ws2ipdef.h / MSDN IPPROTO_IP options).
        let (level, option, value) = match family {
            EgressAddressFamily::Ipv4 => (IPPROTO_IP, IP_UNICAST_IF, interface_index.to_be()),
            EgressAddressFamily::Ipv6 => (IPPROTO_IPV6, IPV6_UNICAST_IF, interface_index),
        };
        let result = unsafe {
            setsockopt(
                descriptor as SOCKET,
                level,
                option,
                &value as *const u32 as *const u8,
                std::mem::size_of::<u32>() as i32,
            )
        };
        if result != 0 {
            let wsa_error = unsafe { WSAGetLastError() };
            return Err(format!(
                "setsockopt({}) to interface {interface_index} failed with WSA error {wsa_error}",
                match family {
                    EgressAddressFamily::Ipv4 => "IP_UNICAST_IF",
                    EgressAddressFamily::Ipv6 => "IPV6_UNICAST_IF",
                }
            ));
        }
        Ok(())
    }
}

impl EgressSocketGuard for WindowsEgressInterfaceBinder {
    fn protect_socket(
        &self,
        descriptor: EgressSocketDescriptor,
        context: EgressSocketContext,
    ) -> Result<EgressBinding, String> {
        if context.remote.is_some_and(|remote| remote.is_loopback()) {
            return Ok(EgressBinding::unbound());
        }
        let Some(state) = self.tun.current() else {
            if self.record_unbound {
                self.tun.mark_unbound();
            }
            return Ok(EgressBinding::unbound());
        };
        let network_state = &state.network_state;
        let underlying = match context.family {
            EgressAddressFamily::Ipv4 => network_state.underlying_ipv4(),
            EgressAddressFamily::Ipv6 => network_state.underlying_ipv6(),
        };
        let Some(interface_index) = underlying else {
            return Err(format!(
                "no physical {} uplink is currently available; Egrio has no real {} egress interface right now",
                egress_family_label(context.family),
                egress_family_label(context.family)
            ));
        };
        self.bind_to_interface(descriptor, context.family, interface_index)
            .map(|()| EgressBinding::bound(interface_index))
            .map_err(|error| format!("Windows egress interface binding failed: {error}"))
    }

    fn capture_overlay(&self) -> Option<Arc<CaptureEgressOverlay>> {
        self.tun.overlay()
    }

    fn network(&self) -> Option<watch::Receiver<EgressNetwork>> {
        Some(self.tun.network())
    }

    fn sends_echo(&self) -> bool {
        self.tun.current().is_some()
    }

    /// From the physical uplink's address through the IP Helper API.
    fn echo(&self, target: IpAddr, payload: &[u8], wait: Duration) -> Result<(), String> {
        if self.tun.current().is_none() {
            return Err("the TUN session relays no ICMP echo".into());
        }
        let source = self
            .tun
            .echo_source(target.is_ipv6())
            .ok_or_else(|| format!("no physical uplink address to echo {target} from"))?;
        crate::icmp_echo::echo(source, target, payload, wait)
    }
}

/// The IPv4 resolvers of the physical uplink the Core binds to.
///
/// They are load-bearing, not an optimization: with the capture
/// routes installed the system resolver points at the capture DNS itself, so
/// an empty set would send every DIRECT-flow resolution through `getaddrinfo`,
/// loop it back into the tunnel, and time out. An uplink without a usable
/// resolver therefore fails the activation instead of degrading.
fn uplink_resolvers(
    config: &WindowsWintunConfig,
    uplink_interface_index: u32,
) -> Result<Vec<SocketAddr>, String> {
    let dns_servers =
        egress_dns_servers(&read_interface_dns_servers(uplink_interface_index)?, config);
    if dns_servers.is_empty() {
        return Err(format!(
            "the physical uplink (interface {uplink_interface_index}) has no usable IPv4 DNS server for Core egress"
        ));
    }
    Ok(dns_servers)
}

/// The uplink resolvers the Core dials directly: IPv4 unicast servers on port
/// 53, never one of the Wintun virtual resolvers. They stay in the adapter's
/// order: the Core asks the first one first, as the system resolver does.
fn egress_dns_servers(servers: &[IpAddr], config: &WindowsWintunConfig) -> Vec<SocketAddr> {
    let mut kept = Vec::new();
    for server in servers {
        let usable = server.is_ipv4()
            && !server.is_unspecified()
            && !server.is_loopback()
            && !server.is_multicast()
            && !config.dns_servers.contains(server);
        let server = SocketAddr::new(*server, 53);
        if usable && !kept.contains(&server) {
            kept.push(server);
        }
    }
    kept
}

fn egress_family_label(family: EgressAddressFamily) -> &'static str {
    match family {
        EgressAddressFamily::Ipv4 => "IPv4",
        EgressAddressFamily::Ipv6 => "IPv6",
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn public_v4_context() -> EgressSocketContext {
        EgressSocketContext::for_remote(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))
    }

    /// Activates with a pinned network state, without OS reads or a monitor.
    fn activate_pinned(tun: &WindowsTunEgress, underlying_v4: Option<u32>) -> u64 {
        let generation = tun.shared.next_generation.fetch_add(1, Ordering::Relaxed) + 1;
        tun.set(Some(Arc::new(EgressBinderState {
            generation,
            network_state: Arc::new(WindowsNetworkState::pinned_for_tests(underlying_v4, None)),
            overlay: RwLock::new(Arc::new(CaptureEgressOverlay {
                dns_servers: vec!["192.0.2.53:53".parse().unwrap()],
                ipv6_enabled: false,
                uncaptured_hosts: Vec::new(),
            })),
        })));
        generation
    }

    #[test]
    fn inactive_tun_passes_dials_through_unbound() {
        let binder = WindowsEgressInterfaceBinder::new(Arc::default());

        for _ in 0..2 {
            let binding = binder
                .protect_socket(0, public_v4_context())
                .expect("TUN-inactive dial passes through");
            assert_eq!(binding, EgressBinding::unbound());
        }
    }

    #[test]
    fn echo_is_relayed_only_while_a_session_is_active() {
        let tun = Arc::new(WindowsTunEgress::default());
        let binder = WindowsEgressInterfaceBinder::new(Arc::clone(&tun));

        assert!(!binder.sends_echo(), "no TUN session");
        activate_pinned(&tun, Some(7));
        assert!(binder.sends_echo());
        tun.deactivate();
        assert!(!binder.sends_echo(), "the relay ends with the session");
    }

    #[test]
    fn echo_leaves_from_the_uplink_address_of_its_family() {
        let tun = WindowsTunEgress::default();
        tun.shared.network.send_replace(EgressNetwork {
            ipv4_uplink: Some(7),
            ipv6_uplink: None,
            addresses: vec![
                (3, "10.0.0.9".parse().unwrap()),
                (7, "2001:db8::20".parse().unwrap()),
                (7, "192.0.2.20".parse().unwrap()),
            ],
            link_generations: Vec::new(),
        });
        assert_eq!(tun.echo_source(false), Some("192.0.2.20".parse().unwrap()));
        assert_eq!(tun.echo_source(true), None, "no IPv6 uplink");
    }

    #[test]
    fn loopback_dials_are_never_bound() {
        let tun = Arc::new(WindowsTunEgress::default());
        activate_pinned(&tun, Some(7));
        let binder = WindowsEgressInterfaceBinder::new(Arc::clone(&tun));

        let binding = binder
            .protect_socket(
                0,
                EgressSocketContext::for_remote(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            )
            .expect("loopback dial is never bound");
        assert_eq!(binding, EgressBinding::unbound());
    }

    #[test]
    fn binding_follows_tun_activation_and_deactivation() {
        let tun = Arc::new(WindowsTunEgress::default());
        let binder = WindowsEgressInterfaceBinder::new(Arc::clone(&tun));

        // Active with no physical IPv4 uplink: the dial reaches family
        // selection and fails there, without touching a socket.
        activate_pinned(&tun, None);
        let error = binder
            .protect_socket(0, public_v4_context())
            .expect_err("no-uplink state must fail the dial");
        assert!(error.contains("no physical IPv4 uplink"));

        assert_eq!(
            binder.capture_overlay().map(|overlay| overlay.ipv6_enabled),
            Some(false)
        );

        tun.set(None);
        assert_eq!(
            binder.protect_socket(0, public_v4_context()).unwrap(),
            EgressBinding::unbound()
        );
        assert!(binder.capture_overlay().is_none());
    }

    /// The regression net for the DIRECT-flow DNS self-loop: the overlay must
    /// carry the physical uplink's resolvers. Requires a host with an uplink
    /// and configured IPv4 DNS, as every supported Windows environment has.
    #[test]
    fn the_physical_uplink_yields_egress_resolvers() {
        let uplink = crate::wintun::physical_egress_interface_index(
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            None,
        )
        .expect("host has a physical IPv4 uplink");

        let resolvers = uplink_resolvers(&WindowsWintunConfig::default(), uplink)
            .expect("the uplink has IPv4 resolvers");

        assert!(!resolvers.is_empty());
    }

    /// The adapter, the capture routes and the firewall keep the IPv6 posture
    /// the session started with, so the Core's side of it must not follow a
    /// new network on its own. Requires a host as the test above.
    #[test]
    fn an_uplink_change_keeps_the_sessions_ipv6_decision() {
        let state = WindowsNetworkState::pinned_for_tests(None, None);
        let overlay = RwLock::new(Arc::new(CaptureEgressOverlay {
            dns_servers: vec!["192.0.2.53:53".parse().unwrap()],
            ipv6_enabled: false,
            uncaptured_hosts: Vec::new(),
        }));
        // A policy that reads as tunneling whenever it is asked again.
        let config = WindowsWintunConfig {
            ipv6_policy: crate::config::WindowsIpv6Policy::Tunnel,
            ..WindowsWintunConfig::default()
        };

        follow_uplink(&state, &overlay, &config);

        let overlay = overlay.read().unwrap();
        assert_ne!(
            overlay.dns_servers,
            vec!["192.0.2.53:53".parse().unwrap()],
            "the resolvers are the new uplink's"
        );
        assert!(!overlay.ipv6_enabled);
    }

    /// Requires a host with a physical IPv4 uplink, as the test above.
    #[test]
    fn the_network_feed_reports_the_physical_uplink_and_its_addresses() {
        let tun = WindowsTunEgress::default();
        let network = tun.network().borrow().clone();
        let uplink = network
            .ipv4_uplink
            .expect("host has a physical IPv4 uplink");

        assert!(network
            .addresses
            .iter()
            .any(|(interface, address)| *interface == uplink && address.is_ipv4()));
    }

    #[test]
    fn egress_resolvers_are_the_uplinks_ipv4_unicast_servers_in_its_order() {
        let config = WindowsWintunConfig::default();
        let servers = egress_dns_servers(
            &[
                IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)),
                "2001:4860:4860::8888".parse().unwrap(),
                config.dns_servers[0],
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
            ],
            &config,
        );

        // The adapter's preferred server stays first: the Core asks in order.
        assert_eq!(
            servers,
            vec![
                "9.9.9.9:53".parse::<SocketAddr>().unwrap(),
                "1.1.1.1:53".parse().unwrap(),
            ]
        );
    }

    #[test]
    fn reserved_addresses_cover_the_adapter_and_both_virtual_resolvers() {
        let config = WindowsWintunConfig::default();
        let tun = WindowsTunEgress::new(config.clone());
        let reserved = tun.reserved_addresses();
        assert!(reserved.contains(&IpAddr::V4(config.adapter_address)));
        assert!(reserved.contains(&IpAddr::V6(config.adapter_address6)));
        for server in &config.dns_servers {
            assert!(reserved.contains(server));
        }
        let next = std::net::Ipv6Addr::from(u128::from(config.adapter_address6) + 1);
        assert!(reserved.contains(&IpAddr::V6(next)));

        let capture = tun.core_capture_config();
        assert_eq!(capture.mtu, u32::from(config.mtu));
        assert!(capture
            .dns_hijack
            .captures_udp_destination("1.1.1.1".parse().unwrap(), Some(53)));
        assert!(capture
            .dns_hijack
            .captures_tcp_destination(config.dns_servers[0], Some(53)));
        assert!(capture
            .dns_hijack
            .captures_tcp_destination(IpAddr::V6(next), Some(53)));
        assert!(!capture
            .dns_hijack
            .captures_tcp_destination("1.1.1.1".parse().unwrap(), Some(53)));
    }

    #[test]
    fn inactive_tun_records_non_loopback_unbound_dials() {
        let tun = Arc::new(WindowsTunEgress::default());
        let binder = WindowsEgressInterfaceBinder::new(Arc::clone(&tun));
        let loopback = EgressSocketContext::for_remote([127, 0, 0, 1].into());
        assert_eq!(
            binder.protect_socket(0, loopback).unwrap().interface_index,
            None
        );
        assert!(!tun.take_unbound(), "loopback is never recaptured");

        let multi = EgressSocketContext::multi_destination(EgressAddressFamily::Ipv4);
        assert_eq!(
            binder.protect_socket(0, multi).unwrap().interface_index,
            None
        );
        assert!(tun.take_unbound());
        assert!(!tun.take_unbound());
    }

    #[test]
    fn deactivate_generation_preserves_newer_activation() {
        let tun = WindowsTunEgress::default();
        let first = activate_pinned(&tun, Some(4));
        let second = activate_pinned(&tun, Some(8));
        assert!(!tun.deactivate_generation(first));
        assert!(tun.overlay().is_some());
        assert!(tun.deactivate_generation(second));
        assert!(tun.overlay().is_none());
    }
}
