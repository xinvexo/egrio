//! Physical egress binding. SDK basis: macOS netinet/in.h IP_BOUND_IF (25),
//! netinet6/in6.h IPV6_BOUND_IF (125), route(4) `RTM_GET` with
//! `RTF_IFSCOPE` (what route(8) -ifscope sends), getifaddrs(3), and
//! the Network.framework path monitor (`network_monitor.rs`), which lists the
//! interfaces in the system's preference order, the service order.
//! Interface-scoped routes bypass the tunnel's routes.

use egrio_core::{
    CaptureEgressOverlay, EgressAddressFamily, EgressBinding, EgressNetwork, EgressSocketContext,
    EgressSocketDescriptor, EgressSocketGuard,
};
use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// How long a binder waits at construction for the path monitor's first
/// path, which follows its start at once.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const FIRST_PATH_BUDGET: Duration = Duration::from_secs(2);
/// How often dials that find no route of their family have the observer
/// look again: a default route the kernel takes from a router advertisement
/// arrives without a routing message.
const RECHECK_INTERVAL: Duration = Duration::from_secs(1);
/// How long a network change is taken to be in progress after its last link
/// or address event: DHCPv4's ARP probe, IPv6 DAD and the resolvers `configd`
/// publishes all land inside it.
const TRANSITION_WINDOW: Duration = Duration::from_secs(5);
/// How often, while a change is in progress, the observer looks again for
/// what its last pass found missing.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const SETTLE_RETRY_INTERVAL: Duration = Duration::from_millis(250);

/// The tunnel's egress state, shared by the capture (writer)
/// and the Core's binder (reader). Activated before the tunnel starts, so
/// binding is in place before its routes are, and withdrawn after restore.
#[derive(Debug, Default)]
pub struct MacosTunEgress {
    next_generation: AtomicU64,
    overlay: RwLock<Option<(u64, Arc<CaptureEgressOverlay>)>>,
    /// The uplinks the binder gated on this tunnel last derived, most
    /// preferred first: whose resolvers the tunnel's egress asks.
    routes: RwLock<PhysicalRoutes>,
}

impl MacosTunEgress {
    /// Opens the tunnel's egress on the resolvers of the uplinks its dials
    /// are bound to. The system's global resolver is another VPN's or DNS
    /// product's when one runs, and no socket bound to the uplink reaches
    /// that.
    pub fn activate(&self) -> Result<u64, String> {
        let routes = *self.routes.read().expect("macOS TUN egress lock");
        let dns_servers = resolvers_for_routes(routes)?;
        log::info!(
            "macOS TUN egress resolvers: {}",
            format_resolvers(&dns_servers)
        );
        Ok(self.activate_with(CaptureEgressOverlay {
            dns_servers,
            ipv6_enabled: true,
            uncaptured_hosts: Vec::new(),
        }))
    }

    fn activate_with(&self, overlay: CaptureEgressOverlay) -> u64 {
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed) + 1;
        *self.overlay.write().expect("macOS TUN egress lock") =
            Some((generation, Arc::new(overlay)));
        generation
    }

    pub fn deactivate(&self) {
        *self.overlay.write().expect("macOS TUN egress lock") = None;
    }

    pub fn deactivate_generation(&self, generation: u64) -> bool {
        let mut overlay = self.overlay.write().expect("macOS TUN egress lock");
        if overlay
            .as_ref()
            .is_some_and(|(active, _)| *active == generation)
        {
            *overlay = None;
            true
        } else {
            false
        }
    }

    pub fn overlay(&self) -> Option<Arc<CaptureEgressOverlay>> {
        self.overlay
            .read()
            .expect("macOS TUN egress lock")
            .as_ref()
            .map(|(_, overlay)| Arc::clone(overlay))
    }

    fn set_routes(&self, routes: PhysicalRoutes) {
        *self.routes.write().expect("macOS TUN egress lock") = routes;
    }

    /// Takes the resolvers of the network the uplink is on now, keeping the
    /// tunnel's IPv6 posture and activation generation.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    fn replace_dns_servers(&self, dns_servers: Vec<SocketAddr>) -> bool {
        let mut overlay = self.overlay.write().expect("macOS TUN egress lock");
        let Some((generation, current)) = overlay.as_ref() else {
            return false;
        };
        if current.dns_servers == dns_servers {
            return false;
        }
        let generation = *generation;
        let ipv6_enabled = current.ipv6_enabled;
        *overlay = Some((
            generation,
            Arc::new(CaptureEgressOverlay {
                dns_servers,
                ipv6_enabled,
                uncaptured_hosts: Vec::new(),
            }),
        ));
        true
    }
}

/// The interface each family's bound dials leave through.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct PhysicalRoutes {
    ipv4: Option<u32>,
    ipv6: Option<u32>,
}

impl PhysicalRoutes {
    /// Each family's uplink once, IPv4's first.
    fn uplinks(&self) -> Vec<u32> {
        let mut uplinks = Vec::new();
        for uplink in [self.ipv4, self.ipv6].into_iter().flatten() {
            if !uplinks.contains(&uplink) {
                uplinks.push(uplink);
            }
        }
        uplinks
    }

    fn get(&self, family: EgressAddressFamily) -> Option<u32> {
        match family {
            EgressAddressFamily::Ipv4 => self.ipv4,
            EgressAddressFamily::Ipv6 => self.ipv6,
        }
    }
}

#[derive(Debug, Default)]
struct ObserverSignal {
    /// A path, link, address or gateway-route event arrived.
    dirty: bool,
    /// A dial found no route of its family.
    recheck: bool,
    /// When a dial last asked for that.
    rechecked: Option<Instant>,
    stopped: bool,
}

/// The network change in progress, if any: while its window is open the
/// observer looks again for what the system has yet to install, and a dial
/// waits for a family the change took away.
#[derive(Debug, Default)]
struct Transition {
    /// The last link or address event, or loss of a family's route.
    last_event: Option<Instant>,
    /// Whether the host lost IPv4's route and has not settled on a network
    /// without one since; likewise IPv6.
    expects_ipv4: bool,
    expects_ipv6: bool,
}

impl Transition {
    /// What is left of the window; `None` in steady state.
    fn remaining(&self) -> Option<Duration> {
        TRANSITION_WINDOW
            .checked_sub(self.last_event?.elapsed())
            .filter(|left| !left.is_zero())
    }

    /// Takes an event of the change in progress, or the first of a new one.
    /// A host that came through the last change with a route (`online`) has
    /// settled on its network: what that change took and did not bring back
    /// is not part of it.
    fn note_event(&mut self, online: bool) {
        if online && self.remaining().is_none() {
            self.expects_ipv4 = false;
            self.expects_ipv6 = false;
        }
        self.last_event = Some(Instant::now());
    }

    fn expects(&self, family: EgressAddressFamily) -> bool {
        match family {
            EgressAddressFamily::Ipv4 => self.expects_ipv4,
            EgressAddressFamily::Ipv6 => self.expects_ipv6,
        }
    }
}

#[derive(Debug, Default)]
struct LinkGenerations {
    /// Interfaces present in the latest `nw_path_monitor` update.
    last_ranked: Option<Vec<u32>>,
    /// Address families `(interface_index, is_ipv6)` seen in the latest
    /// `observe()` pass.
    last_families: HashSet<(u32, bool)>,
    /// Monotonic incarnation counter per `(interface_index, is_ipv6)`.
    counters: BTreeMap<(u32, bool), u64>,
}

impl LinkGenerations {
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    fn note_ranked(&mut self, ranked: &[u32]) {
        if let Some(previous) = &self.last_ranked {
            for &index in previous {
                if !ranked.contains(&index) {
                    for is_ipv6 in [false, true] {
                        let entry = self.counters.entry((index, is_ipv6)).or_insert(1);
                        *entry += 1;
                    }
                }
            }
        }
        for &index in ranked {
            for is_ipv6 in [false, true] {
                self.counters.entry((index, is_ipv6)).or_insert(1);
            }
        }
        self.last_ranked = Some(ranked.to_vec());
    }

    fn note_addresses(
        &mut self,
        ranked: &[u32],
        addresses: &[(u32, std::net::IpAddr)],
    ) -> Vec<((u32, bool), u64)> {
        let current_families: HashSet<(u32, bool)> = addresses
            .iter()
            .map(|&(index, ip)| (index, ip.is_ipv6()))
            .collect();
        for &family in &self.last_families {
            if !current_families.contains(&family) {
                let entry = self.counters.entry(family).or_insert(1);
                *entry += 1;
            }
        }
        self.last_families = current_families;
        let mut out = Vec::with_capacity(ranked.len() * 2);
        for &index in ranked {
            for is_ipv6 in [false, true] {
                let generation = *self.counters.entry((index, is_ipv6)).or_insert(1);
                out.push(((index, is_ipv6), generation));
            }
        }
        out
    }
}

/// The physical network as the path monitor last showed it: each family's
/// uplink, which every bound dial reads, and the network the Core follows.
/// Re-derived on a dedicated observer worker thread (never on the C
/// `nw_path_monitor` serial dispatch queue or the caller's dial path).
#[derive(Debug)]
struct PhysicalNetwork {
    /// The physical interfaces, most preferred first; `None` until the
    /// monitor's first path.
    ranked: Mutex<Option<Vec<u32>>>,
    /// Per-interface-family link generation counters, updated on every path
    /// drop and family address loss so coalesced re-associations still strand
    /// stale sockets.
    generations: Mutex<LinkGenerations>,
    /// Whether the first path has been observed.
    observed: Mutex<bool>,
    first_path: Condvar,
    routes: RwLock<PhysicalRoutes>,
    feed: watch::Sender<EgressNetwork>,
    /// Whose resolvers follow the uplink while the tunnel runs.
    tun: Option<Arc<MacosTunEgress>>,
    /// The network change in progress.
    transition: Mutex<Transition>,
    /// Coalescing wakeup state for the background observer worker.
    signal: Mutex<ObserverSignal>,
    signal_cv: Condvar,
}

impl PhysicalNetwork {
    fn new(tun: Option<Arc<MacosTunEgress>>) -> Self {
        Self {
            ranked: Mutex::new(None),
            generations: Mutex::default(),
            observed: Mutex::new(false),
            first_path: Condvar::new(),
            routes: RwLock::default(),
            feed: watch::Sender::new(EgressNetwork::default()),
            tun,
            transition: Mutex::default(),
            signal: Mutex::default(),
            signal_cv: Condvar::new(),
        }
    }

    /// Enqueues a new path from the C `nw_path_monitor` queue without running
    /// subprocesses on the dispatch queue.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    fn enqueue_follow(&self, ranked: &[u32]) {
        self.generations
            .lock()
            .expect("macOS egress generation lock")
            .note_ranked(ranked);
        let changed = {
            let mut slot = self.ranked.lock().expect("macOS egress path lock");
            let changed = slot.as_deref() != Some(ranked);
            *slot = Some(ranked.to_vec());
            changed
        };
        if changed {
            self.note_transition();
        }
        self.request_observe();
    }

    /// Takes a link or address event, of any interface, as part of a network
    /// change.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    fn note_transition(&self) {
        let routes = *self.routes.read().expect("macOS egress routes lock");
        self.transition
            .lock()
            .expect("macOS egress transition lock")
            .note_event(routes.ipv4.is_some() || routes.ipv6.is_some());
    }

    /// How long a dial of `family` may wait for its uplink: what is left of
    /// the change in progress, when that change took the family's route
    /// away. A family the host's network does not have is never waited for.
    fn transition_wait_budget(&self, family: EgressAddressFamily) -> Option<Duration> {
        if self
            .routes
            .read()
            .expect("macOS egress routes lock")
            .get(family)
            .is_some()
        {
            return None;
        }
        let transition = self
            .transition
            .lock()
            .expect("macOS egress transition lock");
        transition
            .expects(family)
            .then(|| transition.remaining())
            .flatten()
    }

    /// Publishes each family's uplink. A family losing its route is a
    /// network change of its own, and what a dial of that family waits out.
    fn publish_routes(&self, routes: PhysicalRoutes) {
        let previous = *self.routes.read().expect("macOS egress routes lock");
        let lost_ipv4 = previous.ipv4.is_some() && routes.ipv4.is_none();
        let lost_ipv6 = previous.ipv6.is_some() && routes.ipv6.is_none();
        if lost_ipv4 || lost_ipv6 {
            let mut transition = self
                .transition
                .lock()
                .expect("macOS egress transition lock");
            transition.note_event(true);
            transition.expects_ipv4 |= lost_ipv4;
            transition.expects_ipv6 |= lost_ipv6;
        }
        *self.routes.write().expect("macOS egress routes lock") = routes;
        if let Some(tun) = &self.tun {
            tun.set_routes(routes);
        }
    }

    fn request_observe(&self) {
        let mut signal = self.signal.lock().expect("macOS egress signal lock");
        signal.dirty = true;
        self.signal_cv.notify_one();
    }

    fn request_recheck(&self) {
        let mut signal = self.signal.lock().expect("macOS egress signal lock");
        if signal
            .rechecked
            .is_none_or(|at| at.elapsed() >= RECHECK_INTERVAL)
        {
            signal.rechecked = Some(Instant::now());
            signal.recheck = true;
            self.signal_cv.notify_one();
        }
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    fn stop_observer(&self) {
        let mut signal = self.signal.lock().expect("macOS egress signal lock");
        signal.stopped = true;
        self.signal_cv.notify_all();
    }

    /// Observes on every path, link, address and gateway-route event, and
    /// when a dial found no route of its family. Only while a network change
    /// is in progress does it look again unasked: shortly, for what the last
    /// pass found missing, and once as the window closes, for what arrives
    /// without an event of its own (resolvers `configd` publishes after the
    /// routes, an address finishing DAD). In steady state it sleeps, however
    /// incomplete the network is.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    fn run_observer_loop(&self) {
        let mut look_again: Option<Instant> = None;
        loop {
            // Whether more than a dial asks for this pass.
            let eventful = {
                let mut signal = self.signal.lock().expect("macOS egress signal lock");
                let eventful = loop {
                    if signal.stopped {
                        return;
                    }
                    if signal.dirty {
                        break true;
                    }
                    if signal.recheck {
                        break false;
                    }
                    signal = match look_again.map(|at| at.saturating_duration_since(Instant::now()))
                    {
                        None => self
                            .signal_cv
                            .wait(signal)
                            .expect("macOS egress signal lock"),
                        Some(left) if left.is_zero() => break true,
                        Some(left) => {
                            self.signal_cv
                                .wait_timeout(signal, left)
                                .expect("macOS egress signal lock")
                                .0
                        }
                    };
                };
                signal.dirty = false;
                signal.recheck = false;
                eventful
            };
            let unsettled = self.observe(eventful);
            let window = self
                .transition
                .lock()
                .expect("macOS egress transition lock")
                .remaining();
            look_again = window.map(|left| {
                Instant::now()
                    + if unsettled {
                        left.min(SETTLE_RETRY_INTERVAL)
                    } else {
                        left
                    }
            });
        }
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    fn wait_first_path(&self, budget: Duration) {
        let observed = self.observed.lock().expect("macOS egress path lock");
        drop(
            self.first_path
                .wait_timeout_while(observed, budget, |observed| !*observed)
                .expect("macOS egress path lock"),
        );
    }

    /// Re-derives each family's uplink and the interface addresses from the
    /// last path, on the observer thread alone; the tunnel's resolvers too
    /// when the pass is `eventful` or finds the network changed, since
    /// reading them takes a process. Returns `true` when the network is
    /// incomplete in a way that settles by itself: an interface has an
    /// address whose scoped default route is missing, an IPv6 address is
    /// still in DAD, or the tunnel's uplink has no resolver yet.
    fn observe(&self, eventful: bool) -> bool {
        let Some(ranked) = self.ranked.lock().expect("macOS egress path lock").clone() else {
            return false;
        };
        let raw_routes = physical_routes(&ranked);
        // Without the addresses the Core keeps the network it has: an empty
        // one would read as every connection stranded.
        let Some((addresses, has_tentative_ipv6)) = interface_addresses(&ranked) else {
            return false;
        };
        // If `enqueue_follow()` recorded a newer path meanwhile, discard these
        // results; `signal.dirty` is already set for the next pass.
        if self
            .ranked
            .lock()
            .expect("macOS egress path lock")
            .as_deref()
            != Some(ranked.as_slice())
        {
            return false;
        }
        let (routes, missing_route_for_addr) =
            reconcile_routes_with_addresses(raw_routes, &addresses);
        let link_generations = self
            .generations
            .lock()
            .expect("macOS egress generation lock")
            .note_addresses(&ranked, &addresses);
        self.publish_routes(routes);
        let network = EgressNetwork {
            ipv4_uplink: routes.ipv4,
            ipv6_uplink: routes.ipv6,
            addresses,
            link_generations,
        };
        let changed = self.feed.send_if_modified(|current| {
            let changed = *current != network;
            if changed {
                *current = network.clone();
            }
            changed
        });
        if changed {
            log::info!(
                "macOS egress uplinks: IPv4 {}, IPv6 {} ({} physical addresses)",
                egrio_platform::format_uplink(routes.ipv4),
                egrio_platform::format_uplink(routes.ipv6),
                network.addresses.len()
            );
        }
        {
            let mut observed = self.observed.lock().expect("macOS egress path lock");
            if !*observed {
                *observed = true;
                self.first_path.notify_all();
            }
        }
        // An eventful pass refreshes the tunnel's resolvers even when
        // `(routes, addresses)` did not change on it: `configd` can publish
        // the new Wi-Fi's `scutil --dns` scoped resolvers slightly after IP
        // and default-route bring-up.
        let resolver_unsettled = (eventful || changed)
            && (routes.ipv4.is_some() || routes.ipv6.is_some())
            && self.follow_resolvers(routes, changed);
        missing_route_for_addr || has_tentative_ipv6 || resolver_unsettled
    }

    fn follow_resolvers(&self, routes: PhysicalRoutes, log_failure: bool) -> bool {
        let Some(tun) = self.tun.as_ref().filter(|tun| tun.overlay().is_some()) else {
            return false;
        };
        match resolvers_for_routes(routes) {
            Ok(servers) => {
                if tun.replace_dns_servers(servers.clone()) {
                    log::info!("macOS TUN egress resolvers: {}", format_resolvers(&servers));
                }
                false
            }
            Err(error) => {
                if log_failure {
                    log::warn!("kept the previous macOS TUN egress resolvers: {error}");
                }
                true
            }
        }
    }

    /// The uplink of `family` as the observer last derived it. A dial never
    /// derives it itself: one that finds none has the observer look again.
    fn uplink(&self, family: EgressAddressFamily) -> Result<u32, String> {
        if let Some(index) = self
            .routes
            .read()
            .expect("macOS egress routes lock")
            .get(family)
        {
            return Ok(index);
        }
        self.request_recheck();
        Err(format!(
            "no physical macOS {family:?} route is currently available"
        ))
    }
}

#[cfg(target_os = "macos")]
#[derive(Debug)]
struct ObserverWorker {
    network: Arc<PhysicalNetwork>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(target_os = "macos")]
impl ObserverWorker {
    fn start(network: Arc<PhysicalNetwork>) -> Option<Self> {
        let worker_network = Arc::clone(&network);
        let thread = std::thread::Builder::new()
            .name("egrio-macos-egress".into())
            .spawn(move || worker_network.run_observer_loop())
            .map_err(|error| log::error!("macOS egress observer thread failed: {error}"))
            .ok()?;
        Some(Self {
            network,
            thread: Some(thread),
        })
    }
}

#[cfg(target_os = "macos")]
impl Drop for ObserverWorker {
    fn drop(&mut self) {
        self.network.stop_observer();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Listens to kernel `PF_ROUTE` events so address assignments (`RTM_NEWADDR` /
/// `RTM_DELADDR`), link changes (`RTM_IFINFO`) and physical gateway route
/// installations (`RTM_ADD` / `RTM_DELETE` / `RTM_CHANGE` with `RTF_GATEWAY`)
/// wake [`ObserverWorker`] immediately without waiting on `nw_path_monitor`'s
/// XPC debounce.
#[cfg(target_os = "macos")]
#[derive(Debug)]
struct RouteWatcher {
    socket: Arc<std::os::fd::OwnedFd>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(target_os = "macos")]
impl RouteWatcher {
    fn start(network: std::sync::Weak<PhysicalNetwork>) -> Option<Self> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        let raw = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_UNSPEC) };
        if raw < 0 {
            return None;
        }
        let socket = Arc::new(unsafe { OwnedFd::from_raw_fd(raw) });
        unsafe {
            libc::fcntl(socket.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
        }
        let thread = std::thread::Builder::new()
            .name("egrio-macos-routes".into())
            .spawn({
                let socket = Arc::clone(&socket);
                move || Self::run(&socket, &network)
            })
            .ok()?;
        Some(Self {
            socket,
            thread: Some(thread),
        })
    }

    fn run(socket: &std::os::fd::OwnedFd, network: &std::sync::Weak<PhysicalNetwork>) {
        use std::os::fd::AsRawFd;

        let hdr_len = std::mem::size_of::<libc::rt_msghdr>();
        let mut buffer = [0u8; 2048];
        loop {
            let read =
                unsafe { libc::read(socket.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) };
            let (relevant, link_event) = match read {
                0 => return,
                ..0 => match std::io::Error::last_os_error().raw_os_error() {
                    Some(libc::EINTR) => (false, false),
                    Some(libc::ENOBUFS) => (true, true),
                    _ => return,
                },
                n if (n as usize) < 4 => (false, false),
                n => match libc::c_int::from(buffer[3]) {
                    libc::RTM_IFINFO | libc::RTM_NEWADDR | libc::RTM_DELADDR => (true, true),
                    libc::RTM_ADD | libc::RTM_DELETE | libc::RTM_CHANGE
                        if (n as usize) >= hdr_len =>
                    {
                        let hdr = unsafe {
                            std::ptr::read_unaligned(buffer.as_ptr().cast::<libc::rt_msghdr>())
                        };
                        ((hdr.rtm_flags & libc::RTF_GATEWAY) != 0, false)
                    }
                    _ => (false, false),
                },
            };
            if !relevant {
                continue;
            }
            let Some(network) = network.upgrade() else {
                return;
            };
            if link_event {
                network.note_transition();
            }
            network.request_observe();
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for RouteWatcher {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        unsafe { libc::shutdown(self.socket.as_raw_fd(), libc::SHUT_RDWR) };
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[derive(Debug)]
pub struct MacosEgressInterfaceBinder {
    network: Arc<PhysicalNetwork>,
    /// `None` binds every dial (standalone probes); otherwise only while the
    /// tunnel is open, so the system proxy alone never bypasses
    /// another VPN the user runs.
    tun: Option<Arc<MacosTunEgress>>,
    /// Set by a dial left unbound because the tunnel was closed. XNU routes
    /// an unbound socket by destination, so the next tunnel recaptures it.
    unbound: AtomicBool,
    /// Keeps `network` current; dropped ahead of `_observer` so no further
    /// updates arrive while the observer thread exits.
    #[cfg(target_os = "macos")]
    _monitor: Option<crate::network_monitor::PathMonitor>,
    #[cfg(target_os = "macos")]
    _route_watcher: Option<RouteWatcher>,
    #[cfg(target_os = "macos")]
    _observer: Option<ObserverWorker>,
}

impl MacosEgressInterfaceBinder {
    /// Binds every dial: for probes before capture starts. Missing families
    /// fail their dial instead of looping; fails when neither has a physical
    /// default route.
    pub fn capture() -> Result<Self, String> {
        let binder = Self::watching(None);
        let routes = *binder
            .network
            .routes
            .read()
            .expect("macOS egress routes lock");
        if routes.ipv4.is_none() && routes.ipv6.is_none() {
            return Err("no physical macOS default route is available for TUN egress".into());
        }
        Ok(binder)
    }

    /// The resolvers of the uplinks every dial is bound to.
    pub(crate) fn uplink_resolvers(&self) -> Result<Vec<SocketAddr>, String> {
        let routes = *self
            .network
            .routes
            .read()
            .expect("macOS egress routes lock");
        resolvers_for_routes(routes)
    }

    /// Binds only while `tun` is active; the Core outlives TUN sessions.
    pub fn tun_gated(tun: Arc<MacosTunEgress>) -> Self {
        Self::watching(Some(tun))
    }

    /// Whether a non-loopback dial went out unbound since the last call.
    pub fn take_unbound(&self) -> bool {
        self.unbound.swap(false, Ordering::AcqRel)
    }

    #[cfg(target_os = "macos")]
    fn watching(tun: Option<Arc<MacosTunEgress>>) -> Self {
        let network = Arc::new(PhysicalNetwork::new(tun.clone()));
        let observer = ObserverWorker::start(Arc::clone(&network));
        let monitor = if observer.is_some() {
            crate::network_monitor::PathMonitor::start({
                let network = Arc::clone(&network);
                move |ranked: &[u32]| network.enqueue_follow(ranked)
            })
            .map_err(|error| log::error!("macOS egress will not find its uplink: {error}"))
            .ok()
        } else {
            None
        };
        if monitor.is_some() {
            network.wait_first_path(FIRST_PATH_BUDGET);
        }
        let route_watcher = if observer.is_some() {
            RouteWatcher::start(Arc::downgrade(&network))
        } else {
            None
        };
        Self {
            network,
            tun,
            unbound: AtomicBool::new(false),
            _monitor: monitor,
            _route_watcher: route_watcher,
            _observer: observer,
        }
    }

    #[cfg(not(target_os = "macos"))]
    fn watching(tun: Option<Arc<MacosTunEgress>>) -> Self {
        Self {
            network: Arc::new(PhysicalNetwork::new(tun.clone())),
            tun,
            unbound: AtomicBool::new(false),
        }
    }
}

impl EgressSocketGuard for MacosEgressInterfaceBinder {
    fn protect_socket(
        &self,
        descriptor: EgressSocketDescriptor,
        context: EgressSocketContext,
    ) -> Result<EgressBinding, String> {
        if context.remote.is_some_and(|address| address.is_loopback()) {
            return Ok(EgressBinding::unbound());
        }
        if self.tun.as_ref().is_some_and(|tun| tun.overlay().is_none()) {
            self.unbound.store(true, Ordering::Release);
            return Ok(EgressBinding::unbound());
        }
        let interface = self.network.uplink(context.family)?;
        bind_socket(descriptor, context.family, interface)?;
        Ok(EgressBinding::bound(interface))
    }

    fn capture_overlay(&self) -> Option<Arc<CaptureEgressOverlay>> {
        self.tun.as_ref().and_then(|tun| tun.overlay())
    }

    fn network(&self) -> Option<watch::Receiver<EgressNetwork>> {
        Some(self.network.feed.subscribe())
    }

    fn uplink_wait_budget(&self, family: EgressAddressFamily) -> Option<Duration> {
        if self.tun.as_ref().is_some_and(|tun| tun.overlay().is_none()) {
            return None;
        }
        self.network.transition_wait_budget(family)
    }

    fn sends_echo(&self) -> bool {
        cfg!(unix)
    }

    /// From a ping socket bound to the uplink like every other egress socket.
    #[cfg(unix)]
    fn echo(&self, target: std::net::IpAddr, payload: &[u8], wait: Duration) -> Result<(), String> {
        egrio_platform::ping_socket_echo(target, payload, wait, |socket| {
            self.protect_socket(socket, EgressSocketContext::for_remote(target))
                .map(drop)
        })
    }
}

#[cfg(target_os = "macos")]
fn bind_socket(
    descriptor: EgressSocketDescriptor,
    family: EgressAddressFamily,
    interface: u32,
) -> Result<(), String> {
    let (level, option) = match family {
        EgressAddressFamily::Ipv4 => (libc::IPPROTO_IP, libc::IP_BOUND_IF),
        EgressAddressFamily::Ipv6 => (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF),
    };
    if unsafe {
        libc::setsockopt(
            descriptor,
            level,
            option,
            std::ptr::from_ref(&interface).cast(),
            std::mem::size_of_val(&interface) as libc::socklen_t,
        )
    } != 0
    {
        return Err(format!(
            "bind macOS egress socket to interface {interface}: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}
#[cfg(not(target_os = "macos"))]
fn bind_socket(_: EgressSocketDescriptor, _: EgressAddressFamily, _: u32) -> Result<(), String> {
    Err("macOS egress binding requires macOS".into())
}

/// The first interface, in the system's preference order, with a physical
/// default route of each family.
#[cfg(target_os = "macos")]
fn physical_routes(ranked: &[u32]) -> PhysicalRoutes {
    let mut routes = PhysicalRoutes::default();
    for &index in ranked {
        let leaves_through_itself = |family| scoped_default_route(index, family) == Some(index);
        if routes.ipv4.is_none() && leaves_through_itself(EgressAddressFamily::Ipv4) {
            routes.ipv4 = Some(index);
        }
        if routes.ipv6.is_none() && leaves_through_itself(EgressAddressFamily::Ipv6) {
            routes.ipv6 = Some(index);
        }
        if routes.ipv4.is_some() && routes.ipv6.is_some() {
            break;
        }
    }
    routes
}
#[cfg(not(target_os = "macos"))]
fn physical_routes(_: &[u32]) -> PhysicalRoutes {
    PhysicalRoutes::default()
}

/// The interface the default route of `family` scoped to interface `scope`
/// leaves through, asked of the kernel as `route -n get -ifscope <scope>
/// default` asks it, without a process per lookup (network_cmds route.c
/// `rtmsg`; xnu bsd/net/rtsock.c `route_output`): an `RTM_GET` with
/// `RTF_IFSCOPE` and the scope in `rtm_index`, the family's default
/// destination and netmask, and an empty link address, which has the reply
/// name the route's interface in `rtm_index`. A lookup that finds no route
/// fails on the write itself; the reply to one that does is on the socket
/// when the write returns.
#[cfg(target_os = "macos")]
fn scoped_default_route(scope: u32, family: EgressAddressFamily) -> Option<u32> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::atomic::AtomicI32;

    // Every routing socket of the process hears every reply.
    static SEQUENCE: AtomicI32 = AtomicI32::new(0);
    let (address_family, address_length) = match family {
        EgressAddressFamily::Ipv4 => (libc::AF_INET, std::mem::size_of::<libc::sockaddr_in>()),
        EgressAddressFamily::Ipv6 => (libc::AF_INET6, std::mem::size_of::<libc::sockaddr_in6>()),
    };
    let header_length = std::mem::size_of::<libc::rt_msghdr>();
    let link_length = std::mem::size_of::<libc::sockaddr_dl>();
    // After the header: the family's zero address, a netmask without a
    // nonzero byte, which takes four bytes, and an empty link address.
    let link_offset = header_length + address_length + 4;
    let length = link_offset + link_length;
    let mut message = [0u8; 160];
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    // SAFETY: an all-zero rt_msghdr is valid before its fields are set.
    let mut header: libc::rt_msghdr = unsafe { std::mem::zeroed() };
    header.rtm_msglen = length as u16;
    header.rtm_version = libc::RTM_VERSION as u8;
    header.rtm_type = libc::RTM_GET as u8;
    header.rtm_index = u16::try_from(scope).ok()?;
    header.rtm_flags = libc::RTF_UP | libc::RTF_GATEWAY | libc::RTF_STATIC | libc::RTF_IFSCOPE;
    header.rtm_addrs = libc::RTA_DST | libc::RTA_NETMASK | libc::RTA_IFP;
    header.rtm_seq = sequence;
    // SAFETY: the buffer holds a whole header.
    unsafe { std::ptr::write_unaligned(message.as_mut_ptr().cast(), header) };
    message[header_length] = address_length as u8;
    message[header_length + 1] = address_family as u8;
    message[link_offset] = link_length as u8;
    message[link_offset + 1] = libc::AF_LINK as u8;

    // SAFETY: plain socket creation.
    let raw = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_UNSPEC) };
    if raw < 0 {
        return None;
    }
    // SAFETY: a fresh descriptor nothing else owns.
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let descriptor = socket.as_raw_fd();
    // The reply is queued by the write; the timeout only keeps a kernel that
    // answered otherwise from parking the observer.
    let timeout = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    // SAFETY: the option value is a whole timeval; the message is `length`
    // bytes of the buffer.
    let sent = unsafe {
        libc::fcntl(descriptor, libc::F_SETFD, libc::FD_CLOEXEC);
        libc::setsockopt(
            descriptor,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            std::ptr::from_ref(&timeout).cast(),
            std::mem::size_of_val(&timeout) as libc::socklen_t,
        );
        libc::write(descriptor, message.as_ptr().cast(), length)
    };
    if sent < 0 {
        return None;
    }
    // SAFETY: no arguments.
    let process = unsafe { libc::getpid() };
    let mut reply = [0u8; 512];
    loop {
        // SAFETY: reads at most the buffer's length into it.
        let read = unsafe { libc::read(descriptor, reply.as_mut_ptr().cast(), reply.len()) };
        if read < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if read <= 0 {
            return None;
        }
        if (read as usize) < header_length {
            continue;
        }
        // SAFETY: the buffer holds a whole header.
        let header: libc::rt_msghdr = unsafe { std::ptr::read_unaligned(reply.as_ptr().cast()) };
        if libc::c_int::from(header.rtm_type) == libc::RTM_GET
            && header.rtm_seq == sequence
            && header.rtm_pid == process
        {
            return (header.rtm_errno == 0).then_some(u32::from(header.rtm_index));
        }
    }
}

/// The usable non-link-local addresses of the `ranked` interfaces, plus
/// whether any non-link-local IPv6 address was skipped because DAD is still in
/// progress (`IN6_IFF_NOTREADY`); `None` when getifaddrs fails.
#[cfg(target_os = "macos")]
fn interface_addresses(ranked: &[u32]) -> Option<(Vec<(u32, std::net::IpAddr)>, bool)> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return None;
    }
    let ioctl_raw = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0) };
    let ioctl_sock = (ioctl_raw >= 0).then(|| unsafe { OwnedFd::from_raw_fd(ioctl_raw) });
    let ioctl_fd = ioctl_sock.as_ref().map_or(-1, AsRawFd::as_raw_fd);
    let mut addresses = Vec::new();
    let mut has_tentative_ipv6 = false;
    let mut cursor = list;
    while !cursor.is_null() {
        let entry = unsafe { &*cursor };
        cursor = entry.ifa_next;
        if entry.ifa_addr.is_null() || entry.ifa_name.is_null() {
            continue;
        }
        let index = unsafe { libc::if_nametoindex(entry.ifa_name) };
        if !ranked.contains(&index) {
            continue;
        }
        let address = match i32::from(unsafe { (*entry.ifa_addr).sa_family }) {
            libc::AF_INET => {
                let address = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in>() };
                IpAddr::V4(Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr)))
            }
            libc::AF_INET6 => {
                let raw_in6 = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in6>() };
                let ip = Ipv6Addr::from(raw_in6.sin6_addr.s6_addr);
                if ip.is_unicast_link_local() {
                    continue;
                }
                let usable = unsafe {
                    crate::network_monitor::egrio_ipv6_address_usable(
                        ioctl_fd,
                        entry.ifa_name,
                        raw_in6,
                    )
                };
                if usable == 0 {
                    has_tentative_ipv6 = true;
                    continue;
                }
                IpAddr::V6(ip)
            }
            _ => continue,
        };
        let link_local = match address {
            IpAddr::V4(address) => address.is_link_local(),
            IpAddr::V6(address) => address.is_unicast_link_local(),
        };
        if !link_local {
            addresses.push((index, address));
        }
    }
    unsafe { libc::freeifaddrs(list) };
    addresses.sort_unstable();
    addresses.dedup();
    Some((addresses, has_tentative_ipv6))
}
#[cfg(not(target_os = "macos"))]
fn interface_addresses(_: &[u32]) -> Option<(Vec<(u32, std::net::IpAddr)>, bool)> {
    None
}

fn format_resolvers(servers: &[SocketAddr]) -> String {
    servers
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Drops any uplink whose interface no longer carries a non-link-local address
/// of that family (preventing torn route-lookup vs `getifaddrs` snapshots
/// during Wi-Fi teardown) and reports whether an interface already has an
/// address whose scoped default route is still missing.
fn reconcile_routes_with_addresses(
    routes: PhysicalRoutes,
    addresses: &[(u32, std::net::IpAddr)],
) -> (PhysicalRoutes, bool) {
    let has_family = |index: u32, ipv6: bool| {
        addresses
            .iter()
            .any(|&(addr_if, ip)| addr_if == index && ip.is_ipv6() == ipv6)
    };
    let any_ipv4 = addresses.iter().any(|(_, ip)| ip.is_ipv4());
    let any_ipv6 = addresses.iter().any(|(_, ip)| ip.is_ipv6());
    let reconciled = PhysicalRoutes {
        ipv4: routes.ipv4.filter(|&index| has_family(index, false)),
        ipv6: routes.ipv6.filter(|&index| has_family(index, true)),
    };
    let missing_route =
        (any_ipv4 && reconciled.ipv4.is_none()) || (any_ipv6 && reconciled.ipv6.is_none());
    (reconciled, missing_route)
}

/// Resolvers reachable over `routes`, preferring server families that actually
/// have a physical default route (`routes.ipv4` / `routes.ipv6`).
fn resolvers_for_routes(routes: PhysicalRoutes) -> Result<Vec<SocketAddr>, String> {
    let servers = uplink_dns_servers(&routes.uplinks())?;
    let reachable: Vec<SocketAddr> = servers
        .iter()
        .copied()
        .filter(|server| match server {
            SocketAddr::V4(_) => routes.ipv4.is_some(),
            SocketAddr::V6(_) => routes.ipv6.is_some(),
        })
        .collect();
    Ok(if reachable.is_empty() {
        servers
    } else {
        reachable
    })
}

#[cfg(target_os = "macos")]
fn uplink_dns_servers(uplinks: &[u32]) -> Result<Vec<SocketAddr>, String> {
    crate::dns_snapshot::capture_macos_uplink_dns_servers(uplinks)
}
#[cfg(not(target_os = "macos"))]
fn uplink_dns_servers(_: &[u32]) -> Result<Vec<SocketAddr>, String> {
    Err("macOS resolver discovery requires macOS".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    /// The kernel answers the in-process lookup as it answers route(8).
    #[cfg(target_os = "macos")]
    #[test]
    fn the_scoped_default_route_is_the_one_route_get_reports() {
        // SAFETY: the list if_nameindex returns ends with a zero index and is
        // freed below; its names are NUL-terminated.
        let interfaces: Vec<(u32, String)> = unsafe {
            let list = libc::if_nameindex();
            assert!(!list.is_null());
            let mut interfaces = Vec::new();
            let mut cursor = list;
            while (*cursor).if_index != 0 {
                let name = std::ffi::CStr::from_ptr((*cursor).if_name);
                interfaces.push(((*cursor).if_index, name.to_string_lossy().into_owned()));
                cursor = cursor.add(1);
            }
            libc::if_freenameindex(list);
            interfaces
        };
        assert!(!interfaces.is_empty());
        for (index, name) in &interfaces {
            for (flag, family) in [
                ("-inet", EgressAddressFamily::Ipv4),
                ("-inet6", EgressAddressFamily::Ipv6),
            ] {
                let output = std::process::Command::new("/sbin/route")
                    .args(["-n", "get", flag, "-ifscope", name, "default"])
                    .output()
                    .unwrap();
                let reported = String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .filter_map(|line| line.trim().split_once(':'))
                    .find_map(|(key, value)| (key == "interface").then(|| value.trim().to_owned()))
                    .filter(|_| output.status.success())
                    .and_then(|through| {
                        interfaces
                            .iter()
                            .find(|(_, name)| *name == through)
                            .map(|(index, _)| *index)
                    });
                assert_eq!(
                    scoped_default_route(*index, family),
                    reported,
                    "{name} {flag}"
                );
            }
        }
    }

    #[test]
    fn torn_routes_are_clamped_and_coalesced_flaps_bump_link_generations() {
        let torn = PhysicalRoutes {
            ipv4: Some(11),
            ipv6: None,
        };
        let (clamped, missing) = reconcile_routes_with_addresses(torn, &[]);
        assert_eq!(clamped, PhysicalRoutes::default());
        assert!(!missing);

        let v4_addr = (11, "192.168.3.25".parse().unwrap());
        let (waiting, missing) =
            reconcile_routes_with_addresses(PhysicalRoutes::default(), &[v4_addr]);
        assert_eq!(waiting, PhysicalRoutes::default());
        assert!(
            missing,
            "address without scoped route requests settle retry"
        );

        let mut gens = LinkGenerations::default();
        gens.note_ranked(&[11]);
        assert_eq!(
            gens.note_addresses(&[11], &[v4_addr]),
            vec![((11, false), 1), ((11, true), 1)]
        );
        // Fast Wi-Fi SSID/band roam drops and restores #11 with the same IP.
        gens.note_ranked(&[]);
        gens.note_ranked(&[11]);
        assert_eq!(
            gens.note_addresses(&[11], &[v4_addr]),
            vec![((11, false), 2), ((11, true), 2)]
        );
    }

    #[test]
    fn a_dial_waits_only_for_a_family_the_change_in_progress_took_away() {
        use EgressAddressFamily::{Ipv4, Ipv6};
        let routes = |ipv4: bool, ipv6: bool| PhysicalRoutes {
            ipv4: ipv4.then_some(11),
            ipv6: ipv6.then_some(11),
        };
        let close_window = |net: &PhysicalNetwork| {
            net.transition.lock().unwrap().last_event = None;
        };
        let net = PhysicalNetwork::new(None);

        // An IPv4-only host: no link or address event, whatever interface it
        // is of, makes a dial wait for the IPv6 the network does not have.
        net.note_transition();
        net.publish_routes(routes(true, false));
        net.note_transition();
        assert_eq!(net.transition_wait_budget(Ipv4), None);
        assert_eq!(net.transition_wait_budget(Ipv6), None);

        // The link drops: its family is waited for while the change lasts.
        net.publish_routes(routes(false, false));
        assert!(net.transition_wait_budget(Ipv4).is_some());
        assert_eq!(net.transition_wait_budget(Ipv6), None);
        close_window(&net);
        assert_eq!(net.transition_wait_budget(Ipv4), None);

        // Joining a dual-stack network later, IPv6 first: IPv4 is still the
        // family that went away, and is waited for until DHCP brings it.
        net.note_transition();
        net.publish_routes(routes(false, true));
        assert!(net.transition_wait_budget(Ipv4).is_some());
        net.publish_routes(routes(true, true));
        assert_eq!(net.transition_wait_budget(Ipv4), None);

        // Moving on to an IPv4-only network: IPv6 is waited for during that
        // change, and not once the host has settled without it.
        net.publish_routes(routes(false, false));
        net.publish_routes(routes(true, false));
        assert!(net.transition_wait_budget(Ipv6).is_some());
        close_window(&net);
        net.note_transition();
        assert_eq!(net.transition_wait_budget(Ipv6), None);
    }

    #[test]
    fn a_closed_tunnel_records_its_unbound_dials_except_loopback() {
        let binder = MacosEgressInterfaceBinder::tun_gated(Arc::new(MacosTunEgress::default()));
        let loopback = EgressSocketContext::for_remote([127, 0, 0, 1].into());
        let binding = binder.protect_socket(0, loopback).unwrap();
        assert_eq!(binding.interface_index, None);
        assert!(!binder.take_unbound(), "loopback is never recaptured");

        let multi = EgressSocketContext::multi_destination(EgressAddressFamily::Ipv4);
        let binding = binder.protect_socket(0, multi).unwrap();
        assert_eq!(binding.interface_index, None);
        assert!(binder.take_unbound());
        assert!(!binder.take_unbound());
    }

    #[test]
    fn a_running_tunnel_takes_new_resolvers_and_keeps_its_ipv6_posture() {
        let tun = MacosTunEgress::default();
        let resolver = |ip: &str| SocketAddr::new(ip.parse().unwrap(), 53);
        assert!(!tun.replace_dns_servers(vec![resolver("192.0.2.53")]));
        let first_gen = tun.activate_with(CaptureEgressOverlay {
            dns_servers: vec![resolver("192.0.2.53")],
            ipv6_enabled: false,
            uncaptured_hosts: Vec::new(),
        });
        assert!(!tun.replace_dns_servers(vec![resolver("192.0.2.53")]));
        assert!(tun.replace_dns_servers(vec![resolver("198.51.100.53")]));
        let overlay = tun.overlay().unwrap();
        assert_eq!(overlay.dns_servers, vec![resolver("198.51.100.53")]);
        assert!(!overlay.ipv6_enabled);

        let second_gen = tun.activate_with(CaptureEgressOverlay {
            dns_servers: vec![resolver("192.0.2.1")],
            ipv6_enabled: true,
            uncaptured_hosts: Vec::new(),
        });
        assert!(!tun.deactivate_generation(first_gen));
        assert!(tun.overlay().is_some());
        assert!(tun.deactivate_generation(second_gen));
        assert!(tun.overlay().is_none());
    }

    /// A tunnel opens on the resolvers of the uplinks its binder found,
    /// which the host's own resolver list is read for.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_tunnel_opens_on_its_uplinks_resolvers() {
        let tun = Arc::new(MacosTunEgress::default());
        let binder = MacosEgressInterfaceBinder::tun_gated(Arc::clone(&tun));
        let routes = *binder.network.routes.read().unwrap();
        assert_eq!(*tun.routes.read().unwrap(), routes);
        let generation = tun.activate().expect("the host has resolvers");
        assert_eq!(
            tun.overlay().unwrap().dns_servers,
            binder.uplink_resolvers().unwrap()
        );
        assert!(tun.deactivate_generation(generation));
    }

    /// Reading the resolvers takes a process, which a pass a dial asked for
    /// starts only when it finds the network changed.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_pass_a_dial_asked_for_reads_the_resolvers_only_after_a_change() {
        let ranked = MacosEgressInterfaceBinder::tun_gated(Arc::new(MacosTunEgress::default()))
            .network
            .ranked
            .lock()
            .unwrap()
            .clone()
            .expect("the first path arrives at start");
        let tun = Arc::new(MacosTunEgress::default());
        let network = PhysicalNetwork::new(Some(Arc::clone(&tun)));
        network.enqueue_follow(&ranked);
        network.observe(true);
        let stale = vec![SocketAddr::new("192.0.2.53".parse().unwrap(), 53)];
        tun.activate_with(CaptureEgressOverlay {
            dns_servers: stale.clone(),
            ipv6_enabled: true,
            uncaptured_hosts: Vec::new(),
        });
        network.observe(false);
        assert_eq!(tun.overlay().unwrap().dns_servers, stale);
        network.observe(true);
        assert_eq!(
            tun.overlay().unwrap().dns_servers,
            resolvers_for_routes(*network.routes.read().unwrap()).expect("the host has resolvers")
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_path_monitor_reports_the_machines_network() {
        let binder = MacosEgressInterfaceBinder::tun_gated(Arc::new(MacosTunEgress::default()));
        let ranked = binder
            .network
            .ranked
            .lock()
            .unwrap()
            .clone()
            .expect("the first path arrives at start");
        let network = binder.network().unwrap().borrow().clone();
        for (index, _) in &network.addresses {
            assert!(ranked.contains(index));
        }
        for uplink in [network.ipv4_uplink, network.ipv6_uplink]
            .into_iter()
            .flatten()
        {
            assert!(ranked.contains(&uplink));
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn echo_leaves_from_a_ping_socket() {
        let binder = MacosEgressInterfaceBinder::tun_gated(Arc::new(MacosTunEgress::default()));
        assert!(binder.sends_echo());
        binder
            .echo(
                std::net::Ipv4Addr::LOCALHOST.into(),
                b"egrio echo",
                Duration::from_secs(2),
            )
            .expect("loopback answers the echo");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn native_egress_socket_binding_is_observable_through_getsockopt() {
        use std::os::fd::AsRawFd;
        let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let c_name = std::ffi::CString::new("lo0").unwrap();
        let interface = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
        assert_ne!(interface, 0);
        bind_socket(socket.as_raw_fd(), EgressAddressFamily::Ipv4, interface).unwrap();
        let mut observed = 0u32;
        let mut size = std::mem::size_of_val(&observed) as libc::socklen_t;
        assert_eq!(
            unsafe {
                libc::getsockopt(
                    socket.as_raw_fd(),
                    libc::IPPROTO_IP,
                    libc::IP_BOUND_IF,
                    std::ptr::from_mut(&mut observed).cast(),
                    &mut size,
                )
            },
            0
        );
        assert_eq!(observed, interface);
    }
}
