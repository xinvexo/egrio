//! The Windows mobile hotspot beside the tunnel.
//!
//! Windows gives a hotspot's devices the connection it shares through
//! Internet Connection Sharing, which sends their packets straight out of
//! that connection, whatever the route table says, and turns IP forwarding on
//! for its interface. Shared from the uplink, both defeat a tunnel: the
//! devices' packets never reach it while their names resolve to its answers,
//! and an interface that forwards no longer holds the sockets bound to it to
//! its own routes, so the connections Egrio opens through the uplink follow
//! the capture routes back into the tunnel.
//!
//! So while the tunnel captures, a running hotspot shares the tunnel's
//! connection instead: its devices' packets then enter the tunnel as the
//! machine's own do, and the uplink forwards nothing.
//! [`WindowsTunnelHotspot`] moves a hotspot that is on when the tunnel opens
//! and one turned on later, and gives it back to the uplink before the
//! tunnel's adapter goes away, with which Windows would turn it off. An
//! uplink that still forwards, whatever turned that on, ends the capture
//! rather than leave every connection circling.

#[allow(
    clippy::all,
    dead_code,
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    unused_qualifications
)]
mod bindings;
mod tethering;

use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetIpInterfaceEntry, InitializeIpInterfaceEntry, MIB_IPINTERFACE_ROW,
};
use windows_sys::Win32::Networking::WinSock::{ADDRESS_FAMILY, AF_INET, AF_INET6};

use crate::wintun::interface_guid_from_index;
use crate::wintun::network_state::{physical_uplinks, WindowsNetworkChangeMonitor};
use tethering::{hotspot_state, Hotspot, HotspotState};

/// How often a wait here looks again.
const POLL: Duration = Duration::from_millis(250);
/// A network change arrives as a burst of notifications; one pass follows
/// the burst.
const BURST: Duration = Duration::from_millis(300);
/// How long a hotspot that is starting or stopping is waited for.
const TRANSITION_WAIT: Duration = Duration::from_secs(10);
/// How long the tunnel's connection is waited for after its adapter appears.
const CONNECTION_WAIT: Duration = Duration::from_secs(5);
/// How long Windows may take to mark the tunnel as shared once the hotspot
/// has started on it.
const SHARE_WAIT: Duration = Duration::from_secs(3);
/// How long forwarding on the uplink must last before the capture is given
/// up: Windows clears it a moment after a hotspot stops.
const FORWARDING_GRACE: Duration = Duration::from_secs(3);

/// What the keeper asks of the service that owns the tunnel.
pub trait WindowsTunnelHotspotHost: Send + Sync + 'static {
    /// Whether the service is stopping. Nothing is moved then and a move
    /// under way is left: the machine is shutting down or the service is
    /// being replaced, and neither waits for a hotspot.
    fn stopping(&self) -> bool;
    /// The tunnel can no longer capture, and why.
    fn interrupted(&self, reason: &str);
    /// What was done to the hotspot, for the service's log.
    fn log(&self, message: &str);
}

/// Keeps a running mobile hotspot on the tunnel for as long as the tunnel
/// captures.
#[derive(Debug)]
pub struct WindowsTunnelHotspot {
    /// Dropped first, so no notification reaches a keeper that is leaving.
    monitor: Option<WindowsNetworkChangeMonitor>,
    signal: Arc<Signal>,
    thread: Option<thread::JoinHandle<()>>,
}

impl WindowsTunnelHotspot {
    /// Takes a running hotspot for the tunnel on `tunnel`, before the
    /// capture routes exist, and from then on one that is turned on. Fails
    /// when the uplink would still forward: nothing was changed then, or what
    /// was is put back.
    pub fn keep(
        tunnel: u32,
        tunnels_v6: bool,
        host: Arc<dyn WindowsTunnelHotspotHost>,
    ) -> Result<Self, String> {
        let keeper = Keeper {
            tunnel,
            adapter: interface_guid_from_index(tunnel)?,
            tunnels_v6,
            host: Arc::clone(&host),
        };
        let signal = Arc::new(Signal::default());
        // Registered before the first pass: a change during it gets a pass of
        // its own. Without it a hotspot turned on later is not followed.
        let monitor = WindowsNetworkChangeMonitor::register({
            let signal = Arc::clone(&signal);
            move || signal.raise(|pending| pending.changed = true)
        })
        .map_err(|error| host.log(&format!("the mobile hotspot is not followed: {error}")))
        .ok();
        let (first, first_pass) = mpsc::sync_channel(1);
        let thread = thread::Builder::new()
            .name("egrio-hotspot".into())
            .spawn({
                let signal = Arc::clone(&signal);
                move || keeper.run(&signal, first)
            })
            .map_err(|error| format!("the hotspot keeper did not start: {error}"))?;
        let mut kept = Self {
            monitor,
            signal,
            thread: Some(thread),
        };
        match first_pass.recv() {
            Ok(Ok(())) => Ok(kept),
            Ok(Err(error)) => {
                kept.release();
                Err(error)
            }
            Err(_) => {
                kept.release();
                Err("the hotspot keeper ended before its first pass".into())
            }
        }
    }

    /// Gives a hotspot on the tunnel back to the uplink. Call it while the
    /// tunnel's adapter exists; dropping the keeper does the same.
    pub fn release(&mut self) {
        self.monitor = None;
        self.signal.raise(|pending| pending.released = true);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for WindowsTunnelHotspot {
    fn drop(&mut self) {
        self.release();
    }
}

/// What wakes the keeper's thread.
#[derive(Debug, Default)]
struct Signal {
    pending: Mutex<Pending>,
    raised: Condvar,
}

#[derive(Debug, Default)]
struct Pending {
    changed: bool,
    released: bool,
}

impl Signal {
    fn raise(&self, set: impl FnOnce(&mut Pending)) {
        set(&mut self.lock());
        self.raised.notify_one();
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Pending> {
        self.pending
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// Waits for a network change; `false` once the keeper is released.
    fn changed(&self) -> bool {
        let mut pending = self.lock();
        loop {
            if pending.released {
                return false;
            }
            if pending.changed {
                return true;
            }
            pending = self
                .raised
                .wait(pending)
                .unwrap_or_else(|poison| poison.into_inner());
        }
    }
}

/// The keeper's thread: every WinRT call is made on it.
struct Keeper {
    tunnel: u32,
    /// The tunnel's adapter, which names its connection.
    adapter: GUID,
    tunnels_v6: bool,
    host: Arc<dyn WindowsTunnelHotspotHost>,
}

impl Keeper {
    fn run(self, signal: &Signal, first: mpsc::SyncSender<Result<(), String>>) {
        let opened = self.settle();
        // A capture that cannot go on is released by whoever was told so.
        let mut capturing = opened.is_ok();
        let _ = first.send(opened);
        while signal.changed() {
            thread::sleep(BURST);
            let released = {
                let mut pending = signal.lock();
                pending.changed = false;
                pending.released
            };
            if released || !capturing {
                continue;
            }
            if let Err(reason) = self.settle() {
                capturing = false;
                self.host.interrupted(&reason);
            }
        }
        self.give_back();
    }

    /// One pass: a running hotspot that shares another connection moves onto
    /// the tunnel, and the uplink must not forward.
    fn settle(&self) -> Result<(), String> {
        if self.host.stopping() {
            return Ok(());
        }
        if self.settled_state() == HotspotState::On && !self.tunnel_shared() {
            self.take()?;
        }
        self.uplink_holds_its_sockets()
    }

    /// The hotspot's state once it is neither starting nor stopping.
    fn settled_state(&self) -> HotspotState {
        let until = Instant::now() + TRANSITION_WAIT;
        loop {
            let state = hotspot_state();
            if state != HotspotState::InTransition
                || Instant::now() >= until
                || self.host.stopping()
            {
                return state;
            }
            thread::sleep(POLL);
        }
    }

    /// Whether the hotspot shares the tunnel's connection. Windows names no
    /// connection a hotspot shares; it turns IPv4 forwarding on for that
    /// connection's interface, which nothing else does on an adapter this
    /// service created.
    fn tunnel_shared(&self) -> bool {
        interface_row(self.tunnel, AF_INET).is_some_and(|row| row.ForwardingEnabled)
    }

    /// Restarts the hotspot on the tunnel's connection. A hotspot that would
    /// not start there starts on the uplink again.
    fn take(&self) -> Result<(), String> {
        let leaving = || self.host.stopping();
        let hotspot = Hotspot::sharing(&self.adapter, CONNECTION_WAIT)
            .map_err(|error| format!("the mobile hotspot cannot share the tunnel: {error}"))?;
        hotspot
            .stop(&leaving)
            .map_err(|error| format!("the mobile hotspot stays on the uplink: {error}"))?;
        if let Err(error) = hotspot.start(&leaving).and_then(|()| self.await_shared()) {
            if let Err(error) = self.restart_on_uplink() {
                self.host
                    .log(&format!("the mobile hotspot was left off: {error}"));
            }
            return Err(format!(
                "the mobile hotspot did not move onto the tunnel: {error}"
            ));
        }
        self.host.log("the mobile hotspot shares the tunnel");
        Ok(())
    }

    fn await_shared(&self) -> Result<(), String> {
        let until = Instant::now() + SHARE_WAIT;
        while !self.tunnel_shared() {
            if Instant::now() >= until {
                return Err("Windows does not forward from the tunnel".into());
            }
            thread::sleep(POLL);
        }
        Ok(())
    }

    /// Fails while a socket bound to the uplink would be routed by the whole
    /// route table, into the tunnel.
    fn uplink_holds_its_sockets(&self) -> Result<(), String> {
        let until = Instant::now() + FORWARDING_GRACE;
        while let Some(uplink) = self.unconstrained_uplink() {
            if self.host.stopping() {
                break;
            }
            if Instant::now() >= until {
                return Err(format!(
                    "Windows forwards packets on the uplink (interface {uplink}), as Internet Connection Sharing on it does: the connections Egrio opens would come back into the tunnel"
                ));
            }
            thread::sleep(POLL);
        }
        Ok(())
    }

    /// An uplink of a family the tunnel carries on which Windows looks up a
    /// bound socket's route without holding it to the interface.
    fn unconstrained_uplink(&self) -> Option<u32> {
        let (v4, v6) = physical_uplinks(Some(self.tunnel));
        v4.filter(|&uplink| sends_unconstrained(uplink, AF_INET))
            .or_else(|| {
                v6.filter(|&uplink| self.tunnels_v6 && sends_unconstrained(uplink, AF_INET6))
            })
    }

    /// Gives a hotspot on the tunnel back to the uplink.
    fn give_back(&self) {
        if self.host.stopping() || !self.tunnel_shared() || self.settled_state() != HotspotState::On
        {
            return;
        }
        match self.restart_on_uplink() {
            Ok(()) => self.host.log("the mobile hotspot shares the uplink again"),
            Err(error) => self.host.log(&format!(
                "the mobile hotspot was not given back to the uplink: {error}"
            )),
        }
    }

    /// Starts the hotspot on the connection the machine's own traffic leaves
    /// through, stopping it first when it runs.
    fn restart_on_uplink(&self) -> Result<(), String> {
        let (v4, v6) = physical_uplinks(Some(self.tunnel));
        let uplink = v4.or(v6).ok_or("the machine has no uplink")?;
        let hotspot = Hotspot::sharing(&interface_guid_from_index(uplink)?, Duration::ZERO)?;
        let leaving = || self.host.stopping();
        if hotspot_state() != HotspotState::Off {
            hotspot.stop(&leaving)?;
        }
        hotspot.start(&leaving)
    }
}

/// An interface's IP settings for one family; `None` for a family it does
/// not carry.
fn interface_row(interface_index: u32, family: ADDRESS_FAMILY) -> Option<MIB_IPINTERFACE_ROW> {
    let mut row = MIB_IPINTERFACE_ROW::default();
    // SAFETY: a row this function owns, initialized as netioapi.h asks before
    // the family and the interface are set.
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.Family = family;
    row.InterfaceIndex = interface_index;
    // SAFETY: as above.
    (unsafe { GetIpInterfaceEntry(&mut row) } == ERROR_SUCCESS).then_some(row)
}

/// Whether Windows routes a socket bound to the interface by the whole route
/// table. Strong host sends hold it to the interface's own routes; weak host
/// sends do not, and neither does an interface that forwards.
fn sends_unconstrained(interface_index: u32, family: ADDRESS_FAMILY) -> bool {
    interface_row(interface_index, family)
        .is_some_and(|row| row.ForwardingEnabled || row.WeakHostSend)
}
