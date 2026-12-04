//! The routes into the tunnel, added and removed through a routing socket
//! (`route_socket.rs`) the way route(8) would. Each family's address space
//! but its first /8 goes into the utun as interface routes (1.0.0.0/8,
//! 2.0.0.0/7 ... 128.0.0.0/1; 100::/8 ... 8000::/1): more specific than the
//! physical default routes, which stay the primary service's with its
//! multicast, broadcast and on-link routes, and less specific than any other.
//! A route at the all-zero address would break the Core's egress: XNU takes
//! the most specific route covering 0.0.0.0 (or ::) for the default
//! (bsd/net/route.c `node_lookup_default`, `SA_DEFAULT` ignores the mask), so
//! with 0.0.0.0/1 in the utun a socket bound to the physical interface
//! (`IP_BOUND_IF`) finds no route at all. 0.0.0.0/8 is "this network" and
//! ::/8 holds the unspecified, loopback and other reserved addresses, none of
//! them a destination to relay.
//!
//! An excluded prefix is cut out of these routes (`capture_prefixes`): the
//! route that holds it is halved down to it, so an excluded destination
//! matches no route into the utun and keeps the route the system has, the
//! physical default, an on-link network or another tunnel's route, and
//! follows it as the network changes. A route of its own through the physical
//! router would be more specific than another tunnel's wider route over it
//! (an overlay VPN's 100.64.0.0/10) and take that tunnel's traffic to the router.
//! When the exclusions change, the new routes go in before the stale ones go,
//! so a captured destination always has a route into the utun.
//!
//! The Core's fake-IP pool and its IPv6 projection are rejected on each
//! physical interface with an address of their family, by routes scoped to it
//! (`route_socket.rs`): a socket bound to a physical interface that got a fake
//! IP from the system's resolver (the tunnel's) then fails its connect at once
//! instead of waiting for a peer that is not there, as the firewall makes it
//! on Windows and Linux, and a program bound to a physical
//! interface can turn to another way of resolving. Unbound sockets keep the
//! utun's route to the pool. The session follows the interfaces and their
//! addresses (`session.rs`); a route whose interface gets another address
//! keeps failing connects at once. A
//! reject route that cannot be added leaves that interface's connects to time
//! out and does not fail the tunnel.
//!
//! A route the session added survives the service process, so every route
//! is recorded in a state file under /var/run (emptied at boot) before it is
//! added and dropped from it after it is removed; the service removes what a
//! previous process left there before it changes anything.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use egrio_runtime::{family_capture_prefixes, IpPrefix};
use serde::{Deserialize, Serialize};

use super::route_socket::{self, Kind, PhysicalInterface};

const STATE_FILE: &str = "/var/run/egrio-tun-routes.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Route {
    destination: IpPrefix,
    interface: String,
    /// Rejected for sockets bound to `interface`, rather than routed into
    /// it; recorded only when set.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    reject: bool,
}

impl Route {
    fn kind(&self) -> Kind {
        if self.reject {
            Kind::RejectScoped
        } else {
            Kind::Interface
        }
    }
}

impl std::fmt::Display for Route {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let how = if self.reject { "rejected on" } else { "via" };
        write!(formatter, "{} {how} {}", self.destination, self.interface)
    }
}

#[derive(Debug)]
pub(super) struct TunnelRoutes<T: Table = Kernel> {
    interface: String,
    prefixes: Vec<IpPrefix>,
    fake_ip_prefixes: Vec<IpPrefix>,
    installed: Vec<Route>,
    table: T,
}

impl TunnelRoutes {
    /// The routes into the utun `interface`, less the excluded `prefixes`,
    /// with `fake_ip_prefixes` rejected on the physical interfaces.
    pub(super) fn new(
        interface: &str,
        prefixes: Vec<IpPrefix>,
        fake_ip_prefixes: Vec<IpPrefix>,
    ) -> Self {
        Self {
            interface: interface.into(),
            prefixes,
            fake_ip_prefixes,
            installed: Vec::new(),
            table: Kernel,
        }
    }
}

impl<T: Table> TunnelRoutes<T> {
    /// Replaces the excluded prefixes and the fake-IP prefixes, committing
    /// them to `self` only once the routing table has accepted the change.
    pub(super) fn set_prefixes(
        &mut self,
        prefixes: Vec<IpPrefix>,
        fake_ip_prefixes: Vec<IpPrefix>,
    ) -> Result<(), String> {
        let mut wanted = captured(&self.interface, &prefixes)?;
        wanted.extend(rejected(&fake_ip_prefixes));
        self.bring_to(&wanted)?;
        self.prefixes = prefixes;
        self.fake_ip_prefixes = fake_ip_prefixes;
        Ok(())
    }

    /// Makes the routing table hold exactly the routes into the utun less the
    /// exclusions and the fake-IP pool's rejection on the physical interfaces
    /// up now: the missing ones first, then without the stale ones, and
    /// re-ensures existing scoped reject routes that XNU may have purged
    /// across a rapid interface address drop/restore.
    pub(super) fn reconcile(&mut self) -> Result<(), String> {
        let mut wanted = captured(&self.interface, &self.prefixes)?;
        wanted.extend(rejected(&self.fake_ip_prefixes));
        self.bring_to(&wanted)?;
        for route in &self.installed {
            if route.reject {
                self.table.ensure(route);
            }
        }
        Ok(())
    }

    /// Brings what is installed to `wanted`. When a route into the utun
    /// cannot be added, the stale ones stay: among them are the routes that
    /// carry what the missing one was to take over, and whoever asked for
    /// the change puts the prefixes before it back.
    fn bring_to(&mut self, wanted: &[Route]) -> Result<(), String> {
        let missing: Vec<Route> = wanted
            .iter()
            .filter(|route| !self.installed.contains(route))
            .cloned()
            .collect();
        let mut failures = Vec::new();
        if !missing.is_empty() {
            // Persist the union once before kernel mutation so a crash mid-batch
            // still cleans every candidate route on the next service start.
            let mut planned = self.installed.clone();
            planned.extend(missing.iter().cloned());
            self.table.record(&planned)?;
            for route in missing {
                match self.table.add(&route) {
                    Ok(()) => self.installed.push(route),
                    Err(error) => {
                        if route.reject {
                            log::warn!("macOS TUN {error}");
                        } else {
                            failures.push(error);
                        }
                    }
                }
            }
        }
        if !failures.is_empty() {
            self.table.record(&self.installed)?;
            return Err(failures.join("; "));
        }
        remove_except(&mut self.table, &mut self.installed, wanted)
    }
}

impl<T: Table> Drop for TunnelRoutes<T> {
    fn drop(&mut self) {
        if let Err(error) = remove_except(&mut self.table, &mut self.installed, &[]) {
            log::warn!("macOS TUN route cleanup: {error}");
        }
    }
}

/// Removes the routes a previous service process recorded and did not
/// remove.
pub(super) fn remove_leftovers() -> Result<(), String> {
    restore_recorded(Path::new(STATE_FILE), &mut Kernel)
}

fn restore_recorded(path: &Path, table: &mut impl Table) -> Result<(), String> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("read {}: {error}", path.display())),
    };
    let mut routes = match serde_json::from_slice(&bytes) {
        Ok(routes) => routes,
        Err(error) => {
            let aside = path.with_extension("json.unreadable");
            std::fs::rename(path, &aside)
                .map_err(|e| format!("set aside {}: {e}", path.display()))?;
            log::warn!("macOS TUN: unrecognized route record at {}: {error}; previous routes could not be identified", aside.display());
            return Ok(());
        }
    };
    remove_except(table, &mut routes, &[])
}

fn remove_except(
    table: &mut impl Table,
    installed: &mut Vec<Route>,
    keep: &[Route],
) -> Result<(), String> {
    let mut errors = Vec::new();
    for i in (0..installed.len()).rev() {
        let route = &installed[i];
        if !keep.contains(route) {
            match table.remove(route) {
                Ok(()) => {
                    installed.remove(i);
                }
                Err(error) => errors.push(error),
            }
        }
    }
    table.record(installed)?;
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

/// Each family's address space but its first /8 less `excluded`, into the
/// utun `interface`: before exclusions, the prefix of length 8 - i starts at
/// the value 1 << i in the first byte.
fn captured(interface: &str, excluded: &[IpPrefix]) -> Result<Vec<Route>, String> {
    let ipv4 = (0..8u8)
        .map(|bit| IpPrefix {
            address: IpAddr::V4(Ipv4Addr::new(1 << bit, 0, 0, 0)),
            prefix_len: 8 - bit,
        })
        .collect::<Vec<_>>();
    let ipv6 = (0..8u8)
        .map(|bit| IpPrefix {
            address: IpAddr::V6(Ipv6Addr::new(
                u16::from(1u8 << bit) << 8,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            )),
            prefix_len: 8 - bit,
        })
        .collect::<Vec<_>>();
    let mut routes = Vec::new();
    for roots in [ipv4, ipv6] {
        routes.extend(
            family_capture_prefixes(&roots, excluded)?
                .into_iter()
                .map(|destination| Route {
                    destination,
                    interface: interface.into(),
                    reject: false,
                }),
        );
    }
    Ok(routes)
}

/// `fake_ip_prefixes` rejected on the physical interfaces up now; none when
/// the interfaces cannot be listed.
fn rejected(fake_ip_prefixes: &[IpPrefix]) -> Vec<Route> {
    if fake_ip_prefixes.is_empty() {
        return Vec::new();
    }
    match route_socket::physical_interfaces() {
        Ok(interfaces) => reject_routes(&interfaces, fake_ip_prefixes),
        Err(error) => {
            log::warn!("macOS TUN cannot list the physical interfaces: {error}");
            Vec::new()
        }
    }
}

/// Each of `prefixes` rejected on each of `interfaces` with an address of its
/// family.
fn reject_routes(interfaces: &[PhysicalInterface], prefixes: &[IpPrefix]) -> Vec<Route> {
    interfaces
        .iter()
        .flat_map(|interface| {
            prefixes
                .iter()
                .filter(|prefix| interface.carries(prefix))
                .map(|destination| Route {
                    destination: *destination,
                    interface: interface.name.clone(),
                    reject: true,
                })
        })
        .collect()
}

/// Where a session's routes are added and removed, and where those it has
/// installed are recorded.
pub(super) trait Table {
    fn add(&mut self, route: &Route) -> Result<(), String>;
    /// Ensures an already-recorded scoped route still exists in the kernel
    /// after an interface address flap; `AlreadyExists` is expected.
    fn ensure(&mut self, _route: &Route) {}
    /// A route that is gone already is what removal wants.
    fn remove(&mut self, route: &Route) -> Result<(), String>;
    fn record(&mut self, installed: &[Route]) -> Result<(), String>;
}

/// The system's routing table, and the state file.
#[derive(Debug)]
pub(super) struct Kernel;

impl Table for Kernel {
    fn add(&mut self, route: &Route) -> Result<(), String> {
        route_socket::add(route.destination, &route.interface, route.kind())
            .map_err(|error| format!("add the route {route}: {error}"))
    }

    fn ensure(&mut self, route: &Route) {
        match route_socket::add(route.destination, &route.interface, route.kind()) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => log::warn!("macOS TUN ensure the route {route}: {error}"),
        }
    }

    fn remove(&mut self, route: &Route) -> Result<(), String> {
        match route_socket::delete(route.destination, &route.interface, route.kind()) {
            Ok(()) => Ok(()),
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    || matches!(e.raw_os_error(), Some(libc::ESRCH | libc::ENXIO)) =>
            {
                Ok(())
            }
            Err(e) => Err(format!("delete the route {route}: {e}")),
        }
    }

    fn record(&mut self, installed: &[Route]) -> Result<(), String> {
        let path = Path::new(STATE_FILE);
        if installed.is_empty() {
            return match std::fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!("remove {STATE_FILE}: {e}")),
            };
        }
        let bytes = serde_json::to_vec(installed).map_err(|e| e.to_string())?;
        let temp = path.with_extension("json.tmp");
        std::fs::write(&temp, bytes)
            .and_then(|()| std::fs::rename(&temp, path))
            .map_err(|e| format!("write {STATE_FILE}: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefix(text: &str) -> IpPrefix {
        text.parse().unwrap()
    }

    fn keys(routes: &[Route]) -> Vec<String> {
        routes.iter().map(ToString::to_string).collect()
    }

    /// A routing table that takes every route but those to `refused`.
    #[derive(Debug, Default)]
    struct Fake {
        routes: Vec<Route>,
        refused: Vec<IpPrefix>,
        cannot_remove: Option<IpPrefix>,
        recorded: Vec<Route>,
    }

    impl Table for Fake {
        fn add(&mut self, route: &Route) -> Result<(), String> {
            if self.refused.contains(&route.destination) {
                return Err(format!("add the route {route}: refused"));
            }
            self.routes.push(route.clone());
            Ok(())
        }

        fn remove(&mut self, route: &Route) -> Result<(), String> {
            if self.cannot_remove == Some(route.destination) {
                return Err(format!("delete {route}"));
            }
            self.routes.retain(|installed| installed != route);
            Ok(())
        }

        fn record(&mut self, installed: &[Route]) -> Result<(), String> {
            self.recorded = installed.to_vec();
            Ok(())
        }
    }

    #[test]
    fn unreadable_record_is_set_aside_without_touching_routes() {
        let dir =
            std::env::temp_dir().join(format!("egrio-unreadable-routes-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("routes.json");
        std::fs::write(&path, b"{broken").unwrap();
        let routes = captured("utun4", &[]).unwrap();
        let mut table = Fake {
            routes: routes.clone(),
            ..Fake::default()
        };
        restore_recorded(&path, &mut table).unwrap();
        restore_recorded(&path, &mut table).unwrap();
        assert_eq!(
            std::fs::read(path.with_extension("json.unreadable")).unwrap(),
            b"{broken"
        );
        assert_eq!(table.routes, routes);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_exclusion_retries_the_route_the_kernel_kept() {
        let before = captured("utun4", &[]).unwrap();
        let mut installed = before.clone();
        let mut table = Fake {
            routes: before.clone(),
            cannot_remove: Some(before[0].destination),
            ..Default::default()
        };
        assert!(remove_except(&mut table, &mut installed, &before[1..]).is_err());
        assert_eq!(table.recorded, before);
        table.cannot_remove = None;
        remove_except(&mut table, &mut installed, &before[1..]).unwrap();
        assert_eq!(table.recorded, before[1..]);
        assert_eq!(table.routes, installed);
    }

    /// The routes of the exclusions before stay until every route of the
    /// next ones is in: where one of those cannot be added, what it was to
    /// carry keeps the routes that carry it now, and putting the exclusions
    /// before it back leaves the session as it was.
    #[test]
    fn a_route_that_cannot_be_added_leaves_the_stale_ones_in() {
        let sorted = |routes: &[Route]| {
            let mut keys = keys(routes);
            keys.sort();
            keys
        };
        let excluded = vec![prefix("100.64.0.0/10")];
        let mut routes = TunnelRoutes {
            interface: "utun4".into(),
            prefixes: excluded.clone(),
            fake_ip_prefixes: Vec::new(),
            installed: Vec::new(),
            table: Fake::default(),
        };
        let before = captured("utun4", &excluded).unwrap();
        routes.bring_to(&before).unwrap();
        assert_eq!(sorted(&routes.table.routes), sorted(&before));

        // Without the exclusion 64.0.0.0/2 goes in whole, and is refused.
        let whole = captured("utun4", &[]).unwrap();
        routes.table.refused = vec![prefix("64.0.0.0/2")];
        let error = routes.bring_to(&whole).unwrap_err();
        assert!(error.contains("64.0.0.0/2"), "{error}");
        assert_eq!(sorted(&routes.table.routes), sorted(&before));
        assert_eq!(sorted(&routes.installed), sorted(&before));
        routes.bring_to(&before).unwrap();
        assert_eq!(sorted(&routes.table.routes), sorted(&before));

        // Taken, it replaces the routes around the exclusion.
        routes.table.refused.clear();
        routes.bring_to(&whole).unwrap();
        assert_eq!(sorted(&routes.table.routes), sorted(&whole));
    }

    #[test]
    fn all_but_the_first_slash_8_goes_into_the_utun() {
        let expected: Vec<String> = [
            "1.0.0.0/8",
            "2.0.0.0/7",
            "4.0.0.0/6",
            "8.0.0.0/5",
            "16.0.0.0/4",
            "32.0.0.0/3",
            "64.0.0.0/2",
            "128.0.0.0/1",
            "100::/8",
            "200::/7",
            "400::/6",
            "800::/5",
            "1000::/4",
            "2000::/3",
            "4000::/2",
            "8000::/1",
        ]
        .iter()
        .map(|prefix| format!("{prefix} via utun4"))
        .collect();
        assert_eq!(keys(&captured("utun4", &[]).unwrap()), expected);
    }

    /// Excluding a tailnet leaves it to the other tunnel's wider route: no
    /// route into the utun covers it, and none goes through a router.
    #[test]
    fn an_exclusion_is_a_hole_in_the_routes_into_the_utun() {
        let excluded = [prefix("100.64.1.0/24"), prefix("100.100.0.0/16")];
        let routes = captured("utun4", &excluded).unwrap();
        assert!(routes.iter().all(|route| route.interface == "utun4"));
        for probe in ["100.64.1.20", "100.100.100.100"] {
            let address = probe.parse().unwrap();
            assert!(
                routes
                    .iter()
                    .all(|route| !route.destination.contains(address)),
                "{probe} stays out of the utun"
            );
        }
        for probe in [
            "100.64.0.1",
            "100.64.2.1",
            "64.0.0.1",
            "127.0.0.1",
            "1.1.1.1",
        ] {
            let address = probe.parse().unwrap();
            assert_eq!(
                routes
                    .iter()
                    .filter(|route| route.destination.contains(address))
                    .count(),
                1,
                "{probe} goes into the utun once"
            );
        }
        let untouched = captured("utun4", &[]).unwrap();
        for root in untouched
            .iter()
            .filter(|route| route.destination != prefix("64.0.0.0/2"))
        {
            assert!(routes.contains(root), "{root} is not split");
        }
    }

    #[test]
    fn the_fake_ip_pool_is_rejected_on_each_physical_interface_of_its_family() {
        assert!(rejected(&[]).is_empty());
        let pool = [
            prefix("198.18.0.0/16"),
            prefix("fd11:5ca1:ab1e:1::c612:0/112"),
        ];
        let interface = |name: &str, ipv4, ipv6| PhysicalInterface {
            name: name.into(),
            ipv4,
            ipv6,
        };
        let routes = reject_routes(
            &[
                interface("en0", true, true),
                interface("en1", true, false),
                interface("en2", false, true),
            ],
            &pool,
        );
        let listed = routes
            .iter()
            .map(|route| {
                assert_eq!(route.kind(), Kind::RejectScoped);
                route.to_string()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            listed,
            [
                "198.18.0.0/16 rejected on en0",
                "fd11:5ca1:ab1e:1::c612:0/112 rejected on en0",
                "198.18.0.0/16 rejected on en1",
                "fd11:5ca1:ab1e:1::c612:0/112 rejected on en2",
            ]
        );
    }

    #[test]
    fn only_a_reject_route_records_its_flag() {
        let routes = [
            Route {
                destination: prefix("128.0.0.0/1"),
                interface: "utun4".into(),
                reject: false,
            },
            Route {
                destination: prefix("198.18.0.0/16"),
                interface: "en0".into(),
                reject: true,
            },
        ];
        let text = serde_json::to_string(&routes).unwrap();
        assert_eq!(text.matches("reject").count(), 1, "{text}");
        let read: Vec<Route> = serde_json::from_str(&text).unwrap();
        assert_eq!(read, routes);
        assert_eq!(read[0].kind(), Kind::Interface);
    }

    #[test]
    fn an_exclusion_set_that_splits_too_far_is_refused() {
        let hosts = (0..64)
            .map(|index| prefix(&format!("2001:db8:{index:x}::1/128")))
            .collect::<Vec<_>>();
        assert!(captured("utun4", &hosts).is_err());
    }

    #[test]
    fn failed_set_prefixes_leaves_stored_prefixes_unchanged_for_later_reconcile() {
        let initial = vec![prefix("100.64.0.0/10")];
        let mut routes = TunnelRoutes {
            interface: "utun4".into(),
            prefixes: initial.clone(),
            fake_ip_prefixes: Vec::new(),
            installed: Vec::new(),
            table: Fake::default(),
        };
        routes.reconcile().unwrap();
        let before = routes.table.routes.clone();

        // Refusing an added route fails set_prefixes and must not keep the
        // rejected prefixes for a subsequent InterfaceWatcher reconcile().
        routes.table.refused = vec![prefix("64.0.0.0/2")];
        assert!(routes.set_prefixes(Vec::new(), Vec::new()).is_err());
        assert_eq!(routes.prefixes, initial);

        routes.table.refused.clear();
        routes.reconcile().unwrap();
        assert_eq!(routes.table.routes, before);
    }
}
