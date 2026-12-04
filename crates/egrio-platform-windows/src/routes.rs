use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use egrio_runtime::{family_capture_prefixes, IpPrefix};

/// Capture route on the Wintun interface, IPv4 or IPv6. An unspecified gateway
/// (`0.0.0.0` or `::`) denotes an on-link route on the interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WindowsWintunRoute {
    pub prefix: IpPrefix,
    pub gateway: IpAddr,
    pub interface_index: u32,
    pub metric: u32,
}

/// The canonical CIDR key (`destination/prefix-length`) identifying a capture
/// route in the reconciler's desired and observed resource sets.
pub(crate) fn windows_wintun_route_cidr_key(destination: IpAddr, prefix_length: u8) -> String {
    format!("{destination}/{prefix_length}")
}

impl WindowsWintunRoute {
    pub(crate) fn on_link(prefix: IpPrefix, interface_index: u32, metric: u32) -> Self {
        let gateway = match prefix.address {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        Self {
            prefix,
            gateway,
            interface_index,
            metric,
        }
    }

    /// This capture route's canonical CIDR key.
    pub(crate) fn cidr_key(&self) -> String {
        windows_wintun_route_cidr_key(self.prefix.address, self.prefix.prefix_len)
    }
}

/// The four `/2` quarters of the IPv4 space minus `excluded`, pointed at the
/// Wintun interface. Each `/2` is more specific than the OS `/0` default, and
/// any more specific on-link or LAN route still wins over it.
pub(crate) fn windows_wintun_ipv4_capture_routes(
    interface_index: u32,
    metric: u32,
    excluded: &[IpPrefix],
) -> Result<Vec<WindowsWintunRoute>, String> {
    let roots = [0, 64, 128, 192].map(|first| IpPrefix {
        address: IpAddr::V4(Ipv4Addr::new(first, 0, 0, 0)),
        prefix_len: 2,
    });
    capture_routes_for_roots(&roots, interface_index, metric, excluded)
}

/// Split-default IPv6 capture prefix length. Two `/1` routes (`::/1` and
/// `8000::/1`) cover the whole IPv6 space and win over the OS `::/0` default,
/// while any more-specific on-link route (link-local `fe80::/10`, a LAN prefix)
/// stays more specific and keeps egressing the physical adapter.
const WINDOWS_WINTUN_IPV6_CAPTURE_PREFIX_LENGTH: u8 = 1;

/// The `::/1` + `8000::/1` capture routes minus `excluded`, pointed at the
/// Wintun interface, so the rest of global IPv6 is pulled into the tunnel
/// (mirrors [`windows_wintun_ipv4_capture_routes`]).
pub(crate) fn windows_wintun_ipv6_capture_routes(
    interface_index: u32,
    metric: u32,
    excluded: &[IpPrefix],
) -> Result<Vec<WindowsWintunRoute>, String> {
    let roots = [
        Ipv6Addr::UNSPECIFIED,
        Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0),
    ]
    .map(|address| IpPrefix {
        address: IpAddr::V6(address),
        prefix_len: WINDOWS_WINTUN_IPV6_CAPTURE_PREFIX_LENGTH,
    });
    capture_routes_for_roots(&roots, interface_index, metric, excluded)
}

fn capture_routes_for_roots(
    roots: &[IpPrefix],
    interface_index: u32,
    metric: u32,
    excluded: &[IpPrefix],
) -> Result<Vec<WindowsWintunRoute>, String> {
    Ok(family_capture_prefixes(roots, excluded)?
        .into_iter()
        .map(|prefix| WindowsWintunRoute::on_link(prefix, interface_index, metric))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefix(text: &str) -> IpPrefix {
        text.parse().unwrap()
    }

    #[test]
    fn ipv4_capture_routes_are_reversible_for_adapter_index() {
        let routes = windows_wintun_ipv4_capture_routes(42, 3, &[]).unwrap();

        assert_eq!(routes.len(), 4);
        assert_eq!(routes[0].prefix, prefix("0.0.0.0/2"));
        assert_eq!(routes[1].prefix, prefix("64.0.0.0/2"));
        assert_eq!(routes[2].prefix, prefix("128.0.0.0/2"));
        assert_eq!(routes[3].prefix, prefix("192.0.0.0/2"));
        assert!(routes.iter().all(|route| {
            route.gateway == IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                && route.interface_index == 42
                && route.metric == 3
        }));
    }

    #[test]
    fn ipv6_capture_routes_split_the_default_over_the_wintun_interface() {
        let routes = windows_wintun_ipv6_capture_routes(42, 3, &[]).unwrap();

        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].prefix, prefix("::/1"));
        assert_eq!(routes[1].prefix, prefix("8000::/1"));
        assert!(routes.iter().all(|route| {
            route.gateway == IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                && route.interface_index == 42
                && route.metric == 3
        }));
    }

    #[test]
    fn capture_routes_have_canonical_cidr_keys() {
        let v4 = windows_wintun_ipv4_capture_routes(42, 1, &[])
            .unwrap()
            .iter()
            .map(WindowsWintunRoute::cidr_key)
            .collect::<Vec<_>>();
        assert_eq!(
            v4,
            ["0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2"]
        );

        let v6 = windows_wintun_ipv6_capture_routes(42, 1, &[])
            .unwrap()
            .iter()
            .map(WindowsWintunRoute::cidr_key)
            .collect::<Vec<_>>();
        assert_eq!(v6, ["::/1", "8000::/1"]);
    }

    #[test]
    fn an_exclusion_splits_its_quarter_and_leaves_the_rest_whole() {
        let routes = windows_wintun_ipv4_capture_routes(42, 1, &[prefix("100.64.0.0/10")])
            .unwrap()
            .iter()
            .map(WindowsWintunRoute::cidr_key)
            .collect::<Vec<_>>();
        assert_eq!(
            routes,
            [
                "0.0.0.0/2",
                "64.0.0.0/3",
                "96.0.0.0/6",
                "100.0.0.0/10",
                "100.128.0.0/9",
                "101.0.0.0/8",
                "102.0.0.0/7",
                "104.0.0.0/5",
                "112.0.0.0/4",
                "128.0.0.0/2",
                "192.0.0.0/2",
            ]
        );
    }

    #[test]
    fn ipv6_splits_alike() {
        let v6 = windows_wintun_ipv6_capture_routes(
            7,
            1,
            &[prefix("fd7a:115c:a1e0::/48"), prefix("10.0.0.0/8")],
        )
        .unwrap();
        assert_eq!(v6.len(), 1 + 47);
        assert!(v6.iter().all(|route| route.interface_index == 7));
    }

    #[test]
    fn too_many_routes_are_refused() {
        let hosts = (0..64)
            .map(|index| prefix(&format!("2001:db8:{index:x}::1/128")))
            .collect::<Vec<_>>();
        assert!(windows_wintun_ipv6_capture_routes(7, 1, &hosts).is_err());
    }
}
