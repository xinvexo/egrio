//! The leak-protection filter plan: which filters a tunnel's settings ask
//! for, as data, before any of it reaches the filtering engine.

use std::net::{IpAddr, Ipv6Addr};

use egrio_runtime::IpPrefix;

use super::{
    WfpCondition, WindowsFirewallKillSwitchAction, WindowsFirewallKillSwitchFilterPlan,
    WindowsFirewallKillSwitchFilterPlanInput, WindowsFirewallKillSwitchFilterSpec,
    WindowsFirewallKillSwitchLayer, WindowsFirewallSublayerKind,
};

/// The interface types of physical uplinks (`MIB_IF_ROW2.Type`, Ipifcons.h):
/// Ethernet (6), PPP (23), Wi-Fi (71), WiMax (237), and mobile broadband
/// (243, 244). Wintun adapters, Egrio's and other VPNs', are none of them.
pub(super) const UPLINK_INTERFACE_TYPES: [u32; 6] = [6, 23, 71, 237, 243, 244];

/// The filters that keep what the tunnel captures from leaking around it
/// while it runs, and nothing more: DNS outside the tunnel, IPv6 the tunnel
/// does not carry, and connects to fake IPs outside it. What other software
/// sends outside the tunnel on purpose (another VPN's own connections, a
/// socket bound to an interface) passes. The dynamic session holding them
/// ends with the tunnel, so a stopped or crashed Egrio leaves the network as
/// it is without Egrio.
pub fn windows_firewall_kill_switch_filter_plan(
    input: WindowsFirewallKillSwitchFilterPlanInput,
) -> WindowsFirewallKillSwitchFilterPlan {
    let mut filters = Vec::new();
    let mut blockers = Vec::new();
    let families = |v6: bool| {
        if v6 {
            vec![
                WindowsFirewallKillSwitchLayer::AleAuthConnectV4,
                WindowsFirewallKillSwitchLayer::AleAuthConnectV6,
            ]
        } else {
            vec![WindowsFirewallKillSwitchLayer::AleAuthConnectV4]
        }
    };
    let tunneled = families(input.ipv6.tunnels_v6());
    let app_paths = normalized_app_paths(&input.protected_app_paths);

    if app_paths.is_empty() {
        blockers.push(
            "Windows leak protection requires at least one protected Egrio executable path".into(),
        );
    }
    // Egrio resolves the names of its nodes and DNS servers through the
    // uplink's resolvers itself.
    for app_path in app_paths {
        for &layer in &tunneled {
            filters.push(WindowsFirewallKillSwitchFilterSpec {
                key: format!(
                    "permit-dns-app-{}-{}",
                    layer.key_suffix(),
                    stable_key_fragment(&app_path)
                ),
                name: format!("Permit Egrio app DNS egress on {}", layer.display_name()),
                sublayer: WindowsFirewallSublayerKind::DnsLeakPrevention,
                layer,
                action: WindowsFirewallKillSwitchAction::Permit,
                weight: 30_000,
                conditions: vec![
                    WfpCondition::AppIdFromPath(app_path.clone()),
                    WfpCondition::RemotePort(53),
                ],
                rationale: "Egrio resolves its nodes and DNS servers through the uplink's resolvers"
                    .into(),
            });
        }
    }

    let interface_index = input.wintun_interface_index;
    for &layer in &tunneled {
        filters.push(WindowsFirewallKillSwitchFilterSpec {
            key: format!(
                "permit-wintun-if-{}-{}",
                layer.key_suffix(),
                interface_index
            ),
            name: format!(
                "Permit Wintun interface traffic on {}",
                layer.display_name()
            ),
            sublayer: WindowsFirewallSublayerKind::Traffic,
            layer,
            action: WindowsFirewallKillSwitchAction::Permit,
            weight: 20_000,
            conditions: vec![WfpCondition::InterfaceIndex(interface_index)],
            rationale: "Traffic routed into the Wintun adapter reaches the Core, fake IPs included"
                .into(),
        });
    }

    // A fake IP means something only to the Core. A socket that bypasses the
    // tunnel (bound to the physical interface) gets one from the system
    // resolver like every other; blocked, its connect fails at once and a
    // client with an independent DNS bootstrap can recover, where it
    // would otherwise wait for a peer that is not there. The Wintun permit
    // above lets the tunnel's own traffic to them by.
    for &prefix in &input.fake_ip_prefixes {
        let layer = layer_of(prefix.address);
        if !tunneled.contains(&layer) {
            continue;
        }
        filters.push(WindowsFirewallKillSwitchFilterSpec {
            key: format!(
                "block-fake-ip-{}-{}",
                stable_key_fragment(&prefix.to_string()),
                layer.key_suffix()
            ),
            name: format!(
                "Block fake IPs {prefix} outside the tunnel on {}",
                layer.display_name()
            ),
            sublayer: WindowsFirewallSublayerKind::Traffic,
            layer,
            action: WindowsFirewallKillSwitchAction::Block,
            weight: 12_000,
            conditions: vec![WfpCondition::RemoteAddress(prefix)],
            rationale: "Outside the tunnel a fake IP reaches nothing; the connect fails at once"
                .into(),
        });
    }

    // IPv6 the tunnel does not carry would leave by a physical uplink:
    // blocked on physical uplinks, while coexisting virtual adapters
    // (`IF_TYPE_PROP_VIRTUAL`), loopback, link-local/multicast (DHCPv6, router
    // advertisements, LAN discovery), unique-local `fc00::/7` (when LAN bypass
    // is enabled) and excluded destinations pass.
    if input.ipv6.blocks_v6() {
        let layer = WindowsFirewallKillSwitchLayer::AleAuthConnectV6;
        let mut permit = |key: String, name: String, weight, prefix: IpPrefix, rationale: &str| {
            filters.push(WindowsFirewallKillSwitchFilterSpec {
                key,
                name,
                sublayer: WindowsFirewallSublayerKind::Traffic,
                layer,
                action: WindowsFirewallKillSwitchAction::Permit,
                weight,
                conditions: vec![WfpCondition::RemoteAddress(prefix)],
                rationale: rationale.into(),
            })
        };
        permit(
            "permit-loopback-ale-auth-connect-v6".into(),
            "Permit IPv6 loopback traffic on ALE_AUTH_CONNECT_V6".into(),
            25_000,
            IpPrefix {
                address: IpAddr::V6(Ipv6Addr::LOCALHOST),
                prefix_len: 128,
            },
            "IPv6 loopback stays on the host",
        );
        if input.allow_lan {
            permit(
                "permit-lan-unique-local-ale-auth-connect-v6".into(),
                "Permit LAN fc00::/7 on ALE_AUTH_CONNECT_V6".into(),
                15_000,
                IpPrefix {
                    address: IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)),
                    prefix_len: 7,
                },
                "Unique-local IPv6 stays on private networks when LAN access is allowed",
            );
        }
        for (fragment, prefix) in [
            (
                "link-local",
                IpPrefix {
                    address: IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)),
                    prefix_len: 10,
                },
            ),
            (
                "multicast",
                IpPrefix {
                    address: IpAddr::V6(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0)),
                    prefix_len: 8,
                },
            ),
        ] {
            permit(
                format!("permit-lan-{fragment}-ale-auth-connect-v6"),
                format!("Permit LAN {prefix} on ALE_AUTH_CONNECT_V6"),
                15_000,
                prefix,
                "Link-local and multicast IPv6 cannot route to the internet",
            );
        }
        for &prefix in input
            .excluded_prefixes
            .iter()
            .filter(|prefix| prefix.address.is_ipv6())
        {
            permit(
                format!(
                    "permit-excluded-{}-ale-auth-connect-v6",
                    stable_key_fragment(&prefix.to_string())
                ),
                format!("Permit excluded destination {prefix} on ALE_AUTH_CONNECT_V6"),
                15_000,
                prefix,
                "Excluded destinations are routed outside the tunnel on purpose",
            );
        }
        filters.push(WindowsFirewallKillSwitchFilterSpec {
            key: "block-ipv6-ale-auth-connect-v6".into(),
            name: "Block IPv6 the tunnel does not carry on ALE_AUTH_CONNECT_V6".into(),
            sublayer: WindowsFirewallSublayerKind::Traffic,
            layer,
            action: WindowsFirewallKillSwitchAction::Block,
            weight: 1_000,
            conditions: UPLINK_INTERFACE_TYPES
                .into_iter()
                .map(WfpCondition::InterfaceType)
                .collect(),
            rationale: "No IPv6 enters the tunnel, so none may leave by a physical uplink".into(),
        });
    }

    // Windows' resolver asks every interface's DNS servers at once; without
    // this block each query also leaves by the physical network, and an
    // answer from there would bypass the fake IPs. DNS to excluded
    // destinations and LAN resolvers is blocked too. Only the physical
    // uplinks: DNS another VPN sends into its own adapter goes to that VPN's
    // resolver. Consecutive conditions on one field are ORed (FWPM_FILTER0).
    for layer in families(input.ipv6.guards_v6_dns()) {
        let mut conditions = vec![WfpCondition::RemotePort(53)];
        conditions.extend(
            UPLINK_INTERFACE_TYPES
                .into_iter()
                .map(WfpCondition::InterfaceType),
        );
        filters.push(WindowsFirewallKillSwitchFilterSpec {
            key: format!("block-dns-leak-{}", layer.key_suffix()),
            name: format!("Block DNS leaks on {}", layer.display_name()),
            sublayer: WindowsFirewallSublayerKind::DnsLeakPrevention,
            layer,
            action: WindowsFirewallKillSwitchAction::Block,
            weight: 1_000,
            conditions,
            rationale:
                "DNS to remote port 53 by a physical uplink goes through the tunnel or is Egrio's own"
                    .into(),
        });
    }

    WindowsFirewallKillSwitchFilterPlan {
        production_ready: blockers.is_empty(),
        filters,
        blockers,
    }
}

fn layer_of(address: IpAddr) -> WindowsFirewallKillSwitchLayer {
    match address {
        IpAddr::V4(_) => WindowsFirewallKillSwitchLayer::AleAuthConnectV4,
        IpAddr::V6(_) => WindowsFirewallKillSwitchLayer::AleAuthConnectV6,
    }
}

impl WindowsFirewallKillSwitchLayer {
    fn key_suffix(self) -> &'static str {
        match self {
            WindowsFirewallKillSwitchLayer::AleAuthConnectV4 => "ale-auth-connect-v4",
            WindowsFirewallKillSwitchLayer::AleAuthConnectV6 => "ale-auth-connect-v6",
        }
    }

    fn display_name(self) -> &'static str {
        match self {
            WindowsFirewallKillSwitchLayer::AleAuthConnectV4 => "ALE_AUTH_CONNECT_V4",
            WindowsFirewallKillSwitchLayer::AleAuthConnectV6 => "ALE_AUTH_CONNECT_V6",
        }
    }
}

fn normalized_app_paths(app_paths: &[String]) -> Vec<String> {
    let mut app_paths = app_paths
        .iter()
        .map(|path| path.trim())
        .filter(|path| !path.is_empty())
        .map(str::to_string)
        .collect::<Vec<_>>();
    app_paths.sort();
    app_paths.dedup();
    app_paths
}

fn stable_key_fragment(value: &str) -> String {
    let mut fragment = value
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>();
    while fragment.contains("--") {
        fragment = fragment.replace("--", "-");
    }
    fragment.trim_matches('-').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::WindowsFirewallIpv6Mode;

    fn plan_for_with_lan(
        ipv6: WindowsFirewallIpv6Mode,
        allow_lan: bool,
        excluded_prefixes: &[&str],
    ) -> WindowsFirewallKillSwitchFilterPlan {
        windows_firewall_kill_switch_filter_plan(WindowsFirewallKillSwitchFilterPlanInput {
            wintun_interface_index: 42,
            protected_app_paths: vec![
                r"C:\Program Files\Egrio\egrio.exe".into(),
                r"C:\Program Files\Egrio\egrio.exe".into(),
            ],
            ipv6,
            allow_lan,
            excluded_prefixes: excluded_prefixes
                .iter()
                .map(|prefix| prefix.parse().unwrap())
                .collect(),
            fake_ip_prefixes: vec![
                "198.18.0.0/16".parse().unwrap(),
                "fd11:5ca1:ab1e:1::c612:0/112".parse().unwrap(),
            ],
        })
    }

    fn plan_for(
        ipv6: WindowsFirewallIpv6Mode,
        excluded_prefixes: &[&str],
    ) -> WindowsFirewallKillSwitchFilterPlan {
        plan_for_with_lan(ipv6, true, excluded_prefixes)
    }

    fn keys(plan: &WindowsFirewallKillSwitchFilterPlan) -> Vec<&str> {
        let mut keys = plan
            .filters
            .iter()
            .map(|filter| filter.key.as_str())
            .collect::<Vec<_>>();
        keys.sort();
        keys
    }

    #[test]
    fn a_tunneled_plan_blocks_only_dns_and_fake_ips_outside_the_tunnel() {
        let plan = plan_for(WindowsFirewallIpv6Mode::Tunnel, &["100.64.0.0/10"]);
        assert!(plan.production_ready);
        assert_eq!(
            keys(&plan),
            [
                "block-dns-leak-ale-auth-connect-v4",
                "block-dns-leak-ale-auth-connect-v6",
                "block-fake-ip-198-18-0-0-16-ale-auth-connect-v4",
                "block-fake-ip-fd11-5ca1-ab1e-1-c612-0-112-ale-auth-connect-v6",
                "permit-dns-app-ale-auth-connect-v4-c-program-files-egrio-egrio-exe",
                "permit-dns-app-ale-auth-connect-v6-c-program-files-egrio-egrio-exe",
                "permit-wintun-if-ale-auth-connect-v4-42",
                "permit-wintun-if-ale-auth-connect-v6-42",
            ]
        );
        for filter in &plan.filters {
            if filter.action == WindowsFirewallKillSwitchAction::Block {
                assert!(
                    !filter.conditions.is_empty(),
                    "{} blocks only a leak",
                    filter.key
                );
            }
        }
        // The tunnel's own traffic to fake IPs outweighs their block.
        let wintun_weight = plan
            .filters
            .iter()
            .find(|filter| filter.key.starts_with("permit-wintun-if-"))
            .unwrap()
            .weight;
        let fake_ip_weight = plan
            .filters
            .iter()
            .find(|filter| filter.key.starts_with("block-fake-ip-"))
            .unwrap()
            .weight;
        assert!(wintun_weight > fake_ip_weight);

        let dns = plan
            .filters
            .iter()
            .find(|filter| filter.key == "block-dns-leak-ale-auth-connect-v4")
            .unwrap();
        assert_eq!(dns.sublayer, WindowsFirewallSublayerKind::DnsLeakPrevention);
        assert_eq!(dns.conditions[0], WfpCondition::RemotePort(53));
        let types: Vec<u32> = dns.conditions[1..]
            .iter()
            .map(|condition| match condition {
                WfpCondition::InterfaceType(value) => *value,
                other => panic!("expected InterfaceType condition, found {other:?}"),
            })
            .collect();
        assert_eq!(types, [6, 23, 71, 237, 243, 244]);
    }

    #[test]
    fn ipv6_is_tunneled_blocked_or_left_alone() {
        let block = plan_for(
            WindowsFirewallIpv6Mode::Block,
            &["100.64.0.0/10", "fd7a:115c:a1e0::/48"],
        );
        fn v6(plan: &WindowsFirewallKillSwitchFilterPlan) -> Vec<&str> {
            plan.filters
                .iter()
                .filter(|filter| filter.layer == WindowsFirewallKillSwitchLayer::AleAuthConnectV6)
                .map(|filter| filter.key.as_str())
                .collect()
        }
        assert_eq!(
            v6(&block),
            [
                "permit-loopback-ale-auth-connect-v6",
                "permit-lan-unique-local-ale-auth-connect-v6",
                "permit-lan-link-local-ale-auth-connect-v6",
                "permit-lan-multicast-ale-auth-connect-v6",
                "permit-excluded-fd7a-115c-a1e0-48-ale-auth-connect-v6",
                "block-ipv6-ale-auth-connect-v6",
                "block-dns-leak-ale-auth-connect-v6",
            ]
        );
        let ipv6_block = block
            .filters
            .iter()
            .find(|filter| filter.key == "block-ipv6-ale-auth-connect-v6")
            .unwrap();
        assert_eq!(
            ipv6_block.conditions,
            UPLINK_INTERFACE_TYPES
                .into_iter()
                .map(WfpCondition::InterfaceType)
                .collect::<Vec<_>>(),
            "IPv6 block must scope to physical uplinks so virtual VPN adapters keep working"
        );
        assert!(block
            .filters
            .iter()
            .filter(
                |filter| filter.layer == WindowsFirewallKillSwitchLayer::AleAuthConnectV6
                    && filter.action == WindowsFirewallKillSwitchAction::Permit
            )
            .all(|filter| filter.weight > ipv6_block.weight));

        let no_lan_block = plan_for_with_lan(WindowsFirewallIpv6Mode::Block, false, &[]);
        assert!(
            !no_lan_block
                .filters
                .iter()
                .any(|filter| filter.key == "permit-lan-unique-local-ale-auth-connect-v6"),
            "fc00::/7 ULA is only permitted when allow_lan is enabled"
        );

        assert!(v6(&plan_for(WindowsFirewallIpv6Mode::Off, &[])).is_empty());
        let tunnel = plan_for(WindowsFirewallIpv6Mode::Tunnel, &["fd7a:115c:a1e0::/48"]);
        assert!(!tunnel.filters.iter().any(|filter| {
            filter.key == "block-ipv6-ale-auth-connect-v6"
                || filter.key.starts_with("permit-excluded-")
        }));
    }

    #[test]
    fn filter_plan_blocks_without_app_paths() {
        let plan =
            windows_firewall_kill_switch_filter_plan(WindowsFirewallKillSwitchFilterPlanInput {
                wintun_interface_index: 42,
                protected_app_paths: vec!["   ".into()],
                ipv6: WindowsFirewallIpv6Mode::Off,
                allow_lan: false,
                excluded_prefixes: Vec::new(),
                fake_ip_prefixes: Vec::new(),
            });

        assert!(!plan.production_ready);
        assert!(plan
            .blockers
            .iter()
            .any(|blocker| blocker.contains("executable path")));
    }
}
