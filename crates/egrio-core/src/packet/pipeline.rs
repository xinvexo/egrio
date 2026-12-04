use serde::Serialize;

use super::frame::{parse_packet_flow, CapturedPacket, IpTransportProtocol, PacketFlow};
use super::icmp::EchoRequest;
use crate::capture::NativeCoreDnsHijackMode;
use crate::rule_engine::RouteMatchRef;
use crate::runtime::NativeCoreRuntime;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum PacketCoreAction {
    DirectUdp,
    DnsCapture,
    ProxyUdp,
    /// An ICMP echo request to a fake-range destination, answered locally:
    /// the block is virtual, so there is no host behind it.
    IcmpEchoReply,
    /// An ICMP echo request routed DIRECT, sent from an ICMP datagram socket
    /// on the physical uplink; its reply comes back later.
    IcmpEchoRelay,
    /// Any other ICMP, dropped and counted: echo cannot travel through a
    /// proxy, and other messages are not relayed.
    IcmpDrop,
    /// A multicast or broadcast destination a point-to-point tunnel cannot
    /// relay (mDNS/LLMNR/SSDP over 224.0.0.0/4 or ff00::/8, a 255.255.255.255
    /// broadcast, or an address in the capture interface's own subnet such as
    /// its directed broadcast); dropped and counted so it is not relayed out a
    /// unicast egress socket that would re-capture its own echo into a flood or
    /// send it through the physical uplink.
    MulticastDrop,
    Reject,
    Unsupported,
}

fn transport_network(flow: &PacketFlow) -> Option<crate::rule_engine::TransportNetwork> {
    match flow.protocol {
        IpTransportProtocol::Tcp => Some(crate::rule_engine::TransportNetwork::Tcp),
        IpTransportProtocol::Udp => Some(crate::rule_engine::TransportNetwork::Udp),
        _ => None,
    }
}

pub(super) fn classify_icmp_packet(
    runtime: &NativeCoreRuntime,
    flow: &PacketFlow,
    packet: &CapturedPacket,
) -> PacketCoreAction {
    let destination_host = runtime.fake_dns_domain_for_ip(flow.destination_ip);
    let echo = EchoRequest::parse(&packet.bytes).is_some();
    if echo
        && runtime.egress().relays_echo()
        && routes_echo_direct(runtime, flow, destination_host.as_deref(), packet)
    {
        PacketCoreAction::IcmpEchoRelay
    } else if echo && runtime.is_fake_range_target(flow.destination_ip) {
        PacketCoreAction::IcmpEchoReply
    } else {
        PacketCoreAction::IcmpDrop
    }
}

pub(super) fn is_multicast_or_interface_drop(
    runtime: &NativeCoreRuntime,
    flow: &PacketFlow,
    hijacked_dns: bool,
) -> bool {
    flow.destination_ip.is_multicast()
        || matches!(flow.destination_ip, std::net::IpAddr::V4(address) if address.is_broadcast())
        || (runtime
            .capture()
            .is_interface_destination(flow.destination_ip)
            && !hijacked_dns)
}

/// Fast per-packet classification for standalone classifiers and benchmarks:
/// parses the packet flow once and decides its [`PacketCoreAction`] without
/// formatting diagnostic strings.
pub(crate) fn classify_captured_packet(
    runtime: &NativeCoreRuntime,
    packet: &CapturedPacket,
) -> Result<(PacketCoreAction, PacketFlow), String> {
    let flow = parse_packet_flow(&packet.bytes).map_err(|error| error.to_string())?;
    if flow.protocol == IpTransportProtocol::Icmp {
        return Ok((classify_icmp_packet(runtime, &flow, packet), flow));
    }
    let hijacked_dns = is_dns_hijack(runtime, &flow);
    if is_multicast_or_interface_drop(runtime, &flow, hijacked_dns) {
        return Ok((PacketCoreAction::MulticastDrop, flow));
    }
    if hijacked_dns {
        return Ok((PacketCoreAction::DnsCapture, flow));
    }
    let destination_host = runtime.fake_dns_domain_for_ip(flow.destination_ip);
    // A fake-range destination with no live mapping is a stale resolver cache
    // from a previous capture session; reject it fast instead of relaying
    // toward an address that never routes (or belongs to another domain now).
    if destination_host.is_none() && runtime.is_stale_fake_target(flow.destination_ip) {
        return Ok((PacketCoreAction::Reject, flow));
    }
    // A mapped fake IP is no address of the destination; the rules see its
    // name. A bare-IP QUIC Initial datagram carries a TLS ClientHello SNI that
    // feeds domain rules alongside the real destination IP. The packet stage
    // never waits on DNS: a datagram whose IP rules ask for the name's address
    // is left to the UDP session, which resolves it and routes.
    let (sniffed_quic_host, quic_partial) = if destination_host.is_none()
        && is_udp_flow(&flow)
        && runtime.should_sniff_udp_port(flow.destination_port)
    {
        match super::frame::udp_endpoints(&packet.bytes)
            .map(|(_, _, range)| crate::sniff::quic::inspect_quic_datagram(&packet.bytes[range]))
        {
            Some(crate::sniff::quic::QuicInitialOutcome::Domain(domain)) => (Some(domain), false),
            Some(crate::sniff::quic::QuicInitialOutcome::Partial(_)) => (None, true),
            _ => (None, false),
        }
    } else {
        (None, false)
    };
    let effective_host = destination_host.as_deref().or(sniffed_quic_host.as_deref());
    let (outbound, address_pending) = runtime.route_outbound_unresolved(&RouteMatchRef {
        host: effective_host,
        destination_ip: destination_host.is_none().then_some(flow.destination_ip),
        destination_port: flow.destination_port,
        source_ip: Some(flow.source_ip),
        source_port: flow.source_port,
        network: transport_network(&flow),
        process_name: packet.process_name_str(),
        process_path: packet.process_path_str(),
    });
    let action = if (address_pending || quic_partial) && is_udp_flow(&flow) {
        PacketCoreAction::ProxyUdp
    } else if crate::rule_engine::is_reject_outbound(&outbound) {
        PacketCoreAction::Reject
    } else if !is_udp_flow(&flow) {
        PacketCoreAction::Unsupported
    } else {
        // Concrete outbound names take an allocation-free lookup; only a route
        // that names a policy group builds the dial target and resolves through
        // group state.
        let connector = match runtime.outbound_table().get(&*outbound) {
            Some(connector) => Some(connector.as_ref()),
            None => {
                let connect_target = crate::target::ConnectTarget {
                    host: destination_host
                        .or(sniffed_quic_host)
                        .map(crate::target::TargetHost::from)
                        .unwrap_or_else(|| crate::target::TargetHost::from_ip(flow.destination_ip)),
                    port: flow.destination_port.unwrap_or(0),
                };
                runtime
                    .resolve_outbound(&outbound, &connect_target)
                    .map(|resolved| resolved.connector)
            }
        };
        match connector {
            Some(connector) if connector.is_direct() => PacketCoreAction::DirectUdp,
            Some(connector) if connector.supports_udp() => PacketCoreAction::ProxyUdp,
            _ => PacketCoreAction::Unsupported,
        }
    };
    Ok((action, flow))
}

/// Whether the rules send an echo DIRECT: to the name a fake IP stands for,
/// or to a unicast address outside the capture interface's own subnet (the
/// rest stays local, as for UDP). A fake IP without a name has no target.
fn routes_echo_direct(
    runtime: &NativeCoreRuntime,
    flow: &PacketFlow,
    host: Option<&str>,
    packet: &CapturedPacket,
) -> bool {
    let destination = flow.destination_ip;
    if host.is_none()
        && (runtime.is_fake_range_target(destination)
            || destination.is_multicast()
            || destination.is_unspecified()
            || matches!(destination, std::net::IpAddr::V4(address) if address.is_broadcast())
            || runtime.capture().is_interface_destination(destination))
    {
        return false;
    }
    let (outbound, _) = runtime.route_outbound_unresolved(&RouteMatchRef {
        host,
        destination_ip: host.is_none().then_some(destination),
        destination_port: None,
        source_ip: Some(flow.source_ip),
        source_port: None,
        network: None,
        process_name: packet.process_name_str(),
        process_path: packet.process_path_str(),
    });
    runtime
        .resolve_outbound(
            &outbound,
            &crate::target::ConnectTarget {
                host: host.map_or_else(
                    || crate::target::TargetHost::from_ip(destination),
                    crate::target::TargetHost::from_str_slice,
                ),
                port: 0,
            },
        )
        .is_some_and(|resolved| resolved.connector.is_direct())
}

fn is_udp_flow(flow: &PacketFlow) -> bool {
    matches!(flow.protocol, IpTransportProtocol::Udp)
}

pub(super) fn is_dns_hijack(runtime: &NativeCoreRuntime, flow: &PacketFlow) -> bool {
    if matches!(
        runtime.capture().dns_hijack.mode,
        NativeCoreDnsHijackMode::Disabled
    ) {
        return false;
    }
    match flow.protocol {
        IpTransportProtocol::Udp => runtime
            .capture()
            .dns_hijack
            .captures_udp_destination(flow.destination_ip, flow.destination_port),
        IpTransportProtocol::Tcp => runtime
            .capture()
            .dns_hijack
            .captures_tcp_destination(flow.destination_ip, flow.destination_port),
        IpTransportProtocol::Icmp | IpTransportProtocol::Other(_) => false,
    }
}

#[cfg(test)]
fn build_ipv4_packet(
    protocol: IpTransportProtocol,
    source_ip: [u8; 4],
    destination_ip: [u8; 4],
    source_port: u16,
    destination_port: u16,
) -> Vec<u8> {
    let protocol = match protocol {
        IpTransportProtocol::Tcp => 6,
        IpTransportProtocol::Udp => 17,
        IpTransportProtocol::Icmp => 1,
        IpTransportProtocol::Other(value) => value,
    };
    let mut packet = vec![0_u8; 24];
    let packet_len = packet.len() as u16;
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&packet_len.to_be_bytes());
    packet[8] = 64;
    packet[9] = protocol;
    packet[12..16].copy_from_slice(&source_ip);
    packet[16..20].copy_from_slice(&destination_ip);
    packet[20..22].copy_from_slice(&source_port.to_be_bytes());
    packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
    packet
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::profile::{
        ProxyNode, ProxyNodeOptions, ProxyProtocol, RouteRule, RuleKind, RuntimeProfile,
        Socks5NodeOptions,
    };
    use crate::{NativeCoreCaptureConfig, NativeCoreDnsHijackConfig};

    #[test]
    fn marks_non_dns_ipv4_tcp_packet_unsupported_for_packet_pipeline() {
        let runtime = NativeCoreRuntime::compile(&proxy_profile(
            "Proxy",
            ProxyProtocol::Http,
            ProxyNodeOptions::None,
        ));
        let packet = CapturedPacket::from_bytes(build_ipv4_packet(
            IpTransportProtocol::Tcp,
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            49152,
            443,
        ));

        let (action, flow) = classify_captured_packet(&runtime, &packet).expect("packet is routed");

        assert_eq!(action, PacketCoreAction::Unsupported);
        assert_eq!(flow.protocol, IpTransportProtocol::Tcp);
        assert_eq!(flow.destination_ip, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(flow.destination_port, Some(443));
    }

    #[test]
    fn rejects_packet_when_rule_selects_reject() {
        let mut profile = RuntimeProfile::new("packet-reject");
        profile.rules = vec![RouteRule {
            kind: RuleKind::Match,
            payload: None,
            outbound: "REJECT",
            no_resolve: false,
        }]
        .into();
        let runtime = NativeCoreRuntime::compile(&profile);
        let packet = CapturedPacket::from_bytes(build_ipv4_packet(
            IpTransportProtocol::Udp,
            [10, 0, 0, 2],
            [8, 8, 8, 8],
            53000,
            12345,
        ));

        let (action, _) = classify_captured_packet(&runtime, &packet).expect("packet is routed");

        assert_eq!(action, PacketCoreAction::Reject);
    }

    #[test]
    fn drops_multicast_udp_ahead_of_routing() {
        // mDNS to 224.0.0.251:5353 must never reach the outbound path: a proxy
        // profile would otherwise route it, but multicast is dropped ahead of
        // routing so relaying it out a unicast egress can't loop it back in.
        let runtime = NativeCoreRuntime::compile(&proxy_profile(
            "Proxy",
            ProxyProtocol::Http,
            ProxyNodeOptions::None,
        ));
        let packet = CapturedPacket::from_bytes(build_ipv4_packet(
            IpTransportProtocol::Udp,
            [10, 0, 0, 2],
            [224, 0, 0, 251],
            5353,
            5353,
        ));

        let (action, flow) =
            classify_captured_packet(&runtime, &packet).expect("packet is classified");

        assert_eq!(action, PacketCoreAction::MulticastDrop);
        assert_eq!(flow.protocol, IpTransportProtocol::Udp);
    }

    #[test]
    fn drops_limited_broadcast_udp_ahead_of_routing() {
        let runtime = NativeCoreRuntime::compile(&proxy_profile(
            "Proxy",
            ProxyProtocol::Http,
            ProxyNodeOptions::None,
        ));
        let packet = CapturedPacket::from_bytes(build_ipv4_packet(
            IpTransportProtocol::Udp,
            [10, 0, 0, 2],
            [255, 255, 255, 255],
            50000,
            9999,
        ));

        let (action, _) =
            classify_captured_packet(&runtime, &packet).expect("packet is classified");

        assert_eq!(action, PacketCoreAction::MulticastDrop);
    }

    #[test]
    fn marks_udp_unsupported_for_a_global_http_proxy_outbound() {
        let mut profile = proxy_profile("Proxy", ProxyProtocol::Http, ProxyNodeOptions::None);
        profile.traffic_policy_mode = crate::profile::TrafficPolicyMode::Global;
        profile.global_outbound = Some("Proxy".into());
        let runtime = NativeCoreRuntime::compile(&profile);
        let packet = CapturedPacket::from_bytes(build_ipv4_packet(
            IpTransportProtocol::Udp,
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            53000,
            12345,
        ));

        let (action, _) = classify_captured_packet(&runtime, &packet).expect("packet is routed");

        assert_eq!(action, PacketCoreAction::Unsupported);
    }

    #[test]
    fn a_udp_flow_skips_a_rule_whose_outbound_has_udp_off() {
        let udp_packet = CapturedPacket::from_bytes(build_ipv4_packet(
            IpTransportProtocol::Udp,
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            53000,
            443,
        ));
        let tcp_packet = CapturedPacket::from_bytes(build_ipv4_packet(
            IpTransportProtocol::Tcp,
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            53000,
            443,
        ));
        let ss = ProxyNodeOptions::Shadowsocks(crate::profile::ShadowsocksNodeOptions {
            cipher: "aes-128-gcm".into(),
            password: "secret".into(),
            udp: false,
        });
        for (options, expected_udp) in [
            // Clash's default: no `udp` means the node carries none, so the
            // flow moves past MATCH and ends DIRECT.
            (ss, PacketCoreAction::DirectUdp),
            (
                ProxyNodeOptions::Shadowsocks(crate::profile::ShadowsocksNodeOptions {
                    cipher: "aes-128-gcm".into(),
                    password: "secret".into(),
                    udp: true,
                }),
                PacketCoreAction::ProxyUdp,
            ),
        ] {
            let runtime = NativeCoreRuntime::compile(&proxy_profile(
                "Proxy",
                ProxyProtocol::Shadowsocks,
                options,
            ));
            let (udp_action, _) =
                classify_captured_packet(&runtime, &udp_packet).expect("UDP is routed");
            assert_eq!(udp_action, expected_udp);
            let (tcp_action, _) =
                classify_captured_packet(&runtime, &tcp_packet).expect("TCP is classified");
            assert_eq!(tcp_action, PacketCoreAction::Unsupported);
        }
    }

    #[test]
    fn marks_udp_dns_as_capture_before_udp_outbound_capability() {
        let runtime = NativeCoreRuntime::compile(&proxy_profile(
            "Proxy",
            ProxyProtocol::Http,
            ProxyNodeOptions::None,
        ));
        let packet = CapturedPacket::from_bytes(build_ipv4_packet(
            IpTransportProtocol::Udp,
            [10, 0, 0, 2],
            [198, 18, 0, 1],
            53000,
            53,
        ));

        let (action, flow) = classify_captured_packet(&runtime, &packet).expect("packet is routed");

        assert_eq!(action, PacketCoreAction::DnsCapture);
        assert_eq!(flow.protocol, IpTransportProtocol::Udp);
    }

    #[test]
    fn drops_traffic_into_the_capture_subnet_but_answers_its_dns() {
        // The Wintun /30: Windows sends NetBIOS name queries to its directed
        // broadcast, which DIRECT would send out the physical uplink.
        let runtime = NativeCoreRuntime::compile_with_egress_and_capture(
            &RuntimeProfile::new("capture-subnet"),
            crate::NativeCoreEgressConfig::default(),
            NativeCoreCaptureConfig::default().with_interface_networks([
                crate::NativeCoreInterfaceNetwork::new(Ipv4Addr::new(10, 255, 255, 1), 30),
            ]),
        );
        let classify = |destination: [u8; 4], port: u16| {
            let packet = CapturedPacket::from_bytes(build_ipv4_packet(
                IpTransportProtocol::Udp,
                [10, 255, 255, 1],
                destination,
                137,
                port,
            ));
            classify_captured_packet(&runtime, &packet)
                .expect("packet is classified")
                .0
        };

        assert_eq!(
            classify([10, 255, 255, 3], 137),
            PacketCoreAction::MulticastDrop
        );
        assert_eq!(
            classify([10, 255, 255, 2], 8080),
            PacketCoreAction::MulticastDrop
        );
        assert_eq!(
            classify([10, 255, 255, 2], 53),
            PacketCoreAction::DnsCapture
        );
        assert_eq!(
            classify([10, 255, 255, 4], 137),
            PacketCoreAction::DirectUdp
        );
    }

    #[test]
    fn virtual_dns_hijack_captures_configured_windows_dns_target() {
        let runtime = NativeCoreRuntime::compile_with_egress_and_capture(
            &proxy_profile("Proxy", ProxyProtocol::Http, ProxyNodeOptions::None),
            crate::NativeCoreEgressConfig::default(),
            NativeCoreCaptureConfig::with_dns_hijack(
                NativeCoreDnsHijackConfig::capture_virtual_dns_targets([IpAddr::V4(
                    Ipv4Addr::new(10, 255, 255, 2),
                )]),
            ),
        );
        let packet = CapturedPacket::from_bytes(build_ipv4_packet(
            IpTransportProtocol::Udp,
            [10, 0, 0, 2],
            [10, 255, 255, 2],
            53000,
            53,
        ));

        let (action, flow) = classify_captured_packet(&runtime, &packet).expect("packet is routed");

        assert_eq!(action, PacketCoreAction::DnsCapture);
        assert_eq!(
            flow.destination_ip,
            IpAddr::V4(Ipv4Addr::new(10, 255, 255, 2))
        );
    }

    #[test]
    fn virtual_dns_hijack_does_not_capture_other_udp_53_targets() {
        // Route via DIRECT so the packet still takes a real UDP-capable path
        // (DirectUdp) rather than DNS capture: the point is that an
        // unconfigured :53 target is not hijacked, not which outbound carries
        // it.
        let mut profile = RuntimeProfile::new("virtual-dns-direct");
        profile.rules = vec![RouteRule {
            kind: RuleKind::Match,
            payload: None,
            outbound: "DIRECT",
            no_resolve: false,
        }]
        .into();
        let runtime = NativeCoreRuntime::compile_with_egress_and_capture(
            &profile,
            crate::NativeCoreEgressConfig::default(),
            NativeCoreCaptureConfig::with_dns_hijack(
                NativeCoreDnsHijackConfig::capture_virtual_dns_targets([IpAddr::V4(
                    Ipv4Addr::new(10, 255, 255, 2),
                )]),
            ),
        );
        let packet = CapturedPacket::from_bytes(build_ipv4_packet(
            IpTransportProtocol::Udp,
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            53000,
            53,
        ));

        let (action, flow) = classify_captured_packet(&runtime, &packet).expect("packet is routed");

        assert_eq!(action, PacketCoreAction::DirectUdp);
        assert_eq!(flow.destination_ip, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
    }

    #[test]
    fn virtual_dns_hijack_captures_configured_tcp_dns_target() {
        let runtime = NativeCoreRuntime::compile_with_egress_and_capture(
            &proxy_profile("Proxy", ProxyProtocol::Http, ProxyNodeOptions::None),
            crate::NativeCoreEgressConfig::default(),
            NativeCoreCaptureConfig::with_dns_hijack(
                NativeCoreDnsHijackConfig::capture_virtual_dns_targets([IpAddr::V4(
                    Ipv4Addr::new(10, 255, 255, 2),
                )]),
            ),
        );
        let packet = CapturedPacket::from_bytes(build_ipv4_packet(
            IpTransportProtocol::Tcp,
            [10, 0, 0, 2],
            [10, 255, 255, 2],
            53000,
            53,
        ));

        let (action, flow) = classify_captured_packet(&runtime, &packet).expect("packet is routed");

        assert_eq!(action, PacketCoreAction::DnsCapture);
        assert_eq!(flow.protocol, IpTransportProtocol::Tcp);
    }

    #[test]
    fn udp_port_hijack_does_not_capture_tcp_dns_target() {
        let runtime = NativeCoreRuntime::compile(&proxy_profile(
            "Proxy",
            ProxyProtocol::Http,
            ProxyNodeOptions::None,
        ));
        let packet = CapturedPacket::from_bytes(build_ipv4_packet(
            IpTransportProtocol::Tcp,
            [10, 0, 0, 2],
            [198, 18, 0, 1],
            53000,
            53,
        ));

        let (action, _) = classify_captured_packet(&runtime, &packet).expect("packet is routed");

        // The UDP-scoped hijack must not answer TCP DNS — and a fake-range
        // target no mapping ever covered is refused instead of relayed.
        assert_eq!(action, PacketCoreAction::Reject);
    }

    #[test]
    fn routes_fake_ip_packet_by_original_domain() {
        let mut profile = proxy_profile(
            "Proxy",
            ProxyProtocol::Socks5,
            ProxyNodeOptions::Socks5(Socks5NodeOptions {
                udp: true,
                ..Default::default()
            }),
        );
        profile.rules = vec![
            RouteRule {
                kind: RuleKind::Domain,
                payload: Some("example.com"),
                outbound: "Proxy",
                no_resolve: false,
            },
            RouteRule {
                kind: RuleKind::Match,
                payload: None,
                outbound: "DIRECT",
                no_resolve: false,
            },
        ]
        .into();
        let runtime = NativeCoreRuntime::compile(&profile);
        let fake_ip = runtime
            .fake_dns()
            .allocate_ipv4("example.com")
            .expect("fake IP allocates");
        let packet = CapturedPacket::from_bytes(build_ipv4_packet(
            IpTransportProtocol::Udp,
            [10, 0, 0, 2],
            fake_ip.octets(),
            49152,
            443,
        ));

        let (action, flow) = classify_captured_packet(&runtime, &packet).expect("packet is routed");

        assert_eq!(action, PacketCoreAction::ProxyUdp);
        assert_eq!(flow.destination_ip, IpAddr::V4(fake_ip));
    }

    #[test]
    fn routes_fake_ipv6_packet_by_original_domain() {
        let mut profile = proxy_profile(
            "Proxy",
            ProxyProtocol::Socks5,
            ProxyNodeOptions::Socks5(Socks5NodeOptions {
                udp: true,
                ..Default::default()
            }),
        );
        profile.rules = vec![
            RouteRule {
                kind: RuleKind::Domain,
                payload: Some("example.com"),
                outbound: "Proxy",
                no_resolve: false,
            },
            RouteRule {
                kind: RuleKind::Match,
                payload: None,
                outbound: "DIRECT",
                no_resolve: false,
            },
        ]
        .into();
        let runtime = NativeCoreRuntime::compile(&profile);
        let fake_ip = runtime
            .fake_dns()
            .allocate_ipv6("example.com")
            .expect("fake IPv6 allocates");
        let mut payload = vec![0_u8; 48];
        payload[0] = 0x60;
        payload[4..6].copy_from_slice(&(8_u16).to_be_bytes());
        payload[6] = 17;
        payload[7] = 64;
        payload[8..24]
            .copy_from_slice(&std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2).octets());
        payload[24..40].copy_from_slice(&fake_ip.octets());
        payload[40..42].copy_from_slice(&49152_u16.to_be_bytes());
        payload[42..44].copy_from_slice(&443_u16.to_be_bytes());
        payload[44..46].copy_from_slice(&8_u16.to_be_bytes());

        let (action, flow) =
            classify_captured_packet(&runtime, &CapturedPacket::from_bytes(payload))
                .expect("packet is routed");

        assert_eq!(action, PacketCoreAction::ProxyUdp);
        assert_eq!(flow.destination_ip, IpAddr::V6(fake_ip));
    }

    fn proxy_profile(
        name: &str,
        protocol: ProxyProtocol,
        options: ProxyNodeOptions,
    ) -> RuntimeProfile {
        RuntimeProfile {
            dns: crate::dns::config::RuntimeDnsConfig {
                enabled: true,
                enhanced_mode: crate::dns::config::DnsMode::FakeIp,
                ..Default::default()
            },
            rule_sets: Vec::new(),
            geodata: Default::default(),
            id: "packet-profile".into(),
            name: "packet-profile".into(),
            traffic_policy_mode: crate::profile::TrafficPolicyMode::Rule,
            global_outbound: None,
            proxies: vec![ProxyNode::new(
                format!("proxy-{name}"),
                name,
                protocol,
                Some("127.0.0.1".into()),
                Some(18080),
                options,
            )],
            groups: Vec::new(),
            rules: vec![RouteRule {
                kind: RuleKind::Match,
                payload: None,
                outbound: name,
                no_resolve: false,
            }]
            .into(),
        }
    }

    #[test]
    fn routes_ipv6_udp_packet_to_proxy_action() {
        let runtime = NativeCoreRuntime::compile(&proxy_profile(
            "Proxy",
            ProxyProtocol::Socks5,
            ProxyNodeOptions::Socks5(Socks5NodeOptions {
                udp: true,
                ..Default::default()
            }),
        ));
        let dst = std::net::Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111);
        let mut payload = vec![0_u8; 48];
        payload[0] = 0x60;
        payload[4..6].copy_from_slice(&(8_u16).to_be_bytes());
        payload[6] = 17;
        payload[7] = 64;
        payload[8..24]
            .copy_from_slice(&std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2).octets());
        payload[24..40].copy_from_slice(&dst.octets());
        payload[40..42].copy_from_slice(&49152_u16.to_be_bytes());
        payload[42..44].copy_from_slice(&443_u16.to_be_bytes());
        payload[44..46].copy_from_slice(&8_u16.to_be_bytes());
        let packet = CapturedPacket::from_bytes(payload);

        let (action, flow) =
            classify_captured_packet(&runtime, &packet).expect("IPv6 packet routes");

        assert_eq!(action, PacketCoreAction::ProxyUdp);
        assert_eq!(flow.destination_ip, IpAddr::V6(dst));
        assert_eq!(flow.destination_port, Some(443));
        assert_eq!(flow.protocol, IpTransportProtocol::Udp);
    }

    #[test]
    fn rejects_stale_fake_range_destination_without_mapping() {
        let mut profile = RuntimeProfile::new("stale-fake");
        profile.dns.enabled = true;
        profile.dns.enhanced_mode = crate::dns::config::DnsMode::FakeIp;
        profile.rules = vec![RouteRule {
            kind: RuleKind::Match,
            payload: None,
            outbound: "DIRECT",
            no_resolve: false,
        }]
        .into();
        let runtime = NativeCoreRuntime::compile(&profile);
        // 198.18.5.5 is inside the fake pool but this session never
        // allocated it: the stale-cache shape after a capture restart.
        let packet = CapturedPacket::from_bytes(build_ipv4_packet(
            IpTransportProtocol::Tcp,
            [10, 0, 0, 2],
            [198, 18, 5, 5],
            49152,
            443,
        ));

        let (action, _) = classify_captured_packet(&runtime, &packet).expect("packet is processed");

        assert_eq!(action, PacketCoreAction::Reject);
    }

    #[test]
    fn rejects_stale_fake_ipv6_destination_without_mapping() {
        let mut profile = RuntimeProfile::new("stale-fake-v6");
        profile.dns.enabled = true;
        profile.dns.enhanced_mode = crate::dns::config::DnsMode::FakeIp;
        profile.rules = vec![RouteRule {
            kind: RuleKind::Match,
            payload: None,
            outbound: "DIRECT",
            no_resolve: false,
        }]
        .into();
        let runtime = NativeCoreRuntime::compile(&profile);
        let mut payload = vec![0_u8; 44];
        payload[0] = 0x60;
        payload[4..6].copy_from_slice(&(4_u16).to_be_bytes());
        payload[6] = 6;
        payload[7] = 64;
        payload[8..24]
            .copy_from_slice(&std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2).octets());
        payload[24..40].copy_from_slice(
            &std::net::Ipv6Addr::new(0xfd11, 0x5ca1, 0xab1e, 1, 0, 0, 0xc612, 5).octets(),
        );
        payload[40..42].copy_from_slice(&49152_u16.to_be_bytes());
        payload[42..44].copy_from_slice(&443_u16.to_be_bytes());

        let (action, _) = classify_captured_packet(&runtime, &CapturedPacket::from_bytes(payload))
            .expect("packet is processed");

        assert_eq!(action, PacketCoreAction::Reject);
    }

    #[test]
    fn stale_fake_rejection_does_not_shadow_dns_capture() {
        let mut profile = RuntimeProfile::new("stale-fake-dns");
        profile.dns.enabled = true;
        profile.dns.enhanced_mode = crate::dns::config::DnsMode::FakeIp;
        let runtime = NativeCoreRuntime::compile(&profile);
        // A hijacked DNS query aimed at an unmapped fake-range address must
        // still be answered by the engine, not rejected.
        let packet = CapturedPacket::from_bytes(build_ipv4_packet(
            IpTransportProtocol::Udp,
            [10, 0, 0, 2],
            [198, 18, 5, 5],
            53000,
            53,
        ));

        let (action, _) = classify_captured_packet(&runtime, &packet).expect("packet is processed");

        assert_eq!(action, PacketCoreAction::DnsCapture);
    }

    #[test]
    fn mapped_fake_destination_still_routes_by_domain() {
        let mut profile = RuntimeProfile::new("mapped-fake");
        profile.dns.enabled = true;
        profile.dns.enhanced_mode = crate::dns::config::DnsMode::FakeIp;
        profile.rules = vec![RouteRule {
            kind: RuleKind::Match,
            payload: None,
            outbound: "DIRECT",
            no_resolve: false,
        }]
        .into();
        let runtime = NativeCoreRuntime::compile(&profile);
        let fake_ip = runtime
            .fake_dns()
            .allocate_ipv4("mapped.example")
            .expect("allocate fake IP");
        let packet = CapturedPacket::from_bytes(build_ipv4_packet(
            IpTransportProtocol::Udp,
            [10, 0, 0, 2],
            fake_ip.octets(),
            49152,
            443,
        ));

        let (action, _) = classify_captured_packet(&runtime, &packet).expect("packet is processed");

        assert_eq!(action, PacketCoreAction::DirectUdp);
    }

    #[test]
    fn bare_ip_quic_initial_datagram_routes_by_sniffed_sni() {
        let mut profile = RuntimeProfile::new("quic-sni-route");
        profile.proxies = vec![ProxyNode::socks5(
            "proxy",
            "Proxy",
            "198.51.100.10",
            1080,
            Socks5NodeOptions {
                udp: true,
                ..Default::default()
            },
        )];
        profile.rules = vec![
            RouteRule {
                kind: RuleKind::DomainSuffix,
                payload: Some("douyinvod.com"),
                outbound: "DIRECT",
                no_resolve: false,
            },
            RouteRule {
                kind: RuleKind::Match,
                payload: None,
                outbound: "Proxy",
                no_resolve: false,
            },
        ]
        .into();
        let runtime = NativeCoreRuntime::compile(&profile);
        let quic_payload = crate::sniff::quic::build_quic_initial_for_test(
            0x0000_0001,
            "v26-web.douyinvod.com",
            false,
        );

        let make_udp = |payload: &[u8]| {
            let udp_len = (8 + payload.len()) as u16;
            let total_len = (20 + 8 + payload.len()) as u16;
            let mut pkt = vec![0_u8; usize::from(total_len)];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&[192, 168, 137, 42]);
            pkt[16..20].copy_from_slice(&[203, 0, 113, 88]);
            pkt[20..22].copy_from_slice(&54321_u16.to_be_bytes());
            pkt[22..24].copy_from_slice(&443_u16.to_be_bytes());
            pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
            pkt[28..].copy_from_slice(payload);
            CapturedPacket::from_bytes(pkt)
        };

        let (action, _) =
            classify_captured_packet(&runtime, &make_udp(&quic_payload)).expect("routed");
        assert_eq!(action, PacketCoreAction::DirectUdp);

        let (opaque_action, _) =
            classify_captured_packet(&runtime, &make_udp(&[0x40; 64])).expect("routed");
        assert_eq!(opaque_action, PacketCoreAction::ProxyUdp);
    }

    #[test]
    fn partial_quic_initial_does_not_prematurely_reject_ahead_of_domain_whitelist() {
        let mut profile = RuntimeProfile::new("quic-partial-whitelist-reject");
        profile.rules = vec![
            RouteRule {
                kind: RuleKind::DomainSuffix,
                payload: Some("douyinvod.com"),
                outbound: "DIRECT",
                no_resolve: false,
            },
            RouteRule {
                kind: RuleKind::Match,
                payload: None,
                outbound: "REJECT",
                no_resolve: false,
            },
        ]
        .into();
        let runtime = NativeCoreRuntime::compile(&profile);
        let (part1, _part2) =
            crate::sniff::quic::build_two_datagram_quic_initial_for_test("v26-web.douyinvod.com");
        let udp_len = (8 + part1.len()) as u16;
        let total_len = (20 + 8 + part1.len()) as u16;
        let mut pkt = vec![0_u8; usize::from(total_len)];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[192, 168, 137, 42]);
        pkt[16..20].copy_from_slice(&[203, 0, 113, 88]);
        pkt[20..22].copy_from_slice(&54321_u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443_u16.to_be_bytes());
        pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
        pkt[28..].copy_from_slice(&part1);

        let (action, _) =
            classify_captured_packet(&runtime, &CapturedPacket::from_bytes(pkt)).expect("routed");
        assert_eq!(
            action,
            PacketCoreAction::ProxyUdp,
            "fragmented QUIC Initial must defer to UDP reassembly rather than short-circuiting to MATCH,REJECT"
        );
    }
}
