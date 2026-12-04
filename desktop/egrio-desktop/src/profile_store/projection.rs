use super::*;

pub(super) fn inventory(record: &StoredProfile, content: &RuntimeProfile) -> ProfileInventory {
    ProfileInventory {
        profile_id: record.id.clone(),
        source_revision: record.source_content_hash.clone(),
        proxies: content
            .proxies
            .iter()
            .enumerate()
            .map(|(index, proxy)| {
                let unsupported = egrio_core::proxy_support_issue_detail(content, proxy);
                let usable = unsupported.is_none();
                SavedProxyNode {
                    id: proxy.id.clone(),
                    name: proxy.name.clone(),
                    protocol: proxy.protocol.as_str().into(),
                    server: proxy.server.clone(),
                    port: proxy.port,
                    sort_order: index as i64,
                    unsupported,
                    test_url: proxy.test_url().map(str::to_owned),
                    dialer_proxy: proxy.dialer_proxy().map(str::to_owned),
                    udp: usable && egrio_core::proxy_udp_enabled(proxy),
                    traits: if usable {
                        node_traits(proxy)
                    } else {
                        Vec::new()
                    },
                }
            })
            .collect(),
        groups: content
            .groups
            .iter()
            .enumerate()
            .map(|(index, group)| SavedPolicyGroup {
                id: group.id.clone(),
                name: group.name.clone(),
                kind: group.kind.as_str().into(),
                members: group.members.clone(),
                sort_order: index as i64,
                test_url: group.test_url.clone(),
                interval: group.interval_seconds,
            })
            .collect(),
    }
}

fn transport_label(transport: &egrio_core::NodeTransportOptions) -> &'static str {
    match transport {
        egrio_core::NodeTransportOptions::Tcp => "TCP",
        egrio_core::NodeTransportOptions::Ws(_) => "WS",
        egrio_core::NodeTransportOptions::Grpc(_) => "gRPC",
    }
}

fn node_traits(proxy: &egrio_core::ProxyNode) -> Vec<SavedNodeTrait> {
    use egrio_core::{ProxyNodeOptions, ProxyProtocol};
    let mut traits = Vec::new();
    match (&proxy.protocol, &proxy.options) {
        (ProxyProtocol::Vless, ProxyNodeOptions::Vless(opts)) => {
            traits.push(SavedNodeTrait::Transport(
                transport_label(&opts.transport).into(),
            ));
            if opts.reality.is_some() {
                traits.push(SavedNodeTrait::Feature("REALITY".into()));
            }
        }
        (ProxyProtocol::Vless, ProxyNodeOptions::None) => {
            traits.push(SavedNodeTrait::Transport("TCP".into()));
        }
        (ProxyProtocol::Trojan, ProxyNodeOptions::Trojan(opts)) => {
            traits.push(SavedNodeTrait::Transport(
                transport_label(&opts.transport).into(),
            ));
            if opts.reality.is_some() {
                traits.push(SavedNodeTrait::Feature("REALITY".into()));
            }
        }
        (ProxyProtocol::Trojan, ProxyNodeOptions::None) => {
            traits.push(SavedNodeTrait::Transport("TCP".into()));
        }
        (ProxyProtocol::Hysteria2, ProxyNodeOptions::Hysteria2(opts)) => {
            if opts
                .obfs
                .as_deref()
                .is_some_and(|obfs| obfs.trim().eq_ignore_ascii_case("salamander"))
            {
                traits.push(SavedNodeTrait::Feature("Salamander".into()));
            }
        }
        _ => {}
    }
    traits
}
