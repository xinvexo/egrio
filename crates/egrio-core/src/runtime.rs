use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::capture::NativeCoreCaptureConfig;
use crate::dns::fake_ip::FakeDnsStore;
use crate::dns::service::DnsService;
use crate::egress::{EgressBinding, EgressRuntime, EgressSocketGuard, NativeCoreEgressConfig};
use crate::outbound::probe::{measure_response, parse_probe_url, OutboundProbeRequest};
use crate::outbound::{
    proxy_auth, BoxedOutboundStream, Dialer, DirectConnector, Hops, OutboundConnector,
    OutboundTable, ProxyTls, OUTBOUND_DIAL_BUDGET,
};

use crate::policy_group::{
    compile_policy_groups, derive_probe_plans, group_member_in_use, outbound_takes_udp,
    resolve_outbound_name, CompiledPolicyGroup, GroupStateTable, OutboundProbePlan, PROBE_TIMEOUT,
};
use crate::profile::{
    AnyTlsNodeOptions, Hysteria2NodeOptions, OpenVpnNodeOptions, PolicyGroupKind, ProxyNode,
    ProxyNodeOptions, ProxyProtocol, RuntimeProfile, ShadowsocksNodeOptions, TrafficPolicyMode,
    TrojanNodeOptions, VlessNodeOptions, WireGuardNodeOptions,
};
use crate::protocols::anytls::AnyTlsConnector;
use crate::protocols::http::HttpProxyConnector;
use crate::protocols::hysteria2::Hysteria2Connector;
use crate::protocols::openvpn::OpenVpnConnector;
use crate::protocols::shadowsocks::ShadowsocksConnector;
use crate::protocols::socks5::Socks5ProxyConnector;
use crate::protocols::trojan::TrojanConnector;
use crate::protocols::vless::VlessConnector;
use crate::protocols::wireguard::WireGuardConnector;
use crate::rule_engine::{
    RouteMatchInput, RouteMatchRef, RouteStep, RuleAddress, RuleEngine, TransportNetwork,
};
use crate::session_registry::{SessionGuard, SessionRegistry};
use crate::target::ConnectTarget;
use crate::tcp_flow::{TcpFlowBudget, TcpFlowFailure};

mod target;
pub(crate) use target::ChainEvidence;

/// Compiled, immutable decision state produced from one profile: rule/DNS
/// engines, egress runtime, capture config, and the outbound endpoint table.
/// Sessions pin the snapshot that was current when they were established;
/// profile changes publish a new snapshot and never mutate a pinned one.
#[derive(Debug, Clone)]
pub(crate) struct RuntimeSnapshot {
    pub(crate) profile_id: Arc<str>,
    pub(crate) rule_engine: Arc<RuleEngine>,
    pub(crate) egress: EgressRuntime,
    pub(crate) capture: NativeCoreCaptureConfig,
    /// Concrete dialable outbounds only: DIRECT plus each proxy node, as
    /// protocol connector objects. Policy groups are kept separately and
    /// resolved to a concrete outbound at dial time, so a group's choice
    /// reflects live health
    /// and the user's selection instead of a value frozen at compile time.
    outbounds: Arc<OutboundTable>,
    outbound_fingerprints: Arc<HashMap<String, u64>>,
    chained_proxies: Arc<[ProxyNode]>,
    pub(crate) groups: Arc<HashMap<String, CompiledPolicyGroup>>,
    /// The groups a rejecting outbound can be reached through, so that only
    /// a route to one of them looks up what the group chooses.
    rejecting_groups: Arc<HashSet<String>>,
    /// What the chained nodes' dials go through. Only held: the egress
    /// refers to it weakly.
    #[allow(dead_code)]
    hops: Arc<Hops>,
    /// The nodes' own `test-url`s, by name.
    node_test_urls: Arc<HashMap<String, String>>,
    /// Concrete nodes' `dialer-proxy` hops, by node name.
    node_dialers: Arc<HashMap<String, String>>,
    pub(crate) traffic_policy_mode: TrafficPolicyMode,
    pub(crate) global_outbound: String,
    pub(crate) dns: Arc<DnsService>,
    pub(crate) capacities: crate::CoreCapacityConfig,
}

/// Why a node or its dialer chain cannot be used by the Core.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum ProxySupportIssue {
    UnsupportedProtocol(String),
    MissingServerAddress,
    OpenVpnMissingConfig,
    WireGuardMissingAddress,
    DialerProxyUnknown(String),
    DialerProxyLoop(String),
    DialerProxyUnusable {
        via: String,
        issue: Box<ProxySupportIssue>,
    },
    #[serde(rename = "Option")]
    UnsupportedOption(String),
}

impl std::fmt::Display for ProxySupportIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedProtocol(proto) => write!(f, "{proto} nodes are not supported yet"),
            Self::MissingServerAddress => f.write_str("the node has no server address"),
            Self::OpenVpnMissingConfig => {
                f.write_str("an OpenVPN node names its .ovpn file in `config`")
            }
            Self::WireGuardMissingAddress => {
                f.write_str("WireGuard node requires a tunnel address (`ip` or `ipv6`)")
            }
            Self::DialerProxyUnknown(via) => {
                write!(
                    f,
                    "dialer-proxy '{via}' is not a node or policy group of the profile"
                )
            }
            Self::DialerProxyLoop(via) => {
                write!(f, "the dialer-proxy chain loops back to '{via}'")
            }
            Self::DialerProxyUnusable { via, issue } => {
                write!(f, "dialer-proxy '{via}' cannot be used: {issue}")
            }
            Self::UnsupportedOption(reason) => f.write_str(reason),
        }
    }
}

/// The diagnostic for a node or dialer chain that the Core cannot use.
pub fn proxy_support_issue(profile: &RuntimeProfile, proxy: &ProxyNode) -> Option<String> {
    proxy_support_issue_detail(profile, proxy).map(|issue| issue.to_string())
}

/// Structured form of [`proxy_support_issue`] for UI localization.
pub fn proxy_support_issue_detail(
    profile: &RuntimeProfile,
    proxy: &ProxyNode,
) -> Option<ProxySupportIssue> {
    node_issue_detail(proxy).or_else(|| crate::outbound::chain_issue_detail(profile, proxy))
}

/// Validates `options` for a proxy node of `protocol`, returning the reason
/// the Core cannot connect through it if unsupported or invalid.
pub fn option_support_issue(
    protocol: &ProxyProtocol,
    options: &ProxyNodeOptions,
) -> Option<String> {
    option_support_issue_detail(protocol, options).map(|issue| issue.to_string())
}

/// The typed option diagnostic, also retained when a host imports an unusable node.
pub fn option_support_issue_detail(
    protocol: &ProxyProtocol,
    options: &ProxyNodeOptions,
) -> Option<ProxySupportIssue> {
    match (protocol, options) {
        (_, ProxyNodeOptions::Unsupported { reason }) => {
            Some(ProxySupportIssue::UnsupportedOption(reason.clone()))
        }
        (_, ProxyNodeOptions::Rejected { issue }) => Some(issue.clone()),
        (
            ProxyProtocol::Reject
            | ProxyProtocol::Vmess
            | ProxyProtocol::Tuic
            | ProxyProtocol::Unknown,
            _,
        ) => Some(ProxySupportIssue::UnsupportedProtocol(
            protocol.as_str().into(),
        )),
        (ProxyProtocol::Direct, ProxyNodeOptions::None) => None,
        (ProxyProtocol::Http, ProxyNodeOptions::None | ProxyNodeOptions::Http(_)) => None,
        (ProxyProtocol::Socks5, ProxyNodeOptions::None | ProxyNodeOptions::Socks5(_)) => None,
        (ProxyProtocol::Shadowsocks, ProxyNodeOptions::None | ProxyNodeOptions::Shadowsocks(_)) => {
            None
        }
        (ProxyProtocol::Trojan, ProxyNodeOptions::Trojan(opts)) => {
            crate::protocols::trojan::unsupported_option(opts)
                .map(ProxySupportIssue::UnsupportedOption)
        }
        (ProxyProtocol::Trojan, ProxyNodeOptions::None) => None,
        (ProxyProtocol::Vless, ProxyNodeOptions::Vless(opts)) => {
            crate::protocols::vless::unsupported_option(opts)
                .map(ProxySupportIssue::UnsupportedOption)
        }
        (ProxyProtocol::Vless, ProxyNodeOptions::None) => None,
        (ProxyProtocol::Hysteria2, ProxyNodeOptions::Hysteria2(opts)) => {
            crate::protocols::hysteria2::unsupported_option(opts)
                .map(ProxySupportIssue::UnsupportedOption)
        }
        (ProxyProtocol::Hysteria2, ProxyNodeOptions::None) => None,
        (ProxyProtocol::AnyTls, ProxyNodeOptions::AnyTls(opts)) => {
            crate::protocols::anytls::unsupported_option(opts)
                .map(ProxySupportIssue::UnsupportedOption)
        }
        (ProxyProtocol::AnyTls, ProxyNodeOptions::None) => {
            crate::protocols::anytls::unsupported_option(&AnyTlsNodeOptions::default())
                .map(ProxySupportIssue::UnsupportedOption)
        }
        (ProxyProtocol::OpenVpn, ProxyNodeOptions::OpenVpn(opts)) => {
            if opts.config.is_empty() {
                Some(ProxySupportIssue::OpenVpnMissingConfig)
            } else {
                crate::protocols::openvpn::unsupported_option(opts)
                    .map(ProxySupportIssue::UnsupportedOption)
            }
        }
        (ProxyProtocol::OpenVpn, ProxyNodeOptions::None) => {
            Some(ProxySupportIssue::OpenVpnMissingConfig)
        }
        (ProxyProtocol::WireGuard, ProxyNodeOptions::WireGuard(opts)) => {
            if opts.ip.is_none() && opts.ipv6.is_none() {
                Some(ProxySupportIssue::WireGuardMissingAddress)
            } else {
                crate::protocols::wireguard::unsupported_option(opts)
                    .map(ProxySupportIssue::UnsupportedOption)
            }
        }
        (ProxyProtocol::WireGuard, ProxyNodeOptions::None) => {
            Some(ProxySupportIssue::WireGuardMissingAddress)
        }
        _ => Some(ProxySupportIssue::UnsupportedOption(format!(
            "mismatched options for {} node",
            protocol.as_str()
        ))),
    }
}

/// [`proxy_support_issue_detail`] for the node alone, its chain aside. Keep the
/// protocols in step with `compile`, the only other place that names them.
pub(crate) fn node_issue_detail(proxy: &ProxyNode) -> Option<ProxySupportIssue> {
    // The server is in the OpenVPN node's config file, not its `server` and `port`.
    if matches!(proxy.protocol, ProxyProtocol::OpenVpn) {
        return option_support_issue_detail(&proxy.protocol, &proxy.options);
    }
    option_support_issue_detail(&proxy.protocol, &proxy.options).or_else(|| {
        (proxy.server.is_none() || proxy.port.is_none())
            .then_some(ProxySupportIssue::MissingServerAddress)
    })
}

/// Authoritative compile-time check of whether `proxy`'s connector accepts UDP
/// flows in rule mode (`OutboundConnector::udp_enabled`), matching each
/// protocol connector's exact switch and framing requirements.
pub fn proxy_udp_enabled(proxy: &ProxyNode) -> bool {
    if proxy.options.is_rejected() {
        return false;
    }
    match (&proxy.protocol, &proxy.options) {
        (ProxyProtocol::Direct | ProxyProtocol::Hysteria2 | ProxyProtocol::Reject, _) => true,
        (ProxyProtocol::OpenVpn, ProxyNodeOptions::OpenVpn(opts)) => opts.udp,
        (ProxyProtocol::OpenVpn, ProxyNodeOptions::None) => true,
        (ProxyProtocol::WireGuard, ProxyNodeOptions::WireGuard(opts)) => opts.udp,
        (ProxyProtocol::WireGuard, ProxyNodeOptions::None) => true,
        (ProxyProtocol::Socks5, ProxyNodeOptions::Socks5(opts)) => opts.udp,
        (ProxyProtocol::Shadowsocks, ProxyNodeOptions::Shadowsocks(opts)) => opts.udp,
        (ProxyProtocol::Trojan, ProxyNodeOptions::Trojan(opts)) => opts.udp,
        (ProxyProtocol::Vless, ProxyNodeOptions::Vless(opts)) => opts.udp,
        (ProxyProtocol::AnyTls, ProxyNodeOptions::AnyTls(opts)) => opts.udp,
        _ => false,
    }
}

/// The target a route input names, for resolving policy groups before a
/// dial: its domain or else its IP, and its port (443 when it has none).
pub(crate) fn route_target(input: &RouteMatchInput) -> ConnectTarget {
    route_target_ref(&input.as_ref())
}

pub(crate) fn route_target_ref(input: &RouteMatchRef<'_>) -> ConnectTarget {
    ConnectTarget {
        host: match input.host {
            Some(host) => host.into(),
            None => input
                .destination_ip
                .map(crate::target::TargetHost::from_ip)
                .unwrap_or_default(),
        },
        port: input.destination_port.unwrap_or(443),
    }
}

impl RuntimeSnapshot {
    /// The health probes this snapshot's reachable groups call for, one per node.
    pub(crate) fn probe_plans(&self, group_state: &GroupStateTable) -> Vec<OutboundProbePlan> {
        let mut roots: Vec<&str> = match self.traffic_policy_mode {
            TrafficPolicyMode::Direct => Vec::new(),
            TrafficPolicyMode::Global => vec![self.global_outbound.as_str()],
            TrafficPolicyMode::Rule => self.rule_engine.referenced_outbounds().collect(),
        };
        if self.dns.config.enabled || self.traffic_policy_mode == TrafficPolicyMode::Global {
            let upstreams = self
                .dns
                .config
                .nameservers
                .iter()
                .chain(&self.dns.config.bootstrap_nameservers)
                .chain(&self.dns.config.proxy_nameservers)
                .chain(&self.dns.config.direct_nameservers)
                .chain(
                    self.dns
                        .config
                        .policies
                        .iter()
                        .flat_map(|policy| &policy.nameservers),
                );
            for upstream in upstreams {
                match &upstream.route {
                    Some(crate::dns::config::DnsRoute::NamedOutbound(name)) => {
                        roots.push(name.as_str());
                    }
                    Some(crate::dns::config::DnsRoute::Proxy) => {
                        roots.push(self.global_outbound.as_str());
                    }
                    _ => {}
                }
            }
        }
        derive_probe_plans(
            roots,
            &self.groups,
            &self.outbounds,
            group_state,
            &self.node_test_urls,
            &self.node_dialers,
        )
    }

    pub(crate) fn compile(
        profile: &RuntimeProfile,
        egress_config: NativeCoreEgressConfig,
        capture_config: NativeCoreCaptureConfig,
        socket_guard: Option<Arc<dyn EgressSocketGuard>>,
        group_state: GroupStateTable,
    ) -> Self {
        Self::compile_with_capacities(
            profile,
            egress_config,
            capture_config,
            socket_guard,
            group_state,
            crate::CoreCapacityConfig::default(),
        )
    }

    pub(crate) fn compile_with_capacities(
        profile: &RuntimeProfile,
        egress_config: NativeCoreEgressConfig,
        capture_config: NativeCoreCaptureConfig,
        socket_guard: Option<Arc<dyn EgressSocketGuard>>,
        group_state: GroupStateTable,
        capacities: crate::CoreCapacityConfig,
    ) -> Self {
        crate::tls::warm_crypto_rng();
        let capacities = capacities.sanitized();
        let groups = Arc::new(compile_policy_groups(profile));
        let rejecting_groups = Arc::new(groups_reaching_a_reject(&groups));
        let (outbound_fingerprints, chained_proxies) =
            compile_outbound_fingerprints(&profile.proxies, &groups, &group_state);
        let direct: Arc<dyn OutboundConnector> = Arc::new(DirectConnector);
        let mut outbounds = OutboundTable::from([
            ("DIRECT".into(), Arc::clone(&direct)),
            ("direct".into(), Arc::clone(&direct)),
        ]);

        // The vocabulary point: the only place a protocol is
        // named. Everything downstream of here speaks `dyn OutboundConnector`.
        for proxy in &profile.proxies {
            if let Some(connector) = build_proxy_connector(proxy, &direct) {
                outbounds.insert(proxy.name.clone(), connector);
            }
        }

        let rule_engine = Arc::new(RuleEngine::compile(profile));
        let global_outbound = rule_engine.traffic_policy().1.to_owned();
        let outbounds = Arc::new(outbounds);
        let outbound_fingerprints = Arc::new(outbound_fingerprints);
        let node_test_urls = Arc::new(compile_node_test_urls(profile));
        let node_dialers = Arc::new(compile_node_dialers(profile));
        let hops = Arc::new(Hops::new(
            outbounds.clone(),
            groups.clone(),
            group_state.clone(),
        ));
        let physical =
            EgressRuntime::with_socket_guard(egress_config, socket_guard).with_hops(&hops);
        let dns = DnsService::with_capacities(
            Arc::new(profile.dns.clone()),
            physical.clone(),
            rule_engine.clone(),
            outbounds.clone(),
            groups.clone(),
            group_state,
            profile.traffic_policy_mode,
            global_outbound.clone(),
            capacities.dns_cache_capacity,
            capacities.dns_answers_capacity,
        );
        Self {
            profile_id: Arc::from(profile.id.as_str()),
            traffic_policy_mode: profile.traffic_policy_mode,
            global_outbound,
            rule_engine,
            egress: physical.with_dns_service(dns.clone(), Default::default()),
            capture: capture_config,
            outbounds,
            outbound_fingerprints,
            chained_proxies,
            groups,
            rejecting_groups,
            hops,
            node_test_urls,
            node_dialers,
            dns,
            capacities,
        }
    }

    /// Recompiles `profile` and `egress_config` over `previous`, reusing
    /// unchanged egress leases, unchanged outbound connectors (preserving warm
    /// carrier pools and multiplexed QUIC/H2/OpenVPN transports), unchanged
    /// rule engines, and unchanged `DnsService` caches.
    pub(crate) fn compile_reload_from(
        previous: &Self,
        profile: &RuntimeProfile,
        egress_config: NativeCoreEgressConfig,
        socket_guard: Option<Arc<dyn EgressSocketGuard>>,
        group_state: GroupStateTable,
    ) -> Self {
        let capacities = previous.capacities;
        let capture = previous.capture.clone();
        let same_profile = previous.profile_id.as_ref() == profile.id;
        let egress_changed = previous.egress.config() != &egress_config;

        let groups_unchanged = groups_equal(&previous.groups, profile);
        let (groups, rejecting_groups) = if groups_unchanged {
            (
                Arc::clone(&previous.groups),
                Arc::clone(&previous.rejecting_groups),
            )
        } else {
            let compiled = Arc::new(compile_policy_groups(profile));
            let rejecting = Arc::new(groups_reaching_a_reject(&compiled));
            (compiled, rejecting)
        };

        let empty_group_state;
        let fp_group_state = if same_profile {
            &group_state
        } else {
            empty_group_state = GroupStateTable::default();
            &empty_group_state
        };
        let (outbound_fingerprints, chained_proxies) =
            compile_outbound_fingerprints(&profile.proxies, &groups, fp_group_state);
        let winning_proxies: HashMap<&str, *const ProxyNode> = profile
            .proxies
            .iter()
            .filter(|proxy| proxy_has_connector(proxy))
            .map(|proxy| (proxy.name.as_str(), proxy as *const ProxyNode))
            .collect();

        let direct: Arc<dyn OutboundConnector> = if !egress_changed {
            previous
                .outbounds
                .get("DIRECT")
                .cloned()
                .unwrap_or_else(|| Arc::new(DirectConnector))
        } else {
            Arc::new(DirectConnector)
        };
        let mut outbounds = OutboundTable::from([
            ("DIRECT".into(), Arc::clone(&direct)),
            ("direct".into(), Arc::clone(&direct)),
        ]);

        for proxy in &profile.proxies {
            if winning_proxies.get(proxy.name.as_str()).copied() != Some(proxy as *const ProxyNode)
            {
                continue;
            }
            let fp = outbound_fingerprints[&proxy.name];
            if !egress_changed
                && same_profile
                && previous.outbound_fingerprint(&proxy.name) == Some(fp)
            {
                if let Some(existing) = previous.outbounds.get(&proxy.name) {
                    outbounds.insert(proxy.name.clone(), Arc::clone(existing));
                    continue;
                }
            }
            if let Some(connector) = build_proxy_connector(proxy, &direct) {
                outbounds.insert(proxy.name.clone(), connector);
            }
        }

        let outbounds_unchanged = same_profile
            && !egress_changed
            && previous.outbound_fingerprints.as_ref() == &outbound_fingerprints;
        let outbounds = if outbounds_unchanged {
            Arc::clone(&previous.outbounds)
        } else {
            Arc::new(outbounds)
        };
        let outbound_fingerprints = if outbounds_unchanged {
            Arc::clone(&previous.outbound_fingerprints)
        } else {
            Arc::new(outbound_fingerprints)
        };

        let rules_unchanged = previous.rule_engine.is_compiled_from(profile);
        let rule_engine = if rules_unchanged {
            Arc::clone(&previous.rule_engine)
        } else {
            Arc::new(RuleEngine::compile(profile))
        };
        let global_outbound = rule_engine.traffic_policy().1.to_owned();
        let node_test_urls = Arc::new(compile_node_test_urls(profile));
        let node_dialers = Arc::new(compile_node_dialers(profile));

        let hops = if same_profile && outbounds_unchanged && groups_unchanged {
            Arc::clone(&previous.hops)
        } else {
            Arc::new(Hops::new(
                outbounds.clone(),
                groups.clone(),
                group_state.clone(),
            ))
        };
        let physical = if !egress_changed {
            previous.egress.physical_dns_view().with_hops(&hops)
        } else {
            EgressRuntime::with_socket_guard(egress_config, socket_guard).with_hops(&hops)
        };

        let reuse_dns = same_profile
            && *previous.dns.config == profile.dns
            && previous.traffic_policy_mode == profile.traffic_policy_mode
            && previous.global_outbound == global_outbound
            && rules_unchanged
            && !egress_changed;
        // A service kept still dials through the previous outbounds: whoever
        // publishes this snapshot hands it the new ones as it does.
        let dns = if reuse_dns {
            Arc::clone(&previous.dns)
        } else {
            DnsService::with_capacities(
                Arc::new(profile.dns.clone()),
                physical.clone(),
                rule_engine.clone(),
                outbounds.clone(),
                groups.clone(),
                group_state,
                profile.traffic_policy_mode,
                global_outbound.clone(),
                capacities.dns_cache_capacity,
                capacities.dns_answers_capacity,
            )
        };

        Self {
            profile_id: Arc::from(profile.id.as_str()),
            traffic_policy_mode: profile.traffic_policy_mode,
            global_outbound,
            rule_engine,
            egress: physical.with_dns_service(dns.clone(), Default::default()),
            capture,
            outbounds,
            outbound_fingerprints,
            chained_proxies,
            groups,
            rejecting_groups,
            hops,
            node_test_urls,
            node_dialers,
            dns,
            capacities,
        }
    }

    pub(crate) fn outbound_fingerprint(&self, name: &str) -> Option<u64> {
        self.outbound_fingerprints.get(name).copied()
    }

    pub(crate) fn rebuild_dns(&mut self) {
        self.dns = DnsService::with_capacities(
            self.dns.config.clone(),
            self.egress.physical_dns_view(),
            self.rule_engine.clone(),
            self.outbounds.clone(),
            self.groups.clone(),
            self.dns.group_state(),
            self.traffic_policy_mode,
            self.global_outbound.clone(),
            self.capacities.dns_cache_capacity,
            self.capacities.dns_answers_capacity,
        );
        self.egress = self
            .egress
            .with_dns_service(self.dns.clone(), Default::default());
    }

    /// Rebuilds concrete proxy connectors in this candidate snapshot whose
    /// transitive `dialer-proxy` chain reaches any changed `Select` group in
    /// `selections`, dropping cached carriers dialed via the previous member
    /// without mutating the live `DnsService` until commit.
    pub(crate) fn rebuild_chained_outbounds_for_selections(
        &mut self,
        selections: &std::collections::BTreeMap<String, String>,
        group_state: &GroupStateTable,
    ) -> bool {
        if selections.is_empty() || self.chained_proxies.is_empty() {
            return false;
        }
        let next_fps = chained_fingerprints(
            &self.chained_proxies,
            &self.outbound_fingerprints,
            &self.groups,
            group_state,
            Some(selections),
        );
        let mut affected = self
            .chained_proxies
            .iter()
            .filter(|proxy| {
                next_fps.get(&proxy.name) != self.outbound_fingerprints.get(&proxy.name)
            })
            .peekable();
        if affected.peek().is_none() {
            return false;
        }
        let direct = self
            .outbounds
            .get("DIRECT")
            .cloned()
            .unwrap_or_else(|| Arc::new(DirectConnector));
        let outbounds_mut = Arc::make_mut(&mut self.outbounds);
        for proxy in affected {
            if let Some(connector) = build_proxy_connector(proxy, &direct) {
                outbounds_mut.insert(proxy.name.clone(), connector);
            }
        }
        Arc::make_mut(&mut self.outbound_fingerprints).extend(next_fps);
        self.hops = Arc::new(Hops::new(
            self.outbounds.clone(),
            self.groups.clone(),
            group_state.clone(),
        ));
        self.egress = self.egress.with_hops(&self.hops);
        true
    }

    /// Whether chained dials go through the same outbounds and groups as
    /// `other`'s.
    pub(crate) fn shares_hops_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.hops, &other.hops)
    }

    pub(crate) fn sync_dns_outbounds(&self, clear_connections: bool) {
        self.dns.update_outbounds(
            self.outbounds.clone(),
            self.groups.clone(),
            &self.hops,
            clear_connections,
        );
    }

    pub(crate) fn has_outbound(&self, name: &str) -> bool {
        self.outbounds.contains_key(name)
    }

    pub(crate) fn has_group(&self, name: &str) -> bool {
        self.groups.contains_key(name)
    }

    pub(crate) fn policy_group(&self, name: &str) -> Option<&CompiledPolicyGroup> {
        self.groups.get(name)
    }

    /// Which member each group that chooses one itself uses right now, for
    /// a host that reports it (see
    /// [`CorePolicyState::automatic_members`](crate::CorePolicyState)). The
    /// Select groups are the user's own choices, reported from the same
    /// state.
    pub(crate) fn automatic_members(
        &self,
        state: &GroupStateTable,
    ) -> std::collections::BTreeMap<String, String> {
        self.groups
            .iter()
            .filter(|(_, group)| !matches!(group.kind, PolicyGroupKind::Select))
            .filter_map(|(name, _)| {
                group_member_in_use(&self.groups, &self.outbounds, state, name)
                    .map(|member| (name.clone(), member))
            })
            .collect()
    }

    /// Registers a synthetic connector on a compiled snapshot for unit tests.
    #[cfg(test)]
    pub(crate) fn insert_outbound_for_test(
        &mut self,
        name: &str,
        connector: Arc<dyn OutboundConnector>,
    ) {
        static NEXT_TEST_OUTBOUND_FP: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(1 << 62);
        Arc::make_mut(&mut self.outbound_fingerprints).insert(
            name.to_string(),
            NEXT_TEST_OUTBOUND_FP.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        );
        Arc::make_mut(&mut self.outbounds).insert(name.to_string(), connector);
        self.hops = Arc::new(Hops::new(
            self.outbounds.clone(),
            self.groups.clone(),
            self.dns.group_state(),
        ));
        self.egress = self.egress.with_hops(&self.hops);
        self.rebuild_dns();
    }
}

fn build_proxy_connector(
    proxy: &ProxyNode,
    direct: &Arc<dyn OutboundConnector>,
) -> Option<Arc<dyn OutboundConnector>> {
    if proxy.options.is_rejected() {
        return None;
    }
    let dialer = Dialer::new(proxy.dialer_proxy());
    if matches!(proxy.protocol, ProxyProtocol::OpenVpn) {
        let default_opts;
        let opts = match &proxy.options {
            ProxyNodeOptions::OpenVpn(opts) => opts,
            ProxyNodeOptions::None => {
                default_opts = OpenVpnNodeOptions::default();
                &default_opts
            }
            _ => return None,
        };
        return Some(Arc::new(OpenVpnConnector::new(opts, dialer)));
    }
    let (host, port) = (proxy.server.as_ref()?, proxy.port?);
    match (&proxy.protocol, &proxy.options) {
        (ProxyProtocol::Http, ProxyNodeOptions::None) => Some(Arc::new(HttpProxyConnector {
            host: host.clone(),
            port,
            dialer,
            auth: None,
            tls: ProxyTls::PLAIN,
        })),
        (ProxyProtocol::Http, ProxyNodeOptions::Http(opts)) => Some(Arc::new(HttpProxyConnector {
            host: host.clone(),
            port,
            dialer,
            auth: proxy_auth(opts.username.as_deref(), opts.password.as_deref()),
            tls: ProxyTls::from_node(host, opts.tls.as_ref()),
        })),
        (ProxyProtocol::Socks5, ProxyNodeOptions::None) => Some(Arc::new(Socks5ProxyConnector {
            host: host.clone(),
            port,
            dialer,
            auth: None,
            tls: ProxyTls::PLAIN,
            udp: false,
        })),
        (ProxyProtocol::Socks5, ProxyNodeOptions::Socks5(opts)) => {
            Some(Arc::new(Socks5ProxyConnector {
                host: host.clone(),
                port,
                dialer,
                auth: proxy_auth(opts.username.as_deref(), opts.password.as_deref()),
                tls: ProxyTls::from_node(host, opts.tls.as_ref()),
                udp: opts.udp,
            }))
        }
        (ProxyProtocol::Hysteria2, ProxyNodeOptions::Hysteria2(opts)) => Some(Arc::new(
            Hysteria2Connector::new(host.clone(), port, dialer, opts),
        )),
        (ProxyProtocol::Hysteria2, ProxyNodeOptions::None) => Some(Arc::new(
            Hysteria2Connector::new(host.clone(), port, dialer, &Hysteria2NodeOptions::default()),
        )),
        (ProxyProtocol::AnyTls, ProxyNodeOptions::AnyTls(opts)) => Some(Arc::new(
            AnyTlsConnector::new(host.clone(), port, dialer, opts),
        )),
        (ProxyProtocol::AnyTls, ProxyNodeOptions::None) => Some(Arc::new(AnyTlsConnector::new(
            host.clone(),
            port,
            dialer,
            &AnyTlsNodeOptions::default(),
        ))),
        (ProxyProtocol::Shadowsocks, ProxyNodeOptions::Shadowsocks(opts)) => Some(Arc::new(
            ShadowsocksConnector::new(host.clone(), port, dialer, opts),
        )),
        (ProxyProtocol::Shadowsocks, ProxyNodeOptions::None) => {
            Some(Arc::new(ShadowsocksConnector::new(
                host.clone(),
                port,
                dialer,
                &ShadowsocksNodeOptions::default(),
            )))
        }
        (ProxyProtocol::Trojan, ProxyNodeOptions::Trojan(opts)) => Some(Arc::new(
            TrojanConnector::new(host.clone(), port, dialer, opts),
        )),
        (ProxyProtocol::Trojan, ProxyNodeOptions::None) => Some(Arc::new(TrojanConnector::new(
            host.clone(),
            port,
            dialer,
            &TrojanNodeOptions::default(),
        ))),
        (ProxyProtocol::Vless, ProxyNodeOptions::Vless(opts)) => Some(Arc::new(
            VlessConnector::new(host.clone(), port, dialer, opts),
        )),
        (ProxyProtocol::Vless, ProxyNodeOptions::None) => Some(Arc::new(VlessConnector::new(
            host.clone(),
            port,
            dialer,
            &VlessNodeOptions::default(),
        ))),
        (ProxyProtocol::WireGuard, ProxyNodeOptions::WireGuard(opts)) => Some(Arc::new(
            WireGuardConnector::new(host.clone(), port, dialer, opts),
        )),
        (ProxyProtocol::WireGuard, ProxyNodeOptions::None) => Some(Arc::new(
            WireGuardConnector::new(host.clone(), port, dialer, &WireGuardNodeOptions::default()),
        )),
        (ProxyProtocol::Direct, ProxyNodeOptions::None) => Some(Arc::clone(direct)),
        _ => None,
    }
}

fn compile_node_test_urls(profile: &RuntimeProfile) -> HashMap<String, String> {
    profile
        .proxies
        .iter()
        .filter_map(|proxy| Some((proxy.name.clone(), proxy.test_url()?.to_owned())))
        .collect()
}

fn compile_node_dialers(profile: &RuntimeProfile) -> HashMap<String, String> {
    profile
        .proxies
        .iter()
        .filter_map(|proxy| Some((proxy.name.clone(), proxy.dialer_proxy()?.to_owned())))
        .collect()
}

fn groups_equal(compiled: &HashMap<String, CompiledPolicyGroup>, profile: &RuntimeProfile) -> bool {
    compiled.len() == profile.groups.len()
        && profile.groups.iter().all(|group| {
            compiled.get(&group.name).is_some_and(|existing| {
                existing.kind.as_str() == group.kind.as_str()
                    && existing.members == group.members
                    && existing.interval_seconds == group.interval_seconds
                    && existing.test_url == group.test_url
                    && existing.selected == group.selected
            })
        })
}

/// One number for `value` that is the same for the life of the process and
/// never `DIRECT`'s zero. A reload keeps an outbound's connector, and the
/// sessions through it, while the outbound's number stays.
fn fingerprint(value: &impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish().max(1)
}

const MAX_FINGERPRINT_CHAIN_DEPTH: usize = 16;

fn proxy_has_connector(proxy: &ProxyNode) -> bool {
    if proxy.options.is_rejected() {
        return false;
    }
    if matches!(proxy.protocol, ProxyProtocol::OpenVpn) {
        return matches!(
            proxy.options,
            ProxyNodeOptions::OpenVpn(_) | ProxyNodeOptions::None
        );
    }
    if proxy.server.is_none() || proxy.port.is_none() {
        return false;
    }
    matches!(
        (&proxy.protocol, &proxy.options),
        (
            ProxyProtocol::Http,
            ProxyNodeOptions::None | ProxyNodeOptions::Http(_)
        ) | (
            ProxyProtocol::Socks5,
            ProxyNodeOptions::None | ProxyNodeOptions::Socks5(_)
        ) | (
            ProxyProtocol::Hysteria2,
            ProxyNodeOptions::None | ProxyNodeOptions::Hysteria2(_)
        ) | (
            ProxyProtocol::AnyTls,
            ProxyNodeOptions::None | ProxyNodeOptions::AnyTls(_)
        ) | (
            ProxyProtocol::Shadowsocks,
            ProxyNodeOptions::None | ProxyNodeOptions::Shadowsocks(_)
        ) | (
            ProxyProtocol::Trojan,
            ProxyNodeOptions::None | ProxyNodeOptions::Trojan(_)
        ) | (
            ProxyProtocol::Vless,
            ProxyNodeOptions::None | ProxyNodeOptions::Vless(_)
        ) | (
            ProxyProtocol::WireGuard,
            ProxyNodeOptions::None | ProxyNodeOptions::WireGuard(_)
        ) | (ProxyProtocol::Direct, ProxyNodeOptions::None)
    )
}

fn compile_outbound_fingerprints(
    proxies: &[ProxyNode],
    groups: &HashMap<String, CompiledPolicyGroup>,
    group_state: &GroupStateTable,
) -> (HashMap<String, u64>, Arc<[ProxyNode]>) {
    let mut fingerprints = HashMap::from([("DIRECT".into(), 0), ("direct".into(), 0)]);
    let mut chained = HashMap::new();
    for proxy in proxies.iter().filter(|proxy| proxy_has_connector(proxy)) {
        fingerprints.insert(proxy.name.clone(), proxy_node_fingerprint(proxy));
        // The last usable definition of a name wins, including an unchained replacement.
        if proxy
            .dialer_proxy()
            .is_some_and(|via| via != "DIRECT" && via != "direct")
        {
            chained.insert(proxy.name.as_str(), proxy);
        } else {
            chained.remove(proxy.name.as_str());
        }
    }
    let chained: Arc<[ProxyNode]> = chained.into_values().cloned().collect();
    let effective = chained_fingerprints(&chained, &fingerprints, groups, group_state, None);
    fingerprints.extend(effective);
    (fingerprints, chained)
}

struct ChainFingerprints<'a> {
    chains: HashMap<&'a str, (&'a str, u64)>,
    leaves: &'a HashMap<String, u64>,
    groups: &'a HashMap<String, CompiledPolicyGroup>,
    group_state: &'a GroupStateTable,
    selections: Option<&'a std::collections::BTreeMap<String, String>>,
}

fn chained_fingerprints(
    proxies: &[ProxyNode],
    leaves: &HashMap<String, u64>,
    groups: &HashMap<String, CompiledPolicyGroup>,
    group_state: &GroupStateTable,
    selections: Option<&std::collections::BTreeMap<String, String>>,
) -> HashMap<String, u64> {
    let context = ChainFingerprints {
        chains: proxies
            .iter()
            .filter_map(|proxy| {
                Some((
                    proxy.name.as_str(),
                    (proxy.dialer_proxy()?, proxy_node_fingerprint(proxy)),
                ))
            })
            .collect(),
        leaves,
        groups,
        group_state,
        selections,
    };
    let mut visiting = Vec::new();
    let mut memo = HashMap::new();
    proxies
        .iter()
        .map(|proxy| {
            (
                proxy.name.clone(),
                context.target(&proxy.name, &mut visiting, &mut memo).0,
            )
        })
        .collect()
}

impl ChainFingerprints<'_> {
    fn target(
        &self,
        name: &str,
        visiting: &mut Vec<String>,
        memo: &mut HashMap<String, u64>,
    ) -> (u64, bool) {
        if name == "DIRECT" || name == "direct" {
            return (0, false);
        }
        let chained = self.chains.get(name).copied();
        if chained.is_none() {
            if let Some(&fp) = self.leaves.get(name) {
                return (fp, false);
            }
        }
        if let Some(&cached) = memo.get(name) {
            return (cached, false);
        }
        if visiting.len() >= MAX_FINGERPRINT_CHAIN_DEPTH || visiting.iter().any(|v| v == name) {
            return (fingerprint(&(5_u8, name)), true);
        }
        let mut stack_dep = false;
        let fp = if let Some((via, own_fp)) = chained {
            visiting.push(name.to_owned());
            let (via_fp, dep) = self.target(via, visiting, memo);
            visiting.pop();
            stack_dep = dep;
            fingerprint(&(1_u8, own_fp, via, via_fp))
        } else if let Some(group) = self.groups.get(name) {
            let chosen = matches!(group.kind, PolicyGroupKind::Select).then(|| {
                self.selections
                    .and_then(|overrides| overrides.get(name).cloned())
                    .or_else(|| self.group_state.effective_selection(name, group))
            });
            visiting.push(name.to_owned());
            let member_fps: Vec<u64> = group
                .members
                .iter()
                .map(|member| {
                    let (member_fp, dep) = self.target(member, visiting, memo);
                    stack_dep |= dep;
                    member_fp
                })
                .collect();
            visiting.pop();
            fingerprint(&(
                2_u8,
                group.kind.as_str(),
                &group.selected,
                chosen,
                &group.members,
                member_fps,
            ))
        } else {
            fingerprint(&(3_u8, name))
        };
        if !stack_dep {
            memo.insert(name.to_owned(), fp);
        }
        (fp, stack_dep)
    }
}

/// The node's own number: everything its connector is built from, and
/// neither its `id` nor its name.
fn proxy_node_fingerprint(proxy: &ProxyNode) -> u64 {
    // Named in full, so a field a node gains has to be placed here.
    let ProxyNode {
        id: _,
        name: _,
        protocol,
        server,
        port,
        dialer_proxy: _,
        test_url: _,
        options,
    } = proxy;
    fingerprint(&(protocol, server, port, proxy.dialer_proxy(), options))
}

/// The groups with a rejecting outbound among their members, or among the
/// members of a group they hold.
fn groups_reaching_a_reject(groups: &HashMap<String, CompiledPolicyGroup>) -> HashSet<String> {
    let mut reaching = HashSet::new();
    loop {
        let found = reaching.len();
        for (name, group) in groups {
            if !reaching.contains(name)
                && group.members.iter().any(|member| {
                    crate::rule_engine::is_reject_outbound(member) || reaching.contains(member)
                })
            {
                reaching.insert(name.clone());
            }
        }
        if reaching.len() == found {
            return reaching;
        }
    }
}

/// A group name resolved to the concrete outbound that will actually be
/// dialed. `name` is the concrete node (`DIRECT` or a proxy name) used for
/// health accounting and stats; `connector` borrows the pinned snapshot.
pub(crate) struct ResolvedOutbound<'a> {
    pub(crate) name: String,
    pub(crate) connector: &'a dyn OutboundConnector,
}

/// Session state that must survive snapshot swaps: fake-IP mappings that
/// clients already hold and the live flow/session tables. Cloning shares
/// the underlying tables.
#[derive(Debug, Clone)]
pub(crate) struct NativeCoreSessionState {
    pub(crate) route_admission: Arc<RwLock<RouteAdmission>>,
    pub(crate) lifetime: CancellationToken,
    pub(crate) fake_dns: FakeDnsStore,
    pub(crate) udp_sessions: crate::udp::UdpSessionTable,
    /// Persistent selector choices and per-outbound passive health. Durable
    /// across snapshot swaps so re-applying a profile neither forgets the
    /// user's selection nor amnesties a node the failure signal just ejected.
    pub(crate) group_state: GroupStateTable,
    /// Ledger of live TCP relay sessions: admission control, kill switch,
    /// connection table, leak audit.
    pub(crate) registry: SessionRegistry,
    /// Sniff-stage counters; the zero-latency gate asserts
    /// `attempted` stays zero when no rule could use a sniffed domain.
    pub(crate) sniff_stats: crate::sniff::SniffStats,
    /// Bytes relayed since the device started, fed by the TCP relays the
    /// registry hands out and by the UDP session table.
    pub(crate) traffic_volume: Arc<crate::telemetry::TrafficVolumeCounter>,
    /// Monotonic cumulative and live per-user traffic ledger across TCP and UDP.
    pub(crate) user_traffic: Arc<crate::telemetry::UserTrafficLedger>,
    /// The runtime each capture queue's pump runs on.
    pub(crate) pump_runtimes: crate::packet::PumpRuntimes,
}

impl Default for NativeCoreSessionState {
    fn default() -> Self {
        Self::with_capacities(crate::CoreCapacityConfig::default())
    }
}

impl NativeCoreSessionState {
    pub(crate) fn with_capacities(capacities: crate::CoreCapacityConfig) -> Self {
        crate::tls::warm_crypto_rng();
        let capacities = capacities.sanitized();
        let traffic_volume = Arc::new(crate::telemetry::TrafficVolumeCounter::default());
        let user_traffic = Arc::new(crate::telemetry::UserTrafficLedger::default());
        Self {
            route_admission: Arc::default(),
            lifetime: CancellationToken::default(),
            fake_dns: FakeDnsStore::default(),
            udp_sessions: crate::udp::UdpSessionTable::with_capacities_counting_into(
                capacities,
                Arc::clone(&traffic_volume),
                Arc::clone(&user_traffic),
            ),
            group_state: GroupStateTable::default(),
            registry: SessionRegistry::with_capacity_counting_into(
                capacities.max_tcp_sessions,
                Arc::clone(&traffic_volume),
                Arc::clone(&user_traffic),
            ),
            sniff_stats: crate::sniff::SniffStats::default(),
            pump_runtimes: crate::packet::PumpRuntimes::default(),
            traffic_volume,
            user_traffic,
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct RouteAdmission {
    pub(crate) epoch: u64,
    pub(crate) cancellation: CancellationToken,
    pub(crate) tasks: TaskTracker,
    pub(crate) retired: Vec<crate::RetirementTicket>,
}

/// A live session's place in the route epoch that admitted it.
///
/// Held by the session's pinned runtime, so it lasts exactly as long as the
/// session's task does, and by the ledger entry the session registered, so
/// the ledger is where a policy change finds it.
#[derive(Debug)]
pub(crate) struct EpochMembership(Mutex<tokio_util::task::task_tracker::TaskTrackerToken>);

impl EpochMembership {
    pub(crate) fn of(tasks: &TaskTracker) -> Arc<Self> {
        Arc::new(Self(Mutex::new(tasks.token())))
    }

    /// Joins `tasks` instead, which the session's own task cannot do for
    /// itself: its place moves while it runs.
    pub(crate) fn move_to(&self, tasks: &TaskTracker) {
        // The new place is taken before the old one is given up, so the
        // epoch being left never looks complete while this session is
        // between the two.
        *self.0.lock().expect("session epoch membership") = tasks.token();
    }
}

impl RouteAdmission {
    pub(crate) fn advance(&mut self) -> crate::RetirementTicket {
        self.cancellation.cancel();
        self.tasks.close();
        let ticket = crate::RetirementTicket::new(self.epoch, self.tasks.clone());
        self.retired.retain(|ticket| !ticket.is_complete());
        self.retired.push(ticket.clone());
        self.epoch = self.epoch.wrapping_add(1);
        self.cancellation = CancellationToken::new();
        self.tasks = TaskTracker::new();
        ticket
    }
}

/// One session's pinned view of the data plane: the snapshot current at pin
/// time plus shared handles to the durable session state. Cloning shares
/// both; a clone held by a spawned task keeps its snapshot alive until the
/// task ends, which is the drain semantic.
#[derive(Debug, Clone)]
pub(crate) struct NativeCoreRuntime {
    snapshot: Arc<RuntimeSnapshot>,
    sessions: NativeCoreSessionState,
    connection_cancellation: CancellationToken,
    tasks: TaskTracker,
    /// Set for one inbound session, whose task holds this runtime: that is
    /// what puts the session in its route epoch's completion ticket. A
    /// runtime pinned for anything else -- a packet pump, a health probe, a
    /// status read -- is in no epoch of its own.
    epoch: Option<Arc<EpochMembership>>,
    device: Option<crate::NativeCoreDevice>,
}

impl NativeCoreRuntime {
    #[cfg(test)]
    pub(crate) fn compile(profile: &RuntimeProfile) -> Self {
        Self::compile_with_egress(profile, NativeCoreEgressConfig::default())
    }

    #[cfg(any(test, feature = "bench-internals"))]
    pub(crate) fn compile_with_egress(
        profile: &RuntimeProfile,
        egress_config: NativeCoreEgressConfig,
    ) -> Self {
        Self::compile_with_egress_and_capture(
            profile,
            egress_config,
            NativeCoreCaptureConfig::default(),
        )
    }

    #[cfg(any(test, feature = "bench-internals"))]
    pub(crate) fn compile_with_egress_and_capture(
        profile: &RuntimeProfile,
        egress_config: NativeCoreEgressConfig,
        capture_config: NativeCoreCaptureConfig,
    ) -> Self {
        let sessions = NativeCoreSessionState::default();
        Self::pinned(
            Arc::new(RuntimeSnapshot::compile(
                profile,
                egress_config,
                capture_config,
                None,
                sessions.group_state.clone(),
            )),
            sessions,
        )
    }

    /// A runtime over a snapshot of its own: a standalone Core's, a test's.
    /// A device's sessions pin through `NativeCoreDevice::tracked_session`
    /// or `pinned_runtime`, which read the device's snapshot under the
    /// admission lock; read before it, a snapshot can be the one a policy
    /// update replaced while this waited for the lock.
    pub(crate) fn pinned(snapshot: Arc<RuntimeSnapshot>, sessions: NativeCoreSessionState) -> Self {
        let admission = sessions
            .route_admission
            .read()
            .expect("route admission lock");
        Self::pinned_at(snapshot, sessions.clone(), &admission)
    }

    pub(crate) fn pinned_at(
        snapshot: Arc<RuntimeSnapshot>,
        mut sessions: NativeCoreSessionState,
        admission: &RouteAdmission,
    ) -> Self {
        // The view holds the pool where the DNS service can answer out of
        // it: in fake-IP mode, and in global mode, which does so whatever
        // the DNS mode once its outbound is a proxy, as a selection can
        // make it at any moment. Whether it does is the service's word at
        // the time a flow asks (`claims_pool_address`).
        let dns = &snapshot.dns.config;
        let fake_ip_mode = dns.enabled && dns.enhanced_mode == crate::dns::config::DnsMode::FakeIp;
        let pool = (fake_ip_mode || snapshot.traffic_policy_mode == TrafficPolicyMode::Global)
            .then_some(dns.fake_ip_range);
        sessions.fake_dns = sessions.fake_dns.with_range(pool);
        Self {
            snapshot,
            sessions,
            connection_cancellation: admission.cancellation.clone(),
            tasks: admission.tasks.clone(),
            epoch: None,
            device: None,
        }
    }

    pub(crate) fn with_device(mut self, device: crate::NativeCoreDevice) -> Self {
        self.device = Some(device);
        self
    }

    pub(crate) fn into_device_or_ephemeral(self) -> crate::NativeCoreDevice {
        if let Some(device) = self.device {
            return device;
        }
        crate::NativeCoreDevice::from_runtime_parts(self.snapshot, self.sessions)
    }

    /// The same view, as one session's: it takes a place in the route epoch
    /// and holds it for as long as the session's task holds this runtime.
    pub(crate) fn joining_epoch(mut self) -> Self {
        self.epoch = Some(EpochMembership::of(&self.tasks));
        self
    }

    pub(crate) fn connection_cancellation(&self) -> CancellationToken {
        self.connection_cancellation.clone()
    }

    /// This session's place in its route epoch, for the ledger it registers
    /// in to hold.
    pub(crate) fn epoch_membership(&self) -> Option<Arc<EpochMembership>> {
        self.epoch.clone()
    }

    /// Releases the pinned `RuntimeSnapshot` while returning the session's
    /// route-epoch membership so long-lived established relays do not retain
    /// retired rule/GeoData/DNS snapshots in memory.
    pub(crate) fn into_epoch_membership(self) -> Option<Arc<EpochMembership>> {
        self.epoch
    }

    pub(crate) fn with_route_admission<T>(&self, commit: impl FnOnce() -> T) -> Result<T, String> {
        // Route publication takes the write side. Keep this read side only
        // through the synchronous ledger/mailbox commit, never across IO.
        let _admission = self
            .sessions
            .route_admission
            .read()
            .expect("route admission lock");
        if self.connection_cancellation.is_cancelled() {
            return Err("routing changed before session admission".into());
        }
        Ok(commit())
    }

    pub(crate) fn task_tracker(&self) -> &TaskTracker {
        &self.tasks
    }

    /// Routes with only the address the input carries: a rule asking for a
    /// resolved address does not match. Flows resolve first through
    /// [`Self::match_route`].
    pub(crate) fn route(&self, input: &RouteMatchInput) -> crate::RouteDecision {
        self.route_unresolved(input).0
    }

    /// [`Self::route`], and whether a rule asked for the destination's
    /// address: the packet stage cannot wait on DNS and leaves such a
    /// datagram to the UDP session.
    pub(crate) fn route_unresolved(&self, input: &RouteMatchInput) -> (crate::RouteDecision, bool) {
        let (decision, address_pending) = self.snapshot.rule_engine.route_unresolved(
            input,
            self.snapshot.traffic_policy_mode,
            &self.snapshot.global_outbound,
            &self.udp_acceptance_ref(&input.as_ref()),
        );
        (self.settled(decision, input), address_pending)
    }

    /// Borrowed fast path for packet classification: returns the decided
    /// outbound name without allocating a [`crate::RouteDecision`].
    pub(crate) fn route_outbound_unresolved<'a>(
        &'a self,
        input: &RouteMatchRef<'_>,
    ) -> (std::borrow::Cow<'a, str>, bool) {
        let (outbound, address_pending) = self.snapshot.rule_engine.route_outbound_unresolved(
            input,
            self.snapshot.traffic_policy_mode,
            &self.snapshot.global_outbound,
            &self.udp_acceptance_ref(input),
        );
        if self.snapshot.rejecting_groups.contains(outbound) {
            let chosen = resolve_outbound_name(
                &self.snapshot.groups,
                &self.snapshot.outbounds,
                &self.sessions.group_state,
                outbound,
                &route_target_ref(input),
            );
            if let Some(reject) = chosen.filter(|name| crate::rule_engine::is_reject_outbound(name))
            {
                return (std::borrow::Cow::Owned(reject), address_pending);
            }
        }
        (std::borrow::Cow::Borrowed(outbound), address_pending)
    }

    /// The decision, with a group that chooses a rejecting outbound right
    /// now replaced by that outbound: the "ad blocking: REJECT or DIRECT"
    /// selector most converted subscriptions carry refuses a flow as a rule
    /// to `REJECT` does, and everything that asks whether a route rejects
    /// asks the decision.
    pub(crate) fn settled(
        &self,
        mut decision: crate::RouteDecision,
        input: &RouteMatchInput,
    ) -> crate::RouteDecision {
        if self.snapshot.rejecting_groups.contains(&decision.outbound) {
            let chosen = resolve_outbound_name(
                &self.snapshot.groups,
                &self.snapshot.outbounds,
                &self.sessions.group_state,
                &decision.outbound,
                &route_target(input),
            );
            if let Some(reject) = chosen.filter(|name| crate::rule_engine::is_reject_outbound(name))
            {
                decision.outbound = reject;
            }
        }
        decision
    }

    /// Match once unless a rule asks for DNS. Admission resolves the live
    /// group choice when it commits the connection.
    pub(crate) async fn match_route(
        &self,
        input: &RouteMatchInput,
    ) -> (crate::RouteDecision, Option<RuleAddress>) {
        let from_rule = match self.route_step(input, None) {
            RouteStep::Decided(decision) => return (decision, None),
            RouteStep::NeedsAddress(from_rule) => from_rule,
        };
        let address = self.resolve_rule_address(input, from_rule).await;
        let RouteStep::Decided(decision) = self.route_step(input, Some(address)) else {
            unreachable!("a route given an address never asks for one");
        };
        (decision, Some(address))
    }

    pub(crate) async fn resolve_rule_address(
        &self,
        input: &RouteMatchInput,
        from_rule: usize,
    ) -> RuleAddress {
        let target = ConnectTarget {
            host: input
                .host
                .as_deref()
                .expect("IP rule requested a name")
                .into(),
            port: input.destination_port.unwrap_or(0),
        };
        let ip = self
            .dns_service()
            .resolve_target(
                &target,
                crate::dns::service::QueryPurpose::Application,
                crate::dns::service::QueryContext::default(),
            )
            .await
            .ok()
            .and_then(|resolved| resolved.ip());
        RuleAddress { from_rule, ip }
    }

    /// Routes with an address from the connection's original rule evaluation.
    pub(crate) fn route_with_address(
        &self,
        input: &RouteMatchInput,
        address: Option<RuleAddress>,
    ) -> crate::RouteDecision {
        match self.route_step(input, address) {
            RouteStep::Decided(decision) => self.settled(decision, input),
            RouteStep::NeedsAddress(_) => self.route(input),
        }
    }

    /// One routing step: the route, or the rule that needs the address of a
    /// destination known only by name.
    pub(crate) fn route_step(
        &self,
        input: &RouteMatchInput,
        address: Option<RuleAddress>,
    ) -> RouteStep {
        self.snapshot.rule_engine.route_with_policy(
            input,
            self.snapshot.traffic_policy_mode,
            &self.snapshot.global_outbound,
            &self.udp_acceptance(input),
            address,
        )
    }

    /// Which outbounds a flow may take: a UDP flow only those that carry it.
    fn udp_acceptance(&self, input: &RouteMatchInput) -> impl Fn(&str) -> bool + '_ {
        self.udp_acceptance_ref(&input.as_ref())
    }

    fn udp_acceptance_ref(&self, input: &RouteMatchRef<'_>) -> impl Fn(&str) -> bool + '_ {
        let is_udp = input.network == Some(TransportNetwork::Udp);
        let lazy_target = std::cell::OnceCell::new();
        let host_owned = input.host.map(crate::target::TargetHost::from_str_slice);
        let dst_ip = input.destination_ip;
        let dst_port = input.destination_port;
        move |outbound| {
            if !is_udp {
                return true;
            }
            if let Some(connector) = self.snapshot.outbounds.get(outbound) {
                return connector.udp_enabled();
            }
            if crate::rule_engine::is_reject_outbound(outbound) {
                return true;
            }
            let target = lazy_target.get_or_init(|| ConnectTarget {
                host: host_owned
                    .clone()
                    .or_else(|| dst_ip.map(crate::target::TargetHost::from_ip))
                    .unwrap_or_default(),
                port: dst_port.unwrap_or(443),
            });
            outbound_takes_udp(
                &self.snapshot.groups,
                &self.snapshot.outbounds,
                &self.sessions.group_state,
                outbound,
                target,
            )
        }
    }

    pub(crate) fn profile_id(&self) -> &Arc<str> {
        &self.snapshot.profile_id
    }

    pub(crate) fn rule_engine(&self) -> &RuleEngine {
        &self.snapshot.rule_engine
    }

    pub(crate) fn snapshot_outbound_fingerprint(&self, name: &str) -> Option<u64> {
        self.snapshot.outbound_fingerprint(name)
    }

    pub(crate) fn egress(&self) -> &EgressRuntime {
        &self.snapshot.egress
    }

    pub(crate) fn dns_service(&self) -> &Arc<DnsService> {
        &self.snapshot.dns
    }

    pub(crate) fn capture(&self) -> &NativeCoreCaptureConfig {
        &self.snapshot.capture
    }

    /// The mode and global outbound this view routes by.
    pub(crate) fn traffic_policy(&self) -> (TrafficPolicyMode, &str) {
        (
            self.snapshot.traffic_policy_mode,
            &self.snapshot.global_outbound,
        )
    }

    /// Resolves a routed outbound name — a concrete node or a policy group —
    /// to the concrete endpoint to dial right now. Group
    /// resolution consults the durable [`GroupStateTable`], so the answer
    /// reflects live health and the user's selection.
    pub(crate) fn resolve_outbound(
        &self,
        outbound: &str,
        target: &ConnectTarget,
    ) -> Option<ResolvedOutbound<'_>> {
        let name = resolve_outbound_name(
            &self.snapshot.groups,
            &self.snapshot.outbounds,
            &self.sessions.group_state,
            outbound,
            target,
        )?;
        let connector = self.snapshot.outbounds.get(&name)?.as_ref();
        Some(ResolvedOutbound { name, connector })
    }

    /// Lets the UrlTest groups take in new probe latencies: resolving each
    /// one moves its pick to a node that is now faster by the tolerance, and
    /// only a moved pick advances the group state's version, which is what
    /// sends the flows routed through the group to the new member. Flows do
    /// not resolve their group again while the version stands.
    fn repick_url_test_groups(&self, target: &ConnectTarget) {
        for (name, group) in self.snapshot.groups.iter() {
            if matches!(group.kind, PolicyGroupKind::UrlTest) {
                let _ = self.resolve_outbound(name, target);
            }
        }
    }

    pub(crate) fn group_state(&self) -> &GroupStateTable {
        &self.sessions.group_state
    }

    pub(crate) fn global_outbound(&self) -> &str {
        &self.snapshot.global_outbound
    }

    pub(crate) fn session_registry(&self) -> &SessionRegistry {
        &self.sessions.registry
    }

    pub(crate) fn sniff_stats(&self) -> &crate::sniff::SniffStats {
        &self.sessions.sniff_stats
    }

    /// Whether a route can depend on the flow's process, so a new flow waits
    /// for attribution before it is routed.
    pub(crate) fn routes_by_process(&self) -> bool {
        self.snapshot
            .rule_engine
            .routes_by_process_for(self.snapshot.traffic_policy_mode)
    }

    /// Whether the sniff stage applies to this target at all:
    /// the profile must have a reachable domain rule, the target must be a
    /// bare IP the fake-IP table cannot name, and the port must plausibly
    /// carry a client-first TLS/HTTP flight.
    pub(crate) fn should_sniff(&self, target: &ConnectTarget) -> bool {
        self.snapshot
            .rule_engine
            .wants_sniffed_host_for(self.snapshot.traffic_policy_mode)
            && crate::sniff::is_sniffable_port(target.port)
            && target.ip().is_some()
    }

    /// Whether a bare-IP UDP datagram on `port` should check for a QUIC Initial
    /// ClientHello SNI when domain rules are reachable.
    pub(crate) fn should_sniff_udp_port(&self, port: Option<u16>) -> bool {
        port.is_some_and(crate::sniff::is_quic_sniffable_port)
            && self
                .snapshot
                .rule_engine
                .wants_sniffed_host_for(self.snapshot.traffic_policy_mode)
    }

    pub(crate) fn outbound_table(&self) -> &OutboundTable {
        &self.snapshot.outbounds
    }

    pub(crate) fn fake_dns(&self) -> &FakeDnsStore {
        &self.sessions.fake_dns
    }

    /// The runtime each capture queue's pump runs on.
    pub(crate) fn pump_runtimes(&self) -> &crate::packet::PumpRuntimes {
        &self.sessions.pump_runtimes
    }

    pub(crate) fn udp_sessions(&self) -> &crate::udp::UdpSessionTable {
        &self.sessions.udp_sessions
    }

    pub(crate) fn fake_dns_domain_for_ip(&self, ip: IpAddr) -> Option<String> {
        match ip {
            IpAddr::V4(ip) => self.sessions.fake_dns.lookup_ipv4(ip),
            IpAddr::V6(ip) => self.sessions.fake_dns.lookup_ipv6(ip),
        }
    }

    /// A fake-range IP the store cannot name, for example an answer minted
    /// by an earlier capture session. Fake ranges are virtual, so a
    /// dial to such a target can only black-hole — callers reject the flow.
    pub(crate) fn is_stale_fake_target(&self, ip: IpAddr) -> bool {
        self.claims_pool_address(ip) && self.fake_dns_domain_for_ip(ip).is_none()
    }

    /// Whether `ip` sits inside a core-owned fake-IP block, mapped or stale.
    /// ICMP echo requests to these ranges are answered locally (matrix #11)
    /// because they are virtual and ICMP cannot be relayed through the proxy.
    pub(crate) fn is_fake_range_target(&self, ip: IpAddr) -> bool {
        self.claims_pool_address(ip) || self.sessions.fake_dns.maps(ip)
    }

    /// Whether `ip` is an address of the pool while the DNS service answers
    /// applications out of it, by the service's own word now. A pool nothing
    /// is answered out of claims no address: one inside it that no mapping
    /// names is a real one, such as an upstream fake-IP resolver's.
    fn claims_pool_address(&self, ip: IpAddr) -> bool {
        self.sessions.fake_dns.in_pool(ip) && self.snapshot.dns.answers_from_pool()
    }

    #[cfg(test)]
    pub(crate) fn resolve_packet_destination_host(&self, ip: IpAddr) -> String {
        self.fake_dns_domain_for_ip(ip)
            .unwrap_or_else(|| ip.to_string())
    }
}

/// The rule-match input for a TCP dial, built from the dial target: a fake
/// IP has already given way to its domain and is no address of the
/// destination, while a real IP stays beside a sniffed host so IP rules keep
/// matching it. `source` is the client's end of the flow, which the source
/// rules read. Process metadata is added by the ingress dispatcher.
pub(crate) fn tcp_route_match_input(
    target: &ConnectTarget,
    host: Option<&str>,
    source: Option<SocketAddr>,
) -> RouteMatchInput {
    RouteMatchInput {
        host: host.map(str::to_string).or_else(|| target.host_for_route()),
        destination_ip: target.ip(),
        destination_port: Some(target.port),
        source_ip: source.map(|source| source.ip().to_canonical()),
        source_port: source.map(|source| source.port()),
        network: Some(crate::rule_engine::TransportNetwork::Tcp),
        ..Default::default()
    }
}

/// Whole-dial safety net: resolve, connect, and protocol
/// handshake together. Inner steps carry tighter budgets for precise errors
/// (the per-connect slices and the 5s DNS query budget); this ceiling exists so
/// no connector step — a proxy that accepts TCP and never answers its
/// handshake, an unbudgeted system resolve — can hold a session in Dialing
/// indefinitely.
#[cfg(test)]
pub(crate) async fn open_outbound_connection(
    runtime: &NativeCoreRuntime,
    target: &ConnectTarget,
    outbound: &str,
    early_data: &[u8],
) -> Result<(BoxedOutboundStream, EgressBinding), TcpFlowFailure> {
    open_outbound_connection_with_budget(
        runtime,
        target,
        outbound,
        early_data,
        OUTBOUND_DIAL_BUDGET,
    )
    .await
}

#[cfg(test)]
pub(crate) async fn open_outbound_connection_with_budget(
    runtime: &NativeCoreRuntime,
    target: &ConnectTarget,
    outbound: &str,
    early_data: &[u8],
    dial_budget: Duration,
) -> Result<(BoxedOutboundStream, EgressBinding), TcpFlowFailure> {
    let resolved = runtime.resolve_outbound(outbound, target).ok_or_else(|| {
        TcpFlowFailure::Message(format!("outbound '{outbound}' is not implemented"))
    })?;
    open_resolved_outbound_connection_with_budget(
        runtime,
        target,
        &resolved,
        early_data,
        dial_budget,
    )
    .await
}

pub(crate) async fn open_resolved_outbound_connection_with_budget(
    runtime: &NativeCoreRuntime,
    target: &ConnectTarget,
    resolved: &ResolvedOutbound<'_>,
    early_data: &[u8],
    dial_budget: Duration,
) -> Result<(BoxedOutboundStream, EgressBinding), TcpFlowFailure> {
    let evidence = target::DialEvidence::default();
    let egress = runtime.egress().with_dns_context(
        crate::dns::service::QueryContext::for_business_outbound(&resolved.name),
    );
    let result = match tokio::time::timeout(
        dial_budget,
        target::connect(
            &egress,
            resolved.connector,
            target,
            early_data,
            tokio::time::Instant::now() + dial_budget,
            &evidence,
        ),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(TcpFlowFailure::Budget {
            budget: TcpFlowBudget::Dial,
            duration: dial_budget,
        }),
    };
    // DNS and local policy failures precede the node dial. Only an actual
    // connector attempt contributes passive evidence to that node's health,
    // and only for what it shows: a node that reported the target refused
    // is working, a local refusal says nothing about it, and a dial that ran
    // out its budget stays charged to the node.
    if evidence.attempted() {
        let group_state = runtime.group_state();
        match &result {
            Ok(_) => group_state.record_success(&resolved.name),
            Err(TcpFlowFailure::Outbound { stage, .. }) if stage.charges_node() => {
                if !evidence.via_hop_failed() {
                    group_state.record_failure(&resolved.name);
                }
            }
            Err(TcpFlowFailure::Outbound {
                stage: crate::outbound::OutboundStage::Target,
                ..
            }) => group_state.record_success(&resolved.name),
            Err(TcpFlowFailure::Outbound { .. }) => {}
            Err(TcpFlowFailure::Budget {
                budget: TcpFlowBudget::Dial,
                ..
            }) => {
                if let Some(hop_name) = evidence.timed_out_outbound() {
                    group_state.record_failure(&hop_name);
                } else if !evidence.hop_established() {
                    // Once the exit hop completed its handshake, a dial budget
                    // expiry waiting for the remote target says nothing against
                    // the node's health.
                    group_state.record_failure(&resolved.name);
                }
            }
            Err(_) => {
                if !evidence.via_hop_failed() {
                    group_state.record_failure(&resolved.name);
                }
            }
        }
    }
    result
}

/// [`open_outbound_connection`] raced against the session's cancellation
/// leaf: a kill switch, connection cutover, or device close reaps a session
/// mid-dial instead of waiting out the dial budget. Cancellation drops the
/// dial future before the health accounting runs, so an aborted dial
/// charges no failure evidence to the node.
pub(crate) async fn open_outbound_connection_for_session(
    runtime: &NativeCoreRuntime,
    target: &ConnectTarget,
    resolved: &ResolvedOutbound<'_>,
    early_data: &[u8],
    session: &SessionGuard,
) -> Result<BoxedOutboundStream, TcpFlowFailure> {
    let cancel = session.cancellation();
    let (stream, binding) = tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(TcpFlowFailure::Cancelled),
        result = open_resolved_outbound_connection_with_budget(
            runtime,
            target,
            resolved,
            early_data,
            OUTBOUND_DIAL_BUDGET,
        ) => result,
    }?;
    session.set_egress(binding);
    Ok(stream)
}

/// The latency of `node` of `profile` while no Core runs: one request for
/// `test_url` through it, as a running Core's probe makes, over a snapshot
/// of the profile's nodes and groups (its rules are not compiled) on the
/// host's physical egress. What it learns of the node's health goes with
/// the snapshot.
pub async fn probe_profile_node(
    profile: RuntimeProfile,
    node: &str,
    test_url: &str,
    egress: NativeCoreEgressConfig,
    socket_guard: Option<Arc<dyn EgressSocketGuard>>,
) -> Result<Duration, String> {
    ProfileProbes::new(profile, egress, socket_guard)
        .measure(node, test_url)
        .await
}

/// The compiled nodes, groups and DNS shared by a batch of standalone probes.
pub struct ProfileProbes(NativeCoreRuntime);

impl Drop for ProfileProbes {
    fn drop(&mut self) {
        self.0.dns_service().retire();
        self.0.egress().retire_policy();
    }
}

impl ProfileProbes {
    pub fn new(
        mut profile: RuntimeProfile,
        egress: NativeCoreEgressConfig,
        socket_guard: Option<Arc<dyn EgressSocketGuard>>,
    ) -> Self {
        profile.rules = Default::default();
        profile.rule_sets.clear();
        profile.geodata = Default::default();
        let sessions = NativeCoreSessionState::default();
        let snapshot = RuntimeSnapshot::compile(
            &profile,
            egress,
            NativeCoreCaptureConfig::default(),
            socket_guard,
            sessions.group_state.clone(),
        );
        Self(NativeCoreRuntime::pinned(Arc::new(snapshot), sessions))
    }

    pub async fn measure(&self, node: &str, test_url: &str) -> Result<Duration, String> {
        let probe = parse_probe_url(test_url)
            .ok_or_else(|| format!("probe URL '{test_url}' is not supported"))?;
        probe_outbound_once(&self.0, node, &probe).await
    }
}

/// Runs one active health probe: dial the outbound's own
/// chain to the probe target, perform origin TLS for HTTPS, and validate
/// a complete HTTP response head. Success feeds the EWMA and counts as a
/// dial's does; failure and timeout count as a failed dial does, and for an
/// outbound that is ejected as the test it failed.
pub(crate) async fn probe_outbound_once(
    runtime: &NativeCoreRuntime,
    outbound: &str,
    probe: &OutboundProbeRequest,
) -> Result<std::time::Duration, String> {
    let resolved = runtime
        .resolve_outbound(outbound, &probe.target)
        .ok_or_else(|| format!("outbound '{outbound}' is not implemented"))?;
    runtime
        .egress()
        .validate_outbound_target(&probe.target, resolved.connector.is_direct())
        .map_err(|reason| TcpFlowFailure::PolicyRejected(reason).to_string())?;

    let started = std::time::Instant::now();
    let evidence = target::DialEvidence::default();
    // The latency counts from the first address the dial had: looking up the
    // node's server is the resolver's time, which later connections take
    // from its cache.
    let clock = crate::egress::LookupClock::default();
    let egress = runtime
        .egress()
        .with_dns_context(crate::dns::service::QueryContext::for_business_outbound(
            &resolved.name,
        ))
        .with_lookup_clock(&clock);
    let attempt = tokio::time::timeout(PROBE_TIMEOUT, async {
        let early_data = if probe.tls {
            &[][..]
        } else {
            probe.warmup_request.as_slice()
        };
        let (stream, _) = target::connect(
            &egress,
            resolved.connector,
            &probe.target,
            early_data,
            tokio::time::Instant::now() + PROBE_TIMEOUT,
            &evidence,
        )
        .await
        .map_err(|error| error.to_string())?;
        // A proxy receives the probe's domain name directly (DIRECT and hosts
        // resolve locally); HTTP Host and TLS SNI/verification always use the
        // original probe URL's host.
        measure_response(stream, probe, !early_data.is_empty()).await
    })
    .await;

    let outcome = match attempt {
        Ok(Ok(Some(unified_rtt))) => Ok(unified_rtt),
        Ok(Ok(None)) => Ok(clock.elapsed_since(started)),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(format!(
            "probe of outbound '{}' timed out after {PROBE_TIMEOUT:?}",
            resolved.name
        )),
    };
    if evidence.attempted() {
        let group_state = runtime.group_state();
        match &outcome {
            Ok(latency) => group_state.record_probe_success(&resolved.name, *latency),
            Err(_) => {
                // A hop that timed out is charged as a dial through it is;
                // the node the probe was of failed its test.
                if let Some(hop_name) = evidence.timed_out_outbound() {
                    group_state.record_failure(&hop_name);
                } else if !evidence.via_hop_failed() {
                    group_state.record_probe_failure(&resolved.name);
                }
            }
        }
        runtime.repick_url_test_groups(&probe.target);
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::OutboundFuture;
    use crate::profile::{RouteRule, RuleKind};

    #[test]
    fn support_issues_name_what_the_core_cannot_connect() {
        use crate::profile::{
            GrpcTransportOptions, Hysteria2NodeOptions, NodeTlsOptions, NodeTransportOptions,
            TrojanNodeOptions, VlessNodeOptions, WsTransportOptions,
        };
        let node = |protocol, options| ProxyNode {
            id: "node".into(),
            name: "node".into(),
            protocol,
            server: Some("proxy.example".into()),
            port: Some(443),
            dialer_proxy: None,
            test_url: None,
            options,
        };
        let issue = |protocol, options| {
            proxy_support_issue(&RuntimeProfile::new("issues"), &node(protocol, options))
        };
        assert_eq!(
            issue(
                ProxyProtocol::Trojan,
                ProxyNodeOptions::Trojan(TrojanNodeOptions {
                    password: "x".into(),
                    ..Default::default()
                })
            ),
            None
        );
        assert_eq!(
            issue(
                ProxyProtocol::Trojan,
                ProxyNodeOptions::Trojan(TrojanNodeOptions {
                    password: "x".into(),
                    transport: NodeTransportOptions::Ws(WsTransportOptions::default()),
                    ..Default::default()
                })
            ),
            None
        );
        assert_eq!(
            issue(
                ProxyProtocol::Vless,
                ProxyNodeOptions::Vless(VlessNodeOptions {
                    uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".into(),
                    tls: true,
                    transport: NodeTransportOptions::Grpc(GrpcTransportOptions::default()),
                    ..Default::default()
                })
            ),
            None
        );
        let hy2_chained = ProxyNode::hysteria2(
            "node",
            "node",
            "proxy.example",
            443,
            Hysteria2NodeOptions {
                password: "x".into(),
                tls: NodeTlsOptions::default(),
                up: Some("50 Mbps".into()),
                down: Some("200 Mbps".into()),
                fast_open: true,
                obfs: Some("salamander".into()),
                obfs_password: Some("salamander-secret".into()),
            },
        )
        .with_dialer_proxy("DIRECT");
        assert_eq!(
            proxy_support_issue(&RuntimeProfile::new("issues"), &hy2_chained),
            None
        );
        for (protocol, options, named) in [
            (
                ProxyProtocol::Trojan,
                ProxyNodeOptions::Unsupported {
                    reason: "Trojan proxy does not support network 'h2'".into(),
                },
                "h2",
            ),
            (
                ProxyProtocol::Shadowsocks,
                ProxyNodeOptions::Unsupported {
                    reason: "Shadowsocks plugin 'obfs' is not supported".into(),
                },
                "obfs",
            ),
            (
                ProxyProtocol::Hysteria2,
                ProxyNodeOptions::Hysteria2(Hysteria2NodeOptions {
                    password: "x".into(),
                    obfs: Some("salamander".into()),
                    ..Default::default()
                }),
                "obfs",
            ),
            (
                ProxyProtocol::Hysteria2,
                ProxyNodeOptions::Hysteria2(Hysteria2NodeOptions {
                    password: "x".into(),
                    up: Some("100m".into()),
                    ..Default::default()
                }),
                "up",
            ),
            (
                ProxyProtocol::Hysteria2,
                ProxyNodeOptions::Hysteria2(Hysteria2NodeOptions {
                    password: "x".into(),
                    down: Some("unlimited".into()),
                    ..Default::default()
                }),
                "down",
            ),
            (ProxyProtocol::Vmess, ProxyNodeOptions::None, "vmess"),
        ] {
            let reason = issue(protocol, options).expect("an issue");
            assert!(reason.contains(named), "{reason}");
        }
        let detailed_reason = "node options were rejected while parsing";
        assert_eq!(
            proxy_support_issue_detail(
                &RuntimeProfile::new("issues"),
                &node(
                    ProxyProtocol::Vmess,
                    ProxyNodeOptions::Unsupported {
                        reason: detailed_reason.into(),
                    },
                ),
            ),
            Some(ProxySupportIssue::UnsupportedOption(detailed_reason.into()))
        );
        let mut addressless = node(ProxyProtocol::Socks5, ProxyNodeOptions::None);
        addressless.port = None;
        assert!(proxy_support_issue(&RuntimeProfile::new("issues"), &addressless).is_some());
    }

    #[test]
    fn a_dialer_proxy_chain_of_nodes_is_judged_whole() {
        use crate::profile::TrojanNodeOptions;
        let node = |name: &str, protocol: ProxyProtocol, via: Option<&str>| ProxyNode {
            id: name.into(),
            name: name.into(),
            options: match protocol {
                ProxyProtocol::Trojan => ProxyNodeOptions::Trojan(TrojanNodeOptions {
                    password: "x".into(),
                    ..Default::default()
                }),
                _ => ProxyNodeOptions::None,
            },
            protocol,
            server: Some("proxy.example".into()),
            port: Some(443),
            dialer_proxy: via.map(str::to_owned),
            test_url: None,
        };
        let mut profile = RuntimeProfile::new("chains");
        profile.proxies = vec![
            node("exit", ProxyProtocol::Trojan, Some("relay")),
            node("relay", ProxyProtocol::Trojan, Some("entry")),
            node("entry", ProxyProtocol::Trojan, None),
            node("grouped", ProxyProtocol::Trojan, Some("pick")),
            node("plain", ProxyProtocol::Trojan, Some("DIRECT")),
            node("loop-a", ProxyProtocol::Trojan, Some("loop-b")),
            node("loop-b", ProxyProtocol::Trojan, Some("loop-a")),
            node("lost", ProxyProtocol::Trojan, Some("nowhere")),
            node("over-vmess", ProxyProtocol::Trojan, Some("vmess")),
            node("vmess", ProxyProtocol::Vmess, None),
        ];
        profile.groups = vec![crate::profile::PolicyGroup {
            id: "pick".into(),
            name: "pick".into(),
            kind: PolicyGroupKind::Select,
            members: vec!["entry".into()].into(),
            interval_seconds: None,
            test_url: None,
            selected: None,
        }];
        let issue = |name: &str| {
            let proxy = profile.proxies.iter().find(|proxy| proxy.name == name);
            proxy_support_issue(&profile, proxy.expect("node"))
        };
        for usable in ["exit", "relay", "entry", "grouped", "plain"] {
            assert_eq!(issue(usable), None, "{usable}");
        }
        for (name, named) in [
            ("loop-a", "loops back to 'loop-a'"),
            ("lost", "'nowhere'"),
            ("over-vmess", "vmess"),
        ] {
            let reason = issue(name).expect("an issue");
            assert!(reason.contains(named), "{name}: {reason}");
        }
    }

    #[test]
    fn udp_flows_skip_rules_whose_node_has_udp_off_now() {
        use crate::profile::{Hysteria2NodeOptions, ShadowsocksNodeOptions};
        let node = |name: &str, protocol, options| ProxyNode {
            id: name.into(),
            name: name.into(),
            protocol,
            server: Some("proxy.example".into()),
            port: Some(443),
            dialer_proxy: None,
            test_url: None,
            options,
        };
        fn rule<'a>(kind: RuleKind, payload: Option<&'a str>, outbound: &'a str) -> RouteRule<'a> {
            RouteRule {
                kind,
                payload,
                outbound,
                no_resolve: false,
            }
        }
        let ss = |udp| {
            ProxyNodeOptions::Shadowsocks(ShadowsocksNodeOptions {
                cipher: "aes-128-gcm".into(),
                password: "x".into(),
                udp,
            })
        };
        let mut profile = RuntimeProfile::new("udp-switch");
        profile.proxies = vec![
            node("no-udp", ProxyProtocol::Shadowsocks, ss(false)),
            node("udp", ProxyProtocol::Shadowsocks, ss(true)),
            node("off", ProxyProtocol::Shadowsocks, ss(false)),
            node(
                "hy2",
                ProxyProtocol::Hysteria2,
                ProxyNodeOptions::Hysteria2(Hysteria2NodeOptions {
                    password: "x".into(),
                    ..Default::default()
                }),
            ),
        ];
        profile.groups = vec![crate::profile::PolicyGroup {
            id: "pick".into(),
            name: "Pick".into(),
            kind: crate::profile::PolicyGroupKind::Select,
            members: vec!["no-udp".into(), "udp".into()].into(),
            interval_seconds: None,
            test_url: None,
            selected: Some("no-udp".into()),
        }];
        profile.rules = vec![
            rule(RuleKind::DomainSuffix, Some("game.test"), "Pick"),
            rule(RuleKind::DomainSuffix, Some("game.test"), "off"),
            rule(RuleKind::DomainSuffix, Some("game.test"), "hy2"),
            rule(RuleKind::Match, None, "udp"),
        ]
        .into();
        let runtime = NativeCoreRuntime::compile(&profile);
        let route = |host: &str, network| {
            runtime
                .route(&RouteMatchInput {
                    host: Some(host.into()),
                    destination_port: Some(443),
                    network: Some(network),
                    ..Default::default()
                })
                .matched_rule
        };
        // The group's pick and the explicit switch both carry no UDP, while
        // Hysteria2 always does.
        assert_eq!(
            route("game.test", TransportNetwork::Udp).as_deref(),
            Some("DOMAIN-SUFFIX,game.test,hy2")
        );
        assert_eq!(
            route("game.test", TransportNetwork::Tcp).as_deref(),
            Some("DOMAIN-SUFFIX,game.test,Pick")
        );
        assert_eq!(
            route("other.test", TransportNetwork::Udp).as_deref(),
            Some("MATCH,udp")
        );

        runtime.group_state().select("Pick", "udp");
        assert_eq!(
            route("game.test", TransportNetwork::Udp).as_deref(),
            Some("DOMAIN-SUFFIX,game.test,Pick")
        );
    }

    /// A probe's latency reaches a UrlTest group's pick on the health side:
    /// the pick moves to a node faster by the tolerance and the version
    /// advances, which is what moves the flows routed through the group;
    /// latencies that change no pick leave the version alone.
    #[test]
    fn new_probe_latencies_repick_url_test_groups_on_the_health_side() {
        let mut profile = RuntimeProfile::new("repick");
        profile.proxies = ["A", "B"]
            .into_iter()
            .map(|name| {
                ProxyNode::http(
                    format!("node-{name}"),
                    name,
                    "127.0.0.1",
                    9,
                    Default::default(),
                )
            })
            .collect();
        profile.groups = vec![crate::profile::PolicyGroup {
            id: "group-auto".into(),
            name: "Auto".into(),
            kind: PolicyGroupKind::UrlTest,
            members: vec!["A".into(), "B".into()].into(),
            interval_seconds: None,
            test_url: None,
            selected: None,
        }];
        let runtime = NativeCoreRuntime::compile(&profile);
        let target = ConnectTarget {
            host: "www.gstatic.com".into(),
            port: 80,
        };
        let state = runtime.group_state();
        state.set_probe_ewma_for_test("A", 50_000);
        state.set_probe_ewma_for_test("B", 200_000);
        assert_eq!(
            runtime
                .resolve_outbound("Auto", &target)
                .map(|resolved| resolved.name),
            Some("A".into())
        );
        let picked = state.version();

        state.set_probe_ewma_for_test("B", 40_000);
        runtime.repick_url_test_groups(&target);
        assert_eq!(
            state.version(),
            picked,
            "within the tolerance the pick stays"
        );

        state.set_probe_ewma_for_test("B", 10_000);
        runtime.repick_url_test_groups(&target);
        let moved = state.version();
        assert_ne!(moved, picked, "the pick moved to B");
        assert_eq!(
            runtime
                .resolve_outbound("Auto", &target)
                .map(|resolved| resolved.name),
            Some("B".into())
        );
        runtime.repick_url_test_groups(&target);
        assert_eq!(state.version(), moved, "nothing changed since");
    }

    /// A connector whose dial never resolves: the IO shape of a proxy that
    /// accepts nothing or a handshake wedged past every inner budget.
    #[derive(Debug)]
    struct HangingConnector;

    impl OutboundConnector for HangingConnector {
        fn connect_stream<'a>(
            &'a self,
            _egress: &'a EgressRuntime,
            _target: &'a ConnectTarget,
            _early_data: &'a [u8],
        ) -> OutboundFuture<'a, BoxedOutboundStream> {
            Box::pin(std::future::pending())
        }
    }

    fn runtime_with_hanging_outbound(name: &str) -> NativeCoreRuntime {
        let mut profile = RuntimeProfile::new("dial-budget");
        profile.rules = vec![RouteRule {
            kind: RuleKind::Match,
            payload: None,
            outbound: name,
            no_resolve: false,
        }]
        .into();
        let mut snapshot = RuntimeSnapshot::compile(
            &profile,
            NativeCoreEgressConfig::default(),
            NativeCoreCaptureConfig::default(),
            None,
            crate::policy_group::GroupStateTable::default(),
        );
        snapshot.insert_outbound_for_test(name, Arc::new(HangingConnector));
        NativeCoreRuntime::pinned(Arc::new(snapshot), NativeCoreSessionState::default())
    }

    #[derive(Debug)]
    struct RecordingFailureConnector {
        stage: crate::outbound::OutboundStage,
        direct: bool,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl OutboundConnector for RecordingFailureConnector {
        fn connect_stream<'a>(
            &'a self,
            _egress: &'a EgressRuntime,
            _target: &'a ConnectTarget,
            _early_data: &'a [u8],
        ) -> OutboundFuture<'a, BoxedOutboundStream> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let stage = self.stage;
            Box::pin(async move {
                Err(crate::outbound::OutboundError::new(
                    stage,
                    "injected dial failure",
                ))
            })
        }

        fn is_direct(&self) -> bool {
            self.direct
        }
    }

    fn runtime_with_recording_connector(
        direct: bool,
        ipv6_enabled: bool,
    ) -> (NativeCoreRuntime, Arc<std::sync::atomic::AtomicUsize>) {
        runtime_failing_at(
            direct,
            ipv6_enabled,
            crate::outbound::OutboundStage::HopConnect,
        )
    }

    fn runtime_failing_at(
        direct: bool,
        ipv6_enabled: bool,
        stage: crate::outbound::OutboundStage,
    ) -> (NativeCoreRuntime, Arc<std::sync::atomic::AtomicUsize>) {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut snapshot = RuntimeSnapshot::compile(
            &RuntimeProfile::new("target-policy"),
            NativeCoreEgressConfig {
                ipv6_enabled,
                ..Default::default()
            },
            NativeCoreCaptureConfig::default(),
            None,
            crate::policy_group::GroupStateTable::default(),
        );
        snapshot.insert_outbound_for_test(
            "tested",
            Arc::new(RecordingFailureConnector {
                stage,
                direct,
                calls: calls.clone(),
            }),
        );
        (
            NativeCoreRuntime::pinned(Arc::new(snapshot), NativeCoreSessionState::default()),
            calls,
        )
    }

    #[tokio::test]
    async fn target_policy_rejection_precedes_dial_and_passive_health_accounting() {
        use crate::egress::EgressPolicyRejection::*;
        for (direct, ipv6, host, expected) in [
            (true, false, "fe80::1%test-interface", UnresolvedIpv6Scope),
            (true, true, "fe80::1%test-interface", UnresolvedIpv6Scope),
            (false, false, "fe80::1%7", ScopedTargetRequiresDirect),
            (
                false,
                true,
                "fe80::1%test-interface",
                ScopedTargetRequiresDirect,
            ),
        ] {
            let (runtime, calls) = runtime_with_recording_connector(direct, ipv6);
            let target = ConnectTarget {
                host: host.into(),
                port: 443,
            };
            let error = match open_outbound_connection(&runtime, &target, "tested", &[]).await {
                Ok(_) => panic!("target must be rejected before dial"),
                Err(error) => error,
            };
            assert!(
                matches!(error, TcpFlowFailure::PolicyRejected(actual) if actual == expected),
                "{error}"
            );
            assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
            assert!(runtime.group_state().health_snapshot("tested").is_none());
        }
    }

    #[tokio::test]
    async fn active_probe_uses_the_same_target_policy_without_health_penalty() {
        for (direct, ipv6, host) in [
            (true, false, "fe80::1%test-interface"),
            (true, true, "fe80::1%test-interface"),
            (false, true, "fe80::1%7"),
        ] {
            let (runtime, calls) = runtime_with_recording_connector(direct, ipv6);
            let probe = OutboundProbeRequest {
                target: ConnectTarget {
                    host: host.into(),
                    port: 443,
                },
                tls: true,
                warmup_request: Vec::new(),
                http_request: Vec::new(),
            };
            let error = probe_outbound_once(&runtime, "tested", &probe)
                .await
                .unwrap_err();
            assert!(error.starts_with("TCP flow rejected by policy:"), "{error}");
            assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
            assert!(runtime.group_state().health_snapshot("tested").is_none());
        }
    }

    #[test]
    fn dropping_the_probe_batch_retires_its_egress_tasks() {
        let batch = ProfileProbes::new(RuntimeProfile::new("probe"), Default::default(), None);
        let cancel = batch.0.egress().policy_cancel();
        assert!(!cancel.is_cancelled());
        drop(batch);
        assert!(cancel.is_cancelled());
    }

    /// Without a Core, a node of a stored profile is tested over a snapshot
    /// of its nodes: a request for the test URL through it.
    #[tokio::test]
    async fn a_node_is_probed_without_a_core_through_its_profile() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 1024];
            let _ = stream.read(&mut request).await.unwrap();
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let mut profile = RuntimeProfile::new("standalone-probe");
        profile.proxies = vec![ProxyNode::direct(
            "node-local",
            "Local",
            Some("127.0.0.1".into()),
            Some(1),
        )];
        let url = format!("http://127.0.0.1:{}/generate_204", address.port());
        let latency = probe_profile_node(
            profile.clone(),
            "Local",
            &url,
            NativeCoreEgressConfig::default(),
            None,
        )
        .await
        .unwrap();
        assert!(latency < Duration::from_secs(5));
        server.await.unwrap();
        assert!(probe_profile_node(
            profile,
            "Missing",
            &url,
            NativeCoreEgressConfig::default(),
            None
        )
        .await
        .is_err());
    }

    #[tokio::test]
    async fn ordinary_targets_still_dial_and_real_failures_count_against_health() {
        for (direct, ipv6, host) in [
            (false, false, "example.com"),
            (true, false, "2001:db8::1"),
            (true, false, "fe80::1%7"),
            (true, true, "fe80::1%7"),
            (false, false, "2001:db8::1"),
        ] {
            let (runtime, calls) = runtime_with_recording_connector(direct, ipv6);
            let target = ConnectTarget {
                host: host.into(),
                port: 443,
            };
            let error = match open_outbound_connection(&runtime, &target, "tested", &[]).await {
                Ok(_) => panic!("recording connector always fails"),
                Err(error) => error,
            };
            assert!(
                matches!(
                    error,
                    TcpFlowFailure::Outbound {
                        stage: crate::outbound::OutboundStage::HopConnect,
                        ..
                    }
                ),
                "{error}"
            );
            assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
            assert_eq!(
                runtime
                    .group_state()
                    .health_snapshot("tested")
                    .unwrap()
                    .consecutive_failures,
                1
            );
        }
        let (runtime, calls) = runtime_with_recording_connector(false, false);
        let probe = OutboundProbeRequest {
            target: ConnectTarget {
                host: "example.com".into(),
                port: 443,
            },
            tls: true,
            warmup_request: Vec::new(),
            http_request: Vec::new(),
        };
        assert_eq!(
            probe_outbound_once(&runtime, "tested", &probe)
                .await
                .unwrap_err(),
            "outbound HopConnect: injected dial failure"
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            runtime
                .group_state()
                .health_snapshot("tested")
                .unwrap()
                .consecutive_failures,
            1
        );
    }

    /// Passive evidence follows the stage: the node is charged only for its
    /// own failures, a target it reported refused shows it working, and a
    /// local refusal says nothing about it.
    #[tokio::test]
    async fn passive_health_charges_only_node_failures() {
        use crate::outbound::OutboundStage::*;
        for (stage, failures, successes) in [
            (HopAuth, Some(1), Some(0)),
            (HopProtocol, Some(1), Some(0)),
            (Target, Some(0), Some(1)),
            (Local, None, None),
        ] {
            let (runtime, calls) = runtime_failing_at(false, false, stage);
            let target = ConnectTarget {
                host: "192.0.2.1".into(),
                port: 443,
            };
            let error = match open_outbound_connection(&runtime, &target, "tested", &[]).await {
                Ok(_) => panic!("recording connector always fails"),
                Err(error) => error,
            };
            assert!(
                matches!(error, TcpFlowFailure::Outbound { stage: actual, .. } if actual == stage),
                "{error}"
            );
            assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
            let health = runtime.group_state().health_snapshot("tested");
            assert_eq!(
                health.as_ref().map(|health| health.consecutive_failures),
                failures,
                "{stage:?}"
            );
            assert_eq!(
                health.map(|health| health.consecutive_successes),
                successes,
                "{stage:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn dial_budget_reaps_a_hung_connector_and_charges_the_node() {
        let runtime = runtime_with_hanging_outbound("hang");
        let target = ConnectTarget {
            // Isolate the connector budget from the separately bounded DNS stage.
            host: "192.0.2.1".into(),
            port: 443,
        };

        let error = match open_outbound_connection(&runtime, &target, "hang", &[]).await {
            Ok(_) => panic!("hung dial must hit the budget"),
            Err(error) => error,
        };

        assert!(
            matches!(
                error,
                TcpFlowFailure::Budget {
                    budget: TcpFlowBudget::Dial,
                    ..
                }
            ),
            "{error}"
        );
        let health = runtime
            .group_state()
            .health_snapshot("hang")
            .expect("a budget hit is failure evidence");
        assert_eq!(health.consecutive_failures, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn dial_budget_after_hop_established_does_not_charge_node_failure() {
        #[derive(Debug)]
        struct HopEstablishedThenHangingConnector;

        impl OutboundConnector for HopEstablishedThenHangingConnector {
            fn connect_stream<'a>(
                &'a self,
                egress: &'a EgressRuntime,
                _target: &'a ConnectTarget,
                _early_data: &'a [u8],
            ) -> OutboundFuture<'a, BoxedOutboundStream> {
                egress.note_hop_established();
                Box::pin(std::future::pending())
            }
        }

        let mut profile = RuntimeProfile::new("dial-budget-target");
        profile.rules = vec![RouteRule {
            kind: RuleKind::Match,
            payload: None,
            outbound: "hang-target",
            no_resolve: false,
        }]
        .into();
        let mut snapshot = RuntimeSnapshot::compile(
            &profile,
            NativeCoreEgressConfig::default(),
            NativeCoreCaptureConfig::default(),
            None,
            crate::policy_group::GroupStateTable::default(),
        );
        snapshot
            .insert_outbound_for_test("hang-target", Arc::new(HopEstablishedThenHangingConnector));
        let runtime =
            NativeCoreRuntime::pinned(Arc::new(snapshot), NativeCoreSessionState::default());
        let target = ConnectTarget {
            host: "192.0.2.1".into(),
            port: 443,
        };

        let error = match open_outbound_connection(&runtime, &target, "hang-target", &[]).await {
            Ok(_) => panic!("blackholed target after hop handshake must still hit dial budget"),
            Err(error) => error,
        };

        assert!(
            matches!(
                error,
                TcpFlowFailure::Budget {
                    budget: TcpFlowBudget::Dial,
                    ..
                }
            ),
            "{error}"
        );
        assert!(
            runtime
                .group_state()
                .health_snapshot("hang-target")
                .is_none(),
            "a blackholed remote target after the proxy hop handshake must not eject the node"
        );
    }

    #[tokio::test]
    async fn cancelled_session_ends_a_mid_dial_connection_without_failure_evidence() {
        let runtime = runtime_with_hanging_outbound("hang");
        let target = ConnectTarget {
            host: "hang.example".into(),
            port: 443,
        };
        let session = runtime
            .session_registry()
            .register("test", None, "hang.example:443".into())
            .expect("register session");
        session.cancellation().cancel();

        let resolved = runtime
            .resolve_outbound("hang", &target)
            .expect("resolve hanging outbound");
        let error =
            match open_outbound_connection_for_session(&runtime, &target, &resolved, &[], &session)
                .await
            {
                Ok(_) => panic!("cancelled dial must end"),
                Err(error) => error,
            };

        assert!(matches!(error, TcpFlowFailure::Cancelled), "{error}");
        assert!(
            runtime.group_state().health_snapshot("hang").is_none(),
            "an aborted dial charges no failure evidence"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn chained_dial_budget_and_probe_timeout_charge_hung_entry_not_exit() {
        let mut profile = RuntimeProfile::new("chained-budget");
        profile.proxies =
            vec![
                ProxyNode::http("exit", "exit", "198.51.100.10", 8080, Default::default())
                    .with_dialer_proxy("hop"),
            ];
        profile.groups = vec![crate::profile::PolicyGroup {
            id: "hop".into(),
            name: "hop".into(),
            kind: PolicyGroupKind::Fallback,
            members: vec!["entry-hang".into()].into(),
            interval_seconds: None,
            test_url: None,
            selected: None,
        }];
        let sessions = NativeCoreSessionState::default();
        let mut snapshot = RuntimeSnapshot::compile(
            &profile,
            NativeCoreEgressConfig::default(),
            NativeCoreCaptureConfig::default(),
            None,
            sessions.group_state.clone(),
        );
        snapshot.insert_outbound_for_test("entry-hang", Arc::new(HangingConnector));
        let runtime = NativeCoreRuntime::pinned(Arc::new(snapshot), sessions);

        let target = ConnectTarget {
            host: "192.0.2.1".into(),
            port: 443,
        };
        let error = open_outbound_connection(&runtime, &target, "exit", &[])
            .await
            .err()
            .expect("hung entry must hit dial budget");
        assert!(matches!(
            error,
            TcpFlowFailure::Budget {
                budget: TcpFlowBudget::Dial,
                ..
            }
        ));
        assert_eq!(
            runtime
                .group_state()
                .health_snapshot("entry-hang")
                .map(|h| h.consecutive_failures),
            Some(1)
        );
        assert!(
            runtime.group_state().health_snapshot("exit").is_none(),
            "exit must not be charged when entry-hang timed out before connecting"
        );

        let probe = OutboundProbeRequest {
            target: target.clone(),
            tls: false,
            warmup_request: b"GET / HTTP/1.1\r\nHost: 192.0.2.1\r\n\r\n".to_vec(),
            http_request: b"GET / HTTP/1.1\r\nHost: 192.0.2.1\r\n\r\n".to_vec(),
        };
        let _ = probe_outbound_once(&runtime, "exit", &probe)
            .await
            .expect_err("probe through hung entry must time out");
        assert_eq!(
            runtime
                .group_state()
                .health_snapshot("entry-hang")
                .map(|h| h.consecutive_failures),
            Some(2)
        );
        assert!(runtime.group_state().health_snapshot("exit").is_none());
    }

    #[test]
    fn unchained_snapshot_omits_proxy_clones_and_preserves_leaf_connectors_when_chain_added() {
        let mut base = RuntimeProfile::new("fp-test");
        base.proxies = vec![ProxyNode::http(
            "leaf",
            "leaf",
            "198.51.100.1",
            8080,
            Default::default(),
        )];
        base.rules = vec![
            crate::profile::RouteRule {
                kind: crate::profile::RuleKind::DomainSuffix,
                payload: Some("example.com"),
                outbound: "leaf",
                no_resolve: false,
            },
            crate::profile::RouteRule {
                kind: crate::profile::RuleKind::Match,
                payload: None,
                outbound: "DIRECT",
                no_resolve: false,
            },
        ]
        .into();

        let snap1 = RuntimeSnapshot::compile(
            &base,
            NativeCoreEgressConfig::default(),
            NativeCoreCaptureConfig::default(),
            None,
            GroupStateTable::default(),
        );
        assert!(
            snap1.chained_proxies.is_empty(),
            "unchained profiles must not clone ProxyNode slices onto RuntimeSnapshot"
        );
        let leaf_before = snap1.outbounds.get("leaf").cloned().expect("leaf outbound");

        // Probe settings and the addition of a dependent node leave the leaf's live flows alone.
        let mut with_chain = base.clone();
        with_chain.proxies[0].test_url = Some("https://probe.example/status".into());
        with_chain.proxies.push(
            ProxyNode::http("exit", "exit", "198.51.100.2", 8080, Default::default())
                .with_dialer_proxy("leaf"),
        );
        let snap2 = RuntimeSnapshot::compile_reload_from(
            &snap1,
            &with_chain,
            NativeCoreEgressConfig::default(),
            None,
            GroupStateTable::default(),
        );
        assert_eq!(snap2.chained_proxies.len(), 1);
        assert_eq!(snap2.chained_proxies[0].name, "exit");
        assert_eq!(snap2.node_test_urls["leaf"], "https://probe.example/status");
        assert_eq!(
            snap1.outbound_fingerprint("leaf"),
            snap2.outbound_fingerprint("leaf")
        );
        let leaf_after = snap2.outbounds.get("leaf").cloned().expect("leaf outbound");
        assert!(
            Arc::ptr_eq(&leaf_before, &leaf_after),
            "untouched leaf connector must be reused when a chained hop is added"
        );
    }

    #[test]
    fn anytls_snapshot_tracks_udp_flag_option_validation_and_connector_fingerprints() {
        let mut opts = crate::profile::AnyTlsNodeOptions {
            password: "secret".into(),
            udp: false,
            min_idle_session: Some(1),
            ..Default::default()
        };
        let mut node = ProxyNode::anytls("atls", "atls", "198.51.100.10", 443, opts.clone());
        assert_eq!(
            option_support_issue_detail(&node.protocol, &node.options),
            None
        );
        assert!(!proxy_udp_enabled(&node));

        opts.udp = true;
        node.options = ProxyNodeOptions::AnyTls(opts.clone());
        assert!(proxy_udp_enabled(&node));

        let mut bad_opts = opts.clone();
        bad_opts.padding_scheme = Some("stop=999\n0=30-30".into());
        assert!(option_support_issue_detail(
            &ProxyProtocol::AnyTls,
            &ProxyNodeOptions::AnyTls(bad_opts),
        )
        .is_some());

        let mut bad_meta = opts.clone();
        bad_meta.client_metadata = Some("bad\nline".into());
        assert!(option_support_issue_detail(
            &ProxyProtocol::AnyTls,
            &ProxyNodeOptions::AnyTls(bad_meta),
        )
        .is_some());

        let mut profile = RuntimeProfile::new("anytls-fp");
        profile.proxies = vec![node];
        let snap1 = RuntimeSnapshot::compile(
            &profile,
            NativeCoreEgressConfig::default(),
            NativeCoreCaptureConfig::default(),
            None,
            GroupStateTable::default(),
        );
        let c1 = snap1
            .outbounds
            .get("atls")
            .cloned()
            .expect("anytls connector");

        // Identical reload preserves the connector and its idle session pool.
        let snap2 = RuntimeSnapshot::compile_reload_from(
            &snap1,
            &profile,
            NativeCoreEgressConfig::default(),
            None,
            GroupStateTable::default(),
        );
        let c2 = snap2
            .outbounds
            .get("atls")
            .cloned()
            .expect("anytls connector");
        assert!(Arc::ptr_eq(&c1, &c2));

        // Changing `client_metadata` (`None` -> `Some("")`) changes the fingerprint.
        opts.client_metadata = Some(String::new());
        profile.proxies[0].options = ProxyNodeOptions::AnyTls(opts);
        let snap3 = RuntimeSnapshot::compile_reload_from(
            &snap2,
            &profile,
            NativeCoreEgressConfig::default(),
            None,
            GroupStateTable::default(),
        );
        let c3 = snap3
            .outbounds
            .get("atls")
            .cloned()
            .expect("rebuilt connector");
        assert!(!Arc::ptr_eq(&c2, &c3));
    }
}
