//! One DNS policy/execution boundary for application questions, direct targets,
//! proxy endpoints and resolver bootstrap. Configuration is already typed.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::RecordType;
use tokio::time::{timeout_at, Instant};

use super::cache::{DnsCache, QuerySharing};
use super::config::{DnsMode, DnsRoute, DnsTransport, DnsUpstream, RuntimeDnsConfig};
use super::{transport, wire};
use crate::egress::{pending::Pending, EgressRuntime};
use crate::outbound::{BoxedOutboundStream, OutboundDatagramTransport, OutboundTable};
use crate::policy_group::{
    outbound_takes_udp, resolve_outbound_name, CompiledPolicyGroup, GroupStateTable,
};
use crate::profile::{PolicyGroupKind, TrafficPolicyMode};
use crate::rule_engine::{RouteMatchRef, RuleEngine, TransportNetwork};
use crate::target::ConnectTarget;

const QUERY_BUDGET: Duration = Duration::from_secs(5);
/// Lookups refreshing answers served past their TTL at once (see
/// `answers.rs`); past it a stale answer serves without one, and a later
/// lookup refreshes it.
const MAX_REFRESHES: usize = 32;

type DnsFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, String>> + Send + 'a>>;
const SERVER_BUDGET: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum QueryPurpose {
    Application,
    DirectTarget,
    ProxyEndpoint,
    Bootstrap,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct QueryContext {
    ancestors: Option<Arc<[(QueryPurpose, String)]>>,
    business_outbound: Option<String>,
}
impl QueryContext {
    pub(crate) fn for_business_outbound(outbound: &str) -> Self {
        Self {
            ancestors: None,
            business_outbound: Some(outbound.into()),
        }
    }

    fn enter(&self, purpose: QueryPurpose, host: &str) -> Result<Self, String> {
        let identity = (purpose, host.to_owned());
        let existing = self.ancestors.as_deref().unwrap_or(&[]);
        if existing.len() >= 8 || existing.contains(&identity) {
            return Err(format!(
                "DNS dependency cycle while resolving {host} ({purpose:?})"
            ));
        }
        let mut ancestors = Vec::with_capacity(existing.len() + 1);
        ancestors.extend_from_slice(existing);
        ancestors.push(identity);
        Ok(Self {
            ancestors: Some(ancestors.into()),
            business_outbound: self.business_outbound.clone(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    name: hickory_proto::rr::Name,
    qtype: RecordType,
    qclass: hickory_proto::rr::DNSClass,
    recursion_desired: bool,
    checking_disabled: bool,
    dnssec_ok: bool,
    edns_options: Option<Vec<u8>>,
    purpose: QueryPurpose,
    upstream: DnsUpstream,
    endpoint_host: String,
    endpoint_port: u16,
    outbound: String,
}

/// Which of a question's sources a plan asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlanSources {
    /// Every source the profile names for the question, the local resolver
    /// among them.
    All,
    /// Only the servers the profile names. The local resolver answered from
    /// the range this configuration hands out, so it is not asked again
    /// (see [`DnsService::fetch_family`]).
    NotLocal,
}

#[derive(Debug, Clone)]
struct PlannedUpstream {
    upstream: DnsUpstream,
    requires_resolution: bool,
}

/// How an application DNS query is answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QueryAction {
    Resolve,
    FakeIp,
    Block,
    Empty,
    /// A localhost name: the loopback address, never an upstream query.
    Loopback,
    /// A name the hosts map: their addresses, never an upstream query.
    Hosts,
}

/// What one source's answer gave: its addresses, whether any were left out
/// because this configuration hands them out, and the answer's TTL.
struct AskedFamily {
    addresses: Vec<IpAddr>,
    dropped: bool,
    ttl: Option<Duration>,
}

/// A query's answer decided, and for one that goes upstream the plan it
/// runs.
pub(crate) struct PreparedApplicationQuery {
    pub(crate) action: QueryAction,
    pub(super) purpose: QueryPurpose,
    upstreams: Vec<PlannedUpstream>,
    pub(super) context: QueryContext,
}

#[derive(Debug)]
pub(super) struct DnsOutboundTables {
    pub(super) outbounds: Arc<OutboundTable>,
    pub(super) groups: Arc<HashMap<String, CompiledPolicyGroup>>,
    pub(super) physical: EgressRuntime,
}

#[derive(Debug)]
pub(crate) struct DnsService {
    pub(crate) config: Arc<RuntimeDnsConfig>,
    pub(super) physical: EgressRuntime,
    rules: Arc<RuleEngine>,
    pub(super) routing_tables: ArcSwap<DnsOutboundTables>,
    group_state: GroupStateTable,
    mode: TrafficPolicyMode,
    global: String,
    cache: DnsCache<CacheKey>,
    /// Names mapped to fixed addresses, ahead of every lookup.
    hosts: super::hosts::Hosts,
    /// `nameserver-policy` indexed by pattern with declaration-order tie-break.
    policies: super::pattern::PatternTrie<usize>,
    /// The names fake-IP mode answers with their real addresses.
    fake_ip_filter: super::pattern::PatternTrie<()>,
    /// Decoded answers of [`Self::resolve_family`], ahead of `cache`.
    answers: super::answers::FamilyAnswers,
    /// Lookups refreshing answers served past their TTL.
    refreshes: std::sync::atomic::AtomicUsize,
    pub(super) tls: Arc<rustls::ClientConfig>,
    pub(super) https_tls: Arc<rustls::ClientConfig>,
    /// Connections to stream servers kept for later queries.
    pub(super) connections: super::connections::DnsConnections,
    pub(super) cancel: tokio_util::sync::CancellationToken,
}

impl DnsService {
    pub(crate) fn update_outbounds(
        &self,
        outbounds: Arc<OutboundTable>,
        groups: Arc<HashMap<String, CompiledPolicyGroup>>,
        hops: &Arc<crate::outbound::Hops>,
        clear_connections: bool,
    ) {
        self.routing_tables.store(Arc::new(DnsOutboundTables {
            outbounds,
            groups,
            physical: self.physical.with_hops(hops),
        }));
        if clear_connections {
            self.connections.clear();
        }
    }

    /// Whether queries dial through exactly this outbound table.
    #[cfg(test)]
    pub(crate) fn dials_through(&self, outbounds: &OutboundTable) -> bool {
        std::ptr::eq(&*self.routing_tables.load().outbounds, outbounds)
    }

    pub(crate) fn retire(&self) {
        self.cancel.cancel();
        self.cache.clear();
        self.answers.clear();
        self.connections.clear();
    }

    /// Forgets every cached answer, since they may name addresses the new
    /// network's resolvers would not give, and closes the connections kept
    /// to servers, which went out on the old one.
    pub(crate) fn network_changed(&self) {
        self.connections.clear();
        self.cache.clear();
        self.answers.clear();
    }
    pub(crate) fn group_state(&self) -> GroupStateTable {
        self.group_state.clone()
    }

    /// Fast zero-allocation decision for locally-answered application queries
    /// (`FakeIp`, `Block`, `Empty`, `Loopback`, `Hosts`); returns `None` when
    /// the query must go upstream (`QueryAction::Resolve`), in which case the
    /// caller runs [`Self::prepare_application_query`] to build the upstream plan.
    pub(crate) fn decide_local_application_query(
        &self,
        normalized_domain: &str,
        query_class: u16,
        record_type: RecordType,
        process_name: Option<&str>,
        process_path: Option<&str>,
    ) -> Option<QueryAction> {
        let (action, _, _) = self.classify_application_query(
            normalized_domain,
            query_class,
            record_type,
            process_name,
            process_path,
        );
        (action != QueryAction::Resolve).then_some(action)
    }

    fn classify_application_query(
        &self,
        normalized_domain: &str,
        query_class: u16,
        record_type: RecordType,
        process_name: Option<&str>,
        process_path: Option<&str>,
    ) -> (QueryAction, &str, bool) {
        let input = RouteMatchRef {
            host: Some(normalized_domain),
            process_name,
            process_path,
            ..Default::default()
        };
        let (business, depends_on_address) =
            self.rules
                .route_outbound_unresolved(&input, self.mode, &self.global, &|_| true);
        let address = query_class == 1 && matches!(record_type, RecordType::A | RecordType::AAAA);
        let action = if super::resolver::is_localhost_name(normalized_domain) {
            if address && !(record_type == RecordType::AAAA && !self.ipv6_enabled()) {
                QueryAction::Loopback
            } else {
                QueryAction::Empty
            }
        } else if !depends_on_address && self.definitely_reject(business) {
            QueryAction::Block
        } else if query_class == 1 && record_type == RecordType::AAAA && !self.ipv6_enabled() {
            QueryAction::Empty
        } else if let Some(mapped) =
            self.answers_from_hosts(normalized_domain, query_class, record_type)
        {
            mapped
        } else if address && self.fake_ip(normalized_domain) {
            QueryAction::FakeIp
        } else if query_class == 1
            && matches!(record_type, RecordType::HTTPS | RecordType::SVCB)
            && self.fake_ip(normalized_domain)
        {
            QueryAction::Empty
        } else {
            QueryAction::Resolve
        };
        (action, business, depends_on_address)
    }

    pub(crate) fn prepare_application_query(
        &self,
        domain: &str,
        query_class: u16,
        record_type: RecordType,
        process_name: Option<&str>,
        process_path: Option<&str>,
    ) -> PreparedApplicationQuery {
        let normalized = super::resolver::normalize_domain_cow(domain);
        let domain = normalized.as_ref();
        let (action, business, depends_on_address) = self.classify_application_query(
            domain,
            query_class,
            record_type,
            process_name,
            process_path,
        );
        // DNS has no future application port or destination IP. Classify only
        // a definite DIRECT route; never invent port zero to select a member
        // of a mixed, target-dependent group. Keep the actual routed name so
        // a proxy DNS source uses that group, not an unrelated global group.
        // When an IP rule comes first, the route depends on the address this
        // very answer gives, so it is neither definitely DIRECT nor rejected.
        // A name the system connects to past the capture layer leaves from
        // this network whatever the rules route it to.
        let context = QueryContext::for_business_outbound(business);
        let purpose = if self.physical.uncaptured_host(domain)
            || (!depends_on_address && self.definitely_direct(business))
        {
            QueryPurpose::DirectTarget
        } else {
            QueryPurpose::Application
        };
        let plan = if action == QueryAction::Resolve {
            self.plan(domain, purpose)
        } else {
            Vec::new()
        };
        // Only strict global mode can leave no source: it resolves only
        // through the proxy, and no DNS source besides the local resolver is
        // configured. A question without one that reaches past the proxy
        // gets no answer, never a direct one.
        let action = if action == QueryAction::Resolve && plan.is_empty() {
            QueryAction::Empty
        } else {
            action
        };
        PreparedApplicationQuery {
            action,
            purpose,
            upstreams: plan,
            context,
        }
    }

    fn definitely_direct(&self, name: &str) -> bool {
        let tables = self.routing_tables.load();
        Self::all_resolved_match(
            &tables.outbounds,
            &tables.groups,
            &self.group_state,
            name,
            &mut Vec::new(),
            &|leaf| tables.outbounds.get(leaf).is_some_and(|c| c.is_direct()),
        )
    }

    fn definitely_reject(&self, name: &str) -> bool {
        let tables = self.routing_tables.load();
        Self::all_resolved_match(
            &tables.outbounds,
            &tables.groups,
            &self.group_state,
            name,
            &mut Vec::new(),
            &crate::rule_engine::is_reject_outbound,
        )
    }

    fn all_resolved_match<'a>(
        outbounds: &'a OutboundTable,
        groups: &'a HashMap<String, CompiledPolicyGroup>,
        group_state: &GroupStateTable,
        name: &'a str,
        path: &mut Vec<&'a str>,
        matches_leaf: &impl Fn(&str) -> bool,
    ) -> bool {
        if outbounds.contains_key(name) {
            return matches_leaf(name);
        }
        let Some(group) = groups.get(name) else {
            return matches_leaf(name);
        };
        if path.len() >= crate::policy_group::MAX_GROUP_RESOLVE_DEPTH || path.contains(&name) {
            return false;
        }
        path.push(name);
        let matched = match group.kind {
            PolicyGroupKind::Select => group_state
                .effective_selection(name, group)
                .and_then(|member| {
                    group
                        .members
                        .iter()
                        .find(|m| m.as_str() == member)
                        .map(String::as_str)
                })
                .is_some_and(|member| {
                    Self::all_resolved_match(
                        outbounds,
                        groups,
                        group_state,
                        member,
                        path,
                        matches_leaf,
                    )
                }),
            PolicyGroupKind::Fallback | PolicyGroupKind::UrlTest | PolicyGroupKind::LoadBalance => {
                !group.members.is_empty()
                    && group.members.iter().all(|member| {
                        Self::all_resolved_match(
                            outbounds,
                            groups,
                            group_state,
                            member,
                            path,
                            matches_leaf,
                        )
                    })
            }
            PolicyGroupKind::Relay | PolicyGroupKind::Unknown => false,
        };
        path.pop();
        matched
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn new(
        config: Arc<RuntimeDnsConfig>,
        physical: EgressRuntime,
        rules: Arc<RuleEngine>,
        outbounds: Arc<OutboundTable>,
        groups: Arc<HashMap<String, CompiledPolicyGroup>>,
        group_state: GroupStateTable,
        mode: TrafficPolicyMode,
        global: String,
    ) -> Arc<Self> {
        let defaults = crate::CoreCapacityConfig::default();
        Self::with_capacities(
            config,
            physical,
            rules,
            outbounds,
            groups,
            group_state,
            mode,
            global,
            defaults.dns_cache_capacity,
            defaults.dns_answers_capacity,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn with_capacities(
        config: Arc<RuntimeDnsConfig>,
        physical: EgressRuntime,
        rules: Arc<RuleEngine>,
        outbounds: Arc<OutboundTable>,
        groups: Arc<HashMap<String, CompiledPolicyGroup>>,
        group_state: GroupStateTable,
        mode: TrafficPolicyMode,
        global: String,
        cache_capacity: usize,
        answers_capacity: usize,
    ) -> Arc<Self> {
        let mut policies = super::pattern::PatternTrie::default();
        for (index, policy) in config.policies.iter().enumerate() {
            policies.insert(&policy.pattern, index);
        }
        let mut fake_ip_filter = super::pattern::PatternTrie::default();
        for pattern in &config.fake_ip_filter {
            fake_ip_filter.insert(pattern, ());
        }
        let physical = physical.physical_dns_view();
        Arc::new(Self {
            hosts: super::hosts::Hosts::new(&config),
            policies,
            fake_ip_filter,
            config,
            routing_tables: ArcSwap::from_pointee(DnsOutboundTables {
                outbounds,
                groups,
                physical: physical.clone(),
            }),
            physical,
            rules,
            group_state,
            mode,
            global,
            cache: DnsCache::with_capacity(cache_capacity),
            answers: super::answers::FamilyAnswers::with_capacity(answers_capacity),
            refreshes: Default::default(),
            tls: crate::tls::client_config(false, &[]),
            https_tls: crate::tls::client_config(false, &[b"h2".to_vec(), b"http/1.1".to_vec()]),
            connections: Default::default(),
            cancel: Default::default(),
        })
    }

    /// Global mode through a proxy: every connection leaves through the
    /// global outbound, so business names resolve only past it. A global
    /// outbound that is definitely DIRECT makes it direct mode by another
    /// name.
    pub(crate) fn strict_global(&self) -> bool {
        self.mode == TrafficPolicyMode::Global && !self.definitely_direct(&self.global)
    }

    /// Whether an application's address question gets a fake IP: every name
    /// in strict global mode, where the proxy resolves it as the connection
    /// opens, else in fake-IP mode for names outside the filter. Never a
    /// name the system connects to past the capture layer: its connection
    /// does not enter the tunnel, where alone a fake IP is an address.
    /// `host` is normalized.
    pub(crate) fn fake_ip(&self, host: &str) -> bool {
        let trimmed = host.trim().trim_end_matches('.');
        let unbracketed = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(trimmed);
        let ip_part = unbracketed
            .split_once('%')
            .map_or(unbracketed, |(ip, _)| ip);
        if ip_part.is_empty() || ip_part.parse::<IpAddr>().is_ok() {
            return false;
        }
        if self.physical.uncaptured_host(trimmed) {
            return false;
        }
        if self.strict_global() {
            return true;
        }
        self.config.enabled
            && self.config.enhanced_mode == DnsMode::FakeIp
            && self.fake_ip_filter.get(trimmed).is_none()
    }

    /// Whether the Core answers applications out of the fake-IP pool now:
    /// in fake-IP mode, and in strict global mode, which gives every name an
    /// address of its own. A pool nothing is answered out of claims no
    /// address.
    pub(crate) fn answers_from_pool(&self) -> bool {
        (self.config.enabled && self.config.enhanced_mode == DnsMode::FakeIp)
            || self.strict_global()
    }

    /// Whether an address inside the fake-IP pool is this configuration's
    /// own, and so no address to dial (see [`Self::ask_family`]): the Core
    /// answers applications out of the pool and a capture layer is active,
    /// which routes the pool into the tunnel. Without capture nothing claims
    /// the range, and an upstream fake-IP resolver's address in it is
    /// reachable the way that resolver means it.
    fn pool_claimed(&self) -> bool {
        self.physical.capture_active() && self.answers_from_pool()
    }

    pub(crate) fn ipv6_enabled(&self) -> bool {
        self.physical.ipv6_enabled()
    }

    /// The addresses the hosts map `name` to, if they map it.
    pub(crate) fn hosts(&self, name: &str) -> Option<Arc<[IpAddr]>> {
        self.hosts.lookup(name)
    }

    /// How an app's question for a name the hosts map is answered, with
    /// `use-hosts`: its address questions from the mapping, ahead of a fake
    /// IP and of any upstream; a service binding question (HTTPS) with
    /// nothing, since its address hints would lead past the mapping. Other
    /// questions go upstream as for any name.
    fn answers_from_hosts(
        &self,
        domain: &str,
        query_class: u16,
        record_type: RecordType,
    ) -> Option<QueryAction> {
        if !self.config.use_hosts || query_class != 1 {
            return None;
        }
        match record_type {
            // The hosts map the name to its addresses.
            RecordType::A | RecordType::AAAA => self.hosts(domain).map(|_| QueryAction::Hosts),
            // A name the hosts map has no service bindings.
            RecordType::HTTPS | RecordType::SVCB => self.hosts(domain).map(|_| QueryAction::Empty),
            _ => None,
        }
    }

    pub(crate) fn resolve_family<'a>(
        self: &'a Arc<Self>,
        host: &'a str,
        port: u16,
        ipv6: bool,
        purpose: QueryPurpose,
        context: QueryContext,
    ) -> DnsFuture<'a, Vec<SocketAddr>> {
        Box::pin(async move {
            if ipv6 && !self.ipv6_enabled() {
                return Ok(Vec::new());
            }
            // RFC 6761 section 6.3: `localhost` and names under it resolve to
            // loopback locally, never through an upstream resolver.
            if super::resolver::is_localhost_name(host) {
                let ip = if ipv6 {
                    IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
                } else {
                    IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                };
                return Ok(vec![SocketAddr::new(ip, port)]);
            }
            // A mapped name has the mapping's addresses of the family, and
            // no server is asked for the other.
            if let Some(addresses) = self.hosts(host) {
                return Ok(addresses
                    .iter()
                    .filter(|address| address.is_ipv6() == ipv6)
                    .map(|address| SocketAddr::new(*address, port))
                    .collect());
            }
            let pool_claimed = self.pool_claimed();
            // A nested lookup (a DNS server's own name) keeps the full path
            // and its cycle check.
            let cached = context.ancestors.is_none().then(|| {
                let name = if host.trim() == host
                    && !host.ends_with('.')
                    && !host.bytes().any(|byte| byte.is_ascii_uppercase())
                {
                    std::borrow::Cow::Borrowed(host)
                } else {
                    std::borrow::Cow::Owned(super::resolver::normalize_domain(host))
                };
                let key_version = self.group_state.version();
                (name, key_version, self.answers.clears())
            });
            let key = |group_version| super::answers::AnswerKey {
                ipv6,
                purpose,
                business_outbound: context.business_outbound.as_deref(),
                pool_claimed,
                group_version,
            };
            let with_port = |addresses: &[IpAddr]| {
                addresses
                    .iter()
                    .map(|ip| SocketAddr::new(*ip, port))
                    .collect()
            };
            if let Some((name, group_version, _)) = &cached {
                let key = key(*group_version);
                if let Some(addresses) = self.answers.get(name, &key) {
                    return Ok(with_port(&addresses));
                }
                if let Some((addresses, refresh)) = self.answers.stale(name, &key) {
                    if refresh {
                        self.refresh_family(
                            host,
                            ipv6,
                            purpose,
                            &context,
                            name,
                            pool_claimed,
                            *group_version,
                        );
                    }
                    return Ok(with_port(&addresses));
                }
            }
            self.fetch_family(host, ipv6, purpose, context, pool_claimed, cached)
                .await
                .map(|addresses| with_port(&addresses))
        })
    }

    /// Asks for `name`'s answer again in the background, for an answer a
    /// lookup took past its TTL: it serves the lookup while this refreshes it
    /// for the next. Bounded by [`MAX_REFRESHES`], and ends with the service.
    #[allow(clippy::too_many_arguments)]
    fn refresh_family(
        self: &Arc<Self>,
        host: &str,
        ipv6: bool,
        purpose: QueryPurpose,
        context: &QueryContext,
        name: &str,
        pool_claimed: bool,
        group_version: u64,
    ) {
        use std::sync::atomic::Ordering;
        let failed = move |service: &Self, name: &str, context: &QueryContext| {
            service.answers.refresh_failed(
                name,
                &super::answers::AnswerKey {
                    ipv6,
                    purpose,
                    business_outbound: context.business_outbound.as_deref(),
                    pool_claimed,
                    group_version,
                },
            );
        };
        if self.refreshes.fetch_add(1, Ordering::AcqRel) >= MAX_REFRESHES {
            self.refreshes.fetch_sub(1, Ordering::AcqRel);
            failed(self, name, context);
            return;
        }
        let service = Arc::clone(self);
        let (host, name, context) = (host.to_owned(), name.to_owned(), context.clone());
        let clears = self.answers.clears();
        tokio::spawn(async move {
            let cached = Some((
                std::borrow::Cow::Borrowed(name.as_str()),
                group_version,
                clears,
            ));
            let fetch =
                service.fetch_family(&host, ipv6, purpose, context.clone(), pool_claimed, cached);
            let refreshed = tokio::select! {
                biased;
                _ = service.cancel.cancelled() => false,
                fetched = tokio::time::timeout(QUERY_BUDGET, fetch) => matches!(fetched, Ok(Ok(_))),
            };
            if !refreshed {
                failed(&service, &name, &context);
            }
            service.refreshes.fetch_sub(1, Ordering::AcqRel);
        });
    }

    /// Asks for `host`'s addresses of one family and keeps the answer under
    /// `cached`'s name, group version and clear count.
    async fn fetch_family(
        self: &Arc<Self>,
        host: &str,
        ipv6: bool,
        purpose: QueryPurpose,
        context: QueryContext,
        pool_claimed: bool,
        cached: Option<(std::borrow::Cow<'_, str>, u64, u64)>,
    ) -> Result<Arc<[IpAddr]>, String> {
        let key = |group_version| super::answers::AnswerKey {
            ipv6,
            purpose,
            business_outbound: context.business_outbound.as_deref(),
            pool_claimed,
            group_version,
        };
        let query = wire::query_edns(
            host,
            if ipv6 {
                RecordType::AAAA
            } else {
                RecordType::A
            },
        )?;
        let mut answer = match self
            .ask_family(
                &query,
                host,
                purpose,
                &context,
                PlanSources::All,
                pool_claimed,
            )
            .await
        {
            Ok(answer) => answer,
            Err((nxdomain, error)) => {
                if nxdomain {
                    if let Some((name, group_version, clears)) = cached {
                        self.answers.remove(&name, &key(group_version), clears);
                    }
                }
                return Err(error);
            }
        };
        // Another fake-IP resolver on the way -- a router or a host running
        // one -- can answer from the same range this configuration hands
        // out. Its answer stands for the name inside its own tunnel and is
        // no address of the name here: this host routes that range into its
        // own tunnel, where the mapping is not ours and the dial fails. The
        // servers the profile names answer with the name's real address,
        // which is the better answer anyway, the connection then leaving
        // from here instead of through the other proxy.
        if answer.addresses.is_empty() && answer.dropped {
            answer = self
                .ask_family(
                    &query,
                    host,
                    purpose,
                    &context,
                    PlanSources::NotLocal,
                    pool_claimed,
                )
                .await
                .map_err(|(_, error)| {
                    format!(
                        "the local resolver answers {host} inside the fake-IP pool, and the \
                         profile's own servers did not answer it: {error}"
                    )
                })?;
            if answer.addresses.is_empty() {
                return Err(format!(
                    "every source answers {host} inside the fake-IP pool"
                ));
            }
        }
        let addresses: Arc<[IpAddr]> = Arc::from(answer.addresses);
        if let Some((name, group_version, clears)) = cached {
            let answer_key = key(group_version);
            if let Some(ttl) = answer.ttl.filter(|_| !addresses.is_empty()) {
                self.answers.insert(
                    name.into_owned(),
                    &answer_key,
                    addresses.clone(),
                    ttl,
                    clears,
                );
            } else {
                self.answers.remove(&name, &answer_key, clears);
            }
        }
        Ok(addresses)
    }

    /// One question put to `sources`, with the addresses this configuration
    /// hands out itself left out of the answer. The boolean on error marks
    /// authoritative `NXDomain`.
    async fn ask_family(
        self: &Arc<Self>,
        query: &Message,
        host: &str,
        purpose: QueryPurpose,
        context: &QueryContext,
        sources: PlanSources,
        pool_claimed: bool,
    ) -> Result<AskedFamily, (bool, String)> {
        let plan = self.plan_sources(host, purpose, sources);
        if plan.is_empty() {
            return Err((false, format!("no DNS source is configured for {host}")));
        }
        let reply = self
            .exchange_with_plan(query.clone(), purpose, context.clone(), plan, pool_claimed)
            .await
            .map_err(|error| (false, error))?;
        if reply.response_code != ResponseCode::NoError {
            return Err((
                reply.response_code == ResponseCode::NXDomain,
                format!("DNS resolution for {host} returned {}", reply.response_code),
            ));
        }
        let answered = wire::addresses(&reply).map_err(|error| (false, error))?;
        let addresses: Vec<IpAddr> = answered
            .iter()
            .copied()
            .filter(|ip| !pool_claimed || !self.config.fake_ip_range.holds(*ip))
            .collect();
        Ok(AskedFamily {
            dropped: addresses.len() != answered.len(),
            addresses,
            ttl: wire::positive_ttl(&reply),
        })
    }

    pub(crate) fn resolve_target<'a>(
        self: &'a Arc<Self>,
        target: &'a ConnectTarget,
        purpose: QueryPurpose,
        context: QueryContext,
    ) -> DnsFuture<'a, ConnectTarget> {
        Box::pin(async move {
            if target.ip().is_some() {
                return Ok(target.clone());
            }
            let deadline = Instant::now() + QUERY_BUDGET;
            let mut lookups = Pending::new();
            for ipv6 in [false, true] {
                if ipv6 && !self.ipv6_enabled() {
                    continue;
                }
                lookups.push(self.resolve_family(
                    &target.host,
                    target.port,
                    ipv6,
                    purpose,
                    context.clone(),
                ));
            }
            // Prefer IPv4: return immediately once an IPv4 answer lands rather
            // than waiting on AAAA, while keeping an earlier IPv6 answer as
            // fallback if A returns nothing or fails.
            let mut ipv6_fallback = None;
            let mut errors = Vec::new();
            while !lookups.is_empty() {
                match timeout_at(deadline, lookups.next()).await {
                    Ok(Some(Ok(batch))) => {
                        if let Some(v4) = batch.iter().find(|addr| addr.is_ipv4()) {
                            return Ok(ConnectTarget::from_ip(v4.ip(), target.port));
                        }
                        if ipv6_fallback.is_none() {
                            ipv6_fallback = batch.into_iter().next();
                        }
                    }
                    Ok(Some(Err(error))) => errors.push(error),
                    _ => break,
                }
            }
            ipv6_fallback
                .map(|address| ConnectTarget::from_ip(address.ip(), target.port))
                .ok_or_else(|| {
                    format!(
                        "no DNS address for {}: {}",
                        target.authority(),
                        errors.join("; ")
                    )
                })
        })
    }

    pub(super) fn exchange_application_query<'a>(
        self: &'a Arc<Self>,
        request: Message,
        prepared: PreparedApplicationQuery,
    ) -> DnsFuture<'a, Message> {
        self.exchange_with_plan(
            request,
            prepared.purpose,
            prepared.context,
            prepared.upstreams,
            false,
        )
    }

    fn exchange_with_plan<'a>(
        self: &'a Arc<Self>,
        mut request: Message,
        purpose: QueryPurpose,
        context: QueryContext,
        plan: Vec<PlannedUpstream>,
        skip_fake_pool: bool,
    ) -> DnsFuture<'a, Message> {
        Box::pin(async move {
            wire::validate_request(&request)?;
            let question = request.queries.first().ok_or("DNS query has no question")?;
            if question.query_class() == hickory_proto::rr::DNSClass::IN
                && question.query_type() == RecordType::AAAA
                && !self.ipv6_enabled()
            {
                return Ok(wire::response(&request, ResponseCode::NoError));
            }
            let host = question
                .name()
                .to_ascii()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            // Bootstrap is constrained to numeric, physical upstreams and
            // cannot acquire another proxy-resolution dependency.
            let sharing = if context.ancestors.is_none() || purpose == QueryPurpose::Bootstrap {
                QuerySharing::Shared
            } else {
                QuerySharing::Independent
            };
            let context = context.enter(purpose, &host)?;
            let id = request.id;
            wire::sanitize_upstream_edns(&mut request);
            request.metadata.id = rand::random();
            let deadline = Instant::now() + QUERY_BUDGET;
            let reply = tokio::select! {
                biased;
                _ = self.cancel.cancelled() => Err("DNS service generation retired".into()),
                result = self.exchange_plan(
                    request,
                    plan,
                    purpose,
                    context,
                    sharing,
                    deadline,
                    skip_fake_pool,
                ) => result,
            }?;
            Ok({
                let mut reply = reply;
                reply.metadata.id = id;
                reply
            })
        })
    }

    /// The servers configured for `host`'s questions of `purpose`: none when
    /// DNS is off or the list is omitted, which leaves the system resolver.
    fn configured_sources(&self, host: &str, purpose: QueryPurpose) -> &[DnsUpstream] {
        if !self.config.enabled {
            return &[];
        }
        match purpose {
            QueryPurpose::Bootstrap => &self.config.bootstrap_nameservers,
            // Node bootstrap is independent of business DNS and its policies.
            // An omitted node source list uses direct system DNS.
            QueryPurpose::ProxyEndpoint => &self.config.proxy_nameservers,
            QueryPurpose::DirectTarget if !self.config.direct_nameservers.is_empty() => {
                &self.config.direct_nameservers
            }
            QueryPurpose::Application | QueryPurpose::DirectTarget => {
                let normalized = super::resolver::normalize_domain_cow(host);
                self.policies
                    .get_earliest(&normalized)
                    .map_or(&self.config.nameservers, |&index| {
                        &self.config.policies[index].nameservers
                    })
            }
        }
    }

    /// Whether only the local resolver answers `host`'s business questions:
    /// DNS is off, or every server configured for the name is `system`.
    /// Strict global mode asks no local resolver, so it leaves such a name to
    /// the proxy.
    pub(crate) fn only_system_answers(&self, host: &str) -> bool {
        self.configured_sources(host, QueryPurpose::Application)
            .iter()
            .all(|server| server.transport == DnsTransport::System)
    }

    fn plan(&self, host: &str, purpose: QueryPurpose) -> Vec<PlannedUpstream> {
        self.plan_sources(host, purpose, PlanSources::All)
    }

    fn plan_sources(
        &self,
        host: &str,
        purpose: QueryPurpose,
        sources: PlanSources,
    ) -> Vec<PlannedUpstream> {
        let chosen = match sources {
            PlanSources::All => self.configured_sources(host, purpose).to_vec(),
            // A question whose own servers are the local resolver -- a
            // node's address, by default -- asks the business ones instead;
            // a bootstrap question has nowhere else to go, its servers
            // being numeric and physical by definition.
            PlanSources::NotLocal => {
                let named = |list: &[DnsUpstream]| -> Vec<DnsUpstream> {
                    list.iter()
                        .filter(|server| server.transport != DnsTransport::System)
                        .cloned()
                        .collect()
                };
                let own = named(self.configured_sources(host, purpose));
                if own.is_empty() && purpose != QueryPurpose::Bootstrap {
                    named(self.configured_sources(host, QueryPurpose::Application))
                } else {
                    own
                }
            }
        };
        let chosen = if purpose == QueryPurpose::Application && self.strict_global() {
            // Strict global mode sends business questions only through the
            // proxy: the local resolvers drop out, and every other source
            // takes the global outbound instead of its own route.
            chosen
                .into_iter()
                .filter(|server| server.transport != DnsTransport::System)
                .map(|server| DnsUpstream {
                    route: Some(DnsRoute::Proxy),
                    ..server
                })
                .collect()
        } else if chosen.is_empty() && sources == PlanSources::All {
            vec![DnsUpstream {
                route: Some(DnsRoute::Direct),
                ..DnsUpstream::system()
            }]
        } else {
            chosen
        };
        let physical_servers = self.physical.dns_servers();
        let mut expanded = Vec::new();
        for server in chosen {
            if server.transport == DnsTransport::System && !physical_servers.is_empty() {
                for address in &physical_servers {
                    expanded.push(DnsUpstream {
                        transport: DnsTransport::Udp,
                        host: address.ip().to_string(),
                        port: address.port(),
                        path: String::new(),
                        server_name: None,
                        route: server.route.clone(),
                    });
                }
            } else {
                expanded.push(server);
            }
        }
        expanded
            .into_iter()
            .map(|upstream| {
                let requires_resolution = upstream.transport != DnsTransport::System
                    && upstream.host.parse::<IpAddr>().is_err();
                PlannedUpstream {
                    upstream,
                    requires_resolution,
                }
            })
            .collect()
    }

    /// An application's question reaches its resolver as the rules route the
    /// resolver's address. The address of a target that goes DIRECT is asked
    /// over DIRECT: the connection leaves from this network, and a resolver
    /// answers for where the question comes from (a CDN picks its nearest
    /// servers), so asking through a proxy gives addresses near the proxy and
    /// hides nothing the DIRECT connection itself does not show. Nodes and
    /// resolvers' own names go DIRECT too, as a proxy cannot depend on itself.
    fn effective_route(&self, upstream: &DnsUpstream, purpose: QueryPurpose) -> DnsRoute {
        upstream.route.clone().unwrap_or_else(|| {
            if self.config.enabled && purpose == QueryPurpose::Application {
                DnsRoute::Rules
            } else {
                DnsRoute::Direct
            }
        })
    }

    fn select_outbound(
        &self,
        upstream: &DnsUpstream,
        purpose: QueryPurpose,
        resolved_ip: Option<IpAddr>,
        context: &QueryContext,
    ) -> Result<String, String> {
        let target = ConnectTarget {
            host: upstream.host.as_str().into(),
            port: upstream.port,
        };
        let tables = self.routing_tables.load();
        let route = self.effective_route(upstream, purpose);
        let selected = match &route {
            DnsRoute::Direct => "DIRECT".to_owned(),
            DnsRoute::NamedOutbound(name) => name.clone(),
            DnsRoute::Proxy => {
                if purpose == QueryPurpose::DirectTarget {
                    return Err(
                        "DNS proxy source is not applicable to a DIRECT business target".into(),
                    );
                }
                context
                    .business_outbound
                    .as_ref()
                    .unwrap_or(&self.global)
                    .clone()
            }
            DnsRoute::Rules => self
                .rules
                .route_outbound_unresolved(
                    &RouteMatchRef {
                        host: target.ip().is_none().then_some(target.host.as_str()),
                        destination_ip: resolved_ip.or_else(|| target.ip()),
                        destination_port: Some(target.port),
                        network: Some(if upstream.transport == DnsTransport::Udp {
                            TransportNetwork::Udp
                        } else {
                            TransportNetwork::Tcp
                        }),
                        ..Default::default()
                    },
                    self.mode,
                    &self.global,
                    &|outbound| {
                        upstream.transport != DnsTransport::Udp
                            || outbound_takes_udp(
                                &tables.groups,
                                &tables.outbounds,
                                &self.group_state,
                                outbound,
                                &target,
                            )
                    },
                )
                .0
                .to_owned(),
        };
        let outbound = resolve_outbound_name(
            &tables.groups,
            &tables.outbounds,
            &self.group_state,
            &selected,
            &target,
        )
        .ok_or_else(|| format!("DNS outbound '{selected}' is unavailable"))?;
        let connector = tables
            .outbounds
            .get(&outbound)
            .ok_or("DNS outbound disappeared")?;
        if route == DnsRoute::Proxy && connector.is_direct() {
            return Err("DNS proxy source has no selected proxy outbound".into());
        }
        let supports_transport = if upstream.transport == DnsTransport::Udp {
            connector.supports_udp()
        } else {
            connector.supports_tcp()
        };
        if !supports_transport {
            return Err(format!(
                "DNS outbound '{outbound}' does not support {:?}",
                upstream.transport
            ));
        }
        Ok(outbound)
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange_plan(
        self: &Arc<Self>,
        request: Message,
        plan: Vec<PlannedUpstream>,
        purpose: QueryPurpose,
        context: QueryContext,
        sharing: QuerySharing,
        deadline: Instant,
        skip_fake_pool: bool,
    ) -> Result<Message, String> {
        let count = plan.len();
        let mut failure = None;
        for (index, server) in plan.into_iter().enumerate() {
            let now = Instant::now();
            let remaining = deadline.saturating_duration_since(now);
            if remaining.is_zero() {
                break;
            }
            // Reserve a share of the remaining query budget for every later
            // source. No later source starts until this one has failed.
            let sources_left = u32::try_from(count - index).unwrap_or(u32::MAX);
            let attempt_deadline = now + (remaining / sources_left).min(SERVER_BUDGET);
            let result = timeout_at(
                attempt_deadline,
                self.exchange_upstream(
                    &request,
                    &server,
                    purpose,
                    context.clone(),
                    sharing,
                    attempt_deadline,
                ),
            )
            .await
            .map_err(|_| "DNS upstream attempt timed out".to_string())
            .and_then(|result| result);
            match result {
                Ok(reply)
                    if matches!(
                        reply.response_code,
                        ResponseCode::NoError | ResponseCode::NXDomain
                    ) =>
                {
                    let all_in_fake_pool = skip_fake_pool
                        && reply.response_code == ResponseCode::NoError
                        && wire::addresses(&reply).is_ok_and(|ips| {
                            !ips.is_empty()
                                && ips.iter().all(|ip| self.config.fake_ip_range.holds(*ip))
                        });
                    if all_in_fake_pool {
                        failure = Some(Ok(reply));
                    } else {
                        return Ok(reply);
                    }
                }
                Ok(reply) => failure = Some(Ok(reply)),
                Err(error) => {
                    if failure.as_ref().is_none_or(|result| result.is_err()) {
                        failure = Some(Err(error));
                    }
                }
            }
        }
        failure.unwrap_or_else(|| Err("DNS query timed out after 5s".into()))
    }

    async fn exchange_upstream(
        self: &Arc<Self>,
        request: &Message,
        server: &PlannedUpstream,
        purpose: QueryPurpose,
        context: QueryContext,
        sharing: QuerySharing,
        deadline: Instant,
    ) -> Result<Message, String> {
        if purpose == QueryPurpose::Bootstrap
            && (self.effective_route(&server.upstream, purpose) != DnsRoute::Direct
                || (server.upstream.transport != DnsTransport::System
                    && server.upstream.host.parse::<IpAddr>().is_err()))
        {
            return Err("DNS bootstrap requires a numeric, direct upstream".into());
        }
        // Reject inapplicable sources before resolving their own endpoint.
        // Only RULES needs the bootstrap result to choose its carrier.
        let outbound = if server.requires_resolution
            && self.effective_route(&server.upstream, purpose) == DnsRoute::Rules
        {
            None
        } else {
            Some(self.select_outbound(
                &server.upstream,
                purpose,
                server.upstream.host.parse().ok(),
                &context,
            )?)
        };
        let endpoint = ConnectTarget {
            host: server.upstream.host.as_str().into(),
            port: server.upstream.port,
        };
        let endpoint = if server.requires_resolution {
            self.resolve_target(&endpoint, QueryPurpose::Bootstrap, context.clone())
                .await?
        } else {
            endpoint
        };
        let outbound = match outbound {
            Some(outbound) => outbound,
            None => self.select_outbound(&server.upstream, purpose, endpoint.ip(), &context)?,
        };
        let question = request.queries.first().ok_or("DNS query has no question")?;
        let edns_options = if request
            .edns
            .as_ref()
            .is_some_and(|edns| !edns.options().as_ref().is_empty())
        {
            let mut canonical = request.clone();
            canonical.metadata.id = 0;
            Some(wire::encode(&canonical)?)
        } else {
            None
        };
        let key = CacheKey {
            name: question.name().clone(),
            qtype: question.query_type(),
            qclass: question.query_class(),
            recursion_desired: request.metadata.recursion_desired,
            checking_disabled: request.metadata.checking_disabled,
            dnssec_ok: request
                .edns
                .as_ref()
                .is_some_and(|edns| edns.flags().dnssec_ok),
            edns_options,
            purpose,
            upstream: server.upstream.clone(),
            endpoint_host: endpoint.host.to_string(),
            endpoint_port: endpoint.port,
            outbound: outbound.clone(),
        };
        let mut reply = self
            .cache
            .resolve(
                key,
                request.id,
                deadline,
                sharing,
                self.exchange_prepared(request, &server.upstream, &outbound, &endpoint, context),
            )
            .await?;
        if reply.queries.len() == 1 {
            reply.queries[0] = question.clone();
        }
        Ok(reply)
    }

    async fn exchange_prepared(
        self: &Arc<Self>,
        request: &Message,
        upstream: &DnsUpstream,
        outbound: &str,
        endpoint: &ConnectTarget,
        context: QueryContext,
    ) -> Result<Message, String> {
        if upstream.transport == DnsTransport::System {
            if !outbound.eq_ignore_ascii_case("direct") {
                return Err("routing system DNS requires a physical DNS server snapshot".into());
            }
            let question = request.queries.first().ok_or("missing DNS question")?;
            if question.query_class() != hickory_proto::rr::DNSClass::IN
                || !matches!(question.query_type(), RecordType::A | RecordType::AAAA)
            {
                return Ok(wire::response(request, ResponseCode::NotImp));
            }
            return self.physical.query_physical_dns(request).await;
        }
        transport::exchange(self, request, upstream, outbound, endpoint, context).await
    }

    pub(super) async fn connect_stream(
        self: &Arc<Self>,
        outbound: &str,
        endpoint: &ConnectTarget,
        context: QueryContext,
    ) -> Result<BoxedOutboundStream, String> {
        if outbound.eq_ignore_ascii_case("direct") {
            self.physical
                .validate_outbound_target(endpoint, true)
                .map_err(|error| error.to_string())?;
            let address = endpoint
                .authority()
                .parse::<SocketAddr>()
                .map_err(|_| "DNS endpoint must be numeric")?;
            return self
                .physical
                .connect_tcp_endpoint(address, QUERY_BUDGET)
                .await
                .map(|(stream, _)| Box::new(stream) as BoxedOutboundStream)
                .map_err(|error| error.to_string());
        }
        let (connector, physical) = {
            let tables = self.routing_tables.load();
            let connector = tables
                .outbounds
                .get(outbound)
                .cloned()
                .ok_or("DNS outbound disappeared")?;
            (connector, tables.physical.clone())
        };
        if !connector.supports_tcp() {
            return Err("DNS upstream requires a TCP-capable outbound".into());
        }
        connector
            .connect_stream(
                &physical.with_dns_service(self.clone(), context),
                endpoint,
                &[],
            )
            .await
            .map_err(|error| error.to_string())
    }

    pub(super) async fn connect_datagram(
        self: &Arc<Self>,
        outbound: &str,
        endpoint: &ConnectTarget,
        context: QueryContext,
    ) -> Result<OutboundDatagramTransport, String> {
        let (connector, physical) = {
            let tables = self.routing_tables.load();
            let connector = tables
                .outbounds
                .get(outbound)
                .cloned()
                .ok_or("DNS outbound disappeared")?;
            (connector, tables.physical.clone())
        };
        if !connector.supports_udp() {
            return Err("DNS UDP upstream requires a UDP-capable outbound".into());
        }
        connector
            .connect_datagram(&physical.with_dns_service(self.clone(), context), endpoint)
            .await
            .map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod tests;
