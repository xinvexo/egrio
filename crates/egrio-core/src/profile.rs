use serde::{Deserialize, Deserializer, Serialize};

mod entries;
mod rules;
pub use entries::{RuleSetEntries, RuleSetEntriesBuilder, RuleSetTooLarge};
pub use rules::{
    rule_text, RouteRule, RouteRules, RouteRulesBuilder, RouteRulesIter, RouteRulesTooLarge,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeProfile {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub traffic_policy_mode: TrafficPolicyMode,
    #[serde(default)]
    pub global_outbound: Option<String>,
    #[serde(default)]
    pub dns: crate::dns::config::RuntimeDnsConfig,
    pub proxies: Vec<ProxyNode>,
    pub groups: Vec<PolicyGroup>,
    pub rules: RouteRules,
    /// Fetched rule-provider contents keyed by name, injected by the host
    /// when assembling the active document so RULE-SET rules can match.
    /// Absent for hosts that haven't fetched anything (older documents).
    #[serde(default)]
    pub rule_sets: Vec<RuleSetContent>,
    /// The GeoIP and GeoSite entries the rules name, injected by the host
    /// from its data files so GEOIP and GEOSITE rules can match.
    #[serde(default)]
    pub geodata: crate::geodata::GeoDataContent,
}

/// Where a file a profile names is: an absolute path, or one under the home
/// directory written `~/…`, so one profile serves machines that keep the
/// file in the same place under their homes. The error says what the path
/// lacks, for the key that names it to stand before.
pub fn file_path(written: &str) -> Result<std::path::PathBuf, String> {
    let path = match written
        .strip_prefix("~/")
        .or_else(|| written.strip_prefix("~\\"))
    {
        Some(rest) => std::env::home_dir()
            .ok_or("starts with ~/ and there is no home directory")?
            .join(rest),
        None => std::path::PathBuf::from(written),
    };
    if !path.is_absolute() {
        return Err("must be an absolute path or start with ~/".into());
    }
    Ok(path)
}

impl RuntimeProfile {
    pub fn new(name: impl Into<String>) -> Self {
        let name = name.into();
        Self {
            id: name.clone(),
            name,
            traffic_policy_mode: TrafficPolicyMode::Rule,
            global_outbound: None,
            dns: crate::dns::config::RuntimeDnsConfig::default(),
            proxies: Vec::new(),
            groups: Vec::new(),
            rules: RouteRules::default(),
            rule_sets: Vec::new(),
            geodata: Default::default(),
        }
    }
}

/// One rule provider's fetched content: the entry lines of a clash
/// rule-set, already unwrapped from their yaml/text envelope.
#[derive(Debug, Clone, Hash, Serialize, Deserialize)]
pub struct RuleSetContent {
    pub name: String,
    pub behavior: RuleSetBehavior,
    pub entries: RuleSetEntries,
}

/// clash rule-provider `behavior`: what the entry lines mean.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleSetBehavior {
    /// Entries are domains (`example.com`, `+.example.com`, `*.example.com`).
    Domain,
    /// Entries are IP CIDRs matched against the destination IP.
    Ipcidr,
    /// Entries are full rule texts without an outbound (`DOMAIN-SUFFIX,x`).
    Classical,
}

impl RuleSetBehavior {
    pub fn from_clash_text(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "domain" => Some(Self::Domain),
            "ipcidr" => Some(Self::Ipcidr),
            "classical" => Some(Self::Classical),
            _ => None,
        }
    }

    pub const fn as_clash_text(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Ipcidr => "ipcidr",
            Self::Classical => "classical",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrafficPolicyMode {
    #[default]
    Rule,
    Global,
    Direct,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProxyProtocol {
    Direct,
    Reject,
    Http,
    Socks5,
    Shadowsocks,
    Vmess,
    Vless,
    Trojan,
    Hysteria2,
    #[serde(rename = "anytls")]
    AnyTls,
    Tuic,
    #[serde(rename = "openvpn")]
    OpenVpn,
    #[serde(rename = "wireguard")]
    WireGuard,
    Unknown,
}

impl ProxyProtocol {
    /// The serialized name.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Reject => "reject",
            Self::Http => "http",
            Self::Socks5 => "socks5",
            Self::Shadowsocks => "shadowsocks",
            Self::Vmess => "vmess",
            Self::Vless => "vless",
            Self::Trojan => "trojan",
            Self::Hysteria2 => "hysteria2",
            Self::AnyTls => "anytls",
            Self::Tuic => "tuic",
            Self::OpenVpn => "openvpn",
            Self::WireGuard => "wireguard",
            Self::Unknown => "unknown",
        }
    }
}

fn default_true() -> bool {
    true
}

/// Client TLS settings shared across encrypted proxy node protocols.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NodeTlsOptions {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "sni",
        alias = "servername",
        alias = "server-name"
    )]
    pub server_name: Option<String>,
    #[serde(
        default,
        alias = "skip-cert-verify",
        alias = "skip-cert-verification",
        alias = "allow-insecure"
    )]
    pub insecure: bool,
    /// Explicit ALPN protocol list; `None` lets each protocol/transport apply
    /// its own default ALPN, while `Some(vec![])` advertises no ALPN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alpn: Option<Vec<String>>,
}

/// WebSocket carrier options (`network: ws`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WsTransportOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<(String, String)>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "max-early-data"
    )]
    pub max_early_data: Option<usize>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "early-data-header-name"
    )]
    pub early_data_header_name: Option<String>,
}

/// gRPC (`gun`) HTTP/2 carrier options (`network: grpc`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GrpcTransportOptions {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "grpc-service-name",
        alias = "service-name"
    )]
    pub service_name: Option<String>,
}

/// Stream transport selection for Trojan and VLESS nodes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "network", rename_all = "kebab-case")]
pub enum NodeTransportOptions {
    #[default]
    Tcp,
    Ws(WsTransportOptions),
    Grpc(GrpcTransportOptions),
}

/// REALITY TLS 1.3 client camouflage options (`reality-opts`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RealityNodeOptions {
    #[serde(default, alias = "public-key")]
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "short-id")]
    pub short_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "spider-x")]
    pub spider_x: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HttpNodeOptions {
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "user")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "pass")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<NodeTlsOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Socks5NodeOptions {
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "user")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "pass")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<NodeTlsOptions>,
    #[serde(default)]
    pub udp: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ShadowsocksNodeOptions {
    #[serde(default, alias = "method")]
    pub cipher: String,
    #[serde(default, alias = "pass")]
    pub password: String,
    #[serde(default)]
    pub udp: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TrojanNodeOptions {
    #[serde(default, alias = "pass")]
    pub password: String,
    #[serde(default)]
    pub udp: bool,
    #[serde(default)]
    pub tls: NodeTlsOptions,
    #[serde(default)]
    pub transport: NodeTransportOptions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality: Option<RealityNodeOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VlessNodeOptions {
    #[serde(default)]
    pub uuid: String,
    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub udp: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    #[serde(default)]
    pub tls_opts: NodeTlsOptions,
    #[serde(default)]
    pub transport: NodeTransportOptions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality: Option<RealityNodeOptions>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Hysteria2NodeOptions {
    #[serde(default, alias = "auth", alias = "auth-str")]
    pub password: String,
    #[serde(default)]
    pub tls: NodeTlsOptions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down: Option<String>,
    #[serde(default = "default_true", alias = "fast-open")]
    pub fast_open: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "obfs-password"
    )]
    pub obfs_password: Option<String>,
}

impl Default for Hysteria2NodeOptions {
    fn default() -> Self {
        Self {
            password: String::new(),
            tls: NodeTlsOptions::default(),
            up: None,
            down: None,
            fast_open: true,
            obfs: None,
            obfs_password: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OpenVpnNodeOptions {
    #[serde(default)]
    pub config: String,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "user")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "pass")]
    pub password: Option<String>,
    #[serde(default = "default_true")]
    pub udp: bool,
}

impl Default for OpenVpnNodeOptions {
    fn default() -> Self {
        Self {
            config: String::new(),
            username: None,
            password: None,
            udp: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WireGuardNodeOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<String>,
    #[serde(default, alias = "private-key")]
    pub private_key: String,
    #[serde(default, alias = "public-key", alias = "peer-public-key")]
    pub public_key: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "pre-shared-key",
        alias = "preshared-key"
    )]
    pub pre_shared_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserved: Option<[u8; 3]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "persistent-keepalive"
    )]
    pub keepalive: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "remote-dns-resolve"
    )]
    pub remote_dns_resolve: Option<bool>,
    #[serde(default = "default_true")]
    pub udp: bool,
}

impl Default for WireGuardNodeOptions {
    fn default() -> Self {
        Self {
            ip: None,
            ipv6: None,
            private_key: String::new(),
            public_key: String::new(),
            pre_shared_key: None,
            reserved: None,
            mtu: None,
            keepalive: None,
            dns: Vec::new(),
            remote_dns_resolve: None,
            udp: true,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AnyTlsNodeOptions {
    #[serde(default, alias = "pass")]
    pub password: String,
    #[serde(default)]
    pub udp: bool,
    #[serde(default)]
    pub tls: NodeTlsOptions,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "idle-session-check-interval"
    )]
    pub idle_session_check_interval: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "idle-session-timeout"
    )]
    pub idle_session_timeout: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "min-idle-session"
    )]
    pub min_idle_session: Option<usize>,
    #[serde(default, alias = "disable-reuse")]
    pub disable_reuse: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "client-metadata"
    )]
    pub client_metadata: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "padding-scheme"
    )]
    pub padding_scheme: Option<String>,
}

/// Protocol-specific options carried by a [`ProxyNode`], with zero untyped JSON
/// AST retained in memory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ProxyNodeOptions {
    #[default]
    None,
    Http(HttpNodeOptions),
    Socks5(Socks5NodeOptions),
    Shadowsocks(ShadowsocksNodeOptions),
    Trojan(TrojanNodeOptions),
    Vless(VlessNodeOptions),
    Hysteria2(Hysteria2NodeOptions),
    #[serde(rename = "anytls")]
    AnyTls(AnyTlsNodeOptions),
    #[serde(rename = "openvpn")]
    OpenVpn(OpenVpnNodeOptions),
    #[serde(rename = "wireguard")]
    WireGuard(WireGuardNodeOptions),
    /// Options the importing host could not decode.
    Unsupported {
        reason: String,
    },
    /// Options the host decoded and the Core's option validation rejected.
    Rejected {
        issue: crate::ProxySupportIssue,
    },
}

impl ProxyNodeOptions {
    pub(crate) fn is_rejected(&self) -> bool {
        matches!(self, Self::Unsupported { .. } | Self::Rejected { .. })
    }
}

fn deserialize_node_options<'de, D>(deserializer: D) -> Result<ProxyNodeOptions, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct EmptyMap {}

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum WireNodeOptions {
        Tagged(ProxyNodeOptions),
        EmptyObject(EmptyMap),
        Null,
    }

    match Option::<WireNodeOptions>::deserialize(deserializer)? {
        Some(WireNodeOptions::Tagged(options)) => Ok(options),
        Some(WireNodeOptions::EmptyObject(EmptyMap {})) | Some(WireNodeOptions::Null) | None => {
            Ok(ProxyNodeOptions::None)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProxyNode {
    pub id: String,
    pub name: String,
    pub protocol: ProxyProtocol,
    pub server: Option<String>,
    pub port: Option<u16>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "dialer-proxy"
    )]
    pub dialer_proxy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "test-url")]
    pub test_url: Option<String>,
    #[serde(default, deserialize_with = "deserialize_node_options")]
    pub options: ProxyNodeOptions,
}

impl ProxyNode {
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        protocol: ProxyProtocol,
        server: Option<String>,
        port: Option<u16>,
        options: ProxyNodeOptions,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            protocol,
            server,
            port,
            dialer_proxy: None,
            test_url: None,
            options,
        }
    }

    pub fn direct(
        id: impl Into<String>,
        name: impl Into<String>,
        server: Option<String>,
        port: Option<u16>,
    ) -> Self {
        Self::new(
            id,
            name,
            ProxyProtocol::Direct,
            server,
            port,
            ProxyNodeOptions::None,
        )
    }

    pub fn http(
        id: impl Into<String>,
        name: impl Into<String>,
        server: impl Into<String>,
        port: u16,
        options: HttpNodeOptions,
    ) -> Self {
        let opts = if options == HttpNodeOptions::default() {
            ProxyNodeOptions::None
        } else {
            ProxyNodeOptions::Http(options)
        };
        Self::new(
            id,
            name,
            ProxyProtocol::Http,
            Some(server.into()),
            Some(port),
            opts,
        )
    }

    pub fn socks5(
        id: impl Into<String>,
        name: impl Into<String>,
        server: impl Into<String>,
        port: u16,
        options: Socks5NodeOptions,
    ) -> Self {
        let opts = if options == Socks5NodeOptions::default() {
            ProxyNodeOptions::None
        } else {
            ProxyNodeOptions::Socks5(options)
        };
        Self::new(
            id,
            name,
            ProxyProtocol::Socks5,
            Some(server.into()),
            Some(port),
            opts,
        )
    }

    pub fn shadowsocks(
        id: impl Into<String>,
        name: impl Into<String>,
        server: impl Into<String>,
        port: u16,
        options: ShadowsocksNodeOptions,
    ) -> Self {
        Self::new(
            id,
            name,
            ProxyProtocol::Shadowsocks,
            Some(server.into()),
            Some(port),
            ProxyNodeOptions::Shadowsocks(options),
        )
    }

    pub fn trojan(
        id: impl Into<String>,
        name: impl Into<String>,
        server: impl Into<String>,
        port: u16,
        options: TrojanNodeOptions,
    ) -> Self {
        Self::new(
            id,
            name,
            ProxyProtocol::Trojan,
            Some(server.into()),
            Some(port),
            ProxyNodeOptions::Trojan(options),
        )
    }

    pub fn vless(
        id: impl Into<String>,
        name: impl Into<String>,
        server: impl Into<String>,
        port: u16,
        options: VlessNodeOptions,
    ) -> Self {
        Self::new(
            id,
            name,
            ProxyProtocol::Vless,
            Some(server.into()),
            Some(port),
            ProxyNodeOptions::Vless(options),
        )
    }

    pub fn hysteria2(
        id: impl Into<String>,
        name: impl Into<String>,
        server: impl Into<String>,
        port: u16,
        options: Hysteria2NodeOptions,
    ) -> Self {
        Self::new(
            id,
            name,
            ProxyProtocol::Hysteria2,
            Some(server.into()),
            Some(port),
            ProxyNodeOptions::Hysteria2(options),
        )
    }

    pub fn openvpn(
        id: impl Into<String>,
        name: impl Into<String>,
        options: OpenVpnNodeOptions,
    ) -> Self {
        Self::new(
            id,
            name,
            ProxyProtocol::OpenVpn,
            None,
            None,
            ProxyNodeOptions::OpenVpn(options),
        )
    }

    pub fn wireguard(
        id: impl Into<String>,
        name: impl Into<String>,
        server: impl Into<String>,
        port: u16,
        options: WireGuardNodeOptions,
    ) -> Self {
        Self::new(
            id,
            name,
            ProxyProtocol::WireGuard,
            Some(server.into()),
            Some(port),
            ProxyNodeOptions::WireGuard(options),
        )
    }

    pub fn anytls(
        id: impl Into<String>,
        name: impl Into<String>,
        server: impl Into<String>,
        port: u16,
        options: AnyTlsNodeOptions,
    ) -> Self {
        Self::new(
            id,
            name,
            ProxyProtocol::AnyTls,
            Some(server.into()),
            Some(port),
            ProxyNodeOptions::AnyTls(options),
        )
    }

    pub fn with_dialer_proxy(mut self, dialer_proxy: impl Into<String>) -> Self {
        self.dialer_proxy = Some(dialer_proxy.into());
        self
    }

    pub fn with_optional_dialer_proxy(mut self, dialer_proxy: Option<String>) -> Self {
        self.dialer_proxy = dialer_proxy;
        self
    }

    pub fn with_test_url(mut self, test_url: impl Into<String>) -> Self {
        self.test_url = Some(test_url.into());
        self
    }

    /// `test-url`, any node's: what a latency test of the node requests
    /// through it, and what the health probes of a group that names no URL
    /// do. Without one, [`crate::DEFAULT_PROBE_TEST_URL`].
    pub fn test_url(&self) -> Option<&str> {
        self.test_url
            .as_deref()
            .map(str::trim)
            .filter(|url| !url.is_empty())
    }

    /// `dialer-proxy`: the outbound — a node or a policy group — the node
    /// reaches its own server through, instead of from this host.
    pub fn dialer_proxy(&self) -> Option<&str> {
        self.dialer_proxy
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyGroupKind {
    Select,
    UrlTest,
    Fallback,
    LoadBalance,
    Relay,
    Unknown,
}

impl PolicyGroupKind {
    /// The serialized name.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Select => "select",
            Self::UrlTest => "url-test",
            Self::Fallback => "fallback",
            Self::LoadBalance => "load-balance",
            Self::Relay => "relay",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyGroup {
    pub id: String,
    pub name: String,
    pub kind: PolicyGroupKind,
    pub members: std::sync::Arc<[String]>,
    pub interval_seconds: Option<u64>,
    pub test_url: Option<String>,
    /// The Select group's initial selection, carried by the profile document
    /// so hosts can hand a persisted user choice to a freshly compiled core
    /// (for example the provider IPC host reloading its materialized profile
    /// file). The durable in-core selection, once set through
    /// `apply_policy_update`, takes precedence.
    #[serde(default)]
    pub selected: Option<String>,
}

/// The commonly used subset of the Clash rule types; deliberately excludes
/// the niche ones (IN-*, UID, DSCP, IP-SUFFIX, ASN, wildcards, SUB-RULE),
/// which parse as `Unknown`. Serialized names follow the lowercased clash
/// text form so the UI can round-trip them with `toUpperCase()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleKind {
    Domain,
    DomainSuffix,
    DomainKeyword,
    DomainRegex,
    Geosite,
    #[serde(rename = "geoip")]
    GeoIp,
    IpCidr,
    #[serde(rename = "ip-cidr6")]
    IpCidr6,
    SrcIpCidr,
    SrcPort,
    DstPort,
    ProcessName,
    ProcessPath,
    Network,
    And,
    Or,
    Not,
    RuleSet,
    Match,
    Unknown,
}

impl RuleKind {
    const ALL: [Self; 20] = [
        Self::Domain,
        Self::DomainSuffix,
        Self::DomainKeyword,
        Self::DomainRegex,
        Self::Geosite,
        Self::GeoIp,
        Self::IpCidr,
        Self::IpCidr6,
        Self::SrcIpCidr,
        Self::SrcPort,
        Self::DstPort,
        Self::ProcessName,
        Self::ProcessPath,
        Self::Network,
        Self::And,
        Self::Or,
        Self::Not,
        Self::RuleSet,
        Self::Match,
        Self::Unknown,
    ];

    /// The serialized name: the clash text form in lowercase.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::DomainSuffix => "domain-suffix",
            Self::DomainKeyword => "domain-keyword",
            Self::DomainRegex => "domain-regex",
            Self::Geosite => "geosite",
            Self::GeoIp => "geoip",
            Self::IpCidr => "ip-cidr",
            Self::IpCidr6 => "ip-cidr6",
            Self::SrcIpCidr => "src-ip-cidr",
            Self::SrcPort => "src-port",
            Self::DstPort => "dst-port",
            Self::ProcessName => "process-name",
            Self::ProcessPath => "process-path",
            Self::Network => "network",
            Self::And => "and",
            Self::Or => "or",
            Self::Not => "not",
            Self::RuleSet => "rule-set",
            Self::Match => "match",
            Self::Unknown => "unknown",
        }
    }

    /// Parses the clash rule text form (`DOMAIN-SUFFIX`, `SRC-IP-CIDR`, ...),
    /// case-insensitively. Anything unrecognized becomes `Unknown` so the
    /// profile still loads and the engine reports it as a compile warning.
    pub fn from_clash_text(text: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|kind| kind.as_str().eq_ignore_ascii_case(text))
            .unwrap_or(Self::Unknown)
    }

    /// The `src` rule parameter turns a destination-IP rule into its
    /// source-IP counterpart; kinds without a source variant are returned
    /// unchanged.
    pub fn into_source_variant(self) -> Self {
        match self {
            Self::IpCidr | Self::IpCidr6 => Self::SrcIpCidr,
            other => other,
        }
    }

    /// Rule kinds whose payload may itself contain commas (nested rules or
    /// regular expressions); their clash text form is parsed as
    /// `KIND,<everything up to the last comma>,TARGET` with no trailing
    /// params, since only the last comma can be told from the payload's own.
    pub fn payload_may_contain_commas(self) -> bool {
        matches!(self, Self::And | Self::Or | Self::Not | Self::DomainRegex)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_defaults_to_rule_policy_for_new_and_legacy_profiles() {
        let profile = RuntimeProfile::new("manual");
        assert_eq!(profile.traffic_policy_mode, TrafficPolicyMode::Rule);
        assert_eq!(profile.global_outbound, None);

        let legacy = serde_json::json!({
            "id": "legacy",
            "name": "legacy",
            "source": "manual",
            "proxies": [],
            "groups": [],
            "rules": []
        });
        let profile: RuntimeProfile = serde_json::from_value(legacy).expect("legacy profile");

        assert_eq!(profile.traffic_policy_mode, TrafficPolicyMode::Rule);
        assert_eq!(profile.global_outbound, None);
    }

    #[test]
    fn a_rule_s_text_is_the_line_its_profile_writes() {
        let rule = |kind, payload, outbound, no_resolve| RouteRule {
            kind,
            payload,
            outbound,
            no_resolve,
        };
        assert_eq!(
            rule(RuleKind::DomainSuffix, Some("example.com"), "Proxy", false).text(),
            "DOMAIN-SUFFIX,example.com,Proxy"
        );
        assert_eq!(
            rule(RuleKind::GeoIp, Some("CN"), "DIRECT", true).text(),
            "GEOIP,CN,DIRECT,no-resolve"
        );
        assert_eq!(
            rule(RuleKind::Match, None, "DIRECT", false).text(),
            "MATCH,DIRECT"
        );
        assert_eq!(
            rule(
                RuleKind::And,
                Some("((DOMAIN,a.example),(NETWORK,UDP))"),
                "REJECT",
                false
            )
            .text(),
            "AND,((DOMAIN,a.example),(NETWORK,UDP)),REJECT"
        );
        // A host that lists rules by their serialized kind writes the same
        // text, so its count of a rule's hits finds the rule.
        for kind in RuleKind::ALL {
            let listed = RuleKind::from_clash_text(kind.as_str());
            assert_eq!(
                rule_text(listed, Some("x"), "Proxy", false),
                rule(kind, Some("x"), "Proxy", false).text()
            );
        }
    }

    #[test]
    fn kind_names_are_the_serialized_names_and_the_clash_text() {
        for kind in RuleKind::ALL {
            assert_eq!(serde_json::to_value(kind).unwrap(), kind.as_str());
            assert_eq!(
                RuleKind::from_clash_text(&kind.as_str().to_uppercase()),
                kind
            );
        }
        for protocol in [
            ProxyProtocol::Direct,
            ProxyProtocol::Reject,
            ProxyProtocol::Http,
            ProxyProtocol::Socks5,
            ProxyProtocol::Shadowsocks,
            ProxyProtocol::Vmess,
            ProxyProtocol::Vless,
            ProxyProtocol::Trojan,
            ProxyProtocol::Hysteria2,
            ProxyProtocol::AnyTls,
            ProxyProtocol::Tuic,
            ProxyProtocol::OpenVpn,
            ProxyProtocol::WireGuard,
            ProxyProtocol::Unknown,
        ] {
            assert_eq!(serde_json::to_value(&protocol).unwrap(), protocol.as_str());
        }
        for kind in [
            PolicyGroupKind::Select,
            PolicyGroupKind::UrlTest,
            PolicyGroupKind::Fallback,
            PolicyGroupKind::LoadBalance,
            PolicyGroupKind::Relay,
            PolicyGroupKind::Unknown,
        ] {
            assert_eq!(serde_json::to_value(&kind).unwrap(), kind.as_str());
        }
    }
}
