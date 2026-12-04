//! The server-assembly host: a deployment's role is composition, not a mode.
//! This module composes `egrio-core` into the *server* role — one or more
//! inbound listeners plus DIRECT/upstream outbounds — the mirror of the
//! capture facade in this same crate composing the core into the *capture*
//! role.
//!
//! It is ungated and core-only: it links no platform-capture adapter, so the
//! `egrio-server` binary (`--no-default-features --features server`) carries
//! none. Every configured inbound listener (`ServerConfig::inbounds`) runs on
//! its own bound socket or QUIC endpoint while sharing one compiled
//! `NativeCoreDevice` (routing rules, DNS resolver/cache, outbounds, and
//! per-user/session telemetry).
//!
//! The open-proxy safety floor is built into the server egress here, never
//! exposed as a config knob: a public inbound over DIRECT must never be able
//! to pivot into the host's own loopback or LAN.

use std::net::SocketAddr;
use std::time::Duration;

use egrio_core::{
    AnyTlsServerOptions, CoreCapacityConfig, CoreInbound, CoreInboundListener, CoreSessionManager,
    CoreSessionStartConfig, Hysteria2ServerOptions, NativeCoreEgressConfig, NativeCoreState,
    RealityServerConfig, RouteRule, RuleKind, RuntimeProfile, ServerSecurityConfig,
    ServerTransportConfig, VlessInboundUser,
};
use serde::Deserialize;

/// How long the listener generation may take to stop.
const STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// Default server routing profile when `ServerConfig.profile` is omitted:
/// routes all accepted traffic directly to its target (guarded by the server
/// open-proxy safety floor).
pub fn default_server_profile() -> RuntimeProfile {
    let mut profile = RuntimeProfile::new("server-direct");
    profile.rules = vec![RouteRule {
        kind: RuleKind::Match,
        payload: None,
        outbound: "DIRECT",
        no_resolve: false,
    }]
    .into();
    profile
}

/// One server deployment: one or more inbound listeners and an optional
/// routing/outbound profile (defaulting to `MATCH -> DIRECT`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Inbound listeners to expose. At least one is required; nothing is
    /// served implicitly.
    pub inbounds: Vec<ServerInbound>,
    /// Optional DNS listener bind; defaults to an ephemeral loopback port when
    /// unset.
    #[serde(default)]
    pub dns_listen_addr: Option<SocketAddr>,
    /// Global IPv6 switch (Clash `ipv6` semantics), off by default.
    #[serde(default)]
    pub ipv6_enabled: bool,
    /// Optional compiled routing/outbound profile; defaults to `MATCH -> DIRECT`.
    #[serde(default = "default_server_profile")]
    pub profile: RuntimeProfile,
    /// Optional capacity and concurrency overrides over
    /// [`CoreCapacityConfig::high_throughput`].
    #[serde(default)]
    pub limits: ServerLimitsConfig,
}

macro_rules! define_server_limits {
    ($( $field:ident : $mode:ident ),* $(,)?) => {
        /// Optional operator overrides for server session tables, DNS caches, replay
        /// filters, and listener concurrency quotas. Unset fields inherit
        /// [`CoreCapacityConfig::high_throughput`].
        #[derive(Debug, Clone, Default, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub struct ServerLimitsConfig {
            $(
                #[serde(default)]
                pub $field: Option<usize>,
            )*
        }

        impl ServerLimitsConfig {
            fn non_zero(name: &str, value: Option<usize>, default: usize) -> Result<usize, String> {
                match value {
                    Some(0) => Err(format!("server `limits.{name}` must be greater than zero")),
                    Some(v) => Ok(v),
                    None => Ok(default),
                }
            }

            pub fn resolve(&self) -> Result<CoreCapacityConfig, String> {
                let base = CoreCapacityConfig::high_throughput();
                Ok(CoreCapacityConfig {
                    udp_capture_reserve: 0,
                    $(
                        $field: define_server_limits!(@field $mode, $field, self, base),
                    )*
                })
            }
        }
    };
    (@field non_zero, $field:ident, $self:ident, $base:ident) => {
        Self::non_zero(stringify!($field), $self.$field, $base.$field)?
    };
    (@field allow_zero, $field:ident, $self:ident, $base:ident) => {
        $self.$field.unwrap_or($base.$field)
    };
}

define_server_limits! {
    max_tcp_sessions: non_zero,
    max_udp_sessions: non_zero,
    max_udp_associations: non_zero,
    max_udp_sessions_per_user: non_zero,
    max_udp_queued_bytes: non_zero,
    dns_cache_capacity: non_zero,
    dns_answers_capacity: non_zero,
    listener_pre_auth: non_zero,
    listener_active_sessions: non_zero,
    listener_camouflage: allow_zero,
    listener_h2_connections: non_zero,
    anytls_max_connections: non_zero,
    listener_active_dns_queries: non_zero,
    hysteria2_max_connections: non_zero,
    hysteria2_max_pre_auth: non_zero,
    hysteria2_max_refused_linger: allow_zero,
    shadowsocks_udp_max_sessions: non_zero,
    replay_filter_capacity: non_zero,
}

/// TLS certificate chain and private key material for an encrypted server
/// inbound, supplied either inline (`cert_pem` / `key_pem`) or on disk
/// (`cert_path` / `key_path`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerTlsConfig {
    #[serde(default)]
    pub cert_pem: Option<String>,
    #[serde(default)]
    pub cert_path: Option<String>,
    #[serde(default)]
    pub key_pem: Option<String>,
    #[serde(default)]
    pub key_path: Option<String>,
}

impl ServerTlsConfig {
    /// Resolves `(cert_pem, key_pem)` bytes from inline text or disk files,
    /// rejecting missing or ambiguous sources.
    pub fn load(&self) -> Result<(Vec<u8>, Vec<u8>), String> {
        let cert = match (&self.cert_pem, &self.cert_path) {
            (Some(pem), None) => pem.as_bytes().to_vec(),
            (None, Some(path)) => std::fs::read(path)
                .map_err(|error| format!("failed to read TLS certificate '{path}': {error}"))?,
            (Some(_), Some(_)) => {
                return Err("TLS configuration cannot set both `cert_pem` and `cert_path`".into())
            }
            (None, None) => {
                return Err("TLS configuration requires either `cert_pem` or `cert_path`".into())
            }
        };
        let key = match (&self.key_pem, &self.key_path) {
            (Some(pem), None) => pem.as_bytes().to_vec(),
            (None, Some(path)) => std::fs::read(path)
                .map_err(|error| format!("failed to read TLS private key '{path}': {error}"))?,
            (Some(_), Some(_)) => {
                return Err("TLS configuration cannot set both `key_pem` and `key_path`".into())
            }
            (None, None) => {
                return Err("TLS configuration requires either `key_pem` or `key_path`".into())
            }
        };
        Ok((cert, key))
    }
}

/// One inbound listener in [`ServerConfig::inbounds`], keyed by `"type"`.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerInbound {
    /// SOCKS5 + HTTP proxy listener, with optional TLS, `(name, password)`
    /// authentication, and SOCKS5 `UDP ASSOCIATE`.
    Mixed(MixedInbound),
    /// Dedicated HTTP (`CONNECT` + forward) proxy listener, with optional TLS
    /// (`HTTPS` proxy) and HTTP Basic `(name, password)` authentication.
    Http(HttpInbound),
    /// Dedicated SOCKS5 listener (`CONNECT` + optional `UDP ASSOCIATE`), with
    /// optional TLS on the control connection and RFC 1929 `(name, password)`
    /// authentication.
    Socks5(Socks5Inbound),
    /// Shadowsocks AEAD / AEAD-2022 over TCP and UDP on `listen_addr`.
    Shadowsocks(ShadowsocksInbound),
    /// Trojan over TLS or REALITY (`tcp`, `ws`, or `grpc`) on `listen_addr`.
    /// Requires the `server` feature.
    Trojan(TrojanInbound),
    /// VLESS v0 over Plain, TLS, or REALITY (`tcp`, `ws`, or `grpc`), with
    /// optional `xtls-rprx-vision` and XUDP on `listen_addr`. Requires the
    /// `server` feature.
    Vless(VlessInbound),
    /// Hysteria2 over QUIC/HTTP-3 on `listen_addr`. Requires the `server` feature.
    Hysteria2(Hysteria2Inbound),
    /// AnyTLS over TLS or REALITY on `listen_addr`. Requires the `server` feature.
    #[serde(rename = "anytls", alias = "any_tls")]
    AnyTls(AnyTlsInbound),
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyUserCredential {
    pub name: String,
    pub password: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MixedInbound {
    #[serde(default)]
    pub tag: Option<String>,
    pub listen_addr: SocketAddr,
    #[serde(default)]
    pub tls: Option<ServerTlsConfig>,
    #[serde(default)]
    pub users: Vec<ProxyUserCredential>,
    /// Enables SOCKS5 `UDP ASSOCIATE` (`RFC 1928 §7`) on this mixed listener;
    /// `false` by default.
    #[serde(default)]
    pub udp: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpInbound {
    #[serde(default)]
    pub tag: Option<String>,
    pub listen_addr: SocketAddr,
    #[serde(default)]
    pub tls: Option<ServerTlsConfig>,
    #[serde(default)]
    pub users: Vec<ProxyUserCredential>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Socks5Inbound {
    #[serde(default)]
    pub tag: Option<String>,
    pub listen_addr: SocketAddr,
    #[serde(default)]
    pub tls: Option<ServerTlsConfig>,
    #[serde(default)]
    pub users: Vec<ProxyUserCredential>,
    /// Enables SOCKS5 `UDP ASSOCIATE` (`RFC 1928 §7`); `true` by default.
    #[serde(default = "default_true")]
    pub udp: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowsocksInbound {
    #[serde(default)]
    pub tag: Option<String>,
    pub listen_addr: SocketAddr,
    /// Clash cipher name, e.g. `aes-256-gcm` or `2022-blake3-aes-256-gcm`.
    pub cipher: String,
    /// Pre-shared users; at least one is required.
    pub users: Vec<ShadowsocksUserCredential>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowsocksUserCredential {
    pub name: String,
    pub password: String,
}

const DEFAULT_REALITY_MAX_TIME_DIFF_SECS: u64 = 120;

fn default_reality_max_time_diff_secs() -> Option<u64> {
    Some(DEFAULT_REALITY_MAX_TIME_DIFF_SECS)
}

fn deserialize_reality_max_time_diff_secs<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<u64>::deserialize(deserializer)?.filter(|&secs| secs > 0))
}

/// REALITY TLS 1.3 camouflage configuration for `vless` and `trojan` server
/// inbounds.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerRealityConfig {
    pub dest: String,
    pub server_names: Vec<String>,
    pub private_key: String,
    #[serde(default)]
    pub short_ids: Vec<String>,
    #[serde(
        default = "default_reality_max_time_diff_secs",
        deserialize_with = "deserialize_reality_max_time_diff_secs"
    )]
    pub max_time_diff_secs: Option<u64>,
}

/// WebSocket (`ws`) carrier options for `vless` and `trojan` server inbounds.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerWsConfig {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default, alias = "early-data-header-name")]
    pub early_data_header_name: Option<String>,
}

/// HTTP/2 gRPC (`gun`) carrier options for `vless` and `trojan` server
/// inbounds.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerGrpcConfig {
    #[serde(default, alias = "grpc-service-name")]
    pub service_name: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrojanInbound {
    #[serde(default)]
    pub tag: Option<String>,
    pub listen_addr: SocketAddr,
    #[serde(default)]
    pub tls: Option<ServerTlsConfig>,
    #[serde(default)]
    pub reality: Option<ServerRealityConfig>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default, alias = "ws-opts")]
    pub ws_opts: Option<ServerWsConfig>,
    #[serde(default, alias = "grpc-opts")]
    pub grpc_opts: Option<ServerGrpcConfig>,
    /// Pre-shared users; at least one is required.
    pub users: Vec<TrojanUserCredential>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrojanUserCredential {
    pub name: String,
    pub password: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VlessInbound {
    #[serde(default)]
    pub tag: Option<String>,
    pub listen_addr: SocketAddr,
    #[serde(default)]
    pub tls: Option<ServerTlsConfig>,
    #[serde(default)]
    pub reality: Option<ServerRealityConfig>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default, alias = "ws-opts")]
    pub ws_opts: Option<ServerWsConfig>,
    #[serde(default, alias = "grpc-opts")]
    pub grpc_opts: Option<ServerGrpcConfig>,
    /// Pre-shared users; at least one is required.
    pub users: Vec<VlessUserCredential>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VlessUserCredential {
    pub name: String,
    pub uuid: String,
    #[serde(default)]
    pub flow: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria2Inbound {
    #[serde(default)]
    pub tag: Option<String>,
    pub listen_addr: SocketAddr,
    pub tls: ServerTlsConfig,
    /// Pre-shared users; at least one is required.
    pub users: Vec<Hysteria2UserCredential>,
    /// Optional UDP obfuscation type (`"salamander"` or `"none"`).
    #[serde(default)]
    pub obfs: Option<String>,
    /// Pre-shared Salamander password (`>= 4` bytes) when `obfs` is `"salamander"`.
    #[serde(default, alias = "obfs-password")]
    pub obfs_password: Option<String>,
    /// Optional server upload (send) bandwidth cap, e.g. `"100 Mbps"`.
    #[serde(default)]
    pub up: Option<String>,
    /// Optional server download (receive) bandwidth limit advertised in
    /// `Hysteria-CC-RX`, e.g. `"100 Mbps"`.
    #[serde(default)]
    pub down: Option<String>,
    /// When `true`, replies `Hysteria-CC-RX: auto` and keeps BBR congestion
    /// control regardless of client bandwidth headers.
    #[serde(default, alias = "ignore-client-bandwidth")]
    pub ignore_client_bandwidth: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria2UserCredential {
    pub name: String,
    pub auth: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnyTlsInbound {
    #[serde(default)]
    pub tag: Option<String>,
    pub listen_addr: SocketAddr,
    #[serde(default)]
    pub tls: Option<ServerTlsConfig>,
    #[serde(default)]
    pub reality: Option<ServerRealityConfig>,
    /// Pre-shared users; at least one is required.
    pub users: Vec<AnyTlsUserCredential>,
    /// Optional custom `paddingScheme` pushed to clients via
    /// `cmdUpdatePaddingScheme`: accepts a multiline string or an array of lines.
    #[serde(
        default,
        alias = "padding-scheme",
        deserialize_with = "deserialize_optional_padding_scheme"
    )]
    pub padding_scheme: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnyTlsUserCredential {
    pub name: String,
    pub password: String,
}

fn deserialize_optional_padding_scheme<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum SchemeInput {
        Text(String),
        Lines(Vec<String>),
    }

    match Option::<SchemeInput>::deserialize(deserializer)? {
        None => Ok(None),
        Some(SchemeInput::Text(text)) => {
            let trimmed = text.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
        }
        Some(SchemeInput::Lines(lines)) => {
            if lines.is_empty() {
                Ok(None)
            } else {
                Ok(Some(lines.join("\n")))
            }
        }
    }
}

/// Builds the server egress with the open-proxy safety floor armed. Always
/// refuses private/loopback destinations — built into the server assembly,
/// never a user knob.
pub fn server_egress(config: &ServerConfig) -> NativeCoreEgressConfig {
    NativeCoreEgressConfig {
        ipv6_enabled: config.ipv6_enabled,
        refuse_private_destinations: true,
        ..NativeCoreEgressConfig::default()
    }
}

fn resolve_security(
    tls: Option<&ServerTlsConfig>,
    reality: Option<&ServerRealityConfig>,
    require_encrypted: bool,
    label: &str,
) -> Result<ServerSecurityConfig, String> {
    match (tls, reality) {
        (Some(_), Some(_)) => Err(format!(
            "{label} inbound cannot set both `tls` and `reality`"
        )),
        (Some(tls), None) => {
            let (cert_pem, key_pem) = tls.load()?;
            Ok(ServerSecurityConfig::Tls { cert_pem, key_pem })
        }
        (None, Some(reality)) => Ok(ServerSecurityConfig::Reality(RealityServerConfig {
            dest: reality.dest.clone(),
            server_names: reality.server_names.clone(),
            private_key: reality.private_key.clone(),
            short_ids: reality.short_ids.clone(),
            max_time_diff_secs: reality.max_time_diff_secs,
        })),
        (None, None) => {
            if require_encrypted {
                Err(format!(
                    "{label} inbound requires either `tls` or `reality`"
                ))
            } else {
                Ok(ServerSecurityConfig::None)
            }
        }
    }
}

fn resolve_transport(
    network: Option<&str>,
    ws_opts: Option<&ServerWsConfig>,
    grpc_opts: Option<&ServerGrpcConfig>,
    label: &str,
) -> Result<ServerTransportConfig, String> {
    let kind = network
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("tcp");
    if kind.eq_ignore_ascii_case("tcp") {
        if ws_opts.is_some() {
            return Err(format!(
                "{label} inbound `ws_opts` requires `network: \"ws\"`"
            ));
        }
        if grpc_opts.is_some() {
            return Err(format!(
                "{label} inbound `grpc_opts` requires `network: \"grpc\"`"
            ));
        }
        Ok(ServerTransportConfig::Tcp)
    } else if kind.eq_ignore_ascii_case("ws") {
        if grpc_opts.is_some() {
            return Err(format!(
                "{label} inbound cannot combine `network: \"ws\"` with `grpc_opts`"
            ));
        }
        Ok(ServerTransportConfig::Ws {
            path: ws_opts.and_then(|opts| opts.path.clone()),
            early_data_header_name: ws_opts.and_then(|opts| opts.early_data_header_name.clone()),
        })
    } else if kind.eq_ignore_ascii_case("grpc") {
        if ws_opts.is_some() {
            return Err(format!(
                "{label} inbound cannot combine `network: \"grpc\"` with `ws_opts`"
            ));
        }
        Ok(ServerTransportConfig::Grpc {
            service_name: grpc_opts.and_then(|opts| opts.service_name.clone()),
        })
    } else {
        Err(format!(
            "unsupported {label} inbound network '{kind}' (expected 'tcp', 'ws', or 'grpc')"
        ))
    }
}
/// Resolves every configured [`ServerInbound`] (including disk-backed TLS
/// material) into [`CoreInboundListener`] entries.
pub fn server_inbounds(config: &ServerConfig) -> Result<Vec<CoreInboundListener>, String> {
    if config.inbounds.is_empty() {
        return Err("server configuration requires at least one inbound".into());
    }
    let mut out = Vec::with_capacity(config.inbounds.len());
    for inbound in &config.inbounds {
        let entry = match inbound {
            ServerInbound::Mixed(mixed) => {
                let inbound = if mixed.tls.is_none() && mixed.users.is_empty() && !mixed.udp {
                    CoreInbound::Mixed
                } else {
                    let tls = match &mixed.tls {
                        Some(tls) => Some(tls.load()?),
                        None => None,
                    };
                    CoreInbound::MixedProxy {
                        tls,
                        users: mixed
                            .users
                            .iter()
                            .map(|user| (user.name.clone(), user.password.clone()))
                            .collect(),
                        udp: mixed.udp,
                    }
                };
                CoreInboundListener {
                    tag: mixed.tag.clone(),
                    listen_addr: mixed.listen_addr,
                    inbound,
                }
            }
            ServerInbound::Http(http) => {
                let tls = match &http.tls {
                    Some(tls) => Some(tls.load()?),
                    None => None,
                };
                CoreInboundListener {
                    tag: http.tag.clone(),
                    listen_addr: http.listen_addr,
                    inbound: CoreInbound::Http {
                        tls,
                        users: http
                            .users
                            .iter()
                            .map(|user| (user.name.clone(), user.password.clone()))
                            .collect(),
                    },
                }
            }
            ServerInbound::Socks5(socks5) => {
                let tls = match &socks5.tls {
                    Some(tls) => Some(tls.load()?),
                    None => None,
                };
                CoreInboundListener {
                    tag: socks5.tag.clone(),
                    listen_addr: socks5.listen_addr,
                    inbound: CoreInbound::Socks5 {
                        tls,
                        users: socks5
                            .users
                            .iter()
                            .map(|user| (user.name.clone(), user.password.clone()))
                            .collect(),
                        udp: socks5.udp,
                    },
                }
            }
            ServerInbound::Shadowsocks(ss) => CoreInboundListener {
                tag: ss.tag.clone(),
                listen_addr: ss.listen_addr,
                inbound: CoreInbound::Shadowsocks {
                    cipher: ss.cipher.clone(),
                    users: ss
                        .users
                        .iter()
                        .map(|user| (user.name.clone(), user.password.clone()))
                        .collect(),
                },
            },
            ServerInbound::Trojan(trojan) => {
                let security =
                    resolve_security(trojan.tls.as_ref(), trojan.reality.as_ref(), true, "Trojan")?;
                let transport = resolve_transport(
                    trojan.network.as_deref(),
                    trojan.ws_opts.as_ref(),
                    trojan.grpc_opts.as_ref(),
                    "Trojan",
                )?;
                CoreInboundListener {
                    tag: trojan.tag.clone(),
                    listen_addr: trojan.listen_addr,
                    inbound: CoreInbound::Trojan {
                        security,
                        transport,
                        users: trojan
                            .users
                            .iter()
                            .map(|user| (user.name.clone(), user.password.clone()))
                            .collect(),
                    },
                }
            }
            ServerInbound::Vless(vless) => {
                let security =
                    resolve_security(vless.tls.as_ref(), vless.reality.as_ref(), false, "VLESS")?;
                let transport = resolve_transport(
                    vless.network.as_deref(),
                    vless.ws_opts.as_ref(),
                    vless.grpc_opts.as_ref(),
                    "VLESS",
                )?;
                CoreInboundListener {
                    tag: vless.tag.clone(),
                    listen_addr: vless.listen_addr,
                    inbound: CoreInbound::Vless {
                        security,
                        transport,
                        users: vless
                            .users
                            .iter()
                            .map(|user| VlessInboundUser {
                                name: user.name.clone(),
                                uuid: user.uuid.clone(),
                                flow: user.flow.clone(),
                            })
                            .collect(),
                    },
                }
            }
            ServerInbound::Hysteria2(hy2) => {
                let (cert_pem, key_pem) = hy2.tls.load()?;
                let obfs_password = match (
                    hy2.obfs.as_deref().map(str::trim),
                    hy2.obfs_password.as_ref(),
                ) {
                    (None | Some(""), None) => None,
                    (Some(kind), None) if kind.eq_ignore_ascii_case("none") => None,
                    (None | Some(""), Some(_)) => {
                        return Err(
                            "Hysteria2 inbound `obfs_password` requires `obfs: \"salamander\"`"
                                .into(),
                        );
                    }
                    (Some(kind), Some(_)) if kind.eq_ignore_ascii_case("none") => {
                        return Err(
                            "Hysteria2 inbound `obfs_password` requires `obfs: \"salamander\"`"
                                .into(),
                        );
                    }
                    (Some(kind), Some(psk)) if kind.eq_ignore_ascii_case("salamander") => {
                        Some(psk.clone())
                    }
                    (Some(kind), None) if kind.eq_ignore_ascii_case("salamander") => {
                        return Err(
                            "Hysteria2 inbound `obfs: \"salamander\"` requires `obfs_password`"
                                .into(),
                        );
                    }
                    (Some(other), _) => {
                        return Err(format!(
                            "unsupported Hysteria2 inbound obfs '{other}' (expected 'salamander')"
                        ));
                    }
                };
                CoreInboundListener {
                    tag: hy2.tag.clone(),
                    listen_addr: hy2.listen_addr,
                    inbound: CoreInbound::Hysteria2 {
                        cert_pem,
                        key_pem,
                        users: hy2
                            .users
                            .iter()
                            .map(|user| (user.name.clone(), user.auth.clone()))
                            .collect(),
                        options: Hysteria2ServerOptions {
                            obfs_password,
                            up: hy2.up.clone(),
                            down: hy2.down.clone(),
                            ignore_client_bandwidth: hy2.ignore_client_bandwidth,
                        },
                    },
                }
            }
            ServerInbound::AnyTls(anytls) => {
                let security =
                    resolve_security(anytls.tls.as_ref(), anytls.reality.as_ref(), true, "AnyTLS")?;
                CoreInboundListener {
                    tag: anytls.tag.clone(),
                    listen_addr: anytls.listen_addr,
                    inbound: CoreInbound::AnyTls {
                        security,
                        users: anytls
                            .users
                            .iter()
                            .map(|user| (user.name.clone(), user.password.clone()))
                            .collect(),
                        options: AnyTlsServerOptions {
                            padding_scheme: anytls.padding_scheme.clone(),
                        },
                    },
                }
            }
        };
        out.push(entry);
    }
    Ok(out)
}

/// Produces the [`CoreSessionStartConfig`] for `config`: resolved inbounds and
/// routing profile over the safety-floored server egress.
pub fn server_start_config(config: &ServerConfig) -> Result<CoreSessionStartConfig, String> {
    Ok(CoreSessionStartConfig {
        profile: config.profile.clone(),
        egress: server_egress(config),
        inbounds: server_inbounds(config)?,
        dns_listen_addr: config.dns_listen_addr,
        socket_guard: None,
        capacities: config.limits.resolve()?,
    })
}

/// Starts the server listeners over the composed core and returns the running
/// manager.
pub async fn start(config: ServerConfig) -> Result<CoreSessionManager, String> {
    let start_config = server_start_config(&config)?;
    let manager = CoreSessionManager::default();
    manager.start_with_config(start_config).await?;
    Ok(manager)
}

fn fd_budget_for(capacities: &CoreCapacityConfig) -> u64 {
    (capacities.max_tcp_sessions as u64)
        .saturating_mul(2)
        .saturating_add(capacities.max_udp_associations as u64)
        .saturating_add(1024)
        .max(8192)
}

fn normalized_server_capacities(mut capacities: CoreCapacityConfig) -> CoreCapacityConfig {
    capacities.max_udp_queued_bytes = capacities.max_udp_queued_bytes.max(512 * 1024);
    capacities
}

/// Hot-reloads TLS certificates, inbound user tables, and the routing/egress
/// profile on a running server manager without rebinding sockets or dropping
/// active sessions whose routes stay unchanged. `active_capacities` are the
/// limits the server started with: tables sized by them are not resized, so
/// a configuration that changes them is refused.
pub fn reload(
    manager: &CoreSessionManager,
    config: &ServerConfig,
    active_capacities: CoreCapacityConfig,
) -> Result<egrio_core::NativeCoreStatus, String> {
    let next_capacities = normalized_server_capacities(config.limits.resolve()?);
    if next_capacities != normalized_server_capacities(active_capacities) {
        return Err("changing server `limits` requires a server restart".into());
    }
    let inbounds = server_inbounds(config)?;
    let egress = server_egress(config);
    manager.reload_inbounds_and_profile(inbounds, &config.profile, egress, config.dns_listen_addr)
}

/// Loads a JSON [`ServerConfig`] from `path`.
pub fn load_config(path: &str) -> Result<ServerConfig, String> {
    let text =
        std::fs::read_to_string(path).map_err(|error| format!("failed to read {path}: {error}"))?;
    serde_json::from_str(&text).map_err(|error| format!("failed to parse {path}: {error}"))
}

/// Loads the config, starts the server, and blocks until the process is asked
/// to stop (hot-reloading `config_path` in place on Unix `SIGHUP`), then stops
/// all listeners cleanly.
pub async fn run(config_path: &str) -> Result<(), String> {
    egrio_host::init_stderr_logger(log::LevelFilter::Info);
    egrio_host::raise_fd_soft_limit();
    egrio_host::start_memory_reclaim();
    run_until(config_path, stop_requested()).await
}

async fn run_until<F>(config_path: &str, stop: F) -> Result<(), String>
where
    F: std::future::Future<Output = Result<(), String>>,
{
    #[cfg(unix)]
    let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .map_err(|error| format!("failed to register SIGHUP handler: {error}"))?;

    let config = load_config(config_path)?;
    let active_capacities = config.limits.resolve()?;
    let budget = fd_budget_for(&active_capacities);
    let fd_report = egrio_host::raise_fd_soft_limit_to(budget);
    if fd_report.effective_soft > 0 && fd_report.effective_soft < budget {
        eprintln!(
            "egrio-server: warning: RLIMIT_NOFILE soft limit ({}) is below configured capacity budget ({budget})",
            fd_report.effective_soft
        );
    }
    let manager = std::sync::Arc::new(start(config).await?);
    drive_running_server(
        manager,
        config_path,
        active_capacities,
        #[cfg(unix)]
        &mut hangup,
        stop,
    )
    .await
}

async fn drive_running_server<F>(
    manager: std::sync::Arc<CoreSessionManager>,
    #[cfg_attr(not(unix), allow(unused_variables))] config_path: &str,
    #[cfg_attr(not(unix), allow(unused_variables))] active_capacities: CoreCapacityConfig,
    #[cfg(unix)] hangup: &mut tokio::signal::unix::Signal,
    stop: F,
) -> Result<(), String>
where
    F: std::future::Future<Output = Result<(), String>>,
{
    let mut state_rx = manager.subscribe_state();
    let summary: Vec<String> = manager
        .bound_inbounds()
        .into_iter()
        .map(|bound| match bound.tag {
            Some(tag) => format!("{} ({tag})", bound.listen_addr),
            None => bound.listen_addr.to_string(),
        })
        .collect();
    eprintln!("egrio-server: listening on {}", summary.join(", "));

    let mut unexpected_exit = *state_rx.borrow_and_update() != NativeCoreState::Running;
    tokio::pin!(stop);
    while !unexpected_exit {
        #[cfg(unix)]
        tokio::select! {
            biased;
            result = &mut stop => {
                result?;
                break;
            }
            changed = state_rx.changed() => {
                if changed.is_err() || *state_rx.borrow_and_update() != NativeCoreState::Running {
                    unexpected_exit = true;
                    break;
                }
            }
            received = hangup.recv() => {
                if received.is_none() {
                    break;
                }
                let reload_manager = std::sync::Arc::clone(&manager);
                let reload_path = config_path.to_owned();
                let outcome = tokio::task::spawn_blocking(move || {
                    load_config(&reload_path).and_then(|next| {
                        reload(&reload_manager, &next, active_capacities)
                    })
                })
                .await
                .map_err(|error| format!("server reload task panicked: {error}"))?;
                match outcome {
                    Ok(_) => eprintln!("egrio-server: reloaded configuration from {config_path}"),
                    Err(error) => eprintln!(
                        "egrio-server: reload rejected (keeping active configuration): {error}"
                    ),
                }
            }
        }
        #[cfg(not(unix))]
        tokio::select! {
            biased;
            result = &mut stop => {
                result?;
                break;
            }
            changed = state_rx.changed() => {
                if changed.is_err() || *state_rx.borrow_and_update() != NativeCoreState::Running {
                    unexpected_exit = true;
                    break;
                }
            }
        }
    }

    if !unexpected_exit {
        manager.stop();
    }
    let _ = tokio::time::timeout(STOP_TIMEOUT, async {
        loop {
            if *state_rx.borrow_and_update() != NativeCoreState::Stopping {
                return;
            }
            if state_rx.changed().await.is_err() {
                return;
            }
        }
    })
    .await;
    let final_status = manager.status();
    if unexpected_exit || final_status.state != NativeCoreState::Stopped {
        return Err(final_status
            .last_error
            .unwrap_or_else(|| format!("server stopped in state {:?}", final_status.state)));
    }
    eprintln!("egrio-server: stopped");
    Ok(())
}

/// Returns when the process is asked to stop: Ctrl-C, and on Unix the SIGTERM
/// a service manager or container runtime sends.
async fn stop_requested() -> Result<(), String> {
    let interrupted = tokio::signal::ctrl_c();
    #[cfg(unix)]
    let interrupted = async {
        let mut terminated =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = interrupted => result,
            _ = terminated.recv() => Ok(()),
        }
    };
    interrupted
        .await
        .map_err(|error| format!("failed to wait for shutdown signal: {error}"))
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

    use egrio_core::{
        NativeCoreDevice, PacketDevice, PacketInterest, PacketQueue, PacketReady, PacketSend,
        ProxyNode, ProxyNodeOptions, ProxyProtocol, ReceivedPacket, RouteRule, RuleKind,
        RuntimeProfile, ShadowsocksNodeOptions,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::sync::oneshot;
    use tokio::time::{timeout, Duration};

    use super::*;

    const SS_CIPHER: &str = "aes-256-gcm";
    const SS_USER: &str = "alice";
    const SS_PASSWORD: &str = "s3cr3t-preshared-key";

    fn client_profile(
        protocol: ProxyProtocol,
        server_addr: SocketAddr,
        options: ProxyNodeOptions,
    ) -> RuntimeProfile {
        let mut profile = RuntimeProfile::new("daemon-server-test-client");
        profile.proxies = vec![ProxyNode::new(
            "node",
            "node",
            protocol,
            Some(server_addr.ip().to_string()),
            Some(server_addr.port()),
            options,
        )];
        profile.global_outbound = Some("node".into());
        profile.rules = vec![RouteRule {
            kind: RuleKind::Match,
            payload: None,
            outbound: "node",
            no_resolve: true,
        }]
        .into();
        profile
    }

    async fn relay_tcp_via_outbound(
        protocol: ProxyProtocol,
        server_addr: SocketAddr,
        options: ProxyNodeOptions,
        target: SocketAddr,
        payload: &[u8],
    ) -> Result<Vec<u8>, String> {
        let device = NativeCoreDevice::compile(&client_profile(protocol, server_addr, options));
        let mut stage = "connecting";
        let result = timeout(Duration::from_secs(10), async {
            let mut stream = device
                .connect_outbound(Some("node"), &target.ip().to_string(), target.port())
                .await?;
            stage = "writing the request";
            stream
                .write_all(payload)
                .await
                .map_err(|error| error.to_string())?;
            stage = "closing the write side";
            stream.shutdown().await.map_err(|error| error.to_string())?;
            // The echo server stays open for more data. A WebSocket client can
            // flush its writes on shutdown while continuing to read replies.
            stage = "reading the echo";
            let mut received = vec![0; payload.len()];
            stream
                .read_exact(&mut received)
                .await
                .map_err(|error| error.to_string())?;
            Ok(received)
        })
        .await;
        device.close();
        result.map_err(|_| format!("TCP echo timed out while {stage}"))?
    }

    #[derive(Debug)]
    struct OnePacketTun {
        packet: Option<Vec<u8>>,
        reply: Option<oneshot::Sender<Vec<u8>>>,
    }

    impl PacketDevice for OnePacketTun {
        fn name(&self) -> &str {
            "daemon-test-tun"
        }

        fn try_recv(&mut self) -> Result<Option<ReceivedPacket>, String> {
            Ok(self.packet.take().map(Into::into))
        }

        fn try_send(&mut self, packet: &[u8]) -> Result<PacketSend, String> {
            if packet.len() >= 28 && packet[0] >> 4 == 4 && packet[9] == 17 {
                let header_len = usize::from(packet[0] & 0x0f) * 4;
                let total_len =
                    usize::from(u16::from_be_bytes([packet[2], packet[3]])).min(packet.len());
                if let Some(udp) = packet.get(header_len..total_len) {
                    if udp.len() >= 8 {
                        if let Some(tx) = self.reply.take() {
                            let _ = tx.send(udp[8..].to_vec());
                        }
                    }
                }
            }
            Ok(PacketSend::Sent)
        }

        fn ready(&mut self, _: PacketInterest) -> PacketReady<'_> {
            if self.packet.is_some() {
                PacketReady::ready(Ok(()))
            } else {
                PacketReady::pending()
            }
        }
    }

    fn build_ipv4_udp(source: SocketAddrV4, target: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let total_len = 20 + udp_len;
        let mut packet = vec![0_u8; total_len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&source.ip().octets());
        packet[16..20].copy_from_slice(&target.ip().octets());
        let ip_checksum = ones_complement_checksum(0, &packet[..20]);
        packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

        let udp = &mut packet[20..];
        udp[0..2].copy_from_slice(&source.port().to_be_bytes());
        udp[2..4].copy_from_slice(&target.port().to_be_bytes());
        udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        udp[8..].copy_from_slice(payload);
        let mut pseudo = [0_u8; 12];
        pseudo[0..4].copy_from_slice(&source.ip().octets());
        pseudo[4..8].copy_from_slice(&target.ip().octets());
        pseudo[9] = 17;
        pseudo[10..12].copy_from_slice(&(udp_len as u16).to_be_bytes());
        let udp_checksum = match ones_complement_checksum(checksum_sum(0, &pseudo), udp) {
            0 => 0xffff,
            value => value,
        };
        udp[6..8].copy_from_slice(&udp_checksum.to_be_bytes());
        packet
    }

    fn checksum_sum(mut acc: u32, bytes: &[u8]) -> u32 {
        let mut chunks = bytes.chunks_exact(2);
        for chunk in &mut chunks {
            acc += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        if let [last] = chunks.remainder() {
            acc += u32::from(*last) << 8;
        }
        acc
    }

    fn ones_complement_checksum(acc: u32, bytes: &[u8]) -> u16 {
        let mut acc = checksum_sum(acc, bytes);
        while acc >> 16 != 0 {
            acc = (acc & 0xffff) + (acc >> 16);
        }
        !(acc as u16)
    }

    async fn relay_udp_via_outbound(
        protocol: ProxyProtocol,
        server_addr: SocketAddr,
        options: ProxyNodeOptions,
        target: SocketAddr,
        payload: &[u8],
    ) -> Result<Vec<u8>, String> {
        let SocketAddr::V4(target_v4) = target else {
            return Err("UDP relay helper expects an IPv4 target".into());
        };
        let device = NativeCoreDevice::compile(&client_profile(protocol, server_addr, options));
        let source = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 40000);
        let (reply_tx, reply_rx) = oneshot::channel();
        let mut tun = OnePacketTun {
            packet: Some(build_ipv4_udp(source, target_v4, payload)),
            reply: Some(reply_tx),
        };
        let pump_device = device.clone();
        let pump = tokio::spawn(async move {
            pump_device
                .run_packet_queue(PacketQueue::ONLY, &mut tun, Default::default())
                .await
        });
        let result = match timeout(Duration::from_secs(10), reply_rx).await {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(_)) => Err("UDP reply sender dropped".into()),
            Err(_) => Err("timed out waiting for UDP relay reply".into()),
        };
        pump.abort();
        let _ = pump.await;
        device.close();
        result
    }

    fn loopback_ephemeral() -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
    }

    fn config_with_inbounds(inbounds: Vec<ServerInbound>) -> ServerConfig {
        ServerConfig {
            inbounds,
            dns_listen_addr: Some(loopback_ephemeral()),
            ipv6_enabled: false,
            profile: default_server_profile(),
            limits: ServerLimitsConfig::default(),
        }
    }

    fn mixed_config_on_loopback() -> ServerConfig {
        config_with_inbounds(vec![ServerInbound::Mixed(MixedInbound {
            tag: None,
            listen_addr: loopback_ephemeral(),
            tls: None,
            users: Vec::new(),
            udp: false,
        })])
    }

    fn shadowsocks_config(cipher: &str, password: &str) -> ServerConfig {
        config_with_inbounds(vec![ServerInbound::Shadowsocks(ShadowsocksInbound {
            tag: Some("ss".into()),
            listen_addr: loopback_ephemeral(),
            cipher: cipher.into(),
            users: vec![ShadowsocksUserCredential {
                name: SS_USER.into(),
                password: password.into(),
            }],
        })])
    }

    fn shadowsocks_config_on_loopback() -> ServerConfig {
        shadowsocks_config(SS_CIPHER, SS_PASSWORD)
    }

    async fn spawn_loopback_echo() -> SocketAddr {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind echo target");
        let addr = listener.local_addr().expect("echo addr");
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buffer = vec![0_u8; 4096];
                    loop {
                        match stream.read(&mut buffer).await {
                            Ok(0) | Err(_) => break,
                            Ok(read) => {
                                if stream.write_all(&buffer[..read]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        addr
    }

    async fn spawn_loopback_udp_echo() -> SocketAddr {
        let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind udp echo");
        let addr = socket.local_addr().expect("udp echo addr");
        tokio::spawn(async move {
            let mut buffer = vec![0_u8; 2048];
            while let Ok((read, peer)) = socket.recv_from(&mut buffer).await {
                if socket.send_to(&buffer[..read], peer).await.is_err() {
                    break;
                }
            }
        });
        addr
    }

    fn listen_addr_of(manager: &CoreSessionManager) -> SocketAddr {
        manager
            .status()
            .listen_addr
            .expect("listen addr")
            .parse()
            .expect("valid listen addr")
    }

    #[cfg(feature = "server")]
    fn bound_addr_for(manager: &CoreSessionManager, tag: &str) -> SocketAddr {
        manager
            .bound_inbounds()
            .into_iter()
            .find(|entry| entry.tag.as_deref() == Some(tag))
            .unwrap_or_else(|| panic!("missing bound inbound '{tag}'"))
            .listen_addr
    }

    #[test]
    fn server_egress_always_refuses_private_destinations() {
        let egress = server_egress(&mixed_config_on_loopback());
        assert!(egress.refuse_private_destinations);
    }

    #[test]
    fn default_profile_routes_to_direct_when_omitted() {
        let config: ServerConfig = serde_json::from_value(serde_json::json!({
            "inbounds": [
                { "type": "mixed", "listen_addr": "127.0.0.1:0" }
            ]
        }))
        .expect("minimal config parses without explicit profile");
        assert_eq!(config.profile.name, "server-direct");
        assert_eq!(config.profile.rules.len(), 1);
        let rule = config.profile.rules.iter().next().expect("match rule");
        assert_eq!(rule.kind, RuleKind::Match);
        assert_eq!(rule.outbound, "DIRECT");
    }

    #[test]
    fn rejects_missing_empty_or_unknown_inbound_configs() {
        for invalid in [
            serde_json::json!({}),
            serde_json::json!({ "inbound": "mixed", "listen_addr": "127.0.0.1:0" }),
            serde_json::json!({ "inbond": [{ "type": "mixed", "listen_addr": "127.0.0.1:0" }] }),
            serde_json::json!({ "inbounds": [{ "listen_addr": "127.0.0.1:0" }] }),
            serde_json::json!({ "inbounds": [{ "type": "unknown", "listen_addr": "127.0.0.1:0" }] }),
            serde_json::json!({
                "inbounds": [{
                    "type": "shadowsocks",
                    "listen_addr": "127.0.0.1:0",
                    "cipher": SS_CIPHER,
                    "users": [{ "name": SS_USER, "password": SS_PASSWORD }],
                    "extra_typo": true
                }]
            }),
        ] {
            assert!(
                serde_json::from_value::<ServerConfig>(invalid.clone()).is_err(),
                "expected config rejection for {invalid}"
            );
        }

        let empty: ServerConfig = serde_json::from_value(serde_json::json!({ "inbounds": [] }))
            .expect("empty list deserializes before validation");
        let err = server_start_config(&empty).expect_err("empty inbound list must fail");
        assert!(err.contains("at least one inbound"), "{err}");
    }

    #[test]
    fn tls_config_loads_cert_and_key_from_disk_and_rejects_ambiguous_sources() {
        let dir = std::env::temp_dir().join(format!("egrio-tls-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let cert_file = dir.join("fullchain.pem");
        let key_file = dir.join("privkey.pem");
        std::fs::write(&cert_file, b"CERT-BYTES").expect("write cert");
        std::fs::write(&key_file, b"KEY-BYTES").expect("write key");

        let from_disk = ServerTlsConfig {
            cert_path: Some(cert_file.to_string_lossy().into_owned()),
            key_path: Some(key_file.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let (cert, key) = from_disk.load().expect("disk TLS loads");
        assert_eq!(cert, b"CERT-BYTES");
        assert_eq!(key, b"KEY-BYTES");

        let both = ServerTlsConfig {
            cert_pem: Some("INLINE".into()),
            cert_path: Some(cert_file.to_string_lossy().into_owned()),
            key_pem: Some("KEY".into()),
            key_path: None,
        };
        assert!(both
            .load()
            .expect_err("both cert sources rejected")
            .contains("cannot set both"));

        let missing = ServerTlsConfig::default();
        assert!(missing
            .load()
            .expect_err("empty TLS rejected")
            .contains("requires either"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn server_refuses_socks5_connect_to_a_loopback_target() {
        let manager = start(mixed_config_on_loopback())
            .await
            .expect("server starts");
        let proxy_addr = listen_addr_of(&manager);

        let reply = socks5_connect_reply(proxy_addr, "127.0.0.1", 9)
            .await
            .expect("socks5 exchange completes");
        assert_ne!(reply, 0x00, "loopback CONNECT must be refused by the floor");

        manager.stop();
    }

    #[tokio::test]
    async fn server_shadowsocks_inbound_authenticates_and_relays_a_connect() {
        let echo_addr = spawn_loopback_echo().await;

        let mut start_config =
            server_start_config(&shadowsocks_config_on_loopback()).expect("start config");
        start_config.egress.refuse_private_destinations = false;
        let manager = CoreSessionManager::default();
        manager
            .start_with_config(start_config)
            .await
            .expect("shadowsocks server starts");
        let server_addr = listen_addr_of(&manager);

        let payload = b"through-the-shadowsocks-server-inbound";
        let echoed = relay_tcp_via_outbound(
            ProxyProtocol::Shadowsocks,
            server_addr,
            ProxyNodeOptions::Shadowsocks(ShadowsocksNodeOptions {
                cipher: SS_CIPHER.into(),
                password: SS_PASSWORD.into(),
                udp: false,
            }),
            echo_addr,
            payload,
        )
        .await
        .expect("shadowsocks CONNECT relays");
        assert_eq!(echoed, payload);
        assert_eq!(manager.inbound_auth_failures(), Some(0));

        manager.stop();
    }

    #[tokio::test]
    async fn server_shadowsocks_inbound_relays_udp() {
        let udp_echo = spawn_loopback_udp_echo().await;

        let mut start_config =
            server_start_config(&shadowsocks_config_on_loopback()).expect("start config");
        start_config.egress.refuse_private_destinations = false;
        let manager = CoreSessionManager::default();
        manager
            .start_with_config(start_config)
            .await
            .expect("shadowsocks server starts");
        let server_addr = listen_addr_of(&manager);

        let payload = b"shadowsocks-server-udp-round-trip";
        let echoed = relay_udp_via_outbound(
            ProxyProtocol::Shadowsocks,
            server_addr,
            ProxyNodeOptions::Shadowsocks(ShadowsocksNodeOptions {
                cipher: SS_CIPHER.into(),
                password: SS_PASSWORD.into(),
                udp: true,
            }),
            udp_echo,
            payload,
        )
        .await
        .expect("shadowsocks UDP relays");
        assert_eq!(echoed, payload);

        manager.stop();
    }

    #[tokio::test]
    async fn server_ss2022_inbound_relays_tcp_and_udp_for_each_method() {
        let tcp_echo = spawn_loopback_echo().await;
        let udp_echo = spawn_loopback_udp_echo().await;
        for (cipher, key) in [
            ("2022-blake3-aes-128-gcm", "AAAAAAAAAAAAAAAAAAAAAA=="),
            (
                "2022-blake3-aes-256-gcm",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            (
                "2022-blake3-chacha20-poly1305",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
        ] {
            let mut start_config =
                server_start_config(&shadowsocks_config(cipher, key)).expect("start config");
            start_config.egress.refuse_private_destinations = false;
            let manager = CoreSessionManager::default();
            manager.start_with_config(start_config).await.unwrap();
            let addr = listen_addr_of(&manager);
            let payload = b"ss2022-through-daemon-server";
            let tcp = relay_tcp_via_outbound(
                ProxyProtocol::Shadowsocks,
                addr,
                ProxyNodeOptions::Shadowsocks(ShadowsocksNodeOptions {
                    cipher: cipher.into(),
                    password: key.into(),
                    udp: false,
                }),
                tcp_echo,
                payload,
            )
            .await
            .unwrap();
            let udp = relay_udp_via_outbound(
                ProxyProtocol::Shadowsocks,
                addr,
                ProxyNodeOptions::Shadowsocks(ShadowsocksNodeOptions {
                    cipher: cipher.into(),
                    password: key.into(),
                    udp: true,
                }),
                udp_echo,
                payload,
            )
            .await
            .unwrap();
            assert_eq!(tcp, payload);
            assert_eq!(udp, payload);
            assert_eq!(manager.inbound_auth_failures(), Some(0));
            manager.stop();
        }
    }

    #[tokio::test]
    async fn server_reports_per_user_traffic() {
        let udp_echo = spawn_loopback_udp_echo().await;

        let mut start_config =
            server_start_config(&shadowsocks_config_on_loopback()).expect("start config");
        start_config.egress.refuse_private_destinations = false;
        let manager = CoreSessionManager::default();
        manager
            .start_with_config(start_config)
            .await
            .expect("shadowsocks server starts");
        let server_addr = listen_addr_of(&manager);

        let payload = b"per-user-accounting-probe";
        relay_udp_via_outbound(
            ProxyProtocol::Shadowsocks,
            server_addr,
            ProxyNodeOptions::Shadowsocks(ShadowsocksNodeOptions {
                cipher: SS_CIPHER.into(),
                password: SS_PASSWORD.into(),
                udp: true,
            }),
            udp_echo,
            payload,
        )
        .await
        .expect("shadowsocks UDP relays");

        let traffic = manager.per_user_traffic();
        let alice = traffic
            .iter()
            .find(|row| row.user == SS_USER)
            .unwrap_or_else(|| panic!("alice has a per-user row: {traffic:?}"));
        assert_eq!(alice.active_udp_flows, 1);
        assert_eq!(alice.total_udp_flows, 1);
        assert!(alice.upload_bytes >= payload.len() as u64);
        assert!(alice.download_bytes >= payload.len() as u64);

        manager.stop();
    }

    #[tokio::test]
    async fn server_shadowsocks_inbound_counts_a_wrong_key_client() {
        let echo_addr = spawn_loopback_echo().await;
        let manager = start(shadowsocks_config_on_loopback())
            .await
            .expect("shadowsocks server starts");
        let server_addr = listen_addr_of(&manager);
        assert_eq!(manager.inbound_auth_failures(), Some(0));

        let _ = relay_tcp_via_outbound(
            ProxyProtocol::Shadowsocks,
            server_addr,
            ProxyNodeOptions::Shadowsocks(ShadowsocksNodeOptions {
                cipher: SS_CIPHER.into(),
                password: "not-the-preshared-key".into(),
                udp: false,
            }),
            echo_addr,
            b"payload-that-never-arrives",
        )
        .await;

        let mut failures = None;
        for _ in 0..250 {
            failures = manager.inbound_auth_failures_for("ss");
            if failures.unwrap_or(0) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(failures, Some(1));
        assert_eq!(manager.inbound_auth_failures(), Some(1));

        manager.stop();
    }

    async fn socks5_connect_reply(proxy: SocketAddr, host: &str, port: u16) -> Result<u8, String> {
        let mut stream = timeout(Duration::from_secs(5), TcpStream::connect(proxy))
            .await
            .map_err(|_| "connect timeout".to_string())?
            .map_err(|error| error.to_string())?;
        stream
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .map_err(|error| error.to_string())?;
        let mut method = [0_u8; 2];
        stream
            .read_exact(&mut method)
            .await
            .map_err(|error| error.to_string())?;
        if method != [0x05, 0x00] {
            return Err(format!("no-auth negotiation failed: {method:?}"));
        }
        let mut request = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
        request.extend_from_slice(host.as_bytes());
        request.extend_from_slice(&port.to_be_bytes());
        stream
            .write_all(&request)
            .await
            .map_err(|error| error.to_string())?;
        let mut reply = [0_u8; 10];
        timeout(Duration::from_secs(5), stream.read_exact(&mut reply))
            .await
            .map_err(|_| "reply timeout".to_string())?
            .map_err(|error| error.to_string())?;
        Ok(reply[1])
    }

    #[cfg(feature = "server")]
    mod server_tls_gates {
        use super::*;
        use egrio_core::{
            GrpcTransportOptions, HttpNodeOptions, Hysteria2NodeOptions, NodeTlsOptions,
            NodeTransportOptions, RealityNodeOptions, Socks5NodeOptions, TrojanNodeOptions,
            VlessNodeOptions, WsTransportOptions,
        };

        const HY2_USER: &str = "alice";
        const HY2_AUTH: &str = "s3cr3t-hysteria2-auth";
        const TROJAN_USER: &str = "alice";
        const TROJAN_PASSWORD: &str = "s3cr3t-trojan-password";
        const TEST_SNI: &str = "localhost";

        fn test_tls() -> NodeTlsOptions {
            NodeTlsOptions {
                server_name: Some(TEST_SNI.into()),
                insecure: true,
                alpn: None,
            }
        }

        fn self_signed_pem() -> (String, String) {
            let key_pair = rcgen::KeyPair::generate().expect("keypair");
            let cert = rcgen::CertificateParams::new(vec![TEST_SNI.into()])
                .expect("params")
                .self_signed(&key_pair)
                .expect("self-signed cert");
            (cert.pem(), key_pair.serialize_pem())
        }

        fn inline_tls(cert_pem: String, key_pem: String) -> ServerTlsConfig {
            ServerTlsConfig {
                cert_pem: Some(cert_pem),
                key_pem: Some(key_pem),
                ..Default::default()
            }
        }

        #[tokio::test]
        async fn server_hysteria2_inbound_authenticates_and_relays_tcp_and_udp_from_cert_paths() {
            let tcp_echo = spawn_loopback_echo().await;
            let udp_echo = spawn_loopback_udp_echo().await;
            let (cert_pem, key_pem) = self_signed_pem();

            let dir = std::env::temp_dir().join(format!("egrio-hy2-cert-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).expect("temp dir");
            let cert_path = dir.join("cert.pem");
            let key_path = dir.join("key.pem");
            std::fs::write(&cert_path, &cert_pem).expect("write cert");
            std::fs::write(&key_path, &key_pem).expect("write key");

            let config = config_with_inbounds(vec![ServerInbound::Hysteria2(Hysteria2Inbound {
                tag: Some("hy2".into()),
                listen_addr: loopback_ephemeral(),
                tls: ServerTlsConfig {
                    cert_path: Some(cert_path.to_string_lossy().into_owned()),
                    key_path: Some(key_path.to_string_lossy().into_owned()),
                    ..Default::default()
                },
                users: vec![Hysteria2UserCredential {
                    name: HY2_USER.into(),
                    auth: HY2_AUTH.into(),
                }],
                obfs: None,
                obfs_password: None,
                up: None,
                down: None,
                ignore_client_bandwidth: false,
            })]);

            let mut start_config = server_start_config(&config).expect("start config");
            let _ = std::fs::remove_dir_all(&dir);
            start_config.egress.refuse_private_destinations = false;
            let manager = CoreSessionManager::default();
            manager
                .start_with_config(start_config)
                .await
                .expect("hysteria2 server starts");
            let server_addr = bound_addr_for(&manager, "hy2");

            let hy2_opts = ProxyNodeOptions::Hysteria2(Hysteria2NodeOptions {
                password: HY2_AUTH.into(),
                tls: test_tls(),
                ..Default::default()
            });
            let tcp_payload = b"through-the-hysteria2-server-inbound";
            let echoed = relay_tcp_via_outbound(
                ProxyProtocol::Hysteria2,
                server_addr,
                hy2_opts.clone(),
                tcp_echo,
                tcp_payload,
            )
            .await
            .expect("hysteria2 TCP relays");
            assert_eq!(echoed, tcp_payload);

            let udp_payload = b"hysteria2-server-udp-round-trip";
            let echoed_udp = relay_udp_via_outbound(
                ProxyProtocol::Hysteria2,
                server_addr,
                hy2_opts,
                udp_echo,
                udp_payload,
            )
            .await
            .expect("hysteria2 UDP relays");
            assert_eq!(echoed_udp, udp_payload);
            assert_eq!(manager.inbound_auth_failures_for("hy2"), Some(0));

            manager.stop();
        }

        #[tokio::test]
        async fn server_trojan_inbound_authenticates_relays_tcp_and_udp_and_counts_failures() {
            let tcp_echo = spawn_loopback_echo().await;
            let udp_echo = spawn_loopback_udp_echo().await;
            let (cert_pem, key_pem) = self_signed_pem();

            let config = config_with_inbounds(vec![ServerInbound::Trojan(TrojanInbound {
                tag: Some("trojan".into()),
                listen_addr: loopback_ephemeral(),
                tls: Some(inline_tls(cert_pem, key_pem)),
                reality: None,
                network: None,
                ws_opts: None,
                grpc_opts: None,
                users: vec![TrojanUserCredential {
                    name: TROJAN_USER.into(),
                    password: TROJAN_PASSWORD.into(),
                }],
            })]);

            let mut start_config = server_start_config(&config).expect("start config");
            start_config.egress.refuse_private_destinations = false;
            let manager = CoreSessionManager::default();
            manager
                .start_with_config(start_config)
                .await
                .expect("trojan server starts");
            let server_addr = bound_addr_for(&manager, "trojan");

            let payload = b"through-the-trojan-server-inbound";
            let echoed = relay_tcp_via_outbound(
                ProxyProtocol::Trojan,
                server_addr,
                ProxyNodeOptions::Trojan(TrojanNodeOptions {
                    password: TROJAN_PASSWORD.into(),
                    tls: test_tls(),
                    ..Default::default()
                }),
                tcp_echo,
                payload,
            )
            .await
            .expect("trojan CONNECT relays");
            assert_eq!(echoed, payload);

            let udp_payload = b"trojan-server-udp-round-trip";
            let echoed_udp = relay_udp_via_outbound(
                ProxyProtocol::Trojan,
                server_addr,
                ProxyNodeOptions::Trojan(TrojanNodeOptions {
                    password: TROJAN_PASSWORD.into(),
                    udp: true,
                    tls: test_tls(),
                    ..Default::default()
                }),
                udp_echo,
                udp_payload,
            )
            .await
            .expect("trojan UDP relays");
            assert_eq!(echoed_udp, udp_payload);
            assert_eq!(manager.inbound_auth_failures_for("trojan"), Some(0));

            let _ = relay_tcp_via_outbound(
                ProxyProtocol::Trojan,
                server_addr,
                ProxyNodeOptions::Trojan(TrojanNodeOptions {
                    password: "wrong-password".into(),
                    tls: test_tls(),
                    ..Default::default()
                }),
                tcp_echo,
                b"never-relayed",
            )
            .await;

            let mut failures = None;
            for _ in 0..250 {
                failures = manager.inbound_auth_failures_for("trojan");
                if failures.unwrap_or(0) >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(failures, Some(1));

            manager.stop();
        }

        #[tokio::test]
        async fn multi_inbound_server_serves_multiple_protocols_and_shares_accounting() {
            let tcp_echo = spawn_loopback_echo().await;
            let udp_echo = spawn_loopback_udp_echo().await;
            let (cert_pem, key_pem) = self_signed_pem();

            let config = config_with_inbounds(vec![
                ServerInbound::Shadowsocks(ShadowsocksInbound {
                    tag: Some("ss-main".into()),
                    listen_addr: loopback_ephemeral(),
                    cipher: SS_CIPHER.into(),
                    users: vec![ShadowsocksUserCredential {
                        name: "alice".into(),
                        password: SS_PASSWORD.into(),
                    }],
                }),
                ServerInbound::Shadowsocks(ShadowsocksInbound {
                    tag: Some("ss-2022".into()),
                    listen_addr: loopback_ephemeral(),
                    cipher: "2022-blake3-aes-128-gcm".into(),
                    users: vec![ShadowsocksUserCredential {
                        name: "alice".into(),
                        password: "AAAAAAAAAAAAAAAAAAAAAA==".into(),
                    }],
                }),
                ServerInbound::Trojan(TrojanInbound {
                    tag: Some("trojan-main".into()),
                    listen_addr: loopback_ephemeral(),
                    tls: Some(inline_tls(cert_pem.clone(), key_pem.clone())),
                    reality: None,
                    network: None,
                    ws_opts: None,
                    grpc_opts: None,
                    users: vec![TrojanUserCredential {
                        name: "bob".into(),
                        password: TROJAN_PASSWORD.into(),
                    }],
                }),
                ServerInbound::Hysteria2(Hysteria2Inbound {
                    tag: Some("hy2-main".into()),
                    listen_addr: loopback_ephemeral(),
                    tls: inline_tls(cert_pem, key_pem),
                    users: vec![Hysteria2UserCredential {
                        name: "alice".into(),
                        auth: HY2_AUTH.into(),
                    }],
                    obfs: None,
                    obfs_password: None,
                    up: None,
                    down: None,
                    ignore_client_bandwidth: false,
                }),
                ServerInbound::Mixed(MixedInbound {
                    tag: Some("mixed-local".into()),
                    listen_addr: loopback_ephemeral(),
                    tls: None,
                    users: Vec::new(),
                    udp: false,
                }),
            ]);

            let mut start_config = server_start_config(&config).expect("start config");
            start_config.egress.refuse_private_destinations = false;
            let manager = CoreSessionManager::default();
            manager
                .start_with_config(start_config)
                .await
                .expect("multi-inbound server starts");

            assert_eq!(manager.bound_inbounds().len(), 5);
            let ss_addr = bound_addr_for(&manager, "ss-main");
            let ss2022_addr = bound_addr_for(&manager, "ss-2022");
            let trojan_addr = bound_addr_for(&manager, "trojan-main");
            let hy2_addr = bound_addr_for(&manager, "hy2-main");
            let mixed_addr = bound_addr_for(&manager, "mixed-local");

            let ss_echo = relay_udp_via_outbound(
                ProxyProtocol::Shadowsocks,
                ss_addr,
                ProxyNodeOptions::Shadowsocks(ShadowsocksNodeOptions {
                    cipher: SS_CIPHER.into(),
                    password: SS_PASSWORD.into(),
                    udp: true,
                }),
                udp_echo,
                b"ss-multi",
            )
            .await
            .expect("ss udp");
            assert_eq!(ss_echo, b"ss-multi");

            let ss2022_echo = relay_udp_via_outbound(
                ProxyProtocol::Shadowsocks,
                ss2022_addr,
                ProxyNodeOptions::Shadowsocks(ShadowsocksNodeOptions {
                    cipher: "2022-blake3-aes-128-gcm".into(),
                    password: "AAAAAAAAAAAAAAAAAAAAAA==".into(),
                    udp: true,
                }),
                udp_echo,
                b"ss2022-multi",
            )
            .await
            .expect("ss2022 udp");
            assert_eq!(ss2022_echo, b"ss2022-multi");

            let trojan_echo = relay_tcp_via_outbound(
                ProxyProtocol::Trojan,
                trojan_addr,
                ProxyNodeOptions::Trojan(TrojanNodeOptions {
                    password: TROJAN_PASSWORD.into(),
                    tls: test_tls(),
                    ..Default::default()
                }),
                tcp_echo,
                b"trojan-multi",
            )
            .await
            .expect("trojan tcp");
            assert_eq!(trojan_echo, b"trojan-multi");

            let hy2_echo = relay_udp_via_outbound(
                ProxyProtocol::Hysteria2,
                hy2_addr,
                ProxyNodeOptions::Hysteria2(Hysteria2NodeOptions {
                    password: HY2_AUTH.into(),
                    tls: test_tls(),
                    ..Default::default()
                }),
                udp_echo,
                b"hy2-multi",
            )
            .await
            .expect("hy2 udp");
            assert_eq!(hy2_echo, b"hy2-multi");

            let mixed_status =
                socks5_connect_reply(mixed_addr, &tcp_echo.ip().to_string(), tcp_echo.port())
                    .await
                    .expect("mixed socks5");
            assert_eq!(mixed_status, 0x00);
            assert_eq!(manager.inbound_auth_failures_for("mixed-local"), None);

            let traffic = manager.per_user_traffic();
            let alice = traffic
                .iter()
                .find(|row| row.user == "alice")
                .expect("alice traffic folded across ss + ss2022 + hy2");
            assert_eq!(alice.active_udp_flows, 2);
            assert_eq!(alice.total_udp_flows, 3);
            assert!(
                alice.upload_bytes
                    >= (b"ss-multi".len() + b"ss2022-multi".len() + b"hy2-multi".len()) as u64
            );
            let bob = traffic
                .iter()
                .find(|row| row.user == "bob")
                .expect("bob cumulative TCP traffic survives after connection close");
            assert_eq!(bob.active_tcp_connections, 0);
            assert_eq!(bob.total_tcp_connections, 1);
            assert!(bob.upload_bytes >= b"trojan-multi".len() as u64);
            assert!(bob.download_bytes >= b"trojan-multi".len() as u64);

            manager.stop();
        }

        #[tokio::test]
        async fn server_http_and_socks5_and_mixed_inbounds_support_auth_tls_and_udp_associate() {
            let tcp_echo = spawn_loopback_echo().await;
            let udp_echo = spawn_loopback_udp_echo().await;
            let (cert_pem, key_pem) = self_signed_pem();

            let config = config_with_inbounds(vec![
                ServerInbound::Http(HttpInbound {
                    tag: Some("https-proxy".into()),
                    listen_addr: loopback_ephemeral(),
                    tls: Some(inline_tls(cert_pem.clone(), key_pem.clone())),
                    users: vec![ProxyUserCredential {
                        name: "alice".into(),
                        password: "http-password".into(),
                    }],
                }),
                ServerInbound::Socks5(Socks5Inbound {
                    tag: Some("socks5-tls".into()),
                    listen_addr: loopback_ephemeral(),
                    tls: Some(inline_tls(cert_pem.clone(), key_pem.clone())),
                    users: vec![ProxyUserCredential {
                        name: "bob".into(),
                        password: "socks5-password".into(),
                    }],
                    udp: true,
                }),
                ServerInbound::Mixed(MixedInbound {
                    tag: Some("mixed-tls".into()),
                    listen_addr: loopback_ephemeral(),
                    tls: Some(inline_tls(cert_pem, key_pem)),
                    users: vec![ProxyUserCredential {
                        name: "carol".into(),
                        password: "mixed-password".into(),
                    }],
                    udp: true,
                }),
            ]);

            let mut start_config = server_start_config(&config).expect("start config");
            start_config.egress.refuse_private_destinations = false;
            let manager = CoreSessionManager::default();
            manager
                .start_with_config(start_config)
                .await
                .expect("proxy inbounds start");

            let https_addr = bound_addr_for(&manager, "https-proxy");
            let socks5_addr = bound_addr_for(&manager, "socks5-tls");
            let mixed_addr = bound_addr_for(&manager, "mixed-tls");

            // 1. HTTPS inbound: valid Basic auth relays TCP; wrong password fails with 407 and counts.
            let https_echo = relay_tcp_via_outbound(
                ProxyProtocol::Http,
                https_addr,
                ProxyNodeOptions::Http(HttpNodeOptions {
                    username: Some("alice".into()),
                    password: Some("http-password".into()),
                    tls: Some(test_tls()),
                }),
                tcp_echo,
                b"https-basic-auth-ok",
            )
            .await
            .expect("HTTPS CONNECT with Basic auth");
            assert_eq!(https_echo, b"https-basic-auth-ok");
            assert_eq!(manager.inbound_auth_failures_for("https-proxy"), Some(0));

            let bad_https = relay_tcp_via_outbound(
                ProxyProtocol::Http,
                https_addr,
                ProxyNodeOptions::Http(HttpNodeOptions {
                    username: Some("alice".into()),
                    password: Some("wrong".into()),
                    tls: Some(test_tls()),
                }),
                tcp_echo,
                b"never-relayed",
            )
            .await
            .expect_err("wrong Basic password must fail");
            assert!(bad_https.contains("407"), "{bad_https}");
            assert_eq!(manager.inbound_auth_failures_for("https-proxy"), Some(1));

            // 2. SOCKS5-over-TLS inbound: RFC 1929 auth relays both TCP CONNECT and UDP ASSOCIATE.
            let socks5_tcp = relay_tcp_via_outbound(
                ProxyProtocol::Socks5,
                socks5_addr,
                ProxyNodeOptions::Socks5(Socks5NodeOptions {
                    username: Some("bob".into()),
                    password: Some("socks5-password".into()),
                    tls: Some(test_tls()),
                    udp: false,
                }),
                tcp_echo,
                b"socks5-tls-tcp-ok",
            )
            .await
            .expect("SOCKS5 over TLS CONNECT");
            assert_eq!(socks5_tcp, b"socks5-tls-tcp-ok");

            let socks5_udp = relay_udp_via_outbound(
                ProxyProtocol::Socks5,
                socks5_addr,
                ProxyNodeOptions::Socks5(Socks5NodeOptions {
                    username: Some("bob".into()),
                    password: Some("socks5-password".into()),
                    tls: Some(test_tls()),
                    udp: true,
                }),
                udp_echo,
                b"socks5-tls-udp-associate-ok",
            )
            .await
            .expect("SOCKS5 over TLS UDP ASSOCIATE");
            assert_eq!(socks5_udp, b"socks5-tls-udp-associate-ok");
            assert_eq!(manager.inbound_auth_failures_for("socks5-tls"), Some(0));

            let _ = relay_tcp_via_outbound(
                ProxyProtocol::Socks5,
                socks5_addr,
                ProxyNodeOptions::Socks5(Socks5NodeOptions {
                    username: Some("bob".into()),
                    password: Some("wrong".into()),
                    tls: Some(test_tls()),
                    udp: false,
                }),
                tcp_echo,
                b"never",
            )
            .await
            .expect_err("wrong SOCKS5 password must fail");
            assert_eq!(manager.inbound_auth_failures_for("socks5-tls"), Some(1));

            // 3. Mixed-over-TLS inbound: serves both HTTPS CONNECT and SOCKS5 UDP ASSOCIATE on one port!
            let mixed_http = relay_tcp_via_outbound(
                ProxyProtocol::Http,
                mixed_addr,
                ProxyNodeOptions::Http(HttpNodeOptions {
                    username: Some("carol".into()),
                    password: Some("mixed-password".into()),
                    tls: Some(test_tls()),
                }),
                tcp_echo,
                b"mixed-tls-http-ok",
            )
            .await
            .expect("Mixed over TLS HTTP CONNECT");
            assert_eq!(mixed_http, b"mixed-tls-http-ok");

            let mixed_udp = relay_udp_via_outbound(
                ProxyProtocol::Socks5,
                mixed_addr,
                ProxyNodeOptions::Socks5(Socks5NodeOptions {
                    username: Some("carol".into()),
                    password: Some("mixed-password".into()),
                    tls: Some(test_tls()),
                    udp: true,
                }),
                udp_echo,
                b"mixed-tls-socks5-udp-ok",
            )
            .await
            .expect("Mixed over TLS SOCKS5 UDP ASSOCIATE");
            assert_eq!(mixed_udp, b"mixed-tls-socks5-udp-ok");
            assert_eq!(manager.inbound_auth_failures_for("mixed-tls"), Some(0));

            manager.stop();
        }

        #[tokio::test]
        async fn server_vless_reality_vision_relays_tcp_and_xudp_and_camouflages_probes() {
            let tcp_echo = spawn_loopback_echo().await;
            let udp_echo = spawn_loopback_udp_echo().await;

            // Spawn a local camouflage decoy origin server.
            let decoy_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind decoy");
            let decoy_addr = decoy_listener.local_addr().expect("decoy addr");
            tokio::spawn(async move {
                while let Ok((mut s, _)) = decoy_listener.accept().await {
                    let mut req = [0_u8; 64];
                    let _ = s.read(&mut req).await;
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\nreality-decoy").await;
                    let _ = s.shutdown().await;
                }
            });

            let (priv_b64, pub_b64) = RealityServerConfig::generate_keypair();
            let vless_uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";

            let config = config_with_inbounds(vec![ServerInbound::Vless(VlessInbound {
                tag: Some("vless-reality".into()),
                listen_addr: loopback_ephemeral(),
                tls: None,
                reality: Some(ServerRealityConfig {
                    dest: decoy_addr.to_string(),
                    server_names: vec!["www.example.com".into()],
                    private_key: priv_b64,
                    short_ids: vec!["01ab".into()],
                    max_time_diff_secs: Some(60),
                }),
                network: None,
                ws_opts: None,
                grpc_opts: None,
                users: vec![VlessUserCredential {
                    name: "alice".into(),
                    uuid: vless_uuid.into(),
                    flow: Some("xtls-rprx-vision".into()),
                }],
            })]);

            let mut start_config = server_start_config(&config).expect("start config");
            start_config.egress.refuse_private_destinations = false;
            let manager = CoreSessionManager::default();
            manager
                .start_with_config(start_config)
                .await
                .expect("vless reality server starts");
            let addr = bound_addr_for(&manager, "vless-reality");

            let client_opts = ProxyNodeOptions::Vless(VlessNodeOptions {
                uuid: vless_uuid.into(),
                tls: true,
                udp: true,
                flow: Some("xtls-rprx-vision".into()),
                tls_opts: NodeTlsOptions {
                    server_name: Some("www.example.com".into()),
                    insecure: false,
                    alpn: None,
                },
                reality: Some(RealityNodeOptions {
                    public_key: pub_b64,
                    short_id: Some("01ab".into()),
                    spider_x: None,
                }),
                ..Default::default()
            });

            let tcp_echoed = relay_tcp_via_outbound(
                ProxyProtocol::Vless,
                addr,
                client_opts.clone(),
                tcp_echo,
                b"vless-reality-vision-tcp",
            )
            .await
            .expect("VLESS REALITY Vision TCP");
            assert_eq!(tcp_echoed, b"vless-reality-vision-tcp");

            let udp_echoed = relay_udp_via_outbound(
                ProxyProtocol::Vless,
                addr,
                client_opts,
                udp_echo,
                b"vless-reality-vision-xudp",
            )
            .await
            .expect("VLESS REALITY Vision XUDP");
            assert_eq!(udp_echoed, b"vless-reality-vision-xudp");
            assert_eq!(manager.inbound_auth_failures_for("vless-reality"), Some(0));

            // Plain HTTP probe transparently falls back to decoy_addr and increments auth_failures!
            let mut probe = TcpStream::connect(addr).await.expect("connect probe");
            probe
                .write_all(b"GET / HTTP/1.1\r\n\r\n")
                .await
                .expect("probe write");
            let mut decoy_reply = Vec::new();
            probe
                .read_to_end(&mut decoy_reply)
                .await
                .expect("probe read");
            assert!(decoy_reply.ends_with(b"reality-decoy"));
            assert_eq!(manager.inbound_auth_failures_for("vless-reality"), Some(1));

            manager.stop();
        }

        #[tokio::test]
        async fn server_vless_and_trojan_over_ws_and_grpc_carriers_relay_tcp_and_udp() {
            let tcp_echo = spawn_loopback_echo().await;
            let udp_echo = spawn_loopback_udp_echo().await;
            let (cert_pem, key_pem) = self_signed_pem();
            let (priv_b64, pub_b64) = RealityServerConfig::generate_keypair();
            let vless_uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";

            let reality_cfg = ServerRealityConfig {
                dest: tcp_echo.to_string(),
                server_names: vec![TEST_SNI.into()],
                private_key: priv_b64,
                short_ids: vec!["cafe".into()],
                max_time_diff_secs: Some(60),
            };

            let config = config_with_inbounds(vec![
                ServerInbound::Vless(VlessInbound {
                    tag: Some("vless-ws-tls".into()),
                    listen_addr: loopback_ephemeral(),
                    tls: Some(inline_tls(cert_pem.clone(), key_pem.clone())),
                    reality: None,
                    network: Some("ws".into()),
                    ws_opts: Some(ServerWsConfig {
                        path: Some("/vless-ws".into()),
                        early_data_header_name: Some("Sec-WebSocket-Protocol".into()),
                    }),
                    grpc_opts: None,
                    users: vec![VlessUserCredential {
                        name: "alice".into(),
                        uuid: vless_uuid.into(),
                        flow: None,
                    }],
                }),
                ServerInbound::Vless(VlessInbound {
                    tag: Some("vless-grpc-reality".into()),
                    listen_addr: loopback_ephemeral(),
                    tls: None,
                    reality: Some(reality_cfg.clone()),
                    network: Some("grpc".into()),
                    ws_opts: None,
                    grpc_opts: Some(ServerGrpcConfig {
                        service_name: Some("vless-gun".into()),
                    }),
                    users: vec![VlessUserCredential {
                        name: "alice".into(),
                        uuid: vless_uuid.into(),
                        flow: None,
                    }],
                }),
                ServerInbound::Trojan(TrojanInbound {
                    tag: Some("trojan-ws-reality".into()),
                    listen_addr: loopback_ephemeral(),
                    tls: None,
                    reality: Some(reality_cfg),
                    network: Some("ws".into()),
                    ws_opts: Some(ServerWsConfig {
                        path: Some("/trojan-ws".into()),
                        early_data_header_name: Some("Sec-WebSocket-Protocol".into()),
                    }),
                    grpc_opts: None,
                    users: vec![TrojanUserCredential {
                        name: "bob".into(),
                        password: TROJAN_PASSWORD.into(),
                    }],
                }),
                ServerInbound::Trojan(TrojanInbound {
                    tag: Some("trojan-grpc-tls".into()),
                    listen_addr: loopback_ephemeral(),
                    tls: Some(inline_tls(cert_pem, key_pem)),
                    reality: None,
                    network: Some("grpc".into()),
                    ws_opts: None,
                    grpc_opts: Some(ServerGrpcConfig {
                        service_name: Some("trojan-gun".into()),
                    }),
                    users: vec![TrojanUserCredential {
                        name: "bob".into(),
                        password: TROJAN_PASSWORD.into(),
                    }],
                }),
            ]);

            let mut start_config = server_start_config(&config).expect("start config");
            start_config.egress.refuse_private_destinations = false;
            let manager = CoreSessionManager::default();
            manager
                .start_with_config(start_config)
                .await
                .expect("ws + grpc inbounds start");

            // 1. VLESS + WS (?ed=2048) + TLS
            let vless_ws_addr = bound_addr_for(&manager, "vless-ws-tls");
            let vless_ws_opts = ProxyNodeOptions::Vless(VlessNodeOptions {
                uuid: vless_uuid.into(),
                tls: true,
                udp: true,
                tls_opts: test_tls(),
                transport: NodeTransportOptions::Ws(WsTransportOptions {
                    path: Some("/vless-ws?ed=2048".into()),
                    ..Default::default()
                }),
                ..Default::default()
            });
            assert_eq!(
                relay_tcp_via_outbound(
                    ProxyProtocol::Vless,
                    vless_ws_addr,
                    vless_ws_opts.clone(),
                    tcp_echo,
                    b"vless-ws-ed-tcp",
                )
                .await
                .expect("VLESS WS TCP"),
                b"vless-ws-ed-tcp"
            );
            assert_eq!(
                relay_udp_via_outbound(
                    ProxyProtocol::Vless,
                    vless_ws_addr,
                    vless_ws_opts,
                    udp_echo,
                    b"vless-ws-xudp",
                )
                .await
                .expect("VLESS WS XUDP"),
                b"vless-ws-xudp"
            );

            // 2. VLESS + gRPC + REALITY
            let vless_grpc_addr = bound_addr_for(&manager, "vless-grpc-reality");
            let vless_grpc_opts = ProxyNodeOptions::Vless(VlessNodeOptions {
                uuid: vless_uuid.into(),
                tls: true,
                udp: true,
                tls_opts: NodeTlsOptions {
                    server_name: Some(TEST_SNI.into()),
                    insecure: false,
                    alpn: None,
                },
                transport: NodeTransportOptions::Grpc(GrpcTransportOptions {
                    service_name: Some("vless-gun".into()),
                }),
                reality: Some(RealityNodeOptions {
                    public_key: pub_b64.clone(),
                    short_id: Some("cafe".into()),
                    spider_x: None,
                }),
                ..Default::default()
            });
            assert_eq!(
                relay_tcp_via_outbound(
                    ProxyProtocol::Vless,
                    vless_grpc_addr,
                    vless_grpc_opts.clone(),
                    tcp_echo,
                    b"vless-grpc-reality-tcp",
                )
                .await
                .expect("VLESS gRPC REALITY TCP"),
                b"vless-grpc-reality-tcp"
            );
            assert_eq!(
                relay_udp_via_outbound(
                    ProxyProtocol::Vless,
                    vless_grpc_addr,
                    vless_grpc_opts,
                    udp_echo,
                    b"vless-grpc-reality-xudp",
                )
                .await
                .expect("VLESS gRPC REALITY XUDP"),
                b"vless-grpc-reality-xudp"
            );

            // 3. Trojan + WS (?ed=2048) + REALITY
            let trojan_ws_addr = bound_addr_for(&manager, "trojan-ws-reality");
            let trojan_ws_opts = ProxyNodeOptions::Trojan(TrojanNodeOptions {
                password: TROJAN_PASSWORD.into(),
                udp: true,
                tls: NodeTlsOptions {
                    server_name: Some(TEST_SNI.into()),
                    insecure: false,
                    alpn: None,
                },
                transport: NodeTransportOptions::Ws(WsTransportOptions {
                    path: Some("/trojan-ws?ed=2048".into()),
                    ..Default::default()
                }),
                reality: Some(RealityNodeOptions {
                    public_key: pub_b64,
                    short_id: Some("cafe".into()),
                    spider_x: None,
                }),
            });
            assert_eq!(
                relay_tcp_via_outbound(
                    ProxyProtocol::Trojan,
                    trojan_ws_addr,
                    trojan_ws_opts.clone(),
                    tcp_echo,
                    b"trojan-ws-reality-tcp",
                )
                .await
                .expect("Trojan WS REALITY TCP"),
                b"trojan-ws-reality-tcp"
            );
            assert_eq!(
                relay_udp_via_outbound(
                    ProxyProtocol::Trojan,
                    trojan_ws_addr,
                    trojan_ws_opts,
                    udp_echo,
                    b"trojan-ws-reality-udp",
                )
                .await
                .expect("Trojan WS REALITY UDP"),
                b"trojan-ws-reality-udp"
            );

            // 4. Trojan + gRPC + TLS
            let trojan_grpc_addr = bound_addr_for(&manager, "trojan-grpc-tls");
            let trojan_grpc_opts = ProxyNodeOptions::Trojan(TrojanNodeOptions {
                password: TROJAN_PASSWORD.into(),
                udp: true,
                tls: test_tls(),
                transport: NodeTransportOptions::Grpc(GrpcTransportOptions {
                    service_name: Some("trojan-gun".into()),
                }),
                reality: None,
            });
            assert_eq!(
                relay_tcp_via_outbound(
                    ProxyProtocol::Trojan,
                    trojan_grpc_addr,
                    trojan_grpc_opts.clone(),
                    tcp_echo,
                    b"trojan-grpc-tls-tcp",
                )
                .await
                .expect("Trojan gRPC TLS TCP"),
                b"trojan-grpc-tls-tcp"
            );
            assert_eq!(
                relay_udp_via_outbound(
                    ProxyProtocol::Trojan,
                    trojan_grpc_addr,
                    trojan_grpc_opts,
                    udp_echo,
                    b"trojan-grpc-tls-udp",
                )
                .await
                .expect("Trojan gRPC TLS UDP"),
                b"trojan-grpc-tls-udp"
            );

            manager.stop();
        }

        #[tokio::test]
        async fn server_hysteria2_salamander_obfs_and_bandwidth_negotiation_and_pacing() {
            let tcp_echo = spawn_loopback_echo().await;
            let udp_echo = spawn_loopback_udp_echo().await;
            let (cert_pem, key_pem) = self_signed_pem();

            let config = config_with_inbounds(vec![
                ServerInbound::Hysteria2(Hysteria2Inbound {
                    tag: Some("hy2-salamander".into()),
                    listen_addr: loopback_ephemeral(),
                    tls: inline_tls(cert_pem.clone(), key_pem.clone()),
                    users: vec![Hysteria2UserCredential {
                        name: HY2_USER.into(),
                        auth: HY2_AUTH.into(),
                    }],
                    obfs: Some("salamander".into()),
                    obfs_password: Some("salamander-psk-2026".into()),
                    up: Some("16 Mbps".into()), // 2_000_000 B/s server upload cap
                    down: Some("24 Mbps".into()), // 3_000_000 B/s server download limit
                    ignore_client_bandwidth: false,
                }),
                ServerInbound::Hysteria2(Hysteria2Inbound {
                    tag: Some("hy2-auto".into()),
                    listen_addr: loopback_ephemeral(),
                    tls: inline_tls(cert_pem, key_pem),
                    users: vec![Hysteria2UserCredential {
                        name: HY2_USER.into(),
                        auth: HY2_AUTH.into(),
                    }],
                    obfs: None,
                    obfs_password: None,
                    up: None,
                    down: None,
                    ignore_client_bandwidth: true,
                }),
            ]);

            let mut start_config = server_start_config(&config).expect("start config");
            start_config.egress.refuse_private_destinations = false;
            let manager = CoreSessionManager::default();
            manager
                .start_with_config(start_config)
                .await
                .expect("hysteria2 salamander + auto server starts");

            let salamander_addr = bound_addr_for(&manager, "hy2-salamander");
            let auto_addr = bound_addr_for(&manager, "hy2-auto");

            // 1. Matching Salamander PSK relays both TCP and UDP cleanly.
            let ok_opts = ProxyNodeOptions::Hysteria2(Hysteria2NodeOptions {
                password: HY2_AUTH.into(),
                tls: test_tls(),
                up: Some("40 Mbps".into()),
                down: Some("8 Mbps".into()), // 1_000_000 B/s negotiated server send rate
                fast_open: true,
                obfs: Some("salamander".into()),
                obfs_password: Some("salamander-psk-2026".into()),
            });
            assert_eq!(
                relay_tcp_via_outbound(
                    ProxyProtocol::Hysteria2,
                    salamander_addr,
                    ok_opts.clone(),
                    tcp_echo,
                    b"hy2-salamander-tcp",
                )
                .await
                .expect("Hysteria2 Salamander TCP"),
                b"hy2-salamander-tcp"
            );
            assert_eq!(
                relay_udp_via_outbound(
                    ProxyProtocol::Hysteria2,
                    salamander_addr,
                    ok_opts.clone(),
                    udp_echo,
                    b"hy2-salamander-udp",
                )
                .await
                .expect("Hysteria2 Salamander UDP"),
                b"hy2-salamander-udp"
            );

            // 2. Server downlink pacing at negotiated min(server_up=2 MB/s, client_down=1 MB/s) = 1 MB/s:
            //    500 KB echoed back must take >= 350 ms on loopback.
            let bulk = vec![0x5a_u8; 500_000];
            let started = std::time::Instant::now();
            let echoed_bulk = relay_tcp_via_outbound(
                ProxyProtocol::Hysteria2,
                salamander_addr,
                ok_opts,
                tcp_echo,
                &bulk,
            )
            .await
            .expect("paced Hysteria2 Salamander bulk TCP");
            let elapsed = started.elapsed();
            assert_eq!(echoed_bulk.len(), bulk.len());
            assert!(
                elapsed >= Duration::from_millis(350),
                "expected 500 KB at 1 MB/s to be paced (>= 350ms), got {elapsed:?}"
            );

            // 3. Wrong Salamander PSK fails to handshake QUIC!
            let wrong_psk = ProxyNodeOptions::Hysteria2(Hysteria2NodeOptions {
                password: HY2_AUTH.into(),
                tls: test_tls(),
                obfs: Some("salamander".into()),
                obfs_password: Some("wrong-salamander-psk".into()),
                ..Default::default()
            });
            let bad_res = timeout(
                Duration::from_millis(1200),
                relay_tcp_via_outbound(
                    ProxyProtocol::Hysteria2,
                    salamander_addr,
                    wrong_psk,
                    tcp_echo,
                    b"never",
                ),
            )
            .await;
            assert!(
                bad_res.is_err() || bad_res.unwrap().is_err(),
                "mismatched Salamander PSK must not connect"
            );

            // 4. `ignore_client_bandwidth: true` answers `Hysteria-CC-RX: auto` and relays cleanly.
            assert_eq!(
                relay_tcp_via_outbound(
                    ProxyProtocol::Hysteria2,
                    auto_addr,
                    ProxyNodeOptions::Hysteria2(Hysteria2NodeOptions {
                        password: HY2_AUTH.into(),
                        tls: test_tls(),
                        up: Some("100 Mbps".into()),
                        down: Some("100 Mbps".into()),
                        ..Default::default()
                    }),
                    tcp_echo,
                    b"hy2-auto-cc-ok",
                )
                .await
                .expect("Hysteria2 auto CC TCP"),
                b"hy2-auto-cc-ok"
            );

            manager.stop();
        }

        #[tokio::test]
        async fn zero_downtime_live_reload_rotates_certs_and_users_while_keeping_live_relays_open()
        {
            let tcp_echo = spawn_loopback_echo().await;
            let udp_echo = spawn_loopback_udp_echo().await;
            let (cert1, key1) = self_signed_pem();
            let (cert2, key2) = self_signed_pem();
            let vless_uuid_1 = "b831381d-6324-4d53-ad4f-8cda48b30811";
            let vless_uuid_2 = "550e8400-e29b-41d4-a716-446655440000";
            let vless_uuid_3 = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";

            let initial = config_with_inbounds(vec![
                ServerInbound::Shadowsocks(ShadowsocksInbound {
                    tag: Some("ss".into()),
                    listen_addr: loopback_ephemeral(),
                    cipher: SS_CIPHER.into(),
                    users: vec![ShadowsocksUserCredential {
                        name: "alice".into(),
                        password: "ss-password-1".into(),
                    }],
                }),
                ServerInbound::Trojan(TrojanInbound {
                    tag: Some("trojan".into()),
                    listen_addr: loopback_ephemeral(),
                    tls: Some(inline_tls(cert1.clone(), key1.clone())),
                    reality: None,
                    network: None,
                    ws_opts: None,
                    grpc_opts: None,
                    users: vec![
                        TrojanUserCredential {
                            name: "keep".into(),
                            password: "trojan-keep-password".into(),
                        },
                        TrojanUserCredential {
                            name: "alice".into(),
                            password: "trojan-password-1".into(),
                        },
                    ],
                }),
                // Start TLS VLESS WITHOUT Vision (`flow: None`) so reload also exercises
                // live `Tls -> SpliceableTls` switching without requiring a server restart!
                ServerInbound::Vless(VlessInbound {
                    tag: Some("vless".into()),
                    listen_addr: loopback_ephemeral(),
                    tls: Some(inline_tls(cert1.clone(), key1.clone())),
                    reality: None,
                    network: None,
                    ws_opts: None,
                    grpc_opts: None,
                    users: vec![VlessUserCredential {
                        name: "alice".into(),
                        uuid: vless_uuid_1.into(),
                        flow: None,
                    }],
                }),
                ServerInbound::Hysteria2(Hysteria2Inbound {
                    tag: Some("hy2".into()),
                    listen_addr: loopback_ephemeral(),
                    tls: inline_tls(cert1, key1),
                    users: vec![Hysteria2UserCredential {
                        name: "alice".into(),
                        auth: "hy2-auth-1".into(),
                    }],
                    obfs: None,
                    obfs_password: None,
                    up: None,
                    down: None,
                    ignore_client_bandwidth: false,
                }),
            ]);

            let mut start_cfg = server_start_config(&initial).expect("start config");
            start_cfg.egress.refuse_private_destinations = false;
            let manager = CoreSessionManager::default();
            manager.start_with_config(start_cfg).await.expect("start");

            let ss_addr = bound_addr_for(&manager, "ss");
            let trojan_addr = bound_addr_for(&manager, "trojan");
            let vless_addr = bound_addr_for(&manager, "vless");
            let hy2_addr = bound_addr_for(&manager, "hy2");

            // Open TWO long-lived Trojan TCP streams BEFORE reload:
            // - `keep_stream` (`keep`, whose credential remains valid across reload)
            // - `revoked_stream` (`alice`, whose credential will be removed on reload)
            let keep_client = NativeCoreDevice::compile(&client_profile(
                ProxyProtocol::Trojan,
                trojan_addr,
                ProxyNodeOptions::Trojan(TrojanNodeOptions {
                    password: "trojan-keep-password".into(),
                    tls: test_tls(),
                    ..Default::default()
                }),
            ));
            let mut keep_stream = keep_client
                .connect_outbound(Some("node"), &tcp_echo.ip().to_string(), tcp_echo.port())
                .await
                .expect("open pre-reload keep stream");
            let mut buf = [0_u8; 13];
            keep_stream.write_all(b"before-reload").await.unwrap();
            keep_stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"before-reload");

            let revoked_client = NativeCoreDevice::compile(&client_profile(
                ProxyProtocol::Trojan,
                trojan_addr,
                ProxyNodeOptions::Trojan(TrojanNodeOptions {
                    password: "trojan-password-1".into(),
                    tls: test_tls(),
                    ..Default::default()
                }),
            ));
            let mut revoked_stream = revoked_client
                .connect_outbound(Some("node"), &tcp_echo.ip().to_string(), tcp_echo.port())
                .await
                .expect("open pre-reload alice stream");
            revoked_stream.write_all(b"before-reload").await.unwrap();
            revoked_stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"before-reload");

            // Invalid reload (changing port) must fail atomically without touching active state.
            let mut bad_cfg = initial.clone();
            if let ServerInbound::Shadowsocks(ss) = &mut bad_cfg.inbounds[0] {
                ss.listen_addr =
                    SocketAddr::from((Ipv4Addr::LOCALHOST, ss_addr.port().wrapping_add(1)));
            }
            let started_with = initial.limits.resolve().unwrap();
            assert!(reload(&manager, &bad_cfg, started_with).is_err());

            // Valid reload: rotate TLS cert/key to `(cert2, key2)`, preserve `keep`,
            // revoke `alice`, add `bob`, and enable Vision on TLS VLESS alongside a
            // non-Vision sibling user `carol`.
            let reloaded = config_with_inbounds(vec![
                ServerInbound::Shadowsocks(ShadowsocksInbound {
                    tag: Some("ss".into()),
                    listen_addr: ss_addr,
                    cipher: SS_CIPHER.into(),
                    users: vec![ShadowsocksUserCredential {
                        name: "bob".into(),
                        password: "ss-password-2".into(),
                    }],
                }),
                ServerInbound::Trojan(TrojanInbound {
                    tag: Some("trojan".into()),
                    listen_addr: trojan_addr,
                    tls: Some(inline_tls(cert2.clone(), key2.clone())),
                    reality: None,
                    network: None,
                    ws_opts: None,
                    grpc_opts: None,
                    users: vec![
                        TrojanUserCredential {
                            name: "keep".into(),
                            password: "trojan-keep-password".into(),
                        },
                        TrojanUserCredential {
                            name: "bob".into(),
                            password: "trojan-password-2".into(),
                        },
                    ],
                }),
                ServerInbound::Vless(VlessInbound {
                    tag: Some("vless".into()),
                    listen_addr: vless_addr,
                    tls: Some(inline_tls(cert2.clone(), key2.clone())),
                    reality: None,
                    network: None,
                    ws_opts: None,
                    grpc_opts: None,
                    users: vec![
                        VlessUserCredential {
                            name: "bob".into(),
                            uuid: vless_uuid_2.into(),
                            flow: Some("xtls-rprx-vision".into()),
                        },
                        VlessUserCredential {
                            name: "carol".into(),
                            uuid: vless_uuid_3.into(),
                            flow: None,
                        },
                    ],
                }),
                ServerInbound::Hysteria2(Hysteria2Inbound {
                    tag: Some("hy2".into()),
                    listen_addr: hy2_addr,
                    tls: inline_tls(cert2, key2),
                    users: vec![Hysteria2UserCredential {
                        name: "bob".into(),
                        auth: "hy2-auth-2".into(),
                    }],
                    obfs: None,
                    obfs_password: None,
                    up: Some("50 Mbps".into()),
                    down: Some("50 Mbps".into()),
                    ignore_client_bandwidth: false,
                }),
            ]);

            let mut reload_egress = server_egress(&reloaded);
            reload_egress.refuse_private_destinations = false;
            manager
                .reload_inbounds_and_profile(
                    server_inbounds(&reloaded).unwrap(),
                    &reloaded.profile,
                    reload_egress,
                    None,
                )
                .expect("zero-downtime reload succeeds");

            // 1a. Revoked `alice` Trojan stream is terminated immediately on reload!
            let mut one = [0_u8; 1];
            let revoked_read = timeout(Duration::from_secs(2), revoked_stream.read(&mut one))
                .await
                .expect("revoked user stream closes promptly");
            assert!(matches!(revoked_read, Ok(0) | Err(_)));
            drop(revoked_stream);
            revoked_client.close();

            // 1b. Unchanged `keep` Trojan stream continues relaying uninterrupted!
            keep_stream.write_all(b"after--reload").await.unwrap();
            keep_stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"after--reload");
            drop(keep_stream);
            keep_client.close();

            // 2. Old credentials are rejected on new dials; new credentials succeed across TCP & UDP!
            assert!(relay_udp_via_outbound(
                ProxyProtocol::Shadowsocks,
                ss_addr,
                ProxyNodeOptions::Shadowsocks(ShadowsocksNodeOptions {
                    cipher: SS_CIPHER.into(),
                    password: "ss-password-1".into(),
                    udp: true,
                }),
                udp_echo,
                b"revoked",
            )
            .await
            .is_err());
            assert_eq!(
                relay_udp_via_outbound(
                    ProxyProtocol::Shadowsocks,
                    ss_addr,
                    ProxyNodeOptions::Shadowsocks(ShadowsocksNodeOptions {
                        cipher: SS_CIPHER.into(),
                        password: "ss-password-2".into(),
                        udp: true,
                    }),
                    udp_echo,
                    b"ss-bob-udp",
                )
                .await
                .expect("new ss udp user"),
                b"ss-bob-udp"
            );
            assert_eq!(
                relay_tcp_via_outbound(
                    ProxyProtocol::Trojan,
                    trojan_addr,
                    ProxyNodeOptions::Trojan(TrojanNodeOptions {
                        password: "trojan-password-2".into(),
                        tls: test_tls(),
                        ..Default::default()
                    }),
                    tcp_echo,
                    b"trojan-bob",
                )
                .await
                .expect("new trojan user"),
                b"trojan-bob"
            );
            assert_eq!(
                relay_tcp_via_outbound(
                    ProxyProtocol::Vless,
                    vless_addr,
                    ProxyNodeOptions::Vless(VlessNodeOptions {
                        uuid: vless_uuid_2.into(),
                        tls: true,
                        flow: Some("xtls-rprx-vision".into()),
                        tls_opts: test_tls(),
                        ..Default::default()
                    }),
                    tcp_echo,
                    b"vless-vision-bob",
                )
                .await
                .expect("new vless vision user on hot-switched SpliceableTls"),
                b"vless-vision-bob"
            );
            assert_eq!(
                relay_tcp_via_outbound(
                    ProxyProtocol::Vless,
                    vless_addr,
                    ProxyNodeOptions::Vless(VlessNodeOptions {
                        uuid: vless_uuid_3.into(),
                        tls: true,
                        tls_opts: test_tls(),
                        ..Default::default()
                    }),
                    tcp_echo,
                    b"vless-plain-carol",
                )
                .await
                .expect("non-vision vless user on SpliceableTls inbound"),
                b"vless-plain-carol"
            );
            assert_eq!(
                relay_tcp_via_outbound(
                    ProxyProtocol::Hysteria2,
                    hy2_addr,
                    ProxyNodeOptions::Hysteria2(Hysteria2NodeOptions {
                        password: "hy2-auth-2".into(),
                        tls: test_tls(),
                        ..Default::default()
                    }),
                    tcp_echo,
                    b"hy2-bob",
                )
                .await
                .expect("new hy2 user"),
                b"hy2-bob"
            );

            manager.stop();
        }

        #[cfg(unix)]
        #[tokio::test]
        async fn sighup_reloads_disk_tls_and_users_in_place_and_survives_invalid_config() {
            let probe = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let listen_addr = probe.local_addr().unwrap();
            drop(probe);

            let dir = std::env::temp_dir().join(format!(
                "egrio-server-sighup-{}-{}",
                std::process::id(),
                uuid::Uuid::new_v4()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let cert_path = dir.join("cert.pem");
            let key_path = dir.join("key.pem");
            let cfg_path = dir.join("server.json");

            let (cert1, key1) = self_signed_pem();
            std::fs::write(&cert_path, &cert1).unwrap();
            std::fs::write(&key_path, &key1).unwrap();

            let write_cfg = |user: &str, pass: &str| {
                let json = serde_json::json!({
                    "inbounds": [{
                        "type": "socks5",
                        "tag": "s5",
                        "listen_addr": listen_addr,
                        "tls": {
                            "cert_path": cert_path,
                            "key_path": key_path
                        },
                        "users": [{ "name": user, "password": pass }]
                    }]
                });
                std::fs::write(&cfg_path, serde_json::to_vec(&json).unwrap()).unwrap();
            };
            write_cfg("alice", "pass1");

            let (stop_tx, stop_rx) = oneshot::channel::<()>();
            let cfg_str = cfg_path.to_string_lossy().into_owned();
            let server_task = tokio::spawn(async move {
                run_until(&cfg_str, async move {
                    let _ = stop_rx.await;
                    Ok(())
                })
                .await
            });

            // Wait until the server binds `listen_addr`.
            for _ in 0..200 {
                if TcpStream::connect(listen_addr).await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }

            let socks5_auth = |user: &str, pass: &str| {
                let user = user.to_string();
                let pass = pass.to_string();
                async move {
                    let mut prof = RuntimeProfile::new("s5-probe");
                    prof.proxies = vec![ProxyNode::socks5(
                        "s5",
                        "s5",
                        listen_addr.ip().to_string(),
                        listen_addr.port(),
                        Socks5NodeOptions {
                            username: Some(user),
                            password: Some(pass),
                            tls: Some(NodeTlsOptions {
                                server_name: None,
                                insecure: true,
                                alpn: None,
                            }),
                            udp: false,
                        },
                    )];
                    let dev = NativeCoreDevice::compile(&prof);
                    // Connecting to a private destination (`127.0.0.1:9`) fails at
                    // SOCKS5 command reply (`0x02` route_rejected) ONLY if RFC 1929
                    // username/password auth succeeded (`[0x01, 0x00]`); if auth
                    // fails (`[0x01, 0x01]`), the error mentions authentication!
                    let Err(err) = dev.connect_outbound(Some("s5"), "127.0.0.1", 9).await else {
                        panic!("private destination refused after auth");
                    };
                    dev.close();
                    !err.to_ascii_lowercase().contains("auth")
                }
            };

            assert!(socks5_auth("alice", "pass1").await);
            assert!(!socks5_auth("charlie", "pass2").await);

            // Rotate cert/key on disk AND swap `alice` -> `charlie` in `server.json`, then raise SIGHUP.
            let (cert2, key2) = self_signed_pem();
            std::fs::write(&cert_path, &cert2).unwrap();
            std::fs::write(&key_path, &key2).unwrap();
            write_cfg("charlie", "pass2");
            // SAFETY: `run_until` installed a `tokio::signal::unix::signal(SIGHUP)` listener above.
            unsafe {
                libc::raise(libc::SIGHUP);
            }

            let mut switched = false;
            for _ in 0..200 {
                if socks5_auth("charlie", "pass2").await && !socks5_auth("alice", "pass1").await {
                    switched = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(switched, "SIGHUP must hot-reload disk TLS and user table");

            // Corrupt `server.json` and raise SIGHUP again: server must reject the
            // bad config and continue serving `charlie`.
            std::fs::write(&cfg_path, b"{ invalid json").unwrap();
            unsafe {
                libc::raise(libc::SIGHUP);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(socks5_auth("charlie", "pass2").await);

            let _ = stop_tx.send(());
            timeout(Duration::from_secs(5), server_task)
                .await
                .expect("server stops on signal")
                .expect("join server task")
                .expect("clean stop");
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[tokio::test]
        async fn server_anytls_inbound_relays_tcp_and_udp_rotates_users_and_tracks_traffic() {
            let tcp_echo = spawn_loopback_echo().await;
            let udp_echo = spawn_loopback_udp_echo().await;
            let decoy_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let decoy_addr = decoy_listener.local_addr().unwrap();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = decoy_listener.accept().await {
                    let mut sink = [0_u8; 512];
                    let _ = s.read(&mut sink).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\n\r\nanytls-reality-decoy")
                        .await;
                    let _ = s.shutdown().await;
                }
            });
            let (cert1, key1) = self_signed_pem();
            let (cert2, key2) = self_signed_pem();
            let (priv_b64, _pub_b64) = RealityServerConfig::generate_keypair();

            let parsed: ServerConfig = serde_json::from_value(serde_json::json!({
                "inbounds": [
                    {
                        "type": "anytls",
                        "tag": "atls",
                        "listen_addr": "127.0.0.1:0",
                        "tls": { "cert_pem": cert1, "key_pem": key1 },
                        "users": [
                            { "name": "alice", "password": "pw-alice" },
                            { "name": "bob", "password": "pw-bob" }
                        ],
                        "padding-scheme": ["stop=4", "0=20-20", "1=100-200"]
                    },
                    {
                        "type": "anytls",
                        "tag": "atls-reality",
                        "listen_addr": "127.0.0.1:0",
                        "reality": {
                            "dest": decoy_addr.to_string(),
                            "server_names": [TEST_SNI],
                            "private_key": priv_b64,
                            "short_ids": ["01ab"]
                        },
                        "users": [
                            { "name": "reality-user", "password": "pw-reality" }
                        ]
                    }
                ]
            }))
            .expect("parse anytls ServerConfig JSON");

            let mut start_cfg = server_start_config(&parsed).expect("compile start config");
            start_cfg.egress.refuse_private_destinations = false;
            let manager = CoreSessionManager::default();
            manager
                .start_with_config(start_cfg)
                .await
                .expect("start anytls server");
            let server_addr = bound_addr_for(&manager, "atls");
            let reality_addr = bound_addr_for(&manager, "atls-reality");

            let alice_opts = ProxyNodeOptions::AnyTls(egrio_core::AnyTlsNodeOptions {
                password: "pw-alice".into(),
                udp: true,
                tls: test_tls(),
                ..Default::default()
            });
            let echoed = relay_tcp_via_outbound(
                ProxyProtocol::AnyTls,
                server_addr,
                alice_opts.clone(),
                tcp_echo,
                b"anytls-daemon-tcp",
            )
            .await
            .expect("alice AnyTLS TCP relay");
            assert_eq!(echoed, b"anytls-daemon-tcp");

            let echoed_udp = relay_udp_via_outbound(
                ProxyProtocol::AnyTls,
                server_addr,
                alice_opts.clone(),
                udp_echo,
                b"anytls-daemon-udp",
            )
            .await
            .expect("alice AnyTLS UoT v2 UDP relay");
            assert_eq!(echoed_udp, b"anytls-daemon-udp");

            // Unauthenticated probe on `atls-reality` falls back to `decoy_addr` and increments `auth_failures`.
            assert_eq!(manager.inbound_auth_failures_for("atls-reality"), Some(0));
            let mut probe = TcpStream::connect(reality_addr)
                .await
                .expect("connect probe");
            probe
                .write_all(b"GET / HTTP/1.1\r\n\r\n")
                .await
                .expect("probe write");
            let mut decoy_reply = Vec::new();
            probe
                .read_to_end(&mut decoy_reply)
                .await
                .expect("probe read");
            assert!(decoy_reply.ends_with(b"anytls-reality-decoy"));
            assert_eq!(manager.inbound_auth_failures_for("atls-reality"), Some(1));

            // Open two live streams on `atls` BEFORE hot-reload (`bob` kept, `alice` revoked).
            let bob_client = NativeCoreDevice::compile(&client_profile(
                ProxyProtocol::AnyTls,
                server_addr,
                ProxyNodeOptions::AnyTls(egrio_core::AnyTlsNodeOptions {
                    password: "pw-bob".into(),
                    tls: test_tls(),
                    ..Default::default()
                }),
            ));
            let mut bob_stream = bob_client
                .connect_outbound(Some("node"), &tcp_echo.ip().to_string(), tcp_echo.port())
                .await
                .expect("open pre-reload bob stream");
            let mut buf = [0_u8; 6];
            bob_stream.write_all(b"before").await.unwrap();
            bob_stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"before");

            let alice_client = NativeCoreDevice::compile(&client_profile(
                ProxyProtocol::AnyTls,
                server_addr,
                alice_opts.clone(),
            ));
            let mut alice_stream = alice_client
                .connect_outbound(Some("node"), &tcp_echo.ip().to_string(), tcp_echo.port())
                .await
                .expect("open pre-reload alice stream");
            alice_stream.write_all(b"before").await.unwrap();
            alice_stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"before");

            // Hot-reload: rotate certificate, remove `alice`, add `charlie`, and keep `bob`.
            let reloaded_cfg: ServerConfig = serde_json::from_value(serde_json::json!({
                "inbounds": [
                    {
                        "type": "anytls",
                        "tag": "atls",
                        "listen_addr": "127.0.0.1:0",
                        "tls": { "cert_pem": cert2, "key_pem": key2 },
                        "users": [
                            { "name": "bob", "password": "pw-bob" },
                            { "name": "charlie", "password": "pw-charlie" }
                        ],
                        "padding_scheme": "stop=3\n0=12-12\n1=80-120"
                    },
                    {
                        "type": "anytls",
                        "tag": "atls-reality",
                        "listen_addr": "127.0.0.1:0",
                        "reality": {
                            "dest": decoy_addr.to_string(),
                            "server_names": [TEST_SNI],
                            "private_key": priv_b64,
                            "short_ids": ["01ab"]
                        },
                        "users": [
                            { "name": "reality-user", "password": "pw-reality" }
                        ]
                    }
                ]
            }))
            .unwrap();
            let next_inbounds = server_inbounds(&reloaded_cfg).unwrap();
            let mut next_egress = server_egress(&reloaded_cfg);
            next_egress.refuse_private_destinations = false;
            manager
                .reload_inbounds_and_profile(
                    next_inbounds,
                    &reloaded_cfg.profile,
                    next_egress,
                    None,
                )
                .expect("in-place AnyTLS reload");

            // `bob`'s live stream stays open across reload, while `alice`'s live stream is revoked!
            let mut after_buf = [0_u8; 5];
            bob_stream.write_all(b"after").await.unwrap();
            bob_stream.read_exact(&mut after_buf).await.unwrap();
            assert_eq!(&after_buf, b"after");
            drop(bob_stream);
            bob_client.close();

            let alice_after = timeout(Duration::from_secs(2), async {
                let _ = alice_stream.write_all(b"after").await;
                alice_stream.read_exact(&mut after_buf).await
            })
            .await
            .expect("revoked alice stream terminates promptly");
            assert!(
                alice_after.is_err(),
                "revoked alice stream must be terminated"
            );
            drop(alice_stream);
            alice_client.close();

            // Removed `alice` must now fail new handshakes and increment `auth_failures`.
            assert!(relay_tcp_via_outbound(
                ProxyProtocol::AnyTls,
                server_addr,
                alice_opts,
                tcp_echo,
                b"should-fail",
            )
            .await
            .is_err());
            assert_eq!(manager.inbound_auth_failures_for("atls"), Some(1));

            // Added `charlie` succeeds over the rotated certificate without rebinding!
            let charlie_opts = ProxyNodeOptions::AnyTls(egrio_core::AnyTlsNodeOptions {
                password: "pw-charlie".into(),
                udp: true,
                tls: test_tls(),
                ..Default::default()
            });
            let echoed2 = relay_tcp_via_outbound(
                ProxyProtocol::AnyTls,
                server_addr,
                charlie_opts,
                tcp_echo,
                b"charlie-after-reload",
            )
            .await
            .expect("charlie AnyTLS TCP relay");
            assert_eq!(echoed2, b"charlie-after-reload");

            let per_user = manager.per_user_traffic();
            assert!(per_user
                .iter()
                .any(|u| u.user == "alice" && u.upload_bytes > 0));
            assert!(per_user
                .iter()
                .any(|u| u.user == "charlie" && u.upload_bytes > 0));

            manager.stop();
        }
    }

    #[test]
    fn server_start_config_uses_high_throughput_capacities_and_accepts_json_overrides() {
        let default_cfg = mixed_config_on_loopback();
        let start = server_start_config(&default_cfg).expect("default server start config");
        assert_eq!(start.capacities, CoreCapacityConfig::high_throughput());
        assert_eq!(start.capacities.udp_capture_reserve, 0);

        let parsed: ServerConfig = serde_json::from_value(serde_json::json!({
            "inbounds": [
                { "type": "mixed", "listen_addr": "127.0.0.1:0" }
            ],
            "limits": {
                "max_tcp_sessions": 65536,
                "max_udp_sessions": 32768,
                "max_udp_sessions_per_user": 1024,
                "max_udp_queued_bytes": 134217728,
                "listener_camouflage": 0
            }
        }))
        .expect("parse server config with limits");
        let overridden = server_start_config(&parsed).expect("overridden server start config");
        assert_eq!(overridden.capacities.max_tcp_sessions, 65_536);
        assert_eq!(overridden.capacities.max_udp_sessions, 32_768);
        assert_eq!(overridden.capacities.max_udp_sessions_per_user, 1_024);
        assert_eq!(overridden.capacities.max_udp_queued_bytes, 134_217_728);
        assert_eq!(overridden.capacities.listener_camouflage, 0);
        assert_eq!(overridden.capacities.udp_capture_reserve, 0);

        let zero_bad: ServerConfig = serde_json::from_value(serde_json::json!({
            "inbounds": [
                { "type": "mixed", "listen_addr": "127.0.0.1:0" }
            ],
            "limits": {
                "max_udp_sessions": 0
            }
        }))
        .expect("deserialize zero limit");
        let err = server_start_config(&zero_bad).expect_err("zero max_udp_sessions rejected");
        assert!(err.contains("limits.max_udp_sessions"), "{err}");
    }

    #[tokio::test]
    async fn reload_rejects_server_limits_changes_while_accepting_unchanged_limits() {
        let mut cfg = mixed_config_on_loopback();
        cfg.dns_listen_addr = None;
        cfg.limits.max_tcp_sessions = Some(8_192);
        cfg.limits.max_udp_queued_bytes = Some(128 * 1024 * 1024);

        let manager = start(cfg.clone()).await.expect("server starts");
        let bound_addr = listen_addr_of(&manager);
        if let ServerInbound::Mixed(mixed) = &mut cfg.inbounds[0] {
            mixed.listen_addr = bound_addr;
        }

        // Identical limits reload cleanly.
        let started_with = cfg.limits.resolve().unwrap();
        reload(&manager, &cfg, started_with).expect("unchanged limits reload cleanly");

        // Changing any `limits` field on reload must fail without stopping the server.
        let mut changed = cfg.clone();
        changed.limits.max_tcp_sessions = Some(16_384);
        let err =
            reload(&manager, &changed, started_with).expect_err("changing limits must be rejected");
        assert!(
            err.contains("changing server `limits` requires a server restart"),
            "{err}"
        );
        assert_eq!(manager.status().state, NativeCoreState::Running);

        let mut changed_udp_bytes = cfg;
        changed_udp_bytes.limits.max_udp_queued_bytes = Some(64 * 1024 * 1024);
        let err_bytes = reload(&manager, &changed_udp_bytes, started_with)
            .expect_err("changing max_udp_queued_bytes fails");
        assert!(
            err_bytes.contains("changing server `limits` requires a server restart"),
            "{err_bytes}"
        );
        manager.stop();
    }

    #[tokio::test]
    async fn server_loop_exits_with_error_without_clobbering_failed_state_when_listener_fails() {
        let mut cfg = mixed_config_on_loopback();
        cfg.dns_listen_addr = None;
        let capacities = cfg.limits.resolve().expect("resolve limits");
        let manager = std::sync::Arc::new(start(cfg).await.expect("server starts"));

        let drive_manager = std::sync::Arc::clone(&manager);
        let drive_task = tokio::spawn(async move {
            #[cfg(unix)]
            let mut hangup =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).unwrap();
            drive_running_server(
                drive_manager,
                "in-memory-test.json",
                capacities,
                #[cfg(unix)]
                &mut hangup,
                std::future::pending(),
            )
            .await
        });

        // Give `drive_running_server` a turn to subscribe and park in `select!`.
        tokio::task::yield_now().await;
        manager.fail_generation_for_test("simulated listener task failure");

        let outcome = timeout(Duration::from_secs(2), drive_task)
            .await
            .expect("server loop must exit promptly when listener generation leaves Running")
            .expect("join server task");
        let err = outcome.expect_err("listener failure must return Err");
        assert!(err.contains("simulated listener task failure"), "{err}");
        assert_eq!(
            manager.status().state,
            NativeCoreState::Failed,
            "Failed terminal state must not be clobbered to Stopped"
        );
    }

    #[test]
    fn server_reality_config_defaults_max_time_diff_to_120s_and_allows_explicit_disable() {
        let omitted: ServerRealityConfig = serde_json::from_str(
            r#"{
                "dest": "www.example.com:443",
                "server_names": ["www.example.com"],
                "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            }"#,
        )
        .expect("parse omitted max_time_diff_secs");
        assert_eq!(omitted.max_time_diff_secs, Some(120));

        let zero_disabled: ServerRealityConfig = serde_json::from_str(
            r#"{
                "dest": "www.example.com:443",
                "server_names": ["www.example.com"],
                "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "max_time_diff_secs": 0
            }"#,
        )
        .expect("parse zero max_time_diff_secs");
        assert_eq!(zero_disabled.max_time_diff_secs, None);

        let null_disabled: ServerRealityConfig = serde_json::from_str(
            r#"{
                "dest": "www.example.com:443",
                "server_names": ["www.example.com"],
                "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "max_time_diff_secs": null
            }"#,
        )
        .expect("parse null max_time_diff_secs");
        assert_eq!(null_disabled.max_time_diff_secs, None);

        let custom: ServerRealityConfig = serde_json::from_str(
            r#"{
                "dest": "www.example.com:443",
                "server_names": ["www.example.com"],
                "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "max_time_diff_secs": 45
            }"#,
        )
        .expect("parse custom max_time_diff_secs");
        assert_eq!(custom.max_time_diff_secs, Some(45));
    }
}
