//! `proxies` and `proxy-groups`.
//!
//! Scalar names accept numbers as their digits, and numeric fields parse
//! quoted numbers. A name or a group member written without quotes
//! (`name: 1`) and a quoted `interval` are therefore accepted.

use std::fmt;

use egrio_core::{
    option_support_issue_detail, AnyTlsNodeOptions, GrpcTransportOptions, HttpNodeOptions,
    Hysteria2NodeOptions, NodeTlsOptions, NodeTransportOptions, OpenVpnNodeOptions, PolicyGroup,
    PolicyGroupKind, ProxyNode, ProxyNodeOptions, ProxyProtocol, RealityNodeOptions,
    ShadowsocksNodeOptions, Socks5NodeOptions, TrojanNodeOptions, VlessNodeOptions,
    WireGuardNodeOptions, WsTransportOptions,
};
use serde::de::{Error as _, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Map as JsonMap, Number as JsonNumber, Value as JsonValue};
use serde_yaml::{Mapping, Value};

#[derive(Debug, Deserialize)]
pub(super) struct SourceProxy {
    #[serde(deserialize_with = "scalar")]
    name: String,
    #[serde(rename = "type")]
    kind: String,
    server: Option<String>,
    port: Option<Value>,
    /// Protocol options (cipher, password, tls, ...), read by the Core
    /// outbound for the node's protocol.
    #[serde(flatten)]
    options: Mapping,
}

#[derive(Debug, Deserialize)]
pub(super) struct SourceGroup {
    #[serde(deserialize_with = "scalar")]
    name: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default, deserialize_with = "scalars")]
    proxies: Vec<String>,
    #[serde(default, deserialize_with = "seconds")]
    interval: Option<u64>,
    url: Option<String>,
}

struct ScalarVisitor(&'static str);

impl<'de> Visitor<'de> for ScalarVisitor {
    type Value = String;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<String, E> {
        Ok(value.to_owned())
    }

    fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<String, E> {
        Ok(value.to_string())
    }

    fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<String, E> {
        Ok(value.to_string())
    }

    fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<String, E> {
        Ok(value.to_string())
    }

    fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<String, E> {
        Ok(value.to_string())
    }
}

/// A name: a text, or a number or boolean as it is written.
fn scalar<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    deserializer.deserialize_any(ScalarVisitor("a name must be a text or a number"))
}

/// A list of names; a key written without a value is an empty one.
fn scalars<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct Member(String);

    impl<'de> Deserialize<'de> for Member {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer
                .deserialize_any(ScalarVisitor("a group member must be a text or a number"))
                .map(Member)
        }
    }

    struct MembersVisitor;

    impl<'de> Visitor<'de> for MembersVisitor {
        type Value = Vec<String>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a list of group members or null")
        }

        fn visit_unit<E: serde::de::Error>(self) -> Result<Vec<String>, E> {
            Ok(Vec::new())
        }

        fn visit_none<E: serde::de::Error>(self) -> Result<Vec<String>, E> {
            Ok(Vec::new())
        }

        fn visit_some<D: Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Vec<String>, D::Error> {
            deserializer.deserialize_seq(self)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<String>, A::Error> {
            let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
            while let Some(Member(name)) = seq.next_element()? {
                out.push(name);
            }
            out.shrink_to_fit();
            Ok(out)
        }
    }

    deserializer.deserialize_option(MembersVisitor)
}

/// A count of seconds: a whole number, or its digits as a text.
pub(super) fn seconds<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    match Option::<Value>::deserialize(deserializer)? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number
            .as_u64()
            .map(Some)
            .ok_or_else(|| D::Error::custom(format!("{number} is no count of seconds"))),
        Some(Value::String(text)) => text
            .trim()
            .parse()
            .map(Some)
            .map_err(|_| D::Error::custom(format!("{text:?} is no count of seconds"))),
        Some(_) => Err(D::Error::custom("an interval is a count of seconds")),
    }
}

fn tight(mut text: String) -> String {
    text.shrink_to_fit();
    text
}

pub(super) fn node(proxy: SourceProxy) -> ProxyNode {
    let proto = protocol(&proxy.kind);
    let dialer_proxy = map_string(&proxy.options, &["dialer-proxy"])
        .map(|value| tight(value.trim().to_owned()))
        .filter(|value| !value.is_empty());
    let test_url = map_string(&proxy.options, &["test-url"])
        .map(|value| tight(value.trim().to_owned()))
        .filter(|value| !value.is_empty());
    let options = parse_protocol_options(&proto, &proxy.options);
    ProxyNode {
        id: stable_id("proxy", &proxy.name),
        name: proxy.name,
        protocol: proto,
        server: proxy.server.map(tight),
        port: port(proxy.port),
        dialer_proxy,
        test_url,
        options,
    }
}

/// The keys the entry at `index` of the source's `proxies` writes besides
/// `name`, `type`, `server` and `port`, as it writes them, keys it takes from
/// a merge key (`<<`) among them. The node edit dialog reads them; a
/// [`RuntimeProfile`] holds each node's options typed.
pub(crate) fn raw_proxy_options(raw: &str, index: usize) -> Option<JsonValue> {
    if !raw.contains("<<") {
        #[derive(Deserialize)]
        struct ProxiesOnly {
            #[serde(default, deserialize_with = "super::null_as_default")]
            proxies: Vec<Mapping>,
        }
        if let Ok(parsed) = serde_yaml::from_str::<ProxiesOnly>(raw) {
            return parsed
                .proxies
                .into_iter()
                .nth(index)
                .map(strip_envelope_and_to_json);
        }
    }
    let mut value = serde_yaml::from_str::<Value>(raw).ok()?;
    value.apply_merge().ok()?;
    Some(match value.get("proxies")?.as_sequence()?.get(index)? {
        Value::Mapping(map) => strip_envelope_and_to_json(map.clone()),
        _ => JsonValue::Object(JsonMap::new()),
    })
}

fn strip_envelope_and_to_json(mut mapping: Mapping) -> JsonValue {
    for key in ["name", "type", "server", "port"] {
        mapping.remove(key);
    }
    mapping_to_json(mapping)
}

fn parse_protocol_options(proto: &ProxyProtocol, map: &Mapping) -> ProxyNodeOptions {
    let built = match try_build_protocol_options(proto, map) {
        Ok(options) => options,
        Err(reason) => return ProxyNodeOptions::Unsupported { reason },
    };
    if let Some(issue) = option_support_issue_detail(proto, &built) {
        return ProxyNodeOptions::Rejected { issue };
    }
    built
}

fn try_build_protocol_options(
    proto: &ProxyProtocol,
    map: &Mapping,
) -> Result<ProxyNodeOptions, String> {
    match proto {
        ProxyProtocol::Direct
        | ProxyProtocol::Reject
        | ProxyProtocol::Vmess
        | ProxyProtocol::Tuic
        | ProxyProtocol::Unknown => Ok(ProxyNodeOptions::None),
        ProxyProtocol::Http => {
            check_smux(map, "HTTP proxy")?;
            let tls_on = map_bool(map, &["tls"]).unwrap_or(false);
            if tls_on {
                check_tls_trust_options(map, "HTTP proxy TLS options")?;
                if has_non_null(map, "reality-opts") {
                    return Err("HTTP proxy does not support REALITY".into());
                }
            }
            let opts = HttpNodeOptions {
                username: map_string(map, &["username", "user"]),
                password: map_string(map, &["password", "pass"]),
                tls: tls_on.then(|| parse_tls_opts(map)),
            };
            Ok(if opts == HttpNodeOptions::default() {
                ProxyNodeOptions::None
            } else {
                ProxyNodeOptions::Http(opts)
            })
        }
        ProxyProtocol::Socks5 => {
            check_smux(map, "SOCKS5 proxy")?;
            let tls_on = map_bool(map, &["tls"]).unwrap_or(false);
            if tls_on {
                check_tls_trust_options(map, "SOCKS5 proxy TLS options")?;
                if has_non_null(map, "reality-opts") {
                    return Err("SOCKS5 proxy does not support REALITY".into());
                }
            }
            let opts = Socks5NodeOptions {
                username: map_string(map, &["username", "user"]),
                password: map_string(map, &["password", "pass"]),
                tls: tls_on.then(|| parse_tls_opts(map)),
                udp: map_bool(map, &["udp"]).unwrap_or(false),
            };
            Ok(if opts == Socks5NodeOptions::default() {
                ProxyNodeOptions::None
            } else {
                ProxyNodeOptions::Socks5(opts)
            })
        }
        ProxyProtocol::Shadowsocks => {
            check_smux(map, "Shadowsocks proxy")?;
            if let Some(plugin) = map_string(map, &["plugin"]) {
                return Err(format!(
                    "Shadowsocks plugin '{plugin}' is not supported yet"
                ));
            }
            Ok(ProxyNodeOptions::Shadowsocks(ShadowsocksNodeOptions {
                cipher: map_string(map, &["cipher", "method"])
                    .map(|s| tight(s.trim().to_owned()))
                    .unwrap_or_default(),
                password: map_string(map, &["password", "pass"]).unwrap_or_default(),
                udp: map_bool(map, &["udp"]).unwrap_or(false),
            }))
        }
        ProxyProtocol::Trojan => {
            if map
                .get("ss-opts")
                .and_then(Value::as_mapping)
                .and_then(|ss| map_bool(ss, &["enabled", "enable"]))
                == Some(true)
            {
                return Err("Trojan ss-opts is not supported".into());
            }
            check_tls_trust_options(map, "Trojan proxy TLS options")?;
            let transport = parse_transport(map, "Trojan proxy")?;
            let reality = parse_reality(map, true)?;
            Ok(ProxyNodeOptions::Trojan(TrojanNodeOptions {
                password: map_string(map, &["password", "pass"]).unwrap_or_default(),
                udp: map_bool(map, &["udp"]).unwrap_or(false),
                tls: parse_tls_opts(map),
                transport,
                reality,
            }))
        }
        ProxyProtocol::Vless => {
            if let Some(encryption) = map_string(map, &["encryption"]) {
                if !encryption.trim().eq_ignore_ascii_case("none") {
                    return Err(format!(
                        "VLESS encryption '{encryption}' is not supported (only 'none')"
                    ));
                }
            }
            if map_bool(map, &["packet-addr", "packet_addr"]) == Some(true) {
                return Err("VLESS packet-addr is not supported; use XUDP".into());
            }
            if let Some(encoding) = map_string(map, &["packet-encoding", "packet_encoding"]) {
                if !encoding.trim().eq_ignore_ascii_case("xudp") {
                    return Err(format!(
                        "VLESS packet-encoding '{encoding}' is not supported (only 'xudp')"
                    ));
                }
            }
            let udp = map_bool(map, &["udp"]).unwrap_or(false);
            if udp && map_bool(map, &["xudp"]) == Some(false) {
                return Err("VLESS UDP requires XUDP (xudp: false is not supported)".into());
            }
            let tls = map_bool(map, &["tls"]).unwrap_or(false);
            if tls {
                check_tls_trust_options(map, "VLESS proxy TLS options")?;
            }
            let transport = parse_transport(map, "VLESS proxy")?;
            let reality = parse_reality(map, tls)?;
            Ok(ProxyNodeOptions::Vless(VlessNodeOptions {
                uuid: map_string(map, &["uuid"])
                    .map(|s| tight(s.trim().to_owned()))
                    .unwrap_or_default(),
                tls,
                udp,
                flow: map_string(map, &["flow"]).map(|s| tight(s.trim().to_owned())),
                tls_opts: parse_tls_opts(map),
                transport,
                reality,
            }))
        }
        ProxyProtocol::Hysteria2 => {
            check_tls_trust_options(map, "hysteria2 options")?;
            let up = parse_hysteria2_bandwidth_field(map, "up")?;
            let down = parse_hysteria2_bandwidth_field(map, "down")?;
            Ok(ProxyNodeOptions::Hysteria2(Hysteria2NodeOptions {
                password: map_string(map, &["password", "auth", "auth-str"]).unwrap_or_default(),
                tls: parse_tls_opts(map),
                up,
                down,
                fast_open: map_bool(map, &["fast-open", "fast_open"]).unwrap_or(true),
                obfs: map_string(map, &["obfs"]).map(|s| tight(s.trim().to_owned())),
                obfs_password: map_string(map, &["obfs-password", "obfs_password"]),
            }))
        }
        ProxyProtocol::AnyTls => {
            check_smux(map, "AnyTLS proxy")?;
            check_tls_trust_options(map, "AnyTLS proxy TLS options")?;
            if has_non_null(map, "reality-opts") {
                return Err("AnyTLS proxy does not support REALITY".into());
            }
            for wrapper in ["shadow-tls-opts", "restls-opts", "jls-opts"] {
                if has_non_null(map, wrapper) {
                    return Err(format!("AnyTLS {wrapper} is not supported"));
                }
            }
            if let Some(network) = map_string(map, &["network"]) {
                let network = network.trim();
                if !network.is_empty() && !network.eq_ignore_ascii_case("tcp") {
                    return Err(format!("AnyTLS proxy does not support network '{network}'"));
                }
            }
            let idle_session_check_interval = parse_optional_u64(
                map,
                &["idle-session-check-interval", "idle_session_check_interval"],
                "AnyTLS idle-session-check-interval",
            )?;
            let idle_session_timeout = parse_optional_u64(
                map,
                &["idle-session-timeout", "idle_session_timeout"],
                "AnyTLS idle-session-timeout",
            )?;
            let min_idle_session = parse_optional_usize(
                map,
                &["min-idle-session", "min_idle_session"],
                "AnyTLS min-idle-session",
            )?;
            let client_metadata = parse_optional_raw_string(
                map,
                &["client-metadata", "client_metadata"],
                "AnyTLS client-metadata",
            )?;
            let padding_scheme = parse_anytls_padding_scheme(map)?;
            Ok(ProxyNodeOptions::AnyTls(AnyTlsNodeOptions {
                password: map_string(map, &["password", "pass"]).unwrap_or_default(),
                udp: map_bool(map, &["udp"]).unwrap_or(false),
                tls: parse_tls_opts(map),
                idle_session_check_interval,
                idle_session_timeout,
                min_idle_session,
                disable_reuse: map_bool(map, &["disable-reuse", "disable_reuse"]).unwrap_or(false),
                client_metadata,
                padding_scheme,
            }))
        }
        ProxyProtocol::OpenVpn => Ok(ProxyNodeOptions::OpenVpn(OpenVpnNodeOptions {
            config: map_string(map, &["config"]).unwrap_or_default(),
            username: map_string(map, &["username", "user"]),
            password: map_string(map, &["password", "pass"]),
            udp: map_bool(map, &["udp"]).unwrap_or(true),
        })),
        ProxyProtocol::WireGuard => {
            if has_non_null(map, "amnezia-wg-option") || has_non_null(map, "amnezia_wg_option") {
                return Err("WireGuard amnezia-wg-option obfuscation is not supported".into());
            }
            if has_non_null(map, "peers") {
                return Err(
                    "WireGuard multi-peer 'peers' list is not supported; configure a single peer on the node"
                        .into(),
                );
            }
            Ok(ProxyNodeOptions::WireGuard(WireGuardNodeOptions {
                ip: map_string(map, &["ip"])
                    .map(|s| tight(s.trim().to_owned()))
                    .filter(|s| !s.is_empty()),
                ipv6: map_string(map, &["ipv6"])
                    .map(|s| tight(s.trim().to_owned()))
                    .filter(|s| !s.is_empty()),
                private_key: map_string(map, &["private-key", "private_key"])
                    .map(|s| tight(s.trim().to_owned()))
                    .unwrap_or_default(),
                public_key: map_string(
                    map,
                    &[
                        "public-key",
                        "public_key",
                        "peer-public-key",
                        "peer_public_key",
                    ],
                )
                .map(|s| tight(s.trim().to_owned()))
                .unwrap_or_default(),
                pre_shared_key: map_string(
                    map,
                    &[
                        "pre-shared-key",
                        "preshared-key",
                        "pre_shared_key",
                        "preshared_key",
                    ],
                )
                .map(|s| tight(s.trim().to_owned()))
                .filter(|s| !s.is_empty()),
                reserved: parse_wireguard_reserved(map)?,
                mtu: parse_optional_u16(map, &["mtu"], "WireGuard mtu")?,
                keepalive: parse_optional_u16(
                    map,
                    &["persistent-keepalive", "keepalive", "persistent_keepalive"],
                    "WireGuard persistent-keepalive",
                )?,
                dns: parse_wireguard_dns(map)?,
                remote_dns_resolve: map_bool(map, &["remote-dns-resolve", "remote_dns_resolve"]),
                udp: map_bool(map, &["udp"]).unwrap_or(true),
            }))
        }
    }
}

fn has_non_null(map: &Mapping, key: &str) -> bool {
    map.get(key).is_some_and(|value| !value.is_null())
}

fn map_string(map: &Mapping, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| match map.get(*key)? {
        Value::String(text) if !text.is_empty() => Some(tight(text.clone())),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    })
}

fn map_bool(map: &Mapping, keys: &[&str]) -> Option<bool> {
    keys.iter().find_map(|key| match map.get(*key)? {
        Value::Bool(flag) => Some(*flag),
        Value::String(text) => match text.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        },
        _ => None,
    })
}

fn map_alpn(map: &Mapping) -> Option<Vec<String>> {
    match map.get("alpn") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => {
            if text.is_empty() {
                Some(Vec::new())
            } else {
                Some(vec![tight(text.clone())])
            }
        }
        Some(Value::Sequence(values)) => Some(
            values
                .iter()
                .filter_map(Value::as_str)
                .filter(|value| !value.is_empty())
                .map(|value| tight(value.to_owned()))
                .collect(),
        ),
        Some(_) => None,
    }
}

fn parse_tls_opts(map: &Mapping) -> NodeTlsOptions {
    NodeTlsOptions {
        server_name: map_string(map, &["sni", "servername", "server-name"])
            .map(|s| tight(s.trim().to_owned()))
            .filter(|s| !s.is_empty()),
        insecure: map_bool(
            map,
            &[
                "skip-cert-verify",
                "skip-cert-verification",
                "allow-insecure",
                "insecure",
            ],
        )
        .unwrap_or(false),
        alpn: map_alpn(map),
    }
}

fn check_tls_trust_options(map: &Mapping, prefix: &str) -> Result<(), String> {
    let mut unsupported = Vec::new();
    if map_string(map, &["fingerprint"]).is_some() {
        unsupported.push("fingerprint");
    }
    if map_string(map, &["certificate"]).is_some() {
        unsupported.push("certificate");
    }
    if map_string(map, &["private-key", "private_key"]).is_some() {
        unsupported.push("private-key");
    }
    if has_non_null(map, "ech-opts") {
        unsupported.push("ech-opts");
    }
    if unsupported.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{prefix} are not supported yet: {}",
            unsupported.join(", ")
        ))
    }
}

fn check_smux(map: &Mapping, label: &str) -> Result<(), String> {
    let smux_enabled = match map.get("smux") {
        Some(Value::Bool(true)) => true,
        Some(Value::Mapping(smux)) => map_bool(smux, &["enabled", "enable"]) == Some(true),
        _ => false,
    };
    if smux_enabled {
        Err(format!("{label} smux multiplexing is not supported"))
    } else {
        Ok(())
    }
}

fn parse_transport(map: &Mapping, label: &str) -> Result<NodeTransportOptions, String> {
    check_smux(map, label)?;
    let Some(network) = map_string(map, &["network"]) else {
        return Ok(NodeTransportOptions::Tcp);
    };
    let network = network.trim();
    if network.is_empty() || network.eq_ignore_ascii_case("tcp") {
        return Ok(NodeTransportOptions::Tcp);
    }
    if network.eq_ignore_ascii_case("ws") {
        if has_non_null(map, "ws-headers") {
            return Err(
                "legacy top-level 'ws-headers' is not supported; use 'ws-opts.headers'".into(),
            );
        }
        let Some(ws_val) = map.get("ws-opts").filter(|v| !v.is_null()) else {
            return Ok(NodeTransportOptions::Ws(WsTransportOptions::default()));
        };
        let Some(ws_opts) = ws_val.as_mapping() else {
            return Err("ws-opts must be a mapping".into());
        };
        if map_bool(ws_opts, &["v2ray-http-upgrade", "v2ray_http_upgrade"]) == Some(true) {
            return Err("ws-opts.v2ray-http-upgrade is not supported".into());
        }
        let headers = match ws_opts.get("headers").filter(|v| !v.is_null()) {
            None => Vec::new(),
            Some(Value::Mapping(hdrs)) => {
                let mut out = Vec::with_capacity(hdrs.len());
                for (k, v) in hdrs {
                    let Some(name) = key_to_string(k.clone()) else {
                        return Err("ws-opts.headers keys must be scalar header names".into());
                    };
                    let val = match v {
                        Value::String(s) => tight(s.clone()),
                        Value::Number(n) => n.to_string(),
                        Value::Bool(b) => b.to_string(),
                        _ => {
                            return Err(format!(
                                "ws-opts.headers.{name} must be a string, number, or boolean"
                            ));
                        }
                    };
                    out.push((name, val));
                }
                out
            }
            Some(_) => return Err("ws-opts.headers must be a mapping".into()),
        };
        let max_early_data = match ws_opts
            .get("max-early-data")
            .or_else(|| ws_opts.get("max_early_data"))
            .filter(|v| !v.is_null())
        {
            None => None,
            Some(Value::Number(n)) => Some(
                n.as_u64()
                    .and_then(|v| usize::try_from(v).ok())
                    .ok_or_else(|| format!("invalid ws-opts.max-early-data '{n}'"))?,
            ),
            Some(Value::String(s)) => Some(
                s.trim()
                    .parse::<usize>()
                    .map_err(|_| format!("invalid ws-opts.max-early-data {s:?}"))?,
            ),
            Some(_) => return Err("invalid ws-opts.max-early-data".into()),
        };
        return Ok(NodeTransportOptions::Ws(WsTransportOptions {
            path: map_string(ws_opts, &["path"]),
            headers,
            max_early_data,
            early_data_header_name: map_string(
                ws_opts,
                &["early-data-header-name", "early_data_header_name"],
            ),
        }));
    }
    if network.eq_ignore_ascii_case("grpc") {
        let Some(grpc_val) = map.get("grpc-opts").filter(|v| !v.is_null()) else {
            return Ok(NodeTransportOptions::Grpc(GrpcTransportOptions::default()));
        };
        let Some(grpc_opts) = grpc_val.as_mapping() else {
            return Err("grpc-opts must be a mapping".into());
        };
        return Ok(NodeTransportOptions::Grpc(GrpcTransportOptions {
            service_name: map_string(grpc_opts, &["grpc-service-name", "service-name"]),
        }));
    }
    Err(format!("{label} does not support network '{network}'"))
}

fn parse_reality(map: &Mapping, tls_enabled: bool) -> Result<Option<RealityNodeOptions>, String> {
    let Some(val) = map.get("reality-opts").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    if !tls_enabled {
        return Err("REALITY requires 'tls: true'".into());
    }
    let Some(opts) = val.as_mapping() else {
        return Err("reality-opts must be a mapping".into());
    };
    if map_string(opts, &["mldsa65-verify", "mldsa65_verify"]).is_some() {
        return Err("REALITY mldsa65-verify is not supported yet".into());
    }
    Ok(Some(RealityNodeOptions {
        public_key: map_string(opts, &["public-key", "public_key"]).unwrap_or_default(),
        short_id: map_string(opts, &["short-id", "short_id"]),
        spider_x: map_string(opts, &["spider-x", "spider_x"]),
    }))
}

fn parse_hysteria2_bandwidth_field(map: &Mapping, key: &str) -> Result<Option<String>, String> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(tight(trimmed.to_owned())))
            }
        }
        Some(Value::Number(number)) => number
            .as_u64()
            .map(|value| Some(value.to_string()))
            .ok_or_else(|| {
                format!(
                    "invalid Hysteria2 {key} bandwidth '{number}' (expected a non-negative integer Mbps or e.g. '100 Mbps')"
                )
            }),
        Some(_) => Err(format!(
            "invalid Hysteria2 {key} bandwidth (expected a non-negative integer Mbps or e.g. '100 Mbps')"
        )),
    }
}

fn parse_optional_u16(map: &Mapping, keys: &[&str], label: &str) -> Result<Option<u16>, String> {
    parse_optional_u64(map, keys, label)?
        .map(|v| u16::try_from(v).map_err(|_| format!("invalid {label} '{v}'")))
        .transpose()
}

fn parse_optional_u64(map: &Mapping, keys: &[&str], label: &str) -> Result<Option<u64>, String> {
    let Some(val) = keys
        .iter()
        .find_map(|k| map.get(*k))
        .filter(|v| !v.is_null())
    else {
        return Ok(None);
    };
    match val {
        Value::Number(n) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("invalid {label} '{n}'")),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                trimmed
                    .parse::<u64>()
                    .map(Some)
                    .map_err(|_| format!("invalid {label} {trimmed:?}"))
            }
        }
        _ => Err(format!("invalid {label}")),
    }
}

fn parse_optional_usize(
    map: &Mapping,
    keys: &[&str],
    label: &str,
) -> Result<Option<usize>, String> {
    parse_optional_u64(map, keys, label)?
        .map(|v| usize::try_from(v).map_err(|_| format!("invalid {label} '{v}'")))
        .transpose()
}

/// Reads an optional scalar string while preserving an explicit empty `""`
/// (`Some(String::new())`) as distinct from an omitted or `null` key (`None`).
fn parse_optional_raw_string(
    map: &Mapping,
    keys: &[&str],
    label: &str,
) -> Result<Option<String>, String> {
    let Some(val) = keys
        .iter()
        .find_map(|k| map.get(*k))
        .filter(|v| !v.is_null())
    else {
        return Ok(None);
    };
    match val {
        Value::String(s) => Ok(Some(tight(s.clone()))),
        Value::Number(n) => Ok(Some(n.to_string())),
        Value::Bool(b) => Ok(Some(b.to_string())),
        _ => Err(format!("invalid {label} (expected a string)")),
    }
}

fn parse_anytls_padding_scheme(map: &Mapping) -> Result<Option<String>, String> {
    let Some(val) = ["padding-scheme", "padding_scheme"]
        .iter()
        .find_map(|k| map.get(*k))
        .filter(|v| !v.is_null())
    else {
        return Ok(None);
    };
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(tight(trimmed.to_owned())))
            }
        }
        Value::Sequence(seq) => {
            if seq.is_empty() {
                return Ok(None);
            }
            let mut lines = Vec::with_capacity(seq.len());
            for item in seq {
                match item {
                    Value::String(s) => lines.push(s.as_str()),
                    _ => return Err("AnyTLS padding-scheme entries must be strings".into()),
                }
            }
            Ok(Some(tight(lines.join("\n"))))
        }
        _ => Err("AnyTLS padding-scheme must be a string or list of rule lines".into()),
    }
}

fn parse_wireguard_reserved(map: &Mapping) -> Result<Option<[u8; 3]>, String> {
    let Some(val) = map.get("reserved").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                egrio_core::parse_wireguard_reserved_base64(trimmed).map(Some)
            }
        }
        Value::Sequence(seq) => {
            if seq.is_empty() {
                return Ok(None);
            }
            if seq.len() != 3 {
                return Err(format!(
                    "WireGuard reserved array must have 3 byte elements (got {})",
                    seq.len()
                ));
            }
            let mut out = [0_u8; 3];
            for (idx, item) in seq.iter().enumerate() {
                out[idx] = match item {
                    Value::Number(n) => n
                        .as_u64()
                        .and_then(|v| u8::try_from(v).ok())
                        .ok_or_else(|| format!("WireGuard reserved[{idx}] out of range 0..=255"))?,
                    Value::String(s) => s.trim().parse::<u8>().map_err(|_| {
                        format!("WireGuard reserved[{idx}] must be an integer 0..=255")
                    })?,
                    _ => {
                        return Err(format!(
                            "WireGuard reserved[{idx}] must be an integer 0..=255"
                        ))
                    }
                };
            }
            Ok(Some(out))
        }
        _ => Err("WireGuard reserved must be a 3-byte array [a, b, c] or Base64".into()),
    }
}

fn parse_wireguard_dns(map: &Mapping) -> Result<Vec<String>, String> {
    let Some(val) = map.get("dns").filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    match val {
        Value::String(s) => Ok(s
            .split(|c: char| c == ',' || c.is_ascii_whitespace())
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(|part| tight(part.to_owned()))
            .collect()),
        Value::Sequence(seq) => {
            let mut out = Vec::with_capacity(seq.len());
            for item in seq {
                match item {
                    Value::String(s) => {
                        let trimmed = s.trim();
                        if !trimmed.is_empty() {
                            out.push(tight(trimmed.to_owned()));
                        }
                    }
                    _ => return Err("WireGuard dns entries must be strings".into()),
                }
            }
            out.shrink_to_fit();
            Ok(out)
        }
        _ => Err("WireGuard dns must be a list of server addresses".into()),
    }
}

/// The id of the policy group named `name`.
pub(crate) fn group_id(name: &str) -> String {
    stable_id("group", name)
}

pub(super) fn group(group: SourceGroup) -> PolicyGroup {
    PolicyGroup {
        id: group_id(&group.name),
        name: group.name,
        kind: group_kind(&group.kind),
        members: group.proxies.into(),
        interval_seconds: group.interval,
        test_url: group.url.map(tight),
        // A choice is Profile state, applied when the profile is composed.
        selected: None,
    }
}

fn protocol(kind: &str) -> ProxyProtocol {
    match kind.to_ascii_lowercase().as_str() {
        "direct" => ProxyProtocol::Direct,
        "reject" => ProxyProtocol::Reject,
        "http" => ProxyProtocol::Http,
        "socks5" => ProxyProtocol::Socks5,
        "ss" | "shadowsocks" => ProxyProtocol::Shadowsocks,
        "vmess" => ProxyProtocol::Vmess,
        "vless" => ProxyProtocol::Vless,
        "trojan" => ProxyProtocol::Trojan,
        "hysteria2" | "hy2" => ProxyProtocol::Hysteria2,
        "anytls" => ProxyProtocol::AnyTls,
        "tuic" => ProxyProtocol::Tuic,
        "openvpn" => ProxyProtocol::OpenVpn,
        "wireguard" | "wg" => ProxyProtocol::WireGuard,
        _ => ProxyProtocol::Unknown,
    }
}

fn group_kind(kind: &str) -> PolicyGroupKind {
    match kind.to_ascii_lowercase().as_str() {
        "select" => PolicyGroupKind::Select,
        "url-test" => PolicyGroupKind::UrlTest,
        "fallback" => PolicyGroupKind::Fallback,
        "load-balance" => PolicyGroupKind::LoadBalance,
        "relay" => PolicyGroupKind::Relay,
        _ => PolicyGroupKind::Unknown,
    }
}

fn port(value: Option<Value>) -> Option<u16> {
    match value {
        Some(Value::Number(number)) => number.as_u64().and_then(|port| u16::try_from(port).ok()),
        Some(Value::String(port)) => port.parse::<u16>().ok(),
        _ => None,
    }
}

fn mapping_to_json(mapping: Mapping) -> JsonValue {
    JsonValue::Object(
        mapping
            .into_iter()
            .filter_map(|(key, value)| key_to_string(key).map(|key| (key, to_json(value))))
            .collect::<JsonMap<_, _>>(),
    )
}

pub(super) fn key_to_string(value: Value) -> Option<String> {
    match value {
        Value::String(value) => Some(tight(value)),
        Value::Number(value) => Some(value.to_string()),
        Value::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}

fn to_json(value: Value) -> JsonValue {
    match value {
        Value::Null => JsonValue::Null,
        Value::Bool(value) => JsonValue::Bool(value),
        Value::Number(value) => {
            if let Some(value) = value.as_i64() {
                JsonValue::Number(JsonNumber::from(value))
            } else if let Some(value) = value.as_u64() {
                JsonValue::Number(JsonNumber::from(value))
            } else if let Some(value) = value.as_f64() {
                JsonNumber::from_f64(value).map_or(JsonValue::Null, JsonValue::Number)
            } else {
                JsonValue::Null
            }
        }
        Value::String(value) => JsonValue::String(tight(value)),
        Value::Sequence(values) => JsonValue::Array(values.into_iter().map(to_json).collect()),
        Value::Mapping(values) => mapping_to_json(values),
        Value::Tagged(tagged) => to_json(tagged.value),
    }
}

/// An id that follows the name, so a choice saved for a group survives a
/// source update that keeps the group.
pub(super) fn stable_id(prefix: &str, name: &str) -> String {
    let slug = name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() {
                ch.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .split('-')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("-");

    let mut hash: u32 = 0x811c_9dc5;
    for byte in name.as_bytes() {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    let suffix = format!("{hash:08x}");

    if slug.is_empty() {
        format!("{prefix}-{suffix}")
    } else {
        format!("{prefix}-{slug}-{suffix}")
    }
}
