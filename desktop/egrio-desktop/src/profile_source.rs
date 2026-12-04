//! The supported subset of the Clash configuration format. A Profile keeps its
//! source verbatim; this module decodes the keys Egrio uses in one pass and
//! ignores the rest, so supporting another key later adds a field to
//! [`SourceDocument`] and reads it from the sources already stored.

use egrio_core::{RuntimeProfile, TrafficPolicyMode};
use serde::{Deserialize, Deserializer};
use serde_yaml::Value;
use sha2::{Digest, Sha256};

use crate::profile_network_settings::{ProfileNetworkConfig, ProfileTunConfig};
use crate::user_error::UserError;

mod dns;
mod edit;
mod nodes;
mod rules;

pub use dns::DnsSource;
pub(crate) use edit::{
    edit_entries, edit_rules, rename_rule_outbound, reorder_entries, set_top_level_scalar,
    EntriesEdit, RulesEdit,
};
pub use edit::{FieldChange, FieldValue};
pub(crate) use nodes::{group_id, raw_proxy_options};
pub(crate) use rules::{
    declared_rule_provider_keys, parse_rule_provider_entries, remove_rule_providers, rule_id,
    rule_index, rule_line, write_rule_set, RuleProvider, NO_CONTENT,
};
pub use rules::{RuleProviderSource, RuleSetDefinition, RuleSetSourceInput};

/// The same fields and validation for streamed YAML and expanded merge keys.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct SourceDocument {
    #[serde(default = "default_mixed_port")]
    mixed_port: u16,
    #[serde(default)]
    allow_lan: bool,
    #[serde(default = "default_bind_address")]
    bind_address: String,
    #[serde(default)]
    ipv6: bool,
    #[serde(
        default,
        deserialize_with = "crate::profile_network_settings::tun_or_default"
    )]
    tun: ProfileTunConfig,
    mode: Option<String>,
    dns: Option<Value>,
    hosts: Option<Value>,
    #[serde(default, deserialize_with = "null_as_default")]
    proxies: Vec<nodes::SourceProxy>,
    #[serde(default, deserialize_with = "null_as_default")]
    proxy_groups: Vec<nodes::SourceGroup>,
    #[serde(default, deserialize_with = "rules::deserialize_source_rules")]
    rules: rules::SourceRules,
    #[serde(default, deserialize_with = "rules::deserialize_providers")]
    rule_providers: Vec<RuleProvider>,
}

fn default_mixed_port() -> u16 {
    7890
}

fn default_bind_address() -> String {
    "*".into()
}

/// A source decoded once. Composition clones its content and adds the
/// Profile's choices instead of decoding the YAML again.
#[derive(Debug)]
pub(crate) struct ParsedSource {
    /// The listener and IPv6 settings; only a key the file omits reads as
    /// the program default.
    pub(crate) network: ProfileNetworkConfig,
    /// The `dns` section as the file writes it, which the settings show;
    /// `content.dns` is what the Core is given of it.
    pub(crate) dns: DnsSource,
    /// The file's `mode`. A mode the user picks takes precedence.
    pub(crate) mode: Option<TrafficPolicyMode>,
    /// The source's nodes, groups, rules and DNS. Identity and mode are
    /// composed and are not meaningful here.
    pub(crate) content: RuntimeProfile,
    /// What the source calls the type of each rule the Core holds as one of
    /// unknown type, by the rule's place in `content.rules`.
    pub(crate) unknown_rule_kinds: std::collections::HashMap<usize, String>,
    pub(crate) rule_providers: Vec<RuleProvider>,
    /// SHA-256 of the source text, which is also its stored content hash.
    pub(crate) revision: String,
}

/// The YAML parse every decoding starts with.
fn parse_yaml(raw: &str) -> Result<Value, serde_yaml::Error> {
    serde_yaml::from_str(raw)
}

/// Where a source stops parsing as YAML: the first error of the parser that
/// decoding uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YamlProblem {
    pub location: Option<YamlLocation>,
    /// The parser's message, without the location.
    pub message: String,
}

/// A place in a source's text: its line and the column in characters, both
/// counted from one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct YamlLocation {
    pub line: usize,
    pub column: usize,
}

/// The source's first YAML error, if it does not parse.
pub fn yaml_problem(raw: &str) -> Option<YamlProblem> {
    let error = parse_yaml(raw).err()?;
    let location = error.location().map(|location| YamlLocation {
        line: location.line(),
        column: location.column(),
    });
    let mut message = error.to_string();
    if let Some(YamlLocation { line, column }) = location {
        message = message.replacen(&format!(" at line {line} column {column}"), "", 1);
    }
    Some(YamlProblem { location, message })
}

/// Whether two sources are the same YAML: both parse, to equal values.
pub fn same_yaml(one: &str, other: &str) -> bool {
    matches!((parse_yaml(one), parse_yaml(other)), (Ok(one), Ok(other)) if one == other)
}

pub(crate) fn parse_source(raw: &str) -> Result<ParsedSource, UserError> {
    let invalid_yaml = |error| UserError::message(format!("invalid profile YAML: {error}"));
    let document: SourceDocument = if raw.contains("<<") {
        let mut value = parse_yaml(raw).map_err(invalid_yaml)?;
        if !value.is_mapping() {
            return Err(UserError::ProfileNotMapping);
        }
        value.apply_merge().map_err(invalid_yaml)?;
        serde_yaml::from_value(value).map_err(invalid_yaml)?
    } else {
        read_source_mapping(raw)?
    };
    let mode = document
        .mode
        .map(|text| match text.trim().to_ascii_lowercase().as_str() {
            "rule" => Ok(TrafficPolicyMode::Rule),
            "global" => Ok(TrafficPolicyMode::Global),
            "direct" => Ok(TrafficPolicyMode::Direct),
            _ => Err(UserError::UnsupportedTrafficMode(text)),
        })
        .transpose()?;
    let network = ProfileNetworkConfig {
        mixed_port: document.mixed_port,
        allow_lan: document.allow_lan,
        bind_address: document.bind_address,
        ipv6: document.ipv6,
        tun: document.tun,
    };
    network.listen_addr()?;
    let dns = DnsSource::read(document.dns.as_ref());
    let mut content = RuntimeProfile::new("");
    content.dns = dns::parse_dns(document.dns)?;
    content.dns.hosts =
        dns::parse_hosts(document.hosts).map_err(crate::user_error::UserError::message)?;
    content.proxies = document.proxies.into_iter().map(nodes::node).collect();
    content.groups = document
        .proxy_groups
        .into_iter()
        .map(nodes::group)
        .collect();
    content.rules = document.rules.rules;
    Ok(ParsedSource {
        network,
        dns,
        mode,
        content,
        unknown_rule_kinds: document.rules.unknown_kinds,
        rule_providers: document.rule_providers,
        revision: format!("{:x}", Sha256::digest(raw.as_bytes())),
    })
}

fn read_source_mapping(raw: &str) -> Result<SourceDocument, UserError> {
    use serde::de::{value::MapAccessDeserializer, IgnoredAny, MapAccess, Visitor};

    struct Mapping<'a>(&'a mut bool);

    impl<'de> Visitor<'de> for Mapping<'_> {
        type Value = SourceDocument;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a profile mapping")
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
            *self.0 = true;
            SourceDocument::deserialize(MapAccessDeserializer::new(map))
        }
    }

    let mut entered = false;
    serde_yaml::Deserializer::from_str(raw)
        .deserialize_map(Mapping(&mut entered))
        .map_err(|error| {
            // Only a failure before entering the mapping needs distinguishing a
            // valid scalar/list from a YAML syntax error. Field errors are final.
            if !entered && serde_yaml::from_str::<IgnoredAny>(raw).is_ok() {
                UserError::ProfileNotMapping
            } else {
                UserError::message(format!("invalid profile YAML: {error}"))
            }
        })
}

/// Makes `changes` to the keys of the source's `dns` section
/// ([`edit::edit_section`]). What the section then says is judged as if it
/// were enabled ([`dns::check_dns_as_enabled`]).
pub(crate) fn edit_dns(
    raw: &str,
    changes: &[FieldChange],
) -> Result<String, crate::user_error::UserError> {
    use crate::user_error::UserError;
    let edited = edit::edit_section(raw, "dns", changes).map_err(UserError::message)?;
    let mut document = parse_yaml(&edited)
        .map_err(|error| UserError::message(format!("invalid profile YAML: {error}")))?;
    document
        .apply_merge()
        .map_err(|error| UserError::message(format!("invalid profile YAML: {error}")))?;
    dns::check_dns_as_enabled(document.get("dns"))?;
    Ok(edited)
}

pub(crate) fn edit_tun(
    raw: &str,
    changes: &[FieldChange],
) -> Result<String, crate::user_error::UserError> {
    use crate::user_error::UserError;
    let edited = edit::edit_section(raw, "tun", changes).map_err(UserError::message)?;
    let mut document = parse_yaml(&edited)
        .map_err(|error| UserError::message(format!("invalid profile YAML: {error}")))?;
    document
        .apply_merge()
        .map_err(|error| UserError::message(format!("invalid profile YAML: {error}")))?;
    if let Some(tun) = document.get("tun").filter(|value| !value.is_null()) {
        serde_yaml::from_value::<crate::profile_network_settings::ProfileTunConfig>(tun.clone())
            .map_err(|error| UserError::message(error.to_string()))?;
    }
    Ok(edited)
}

/// A key written without a value (`proxies:`) is YAML null; Clash reads it as
/// an empty list.
fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[cfg(test)]
pub(crate) fn composed_profile(yaml: &str) -> Result<RuntimeProfile, String> {
    crate::configuration::compose_profile("profile", "Profile", yaml, &Default::default())
        .map(|snapshot| snapshot.profile)
}

#[cfg(test)]
mod tests {
    use super::*;
    use egrio_core::{PolicyGroupKind, ProxyProtocol, RuleKind};

    #[test]
    fn a_yaml_problem_names_its_place_once() {
        assert_eq!(yaml_problem("mixed-port: 7890\nmode: rule\n"), None);
        let problem = yaml_problem("proxies:\n  - name: a\n    type: ss\n   port: 1\n")
            .expect("a misindented key does not parse");
        let location = problem.location.expect("the parser names the place");
        assert_eq!(location.line, 4);
        assert!(
            !problem.message.contains("at line 4"),
            "the place is not repeated: {}",
            problem.message
        );
        let wide = yaml_problem("名字: 节点\nkey: [unclosed\n").expect("an open list");
        assert!(wide.location.is_some_and(|location| location.line >= 2));
    }

    /// A converted subscription accepts a capitalized mode and null lists.
    #[test]
    fn a_converted_subscription_reads_with_its_capitalized_mode() {
        let source = parse_source(concat!(
            "port: 7890\n",
            "socks-port: 7891\n",
            "allow-lan: true\n",
            "mode: Rule\n",
            "log-level: info\n",
            "external-controller: 127.0.0.1:9090\n",
            "proxies: ~\n",
            "proxy-groups: ~\n",
            "rules: ~\n",
        ))
        .expect("a converted subscription");
        assert_eq!(source.mode, Some(TrafficPolicyMode::Rule));
        for (text, mode) in [
            ("GLOBAL", Some(TrafficPolicyMode::Global)),
            (" direct ", Some(TrafficPolicyMode::Direct)),
            ("~", None),
        ] {
            let source = parse_source(&format!("mode: {text}\n")).expect(text);
            assert_eq!(source.mode, mode, "{text}");
        }
        assert_eq!(parse_source("proxies: []\n").unwrap().mode, None);
        let error = parse_source("mode: script\n").expect_err("a mode Egrio has not");
        assert_eq!(
            error,
            crate::user_error::UserError::UnsupportedTrafficMode("script".into())
        );
    }

    #[test]
    fn normalizes_basic_clash_yaml() {
        let yaml = r#"
proxies:
  - name: HK 01
    type: hysteria2
    server: hk.example.com
    port: "443"
    password: secret
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - HK 01
      - DIRECT
rules:
  - DOMAIN-SUFFIX,google.com,Proxy
  - GEOIP,CN,DIRECT,no-resolve
  - MATCH,Proxy
"#;

        let profile = composed_profile(yaml).expect("valid clash profile");

        assert_eq!(profile.proxies.len(), 1);
        assert_eq!(profile.proxies[0].id, nodes::stable_id("proxy", "HK 01"));
        assert!(matches!(
            profile.proxies[0].protocol,
            ProxyProtocol::Hysteria2
        ));
        assert_eq!(profile.proxies[0].port, Some(443));
        assert_eq!(
            profile.proxies[0].options,
            egrio_core::ProxyNodeOptions::Hysteria2(egrio_core::Hysteria2NodeOptions {
                password: "secret".into(),
                ..Default::default()
            })
        );
        assert_eq!(profile.groups.len(), 1);
        assert_eq!(profile.groups[0].members.as_ref(), ["HK 01", "DIRECT"]);
        let rules: Vec<_> = profile.rules.iter().collect();
        assert_eq!(rules.len(), 3);
        assert!(matches!(rules[0].kind, RuleKind::DomainSuffix));
        assert!(rules[1].no_resolve);
        assert!(matches!(rules[2].kind, RuleKind::Match));
    }

    #[test]
    fn an_openvpn_node_names_its_ovpn_file() {
        let profile = composed_profile(
            r#"
proxies:
  - { name: office, type: openvpn, config: ~/vpn/office.ovpn, username: user, password: secret, dialer-proxy: HK 01 }
"#,
        )
        .expect("valid clash profile");
        let node = &profile.proxies[0];
        assert!(matches!(node.protocol, ProxyProtocol::OpenVpn));
        assert_eq!((node.server.as_deref(), node.port), (None, None));
        assert_eq!(
            node.options,
            egrio_core::ProxyNodeOptions::OpenVpn(egrio_core::OpenVpnNodeOptions {
                config: "~/vpn/office.ovpn".into(),
                username: Some("user".into()),
                password: Some("secret".into()),
                udp: true,
            })
        );
        assert_eq!(node.dialer_proxy(), Some("HK 01"));
    }

    #[test]
    fn wireguard_nodes_parse_clash_fields_and_mark_unsupported_extensions() {
        let profile = composed_profile(
            r#"
proxies:
  - name: warp
    type: wireguard
    server: engage.cloudflareclient.com
    port: 2408
    ip: 172.16.0.2/32
    ipv6: 2606:4700:110::2/128
    private-key: "eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHg="
    public-key: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
    preshared-key: "eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXk="
    reserved: [159, 163, 74]
    mtu: 1280
    persistent-keepalive: 25
    dns: [1.1.1.1, 2606:4700:4700::1111]
    remote-dns-resolve: true
    allowed-ips: ['0.0.0.0/0', '::/0']
    dialer-proxy: HK 01
  - name: wg-amnezia
    type: wg
    server: 198.51.100.1
    port: 51820
    ip: 10.0.0.2
    private-key: "eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHg="
    public-key: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
    amnezia-wg-option: { jc: 4 }
  - name: wg-multipeer
    type: wireguard
    ip: 10.0.0.2
    private-key: "eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHg="
    peers:
      - { server: 198.51.100.1, port: 51820, public-key: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=" }
"#,
        )
        .expect("profile loads even with unsupported WireGuard extensions");

        let warp = &profile.proxies[0];
        assert_eq!(warp.protocol, ProxyProtocol::WireGuard);
        assert_eq!(
            (warp.server.as_deref(), warp.port),
            (Some("engage.cloudflareclient.com"), Some(2408))
        );
        assert_eq!(warp.dialer_proxy(), Some("HK 01"));
        assert_eq!(
            egrio_core::option_support_issue(&warp.protocol, &warp.options),
            None
        );
        assert_eq!(
            warp.options,
            egrio_core::ProxyNodeOptions::WireGuard(egrio_core::WireGuardNodeOptions {
                ip: Some("172.16.0.2/32".into()),
                ipv6: Some("2606:4700:110::2/128".into()),
                private_key: "eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHg=".into(),
                public_key: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=".into(),
                pre_shared_key: Some("eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXk=".into()),
                reserved: Some([159, 163, 74]),
                mtu: Some(1280),
                keepalive: Some(25),
                dns: vec!["1.1.1.1".into(), "2606:4700:4700::1111".into()],
                remote_dns_resolve: Some(true),
                udp: true,
            })
        );

        assert!(matches!(
            profile.proxies[1].options,
            egrio_core::ProxyNodeOptions::Unsupported { ref reason }
                if reason.contains("amnezia-wg-option")
        ));
        assert!(matches!(
            profile.proxies[2].options,
            egrio_core::ProxyNodeOptions::Unsupported { ref reason }
                if reason.contains("peers")
        ));
    }

    /// Numeric names and members are accepted without quotes; intervals
    /// also accept quoted numbers.
    #[test]
    fn node_and_group_scalars_read_whichever_way_they_are_written() {
        let profile = composed_profile(
            r#"
proxies:
  - {name: 1, type: ss, server: a.example, port: "443", cipher: aes-128-gcm, password: 123456}
  - {name: 2.5, type: ss, server: b.example, port: 443, cipher: aes-128-gcm, password: p}
proxy-groups:
  - {name: 2024, type: url-test, proxies: [1, 2.5, DIRECT], interval: "300", url: "http://x.test"}
  - {name: Empty, type: select, proxies: ~, interval: ~}
rules:
  - MATCH,2024
"#,
        )
        .expect("weakly typed scalars");
        assert_eq!(profile.proxies[0].name, "1");
        assert_eq!(profile.proxies[0].port, Some(443));
        assert_eq!(
            profile.proxies[0].options,
            egrio_core::ProxyNodeOptions::Shadowsocks(egrio_core::ShadowsocksNodeOptions {
                cipher: "aes-128-gcm".into(),
                password: "123456".into(),
                udp: false,
            })
        );
        assert_eq!(profile.proxies[1].name, "2.5");
        assert_eq!(profile.groups[0].name, "2024");
        assert_eq!(profile.groups[0].members.as_ref(), ["1", "2.5", "DIRECT"]);
        assert_eq!(profile.groups[0].interval_seconds, Some(300));
        assert!(profile.groups[1].members.is_empty());
        assert_eq!(profile.groups[1].interval_seconds, None);

        for (what, yaml) in [
            ("a list for a name", "proxies:\n  - {name: [a], type: ss}\n"),
            (
                "a mapping for a member",
                "proxy-groups:\n  - {name: G, type: select, proxies: [{a: b}]}\n",
            ),
            (
                "an interval that is no number",
                "proxy-groups:\n  - {name: G, type: select, interval: soon}\n",
            ),
            (
                "a negative interval",
                "proxy-groups:\n  - {name: G, type: select, interval: -1}\n",
            ),
        ] {
            assert!(parse_source(yaml).is_err(), "{what}");
        }
    }

    #[test]
    fn merge_keys_share_node_and_group_options() {
        let yaml = r#"
node-defaults: &node { type: socks5, server: 192.0.2.1, udp: true }
group-defaults: &group { type: select, proxies: [a, b] }
proxies:
  - { <<: *node, name: a, port: 1080 }
  - { <<: *node, name: b, port: 1081, udp: false }
proxy-groups:
  - { <<: *group, name: Proxy }
  - { <<: *group, name: Auto, type: url-test, interval: 300 }
"#;
        let source = parse_source(yaml).unwrap();
        let [a, b] = &source.content.proxies[..] else {
            panic!("two nodes")
        };
        assert_eq!(
            (a.server.as_deref(), a.port),
            (Some("192.0.2.1"), Some(1080))
        );
        assert_eq!(
            a.options,
            egrio_core::ProxyNodeOptions::Socks5(egrio_core::Socks5NodeOptions {
                udp: true,
                ..Default::default()
            })
        );
        assert_eq!(
            b.options,
            egrio_core::ProxyNodeOptions::None,
            "an explicit key wins over the merged one"
        );
        let raw_opts = [0, 1].map(|index| raw_proxy_options(yaml, index).unwrap());
        assert_eq!(raw_opts[0]["udp"], true);
        assert_eq!(raw_opts[1]["udp"], false);
        assert!(!raw_opts[0].as_object().unwrap().contains_key("<<"));
        assert_eq!(raw_proxy_options(yaml, 2), None);
        let [proxy, auto] = &source.content.groups[..] else {
            panic!("two groups")
        };
        assert!(matches!(proxy.kind, PolicyGroupKind::Select));
        assert_eq!(proxy.members.as_ref(), ["a", "b"]);
        assert!(matches!(auto.kind, PolicyGroupKind::UrlTest));
        assert_eq!(auto.members.as_ref(), ["a", "b"]);
    }

    #[test]
    fn unsupported_keys_are_ignored_and_empty_sections_are_empty() {
        let source = parse_source(
            "log-level: debug\ntun: { enable: true }\nproxy-providers: { p: { type: http, url: 'https://example.com' } }\nproxies:\nproxy-groups:\nrules:\n",
        )
        .unwrap();
        assert!(source.content.proxies.is_empty());
        assert!(source.content.groups.is_empty());
        assert!(source.content.rules.is_empty());
        assert_eq!(
            parse_source("- not a mapping\n").unwrap_err(),
            UserError::ProfileNotMapping
        );
        assert!(parse_source("rules: ['DOMAIN-SUFFIX,example.com']\n").is_err());
    }

    #[test]
    fn rule_providers_are_read_leniently() {
        let source = parse_source(
            "rule-providers:\n  good: { type: http, behavior: domain, url: 'https://example.com/a.yaml' }\n  local: { type: file, behavior: classical, path: ./b.yaml }\n  broken: [not, a, provider]\n",
        )
        .unwrap();
        let names: Vec<_> = source
            .rule_providers
            .iter()
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(names, ["good", "local"]);
        assert_eq!(
            source.rule_providers[1].source,
            Some(RuleProviderSource::File("./b.yaml".into()))
        );
        assert!(parse_source("rule-providers: [broken]\n")
            .unwrap()
            .rule_providers
            .is_empty());
    }

    /// `type` picks the key the content is read from; an entry without one
    /// is what its keys make it.
    #[test]
    fn a_rule_provider_names_its_content_by_its_type() {
        let source = parse_source(concat!(
            "rule-providers:\n",
            "  remote: { type: HTTP, behavior: domain, url: 'https://example.com/a.yaml', path: ./a.yaml, interval: 86400 }\n",
            "  local: { type: file, behavior: classical, path: ~/rules/b.yaml, url: 'https://example.com/b.yaml', interval: '600' }\n",
            "  bare-url: { behavior: domain, url: 'https://example.com/c.yaml', interval: 0 }\n",
            "  bare-path: { behavior: domain, path: /rules/d.yaml }\n",
            "  inline: { type: inline, behavior: domain, payload: [example.com, '+.corp.test'] }\n",
            "  empty-inline: { type: inline, behavior: domain, payload: [] }\n",
            "  unknown-kind: { type: mrs, behavior: domain, url: 'https://example.com/x.mrs' }\n",
            "  no-url: { type: http, behavior: domain, path: ./e.yaml }\n",
            "  no-path: { type: file, behavior: domain }\n",
            "  soon: { type: http, behavior: domain, url: 'https://example.com/f.yaml', interval: soon }\n",
        ))
        .unwrap();
        let http = |url: &str| Some(RuleProviderSource::Http(url.into()));
        let file = |path: &str| Some(RuleProviderSource::File(path.into()));
        let inline =
            |items: &[&str]| Some(RuleProviderSource::Inline(items.iter().copied().collect()));
        let read: Vec<_> = source
            .rule_providers
            .iter()
            .map(|provider| {
                (
                    provider.name.as_str(),
                    provider.source.clone(),
                    provider.interval,
                )
            })
            .collect();
        assert_eq!(
            read,
            [
                ("remote", http("https://example.com/a.yaml"), Some(86400)),
                ("local", file("~/rules/b.yaml"), None),
                ("bare-url", http("https://example.com/c.yaml"), None),
                ("bare-path", file("/rules/d.yaml"), None),
                ("inline", inline(&["example.com", "+.corp.test"]), None),
                ("empty-inline", None, None),
                ("unknown-kind", None, None),
                ("no-url", None, None),
                ("no-path", None, None),
            ],
            "only a download keeps its interval, and an entry whose interval is no count of seconds is left out like any malformed one"
        );
    }

    #[test]
    fn validates_profile_network_fields_during_import_and_edit() {
        composed_profile(
            "mixed-port: 7890\nallow-lan: true\nbind-address: '::1'\nipv6: true\nproxies: []\nrules: []\n",
        )
        .expect("valid network settings");
        for yaml in [
            "mixed-port: 0\n",
            "mixed-port: 65536\n",
            "mixed-port: -1\n",
            "mixed-port: '7890'\n",
            "allow-lan: 'true'\n",
            "bind-address: localhost\n",
            "ipv6: 1\n",
        ] {
            assert!(
                composed_profile(yaml).is_err(),
                "accepted invalid settings: {yaml}",
            );
        }
    }

    #[test]
    fn keeps_ipv6_in_the_single_global_network_setting() {
        for dns in [
            "",
            "dns:\n  enable: false\n",
            "dns:\n  enable: true\n  nameserver: [https://dns.example/dns-query, system]\n",
        ] {
            let baseline = composed_profile(&format!("{dns}proxies: []\nrules: []\n"))
                .unwrap()
                .dns;
            for (network, enabled) in [
                ("", false),
                ("ipv6: false\n", false),
                ("ipv6: true\n", true),
            ] {
                let yaml = format!("{network}{dns}proxies: []\nrules: []\n");
                let snapshot = crate::configuration::compose_profile(
                    "profile",
                    "Profile",
                    &yaml,
                    &Default::default(),
                )
                .expect("single global policy parses");
                assert_eq!(snapshot.network.ipv6, enabled);
                assert_eq!(
                    snapshot.profile.dns, baseline,
                    "DNS must not acquire a second IPv6 policy"
                );
            }
        }
    }

    #[test]
    fn normalizes_clash_aliases_and_isolates_unsupported_or_invalid_bandwidth_nodes() {
        let yaml = r#"
proxies:
  - name: GoodHy2
    type: hy2
    server: hy2.example.com
    port: 443
    auth: secret-auth
    servername: cdn.example.com
    allow-insecure: "yes"
    fast-open: false
    up: 50
    down: "200 Mbps"
    obfs: salamander
    obfs-password: psk-secret
    dialer-proxy: DIRECT
    test-url: http://cp.cloudflare.com/generate_204
  - name: BadHy2Up
    type: hysteria2
    server: hy2.example.com
    port: 443
    password: secret
    up: "100m"
  - name: BadHy2DownNeg
    type: hysteria2
    server: hy2.example.com
    port: 443
    password: secret
    down: -10
  - name: BadSsPlugin
    type: ss
    server: ss.example.com
    port: 8388
    method: aes-256-gcm
    pass: pw
    plugin: obfs
  - name: BadTrojanNet
    type: trojan
    server: tr.example.com
    port: 443
    password: pw
    network: h2
  - name: BadVlessXudp
    type: vless
    server: vl.example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    udp: true
    xudp: false
  - name: UnsupportedVmess
    type: vmess
    server: vm.example.com
    port: 443
rules:
  - MATCH,GoodHy2
"#;
        let profile =
            composed_profile(yaml).expect("subscription parses despite bad sibling nodes");
        assert_eq!(profile.proxies.len(), 7);

        let good = &profile.proxies[0];
        assert_eq!(egrio_core::proxy_support_issue(&profile, good), None);
        assert_eq!(good.dialer_proxy(), Some("DIRECT"));
        assert_eq!(
            good.test_url(),
            Some("http://cp.cloudflare.com/generate_204")
        );
        assert_eq!(
            good.options,
            egrio_core::ProxyNodeOptions::Hysteria2(egrio_core::Hysteria2NodeOptions {
                password: "secret-auth".into(),
                tls: egrio_core::NodeTlsOptions {
                    server_name: Some("cdn.example.com".into()),
                    insecure: true,
                    alpn: None,
                },
                up: Some("50".into()),
                down: Some("200 Mbps".into()),
                fast_open: false,
                obfs: Some("salamander".into()),
                obfs_password: Some("psk-secret".into()),
            })
        );

        for (idx, expected_substr) in [
            (1, "up"),
            (2, "down"),
            (3, "obfs"),
            (4, "h2"),
            (5, "XUDP"),
            (6, "vmess"),
        ] {
            let node = &profile.proxies[idx];
            assert!(
                matches!(
                    node.options,
                    egrio_core::ProxyNodeOptions::Unsupported { .. }
                        | egrio_core::ProxyNodeOptions::Rejected { .. }
                ),
                "expected rejected node options for {}, got {:?}",
                node.name,
                node.options
            );
            let issue = egrio_core::proxy_support_issue(&profile, node).expect("node issue");
            assert!(
                issue.contains(expected_substr),
                "node {}: expected '{expected_substr}' in '{issue}'",
                node.name
            );
        }
    }

    #[test]
    fn ws_headers_preserve_empty_strings_and_reject_non_scalar_values_with_field_name() {
        let yaml = r#"
proxies:
  - name: WsEmptyHeader
    type: vless
    server: ws.example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    network: ws
    ws-opts:
      path: /ws
      headers:
        X-Flag: ""
        X-Count: 0
  - name: WsListHeader
    type: vless
    server: ws.example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    network: ws
    ws-opts:
      path: /ws
      headers:
        X-List:
          - a
          - b
  - name: WsNullHeader
    type: trojan
    server: ws.example.com
    port: 443
    password: secret
    network: ws
    ws-opts:
      headers:
        X-Empty-Null: ~
"#;
        let profile = composed_profile(yaml).expect("profile parses");
        assert_eq!(profile.proxies.len(), 3);

        let good = &profile.proxies[0];
        assert_eq!(egrio_core::proxy_support_issue(&profile, good), None);
        let egrio_core::ProxyNodeOptions::Vless(vless) = &good.options else {
            panic!("expected Vless options, got {:?}", good.options);
        };
        let egrio_core::NodeTransportOptions::Ws(ws) = &vless.transport else {
            panic!("expected Ws transport, got {:?}", vless.transport);
        };
        assert_eq!(
            ws.headers,
            vec![
                ("X-Flag".to_string(), String::new()),
                ("X-Count".to_string(), "0".to_string()),
            ]
        );

        let list_issue =
            egrio_core::proxy_support_issue(&profile, &profile.proxies[1]).expect("list rejected");
        assert!(
            list_issue.contains("ws-opts.headers.X-List"),
            "expected field name in '{list_issue}'"
        );
        let null_issue =
            egrio_core::proxy_support_issue(&profile, &profile.proxies[2]).expect("null rejected");
        assert!(
            null_issue.contains("ws-opts.headers.X-Empty-Null"),
            "expected field name in '{null_issue}'"
        );
    }

    #[test]
    fn anytls_nodes_parse_pool_padding_and_metadata_fields_and_isolate_unsupported_options() {
        let yaml = r#"
proxies:
  - name: AnyTlsDefaultMeta
    type: anytls
    server: atls.example.com
    port: 8443
    password: secret
    sni: cdn.example.com
    alpn: [h2, http/1.1]
    client-fingerprint: chrome
    udp: true
    idle-session-check-interval: 25
    idle-session-timeout: "45"
    min-idle-session: 2
    padding-scheme:
      - "stop=4"
      - "0=20-30"
      - "1=100-200"
  - name: AnyTlsEmptyMeta
    type: ANYTLS
    server: atls2.example.com
    port: 443
    pass: secret2
    skip-cert-verify: true
    disable-reuse: true
    client-metadata: ""
  - name: BadAnyTlsReality
    type: anytls
    server: atls.example.com
    port: 443
    password: secret
    reality-opts:
      public-key: dGVzdA
  - name: BadAnyTlsShadowTls
    type: anytls
    server: atls.example.com
    port: 443
    password: secret
    shadow-tls-opts:
      password: x
  - name: BadAnyTlsPadding
    type: anytls
    server: atls.example.com
    port: 443
    password: secret
    padding-scheme:
      - "0=30-30"
  - {name: MissingPassword, type: anytls, server: atls.example.com, port: 443}
"#;
        let profile = composed_profile(yaml).expect("AnyTLS profile parses");
        assert_eq!(profile.proxies.len(), 6);

        let p0 = &profile.proxies[0];
        assert_eq!(p0.protocol, ProxyProtocol::AnyTls);
        assert_eq!(egrio_core::proxy_support_issue(&profile, p0), None);
        assert_eq!(
            p0.options,
            egrio_core::ProxyNodeOptions::AnyTls(egrio_core::AnyTlsNodeOptions {
                password: "secret".into(),
                udp: true,
                tls: egrio_core::NodeTlsOptions {
                    server_name: Some("cdn.example.com".into()),
                    insecure: false,
                    alpn: Some(vec!["h2".into(), "http/1.1".into()]),
                },
                idle_session_check_interval: Some(25),
                idle_session_timeout: Some(45),
                min_idle_session: Some(2),
                disable_reuse: false,
                client_metadata: None,
                padding_scheme: Some("stop=4\n0=20-30\n1=100-200".into()),
            })
        );

        let p1 = &profile.proxies[1];
        assert_eq!(egrio_core::proxy_support_issue(&profile, p1), None);
        assert_eq!(
            p1.options,
            egrio_core::ProxyNodeOptions::AnyTls(egrio_core::AnyTlsNodeOptions {
                password: "secret2".into(),
                udp: false,
                tls: egrio_core::NodeTlsOptions {
                    server_name: None,
                    insecure: true,
                    alpn: None,
                },
                idle_session_check_interval: None,
                idle_session_timeout: None,
                min_idle_session: None,
                disable_reuse: true,
                client_metadata: Some(String::new()),
                padding_scheme: None,
            })
        );

        for (idx, needle) in [
            (2, "REALITY"),
            (3, "shadow-tls-opts"),
            (4, "stop="),
            (5, "password is required"),
        ] {
            let issue = egrio_core::proxy_support_issue(&profile, &profile.proxies[idx])
                .expect("expected AnyTLS option rejection");
            assert!(
                issue.contains(needle),
                "proxy[{idx}] expected '{needle}' in '{issue}'"
            );
        }
    }
}
