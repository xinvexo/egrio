use egrio_core::{RouteRule, RuleKind, RuntimeProfile, TrafficPolicyMode};

pub fn load_profile(runtime_profile_path: Option<String>) -> Result<RuntimeProfile, String> {
    let Some(runtime_profile_path) = runtime_profile_path else {
        return Ok(default_direct_profile());
    };
    let document = std::fs::read_to_string(&runtime_profile_path)
        .map_err(|error| format!("failed to read profile {runtime_profile_path}: {error}"))?;
    serde_json::from_str(&document)
        .map_err(|error| format!("failed to parse profile {runtime_profile_path}: {error}"))
}

pub fn default_direct_profile() -> RuntimeProfile {
    RuntimeProfile {
        dns: Default::default(),
        id: "service-default-direct".into(),
        name: "service-default-direct".into(),
        traffic_policy_mode: TrafficPolicyMode::Rule,
        global_outbound: None,
        proxies: Vec::new(),
        groups: Vec::new(),
        rules: vec![RouteRule {
            kind: RuleKind::Match,
            payload: None,
            outbound: "DIRECT",
            no_resolve: false,
        }]
        .into(),
        rule_sets: Vec::new(),
        geodata: Default::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_json_profile_from_disk_and_defaults_when_absent() {
        let default_profile = load_profile(None).expect("default direct profile loads");
        assert!(default_profile.proxies.is_empty());
        assert_eq!(default_profile.rules.len(), 1);
        assert!(default_profile
            .rules
            .iter()
            .any(|rule| matches!(rule.kind, RuleKind::Match) && rule.outbound == "DIRECT"));

        let path = std::env::temp_dir().join(format!(
            "egrio-profile-handoff-test-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system time after epoch")
                .as_nanos()
        ));
        std::fs::write(
            &path,
            r#"{
  "id": "inline-http-proxy",
  "name": "inline-http-proxy",
  "traffic_policy_mode": "rule",
  "global_outbound": null,
  "proxies": [
    {
      "id": "inline-http-upstream",
      "name": "InlineHttpUpstream",
      "protocol": "http",
      "server": "127.0.0.1",
      "port": 18080,
      "options": {}
    }
  ],
  "groups": [],
  "rules": [
    {
      "kind": "match",
      "payload": null,
      "outbound": "InlineHttpUpstream",
      "no_resolve": false
    }
  ]
}"#,
        )
        .expect("write temp profile");
        let loaded = load_profile(Some(path.display().to_string())).expect("json profile loads");
        let _ = std::fs::remove_file(&path);

        assert_eq!(loaded.proxies.len(), 1);
        assert_eq!(loaded.proxies[0].name, "InlineHttpUpstream");
        assert_eq!(
            loaded.proxies[0].options,
            egrio_core::ProxyNodeOptions::None
        );
        assert!(loaded.rules.iter().any(|rule| {
            matches!(rule.kind, RuleKind::Match) && rule.outbound == "InlineHttpUpstream"
        }));

        let mut typed = RuntimeProfile::new("typed-handoff");
        typed.proxies.push(
            egrio_core::ProxyNode::shadowsocks(
                "ss-1",
                "SS1",
                "198.51.100.1",
                8388,
                egrio_core::ShadowsocksNodeOptions {
                    cipher: "aes-256-gcm".into(),
                    password: "secret".into(),
                    udp: true,
                },
            )
            .with_dialer_proxy("DIRECT")
            .with_test_url("http://www.gstatic.com/generate_204"),
        );
        std::fs::write(&path, serde_json::to_vec_pretty(&typed).unwrap())
            .expect("write typed profile");
        let roundtrip = load_profile(Some(path.display().to_string())).expect("typed json loads");
        let _ = std::fs::remove_file(&path);
        assert_eq!(roundtrip.proxies, typed.proxies);
    }
}
