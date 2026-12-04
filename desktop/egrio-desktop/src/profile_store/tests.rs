use super::*;
use crate::profile_source::{DnsSource, FieldValue};

const SOURCE: &str =
    "# original\nmixed-port: 7890\nipv6: true\nmode: direct\nrules: ['MATCH,DIRECT']\n";

struct Fixture {
    _sources: SourceCacheLease,
    path: PathBuf,
    store: ProfileStore,
}
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("egrio-profile-store-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).unwrap();
        let store = ProfileStore::open_at(&path).unwrap();
        Self {
            _sources: store.parsed.lease(),
            path,
            store,
        }
    }
    fn profile(&self) -> SavedProfileSummary {
        self.store
            .create_profile("Profile".into(), SOURCE.into())
            .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
#[test]
fn previewed_and_rejected_sources_do_not_evict_a_published_parse() {
    let fixture = Fixture::new();
    let store = &fixture.store;
    let saved = fixture.profile();
    for mtu in 0..6 {
        let preview = store
            .prepare_profile_setting(
                &saved.id,
                &saved.source_revision,
                "mixed-port",
                &(8000 + mtu).to_string(),
            )
            .unwrap();
        assert!(store.parsed.get(&preview.source.revision).is_none());
    }
    let rejected = "mode: direct\n# not published\n";
    let result = store.write_source::<()>(|_| {
        let _source = store.parse_new(rejected)?;
        Err(ProfileStoreError::RevisionConflict)
    });
    assert!(result.is_err());
    assert!(store.parsed.get(&content_hash(rejected)).is_none());
    assert!(store.parsed.get(&saved.source_revision).is_some());
}

#[test]
fn editing_releases_the_old_parse_when_the_last_profile_stops_using_it() {
    let fixture = Fixture::new();
    let store = &fixture.store;
    let first = fixture.profile();
    let second = fixture.profile();
    let doc = store.load().unwrap();
    let parsed = store
        .parsed(ProfileStore::record(&doc, &first.id).unwrap())
        .unwrap();
    let old = Arc::downgrade(&parsed);
    drop(parsed);
    store
        .save_profile_source(&first.id, "mode: rule\n".into(), &first.source_revision)
        .unwrap();
    assert!(
        old.upgrade().is_some(),
        "second profile still uses the source"
    );
    store.delete_profile(&second.id).unwrap();
    assert!(old.upgrade().is_none(), "cache releases the last reference");
}

#[test]
fn offline_probes_use_the_saved_dialer_group_choice() {
    let fixture = Fixture::new();
    let store = &fixture.store;
    let source = "proxies:\n  - {name: Exit, type: http, server: exit.test, port: 443, dialer-proxy: Via}\n  - {name: Second, type: http, server: second.test, port: 443}\nproxy-groups:\n  - {name: Via, type: select, proxies: [DIRECT, Second]}\nrules: ['MATCH,DIRECT']\n";
    let saved = store
        .create_profile("probe".into(), format!("ipv6: true\n{source}"))
        .unwrap();
    let first = store.probe_url(&saved.id, "Exit").unwrap().0;
    let group = crate::profile_source::group_id("Via");
    store
        .set_group_selection(&saved.id, &group, "Second")
        .unwrap();
    let (revision, profile) = store.probe_profile_revision(&saved.id).unwrap();
    assert_ne!(first, revision);
    assert_eq!(profile.groups[0].selected.as_deref(), Some("Second"));
    assert!(profile.rules.is_empty());
    assert!(store
        .prepare_probe(&saved.id, "Exit", Some(revision))
        .unwrap()
        .2
        .is_none());
    let (current, _, updated) = store.prepare_probe(&saved.id, "Exit", Some(first)).unwrap();
    assert_eq!(current, revision);
    let (profile, ipv6) = updated.unwrap();
    assert!(ipv6);
    assert_eq!(profile.groups[0].selected.as_deref(), Some("Second"));
}

#[test]
fn network_switches_write_the_source_and_name_its_revision() {
    let fixture = Fixture::new();
    let saved = fixture.profile();
    let preview = fixture
        .store
        .prepare_profile_setting(&saved.id, &saved.source_revision, "ipv6", "false")
        .unwrap();
    assert!(!preview.source.network.ipv6);
    assert_eq!(
        fixture.store.get_profile_source(&saved.id).unwrap().yaml,
        SOURCE
    );
    let parses = || {
        fixture
            .store
            .parsed
            .parses
            .load(std::sync::atomic::Ordering::Relaxed)
    };
    let before_save = parses();
    fixture
        .store
        .save_prepared_setting(&saved.id, &saved.source_revision, preview)
        .unwrap();
    assert_eq!(parses(), before_save);
    let written = fixture.store.get_profile_source(&saved.id).unwrap();
    assert_eq!(written.yaml, SOURCE.replace("ipv6: true", "ipv6: false"));
    assert!(
        !fixture
            .store
            .profile_configuration_snapshot(&saved.id)
            .unwrap()
            .network
            .ipv6
    );
    assert!(matches!(
        fixture
            .store
            .set_profile_setting(&saved.id, &saved.source_revision, "allow-lan", "true"),
        Err(ProfileStoreError::RevisionConflict)
    ));
    fixture
        .store
        .set_profile_setting(&saved.id, &written.source_revision, "allow-lan", "true")
        .unwrap();
    assert_eq!(
        fixture.store.get_profile_source(&saved.id).unwrap().yaml,
        "# original\nallow-lan: true\nmixed-port: 7890\nipv6: false\nmode: direct\nrules: ['MATCH,DIRECT']\n"
    );
}

#[test]
fn the_dns_section_is_written_key_by_key_and_shown_as_written() {
    let fixture = Fixture::new();
    let saved = fixture.profile();
    let shown = || fixture.store.active_network_settings().unwrap().unwrap();
    let yaml = || fixture.store.get_profile_source(&saved.id).unwrap();
    let dns = || {
        let snapshot = fixture.store.profile_configuration_snapshot(&saved.id);
        snapshot.unwrap().profile.dns
    };
    let settings = shown();
    assert_eq!(settings.profile_id, saved.id);
    assert_eq!(settings.source_revision, saved.source_revision);
    assert!(settings.ipv6 && !settings.allow_lan);
    assert_eq!(settings.dns, DnsSource::default());

    // The switch: a source without the section gains it above its lists.
    let enable = |on| [("enable".to_string(), Some(FieldValue::Flag(on)))];
    fixture
        .store
        .edit_profile_dns(&saved.id, &enable(true), &saved.source_revision)
        .unwrap();
    let written = yaml();
    assert_eq!(
        written.yaml,
        SOURCE.replace("mode: direct\n", "mode: direct\ndns:\n  enable: true\n")
    );
    assert!(shown().dns.enable && dns().enabled);
    assert!(matches!(
        fixture
            .store
            .edit_profile_dns(&saved.id, &enable(false), &saved.source_revision),
        Err(ProfileStoreError::RevisionConflict)
    ));

    // What the section may not say is refused in the parser's words, and
    // the source stays.
    let names = |names: &[&str]| {
        Some(FieldValue::Names(
            names.iter().map(|name| name.to_string()).collect(),
        ))
    };
    let refused = fixture
        .store
        .edit_profile_dns(
            &saved.id,
            &[("nameserver".to_string(), names(&["quic://dns.example"]))],
            &written.source_revision,
        )
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains("dns.nameserver: unsupported DNS transport: quic"),
        "{refused}"
    );
    assert_eq!(yaml().yaml, written.yaml);

    fixture
        .store
        .edit_profile_dns(
            &saved.id,
            &[
                (
                    "enhanced-mode".to_string(),
                    Some(FieldValue::Text("fake-ip".into())),
                ),
                (
                    "nameserver".to_string(),
                    names(&["https://dns.example/dns-query", "system"]),
                ),
                (
                    "nameserver-policy".to_string(),
                    Some(FieldValue::Lists(vec![
                        ("*.lan".into(), vec!["192.168.1.1".into()]),
                        ("+.corp.example".into(), vec!["system".into()]),
                    ])),
                ),
            ],
            &written.source_revision,
        )
        .unwrap();
    assert_eq!(
        yaml().yaml,
        SOURCE.replace(
            "mode: direct\n",
            concat!(
                "mode: direct\n",
                "dns:\n",
                "  enable: true\n",
                "  enhanced-mode: fake-ip\n",
                "  nameserver:\n",
                "    - https://dns.example/dns-query\n",
                "    - system\n",
                "  nameserver-policy:\n",
                "    '*.lan': [192.168.1.1]\n",
                "    +.corp.example: [system]\n",
            )
        )
    );
    let settings = shown();
    assert_eq!(settings.dns.enhanced_mode.as_deref(), Some("fake-ip"));
    assert_eq!(
        settings.dns.nameserver,
        ["https://dns.example/dns-query", "system"]
    );
    assert_eq!(
        settings.dns.nameserver_policy,
        [
            ("*.lan".to_string(), vec!["192.168.1.1".to_string()]),
            ("+.corp.example".to_string(), vec!["system".to_string()]),
        ]
    );
    let core = dns();
    assert_eq!(core.enhanced_mode, egrio_core::DnsMode::FakeIp);
    assert_eq!(core.nameservers.len(), 2);
    assert!(core.policies[0].pattern.matches("printer.lan"));
    assert!(core.policies[1].pattern.matches("vpn.corp.example"));

    // Off again, the section keeps what it says.
    fixture
        .store
        .edit_profile_dns(&saved.id, &enable(false), &settings.source_revision)
        .unwrap();
    assert!(yaml()
        .yaml
        .contains("dns:\n  enable: false\n  enhanced-mode: fake-ip\n"));
    assert!(!dns().enabled);
    let off = shown();
    assert_eq!(off.dns.nameserver.len(), 2);

    // A change made while it is off is judged as if it were on.
    let refused = fixture
        .store
        .edit_profile_dns(
            &saved.id,
            &[("default-nameserver".to_string(), names(&["dns.example"]))],
            &off.source_revision,
        )
        .unwrap_err()
        .to_string();
    assert!(refused.contains("dns.default-nameserver"), "{refused}");
    assert_eq!(shown(), off);
}

#[test]
fn manual_save_rejects_stale_or_invalid_source_without_changing_metadata() {
    let fixture = Fixture::new();
    let saved = fixture.profile();
    let before = fs::read(fixture.store.manifest_path()).unwrap();
    assert!(matches!(
        fixture
            .store
            .save_profile_source(&saved.id, SOURCE.into(), "stale-source-hash"),
        Err(ProfileStoreError::RevisionConflict)
    ));
    assert_eq!(fs::read(fixture.store.manifest_path()).unwrap(), before);
    assert!(fixture
        .store
        .save_profile_source(&saved.id, "mixed-port: 0\n".into(), &saved.source_revision)
        .is_err());
    assert_eq!(fs::read(fixture.store.manifest_path()).unwrap(), before);
    assert_eq!(
        fixture.store.get_profile_source(&saved.id).unwrap().yaml,
        SOURCE
    );
}

#[test]
fn a_picked_mode_belongs_to_its_profile_until_the_file_writes_another() {
    let fixture = Fixture::new();
    let a = fixture.profile();
    fixture
        .store
        .set_profile_traffic_policy(&a.id, TrafficPolicyMode::Global, None)
        .unwrap();
    let b = fixture
        .store
        .create_profile("B".into(), "mixed-port: 9876\nmode: direct\n".into())
        .unwrap();
    fixture.store.set_active_profile(&b.id).unwrap();
    let mode = || {
        fixture
            .store
            .active_configuration_snapshot()
            .unwrap()
            .unwrap()
            .profile
            .traffic_policy_mode
    };
    assert_eq!(mode(), TrafficPolicyMode::Direct);
    fixture.store.set_active_profile(&a.id).unwrap();
    assert_eq!(mode(), TrafficPolicyMode::Global);
    // Saving the file with the same mode keeps the pick ...
    let saved = fixture
        .store
        .save_profile_source(&a.id, SOURCE.replace("7890", "7891"), &a.source_revision)
        .unwrap();
    assert_eq!(mode(), TrafficPolicyMode::Global);
    // ... and writing another mode replaces it.
    let source = fixture.store.get_profile_source(&a.id).unwrap().yaml;
    fixture
        .store
        .save_profile_source(
            &a.id,
            source.replace("mode: direct", "mode: rule"),
            &saved.source_revision,
        )
        .unwrap();
    assert_eq!(mode(), TrafficPolicyMode::Rule);
}

/// A document from elsewhere does not open the proxy to the network; one
/// written here, or the switch in the settings, does.
#[test]
fn an_imported_document_keeps_the_listener_local() {
    let fixture = Fixture::new();
    // The head of the template most subscription converters start from.
    let converted = "port: 7890\nsocks-port: 7891\nallow-lan: true  # shared\nmode: Rule\nproxies: ~\nrules: ['MATCH,DIRECT']\n";
    let listens = |id: &str| {
        let snapshot = fixture.store.profile_configuration_snapshot(id).unwrap();
        (
            snapshot.network.allow_lan,
            snapshot.network.listen_addr().unwrap(),
        )
    };

    let imported = fixture
        .store
        .import_profile("Imported".into(), converted.into())
        .unwrap();
    assert_eq!(
        fixture.store.get_profile_source(&imported.id).unwrap().yaml,
        converted.replace("allow-lan: true", "allow-lan: false"),
        "only that key changes, and its comment stays"
    );
    assert_eq!(
        listens(&imported.id),
        (false, "127.0.0.1:7890".parse().unwrap())
    );

    // What it says otherwise is kept as it came.
    let local = fixture
        .store
        .import_profile("Local".into(), SOURCE.into())
        .unwrap();
    assert_eq!(
        fixture.store.get_profile_source(&local.id).unwrap().yaml,
        SOURCE
    );

    // The user's own switch and the user's own document open it.
    fixture
        .store
        .set_profile_setting(
            &imported.id,
            &fixture
                .store
                .get_profile_source(&imported.id)
                .unwrap()
                .source_revision,
            "allow-lan",
            "true",
        )
        .unwrap();
    assert_eq!(
        listens(&imported.id),
        (true, "0.0.0.0:7890".parse().unwrap())
    );
    let authored = fixture
        .store
        .create_profile("Authored".into(), converted.into())
        .unwrap();
    assert!(listens(&authored.id).0);

    // A document the key cannot be rewritten in is refused, not kept open.
    let error = fixture
        .store
        .import_profile("Flow".into(), "{allow-lan: true, mixed-port: 7890}".into())
        .unwrap_err();
    assert!(error.to_string().contains("allow-lan"), "{error}");
}

#[test]
fn shared_source_is_collected_only_after_the_last_profile_releases_it() {
    let fixture = Fixture::new();
    let a = fixture
        .store
        .create_profile("A".into(), SOURCE.into())
        .unwrap();
    let b = fixture
        .store
        .create_profile("B".into(), SOURCE.into())
        .unwrap();
    let path = fixture.store.source_path(&a.source_revision);
    let owned = fixture.store.profile_configuration_snapshot(&a.id).unwrap();
    fixture.store.delete_profile(&a.id).unwrap();
    assert!(path.is_file());
    fixture.store.delete_profile(&b.id).unwrap();
    assert!(!path.exists());
    assert_eq!(owned.profile.traffic_policy_mode, TrafficPolicyMode::Direct);
}

#[test]
fn provider_cache_is_bound_to_its_source_descriptor() {
    let fixture = Fixture::new();
    let source="rule-providers:\n  Block:\n    type: http\n    behavior: domain\n    url: https://example.com/first\nrules: ['RULE-SET,Block,REJECT','MATCH,DIRECT']\n";
    let local = fixture
        .store
        .create_profile("Rules".into(), source.into())
        .unwrap();
    let target = fixture
        .store
        .rule_provider_fetch_target(&local.id, "Block")
        .unwrap();
    fixture
        .store
        .save_rule_provider_content(&local.id, &target, "payload: [example.org]\n", 1)
        .unwrap();
    assert_eq!(
        fixture
            .store
            .active_configuration_snapshot()
            .unwrap()
            .unwrap()
            .profile
            .rule_sets
            .len(),
        1
    );
    let changed = source.replace("/first", "/second");
    fixture
        .store
        .save_profile_source(&local.id, changed, &local.source_revision)
        .unwrap();
    assert!(fixture.store.active_configuration_snapshot().is_err());
    assert_eq!(
        fixture
            .store
            .missing_rule_provider_fetch_targets(&local.id)
            .unwrap()
            .len(),
        1
    );
    assert!(matches!(
        fixture
            .store
            .save_rule_provider_content(&local.id, &target, "payload: [old]\n", 1),
        Err(ProfileStoreError::StaleRefresh)
    ));
}

#[test]
fn unchanged_provider_content_updates_fetch_metadata_without_changing_effective_revision() {
    let fixture = Fixture::new();
    let source = "rule-providers: {Block: {type: http, behavior: domain, url: 'https://example.com/rules'}}\nrules: ['RULE-SET,Block,REJECT','MATCH,DIRECT']\n";
    let profile = fixture
        .store
        .create_profile("Rules".into(), source.into())
        .unwrap();
    let target = fixture
        .store
        .rule_provider_fetch_target(&profile.id, "Block")
        .unwrap();
    assert!(fixture
        .store
        .save_rule_provider_content(&profile.id, &target, "payload: [first.example]\n", 1)
        .unwrap());
    let revision = || {
        fixture
            .store
            .profile_summary_by_id(&profile.id)
            .unwrap()
            .revision
    };
    let before = revision();
    fixture
        .store
        .write(|doc| {
            let record = ProfileStore::record_mut(doc, &profile.id)?;
            record.provider_cache[0].fetched_at_unix = 1;
            Ok(())
        })
        .unwrap();
    assert!(!fixture
        .store
        .save_rule_provider_content(&profile.id, &target, "payload: [first.example]\n", 1)
        .unwrap());
    assert_eq!(revision(), before);
    assert!(
        fixture
            .store
            .rule_provider_fetch_target(&profile.id, "Block")
            .unwrap()
            .fetched_at_unix
            .unwrap()
            > 1
    );
    assert!(fixture
        .store
        .save_rule_provider_content(&profile.id, &target, "payload: [second.example]\n", 1)
        .unwrap());
    assert_ne!(revision(), before);
    assert_eq!(
        fixture
            .store
            .active_configuration_snapshot()
            .unwrap()
            .unwrap()
            .profile
            .rule_sets[0]
            .entries
            .iter()
            .collect::<Vec<_>>(),
        ["second.example"]
    );
}

#[test]
fn a_start_takes_no_rules_until_the_rule_sets_they_name_are_cached() {
    let fixture = Fixture::new();
    let source = "proxies:\n  - {name: Node, type: http, server: example.com, port: 80}\nrule-providers:\n  Used:\n    type: http\n    behavior: domain\n    url: https://example.com/used\nrules: ['RULE-SET,Used,REJECT','MATCH,DIRECT']\n";
    let saved = fixture
        .store
        .create_profile("Start".into(), source.into())
        .unwrap();
    let awaiting = fixture.store.active_start_snapshot().unwrap().unwrap();
    assert!(awaiting.awaiting_rule_sets);
    assert_eq!(awaiting.profile.rules.iter().count(), 0);
    assert!(awaiting.profile.rule_sets.is_empty());
    assert_eq!(awaiting.profile.proxies.len(), 1);

    let missing = fixture
        .store
        .missing_rule_provider_fetch_targets(&saved.id)
        .unwrap();
    fixture
        .store
        .save_rule_provider_content(&saved.id, &missing[0], "payload: [example.org]\n", 1)
        .unwrap();
    let complete = fixture.store.active_start_snapshot().unwrap().unwrap();
    assert!(!complete.awaiting_rule_sets);
    assert_eq!(complete.profile.rules.iter().count(), 2);
    assert_eq!(complete.profile.rule_sets.len(), 1);
    assert_eq!(complete.source_revision, awaiting.source_revision);
}

#[test]
fn runtime_requires_only_referenced_providers_and_reuses_matching_content() {
    let fixture = Fixture::new();
    let source = "rule-providers:\n  Used:\n    type: http\n    behavior: domain\n    url: https://example.com/used\n  Unused:\n    type: file\n    behavior: unsupported\nrules: ['RULE-SET,Used,REJECT','MATCH,DIRECT']\n";
    let saved = fixture
        .store
        .create_profile("Dependencies".into(), source.into())
        .unwrap();
    let missing = fixture
        .store
        .missing_rule_provider_fetch_targets(&saved.id)
        .unwrap();
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].name, "Used");
    assert!(fixture.store.active_configuration_snapshot().is_err());
    assert!(fixture
        .store
        .profile_configuration_snapshot(&saved.id)
        .is_ok());
    fixture
        .store
        .save_rule_provider_content(&saved.id, &missing[0], "payload: [example.org]\n", 1)
        .unwrap();
    assert!(fixture
        .store
        .missing_rule_provider_fetch_targets(&saved.id)
        .unwrap()
        .is_empty());
    let runtime = fixture
        .store
        .active_configuration_snapshot()
        .unwrap()
        .unwrap();
    assert_eq!(runtime.profile.rule_sets.len(), 1);
    assert_eq!(runtime.profile.rule_sets[0].name, "Used");
    let record = ProfileStore::record(&fixture.store.load().unwrap(), &saved.id)
        .unwrap()
        .clone();
    let cache = &record.provider_cache[0];
    fs::remove_file(
        fixture
            .store
            .provider_path(&cache.descriptor_hash, &cache.content_hash),
    )
    .unwrap();
    assert_eq!(
        fixture
            .store
            .missing_rule_provider_fetch_targets(&saved.id)
            .unwrap()
            .len(),
        1
    );
    assert!(fixture.store.active_configuration_snapshot().is_err());
}

/// Cached content belongs to a provider's name, where it is loaded from and
/// what its entries mean: an entry that changes its `interval` keeps the
/// content, one that changes where it is loaded from has none.
#[test]
fn cached_content_follows_where_a_provider_is_loaded_from() {
    let fixture = Fixture::new();
    let source = |provider: &str| {
        format!(
            "rule-providers:\n  Ads: {provider}\nrules: ['RULE-SET,Ads,REJECT','MATCH,DIRECT']\n"
        )
    };
    let saved = fixture
        .store
        .create_profile(
            "Sources".into(),
            source(
                "{type: http, behavior: domain, url: 'https://example.com/ads', interval: 3600}",
            ),
        )
        .unwrap();
    let target = fixture
        .store
        .rule_provider_fetch_target(&saved.id, "Ads")
        .unwrap();
    assert_eq!(
        target.source,
        Some(RuleProviderSource::Http("https://example.com/ads".into()))
    );
    assert_eq!(target.interval, Some(3600));
    fixture
        .store
        .save_rule_provider_content(&saved.id, &target, "payload: [example.org]\n", 1)
        .unwrap();

    let rewritten = |provider: &str| {
        let current = fixture.store.get_profile_source(&saved.id).unwrap();
        fixture
            .store
            .save_profile_source(&saved.id, source(provider), &current.source_revision)
            .unwrap();
        fixture
            .store
            .rule_provider_fetch_target(&saved.id, "Ads")
            .unwrap()
    };
    let sooner =
        rewritten("{type: http, behavior: domain, url: 'https://example.com/ads', interval: 60}");
    assert_eq!(sooner.interval, Some(60));
    assert_eq!(sooner.entry_count, Some(1));
    let moved = rewritten("{type: file, behavior: domain, path: 'https://example.com/ads'}");
    assert_eq!(
        moved.source,
        Some(RuleProviderSource::File("https://example.com/ads".into()))
    );
    assert_eq!(moved.entry_count, None);
    assert_eq!(
        fixture
            .store
            .missing_rule_provider_fetch_targets(&saved.id)
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn rule_edits_determine_the_provider_dependencies() {
    let fixture = Fixture::new();
    let source = "rule-providers:\n  Optional:\n    type: http\n    behavior: domain\n    url: https://example.com/optional\nrules: ['MATCH,DIRECT']\n";
    let saved = fixture
        .store
        .create_profile("Rules".into(), source.into())
        .unwrap();
    assert!(fixture
        .store
        .missing_rule_provider_fetch_targets(&saved.id)
        .unwrap()
        .is_empty());
    assert!(fixture.store.active_configuration_snapshot().is_ok());
    let missing = fixture
        .store
        .add_profile_rule(
            &saved.id,
            "RULE-SET,Optional,REJECT",
            None,
            &saved.source_revision,
        )
        .unwrap();
    assert_eq!(missing.as_deref(), Some("Optional"));
    assert_eq!(
        fixture
            .store
            .missing_rule_provider_fetch_targets(&saved.id)
            .unwrap()
            .len(),
        1
    );
    let rules = fixture.store.profile_rules(&saved.id).unwrap();
    assert_eq!(rules.kind(0).as_deref(), Some("RULE-SET"));
    fixture
        .store
        .delete_profile_rules(
            &saved.id,
            &[ProfileRuleList::rule_id(0)],
            &rules.source_revision,
        )
        .unwrap();
    assert!(fixture
        .store
        .missing_rule_provider_fetch_targets(&saved.id)
        .unwrap()
        .is_empty());
    assert!(fixture
        .store
        .active_configuration_snapshot()
        .unwrap()
        .unwrap()
        .profile
        .rule_sets
        .is_empty());
}

#[test]
fn a_rule_the_app_writes_names_only_what_the_profile_declares() {
    let fixture = Fixture::new();
    let saved = fixture.profile();
    let before = fs::read(fixture.store.manifest_path()).unwrap();
    for line in ["DOMAIN,example.org,Missing", "RULE-SET,Missing,DIRECT"] {
        assert!(fixture
            .store
            .add_profile_rule(&saved.id, line, None, &saved.source_revision)
            .is_err());
    }
    // An alias shares the list with another key; editing it is refused.
    let aliased = fixture
        .store
        .create_profile(
            "Aliased".into(),
            "rules: &shared\n  - MATCH,DIRECT\ncopy: *shared\n".into(),
        )
        .unwrap();
    let before_aliased = fs::read(fixture.store.manifest_path()).unwrap();
    assert!(fixture
        .store
        .delete_profile_rules(&aliased.id, &["rule-0".into()], &aliased.source_revision)
        .is_err());
    assert_eq!(
        fs::read(fixture.store.manifest_path()).unwrap(),
        before_aliased
    );
    assert_ne!(before, before_aliased);
}

#[test]
fn an_undeclared_or_unsupported_required_provider_cannot_silently_fall_through() {
    let fixture = Fixture::new();
    for source in [
        "rules: ['RULE-SET,Missing,DIRECT']",
        "rule-providers: {Missing: {type: http, behavior: unsupported, url: 'https://example.com/rules'}}\nrules: ['RULE-SET,Missing,DIRECT']",
        "rule-providers: {Missing: {type: inline, behavior: domain, payload: []}}\nrules: ['RULE-SET,Missing,DIRECT']",
        "rule-providers: {Missing: {type: file, behavior: domain, url: 'https://example.com/rules'}}\nrules: ['RULE-SET,Missing,DIRECT']",
    ] {
        let saved = fixture.store.create_profile("Invalid dependency".into(), source.into()).unwrap();
        fixture.store.set_active_profile(&saved.id).unwrap();
        assert!(fixture.store.profile_configuration_snapshot(&saved.id).is_ok());
        assert!(fixture.store.missing_rule_provider_fetch_targets(&saved.id).is_err());
        assert!(fixture.store.active_configuration_snapshot().is_err());
    }
}

#[test]
fn profile_deletion_preserves_host_preferences() {
    let fixture = Fixture::new();
    let profile = fixture.profile();
    fixture.store.set_app_setting("ui_theme", "dark").unwrap();
    fixture.store.set_app_setting("log_level", "debug").unwrap();
    fixture.store.delete_profile(&profile.id).unwrap();
    assert_eq!(
        fixture.store.app_setting("ui_theme").unwrap().as_deref(),
        Some("dark")
    );
    assert_eq!(
        fixture.store.app_setting("log_level").unwrap().as_deref(),
        Some("debug")
    );
}

#[test]
fn only_source_changes_move_the_update_time() {
    let fixture = Fixture::new();
    let saved = fixture.profile();
    // Backdated, so a move shows within the same second.
    fixture
        .store
        .write(|document| {
            ProfileStore::record_mut(document, &saved.id)?.updated_at_unix = 0;
            Ok(())
        })
        .unwrap();
    let updated = || fixture.store.list_profiles().unwrap()[0].updated_at_unix;
    fixture.store.rename_profile(&saved.id, "Renamed").unwrap();
    fixture
        .store
        .set_profile_traffic_policy(&saved.id, TrafficPolicyMode::Rule, None)
        .unwrap();
    assert_eq!(updated(), 0);
    fixture
        .store
        .set_profile_setting(&saved.id, &saved.source_revision, "ipv6", "false")
        .unwrap();
    assert!(updated() > 0);
}

#[test]
fn transaction_error_after_preparing_source_does_not_publish_its_pointer() {
    let fixture = Fixture::new();
    let saved = fixture.profile();
    let before = fs::read(fixture.store.manifest_path()).unwrap();
    let raw = SOURCE.replace("7890", "9876");
    let result: Result<(), ProfileStoreError> = fixture.store.write(|document| {
        let record = ProfileStore::record_mut(document, &saved.id)?;
        record.source_content_hash = fixture.store.put_source(&raw)?;
        Err(ProfileStoreError::Configuration(UserError::message(
            "injected pre-commit failure",
        )))
    });
    assert!(result.is_err());
    assert_eq!(fs::read(fixture.store.manifest_path()).unwrap(), before);
    assert_eq!(
        fixture.store.get_profile_source(&saved.id).unwrap().yaml,
        SOURCE
    );
}

#[test]
fn editing_a_rule_rewrites_its_line_in_place() {
    let fixture = Fixture::new();
    let source = "rules: ['DOMAIN,example.org,DIRECT', 'MATCH,DIRECT']\n";
    let profile = fixture
        .store
        .create_profile("Rules".into(), source.into())
        .unwrap();
    let listed = fixture.store.profile_rules(&profile.id).unwrap();
    fixture
        .store
        .update_profile_rule(
            &profile.id,
            &ProfileRuleList::rule_id(1),
            "MATCH,REJECT",
            None,
            &listed.source_revision,
        )
        .unwrap();
    assert_eq!(
        fixture.store.get_profile_source(&profile.id).unwrap().yaml,
        "rules:\n  - DOMAIN,example.org,DIRECT\n  - MATCH,REJECT\n"
    );
    // The ids were listed for the old source.
    assert!(matches!(
        fixture.store.delete_profile_rules(
            &profile.id,
            &[ProfileRuleList::rule_id(1)],
            &listed.source_revision
        ),
        Err(ProfileStoreError::RevisionConflict)
    ));
    let edited = fixture.store.profile_rules(&profile.id).unwrap();
    fixture
        .store
        .delete_profile_rules(
            &profile.id,
            &[ProfileRuleList::rule_id(1)],
            &edited.source_revision,
        )
        .unwrap();
    let after = fixture
        .store
        .profile_configuration_snapshot(&profile.id)
        .unwrap();
    assert_eq!(after.profile.rules.len(), 1);
    assert_eq!(
        after.profile.rules.get(0).map(|rule| rule.kind),
        Some(RuleKind::Domain)
    );
}

/// A rule of a type the Core does not know is listed by the type its source
/// writes, which is the type an edit of it writes back.
#[test]
fn a_rule_of_an_unknown_type_is_listed_by_the_type_it_is_written_with() {
    let fixture = Fixture::new();
    let source = "rules: ['IP-ASN,13335,DIRECT', 'in-port,7890,DIRECT', 'MATCH,DIRECT']\n";
    let profile = fixture
        .store
        .create_profile("Rules".into(), source.into())
        .unwrap();
    let listed = fixture.store.profile_rules(&profile.id).unwrap();
    let kinds: Vec<_> = (0..4).map(|place| listed.kind(place)).collect();
    assert_eq!(
        kinds,
        [
            Some("IP-ASN".to_string()),
            Some("IN-PORT".to_string()),
            Some("MATCH".to_string()),
            None
        ]
    );
    // The Core leaves both out, and the list says so.
    let mut unsupported: Vec<_> = listed.unsupported.keys().copied().collect();
    unsupported.sort_unstable();
    assert_eq!(unsupported, [0, 1]);
    // A rule's id names its place, and only a place the list has.
    assert_eq!(listed.place(&ProfileRuleList::rule_id(2)), Some(2));
    assert_eq!(listed.place(&ProfileRuleList::rule_id(3)), None);
    assert_eq!(listed.place("2"), None);
    // The dialog writes the type it was given, in capitals.
    let edited = listed.rules.get(0).unwrap();
    let line = crate::profile_source::rule_line(
        &listed.kind(0).unwrap(),
        edited.payload,
        "REJECT",
        edited.no_resolve,
    );
    fixture
        .store
        .update_profile_rule(
            &profile.id,
            &ProfileRuleList::rule_id(0),
            &line,
            None,
            &listed.source_revision,
        )
        .unwrap();
    assert_eq!(
        fixture.store.get_profile_source(&profile.id).unwrap().yaml,
        "rules:\n  - IP-ASN,13335,REJECT\n  - in-port,7890,DIRECT\n  - MATCH,DIRECT\n"
    );
}

#[test]
fn reordering_moves_lines_and_a_new_rule_starts_at_the_front() {
    let fixture = Fixture::new();
    let profile = fixture
        .store
        .create_profile(
            "Rules".into(),
            "rules:\n  # mine\n  - DOMAIN,source.example,DIRECT\n  - MATCH,DIRECT\n".into(),
        )
        .unwrap();
    fixture
        .store
        .add_profile_rule(
            &profile.id,
            "DOMAIN,first.example,REJECT",
            None,
            &profile.source_revision,
        )
        .unwrap();
    let listed = fixture.store.profile_rules(&profile.id).unwrap();
    let payloads = |list: &ProfileRuleList| {
        list.rules
            .iter()
            .map(|rule| rule.payload.unwrap_or_default().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(payloads(&listed), ["first.example", "source.example", ""]);
    let ordered = [1, 0, 2].map(ProfileRuleList::rule_id);
    fixture
        .store
        .reorder_profile_rules(&profile.id, &ordered, &listed.source_revision)
        .unwrap();
    assert_eq!(
        fixture.store.get_profile_source(&profile.id).unwrap().yaml,
        "rules:\n  # mine\n  - DOMAIN,source.example,DIRECT\n  - DOMAIN,first.example,REJECT\n  - MATCH,DIRECT\n"
    );
    let after = fixture.store.profile_rules(&profile.id).unwrap();
    fixture
        .store
        .add_profile_rule(
            &profile.id,
            "DOMAIN,second.example,REJECT",
            None,
            &after.source_revision,
        )
        .unwrap();
    assert_eq!(
        payloads(&fixture.store.profile_rules(&profile.id).unwrap()),
        ["second.example", "source.example", "first.example", ""]
    );
}

#[test]
fn rule_set_definitions_replace_stale_entries_and_carry_cache_across_pure_rename() {
    let fixture = Fixture::new();
    let initial = concat!(
        "proxies:\n",
        "  - {name: HK, type: socks5, server: 192.0.2.1, port: 1080}\n",
        "rules:\n",
        "  - MATCH,DIRECT\n",
    );
    let profile = fixture
        .store
        .create_profile("RuleSets".into(), initial.into())
        .unwrap();

    // 1. Adding a RULE-SET rule creates `rule-providers:` right above `rules:`
    // and reports the uncached provider name.
    let ads = RuleSetDefinition::parse(
        None,
        "ads",
        "domain",
        RuleSetSourceInput::Http {
            url: "https://example.com/ads.yaml",
            interval: Some(86400),
        },
    )
    .unwrap();
    let missing = fixture
        .store
        .add_profile_rule(
            &profile.id,
            "RULE-SET,ads,REJECT",
            Some(&ads),
            &profile.source_revision,
        )
        .unwrap();
    assert_eq!(missing.as_deref(), Some("ads"));
    assert_eq!(
        fixture.store.get_profile_source(&profile.id).unwrap().yaml,
        concat!(
            "proxies:\n",
            "  - {name: HK, type: socks5, server: 192.0.2.1, port: 1080}\n",
            "rule-providers:\n",
            "  ads:\n",
            "    type: http\n",
            "    behavior: domain\n",
            "    url: https://example.com/ads.yaml\n",
            "    interval: 86400\n",
            "rules:\n",
            "  - RULE-SET,ads,REJECT\n",
            "  - MATCH,DIRECT\n",
        )
    );

    // Seed cache for `ads`, then rename `ads` -> `ads-v2` without changing URL
    // or behavior: old key disappears (unshared) and cached body carries over.
    let target = fixture
        .store
        .rule_provider_fetch_target(&profile.id, "ads")
        .unwrap();
    fixture
        .store
        .save_rule_provider_content(&profile.id, &target, "payload:\n  - '+.ad.example'\n", 1)
        .unwrap();
    let listed = fixture.store.profile_rules(&profile.id).unwrap();
    let renamed = RuleSetDefinition::parse(
        Some("ads"),
        "ads-v2",
        "domain",
        RuleSetSourceInput::Http {
            url: "https://example.com/ads.yaml",
            interval: None,
        },
    )
    .unwrap();
    let missing_after_rename = fixture
        .store
        .update_profile_rule(
            &profile.id,
            &ProfileRuleList::rule_id(0),
            "RULE-SET,ads-v2,REJECT",
            Some(&renamed),
            &listed.source_revision,
        )
        .unwrap();
    assert_eq!(
        missing_after_rename, None,
        "pure rename reuses cached entries without re-downloading"
    );
    let after_rename = fixture.store.profile_rules(&profile.id).unwrap();
    assert_eq!(after_rename.rule_providers.len(), 1);
    assert_eq!(after_rename.rule_providers[0].name, "ads-v2");
    assert_eq!(after_rename.rule_providers[0].entry_count, Some(1));
    assert_eq!(after_rename.rule_providers[0].interval, None);

    // 2. Updating an existing provider replaces its entry cleanly without
    // retaining stale keys (`format`, old `path`, old `url`), and renaming a
    // selected existing provider removes the old provider key and updates all
    // `RULE-SET` rules referencing it.
    let imported = concat!(
        "rule-providers:\n",
        "  shared:\n",
        "    type: http\n",
        "    behavior: domain\n",
        "    format: yaml # stale key\n",
        "    path: ./ruleset/shared.yaml\n",
        "    url: https://example.com/old.yaml\n",
        "rules:\n",
        "  - RULE-SET,shared,REJECT\n",
        "  - RULE-SET,shared,DIRECT\n",
    );
    let sub = fixture
        .store
        .create_profile("Sub".into(), imported.into())
        .unwrap();
    let old_target = fixture
        .store
        .rule_provider_fetch_target(&sub.id, "shared")
        .unwrap();
    fixture
        .store
        .save_rule_provider_content(&sub.id, &old_target, "payload:\n  - '+.old.example'\n", 1)
        .unwrap();
    let update_in_place = RuleSetDefinition::parse(
        Some("shared"),
        "shared",
        "classical",
        RuleSetSourceInput::Http {
            url: "https://example.com/new.yaml",
            interval: Some(3600),
        },
    )
    .unwrap();
    let missing_changed_url = fixture
        .store
        .update_profile_rule(
            &sub.id,
            &ProfileRuleList::rule_id(0),
            "RULE-SET,shared,REJECT",
            Some(&update_in_place),
            &sub.source_revision,
        )
        .unwrap();
    assert_eq!(missing_changed_url.as_deref(), Some("shared"));
    let updated_yaml = fixture.store.get_profile_source(&sub.id).unwrap().yaml;
    assert!(!updated_yaml.contains("format:"));
    assert!(!updated_yaml.contains("path:"));
    assert!(!updated_yaml.contains("old.yaml"));
    assert!(updated_yaml.contains("url: https://example.com/new.yaml"));

    // Renaming `shared` -> `renamed-set` removes `shared` completely and
    // updates both `RULE-SET` rules to `renamed-set`.
    let sub_listed = fixture.store.profile_rules(&sub.id).unwrap();
    let renamed_shared = RuleSetDefinition::parse(
        Some("shared"),
        "renamed-set",
        "ipcidr",
        RuleSetSourceInput::File {
            path: "~/rules/renamed.yaml",
        },
    )
    .unwrap();
    fixture
        .store
        .update_profile_rule(
            &sub.id,
            &ProfileRuleList::rule_id(0),
            "RULE-SET,renamed-set,REJECT,no-resolve",
            Some(&renamed_shared),
            &sub_listed.source_revision,
        )
        .unwrap();
    let after_shared_rename = fixture.store.profile_rules(&sub.id).unwrap();
    let names: Vec<_> = after_shared_rename
        .rule_providers
        .iter()
        .map(|p| p.name.as_str())
        .collect();
    assert_eq!(names, ["renamed-set"]);
    let rule_payloads: Vec<_> = after_shared_rename
        .rules
        .iter()
        .map(|r| r.payload.unwrap_or_default())
        .collect();
    assert_eq!(rule_payloads, ["renamed-set", "renamed-set"]);
    let renamed_yaml = fixture.store.get_profile_source(&sub.id).unwrap().yaml;
    assert!(!renamed_yaml.contains("shared"));
    assert!(!renamed_yaml.contains("interval:"));

    // 3. Inline rule sets write `payload:` directly, report `missing = None`,
    // materialize straight into `active_configuration_snapshot` without disk
    // cache, and stay out of external `rule_provider_fetch_targets`.
    let inline_entries = vec![
        "DOMAIN-SUFFIX,corp.example".to_string(),
        "IP-CIDR,198.51.100.0/24,no-resolve".to_string(),
    ];
    let inline_def = RuleSetDefinition::parse(
        None,
        "corp-inline",
        "classical",
        RuleSetSourceInput::Inline {
            entries: &inline_entries,
        },
    )
    .unwrap();
    let latest_profile = fixture.store.profile_rules(&profile.id).unwrap();
    let inline_missing = fixture
        .store
        .add_profile_rule(
            &profile.id,
            "RULE-SET,corp-inline,DIRECT",
            Some(&inline_def),
            &latest_profile.source_revision,
        )
        .unwrap();
    assert_eq!(
        inline_missing, None,
        "inline rule sets never need external fetch"
    );
    let inline_listed = fixture.store.profile_rules(&profile.id).unwrap();
    let corp_inline = inline_listed
        .rule_providers
        .iter()
        .find(|p| p.name == "corp-inline")
        .unwrap();
    assert_eq!(corp_inline.entry_count, Some(2));
    assert!(fixture
        .store
        .rule_provider_fetch_targets(&profile.id)
        .unwrap()
        .iter()
        .all(|p| p.name != "corp-inline"));
    fixture.store.set_active_profile(&profile.id).unwrap();
    let active_snap = fixture
        .store
        .active_configuration_snapshot()
        .unwrap()
        .unwrap();
    assert!(active_snap
        .profile
        .rule_sets
        .iter()
        .any(|rs| rs.name == "corp-inline" && rs.entries.len() == 2));

    // 4. Invalid boundary inputs (including malformed inline entries) are rejected outright.
    let empty_entries: Vec<String> = Vec::new();
    let bad_cidr = vec!["not-a-cidr".to_string()];
    let bad_classical = vec!["RULE-SET,nested".to_string()];
    for bad in [
        RuleSetDefinition::parse(
            None,
            "",
            "domain",
            RuleSetSourceInput::Http {
                url: "https://example.com/a",
                interval: None,
            },
        ),
        RuleSetDefinition::parse(
            None,
            "a,b",
            "domain",
            RuleSetSourceInput::Http {
                url: "https://example.com/a",
                interval: None,
            },
        ),
        RuleSetDefinition::parse(
            None,
            "ok",
            "bad",
            RuleSetSourceInput::Http {
                url: "https://example.com/a",
                interval: None,
            },
        ),
        RuleSetDefinition::parse(
            None,
            "ok",
            "domain",
            RuleSetSourceInput::Http {
                url: "http://127.0.0.1/a",
                interval: None,
            },
        ),
        RuleSetDefinition::parse(
            None,
            "ok",
            "domain",
            RuleSetSourceInput::File {
                path: "relative/a.yaml",
            },
        ),
        RuleSetDefinition::parse(
            None,
            "ok",
            "domain",
            RuleSetSourceInput::Http {
                url: "https://example.com/a",
                interval: Some(0),
            },
        ),
        RuleSetDefinition::parse(
            None,
            "ok",
            "domain",
            RuleSetSourceInput::Inline {
                entries: &empty_entries,
            },
        ),
        RuleSetDefinition::parse(
            None,
            "ok",
            "ipcidr",
            RuleSetSourceInput::Inline { entries: &bad_cidr },
        ),
        RuleSetDefinition::parse(
            None,
            "ok",
            "classical",
            RuleSetSourceInput::Inline {
                entries: &bad_classical,
            },
        ),
    ] {
        assert!(bad.is_err(), "expected validation failure for {bad:?}");
    }
    // Colliding with an existing provider when adding a new one is refused,
    // and deleting the last referencing `RULE-SET` rules cleans up the orphaned
    // `rule-providers` entry as well.
    let sub_now = fixture.store.profile_rules(&sub.id).unwrap();
    let collide = RuleSetDefinition::parse(
        None,
        "renamed-set",
        "domain",
        RuleSetSourceInput::Http {
            url: "https://example.com/collide.yaml",
            interval: None,
        },
    )
    .unwrap();
    assert!(fixture
        .store
        .add_profile_rule(
            &sub.id,
            "RULE-SET,renamed-set,REJECT",
            Some(&collide),
            &sub_now.source_revision,
        )
        .is_err());
    fixture
        .store
        .delete_profile_rules(
            &sub.id,
            &[ProfileRuleList::rule_id(0), ProfileRuleList::rule_id(1)],
            &sub_now.source_revision,
        )
        .unwrap();
    assert!(fixture
        .store
        .profile_rules(&sub.id)
        .unwrap()
        .rule_providers
        .is_empty());
}

/// A `RULE-SET` rule saved with the rule set as its entry reads writes the
/// rule alone: the entry keeps its comments, the keys the app does not read
/// and the forms the dialog does not write.
#[test]
fn a_rule_set_saved_as_it_reads_keeps_its_entry_as_written() {
    let fixture = Fixture::new();
    let providers = concat!(
        "x-base: &base {type: http, behavior: domain, interval: 86400}\n",
        "rule-providers:\n",
        "  ads: # from the subscription\n",
        "    type: http\n",
        "    behavior: domain\n",
        "    format: text\n",
        "    path: ./ruleset/ads.txt\n",
        "    url: https://example.com/ads.txt\n",
        "  local:\n",
        "    type: file\n",
        "    behavior: classical\n",
        "    path: ~/rules/local.yaml\n",
        "    interval: 600\n",
        "  flow: {<<: *base, url: 'https://example.com/flow.yaml'}\n",
        "  block:\n",
        "    <<: *base\n",
        "    url: https://example.com/block.yaml\n",
    );
    let profile = fixture
        .store
        .create_profile(
            "As read".into(),
            format!(
                "{providers}rules:\n  - RULE-SET,ads,REJECT\n  - RULE-SET,local,REJECT\n  - RULE-SET,flow,REJECT\n  - RULE-SET,block,REJECT\n"
            ),
        )
        .unwrap();
    let daily = Some(86400);
    let saved = [
        (
            "ads",
            "domain",
            RuleSetSourceInput::Http {
                url: "https://example.com/ads.txt",
                interval: None,
            },
        ),
        (
            "local",
            "classical",
            RuleSetSourceInput::File {
                path: "~/rules/local.yaml",
            },
        ),
        (
            "flow",
            "domain",
            RuleSetSourceInput::Http {
                url: "https://example.com/flow.yaml",
                interval: daily,
            },
        ),
        (
            "block",
            "domain",
            RuleSetSourceInput::Http {
                url: "https://example.com/block.yaml",
                interval: daily,
            },
        ),
    ];
    for (place, (name, behavior, input)) in saved.into_iter().enumerate() {
        let listed = fixture.store.profile_rules(&profile.id).unwrap();
        let definition = RuleSetDefinition::parse(Some(name), name, behavior, input).unwrap();
        fixture
            .store
            .update_profile_rule(
                &profile.id,
                &ProfileRuleList::rule_id(place),
                &format!("RULE-SET,{name},DIRECT"),
                Some(&definition),
                &listed.source_revision,
            )
            .unwrap();
    }
    assert_eq!(
        fixture.store.get_profile_source(&profile.id).unwrap().yaml,
        format!(
            "{providers}rules:\n  - RULE-SET,ads,DIRECT\n  - RULE-SET,local,DIRECT\n  - RULE-SET,flow,DIRECT\n  - RULE-SET,block,DIRECT\n"
        )
    );
}

/// A rule naming a provider the profile does not declare is its author's to
/// fix; the rule dialog still writes the other rules.
#[test]
fn a_rule_naming_an_undeclared_provider_stops_only_its_own_save() {
    let fixture = Fixture::new();
    let profile = fixture
        .store
        .create_profile(
            "Undeclared".into(),
            "rules:\n  - RULE-SET,gone,REJECT\n  - MATCH,DIRECT\n".into(),
        )
        .unwrap();
    let ads = RuleSetDefinition::parse(
        None,
        "ads",
        "domain",
        RuleSetSourceInput::Http {
            url: "https://example.com/ads.yaml",
            interval: None,
        },
    )
    .unwrap();
    let missing = fixture
        .store
        .add_profile_rule(
            &profile.id,
            "RULE-SET,ads,REJECT",
            Some(&ads),
            &profile.source_revision,
        )
        .unwrap();
    assert_eq!(missing.as_deref(), Some("ads"));
    let entries = ["+.corp.example".to_string()];
    let corp = RuleSetDefinition::parse(
        None,
        "corp",
        "domain",
        RuleSetSourceInput::Inline { entries: &entries },
    )
    .unwrap();
    let listed = fixture.store.profile_rules(&profile.id).unwrap();
    let missing = fixture
        .store
        .add_profile_rule(
            &profile.id,
            "RULE-SET,corp,DIRECT",
            Some(&corp),
            &listed.source_revision,
        )
        .unwrap();
    assert_eq!(missing, None);
    let listed = fixture.store.profile_rules(&profile.id).unwrap();
    assert_eq!(listed.rules.get(2).unwrap().payload, Some("gone"));
    assert!(fixture
        .store
        .update_profile_rule(
            &profile.id,
            &ProfileRuleList::rule_id(2),
            "RULE-SET,gone,DIRECT",
            None,
            &listed.source_revision,
        )
        .is_err());
}

#[test]
fn modified_merged_and_malformed_rule_providers_rewrite_or_clean_up_without_silent_collision() {
    let fixture = Fixture::new();
    let initial = concat!(
        "x-base: &base {type: http, behavior: domain, interval: 86400}\n",
        "rule-providers:\n",
        "  block:\n",
        "    <<: *base\n",
        "    url: https://example.com/block.yaml\n",
        "  soon:\n",
        "    type: http\n",
        "    behavior: domain\n",
        "    url: https://example.com/soon.yaml\n",
        "    interval: soon\n",
        "  dead:\n",
        "    type: http\n",
        "    behavior: domain\n",
        "rules:\n",
        "  - RULE-SET,block,REJECT\n",
        "  - RULE-SET,soon,REJECT\n",
        "  - MATCH,DIRECT\n",
    );
    let profile = fixture
        .store
        .create_profile("Merged & malformed".into(), initial.into())
        .unwrap();

    // 1. Changing `block`'s definition replaces the merged block entry whole
    //    instead of failing on `<<: *base`.
    let listed = fixture.store.profile_rules(&profile.id).unwrap();
    let inline_entries = ["+.block.example".to_string()];
    let block_inline = RuleSetDefinition::parse(
        Some("block"),
        "block",
        "domain",
        RuleSetSourceInput::Inline {
            entries: &inline_entries,
        },
    )
    .unwrap();
    fixture
        .store
        .update_profile_rule(
            &profile.id,
            &ProfileRuleList::rule_id(0),
            "RULE-SET,block,DIRECT",
            Some(&block_inline),
            &listed.source_revision,
        )
        .unwrap();

    // 2. A new rule set (`replacing: None`) cannot silently clobber `soon`
    //    while `RULE-SET,soon,REJECT` references it, nor may `rule_set` name
    //    mismatch the written rule.
    let listed = fixture.store.profile_rules(&profile.id).unwrap();
    let clobber_soon = RuleSetDefinition::parse(
        None,
        "soon",
        "domain",
        RuleSetSourceInput::Inline {
            entries: &inline_entries,
        },
    )
    .unwrap();
    assert!(fixture
        .store
        .add_profile_rule(
            &profile.id,
            "RULE-SET,soon,DIRECT",
            Some(&clobber_soon),
            &listed.source_revision,
        )
        .is_err());
    assert!(fixture
        .store
        .add_profile_rule(
            &profile.id,
            "DOMAIN,example.com,DIRECT",
            Some(&block_inline),
            &listed.source_revision,
        )
        .is_err());

    // 3. An unreferenced unusable stub (`dead`) does not block adding a valid
    //    `dead` rule set from the dialog.
    let dead_def = RuleSetDefinition::parse(
        None,
        "dead",
        "domain",
        RuleSetSourceInput::Inline {
            entries: &inline_entries,
        },
    )
    .unwrap();
    fixture
        .store
        .add_profile_rule(
            &profile.id,
            "RULE-SET,dead,DIRECT",
            Some(&dead_def),
            &listed.source_revision,
        )
        .unwrap();

    // 4. Deleting the last rule referencing malformed `soon` removes `soon`
    //    from `rule-providers` too.
    let listed = fixture.store.profile_rules(&profile.id).unwrap();
    assert_eq!(listed.rules.get(2).unwrap().payload, Some("soon"));
    fixture
        .store
        .delete_profile_rules(
            &profile.id,
            &[ProfileRuleList::rule_id(2)],
            &listed.source_revision,
        )
        .unwrap();
    let yaml = fixture.store.get_profile_source(&profile.id).unwrap().yaml;
    assert!(!yaml.contains("soon:"), "{yaml}");
    assert!(!yaml.contains("<<: *base"), "{yaml}");
}

#[test]
fn publication_failure_is_an_io_error_and_cleans_up_the_temp_file() {
    let fixture = Fixture::new();
    let path = fixture.path.join("blocked.json");
    fs::create_dir(&path).unwrap();
    let result = write_text_file(&path, "new");
    assert!(matches!(result, Err(ProfileStoreError::Io(_))));
    assert!(path.is_dir());
    assert_eq!(fs::read_dir(&fixture.path).unwrap().count(), 1);
}

#[test]
fn reads_and_node_choices_compose_from_one_parse_of_the_source() {
    let fixture = Fixture::new();
    let source = "proxies:\n  - { name: a, type: socks5, server: 192.0.2.1, port: 1080 }\n  - { name: b, type: socks5, server: 192.0.2.2, port: 1080 }\nproxy-groups:\n  - { name: Proxy, type: select, proxies: [a, b] }\nrules: ['DOMAIN,a.test,Proxy', 'DOMAIN,b.test,DIRECT', 'MATCH,DIRECT']\n";
    let profile = fixture
        .store
        .create_profile("Parsed".into(), source.into())
        .unwrap();
    let parses = || {
        fixture
            .store
            .parsed
            .parses
            .load(std::sync::atomic::Ordering::Relaxed)
    };
    assert_eq!(parses(), 1);

    let inventory = fixture.store.profile_inventory(&profile.id).unwrap();
    let group = &inventory.groups[0];
    for member in ["a", "b", "a"] {
        fixture
            .store
            .set_group_selection(&profile.id, &group.id, member)
            .unwrap();
    }
    assert!(fixture
        .store
        .set_group_selection(&profile.id, &group.id, "DIRECT")
        .is_err());
    // A choice leaves the source, and the rule ids listed for it, as they were.
    let rules = fixture.store.profile_rules(&profile.id).unwrap();
    assert_eq!(rules.source_revision, profile.source_revision);
    let summary = fixture.store.list_profiles().unwrap().remove(0);
    let effective = fixture
        .store
        .active_configuration_snapshot()
        .unwrap()
        .unwrap();
    assert_eq!(parses(), 1, "every read composed from the first parse");

    assert_eq!(effective.profile.groups[0].selected.as_deref(), Some("a"));
    assert_eq!(summary.rules, effective.profile.rules.len());
    assert_eq!((summary.proxies, summary.groups, summary.rules), (2, 1, 3));
}

/// With more profiles than parsed sources are kept, a listing parses none of
/// them again, and the profile in use is read without a parse after it.
#[test]
fn a_listing_of_many_profiles_parses_none_again() {
    let fixture = Fixture::new();
    let source = |index: usize| {
        format!(
            "proxies:\n  - {{ name: n{index}, type: socks5, server: 192.0.2.1, port: 1080 }}\nrules: ['MATCH,DIRECT']\n"
        )
    };
    let profiles: Vec<_> = (0..6)
        .map(|index| {
            fixture
                .store
                .create_profile(format!("P{index}"), source(index))
                .unwrap()
        })
        .collect();
    // A store opened by another command shares the parsed sources; a new
    // process has none.
    let cold = ProfileStore::open_at(&fixture.path).unwrap();
    let _sources = cold.parsed.lease();
    let parses = |store: &ProfileStore| {
        store
            .parsed
            .parses
            .load(std::sync::atomic::Ordering::Relaxed)
    };
    let active = cold.active_profile().unwrap().unwrap();
    assert_eq!(active.id, profiles[0].id);
    assert_eq!(parses(&cold), 1);
    for _ in 0..3 {
        let listed = cold.list_profiles().unwrap();
        assert_eq!(listed.len(), 6);
        assert!(listed
            .iter()
            .all(|profile| profile.proxies == 1 && profile.rules == 1));
        assert_eq!(parses(&cold), 6, "each of the other five once");
        // The profile in use is still parsed: its nodes are read from it.
        assert_eq!(cold.profile_inventory(&active.id).unwrap().proxies.len(), 1);
        assert_eq!(parses(&cold), 6);
    }
}

const ENTRIES: &str = "\
# mine
proxies:
  - {name: HK, type: socks5, server: hk.example, port: 1080}
  - {name: JP, type: socks5, server: jp.example, port: 1080, dialer-proxy: HK}
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - HK # home
      - JP
      - DIRECT
  - {name: Auto, type: url-test, proxies: [HK, JP], url: 'http://x.test/', interval: 300}
rules:
  - DOMAIN-SUFFIX,example.com,HK
  - MATCH,Proxy
";

struct Entries {
    fixture: Fixture,
    id: String,
}
impl Entries {
    fn new() -> Self {
        let fixture = Fixture::new();
        let id = fixture
            .store
            .create_profile("Profile".into(), ENTRIES.into())
            .unwrap()
            .id;
        Self { fixture, id }
    }
    fn store(&self) -> &ProfileStore {
        &self.fixture.store
    }
    fn revision(&self) -> String {
        self.store()
            .profile_inventory(&self.id)
            .unwrap()
            .source_revision
    }
    fn yaml(&self) -> String {
        self.store().get_profile_source(&self.id).unwrap().yaml
    }
    fn select(&self, group: &str, member: &str) {
        let inventory = self.store().profile_inventory(&self.id).unwrap();
        let group = inventory.groups.iter().find(|g| g.name == group).unwrap();
        self.store()
            .set_group_selection(&self.id, &group.id, member)
            .unwrap();
    }
    fn selected(&self, group: &str) -> Option<String> {
        let snapshot = self
            .store()
            .profile_configuration_snapshot(&self.id)
            .unwrap();
        let group = snapshot.profile.groups.iter().find(|g| g.name == group)?;
        group.selected.clone()
    }
    fn edit(&self, kind: EntryKind, edit: EntryEdit) -> Result<(), ProfileStoreError> {
        self.store()
            .edit_profile_entry(&self.id, kind, &edit, &self.revision())
    }
    fn update(
        &self,
        kind: EntryKind,
        name: &str,
        changes: &[(&str, Option<FieldValue>)],
    ) -> Result<(), ProfileStoreError> {
        let changes = changes
            .iter()
            .map(|(key, change)| (key.to_string(), change.clone()))
            .collect();
        let name = name.to_string();
        self.edit(kind, EntryEdit::Update { name, changes })
    }
    fn delete(&self, kind: EntryKind, name: &str) -> Result<(), ProfileStoreError> {
        self.edit(kind, EntryEdit::Delete { name: name.into() })
    }
    fn add(&self, kind: EntryKind, fields: &[(&str, FieldValue)]) -> Result<(), ProfileStoreError> {
        let fields = fields
            .iter()
            .map(|(key, value)| (key.to_string(), value.clone()))
            .collect();
        self.edit(kind, EntryEdit::Add(fields))
    }
    fn reorder(&self, list: EntryList, order: &[&str]) -> Result<bool, ProfileStoreError> {
        let order: Vec<String> = order.iter().map(|name| name.to_string()).collect();
        self.store()
            .reorder_profile_entries(&self.id, &list, &order, &self.revision())
    }
    fn global_outbound(&self) -> Option<String> {
        let summary = self.store().profile_summary_by_id(&self.id).unwrap();
        summary.global_outbound
    }
}

fn text(value: &str) -> FieldValue {
    FieldValue::Text(value.into())
}

fn refusal(result: Result<(), ProfileStoreError>) -> String {
    match result {
        Err(ProfileStoreError::Configuration(reason)) => reason.to_string(),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn a_renamed_node_is_renamed_wherever_the_profile_names_it() {
    let entries = Entries::new();
    entries.select("Proxy", "HK");
    entries
        .store()
        .set_profile_traffic_policy(&entries.id, TrafficPolicyMode::Global, Some("HK".into()))
        .unwrap();
    entries
        .update(
            EntryKind::Node,
            "HK",
            &[
                ("name", Some(text("HK 1"))),
                ("port", Some(FieldValue::Number(1081))),
            ],
        )
        .unwrap();
    assert_eq!(
        entries.yaml(),
        "\
# mine
proxies:
  - {name: HK 1, type: socks5, server: hk.example, port: 1081}
  - {name: JP, type: socks5, server: jp.example, port: 1080, dialer-proxy: HK 1}
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - HK 1 # home
      - JP
      - DIRECT
  - {name: Auto, type: url-test, proxies: [HK 1, JP], url: 'http://x.test/', interval: 300}
rules:
  - DOMAIN-SUFFIX,example.com,HK 1
  - MATCH,Proxy
"
    );
    assert_eq!(entries.selected("Proxy").as_deref(), Some("HK 1"));
    let snapshot = entries
        .store()
        .profile_configuration_snapshot(&entries.id)
        .unwrap();
    assert_eq!(snapshot.profile.global_outbound.as_deref(), Some("HK 1"));
    // A name in use and a name of nothing are both refused.
    assert_eq!(
        refusal(entries.update(EntryKind::Node, "JP", &[("name", Some(text("Auto")))])),
        "The name 'Auto' is already used"
    );
    assert!(matches!(
        entries.update(EntryKind::Node, "HK", &[("port", None)]),
        Err(ProfileStoreError::NotFound)
    ));
}

#[test]
fn a_renamed_group_keeps_its_choice_and_its_rules() {
    let entries = Entries::new();
    entries.select("Proxy", "JP");
    entries
        .update(
            EntryKind::Group,
            "Proxy",
            &[
                ("name", Some(text("Main"))),
                (
                    "proxies",
                    Some(FieldValue::Names(vec!["JP".into(), "Auto".into()])),
                ),
            ],
        )
        .unwrap();
    let yaml = entries.yaml();
    assert!(
        yaml.contains("  - name: Main\n    type: select\n    proxies:\n      - JP\n      - Auto\n")
    );
    assert!(yaml.contains("  - MATCH,Main\n"));
    assert_eq!(entries.selected("Main").as_deref(), Some("JP"));
    // A group lists neither itself nor what the profile does not have.
    for member in ["Main", "Nowhere"] {
        assert_eq!(
            refusal(entries.update(
                EntryKind::Group,
                "Main",
                &[("proxies", Some(FieldValue::Names(vec![member.into()])))],
            )),
            format!("the group cannot have this member: {member}")
        );
    }
    // The member chosen stays until another is.
    assert_eq!(
        refusal(entries.update(
            EntryKind::Group,
            "Main",
            &[("proxies", Some(FieldValue::Names(vec!["Auto".into()])))],
        )),
        "JP is selected in Main; select another one first"
    );
    // A group that stops being one to choose in drops its choice.
    entries
        .update(
            EntryKind::Group,
            "Main",
            &[("type", Some(text("fallback")))],
        )
        .unwrap();
    assert_eq!(entries.selected("Main"), None);
    assert!(entries
        .store()
        .group_selections(&entries.id)
        .unwrap()
        .is_empty());
}

#[test]
fn a_deleted_entry_leaves_the_groups_and_nothing_else_may_depend_on_it() {
    let entries = Entries::new();
    assert_eq!(
        refusal(entries.delete(EntryKind::Node, "HK")),
        "1 rule routes to HK; change or delete them first"
    );
    assert_eq!(
        refusal(entries.delete(EntryKind::Group, "Proxy")),
        "1 rule routes to Proxy; change or delete them first"
    );
    entries.select("Proxy", "JP");
    assert_eq!(
        refusal(entries.delete(EntryKind::Node, "JP")),
        "JP is selected in Proxy; select another one first"
    );
    entries.select("Proxy", "HK");
    entries.delete(EntryKind::Node, "JP").unwrap();
    entries.delete(EntryKind::Group, "Auto").unwrap();
    assert_eq!(
        entries.yaml(),
        "\
# mine
proxies:
  - {name: HK, type: socks5, server: hk.example, port: 1080}
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - HK # home
      - DIRECT
rules:
  - DOMAIN-SUFFIX,example.com,HK
  - MATCH,Proxy
"
    );
    assert_eq!(entries.selected("Proxy").as_deref(), Some("HK"));

    let entries = Entries::new();
    let rules = entries.store().profile_rules(&entries.id).unwrap();
    entries
        .store()
        .delete_profile_rules(
            &entries.id,
            &[ProfileRuleList::rule_id(0)],
            &rules.source_revision,
        )
        .unwrap();
    assert_eq!(
        refusal(entries.delete(EntryKind::Node, "HK")),
        "JP connects through HK; change it first"
    );
}

#[test]
fn a_new_entry_goes_last_and_must_be_one_the_core_can_use() {
    let entries = Entries::new();
    let node = [
        ("name", text("TW")),
        ("type", text("socks5")),
        ("server", text("tw.example")),
        ("port", FieldValue::Number(1080)),
    ];
    assert_eq!(
        refusal(entries.add(
            EntryKind::Node,
            &[("name", text("HK")), ("type", text("socks5"))]
        )),
        "The name 'HK' is already used"
    );
    assert_eq!(
        refusal(entries.add(EntryKind::Node, &node[..2])),
        "the node has no server address"
    );
    assert_eq!(
        refusal(entries.add(EntryKind::Node, &node[1..])),
        "the entry has no name"
    );
    assert_eq!(entries.yaml(), ENTRIES);
    entries.add(EntryKind::Node, &node).unwrap();
    entries
        .add(
            EntryKind::Group,
            &[
                ("name", text("Video")),
                ("type", text("select")),
                (
                    "proxies",
                    FieldValue::Names(vec!["TW".into(), "Proxy".into()]),
                ),
            ],
        )
        .unwrap();
    assert_eq!(
        entries.yaml(),
        ENTRIES
            .replace(
                "proxy-groups:\n",
                "  - {name: TW, type: socks5, server: tw.example, port: 1080}\nproxy-groups:\n"
            )
            .replace(
                "rules:\n",
                "  - {name: Video, type: select, proxies: [TW, Proxy]}\nrules:\n"
            )
    );
    // An edit names the source it was made for.
    let stale = entries.revision();
    entries.delete(EntryKind::Group, "Video").unwrap();
    let delete = EntryEdit::Delete { name: "TW".into() };
    assert!(matches!(
        entries
            .store()
            .edit_profile_entry(&entries.id, EntryKind::Node, &delete, &stale),
        Err(ProfileStoreError::RevisionConflict)
    ));
    // A node the Core could not use before may still be renamed.
    let unsupported = entries
        .yaml()
        .replace("rules:\n", "rules:\n  - MATCH,V\n")
        .replace(
            "proxy-groups:\n",
            "  - {name: V, type: vmess, server: v.example, port: 443}\nproxy-groups:\n",
        );
    entries
        .store()
        .save_profile_source(&entries.id, unsupported, &entries.revision())
        .unwrap();
    entries
        .update(EntryKind::Node, "V", &[("name", Some(text("V2")))])
        .unwrap();
    assert!(entries.yaml().contains("  - MATCH,V2\n"));
}

#[test]
fn a_group_removed_in_the_editor_takes_its_choice_with_it() {
    let entries = Entries::new();
    entries.select("Proxy", "JP");
    let without = ENTRIES
        .replace(
            "  - name: Proxy\n    type: select\n    proxies:\n      - HK # home\n      - JP\n      - DIRECT\n",
            "",
        )
        .replace("MATCH,Proxy", "MATCH,Auto");
    entries
        .store()
        .save_profile_source(&entries.id, without, &entries.revision())
        .unwrap();
    assert!(entries
        .store()
        .group_selections(&entries.id)
        .unwrap()
        .is_empty());
}

#[test]
fn a_new_order_moves_the_lines_and_chooses_nothing() {
    let entries = Entries::new();
    let members = |group: &str| EntryList::Members(group.into());

    // The nodes' order decides nothing while the profile has a group.
    assert!(!entries.reorder(EntryList::Nodes, &["JP", "HK"]).unwrap());
    assert_eq!(entries.global_outbound(), None);
    // Global mode would use the first group: it stays the one it was.
    assert!(!entries
        .reorder(EntryList::Groups, &["Auto", "Proxy"])
        .unwrap());
    assert_eq!(entries.global_outbound().as_deref(), Some("Proxy"));
    // A Select group without a choice uses its first member, and a
    // url-test group dials by its members' order.
    assert_eq!(entries.selected("Proxy"), None);
    assert!(!entries
        .reorder(members("Proxy"), &["JP", "HK", "DIRECT"])
        .unwrap());
    assert_eq!(entries.selected("Proxy").as_deref(), Some("HK"));
    assert!(entries.reorder(members("Auto"), &["JP", "HK"]).unwrap());
    assert_eq!(entries.selected("Auto"), None);
    assert_eq!(
        entries.yaml(),
        "\
# mine
proxies:
  - {name: JP, type: socks5, server: jp.example, port: 1080, dialer-proxy: HK}
  - {name: HK, type: socks5, server: hk.example, port: 1080}
proxy-groups:
  - {name: Auto, type: url-test, proxies: [JP, HK], url: 'http://x.test/', interval: 300}
  - name: Proxy
    type: select
    proxies:
      - JP
      - HK # home
      - DIRECT
rules:
  - DOMAIN-SUFFIX,example.com,HK
  - MATCH,Proxy
"
    );
    // A choice made stays the one made.
    entries.select("Proxy", "DIRECT");
    entries
        .reorder(members("Proxy"), &["HK", "DIRECT", "JP"])
        .unwrap();
    assert_eq!(entries.selected("Proxy").as_deref(), Some("DIRECT"));

    // An order lists what the list has, each once, for the source it was
    // read from.
    let written = entries.yaml();
    for order in [&["HK"][..], &["HK", "HK"], &["HK", "TW"]] {
        assert_eq!(
            refusal(entries.reorder(EntryList::Nodes, order).map(|_| ())),
            "the new order does not list every entry once"
        );
    }
    assert!(matches!(
        entries.reorder(members("Nowhere"), &[]),
        Err(ProfileStoreError::NotFound)
    ));
    let stale = entries.revision();
    entries.reorder(EntryList::Nodes, &["HK", "JP"]).unwrap();
    assert!(matches!(
        entries.store().reorder_profile_entries(
            &entries.id,
            &EntryList::Nodes,
            &["JP".into(), "HK".into()],
            &stale
        ),
        Err(ProfileStoreError::RevisionConflict)
    ));
    assert_eq!(
        entries.yaml(),
        written
            .replace("  - {name: JP, type: socks5, server: jp.example, port: 1080, dialer-proxy: HK}\n", "")
            .replace("proxy-groups:\n", "  - {name: JP, type: socks5, server: jp.example, port: 1080, dialer-proxy: HK}\nproxy-groups:\n")
    );
}

#[test]
fn without_groups_the_first_node_stays_the_global_outbound() {
    let fixture = Fixture::new();
    let source = "proxies:\n  - {name: A, type: socks5, server: a.example, port: 1080}\n  - {name: B, type: socks5, server: b.example, port: 1080}\n";
    let profile = fixture
        .store
        .create_profile("Nodes".into(), source.into())
        .unwrap();
    fixture
        .store
        .reorder_profile_entries(
            &profile.id,
            &EntryList::Nodes,
            &["B".into(), "A".into()],
            &profile.source_revision,
        )
        .unwrap();
    let summary = fixture.store.profile_summary_by_id(&profile.id).unwrap();
    assert_eq!(summary.global_outbound.as_deref(), Some("A"));
}

#[test]
fn a_nodes_options_are_read_as_the_file_spells_them_for_that_node_alone() {
    let fixture = Fixture::new();
    let yaml = r#"
shared: &tls_defaults
  allow-insecure: true
  servername: merged.example
proxies:
  - <<: *tls_defaults
    name: Hy2Raw
    type: hysteria2
    server: hy2.example
    port: 443
    auth: raw-auth-spelling
    password: 123456
  - name: WsRaw
    type: trojan
    server: ws.example
    port: 443
    password: pw
    network: ws
    ws-opts:
      path: /chat
      headers:
        Host: front.example
        X-Custom: keep-me
"#;
    let saved = fixture
        .store
        .create_profile("RawProjection".into(), yaml.into())
        .unwrap();
    let counted = |counter: &std::sync::atomic::AtomicUsize| {
        counter.load(std::sync::atomic::Ordering::Relaxed)
    };
    let parses = || counted(&fixture.store.parsed.parses);
    let source_reads = || counted(&fixture.store.source_reads);
    let (parses_before, reads_before) = (parses(), source_reads());

    // The inventory is made of the parsed source: the file's text is not
    // read for it, however often it is asked for.
    let inventory = fixture.store.profile_inventory(&saved.id).unwrap();
    fixture.store.profile_inventory(&saved.id).unwrap();
    assert_eq!(source_reads(), reads_before, "the inventory reads no file");
    assert_eq!(parses(), parses_before);
    assert_eq!(inventory.proxies.len(), 2);

    let options = |node: &SavedProxyNode| {
        fixture
            .store
            .proxy_options(&saved.id, &node.id, &inventory.source_revision)
    };
    let hy2 = options(&inventory.proxies[0]).unwrap();
    assert_eq!(source_reads(), reads_before + 1, "one node's options do");
    assert_eq!(parses(), parses_before, "the profile is not parsed again");
    assert_eq!(hy2["auth"], "raw-auth-spelling");
    assert_eq!(hy2["password"], 123456);
    assert_eq!(hy2["allow-insecure"], true);
    assert_eq!(hy2["servername"], "merged.example");
    assert!(!hy2.as_object().unwrap().contains_key("<<"));
    assert!(!hy2.as_object().unwrap().contains_key("name"));
    assert!(!hy2.as_object().unwrap().contains_key("server"));

    let ws = options(&inventory.proxies[1]).unwrap();
    assert_eq!(ws["ws-opts"]["headers"]["X-Custom"], "keep-me");
    assert!(!ws.as_object().unwrap().contains_key("servername"));

    assert!(matches!(
        fixture
            .store
            .proxy_options(&saved.id, "proxy-none", &inventory.source_revision),
        Err(ProfileStoreError::NotFound)
    ));
    // Options are of the file the node was listed from.
    assert!(matches!(
        fixture
            .store
            .proxy_options(&saved.id, &inventory.proxies[0].id, "another-revision"),
        Err(ProfileStoreError::RevisionConflict)
    ));
}

#[test]
fn imported_nodes_keep_their_support_issues_in_the_inventory() {
    let fixture = Fixture::new();
    let yaml = "\
proxies:
  - {name: vpn, type: openvpn}
  - {name: wg, type: wireguard}
  - {name: relay, type: vmess}
  - {name: exit, type: http, server: proxy.example, port: 80, dialer-proxy: relay}
";
    let profile = fixture
        .store
        .import_profile("Issues".into(), yaml.into())
        .unwrap();
    let inventory = fixture.store.profile_inventory(&profile.id).unwrap();
    let rejected: Vec<_> = inventory
        .proxies
        .into_iter()
        .map(|node| node.unsupported.unwrap())
        .collect();
    assert_eq!(
        rejected,
        [
            ProxySupportIssue::OpenVpnMissingConfig,
            ProxySupportIssue::WireGuardMissingAddress,
            ProxySupportIssue::UnsupportedProtocol("vmess".into()),
            ProxySupportIssue::DialerProxyUnusable {
                via: "relay".into(),
                issue: Box::new(ProxySupportIssue::UnsupportedProtocol("vmess".into())),
            },
        ]
    );
}

#[test]
fn inventory_projects_differentiating_protocol_traits_and_udp() {
    let fixture = Fixture::new();
    let yaml = r#"
proxies:
  - name: HK-Reality
    type: vless
    server: hk.example
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    udp: true
    flow: xtls-rprx-vision
    reality-opts:
      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
      short-id: 01ab
  - name: JP-WS
    type: vless
    server: jp.example
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    network: ws
  - name: TW-gRPC
    type: trojan
    server: tw.example
    port: 443
    password: pw
    network: grpc
    udp: true
    reality-opts:
      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
  - name: SS-2022
    type: ss
    server: ss.example
    port: 8388
    cipher: 2022-blake3-aes-256-gcm
    password: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    udp: true
  - name: SS-AEAD
    type: ss
    server: ssa.example
    port: 8388
    cipher: aes-256-gcm
    password: secret
  - name: Hy2-Obfs
    type: hysteria2
    server: hy2.example
    port: 443
    password: secret
    up: 50 Mbps
    down: 200 Mbps
    obfs: salamander
    obfs-password: secret-obfs
  - name: Socks-Hop
    type: socks5
    server: 127.0.0.1
    port: 1080
    tls: true
    dialer-proxy: Hy2-Obfs
  - name: Http-Tls
    type: http
    server: 127.0.0.1
    port: 8080
    tls: true
"#;
    let saved = fixture
        .store
        .create_profile("Traits".into(), yaml.into())
        .unwrap();
    let inv = fixture.store.profile_inventory(&saved.id).unwrap();
    let by_name = |name: &str| inv.proxies.iter().find(|n| n.name == name).unwrap();

    let hk = by_name("HK-Reality");
    assert!(hk.udp);
    assert_eq!(
        hk.traits,
        vec![
            SavedNodeTrait::Transport("TCP".into()),
            SavedNodeTrait::Feature("REALITY".into()),
        ]
    );

    let jp = by_name("JP-WS");
    assert!(!jp.udp);
    assert_eq!(
        jp.traits,
        vec![SavedNodeTrait::Transport("WS".into())],
        "default TLS and flow control are omitted"
    );

    let tw = by_name("TW-gRPC");
    assert!(tw.udp);
    assert_eq!(
        tw.traits,
        vec![
            SavedNodeTrait::Transport("gRPC".into()),
            SavedNodeTrait::Feature("REALITY".into()),
        ]
    );

    let ss22 = by_name("SS-2022");
    assert!(ss22.udp);
    assert!(ss22.traits.is_empty());

    let ssa = by_name("SS-AEAD");
    assert!(!ssa.udp);
    assert!(ssa.traits.is_empty());

    let hy2 = by_name("Hy2-Obfs");
    assert!(hy2.udp);
    assert_eq!(
        hy2.traits,
        vec![SavedNodeTrait::Feature("Salamander".into())]
    );

    let socks = by_name("Socks-Hop");
    assert!(!socks.udp);
    assert!(socks.traits.is_empty());
    assert_eq!(socks.dialer_proxy.as_deref(), Some("Hy2-Obfs"));

    let http = by_name("Http-Tls");
    assert!(!http.udp);
    assert!(http.traits.is_empty());
}

#[test]
fn edit_profile_tun_updates_and_validates_route_exclusions() {
    use crate::profile_source::FieldValue;

    let fixture = Fixture::new();
    let yaml = "# keep header comment\nmixed-port: 7890\nmode: rule\ntun:\n  stack: system\nproxies: []\nrules: []\n";
    let saved = fixture
        .store
        .create_profile("TunEdit".into(), yaml.into())
        .unwrap();
    fixture.store.set_active_profile(&saved.id).unwrap();

    let net = fixture.store.active_network_settings().unwrap().unwrap();
    assert!(net.route_exclude_address.is_empty());

    // Invalid CIDR is rejected without altering the stored source.
    let bad = fixture.store.edit_profile_tun(
        &saved.id,
        &[(
            "route-exclude-address".into(),
            Some(FieldValue::Names(vec!["not-a-cidr".into()])),
        )],
        &net.source_revision,
    );
    assert!(bad.is_err());

    // Valid CIDRs / host IPs write cleanly and preserve other keys under `tun:`.
    fixture
        .store
        .edit_profile_tun(
            &saved.id,
            &[(
                "route-exclude-address".into(),
                Some(FieldValue::Names(vec![
                    "192.168.0.0/16".into(),
                    "100.64.0.0/10".into(),
                ])),
            )],
            &net.source_revision,
        )
        .unwrap();
    let net2 = fixture.store.active_network_settings().unwrap().unwrap();
    assert_eq!(
        net2.route_exclude_address,
        vec!["192.168.0.0/16", "100.64.0.0/10"]
    );
    let raw2 = fixture.store.get_profile_source(&saved.id).unwrap().yaml;
    assert!(raw2.contains("# keep header comment"));
    assert!(raw2.contains("stack: system"));
    assert!(raw2.contains("100.64.0.0/10"));

    // Clearing removes `route-exclude-address` while preserving `stack: system`.
    fixture
        .store
        .edit_profile_tun(
            &saved.id,
            &[("route-exclude-address".into(), None)],
            &net2.source_revision,
        )
        .unwrap();
    let net3 = fixture.store.active_network_settings().unwrap().unwrap();
    assert!(net3.route_exclude_address.is_empty());
    let raw3 = fixture.store.get_profile_source(&saved.id).unwrap().yaml;
    assert!(raw3.contains("stack: system"));
    assert!(!raw3.contains("route-exclude-address"));
}
