//! The DNS dialog: the keys of the active profile's `dns` section that Egrio
//! reads, as fields. A list of servers or domains is one text, its parts
//! apart by commas or spaces. The domain policies are rows of domains and
//! the servers that resolve them, in the order they apply: the first row
//! that matches a name decides. A save writes the keys whose fields changed
//! and leaves the section's others as the file has them. Whether the section
//! applies is the settings page's switch, not a field here.

use egrio_core::FakeIpRange;
use egrio_desktop::profile_network_settings::ProfileNetworkSettings;
use egrio_desktop::profile_source::{FieldChange, FieldValue};

use super::entry_form::GAP;
use super::form::{actions, flag, labelled};
use crate::msg::{DnsMsg, Msg};
use crate::node::{
    caption, column, heading, icon_button, list_card, placeholder, row, scroll, select, spacer,
    text_field, Icon, Node,
};
use crate::state::State;

/// How the section answers the names apps ask for: with their addresses, or
/// with addresses of its own that stand for them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsMode {
    RedirHost,
    FakeIp,
}

const MODES: [DnsMode; 2] = [DnsMode::RedirHost, DnsMode::FakeIp];

impl DnsMode {
    /// The mode as a profile spells it.
    fn word(self) -> &'static str {
        match self {
            Self::RedirHost => "redir-host",
            Self::FakeIp => "fake-ip",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::RedirHost => "Redir-Host",
            Self::FakeIp => "Fake-IP",
        }
    }

    /// The mode a section's `enhanced-mode` names, as the profile is read:
    /// in any case, `normal` for real addresses too, and real addresses
    /// where it names none. `None` for a word that is no mode.
    fn read(word: Option<&str>) -> Option<Self> {
        match word.map(|word| word.trim().to_ascii_lowercase()).as_deref() {
            None | Some("redir-host" | "normal") => Some(Self::RedirHost),
            Some("fake-ip") => Some(Self::FakeIp),
            Some(_) => None,
        }
    }
}

/// The fields that hold a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsField {
    Nameserver,
    Direct,
    ProxyServer,
    Bootstrap,
    FakeIpRange,
    FakeIpFilter,
}

/// The fields that are switches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsFlag {
    UseHosts,
    UseSystemHosts,
}

/// A domain policy: the domains, as the key that names them is written, and
/// the servers that resolve the names they match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRow {
    /// Tells the row's controls from the other rows' as rows come and go.
    pub id: u64,
    pub domains: String,
    pub servers: String,
}

impl PolicyRow {
    /// Nothing is typed in the row: it is no policy yet.
    fn blank(&self) -> bool {
        self.domains.trim().is_empty() && listed(&self.servers).is_empty()
    }
}

/// What the fields hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsValues {
    /// `None` where the file names a mode Egrio does not have.
    pub mode: Option<DnsMode>,
    pub nameserver: String,
    pub direct: String,
    pub proxy_server: String,
    pub bootstrap: String,
    pub fake_ip_range: String,
    pub fake_ip_filter: String,
    pub use_hosts: bool,
    pub use_system_hosts: bool,
    /// The domain policies, the one that applies first on top.
    pub policies: Vec<PolicyRow>,
}

impl DnsValues {
    pub fn text(&self, field: DnsField) -> &str {
        match field {
            DnsField::Nameserver => &self.nameserver,
            DnsField::Direct => &self.direct,
            DnsField::ProxyServer => &self.proxy_server,
            DnsField::Bootstrap => &self.bootstrap,
            DnsField::FakeIpRange => &self.fake_ip_range,
            DnsField::FakeIpFilter => &self.fake_ip_filter,
        }
    }

    pub fn set_text(&mut self, field: DnsField, value: String) {
        *match field {
            DnsField::Nameserver => &mut self.nameserver,
            DnsField::Direct => &mut self.direct,
            DnsField::ProxyServer => &mut self.proxy_server,
            DnsField::Bootstrap => &mut self.bootstrap,
            DnsField::FakeIpRange => &mut self.fake_ip_range,
            DnsField::FakeIpFilter => &mut self.fake_ip_filter,
        } = value;
    }

    pub fn flag(&self, flag: DnsFlag) -> bool {
        match flag {
            DnsFlag::UseHosts => self.use_hosts,
            DnsFlag::UseSystemHosts => self.use_system_hosts,
        }
    }

    pub fn set_flag(&mut self, flag: DnsFlag, on: bool) {
        *match flag {
            DnsFlag::UseHosts => &mut self.use_hosts,
            DnsFlag::UseSystemHosts => &mut self.use_system_hosts,
        } = on;
    }

    /// The policies the rows hold, in their order.
    fn policy_lists(&self) -> Vec<(String, Vec<String>)> {
        self.policies
            .iter()
            .filter(|row| !row.blank())
            .map(|row| (row.domains.trim().to_string(), listed(&row.servers)))
            .collect()
    }
}

/// The texts a field lists, apart by commas or spaces.
fn listed(text: &str) -> Vec<String> {
    text.split(|c: char| matches!(c, ',' | '，') || c.is_whitespace())
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect()
}

/// The change of a key that lists texts, where its field lists others than
/// it did. A list emptied takes the key out, which leaves it to the default.
fn list_change(key: &str, now: &str, was: &str) -> Option<FieldChange> {
    let names = listed(now);
    (names != listed(was)).then(|| {
        let value = (!names.is_empty()).then(|| FieldValue::Names(names));
        (key.to_string(), value)
    })
}

/// The dialog's draft of a change to a profile's `dns` section.
#[derive(Debug, Clone, PartialEq)]
pub struct DnsDraft {
    pub profile_id: String,
    /// The version of the file the draft is based on.
    pub source_revision: String,
    /// The section as the dialog opened on it.
    original: DnsValues,
    pub values: DnsValues,
    /// The id the next new policy takes.
    next_policy: u64,
}

impl DnsDraft {
    /// A draft of the `dns` section the profile of `network` has.
    pub fn new(network: &ProfileNetworkSettings) -> Self {
        let dns = &network.dns;
        let policies: Vec<PolicyRow> = (0..)
            .zip(&dns.nameserver_policy)
            .map(|(id, (domains, servers))| PolicyRow {
                id,
                domains: domains.clone(),
                servers: servers.join(", "),
            })
            .collect();
        let values = DnsValues {
            mode: DnsMode::read(dns.enhanced_mode.as_deref()),
            nameserver: dns.nameserver.join(", "),
            direct: dns.direct_nameserver.join(", "),
            proxy_server: dns.proxy_server_nameserver.join(", "),
            bootstrap: dns.default_nameserver.join(", "),
            fake_ip_range: dns.fake_ip_range.clone().unwrap_or_default(),
            fake_ip_filter: dns.fake_ip_filter.join(", "),
            use_hosts: dns.use_hosts,
            use_system_hosts: dns.use_system_hosts,
            policies,
        };
        Self {
            profile_id: network.profile_id.clone(),
            source_revision: network.source_revision.clone(),
            next_policy: values.policies.len() as u64,
            original: values.clone(),
            values,
        }
    }

    /// A new policy, on top: it is in view there, and it applies first.
    pub fn add_policy(&mut self) {
        self.values.policies.insert(
            0,
            PolicyRow {
                id: self.next_policy,
                domains: String::new(),
                servers: String::new(),
            },
        );
        self.next_policy += 1;
    }

    pub fn remove_policy(&mut self, id: u64) {
        self.values.policies.retain(|row| row.id != id);
    }

    pub fn policy(&mut self, id: u64) -> Option<&mut PolicyRow> {
        self.values.policies.iter_mut().find(|row| row.id == id)
    }

    /// Every policy typed in names both its domains and its servers.
    pub fn can_save(&self) -> bool {
        self.values.policies.iter().all(|row| {
            row.blank() || (!row.domains.trim().is_empty() && !listed(&row.servers).is_empty())
        })
    }

    /// What a save changes of the section the dialog opened on: the keys
    /// whose fields read otherwise now, in the order a section gains them.
    /// The fake IP keys are written in that mode only, their fields showing
    /// in no other.
    pub fn changes(&self) -> Vec<FieldChange> {
        let (was, values) = (&self.original, &self.values);
        let mut changes: Vec<FieldChange> = Vec::new();
        if let Some(mode) = values.mode.filter(|mode| Some(*mode) != was.mode) {
            changes.push((
                "enhanced-mode".into(),
                Some(FieldValue::Text(mode.word().into())),
            ));
        }
        for (key, field) in [
            ("default-nameserver", DnsField::Bootstrap),
            ("nameserver", DnsField::Nameserver),
            ("direct-nameserver", DnsField::Direct),
            ("proxy-server-nameserver", DnsField::ProxyServer),
        ] {
            changes.extend(list_change(key, values.text(field), was.text(field)));
        }
        let policies = values.policy_lists();
        if policies != was.policy_lists() {
            changes.push((
                "nameserver-policy".into(),
                (!policies.is_empty()).then(|| FieldValue::Lists(policies)),
            ));
        }
        if values.mode == Some(DnsMode::FakeIp) {
            let range = values.fake_ip_range.trim();
            if range != was.fake_ip_range.trim() {
                changes.push((
                    "fake-ip-range".into(),
                    (!range.is_empty()).then(|| FieldValue::Text(range.into())),
                ));
            }
            changes.extend(list_change(
                "fake-ip-filter",
                &values.fake_ip_filter,
                &was.fake_ip_filter,
            ));
        }
        for (key, flag) in [
            ("use-hosts", DnsFlag::UseHosts),
            ("use-system-hosts", DnsFlag::UseSystemHosts),
        ] {
            if values.flag(flag) != was.flag(flag) {
                changes.push((key.into(), Some(FieldValue::Flag(values.flag(flag)))));
            }
        }
        changes
    }
}

/// The dialog's width. It is wider than an entry's: the mode's row holds
/// three fields, and so the dialog is no taller than the smallest window.
const WIDTH: f64 = 600.0;
/// What a list of servers that names none asks.
const SYSTEM: &str = "system";
/// The height of the policies' list. Three of them or four show whole on
/// every platform, and one more in part where there are more, which scroll.
const POLICIES_HEIGHT: f64 = 148.0;
/// The space the list keeps inside its edges, where what a field draws
/// around itself shows.
const POLICIES_INSET: f64 = 8.0;
/// The width of a policy's domains.
const DOMAINS_WIDTH: f64 = 220.0;
/// What a policy's fields hold, by example.
const POLICY_DOMAINS: &str = "+.example.com";
const POLICY_SERVERS: &str = "223.5.5.5";
/// What a Fake-IP filter holds, by example.
const FAKE_IP_FILTER_EXAMPLE: &str = "*.lan";

/// The dialog on a profile's `dns` section. The fake IP fields come and go
/// with the mode in its row, the pool beside it in the left half and the
/// filter in the right one, so the dialog keeps its size.
pub fn dialog(state: &State, draft: &DnsDraft, pending: bool) -> Node {
    let words = state.text();
    let open = !pending;
    let values = &draft.values;
    let half = (WIDTH - GAP) / 2.0;
    let quarter = (half - GAP) / 2.0;
    let field = |field: DnsField, placeholder: &str| {
        text_field(values.text(field), placeholder, open, move |value| {
            Msg::Dns(DnsMsg::DraftText(field, value))
        })
    };
    let fake_ip = values.mode == Some(DnsMode::FakeIp);

    let selected = values
        .mode
        .and_then(|mode| MODES.iter().position(|listed| *listed == mode));
    let labels = MODES.iter().map(|mode| mode.label().into()).collect();
    let mut mode = vec![labelled(
        words.dns_mode(),
        select(labels, selected, open, |index| {
            Msg::Dns(DnsMsg::DraftMode(MODES[index]))
        }),
    )
    .width(quarter)];
    if fake_ip {
        let range = field(DnsField::FakeIpRange, &FakeIpRange::default().to_string());
        let filter_hint = words.optional_example(FAKE_IP_FILTER_EXAMPLE);
        mode.push(
            labelled(words.dns_fake_ip_range(), range)
                .width(quarter)
                .key("fake-ip-range"),
        );
        mode.push(
            labelled(
                words.dns_fake_ip_filter(),
                field(DnsField::FakeIpFilter, &filter_hint),
            )
            .grow()
            .key("fake-ip-filter"),
        );
    }

    // The servers that answer, and the ones that find them by name.
    let nameserver = row(
        GAP,
        vec![
            labelled(words.dns_nameserver(), field(DnsField::Nameserver, SYSTEM)).width(half),
            labelled(words.dns_bootstrap(), field(DnsField::Bootstrap, SYSTEM)).grow(),
        ],
    );
    let has_policies = values.policies.iter().any(|policy| !policy.blank());
    let direct_hint = if has_policies {
        words.field_dns_direct_policy()
    } else {
        words.field_dns_direct_same()
    };
    let direct = row(
        GAP,
        vec![
            labelled(words.dns_direct(), field(DnsField::Direct, direct_hint)).width(half),
            labelled(
                words.dns_proxy_server(),
                field(DnsField::ProxyServer, SYSTEM),
            )
            .grow(),
        ],
    );

    let dns_flag = |f: DnsFlag, label: &str| {
        flag(label, values.flag(f), open, move |on| {
            Msg::Dns(DnsMsg::DraftFlag(f, on))
        })
    };
    let hosts = row(
        GAP,
        vec![
            dns_flag(DnsFlag::UseHosts, words.dns_use_hosts()).width(half),
            dns_flag(DnsFlag::UseSystemHosts, words.dns_use_system_hosts()).grow(),
        ],
    );

    let policy_domains_hint = words.required_example(POLICY_DOMAINS);
    let policy_servers_hint = words.required_example(POLICY_SERVERS);
    let policy_rows = values
        .policies
        .iter()
        .map(|policy| {
            let id = policy.id;
            row(
                8.0,
                vec![
                    text_field(
                        policy.domains.clone(),
                        policy_domains_hint.clone(),
                        open,
                        move |domains| Msg::Dns(DnsMsg::PolicyDomains(id, domains)),
                    )
                    .width(DOMAINS_WIDTH),
                    text_field(
                        policy.servers.clone(),
                        policy_servers_hint.clone(),
                        open,
                        move |servers| Msg::Dns(DnsMsg::PolicyServers(id, servers)),
                    )
                    .grow(),
                    icon_button(Icon::Delete)
                        .enabled(open)
                        .on_press(Msg::Dns(DnsMsg::RemovePolicy(id)))
                        .tooltip(Some(words.dns_policy_remove().into())),
                ],
            )
            .key(format!("policy-{id}"))
        })
        .collect::<Vec<Node>>();
    // The list is one height with policies and without, so the dialog keeps
    // its size as they come and go.
    let list = if policy_rows.is_empty() {
        placeholder(words.dns_policy_empty(), None)
    } else {
        scroll(column(8.0, policy_rows).padding(POLICIES_INSET, POLICIES_INSET))
    };
    let policies = column(
        6.0,
        vec![
            row(
                8.0,
                vec![
                    caption(words.dns_policy()),
                    spacer(),
                    icon_button(Icon::Add)
                        .enabled(open)
                        .on_press(Msg::Dns(DnsMsg::AddPolicy))
                        .tooltip(Some(words.dns_policy_add().into())),
                ],
            ),
            list_card(list.height(POLICIES_HEIGHT)),
        ],
    )
    .key("policies");

    column(
        14.0,
        vec![
            heading(words.dns_configuration()),
            row(GAP, mode).key("mode"),
            nameserver,
            direct,
            hosts,
            policies,
            actions(
                words,
                None,
                pending,
                draft.can_save(),
                Msg::Dns(DnsMsg::Save),
            ),
        ],
    )
    .width(WIDTH)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::Kind;
    use crate::text::Lang;
    use egrio_desktop::profile_source::DnsSource;

    fn draft_of(dns: DnsSource) -> DnsDraft {
        DnsDraft::new(&ProfileNetworkSettings {
            profile_id: "p".into(),
            source_revision: "s1".into(),
            mixed_port: 7890,
            allow_lan: false,
            bind_address: "*".into(),
            ipv6: false,
            route_exclude_address: Vec::new(),
            dns,
            effective_ipv6: None,
            effective_allow_lan: None,
        })
    }

    fn texts(texts: &[&str]) -> Vec<String> {
        texts.iter().map(|text| text.to_string()).collect()
    }

    fn names(names: &[&str]) -> Option<FieldValue> {
        Some(FieldValue::Names(texts(names)))
    }

    fn change(key: &str, value: Option<FieldValue>) -> FieldChange {
        (key.to_string(), value)
    }

    /// A section in fake IP mode with servers, a filter and two policies.
    fn section() -> DnsSource {
        DnsSource {
            enable: true,
            enhanced_mode: Some("Fake-IP".into()),
            nameserver: texts(&["https://dns.example/dns-query", "223.5.5.5"]),
            direct_nameserver: texts(&["system"]),
            fake_ip_filter: texts(&["*.lan", "+.local"]),
            nameserver_policy: vec![
                ("+.lan".into(), texts(&["192.168.1.1"])),
                (
                    "a.example,+.b.example".into(),
                    texts(&["system", "tls://1.1.1.1"]),
                ),
            ],
            use_hosts: false,
            ..DnsSource::default()
        }
    }

    #[test]
    fn the_fields_show_the_section_and_a_save_writes_the_keys_they_changed() {
        let mut draft = draft_of(section());
        let values = &draft.values;
        assert_eq!(values.mode, Some(DnsMode::FakeIp));
        assert_eq!(
            values.nameserver,
            "https://dns.example/dns-query, 223.5.5.5"
        );
        assert_eq!(
            (values.direct.as_str(), values.bootstrap.as_str()),
            ("system", "")
        );
        assert_eq!(values.fake_ip_filter, "*.lan, +.local");
        assert!(!values.use_hosts && values.use_system_hosts);
        assert_eq!(
            values.policies,
            [
                PolicyRow {
                    id: 0,
                    domains: "+.lan".into(),
                    servers: "192.168.1.1".into()
                },
                PolicyRow {
                    id: 1,
                    domains: "a.example,+.b.example".into(),
                    servers: "system, tls://1.1.1.1".into()
                },
            ]
        );
        assert!(draft.can_save());
        assert!(draft.changes().is_empty(), "nothing changed yet");

        // Typed another way, a list is the list it was.
        let values = &mut draft.values;
        values.set_text(
            DnsField::Nameserver,
            " https://dns.example/dns-query,223.5.5.5 ".into(),
        );
        assert!(draft.changes().is_empty());

        let values = &mut draft.values;
        values.set_text(
            DnsField::Nameserver,
            "223.5.5.5 tls://dns.example，system".into(),
        );
        values.set_text(DnsField::Direct, "  ".into());
        values.set_text(DnsField::Bootstrap, "223.5.5.5".into());
        values.set_text(DnsField::FakeIpRange, " 198.19.0.0/16 ".into());
        values.set_text(DnsField::FakeIpFilter, String::new());
        values.set_flag(DnsFlag::UseHosts, true);
        values.set_flag(DnsFlag::UseSystemHosts, false);
        assert_eq!(
            draft.changes(),
            [
                change("default-nameserver", names(&["223.5.5.5"])),
                change(
                    "nameserver",
                    names(&["223.5.5.5", "tls://dns.example", "system"])
                ),
                change("direct-nameserver", None),
                change(
                    "fake-ip-range",
                    Some(FieldValue::Text("198.19.0.0/16".into()))
                ),
                change("fake-ip-filter", None),
                change("use-hosts", Some(FieldValue::Flag(true))),
                change("use-system-hosts", Some(FieldValue::Flag(false))),
            ]
        );
    }

    #[test]
    fn the_mode_is_written_once_chosen_and_the_fake_ip_keys_only_in_that_mode() {
        // A section that names no mode answers with real addresses, as one
        // that says `normal` does.
        for word in [None, Some("normal"), Some(" Redir-Host ")] {
            let mut draft = draft_of(DnsSource {
                enhanced_mode: word.map(String::from),
                ..DnsSource::default()
            });
            assert_eq!(draft.values.mode, Some(DnsMode::RedirHost), "{word:?}");
            draft
                .values
                .set_text(DnsField::FakeIpRange, "198.19.0.0/16".into());
            assert!(
                draft.changes().is_empty(),
                "the field shows in no such mode"
            );
            draft.values.mode = Some(DnsMode::FakeIp);
            assert_eq!(
                draft.changes(),
                [
                    change("enhanced-mode", Some(FieldValue::Text("fake-ip".into()))),
                    change(
                        "fake-ip-range",
                        Some(FieldValue::Text("198.19.0.0/16".into()))
                    ),
                ]
            );
        }

        // Out of fake IP mode, the section keeps the pool and filter it has.
        let mut draft = draft_of(section());
        draft
            .values
            .set_text(DnsField::FakeIpFilter, "*.home".into());
        draft.values.mode = Some(DnsMode::RedirHost);
        assert_eq!(
            draft.changes(),
            [change(
                "enhanced-mode",
                Some(FieldValue::Text("redir-host".into()))
            )]
        );

        // A word that is no mode shows none chosen until one is.
        let mut draft = draft_of(DnsSource {
            enhanced_mode: Some("mapping".into()),
            ..DnsSource::default()
        });
        assert_eq!(draft.values.mode, None);
        assert!(draft.changes().is_empty());
        draft.values.mode = Some(DnsMode::RedirHost);
        assert_eq!(
            draft.changes(),
            [change(
                "enhanced-mode",
                Some(FieldValue::Text("redir-host".into()))
            )]
        );
    }

    #[test]
    fn policies_are_rows_in_the_order_they_apply() {
        let mut draft = draft_of(section());
        draft.add_policy();
        assert_eq!(
            draft
                .values
                .policies
                .iter()
                .map(|row| row.id)
                .collect::<Vec<_>>(),
            [2, 0, 1],
            "a new policy is on top"
        );
        assert!(
            draft.can_save() && draft.changes().is_empty(),
            "a blank row is none"
        );

        draft.policy(2).unwrap().domains = " +.corp.example ".into();
        assert!(!draft.can_save(), "a policy names its servers");
        draft.policy(2).unwrap().servers = "10.0.0.53 10.0.1.53".into();
        draft.policy(0).unwrap().servers = "192.168.1.1, system".into();
        assert!(draft.can_save());
        let lists = |lists: &[(&str, &[&str])]| {
            let lists = lists
                .iter()
                .map(|(domains, servers)| (domains.to_string(), texts(servers)));
            Some(FieldValue::Lists(lists.collect()))
        };
        assert_eq!(
            draft.changes(),
            [change(
                "nameserver-policy",
                lists(&[
                    ("+.corp.example", &["10.0.0.53", "10.0.1.53"]),
                    ("+.lan", &["192.168.1.1", "system"]),
                    ("a.example,+.b.example", &["system", "tls://1.1.1.1"]),
                ])
            )]
        );

        draft.remove_policy(2);
        draft.remove_policy(0);
        assert_eq!(
            draft.changes(),
            [change(
                "nameserver-policy",
                lists(&[("a.example,+.b.example", &["system", "tls://1.1.1.1"])])
            )]
        );
        draft.remove_policy(1);
        assert_eq!(
            draft.changes(),
            [change("nameserver-policy", None)],
            "the last policy takes the key with it"
        );
        draft.add_policy();
        assert_eq!(draft.values.policies[0].id, 3, "an id is used once");
    }

    #[test]
    fn the_fake_ip_fields_come_and_go_in_the_row_of_the_mode() {
        let state = State::new(Lang::En);
        let mut draft = draft_of(section());
        let fake_ip = dialog(&state, &draft, false);
        let keys = |tree: &Node| -> Vec<Option<String>> {
            let mode = tree.find_key("mode").expect("the mode's row");
            mode.children
                .iter()
                .map(|field| field.key.clone())
                .collect()
        };
        assert_eq!(
            keys(&fake_ip),
            [
                None,
                Some("fake-ip-range".into()),
                Some("fake-ip-filter".into())
            ]
        );

        draft.values.mode = Some(DnsMode::RedirHost);
        let real = dialog(&state, &draft, false);
        assert_eq!(keys(&real), [None]);
        assert_eq!(
            real.children.len(),
            fake_ip.children.len(),
            "the dialog keeps its rows"
        );

        // The policies are keyed rows in a list of one height, which a
        // section without policies keeps.
        let list = |tree: &Node| {
            let policies = tree.find_key("policies").expect("the policies");
            policies.children[1].children[0].clone()
        };
        let rows = list(&real);
        assert!(matches!(rows.kind, Kind::Scroll));
        let keys: Vec<Option<&str>> = rows.children[0]
            .children
            .iter()
            .map(|row| row.key.as_deref())
            .collect();
        assert_eq!(keys, [Some("policy-0"), Some("policy-1")]);

        draft.remove_policy(0);
        draft.remove_policy(1);
        let none = list(&dialog(&state, &draft, false));
        assert!(matches!(none.kind, Kind::Placeholder(_)));
        assert_eq!(none.attrs.height, rows.attrs.height);
        assert_eq!(none.attrs.height, Some(POLICIES_HEIGHT));
    }

    #[test]
    fn a_running_save_holds_the_fields() {
        let state = State::new(Lang::En);
        let draft = draft_of(section());
        fn fields(node: &Node, enabled: &mut Vec<bool>) {
            match &node.kind {
                Kind::TextField(field) => enabled.push(field.enabled),
                Kind::Select(select) => enabled.push(select.enabled),
                Kind::Switch(switch) => enabled.push(switch.enabled),
                _ => {}
            }
            for child in &node.children {
                fields(child, enabled);
            }
        }
        let enabled = |pending| {
            let mut enabled = Vec::new();
            fields(&dialog(&state, &draft, pending), &mut enabled);
            enabled
        };
        assert!(enabled(false).iter().all(|enabled| *enabled));
        assert!(enabled(true).iter().all(|enabled| !*enabled));
    }

    #[test]
    fn placeholders_distinguish_defaults_optional_and_required_fields() {
        fn placeholders(node: &Node, out: &mut Vec<String>) {
            if let Kind::TextField(field) = &node.kind {
                out.push(field.placeholder.clone());
            }
            for child in &node.children {
                placeholders(child, out);
            }
        }
        let state = State::new(Lang::En);
        let mut draft = draft_of(section());
        let mut ph = Vec::new();
        placeholders(&dialog(&state, &draft, false), &mut ph);
        assert!(
            ph.iter().all(|p| !p.is_empty()),
            "no empty placeholders: {ph:?}"
        );
        assert!(ph.contains(&"198.18.0.0/16".into()));
        assert!(ph.contains(&"Optional, e.g. *.lan".into()));
        assert!(ph.contains(&"Same as policies / nameservers".into()));
        assert!(ph.contains(&"Required, e.g. +.example.com".into()));
        assert!(ph.contains(&"Required, e.g. 223.5.5.5".into()));

        draft.remove_policy(0);
        draft.remove_policy(1);
        let mut ph_no_policy = Vec::new();
        placeholders(&dialog(&state, &draft, false), &mut ph_no_policy);
        assert!(ph_no_policy.contains(&"Same as nameservers".into()));
    }
}
