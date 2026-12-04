//! Edits of a top-level section that is a mapping of settings, such as
//! `dns`. An edit names the keys it changes ([`super::fields`]), so every
//! other line of the section stays as its author wrote it. A file without
//! the section gains it as a block above its lists.

use serde_yaml::{Mapping, Value};

use super::fields::{
    block_change, block_field, flow_change, reads_as, BlockAt, FieldChange, FieldValue,
};
use super::{
    document, is_anchor, is_blank, join, key_line, line_break, lines_of, scalar, top_level_key,
    verify, KeyLine, Place,
};

/// The lists a profile ends in; a new section goes above the first of them.
const LISTS: [&str; 5] = [
    "proxies",
    "proxy-providers",
    "proxy-groups",
    "rule-providers",
    "rules",
];

/// Makes `changes` to the keys of the top-level mapping `key`.
pub(crate) fn edit_section(
    raw: &str,
    key: &str,
    changes: &[FieldChange],
) -> Result<String, String> {
    let before = document(raw)?;
    let none = Mapping::new();
    let current = match before.get(key) {
        None | Some(Value::Null) => &none,
        Some(Value::Mapping(current)) => current,
        Some(_) => return Err(format!("{key} is not a mapping")),
    };
    let eol = line_break(raw);
    let mut lines = lines_of(raw);
    let refused =
        || format!("{key} is written in a form the app cannot change; change it in the editor");
    match key_line(&lines, key)? {
        None => {
            let mut section: Vec<String> = changes
                .iter()
                .filter_map(|(name, change)| {
                    Some(block_field(
                        "  ",
                        &scalar(name, Place::Key),
                        change.as_ref()?,
                        eol,
                    ))
                })
                .flatten()
                .collect();
            if !section.is_empty() {
                section.insert(0, format!("{key}:{eol}"));
                let at = new_section_at(&lines, key);
                lines.splice(at..at, section);
            }
        }
        Some(start) => {
            let header = KeyLine::of(&lines[start], 0).expect("a top-level key has its colon");
            if header.value.starts_with('{') && !current.is_empty() {
                // A flow mapping, which an edit changes on its one line.
                let mut line = lines[start].clone();
                for (name, change) in changes {
                    line = flow_change(&line, name, change.as_ref()).ok_or_else(refused)?;
                }
                lines[start] = line;
            } else {
                // A block under the key, or nothing yet: `dns:`, `dns: {}`.
                let block = header.value.is_empty() || is_anchor(header.value);
                if !block && !current.is_empty() {
                    return Err(refused());
                }
                let bare = (!block).then(|| header.bare());
                // The section runs to the next top-level entry, and its
                // lines end with its last key's: the comment and blank
                // lines after them stay where they are.
                let end = lines[start + 1..]
                    .iter()
                    .position(|line| top_level_key(line).is_some())
                    .map_or(lines.len(), |offset| start + 1 + offset);
                let last = lines[start + 1..end]
                    .iter()
                    .rposition(|line| !is_blank(line))
                    .map_or(start + 1, |last| start + 2 + last);
                let mut body = lines[start + 1..last].to_vec();
                for (name, change) in changes {
                    body =
                        block_change(body, BlockAt::Under(0), current, name, change.as_ref(), eol)
                            .ok_or_else(refused)?;
                }
                if let Some(bare) = bare {
                    lines[start] = bare;
                }
                lines.splice(start + 1..last, body);
            }
        }
    }

    // What the section must read as once it is written.
    let mut intended = current.clone();
    for (name, change) in changes {
        match change {
            Some(value) => {
                intended.insert(name.as_str().into(), value.value());
            }
            None => {
                intended.remove(name.as_str());
            }
        }
    }
    // Lists by name apply in the order they are written, which a mapping's
    // equality does not see, and a name may keep a text where it lists one.
    let lists = |name: &Value| {
        let change = changes
            .iter()
            .rev()
            .find(|(changed, _)| name.as_str() == Some(changed));
        match change {
            Some((_, Some(FieldValue::Lists(lists)))) => Some(lists),
            _ => None,
        }
    };
    verify(&before, join(lines, eol), key, |written| {
        let written = match written {
            None | Some(Value::Null) => &none,
            Some(Value::Mapping(written)) => written,
            Some(_) => return false,
        };
        written.len() == intended.len()
            && intended.iter().all(|(name, value)| {
                written.get(name).is_some_and(|written| match lists(name) {
                    Some(lists) => reads_as(written, lists),
                    None => written == value,
                })
            })
    })
}

/// Where a new section goes: under the settings, above the first of the
/// profile's lists that stand after `key`, and the lines written over it. A
/// file without such a list gets it last.
fn new_section_at(lines: &[String], key: &str) -> usize {
    let after = LISTS
        .iter()
        .position(|listed| *listed == key)
        .map_or(&LISTS[..], |at| &LISTS[at + 1..]);
    let list = lines
        .iter()
        .position(|line| top_level_key(line).is_some_and(|found| after.contains(&found)));
    match list {
        None => lines.len(),
        Some(list) => lines[..list]
            .iter()
            .rposition(|line| !is_blank(line))
            .map_or(list, |last| last + 1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(value: &str) -> Option<FieldValue> {
        Some(FieldValue::Text(value.into()))
    }

    fn flag(value: bool) -> Option<FieldValue> {
        Some(FieldValue::Flag(value))
    }

    fn names(names: &[&str]) -> Option<FieldValue> {
        Some(FieldValue::Names(
            names.iter().map(|name| name.to_string()).collect(),
        ))
    }

    fn lists(lists: &[(&str, &[&str])]) -> Option<FieldValue> {
        Some(FieldValue::Lists(
            lists
                .iter()
                .map(|(name, texts)| {
                    let texts = texts.iter().map(|text| text.to_string()).collect();
                    (name.to_string(), texts)
                })
                .collect(),
        ))
    }

    fn edit(raw: &str, changes: &[(&str, Option<FieldValue>)]) -> Result<String, String> {
        let changes: Vec<FieldChange> = changes
            .iter()
            .map(|(name, change)| (name.to_string(), change.clone()))
            .collect();
        edit_section(raw, "dns", &changes)
    }

    const BLOCK: &str = "\
mixed-port: 7890
dns:
  enable: false # off for now
  listen: 0.0.0.0:1053
  # the resolvers
  nameserver:
    - 223.5.5.5 # ali
    - https://doh.pub/dns-query
  enhanced-mode: redir-host
  fallback: [tls://1.1.1.1]

# the nodes
proxies: []
rules:
  - MATCH,DIRECT
";

    #[test]
    fn a_block_section_changes_only_the_keys_named() {
        assert_eq!(
            edit(BLOCK, &[("enable", flag(true))]).unwrap(),
            BLOCK.replace("enable: false # off for now", "enable: true # off for now")
        );
        let edited = edit(
            BLOCK,
            &[
                ("enhanced-mode", text("fake-ip")),
                (
                    "nameserver",
                    names(&["https://doh.pub/dns-query", "system", "223.5.5.5"]),
                ),
                ("fake-ip-range", text("198.18.0.1/16")),
                ("default-nameserver", names(&["223.5.5.5"])),
                ("use-hosts", flag(false)),
            ],
        )
        .unwrap();
        assert_eq!(
            edited,
            "\
mixed-port: 7890
dns:
  enable: false # off for now
  listen: 0.0.0.0:1053
  # the resolvers
  nameserver:
    - https://doh.pub/dns-query
    - system
    - 223.5.5.5 # ali
  enhanced-mode: fake-ip
  fallback: [tls://1.1.1.1]
  fake-ip-range: 198.18.0.1/16
  default-nameserver:
    - 223.5.5.5
  use-hosts: false

# the nodes
proxies: []
rules:
  - MATCH,DIRECT
"
        );
        // A key goes with the comment above it; the others stay.
        assert_eq!(
            edit(BLOCK, &[("nameserver", None), ("enhanced-mode", None)]).unwrap(),
            BLOCK.replace(
                "  # the resolvers\n  nameserver:\n    - 223.5.5.5 # ali\n    - https://doh.pub/dns-query\n  enhanced-mode: redir-host\n",
                ""
            )
        );
        // Nothing to change changes nothing.
        assert_eq!(edit(BLOCK, &[]).unwrap(), BLOCK);
        assert_eq!(edit(BLOCK, &[("fake-ip-filter", None)]).unwrap(), BLOCK);
    }

    #[test]
    fn a_flow_section_changes_on_its_line() {
        let raw = "dns: {enable: false, nameserver: [1.1.1.1, 8.8.8.8], ipv6: true} # one line\nrules: []\n";
        assert_eq!(
            edit(
                raw,
                &[
                    ("enable", flag(true)),
                    ("nameserver", names(&["system"])),
                    ("ipv6", None),
                    ("nameserver-policy", lists(&[("+.lan", &["192.168.1.1"])])),
                ]
            )
            .unwrap(),
            "dns: {enable: true, nameserver: [system], nameserver-policy: {+.lan: [192.168.1.1]}} # one line\nrules: []\n"
        );
    }

    #[test]
    fn a_file_without_the_section_gains_it_above_its_lists() {
        let raw = "mixed-port: 7890\nmode: rule\n\n# the nodes\nproxies: []\nrules: []\n";
        assert_eq!(
            edit(raw, &[("enable", flag(true))]).unwrap(),
            "mixed-port: 7890\nmode: rule\ndns:\n  enable: true\n\n# the nodes\nproxies: []\nrules: []\n"
        );
        assert_eq!(
            edit(
                "# mine\nrules:\n  - MATCH,DIRECT\n",
                &[("enable", flag(true)), ("nameserver", names(&["system"]))]
            )
            .unwrap(),
            "# mine\ndns:\n  enable: true\n  nameserver:\n    - system\nrules:\n  - MATCH,DIRECT\n"
        );
        assert_eq!(
            edit("mixed-port: 7890", &[("enable", flag(true))]).unwrap(),
            "mixed-port: 7890\ndns:\n  enable: true\n"
        );
        // Only removals of a section that is not there write nothing.
        assert_eq!(edit(raw, &[("nameserver", None)]).unwrap(), raw);
    }

    #[test]
    fn a_section_without_keys_is_filled_as_a_block() {
        for (raw, edited) in [
            ("dns:\nrules: []\n", "dns:\n  enable: true\nrules: []\n"),
            (
                "dns: {} # later\nrules: []\n",
                "dns: # later\n  enable: true\nrules: []\n",
            ),
            (
                "dns: ~\n\n# the rules\nrules: []\n",
                "dns:\n  enable: true\n\n# the rules\nrules: []\n",
            ),
            (
                "dns:\n  # enable: false\nrules: []\n",
                "dns:\n  enable: true\n  # enable: false\nrules: []\n",
            ),
        ] {
            assert_eq!(
                edit(raw, &[("enable", flag(true))]).unwrap(),
                edited,
                "{raw}"
            );
        }
        // The last key removed leaves the section empty.
        assert_eq!(
            edit("dns:\n  enable: true\nrules: []\n", &[("enable", None)]).unwrap(),
            "dns:\nrules: []\n"
        );
    }

    const POLICY: &str = "\
dns:
  enable: true
  nameserver-policy:
    # at home
    '+.lan': 192.168.1.1
    'corp.example, +.corp.example':
      - 10.0.0.53 # the first
      - 10.0.1.53
    # the bank
    '+.bank.example': [system] # theirs
  nameserver: [223.5.5.5]
rules: []
";

    #[test]
    fn lists_by_name_keep_the_lines_of_the_names_that_stay() {
        // A name that keeps its list keeps its lines, one given another
        // list the comment above it, and each stands where the edit puts
        // it.
        let edited = edit(
            POLICY,
            &[(
                "nameserver-policy",
                lists(&[
                    ("+.bank.example", &["system", "223.5.5.5"]),
                    ("*.printer.example", &["192.168.1.1"]),
                    ("corp.example, +.corp.example", &["10.0.0.53", "10.0.1.53"]),
                    ("+.lan", &["192.168.1.1"]),
                ]),
            )],
        )
        .unwrap();
        assert_eq!(
            edited,
            "\
dns:
  enable: true
  nameserver-policy:
    # the bank
    +.bank.example: [system, 223.5.5.5]
    '*.printer.example': [192.168.1.1]
    'corp.example, +.corp.example':
      - 10.0.0.53 # the first
      - 10.0.1.53
    # at home
    '+.lan': 192.168.1.1
  nameserver: [223.5.5.5]
rules: []
"
        );
        // A name left out goes with its lines.
        assert_eq!(
            edit(
                POLICY,
                &[("nameserver-policy", lists(&[("+.lan", &["192.168.1.1"])]))]
            )
            .unwrap(),
            "\
dns:
  enable: true
  nameserver-policy:
    # at home
    '+.lan': 192.168.1.1
  nameserver: [223.5.5.5]
rules: []
"
        );
        // Written beside its key, the value is replaced whole.
        let flow = "dns:\n  nameserver-policy: {'+.lan': 192.168.1.1} # home\n";
        assert_eq!(
            edit(
                flow,
                &[(
                    "nameserver-policy",
                    lists(&[("a.example,b.example", &["1.1.1.1", "tls://8.8.8.8"])])
                )]
            )
            .unwrap(),
            "dns:\n  nameserver-policy: {'a.example,b.example': [1.1.1.1, tls://8.8.8.8]} # home\n"
        );
        // One a section has not yet is written as a block.
        assert_eq!(
            edit(
                "dns:\n  enable: true\n",
                &[("nameserver-policy", lists(&[("+.lan", &["192.168.1.1"])]))]
            )
            .unwrap(),
            "dns:\n  enable: true\n  nameserver-policy:\n    +.lan: [192.168.1.1]\n"
        );
        assert_eq!(
            edit(POLICY, &[("nameserver-policy", None)]).unwrap(),
            "dns:\n  enable: true\n  nameserver: [223.5.5.5]\nrules: []\n"
        );
        for null_policy in [
            "dns:\n  enable: true\n  nameserver-policy: ~\n",
            "dns:\n  enable: true\n  nameserver-policy: null\n",
        ] {
            let edited = edit(
                null_policy,
                &[("nameserver-policy", lists(&[("+.lan", &["192.168.1.1"])]))],
            )
            .unwrap();
            assert_eq!(
                edited,
                "dns:\n  enable: true\n  nameserver-policy:\n    +.lan: [192.168.1.1]\n"
            );
            let parsed: serde_yaml::Value = serde_yaml::from_str(&edited).unwrap();
            assert_eq!(
                parsed["dns"]["nameserver-policy"]["+.lan"][0].as_str(),
                Some("192.168.1.1")
            );
        }
    }

    #[test]
    fn the_order_of_lists_by_name_is_part_of_what_is_written() {
        let raw =
            "dns:\n  nameserver-policy:\n    a.example: [1.1.1.1]\n    b.example: [8.8.8.8]\n";
        assert_eq!(
            edit(
                raw,
                &[(
                    "nameserver-policy",
                    lists(&[("b.example", &["8.8.8.8"]), ("a.example", &["1.1.1.1"])])
                )]
            )
            .unwrap(),
            "dns:\n  nameserver-policy:\n    b.example: [8.8.8.8]\n    a.example: [1.1.1.1]\n"
        );
    }

    #[test]
    fn odd_shapes_are_refused() {
        for raw in [
            // Another key's value.
            "shared: &shared {enable: false}\ndns: *shared\n",
            // A flow mapping over two lines.
            "dns: {enable: false,\n  ipv6: true}\n",
            "dns: [enable]\n",
            "dns: enabled\n",
            "dns:\n  enable: false\ndns:\n  enable: false\n",
            // The section comes from a merge key.
            "base: &base\n  dns: {enable: false, ipv6: true}\n<<: *base\n",
        ] {
            assert!(edit(raw, &[("enable", flag(true))]).is_err(), "{raw}");
        }
        // A key the section only inherits cannot be removed from it, but
        // it can be given another value there.
        let merged = "base: &base {enable: false, ipv6: true}\ndns:\n  <<: *base\n  listen: :53\n";
        assert!(edit(merged, &[("ipv6", None)]).is_err());
        assert_eq!(
            edit(merged, &[("enable", flag(true))]).unwrap(),
            format!("{merged}  enable: true\n")
        );
        // Single-key merge (`<<: *one`) must not fool `fields.len() == old.len()`
        // in `listed_lines`.
        let one_key_merge = "p: &p {'+.lan': [1.1.1.1]}\ndns:\n  nameserver-policy:\n    <<: *p\n    '+.home': [8.8.8.8]\n";
        assert!(edit(
            one_key_merge,
            &[("nameserver-policy", lists(&[("+.home", &["9.9.9.9"])]))]
        )
        .is_err());

        // `FieldValue::Map` replaces a merged block mapping or scalar whole
        // while refusing an entry anchored and aliased elsewhere.
        let merged_provider = "base: &base {type: http}\nrule-providers:\n  # block set\n  block: # inline note\n    <<: *base\n    behavior: domain\n    url: https://example.com/old.yaml\n  broken: 123\n";
        let map_val = FieldValue::Map(vec![
            ("type".into(), FieldValue::Text("http".into())),
            ("behavior".into(), FieldValue::Text("domain".into())),
            (
                "url".into(),
                FieldValue::Text("https://example.com/new.yaml".into()),
            ),
        ]);
        let rewritten = edit_section(
            merged_provider,
            "rule-providers",
            &[
                ("block".into(), Some(map_val.clone())),
                ("broken".into(), Some(map_val.clone())),
            ],
        )
        .unwrap();
        assert_eq!(
            rewritten,
            "base: &base {type: http}\nrule-providers:\n  # block set\n  block: # inline note\n    type: http\n    behavior: domain\n    url: https://example.com/new.yaml\n  broken:\n    type: http\n    behavior: domain\n    url: https://example.com/new.yaml\n"
        );

        let aliased_provider = "rule-providers:\n  a: &shared\n    type: http\n    behavior: domain\n    url: https://example.com/old.yaml\n  b: *shared\n";
        assert!(edit_section(
            aliased_provider,
            "rule-providers",
            &[("a".into(), Some(map_val))]
        )
        .is_err());
    }

    #[test]
    fn crlf_files_keep_their_line_breaks() {
        let raw = "dns:\r\n  enable: false\r\nrules: []\r\n";
        assert_eq!(
            edit(
                raw,
                &[("enable", flag(true)), ("nameserver", names(&["system"]))]
            )
            .unwrap(),
            "dns:\r\n  enable: true\r\n  nameserver:\r\n    - system\r\nrules: []\r\n"
        );
        assert_eq!(
            edit("mode: rule\r\nrules: []\r\n", &[("enable", flag(true))]).unwrap(),
            "mode: rule\r\ndns:\r\n  enable: true\r\nrules: []\r\n"
        );
    }
}
