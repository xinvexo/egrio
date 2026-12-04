//! Edits of the entries of `proxies` and `proxy-groups`: lists of mappings,
//! each written on one line as a flow mapping (`- {name: a, type: ss}`) or
//! as a block. An edit names the keys of an entry it changes
//! ([`super::fields`]), so everything else the entry says stays in the words
//! and order its author chose; a group's members written as a block list
//! keep the lines of the members that stay.

use serde_yaml::{Mapping, Value};

use super::fields::{block_change, block_field, flow_change, BlockAt, FieldChange, FieldValue};
use super::{content, document, list, list_of, reordered, verify, Item, Place, TopLevelList};

/// A change to one of the lists of entries, by position in it.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct EntriesEdit<'a> {
    /// The keys to change of the entries at these positions.
    pub(crate) updates: &'a [(usize, Vec<FieldChange>)],
    /// An entry to remove, with the comment above it.
    pub(crate) delete: Option<usize>,
    /// A new last entry: its keys in the order they are written.
    pub(crate) insert: Option<&'a [(String, FieldValue)]>,
}

/// Applies `edit` to the top-level list `key`, `proxies` or `proxy-groups`.
/// A new entry is written the way the last one is, on one line or as a
/// block.
pub(crate) fn edit_entries(raw: &str, key: &str, edit: &EntriesEdit<'_>) -> Result<String, String> {
    let before = document(raw)?;
    let values = list_of(&before, key)?;
    let mut file = TopLevelList::read(raw, key, values)?;
    let (entries, eol) = (&mut file.list.items, file.list.eol);
    // What the list must read as once it is written.
    let mut intended = values.to_vec();
    let gone = || format!("the entry of {key} to change no longer exists");

    for (index, changes) in edit.updates {
        let (Some(Value::Mapping(entry)), Some(item)) =
            (intended.get_mut(*index), entries.get_mut(*index))
        else {
            return Err(gone());
        };
        item.lines = update_entry(&item.lines, entry, changes, eol).ok_or_else(|| {
            format!(
                "an entry of {key} is written in a form the app cannot change; change it in the editor"
            )
        })?;
        for (name, change) in changes {
            match change {
                Some(value) => {
                    entry.insert(name.as_str().into(), value.value());
                }
                None => {
                    entry.remove(name.as_str());
                }
            }
        }
    }
    if let Some(index) = edit.delete {
        if index >= intended.len() {
            return Err(gone());
        }
        intended.remove(index);
        entries.remove(index);
    }
    if let Some(fields) = edit.insert {
        let entry: Mapping = fields
            .iter()
            .map(|(name, value)| (Value::from(name.as_str()), value.value()))
            .collect();
        intended.push(Value::Mapping(entry));
        let flow = entries.last().and_then(|item| flow_style(&item.lines));
        entries.push(Item {
            leading: Vec::new(),
            lines: new_entry(&file.list.indent, fields, flow, eol),
        });
    }
    verify(&before, file.into_text(), key, |written| {
        list(written).is_some_and(|written| written == intended)
    })
}

/// Puts the entries of the top-level list `key`, `proxies` or
/// `proxy-groups`, in the order `order` gives: every entry's old position,
/// once. An entry moves with the comment above it.
pub(crate) fn reorder_entries(raw: &str, key: &str, order: &[usize]) -> Result<String, String> {
    let before = document(raw)?;
    let values = list_of(&before, key)?;
    let mut file = TopLevelList::read(raw, key, values)?;
    let slots = reordered(values.len(), order)
        .ok_or_else(|| format!("the new order does not list every entry of {key} once"))?;
    file.list.arrange(&slots);
    verify(&before, file.into_text(), key, |written| {
        list(written)
            .is_some_and(|written| written.iter().eq(order.iter().map(|&index| &values[index])))
    })
}

/// Whether an entry is one flow mapping on one line, and if so whether its
/// braces are padded (`{ name: a }`).
fn flow_style(lines: &[String]) -> Option<bool> {
    let [line] = lines else { return None };
    let body = content(line).trim_start().strip_prefix('-')?.trim_start();
    body.starts_with('{').then(|| body.starts_with("{ "))
}

/// The lines of a new entry at `indent`: a flow mapping with padded braces
/// or not, or a block.
fn new_entry(
    indent: &str,
    fields: &[(String, FieldValue)],
    flow: Option<bool>,
    eol: &str,
) -> Vec<String> {
    if let Some(padded) = flow {
        let inner: Vec<String> = fields
            .iter()
            .map(|(name, value)| format!("{name}: {}", value.text(Place::Flow)))
            .collect();
        let pad = if padded { " " } else { "" };
        return vec![format!("{indent}- {{{pad}{}{pad}}}{eol}", inner.join(", "))];
    }
    fields
        .iter()
        .enumerate()
        .flat_map(|(position, (name, value))| {
            let lead = if position == 0 {
                format!("{indent}- ")
            } else {
                format!("{indent}  ")
            };
            block_field(&lead, name, value, eol)
        })
        .collect()
}

/// An entry's lines with `changes` made, or `None` for an entry written in
/// a form this cannot change: across lines as a flow mapping, as an alias.
fn update_entry(
    lines: &[String],
    current: &Mapping,
    changes: &[FieldChange],
    eol: &str,
) -> Option<Vec<String>> {
    let body = content(&lines[0])
        .trim_start()
        .strip_prefix('-')?
        .trim_start();
    let mut lines = lines.to_vec();
    if body.starts_with('{') {
        if lines.len() != 1 {
            return None;
        }
        for (name, change) in changes {
            lines[0] = flow_change(&lines[0], name, change.as_ref())?;
        }
    } else {
        for (name, change) in changes {
            lines = block_change(lines, BlockAt::Item, current, name, change.as_ref(), eol)?;
        }
    }
    Some(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(value: &str) -> Option<FieldValue> {
        Some(FieldValue::Text(value.into()))
    }

    fn names(names: &[&str]) -> Option<FieldValue> {
        Some(FieldValue::Names(
            names.iter().map(|name| name.to_string()).collect(),
        ))
    }

    fn update(
        raw: &str,
        key: &str,
        index: usize,
        changes: &[(&str, Option<FieldValue>)],
    ) -> Result<String, String> {
        let changes: Vec<FieldChange> = changes
            .iter()
            .map(|(name, change)| (name.to_string(), change.clone()))
            .collect();
        edit_entries(
            raw,
            key,
            &EntriesEdit {
                updates: &[(index, changes)],
                ..Default::default()
            },
        )
    }

    const FLOW: &str = "\
proxies:
  # the fast one
  - {name: HK 01, type: ss, server: hk.example, port: 443, cipher: aes-128-gcm, password: 'a,b'} # keep
  - { name: \"JP: 2\", type: trojan, server: jp.example, port: 443, password: p, alpn: [h2, http/1.1] }
proxy-groups:
  - {name: Proxy, type: select, proxies: [HK 01, 'JP: 2', DIRECT]}
rules:
  - MATCH,Proxy
";

    #[test]
    fn a_flow_entry_changes_only_the_keys_named() {
        let edited = update(
            FLOW,
            "proxies",
            0,
            &[
                ("name", text("HK: one")),
                ("port", Some(FieldValue::Number(8443))),
                ("password", text("123456")),
                ("cipher", None),
                ("udp", Some(FieldValue::Flag(true))),
            ],
        )
        .unwrap();
        assert_eq!(
            edited,
            FLOW.replace(
                "{name: HK 01, type: ss, server: hk.example, port: 443, cipher: aes-128-gcm, password: 'a,b'}",
                "{name: 'HK: one', type: ss, server: hk.example, port: 8443, password: '123456', udp: true}"
            )
        );
        // A quoted key, a nested list and padded braces.
        let edited = update(
            FLOW,
            "proxies",
            1,
            &[
                ("password", None),
                ("sni", text("jp.example")),
                ("name", text("JP")),
            ],
        )
        .unwrap();
        assert_eq!(
            edited,
            FLOW.replace(
                "{ name: \"JP: 2\", type: trojan, server: jp.example, port: 443, password: p, alpn: [h2, http/1.1] }",
                "{ name: JP, type: trojan, server: jp.example, port: 443, alpn: [h2, http/1.1], sni: jp.example }"
            )
        );
        let edited = update(
            FLOW,
            "proxy-groups",
            0,
            &[("proxies", names(&["JP: 2", "a, b"]))],
        )
        .unwrap();
        assert_eq!(
            edited,
            FLOW.replace("[HK 01, 'JP: 2', DIRECT]", "['JP: 2', 'a, b']")
        );
    }

    const BLOCK: &str = "\
proxy-groups:
  - name: Proxy # the main one
    type: select
    proxies:
      # at home
      - HK 01 # fast
      - JP # far
      - DIRECT
    url: http://x.test/a
  - name: Auto
    proxies: [HK 01, JP]
    type: url-test

rules:
  - MATCH,Proxy
";

    #[test]
    fn a_block_entry_keeps_its_other_lines_and_the_members_that_stay() {
        let edited = update(
            BLOCK,
            "proxy-groups",
            0,
            &[
                ("name", text("Main")),
                ("proxies", names(&["HK 01", "TW", "DIRECT", "Auto"])),
                ("url", None),
                ("interval", Some(FieldValue::Number(300))),
            ],
        )
        .unwrap();
        assert_eq!(
            edited,
            "\
proxy-groups:
  - name: Main # the main one
    type: select
    proxies:
      # at home
      - HK 01 # fast
      - TW # far
      - DIRECT
      - Auto
    interval: 300
  - name: Auto
    proxies: [HK 01, JP]
    type: url-test

rules:
  - MATCH,Proxy
"
        );
        let edited = update(
            BLOCK,
            "proxy-groups",
            1,
            &[("proxies", names(&["JP"])), ("type", text("fallback"))],
        )
        .unwrap();
        assert_eq!(
            edited,
            BLOCK
                .replace("proxies: [HK 01, JP]", "proxies: [JP]")
                .replace("type: url-test", "type: fallback")
        );
    }

    #[test]
    fn removing_an_entrys_first_key_gives_its_dash_to_the_next() {
        let raw = "proxies:\n- udp: true\n  # its name\n  name: a\n  type: direct\n";
        assert_eq!(
            update(raw, "proxies", 0, &[("udp", None)]).unwrap(),
            "proxies:\n  # its name\n- name: a\n  type: direct\n"
        );
    }

    #[test]
    fn members_listed_no_deeper_than_their_key_keep_that_style() {
        let raw = "proxy-groups:\n- name: G\n  type: select\n  proxies:\n  - a\n  - b\n";
        assert_eq!(
            update(raw, "proxy-groups", 0, &[("proxies", names(&["b", "c"]))]).unwrap(),
            "proxy-groups:\n- name: G\n  type: select\n  proxies:\n  - b\n  - c\n"
        );
        let empty = "proxy-groups:\n  - name: G\n    type: select\n";
        assert_eq!(
            update(empty, "proxy-groups", 0, &[("proxies", names(&["a"]))]).unwrap(),
            "proxy-groups:\n  - name: G\n    type: select\n    proxies:\n      - a\n"
        );
        assert_eq!(
            update(raw, "proxy-groups", 0, &[("proxies", names(&[]))]).unwrap(),
            "proxy-groups:\n- name: G\n  type: select\n  proxies: []\n"
        );
    }

    #[test]
    fn a_new_entry_is_written_the_way_the_last_one_is() {
        let fields = [
            ("name".to_string(), FieldValue::Text("TW".into())),
            ("type".to_string(), FieldValue::Text("socks5".into())),
            ("server".to_string(), FieldValue::Text("tw.example".into())),
            ("port".to_string(), FieldValue::Number(1080)),
        ];
        let insert = EntriesEdit {
            insert: Some(&fields),
            ..Default::default()
        };
        assert_eq!(
            edit_entries(FLOW, "proxies", &insert).unwrap(),
            FLOW.replace(
                "proxy-groups:\n",
                "  - { name: TW, type: socks5, server: tw.example, port: 1080 }\nproxy-groups:\n"
            )
        );
        let group = [
            ("name".to_string(), FieldValue::Text("New".into())),
            ("type".to_string(), FieldValue::Text("select".into())),
            (
                "proxies".to_string(),
                FieldValue::Names(vec!["Proxy".into(), "DIRECT".into()]),
            ),
        ];
        let insert = EntriesEdit {
            insert: Some(&group),
            ..Default::default()
        };
        assert_eq!(
            edit_entries(BLOCK, "proxy-groups", &insert).unwrap(),
            BLOCK.replace(
                "    type: url-test\n",
                "    type: url-test\n  - name: New\n    type: select\n    proxies:\n      - Proxy\n      - DIRECT\n"
            )
        );
        // A profile without the list gains it; an empty one is filled.
        assert_eq!(
            edit_entries("mixed-port: 7890", "proxies", &EntriesEdit { insert: Some(&fields), ..Default::default() }).unwrap(),
            "mixed-port: 7890\nproxies:\n  - name: TW\n    type: socks5\n    server: tw.example\n    port: 1080\n"
        );
        assert_eq!(
            edit_entries(
                "proxies: [] # none yet\n\nrules: []\n",
                "proxies",
                &EntriesEdit {
                    insert: Some(&fields[..2]),
                    ..Default::default()
                }
            )
            .unwrap(),
            "proxies: # none yet\n  - name: TW\n    type: socks5\n\nrules: []\n"
        );
    }

    #[test]
    fn deleting_an_entry_takes_the_comment_above_it() {
        let delete = EntriesEdit {
            delete: Some(0),
            ..Default::default()
        };
        assert_eq!(
            edit_entries(FLOW, "proxies", &delete).unwrap(),
            FLOW.replace(
                "  # the fast one\n  - {name: HK 01, type: ss, server: hk.example, port: 443, cipher: aes-128-gcm, password: 'a,b'} # keep\n",
                ""
            )
        );
        // One edit removes a group and takes it out of another's members.
        let updates = [(
            0,
            vec![("proxies".to_string(), names(&["HK 01", "JP", "DIRECT"]))],
        )];
        let raw = BLOCK.replace("      - DIRECT\n", "      - DIRECT\n      - Auto\n");
        let edited = edit_entries(
            &raw,
            "proxy-groups",
            &EntriesEdit {
                updates: &updates,
                delete: Some(1),
                insert: None,
            },
        )
        .unwrap();
        assert_eq!(
            edited,
            BLOCK.replace(
                "  - name: Auto\n    proxies: [HK 01, JP]\n    type: url-test\n",
                ""
            )
        );
    }

    #[test]
    fn a_new_order_moves_each_entry_with_the_comment_above_it() {
        assert_eq!(
            reorder_entries(FLOW, "proxies", &[1, 0]).unwrap(),
            "\
proxies:
  - { name: \"JP: 2\", type: trojan, server: jp.example, port: 443, password: p, alpn: [h2, http/1.1] }
  # the fast one
  - {name: HK 01, type: ss, server: hk.example, port: 443, cipher: aes-128-gcm, password: 'a,b'} # keep
proxy-groups:
  - {name: Proxy, type: select, proxies: [HK 01, 'JP: 2', DIRECT]}
rules:
  - MATCH,Proxy
"
        );
        // A block entry moves whole, and the blank line after the list stays.
        assert_eq!(
            reorder_entries(BLOCK, "proxy-groups", &[1, 0]).unwrap(),
            "\
proxy-groups:
  - name: Auto
    proxies: [HK 01, JP]
    type: url-test
  - name: Proxy # the main one
    type: select
    proxies:
      # at home
      - HK 01 # fast
      - JP # far
      - DIRECT
    url: http://x.test/a

rules:
  - MATCH,Proxy
"
        );
        for order in [&[0][..], &[0, 0], &[0, 2]] {
            assert_eq!(
                reorder_entries(FLOW, "proxies", order).unwrap_err(),
                "the new order does not list every entry of proxies once"
            );
        }
    }

    #[test]
    fn merged_keys_are_overridden_in_the_entry_and_odd_shapes_are_refused() {
        let merged = "base: &base {type: socks5, server: 192.0.2.1, udp: true}\nproxies:\n  - {<<: *base, name: a, port: 1080}\n  - {<<: *base, name: b, port: 1081}\n";
        assert_eq!(
            update(merged, "proxies", 0, &[("server", text("192.0.2.2"))]).unwrap(),
            merged.replace(
                "name: a, port: 1080",
                "name: a, port: 1080, server: 192.0.2.2"
            )
        );
        // A key the entry only inherits cannot be removed from it.
        assert!(update(merged, "proxies", 0, &[("udp", None)]).is_err());
        for raw in [
            // A flow mapping over two lines.
            "proxies:\n  - {name: a,\n     type: direct}\n",
            // The whole list in flow style.
            "proxies: [{name: a, type: direct}]\n",
            // An entry another key aliases.
            "one: &one {name: a, type: direct}\nproxies:\n  - *one\n",
            "proxies:\n  - {name: a, type: direct}\nproxies:\n  - {name: b, type: direct}\n",
        ] {
            assert!(
                update(raw, "proxies", 0, &[("name", text("c"))]).is_err(),
                "{raw}"
            );
        }
        assert!(update(FLOW, "proxies", 2, &[("name", text("c"))]).is_err());
    }

    #[test]
    fn crlf_files_keep_their_line_breaks() {
        let raw = "proxies:\r\n  - name: a\r\n    type: direct\r\n";
        assert_eq!(
            update(raw, "proxies", 0, &[("udp", Some(FieldValue::Flag(false)))]).unwrap(),
            "proxies:\r\n  - name: a\r\n    type: direct\r\n    udp: false\r\n"
        );
    }

    #[test]
    fn nested_maps_edit_cleanly_in_block_and_flow_entries() {
        let block = "\
proxies:
  - name: vless-ws
    type: vless
    server: 198.51.100.1
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    network: ws
    ws-opts:
      # keep path comment
      path: /old
      max-early-data: 2048
      headers:
        Host: old.example
        # keep custom header
        User-Agent: Custom
";
        let updated = update(
            block,
            "proxies",
            0,
            &[(
                "ws-opts",
                // Pass keys in alphabetical order (as JSON maps do) and verify
                // existing YAML key order and comments stay intact.
                Some(FieldValue::Map(vec![
                    (
                        "headers".into(),
                        FieldValue::Map(vec![
                            ("Host".into(), FieldValue::Text("new.example".into())),
                            ("User-Agent".into(), FieldValue::Text("Custom".into())),
                        ]),
                    ),
                    ("max-early-data".into(), FieldValue::Number(2048)),
                    ("path".into(), FieldValue::Text("/new".into())),
                ])),
            )],
        )
        .expect("block nested map update");
        assert_eq!(
            updated,
            "\
proxies:
  - name: vless-ws
    type: vless
    server: 198.51.100.1
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    network: ws
    ws-opts:
      # keep path comment
      path: /new
      max-early-data: 2048
      headers:
        Host: new.example
        # keep custom header
        User-Agent: Custom
"
        );

        // Single-line flow entry insert, update, and delete of reality-opts.
        let flow =
            "proxies:\n  - {name: r, type: vless, server: 198.51.100.2, port: 443, tls: true}\n";
        let with_reality = update(
            flow,
            "proxies",
            0,
            &[(
                "reality-opts",
                Some(FieldValue::Map(vec![
                    ("public-key".into(), FieldValue::Text("pubkey123".into())),
                    ("short-id".into(), FieldValue::Text("1234".into())),
                ])),
            )],
        )
        .expect("flow map insert");
        assert_eq!(
            with_reality,
            "proxies:\n  - {name: r, type: vless, server: 198.51.100.2, port: 443, tls: true, reality-opts: {public-key: pubkey123, short-id: '1234'}}\n"
        );
        let removed = update(&with_reality, "proxies", 0, &[("reality-opts", None)])
            .expect("flow map delete");
        assert_eq!(removed, flow);
    }
}
