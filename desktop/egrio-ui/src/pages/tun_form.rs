//! The TUN dialog: the active profile's `tun.route-exclude-address` list, as
//! editable CIDR / host address rows. Blank rows are ignored, duplicate entries
//! collapse to their first occurrence, and saving writes only when the list
//! differs from what the dialog opened on.

use egrio_desktop::profile_network_settings::ProfileNetworkSettings;
use egrio_desktop::profile_source::{FieldChange, FieldValue};

use super::form::actions;
use crate::msg::{Msg, TunMsg};
use crate::node::{
    caption, column, heading, icon_button, list_card, placeholder, row, scroll, spacer, text_field,
    Icon, Node,
};
use crate::state::State;

/// One row of the excluded addresses list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExcludeRow {
    pub id: u64,
    pub address: String,
}

/// The dialog's draft of a change to `tun.route-exclude-address`.
#[derive(Debug, Clone, PartialEq)]
pub struct TunDraft {
    pub profile_id: String,
    pub source_revision: String,
    original: Vec<String>,
    pub rows: Vec<ExcludeRow>,
    next_id: u64,
}

fn split_addresses(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| matches!(c, ',' | '，') || c.is_whitespace())
        .filter(|part| !part.is_empty())
}

impl TunDraft {
    pub fn new(network: &ProfileNetworkSettings) -> Self {
        let rows: Vec<ExcludeRow> = network
            .route_exclude_address
            .iter()
            .enumerate()
            .map(|(id, address)| ExcludeRow {
                id: id as u64,
                address: address.clone(),
            })
            .collect();
        Self {
            profile_id: network.profile_id.clone(),
            source_revision: network.source_revision.clone(),
            original: network.route_exclude_address.clone(),
            next_id: rows.len() as u64,
            rows,
        }
    }

    /// Adds a blank row at the top so it is immediately in view.
    pub fn add_row(&mut self) {
        self.rows.insert(
            0,
            ExcludeRow {
                id: self.next_id,
                address: String::new(),
            },
        );
        self.next_id += 1;
    }

    pub fn remove_row(&mut self, id: u64) {
        self.rows.retain(|row| row.id != id);
    }

    pub fn set_address(&mut self, id: u64, address: String) {
        if let Some(row) = self.rows.iter_mut().find(|row| row.id == id) {
            row.address = address;
        }
    }

    pub fn entries(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for row in &self.rows {
            for item in split_addresses(&row.address) {
                if !out.iter().any(|existing| existing == item) {
                    out.push(item.to_string());
                }
            }
        }
        out
    }

    pub fn changes(&self) -> Vec<FieldChange> {
        let entries = self.entries();
        if entries == self.original {
            return Vec::new();
        }
        vec![(
            "route-exclude-address".into(),
            (!entries.is_empty()).then(|| FieldValue::Names(entries)),
        )]
    }
}

const WIDTH: f64 = 460.0;
const LIST_HEIGHT: f64 = 172.0;
const LIST_INSET: f64 = 8.0;
const EXAMPLE_PREFIX: &str = "192.168.0.0/16";

pub fn dialog(state: &State, draft: &TunDraft, pending: bool) -> Node {
    let words = state.text();
    let open = !pending;
    let hint = words.required_example(EXAMPLE_PREFIX);

    let item_rows = draft
        .rows
        .iter()
        .map(|entry| {
            let id = entry.id;
            row(
                8.0,
                vec![
                    text_field(entry.address.clone(), hint.clone(), open, move |value| {
                        Msg::Tun(TunMsg::SetAddress(id, value))
                    })
                    .grow(),
                    icon_button(Icon::Delete)
                        .enabled(open)
                        .on_press(Msg::Tun(TunMsg::RemoveAddress(id)))
                        .tooltip(Some(words.tun_exclude_remove().into())),
                ],
            )
            .key(format!("exclude-{id}"))
        })
        .collect::<Vec<Node>>();

    let list = if item_rows.is_empty() {
        placeholder(words.tun_exclude_empty(), None)
    } else {
        scroll(column(8.0, item_rows).padding(LIST_INSET, LIST_INSET))
    };

    let section = column(
        6.0,
        vec![
            row(
                8.0,
                vec![
                    caption(words.tun_exclude_addresses()),
                    spacer(),
                    icon_button(Icon::Add)
                        .enabled(open)
                        .on_press(Msg::Tun(TunMsg::AddAddress))
                        .tooltip(Some(words.tun_exclude_add().into()))
                        .key("tun-exclude-add"),
                ],
            ),
            list_card(list.height(LIST_HEIGHT)),
        ],
    )
    .key("route-exclude-address");

    column(
        14.0,
        vec![
            heading(words.tun_configuration()),
            section,
            actions(words, None, pending, true, Msg::Tun(TunMsg::Save)),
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

    fn draft_of(excluded: &[&str]) -> TunDraft {
        TunDraft::new(&ProfileNetworkSettings {
            profile_id: "p".into(),
            source_revision: "s1".into(),
            mixed_port: 7890,
            allow_lan: false,
            bind_address: "*".into(),
            ipv6: false,
            route_exclude_address: excluded.iter().map(|s| (*s).to_string()).collect(),
            dns: DnsSource::default(),
            effective_ipv6: None,
            effective_allow_lan: None,
        })
    }

    #[test]
    fn unchanged_or_blank_rows_produce_no_changes_and_emptying_removes_key() {
        let mut draft = draft_of(&["192.168.0.0/16", "100.64.0.0/10"]);
        assert!(draft.changes().is_empty());

        draft.add_row();
        assert!(
            draft.changes().is_empty(),
            "a blank added row does not alter the saved list"
        );

        draft.set_address(2, "10.0.0.0/8, 192.168.0.0/16".into());
        assert_eq!(
            draft.changes(),
            vec![(
                "route-exclude-address".into(),
                Some(FieldValue::Names(vec![
                    "10.0.0.0/8".into(),
                    "192.168.0.0/16".into(),
                    "100.64.0.0/10".into(),
                ])),
            )]
        );

        let ids: Vec<u64> = draft.rows.iter().map(|r| r.id).collect();
        for id in ids {
            draft.remove_row(id);
        }
        assert_eq!(
            draft.changes(),
            vec![("route-exclude-address".into(), None)]
        );
    }

    #[test]
    fn dialog_renders_empty_placeholder_and_rows() {
        let state = State::new(Lang::Zh);
        let empty = draft_of(&[]);
        let tree = dialog(&state, &empty, false);
        assert!(tree.find_key("tun-exclude-add").is_some());

        let filled = draft_of(&["192.168.0.0/16"]);
        let tree_filled = dialog(&state, &filled, false);
        assert!(tree_filled.find_key("exclude-0").is_some());
        let Kind::Stack(_) = &tree_filled.kind else {
            panic!("expected column stack");
        };
    }
}
