//! The entry dialog: a new node or policy group, or a change to one of the
//! active profile's. The two have their own fields ([`super::node_form`],
//! [`super::group_form`]) in one dialog: a draft against the version of the
//! file the page shows, a save that writes what the fields changed, and,
//! for an entry the profile has, a delete that asks before it deletes.

use egrio_desktop::profile_store::{EntryEdit, EntryKind, ProfileInventory};

use super::form::actions;
use super::group_form::{self, GroupForm};
use super::node_form::{self, NodeForm};
use crate::msg::{EntryMsg, Msg};
use crate::node::{button, column, heading, ButtonStyle, Node};
use crate::state::State;

pub(super) const WIDTH: f64 = 520.0;
/// The space between two fields of a row.
pub(super) const GAP: f64 = 12.0;

/// The fields of the entry a draft is of.
#[derive(Debug, Clone, PartialEq)]
pub enum EntryForm {
    Node(NodeForm),
    Group(GroupForm),
}

/// The dialog's draft of a new entry or of a change to one.
#[derive(Debug, Clone, PartialEq)]
pub struct EntryDraft {
    pub profile_id: String,
    /// The version of the file the draft is based on.
    pub source_revision: String,
    pub form: EntryForm,
    /// The delete button was pressed once; the next press deletes.
    pub confirming_delete: bool,
}

impl EntryDraft {
    /// A draft of `form` against the profile `inventory` lists.
    pub fn new(inventory: &ProfileInventory, form: EntryForm) -> Self {
        Self {
            profile_id: inventory.profile_id.clone(),
            source_revision: inventory.source_revision.clone(),
            form,
            confirming_delete: false,
        }
    }

    pub fn kind(&self) -> EntryKind {
        match self.form {
            EntryForm::Node(_) => EntryKind::Node,
            EntryForm::Group(_) => EntryKind::Group,
        }
    }

    /// The name of the entry the draft changes, `None` for a new one.
    pub fn entry(&self) -> Option<&str> {
        match &self.form {
            EntryForm::Node(form) => form.entry(),
            EntryForm::Group(form) => form.entry(),
        }
    }

    /// The node's fields, for a change of one, which takes back the first
    /// press of the delete button.
    pub fn node(&mut self) -> Option<&mut NodeForm> {
        let EntryForm::Node(form) = &mut self.form else {
            return None;
        };
        self.confirming_delete = false;
        Some(form)
    }

    /// The group's fields, as [`Self::node`] gives a node's.
    pub fn group(&mut self) -> Option<&mut GroupForm> {
        let EntryForm::Group(form) = &mut self.form else {
            return None;
        };
        self.confirming_delete = false;
        Some(form)
    }

    pub fn can_save(&self) -> bool {
        match &self.form {
            EntryForm::Node(form) => form.complete(),
            EntryForm::Group(form) => form.complete(),
        }
    }

    /// What a save writes: a new entry's keys, or the keys the fields
    /// changed of the entry the draft was opened on; `None` when they
    /// changed nothing.
    pub fn save(&self) -> Option<EntryEdit> {
        let (fields, changes) = match &self.form {
            EntryForm::Node(form) => (form.fields(), form.changes()),
            EntryForm::Group(form) => (form.fields(), form.changes()),
        };
        match self.entry() {
            None => Some(EntryEdit::Add(fields)),
            Some(_) if changes.is_empty() => None,
            Some(name) => Some(EntryEdit::Update {
                name: name.to_string(),
                changes,
            }),
        }
    }
}

/// The dialog for a new entry or a change to one.
pub fn dialog(state: &State, draft: &EntryDraft, pending: bool) -> Node {
    let words = state.text();
    let open = !pending;
    let listed = draft.entry().is_some();
    // What the fields offer of the profile: the other nodes and groups.
    let inventory = state
        .inventory
        .for_profile(&draft.profile_id)
        .map(|inventory| &inventory.inventory);
    let (title, fields) = match &draft.form {
        EntryForm::Node(form) => (
            if listed {
                words.edit_node()
            } else {
                words.add_node()
            },
            node_form::rows(words, inventory, form, open),
        ),
        EntryForm::Group(form) => (
            if listed {
                words.edit_group()
            } else {
                words.add_group()
            },
            group_form::rows(words, inventory, form, open),
        ),
    };
    let delete = listed.then(|| {
        let label = if draft.confirming_delete {
            words.confirm_delete_entry()
        } else {
            words.delete()
        };
        button(label, ButtonStyle::Destructive)
            .enabled(open)
            .on_press(Msg::Entry(EntryMsg::Delete))
    });
    let mut rows = vec![heading(title)];
    rows.extend(fields);
    rows.push(actions(
        words,
        delete,
        pending,
        draft.can_save(),
        Msg::Entry(EntryMsg::Save),
    ));
    column(14.0, rows).width(WIDTH)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::latency::tests::{group, inventory, node};
    use crate::pages::form::buttons;
    use crate::pages::node_form::NodeField;
    use crate::pages::nodes::tests::state_with;
    use egrio_desktop::profile_source::FieldValue;

    fn profile() -> ProfileInventory {
        inventory(
            vec![node("HK"), node("TW")],
            vec![group("Proxy", "select", &["HK", "TW"])],
        )
    }

    #[test]
    fn a_new_entry_is_added_and_a_listed_one_changed_or_deleted() {
        let inventory = profile();
        let state = state_with(inventory.clone(), &[]);
        let mut draft = EntryDraft::new(&inventory, EntryForm::Node(NodeForm::new()));
        assert_eq!(draft.kind(), EntryKind::Node);
        assert_eq!(draft.entry(), None);
        assert!(
            !draft.can_save(),
            "a node needs a name, a server and a port"
        );
        assert_eq!(buttons(&dialog(&state, &draft, false)), ["Cancel", "Save"]);
        let form = draft.node().expect("the draft is a node's");
        form.set_text(NodeField::Name, "JP".into());
        form.set_text(NodeField::Server, "jp.example.com".into());
        form.set_text(NodeField::Port, "443".into());
        assert!(!draft.can_save(), "Shadowsocks requires a password");
        draft
            .node()
            .expect("the draft is a node's")
            .set_text(NodeField::Password, "secret".into());
        assert!(draft.can_save());
        let Some(EntryEdit::Add(fields)) = draft.save() else {
            panic!("a new entry is added");
        };
        assert_eq!(
            fields[0],
            ("name".to_string(), FieldValue::Text("JP".into()))
        );

        let form = GroupForm::edit(&inventory, &inventory.groups[0]);
        let mut draft = EntryDraft::new(&inventory, EntryForm::Group(form));
        assert_eq!(draft.kind(), EntryKind::Group);
        assert_eq!(draft.entry(), Some("Proxy"));
        assert_eq!(draft.save(), None, "nothing changed yet");
        assert_eq!(
            buttons(&dialog(&state, &draft, false)),
            ["Delete", "Cancel", "Save"]
        );
        draft.group().expect("the draft is a group's").values.name = "Media".into();
        assert_eq!(
            draft.save(),
            Some(EntryEdit::Update {
                name: "Proxy".into(),
                changes: vec![("name".to_string(), Some(FieldValue::Text("Media".into())))],
            })
        );
    }

    #[test]
    fn the_first_delete_press_asks_and_any_edit_takes_it_back() {
        let inventory = profile();
        let state = state_with(inventory.clone(), &[]);
        let form = NodeForm::edit(&inventory.proxies[0], serde_json::json!({}));
        let mut draft = EntryDraft::new(&inventory, EntryForm::Node(form));
        draft.confirming_delete = true;
        assert_eq!(
            buttons(&dialog(&state, &draft, false)),
            ["Confirm Delete", "Cancel", "Save"]
        );
        assert!(draft.group().is_none(), "the draft is a node's");
        assert!(draft.confirming_delete);
        let form = draft.node().expect("the draft is a node's");
        form.set_text(NodeField::Name, "HK 2".into());
        assert!(!draft.confirming_delete);
    }
}
