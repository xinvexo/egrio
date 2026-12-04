//! The nodes page's actions, a node's new place among them, and the changes
//! of a node's fields in the entry dialog ([`super::entries`]), where an
//! OpenVPN node's file can be chosen as well as typed. The dialog that edits
//! a node opens once the keys its entry writes are read from the profile's
//! file.

use egrio_desktop::operations::profiles;
use egrio_desktop::profile_store::EntryList;

use super::Ui;
use crate::backend::{Backend, FilePurpose, FileRequest};
use crate::msg::{Msg, NodesMsg};
use crate::pages::entry_form::EntryForm;
use crate::pages::node_form::{NodeField, NodeForm};

impl<B: Backend> Ui<B> {
    /// The fields of the node the entry dialog edits, for a change of one.
    fn node_form(&mut self) -> Option<&mut NodeForm> {
        self.entry_draft()?.node()
    }

    /// Reads what the entry of the node named `name` writes besides the
    /// fields its tile shows, which the dialog that edits it opens with:
    /// the page's read of the nodes does not carry them. Nothing is read
    /// where the dialog would not open ([`Ui::open_entry`]).
    fn read_node_options(&mut self, name: String) {
        if self.state.dialog.is_some() || self.state.inventory.ordering() {
            return;
        }
        let Some(inventory) = self.current_inventory().map(|shown| &shown.inventory) else {
            return;
        };
        let Some(node) = inventory.proxies.iter().find(|node| node.name == name) else {
            return;
        };
        let (profile_id, node_id) = (inventory.profile_id.clone(), node.id.clone());
        let source_revision = inventory.source_revision.clone();
        let request = self.node_options_fence.next();
        self.spawn_blocking(move || {
            let result = profiles::proxy_options(profile_id, node_id, source_revision.clone());
            Msg::Nodes(NodesMsg::Options {
                request,
                name,
                source_revision,
                result,
            })
        });
    }

    pub(super) fn nodes(&mut self, msg: NodesMsg) {
        match msg {
            NodesMsg::Add => self.open_entry(|_| Some(EntryForm::Node(NodeForm::new()))),
            NodesMsg::Edit(name) => self.read_node_options(name),
            NodesMsg::Options {
                request,
                name,
                source_revision,
                result,
            } => {
                if !self.node_options_fence.is_current(request) {
                    return;
                }
                match result {
                    // The dialog opens on the node as the page still lists
                    // it, from the version of the file its options are of.
                    Ok(options) => self.open_entry(|inventory| {
                        if inventory.source_revision != source_revision {
                            return None;
                        }
                        let node = inventory.proxies.iter().find(|node| node.name == name)?;
                        Some(EntryForm::Node(NodeForm::edit(node, options)))
                    }),
                    Err(error) => log::warn!("node options unavailable: {error}"),
                }
            }
            NodesMsg::Move(moved) => {
                let Some(shown) = self.current_inventory() else {
                    return;
                };
                let nodes = shown.inventory.proxies.iter();
                let names: Vec<String> = nodes.map(|node| node.name.clone()).collect();
                self.reorder_entries(EntryList::Nodes, moved.reorder(&names));
            }
            NodesMsg::DraftText(field, value) => {
                if let Some(form) = self.node_form() {
                    form.set_text(field, value);
                }
            }
            NodesMsg::DraftFlag(flag, on) => {
                if let Some(form) = self.node_form() {
                    form.set_flag(flag, on);
                }
            }
            NodesMsg::PickConfig => {
                if self.node_form().is_some() {
                    self.backend.choose_file(&FileRequest {
                        purpose: FilePurpose::NodeConfig,
                        extensions: vec!["ovpn".into(), "conf".into()],
                    });
                }
            }
            NodesMsg::ConfigChosen(path) => {
                let Some(path) = path else {
                    return;
                };
                if let Some(form) = self.node_form() {
                    form.set_text(NodeField::Config, path.display().to_string());
                }
            }
        }
    }
}
