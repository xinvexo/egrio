//! The writes of the active profile's nodes and policy groups: the entry
//! dialog's save and delete of the entry it edits, and a page's of a list
//! its tiles were dragged into another order of. Each is made against the
//! version of the file the page shows, so a change made elsewhere in between
//! fails instead of touching other entries. A failed write while the dialog is
//! open pops up its modal error box without duplicating into the message panel.

use egrio_desktop::operations::profiles;
use egrio_desktop::profile_store::{EntryEdit, EntryKind, EntryList, ProfileInventory};
use egrio_desktop::user_error::UserError;

use super::Ui;
use crate::backend::Backend;
use crate::messages::{Level, Source, Title};
use crate::msg::{EntryMsg, EntryWrite, Msg};
use crate::pages::entry_form::{EntryDraft, EntryForm};
use crate::state::Dialog;

impl<B: Backend> Ui<B> {
    /// The entry dialog's draft, while nothing it started runs.
    pub(super) fn entry_draft(&mut self) -> Option<&mut EntryDraft> {
        match self.state.editable_form() {
            Some(Dialog::Entry(draft)) => Some(draft),
            _ => None,
        }
    }

    /// Opens the entry dialog on the fields `form` makes of the active
    /// profile's nodes and groups, unless a dialog is open or an order is
    /// being saved, which the dialog's write would be made against.
    pub(super) fn open_entry(&mut self, form: impl FnOnce(&ProfileInventory) -> Option<EntryForm>) {
        if self.state.dialog.is_some() || self.state.inventory.ordering() {
            return;
        }
        let Some(inventory) = self.current_inventory().map(|shown| &shown.inventory) else {
            return;
        };
        if let Some(form) = form(inventory) {
            let draft = EntryDraft::new(inventory, form);
            self.state.open_dialog(Dialog::Entry(draft));
        }
    }

    pub(super) fn entry(&mut self, msg: EntryMsg) {
        match msg {
            EntryMsg::Save => {
                let Some(draft) = self.entry_draft().filter(|draft| draft.can_save()) else {
                    return;
                };
                match draft.save() {
                    Some(edit) => self.write_entry(edit),
                    // Nothing to write.
                    None => self.close_dialog(),
                }
            }
            EntryMsg::Delete => {
                let Some(draft) = self.entry_draft() else {
                    return;
                };
                let Some(name) = draft.entry().map(String::from) else {
                    return;
                };
                if draft.confirming_delete {
                    self.write_entry(EntryEdit::Delete { name });
                } else {
                    draft.confirming_delete = true;
                }
            }
            EntryMsg::Written {
                request,
                kind,
                write,
                result,
            } => self.entry_written(request, kind, write, result),
            EntryMsg::Ordered { list, result } => {
                self.state.inventory.ordered();
                if let Err(error) = result {
                    let failed = match list {
                        EntryList::Nodes => Title::NodesReorderFailed,
                        EntryList::Groups => Title::GroupsReorderFailed,
                        EntryList::Members(_) => Title::MembersReorderFailed,
                    };
                    self.note(
                        Level::Error,
                        Source::Configuration,
                        failed,
                        Some(error.into()),
                    );
                }
                // The file's order, also after a failure.
                self.load_inventory();
                if matches!(list, EntryList::Groups) {
                    self.load_active_profile();
                }
            }
        }
    }

    /// Puts a list of the active profile's in another order, which shows
    /// from the drop on while the file follows. Answers whether it does:
    /// not while another order is being saved, nor for the order it has.
    pub(super) fn reorder_entries(&mut self, list: EntryList, order: Vec<String>) -> bool {
        let Some(shown) = self.current_inventory().map(|shown| &shown.inventory) else {
            return false;
        };
        let (profile_id, revision) = (shown.profile_id.clone(), shown.source_revision.clone());
        if self.state.inventory.ordering() || !self.state.inventory.reorder(&list, &order) {
            return false;
        }
        self.inventory_fence.invalidate();
        let runtime = self.desktop.runtime.clone();
        self.spawn(async move {
            let saved = list.clone();
            let result =
                profiles::reorder_profile_entries(&runtime, profile_id, saved, order, revision)
                    .await;
            Msg::Entry(EntryMsg::Ordered { list, result })
        });
        true
    }

    /// Starts a write of the entry the dialog edits.
    fn write_entry(&mut self, edit: EntryEdit) {
        let runtime = self.desktop.runtime.clone();
        let Some(draft) = self.entry_draft() else {
            return;
        };
        let (profile_id, revision) = (draft.profile_id.clone(), draft.source_revision.clone());
        let kind = draft.kind();
        let request = self.begin_dialog_write();
        let write = match &edit {
            EntryEdit::Add(_) => EntryWrite::Added,
            EntryEdit::Update { .. } => EntryWrite::Updated,
            EntryEdit::Delete { .. } => EntryWrite::Deleted,
        };
        self.spawn(async move {
            let result =
                profiles::edit_profile_entry(&runtime, profile_id, kind, edit, revision).await;
            Msg::Entry(EntryMsg::Written {
                request,
                kind,
                write,
                result,
            })
        });
    }

    /// The dialog's write ended: the dialog closes, or says why not.
    fn entry_written(
        &mut self,
        request: u64,
        kind: EntryKind,
        write: EntryWrite,
        result: Result<(), UserError>,
    ) {
        match result {
            Ok(()) => {
                if let Some(Dialog::Entry(draft)) = self.close_saved_dialog(request) {
                    // The policies page shows the group the dialog wrote,
                    // under the name it has now.
                    if let (EntryForm::Group(form), true) =
                        (&draft.form, write != EntryWrite::Deleted)
                    {
                        self.state.policies.show_named = Some(form.values.name.trim().to_string());
                    }
                }
            }
            Err(error) => {
                let failed = match (kind, write) {
                    (EntryKind::Node, EntryWrite::Added) => Title::NodeAddFailed,
                    (EntryKind::Node, EntryWrite::Updated) => Title::NodeUpdateFailed,
                    (EntryKind::Node, EntryWrite::Deleted) => Title::NodeDeleteFailed,
                    (EntryKind::Group, EntryWrite::Added) => Title::GroupAddFailed,
                    (EntryKind::Group, EntryWrite::Updated) => Title::GroupUpdateFailed,
                    (EntryKind::Group, EntryWrite::Deleted) => Title::GroupDeleteFailed,
                };
                self.dialog_write_failed(request, Source::Configuration, failed, error);
            }
        }
        self.load_inventory();
    }
}
