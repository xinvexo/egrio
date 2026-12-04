//! The active profile's `tun` section (`route-exclude-address`): opening,
//! editing, and saving the TUN exclusions dialog against the revision shown on
//! the settings page.

use egrio_desktop::operations::settings;

use super::Ui;
use crate::backend::Backend;
use crate::messages::Title;
use crate::msg::{Msg, TunMsg};
use crate::pages::tun_form::TunDraft;
use crate::state::Dialog;

impl<B: Backend> Ui<B> {
    fn tun_draft(&mut self) -> Option<&mut TunDraft> {
        match self.state.editable_form() {
            Some(Dialog::Tun(draft)) => Some(draft),
            _ => None,
        }
    }

    pub(super) fn tun(&mut self, msg: TunMsg) {
        match msg {
            TunMsg::Edit => {
                if self.state.dialog.is_some() || self.state.transition_pending() {
                    return;
                }
                if let Some(network) = self.state.network.ready().and_then(Option::as_ref) {
                    self.state.open_dialog(Dialog::Tun(TunDraft::new(network)));
                }
            }
            TunMsg::AddAddress => {
                if let Some(draft) = self.tun_draft() {
                    draft.add_row();
                }
            }
            TunMsg::RemoveAddress(id) => {
                if let Some(draft) = self.tun_draft() {
                    draft.remove_row(id);
                }
            }
            TunMsg::SetAddress(id, value) => {
                if let Some(draft) = self.tun_draft() {
                    draft.set_address(id, value);
                }
            }
            TunMsg::Save => {
                let runtime = self.desktop.runtime.clone();
                let Some(draft) = self.tun_draft() else {
                    return;
                };
                let changes = draft.changes();
                if changes.is_empty() {
                    self.close_dialog();
                    return;
                }
                let (profile_id, revision) =
                    (draft.profile_id.clone(), draft.source_revision.clone());
                let request = self.begin_dialog_write();
                self.spawn(async move {
                    let result =
                        settings::edit_profile_tun(&runtime, profile_id, changes, revision).await;
                    Msg::Tun(TunMsg::Saved(request, result))
                });
            }
            TunMsg::Saved(request, result) => {
                self.network_dialog_saved(request, result, Title::TunSaveFailed);
            }
        }
    }
}
