//! The active profile's `dns` section: the settings page's switch, which
//! turns the section on or off, and the DNS dialog, which changes its keys.
//! Both write the profile's file against the version the settings page
//! shows. The Core takes no change of its DNS alone, so a running Core of
//! the profile takes what is written as a whole profile. A failed save while
//! the dialog is open opens its modal error box without duplicating into the
//! message panel.

use egrio_desktop::operations::settings;
use egrio_desktop::profile_configuration::ProfileConfigurationUpdateReport;
use egrio_desktop::profile_source::FieldValue;
use egrio_desktop::user_error::UserError;

use super::Ui;
use crate::backend::Backend;
use crate::messages::{Source, Title};
use crate::msg::{DnsMsg, Msg};
use crate::pages::dns_form::DnsDraft;
use crate::state::{Change, Dialog, Remote};

impl<B: Backend> Ui<B> {
    /// The DNS dialog's draft, while its save does not run.
    fn dns_draft(&mut self) -> Option<&mut DnsDraft> {
        match self.state.editable_form() {
            Some(Dialog::Dns(draft)) => Some(draft),
            _ => None,
        }
    }

    pub(super) fn dns(&mut self, msg: DnsMsg) {
        match msg {
            DnsMsg::Enable(enabled) => {
                if self.state.transition_pending() {
                    return;
                }
                let Some(network) = self.state.network.ready().and_then(Option::as_ref) else {
                    return;
                };
                let runtime = self.desktop.runtime.clone();
                let (profile_id, revision) =
                    (network.profile_id.clone(), network.source_revision.clone());
                self.begin_change(Change::Dns(enabled), async move {
                    let changes = vec![("enable".to_string(), Some(FieldValue::Flag(enabled)))];
                    let result =
                        settings::edit_profile_dns(&runtime, profile_id, changes, revision).await;
                    Msg::Dns(DnsMsg::Enabled(result))
                });
            }
            DnsMsg::Enabled(result) => {
                // The saved switch shows at once; the settings read next
                // confirm it.
                let change = self.state.change.take().map(|running| running.change);
                if let (Ok(_), Some(Change::Dns(enabled)), Remote::Ready(Some(network))) =
                    (&result, change, &mut self.state.network)
                {
                    network.dns.enable = enabled;
                }
                self.network_section_written(result, Title::DnsSaveFailed);
            }
            DnsMsg::Edit => {
                if self.state.dialog.is_some() || self.state.transition_pending() {
                    return;
                }
                if let Some(network) = self.state.network.ready().and_then(Option::as_ref) {
                    self.state.open_dialog(Dialog::Dns(DnsDraft::new(network)));
                }
            }
            DnsMsg::DraftMode(mode) => {
                if let Some(draft) = self.dns_draft() {
                    draft.values.mode = Some(mode);
                }
            }
            DnsMsg::DraftText(field, value) => {
                if let Some(draft) = self.dns_draft() {
                    draft.values.set_text(field, value);
                }
            }
            DnsMsg::DraftFlag(flag, on) => {
                if let Some(draft) = self.dns_draft() {
                    draft.values.set_flag(flag, on);
                }
            }
            DnsMsg::AddPolicy => {
                if let Some(draft) = self.dns_draft() {
                    draft.add_policy();
                }
            }
            DnsMsg::RemovePolicy(id) => {
                if let Some(draft) = self.dns_draft() {
                    draft.remove_policy(id);
                }
            }
            DnsMsg::PolicyDomains(id, domains) => {
                if let Some(policy) = self.dns_draft().and_then(|draft| draft.policy(id)) {
                    policy.domains = domains;
                }
            }
            DnsMsg::PolicyServers(id, servers) => {
                if let Some(policy) = self.dns_draft().and_then(|draft| draft.policy(id)) {
                    policy.servers = servers;
                }
            }
            DnsMsg::Save => {
                let runtime = self.desktop.runtime.clone();
                let Some(draft) = self.dns_draft().filter(|draft| draft.can_save()) else {
                    return;
                };
                let changes = draft.changes();
                if changes.is_empty() {
                    // Nothing to write.
                    self.close_dialog();
                    return;
                }
                let (profile_id, revision) =
                    (draft.profile_id.clone(), draft.source_revision.clone());
                let request = self.begin_dialog_write();
                self.spawn(async move {
                    let result =
                        settings::edit_profile_dns(&runtime, profile_id, changes, revision).await;
                    Msg::Dns(DnsMsg::Saved(request, result))
                });
            }
            DnsMsg::Saved(request, result) => {
                self.network_dialog_saved(request, result, Title::DnsSaveFailed);
            }
        }
    }

    pub(super) fn network_dialog_saved(
        &mut self,
        request: u64,
        result: Result<ProfileConfigurationUpdateReport, UserError>,
        failed: Title,
    ) {
        match result {
            Ok(report) => {
                self.close_saved_dialog(request);
                self.network_section_written(Ok(report), failed);
            }
            Err(error) => {
                self.dialog_write_failed(request, Source::Configuration, failed, error);
                self.reload_network_section();
            }
        }
    }

    /// A write of a profile network section (`dns` or `tun`) ended outside an
    /// open dialog error box: records runtime phase notices or failures in the
    /// message panel and reloads the profile's network state.
    pub(super) fn network_section_written(
        &mut self,
        result: Result<ProfileConfigurationUpdateReport, UserError>,
        failed: Title,
    ) {
        let saved = result.as_ref().is_ok_and(|report| {
            report.phase
                != egrio_desktop::profile_configuration::ProfileConfigurationPhase::Rejected
        });
        self.configuration_changed(result, failed);
        if saved {
            self.note_outbound_config_changed();
        }
        self.reload_network_section();
    }

    pub(super) fn reload_network_section(&mut self) {
        self.load_network_settings();
        self.load_active_profile();
        self.load_capture();
        self.load_core();
    }
}
