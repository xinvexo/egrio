//! The rules page's reads and actions: the active profile's rules, which the
//! connections page names too, and the counts of the connections each
//! matched; the changes made from the table and the dialog; the rule sets'
//! updates and the route test. A change is made against the version of the
//! file the page shows, so one made elsewhere in between fails instead of
//! touching other rules. Successes show in place; failures and the summary
//! of a rule set update go to the message record.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use egrio_core::{RouteMatchInput, TransportNetwork};
use egrio_desktop::operations::profiles::{self, RuleFields};
use egrio_desktop::operations::telemetry;
use egrio_desktop::profile_store::ProfileRuleList;
use egrio_desktop::rule_provider_fetch::RuleProviderRefreshReport;
use egrio_desktop::user_error::UserError;

use super::Ui;
use crate::backend::{Backend, FilePurpose, FileRequest};
use crate::messages::{Level, Source, Title};
use crate::msg::{Msg, RulesMsg};
use crate::order::Move;
use crate::pages::rules::{shown_selection, RuleDraft};
use crate::state::{Dialog, Section};

impl<B: Backend> Ui<B> {
    /// Reads the active profile's rules.
    pub(super) fn load_rules(&mut self) {
        let Some(profile) = self.state.active_profile.ready().and_then(Option::as_ref) else {
            return;
        };
        let request = self.rules_fence.next();
        let profile_id = profile.id.clone();
        self.spawn_blocking(move || {
            Msg::Rules(RulesMsg::Loaded {
                request,
                result: profiles::profile_rules(profile_id.clone()),
                profile_id,
            })
        });
    }

    /// Reads the rules again when the list shown is not the active
    /// profile's current file.
    pub(super) fn rules_follow_profile(&mut self) {
        let Some(profile) = self.state.active_profile.ready().and_then(Option::as_ref) else {
            return;
        };
        let current = self
            .state
            .rules
            .list_for(&profile.id)
            .is_some_and(|list| list.source_revision == profile.source_revision);
        if !current {
            self.load_rules();
        }
    }

    /// The connections each rule matched, an in-memory read.
    pub(super) fn load_hits(&mut self) -> bool {
        let Some(profile) = self.state.active_profile.ready().and_then(Option::as_ref) else {
            return false;
        };
        let hits = telemetry::rule_hits(&self.desktop.history, &profile.id);
        self.state.rules.set_hits(hits)
    }

    /// The list shown, if it is the active profile's.
    fn shown_rules(&self) -> Option<&ProfileRuleList> {
        let profile = self.state.active_profile.ready().and_then(Option::as_ref)?;
        self.state
            .rules
            .list_for(&profile.id)
            .map(std::rc::Rc::as_ref)
    }

    fn rule_draft(&mut self) -> Option<&mut RuleDraft> {
        match self.state.editable_form() {
            Some(Dialog::Rule(draft)) => Some(draft),
            _ => None,
        }
    }

    pub(super) fn rules(&mut self, msg: RulesMsg) {
        match msg {
            RulesMsg::Loaded {
                request,
                profile_id,
                result,
            } => {
                if !self.rules_fence.is_current(request) {
                    return;
                }
                let active = self
                    .state
                    .active_profile
                    .ready()
                    .and_then(Option::as_ref)
                    .map(|profile| profile.id.as_str());
                // A read for a profile no longer in use.
                if active == Some(profile_id.as_str()) {
                    self.state.rules.set_list(result.into());
                }
            }
            RulesMsg::Filter(filter) => self.state.rules.filter = filter,
            RulesMsg::Select(keys) => self.state.rules.selected = keys,
            RulesMsg::Edit(id) => {
                let Some(list) = self.shown_rules() else {
                    return;
                };
                let draft = list
                    .place(&id)
                    .and_then(|place| RuleDraft::edit(list, place));
                if let Some(draft) = draft {
                    if !self.state.rules.saving && self.state.dialog.is_none() {
                        self.state.open_dialog(Dialog::Rule(draft));
                    }
                }
            }
            RulesMsg::Add => {
                if self.state.rules.saving || self.state.dialog.is_some() {
                    return;
                }
                if let Some(list) = self.shown_rules() {
                    self.state.open_dialog(Dialog::Rule(RuleDraft::new(list)));
                }
            }
            RulesMsg::Delete => self.delete_rules(),
            RulesMsg::Deleted(result) => {
                self.state.rules.saving = false;
                match result {
                    Ok(()) => {
                        self.state.rules.selected.clear();
                        self.note_rule_egress_change();
                    }
                    Err(error) => self.note(
                        Level::Error,
                        Source::Rules,
                        Title::RulesDeleteFailed,
                        Some(error.into()),
                    ),
                }
                self.load_rules();
            }
            RulesMsg::Move(moved) => self.move_rules(&moved),
            RulesMsg::Moved(result) => {
                self.state.rules.saving = false;
                match result {
                    Ok(()) => self.note_rule_egress_change(),
                    Err(error) => self.note(
                        Level::Error,
                        Source::Rules,
                        Title::RulesReorderFailed,
                        Some(error.into()),
                    ),
                }
                // The file's order, also after a failure.
                self.load_rules();
            }
            RulesMsg::RefreshProviders => {
                let Some(profile_id) = self.shown_rules().map(|list| list.profile_id.clone())
                else {
                    return;
                };
                if self.state.rules.refreshing {
                    return;
                };
                self.state.rules.refreshing = true;
                let runtime = self.desktop.runtime.clone();
                self.spawn(async move {
                    Msg::Rules(RulesMsg::ProvidersRefreshed(
                        profiles::update_all_rule_providers(&runtime, profile_id).await,
                    ))
                });
            }
            RulesMsg::ProvidersRefreshed(result) => {
                self.state.rules.refreshing = false;
                match result {
                    Ok(report) => {
                        let any_updated = !report.updated.is_empty();
                        self.providers_refreshed(report);
                        if any_updated {
                            self.note_rule_egress_change();
                        }
                    }
                    Err(error) => self.note(
                        Level::Error,
                        Source::Rules,
                        Title::ProvidersRefreshFailed,
                        Some(error.into()),
                    ),
                }
                self.load_rules();
            }
            RulesMsg::ProviderFetched(result) => {
                if let Err(error) = result {
                    self.note(
                        Level::Error,
                        Source::Rules,
                        Title::ProviderFetchFailed,
                        Some(error.into()),
                    );
                }
                self.load_rules();
            }
            RulesMsg::ResetHits => {
                if let Some(profile) = self.state.active_profile.ready().and_then(Option::as_ref) {
                    telemetry::reset_rule_hits(&self.desktop.history, &profile.id);
                    self.load_hits();
                }
            }
            RulesMsg::RouteTarget(target) => self.state.rules.route.target = target,
            RulesMsg::TestRoute => self.test_route(),
            RulesMsg::RouteTested { target, result } => {
                let route = &mut self.state.rules.route;
                route.running = false;
                route.result = Some((target, *result));
            }
            RulesMsg::DraftKind(kind) => {
                if let Some(draft) = self.rule_draft() {
                    draft.set_kind(&kind);
                }
            }
            RulesMsg::DraftPayload(payload) => {
                if let Some(draft) = self.rule_draft() {
                    draft.payload = payload;
                }
            }
            RulesMsg::DraftRuleSetChoice(selected) => {
                let provider = (!selected.is_empty())
                    .then(|| {
                        self.shown_rules().and_then(|list| {
                            list.rule_providers
                                .iter()
                                .find(|provider| provider.name == selected)
                                .cloned()
                        })
                    })
                    .flatten();
                if let Some(draft) = self.rule_draft() {
                    draft.choose_rule_set(&selected, provider.as_ref());
                }
            }
            RulesMsg::DraftRuleSetName(name) => {
                if let Some(draft) = self.rule_draft() {
                    draft.rule_set.name = name;
                }
            }
            RulesMsg::DraftRuleSetBehavior(behavior) => {
                if let Some(draft) = self.rule_draft() {
                    draft.rule_set.behavior = behavior;
                    if !draft.takes_no_resolve() {
                        draft.no_resolve = false;
                    }
                }
            }
            RulesMsg::DraftRuleSetType(source_kind) => {
                if let Some(draft) = self.rule_draft() {
                    if source_kind == "inline" {
                        draft.rule_set.ensure_inline_row();
                    }
                    draft.rule_set.source_kind = source_kind;
                }
            }
            RulesMsg::DraftRuleSetUrl(url) => {
                if let Some(draft) = self.rule_draft() {
                    draft.rule_set.url = url;
                }
            }
            RulesMsg::DraftRuleSetPath(path) => {
                if let Some(draft) = self.rule_draft() {
                    draft.rule_set.path = path;
                }
            }
            RulesMsg::DraftRuleSetInterval(interval) => {
                if let Some(draft) = self.rule_draft() {
                    draft.rule_set.interval = interval;
                }
            }
            RulesMsg::AddInlineEntry => {
                if let Some(draft) = self.rule_draft() {
                    draft.rule_set.add_inline_row();
                }
            }
            RulesMsg::RemoveInlineEntry(id) => {
                if let Some(draft) = self.rule_draft() {
                    draft.rule_set.remove_inline_row(id);
                }
            }
            RulesMsg::SetInlineEntry(id, value) => {
                if let Some(draft) = self.rule_draft() {
                    draft.rule_set.set_inline_row(id, value);
                }
            }
            RulesMsg::DraftOutbound(outbound) => {
                if let Some(draft) = self.rule_draft() {
                    draft.outbound = outbound;
                }
            }
            RulesMsg::DraftNoResolve(on) => {
                if let Some(draft) = self.rule_draft() {
                    draft.no_resolve = on;
                }
            }
            RulesMsg::PickExecutable => {
                if self.rule_draft().is_some() {
                    self.backend.choose_file(&FileRequest {
                        purpose: FilePurpose::RuleExecutable,
                        extensions: Vec::new(),
                    });
                }
            }
            RulesMsg::ExecutableChosen(path) => {
                let Some(path) = path else {
                    return;
                };
                if let Some(draft) = self.rule_draft() {
                    draft.payload = program_payload(&draft.kind, &real_path(path));
                }
            }
            RulesMsg::PickRuleSetFile => {
                if self.rule_draft().is_some() {
                    self.backend.choose_file(&FileRequest {
                        purpose: FilePurpose::RuleSetFile,
                        extensions: vec!["yaml".into(), "yml".into(), "txt".into()],
                    });
                }
            }
            RulesMsg::RuleSetFileChosen(path) => {
                let Some(path) = path else {
                    return;
                };
                if let Some(draft) = self.rule_draft() {
                    draft.rule_set.path = path.display().to_string();
                }
            }
            RulesMsg::Save => self.save_rule(),
            RulesMsg::Saved {
                request,
                profile_id,
                result,
                added,
            } => {
                let failed = if added {
                    Title::RuleAddFailed
                } else {
                    Title::RuleUpdateFailed
                };
                match result {
                    Ok(fetch) => {
                        self.close_saved_dialog(request);
                        if let Some(provider) = fetch {
                            self.fetch_provider(profile_id, provider);
                        }
                        self.note_rule_egress_change();
                    }
                    Err(error) => {
                        self.dialog_write_failed(request, Source::Rules, failed, error);
                    }
                }
                self.load_rules();
            }
        }
    }

    fn note_rule_egress_change(&mut self) {
        let rule_mode = self
            .state
            .active_profile
            .ready()
            .and_then(Option::as_ref)
            .is_some_and(|p| p.traffic_policy_mode == egrio_core::TrafficPolicyMode::Rule);
        if rule_mode {
            self.note_outbound_config_changed();
        }
    }

    /// Deletes the rules the page shows as selected.
    fn delete_rules(&mut self) {
        let Some(list) = self.shown_rules() else {
            return;
        };
        let ids = shown_selection(&self.state);
        if ids.is_empty() || self.state.rules.saving {
            return;
        }
        let (profile_id, revision) = (list.profile_id.clone(), list.source_revision.clone());
        self.state.rules.saving = true;
        let runtime = self.desktop.runtime.clone();
        self.spawn(async move {
            Msg::Rules(RulesMsg::Deleted(
                profiles::delete_profile_rules(&runtime, profile_id, ids, revision).await,
            ))
        });
    }

    fn move_rules(&mut self, moved: &Move) {
        let Some(list) = self.shown_rules() else {
            return;
        };
        if self.state.rules.saving || !self.state.rules.filter.trim().is_empty() {
            return;
        }
        let order: Vec<String> = (0..list.rules.len())
            .map(ProfileRuleList::rule_id)
            .collect();
        let moved = moved.reorder(&order);
        if moved == order {
            return;
        }
        let runtime = self.desktop.runtime.clone();
        let (profile_id, revision) = (list.profile_id.clone(), list.source_revision.clone());
        self.state.rules.saving = true;
        self.state.rules.reorder(&moved);
        self.rules_fence.invalidate();
        self.spawn(async move {
            Msg::Rules(RulesMsg::Moved(
                profiles::reorder_profile_rules(&runtime, profile_id, moved, revision).await,
            ))
        });
    }

    fn save_rule(&mut self) {
        let runtime = self.desktop.runtime.clone();
        let Some(draft) = self.rule_draft().filter(|draft| draft.can_save()) else {
            return;
        };
        let failed = if draft.rule_id.is_none() {
            Title::RuleAddFailed
        } else {
            Title::RuleUpdateFailed
        };
        let rule_set = (draft.kind == "RULE-SET")
            .then(|| draft.rule_set.to_definition())
            .transpose();
        let rule_set = match rule_set {
            Ok(rule_set) => rule_set,
            Err(error) => {
                self.state
                    .dialog
                    .as_mut()
                    .expect("open rule draft")
                    .show_error(failed, error);
                return;
            }
        };
        let rule = RuleFields {
            kind: draft.kind.clone(),
            payload: draft.saved_payload(),
            outbound: draft.outbound.clone(),
            no_resolve: draft.no_resolve && draft.takes_no_resolve(),
            rule_set,
        };
        let (profile_id, rule_id, revision) = (
            draft.profile_id.clone(),
            draft.rule_id.clone(),
            draft.source_revision.clone(),
        );
        let request = self.begin_dialog_write();
        self.spawn(async move {
            let added = rule_id.is_none();
            let result =
                profiles::save_profile_rule(&runtime, profile_id.clone(), rule_id, rule, revision)
                    .await;
            Msg::Rules(RulesMsg::Saved {
                request,
                profile_id,
                result,
                added,
            })
        });
    }

    fn fetch_provider(&mut self, profile_id: String, provider: String) {
        let runtime = self.desktop.runtime.clone();
        self.spawn(async move {
            Msg::Rules(RulesMsg::ProviderFetched(
                profiles::update_rule_provider(&runtime, profile_id, provider).await,
            ))
        });
    }

    /// One summary of a rule set update, which shows nowhere else.
    fn providers_refreshed(&mut self, report: RuleProviderRefreshReport) {
        let (updated, unchanged, failed) = (
            report.updated.len(),
            report.unchanged.len(),
            report.failures.len(),
        );
        if updated + unchanged + failed == 0 {
            self.note(Level::Info, Source::Rules, Title::NoRuleSetsToUpdate, None);
            return;
        }
        let level = match (failed, updated + unchanged) {
            (0, _) => Level::Info,
            (_, 0) => Level::Error,
            _ => Level::Warning,
        };
        let detail =
            (!report.failures.is_empty()).then(|| UserError::ItemFailures(report.failures).into());
        self.note(
            level,
            Source::Rules,
            Title::ProvidersRefreshed {
                updated,
                unchanged,
                failed,
            },
            detail,
        );
    }

    fn test_route(&mut self) {
        let target = self.state.rules.route.target.trim().to_string();
        if target.is_empty() || self.state.rules.route.running {
            return;
        }
        self.state.rules.route.running = true;
        let ip = target.parse::<IpAddr>().ok();
        let input = RouteMatchInput {
            host: ip.is_none().then(|| target.clone()),
            destination_ip: ip,
            process_name: None,
            process_path: None,
            destination_port: Some(443),
            source_ip: None,
            source_port: None,
            network: Some(TransportNetwork::Tcp),
        };
        let runtime = self.desktop.runtime.clone();
        self.spawn(async move {
            let result = profiles::evaluate_active_profile_route(&runtime, input).await;
            Msg::Rules(RulesMsg::RouteTested {
                target,
                result: Box::new(result),
            })
        });
    }

    /// The rules page is shown: its rules and their counts.
    pub(super) fn load_rules_page(&mut self) {
        self.rules_follow_profile();
        self.inventory_follows_profile();
        self.load_hits();
    }

    /// What the rules page reads every two seconds.
    pub(super) fn poll_rules(&mut self) -> bool {
        self.load_hits()
    }

    /// The profile's file may have changed: the rules shown follow it.
    pub(super) fn rules_profiles_changed(&mut self) {
        if self.main.is_some() && self.state.section == Section::Rules {
            self.load_rules();
        }
    }
}

/// The path the system knows the chosen program by, which is the one its
/// processes are found under: on macOS and Linux that is the file's real
/// path, the links on the way to it resolved (`/Applications/Safari.app` is a
/// link into the system volume, `/usr/bin/python3` one to the interpreter of
/// some version).
fn real_path(path: PathBuf) -> PathBuf {
    if cfg!(unix) {
        std::fs::canonicalize(&path).unwrap_or(path)
    } else {
        path
    }
}

/// What a process rule names for the chosen program: its whole path, or its
/// name, an app bundle's without `.app`. A macOS app is a folder of programs;
/// the Core takes its path and its name for all of them.
fn program_payload(kind: &str, path: &Path) -> String {
    if kind == "PROCESS-PATH" {
        return path.display().to_string();
    }
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    name.strip_suffix(".app").map(String::from).unwrap_or(name)
}

#[cfg(test)]
mod tests {
    use super::program_payload;
    use std::path::Path;

    #[test]
    fn a_process_rule_names_the_program_by_name_or_path() {
        let app = Path::new("/Applications/Telegram.app");
        assert_eq!(program_payload("PROCESS-NAME", app), "Telegram");
        assert_eq!(
            program_payload("PROCESS-PATH", app),
            "/Applications/Telegram.app"
        );
        assert_eq!(
            program_payload("PROCESS-NAME", Path::new("/usr/bin/curl")),
            "curl"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_chosen_link_is_the_program_it_leads_to() {
        let directory = std::env::temp_dir().join(format!("egrio-program-{}", std::process::id()));
        std::fs::create_dir_all(directory.join("real.app")).unwrap();
        std::os::unix::fs::symlink(directory.join("real.app"), directory.join("link.app")).unwrap();
        let real = std::fs::canonicalize(directory.join("real.app")).unwrap();
        assert_eq!(super::real_path(directory.join("link.app")), real);
        assert_eq!(
            program_payload(
                "PROCESS-NAME",
                &super::real_path(directory.join("link.app"))
            ),
            "real"
        );
        let _ = std::fs::remove_dir_all(directory);
    }
}
