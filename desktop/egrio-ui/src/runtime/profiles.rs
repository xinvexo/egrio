//! The profiles page's reads and actions, its add dialog's imports and its
//! edit dialog's rename and delete. A failed write goes to the dialog that
//! started it, or to the message panel if that dialog has closed.

use std::path::Path;

use egrio_desktop::operations::{profiles, settings};
use egrio_desktop::user_error::UserError;

use super::Ui;
use crate::backend::{Backend, FilePurpose, FileRequest};
use crate::messages::{Source, Title};
use crate::msg::{EditorMsg, ImportFailure, Msg, ProfilesMsg};
use crate::pages::profiles::{name_from_url, AddProfile, EditProfile};
use crate::state::{Change, Dialog, Section};

impl<B: Backend> Ui<B> {
    pub(super) fn load_profiles(&mut self) {
        let request = self.profiles_fence.next();
        self.spawn_blocking(move || {
            Msg::Profiles(ProfilesMsg::Loaded {
                request,
                result: profiles::list_profiles(),
            })
        });
    }

    /// The list and everything that follows the active profile.
    pub(super) fn reload_after_profile_change(&mut self) {
        self.load_profiles();
        self.load_active_profile();
        self.load_capture();
        self.load_core();
    }

    pub(super) fn profiles(&mut self, msg: ProfilesMsg) {
        let text = self.state.text();
        match msg {
            ProfilesMsg::Loaded { request, result } => {
                if !self.profiles_fence.is_current(request) {
                    return;
                }
                if let Ok(profiles) = &result {
                    self.state
                        .latency
                        .retain_profiles(profiles.iter().map(|profile| profile.id.as_str()));
                }
                self.state.profiles = result.into();
                if self.editor_follows_names() {
                    self.editor_dirty = true;
                }
            }
            ProfilesMsg::Apply(id) => {
                if self.state.transition_pending()
                    || self.state.profile_in_use() == Some(id.as_str())
                {
                    return;
                }
                let (runtime, profile_id) = (self.desktop.runtime.clone(), id.clone());
                self.begin_change(Change::Profile(id), async move {
                    Msg::Profiles(ProfilesMsg::Applied(
                        profiles::set_active_profile(&runtime, profile_id).await,
                    ))
                });
            }
            ProfilesMsg::Applied(result) => {
                self.state.change = None;
                let application = match result {
                    // The profile shows in use at once, and the reads that
                    // follow confirm it.
                    Ok(report) => {
                        self.set_active_profile(Ok(Some(report.profile)));
                        Ok(report.application)
                    }
                    Err(error) => Err(error),
                };
                self.configuration_changed(application, Title::ApplyFailed);
                self.reload_after_profile_change();
            }
            ProfilesMsg::Reapply => {
                let active = self.state.active_profile.ready().and_then(Option::as_ref);
                let Some(id) = active.map(|profile| profile.id.clone()) else {
                    return;
                };
                if self.state.transition_pending() {
                    return;
                }
                let runtime = self.desktop.runtime.clone();
                self.begin_change(Change::Reapply, async move {
                    Msg::Profiles(ProfilesMsg::Reapplied(
                        settings::reapply_profile(&runtime, id).await,
                    ))
                });
            }
            ProfilesMsg::Reapplied(result) => {
                self.state.change = None;
                let saved = result.as_ref().is_ok_and(|report| {
                    report.phase
                        != egrio_desktop::profile_configuration::ProfileConfigurationPhase::Rejected
                });
                self.configuration_changed(result, Title::ReapplyFailed);
                if saved {
                    self.note_outbound_config_changed();
                }
                self.reload_after_profile_change();
            }
            ProfilesMsg::Edit(id) => {
                if self.state.dialog.is_some() {
                    return;
                }
                if let Some(profile) = self.state.profile(&id) {
                    self.state
                        .open_dialog(Dialog::EditProfile(EditProfile::new(profile)));
                }
            }
            ProfilesMsg::EditName(name) => {
                if let Some(draft) = self.edit_draft() {
                    draft.name = name;
                    draft.confirming_delete = false;
                }
            }
            ProfilesMsg::Rename => {
                let Some(draft) = self.edit_draft().filter(|draft| draft.can_save()) else {
                    return;
                };
                let (id, name) = (draft.id.clone(), draft.name.trim().to_string());
                if self
                    .state
                    .profile(&id)
                    .is_some_and(|profile| profile.name == name)
                {
                    // Nothing to write.
                    self.close_dialog();
                    return;
                }
                let request = self.begin_dialog_write();
                self.spawn_blocking(move || {
                    Msg::Profiles(ProfilesMsg::Renamed(
                        request,
                        profiles::rename_profile(id, name),
                    ))
                });
            }
            ProfilesMsg::Renamed(request, result) => {
                self.edit_written(request, result.map(|_| ()), Title::RenameFailed);
                self.load_profiles();
                self.load_active_profile();
            }
            ProfilesMsg::Delete => {
                let Some(draft) = self.edit_draft() else {
                    return;
                };
                if !draft.confirming_delete {
                    draft.confirming_delete = true;
                    return;
                }
                let id = draft.id.clone();
                let stop_if_active = self.state.stop_before_deleting(&id);
                let request = self.begin_dialog_write();
                let runtime = self.desktop.runtime.clone();
                self.spawn(async move {
                    Msg::Profiles(ProfilesMsg::Deleted(
                        request,
                        profiles::delete_profile(&runtime, id, stop_if_active).await,
                    ))
                });
            }
            ProfilesMsg::Deleted(request, result) => {
                self.edit_written(request, result, Title::DeleteFailed);
                self.reload_after_profile_change();
            }
            ProfilesMsg::OpenAdd => {
                if self.state.dialog.is_none() {
                    self.state
                        .open_dialog(Dialog::AddProfile(AddProfile::default()));
                }
            }
            ProfilesMsg::AddName(name) => {
                if let Some(Dialog::AddProfile(draft)) = self.state.editable_form() {
                    draft.name = name;
                }
            }
            ProfilesMsg::AddUrl(url) => {
                if let Some(Dialog::AddProfile(draft)) = self.state.editable_form() {
                    draft.url = url;
                }
            }
            ProfilesMsg::Download => {
                let Some(Dialog::AddProfile(draft)) = self.state.editable_form() else {
                    return;
                };
                let url = draft.url.trim().to_string();
                if url.is_empty() {
                    return;
                }
                let name = Some(draft.name.trim())
                    .filter(|name| !name.is_empty())
                    .map(String::from)
                    .or_else(|| name_from_url(&url))
                    .unwrap_or_else(|| text.default_profile_name().into());
                let request = self.begin_dialog_write();
                self.spawn(async move {
                    let result = profiles::import_remote_profile(name, url)
                        .await
                        .map_err(ImportFailure::Download);
                    Msg::Profiles(ProfilesMsg::Imported(request, result))
                });
            }
            ProfilesMsg::ChooseFile => {
                if matches!(self.state.editable_form(), Some(Dialog::AddProfile(_))) {
                    self.backend.choose_file(&FileRequest {
                        purpose: FilePurpose::ImportProfile,
                        extensions: vec!["yaml".into(), "yml".into(), "txt".into()],
                    });
                }
            }
            ProfilesMsg::FileChosen(path) => {
                let (Some(path), Some(Dialog::AddProfile(draft))) =
                    (path, self.state.editable_form())
                else {
                    return;
                };
                let name = Some(draft.name.trim())
                    .filter(|name| !name.is_empty())
                    .map(String::from)
                    .or_else(|| file_stem(&path))
                    .unwrap_or_else(|| text.local_profile_name().into());
                let request = self.begin_dialog_write();
                self.spawn_blocking(move || {
                    let result = std::fs::read_to_string(&path)
                        .map_err(|error| ImportFailure::ReadFile(UserError::path_io(&path, error)))
                        .and_then(|yaml| {
                            profiles::import_clash_profile(name, yaml)
                                .map_err(ImportFailure::Import)
                        });
                    Msg::Profiles(ProfilesMsg::Imported(request, result))
                });
            }
            ProfilesMsg::NewBlank => {
                let Some(Dialog::AddProfile(draft)) = self.state.editable_form() else {
                    return;
                };
                let name = Some(draft.name.trim())
                    .filter(|name| !name.is_empty())
                    .map(String::from)
                    .unwrap_or_else(|| text.new_profile_name().into());
                self.close_dialog();
                let (_, editor_changed) = self.editor(EditorMsg::New { name });
                self.editor_dirty |= editor_changed;
            }
            ProfilesMsg::Imported(request, result) => match result {
                Ok(_) => {
                    self.close_saved_dialog(request);
                    self.reload_after_profile_change();
                }
                Err(failure) => {
                    let (title, detail) = match failure {
                        ImportFailure::Download(error) => (Title::DownloadFailed, error),
                        ImportFailure::ReadFile(error) => (Title::FileReadFailed, error),
                        ImportFailure::Import(error) => (Title::ImportFailed, error),
                    };
                    self.dialog_write_failed(request, Source::Configuration, title, detail);
                }
            },
        }
    }

    /// The edit dialog's draft, while nothing it started runs.
    fn edit_draft(&mut self) -> Option<&mut EditProfile> {
        match self.state.editable_form() {
            Some(Dialog::EditProfile(draft)) => Some(draft),
            _ => None,
        }
    }

    /// The edit dialog's write ended: the dialog closes, or opens its error
    /// box under `failed` (falling back to the message panel only if the
    /// dialog already closed).
    fn edit_written(&mut self, request: u64, result: Result<(), UserError>, failed: Title) {
        match result {
            Ok(()) => {
                self.close_saved_dialog(request);
            }
            Err(error) => {
                self.dialog_write_failed(request, Source::Configuration, failed, error);
            }
        }
    }

    /// Reads the list again when the profiles page shows.
    pub(super) fn profiles_changed(&mut self) {
        if self.main.is_some() && self.state.section == Section::Profiles {
            self.load_profiles();
        }
    }
}

fn file_stem(path: &Path) -> Option<String> {
    path.file_stem()
        .and_then(|stem| stem.to_str())
        .filter(|stem| !stem.is_empty())
        .map(String::from)
}
