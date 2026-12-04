//! The editor window's reads, checks and saves. The YAML check runs off the
//! main thread, one at a time: edits made while it runs are checked once it
//! returns, so a burst of typing costs one check of its last text.

use std::sync::Arc;

use egrio_desktop::operations::profiles;
use egrio_desktop::profile_source::yaml_problem;
use egrio_desktop::profile_store::ProfileSourceDocument;
use egrio_desktop::user_error::UserError;

use super::Ui;
use crate::backend::Backend;
use crate::editor::{Document, Editor};
use crate::messages::{Level, Source, Title};
use crate::msg::{EditorMsg, EditorSave, Msg};
use crate::state::Remote;

impl<B: Backend> Ui<B> {
    /// Handles an editor message and returns `(main_dirty, editor_dirty)` so
    /// keystrokes and background YAML checks inside the editor window never
    /// rebuild or reconcile the main window.
    pub(super) fn editor(&mut self, msg: EditorMsg) -> (bool, bool) {
        match msg {
            EditorMsg::Edit(id) => {
                if self.keep_open_editor(Some(&id)) {
                    return (false, false);
                }
                let Some(name) = self.state.profile(&id).map(|profile| profile.name.clone()) else {
                    return (false, false);
                };
                let instance = self.next_editor_instance();
                self.show_editor(Editor::existing(instance, id.clone(), name));
                self.load_editor_source(instance, id);
                (true, true)
            }
            EditorMsg::New { name } => {
                if self.keep_open_editor(None) {
                    return (false, false);
                }
                let instance = self.next_editor_instance();
                let text = self.state.text();
                self.show_editor(Editor::new_profile(instance, name, text));
                self.check_editor();
                (true, true)
            }
            EditorMsg::Loaded { instance, result } => {
                self.editor_loaded(instance, result);
                (false, true)
            }
            EditorMsg::Changed(text) => {
                let Some(editor) = self.state.editor.as_mut() else {
                    return (false, false);
                };
                let Remote::Ready(document) = &mut editor.document else {
                    return (false, false);
                };
                document.change(text);
                self.check_editor();
                (false, true)
            }
            EditorMsg::Checked {
                instance,
                revision,
                problem,
            } => {
                if let Some(Remote::Ready(document)) = self
                    .state
                    .editor
                    .as_mut()
                    .filter(|editor| editor.instance == instance)
                    .map(|editor| &mut editor.document)
                {
                    document.checking = false;
                    if revision > document.checked {
                        document.checked = revision;
                        document.problem = problem;
                    }
                }
                self.check_editor();
                (false, true)
            }
            EditorMsg::Save => {
                self.save_editor();
                (false, true)
            }
            EditorMsg::Saved {
                instance,
                yaml,
                result,
            } => {
                self.editor_saved(instance, yaml, result);
                (true, true)
            }
            EditorMsg::Revert => {
                if let Some(editor) = self.state.editor.as_mut() {
                    editor.revert();
                    self.check_editor();
                }
                (false, true)
            }
            EditorMsg::Format => {
                let Some(editor) = self.state.editor.as_mut() else {
                    return (false, false);
                };
                if !editor.can_format() {
                    return (false, false);
                }
                let instance = editor.instance;
                let Remote::Ready(document) = &mut editor.document else {
                    return (false, false);
                };
                let (draft, revision) = (document.draft.clone(), document.revision);
                document.formatting = Some(revision);
                self.spawn_blocking(move || {
                    let formatted = crate::code::format(&draft)
                        .filter(|formatted| formatted.as_str() != &*draft)
                        .map(Arc::<str>::from);
                    Msg::Editor(EditorMsg::Formatted {
                        instance,
                        revision,
                        formatted,
                    })
                });
                (false, true)
            }
            EditorMsg::Formatted {
                instance,
                revision,
                formatted,
            } => {
                let applied = if let Some(editor) = self
                    .state
                    .editor
                    .as_mut()
                    .filter(|editor| editor.instance == instance)
                {
                    let saving = editor.saving;
                    match &mut editor.document {
                        Remote::Ready(document) => {
                            document.apply_formatted(revision, saving, formatted)
                        }
                        _ => false,
                    }
                } else {
                    false
                };
                if applied {
                    self.check_editor();
                }
                (false, true)
            }
            // Unsaved changes go with the window.
            EditorMsg::Close => {
                self.state.editor = None;
                (true, true)
            }
        }
    }

    /// One editor at a time: an open one that already edits `profile`, or
    /// whose text has changes or is saving, stays as it is and comes to the
    /// front; otherwise it gives way to the one asked for.
    fn keep_open_editor(&mut self, profile: Option<&str>) -> bool {
        let Some(editor) = self.state.editor.as_ref() else {
            return false;
        };
        let same = profile.is_some() && editor.profile.as_deref() == profile;
        let unsaved = editor.saving || editor.document.ready().is_some_and(Document::edited);
        if same || unsaved {
            self.backend.bring_editor_to_front();
        }
        same || unsaved
    }

    /// Shows `editor`, in the open editor window when there is one.
    fn show_editor(&mut self, editor: Editor) {
        if self.state.editor.replace(editor).is_some() {
            self.backend.bring_editor_to_front();
        }
    }

    /// The edited profile was renamed: the window takes its new name.
    pub(super) fn editor_follows_names(&mut self) -> bool {
        let (Some(editor), Remote::Ready(profiles)) =
            (self.state.editor.as_mut(), &self.state.profiles)
        else {
            return false;
        };
        if let Some(profile) = profiles
            .iter()
            .find(|profile| Some(profile.id.as_str()) == editor.profile.as_deref())
        {
            if profile.name != editor.name {
                editor.name = profile.name.clone();
                return true;
            }
        }
        false
    }

    fn next_editor_instance(&mut self) -> u64 {
        self.editor_instances += 1;
        self.editor_instances
    }

    fn load_editor_source(&self, instance: u64, id: String) {
        self.spawn_blocking(move || {
            Msg::Editor(EditorMsg::Loaded {
                instance,
                result: profiles::profile_source(id),
            })
        });
    }

    fn editor_loaded(&mut self, instance: u64, result: Result<ProfileSourceDocument, String>) {
        let Some(editor) = self
            .state
            .editor
            .as_mut()
            .filter(|editor| editor.instance == instance)
        else {
            return;
        };
        let source = match result {
            Ok(source) if editor.profile.as_deref() == Some(source.profile_id.as_str()) => source,
            Ok(_) => return,
            Err(error) => {
                if matches!(editor.document, Remote::Loading) {
                    editor.document = Remote::Failed(error);
                }
                return;
            }
        };
        match &mut editor.document {
            // A file that changed under the user's changes stays theirs; the
            // save then finds that the file moved on.
            Remote::Ready(document) if editor.saving || document.edited() => return,
            Remote::Ready(document) => document.read_again(source.yaml, source.source_revision),
            Remote::Loading | Remote::Failed(_) => {
                editor.document =
                    Remote::Ready(Document::read(source.yaml, source.source_revision));
            }
        }
        self.check_editor();
    }

    /// Checks the draft unless a check runs or the last one is of this draft.
    fn check_editor(&mut self) {
        let Some(editor) = self.state.editor.as_mut() else {
            return;
        };
        let instance = editor.instance;
        let Remote::Ready(document) = &mut editor.document else {
            return;
        };
        if document.checking || document.checked == document.revision {
            return;
        }
        document.checking = true;
        let (draft, revision) = (document.draft.clone(), document.revision);
        self.spawn_blocking(move || {
            Msg::Editor(EditorMsg::Checked {
                instance,
                revision,
                problem: yaml_problem(&draft),
            })
        });
    }

    fn save_editor(&mut self) {
        let Some(editor) = self.state.editor.as_mut() else {
            return;
        };
        if !editor.can_save() {
            return;
        }
        let instance = editor.instance;
        let Remote::Ready(document) = &mut editor.document else {
            return;
        };
        // No save goes out with a YAML error: a check behind the draft runs now.
        if document.checked != document.revision {
            document.problem = yaml_problem(&document.draft);
            document.checked = document.revision;
            if document.problem.is_some() {
                return;
            }
        }
        let (yaml, file) = (document.draft.clone(), document.file());
        let source_revision = document.source_revision.clone();
        editor.saving = true;
        match editor.profile.clone() {
            Some(id) => {
                let runtime = self.desktop.runtime.clone();
                self.spawn(async move {
                    let result = profiles::save_profile_source(&runtime, id, file, source_revision)
                        .await
                        .map(|report| EditorSave {
                            profile: report.profile,
                            application: Some(report.application),
                        });
                    Msg::Editor(EditorMsg::Saved {
                        instance,
                        yaml,
                        result,
                    })
                });
            }
            None => {
                let name = editor.name.clone();
                self.spawn_blocking(move || {
                    let result = profiles::create_profile(name, file).map(|profile| EditorSave {
                        profile,
                        application: None,
                    });
                    Msg::Editor(EditorMsg::Saved {
                        instance,
                        yaml,
                        result,
                    })
                });
            }
        }
    }

    fn editor_saved(
        &mut self,
        instance: u64,
        yaml: Arc<str>,
        result: Result<EditorSave, UserError>,
    ) {
        let editor = self
            .state
            .editor
            .as_mut()
            .filter(|editor| editor.instance == instance);
        match result {
            Ok(saved) => {
                if let Some(editor) = editor {
                    editor.saving = false;
                    editor.profile = Some(saved.profile.id.clone());
                    editor.name = saved.profile.name.clone();
                    if let Remote::Ready(document) = &mut editor.document {
                        document.saved = yaml;
                        document.source_revision = saved.profile.source_revision.clone();
                    }
                }
                if let Some(application) = saved.application {
                    let applied = application.phase
                        != egrio_desktop::profile_configuration::ProfileConfigurationPhase::Rejected;
                    self.configuration_changed(Ok(application), Title::ProfileSaveFailed);
                    if applied {
                        self.note_outbound_config_changed();
                    }
                }
                self.reload_after_profile_change();
            }
            Err(error) => {
                if let Some(editor) = editor {
                    editor.saving = false;
                }
                self.note(
                    Level::Error,
                    Source::Configuration,
                    Title::ProfileSaveFailed,
                    Some(error.into()),
                );
            }
        }
    }

    /// The profiles changed: an editor without changes reads its file again,
    /// so it shows what another writer left there.
    pub(super) fn editor_profiles_changed(&self) {
        let Some(editor) = self.state.editor.as_ref() else {
            return;
        };
        let Some(id) = editor.profile.clone() else {
            return;
        };
        let edited = editor.document.ready().is_some_and(Document::edited);
        if !editor.saving && !edited {
            self.load_editor_source(editor.instance, id);
        }
    }
}
