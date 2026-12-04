//! The profile editor window: a window of its own, one at a time, editing a
//! saved profile's YAML, or a new profile from the template until its first
//! save. The text view colors the text and helps writing it with what
//! [`crate::code`] knows about the Clash format. The text is checked with
//! the YAML parser the decoding uses as it changes: a text that does not
//! parse cannot be saved or formatted.
//!
//! The text view holds the text. It reports every change of it, and the
//! draft here is its last report ([`Document::change`]). When the interface
//! itself has a text for the document, the formatted one, the saved one or
//! the file as another writer left it, it says so ([`Document::replace`]),
//! and only then does the view take the draft as its text. Rendering never
//! writes a text back for being different: the draft may be a report the
//! view has moved on from.
//!
//! The editor's text ends every line with `\n` ([`lines`]), whatever the
//! file and the clipboard use, so that a place counts the same in every
//! text view: RichEdit keeps one mark for a line break of any kind. A save
//! writes the line ends the file had ([`Document::file`]).

use std::cell::Cell;
use std::sync::Arc;

use egrio_desktop::profile_source::YamlProblem;

use crate::backend::{EditorAction, EditorCommand, EditorView};
use crate::msg::{EditorMsg, Msg};
use crate::node::{placeholder, text_editor, Node, TextEditor};
use crate::state::Remote;
use crate::text::Text;

/// Tracks the last document and replacement shown by a native text view.
#[derive(Default)]
pub struct EditorRevision(Cell<Option<(u64, u64)>>);

#[derive(Debug, PartialEq, Eq)]
pub enum TextUpdate {
    Load,
    Replace,
    Keep,
}

impl EditorRevision {
    pub fn update(&self, props: &TextEditor) -> TextUpdate {
        let current = (props.document, props.replaced);
        match self.0.replace(Some(current)) {
            Some(previous) if previous == current => TextUpdate::Keep,
            Some((document, _)) if document == props.document => TextUpdate::Replace,
            _ => TextUpdate::Load,
        }
    }
}

#[derive(Debug)]
pub struct Editor {
    _sources: egrio_desktop::profile_store::SourceCacheLease,
    /// Tells this editor's results from those of one closed before it.
    pub instance: u64,
    /// The saved profile it edits; `None` for a new one until its first save.
    pub profile: Option<String>,
    /// The profile's name, which titles the window and names a new profile.
    pub name: String,
    pub document: Remote<Document>,
    pub saving: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Document {
    pub draft: Arc<str>,
    /// The text as last read or saved; empty for a new profile.
    pub saved: Arc<str>,
    /// The revision of the saved source, which a save must still find;
    /// empty for a new profile.
    pub source_revision: String,
    /// Counts the draft's changes.
    pub revision: u64,
    /// Counts the drafts the interface put in rather than the text view.
    pub replaced: u64,
    /// The file ends its lines with `\r\n`.
    pub crlf: bool,
    /// The draft's first YAML error as of the revision `checked`.
    pub problem: Option<YamlProblem>,
    pub checked: u64,
    /// A check runs.
    pub checking: bool,
    /// The revision currently being formatted in the background, if any.
    pub formatting: Option<u64>,
}

impl Document {
    /// A new profile's document, which has no file yet.
    pub fn new(draft: Arc<str>) -> Self {
        Self {
            draft,
            saved: "".into(),
            source_revision: String::new(),
            revision: 1,
            replaced: 0,
            crlf: false,
            problem: None,
            checked: 0,
            checking: false,
            formatting: None,
        }
    }

    /// The document of a profile's file as it was read.
    pub fn read(file: String, source_revision: String) -> Self {
        let crlf = file.contains("\r\n");
        let text: Arc<str> = lines(file).into();
        Self {
            saved: text.clone(),
            source_revision,
            crlf,
            ..Self::new(text)
        }
    }

    pub fn edited(&self) -> bool {
        self.draft != self.saved
    }

    /// Takes the text the view reports as the draft. The view reports the
    /// texts it took from the interface too, which are the draft already.
    pub fn change(&mut self, text: String) {
        let text = lines(text);
        if *text != *self.draft {
            self.draft = text.into();
            self.revision += 1;
        }
    }

    /// Puts the interface's own text in as the draft, which the text view
    /// takes as one change of its text.
    pub fn replace(&mut self, draft: Arc<str>) {
        if draft != self.draft {
            self.draft = draft;
            self.revision += 1;
            self.replaced += 1;
        }
    }

    /// Completes a background format started at `revision`. Applies the
    /// formatted draft only when no edit, revert, reload or save happened
    /// since `revision`, returning whether the draft changed.
    pub fn apply_formatted(
        &mut self,
        revision: u64,
        saving: bool,
        formatted: Option<Arc<str>>,
    ) -> bool {
        if self.formatting == Some(revision) {
            self.formatting = None;
        }
        if !saving && self.revision == revision {
            if let Some(formatted) = formatted {
                let before = self.revision;
                self.replace(formatted);
                return self.revision != before;
            }
        }
        false
    }

    /// Takes the file as it was read again, which nothing here changed
    /// since it was last read or saved.
    pub fn read_again(&mut self, file: String, source_revision: String) {
        self.crlf = file.contains("\r\n");
        let text: Arc<str> = lines(file).into();
        self.saved = text.clone();
        self.source_revision = source_revision;
        self.replace(text);
    }

    /// The draft as a save writes it: with the line ends the file had.
    pub fn file(&self) -> String {
        if self.crlf {
            self.draft.replace('\n', "\r\n")
        } else {
            self.draft.to_string()
        }
    }
}

/// A text as the editor holds it: every line break is one `\n`.
pub fn lines(text: String) -> String {
    if text.contains('\r') {
        text.replace("\r\n", "\n").replace('\r', "\n")
    } else {
        text
    }
}

impl Editor {
    /// The editor of a saved profile, while its text is read.
    pub fn existing(instance: u64, id: String, name: String) -> Self {
        Self {
            _sources: Default::default(),
            instance,
            profile: Some(id),
            name,
            document: Remote::Loading,
            saving: false,
        }
    }

    /// A new profile from the template, written under `name` once saved.
    pub fn new_profile(instance: u64, name: String, text: Text) -> Self {
        Self {
            _sources: Default::default(),
            instance,
            profile: None,
            name,
            document: Remote::Ready(Document::new(template(text).into())),
            saving: false,
        }
    }

    /// The text changed, its last check found no error, and no save runs.
    pub fn can_save(&self) -> bool {
        match &self.document {
            Remote::Ready(document) => {
                !self.saving && document.edited() && document.problem.is_none()
            }
            _ => false,
        }
    }

    /// The text parses as of its last check, no save runs, and this draft
    /// revision is not already being formatted.
    pub fn can_format(&self) -> bool {
        !self.saving
            && self.document.ready().is_some_and(|document| {
                document.formatting != Some(document.revision) && document.problem.is_none()
            })
    }

    /// The text can go back to the saved one: a saved profile's changes.
    pub fn can_revert(&self) -> bool {
        self.profile.is_some()
            && !self.saving
            && self.document.ready().is_some_and(Document::edited)
    }

    /// Puts the saved text back.
    pub fn revert(&mut self) {
        if !self.can_revert() {
            return;
        }
        if let Remote::Ready(document) = &mut self.document {
            let saved = document.saved.clone();
            document.replace(saved);
        }
    }
}

/// A new profile's text: a listener, one sample node, a group to choose it
/// and a rule sending everything through the group.
pub fn template(text: Text) -> String {
    let sample = text.sample_node_name();
    format!(
        "mixed-port: 7890
mode: rule
allow-lan: false

proxies:
  - name: {sample}
    type: ss
    server: 127.0.0.1
    port: 8388
    cipher: aes-128-gcm
    password: password

proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - {sample}
      - DIRECT

rules:
  - MATCH,PROXY
"
    )
}

/// The window's commands and its text view.
pub fn view(editor: &Editor, text: Text) -> (EditorView, Node) {
    let command = |action, label: &str, enabled| EditorCommand {
        action,
        label: label.into(),
        enabled,
    };
    let chrome = EditorView {
        title: editor.name.clone(),
        edited: editor.document.ready().is_some_and(Document::edited),
        commands: vec![
            command(EditorAction::Format, text.format(), editor.can_format()),
            command(EditorAction::Revert, text.revert(), editor.can_revert()),
            command(EditorAction::Save, text.save(), editor.can_save()),
        ],
    };
    let body = match &editor.document {
        Remote::Ready(document) => text_editor(
            document.draft.clone(),
            editor.instance,
            document.replaced,
            text.0,
            !editor.saving,
            |text| Msg::Editor(EditorMsg::Changed(text)),
        ),
        Remote::Loading => placeholder(text.loading(), None),
        Remote::Failed(error) => placeholder(text.editor_read_failed(), Some(error.clone())),
    }
    .grow();
    (chrome, body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::Lang;

    #[test]
    fn the_template_parses_and_a_new_profile_starts_unsaved() {
        let text = Text(Lang::En);
        assert_eq!(
            egrio_desktop::profile_source::yaml_problem(&template(text)),
            None
        );
        let editor = Editor::new_profile(1, "New".into(), text);
        assert!(editor.can_save(), "a new profile saves as it is");
        assert!(!editor.can_revert(), "it has nothing to go back to");
        let (chrome, _) = view(&editor, text);
        assert!(chrome.edited);
        assert!(chrome.enabled(EditorAction::Save) && !chrome.enabled(EditorAction::Revert));
    }

    #[test]
    fn an_error_blocks_saving_and_formatting() {
        let text = Text(Lang::En);
        let mut editor = Editor::existing(1, "id".into(), "Profile".into());
        editor.document = Remote::Ready(Document::read("mode: rule\n".into(), "r1".into()));
        assert!(!editor.can_save(), "nothing changed");
        let Remote::Ready(document) = &mut editor.document else {
            unreachable!()
        };
        document.change("mode: [rule\n".into());
        document.problem = egrio_desktop::profile_source::yaml_problem(&document.draft);
        document.checked = document.revision;
        assert!(!editor.can_save());
        assert!(!editor.can_format());
        assert!(editor.can_revert());
        let (chrome, _) = view(&editor, text);
        assert!(!chrome.enabled(EditorAction::Save) && !chrome.enabled(EditorAction::Format));
        assert!(chrome.enabled(EditorAction::Revert));
    }

    fn saved(yaml: &str) -> Editor {
        let mut editor = Editor::existing(1, "id".into(), "Profile".into());
        editor.document = Remote::Ready(Document::read(yaml.into(), "r1".into()));
        editor
    }

    fn document(editor: &mut Editor) -> &mut Document {
        match &mut editor.document {
            Remote::Ready(document) => document,
            _ => unreachable!(),
        }
    }

    /// The properties actually received by all three text views.
    fn told(editor: &Editor) -> TextEditor {
        let (_, body) = view(editor, Text(Lang::En));
        match body.kind {
            crate::node::Kind::TextEditor(props) => props,
            _ => unreachable!(),
        }
    }

    #[test]
    fn the_view_is_told_only_of_the_texts_the_interface_put_in() {
        let mut editor = saved("a:\n  b: 1\n");
        let revision_seen = EditorRevision::default();
        let update = |editor: &Editor| {
            let props = told(editor);
            (props.text.to_string(), revision_seen.update(&props))
        };
        assert_eq!(update(&editor).1, TextUpdate::Load);

        // What the view reports is the draft, and nothing it has to take.
        document(&mut editor).change("a:\n    b: 1\n".into());
        assert_eq!(update(&editor), ("a:\n    b: 1\n".into(), TextUpdate::Keep));
        let revision = document(&mut editor).revision;
        document(&mut editor).change("a:\n    b: 1\n".into());
        assert_eq!(document(&mut editor).revision, revision, "the same text");

        // The formatted text is the interface's, which the view takes; its
        // report of that text changes nothing.
        let apply_format = |editor: &mut Editor| {
            let rev = document(editor).revision;
            let formatted = crate::code::format(&document(editor).draft)
                .filter(|formatted| formatted.as_str() != &*document(editor).draft)
                .map(Arc::<str>::from);
            document(editor).apply_formatted(rev, false, formatted);
        };
        apply_format(&mut editor);
        assert_eq!(
            update(&editor),
            ("a:\n  b: 1\n".into(), TextUpdate::Replace)
        );
        let revision = document(&mut editor).revision;
        assert!(revision > 2);
        document(&mut editor).change("a:\n  b: 1\n".into());
        apply_format(&mut editor);
        assert_eq!(document(&mut editor).revision, revision);
        assert_eq!(update(&editor).1, TextUpdate::Keep, "nothing to format");

        // So is the saved text.
        document(&mut editor).change("a:\n  b: 2\n".into());
        editor.revert();
        assert_eq!(
            update(&editor),
            ("a:\n  b: 1\n".into(), TextUpdate::Replace)
        );
        assert!(!document(&mut editor).edited());
        editor.revert();
        assert_eq!(update(&editor).1, TextUpdate::Keep, "nothing to go back to");
        editor.instance += 1;
        assert_eq!(update(&editor).1, TextUpdate::Load);
    }

    #[test]
    fn the_file_read_again_takes_the_place_of_an_unchanged_draft() {
        let mut editor = saved("a: 1\n");
        document(&mut editor).read_again("a: 2\n".into(), "r2".into());
        assert_eq!(told(&editor).text.as_ref(), "a: 2\n");
        assert_eq!(told(&editor).replaced, 1);
        let document = document(&mut editor);
        assert!(!document.edited());
        assert_eq!(document.source_revision, "r2");
        let revision = document.revision;
        document.read_again("a: 2\n".into(), "r3".into());
        assert_eq!((document.revision, document.replaced), (revision, 1));
    }

    #[test]
    fn every_line_break_is_a_newline() {
        assert_eq!(lines("a\r\nb\rc\n".into()), "a\nb\nc\n");
        let mut editor = saved("a: 1\nb: 2\n");
        // A view that keeps the clipboard's line breaks reports them.
        document(&mut editor).change("a: 1\r\nb: 2\n".into());
        assert!(!document(&mut editor).edited());
        document(&mut editor).change("a: 1\r\nb: 2\r\nc: 3".into());
        assert_eq!(&*document(&mut editor).draft, "a: 1\nb: 2\nc: 3");
        assert_eq!(document(&mut editor).file(), "a: 1\nb: 2\nc: 3");
    }

    #[test]
    fn a_save_writes_the_line_ends_the_file_had() {
        let mut editor = saved("a: 1\r\nb: 2\r\n");
        assert_eq!(told(&editor).text.as_ref(), "a: 1\nb: 2\n");
        assert!(!document(&mut editor).edited());
        document(&mut editor).change("a: 1\nb: 2\nc: 3\n".into());
        assert_eq!(document(&mut editor).file(), "a: 1\r\nb: 2\r\nc: 3\r\n");

        // The file as another writer left it says how its lines end now.
        editor.revert();
        document(&mut editor).read_again("a: 1\nb: 2\n".into(), "r2".into());
        assert_eq!(told(&editor).replaced, 1, "the same text");
        assert_eq!(told(&editor).text.as_ref(), "a: 1\nb: 2\n");
        document(&mut editor).change("a: 1\nb: 2\nc: 3\n".into());
        assert_eq!(document(&mut editor).file(), "a: 1\nb: 2\nc: 3\n");
    }

    #[test]
    fn stale_background_format_result_does_not_overwrite_newer_edits() {
        let mut editor = saved("a:\n    b: 1\n");
        let start_rev = document(&mut editor).revision;
        document(&mut editor).formatting = Some(start_rev);
        assert!(
            !editor.can_format(),
            "format command disables while formatting the current revision"
        );

        // User edits the document while formatting is still running in the background.
        document(&mut editor).change("a:\n    b: 2\n".into());
        assert!(
            editor.can_format(),
            "a newer revision can be formatted once edited"
        );
        assert!(
            !document(&mut editor).apply_formatted(start_rev, false, Some("a:\n  b: 1\n".into())),
            "stale format result for an older revision must be discarded"
        );
        assert_eq!(&*document(&mut editor).draft, "a:\n    b: 2\n");
        assert_eq!(document(&mut editor).formatting, None);

        // Matching revision applies cleanly when not saving.
        let current_rev = document(&mut editor).revision;
        document(&mut editor).formatting = Some(current_rev);
        assert!(document(&mut editor).apply_formatted(
            current_rev,
            false,
            Some("a:\n  b: 2\n".into()),
        ));
        assert_eq!(&*document(&mut editor).draft, "a:\n  b: 2\n");
        assert_eq!(document(&mut editor).formatting, None);
    }
}
