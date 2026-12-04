//! The profile editor's text view: a `GtkTextView` in a scrolled window,
//! monospaced and unwrapped. What it shows and offers comes from
//! `egrio_ui::code`; this module only carries it:
//!
//! - Colors are tags of the text buffer (`layout.rs`), which are no part of
//!   its text and no step of undo. A tag takes the longer to set the more
//!   text the buffer holds, so text gets its colors when it first shows
//!   and keeps them (`egrio_ui::code::Painted`).
//! - Line numbers and fold marks are the view's left gutter (`gutter.rs`);
//!   indentation guides and the marks after folded lines are drawn under
//!   and over the text (`GtkTextViewClass.snapshot_layer`).
//! - The regions the shared `Folding` holds folded do not show: a tag makes
//!   their lines invisible (`folding.rs`). Ctrl+- and Ctrl+= fold and
//!   unfold at the caret, with Shift every region; a click on a mark in the
//!   gutter or after the text does it for that line.
//! - Completion is a popover that leaves the keyboard in the view
//!   (`completion.rs`), driven by the shared `Suggest`. It shows after
//!   typing or on Esc, F5 and Ctrl+Space; arrow keys select without
//!   writing, Return and Tab accept, and Esc closes. It stands under the
//!   place its completions start at and goes with it as the text scrolls.
//! - Return, Tab, Shift+Tab and Ctrl+/ make the edits of `egrio_ui::code`,
//!   each as one user action of the buffer and so one step of its undo.
//! - The meaning of what is under the pointer shows as the view's tooltip.
//!
//! The view holds the text and reports every change of it, whoever made
//! it. It takes the interface's text only for another document, as a text
//! with no history, and when the interface says it put one in
//! (`TextEditor::replaced`), as one step undo goes back through: rendering
//! never writes back a text the view has typed past, so typing, undo and an
//! input method's composition are never interrupted.
//!
//! The buffer tells where it is about to put text in or take text out
//! (`insert-text`, `delete-range`). The view reads the text once after
//! such changes, in an idle that comes before the next event, and takes
//! what differs from the text it knew as one edit: the folded regions and
//! the colors follow it, and it is reported. Tags stay with their text;
//! text put inside a tag's stretch takes the tag and text put at its edge
//! does not (`gtktextbtree.c`), so the view sets the tags around a change
//! again, from where the buffer said the change was.

mod completion;
mod folding;
mod gutter;
mod layout;

use std::cell::{Cell, OnceCell, RefCell};
use std::collections::HashMap;
use std::ops::Range;
use std::sync::Arc;

use gtk::prelude::*;
use gtk::subclass::prelude::*;
use gtk::{gdk, glib};

use egrio_ui::backend::Event;
use egrio_ui::code::{
    self, Class, Edit, FoldAction, Folding, Hidden, Painted, ParsedCode, Suggest, Unit,
};
use egrio_ui::editor::{EditorRevision, TextUpdate};
use egrio_ui::node::TextEditor;
use egrio_ui::text::{Lang, Text};

use self::completion::CompletionList;
use self::gutter::Gutter;

const UNIT: Unit = Unit::Chars;
/// The space between the gutter and the text, the space after the text,
/// where the mark after a folded line has room, and the space above and
/// below the text.
const MARGIN_START: i32 = 6;
const MARGIN_END: i32 = 32;
const MARGIN_ENDS: i32 = 8;

pub struct EditorParts {
    scroll: gtk::ScrolledWindow,
    view: CodeView,
}

impl EditorParts {
    pub fn new(props: &TextEditor, node_event: impl Fn(Event) + 'static) -> Self {
        let view = CodeView::new(Box::new(node_event));
        let scroll = gtk::ScrolledWindow::new();
        scroll.set_policy(gtk::PolicyType::Automatic, gtk::PolicyType::Automatic);
        scroll.set_child(Some(&view));
        for adjustment in [scroll.hadjustment(), scroll.vadjustment()] {
            let weak = view.downgrade();
            adjustment.connect_value_changed(move |_| {
                if let Some(view) = weak.upgrade() {
                    view.scrolled();
                }
            });
        }
        view.update(props);
        Self { scroll, view }
    }

    pub fn widget(&self) -> gtk::Widget {
        self.scroll.clone().upcast()
    }

    pub fn update(&self, props: &TextEditor) {
        self.view.update(props);
    }
}

mod imp {
    use super::*;

    #[derive(Default)]
    pub struct CodeView {
        /// Reports an event of the interface's node.
        pub report: OnceCell<Box<dyn Fn(Event)>>,
        /// The text as last read from the buffer, with its precomputed
        /// highlight, schema model and offset checkpoints.
        pub parsed: RefCell<ParsedCode>,
        /// The regions folded, of the text as last read.
        pub folding: RefCell<Folding>,
        /// The text the buffer's tag hides, in the places of the text as
        /// last read.
        pub hidden: RefCell<Hidden>,
        /// The text that has its colors.
        pub painted: RefCell<Painted>,
        /// Where the buffer's text has changed since it was read: a
        /// stretch of the text as it is now.
        pub touched: Cell<Option<(usize, usize)>>,
        pub revision: EditorRevision,
        pub lang: Cell<Option<Lang>>,
        pub suggest: RefCell<Option<Suggest>>,
        pub list: OnceCell<CompletionList>,
        /// The changes of the text and of the selection settle once, after
        /// the buffer's own work.
        pub scheduled: Cell<bool>,
        /// The completion list settles after the view has laid out its
        /// text.
        pub listing: Cell<bool>,
        /// What was typed asks for the completion list.
        pub offer: Cell<bool>,
        /// The change of the text is an edit of the view's own.
        pub applying: Cell<bool>,
        /// The change of the text is an undo or a redo.
        pub undoing: Cell<bool>,
        /// An input method composes text.
        pub composing: Cell<bool>,
        /// The stretch last hovered and what it means.
        pub hovered: RefCell<Option<(Range<usize>, Option<String>)>>,
        /// The tags of the colors, each made when text first takes it.
        pub colors: RefCell<HashMap<Class, gtk::TextTag>>,
        /// The colors are the dark look's.
        pub dark: Cell<bool>,
        /// The tag whose text does not show.
        pub hiding: OnceCell<gtk::TextTag>,
        pub gutter: OnceCell<Gutter>,
        /// The view's watch on the application's look, which outlives it
        /// unless taken back.
        pub look_watch: RefCell<Option<glib::SignalHandlerId>>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for CodeView {
        const NAME: &'static str = "EgrioCodeView";
        type Type = super::CodeView;
        type ParentType = gtk::TextView;
    }

    impl ObjectImpl for CodeView {
        fn constructed(&self) {
            self.parent_constructed();
            self.obj().set_up();
        }

        fn dispose(&self) {
            if let Some(list) = self.list.get() {
                list.unparent();
            }
            if let Some(watch) = self.look_watch.take() {
                adw::StyleManager::default().disconnect(watch);
            }
        }
    }

    impl WidgetImpl for CodeView {
        fn size_allocate(&self, width: i32, height: i32, baseline: i32) {
            self.parent_size_allocate(width, height, baseline);
            // A popover is laid out with the widget it belongs to
            // (`gtk_popover_present`).
            if let Some(list) = self.list.get() {
                list.present();
            }
            self.obj().queue_gutter_draw();
        }

        fn snapshot(&self, snapshot: &gtk::Snapshot) {
            let view = self.obj();
            view.follow_look();
            view.color_visible();
            self.parent_snapshot(snapshot);
        }

        fn map(&self) {
            self.parent_map();
            // The text is what its window is for: it has the keyboard when
            // it shows. GTK gives a window its first focus as the window
            // shows (`gtk_window_show`), which is before the document is
            // read, and then to the first widget that takes it.
            self.obj().grab_focus();
        }

        fn unmap(&self) {
            self.obj().hide_completions();
            self.parent_unmap();
        }

        fn query_tooltip(&self, x: i32, y: i32, keyboard: bool, tooltip: &gtk::Tooltip) -> bool {
            !keyboard && self.obj().hover(x, y, tooltip)
        }
    }

    impl TextViewImpl for CodeView {
        /// The caret's steps pass over text that does not show
        /// (`gtk_text_view_move_cursor` moves by visible positions), but
        /// for the ones to the end of the text, which may be hidden.
        fn move_cursor(&self, step: gtk::MovementStep, count: i32, extend_selection: bool) {
            self.parent_move_cursor(step, count, extend_selection);
            let view = self.obj();
            view.sync();
            view.show_selection();
            // With no caret the keys scroll the view instead.
            if view.is_cursor_visible() {
                view.show_caret();
            }
        }

        fn copy_clipboard(&self) {
            self.obj().copy();
        }

        fn cut_clipboard(&self) {
            self.obj().cut();
        }

        fn snapshot_layer(&self, layer: gtk::TextViewLayer, snapshot: gtk::Snapshot) {
            match layer {
                gtk::TextViewLayer::BelowText => self.obj().draw_guides(&snapshot),
                gtk::TextViewLayer::AboveText => self.obj().draw_folded(&snapshot),
                _ => {}
            }
        }
    }
}

glib::wrapper! {
    pub struct CodeView(ObjectSubclass<imp::CodeView>)
        @extends gtk::TextView, gtk::Widget,
        @implements gtk::Accessible, gtk::AccessibleText, gtk::Buildable,
            gtk::ConstraintTarget, gtk::Scrollable;
}

/// What a key asks of the view.
#[derive(Clone, Copy)]
enum Key {
    /// A new line, or with `accept` the chosen completion when there is
    /// one.
    Newline {
        accept: bool,
    },
    Indent,
    Outdent,
    Comment,
    /// Closes the completion list, or asks for it.
    Escape,
    Ask,
    Step(isize),
    Fold(FoldAction),
}

impl CodeView {
    fn new(report: Box<dyn Fn(Event)>) -> Self {
        let view: Self = glib::Object::new();
        let _ = view.imp().report.set(report);
        view
    }

    fn set_up(&self) {
        let imp = self.imp();
        *imp.parsed.borrow_mut() = ParsedCode::empty(UNIT);
        self.set_monospace(true);
        self.set_wrap_mode(gtk::WrapMode::None);
        self.set_left_margin(MARGIN_START);
        self.set_right_margin(MARGIN_END);
        self.set_top_margin(MARGIN_ENDS);
        self.set_bottom_margin(MARGIN_ENDS);
        self.set_has_tooltip(true);
        self.add_css_class("egrio-code");

        let gutter = Gutter::new();
        self.set_gutter(gtk::TextWindowType::Left, Some(&gutter));
        let _ = imp.gutter.set(gutter);

        let weak = self.downgrade();
        let watch = adw::StyleManager::default().connect_dark_notify(move |_| {
            if let Some(view) = weak.upgrade() {
                view.follow_look();
                view.queue_draw();
                view.queue_gutter_draw();
            }
        });
        imp.look_watch.replace(Some(watch));

        let buffer = self.buffer();
        let hiding = gtk::TextTag::new(None);
        hiding.set_invisible(true);
        buffer.tag_table().add(&hiding);
        let _ = imp.hiding.set(hiding);

        // The handlers run before the buffer makes the change.
        let weak = self.downgrade();
        buffer.connect_insert_text(move |_, place, text| {
            if let Some(view) = weak.upgrade() {
                view.inserting(place.offset() as usize, text.chars().count());
            }
        });
        let weak = self.downgrade();
        buffer.connect_delete_range(move |_, start, end| {
            if let Some(view) = weak.upgrade() {
                view.removing(start.offset() as usize..end.offset() as usize);
            }
        });
        let weak = self.downgrade();
        buffer.connect_mark_set(move |buffer, _, mark| {
            if *mark == buffer.get_insert() || *mark == buffer.selection_bound() {
                if let Some(view) = weak.upgrade() {
                    view.schedule();
                }
            }
        });
        // The buffer emits these only when there is a step to take, before
        // it takes it (`gtk_text_buffer_undo`).
        let undoing = |weak: glib::WeakRef<Self>| {
            move |_: &gtk::TextBuffer| {
                if let Some(view) = weak.upgrade() {
                    view.imp().undoing.set(true);
                    view.schedule();
                }
            }
        };
        buffer.connect_undo(undoing(self.downgrade()));
        buffer.connect_redo(undoing(self.downgrade()));
        self.connect_preedit_changed(|view, preedit| {
            view.imp().composing.set(!preedit.is_empty());
            view.schedule();
        });

        // Before the view's own keys and presses, which come as the events
        // rise from it.
        let keys = gtk::EventControllerKey::new();
        keys.set_propagation_phase(gtk::PropagationPhase::Capture);
        let weak = self.downgrade();
        keys.connect_key_pressed(move |keys, key, _, held| match weak.upgrade() {
            Some(view) => view.key_pressed(keys, key, held),
            None => glib::Propagation::Proceed,
        });
        self.add_controller(keys);
        let press = gtk::GestureClick::new();
        press.set_button(0);
        press.set_propagation_phase(gtk::PropagationPhase::Capture);
        let weak = self.downgrade();
        press.connect_pressed(move |press, _, x, y| {
            if let Some(view) = weak.upgrade() {
                view.pressed(press, x, y);
            }
        });
        self.add_controller(press);
        let focus = gtk::EventControllerFocus::new();
        let weak = self.downgrade();
        focus.connect_leave(move |_| {
            if let Some(view) = weak.upgrade() {
                view.hide_completions();
            }
        });
        self.add_controller(focus);
    }

    fn report(&self, event: Event) {
        if let Some(report) = self.imp().report.get() {
            report(event);
        }
    }

    pub(super) fn queue_gutter_draw(&self) {
        if let Some(gutter) = self.imp().gutter.get() {
            gutter.queue_draw();
        }
    }

    /// The selected stretch of the text; empty at the caret.
    fn selection(&self) -> Range<usize> {
        let buffer = self.buffer();
        let insert = buffer.iter_at_mark(&buffer.get_insert()).offset() as usize;
        let bound = buffer.iter_at_mark(&buffer.selection_bound()).offset() as usize;
        insert.min(bound)..insert.max(bound)
    }

    /// The buffer is about to put `length` characters in at `at`.
    fn inserting(&self, at: usize, length: usize) {
        let touched = &self.imp().touched;
        touched.set(Some(match touched.get() {
            Some((start, end)) if end >= at => (start.min(at), end + length),
            Some((start, _)) => (start, at + length),
            None => (at, at + length),
        }));
        self.schedule();
    }

    /// The buffer is about to take `range` out.
    fn removing(&self, range: Range<usize>) {
        let touched = &self.imp().touched;
        let moved = |place: usize| {
            if place >= range.end {
                place - range.len()
            } else {
                place.min(range.start)
            }
        };
        touched.set(Some(match touched.get() {
            Some((start, end)) => (moved(start).min(range.start), moved(end).max(range.start)),
            None => (range.start, range.start),
        }));
        self.schedule();
    }

    /// Settles the changes of the text and of the selection once, before
    /// the next event: GDK's events come at the default priority.
    fn schedule(&self) {
        if self.imp().scheduled.replace(true) {
            return;
        }
        let weak = self.downgrade();
        glib::idle_add_local_full(glib::Priority::HIGH, move || {
            if let Some(view) = weak.upgrade() {
                view.settle();
            }
            glib::ControlFlow::Break
        });
    }

    fn settle(&self) {
        let imp = self.imp();
        imp.scheduled.set(false);
        self.sync();
        imp.undoing.set(false);
        self.reveal_selection();
        if imp.offer.get() || imp.suggest.borrow().is_some() {
            self.schedule_list();
        }
    }

    /// Settles the completion list once the view has laid out the change
    /// and scrolled to its caret, which it does in idles of its own
    /// (`gtk_text_view_invalidate`): the list stands at the caret.
    fn schedule_list(&self) {
        if self.imp().listing.replace(true) {
            return;
        }
        let weak = self.downgrade();
        glib::idle_add_local_full(glib::Priority::DEFAULT_IDLE, move || {
            if let Some(view) = weak.upgrade() {
                view.imp().listing.set(false);
                view.settle_list();
            }
            glib::ControlFlow::Break
        });
    }

    /// Shows the list what was typed asked for, or the open one for the
    /// text and the caret as they are now. While an input method composes
    /// there is none, and the text it has committed asks once the
    /// composition is over: a compositor may send the commit with the
    /// preedit still in place and take the preedit back in a later event
    /// (mutter's `clutter_input_focus_send_done`, which sends the preedit
    /// the input method last set after the commit).
    fn settle_list(&self) {
        let imp = self.imp();
        if imp.composing.get() {
            return self.close_list();
        }
        let offer = imp.offer.replace(false);
        if offer || imp.suggest.borrow().is_some() {
            let asked = imp.suggest.borrow().as_ref().is_some_and(Suggest::asked);
            self.refresh_completions(asked);
        }
    }

    /// Takes the buffer's text as the known one where it has changed: the
    /// folded regions and the colors follow the change, and it is reported.
    pub(super) fn sync(&self) {
        let imp = self.imp();
        let Some((start, end)) = imp.touched.take() else {
            return;
        };
        let text = text(&self.buffer());
        let edit = code::replacement(imp.parsed.borrow().text(), &text, UNIT);
        let Some(edit) = edit else {
            // The text it was, as pasted over itself: its tags went with
            // the text taken out.
            return self.mend(start..end);
        };
        self.analyze(Arc::from(text.as_str()), Some((&edit, start..end)));
        self.report(Event::Changed(text));
        // What the user typed on a line offers what may be written there.
        let typed = !edit.text.is_empty() && !edit.text.contains('\n');
        if imp.undoing.get() {
            self.hide_completions();
        } else if typed && !imp.applying.get() {
            imp.offer.set(true);
        }
    }

    /// Sets the tags of `touched` again, in a text that is the known one.
    fn mend(&self, touched: Range<usize>) {
        let imp = self.imp();
        let length = imp.parsed.borrow().highlight().length;
        let around = touched.start.saturating_sub(1)..(touched.end + 1).min(length);
        imp.painted
            .borrow_mut()
            .edit(around.clone(), around.len(), around.clone());
        self.hide_in(around);
        self.queue_draw();
        self.queue_gutter_draw();
    }

    /// Updates what the view knows of its text and what it shows of that:
    /// for the text an edit made of the known one, where the buffer's own
    /// changes lay in `touched`, or for another document's.
    fn analyze(&self, text: Arc<str>, edit: Option<(&Edit, Range<usize>)>) {
        let imp = self.imp();
        let parsed = ParsedCode::new(text, UNIT);
        let new = parsed.highlight();
        let repair = match edit {
            Some((edit, touched)) => {
                let old_parsed = imp.parsed.borrow();
                let old = old_parsed.highlight();
                let folded = !imp.hidden.borrow().is_empty();
                let inserted = edit.text.chars().count();
                imp.folding.borrow_mut().edit(old, edit, new);
                imp.hidden
                    .borrow_mut()
                    .replace(edit.start..edit.end, inserted);
                // The edit is the smallest one that makes the text; the
                // buffer may have changed more, to the same end. A tag's
                // stretch is a character off the hidden one it stands for.
                let edited = edit.start..edit.start + inserted;
                let around = touched.start.min(edited.start).saturating_sub(1)
                    ..(touched.end.max(edited.end) + 1).min(new.length);
                let changed = old.changed(new, edited);
                imp.painted.borrow_mut().edit(
                    edit.start..edit.end,
                    inserted,
                    changed.start.min(around.start)..changed.end.max(around.end),
                );
                // With nothing hidden, no text can have taken the tag.
                folded.then_some(around)
            }
            None => {
                imp.folding.borrow_mut().unfold_all();
                *imp.hidden.borrow_mut() = Hidden::default();
                imp.painted.borrow_mut().clear();
                None
            }
        };
        let lines = new.line_starts.len();
        *imp.parsed.borrow_mut() = parsed;
        self.refold(repair);
        *imp.hovered.borrow_mut() = None;
        if let Some(gutter) = imp.gutter.get() {
            gutter.fit(lines);
            gutter.queue_draw();
        }
        self.queue_draw();
    }

    /// Makes `edit` of the known text as a change of the user's: undo
    /// takes it back in one step, and it is reported like typing.
    fn apply(&self, edit: &Edit) {
        let imp = self.imp();
        let buffer = self.buffer();
        let place = |place: usize| buffer.iter_at_offset(place as i32);
        let mut step = edit.clone();
        let (mut start, mut end) = own_step(&buffer, &mut step);
        buffer.begin_user_action();
        buffer.delete(&mut start, &mut end);
        buffer.insert(&mut start, &step.text);
        buffer.end_user_action();
        buffer.select_range(&place(edit.select.end), &place(edit.select.start));
        imp.applying.set(true);
        self.sync();
        imp.applying.set(false);
        self.show_caret();
    }

    /// Brings the caret into view as GTK does after a step of it, and the
    /// first and the last line that show together with the space the view
    /// keeps above and below its text: GTK brings a line to the edge of the
    /// view without that space (`_gtk_text_view_scroll_to_iter`), and takes
    /// a space to keep around the caret as a part of the view's size.
    pub(super) fn show_caret(&self) {
        let imp = self.imp();
        let buffer = self.buffer();
        let insert = buffer.get_insert();
        let outer = {
            let parsed = imp.parsed.borrow();
            let highlight = parsed.highlight();
            let line = highlight.line_of(buffer.iter_at_mark(&insert).offset() as usize);
            let last = match imp.hidden.borrow().covering_caret(highlight.length) {
                Some(tail) => highlight.line_of(tail.start),
                None => highlight.line_starts.len().saturating_sub(1),
            };
            line == 0 || line == last
        };
        let height = f64::from(self.height());
        let within = if outer && height > 0.0 {
            ((f64::from(MARGIN_ENDS) + 0.5) / height).min(0.4)
        } else {
            0.0
        };
        self.scroll_to_mark(&insert, within, false, 0.0, 0.0);
    }

    /// Shows the interface's state, and its text where the view is to take
    /// it.
    fn update(&self, props: &TextEditor) {
        let imp = self.imp();
        imp.lang.set(Some(props.lang));
        self.set_editable(props.enabled);
        self.set_cursor_visible(props.enabled);
        match imp.revision.update(props) {
            TextUpdate::Load => self.load(&props.text),
            TextUpdate::Replace => {
                // The interface's text for the same document (formatted,
                // reverted, read again): what differs from the view's own
                // text, read now, becomes one step of undo, reported like
                // any other change.
                self.hide_completions();
                self.sync();
                let edit = code::replacement(imp.parsed.borrow().text(), &props.text, UNIT);
                if let Some(edit) = edit {
                    self.apply(&edit);
                }
            }
            TextUpdate::Keep => {}
        }
        if !props.enabled {
            self.hide_completions();
        }
    }

    /// Shows another document from its start, with no history
    /// (`gtk_text_buffer_set_text` is an irreversible action) and nothing
    /// to report.
    fn load(&self, new: &Arc<str>) {
        let imp = self.imp();
        self.hide_completions();
        self.reset_im_context();
        imp.composing.set(false);
        let buffer = self.buffer();
        buffer.set_text(new);
        buffer.place_cursor(&buffer.start_iter());
        imp.touched.take();
        let buffer_text = text(&buffer);
        let shared = if buffer_text == new.as_ref() {
            new.clone()
        } else {
            Arc::from(buffer_text.as_str())
        };
        self.analyze(shared, None);
        // Not by scrolling to the caret: a view that has no size yet would
        // scroll by the width it has, none, and stay a pixel off
        // (`_gtk_text_view_scroll_to_iter`).
        for adjustment in [self.hadjustment(), self.vadjustment()]
            .into_iter()
            .flatten()
        {
            adjustment.set_value(adjustment.lower());
        }
    }

    /// The text scrolled, which GTK also does over some frames to follow
    /// the caret: an open list goes with the place it stands at.
    fn scrolled(&self) {
        self.queue_gutter_draw();
        if self.imp().suggest.borrow().is_some() {
            self.show_completions();
        }
    }

    /// What `key` asks of the view with `held`; none for a key that is
    /// GTK's.
    fn key_of(&self, key: gdk::Key, held: gdk::ModifierType) -> Option<Key> {
        use gdk::Key as K;
        let held = held & gtk::accelerator_get_default_mod_mask();
        let none = held.is_empty();
        let shift = held == gdk::ModifierType::SHIFT_MASK;
        let control = held == gdk::ModifierType::CONTROL_MASK;
        let both = held == gdk::ModifierType::CONTROL_MASK | gdk::ModifierType::SHIFT_MASK;
        let editable = self.is_editable();
        let listed = self.imp().suggest.borrow().is_some();
        Some(match key {
            K::Return | K::KP_Enter | K::ISO_Enter if editable && (none || shift) => {
                Key::Newline { accept: none }
            }
            K::Tab | K::KP_Tab if editable && none => Key::Indent,
            K::Tab | K::KP_Tab | K::ISO_Left_Tab if editable && shift => Key::Outdent,
            // In place of GTK's second key for selecting all; Ctrl+A stays.
            K::slash if editable && control => Key::Comment,
            K::Escape if none => Key::Escape,
            K::F5 if none => Key::Ask,
            K::space if control => Key::Ask,
            K::Up | K::KP_Up if listed && none => Key::Step(-1),
            K::Down | K::KP_Down if listed && none => Key::Step(1),
            // GNOME takes Ctrl+Alt with the arrows, the other platforms'
            // keys, to switch workspaces.
            K::minus | K::KP_Subtract if control => Key::Fold(FoldAction::Fold),
            K::equal | K::plus | K::KP_Add if control => Key::Fold(FoldAction::Unfold),
            K::minus | K::underscore | K::KP_Subtract if both => Key::Fold(FoldAction::FoldAll),
            K::equal | K::plus | K::KP_Add if both => Key::Fold(FoldAction::UnfoldAll),
            _ => return None,
        })
    }

    fn key_pressed(
        &self,
        keys: &gtk::EventControllerKey,
        key: gdk::Key,
        held: gdk::ModifierType,
    ) -> glib::Propagation {
        // An input method's composition takes every key.
        if self.imp().composing.get() {
            return glib::Propagation::Proceed;
        }
        let Some(key) = self.key_of(key, held) else {
            return glib::Propagation::Proceed;
        };
        // The input method comes before the view's keys as it comes before
        // GTK's (`gtk_text_view_im_context_filter_keypress`).
        let taken = keys
            .current_event()
            .is_some_and(|event| self.im_context_filter_keypress(&event));
        if !taken {
            self.sync();
            self.press(key);
        }
        glib::Propagation::Stop
    }

    fn press(&self, key: Key) {
        let imp = self.imp();
        let edit = match key {
            Key::Newline { accept } => {
                if accept && self.accept_completion() {
                    return;
                }
                self.hide_completions();
                Some(code::newline(
                    imp.parsed.borrow().text(),
                    self.selection(),
                    UNIT,
                ))
            }
            Key::Indent => {
                if self.accept_completion() {
                    return;
                }
                code::indent(imp.parsed.borrow().text(), self.selection(), UNIT)
            }
            Key::Outdent => {
                self.hide_completions();
                code::outdent(imp.parsed.borrow().text(), self.selection(), UNIT)
            }
            Key::Comment => {
                self.hide_completions();
                code::toggle_comment(imp.parsed.borrow().text(), self.selection(), UNIT)
            }
            Key::Escape => {
                if imp.suggest.borrow().is_some() {
                    self.hide_completions();
                } else {
                    self.refresh_completions(true);
                }
                None
            }
            Key::Ask => {
                self.refresh_completions(true);
                None
            }
            Key::Step(by) => {
                self.step_completion(by);
                None
            }
            Key::Fold(action) => {
                self.fold_by_key(action);
                None
            }
        };
        if let Some(edit) = edit {
            self.apply(&edit);
        }
    }

    /// A press in the view closes the list; one on the mark after a folded
    /// line unfolds its region.
    fn pressed(&self, press: &gtk::GestureClick, x: f64, y: f64) {
        // The list is the view's and its presses come through the view;
        // they are on the list's own surface.
        let own = self.native().and_then(|native| native.surface());
        if press.current_event().and_then(|event| event.surface()) != own {
            return;
        }
        self.hide_completions();
        if press.current_button() != gdk::BUTTON_PRIMARY {
            return;
        }
        self.sync();
        if let Some(line) = self.folded_mark_at(x, y) {
            press.set_state(gtk::EventSequenceState::Claimed);
            self.toggle_fold(line);
        }
    }

    fn refresh_completions(&self, asked: bool) {
        let imp = self.imp();
        let selection = self.selection();
        if imp.composing.get() || !self.has_focus() || !selection.is_empty() || !self.is_editable()
        {
            return self.hide_completions();
        }
        let found = imp.parsed.borrow().complete(selection.start, asked);
        let Some(found) = found else {
            return self.hide_completions();
        };
        {
            let mut held = imp.suggest.borrow_mut();
            match held.as_mut() {
                Some(list) => list.update(found),
                None => *held = Some(Suggest::new(found, asked)),
            }
        }
        self.show_completions();
    }

    /// Shows the list under the place its completions start at while that
    /// place's line shows; a place to the side of what shows has the list
    /// at the view's edge.
    fn show_completions(&self) {
        let imp = self.imp();
        let shown = imp.suggest.borrow().as_ref().map(|list| {
            let labels: Vec<String> = list.items().iter().map(|item| item.label.clone()).collect();
            (labels, list.chosen(), list.start())
        });
        let Some((labels, chosen, start)) = shown else {
            return;
        };
        let place = self.iter_location(&self.buffer().iter_at_offset(start as i32));
        let visible = self.visible_rect();
        if place.y() + place.height() <= visible.y() || place.y() >= visible.y() + visible.height()
        {
            return self.hide_completions();
        }
        let across = place.x().clamp(visible.x(), visible.x() + visible.width());
        let (x, y) = self.buffer_to_window_coords(gtk::TextWindowType::Widget, across, place.y());
        imp.list.get_or_init(|| CompletionList::new(self)).show(
            labels,
            chosen,
            &gdk::Rectangle::new(x, y, 1, place.height()),
        );
    }

    /// Closes the list, and what was typed no longer asks for one.
    pub(super) fn hide_completions(&self) {
        self.imp().offer.set(false);
        self.close_list();
    }

    /// Closes the list; what was typed still asks for one.
    fn close_list(&self) {
        let imp = self.imp();
        imp.suggest.borrow_mut().take();
        if let Some(list) = imp.list.get() {
            list.hide();
        }
    }

    fn step_completion(&self, by: isize) {
        if let Some(list) = self.imp().suggest.borrow_mut().as_mut() {
            list.step(by);
        }
        self.show_completions();
    }

    /// Accepts the completion a click chose.
    pub(super) fn choose_completion(&self, index: usize) {
        self.sync();
        if let Some(list) = self.imp().suggest.borrow_mut().as_mut() {
            list.choose(index);
        }
        self.accept_completion();
    }

    /// Writes the chosen completion. False when there is none to write.
    fn accept_completion(&self) -> bool {
        let imp = self.imp();
        // The list what was just typed asked for comes first.
        if imp.listing.get() {
            self.settle_list();
        }
        let accept = imp
            .suggest
            .borrow()
            .as_ref()
            .and_then(|list| list.accept_parsed(&imp.parsed.borrow()));
        self.hide_completions();
        let Some(accept) = accept else { return false };
        self.apply(&accept.edit);
        if accept.more {
            imp.offer.set(true);
            self.schedule();
        }
        true
    }

    /// Copies the selection with the text in it that does not show: GTK's
    /// own copy leaves that out (`gtk_text_buffer_copy_clipboard` gives the
    /// visible text).
    fn copy(&self) {
        let buffer = self.buffer();
        if let Some((start, end)) = buffer.selection_bounds() {
            self.clipboard().set_text(&buffer.text(&start, &end, true));
        }
    }

    /// Cuts the selection, or with none the caret's line.
    fn cut(&self) {
        if !self.is_editable() {
            return;
        }
        self.sync();
        self.hide_completions();
        let imp = self.imp();
        let buffer = self.buffer();
        if !buffer.has_selection() {
            let line = imp
                .parsed
                .borrow()
                .cut_line(buffer.cursor_position() as usize, &imp.hidden.borrow());
            buffer.select_range(
                &buffer.iter_at_offset(line.start as i32),
                &buffer.iter_at_offset(line.end as i32),
            );
        }
        self.copy();
        buffer.begin_user_action();
        buffer.delete_selection(true, true);
        buffer.end_user_action();
        self.sync();
        self.show_caret();
    }

    /// Says in the view's tooltip what the text under a point of the view
    /// means. False when it has nothing to say.
    fn hover(&self, x: i32, y: i32, tooltip: &gtk::Tooltip) -> bool {
        let imp = self.imp();
        if imp.composing.get() || imp.touched.get().is_some() || imp.suggest.borrow().is_some() {
            return false;
        }
        let (Some(lang), Some(place)) = (imp.lang.get(), self.place_at(x, y)) else {
            return false;
        };
        let mut hovered = imp.hovered.borrow_mut();
        if !hovered
            .as_ref()
            .is_some_and(|(stretch, _)| stretch.contains(&place))
        {
            let span = imp.parsed.borrow().hover_span(place, Text(lang));
            *hovered = Some((span.range.start..span.range.end.max(place + 1), span.text));
        }
        let Some((stretch, Some(said))) = hovered.as_ref() else {
            return false;
        };
        tooltip.set_text(Some(said));
        // The tooltip stays while the pointer is over what it is about.
        tooltip.set_tip_area(&self.area_of(stretch, place));
        true
    }

    #[cfg(feature = "test-control")]
    pub fn suggestions(&self) -> String {
        self.imp()
            .suggest
            .borrow()
            .as_ref()
            .map_or_else(|| "none".into(), Suggest::describe)
    }

    /// The regions, the folded ones' hidden lines and text, and what the
    /// buffer's tag hides.
    #[cfg(feature = "test-control")]
    pub fn folds(&self) -> String {
        self.sync();
        let imp = self.imp();
        imp.folding
            .borrow()
            .describe(imp.parsed.borrow().highlight(), &self.tagged())
    }

    /// The lines that show, each with its top and its height in the
    /// window, after the middle of the fold marks' column.
    #[cfg(feature = "test-control")]
    pub fn lines(&self) -> String {
        self.sync();
        let lines: Vec<String> = self
            .lines_shown()
            .into_iter()
            .map(|(line, top, height)| {
                let (_, top) = self.in_window(0, top);
                format!("{line}@{top}+{height}")
            })
            .collect();
        let marks = self.imp().gutter.get().map_or(0, Gutter::marks);
        format!("marks {marks} lines {}", lines.join(" "))
    }

    /// The middle of the character at a place of the text, in the window.
    #[cfg(feature = "test-control")]
    pub fn point(&self, place: usize) -> String {
        self.sync();
        let at = self.iter_location(&self.buffer().iter_at_offset(place as i32));
        let (x, y) = self.in_window(at.x() + at.width() / 2, at.y() + at.height() / 2);
        format!("{x} {y}")
    }
}

/// The buffer's whole text.
fn text(buffer: &gtk::TextBuffer) -> String {
    buffer
        .text(&buffer.start_iter(), &buffer.end_iter(), true)
        .to_string()
}

/// Makes `edit` a step of the history that stands alone, and gives the
/// range it removes. GTK lifts a user action's only change out of its group
/// and may join it to the change before it, so that one undo would take
/// back the interface's text together with what was typed last; a removal
/// and an insertion stay a group (`gtktexthistory.c`,
/// `gtk_text_history_end_user_action` and `action_chain`). An edit that
/// only inserts or only removes therefore takes a character next to it
/// along. Nothing is next to the removal of the whole text, which is
/// removed as a selection: that kind of change joins no other.
fn own_step(buffer: &gtk::TextBuffer, edit: &mut Edit) -> (gtk::TextIter, gtk::TextIter) {
    let place = |place: usize| buffer.iter_at_offset(place as i32);
    if edit.start == edit.end || edit.text.is_empty() {
        if edit.start > 0 {
            edit.start -= 1;
            edit.text.insert(0, place(edit.start).char());
        } else if (edit.end as i32) < buffer.char_count() {
            edit.text.push(place(edit.end).char());
            edit.end += 1;
        } else if edit.text.is_empty() {
            buffer.select_range(&place(edit.start), &place(edit.end));
        }
    }
    (place(edit.start), place(edit.end))
}
