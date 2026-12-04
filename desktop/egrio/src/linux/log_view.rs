//! The log on Linux: every line in one read-only `GtkTextView` that a
//! `GtkScrolledWindow` scrolls.
//!
//! - A selection crosses lines and is copied as plain text: the view is not
//!   editable, and without a caret its keys scroll it.
//! - Every line is one height from the next, a new one and one that goes on
//!   alike: the view lays its text out with the `line-height` of its CSS
//!   node, and a length there is an absolute line height
//!   (`gtk_text_view_set_attributes_from_style` in `gtktextview.c`,
//!   `pango_attr_line_height_new_absolute` in `gtktextlayout.c`).
//! - A line that goes on starts under its message: "a negative value of
//!   indent will produce a hanging indentation" (`GtkTextView:indent`), as
//!   wide as the characters before the message.
//! - The colors are tags of the buffer. A tag takes a color and no style
//!   class, so each tone's color is read where the stylesheet gives it and
//!   set again when it is another: in another look, or with another accent.
//! - What the reader looks at stays where it is while lines above it leave:
//!   the view keeps the paragraph at its top in place when text above it
//!   takes another height (`changed_handler` in `gtktextview.c`).
//! - A view at its end stays there as lines come and its size changes. The
//!   view measures a line when it shows or in idle time, and a line it has
//!   not measured counts as no height (`gtk_text_layout_validate_yrange` in
//!   `gtktextlayout.c`), so the end it knows is not the text's until then.
//!   Asked to scroll to a mark, it measures the lines around the mark
//!   before it goes, when it is laid out or idle after its text changed
//!   (`gtk_text_view_flush_scroll`, from
//!   `gtk_text_view_flush_first_validate`). So lines go into the text as
//!   the view's layout begins, and there the view is asked for its end:
//!   the layout measures the end, and the view then shows it at once
//!   instead of gliding there. The view lays itself out after every height
//!   it finds later (`gtk_widget_queue_resize` in `changed_handler`) and
//!   shows its end again, all before a frame is drawn.
//! - The selection stays over its characters as lines leave and come: its
//!   ends are marks of the buffer. A mark goes behind text put where it is
//!   ("right gravity", `GtkTextMark`), so the ends are put back after lines
//!   come at the text's end.
//! - While the pointer selects, the text stays as it is, and the lines that
//!   came meanwhile go into it when the button is up.

use std::cell::{Cell, OnceCell, RefCell};
use std::ops::Range;

use gtk::prelude::*;
use gtk::subclass::prelude::*;
use gtk::{gdk, glib, pango};

use egrio_ui::node::{Log, LogChanges, LogLine, TextStyle, Tone};

use super::style;

/// The tones a part of a line shows in; the rest of the text has the view's
/// own color.
const TONES: [Tone; 6] = [
    Tone::Muted,
    Tone::Faint,
    Tone::Accent,
    Tone::Success,
    Tone::Warning,
    Tone::Danger,
];

/// A tone's tag and, for a tone that is a color of the stylesheet, the pen
/// the color is read from. The muted and the faint tone are the text's own
/// color, dimmed.
pub struct Ink {
    tone: Tone,
    tag: gtk::TextTag,
    pen: Option<gtk::Box>,
}

pub struct LogView {
    root: gtk::Overlay,
    text: LogText,
}

impl LogView {
    pub fn new(props: &Log) -> Self {
        let text: LogText = glib::Object::new();
        let scroll = gtk::ScrolledWindow::new();
        scroll.set_policy(gtk::PolicyType::Never, gtk::PolicyType::Automatic);
        scroll.set_child(Some(&text));
        let weak = text.downgrade();
        scroll.vadjustment().connect_value_changed(move |_| {
            if let Some(text) = weak.upgrade() {
                text.imp().moved.set(true);
            }
        });
        let root = gtk::Overlay::new();
        root.set_child(Some(&scroll));
        for pen in text.imp().inks.iter().filter_map(|ink| ink.pen.as_ref()) {
            root.add_overlay(pen);
        }
        text.show(props);
        Self { root, text }
    }

    pub fn widget(&self) -> gtk::Widget {
        self.root.clone().upcast()
    }

    /// Shows `log`'s lines in place of the ones in the text.
    pub fn show(&self, log: &Log) {
        self.text.show(log);
    }
}

mod imp {
    use super::*;

    pub struct LogText {
        pub inks: [Ink; 6],
        /// Over all the text: a word cut at a line's end shows no hyphen,
        /// which the text does not have.
        pub whole: gtk::TextTag,
        /// Stays at the text's end.
        pub end: OnceCell<gtk::TextMark>,
        /// The lines in the text.
        pub shown: RefCell<Log>,
        /// The view showed its end when the reader last moved it, so it
        /// goes on showing it.
        pub following: Cell<bool>,
        /// The view moved over its text since it was last drawn.
        pub moved: Cell<bool>,
        /// The pointer is selecting.
        pub selecting: Cell<bool>,
        /// The lines to show, until a layout puts them into the text.
        pub waiting: RefCell<Option<Log>>,
        /// Pango context serial the current hanging indent was measured for.
        pub indent_serial: Cell<u32>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for LogText {
        const NAME: &'static str = "EgrioLogText";
        type Type = super::LogText;
        type ParentType = gtk::TextView;

        fn new() -> Self {
            Self {
                inks: TONES.map(|tone| Ink {
                    tone,
                    tag: gtk::TextTag::new(None),
                    pen: (!matches!(tone, Tone::Muted | Tone::Faint)).then(|| style::pen(tone)),
                }),
                whole: gtk::TextTag::builder().insert_hyphens(false).build(),
                end: OnceCell::new(),
                shown: RefCell::default(),
                following: Cell::new(true),
                moved: Cell::new(false),
                selecting: Cell::new(false),
                waiting: RefCell::new(None),
                indent_serial: Cell::new(0),
            }
        }
    }

    impl ObjectImpl for LogText {
        fn constructed(&self) {
            self.parent_constructed();
            self.obj().set_up();
        }
    }

    impl WidgetImpl for LogText {
        fn size_allocate(&self, width: i32, height: i32, baseline: i32) {
            let view = self.obj();
            // The font is the stylesheet's, which a layout follows.
            let serial = view.pango_context().serial();
            if self.indent_serial.replace(serial) != serial {
                view.indent_lines();
            }
            view.take_lines();
            self.parent_size_allocate(width, height, baseline);
            if self.following.get() {
                view.show_end();
                // The view's own move, not the reader's.
                self.moved.set(false);
            }
        }

        fn snapshot(&self, snapshot: &gtk::Snapshot) {
            // A move the text made itself, to keep its place or to go to
            // its end, came with a layout, which has taken it: this one is
            // the reader's.
            if self.moved.take() {
                self.following.set(self.obj().at_end());
            }
            self.obj().follow_look();
            self.parent_snapshot(snapshot);
        }
    }

    impl TextViewImpl for LogText {}
}

glib::wrapper! {
    pub struct LogText(ObjectSubclass<imp::LogText>)
        @extends gtk::TextView, gtk::Widget,
        @implements gtk::Accessible, gtk::AccessibleText, gtk::Buildable,
            gtk::ConstraintTarget, gtk::Scrollable;
}

impl LogText {
    fn set_up(&self) {
        let imp = self.imp();
        self.set_editable(false);
        self.set_cursor_visible(false);
        self.set_wrap_mode(gtk::WrapMode::WordChar);
        self.add_css_class("egrio-log");
        style::set_text_style(self, TextStyle::Mono, Tone::Default);

        let buffer = self.buffer();
        buffer.tag_table().add(&imp.whole);
        for ink in &imp.inks {
            buffer.tag_table().add(&ink.tag);
        }
        let _ = imp
            .end
            .set(buffer.create_mark(None, &buffer.end_iter(), false));

        // Every event of the press comes this way, wherever the pointer
        // goes with the button down and whichever gesture takes it.
        let pointer = gtk::EventControllerLegacy::new();
        pointer.set_propagation_phase(gtk::PropagationPhase::Capture);
        let weak = self.downgrade();
        pointer.connect_event(move |_, event| {
            if let Some(text) = weak.upgrade() {
                text.pointer(event);
            }
            glib::Propagation::Proceed
        });
        self.add_controller(pointer);
    }

    /// Whether the pointer selects follows its primary button: down over
    /// the text, then up, or taken away by a drag of the selected text.
    fn pointer(&self, event: &gdk::Event) {
        let primary = event
            .downcast_ref::<gdk::ButtonEvent>()
            .is_some_and(|button| button.button() == gdk::BUTTON_PRIMARY);
        let selecting = match event.event_type() {
            gdk::EventType::ButtonPress if primary => true,
            gdk::EventType::ButtonRelease if primary => false,
            gdk::EventType::GrabBroken => false,
            _ => return,
        };
        self.imp().selecting.set(selecting);
        if !selecting {
            self.queue_allocate();
        }
    }

    fn show(&self, log: &Log) {
        self.imp().waiting.replace(Some(log.clone()));
        self.queue_allocate();
    }

    /// Puts the lines that wait into the text, unless the pointer selects,
    /// and asks a view that shows its end for the end of the text it has
    /// then.
    fn take_lines(&self) {
        let imp = self.imp();
        if imp.selecting.get() {
            return;
        }
        let Some(log) = imp.waiting.take() else {
            return;
        };
        let changes = log.changes(&imp.shown.borrow());
        let old = imp.shown.replace(log.clone());
        let buffer = self.buffer();
        let mut reset_top = false;
        let coming = match changes {
            LogChanges::None => return,
            LogChanges::Advanced { dropped, added } => {
                if dropped > 0 {
                    if imp.following.get() {
                        if let Some(adjustment) = self.vadjustment() {
                            let (top, _) = self.line_at_y(adjustment.value() as i32);
                            if top.line() < dropped as i32 {
                                reset_top = true;
                            }
                        }
                    }
                    let leaving: usize = old.lines[..dropped]
                        .iter()
                        .map(|line| line.text.chars().count() + 1)
                        .sum();
                    buffer.delete(
                        &mut buffer.start_iter(),
                        &mut buffer.iter_at_offset(leaving as i32),
                    );
                }
                &log.lines[log.lines.len() - added..]
            }
            LogChanges::Replaced => {
                imp.following.set(true);
                reset_top = true;
                buffer.set_text("");
                &log.lines[..]
            }
        };
        let following = imp.following.get();
        if following && reset_top {
            // The view goes to its end from the text's top, where no
            // layout moves it. Elsewhere it keeps the line at its top in
            // place, and when that line left with the ones above it the
            // layout moves the view, after which it no longer goes where
            // it was asked (`gtk_text_view_value_changed` removes the idle
            // source `gtk_text_view_flush_first_validate` goes by). Before
            // the lines come: a change of the text installs that source.
            if let Some(adjustment) = self.vadjustment() {
                adjustment.set_value(0.0);
            }
        }
        let place = |mark: &gtk::TextMark| buffer.iter_at_mark(mark).offset();
        let (caret, bound) = (
            place(&buffer.get_insert()),
            place(&buffer.selection_bound()),
        );
        self.append(coming);
        buffer.select_range(&buffer.iter_at_offset(caret), &buffer.iter_at_offset(bound));
        if following && !coming.is_empty() {
            if let Some(end) = imp.end.get() {
                self.scroll_to_mark(end, 0.0, false, 0.0, 0.0);
            }
        }
    }

    /// Puts `lines` at the text's end, a line break between two of them
    /// and, where they go on after text, before the first.
    fn append(&self, lines: &[LogLine]) {
        if lines.is_empty() {
            return;
        }
        let buffer = self.buffer();
        let mut text = String::new();
        // Where each line starts in the buffer, in characters.
        let mut starts = Vec::with_capacity(lines.len());
        let before = buffer.char_count();
        let mut length = before;
        for line in lines {
            if length > 0 {
                text.push('\n');
                length += 1;
            }
            starts.push(length);
            text.push_str(&line.text);
            length += line.text.chars().count() as i32;
        }
        buffer.insert(&mut buffer.end_iter(), &text);
        buffer.apply_tag(
            &self.imp().whole,
            &buffer.iter_at_offset(before),
            &buffer.end_iter(),
        );
        for (line, start) in lines.iter().zip(starts) {
            let color = |tone: Tone, part: Range<usize>| {
                if let Some(ink) = self.imp().inks.iter().find(|ink| ink.tone == tone) {
                    buffer.apply_tag(
                        &ink.tag,
                        &buffer.iter_at_offset(start + part.start as i32),
                        &buffer.iter_at_offset(start + part.end as i32),
                    );
                }
            };
            color(Tone::Muted, LogLine::TIME);
            color(line.tone, LogLine::LEVEL);
        }
    }

    /// Starts a line that goes on under its message: as far in as the
    /// characters before a message are wide in the view's font.
    fn indent_lines(&self) {
        let before = self.create_pango_layout(Some(&"0".repeat(LogLine::MESSAGE)));
        self.set_indent(-(pango::units_to_double(before.size().0).round() as i32));
    }

    /// Gives the tags the colors their tones have now.
    fn follow_look(&self) {
        let text = self.color();
        for ink in &self.imp().inks {
            let color = ink.pen.as_ref().map_or(text, |pen| pen.color());
            let color = gdk::RGBA::new(
                color.red(),
                color.green(),
                color.blue(),
                color.alpha() * style::tone_opacity(ink.tone),
            );
            if ink.tag.foreground_rgba() != Some(color) {
                ink.tag.set_foreground_rgba(Some(&color));
            }
        }
    }

    /// How far down the text the view is, and how far it can be.
    fn place(&self) -> (f64, f64) {
        self.vadjustment().map_or((0.0, 0.0), |adjustment| {
            (
                adjustment.value(),
                adjustment.upper() - adjustment.page_size(),
            )
        })
    }

    fn at_end(&self) -> bool {
        let (top, room) = self.place();
        top >= room - 1.0
    }

    /// Shows the text's end, without the glide of a scroll the view was
    /// asked for. Lines that show for the first time are measured then,
    /// which may put the end further down.
    fn show_end(&self) {
        let Some(adjustment) = self.vadjustment() else {
            return;
        };
        loop {
            let room = adjustment.upper() - adjustment.page_size();
            if adjustment.value() >= room {
                // An end the view glides to is not shown yet.
                adjustment.set_value(adjustment.value());
                break;
            }
            adjustment.set_value(room);
        }
    }
}

#[cfg(feature = "test-control")]
impl LogText {
    /// The lines the text has, how far it is scrolled and how much of it is
    /// selected, in characters.
    pub fn details(&self) -> String {
        let selected = self
            .buffer()
            .selection_bounds()
            .map_or(0, |(start, end)| end.offset() - start.offset());
        let (top, room) = self.place();
        format!(
            "{} lines scrolled {top:.0} of {room:.0} selected {selected}",
            self.imp().shown.borrow().lines.len()
        )
    }
}
