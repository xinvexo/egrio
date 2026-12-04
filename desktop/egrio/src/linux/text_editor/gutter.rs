//! The gutter beside the profile editor's text: the text view's left gutter
//! (`gtk_text_view_set_gutter`), with the line numbers and, in a column of
//! its own next to the text, the marks of the regions that fold. A folded
//! region's first line always shows its mark; the lines that fold show
//! theirs while the pointer is over the gutter, and a click on a mark folds
//! or unfolds its line's region.
//!
//! The view keeps the gutter beside its text and as high as it; the gutter
//! draws the lines the view shows where the view shows them, queued whenever
//! the view scrolls, resizes, folds, edits text or switches theme.

use std::cell::Cell;

use gtk::prelude::*;
use gtk::subclass::prelude::*;
use gtk::{gdk, glib, graphene, gsk, pango};

use egrio_ui::code::{self, Class};

use super::layout::rgba;
use super::CodeView;

/// The space before the line numbers.
const PADDING: f32 = 8.0;
/// The width of the fold marks' column, between the numbers and the text.
const MARKS: f32 = 14.0;
/// How far a fold mark reaches from its middle along its line and across.
const REACH: f32 = 3.5;
const DEPTH: f32 = 1.75;

mod imp {
    use super::*;

    #[derive(Default)]
    pub struct Gutter {
        /// The digits there is room for.
        pub digits: Cell<usize>,
        /// The pointer is over the gutter.
        pub pointed: Cell<bool>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for Gutter {
        const NAME: &'static str = "EgrioCodeGutter";
        type Type = super::Gutter;
        type ParentType = gtk::Widget;
    }

    impl ObjectImpl for Gutter {
        fn constructed(&self) {
            self.parent_constructed();
            self.digits.set(code::MIN_LINE_NUMBER_DIGITS);
            self.obj().set_up();
        }
    }

    impl WidgetImpl for Gutter {
        fn measure(&self, orientation: gtk::Orientation, _for_size: i32) -> (i32, i32, i32, i32) {
            if orientation != gtk::Orientation::Horizontal {
                return (0, 0, -1, -1);
            }
            let (digit, _) = self.obj().create_pango_layout(Some("0")).size();
            let numbers = self.digits.get() as f32 * digit as f32 / pango::SCALE as f32;
            let width = (PADDING + numbers.ceil() + MARKS) as i32;
            (width, width, -1, -1)
        }

        fn snapshot(&self, snapshot: &gtk::Snapshot) {
            self.obj().draw(snapshot);
        }
    }
}

glib::wrapper! {
    pub struct Gutter(ObjectSubclass<imp::Gutter>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl Gutter {
    pub fn new() -> Self {
        glib::Object::new()
    }

    fn set_up(&self) {
        self.add_css_class("caption");
        // The view's pointer is the one for text.
        self.set_cursor_from_name(Some("default"));
        // The pointer's coming and going, for the marks of the lines that
        // fold.
        let over = gtk::EventControllerMotion::new();
        let weak = self.downgrade();
        over.connect_enter(move |_, _, _| {
            if let Some(gutter) = weak.upgrade() {
                gutter.point(true);
            }
        });
        let weak = self.downgrade();
        over.connect_leave(move |_| {
            if let Some(gutter) = weak.upgrade() {
                gutter.point(false);
            }
        });
        self.add_controller(over);
        let press = gtk::GestureClick::new();
        let weak = self.downgrade();
        press.connect_pressed(move |press, _, x, y| {
            // Not a press on the text: the view makes no selection of it.
            press.set_state(gtk::EventSequenceState::Claimed);
            if let Some(gutter) = weak.upgrade() {
                gutter.pressed(x, y);
            }
        });
        self.add_controller(press);
    }

    /// Makes room for the digits of `lines` line numbers.
    pub fn fit(&self, lines: usize) {
        let digits = code::line_number_digits(lines);
        if self.imp().digits.replace(digits) != digits {
            self.queue_resize();
        }
    }

    /// The view whose gutter this is: the view puts the gutter in a child
    /// of its own (`gtk_text_view_set_gutter`).
    fn view(&self) -> Option<CodeView> {
        self.ancestor(CodeView::static_type())?.downcast().ok()
    }

    fn point(&self, pointed: bool) {
        if self.imp().pointed.replace(pointed) != pointed {
            self.queue_draw();
        }
    }

    /// A press on a line's mark folds or unfolds its region.
    fn pressed(&self, x: f64, y: f64) {
        let Some(view) = self.view() else { return };
        // The keyboard is the text's, as after a press on the text.
        view.grab_focus();
        if x < f64::from(self.width() as f32 - MARKS) {
            return;
        }
        view.sync();
        let (_, at) = view.window_to_buffer_coords(gtk::TextWindowType::Left, 0, y as i32);
        let line = view
            .lines_in(at, at + 1)
            .into_iter()
            .find(|(_, top, height)| (*top..*top + *height).contains(&at));
        if let Some((line, ..)) = line {
            view.toggle_fold(line);
        }
    }

    fn draw(&self, snapshot: &gtk::Snapshot) {
        let Some(view) = self.view() else { return };
        let dark = view.imp().dark.get();
        let faint = rgba(code::faint(dark), 1.0);
        let folded = rgba(code::color(Class::Punctuation, dark), 1.0);
        let pointed = self.imp().pointed.get();
        let width = self.width() as f32;
        let number = self.create_pango_layout(None);
        for (line, top, height) in view.lines_shown() {
            let (_, top) = view.buffer_to_window_coords(gtk::TextWindowType::Left, 0, top);
            let (top, height) = (top as f32, height as f32);
            number.set_text(&(line + 1).to_string());
            let (across, down) = number.pixel_size();
            snapshot.save();
            snapshot.translate(&graphene::Point::new(
                width - MARKS - across as f32,
                top + ((height - down as f32) / 2.0).round(),
            ));
            snapshot.append_layout(&number, &faint);
            snapshot.restore();
            let middle = (width - MARKS / 2.0, top + height / 2.0);
            match view.folds_at(line) {
                Some(true) => mark(snapshot, middle, true, &folded),
                Some(false) if pointed => mark(snapshot, middle, false, &faint),
                _ => {}
            }
        }
    }

    /// The middle of the fold marks' column, in the window.
    #[cfg(feature = "test-control")]
    pub fn marks(&self) -> i32 {
        let middle = graphene::Point::new(self.width() as f32 - MARKS / 2.0, 0.0);
        self.root()
            .and_then(|root| self.compute_point(&root, &middle))
            .map_or(0, |point| point.x().round() as i32)
    }
}

/// Strokes a region's mark around `middle`: pointing at the text when the
/// region is folded, down the lines it shows otherwise.
fn mark(snapshot: &gtk::Snapshot, (x, y): (f32, f32), folded: bool, color: &gdk::RGBA) {
    let [first, tip, last] = if folded {
        [
            (x - DEPTH, y - REACH),
            (x + DEPTH, y),
            (x - DEPTH, y + REACH),
        ]
    } else {
        [
            (x - REACH, y - DEPTH),
            (x, y + DEPTH),
            (x + REACH, y - DEPTH),
        ]
    };
    let path = gsk::PathBuilder::new();
    path.move_to(first.0, first.1);
    path.line_to(tip.0, tip.1);
    path.line_to(last.0, last.1);
    let stroke = gsk::Stroke::new(1.25);
    stroke.set_line_cap(gsk::LineCap::Round);
    stroke.set_line_join(gsk::LineJoin::Round);
    snapshot.append_stroke(&path.to_path(), &stroke, color);
}
