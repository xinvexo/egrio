//! What the profile editor's view shows of its text besides the text: the
//! colors, as tags of the buffer set on the text that shows; the
//! indentation guides under the text and the marks after folded lines over
//! it; and which line and which character is where, for the gutter and the
//! pointer.
//!
//! The layers are drawn in the buffer's coordinates, which the view scrolls
//! (`gtktextview.c`, `draw_text`); a point of the view is one of them by
//! `gtk_text_view_window_to_buffer_coords`. A tag that changes only a color
//! leaves the lines their sizes and only draws them again (`gtktextbtree.c`,
//! `queue_tag_redisplay`), so the view sets the colors of what shows as it
//! is about to draw it.

use gtk::prelude::*;
use gtk::subclass::prelude::*;
use gtk::{gdk, graphene, gsk, pango};

use egrio_ui::code::{self, Class, Rgb, INDENT};

use super::CodeView;

/// The mark after a folded line's text: its width, its height as a part of
/// the line's, and the space between the text and it.
const MARK_WIDTH: f32 = 20.0;
const MARK_HEIGHT: f32 = 0.6;
const MARK_GAP: f32 = 6.0;

pub(super) fn rgba(color: Rgb, alpha: f32) -> gdk::RGBA {
    let Rgb(red, green, blue) = color;
    gdk::RGBA::new(
        f32::from(red) / 255.0,
        f32::from(green) / 255.0,
        f32::from(blue) / 255.0,
        alpha,
    )
}

impl CodeView {
    /// Gives the colors the look the application has now.
    pub(super) fn follow_look(&self) {
        let imp = self.imp();
        let dark = adw::StyleManager::default().is_dark();
        if imp.dark.replace(dark) == dark {
            return;
        }
        for (class, tag) in imp.colors.borrow().iter() {
            tag.set_foreground_rgba(Some(&rgba(code::color(*class, dark), 1.0)));
        }
    }

    /// The tag of a class's color.
    fn color_tag(&self, class: Class) -> gtk::TextTag {
        let imp = self.imp();
        let mut colors = imp.colors.borrow_mut();
        let tag = colors.entry(class).or_insert_with(|| {
            let tag = gtk::TextTag::new(None);
            tag.set_foreground_rgba(Some(&rgba(code::color(class, imp.dark.get()), 1.0)));
            self.buffer().tag_table().add(&tag);
            tag
        });
        tag.clone()
    }

    /// Gives the text that shows its colors, where it has not got them yet.
    pub(super) fn color_visible(&self) {
        let imp = self.imp();
        // Between a change of the text and its reading the highlight is of
        // the text before; the reading draws again.
        if imp.touched.get().is_some() {
            return;
        }
        let lines = self.lines_shown();
        let parsed = imp.parsed.borrow();
        let highlight = parsed.highlight();
        let pieces = imp
            .painted
            .borrow_mut()
            .show_lines(lines.iter().map(|&(line, ..)| line), highlight);
        let buffer = self.buffer();
        let place = |place: usize| buffer.iter_at_offset(place as i32);
        for piece in pieces {
            let (start, end) = (place(piece.start), place(piece.end));
            for tag in imp.colors.borrow().values() {
                buffer.remove_tag(tag, &start, &end);
            }
            for span in highlight.spans_in(piece.clone()) {
                buffer.apply_tag(
                    &self.color_tag(span.class),
                    &place(span.start.max(piece.start)),
                    &place(span.end.min(piece.end)),
                );
            }
        }
    }

    /// The lines that show between `top` and `bottom` of the buffer's
    /// coordinates: each one's number from zero, its top and its height.
    pub(super) fn lines_in(&self, top: i32, bottom: i32) -> Vec<(usize, i32, i32)> {
        let imp = self.imp();
        let parsed = imp.parsed.borrow();
        let highlight = parsed.highlight();
        let hidden = imp.hidden.borrow();
        let buffer = self.buffer();
        let (first, _) = self.line_at_y(top);
        let mut line = highlight.line_of(first.offset() as usize);
        let mut lines = Vec::new();
        while let Some(&start) = highlight.line_starts.get(line) {
            // A folded region's other lines take no room.
            if let Some(stretch) = hidden.covering_caret(start) {
                line = highlight.line_of(stretch.end) + 1;
                continue;
            }
            let (y, height) = self.line_yrange(&buffer.iter_at_offset(start as i32));
            if y >= bottom {
                break;
            }
            if height > 0 {
                lines.push((line, y, height));
            }
            line += 1;
        }
        lines
    }

    /// The lines that show in the view.
    pub(super) fn lines_shown(&self) -> Vec<(usize, i32, i32)> {
        let visible = self.visible_rect();
        self.lines_in(visible.y(), visible.y() + visible.height())
    }

    /// Draws the indentation guides of the lines that show, under the text.
    pub(super) fn draw_guides(&self, snapshot: &gtk::Snapshot) {
        let imp = self.imp();
        let lines = self.lines_shown();
        let parsed = imp.parsed.borrow();
        let highlight = parsed.highlight();
        let color = rgba(code::faint(imp.dark.get()), 1.0);
        // Every line's text starts where the first one's does, and every
        // character of the text is as wide as the next.
        let left = self.iter_location(&self.buffer().start_iter()).x() as f32;
        let (cell, _) = self.create_pango_layout(Some("0")).size();
        let step = INDENT as f32 * cell as f32 / pango::SCALE as f32;
        for (line, top, height) in lines {
            let guides = highlight.guides.get(line).copied().unwrap_or(0);
            for level in 0..guides {
                let x = (left + f32::from(level) * step).floor();
                snapshot.append_color(
                    &color,
                    &graphene::Rect::new(x, top as f32, 1.0, height as f32),
                );
            }
        }
    }

    /// Where the mark of a folded `line` is, after its text; `top` and
    /// `height` are the line's, as `lines_in` gives them.
    fn folded_mark(&self, line: usize, top: i32, height: i32) -> graphene::Rect {
        let end = self.imp().parsed.borrow().highlight().line_end(line);
        let text_end = self
            .iter_location(&self.buffer().iter_at_offset(end as i32))
            .x();
        let (top, height) = (top as f32, height as f32);
        let mark = (height * MARK_HEIGHT).round();
        graphene::Rect::new(
            text_end as f32 + MARK_GAP,
            top + ((height - mark) / 2.0).round(),
            MARK_WIDTH,
            mark,
        )
    }

    /// The marks of the folded lines that show between `top` and `bottom`,
    /// each with its line.
    fn folded_marks(&self, top: i32, bottom: i32) -> Vec<(usize, graphene::Rect)> {
        let folding = self.imp().folding.borrow();
        if folding.is_empty() {
            return Vec::new();
        }
        self.lines_in(top, bottom)
            .into_iter()
            .filter(|(line, ..)| folding.folded(*line))
            .map(|(line, top, height)| (line, self.folded_mark(line, top, height)))
            .collect()
    }

    /// The point of the buffer's coordinates under a point of the view
    /// that is not over the gutter.
    fn text_point(&self, x: f64, y: f64) -> Option<(i32, i32)> {
        let (x, y) = self.window_to_buffer_coords(gtk::TextWindowType::Widget, x as i32, y as i32);
        let (across, _) = self.buffer_to_window_coords(gtk::TextWindowType::Text, x, y);
        (across >= 0).then_some((x, y))
    }

    /// The folded line whose mark is under a point of the view.
    pub(super) fn folded_mark_at(&self, x: f64, y: f64) -> Option<usize> {
        let (x, y) = self.text_point(x, y)?;
        let point = graphene::Point::new(x as f32, y as f32);
        self.folded_marks(y, y + 1)
            .into_iter()
            .find_map(|(line, mark)| mark.contains_point(&point).then_some(line))
    }

    /// Draws the marks of the folded lines over the text: three dots on a
    /// faint ground.
    pub(super) fn draw_folded(&self, snapshot: &gtk::Snapshot) {
        let visible = self.visible_rect();
        let marks = self.folded_marks(visible.y(), visible.y() + visible.height());
        if marks.is_empty() {
            return;
        }
        let dark = self.imp().dark.get();
        let ground = rgba(code::faint(dark), 0.3);
        let dots = rgba(code::color(Class::Punctuation, dark), 1.0);
        for (_, mark) in marks {
            snapshot.push_rounded_clip(&gsk::RoundedRect::from_rect(mark, 3.0));
            snapshot.append_color(&ground, &mark);
            snapshot.pop();
            let middle = mark.center();
            let path = gsk::PathBuilder::new();
            for dot in [-1.0, 0.0, 1.0] {
                path.add_circle(
                    &graphene::Point::new(middle.x() + dot * 4.5, middle.y()),
                    1.0,
                );
            }
            snapshot.append_fill(&path.to_path(), gsk::FillRule::Winding, &dots);
        }
    }

    /// The place in the text of the character under a point of the view.
    pub(super) fn place_at(&self, x: i32, y: i32) -> Option<usize> {
        let (x, y) = self.text_point(f64::from(x), f64::from(y))?;
        // None for a point past a line's end or under the last line
        // (`gtk_text_layout_get_iter_at_position`).
        let (at, _) = self.iter_at_position(x, y)?;
        Some(at.offset() as usize)
    }

    /// The part of the view the characters of `stretch` take on the line
    /// of the one at `place`, which is one of them.
    pub(super) fn area_of(&self, stretch: &std::ops::Range<usize>, place: usize) -> gdk::Rectangle {
        let buffer = self.buffer();
        let of = |place: usize| self.iter_location(&buffer.iter_at_offset(place as i32));
        let pointed = of(place);
        let on_line = |area: &gdk::Rectangle| area.y() == pointed.y();
        let first = Some(of(stretch.start)).filter(on_line);
        let last = Some(of(stretch.end.saturating_sub(1).max(place))).filter(on_line);
        let area = first.unwrap_or(pointed).union(&last.unwrap_or(pointed));
        let (x, y) = self.buffer_to_window_coords(gtk::TextWindowType::Widget, area.x(), area.y());
        gdk::Rectangle::new(x, y, area.width().max(1), area.height())
    }

    /// A point of the buffer's coordinates, in the window.
    #[cfg(feature = "test-control")]
    pub(super) fn in_window(&self, x: i32, y: i32) -> (i32, i32) {
        let (x, y) = self.buffer_to_window_coords(gtk::TextWindowType::Widget, x, y);
        let point = graphene::Point::new(x as f32, y as f32);
        self.root()
            .and_then(|root| self.compute_point(&root, &point))
            .map_or((x, y), |point| {
                (point.x().round() as i32, point.y().round() as i32)
            })
    }
}
