//! The text the profile editor's view does not show: the hidden stretches
//! of the regions it has folded (`egrio_ui::code::Hidden`), as a tag of the
//! text buffer whose text is invisible (`GtkTextTag:invisible`).
//!
//! - A line takes no room only when it is invisible from its first
//!   character to past its line break (`gtktextlayout.c`,
//!   `totally_invisible_line`). A stretch reaches from the end of a folded
//!   region's first line to the end of its last, so the tag lies one
//!   character on: over the region's other lines, each with its line
//!   break. What shows is the same, and so are the places a caret cannot
//!   be. A region that ends a text with no line break after it leaves the
//!   empty row of its last line.
//! - GTK's own steps of the caret pass over invisible text
//!   (`gtk_text_iter_forward_visible_cursor_position` and the like), and a
//!   point of the view is never in it. The steps to the end of the text
//!   are the ones that can land in it, and the view takes the selection out
//!   after them; what anything else selects there shows.
//! - Backspace and Delete take the character next to the caret whether it
//!   shows or not, and the regions an edit reaches unfold (`Folding::edit`).
//! - GTK copies and drags only the text that shows; the view's own copy and
//!   cut take all of the selection (`CodeView::copy`).

use std::ops::Range;

use gtk::prelude::*;
use gtk::subclass::prelude::*;

use egrio_ui::code::{FoldAction, Step};

use super::CodeView;

impl CodeView {
    /// Makes the buffer hide what the folded regions hide now, after a
    /// change of the regions or of the text they are of. `repair` is where
    /// an edit may have left the tag on text that shows, or off text that
    /// does not.
    pub(super) fn refold(&self, repair: Option<Range<usize>>) {
        let imp = self.imp();
        let (length, folded) = {
            let parsed = imp.parsed.borrow();
            let highlight = parsed.highlight();
            (highlight.length, imp.folding.borrow().hidden(highlight))
        };
        let changed = imp.hidden.borrow_mut().update(folded);
        if let Some(changed) = &changed {
            self.hide_in(changed.start + 1..(changed.end + 1).min(length));
        }
        if let Some(repair) = repair {
            self.hide_in(repair);
        }
        if changed.is_some() {
            self.queue_draw();
            self.queue_gutter_draw();
        }
    }

    /// Sets the tag in `range` of the text as the hidden stretches have it.
    pub(super) fn hide_in(&self, range: Range<usize>) {
        let imp = self.imp();
        let Some(tag) = imp.hiding.get() else { return };
        if range.is_empty() {
            return;
        }
        let buffer = self.buffer();
        let place = |place: usize| buffer.iter_at_offset(place as i32);
        buffer.remove_tag(tag, &place(range.start), &place(range.end));
        let length = imp.parsed.borrow().highlight().length;
        let hidden = imp.hidden.borrow();
        let stretches = hidden
            .stretches()
            .iter()
            .skip_while(|stretch| stretch.end < range.start)
            .take_while(|stretch| stretch.start + 1 < range.end);
        for stretch in stretches {
            let start = (stretch.start + 1).max(range.start);
            let end = (stretch.end + 1).min(length).min(range.end);
            if start < end {
                buffer.apply_tag(tag, &place(start), &place(end));
            }
        }
    }

    /// Folds or unfolds at the caret's line, or everywhere, and keeps the
    /// caret in view.
    pub(super) fn fold_by_key(&self, action: FoldAction) {
        self.hide_completions();
        let imp = self.imp();
        let changed = {
            let parsed = imp.parsed.borrow();
            let highlight = parsed.highlight();
            let line = highlight.line_of(self.selection().start);
            imp.folding.borrow_mut().apply(action, highlight, line)
        };
        if changed {
            self.refold(None);
            self.show_selection();
            self.show_caret();
        }
    }

    /// Folds the region `line` starts, or unfolds it: a click on its mark.
    pub(super) fn toggle_fold(&self, line: usize) {
        self.hide_completions();
        let imp = self.imp();
        let changed = {
            let parsed = imp.parsed.borrow();
            imp.folding.borrow_mut().toggle(parsed.highlight(), line)
        };
        if changed {
            self.refold(None);
            self.show_selection();
        }
    }

    /// Whether `line` starts a region, and whether that one is folded.
    pub(super) fn folds_at(&self, line: usize) -> Option<bool> {
        let imp = self.imp();
        if imp.folding.borrow().folded(line) {
            return Some(true);
        }
        imp.parsed.borrow().highlight().fold_at(line).map(|_| false)
    }

    /// Takes the selection out of hidden text: after a fold, and after a
    /// step of the caret to the end of a text that ends hidden.
    pub(super) fn show_selection(&self) {
        let imp = self.imp();
        let buffer = self.buffer();
        let insert = buffer.iter_at_mark(&buffer.get_insert()).offset() as usize;
        let bound = buffer.iter_at_mark(&buffer.selection_bound()).offset() as usize;
        let selection = insert.min(bound)..insert.max(bound);
        let shown = imp.hidden.borrow().select(
            selection.clone(),
            Step::Back,
            imp.parsed.borrow().highlight().length,
        );
        if shown == selection {
            return;
        }
        // The end the caret is at stays the one it is at.
        let (insert, bound) = if insert < bound {
            (shown.start, shown.end)
        } else {
            (shown.end, shown.start)
        };
        buffer.select_range(
            &buffer.iter_at_offset(insert as i32),
            &buffer.iter_at_offset(bound as i32),
        );
    }

    /// Shows what is selected in hidden text by something other than the
    /// caret's steps, as undo does: the regions that hide it unfold.
    pub(super) fn reveal_selection(&self) {
        let imp = self.imp();
        let selection = self.selection();
        if !imp.hidden.borrow().cuts(&selection) {
            return;
        }
        let revealed = {
            let parsed = imp.parsed.borrow();
            let highlight = parsed.highlight();
            let mut folding = imp.folding.borrow_mut();
            let start = folding.reveal(highlight.line_of(selection.start));
            let end = folding.reveal(highlight.line_of(selection.end));
            start || end
        };
        if revealed {
            self.refold(None);
        }
    }

    /// The stretches of the text the buffer's tag makes invisible.
    #[cfg(feature = "test-control")]
    pub(super) fn tagged(&self) -> Vec<Range<usize>> {
        let Some(tag) = self.imp().hiding.get() else {
            return Vec::new();
        };
        let mut stretches = Vec::new();
        let mut at = self.buffer().start_iter();
        let mut start = at.has_tag(tag).then_some(0);
        while at.forward_to_tag_toggle(Some(tag)) {
            match start.take() {
                Some(start) => stretches.push(start..at.offset() as usize),
                None => start = Some(at.offset() as usize),
            }
        }
        // A stretch that ends the text.
        stretches.extend(start.map(|start| start..at.offset() as usize));
        stretches
    }
}
