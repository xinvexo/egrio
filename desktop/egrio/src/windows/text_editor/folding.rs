//! Fold gestures and RichEdit's hidden character formatting.

use std::ops::Range;
use std::rc::Rc;

use egrio_ui::code::{FoldAction, Step};
use windows_core::Result;

use super::{Editor, Guard, Pin};
use crate::windows::bindings::{FocusState, PointerRoutedEventArgs};
use crate::windows::rich_edit::LINE;
use crate::windows::xaml::Element;

impl Editor {
    pub(super) fn gutter_press(self: &Rc<Self>, args: &PointerRoutedEventArgs) -> Result<()> {
        let column = self.gutter.column()?;
        let point = args.GetCurrentPoint(&column)?.Position()?;
        let Some(view) = self.view()? else {
            return Ok(());
        };
        if let Some(line) = self.gutter.line_at(point, &view)? {
            self.fold(FoldAction::Toggle, Some(line))?;
            self.field.ui().Focus(FocusState::Programmatic)?;
            args.SetHandled(true)?;
        }
        Ok(())
    }

    pub(super) fn fold(self: &Rc<Self>, action: FoldAction, line: Option<usize>) -> Result<()> {
        self.sync()?;
        self.dismiss();
        let selection = self.document.selection()?;
        let changed = {
            let parsed = self.parsed.borrow();
            let highlight = parsed.highlight();
            let line = line.unwrap_or_else(|| highlight.line_of(selection.start));
            let anchor = self.anchor(line)?;
            let changed = self.folding.borrow_mut().apply(action, highlight, line);
            changed.then_some(anchor)
        };
        if let Some(anchor) = changed {
            self.refold(None)?;
            let selection = self.visible_selection(selection, Some(Step::Back))?;
            self.pin(anchor, selection)?;
            self.history.borrow_mut().seal();
            self.schedule();
        }
        Ok(())
    }

    /// The line a fold keeps where it shows, and how far under the top of
    /// the view it is: the line folded at, or the top one when that line is
    /// out of view.
    fn anchor(&self, line: usize) -> Result<Option<(usize, f64)>> {
        let Some(view) = self.view()? else {
            return Ok(None);
        };
        let folding = self.folding.borrow();
        let under = |line: usize| folding.row_of(line) as f64 * LINE - view.offset.1;
        if (-LINE..view.size.1).contains(&under(line)) {
            return Ok(Some((line, under(line))));
        }
        let (top, _) = view.lines();
        let total = self.parsed.borrow().highlight().line_starts.len();
        Ok(folding
            .visible_lines(total, top..top + 1)
            .first()
            .map(|&line| (line, under(line))))
    }

    /// Scrolls the anchor back to its place after a fold and, with the caret
    /// out of view, pins the view there. RichEdit has its host show the
    /// caret whenever it lays the text out again, which it does when it
    /// next draws, and when the box takes the keyboard
    /// (`CTextBoxBase::EnsureRectVisible` in WinUI's source, which scrolls
    /// from a timer when asked while rendering): a frame after the fold the
    /// view would be at the caret. A pinned view is put back when it is
    /// scrolled (`Editor::repin`) until the user does something else
    /// (`Editor::unpin`).
    fn pin(&self, anchor: Option<(usize, f64)>, selection: Range<usize>) -> Result<()> {
        self.unpin();
        let (Some((line, under)), Some(scroll)) = (anchor, self.scroll.borrow().clone()) else {
            return Ok(());
        };
        let top = (self.folding.borrow().row_of(line) as f64 * LINE - under).max(0.0);
        scroll.ChangeViewWithOptionalAnimation(None, Some(top), None, true)?;
        let Some(view) = self.view()? else {
            return Ok(());
        };
        // Both ends of the selection a line inside the view: nothing for
        // RichEdit to scroll to.
        let mut shows = true;
        for end in [selection.start, selection.end] {
            let caret = self.document.rect(end..end)?;
            let (x, y) = (f64::from(caret.x), f64::from(caret.y));
            shows &= (view.offset.0..view.offset.0 + view.size.0 - LINE).contains(&x)
                && (view.offset.1 + LINE..view.offset.1 + view.size.1 - 2.0 * LINE).contains(&y);
        }
        if !shows {
            *self.pinned.borrow_mut() = Some(Pin {
                offset: (view.offset.0, top),
                selection,
            });
        }
        Ok(())
    }

    /// The view is the user's to scroll and the caret's to move again: a
    /// key, a press, the wheel or an edit of the view's own comes before
    /// what it scrolls.
    pub(super) fn unpin(&self) {
        self.pinned.borrow_mut().take();
    }

    /// The text was scrolled: a pinned view goes back where it was, unless
    /// the user pans it, which scrolls in steps, or the selection is
    /// another one, which the scroll is there to show.
    pub(super) fn repin(&self, intermediate: bool) -> Result<()> {
        let Some(pin) = self.pinned.borrow_mut().take() else {
            return Ok(());
        };
        if intermediate || self.document.selection()? != pin.selection {
            return Ok(());
        }
        let (x, y) = pin.offset;
        // Scrolling comes back here, to a view that is not pinned yet.
        if let Some(scroll) = self.scroll.borrow().as_ref() {
            if scroll.HorizontalOffset()? != x || scroll.VerticalOffset()? != y {
                scroll.ChangeViewWithOptionalAnimation(Some(x), Some(y), None, true)?;
            }
        }
        *self.pinned.borrow_mut() = Some(pin);
        Ok(())
    }

    pub(super) fn visible_selection(
        &self,
        selection: Range<usize>,
        motion: Option<Step>,
    ) -> Result<Range<usize>> {
        if !self.hidden.borrow().cuts(&selection) {
            return Ok(selection);
        }
        if let Some(step) = motion {
            let visible = self.hidden.borrow().select(
                selection,
                step,
                self.parsed.borrow().highlight().length,
            );
            self.document.select(visible.clone())?;
            return Ok(visible);
        }
        {
            let parsed = self.parsed.borrow();
            let shown = parsed.highlight();
            let mut folding = self.folding.borrow_mut();
            folding.reveal(shown.line_of(selection.start));
            folding.reveal(shown.line_of(selection.end));
        }
        self.refold(None)?;
        Ok(selection)
    }

    pub(super) fn refold(&self, inserted: Option<Range<usize>>) -> Result<()> {
        let next = self
            .folding
            .borrow()
            .hidden(self.parsed.borrow().highlight());
        let mut hidden = self.hidden.borrow_mut();
        let changed = hidden.update(next);
        // Inserted text inherits RichEdit formatting from its neighbour.
        let Some(range) = changed
            .into_iter()
            .chain(inserted)
            .filter(|r| !r.is_empty())
            .reduce(|a, b| a.start.min(b.start)..a.end.max(b.end))
        else {
            return Ok(());
        };
        let _guard = Guard::set(&self.muted);
        let _batch = self.document.batch();
        self.document.set_hidden(range.clone(), false)?;
        for span in hidden
            .stretches()
            .iter()
            .skip_while(|s| s.end <= range.start)
            .take_while(|s| s.start < range.end)
        {
            self.document
                .set_hidden(span.start.max(range.start)..span.end.min(range.end), true)?;
        }
        Ok(())
    }
}
