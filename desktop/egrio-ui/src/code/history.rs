//! The steps of undo, for a text view whose control cannot keep them: a
//! control that colors its text with formatting it would take back like
//! typing has its own undo off, and the view records each change here.
//!
//! A step is one change: where it starts, what was there and what is there
//! now, and the selection on each side of it. The user's writing at the
//! caret joins the writing right before it, and so does deleting next to
//! what was just deleted, so undo takes back a stretch of typing rather
//! than a character. The steps hold their text, so the oldest ones go once
//! they hold more than [`LIMIT`].

use std::collections::VecDeque;
use std::ops::Range;

use super::{Edit, Unit};

/// The most text the steps hold, in bytes.
const LIMIT: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Step {
    /// Where the change starts, in the text view's unit.
    start: usize,
    removed: String,
    inserted: String,
    /// The selection before the change and after it.
    before: Range<usize>,
    after: Range<usize>,
}

impl Step {
    fn size(&self) -> usize {
        self.removed.len() + self.inserted.len()
    }
}

#[derive(Debug, Default)]
pub struct History {
    undo: VecDeque<Step>,
    redo: Vec<Step>,
    /// The last step still takes the writing that follows it.
    open: bool,
    /// The bytes of text the steps hold.
    held: usize,
}

impl History {
    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.redo.is_empty()
    }

    /// Takes the change `edit` made of `old` as a step. `before` and
    /// `after` are the selection on each side of it. `typing` says the user
    /// wrote or deleted at the caret, which joins the step before when it
    /// goes on where that one ended.
    pub fn record(
        &mut self,
        old: &str,
        edit: &Edit,
        before: Range<usize>,
        after: Range<usize>,
        typing: bool,
        unit: Unit,
    ) {
        let removed = &old[unit.to_bytes(old, &(edit.start..edit.end))];
        for step in self.redo.drain(..) {
            self.held -= step.size();
        }
        let joined = typing
            && self.open
            && before.is_empty()
            && after.is_empty()
            && self.undo.back().is_some_and(|last| last.after == before)
            && self.join(removed, edit, &after, unit);
        if !joined {
            self.undo.push_back(Step {
                start: edit.start,
                removed: removed.to_string(),
                inserted: edit.text.clone(),
                before,
                after,
            });
        }
        self.held += removed.len() + edit.text.len();
        self.open = typing;
        while self.held > LIMIT && self.undo.len() > 1 {
            if let Some(step) = self.undo.pop_front() {
                self.held -= step.size();
            }
        }
    }

    /// Adds a typed change to the last step when it continues it: text
    /// written where the step's text ends, or text deleted on either side
    /// of where the step deleted.
    fn join(&mut self, removed: &str, edit: &Edit, after: &Range<usize>, unit: Unit) -> bool {
        let Some(last) = self.undo.back_mut() else {
            return false;
        };
        // A line is a step of its own: what is typed after a line break
        // does not join what was typed before it.
        if last.inserted.contains('\n')
            || last.removed.contains('\n')
            || edit.text.contains('\n')
            || removed.contains('\n')
        {
            return false;
        }
        let end = last.start + unit.length(&last.inserted);
        if removed.is_empty() && edit.start == end && !last.inserted.is_empty() {
            last.inserted.push_str(&edit.text);
        } else if edit.text.is_empty() && last.inserted.is_empty() && edit.end == last.start {
            // Backspace: what goes lies before what went.
            last.removed.insert_str(0, removed);
            last.start = edit.start;
        } else if edit.text.is_empty() && last.inserted.is_empty() && edit.start == last.start {
            // Delete: what goes lay after what went.
            last.removed.push_str(removed);
        } else {
            return false;
        }
        last.after = after.clone();
        true
    }

    /// The next change starts a step of its own: the caret moved, or the
    /// change before it was not the user's writing.
    pub fn seal(&mut self) {
        self.open = false;
    }

    /// The change that takes the last step back, which becomes the step to
    /// do again.
    pub fn undo(&mut self, unit: Unit) -> Option<Edit> {
        let step = self.undo.pop_back()?;
        self.open = false;
        let edit = Edit {
            start: step.start,
            end: step.start + unit.length(&step.inserted),
            text: step.removed.clone(),
            select: step.before.clone(),
        };
        self.redo.push(step);
        Some(edit)
    }

    /// The change that makes the step last taken back again.
    pub fn redo(&mut self, unit: Unit) -> Option<Edit> {
        let step = self.redo.pop()?;
        self.open = false;
        let edit = Edit {
            start: step.start,
            end: step.start + unit.length(&step.removed),
            text: step.inserted.clone(),
            select: step.after.clone(),
        };
        self.undo.push_back(step);
        Some(edit)
    }

    /// Another document: nothing to take back.
    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::code::replacement;

    const UNIT: Unit = Unit::Utf16;

    /// A text and its history, changed the way a text view changes them.
    struct View {
        text: String,
        caret: usize,
        history: History,
    }

    impl View {
        fn new(text: &str) -> Self {
            Self {
                text: text.into(),
                caret: UNIT.length(text),
                history: History::default(),
            }
        }

        /// The text becomes `new`, as typing does when `typing`.
        fn change(&mut self, new: &str, typing: bool) {
            let edit = replacement(&self.text, new, UNIT).expect("a change");
            let before = self.caret..self.caret;
            self.history
                .record(&self.text, &edit, before, edit.select.clone(), typing, UNIT);
            self.caret = edit.select.end;
            self.text = new.into();
        }

        fn apply(&mut self, edit: Edit) {
            let range = UNIT.to_bytes(&self.text, &(edit.start..edit.end));
            self.text.replace_range(range, &edit.text);
            self.caret = edit.select.end;
        }

        fn undo(&mut self) -> bool {
            match self.history.undo(UNIT) {
                Some(edit) => {
                    self.apply(edit);
                    true
                }
                None => false,
            }
        }

        fn redo(&mut self) -> bool {
            match self.history.redo(UNIT) {
                Some(edit) => {
                    self.apply(edit);
                    true
                }
                None => false,
            }
        }
    }

    #[test]
    fn typing_is_taken_back_as_one_stretch() {
        let mut view = View::new("mode: ");
        for text in ["mode: r", "mode: ru", "mode: rul", "mode: rule"] {
            view.change(text, true);
        }
        assert!(view.undo());
        assert_eq!((view.text.as_str(), view.caret), ("mode: ", 6));
        assert!(!view.undo(), "one step held all of it");
        assert!(view.redo());
        assert_eq!((view.text.as_str(), view.caret), ("mode: rule", 10));
        assert!(!view.redo());
    }

    #[test]
    fn a_moved_caret_and_another_kind_of_change_start_a_step() {
        let mut view = View::new("");
        view.change("a", true);
        view.change("ab", true);
        view.history.seal();
        view.change("abc", true);
        // A change that is not typing (a formatted text, a completion).
        view.change("abc: 1", false);
        view.change("abc: 12", true);
        assert!(view.undo());
        assert_eq!(view.text, "abc: 1");
        assert!(view.undo());
        assert_eq!(view.text, "abc");
        assert!(view.undo());
        assert_eq!(view.text, "ab");
        assert!(view.undo());
        assert_eq!(view.text, "");
    }

    #[test]
    fn deleting_joins_on_either_side() {
        let mut view = View::new("port: 7890");
        // Backspace three times.
        for text in ["port: 789", "port: 78", "port: 7"] {
            view.change(text, true);
        }
        assert!(view.undo());
        assert_eq!((view.text.as_str(), view.caret), ("port: 7890", 10));
        // Delete three times at the start.
        view.caret = 0;
        view.history.seal();
        for text in ["ort: 7890", "rt: 7890", "t: 7890"] {
            view.change(text, true);
        }
        assert!(view.undo());
        assert_eq!((view.text.as_str(), view.caret), ("port: 7890", 0));
        // Writing after deleting is a step of its own.
        view.change("port: 789", true);
        view.change("port: 7891", true);
        assert!(view.undo());
        assert_eq!(view.text, "port: 789");
    }

    #[test]
    fn a_new_change_drops_what_could_be_done_again() {
        let mut view = View::new("a");
        view.change("ab", true);
        assert!(view.undo());
        view.change("ac", true);
        assert!(!view.redo());
        assert!(view.undo());
        assert_eq!(view.text, "a");
    }

    #[test]
    fn a_line_break_ends_the_step_and_places_count_in_the_views_unit() {
        let mut view = View::new("name: ");
        view.change("name: 节", true);
        view.change("name: 节😀", true);
        view.change("name: 节😀\n", true);
        view.change("name: 节😀\nx", true);
        assert!(view.undo());
        assert_eq!(view.text, "name: 节😀\n");
        assert!(view.undo());
        assert_eq!(view.text, "name: 节😀");
        assert!(view.undo());
        assert_eq!((view.text.as_str(), view.caret), ("name: ", 6));
        assert!(view.redo());
        // The emoji is two units.
        assert_eq!((view.text.as_str(), view.caret), ("name: 节😀", 9));
    }

    #[test]
    fn a_replacement_selection_and_a_changed_caret_break_typing() {
        let mut history = History::default();
        history.record(
            "b",
            &Edit {
                start: 0,
                end: 0,
                text: "a".into(),
                select: 1..1,
            },
            0..0,
            1..1,
            true,
            UNIT,
        );
        // Replacing a selected range adjacent to the last insertion must
        // not consume that selection into the preceding typing step.
        history.record(
            "ab",
            &Edit {
                start: 1,
                end: 2,
                text: "c".into(),
                select: 2..2,
            },
            1..2,
            2..2,
            true,
            UNIT,
        );
        let edit = history.undo(UNIT).unwrap();
        assert_eq!(
            (edit.start, edit.end, edit.text.as_str(), edit.select),
            (1, 2, "b", 1..2)
        );

        let mut view = View::new("");
        view.change("a", true);
        // With repeated characters the inferred difference can sit at the
        // end even when the user inserted at the start. The before-selection
        // still makes that a separate step.
        view.caret = 0;
        view.change("aa", true);
        assert!(view.undo());
        assert_eq!(view.text, "a");
    }

    #[test]
    fn deleting_a_line_break_is_a_step_of_its_own() {
        let mut view = View::new("a\nb");
        view.caret = 2;
        view.change("ab", true);
        view.change("b", true);
        assert!(view.undo());
        assert_eq!(view.text, "ab");
        assert!(view.undo());
        assert_eq!(view.text, "a\nb");
    }

    #[test]
    fn the_oldest_steps_go_when_the_steps_hold_too_much() {
        let mut view = View::new("");
        let big = "x".repeat(LIMIT / 2);
        view.change(&big, false);
        view.change("", false);
        view.change("y", false);
        assert!(view.history.held <= LIMIT);
        assert!(view.undo());
        assert_eq!(view.text, "");
        assert!(view.undo());
        assert_eq!(view.text, big, "the newest steps are kept");
        assert!(!view.undo(), "the first one went");
    }
}
