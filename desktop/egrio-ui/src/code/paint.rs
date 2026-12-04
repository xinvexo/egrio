//! Which of a text view's text has its colors, for the text views whose
//! colors are part of their document: character formatting in RichEdit,
//! tags in a GTK text buffer. Setting one is what showing a text costs
//! there: every call takes the longer the more text the document holds, and
//! a screen of flow-style nodes takes hundreds of them. So such a view
//! colors text when it first shows and remembers here which text that was.
//! The colors stay in the document and move with their text, so an edit
//! leaves only the stretch whose colors it changed (`Highlight::changed`)
//! to color again, and only once that shows.

use std::ops::Range;

/// The stretches of the text that have the colors of its highlight, in the
/// order of the text and apart from one another.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Painted(Vec<Range<usize>>);

impl Painted {
    /// No text has its colors: another document, or colors that no longer
    /// hold, as after a change of the theme where a color is a fixed one.
    pub fn clear(&mut self) {
        self.0.clear();
    }

    /// Follows an edit that put `inserted` units of text in place of
    /// `removed` and left `changed` of the new text to color again.
    pub fn edit(&mut self, removed: Range<usize>, inserted: usize, changed: Range<usize>) {
        let mut kept = Vec::with_capacity(self.0.len() + 1);
        let mut keep = |range: Range<usize>| {
            push(&mut kept, range.start..range.end.min(changed.start));
            push(&mut kept, range.start.max(changed.end)..range.end);
        };
        for range in &self.0 {
            keep(range.start..range.end.min(removed.start));
            if range.end > removed.end {
                // The text behind the edit moved with its colors.
                let moved = |place: usize| place - removed.end + removed.start + inserted;
                keep(moved(range.start.max(removed.end))..moved(range.end));
            }
        }
        self.0 = kept;
    }

    /// The parts of `visible` that have not their colors yet, in the order
    /// of the text. They count as colored from now on.
    pub fn show(&mut self, visible: Range<usize>) -> Vec<Range<usize>> {
        let mut missing = Vec::new();
        let mut at = visible.start;
        for range in &self.0 {
            if range.start >= visible.end {
                break;
            }
            if range.end > at {
                if range.start > at {
                    missing.push(at..range.start);
                }
                at = range.end;
            }
        }
        if at < visible.end {
            missing.push(at..visible.end);
        }
        let place = self.0.partition_point(|range| range.start < visible.start);
        self.0.insert(place, visible);
        let mut joined = Vec::with_capacity(self.0.len());
        for range in self.0.drain(..) {
            push(&mut joined, range);
        }
        self.0 = joined;
        missing
    }

    /// Colors contiguous runs of visible source `lines` (skipping folded gaps
    /// between non-adjacent line numbers) and returns the stretches not yet
    /// colored.
    pub fn show_lines(
        &mut self,
        lines: impl IntoIterator<Item = usize>,
        highlight: &super::Highlight,
    ) -> Vec<Range<usize>> {
        let mut pieces = Vec::new();
        let mut run: Option<(usize, usize)> = None;
        let mut flush = |painted: &mut Self, first: usize, last: usize| {
            let start = highlight
                .line_starts
                .get(first)
                .copied()
                .unwrap_or(highlight.length);
            let end = highlight
                .line_starts
                .get(last + 1)
                .copied()
                .unwrap_or(highlight.length);
            pieces.extend(painted.show(start..end));
        };
        for line in lines {
            match run {
                Some((first, last)) if line == last + 1 => run = Some((first, line)),
                Some((first, last)) => {
                    flush(self, first, last);
                    run = Some((line, line));
                }
                None => run = Some((line, line)),
            }
        }
        if let Some((first, last)) = run {
            flush(self, first, last);
        }
        pieces
    }
}

/// Adds `range`, which starts no earlier than the ones before it, joining
/// it to the last one where they touch. An empty range adds nothing.
fn push(ranges: &mut Vec<Range<usize>>, range: Range<usize>) {
    if range.is_empty() {
        return;
    }
    match ranges.last_mut() {
        Some(last) if last.end >= range.start => last.end = last.end.max(range.end),
        _ => ranges.push(range),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrolling_colors_only_the_text_it_brings_into_view() {
        let mut painted = Painted::default();
        assert_eq!(painted.show(10..20), [10..20]);
        // Down, up, and within what has its colors.
        assert_eq!(painted.show(15..30), [20..30]);
        assert_eq!(painted.show(5..18), [5..10]);
        assert!(painted.show(12..25).is_empty());
        // A larger view adds on both sides.
        assert_eq!(painted.show(0..40), [0..5, 30..40]);
        assert_eq!(painted, Painted(vec![0..40]));
    }

    #[test]
    fn text_colored_elsewhere_keeps_its_colors() {
        let mut painted = Painted::default();
        painted.show(10..20);
        // Out of reach of what is colored: a stretch of its own.
        assert_eq!(painted.show(40..50), [40..50]);
        assert_eq!(painted, Painted(vec![10..20, 40..50]));
        // Back where the text was colored before.
        assert!(painted.show(12..18).is_empty());
        // The view between them colors what lies between them.
        assert_eq!(painted.show(15..45), [20..40]);
        assert_eq!(painted, Painted(vec![10..50]));
        // An empty text shows nothing.
        assert!(Painted::default().show(0..0).is_empty());
    }

    #[test]
    fn an_edit_leaves_only_what_it_changed_to_color() {
        let mut painted = Painted(vec![0..100]);
        // A character typed into a token of five.
        painted.edit(50..50, 1, 48..54);
        assert_eq!(painted, Painted(vec![0..48, 54..101]));
        assert_eq!(painted.show(20..80), [48..54]);
        assert_eq!(painted, Painted(vec![0..101]));
        // A character deleted where no color changes.
        painted.edit(50..51, 0, 50..50);
        assert_eq!(painted, Painted(vec![0..100]));
        // An edit that changes every color behind it, as an opened quote
        // does: what shows is colored now, the rest when it shows.
        painted.edit(50..50, 1, 50..101);
        assert_eq!(painted, Painted(vec![0..50]));
        assert_eq!(painted.show(40..70), [50..70]);
    }

    #[test]
    fn colors_move_with_the_text_behind_an_edit() {
        // Before the colored text: it only moves.
        let mut painted = Painted(vec![100..200]);
        painted.edit(10..10, 5, 8..17);
        assert_eq!(painted, Painted(vec![105..205]));
        // A replacement that takes the start of the colored text.
        let mut painted = Painted(vec![100..200]);
        painted.edit(90..110, 3, 90..93);
        assert_eq!(painted, Painted(vec![93..183]));
        // One that takes its end, and one that takes all of it.
        let mut painted = Painted(vec![100..200, 300..400]);
        painted.edit(150..250, 0, 150..150);
        assert_eq!(painted, Painted(vec![100..150, 200..300]));
        painted.edit(50..350, 10, 50..60);
        assert_eq!(painted, Painted(vec![]));
        // Behind the colored text: nothing moves.
        let mut painted = Painted(vec![100..200]);
        painted.edit(300..310, 0, 300..300);
        assert_eq!(painted, Painted(vec![100..200]));
    }
}
