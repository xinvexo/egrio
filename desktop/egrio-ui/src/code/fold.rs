//! The regions of a profile that fold, and the ones a text view has folded.
//!
//! A region is a line and the deeper lines under it: a key with what it
//! holds, a list item of several lines, a block scalar, a bracket closed on
//! a later line. Folded, its first line stays and the lines under it hide.

use std::ops::Range;

use super::model::Highlight;
use super::scan::{Entry, Line, LineKind};
use super::Edit;

/// A region that folds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fold {
    /// The line that stays.
    pub line: usize,
    /// The last line that hides with it.
    pub end: usize,
}

/// The regions of a scanned text by their first lines, each inside another
/// or apart from it. Blank lines end no region and close none: the ones
/// after a region's last line stay outside it.
pub(super) fn regions_of(lines: &[Line], entries: &[Entry]) -> Vec<Fold> {
    let levels = levels(lines, entries);
    let mut folds = Vec::new();
    // The lines a deeper one may still follow, with their levels.
    let mut open: Vec<(usize, usize)> = Vec::new();
    let mut last = 0;
    let mut close = |start: usize, last: usize| {
        if last > start {
            folds.push(Fold {
                line: start,
                end: last,
            });
        }
    };
    for (number, level) in levels.iter().enumerate() {
        let Some(level) = *level else { continue };
        while let Some((start, _)) = open.last().copied().filter(|(_, open)| *open >= level) {
            open.pop();
            close(start, last);
        }
        // A comment is not what the lines under it belong to.
        if lines[number].kind != LineKind::Comment {
            open.push((number, level));
        }
        last = number;
    }
    for (start, _) in open {
        close(start, last);
    }
    folds.sort_unstable_by_key(|fold| fold.line);
    folds
}

/// How deep each line lies in the text's structure; none for a blank line.
fn levels(scan_lines: &[Line], entries: &[Entry]) -> Vec<Option<usize>> {
    let mut depth = vec![0usize; entries.len()];
    for (index, entry) in entries.iter().enumerate() {
        if let Some(parent) = entry.parent {
            depth[index] = depth[parent] + 1;
        }
    }
    // One level under the nearest key or item above that starts to the left
    // of `indent`.
    let under = |mut entry: Option<usize>, indent: usize| {
        while let Some(index) = entry {
            if entries[index].column < indent {
                return depth[index] + 1;
            }
            entry = entries[index].parent;
        }
        0
    };
    let mut levels: Vec<Option<usize>> = Vec::with_capacity(scan_lines.len());
    let mut next = 0;
    // The last block key or item read.
    let mut last = None;
    for (number, line) in scan_lines.iter().enumerate() {
        let first = next;
        while entries.get(next).is_some_and(|entry| entry.line <= number) {
            next += 1;
        }
        if line.range.len() == line.indent {
            levels.push(None);
            continue;
        }
        let level = match line.kind {
            // A block scalar's line, or one inside an open bracket.
            LineKind::Inside { opener, .. } => levels
                .get(opener)
                .copied()
                .flatten()
                .map_or(0, |level| level + 1),
            _ => {
                let mut block = (first..next).filter(|index| !entries[*index].flow);
                match block.next() {
                    Some(entry) => {
                        last = block.last().or(Some(entry));
                        depth[entry]
                    }
                    // A comment, a scalar's next line, a closing bracket.
                    None => under(last, line.indent),
                }
            }
        };
        levels.push(Some(level));
    }
    // A comment lies no higher than the line it stands before: one at the
    // left edge between the items of a list is in the list.
    let mut below = None;
    for (number, line) in scan_lines.iter().enumerate().rev() {
        match (line.kind, levels[number]) {
            (LineKind::Comment, Some(own)) => {
                levels[number] = Some(below.map_or(own, |below: usize| below.max(own)));
            }
            (_, Some(level)) => below = Some(level),
            _ => {}
        }
    }
    levels
}

impl Highlight {
    /// The region `line` starts.
    pub fn fold_at(&self, line: usize) -> Option<Fold> {
        let index = self
            .folds
            .binary_search_by_key(&line, |fold| fold.line)
            .ok()?;
        Some(self.folds[index])
    }

    /// Where the text of `line` ends, before its line break.
    pub fn line_end(&self, line: usize) -> usize {
        self.line_starts
            .get(line + 1)
            .map_or(self.length, |next| next.saturating_sub(1))
    }
}

/// The regions a text view has folded. The view keeps it beside its text
/// and takes it through every change of the text ([`Folding::edit`]); what
/// it says is hidden is what the view does not show.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Folding {
    /// Regions of the text shown, by their first lines.
    folded: Vec<Fold>,
}

#[derive(Clone, Copy)]
pub enum FoldAction {
    Fold,
    Unfold,
    FoldAll,
    UnfoldAll,
    Toggle,
}

impl Folding {
    pub fn apply(&mut self, action: FoldAction, shown: &Highlight, line: usize) -> bool {
        match action {
            FoldAction::Fold => self.fold(shown, line),
            FoldAction::Unfold => self.unfold(line),
            FoldAction::FoldAll => self.fold_all(shown),
            FoldAction::UnfoldAll => self.unfold_all(),
            FoldAction::Toggle => self.toggle(shown, line),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.folded.is_empty()
    }

    fn index(&self, line: usize) -> Result<usize, usize> {
        self.folded.binary_search_by_key(&line, |fold| fold.line)
    }

    /// Whether the region `line` starts is folded.
    pub fn folded(&self, line: usize) -> bool {
        self.index(line).is_ok()
    }

    /// Folds the region `line` starts, or unfolds it. False when the line
    /// starts none.
    pub fn toggle(&mut self, shown: &Highlight, line: usize) -> bool {
        match (self.index(line), shown.fold_at(line)) {
            (Ok(index), _) => {
                self.folded.remove(index);
            }
            (Err(index), Some(fold)) => self.folded.insert(index, fold),
            (Err(_), None) => return false,
        }
        true
    }

    /// Folds the innermost region around `line` that is not folded yet: the
    /// one the caret is in, then the one around that. False when there is
    /// none.
    pub fn fold(&mut self, shown: &Highlight, line: usize) -> bool {
        let before = shown.folds.partition_point(|fold| fold.line <= line);
        let found = shown.folds[..before].iter().rev().find_map(|fold| {
            Some((self.index(fold.line).err()?, *fold)).filter(|_| fold.end >= line)
        });
        let Some((index, fold)) = found else {
            return false;
        };
        self.folded.insert(index, fold);
        true
    }

    /// Unfolds the region `line` starts. False when it is not folded.
    pub fn unfold(&mut self, line: usize) -> bool {
        let Ok(index) = self.index(line) else {
            return false;
        };
        self.folded.remove(index);
        true
    }

    /// Folds every region, the ones inside others too. False when all are.
    pub fn fold_all(&mut self, shown: &Highlight) -> bool {
        if self.folded == shown.folds {
            return false;
        }
        self.folded.clone_from(&shown.folds);
        true
    }

    /// False when nothing is folded.
    pub fn unfold_all(&mut self) -> bool {
        let any = !self.folded.is_empty();
        self.folded.clear();
        any
    }

    /// Takes the folded regions through a change of the text: `edit` made
    /// the text `before` shows into the one `after` shows. A region stays
    /// folded while its lines are the ones it had, moved with the text: one
    /// whose hidden lines the edit reaches unfolds, and so does one that a
    /// line written under it has joined.
    pub fn edit(&mut self, before: &Highlight, edit: &Edit, after: &Highlight) {
        if self.folded.is_empty() {
            return;
        }
        let first = before.line_of(edit.start);
        let last = before.line_of(edit.end);
        let breaks = edit.text.matches('\n').count();
        self.folded.retain_mut(|fold| {
            if fold.end >= first {
                if fold.line < last {
                    return false;
                }
                // The lines from the edit's last one on move with its end.
                fold.line = fold.line - last + first + breaks;
                fold.end = fold.end - last + first + breaks;
            }
            after.fold_at(fold.line) == Some(*fold)
        });
    }

    /// The folded regions no other folded one hides.
    fn outer(&self) -> impl Iterator<Item = Fold> + '_ {
        let mut hidden: Option<usize> = None;
        self.folded.iter().copied().filter(move |fold| {
            if hidden.is_some_and(|end| fold.line <= end) {
                return false;
            }
            hidden = Some(fold.end);
            true
        })
    }

    /// The text that does not show.
    pub fn hidden(&self, shown: &Highlight) -> Hidden {
        Hidden {
            stretches: self
                .outer()
                .map(|fold| shown.line_end(fold.line)..shown.line_end(fold.end))
                .collect(),
        }
    }

    /// Formats the foldable regions, hidden line/text ranges, and backend
    /// layout ranges for diagnostics and test-control dumps.
    pub fn describe(&self, shown: &Highlight, layout: &[Range<usize>]) -> String {
        let regions: Vec<_> = shown
            .folds
            .iter()
            .map(|fold| (fold.line, fold.end))
            .collect();
        let text = self.hidden(shown);
        let lines: Vec<_> = text
            .stretches()
            .iter()
            .map(|span| shown.line_of(span.start) + 1..shown.line_of(span.end) + 1)
            .collect();
        format!(
            "regions {regions:?} hidden lines {lines:?} text {:?} layout {layout:?}",
            text.stretches(),
        )
    }

    /// Source line numbers for a viewport of rows in a fixed-height text view.
    pub fn visible_lines(&self, total: usize, rows: Range<usize>) -> Vec<usize> {
        let mut visible = Vec::new();
        let mut skip = rows.start;
        let mut next = 0;
        let gaps = self.outer().map(|fold| fold.line + 1..fold.end + 1);
        for gap in gaps.chain(std::iter::once(total..total)) {
            let available = gap.start - next;
            let start = next + skip.min(available);
            let take = (rows.len() - visible.len()).min(gap.start - start);
            visible.extend(start..start + take);
            if visible.len() == rows.len() {
                break;
            }
            skip = skip.saturating_sub(available);
            next = gap.end;
        }
        visible
    }

    /// The row `line` shows on in a view whose lines are one height: a
    /// hidden line's is the row of the folded line that hides it.
    pub fn row_of(&self, line: usize) -> usize {
        let hidden: usize = self
            .outer()
            .take_while(|fold| fold.line < line)
            .map(|fold| line.min(fold.end) - fold.line)
            .sum();
        line - hidden
    }

    /// Unfolds the regions that hide `line`: what something other than the
    /// caret's steps selects is to show. False when the line shows.
    pub fn reveal(&mut self, line: usize) -> bool {
        let folded = self.folded.len();
        self.folded
            .retain(|fold| !(fold.line < line && line <= fold.end));
        self.folded.len() != folded
    }
}

/// The text a view does not show, as rising stretches in the view's unit:
/// each from the end of a folded region's first line to the end of its
/// last, whose line break ends the line that shows. A view keeps beside its
/// text the one its text view hides now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hidden {
    stretches: Vec<Range<usize>>,
}

/// What puts a caret, or an end of a selection, where it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// A step of the caret towards the start of the text, or to a line
    /// above or below.
    Back,
    /// A step of the caret towards the end of the text.
    Forward,
    /// The pointer.
    Point,
}

impl Hidden {
    pub fn is_empty(&self) -> bool {
        self.stretches.is_empty()
    }

    pub fn stretches(&self) -> &[Range<usize>] {
        &self.stretches
    }

    /// Whether the character at `place` does not show.
    pub fn hides(&self, place: usize) -> bool {
        let index = self
            .stretches
            .partition_point(|stretch| stretch.end <= place);
        self.stretches
            .get(index)
            .is_some_and(|stretch| stretch.start <= place)
    }

    /// Where the caret stands when it is put at `place` of a text `length`
    /// long. Hidden text holds no caret: a step `forward` into it lands at
    /// the start of the line after the region, and anything else at the end
    /// of the region's first line.
    pub(super) fn caret(&self, place: usize, forward: bool, length: usize) -> usize {
        match self.covering_caret(place) {
            // A region that ends the text has no line after it.
            Some(stretch) if forward && stretch.end < length => stretch.end + 1,
            Some(stretch) => stretch.start,
            None => place,
        }
    }

    /// The stretch that leaves `place` no caret: the one it is in or ends.
    pub fn covering_caret(&self, place: usize) -> Option<&Range<usize>> {
        let index = self
            .stretches
            .partition_point(|stretch| stretch.end < place);
        self.stretches
            .get(index)
            .filter(|stretch| stretch.start < place)
    }

    /// Where the selection lies that a `step` puts at `range` of a text
    /// `length` long: no end of it in hidden text, so that what shows tells
    /// what is selected. A selection that begins on a folded region's first
    /// line and reaches past it holds the hidden lines; one that ends at
    /// that line's end holds none of them.
    pub fn select(&self, range: Range<usize>, step: Step, length: usize) -> Range<usize> {
        let forward = step == Step::Forward;
        let caret = |place: usize| {
            let place = self.caret(place, forward, length);
            place..place
        };
        if range.is_empty() {
            return caret(range.start);
        }
        // The line after the region, or the end of a text it ends.
        let after = |stretch: &Range<usize>| (stretch.end + 1).min(length);
        let start = match self.covering_caret(range.start) {
            Some(stretch) if forward => after(stretch),
            Some(stretch) => stretch.start,
            None => range.start,
        };
        let end = match self.covering_caret(range.end) {
            Some(stretch) => match step {
                Step::Forward => after(stretch),
                // To the end of a text that ends hidden: all of it.
                Step::Back if range.end == length => range.end,
                Step::Back => stretch.start,
                // Past the end of the line that shows, the pointer is at
                // that end; the lines it selects take their hidden ones
                // along.
                Step::Point if range.end == stretch.end => stretch.start,
                Step::Point => after(stretch),
            },
            None => range.end,
        };
        if start < end {
            start..end
        } else {
            caret(start.min(end))
        }
    }

    /// Whether a selection of `range` has an end in hidden text: a caret
    /// there, or a part of a stretch selected without the rest of it. What
    /// selects a whole stretch with the text around it cuts nothing.
    pub fn cuts(&self, range: &Range<usize>) -> bool {
        if range.is_empty() {
            return self.covering_caret(range.start).is_some();
        }
        let inside = |place: usize| {
            let index = self
                .stretches
                .partition_point(|stretch| stretch.end <= place);
            self.stretches
                .get(index)
                .is_some_and(|stretch| stretch.start < place)
        };
        inside(range.start) || inside(range.end)
    }

    /// Follows a change of the text that is not read again yet: the text in
    /// `range` became `length` long. What was hidden outside the range stays
    /// hidden where it lies now, and the text put in shows; put in where a
    /// stretch starts, it shows before the stretch.
    pub fn replace(&mut self, range: Range<usize>, length: usize) {
        if self
            .stretches
            .last()
            .map_or(true, |last| last.end <= range.start)
        {
            return;
        }
        let moved = |place: usize| place - range.end + range.start + length;
        let mut stretches = Vec::with_capacity(self.stretches.len() + 1);
        for stretch in &self.stretches {
            let before = stretch.start..stretch.end.min(range.start);
            let after = stretch.start.max(range.end)..stretch.end;
            if !before.is_empty() {
                stretches.push(before);
            }
            if !after.is_empty() {
                stretches.push(moved(after.start)..moved(after.end));
            }
        }
        self.stretches = stretches;
    }

    /// Installs the new folded text and returns the character range to lay out again.
    /// Matching regions outside the change retain their layout.
    pub fn update(&mut self, new: Hidden) -> Option<Range<usize>> {
        let old = std::mem::replace(self, new);
        let prefix = old
            .stretches
            .iter()
            .zip(&self.stretches)
            .take_while(|(a, b)| a == b)
            .count();
        let old = &old.stretches[prefix..];
        let new = &self.stretches[prefix..];
        let suffix = old
            .iter()
            .rev()
            .zip(new.iter().rev())
            .take_while(|(a, b)| a == b)
            .count();
        old[..old.len() - suffix]
            .iter()
            .chain(&new[..new.len() - suffix])
            .cloned()
            .reduce(|span, range| span.start.min(range.start)..span.end.max(range.end))
    }
}

#[cfg(test)]
mod tests {
    use super::super::{highlight, Unit};
    use super::*;

    const PROFILE: &str = "mixed-port: 7890\n\nproxies:\n  - name: a\n    type: ss\n    # udp: true\n  - {name: b, type: ss}\n  - name: c\n    type: trojan\n\nrules:\n  - MATCH,PROXY\n";

    fn shown(text: &str) -> Highlight {
        highlight(text, Unit::Chars)
    }

    fn folds(text: &str) -> Vec<(usize, usize)> {
        pairs(&shown(text).folds)
    }

    fn pairs(folds: &[Fold]) -> Vec<(usize, usize)> {
        folds.iter().map(|fold| (fold.line, fold.end)).collect()
    }

    /// `edit` applied to `text`, and the folding taken through it.
    fn edited(folding: &mut Folding, text: &str, range: Range<usize>, with: &str) -> String {
        let after = format!("{}{}{}", &text[..range.start], with, &text[range.end..]);
        let edit = Edit {
            start: range.start,
            end: range.end,
            text: with.to_string(),
            select: 0..0,
        };
        folding.edit(&shown(text), &edit, &shown(&after));
        after
    }

    #[test]
    fn keys_and_items_of_several_lines_fold() {
        assert_eq!(
            folds(PROFILE),
            [(2, 8), (3, 5), (7, 8), (10, 11)],
            "a section to its last item, an item to its last line and the comment in it, neither the blank line after"
        );
        assert!(folds("a: 1\nb: [x, y]\nc:\n\n").is_empty());
        assert!(folds("").is_empty());
    }

    #[test]
    fn a_list_at_its_key_s_column_folds_under_the_key() {
        assert_eq!(
            folds("rules:\n- DOMAIN,a,DIRECT\n# later ones\n- MATCH,PROXY\ndns:\n  enable: true\n"),
            [(0, 3), (4, 5)],
            "the comment between the items is in the list"
        );
        assert_eq!(
            folds("a:\n  b: 1\n\n# about c\nc:\n  d: 2\n"),
            [(0, 1), (4, 5)],
            "a comment before the next key stays in sight"
        );
    }

    #[test]
    fn block_scalars_and_open_brackets_fold() {
        assert_eq!(
            folds(
                "a:\n  b: |\n    one\n\n      two\n  c: [x,\n    y]\n  d: {\n    k: v\n  }\ne: 1\n"
            ),
            [(0, 9), (1, 4), (5, 6), (7, 8)],
            "a bracket closed at its key's column stays in sight"
        );
        assert_eq!(folds("- |\n  text\n- b\n"), [(0, 1)]);
        assert_eq!(folds("key: some text\n  goes on\nnext: 1\n"), [(0, 1)]);
    }

    #[test]
    fn items_in_items_fold() {
        assert_eq!(
            folds("---\n# top\n- - x\n  - y\n- k: 1\n  z: 2\n\n"),
            [(2, 3), (4, 5)]
        );
    }

    #[test]
    fn folding_goes_from_the_caret_s_region_outwards() {
        let shown = shown(PROFILE);
        let mut folding = Folding::default();
        assert!(folding.fold(&shown, 4));
        assert_eq!(pairs(&folding.folded), [(3, 5)]);
        assert_eq!(
            folding.hidden(&shown).stretches(),
            &[shown.line_end(3)..shown.line_end(5)]
        );
        assert!(folding.fold(&shown, 3), "the region around the folded one");
        assert_eq!(pairs(&folding.folded), [(2, 8), (3, 5)]);
        assert_eq!(
            folding.hidden(&shown).stretches(),
            &[shown.line_end(2)..shown.line_end(8)]
        );
        assert!(!folding.fold(&shown, 2));
        assert!(!folding.fold(&shown, 0), "a line in no region");
        assert!(folding.unfold(2));
        assert!(!folding.unfold(2));
        assert_eq!(
            folding.hidden(&shown).stretches(),
            &[shown.line_end(3)..shown.line_end(5)],
            "the item is still folded"
        );

        assert!(folding.toggle(&shown, 7));
        assert!(folding.folded(7) && folding.folded(3) && !folding.folded(2));
        assert!(folding.toggle(&shown, 7));
        assert!(!folding.folded(7));
        assert!(!folding.toggle(&shown, 0));

        assert!(folding.fold_all(&shown));
        assert!(!folding.fold_all(&shown));
        assert_eq!(
            folding.hidden(&shown).stretches(),
            &[
                shown.line_end(2)..shown.line_end(8),
                shown.line_end(10)..shown.line_end(11)
            ]
        );
        assert!(folding.unfold_all());
        assert!(!folding.unfold_all() && folding.is_empty());
    }

    #[test]
    fn visible_rows_map_to_source_lines_when_scrolled_past_folds() {
        let shown = shown(PROFILE);
        let mut folding = Folding::default();
        folding.fold_all(&shown);
        let count = shown.line_starts.len();
        let visible = folding.visible_lines(count, 0..count);
        assert_eq!(visible, [0, 1, 2, 9, 10, 12]);
        assert_eq!(folding.visible_lines(count, 2..5), [2, 9, 10]);
        assert!(folding.visible_lines(count, 6..10).is_empty());
        let rows: Vec<_> = (0..count).map(|line| folding.row_of(line)).collect();
        assert_eq!(rows, [0, 1, 2, 2, 2, 2, 2, 2, 2, 3, 4, 4, 5]);
        assert_eq!(Folding::default().row_of(7), 7);
    }

    #[test]
    fn folded_regions_follow_the_text() {
        let shown = shown(PROFILE);
        let mut folding = Folding::default();
        folding.toggle(&shown, 3);
        folding.toggle(&shown, 10);
        let start = |line: usize| shown.line_starts[line];

        // A line above moves them.
        let mut moved = folding.clone();
        let text = edited(&mut moved, PROFILE, 0..0, "mode: rule\n");
        assert_eq!(pairs(&moved.folded), [(4, 6), (11, 12)]);
        // And the lines taken away above move them back.
        edited(&mut moved, &text, 0..start(2) + 11, "");
        assert_eq!(pairs(&moved.folded), [(1, 3), (8, 9)]);

        // Typing on the folded line keeps it folded.
        let mut typed = folding.clone();
        let end = shown.line_end(3);
        edited(&mut typed, PROFILE, end..end, "b");
        assert_eq!(pairs(&typed.folded), [(3, 5), (10, 11)]);

        // A line break there reaches the hidden lines.
        let mut broken = folding.clone();
        edited(&mut broken, PROFILE, end..end, "\n    ");
        assert_eq!(pairs(&broken.folded), [(11, 12)]);

        // So does a change inside them, and joining the line after.
        let mut inside = folding.clone();
        edited(&mut inside, PROFILE, start(4)..start(4) + 4, "");
        assert_eq!(pairs(&inside.folded), [(10, 11)]);
        let mut joined = folding.clone();
        edited(&mut joined, PROFILE, start(6) - 1..start(6), "");
        assert_eq!(pairs(&joined.folded), [(9, 10)]);
    }

    #[test]
    fn a_line_written_under_a_folded_region_unfolds_it() {
        let text = "a:\n  b: 1\nc: 2\n";
        let mut folding = Folding::default();
        folding.toggle(&shown(text), 0);
        let text = edited(&mut folding, text, 10..10, "  \n");
        assert_eq!(pairs(&folding.folded), [(0, 1)], "a blank line is no part");
        edited(&mut folding, &text, 12..12, "d: 3");
        assert!(folding.is_empty());
    }

    #[test]
    fn hidden_text_holds_no_caret() {
        let text = "a:\n  b: 1\n  c: 2\nd: 3\n";
        let shown = shown(text);
        let mut folding = Folding::default();
        let length = shown.length;
        assert_eq!(folding.hidden(&shown).caret(5, true, length), 5);
        folding.toggle(&shown, 0);
        let hidden = folding.hidden(&shown);
        assert_eq!(
            hidden.stretches(),
            [2..16],
            "the line break of the last line stays"
        );
        assert!(!hidden.hides(1) && hidden.hides(2) && hidden.hides(15) && !hidden.hides(16));
        assert_eq!(hidden.caret(2, true, length), 2);
        assert_eq!(hidden.caret(3, false, length), 2);
        assert_eq!(hidden.caret(16, false, length), 2);
        assert_eq!(hidden.caret(3, true, length), 17, "over the region");
        assert_eq!(hidden.caret(17, false, length), 17);

        // A region that ends the text has no line after it.
        let text = "a:\n  b: 1";
        let shown = self::shown(text);
        let mut folding = Folding::default();
        folding.toggle(&shown, 0);
        let hidden = folding.hidden(&shown);
        assert_eq!(hidden.stretches(), [2..9]);
        assert_eq!(hidden.caret(9, true, shown.length), 2);
    }

    #[test]
    fn no_end_of_a_selection_is_in_hidden_text() {
        // A folded line ends at 10, its hidden lines at 20; the text after
        // them at 30, or with them.
        let hidden = Hidden {
            stretches: vec![10..20],
        };
        for (range, step, length, selected) in [
            // Shift and the arrow keys over the region, and back.
            (10..11, Step::Forward, 30, 10..21),
            (10..20, Step::Back, 30, 10..10),
            (10..15, Step::Back, 30, 10..10),
            (5..20, Step::Back, 30, 5..10),
            // A selection made upwards, taken past the region and back.
            (11..25, Step::Forward, 30, 21..25),
            (20..25, Step::Back, 30, 10..25),
            // To the end of a text that ends hidden.
            (10..11, Step::Forward, 20, 10..20),
            (5..20, Step::Back, 20, 5..20),
            (10..19, Step::Back, 20, 10..10),
            (15..20, Step::Forward, 20, 10..10),
            // The pointer past the end of the folded line, and the line it
            // selects with the click that selects lines.
            (5..20, Step::Point, 30, 5..10),
            (5..20, Step::Point, 20, 5..10),
            (20..25, Step::Point, 30, 10..25),
            (5..11, Step::Point, 30, 5..21),
            (5..11, Step::Point, 20, 5..20),
            (19..20, Step::Point, 30, 10..10),
            // Nothing hidden at its ends.
            (5..10, Step::Back, 30, 5..10),
            (5..25, Step::Point, 30, 5..25),
            (21..25, Step::Forward, 30, 21..25),
        ] {
            assert_eq!(
                hidden.select(range.clone(), step, length),
                selected,
                "{range:?} by {step:?} of {length}"
            );
        }
        assert_eq!(hidden.select(15..15, Step::Forward, 30), 21..21);
        assert_eq!(hidden.select(15..15, Step::Point, 30), 10..10);
    }

    #[test]
    fn a_selection_cuts_hidden_text_it_holds_a_part_of() {
        let hidden = Hidden {
            stretches: vec![10..20],
        };
        for (range, cuts) in [
            (10..10, false),
            (11..11, true),
            (20..20, true),
            (21..21, false),
            (5..10, false),
            (5..11, true),
            (5..20, false),
            (5..25, false),
            (10..20, false),
            (10..19, true),
            (12..15, true),
            (15..25, true),
            (20..25, false),
        ] {
            assert_eq!(hidden.cuts(&range), cuts, "{range:?}");
        }
    }

    #[test]
    fn what_something_else_selects_shows() {
        let shown = shown(PROFILE);
        let mut folding = Folding::default();
        folding.fold_all(&shown);
        assert!(!folding.reveal(2), "a folded region's first line shows");
        assert!(folding.reveal(4));
        assert_eq!(pairs(&folding.folded), [(7, 8), (10, 11)]);
        assert!(!folding.reveal(4));
    }

    #[test]
    fn hidden_text_follows_a_change_not_read_yet() {
        let hidden = Hidden {
            stretches: vec![10..20, 30..40],
        };
        let changed = |range: Range<usize>, length: usize| {
            let mut hidden = hidden.clone();
            hidden.replace(range, length);
            hidden.stretches
        };
        assert_eq!(changed(45..45, 3), [10..20, 30..40], "after all of it");
        assert_eq!(changed(0..2, 5), [13..23, 33..43]);
        assert_eq!(changed(24..28, 0), [10..20, 26..36]);
        assert_eq!(
            changed(10..10, 1),
            [11..21, 31..41],
            "typed at the end of a folded line"
        );
        assert_eq!(changed(20..20, 2), [10..20, 32..42]);
        assert_eq!(
            changed(15..15, 2),
            [10..15, 17..22, 32..42],
            "the text put in shows"
        );
        assert_eq!(changed(5..12, 1), [6..14, 24..34]);
        assert_eq!(changed(18..33, 0), [10..18, 18..25]);
        assert!(changed(0..50, 4).is_empty());
    }

    #[test]
    fn changing_one_fold_preserves_the_layout_of_the_other_folds() {
        let shown = shown(PROFILE);
        let mut folding = Folding::default();
        let mut hidden = Hidden::default();
        let end = |line| shown.line_end(line);
        folding.toggle(&shown, 3);
        folding.toggle(&shown, 10);
        assert_eq!(hidden.update(folding.hidden(&shown)), Some(end(3)..end(11)));
        folding.toggle(&shown, 2);
        assert_eq!(hidden.update(folding.hidden(&shown)), Some(end(2)..end(8)));
        assert_eq!(hidden.update(folding.hidden(&shown)), None);
        folding.unfold_all();
        assert_eq!(hidden.update(folding.hidden(&shown)), Some(end(2)..end(11)));
        assert!(hidden.is_empty());
    }
}
