//! The edits the editor makes for its keys: how a new line continues, moving
//! lines in and out by a level, commenting them, and putting another text in
//! the place of the current one as one change.

use std::ops::Range;

use super::model::Model;
use super::scan::{EntryKind, LineKind};
use super::schema::Shape;
use super::{Unit, INDENT};

/// A change of the text: `start..end` becomes `text`, and then `select` is
/// selected, all in the text view's unit; `select` counts in the new text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edit {
    pub start: usize,
    pub end: usize,
    pub text: String,
    pub select: Range<usize>,
}

/// A byte edit of `source` in the text view's unit.
fn edit(source: &str, unit: Unit, range: Range<usize>, text: String, select: Range<usize>) -> Edit {
    let start = unit.from_byte(source, range.start);
    let end = start + unit.length(&source[range.clone()]);
    // `select` is in bytes of the new text; it lies in the unchanged start
    // or in the inserted text.
    let place = |byte: usize| {
        if byte < range.start {
            unit.from_byte(source, byte)
        } else {
            let inside = (byte - range.start).min(text.len());
            start
                + unit.length(&text[..inside])
                + unit.length(&source[range.end..range.end + (byte - range.start - inside)])
        }
    };
    let anchor = place(select.start);
    let head = if select.is_empty() {
        anchor
    } else {
        place(select.end)
    };
    Edit {
        start,
        end,
        select: anchor..head,
        text,
    }
}

/// The visible line to cut at an empty selection. Include its following line break,
/// or the preceding one at EOF, so cutting the last line also removes its row.
pub fn cut_line(source: &str, caret: usize, unit: Unit, hidden: &super::Hidden) -> Range<usize> {
    let at = unit.to_byte(source, caret);
    let first = source[..at].rfind('\n').map_or(0, |newline| newline + 1);
    let start = unit.from_byte(source, first);
    let end_byte = source[at..]
        .find('\n')
        .map_or(source.len(), |offset| at + offset);
    let mut end = start + unit.length(&source[first..end_byte]);
    let length = unit.length(source);
    if let Some(fold) = hidden.covering_caret(end + 1) {
        end = fold.end;
    }
    if end < length {
        start..end + 1
    } else {
        start.saturating_sub(1)..end
    }
}

fn spaces(count: usize) -> String {
    " ".repeat(count)
}

/// The Return key: the selection becomes a line break, and the new line
/// starts where the text before the caret says it continues. After a key
/// that opens a mapping it is a level in, and after one that opens a list it
/// starts an item; after a list item it starts the next item, or stays in
/// the item's mapping; Return on an empty item ends the list instead.
pub fn newline(source: &str, selection: Range<usize>, unit: Unit) -> Edit {
    let selection = unit.to_bytes(source, &selection);
    // Only what is written before the caret counts: a key the caret is
    // inside of, or one after it on the line, is not what the line opened.
    let written = &source[..selection.start];
    let parsed_model = Model::new(written);
    let model = parsed_model.as_ref();
    let lines = model.lines();
    let entries_slice = model.entries();
    let number = lines.len() - 1;
    let line = &lines[number];
    let before = &written[line.range.clone()];
    let broken = |prefix: String| {
        let text = format!("\n{prefix}");
        let caret = selection.start + text.len();
        edit(source, unit, selection.clone(), text, caret..caret)
    };
    // Inside the indentation the line moves down as it is; a comment, a
    // block scalar or an open bracket goes on at its own indentation.
    if before.len() == line.indent || line.kind != LineKind::Content {
        return broken(before[..line.indent].to_string());
    }
    let entries = model.entries_on(number);
    let last = |kind: EntryKind| {
        entries
            .clone()
            .rev()
            .find(|index| entries_slice[*index].kind == kind && !entries_slice[*index].flow)
    };
    if let Some(index) = last(EntryKind::Key) {
        let key = &entries_slice[index];
        let value = written[key.key.end..]
            .trim_start()
            .strip_prefix(':')
            .map_or("", str::trim);
        let inner = key.column + INDENT;
        return broken(if value.is_empty() {
            match model.slots()[index].shape {
                Some(Shape::List(_)) => format!("{}- ", spaces(inner)),
                _ => spaces(inner),
            }
        } else if is_block_header(value) {
            spaces(inner)
        } else {
            // A key with its value: the next key of the same mapping.
            spaces(key.column)
        });
    }
    let Some(item) = last(EntryKind::Item).map(|index| &entries_slice[index]) else {
        return broken(spaces(line.indent));
    };
    let next_item = format!("{}- ", spaces(item.column));
    if before.len() > item.column + 1 && !before[item.column + 1..].trim().is_empty() {
        return broken(next_item);
    }
    // An item with nothing in it ends the list: its dash goes, and the
    // caret moves out a level. With text after the caret, that text is the
    // next item.
    let rest = &source[selection.end..];
    let rest = &rest[..rest.find('\n').unwrap_or(rest.len())];
    if !rest.trim().is_empty() {
        return broken(next_item);
    }
    let text = spaces(item.column.saturating_sub(INDENT));
    let caret = line.range.start + text.len();
    edit(
        source,
        unit,
        line.range.start..selection.end + rest.len(),
        text,
        caret..caret,
    )
}

/// A block scalar's header: `|` or `>` with its chomping and indentation
/// marks.
fn is_block_header(value: &str) -> bool {
    value.strip_prefix(['|', '>']).is_some_and(|marks| {
        marks
            .bytes()
            .all(|byte| matches!(byte, b'+' | b'-' | b'0'..=b'9'))
    })
}

/// One line's change: `removed` bytes at `at` become `inserted`.
struct LineChange {
    at: usize,
    removed: usize,
    inserted: &'static str,
}

/// Changes each line the selection touches, and keeps the selection on the
/// text it was on.
fn change_lines(
    source: &str,
    selection: Range<usize>,
    unit: Unit,
    change: impl Fn(&str) -> Option<LineChange>,
) -> Option<Edit> {
    let selection = unit.to_bytes(source, &selection);
    let first = source[..selection.start].rfind('\n').map_or(0, |at| at + 1);
    // A selection that ends at the start of a line does not touch it.
    let last = if selection.end > selection.start && source[..selection.end].ends_with('\n') {
        selection.end - 1
    } else {
        selection.end
    };
    let end = last + source[last..].find('\n').unwrap_or(source.len() - last);
    let mut text = String::with_capacity(end - first + 16);
    let mut start = selection.start;
    let mut stop = selection.end;
    let mut shift: isize = 0;
    let mut offset = first;
    let mut changed = false;
    for line in source[first..end].split('\n') {
        let moved = |place: usize, shift: isize, change: &LineChange| -> usize {
            let column = place - offset;
            let column = if column <= change.at {
                column
            } else if column < change.at + change.removed {
                change.at
            } else {
                column - change.removed + change.inserted.len()
            };
            ((offset + column) as isize + shift) as usize
        };
        let inside = |place: usize| (offset..=offset + line.len()).contains(&place);
        match change(line) {
            Some(change) => {
                changed = true;
                if inside(selection.start) {
                    start = moved(selection.start, shift, &change);
                }
                if inside(selection.end) {
                    stop = moved(selection.end, shift, &change);
                }
                text.push_str(&line[..change.at]);
                text.push_str(change.inserted);
                text.push_str(&line[change.at + change.removed..]);
                shift += change.inserted.len() as isize - change.removed as isize;
            }
            None => {
                if inside(selection.start) {
                    start = (selection.start as isize + shift) as usize;
                }
                if inside(selection.end) {
                    stop = (selection.end as isize + shift) as usize;
                }
                text.push_str(line);
            }
        }
        text.push('\n');
        offset += line.len() + 1;
    }
    text.pop();
    if selection.end > end {
        stop = (selection.end as isize + shift) as usize;
    }
    changed.then(|| edit(source, unit, first..end, text, start..stop))
}

/// The Tab key: with the caret alone, spaces to the next level; with lines
/// selected, each of them moves in a level.
pub fn indent(source: &str, selection: Range<usize>, unit: Unit) -> Option<Edit> {
    let bytes = unit.to_bytes(source, &selection);
    if !source[bytes.clone()].contains('\n') {
        let line_start = source[..bytes.start].rfind('\n').map_or(0, |at| at + 1);
        let column = source[line_start..bytes.start].chars().count();
        let text = spaces(INDENT - column % INDENT);
        let caret = bytes.start + text.len();
        return Some(edit(source, unit, bytes, text, caret..caret));
    }
    change_lines(source, selection, unit, |line| {
        (!line.trim().is_empty()).then_some(LineChange {
            at: 0,
            removed: 0,
            inserted: "  ",
        })
    })
}

/// Shift-Tab: each line the selection touches moves out a level.
pub fn outdent(source: &str, selection: Range<usize>, unit: Unit) -> Option<Edit> {
    change_lines(source, selection, unit, |line| {
        let removed = line
            .bytes()
            .take(INDENT)
            .take_while(|byte| *byte == b' ')
            .count();
        (removed > 0).then_some(LineChange {
            at: 0,
            removed,
            inserted: "",
        })
    })
}

/// Comments the lines the selection touches, or uncomments them when each
/// is a comment already.
pub fn toggle_comment(source: &str, selection: Range<usize>, unit: Unit) -> Option<Edit> {
    let bytes = unit.to_bytes(source, &selection);
    let first = source[..bytes.start].rfind('\n').map_or(0, |at| at + 1);
    let last = if bytes.end > bytes.start && source[..bytes.end].ends_with('\n') {
        bytes.end - 1
    } else {
        bytes.end
    };
    let end = last + source[last..].find('\n').unwrap_or(source.len() - last);
    let indent_of = |line: &str| line.len() - line.trim_start_matches(' ').len();
    let lines = || {
        source[first..end]
            .split('\n')
            .filter(|line| !line.trim().is_empty())
    };
    if lines().all(|line| line.trim_start().starts_with('#')) {
        return change_lines(source, selection, unit, |line| {
            let at = indent_of(line);
            let rest = &line[at..];
            rest.starts_with('#').then(|| LineChange {
                at,
                removed: if rest.starts_with("# ") { 2 } else { 1 },
                inserted: "",
            })
        });
    }
    // The marks line up at the shallowest line's indentation.
    let at = lines().map(indent_of).min()?;
    change_lines(source, selection, unit, |line| {
        (!line.trim().is_empty()).then_some(LineChange {
            at,
            removed: 0,
            inserted: "# ",
        })
    })
}

/// The smallest change that turns `old` into `new`: what lies between the
/// start and the end the two share. `None` when they are the same text.
pub fn replacement(old: &str, new: &str, unit: Unit) -> Option<Edit> {
    if old == new {
        return None;
    }
    let mut prefix = old
        .bytes()
        .zip(new.bytes())
        .take_while(|(a, b)| a == b)
        .count();
    while !old.is_char_boundary(prefix) || !new.is_char_boundary(prefix) {
        prefix -= 1;
    }
    let mut suffix = old[prefix..]
        .bytes()
        .rev()
        .zip(new[prefix..].bytes().rev())
        .take_while(|(a, b)| a == b)
        .count();
    while !old.is_char_boundary(old.len() - suffix) || !new.is_char_boundary(new.len() - suffix) {
        suffix -= 1;
    }
    let text = new[prefix..new.len() - suffix].to_string();
    let caret = prefix + text.len();
    Some(edit(
        old,
        unit,
        prefix..old.len() - suffix,
        text,
        caret..caret,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cut_takes_the_visible_line_and_one_line_break() {
        use super::super::{highlight, Folding, Hidden};
        let text = "一😀\nrules:\n  - MATCH,DIRECT\nlast";
        for unit in [Unit::Utf16, Unit::Chars] {
            let shown = highlight(text, unit);
            let mut folding = Folding::default();
            folding.fold(&shown, 1);
            let hidden = folding.hidden(&shown);
            for (line, expected) in [
                (0, "一😀\n"),
                (1, "rules:\n  - MATCH,DIRECT\n"),
                (3, "\nlast"),
            ] {
                let range = cut_line(text, shown.line_starts[line], unit, &hidden);
                assert_eq!(&text[unit.to_bytes(text, &range)], expected);
            }
            assert_eq!(cut_line("", 0, unit, &Hidden::default()), 0..0);
            assert_eq!(cut_line("a\n\nb", 2, unit, &Hidden::default()), 2..3);
        }
    }

    /// Applies `edit` to `source` and marks the selection: `|` for a caret,
    /// `[` and `]` around a selection.
    fn applied(source: &str, edit: &Edit) -> String {
        let unit = Unit::Utf16;
        let range = unit.to_bytes(source, &(edit.start..edit.end));
        let mut text = format!(
            "{}{}{}",
            &source[..range.start],
            edit.text,
            &source[range.end..]
        );
        let select = unit.to_bytes(&text, &edit.select);
        if select.is_empty() {
            text.insert(select.start, '|');
        } else {
            text.insert(select.end, ']');
            text.insert(select.start, '[');
        }
        text
    }

    /// The selection `marked` shows, and the text without the marks.
    fn marked(marked: &str) -> (String, Range<usize>) {
        let (source, bytes) = match marked.find('|') {
            Some(caret) => (marked.replacen('|', "", 1), caret..caret),
            None => {
                let start = marked.find('[').expect("a selection");
                let end = marked.find(']').expect("its end") - 1;
                (marked.replacen('[', "", 1).replacen(']', "", 1), start..end)
            }
        };
        let unit = Unit::Utf16;
        let selection = unit.from_byte(&source, bytes.start)..unit.from_byte(&source, bytes.end);
        (source, selection)
    }

    fn enter(text: &str) -> String {
        let (source, selection) = marked(text);
        applied(&source, &newline(&source, selection, Unit::Utf16))
    }

    #[test]
    fn a_new_line_continues_the_structure() {
        assert_eq!(enter("mode: rule|"), "mode: rule\n|");
        assert_eq!(enter("dns:|"), "dns:\n  |");
        assert_eq!(enter("dns:\n  enable: true|"), "dns:\n  enable: true\n  |");
        assert_eq!(
            enter("rules:|"),
            "rules:\n  - |",
            "a list starts its first item"
        );
        assert_eq!(enter("unknown:|"), "unknown:\n  |");
        assert_eq!(enter("rules:\n  - MATCH,a|"), "rules:\n  - MATCH,a\n  - |");
        assert_eq!(enter("rules:\n- MATCH,a|"), "rules:\n- MATCH,a\n- |");
        assert_eq!(
            enter("proxies:\n  - name: a|"),
            "proxies:\n  - name: a\n    |",
            "the item's mapping goes on"
        );
        assert_eq!(
            enter("proxies:\n  - name: a\n    type: ss|"),
            "proxies:\n  - name: a\n    type: ss\n    |"
        );
        assert_eq!(
            enter("proxy-groups:\n  - name: g\n    proxies:|"),
            "proxy-groups:\n  - name: g\n    proxies:\n      - |"
        );
        assert_eq!(enter("a: >\n  text|"), "a: >\n  text\n  |");
        assert_eq!(enter("x:\n  key: >-|"), "x:\n  key: >-\n    |");
        assert_eq!(enter("  # note|"), "  # note\n  |");
    }

    #[test]
    fn an_empty_item_ends_its_list() {
        assert_eq!(enter("rules:\n  - a\n  - |"), "rules:\n  - a\n|");
        assert_eq!(
            enter("a:\n  b:\n    - x\n    - |\n"),
            "a:\n  b:\n    - x\n  |\n"
        );
        assert_eq!(enter("rules:\n- |"), "rules:\n|");
    }

    #[test]
    fn a_line_break_splits_the_line_and_replaces_the_selection() {
        assert_eq!(enter("  a: 1|  b"), "  a: 1\n  |  b");
        assert_eq!(enter("  |a: 1"), "  \n  |a: 1");
        assert_eq!(enter("- a[bc]d"), "- a\n- |d");
        assert_eq!(enter("名: 值|x"), "名: 值\n|x");
    }

    fn with(text: &str, change: fn(&str, Range<usize>, Unit) -> Option<Edit>) -> String {
        let (source, selection) = marked(text);
        match change(&source, selection, Unit::Utf16) {
            Some(edit) => applied(&source, &edit),
            None => text.to_string(),
        }
    }

    #[test]
    fn tab_moves_to_the_next_level_or_moves_lines_in() {
        assert_eq!(with("a|", indent), "a |");
        assert_eq!(with("|a", indent), "  |a");
        assert_eq!(with("  ab|", indent), "  ab  |");
        assert_eq!(with("[a\n\nb]\nc", indent), "[  a\n\n  b]\nc");
        assert_eq!(
            with("a\n[b\n]c", indent),
            "a\n[  b\n]c",
            "the last line is not touched"
        );
        assert_eq!(with("a[b]c", indent), "a |c");
    }

    #[test]
    fn shift_tab_moves_lines_out() {
        assert_eq!(with("    a|", outdent), "  a|");
        assert_eq!(with(" |a", outdent), "|a");
        assert_eq!(with("a|", outdent), "a|");
        assert_eq!(with("  [a\n   b]\nc", outdent), "[a\n b]\nc");
    }

    #[test]
    fn lines_are_commented_and_uncommented() {
        assert_eq!(with("a: 1|", toggle_comment), "# a: 1|");
        assert_eq!(with("# a: 1|", toggle_comment), "a: 1|");
        assert_eq!(with("#a|", toggle_comment), "a|");
        assert_eq!(
            with("  [a:\n    b: 1]\n", toggle_comment),
            "  [# a:\n  #   b: 1]\n"
        );
        assert_eq!(
            with("  [# a:\n  #   b: 1]\n", toggle_comment),
            "  [a:\n    b: 1]\n"
        );
        assert_eq!(with("[# a\nb]", toggle_comment), "[# # a\n# b]");
    }

    #[test]
    fn a_replacement_is_the_part_that_differs() {
        assert_eq!(replacement("abc", "abc", Unit::Utf16), None);
        let edit = replacement("a:  1\nb: 2\n", "a: 1\nb: 2\n", Unit::Utf16).expect("an edit");
        assert_eq!((edit.start, edit.end, edit.text.as_str()), (3, 4, ""));
        let edit = replacement("名a", "名b", Unit::Chars).expect("an edit");
        assert_eq!((edit.start, edit.end, edit.text.as_str()), (1, 2, "b"));
        let edit = replacement("aa", "aaa", Unit::Chars).expect("an edit");
        assert_eq!(edit.end - edit.start, 0);
        assert_eq!(edit.text, "a");
    }
}
