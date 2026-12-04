//! What the profile editor knows about the text it shows, for every
//! platform's text view: the colors of its tokens, the fields Egrio does not
//! read, what a field means, what may be written at the caret, how a new
//! line continues, which lines fold, and the formatted text. The text views
//! hold the text and ask here; what they keep from one question to the next
//! is the completion list that shows ([`Suggest`]), the regions they have
//! folded ([`Folding`]) with the text their text view hides for them
//! ([`Hidden`]), the text that has its colors ([`Painted`]) and, where the
//! control's own undo cannot be used, the steps of undo ([`History`]).
//!
//! Every question reads the whole text anew, in one pass a line's length
//! does not slow. Measured on an optimized build, a typed character (the
//! colors, the difference from the text before, the completions) costs
//! under 2 ms in a 100 KiB profile and under 10 ms in a 1 MiB one of twenty
//! thousand rules; keeping the reading between questions would save a sixth
//! of that and make every text view hold a second state, so none is kept.
//!
//! A text view counts its text in its own unit ([`Unit`]); every place given
//! to or returned from this module is in that unit.

mod assist;
mod edit;
mod fold;
mod format;
mod history;
mod model;
mod paint;
#[cfg(test)]
mod robust;
mod scan;
pub mod schema;

use std::ops::Range;
use std::sync::Arc;

pub use assist::{complete, hover, Accept, Completion, Completions, Hover, HoverSpan, Suggest};
pub use edit::{cut_line, indent, newline, outdent, replacement, toggle_comment, Edit};
pub use fold::{Fold, FoldAction, Folding, Hidden, Step};
pub use format::format;
pub use history::History;
pub use model::{highlight, Class, Highlight, Span};
pub use paint::Painted;

use crate::text::Text;
use model::{highlight_model, ModelData, ModelRef};

/// The columns one level of indentation takes.
pub const INDENT: usize = 2;

/// Minimum digit columns reserved by the editor's line-number gutter.
pub const MIN_LINE_NUMBER_DIGITS: usize = 2;

/// Decimal digit columns needed to display `lines` line numbers (at least
/// [`MIN_LINE_NUMBER_DIGITS`]), without heap allocation.
pub fn line_number_digits(lines: usize) -> usize {
    (lines.max(1).ilog10() as usize + 1).max(MIN_LINE_NUMBER_DIGITS)
}

/// What a text view counts places in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unit {
    /// UTF-16 code units: AppKit and WinUI.
    Utf16,
    /// Characters: GTK.
    Chars,
}

impl Unit {
    fn of(self, character: char) -> usize {
        match self {
            Unit::Utf16 => character.len_utf16(),
            Unit::Chars => 1,
        }
    }

    /// The byte a place is at; a place past the end is the end.
    pub(crate) fn to_byte(self, text: &str, place: usize) -> usize {
        if text.is_ascii() {
            return place.min(text.len());
        }
        let mut count = 0;
        for (byte, character) in text.char_indices() {
            if count >= place {
                return byte;
            }
            count += self.of(character);
        }
        text.len()
    }

    pub fn to_bytes(self, text: &str, range: &Range<usize>) -> Range<usize> {
        let start = self.to_byte(text, range.start);
        let length = self.to_byte(&text[start..], range.end.saturating_sub(range.start));
        start..start + length
    }

    /// The place of a byte, which is on a character boundary.
    pub(crate) fn from_byte(self, text: &str, byte: usize) -> usize {
        self.length(&text[..byte])
    }

    pub(crate) fn length(self, text: &str) -> usize {
        if text.is_ascii() {
            return text.len();
        }
        match self {
            Unit::Utf16 => text.chars().map(char::len_utf16).sum(),
            Unit::Chars => text.chars().count(),
        }
    }
}

/// Places of rising bytes, each found from the one before it.
pub(crate) struct Places<'a> {
    text: &'a str,
    unit: Unit,
    byte: usize,
    place: usize,
}

impl<'a> Places<'a> {
    pub(crate) fn new(text: &'a str, unit: Unit) -> Self {
        Self {
            text,
            unit,
            byte: 0,
            place: 0,
        }
    }

    pub(crate) fn at(&mut self, byte: usize) -> usize {
        debug_assert!(byte >= self.byte);
        self.place += self.unit.length(&self.text[self.byte..byte]);
        self.byte = byte;
        self.place
    }
}

/// A color as red, green and blue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rgb(pub u8, pub u8, pub u8);

/// A token's color on a light or a dark background.
pub fn color(class: Class, dark: bool) -> Rgb {
    let (light, night) = match class {
        Class::Comment => (Rgb(0x6e, 0x77, 0x81), Rgb(0x8b, 0x94, 0x9e)),
        Class::Key => (Rgb(0x0a, 0x55, 0xb5), Rgb(0x79, 0xb8, 0xff)),
        Class::Ignored => (Rgb(0xa0, 0xa4, 0xab), Rgb(0x6a, 0x6f, 0x78)),
        Class::Refused => (Rgb(0xbf, 0x3b, 0x2c), Rgb(0xff, 0x8a, 0x7a)),
        Class::String => (Rgb(0x1a, 0x7f, 0x37), Rgb(0x7e, 0xe0, 0x8a)),
        Class::Number | Class::Constant => (Rgb(0x95, 0x38, 0x00), Rgb(0xff, 0xab, 0x70)),
        Class::Punctuation => (Rgb(0x6e, 0x77, 0x81), Rgb(0x8b, 0x94, 0x9e)),
        Class::Reference => (Rgb(0x82, 0x50, 0xdf), Rgb(0xd2, 0xa8, 0xff)),
        Class::RuleKind => (Rgb(0x82, 0x50, 0xdf), Rgb(0xd2, 0xa8, 0xff)),
    };
    if dark {
        night
    } else {
        light
    }
}

/// The color of the line numbers and the indentation guides.
pub fn faint(dark: bool) -> Rgb {
    if dark {
        Rgb(0x5a, 0x5f, 0x68)
    } else {
        Rgb(0xb4, 0xb8, 0xbf)
    }
}

/// Byte interval between non-ASCII unit-offset checkpoints inside [`ParsedCode`].
const OFFSET_CHUNK_BYTES: usize = 128;

/// Cached analysis of an editor document's YAML text for one [`Unit`]:
/// shared [`Arc<str>`], precomputed syntax/schema [`ModelData`], [`Highlight`],
/// and a chunked byte-to-unit checkpoint table for `O(log N)` offset lookups,
/// completions, and hover spans (including negative-span caching across
/// whitespace, comments, and unannotated tokens).
#[derive(Debug)]
pub struct ParsedCode {
    text: Arc<str>,
    unit: Unit,
    model: ModelData,
    highlight: Highlight,
    /// `(byte_offset, unit_offset)` checkpoints for non-ASCII texts; empty when ASCII.
    offsets: Vec<(usize, usize)>,
}

impl Default for ParsedCode {
    fn default() -> Self {
        Self::empty(Unit::Utf16)
    }
}

impl ParsedCode {
    pub fn empty(unit: Unit) -> Self {
        Self::new(Arc::<str>::from(""), unit)
    }

    pub fn new(text: impl Into<Arc<str>>, unit: Unit) -> Self {
        let text: Arc<str> = text.into();
        let model = ModelData::new(&text);
        let highlight = highlight_model(&text, &model, unit);
        let offsets = build_offsets(&text, unit);
        Self {
            text,
            unit,
            model,
            highlight,
            offsets,
        }
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn unit(&self) -> Unit {
        self.unit
    }

    pub fn highlight(&self) -> &Highlight {
        &self.highlight
    }

    fn model_ref(&self) -> ModelRef<'_> {
        self.model.view(&self.text)
    }

    /// Converts a place in `self.unit` to a byte offset in `O(log N)` time.
    pub fn to_byte(&self, place: usize) -> usize {
        if place >= self.highlight.length {
            return self.text.len();
        }
        if self.offsets.is_empty() {
            return place.min(self.text.len());
        }
        let idx = self
            .offsets
            .partition_point(|&(_, unit_at)| unit_at <= place)
            .saturating_sub(1);
        let (start_byte, mut count) = self.offsets[idx];
        let end_byte = self
            .offsets
            .get(idx + 1)
            .map_or(self.text.len(), |&(byte_at, _)| byte_at);
        for (rel, ch) in self.text[start_byte..end_byte].char_indices() {
            if count >= place {
                return start_byte + rel;
            }
            count += self.unit.of(ch);
        }
        end_byte
    }

    /// Converts a character-boundary byte offset to a place in `self.unit` in
    /// `O(log N)` time.
    pub fn from_byte(&self, byte: usize) -> usize {
        let byte = byte.min(self.text.len());
        if self.offsets.is_empty() {
            return byte;
        }
        let idx = self
            .offsets
            .partition_point(|&(byte_at, _)| byte_at <= byte)
            .saturating_sub(1);
        let (start_byte, start_place) = self.offsets[idx];
        start_place + self.unit.length(&self.text[start_byte..byte])
    }

    pub fn to_bytes(&self, range: &Range<usize>) -> Range<usize> {
        let start = self.to_byte(range.start);
        let end = if range.end <= range.start {
            start
        } else {
            self.to_byte(range.end)
        };
        start..end
    }

    /// Slices `self.text` by a range in `self.unit` in `O(log N)` time.
    pub fn slice(&self, range: &Range<usize>) -> &str {
        &self.text[self.to_bytes(range)]
    }

    /// Returns the hover documentation (or negative span) around `place`
    /// without re-scanning the document.
    pub fn hover_span(&self, place: usize, text: Text) -> HoverSpan {
        assist::hover_parsed(self, place, text)
    }

    /// Computes completions at `caret` using the cached syntax/schema model.
    pub fn complete(&self, caret: usize, asked: bool) -> Option<Completions> {
        let caret_byte = self.to_byte(caret);
        let model = self.model_ref();
        assist::complete_with(&self.text, &model, caret_byte, asked, |byte| {
            self.from_byte(byte)
        })
    }

    /// Visible line range to cut at `caret` in `O(log N)` time.
    pub fn cut_line(&self, caret: usize, hidden: &Hidden) -> Range<usize> {
        let line = self.highlight.line_of(caret.min(self.highlight.length));
        let start = self.highlight.line_starts.get(line).copied().unwrap_or(0);
        let mut end = self.highlight.line_end(line);
        let length = self.highlight.length;
        if let Some(fold) = hidden.covering_caret(end + 1) {
            end = fold.end;
        }
        if end < length {
            start..end + 1
        } else {
            start.saturating_sub(1)..end
        }
    }
}

fn build_offsets(text: &str, unit: Unit) -> Vec<(usize, usize)> {
    if text.is_ascii() {
        return Vec::new();
    }
    let mut offsets = Vec::with_capacity(text.len() / OFFSET_CHUNK_BYTES + 2);
    let mut place = 0usize;
    let mut next_checkpoint = 0usize;
    for (byte, ch) in text.char_indices() {
        if byte >= next_checkpoint {
            offsets.push((byte, place));
            next_checkpoint = byte + OFFSET_CHUNK_BYTES;
        }
        place += unit.of(ch);
    }
    offsets
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::Lang;

    #[test]
    fn places_convert_between_units_and_bytes() {
        let text = "a名😀b\nc";
        assert_eq!(Unit::Chars.to_byte(text, 2), 4);
        assert_eq!(Unit::Utf16.to_byte(text, 4), 8, "the emoji is two units");
        assert_eq!(Unit::Chars.to_byte(text, 99), text.len());
        assert_eq!(Unit::Utf16.from_byte(text, 8), 4);
        assert_eq!(Unit::Chars.from_byte(text, 8), 3);
        assert_eq!(Unit::Utf16.to_bytes(text, &(1..4)), 1..8);
        let mut places = Places::new(text, Unit::Utf16);
        assert_eq!(places.at(4), 2);
        assert_eq!(places.at(9), 5);
    }

    #[test]
    fn parsed_code_log_offsets_and_cut_line_match_direct_scans() {
        let line = "  - name: 香港节点-😀-01 # 备注说明\n    type: hysteria2\n    server: hk.example.com\n";
        let text = format!("mixed-port: 7890\nproxies:\n{}", line.repeat(24));
        for unit in [Unit::Utf16, Unit::Chars] {
            let parsed = ParsedCode::new(text.as_str(), unit);
            assert_eq!(parsed.highlight(), &highlight(&text, unit));
            let length = parsed.highlight().length;
            for place in (0..=length + 4).step_by(3) {
                assert_eq!(parsed.to_byte(place), unit.to_byte(&text, place));
            }
            for place in 0..=64.min(length) {
                assert_eq!(parsed.to_byte(place), unit.to_byte(&text, place));
            }
            for (byte, _) in text.char_indices() {
                assert_eq!(parsed.from_byte(byte), unit.from_byte(&text, byte));
            }
            assert_eq!(parsed.from_byte(text.len()), length);

            let mut folding = Folding::default();
            folding.fold(parsed.highlight(), 2);
            let hidden = folding.hidden(parsed.highlight());
            for &start in parsed.highlight().line_starts.iter().take(12) {
                assert_eq!(
                    parsed.cut_line(start, &hidden),
                    cut_line(&text, start, unit, &hidden)
                );
            }
        }
    }

    #[test]
    fn parsed_code_hover_span_caches_comments_whitespace_and_plain_scalars() {
        let source = "mixed-port: 7890\n\n  # long comment across the line\n  \nrules:\n  - DOMAIN-SUFFIX,google.com,PROXY\n";
        for unit in [Unit::Utf16, Unit::Chars] {
            let parsed = ParsedCode::new(source, unit);
            let length = parsed.highlight().length;
            let words = Text(Lang::En);
            for place in 0..length {
                let span = parsed.hover_span(place, words);
                assert!(
                    span.range.contains(&place),
                    "{unit:?} place {place} not in {:?}",
                    span.range
                );
                let direct = hover(source, place, unit, words).map(|h| h.text);
                assert_eq!(span.text, direct, "{unit:?} mismatch at place {place}");
            }
            // Comment and multi-line whitespace return wide negative spans rather than 1-unit steps.
            let comment_place = parsed.from_byte(source.find("long comment").unwrap());
            let comment_span = parsed.hover_span(comment_place, words);
            assert_eq!(comment_span.text, None);
            assert!(comment_span.range.len() >= "long comment across the line".len());

            let gap_place = parsed.from_byte(source.find("\n\n  #").unwrap() + 2);
            let gap_span = parsed.hover_span(gap_place, words);
            assert_eq!(gap_span.text, None);
            assert!(gap_span.range.len() >= 3);

            let rule_tail_place = parsed.from_byte(source.find("google.com").unwrap());
            let rule_tail_span = parsed.hover_span(rule_tail_place, words);
            assert_eq!(rule_tail_span.text, None);
            assert!(rule_tail_span.range.len() >= "google.com,PROXY".len());
        }
    }

    #[test]
    fn line_number_digits_matches_decimal_width_with_two_digit_floor() {
        for &(lines, expected) in &[
            (0, 2),
            (1, 2),
            (9, 2),
            (10, 2),
            (99, 2),
            (100, 3),
            (999, 3),
            (1_000, 4),
            (99_999, 5),
            (100_000, 6),
        ] {
            assert_eq!(line_number_digits(lines), expected, "lines={lines}");
        }
    }
}
