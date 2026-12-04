//! The scanned text read against the schema: which field each key is, and
//! the classes its tokens are colored by.

use std::ops::Range;

use super::fold::{self, Fold};
use super::scan::{unquoted_range, Entry, EntryKind, Line, LineKind, Scan, Token, TokenKind};
use super::schema::{self, Field, Shape, Values};
use super::{Places, Unit, INDENT};

/// What a token is colored as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Class {
    Comment,
    Key,
    /// A key Egrio does not read.
    Ignored,
    /// An option or a value Egrio refuses.
    Refused,
    String,
    Number,
    Constant,
    Punctuation,
    Reference,
    /// A rule's type.
    RuleKind,
}

/// A colored stretch of the text, in the text view's unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub class: Class,
}

/// How the text is shown: its colors, where each line starts, how many
/// indentation guides each line has, and the regions that fold.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Highlight {
    /// In the order of the text, none overlapping.
    pub spans: Vec<Span>,
    /// Where each line starts, in the text view's unit.
    pub line_starts: Vec<usize>,
    /// Each line's guides: one per level of its indentation, the first at
    /// the left edge and each next one [`INDENT`] columns further.
    pub guides: Vec<u8>,
    /// The regions that fold, by their first lines; each lies inside
    /// another or apart from it.
    pub folds: Vec<Fold>,
    /// The text's length, in the text view's unit.
    pub length: usize,
}

impl Highlight {
    /// The spans that touch `range`.
    pub fn spans_in(&self, range: Range<usize>) -> &[Span] {
        let first = self.spans.partition_point(|span| span.end <= range.start);
        let last = self.spans.partition_point(|span| span.start < range.end);
        &self.spans[first..last.max(first)]
    }

    /// The stretch to color again to show `new` where this one is shown,
    /// after an edit that left `edited` of the new text in place of what
    /// was there, and moved the colors behind it along with their text.
    /// Clear its colors and apply `new.spans_in` of it.
    pub fn changed(&self, new: &Highlight, edited: Range<usize>) -> Range<usize> {
        let prefix = self
            .spans
            .iter()
            .zip(&new.spans)
            .take_while(|(old, new)| old == new)
            .count();
        let moved = new.length as isize - self.length as isize;
        let suffix = self.spans[prefix..]
            .iter()
            .rev()
            .zip(new.spans[prefix..].iter().rev())
            .take_while(|(old, new)| {
                old.class == new.class
                    && old.start as isize + moved == new.start as isize
                    && old.end as isize + moved == new.end as isize
            })
            .count();
        let differ = prefix + suffix < new.spans.len() || prefix + suffix < self.spans.len();
        let mut range = edited;
        if differ {
            let start = prefix.checked_sub(1).map_or(0, |last| new.spans[last].end);
            let end = new
                .spans
                .get(new.spans.len() - suffix)
                .map_or(new.length, |next| next.start);
            range = range.start.min(start)..range.end.max(end);
        }
        // Whole spans: a color is applied to all of its span.
        for span in new.spans_in(range.clone()) {
            range = range.start.min(span.start)..range.end.max(span.end);
        }
        range.start..range.end.min(new.length)
    }

    /// The line a place is on.
    pub fn line_of(&self, place: usize) -> usize {
        self.line_starts
            .partition_point(|start| *start <= place)
            .saturating_sub(1)
    }
}

/// What a key is to the schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Known {
    Field(&'static Field),
    /// Not a field Egrio reads.
    Ignored,
    /// A name the profile chooses, or a place the schema does not describe.
    Open,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Slot {
    pub known: Known,
    /// The shape of what the entry holds; `None` under an ignored key.
    pub shape: Option<Shape>,
}

/// Owned, lifetime-free syntax and schema model for a document's text.
#[derive(Debug)]
pub(super) struct ModelData {
    pub lines: Vec<Line>,
    pub tokens: Vec<Token>,
    pub entries: Vec<Entry>,
    pub slots: Vec<Slot>,
    /// Each item's unquoted `type` byte range, by the item's entry.
    kinds: Vec<Option<Range<usize>>>,
    /// Where each scalar value starts, and the entry it is the value of.
    owners: Vec<(usize, usize)>,
}

impl ModelData {
    pub fn new(text: &str) -> Self {
        let scan = Scan::new(text);
        let mut kinds: Vec<Option<Range<usize>>> = vec![None; scan.entries.len()];
        for (index, entry) in scan.entries.iter().enumerate() {
            if entry.kind == EntryKind::Key && scan.name(index) == "type" {
                if let (Some(parent), Some(value)) = (entry.parent, entry.value.as_ref()) {
                    kinds[parent] = Some(unquoted_range(text, value));
                }
            }
        }
        let mut slots: Vec<Slot> = Vec::with_capacity(scan.entries.len());
        for (index, entry) in scan.entries.iter().enumerate() {
            let parent = match entry.parent {
                Some(parent) => slots[parent].shape,
                None => Some(schema::ROOT),
            };
            let slot = match entry.kind {
                EntryKind::Key => key_slot(parent, scan.name(index), entry.parent, text, &kinds),
                EntryKind::Item => Slot {
                    known: Known::Open,
                    shape: match parent {
                        Some(Shape::List(inner)) => Some(*inner),
                        Some(_) => Some(Shape::Any),
                        None => None,
                    },
                },
            };
            slots.push(slot);
        }
        let mut owners: Vec<(usize, usize)> = scan
            .entries
            .iter()
            .enumerate()
            .filter_map(|(index, entry)| Some((entry.value.as_ref()?.start, index)))
            .collect();
        owners.sort_unstable();
        Self {
            lines: scan.lines,
            tokens: scan.tokens,
            entries: scan.entries,
            slots,
            kinds,
            owners,
        }
    }

    pub fn view<'a>(&'a self, text: &'a str) -> ModelRef<'a> {
        ModelRef { text, data: self }
    }
}

pub(super) struct Model<'a> {
    text: &'a str,
    data: ModelData,
}

#[derive(Clone, Copy)]
pub(super) struct ModelRef<'a> {
    pub text: &'a str,
    pub data: &'a ModelData,
}

impl<'a> Model<'a> {
    pub fn new(text: &'a str) -> Self {
        Self {
            text,
            data: ModelData::new(text),
        }
    }

    pub fn as_ref(&self) -> ModelRef<'_> {
        self.data.view(self.text)
    }

    #[cfg(test)]
    pub fn names(&self, section: &str) -> Vec<&str> {
        self.as_ref().names(section)
    }
}

impl<'a> ModelRef<'a> {
    pub fn slots(&self) -> &'a [Slot] {
        &self.data.slots
    }

    pub fn lines(&self) -> &'a [Line] {
        &self.data.lines
    }

    pub fn tokens(&self) -> &'a [Token] {
        &self.data.tokens
    }

    pub fn entries(&self) -> &'a [Entry] {
        &self.data.entries
    }

    pub fn str(&self, range: &Range<usize>) -> &'a str {
        &self.text[range.clone()]
    }

    pub fn name(&self, entry: usize) -> &'a str {
        super::scan::unquoted(self.str(&self.data.entries[entry].key))
    }

    pub fn value(&self, entry: usize) -> Option<&'a str> {
        self.data.entries[entry]
            .value
            .as_ref()
            .map(|range| super::scan::unquoted(self.str(range)))
    }

    pub fn line_of(&self, at: usize) -> usize {
        self.data
            .lines
            .partition_point(|line| line.range.start <= at)
            .saturating_sub(1)
    }

    pub fn entries_on(&self, line: usize) -> Range<usize> {
        let first = self.data.entries.partition_point(|entry| entry.line < line);
        let end = self
            .data
            .entries
            .partition_point(|entry| entry.line <= line);
        first..end
    }

    pub fn parent_at(&self, line: usize, column: usize) -> Option<usize> {
        let entries = &self.data.entries;
        let end = entries.partition_point(|entry| entry.line <= line);
        let mut parent = entries[..end]
            .iter()
            .rposition(|entry| !entry.flow && (entry.line < line || entry.column < column));
        while let Some(index) = parent {
            let entry = &entries[index];
            if entry.column < column {
                break;
            }
            parent = entry.parent;
        }
        parent
    }

    /// The shape of what `entry` holds; the root's for no entry.
    pub fn shape(&self, entry: Option<usize>) -> Option<Shape> {
        match entry {
            Some(entry) => self.data.slots[entry].shape,
            None => Some(schema::ROOT),
        }
    }

    /// The `type` written in the mapping `entry` holds.
    pub fn kind(&self, entry: Option<usize>) -> Option<&'a str> {
        let range = entry.and_then(|entry| self.data.kinds[entry].as_ref())?;
        Some(&self.text[range.clone()])
    }

    /// Whether `value` is one the scalar field of `entry` takes.
    pub fn accepts(&self, entry: usize, value: &str) -> bool {
        let Some(Shape::Scalar(Values::OneOf(values))) = self.data.slots[entry].shape else {
            return true;
        };
        let parent = self.data.entries[entry].parent;
        // A node's type is also read under its other spellings.
        if matches!(self.shape(parent), Some(Shape::Proxy)) && self.name(entry) == "type" {
            return schema::proxy_type(value).is_some();
        }
        values
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(value.trim()))
    }

    /// The names the profile gives its nodes, groups or rule sets: the
    /// `name` of each item under `section`, or the keys of a keyed section.
    pub fn names(&self, section: &str) -> Vec<&'a str> {
        let entries = &self.data.entries;
        let top = |index: usize| entries[index].parent.is_none() && !entries[index].flow;
        let Some(section) = (0..entries.len()).find(|index| {
            top(*index) && entries[*index].kind == EntryKind::Key && self.name(*index) == section
        }) else {
            return Vec::new();
        };
        let mut names = Vec::new();
        for (index, entry) in entries.iter().enumerate().skip(section + 1) {
            let Some(parent) = entry.parent else {
                // The next top-level entry ends the section.
                break;
            };
            if entry.kind != EntryKind::Key {
                continue;
            }
            if parent == section {
                names.push(self.name(index));
            } else if entries[parent].parent == Some(section) && self.name(index) == "name" {
                names.extend(self.value(index));
            }
        }
        names
    }

    /// The token at a byte, or the one that ends there.
    pub fn token_at(&self, at: usize) -> Option<&'a Token> {
        let tokens = &self.data.tokens;
        let index = tokens.partition_point(|token| token.range.end <= at);
        tokens
            .get(index)
            .filter(|token| token.range.start <= at)
            .or_else(|| {
                index
                    .checked_sub(1)
                    .map(|index| &tokens[index])
                    .filter(|token| token.range.end == at)
            })
    }

    /// The entry whose scalar value `token` is.
    pub fn value_owner(&self, token: &Token) -> Option<usize> {
        let index = self
            .data
            .owners
            .binary_search_by_key(&token.range.start, |(start, _)| *start)
            .ok()?;
        Some(self.data.owners[index].1)
    }

    /// A rule's type inside its line, when the line starts with one.
    pub fn rule_kind(&self, value: &Range<usize>) -> Option<Range<usize>> {
        let text = self.str(value);
        let inner = text.trim_start_matches(['"', '\'']);
        let start = value.start + (text.len() - inner.len());
        let length = inner.find(',').unwrap_or(inner.len());
        let kind = inner[..length].trim_end_matches(['"', '\'']).trim_end();
        (!kind.is_empty()).then(|| start..start + kind.len())
    }
}

fn key_slot(
    parent: Option<Shape>,
    name: &str,
    parent_entry: Option<usize>,
    text: &str,
    kinds: &[Option<Range<usize>>],
) -> Slot {
    let found = |field: Option<&'static Field>| match field {
        Some(field) => Slot {
            known: Known::Field(field),
            shape: Some(field.shape),
        },
        None => Slot {
            known: Known::Ignored,
            shape: None,
        },
    };
    match parent {
        Some(Shape::Map(fields)) => found(schema::find(fields, name)),
        Some(Shape::Proxy) => {
            let kind = parent_entry
                .and_then(|parent| kinds[parent].as_ref())
                .map(|range| &text[range.clone()]);
            found(schema::proxy_field(kind, name))
        }
        Some(Shape::Keyed(inner)) => Slot {
            known: Known::Open,
            shape: Some(*inner),
        },
        Some(_) => Slot {
            known: Known::Open,
            shape: Some(Shape::Any),
        },
        None => Slot {
            known: Known::Ignored,
            shape: None,
        },
    }
}

/// Builds a [`Highlight`] from an already-constructed [`ModelData`].
pub(super) fn highlight_model(text: &str, data: &ModelData, unit: Unit) -> Highlight {
    let model = data.view(text);
    let mut places = Places::new(text, unit);
    let mut spans = Vec::with_capacity(data.tokens.len());
    let mut push = |range: Range<usize>, class: Class| {
        let start = places.at(range.start);
        let end = places.at(range.end);
        spans.push(Span { start, end, class });
    };
    for token in &data.tokens {
        let class = match token.kind {
            TokenKind::Comment => Some(Class::Comment),
            TokenKind::Key(entry) => Some(match data.slots[entry].known {
                Known::Field(field) if field.refused => Class::Refused,
                Known::Field(_) | Known::Open => Class::Key,
                Known::Ignored => Class::Ignored,
            }),
            TokenKind::Punctuation => Some(Class::Punctuation),
            TokenKind::Reference => Some(Class::Reference),
            TokenKind::Block => Some(Class::String),
            TokenKind::Quoted | TokenKind::Plain | TokenKind::Number | TokenKind::Constant => {
                let own = match token.kind {
                    TokenKind::Quoted => Some(Class::String),
                    TokenKind::Number => Some(Class::Number),
                    TokenKind::Constant => Some(Class::Constant),
                    _ => None,
                };
                match model.value_owner(token) {
                    Some(owner) if matches!(data.slots[owner].shape, Some(Shape::Rule)) => {
                        if let Some(kind) = model.rule_kind(&token.range) {
                            let known = schema::rule_kind(model.str(&kind)).is_some();
                            if kind.start > token.range.start {
                                push(token.range.start..kind.start, Class::String);
                            }
                            push(
                                kind.clone(),
                                if known {
                                    Class::RuleKind
                                } else {
                                    Class::Refused
                                },
                            );
                            if token.kind == TokenKind::Quoted {
                                push(kind.end..token.range.end, Class::String);
                            }
                        }
                        continue;
                    }
                    Some(owner)
                        if !model
                            .accepts(owner, super::scan::unquoted(model.str(&token.range))) =>
                    {
                        Some(Class::Refused)
                    }
                    _ => own,
                }
            }
        };
        if let Some(class) = class {
            push(token.range.clone(), class);
        }
    }

    let lines = &data.lines;
    let mut places = Places::new(text, unit);
    let line_starts = lines
        .iter()
        .map(|line| places.at(line.range.start))
        .collect();
    let length = places.at(text.len());
    // A blank line has the guides both its neighbors have.
    let mut guides: Vec<u8> = Vec::with_capacity(lines.len());
    let mut below = vec![0usize; lines.len()];
    let mut next = 0;
    for (index, line) in lines.iter().enumerate().rev() {
        if line.kind != LineKind::Blank {
            next = line.indent;
        }
        below[index] = next;
    }
    let mut above = 0;
    for (index, line) in lines.iter().enumerate() {
        let indent = if line.kind == LineKind::Blank {
            above.min(below[index])
        } else {
            above = line.indent;
            line.indent
        };
        guides.push((indent / INDENT).min(usize::from(u8::MAX)) as u8);
    }
    Highlight {
        spans,
        line_starts,
        guides,
        folds: fold::regions_of(lines, &data.entries),
        length,
    }
}

/// The text's colors, line starts, guides and regions, in `unit`.
pub fn highlight(text: &str, unit: Unit) -> Highlight {
    let data = ModelData::new(text);
    highlight_model(text, &data, unit)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classes(text: &str) -> Vec<(&str, Class)> {
        highlight(text, Unit::Chars)
            .spans
            .iter()
            .map(|span| {
                let start = Unit::Chars.to_byte(text, span.start);
                let end = Unit::Chars.to_byte(text, span.end);
                (&text[start..end], span.class)
            })
            .collect()
    }

    fn class_of<'a>(spans: &[(&'a str, Class)], text: &str) -> Class {
        spans
            .iter()
            .find(|(span, _)| *span == text)
            .unwrap_or_else(|| panic!("no span {text}"))
            .1
    }

    #[test]
    fn fields_egrio_does_not_read_are_marked() {
        let spans = classes(
            "mixed-port: 7890\nlog-level: info\nexternal-controller:\n  secret: x\ndns:\n  enable: true\n  listen: 0.0.0.0:53\nhosts:\n  anything.example: 1.2.3.4\n",
        );
        assert_eq!(class_of(&spans, "mixed-port"), Class::Key);
        assert_eq!(class_of(&spans, "log-level"), Class::Ignored);
        assert_eq!(class_of(&spans, "external-controller"), Class::Ignored);
        assert_eq!(
            class_of(&spans, "secret"),
            Class::Ignored,
            "all of it is unread"
        );
        assert_eq!(class_of(&spans, "enable"), Class::Key);
        assert_eq!(class_of(&spans, "listen"), Class::Ignored);
        assert_eq!(class_of(&spans, "anything.example"), Class::Key);
        assert_eq!(class_of(&spans, "true"), Class::Constant);
        assert_eq!(class_of(&spans, "7890"), Class::Number);
    }

    /// A rule provider says where its content comes from (`http`, `file`, or
    /// `inline` with `payload`); an unsupported type is refused.
    #[test]
    fn a_rule_provider_is_read_with_its_type_path_payload_and_interval() {
        let spans = classes(
            "rule-providers:\n  ads:\n    type: HTTP\n    behavior: domain\n    url: x\n    path: ./ads.yaml\n    interval: 86400\n    format: yaml\n  mine: {type: inline, behavior: domain, payload: [a.example]}\n  bad: {type: mrs, behavior: domain}\n",
        );
        for key in ["type", "behavior", "url", "path", "interval", "payload"] {
            assert_eq!(class_of(&spans, key), Class::Key, "{key}");
        }
        assert_eq!(class_of(&spans, "format"), Class::Ignored);
        assert!(
            !spans
                .iter()
                .any(|(span, _)| matches!(*span, "HTTP" | "inline")),
            "supported types are read like any plain value"
        );
        assert_eq!(class_of(&spans, "mrs"), Class::Refused);
        assert_eq!(class_of(&spans, "86400"), Class::Number);
    }

    #[test]
    fn a_node_is_read_by_its_type() {
        let spans = classes(
            "proxies:\n  - name: a\n    type: ss\n    cipher: rc4\n    sni: x\n    plugin: obfs\n  - {name: b, type: vmess, alterId: 0}\n  - name: c\n    type: trojan\n    sni: x\n    network: h2\n  - name: d\n    type: vless\n    uuid: x\n    network: ws\n",
        );
        assert_eq!(class_of(&spans, "cipher"), Class::Key);
        assert_eq!(class_of(&spans, "rc4"), Class::Refused);
        assert_eq!(class_of(&spans, "plugin"), Class::Refused);
        assert_eq!(class_of(&spans, "vmess"), Class::Refused);
        assert_eq!(class_of(&spans, "alterId"), Class::Ignored);
        assert_eq!(class_of(&spans, "h2"), Class::Refused);
        assert_eq!(class_of(&spans, "uuid"), Class::Key);
        assert!(!spans.iter().any(|(text, _)| *text == "ws"));
        let sni: Vec<Class> = spans
            .iter()
            .filter(|(text, _)| *text == "sni")
            .map(|(_, class)| *class)
            .collect();
        assert_eq!(sni, [Class::Ignored, Class::Key], "ss has no TLS");
    }

    #[test]
    fn rules_show_their_type() {
        let spans = classes(
            "rules:\n  - DOMAIN-SUFFIX,a.example,PROXY\n  - IP-ASN,1,PROXY\n  - 'MATCH,PROXY'\n",
        );
        assert_eq!(class_of(&spans, "DOMAIN-SUFFIX"), Class::RuleKind);
        assert_eq!(class_of(&spans, "IP-ASN"), Class::Refused);
        assert_eq!(class_of(&spans, "MATCH"), Class::RuleKind);
        assert_eq!(class_of(&spans, ",PROXY'"), Class::String);
    }

    #[test]
    fn spans_are_in_order_and_counted_in_the_unit() {
        let text = "名: \"😀\" # 注\nb: 1\n";
        let highlight = highlight(text, Unit::Utf16);
        assert!(highlight
            .spans
            .windows(2)
            .all(|pair| pair[0].end <= pair[1].start));
        assert_eq!(highlight.line_starts, [0, 12, 17]);
        assert_eq!(
            highlight.spans[2],
            Span {
                start: 3,
                end: 7,
                class: Class::String
            }
        );
        assert_eq!(highlight.line_of(12), 1);
        assert_eq!(highlight.line_of(11), 0);
        assert_eq!(highlight.spans_in(3..4).len(), 1);
        assert_eq!(highlight.spans_in(12..13)[0].class, Class::Ignored);
    }

    #[test]
    fn an_edit_colors_only_what_it_changed() {
        let old = highlight("a: 1\nb: 2\nc: 3\n", Unit::Chars);
        let new = highlight("a: 1\nbb: x # y\nc: 3\n", Unit::Chars);
        assert_eq!(
            old.changed(&new, 5..14),
            4..15,
            "from the last span that stayed to the first that only moved"
        );
        assert_eq!(
            new.spans_in(4..15).len(),
            3,
            "the key, its colon and the comment"
        );
        // A character replaced inside a token is colored again with it.
        let other = highlight("a: 1\nb: 2\nd: 3\n", Unit::Chars);
        assert_eq!(old.changed(&other, 10..11), 10..11);
        let quoted = highlight("a: 1\nb: 2\nc: \"x y\"\n", Unit::Chars);
        let longer = highlight("a: 1\nb: 2\nc: \"x z\"\n", Unit::Chars);
        assert_eq!(quoted.changed(&longer, 15..16), 13..18);
        assert_eq!(new.changed(&new, 3..3), 3..3);
        assert_eq!(
            Highlight::default().changed(&new, 0..new.length),
            0..new.length
        );
    }

    #[test]
    fn blank_lines_keep_the_guides_around_them() {
        let text = "a:\n  b:\n    c: 1\n\n    d: 2\n\ne: 3\n";
        assert_eq!(
            highlight(text, Unit::Chars).guides,
            [0, 1, 2, 2, 2, 0, 0, 0]
        );
    }

    #[test]
    fn the_profile_s_names_are_found() {
        let text = "proxies:\n  - name: a\n    type: ss\n  - {name: \"b c\", type: ss}\nproxy-groups:\n  - name: g\n    proxies: [a]\nrule-providers:\n  ads:\n    url: x\n  cn: {url: y}\nrules: []\n";
        let model = Model::new(text);
        assert_eq!(model.names("proxies"), ["a", "b c"]);
        assert_eq!(model.names("proxy-groups"), ["g"]);
        assert_eq!(model.names("rule-providers"), ["ads", "cn"]);
        assert!(model.names("missing").is_empty());
    }
}
