//! What the editor says about the place under the pointer, and what it
//! offers to write at the caret.

use std::ops::Range;

use super::model::{Known, Model, ModelRef};
use super::scan::{unquoted, EntryKind, LineKind, Token, TokenKind};
use super::schema::{self, Field, Shape, Values};
use super::{Edit, ParsedCode, Unit};
use crate::text::Text;

/// What a stretch of the text means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hover {
    pub start: usize,
    pub end: usize,
    pub text: String,
}

/// Hover lookup result covering a contiguous unit range: `Some(text)` on an
/// annotated field/value/rule kind, or `None` across the surrounding comment,
/// whitespace or unannotated token so callers cache negative spans without
/// rescanning on pointer movement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoverSpan {
    pub range: Range<usize>,
    pub text: Option<String>,
}

fn token_hover(
    model: &ModelRef<'_>,
    token: &Token,
    at: usize,
    text: Text,
) -> Option<(Range<usize>, String)> {
    let slots = model.slots();
    match token.kind {
        TokenKind::Key(entry) => {
            let said = match slots[entry].known {
                Known::Field(field) if field.refused => text.option_refused(field.doc.text(text.0)),
                Known::Field(field) => field.doc.text(text.0).to_string(),
                Known::Ignored => text.field_not_read().to_string(),
                Known::Open => return None,
            };
            Some((token.range.clone(), said))
        }
        TokenKind::Quoted | TokenKind::Plain | TokenKind::Number | TokenKind::Constant => {
            let owner = model.value_owner(token)?;
            match slots[owner].shape {
                Some(Shape::Rule) => {
                    let kind = model.rule_kind(&token.range)?;
                    if !(kind.start..=kind.end).contains(&at) {
                        return None;
                    }
                    let said = match schema::rule_kind(model.str(&kind)) {
                        Some((_, doc)) => doc.text(text.0).to_string(),
                        None => text.rule_kind_not_supported().to_string(),
                    };
                    Some((kind, said))
                }
                Some(Shape::Scalar(Values::OneOf(values)))
                    if !model.accepts(owner, unquoted(model.str(&token.range))) =>
                {
                    Some((token.range.clone(), text.value_not_supported(values)))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

pub(super) fn hover_parsed(parsed: &ParsedCode, place: usize, text: Text) -> HoverSpan {
    let length = parsed.highlight().length;
    if place >= length {
        return HoverSpan {
            range: place..place + 1,
            text: None,
        };
    }
    let at = parsed.to_byte(place);
    let model = parsed.model_ref();
    if let Some((range, said)) = model
        .token_at(at)
        .and_then(|token| token_hover(&model, token, at, text))
    {
        let start = parsed.from_byte(range.start).min(place);
        let end = parsed.from_byte(range.end).max(place + 1);
        return HoverSpan {
            range: start..end,
            text: Some(said),
        };
    }

    let tokens = model.tokens();
    let index = tokens.partition_point(|token| token.range.end <= at);
    let (byte_start, byte_end, skip_start_boundary) = match tokens.get(index) {
        Some(token) if token.range.start <= at => {
            if let Some(owner) = model.value_owner(token) {
                if matches!(model.slots()[owner].shape, Some(Shape::Rule)) {
                    if let Some(kind) = model.rule_kind(&token.range) {
                        if at < kind.start {
                            (token.range.start, kind.start, false)
                        } else {
                            // `at > kind.end`: `kind.end` itself belongs to the rule kind hover.
                            (kind.end, token.range.end, true)
                        }
                    } else {
                        (token.range.start, token.range.end, false)
                    }
                } else {
                    (token.range.start, token.range.end, false)
                }
            } else {
                (token.range.start, token.range.end, false)
            }
        }
        next => {
            let prev = index.checked_sub(1).map(|prev_idx| &tokens[prev_idx]);
            let prev_end = prev.map_or(0, |token| token.range.end);
            let prev_had_hover = prev
                .and_then(|token| token_hover(&model, token, token.range.end, text))
                .is_some();
            let next_start = next.map_or(parsed.text().len(), |token| token.range.start);
            (prev_end, next_start, prev_had_hover)
        }
    };
    let mut start = parsed.from_byte(byte_start);
    if skip_start_boundary {
        start = start.saturating_add(1);
    }
    let start = start.min(place);
    let end = parsed.from_byte(byte_end).max(place + 1);
    HoverSpan {
        range: start..end,
        text: None,
    }
}

/// What the field, value or rule type at `place` means, or why it is marked.
pub fn hover(source: &str, place: usize, unit: Unit, text: Text) -> Option<Hover> {
    let at = unit.to_byte(source, place);
    let parsed_model = Model::new(source);
    let model = parsed_model.as_ref();
    let token = model.token_at(at)?;
    let (range, said) = token_hover(&model, token, at, text)?;
    Some(Hover {
        start: unit.from_byte(source, range.start),
        end: unit.from_byte(source, range.end),
        text: said,
    })
}

/// One thing that may be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Completion {
    /// What the list shows.
    pub label: String,
    /// What is written in place of the stretch being completed.
    pub insert: String,
}

/// What may be written in place of `start..end`, best match first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Completions {
    pub start: usize,
    pub end: usize,
    pub items: Vec<Completion>,
}

/// The most completions offered at once.
const LIMIT: usize = 40;

pub(super) fn complete_with(
    source: &str,
    model: &ModelRef<'_>,
    caret_byte: usize,
    asked: bool,
    from_byte: impl Fn(usize) -> usize,
) -> Option<Completions> {
    let (range, items) = candidates(model, caret_byte, asked)?;
    let typed = unquoted_prefix(&source[range.start..caret_byte]).to_lowercase();
    // What is written out comes first, then what starts with it, then what
    // has a word starting with it.
    let mut written = Vec::new();
    let mut starts = Vec::new();
    let mut contains = Vec::new();
    for item in items {
        let label = item.label.to_lowercase();
        if label == typed {
            written.push(item);
        } else if label.starts_with(&typed) {
            starts.push(item);
        } else if starts_a_word(&label, &typed) {
            contains.push(item);
        }
    }
    written.extend(starts);
    written.extend(contains);
    written.truncate(LIMIT);
    // Nothing to offer once the only match is written out.
    if written.is_empty() || (written.len() == 1 && written[0].insert == source[range.clone()]) {
        return None;
    }
    Some(Completions {
        start: from_byte(range.start),
        end: from_byte(range.end),
        items: written,
    })
}

/// What may be written at the caret: a field of the mapping it is in, a
/// value its field takes, a rule's type, or a name the profile defines.
/// Typing asks with `asked` false, and gets nothing where a list would only
/// be in the way; the completion command asks with it true.
pub fn complete(source: &str, caret: usize, unit: Unit, asked: bool) -> Option<Completions> {
    let caret = unit.to_byte(source, caret);
    let parsed_model = Model::new(source);
    let model = parsed_model.as_ref();
    complete_with(source, &model, caret, asked, |byte| {
        unit.from_byte(source, byte)
    })
}

/// The completion list a text view shows while the user writes, and the
/// item chosen in it. The view keeps it from one key to the next: the arrow
/// keys move through it, Return and Tab write the chosen item, and every
/// change of the text or the caret asks [`complete`] again and updates it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suggest {
    found: Completions,
    chosen: usize,
    /// The user asked for the list, so it also shows where typing alone
    /// would not open it.
    asked: bool,
}

impl Suggest {
    pub fn new(found: Completions, asked: bool) -> Self {
        Self {
            found,
            chosen: 0,
            asked,
        }
    }

    /// What is offered now. The same items keep the chosen one; other items
    /// start at their best match.
    pub fn update(&mut self, found: Completions) {
        if found.items != self.found.items {
            self.chosen = 0;
        }
        self.found = found;
    }

    pub fn asked(&self) -> bool {
        self.asked
    }

    pub fn items(&self) -> &[Completion] {
        &self.found.items
    }

    pub fn chosen(&self) -> usize {
        self.chosen
    }

    /// Where the stretch being completed starts, which the list shows under.
    pub fn start(&self) -> usize {
        self.found.start
    }

    /// Moves the choice `by` items, around the ends.
    pub fn step(&mut self, by: isize) {
        let count = self.found.items.len() as isize;
        self.chosen = (self.chosen as isize + by).rem_euclid(count) as usize;
    }

    /// Chooses the item under a click.
    pub fn choose(&mut self, index: usize) {
        self.chosen = index.min(self.found.items.len() - 1);
    }

    /// The edit that writes the chosen item, or none when the text already
    /// says it: the key that asked then does its usual work.
    pub fn accept(&self, source: &str, unit: Unit) -> Option<Accept> {
        let range = self.found.start..self.found.end;
        self.accept_bytes(source, unit, unit.to_bytes(source, &range))
    }

    /// Accepts against a pre-parsed document using `O(log N)` byte offsets.
    pub fn accept_parsed(&self, parsed: &ParsedCode) -> Option<Accept> {
        let range = self.found.start..self.found.end;
        self.accept_bytes(parsed.text(), parsed.unit(), parsed.to_bytes(&range))
    }

    fn accept_bytes(&self, source: &str, unit: Unit, bytes: Range<usize>) -> Option<Accept> {
        let item = &self.found.items[self.chosen];
        let range = self.found.start..self.found.end;
        if source[bytes] == item.insert {
            return None;
        }
        let caret = range.start + unit.length(&item.insert);
        Some(Accept {
            edit: Edit {
                start: range.start,
                end: range.end,
                text: item.insert.clone(),
                select: caret..caret,
            },
            more: item.insert.ends_with([' ', ',']),
        })
    }

    /// Formats the active completion choice and labels for diagnostics and
    /// test-control dumps.
    pub fn describe(&self) -> String {
        let labels: Vec<&str> = self
            .items()
            .iter()
            .map(|item| item.label.as_str())
            .collect();
        format!("chosen {} {labels:?}", self.chosen)
    }
}

/// A chosen item being written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accept {
    pub edit: Edit,
    /// The item opens what follows it (a field's value, a rule's next
    /// part), so the view asks again as after typing; after any other item
    /// the list stays closed.
    pub more: bool,
}

/// Whether `typed` starts one of the words `label` is made of.
fn starts_a_word(label: &str, typed: &str) -> bool {
    label.match_indices(typed).any(|(at, _)| {
        label[..at]
            .chars()
            .next_back()
            .is_none_or(|before| !before.is_alphanumeric())
    })
}

fn unquoted_prefix(text: &str) -> &str {
    text.trim_start_matches(['"', '\''])
}

fn plain(label: &str) -> Completion {
    Completion {
        label: label.to_string(),
        insert: label.to_string(),
    }
}

/// The stretch being completed and everything that may stand there.
fn candidates(
    model: &ModelRef<'_>,
    caret: usize,
    asked: bool,
) -> Option<(Range<usize>, Vec<Completion>)> {
    let source = model.text;
    let lines = model.lines();
    let entries = model.entries();
    let slots = model.slots();
    let number = model.line_of(caret);
    let line = &lines[number];
    // Past the line's end is between a `\r` and its `\n`.
    if caret > line.range.end || matches!(line.kind, LineKind::Comment | LineKind::Inside { .. }) {
        return None;
    }
    if model
        .token_at(caret)
        .is_some_and(|token| token.kind == TokenKind::Comment && token.range.start < caret)
    {
        return None;
    }
    let after = &source[caret..line.range.end];
    // The word under the caret is replaced to its end.
    let word_end = caret
        + after
            .find(|character: char| {
                !(character.is_alphanumeric() || matches!(character, '-' | '_' | '.'))
            })
            .unwrap_or(after.len());

    // After a key's colon: the key's value.
    let key = model.entries_on(number).rfind(|&index| {
        let entry = &entries[index];
        entry.kind == EntryKind::Key && entry.key.end < caret
    });
    if let Some(entry) = key {
        let key = &entries[entry];
        let colon = key.key.end + source[key.key.end..caret].find(':')?;
        let written = &source[colon + 1..caret];
        if written.contains([',', '{', '}', '[', ']', '#']) {
            return None;
        }
        let start = caret - written.trim_start().len();
        if start == caret && written.is_empty() {
            // Right after the colon, before the space.
            return None;
        }
        let shape = slots[entry].shape?;
        let items = match shape {
            Shape::Scalar(values) => value_candidates(model, values)?,
            _ => return None,
        };
        let enumerated = matches!(
            shape,
            Shape::Scalar(Values::OneOf(_)) | Shape::Scalar(Values::Bool)
        );
        if start == caret && !asked && !enumerated {
            return None;
        }
        return scalar_candidates(
            source,
            start,
            caret,
            key.value
                .as_ref()
                .map_or(word_end.max(caret), |range| range.end),
            items,
        );
    }

    // Before any colon: a key of the mapping the caret is in, or a list
    // item's scalar.
    let before = &source[line.range.start..caret];
    let mut content = before.trim_start_matches([' ', '\t']);
    let mut dashed = false;
    while let Some(rest) = content.strip_prefix("- ") {
        content = rest.trim_start_matches(' ');
        dashed = true;
    }
    if content == "-" {
        return None;
    }
    let start = caret - content.len();
    let column = start - line.range.start;
    let parent = model.parent_at(number, column);
    let shape = model.shape(parent)?;
    let fields = |fields: &'static [Field], more: &'static [Field]| {
        if content.contains([' ', ':']) || (content.is_empty() && !asked) {
            return None;
        }
        let colon_follows = source[word_end..line.range.end].starts_with(':');
        let written: Vec<&str> = entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| {
                entry.kind == EntryKind::Key
                    && entry.parent == parent
                    && !(entry.line == number && entry.key.start == start)
            })
            .map(|(index, _)| model.name(index))
            .collect();
        let items: Vec<Completion> = fields
            .iter()
            .chain(more)
            .filter(|field| !field.refused)
            .filter(|field| !field.names.iter().any(|name| written.contains(name)))
            .map(|field| Completion {
                label: field.name().to_string(),
                insert: match (colon_follows, field.shape) {
                    (true, _) => field.name().to_string(),
                    (false, Shape::Scalar(_)) => format!("{}: ", field.name()),
                    (false, _) => format!("{}:", field.name()),
                },
            })
            .collect();
        Some((start..word_end, items))
    };
    let in_item = dashed
        || parent.is_some_and(|parent| {
            let entry = &entries[parent];
            entry.kind == EntryKind::Item && entry.line == number
        });
    match shape {
        Shape::Map(map) => fields(map, &[]),
        Shape::Proxy => fields(
            schema::PROXY_COMMON,
            model
                .kind(parent)
                .and_then(schema::proxy_type)
                .map_or(&[], |proxy| proxy.fields),
        ),
        Shape::Scalar(values) if in_item => {
            let end = entries
                .iter()
                .rev()
                .find(|entry| entry.line == number && entry.kind == EntryKind::Item)
                .and_then(|entry| entry.value.as_ref())
                .map_or(word_end.max(caret), |range| range.end);
            scalar_candidates(source, start, caret, end, value_candidates(model, values)?)
        }
        Shape::Rule if in_item => rule_candidates(model, start, caret, line.range.end),
        _ => None,
    }
}

/// A scalar can contain spaces. Keep its quotes and comment, and replace
/// the whole name so accepting in its middle cannot duplicate its tail.
fn scalar_candidates(
    source: &str,
    start: usize,
    caret: usize,
    end: usize,
    mut items: Vec<Completion>,
) -> Option<(Range<usize>, Vec<Completion>)> {
    // A quote the caret is still in front of belongs to what is replaced:
    // nothing of the value is typed yet.
    let quote = source[start..caret]
        .chars()
        .next()
        .filter(|ch| matches!(ch, '\'' | '"'));
    let mut end = end.max(caret);
    if quote.is_none() {
        for item in &mut items {
            item.insert = scalar(&item.insert);
        }
    }
    let start = if let Some(quote) = quote {
        let start = start + 1;
        if end > start && source[..end].ends_with(quote) {
            end -= 1;
        } else {
            for item in &mut items {
                item.insert.push(quote);
            }
        }
        start
    } else {
        start
    };
    (caret <= end).then_some((start..end, items))
}

/// `name` as a block scalar that reads back as the same string: plain where
/// YAML reads it so, else in single quotes.
fn scalar(name: &str) -> String {
    let indicator = name.starts_with([
        '[', ']', '{', '}', ',', '#', '&', '*', '!', '|', '>', '\'', '"', '%', '@', '`',
    ]) || (name.starts_with(['-', '?', ':'])
        && (name.len() == 1 || name[1..].starts_with(' ')));
    let plain = !name.is_empty()
        && name.trim() == name
        && !indicator
        && !name.contains(": ")
        && !name.contains(" #")
        && !name.ends_with(':');
    if plain {
        name.to_string()
    } else {
        format!("'{}'", name.replace('\'', "''"))
    }
}

fn value_candidates(model: &ModelRef<'_>, values: Values) -> Option<Vec<Completion>> {
    Some(match values {
        Values::Bool => vec![plain("true"), plain("false")],
        Values::OneOf(values) => values.iter().map(|value| plain(value)).collect(),
        Values::Policy => policies(model),
        Values::Node => model.names("proxies").into_iter().map(plain).collect(),
        Values::Free | Values::Number => return None,
    })
}

/// The nodes, the groups and the built-in outbounds.
fn policies(model: &ModelRef<'_>) -> Vec<Completion> {
    model
        .names("proxy-groups")
        .into_iter()
        .chain(schema::BUILT_IN_POLICIES.iter().copied())
        .chain(model.names("proxies"))
        .map(plain)
        .collect()
}

/// A rule line from `start`, completed at the caret: its type first, then
/// what its type takes, then its outbound.
fn rule_candidates(
    model: &ModelRef<'_>,
    start: usize,
    caret: usize,
    line_end: usize,
) -> Option<(Range<usize>, Vec<Completion>)> {
    let source = model.text;
    let quote = source[start..caret].len() - unquoted_prefix(&source[start..caret]).len();
    let start = start + quote;
    let written = &source[start..caret];
    let part_start = start + written.rfind(',').map_or(0, |comma| comma + 1);
    let part = source[part_start..caret].trim_start();
    let part_start = caret - part.len();
    let after = &source[caret..line_end];
    let part_end = caret + after.find([',', '"', '\'', ' ']).unwrap_or(after.len());
    let range = part_start..part_end;
    let commas = written.matches(',').count();
    if commas == 0 {
        let comma_follows = source[part_end..line_end].starts_with(',');
        let items = schema::RULE_KINDS
            .iter()
            .map(|(kind, _)| Completion {
                label: (*kind).to_string(),
                insert: if comma_follows {
                    (*kind).to_string()
                } else {
                    format!("{kind},")
                },
            })
            .collect();
        return Some((range, items));
    }
    let kind = written[..written.find(',')?].trim().to_ascii_uppercase();
    let logic = matches!(kind.as_str(), "AND" | "OR" | "NOT" | "DOMAIN-REGEX");
    let items = match (kind.as_str(), commas) {
        ("MATCH", 1) => policies(model),
        ("RULE-SET", 1) => model
            .names("rule-providers")
            .into_iter()
            .map(plain)
            .collect(),
        // Their payload has commas of its own; the outbound follows the
        // closing parenthesis.
        _ if logic => {
            let payload = &written[..written.rfind(',')?];
            let open = payload.matches('(').count();
            if kind != "DOMAIN-REGEX" && (open == 0 || open != payload.matches(')').count()) {
                return None;
            }
            policies(model)
        }
        (_, 1) => return None,
        (_, 2) => policies(model),
        _ => vec![plain("no-resolve"), plain("src")],
    };
    Some((range, items))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::Lang;

    const TEXT: Text = Text(Lang::En);

    /// Completes at the `|` in `marked`.
    fn at(marked: &str, asked: bool) -> Option<(String, Vec<String>, Vec<String>)> {
        let caret = marked.find('|').expect("a caret");
        let source = marked.replacen('|', "", 1);
        let caret = Unit::Utf16.from_byte(&source, caret);
        let found = complete(&source, caret, Unit::Utf16, asked)?;
        let found = Completions {
            start: Unit::Utf16.to_byte(&source, found.start),
            end: Unit::Utf16.to_byte(&source, found.end),
            ..found
        };
        Some((
            source[found.start..found.end].to_string(),
            found.items.iter().map(|item| item.label.clone()).collect(),
            found.items.iter().map(|item| item.insert.clone()).collect(),
        ))
    }

    fn labels(marked: &str) -> Vec<String> {
        at(marked, false).map(|found| found.1).unwrap_or_default()
    }

    const PROFILE: &str = "\
proxies:
  - name: hk
    type: ss
  - {name: us 1, type: trojan}
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - hk
rule-providers:
  ads: {url: x, behavior: domain}
";

    #[test]
    fn keys_of_the_mapping_at_the_caret_are_offered() {
        let (replaced, found, inserts) = at("mode: rule\nmi|\n", false).expect("keys");
        assert_eq!(replaced, "mi");
        assert_eq!(found, ["mixed-port"]);
        assert_eq!(inserts, ["mixed-port: "]);
        let (_, found, inserts) = at("p|\n", false).expect("keys");
        assert_eq!(found[..2], ["proxies", "proxy-groups"]);
        assert_eq!(
            inserts[0], "proxies:",
            "a list's items go on the lines below"
        );
        assert_eq!(labels("dns:\n  enable: true\n  en|\n"), ["enhanced-mode"]);
        assert!(labels("dns:\n  nameserver:\n    - 1.1.1.1\n  name|")
            .iter()
            .all(|label| label != "nameserver"));
        assert!(
            labels("mode: rule\n|\n").is_empty(),
            "an empty line offers nothing by itself"
        );
        assert_eq!(at("dns:\n  |\n", true).expect("asked").1.len(), 11);
        assert!(labels("unknown:\n  a|\n").is_empty());
        // A key that is already there keeps its colon.
        let (replaced, _, inserts) = at("mi|xed: 1\n", false).expect("keys");
        assert_eq!(
            (replaced.as_str(), inserts[0].as_str()),
            ("mixed", "mixed-port")
        );
    }

    #[test]
    fn a_node_offers_the_fields_of_its_type() {
        let ss = labels("proxies:\n  - name: a\n    type: ss\n    c|\n");
        assert_eq!(ss, ["cipher"]);
        let trojan = labels("proxies:\n  - type: trojan\n    s|\n");
        assert_eq!(trojan, ["server", "sni", "skip-cert-verify"]);
        assert_eq!(
            labels("proxies:\n  - type: trojan\n    ver|\n"),
            ["skip-cert-verify"],
            "a word inside the name is enough"
        );
        assert_eq!(labels("proxies:\n  - n|\n"), ["name"]);
        assert!(
            labels("proxies:\n  - type: ss\n    pl|").is_empty(),
            "nothing refused is offered"
        );
    }

    #[test]
    fn values_a_field_takes_are_offered() {
        assert_eq!(labels("mode: |\n"), ["rule", "global", "direct"]);
        assert_eq!(labels("mode: g|\n"), ["global"]);
        assert!(labels("mode: global|\n").is_empty(), "it is written out");
        assert!(labels("mode:|\n").is_empty());
        assert_eq!(labels("allow-lan: t|"), ["true"]);
        assert_eq!(
            labels("proxies:\n  - name: a\n    type: h|\n"),
            ["hysteria2", "http"]
        );
        assert_eq!(labels("dns:\n  enhanced-mode: f|"), ["fake-ip"]);
        assert!(labels("mixed-port: 7|").is_empty());
    }

    #[test]
    fn names_the_profile_defines_are_offered() {
        let group = format!("{PROFILE}proxy-groups:\n  - name: other\n    proxies:\n      - |\n");
        assert_eq!(labels(&group), ["PROXY", "DIRECT", "REJECT", "hk", "us 1"]);
        let dialer = format!("proxies:\n  - name: x\n    dialer-proxy: |\n{PROFILE}");
        assert!(labels(&dialer).is_empty(), "names wait to be asked for");
        assert_eq!(
            at(&dialer, true).expect("asked").1,
            ["x"],
            "the section read is the first one"
        );
    }

    #[test]
    fn a_written_key_still_offers_its_colon_and_named_values_keep_their_quotes() {
        let (_, _, inserts) = at("mode|", false).expect("the colon is missing");
        assert_eq!(inserts, ["mode: "]);
        let head = "proxies:\n  - name: hk 1\n  - name: hk 2\n";
        for quoted in ["hk| 2", "'hk| 2'", "\"hk| 2\""] {
            let (replaced, _, inserts) = at(
                &format!("{head}proxies:\n  - dialer-proxy: {quoted} # keep\n"),
                false,
            )
            .expect("names");
            assert_eq!(replaced, "hk 2");
            assert_eq!(inserts, ["hk 1", "hk 2"]);
            let (replaced, _, inserts) = at(
                &format!(
                    "{head}proxy-groups:\n  - name: g\n    proxies:\n      - {quoted} # keep\n"
                ),
                false,
            )
            .expect("member names");
            assert_eq!(replaced, "hk 2");
            assert_eq!(inserts, ["hk 1", "hk 2"]);
        }
        // In front of the opening quote nothing is typed yet: the quoted
        // value is replaced whole, quotes included.
        let (replaced, found, _) = at("mode: |\"rule\" # keep\n", false).expect("values");
        assert_eq!(replaced, "\"rule\"");
        assert_eq!(found, ["rule", "global", "direct"]);
        let (replaced, _, inserts) = at(
            &format!("{head}proxy-groups:\n  - name: g\n    proxies:\n      - |'hk 2'\n"),
            false,
        )
        .expect("member names");
        assert_eq!(replaced, "'hk 2'");
        assert_eq!(inserts, ["g", "DIRECT", "REJECT", "hk 1", "hk 2"]);
    }

    #[test]
    fn a_name_yaml_would_read_otherwise_is_written_in_quotes() {
        let names = [
            "[HK] 01",
            "a: b",
            "- x",
            "-",
            "#1",
            "*all",
            "&a",
            "!x",
            "|",
            "> y",
            "@home",
            "`q`",
            "it's",
            "'q'",
            "\"d\"",
            "x #1",
            "ends:",
            " pad ",
            "{a}",
            "%p",
            "? x",
            "",
            "香港 🇭🇰",
            "a,b",
            "-x",
            "a:b",
            "x#1",
            "true",
            "hk 01",
        ];
        for name in names {
            let written = scalar(name);
            assert!(
                egrio_desktop::profile_source::same_yaml(
                    &format!("a:\n  - {written}\nb: {written}\n"),
                    &format!("a: [{name:?}]\nb: {name:?}\n"),
                ) || name == "true",
                "{name:?} written as {written}"
            );
        }
        assert_eq!(scalar("hk 01"), "hk 01", "a plain name stays plain");
        assert_eq!(scalar("true"), "true", "so do the values a field takes");
        // In the list, and in quotes the user opened, the name is as it is.
        let head =
            "proxies:\n  - name: '[HK] 01'\nproxy-groups:\n  - name: g\n    proxies:\n      - ";
        let (_, found, inserts) = at(&format!("{head}[|\n"), true).expect("names");
        assert_eq!(found, ["[HK] 01"]);
        assert_eq!(inserts, ["'[HK] 01'"]);
        let (replaced, _, inserts) = at(&format!("{head}'[|\n"), false).expect("names");
        assert_eq!((replaced.as_str(), inserts[0].as_str()), ("[", "[HK] 01'"));
    }

    #[test]
    fn a_rule_is_completed_part_by_part() {
        let rules = |line: &str| labels(&format!("{PROFILE}rules:\n  - {line}\n"));
        assert_eq!(rules("DOMAIN-S|"), ["DOMAIN-SUFFIX"]);
        let (replaced, _, inserts) =
            at(&format!("{PROFILE}rules:\n  - ma|\n"), false).expect("types");
        assert_eq!((replaced.as_str(), inserts[0].as_str()), ("ma", "MATCH,"));
        assert_eq!(
            rules("MATCH,|"),
            ["PROXY", "DIRECT", "REJECT", "hk", "us 1"]
        );
        assert_eq!(rules("RULE-SET,|"), ["ads"]);
        assert!(rules("DOMAIN,goo|").is_empty());
        assert_eq!(rules("DOMAIN,google.com,P|"), ["PROXY"]);
        assert_eq!(rules("GEOIP,CN,DIRECT,n|"), ["no-resolve"]);
        assert!(rules("AND,((DOMAIN,a),(NETWORK,u|").is_empty());
        assert_eq!(rules("AND,((DOMAIN,a),(NETWORK,udp)),D|"), ["DIRECT"]);
    }

    #[test]
    fn the_list_writes_the_chosen_item() {
        let head = "proxies:\n  - name: hk 2\n  - name: hk\nproxy-groups:\n  - name: g\n    proxies:\n      - ";
        let source = format!("{head}h\n");
        let caret = head.len() + 1;
        let found = complete(&source, caret, Unit::Utf16, false).expect("nodes");
        let mut list = Suggest::new(found.clone(), false);
        assert_eq!(list.items()[0].label, "hk 2");
        list.step(-1);
        assert_eq!(list.chosen(), list.items().len() - 1, "around the end");
        list.step(1);
        let accept = list.accept(&source, Unit::Utf16).expect("an edit");
        let edit = &accept.edit;
        assert_eq!(
            (edit.start, edit.end, edit.text.as_str()),
            (caret - 1, caret, "hk 2")
        );
        assert_eq!(edit.select, caret + 3..caret + 3);
        assert!(!accept.more, "a name ends what is written");
        // The same items keep the choice, others start over.
        list.step(1);
        list.update(found);
        assert_eq!(list.chosen(), 1);
        // What is written out is first, and writing it changes nothing.
        let written = format!("{head}hk\n");
        let found = complete(&written, caret + 1, Unit::Utf16, false).expect("both");
        list.update(found);
        assert_eq!((list.chosen(), list.items()[0].label.as_str()), (0, "hk"));
        assert_eq!(list.accept(&written, Unit::Utf16), None, "already written");
        // A field's name leads on to its value.
        let found = complete("mo\n", 2, Unit::Utf16, false).expect("fields");
        let accept = Suggest::new(found, false)
            .accept("mo\n", Unit::Utf16)
            .expect("an edit");
        assert_eq!((accept.edit.text.as_str(), accept.more), ("mode: ", true));
    }

    #[test]
    fn comments_and_block_scalars_offer_nothing() {
        assert!(labels("# mi|\n").is_empty());
        assert!(labels("mode: rule # g|\n").is_empty());
        assert!(labels("a: >\n  mi|\n").is_empty());
    }

    #[test]
    fn hovering_says_what_a_field_means() {
        let source = "mixed-port: 7890\nlog-level: info\nmode: fast\nproxies:\n  - {name: a, type: ss, plugin: x}\nrules:\n  - DOMAIN,a,b\n  - FOO,a,b\n";
        let over = |needle: &str| {
            let place = source.find(needle).expect("the text") + 1;
            hover(source, place, Unit::Utf16, TEXT)
                .map(|hover| (source[hover.start..hover.end].to_string(), hover.text))
        };
        let (range, said) = over("mixed-port").expect("a field");
        assert_eq!(range, "mixed-port");
        assert!(said.contains("HTTP"), "{said}");
        assert_eq!(over("log-level").expect("marked").1, TEXT.field_not_read());
        assert!(over("fast")
            .expect("a value")
            .1
            .contains("rule, global, direct"));
        assert!(over("plugin").expect("refused").1.contains("plugin"));
        assert_eq!(over("DOMAIN,a").expect("a rule").0, "DOMAIN");
        assert_eq!(
            over("FOO").expect("a rule").1,
            TEXT.rule_kind_not_supported()
        );
        assert_eq!(over("7890"), None);
        assert_eq!(over("info"), None);
    }
}
