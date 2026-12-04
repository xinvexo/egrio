//! The keys of a mapping, changed one at a time: an entry of `proxies` or
//! `proxy-groups` ([`super::entries`]) or a section such as `dns`
//! ([`super::section`]), written on one line as a flow mapping
//! (`{name: a, type: ss}`) or as a block. Everything else the mapping says
//! stays in the words and order its author chose, and a list or a mapping of
//! lists written as a block keeps the lines of what stays in it.

use std::ops::Range;

use serde_yaml::{Mapping, Value};

use super::{
    content, is_anchor, is_blank, item_line, key_colon, list, scalar, texts, BlockList, KeyLine,
    Place, Slot,
};
use crate::profile_source::nodes::key_to_string;

/// What an edit writes for a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldValue {
    Text(String),
    Number(u64),
    Flag(bool),
    /// A list of texts: a policy group's members, DNS servers.
    Names(Vec<String>),
    /// Lists of texts by name, in order: the DNS servers of each domain
    /// pattern.
    Lists(Vec<(String, Vec<String>)>),
    /// A nested mapping of keys to values, in order: transport or REALITY
    /// option blocks (`ws-opts`, `grpc-opts`, `reality-opts`) and
    /// `rule-providers` entries.
    Map(Vec<(String, FieldValue)>),
}

/// A key and what it becomes; `None` removes the key.
pub type FieldChange = (String, Option<FieldValue>);

impl FieldValue {
    pub(super) fn value(&self) -> Value {
        let sequence =
            |texts: &[String]| Value::Sequence(texts.iter().cloned().map(Value::String).collect());
        match self {
            Self::Text(text) => Value::String(text.clone()),
            Self::Number(number) => Value::Number((*number).into()),
            Self::Flag(flag) => Value::Bool(*flag),
            Self::Names(names) => sequence(names),
            Self::Lists(lists) => Value::Mapping(
                lists
                    .iter()
                    .map(|(name, texts)| (Value::from(name.as_str()), sequence(texts)))
                    .collect(),
            ),
            Self::Map(entries) => Value::Mapping(
                entries
                    .iter()
                    .map(|(key, value)| (Value::from(key.as_str()), value.value()))
                    .collect(),
            ),
        }
    }

    /// The value's YAML text after a key, at `place`: in a block mapping or
    /// a flow one.
    pub(super) fn text(&self, place: Place) -> String {
        match self {
            Self::Text(text) => scalar(text, place),
            Self::Number(number) => number.to_string(),
            Self::Flag(flag) => flag.to_string(),
            Self::Names(names) => flow_list(names),
            Self::Lists(lists) => {
                let entries: Vec<String> = lists
                    .iter()
                    .map(|(name, texts)| {
                        format!("{}: {}", scalar(name, Place::FlowKey), flow_list(texts))
                    })
                    .collect();
                format!("{{{}}}", entries.join(", "))
            }
            Self::Map(entries) => {
                let entries: Vec<String> = entries
                    .iter()
                    .map(|(key, value)| {
                        format!(
                            "{}: {}",
                            scalar(key, Place::FlowKey),
                            value.text(Place::Flow)
                        )
                    })
                    .collect();
                format!("{{{}}}", entries.join(", "))
            }
        }
    }
}

/// Texts as a flow list.
fn flow_list(texts: &[String]) -> String {
    let texts: Vec<String> = texts.iter().map(|text| scalar(text, Place::Flow)).collect();
    format!("[{}]", texts.join(", "))
}

/// The line of a block mapping that gives `name` the list `texts`.
fn list_line(indent: &str, name: &str, texts: &[String], eol: &str) -> String {
    format!(
        "{indent}{}: {}{eol}",
        scalar(name, Place::Key),
        flow_list(texts)
    )
}

/// The texts a value lists; a text alone is a list of one.
fn listed(value: &Value) -> Option<Vec<&str>> {
    match value {
        Value::String(text) => Some(vec![text]),
        Value::Sequence(values) => texts(values),
        _ => None,
    }
}

/// Whether `written` reads as `lists`: the same names in the same order,
/// each with its texts, however each is written.
pub(super) fn reads_as(written: &Value, lists: &[(String, Vec<String>)]) -> bool {
    written.as_mapping().is_some_and(|written| {
        written.len() == lists.len()
            && written
                .iter()
                .zip(lists)
                .all(|((key, value), (name, texts))| {
                    key.as_str() == Some(name)
                        && listed(value).is_some_and(|listed| listed == *texts)
                })
    })
}

/// The lines of a key of a block mapping after `lead`, the spaces or the
/// `- ` before it: a list as a block list under it, lists by name as a
/// block mapping under it, anything else beside it.
pub(super) fn block_field(lead: &str, name: &str, value: &FieldValue, eol: &str) -> Vec<String> {
    let indent = " ".repeat(lead.len() + 2);
    let under = |lines: Vec<String>| {
        let mut all = vec![format!("{lead}{name}:{eol}")];
        all.extend(lines);
        all
    };
    match value {
        FieldValue::Names(names) if !names.is_empty() => under(
            names
                .iter()
                .map(|name| item_line(&indent, name, eol))
                .collect(),
        ),
        FieldValue::Lists(lists) if !lists.is_empty() => under(
            lists
                .iter()
                .map(|(name, texts)| list_line(&indent, name, texts, eol))
                .collect(),
        ),
        FieldValue::Map(entries) if !entries.is_empty() => under(
            entries
                .iter()
                .flat_map(|(key, value)| block_field(&indent, &scalar(key, Place::Key), value, eol))
                .collect(),
        ),
        value => vec![format!("{lead}{name}: {}{eol}", value.text(Place::Value))],
    }
}

/// The flow indicators and colons of `text` outside quoted scalars, each
/// with its depth in brackets: an opening one counts from outside, so it
/// and the one that closes it have the same depth.
fn indicators(text: &str) -> Vec<(usize, u8, usize)> {
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    let mut depth = 0usize;
    let mut quote = None;
    // A quote opens a scalar only where a scalar can start; inside a plain
    // one (`Tom's`) it is a character.
    let mut scalar_may_start = true;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        match quote {
            Some(b'"') if byte == b'\\' => index += 1,
            Some(b'\'') if byte == b'\'' && bytes.get(index + 1) == Some(&b'\'') => index += 1,
            Some(open) if byte == open => quote = None,
            Some(_) => {}
            None => {
                match byte {
                    b'\'' | b'"' if scalar_may_start => quote = Some(byte),
                    b'{' | b'[' => {
                        found.push((index, byte, depth));
                        depth += 1;
                    }
                    b'}' | b']' => {
                        depth = depth.saturating_sub(1);
                        found.push((index, byte, depth));
                    }
                    b',' | b':' => found.push((index, byte, depth)),
                    _ => {}
                }
                scalar_may_start = match byte {
                    b'{' | b'[' | b',' | b':' => true,
                    b' ' | b'\t' => scalar_may_start,
                    _ => false,
                };
            }
        }
        index += 1;
    }
    found
}

/// A key as the document reads it, from its text plain or quoted.
fn key_name(text: &str) -> Option<String> {
    key_to_string(serde_yaml::from_str(text).ok()?)
}

/// A flow mapping on one line with `name` set, added or removed. Only the
/// key's own text changes.
pub(super) fn flow_change(line: &str, name: &str, change: Option<&FieldValue>) -> Option<String> {
    let text = content(line);
    let ending = &line[text.len()..];
    let open = text.find('{')?;
    let marks: Vec<(usize, u8, usize)> = indicators(&text[open..])
        .into_iter()
        .map(|(at, byte, depth)| (open + at, byte, depth))
        .collect();
    let close = marks
        .iter()
        .find(|&&(_, byte, depth)| byte == b'}' && depth == 0)?
        .0;
    let after = text[close + 1..].trim_start();
    if !(after.is_empty() || after.starts_with('#')) {
        return None;
    }
    // The mapping's entries: what stands between its own commas.
    let mut bounds = vec![open];
    bounds.extend(
        marks
            .iter()
            .filter(|&&(at, byte, depth)| byte == b',' && depth == 1 && at < close)
            .map(|&(at, ..)| at),
    );
    bounds.push(close);
    let segments: Vec<Range<usize>> = bounds
        .windows(2)
        .filter_map(|pair| {
            let piece = &text[pair[0] + 1..pair[1]];
            let start = pair[0] + 1 + (piece.len() - piece.trim_start().len());
            let end = pair[0] + 1 + piece.trim_end().len();
            (start < end).then_some(start..end)
        })
        .collect();
    let bytes = text.as_bytes();
    let colon_of = |segment: &Range<usize>| {
        marks.iter().map(|&(at, ..)| at).find(|&at| {
            bytes[at] == b':'
                && segment.contains(&at)
                && (at + 1 == segment.end
                    || matches!(bytes[at + 1], b' ' | b'\t')
                    || matches!(bytes[at - 1], b'\'' | b'"'))
        })
    };
    let named: Vec<usize> = segments
        .iter()
        .enumerate()
        .filter(|(_, segment)| {
            colon_of(segment)
                .and_then(|colon| key_name(text[segment.start..colon].trim_end()))
                .is_some_and(|key| key == name)
        })
        .map(|(index, _)| index)
        .collect();
    let mut edited = text.to_string();
    match (named.as_slice(), change) {
        ([], None) => {}
        ([], Some(value)) => {
            let (at, separator) = match segments.last() {
                Some(last) => (last.end, ", "),
                None => (open + 1, ""),
            };
            let written = format!(
                "{separator}{}: {}",
                scalar(name, Place::FlowKey),
                value.text(Place::Flow)
            );
            edited.insert_str(at, &written);
        }
        ([index], Some(value)) => {
            let segment = &segments[*index];
            let colon = colon_of(segment)?;
            let written = format!(" {}", value.text(Place::Flow));
            edited.replace_range(colon + 1..segment.end, &written);
        }
        ([index], None) => {
            let segment = &segments[*index];
            let range = match (segments.get(index + 1), index.checked_sub(1)) {
                (Some(next), _) => segment.start..next.start,
                (None, Some(previous)) => segments[previous].end..segment.end,
                (None, None) => segment.clone(),
            };
            edited.replace_range(range, "");
        }
        _ => return None,
    }
    Some(format!("{edited}{ending}"))
}

/// Where the lines of a block mapping stand.
#[derive(Debug, Clone, Copy)]
pub(super) enum BlockAt {
    /// They are an item of a list: the first key follows the item's `- `.
    Item,
    /// Under a key that starts at this column.
    Under(usize),
}

/// A key of a block mapping: the comment lines above it, its own line and
/// the lines that continue its value.
struct BlockField {
    key: String,
    leading: usize,
    line: usize,
    end: usize,
}

/// The column a block mapping's keys start in, and its keys. The lines end
/// with the last key's: the comment and blank lines after it are not the
/// mapping's.
fn block_fields(lines: &[String], at: BlockAt) -> Option<(usize, Vec<BlockField>)> {
    let column = match at {
        BlockAt::Item => {
            let first = content(lines.first()?);
            let dash = first.find('-')?;
            let after = &first[dash + 1..];
            let column = dash + 1 + (after.len() - after.trim_start().len());
            if column >= first.len() {
                return None;
            }
            column
        }
        // As deep as its first key; one without a key yet starts two
        // columns in.
        BlockAt::Under(key) => lines
            .iter()
            .map(|line| content(line))
            .find(|text| !is_blank(text))
            .map_or(key + 2, |text| text.len() - text.trim_start().len()),
    };
    let dashed = matches!(at, BlockAt::Item);
    let mut fields: Vec<BlockField> = Vec::new();
    let mut pending = None;
    for (index, line) in lines.iter().enumerate() {
        let text = content(line);
        let (lead, stripped) = if dashed && index == 0 {
            (column, &text[column..])
        } else {
            let stripped = text.trim_start();
            (text.len() - stripped.len(), stripped)
        };
        if stripped.is_empty() || stripped.starts_with('#') {
            pending.get_or_insert(index);
            continue;
        }
        // A list under a key may be indented no deeper than the key.
        let nested_item = stripped == "-" || stripped.starts_with("- ");
        if lead == column && !nested_item {
            let key = key_name(stripped[..key_colon(stripped)?].trim_end())?;
            let leading = pending.take().unwrap_or(index);
            if let Some(last) = fields.last_mut() {
                last.end = leading;
            }
            fields.push(BlockField {
                key,
                leading,
                line: index,
                end: lines.len(),
            });
        } else if lead >= column && !fields.is_empty() {
            pending = None;
        } else {
            return None;
        }
    }
    Some((column, fields))
}

/// A block mapping with `name` set, added or removed; `current` is what the
/// document reads the mapping as.
pub(super) fn block_change(
    mut lines: Vec<String>,
    at: BlockAt,
    current: &Mapping,
    name: &str,
    change: Option<&FieldValue>,
    eol: &str,
) -> Option<Vec<String>> {
    let (column, fields) = block_fields(&lines, at)?;
    let named: Vec<usize> = (0..fields.len())
        .filter(|&index| fields[index].key == name)
        .collect();
    match (named.as_slice(), change) {
        ([], None) => {}
        ([], Some(value)) => {
            lines.extend(block_field(
                &" ".repeat(column),
                &scalar(name, Place::Key),
                value,
                eol,
            ));
        }
        ([index], None) => {
            let field = &fields[*index];
            if field.line == 0 && matches!(at, BlockAt::Item) {
                // The next key takes the entry's `- `.
                let next = fields.get(index + 1)?;
                let moved = format!(
                    "{}{}",
                    &content(&lines[0])[..column],
                    &lines[next.line][column..]
                );
                lines[next.line] = moved;
            }
            lines.drain(field.leading..field.end);
        }
        ([index], Some(value)) => {
            let field = &fields[*index];
            let key = KeyLine::of(&lines[field.line], column)?;
            let body = &lines[field.line + 1..field.end];
            let replacement = match value {
                // Members listed under their key stay listed under it.
                FieldValue::Names(names) if !names.is_empty() && !key.value.starts_with('[') => {
                    let old = list(current.get(name))?;
                    let mut members = BlockList::read(&lines[field.line], column, body, old, eol)?;
                    members.arrange(&member_slots(&names_of(old)?, names));
                    members.into_lines()
                }
                // So do lists by name.
                FieldValue::Lists(lists) if !lists.is_empty() && !key.value.starts_with('{') => {
                    let none = Mapping::new();
                    let old = match current.get(name) {
                        None | Some(Value::Null) => &none,
                        Some(Value::Mapping(old)) => old,
                        Some(_) => return None,
                    };
                    let block = key.value.is_empty() || is_anchor(key.value);
                    if !block && !old.is_empty() {
                        return None;
                    }
                    let bare = (!block).then(|| key.bare());
                    let header = bare.as_deref().unwrap_or(&lines[field.line]);
                    listed_lines(header, column, body, old, lists, eol)?
                }
                // So do nested mappings (e.g. `reality-opts`, `ws-opts`, `grpc-opts`,
                // `rule-providers` entries). When the existing value uses merge keys
                // or is not a plain block mapping, replace it whole under its key.
                FieldValue::Map(entries) if !entries.is_empty() && !key.value.starts_with('{') => {
                    let header = if key.value.is_empty() || is_anchor(key.value) {
                        lines[field.line].clone()
                    } else {
                        let comment = if body.is_empty() { key.comment } else { "" };
                        KeyLine { comment, ..key }.bare()
                    };
                    let updated = match current.get(name) {
                        Some(Value::Mapping(old)) => {
                            map_lines(&header, column, body, old, entries, eol)
                        }
                        _ => None,
                    };
                    match updated {
                        Some(lines) => lines,
                        None => {
                            let indent = " ".repeat(column + 2);
                            let mut whole = vec![header];
                            whole.extend(entries.iter().flat_map(|(sub, val)| {
                                block_field(&indent, &scalar(sub, Place::Key), val, eol)
                            }));
                            whole
                        }
                    }
                }
                // A value over several lines is replaced whole, and the
                // comment on its first line goes with it.
                value => {
                    let comment = if body.is_empty() { key.comment } else { "" };
                    vec![KeyLine { comment, ..key }.with(&value.text(Place::Value))]
                }
            };
            lines.splice(field.line..field.end, replacement);
        }
        _ => return None,
    }
    Some(lines)
}

/// Every key `old` holds stands on a line of its own in `fields`: none is
/// duplicated or comes from a merge key (`<<`).
fn unmerged_fields(fields: &[BlockField], old: &Mapping) -> bool {
    fields.len() == old.len()
        && fields
            .iter()
            .all(|field| field.key != "<<" && old.contains_key(field.key.as_str()))
}

/// The lines of a key at `column` whose value is a block mapping of lists,
/// `body`, once it holds `lists`: a name that keeps its list keeps its
/// lines, and one given another list keeps the comment above it. `old` is
/// what the document reads the value as.
fn listed_lines(
    header: &str,
    column: usize,
    body: &[String],
    old: &Mapping,
    lists: &[(String, Vec<String>)],
    eol: &str,
) -> Option<Vec<String>> {
    let (inner, fields) = block_fields(body, BlockAt::Under(column))?;
    if !unmerged_fields(&fields, old) {
        return None;
    }
    let indent = " ".repeat(inner);
    let mut used = vec![false; fields.len()];
    let mut lines = vec![header.to_string()];
    for (name, texts) in lists {
        let written = (0..fields.len()).find(|&index| !used[index] && fields[index].key == *name);
        let Some(index) = written else {
            lines.push(list_line(&indent, name, texts, eol));
            continue;
        };
        used[index] = true;
        let field = &fields[index];
        let kept = old
            .get(name.as_str())
            .and_then(listed)
            .is_some_and(|listed| listed == *texts);
        if kept {
            lines.extend_from_slice(&body[field.leading..field.end]);
        } else {
            lines.extend_from_slice(&body[field.leading..field.line]);
            lines.push(list_line(&indent, name, texts, eol));
        }
    }
    Some(lines)
}

/// The lines of a key at `column` whose value is a block mapping (`body`),
/// updated to `entries`: existing keys keep their file order, unchanged keys
/// keep their lines and comments, nested block mappings recurse so sibling
/// sub-keys stay untouched, and new keys append at the end.
fn map_lines(
    header: &str,
    column: usize,
    body: &[String],
    old: &Mapping,
    entries: &[(String, FieldValue)],
    eol: &str,
) -> Option<Vec<String>> {
    let (inner, fields) = block_fields(body, BlockAt::Under(column))?;
    if !unmerged_fields(&fields, old) {
        return None;
    }
    let indent = " ".repeat(inner);
    let mut emitted = vec![false; entries.len()];
    let mut lines = vec![header.to_string()];
    for field in &fields {
        let Some((entry_index, (_, value))) = entries
            .iter()
            .enumerate()
            .find(|(idx, (name, _))| !emitted[*idx] && *name == field.key)
        else {
            continue;
        };
        emitted[entry_index] = true;
        if old.get(field.key.as_str()) == Some(&value.value()) {
            lines.extend_from_slice(&body[field.leading..field.end]);
            continue;
        }
        lines.extend_from_slice(&body[field.leading..field.line]);
        if let (FieldValue::Map(sub_entries), Some(Value::Mapping(old_sub))) =
            (value, old.get(field.key.as_str()))
        {
            if !sub_entries.is_empty() {
                if let Some(sub_key) = KeyLine::of(&body[field.line], inner) {
                    if !sub_key.value.starts_with('{')
                        && (sub_key.value.is_empty() || is_anchor(sub_key.value))
                    {
                        let sub_body = &body[field.line + 1..field.end];
                        lines.extend(map_lines(
                            &body[field.line],
                            inner,
                            sub_body,
                            old_sub,
                            sub_entries,
                            eol,
                        )?);
                        continue;
                    }
                }
            }
        }
        let sub_body = &body[field.line + 1..field.end];
        if !matches!(
            value,
            FieldValue::Names(n) if !n.is_empty()
        ) && !matches!(
            value,
            FieldValue::Lists(l) if !l.is_empty()
        ) && !matches!(
            value,
            FieldValue::Map(m) if !m.is_empty()
        ) {
            if let Some(sub_key) = KeyLine::of(&body[field.line], inner) {
                let comment = if sub_body.is_empty() {
                    sub_key.comment
                } else {
                    ""
                };
                lines.push(KeyLine { comment, ..sub_key }.with(&value.text(Place::Value)));
                continue;
            }
        }
        lines.extend(block_field(
            &indent,
            &scalar(&field.key, Place::Key),
            value,
            eol,
        ));
    }
    for (index, (name, value)) in entries.iter().enumerate() {
        if !emitted[index] {
            lines.extend(block_field(&indent, &scalar(name, Place::Key), value, eol));
        }
    }
    Some(lines)
}

/// The names a list of members holds.
fn names_of(values: &[Value]) -> Option<Vec<String>> {
    values.iter().cloned().map(key_to_string).collect()
}

/// Each member of `new` matched to `old`: one of the same name keeps its
/// lines; one in the place of a member that is gone, a renamed member,
/// keeps the comments on it.
fn member_slots<'a>(old: &[String], new: &'a [String]) -> Vec<Slot<'a>> {
    let mut used = vec![false; old.len()];
    let kept: Vec<Option<usize>> = new
        .iter()
        .map(|name| {
            let index = (0..old.len()).find(|&index| !used[index] && old[index] == *name)?;
            used[index] = true;
            Some(index)
        })
        .collect();
    new.iter()
        .zip(kept)
        .enumerate()
        .map(|(position, (name, kept))| match kept {
            Some(index) => Slot::Kept(index),
            None => Slot::Written {
                text: name,
                replaces: (position < old.len() && !std::mem::replace(&mut used[position], true))
                    .then_some(position),
            },
        })
        .collect()
}
