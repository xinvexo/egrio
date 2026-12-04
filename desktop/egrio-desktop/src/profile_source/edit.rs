//! Targeted edits of a profile's YAML text for the changes the app's own
//! controls make: a top-level setting, the `rules` list, the entries of
//! `proxies` and `proxy-groups` ([`entries`]), and the keys of a section
//! such as `dns` ([`section`]). An edit rewrites only the lines it changes,
//! so the rest of the file keeps the comments, order and formatting its
//! author gave it. Every result is read back and must differ from the
//! original document by the intended change alone; a shape a line edit
//! cannot change safely, such as a duplicated key or a rules list another
//! key aliases, is refused with a pointer to the editor.
//!
//! The lists the edits change are block lists, one item under another
//! ([`BlockList`]): the rules, the entries, and a policy group's members
//! are read, rearranged and written back the same way.

use serde_yaml::{Mapping, Value};

mod entries;
mod fields;
mod section;
pub(crate) use entries::{edit_entries, reorder_entries, EntriesEdit};
pub use fields::{FieldChange, FieldValue};
pub(crate) use section::edit_section;

/// A change to the `rules` list, by position in it.
#[derive(Debug, Clone, Copy)]
pub(crate) enum RulesEdit<'a> {
    /// A new rule placed before the rule at `at`, or last.
    Insert {
        at: usize,
        line: &'a str,
    },
    /// New lines for the rules at these positions.
    Replace {
        rules: &'a [(usize, String)],
    },
    Delete {
        indices: &'a [usize],
    },
    /// Every rule's old position, in its new order.
    Reorder {
        order: &'a [usize],
    },
}

/// Sets the top-level `key` to the YAML text `value`, keeping a comment that
/// follows it. A missing key is added before the first top-level entry.
pub(crate) fn set_top_level_scalar(raw: &str, key: &str, value: &str) -> Result<String, String> {
    let before = document(raw)?;
    let intended: Value = serde_yaml::from_str(value).map_err(|error| error.to_string())?;
    let eol = line_break(raw);
    let mut lines = lines_of(raw);
    match key_line(&lines, key)? {
        None => {
            let at = lines
                .iter()
                .position(|line| top_level_key(line).is_some())
                .unwrap_or(lines.len());
            lines.insert(at, format!("{key}: {value}{eol}"));
        }
        Some(index) => {
            let line = KeyLine::of(&lines[index], 0).expect("a top-level key has its colon");
            if line.value.is_empty() {
                return Err(format!(
                    "{key} is written as a block; change it in the editor"
                ));
            }
            lines[index] = line.with(value);
        }
    }
    verify(&before, join(lines, eol), key, |written| {
        written == Some(&intended)
    })
}

/// Applies `edit` to the top-level `rules` list. Every line the edit does
/// not touch stays, a comment above a rule moves and goes with it, and a
/// rule given a new line keeps the comments above and beside it; a flow
/// list (`rules: [...]`) is rewritten as a block list.
pub(crate) fn edit_rules(
    raw: &str,
    edit: RulesEdit<'_>,
) -> Result<String, crate::user_error::UserError> {
    use crate::user_error::UserError;
    let before = document(raw).map_err(UserError::message)?;
    let values = list_of(&before, "rules").map_err(UserError::message)?;
    let rules = rule_lines(values).map_err(UserError::message)?;
    let mut file = TopLevelList::read(raw, "rules", values).map_err(UserError::message)?;
    let slots = layout(rules.len(), edit)?;
    let intended: Vec<&str> = slots
        .iter()
        .map(|slot| match *slot {
            Slot::Kept(index) => rules[index],
            Slot::Written { text, .. } => text,
        })
        .collect();
    file.list.arrange(&slots);
    verify(&before, file.into_text(), "rules", |written| {
        list(written)
            .and_then(texts)
            .is_some_and(|written| written == intended)
    })
    .map_err(UserError::message)
}

/// The edited list of a list of `len` rules, position by position.
fn layout<'a>(
    len: usize,
    edit: RulesEdit<'a>,
) -> Result<Vec<Slot<'a>>, crate::user_error::UserError> {
    use crate::user_error::UserError;
    let mut slots: Vec<Slot> = (0..len).map(Slot::Kept).collect();
    match edit {
        RulesEdit::Insert { at, line } => slots.insert(
            at.min(len),
            Slot::Written {
                text: line,
                replaces: None,
            },
        ),
        RulesEdit::Replace { rules } => {
            for (index, line) in rules {
                *slots.get_mut(*index).ok_or(UserError::RecordNotFound)? = Slot::Written {
                    text: line,
                    replaces: Some(*index),
                };
            }
        }
        RulesEdit::Delete { indices } => {
            let mut sorted = indices.to_vec();
            sorted.sort_unstable();
            sorted.dedup();
            if sorted.len() != indices.len() || sorted.last().is_some_and(|&last| last >= len) {
                return Err(UserError::RulesGone);
            }
            for index in sorted.into_iter().rev() {
                slots.remove(index);
            }
        }
        RulesEdit::Reorder { order } => {
            slots = reordered(len, order).ok_or(UserError::InvalidReorder)?;
        }
    }
    Ok(slots)
}

/// A list of `len` items in the order `order` gives: every item's old
/// position, once. `None` for an order that is not one of them.
fn reordered<'a>(len: usize, order: &[usize]) -> Option<Vec<Slot<'a>>> {
    let mut seen = vec![false; len];
    let complete = order.len() == len
        && order
            .iter()
            .all(|&index| index < len && !std::mem::replace(&mut seen[index], true));
    complete.then(|| order.iter().map(|&index| Slot::Kept(index)).collect())
}

/// Makes every rule that routes to `old` route to `new`, the rest of each
/// line as it is written.
pub(crate) fn rename_rule_outbound(raw: &str, old: &str, new: &str) -> Result<String, String> {
    let before = document(raw)?;
    let rewritten: Vec<(usize, String)> = rule_lines(list_of(&before, "rules")?)?
        .into_iter()
        .enumerate()
        .filter_map(|(index, line)| {
            let (rule, _) = super::rules::source_rule(line).ok()?;
            // The outbound is a part of the line's own text.
            let at = line
                .substr_range(rule.outbound)
                .filter(|_| rule.outbound == old)?;
            let line = format!("{}{new}{}", &line[..at.start], &line[at.end..]);
            Some((index, line))
        })
        .collect();
    if rewritten.is_empty() {
        return Ok(raw.to_string());
    }
    if new.contains(',') {
        return Err(format!(
            "rules route to {old}, and a rule cannot name an outbound with a comma in it"
        ));
    }
    edit_rules(raw, RulesEdit::Replace { rules: &rewritten }).map_err(|e| e.to_string())
}

/// Makes every `RULE-SET` rule naming `old` name `new`, keeping the rest of
/// each line as it is written.
pub(crate) fn rename_rule_set(
    raw: &str,
    old: &str,
    new: &str,
) -> Result<String, crate::user_error::UserError> {
    use crate::user_error::UserError;
    if old == new {
        return Ok(raw.to_string());
    }
    if new.contains(',') {
        return Err(UserError::RuleSetNameHasComma);
    }
    let before = document(raw).map_err(UserError::message)?;
    let rewritten: Vec<(usize, String)> =
        rule_lines(list_of(&before, "rules").map_err(UserError::message)?)
            .map_err(UserError::message)?
            .into_iter()
            .enumerate()
            .filter_map(|(index, line)| {
                let (rule, _) = super::rules::source_rule(line).ok()?;
                if rule.kind != egrio_core::RuleKind::RuleSet {
                    return None;
                }
                let payload = rule.payload?;
                let at = line.substr_range(payload).filter(|_| payload == old)?;
                Some((
                    index,
                    format!("{}{new}{}", &line[..at.start], &line[at.end..]),
                ))
            })
            .collect();
    if rewritten.is_empty() {
        return Ok(raw.to_string());
    }
    edit_rules(raw, RulesEdit::Replace { rules: &rewritten })
}

/// What one position of an edited list holds.
#[derive(Debug, Clone, Copy)]
enum Slot<'a> {
    /// The item at this old position, its lines as they are.
    Kept(usize),
    /// A text the edit writes. In the place of the item at `replaces` it
    /// keeps the comments above and beside that item.
    Written {
        text: &'a str,
        replaces: Option<usize>,
    },
}

/// A line that opens a mapping entry, in its parts.
#[derive(Debug, Clone, Copy)]
struct KeyLine<'a> {
    /// The line up to the key's colon.
    head: &'a str,
    /// What stands beside the key, without the spaces around it.
    value: &'a str,
    /// The comment after the value, with the spaces before it.
    comment: &'a str,
    /// The line break.
    ending: &'a str,
}

impl<'a> KeyLine<'a> {
    /// The parts of `line`, whose key starts at `column`.
    fn of(line: &'a str, column: usize) -> Option<Self> {
        let text = content(line);
        let colon = column + key_colon(text.get(column..)?)?;
        let (value, comment) = split_comment(&text[colon + 1..]);
        Some(Self {
            head: &text[..colon],
            value,
            comment,
            ending: &line[text.len()..],
        })
    }

    /// The line with `value` beside its key.
    fn with(&self, value: &str) -> String {
        format!("{}: {value}{}{}", self.head, self.comment, self.ending)
    }

    /// The line with nothing beside its key: the value is on the lines
    /// under it.
    fn bare(&self) -> String {
        format!("{}:{}{}", self.head, self.comment, self.ending)
    }
}

/// One item of a block list: the comment and blank lines above it, then its
/// own lines (the `- ` line and any continuation).
#[derive(Debug, Default)]
struct Item {
    leading: Vec<String>,
    lines: Vec<String>,
}

/// The line of a new item that holds `text`.
fn item_line(indent: &str, text: &str, eol: &str) -> String {
    format!("{indent}- {}{eol}", scalar(text, Place::Item))
}

/// A list written as a block under its key: the key's line, the items, and
/// the comment and blank lines after the last of them.
#[derive(Debug)]
struct BlockList<'e> {
    header: String,
    /// The spaces before each item's `- `.
    indent: String,
    items: Vec<Item>,
    trailing: Vec<String>,
    eol: &'e str,
}

impl<'e> BlockList<'e> {
    /// Reads the list of the key on `line`, at `column`, from `body`, the
    /// lines under it; `values` is what the document reads there. A list of
    /// texts written beside its key (`[a, b]`) becomes a block list, and so
    /// does an empty value. `None` for a list written any other way.
    fn read(
        line: &str,
        column: usize,
        body: &[String],
        values: &[Value],
        eol: &'e str,
    ) -> Option<Self> {
        let key = KeyLine::of(line, column)?;
        let list = if key.value.is_empty() || is_anchor(key.value) {
            let (indent, items, trailing) = block_items(body, column)?;
            Self {
                header: line.to_string(),
                indent,
                items,
                trailing,
                eol,
            }
        } else if key.value.starts_with('[') || values.is_empty() {
            // The value may go on over the lines under the key: it is
            // replaced whole, and the comment and blank lines after it stay.
            let indent = " ".repeat(column + 2);
            let items = texts(values)?
                .into_iter()
                .map(|text| Item {
                    leading: Vec::new(),
                    lines: vec![item_line(&indent, text, eol)],
                })
                .collect();
            let after = body
                .iter()
                .rposition(|line| !is_blank(line))
                .map_or(0, |last| last + 1);
            Self {
                header: key.bare(),
                indent,
                items,
                trailing: body[after..].to_vec(),
                eol,
            }
        } else {
            return None;
        };
        (list.items.len() == values.len()).then_some(list)
    }

    /// Puts the items in the places `slots` gives them.
    fn arrange(&mut self, slots: &[Slot<'_>]) {
        let mut old = std::mem::take(&mut self.items);
        self.items = slots
            .iter()
            .map(|slot| match *slot {
                Slot::Kept(index) => std::mem::take(&mut old[index]),
                Slot::Written { text, replaces } => {
                    let replaced = replaces
                        .map(|index| std::mem::take(&mut old[index]))
                        .unwrap_or_default();
                    let line = match replaced.lines.as_slice() {
                        [line] => retexted(line, text),
                        _ => item_line(&self.indent, text, self.eol),
                    };
                    Item {
                        leading: replaced.leading,
                        lines: vec![line],
                    }
                }
            })
            .collect();
    }

    fn into_lines(self) -> Vec<String> {
        let mut lines = vec![self.header];
        for item in self.items {
            lines.extend(item.leading);
            lines.extend(item.lines);
        }
        lines.extend(self.trailing);
        lines
    }
}

/// A one-line item with another text, the comment beside it kept.
fn retexted(line: &str, text: &str) -> String {
    let old = content(line);
    let dash = old.len() - old.trim_start().len();
    let (_, comment) = split_comment(&old[dash + 1..]);
    format!(
        "{}- {}{comment}{}",
        &old[..dash],
        scalar(text, Place::Item),
        &line[old.len()..]
    )
}

/// The file around one of its top-level lists.
#[derive(Debug)]
struct TopLevelList {
    above: Vec<String>,
    list: BlockList<'static>,
    /// The lines from the next top-level entry on.
    below: Vec<String>,
}

impl TopLevelList {
    /// Finds the list `key` holds, which the document reads as `values`. A
    /// file without the key gets it, with an empty list, as its last entry.
    fn read(raw: &str, key: &str, values: &[Value]) -> Result<Self, String> {
        let eol = line_break(raw);
        let mut above = lines_of(raw);
        let start = match key_line(&above, key)? {
            Some(start) => start,
            None => {
                above.push(format!("{key}:{eol}"));
                above.len() - 1
            }
        };
        // The list runs to the next top-level entry.
        let end = above[start + 1..]
            .iter()
            .position(|line| top_level_key(line).is_some())
            .map_or(above.len(), |offset| start + 1 + offset);
        let below = above.split_off(end);
        // Among the forms refused: values that are not on the key's lines,
        // which come from a merge key or an alias.
        let list = BlockList::read(&above[start], 0, &above[start + 1..], values, eol).ok_or_else(
            || format!("{key} is written in a form the app cannot change; change it in the editor"),
        )?;
        above.truncate(start);
        Ok(Self { above, list, below })
    }

    fn into_text(self) -> String {
        let eol = self.list.eol;
        let mut lines = self.above;
        lines.extend(self.list.into_lines());
        lines.extend(self.below);
        join(lines, eol)
    }
}

/// The document as the profile parser reads it: a mapping, merge keys
/// applied.
pub(super) fn document(raw: &str) -> Result<Mapping, String> {
    let mut value: Value =
        serde_yaml::from_str(raw).map_err(|error| format!("invalid profile YAML: {error}"))?;
    value
        .apply_merge()
        .map_err(|error| format!("invalid profile YAML: {error}"))?;
    match value {
        Value::Mapping(mapping) => Ok(mapping),
        _ => Err("profile YAML must be a mapping".into()),
    }
}

/// Returns `edited` if it reads as `before` with only the top-level `key`
/// changed, to a value `intended` accepts.
fn verify(
    before: &Mapping,
    edited: String,
    key: &str,
    intended: impl FnOnce(Option<&Value>) -> bool,
) -> Result<String, String> {
    let refused = || format!("could not change {key} safely in this file; change it in the editor");
    let after = document(&edited).map_err(|_| refused())?;
    let others = |document: &Mapping| document.len() - usize::from(document.contains_key(key));
    let others_kept = others(before) == others(&after)
        && before
            .iter()
            .all(|(name, value)| name.as_str() == Some(key) || after.get(name) == Some(value));
    if others_kept && intended(after.get(key)) {
        Ok(edited)
    } else {
        Err(refused())
    }
}

/// A value as a list; a key without a value holds an empty one.
fn list(value: Option<&Value>) -> Option<&[Value]> {
    match value {
        None | Some(Value::Null) => Some(&[]),
        Some(Value::Sequence(values)) => Some(values),
        Some(_) => None,
    }
}

/// The list the document holds under `key`.
fn list_of<'a>(document: &'a Mapping, key: &str) -> Result<&'a [Value], String> {
    list(document.get(key)).ok_or_else(|| format!("{key} is not a list"))
}

/// The values as texts, when each is one.
fn texts(values: &[Value]) -> Option<Vec<&str>> {
    values.iter().map(Value::as_str).collect()
}

/// The rules of a `rules` list, each a line of text.
fn rule_lines(values: &[Value]) -> Result<Vec<&str>, String> {
    texts(values).ok_or_else(|| "a rule is not a line of text".into())
}

/// Splits the lines under a key at `column` into the items of the block
/// list they hold, with the item indentation and the comment and blank
/// lines that follow the last item.
fn block_items(body: &[String], column: usize) -> Option<(String, Vec<Item>, Vec<String>)> {
    let mut indent = None;
    let mut items: Vec<Item> = Vec::new();
    let mut pending = Vec::new();
    for line in body {
        if is_blank(line) {
            pending.push(line.clone());
            continue;
        }
        let text = content(line);
        let stripped = text.trim_start();
        let lead = text.len() - stripped.len();
        let is_item = stripped == "-" || stripped.starts_with("- ");
        let item_indent = *indent.get_or_insert(lead);
        if is_item && lead == item_indent {
            items.push(Item {
                leading: std::mem::take(&mut pending),
                lines: vec![line.clone()],
            });
        } else if lead > item_indent {
            let current = items.last_mut()?;
            current.lines.append(&mut pending);
            current.lines.push(line.clone());
        } else {
            return None;
        }
    }
    let indent = " ".repeat(indent.unwrap_or(column + 2));
    Some((indent, items, pending))
}

/// Where a text is written, which decides what it may hold unquoted.
#[derive(Debug, Clone, Copy)]
enum Place {
    /// An item of a block list.
    Item,
    /// A key's value in a block mapping.
    Value,
    /// Inside a flow mapping or a flow list.
    Flow,
    /// A key of a block mapping.
    Key,
    /// A key of a flow mapping.
    FlowKey,
}

/// A text as YAML at `place`: plain when it reads back unchanged,
/// single-quoted otherwise.
fn scalar(text: &str, place: Place) -> String {
    let (written, read): (String, Value) = match place {
        Place::Item => (format!("- {text}"), Value::Sequence(vec![text.into()])),
        Place::Value => (
            format!("k: {text}"),
            Value::Mapping(Mapping::from_iter([("k".into(), text.into())])),
        ),
        Place::Flow => (
            format!("[{text}, z]"),
            Value::Sequence(vec![text.into(), "z".into()]),
        ),
        Place::Key => (
            format!("{text}: v"),
            Value::Mapping(Mapping::from_iter([(text.into(), "v".into())])),
        ),
        Place::FlowKey => (
            format!("{{{text}: v}}"),
            Value::Mapping(Mapping::from_iter([(text.into(), "v".into())])),
        ),
    };
    if serde_yaml::from_str::<Value>(&written).is_ok_and(|value| value == read) {
        text.to_string()
    } else {
        format!("'{}'", text.replace('\'', "''"))
    }
}

/// The line that opens the top-level entry `key`, if the file has it.
fn key_line(lines: &[String], key: &str) -> Result<Option<usize>, String> {
    let mut found = (0..lines.len()).filter(|&index| top_level_key(&lines[index]) == Some(key));
    match (found.next(), found.next()) {
        (line, None) => Ok(line),
        _ => Err(format!(
            "{key} appears more than once; fix it in the editor"
        )),
    }
}

/// The key of a line that opens a top-level mapping entry: it starts at the
/// first column with neither a comment, a list item nor a document marker.
fn top_level_key(line: &str) -> Option<&str> {
    let text = content(line);
    let first = text.chars().next()?;
    if first.is_whitespace() || matches!(first, '#' | '-' | '.') {
        return None;
    }
    let colon = key_colon(text)?;
    Some(text[..colon].trim_end())
}

/// The colon that ends a plain key: the first one followed by a space, a tab
/// or the end of the line.
fn key_colon(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    (0..bytes.len()).find(|&index| {
        bytes[index] == b':' && matches!(bytes.get(index + 1), None | Some(b' ' | b'\t'))
    })
}

/// Splits the text after a key's colon into its value and a trailing
/// comment, the comment keeping the spaces before it.
fn split_comment(rest: &str) -> (&str, &str) {
    let bytes = rest.as_bytes();
    let mut quote = None;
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
                    b'#' if index == 0 || matches!(bytes[index - 1], b' ' | b'\t') => {
                        let value = rest[..index].trim();
                        let comment_start = rest[..index].trim_end().len();
                        return (value, &rest[comment_start..]);
                    }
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
    (rest.trim(), "")
}

fn is_anchor(value: &str) -> bool {
    value.starts_with('&') && !value.contains(char::is_whitespace)
}

/// Whether a line says nothing to YAML: it is blank or a comment.
fn is_blank(line: &str) -> bool {
    let text = line.trim();
    text.is_empty() || text.starts_with('#')
}

/// A line's text without its line break.
fn content(line: &str) -> &str {
    line.trim_end_matches(['\n', '\r'])
}

fn line_break(raw: &str) -> &'static str {
    if raw.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    }
}

/// The file's lines, each with its line break.
fn lines_of(raw: &str) -> Vec<String> {
    raw.split_inclusive('\n').map(str::to_string).collect()
}

/// Joins lines, giving any line that lacks one a line break before more text
/// follows it.
fn join(lines: Vec<String>, eol: &str) -> String {
    let mut out = String::new();
    for line in lines {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push_str(eol);
        }
        out.push_str(&line);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROFILE: &str = "\
# my profile
mixed-port: 7890
ipv6: false # keep it off
rules:
  # LAN first
  - DOMAIN-SUFFIX,lan,DIRECT
  - GEOIP,CN,DIRECT
  # everything else
  - MATCH,Proxy

dns:
  enable: true
";

    #[test]
    fn a_setting_changes_in_place_and_keeps_its_comment() {
        let edited = set_top_level_scalar(PROFILE, "ipv6", "true").unwrap();
        assert_eq!(
            edited,
            PROFILE.replace("ipv6: false # keep it off", "ipv6: true # keep it off")
        );
    }

    #[test]
    fn a_missing_setting_is_added_before_the_first_entry() {
        let edited = set_top_level_scalar(PROFILE, "allow-lan", "true").unwrap();
        assert_eq!(
            edited,
            PROFILE.replace("# my profile\n", "# my profile\nallow-lan: true\n")
        );
    }

    #[test]
    fn a_duplicated_or_block_setting_is_refused() {
        assert!(set_top_level_scalar("ipv6: true\nipv6: false\n", "ipv6", "true").is_err());
        assert!(set_top_level_scalar("ipv6:\n  nested: 1\n", "ipv6", "true").is_err());
    }

    #[test]
    fn crlf_files_keep_their_line_breaks() {
        let raw = "ipv6: false\r\nrules:\r\n  - MATCH,DIRECT\r\n";
        assert_eq!(
            set_top_level_scalar(raw, "ipv6", "true").unwrap(),
            "ipv6: true\r\nrules:\r\n  - MATCH,DIRECT\r\n"
        );
        assert_eq!(
            edit_rules(
                raw,
                RulesEdit::Insert {
                    at: 0,
                    line: "DOMAIN,a,DIRECT"
                }
            )
            .unwrap(),
            "ipv6: false\r\nrules:\r\n  - DOMAIN,a,DIRECT\r\n  - MATCH,DIRECT\r\n"
        );
    }

    #[test]
    fn a_new_rule_goes_above_the_first_rule_and_its_comment() {
        let edited = edit_rules(
            PROFILE,
            RulesEdit::Insert {
                at: 0,
                line: "DOMAIN,example.org,DIRECT",
            },
        )
        .unwrap();
        assert_eq!(
            edited,
            PROFILE.replace("rules:\n", "rules:\n  - DOMAIN,example.org,DIRECT\n")
        );
    }

    #[test]
    fn replace_and_delete_touch_only_their_rules() {
        let replaced = edit_rules(
            PROFILE,
            RulesEdit::Replace {
                rules: &[(0, "DOMAIN-SUFFIX,home,DIRECT".into())],
            },
        )
        .unwrap();
        assert_eq!(
            replaced,
            PROFILE.replace("DOMAIN-SUFFIX,lan,DIRECT", "DOMAIN-SUFFIX,home,DIRECT")
        );
        let deleted = edit_rules(PROFILE, RulesEdit::Delete { indices: &[0, 2] }).unwrap();
        assert_eq!(
            deleted,
            "# my profile\nmixed-port: 7890\nipv6: false # keep it off\nrules:\n  - GEOIP,CN,DIRECT\n\ndns:\n  enable: true\n"
        );
        assert!(edit_rules(PROFILE, RulesEdit::Delete { indices: &[3] }).is_err());
        let emptied = edit_rules(
            "rules:\n  - MATCH,DIRECT\n",
            RulesEdit::Delete { indices: &[0] },
        )
        .unwrap();
        assert_eq!(emptied, "rules:\n");
    }

    #[test]
    fn a_renamed_outbound_changes_only_its_own_text() {
        let raw = "\
rules:
  # home
  - DOMAIN-SUFFIX,lan, HK ,no-resolve # the NAS
  - 'DOMAIN,a b,HK'
  - MATCH,DIRECT
";
        assert_eq!(
            rename_rule_outbound(raw, "HK", "HK 1").unwrap(),
            "\
rules:
  # home
  - DOMAIN-SUFFIX,lan, HK 1 ,no-resolve # the NAS
  - DOMAIN,a b,HK 1
  - MATCH,DIRECT
"
        );
        assert_eq!(rename_rule_outbound(raw, "JP", "TW").unwrap(), raw);
        assert!(rename_rule_outbound(raw, "HK", "a,b").is_err());
    }

    #[test]
    fn a_renamed_rule_set_changes_only_its_own_payload() {
        let raw = "\
rules:
  # reject list
  - RULE-SET, ads , REJECT ,no-resolve # block
  - DOMAIN,ads,DIRECT
  - 'RULE-SET,ads,Proxy'
  - MATCH,DIRECT
";
        assert_eq!(
            rename_rule_set(raw, "ads", "ads-new").unwrap(),
            "\
rules:
  # reject list
  - RULE-SET, ads-new , REJECT ,no-resolve # block
  - DOMAIN,ads,DIRECT
  - RULE-SET,ads-new,Proxy
  - MATCH,DIRECT
"
        );
        assert_eq!(rename_rule_set(raw, "other", "ads-new").unwrap(), raw);
        assert!(rename_rule_set(raw, "ads", "a,b").is_err());
    }

    #[test]
    fn reordering_moves_each_rule_with_the_comment_above_it() {
        let edited = edit_rules(PROFILE, RulesEdit::Reorder { order: &[2, 0, 1] }).unwrap();
        assert_eq!(
            edited,
            "# my profile\nmixed-port: 7890\nipv6: false # keep it off\nrules:\n  # everything else\n  - MATCH,Proxy\n  # LAN first\n  - DOMAIN-SUFFIX,lan,DIRECT\n  - GEOIP,CN,DIRECT\n\ndns:\n  enable: true\n"
        );
        assert!(edit_rules(PROFILE, RulesEdit::Reorder { order: &[0, 0, 1] }).is_err());
        assert!(edit_rules(PROFILE, RulesEdit::Reorder { order: &[0, 1] }).is_err());
    }

    #[test]
    fn indentless_lists_keep_their_style() {
        let raw = "rules:\n- MATCH,DIRECT\nproxies: []\n";
        assert_eq!(
            edit_rules(
                raw,
                RulesEdit::Insert {
                    at: 0,
                    line: "DOMAIN,a,DIRECT"
                }
            )
            .unwrap(),
            "rules:\n- DOMAIN,a,DIRECT\n- MATCH,DIRECT\nproxies: []\n"
        );
    }

    #[test]
    fn a_flow_list_becomes_a_block_list() {
        let raw = "mode: rule\nrules: ['DOMAIN,a,DIRECT', 'MATCH,DIRECT'] # flow\n";
        assert_eq!(
            edit_rules(raw, RulesEdit::Insert { at: 1, line: "DOMAIN,b,REJECT" }).unwrap(),
            "mode: rule\nrules: # flow\n  - DOMAIN,a,DIRECT\n  - DOMAIN,b,REJECT\n  - MATCH,DIRECT\n"
        );
        assert_eq!(
            edit_rules(
                "rules: []\n",
                RulesEdit::Insert {
                    at: 0,
                    line: "MATCH,DIRECT"
                }
            )
            .unwrap(),
            "rules:\n  - MATCH,DIRECT\n"
        );
    }

    #[test]
    fn a_profile_without_rules_gains_a_list_and_odd_shapes_are_refused() {
        assert_eq!(
            edit_rules(
                "mixed-port: 7890",
                RulesEdit::Insert {
                    at: 0,
                    line: "MATCH,DIRECT"
                }
            )
            .unwrap(),
            "mixed-port: 7890\nrules:\n  - MATCH,DIRECT\n"
        );
        assert!(edit_rules("mixed-port: 7890\n", RulesEdit::Delete { indices: &[0] }).is_err());
        assert!(edit_rules(
            "shared: &shared ['MATCH,DIRECT']\nrules: *shared\n",
            RulesEdit::Insert {
                at: 0,
                line: "MATCH,DIRECT"
            }
        )
        .is_err());
    }

    #[test]
    fn an_edit_that_would_change_anything_else_is_refused() {
        // Another key aliases the list, so editing it would change both.
        let aliased = "rules: &shared\n  - MATCH,DIRECT\ncopy: *shared\n";
        assert!(edit_rules(aliased, RulesEdit::Delete { indices: &[0] }).is_err());
        // The rules come from a merge key; a new `rules:` line would drop them.
        let merged = "base: &base\n  rules: ['MATCH,DIRECT']\n<<: *base\n";
        assert!(edit_rules(
            merged,
            RulesEdit::Insert {
                at: 0,
                line: "DOMAIN,a,DIRECT"
            }
        )
        .is_err());
        // A flow mapping continued on a first-column line reads as two keys.
        let continued = "dns: {enable: true,\nipv6: true}\n";
        assert!(set_top_level_scalar(continued, "ipv6", "false").is_err());
    }

    #[test]
    fn rules_that_would_not_read_back_as_written_are_quoted() {
        let item = |text| scalar(text, Place::Item);
        assert_eq!(
            item("DOMAIN-SUFFIX,example.com,DIRECT"),
            "DOMAIN-SUFFIX,example.com,DIRECT"
        );
        assert_eq!(
            item("DOMAIN-KEYWORD,a #b,DIRECT"),
            "'DOMAIN-KEYWORD,a #b,DIRECT'"
        );
        assert_eq!(
            item("DOMAIN,it's: odd,DIRECT"),
            "'DOMAIN,it''s: odd,DIRECT'"
        );
        assert_eq!(item("true"), "'true'");
    }

    #[test]
    fn split_comment_respects_escaped_quotes_and_plain_apostrophes() {
        assert_eq!(
            split_comment(r#" "foo \" # inside"  # trailing"#),
            (r#""foo \" # inside""#, "  # trailing")
        );
        assert_eq!(
            split_comment(" 'it''s # inside' # trailing"),
            ("'it''s # inside'", " # trailing")
        );
        assert_eq!(split_comment(" Tom's # trailing"), ("Tom's", " # trailing"));
    }
}
