//! Formatting: the same YAML laid out one way. Every level is indented by
//! [`INDENT`] columns, a list sits a level inside its key, one space follows
//! a dash and a colon, lines end without spaces, blank lines come one at a
//! time, and the text ends with one line break. Comments, quoting, the
//! order of keys and the text of block scalars stay as written.
//!
//! The result is read back with the YAML parser: a formatting that would
//! change what the text means is not made.

use super::scan::{EntryKind, LineKind, Scan};
use super::INDENT;

/// A level of the block structure: the indentation it has in the source
/// and the one it gets.
struct Level {
    old: usize,
    new: usize,
    /// The items of a list written at its key's own column.
    flush_list: bool,
}

/// The new indentation of something written at `old`, which opens no level.
fn mapped(levels: &[Level], old: usize) -> usize {
    match levels
        .iter()
        .rev()
        .find(|level| level.old <= old && !level.flush_list)
    {
        Some(level) if level.old == old => level.new,
        Some(level) => level.new + INDENT,
        None => 0,
    }
}

/// `source` formatted; `None` when it does not parse or cannot be formatted
/// without changing its meaning.
pub fn format(source: &str) -> Option<String> {
    let scan = Scan::new(source);
    let mut out: Vec<String> = Vec::with_capacity(scan.lines.len());
    let mut levels: Vec<Level> = Vec::new();
    // How far each line that opened something moved, for the lines inside.
    let mut moved = vec![0isize; scan.lines.len()];
    let mut comments: Vec<(usize, &str)> = Vec::new();
    let mut blank = false;
    let mut entry = 0;
    for (number, line) in scan.lines.iter().enumerate() {
        let text = &source[line.range.clone()];
        match line.kind {
            LineKind::Blank => blank = !out.is_empty() || !comments.is_empty(),
            LineKind::Comment => {
                if std::mem::take(&mut blank) && (!out.is_empty() || !comments.is_empty()) {
                    comments.push((0, ""));
                }
                comments.push((line.indent, text[line.indent..].trim_end()));
            }
            LineKind::Inside { opener, block } => {
                let shifted = shift(text, moved[opener]);
                out.push(if block {
                    shifted
                } else {
                    shifted.trim_end().to_string()
                });
            }
            LineKind::Content => {
                // The comments above a line stand at its indentation when
                // they did; the others keep their level.
                let above: Vec<Option<usize>> = comments
                    .iter()
                    .map(|(indent, _)| (*indent != line.indent).then(|| mapped(&levels, *indent)))
                    .collect();
                while entry < scan.entries.len() && scan.entries[entry].line < number {
                    entry += 1;
                }
                let mut dashes = Vec::new();
                let mut key = None;
                let mut index = entry;
                while index < scan.entries.len() && scan.entries[index].line == number {
                    let found = &scan.entries[index];
                    if !found.flow {
                        match found.kind {
                            EntryKind::Item => dashes.push(index),
                            EntryKind::Key => key = Some(index),
                        }
                    }
                    index += 1;
                }
                let old = line.indent;
                while levels.last().is_some_and(|level| level.old > old) {
                    levels.pop();
                }
                let flush = dashes.first().is_some_and(|first| {
                    scan.entries[*first].parent.is_some_and(|parent| {
                        let parent = &scan.entries[parent];
                        parent.kind == EntryKind::Key && parent.column == old && !parent.flow
                    })
                });
                if !flush {
                    while levels
                        .last()
                        .is_some_and(|level| level.flush_list && level.old == old)
                    {
                        levels.pop();
                    }
                }
                let new = match levels.last() {
                    Some(level) if level.old == old && level.flush_list == flush => level.new,
                    Some(level) => {
                        let new = level.new + INDENT;
                        levels.push(Level {
                            old,
                            new,
                            flush_list: flush,
                        });
                        new
                    }
                    None => {
                        levels.push(Level {
                            old,
                            new: 0,
                            flush_list: false,
                        });
                        0
                    }
                };
                moved[number] = new as isize - old as isize;
                let content = new + dashes.len() * INDENT;
                // A block scalar's text stands a level inside its key, or
                // at its item's content.
                if let Some(base) = block_indent(&scan, number) {
                    let inside = if key.is_some() {
                        content + INDENT
                    } else {
                        content
                    };
                    moved[number] = inside as isize - base as isize;
                }

                let mut written = " ".repeat(new);
                let mut at = line.range.start + old;
                for (count, dash) in dashes.iter().enumerate() {
                    let column = scan.entries[*dash].column;
                    if count > 0 {
                        levels.push(Level {
                            old: column,
                            new: new + count * INDENT,
                            flush_list: false,
                        });
                    }
                    written.push('-');
                    at = line.range.start + column + 1;
                    let rest = &source[at..line.range.end];
                    at += rest.len() - rest.trim_start().len();
                    if at < line.range.end {
                        written.push(' ');
                    }
                }
                if !dashes.is_empty() && at < line.range.end {
                    levels.push(Level {
                        old: at - line.range.start,
                        new: new + dashes.len() * INDENT,
                        flush_list: false,
                    });
                }
                match key {
                    Some(key) => {
                        let key = &scan.entries[key].key;
                        let colon = key.end + source[key.end..line.range.end].find(':')?;
                        written.push_str(&source[at..key.end]);
                        written.push(':');
                        let value = source[colon + 1..line.range.end].trim();
                        if !value.is_empty() {
                            written.push(' ');
                            written.push_str(value);
                        }
                    }
                    None => written.push_str(source[at..line.range.end].trim_end()),
                }

                for ((_, comment), indent) in comments.drain(..).zip(above) {
                    out.push(if comment.is_empty() {
                        String::new()
                    } else {
                        format!("{}{comment}", " ".repeat(indent.unwrap_or(new)))
                    });
                }
                if std::mem::take(&mut blank) && !out.is_empty() {
                    out.push(String::new());
                }
                out.push(written);
            }
        }
    }
    for (indent, comment) in comments {
        out.push(if comment.is_empty() {
            String::new()
        } else {
            format!("{}{comment}", " ".repeat(mapped(&levels, indent)))
        });
    }
    while out.last().is_some_and(|line| line.trim().is_empty()) {
        out.pop();
    }
    let mut formatted = out.join("\n");
    formatted.push('\n');
    egrio_desktop::profile_source::same_yaml(source, &formatted).then_some(formatted)
}

/// The indentation of the block scalar line `opener` starts: its
/// shallowest line's. `None` when it starts none, or states its indentation
/// itself (`|2`), which then stays as written.
fn block_indent(scan: &Scan, opener: usize) -> Option<usize> {
    let mut indent: Option<usize> = None;
    for line in &scan.lines[opener + 1..] {
        match line.kind {
            LineKind::Inside {
                opener: by,
                block: true,
            } if by == opener => {
                if line.indent < line.range.len() {
                    indent = Some(indent.map_or(line.indent, |least| least.min(line.indent)));
                }
            }
            _ => break,
        }
    }
    let header = scan.text[scan.lines[opener].range.clone()].trim_end();
    let stated = header
        .rsplit(['|', '>'])
        .next()
        .is_some_and(|marks| marks.bytes().any(|byte| byte.is_ascii_digit()));
    indent.filter(|_| !stated)
}

/// A line with its indentation moved by `by` columns.
fn shift(line: &str, by: isize) -> String {
    let indent = line.len() - line.trim_start_matches(' ').len();
    if indent == line.len() {
        return line.to_string();
    }
    let indent_now = (indent as isize + by).max(0) as usize;
    format!("{}{}", " ".repeat(indent_now), &line[indent..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_level_is_indented_alike() {
        let source = "\
mixed-port:   7890


mode: rule
proxies:
- name: a
  type: ss
-   name: b
    type: ss
proxy-groups:
    - name: g
      proxies:
          - a
          - b
dns:
     enable: true
     nameserver:
     - 1.1.1.1
     fake-ip-filter: [a,
        b]
rules:
  -   MATCH,g


";
        let formatted = "\
mixed-port: 7890

mode: rule
proxies:
  - name: a
    type: ss
  - name: b
    type: ss
proxy-groups:
  - name: g
    proxies:
      - a
      - b
dns:
  enable: true
  nameserver:
    - 1.1.1.1
  fake-ip-filter: [a,
     b]
rules:
  - MATCH,g
";
        assert_eq!(format(source).as_deref(), Some(formatted));
        assert_eq!(
            format(formatted).as_deref(),
            Some(formatted),
            "it is stable"
        );
    }

    #[test]
    fn comments_and_block_scalars_keep_their_text() {
        let source = "\n\
# top
a:
    # about b
    b: |
        line  one

          indented
    c: 1 # trailing
  # odd
d:
- x
# last
";
        let formatted = "\
# top
a:
  # about b
  b: |
    line  one

      indented
  c: 1 # trailing
  # odd
d:
  - x
# last
";
        assert_eq!(format(source).as_deref(), Some(formatted));
    }

    #[test]
    fn nested_lists_and_quoted_keys_are_kept() {
        let source = "a:\n- - x\n  - y\n- \"k: v\":   1\n  z: 2\n";
        let formatted = "a:\n  - - x\n    - y\n  - \"k: v\": 1\n    z: 2\n";
        assert_eq!(format(source).as_deref(), Some(formatted));
    }

    #[test]
    fn a_text_that_does_not_parse_is_not_formatted() {
        assert_eq!(format("a: [1\nb: 2\n"), None);
        assert_eq!(format("a:\n\tb: 1\n"), None);
    }

    #[test]
    fn the_template_is_already_formatted() {
        let template = crate::editor::template(crate::text::Text(crate::text::Lang::Zh));
        assert_eq!(format(&template).as_deref(), Some(template.as_str()));
    }
}
