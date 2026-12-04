//! A tolerant, line-by-line reading of a profile's YAML as it is typed. It
//! never fails: text that does not parse still yields the tokens to color
//! and the keys and list items that could be told, each with its parent, so
//! a key's place in the Clash format is known while the line under the caret
//! is half written.
//!
//! It reads the block style profiles are written in, and flow collections
//! (`{name: a, type: ss}`, `[a, b]`) with the keys inside them. All offsets
//! are bytes of the text.

use std::ops::Range;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    Comment,
    /// A mapping key; the entry it opens.
    Key(usize),
    /// A quoted scalar.
    Quoted,
    /// A plain scalar that is no number or constant.
    Plain,
    Number,
    /// `true`, `false`, `null` and `~`.
    Constant,
    /// `-`, `:`, `,`, brackets, block scalar and document markers.
    Punctuation,
    /// Anchors, aliases, tags and the merge key.
    Reference,
    /// A block scalar's lines.
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub range: Range<usize>,
    pub kind: TokenKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Key,
    /// A list item: a `-`, or an element of a flow sequence.
    Item,
}

/// A key or a list item, and what it belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub kind: EntryKind,
    pub parent: Option<usize>,
    /// The key's text as written, or the item's `-`.
    pub key: Range<usize>,
    /// A scalar written as the value, quotes included.
    pub value: Option<Range<usize>>,
    pub line: usize,
    /// The column its text starts at; a block item's is its dash's.
    pub column: usize,
    /// Written inside a flow collection.
    pub flow: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineKind {
    Blank,
    Comment,
    /// A line of block structure: keys, items and their values.
    Content,
    /// A block scalar's line, or one that continues a flow collection or a
    /// quoted scalar; `opener` is the line that started it.
    Inside {
        opener: usize,
        block: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// Without the line break.
    pub range: Range<usize>,
    /// Leading spaces and tabs.
    pub indent: usize,
    pub kind: LineKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Frame {
    Map { parent: Option<usize> },
    Seq { parent: Option<usize> },
}

/// What a line leaves open for the ones after it.
#[derive(Debug, Default)]
struct Open {
    /// The quote of a quoted scalar that has not ended, and where it began.
    quote: Option<(u8, usize)>,
    frames: Vec<Frame>,
    /// The entry a scalar in the innermost frame would be the value of.
    target: Option<usize>,
    /// In a flow mapping, the next scalar is a key.
    expect_key: bool,
    opener: usize,
    opener_indent: usize,
}

impl Open {
    fn any(&self) -> bool {
        self.quote.is_some() || !self.frames.is_empty()
    }
}

#[derive(Debug)]
pub struct Scan<'a> {
    pub text: &'a str,
    pub lines: Vec<Line>,
    pub tokens: Vec<Token>,
    pub entries: Vec<Entry>,
}

impl<'a> Scan<'a> {
    pub fn new(text: &'a str) -> Self {
        let mut scanner = Scanner {
            scan: Scan {
                text,
                lines: Vec::new(),
                tokens: Vec::new(),
                entries: Vec::new(),
            },
            stack: Vec::new(),
            block: None,
            open: Open::default(),
            line_start: 0,
        };
        let mut start = 0;
        for piece in text.split_inclusive('\n') {
            let end = start + piece.trim_end_matches(['\n', '\r']).len();
            scanner.line(start..end);
            start += piece.len();
        }
        // The empty line after a final line break, or an empty text's.
        if text.is_empty() || text.ends_with('\n') {
            scanner.line(text.len()..text.len());
        }
        scanner.scan
    }

    pub fn str(&self, range: &Range<usize>) -> &'a str {
        &self.text[range.clone()]
    }

    /// The entry's key as it means: without quotes.
    pub fn name(&self, entry: usize) -> &'a str {
        unquoted(self.str(&self.entries[entry].key))
    }

    /// The entry's scalar value as it means: without quotes.
    #[cfg(test)]
    pub fn value(&self, entry: usize) -> Option<&'a str> {
        self.entries[entry]
            .value
            .as_ref()
            .map(|range| unquoted(self.str(range)))
    }

    /// The line a byte is on.
    #[cfg(test)]
    pub fn line_of(&self, at: usize) -> usize {
        self.lines
            .partition_point(|line| line.range.start <= at)
            .saturating_sub(1)
    }

    /// The entry that something written at `column` of `line` belongs to,
    /// were it a key: the block structure above it, and the items the line
    /// opens to the left of `column`.
    #[cfg(test)]
    pub fn parent_at(&self, line: usize, column: usize) -> Option<usize> {
        let end = self.entries.partition_point(|entry| entry.line <= line);
        let mut parent = self.entries[..end]
            .iter()
            .rposition(|entry| !entry.flow && (entry.line < line || entry.column < column));
        // The scanner already linked each block entry to its enclosing entry.
        while let Some(index) = parent {
            let entry = &self.entries[index];
            if entry.column < column {
                break;
            }
            parent = entry.parent;
        }
        parent
    }
}

/// Unwinds `stack` to the parent of `entry`, a block key or item.
fn place(stack: &mut Vec<usize>, entries: &[Entry], entry: &Entry) {
    while let Some(top) = stack.last().map(|top| &entries[*top]) {
        let below = match entry.kind {
            EntryKind::Key => top.column >= entry.column,
            // A list may sit at its key's own column.
            EntryKind::Item => {
                top.column > entry.column
                    || (top.column == entry.column && top.kind == EntryKind::Item)
            }
        };
        if !below {
            break;
        }
        stack.pop();
    }
}

struct Scanner<'a> {
    scan: Scan<'a>,
    /// The block keys and items the next line may belong to.
    stack: Vec<usize>,
    /// A block scalar runs: its header's line and indent.
    block: Option<(usize, usize)>,
    open: Open,
    /// Where the line being read starts.
    line_start: usize,
}

impl Scanner<'_> {
    fn bytes(&self) -> &[u8] {
        self.scan.text.as_bytes()
    }

    fn token(&mut self, range: Range<usize>, kind: TokenKind) {
        if !range.is_empty() {
            self.scan.tokens.push(Token { range, kind });
        }
    }

    fn line(&mut self, range: Range<usize>) {
        let number = self.scan.lines.len();
        self.line_start = range.start;
        let text = &self.scan.text[range.clone()];
        let indent = text.len() - text.trim_start_matches([' ', '\t']).len();
        let blank = indent == text.len();
        let mut kind = if blank {
            LineKind::Blank
        } else {
            LineKind::Content
        };
        if let Some((opener, parent_indent)) = self.block {
            if blank || indent > parent_indent {
                self.token(range.start + indent..range.end, TokenKind::Block);
                self.scan.lines.push(Line {
                    range,
                    indent,
                    kind: LineKind::Inside {
                        opener,
                        block: true,
                    },
                });
                return;
            }
            self.block = None;
        }
        // A flow collection or a quoted scalar ends where the block
        // structure resumes: an unclosed bracket being typed does not
        // swallow the rest of the document.
        if self.open.any() && !blank && indent <= self.open.opener_indent {
            self.open = Open::default();
        }
        if self.open.any() {
            kind = LineKind::Inside {
                opener: self.open.opener,
                block: false,
            };
            if !blank {
                if let Some(at) = self.flow(range.start + indent, range.end) {
                    self.value(number, at, range.end, None);
                }
            }
        } else if !blank {
            self.open.opener = number;
            self.open.opener_indent = indent;
            if self.bytes()[range.start + indent] == b'#' {
                kind = LineKind::Comment;
                self.token(range.start + indent..range.end, TokenKind::Comment);
            } else {
                self.content(number, range.start, range.start + indent, range.end);
            }
        }
        self.scan.lines.push(Line {
            range,
            indent,
            kind,
        });
    }

    /// A line of block structure from `at`: its items, its key and its value.
    fn content(&mut self, line: usize, line_start: usize, mut at: usize, end: usize) {
        let text = self.scan.text;
        let rest = &text[at..end];
        if rest == "---" || rest == "..." || rest.starts_with("--- ") {
            self.token(at..at + 3, TokenKind::Punctuation);
            return;
        }
        let mut target = None;
        while self.bytes()[at] == b'-' && (at + 1 == end || self.bytes()[at + 1] == b' ') {
            let entry = Entry {
                kind: EntryKind::Item,
                parent: None,
                key: at..at + 1,
                value: None,
                line,
                column: at - line_start,
                flow: false,
            };
            target = Some(self.push_block(entry));
            self.token(at..at + 1, TokenKind::Punctuation);
            at += 1;
            while at < end && self.bytes()[at] == b' ' {
                at += 1;
            }
            if at == end {
                return;
            }
        }
        if let Some((key, colon)) = block_key(text, at, end) {
            let entry = Entry {
                kind: EntryKind::Key,
                parent: None,
                key: key.clone(),
                value: None,
                line,
                column: at - line_start,
                flow: false,
            };
            let index = self.push_block(entry);
            let kind = if &text[key.clone()] == "<<" {
                TokenKind::Reference
            } else {
                TokenKind::Key(index)
            };
            self.token(key, kind);
            self.token(colon..colon + 1, TokenKind::Punctuation);
            target = Some(index);
            at = colon + 1;
        }
        self.value(line, at, end, target);
    }

    fn push_block(&mut self, mut entry: Entry) -> usize {
        place(&mut self.stack, &self.scan.entries, &entry);
        entry.parent = self.stack.last().copied();
        let index = self.scan.entries.len();
        self.scan.entries.push(entry);
        self.stack.push(index);
        index
    }

    /// What follows a key's colon or an item's dash.
    fn value(&mut self, line: usize, mut at: usize, end: usize, mut target: Option<usize>) {
        loop {
            while at < end && matches!(self.bytes()[at], b' ' | b'\t') {
                at += 1;
            }
            if at == end {
                return;
            }
            match self.bytes()[at] {
                b'#' => {
                    self.token(at..end, TokenKind::Comment);
                    return;
                }
                // An anchor or a tag comes before the value it marks.
                b'&' | b'!' => {
                    let stop = word_end(self.bytes(), at, end);
                    self.token(at..stop, TokenKind::Reference);
                    at = stop;
                }
                b'*' => {
                    let stop = word_end(self.bytes(), at, end);
                    self.token(at..stop, TokenKind::Reference);
                    at = stop;
                }
                b'|' | b'>' => {
                    let stop = word_end(self.bytes(), at, end);
                    let header = &self.scan.text[at + 1..stop];
                    if header
                        .bytes()
                        .all(|byte| matches!(byte, b'+' | b'-' | b'0'..=b'9'))
                    {
                        self.token(at..stop, TokenKind::Punctuation);
                        // The scalar's lines are indented past the key or
                        // the dash it is the value of, not past the line:
                        // the next key of a list item's mapping ends it.
                        let indent = target.map_or(self.open.opener_indent, |entry| {
                            self.scan.entries[entry].column
                        });
                        self.block = Some((line, indent));
                        at = stop;
                    } else {
                        self.plain(at, end, target);
                        return;
                    }
                }
                b'"' | b'\'' | b'[' | b'{' => {
                    self.open.target = target;
                    self.open.expect_key = false;
                    // What follows a scalar or a collection that closed is
                    // read on here: no depth grows along a line.
                    match self.flow(at, end) {
                        Some(next) => {
                            at = next;
                            target = None;
                        }
                        None => return,
                    }
                }
                _ => {
                    self.plain(at, end, target);
                    return;
                }
            }
        }
    }

    /// A plain scalar to the end of the line or its comment.
    fn plain(&mut self, at: usize, end: usize, target: Option<usize>) {
        let text = &self.scan.text[at..end];
        let (scalar, comment) = match text.find(" #") {
            Some(comment) => (&text[..comment], Some(at + comment + 1)),
            None => (text, None),
        };
        let stop = at + scalar.trim_end().len();
        self.scalar(at..stop, target);
        if let Some(comment) = comment {
            self.token(comment..end, TokenKind::Comment);
        }
    }

    fn scalar(&mut self, range: Range<usize>, target: Option<usize>) {
        if range.is_empty() {
            return;
        }
        let kind = scalar_kind(&self.scan.text[range.clone()]);
        if let Some(target) = target {
            let entry = &mut self.scan.entries[target];
            if entry.value.is_none() {
                entry.value = Some(range.clone());
            }
        }
        self.token(range, kind);
    }

    /// Flow text from `at`: quoted scalars and collections, which may end on
    /// a later line. Returns where the line goes on as a value, once every
    /// collection and quote has closed.
    fn flow(&mut self, mut at: usize, end: usize) -> Option<usize> {
        let line = self.scan.lines.len();
        let line_start = self.line_start;
        loop {
            if let Some((quote, start)) = self.open.quote {
                let from = at;
                let closed = quoted_end(self.bytes(), at, end, quote);
                let stop = closed.unwrap_or(end);
                self.token(from..stop, TokenKind::Quoted);
                at = stop;
                let Some(_) = closed else { return None };
                self.open.quote = None;
                // The scalar, when it started on this line.
                if start >= line_start {
                    at = self.quoted_done(start..stop, line, line_start, end);
                }
                if self.open.frames.is_empty() {
                    return Some(at);
                }
                continue;
            }
            while at < end && matches!(self.bytes()[at], b' ' | b'\t') {
                at += 1;
            }
            if at == end {
                return None;
            }
            let byte = self.bytes()[at];
            match byte {
                b'"' | b'\'' => {
                    self.open.quote = Some((byte, at));
                    // The opening quote is the token's first byte.
                    let closed = quoted_end(self.bytes(), at + 1, end, byte);
                    let stop = closed.unwrap_or(end);
                    self.token(at..stop, TokenKind::Quoted);
                    let Some(_) = closed else { return None };
                    self.open.quote = None;
                    at = self.quoted_done(at..stop, line, line_start, end);
                    if self.open.frames.is_empty() {
                        return Some(at);
                    }
                }
                b'#' if at == line_start || self.bytes()[at - 1] == b' ' => {
                    self.token(at..end, TokenKind::Comment);
                    return None;
                }
                b'{' | b'[' => {
                    self.token(at..at + 1, TokenKind::Punctuation);
                    let mut parent = self.open.target;
                    if matches!(self.open.frames.last(), Some(Frame::Seq { .. })) {
                        parent = Some(self.flow_item(at, line, line_start));
                    }
                    if byte == b'{' {
                        self.open.frames.push(Frame::Map { parent });
                        self.open.expect_key = true;
                    } else {
                        self.open.frames.push(Frame::Seq { parent });
                    }
                    self.open.target = None;
                    at += 1;
                }
                b'}' | b']' => {
                    self.token(at..at + 1, TokenKind::Punctuation);
                    self.open.frames.pop();
                    self.open.target = None;
                    at += 1;
                    if self.open.frames.is_empty() {
                        return Some(at);
                    }
                }
                b',' => {
                    self.token(at..at + 1, TokenKind::Punctuation);
                    self.open.target = None;
                    self.open.expect_key =
                        matches!(self.open.frames.last(), Some(Frame::Map { .. }));
                    at += 1;
                }
                b':' if self.open.frames.is_empty() => {
                    // A quoted key's colon was taken with the key.
                    self.plain(at, end, None);
                    return None;
                }
                b':' => {
                    self.token(at..at + 1, TokenKind::Punctuation);
                    at += 1;
                }
                b'&' | b'!' | b'*' => {
                    let stop = flow_word_end(self.bytes(), at, end);
                    self.token(at..stop, TokenKind::Reference);
                    at = stop;
                }
                _ if self.open.frames.is_empty() => {
                    self.plain(at, end, None);
                    return None;
                }
                _ => {
                    let stop = flow_scalar_end(self.bytes(), at, end);
                    let range = at..at + self.scan.text[at..stop].trim_end().len();
                    at = stop;
                    self.flow_scalar(range, line, line_start, end);
                }
            }
        }
    }

    /// A quoted scalar ended: a block key when a colon follows it outside
    /// any collection, else a flow scalar. Returns where to read on.
    fn quoted_done(
        &mut self,
        range: Range<usize>,
        line: usize,
        line_start: usize,
        end: usize,
    ) -> usize {
        let stop = range.end;
        if self.open.frames.is_empty() {
            if let Some(target) = self.open.target.take() {
                let entry = &mut self.scan.entries[target];
                if entry.value.is_none() {
                    entry.value = Some(range);
                }
            }
            return stop;
        }
        self.flow_scalar_entry(range, line, line_start, end);
        stop
    }

    fn flow_scalar(&mut self, range: Range<usize>, line: usize, line_start: usize, end: usize) {
        if range.is_empty() {
            return;
        }
        let kind = scalar_kind(&self.scan.text[range.clone()]);
        self.token(range.clone(), kind);
        self.flow_scalar_entry(range, line, line_start, end);
    }

    /// Places a scalar read inside a collection: a mapping's key, a key's
    /// value, or a sequence's element. True when it is a key.
    fn flow_scalar_entry(
        &mut self,
        range: Range<usize>,
        line: usize,
        line_start: usize,
        end: usize,
    ) -> bool {
        match self.open.frames.last().copied() {
            Some(Frame::Map { parent }) if self.open.expect_key => {
                let after = self.scan.text[range.end..end].trim_start();
                if !after.starts_with(':') {
                    return false;
                }
                let index = self.scan.entries.len();
                self.scan.entries.push(Entry {
                    kind: EntryKind::Key,
                    parent,
                    column: range.start - line_start,
                    key: range.clone(),
                    value: None,
                    line,
                    flow: true,
                });
                if let Some(token) = self
                    .scan
                    .tokens
                    .iter_mut()
                    .rev()
                    .find(|token| token.range == range)
                {
                    token.kind = TokenKind::Key(index);
                }
                self.open.target = Some(index);
                self.open.expect_key = false;
                true
            }
            Some(Frame::Map { .. }) => {
                if let Some(target) = self.open.target.take() {
                    self.scan.entries[target].value = Some(range);
                }
                false
            }
            Some(Frame::Seq { .. }) => {
                let item = self.flow_item(range.start, line, line_start);
                self.scan.entries[item].value = Some(range);
                false
            }
            None => false,
        }
    }

    /// An element of the innermost flow sequence, starting at `at`.
    fn flow_item(&mut self, at: usize, line: usize, line_start: usize) -> usize {
        let parent = match self.open.frames.last() {
            Some(Frame::Seq { parent }) => *parent,
            _ => None,
        };
        self.scan.entries.push(Entry {
            kind: EntryKind::Item,
            parent,
            key: at..at,
            value: None,
            line,
            column: at - line_start,
            flow: true,
        });
        self.scan.entries.len() - 1
    }
}

/// A block mapping key at `at` and its colon: a plain or quoted scalar
/// followed by a colon that ends the line or has a space after it.
fn block_key(text: &str, at: usize, end: usize) -> Option<(Range<usize>, usize)> {
    let bytes = text.as_bytes();
    let first = bytes[at];
    if matches!(first, b'"' | b'\'') {
        let stop = quoted_end(bytes, at + 1, end, first)?;
        let colon = stop + (text[stop..end].len() - text[stop..end].trim_start().len());
        let ends = colon + 1 == end || bytes.get(colon + 1) == Some(&b' ');
        return (colon < end && bytes[colon] == b':' && ends).then_some((at..stop, colon));
    }
    if matches!(first, b'[' | b'{' | b'&' | b'*' | b'!' | b'|' | b'>' | b'#') {
        return None;
    }
    let mut index = at;
    while index < end {
        match bytes[index] {
            b':' if index + 1 == end || matches!(bytes[index + 1], b' ' | b'\t') => {
                let key = at..at + text[at..index].trim_end().len();
                return (!key.is_empty()).then_some((key, index));
            }
            b'#' if bytes[index - 1] == b' ' => return None,
            _ => index += 1,
        }
    }
    None
}

/// Past the closing `quote` of a quoted scalar read from `at`, if it closes
/// before `end`.
fn quoted_end(bytes: &[u8], mut at: usize, end: usize, quote: u8) -> Option<usize> {
    while at < end {
        let byte = bytes[at];
        if byte == b'\\' && quote == b'"' {
            at += 2;
        } else if byte == quote {
            // `''` is a quote inside a single-quoted scalar.
            if quote == b'\'' && bytes.get(at + 1) == Some(&b'\'') && at + 1 < end {
                at += 2;
            } else {
                return Some(at + 1);
            }
        } else {
            at += 1;
        }
    }
    None
}

fn word_end(bytes: &[u8], mut at: usize, end: usize) -> usize {
    while at < end && !matches!(bytes[at], b' ' | b'\t') {
        at += 1;
    }
    at
}

fn flow_word_end(bytes: &[u8], mut at: usize, end: usize) -> usize {
    while at < end && !matches!(bytes[at], b' ' | b'\t' | b',' | b']' | b'}') {
        at += 1;
    }
    at
}

/// Where a plain scalar inside a collection ends: at a separator, a closing
/// bracket, a key's colon or a comment.
fn flow_scalar_end(bytes: &[u8], mut at: usize, end: usize) -> usize {
    while at < end {
        match bytes[at] {
            b',' | b']' | b'}' | b'[' | b'{' => break,
            b':' if at + 1 == end || matches!(bytes[at + 1], b' ' | b',' | b']' | b'}') => break,
            b'#' if bytes[at - 1] == b' ' => break,
            _ => at += 1,
        }
    }
    at
}

fn scalar_kind(text: &str) -> TokenKind {
    match text {
        "true" | "false" | "null" | "~" | "True" | "False" | "Null" | "TRUE" | "FALSE" | "NULL" => {
            TokenKind::Constant
        }
        _ if is_number(text) => TokenKind::Number,
        _ => TokenKind::Plain,
    }
}

fn is_number(text: &str) -> bool {
    let digits = text.strip_prefix(['-', '+']).unwrap_or(text);
    if let Some(hex) = digits.strip_prefix("0x") {
        return !hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_hexdigit());
    }
    let mut seen_digit = false;
    let mut seen_dot = false;
    for byte in digits.bytes() {
        match byte {
            b'0'..=b'9' => seen_digit = true,
            b'.' if !seen_dot => seen_dot = true,
            _ => return false,
        }
    }
    seen_digit
}

/// A scalar without the quotes around it. Escapes stay as written: the
/// names compared here do not use them.
pub fn unquoted(text: &str) -> &str {
    let bytes = text.as_bytes();
    if bytes.len() >= 2 && matches!(bytes[0], b'"' | b'\'') && bytes[bytes.len() - 1] == bytes[0] {
        &text[1..text.len() - 1]
    } else {
        text
    }
}

/// Byte range of `range` without surrounding quotes.
pub fn unquoted_range(text: &str, range: &Range<usize>) -> Range<usize> {
    let bytes = text[range.clone()].as_bytes();
    if bytes.len() >= 2 && matches!(bytes[0], b'"' | b'\'') && bytes[bytes.len() - 1] == bytes[0] {
        range.start + 1..range.end - 1
    } else {
        range.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(scan: &Scan, mut entry: usize) -> String {
        let mut parts = Vec::new();
        loop {
            let found = &scan.entries[entry];
            parts.push(match found.kind {
                EntryKind::Key => scan.name(entry).to_string(),
                EntryKind::Item => "-".to_string(),
            });
            match found.parent {
                Some(parent) => entry = parent,
                None => break,
            }
        }
        parts.reverse();
        parts.join("/")
    }

    fn paths(text: &str) -> Vec<String> {
        let scan = Scan::new(text);
        (0..scan.entries.len())
            .map(|entry| path(&scan, entry))
            .collect()
    }

    #[test]
    fn keys_and_items_know_their_parents() {
        let text = "\
mode: rule
proxies:
  - name: a
    type: ss
  - name: b
proxy-groups:
- name: g
  proxies:
  - a
  - b
rules:
  - MATCH,g
";
        assert_eq!(
            paths(text),
            [
                "mode",
                "proxies",
                "proxies/-",
                "proxies/-/name",
                "proxies/-/type",
                "proxies/-",
                "proxies/-/name",
                "proxy-groups",
                "proxy-groups/-",
                "proxy-groups/-/name",
                "proxy-groups/-/proxies",
                "proxy-groups/-/proxies/-",
                "proxy-groups/-/proxies/-",
                "rules",
                "rules/-",
            ]
        );
        let scan = Scan::new(text);
        assert_eq!(scan.value(0), Some("rule"));
        assert_eq!(scan.value(scan.entries.len() - 1), Some("MATCH,g"));
    }

    #[test]
    fn a_long_line_is_read_in_one_pass() {
        // What follows a closed scalar is read on in a loop: a line's
        // length costs no stack, and no look back for where it starts.
        let text = format!(
            "a: {}\n- [{}]\n",
            "\"x\" ".repeat(60_000),
            "'y', ".repeat(60_000)
        );
        let scan = Scan::new(&text);
        assert_eq!(scan.tokens.len(), 2 + 60_000 + 3 + 2 * 60_000);
        assert_eq!(scan.entries.len(), 2 + 60_000);
    }

    #[test]
    fn flow_collections_have_keys_and_items() {
        let text = "\
proxies:
  - {name: \"a b\", type: ss, alpn: [h2, http/1.1]}
dns: {enable: true,
  nameserver: [1.1.1.1]}
mode: rule
";
        assert_eq!(
            paths(text),
            [
                "proxies",
                "proxies/-",
                "proxies/-/name",
                "proxies/-/type",
                "proxies/-/alpn",
                "proxies/-/alpn/-",
                "proxies/-/alpn/-",
                "dns",
                "dns/enable",
                "dns/nameserver",
                "dns/nameserver/-",
                "mode",
            ]
        );
        let scan = Scan::new(text);
        assert_eq!(scan.value(2), Some("a b"));
        assert_eq!(scan.value(3), Some("ss"));
        assert_eq!(scan.value(5), Some("h2"));
        assert_eq!(scan.value(8), Some("true"));
    }

    #[test]
    fn tokens_are_classified() {
        let text = "a: 12 # note\n\"b\": 'x'\nc: |\n  text: 1\nd: &x true\ne: *x\n";
        let scan = Scan::new(text);
        let kinds: Vec<(&str, TokenKind)> = scan
            .tokens
            .iter()
            .map(|token| (scan.str(&token.range), token.kind))
            .collect();
        assert_eq!(
            kinds,
            [
                ("a", TokenKind::Key(0)),
                (":", TokenKind::Punctuation),
                ("12", TokenKind::Number),
                ("# note", TokenKind::Comment),
                ("\"b\"", TokenKind::Key(1)),
                (":", TokenKind::Punctuation),
                ("'x'", TokenKind::Quoted),
                ("c", TokenKind::Key(2)),
                (":", TokenKind::Punctuation),
                ("|", TokenKind::Punctuation),
                ("text: 1", TokenKind::Block),
                ("d", TokenKind::Key(3)),
                (":", TokenKind::Punctuation),
                ("&x", TokenKind::Reference),
                ("true", TokenKind::Constant),
                ("e", TokenKind::Key(4)),
                (":", TokenKind::Punctuation),
                ("*x", TokenKind::Reference),
            ]
        );
        assert_eq!(scan.name(1), "b");
        assert_eq!(scan.value(1), Some("x"));
    }

    #[test]
    fn a_block_scalar_ends_at_the_next_key_of_its_mapping() {
        let text = "proxies:\n  - name: |\n      text: 1\n    type: ss\n  - |\n    text\n  - b\n";
        assert_eq!(
            paths(text),
            [
                "proxies",
                "proxies/-",
                "proxies/-/name",
                "proxies/-/type",
                "proxies/-",
                "proxies/-",
            ]
        );
        let scan = Scan::new(text);
        let blocks: Vec<&str> = scan
            .tokens
            .iter()
            .filter(|token| token.kind == TokenKind::Block)
            .map(|token| scan.str(&token.range))
            .collect();
        assert_eq!(blocks, ["text: 1", "text"]);
    }

    #[test]
    fn an_unclosed_bracket_ends_where_the_block_structure_resumes() {
        let text = "a: [1, 2\nb: 3\n";
        assert_eq!(paths(text), ["a", "a/-", "a/-", "b"]);
        let text = "a: \"open\nb: 3\n";
        assert_eq!(paths(text), ["a", "b"]);
    }

    #[test]
    fn urls_times_and_rules_are_not_keys() {
        let text = "u: http://a.example:80/x\nrules:\n  - DOMAIN,a:b,DIRECT\n  - 12:30\n";
        assert_eq!(paths(text), ["u", "rules", "rules/-", "rules/-"]);
    }

    #[test]
    fn the_parent_of_a_place_follows_the_lines_above() {
        let text = "proxies:\n  - name: a\n    \nmode: rule\n  \n- \n";
        let scan = Scan::new(text);
        assert_eq!(
            scan.parent_at(2, 4).map(|entry| path(&scan, entry)),
            Some("proxies/-".into())
        );
        assert_eq!(
            scan.parent_at(2, 2).map(|entry| path(&scan, entry)),
            Some("proxies".into())
        );
        assert_eq!(scan.parent_at(2, 0), None);
        assert_eq!(
            scan.parent_at(4, 2).map(|entry| path(&scan, entry)),
            Some("mode".into())
        );
        // Right of the dash the line opens, its item is the parent.
        let item = scan.parent_at(5, 2).expect("the item");
        assert_eq!(scan.entries[item].kind, EntryKind::Item);
        assert_eq!(scan.entries[item].line, 5);
    }

    #[test]
    fn lines_are_told_apart() {
        let text = "a: |\n  x\n\n  y\n# c\n\nb: 1";
        let scan = Scan::new(text);
        let kinds: Vec<LineKind> = scan.lines.iter().map(|line| line.kind).collect();
        let inside = LineKind::Inside {
            opener: 0,
            block: true,
        };
        assert_eq!(
            kinds,
            [
                LineKind::Content,
                inside,
                inside,
                inside,
                LineKind::Comment,
                LineKind::Blank,
                LineKind::Content,
            ]
        );
        assert_eq!(scan.line_of(0), 0);
        assert_eq!(scan.line_of(6), 1);
        assert_eq!(scan.line_of(text.len()), 6);
    }
}
