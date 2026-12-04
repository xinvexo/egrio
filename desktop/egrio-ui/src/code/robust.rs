//! Every question the text views ask runs on text as it is typed, inside a
//! native callback where a panic ends the app. These tests ask each of them
//! of texts cut and spliced at random, at every place in them.

use std::ops::Range;

use super::{
    complete, format, highlight, hover, indent, newline, outdent, toggle_comment, Edit, Folding,
    Step, Suggest, Unit,
};
use crate::text::{Lang, Text};

const SEEDS: &[&str] = &[
    "mixed-port: 7890\nmode: rule\nallow-lan: false\n\nproxies:\n  - name: 节点 😀\n    type: ss\n    server: 127.0.0.1\n    port: 8388\n    cipher: aes-128-gcm\n    password: password\n\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n      - 节点 😀\n      - DIRECT\n\nrules:\n  - MATCH,PROXY\n",
    "proxies:\n  - {name: \"a b\", type: trojan, alpn: [h2, http/1.1], sni: x}\n  - name: 'it''s'\n    type: hysteria2\n    up: 20 Mbps # fast\ndns: {enable: true,\n  nameserver: [1.1.1.1]}\nrule-providers:\n  ads: {url: x, behavior: domain}\nrules:\n- DOMAIN-SUFFIX,a.example,PROXY\n- AND,((DOMAIN,a),(NETWORK,udp)),DIRECT\n- \"GEOIP,CN,DIRECT,no-resolve\"\n",
    "# top\na:\n    # about b\n    b: |\n        line  one\n\n          indented\n    c: >-\n      folded\n    d: &anchor {x: 1}\n    e: *anchor\n    <<: *anchor\n---\n- - x\n  - y\n- \"k: v\":   1\n  z: !!str 2\n...\n",
    "hosts:\n  '*.example': 1.2.3.4\n  a.example: [1.1.1.1, '::1']\ntun:\n  route-exclude-address:\n  - 10.0.0.0/8\nproxy-groups:\n- name: g\n  proxies:\n  - a\n  -\n  - \n",
];

/// What typing puts in: the characters YAML reads, and wide ones.
const PIECES: &[&str] = &[
    ":", ": ", "- ", "-", "#", " #", "\"", "'", "[", "]", "{", "}", ",", "|", ">", "&a", "*a",
    "!t", "\n", "\n\n", "  ", " ", "\t", "名", "😀", "---", "? ", "<<", "\\", "\r\n", "a", "type",
    "MATCH", "0x1", "true", "~", "\u{feff}", "''", "\"\"", "|2", ">-\n",
];

struct Random(u64);

impl Random {
    fn next(&mut self) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as usize
    }

    fn below(&mut self, bound: usize) -> usize {
        self.next() % bound.max(1)
    }
}

/// The texts made from each seed: the unoptimized test build asks each of
/// them at every place, which is where the test's time goes.
const ROUNDS: usize = 120;

fn boundaries(text: &str) -> Vec<usize> {
    text.char_indices()
        .map(|(byte, _)| byte)
        .chain([text.len()])
        .collect()
}

fn mutated(random: &mut Random, text: &str) -> String {
    let mut text = text.to_string();
    for _ in 0..1 + random.below(4) {
        let places = boundaries(&text);
        let start = places[random.below(places.len())];
        if random.below(3) == 0 {
            let end = places[(places.partition_point(|place| *place < start) + random.below(12))
                .min(places.len() - 1)];
            text.replace_range(start..end, "");
        } else {
            text.insert_str(start, PIECES[random.below(PIECES.len())]);
        }
    }
    text
}

/// `edit` applied to `source`, with every place of it checked.
fn applied(source: &str, edit: &Edit, unit: Unit) -> String {
    let length = unit.length(source);
    assert!(
        edit.start <= edit.end && edit.end <= length,
        "{edit:?} of {source:?}"
    );
    let range = unit.to_bytes(source, &(edit.start..edit.end));
    let text = format!(
        "{}{}{}",
        &source[..range.start],
        edit.text,
        &source[range.end..]
    );
    assert!(
        edit.select.start <= edit.select.end && edit.select.end <= unit.length(&text),
        "{edit:?} of {source:?}"
    );
    text
}

fn ask_everything(source: &str, unit: Unit, random: &mut Random) {
    let text = Text(Lang::En);
    let length = unit.length(source);
    let shown = highlight(source, unit);
    assert_eq!(shown.length, length);
    assert_eq!(shown.line_starts.len(), shown.guides.len());
    assert!(
        shown.spans.iter().all(|span| span.start < span.end)
            && shown
                .spans
                .windows(2)
                .all(|pair| pair[0].end <= pair[1].start)
            && shown.spans.last().is_none_or(|span| span.end <= length),
        "spans of {source:?}"
    );
    let lines = shown.line_starts.len();
    assert!(
        shown
            .folds
            .iter()
            .all(|fold| fold.line < fold.end && fold.end < lines)
            && shown.folds.windows(2).all(|pair| {
                pair[0].line < pair[1].line
                    && (pair[1].line > pair[0].end || pair[1].end <= pair[0].end)
            }),
        "regions of {source:?}"
    );
    let mut folding = Folding::default();
    folding.fold_all(&shown);
    let mut hidden = folding.hidden(&shown);
    assert!(
        rising(hidden.stretches(), length),
        "hidden text of {source:?}"
    );
    for place in 0..=length {
        for forward in [false, true] {
            let caret = hidden.caret(place, forward, length);
            assert!(
                caret <= length
                    && hidden
                        .stretches()
                        .iter()
                        .all(|range| caret <= range.start || caret > range.end),
                "the caret at {place} of {source:?}"
            );
        }
        // A selection's ends are where a caret may be, but for the end of a
        // text that ends hidden.
        let to = (place + random.below(30)).min(length);
        for step in [Step::Back, Step::Forward, Step::Point] {
            let selected = hidden.select(place..to, step, length);
            let shows = |end: usize| hidden.caret(end, false, length) == end;
            assert!(
                selected.start <= selected.end
                    && selected.end <= length
                    && shows(selected.start)
                    && (shows(selected.end) || (selected.end == length && !selected.is_empty())),
                "{selected:?} for {place}..{to} by {step:?} of {source:?}"
            );
        }
        hover(source, place, unit, text);
        for asked in [false, true] {
            if let Some(found) = complete(source, place, unit, asked) {
                assert!(
                    found.start <= place && place <= found.end && found.end <= length,
                    "{found:?} at {place} of {source:?}"
                );
                let mut list = Suggest::new(found, asked);
                for _ in 0..list.items().len() {
                    if let Some(accept) = list.accept(source, unit) {
                        applied(source, &accept.edit, unit);
                    }
                    list.step(1);
                }
            }
        }
        let end = (place + random.below(30)).min(length);
        let selections: [Range<usize>; 2] = [place..place, place..end];
        for selection in selections {
            applied(source, &newline(source, selection.clone(), unit), unit);
            for change in [indent, outdent, toggle_comment] {
                if let Some(edit) = change(source, selection.clone(), unit) {
                    applied(source, &edit, unit);
                }
            }
        }
    }
    // The folded regions through an edit: the ones left are regions of the
    // text it made.
    let start = random.below(length + 1);
    let end = (start + random.below(40)).min(length);
    let edit = newline(source, start..end, unit);
    let after = highlight(&applied(source, &edit, unit), unit);
    folding.edit(&shown, &edit, &after);
    for line in 0..after.line_starts.len() {
        assert!(
            !folding.folded(line) || after.fold_at(line).is_some(),
            "{edit:?} of {source:?}"
        );
    }
    // What the text view hides through the same edit: it follows the change
    // before the text is read, and then shows and hides stretches of the
    // text the edit made.
    hidden.replace(edit.start..edit.end, unit.length(&edit.text));
    assert!(
        rising(hidden.stretches(), after.length),
        "hidden text through {edit:?} of {source:?}"
    );
    if let Some(range) = hidden.update(folding.hidden(&after)) {
        assert!(range.start < range.end && range.end <= after.length);
    }
    assert_eq!(hidden, folding.hidden(&after));
    if let Some(formatted) = format(source) {
        assert_eq!(
            format(&formatted).as_deref(),
            Some(formatted.as_str()),
            "formatting {source:?} twice"
        );
    }
}

#[test]
fn no_half_typed_text_breaks_a_question() {
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    for seed in SEEDS {
        ask_everything(seed, Unit::Utf16, &mut random);
        ask_everything(seed, Unit::Chars, &mut random);
        for round in 0..ROUNDS {
            let text = mutated(&mut random, seed);
            let unit = if round % 2 == 0 {
                Unit::Utf16
            } else {
                Unit::Chars
            };
            ask_everything(&text, unit, &mut random);
        }
    }
}

/// Whether the stretches hold text, rise without touching and lie in a text
/// `length` long.
fn rising(stretches: &[Range<usize>], length: usize) -> bool {
    stretches.iter().all(|range| range.start < range.end)
        && stretches
            .windows(2)
            .all(|pair| pair[0].end <= pair[1].start)
        && stretches.last().is_none_or(|range| range.end <= length)
}
