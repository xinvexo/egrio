//! The rules page: the active profile's rules in one table filling the page:
//! the type, the content (for a rule set its name and how many entries it
//! has), the outbound, and how many connections the rule matched since the
//! app started. A filter narrows the table; double-clicking a rule edits it
//! in a dialog; with no filter, dragging rows reorders the rules; the
//! selected rules can be deleted. The toolbar tests where a destination
//! would go, updates the rule sets and resets the counts.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use egrio_core::{
    NativeCoreState, RouteEvaluation, RouteMatchKind, RouteRule, RuleKind, RuleSetBehavior,
    TrafficPolicyMode,
};
use egrio_desktop::profile_source::RuleProviderSource;
use egrio_desktop::profile_store::{
    ProfileInventory, ProfileRuleList, RuleSetDefinition, RuleSetSourceInput, SavedRuleProvider,
};

use super::form::{actions, choice, flag, labelled};
use crate::code::schema;
use crate::format;
use crate::msg::{Msg, RulesMsg};
use crate::node::TableRows;
use crate::node::{
    badge, button, caption, card, column, heading, icon_button, list_card, paragraph, placeholder,
    popover, row, scroll, search_field, spacer, table, text_field, ButtonKey, ButtonStyle, Cell,
    Column, ColumnAlign, ColumnWidth, Handler, Icon, Node, Row, Selection, Table, TextStyle, Tone,
};
use crate::state::{Remote, State};
use crate::text::{Lang, Text};

const DIALOG_WIDTH: f64 = 480.0;
const FIELD_GAP: f64 = 12.0;
const INLINE_LIST_HEIGHT: f64 = 108.0;
const INLINE_LIST_INSET: f64 = 8.0;

/// Common GEOIP country codes.
const COUNTRIES: [&str; 14] = [
    "CN", "US", "JP", "KR", "HK", "TW", "SG", "RU", "GB", "DE", "FR", "NL", "AU", "CA",
];

const NETWORKS: [&str; 2] = ["tcp", "udp"];
const RULE_SET_BEHAVIORS: [&str; 3] = ["domain", "ipcidr", "classical"];
const RULE_SET_SOURCES: [&str; 3] = ["http", "file", "inline"];

/// What the page keeps: the active profile's rules as last read, the
/// filter, the selection, the counts and the route test, and the rows built
/// for the last render, reused while nothing they show changed.
#[derive(Debug)]
pub struct RulesPage {
    list: Remote<Rc<ProfileRuleList>>,
    /// The places of the list's rules in the order shown while a reorder
    /// is being saved; the file's order otherwise.
    order: Option<Vec<usize>>,
    /// Counts the reads and the changes made in place, which tells the memo
    /// the list changed.
    revision: u64,
    pub filter: String,
    /// The selected rules' ids.
    pub selected: Vec<String>,
    /// Connections matched, by the rule as written, for the listed profile.
    hits: Rc<HashMap<String, u64>>,
    hits_revision: u64,
    /// A change to the rules is being saved: deleting or reordering.
    pub saving: bool,
    pub refreshing: bool,
    pub route: RouteTest,
    memo: RefCell<Option<RulesMemo>>,
}

#[derive(Debug)]
struct RulesMemo {
    key: MemoKey,
    places: Rc<[usize]>,
    rows: TableRows,
}

#[derive(Debug, Clone, PartialEq)]
struct MemoKey {
    revision: u64,
    hits: u64,
    filter: String,
    lang: Lang,
}

/// The route test's panel: what to test, whether a test runs, and the last
/// one, kept until the next.
#[derive(Debug, Clone)]
pub struct RouteTest {
    pub target: String,
    pub running: bool,
    pub result: Option<(String, Result<RouteEvaluation, String>)>,
}

impl Default for RulesPage {
    fn default() -> Self {
        Self {
            list: Remote::Loading,
            order: None,
            revision: 0,
            filter: String::new(),
            selected: Vec::new(),
            hits: Rc::default(),
            hits_revision: 0,
            saving: false,
            refreshing: false,
            route: RouteTest {
                target: "google.com".into(),
                running: false,
                result: None,
            },
            memo: RefCell::new(None),
        }
    }
}

impl RulesPage {
    /// Gives back the rows built for the last render; the next builds them.
    pub fn forget_rows(&mut self) {
        *self.memo.get_mut() = None;
    }

    /// Releases the cached rule list, hit counts and rendered rows while the
    /// main window is closed; reopening the rules page reads them again.
    pub fn release(&mut self) {
        self.list = Remote::Loading;
        self.order = None;
        self.selected.clear();
        self.hits = Rc::default();
        *self.memo.get_mut() = None;
        self.revision += 1;
    }

    pub fn list(&self) -> &Remote<Rc<ProfileRuleList>> {
        &self.list
    }

    /// The list for `profile_id`, if that is the one read.
    pub fn list_for(&self, profile_id: &str) -> Option<&Rc<ProfileRuleList>> {
        self.list
            .ready()
            .filter(|list| list.profile_id == profile_id)
    }

    /// A new read of the rules. A rule's id is its place in one version of
    /// the file, so a selection made in another version is dropped.
    pub fn set_list(&mut self, list: Remote<ProfileRuleList>) {
        let same_source = match (self.list.ready(), list.ready()) {
            (Some(old), Some(new)) => {
                old.profile_id == new.profile_id && old.source_revision == new.source_revision
            }
            _ => false,
        };
        if !same_source {
            self.selected.clear();
        }
        self.list = match list {
            Remote::Ready(list) => Remote::Ready(Rc::new(list)),
            Remote::Loading => Remote::Loading,
            Remote::Failed(error) => Remote::Failed(error),
        };
        self.order = None;
        self.revision += 1;
    }

    /// Shows the rules in their new order while the change is saved: the
    /// rows keep the ids of the file the page still holds.
    pub fn reorder(&mut self, order: &[String]) {
        if let Remote::Ready(list) = &self.list {
            self.order = Some(order.iter().filter_map(|id| list.place(id)).collect());
            self.revision += 1;
        }
    }

    pub fn set_hits(&mut self, hits: HashMap<String, u64>) -> bool {
        if hits != *self.hits {
            self.hits = Rc::new(hits);
            self.hits_revision += 1;
            return true;
        }
        false
    }

    pub fn has_hits(&self) -> bool {
        self.hits.values().any(|count| *count > 0)
    }
}

/// One editable row of an `inline` rule set's `payload` list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineEntryRow {
    pub id: u64,
    pub text: String,
}

/// What a `RULE-SET` rule configures for its `rule-providers` entry in the
/// rule dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSetDraft {
    /// Selected existing `rule-providers` key to reuse or update; `None` when
    /// creating a new rule set.
    pub existing: Option<String>,
    pub name: String,
    /// `"domain"`, `"ipcidr"`, or `"classical"`.
    pub behavior: String,
    /// `"http"`, `"file"`, or `"inline"`.
    pub source_kind: String,
    pub url: String,
    pub path: String,
    pub interval: String,
    pub inline_rows: Vec<InlineEntryRow>,
    next_inline_id: u64,
}

impl Default for RuleSetDraft {
    fn default() -> Self {
        Self::new()
    }
}

impl RuleSetDraft {
    pub fn new() -> Self {
        Self {
            existing: None,
            name: String::new(),
            behavior: RULE_SET_BEHAVIORS[0].into(),
            source_kind: RULE_SET_SOURCES[0].into(),
            url: String::new(),
            path: String::new(),
            interval: String::new(),
            inline_rows: vec![InlineEntryRow {
                id: 0,
                text: String::new(),
            }],
            next_inline_id: 1,
        }
    }

    pub fn from_provider(provider: &SavedRuleProvider) -> Self {
        let mut draft = Self {
            existing: Some(provider.name.clone()),
            name: provider.name.clone(),
            interval: provider
                .interval
                .map(|seconds| seconds.to_string())
                .unwrap_or_default(),
            ..Self::new()
        };
        if let Some(behavior) = provider
            .behavior
            .as_deref()
            .and_then(RuleSetBehavior::from_clash_text)
        {
            draft.behavior = behavior.as_clash_text().into();
        }
        match &provider.source {
            Some(RuleProviderSource::Http(url)) => draft.url = url.clone(),
            Some(RuleProviderSource::File(path)) => {
                draft.source_kind = "file".into();
                draft.path = path.clone();
            }
            Some(RuleProviderSource::Inline(entries)) => {
                draft.source_kind = "inline".into();
                draft.inline_rows = entries
                    .iter()
                    .zip(0..)
                    .map(|(entry, id)| InlineEntryRow {
                        id,
                        text: entry.to_owned(),
                    })
                    .collect();
                draft.next_inline_id = draft.inline_rows.len() as u64;
            }
            None => {}
        }
        draft
    }

    /// Ensures at least one editable row exists when switching to `inline`.
    pub fn ensure_inline_row(&mut self) {
        if self.inline_rows.is_empty() {
            self.inline_rows.push(InlineEntryRow {
                id: self.next_inline_id,
                text: String::new(),
            });
            self.next_inline_id += 1;
        }
    }

    pub fn add_inline_row(&mut self) {
        self.inline_rows.insert(
            0,
            InlineEntryRow {
                id: self.next_inline_id,
                text: String::new(),
            },
        );
        self.next_inline_id += 1;
    }

    pub fn remove_inline_row(&mut self, id: u64) {
        self.inline_rows.retain(|row| row.id != id);
    }

    /// Updates row `id`; pasting multiple lines expands them into distinct rows
    /// while preserving commas inside `classical` rules.
    pub fn set_inline_row(&mut self, id: u64, value: String) {
        let Some(pos) = self.inline_rows.iter().position(|row| row.id == id) else {
            return;
        };
        if value.contains('\n') || value.contains('\r') {
            let lines: Vec<&str> = value
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .collect();
            if lines.is_empty() {
                self.inline_rows[pos].text.clear();
                return;
            }
            self.inline_rows[pos].text = lines[0].to_owned();
            for (offset, line) in lines[1..].iter().enumerate() {
                let row = InlineEntryRow {
                    id: self.next_inline_id,
                    text: (*line).to_owned(),
                };
                self.next_inline_id += 1;
                self.inline_rows.insert(pos + 1 + offset, row);
            }
        } else {
            self.inline_rows[pos].text = value;
        }
    }

    pub fn inline_entries(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for row in &self.inline_rows {
            let trimmed = row.text.trim();
            if !trimmed.is_empty()
                && !trimmed.starts_with('#')
                && !out.iter().any(|existing| existing == trimmed)
            {
                out.push(trimmed.to_owned());
            }
        }
        out
    }

    fn parsed_interval(&self) -> Result<Option<u64>, ()> {
        match self.interval.trim() {
            "" => Ok(None),
            seconds => seconds
                .parse::<u64>()
                .ok()
                .filter(|&seconds| seconds > 0)
                .map(Some)
                .ok_or(()),
        }
    }

    pub fn complete(&self) -> bool {
        let name = self.name.trim();
        !name.is_empty()
            && !name.contains(',')
            && RULE_SET_BEHAVIORS.contains(&self.behavior.as_str())
            && match self.source_kind.as_str() {
                "http" => !self.url.trim().is_empty() && self.parsed_interval().is_ok(),
                "file" => !self.path.trim().is_empty(),
                "inline" => self
                    .inline_rows
                    .iter()
                    .any(|row| !row.text.trim().is_empty() && !row.text.trim().starts_with('#')),
                _ => false,
            }
    }

    pub fn to_definition(&self) -> Result<RuleSetDefinition, egrio_desktop::user_error::UserError> {
        use egrio_desktop::user_error::UserError;
        let entries;
        let source = match self.source_kind.as_str() {
            "http" => {
                let interval = self
                    .parsed_interval()
                    .map_err(|()| UserError::RuleSetIntervalZero)?;
                RuleSetSourceInput::Http {
                    url: &self.url,
                    interval,
                }
            }
            "file" => RuleSetSourceInput::File { path: &self.path },
            "inline" => {
                entries = self.inline_entries();
                RuleSetSourceInput::Inline { entries: &entries }
            }
            other => return Err(UserError::UnsupportedRuleSetSource(other.to_owned())),
        };
        RuleSetDefinition::parse(self.existing.as_deref(), &self.name, &self.behavior, source)
    }
}

/// The dialog's draft of a new rule or of a change to one.
#[derive(Debug, Clone, PartialEq)]
pub struct RuleDraft {
    pub profile_id: String,
    /// The version of the file the draft is based on.
    pub source_revision: String,
    /// The rule changed, `None` for a new one.
    pub rule_id: Option<String>,
    /// Rule-set name the edited `RULE-SET` rule originally referenced, kept
    /// in the selector after "New rule set" even when incomplete or undeclared.
    pub original_rule_set: Option<String>,
    /// Written in capitals, as Clash configurations do.
    pub kind: String,
    pub payload: String,
    pub rule_set: RuleSetDraft,
    pub outbound: String,
    pub no_resolve: bool,
}

impl RuleDraft {
    pub fn new(list: &ProfileRuleList) -> Self {
        Self {
            profile_id: list.profile_id.clone(),
            source_revision: list.source_revision.clone(),
            rule_id: None,
            original_rule_set: None,
            kind: "DOMAIN-SUFFIX".into(),
            payload: String::new(),
            rule_set: RuleSetDraft::new(),
            outbound: "DIRECT".into(),
            no_resolve: false,
        }
    }

    /// A change to the rule at `place` of the list, if it has one there.
    pub fn edit(list: &ProfileRuleList, place: usize) -> Option<Self> {
        let rule = list.rules.get(place)?;
        let kind = list.kind(place)?;
        let payload = rule.payload.unwrap_or_default().to_string();
        let (original_rule_set, rule_set) = if kind == "RULE-SET" {
            let name = payload.trim();
            let orig = (!name.is_empty()).then(|| name.to_owned());
            let draft = match list
                .rule_providers
                .iter()
                .find(|provider| provider.name == name)
            {
                Some(provider) => RuleSetDraft::from_provider(provider),
                None => RuleSetDraft {
                    existing: orig.clone(),
                    name: name.to_owned(),
                    ..RuleSetDraft::new()
                },
            };
            (orig, draft)
        } else {
            (None, RuleSetDraft::new())
        };
        Some(Self {
            profile_id: list.profile_id.clone(),
            source_revision: list.source_revision.clone(),
            rule_id: Some(ProfileRuleList::rule_id(place)),
            original_rule_set,
            kind,
            payload,
            rule_set,
            outbound: rule.outbound.into(),
            no_resolve: rule.no_resolve,
        })
    }

    /// Another type: what was written for the old one means nothing for the
    /// new one, so a choice starts at its first option and text starts empty.
    pub fn set_kind(&mut self, kind: &str) {
        if self.kind == kind {
            return;
        }
        self.kind = kind.into();
        self.no_resolve = false;
        self.payload = match kind {
            "GEOIP" => COUNTRIES[0].into(),
            "NETWORK" => NETWORKS[0].into(),
            _ => String::new(),
        };
        if kind == "RULE-SET" {
            self.rule_set = RuleSetDraft::new();
        }
    }

    /// Starts a new rule set (`""`) or takes an existing/original
    /// `rule-providers` entry to name, change or rename.
    pub fn choose_rule_set(&mut self, selected: &str, provider: Option<&SavedRuleProvider>) {
        self.rule_set = if selected.is_empty() {
            RuleSetDraft::new()
        } else if let Some(provider) = provider {
            RuleSetDraft::from_provider(provider)
        } else {
            RuleSetDraft {
                existing: Some(selected.to_owned()),
                name: selected.to_owned(),
                ..RuleSetDraft::new()
            }
        };
        if !self.takes_no_resolve() {
            self.no_resolve = false;
        }
    }

    /// Whether the rule's match may first resolve a domain name to an IP
    /// address, which `no-resolve` skips.
    pub fn takes_no_resolve(&self) -> bool {
        match self.kind.as_str() {
            "GEOIP" | "IP-CIDR" | "IP-CIDR6" => true,
            "RULE-SET" => self.rule_set.behavior != "domain",
            _ => false,
        }
    }

    pub fn can_save(&self) -> bool {
        !self.outbound.trim().is_empty()
            && match self.kind.as_str() {
                "MATCH" => true,
                "RULE-SET" => self.rule_set.complete(),
                _ => !self.payload.trim().is_empty(),
            }
    }

    /// The content as saved: none for MATCH, the rule set's name for RULE-SET.
    pub fn saved_payload(&self) -> Option<String> {
        match self.kind.as_str() {
            "MATCH" => None,
            "RULE-SET" => {
                let name = self.rule_set.name.trim();
                (!name.is_empty()).then(|| name.to_string())
            }
            _ => {
                let payload = self.payload.trim();
                (!payload.is_empty()).then(|| payload.to_string())
            }
        }
    }
}

/// The rule sets a RULE-SET rule can name: those the file defines with
/// content to load.
pub fn provider_names(list: &ProfileRuleList) -> Vec<String> {
    list.rule_providers
        .iter()
        .filter(|provider| !provider.name.is_empty() && provider.source.is_some())
        .map(|provider| provider.name.clone())
        .collect()
}

/// What a rule can send traffic to: DIRECT and REJECT, the groups, then the
/// nodes, each once.
pub fn outbounds(inventory: Option<&ProfileInventory>) -> Vec<String> {
    let mut names = vec!["DIRECT".to_string(), "REJECT".to_string()];
    if let Some(inventory) = inventory {
        let mut seen: HashSet<&str> =
            HashSet::with_capacity(2 + inventory.groups.len() + inventory.proxies.len());
        seen.insert("DIRECT");
        seen.insert("REJECT");
        let more = inventory
            .groups
            .iter()
            .map(|group| group.name.as_str())
            .chain(inventory.proxies.iter().map(|node| node.name.as_str()));
        for name in more {
            if seen.insert(name) {
                names.push(name.to_string());
            }
        }
    }
    names
}

/// A rule's outbound in the color that tells what it does: muted for
/// DIRECT, red for REJECT, the accent for a proxy.
pub fn outbound_tone(outbound: &str) -> Tone {
    match outbound.trim().to_ascii_uppercase().as_str() {
        "DIRECT" => Tone::Muted,
        "REJECT" | "REJECT-DROP" | "BLOCK" => Tone::Danger,
        _ => Tone::Accent,
    }
}

/// Every word is in the rule's type, content, outbound, or where/what its
/// rule set loads.
fn matches(
    kind: &str,
    rule: &RouteRule<'_>,
    provider: Option<&SavedRuleProvider>,
    terms: &[String],
    scratch: &mut String,
) -> bool {
    // Without a filter every rule shows, and nothing is put together to
    // search.
    if terms.is_empty() {
        return true;
    }
    let source = provider.and_then(|provider| provider.source.as_ref());
    let fields = [
        Some(kind),
        rule.payload,
        source.and_then(RuleProviderSource::location),
        source.map(RuleProviderSource::kind),
        Some(rule.outbound),
    ];
    terms.iter().all(|term| {
        fields
            .iter()
            .flatten()
            .any(|field| format::contains_case_insensitive(field, term, scratch))
            || matches!(
                source,
                Some(RuleProviderSource::Inline(entries))
                    if entries
                        .iter()
                        .any(|entry| format::contains_case_insensitive(entry, term, scratch))
            )
    })
}

/// One listed rule's row: `kind` is its type as the page shows it.
fn rule_row(
    key: String,
    kind: String,
    rule: &RouteRule<'_>,
    provider: Option<&SavedRuleProvider>,
    hits: u64,
    unsupported: bool,
    text: Text,
) -> Row {
    let mut content = vec![Cell::Text {
        text: rule.payload.unwrap_or("*").into(),
        tone: Tone::Default,
        mono: true,
    }];
    // A rule set shows its name and how much of its content is loaded; one
    // whose entry names nothing to load is marked unsupported below.
    if let Some(provider) = provider {
        let entries = |count: i64| Cell::Badge {
            text: text.entry_count(count),
            tone: Tone::Success,
        };
        let not_loaded = |what: &str| Cell::Badge {
            text: what.into(),
            tone: Tone::Warning,
        };
        match (&provider.source, provider.fetched_at_unix) {
            (Some(RuleProviderSource::Inline(inline)), _) => {
                content.push(Cell::Badge {
                    text: text.inline_badge().into(),
                    tone: Tone::Muted,
                });
                content.push(entries(inline.len() as i64));
            }
            (Some(_), Some(_)) => content.push(entries(provider.entry_count.unwrap_or(0))),
            (Some(RuleProviderSource::Http(_)), None) => {
                content.push(not_loaded(text.not_fetched()))
            }
            (Some(RuleProviderSource::File(_)), None) => content.push(not_loaded(text.not_read())),
            (None, _) => {}
        }
    }
    if rule.no_resolve {
        content.push(Cell::Badge {
            text: "no-resolve".into(),
            tone: Tone::Muted,
        });
    }
    // The Core leaves the rule out: its type is not one it implements, or
    // its content is not what the type reads.
    if unsupported || provider.is_some_and(|provider| provider.source.is_none()) {
        content.push(Cell::Badge {
            text: text.unsupported_badge().into(),
            tone: Tone::Warning,
        });
    }
    Row {
        key,
        cells: vec![
            Cell::Text {
                text: kind,
                tone: Tone::Muted,
                mono: true,
            },
            Cell::Inline(content),
            Cell::Badge {
                text: rule.outbound.into(),
                tone: outbound_tone(rule.outbound),
            },
            Cell::Number(hits.to_string()),
        ],
    }
}

/// The rows of the rules the filter lets through, in the file's order.
fn rows(page: &RulesPage, list: &Rc<ProfileRuleList>, lang: Lang) -> TableRows {
    let key = MemoKey {
        revision: page.revision,
        hits: page.hits_revision,
        filter: page.filter.clone(),
        lang,
    };
    let mut memo = page.memo.borrow_mut();
    if let Some(cached) = memo.as_ref() {
        if cached.key == key {
            return cached.rows.clone();
        }
    }
    let list = Rc::clone(list);
    let providers: HashMap<String, usize> = list
        .rule_providers
        .iter()
        .enumerate()
        .map(|(index, provider)| (provider.name.clone(), index))
        .collect();
    let provider = move |rule: &RouteRule<'_>| {
        (rule.kind == RuleKind::RuleSet)
            .then(|| rule.payload.and_then(|name| providers.get(name).copied()))
            .flatten()
    };
    let places: Rc<[usize]> = match memo.as_ref() {
        Some(cached) if cached.key.revision == key.revision && cached.key.filter == key.filter => {
            cached.places.clone()
        }
        _ => {
            let terms = format::search_terms(&page.filter);
            let mut scratch = String::new();
            let visible = |place: &usize| {
                if terms.is_empty() {
                    return true;
                }
                let rule = list.rules.get(*place).expect("rule position");
                let kind = list.kind(*place).expect("rule kind");
                matches(
                    &kind,
                    &rule,
                    provider(&rule).map(|i| &list.rule_providers[i]),
                    &terms,
                    &mut scratch,
                )
            };
            match &page.order {
                Some(order) => order.iter().copied().filter(visible).collect(),
                None => (0..list.rules.len()).filter(visible).collect(),
            }
        }
    };
    let text = Text(lang);
    let hits = page.hits.clone();
    let rows = TableRows::indexed(
        places.clone(),
        ProfileRuleList::rule_id,
        ProfileRuleList::rule_index,
        move |place| {
            let rule = list.rules.get(place).expect("rule position");
            let hits = if hits.is_empty() {
                0
            } else {
                hits.get(&rule.text()).copied().unwrap_or(0)
            };
            rule_row(
                ProfileRuleList::rule_id(place),
                list.kind(place).expect("rule kind"),
                &rule,
                provider(&rule).map(|i| &list.rule_providers[i]),
                hits,
                list.unsupported.contains_key(&place),
                text,
            )
        },
    );
    *memo = Some(RulesMemo {
        key,
        places,
        rows: rows.clone(),
    });
    rows
}

/// The selected rules among `rows`. Every rule may be selected, so the
/// rows are looked up, not searched for each one.
fn selected_among(page: &RulesPage, rows: &TableRows) -> Vec<String> {
    rows.selected_indexes(&page.selected)
        .into_iter()
        .map(|i| rows.key(i).into_owned())
        .collect()
}

/// The selected rules of the active profile that the filter lets through:
/// what the page counts as selected, and so what deleting removes. A rule
/// selected before a filter hid it is not among them.
pub fn shown_selection(state: &State) -> Vec<String> {
    let page = &state.rules;
    let list = state
        .active_profile
        .ready()
        .and_then(Option::as_ref)
        .and_then(|profile| page.list_for(&profile.id));
    match list {
        Some(list) => selected_among(page, &rows(page, list, state.lang)),
        None => Vec::new(),
    }
}

fn columns(text: Text) -> Vec<Column> {
    let column = |title: &str, width, align| Column {
        title: title.into(),
        width,
        align,
        sortable: false,
    };
    vec![
        column(
            text.col_kind(),
            ColumnWidth::Fixed(124.0),
            ColumnAlign::Leading,
        ),
        column(
            text.col_payload(),
            ColumnWidth::Flexible { min: 200.0 },
            ColumnAlign::Leading,
        ),
        column(
            text.col_outbound(),
            ColumnWidth::Fixed(132.0),
            ColumnAlign::Leading,
        ),
        column(
            text.col_hits(),
            ColumnWidth::Fixed(64.0),
            ColumnAlign::Trailing,
        ),
    ]
}

/// The route test's panel: a field and its button, then where the last
/// test went and by which rule, or why it failed.
fn route_test(state: &State, profile_running: bool) -> Node {
    let text = state.text();
    let test = &state.rules.route;
    let mut children = vec![row(
        8.0,
        vec![
            text_field(
                test.target.clone(),
                text.route_target_placeholder(),
                true,
                |target| Msg::Rules(RulesMsg::RouteTarget(target)),
            )
            .grow(),
            button(text.run_test(), ButtonStyle::Primary)
                .key(ButtonKey::Return)
                .busy(test.running)
                .enabled(!test.target.trim().is_empty())
                .on_press(Msg::Rules(RulesMsg::TestRoute)),
        ],
    )];
    match &test.result {
        Some((_, Err(error))) => {
            children.push(paragraph(text.route_test_failed(error), Tone::Danger));
        }
        Some((target, Ok(evaluation))) => {
            let decision = &evaluation.decision;
            let rule = match (decision.matched_kind, decision.traffic_policy_mode) {
                (Some(kind), _) => match_kind_label(kind),
                (None, TrafficPolicyMode::Rule) => "MATCH",
                (None, TrafficPolicyMode::Global) => "GLOBAL",
                (None, TrafficPolicyMode::Direct) => "DIRECT",
            };
            let detail: Vec<String> = [
                Some(rule.to_string()),
                decision.matched_payload.clone(),
                evaluation.resolved_ip.map(|ip| ip.to_string()),
            ]
            .into_iter()
            .flatten()
            .collect();
            children.push(row(
                8.0,
                vec![
                    crate::node::text(target.clone(), TextStyle::Mono, Tone::Default),
                    caption("→"),
                    badge(
                        evaluation.resolved_outbound.clone(),
                        outbound_tone(&evaluation.resolved_outbound),
                    ),
                    spacer(),
                ],
            ));
            children.push(caption(detail.join(" · ")));
        }
        // A Core that isn't running answers from the saved profile.
        None if !profile_running => children.push(caption(text.route_test_saved())),
        None => {}
    }
    column(10.0, children).width(340.0)
}

/// The rule types as Clash spells them.
pub fn match_kind_label(kind: RouteMatchKind) -> &'static str {
    match kind {
        RouteMatchKind::Domain => "DOMAIN",
        RouteMatchKind::DomainSuffix => "DOMAIN-SUFFIX",
        RouteMatchKind::DomainKeyword => "DOMAIN-KEYWORD",
        RouteMatchKind::DomainRegex => "DOMAIN-REGEX",
        RouteMatchKind::GeoIp => "GEOIP",
        RouteMatchKind::GeoSite => "GEOSITE",
        RouteMatchKind::IpCidr => "IP-CIDR",
        RouteMatchKind::SrcIpCidr => "SRC-IP-CIDR",
        RouteMatchKind::DstPort => "DST-PORT",
        RouteMatchKind::SrcPort => "SRC-PORT",
        RouteMatchKind::ProcessName => "PROCESS-NAME",
        RouteMatchKind::ProcessPath => "PROCESS-PATH",
        RouteMatchKind::Network => "NETWORK",
        RouteMatchKind::And => "AND",
        RouteMatchKind::Or => "OR",
        RouteMatchKind::Not => "NOT",
        RouteMatchKind::RuleSet => "RULE-SET",
        RouteMatchKind::Match => "MATCH",
    }
}

pub fn view(state: &State) -> Node {
    let text = state.text();
    let profile = match &state.active_profile {
        Remote::Ready(Some(profile)) => profile,
        Remote::Ready(None) => {
            return card(vec![placeholder(text.nodes_no_profile(), None).grow()]).grow()
        }
        Remote::Loading => return card(vec![placeholder(text.loading(), None).grow()]).grow(),
        Remote::Failed(_) => {
            return card(vec![placeholder(text.fetch_failed(), None).grow()]).grow()
        }
    };
    let page = &state.rules;
    let list = page.list_for(&profile.id);
    let filtering = !page.filter.trim().is_empty();
    let (rows, empty) = match list {
        Some(list) => (
            rows(page, list, state.lang),
            if filtering {
                text.rules_no_match()
            } else {
                text.rules_empty()
            },
        ),
        None if matches!(page.list, Remote::Failed(_)) => {
            (TableRows::default(), text.fetch_failed())
        }
        None => (TableRows::default(), text.loading()),
    };
    let total = list.map_or(0, |list| list.rules.len());
    let shown = selected_among(page, &rows);
    let count = if shown.is_empty() {
        text.rule_count(total)
    } else {
        text.rules_selected(shown.len(), total)
    };
    let idle = list.is_some() && !page.saving;
    let loadable = list.is_some_and(|list| {
        list.rule_providers.iter().any(|provider| {
            provider
                .source
                .as_ref()
                .is_some_and(RuleProviderSource::is_remote_or_file)
        })
    });
    // The Core runs only the active profile.
    let profile_running = state
        .core
        .as_ref()
        .is_some_and(|core| core.state == NativeCoreState::Running);
    let toolbar = row(
        8.0,
        vec![
            search_field(page.filter.clone(), text.rules_filter(), |filter| {
                Msg::Rules(RulesMsg::Filter(filter))
            }),
            badge(count, Tone::Muted),
            spacer(),
            popover(
                text.test_route(),
                Some(Icon::Route),
                true,
                route_test(state, profile_running),
            ),
            icon_button(Icon::Refresh)
                .enabled(loadable)
                .busy(page.refreshing)
                .on_press(Msg::Rules(RulesMsg::RefreshProviders))
                .tooltip(Some(
                    if loadable {
                        text.refresh_providers()
                    } else {
                        text.no_rule_sets_to_update()
                    }
                    .into(),
                )),
            icon_button(Icon::ResetCount)
                .enabled(page.has_hits())
                .on_press(Msg::Rules(RulesMsg::ResetHits))
                .tooltip(Some(text.reset_hits().into())),
            icon_button(Icon::Add)
                .enabled(idle)
                .on_press(Msg::Rules(RulesMsg::Add))
                .tooltip(Some(text.add_rule().into())),
            icon_button(Icon::Delete)
                .enabled(idle && !shown.is_empty())
                .busy(page.saving)
                .on_press(Msg::Rules(RulesMsg::Delete))
                .tooltip(Some(if shown.is_empty() {
                    text.delete().into()
                } else {
                    text.delete_rules(shown.len())
                })),
        ],
    );
    // Reordering a part of the list would be ambiguous, so only the whole
    // list moves.
    let movable = idle && !filtering;
    let rules = table(Table {
        columns: columns(text),
        rows,
        header: true,
        row_height: 32.0,
        selection: Selection::Multiple,
        selected: shown,
        sort: None,
        empty: Some(empty.into()),
        on_select: Some(Handler::new(|keys| Msg::Rules(RulesMsg::Select(keys)))),
        on_activate: Some(Handler::new(|key| Msg::Rules(RulesMsg::Edit(key)))),
        on_sort: None,
        on_move: movable.then(|| Handler::new(|moved| Msg::Rules(RulesMsg::Move(moved)))),
    })
    .grow()
    .key(format!("rules:{}", profile.id));
    card(vec![toolbar, rules]).grow()
}

/// The dialog for a new rule or a change to one. For `RULE-SET` rules it
/// configures the `rule-providers` entry inline (and offers any existing
/// rule sets in the profile to reuse or edit in place); `no-resolve` is
/// enabled only for rule types and rule-set behaviors that may resolve names.
pub fn dialog(state: &State, draft: &RuleDraft, pending: bool) -> Node {
    let text = state.text();
    let list = state.rules.list_for(&draft.profile_id);
    let providers = list.map(|list| provider_names(list)).unwrap_or_default();
    let open = !pending;
    let half = (DIALOG_WIDTH - FIELD_GAP) / 2.0;

    // A new rule can be of any type the Core matches, the ones the editor
    // knows; MATCH takes no content. A rule of another type keeps its type
    // when edited.
    let kind = choice(
        schema::RULE_KINDS
            .iter()
            .map(|(kind, _)| (*kind).to_string())
            .collect(),
        &draft.kind,
        str::to_string,
        open,
        |kind| Msg::Rules(RulesMsg::DraftKind(kind)),
    );

    let title = if draft.rule_id.is_some() {
        text.edit_rule()
    } else {
        text.add_rule()
    };
    let mut rows = vec![heading(title)];

    if draft.kind == "RULE-SET" {
        if providers.is_empty() && draft.original_rule_set.is_none() {
            rows.push(labelled(text.field_kind(), kind).key("rule-kind-only"));
        } else {
            let mut source_options = vec![String::new()];
            for extra in [
                draft.original_rule_set.as_deref(),
                draft.rule_set.existing.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                if !extra.is_empty()
                    && !providers.iter().any(|provider| provider == extra)
                    && !source_options.iter().any(|option| option == extra)
                {
                    source_options.push(extra.to_owned());
                }
            }
            source_options.extend(providers);
            let source_choice = choice(
                source_options,
                draft.rule_set.existing.as_deref().unwrap_or(""),
                move |option| {
                    if option.is_empty() {
                        text.new_rule_set().into()
                    } else {
                        option.to_string()
                    }
                },
                open,
                |selected| Msg::Rules(RulesMsg::DraftRuleSetChoice(selected)),
            );
            rows.push(
                row(
                    FIELD_GAP,
                    vec![
                        labelled(text.field_kind(), kind).width(half),
                        labelled(text.field_rule_set_source(), source_choice).grow(),
                    ],
                )
                .key("rule-kind-with-source"),
            );
        }

        let rs = &draft.rule_set;
        let behavior_choice = choice(
            RULE_SET_BEHAVIORS
                .iter()
                .map(|behavior| (*behavior).to_string())
                .collect(),
            &rs.behavior,
            move |behavior| match behavior {
                "domain" => text.behavior_domain().into(),
                "ipcidr" => text.behavior_ipcidr().into(),
                "classical" => text.behavior_classical().into(),
                other => other.to_string(),
            },
            open,
            |behavior| Msg::Rules(RulesMsg::DraftRuleSetBehavior(behavior)),
        );
        rows.push(
            row(
                FIELD_GAP,
                vec![
                    labelled(
                        text.field_rule_set_name(),
                        text_field(
                            rs.name.clone(),
                            text.required_example("reject"),
                            open,
                            |name| Msg::Rules(RulesMsg::DraftRuleSetName(name)),
                        ),
                    )
                    .width(half),
                    labelled(text.field_behavior(), behavior_choice).grow(),
                ],
            )
            .key("rule-set-identity"),
        );

        let source_type_choice = choice(
            RULE_SET_SOURCES
                .iter()
                .map(|kind| (*kind).to_string())
                .collect(),
            &rs.source_kind,
            move |kind| match kind {
                "http" => text.source_http().into(),
                "file" => text.source_file().into(),
                "inline" => text.source_inline().into(),
                other => other.to_string(),
            },
            open,
            |kind| Msg::Rules(RulesMsg::DraftRuleSetType(kind)),
        );
        if rs.source_kind == "http" {
            rows.push(
                row(
                    FIELD_GAP,
                    vec![
                        labelled(text.field_source_type(), source_type_choice).width(half),
                        labelled(
                            text.field_interval(),
                            text_field(
                                rs.interval.clone(),
                                text.optional_example("86400"),
                                open,
                                |interval| Msg::Rules(RulesMsg::DraftRuleSetInterval(interval)),
                            ),
                        )
                        .grow(),
                    ],
                )
                .key("rule-set-source-http"),
            );
        } else {
            rows.push(
                labelled(text.field_source_type(), source_type_choice).key("rule-set-source-local"),
            );
        }

        let location = match rs.source_kind.as_str() {
            "file" => labelled(
                text.field_file_path(),
                row(
                    8.0,
                    vec![
                        text_field(
                            rs.path.clone(),
                            text.rule_set_path_placeholder(),
                            open,
                            |path| Msg::Rules(RulesMsg::DraftRuleSetPath(path)),
                        )
                        .grow(),
                        button(text.pick_file(), ButtonStyle::Secondary)
                            .enabled(open)
                            .on_press(Msg::Rules(RulesMsg::PickRuleSetFile)),
                    ],
                ),
            )
            .key("rule-set-file"),
            "inline" => {
                let entry_hint = text.inline_entry_placeholder(&rs.behavior);
                let item_rows: Vec<Node> = rs
                    .inline_rows
                    .iter()
                    .map(|entry| {
                        let id = entry.id;
                        row(
                            8.0,
                            vec![
                                text_field(
                                    entry.text.clone(),
                                    entry_hint.clone(),
                                    open,
                                    move |value| Msg::Rules(RulesMsg::SetInlineEntry(id, value)),
                                )
                                .grow(),
                                icon_button(Icon::Delete)
                                    .enabled(open)
                                    .on_press(Msg::Rules(RulesMsg::RemoveInlineEntry(id)))
                                    .tooltip(Some(text.inline_entry_remove().into())),
                            ],
                        )
                        .key(format!("inline-entry-{id}"))
                    })
                    .collect();
                let list_node = if item_rows.is_empty() {
                    placeholder(text.inline_entries_empty(), None)
                } else {
                    scroll(column(8.0, item_rows).padding(INLINE_LIST_INSET, INLINE_LIST_INSET))
                };
                column(
                    6.0,
                    vec![
                        row(
                            8.0,
                            vec![
                                caption(text.field_inline_entries()),
                                spacer(),
                                icon_button(Icon::Add)
                                    .enabled(open)
                                    .on_press(Msg::Rules(RulesMsg::AddInlineEntry))
                                    .tooltip(Some(text.inline_entry_add().into()))
                                    .key("inline-entry-add"),
                            ],
                        ),
                        list_card(list_node.height(INLINE_LIST_HEIGHT)),
                    ],
                )
                .key("rule-set-inline")
            }
            _ => labelled(
                text.field_url(),
                text_field(
                    rs.url.clone(),
                    text.required_example("https://example.com/rules.yaml"),
                    open,
                    |url| Msg::Rules(RulesMsg::DraftRuleSetUrl(url)),
                ),
            )
            .key("rule-set-url"),
        };
        rows.push(location);
    } else {
        rows.push(labelled(text.field_kind(), kind));
        let payload_choice = |options: Vec<String>, enabled: bool| {
            choice(
                options,
                &draft.payload,
                str::to_string,
                enabled && open,
                |payload| Msg::Rules(RulesMsg::DraftPayload(payload)),
            )
        };
        let payload_change = |payload| Msg::Rules(RulesMsg::DraftPayload(payload));
        let (payload_label, payload) = match draft.kind.as_str() {
            "MATCH" => (
                text.field_payload(),
                text_field("", text.field_not_used(), false, payload_change),
            ),
            "GEOIP" => (
                text.field_country(),
                payload_choice(COUNTRIES.iter().map(|code| (*code).into()).collect(), true),
            ),
            "NETWORK" => (
                text.field_network(),
                payload_choice(
                    NETWORKS.iter().map(|network| (*network).into()).collect(),
                    true,
                ),
            ),
            "PROCESS-NAME" | "PROCESS-PATH" => (
                text.field_payload(),
                row(
                    8.0,
                    vec![
                        text_field(
                            draft.payload.clone(),
                            text.payload_placeholder(&draft.kind),
                            open,
                            payload_change,
                        )
                        .grow(),
                        button(text.pick_file(), ButtonStyle::Secondary)
                            .enabled(open)
                            .on_press(Msg::Rules(RulesMsg::PickExecutable)),
                    ],
                ),
            ),
            _ => (
                text.field_payload(),
                text_field(
                    draft.payload.clone(),
                    text.payload_placeholder(&draft.kind),
                    open,
                    payload_change,
                ),
            ),
        };
        rows.push(labelled(payload_label, payload));
    }

    let inventory = state
        .inventory
        .for_profile(&draft.profile_id)
        .map(|inventory| &inventory.inventory);
    let outbound = choice(
        outbounds(inventory),
        &draft.outbound,
        str::to_string,
        open,
        |outbound| Msg::Rules(RulesMsg::DraftOutbound(outbound)),
    );
    let resolves = draft.takes_no_resolve();
    let no_resolve = flag(
        "no-resolve",
        draft.no_resolve && resolves,
        resolves && open,
        |on| Msg::Rules(RulesMsg::DraftNoResolve(on)),
    );
    rows.push(labelled(text.field_outbound(), outbound).key("rule-outbound"));
    rows.push(no_resolve.key("rule-no-resolve"));
    rows.push(
        actions(
            text,
            None,
            pending,
            draft.can_save(),
            Msg::Rules(RulesMsg::Save),
        )
        .key("rule-actions"),
    );
    column(14.0, rows).width(DIALOG_WIDTH)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::Kind;

    fn rule<'a>(kind: RuleKind, payload: Option<&'a str>, outbound: &'a str) -> RouteRule<'a> {
        RouteRule {
            kind,
            payload,
            outbound,
            no_resolve: false,
        }
    }

    fn list(rules: Vec<RouteRule<'_>>) -> ProfileRuleList {
        ProfileRuleList {
            profile_id: "p".into(),
            source_revision: "s1".into(),
            rules: rules.into(),
            unknown_kinds: HashMap::new(),
            unsupported: HashMap::new(),
            rule_providers: vec![
                SavedRuleProvider {
                    name: "ads".into(),
                    source: Some(RuleProviderSource::Http(
                        "https://example.com/ads.yaml".into(),
                    )),
                    behavior: Some("domain".into()),
                    interval: Some(86400),
                    fetched_at_unix: Some(1),
                    entry_count: Some(120),
                },
                SavedRuleProvider {
                    name: "cn".into(),
                    source: Some(RuleProviderSource::Http(
                        "https://example.com/cn.yaml".into(),
                    )),
                    behavior: Some("ipcidr".into()),
                    interval: None,
                    fetched_at_unix: None,
                    entry_count: None,
                },
                SavedRuleProvider {
                    name: "mine".into(),
                    source: Some(RuleProviderSource::File("~/rules/mine.yaml".into())),
                    behavior: Some("classical".into()),
                    interval: None,
                    fetched_at_unix: None,
                    entry_count: None,
                },
                SavedRuleProvider {
                    name: "custom".into(),
                    source: Some(RuleProviderSource::Inline(
                        ["+.corp.example", "10.0.0.0/8"].into_iter().collect(),
                    )),
                    behavior: Some("domain".into()),
                    interval: None,
                    fetched_at_unix: None,
                    entry_count: Some(2),
                },
                SavedRuleProvider {
                    name: "broken".into(),
                    source: None,
                    behavior: Some("domain".into()),
                    interval: None,
                    fetched_at_unix: None,
                    entry_count: None,
                },
            ],
        }
    }

    fn state_with(rules: Vec<RouteRule<'_>>) -> State {
        state_listing(list(rules))
    }

    fn state_listing(list: ProfileRuleList) -> State {
        let mut state = State::new(Lang::En);
        state.active_profile =
            Remote::Ready(Some(crate::latency::tests::profile_summary("p", "Profile")));
        state.rules.set_list(Remote::Ready(list));
        state
    }

    fn shown(state: &State) -> Table {
        let tree = view(state);
        match &tree.children[1].kind {
            Kind::Table(table) => table.clone(),
            other => panic!("the rules table, not {other:?}"),
        }
    }

    fn sample() -> Vec<RouteRule<'static>> {
        vec![
            rule(RuleKind::DomainSuffix, Some("google.com"), "Proxy"),
            rule(RuleKind::RuleSet, Some("ads"), "REJECT"),
            rule(RuleKind::RuleSet, Some("cn"), "DIRECT"),
            rule(RuleKind::Match, None, "Proxy"),
        ]
    }

    #[test]
    fn a_rule_shows_its_type_content_outbound_and_hits() {
        let mut state = state_with(sample());
        state.rules.set_hits(HashMap::from([(
            "DOMAIN-SUFFIX,google.com,Proxy".to_string(),
            7,
        )]));
        let table = shown(&state);
        let first = &table.rows.get(0).unwrap().cells;
        assert_eq!(
            first[0],
            Cell::Text {
                text: "DOMAIN-SUFFIX".into(),
                tone: Tone::Muted,
                mono: true
            }
        );
        assert_eq!(
            first[2],
            Cell::Badge {
                text: "Proxy".into(),
                tone: Tone::Accent
            }
        );
        assert_eq!(first[3], Cell::Number("7".into()));
        let Cell::Inline(ads) = &table.rows.get(1).unwrap().cells[1] else {
            panic!("a rule set shows its name and its entries");
        };
        assert_eq!(
            ads[0],
            Cell::Text {
                text: "ads".into(),
                tone: Tone::Default,
                mono: true
            }
        );
        assert_eq!(
            ads[1],
            Cell::Badge {
                text: "120 entries".into(),
                tone: Tone::Success
            }
        );
        let Cell::Inline(cn) = &table.rows.get(2).unwrap().cells[1] else {
            unreachable!()
        };
        assert_eq!(
            cn[0],
            Cell::Text {
                text: "cn".into(),
                tone: Tone::Default,
                mono: true
            }
        );
        assert_eq!(
            cn[1],
            Cell::Badge {
                text: "Not downloaded".into(),
                tone: Tone::Warning
            }
        );
        assert_eq!(
            table.rows.get(1).unwrap().cells[2],
            Cell::Badge {
                text: "REJECT".into(),
                tone: Tone::Danger
            }
        );
        assert_eq!(
            table.rows.get(3).unwrap().cells[1],
            Cell::Inline(vec![Cell::Text {
                text: "*".into(),
                tone: Tone::Default,
                mono: true
            }])
        );
    }

    /// Every rule set shows its name with its load state or entry count; one
    /// whose entry names nothing to load is marked unsupported and is not
    /// among those a rule's dialog offers.
    #[test]
    fn a_rule_set_shows_its_name_and_load_state() {
        assert_eq!(
            provider_names(&list(Vec::new())),
            ["ads", "cn", "mine", "custom"]
        );
        let state = state_with(vec![
            rule(RuleKind::RuleSet, Some("mine"), "Proxy"),
            rule(RuleKind::RuleSet, Some("custom"), "DIRECT"),
            rule(RuleKind::RuleSet, Some("broken"), "Proxy"),
        ]);
        let table = shown(&state);
        assert_eq!(
            table.rows.get(0).unwrap().cells[1],
            Cell::Inline(vec![
                Cell::Text {
                    text: "mine".into(),
                    tone: Tone::Default,
                    mono: true
                },
                Cell::Badge {
                    text: "Not read".into(),
                    tone: Tone::Warning
                },
            ])
        );
        assert_eq!(
            table.rows.get(1).unwrap().cells[1],
            Cell::Inline(vec![
                Cell::Text {
                    text: "custom".into(),
                    tone: Tone::Default,
                    mono: true
                },
                Cell::Badge {
                    text: "Inline".into(),
                    tone: Tone::Muted
                },
                Cell::Badge {
                    text: "2 entries".into(),
                    tone: Tone::Success
                },
            ])
        );
        assert_eq!(
            table.rows.get(2).unwrap().cells[1],
            Cell::Inline(vec![
                Cell::Text {
                    text: "broken".into(),
                    tone: Tone::Default,
                    mono: true
                },
                Cell::Badge {
                    text: "Unsupported".into(),
                    tone: Tone::Warning
                },
            ])
        );
    }

    /// A rule the Core leaves out is listed with the type it was written
    /// with and marked, and its dialog starts from that type.
    #[test]
    fn a_rule_the_core_leaves_out_is_marked_and_keeps_its_type() {
        let mut listed = list(vec![
            rule(RuleKind::Unknown, Some("13335"), "Proxy"),
            rule(RuleKind::Match, None, "DIRECT"),
        ]);
        listed.unknown_kinds.insert(0, "ip-asn".into());
        listed
            .unsupported
            .insert(0, "rule kind is not implemented".into());
        let state = state_listing(listed);
        let table = shown(&state);
        assert_eq!(
            table.rows.get(0).unwrap().cells[0],
            Cell::Text {
                text: "IP-ASN".into(),
                tone: Tone::Muted,
                mono: true
            }
        );
        assert_eq!(
            table.rows.get(0).unwrap().cells[1],
            Cell::Inline(vec![
                Cell::Text {
                    text: "13335".into(),
                    tone: Tone::Default,
                    mono: true
                },
                Cell::Badge {
                    text: "Unsupported".into(),
                    tone: Tone::Warning
                },
            ])
        );
        let Cell::Inline(kept) = &table.rows.get(1).unwrap().cells[1] else {
            unreachable!()
        };
        assert_eq!(kept.len(), 1, "a rule the Core applies has no mark");

        let Remote::Ready(list) = &state.rules.list else {
            unreachable!()
        };
        let draft = RuleDraft::edit(list, 0).expect("the rule is listed");
        assert_eq!(draft.kind, "IP-ASN");
        assert_eq!(draft.rule_id.as_deref(), Some("rule-0"));
    }

    #[test]
    fn the_filter_narrows_the_rules_and_stops_reordering() {
        let mut state = state_with(sample());
        assert!(shown(&state).on_move.is_some());
        state.rules.filter = "reject ADS".into();
        let table = shown(&state);
        let keys: Vec<_> = table.rows.keys().collect();
        assert_eq!(keys, ["rule-1"]);
        assert!(table.on_move.is_none(), "only the whole list moves");
        state.rules.filter = "example.com/cn".into();
        assert_eq!(
            shown(&state).rows.get(0).unwrap().key,
            "rule-2",
            "a rule set's link matches"
        );
    }

    /// Deleting removes what the page counts as selected: a rule selected
    /// before the filter hid it stays.
    #[test]
    fn a_selected_rule_the_filter_hides_is_not_among_those_to_delete() {
        let mut state = state_with(sample());
        state.rules.selected = vec!["rule-0".into(), "rule-1".into(), "rule-3".into()];
        assert_eq!(shown_selection(&state), ["rule-0", "rule-1", "rule-3"]);
        state.rules.filter = "ads".into();
        assert_eq!(shown_selection(&state), ["rule-1"]);
        assert_eq!(shown(&state).selected, ["rule-1"]);
        state.rules.filter = "nothing has this".into();
        assert!(shown_selection(&state).is_empty());
    }

    #[test]
    fn a_selection_made_in_another_version_of_the_file_is_dropped() {
        let mut state = state_with(sample());
        state.rules.selected = vec!["rule-1".into()];
        state.rules.set_list(Remote::Ready(list(sample())));
        assert_eq!(
            state.rules.selected,
            ["rule-1"],
            "the same version keeps it"
        );
        let mut changed = list(sample());
        changed.source_revision = "s2".into();
        state.rules.set_list(Remote::Ready(changed));
        assert!(state.rules.selected.is_empty());
    }

    #[test]
    fn rows_are_reused_until_what_they_show_changes() {
        let mut state = state_with(sample());
        let rows = |state: &State| shown(state).rows.clone();
        let first = rows(&state);
        assert!(first.identical(&rows(&state)));
        state.rules.set_hits(HashMap::new());
        assert!(first.identical(&rows(&state)), "the same counts");
        state
            .rules
            .set_hits(HashMap::from([("MATCH,Proxy".to_string(), 1)]));
        assert!(!first.identical(&rows(&state)));
    }

    #[test]
    fn a_rule_keeps_its_hits_when_another_is_added_ahead_of_it() {
        let mut state = state_with(sample());
        let hits = HashMap::from([
            ("DOMAIN-SUFFIX,google.com,Proxy".to_string(), 7),
            ("MATCH,Proxy".to_string(), 2),
        ]);
        state.rules.set_hits(hits);
        let counts = |state: &State| -> Vec<Cell> {
            shown(state)
                .rows
                .iter()
                .map(|row| row.cells[3].clone())
                .collect()
        };
        let number = |count: u64| Cell::Number(count.to_string());
        assert_eq!(counts(&state), [number(7), number(0), number(0), number(2)]);

        // A new rule goes first, and every rule after it takes the next
        // place in the file: an id is a place, not a rule.
        state.rules.set_list(Remote::Ready(list(vec![
            rule(RuleKind::Domain, Some("new.example"), "DIRECT"),
            rule(RuleKind::DomainSuffix, Some("google.com"), "Proxy"),
            rule(RuleKind::RuleSet, Some("ads"), "REJECT"),
            rule(RuleKind::RuleSet, Some("cn"), "DIRECT"),
            rule(RuleKind::Match, None, "Proxy"),
        ])));
        assert_eq!(
            counts(&state),
            [number(0), number(7), number(0), number(0), number(2)]
        );
    }

    #[test]
    fn a_reorder_shows_the_new_order_at_once() {
        let mut state = state_with(sample());
        let moved = ["rule-3", "rule-0", "rule-1", "rule-2"].map(String::from);
        state.rules.reorder(&moved);
        let keys = |state: &State| -> Vec<String> {
            shown(state)
                .rows
                .iter()
                .map(|row| row.key.clone())
                .collect()
        };
        // Each row keeps the id of the file the page still holds.
        assert_eq!(keys(&state), moved);
        assert_eq!(
            shown(&state).rows.get(0).unwrap().cells[0],
            Cell::Text {
                text: "MATCH".into(),
                tone: Tone::Muted,
                mono: true
            }
        );
        // The file as saved is read again, and shows in its own order.
        state.rules.set_list(Remote::Ready(list(sample())));
        assert_eq!(keys(&state), ["rule-0", "rule-1", "rule-2", "rule-3"]);
    }

    #[test]
    fn a_new_rule_can_be_of_every_type_the_core_matches() {
        fn first_select(node: &Node) -> Option<&crate::node::Select> {
            match &node.kind {
                Kind::Select(select) => Some(select),
                _ => node.children.iter().find_map(first_select),
            }
        }
        let state = state_with(sample());
        let tree = dialog(&state, &RuleDraft::new(&list(sample())), false);
        let types = first_select(&tree).expect("the type's menu");
        let known: Vec<&str> = schema::RULE_KINDS.iter().map(|(kind, _)| *kind).collect();
        assert_eq!(types.options, known);
        assert!(known.contains(&"GEOSITE"));
    }

    #[test]
    fn a_new_type_clears_what_was_written_for_the_old_one_and_configures_rule_sets_inline() {
        let rules = list(sample());
        let mut draft = RuleDraft::new(&rules);
        draft.payload = "google.com".into();
        draft.no_resolve = true;
        assert!(draft.can_save());
        draft.set_kind("GEOIP");
        assert_eq!((draft.payload.as_str(), draft.no_resolve), ("CN", false));
        draft.set_kind("RULE-SET");
        assert_eq!(draft.rule_set.existing, None);
        assert!(!draft.can_save(), "new rule set needs name and URL/path");
        draft.rule_set.name = "reject".into();
        draft.rule_set.url = "https://example.com/reject.yaml".into();
        assert!(draft.can_save());
        assert_eq!(draft.saved_payload().as_deref(), Some("reject"));
        assert!(
            !draft.takes_no_resolve(),
            "domain behavior rule sets do not resolve names"
        );
        draft.rule_set.behavior = "ipcidr".into();
        assert!(draft.takes_no_resolve());
        draft.rule_set.interval = "0".into();
        assert!(!draft.can_save(), "zero interval is invalid");
        draft.rule_set.interval = "86400".into();
        assert!(draft.can_save());

        // Choosing an existing provider populates its fields with bare names
        // (no prefix) in the selector.
        draft.choose_rule_set(
            "mine",
            rules.rule_providers.iter().find(|p| p.name == "mine"),
        );
        assert_eq!(draft.rule_set.existing.as_deref(), Some("mine"));
        assert_eq!(draft.rule_set.name, "mine");
        assert_eq!(draft.rule_set.source_kind, "file");
        assert_eq!(draft.rule_set.path, "~/rules/mine.yaml");
        assert_eq!(draft.rule_set.behavior, "classical");
        assert!(draft.can_save());

        let state = state_with(sample());
        let tree = dialog(&state, &draft, false);
        fn second_select(node: &Node) -> Vec<&crate::node::Select> {
            let mut out = Vec::new();
            if let Kind::Select(select) = &node.kind {
                out.push(select);
            }
            for child in &node.children {
                out.extend(second_select(child));
            }
            out
        }
        let selects = second_select(&tree);
        assert_eq!(
            selects[1].options,
            ["New rule set", "ads", "cn", "mine", "custom"],
            "existing rule sets appear as bare names without any prefix"
        );

        // `file` and `inline` modes omit the interval field and ignore stale
        // interval text; pasting multi-line text into an inline row expands it.
        draft.rule_set.interval = "not-a-number".into();
        assert!(
            draft.can_save(),
            "file rule sets do not validate or show an interval"
        );
        draft.rule_set.source_kind = "inline".into();
        draft
            .rule_set
            .set_inline_row(0, "+.one.example\nDOMAIN-SUFFIX,two.example\n".into());
        assert_eq!(
            draft.rule_set.inline_entries(),
            ["+.one.example", "DOMAIN-SUFFIX,two.example"]
        );
        assert!(draft.can_save());

        draft.set_kind("MATCH");
        assert!(draft.payload.is_empty() && draft.can_save());
        assert_eq!(draft.saved_payload(), None);
        draft.set_kind("DOMAIN");
        assert!(!draft.can_save(), "a domain rule needs its domain");
    }

    #[test]
    fn an_edit_starts_from_the_rule_in_capitals_and_populates_rule_set_fields() {
        let rules = list(sample());
        let draft = RuleDraft::edit(&rules, 1).expect("the rule is listed");
        assert_eq!(draft.kind, "RULE-SET");
        assert_eq!(draft.original_rule_set.as_deref(), Some("ads"));
        assert_eq!(draft.rule_set.existing.as_deref(), Some("ads"));
        assert_eq!(draft.rule_set.name, "ads");
        assert_eq!(draft.rule_set.behavior, "domain");
        assert_eq!(draft.rule_set.source_kind, "http");
        assert_eq!(draft.rule_set.url, "https://example.com/ads.yaml");
        assert_eq!(draft.rule_set.interval, "86400");
        assert_eq!(draft.saved_payload().as_deref(), Some("ads"));
        assert_eq!(draft.rule_id.as_deref(), Some("rule-1"));
        assert!(RuleDraft::edit(&rules, 4).is_none());

        // Editing a rule whose provider is incomplete (`broken`) or undeclared
        // (`gone`) keeps "New rule set" first and preserves the original entry
        // in the selector across switching to "New rule set" and back.
        let mut custom_list = list(vec![
            rule(RuleKind::RuleSet, Some("broken"), "REJECT"),
            rule(RuleKind::RuleSet, Some("gone"), "REJECT"),
        ]);
        custom_list.rule_providers.push(SavedRuleProvider {
            name: String::new(),
            source: Some(RuleProviderSource::Http(
                "https://example.com/empty.yaml".into(),
            )),
            behavior: Some("domain".into()),
            interval: None,
            fetched_at_unix: None,
            entry_count: None,
        });
        assert!(!provider_names(&custom_list).iter().any(String::is_empty));

        let mut state = state_with(Vec::new());
        state.rules.set_list(Remote::Ready(custom_list.clone()));

        let mut broken_draft = RuleDraft::edit(&custom_list, 0).unwrap();
        assert_eq!(broken_draft.original_rule_set.as_deref(), Some("broken"));
        assert_eq!(broken_draft.rule_set.existing.as_deref(), Some("broken"));
        fn collect_selects(node: &Node) -> Vec<&crate::node::Select> {
            let mut out = Vec::new();
            if let Kind::Select(select) = &node.kind {
                out.push(select);
            }
            for child in &node.children {
                out.extend(collect_selects(child));
            }
            out
        }
        let tree = dialog(&state, &broken_draft, false);
        assert_eq!(
            collect_selects(&tree)[1].options,
            ["New rule set", "broken", "ads", "cn", "mine", "custom"]
        );
        broken_draft.choose_rule_set("", None);
        assert_eq!(broken_draft.rule_set.existing, None);
        assert!(broken_draft.rule_set.name.is_empty());
        let tree_after_new = dialog(&state, &broken_draft, false);
        assert_eq!(
            collect_selects(&tree_after_new)[1].options,
            ["New rule set", "broken", "ads", "cn", "mine", "custom"]
        );

        let mut gone_draft = RuleDraft::edit(&custom_list, 1).unwrap();
        assert_eq!(gone_draft.original_rule_set.as_deref(), Some("gone"));
        assert_eq!(gone_draft.rule_set.existing.as_deref(), Some("gone"));
        gone_draft.choose_rule_set("", None);
        gone_draft.choose_rule_set("gone", None);
        assert_eq!(gone_draft.rule_set.existing.as_deref(), Some("gone"));
        assert_eq!(gone_draft.rule_set.name, "gone");
    }

    #[test]
    fn outbounds_offer_the_built_ins_then_groups_then_nodes_once() {
        let inventory = crate::latency::tests::inventory(
            vec![crate::latency::tests::node("HK")],
            vec![crate::latency::tests::group("Proxy", "select", &["HK"])],
        );
        assert_eq!(
            outbounds(Some(&inventory)),
            ["DIRECT", "REJECT", "Proxy", "HK"]
        );
        assert_eq!(outbounds(None), ["DIRECT", "REJECT"]);
    }

    #[test]
    fn rule_dialog_placeholders_mark_required_and_unused_payloads() {
        fn first_field_placeholder(node: &Node) -> Option<String> {
            match &node.kind {
                Kind::TextField(field) => Some(field.placeholder.clone()),
                _ => node.children.iter().find_map(first_field_placeholder),
            }
        }
        let state = state_with(sample());
        let rules = list(sample());
        let mut draft = RuleDraft::new(&rules);
        assert_eq!(
            first_field_placeholder(&dialog(&state, &draft, false)).as_deref(),
            Some("Required, e.g. google.com")
        );
        draft.set_kind("PROCESS-PATH");
        assert_eq!(
            first_field_placeholder(&dialog(&state, &draft, false)).as_deref(),
            Some("Required, full path")
        );
        draft.set_kind("MATCH");
        assert_eq!(
            first_field_placeholder(&dialog(&state, &draft, false)).as_deref(),
            Some("Not used")
        );
        draft.set_kind("CUSTOM-KIND");
        assert_eq!(
            first_field_placeholder(&dialog(&state, &draft, false)).as_deref(),
            Some("Required")
        );
    }

    #[test]
    fn hit_count_updates_keep_indexed_order_and_old_snapshots() {
        let rules_list = Rc::new(list(sample()));
        let mut page = RulesPage::default();
        page.set_list(Remote::Ready((*rules_list).clone()));
        let before = rows(&page, &rules_list, Lang::En);
        assert!(before.len() >= 2);
        let first_key = rules_list.rules.get(0).unwrap().text();
        assert!(page.set_hits(HashMap::from([(first_key, 7)])));
        let after = rows(&page, &rules_list, Lang::En);
        assert!(before.same_indexed_order(&after));
        assert_eq!(
            before.get(0).unwrap().cells.last(),
            Some(&Cell::Number("0".into()))
        );
        assert_eq!(
            after.get(0).unwrap().cells.last(),
            Some(&Cell::Number("7".into()))
        );
        for index in 1..before.len() {
            assert_eq!(before.get(index), after.get(index));
        }
    }
}
