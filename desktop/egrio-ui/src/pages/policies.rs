//! The policies page: what traffic goes through, and choosing it. A rail of
//! cards at the right names what can be shown: in Global mode the global
//! outbound first, then each policy group with the member it uses and its
//! latency. The rest of the page shows the shown entry's members as tiles.
//! Over the tiles and over the rail a caption names them and counts them;
//! at the end of the tiles' row is the edit of the shown group, at the end
//! of the rail's the new group, both in a dialog ([`super::entry_form`]).
//! Pressing a member chooses it where the entry makes a choice (a Select
//! group's member, the global outbound) and marks it with a check; pressing
//! a card shows its entry. A tile's latency, on a member or a card, is a
//! button of its own that tests it, a card's everything its entry lists. A
//! group tile shows the member it uses. A group's member and a group's card
//! are dragged to another place of their lists, which puts the profile's in
//! that order and chooses nothing; the global outbound's card and members
//! keep their places. A profile without groups has, out of Global mode, only
//! the new group to offer.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use egrio_core::TrafficPolicyMode;
use egrio_desktop::profile_store::{
    ProfileInventory, SavedPolicyGroup, SavedProfileSummary, SavedProxyNode,
};

use super::nodes::{
    self, movable, node_tile, plain_tile, test_button, Reading, TILE_HEIGHT, TILE_MIN_WIDTH,
};
use crate::inventory::Inventory;
use crate::latency::{testable, Probe, Tested};
use crate::msg::{Msg, PoliciesMsg};
use crate::node::{
    caption, card, column, icon_button, placeholder_with_action, row, spacer, stack, tiles, Axis,
    CrossAlign, Handler, Icon, Node, Tile, Tiles,
};
use crate::order::Move;
use crate::state::State;
use crate::text::{Lang, Text};

/// The rail's width; its cards are one to a row.
const RAIL_WIDTH: f64 = 220.0;

/// What the list offers.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Entry {
    /// Global mode's outbound: the groups and the nodes the Core can use.
    Global,
    /// A policy group, by its id.
    Group(String),
}

impl Entry {
    /// Its key in the list, which the interface remembers.
    pub fn key(&self) -> String {
        match self {
            Entry::Global => "global".into(),
            Entry::Group(id) => format!("group:{id}"),
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        match key {
            "global" => Some(Entry::Global),
            _ => key
                .strip_prefix("group:")
                .filter(|id| !id.is_empty())
                .map(|id| Entry::Group(id.into())),
        }
    }
}

/// A Select group's choice, or its first member before one is made.
pub fn chosen<'a>(
    selections: &'a HashMap<String, String>,
    group: &'a SavedPolicyGroup,
) -> Option<&'a str> {
    selections
        .get(&group.id)
        .filter(|chosen| group.members.contains(chosen))
        .or(group.members.first())
        .map(String::as_str)
}

/// A Select group's member as the controls show it: the one a running
/// change chooses, from the click on, else its choice.
fn shown_choice<'a>(
    state: &'a State,
    selections: &'a HashMap<String, String>,
    group: &'a SavedPolicyGroup,
) -> Option<&'a str> {
    state
        .choosing(&group.id)
        .or_else(|| chosen(selections, group))
}

/// The member a group uses, as the controls show it: a Select group's
/// choice, and for a group that chooses one itself the member the running
/// Core reports. Without a Core serving the profile only a Select group has
/// one, since nothing is dialling through the others.
pub fn member_in_use<'a>(
    state: &'a State,
    inventory: &'a Inventory,
    group: &'a SavedPolicyGroup,
) -> Option<&'a str> {
    if group.kind == "select" {
        return shown_choice(state, &inventory.selections, group);
    }
    inventory
        .automatic
        .get(&group.id)
        .map(String::as_str)
        .filter(|member| group.members.iter().any(|declared| declared == member))
}

/// What the policies page keeps: the entry the user chose to see, and the
/// cards and tiles built for the last render, reused while nothing they
/// show changed and updated incrementally across latency ticks.
#[derive(Debug, Default)]
pub struct PoliciesPage {
    /// The entry the user chose, by its key; one the rail no longer has
    /// gives way to the first that fits.
    pub shown: Option<String>,
    /// The group to show once the profile lists it, by its name: one the
    /// dialog added or renamed, whose id follows its name.
    pub show_named: Option<String>,
    memo: RefCell<Option<CachedPolicies>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MemberStamp {
    Node(Option<Probe>),
    Aggregate(bool, Option<Reading>),
}

#[derive(Debug)]
struct CachedPolicies {
    key: MemoKey,
    cards: Rc<Vec<Rc<Tile>>>,
    card_stamps: Vec<(bool, Option<Reading>)>,
    members: Rc<Vec<Rc<Tile>>>,
    member_stamps: Vec<MemberStamp>,
}

/// What the cards and the tiles are built from: the inventory and the test
/// results, by the counts of their changes, and what the controls show.
#[derive(Debug, Clone, PartialEq)]
struct MemoKey {
    inventory: u64,
    latency: u64,
    lang: Lang,
    entry: Option<Entry>,
    mode: TrafficPolicyMode,
    global: Option<String>,
    /// The member a running change chooses, by group id.
    choosing: Option<(String, String)>,
    /// A change runs long: no tile takes a press.
    waiting: bool,
}

impl MemoKey {
    fn same_except_latency(&self, other: &Self) -> bool {
        self.inventory == other.inventory
            && self.lang == other.lang
            && self.entry == other.entry
            && self.mode == other.mode
            && self.global == other.global
            && self.choosing == other.choosing
            && self.waiting == other.waiting
    }
}

impl PoliciesPage {
    /// Gives back the cards and tiles built for the last render; the next
    /// builds them.
    pub fn forget_rows(&mut self) {
        *self.memo.get_mut() = None;
    }

    #[allow(clippy::too_many_arguments)]
    fn built(
        &self,
        key: MemoKey,
        inventory: &Inventory,
        state: &State,
        summary: &SavedProfileSummary,
        mode: TrafficPolicyMode,
        entry: &Entry,
        text: Text,
    ) -> (Rc<Vec<Rc<Tile>>>, Rc<Vec<Rc<Tile>>>) {
        let mut memo = self.memo.borrow_mut();
        if let Some(cached) = memo.as_ref() {
            if cached.key == key {
                return (cached.cards.clone(), cached.members.clone());
            }
            if cached.key.same_except_latency(&key) {
                let profile = Profile::new(inventory, state);
                let (cards, card_stamps) = rail_cards_incremental(
                    &profile,
                    summary,
                    mode,
                    entry,
                    text,
                    Some((&cached.cards, &cached.card_stamps)),
                );
                let (members, member_stamps) = entry_tiles_incremental(
                    &profile,
                    entry,
                    summary,
                    text,
                    Some((&cached.members, &cached.member_stamps)),
                );
                *memo = Some(CachedPolicies {
                    key,
                    cards: cards.clone(),
                    card_stamps,
                    members: members.clone(),
                    member_stamps,
                });
                return (cards, members);
            }
        }
        let profile = Profile::new(inventory, state);
        let (cards, card_stamps) =
            rail_cards_incremental(&profile, summary, mode, entry, text, None);
        let (members, member_stamps) =
            entry_tiles_incremental(&profile, entry, summary, text, None);
        *memo = Some(CachedPolicies {
            key,
            cards: cards.clone(),
            card_stamps,
            members: members.clone(),
            member_stamps,
        });
        (cards, members)
    }
}

/// The group types as Clash spells them; unknown ones show as written.
pub(super) fn kind_label(kind: &str) -> &str {
    match kind {
        "select" => "Select",
        "url-test" => "URL-Test",
        "fallback" => "Fallback",
        "load-balance" => "Load-Balance",
        "relay" => "Relay",
        other => other,
    }
}

/// What the global outbound can be: the groups first, then the nodes the
/// Core can connect through, and the saved one where it is neither.
pub fn global_outbounds(inventory: &ProfileInventory, saved: Option<&str>) -> Vec<String> {
    let mut names: Vec<String> = inventory
        .groups
        .iter()
        .map(|group| group.name.clone())
        .chain(
            inventory
                .proxies
                .iter()
                .filter(|node| node.unsupported.is_none())
                .map(|node| node.name.clone()),
        )
        .collect();
    if let Some(saved) = saved.filter(|saved| !names.iter().any(|name| name == saved)) {
        names.push(saved.into());
    }
    names
}

/// The global outbound the controls show: the saved one, or the first
/// group, which the Core uses without a choice.
pub fn shown_global<'a>(
    state: &'a State,
    profile: &'a SavedProfileSummary,
    inventory: &'a ProfileInventory,
) -> Option<&'a str> {
    state
        .global_outbound(profile)
        .or_else(|| inventory.groups.first().map(|group| group.name.as_str()))
}

/// The rail's entries for a profile in `mode`.
fn entries(inventory: &ProfileInventory, mode: TrafficPolicyMode) -> Vec<Entry> {
    let mut entries = Vec::with_capacity(inventory.groups.len() + 1);
    if mode == TrafficPolicyMode::Global {
        entries.push(Entry::Global);
    }
    entries.extend(
        inventory
            .groups
            .iter()
            .map(|group| Entry::Group(group.id.clone())),
    );
    entries
}

/// The groups' names in the order a card dragged along the rail makes of
/// its cards.
pub fn moved_groups(
    inventory: &ProfileInventory,
    mode: TrafficPolicyMode,
    moved: &Move,
) -> Vec<String> {
    let cards: Vec<String> = entries(inventory, mode).iter().map(Entry::key).collect();
    let groups = moved.reorder(&cards).into_iter().filter_map(|key| {
        let Entry::Group(id) = Entry::from_key(&key)? else {
            return None;
        };
        let group = inventory.groups.iter().find(|group| group.id == id)?;
        Some(group.name.clone())
    });
    groups.collect()
}

/// The entry the page shows: the one the user chose while the rail has it,
/// else Global mode's outbound, the first Select group or the first group;
/// none for a profile without groups outside Global mode.
pub fn shown_entry(
    shown: Option<&str>,
    inventory: &ProfileInventory,
    mode: TrafficPolicyMode,
) -> Option<Entry> {
    let entries = entries(inventory, mode);
    if let Some(entry) = shown
        .and_then(Entry::from_key)
        .filter(|entry| entries.contains(entry))
    {
        return Some(entry);
    }
    if mode == TrafficPolicyMode::Global {
        return Some(Entry::Global);
    }
    inventory
        .groups
        .iter()
        .find(|group| group.kind == "select")
        .or(inventory.groups.first())
        .map(|group| Entry::Group(group.id.clone()))
}

/// The test of a card, by the card's key: of the nodes its group reaches,
/// or of every listed node for the global outbound's.
fn card_test(key: String) -> Msg {
    Msg::Test(match Entry::from_key(&key) {
        Some(Entry::Group(id)) => Tested::Group(id),
        Some(Entry::Global) | None => Tested::Every,
    })
}

/// The profile's nodes and groups by name, its groups' choices and the test
/// results, which a group's latency and member in use come from.
struct Profile<'a> {
    inventory: &'a ProfileInventory,
    nodes: HashMap<&'a str, (&'a SavedProxyNode, Option<&'a Probe>)>,
    groups: HashMap<&'a str, &'a SavedPolicyGroup>,
    group_by_id: HashMap<&'a str, &'a SavedPolicyGroup>,
    group_cache: RefCell<HashMap<&'a str, (bool, Option<Reading>)>>,
    read: &'a Inventory,
    state: &'a State,
}

impl<'a> Profile<'a> {
    fn new(inventory: &'a Inventory, state: &'a State) -> Self {
        let inventory_ref = &inventory.inventory;
        let profile_id = &inventory_ref.profile_id;
        Self {
            inventory: inventory_ref,
            nodes: inventory_ref
                .proxies
                .iter()
                .map(|node| {
                    (
                        node.name.as_str(),
                        (node, state.latency.probe_for(profile_id, node)),
                    )
                })
                .collect(),
            groups: inventory_ref
                .groups
                .iter()
                .map(|group| (group.name.as_str(), group))
                .collect(),
            group_by_id: inventory_ref
                .groups
                .iter()
                .map(|group| (group.id.as_str(), group))
                .collect(),
            group_cache: RefCell::new(HashMap::with_capacity(inventory_ref.groups.len())),
            read: inventory,
            state,
        }
    }

    /// Returns `(reaches_testable, reading)` for `member`, memoizing group
    /// results so shared groups are walked at most once per render.
    fn member_summary(
        &self,
        member: &'a str,
        visited: &mut HashSet<&'a str>,
    ) -> (bool, Option<Reading>) {
        if let Some(&(node, probe)) = self.nodes.get(member) {
            return (testable(node), probe.map(Reading::of));
        }
        let Some(&group) = self.groups.get(member) else {
            return (false, None);
        };
        self.group_summary(group, visited)
    }

    fn group_summary(
        &self,
        group: &'a SavedPolicyGroup,
        visited: &mut HashSet<&'a str>,
    ) -> (bool, Option<Reading>) {
        let top_level = visited.is_empty();
        if top_level {
            if let Some(&cached) = self.group_cache.borrow().get(group.name.as_str()) {
                return cached;
            }
        }
        if !visited.insert(group.name.as_str()) {
            return (false, None);
        }
        let mut reaches = false;
        let reading = if let Some(member) = self.in_use(group) {
            let (member_reaches, member_reading) = self.member_summary(member, visited);
            reaches |= member_reaches;
            if !reaches {
                for candidate in group.members.iter() {
                    if self.member_reaches_testable(candidate.as_str(), visited) {
                        reaches = true;
                        break;
                    }
                }
            }
            member_reading
        } else {
            let mut readings = Vec::with_capacity(group.members.len());
            for candidate in group.members.iter() {
                let (member_reaches, member_reading) =
                    self.member_summary(candidate.as_str(), visited);
                reaches |= member_reaches;
                readings.push(member_reading);
            }
            match group.kind.as_str() {
                "fallback" => first_working(readings.into_iter()),
                "relay" => chain(readings.into_iter()),
                _ => fastest(readings.into_iter()),
            }
        };
        visited.remove(group.name.as_str());
        if top_level {
            self.group_cache
                .borrow_mut()
                .insert(group.name.as_str(), (reaches, reading));
        }
        (reaches, reading)
    }

    fn member_reaches_testable(&self, member: &'a str, visited: &mut HashSet<&'a str>) -> bool {
        if let Some(&(node, _)) = self.nodes.get(member) {
            return testable(node);
        }
        let Some(&group) = self.groups.get(member) else {
            return false;
        };
        if let Some(&(reaches, _)) = self.group_cache.borrow().get(group.name.as_str()) {
            return reaches;
        }
        if !visited.insert(group.name.as_str()) {
            return false;
        }
        let found = group
            .members
            .iter()
            .any(|candidate| self.member_reaches_testable(candidate.as_str(), visited));
        visited.remove(group.name.as_str());
        found
    }

    fn summary_for(&self, member: &'a str) -> (bool, Option<Reading>) {
        let mut visited = HashSet::new();
        self.member_summary(member, &mut visited)
    }

    fn apply_summary(tile: &mut Tile, summary: (bool, Option<Reading>), text: Text) {
        let (reaches, reading) = summary;
        if !reaches {
            return;
        }
        if let Some(reading) = reading {
            tile.value = reading.value(text);
        }
        tile.buttons = reading != Some(Reading::Testing);
    }

    fn group_with(&self, id: &str) -> Option<&'a SavedPolicyGroup> {
        self.group_by_id.get(id).copied()
    }

    fn in_use(&self, group: &'a SavedPolicyGroup) -> Option<&'a str> {
        member_in_use(self.state, self.read, group)
    }
}

/// Summary of the active profile's primary outbound chain, its resolved latency
/// reading, and its one-click latency test target for the activity page.
pub(super) struct ActiveRouteSummary {
    pub chain: String,
    pub reading: Option<Reading>,
    pub reaches_testable: bool,
    pub test: Option<Tested>,
}

pub(super) fn active_route_summary(
    state: &State,
    summary: &SavedProfileSummary,
    inventory: Option<&Inventory>,
) -> ActiveRouteSummary {
    let text = state.text();
    let mode = state.mode(summary);
    if mode == TrafficPolicyMode::Direct {
        return ActiveRouteSummary {
            chain: "DIRECT".into(),
            reading: None,
            reaches_testable: false,
            test: None,
        };
    }
    let Some(inventory) = inventory else {
        let fallback = match mode {
            TrafficPolicyMode::Global => state
                .global_outbound(summary)
                .unwrap_or_else(|| text.loading())
                .to_string(),
            TrafficPolicyMode::Rule => text.loading().to_string(),
            TrafficPolicyMode::Direct => "DIRECT".into(),
        };
        return ActiveRouteSummary {
            chain: fallback,
            reading: None,
            reaches_testable: false,
            test: None,
        };
    };

    let profile = Profile::new(inventory, state);

    fn resolve_chain<'a>(profile: &Profile<'a>, start: &'a str) -> String {
        let mut hops = vec![start];
        let mut seen = HashSet::new();
        let mut cur = start;
        while seen.len() < 8 && seen.insert(cur) {
            if let Some(&group) = profile.groups.get(cur) {
                let Some(next) = profile.in_use(group) else {
                    break;
                };
                hops.push(next);
                cur = next;
            } else if let Some(&(node, _)) = profile.nodes.get(cur) {
                let Some(via) = node.dialer_proxy.as_deref() else {
                    break;
                };
                hops.push(via);
                cur = via;
            } else {
                break;
            }
        }
        hops.join(" → ")
    }

    match mode {
        TrafficPolicyMode::Direct => unreachable!(),
        TrafficPolicyMode::Global => {
            let Some(root) = shown_global(state, summary, &inventory.inventory) else {
                return ActiveRouteSummary {
                    chain: text.not_chosen().into(),
                    reading: None,
                    reaches_testable: false,
                    test: None,
                };
            };
            let chain = resolve_chain(&profile, root);
            let (reaches_testable, reading) = profile.summary_for(root);
            let test = if let Some(group) = profile.groups.get(root) {
                reaches_testable.then(|| Tested::Group(group.id.clone()))
            } else {
                reaches_testable.then(|| Tested::Named(root.to_string()))
            };
            ActiveRouteSummary {
                chain,
                reading,
                reaches_testable,
                test,
            }
        }
        TrafficPolicyMode::Rule => {
            if let Some(group) = inventory
                .inventory
                .groups
                .iter()
                .find(|g| g.kind == "select")
                .or_else(|| inventory.inventory.groups.first())
            {
                let chain = resolve_chain(&profile, &group.name);
                let mut visited = HashSet::new();
                let (reaches_testable, reading) = profile.group_summary(group, &mut visited);
                let test = reaches_testable.then(|| Tested::Group(group.id.clone()));
                ActiveRouteSummary {
                    chain,
                    reading,
                    reaches_testable,
                    test,
                }
            } else if let Some(node) = inventory
                .inventory
                .proxies
                .iter()
                .find(|node| testable(node))
                .or_else(|| inventory.inventory.proxies.first())
            {
                let reaches_testable = testable(node);
                let reading = state.latency.probe_for(&summary.id, node).map(Reading::of);
                let test = reaches_testable.then(|| Tested::Named(node.name.clone()));
                ActiveRouteSummary {
                    chain: resolve_chain(&profile, &node.name),
                    reading,
                    reaches_testable,
                    test,
                }
            } else {
                ActiveRouteSummary {
                    chain: text.nodes_empty().into(),
                    reading: None,
                    reaches_testable: false,
                    test: None,
                }
            }
        }
    }
}

/// The fastest working member; otherwise testing, then failed.
fn fastest(readings: impl Iterator<Item = Option<Reading>>) -> Option<Reading> {
    let (mut best, mut testing, mut failed) = (None, false, false);
    for reading in readings.flatten() {
        match reading {
            Reading::Ready(milliseconds) => {
                best = Some(best.map_or(milliseconds, |best: u32| best.min(milliseconds)))
            }
            Reading::Testing => testing = true,
            Reading::Failed => failed = true,
        }
    }
    best.map(Reading::Ready)
        .or(testing.then_some(Reading::Testing))
        .or(failed.then_some(Reading::Failed))
}

/// The first working member in list order; otherwise testing, then failed.
fn first_working(readings: impl Iterator<Item = Option<Reading>>) -> Option<Reading> {
    let (mut testing, mut failed) = (false, false);
    for reading in readings.flatten() {
        match reading {
            Reading::Ready(_) => return Some(reading),
            Reading::Testing => testing = true,
            Reading::Failed => failed = true,
        }
    }
    testing
        .then_some(Reading::Testing)
        .or(failed.then_some(Reading::Failed))
}

/// The hops of a chain added up, once every tested hop works.
fn chain(readings: impl Iterator<Item = Option<Reading>>) -> Option<Reading> {
    let (mut total, mut working, mut testing, mut failed) = (0u32, 0, false, false);
    for reading in readings.flatten() {
        match reading {
            Reading::Ready(milliseconds) => {
                total = total.saturating_add(milliseconds);
                working += 1;
            }
            Reading::Testing => testing = true,
            Reading::Failed => failed = true,
        }
    }
    if testing {
        Some(Reading::Testing)
    } else if failed {
        Some(Reading::Failed)
    } else {
        (working > 0).then_some(Reading::Ready(total))
    }
}

/// A group's tile, as a member and as the rail's card: its type, the member
/// it uses and its latency as it routes.
fn group_tile<'a>(
    profile: &Profile<'a>,
    group: &'a SavedPolicyGroup,
    summary: (bool, Option<Reading>),
    text: Text,
) -> Tile {
    let mut tile = plain_tile(&group.name, &group.name, kind_label(&group.kind).into());
    tile.detail = profile.in_use(group).map(String::from);
    Profile::apply_summary(&mut tile, summary, text);
    tile
}

/// The entry's tiles: its members, the one in use selected; where the
/// entry makes a choice the others are pressable, unless a change runs
/// long.
fn entry_tiles_incremental<'a>(
    profile: &Profile<'a>,
    entry: &Entry,
    summary: &'a SavedProfileSummary,
    text: Text,
    previous: Option<(&Rc<Vec<Rc<Tile>>>, &[MemberStamp])>,
) -> (Rc<Vec<Rc<Tile>>>, Vec<MemberStamp>) {
    let state = profile.state;
    let waiting = state.selection_waiting();
    let listed = |members: Vec<&'a str>,
                  in_use: Option<&'a str>,
                  chosen: bool|
     -> (Rc<Vec<Rc<Tile>>>, Vec<MemberStamp>) {
        let can_reuse = previous.filter(|(prev_tiles, prev_stamps)| {
            prev_tiles.len() == members.len() && prev_stamps.len() == members.len()
        });
        let mut tiles = Vec::with_capacity(members.len());
        let mut stamps = Vec::with_capacity(members.len());
        let mut any_changed = can_reuse.is_none();
        for (index, member) in members.into_iter().enumerate() {
            if let Some(&(node, probe)) = profile.nodes.get(member) {
                if let Some((prev_tiles, prev_stamps)) = can_reuse {
                    if let MemberStamp::Node(prev_probe) = &prev_stamps[index] {
                        if probe == prev_probe.as_ref() {
                            tiles.push(prev_tiles[index].clone());
                            stamps.push(prev_stamps[index].clone());
                            continue;
                        }
                    }
                }
                any_changed = true;
                let mut tile = node_tile(node, probe, text);
                tile.selected = in_use == Some(member);
                tile.pressable = chosen && !tile.selected && !tile.dimmed && !waiting;
                tiles.push(Rc::new(tile));
                stamps.push(MemberStamp::Node(probe.cloned()));
            } else if let Some(&group) = profile.groups.get(member) {
                let summary = profile.summary_for(&group.name);
                let stamp = MemberStamp::Aggregate(summary.0, summary.1);
                if let Some((prev_tiles, prev_stamps)) = can_reuse {
                    if prev_stamps[index] == stamp {
                        tiles.push(prev_tiles[index].clone());
                        stamps.push(stamp);
                        continue;
                    }
                }
                any_changed = true;
                let mut tile = group_tile(profile, group, summary, text);
                tile.selected = in_use == Some(member);
                tile.pressable = chosen && !tile.selected && !tile.dimmed && !waiting;
                tiles.push(Rc::new(tile));
                stamps.push(stamp);
            } else {
                let stamp = MemberStamp::Aggregate(false, None);
                if let Some((prev_tiles, prev_stamps)) = can_reuse {
                    if prev_stamps[index] == stamp {
                        tiles.push(prev_tiles[index].clone());
                        stamps.push(stamp);
                        continue;
                    }
                }
                any_changed = true;
                let mut tile = plain_tile(member, member, text.builtin_outbound().into());
                tile.selected = in_use == Some(member);
                tile.pressable = chosen && !tile.selected && !tile.dimmed && !waiting;
                tiles.push(Rc::new(tile));
                stamps.push(stamp);
            }
        }
        let tiles = match can_reuse {
            Some((prev_tiles, _)) if !any_changed => prev_tiles.clone(),
            _ => Rc::new(tiles),
        };
        (tiles, stamps)
    };
    match entry {
        Entry::Global => {
            let offered = global_outbounds(profile.inventory, state.global_outbound(summary));
            let offered: Vec<&'a str> = offered
                .iter()
                .filter_map(|name| {
                    profile
                        .groups
                        .get_key_value(name.as_str())
                        .map(|(name, _)| *name)
                        .or_else(|| {
                            profile
                                .nodes
                                .get_key_value(name.as_str())
                                .map(|(name, _)| *name)
                        })
                })
                .collect();
            let in_use = shown_global(state, summary, profile.inventory);
            listed(offered, in_use, true)
        }
        Entry::Group(id) => {
            let Some(group) = profile.group_with(id) else {
                return (Rc::new(Vec::new()), Vec::new());
            };
            let members = group.members.iter().map(String::as_str).collect();
            listed(members, profile.in_use(group), group.kind == "select")
        }
    }
}

/// The rail's cards: each entry's name over its kind and what it uses, its
/// latency at the end; the shown one has the accent edge, the others show
/// their entry when pressed.
fn rail_cards_incremental<'a>(
    profile: &Profile<'a>,
    summary: &'a SavedProfileSummary,
    mode: TrafficPolicyMode,
    shown: &Entry,
    text: Text,
    previous: Option<(&Rc<Vec<Rc<Tile>>>, &[(bool, Option<Reading>)])>,
) -> (Rc<Vec<Rc<Tile>>>, Vec<(bool, Option<Reading>)>) {
    let entries = entries(profile.inventory, mode);
    let can_reuse = previous.filter(|(prev_cards, prev_stamps)| {
        prev_cards.len() == entries.len() && prev_stamps.len() == entries.len()
    });
    let mut cards = Vec::with_capacity(entries.len());
    let mut stamps = Vec::with_capacity(entries.len());
    let mut any_changed = can_reuse.is_none();
    for entry in entries {
        let index = cards.len();
        let (stamp, build): ((bool, Option<Reading>), _) = match &entry {
            Entry::Global => {
                let outbound = shown_global(profile.state, summary, profile.inventory);
                let stamp =
                    outbound.map_or((false, None), |outbound| profile.summary_for(outbound));
                (stamp, None)
            }
            Entry::Group(id) => {
                let Some(group) = profile.group_with(id) else {
                    any_changed = true;
                    continue;
                };
                let stamp = profile.summary_for(&group.name);
                (stamp, Some(group))
            }
        };
        if let Some((prev_cards, prev_stamps)) = can_reuse {
            if prev_stamps.get(index) == Some(&stamp) {
                cards.push(prev_cards[index].clone());
                stamps.push(stamp);
                continue;
            }
        }
        any_changed = true;
        let key = entry.key();
        let mut card = match build {
            None => {
                let outbound = shown_global(profile.state, summary, profile.inventory);
                let kind = outbound.unwrap_or(text.not_chosen());
                let mut card = plain_tile(&key, text.global_outbound(), kind.into());
                Profile::apply_summary(&mut card, stamp, text);
                card
            }
            Some(group) => {
                let mut card = group_tile(profile, group, stamp, text);
                card.key = key;
                card
            }
        };
        card.selected = entry == *shown;
        card.pressable = !card.selected;
        cards.push(Rc::new(card));
        stamps.push(stamp);
    }
    let cards = match can_reuse {
        Some((prev_cards, _)) if !any_changed && cards.len() == prev_cards.len() => {
            prev_cards.clone()
        }
        _ => Rc::new(cards),
    };
    (cards, stamps)
}

pub fn view(state: &State) -> Node {
    let text = state.text();
    let (summary, inventory) = match nodes::shown(state) {
        Ok(shown) => shown,
        Err(card) => return card,
    };
    let page = &state.policies;
    let mode = state.mode(summary);
    let Some(entry) = shown_entry(page.shown.as_deref(), &inventory.inventory, mode) else {
        return card(vec![placeholder_with_action(
            text.policies_empty(),
            text.add_group(),
            Some(Icon::Add),
            Msg::Policies(PoliciesMsg::Add),
        )
        .grow()])
        .grow();
    };
    let key = MemoKey {
        inventory: state.inventory.revision(),
        latency: state.latency.revision(),
        lang: state.lang,
        entry: Some(entry.clone()),
        mode,
        global: state.global_outbound(summary).map(String::from),
        choosing: match &state.change {
            Some(running) => match &running.change {
                crate::state::Change::Member { group_id, member } => {
                    Some((group_id.clone(), member.clone()))
                }
                _ => None,
            },
            None => None,
        },
        waiting: state.selection_waiting(),
    };
    let (cards, members) = page.built(key, inventory, state, summary, mode, &entry, text);

    let on_press: Box<dyn Fn(String) -> Msg> = match &entry {
        Entry::Global => Box::new(|member| Msg::Policies(PoliciesMsg::SetGlobalOutbound(member))),
        Entry::Group(id) => {
            let group_id = id.clone();
            Box::new(move |member| Msg::SelectMember {
                group_id: group_id.clone(),
                member,
            })
        }
    };
    // A group's members are the profile's list; the global outbound's are
    // made of its groups and nodes.
    let on_move = match &entry {
        Entry::Group(id) if movable(state) => {
            let group_id = id.clone();
            Some(Handler::new(move |moved| {
                Msg::Policies(PoliciesMsg::MoveMember {
                    group_id: group_id.clone(),
                    moved,
                })
            }))
        }
        _ => None,
    };
    let count = members.len();
    let grid = tiles(Tiles {
        tiles: members,
        min_width: TILE_MIN_WIDTH,
        height: TILE_HEIGHT,
        empty: Some(text.group_empty().into()),
        check: true,
        on_press: Some(Handler::new(on_press)),
        buttons: vec![test_button(text, |member| Msg::Test(Tested::Named(member)))],
        buttons_below: false,
        on_move,
        fixed: 0,
    })
    // A grid of its own for each profile and entry, which starts at the top.
    .key(format!("{}:{}", summary.id, entry.key()))
    .grow();
    // The global outbound is no group to edit; its button keeps its place,
    // so the two captions stay on one line.
    let edited = match &entry {
        Entry::Group(id) => Some(id.clone()),
        Entry::Global => None,
    };
    let members_header = row(
        8.0,
        vec![
            caption(text.members_caption(count)),
            spacer(),
            icon_button(Icon::Edit)
                .enabled(edited.is_some())
                .on_press(Msg::Policies(PoliciesMsg::Edit(edited.unwrap_or_default())))
                .tooltip(Some(text.edit_group().into())),
        ],
    );
    let rail = tiles(Tiles {
        tiles: cards,
        min_width: RAIL_WIDTH - 20.0,
        height: TILE_HEIGHT,
        empty: None,
        check: false,
        on_press: Some(Handler::new(|key| Msg::Policies(PoliciesMsg::Show(key)))),
        buttons: vec![test_button(text, card_test)],
        buttons_below: false,
        on_move: movable(state)
            .then(|| Handler::new(|moved| Msg::Policies(PoliciesMsg::MoveGroup(moved)))),
        // The global outbound's card is no group of the profile's list.
        fixed: usize::from(mode == TrafficPolicyMode::Global),
    })
    .key(format!("{}:rail", summary.id))
    .grow();
    let rail_header = row(
        8.0,
        vec![
            caption(text.groups_caption(inventory.inventory.groups.len())),
            spacer(),
            icon_button(Icon::Add)
                .on_press(Msg::Policies(PoliciesMsg::Add))
                .tooltip(Some(text.add_group().into())),
        ],
    );
    stack(
        Axis::Horizontal,
        16.0,
        CrossAlign::Fill,
        vec![
            column(8.0, vec![members_header, grid]).grow(),
            column(8.0, vec![rail_header, rail]).width(RAIL_WIDTH),
        ],
    )
    .grow()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::latency::tests::{group, inventory, node};
    use crate::node::{Kind, Tone};
    use crate::pages::nodes::tests::{measure, profile, state_with, value_text};
    use crate::state::{Change, Remote, Running};
    use egrio_desktop::operations::profiles::GroupMembers;
    use egrio_desktop::profile_store::EntryList;

    /// The members a running Core reports for the automatic groups.
    fn reports(state: &mut State, automatic: &[(&str, &str)]) {
        let chosen = state
            .inventory
            .for_profile("p")
            .expect("an inventory to report against")
            .selections
            .clone();
        state.inventory.set_members(
            "p",
            GroupMembers {
                chosen,
                automatic: automatic
                    .iter()
                    .map(|(group, member)| ((*group).into(), (*member).into()))
                    .collect(),
            },
        );
    }

    /// The page's parts: the rail's cards and the shown entry's tiles
    /// beside them.
    fn parts(state: &State) -> (Tiles, Tiles) {
        let tree = view(state);
        assert!(matches!(tree.kind, Kind::Stack(_)), "the page is a row");
        let rail = &tree.children[1];
        assert_eq!(rail.attrs.width, Some(RAIL_WIDTH));
        let Kind::Tiles(cards) = &rail.children[1].kind else {
            panic!("the rail holds its cards under its caption");
        };
        (cards.clone(), shown_tiles(state))
    }

    fn shown_tiles(state: &State) -> Tiles {
        let Kind::Tiles(tiles) = &view(state).children[0].children[1].kind else {
            panic!("the page starts with the entry's tiles under their caption");
        };
        tiles.clone()
    }

    /// The captions over the tiles and over the rail, and whether the
    /// button at the end of each one's row takes a press.
    fn headers(state: &State) -> Vec<(String, bool)> {
        view(state)
            .children
            .iter()
            .map(|part| {
                let header = &part.children[0];
                let Kind::Text(caption) = &header.children[0].kind else {
                    panic!("each part's header starts with its caption");
                };
                let Kind::Button(button) = &header.children[2].kind else {
                    panic!("each part's header ends with a button");
                };
                (caption.text.clone(), button.enabled)
            })
            .collect()
    }

    /// A card's title, its second line as drawn, and its value.
    fn card(card: &Tile) -> (&str, String, Option<(&str, Tone)>) {
        let line = match &card.detail {
            Some(detail) => format!("{} · {detail}", card.kind),
            None => card.kind.clone(),
        };
        (card.title.as_str(), line, value_text(card))
    }

    fn shown_entry_key(cards: &Tiles) -> Vec<String> {
        cards
            .tiles
            .iter()
            .filter(|card| card.selected)
            .map(|card| card.key.clone())
            .collect()
    }

    fn show(state: &mut State, entry: Entry) {
        state.policies.shown = Some(entry.key());
    }

    #[test]
    fn entries_have_keys_that_come_back() {
        for entry in [Entry::Global, Entry::Group("group-a:b".into())] {
            assert_eq!(Entry::from_key(&entry.key()), Some(entry));
        }
        assert_eq!(Entry::from_key("group:"), None);
        assert_eq!(Entry::from_key("all"), None);
        assert_eq!(Entry::from_key(""), None);
    }

    #[test]
    fn the_rail_names_the_global_outbound_in_global_mode_then_the_groups() {
        let mut state = state_with(
            inventory(
                vec![node("HK"), node("TW")],
                vec![
                    group("Proxy", "select", &["HK", "TW"]),
                    group("Auto", "url-test", &["HK", "TW"]),
                ],
            ),
            &[("group-Proxy", "TW")],
        );
        let keys = |state: &State| {
            parts(state)
                .0
                .tiles
                .iter()
                .map(|card| card.key.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(keys(&state), ["group:group-Proxy", "group:group-Auto"]);
        assert_eq!(
            headers(&state),
            [
                ("Members 2".to_string(), true),
                ("Groups 2".to_string(), true)
            ],
            "the shown group can be edited, and a group added"
        );
        let (cards, _) = parts(&state);
        assert!(!cards.check, "the rail shows, it does not check");
        assert_eq!(
            shown_entry_key(&cards),
            ["group:group-Proxy"],
            "the first Select group shows first"
        );
        assert!(!cards.tiles[0].pressable && cards.tiles[1].pressable);
        assert_eq!(card(&cards.tiles[0]).1, "Select · TW");
        let press = cards
            .on_press
            .as_ref()
            .unwrap()
            .call("group:group-Auto".into());
        assert!(
            matches!(press, Msg::Policies(PoliciesMsg::Show(ref key)) if key == "group:group-Auto")
        );

        state.active_profile = Remote::Ready(Some(profile(TrafficPolicyMode::Global, None)));
        assert_eq!(
            keys(&state),
            ["global", "group:group-Proxy", "group:group-Auto"]
        );
        let (cards, _) = parts(&state);
        assert_eq!(
            shown_entry_key(&cards),
            ["global"],
            "Global mode starts at its outbound"
        );
        assert_eq!(
            card(&cards.tiles[0]).1,
            "Proxy",
            "without a choice the Core uses the first group"
        );
        assert_eq!(
            headers(&state)[0],
            ("Members 4".to_string(), false),
            "the global outbound is no group to edit"
        );
    }

    #[test]
    fn a_chosen_entry_shows_while_the_rail_has_it() {
        let mut state = state_with(
            inventory(
                vec![node("HK")],
                vec![
                    group("Proxy", "select", &["HK"]),
                    group("Auto", "url-test", &["HK"]),
                ],
            ),
            &[],
        );
        show(&mut state, Entry::Group("group-Auto".into()));
        assert_eq!(shown_entry_key(&parts(&state).0), ["group:group-Auto"]);
        show(&mut state, Entry::Global);
        assert_eq!(
            shown_entry_key(&parts(&state).0),
            ["group:group-Proxy"],
            "the global outbound is in the rail only in Global mode"
        );
    }

    #[test]
    fn a_select_groups_members_are_chosen_by_a_press_and_the_choice_is_marked() {
        let groups = vec![
            group("Proxy", "select", &["HK", "TW", "Auto", "DIRECT", "VMess"]),
            group("Auto", "url-test", &["HK", "TW"]),
        ];
        let mut vmess = node("VMess");
        vmess.unsupported = Some(egrio_core::ProxySupportIssue::UnsupportedProtocol(
            "vmess".into(),
        ));
        let state = state_with(
            inventory(vec![node("HK"), node("TW"), vmess], groups),
            &[("group-Proxy", "TW")],
        );
        let grid = shown_tiles(&state);
        let tiles: Vec<(&str, bool, bool)> = grid
            .tiles
            .iter()
            .map(|tile| (tile.title.as_str(), tile.selected, tile.pressable))
            .collect();
        assert_eq!(
            tiles,
            [
                ("HK", false, true),
                ("TW", true, false),
                ("Auto", false, true),
                ("DIRECT", false, true),
                ("VMess", false, false),
            ]
        );
        assert_eq!(grid.tiles[2].kind, "URL-Test", "a nested group");
        assert_eq!(grid.tiles[3].kind, "Built-in");
        assert!(grid.tiles[4].dimmed && !grid.tiles[4].buttons);
        let press = grid.on_press.as_ref().unwrap().call("HK".into());
        assert!(matches!(
            press,
            Msg::SelectMember { ref group_id, ref member } if group_id == "group-Proxy" && member == "HK"
        ));
    }

    #[test]
    fn a_choice_shows_from_the_click_on_and_a_long_change_takes_no_more_presses() {
        let mut state = state_with(
            inventory(
                vec![node("HK"), node("TW")],
                vec![group("Proxy", "select", &["HK", "TW"])],
            ),
            &[("group-Proxy", "TW")],
        );
        state.change = Some(Running {
            change: Change::Member {
                group_id: "group-Proxy".into(),
                member: "HK".into(),
            },
            id: 1,
            slow: false,
        });
        let grid = shown_tiles(&state);
        assert!(grid.tiles[0].selected && !grid.tiles[1].selected);
        assert!(grid.tiles[1].pressable, "a quick change dims nothing");
        assert_eq!(card(&parts(&state).0.tiles[0]).1, "Select · HK");
        state.change.as_mut().unwrap().slow = true;
        assert!(shown_tiles(&state).tiles.iter().all(|tile| !tile.pressable));
    }

    #[test]
    fn an_automatic_groups_members_are_listed_not_chosen() {
        let mut state = state_with(
            inventory(
                vec![node("HK"), node("TW")],
                vec![group("Auto", "url-test", &["HK", "TW"])],
            ),
            &[],
        );
        show(&mut state, Entry::Group("group-Auto".into()));
        let grid = shown_tiles(&state);
        assert!(grid
            .tiles
            .iter()
            .all(|tile| !tile.pressable && !tile.selected && tile.buttons));
    }

    #[test]
    fn the_global_outbound_is_chosen_from_the_groups_and_usable_nodes() {
        let mut vmess = node("VMess");
        vmess.unsupported = Some(egrio_core::ProxySupportIssue::MissingServerAddress);
        let mut state = state_with(
            inventory(
                vec![node("HK"), vmess],
                vec![group("Proxy", "select", &["HK"])],
            ),
            &[],
        );
        state.active_profile = Remote::Ready(Some(profile(TrafficPolicyMode::Global, Some("HK"))));
        let grid = shown_tiles(&state);
        let tiles: Vec<(&str, bool)> = grid
            .tiles
            .iter()
            .map(|tile| (tile.title.as_str(), tile.selected))
            .collect();
        assert_eq!(tiles, [("Proxy", false), ("HK", true)]);
        let press = grid.on_press.as_ref().unwrap().call("Proxy".into());
        assert!(matches!(
            press,
            Msg::Policies(PoliciesMsg::SetGlobalOutbound(ref name)) if name == "Proxy"
        ));
        state.change = Some(Running {
            change: Change::GlobalOutbound("Proxy".into()),
            id: 1,
            slow: false,
        });
        assert!(
            shown_tiles(&state).tiles[0].selected,
            "the outbound shows from the click on"
        );
    }

    #[test]
    fn global_outbounds_list_groups_then_usable_nodes_and_keep_the_saved_one() {
        let mut vmess = node("VMess");
        vmess.unsupported = Some(egrio_core::ProxySupportIssue::MissingServerAddress);
        let inventory = inventory(
            vec![node("HK"), vmess],
            vec![group("Proxy", "select", &["HK"])],
        );
        assert_eq!(global_outbounds(&inventory, None), ["Proxy", "HK"]);
        assert_eq!(
            global_outbounds(&inventory, Some("Gone")),
            ["Proxy", "HK", "Gone"]
        );
        assert_eq!(global_outbounds(&inventory, Some("HK")), ["Proxy", "HK"]);
    }

    #[test]
    fn a_group_shows_the_member_it_uses_and_its_latency() {
        let groups = vec![
            group("Proxy", "select", &["Auto", "HK"]),
            group("Auto", "url-test", &["HK", "TW"]),
            group("Backup", "fallback", &["HK", "TW"]),
            group("Chain", "relay", &["HK", "TW"]),
            group("Local", "select", &["DIRECT"]),
        ];
        let mut state = state_with(
            inventory(vec![node("HK"), node("TW")], groups),
            &[("group-Proxy", "HK")],
        );
        measure(&mut state, "HK", Err("refused".into()));
        measure(&mut state, "TW", Ok(120));

        // Without a Core nothing dials through an automatic group, so it
        // names no member; its card still reads over the members.
        let (cards, _) = parts(&state);
        assert_eq!(card(&cards.tiles[1]).1, "URL-Test");
        assert_eq!(card(&cards.tiles[2]).1, "Fallback");

        reports(&mut state, &[("group-Auto", "TW"), ("group-Backup", "TW")]);
        let (cards, _) = parts(&state);
        let rows: Vec<(String, Option<(&str, Tone)>)> = cards
            .tiles
            .iter()
            .map(|tile| {
                let (_, line, value) = card(tile);
                (line, value)
            })
            .collect();
        assert_eq!(
            rows,
            [
                ("Select · HK".to_string(), Some(("Timeout", Tone::Danger))),
                ("URL-Test · TW".to_string(), Some(("120 ms", Tone::Success))),
                ("Fallback · TW".to_string(), Some(("120 ms", Tone::Success))),
                ("Relay".to_string(), Some(("Timeout", Tone::Danger))),
                ("Select · DIRECT".to_string(), None),
            ]
        );
        assert!(!cards.tiles[4].buttons, "DIRECT has nothing to test");
        show(&mut state, Entry::Group("group-Proxy".into()));
        let grid = shown_tiles(&state);
        assert_eq!(grid.tiles[0].detail.as_deref(), Some("TW"), "Auto uses TW");
        assert_eq!(value_text(&grid.tiles[0]), Some(("120 ms", Tone::Success)));

        // A report naming a member this profile's group no longer has
        // (the Core still serves the one before an edit) names none.
        reports(&mut state, &[("group-Auto", "Gone")]);
        let (cards, _) = parts(&state);
        assert_eq!(card(&cards.tiles[1]).1, "URL-Test");
        reports(&mut state, &[("group-Auto", "TW"), ("group-Backup", "TW")]);

        // The member in use is marked where the members are listed, and
        // none of them can be chosen.
        show(&mut state, Entry::Group("group-Auto".into()));
        let grid = shown_tiles(&state);
        let marks: Vec<(&str, bool, bool)> = grid
            .tiles
            .iter()
            .map(|tile| (tile.title.as_str(), tile.selected, tile.pressable))
            .collect();
        assert_eq!(marks, [("HK", false, false), ("TW", true, false)]);
    }

    #[test]
    fn a_select_group_follows_a_nested_groups_latency_and_a_cycle_ends() {
        let groups = vec![
            group("Proxy", "select", &["Auto"]),
            group("Auto", "url-test", &["HK", "Proxy"]),
        ];
        let mut state = state_with(inventory(vec![node("HK")], groups), &[]);
        measure(&mut state, "HK", Ok(80));
        let (cards, _) = parts(&state);
        assert_eq!(card(&cards.tiles[0]).1, "Select · Auto");
        assert_eq!(card(&cards.tiles[0]).2, Some(("80 ms", Tone::Success)));
        assert_eq!(card(&cards.tiles[1]).2, Some(("80 ms", Tone::Success)));
    }

    #[test]
    fn a_cards_test_asks_for_its_entry_and_a_tiles_for_its_member() {
        let mut state = state_with(
            inventory(vec![node("HK")], vec![group("Proxy", "select", &["HK"])]),
            &[],
        );
        state.active_profile = Remote::Ready(Some(profile(TrafficPolicyMode::Global, None)));
        let (cards, grid) = parts(&state);
        let card = |key: &str| cards.buttons[0].on_press.call(key.into());
        assert!(matches!(card("global"), Msg::Test(Tested::Every)));
        assert!(matches!(
            card("group:group-Proxy"),
            Msg::Test(Tested::Group(ref id)) if id == "group-Proxy"
        ));
        let member = grid.buttons[0].on_press.call("Proxy".into());
        assert!(matches!(member, Msg::Test(Tested::Named(ref name)) if name == "Proxy"));
    }

    #[test]
    fn a_profile_without_groups_offers_a_new_one_and_global_mode_its_nodes() {
        let mut state = state_with(inventory(vec![node("HK")], Vec::new()), &[]);
        let tree = view(&state);
        assert!(matches!(tree.kind, Kind::Card(_)));
        let Kind::Placeholder(empty) = &tree.children[0].kind else {
            panic!("the card says there are no groups");
        };
        let add = empty.action.as_ref().expect("and offers a new one");
        assert!(matches!(
            add.on_press.call(()),
            Msg::Policies(PoliciesMsg::Add)
        ));

        state.active_profile = Remote::Ready(Some(profile(TrafficPolicyMode::Global, None)));
        let (cards, grid) = parts(&state);
        assert_eq!(shown_entry_key(&cards), ["global"]);
        assert_eq!(grid.tiles[0].title, "HK");
    }

    #[test]
    fn members_and_cards_are_dragged_and_the_global_outbounds_keep_their_places() {
        let mut state = state_with(
            inventory(
                vec![node("HK"), node("TW")],
                vec![
                    group("Proxy", "select", &["HK", "TW"]),
                    group("Auto", "url-test", &["HK", "TW"]),
                ],
            ),
            &[],
        );
        let drag = |key: &str| Move {
            keys: vec![key.into()],
            to: 0,
        };
        let (cards, members) = parts(&state);
        assert_eq!((cards.fixed, members.fixed), (0, 0));
        let card = cards.on_move.as_ref().unwrap();
        assert!(matches!(
            card.call(drag("group:group-Auto")),
            Msg::Policies(PoliciesMsg::MoveGroup(ref moved)) if *moved == drag("group:group-Auto")
        ));
        let member = members.on_move.as_ref().unwrap();
        assert!(matches!(
            member.call(drag("TW")),
            Msg::Policies(PoliciesMsg::MoveMember { ref group_id, ref moved })
                if group_id == "group-Proxy" && *moved == drag("TW")
        ));
        let groups = |state: &State, mode, moved: &Move| {
            let inventory = &state.inventory.for_profile("p").unwrap().inventory;
            moved_groups(inventory, mode, moved)
        };
        assert_eq!(
            groups(&state, TrafficPolicyMode::Rule, &drag("group:group-Auto")),
            ["Auto", "Proxy"]
        );

        // The global outbound's card is no group, and its members are no
        // list of the profile's.
        state.active_profile = Remote::Ready(Some(profile(TrafficPolicyMode::Global, None)));
        let (cards, members) = parts(&state);
        assert_eq!(cards.fixed, 1);
        assert!(cards.on_move.is_some() && members.on_move.is_none());
        let after_global = Move {
            keys: vec!["group:group-Auto".into()],
            to: 1,
        };
        assert_eq!(
            groups(&state, TrafficPolicyMode::Global, &after_global),
            ["Auto", "Proxy"]
        );

        // An order being saved takes no other.
        let order = ["Auto".to_string(), "Proxy".to_string()];
        assert!(state.inventory.reorder(&EntryList::Groups, &order));
        let (cards, _) = parts(&state);
        let keys: Vec<_> = cards.tiles.iter().map(|card| card.key.as_str()).collect();
        assert_eq!(keys, ["global", "group:group-Auto", "group:group-Proxy"]);
        assert!(cards.on_move.is_none());
        show(&mut state, Entry::Group("group-Proxy".into()));
        assert!(shown_tiles(&state).on_move.is_none());
        state.inventory.ordered();
        assert!(shown_tiles(&state).on_move.is_some());
    }

    #[test]
    fn each_profile_and_entry_gets_a_grid_of_its_own() {
        let mut state = state_with(
            inventory(
                vec![node("HK")],
                vec![
                    group("Proxy", "select", &["HK"]),
                    group("Auto", "url-test", &["HK"]),
                ],
            ),
            &[],
        );
        let key = |state: &State| view(state).children[0].children[1].key.clone();
        assert_eq!(key(&state).as_deref(), Some("p:group:group-Proxy"));
        show(&mut state, Entry::Group("group-Auto".into()));
        assert_eq!(key(&state).as_deref(), Some("p:group:group-Auto"));
    }
}
