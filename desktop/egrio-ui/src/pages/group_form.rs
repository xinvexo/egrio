//! A policy group's fields in the entry dialog ([`super::entry_form`]): its
//! name and type, what its tests ask for where its type tests, and its
//! members. The members are tiles of everything a group can list: the
//! group's own first, as it orders them, then the other groups, the nodes
//! and the built-in outbounds. Pressing a tile takes the member in, after
//! the others, or out. A save writes the keys the fields changed and leaves
//! the group's others as the file has them.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use egrio_desktop::profile_source::{FieldChange, FieldValue};
use egrio_desktop::profile_store::{ProfileInventory, SavedPolicyGroup};

use super::entry_form::{GAP, WIDTH};
use super::form::{choice, labelled};
use super::nodes::{node_badges, plain_tile, tile_protocol_label, TILE_HEIGHT, TILE_MIN_WIDTH};
use super::policies::kind_label;
use crate::code::schema::BUILT_IN_POLICIES;
use crate::msg::{Msg, PoliciesMsg};
use crate::node::{caption, column, row, text_field, tiles, Handler, Node, Tile, Tiles};
use crate::text::{Lang, Text};

/// The types a new group can have, as Clash spells them.
const KINDS: &[&str] = &["select", "url-test", "fallback", "load-balance"];

/// The members' height: four rows of tiles.
const MEMBERS_HEIGHT: f64 = 264.0;
/// The seconds between a group's tests when it names none.
const DEFAULT_INTERVAL: &str = "300";
/// The interval's field: a number of seconds.
const INTERVAL_WIDTH: f64 = 120.0;

/// What the fields hold.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct GroupValues {
    pub name: String,
    /// The type as Clash spells it.
    pub kind: String,
    /// The URL the group's tests ask for.
    pub url: String,
    /// The seconds between its tests.
    pub interval: String,
    /// The members, in the group's order.
    pub members: Vec<String>,
}

#[derive(Debug, Clone)]
struct MemberTilesMemo {
    lang: Lang,
    has_inventory: bool,
    source_revision: Option<String>,
    open: bool,
    members_revision: u64,
    index: Rc<HashMap<String, usize>>,
    tiles: Rc<Vec<Rc<Tile>>>,
}

/// The fields of a new group or of a change to one.
#[derive(Debug, Clone)]
pub struct GroupForm {
    /// The group the form changes, as the dialog opened on it.
    original: Option<GroupValues>,
    pub values: GroupValues,
    /// Everything the group can list, in the order the tiles keep.
    pub candidates: Vec<String>,
    selected: HashSet<String>,
    members_revision: u64,
    tiles: RefCell<Option<MemberTilesMemo>>,
}

impl PartialEq for GroupForm {
    fn eq(&self, other: &Self) -> bool {
        self.original == other.original
            && self.values == other.values
            && self.candidates == other.candidates
    }
}

/// Whether a group of `kind` tests its members by itself, and so reads a
/// test URL and the seconds between tests: the Core tests the members of
/// these types on a timer and of no other.
fn tests(kind: &str) -> bool {
    matches!(kind, "url-test" | "fallback" | "load-balance")
}

/// What a group can list: `first`, then the other groups, the nodes and the
/// built-in outbounds, the group itself left out.
fn candidates(inventory: &ProfileInventory, own: Option<&str>, first: &[String]) -> Vec<String> {
    let mut seen: HashSet<&str> = first.iter().map(String::as_str).chain(own).collect();
    let mut names = Vec::with_capacity(
        first.len() + inventory.groups.len() + inventory.proxies.len() + BUILT_IN_POLICIES.len(),
    );
    names.extend(first.iter().cloned());
    let listed = inventory
        .groups
        .iter()
        .map(|group| group.name.as_str())
        .chain(inventory.proxies.iter().map(|node| node.name.as_str()))
        .chain(BUILT_IN_POLICIES.iter().copied());
    for name in listed {
        if seen.insert(name) {
            names.push(name.to_string());
        }
    }
    names
}

impl GroupForm {
    /// A new group's fields, with what `inventory` lets it list.
    pub fn new(inventory: &ProfileInventory) -> Self {
        Self {
            original: None,
            values: GroupValues {
                kind: KINDS[0].into(),
                ..GroupValues::default()
            },
            candidates: candidates(inventory, None, &[]),
            selected: HashSet::new(),
            members_revision: 0,
            tiles: RefCell::new(None),
        }
    }

    /// The fields of a change to `group`.
    pub fn edit(inventory: &ProfileInventory, group: &SavedPolicyGroup) -> Self {
        let selected: HashSet<String> = group.members.iter().cloned().collect();
        let values = GroupValues {
            name: group.name.clone(),
            kind: group.kind.clone(),
            url: group.test_url.clone().unwrap_or_default(),
            interval: group
                .interval
                .map(|seconds| seconds.to_string())
                .unwrap_or_default(),
            members: group.members.to_vec(),
        };
        Self {
            candidates: candidates(inventory, Some(&group.name), &group.members),
            original: Some(values.clone()),
            values,
            selected,
            members_revision: 0,
            tiles: RefCell::new(None),
        }
    }

    /// The name of the group the form changes, `None` for a new one.
    pub fn entry(&self) -> Option<&str> {
        self.original.as_ref().map(|group| group.name.as_str())
    }

    /// Takes `member` out of the group, or in after the others.
    pub fn toggle_member(&mut self, member: &str) {
        let now_selected = if self.selected.remove(member) {
            if let Some(at) = self
                .values
                .members
                .iter()
                .position(|listed| listed == member)
            {
                self.values.members.remove(at);
            }
            false
        } else {
            self.selected.insert(member.to_string());
            self.values.members.push(member.to_string());
            true
        };
        self.members_revision = self.members_revision.wrapping_add(1);
        if let Some(memo) = self.tiles.get_mut() {
            if let Some(&at) = memo.index.get(member) {
                let tiles = Rc::make_mut(&mut memo.tiles);
                if let Some(tile) = tiles.get_mut(at) {
                    Rc::make_mut(tile).selected = now_selected;
                }
                memo.members_revision = self.members_revision;
            }
        }
    }

    fn member_tiles(
        &self,
        words: Text,
        inventory: Option<&ProfileInventory>,
        open: bool,
    ) -> Rc<Vec<Rc<Tile>>> {
        let has_inventory = inventory.is_some();
        let source_revision = inventory.map(|inv| inv.source_revision.as_str());
        let mut memo = self.tiles.borrow_mut();
        if let Some(cached) = memo.as_mut() {
            let same_source = cached.lang == words.0
                && cached.has_inventory == has_inventory
                && cached.source_revision.as_deref() == source_revision
                && cached.members_revision == self.members_revision
                && self.selected.len() == self.values.members.len();
            if same_source {
                if cached.open != open {
                    let tiles = Rc::make_mut(&mut cached.tiles);
                    for tile in tiles.iter_mut() {
                        Rc::make_mut(tile).pressable = open;
                    }
                    cached.open = open;
                }
                return cached.tiles.clone();
            }
        }
        let kinds: HashMap<&str, &str> = inventory
            .into_iter()
            .flat_map(|inventory| {
                let nodes = inventory
                    .proxies
                    .iter()
                    .map(|node| (node.name.as_str(), tile_protocol_label(&node.protocol)));
                let groups = inventory
                    .groups
                    .iter()
                    .map(|group| (group.name.as_str(), kind_label(&group.kind)));
                nodes.chain(groups)
            })
            .collect();
        let proxy_badges: HashMap<&str, Vec<crate::node::Badge>> = inventory
            .into_iter()
            .flat_map(|inventory| {
                inventory
                    .proxies
                    .iter()
                    .map(|node| (node.name.as_str(), node_badges(node)))
            })
            .collect();
        let selected_fallback: Option<HashSet<&str>> = (self.selected.len()
            != self.values.members.len())
        .then(|| self.values.members.iter().map(String::as_str).collect());
        let mut index = HashMap::with_capacity(self.candidates.len());
        let mut built = Vec::with_capacity(self.candidates.len());
        for (at, name) in self.candidates.iter().enumerate() {
            index.insert(name.clone(), at);
            let kind = match kinds.get(name.as_str()) {
                Some(kind) => (*kind).to_string(),
                None if BUILT_IN_POLICIES.contains(&name.as_str()) => {
                    words.builtin_outbound().to_string()
                }
                None => String::new(),
            };
            let mut tile = plain_tile(name, name, kind);
            if let Some(badges) = proxy_badges.get(name.as_str()) {
                tile.badges = badges.clone();
            }
            tile.selected = match &selected_fallback {
                Some(set) => set.contains(name.as_str()),
                None => self.selected.contains(name.as_str()),
            };
            tile.pressable = open;
            built.push(Rc::new(tile));
        }
        let tiles = Rc::new(built);
        *memo = Some(MemberTilesMemo {
            lang: words.0,
            has_inventory,
            source_revision: source_revision.map(str::to_owned),
            open,
            members_revision: self.members_revision,
            index: Rc::new(index),
            tiles: tiles.clone(),
        });
        tiles
    }

    /// The seconds between tests the form names; `None` when it names
    /// none, `Err` when what it names is no number of seconds.
    fn interval(&self) -> Result<Option<u64>, ()> {
        match self.values.interval.trim() {
            "" => Ok(None),
            seconds => seconds
                .parse()
                .ok()
                .filter(|seconds| *seconds > 0)
                .map(Some)
                .ok_or(()),
        }
    }

    /// Whether the fields hold what a group of the type needs.
    pub fn complete(&self) -> bool {
        !self.values.name.trim().is_empty()
            && !self.values.members.is_empty()
            && (!tests(&self.values.kind) || self.interval().is_ok())
    }

    /// A new group's keys, in the order they are written.
    pub fn fields(&self) -> Vec<(String, FieldValue)> {
        let values = &self.values;
        let mut fields = vec![
            (
                "name".to_string(),
                FieldValue::Text(values.name.trim().into()),
            ),
            ("type".to_string(), FieldValue::Text(values.kind.clone())),
            (
                "proxies".to_string(),
                FieldValue::Names(values.members.clone()),
            ),
        ];
        if tests(&values.kind) {
            let url = values.url.trim();
            if !url.is_empty() {
                fields.push(("url".into(), FieldValue::Text(url.into())));
            }
            if let Ok(Some(seconds)) = self.interval() {
                fields.push(("interval".into(), FieldValue::Number(seconds)));
            }
        }
        fields
    }

    /// What a save changes of the group the form was opened on. A group
    /// that does not test keeps the test URL and interval the file has:
    /// the form has no fields for them.
    pub fn changes(&self) -> Vec<FieldChange> {
        let Some(was) = &self.original else {
            return Vec::new();
        };
        let values = &self.values;
        let mut changes: Vec<FieldChange> = Vec::new();
        let name = values.name.trim();
        if name != was.name {
            changes.push(("name".into(), Some(FieldValue::Text(name.into()))));
        }
        if values.kind != was.kind {
            changes.push(("type".into(), Some(FieldValue::Text(values.kind.clone()))));
        }
        if values.members != was.members {
            changes.push((
                "proxies".into(),
                Some(FieldValue::Names(values.members.clone())),
            ));
        }
        if tests(&values.kind) {
            let url = values.url.trim();
            if url != was.url {
                changes.push((
                    "url".into(),
                    (!url.is_empty()).then(|| FieldValue::Text(url.into())),
                ));
            }
            if values.interval.trim() != was.interval {
                if let Ok(seconds) = self.interval() {
                    changes.push(("interval".into(), seconds.map(FieldValue::Number)));
                }
            }
        }
        changes
    }
}

/// The form's rows: the name and type, the group's own tests where its
/// type tests, and the members, which take changes while the dialog is
/// `open`. `inventory` tells what each candidate is.
pub(super) fn rows(
    words: Text,
    inventory: Option<&ProfileInventory>,
    form: &GroupForm,
    open: bool,
) -> Vec<Node> {
    let values = &form.values;
    let half = (WIDTH - GAP) / 2.0;

    let kinds = KINDS.iter().map(|kind| (*kind).to_string()).collect();
    let identity = row(
        GAP,
        vec![
            labelled(
                words.field_name(),
                text_field(values.name.clone(), words.field_required(), open, |name| {
                    Msg::Policies(PoliciesMsg::DraftName(name))
                }),
            )
            .width(half),
            labelled(
                words.field_kind(),
                choice(
                    kinds,
                    &values.kind,
                    |kind| kind_label(kind).into(),
                    open,
                    |kind| Msg::Policies(PoliciesMsg::DraftKind(kind)),
                ),
            )
            .grow(),
        ],
    );

    // Keyed, as the members are: they keep their controls while the row
    // between the type and them comes and goes with the type.
    let testing = tests(&values.kind).then(|| {
        row(
            GAP,
            vec![
                labelled(
                    words.field_test_url(),
                    text_field(
                        values.url.clone(),
                        egrio_core::DEFAULT_PROBE_TEST_URL,
                        open,
                        |url| Msg::Policies(PoliciesMsg::DraftUrl(url)),
                    ),
                )
                .grow(),
                labelled(
                    words.field_interval(),
                    text_field(values.interval.clone(), DEFAULT_INTERVAL, open, |seconds| {
                        Msg::Policies(PoliciesMsg::DraftInterval(seconds))
                    }),
                )
                .width(INTERVAL_WIDTH),
            ],
        )
        .key("testing")
    });

    let member_tiles = form.member_tiles(words, inventory, open);
    let members = column(
        6.0,
        vec![
            caption(words.members_caption(values.members.len())),
            tiles(Tiles {
                tiles: member_tiles,
                min_width: TILE_MIN_WIDTH - 30.0,
                height: TILE_HEIGHT,
                empty: None,
                check: true,
                on_press: Some(Handler::new(|member| {
                    Msg::Policies(PoliciesMsg::DraftMember(member))
                })),
                buttons: Vec::new(),
                buttons_below: false,
                on_move: None,
                fixed: 0,
            })
            .height(MEMBERS_HEIGHT),
        ],
    )
    .key("members");

    std::iter::once(identity)
        .chain(testing)
        .chain([members])
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::latency::tests::{group, inventory, node};
    use crate::node::Kind;
    use crate::text::Lang;

    fn text(value: &str) -> FieldValue {
        FieldValue::Text(value.into())
    }

    fn names(names: &[&str]) -> FieldValue {
        FieldValue::Names(names.iter().map(|name| (*name).to_string()).collect())
    }

    fn profile() -> ProfileInventory {
        let mut auto = group("Auto", "url-test", &["TW", "HK"]);
        auto.test_url = Some("https://example.com/204".into());
        auto.interval = Some(600);
        inventory(
            vec![node("HK"), node("TW"), node("JP")],
            vec![group("Proxy", "select", &["Auto", "HK"]), auto],
        )
    }

    #[test]
    fn a_new_group_lists_everything_and_writes_what_its_type_reads() {
        let inventory = profile();
        let mut form = GroupForm::new(&inventory);
        assert_eq!(
            form.candidates,
            ["Proxy", "Auto", "HK", "TW", "JP", "DIRECT", "REJECT"]
        );
        form.values.name = " Media ".into();
        assert!(!form.complete(), "a group needs a member");
        form.toggle_member("JP");
        form.toggle_member("HK");
        form.toggle_member("DIRECT");
        form.toggle_member("HK");
        assert!(form.complete());
        // A Select group does not test: what the fields held is not written.
        form.values.url = "https://example.com/204".into();
        assert_eq!(
            form.fields(),
            [
                ("name".to_string(), text("Media")),
                ("type".to_string(), text("select")),
                ("proxies".to_string(), names(&["JP", "DIRECT"])),
            ]
        );

        form.values.kind = "fallback".into();
        form.values.interval = "soon".into();
        assert!(!form.complete(), "an interval is a number of seconds");
        form.values.interval = "120".into();
        assert_eq!(
            form.fields(),
            [
                ("name".to_string(), text("Media")),
                ("type".to_string(), text("fallback")),
                ("proxies".to_string(), names(&["JP", "DIRECT"])),
                ("url".to_string(), text("https://example.com/204")),
                ("interval".to_string(), FieldValue::Number(120)),
            ]
        );
    }

    #[test]
    fn an_edit_keeps_the_groups_order_and_writes_only_what_changed() {
        let inventory = profile();
        let mut form = GroupForm::edit(&inventory, &inventory.groups[1]);
        assert_eq!(form.entry(), Some("Auto"));
        assert_eq!(
            form.candidates,
            ["TW", "HK", "Proxy", "JP", "DIRECT", "REJECT"],
            "its members first, as it orders them, and not itself"
        );
        assert!(form.changes().is_empty(), "nothing changed yet");

        form.toggle_member("JP");
        form.toggle_member("TW");
        form.values.name = "Fastest".into();
        form.values.url = String::new();
        form.values.interval = "300".into();
        assert_eq!(
            form.changes(),
            [
                ("name".to_string(), Some(text("Fastest"))),
                ("proxies".to_string(), Some(names(&["HK", "JP"]))),
                ("url".to_string(), None),
                ("interval".to_string(), Some(FieldValue::Number(300))),
            ]
        );

        // As a Select group it keeps the test URL and interval the file has.
        let mut form = GroupForm::edit(&inventory, &inventory.groups[1]);
        form.values.kind = "select".into();
        form.values.url = String::new();
        assert_eq!(form.changes(), [("type".to_string(), Some(text("select")))]);
    }

    #[test]
    fn the_members_are_tiles_that_keep_their_places() {
        let inventory = profile();
        let mut form = GroupForm::edit(&inventory, &inventory.groups[0]);
        let grid = |form: &GroupForm, open: bool| {
            let rows = rows(Text(Lang::En), Some(&inventory), form, open);
            let members = rows.last().expect("the form ends in its members");
            let Kind::Tiles(tiles) = &members.children[1].kind else {
                panic!("the members are tiles under their caption");
            };
            tiles.clone()
        };
        let shown = grid(&form, true);
        let listed = |tiles: &Tiles| -> Vec<(String, String, bool)> {
            tiles
                .tiles
                .iter()
                .map(|tile| (tile.title.clone(), tile.kind.clone(), tile.selected))
                .collect()
        };
        assert!(shown.check);
        assert_eq!(
            listed(&shown),
            [
                ("Auto".to_string(), "URL-Test".to_string(), true),
                ("HK".to_string(), "Trojan".to_string(), true),
                ("TW".to_string(), "Trojan".to_string(), false),
                ("JP".to_string(), "Trojan".to_string(), false),
                ("DIRECT".to_string(), "Built-in".to_string(), false),
                ("REJECT".to_string(), "Built-in".to_string(), false),
            ]
        );
        let press = shown.on_press.as_ref().unwrap().call("Auto".into());
        assert!(
            matches!(press, Msg::Policies(PoliciesMsg::DraftMember(ref name)) if name == "Auto")
        );

        form.toggle_member("Auto");
        form.toggle_member("JP");
        let titles = |tiles: &Tiles| -> Vec<String> {
            tiles.tiles.iter().map(|tile| tile.title.clone()).collect()
        };
        let changed = grid(&form, true);
        assert_eq!(titles(&changed), titles(&shown));
        assert!(!changed.tiles[0].selected && changed.tiles[3].selected);
        assert_eq!(form.values.members, ["HK", "JP"]);

        // While the dialog writes.
        assert!(grid(&form, false).tiles.iter().all(|tile| !tile.pressable));
    }

    #[test]
    fn the_test_url_and_interval_show_for_the_types_that_test() {
        let inventory = profile();
        let mut form = GroupForm::edit(&inventory, &inventory.groups[1]);
        let keys = |form: &GroupForm| -> Vec<Option<String>> {
            rows(Text(Lang::En), Some(&inventory), form, true)
                .into_iter()
                .map(|row| row.key)
                .collect()
        };
        let (testing, members) = (Some("testing".to_string()), Some("members".to_string()));
        for kind in ["url-test", "fallback", "load-balance"] {
            form.values.kind = kind.into();
            assert_eq!(keys(&form), [None, testing.clone(), members.clone()]);
        }
        // A type the Core does not test, the one a file may name included.
        for kind in ["select", "relay"] {
            form.values.kind = kind.into();
            assert_eq!(keys(&form), [None, members.clone()]);
        }
        assert_eq!(
            form.values.url, "https://example.com/204",
            "what the fields held comes back with a type that tests"
        );
        let mut placeholders = Vec::new();
        fn collect(node: &Node, out: &mut Vec<String>) {
            if let Kind::TextField(field) = &node.kind {
                out.push(field.placeholder.clone());
            }
            for child in &node.children {
                collect(child, out);
            }
        }
        form.values.kind = "url-test".into();
        for row in rows(Text(Lang::En), Some(&inventory), &form, true) {
            collect(&row, &mut placeholders);
        }
        assert_eq!(
            placeholders,
            ["Required", egrio_core::DEFAULT_PROBE_TEST_URL, "300"]
        );
    }

    #[test]
    fn editing_fields_reuses_cached_member_tiles_on_large_inventories() {
        let nodes: Vec<_> = (0..5_000).map(|i| node(&format!("N-{i}"))).collect();
        let member_names: Vec<String> = (0..5_000).map(|i| format!("N-{i}")).collect();
        let member_refs: Vec<&str> = member_names.iter().map(String::as_str).collect();
        let inventory = inventory(nodes, vec![group("All", "url-test", &member_refs)]);
        let mut form = GroupForm::edit(&inventory, &inventory.groups[0]);

        let tiles_of = |form: &GroupForm, open: bool| {
            let built = rows(Text(Lang::En), Some(&inventory), form, open);
            let members = built.last().expect("members row");
            let Kind::Tiles(tiles) = &members.children[1].kind else {
                panic!("expected tiles");
            };
            tiles.tiles.clone()
        };

        let initial = tiles_of(&form, true);
        assert_eq!(initial.len(), 5_002);
        assert!(initial[..5_000].iter().all(|tile| tile.selected));

        // Typing into text fields or changing kind reuses the exact `Rc<Vec<Rc<Tile>>>`.
        form.values.name = "All-Fast".into();
        form.values.url = "https://cp.cloudflare.com/generate_204".into();
        form.values.interval = "180".into();
        let after_text = tiles_of(&form, true);
        assert!(Rc::ptr_eq(&initial, &after_text));

        // Toggling one member replaces only that tile's `Rc<Tile>` and keeps siblings shared.
        form.toggle_member("N-42");
        let after_toggle = tiles_of(&form, true);
        assert!(!after_toggle[42].selected);
        assert!(Rc::ptr_eq(&initial[0], &after_toggle[0]));
        assert!(Rc::ptr_eq(&initial[4_999], &after_toggle[4_999]));
    }
}
