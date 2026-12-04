//! The nodes page: every node the active profile lists, as tiles. Over them
//! a caption counts them, and at the end of its row are the test of all of
//! them and the new node. A tile shows the node's protocol, the outbound it
//! dials through and a mark for a test URL of its own. Its latency is a
//! button of its own that tests it; pressing the tile edits the node in a
//! dialog ([`super::entry_form`]), and dragging it puts the node in another
//! place of the profile's list.

use std::cell::RefCell;
use std::rc::Rc;

use egrio_desktop::profile_store::{SavedNodeTrait, SavedProfileSummary, SavedProxyNode};

use crate::inventory::Inventory;
use crate::latency::{milliseconds_text, milliseconds_tone, testable, Latency, Probe, Tested};
use crate::msg::{Msg, NodesMsg};
use crate::node::{
    caption, card, column, icon_button, placeholder, row, spacer, tiles, Badge, Handler, Icon,
    Node, Tile, TileButton, TileValue, Tiles, Tone,
};
use crate::state::{Remote, State};
use crate::text::{Lang, Text};

pub(super) const TILE_MIN_WIDTH: f64 = 200.0;
/// The tiles' and the policies page's cards' one height, so their rows line
/// up.
pub(super) const TILE_HEIGHT: f64 = 64.0;

/// What the nodes page keeps: the tiles built for the last render, reused
/// while nothing they show changed, and updated incrementally on probe ticks.
#[derive(Debug, Default)]
pub struct NodesPage {
    memo: RefCell<Option<CachedNodes>>,
}

#[derive(Debug)]
struct CachedNodes {
    key: MemoKey,
    probes: Vec<Option<Probe>>,
    tiles: Rc<Vec<Rc<Tile>>>,
    can_test: bool,
}

/// What the tiles are built from: the inventory and the test results, by
/// the counts of their changes, and the language.
#[derive(Debug, Clone, PartialEq)]
struct MemoKey {
    inventory: u64,
    latency: u64,
    lang: Lang,
}

impl NodesPage {
    /// Gives back the tiles built for the last render; the next builds them.
    pub fn forget_rows(&mut self) {
        *self.memo.get_mut() = None;
    }

    fn built(
        &self,
        key: MemoKey,
        profile_id: &str,
        latency: &Latency,
        nodes: &[SavedProxyNode],
        text: Text,
    ) -> (Rc<Vec<Rc<Tile>>>, bool) {
        let mut memo = self.memo.borrow_mut();
        if let Some(cached) = memo.as_ref() {
            if cached.key == key {
                return (cached.tiles.clone(), cached.can_test);
            }
            if cached.key.inventory == key.inventory
                && cached.key.lang == key.lang
                && cached.tiles.len() == nodes.len()
            {
                let mut probes = Vec::with_capacity(nodes.len());
                let mut tiles = Vec::with_capacity(nodes.len());
                let mut any_changed = false;
                let mut can_test = false;
                for (index, node) in nodes.iter().enumerate() {
                    let probe = latency.probe_for(profile_id, node);
                    if probe == cached.probes[index].as_ref() {
                        let tile = cached.tiles[index].clone();
                        can_test |= tile.buttons;
                        probes.push(cached.probes[index].clone());
                        tiles.push(tile);
                    } else {
                        any_changed = true;
                        let mut tile = node_tile(node, probe, text);
                        tile.pressable = true;
                        can_test |= tile.buttons;
                        probes.push(probe.cloned());
                        tiles.push(Rc::new(tile));
                    }
                }
                let tiles = if any_changed {
                    Rc::new(tiles)
                } else {
                    cached.tiles.clone()
                };
                *memo = Some(CachedNodes {
                    key,
                    probes,
                    tiles: tiles.clone(),
                    can_test,
                });
                return (tiles, can_test);
            }
        }
        let mut probes = Vec::with_capacity(nodes.len());
        let mut tiles = Vec::with_capacity(nodes.len());
        let mut can_test = false;
        for node in nodes {
            let probe = latency.probe_for(profile_id, node);
            let mut tile = node_tile(node, probe, text);
            tile.pressable = true;
            can_test |= tile.buttons;
            probes.push(probe.cloned());
            tiles.push(Rc::new(tile));
        }
        let tiles = Rc::new(tiles);
        *memo = Some(CachedNodes {
            key,
            probes,
            tiles: tiles.clone(),
            can_test,
        });
        (tiles, can_test)
    }
}

/// Compact protocol label for node tiles so capability and hop badges fit cleanly.
pub(super) fn tile_protocol_label(protocol: &str) -> &str {
    match protocol {
        "shadowsocks" | "ss" => "SS",
        other => protocol_label(other),
    }
}

/// Protocol names are proper nouns, the same in every language.
pub(super) fn protocol_label(protocol: &str) -> &str {
    match protocol {
        "direct" => "DIRECT",
        "reject" => "REJECT",
        "http" => "HTTP",
        "socks5" => "SOCKS5",
        "shadowsocks" => "Shadowsocks",
        "vmess" => "VMess",
        "vless" => "VLESS",
        "trojan" => "Trojan",
        "hysteria2" => "Hysteria2",
        "anytls" => "AnyTLS",
        "tuic" => "TUIC",
        "openvpn" => "OpenVPN",
        "wireguard" | "wg" => "WireGuard",
        other => other,
    }
}

/// A latency as a tile shows it, a group's derived from its members.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reading {
    Testing,
    Ready(u32),
    Failed,
}

impl Reading {
    pub(super) fn of(probe: &Probe) -> Self {
        match probe {
            Probe::Testing => Reading::Testing,
            Probe::Ready(milliseconds) => Reading::Ready(*milliseconds),
            Probe::Failed(_) => Reading::Failed,
        }
    }

    /// Colored like the tray: green under 200 ms, orange under 500.
    pub(super) fn value(self, text: Text) -> TileValue {
        match self {
            Reading::Testing => TileValue::Progress,
            Reading::Failed => TileValue::Text {
                text: text.latency_timeout().into(),
                tone: Tone::Danger,
            },
            Reading::Ready(milliseconds) => TileValue::Text {
                text: milliseconds_text(milliseconds),
                tone: milliseconds_tone(milliseconds),
            },
        }
    }
}

/// The one button of the tiles that show a latency: it tests what its tile
/// stands for, which `test` asks for by the tile's key.
pub(super) fn test_button(text: Text, test: impl Fn(String) -> Msg + 'static) -> TileButton {
    TileButton {
        icon: Icon::Zap,
        label: text.press_to_test().into(),
        on_press: Handler::new(test),
    }
}

/// A tile that neither is chosen nor takes a press; its grid decides.
pub(super) fn plain_tile(key: &str, title: &str, kind: String) -> Tile {
    Tile {
        key: key.into(),
        title: title.into(),
        kind,
        detail: None,
        badges: Vec::new(),
        value: TileValue::None,
        selected: false,
        pressable: false,
        buttons: false,
        dimmed: false,
        tooltip: None,
    }
}

/// Capability and hop pills shown on a usable node's second line.
pub(super) fn node_badges(node: &SavedProxyNode) -> Vec<Badge> {
    if node.unsupported.is_some() {
        return Vec::new();
    }
    let mut badges = Vec::with_capacity(node.traits.len() + 2);
    for item in &node.traits {
        match item {
            SavedNodeTrait::Transport(label) => badges.push(Badge {
                text: label.clone(),
                tone: Tone::Muted,
            }),
            SavedNodeTrait::Feature(label) => badges.push(Badge {
                text: label.clone(),
                tone: Tone::Accent,
            }),
        }
    }
    if node.udp {
        badges.push(Badge {
            text: "UDP".into(),
            tone: Tone::Muted,
        });
    }
    if let Some(via) = &node.dialer_proxy {
        badges.push(Badge {
            text: format!("→ {via}"),
            tone: Tone::Muted,
        });
    }
    badges
}

/// A node's tile: its title and latency on the first line, its protocol,
/// distinguishing traits, UDP support and chained hop on the second line;
/// faded with the reason when the Core cannot connect through it.
pub(super) fn node_tile(node: &SavedProxyNode, probe: Option<&Probe>, text: Text) -> Tile {
    let mut tile = plain_tile(
        &node.name,
        &node.name,
        tile_protocol_label(&node.protocol).into(),
    );
    if let Some(reason) = &node.unsupported {
        tile.value = TileValue::Text {
            text: text.unsupported_badge().into(),
            tone: Tone::Muted,
        };
        tile.dimmed = true;
        tile.tooltip = Some(text.unsupported_node_hint(reason));
        return tile;
    }
    tile.badges = node_badges(node);
    let reading = probe.map(Reading::of);
    if let Some(reading) = reading {
        tile.value = reading.value(text);
    }
    tile.buttons = testable(node) && reading != Some(Reading::Testing);
    if let Some(Probe::Failed(error)) = probe {
        tile.tooltip = Some(text.latency_failed(error));
    }
    tile
}

fn no_profile_card(title: &str) -> Node {
    card(vec![placeholder(title, None).grow()]).grow()
}

/// The active profile and its nodes and groups, or the card that says why
/// a page has none to show.
pub(super) fn shown(state: &State) -> Result<(&SavedProfileSummary, &Inventory), Node> {
    let text = state.text();
    let summary = match &state.active_profile {
        Remote::Ready(Some(profile)) => profile,
        Remote::Ready(None) => return Err(no_profile_card(text.nodes_no_profile())),
        Remote::Loading => return Err(no_profile_card(text.loading())),
        Remote::Failed(_) => return Err(no_profile_card(text.fetch_failed())),
    };
    match state.inventory.for_profile(&summary.id) {
        Some(inventory) => Ok((summary, inventory)),
        None => Err(no_profile_card(
            if matches!(state.inventory.read(), Remote::Failed(_)) {
                text.fetch_failed()
            } else {
                text.loading()
            },
        )),
    }
}

/// Whether the tiles of the profile's lists can be dragged to another place:
/// not while an order is being saved, which the next would be made against.
pub(super) fn movable(state: &State) -> bool {
    !state.inventory.ordering()
}

pub fn view(state: &State) -> Node {
    let text = state.text();
    let (summary, inventory) = match shown(state) {
        Ok(shown) => shown,
        Err(card) => return card,
    };
    let page = &state.nodes;
    let key = MemoKey {
        inventory: state.inventory.revision(),
        latency: state.latency.revision(),
        lang: state.lang,
    };
    let nodes = &inventory.inventory.proxies;
    let (node_tiles, can_test) = page.built(key, &summary.id, &state.latency, nodes, text);
    let header = row(
        8.0,
        vec![
            caption(text.nodes_caption(nodes.len())),
            spacer(),
            icon_button(Icon::Zap)
                .enabled(can_test)
                .on_press(Msg::Test(Tested::Every))
                .tooltip(Some(text.test_all_nodes().into())),
            icon_button(Icon::Add)
                .on_press(Msg::Nodes(NodesMsg::Add))
                .tooltip(Some(text.add_node().into())),
        ],
    );
    let grid = tiles(Tiles {
        tiles: node_tiles,
        min_width: TILE_MIN_WIDTH,
        height: TILE_HEIGHT,
        empty: Some(text.nodes_empty().into()),
        check: false,
        on_press: Some(Handler::new(|name| Msg::Nodes(NodesMsg::Edit(name)))),
        buttons: vec![test_button(text, |name| Msg::Test(Tested::Named(name)))],
        buttons_below: false,
        on_move: movable(state).then(|| Handler::new(|moved| Msg::Nodes(NodesMsg::Move(moved)))),
        fixed: 0,
    })
    // A grid of its own for each profile, which starts at the top.
    .key(format!("{}:nodes", summary.id))
    .grow();
    column(8.0, vec![header, grid]).grow()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::latency::tests::{inventory, node};
    use crate::latency::ProbeTarget;
    use crate::node::Kind;
    use crate::order::Move;
    use egrio_core::TrafficPolicyMode;
    use egrio_desktop::profile_store::{EntryList, ProfileInventory};
    use std::collections::HashMap;

    pub(crate) fn profile(
        mode: TrafficPolicyMode,
        global_outbound: Option<&str>,
    ) -> SavedProfileSummary {
        SavedProfileSummary {
            source_revision: "r".into(),
            traffic_policy_mode: mode,
            global_outbound: global_outbound.map(String::from),
            ..crate::latency::tests::profile_summary("p", "Profile")
        }
    }

    /// A state whose active profile, in Rule mode, has `inventory`.
    pub(crate) fn state_with(inventory: ProfileInventory, selections: &[(&str, &str)]) -> State {
        let mut state = State::new(Lang::En);
        state.active_profile = Remote::Ready(Some(profile(TrafficPolicyMode::Rule, None)));
        state.inventory.set(Remote::Ready(Inventory {
            inventory,
            selections: selections
                .iter()
                .map(|(group, member)| ((*group).into(), (*member).into()))
                .collect(),
            automatic: HashMap::new(),
        }));
        state
    }

    pub(crate) fn measure(state: &mut State, name: &str, result: Result<u32, String>) {
        let inventory = &state.inventory.for_profile("p").unwrap().inventory;
        let node = inventory
            .proxies
            .iter()
            .find(|node| node.name == name)
            .unwrap();
        let target = ProbeTarget::of("p", node).unwrap();
        state.latency.request([target.clone()]);
        state.latency.start();
        state.latency.finish(target, result);
    }

    fn start(state: &mut State, name: &str) {
        let inventory = &state.inventory.for_profile("p").unwrap().inventory;
        let node = inventory
            .proxies
            .iter()
            .find(|node| node.name == name)
            .unwrap();
        state.latency.request(ProbeTarget::of("p", node));
    }

    fn grid(state: &State) -> Tiles {
        let Kind::Tiles(tiles) = &view(state).children[1].kind else {
            panic!("the page is its header over the tiles");
        };
        tiles.clone()
    }

    pub(crate) fn value_text(tile: &Tile) -> Option<(&str, Tone)> {
        match &tile.value {
            TileValue::Text { text, tone } => Some((text.as_str(), *tone)),
            _ => None,
        }
    }

    #[test]
    fn every_node_lists_with_its_traits_udp_and_dialer_and_a_press_edits_it() {
        let mut vless = node("HK-VLESS");
        vless.protocol = "vless".into();
        vless.udp = true;
        vless.traits = vec![
            SavedNodeTrait::Transport("WS".into()),
            SavedNodeTrait::Feature("REALITY".into()),
        ];
        let mut chained = node("Chained");
        chained.dialer_proxy = Some("Relay".into());
        chained.test_url = Some("https://example.com/204".into());
        let mut vmess = node("VMess");
        vmess.protocol = "vmess".into();
        vmess.unsupported = Some(egrio_core::ProxySupportIssue::UnsupportedProtocol(
            "vmess".into(),
        ));
        let state = state_with(inventory(vec![vless, chained, vmess], Vec::new()), &[]);
        let tree = view(&state);
        let Kind::Text(caption) = &tree.children[0].children[0].kind else {
            panic!("the header starts with the caption");
        };
        assert_eq!(caption.text, "Nodes 3");
        let grid = grid(&state);
        let titles: Vec<_> = grid.tiles.iter().map(|tile| tile.title.as_str()).collect();
        assert_eq!(titles, ["HK-VLESS", "Chained", "VMess"]);
        assert!(
            Rc::ptr_eq(&self::grid(&state).tiles, &self::grid(&state).tiles),
            "an unchanged page reuses its tiles"
        );
        let tiles = &grid.tiles;
        assert_eq!(tiles[0].kind, "VLESS");
        assert_eq!(tiles[0].value, TileValue::None, "untested");
        assert!(tiles[0].buttons && !tiles[0].selected);
        assert_eq!(
            tiles[0].badges,
            vec![
                Badge {
                    text: "WS".into(),
                    tone: Tone::Muted
                },
                Badge {
                    text: "REALITY".into(),
                    tone: Tone::Accent
                },
                Badge {
                    text: "UDP".into(),
                    tone: Tone::Muted
                },
            ]
        );
        assert_eq!(tiles[1].detail, None);
        assert_eq!(
            tiles[1].badges,
            vec![Badge {
                text: "→ Relay".into(),
                tone: Tone::Muted
            }]
        );
        assert_eq!(
            tiles[1].tooltip, None,
            "custom test-url is not surfaced on the tile"
        );
        assert!(tiles[2].dimmed && !tiles[2].buttons);
        assert!(tiles[2].badges.is_empty());
        assert_eq!(value_text(&tiles[2]), Some(("Unsupported", Tone::Muted)));
        assert!(tiles[2]
            .tooltip
            .as_deref()
            .is_some_and(|tooltip| tooltip.contains("vmess nodes are not supported yet")));
        assert!(
            tiles.iter().all(|tile| tile.pressable),
            "a node the Core cannot use is edited or deleted like the others"
        );
        let press = grid.on_press.as_ref().unwrap().call("VMess".into());
        assert!(matches!(press, Msg::Nodes(NodesMsg::Edit(ref name)) if name == "VMess"));
        let [button] = grid.buttons.as_slice() else {
            panic!("a node's tile has the test for its one button");
        };
        assert_eq!(button.icon, Icon::Zap);
        let test = button.on_press.call("HK-VLESS".into());
        assert!(matches!(test, Msg::Test(Tested::Named(ref name)) if name == "HK-VLESS"));
    }

    #[test]
    fn latencies_take_the_trays_colors_and_a_running_test_takes_no_second() {
        let names = ["A", "B", "C", "D", "E", "F"];
        let mut state = state_with(
            inventory(names.iter().map(|name| node(name)).collect(), Vec::new()),
            &[],
        );
        measure(&mut state, "A", Ok(0));
        measure(&mut state, "B", Ok(199));
        measure(&mut state, "C", Ok(200));
        measure(&mut state, "D", Ok(500));
        measure(&mut state, "E", Err("timed out".into()));
        start(&mut state, "F");
        let grid = grid(&state);
        let tiles = &grid.tiles;
        assert_eq!(value_text(&tiles[0]), Some(("<1 ms", Tone::Success)));
        assert_eq!(value_text(&tiles[1]), Some(("199 ms", Tone::Success)));
        assert_eq!(value_text(&tiles[2]), Some(("200 ms", Tone::Warning)));
        assert_eq!(value_text(&tiles[3]), Some(("500 ms", Tone::Danger)));
        assert_eq!(value_text(&tiles[4]), Some(("Timeout", Tone::Danger)));
        assert!(tiles[4]
            .tooltip
            .as_deref()
            .is_some_and(|tooltip| tooltip.contains("timed out")));
        assert_eq!(tiles[5].value, TileValue::Progress);
        assert!(!tiles[5].buttons);
    }

    #[test]
    fn a_profile_with_groups_lists_its_nodes_alone() {
        use crate::latency::tests::group;
        let state = state_with(
            inventory(
                vec![node("HK"), node("TW")],
                vec![group("Proxy", "select", &["HK", "TW"])],
            ),
            &[("group-Proxy", "TW")],
        );
        let grid = grid(&state);
        let titles: Vec<_> = grid.tiles.iter().map(|tile| tile.title.as_str()).collect();
        assert_eq!(titles, ["HK", "TW"]);
        assert!(!grid.check && grid.tiles.iter().all(|tile| !tile.selected));
    }

    #[test]
    fn a_dragged_tile_asks_for_its_nodes_new_place_unless_an_order_is_being_saved() {
        let mut state = state_with(inventory(vec![node("HK"), node("TW")], Vec::new()), &[]);
        let grid = self::grid(&state);
        assert_eq!(grid.fixed, 0);
        let drag = Move {
            keys: vec!["TW".into()],
            to: 0,
        };
        let asked = grid.on_move.as_ref().unwrap().call(drag.clone());
        assert!(matches!(asked, Msg::Nodes(NodesMsg::Move(ref moved)) if *moved == drag));

        let order = drag.reorder(&["HK".to_string(), "TW".to_string()]);
        assert!(state.inventory.reorder(&EntryList::Nodes, &order));
        let grid = self::grid(&state);
        let titles: Vec<_> = grid.tiles.iter().map(|tile| tile.title.as_str()).collect();
        assert_eq!(
            titles,
            ["TW", "HK"],
            "the new order shows while it is saved"
        );
        assert!(grid.on_move.is_none());
        state.inventory.ordered();
        assert!(self::grid(&state).on_move.is_some());
    }

    #[test]
    fn without_a_profile_the_page_says_so() {
        let mut state = State::new(Lang::En);
        state.active_profile = Remote::Ready(None);
        let tree = view(&state);
        assert!(matches!(tree.kind, Kind::Card(_)));
        assert!(matches!(tree.children[0].kind, Kind::Placeholder(_)));
    }
}
