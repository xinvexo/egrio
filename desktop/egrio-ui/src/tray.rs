//! The tray's menu, described once from the state: the main window, the
//! outbound mode, the active profile's policy groups, the capture layers
//! and quit. Each group is a submenu: its latency test, then its members
//! with their latencies. A Select group's members can
//! be chosen and its title names the choice; the other groups' members are
//! listed. While a change runs, the menu waits like the window's controls.
//!
//! A node can appear in many groups. Its display state is computed once
//! for all of them; each member carries only its name and states.

use egrio_core::TrafficPolicyMode;
use egrio_platform::CaptureLayer;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::backend::{TrayAction, TrayGroup, TrayItem, TrayLatency, TrayMember, TrayView};
use crate::inventory::Inventory;
use crate::latency::{nodes_by_name, GroupNodes, Latency, Probe, ProbeTarget, Tested};
use crate::runtime::egress::{is_terminal_outbound, EgressHop, EgressRoute};
use crate::state::State;
use crate::text::{Lang, Text};

fn command(label: &str, action: TrayAction, enabled: bool, checked: bool) -> TrayItem {
    TrayItem::Command {
        label: label.into(),
        action,
        enabled,
        checked,
    }
}

/// Static group topology and last built `Arc<TrayGroup>`s across tray renders.
/// Latency ticks reuse shared `Arc<str>` member names, precomputed reachable
/// testable node indices, and unchanged `Arc<TrayGroup>`s without re-walking
/// nested groups or reallocating member strings.
#[derive(Debug, Default)]
pub struct Cache {
    key: Option<(String, String)>,
    nodes: Vec<CachedNode>,
    latencies: Vec<Option<TrayLatency>>,
    groups: Vec<CachedGroupPlan>,
    selections: HashMap<String, String>,
    automatic: HashMap<String, String>,
    topology_revision: u64,
    members_revision: u64,
}

#[derive(Debug, Clone)]
struct CachedNode {
    name: Arc<str>,
    protocol: Arc<str>,
    unsupported: bool,
    probe_target: Option<ProbeTarget>,
}

impl CachedNode {
    /// The node as a hop of an egress route, with what reaching it depends
    /// on when the Core can connect through it.
    fn hop(&self) -> EgressHop {
        EgressHop {
            name: self.name.to_string(),
            endpoint: self.probe_target.as_ref().map(|target| {
                let (server, port, dialer) = target.connection_parts();
                (
                    self.protocol.to_string(),
                    server.map(str::to_string),
                    port,
                    dialer.map(str::to_string),
                )
            }),
        }
    }
}

#[derive(Debug)]
struct CachedMemberPlan {
    name: Arc<str>,
    node_index: Option<usize>,
}

#[derive(Debug)]
struct CachedGroupPlan {
    group_id: String,
    group_name: String,
    selectable: bool,
    load_balance: bool,
    has_testable: bool,
    reachable_testable: Vec<usize>,
    members: Vec<CachedMemberPlan>,
    last: Option<Arc<TrayGroup>>,
}

impl CachedGroupPlan {
    fn has_member(&self, name: &str) -> bool {
        self.members
            .iter()
            .any(|member| member.name.as_ref() == name)
    }

    fn member_in_use<'a>(
        &'a self,
        state: &'a State,
        selections: &'a HashMap<String, String>,
        automatic: &'a HashMap<String, String>,
    ) -> Option<&'a str> {
        if self.selectable {
            state
                .choosing(&self.group_id)
                .or_else(|| {
                    selections
                        .get(&self.group_id)
                        .map(String::as_str)
                        .filter(|chosen| self.has_member(chosen))
                })
                .or_else(|| self.members.first().map(|member| member.name.as_ref()))
        } else {
            automatic
                .get(&self.group_id)
                .map(String::as_str)
                .filter(|member| self.has_member(member))
        }
    }
}

impl Cache {
    pub fn revision(&self) -> u64 {
        self.topology_revision.wrapping_add(self.members_revision)
    }

    pub fn matches_source(&self, profile_id: &str, source_revision: &str) -> bool {
        self.key
            .as_ref()
            .is_some_and(|(id, rev)| id == profile_id && rev == source_revision)
    }

    /// How proxied traffic leaves under `mode`, which keys the egress lookup:
    /// `None` when this is not the topology of the profile's current source,
    /// `Some(None)` when nothing leaves through a proxy. In Rule mode every
    /// group's chain counts, or every node when the profile has no group.
    pub(crate) fn resolve_egress_route(
        &self,
        profile_id: &str,
        source_revision: &str,
        mode: TrafficPolicyMode,
        global_outbound: Option<&str>,
    ) -> Option<Option<EgressRoute>> {
        if !self.matches_source(profile_id, source_revision) {
            return None;
        }
        Some(match mode {
            TrafficPolicyMode::Direct => None,
            TrafficPolicyMode::Global => {
                let root = global_outbound
                    .filter(|name| {
                        is_terminal_outbound(name)
                            || self.groups.iter().any(|group| group.group_name == *name)
                            || self
                                .nodes
                                .iter()
                                .any(|node| !node.unsupported && node.name.as_ref() == *name)
                    })
                    .or_else(|| self.groups.first().map(|group| group.group_name.as_str()))
                    .unwrap_or("DIRECT");
                (!is_terminal_outbound(root)).then(|| EgressRoute::Global(self.hops_from(root)))
            }
            TrafficPolicyMode::Rule if self.groups.is_empty() => Some(EgressRoute::Rule(
                self.nodes
                    .iter()
                    .enumerate()
                    .filter(|(_, node)| !node.unsupported)
                    .map(|(index, node)| (format!("proxy-{index}"), vec![node.hop()]))
                    .collect(),
            )),
            TrafficPolicyMode::Rule => Some(EgressRoute::Rule(
                self.groups
                    .iter()
                    .map(|group| (group.group_id.clone(), self.hops_from(&group.group_name)))
                    .collect(),
            )),
        })
    }

    /// The chain traffic sent to `outbound` takes: each group down to the
    /// member it uses (every member of a load-balance group), each node and
    /// the node it dials through.
    fn hops_from(&self, outbound: &str) -> Vec<EgressHop> {
        let mut hops = Vec::new();
        self.walk_hops(outbound, &mut HashSet::new(), Some(&mut hops));
        hops
    }

    fn walk_hops<'a>(
        &'a self,
        outbound: &'a str,
        visited: &mut HashSet<&'a str>,
        mut hops: Option<&mut Vec<EgressHop>>,
    ) {
        if !visited.insert(outbound) {
            return;
        }
        if let Some(group) = self
            .groups
            .iter()
            .find(|group| group.group_name == outbound)
        {
            if let Some(hops) = &mut hops {
                hops.push(EgressHop {
                    name: format!("group:{}", group.group_name),
                    endpoint: None,
                });
            }
            if group.load_balance {
                for member in &group.members {
                    self.walk_hops(&member.name, visited, hops.as_deref_mut());
                }
                return;
            }
            let members = if group.selectable {
                &self.selections
            } else {
                &self.automatic
            };
            let used = members
                .get(&group.group_id)
                .map(String::as_str)
                .filter(|member| group.has_member(member))
                .or_else(|| group.members.first().map(|member| member.name.as_ref()));
            if let Some(member) = used {
                self.walk_hops(member, visited, hops);
            }
        } else if let Some(node) = self
            .nodes
            .iter()
            .find(|node| node.name.as_ref() == outbound)
        {
            if let Some(hops) = &mut hops {
                hops.push(node.hop());
            }
            let dialer = node
                .probe_target
                .as_ref()
                .and_then(|target| target.connection_parts().2);
            if let Some(dialer) = dialer {
                self.walk_hops(dialer, visited, hops);
            }
        } else if let Some(hops) = hops {
            hops.push(EgressHop {
                name: outbound.to_string(),
                endpoint: None,
            });
        }
    }

    /// Invalidate nodes whose current dialer path runs through a changed group.
    fn invalidate_probe_groups(
        &self,
        profile_id: &str,
        latency: &mut Latency,
        changed: impl Fn(&CachedGroupPlan) -> bool,
    ) {
        let groups: HashSet<&str> = self
            .groups
            .iter()
            .filter(|group| changed(group))
            .map(|group| group.group_name.as_str())
            .collect();
        if groups.is_empty() {
            return;
        }
        let mut dialers: HashSet<&str> = self
            .nodes
            .iter()
            .filter_map(|node| node.probe_target.as_ref()?.connection_parts().2)
            .collect();
        dialers.retain(|dialer| {
            let mut path = HashSet::new();
            self.walk_hops(dialer, &mut path, None);
            !groups.is_disjoint(&path)
        });
        latency.invalidate_dialers(profile_id, |name| dialers.contains(name));
    }

    pub(crate) fn invalidate_member_probes(
        &self,
        profile_id: &str,
        chosen: &HashMap<String, String>,
        automatic: &HashMap<String, String>,
        latency: &mut Latency,
    ) {
        if self.key.as_ref().is_none_or(|(id, _)| id != profile_id)
            || (&self.selections == chosen && &self.automatic == automatic)
        {
            return;
        }
        self.invalidate_probe_groups(profile_id, latency, |group| {
            let id = &group.group_id;
            self.selections.get(id) != chosen.get(id) || self.automatic.get(id) != automatic.get(id)
        });
    }

    pub fn targets_for(&self, profile_id: &str, of: &Tested) -> Option<Vec<ProbeTarget>> {
        if self
            .key
            .as_ref()
            .is_none_or(|(cached_id, _)| cached_id != profile_id)
        {
            return None;
        }
        let targets = match of {
            Tested::Every => self
                .nodes
                .iter()
                .filter_map(|node| node.probe_target.clone())
                .collect(),
            Tested::Named(name) => {
                if let Some(node) = self.nodes.iter().find(|node| node.name.as_ref() == name) {
                    node.probe_target.clone().into_iter().collect()
                } else if let Some(group) = self.groups.iter().find(|g| g.group_name == *name) {
                    group
                        .reachable_testable
                        .iter()
                        .filter_map(|&idx| self.nodes[idx].probe_target.clone())
                        .collect()
                } else {
                    Vec::new()
                }
            }
            Tested::Group(group_id) => self
                .groups
                .iter()
                .find(|g| g.group_id == *group_id)
                .map(|group| {
                    group
                        .reachable_testable
                        .iter()
                        .filter_map(|&idx| self.nodes[idx].probe_target.clone())
                        .collect()
                })
                .unwrap_or_default(),
        };
        Some(targets)
    }

    pub fn set_members(
        &mut self,
        profile_id: &str,
        members: &egrio_desktop::operations::profiles::GroupMembers,
    ) -> bool {
        if self
            .key
            .as_ref()
            .is_none_or(|(cached_id, _)| cached_id != profile_id)
        {
            return false;
        }
        if self.selections == members.chosen && self.automatic == members.automatic {
            return false;
        }
        self.selections.clone_from(&members.chosen);
        self.automatic.clone_from(&members.automatic);
        self.members_revision += 1;
        true
    }

    pub fn set_choice(
        &mut self,
        profile_id: &str,
        group_id: &str,
        member: &str,
        latency: &mut Latency,
    ) {
        if self
            .key
            .as_ref()
            .is_some_and(|(cached_id, _)| cached_id == profile_id)
            && self.selections.get(group_id).map(String::as_str) != Some(member)
        {
            self.invalidate_probe_groups(profile_id, latency, |group| group.group_id == group_id);
            self.selections
                .insert(group_id.to_string(), member.to_string());
            self.members_revision += 1;
        }
    }

    pub fn sync_from_inventory(&mut self, inventory: &Inventory) {
        let selections_changed =
            self.selections != inventory.selections || self.automatic != inventory.automatic;
        self.selections.clone_from(&inventory.selections);
        self.automatic.clone_from(&inventory.automatic);
        if selections_changed {
            self.members_revision += 1;
        }
        let profile_id = &inventory.inventory.profile_id;
        let source_revision = &inventory.inventory.source_revision;
        if self
            .key
            .as_ref()
            .is_some_and(|(id, rev)| id == profile_id && rev == source_revision)
            && self.groups.len() == inventory.inventory.groups.len()
            && self.nodes.len() == inventory.inventory.proxies.len()
        {
            return;
        }
        let mut previous_groups: HashMap<String, Arc<TrayGroup>> = self
            .groups
            .drain(..)
            .filter_map(|mut group| group.last.take().map(|last| (group.group_id, last)))
            .collect();

        let proxies = &inventory.inventory.proxies;
        self.nodes.clear();
        self.nodes.reserve(proxies.len());
        let mut shared_names: HashMap<&str, Arc<str>> = HashMap::with_capacity(proxies.len());
        let mut node_indices: HashMap<&str, usize> = HashMap::with_capacity(proxies.len());
        let mut node_testable = Vec::with_capacity(proxies.len());
        for (index, node) in proxies.iter().enumerate() {
            let arc_name = shared_names
                .entry(node.name.as_str())
                .or_insert_with(|| Arc::from(node.name.as_str()))
                .clone();
            node_indices.insert(node.name.as_str(), index);
            let probe_target = ProbeTarget::of(profile_id, node);
            node_testable.push(probe_target.is_some());
            self.nodes.push(CachedNode {
                name: arc_name,
                protocol: Arc::from(node.protocol.as_str()),
                unsupported: node.unsupported.is_some(),
                probe_target,
            });
        }

        let by_name = nodes_by_name(&inventory.inventory);
        self.groups.reserve(inventory.inventory.groups.len());
        for group in &inventory.inventory.groups {
            let reachable_testable: Vec<usize> =
                GroupNodes::of(&inventory.inventory, &by_name, group)
                    .filter_map(|node| {
                        node_indices
                            .get(node.name.as_str())
                            .copied()
                            .filter(|&idx| node_testable[idx])
                    })
                    .collect();
            let has_testable = !reachable_testable.is_empty();
            let members = group
                .members
                .iter()
                .map(|member| {
                    let name = shared_names
                        .get(member.as_str())
                        .cloned()
                        .unwrap_or_else(|| Arc::from(member.as_str()));
                    CachedMemberPlan {
                        name,
                        node_index: node_indices.get(member.as_str()).copied(),
                    }
                })
                .collect();
            let last = previous_groups
                .remove(&group.id)
                .filter(|prev| prev.profile_id == *profile_id);
            self.groups.push(CachedGroupPlan {
                group_id: group.id.clone(),
                group_name: group.name.clone(),
                selectable: group.kind == "select",
                load_balance: group.kind == "load-balance",
                has_testable,
                reachable_testable,
                members,
                last,
            });
        }
        self.key = Some((profile_id.clone(), source_revision.clone()));
        self.topology_revision += 1;
    }

    fn refresh_latencies(&mut self, state: &State, text: Text) -> bool {
        self.latencies.clear();
        self.latencies.reserve(self.nodes.len());
        let mut any_testing = false;
        for node in &self.nodes {
            let latency = node
                .probe_target
                .as_ref()
                .and_then(|target| state.latency.get(target))
                .map(|probe| match probe {
                    Probe::Testing => TrayLatency::Testing,
                    Probe::Ready(milliseconds) => TrayLatency::Ready(*milliseconds),
                    Probe::Failed(_) => TrayLatency::Failed(text.latency_timeout()),
                });
            if latency == Some(TrayLatency::Testing) {
                any_testing = true;
            }
            self.latencies.push(latency);
        }
        any_testing
    }

    /// Builds tray policy groups from the cached group topology, whether
    /// `state.inventory` is currently loaded or has been released while the
    /// main window is closed.
    fn build_groups(
        &mut self,
        state: &State,
        profile_id: &str,
        text: Text,
        busy: bool,
        items: &mut Vec<TrayItem>,
    ) {
        let any_testing = self.refresh_latencies(state, text);
        let enabled = !busy;
        let unsupported_badge = text.unsupported_badge();
        for plan in &mut self.groups {
            let in_use = plan.member_in_use(state, &self.selections, &self.automatic);
            let testing = any_testing
                && plan
                    .reachable_testable
                    .iter()
                    .any(|&idx| self.latencies[idx] == Some(TrayLatency::Testing));
            let test_label = if testing {
                text.tray_latency_testing()
            } else {
                text.tray_latency_test()
            };
            let test_enabled = !testing && plan.has_testable;

            if let Some(prev) = plan.last.as_ref() {
                let same_label = match in_use {
                    Some(member) => {
                        prev.label.len() == plan.group_name.len() + " · ".len() + member.len()
                            && prev.label.starts_with(&plan.group_name)
                            && prev.label[plan.group_name.len()..].starts_with(" · ")
                            && &prev.label[plan.group_name.len() + " · ".len()..] == member
                    }
                    None => prev.label == plan.group_name,
                };
                if same_label
                    && prev.enabled == enabled
                    && prev.test_label == test_label
                    && prev.test_enabled == test_enabled
                    && prev.members.len() == plan.members.len()
                    && plan.members.iter().zip(&prev.members).all(|(m, prev_m)| {
                        let unsupported = m.node_index.is_some_and(|i| self.nodes[i].unsupported);
                        let badge = unsupported.then_some(unsupported_badge);
                        let m_enabled = plan.selectable && !unsupported;
                        let checked = in_use == Some(m.name.as_ref());
                        let latency = m.node_index.and_then(|i| self.latencies[i]);
                        prev_m.name == m.name
                            && prev_m.badge == badge
                            && prev_m.enabled == m_enabled
                            && prev_m.checked == checked
                            && prev_m.latency == latency
                    })
                {
                    items.push(TrayItem::Group(prev.clone()));
                    continue;
                }
            }

            let members = plan
                .members
                .iter()
                .map(|member| {
                    let unsupported = member.node_index.is_some_and(|i| self.nodes[i].unsupported);
                    TrayMember {
                        name: member.name.clone(),
                        badge: unsupported.then_some(unsupported_badge),
                        enabled: plan.selectable && !unsupported,
                        checked: in_use == Some(member.name.as_ref()),
                        latency: member.node_index.and_then(|i| self.latencies[i]),
                    }
                })
                .collect();
            let built = Arc::new(TrayGroup {
                label: match in_use {
                    Some(member) => format!("{} · {member}", plan.group_name),
                    None => plan.group_name.clone(),
                },
                enabled,
                profile_id: profile_id.to_string(),
                group_id: plan.group_id.clone(),
                test_label,
                test_enabled,
                members,
            });
            plan.last = Some(built.clone());
            items.push(TrayItem::Group(built));
        }
    }
}

/// What [`view`] reads of the state, compared before the menu is built
/// again: building it goes through every group's members. Each thing the
/// menu shows has its entry here; one left out leaves the menu as it was
/// built while the window's controls move on.
#[derive(Debug, Clone, PartialEq)]
pub struct Key {
    lang: Lang,
    profile: Option<(String, TrafficPolicyMode)>,
    inventory: u64,
    cached_members: u64,
    latency: u64,
    /// The system proxy, then TUN mode: whether its item shows it on.
    on: [bool; 2],
    /// Whether the platform has each; unknown before the first status.
    supported: Option<[bool; 2]>,
    /// Traffic goes through Egrio, which the icon shows.
    connected: bool,
    /// The running change, by its number: the menu shows what it asks for
    /// and every item that would start another waits for it.
    change: Option<u64>,
    /// The profile's rule sets download: the node and mode choices wait,
    /// the capture items do not.
    downloading: bool,
}

pub fn key(state: &State) -> Key {
    key_cached(state, 0)
}

pub fn key_cached(state: &State, cached_members: u64) -> Key {
    let status = state.capture.as_ref();
    Key {
        lang: state.lang,
        profile: state
            .active_profile
            .ready()
            .and_then(Option::as_ref)
            .map(|profile| (profile.id.clone(), state.mode(profile))),
        inventory: state.inventory.revision(),
        cached_members,
        latency: state.latency.revision(),
        on: [CaptureLayer::SystemProxy, CaptureLayer::Tun].map(|layer| state.layer_on(layer)),
        supported: status.map(|status| [status.support.system_proxy, status.support.tun]),
        connected: status.is_some_and(|status| status.layers.any()),
        change: state.change.as_ref().map(|running| running.id),
        downloading: state.downloading_rule_sets(),
    }
}

pub fn view(state: &State) -> TrayView {
    let mut cache = Cache::default();
    view_cached(state, &mut cache)
}

pub fn view_cached(state: &State, cache: &mut Cache) -> TrayView {
    let text = state.text();
    let profile = state.active_profile.ready().and_then(Option::as_ref);
    let busy = state.transition_pending();
    let selection_busy = state.selection_locked();
    let mut items = vec![
        command(text.tray_show(), TrayAction::ShowMainWindow, true, false),
        TrayItem::Separator,
    ];
    let modes = profile
        .map(|profile| {
            [
                (TrafficPolicyMode::Rule, text.mode_rule()),
                (TrafficPolicyMode::Global, text.mode_global()),
                (TrafficPolicyMode::Direct, text.mode_direct()),
            ]
            .into_iter()
            .map(|(mode, label)| {
                command(
                    label,
                    TrayAction::SetMode {
                        profile_id: profile.id.clone(),
                        mode,
                    },
                    true,
                    state.mode(profile) == mode,
                )
            })
            .collect()
        })
        .unwrap_or_default();
    items.push(TrayItem::Submenu {
        label: text.tray_outbound_mode().into(),
        enabled: !selection_busy && profile.is_some(),
        items: modes,
    });
    items.push(TrayItem::Separator);
    if let Some(profile) = profile {
        if let Some(inventory) = state.inventory.for_profile(&profile.id) {
            cache.sync_from_inventory(inventory);
        }
        if cache.key.as_ref().is_some_and(|(id, _)| id == &profile.id) && !cache.groups.is_empty() {
            cache.build_groups(state, &profile.id, text, selection_busy, &mut items);
            items.push(TrayItem::Separator);
        }
    }
    let status = state.capture.as_ref();
    for (layer, label) in [
        (CaptureLayer::SystemProxy, text.system_proxy()),
        (CaptureLayer::Tun, text.tun()),
    ] {
        let supported = match (layer, status) {
            (CaptureLayer::SystemProxy, Some(status)) => status.support.system_proxy,
            (CaptureLayer::Tun, Some(status)) => status.support.tun,
            (_, None) => true,
        };
        let on = state.layer_on(layer);
        if !supported {
            continue;
        }
        // A layer can always be turned off, but on only with a profile.
        let enabled = !busy && (on || profile.is_some());
        items.push(command(
            label,
            TrayAction::ToggleCapture(layer),
            enabled,
            on,
        ));
    }
    items.push(TrayItem::Separator);
    items.push(command(text.tray_quit(), TrayAction::Quit, true, false));
    TrayView {
        tooltip: "Egrio".into(),
        connected: status.is_some_and(|status| status.layers.any()),
        items,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::latency::tests::{group, inventory, node, profile_summary};
    use crate::latency::ProbeTarget;
    use crate::state::{Change, Remote, Running};
    use egrio_desktop::profile_store::SavedProfileSummary;

    fn state() -> State {
        let mut state = State::new(Lang::En);
        state.active_profile = Remote::Ready(Some(SavedProfileSummary {
            traffic_policy_mode: TrafficPolicyMode::Global,
            ..profile_summary("p", "Profile")
        }));
        let mut vmess = node("VMess");
        vmess.unsupported = Some(egrio_core::ProxySupportIssue::MissingServerAddress);
        state.inventory.set(Remote::Ready(Inventory {
            inventory: inventory(
                vec![node("HK"), node("TW"), vmess],
                vec![
                    group("Proxy", "select", &["HK", "TW", "VMess"]),
                    group("Auto", "url-test", &["HK", "TW"]),
                ],
            ),
            selections: HashMap::from([("group-Proxy".to_string(), "TW".to_string())]),
            automatic: HashMap::from([("group-Auto".to_string(), "HK".to_string())]),
        }));
        state
    }

    fn submenu<'a>(view: &'a TrayView, label: &str) -> &'a [TrayItem] {
        view.items
            .iter()
            .find_map(|item| match item {
                TrayItem::Submenu {
                    label: title,
                    items,
                    ..
                } if title.starts_with(label) => Some(items.as_slice()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no submenu {label}"))
    }

    fn group_of<'a>(view: &'a TrayView, name: &str) -> &'a TrayGroup {
        view.items
            .iter()
            .find_map(|item| match item {
                TrayItem::Group(group) if group.label.starts_with(name) => Some(group.as_ref()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no group {name}"))
    }

    /// Each member's label, whether it can be chosen and whether it is
    /// marked.
    fn members(group: &TrayGroup) -> Vec<(String, bool, bool)> {
        group
            .members
            .iter()
            .map(|member| (member.label().into_owned(), member.enabled, member.checked))
            .collect()
    }

    /// The capture items of the menu: each one's label and whether it can
    /// be used.
    fn capture_items(view: &TrayView) -> Vec<(&str, bool)> {
        view.items
            .iter()
            .filter_map(|item| match item {
                TrayItem::Command {
                    label,
                    enabled,
                    action: TrayAction::ToggleCapture(_),
                    ..
                } => Some((label.as_str(), *enabled)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn switching_a_dialer_group_forgets_only_dependent_latencies_and_keeps_a_requested_retest() {
        let mut exit = node("Exit");
        exit.dialer_proxy = Some("Nested".into());
        let mut other = node("Other");
        other.dialer_proxy = Some("DIRECT".into());
        let exit_target = ProbeTarget::of("p", &exit).unwrap();
        let other_target = ProbeTarget::of("p", &other).unwrap();
        let mut cache = Cache::default();
        cache.sync_from_inventory(&Inventory {
            inventory: inventory(
                vec![exit, other],
                vec![
                    group("Nested", "select", &["Via"]),
                    group("Via", "select", &["DIRECT", "Other"]),
                ],
            ),
            selections: Default::default(),
            automatic: Default::default(),
        });
        let mut latency = Latency::default();
        latency.request([exit_target.clone(), other_target.clone()]);
        assert_eq!(latency.start().len(), 2);
        latency.finish(other_target.clone(), Ok(10));
        cache.set_choice("p", "group-Via", "Other", &mut latency);
        assert!(latency.get(&exit_target).is_none());
        assert_eq!(latency.get(&other_target), Some(&Probe::Ready(10)));
        latency.request([exit_target.clone()]);
        assert!(latency.start().is_empty());
        latency.finish(exit_target.clone(), Ok(99));
        assert_eq!(latency.get(&exit_target), Some(&Probe::Testing));
        assert_eq!(latency.start(), vec![exit_target.clone()]);
        latency.finish(exit_target.clone(), Ok(30));
        assert_eq!(latency.get(&exit_target), Some(&Probe::Ready(30)));
        cache.set_choice("p", "group-Via", "DIRECT", &mut latency);
        assert!(latency.get(&exit_target).is_none());
    }

    #[test]
    fn the_menu_is_built_again_when_a_switch_ends_into_a_rule_set_download() {
        use egrio_desktop::operations::capture::CaptureStatus;
        use egrio_desktop::runtime::CorePreparation;
        use egrio_platform::{CaptureLayers, CaptureSupport};

        let with = |change: Option<Change>, preparation: Option<CorePreparation>| {
            let mut state = state();
            state.capture = Some(CaptureStatus {
                layers: CaptureLayers::NONE,
                support: CaptureSupport {
                    system_proxy: true,
                    tun: true,
                },
                running_profile_id: None,
                tun_interruption: None,
                preparation,
            });
            state.change = change.map(|change| Running {
                change,
                id: 1,
                slow: false,
            });
            state
        };
        let switching = with(
            Some(Change::Capture {
                layer: CaptureLayer::Tun,
                enabled: true,
            }),
            None,
        );
        // The switch ends and the layer waits for the profile's rule sets:
        // the choices stay locked, the layers can be switched again.
        let downloading = with(
            None,
            Some(CorePreparation {
                layers: CaptureLayers::NONE.with(CaptureLayer::Tun, true),
                error: None,
            }),
        );

        assert_eq!(
            capture_items(&view(&switching)),
            [("System Proxy", false), ("TUN Mode", false)]
        );
        assert_eq!(
            capture_items(&view(&downloading)),
            [("System Proxy", true), ("TUN Mode", true)]
        );
        assert_ne!(key(&switching), key(&downloading));
    }

    #[test]
    fn the_menu_runs_from_the_window_to_quit_with_the_profiles_groups_between() {
        let view = view(&state());
        let titles: Vec<String> = view
            .items
            .iter()
            .map(|item| match item {
                TrayItem::Command { label, .. } | TrayItem::Submenu { label, .. } => label.clone(),
                TrayItem::Group(group) => group.label.clone(),
                TrayItem::Separator => "-".into(),
            })
            .collect();
        assert_eq!(
            titles,
            [
                "Show Main Window",
                "-",
                "Outbound Mode",
                "-",
                "Proxy · TW",
                "Auto · HK",
                "-",
                "System Proxy",
                "TUN Mode",
                "-",
                "Quit"
            ]
        );
        let modes = submenu(&view, "Outbound Mode");
        assert!(matches!(
            &modes[1],
            TrayItem::Command {
                checked: true,
                action: TrayAction::SetMode {
                    mode: TrafficPolicyMode::Global,
                    ..
                },
                ..
            }
        ));
    }

    #[test]
    fn a_select_groups_members_can_be_chosen_and_the_others_are_listed() {
        let state = state();
        let view = view(&state);
        let proxy = group_of(&view, "Proxy");
        assert_eq!(
            members(proxy),
            [
                ("HK".to_string(), true, false),
                ("TW".to_string(), true, true),
                ("VMess · Unsupported".to_string(), false, false)
            ]
        );
        // A choice names the profile, the group and the member as the
        // profile writes it, whatever its row adds to the name.
        assert_eq!(
            proxy.select(&proxy.members[2]),
            TrayAction::SelectMember {
                profile_id: "p".into(),
                group_id: "group-Proxy".into(),
                member: "VMess".into(),
            }
        );
        assert_eq!(
            proxy.test(),
            TrayAction::TestGroup {
                profile_id: "p".into(),
                group_id: "group-Proxy".into(),
            }
        );
        // An automatic group's members cannot be chosen; the one the Core
        // reports in use carries the mark.
        assert_eq!(
            members(group_of(&view, "Auto")),
            [
                ("HK".to_string(), false, true),
                ("TW".to_string(), false, false)
            ]
        );
    }

    #[test]
    fn a_test_shows_in_its_group_and_its_members_latencies() {
        let mut state = state();
        let idle = view(&state);
        let proxy = group_of(&idle, "Proxy");
        assert_eq!(
            (proxy.test_label, proxy.test_enabled),
            ("Test Latency", true)
        );
        let inventory = &state.inventory.for_profile("p").unwrap().inventory;
        let hk = ProbeTarget::of("p", &inventory.proxies[0]).unwrap();
        let tw = ProbeTarget::of("p", &inventory.proxies[1]).unwrap();
        state.latency.request([hk.clone(), tw.clone()]);
        state.latency.start();
        state.latency.finish(hk, Ok(42));
        let testing = view(&state);
        let proxy = group_of(&testing, "Proxy");
        assert_eq!(
            (proxy.test_label, proxy.test_enabled),
            ("Testing Latency…", false)
        );
        let latencies: Vec<Option<String>> = proxy
            .members
            .iter()
            .map(|member| member.latency.map(|latency| latency.text().into_owned()))
            .collect();
        assert_eq!(
            latencies,
            [Some("42 ms".to_string()), Some("…".to_string()), None]
        );
        // The test ends for every group the node is in.
        state.latency.finish(tw, Err("no answer".into()));
        let done = view(&state);
        for name in ["Proxy", "Auto"] {
            let group = group_of(&done, name);
            assert_eq!(
                (group.test_label, group.test_enabled),
                ("Test Latency", true)
            );
            assert_eq!(
                group.members[1].latency,
                Some(TrayLatency::Failed("Timeout"))
            );
        }
    }

    #[test]
    fn a_group_is_tested_through_the_groups_it_lists_and_not_without_a_node() {
        let mut state = state();
        let mut vmess = node("VMess");
        vmess.unsupported = Some(egrio_core::ProxySupportIssue::MissingServerAddress);
        state.inventory.set(Remote::Ready(Inventory {
            inventory: inventory(
                vec![node("HK"), vmess],
                vec![
                    group("Proxy", "select", &["Auto", "DIRECT"]),
                    group("Auto", "url-test", &["HK"]),
                    group("Quiet", "select", &["VMess", "DIRECT", "REJECT"]),
                ],
            ),
            selections: HashMap::new(),
            automatic: HashMap::new(),
        }));
        let idle = view(&state);
        assert!(group_of(&idle, "Proxy").test_enabled);
        // Nothing the group reaches is ever tested.
        assert!(!group_of(&idle, "Quiet").test_enabled);
        let inventory = &state.inventory.for_profile("p").unwrap().inventory;
        let hk = ProbeTarget::of("p", &inventory.proxies[0]).unwrap();
        state.latency.request([hk]);
        let testing = view(&state);
        // The node is a member of Auto only, which Proxy lists.
        for name in ["Proxy", "Auto"] {
            let group = group_of(&testing, name);
            assert_eq!(
                (group.test_label, group.test_enabled),
                ("Testing Latency…", false)
            );
        }
        assert_eq!(group_of(&testing, "Quiet").test_label, "Test Latency");
    }

    #[test]
    fn the_menu_as_text_lists_each_group_under_its_title_and_finds_a_choice_by_title() {
        let mut state = state();
        let inventory = &state.inventory.for_profile("p").unwrap().inventory;
        let hk = ProbeTarget::of("p", &inventory.proxies[0]).unwrap();
        state.latency.request([hk.clone()]);
        state.latency.start();
        state.latency.finish(hk, Ok(42));
        let view = view(&state);
        let lines = view.lines();
        let proxy = lines
            .iter()
            .position(|line| line == "Proxy · TW ▸")
            .expect("the group's line");
        assert_eq!(
            lines[proxy + 1..proxy + 6],
            [
                "  Test Latency",
                "  —",
                "  HK [42 ms]",
                "  ✓ TW",
                "  VMess · Unsupported (disabled)"
            ]
        );
        assert_eq!(
            lines[..proxy],
            [
                "Show Main Window",
                "—",
                "Outbound Mode ▸",
                "  Rule",
                "  ✓ Global",
                "  Direct",
                "—"
            ]
        );
        // A title names the first item that can be chosen: a command, a
        // group's test or a member of a group.
        assert_eq!(view.choice("Quit"), Some(TrayAction::Quit));
        assert_eq!(
            view.choice("Test Latency"),
            Some(TrayAction::TestGroup {
                profile_id: "p".into(),
                group_id: "group-Proxy".into(),
            })
        );
        assert_eq!(
            view.choice("HK"),
            Some(TrayAction::SelectMember {
                profile_id: "p".into(),
                group_id: "group-Proxy".into(),
                member: "HK".into(),
            })
        );
        // Neither a member that cannot be used nor a submenu is chosen.
        assert_eq!(view.choice("VMess · Unsupported"), None);
        assert_eq!(view.choice("Outbound Mode"), None);
    }

    #[test]
    fn without_a_profile_the_mode_waits_and_a_layer_can_only_be_turned_off() {
        let mut state = State::new(Lang::En);
        state.active_profile = Remote::Ready(None);
        let view = view(&state);
        assert!(matches!(
            &view.items[2],
            TrayItem::Submenu { enabled: false, items, .. } if items.is_empty()
        ));
        assert!(view.items.iter().any(|item| matches!(
            item,
            TrayItem::Command {
                action: TrayAction::ToggleCapture(CaptureLayer::Tun),
                enabled: false,
                ..
            }
        )));
    }

    #[test]
    fn single_node_latency_update_reuses_unchanged_tray_groups_and_shared_member_names() {
        let mut state = state();
        state.inventory.set(Remote::Ready(Inventory {
            inventory: inventory(
                vec![node("HK"), node("TW"), node("JP")],
                vec![
                    group("Asia", "select", &["HK", "TW"]),
                    group("Japan", "select", &["JP"]),
                ],
            ),
            selections: HashMap::from([
                ("group-Asia".to_string(), "HK".to_string()),
                ("group-Japan".to_string(), "JP".to_string()),
            ]),
            automatic: HashMap::new(),
        }));
        let mut cache = Cache::default();
        let first = view_cached(&state, &mut cache);
        let group_arc = |view: &TrayView, prefix: &str| {
            view.items
                .iter()
                .find_map(|item| match item {
                    TrayItem::Group(group) if group.label.starts_with(prefix) => {
                        Some(group.clone())
                    }
                    _ => None,
                })
                .unwrap()
        };
        let asia_before = group_arc(&first, "Asia");
        let japan_before = group_arc(&first, "Japan");

        // Update HK latency only: Japan group is untouched and must reuse the exact Arc<TrayGroup>,
        // while Asia reuses the exact Arc<str> member names without cloning strings.
        let hk = ProbeTarget::of(
            "p",
            &state.inventory.for_profile("p").unwrap().inventory.proxies[0],
        )
        .unwrap();
        state.latency.request([hk.clone()]);
        state.latency.start();
        state.latency.finish(hk, Ok(28));

        let second = view_cached(&state, &mut cache);
        let asia_after = group_arc(&second, "Asia");
        let japan_after = group_arc(&second, "Japan");
        assert!(
            Arc::ptr_eq(&japan_before, &japan_after),
            "untouched group must reuse Arc<TrayGroup>"
        );
        assert_eq!(asia_after.members[0].latency, Some(TrayLatency::Ready(28)));
        assert!(
            Arc::ptr_eq(&asia_before.members[0].name, &asia_after.members[0].name)
                && Arc::ptr_eq(&asia_before.members[1].name, &asia_after.members[1].name),
            "updated group must reuse shared Arc<str> member names"
        );
    }

    #[test]
    fn released_inventory_builds_identical_groups_and_filters_undeclared_members() {
        let mut state = state();
        let mut cache = Cache::default();
        let with_live = view_cached(&state, &mut cache);

        // Release full inventory as closing the main window does.
        state.inventory.set(Remote::Loading);
        let after_release = view_cached(&state, &mut cache);
        assert_eq!(with_live, after_release);

        // Updating members while closed switches Select groups and ignores
        // undeclared automatic members just like `policies::member_in_use`.
        assert!(cache.set_members(
            "p",
            &egrio_desktop::operations::profiles::GroupMembers {
                chosen: HashMap::from([("group-Proxy".to_string(), "HK".to_string())]),
                automatic: HashMap::from([("group-Auto".to_string(), "Ghost".to_string())]),
            },
        ));
        let updated = view_cached(&state, &mut cache);
        assert_eq!(group_of(&updated, "Proxy").label, "Proxy · HK");
        let auto = group_of(&updated, "Auto");
        assert_eq!(auto.label, "Auto");
        assert!(auto.members.iter().all(|member| !member.checked));
    }

    #[test]
    fn the_egress_route_follows_each_group_to_the_member_it_uses_and_each_node_to_its_dialer() {
        let names = |hops: &[EgressHop]| -> Vec<String> {
            hops.iter().map(|hop| hop.name.clone()).collect()
        };
        let mut relayed = node("JP");
        relayed.dialer_proxy = Some("HK".into());
        let mut unsupported = node("VMess");
        unsupported.unsupported = Some(egrio_core::ProxySupportIssue::UnsupportedProtocol(
            "vmess".into(),
        ));
        let mut cache = Cache::default();
        cache.sync_from_inventory(&Inventory {
            inventory: inventory(
                vec![node("HK"), relayed, node("TW"), unsupported],
                vec![
                    group("Proxy", "select", &["Auto", "JP", "Balance"]),
                    group("Auto", "url-test", &["TW", "HK"]),
                    group("Balance", "load-balance", &["HK", "TW", "Proxy"]),
                ],
            ),
            selections: HashMap::from([("group-Proxy".to_string(), "JP".to_string())]),
            automatic: HashMap::from([("group-Auto".to_string(), "HK".to_string())]),
        });
        let route = |cache: &Cache, mode, outbound: Option<&str>| {
            cache
                .resolve_egress_route("p", "r", mode, outbound)
                .expect("the topology of this source")
        };

        // Another source's topology answers nothing; Direct and a terminal
        // outbound send nothing through a proxy.
        assert!(cache
            .resolve_egress_route("p", "other", TrafficPolicyMode::Rule, None)
            .is_none());
        assert_eq!(route(&cache, TrafficPolicyMode::Direct, None), None);
        assert_eq!(
            route(&cache, TrafficPolicyMode::Global, Some("direct")),
            None
        );

        // Global: the chosen member, then the node it dials through. An
        // outbound the profile does not name falls back to its first group.
        let Some(EgressRoute::Global(hops)) =
            route(&cache, TrafficPolicyMode::Global, Some("Proxy"))
        else {
            panic!("a Global route");
        };
        assert_eq!(names(&hops), ["group:Proxy", "JP", "HK"]);
        assert_eq!(
            hops[1].endpoint,
            Some((
                "trojan".to_string(),
                Some("JP.example".to_string()),
                Some(443),
                Some("HK".to_string()),
            ))
        );
        assert_eq!(
            route(&cache, TrafficPolicyMode::Global, Some("missing")),
            Some(EgressRoute::Global(hops))
        );

        // Rule: every group's chain. An automatic group follows the Core's
        // pick; a load-balance group counts every member, each once.
        let Some(EgressRoute::Rule(groups)) = route(&cache, TrafficPolicyMode::Rule, None) else {
            panic!("a Rule route");
        };
        let chains: Vec<(&str, Vec<String>)> = groups
            .iter()
            .map(|(id, hops)| (id.as_str(), names(hops)))
            .collect();
        assert_eq!(
            chains,
            [
                (
                    "group-Proxy",
                    vec!["group:Proxy".into(), "JP".into(), "HK".into()]
                ),
                ("group-Auto", vec!["group:Auto".into(), "HK".into()]),
                (
                    "group-Balance",
                    vec![
                        "group:Balance".into(),
                        "HK".into(),
                        "TW".into(),
                        "group:Proxy".into(),
                        "JP".into(),
                    ]
                ),
            ]
        );

        // A member chosen while the window is closed moves the route.
        cache.set_choice("p", "group-Proxy", "Auto", &mut Latency::default());
        let Some(EgressRoute::Global(hops)) =
            route(&cache, TrafficPolicyMode::Global, Some("Proxy"))
        else {
            panic!("a Global route");
        };
        assert_eq!(names(&hops), ["group:Proxy", "group:Auto", "HK"]);

        // Without groups, Rule mode counts the nodes the Core can use.
        let mut flat = Cache::default();
        let mut unsupported = node("VMess");
        unsupported.unsupported = Some(egrio_core::ProxySupportIssue::UnsupportedProtocol(
            "vmess".into(),
        ));
        flat.sync_from_inventory(&Inventory {
            inventory: inventory(vec![node("HK"), unsupported, node("TW")], Vec::new()),
            selections: HashMap::new(),
            automatic: HashMap::new(),
        });
        let Some(EgressRoute::Rule(nodes)) = route(&flat, TrafficPolicyMode::Rule, None) else {
            panic!("a Rule route");
        };
        let listed: Vec<(&str, Vec<String>)> = nodes
            .iter()
            .map(|(id, hops)| (id.as_str(), names(hops)))
            .collect();
        assert_eq!(
            listed,
            [
                ("proxy-0", vec!["HK".into()]),
                ("proxy-2", vec!["TW".into()])
            ]
        );
        assert_eq!(route(&flat, TrafficPolicyMode::Global, None), None);
    }
}
