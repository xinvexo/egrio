//! Latency tests of the profiles' nodes, one record for every window that
//! starts or shows them: a test is one request for the node's test URL
//! through it (see `egrio_desktop::network_probe::test_node_latency`), and
//! a few run at a time while the rest wait their turn. A result belongs to
//! what it measured, so a node whose server, port, test URL or dialer
//! changed shows none; results last while the app runs and are never saved.

use std::borrow::Borrow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};

use egrio_desktop::profile_store::{ProfileInventory, SavedPolicyGroup, SavedProxyNode};

/// Tests that run at once.
pub const CONCURRENCY: usize = 10;

/// A round trip as the page and the tray show it, in whole milliseconds: a
/// LAN endpoint answers in under one.
pub fn milliseconds_text(milliseconds: u32) -> String {
    if milliseconds < 1 {
        "<1 ms".into()
    } else {
        format!("{milliseconds} ms")
    }
}

/// The color that rates a round trip: green under 200 ms, orange under 500.
pub fn milliseconds_tone(milliseconds: u32) -> crate::node::Tone {
    use crate::node::Tone;
    match milliseconds {
        0..200 => Tone::Success,
        200..500 => Tone::Warning,
        _ => Tone::Danger,
    }
}

/// A node as a test measures it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeTarget {
    pub profile_id: String,
    pub node: String,
    server: Option<String>,
    port: Option<u16>,
    test_url: Option<String>,
    dialer_proxy: Option<String>,
}

type ProbeParts<'a> = (
    &'a str,
    &'a str,
    Option<&'a str>,
    Option<u16>,
    Option<&'a str>,
    Option<&'a str>,
);

trait ProbeLookup {
    fn parts(&self) -> ProbeParts<'_>;
}

impl ProbeLookup for ProbeTarget {
    fn parts(&self) -> ProbeParts<'_> {
        (
            &self.profile_id,
            &self.node,
            self.server.as_deref(),
            self.port,
            self.test_url.as_deref(),
            self.dialer_proxy.as_deref(),
        )
    }
}

impl ProbeLookup for ProbeParts<'_> {
    fn parts(&self) -> ProbeParts<'_> {
        *self
    }
}

impl Hash for ProbeTarget {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.parts().hash(state);
    }
}

impl<'a> Borrow<dyn ProbeLookup + 'a> for ProbeTarget {
    fn borrow(&self) -> &(dyn ProbeLookup + 'a) {
        self
    }
}

impl PartialEq for dyn ProbeLookup + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.parts() == other.parts()
    }
}

impl Eq for dyn ProbeLookup + '_ {}

impl Hash for dyn ProbeLookup + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.parts().hash(state);
    }
}

/// Whether a node is ever tested: one the Core cannot connect through is not.
pub fn testable(node: &SavedProxyNode) -> bool {
    node.unsupported.is_none()
}

impl ProbeTarget {
    /// `node` of the profile as a test measures it, if it is [`testable`].
    pub fn of(profile_id: &str, node: &SavedProxyNode) -> Option<Self> {
        testable(node).then(|| Self {
            profile_id: profile_id.into(),
            node: node.name.clone(),
            server: node.server.clone(),
            port: node.port,
            test_url: node.test_url.clone(),
            dialer_proxy: node.dialer_proxy.clone(),
        })
    }

    pub(crate) fn connection_parts(&self) -> (Option<&str>, Option<u16>, Option<&str>) {
        (
            self.server.as_deref(),
            self.port,
            self.dialer_proxy.as_deref(),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    /// Waiting for its turn or running.
    Testing,
    /// The round trip, in milliseconds.
    Ready(u32),
    /// Why the test failed.
    Failed(String),
}

#[derive(Debug, Default)]
pub struct Latency {
    results: HashMap<ProbeTarget, Probe>,
    /// Tests waiting their turn, oldest first.
    queue: VecDeque<ProbeTarget>,
    /// Running tests keep their slot until completion. False discards a result
    /// whose route changed while the measurement was in flight.
    in_flight: HashMap<ProbeTarget, bool>,
    /// Counts the changes, which tells a view built from the results that
    /// it is out of date.
    revision: u64,
}

impl Latency {
    pub(crate) fn is_idle(&self) -> bool {
        self.queue.is_empty() && self.in_flight.is_empty()
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn get(&self, target: &ProbeTarget) -> Option<&Probe> {
        self.results.get(target)
    }

    /// Looks up `node`'s current probe state without cloning its strings into a
    /// temporary [`ProbeTarget`].
    pub fn probe_for(&self, profile_id: &str, node: &SavedProxyNode) -> Option<&Probe> {
        if !testable(node) {
            return None;
        }
        let key: ProbeParts<'_> = (
            profile_id,
            &node.name,
            node.server.as_deref(),
            node.port,
            node.test_url.as_deref(),
            node.dialer_proxy.as_deref(),
        );
        self.results.get(&key as &dyn ProbeLookup)
    }

    /// Asks for tests of `targets`; one already testing keeps its place.
    pub fn request(&mut self, targets: impl IntoIterator<Item = ProbeTarget>) {
        self.revision += 1;
        for target in targets {
            if self.results.get(&target) != Some(&Probe::Testing) {
                self.results.insert(target.clone(), Probe::Testing);
                self.queue.push_back(target);
            }
        }
    }

    /// Whether any of `targets` is testing.
    pub fn testing<'a>(&self, mut targets: impl Iterator<Item = &'a ProbeTarget>) -> bool {
        targets.any(|target| self.results.get(target) == Some(&Probe::Testing))
    }

    /// The tests to start now: as many waiting ones as there are free places.
    pub fn start(&mut self) -> Vec<ProbeTarget> {
        let free = CONCURRENCY.saturating_sub(self.in_flight.len());
        let mut started = Vec::new();
        for _ in 0..free {
            let Some(index) = self
                .queue
                .iter()
                .position(|target| !self.in_flight.contains_key(target))
            else {
                break;
            };
            let target = self.queue.remove(index).expect("queued test");
            self.in_flight.insert(target.clone(), true);
            started.push(target);
        }
        started
    }

    /// A test's result, which frees its place. Results for targets pruned while
    /// the test was running are discarded instead of reinserting stale entries.
    pub fn finish(&mut self, target: ProbeTarget, result: Result<u32, String>) {
        if self.in_flight.remove(&target) != Some(true)
            || self.results.get(&target) != Some(&Probe::Testing)
        {
            return;
        }
        self.revision += 1;
        let probe = match result {
            Ok(milliseconds) => Probe::Ready(milliseconds),
            Err(error) => Probe::Failed(error),
        };
        self.results.insert(target, probe);
    }

    /// Forgets the profile's queued tests and results for nodes that are gone
    /// or changed.
    pub fn retain_current(&mut self, inventory: &ProfileInventory) {
        let current: HashSet<ProbeTarget> = inventory
            .proxies
            .iter()
            .filter_map(|node| ProbeTarget::of(&inventory.profile_id, node))
            .collect();
        self.retain(|target| target.profile_id != inventory.profile_id || current.contains(target));
    }

    /// Drops queued tests and cached results belonging to deleted profiles.
    pub fn retain_profiles<'a>(&mut self, profiles: impl IntoIterator<Item = &'a str>) {
        let current: HashSet<&str> = profiles.into_iter().collect();
        self.retain(|target| current.contains(target.profile_id.as_str()));
    }

    pub(crate) fn invalidate_dialers(&mut self, profile: &str, changed: impl Fn(&str) -> bool) {
        self.retain(|target| {
            target.profile_id != profile || !target.dialer_proxy.as_deref().is_some_and(&changed)
        });
    }

    fn retain(&mut self, keep: impl Fn(&ProbeTarget) -> bool) {
        let before = self.results.len();
        self.queue.retain(&keep);
        self.results.retain(|target, _| keep(target));
        for (target, valid) in &mut self.in_flight {
            *valid &= keep(target);
        }
        if self.results.len() != before {
            self.revision += 1;
        }
    }
}

/// The profile's nodes by their names.
pub fn nodes_by_name(inventory: &ProfileInventory) -> HashMap<&str, &SavedProxyNode> {
    inventory
        .proxies
        .iter()
        .map(|node| (node.name.as_str(), node))
        .collect()
}

/// The nodes a policy group reaches, through its nested groups too, each
/// once, in the order the members list them; DIRECT and REJECT are none.
/// The walk goes only as far as it is asked to.
pub struct GroupNodes<'a> {
    inventory: &'a ProfileInventory,
    nodes: &'a HashMap<&'a str, &'a SavedProxyNode>,
    /// The members still to visit, the next one last.
    waiting: Vec<&'a str>,
    visited: HashSet<&'a str>,
}

impl<'a> GroupNodes<'a> {
    pub fn of(
        inventory: &'a ProfileInventory,
        nodes: &'a HashMap<&'a str, &'a SavedProxyNode>,
        group: &'a SavedPolicyGroup,
    ) -> Self {
        Self {
            inventory,
            nodes,
            waiting: group.members.iter().rev().map(String::as_str).collect(),
            visited: HashSet::from([group.name.as_str()]),
        }
    }
}

impl<'a> Iterator for GroupNodes<'a> {
    type Item = &'a SavedProxyNode;

    fn next(&mut self) -> Option<Self::Item> {
        while let Some(member) = self.waiting.pop() {
            if !self.visited.insert(member) {
                continue;
            }
            if let Some(node) = self.nodes.get(member) {
                return Some(node);
            }
            let nested = self
                .inventory
                .groups
                .iter()
                .find(|group| group.name == member);
            if let Some(group) = nested {
                self.waiting
                    .extend(group.members.iter().rev().map(String::as_str));
            }
        }
        None
    }
}

/// What a latency test is asked of, in the profile it runs for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tested {
    /// Every node the profile lists.
    Every,
    /// A member, by its name: a node itself, a group the nodes it reaches.
    Named(String),
    /// The nodes a policy group reaches, by the group's id.
    Group(String),
}

impl Tested {
    /// The tests it asks for: one for each node that is ever tested.
    pub fn targets(&self, inventory: &ProfileInventory) -> Vec<ProbeTarget> {
        let target = |node: &SavedProxyNode| ProbeTarget::of(&inventory.profile_id, node);
        let group = match self {
            Tested::Every => return inventory.proxies.iter().filter_map(target).collect(),
            Tested::Named(name) => {
                if let Some(node) = inventory.proxies.iter().find(|node| node.name == *name) {
                    return target(node).into_iter().collect();
                }
                inventory.groups.iter().find(|group| group.name == *name)
            }
            Tested::Group(id) => inventory.groups.iter().find(|group| group.id == *id),
        };
        let Some(group) = group else {
            return Vec::new();
        };
        let nodes = nodes_by_name(inventory);
        GroupNodes::of(inventory, &nodes, group)
            .filter_map(target)
            .collect()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use egrio_desktop::profile_store::SavedProfileSummary;

    pub(crate) fn profile_summary(id: &str, name: &str) -> SavedProfileSummary {
        SavedProfileSummary {
            id: id.into(),
            name: name.into(),
            revision: "1".into(),
            source_revision: "s1".into(),
            traffic_policy_mode: egrio_core::TrafficPolicyMode::Rule,
            global_outbound: None,
            proxies: 0,
            groups: 0,
            rules: 0,
            updated_at_unix: 0,
        }
    }

    pub(crate) fn node(name: &str) -> SavedProxyNode {
        SavedProxyNode {
            id: format!("node-{name}"),
            name: name.into(),
            protocol: "trojan".into(),
            server: Some(format!("{name}.example")),
            port: Some(443),
            sort_order: 0,
            unsupported: None,
            test_url: None,
            dialer_proxy: None,
            udp: false,
            traits: Vec::new(),
        }
    }

    pub(crate) fn group(name: &str, kind: &str, members: &[&str]) -> SavedPolicyGroup {
        SavedPolicyGroup {
            id: format!("group-{name}"),
            name: name.into(),
            kind: kind.into(),
            members: members.iter().map(|member| (*member).into()).collect(),
            sort_order: 0,
            test_url: None,
            interval: None,
        }
    }

    pub(crate) fn inventory(
        proxies: Vec<SavedProxyNode>,
        groups: Vec<SavedPolicyGroup>,
    ) -> ProfileInventory {
        ProfileInventory {
            profile_id: "p".into(),
            source_revision: "r".into(),
            proxies,
            groups,
        }
    }

    /// The nodes a test of `of` asks for.
    fn tested(inventory: &ProfileInventory, of: Tested) -> Vec<String> {
        let targets = of.targets(inventory);
        targets.into_iter().map(|target| target.node).collect()
    }

    #[test]
    fn a_group_reaches_each_node_once_through_nested_groups_and_cycles() {
        let mut unsupported = node("VMess");
        unsupported.unsupported = Some(egrio_core::ProxySupportIssue::UnsupportedProtocol(
            "vmess".into(),
        ));
        let inventory = inventory(
            vec![node("HK"), node("TW"), unsupported],
            vec![
                group("Proxy", "select", &["Auto", "HK", "DIRECT", "REJECT"]),
                group(
                    "Auto",
                    "url-test",
                    &["HK", "TW", "Proxy", "VMess", "missing"],
                ),
            ],
        );
        assert_eq!(
            tested(&inventory, Tested::Group("group-Proxy".into())),
            ["HK", "TW"]
        );
        assert!(tested(&inventory, Tested::Group("group-missing".into())).is_empty());
    }

    #[test]
    fn a_test_is_asked_of_every_node_a_member_or_a_group() {
        let mut unsupported = node("VMess");
        unsupported.unsupported = Some(egrio_core::ProxySupportIssue::UnsupportedProtocol(
            "vmess".into(),
        ));
        let groups = vec![
            group("Proxy", "select", &["Auto", "HK"]),
            group("Auto", "url-test", &["TW"]),
        ];
        let inventory = inventory(
            vec![node("HK"), node("TW"), node("JP"), unsupported],
            groups,
        );
        assert_eq!(tested(&inventory, Tested::Every), ["HK", "TW", "JP"]);
        assert_eq!(
            tested(&inventory, Tested::Group("group-Proxy".into())),
            ["TW", "HK"]
        );
        assert_eq!(tested(&inventory, Tested::Named("JP".into())), ["JP"]);
        assert_eq!(tested(&inventory, Tested::Named("Auto".into())), ["TW"]);
        assert!(tested(&inventory, Tested::Named("VMess".into())).is_empty());
        assert!(tested(&inventory, Tested::Named("DIRECT".into())).is_empty());
    }

    #[test]
    fn tests_run_a_few_at_a_time_and_a_running_one_is_not_asked_for_twice() {
        let mut latency = Latency::default();
        let inventory = inventory(
            (0..CONCURRENCY + 2)
                .map(|index| node(&format!("N{index}")))
                .collect(),
            Vec::new(),
        );
        let targets: Vec<ProbeTarget> = inventory
            .proxies
            .iter()
            .filter_map(|node| ProbeTarget::of("p", node))
            .collect();
        latency.request(targets.clone());
        let started = latency.start();
        assert_eq!(started.len(), CONCURRENCY);
        assert!(latency.start().is_empty(), "every place is taken");
        latency.request([targets[0].clone()]);
        latency.finish(started[0].clone(), Ok(42));
        assert_eq!(latency.get(&targets[0]), Some(&Probe::Ready(42)));
        assert_eq!(
            latency.start().len(),
            1,
            "the freed place goes to the next one"
        );
        assert!(latency.testing(targets.iter()));
        for target in started.into_iter().skip(1) {
            latency.finish(target, Err("timed out".into()));
        }
        let last = latency.start();
        assert_eq!(last.len(), 1);
        latency.finish(targets[CONCURRENCY].clone(), Ok(7));
        assert!(
            latency.testing(targets.iter()),
            "one of the list is still running"
        );
        latency.finish(last[0].clone(), Ok(9));
        assert!(!latency.testing(targets.iter()));
        assert_eq!(
            latency.get(&targets[1]),
            Some(&Probe::Failed("timed out".into()))
        );
    }

    #[test]
    fn a_changed_node_shows_no_old_result() {
        let mut latency = Latency::default();
        let before = inventory(vec![node("HK")], Vec::new());
        let target = ProbeTarget::of("p", &before.proxies[0]).unwrap();
        latency.request([target.clone()]);
        latency.start();
        latency.finish(target.clone(), Ok(42));
        let mut moved = node("HK");
        moved.port = Some(8443);
        let after = inventory(vec![moved], Vec::new());
        let changed = ProbeTarget::of("p", &after.proxies[0]).unwrap();
        assert_eq!(latency.get(&changed), None);
        latency.retain_current(&after);
        assert_eq!(latency.get(&target), None, "the old result is forgotten");
    }

    #[test]
    fn unsupported_nodes_are_never_tested() {
        let mut unsupported = node("HK");
        unsupported.unsupported = Some(egrio_core::ProxySupportIssue::MissingServerAddress);
        assert!(ProbeTarget::of("p", &unsupported).is_none());
        assert!(ProbeTarget::of("p", &node("HK")).is_some());
    }

    #[test]
    fn retain_current_prunes_queued_and_discards_stale_in_flight_results() {
        let mut latency = Latency::default();
        let before = inventory(
            (0..CONCURRENCY + 2)
                .map(|index| node(&format!("N{index}")))
                .collect(),
            Vec::new(),
        );
        let targets: Vec<ProbeTarget> = before
            .proxies
            .iter()
            .filter_map(|node| ProbeTarget::of("p", node))
            .collect();
        latency.request(targets.clone());
        let started = latency.start();
        assert_eq!(started.len(), CONCURRENCY);

        // Keep only the first node; all other running and queued nodes are gone.
        let after = inventory(vec![node("N0")], Vec::new());
        latency.retain_current(&after);
        assert!(
            latency.start().is_empty(),
            "queued probes for removed nodes must be pruned"
        );
        assert_eq!(latency.get(&targets[1]), None);
        assert_eq!(latency.get(&targets[CONCURRENCY]), None);

        // When removed in-flight probes finish, they free their slots without reinserting stale results.
        for target in started.iter().skip(1) {
            latency.finish(target.clone(), Ok(55));
            assert_eq!(latency.get(target), None);
        }
        latency.finish(started[0].clone(), Ok(12));
        assert_eq!(latency.get(&targets[0]), Some(&Probe::Ready(12)));

        // Concurrency slots freed by pruned probes can be reused for new nodes.
        let fresh = ProbeTarget::of("p", &node("Fresh")).unwrap();
        latency.request([fresh.clone()]);
        assert_eq!(latency.start(), vec![fresh]);
    }

    #[test]
    fn retain_profiles_drops_deleted_profile_queue_and_results() {
        let mut latency = Latency::default();
        let keep = ProbeTarget::of("keep", &node("HK")).unwrap();
        let drop_me = ProbeTarget::of("gone", &node("JP")).unwrap();
        latency.request([keep.clone(), drop_me.clone()]);
        latency.retain_profiles(["keep"]);
        assert_eq!(latency.get(&keep), Some(&Probe::Testing));
        assert_eq!(latency.get(&drop_me), None);
        assert_eq!(latency.start(), vec![keep]);
    }
}
