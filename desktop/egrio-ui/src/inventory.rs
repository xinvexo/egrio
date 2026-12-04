//! The active profile's nodes and groups as last read, with the members its
//! groups use. The nodes page, the policies page, the tray, the entry dialog
//! and the rule dialog all show them, so they belong to no page.

use std::collections::HashMap;

use egrio_desktop::operations::profiles::GroupMembers;
use egrio_desktop::profile_store::{EntryList, ProfileInventory};

use crate::state::Remote;

/// A profile's nodes and groups, and the members its groups use.
#[derive(Debug, Clone)]
pub struct Inventory {
    pub inventory: ProfileInventory,
    /// The Select groups' choices, by group id.
    pub selections: HashMap<String, String>,
    /// The member each automatic group uses, by group id, as the running
    /// Core reports it; empty while no Core serves the profile.
    pub automatic: HashMap<String, String>,
}

/// The inventory as last read, and a count of its changes.
#[derive(Debug)]
pub struct InventoryState {
    read: Remote<Inventory>,
    /// Counts the reads and the changes of the groups' members, which tells
    /// a view built from the inventory that it is out of date.
    revision: u64,
    /// A list's new order is being saved: what shows is ahead of the file,
    /// so nothing else is written against it.
    ordering: bool,
}

impl Default for InventoryState {
    fn default() -> Self {
        Self {
            read: Remote::Loading,
            revision: 0,
            ordering: false,
        }
    }
}

impl InventoryState {
    /// The read as it stands: not yet, read, or failed.
    pub fn read(&self) -> &Remote<Inventory> {
        &self.read
    }

    /// The inventory for `profile_id`, if that is the one read.
    pub fn for_profile(&self, profile_id: &str) -> Option<&Inventory> {
        self.read
            .ready()
            .filter(|inventory| inventory.inventory.profile_id == profile_id)
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn ordering(&self) -> bool {
        self.ordering
    }

    /// A new read.
    pub fn set(&mut self, read: Remote<Inventory>) {
        self.read = read;
        self.revision += 1;
    }

    /// The profile's groups' new members, where they changed.
    pub fn set_members(&mut self, profile_id: &str, members: GroupMembers) -> bool {
        if let Remote::Ready(inventory) = &mut self.read {
            if inventory.inventory.profile_id != profile_id
                || (inventory.selections == members.chosen
                    && inventory.automatic == members.automatic)
            {
                return false;
            }
            inventory.selections = members.chosen;
            inventory.automatic = members.automatic;
            self.revision += 1;
            return true;
        }
        false
    }

    /// A group's choice the profile saved.
    pub fn set_choice(&mut self, profile_id: &str, group_id: &str, member: &str) {
        if let Remote::Ready(inventory) = &mut self.read {
            if inventory.inventory.profile_id == profile_id
                && inventory.selections.get(group_id).map(String::as_str) != Some(member)
            {
                inventory
                    .selections
                    .insert(group_id.to_string(), member.to_string());
                self.revision += 1;
            }
        }
    }

    /// Shows a list in its new order while the change is saved, unless it
    /// has that order: answers whether it changed. A Select group without a
    /// choice keeps the member it used, its first so far, as the store saves
    /// it.
    pub fn reorder(&mut self, list: &EntryList, order: &[String]) -> bool {
        let Remote::Ready(inventory) = &mut self.read else {
            return false;
        };
        fn places_of(order: &[String]) -> HashMap<&str, usize> {
            let mut places = HashMap::with_capacity(order.len());
            for (index, listed) in order.iter().enumerate() {
                places.entry(listed.as_str()).or_insert(index);
            }
            places
        }
        let ProfileInventory {
            proxies, groups, ..
        } = &mut inventory.inventory;
        match list {
            EntryList::Nodes => {
                if proxies.iter().map(|node| &node.name).eq(order) {
                    return false;
                }
                let places = places_of(order);
                proxies.sort_by_key(|node| places.get(node.name.as_str()).copied());
            }
            EntryList::Groups => {
                if groups.iter().map(|group| &group.name).eq(order) {
                    return false;
                }
                let places = places_of(order);
                groups.sort_by_key(|group| places.get(group.name.as_str()).copied());
            }
            EntryList::Members(name) => {
                let Some(group) = groups.iter_mut().find(|group| group.name == *name) else {
                    return false;
                };
                if group.members.as_ref() == order {
                    return false;
                }
                if let ("select", Some(used)) = (group.kind.as_str(), group.members.first()) {
                    let choice = inventory.selections.entry(group.id.clone());
                    choice.or_insert_with(|| used.clone());
                }
                group.members = order.into();
            }
        }
        self.ordering = true;
        self.revision += 1;
        true
    }

    /// The save of a new order ended.
    pub fn ordered(&mut self) {
        self.ordering = false;
    }

    /// Releases the cached nodes, groups and selections while the main window
    /// is closed; opening the window reads them again.
    pub fn release(&mut self) {
        self.read = Remote::Loading;
        self.ordering = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::latency::tests::{group, inventory, node};

    fn read() -> InventoryState {
        let mut state = InventoryState::default();
        state.set(Remote::Ready(Inventory {
            inventory: inventory(
                vec![node("HK"), node("TW")],
                vec![group("Proxy", "select", &["HK", "TW"])],
            ),
            selections: HashMap::new(),
            automatic: HashMap::new(),
        }));
        state
    }

    fn members(chosen: &[(&str, &str)]) -> GroupMembers {
        GroupMembers {
            chosen: chosen
                .iter()
                .map(|(group, member)| ((*group).into(), (*member).into()))
                .collect(),
            automatic: HashMap::new(),
        }
    }

    #[test]
    fn the_inventory_is_its_profiles_alone() {
        let state = read();
        assert!(state.for_profile("p").is_some());
        assert!(state.for_profile("other").is_none());
        assert!(InventoryState::default().for_profile("p").is_none());
    }

    #[test]
    fn only_a_change_of_the_members_counts() {
        let mut state = read();
        let read = state.revision();
        state.set_members("p", members(&[("group-Proxy", "TW")]));
        let changed = state.revision();
        assert!(changed > read);
        let chosen = |state: &InventoryState| {
            let inventory = state.for_profile("p").unwrap();
            inventory.selections.get("group-Proxy").cloned()
        };
        assert_eq!(chosen(&state).as_deref(), Some("TW"));

        // The same members again, and another profile's.
        state.set_members("p", members(&[("group-Proxy", "TW")]));
        state.set_members("other", members(&[("group-Proxy", "HK")]));
        state.set_choice("p", "group-Proxy", "TW");
        state.set_choice("other", "group-Proxy", "HK");
        assert_eq!(state.revision(), changed);
        assert_eq!(chosen(&state).as_deref(), Some("TW"));

        state.set_choice("p", "group-Proxy", "HK");
        assert!(state.revision() > changed);
        assert_eq!(chosen(&state).as_deref(), Some("HK"));
    }

    #[test]
    fn a_new_order_shows_while_it_is_saved_and_chooses_nothing() {
        let mut state = read();
        let names = |names: &[&str]| -> Vec<String> {
            names.iter().map(|name| (*name).to_string()).collect()
        };
        let shown = |state: &InventoryState| {
            let read = state.for_profile("p").unwrap();
            let nodes: Vec<String> = read
                .inventory
                .proxies
                .iter()
                .map(|n| n.name.clone())
                .collect();
            let members = read.inventory.groups[0].members.to_vec();
            (nodes, members, read.selections.get("group-Proxy").cloned())
        };
        let read = state.revision();
        assert!(!state.ordering());

        state.reorder(&EntryList::Nodes, &names(&["TW", "HK"]));
        assert!(state.ordering());
        assert!(state.revision() > read);
        assert_eq!(
            shown(&state),
            (names(&["TW", "HK"]), names(&["HK", "TW"]), None)
        );

        // The group used its first member: it goes on using it.
        state.reorder(&EntryList::Members("Proxy".into()), &names(&["TW", "HK"]));
        assert_eq!(
            shown(&state),
            (
                names(&["TW", "HK"]),
                names(&["TW", "HK"]),
                Some("HK".into())
            )
        );
        // A choice made stays the choice.
        state.set_choice("p", "group-Proxy", "TW");
        state.reorder(&EntryList::Members("Proxy".into()), &names(&["HK", "TW"]));
        assert_eq!(shown(&state).2.as_deref(), Some("TW"));

        state.ordered();
        assert!(!state.ordering());
    }

    #[test]
    fn groups_take_the_order_given_and_automatic_ones_save_no_choice() {
        let mut state = InventoryState::default();
        state.set(Remote::Ready(Inventory {
            inventory: inventory(
                vec![node("HK"), node("TW")],
                vec![
                    group("Proxy", "select", &["Auto", "HK"]),
                    group("Auto", "url-test", &["HK", "TW"]),
                ],
            ),
            selections: HashMap::new(),
            automatic: HashMap::new(),
        }));
        state.reorder(
            &EntryList::Groups,
            &["Auto".to_string(), "Proxy".to_string()],
        );
        state.reorder(
            &EntryList::Members("Auto".into()),
            &["TW".to_string(), "HK".to_string()],
        );
        let read = state.for_profile("p").unwrap();
        let groups: Vec<&str> = read
            .inventory
            .groups
            .iter()
            .map(|g| g.name.as_str())
            .collect();
        assert_eq!(groups, ["Auto", "Proxy"]);
        assert_eq!(read.inventory.groups[0].members.as_ref(), ["TW", "HK"]);
        assert!(read.selections.is_empty());
    }

    #[test]
    fn reordering_large_node_list_places_moved_entry_and_unlisted_entries_identically() {
        let count = 5_000;
        let nodes: Vec<_> = (0..count).map(|i| node(&format!("node-{i}"))).collect();
        let mut state = InventoryState::default();
        state.set(Remote::Ready(Inventory {
            inventory: inventory(nodes, Vec::new()),
            selections: HashMap::new(),
            automatic: HashMap::new(),
        }));
        let mut order: Vec<String> = (1..count - 1).map(|i| format!("node-{i}")).collect();
        order.insert(0, format!("node-{}", count - 1));
        assert!(state.reorder(&EntryList::Nodes, &order));
        let names: Vec<&str> = state
            .for_profile("p")
            .unwrap()
            .inventory
            .proxies
            .iter()
            .map(|n| n.name.as_str())
            .collect();
        // Unlisted `node-0` sorts first (`None`), followed by `order` verbatim.
        assert_eq!(names[0], "node-0");
        assert_eq!(names[1], "node-4999");
        assert_eq!(names[2], "node-1");
        assert_eq!(names[count - 1], "node-4998");
    }
}
