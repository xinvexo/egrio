//! The reads of the active profile's nodes, groups and the members its
//! groups use, which follow the profile.

use egrio_desktop::operations::profiles;
use egrio_desktop::operations::profiles::GroupMembers;

use super::Ui;
use crate::backend::Backend;
use crate::inventory::Inventory;
use crate::msg::Msg;
use crate::state::{Remote, Section};

impl<B: Backend> Ui<B> {
    /// Reads the active profile's nodes, groups and the members its groups
    /// use.
    pub(super) fn load_inventory(&mut self) {
        let Some(profile) = self.state.active_profile.ready().and_then(Option::as_ref) else {
            return;
        };
        let request = self.inventory_fence.next();
        let (runtime, profile_id) = (self.desktop.runtime.clone(), profile.id.clone());
        self.spawn_blocking(move || {
            let result = profiles::profile_inventory(profile_id.clone()).map(|inventory| {
                let members =
                    profiles::group_members(&runtime, profile_id).unwrap_or_else(|error| {
                        log::warn!("group members unavailable: {error}");
                        GroupMembers::default()
                    });
                Inventory {
                    inventory,
                    selections: members.chosen,
                    automatic: members.automatic,
                }
            });
            Msg::Inventory { request, result }
        });
    }

    /// Reads the members the active profile's groups use, which change
    /// without its file changing: the user's choices, and the running
    /// Core's own for the automatic groups.
    pub(super) fn load_group_members(&self) {
        let Some(profile) = self.state.active_profile.ready().and_then(Option::as_ref) else {
            return;
        };
        let (runtime, profile_id) = (self.desktop.runtime.clone(), profile.id.clone());
        self.spawn_blocking(move || {
            let result = profiles::group_members(&runtime, profile_id.clone());
            Msg::GroupMembers { profile_id, result }
        });
    }

    /// The active profile was read: its nodes and groups follow it, read
    /// again when its file changed, and its groups' members whenever the
    /// policies page shows. When the main window is closed (including silent
    /// start), `tray_cache` still tracks the active profile's group topology.
    pub(super) fn inventory_follows_profile(&mut self) {
        let Some(profile) = self.state.active_profile.ready().and_then(Option::as_ref) else {
            return;
        };
        if self.main.is_none() {
            if !self
                .tray_cache
                .matches_source(&profile.id, &profile.source_revision)
            {
                self.load_inventory();
            }
            return;
        }
        let current = self
            .state
            .inventory
            .for_profile(&profile.id)
            .is_some_and(|read| read.inventory.source_revision == profile.source_revision);
        if !current {
            self.load_inventory();
        } else if matches!(self.state.section, Section::Policies | Section::Activity) {
            self.load_group_members();
        }
    }

    /// The nodes and groups read for the active profile.
    pub(super) fn current_inventory(&self) -> Option<&Inventory> {
        let profile = self.state.active_profile.ready().and_then(Option::as_ref)?;
        self.state.inventory.for_profile(&profile.id)
    }

    /// A read of the nodes and groups ended.
    pub(super) fn inventory_loaded(&mut self, request: u64, result: Result<Inventory, String>) {
        if !self.inventory_fence.is_current(request) {
            return;
        }
        match result {
            Ok(inventory) if self.is_active(&inventory.inventory.profile_id) => {
                let id = &inventory.inventory.profile_id;
                if !self
                    .tray_cache
                    .matches_source(id, &inventory.inventory.source_revision)
                {
                    self.state.latency.invalidate_dialers(id, |_| true);
                } else {
                    self.tray_cache.invalidate_member_probes(
                        id,
                        &inventory.selections,
                        &inventory.automatic,
                        &mut self.state.latency,
                    );
                }
                self.state.latency.retain_current(&inventory.inventory);
                self.tray_cache.sync_from_inventory(&inventory);
                if self.main.is_some() {
                    self.state.inventory.set(Remote::Ready(inventory));
                    self.show_named_group();
                }
                let _ = self.sync_egress();
            }
            // Read for a profile no longer in use.
            Ok(_) => {}
            Err(error) => {
                if self.main.is_some() {
                    self.state.inventory.set(Remote::Failed(error));
                }
            }
        }
    }

    /// A read of the groups' members ended.
    pub(super) fn group_members_loaded(
        &mut self,
        profile_id: &str,
        result: Result<GroupMembers, String>,
    ) -> bool {
        match result {
            Ok(members) => {
                self.tray_cache.invalidate_member_probes(
                    profile_id,
                    &members.chosen,
                    &members.automatic,
                    &mut self.state.latency,
                );
                let cached = self.tray_cache.set_members(profile_id, &members);
                let updated = self.state.inventory.set_members(profile_id, members) || cached;
                updated | self.sync_egress()
            }
            Err(error) => {
                log::warn!("group members unavailable: {error}");
                false
            }
        }
    }
}
