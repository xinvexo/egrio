//! The policies page's actions: the entry it shows, the choice of a Select
//! group's member and of the global outbound, a group's and a member's new
//! place, and the changes of a group's fields in the entry dialog
//! ([`super::entries`]).

use egrio_core::TrafficPolicyMode;
use egrio_desktop::operations::profiles;
use egrio_desktop::profile_store::EntryList;

use super::Ui;
use crate::backend::Backend;
use crate::messages::Title;
use crate::msg::{Msg, PoliciesMsg};
use crate::order::Move;
use crate::pages::entry_form::EntryForm;
use crate::pages::group_form::GroupForm;
use crate::pages::policies::{chosen, global_outbounds, moved_groups, shown_entry, Entry};
use crate::state::{Change, Remote};

impl<B: Backend> Ui<B> {
    /// The fields of the group the entry dialog edits, for a change of one.
    fn group_form(&mut self) -> Option<&mut GroupForm> {
        self.entry_draft()?.group()
    }

    pub(super) fn policies(&mut self, msg: PoliciesMsg) {
        match msg {
            PoliciesMsg::Show(key) => {
                // A list that lost its selection keeps showing its entry.
                if Entry::from_key(&key).is_some() {
                    self.state.policies.shown = Some(key);
                    self.state.policies.show_named = None;
                    self.remember();
                }
            }
            PoliciesMsg::SetGlobalOutbound(outbound) => self.set_global_outbound(outbound),
            PoliciesMsg::GlobalOutboundSet(result) => {
                self.policy_changed(result, Title::GlobalOutboundFailed);
            }
            PoliciesMsg::Add => {
                self.open_entry(|inventory| Some(EntryForm::Group(GroupForm::new(inventory))));
            }
            PoliciesMsg::Edit(id) => self.open_entry(|inventory| {
                let group = inventory.groups.iter().find(|group| group.id == id)?;
                Some(EntryForm::Group(GroupForm::edit(inventory, group)))
            }),
            PoliciesMsg::MoveGroup(moved) => self.move_group(&moved),
            PoliciesMsg::MoveMember { group_id, moved } => {
                let Some(shown) = self.current_inventory() else {
                    return;
                };
                let groups = &shown.inventory.groups;
                let Some(group) = groups.iter().find(|group| group.id == group_id) else {
                    return;
                };
                let (name, order) = (group.name.clone(), moved.reorder(&group.members));
                self.reorder_entries(EntryList::Members(name), order);
            }
            PoliciesMsg::DraftName(name) => {
                if let Some(form) = self.group_form() {
                    form.values.name = name;
                }
            }
            PoliciesMsg::DraftKind(kind) => {
                if let Some(form) = self.group_form() {
                    form.values.kind = kind;
                }
            }
            PoliciesMsg::DraftUrl(url) => {
                if let Some(form) = self.group_form() {
                    form.values.url = url;
                }
            }
            PoliciesMsg::DraftInterval(seconds) => {
                if let Some(form) = self.group_form() {
                    form.values.interval = seconds;
                }
            }
            PoliciesMsg::DraftMember(member) => {
                if let Some(form) = self.group_form() {
                    form.toggle_member(&member);
                }
            }
        }
    }

    /// Puts the groups in the order a card dragged along the rail makes of
    /// them. What their order decided so far stays as it was: the entry the
    /// page shows unasked, and the outbound Global mode uses without a
    /// choice, which the store saves with the order.
    fn move_group(&mut self, moved: &Move) {
        let Some(profile) = self.state.active_profile.ready().and_then(Option::as_ref) else {
            return;
        };
        let Some(inventory) = self.current_inventory().map(|shown| &shown.inventory) else {
            return;
        };
        let mode = self.state.mode(profile);
        let groups = moved_groups(inventory, mode, moved);
        let shown = shown_entry(self.state.policies.shown.as_deref(), inventory, mode);
        let first = inventory.groups.first().map(|group| group.name.clone());
        if !self.reorder_entries(EntryList::Groups, groups) {
            return;
        }
        self.state.policies.shown = shown.map(|entry| entry.key());
        self.remember();
        if let Remote::Ready(Some(profile)) = &mut self.state.active_profile {
            if profile.global_outbound.is_none() {
                profile.global_outbound = first;
                self.active_profile_fence.invalidate();
            }
        }
    }

    /// Shows the group the entry dialog wrote, once the profile lists it.
    pub(super) fn show_named_group(&mut self) {
        let Some(name) = &self.state.policies.show_named else {
            return;
        };
        let id = self.current_inventory().and_then(|inventory| {
            let groups = &inventory.inventory.groups;
            groups.iter().find(|group| group.name == *name)
        });
        if let Some(key) = id.map(|group| Entry::Group(group.id.clone()).key()) {
            self.state.policies.shown = Some(key);
            self.state.policies.show_named = None;
            self.remember();
        }
    }

    /// Chooses a Select group's member, as the page or the tray asks; the
    /// member shows chosen from the click on.
    pub(super) fn select_member(&mut self, group_id: String, member: String) {
        if self.state.selection_locked() {
            return;
        }
        let profile_id = if let Some(inventory) = self.current_inventory() {
            let Some(group) = inventory.inventory.groups.iter().find(|group| {
                group.id == group_id && group.kind == "select" && group.members.contains(&member)
            }) else {
                return;
            };
            if chosen(&inventory.selections, group) == Some(member.as_str()) {
                return;
            }
            inventory.inventory.profile_id.clone()
        } else {
            let Some(profile) = self.state.active_profile.ready().and_then(Option::as_ref) else {
                return;
            };
            profile.id.clone()
        };
        let runtime = self.desktop.runtime.clone();
        let change = Change::Member {
            group_id: group_id.clone(),
            member: member.clone(),
        };
        self.begin_change(change, async move {
            Msg::MemberSelected(
                profiles::set_group_selection(&runtime, profile_id, group_id, member).await,
            )
        });
    }

    fn set_global_outbound(&mut self, outbound: String) {
        if self.state.selection_locked() {
            return;
        }
        let Some(profile) = self.state.active_profile.ready().and_then(Option::as_ref) else {
            return;
        };
        let offered = self.current_inventory().is_some_and(|inventory| {
            global_outbounds(&inventory.inventory, profile.global_outbound.as_deref())
                .contains(&outbound)
        });
        if !offered
            || profile.traffic_policy_mode != TrafficPolicyMode::Global
            || profile.global_outbound.as_deref() == Some(outbound.as_str())
        {
            return;
        }
        let (runtime, profile_id) = (self.desktop.runtime.clone(), profile.id.clone());
        self.begin_change(Change::GlobalOutbound(outbound.clone()), async move {
            Msg::Policies(PoliciesMsg::GlobalOutboundSet(
                profiles::set_profile_traffic_policy(
                    &runtime,
                    profile_id,
                    TrafficPolicyMode::Global,
                    Some(outbound),
                )
                .await,
            ))
        });
    }
}
