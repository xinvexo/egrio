//! The nodes and policies pages edit the source's `proxies` and
//! `proxy-groups` lists in place. An entry is named by its name, for the
//! source revision it was listed with. What refers to an entry by name
//! follows it: a rename is written into the rules that route to it, the
//! groups that list it, the nodes that connect through it and the
//! profile's saved choices, and a delete takes it out of the groups. The
//! pages also put the nodes, the groups and a group's members in another
//! order, which chooses nothing.
use super::*;
use crate::configuration::known_outbound;
use crate::profile_source::{
    edit_entries, rename_rule_outbound, reorder_entries, EntriesEdit, FieldChange, FieldValue,
};
use egrio_core::PolicyGroupKind;

/// Which of the source's two lists an entry is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Node,
    Group,
}

/// A change to one of the source's two lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryEdit {
    /// A new last entry: its keys, `name` among them, in the order they
    /// are written.
    Add(Vec<(String, FieldValue)>),
    /// Changes keys of the entry `name`; a change of its `name` renames it
    /// wherever the profile refers to it.
    Update {
        name: String,
        changes: Vec<FieldChange>,
    },
    /// Removes the entry `name` and takes it out of the groups that list
    /// it. What else depends on it has to let go of it first: a rule that
    /// routes to it, a node that connects through it, a saved choice of it.
    Delete { name: String },
}

/// A list of names the source keeps in an order of its author's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryList {
    Nodes,
    Groups,
    /// The members of the group of this name.
    Members(String),
}

/// The keys one edit changes in both lists, by position in each.
#[derive(Default)]
struct ListEdits {
    nodes: Vec<(usize, Vec<FieldChange>)>,
    groups: Vec<(usize, Vec<FieldChange>)>,
}

/// The source an edit writes, and what has to hold of it.
struct Edited {
    raw: String,
    /// The node the Core must be able to connect through: a new one, or a
    /// changed one it could connect through before.
    connectable: Option<String>,
    /// An entry's old and new name, for the saved choices to follow.
    renamed: Option<(String, String)>,
}

impl ProfileStore {
    /// Applies `edit` to the source's list of `kind` and stores the result,
    /// with the saved choices that name a renamed entry following it.
    pub fn edit_profile_entry(
        &self,
        id: &str,
        kind: EntryKind,
        edit: &EntryEdit,
        expected_source_revision: &str,
    ) -> Result<(), ProfileStoreError> {
        self.write_source(|doc| {
            let record = Self::record_mut(doc, id)?;
            check_source(record, expected_source_revision)?;
            let before = self.parsed(record)?;
            let raw = self.raw(record)?;
            let edited = match edit {
                EntryEdit::Add(fields) => added(&raw, &before.content, kind, fields),
                EntryEdit::Update { name, changes } => {
                    updated(&raw, &before.content, kind, name, changes)
                }
                EntryEdit::Delete { name } => deleted(&raw, &before.content, kind, name),
            }?;
            let source = self.parse_new(&edited.raw)?;
            let content = &source.content;
            if let Some(name) = &edited.connectable {
                let node = content
                    .proxies
                    .iter()
                    .find(|node| node.name == *name)
                    .ok_or(ProfileStoreError::NotFound)?;
                if let Some(issue) = egrio_core::proxy_support_issue_detail(content, node) {
                    return Err(refused(UserError::UnsupportedNode(issue)));
                }
            }
            if let Some((old, new)) = &edited.renamed {
                let group_id = |profile: &RuntimeProfile, name: &str| {
                    profile
                        .groups
                        .iter()
                        .find(|group| group.name == name)
                        .map(|group| group.id.clone())
                };
                if let (Some(old_id), Some(new_id)) =
                    (group_id(&before.content, old), group_id(content, new))
                {
                    if let Some(member) = record.group_choices.remove(&old_id) {
                        record.group_choices.insert(new_id, member);
                    }
                }
                for member in record.group_choices.values_mut() {
                    if member == old {
                        *member = new.clone();
                    }
                }
                if record.global_outbound.as_deref() == Some(old) {
                    record.global_outbound = Some(new.clone());
                }
            }
            // What is in use is not taken away from under its user: the
            // traffic would move to another outbound unasked.
            for (group_id, member) in &record.group_choices {
                if let Some(group) = content.groups.iter().find(|group| group.id == *group_id) {
                    if matches!(group.kind, egrio_core::PolicyGroupKind::Select)
                        && !group.members.contains(member)
                    {
                        return Err(refused(UserError::SelectedInGroup {
                            member: member.clone(),
                            group: group.name.clone(),
                        }));
                    }
                }
            }
            if let Some(outbound) = &record.global_outbound {
                if !known_outbound(content, outbound) {
                    return Err(refused(UserError::SelectedAsGlobalOutbound(
                        outbound.clone(),
                    )));
                }
            }
            self.replace_source(record, &edited.raw, &source)?;
            Ok(((), source))
        })?;
        self.cleanup_unreferenced_blobs();
        Ok(())
    }

    /// Puts the names of `list` in the order `order`, which lists each of
    /// them once, and stores the result. Answers whether a Core that serves
    /// the profile dials by the order that changed: a fallback group takes
    /// the first of its members it can use, and a url-test group the first
    /// among equals.
    ///
    /// A new order chooses nothing. Where a first place decides what the
    /// profile uses, what it used so far is saved before the place changes
    /// hands: a Select group without a choice uses its first member, and
    /// Global mode without a chosen outbound
    /// [`egrio_core::default_global_outbound`]. A Core that keeps running
    /// on the old order and one started on the new order then use the same.
    pub fn reorder_profile_entries(
        &self,
        id: &str,
        list: &EntryList,
        order: &[String],
        expected_source_revision: &str,
    ) -> Result<bool, ProfileStoreError> {
        let dialled = self.write_source(|doc| {
            let record = Self::record_mut(doc, id)?;
            check_source(record, expected_source_revision)?;
            let before = self.parsed(record)?;
            let profile = &before.content;
            let raw = self.raw(record)?;
            let (raw, dialled) = match list {
                EntryList::Nodes => {
                    let names: Vec<&str> =
                        profile.proxies.iter().map(|n| n.name.as_str()).collect();
                    let order = places(&names, order)?;
                    (reorder_entries(&raw, key(EntryKind::Node), &order), false)
                }
                EntryList::Groups => {
                    let names: Vec<&str> = profile.groups.iter().map(|g| g.name.as_str()).collect();
                    let order = places(&names, order)?;
                    (reorder_entries(&raw, key(EntryKind::Group), &order), false)
                }
                EntryList::Members(name) => {
                    let index = position(profile, EntryKind::Group, name)?;
                    let group = &profile.groups[index];
                    let members: Vec<&str> = group.members.iter().map(String::as_str).collect();
                    places(&members, order)?;
                    if let (PolicyGroupKind::Select, Some(used)) =
                        (&group.kind, group.members.first())
                    {
                        if order.first() != Some(used) {
                            record
                                .group_choices
                                .entry(group.id.clone())
                                .or_insert_with(|| used.clone());
                        }
                    }
                    let members = FieldValue::Names(order.to_vec());
                    let edit = EntriesEdit {
                        updates: &[(index, vec![("proxies".to_string(), Some(members))])],
                        ..Default::default()
                    };
                    let dialled = matches!(
                        group.kind,
                        PolicyGroupKind::Fallback | PolicyGroupKind::UrlTest
                    );
                    (edit_entries(&raw, key(EntryKind::Group), &edit), dialled)
                }
            };
            let raw = raw.map_err(refused_msg)?;
            let source = self.parse_new(&raw)?;
            if record.global_outbound.is_none() {
                let used = egrio_core::default_global_outbound(profile);
                if egrio_core::default_global_outbound(&source.content) != used {
                    record.global_outbound = Some(used);
                }
            }
            self.replace_source(record, &raw, &source)?;
            Ok((dialled, source))
        })?;
        self.cleanup_unreferenced_blobs();
        Ok(dialled)
    }
}

fn added(
    raw: &str,
    before: &RuntimeProfile,
    kind: EntryKind,
    fields: &[(String, FieldValue)],
) -> Result<Edited, ProfileStoreError> {
    let name = fields
        .iter()
        .find(|(key, _)| key == "name")
        .and_then(|(_, value)| written_name(value))
        .ok_or_else(|| refused(UserError::EntryNameEmpty))?;
    check_free(before, name)?;
    for (key, value) in fields {
        check_members(before, kind, &[name], key, Some(value))?;
    }
    let insert = EntriesEdit {
        insert: Some(fields),
        ..Default::default()
    };
    Ok(Edited {
        raw: edit_entries(raw, key(kind), &insert).map_err(refused_msg)?,
        connectable: (kind == EntryKind::Node).then(|| name.to_string()),
        renamed: None,
    })
}

fn updated(
    raw: &str,
    before: &RuntimeProfile,
    kind: EntryKind,
    name: &str,
    changes: &[FieldChange],
) -> Result<Edited, ProfileStoreError> {
    let index = position(before, kind, name)?;
    let renamed = match changes.iter().find(|(key, _)| key == "name") {
        None => None,
        Some((_, change)) => {
            let new = change
                .as_ref()
                .and_then(written_name)
                .ok_or_else(|| refused(UserError::EntryNameEmpty))?;
            (new != name).then_some(new)
        }
    };
    for (key, change) in changes {
        let own = [name, renamed.unwrap_or(name)];
        check_members(before, kind, &own, key, change.as_ref())?;
    }
    let mut raw = raw.to_string();
    let mut edits = ListEdits::default();
    let own = (index, changes.to_vec());
    match kind {
        EntryKind::Node => edits.nodes.push(own),
        EntryKind::Group => edits.groups.push(own),
    }
    if let Some(new) = renamed {
        check_free(before, new)?;
        raw = rename_rule_outbound(&raw, name, new).map_err(refused_msg)?;
        edits.groups.extend(relisted(before, name, Some(new)));
        let through = Some(FieldValue::Text(new.to_string()));
        for (at, node) in before.proxies.iter().enumerate() {
            if node.dialer_proxy() == Some(name) {
                let change = ("dialer-proxy".to_string(), through.clone());
                edits.nodes.push((at, vec![change]));
            }
        }
    }
    // A node the Core could not use before may still be changed.
    let connectable = (kind == EntryKind::Node
        && egrio_core::proxy_support_issue(before, &before.proxies[index]).is_none())
    .then(|| renamed.unwrap_or(name).to_string());
    Ok(Edited {
        raw: write_lists(raw, &edits, None)?,
        connectable,
        renamed: renamed.map(|new| (name.to_string(), new.to_string())),
    })
}

fn deleted(
    raw: &str,
    before: &RuntimeProfile,
    kind: EntryKind,
    name: &str,
) -> Result<Edited, ProfileStoreError> {
    let index = position(before, kind, name)?;
    let routed = before
        .rules
        .iter()
        .filter(|rule| rule.outbound == name)
        .count();
    if routed > 0 {
        return Err(refused(UserError::RoutedByRules {
            name: name.to_string(),
            count: routed,
        }));
    }
    if let Some(node) = before
        .proxies
        .iter()
        .find(|node| node.dialer_proxy() == Some(name))
    {
        return Err(refused(UserError::UsedAsDialerProxy {
            node: node.name.clone(),
            dialer: name.to_string(),
        }));
    }
    let edits = ListEdits {
        groups: relisted(before, name, None),
        ..Default::default()
    };
    Ok(Edited {
        raw: write_lists(raw.to_string(), &edits, Some((kind, index)))?,
        connectable: None,
        renamed: None,
    })
}

fn refused(reason: UserError) -> ProfileStoreError {
    ProfileStoreError::Configuration(reason)
}

fn refused_msg(reason: impl Into<String>) -> ProfileStoreError {
    ProfileStoreError::Configuration(UserError::message(reason))
}

fn key(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::Node => "proxies",
        EntryKind::Group => "proxy-groups",
    }
}

/// The members of every group that lists `name`, with it renamed to `to`
/// or taken out.
fn relisted(
    profile: &RuntimeProfile,
    name: &str,
    to: Option<&str>,
) -> Vec<(usize, Vec<FieldChange>)> {
    let groups = profile.groups.iter().enumerate();
    groups
        .filter(|(_, group)| group.members.iter().any(|member| member == name))
        .map(|(at, group)| {
            let members = group.members.iter().filter_map(|member| {
                let listed = if member == name { to? } else { member.as_str() };
                Some(listed.to_string())
            });
            let members = FieldValue::Names(members.collect());
            (at, vec![("proxies".to_string(), Some(members))])
        })
        .collect()
}

/// Writes the changes to both lists, and the removal of the entry at
/// `delete`.
fn write_lists(
    mut raw: String,
    edits: &ListEdits,
    delete: Option<(EntryKind, usize)>,
) -> Result<String, ProfileStoreError> {
    for (kind, updates) in [
        (EntryKind::Node, &edits.nodes),
        (EntryKind::Group, &edits.groups),
    ] {
        let delete = delete.filter(|(of, _)| *of == kind).map(|(_, index)| index);
        if updates.is_empty() && delete.is_none() {
            continue;
        }
        let edit = EntriesEdit {
            updates,
            delete,
            insert: None,
        };
        raw = edit_entries(&raw, key(kind), &edit).map_err(refused_msg)?;
    }
    Ok(raw)
}

/// Each name of `order` as its place in `listed`, which `order` lists in
/// another order.
fn places(listed: &[&str], order: &[String]) -> Result<Vec<usize>, ProfileStoreError> {
    let mut taken = vec![false; listed.len()];
    let places: Option<Vec<usize>> = order
        .iter()
        .map(|name| {
            let place = (0..listed.len()).find(|&at| !taken[at] && listed[at] == name)?;
            taken[place] = true;
            Some(place)
        })
        .collect();
    places
        .filter(|places| places.len() == listed.len())
        .ok_or_else(|| refused(UserError::InvalidReorder))
}

/// The name an edit writes: a text that is not blank.
fn written_name(value: &FieldValue) -> Option<&str> {
    match value {
        FieldValue::Text(name) if !name.trim().is_empty() => Some(name),
        _ => None,
    }
}

/// The place of the entry `name` in its list.
fn position(
    profile: &RuntimeProfile,
    kind: EntryKind,
    name: &str,
) -> Result<usize, ProfileStoreError> {
    let names: Vec<&str> = match kind {
        EntryKind::Node => profile.proxies.iter().map(|n| n.name.as_str()).collect(),
        EntryKind::Group => profile.groups.iter().map(|g| g.name.as_str()).collect(),
    };
    let mut places = (0..names.len()).filter(|&at| names[at] == name);
    match (places.next(), places.next()) {
        (Some(place), None) => Ok(place),
        (Some(_), Some(_)) => Err(refused(UserError::DuplicateEntryName(name.to_string()))),
        (None, _) => Err(ProfileStoreError::NotFound),
    }
}

/// A new name must not be one a rule already routes somewhere by.
fn check_free(profile: &RuntimeProfile, name: &str) -> Result<(), ProfileStoreError> {
    if known_outbound(profile, name) {
        return Err(refused(UserError::NameAlreadyUsed(name.to_string())));
    }
    Ok(())
}

/// The members an edit writes into a group are outbounds the profile has,
/// the group itself, by any of its `own` names, not among them.
fn check_members(
    profile: &RuntimeProfile,
    kind: EntryKind,
    own: &[&str],
    key: &str,
    value: Option<&FieldValue>,
) -> Result<(), ProfileStoreError> {
    let (EntryKind::Group, "proxies", Some(FieldValue::Names(members))) = (kind, key, value) else {
        return Ok(());
    };
    match members
        .iter()
        .find(|member| own.contains(&member.as_str()) || !known_outbound(profile, member))
    {
        Some(member) => Err(refused(UserError::InvalidGroupMemberEntry(member.clone()))),
        None => Ok(()),
    }
}
