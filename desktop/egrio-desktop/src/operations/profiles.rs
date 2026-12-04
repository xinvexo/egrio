//! Profile and routing evaluation operations.
//!
//! A running Core takes a whole-profile change in place; the Runtime starts
//! again only for a profile that asks for another listener or fake-IP pool.
//! Local policy and network changes use the Runtime configuration
//! coordinator and report its completion phase. A new order of the nodes,
//! the groups or a group's members is a whole-profile change only where the
//! Core dials by that order, and a change to the rules or new rule-set
//! contents reach a running Core as rules alone.

use crate::active_profile_propagation::{
    is_selected_profile, propagate_rule_data_if_active_profile,
    propagate_rules_if_active_profile_locked, ProfilePropagationOutcome,
};
use crate::profile_configuration::{ProfileConfigurationIntent, ProfileConfigurationUpdateReport};
use crate::profile_source::{rule_line, RuleSetDefinition};
use crate::profile_store::{
    EntryEdit, EntryKind, EntryList, ProfileInventory, ProfileRuleList, ProfileSourceDocument,
    ProfileStore, ProfileStoreError, SavedProfileSummary,
};
use crate::runtime::DesktopRuntime;
use crate::user_error::UserError;
use crate::{network_probe, remote_fetch, rule_provider_fetch};
use egrio_core::{NativeCoreDevice, RouteEvaluation, RouteMatchInput, TrafficPolicyMode};

fn with_store<T>(
    f: impl FnOnce(&ProfileStore) -> Result<T, ProfileStoreError>,
) -> Result<T, UserError> {
    let store = ProfileStore::open()?;
    Ok(f(&store)?)
}

fn mutate_store<T>(
    f: impl FnOnce(&ProfileStore) -> Result<T, ProfileStoreError>,
) -> Result<T, UserError> {
    let _notify = crate::events::notify_profiles_on_return();
    with_store(f)
}

async fn with_store_blocking<T: Send + 'static>(
    f: impl FnOnce(&ProfileStore) -> Result<T, ProfileStoreError> + Send + 'static,
) -> Result<T, UserError> {
    crate::async_runtime::spawn_blocking(move || with_store(f))
        .await
        .map_err(|error| UserError::message(format!("profile store task failed: {error}")))?
}

async fn mutate_store_blocking<T: Send + 'static>(
    f: impl FnOnce(&ProfileStore) -> Result<T, ProfileStoreError> + Send + 'static,
) -> Result<T, UserError> {
    crate::async_runtime::spawn_blocking(move || mutate_store(f))
        .await
        .map_err(|error| UserError::message(format!("profile store task failed: {error}")))?
}

/// Maps a propagation outcome for a command whose store write already
/// succeeded: a Runtime that is not running has nothing to update.
fn propagation_result(outcome: ProfilePropagationOutcome) -> Result<(), UserError> {
    match outcome {
        ProfilePropagationOutcome::Applied | ProfilePropagationOutcome::NotRunning => Ok(()),
        ProfilePropagationOutcome::Failed(error) => {
            Err(UserError::SavedButRuntimeFailed(Box::new(error)))
        }
    }
}

/// [`propagation_result`] for rule-set contents that are already cached.
fn rule_data_result(outcome: ProfilePropagationOutcome) -> Result<(), UserError> {
    match outcome {
        ProfilePropagationOutcome::Applied | ProfilePropagationOutcome::NotRunning => Ok(()),
        ProfilePropagationOutcome::Failed(error) => {
            Err(UserError::RuleSetsCachedButRuntimeFailed(Box::new(error)))
        }
    }
}

/// The profile changed as a whole. The caller holds the user transition
/// across its store write and this.
async fn propagate_if_active_locked(
    sdk: &DesktopRuntime,
    profile_id: &str,
) -> Result<(), UserError> {
    match is_selected_profile(profile_id).await {
        Ok(true) => sdk
            .apply_active_profile()
            .await
            .map(drop)
            .map_err(|error| UserError::SavedButRuntimeFailed(Box::new(error))),
        Ok(false) => Ok(()),
        Err(outcome) => propagation_result(outcome),
    }
}

/// The rules of the profile were written over the revision `from` of its
/// source: a running Core routes by them at once and keeps the connections
/// they leave where they were. The caller holds the user transition across
/// its store write and this.
async fn propagate_rules_if_active_locked(
    sdk: &DesktopRuntime,
    profile_id: &str,
    from: &str,
) -> Result<(), UserError> {
    propagation_result(propagate_rules_if_active_profile_locked(sdk, profile_id, from).await)
}

/// The source line for a rule entered on the rules page, its type written
/// in the uppercase Clash configurations use.
fn rule_text(kind: &str, payload: Option<&str>, outbound: &str, no_resolve: bool) -> String {
    let kind = kind.trim().to_ascii_uppercase();
    let kind = kind.as_str();
    let payload = payload.map(str::trim).filter(|value| !value.is_empty());
    // Logic/regex rule lines have no params segment (their payload may
    // contain commas, so the last segment is always the outbound); appending
    // `,no-resolve` would be parsed as the outbound. Those kinds don't
    // consult DNS anyway, so the flag is dropped rather than written.
    let no_resolve =
        no_resolve && !egrio_core::RuleKind::from_clash_text(kind).payload_may_contain_commas();
    rule_line(kind, payload, outbound.trim(), no_resolve)
}

pub fn import_clash_profile(name: String, yaml: String) -> Result<SavedProfileSummary, UserError> {
    mutate_store(|store| store.import_profile(name, yaml))
}

pub fn create_profile(name: String, yaml: String) -> Result<SavedProfileSummary, UserError> {
    mutate_store(|store| store.create_profile(name, yaml))
}

pub fn profile_source(profile_id: String) -> Result<ProfileSourceDocument, String> {
    with_store(|store| store.get_profile_source(&profile_id)).map_err(|e| e.to_string())
}

#[derive(Debug, Clone)]
pub struct ProfileUpdateReport {
    pub profile: SavedProfileSummary,
    pub application: ProfileConfigurationUpdateReport,
}

pub async fn save_profile_source(
    runtime: &DesktopRuntime,
    profile_id: String,
    yaml: String,
    expected_source_revision: String,
) -> Result<ProfileUpdateReport, UserError> {
    let (profile, application) = runtime
        .configure_profile_document(profile_id.clone(), move |store| {
            store.save_profile_source(&profile_id, yaml, &expected_source_revision)
        })
        .await?;
    Ok(ProfileUpdateReport {
        profile,
        application,
    })
}

pub async fn delete_profile(
    runtime: &DesktopRuntime,
    profile_id: String,
    stop_if_active: bool,
) -> Result<(), UserError> {
    let sdk = runtime.clone();
    // Own the operation until cleanup and deletion finish even if its window closes.
    tokio::spawn(async move {
        let _transition = sdk.begin_user_transition().await;
        let selected = with_store_blocking(ProfileStore::active_profile_id).await?;
        if selected.as_ref() == Some(&profile_id)
            || sdk.running_profile_id().as_ref() == Some(&profile_id)
        {
            if !stop_if_active {
                return Err(UserError::ActiveProfileRequiresStopAndDelete);
            }
            sdk.stop_user_runtime().await.map_err(UserError::message)?;
        }
        mutate_store_blocking(move |store| store.delete_profile(&profile_id)).await
    })
    .await
    .map_err(|error| UserError::message(format!("profile deletion failed: {error}")))?
}

pub fn rename_profile(profile_id: String, name: String) -> Result<SavedProfileSummary, UserError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(UserError::ProfileNameEmpty);
    }
    mutate_store(|store| store.rename_profile(&profile_id, trimmed))
}

pub async fn set_group_selection(
    runtime: &DesktopRuntime,
    profile_id: String,
    group_id: String,
    member: String,
) -> Result<ProfileConfigurationUpdateReport, UserError> {
    runtime
        .configure_profile(
            profile_id,
            ProfileConfigurationIntent::SelectGroup { group_id, member },
        )
        .await
}

/// Which member each of a profile's policy groups uses, by group id: the
/// Select groups' choices, and the member each automatic group uses now.
/// A Core serving this profile answers both from its own state; without
/// one the choices are the saved ones and no automatic group has a member,
/// because nothing is dialling through it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupMembers {
    pub chosen: std::collections::HashMap<String, String>,
    pub automatic: std::collections::HashMap<String, String>,
}

pub fn group_members(runtime: &DesktopRuntime, profile_id: String) -> Result<GroupMembers, String> {
    with_store(|store| {
        if store
            .active_profile()?
            .as_ref()
            .is_some_and(|profile| profile.id == profile_id)
        {
            if let Some(members) = runtime
                .effective_core_policy()
                .and_then(|policy| effective_group_members(&profile_id, &policy))
            {
                return Ok(members);
            }
        }
        Ok(GroupMembers {
            chosen: store.group_selections(&profile_id)?.into_iter().collect(),
            automatic: Default::default(),
        })
    })
    .map_err(|e| e.to_string())
}

fn effective_group_members(
    profile_id: &str,
    policy: &egrio_core::CorePolicyState,
) -> Option<GroupMembers> {
    if policy.profile_id != profile_id {
        return None;
    }
    // The Core names groups; the interface and the store key them by the id
    // a group's name gives, which no file has to be read for.
    let by_id = |members: &std::collections::BTreeMap<String, String>| {
        members
            .iter()
            .map(|(group, member)| (crate::profile_source::group_id(group), member.clone()))
            .collect()
    };
    Some(GroupMembers {
        chosen: by_id(&policy.selected_members),
        automatic: by_id(&policy.automatic_members),
    })
}

fn apply_effective_traffic_policy(
    profile: &mut SavedProfileSummary,
    policy: &egrio_core::CorePolicyState,
) {
    if profile.id == policy.profile_id {
        profile.traffic_policy_mode = policy.traffic_policy_mode;
        profile.global_outbound = Some(policy.global_outbound.clone());
    }
}

pub async fn test_node_latency(
    runtime: &DesktopRuntime,
    profile_id: String,
    node: String,
) -> Result<u32, String> {
    network_probe::test_node_latency(runtime, profile_id, node).await
}

pub async fn import_remote_profile(
    name: String,
    url: String,
) -> Result<SavedProfileSummary, UserError> {
    remote_fetch::import_remote_profile(name, url).await
}

pub fn list_profiles() -> Result<Vec<SavedProfileSummary>, String> {
    with_store(ProfileStore::list_profiles).map_err(|e| e.to_string())
}

pub fn active_profile(runtime: &DesktopRuntime) -> Result<Option<SavedProfileSummary>, String> {
    let mut profile = with_store(ProfileStore::active_profile).map_err(|e| e.to_string())?;
    if let (Some(profile), Some(policy)) = (profile.as_mut(), runtime.effective_core_policy()) {
        apply_effective_traffic_policy(profile, &policy);
    }
    Ok(profile)
}

pub async fn set_active_profile(
    runtime: &DesktopRuntime,
    profile_id: String,
) -> Result<ProfileUpdateReport, UserError> {
    let (profile, application) = runtime
        .configure_profile_document(profile_id.clone(), move |store| {
            store.set_active_profile(&profile_id)
        })
        .await?;
    Ok(ProfileUpdateReport {
        profile,
        application,
    })
}

pub async fn set_profile_traffic_policy(
    runtime: &DesktopRuntime,
    profile_id: String,
    traffic_policy_mode: TrafficPolicyMode,
    global_outbound: Option<String>,
) -> Result<ProfileConfigurationUpdateReport, UserError> {
    runtime
        .configure_profile(
            profile_id,
            ProfileConfigurationIntent::TrafficPolicy {
                mode: traffic_policy_mode,
                global_outbound,
            },
        )
        .await
}

pub fn profile_inventory(profile_id: String) -> Result<ProfileInventory, String> {
    with_store(|store| store.profile_inventory(&profile_id)).map_err(|e| e.to_string())
}

/// The keys a node writes besides its name, type, server and port, for the
/// dialog that edits it (see
/// [`crate::profile_store::ProfileStore::proxy_options`]).
pub fn proxy_options(
    profile_id: String,
    node_id: String,
    expected_source_revision: String,
) -> Result<serde_json::Value, String> {
    with_store(|store| store.proxy_options(&profile_id, &node_id, &expected_source_revision))
        .map_err(|e| e.to_string())
}

pub fn profile_rules(profile_id: String) -> Result<ProfileRuleList, String> {
    with_store(|store| store.profile_rules(&profile_id)).map_err(|e| e.to_string())
}

pub async fn reorder_profile_rules(
    runtime: &DesktopRuntime,
    profile_id: String,
    ordered_rule_ids: Vec<String>,
    expected_source_revision: String,
) -> Result<(), UserError> {
    let _transition = runtime.begin_user_transition().await;
    let pid = profile_id.clone();
    let rev = expected_source_revision.clone();
    mutate_store_blocking(move |store| store.reorder_profile_rules(&pid, &ordered_rule_ids, &rev))
        .await?;
    propagate_rules_if_active_locked(runtime, &profile_id, &expected_source_revision).await
}

/// What the rule dialog saves of a rule.
#[derive(Debug, Clone)]
pub struct RuleFields {
    /// The type, in any case: the line writes it in capitals.
    pub kind: String,
    /// The content: none for MATCH, the rule set's name for RULE-SET.
    pub payload: Option<String>,
    pub outbound: String,
    pub no_resolve: bool,
    /// The `rule-providers` entry a `RULE-SET` rule names, written with it.
    pub rule_set: Option<RuleSetDefinition>,
}

/// Writes a rule from the rule dialog: a new one at the top of `rules`, or
/// the one `rule_id` names. Returns the name of the rule set a `RULE-SET`
/// rule names when its content still has to be loaded (see
/// [`update_rule_provider`]): a running Core of the profile takes the rules
/// with that content.
pub async fn save_profile_rule(
    runtime: &DesktopRuntime,
    profile_id: String,
    rule_id: Option<String>,
    rule: RuleFields,
    expected_source_revision: String,
) -> Result<Option<String>, UserError> {
    if rule.rule_set.is_some() && !rule.kind.trim().eq_ignore_ascii_case("RULE-SET") {
        return Err(UserError::RuleSetOnlyOnRuleSetRule);
    }
    let _transition = runtime.begin_user_transition().await;
    let payload = rule
        .rule_set
        .as_ref()
        .map(|definition| definition.name.as_str())
        .or(rule.payload.as_deref());
    let line = rule_text(&rule.kind, payload, &rule.outbound, rule.no_resolve);
    let pid = profile_id.clone();
    let rev = expected_source_revision.clone();
    let missing = mutate_store_blocking(move |store| {
        let rule_set = rule.rule_set.as_ref();
        match &rule_id {
            Some(rule_id) => store.update_profile_rule(&pid, rule_id, &line, rule_set, &rev),
            None => store.add_profile_rule(&pid, &line, rule_set, &rev),
        }
    })
    .await?;
    if missing.is_some() {
        runtime
            .source_written_in_place(&profile_id, &expected_source_revision)
            .await;
    } else {
        propagate_rules_if_active_locked(runtime, &profile_id, &expected_source_revision).await?;
    }
    Ok(missing)
}

pub async fn delete_profile_rules(
    runtime: &DesktopRuntime,
    profile_id: String,
    rule_ids: Vec<String>,
    expected_source_revision: String,
) -> Result<(), UserError> {
    let _transition = runtime.begin_user_transition().await;
    let pid = profile_id.clone();
    let rev = expected_source_revision.clone();
    mutate_store_blocking(move |store| store.delete_profile_rules(&pid, &rule_ids, &rev)).await?;
    propagate_rules_if_active_locked(runtime, &profile_id, &expected_source_revision).await
}

/// Adds, changes or deletes a node or a policy group (see
/// [`crate::profile_store::ProfileStore::edit_profile_entry`]).
pub async fn edit_profile_entry(
    runtime: &DesktopRuntime,
    profile_id: String,
    kind: EntryKind,
    edit: EntryEdit,
    expected_source_revision: String,
) -> Result<(), UserError> {
    let _transition = runtime.begin_user_transition().await;
    let pid = profile_id.clone();
    mutate_store_blocking(move |store| {
        store.edit_profile_entry(&pid, kind, &edit, &expected_source_revision)
    })
    .await?;
    propagate_if_active_locked(runtime, &profile_id).await
}

/// Puts the nodes, the groups or a group's members in another order (see
/// [`crate::profile_store::ProfileStore::reorder_profile_entries`]). A
/// running Core takes the profile again only for an order it dials by; any
/// other it keeps its connections through.
pub async fn reorder_profile_entries(
    runtime: &DesktopRuntime,
    profile_id: String,
    list: EntryList,
    order: Vec<String>,
    expected_source_revision: String,
) -> Result<(), UserError> {
    let _transition = runtime.begin_user_transition().await;
    let pid = profile_id.clone();
    let rev = expected_source_revision.clone();
    let dialled = mutate_store_blocking(move |store| {
        store.reorder_profile_entries(&pid, &list, &order, &rev)
    })
    .await?;
    if dialled {
        propagate_if_active_locked(runtime, &profile_id).await?;
    } else {
        runtime
            .source_written_in_place(&profile_id, &expected_source_revision)
            .await;
    }
    Ok(())
}

pub async fn update_all_rule_providers(
    runtime: &DesktopRuntime,
    profile_id: String,
) -> Result<crate::rule_provider_fetch::RuleProviderRefreshReport, UserError> {
    let report = rule_provider_fetch::update_all_rule_providers(
        profile_id.clone(),
        runtime.download_runtime(),
    )
    .await?;
    // Rechecking unchanged content or failing every download does not change
    // effective routing and leaves the Runtime alone.
    if !report.updated.is_empty() {
        rule_data_result(propagate_rule_data_if_active_profile(runtime, &profile_id).await)?;
    }
    log::info!(
        target: "rule-providers",
        "rule sets refreshed: {} updated, {} unchanged, {} failed",
        report.updated.len(),
        report.unchanged.len(),
        report.failures.len()
    );
    Ok(report)
}

/// Loads one rule provider's content again and gives it to the running
/// profile when it changed.
pub async fn update_rule_provider(
    runtime: &DesktopRuntime,
    profile_id: String,
    provider_name: String,
) -> Result<(), UserError> {
    let changed = rule_provider_fetch::update_rule_provider(
        profile_id.clone(),
        provider_name.clone(),
        runtime.download_runtime(),
    )
    .await?;
    if changed {
        rule_data_result(propagate_rule_data_if_active_profile(runtime, &profile_id).await)?;
    }
    let state = if changed { "updated" } else { "unchanged" };
    log::info!(target: "rule-providers", "rule set {provider_name} {state}");
    Ok(())
}

pub async fn evaluate_active_profile_route(
    runtime: &DesktopRuntime,
    input: RouteMatchInput,
) -> Result<RouteEvaluation, String> {
    if let Some(evaluation) = runtime.evaluate_core_route(&input).await? {
        return Ok(evaluation);
    }
    crate::async_runtime::spawn_blocking(move || {
        let mut profile = with_store(ProfileStore::active_profile_document)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "no active profile selected".to_string())?;
        profile.geodata = crate::geodata::read_for(&profile).0;
        NativeCoreDevice::preview_route(&profile, &input)
    })
    .await
    .map_err(|error| format!("evaluate route task failed: {error}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entered_rules_become_canonical_source_lines() {
        assert_eq!(
            rule_text(" domain-suffix ", Some(" example.com "), " DIRECT ", true),
            "DOMAIN-SUFFIX,example.com,DIRECT,no-resolve"
        );
        assert_eq!(
            rule_text("MATCH", Some("  "), "Proxy", false),
            "MATCH,Proxy"
        );
        // A logic payload may contain commas, so no params can follow it.
        assert_eq!(
            rule_text("AND", Some("((DOMAIN,a),(NETWORK,udp))"), "REJECT", true),
            "AND,((DOMAIN,a),(NETWORK,udp)),REJECT"
        );
    }

    #[test]
    fn effective_members_translate_core_names_to_stable_group_ids() {
        let policy = egrio_core::CorePolicyState {
            profile_id: "current-profile".into(),
            epoch: 4,
            ipv6_enabled: false,
            traffic_policy_mode: TrafficPolicyMode::Rule,
            global_outbound: "Proxy".into(),
            selected_members: [("Proxy".into(), "Old".into())].into_iter().collect(),
            automatic_members: [("Auto".into(), "Old".into())].into_iter().collect(),
        };
        // The ids are the ones the profile's source gives its groups.
        let source = crate::profile_source::parse_source(
            "proxy-groups:\n  - {name: Proxy, type: select, proxies: [Old, New]}\n  - {name: Auto, type: url-test, proxies: [Old]}\n",
        )
        .unwrap();
        let [proxy, auto] = &source.content.groups[..] else {
            panic!("two groups")
        };
        assert_eq!(
            effective_group_members("current-profile", &policy),
            Some(GroupMembers {
                chosen: [(proxy.id.clone(), "Old".into())].into_iter().collect(),
                automatic: [(auto.id.clone(), "Old".into())].into_iter().collect(),
            })
        );
        assert!(effective_group_members("new-profile", &policy).is_none());
    }

    #[test]
    fn effective_policy_does_not_overwrite_another_profile() {
        let mut profile = SavedProfileSummary {
            id: "new-profile".into(),
            name: "New".into(),
            revision: "1".into(),
            source_revision: "source".into(),
            traffic_policy_mode: TrafficPolicyMode::Direct,
            global_outbound: Some("New".into()),
            proxies: 1,
            groups: 1,
            rules: 0,
            updated_at_unix: 0,
        };
        let mut policy = egrio_core::CorePolicyState {
            profile_id: "old-profile".into(),
            epoch: 1,
            ipv6_enabled: false,
            traffic_policy_mode: TrafficPolicyMode::Global,
            global_outbound: "Old".into(),
            selected_members: Default::default(),
            automatic_members: Default::default(),
        };
        apply_effective_traffic_policy(&mut profile, &policy);
        assert_eq!(profile.traffic_policy_mode, TrafficPolicyMode::Direct);
        assert_eq!(profile.global_outbound.as_deref(), Some("New"));
        policy.profile_id = "new-profile".into();
        apply_effective_traffic_policy(&mut profile, &policy);
        assert_eq!(profile.traffic_policy_mode, TrafficPolicyMode::Global);
        assert_eq!(profile.global_outbound.as_deref(), Some("Old"));
    }
}
