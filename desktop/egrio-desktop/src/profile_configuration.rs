//! Product intents map to explicit Runtime operations; only whole-document
//! edits give a running Core the profile whole.
//! A network switch writes its key into the source but applies live, like a
//! choice.
use crate::profile_network_settings::ProfileNetworkSetting;
use crate::profile_store::ProfileStore;
use crate::user_error::UserError;
use egrio_core::{CorePolicyUpdate, TrafficPolicyMode};
use egrio_runtime::{ConfigurationPhase, RuntimeConfigurationChange, RuntimeConfigurationReport};

#[derive(Debug, Clone)]
pub(crate) enum ProfileConfigurationIntent {
    SelectGroup {
        group_id: String,
        member: String,
    },
    TrafficPolicy {
        mode: TrafficPolicyMode,
        global_outbound: Option<String>,
    },
    Network {
        setting: ProfileNetworkSetting,
        enabled: bool,
        expected_source_revision: String,
    },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileConfigurationPhase {
    NoChange,
    SavedInactive,
    SavedStopped,
    Rejected,
    PendingApply,
    Applied,
    AppliedCleanupPending,
    Degraded,
}
#[derive(Debug, Clone)]
pub struct ProfileConfigurationUpdateReport {
    pub phase: ProfileConfigurationPhase,
    pub error: Option<UserError>,
}
impl ProfileConfigurationUpdateReport {
    pub(crate) fn saved(inactive: bool) -> Self {
        Self {
            phase: if inactive {
                ProfileConfigurationPhase::SavedInactive
            } else {
                ProfileConfigurationPhase::SavedStopped
            },
            error: None,
        }
    }
    pub(crate) fn from_runtime(report: RuntimeConfigurationReport) -> Self {
        let phase = match report.phase {
            ConfigurationPhase::NoChange => ProfileConfigurationPhase::NoChange,
            ConfigurationPhase::SavedStopped => ProfileConfigurationPhase::SavedStopped,
            ConfigurationPhase::Rejected => ProfileConfigurationPhase::Rejected,
            ConfigurationPhase::PendingApply => ProfileConfigurationPhase::PendingApply,
            ConfigurationPhase::Applied => ProfileConfigurationPhase::Applied,
            ConfigurationPhase::AppliedCleanupPending => {
                ProfileConfigurationPhase::AppliedCleanupPending
            }
            ConfigurationPhase::Degraded => ProfileConfigurationPhase::Degraded,
        };
        Self {
            phase,
            error: report.error.map(UserError::message),
        }
    }
}

pub(crate) struct PreparedProfileConfiguration {
    pub change: RuntimeConfigurationChange,
    pub persist: Box<dyn FnOnce() -> Result<(), UserError> + Send>,
}

pub(crate) fn prepare(
    store: ProfileStore,
    profile_id: String,
    intent: ProfileConfigurationIntent,
) -> Result<PreparedProfileConfiguration, UserError> {
    let intent = match intent {
        ProfileConfigurationIntent::TrafficPolicy {
            mode,
            global_outbound,
        } => {
            let saved = store.profile_summary_by_id(&profile_id)?;
            // Mode-only changes preserve the selected global exit. Resolve
            // once so Core and the durable record receive identical intent.
            let global_outbound =
                normalize_policy_outbound(global_outbound, saved.global_outbound)?;
            ProfileConfigurationIntent::TrafficPolicy {
                mode,
                global_outbound,
            }
        }
        other => other,
    };
    let change = match &intent {
        ProfileConfigurationIntent::SelectGroup { group_id, member } => {
            RuntimeConfigurationChange::Policy(CorePolicyUpdate::SelectGroup {
                group: store.selection_group_name(&profile_id, group_id, member)?,
                member: member.clone(),
            })
        }
        ProfileConfigurationIntent::TrafficPolicy {
            mode,
            global_outbound,
        } => RuntimeConfigurationChange::Policy(CorePolicyUpdate::TrafficPolicy {
            mode: *mode,
            global_outbound: global_outbound.clone(),
        }),
        ProfileConfigurationIntent::Network {
            setting,
            enabled,
            expected_source_revision,
        } => {
            let (key, value) = (setting.key(), if *enabled { "true" } else { "false" });
            let candidate =
                store.prepare_profile_setting(&profile_id, expected_source_revision, key, value)?;
            let change = match setting {
                ProfileNetworkSetting::Ipv6 => RuntimeConfigurationChange::Policy(
                    CorePolicyUpdate::Ipv6Enabled(candidate.source.network.ipv6),
                ),
                ProfileNetworkSetting::AllowLan => {
                    RuntimeConfigurationChange::Listener(candidate.source.network.listen_addr()?)
                }
            };
            let expected_source_revision = expected_source_revision.clone();
            return Ok(PreparedProfileConfiguration {
                change,
                persist: Box::new(move || {
                    store
                        .save_prepared_setting(&profile_id, &expected_source_revision, candidate)
                        .map_err(Into::into)
                }),
            });
        }
    };
    Ok(PreparedProfileConfiguration {
        change,
        persist: Box::new(move || match intent {
            ProfileConfigurationIntent::SelectGroup { group_id, member } => store
                .set_group_selection(&profile_id, &group_id, &member)
                .map_err(Into::into),
            ProfileConfigurationIntent::TrafficPolicy {
                mode,
                global_outbound,
            } => store
                .set_profile_traffic_policy(&profile_id, mode, global_outbound)
                .map(|_| ())
                .map_err(Into::into),
            ProfileConfigurationIntent::Network { .. } => {
                unreachable!("network intent returns its CAS writer")
            }
        }),
    })
}

fn normalize_policy_outbound(
    requested: Option<String>,
    current: Option<String>,
) -> Result<Option<String>, UserError> {
    match requested {
        Some(value) if value.trim().is_empty() => Err(UserError::GlobalOutboundEmpty),
        Some(value) => Ok(Some(value.trim().to_string())),
        None => Ok(current),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mode_only_updates_preserve_the_same_exit_for_live_and_persisted_policy() {
        assert_eq!(
            normalize_policy_outbound(None, Some("ExitB".into())).unwrap(),
            Some("ExitB".into())
        );
        assert_eq!(
            normalize_policy_outbound(Some(" ExitA ".into()), Some("ExitB".into())).unwrap(),
            Some("ExitA".into())
        );
        assert_eq!(normalize_policy_outbound(None, None).unwrap(), None);
        assert!(normalize_policy_outbound(Some("  ".into()), None).is_err());
    }
}
