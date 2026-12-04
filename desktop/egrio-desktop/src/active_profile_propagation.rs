//! Brings durable changes of the active profile to the desktop Runtime: a
//! running Core takes a whole-profile change in place where the profile asks
//! for the Runtime it runs in, and its rules -- written anew, or read
//! against new rule-set contents or GEODATA -- alone where nothing else
//! changed.
//!
//! The desktop Runtime owns the in-process Core on macOS, Windows, and Linux;
//! the privileged service owns only OS capability adapters and never receives
//! product profiles or Core configuration.

use crate::profile_store::ProfileStore;
use crate::user_error::UserError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfilePropagationOutcome {
    Applied,
    NotRunning,
    Failed(UserError),
}

fn propagation_outcome(result: Result<bool, UserError>) -> ProfilePropagationOutcome {
    match result {
        Ok(true) => ProfilePropagationOutcome::Applied,
        Ok(false) => ProfilePropagationOutcome::NotRunning,
        Err(error) => ProfilePropagationOutcome::Failed(error),
    }
}

/// The profile's rule-set contents or the GEODATA its rules read changed: see
/// [`DesktopRuntime::apply_rule_data`](crate::runtime::DesktopRuntime::apply_rule_data).
pub async fn propagate_rule_data_if_active_profile(
    runtime: &crate::runtime::DesktopRuntime,
    changed_profile_id: &str,
) -> ProfilePropagationOutcome {
    let _transition = runtime.begin_user_transition().await;
    match is_selected_profile(changed_profile_id).await {
        Ok(true) => propagation_outcome(runtime.apply_rule_data().await),
        Ok(false) => ProfilePropagationOutcome::NotRunning,
        Err(outcome) => outcome,
    }
}

/// The profile's rules were written over the revision `from` of its source:
/// see
/// [`DesktopRuntime::apply_rules_written`](crate::runtime::DesktopRuntime::apply_rules_written).
/// The caller holds the user transition across both the store write and
/// this.
pub(crate) async fn propagate_rules_if_active_profile_locked(
    runtime: &crate::runtime::DesktopRuntime,
    changed_profile_id: &str,
    from: &str,
) -> ProfilePropagationOutcome {
    match is_selected_profile(changed_profile_id).await {
        Ok(true) => propagation_outcome(runtime.apply_rules_written(from).await),
        Ok(false) => ProfilePropagationOutcome::NotRunning,
        Err(outcome) => outcome,
    }
}

pub(crate) async fn is_selected_profile(id: &str) -> Result<bool, ProfilePropagationOutcome> {
    let selected =
        crate::async_runtime::spawn_blocking(|| ProfileStore::open()?.active_profile_id())
            .await
            .map_err(|error| {
                ProfilePropagationOutcome::Failed(UserError::message(error.to_string()))
            })?
            .map_err(|error| ProfilePropagationOutcome::Failed(error.into()))?;
    Ok(selected.as_deref() == Some(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn propagation_outcome_preserves_applied_not_running_and_failure() {
        assert_eq!(
            propagation_outcome(Ok(true)),
            ProfilePropagationOutcome::Applied
        );
        assert_eq!(
            propagation_outcome(Ok(false)),
            ProfilePropagationOutcome::NotRunning
        );
        assert_eq!(
            propagation_outcome(Err(UserError::CoreStopping)),
            ProfilePropagationOutcome::Failed(UserError::CoreStopping)
        );
    }
}
