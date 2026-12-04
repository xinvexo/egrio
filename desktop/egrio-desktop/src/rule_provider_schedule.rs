//! Downloads rule sets again on the timer their entries ask for: an `http`
//! entry's `interval` is the seconds its content may go unchecked. The
//! schedule runs for the app's lifetime and acts on the profile a running
//! Core routes by. A stopped Core routes nothing, and its next start takes
//! what the cache holds; what went unchecked for too long meanwhile is
//! loaded once it runs.

use std::collections::HashMap;
use std::time::Duration;

use egrio_runtime::RuntimeState;
use time::OffsetDateTime;

use crate::active_profile_propagation::{
    propagate_rule_data_if_active_profile, ProfilePropagationOutcome,
};
use crate::events::DesktopEvent;
use crate::profile_store::{ProfileStore, SavedRuleProvider};
use crate::runtime::DesktopRuntime;

/// How often the providers' ages are read, which is the shortest interval
/// in effect.
const POLL: Duration = Duration::from_secs(60);

/// How long a provider that could not be loaded waits for its next try,
/// when its own interval is not shorter.
const RETRY_SECONDS: u64 = 600;

/// Starts the schedule. Call once, after the Runtime host exists.
pub fn init(runtime: &DesktopRuntime) {
    let runtime = runtime.clone();
    crate::async_runtime::spawn(async move {
        let mut events = crate::events::subscribe();
        let mut waiting = Waiting::default();
        let mut poll = tokio::time::interval(POLL);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let running = runtime
                .existing_desktop_runtime()
                .is_some_and(|core| core.status().state == RuntimeState::Running);
            if !running {
                match events.recv().await {
                    Some(DesktopEvent::NativeStateChanged) => poll.reset(),
                    Some(_) => continue,
                    None => return,
                }
            } else {
                tokio::select! {
                    _ = poll.tick() => {}
                    event = events.recv() => match event {
                        Some(DesktopEvent::NativeStateChanged) => poll.reset(),
                        Some(_) => continue,
                        None => return,
                    },
                }
            }
            refresh_due(&runtime, &mut waiting).await;
        }
    });
}

/// Whether the provider's content went unchecked for its `interval`. One
/// never loaded is not the timer's: a start loads what the rules name.
fn is_due(provider: &SavedRuleProvider, now: i64) -> bool {
    match (provider.interval, provider.fetched_at_unix) {
        // A clock set back makes the content younger than nothing.
        (Some(interval), Some(checked)) => {
            u64::try_from(now - checked).is_ok_and(|unchecked| unchecked >= interval)
        }
        _ => false,
    }
}

/// The providers that could not be loaded, by profile and name, each with
/// the time it is tried again: a source that is down is not asked every
/// minute.
#[derive(Default)]
struct Waiting(HashMap<(String, String), i64>);

impl Waiting {
    /// Whether the provider is tried at `now`.
    fn is_over(&self, profile_id: &str, name: &str, now: i64) -> bool {
        self.0
            .get(&(profile_id.to_string(), name.to_string()))
            .is_none_or(|again| *again <= now)
    }

    /// The provider could not be loaded at `now`.
    fn begin(&mut self, profile_id: &str, provider: &SavedRuleProvider, now: i64) {
        let wait = provider
            .interval
            .map_or(RETRY_SECONDS, |interval| interval.min(RETRY_SECONDS));
        self.0.insert(
            (profile_id.to_string(), provider.name.clone()),
            now + wait as i64,
        );
    }

    /// Forgets the waits that are over, whatever became of their profiles.
    fn forget_over(&mut self, now: i64) {
        self.0.retain(|_, again| *again > now);
    }
}

/// The active profile and its providers that are due.
fn due_providers(now: i64) -> Result<Option<(String, Vec<SavedRuleProvider>)>, String> {
    let store = ProfileStore::open().map_err(|error| error.to_string())?;
    let Some(active) = store.active_profile().map_err(|error| error.to_string())? else {
        return Ok(None);
    };
    let mut providers = store
        .rule_provider_fetch_targets(&active.id)
        .map_err(|error| error.to_string())?;
    providers.retain(|provider| is_due(provider, now));
    Ok(Some((active.id, providers)))
}

async fn refresh_due(runtime: &DesktopRuntime, waiting: &mut Waiting) {
    let Some(core) = runtime
        .existing_desktop_runtime()
        .filter(|core| core.status().state == RuntimeState::Running)
    else {
        return;
    };
    let now = OffsetDateTime::now_utc().unix_timestamp();
    waiting.forget_over(now);
    // Reading a profile parses its source; the Core's traffic shares this
    // runtime's workers.
    let read = crate::async_runtime::spawn_blocking(move || due_providers(now))
        .await
        .map_err(|error| error.to_string())
        .and_then(|read| read);
    let (profile_id, mut due) = match read {
        Ok(Some(due)) => due,
        Ok(None) => return,
        Err(error) => {
            log::warn!(target: "rule-providers", "scheduled rule set check failed: {error}");
            return;
        }
    };
    due.retain(|provider| waiting.is_over(&profile_id, &provider.name, now));
    if due.is_empty() {
        return;
    }
    let names: Vec<String> = due.iter().map(|provider| provider.name.clone()).collect();
    let report = match crate::rule_provider_fetch::update_rule_providers(
        profile_id.clone(),
        &names,
        Some(core),
    )
    .await
    {
        Ok(report) => report,
        Err(error) => {
            log::warn!(
                target: "rule-providers",
                "scheduled rule set refresh could not start: {error}"
            );
            return;
        }
    };
    let loaded = |name: &str| {
        report
            .updated
            .iter()
            .chain(&report.unchanged)
            .any(|loaded| loaded == name)
    };
    for provider in due.iter().filter(|provider| !loaded(&provider.name)) {
        waiting.begin(&profile_id, provider, now);
    }
    for (name, failure) in &report.failures {
        log::warn!(target: "rule-providers", "scheduled rule set refresh failed: {name}: {failure}");
    }
    log::info!(
        target: "rule-providers",
        "scheduled rule set refresh finished: {} updated, {} unchanged, {} failed",
        report.updated.len(),
        report.unchanged.len(),
        report.failures.len()
    );
    if report.updated.is_empty() {
        return;
    }
    // The rule list shows how much each rule set holds.
    let _notify = crate::events::notify_profiles_on_return();
    if let ProfilePropagationOutcome::Failed(error) =
        propagate_rule_data_if_active_profile(runtime, &profile_id).await
    {
        log::warn!(target: "rule-providers", "the rule sets were cached but the running profile did not take them: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile_source::RuleProviderSource;

    fn provider(interval: Option<u64>, checked: Option<i64>) -> SavedRuleProvider {
        SavedRuleProvider {
            name: "ads".into(),
            source: Some(RuleProviderSource::Http("https://example.com/ads".into())),
            behavior: Some("domain".into()),
            interval,
            fetched_at_unix: checked,
            entry_count: checked.map(|_| 1),
        }
    }

    #[test]
    fn a_provider_is_due_once_its_interval_passed_since_its_content_was_checked() {
        assert!(!is_due(&provider(Some(600), Some(1_000)), 1_599));
        assert!(is_due(&provider(Some(600), Some(1_000)), 1_600));
        assert!(is_due(&provider(Some(600), Some(1_000)), 90_000));
        assert!(
            !is_due(&provider(None, Some(1_000)), 90_000),
            "its entry asks for no timer"
        );
        assert!(
            !is_due(&provider(Some(600), None), 90_000),
            "never loaded: no rule of a started profile names it"
        );
        assert!(
            !is_due(&provider(Some(600), Some(2_000)), 1_000),
            "a clock set back makes nothing due"
        );
    }

    /// A provider that could not be loaded is left alone for ten minutes, or
    /// for its interval when that is shorter, and only in its own profile.
    #[test]
    fn a_provider_that_could_not_be_loaded_waits_for_its_next_try() {
        let mut waiting = Waiting::default();
        assert!(waiting.is_over("p", "ads", 1_000));

        waiting.begin("p", &provider(Some(86_400), Some(0)), 1_000);
        assert!(!waiting.is_over("p", "ads", 1_599));
        assert!(waiting.is_over("p", "ads", 1_600));
        assert!(
            waiting.is_over("q", "ads", 1_001),
            "another profile's provider"
        );

        waiting.begin("p", &provider(Some(60), Some(0)), 2_000);
        assert!(!waiting.is_over("p", "ads", 2_059));
        assert!(waiting.is_over("p", "ads", 2_060));

        waiting.forget_over(2_059);
        assert_eq!(waiting.0.len(), 1);
        waiting.forget_over(2_060);
        assert!(waiting.0.is_empty());
    }
}
