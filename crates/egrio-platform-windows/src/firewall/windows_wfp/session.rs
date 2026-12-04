//! A leak-protection session: the dynamic WFP session that holds a plan's
//! filters for as long as the tunnel they guard carries packets.

use super::*;

pub struct WindowsFirewallKillSwitchSession {
    engine: WfpEngine,
    filters: Vec<(String, u64)>,
}

impl WindowsFirewallKillSwitchSession {
    pub fn install_filter_plan(
        &mut self,
        plan: &WindowsFirewallKillSwitchFilterPlan,
    ) -> Result<(), String> {
        self.filters = self.engine.add_filter_plan(plan)?;
        Ok(())
    }

    /// Brings this session's filters to `plan` in one WFP transaction: adds
    /// the filters the plan has and the session lacks, then deletes the ones
    /// the plan dropped. An aborted transaction leaves the previous set in
    /// force, so leak protection never has a gap. Filters can only be deleted
    /// by the dynamic session that added them, which is this one.
    pub fn reconcile_filter_plan(
        &mut self,
        plan: &WindowsFirewallKillSwitchFilterPlan,
    ) -> Result<(), String> {
        if !plan.production_ready {
            return Err(format!(
                "Windows WFP filter plan is not production ready: {}",
                plan.blockers.join("; ")
            ));
        }
        let wanted = plan
            .filters
            .iter()
            .map(|filter| filter.key.as_str())
            .collect::<BTreeSet<_>>();
        let present = self
            .filters
            .iter()
            .map(|(key, _)| key.as_str())
            .collect::<BTreeSet<_>>();
        self.engine.begin_transaction()?;
        let changes = plan
            .filters
            .iter()
            .filter(|filter| !present.contains(filter.key.as_str()))
            .map(|filter| self.engine.add_filter(filter))
            .collect::<Result<Vec<_>, _>>()
            .and_then(|added| {
                self.filters
                    .iter()
                    .filter(|(key, _)| !wanted.contains(key.as_str()))
                    .try_for_each(|(key, id)| self.engine.delete_filter(*id, key))
                    .map(|()| added)
            });
        let added = match changes {
            Ok(added) => added,
            Err(error) => {
                self.engine.abort_transaction();
                return Err(error);
            }
        };
        if let Err(error) = self.engine.commit_transaction() {
            self.engine.abort_transaction();
            return Err(error);
        }
        self.filters
            .retain(|(key, _)| wanted.contains(key.as_str()));
        self.filters.extend(added);
        Ok(())
    }

    pub fn stop(self) {}
}

pub fn start_windows_firewall_kill_switch_session(
) -> Result<WindowsFirewallKillSwitchSession, String> {
    let engine =
        WfpEngine::open_dynamic("Egrio WFP dynamic session", EGRIO_WFP_SESSION_DESCRIPTION)?;
    engine.add_provider()?;
    engine.add_sublayers()?;
    Ok(WindowsFirewallKillSwitchSession {
        engine,
        filters: Vec::new(),
    })
}

/// Observes the Egrio leak-protection filters currently installed in BFE by
/// enumerating this provider's filters and recovering each one's logical key from
/// its provider-data tag. Read-only: opens a non-dynamic engine
/// session that installs nothing, so it never mutates host state. The returned
/// keys are the reconciler's observed WFP-filter resource set — deduplicated and
/// sorted so the diff is order-stable.
///
/// A stale Egrio session's filters are auto-released by BFE when its dynamic
/// session closed, so a key returned here reflects a filter that is genuinely
/// still present.
pub fn windows_firewall_observe_kill_switch_filter_keys() -> Result<Vec<String>, String> {
    let engine = WfpEngine::open_read_only("Egrio WFP filter observation session")?;
    let mut keys = Vec::new();
    for layer in [
        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    ] {
        let enum_handle = engine
            .create_layer_filter_enum_handle(layer)
            .map_err(|status| {
                format!(
                    "create Egrio WFP filter enumeration handle failed with status 0x{status:08x}"
                )
            })?;
        let layer_keys = enum_handle
            .enumerate_egrio_filter_keys()
            .map_err(|error| format!("enumerate Egrio WFP filters failed: {error}"))?;
        keys.extend(layer_keys);
    }
    keys.sort();
    keys.dedup();
    Ok(keys)
}
