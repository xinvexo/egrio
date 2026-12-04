//! Replacing what a running device decides with: a new profile or egress,
//! a network change, a group's chosen member, and the cutover of the
//! connections the old decision made.

use super::*;
use crate::runtime::RouteAdmission;
use std::sync::RwLockWriteGuard;

/// A full configuration compiled against one device snapshot. Dropping it
/// leaves the running configuration and its connections alone.
#[derive(Debug)]
pub struct PreparedCoreProfile {
    base: Arc<RuntimeSnapshot>,
    next: Arc<RuntimeSnapshot>,
}

impl NativeCoreDevice {
    /// Replaces configuration and cuts off old connections, preserving Fake-IP
    /// mappings. The packet-link MTU belongs to this device generation; changing
    /// it requires a new device and its matching OS adapter transaction.
    /// Rejection occurs before compiling/publishing or retiring any old state.
    #[cfg(test)]
    pub(crate) fn apply_config(
        &self,
        profile: &RuntimeProfile,
        egress_config: NativeCoreEgressConfig,
        capture_config: NativeCoreCaptureConfig,
    ) -> Result<(), String> {
        capture_config.validate()?;
        let current_mtu = self.capture_mtu();
        if capture_config.mtu != current_mtu {
            return Err(format!(
                "Core packet MTU is fixed at {current_mtu} for this device generation; requested {}; create a new Core device to change it",
                capture_config.mtu,
            ));
        }
        let next = self.compile_config(profile, egress_config, capture_config);
        self.publish_snapshot(next, self.write_admission());
        Ok(())
    }

    fn compile_config(
        &self,
        profile: &RuntimeProfile,
        egress_config: NativeCoreEgressConfig,
        capture_config: NativeCoreCaptureConfig,
    ) -> Arc<RuntimeSnapshot> {
        let capacities = self.inner.snapshot.load().capacities;
        Arc::new(RuntimeSnapshot::compile_with_capacities(
            profile,
            egress_config,
            capture_config,
            self.inner.socket_guard.clone(),
            self.inner.sessions.group_state.clone(),
            capacities,
        ))
    }

    fn write_admission(&self) -> RwLockWriteGuard<'_, RouteAdmission> {
        self.inner
            .sessions
            .route_admission
            .write()
            .expect("route admission lock")
    }

    /// Compiles a replacement for the current snapshot without publishing it.
    /// Omitting egress keeps the device's current egress configuration.
    pub fn prepare_profile(
        &self,
        profile: &RuntimeProfile,
        egress: Option<NativeCoreEgressConfig>,
    ) -> PreparedCoreProfile {
        let base = self.inner.snapshot.load_full();
        let egress = egress.unwrap_or_else(|| base.egress.config().clone());
        let next = self.compile_config(profile, egress, base.capture.clone());
        PreparedCoreProfile { base, next }
    }

    /// Publishes a prepared replacement only while its base snapshot is current.
    pub fn apply_prepared_profile(&self, prepared: PreparedCoreProfile) -> Result<(), String> {
        let admission = self.write_admission();
        if self.inner.sessions.lifetime.is_cancelled()
            || !Arc::ptr_eq(&self.inner.snapshot.load(), &prepared.base)
        {
            return Err(
                "Core configuration changed or device closed during profile compilation".into(),
            );
        }
        self.publish_snapshot(prepared.next, admission);
        Ok(())
    }

    fn publish_snapshot(
        &self,
        snapshot: Arc<RuntimeSnapshot>,
        mut admission: RwLockWriteGuard<'_, RouteAdmission>,
    ) {
        // The durable group state is keyed by the names of one profile.
        // Another version of that profile keeps it, less the entries the new
        // snapshot no longer defines, which is what bounds the table across
        // its edits. Another profile starts it over: a name the two share
        // says nothing about the node or the group behind it.
        let another_profile = self.inner.snapshot.load().profile_id != snapshot.profile_id;
        if another_profile {
            self.inner.sessions.group_state.reset_for_another_profile();
        } else {
            self.inner.sessions.group_state.prune_unknown(
                |outbound| snapshot.has_outbound(outbound),
                |group| snapshot.has_group(group),
            );
        }
        let previous = self.inner.snapshot.swap(snapshot.clone());
        previous.dns.retire();
        drop(previous.egress.retire_policy());
        let retired = admission.advance();
        self.cutover_sessions_locked();
        drop(admission);
        drop(retired);
        snapshot.rule_engine.log_warnings();
        // The probe schedule follows the new snapshot. Another version of the
        // profile has its new nodes probed promptly while the surviving ones
        // keep their cadence; another profile has every node probed now, the
        // probes in flight being those of the profile before it.
        if another_profile {
            self.inner.probe_reset.store(true, Ordering::Relaxed);
        }
        self.kick_probe_loop();
    }

    /// Publishes a new profile while keeping the current egress and capture
    /// configuration.
    pub fn apply_profile(&self, profile: &RuntimeProfile) {
        let prepared = self.prepare_profile(profile, None);
        self.publish_snapshot(prepared.next, self.write_admission());
    }

    /// Replaces the complete profile and egress configuration while retaining
    /// capture configuration. Local policy commands use prepare/apply_policy_update
    /// instead; this path deliberately recompiles the supplied profile.
    pub fn apply_profile_and_egress(
        &self,
        profile: &RuntimeProfile,
        egress_config: NativeCoreEgressConfig,
    ) {
        let prepared = self.prepare_profile(profile, Some(egress_config));
        self.publish_snapshot(prepared.next, self.write_admission());
    }

    /// Recompiles and publishes `profile` and `egress_config` in place without
    /// cutting off live sessions whose routes and concrete connectors remain
    /// unchanged (zero-downtime server reload). Sessions whose matched outbound
    /// or connector configuration changed under the new snapshot are closed;
    /// surviving sessions move into the new route epoch and continue draining.
    pub fn reload_profile_and_egress(
        &self,
        profile: &RuntimeProfile,
        egress_config: NativeCoreEgressConfig,
    ) {
        let current = self.inner.snapshot.load_full();
        let next = Arc::new(RuntimeSnapshot::compile_reload_from(
            &current,
            profile,
            egress_config,
            self.inner.socket_guard.clone(),
            self.inner.sessions.group_state.clone(),
        ));
        if !Arc::ptr_eq(&current.rule_engine, &next.rule_engine) {
            next.rule_engine.log_warnings();
        }
        let mut admission = self
            .inner
            .sessions
            .route_admission
            .write()
            .expect("route admission lock");
        let previous = self.inner.snapshot.load_full();
        let next = if Arc::ptr_eq(&previous, &current) {
            next
        } else {
            let rebuilt = Arc::new(RuntimeSnapshot::compile_reload_from(
                &previous,
                profile,
                next.egress.config().clone(),
                self.inner.socket_guard.clone(),
                self.inner.sessions.group_state.clone(),
            ));
            if !Arc::ptr_eq(&previous.rule_engine, &rebuilt.rule_engine) {
                rebuilt.rule_engine.log_warnings();
            }
            rebuilt
        };
        let another_profile = previous.profile_id != next.profile_id;
        if another_profile {
            self.inner.sessions.group_state.reset_for_another_profile();
        } else {
            self.inner.sessions.group_state.prune_unknown(
                |outbound| next.has_outbound(outbound),
                |group| next.has_group(group),
            );
        }
        let dns_rebuilt = !Arc::ptr_eq(&previous.dns, &next.dns);
        let cutover_udp = dns_rebuilt || previous.egress.policy_id() != next.egress.policy_id();
        let retired = admission.advance();
        if !dns_rebuilt && !next.shares_hops_with(&previous) {
            // The service both snapshots share dials through the published
            // one's outbounds, and lets go of connections made through the
            // previous ones.
            next.sync_dns_outbounds(true);
        }
        self.inner.snapshot.store(Arc::clone(&next));
        if dns_rebuilt {
            previous.dns.retire();
        }
        if previous.egress.policy_id() != next.egress.policy_id() {
            drop(previous.egress.retire_policy());
        }
        self.reroute_sessions_locked(&admission, &previous, cutover_udp);
        drop(admission);
        drop(retired);
        if another_profile {
            self.inner.probe_reset.store(true, Ordering::Relaxed);
        }
        self.kick_probe_loop();
    }

    /// The host's network changed, as the egress guard reported it, or the
    /// host slept: the connections whose egress the change took away end so
    /// their clients reconnect, carriers kept for later dials retire, and
    /// cached DNS answers go, the physical resolvers' with the DNS service's,
    /// as the new network's resolvers may answer differently. Latency
    /// measured on the old network is noise on the new one and ejections
    /// earned there are stale evidence, so both are dropped, with the
    /// handshake times that set when a proxy dial starts its second attempt,
    /// and the probe loop re-probes everything. The user's selector choices
    /// are kept.
    pub(crate) fn apply_network_change(&self, change: &NetworkChange) {
        let runtime = self.pinned_runtime();
        // First, so that whatever the connectors dial next starts from what
        // the new network shows.
        runtime.egress().network_changed();
        for connector in runtime.outbound_table().values() {
            connector.network_changed(change, runtime.egress());
        }
        runtime.dns_service().network_changed();
        self.inner.sessions.registry.kill_stranded(change);
        self.inner.sessions.udp_sessions.close_stranded(change);
        self.inner.sessions.group_state.reset_for_network_change();
        self.inner.probe_reset.store(true, Ordering::Relaxed);
        self.kick_probe_loop();
    }

    /// Waits for the captured old generations to drop all their resources.
    /// New-generation connections are outside this completion ticket.
    pub async fn cutover_sessions_and_wait(
        &self,
        timeout: Duration,
    ) -> Result<ConnectionCutoverReport, String> {
        let (report, retired) = {
            let mut admission = self
                .inner
                .sessions
                .route_admission
                .write()
                .expect("route admission lock");
            admission.advance();
            let report = self.cutover_sessions_locked();
            (report, admission.retired.clone())
        };
        tokio::time::timeout(timeout, async {
            for ticket in retired {
                if !ticket.wait(timeout).await {
                    return Err("timed out waiting for old Core connections to close".to_string());
                }
            }
            Ok(())
        })
        .await
        .map_err(|_| "timed out waiting for old Core connections to close".to_string())??;
        Ok(report)
    }

    /// A policy change: the live sessions the new policy would route
    /// somewhere else end, and the rest keep running in the epoch it opened.
    /// Ending one resets its client at once, as the kill switch does, and the
    /// captured TCP engines stay up: a captured flow is a relay session like
    /// any other, judged with the rest.
    pub(super) fn reroute_sessions_locked(
        &self,
        admission: &crate::runtime::RouteAdmission,
        previous: &RuntimeSnapshot,
        cutover_udp: bool,
    ) -> ConnectionCutoverReport {
        let runtime = NativeCoreRuntime::pinned_at(
            self.inner.snapshot.load_full(),
            self.inner.sessions.clone(),
            admission,
        );
        let keeps_route = |question: &crate::session_registry::RouteQuestion, outbound: &str| {
            keeps_its_route(previous, &runtime, question, outbound)
        };
        let keeps_identity = |decision: &crate::rule_engine::RouteDecision,
                              target: &crate::target::ConnectTarget,
                              outbound: &str| {
            udp_identity_keeps_route(previous, &runtime, decision, target, outbound)
        };
        ConnectionCutoverReport {
            tcp_relay_sessions: self
                .inner
                .sessions
                .registry
                .reroute(&keeps_route, &admission.tasks),
            // A UDP session resolves its targets through the DNS generation
            // that admitted it, so it can only outlive a change that leaves
            // that generation alone.
            udp_sessions: if cutover_udp {
                self.inner.sessions.udp_sessions.cutover()
            } else {
                self.inner
                    .sessions
                    .udp_sessions
                    .reroute(&keeps_identity, &admission.tasks)
            },
        }
    }

    pub(super) fn cutover_sessions_locked(&self) -> ConnectionCutoverReport {
        let tcp_relay_sessions = self.inner.sessions.registry.kill_all();
        self.reset_packet_tcp();
        let udp_sessions = self.inner.sessions.udp_sessions.cutover();
        ConnectionCutoverReport {
            tcp_relay_sessions,
            udp_sessions,
        }
    }

    /// Closes one live TCP or UDP session by its connection-table snapshot id
    /// (`tcp-<id>` or `udp-<id>`). Returns `true` when a live session matched
    /// and was signalled or closed.
    pub fn close_connection(&self, id: &str) -> bool {
        if let Some(raw) = id.strip_prefix("tcp-") {
            return raw
                .parse::<u64>()
                .ok()
                .is_some_and(|session_id| self.inner.sessions.registry.kill_by_id(session_id));
        }
        if let Some(raw) = id.strip_prefix("udp-") {
            return raw.parse::<u64>().ok().is_some_and(|session_id| {
                self.inner.sessions.udp_sessions.close_by_id(session_id)
            });
        }
        false
    }

    /// Closes every live TCP and UDP session currently held by this device
    /// without replacing the device or its DNS/capture state.
    pub fn close_all_connections(&self) -> ConnectionCutoverReport {
        self.cutover_sessions_locked()
    }
}
