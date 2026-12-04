//! Read-only projections over the device's live session state: the
//! connection table, per-user traffic, finished-session history, the traffic
//! telemetry panel, and the bounded-state audit. These borrow only
//! `inner.sessions` and `packet_tcp_active` — no lifecycle, snapshot-publish,
//! or TCP engine state — so they live apart from the device lifecycle in
//! `mod.rs`. The `*_connection_snapshot` builders stay in `mod.rs` and reach
//! here through `use super::*`.

use super::*;

impl NativeCoreDevice {
    /// The UI connection table: live TCP relay sessions from the registry
    /// (captured TUN flows included — the packet path relays through the
    /// ordinary session pipeline) and live UDP sessions from their table,
    /// in one projection. Sweeps idle UDP sessions at most once per second so
    /// quiet expired mappings leave the table even without new packet traffic.
    #[cfg(test)]
    pub(crate) fn connections_snapshot(&self) -> Vec<TrafficConnectionSnapshot> {
        let mut clients = ClientClassifier::for_device(self);
        self.connections_snapshot_with(&mut clients)
    }

    fn connections_snapshot_with(
        &self,
        clients: &mut ClientClassifier,
    ) -> Vec<TrafficConnectionSnapshot> {
        if self.inner.sessions.udp_sessions.has_entries() {
            self.inner
                .sessions
                .udp_sessions
                .sweep_idle_if_due(now_unix());
        }
        let mut connections: Vec<TrafficConnectionSnapshot> = self
            .inner
            .sessions
            .registry
            .snapshot()
            .into_iter()
            .map(|session| tcp_connection_snapshot(session, clients))
            .collect();
        if self.inner.sessions.udp_sessions.has_entries() {
            connections.extend(
                self.inner
                    .sessions
                    .udp_sessions
                    .sessions_snapshot()
                    .into_iter()
                    .map(|session| udp_connection_snapshot(session, clients)),
            );
        }
        connections
    }

    /// Per-user traffic accounting: monotonic cumulative bytes and connection
    /// totals alongside live active TCP/UDP gauges, read directly from the
    /// lock-free [`UserTrafficLedger`](crate::telemetry::UserTrafficLedger)
    /// without snapshotting or locking the connection tables. Empty in the
    /// local-capture role, where sessions carry no authenticated user.
    pub fn per_user_traffic(&self) -> Vec<crate::PerUserTraffic> {
        if self.inner.sessions.udp_sessions.has_entries() {
            self.inner
                .sessions
                .udp_sessions
                .sweep_idle_if_due(now_unix());
        }
        self.inner.sessions.user_traffic.snapshot()
    }

    /// Terminal records from the TCP and UDP bounded history rings, oldest
    /// first, in connection-table shape. Kept out of
    /// [`Self::connections_snapshot`] so "the live table" stays a leak
    /// detector; the UI-facing telemetry projection concatenates both.
    #[cfg(test)]
    pub(crate) fn finished_connections_snapshot(&self) -> Vec<TrafficConnectionSnapshot> {
        let mut clients = ClientClassifier::for_device(self);
        let mut connections: Vec<TrafficConnectionSnapshot> = self
            .inner
            .sessions
            .registry
            .finished_snapshot()
            .into_iter()
            .map(|finished| finished_connection_snapshot(finished, &mut clients))
            .collect();
        connections.extend(
            self.inner
                .sessions
                .udp_sessions
                .finished_snapshot()
                .into_iter()
                .map(|finished| finished_udp_connection_snapshot(finished, &mut clients)),
        );
        connections
    }

    /// Bytes this Core has relayed since it started.
    pub fn traffic_volume(&self) -> crate::TrafficVolume {
        self.inner.sessions.traffic_volume.volume()
    }

    /// Cumulative volume, uptime, and non-zero 1-second buckets from the last
    /// [`crate::TRAFFIC_HISTORY_SLOTS`] seconds, maintained lazily on packet
    /// movement with zero background timers.
    pub fn traffic_rate_history(&self) -> crate::TrafficRateHistory {
        self.inner.sessions.traffic_volume.rate_history()
    }

    /// Lock-free stamp across TCP/UDP session tables and relayed bytes (sweeping
    /// expired UDP mappings first when any exist). Equal stamps prove nothing
    /// in [`Self::traffic_telemetry_since`] changed.
    pub fn telemetry_stamp(&self) -> crate::TelemetryStamp {
        if self.inner.sessions.udp_sessions.has_entries() {
            self.inner
                .sessions
                .udp_sessions
                .sweep_idle_if_due(now_unix());
        }
        let volume = self.traffic_volume();
        crate::TelemetryStamp::new(
            self.inner.sessions.registry.revision(),
            self.inner.sessions.udp_sessions.revision(),
            volume.upload_bytes,
            volume.download_bytes,
        )
    }

    /// What a host reads of this Core's traffic in one projection: the
    /// session registry's counters, the live connection table and the
    /// finished-session rings.
    pub fn traffic_telemetry_snapshot(&self) -> TrafficTelemetrySnapshot {
        self.traffic_telemetry_since(crate::FinishedSessionCursor::default())
            .0
    }

    /// [`Self::traffic_telemetry_snapshot`] with only the terminal records
    /// newer than `after`, and the cursor to ask after next time.
    /// A poller that keeps it rebuilds only what changed instead of the
    /// whole rings every time.
    pub fn traffic_telemetry_since(
        &self,
        after: crate::FinishedSessionCursor,
    ) -> (TrafficTelemetrySnapshot, crate::FinishedSessionCursor) {
        let accepted_connections = self.inner.sessions.registry.accepted_total();
        let (completed_connections, failed_connections) =
            self.inner.sessions.registry.terminal_counts();
        let mut clients = ClientClassifier::for_device(self);
        let mut connections = self.connections_snapshot_with(&mut clients);
        let active_connections = connections.len() as u64;
        let (tcp_finished, tcp_newest) = self.inner.sessions.registry.finished_since(after.tcp);
        let (udp_finished, udp_newest) = self.inner.sessions.udp_sessions.finished_since(after.udp);
        connections.extend(
            tcp_finished
                .into_iter()
                .map(|finished| finished_connection_snapshot(finished, &mut clients)),
        );
        connections.extend(
            udp_finished
                .into_iter()
                .map(|finished| finished_udp_connection_snapshot(finished, &mut clients)),
        );
        let volume = self.traffic_volume();
        let snapshot = TrafficTelemetrySnapshot {
            sampled_at_unix: now_unix(),
            active_connections,
            accepted_connections,
            completed_connections,
            failed_connections,
            upload_bytes: volume.upload_bytes,
            download_bytes: volume.download_bytes,
            connections,
        };
        (
            snapshot,
            crate::FinishedSessionCursor {
                tcp: tcp_newest,
                udp: udp_newest,
            },
        )
    }

    /// Bounded-state audit across every session/cache table. Soak and churn
    /// gates assert the counts drain; hosts can expose it for diagnostics.
    pub fn state_audit(&self) -> CoreStateAudit {
        CoreStateAudit {
            tcp_relay_sessions: self.inner.sessions.registry.counters(),
            udp_sessions: self.inner.sessions.udp_sessions.len(),
            udp_session_sockets: self.inner.sessions.udp_sessions.session_socket_count(),
            udp_send_drops: self.inner.sessions.udp_sessions.send_drops(),
            udp_dns_answer_failures: self.inner.sessions.udp_sessions.dns_answer_failures(),
            udp_transport: self.inner.sessions.udp_sessions.transport_diagnostics(),
            packet_tcp_sessions: self.inner.packet_tcp_active.load(Ordering::Relaxed),
            fake_dns_entries: self.inner.sessions.fake_dns.len(),
            sniff: self.inner.sessions.sniff_stats.counters(),
        }
    }
}
