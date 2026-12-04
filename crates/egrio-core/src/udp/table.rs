//! The UDP session table: its entries, the limits on them, and what closes,
//! sweeps and counts them.

use std::collections::HashSet;

use super::*;

const CLOSED_FLOW_HISTORY: usize = 256;

#[derive(Clone)]
pub(super) enum ClosedFlowFence {
    #[cfg(any(feature = "server", test))]
    Exact(String),
    Prefix(String),
    Key(UdpSessionKey),
}

impl ClosedFlowFence {
    fn blocks(&self, key: &UdpSessionKey, flow_id: Option<&str>) -> bool {
        match self {
            #[cfg(any(feature = "server", test))]
            Self::Exact(closed) => flow_id == Some(closed.as_str()),
            Self::Prefix(prefix) => flow_id.is_some_and(|id| id.starts_with(prefix.as_str())),
            Self::Key(closed_key) => key == closed_key,
        }
    }
}

/// Extracts the two-segment namespace root (`"{kind}/{id}"`) of structured flow
/// ids such as `"udp-face/42/..."` or `"ss-udp/alice/..."`.
fn flow_root(flow_id: &str) -> Option<&str> {
    let mut parts = flow_id.splitn(3, '/');
    let first = parts.next()?;
    let second = parts.next()?;
    if first.is_empty() || second.is_empty() {
        return None;
    }
    Some(&flow_id[..first.len() + 1 + second.len()])
}

/// Extracts `flow_root` for a prefix only when the prefix terminates the second
/// segment with `'/'` (e.g. `"udp-face/42/"`), avoiding false negatives such as
/// `"udp-face/1"` matching `"udp-face/10/..."`.
fn prefix_flow_root(prefix: &str) -> Option<&str> {
    let mut parts = prefix.splitn(3, '/');
    let first = parts.next()?;
    let second = parts.next()?;
    let _third = parts.next()?;
    if first.is_empty() || second.is_empty() {
        return None;
    }
    Some(&prefix[..first.len() + 1 + second.len()])
}

pub(super) struct UdpSessionState {
    pub(super) accepting: bool,
    pub(super) admission_epoch: u64,
    pub(super) flow_close_seq: u64,
    closed_flows_floor: u64,
    closed_flows: VecDeque<(u64, ClosedFlowFence)>,
    pub(super) entries: HashMap<UdpSessionKey, UdpSessionEntry>,
    /// When a sweep for an admission without room last found nothing to
    /// reclaim, with the table size and the free association slots it saw.
    pub(super) swept_full: Option<(Instant, usize, usize)>,
    /// Entries each authenticated user holds, for
    /// [`UDP_SESSION_PER_USER_ENTRIES`], maintained incrementally on entry
    /// insertion and removal.
    per_user: HashMap<Arc<str>, usize>,
    by_flow_id: HashMap<String, HashSet<UdpSessionKey>>,
    by_flow_root: HashMap<String, HashSet<UdpSessionKey>>,
    by_session_id: HashMap<u64, UdpSessionKey>,
    per_user_cap: usize,
    revision: Arc<AtomicU64>,
}

impl UdpSessionState {
    /// The entry for `key`, made by `new` if the key is new, with the user and
    /// flow indices updated incrementally.
    pub(super) fn entry_for(
        &mut self,
        key: &UdpSessionKey,
        live_entries: &AtomicUsize,
        user_traffic: &crate::telemetry::UserTrafficLedger,
        new: impl FnOnce(Option<crate::telemetry::UdpUserLease>) -> UdpSessionEntry,
    ) -> &mut UdpSessionEntry {
        let len_before = self.entries.len();
        if self.entries.contains_key(key) {
            return self.entries.get_mut(key).expect("checked contains_key");
        }
        let lease = key
            .user
            .as_ref()
            .map(|user| crate::telemetry::UdpUserLease::open(user_traffic.for_user(user)));
        let created = new(lease);
        if let Some(user) = key.user.clone() {
            *self.per_user.entry(user).or_insert(0) += 1;
        }
        self.index_entry(key, created.stats.flow_id.as_deref(), created.stats.id);
        live_entries.store(len_before + 1, Ordering::Release);
        self.revision.fetch_add(1, Ordering::Release);
        self.entries.entry(key.clone()).or_insert(created)
    }

    pub(super) fn index_entry(&mut self, key: &UdpSessionKey, flow_id: Option<&str>, id: u64) {
        if id != 0 {
            self.by_session_id.insert(id, key.clone());
        }
        if let Some(flow_id) = flow_id {
            self.by_flow_id
                .entry(flow_id.to_owned())
                .or_default()
                .insert(key.clone());
            if let Some(root) = flow_root(flow_id) {
                self.by_flow_root
                    .entry(root.to_owned())
                    .or_default()
                    .insert(key.clone());
            }
        }
    }

    pub(super) fn on_entry_removed(&mut self, key: &UdpSessionKey, flow_id: Option<&str>, id: u64) {
        if let Some(user) = &key.user {
            if let Some(held) = self.per_user.get_mut(user) {
                *held = held.saturating_sub(1);
                if *held == 0 {
                    self.per_user.remove(user);
                }
            }
        }
        if id != 0 {
            self.by_session_id.remove(&id);
        }
        if let Some(flow_id) = flow_id {
            if let Some(set) = self.by_flow_id.get_mut(flow_id) {
                set.remove(key);
                if set.is_empty() {
                    self.by_flow_id.remove(flow_id);
                }
            }
            if let Some(root) = flow_root(flow_id) {
                if let Some(set) = self.by_flow_root.get_mut(root) {
                    set.remove(key);
                    if set.is_empty() {
                        self.by_flow_root.remove(root);
                    }
                }
            }
        }
    }

    pub(super) fn record_flow_fence(&mut self, fence: ClosedFlowFence) {
        self.flow_close_seq = self.flow_close_seq.wrapping_add(1);
        let seq = self.flow_close_seq;
        if self.closed_flows.len() >= CLOSED_FLOW_HISTORY {
            if let Some((evicted_seq, _)) = self.closed_flows.pop_front() {
                self.closed_flows_floor = self.closed_flows_floor.max(evicted_seq);
            }
        }
        self.closed_flows.push_back((seq, fence));
    }

    pub(super) fn bump_global_epoch(&mut self) {
        self.admission_epoch = self.admission_epoch.wrapping_add(1);
        self.closed_flows.clear();
        self.closed_flows_floor = self.flow_close_seq;
    }

    pub(super) fn flow_fenced_since(
        &self,
        observed_seq: u64,
        key: &UdpSessionKey,
        flow_id: Option<&str>,
    ) -> bool {
        if self.flow_close_seq == observed_seq {
            return false;
        }
        if observed_seq < self.closed_flows_floor {
            return true;
        }
        self.closed_flows
            .iter()
            .rev()
            .take_while(|(seq, _)| *seq > observed_seq)
            .any(|(_, fence)| fence.blocks(key, flow_id))
    }

    fn clear_all_indices(&mut self) {
        self.per_user.clear();
        self.by_flow_id.clear();
        self.by_flow_root.clear();
        self.by_session_id.clear();
    }

    /// Entries `user` holds.
    #[cfg(test)]
    pub(super) fn held_by(&self, user: &Arc<str>) -> usize {
        self.per_user.get(user).copied().unwrap_or(0)
    }

    /// Whether `user` holds every entry it may.
    pub(super) fn at_cap(&self, user: &Arc<str>) -> bool {
        at_cap(&self.per_user, user, self.per_user_cap)
    }

    /// The sweep an admission without room asks for: the sessions that may
    /// give way do ([`reclaim_sessions`]), `full` being whether the table
    /// or the association quota still has no room for it.
    pub(super) fn reclaim(
        &mut self,
        keep: &UdpSessionKey,
        now: i64,
        live_entries: &AtomicUsize,
        full: impl Fn(&HashMap<UdpSessionKey, UdpSessionEntry>) -> bool,
    ) -> Vec<UdpSessionEntry> {
        // Finished sockets hold their association slots until pruned.
        for entry in self.entries.values_mut() {
            entry.prune_drained();
        }
        let reclaimed = reclaim_sessions(
            &mut self.entries,
            keep,
            now,
            full,
            &self.per_user,
            self.per_user_cap,
        );
        for entry in &reclaimed {
            self.on_entry_removed(
                &entry.stats.key,
                entry.stats.flow_id.as_deref(),
                entry.stats.id,
            );
        }
        self.finish_removals(live_entries);
        reclaimed
    }

    /// Updates the lock-free entry count and releases burst bucket capacity
    /// when occupancy has fallen, without scanning the remaining entries.
    pub(super) fn finish_removals(&mut self, live_entries: &AtomicUsize) {
        let shrink_cap = (self.entries.len() * 2).max(64);
        if self.entries.capacity() > shrink_cap {
            self.entries.shrink_to(shrink_cap);
        }
        if self.per_user.capacity() > (self.per_user.len() * 2).max(16) {
            self.per_user.shrink_to((self.per_user.len() * 2).max(16));
        }
        if self.by_flow_id.capacity() > (self.by_flow_id.len() * 2).max(64) {
            self.by_flow_id
                .shrink_to((self.by_flow_id.len() * 2).max(64));
        }
        if self.by_flow_root.capacity() > (self.by_flow_root.len() * 2).max(64) {
            self.by_flow_root
                .shrink_to((self.by_flow_root.len() * 2).max(64));
        }
        if self.by_session_id.capacity() > (self.by_session_id.len() * 2).max(64) {
            self.by_session_id
                .shrink_to((self.by_session_id.len() * 2).max(64));
        }
        let prev = live_entries.swap(self.entries.len(), Ordering::AcqRel);
        if prev != self.entries.len() {
            self.revision.fetch_add(1, Ordering::Release);
        }
    }

    /// Removes an entry whose last preparing identity failed before opening a
    /// transport, keeping `per_user` and `live_entries` in step and returning
    /// its final stats when removed.
    pub(super) fn take_if_empty(
        &mut self,
        key: &UdpSessionKey,
        live_entries: &AtomicUsize,
    ) -> Option<NativeUdpSession> {
        if self.entries.get(key).is_some_and(UdpSessionEntry::is_empty) {
            let entry = self.entries.remove(key)?;
            self.on_entry_removed(
                &entry.stats.key,
                entry.stats.flow_id.as_deref(),
                entry.stats.id,
            );
            self.finish_removals(live_entries);
            return Some(entry.final_stats());
        }
        None
    }
}

/// Whether `user`, holding what `per_user` counts, holds every entry it may.
fn at_cap(per_user: &HashMap<Arc<str>, usize>, user: &Arc<str>, cap: usize) -> bool {
    per_user.get(user).is_some_and(|held| *held >= cap)
}

impl Default for UdpSessionState {
    fn default() -> Self {
        Self {
            accepting: true,
            admission_epoch: 0,
            flow_close_seq: 0,
            closed_flows_floor: 0,
            closed_flows: VecDeque::new(),
            entries: HashMap::new(),
            swept_full: None,
            per_user: HashMap::new(),
            by_flow_id: HashMap::new(),
            by_flow_root: HashMap::new(),
            by_session_id: HashMap::new(),
            per_user_cap: UDP_SESSION_PER_USER_ENTRIES,
            revision: Arc::default(),
        }
    }
}

#[derive(Clone)]
pub(crate) struct UdpSessionTable {
    pub(super) max_entries: usize,
    pub(super) capture_reserve: usize,
    pub(super) queue_budget: Arc<UdpQueueBudget>,
    pub(super) association_slots: Arc<tokio::sync::Semaphore>,
    /// Admission for the datagrams waiting on a name, see
    /// [`UDP_RESOLVING_DATAGRAMS`].
    pub(super) resolving: Arc<tokio::sync::Semaphore>,
    pub(super) pending_quic:
        Arc<Mutex<HashMap<(UdpSessionKey, SocketAddr), send::PendingQuicInitial>>>,
    pub(super) pending_quic_count: Arc<AtomicUsize>,
    next_id: Arc<AtomicU64>,
    pub(super) state: Arc<Mutex<UdpSessionState>>,
    finished: Arc<Mutex<VecDeque<FinishedUdpSession>>>,
    /// Sequence number of the newest terminal UDP record; modified only under
    /// `finished`.
    finished_seq: Arc<AtomicU64>,
    pub(super) live_entries: Arc<AtomicUsize>,
    pub(super) revision: Arc<AtomicU64>,
    /// Each capture queue's ready hub: a pump drains only the flows its own
    /// packets opened, so a reply wakes that pump alone. Inbound datagram
    /// faces and UDP listeners own dedicated `ReadyHub`s.
    pub(super) pump_ready: Arc<Mutex<Vec<ReadyHub>>>,
    /// How many queues the capture now running has, and whether hubs above
    /// that exist -- a capture that reopened with fewer queues than the one
    /// before it. Both are set once when a capture starts, so the drain of
    /// the ordinary case reads one atomic instead of taking the hub lock to
    /// find nothing.
    pub(super) pump_queues: Arc<AtomicUsize>,
    pub(super) dropped_hubs: Arc<AtomicBool>,
    /// When idle sessions were last swept, in Unix seconds: sends and drains
    /// sweep at most once a second instead of walking every session each time.
    last_sweep_unix: Arc<AtomicI64>,
    /// Datagrams dropped because a session send mailbox was full.
    pub(super) send_drops: Arc<AtomicU64>,
    /// DNS requests rejected by bounded admission or failed resolution.
    dns_answer_failures: Arc<AtomicU64>,
    pub(super) transport_diagnostics: Arc<actor::Diagnostics>,
    /// The device's traffic volume, counted with the per-session stats.
    pub(super) volume: Arc<crate::telemetry::TrafficVolumeCounter>,
    /// Durable per-user traffic ledger shared across TCP relays and UDP flows.
    pub(super) user_traffic: Arc<crate::telemetry::UserTrafficLedger>,
}

impl Default for UdpSessionTable {
    fn default() -> Self {
        Self::counting_into(Arc::default(), Arc::default())
    }
}

impl UdpSessionTable {
    /// A session table whose datagrams also count into `volume` and `user_traffic`.
    pub(crate) fn counting_into(
        volume: Arc<crate::telemetry::TrafficVolumeCounter>,
        user_traffic: Arc<crate::telemetry::UserTrafficLedger>,
    ) -> Self {
        Self::with_capacities_counting_into(
            crate::CoreCapacityConfig::default(),
            volume,
            user_traffic,
        )
    }

    pub(crate) fn with_capacities_counting_into(
        capacities: crate::CoreCapacityConfig,
        volume: Arc<crate::telemetry::TrafficVolumeCounter>,
        user_traffic: Arc<crate::telemetry::UserTrafficLedger>,
    ) -> Self {
        let capacities = capacities.sanitized();
        let revision = Arc::new(AtomicU64::new(0));
        Self {
            max_entries: capacities.max_udp_sessions,
            capture_reserve: capacities.udp_capture_reserve,
            queue_budget: Arc::new(UdpQueueBudget::new(capacities.max_udp_queued_bytes)),
            association_slots: Arc::new(tokio::sync::Semaphore::new(
                capacities.max_udp_associations,
            )),
            resolving: Arc::new(tokio::sync::Semaphore::new(UDP_RESOLVING_DATAGRAMS)),
            pending_quic: Arc::default(),
            pending_quic_count: Arc::default(),
            next_id: Arc::new(AtomicU64::new(1)),
            state: Arc::new(Mutex::new(UdpSessionState {
                per_user_cap: capacities.max_udp_sessions_per_user,
                revision: Arc::clone(&revision),
                ..UdpSessionState::default()
            })),
            finished: Arc::default(),
            finished_seq: Arc::default(),
            live_entries: Arc::default(),
            revision,
            pump_ready: Arc::default(),
            pump_queues: Arc::default(),
            dropped_hubs: Arc::default(),
            last_sweep_unix: Arc::new(AtomicI64::new(i64::MIN)),
            send_drops: Arc::new(AtomicU64::new(0)),
            dns_answer_failures: Arc::new(AtomicU64::new(0)),
            transport_diagnostics: Arc::default(),
            volume,
            user_traffic,
        }
    }
}

impl std::fmt::Debug for UdpSessionTable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("UdpSessionTable")
            .field("sessions", &self.len())
            .field("session_sockets", &self.session_socket_count())
            .finish()
    }
}

impl UdpSessionTable {
    #[inline]
    pub(crate) fn has_entries(&self) -> bool {
        self.live_entries.load(Ordering::Acquire) > 0
    }

    #[inline]
    pub(crate) fn revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    #[inline]
    pub(super) fn next_session_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    #[inline]
    pub(super) fn note_mutation(&self) {
        self.revision.fetch_add(1, Ordering::Release);
    }

    fn push_finished_into(
        &self,
        finished: &mut VecDeque<FinishedUdpSession>,
        ended: impl IntoIterator<Item = (NativeUdpSession, crate::ConnectionTermination)>,
        closed_at_unix: i64,
    ) {
        for (session, termination) in ended {
            if finished.len() >= FINISHED_UDP_SESSION_HISTORY {
                finished.pop_front();
            }
            let seq = self.finished_seq.fetch_add(1, Ordering::Relaxed) + 1;
            finished.push_back(FinishedUdpSession {
                seq,
                session,
                termination,
                closed_at_unix,
            });
        }
    }

    pub(super) fn remove_if_empty(
        &self,
        mut state: std::sync::MutexGuard<'_, UdpSessionState>,
        key: &UdpSessionKey,
        termination: crate::ConnectionTermination,
    ) {
        let Some(ended) = state.take_if_empty(key, &self.live_entries) else {
            return;
        };
        let mut finished = self
            .finished
            .lock()
            .expect("UDP session finished ring mutex");
        drop(state);
        self.push_finished_into(&mut finished, [(ended, termination)], now_unix());
    }

    pub(super) fn reclaim_locked(
        &self,
        state: &mut std::sync::MutexGuard<'_, UdpSessionState>,
        keep: &UdpSessionKey,
        now: i64,
        full: impl Fn(&HashMap<UdpSessionKey, UdpSessionEntry>) -> bool,
    ) -> Vec<UdpSessionEntry> {
        let reclaimed = state.reclaim(keep, now, &self.live_entries, full);
        if !reclaimed.is_empty() {
            let mut finished = self
                .finished
                .lock()
                .expect("UDP session finished ring mutex");
            let ended = reclaimed.iter().map(|entry| {
                let termination = if entry.stats.packets_received == 0
                    && entry.sockets.is_empty()
                    && entry.retired_sockets.is_empty()
                    && !entry.identities.is_empty()
                {
                    crate::ConnectionTermination::Cancelled
                } else {
                    crate::ConnectionTermination::Completed
                };
                (entry.final_stats(), termination)
            });
            self.push_finished_into(&mut finished, ended, now);
        }
        reclaimed
    }

    /// Most recent terminal UDP records, oldest first.
    #[cfg(test)]
    pub(crate) fn finished_snapshot(&self) -> Vec<FinishedUdpSession> {
        self.finished_since(0).0
    }

    /// Terminal UDP records newer than `after`, oldest first, and the sequence
    /// number to ask after next time.
    pub(crate) fn finished_since(&self, after: u64) -> (Vec<FinishedUdpSession>, u64) {
        let finished = self
            .finished
            .lock()
            .expect("UDP session finished ring mutex");
        let newest = self.finished_seq.load(Ordering::Relaxed);
        let records = finished
            .iter()
            .filter(|record| record.seq > after)
            .cloned()
            .collect();
        (records, newest)
    }

    pub(crate) fn len(&self) -> usize {
        self.state
            .lock()
            .expect("native core UDP sessions mutex")
            .entries
            .len()
    }

    pub(crate) fn reopen(&self) {
        let mut state = self.state.lock().expect("native core UDP sessions mutex");
        if !state.accepting {
            state.bump_global_epoch();
            state.accepting = true;
        }
    }

    pub(crate) fn close(&self) -> usize {
        self.clear_sessions(true)
    }

    pub(crate) fn cutover(&self) -> usize {
        self.clear_sessions(false)
    }

    fn clear_pending_quic(&self) {
        if self.pending_quic_count.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut pending = self.pending_quic.lock().expect("pending QUIC initials");
        for (_, entry) in pending.drain() {
            entry.cancel.cancel();
        }
        self.pending_quic_count.store(0, Ordering::Release);
    }

    fn cancel_pending_quic_where(
        &self,
        mut matches: impl FnMut(&UdpSessionKey, Option<&str>) -> bool,
    ) {
        if self.pending_quic_count.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut pending = self.pending_quic.lock().expect("pending QUIC initials");
        pending.retain(|(key, _), entry| {
            let flow_id = entry.flow_id().or(key.face_flow.as_deref());
            if matches(key, flow_id) {
                entry.cancel.cancel();
                false
            } else {
                true
            }
        });
        self.pending_quic_count
            .store(pending.len(), Ordering::Release);
    }

    #[cfg(test)]
    pub(super) fn observe_admission(&self) -> Result<send::ObservedAdmission, String> {
        let state = self.state.lock().expect("native core UDP sessions mutex");
        if !state.accepting {
            return Err("UDP session table is closed".into());
        }
        Ok(send::ObservedAdmission {
            epoch: state.admission_epoch,
            flow_close_seq: state.flow_close_seq,
        })
    }

    fn clear_sessions(&self, close_admission: bool) -> usize {
        self.clear_pending_quic();
        let now = now_unix();
        let (closed, sockets) = {
            let mut state = self.state.lock().expect("native core UDP sessions mutex");
            state.bump_global_epoch();
            if close_admission {
                state.accepting = false;
            }
            let closed = state.entries.len();
            let mut sockets = Vec::new();
            let mut ended = Vec::with_capacity(closed);
            for (_key, mut entry) in state.entries.drain() {
                ended.push((entry.final_stats(), crate::ConnectionTermination::Cancelled));
                entry.take_sockets(&mut sockets);
            }
            state.clear_all_indices();
            state.finish_removals(&self.live_entries);
            if !ended.is_empty() {
                let mut finished = self
                    .finished
                    .lock()
                    .expect("UDP session finished ring mutex");
                drop(state);
                self.push_finished_into(&mut finished, ended, now);
            }
            (closed, sockets)
        };
        close_session_sockets(sockets);
        closed
    }

    #[cfg(any(feature = "server", test))]
    pub(crate) fn close_flow(&self, flow_id: &str) -> usize {
        let now = now_unix();
        let (closed, sockets) = {
            let mut state = self.state.lock().expect("native core UDP sessions mutex");
            state.record_flow_fence(ClosedFlowFence::Exact(flow_id.to_owned()));
            match state.by_flow_id.remove(flow_id) {
                None => (0, Vec::new()),
                Some(keys) => {
                    let mut sockets = Vec::new();
                    let mut ended = Vec::with_capacity(keys.len());
                    for key in keys {
                        if let Some(mut entry) = state.entries.remove(&key) {
                            state.on_entry_removed(
                                &entry.stats.key,
                                entry.stats.flow_id.as_deref(),
                                entry.stats.id,
                            );
                            ended.push((
                                entry.final_stats(),
                                crate::ConnectionTermination::Cancelled,
                            ));
                            entry.take_sockets(&mut sockets);
                        }
                    }
                    let closed = ended.len();
                    state.finish_removals(&self.live_entries);
                    if !ended.is_empty() {
                        let mut finished = self
                            .finished
                            .lock()
                            .expect("UDP session finished ring mutex");
                        drop(state);
                        self.push_finished_into(&mut finished, ended, now);
                    }
                    (closed, sockets)
                }
            }
        };
        self.cancel_pending_quic_where(|_, fid| fid == Some(flow_id));
        close_session_sockets(sockets);
        closed
    }

    /// Closes every session whose flow id starts with `prefix`, fencing only
    /// matching flows so unrelated concurrent users' admissions are never
    /// aborted. Inbound faces namespace their flow ids (`udp-face/{id}/...`,
    /// `ss-udp/{id}/...`) so teardown looks up the two-segment scope index in O(k).
    pub(crate) fn close_flows_with_prefix(&self, prefix: &str) -> usize {
        if prefix.is_empty() {
            return 0;
        }
        let now = now_unix();
        let (closed, sockets) = {
            let mut state = self.state.lock().expect("native core UDP sessions mutex");
            state.record_flow_fence(ClosedFlowFence::Prefix(prefix.to_owned()));
            let keys: Vec<UdpSessionKey> = if let Some(root) = prefix_flow_root(prefix) {
                match state.by_flow_root.get(root) {
                    Some(scoped) => scoped
                        .iter()
                        .filter(|key| {
                            state.entries.get(*key).is_some_and(|entry| {
                                entry
                                    .stats
                                    .flow_id
                                    .as_deref()
                                    .is_some_and(|id| id.starts_with(prefix))
                            })
                        })
                        .cloned()
                        .collect(),
                    None => Vec::new(),
                }
            } else {
                state
                    .by_flow_id
                    .iter()
                    .filter(|(flow_id, _)| flow_id.starts_with(prefix))
                    .flat_map(|(_, set)| set.iter().cloned())
                    .collect()
            };
            if keys.is_empty() {
                (0, Vec::new())
            } else {
                let mut sockets = Vec::new();
                let mut ended = Vec::with_capacity(keys.len());
                for key in keys {
                    if let Some(mut entry) = state.entries.remove(&key) {
                        state.on_entry_removed(
                            &entry.stats.key,
                            entry.stats.flow_id.as_deref(),
                            entry.stats.id,
                        );
                        ended.push((entry.final_stats(), crate::ConnectionTermination::Cancelled));
                        entry.take_sockets(&mut sockets);
                    }
                }
                let closed = ended.len();
                state.finish_removals(&self.live_entries);
                if !ended.is_empty() {
                    let mut finished = self
                        .finished
                        .lock()
                        .expect("UDP session finished ring mutex");
                    drop(state);
                    self.push_finished_into(&mut finished, ended, now);
                }
                (closed, sockets)
            }
        };
        self.cancel_pending_quic_where(|_, fid| fid.is_some_and(|id| id.starts_with(prefix)));
        close_session_sockets(sockets);
        closed
    }

    /// Closes one live UDP session by its monotonic ledger id (`udp-<id>`).
    pub(crate) fn close_by_id(&self, id: u64) -> bool {
        let now = now_unix();
        let (closed_key, sockets) = {
            let mut state = self.state.lock().expect("native core UDP sessions mutex");
            let key = state.by_session_id.remove(&id).or_else(|| {
                state
                    .entries
                    .iter()
                    .find_map(|(k, entry)| (entry.stats.id == id).then(|| k.clone()))
            });
            let Some(key) = key else {
                return false;
            };
            let Some(mut entry) = state.entries.remove(&key) else {
                return false;
            };
            state.record_flow_fence(ClosedFlowFence::Key(key.clone()));
            state.on_entry_removed(
                &entry.stats.key,
                entry.stats.flow_id.as_deref(),
                entry.stats.id,
            );
            let mut sockets = Vec::new();
            let ended = (entry.final_stats(), crate::ConnectionTermination::Cancelled);
            entry.take_sockets(&mut sockets);
            state.finish_removals(&self.live_entries);
            let mut finished = self
                .finished
                .lock()
                .expect("UDP session finished ring mutex");
            drop(state);
            self.push_finished_into(&mut finished, [ended], now);
            (key, sockets)
        };
        self.cancel_pending_quic_where(|k, _| k == &closed_key);
        close_session_sockets(sockets);
        true
    }

    /// Network change: closes every UDP session with a socket whose egress
    /// the change took away (see [`NetworkChange::strands`]); the next
    /// datagram on the flow rebuilds it over the network that is there now.
    pub(crate) fn close_stranded(&self, change: &NetworkChange) -> usize {
        self.close_sessions_where(|socket| change.strands(&socket.binding.current()))
    }

    /// A policy change: evaluates each target identity of every session against
    /// the new policy individually, releasing only changed identities (and any
    /// old-epoch `Preparing` identities) while keeping unchanged sibling
    /// identities and their EIM transports alive in `epoch`.
    pub(crate) fn reroute(
        &self,
        keeps_route: &dyn Fn(&crate::rule_engine::RouteDecision, &ConnectTarget, &str) -> bool,
        epoch: &tokio_util::task::TaskTracker,
    ) -> usize {
        self.clear_pending_quic();
        let now = now_unix();
        let (closed, sockets, dropped_preparations) = {
            let mut state = self.state.lock().expect("native core UDP sessions mutex");
            state.bump_global_epoch();
            let before = state.entries.len();
            let mut sockets = Vec::new();
            let mut ended = Vec::new();
            let mut removed_meta = Vec::new();
            let mut dropped_preparations = 0_usize;
            state.entries.retain(|_key, entry| {
                entry.prune_drained();
                let mut drop_preparing = Vec::new();
                let mut drop_ready = Vec::new();
                for (id_key, identity) in entry.identities.iter() {
                    match &identity.state {
                        IdentityState::Preparing(preparation) => {
                            dropped_preparations += preparation.pending.len();
                            drop_preparing.push(id_key.clone());
                        }
                        IdentityState::Ready { .. } => {
                            let target = id_key.route_target();
                            if !keeps_route(&identity.route, &target, &identity.outbound) {
                                drop_ready.push(id_key.clone());
                            }
                        }
                    }
                }
                for id_key in drop_preparing {
                    entry.identities.remove(&id_key);
                }
                for id_key in drop_ready {
                    if let Some(removed) = entry.identities.remove(&id_key) {
                        entry.release_identity_for_reroute(&id_key, removed, &mut sockets);
                    }
                }
                if entry.is_empty() {
                    removed_meta.push((
                        entry.stats.key.clone(),
                        entry.stats.flow_id.clone(),
                        entry.stats.id,
                    ));
                    ended.push((entry.final_stats(), crate::ConnectionTermination::Cancelled));
                    return false;
                }
                if let Some((_, surviving)) = entry.identities.iter().next() {
                    if &*entry.stats.outbound != surviving.outbound {
                        entry.stats.outbound = surviving.outbound.as_str().into();
                        entry.stats.matched_rule =
                            surviving.route.matched_rule.as_deref().map(Arc::from);
                    }
                }
                for socket in entry.sockets.values().chain(entry.retired_sockets.iter()) {
                    socket.epoch.move_to(epoch);
                }
                true
            });
            for (key, flow_id, id) in removed_meta {
                state.on_entry_removed(&key, flow_id.as_deref(), id);
            }
            state.finish_removals(&self.live_entries);
            let closed = before - state.entries.len();
            if !ended.is_empty() {
                let mut finished = self
                    .finished
                    .lock()
                    .expect("UDP session finished ring mutex");
                drop(state);
                self.push_finished_into(&mut finished, ended, now);
            }
            (closed, sockets, dropped_preparations)
        };
        self.record_send_drops(dropped_preparations);
        close_session_sockets(sockets);
        closed
    }

    fn close_sessions_where(&self, matches: impl Fn(&UdpSessionSocket) -> bool) -> usize {
        let now = now_unix();
        let (closed, sockets, retired) = {
            let mut state = self.state.lock().expect("native core UDP sessions mutex");
            state.bump_global_epoch();
            let before = state.entries.len();
            let mut sockets = Vec::new();
            let mut retired = Vec::new();
            let mut ended = Vec::new();
            let mut removed_meta = Vec::new();
            state.entries.retain(|_key, entry| {
                if entry.sockets.values().any(|socket| matches(socket)) {
                    removed_meta.push((
                        entry.stats.key.clone(),
                        entry.stats.flow_id.clone(),
                        entry.stats.id,
                    ));
                    ended.push((entry.final_stats(), crate::ConnectionTermination::Cancelled));
                    entry.take_sockets(&mut sockets);
                    false
                } else {
                    let mut drained_retired = Vec::new();
                    entry.retired_sockets.retain(|socket| {
                        if matches(socket) {
                            socket.in_table.store(false, Ordering::Release);
                            drained_retired.push(Arc::clone(socket));
                            retired.push(Arc::clone(socket));
                            false
                        } else {
                            true
                        }
                    });
                    for socket in &drained_retired {
                        entry.fold_socket_counters(socket);
                    }
                    true
                }
            });
            for (key, flow_id, id) in removed_meta {
                state.on_entry_removed(&key, flow_id.as_deref(), id);
            }
            state.finish_removals(&self.live_entries);
            let closed = before - state.entries.len();
            if !ended.is_empty() {
                let mut finished = self
                    .finished
                    .lock()
                    .expect("UDP session finished ring mutex");
                drop(state);
                self.push_finished_into(&mut finished, ended, now);
            }
            (closed, sockets, retired)
        };
        close_session_sockets(sockets);
        close_session_sockets(retired);
        closed
    }

    /// Sweeps idle sessions unless that already happened this second.
    pub(crate) fn sweep_idle_if_due(&self, now: i64) {
        if !self.has_entries() {
            return;
        }
        let last = self.last_sweep_unix.load(Ordering::Relaxed);
        if last != now
            && self
                .last_sweep_unix
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            self.sweep_idle(now);
        }
    }

    pub(crate) fn sweep_idle(&self, now: i64) -> usize {
        let (swept, sockets) = {
            let mut state = self.state.lock().expect("native core UDP sessions mutex");
            let before = state.entries.len();
            let mut sockets = Vec::new();
            let mut ended = Vec::new();
            let mut removed_meta = Vec::new();
            state.entries.retain(|_key, entry| {
                if is_idle_since(entry.last_outbound_unix(), now) {
                    removed_meta.push((
                        entry.stats.key.clone(),
                        entry.stats.flow_id.clone(),
                        entry.stats.id,
                    ));
                    ended.push((entry.final_stats(), crate::ConnectionTermination::Completed));
                    entry.take_sockets(&mut sockets);
                    false
                } else {
                    entry.prune_drained();
                    true
                }
            });
            for (key, flow_id, id) in removed_meta {
                state.on_entry_removed(&key, flow_id.as_deref(), id);
            }
            state.finish_removals(&self.live_entries);
            let swept = before - state.entries.len();
            if !ended.is_empty() {
                let mut finished = self
                    .finished
                    .lock()
                    .expect("UDP session finished ring mutex");
                drop(state);
                self.push_finished_into(&mut finished, ended, now);
            }
            (swept, sockets)
        };
        close_session_sockets(sockets);
        swept
    }

    pub(super) fn record_sent(
        &self,
        datagram: &UdpDatagram,
        route: &crate::rule_engine::RouteDecision,
        socket: &SessionUdpSocket,
        bytes_sent: usize,
        now: i64,
    ) -> bool {
        let key = udp_session_key(datagram);
        let mut state = self.state.lock().expect("native core UDP sessions mutex");
        let Some(entry) = state.entries.get_mut(&key) else {
            return false;
        };
        if !entry
            .sockets
            .values()
            .any(|current| Arc::ptr_eq(current, socket))
        {
            return false;
        }
        record_session_send(entry, datagram, route, &socket.outbound, bytes_sent, now);
        if let Some(user) = entry.user_counters() {
            user.add_upload(bytes_sent as u64);
        }
        self.volume.add_upload(bytes_sent as u64);
        self.note_mutation();
        true
    }

    #[cfg(feature = "bench-internals")]
    pub(super) fn socket_lookup_for_bench(
        &self,
        key: &UdpSessionKey,
        outbound: &str,
    ) -> Option<SessionUdpSocket> {
        self.state
            .lock()
            .expect("native core UDP sessions mutex")
            .entries
            .get(key)
            .and_then(|entry| entry.sockets.get(&SocketKey::Shared(outbound.to_string())))
            .filter(|socket| socket.accepts_sends())
            .cloned()
    }

    #[cfg(feature = "bench-internals")]
    pub(super) fn record_for_bench(
        &self,
        datagram: &UdpDatagram,
        route: &crate::rule_engine::RouteDecision,
        outbound: &str,
        bytes_sent: usize,
        bytes_received: usize,
        now: i64,
    ) {
        let key = udp_session_key(datagram);
        let mut state = self.state.lock().expect("native core UDP sessions mutex");
        if !state.entries.contains_key(&key) && state.entries.len() >= UDP_SESSION_MAX_ENTRIES {
            if let Some(evicted) = evict_oldest_session(&mut state.entries) {
                state.on_entry_removed(
                    &evicted.stats.key,
                    evicted.stats.flow_id.as_deref(),
                    evicted.stats.id,
                );
            }
            state.finish_removals(&self.live_entries);
        }
        let entry = state.entry_for(
            &key,
            &self.live_entries,
            &self.user_traffic,
            |user_traffic| {
                UdpSessionEntry::new(
                    new_udp_session(
                        self.next_session_id(),
                        None,
                        datagram,
                        route,
                        &key,
                        outbound,
                        now,
                    ),
                    user_traffic,
                )
            },
        );
        record_session_send(entry, datagram, route, outbound, bytes_sent, now);
        entry.stats.packets_received += 1;
        entry
            .counters
            .sent_when_answered
            .store(entry.packets_sent(), Ordering::Relaxed);
        entry.stats.bytes_received += bytes_received as u64;
        if let Some(user) = entry.user_counters() {
            user.add_upload(bytes_sent as u64);
            user.add_download(bytes_received as u64);
        }
        self.volume.add_upload(bytes_sent as u64);
        self.volume.add_download(bytes_received as u64);
    }

    #[cfg(test)]
    pub(super) fn store_session_socket(
        &self,
        datagram: &UdpDatagram,
        route: &crate::rule_engine::RouteDecision,
        socket: SessionUdpSocket,
        now: i64,
    ) {
        let key = udp_session_key(datagram);
        let replaced = {
            let mut state = self.state.lock().expect("native core UDP sessions mutex");
            assert!(state.accepting, "test table accepts session sockets");
            if !state.entries.contains_key(&key) {
                assert!(state.entries.len() < UDP_SESSION_MAX_ENTRIES);
            }
            let entry = state.entry_for(
                &key,
                &self.live_entries,
                &self.user_traffic,
                |user_traffic| {
                    UdpSessionEntry::new(
                        new_udp_session(
                            self.next_session_id(),
                            None,
                            datagram,
                            route,
                            &key,
                            &socket.outbound,
                            now,
                        ),
                        user_traffic,
                    )
                },
            );
            if entry.sockets.is_empty() && entry.retired_sockets.is_empty() {
                socket
                    .session_counters
                    .total_sent
                    .store(entry.stats.packets_sent, Ordering::Relaxed);
                entry.counters = Arc::clone(&socket.session_counters);
            }
            if &*entry.stats.outbound != socket.outbound {
                entry.stats.outbound = socket.outbound.as_str().into();
            }
            socket.in_table.store(true, Ordering::Release);
            entry.identities.insert(
                AssociationKey::Real(datagram.target.clone()),
                Identity {
                    route: route.clone(),
                    outbound: socket.outbound.clone(),
                    used_seq: next_identity_use(),
                    lease: IdentityOwnerLease::new(now),
                    state: IdentityState::Ready {
                        socket: socket.clone(),
                        claim: None,
                    },
                },
            );
            let prev = entry
                .sockets
                .insert(SocketKey::Shared(socket.outbound.clone()), socket);
            if let Some(prev) = &prev {
                prev.in_table.store(false, Ordering::Release);
            }
            prev
        };
        close_session_sockets(replaced.into_iter().collect());
    }

    /// The ready hub of capture queue `queue`'s pump.
    pub(crate) fn pump_hub(&self, queue: usize) -> ReadyHub {
        let mut hubs = self.pump_ready.lock().expect("UDP pump ready hubs mutex");
        if hubs.len() <= queue {
            hubs.resize_with(queue + 1, ReadyHub::default);
        }
        hubs[queue].clone()
    }

    /// Records the queue count of a capture that is starting, and whether
    /// the table holds hubs above it: those are the hubs of queues this
    /// capture does not have, and the first queue's pump takes what is left
    /// on them (see [`Self::pump_hubs_above`]). It stays recorded for the
    /// capture's life -- a socket keeps its own hub and lists there again
    /// after every reply, so one sweep of them would not do.
    pub(crate) fn note_capture_queues(&self, queues: usize) {
        let mut hubs = self.pump_ready.lock().expect("UDP pump ready hubs mutex");
        if hubs.len() < queues {
            hubs.resize_with(queues, ReadyHub::default);
        }
        let primary = hubs[0].notify();
        for hub in &hubs[1..queues] {
            if Arc::ptr_eq(&hub.notify(), &primary) {
                hub.set_notify(Arc::new(Notify::new()));
            }
        }
        for hub in &hubs[queues..] {
            hub.set_notify(Arc::clone(&primary));
        }
        let count = hubs.len();
        drop(hubs);
        self.pump_queues.store(queues, Ordering::Relaxed);
        self.dropped_hubs.store(count > queues, Ordering::Release);
    }

    /// The hubs of queues a capture no longer has. A capture that reopened
    /// with fewer queues leaves the sockets a flow was given to the old
    /// queues listed where no pump looks, and their replies would wait there
    /// for good -- the client would send and never hear back until the
    /// session went idle. They are not dropped: a socket holds its hub, so
    /// taking one out of this list would lose the raises still to come.
    pub(super) fn pump_hubs_above(&self, queues: usize) -> Vec<ReadyHub> {
        self.pump_ready
            .lock()
            .expect("UDP pump ready hubs mutex")
            .iter()
            .skip(queues)
            .cloned()
            .collect()
    }

    /// Takes the sockets listed on `hub` that `mine` accepts, in the order
    /// they were listed, and leaves the rest listed for their own consumers.
    /// Sockets whose session is gone fall off the list.
    fn take_ready<'a>(
        &self,
        hub: &'a ReadyHub,
        mine: impl Fn(&UdpSessionSocket) -> bool,
    ) -> TakenReady<'a> {
        hub.take_ready(mine)
    }

    /// Drains up to `limit` replies from the listed sockets `mine` accepts,
    /// so busy flows take turns: one queued response per socket per pass, or
    /// up to [`PUMP_READ_QUANTUM`] datagrams from the sockets a socket handed
    /// to the packet pump. Each goes to `deliver`, a socket's in the order
    /// they came. A socket left with replies is listed again. Replies of a
    /// socket its session no longer owns are dropped.
    pub(super) async fn drain_ready(
        &self,
        hub: &ReadyHub,
        mine: impl Fn(&UdpSessionSocket) -> bool,
        limit: usize,
        mode: PumpDrainMode,
        mut deliver: impl FnMut(&UdpSessionSocket, UdpReply),
    ) -> usize {
        let sockets = self.take_ready(hub, mine);
        if sockets.is_empty() {
            return 0;
        }
        // Unlisted before draining, so a reply arriving from here on lists
        // the socket again.
        for socket in &sockets {
            socket.ready.queued.store(false, Ordering::Release);
        }
        // Each reply with its payload length.
        let mut batches: Vec<Vec<(UdpReply, usize)>> = sockets.iter().map(|_| Vec::new()).collect();
        let mut emptied = vec![false; sockets.len()];
        let single_socket = sockets.len() == 1;
        let mut drained = 0;
        'passes: loop {
            let mut progressed = false;
            for (index, socket) in sockets.iter().enumerate() {
                if drained >= limit {
                    break 'passes;
                }
                if emptied[index] {
                    continue;
                }
                let before = batches[index].len();
                if socket.pump_io.get().is_some() {
                    let quantum = PUMP_READ_QUANTUM.min(limit - drained);
                    emptied[index] = match mode {
                        PumpDrainMode::Tun { train_mtu } => {
                            socket.read_pump_io(quantum, train_mtu, &mut batches[index])
                        }
                        PumpDrainMode::Face => {
                            socket.read_pump_io_face(quantum, &mut batches[index])
                        }
                    };
                } else {
                    let per_pass = if single_socket {
                        PUMP_READ_QUANTUM.min(limit - drained)
                    } else {
                        1
                    };
                    let (responses, queue_empty) = socket.drain_available(per_pass).await;
                    emptied[index] = queue_empty;
                    batches[index].extend(responses.into_iter().map(|(source, payload)| {
                        let length = payload.len();
                        (UdpReply::Response(source, payload), length)
                    }));
                }
                let taken: usize = batches[index][before..]
                    .iter()
                    .map(|(reply, length)| reply_datagrams(reply, *length))
                    .sum();
                if taken > 0 {
                    progressed = true;
                    drained += taken;
                }
            }
            if !progressed {
                break;
            }
        }
        let now = now_unix();
        let mut delivered = 0;
        let mut recorded_any = false;
        for ((socket, batch), emptied) in sockets.iter().zip(batches).zip(emptied) {
            if !emptied {
                socket.ready.raise();
            } else if socket.ready.ended.load(Ordering::Acquire) && !socket.is_drained() {
                // Its actor is still unwinding: look again on a later drain.
                socket.ready.list();
            }
            if !batch.is_empty() {
                let datagrams: usize = batch
                    .iter()
                    .map(|(reply, length)| reply_datagrams(reply, *length))
                    .sum();
                let bytes = batch.iter().map(|(_, length)| length).sum();
                if self.record_received(socket, datagrams, bytes, now) {
                    recorded_any = true;
                    delivered += datagrams;
                    for (reply, _) in batch {
                        deliver(socket, reply);
                    }
                }
            }
            if emptied {
                self.prune_drained_retired_socket(socket);
            }
        }
        if recorded_any {
            self.note_mutation();
        }
        delivered
    }

    pub(super) fn record_received(
        &self,
        socket: &SessionUdpSocket,
        packets: usize,
        bytes: usize,
        now: i64,
    ) -> bool {
        if !socket.in_table.load(Ordering::Acquire) {
            return false;
        }
        // Inbound replies advance bidirectional `PumpReceived::at_unix` (for
        // telemetry and stream-vs-exchange reclaim classification) without
        // moving `last_outbound_unix`, keeping idle expiry outbound-only per
        // RFC 4787 REQ-6.
        socket.pump_received.record(packets as u64, bytes, now);
        let sent_now = socket.session_counters.total_sent.load(Ordering::Relaxed);
        socket
            .session_counters
            .sent_when_answered
            .fetch_max(sent_now, Ordering::Relaxed);
        if let Some(user) = &socket.user_traffic {
            user.add_download(bytes as u64);
        }
        self.volume.add_download(bytes as u64);
        true
    }

    fn prune_drained_retired_socket(&self, socket: &SessionUdpSocket) {
        if !socket.is_drained() {
            return;
        }
        let removed = {
            let mut state = self.state.lock().expect("native core UDP sessions mutex");
            state.entries.get_mut(&socket.key).and_then(|entry| {
                let removed =
                    if let Some(key) = entry.sockets.iter().find_map(|(key, current)| {
                        Arc::ptr_eq(current, socket).then(|| key.clone())
                    }) {
                        entry.sockets.remove(&key)
                    } else {
                        let position = entry
                            .retired_sockets
                            .iter()
                            .position(|retired| Arc::ptr_eq(retired, socket))?;
                        entry.retired_sockets.remove(position)
                    };
                if let Some(removed) = &removed {
                    removed.in_table.store(false, Ordering::Release);
                    entry.fold_socket_counters(removed);
                    entry
                        .identities
                        .retain(|_, identity| !identity.uses(removed));
                }
                removed
            })
        };
        close_session_sockets(removed.into_iter().collect());
    }

    #[cfg(test)]
    pub(super) fn flow_session_count(&self, prefix: &str) -> usize {
        self.state
            .lock()
            .expect("native core UDP sessions mutex")
            .entries
            .values()
            .filter(|entry| {
                !(entry.sockets.is_empty()
                    && entry.retired_sockets.is_empty()
                    && entry.identities.is_empty())
                    && entry
                        .stats
                        .flow_id
                        .as_deref()
                        .is_some_and(|id| id.starts_with(prefix))
            })
            .count()
    }

    pub(super) fn invalidate_socket(&self, key: &UdpSessionKey, socket: &SessionUdpSocket) -> bool {
        let mut state = self.state.lock().expect("native core UDP sessions mutex");
        let Some(entry) = state.entries.get_mut(key) else {
            return false;
        };
        entry.prune_drained();
        let Some(association) = entry
            .sockets
            .iter()
            .find_map(|(key, current)| Arc::ptr_eq(current, socket).then(|| key.clone()))
        else {
            return false;
        };
        if entry.retired_sockets.len() >= UDP_RETIRED_SOCKET_MAX {
            return false;
        }
        let invalidated = entry
            .sockets
            .remove(&association)
            .expect("current socket exists");
        invalidated.retire();
        entry.retired_sockets.push_back(invalidated);
        true
    }

    /// What capture queue `queue`'s pump parks on for its flows' replies.
    #[cfg(test)]
    pub(crate) fn pump_notify_handle(&self, queue: usize) -> Arc<Notify> {
        self.pump_hub(queue).notify()
    }

    /// The pump's own send for a captured flow from `source` to the address
    /// `destination` it named, once that identity's transport is one the
    /// pump drives. A route through a policy group holds only while the
    /// group still resolves to the transport's outbound; the full send path
    /// follows the group when it chooses another.
    pub(crate) fn pump_send(
        &self,
        runtime: &NativeCoreRuntime,
        source: SocketAddr,
        destination: SocketAddr,
    ) -> Option<PumpUdpSend> {
        let client = ConnectTarget::from_ip(destination.ip(), destination.port());
        let mut logical = client.clone();
        rewrite_fake_ip_target(runtime, &mut logical).ok()?;
        let association = AssociationKey::for_target(&client, &logical);
        let key = UdpSessionKey {
            user: None,
            face_flow: None,
            sub_session: None,
            source,
        };
        let (socket, lease, claim, routed) = {
            let state = self.state.lock().expect("native core UDP sessions mutex");
            let identity = state.entries.get(&key)?.identities.get(&association)?;
            let IdentityState::Ready { socket, claim } = &identity.state else {
                return None;
            };
            (
                socket.clone(),
                identity.lease.share(),
                claim.clone(),
                identity.route.outbound.clone(),
            )
        };
        if !lease.is_alive() || !socket.accepts_sends() {
            return None;
        }
        let (wire, target) = match &claim {
            None => (Some(destination), client),
            Some(claim) => (
                claim
                    .wire_ip()
                    .map(|ip| SocketAddr::new(ip, destination.port())),
                claim.send_target(destination.port()),
            ),
        };
        let to = match wire {
            Some(remote) => {
                if matches!(remote.ip(), IpAddr::V6(ip) if ip.is_unicast_link_local())
                    || socket.direct && runtime.egress().refuses_destination(remote.ip())
                {
                    return None;
                }
                PumpTo::Addr(remote)
            }
            // A name the proxy resolves goes to it as the full path sends it.
            None if !socket.direct => PumpTo::Name(claim?.wire_name(destination.port())?),
            None => return None,
        };
        // A route through a policy group holds while the group resolves to
        // this socket's outbound; it is checked again when the group's state
        // changes.
        let groups = runtime.group_state();
        let version = groups.version();
        let resolved = runtime.resolve_outbound(&routed, &logical)?;
        if groups.version() != version || resolved.name != socket.outbound {
            return None;
        }
        let group = (resolved.name != routed).then(|| (groups.clone(), version));
        Some(PumpUdpSend {
            socket: Arc::downgrade(&socket),
            lease,
            to,
            target,
            direct: socket.direct,
            group,
        })
    }

    /// Direct [`PumpUdpSend`] handle for an established inbound datagram-face
    /// or UDP server flow (`inbound != "tun"`). Returns `None` when the flow is
    /// not yet `Ready` or targets an explicit domain outside strict-global
    /// pass-through (which consults `TargetResolver` for `hosts`, split DNS,
    /// and TTL-bound address selection).
    pub(crate) fn face_pump_send(
        &self,
        runtime: &NativeCoreRuntime,
        user: &Option<Arc<str>>,
        flow_id: &str,
        sub_session: Option<u32>,
        source: SocketAddr,
        client_target: &ConnectTarget,
    ) -> Option<PumpUdpSend> {
        let mut logical = client_target.clone();
        rewrite_fake_ip_target(runtime, &mut logical).ok()?;
        let association = AssociationKey::for_target(client_target, &logical);
        let key = UdpSessionKey {
            user: user.clone(),
            face_flow: Some(flow_id.to_owned()),
            sub_session,
            source: if sub_session.is_some() {
                SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0))
            } else {
                source
            },
        };
        let (socket, lease, claim, routed) = {
            let state = self.state.lock().expect("native core UDP sessions mutex");
            let identity = state.entries.get(&key)?.identities.get(&association)?;
            let IdentityState::Ready { socket, claim } = &identity.state else {
                return None;
            };
            (
                socket.clone(),
                identity.lease.share(),
                claim.clone(),
                identity.route.outbound.clone(),
            )
        };
        if !lease.is_alive() || !socket.accepts_sends() {
            return None;
        }
        let (wire, wire_name, target) = match &claim {
            None => match client_target.ip() {
                Some(ip) => (
                    Some(SocketAddr::new(ip, client_target.port)),
                    None,
                    client_target.clone(),
                ),
                None if !socket.direct
                    && socket
                        .target_resolver
                        .as_ref()
                        .is_some_and(|resolver| resolver.passes_name(&logical.host)) =>
                {
                    (
                        None,
                        Some(Arc::<str>::from(client_target.authority())),
                        client_target.clone(),
                    )
                }
                None => return None,
            },
            Some(claim) => (
                claim
                    .wire_ip()
                    .map(|ip| SocketAddr::new(ip, client_target.port)),
                claim.wire_name(client_target.port),
                claim.send_target(client_target.port),
            ),
        };
        let to = match wire {
            Some(remote) => {
                if matches!(remote.ip(), IpAddr::V6(ip) if ip.is_unicast_link_local())
                    || socket.direct && runtime.egress().refuses_destination(remote.ip())
                {
                    return None;
                }
                PumpTo::Addr(remote)
            }
            None if !socket.direct => PumpTo::Name(wire_name?),
            None => return None,
        };
        let groups = runtime.group_state();
        let version = groups.version();
        let resolved = runtime.resolve_outbound(&routed, &logical)?;
        if groups.version() != version || resolved.name != socket.outbound {
            return None;
        }
        let group = (resolved.name != routed).then(|| (groups.clone(), version));
        Some(PumpUdpSend {
            socket: Arc::downgrade(&socket),
            lease,
            to,
            target,
            direct: socket.direct,
            group,
        })
    }

    #[cfg(test)]
    pub(crate) fn pump_sent_packets(&self) -> u64 {
        let state = self.state.lock().expect("native core UDP sessions mutex");
        state
            .entries
            .values()
            .flat_map(|entry| entry.sockets.values().chain(entry.retired_sockets.iter()))
            .map(|socket| socket.pump_sent.packets.load(Ordering::Relaxed))
            .sum()
    }

    /// Who a session socket of the flow `flow_id` belongs to, reporting to
    /// this table: the pump of capture queue `pump_queue` for a captured flow,
    /// or a dedicated hub for an inbound datagram face / UDP listener.
    #[cfg(test)]
    pub(super) fn socket_owner(
        &self,
        key: &UdpSessionKey,
        flow_id: Option<String>,
        consumer: impl Into<UdpConsumer>,
    ) -> SocketOwner {
        self.socket_owner_with_counters(key, flow_id, consumer, Arc::default())
    }

    pub(super) fn socket_owner_with_counters(
        &self,
        key: &UdpSessionKey,
        flow_id: Option<String>,
        consumer: impl Into<UdpConsumer>,
        session_counters: Arc<SessionCounters>,
    ) -> SocketOwner {
        let hub = match consumer.into() {
            UdpConsumer::CaptureQueue(queue) => self.pump_hub(queue),
            UdpConsumer::Dedicated(hub) => hub,
        };
        let user_traffic = key
            .user
            .as_ref()
            .map(|user| self.user_traffic.for_user(user));
        SocketOwner {
            hub,
            key: key.clone(),
            flow_id,
            user_traffic,
            session_counters,
            queue_budget: Arc::clone(&self.queue_budget),
        }
    }

    #[cfg(test)]
    pub(crate) fn queued_bytes(&self) -> usize {
        self.queue_budget.used()
    }

    pub(crate) fn record_send_drop(&self) {
        self.record_send_drops(1);
    }

    /// Datagrams lost at the send: a socket buffer with no room, a mailbox
    /// with no room, a train the transport took only part of, or what waited
    /// for a name that never resolved.
    pub(crate) fn record_send_drops(&self, count: usize) {
        if count > 0 {
            self.send_drops.fetch_add(count as u64, Ordering::Relaxed);
        }
    }

    pub(crate) fn send_drops(&self) -> u64 {
        self.send_drops.load(Ordering::Relaxed)
    }

    pub(super) fn finish_owner_lookup(
        &self,
        key: &UdpSessionKey,
        session_id: u64,
        ticket: u64,
        process: Option<&crate::attribution::ProcessInfo>,
    ) {
        let mut state = self.state.lock().expect("native core UDP sessions mutex");
        if let Some(entry) = state.entries.get_mut(key) {
            if entry.stats.id == session_id {
                if entry.owner_ticket != ticket {
                    return;
                }
                entry.owner_ticket = 0;
                let Some(process) = process else {
                    return;
                };
                if let Some(name) = process.name.as_deref() {
                    entry.stats.process_name = Some(Arc::from(name));
                }
                if let Some(path) = process.path.as_deref() {
                    entry.stats.process_path = Some(Arc::from(path));
                }
                self.note_mutation();
                return;
            }
        }
        let Some(process) = process else {
            return;
        };
        let (name, path): (Option<Arc<str>>, Option<Arc<str>>) = (
            process.name.as_deref().map(Arc::from),
            process.path.as_deref().map(Arc::from),
        );
        if name.is_none() && path.is_none() {
            return;
        }
        let mut finished = self
            .finished
            .lock()
            .expect("UDP session finished ring mutex");
        drop(state);
        let Some(index) = finished
            .iter()
            .rposition(|record| record.session.id == session_id)
        else {
            return;
        };
        let mut record = finished.remove(index).expect("finished UDP index");
        if let Some(name) = name {
            record.session.process_name = Some(name);
        }
        if let Some(path) = path {
            record.session.process_path = Some(path);
        }
        record.seq = self.finished_seq.fetch_add(1, Ordering::Relaxed) + 1;
        finished.push_back(record);
        self.note_mutation();
    }

    #[cfg(test)]
    pub(crate) fn admission_epoch(&self) -> Option<u64> {
        let state = self.state.lock().expect("native core UDP sessions mutex");
        state.accepting.then_some(state.admission_epoch)
    }

    pub(crate) fn record_dns_answer_failure(&self) {
        self.dns_answer_failures.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn transport_diagnostics(&self) -> UdpTransportDiagnostics {
        self.transport_diagnostics.snapshot()
    }

    pub(crate) fn dns_answer_failures(&self) -> u64 {
        self.dns_answer_failures.load(Ordering::Relaxed)
    }

    pub(crate) fn session_socket_count(&self) -> usize {
        self.state
            .lock()
            .expect("native core UDP sessions mutex")
            .entries
            .values()
            .map(|entry| entry.sockets.len() + entry.retired_sockets.len())
            .sum()
    }

    #[cfg(test)]
    pub(super) fn set_activity_for_test(
        &self,
        key: &UdpSessionKey,
        created_at_unix: i64,
        updated_at_unix: i64,
        packets_received: u64,
    ) {
        let mut state = self.state.lock().expect("native core UDP sessions mutex");
        let entry = state.entries.get_mut(key).expect("a UDP session");
        entry.stats.created_at_unix = created_at_unix;
        entry.stats.updated_at_unix = updated_at_unix;
        entry.stats.packets_received = packets_received;
        entry.last_outbound_unix = updated_at_unix;
    }

    #[cfg(test)]
    pub(crate) fn insert_for_test(&self, mut session: NativeUdpSession) {
        if session.id == 0 {
            let id = self.next_session_id();
            session.id = id;
            session.table_id = Arc::from(format!("udp-{id}"));
        }
        let user_traffic = session
            .key
            .user
            .as_ref()
            .map(|user| crate::telemetry::UdpUserLease::open(self.user_traffic.for_user(user)));
        let mut state = self.state.lock().expect("native core UDP sessions mutex");
        let key = session.key.clone();
        let flow_id = session.flow_id.clone();
        let id = session.id;
        if let Some(prev) = state
            .entries
            .insert(key.clone(), UdpSessionEntry::new(session, user_traffic))
        {
            state.on_entry_removed(
                &prev.stats.key,
                prev.stats.flow_id.as_deref(),
                prev.stats.id,
            );
        }
        if let Some(user) = key.user.clone() {
            *state.per_user.entry(user).or_insert(0) += 1;
        }
        state.index_entry(&key, flow_id.as_deref(), id);
        self.live_entries
            .store(state.entries.len(), Ordering::Release);
        self.note_mutation();
    }

    /// Connection-table view of live UDP sessions (stats entries).
    pub(crate) fn sessions_snapshot(&self) -> Vec<NativeUdpSession> {
        self.state
            .lock()
            .expect("native core UDP sessions mutex")
            .entries
            .values()
            .map(|entry| {
                let mut stats = entry.current_stats();
                stats.egress_interface = entry
                    .sockets
                    .values()
                    .find_map(|socket| socket.egress_interface());
                stats
            })
            .collect()
    }

    /// Datagrams the packet pump sent itself on the live sockets.
    #[cfg(test)]
    pub(crate) fn pump_sent_for_test(&self) -> u64 {
        self.state
            .lock()
            .expect("native core UDP sessions mutex")
            .entries
            .values()
            .flat_map(|entry| entry.sockets.values().chain(entry.retired_sockets.iter()))
            .map(|socket| socket.pump_sent.packets.load(Ordering::Relaxed))
            .sum()
    }

    #[cfg(test)]
    pub(crate) fn snapshot_for_test(&self) -> Vec<NativeUdpSession> {
        self.sessions_snapshot()
    }

    #[cfg(test)]
    pub(crate) fn session_for_flow(&self, flow_id: &str) -> Option<NativeUdpSession> {
        self.sessions_snapshot()
            .into_iter()
            .find(|session| session.flow_id.as_deref() == Some(flow_id))
    }

    #[cfg(test)]
    pub(crate) fn session_socket_count_for_test(&self) -> usize {
        self.session_socket_count()
    }
}

/// Called after the session-table lock is released.
fn close_session_sockets(sockets: Vec<SessionUdpSocket>) {
    for socket in sockets {
        socket.abort();
    }
}

fn reply_datagrams(reply: &UdpReply, length: usize) -> usize {
    match reply {
        UdpReply::Train(train) => length.div_ceil(train.segment),
        _ => 1,
    }
}

pub(crate) fn reopen_udp_sessions(runtime: &NativeCoreRuntime) {
    runtime.udp_sessions().reopen();
}

pub(crate) fn close_udp_sessions(runtime: &NativeCoreRuntime) -> usize {
    runtime.udp_sessions().close()
}

#[cfg(test)]
pub(crate) fn close_udp_flow_sessions(
    runtime: &NativeCoreRuntime,
    flow_id: &str,
) -> Result<usize, String> {
    let flow_id = flow_id.trim();
    if flow_id.is_empty() {
        return Err("UDP flow id is required to close flow sessions".into());
    }
    Ok(runtime.udp_sessions().close_flow(flow_id))
}

pub(crate) fn sweep_idle_udp_sessions(runtime: &NativeCoreRuntime) -> usize {
    runtime.udp_sessions().sweep_idle(now_unix())
}
