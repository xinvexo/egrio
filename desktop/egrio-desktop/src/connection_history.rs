//! App-process connection history: the accumulating ledger behind the UI
//! connection table. Core processes keep only bounded state (live tables
//! plus small finished-session rings), so retention lives here: finished rows
//! accumulate while the main window is open and clear automatically when the
//! main window closes (or while silent-started without a window), leaving only
//! active connections in the background while still counting rule hits.
//!
//! The history takes in the Core's rows on its own timer, whether a window
//! shows or not (`operations::telemetry::absorb_connection_history`). Each
//! change advances its revision, so the connection table asks only for what
//! changed since the revision it holds; the rules page reads the per-rule hit
//! counts kept here.
//!
//! # What a row costs
//!
//! The history is what an idle app keeps most of, so its rows are shared
//! rather than copied, at every step:
//!
//! - a row is one allocation the history and every table showing it hold
//!   together, so a table's copy of the history is its pointers;
//! - the rows are found through an index of pointers, so the room a hash
//!   table leaves empty is that of a pointer and not of a row;
//! - a text many rows carry -- a program's name and path, a rule, an
//!   outbound, a host visited again -- is kept once for all of them
//!   ([`SharedTexts`]). A live row's texts are the Core's own
//!   (`TrafficConnectionSnapshot`).

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use egrio_core::{
    ConnectionTermination, TrafficConnectionProtocol, TrafficConnectionSnapshot,
    TrafficConnectionState,
};

/// Retention guard: history is unbounded by product rule until restart or
/// manual clear, but runaway session churn should degrade to dropping the
/// oldest finished rows, never to unbounded app memory.
const HISTORY_CAP: usize = 5_000;

/// Removals kept for tables to catch up on; a table further behind receives
/// every row again, which costs it a pointer a row.
const REMOVALS_KEPT: usize = 1_024;

/// A row as the history and the tables showing it hold it.
pub type ConnectionRow = Arc<TrafficConnectionSnapshot>;

/// The history's figures without its rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrafficTotals {
    /// Cumulative over every row, live and finished: they move only when
    /// bytes move, and step down when a user clear or the cap drops rows.
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub active_connections: u64,
    /// Distinct named processes across the history; one name at two
    /// executable paths counts twice.
    pub processes: u64,
}

/// Live-only figures and shared row pointers for the activity page, never
/// polluted by retained finished rows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActivityConnectionsSnapshot {
    pub revision: u64,
    pub active_connections: u64,
    pub active_tcp: u64,
    pub active_udp: u64,
    pub active_rows: Vec<ConnectionRow>,
}

/// What changed in the history since the revision a table holds: the rows
/// added or changed and the ids removed or, for a table that holds none or
/// fell behind the removals kept, every row (`full`).
#[derive(Debug, Clone)]
pub struct ConnectionsUpdate {
    pub revision: u64,
    pub full: bool,
    /// Newest connection first.
    pub rows: Vec<ConnectionRow>,
    pub removed: Vec<Arc<str>>,
    pub totals: TrafficTotals,
}

#[derive(Debug)]
struct Entry {
    row: ConnectionRow,
    /// The revision that last changed it.
    changed: u64,
}

/// The texts many rows have in common, each kept once for all the rows that
/// carry it. A row's own texts -- its id, its source port -- are not here.
///
/// A text is kept while something else holds it: a row, a table's copy of
/// one, the Core's session it came from. The others go whenever the set has
/// doubled since they last went, so it stays within twice what is in use.
#[derive(Debug, Default)]
struct SharedTexts {
    kept: HashSet<Arc<str>>,
    /// The size at which the texts nothing else holds are dropped.
    sweep_at: usize,
}

impl SharedTexts {
    /// Below this the set is not worth sweeping.
    const SMALL: usize = 64;

    /// Makes `text` the one kept for its content.
    fn share(&mut self, text: &mut Arc<str>) {
        if let Some(kept) = self.kept.get(&**text) {
            if !Arc::ptr_eq(kept, text) {
                *text = Arc::clone(kept);
            }
            return;
        }
        if self.kept.len() >= self.sweep_at.max(Self::SMALL) {
            self.kept.retain(|kept| Arc::strong_count(kept) > 1);
            self.sweep_at = self.kept.len() * 2;
        }
        self.kept.insert(Arc::clone(text));
    }

    fn share_row(&mut self, row: &mut TrafficConnectionSnapshot) {
        self.share(&mut row.destination);
        self.share(&mut row.outbound);
        for text in [
            &mut row.process_name,
            &mut row.process_path,
            &mut row.client,
            &mut row.host,
            &mut row.rule,
        ]
        .into_iter()
        .flatten()
        {
            self.share(text);
        }
    }

    fn sweep_and_shrink(&mut self) {
        self.kept.retain(|kept| Arc::strong_count(kept) > 1);
        self.kept.shrink_to_fit();
        self.sweep_at = self.kept.len() * 2;
    }
}

/// Incremental totals maintained across row insertions, updates, and removals
/// so every 2s UI poll reads O(1) counters instead of walking 5,000 rows.
#[derive(Debug, Default)]
struct RunningTotals {
    upload_bytes: u64,
    download_bytes: u64,
    active_connections: u64,
    processes: HashMap<(Arc<str>, Option<Arc<str>>), usize>,
}

fn trimmed_process_name(raw: &Option<Arc<str>>) -> Option<Arc<str>> {
    let raw = raw.as_ref()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else if trimmed.len() == raw.len() {
        Some(Arc::clone(raw))
    } else {
        Some(Arc::from(trimmed))
    }
}

impl RunningTotals {
    fn add_row(&mut self, row: &TrafficConnectionSnapshot) {
        self.upload_bytes += row.upload_bytes;
        self.download_bytes += row.download_bytes;
        if row.state == TrafficConnectionState::Active {
            self.active_connections += 1;
        }
        if let Some(name) = trimmed_process_name(&row.process_name) {
            *self
                .processes
                .entry((name, row.process_path.clone()))
                .or_insert(0) += 1;
        }
    }

    fn sub_row(&mut self, row: &TrafficConnectionSnapshot) {
        self.upload_bytes = self.upload_bytes.saturating_sub(row.upload_bytes);
        self.download_bytes = self.download_bytes.saturating_sub(row.download_bytes);
        if row.state == TrafficConnectionState::Active {
            self.active_connections = self.active_connections.saturating_sub(1);
        }
        if let Some(name) = trimmed_process_name(&row.process_name) {
            let key = (name, row.process_path.clone());
            if let Some(count) = self.processes.get_mut(&key) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.processes.remove(&key);
                }
            }
        }
    }

    fn snapshot(&self) -> TrafficTotals {
        TrafficTotals {
            upload_bytes: self.upload_bytes,
            download_bytes: self.download_bytes,
            active_connections: self.active_connections,
            processes: self.processes.len() as u64,
        }
    }
}

#[derive(Debug)]
pub struct ConnectionHistory {
    /// Keyed by connection id, which is the row's own (`core-<gen>-tcp-<id>`
    /// or `core-<gen>-udp-<id>`). If a caller ever reuses an id with a
    /// different opening timestamp, the older record is rekeyed (see
    /// [`Self::absorb`]) so the history keeps both.
    entries: HashMap<Arc<str>, Entry>,
    texts: SharedTexts,
    totals: RunningTotals,
    /// Whether non-active rows are kept in `entries`. True while the main
    /// window is open; false before the window first opens and once it closes,
    /// so tray-only background operation retains only live connections while
    /// still counting rule hits.
    retain_finished: bool,
    /// Where the last poll left off, so the next one receives only the
    /// terminal records it has not seen.
    cursor: egrio_runtime::TelemetryCursor,
    revision: u64,
    /// Ids removed and the revision that removed them, oldest first.
    removed: VecDeque<(u64, Arc<str>)>,
    /// A table at an older revision may have missed a removal no longer kept.
    removals_from: u64,
    /// Connections per rule, by the rule as its profile writes it, per
    /// profile.
    rule_hits: HashMap<String, HashMap<String, u64>>,
}

impl Default for ConnectionHistory {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            texts: SharedTexts::default(),
            totals: RunningTotals::default(),
            retain_finished: true,
            cursor: egrio_runtime::TelemetryCursor::default(),
            revision: 0,
            removed: VecDeque::new(),
            removals_from: 0,
            rule_hits: HashMap::new(),
        }
    }
}

impl ConnectionHistory {
    /// Starts in background mode (`retain_finished == false`), keeping only
    /// active connections until the main window opens.
    pub fn without_finished_retention() -> Self {
        Self {
            retain_finished: false,
            ..Self::default()
        }
    }

    pub fn retain_finished(&self) -> bool {
        self.retain_finished
    }

    /// Toggles retention of non-active rows. Turning retention off immediately
    /// clears every finished row and releases unused shared strings.
    pub fn set_retain_finished(&mut self, retain: bool, now_unix: i64) {
        self.retain_finished = retain;
        if !retain {
            self.clear_finished(now_unix);
        }
    }

    /// Folds one polled snapshot (live rows plus the core finished rings,
    /// every core merged and id-prefixed by the caller) into the ledger.
    ///
    /// Identity is `(id, opened_at_unix)`: an incoming row with a held id
    /// but a different opening instant is a later connection under the same
    /// id, so the held record is rekeyed out of its way instead of being
    /// overwritten. A matching identity always takes the incoming row —
    /// including a real terminal record or Active over an unknown result
    /// caused by a brief gap in observation. A connection counts a hit for
    /// its rule when the history first sees the rule: the Core lists a
    /// connection from the moment it accepts it, before it is routed.
    pub fn absorb(&mut self, connections: Vec<TrafficConnectionSnapshot>, now_unix: i64) {
        let revision = self.revision + 1;
        let mut changed = false;
        let live_ids: HashSet<Arc<str>> = connections
            .iter()
            .filter(|connection| connection.state == TrafficConnectionState::Active)
            .map(|connection| Arc::clone(&connection.id))
            .collect();

        for mut connection in connections {
            let terminal = connection.state != TrafficConnectionState::Active;
            if terminal && !self.retain_finished {
                match self.entries.remove(&*connection.id) {
                    Some(held) if held.row.opened_at_unix == connection.opened_at_unix => {
                        if held.row.rule.is_none() {
                            count_rule_hit(&mut self.rule_hits, &connection);
                        }
                        self.totals.sub_row(&held.row);
                        self.note_removed(revision, Arc::clone(&held.row.id));
                        changed = true;
                    }
                    Some(held) => {
                        self.totals.sub_row(&held.row);
                        self.note_removed(revision, Arc::clone(&held.row.id));
                        count_rule_hit(&mut self.rule_hits, &connection);
                        changed = true;
                    }
                    None => {
                        count_rule_hit(&mut self.rule_hits, &connection);
                    }
                }
                continue;
            }
            match self.entries.get_mut(&*connection.id) {
                Some(held) if *held.row == connection => continue,
                Some(held) if held.row.opened_at_unix == connection.opened_at_unix => {
                    // Never clobber a definite terminal state (such as a user
                    // cancellation) with a stale in-flight Active observation.
                    if connection.state == TrafficConnectionState::Active
                        && !matches!(
                            held.row.state,
                            TrafficConnectionState::Active | TrafficConnectionState::Unknown
                        )
                    {
                        continue;
                    }
                    if held.row.rule.is_none() {
                        count_rule_hit(&mut self.rule_hits, &connection);
                    }
                    // The same connection, moved on: the row takes the new
                    // figures where it is, under the id it is found by.
                    connection.id = Arc::clone(&held.row.id);
                    self.texts.share_row(&mut connection);
                    self.totals.sub_row(&held.row);
                    self.totals.add_row(&connection);
                    match Arc::get_mut(&mut held.row) {
                        Some(row) => *row = connection,
                        // A table holds the row as it was.
                        None => held.row = Arc::new(connection),
                    }
                    held.changed = revision;
                    changed = true;
                    continue;
                }
                Some(_) => {
                    let mut held = self.entries.remove(&*connection.id).expect("held entry");
                    if self.retain_finished {
                        let row = Arc::make_mut(&mut held.row);
                        // The displaced row has no observed terminal result,
                        // and the connection that has its id now must not turn
                        // it into a success.
                        if row.state == TrafficConnectionState::Active {
                            mark_unknown_result(row, now_unix);
                            self.totals.active_connections =
                                self.totals.active_connections.saturating_sub(1);
                        }
                        row.id = format!("{}@{}", row.id, row.opened_at_unix).into();
                        held.changed = revision;
                        self.entries.insert(Arc::clone(&held.row.id), held);
                    } else {
                        self.totals.sub_row(&held.row);
                        self.note_removed(revision, Arc::clone(&held.row.id));
                    }
                }
                None => {}
            }
            count_rule_hit(&mut self.rule_hits, &connection);
            self.texts.share_row(&mut connection);
            self.totals.add_row(&connection);
            changed = true;
            self.entries.insert(
                Arc::clone(&connection.id),
                Entry {
                    row: Arc::new(connection),
                    changed: revision,
                },
            );
        }

        // A row held as active that no longer appears live and got no
        // terminal record (ring overflow, host restart) has an unknown
        // result when retaining finished rows, or is removed immediately
        // when retaining only active rows.
        // Skip scanning up to 5,000 finished entries when all held active rows
        // are already accounted for in `live_ids`.
        if self.totals.active_connections > 0 {
            let accounted = live_ids
                .iter()
                .filter(|id| {
                    self.entries
                        .get(*id)
                        .is_some_and(|entry| entry.row.state == TrafficConnectionState::Active)
                })
                .count() as u64;
            if self.totals.active_connections > accounted {
                if self.retain_finished {
                    for entry in self.entries.values_mut() {
                        if entry.row.state == TrafficConnectionState::Active
                            && !live_ids.contains(&entry.row.id)
                        {
                            mark_unknown_result(Arc::make_mut(&mut entry.row), now_unix);
                            self.totals.active_connections =
                                self.totals.active_connections.saturating_sub(1);
                            entry.changed = revision;
                            changed = true;
                        }
                    }
                } else {
                    let mut vanished = Vec::new();
                    self.entries.retain(|_, entry| {
                        if entry.row.state == TrafficConnectionState::Active
                            && !live_ids.contains(&entry.row.id)
                        {
                            self.totals.sub_row(&entry.row);
                            vanished.push(Arc::clone(&entry.row.id));
                            false
                        } else {
                            true
                        }
                    });
                    for id in vanished {
                        self.note_removed(revision, id);
                        changed = true;
                    }
                }
            }
        }

        if self.retain_finished {
            self.evict_past_the_cap(revision);
        } else {
            let cap = (self.entries.len() * 2).max(64);
            if self.entries.capacity() > cap {
                self.entries.shrink_to(cap);
            }
        }
        if changed {
            self.revision = revision;
        }
    }

    /// Drops the finished rows that closed first until the history is
    /// within its cap, or has no finished row left.
    fn evict_past_the_cap(&mut self, revision: u64) {
        let excess = self.entries.len().saturating_sub(HISTORY_CAP);
        if excess == 0 {
            return;
        }
        let mut finished: Vec<(i64, &Arc<str>)> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.row.state != TrafficConnectionState::Active)
            .map(|(id, entry)| (entry.row.closed_at_unix.unwrap_or(0), id))
            .collect();
        if finished.len() > excess {
            finished.select_nth_unstable(excess - 1);
            finished.truncate(excess);
        }
        let evicted: Vec<Arc<str>> = finished.into_iter().map(|(_, id)| id.clone()).collect();
        for id in evicted {
            if let Some(removed) = self.entries.remove(&id) {
                self.totals.sub_row(&removed.row);
            }
            self.note_removed(revision, id);
        }
    }

    fn note_removed(&mut self, revision: u64, id: Arc<str>) {
        self.removed.push_back((revision, id));
        if self.removed.len() > REMOVALS_KEPT {
            if let Some((dropped, _)) = self.removed.pop_front() {
                self.removals_from = dropped;
            }
        }
    }

    pub fn cursor(&self) -> egrio_runtime::TelemetryCursor {
        self.cursor
    }

    pub fn set_cursor(&mut self, cursor: egrio_runtime::TelemetryCursor) {
        self.cursor = cursor;
    }

    /// What changed since revision `since`; every row when `since` is
    /// `None` or older than the removals kept.
    pub fn changes_since(&self, since: Option<u64>) -> ConnectionsUpdate {
        let since = since.filter(|since| *since <= self.revision && *since >= self.removals_from);
        let (rows, removed) = match since {
            Some(since) if since == self.revision => (Vec::new(), Vec::new()),
            None => (self.rows_where(|_| true), Vec::new()),
            Some(since) => (
                self.rows_where(|entry| entry.changed > since),
                self.removed
                    .iter()
                    .rev()
                    .take_while(|(revision, _)| *revision > since)
                    .map(|(_, id)| id.clone())
                    .collect(),
            ),
        };
        ConnectionsUpdate {
            revision: self.revision,
            full: since.is_none(),
            rows,
            removed,
            totals: self.totals(),
        }
    }

    /// Newest connection first, a deterministic order so the unsorted UI
    /// table does not reshuffle between updates.
    fn rows_where(&self, filter: impl Fn(&Entry) -> bool) -> Vec<ConnectionRow> {
        let mut rows: Vec<ConnectionRow> = self
            .entries
            .values()
            .filter(|entry| filter(entry))
            .map(|entry| Arc::clone(&entry.row))
            .collect();
        rows.sort_unstable_by(|a, b| {
            b.opened_at_unix
                .cmp(&a.opened_at_unix)
                .then_with(|| a.id.cmp(&b.id))
        });
        rows
    }

    pub fn totals(&self) -> TrafficTotals {
        self.totals.snapshot()
    }

    /// Returns active-only connection counts and shared active rows when the
    /// history moved past `since` (`None` in O(1) when unchanged).
    pub fn activity_snapshot(&self, since: Option<u64>) -> Option<ActivityConnectionsSnapshot> {
        if since == Some(self.revision) {
            return None;
        }
        let active_rows =
            self.rows_where(|entry| entry.row.state == TrafficConnectionState::Active);
        let mut active_tcp = 0u64;
        let mut active_udp = 0u64;
        for row in &active_rows {
            match row.protocol {
                TrafficConnectionProtocol::Tcp => active_tcp += 1,
                TrafficConnectionProtocol::Udp => active_udp += 1,
            }
        }
        Some(ActivityConnectionsSnapshot {
            revision: self.revision,
            active_connections: active_rows.len() as u64,
            active_tcp,
            active_udp,
            active_rows,
        })
    }

    /// The user's clear action: drops every non-active row, keeps active
    /// ones, and preserves [`Self::cursor`] so `TelemetryCursor` never
    /// re-delivers already-consumed finished records while still admitting
    /// sub-second new connections in the same Unix second.
    pub fn clear_finished(&mut self, _now_unix: i64) -> usize {
        let finished: Vec<Arc<str>> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.row.state != TrafficConnectionState::Active)
            .map(|(id, _)| id.clone())
            .collect();
        if finished.is_empty() {
            return 0;
        }
        self.revision += 1;
        let removed = finished.len();
        for id in finished {
            if let Some(entry) = self.entries.remove(&id) {
                self.totals.sub_row(&entry.row);
            }
            self.note_removed(self.revision, id);
        }
        // The room of the rows and shared texts that went, not kept for the ones to come.
        self.entries.shrink_to_fit();
        self.texts.sweep_and_shrink();
        removed
    }

    /// Connections per rule of `profile`, since the app started or the user
    /// reset them. A rule is named as its profile writes it, which is how a
    /// connection's row names the rule that routed it, so a count stays with
    /// its rule when the list of rules changes.
    pub fn rule_hits(&self, profile: &str) -> HashMap<String, u64> {
        self.rule_hits.get(profile).cloned().unwrap_or_default()
    }

    pub fn reset_rule_hits(&mut self, profile: &str) {
        self.rule_hits.remove(profile);
    }
}

/// Counts a hit for the rule that routed `connection`, if it has one yet,
/// under `profile`.
fn count_rule_hit(
    rule_hits: &mut HashMap<String, HashMap<String, u64>>,
    connection: &TrafficConnectionSnapshot,
) {
    let (Some(profile), Some(rule)) = (connection.profile_id.as_deref(), &connection.rule) else {
        return;
    };
    if !rule_hits.contains_key(profile) {
        rule_hits.insert(profile.to_string(), HashMap::new());
    }
    let hits = rule_hits.get_mut(profile).expect("the profile's hits");
    match hits.get_mut(&**rule) {
        Some(count) => *count += 1,
        None => {
            hits.insert(rule.to_string(), 1);
        }
    }
}

fn mark_unknown_result(connection: &mut TrafficConnectionSnapshot, observed_at_unix: i64) {
    let termination = ConnectionTermination::Unknown;
    connection.state = TrafficConnectionState::from(&termination);
    connection.termination = Some(termination);
    connection.closed_at_unix = Some(observed_at_unix);
    connection.updated_at_unix = observed_at_unix;
}

#[cfg(test)]
mod tests {
    use super::*;
    use egrio_core::{ConnectionFailureCause, TcpFlowStage, TrafficConnectionProtocol};

    fn row(
        id: &str,
        state: TrafficConnectionState,
        opened_at: i64,
        closed_at: Option<i64>,
    ) -> TrafficConnectionSnapshot {
        let termination = match state {
            TrafficConnectionState::Active => None,
            TrafficConnectionState::Completed => Some(ConnectionTermination::Completed),
            TrafficConnectionState::Failed => Some(ConnectionTermination::Failed {
                stage: TcpFlowStage::Dial,
                cause: ConnectionFailureCause::Message {
                    message: "test failure".into(),
                },
            }),
            TrafficConnectionState::Cancelled => Some(ConnectionTermination::Cancelled),
            TrafficConnectionState::Rejected => Some(ConnectionTermination::RouteRejected),
            TrafficConnectionState::Unknown => Some(ConnectionTermination::Unknown),
        };
        TrafficConnectionSnapshot {
            id: id.into(),
            profile_id: None,
            protocol: TrafficConnectionProtocol::Tcp,
            process_name: None,
            process_path: None,
            client: None,
            source: None,
            destination: "example.com:443".into(),
            host: None,
            rule: None,
            inbound: "tun".into(),
            outbound: "DIRECT".into(),
            egress_interface: None,
            upload_bytes: 0,
            download_bytes: 0,
            opened_at_unix: opened_at,
            updated_at_unix: closed_at.unwrap_or(opened_at),
            state,
            termination,
            closed_at_unix: closed_at,
        }
    }

    fn view(history: &ConnectionHistory) -> Vec<ConnectionRow> {
        history.changes_since(None).rows
    }

    fn ids(connections: &[ConnectionRow]) -> Vec<&str> {
        connections
            .iter()
            .map(|connection| &*connection.id)
            .collect()
    }

    #[test]
    fn totals_sum_every_row_and_count_each_named_process_once() {
        let mut history = ConnectionHistory::default();
        let with = |id, state, closed, process: Option<&str>, bytes: u64| {
            let mut connection = row(id, state, 1, closed);
            connection.process_name = process.map(Into::into);
            connection.upload_bytes = bytes;
            connection.download_bytes = bytes * 10;
            connection
        };
        let mut elsewhere = with(
            "f",
            TrafficConnectionState::Completed,
            Some(2),
            Some("ssh"),
            6,
        );
        elsewhere.process_path = Some("/opt/bin/ssh".into());
        history.absorb(
            vec![
                with("a", TrafficConnectionState::Active, None, Some("curl"), 1),
                with(
                    "b",
                    TrafficConnectionState::Completed,
                    Some(2),
                    Some(" curl "),
                    2,
                ),
                with("c", TrafficConnectionState::Failed, Some(2), Some("ssh"), 3),
                with(
                    "d",
                    TrafficConnectionState::Completed,
                    Some(2),
                    Some(" "),
                    4,
                ),
                with("e", TrafficConnectionState::Completed, Some(2), None, 5),
                elsewhere,
            ],
            3,
        );
        let totals = history.totals();
        assert_eq!((totals.upload_bytes, totals.download_bytes), (21, 210));
        assert_eq!(totals.processes, 3);
        assert_eq!(totals.active_connections, 1);
    }

    #[test]
    fn vanished_active_rows_have_an_unknown_result() {
        let mut history = ConnectionHistory::default();
        history.absorb(
            vec![row("udp-1", TrafficConnectionState::Active, 100, None)],
            100,
        );
        history.absorb(Vec::new(), 130);

        let view = view(&history);
        assert_eq!(view.len(), 1);
        assert_eq!(view[0].state, TrafficConnectionState::Unknown);
        assert!(matches!(
            view[0].termination,
            Some(ConnectionTermination::Unknown)
        ));
        assert_eq!(view[0].closed_at_unix, Some(130));
    }

    #[test]
    fn terminal_ring_records_overwrite_the_live_row() {
        let mut history = ConnectionHistory::default();
        history.absorb(
            vec![row("tcp-1", TrafficConnectionState::Active, 100, None)],
            100,
        );
        history.absorb(
            vec![row("tcp-1", TrafficConnectionState::Failed, 100, Some(101))],
            105,
        );

        let view = view(&history);
        assert_eq!(view.len(), 1);
        assert_eq!(view[0].state, TrafficConnectionState::Failed);
        assert_eq!(view[0].closed_at_unix, Some(101));
    }

    #[test]
    fn a_later_terminal_record_replaces_an_unknown_result() {
        for state in [
            TrafficConnectionState::Completed,
            TrafficConnectionState::Failed,
            TrafficConnectionState::Cancelled,
            TrafficConnectionState::Rejected,
        ] {
            let mut history = ConnectionHistory::default();
            history.absorb(
                vec![row("tcp-1", TrafficConnectionState::Active, 100, None)],
                100,
            );
            history.absorb(Vec::new(), 110);
            assert_eq!(view(&history)[0].state, TrafficConnectionState::Unknown);

            let terminal = row("tcp-1", state, 100, Some(108));
            let reason = terminal.termination.clone();
            history.absorb(vec![terminal], 115);

            let view = view(&history);
            assert_eq!(view.len(), 1);
            assert_eq!(view[0].state, state);
            assert_eq!(view[0].termination, reason);
            assert_eq!(view[0].closed_at_unix, Some(108));
        }
    }

    #[test]
    fn clear_drops_finished_rows_keeps_cursor_and_admits_same_second_connections() {
        let mut history = ConnectionHistory::default();
        let cursor_before = history.cursor();
        history.absorb(
            vec![
                row("tcp-1", TrafficConnectionState::Failed, 100, Some(110)),
                row("tcp-2", TrafficConnectionState::Completed, 100, Some(115)),
                row("tcp-3", TrafficConnectionState::Active, 100, None),
                row("tcp-5", TrafficConnectionState::Cancelled, 100, Some(116)),
                row("tcp-6", TrafficConnectionState::Rejected, 100, Some(117)),
                row("tcp-7", TrafficConnectionState::Unknown, 100, Some(118)),
            ],
            120,
        );

        assert_eq!(history.clear_finished(120), 5);
        assert_eq!(history.cursor(), cursor_before);

        // `TelemetryCursor` advances monotonically in the Core, while a new
        // sub-second connection opening and closing within the exact same Unix
        // second (`120`) as `clear_finished(120)` must still be retained and
        // count its rule hit.
        history.absorb(
            vec![
                row("tcp-3", TrafficConnectionState::Active, 100, None),
                ruled(
                    Some("p"),
                    "tcp-4",
                    TrafficConnectionState::Completed,
                    120,
                    Some(120),
                    Some("MATCH,DIRECT"),
                ),
            ],
            120,
        );

        let view = view(&history);
        assert_eq!(ids(&view), vec!["tcp-4", "tcp-3"]);
        assert_eq!(view[0].state, TrafficConnectionState::Completed);
        assert_eq!(view[1].state, TrafficConnectionState::Active);
        assert_eq!(history.rule_hits("p").get("MATCH,DIRECT"), Some(&1));
    }

    #[test]
    fn a_row_a_clear_kept_takes_the_end_it_had_reached_by_then() {
        let mut history = ConnectionHistory::default();
        history.absorb(
            vec![row("tcp-1", TrafficConnectionState::Active, 100, None)],
            110,
        );

        // It closed at 111 and the clear came at 112, before the poll that
        // brings its terminal record.
        assert_eq!(history.clear_finished(112), 0);
        history.absorb(
            vec![row(
                "tcp-1",
                TrafficConnectionState::Completed,
                100,
                Some(111),
            )],
            113,
        );

        let view = view(&history);
        assert_eq!(ids(&view), vec!["tcp-1"]);
        assert_eq!(view[0].state, TrafficConnectionState::Completed);
        assert_eq!(view[0].closed_at_unix, Some(111));
    }

    #[test]
    fn an_id_that_comes_back_rekeys_the_older_record() {
        let mut history = ConnectionHistory::default();
        history.absorb(
            vec![row(
                "tcp-1",
                TrafficConnectionState::Completed,
                100,
                Some(110),
            )],
            110,
        );
        history.absorb(
            vec![row("tcp-1", TrafficConnectionState::Active, 200, None)],
            200,
        );

        let view = view(&history);
        assert_eq!(view.len(), 2);
        assert_eq!(&*view[0].id, "tcp-1");
        assert_eq!(view[0].state, TrafficConnectionState::Active);
        assert_eq!(&*view[1].id, "tcp-1@100");
        assert_eq!(view[1].state, TrafficConnectionState::Completed);
    }

    #[test]
    fn a_reused_id_retains_the_displaced_active_row_as_unknown() {
        let mut history = ConnectionHistory::default();
        history.absorb(
            vec![row("tcp-1", TrafficConnectionState::Active, 100, None)],
            100,
        );
        history.absorb(
            vec![row("tcp-1", TrafficConnectionState::Active, 200, None)],
            200,
        );

        let view = view(&history);
        assert_eq!(view.len(), 2);
        assert_eq!(&*view[0].id, "tcp-1");
        assert_eq!(view[0].state, TrafficConnectionState::Active);
        assert_eq!(view[0].termination, None);
        assert_eq!(&*view[1].id, "tcp-1@100");
        assert_eq!(view[1].state, TrafficConnectionState::Unknown);
        assert!(matches!(
            view[1].termination,
            Some(ConnectionTermination::Unknown)
        ));
        assert_eq!(view[1].closed_at_unix, Some(200));
    }

    #[test]
    fn a_row_closed_during_a_host_outage_resurrects_when_seen_live_again() {
        let mut history = ConnectionHistory::default();
        history.absorb(
            vec![row("ne-tcp-1", TrafficConnectionState::Active, 100, None)],
            100,
        );
        // Host query fails for one poll: no terminal result was observed.
        history.absorb(Vec::new(), 105);
        assert_eq!(view(&history)[0].state, TrafficConnectionState::Unknown);

        // Host answers again with the same connection still live.
        history.absorb(
            vec![row("ne-tcp-1", TrafficConnectionState::Active, 100, None)],
            110,
        );

        let view = view(&history);
        assert_eq!(view.len(), 1);
        assert_eq!(view[0].state, TrafficConnectionState::Active);
        assert_eq!(view[0].termination, None);
        assert_eq!(view[0].closed_at_unix, None);
    }

    #[test]
    fn history_caps_by_evicting_the_oldest_finished_rows() {
        let mut history = ConnectionHistory::default();
        let rows: Vec<TrafficConnectionSnapshot> = (0..HISTORY_CAP + 10)
            .map(|index| {
                row(
                    &format!("tcp-{index}"),
                    TrafficConnectionState::Completed,
                    index as i64,
                    Some(index as i64 + 1),
                )
            })
            .chain(std::iter::once(row(
                "tcp-live",
                TrafficConnectionState::Active,
                0,
                None,
            )))
            .collect();
        history.absorb(rows, 99_999);

        let update = history.changes_since(Some(0));
        assert_eq!(update.removed.len(), 11);
        assert!(update.removed.contains(&"tcp-0".into()));
        let view = view(&history);
        assert_eq!(view.len(), HISTORY_CAP);
        assert!(view.iter().any(|entry| &*entry.id == "tcp-live"));
        assert!(!view.iter().any(|entry| &*entry.id == "tcp-0"));
    }

    #[test]
    fn a_table_receives_only_what_changed_since_its_revision() {
        let mut history = ConnectionHistory::default();
        let mut live = row("tcp-1", TrafficConnectionState::Active, 100, None);
        let done = row("tcp-2", TrafficConnectionState::Completed, 90, Some(95));
        history.absorb(vec![live.clone(), done.clone()], 100);
        let first = history.changes_since(None);
        assert!(first.full);
        assert_eq!(ids(&first.rows), vec!["tcp-1", "tcp-2"]);

        // The same rows again change nothing.
        history.absorb(vec![live.clone(), done.clone()], 102);
        let idle = history.changes_since(Some(first.revision));
        assert_eq!(idle.revision, first.revision);
        assert!(!idle.full && idle.rows.is_empty() && idle.removed.is_empty());

        live.download_bytes = 4096;
        live.updated_at_unix = 104;
        history.absorb(vec![live, done], 104);
        let moved = history.changes_since(Some(first.revision));
        assert!(!moved.full);
        assert_eq!(ids(&moved.rows), vec!["tcp-1"]);
        assert_eq!(moved.rows[0].download_bytes, 4096);
        assert_eq!(moved.totals.download_bytes, 4096);

        assert_eq!(history.clear_finished(110), 1);
        let cleared = history.changes_since(Some(moved.revision));
        assert!(cleared.rows.is_empty());
        assert_eq!(cleared.removed, vec![Arc::<str>::from("tcp-2")]);
        assert!(
            history.changes_since(Some(cleared.revision + 1)).full,
            "a revision the history never had"
        );
    }

    #[test]
    fn a_table_behind_the_removals_kept_receives_every_row() {
        let mut history = ConnectionHistory::default();
        let behind = history.changes_since(None).revision;
        let batch = HISTORY_CAP - 1;
        for round in 0..=REMOVALS_KEPT / batch {
            let opened = round as i64 * 10;
            history.absorb(
                (0..batch)
                    .map(|index| {
                        row(
                            &format!("tcp-{round}-{index}"),
                            TrafficConnectionState::Completed,
                            opened,
                            Some(opened + 1),
                        )
                    })
                    .collect(),
                opened + 2,
            );
            history.clear_finished(opened + 2);
        }
        history.absorb(
            vec![row("tcp-live", TrafficConnectionState::Active, 1_000, None)],
            1_000,
        );

        let update = history.changes_since(Some(behind));
        assert!(update.full);
        assert_eq!(ids(&update.rows), vec!["tcp-live"]);
        assert!(update.removed.is_empty());
    }

    /// A connection as the Core hands it over: with strings of its own.
    fn of_a_program(
        id: &str,
        state: TrafficConnectionState,
        opened: i64,
    ) -> TrafficConnectionSnapshot {
        let closed = (state != TrafficConnectionState::Active).then_some(opened + 1);
        let mut connection = row(id, state, opened, closed);
        connection.process_name = Some("curl".into());
        connection.process_path = Some("/usr/bin/curl".into());
        connection.host = Some("example.com".into());
        connection.rule = Some("rule-1".into());
        connection.outbound = "Proxy".into();
        connection
    }

    #[test]
    fn rows_and_the_texts_they_have_in_common_are_shared() {
        let mut history = ConnectionHistory::default();
        history.absorb(
            vec![
                of_a_program("a", TrafficConnectionState::Completed, 1),
                of_a_program("b", TrafficConnectionState::Completed, 2),
            ],
            3,
        );
        // A table's rows are the history's own.
        let table = view(&history);
        assert!(Arc::ptr_eq(&table[0], &view(&history)[0]));
        // What both rows say is said once.
        let (a, b) = (&table[1], &table[0]);
        assert_eq!((&*a.id, &*b.id), ("a", "b"));
        assert!(Arc::ptr_eq(&a.outbound, &b.outbound));
        assert!(Arc::ptr_eq(&a.destination, &b.destination));
        for (one, other) in [
            (&a.process_name, &b.process_name),
            (&a.process_path, &b.process_path),
            (&a.host, &b.host),
            (&a.rule, &b.rule),
        ] {
            assert!(Arc::ptr_eq(one.as_ref().unwrap(), other.as_ref().unwrap()));
        }
        // The id a row is found by is the row's own.
        let (key, entry) = history.entries.get_key_value("a").unwrap();
        assert!(Arc::ptr_eq(key, &entry.row.id));
    }

    #[test]
    fn a_row_that_moves_on_keeps_its_place_unless_a_table_holds_it() {
        let mut history = ConnectionHistory::default();
        let live = |bytes: u64| {
            let mut connection = of_a_program("a", TrafficConnectionState::Active, 1);
            connection.download_bytes = bytes;
            connection
        };
        history.absorb(vec![live(0)], 1);
        let place = Arc::as_ptr(&history.entries["a"].row);
        let shared = Arc::as_ptr(&history.entries["a"].row.outbound);

        // Nothing else holds the row: it takes the new figures where it is.
        history.absorb(vec![live(10)], 2);
        let entry = &history.entries["a"];
        assert_eq!(entry.row.download_bytes, 10);
        assert_eq!(Arc::as_ptr(&entry.row), place);
        assert_eq!(Arc::as_ptr(&entry.row.outbound), shared);
        assert!(Arc::ptr_eq(
            history.entries.get_key_value("a").unwrap().0,
            &entry.row.id
        ));

        // A table holds it: the table keeps what it showed until it asks.
        let table = view(&history);
        history.absorb(vec![live(20)], 3);
        assert_eq!(table[0].download_bytes, 10);
        assert_eq!(history.entries["a"].row.download_bytes, 20);
        assert_eq!(view(&history)[0].download_bytes, 20);
        // The same holds for a row whose result was never seen.
        let table = view(&history);
        history.absorb(Vec::new(), 4);
        assert_eq!(table[0].state, TrafficConnectionState::Active);
        assert_eq!(view(&history)[0].state, TrafficConnectionState::Unknown);
    }

    #[test]
    fn the_texts_nothing_carries_any_more_are_dropped() {
        let mut texts = SharedTexts::default();
        let mut carried: Vec<Arc<str>> = Vec::new();
        for index in 0..10_000 {
            let mut text: Arc<str> = format!("text-{index}").into();
            texts.share(&mut text);
            // One text in a hundred stays with a row.
            if index % 100 == 0 {
                carried.push(text);
            }
        }
        assert!(
            texts.kept.len() <= 2 * carried.len() + SharedTexts::SMALL,
            "{} kept for {} carried",
            texts.kept.len(),
            carried.len()
        );
        for text in &carried {
            let mut again: Arc<str> = text.to_string().into();
            texts.share(&mut again);
            assert!(Arc::ptr_eq(&again, text));
        }
    }

    #[test]
    fn rows_that_closed_first_go_first_past_the_cap() {
        let mut history = ConnectionHistory::default();
        // Closed in the reverse of the order they are handed over in.
        let rows = (0..HISTORY_CAP + 3)
            .map(|index| {
                let closed = (HISTORY_CAP + 3 - index) as i64;
                row(
                    &format!("tcp-{index}"),
                    TrafficConnectionState::Completed,
                    0,
                    Some(closed),
                )
            })
            .collect();
        history.absorb(rows, 99_999);
        let mut removed = history.changes_since(Some(0)).removed;
        removed.sort();
        let last = HISTORY_CAP + 2;
        assert_eq!(
            removed,
            [last - 2, last - 1, last]
                .map(|index| Arc::<str>::from(format!("tcp-{index}")))
                .to_vec()
        );
        assert_eq!(history.entries.len(), HISTORY_CAP);
    }

    fn ruled(
        profile: Option<&str>,
        id: &str,
        state: TrafficConnectionState,
        opened_at: i64,
        closed_at: Option<i64>,
        rule: Option<&str>,
    ) -> TrafficConnectionSnapshot {
        let mut connection = row(id, state, opened_at, closed_at);
        connection.profile_id = profile.map(Into::into);
        connection.rule = rule.map(Into::into);
        connection
    }

    #[test]
    fn a_connection_first_seen_before_it_was_routed_counts_its_hit() {
        let mut history = ConnectionHistory::default();
        // The Core lists a connection from the moment it accepts it; the rule
        // comes with the route, which may wait for a name or a process.
        history.absorb(
            vec![ruled(
                Some("a"),
                "tcp-1",
                TrafficConnectionState::Active,
                100,
                None,
                None,
            )],
            100,
        );
        assert!(history.rule_hits("a").is_empty());

        for (state, closed_at, now) in [
            (TrafficConnectionState::Active, None, 102),
            (TrafficConnectionState::Completed, Some(103), 104),
        ] {
            history.absorb(
                vec![ruled(
                    Some("a"),
                    "tcp-1",
                    state,
                    100,
                    closed_at,
                    Some("rule-1"),
                )],
                now,
            );
            assert_eq!(history.rule_hits("a").get("rule-1"), Some(&1));
        }
    }

    #[test]
    fn each_connection_counts_one_hit_for_its_own_profile() {
        let mut history = ConnectionHistory::default();
        history.absorb(
            vec![ruled(
                None,
                "tcp-0",
                TrafficConnectionState::Active,
                90,
                None,
                Some("MATCH,DIRECT"),
            )],
            90,
        );
        assert!(history.rule_hits("a").is_empty(), "no profile, no hits");

        let first = vec![
            ruled(
                Some("a"),
                "tcp-1",
                TrafficConnectionState::Active,
                100,
                None,
                Some("MATCH,DIRECT"),
            ),
            ruled(
                Some("a"),
                "tcp-2",
                TrafficConnectionState::Active,
                100,
                None,
                Some("MATCH,DIRECT"),
            ),
            ruled(
                Some("a"),
                "tcp-3",
                TrafficConnectionState::Active,
                100,
                None,
                Some("rule-1"),
            ),
            ruled(
                Some("a"),
                "tcp-4",
                TrafficConnectionState::Active,
                100,
                None,
                None,
            ),
        ];
        history.absorb(first, 100);
        // Updates and terminal records of the same connections count nothing,
        // and a reused id is a new connection.
        let mut busier = ruled(
            Some("a"),
            "tcp-1",
            TrafficConnectionState::Active,
            100,
            None,
            Some("MATCH,DIRECT"),
        );
        busier.download_bytes = 10;
        history.absorb(
            vec![
                busier,
                ruled(
                    Some("a"),
                    "tcp-2",
                    TrafficConnectionState::Completed,
                    100,
                    Some(101),
                    Some("MATCH,DIRECT"),
                ),
                ruled(
                    Some("a"),
                    "tcp-3",
                    TrafficConnectionState::Active,
                    102,
                    None,
                    Some("rule-1"),
                ),
            ],
            102,
        );
        let hits = history.rule_hits("a");
        assert_eq!(hits.get("MATCH,DIRECT"), Some(&2));
        assert_eq!(hits.get("rule-1"), Some(&2));
        assert_eq!(hits.len(), 2);

        history.absorb(
            vec![ruled(
                Some("b"),
                "tcp-5",
                TrafficConnectionState::Active,
                103,
                None,
                Some("MATCH,DIRECT"),
            )],
            103,
        );
        assert_eq!(history.rule_hits("b").get("MATCH,DIRECT"), Some(&1));
        assert_eq!(history.rule_hits("a").get("MATCH,DIRECT"), Some(&2));

        history.reset_rule_hits("a");
        assert!(history.rule_hits("a").is_empty());
        assert_eq!(history.rule_hits("b").len(), 1);
    }

    #[test]
    fn udp_terminal_records_transition_active_rows_to_completed_and_cancelled() {
        let mut history = ConnectionHistory::default();
        let mut udp_idle = row("core-1-udp-1", TrafficConnectionState::Active, 100, None);
        udp_idle.protocol = TrafficConnectionProtocol::Udp;
        let mut udp_closed = row("core-1-udp-2", TrafficConnectionState::Active, 101, None);
        udp_closed.protocol = TrafficConnectionProtocol::Udp;
        history.absorb(vec![udp_idle, udp_closed], 102);
        assert_eq!(history.totals().active_connections, 2);

        let mut completed = row(
            "core-1-udp-1",
            TrafficConnectionState::Completed,
            100,
            Some(401),
        );
        completed.protocol = TrafficConnectionProtocol::Udp;
        let mut cancelled = row(
            "core-1-udp-2",
            TrafficConnectionState::Cancelled,
            101,
            Some(110),
        );
        cancelled.protocol = TrafficConnectionProtocol::Udp;
        history.absorb(vec![completed, cancelled], 402);

        assert_eq!(history.totals().active_connections, 0);
        let rows = history.changes_since(None).rows;
        let row_idle = rows
            .iter()
            .find(|r| &*r.id == "core-1-udp-1")
            .expect("udp-1 retained");
        assert_eq!(row_idle.state, TrafficConnectionState::Completed);
        assert_eq!(row_idle.termination, Some(ConnectionTermination::Completed));
        assert_eq!(row_idle.closed_at_unix, Some(401));

        let row_closed = rows
            .iter()
            .find(|r| &*r.id == "core-1-udp-2")
            .expect("udp-2 retained");
        assert_eq!(row_closed.state, TrafficConnectionState::Cancelled);
        assert_eq!(
            row_closed.termination,
            Some(ConnectionTermination::Cancelled)
        );
        assert_eq!(row_closed.closed_at_unix, Some(110));
    }

    #[test]
    fn stale_active_snapshot_never_clobbers_terminal_row() {
        let mut history = ConnectionHistory::default();
        let mut udp = row(
            "core-1-udp-stale",
            TrafficConnectionState::Active,
            100,
            None,
        );
        udp.protocol = TrafficConnectionProtocol::Udp;
        udp.upload_bytes = 64;
        history.absorb(vec![udp.clone()], 100);
        assert_eq!(history.totals().active_connections, 1);

        let mut cancelled = row(
            "core-1-udp-stale",
            TrafficConnectionState::Cancelled,
            100,
            Some(101),
        );
        cancelled.protocol = TrafficConnectionProtocol::Udp;
        history.absorb(vec![cancelled], 101);
        assert_eq!(history.totals().active_connections, 0);

        // A stale in-flight snapshot carrying Active for the same opening
        // instant must not revert Cancelled back to Active.
        udp.upload_bytes = 128;
        history.absorb(vec![udp], 102);
        let rows = history.changes_since(None).rows;
        assert_eq!(rows[0].state, TrafficConnectionState::Cancelled);
        assert_eq!(history.totals().active_connections, 0);
    }

    #[test]
    fn disabling_finished_retention_keeps_only_active_rows_and_preserves_rule_hits() {
        let mut history = ConnectionHistory::without_finished_retention();

        let mut live = ruled(
            Some("p"),
            "core-1-tcp-1",
            TrafficConnectionState::Active,
            100,
            None,
            Some("DOMAIN-SUFFIX,a.example,Proxy"),
        );
        live.process_name = Some("browser".into());
        live.download_bytes = 500;

        let short_lived = ruled(
            Some("p"),
            "core-1-tcp-2",
            TrafficConnectionState::Completed,
            100,
            Some(101),
            Some("DOMAIN-SUFFIX,b.example,DIRECT"),
        );

        history.absorb(vec![live, short_lived], 101);
        assert_eq!(ids(&view(&history)), vec!["core-1-tcp-1"]);
        assert_eq!(history.totals().active_connections, 1);
        assert_eq!(history.totals().processes, 1);
        assert_eq!(
            history.rule_hits("p").get("DOMAIN-SUFFIX,a.example,Proxy"),
            Some(&1)
        );
        assert_eq!(
            history.rule_hits("p").get("DOMAIN-SUFFIX,b.example,DIRECT"),
            Some(&1),
            "short-lived finished connections still count rule hits while window is closed"
        );

        // When the active row finishes while retention is off, it leaves the
        // ledger instead of lingering as Completed/Cancelled.
        let ended = ruled(
            Some("p"),
            "core-1-tcp-1",
            TrafficConnectionState::Cancelled,
            100,
            Some(105),
            Some("DOMAIN-SUFFIX,a.example,Proxy"),
        );
        history.absorb(vec![ended], 105);
        assert!(view(&history).is_empty());
        assert_eq!(history.totals().active_connections, 0);
        assert_eq!(history.totals().processes, 0);
        assert_eq!(history.totals().download_bytes, 0);

        // Opening the window re-enables retention; closing it clears finished
        // rows again while keeping active ones.
        history.set_retain_finished(true, 110);
        history.absorb(
            vec![
                row("core-1-tcp-3", TrafficConnectionState::Active, 111, None),
                row(
                    "core-1-tcp-4",
                    TrafficConnectionState::Completed,
                    111,
                    Some(112),
                ),
            ],
            112,
        );
        assert_eq!(view(&history).len(), 2);

        history.set_retain_finished(false, 115);
        assert_eq!(ids(&view(&history)), vec!["core-1-tcp-3"]);
    }

    #[test]
    fn late_rule_across_profile_switch_credits_birth_profile() {
        for retain_finished in [true, false] {
            let mut history = if retain_finished {
                ConnectionHistory::default()
            } else {
                ConnectionHistory::without_finished_retention()
            };
            let a = Some("profile-a");
            let b = Some("profile-b");
            history.absorb(
                vec![
                    ruled(a, "tcp-1", TrafficConnectionState::Active, 100, None, None),
                    ruled(a, "tcp-2", TrafficConnectionState::Active, 100, None, None),
                ],
                100,
            );

            // One poll after the switch also collects an old connection that
            // both opened and ended between polls.
            history.absorb(
                vec![
                    ruled(
                        a,
                        "tcp-1",
                        TrafficConnectionState::Active,
                        100,
                        None,
                        Some("DOMAIN,old.example,ProxyA"),
                    ),
                    ruled(
                        a,
                        "tcp-2",
                        TrafficConnectionState::Completed,
                        100,
                        Some(101),
                        Some("MATCH,ProxyA"),
                    ),
                    ruled(
                        a,
                        "tcp-4",
                        TrafficConnectionState::Completed,
                        100,
                        Some(101),
                        Some("MATCH,ProxyA"),
                    ),
                    ruled(
                        b,
                        "tcp-3",
                        TrafficConnectionState::Active,
                        101,
                        None,
                        Some("MATCH,ProxyB"),
                    ),
                ],
                101,
            );

            let hits_a = history.rule_hits("profile-a");
            assert_eq!(hits_a.get("DOMAIN,old.example,ProxyA"), Some(&1));
            assert_eq!(hits_a.get("MATCH,ProxyA"), Some(&2));

            let hits_b = history.rule_hits("profile-b");
            assert_eq!(hits_b.get("DOMAIN,old.example,ProxyA"), None);
            assert_eq!(hits_b.get("MATCH,ProxyA"), None);
            assert_eq!(hits_b.get("MATCH,ProxyB"), Some(&1));
        }
    }
}
