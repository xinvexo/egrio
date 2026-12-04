//! Session registry: the shadow ledger of live TCP relay
//! sessions.
//!
//! Ownership stays with the session tasks — the registry never owns sockets
//! or buffers. Each task-owned relay registers on entry and holds a
//! [`SessionGuard`]; the guard's `Drop` is the only deregistration path, so
//! "connection leak" and "registry entry leak" are the same observable and
//! the churn gate can assert both at once. Cancellation is a tree:
//! the registry root token (cancelled on device close) parents every
//! session token, and per-session tokens cancel on explicit connection close
//! or policy reroute.
//!
//! UDP flow sessions and packet-bridge TCP sessions keep their existing
//! specialized tables (they are table-owned, not task-owned); the device
//! merges all ledgers at the read surface.

use std::collections::{HashMap, VecDeque};
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use crate::telemetry::{TrafficVolumeCounter, UserTrafficCounters, UserTrafficLedger};

use serde::Serialize;
use tokio_util::sync::CancellationToken;

use crate::egress::{EgressBinding, NetworkChange};
use crate::runtime::EpochMembership;
use crate::status::now_unix;
use crate::ConnectionTermination;

/// Global admission cap on concurrently registered relay sessions. Above it
/// new sessions are refused fail-fast (with a counter and an error the
/// inbound answers with), so a pathological local app cannot grow core state
/// without bound. The local listener additionally holds its own
/// transport-level semaphore in front of the handshake.
pub(crate) const MAX_ACTIVE_SESSIONS: usize = 4096;

/// Lifecycle phase. `Enriching` covers the sniff wait
/// so a session stalled on its first-data budget is attributable at a
/// glance; `HalfClosed` is not observable through `copy_bidirectional` and
/// is deferred until the relay loop owns direction shutdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
#[repr(u8)]
pub enum SessionPhase {
    Accepted = 0,
    Enriching = 1,
    Routing = 2,
    Dialing = 3,
    Established = 4,
}

impl SessionPhase {
    fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::Accepted,
            1 => Self::Enriching,
            2 => Self::Routing,
            3 => Self::Dialing,
            _ => Self::Established,
        }
    }
}

struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> std::fmt::Write for StackBuf<N> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let bytes = s.as_bytes();
        if self.len + bytes.len() > N {
            return Err(std::fmt::Error);
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

fn arc_str_fmt<const N: usize>(args: std::fmt::Arguments<'_>) -> Arc<str> {
    let mut stack = StackBuf::<N> {
        buf: [0; N],
        len: 0,
    };
    if std::fmt::Write::write_fmt(&mut stack, args).is_ok() {
        // SAFETY: `write_str` only copies valid UTF-8 `&str` slices into `buf[..len]`.
        let text = unsafe { std::str::from_utf8_unchecked(&stack.buf[..stack.len]) };
        Arc::from(text)
    } else {
        Arc::from(std::fmt::format(args))
    }
}

/// Per-session mutable metadata isolated from the global `sessions` table lock
/// so steady-state lifecycle stamps (`set_host`, `set_route`, `set_egress`,
/// `record_termination`, and live `SessionProcessSlot::fill`) never contend on
/// the registry-wide `Mutex`.
#[derive(Debug, Default)]
struct SessionMutable {
    /// Authenticated peer identity the acceptor's handshake proved; one
    /// `Arc<str>` per session, shared with UDP flow keys rather than copied.
    user: Option<Arc<str>>,
    process_name: Option<Arc<str>>,
    process_path: Option<Arc<str>>,
    source: Option<Arc<str>>,
    host: Option<Arc<str>>,
    outbound: Option<Arc<str>>,
    matched_rule: Option<Arc<str>>,
    /// Compact non-string inputs needed to reconstruct [`RouteQuestion`]
    /// from the entry's own `Arc<str>` fields during a policy reroute.
    routing: Option<SessionRouting>,
    /// Where the dial's physical socket left the host, stamped by the dial
    /// funnel after the connector returns (empty until then).
    egress: EgressBinding,
    termination: Option<ConnectionTermination>,
    deregistered: bool,
}

impl SessionMutable {
    fn route_question(&self) -> Option<RouteQuestion> {
        let routing = self.routing.as_ref()?;
        let dial_target = crate::target::ConnectTarget {
            host: (&*routing.dial_host).into(),
            port: routing.dial_port,
        };
        let mut input = crate::runtime::tcp_route_match_input(
            &dial_target,
            self.host.as_deref(),
            routing.source,
        );
        input.process_name = self.process_name.as_deref().map(str::to_owned);
        input.process_path = self.process_path.as_deref().map(str::to_owned);
        Some(RouteQuestion {
            input,
            address: routing.address,
            dial_target,
            rule_engine_id: routing.rule_engine_id,
        })
    }
}

/// Per-session byte/lifecycle-phase atomics and uncontended metadata slot
/// shared between the ledger entry and the session's `SessionGuard`.
#[derive(Debug)]
pub(crate) struct SessionMetrics {
    pub(crate) up: AtomicU64,
    pub(crate) down: AtomicU64,
    phase: AtomicU8,
    phase_since_unix: AtomicI64,
    user_traffic: OnceLock<Arc<UserTrafficCounters>>,
    mutable: Mutex<SessionMutable>,
}

impl SessionMetrics {
    fn with_initial(now_unix: i64, user: Option<Arc<str>>, source: Option<Arc<str>>) -> Self {
        Self {
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            phase: AtomicU8::new(SessionPhase::Accepted as u8),
            phase_since_unix: AtomicI64::new(now_unix),
            user_traffic: OnceLock::new(),
            mutable: Mutex::new(SessionMutable {
                user,
                source,
                ..Default::default()
            }),
        }
    }

    fn phase(&self) -> SessionPhase {
        SessionPhase::from_u8(self.phase.load(Ordering::Acquire))
    }

    fn phase_since_unix(&self) -> i64 {
        self.phase_since_unix.load(Ordering::Relaxed)
    }

    fn swap_phase(&self, phase: SessionPhase, now_unix: i64) -> SessionPhase {
        self.phase_since_unix.store(now_unix, Ordering::Relaxed);
        SessionPhase::from_u8(self.phase.swap(phase as u8, Ordering::AcqRel))
    }
}

/// One live session as seen by the ledger; field names line up with
/// `TrafficConnectionSnapshot` so the UI connection table is a projection.
///
/// The strings are the ledger's own, shared rather than copied: a host's
/// poll of the whole table is then a walk of pointers under the ledger lock
/// -- which every admission and teardown also takes -- and the connection
/// table's rows carry the same strings on (`TrafficConnectionSnapshot`).
/// The snapshot walks the table under one lock so each row belongs to the
/// same ledger view; sharing strings avoids allocating copies in that lock.
#[derive(Debug, Clone, Serialize)]
pub struct SessionSnapshot {
    pub id: u64,
    pub profile_id: Option<Arc<str>>,
    #[serde(skip)]
    pub(crate) table_id: Arc<str>,
    pub inbound: &'static str,
    /// Authenticated peer identity on multi-user inbounds;
    /// `None` on local capture inbounds.
    pub user: Option<Arc<str>>,
    pub process_name: Option<Arc<str>>,
    pub process_path: Option<Arc<str>>,
    #[serde(skip)]
    pub(crate) source_ip: Option<std::net::IpAddr>,
    pub source: Option<Arc<str>>,
    pub target: Arc<str>,
    /// Domain the routing decision actually used when the raw target was an
    /// IP: a fake-IP reverse hit or a sniffed SNI/Host.
    pub host: Option<Arc<str>>,
    pub outbound: Option<Arc<str>>,
    pub matched_rule: Option<Arc<str>>,
    /// Physical egress interface index the dial bound to (Windows
    /// `IP_UNICAST_IF`); `None` until the dial funnel stamps it, or when no
    /// guard bound one.
    pub egress_interface: Option<u32>,
    pub phase: SessionPhase,
    pub phase_since_unix: i64,
    pub created_at_unix: i64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct SessionRegistryCounters {
    pub active: u64,
    pub accepted_total: u64,
    pub rejected_total: u64,
    pub killed_total: u64,
    /// Sessions the established-phase budgets reaped (first-upstream-byte
    /// or idle, see `relay.rs`) — kept apart from `killed_total`, which
    /// counts control-plane kills (kill switch, connection cutover).
    pub reaped_total: u64,
    /// Live sessions bucketed by lifecycle phase, from the same locked pass
    /// as `active`: a Dialing pile-up or an Established black-hole cohort
    /// is readable from any host that prints the audit, without cloning
    /// the ledger.
    pub phases: SessionPhaseCounts,
}

/// Per-phase population of the live ledger, in lifecycle order.
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct SessionPhaseCounts {
    pub accepted: u64,
    pub enriching: u64,
    pub routing: u64,
    pub dialing: u64,
    pub established: u64,
}

#[derive(Debug)]
struct SessionEntry {
    table_id: Arc<str>,
    profile_id: Option<Arc<str>>,
    inbound: &'static str,
    source_ip: Option<std::net::IpAddr>,
    target: Arc<str>,
    created_at_unix: i64,
    metrics: Arc<SessionMetrics>,
    cancel: CancellationToken,
    /// The session's place in the route epoch that admitted it, the same one
    /// its task holds, and the ledger is where a policy change reaches it.
    /// Only a session admitted outside a Core -- the ledger's own tests --
    /// has none.
    epoch: Option<Arc<EpochMembership>>,
}

#[derive(Debug, Clone)]
struct SessionRouting {
    source: Option<std::net::SocketAddr>,
    dial_host: Arc<str>,
    dial_port: u16,
    address: Option<crate::rule_engine::RuleAddress>,
    rule_engine_id: u64,
}

/// Borrowed inputs stamped once when routing decides a session's outbound.
pub(crate) struct SessionRoute<'a> {
    pub(crate) outbound: &'a str,
    pub(crate) matched_rule: Option<&'a str>,
    pub(crate) process_name: Option<&'a str>,
    pub(crate) process_path: Option<&'a str>,
    pub(crate) source: Option<std::net::SocketAddr>,
    pub(crate) dial_target: &'a crate::target::ConnectTarget,
    pub(crate) address: Option<crate::rule_engine::RuleAddress>,
    pub(crate) rule_engine_id: u64,
}

/// The question a live session was routed by. A policy change asks it again
/// and resolves the answer through the groups: a session the new policy
/// sends to the same outbound keeps running, and the rest end as the kill
/// switch ends them.
#[derive(Debug, Clone)]
pub(crate) struct RouteQuestion {
    pub(crate) input: crate::RouteMatchInput,
    /// What the name resolved to for the IP rules that asked, exactly as the
    /// decision was given it.
    pub(crate) address: Option<crate::rule_engine::RuleAddress>,
    /// Where the dial went, which resolving a group reads.
    pub(crate) dial_target: crate::target::ConnectTarget,
    /// Monotonic identifier of the `RuleEngine` that originally decided `address`.
    pub(crate) rule_engine_id: u64,
}

/// Cap of the finished-session history ring. Fixed-size by construction, so
/// it is deliberately not part of the bounded-state audit (whose tables must
/// drain to zero); it exists so sub-poll-interval sessions still reach the
/// UI connection history instead of vanishing between two snapshots.
const FINISHED_SESSION_HISTORY: usize = 512;

/// Terminal record of one deregistered session: the last ledger projection
/// plus when and how it ended.
#[derive(Debug, Clone)]
pub struct FinishedSession {
    /// Increases by one per terminal record, so a poller can ask for only
    /// the records it has not seen.
    pub seq: u64,
    pub snapshot: SessionSnapshot,
    pub termination: ConnectionTermination,
    pub closed_at_unix: i64,
}

#[derive(Debug)]
struct RegistryInner {
    /// Parent of every session token; cancelled once on close so the whole
    /// session population unwinds without per-session bookkeeping.
    root: CancellationToken,
    capacity: usize,
    closed: AtomicBool,
    next_id: AtomicU64,
    /// Bounded by `capacity` via admission control; entries leave only
    /// through guard drop, which is what makes the registry a leak detector.
    sessions: Mutex<HashMap<u64, SessionEntry>>,
    /// Ring of the most recent terminal records (see
    /// [`FINISHED_SESSION_HISTORY`]); pushed on deregistration, read by the
    /// connection-history projection.
    finished: Mutex<VecDeque<FinishedSession>>,
    /// The sequence number of the newest terminal record; changes only
    /// under the `finished` mutex.
    finished_seq: AtomicU64,
    /// Monotonic counter bumped on every session admission, metadata update,
    /// phase transition, or deregistration so idle telemetry pollers can skip
    /// snapshotting unchanged tables in O(1).
    revision: AtomicU64,
    active: AtomicU64,
    phases: [AtomicU64; 5],
    accepted_total: AtomicU64,
    completed_total: AtomicU64,
    failed_total: AtomicU64,
    rejected_total: AtomicU64,
    killed_total: AtomicU64,
    reaped_total: AtomicU64,
    /// The device's traffic volume every session's relay also counts into.
    volume: Arc<TrafficVolumeCounter>,
    /// Durable per-user traffic ledger shared across TCP relays and UDP flows.
    user_traffic: Arc<UserTrafficLedger>,
}

/// Cloning shares the ledger (like the other durable session tables).
#[derive(Debug, Clone)]
pub(crate) struct SessionRegistry {
    inner: Arc<RegistryInner>,
}

impl Default for SessionRegistry {
    fn default() -> Self {
        Self::counting_into(Arc::default(), Arc::default())
    }
}

impl SessionRegistry {
    pub(crate) fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Relaxed)
    }

    /// A registry whose sessions' relays also count into `volume` and `user_traffic`.
    pub(crate) fn counting_into(
        volume: Arc<TrafficVolumeCounter>,
        user_traffic: Arc<UserTrafficLedger>,
    ) -> Self {
        Self::with_capacity_counting_into(MAX_ACTIVE_SESSIONS, volume, user_traffic)
    }

    #[cfg(test)]
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self::with_capacity_counting_into(capacity, Arc::default(), Arc::default())
    }

    #[cfg(test)]
    pub(crate) fn user_traffic(&self) -> Vec<crate::PerUserTraffic> {
        self.inner.user_traffic.snapshot()
    }

    pub(crate) fn with_capacity_counting_into(
        capacity: usize,
        volume: Arc<TrafficVolumeCounter>,
        user_traffic: Arc<UserTrafficLedger>,
    ) -> Self {
        Self {
            inner: Arc::new(RegistryInner {
                root: CancellationToken::new(),
                capacity,
                closed: AtomicBool::new(false),
                next_id: AtomicU64::new(1),
                sessions: Mutex::new(HashMap::new()),
                finished: Mutex::new(VecDeque::new()),
                finished_seq: AtomicU64::new(0),
                revision: AtomicU64::new(0),
                active: AtomicU64::new(0),
                phases: std::array::from_fn(|_| AtomicU64::new(0)),
                accepted_total: AtomicU64::new(0),
                completed_total: AtomicU64::new(0),
                failed_total: AtomicU64::new(0),
                rejected_total: AtomicU64::new(0),
                killed_total: AtomicU64::new(0),
                reaped_total: AtomicU64::new(0),
                volume,
                user_traffic,
            }),
        }
    }

    /// Admits and records a new session, or refuses it fail-fast when the
    /// registry is at capacity or the core is closing. The returned guard is
    /// the session's registration: dropping it deregisters.
    #[cfg(any(test, feature = "bench-internals"))]
    pub(crate) fn admit(
        &self,
        inbound: &'static str,
        source: Option<std::net::SocketAddr>,
        target: &str,
        epoch: Option<Arc<EpochMembership>>,
    ) -> Result<SessionGuard, String> {
        self.admit_with_cancel(inbound, source, target, epoch, None, None, None)
    }

    pub(crate) fn admit_with_cancel(
        &self,
        inbound: &'static str,
        source: Option<std::net::SocketAddr>,
        target: &str,
        epoch: Option<Arc<EpochMembership>>,
        user_cancel: Option<&CancellationToken>,
        user: Option<&Arc<str>>,
        profile_id: Option<&Arc<str>>,
    ) -> Result<SessionGuard, String> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err("native core is closed — refusing new session".into());
        }
        let now = now_unix();
        let cancel = match user_cancel {
            Some(token) => token.child_token(),
            None => self.inner.root.child_token(),
        };
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let table_id = arc_str_fmt::<32>(format_args!("tcp-{id}"));
        let source_ip = source.map(|addr| addr.ip().to_canonical());
        let source_str = source.map(|addr| arc_str_fmt::<64>(format_args!("{addr}")));
        let target_str: Arc<str> = Arc::from(target);
        let user_counters = user.map(|name| self.inner.user_traffic.for_user(name));
        let metrics = Arc::new(SessionMetrics::with_initial(now, user.cloned(), source_str));

        {
            let mut sessions = self.inner.sessions.lock().expect("session registry mutex");
            if self.inner.closed.load(Ordering::Relaxed) {
                return Err("native core is closed — refusing new session".into());
            }
            if sessions.len() >= self.inner.capacity {
                drop(sessions);
                self.inner.rejected_total.fetch_add(1, Ordering::Relaxed);
                return Err(format!(
                    "native core session limit {} reached — refusing new session",
                    self.inner.capacity
                ));
            }
            if let Some(counters) = user_counters {
                if metrics.user_traffic.set(Arc::clone(&counters)).is_ok() {
                    counters.open_tcp();
                }
            }
            sessions.insert(
                id,
                SessionEntry {
                    table_id,
                    profile_id: profile_id.cloned(),
                    inbound,
                    source_ip,
                    target: Arc::clone(&target_str),
                    created_at_unix: now,
                    metrics: Arc::clone(&metrics),
                    cancel: cancel.clone(),
                    epoch,
                },
            );
            self.inner.active.fetch_add(1, Ordering::Relaxed);
            self.inner.phases[SessionPhase::Accepted as usize].fetch_add(1, Ordering::Relaxed);
        }
        self.inner.accepted_total.fetch_add(1, Ordering::Relaxed);
        self.inner.revision.fetch_add(1, Ordering::Relaxed);
        self.inner.volume.note_session();

        Ok(SessionGuard {
            registry: self.clone(),
            id,
            target: target_str,
            cancel,
            metrics,
        })
    }

    /// [`Self::admit`] for the ledger tests and benches, which have no route
    /// epoch to put the session in.
    #[cfg(any(test, feature = "bench-internals"))]
    pub(crate) fn register(
        &self,
        inbound: &'static str,
        source: Option<String>,
        target: String,
    ) -> Result<SessionGuard, String> {
        let parsed = source.as_deref().and_then(|s| s.parse().ok());
        let guard = self.admit(inbound, parsed, &target, None)?;
        if parsed.is_none() {
            if let Some(raw) = source {
                let raw = Arc::from(raw);
                guard
                    .metrics
                    .mutable
                    .lock()
                    .expect("session mutable mutex")
                    .source = Some(raw);
                self.inner.revision.fetch_add(1, Ordering::Release);
            }
        }
        Ok(guard)
    }

    pub(crate) fn kill_by_id(&self, id: u64) -> bool {
        let sessions = self.inner.sessions.lock().expect("session registry mutex");
        let killed = sessions.get(&id).is_some_and(|entry| {
            if entry.cancel.is_cancelled() {
                false
            } else {
                entry.cancel.cancel();
                true
            }
        });
        drop(sessions);
        if killed {
            self.inner.killed_total.fetch_add(1, Ordering::Relaxed);
        }
        killed
    }

    /// Network change: cancels every live session whose physical egress the
    /// change took away (see [`NetworkChange::strands`]).
    pub(crate) fn kill_stranded(&self, change: &NetworkChange) -> usize {
        let sessions = self.inner.sessions.lock().expect("session registry mutex");
        let mut killed = 0;
        for entry in sessions.values() {
            if !entry.cancel.is_cancelled() {
                let stranded = {
                    let mutable = entry.metrics.mutable.lock().expect("session mutable mutex");
                    change.strands(&mutable.egress)
                };
                if stranded {
                    entry.cancel.cancel();
                    killed += 1;
                }
            }
        }
        drop(sessions);
        self.inner
            .killed_total
            .fetch_add(killed as u64, Ordering::Relaxed);
        killed
    }

    /// A policy change: ends every live session the new policy would route
    /// somewhere else and gives the rest their place in `epoch`, the route
    /// epoch that policy opened. A session that has not routed yet belongs
    /// to the epoch being left, which cancels it.
    pub(crate) fn reroute(
        &self,
        keeps_route: &dyn Fn(&RouteQuestion, &str) -> bool,
        epoch: &tokio_util::task::TaskTracker,
    ) -> usize {
        let sessions = self.inner.sessions.lock().expect("session registry mutex");
        let mut ended = 0;
        for entry in sessions.values() {
            let kept = {
                let mutable = entry.metrics.mutable.lock().expect("session mutable mutex");
                match (mutable.route_question(), mutable.outbound.as_deref()) {
                    (Some(question), Some(outbound)) => keeps_route(&question, outbound),
                    _ => false,
                }
            };
            if kept {
                if let Some(epoch_membership) = &entry.epoch {
                    epoch_membership.move_to(epoch);
                }
            } else if !entry.cancel.is_cancelled() {
                entry.cancel.cancel();
                ended += 1;
            }
        }
        drop(sessions);
        self.inner
            .killed_total
            .fetch_add(ended as u64, Ordering::Relaxed);
        ended
    }

    pub(crate) fn kill_all(&self) -> usize {
        let sessions = self.inner.sessions.lock().expect("session registry mutex");
        let mut killed = 0;
        for entry in sessions.values() {
            if !entry.cancel.is_cancelled() {
                entry.cancel.cancel();
                killed += 1;
            }
        }
        self.inner
            .killed_total
            .fetch_add(killed as u64, Ordering::Relaxed);
        killed
    }

    /// Device shutdown: refuse new registrations and cancel the root token
    /// (plus any per-user child tokens), which unwinds every live session.
    /// Returns how many live sessions were signalled.
    pub(crate) fn close(&self) -> usize {
        self.inner.closed.store(true, Ordering::Release);
        let sessions = self.inner.sessions.lock().expect("session registry mutex");
        let live = sessions.len();
        for entry in sessions.values() {
            entry.cancel.cancel();
        }
        drop(sessions);
        self.inner.root.cancel();
        live
    }

    pub(crate) fn accepted_total(&self) -> u64 {
        self.inner.accepted_total.load(Ordering::Relaxed)
    }

    pub(crate) fn counters(&self) -> SessionRegistryCounters {
        SessionRegistryCounters {
            active: self.inner.active.load(Ordering::Relaxed),
            accepted_total: self.accepted_total(),
            rejected_total: self.inner.rejected_total.load(Ordering::Relaxed),
            killed_total: self.inner.killed_total.load(Ordering::Relaxed),
            reaped_total: self.inner.reaped_total.load(Ordering::Relaxed),
            phases: SessionPhaseCounts {
                accepted: self.inner.phases[SessionPhase::Accepted as usize]
                    .load(Ordering::Relaxed),
                enriching: self.inner.phases[SessionPhase::Enriching as usize]
                    .load(Ordering::Relaxed),
                routing: self.inner.phases[SessionPhase::Routing as usize].load(Ordering::Relaxed),
                dialing: self.inner.phases[SessionPhase::Dialing as usize].load(Ordering::Relaxed),
                established: self.inner.phases[SessionPhase::Established as usize]
                    .load(Ordering::Relaxed),
            },
        }
    }

    /// Connection-table view; the age distribution (`created_at_unix`,
    /// `phase_since_unix`) doubles as the leak detector for soak audits.
    pub(crate) fn snapshot(&self) -> Vec<SessionSnapshot> {
        let mut snapshots: Vec<SessionSnapshot> = {
            let sessions = self.inner.sessions.lock().expect("session registry mutex");
            sessions
                .iter()
                .map(|(id, entry)| snapshot_entry(*id, entry))
                .collect()
        };
        snapshots.sort_by_key(|snapshot| snapshot.id);
        snapshots
    }

    /// Cumulative observed outcomes, independent of the bounded history ring.
    /// Admission refusal, cancellation, rejection and unknown drops are not
    /// counted as completed work or network failures.
    pub(crate) fn terminal_counts(&self) -> (u64, u64) {
        (
            self.inner.completed_total.load(Ordering::Relaxed),
            self.inner.failed_total.load(Ordering::Relaxed),
        )
    }

    /// Most recent terminal records, oldest first.
    #[cfg(test)]
    pub(crate) fn finished_snapshot(&self) -> Vec<FinishedSession> {
        self.finished_since(0).0
    }

    /// The terminal records newer than `after`, oldest first, and the
    /// sequence number to ask after next time. Records the ring already
    /// dropped are gone.
    pub(crate) fn finished_since(&self, after: u64) -> (Vec<FinishedSession>, u64) {
        let finished = self
            .inner
            .finished
            .lock()
            .expect("session registry finished mutex");
        let newest = self.inner.finished_seq.load(Ordering::Relaxed);
        let records = finished
            .iter()
            .filter(|record| record.seq > after)
            .cloned()
            .collect();
        (records, newest)
    }

    fn deregister(&self, id: u64) {
        let entry = {
            let mut sessions = self.inner.sessions.lock().expect("session registry mutex");
            let Some(entry) = sessions.remove(&id) else {
                return;
            };
            self.inner.active.fetch_sub(1, Ordering::Relaxed);
            let final_phase = entry.metrics.phase();
            self.inner.phases[final_phase as usize].fetch_sub(1, Ordering::Relaxed);
            let shrink_cap = (sessions.len() * 2).max(64);
            if sessions.capacity() > shrink_cap * 2 {
                sessions.shrink_to(shrink_cap);
            }
            entry
        };
        let SessionEntry {
            table_id,
            profile_id,
            inbound,
            source_ip,
            target,
            created_at_unix,
            metrics,
            cancel,
            epoch: _,
        } = entry;
        if let Some(user) = metrics.user_traffic.get() {
            user.close_tcp();
        }
        let closed_at_unix = now_unix();
        let mut mutable = metrics.mutable.lock().expect("session mutable mutex");
        let mut taken = std::mem::take(&mut *mutable);
        mutable.deregistered = true;
        let termination = taken.termination.take().unwrap_or_else(|| {
            if cancel.is_cancelled() {
                ConnectionTermination::Cancelled
            } else {
                ConnectionTermination::Unknown
            }
        });
        match &termination {
            ConnectionTermination::Completed => {
                self.inner.completed_total.fetch_add(1, Ordering::Relaxed);
            }
            ConnectionTermination::Failed { .. } => {
                self.inner.failed_total.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        let snapshot = into_snapshot(
            id,
            table_id,
            profile_id,
            inbound,
            source_ip,
            target,
            created_at_unix,
            &metrics,
            taken,
        );
        // Acquire `finished` before releasing `mutable` so a concurrent
        // `SessionProcessSlot::fill` that observes `deregistered == true` sees
        // the pushed record in `finished` without a gap.
        let mut finished = self
            .inner
            .finished
            .lock()
            .expect("session registry finished mutex");
        drop(mutable);
        if finished.len() >= FINISHED_SESSION_HISTORY {
            finished.pop_front();
        }
        let seq = self.inner.finished_seq.fetch_add(1, Ordering::Relaxed) + 1;
        finished.push_back(FinishedSession {
            seq,
            snapshot,
            termination,
            closed_at_unix,
        });
        self.inner.revision.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn revision(&self) -> u64 {
        self.inner.revision.load(Ordering::Acquire)
    }
}

/// Fills in one session's process after its routing; see
/// [`SessionGuard::process_slot`].
#[derive(Debug)]
pub(crate) struct SessionProcessSlot {
    registry: SessionRegistry,
    id: u64,
    metrics: Arc<SessionMetrics>,
}

impl SessionProcessSlot {
    pub(crate) fn fill(&self, process: &crate::attribution::ProcessInfo) {
        let (name, path): (Option<Arc<str>>, Option<Arc<str>>) = (
            process.name.as_deref().map(Arc::from),
            process.path.as_deref().map(Arc::from),
        );
        if name.is_none() && path.is_none() {
            return;
        }
        let inner = &self.registry.inner;
        {
            let mut mutable = self.metrics.mutable.lock().expect("session mutable mutex");
            if !mutable.deregistered {
                if let Some(name) = name {
                    mutable.process_name = Some(name);
                }
                if let Some(path) = path {
                    mutable.process_path = Some(path);
                }
                drop(mutable);
                inner.revision.fetch_add(1, Ordering::Release);
                return;
            }
        }
        let mut finished = inner
            .finished
            .lock()
            .expect("session registry finished mutex");
        let Some(index) = finished
            .iter()
            .rposition(|record| record.snapshot.id == self.id)
        else {
            return;
        };
        let mut record = finished.remove(index).expect("finished index");
        if let Some(name) = name {
            record.snapshot.process_name = Some(name);
        }
        if let Some(path) = path {
            record.snapshot.process_path = Some(path);
        }
        record.seq = inner.finished_seq.fetch_add(1, Ordering::Relaxed) + 1;
        finished.push_back(record);
        inner.revision.fetch_add(1, Ordering::Release);
    }
}

/// A session's registration. Owned by the session task; drop = deregister,
/// which keeps "task ended" and "ledger entry gone" the same event.
#[derive(Debug)]
pub(crate) struct SessionGuard {
    registry: SessionRegistry,
    id: u64,
    target: Arc<str>,
    cancel: CancellationToken,
    metrics: Arc<SessionMetrics>,
}

impl SessionGuard {
    /// The owner records the primary result before any secondary error reply
    /// or cleanup. Later cancellation must not overwrite an observed failure.
    pub(crate) fn record_termination(&self, termination: ConnectionTermination) {
        self.metrics
            .mutable
            .lock()
            .expect("session mutable mutex")
            .termination
            .get_or_insert(termination);
        self.registry.inner.revision.fetch_add(1, Ordering::Release);
    }

    /// The ledger id, stable for the session's lifetime; diagnostics
    /// (`EGRIO_RELAY_TRACE`) correlate stage lines with connection-table
    /// rows (`tcp-<id>`) through it.
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    /// The session's leaf in the cancellation tree; relay loops select on it.
    pub(crate) fn cancellation(&self) -> CancellationToken {
        self.cancel.clone()
    }

    pub(crate) fn set_phase(&self, phase: SessionPhase) {
        let prev = self.metrics.swap_phase(phase, now_unix());
        if prev != phase {
            self.registry.inner.phases[phase as usize].fetch_add(1, Ordering::Relaxed);
            self.registry.inner.phases[prev as usize].fetch_sub(1, Ordering::Relaxed);
        }
        self.registry.inner.revision.fetch_add(1, Ordering::Release);
    }

    /// Records the authenticated peer identity the acceptor's handshake
    /// proved, attaching this session's byte counters to the durable per-user
    /// ledger.
    #[cfg(test)]
    pub(crate) fn set_user(&self, user: &Arc<str>) {
        let counters = self.registry.inner.user_traffic.for_user(user);
        if self.metrics.user_traffic.set(Arc::clone(&counters)).is_ok() {
            counters.open_tcp();
            let prior_up = self.metrics.up.load(Ordering::Relaxed);
            if prior_up > 0 {
                counters.add_upload(prior_up);
            }
            let prior_down = self.metrics.down.load(Ordering::Relaxed);
            if prior_down > 0 {
                counters.add_download(prior_down);
            }
        }
        let user = Arc::clone(user);
        self.metrics
            .mutable
            .lock()
            .expect("session mutable mutex")
            .user = Some(user);
        self.registry.inner.revision.fetch_add(1, Ordering::Release);
    }

    /// Records the domain the routing decision used for an IP target
    /// (fake-IP reverse hit or sniffed SNI/Host).
    pub(crate) fn set_host(&self, host: &str) {
        let host = Arc::from(host);
        self.metrics
            .mutable
            .lock()
            .expect("session mutable mutex")
            .host = Some(host);
        self.registry.inner.revision.fetch_add(1, Ordering::Release);
    }

    /// Where the session's process goes once a lookup the routing did not
    /// wait for answers, whether the session is still live or has already
    /// moved to the finished-session history ring.
    pub(crate) fn process_slot(&self) -> SessionProcessSlot {
        SessionProcessSlot {
            registry: self.registry.clone(),
            id: self.id,
            metrics: Arc::clone(&self.metrics),
        }
    }

    /// Records the routing decision: the concrete outbound that will be
    /// dialed (kill-switch filter key) or the reject outbound, matched rule,
    /// and process metadata.
    pub(crate) fn set_route(&self, route: SessionRoute<'_>) {
        let outbound = Arc::from(route.outbound);
        let matched_rule = route.matched_rule.map(Arc::from);
        let process_name = route.process_name.map(Arc::from);
        let process_path = route.process_path.map(Arc::from);
        let source = route.source;
        let dial_host_str = route.dial_target.host.as_str();
        let dial_port = route.dial_target.port;
        let address = route.address;
        let rule_engine_id = route.rule_engine_id;
        {
            let mut mutable = self.metrics.mutable.lock().expect("session mutable mutex");
            let dial_host = match mutable.host.as_ref() {
                Some(host) if host.as_ref() == dial_host_str => Arc::clone(host),
                _ => Arc::from(dial_host_str),
            };
            mutable.outbound = Some(outbound);
            mutable.matched_rule = matched_rule;
            if let Some(process_name) = process_name {
                mutable.process_name = Some(process_name);
            }
            if let Some(process_path) = process_path {
                mutable.process_path = Some(process_path);
            }
            mutable.routing = Some(SessionRouting {
                source,
                dial_host,
                dial_port,
                address,
                rule_engine_id,
            });
        }
        self.registry.inner.revision.fetch_add(1, Ordering::Release);
    }

    /// Reconstructs diagnostic context from the per-session slot when an
    /// established relay fails, without taking the global `sessions` lock.
    pub(crate) fn flow_context(&self) -> crate::tcp_flow::TcpFlowContext {
        let mutable = self.metrics.mutable.lock().expect("session mutable mutex");
        let dial_target = mutable
            .routing
            .as_ref()
            .map(|routing| crate::target::authority(&routing.dial_host, routing.dial_port));
        let outbound = mutable.outbound.as_deref().map(str::to_owned);
        crate::tcp_flow::TcpFlowContext {
            session_id: Some(self.id),
            target: self.target.to_string(),
            route_host: mutable.host.as_deref().map(str::to_owned),
            dial_target,
            outbound: outbound.clone(),
            resolved_outbound: outbound,
            matched_rule: mutable.matched_rule.as_deref().map(str::to_owned),
            matched_kind: None,
            matched_payload: None,
        }
    }

    /// Records where the dial's physical socket left the host: the interface
    /// a guard bound it to, if any, and its local address.
    pub(crate) fn set_egress(&self, egress: EgressBinding) {
        self.metrics
            .mutable
            .lock()
            .expect("session mutable mutex")
            .egress = egress;
        self.registry.inner.revision.fetch_add(1, Ordering::Release);
    }

    /// The session's live relay byte counters, shared with the ledger: the
    /// relay's counting wrapper streams into them as IO completes, so
    /// snapshots show real totals mid-flight and the established-phase
    /// budget watcher reads the same values.
    pub(crate) fn byte_counters(&self) -> SessionByteCounters {
        SessionByteCounters {
            metrics: Arc::clone(&self.metrics),
            volume: Arc::clone(&self.registry.inner.volume),
        }
    }

    /// Counts one established-phase budget reap (`relay.rs`); the reaping
    /// relay task returns right after, and its guard drop deregisters.
    pub(crate) fn record_budget_reap(&self) {
        self.registry
            .inner
            .reaped_total
            .fetch_add(1, Ordering::Relaxed);
    }
}

/// Upload/download counters shared between one session's ledger entry and
/// its relay task (upload = client→upstream); every add also counts into
/// the device's traffic volume.
#[derive(Debug, Clone)]
pub(crate) struct SessionByteCounters {
    metrics: Arc<SessionMetrics>,
    volume: Arc<TrafficVolumeCounter>,
}

impl Deref for SessionByteCounters {
    type Target = SessionMetrics;

    fn deref(&self) -> &Self::Target {
        &self.metrics
    }
}

impl SessionByteCounters {
    pub(crate) fn add_up(&self, bytes: u64) {
        self.metrics.up.fetch_add(bytes, Ordering::Relaxed);
        if let Some(user) = self.metrics.user_traffic.get() {
            user.add_upload(bytes);
        }
        self.volume.add_upload(bytes);
    }

    pub(crate) fn add_down(&self, bytes: u64) {
        self.metrics.down.fetch_add(bytes, Ordering::Relaxed);
        if let Some(user) = self.metrics.user_traffic.get() {
            user.add_download(bytes);
        }
        self.volume.add_download(bytes);
    }
}

/// Moves an owned ledger entry directly into its terminal `SessionSnapshot`
/// without atomic reference-count clones on its `Arc<str>` fields.
#[allow(clippy::too_many_arguments)]
fn into_snapshot(
    id: u64,
    table_id: Arc<str>,
    profile_id: Option<Arc<str>>,
    inbound: &'static str,
    source_ip: Option<std::net::IpAddr>,
    target: Arc<str>,
    created_at_unix: i64,
    metrics: &SessionMetrics,
    mutable: SessionMutable,
) -> SessionSnapshot {
    let phase = metrics.phase();
    let phase_since_unix = metrics.phase_since_unix();
    let upload_bytes = metrics.up.load(Ordering::Relaxed);
    let download_bytes = metrics.down.load(Ordering::Relaxed);
    SessionSnapshot {
        id,
        table_id,
        profile_id,
        inbound,
        user: mutable.user,
        process_name: mutable.process_name,
        process_path: mutable.process_path,
        source_ip,
        source: mutable.source,
        target,
        host: mutable.host,
        outbound: mutable.outbound,
        matched_rule: mutable.matched_rule,
        egress_interface: mutable.egress.interface_index,
        phase,
        phase_since_unix,
        created_at_unix,
        upload_bytes,
        download_bytes,
    }
}

/// The ledger entry → snapshot projection shared by every read surface.
fn snapshot_entry(id: u64, entry: &SessionEntry) -> SessionSnapshot {
    let mutable = entry.metrics.mutable.lock().expect("session mutable mutex");
    SessionSnapshot {
        id,
        table_id: Arc::clone(&entry.table_id),
        profile_id: entry.profile_id.clone(),
        inbound: entry.inbound,
        user: mutable.user.clone(),
        process_name: mutable.process_name.clone(),
        process_path: mutable.process_path.clone(),
        source_ip: entry.source_ip,
        source: mutable.source.clone(),
        target: entry.target.clone(),
        host: mutable.host.clone(),
        outbound: mutable.outbound.clone(),
        matched_rule: mutable.matched_rule.clone(),
        egress_interface: mutable.egress.interface_index,
        phase: entry.metrics.phase(),
        phase_since_unix: entry.metrics.phase_since_unix(),
        created_at_unix: entry.created_at_unix,
        upload_bytes: entry.metrics.up.load(Ordering::Relaxed),
        download_bytes: entry.metrics.down.load(Ordering::Relaxed),
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.registry.deregister(self.id);
    }
}

/// Bench-only handle over the crate-internal session registry
/// (`--features bench-internals`): measures one relay session's full ledger
/// lifecycle — admission + register, phase/route stamps, deregistration via
/// guard drop — which is the per-session coarse-mutex cost the sharding
/// follow-up is gated on.
#[cfg(feature = "bench-internals")]
pub mod bench {
    use std::sync::{Arc, Mutex};

    use super::{SessionGuard, SessionPhase, SessionRegistry, SessionRoute};

    /// Cloning shares the underlying ledger, like the production handle.
    #[derive(Clone, Default)]
    pub struct BenchSessionRegistry {
        registry: SessionRegistry,
        /// Guards held resident so admission churn is measured against a
        /// populated ledger: a public server's cap check runs against many
        /// live sessions, not an empty table.
        resident: Arc<Mutex<Vec<SessionGuard>>>,
    }

    impl BenchSessionRegistry {
        pub fn new() -> Self {
            Self::default()
        }

        /// Admits and holds `count` sessions resident, so a later
        /// [`Self::session_roundtrip`] measures admission and teardown against
        /// that standing load. The guards drop with the bench registry.
        pub fn populate(&self, count: usize) {
            let mut resident = self.resident.lock().expect("bench resident guards");
            for index in 0..count {
                let guard = self
                    .registry
                    .register(
                        "bench",
                        Some("127.0.0.1:52000".into()),
                        format!("203.0.113.{}:443", index % 256),
                    )
                    .expect("bench registry admission");
                resident.push(guard);
            }
        }

        /// The connection table as a host polls it: one row per live
        /// session, built under the same ledger lock every admission and
        /// teardown takes.
        pub fn snapshot(&self) -> usize {
            self.registry.snapshot().len()
        }

        /// One TCP relay session's ledger lifecycle as the dispatcher drives
        /// it (register → Routing → route stamp → Established → drop). The
        /// per-session strings are allocated inside, as production does.
        pub fn session_roundtrip(&self) {
            let guard = self
                .registry
                .register(
                    "bench",
                    Some("127.0.0.1:52000".into()),
                    "203.0.113.9:443".into(),
                )
                .expect("bench registry admission");
            guard.set_phase(SessionPhase::Routing);
            guard.set_route(SessionRoute {
                outbound: "DIRECT",
                matched_rule: Some("bench-rule"),
                process_name: None,
                process_path: None,
                source: None,
                dial_target: &crate::target::ConnectTarget {
                    host: "bench.example".into(),
                    port: 443,
                },
                address: None,
                rule_engine_id: 0,
            });
            guard.set_phase(SessionPhase::Established);
            guard.record_termination(crate::ConnectionTermination::Completed);
        }

        pub fn active(&self) -> u64 {
            self.registry.counters().active
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_route(guard: &SessionGuard, outbound: &str, matched_rule: Option<&str>) {
        guard.set_route(SessionRoute {
            outbound,
            matched_rule,
            process_name: Some("Google Chrome"),
            process_path: Some("/Applications/Google Chrome.app"),
            source: None,
            dial_target: &crate::target::ConnectTarget {
                host: "a.example".into(),
                port: 443,
            },
            address: None,
            rule_engine_id: 0,
        });
    }

    #[test]
    fn admission_rejects_at_capacity_and_readmits_after_drop() {
        let registry = SessionRegistry::with_capacity(2);
        let first = registry
            .register("test", None, "a.example:443".into())
            .expect("first admitted");
        let _second = registry
            .register("test", None, "b.example:443".into())
            .expect("second admitted");

        let refused = registry
            .register("test", None, "c.example:443".into())
            .expect_err("third refused fail-fast");
        assert!(refused.contains("session limit 2 reached"), "{refused}");
        let counters = registry.counters();
        assert_eq!(counters.active, 2);
        assert_eq!(counters.accepted_total, 2);
        assert_eq!(counters.rejected_total, 1);

        drop(first);
        let _readmitted = registry
            .register("test", None, "c.example:443".into())
            .expect("slot freed by guard drop readmits");
        assert_eq!(registry.counters().active, 2);
    }

    #[test]
    fn guard_drop_is_the_only_deregistration_path() {
        let registry = SessionRegistry::with_capacity(8);
        let guard = registry
            .register(
                "test",
                Some("127.0.0.1:5000".into()),
                "a.example:443".into(),
            )
            .expect("registered");
        assert_eq!(registry.counters().active, 1);

        set_route(&guard, "NodeA", Some("rule-1"));
        guard.set_egress(EgressBinding::bound(7));
        guard.set_phase(SessionPhase::Established);
        let counters = guard.byte_counters();
        counters.up.store(100, Ordering::Relaxed);
        counters.down.store(200, Ordering::Relaxed);

        let snapshot = registry.snapshot();
        assert_eq!(snapshot.len(), 1);
        let session = &snapshot[0];
        assert_eq!(session.inbound, "test");
        assert_eq!(session.egress_interface, Some(7));
        assert_eq!(session.process_name.as_deref(), Some("Google Chrome"));
        assert_eq!(
            session.process_path.as_deref(),
            Some("/Applications/Google Chrome.app")
        );
        assert_eq!(session.source.as_deref(), Some("127.0.0.1:5000"));
        assert_eq!(&*session.target, "a.example:443");
        assert_eq!(session.outbound.as_deref(), Some("NodeA"));
        assert_eq!(session.matched_rule.as_deref(), Some("rule-1"));
        assert_eq!(session.phase, SessionPhase::Established);
        assert_eq!(session.upload_bytes, 100);
        assert_eq!(session.download_bytes, 200);

        drop(guard);
        assert_eq!(registry.counters().active, 0);
        assert!(registry.snapshot().is_empty(), "drop deregisters");
    }

    #[test]
    fn kill_by_id_cancels_only_the_matching_session_once() {
        let registry = SessionRegistry::with_capacity(8);
        let first = registry
            .register("test", None, "a.example:443".into())
            .expect("registered");
        let second = registry
            .register("test", None, "b.example:443".into())
            .expect("registered");

        assert!(registry.kill_by_id(first.id()));
        assert!(!registry.kill_by_id(first.id()));
        assert!(!registry.kill_by_id(999_999));
        assert!(first.cancellation().is_cancelled());
        assert!(!second.cancellation().is_cancelled());
        assert_eq!(registry.counters().killed_total, 1);
    }

    #[test]
    fn a_network_change_kills_only_the_sessions_it_stranded() {
        let registry = SessionRegistry::with_capacity(8);
        let egress = |interface: u32, local: &str| EgressBinding {
            interface_index: Some(interface),
            local_address: Some(local.parse().unwrap()),
        };
        let wired = registry
            .register("test", None, "a.example:443".into())
            .expect("registered");
        wired.set_egress(egress(2, "192.0.2.10"));
        let wifi = registry
            .register("test", None, "b.example:443".into())
            .expect("registered");
        wifi.set_egress(egress(3, "198.51.100.20"));
        let dialing = registry
            .register("test", None, "c.example:443".into())
            .expect("registered");
        let before = crate::egress::EgressNetwork {
            addresses: vec![
                (2, "192.0.2.10".parse().unwrap()),
                (3, "198.51.100.20".parse().unwrap()),
            ],
            ..Default::default()
        };
        let after = crate::egress::EgressNetwork {
            addresses: vec![(3, "198.51.100.20".parse().unwrap())],
            ..Default::default()
        };

        let killed = registry.kill_stranded(&NetworkChange::between(&before, &after));

        assert_eq!(killed, 1);
        assert!(wired.cancellation().is_cancelled());
        assert!(!wifi.cancellation().is_cancelled());
        assert!(!dialing.cancellation().is_cancelled());
        assert_eq!(registry.counters().killed_total, 1);
    }

    #[test]
    fn budget_reaps_count_separately_from_kills() {
        let registry = SessionRegistry::with_capacity(8);
        let guard = registry
            .register("test", None, "a.example:443".into())
            .expect("registered");

        guard.record_budget_reap();

        let counters = registry.counters();
        assert_eq!(counters.reaped_total, 1);
        assert_eq!(counters.killed_total, 0);
    }

    #[test]
    fn counters_bucket_live_sessions_by_phase() {
        let registry = SessionRegistry::with_capacity(8);
        let accepted = registry
            .register("test", None, "a.example:443".into())
            .expect("registered");
        let dialing = registry
            .register("test", None, "b.example:443".into())
            .expect("registered");
        dialing.set_phase(SessionPhase::Dialing);
        let established = registry
            .register("test", None, "c.example:443".into())
            .expect("registered");
        established.set_phase(SessionPhase::Established);

        let phases = registry.counters().phases;

        assert_eq!(phases.accepted, 1);
        assert_eq!(phases.dialing, 1);
        assert_eq!(phases.established, 1);
        assert_eq!(phases.enriching + phases.routing, 0);
        drop(accepted);
        assert_eq!(registry.counters().phases.accepted, 0);
    }

    #[test]
    fn close_cancels_the_whole_tree_and_refuses_new_sessions() {
        let registry = SessionRegistry::with_capacity(8);
        let first = registry
            .register("test", None, "a.example:443".into())
            .expect("registered");
        let second = registry
            .register("test", None, "b.example:443".into())
            .expect("registered");

        let signalled = registry.close();

        assert_eq!(signalled, 2);
        assert!(
            first.cancellation().is_cancelled(),
            "root cancel reaches leaves"
        );
        assert!(second.cancellation().is_cancelled());
        let refused = registry
            .register("test", None, "c.example:443".into())
            .expect_err("closed registry refuses");
        assert!(refused.contains("closed"), "{refused}");
        // Sessions registered before close would also see cancellation
        // through tokens created later from the same root.
        assert!(registry.inner.root.child_token().is_cancelled());
    }

    #[test]
    fn explicit_termination_wins_over_phase_bytes_and_later_cancellation() {
        use crate::{ConnectionFailureCause, TcpFlowStage};
        let registry = SessionRegistry::with_capacity(8);
        let failure = ConnectionTermination::Failed {
            stage: TcpFlowStage::Relay,
            cause: ConnectionFailureCause::Message {
                message: "upstream failed".into(),
            },
        };
        let served = registry
            .register("test", None, "served.example:443".into())
            .unwrap();
        served.set_phase(SessionPhase::Established);
        served.byte_counters().down.store(2000, Ordering::Relaxed);
        served.record_termination(failure.clone());
        served.record_termination(ConnectionTermination::Completed);
        registry.kill_all();
        drop(served);

        let empty = registry
            .register("test", None, "empty.example:443".into())
            .unwrap();
        empty.record_termination(ConnectionTermination::Completed);
        drop(empty);

        let denied = registry
            .register("test", None, "denied.example:443".into())
            .unwrap();
        denied.set_phase(SessionPhase::Dialing);
        denied.record_termination(ConnectionTermination::PolicyRejected {
            reason: crate::egress::EgressPolicyRejection::UnresolvedIpv6Scope,
        });
        drop(denied);
        let finished = registry.finished_snapshot();
        assert_eq!(finished[0].termination, failure);
        assert_eq!(finished[0].snapshot.download_bytes, 2000);
        assert_eq!(finished[1].termination, ConnectionTermination::Completed);
        assert!(matches!(
            finished[2].termination,
            ConnectionTermination::PolicyRejected { .. }
        ));
        assert_eq!(registry.terminal_counts(), (1, 1));
        assert!(finished
            .iter()
            .all(|record| record.closed_at_unix >= record.snapshot.created_at_unix));
    }

    #[test]
    fn session_bytes_count_into_a_volume_that_outlives_the_sessions() {
        let volume = Arc::new(TrafficVolumeCounter::default());
        let registry = SessionRegistry::counting_into(Arc::clone(&volume), Arc::default());
        let first = registry
            .register("test", None, "first.example:443".into())
            .unwrap();
        first.byte_counters().add_up(100);
        first.byte_counters().add_down(2000);
        drop(first);
        let second = registry
            .register("test", None, "second.example:443".into())
            .unwrap();
        second.byte_counters().add_down(500);

        assert_eq!(registry.snapshot()[0].download_bytes, 500);
        assert_eq!(
            volume.volume(),
            crate::TrafficVolume {
                upload_bytes: 100,
                download_bytes: 2500,
            }
        );
    }

    #[test]
    fn unreported_drop_is_unknown_unless_the_owner_was_cancelled() {
        let registry = SessionRegistry::with_capacity(8);
        let unknown = registry
            .register("test", None, "unknown.example:443".into())
            .unwrap();
        unknown.set_phase(SessionPhase::Established);
        unknown.byte_counters().down.store(2000, Ordering::Relaxed);
        drop(unknown);
        let cancelled = registry
            .register("test", None, "cancelled.example:443".into())
            .unwrap();
        cancelled.set_phase(SessionPhase::Dialing);
        registry.kill_all();
        drop(cancelled);
        let finished = registry.finished_snapshot();
        assert_eq!(finished[0].termination, ConnectionTermination::Unknown);
        assert_eq!(finished[1].termination, ConnectionTermination::Cancelled);
        assert_eq!(registry.terminal_counts(), (0, 0));
    }

    #[test]
    fn a_poller_receives_each_terminal_record_once() {
        let registry = SessionRegistry::with_capacity(8);
        let finish = |target: &str| {
            drop(
                registry
                    .register("test", None, target.into())
                    .expect("registered"),
            );
        };
        finish("a.example:443");
        finish("b.example:443");
        let (first, cursor) = registry.finished_since(0);
        assert_eq!(first.len(), 2);
        assert_eq!(cursor, 2);
        let (none, unchanged) = registry.finished_since(cursor);
        assert!(none.is_empty());
        assert_eq!(unchanged, cursor);
        finish("c.example:443");
        let (next, cursor) = registry.finished_since(cursor);
        assert_eq!(next.len(), 1);
        assert_eq!(&*next[0].snapshot.target, "c.example:443");
        assert_eq!(cursor, 3);
    }

    #[test]
    fn finished_ring_is_bounded_and_keeps_the_newest_records() {
        let registry = SessionRegistry::with_capacity(8);
        for index in 0..(FINISHED_SESSION_HISTORY + 10) {
            let session = registry
                .register("test", None, format!("target-{index}.example:443"))
                .expect("registered");
            drop(session);
        }

        let finished = registry.finished_snapshot();
        assert_eq!(finished.len(), FINISHED_SESSION_HISTORY);
        assert_eq!(
            &*finished.last().expect("newest record").snapshot.target,
            format!("target-{}.example:443", FINISHED_SESSION_HISTORY + 9)
        );
    }

    #[test]
    fn late_process_attribution_is_seen_by_reroute() {
        let registry = SessionRegistry::with_capacity(8);
        let session = registry
            .register("tun", None, "example.com:443".into())
            .expect("registered");
        session.set_route(SessionRoute {
            outbound: "DIRECT",
            matched_rule: Some("FINAL"),
            process_name: None,
            process_path: None,
            source: None,
            dial_target: &crate::target::ConnectTarget {
                host: "example.com".into(),
                port: 443,
            },
            address: None,
            rule_engine_id: 0,
        });
        session
            .process_slot()
            .fill(&crate::attribution::ProcessInfo {
                name: Some("curl".into()),
                path: Some("/usr/bin/curl".into()),
            });

        let epoch = tokio_util::task::TaskTracker::new();
        let seen = std::sync::Mutex::new(None);
        let killed = registry.reroute(
            &|question, _| {
                *seen.lock().unwrap() = Some((
                    question.input.process_name.clone(),
                    question.input.process_path.clone(),
                ));
                question.input.process_name.as_deref() != Some("curl")
            },
            &epoch,
        );
        assert_eq!(
            *seen.lock().unwrap(),
            Some((Some("curl".into()), Some("/usr/bin/curl".into())))
        );
        assert_eq!(killed, 1);
        assert!(session.cancel.is_cancelled());
    }

    #[test]
    fn late_process_attribution_updates_a_finished_session_after_cursor() {
        let registry = SessionRegistry::with_capacity(8);
        let session = registry
            .register("tun", None, "ads.example:443".into())
            .expect("registered");
        session.record_termination(ConnectionTermination::RouteRejected);
        let slot = session.process_slot();
        drop(session);

        let (initial, cursor) = registry.finished_since(0);
        assert_eq!(initial.len(), 1);
        assert_eq!(initial[0].snapshot.process_name, None);

        slot.fill(&crate::attribution::ProcessInfo {
            name: Some("Chrome".into()),
            path: Some("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".into()),
        });

        let (updated, next_cursor) = registry.finished_since(cursor);
        assert_eq!(updated.len(), 1);
        assert!(next_cursor > cursor);
        assert_eq!(updated[0].snapshot.process_name.as_deref(), Some("Chrome"));
        assert_eq!(updated[0].termination, ConnectionTermination::RouteRejected);
        assert_eq!(registry.finished_snapshot().len(), 1);
    }
}
