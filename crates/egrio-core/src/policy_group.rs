//! Policy-group runtime: compiled group topology, durable
//! selector/health state, dial-time group resolution, and health-probe
//! planning.
//!
//! Groups are virtual outbounds. The snapshot keeps them as a name graph and
//! every dial resolves the routed name to a concrete outbound at that moment,
//! so a group's answer reflects live health and the user's selection instead
//! of a value frozen at compile time. Health state lives outside the snapshot
//! (in [`GroupStateTable`]) because it must survive profile hot swaps.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::sync::Notify;

use crate::outbound::OutboundTable;
use crate::profile::{PolicyGroupKind, RuntimeProfile};
use crate::target::ConnectTarget;

/// Consecutive failures, of dials and of probes, before a proxy outbound is
/// ejected (HAProxy-style "fall" threshold).
pub(crate) const OUTBOUND_FALL_THRESHOLD: u32 = 3;
/// Consecutive successes that put an ejected outbound in good standing
/// again (HAProxy-style "rise" threshold). The first brings it back into
/// group resolution; until the last, one failure ejects it again.
pub(crate) const OUTBOUND_RISE_THRESHOLD: u32 = 2;
/// How long after an ejection the probe loop tests the outbound again; see
/// [`retest_delay`].
const OUTBOUND_RETEST: Duration = Duration::from_secs(30);
/// The longest the probe loop waits between two tests of an ejected
/// outbound.
const OUTBOUND_RETEST_MAX: Duration = Duration::from_secs(300);
/// Hard cap on group-resolution recursion, over and above path cycle
/// detection, so a pathological profile cannot exhaust the stack.
pub(crate) const MAX_GROUP_RESOLVE_DEPTH: usize = 64;
/// UrlTest debounce: the current pick is kept unless a competitor's EWMA
/// beats it by more than this margin, so two nodes trading a few
/// milliseconds do not flap the group choice.
pub(crate) const URL_TEST_TOLERANCE_MICROS: u64 = 30_000;
/// Probe period for groups that do not declare `interval_seconds`.
pub(crate) const DEFAULT_PROBE_INTERVAL_SECS: u64 = 300;
/// Probe URL for groups that do not declare `test_url`.
pub const DEFAULT_PROBE_TEST_URL: &str = "http://www.gstatic.com/generate_204";
/// Whole-probe budget (dial + handshake + first response byte).
pub(crate) const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// How long the probe loop waits before it tests an ejected outbound again,
/// which has failed `retests` tests since it was ejected: twice as long
/// after each one, so a node that stays dead costs ever fewer probes.
pub(crate) fn retest_delay(retests: u32) -> Duration {
    OUTBOUND_RETEST
        .saturating_mul(1_u32.checked_shl(retests).unwrap_or(u32::MAX))
        .min(OUTBOUND_RETEST_MAX)
}

/// Compiled policy-group topology: declared member order is preserved and
/// drives Fallback priority and tie-breaks. Immutable once compiled into a
/// snapshot.
#[derive(Debug, Clone)]
pub(crate) struct CompiledPolicyGroup {
    pub(crate) kind: PolicyGroupKind,
    pub(crate) members: Arc<[String]>,
    pub(crate) interval_seconds: Option<u64>,
    pub(crate) test_url: Option<String>,
    /// The profile-carried initial selection for Select groups; the durable
    /// selection in [`GroupStateTable`] takes precedence once set.
    pub(crate) selected: Option<String>,
    /// The compilation the group is of: the groups of one snapshot share
    /// it, and no other compilation in the process has it. It is how the
    /// state every snapshot shares tells whose groups an answer it keeps is
    /// for.
    topology: u64,
}

/// A number for one compilation of groups.
fn next_topology() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

pub(crate) fn compile_policy_groups(
    profile: &RuntimeProfile,
) -> HashMap<String, CompiledPolicyGroup> {
    let topology = next_topology();
    profile
        .groups
        .iter()
        .map(|group| {
            (
                group.name.clone(),
                CompiledPolicyGroup {
                    kind: group.kind.clone(),
                    members: group.members.clone(),
                    interval_seconds: group.interval_seconds,
                    test_url: group.test_url.clone(),
                    selected: group.selected.clone(),
                    topology,
                },
            )
        })
        .collect()
}

/// Durable group runtime state: the user's persistent selector choices,
/// UrlTest sticky picks, and per-outbound health. It belongs to one profile
/// and survives the swaps to other versions of it, so a profile re-apply
/// neither forgets the user's selection nor amnesties a dead node; a swap to
/// another profile starts it over
/// ([`GroupStateTable::reset_for_another_profile`]). Cloning shares the
/// underlying table.
///
/// Bounds: every key is a group or outbound name from a compiled profile;
/// [`GroupStateTable::prune_unknown`] runs on each swap that keeps the
/// table, so it stays bounded by the live profile instead of accumulating
/// names across its edits.
#[derive(Debug, Clone, Default)]
pub(crate) struct GroupStateTable {
    inner: Arc<RwLock<GroupState>>,
    /// Advances whenever a change can make a group resolve to another
    /// member: a selection, a UrlTest pick, an ejection, an ejected
    /// outbound coming back, or a reset.
    version: Arc<AtomicU64>,
    /// Tells the probe loop that an outbound was ejected: the loop is what
    /// tests it again.
    ejections: Arc<Notify>,
}

#[derive(Debug, Default)]
struct GroupState {
    selections: HashMap<String, String>,
    url_test_picks: HashMap<String, String>,
    health: HashMap<String, OutboundHealth>,
    /// Dials that failed at their outbound, counted: the order they failed
    /// in (see [`OutboundHealth::last_failed_dial`]).
    failed_dials: u64,
    /// What each group last resolved to, kept while it stands.
    resolved: HashMap<String, Resolved>,
    /// Target-independent candidate pools for LoadBalance roots.
    load_balance_pools: HashMap<String, CachedPool>,
}

#[derive(Debug)]
struct CachedCandidate {
    /// FNV-1a prefix of `member` followed by the `0xff` separator byte.
    member_hash: u64,
    concrete: Box<str>,
}

#[derive(Debug)]
struct CachedPool {
    topology: u64,
    version: u64,
    candidates: Arc<[CachedCandidate]>,
}

/// The node a group resolved to, kept for the flows routed to the group
/// after the one that walked it. A walk of a UrlTest group looks at every
/// member, in the state's lock, and a UDP flow walks it again to learn
/// whether the node takes UDP. The cached answer stands until
/// something a walk reads changes, and each such change is told apart:
///
/// - a selection, a pick, an ejection, an ejected outbound coming back, a
///   reset: the state's version moves;
/// - a probe's latency, and a dial failing through an outbound that is
///   already ejected (the order among ejected members), which move no
///   version: the kept answers are dropped (see
///   [`GroupStateTable::record_probe_success`] and
///   [`GroupStateTable::record_failure`]);
/// - another snapshot's groups: `topology` differs.
///
/// A walk through a LoadBalance group gives each target its own node and is
/// not kept.
#[derive(Debug)]
struct Resolved {
    /// The compilation of the groups the walk went through.
    topology: u64,
    version: u64,
    concrete: String,
}

impl GroupState {
    fn effective_selection(&self, name: &str, group: &CompiledPolicyGroup) -> Option<String> {
        self.selections
            .get(name)
            .filter(|member| group.members.contains(member))
            .or_else(|| {
                group
                    .selected
                    .as_ref()
                    .filter(|member| group.members.contains(member))
            })
            .or_else(|| group.members.first())
            .cloned()
    }

    fn probe_ewma_micros(&self, outbound: &str) -> Option<u64> {
        self.health
            .get(outbound)
            .and_then(|health| health.ewma_probe_micros)
    }

    /// For an ejected outbound, its [`OutboundHealth::last_failed_dial`];
    /// `None` for one in resolution.
    fn ejected(&self, outbound: &str) -> Option<u64> {
        self.health
            .get(outbound)
            .filter(|health| matches!(health.standing, Standing::Ejected { .. }))
            .map(|health| health.last_failed_dial)
    }

    /// The outbound's health, which starts with the first thing known of it.
    fn health_mut(&mut self, outbound: &str) -> &mut OutboundHealth {
        if !self.health.contains_key(outbound) {
            self.health
                .insert(outbound.to_owned(), OutboundHealth::default());
        }
        self.health.get_mut(outbound).expect("the entry exists")
    }

    /// The answer kept for the group `name`, while it stands.
    fn kept(
        &self,
        name: &str,
        topology: u64,
        version: u64,
        target: &ConnectTarget,
    ) -> Option<String> {
        if let Some(kept) = self.resolved.get(name) {
            if kept.topology == topology && kept.version == version {
                return Some(kept.concrete.clone());
            }
        }
        let pool = self.load_balance_pools.get(name)?;
        if pool.topology != topology || pool.version != version {
            return None;
        }
        pick_cached_load_balance(&pool.candidates, target).map(str::to_string)
    }

    /// Whether the pick changed.
    fn set_url_test_pick(&mut self, group: &str, member: &str) -> bool {
        if self.url_test_picks.get(group).map(String::as_str) == Some(member) {
            return false;
        }
        self.url_test_picks.insert(group.into(), member.into());
        true
    }
}

/// Whether group resolution chooses an outbound.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Standing {
    #[default]
    Healthy,
    /// Left out of group resolution after [`OUTBOUND_FALL_THRESHOLD`]
    /// failures in a row, until something succeeds through it. No flow is
    /// sent to find that out: the probe loop tests it again, and it has
    /// failed `retests` of those tests (see [`retest_delay`]).
    Ejected { retests: u32 },
    /// Back in resolution on the first success after an ejection, and short
    /// of [`OUTBOUND_RISE_THRESHOLD`] in a row: one failure ejects it
    /// again, to be tested after a longer wait than the last.
    Probation { retests: u32 },
}

#[derive(Debug, Default, Clone)]
pub(crate) struct OutboundHealth {
    pub(crate) consecutive_failures: u32,
    pub(crate) consecutive_successes: u32,
    pub(crate) standing: Standing,
    /// The table's count of failed dials when one last failed at this
    /// outbound; zero when none has. Among members that are all ejected
    /// the lowest goes first (see [`candidate_pool`]).
    pub(crate) last_failed_dial: u64,
    /// EWMA of active-probe latency. Passive dial outcomes feed the streaks
    /// but not the EWMA: dial latency and full-probe latency are not
    /// comparable samples.
    pub(crate) ewma_probe_micros: Option<u64>,
}

impl OutboundHealth {
    /// Whether the outbound came back into resolution.
    fn mark_success(&mut self) -> bool {
        self.consecutive_failures = 0;
        self.consecutive_successes = self.consecutive_successes.saturating_add(1);
        let (Standing::Ejected { retests } | Standing::Probation { retests }) = self.standing
        else {
            return false;
        };
        let returned = matches!(self.standing, Standing::Ejected { .. });
        self.standing = if self.consecutive_successes >= OUTBOUND_RISE_THRESHOLD {
            Standing::Healthy
        } else {
            Standing::Probation { retests }
        };
        returned
    }

    /// Whether the outbound left resolution. `retest`: the failure is a
    /// probe's, which is what tests an ejected outbound again.
    fn mark_failure(&mut self, retest: bool) -> bool {
        self.consecutive_successes = 0;
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        match self.standing {
            Standing::Healthy => {
                let ejected = self.consecutive_failures >= OUTBOUND_FALL_THRESHOLD;
                if ejected {
                    self.standing = Standing::Ejected { retests: 0 };
                }
                ejected
            }
            Standing::Probation { retests } => {
                self.standing = Standing::Ejected {
                    retests: retests.saturating_add(1),
                };
                true
            }
            Standing::Ejected { retests } => {
                if retest {
                    self.standing = Standing::Ejected {
                        retests: retests.saturating_add(1),
                    };
                }
                false
            }
        }
    }
}

impl GroupStateTable {
    /// See the `version` field: a resolution made at one version holds until
    /// it changes.
    pub(crate) fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }

    fn advance(&self) {
        self.version.fetch_add(1, Ordering::AcqRel);
    }

    /// Completes once an outbound has been ejected since the last time it
    /// completed.
    pub(crate) fn ejection_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.ejections.notified()
    }

    /// The ejected outbounds, each with how many tests it has failed since
    /// its ejection.
    pub(crate) fn ejected_outbounds(&self) -> Vec<(String, u32)> {
        let state = self.inner.read().expect("group state lock");
        state
            .health
            .iter()
            .filter_map(|(outbound, health)| match health.standing {
                Standing::Ejected { retests } => Some((outbound.clone(), retests)),
                Standing::Healthy | Standing::Probation { .. } => None,
            })
            .collect()
    }

    pub(crate) fn select(&self, group: &str, member: &str) {
        let mut state = self.inner.write().expect("group state lock");
        state.selections.insert(group.into(), member.into());
        self.advance();
    }

    #[cfg(test)]
    pub(crate) fn selection(&self, group: &str) -> Option<String> {
        let state = self.inner.read().expect("group state lock");
        state.selections.get(group).cloned()
    }

    pub(crate) fn effective_selection(
        &self,
        name: &str,
        group: &CompiledPolicyGroup,
    ) -> Option<String> {
        let state = self.inner.read().expect("group state lock");
        state.effective_selection(name, group)
    }

    pub(crate) fn record_success(&self, outbound: &str) {
        if outbound.eq_ignore_ascii_case("DIRECT") {
            return;
        }
        {
            // A healthy outbound's success changes nothing: no write lock.
            let state = self.inner.read().expect("group state lock");
            if state.health.get(outbound).is_some_and(|health| {
                health.consecutive_failures == 0
                    && health.standing == Standing::Healthy
                    && health.consecutive_successes > 0
            }) {
                return;
            }
        }
        let mut state = self.inner.write().expect("group state lock");
        if state.health_mut(outbound).mark_success() {
            self.advance();
        }
    }

    /// A dial failed at `outbound`: a flow's, or one through it as another
    /// outbound's hop.
    pub(crate) fn record_failure(&self, outbound: &str) {
        let mut state = self.inner.write().expect("group state lock");
        state.failed_dials += 1;
        let failed_dial = state.failed_dials;
        let health = state.health_mut(outbound);
        health.last_failed_dial = failed_dial;
        if health.mark_failure(false) {
            self.left_resolution();
        } else if matches!(health.standing, Standing::Ejected { .. }) {
            // It went behind the other ejected outbounds, which the answer
            // of a group with every member ejected is chosen by.
            state.resolved.clear();
            state.load_balance_pools.clear();
        }
    }

    /// A probe of `outbound` failed, at the outbound or past it.
    pub(crate) fn record_probe_failure(&self, outbound: &str) {
        let mut state = self.inner.write().expect("group state lock");
        if state.health_mut(outbound).mark_failure(true) {
            self.left_resolution();
        }
    }

    fn left_resolution(&self) {
        self.advance();
        self.ejections.notify_one();
    }

    pub(crate) fn record_probe_success(&self, outbound: &str, latency: Duration) {
        let sample = u64::try_from(latency.as_micros()).unwrap_or(u64::MAX);
        let mut state = self.inner.write().expect("group state lock");
        // A latency moves no version, but the next walk of a UrlTest group
        // may pick another node by it.
        state.resolved.clear();
        state.load_balance_pools.clear();
        let health = state.health_mut(outbound);
        health.ewma_probe_micros = Some(match health.ewma_probe_micros {
            // EWMA with alpha 0.3 in integer math: reacts within a few probes
            // without letting one outlier swing the ranking.
            Some(old) => {
                old.saturating_mul(7)
                    .saturating_add(sample.saturating_mul(3))
                    / 10
            }
            None => sample,
        });
        if health.mark_success() {
            self.advance();
        }
    }

    pub(crate) fn has_probe_ewma(&self, outbound: &str) -> bool {
        self.inner
            .read()
            .expect("group state lock")
            .probe_ewma_micros(outbound)
            .is_some()
    }

    #[cfg(test)]
    pub(crate) fn probe_ewma_micros(&self, outbound: &str) -> Option<u64> {
        let state = self.inner.read().expect("group state lock");
        state.probe_ewma_micros(outbound)
    }

    /// Whether group resolution leaves this outbound out.
    #[cfg(test)]
    pub(crate) fn is_ejected(&self, outbound: &str) -> bool {
        let state = self.inner.read().expect("group state lock");
        state.ejected(outbound).is_some()
    }

    /// Read by tests only.
    #[cfg(test)]
    pub(crate) fn health_snapshot(&self, outbound: &str) -> Option<OutboundHealth> {
        let state = self.inner.read().expect("group state lock");
        state.health.get(outbound).cloned()
    }

    /// Network-change handling: latency history measured on
    /// the old network is noise on the new one, and ejections earned there
    /// are stale evidence. Drop health and UrlTest picks; keep the user's
    /// explicit selections.
    pub(crate) fn reset_for_network_change(&self) {
        let mut state = self.inner.write().expect("group state lock");
        state.health.clear();
        state.url_test_picks.clear();
        state.resolved.clear();
        state.load_balance_pools.clear();
        self.advance();
    }

    /// Another profile took the device. The table is keyed by the names of
    /// the profile before it, and a group or a node of the new one with the
    /// same name is not the same group or node: nothing is kept, so its
    /// groups start from what the profile itself selects.
    pub(crate) fn reset_for_another_profile(&self) {
        let mut state = self.inner.write().expect("group state lock");
        *state = GroupState::default();
        self.advance();
    }

    /// Drops entries whose group/outbound no longer exists in the published
    /// snapshot. Called on every swap to another version of the same
    /// profile; this is what keeps the durable table bounded across its
    /// edits.
    pub(crate) fn prune_unknown(
        &self,
        known_outbound: impl Fn(&str) -> bool,
        known_group: impl Fn(&str) -> bool,
    ) {
        let mut state = self.inner.write().expect("group state lock");
        state.selections.retain(|group, _| known_group(group));
        state.url_test_picks.retain(|group, _| known_group(group));
        state.health.retain(|outbound, _| known_outbound(outbound));
        state.resolved.clear();
        state.load_balance_pools.clear();
        self.advance();
    }

    #[cfg(test)]
    pub(crate) fn eject_for_test(&self, outbound: &str) {
        let mut state = self.inner.write().expect("group state lock");
        state.health_mut(outbound).standing = Standing::Ejected { retests: 0 };
        self.left_resolution();
    }

    #[cfg(test)]
    fn set_url_test_pick(&self, group: &str, member: &str) {
        let mut state = self.inner.write().expect("group state lock");
        if state.set_url_test_pick(group, member) {
            self.advance();
        }
    }

    #[cfg(test)]
    pub(crate) fn set_probe_ewma_for_test(&self, outbound: &str, micros: u64) {
        let mut state = self.inner.write().expect("group state lock");
        state.resolved.clear();
        state.load_balance_pools.clear();
        state
            .health
            .entry(outbound.into())
            .or_default()
            .ewma_probe_micros = Some(micros);
    }
}

struct ResolveContext<'a> {
    groups: &'a HashMap<String, CompiledPolicyGroup>,
    outbounds: &'a OutboundTable,
    /// The target being dialled; `None` when a report asks which member a
    /// group uses, where a LoadBalance group has no one answer.
    target: Option<&'a ConnectTarget>,
    /// Whether a UrlTest pick this walk makes is kept. A report must leave
    /// the sticky pick where the dials put it.
    record_picks: bool,
    /// Deferred `(group, member)` UrlTest picks collected during a read walk and
    /// applied once under the write lock in [`resolve_outbound_name`].
    url_test_picks: RefCell<Vec<(String, String)>>,
    /// The walk went through a group that answers by the target.
    by_target: Cell<bool>,
    /// Whether the current subtree walked a target-dependent group.
    nested_by_target: Cell<bool>,
    /// Candidate pool captured when the walk ends at a single LoadBalance
    /// group whose own members do not depend on `target`.
    load_balance_pool: RefCell<Option<Arc<[CachedCandidate]>>>,
}

struct MemberCandidate<'m> {
    member: &'m str,
    concrete: String,
    /// `None` for a member in resolution; for an ejected one, the
    /// [`OutboundHealth::last_failed_dial`] of its node.
    ejected: Option<u64>,
}

/// Resolves an outbound name (concrete node or policy group) to the concrete
/// outbound to dial right now. Returns `None` when the name is unknown, the
/// group kind is unsupported (Relay), no member resolves, or the walk hits a
/// cycle or the depth cap. The whole walk reads the state under one lock,
/// and its answer is kept for the flows after it (see [`Resolved`]).
///
/// Ejection protection (Envoy max-ejection-percent adapted to client-sized
/// groups): health filtering may narrow a group's candidate pool but never
/// empty it, so a dead local network surfaces as connect errors instead of
/// an unresolvable group (see [`candidate_pool`]).
pub(crate) fn resolve_outbound_name(
    groups: &HashMap<String, CompiledPolicyGroup>,
    outbounds: &OutboundTable,
    state: &GroupStateTable,
    name: &str,
    target: &ConnectTarget,
) -> Option<String> {
    // A node, or an outbound that rejects, is its own answer for good: the
    // state has nothing to say about it.
    if outbounds.contains_key(name) || crate::rule_engine::is_reject_outbound(name) {
        return Some(name.to_string());
    }
    let topology = groups.get(name)?.topology;
    {
        let guard = state.inner.read().expect("group state lock");
        if let Some(kept) = guard.kept(name, topology, state.version(), target) {
            return Some(kept);
        }
    }
    let ctx = ResolveContext {
        groups,
        outbounds,
        target: Some(target),
        record_picks: true,
        url_test_picks: RefCell::new(Vec::new()),
        by_target: Cell::new(false),
        nested_by_target: Cell::new(false),
        load_balance_pool: RefCell::new(None),
    };
    let mut guard = state.inner.write().expect("group state lock");
    // Another caller may have walked the group meanwhile.
    if let Some(kept) = guard.kept(name, topology, state.version(), target) {
        return Some(kept);
    }
    let mut path = Vec::new();
    let resolved = resolve_name(&ctx, &guard, name, &mut path);
    let mut picked = false;
    for (group_name, member_name) in ctx.url_test_picks.take() {
        picked |= guard.set_url_test_pick(&group_name, &member_name);
    }
    if picked {
        state.advance();
    }
    let cached_pool = ctx.load_balance_pool.borrow_mut().take();
    match (&resolved, cached_pool) {
        (Some(concrete), _) if !ctx.by_target.get() => {
            guard.load_balance_pools.remove(name);
            guard.resolved.insert(
                name.to_string(),
                Resolved {
                    topology,
                    version: state.version(),
                    concrete: concrete.clone(),
                },
            );
        }
        (Some(_), Some(candidates)) => {
            guard.resolved.remove(name);
            guard.load_balance_pools.insert(
                name.to_string(),
                CachedPool {
                    topology,
                    version: state.version(),
                    candidates,
                },
            );
        }
        // Whatever was kept for the name no longer stands.
        _ => {
            guard.resolved.remove(name);
            guard.load_balance_pools.remove(name);
        }
    }
    resolved
}

/// Whether rule matching may send a UDP flow to `name`: what it resolves to
/// right now has Clash's `udp` on. A name that resolves to no connector
/// (REJECT, an unimplemented node) is taken, so the flow is refused or fails
/// as a TCP flow would.
pub(crate) fn outbound_takes_udp(
    groups: &HashMap<String, CompiledPolicyGroup>,
    outbounds: &OutboundTable,
    state: &GroupStateTable,
    name: &str,
    target: &ConnectTarget,
) -> bool {
    resolve_outbound_name(groups, outbounds, state, name, target)
        .and_then(|resolved| outbounds.get(&resolved))
        .is_none_or(|connector| connector.udp_enabled())
}

fn resolve_name(
    ctx: &ResolveContext<'_>,
    state: &GroupState,
    name: &str,
    path: &mut Vec<String>,
) -> Option<String> {
    // A rejecting outbound is where a walk ends, as a node is: a group
    // whose choice is `REJECT` refuses its flows.
    if ctx.outbounds.contains_key(name) || crate::rule_engine::is_reject_outbound(name) {
        return Some(name.to_string());
    }
    let group = ctx.groups.get(name)?;
    if path.len() >= MAX_GROUP_RESOLVE_DEPTH || path.iter().any(|seen| seen == name) {
        return None;
    }
    path.push(name.to_string());
    let resolved = resolve_group(ctx, state, name, group, path);
    path.pop();
    resolved
}

fn resolve_group(
    ctx: &ResolveContext<'_>,
    state: &GroupState,
    name: &str,
    group: &CompiledPolicyGroup,
    path: &mut Vec<String>,
) -> Option<String> {
    let (member, concrete) = chosen_member_with_concrete(ctx, state, name, group, path)?;
    match concrete {
        Some(concrete) => Some(concrete),
        None => resolve_name(ctx, state, &member, path),
    }
}

/// The member a group dials through right now, as declared in it, plus its
/// already-resolved concrete node when the selection walk already computed
/// it. `None` when no member resolves, the kind dials all of them (Relay) or
/// is unimplemented, or a report asks a LoadBalance group, which maps each
/// target to its own member.
fn chosen_member_with_concrete(
    ctx: &ResolveContext<'_>,
    state: &GroupState,
    name: &str,
    group: &CompiledPolicyGroup,
    path: &mut Vec<String>,
) -> Option<(String, Option<String>)> {
    match group.kind {
        // The user's explicit choice is authoritative: Select ignores
        // health. The durable in-core selection wins over the
        // profile-carried initial selection; either that is no longer a
        // member (profile changed) falls through to the first member.
        PolicyGroupKind::Select => state
            .effective_selection(name, group)
            .map(|member| (member, None)),
        // The first member in resolution, without a look at the ones after
        // it; with every member ejected, the first of [`candidate_pool`]'s.
        PolicyGroupKind::Fallback => {
            let mut ejected = Vec::new();
            for member in group.members.iter() {
                let Some(concrete) = resolve_name(ctx, state, member, path) else {
                    continue;
                };
                match state.ejected(&concrete) {
                    None => return Some((member.clone(), Some(concrete))),
                    Some(failed_dial) => ejected.push((failed_dial, member, concrete)),
                }
            }
            ejected
                .into_iter()
                .min_by_key(|(failed_dial, ..)| *failed_dial)
                .map(|(_, member, concrete)| (member.clone(), Some(concrete)))
        }
        PolicyGroupKind::UrlTest => {
            let mut pool = candidate_pool(ctx, state, group, path);
            let ewmas: Vec<u64> = pool
                .iter()
                .map(|candidate| {
                    state
                        .probe_ewma_micros(&candidate.concrete)
                        .unwrap_or(u64::MAX)
                })
                .collect();
            // Declared order breaks EWMA ties (index in the key), which also
            // makes an entirely unprobed group deterministic.
            let best = (0..pool.len()).min_by_key(|&index| (ewmas[index], index))?;
            let current_pick = ctx
                .url_test_picks
                .borrow()
                .iter()
                .rev()
                .find(|(g, _)| g == name)
                .map(|(_, m)| m.clone())
                .or_else(|| state.url_test_picks.get(name).cloned());
            let chosen = current_pick
                .as_deref()
                .and_then(|pick| pool.iter().position(|candidate| candidate.member == pick))
                .filter(|&pick| {
                    ewmas[pick] <= ewmas[best].saturating_add(URL_TEST_TOLERANCE_MICROS)
                })
                .unwrap_or(best);
            if ctx.record_picks && !ctx.by_target.get() {
                let member = pool[chosen].member;
                if current_pick.as_deref() != Some(member) {
                    ctx.url_test_picks
                        .borrow_mut()
                        .push((name.to_string(), member.to_string()));
                }
            }
            let selected = pool.swap_remove(chosen);
            Some((selected.member.to_string(), Some(selected.concrete)))
        }
        // Rendezvous hashing over member names: the same target maps to the
        // same member for session affinity, and ejecting one member remaps
        // only the targets that were on it.
        PolicyGroupKind::LoadBalance => {
            let target = ctx.target?;
            let cacheable_root = path
                .iter()
                .take(path.len().saturating_sub(1))
                .all(|ancestor| {
                    ctx.groups
                        .get(ancestor)
                        .is_some_and(|g| matches!(g.kind, PolicyGroupKind::Select))
                });
            ctx.by_target.set(true);
            ctx.nested_by_target.set(false);
            let pool = candidate_pool(ctx, state, group, path);
            let child_by_target = ctx.nested_by_target.replace(true);
            if cacheable_root && !child_by_target && ctx.record_picks {
                let candidates: Arc<[CachedCandidate]> = pool
                    .iter()
                    .map(|candidate| CachedCandidate {
                        member_hash: member_hash_prefix(candidate.member),
                        concrete: candidate.concrete.clone().into_boxed_str(),
                    })
                    .collect();
                *ctx.load_balance_pool.borrow_mut() = Some(candidates);
            }
            let mut port_buf = [0u8; 5];
            let port_bytes = format_u16_decimal(target.port, &mut port_buf);
            let host_bytes = target.host.as_bytes();
            pool.into_iter()
                .max_by_key(|candidate| {
                    rendezvous_score_from_prefix(
                        member_hash_prefix(candidate.member),
                        host_bytes,
                        port_bytes,
                    )
                })
                .map(|candidate| (candidate.member.to_string(), Some(candidate.concrete)))
        }
        PolicyGroupKind::Relay | PolicyGroupKind::Unknown => None,
    }
}

/// Which member a group uses right now, for a host that reports it. Reads
/// the state under a shared read lock and changes none of it, so a report
/// neither contends with readers nor moves a UrlTest pick or state version.
pub(crate) fn group_member_in_use(
    groups: &HashMap<String, CompiledPolicyGroup>,
    outbounds: &OutboundTable,
    state: &GroupStateTable,
    name: &str,
) -> Option<String> {
    let group = groups.get(name)?;
    let ctx = ResolveContext {
        groups,
        outbounds,
        target: None,
        record_picks: false,
        url_test_picks: RefCell::new(Vec::new()),
        by_target: Cell::new(false),
        nested_by_target: Cell::new(false),
        load_balance_pool: RefCell::new(None),
    };
    let state = state.inner.read().expect("group state lock");
    let mut path = vec![name.to_string()];
    let member =
        chosen_member_with_concrete(&ctx, &state, name, group, &mut path).map(|(member, _)| member);
    debug_assert!(
        ctx.url_test_picks.borrow().is_empty(),
        "a report kept no pick"
    );
    member
}

/// The members a group chooses among, in declared order: the resolvable
/// ones whose node is not ejected. Member health is judged on the member's
/// own resolved concrete node, so a nested group counts as unhealthy exactly
/// when what it would dial is.
///
/// With every member ejected the group still answers, and nothing a probe
/// said tells its members apart: the ones a dial failed at longest ago are
/// the pool, those no dial has failed at before any other. Each failed dial
/// thus moves the group on to the next member, so it comes to one that
/// works whether or not probes can show it.
fn candidate_pool<'g>(
    ctx: &ResolveContext<'_>,
    state: &GroupState,
    group: &'g CompiledPolicyGroup,
    path: &mut Vec<String>,
) -> Vec<MemberCandidate<'g>> {
    let mut candidates = Vec::with_capacity(group.members.len());
    for member in group.members.iter() {
        let Some(concrete) = resolve_name(ctx, state, member, path) else {
            continue;
        };
        candidates.push(MemberCandidate {
            member,
            ejected: state.ejected(&concrete),
            concrete,
        });
    }
    // `None`, a member in resolution, is the least there is.
    let first = candidates.iter().map(|candidate| candidate.ejected).min();
    candidates.retain(|candidate| Some(candidate.ejected) == first);
    candidates
}

fn fnv1a_extend(mut hash: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn fnv1a(bytes: &[u8]) -> u64 {
    fnv1a_extend(0xcbf2_9ce4_8422_2325, bytes)
}

/// Highest-random-weight score; FNV-1a keeps the mapping reproducible across
/// runs (unlike `DefaultHasher`), which is what "same target, same node"
/// needs for login/session affinity. The separator byte keeps
/// ("ab", "c") and ("a", "bc") from colliding.
fn member_hash_prefix(member: &str) -> u64 {
    fnv1a_extend(fnv1a(member.as_bytes()), &[0xff])
}

fn rendezvous_score_from_prefix(prefix: u64, host: &[u8], port_bytes: &[u8]) -> u64 {
    let hash = fnv1a_extend(prefix, host);
    let hash = fnv1a_extend(hash, b":");
    fnv1a_extend(hash, port_bytes)
}

fn pick_cached_load_balance<'a>(
    candidates: &'a [CachedCandidate],
    target: &ConnectTarget,
) -> Option<&'a str> {
    let host = target.host.as_bytes();
    let mut port_buf = [0u8; 5];
    let port_bytes = format_u16_decimal(target.port, &mut port_buf);
    candidates
        .iter()
        .max_by_key(|candidate| {
            rendezvous_score_from_prefix(candidate.member_hash, host, port_bytes)
        })
        .map(|candidate| &*candidate.concrete)
}

fn format_u16_decimal(mut value: u16, buf: &mut [u8; 5]) -> &[u8] {
    if value == 0 {
        buf[4] = b'0';
        return &buf[4..];
    }
    let mut cursor = buf.len();
    while value > 0 {
        cursor -= 1;
        buf[cursor] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    &buf[cursor..]
}

/// One node's probe schedule, derived from the groups that reference it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OutboundProbePlan {
    /// Concrete node name (groups are flattened to leaves).
    pub(crate) outbound: String,
    pub(crate) test_url: String,
    pub(crate) interval: Duration,
    /// Deterministic per-node offset of the first probe; see [`probe_jitter`].
    pub(crate) initial_jitter: Duration,
}

/// Derives the probe schedule from the outbounds and groups reachable from
/// `roots` under the current policy: `Select` groups follow only their
/// effective selection, health-driven kinds (`UrlTest`/`Fallback`/`LoadBalance`)
/// enroll their concrete member nodes, nested groups are flattened (again
/// following `Select` only via its current choice), and `dialer-proxy` chains
/// of reachable concrete nodes are followed so chained entry groups stay
/// probed. A node referenced by several active groups is probed once at the
/// shortest interval.
pub(crate) fn derive_probe_plans<'a>(
    roots: impl IntoIterator<Item = &'a str>,
    groups: &HashMap<String, CompiledPolicyGroup>,
    outbounds: &OutboundTable,
    group_state: &GroupStateTable,
    node_test_urls: &HashMap<String, String>,
    node_dialers: &HashMap<String, String>,
) -> Vec<OutboundProbePlan> {
    let active_groups =
        reachable_health_groups(roots, groups, outbounds, group_state, node_dialers);
    let mut plans: HashMap<String, (String, Duration)> = HashMap::new();
    for group_name in active_groups {
        let Some(group) = groups.get(&group_name) else {
            continue;
        };
        let interval = Duration::from_secs(
            group
                .interval_seconds
                .unwrap_or(DEFAULT_PROBE_INTERVAL_SECS)
                .max(1),
        );
        for node in concrete_member_nodes(groups, outbounds, group_state, group) {
            // The group's URL, else the node's own, else the default: a node
            // that reaches only some networks names a URL it can reach.
            let test_url = group
                .test_url
                .clone()
                .or_else(|| node_test_urls.get(&node).cloned())
                .unwrap_or_else(|| DEFAULT_PROBE_TEST_URL.to_string());
            plans
                .entry(node)
                .and_modify(|(url, existing)| {
                    if interval < *existing {
                        *existing = interval;
                        url.clone_from(&test_url);
                    }
                })
                .or_insert_with(|| (test_url.clone(), interval));
        }
    }

    let mut plans: Vec<OutboundProbePlan> = plans
        .into_iter()
        .map(|(outbound, (test_url, interval))| OutboundProbePlan {
            initial_jitter: probe_jitter(&outbound, interval),
            outbound,
            test_url,
            interval,
        })
        .collect();
    plans.sort_by(|a, b| a.outbound.cmp(&b.outbound));
    plans
}

fn reachable_health_groups<'a>(
    roots: impl IntoIterator<Item = &'a str>,
    groups: &HashMap<String, CompiledPolicyGroup>,
    outbounds: &OutboundTable,
    group_state: &GroupStateTable,
    node_dialers: &HashMap<String, String>,
) -> Vec<String> {
    let mut visited: HashSet<String> = HashSet::new();
    let mut queue: Vec<String> = roots.into_iter().map(str::to_owned).collect();
    let mut active = Vec::new();
    while let Some(name) = queue.pop() {
        if !visited.insert(name.clone()) {
            continue;
        }
        if let Some(group) = groups.get(&name) {
            match group.kind {
                PolicyGroupKind::Select => {
                    if let Some(selected) = group_state.effective_selection(&name, group) {
                        queue.push(selected);
                    }
                }
                PolicyGroupKind::UrlTest
                | PolicyGroupKind::Fallback
                | PolicyGroupKind::LoadBalance => {
                    active.push(name);
                    queue.extend(group.members.iter().cloned());
                }
                PolicyGroupKind::Relay | PolicyGroupKind::Unknown => {
                    queue.extend(group.members.iter().cloned());
                }
            }
            continue;
        }
        if outbounds.contains_key(&name) {
            if let Some(via) = node_dialers.get(&name) {
                queue.push(via.clone());
            }
        }
    }
    active
}

fn concrete_member_nodes(
    groups: &HashMap<String, CompiledPolicyGroup>,
    outbounds: &OutboundTable,
    group_state: &GroupStateTable,
    group: &CompiledPolicyGroup,
) -> Vec<String> {
    let mut visited_groups = HashSet::new();
    let mut queue: Vec<String> = group.members.to_vec();
    let mut nodes = Vec::new();
    while let Some(name) = queue.pop() {
        if outbounds.contains_key(&name) {
            nodes.push(name);
            continue;
        }
        if let Some(nested) = groups.get(&name) {
            if visited_groups.insert(name.clone()) {
                if matches!(nested.kind, PolicyGroupKind::Select) {
                    if let Some(selected) = group_state.effective_selection(&name, nested) {
                        queue.push(selected);
                    }
                } else {
                    queue.extend(nested.members.iter().cloned());
                }
            }
        }
    }
    nodes
}

/// Deterministic per-node jitter over half the interval, derived from the
/// node name. N nodes sharing an interval fire spread out instead of in
/// lockstep (the probe-storm valve); hash-based rather than RNG-based so the
/// spread is assertable in tests and identical across restarts.
pub(crate) fn probe_jitter(outbound: &str, interval: Duration) -> Duration {
    let half_millis = (u64::try_from(interval.as_millis()).unwrap_or(u64::MAX) / 2).max(1);
    Duration::from_millis(fnv1a(outbound.as_bytes()) % half_millis)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_version_moves_only_on_changes_that_can_change_a_choice() {
        let groups = GroupStateTable::default();
        let start = groups.version();
        groups.record_success("node");
        groups.record_success("node");
        assert_eq!(
            groups.version(),
            start,
            "a healthy node's successes change no choice"
        );
        groups.select("Proxy", "node");
        let selected = groups.version();
        assert_ne!(selected, start);
        for _ in 0..OUTBOUND_FALL_THRESHOLD - 1 {
            groups.record_failure("node");
        }
        assert_eq!(groups.version(), selected, "failures short of an ejection");
        groups.record_failure("node");
        let ejected = groups.version();
        assert_ne!(ejected, selected, "the ejection");
        groups.record_failure("node");
        groups.record_probe_failure("node");
        assert_eq!(groups.version(), ejected, "it was out already");
        groups.record_success("node");
        let returned = groups.version();
        assert_ne!(returned, ejected, "it came back");
        groups.record_success("node");
        assert_eq!(groups.version(), returned, "it was back already");
    }

    fn direct_outbounds(names: &[&str]) -> OutboundTable {
        let direct: std::sync::Arc<dyn crate::outbound::OutboundConnector> =
            std::sync::Arc::new(crate::outbound::DirectConnector);
        names
            .iter()
            .map(|name| ((*name).to_string(), std::sync::Arc::clone(&direct)))
            .collect()
    }

    fn group(kind: PolicyGroupKind, members: &[&str]) -> CompiledPolicyGroup {
        CompiledPolicyGroup {
            kind,
            members: members.iter().map(|member| (*member).to_string()).collect(),
            interval_seconds: None,
            test_url: None,
            selected: None,
            topology: next_topology(),
        }
    }

    /// The flows after the one that walked a group take the answer it left,
    /// for as long as nothing a walk reads has changed.
    #[test]
    fn a_resolution_is_kept_until_something_a_walk_reads_changes() {
        let outbounds = direct_outbounds(&["a", "b", "c"]);
        let groups = HashMap::from([
            (
                "Fast".to_string(),
                group(PolicyGroupKind::UrlTest, &["a", "b", "c"]),
            ),
            (
                "Outer".to_string(),
                group(PolicyGroupKind::Select, &["Fast", "a"]),
            ),
            (
                "Spread".to_string(),
                group(PolicyGroupKind::LoadBalance, &["a", "b", "c"]),
            ),
            (
                "Empty".to_string(),
                group(PolicyGroupKind::Select, &["missing"]),
            ),
        ]);
        let state = GroupStateTable::default();
        let kept = |name: &str| {
            state
                .inner
                .read()
                .unwrap()
                .resolved
                .get(name)
                .map(|kept| kept.concrete.clone())
        };
        let node = |name: &str| resolve(&groups, &outbounds, &state, name, "example.com");

        state.set_probe_ewma_for_test("b", 100_000);
        assert_eq!(node("Outer").as_deref(), Some("b"));
        assert_eq!(kept("Outer").as_deref(), Some("b"));
        assert_eq!(kept("Fast"), None, "only the name asked for is kept");

        // A node and a name nothing has need no walk and keep nothing; a
        // group that maps each target to its own node, or resolves to
        // nothing, keeps nothing either.
        assert_eq!(node("a").as_deref(), Some("a"));
        assert_eq!(node("REJECT").as_deref(), Some("REJECT"));
        assert_eq!(node("Nothing"), None);
        assert!(node("Spread").is_some());
        assert_eq!(node("Empty"), None);
        for name in ["a", "REJECT", "Nothing", "Spread", "Empty"] {
            assert_eq!(kept(name), None, "{name}");
        }

        // A probe's latency moves no version, and the next walk picks by it.
        let version = state.version();
        state.record_probe_success("c", Duration::from_micros(1));
        assert_eq!(state.version(), version);
        assert_eq!(kept("Outer"), None);
        assert_eq!(node("Outer").as_deref(), Some("c"));

        // A selection moves the version.
        state.select("Outer", "a");
        assert_eq!(node("Outer").as_deref(), Some("a"));
        state.select("Outer", "Fast");
        assert_eq!(node("Outer").as_deref(), Some("c"));

        // So does an ejection, and the outbound coming back.
        state.eject_for_test("c");
        assert_eq!(node("Outer").as_deref(), Some("b"));
        state.record_success("c");
        assert_eq!(node("Outer").as_deref(), Some("c"));

        // Other groups under the same state are another topology.
        let other = HashMap::from([("Outer".to_string(), group(PolicyGroupKind::Select, &["b"]))]);
        assert_eq!(
            resolve(&other, &outbounds, &state, "Outer", "example.com").as_deref(),
            Some("b")
        );
        assert_eq!(node("Outer").as_deref(), Some("c"));
    }

    #[test]
    fn select_group_initial_selection_applies_until_a_durable_choice_lands() {
        let outbounds = direct_outbounds(&["node-a", "node-b"]);
        let mut select = group(PolicyGroupKind::Select, &["node-a", "node-b"]);
        select.selected = Some("node-b".into());
        let groups = HashMap::from([("Exit".to_string(), select)]);
        let state = GroupStateTable::default();

        // The profile-carried initial selection wins over declared order.
        assert_eq!(
            resolve(&groups, &outbounds, &state, "Exit", "example.com"),
            Some("node-b".into())
        );

        // A durable in-core selection takes precedence once set.
        state.select("Exit", "node-a");
        assert_eq!(
            resolve(&groups, &outbounds, &state, "Exit", "example.com"),
            Some("node-a".into())
        );
    }

    #[test]
    fn select_group_ignores_an_initial_selection_that_is_not_a_member() {
        let outbounds = direct_outbounds(&["node-a", "node-b"]);
        let mut select = group(PolicyGroupKind::Select, &["node-a", "node-b"]);
        select.selected = Some("node-gone".into());
        let groups = HashMap::from([("Exit".to_string(), select)]);
        let state = GroupStateTable::default();

        assert_eq!(
            resolve(&groups, &outbounds, &state, "Exit", "example.com"),
            Some("node-a".into())
        );
    }

    fn resolve(
        groups: &HashMap<String, CompiledPolicyGroup>,
        outbounds: &OutboundTable,
        state: &GroupStateTable,
        name: &str,
        host: &str,
    ) -> Option<String> {
        resolve_outbound_name(
            groups,
            outbounds,
            state,
            name,
            &ConnectTarget {
                host: host.into(),
                port: 443,
            },
        )
    }

    fn standing(table: &GroupStateTable, outbound: &str) -> Standing {
        table
            .health_snapshot(outbound)
            .map(|health| health.standing)
            .unwrap_or_default()
    }

    /// An ejected outbound is out until something succeeds through it. No
    /// time brings it back: a flow sent to find out whether it works again
    /// is a flow lost when it does not.
    #[test]
    fn an_ejected_outbound_stays_out_until_something_succeeds_through_it() {
        let table = GroupStateTable::default();

        for _ in 0..OUTBOUND_FALL_THRESHOLD - 1 {
            table.record_failure("proxy-a");
        }
        assert!(!table.is_ejected("proxy-a"), "below the fall threshold");
        table.record_failure("proxy-a");
        assert_eq!(
            standing(&table, "proxy-a"),
            Standing::Ejected { retests: 0 }
        );
        assert_eq!(table.ejected_outbounds(), [("proxy-a".to_string(), 0)]);

        // A probe is what tests it again; a dial that fails at it, sent
        // there by a group that has nothing better, is not a test.
        table.record_failure("proxy-a");
        assert_eq!(
            standing(&table, "proxy-a"),
            Standing::Ejected { retests: 0 }
        );
        table.record_probe_failure("proxy-a");
        table.record_probe_failure("proxy-a");
        assert_eq!(table.ejected_outbounds(), [("proxy-a".to_string(), 2)]);

        table.record_probe_success("proxy-a", Duration::from_millis(20));
        assert!(!table.is_ejected("proxy-a"), "a probe through it succeeded");
        assert!(table.ejected_outbounds().is_empty());

        // And so is a flow's success, where a group still sent one.
        for _ in 0..OUTBOUND_FALL_THRESHOLD {
            table.record_probe_failure("proxy-b");
        }
        assert!(table.is_ejected("proxy-b"), "probes eject as dials do");
        table.record_success("proxy-b");
        assert!(!table.is_ejected("proxy-b"));
    }

    /// One success brings an ejected outbound back, on probation: until the
    /// rise threshold a single failure ejects it again, and each such
    /// ejection is tested after a longer wait.
    #[test]
    fn an_outbound_back_from_ejection_is_on_probation_until_the_rise_threshold() {
        let table = GroupStateTable::default();
        for _ in 0..OUTBOUND_FALL_THRESHOLD {
            table.record_failure("proxy-a");
        }
        table.record_probe_failure("proxy-a");
        assert_eq!(
            standing(&table, "proxy-a"),
            Standing::Ejected { retests: 1 }
        );

        table.record_success("proxy-a");
        assert_eq!(
            standing(&table, "proxy-a"),
            Standing::Probation { retests: 1 }
        );
        table.record_failure("proxy-a");
        assert_eq!(
            standing(&table, "proxy-a"),
            Standing::Ejected { retests: 2 },
            "one failure on probation ejects again"
        );

        for _ in 0..OUTBOUND_RISE_THRESHOLD {
            table.record_success("proxy-a");
        }
        assert_eq!(standing(&table, "proxy-a"), Standing::Healthy);
        // In good standing again, it takes the fall threshold to eject it,
        // and its tests start over.
        for _ in 0..OUTBOUND_FALL_THRESHOLD - 1 {
            table.record_failure("proxy-a");
        }
        assert_eq!(standing(&table, "proxy-a"), Standing::Healthy);
        table.record_failure("proxy-a");
        assert_eq!(
            standing(&table, "proxy-a"),
            Standing::Ejected { retests: 0 }
        );
    }

    #[test]
    fn an_ejected_outbound_is_tested_again_after_ever_longer_waits() {
        assert_eq!(retest_delay(0), Duration::from_secs(30));
        assert_eq!(retest_delay(1), Duration::from_secs(60));
        assert_eq!(retest_delay(3), Duration::from_secs(240));
        for retests in [4, 5, 31, 32, u32::MAX] {
            assert_eq!(retest_delay(retests), Duration::from_secs(300), "{retests}");
        }
    }

    /// The probe loop is told of an ejection, each one, and of nothing else.
    #[tokio::test]
    async fn an_ejection_wakes_what_waits_for_one() {
        use std::future::Future;
        use std::task::{Context, Poll, Waker};

        let table = GroupStateTable::default();
        let mut told = std::pin::pin!(table.ejection_notified());
        let mut context = Context::from_waker(Waker::noop());
        table.record_failure("proxy-a");
        table.record_success("proxy-a");
        assert_eq!(told.as_mut().poll(&mut context), Poll::Pending);
        for _ in 0..OUTBOUND_FALL_THRESHOLD {
            table.record_failure("proxy-a");
        }
        assert_eq!(told.as_mut().poll(&mut context), Poll::Ready(()));

        // One made while nothing waited is not lost.
        table.record_success("proxy-a");
        table.record_probe_failure("proxy-a");
        assert!(table.is_ejected("proxy-a"));
        table.ejection_notified().await;
    }

    /// With every member ejected a group has nothing better than an ejected
    /// one, and what probes said no longer tells them apart. It answers with
    /// the member a dial failed at longest ago, so each failed dial moves it
    /// on, and a member that works is found by the dials themselves.
    #[test]
    fn with_every_member_ejected_a_group_moves_on_with_each_failed_dial() {
        let outbounds = direct_outbounds(&["a", "b", "c"]);
        let groups = HashMap::from([
            (
                "Fall".to_string(),
                group(PolicyGroupKind::Fallback, &["a", "b", "c"]),
            ),
            (
                "Fast".to_string(),
                group(PolicyGroupKind::UrlTest, &["a", "b", "c"]),
            ),
            (
                "Spread".to_string(),
                group(PolicyGroupKind::LoadBalance, &["a", "b", "c"]),
            ),
        ]);
        let state = GroupStateTable::default();
        let node = |name: &str| resolve(&groups, &outbounds, &state, name, "example.com");
        state.set_probe_ewma_for_test("a", 30_000);
        state.set_probe_ewma_for_test("b", 20_000);
        state.set_probe_ewma_for_test("c", 10_000);

        // Probes ejected "b" and "c", which carried no flow: no dial has
        // failed at them. Then "a", which carried them all, died.
        for outbound in ["b", "c"] {
            for _ in 0..OUTBOUND_FALL_THRESHOLD {
                state.record_probe_failure(outbound);
            }
        }
        assert_eq!(node("Fall").as_deref(), Some("a"));
        assert_eq!(node("Fast").as_deref(), Some("a"));
        for _ in 0..OUTBOUND_FALL_THRESHOLD {
            state.record_failure("a");
        }
        assert_eq!(
            node("Fall").as_deref(),
            Some("b"),
            "the first member no dial has failed at"
        );
        assert_eq!(
            node("Fast").as_deref(),
            Some("c"),
            "the fastest member no dial has failed at"
        );
        assert_ne!(node("Spread").as_deref(), Some("a"));

        // Each dial that fails moves the groups on, round and round.
        state.record_failure("b");
        assert_eq!(node("Fall").as_deref(), Some("c"));
        assert_eq!(node("Fast").as_deref(), Some("c"));
        assert_eq!(node("Spread").as_deref(), Some("c"));
        state.record_failure("c");
        for name in ["Fall", "Fast", "Spread"] {
            assert_eq!(node(name).as_deref(), Some("a"), "{name}: the oldest");
        }
        state.record_failure("a");
        for name in ["Fall", "Fast", "Spread"] {
            assert_eq!(node(name).as_deref(), Some("b"), "{name}: the oldest");
        }

        // The dial that succeeds brings its member back, and the groups
        // stay with it.
        state.record_success("b");
        state.record_failure("c");
        for name in ["Fall", "Fast", "Spread"] {
            assert_eq!(node(name).as_deref(), Some("b"), "{name}: back");
        }
    }

    #[test]
    fn selection_is_per_group_and_overwritable() {
        let table = GroupStateTable::default();
        assert_eq!(table.selection("Group"), None);

        table.select("Group", "proxy-a");
        assert_eq!(table.selection("Group").as_deref(), Some("proxy-a"));

        table.select("Group", "proxy-b");
        assert_eq!(table.selection("Group").as_deref(), Some("proxy-b"));
        assert_eq!(table.selection("Other"), None);
    }

    #[test]
    fn select_group_honors_selection_and_falls_back_when_stale() {
        let outbounds = direct_outbounds(&["a", "b"]);
        let groups =
            HashMap::from([("G".to_string(), group(PolicyGroupKind::Select, &["a", "b"]))]);
        let state = GroupStateTable::default();

        assert_eq!(
            resolve(&groups, &outbounds, &state, "G", "x").as_deref(),
            Some("a"),
            "no selection resolves to the first member"
        );

        state.select("G", "b");
        assert_eq!(
            resolve(&groups, &outbounds, &state, "G", "x").as_deref(),
            Some("b")
        );

        // Selection ignores health: an ejected node the user picked stays.
        state.eject_for_test("b");
        assert_eq!(
            resolve(&groups, &outbounds, &state, "G", "x").as_deref(),
            Some("b")
        );

        state.select("G", "removed-node");
        assert_eq!(
            resolve(&groups, &outbounds, &state, "G", "x").as_deref(),
            Some("a"),
            "stale selection falls back to the first member"
        );
    }

    /// What a host reports is the member as the group declares it — a
    /// nested group by its own name — and it follows the same health the
    /// dials follow.
    #[test]
    fn a_report_names_the_member_the_group_dials_through() {
        let outbounds = direct_outbounds(&["a", "b"]);
        let groups = HashMap::from([
            (
                "Fast".to_string(),
                group(PolicyGroupKind::UrlTest, &["Inner", "b"]),
            ),
            (
                "Fall".to_string(),
                group(PolicyGroupKind::Fallback, &["Inner", "b"]),
            ),
            ("Inner".to_string(), group(PolicyGroupKind::Select, &["a"])),
            (
                "Spread".to_string(),
                group(PolicyGroupKind::LoadBalance, &["a", "b"]),
            ),
            ("Chain".to_string(), group(PolicyGroupKind::Relay, &["a"])),
        ]);
        let state = GroupStateTable::default();
        let report = |name| group_member_in_use(&groups, &outbounds, &state, name);

        state.set_probe_ewma_for_test("a", 10_000);
        state.set_probe_ewma_for_test("b", 50_000);
        assert_eq!(
            report("Fast").as_deref(),
            Some("Inner"),
            "the fastest member, as the nested group it is, not the node behind it"
        );
        assert_eq!(
            report("Fall").as_deref(),
            Some("Inner"),
            "the first member whose node is not ejected"
        );
        state.set_probe_ewma_for_test("a", 100_000);
        assert_eq!(
            report("Fast").as_deref(),
            Some("b"),
            "the member that is fastest now"
        );
        assert_eq!(
            report("Spread"),
            None,
            "a LoadBalance group maps each target to its own member"
        );
        assert_eq!(report("Chain"), None, "a Relay group dials all of them");
        assert_eq!(report("Nothing"), None, "a name no group has");

        state.eject_for_test("a");
        assert_eq!(
            report("Fast").as_deref(),
            Some("b"),
            "an ejected member is not reported"
        );
        assert_eq!(
            report("Fall").as_deref(),
            Some("b"),
            "the Fallback report steps around the ejected member's group"
        );
    }

    /// A report is an observation: the pick a UrlTest group dials through
    /// and the version a resolution's lifetime hangs on are the dials' to
    /// move.
    #[test]
    fn a_report_leaves_the_sticky_pick_and_the_version_alone() {
        let outbounds = direct_outbounds(&["a", "b"]);
        let groups = HashMap::from([(
            "Fast".to_string(),
            group(PolicyGroupKind::UrlTest, &["a", "b"]),
        )]);
        let state = GroupStateTable::default();
        state.set_probe_ewma_for_test("a", 100_000);
        state.set_probe_ewma_for_test("b", 50_000);
        assert_eq!(
            resolve(&groups, &outbounds, &state, "Fast", "x").as_deref(),
            Some("b"),
            "the dial picks the fastest"
        );

        // "a" comes back inside the tolerance band of the pick: both the
        // dial and the report keep the member in use.
        state.set_probe_ewma_for_test("a", 45_000);
        assert_eq!(
            group_member_in_use(&groups, &outbounds, &state, "Fast").as_deref(),
            Some("b"),
            "the report reads the pick the dials made"
        );
        assert_eq!(
            resolve(&groups, &outbounds, &state, "Fast", "x").as_deref(),
            Some("b"),
            "improvement inside the band does not move the pick"
        );

        // "a" improves decisively. The report says what the next dial
        // would use, and moves nothing: the version is what sends the
        // flows already routed through the group to another member.
        state.set_probe_ewma_for_test("a", 10_000);
        let version = state.version();
        assert_eq!(
            group_member_in_use(&groups, &outbounds, &state, "Fast").as_deref(),
            Some("a")
        );
        assert_eq!(state.version(), version, "a report advances nothing");
        assert_eq!(
            resolve(&groups, &outbounds, &state, "Fast", "x").as_deref(),
            Some("a"),
            "the dial is what moves the pick"
        );
        assert_ne!(state.version(), version, "and what sends the flows over");
    }

    #[test]
    fn fallback_prefers_declared_order_and_skips_ejected() {
        let outbounds = direct_outbounds(&["a", "b"]);
        let groups = HashMap::from([(
            "G".to_string(),
            group(PolicyGroupKind::Fallback, &["a", "b"]),
        )]);
        let state = GroupStateTable::default();

        assert_eq!(
            resolve(&groups, &outbounds, &state, "G", "x").as_deref(),
            Some("a")
        );

        state.eject_for_test("a");
        assert_eq!(
            resolve(&groups, &outbounds, &state, "G", "x").as_deref(),
            Some("b"),
            "ejected primary fails over to the backup"
        );

        // Ejection protection: with every member ejected the group still
        // resolves (declared order) instead of going dark.
        state.eject_for_test("b");
        assert_eq!(
            resolve(&groups, &outbounds, &state, "G", "x").as_deref(),
            Some("a"),
            "ejection never empties a group"
        );
    }

    #[test]
    fn url_test_prefers_lowest_ewma_and_tolerance_prevents_flapping() {
        let outbounds = direct_outbounds(&["a", "b"]);
        let groups = HashMap::from([(
            "G".to_string(),
            group(PolicyGroupKind::UrlTest, &["a", "b"]),
        )]);
        let state = GroupStateTable::default();

        assert_eq!(
            resolve(&groups, &outbounds, &state, "G", "x").as_deref(),
            Some("a"),
            "unprobed group resolves in declared order"
        );

        state.set_probe_ewma_for_test("a", 100_000);
        state.set_probe_ewma_for_test("b", 50_000);
        assert_eq!(
            resolve(&groups, &outbounds, &state, "G", "x").as_deref(),
            Some("b"),
            "lowest EWMA wins"
        );

        // "a" improves to within the tolerance band of the current pick:
        // the pick must not flap.
        state.set_probe_ewma_for_test("a", 45_000);
        assert_eq!(
            resolve(&groups, &outbounds, &state, "G", "x").as_deref(),
            Some("b"),
            "improvement inside the tolerance band does not switch"
        );

        // "a" improves decisively: switch.
        state.set_probe_ewma_for_test("a", 15_000);
        assert_eq!(
            resolve(&groups, &outbounds, &state, "G", "x").as_deref(),
            Some("a")
        );

        // And the reverse jitter within tolerance keeps the new pick.
        state.set_probe_ewma_for_test("b", 40_000);
        assert_eq!(
            resolve(&groups, &outbounds, &state, "G", "x").as_deref(),
            Some("a")
        );
    }

    #[test]
    fn url_test_skips_ejected_pick() {
        let outbounds = direct_outbounds(&["a", "b"]);
        let groups = HashMap::from([(
            "G".to_string(),
            group(PolicyGroupKind::UrlTest, &["a", "b"]),
        )]);
        let state = GroupStateTable::default();
        state.set_probe_ewma_for_test("a", 10_000);
        state.set_probe_ewma_for_test("b", 50_000);
        assert_eq!(
            resolve(&groups, &outbounds, &state, "G", "x").as_deref(),
            Some("a")
        );

        state.eject_for_test("a");
        assert_eq!(
            resolve(&groups, &outbounds, &state, "G", "x").as_deref(),
            Some("b"),
            "ejected pick is abandoned even though its EWMA is best"
        );
    }

    #[test]
    fn load_balance_is_sticky_per_target_and_remaps_only_ejected_targets() {
        let outbounds = direct_outbounds(&["a", "b", "c"]);
        let groups = HashMap::from([(
            "G".to_string(),
            group(PolicyGroupKind::LoadBalance, &["a", "b", "c"]),
        )]);
        let state = GroupStateTable::default();

        let hosts: Vec<String> = (0..24)
            .map(|index| format!("host-{index}.example"))
            .collect();
        let first_pass: Vec<String> = hosts
            .iter()
            .map(|host| resolve(&groups, &outbounds, &state, "G", host).expect("resolves"))
            .collect();
        let second_pass: Vec<String> = hosts
            .iter()
            .map(|host| resolve(&groups, &outbounds, &state, "G", host).expect("resolves"))
            .collect();
        assert_eq!(first_pass, second_pass, "same target maps to same node");
        let distinct: HashSet<&String> = first_pass.iter().collect();
        assert!(
            distinct.len() > 1,
            "targets spread across members, got {distinct:?}"
        );

        state.eject_for_test("b");
        for (host, before) in hosts.iter().zip(&first_pass) {
            let after = resolve(&groups, &outbounds, &state, "G", host).expect("resolves");
            if before == "b" {
                assert_ne!(after, "b", "targets on the ejected node remap");
            } else {
                assert_eq!(
                    &after, before,
                    "targets on healthy nodes must not move when another node is ejected"
                );
            }
        }
    }

    #[test]
    fn nested_groups_resolve_through_leaf_health() {
        let outbounds = direct_outbounds(&["a", "b"]);
        let groups = HashMap::from([
            (
                "Outer".to_string(),
                group(PolicyGroupKind::Fallback, &["Inner", "b"]),
            ),
            ("Inner".to_string(), group(PolicyGroupKind::UrlTest, &["a"])),
        ]);
        let state = GroupStateTable::default();

        assert_eq!(
            resolve(&groups, &outbounds, &state, "Outer", "x").as_deref(),
            Some("a"),
            "nested group resolves to its leaf"
        );

        // The nested group's health is the health of what it would dial:
        // ejecting the leaf fails the outer group over.
        state.eject_for_test("a");
        assert_eq!(
            resolve(&groups, &outbounds, &state, "Outer", "x").as_deref(),
            Some("b")
        );
    }

    #[test]
    fn resolution_survives_cycles_depth_and_unsupported_kinds() {
        let outbounds = direct_outbounds(&["a"]);
        let state = GroupStateTable::default();

        let cyclic = HashMap::from([
            ("A".to_string(), group(PolicyGroupKind::Select, &["B"])),
            ("B".to_string(), group(PolicyGroupKind::Select, &["A"])),
        ]);
        assert_eq!(resolve(&cyclic, &outbounds, &state, "A", "x"), None);

        let mut deep = HashMap::new();
        for index in 0..(MAX_GROUP_RESOLVE_DEPTH + 8) {
            deep.insert(
                format!("G{index}"),
                group(PolicyGroupKind::Select, &[&format!("G{}", index + 1)]),
            );
        }
        assert_eq!(resolve(&deep, &outbounds, &state, "G0", "x"), None);

        let relay = HashMap::from([("R".to_string(), group(PolicyGroupKind::Relay, &["a"]))]);
        assert_eq!(
            resolve(&relay, &outbounds, &state, "R", "x"),
            None,
            "relay groups are not implemented and must fail resolution, not panic"
        );

        assert_eq!(
            resolve(&HashMap::new(), &outbounds, &state, "nope", "x"),
            None
        );
    }

    #[test]
    fn network_change_reset_clears_health_but_keeps_selection() {
        let table = GroupStateTable::default();
        table.select("G", "b");
        table.record_probe_success("a", Duration::from_millis(80));
        for _ in 0..OUTBOUND_FALL_THRESHOLD {
            table.record_failure("b");
        }
        assert!(table.is_ejected("b"));
        assert!(table.probe_ewma_micros("a").is_some());

        table.reset_for_network_change();

        assert!(!table.is_ejected("b"), "stale ejection cleared");
        assert_eq!(
            table.probe_ewma_micros("a"),
            None,
            "old-network latency history cleared"
        );
        assert_eq!(
            table.selection("G").as_deref(),
            Some("b"),
            "user selection survives network changes"
        );
    }

    #[test]
    fn prune_unknown_drops_stale_names_and_keeps_live_ones() {
        let table = GroupStateTable::default();
        table.select("Live", "a");
        table.select("Gone", "b");
        table.set_url_test_pick("Gone", "b");
        table.record_success("a");
        table.record_success("removed");

        table.prune_unknown(|outbound| outbound == "a", |group| group == "Live");

        assert_eq!(table.selection("Live").as_deref(), Some("a"));
        assert_eq!(table.selection("Gone"), None);
        assert!(table.health_snapshot("a").is_some());
        assert!(table.health_snapshot("removed").is_none());
    }

    #[test]
    fn probe_ewma_blends_toward_new_samples() {
        let table = GroupStateTable::default();
        table.record_probe_success("a", Duration::from_millis(100));
        assert_eq!(table.probe_ewma_micros("a"), Some(100_000));

        table.record_probe_success("a", Duration::from_millis(50));
        assert_eq!(
            table.probe_ewma_micros("a"),
            Some(85_000),
            "EWMA(0.3): 100_000*0.7 + 50_000*0.3"
        );
    }

    #[test]
    fn probe_plans_flatten_groups_dedup_nodes_and_skip_select_only_members() {
        let outbounds = direct_outbounds(&["a", "b", "c", "d", "manual-only"]);
        let mut fast = group(PolicyGroupKind::UrlTest, &["a", "Nested"]);
        fast.interval_seconds = Some(60);
        fast.test_url = Some("http://probe.example/gen204".into());
        let groups = HashMap::from([
            ("Fast".to_string(), fast),
            (
                "Nested".to_string(),
                group(PolicyGroupKind::Fallback, &["b"]),
            ),
            (
                "Slow".to_string(),
                group(PolicyGroupKind::LoadBalance, &["a", "c", "d"]),
            ),
            (
                "Manual".to_string(),
                group(PolicyGroupKind::Select, &["manual-only"]),
            ),
        ]);

        // A node's own URL stands in for a group that names none.
        let node_urls = HashMap::from([
            ("a".to_string(), "http://a.example/".to_string()),
            ("c".to_string(), "http://intranet.example/".to_string()),
        ]);
        let state = GroupStateTable::default();
        let node_dialers = HashMap::new();
        let plans = derive_probe_plans(
            groups.keys().map(String::as_str),
            &groups,
            &outbounds,
            &state,
            &node_urls,
            &node_dialers,
        );

        let names: Vec<&str> = plans.iter().map(|plan| plan.outbound.as_str()).collect();
        assert_eq!(
            names,
            vec!["a", "b", "c", "d"],
            "flattened, deduped, sorted"
        );
        let plan_a = plans
            .iter()
            .find(|plan| plan.outbound == "a")
            .expect("a planned");
        assert_eq!(
            plan_a.interval,
            Duration::from_secs(60),
            "node in several groups probes at the shortest interval"
        );
        assert_eq!(
            plan_a.test_url, "http://probe.example/gen204",
            "the group's URL before the node's"
        );
        let plan_b = plans
            .iter()
            .find(|plan| plan.outbound == "b")
            .expect("b planned");
        assert_eq!(
            plan_b.test_url, "http://probe.example/gen204",
            "a nested member probes as the outer group says"
        );
        let plan_d = plans
            .iter()
            .find(|plan| plan.outbound == "d")
            .expect("d planned");
        assert_eq!(plan_d.test_url, DEFAULT_PROBE_TEST_URL);
        let plan_c = plans
            .iter()
            .find(|plan| plan.outbound == "c")
            .expect("c planned");
        assert_eq!(
            plan_c.interval,
            Duration::from_secs(DEFAULT_PROBE_INTERVAL_SECS)
        );
        assert_eq!(plan_c.test_url, "http://intranet.example/");
        assert!(
            !names.contains(&"manual-only"),
            "select-only members are not probed"
        );
        for plan in &plans {
            assert!(plan.initial_jitter < plan.interval / 2 + Duration::from_millis(1));
        }

        // Reachability scoping: when the root is a `Select` group (`Root`), only
        // the branch currently selected (`RegionA`) and any `dialer-proxy` chain
        // of its nodes (`EntryAuto`) are enrolled; unselected branches (`RegionB`)
        // and empty roots (`Direct` mode) enroll nothing.
        let scoped_outbounds = direct_outbounds(&["a1", "b1", "entry1"]);
        let scoped_groups = HashMap::from([
            (
                "Root".to_string(),
                group(PolicyGroupKind::Select, &["RegionA", "RegionB"]),
            ),
            (
                "RegionA".to_string(),
                group(PolicyGroupKind::UrlTest, &["a1"]),
            ),
            (
                "RegionB".to_string(),
                group(PolicyGroupKind::UrlTest, &["b1"]),
            ),
            (
                "EntryAuto".to_string(),
                group(PolicyGroupKind::Fallback, &["entry1"]),
            ),
        ]);
        let scoped_state = GroupStateTable::default();
        scoped_state.select("Root", "RegionA");
        let dialers = HashMap::from([("a1".to_string(), "EntryAuto".to_string())]);
        let scoped_plans = derive_probe_plans(
            ["Root"],
            &scoped_groups,
            &scoped_outbounds,
            &scoped_state,
            &HashMap::new(),
            &dialers,
        );
        let scoped_names: Vec<&str> = scoped_plans.iter().map(|p| p.outbound.as_str()).collect();
        assert_eq!(scoped_names, vec!["a1", "entry1"]);
        assert!(derive_probe_plans(
            std::iter::empty::<&str>(),
            &scoped_groups,
            &scoped_outbounds,
            &scoped_state,
            &HashMap::new(),
            &dialers,
        )
        .is_empty());
    }

    #[test]
    fn probe_jitter_desynchronizes_many_nodes() {
        let interval = Duration::from_secs(300);
        let jitters: Vec<Duration> = (0..32)
            .map(|index| probe_jitter(&format!("node-{index}"), interval))
            .collect();

        let distinct: HashSet<Duration> = jitters.iter().copied().collect();
        assert!(
            distinct.len() >= 16,
            "32 nodes must not share a handful of probe slots, got {} distinct",
            distinct.len()
        );
        let min = jitters.iter().min().expect("nonempty");
        let max = jitters.iter().max().expect("nonempty");
        assert!(
            max.saturating_sub(*min) >= interval / 10,
            "jitter must spread probes across the interval, got {min:?}..{max:?}"
        );
        assert!(jitters.iter().all(|jitter| *jitter < interval / 2));
    }

    #[test]
    fn load_balance_reuses_cached_candidate_pool_and_refreshes_on_state_changes() {
        let outbounds = direct_outbounds(&["n1", "n2", "n3", "n4"]);
        let groups = HashMap::from([
            (
                "Spread".to_string(),
                group(PolicyGroupKind::LoadBalance, &["n1", "n2", "n3", "n4"]),
            ),
            (
                "Root".to_string(),
                group(PolicyGroupKind::Select, &["Spread", "n1"]),
            ),
            (
                "InnerA".to_string(),
                group(PolicyGroupKind::LoadBalance, &["n1", "n2"]),
            ),
            (
                "OuterLb".to_string(),
                group(PolicyGroupKind::LoadBalance, &["InnerA", "n3"]),
            ),
        ]);
        let state = GroupStateTable::default();
        let target_of = |index: usize| ConnectTarget {
            host: format!("host-{index}.example.com").into(),
            port: 443,
        };

        let first = resolve_outbound_name(&groups, &outbounds, &state, "Root", &target_of(0));
        assert!(first.is_some());
        let cached_arc = state
            .inner
            .read()
            .unwrap()
            .load_balance_pools
            .get("Root")
            .expect("Select -> LoadBalance caches its pool")
            .candidates
            .clone();

        for index in 1..64 {
            let target = target_of(index);
            let fresh_state = GroupStateTable::default();
            let uncached =
                resolve_outbound_name(&groups, &outbounds, &fresh_state, "Root", &target);
            let cached = resolve_outbound_name(&groups, &outbounds, &state, "Root", &target);
            assert_eq!(cached, uncached, "target {index}");
        }
        let cached_after = state
            .inner
            .read()
            .unwrap()
            .load_balance_pools
            .get("Root")
            .unwrap()
            .candidates
            .clone();
        assert!(
            Arc::ptr_eq(&cached_arc, &cached_after),
            "warm LoadBalance hits must reuse the same candidate pool without rebuilding"
        );

        // Ejecting a member invalidates the pool and narrows the candidates
        // until it comes back.
        state.eject_for_test("n1");
        let narrowed: Vec<String> = (0..32)
            .map(|index| {
                resolve_outbound_name(&groups, &outbounds, &state, "Root", &target_of(index))
                    .unwrap()
            })
            .collect();
        assert!(narrowed.iter().all(|chosen| chosen != "n1"));
        state.record_success("n1");
        assert!(
            (0..32).any(|index| {
                resolve_outbound_name(&groups, &outbounds, &state, "Root", &target_of(index))
                    .unwrap()
                    == "n1"
            }),
            "back in the pool"
        );

        // Nested LoadBalance -> LoadBalance depends on target inside its member walk, so it is not cached.
        assert!(
            resolve_outbound_name(&groups, &outbounds, &state, "OuterLb", &target_of(1)).is_some()
        );
        assert!(!state
            .inner
            .read()
            .unwrap()
            .load_balance_pools
            .contains_key("OuterLb"));
    }

    #[test]
    fn group_member_in_use_and_steady_state_record_success_run_under_read_lock() {
        let outbounds = direct_outbounds(&["a", "b"]);
        let groups = HashMap::from([
            (
                "Pick".to_string(),
                group(PolicyGroupKind::Select, &["a", "b"]),
            ),
            (
                "Fall".to_string(),
                group(PolicyGroupKind::Fallback, &["a", "b"]),
            ),
            (
                "Fast".to_string(),
                group(PolicyGroupKind::UrlTest, &["a", "b"]),
            ),
        ]);
        let state = GroupStateTable::default();
        state.set_probe_ewma_for_test("a", 20_000);
        state.set_probe_ewma_for_test("b", 60_000);
        // First success populates the healthy entry (`consecutive_successes == 1`).
        state.record_success("a");
        assert_eq!(
            state.health_snapshot("a").map(|h| (
                h.consecutive_failures,
                h.consecutive_successes,
                h.standing
            )),
            Some((0, 1, Standing::Healthy))
        );

        // Hold an active `RwLockReadGuard` on this thread: any attempt to take
        // `self.inner.write()` inside `group_member_in_use` or steady-state
        // `record_success` would immediately deadlock on the same thread.
        let held_read = state.inner.read().expect("shared read lock");
        assert_eq!(
            group_member_in_use(&groups, &outbounds, &state, "Pick").as_deref(),
            Some("a")
        );
        assert_eq!(
            group_member_in_use(&groups, &outbounds, &state, "Fall").as_deref(),
            Some("a")
        );
        assert_eq!(
            group_member_in_use(&groups, &outbounds, &state, "Fast").as_deref(),
            Some("a")
        );
        state.record_success("a");
        state.record_success("DIRECT");
        drop(held_read);
    }
}
