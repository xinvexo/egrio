//! What gives way to an admission that finds no room: exchanges that ended,
//! and preparations that outlasted any that could still work.

use super::*;

pub(super) fn is_idle_since(last_outbound_unix: i64, now: i64) -> bool {
    now.saturating_sub(last_outbound_unix) > UDP_SESSION_IDLE_SECONDS
}

/// The reclaimable sessions other than `keep`'s give way. Those of a user
/// `capped` names all go: its cap refuses it whatever room the table has,
/// and a sweep looks at every such user, not only the one asking, because
/// one that finds nothing stands for a moment for them all. While `full`
/// holds -- the table or the association quota has no room for the admission
/// that asked -- the least recently active of the rest go as well: a batch
/// of them, then more while it still holds. Without it, one-shot exchanges
/// would hold their slots and sockets for the whole idle timeout and refuse
/// every new flow meanwhile.
/// They leave the table at once and end as [`Reclaimed`].
pub(super) fn reclaim_sessions(
    entries: &mut HashMap<UdpSessionKey, UdpSessionEntry>,
    keep: &UdpSessionKey,
    now: i64,
    full: impl Fn(&HashMap<UdpSessionKey, UdpSessionEntry>) -> bool,
    per_user: &HashMap<Arc<str>, usize>,
    per_user_cap: usize,
) -> Vec<UdpSessionEntry> {
    let capped = |user: &Arc<str>| per_user.get(user).is_some_and(|held| *held >= per_user_cap);
    let (of_capped, mut stale): (Vec<_>, Vec<_>) = entries
        .iter()
        .filter(|(key, entry)| *key != keep && entry.reclaimable(now))
        .map(|(key, entry)| (entry.last_active_unix(), key.clone()))
        .partition(|(_, key)| key.user.as_ref().is_some_and(capped));
    let mut reclaimed = Vec::with_capacity(of_capped.len());
    let mut freed_per_user: HashMap<Arc<str>, usize> = HashMap::new();
    for (_, key) in &of_capped {
        if let Some(entry) = reclaim_session(entries, key) {
            if let Some(user) = &key.user {
                *freed_per_user.entry(Arc::clone(user)).or_insert(0) += 1;
            }
            reclaimed.push(entry);
        }
    }

    // Second-tier per-user LRU fallback: if any user is still at `per_user_cap`
    // after all of its short exchanges gave way, evict the stalest quiet
    // streams (`>= UDP_STREAM_QUIET_YIELD_SECONDS`) of that user so abandoned
    // QUIC connections cannot block its new UDP flows for 300 seconds.
    let still_capped = |user: &Arc<str>| {
        let held = per_user.get(user).copied().unwrap_or(0);
        let freed = freed_per_user.get(user).copied().unwrap_or(0);
        held.saturating_sub(freed) >= per_user_cap
    };
    if per_user.keys().any(still_capped) {
        let mut quiet_by_user: HashMap<Arc<str>, Vec<(i64, UdpSessionKey)>> = HashMap::new();
        for (key, entry) in entries.iter() {
            if key != keep && entry.quiet_stream_evictable(now) {
                if let Some(user) = key.user.as_ref().filter(|u| still_capped(u)) {
                    quiet_by_user
                        .entry(Arc::clone(user))
                        .or_default()
                        .push((entry.last_active_unix(), key.clone()));
                }
            }
        }
        let user_batch = (per_user_cap / 8).max(1);
        for (user, mut candidates) in quiet_by_user {
            let held = per_user.get(&user).copied().unwrap_or(0);
            let freed = freed_per_user.get(&user).copied().unwrap_or(0);
            let min_needed = (held.saturating_sub(freed) + 1).saturating_sub(per_user_cap);
            let take = user_batch.max(min_needed).min(candidates.len());
            if take < candidates.len() {
                candidates.select_nth_unstable_by_key(take, |(at, _)| *at);
            }
            for (_, key) in candidates.into_iter().take(take) {
                reclaimed.extend(reclaim_session(entries, &key));
            }
        }
    }

    if !full(entries) {
        return reclaimed;
    }
    let batch = UDP_RECLAIM_BATCH.min(stale.len());
    if batch < stale.len() {
        stale.select_nth_unstable_by_key(batch, |(at, _)| *at);
    }
    let (first, rest) = stale.split_at_mut(batch);
    reclaimed.reserve(batch);
    for (_, key) in first.iter() {
        reclaimed.extend(reclaim_session(entries, key));
    }
    if full(entries) {
        rest.sort_unstable_by_key(|(at, _)| *at);
        for (_, key) in rest.iter() {
            if !full(entries) {
                break;
            }
            reclaimed.extend(reclaim_session(entries, key));
        }
    }

    // Second-tier global LRU fallback: if the table or association slots are
    // still full after reclaiming every short exchange, evict quiet streams
    // (`>= UDP_STREAM_QUIET_YIELD_SECONDS`) oldest-first.
    if full(entries) {
        let mut quiet_streams: Vec<(i64, UdpSessionKey)> = entries
            .iter()
            .filter(|(key, entry)| *key != keep && entry.quiet_stream_evictable(now))
            .map(|(key, entry)| (entry.last_active_unix(), key.clone()))
            .collect();
        let stream_batch = (UDP_RECLAIM_BATCH / 4).max(1).min(quiet_streams.len());
        if stream_batch < quiet_streams.len() {
            quiet_streams.select_nth_unstable_by_key(stream_batch, |(at, _)| *at);
        }
        let (first_streams, rest_streams) = quiet_streams.split_at_mut(stream_batch);
        for (_, key) in first_streams.iter() {
            reclaimed.extend(reclaim_session(entries, key));
        }
        if full(entries) {
            rest_streams.sort_unstable_by_key(|(at, _)| *at);
            for (_, key) in rest_streams.iter() {
                if !full(entries) {
                    break;
                }
                reclaimed.extend(reclaim_session(entries, key));
            }
        }
    }
    reclaimed
}

fn reclaim_session(
    entries: &mut HashMap<UdpSessionKey, UdpSessionEntry>,
    key: &UdpSessionKey,
) -> Option<UdpSessionEntry> {
    let mut entry = entries.remove(key)?;
    if let Some(lease) = &mut entry.user_traffic {
        lease.release();
    }
    for socket in entry.sockets.values().chain(entry.retired_sockets.iter()) {
        socket.reclaim();
    }
    entry.reclaim_preparations();
    Some(entry)
}

/// Sessions the table reclaimed during one admission. Dropped after the
/// table's lock on every way out of admission, it ends their actors and frees
/// them in a task of their own: aborting a task schedules it and may wake a
/// worker, and freeing a session drops its mailbox, waking its actor. Done
/// by the packet pump a batch at a time, under the lock, this was four tenths
/// of its admission work in a storm of new flows.
pub(super) struct Reclaimed<'a> {
    pub(super) runtime: &'a NativeCoreRuntime,
    pub(super) entries: Vec<UdpSessionEntry>,
}

impl Drop for Reclaimed<'_> {
    fn drop(&mut self) {
        if self.entries.is_empty() {
            return;
        }
        let entries = std::mem::take(&mut self.entries);
        self.runtime.task_tracker().spawn(async move {
            for entry in &entries {
                for socket in entry.sockets.values().chain(entry.retired_sockets.iter()) {
                    socket.actor_task.abort();
                }
            }
        });
    }
}

#[cfg(feature = "bench-internals")]
pub(super) fn evict_oldest_session(
    sessions: &mut HashMap<UdpSessionKey, UdpSessionEntry>,
) -> Option<UdpSessionEntry> {
    let oldest_key = sessions
        .iter()
        .min_by_key(|(_, entry)| entry.stats.updated_at_unix)
        .map(|(key, _)| key.clone())?;
    sessions.remove(&oldest_key)
}
