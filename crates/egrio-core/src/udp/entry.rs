//! One session of the table: the target identities its client addressed,
//! the transports they share or own, and when the session may give way.

use super::*;

/// Where a session keeps a transport.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum SocketKey {
    /// The transport every identity of the session routed to this outbound
    /// shares.
    Shared(String),
    /// One identity's own: a name the proxy resolves, or a name that
    /// resolved to an address another identity on the shared transport
    /// claims (see [`ReplyTable`]).
    Own(AssociationKey),
}

/// Inline single-entry map that spills to a `HashMap` only when a session
/// addresses multiple target identities or multiple transports. Nearly every
/// captured UDP session holds one identity and one transport, so keeping that
/// common case inline saves ~900 B of `HashMap` bucket capacity per session
/// and avoids hashing on single-entry lookups.
pub(super) enum SmallMap<K, V> {
    Empty,
    One(K, V),
    Many(HashMap<K, V>),
}

impl<K, V> Default for SmallMap<K, V> {
    fn default() -> Self {
        Self::Empty
    }
}

pub(super) enum SmallMapIter<'a, K, V> {
    Empty,
    One(Option<(&'a K, &'a V)>),
    Many(std::collections::hash_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for SmallMapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Empty => None,
            Self::One(item) => item.take(),
            Self::Many(iter) => iter.next(),
        }
    }
}

pub(super) enum SmallMapValues<'a, K, V> {
    Empty,
    One(Option<&'a V>),
    Many(std::collections::hash_map::Values<'a, K, V>),
}

impl<'a, K, V> Iterator for SmallMapValues<'a, K, V> {
    type Item = &'a V;
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Empty => None,
            Self::One(item) => item.take(),
            Self::Many(iter) => iter.next(),
        }
    }
}

pub(super) enum SmallMapValuesMut<'a, K, V> {
    Empty,
    One(Option<&'a mut V>),
    Many(std::collections::hash_map::ValuesMut<'a, K, V>),
}

impl<'a, K, V> Iterator for SmallMapValuesMut<'a, K, V> {
    type Item = &'a mut V;
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Empty => None,
            Self::One(item) => item.take(),
            Self::Many(iter) => iter.next(),
        }
    }
}

pub(super) enum SmallMapDrain<K, V> {
    Empty,
    One(Option<(K, V)>),
    Many(std::collections::hash_map::IntoIter<K, V>),
}

impl<K, V> Iterator for SmallMapDrain<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Empty => None,
            Self::One(item) => item.take(),
            Self::Many(iter) => iter.next(),
        }
    }
}

impl<K: Eq + std::hash::Hash, V> SmallMap<K, V> {
    pub(super) fn new() -> Self {
        Self::Empty
    }

    pub(super) fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::One(_, _) => 1,
            Self::Many(map) => map.len(),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(super) fn contains_key(&self, key: &K) -> bool {
        match self {
            Self::Empty => false,
            Self::One(k, _) => k == key,
            Self::Many(map) => map.contains_key(key),
        }
    }

    pub(super) fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Empty => None,
            Self::One(k, v) => (k == key).then_some(v),
            Self::Many(map) => map.get(key),
        }
    }

    pub(super) fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        match self {
            Self::Empty => None,
            Self::One(k, v) => (k == key).then_some(v),
            Self::Many(map) => map.get_mut(key),
        }
    }

    pub(super) fn insert(&mut self, key: K, value: V) -> Option<V> {
        match std::mem::replace(self, Self::Empty) {
            Self::Empty => {
                *self = Self::One(key, value);
                None
            }
            Self::One(existing_key, existing_value) => {
                if existing_key == key {
                    *self = Self::One(key, value);
                    Some(existing_value)
                } else {
                    let mut map = HashMap::with_capacity(2);
                    map.insert(existing_key, existing_value);
                    map.insert(key, value);
                    *self = Self::Many(map);
                    None
                }
            }
            Self::Many(mut map) => {
                let prev = map.insert(key, value);
                *self = Self::Many(map);
                prev
            }
        }
    }

    pub(super) fn remove(&mut self, key: &K) -> Option<V> {
        match self {
            Self::Empty => None,
            Self::One(existing_key, _) if existing_key == key => {
                let Self::One(_, value) = std::mem::replace(self, Self::Empty) else {
                    unreachable!()
                };
                Some(value)
            }
            Self::One(_, _) => None,
            Self::Many(map) => {
                let removed = map.remove(key);
                if map.len() <= 1 {
                    let mut iter = std::mem::take(map).into_iter();
                    *self = match iter.next() {
                        Some((k, v)) => Self::One(k, v),
                        None => Self::Empty,
                    };
                }
                removed
            }
        }
    }

    pub(super) fn retain(&mut self, mut keep: impl FnMut(&K, &mut V) -> bool) {
        match self {
            Self::Empty => {}
            Self::One(k, v) => {
                if !keep(k, v) {
                    *self = Self::Empty;
                }
            }
            Self::Many(map) => {
                map.retain(|k, v| keep(k, v));
                if map.len() <= 1 {
                    let mut iter = std::mem::take(map).into_iter();
                    *self = match iter.next() {
                        Some((k, v)) => Self::One(k, v),
                        None => Self::Empty,
                    };
                }
            }
        }
    }

    pub(super) fn drain(&mut self) -> SmallMapDrain<K, V> {
        match std::mem::replace(self, Self::Empty) {
            Self::Empty => SmallMapDrain::Empty,
            Self::One(k, v) => SmallMapDrain::One(Some((k, v))),
            Self::Many(map) => SmallMapDrain::Many(map.into_iter()),
        }
    }

    pub(super) fn iter(&self) -> SmallMapIter<'_, K, V> {
        match self {
            Self::Empty => SmallMapIter::Empty,
            Self::One(k, v) => SmallMapIter::One(Some((k, v))),
            Self::Many(map) => SmallMapIter::Many(map.iter()),
        }
    }

    pub(super) fn values(&self) -> SmallMapValues<'_, K, V> {
        match self {
            Self::Empty => SmallMapValues::Empty,
            Self::One(_, v) => SmallMapValues::One(Some(v)),
            Self::Many(map) => SmallMapValues::Many(map.values()),
        }
    }

    pub(super) fn values_mut(&mut self) -> SmallMapValuesMut<'_, K, V> {
        match self {
            Self::Empty => SmallMapValuesMut::Empty,
            Self::One(_, v) => SmallMapValuesMut::One(Some(v)),
            Self::Many(map) => SmallMapValuesMut::Many(map.values_mut()),
        }
    }
}

/// Shared liveness and LRU timestamp of one [`Identity`], checked lock-free by
/// [`PumpUdpSend`] so evicting or rerouting an identity invalidates learned
/// fast-path handles immediately while active fast-path traffic refreshes LRU.
#[derive(Debug)]
pub(super) struct IdentityLease {
    alive: AtomicBool,
    used_at_unix: AtomicI64,
}

impl IdentityLease {
    pub(super) fn new(now: i64) -> Arc<Self> {
        Arc::new(Self {
            alive: AtomicBool::new(true),
            used_at_unix: AtomicI64::new(now),
        })
    }

    #[inline]
    pub(super) fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    #[inline]
    pub(super) fn touch(&self, now: i64) {
        if self.used_at_unix.load(Ordering::Relaxed) < now {
            self.used_at_unix.fetch_max(now, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(super) fn used_at_unix(&self) -> i64 {
        self.used_at_unix.load(Ordering::Relaxed)
    }

    #[inline]
    pub(super) fn kill(&self) {
        self.alive.store(false, Ordering::Release);
    }
}

/// Owner-side guard inside [`Identity`]: dropping an identity on eviction,
/// prune, reroute, reclaim, or session teardown automatically kills its lease.
pub(super) struct IdentityOwnerLease(Arc<IdentityLease>);

impl IdentityOwnerLease {
    pub(super) fn new(now: i64) -> Self {
        Self(IdentityLease::new(now))
    }

    #[inline]
    pub(super) fn share(&self) -> Arc<IdentityLease> {
        Arc::clone(&self.0)
    }

    #[inline]
    pub(super) fn touch(&self, now: i64) {
        self.0.touch(now);
    }

    #[inline]
    pub(super) fn used_at_unix(&self) -> i64 {
        self.0.used_at_unix()
    }

    #[inline]
    pub(super) fn kill(&self) {
        self.0.kill();
    }

    #[cfg(test)]
    pub(super) fn set_used_at_for_test(&self, unix: i64) {
        self.0.used_at_unix.store(unix, Ordering::Relaxed);
    }
}

impl Drop for IdentityOwnerLease {
    fn drop(&mut self) {
        self.0.kill();
    }
}

/// Shared per-session datagram counters so lock-free [`PumpReceived`] drains
/// maintain exact `sent_when_answered` exchange-vs-stream reclaim state.
#[derive(Debug, Default)]
pub(super) struct SessionCounters {
    pub(super) total_sent: AtomicU64,
    pub(super) sent_when_answered: AtomicU64,
}

/// Global byte budget shared across all UDP send mailboxes and pending fake-IP
/// preparations (`CoreCapacityConfig::max_udp_queued_bytes`).
#[derive(Debug)]
pub(super) struct UdpQueueBudget {
    used: AtomicUsize,
    limit: usize,
}

impl Default for UdpQueueBudget {
    fn default() -> Self {
        Self::new(crate::CoreCapacityConfig::default().max_udp_queued_bytes)
    }
}

impl UdpQueueBudget {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            used: AtomicUsize::new(0),
            limit,
        }
    }

    pub(super) fn try_reserve(&self, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        self.used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current
                    .checked_add(bytes)
                    .filter(|&next| next <= self.limit)
            })
            .is_ok()
    }

    pub(super) fn release(&self, bytes: usize) {
        if bytes > 0 {
            let prev = self.used.fetch_sub(bytes, Ordering::AcqRel);
            debug_assert!(
                prev >= bytes,
                "UDP queue budget underflow: {prev} < {bytes}"
            );
        }
    }

    #[cfg(test)]
    pub(super) fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }
}

/// One target identity of a session ([`AssociationKey`]): its route, pinned
/// while it lives, and where its datagrams go.
pub(super) struct Identity {
    pub(super) route: crate::rule_engine::RouteDecision,
    /// The concrete outbound the route resolved to.
    pub(super) outbound: String,
    pub(super) used_seq: u64,
    pub(super) lease: IdentityOwnerLease,
    pub(super) state: IdentityState,
}

pub(super) enum IdentityState {
    /// A fake IP whose name resolves before it joins a transport, so that
    /// the transport knows which replies are its; its datagrams wait here.
    Preparing(Preparation),
    Ready {
        socket: SessionUdpSocket,
        /// A fake IP's binding; `None` for the real identity.
        claim: Option<Arc<Claim>>,
    },
}

pub(super) struct Preparation {
    /// Tells this preparation from a later one of the same identity.
    pub(super) id: u64,
    /// The datagrams sent meanwhile, in order: each one's target and payload.
    pub(super) pending: VecDeque<(ConnectTarget, Vec<u8>)>,
    /// Their bytes, so the queue is bounded in both.
    pub(super) pending_bytes: usize,
    /// Global byte budget holding `pending_bytes` while waiting.
    pub(super) budget: Option<Arc<UdpQueueBudget>>,
    /// The association slot it holds until it joins a transport, which it
    /// hands to a transport it opens.
    pub(super) slot: Option<tokio::sync::OwnedSemaphorePermit>,
    pub(super) task: Option<JoinHandle<()>>,
}

impl Preparation {
    pub(super) fn release_budget(&mut self) {
        let bytes = std::mem::replace(&mut self.pending_bytes, 0);
        if let Some(budget) = &self.budget {
            budget.release(bytes);
        }
    }
}

impl Drop for Preparation {
    fn drop(&mut self) {
        self.release_budget();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl Identity {
    #[inline]
    pub(super) fn lru_key(&self) -> (i64, u64) {
        (self.lease.used_at_unix(), self.used_seq)
    }

    /// Whether its datagrams still have somewhere to go.
    fn is_live(&self) -> bool {
        match &self.state {
            IdentityState::Preparing(_) => true,
            IdentityState::Ready { socket, .. } => socket.accepts_sends(),
        }
    }

    pub(super) fn uses(&self, socket: &SessionUdpSocket) -> bool {
        matches!(&self.state, IdentityState::Ready { socket: current, .. } if Arc::ptr_eq(current, socket))
    }
}

/// What admission saw of an identity before it routed outside the table's
/// lock.
pub(super) enum Observed {
    Absent,
    Ready(SessionUdpSocket),
    Preparing(u64),
}

impl Observed {
    pub(super) fn of<'a>(
        entry: Option<&'a UdpSessionEntry>,
        key: &AssociationKey,
    ) -> (Self, Option<&'a Identity>) {
        match entry.and_then(|entry| entry.identities.get(key)) {
            Some(identity) => match &identity.state {
                IdentityState::Ready { socket, .. } if socket.accepts_sends() => {
                    (Self::Ready(Arc::clone(socket)), Some(identity))
                }
                IdentityState::Ready { .. } => (Self::Absent, None),
                IdentityState::Preparing(preparation) => {
                    (Self::Preparing(preparation.id), Some(identity))
                }
            },
            None => (Self::Absent, None),
        }
    }

    pub(super) fn is(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Absent, Self::Absent) => true,
            (Self::Ready(observed), Self::Ready(current)) => Arc::ptr_eq(observed, current),
            (Self::Preparing(observed), Self::Preparing(current)) => observed == current,
            _ => false,
        }
    }
}

pub(super) static NEXT_PREPARATION: AtomicU64 = AtomicU64::new(0);
pub(super) static NEXT_OWNER_TICKET: AtomicU64 = AtomicU64::new(0);
pub(super) static NEXT_IDENTITY_USE: AtomicU64 = AtomicU64::new(1);

pub(super) fn next_identity_use() -> u64 {
    NEXT_IDENTITY_USE.fetch_add(1, Ordering::Relaxed)
}

pub(super) struct UdpSessionEntry {
    /// The target identities the client addressed.
    pub(super) identities: SmallMap<AssociationKey, Identity>,
    /// Its live transports.
    pub(super) sockets: SmallMap<SocketKey, SessionUdpSocket>,
    pub(super) retired_sockets: std::collections::VecDeque<SessionUdpSocket>,
    pub(super) stats: NativeUdpSession,
    pub(super) user_traffic: Option<crate::telemetry::UdpUserLease>,
    /// Non-zero while a background attribution lookup is running for this
    /// session instance, so at most one backfill task runs per session and a
    /// late answer never writes into a replacement session at the same key.
    pub(super) owner_ticket: u64,
    /// Unix seconds of the latest client-originated datagram folded into
    /// `stats`; combined with live sockets' [`PumpSent::at_unix`] by
    /// [`Self::last_outbound_unix`] for the RFC 4787 REQ-6 outbound-only idle
    /// timer. Kept separate from `stats.updated_at_unix` (which also advances
    /// on inbound replies) so active download streams stay non-reclaimable
    /// under table pressure while remote keepalives cannot extend idle expiry.
    pub(super) last_outbound_unix: i64,
    /// Shared outbound/answered datagram counters across slow-path and
    /// lock-free pump/drain paths.
    pub(super) counters: Arc<SessionCounters>,
}

impl UdpSessionEntry {
    pub(super) fn new(
        stats: NativeUdpSession,
        user_traffic: Option<crate::telemetry::UdpUserLease>,
    ) -> Self {
        let last_outbound_unix = stats.updated_at_unix;
        let counters = Arc::new(SessionCounters {
            total_sent: AtomicU64::new(stats.packets_sent),
            sent_when_answered: AtomicU64::new(0),
        });
        Self {
            identities: SmallMap::new(),
            sockets: SmallMap::new(),
            retired_sockets: std::collections::VecDeque::new(),
            stats,
            user_traffic,
            owner_ticket: 0,
            last_outbound_unix,
            counters,
        }
    }

    #[inline]
    pub(super) fn user_counters(&self) -> Option<&Arc<crate::telemetry::UserTrafficCounters>> {
        self.user_traffic
            .as_ref()
            .and_then(crate::telemetry::UdpUserLease::counters)
    }

    pub(super) fn virtual_identity_count(&self) -> usize {
        self.identities
            .iter()
            .filter(|(key, _)| matches!(key, AssociationKey::Virtual { .. }))
            .count()
    }

    pub(super) fn real_identity_count(&self) -> usize {
        self.identities
            .iter()
            .filter(|(key, _)| matches!(key, AssociationKey::Real(_)))
            .count()
    }

    /// Evicts the least-recently-used `Ready` `Virtual` identity when the owner
    /// has reached [`UDP_PREPARING_PER_OWNER`], keeping `Preparing` and `Real`
    /// identities intact.
    pub(super) fn evict_lru_ready_virtual(&mut self) -> bool {
        let victim = self
            .identities
            .iter()
            .filter_map(|(key, identity)| match (key, &identity.state) {
                (AssociationKey::Virtual { .. }, IdentityState::Ready { .. }) => {
                    Some((identity.lru_key(), key.clone()))
                }
                _ => None,
            })
            .min_by_key(|(lru, _)| *lru)
            .map(|(_, key)| key);
        let Some(victim) = victim else {
            return false;
        };
        if let Some(removed) = self.identities.remove(&victim) {
            self.release_identity(&victim, removed);
            true
        } else {
            false
        }
    }

    /// Evicts the least-recently-used `Ready` `Real` identity when the owner
    /// has reached [`UDP_REAL_IDENTITIES_PER_OWNER`], never evicting
    /// `Preparing` identities.
    pub(super) fn evict_lru_ready_real(&mut self) -> bool {
        let victim = self
            .identities
            .iter()
            .filter_map(|(key, identity)| match (key, &identity.state) {
                (AssociationKey::Real(_), IdentityState::Ready { .. }) => {
                    Some((identity.lru_key(), key.clone()))
                }
                _ => None,
            })
            .min_by_key(|(lru, _)| *lru)
            .map(|(_, key)| key);
        let Some(victim) = victim else {
            return false;
        };
        if let Some(removed) = self.identities.remove(&victim) {
            self.release_identity(&victim, removed);
            true
        } else {
            false
        }
    }

    pub(super) fn fold_socket_counters(&mut self, socket: &SessionUdpSocket) {
        let sent_at = socket.pump_sent.fold_into(&mut self.stats);
        self.last_outbound_unix = self.last_outbound_unix.max(sent_at);
        socket.pump_received.fold_into(&mut self.stats);
    }

    /// Whether no identity, live socket or retired socket remains in this
    /// session.
    pub(super) fn is_empty(&self) -> bool {
        self.identities.is_empty() && self.sockets.is_empty() && self.retired_sockets.is_empty()
    }

    pub(super) fn prune_drained(&mut self) {
        let Self {
            identities,
            sockets,
            retired_sockets,
            stats,
            last_outbound_unix,
            ..
        } = self;
        let mut keep = |socket: &SessionUdpSocket| {
            let drained = socket.is_drained();
            if drained {
                socket.in_table.store(false, Ordering::Release);
                let sent_at = socket.pump_sent.fold_into(stats);
                *last_outbound_unix = (*last_outbound_unix).max(sent_at);
                socket.pump_received.fold_into(stats);
            }
            !drained
        };
        sockets.retain(|_, socket| keep(socket));
        retired_sockets.retain(|socket| keep(socket));
        identities.retain(|_, identity| identity.is_live());
    }

    /// Puts `socket` at `key`, retiring the one it replaces so that the
    /// replies queued there still drain.
    pub(super) fn install(&mut self, key: SocketKey, socket: SessionUdpSocket) {
        socket.in_table.store(true, Ordering::Release);
        if let Some(previous) = self.sockets.insert(key, socket) {
            previous.retire();
            self.retired_sockets.push_back(previous);
        }
    }

    /// Takes away an identity that no longer sends where it did, and its
    /// transport with it when no other identity uses that.
    pub(super) fn release_identity(&mut self, key: &AssociationKey, identity: Identity) {
        identity.lease.kill();
        let IdentityState::Ready { socket, .. } = identity.state else {
            return;
        };
        // Its claim on the transport's replies goes with it, whether or not
        // the transport itself stays.
        socket.replies.remove(key);
        if self.identities.values().any(|other| other.uses(&socket)) {
            return;
        }
        let Some(key) = self
            .sockets
            .iter()
            .find_map(|(key, current)| Arc::ptr_eq(current, &socket).then(|| key.clone()))
        else {
            return;
        };
        let released = self.sockets.remove(&key).expect("current socket exists");
        if self.retired_sockets.len() < UDP_RETIRED_SOCKET_MAX {
            released.retire();
            self.retired_sockets.push_back(released);
        } else {
            self.fold_socket_counters(&released);
            released.in_table.store(false, Ordering::Release);
            released.abort();
        }
    }

    /// Releases an identity whose route changed during a policy reroute: kills
    /// its lease, removes its reply claim, and aborts its transport if no
    /// surviving identity shares it (without keeping stale-policy sockets in
    /// `retired_sockets`).
    pub(super) fn release_identity_for_reroute(
        &mut self,
        key: &AssociationKey,
        identity: Identity,
        aborted: &mut Vec<SessionUdpSocket>,
    ) {
        identity.lease.kill();
        let IdentityState::Ready { socket, .. } = identity.state else {
            return;
        };
        socket.replies.remove(key);
        if self.identities.values().any(|other| other.uses(&socket)) {
            return;
        }
        let Some(sock_key) = self
            .sockets
            .iter()
            .find_map(|(k, current)| Arc::ptr_eq(current, &socket).then(|| k.clone()))
        else {
            return;
        };
        let released = self
            .sockets
            .remove(&sock_key)
            .expect("current socket exists");
        self.fold_socket_counters(&released);
        released.in_table.store(false, Ordering::Release);
        aborted.push(released);
    }

    /// Hands back at once the association slots its preparing identities
    /// hold, for a table that reclaims the session.
    pub(super) fn reclaim_preparations(&mut self) {
        for identity in self.identities.values_mut() {
            identity.lease.kill();
            if let IdentityState::Preparing(preparation) = &mut identity.state {
                preparation.release_budget();
                preparation.slot.take();
                if let Some(task) = preparation.task.take() {
                    task.abort();
                }
            }
        }
    }

    /// Whether a transport, or a name on its way to one, still takes its
    /// datagrams.
    fn has_live_transport(&self) -> bool {
        self.sockets.values().any(|socket| socket.accepts_sends())
            || self
                .identities
                .values()
                .any(|identity| matches!(identity.state, IdentityState::Preparing(_)))
    }

    /// The session's statistics with what the pump sent and drained on its sockets.
    pub(super) fn current_stats(&self) -> NativeUdpSession {
        let mut stats = self.stats.clone();
        for socket in self.sockets.values().chain(self.retired_sockets.iter()) {
            socket.pump_sent.add_to(&mut stats);
            socket.pump_received.add_to(&mut stats);
        }
        stats
    }

    /// Snapshot of this session's final counters and egress binding before its
    /// sockets are drained and aborted.
    pub(super) fn final_stats(&self) -> NativeUdpSession {
        let mut stats = self.current_stats();
        stats.egress_interface = self
            .sockets
            .values()
            .chain(self.retired_sockets.iter())
            .find_map(|socket| socket.egress_interface());
        stats
    }

    /// Latest activity in either direction, for stream-vs-exchange
    /// classification under table pressure and LRU eviction order.
    pub(super) fn last_active_unix(&self) -> i64 {
        self.sockets
            .values()
            .chain(self.retired_sockets.iter())
            .map(|socket| {
                socket
                    .pump_sent
                    .at_unix
                    .load(Ordering::Relaxed)
                    .max(socket.pump_received.at_unix.load(Ordering::Relaxed))
            })
            .fold(self.stats.updated_at_unix, i64::max)
    }

    /// Latest client-originated datagram time across `stats` and live/retired
    /// pump sockets, for the RFC 4787 REQ-6 outbound-only idle timer.
    pub(super) fn last_outbound_unix(&self) -> i64 {
        self.sockets
            .values()
            .chain(self.retired_sockets.iter())
            .map(|socket| socket.pump_sent.at_unix.load(Ordering::Relaxed))
            .fold(self.last_outbound_unix, i64::max)
    }

    /// Every datagram the session sent, the pump's included.
    pub(super) fn packets_sent(&self) -> u64 {
        self.sockets
            .values()
            .chain(self.retired_sockets.iter())
            .map(|socket| socket.pump_sent.packets.load(Ordering::Relaxed))
            .fold(self.stats.packets_sent, u64::saturating_add)
    }

    /// Every datagram the session received, lock-free socket drains included.
    pub(super) fn packets_received(&self) -> u64 {
        self.sockets
            .values()
            .chain(self.retired_sockets.iter())
            .map(|socket| socket.pump_received.packets.load(Ordering::Relaxed))
            .fold(self.stats.packets_received, u64::saturating_add)
    }

    /// Whether an admission that finds no room may take this session's
    /// place (see [`reclaim_sessions`]): none of its sockets takes datagrams
    /// any more, or it has only a name on its way to a transport and nothing
    /// has come back, or its traffic ended within `UDP_EXCHANGE_SECONDS` of
    /// its start and its latest datagram was answered or has waited that
    /// long since. A client that sends again from the same port (a new
    /// exchange on a reused source port) keeps the session until that
    /// datagram is answered. Streams keep their place until they idle out,
    /// and so does a session with replies waiting for a drain.
    pub(super) fn reclaimable(&self, now: i64) -> bool {
        if self
            .sockets
            .values()
            .chain(self.retired_sockets.iter())
            .any(|socket| socket.holds_replies())
        {
            return false;
        }
        if !self.has_live_transport() {
            return true;
        }
        // Only a name on its way to a transport is live here, nothing has
        // come back, and the preparation has outlasted a working one: the
        // session has established nothing, so under a full table it yields
        // to the admission asking for its place.
        let received = self.packets_received();
        if received == 0
            && !self.sockets.values().any(|socket| socket.accepts_sends())
            && now - self.stats.created_at_unix >= UDP_PREPARING_YIELD_SECONDS
        {
            return true;
        }
        let last = self.last_active_unix();
        let answered = received > 0
            && self.packets_sent() <= self.counters.sent_when_answered.load(Ordering::Relaxed);
        last - self.stats.created_at_unix < UDP_EXCHANGE_SECONDS
            && (answered || now - last >= UDP_EXCHANGE_SECONDS)
    }

    /// Whether an established stream has been completely quiet in both
    /// directions long enough (`UDP_STREAM_QUIET_YIELD_SECONDS`) to yield by
    /// LRU once short exchanges alone could not free a slot.
    pub(super) fn quiet_stream_evictable(&self, now: i64) -> bool {
        if self
            .sockets
            .values()
            .chain(self.retired_sockets.iter())
            .any(|socket| socket.holds_replies())
        {
            return false;
        }
        if self.packets_received() == 0
            && !self.sockets.values().any(|socket| socket.accepts_sends())
            && now - self.stats.created_at_unix < UDP_PREPARING_YIELD_SECONDS
        {
            return false;
        }
        now.saturating_sub(self.last_active_unix()) >= UDP_STREAM_QUIET_YIELD_SECONDS
    }

    pub(super) fn take_sockets(&mut self, sockets: &mut Vec<SessionUdpSocket>) {
        for (_, socket) in self.sockets.drain() {
            socket.in_table.store(false, Ordering::Release);
            sockets.push(socket);
        }
        for socket in self.retired_sockets.drain(..) {
            socket.in_table.store(false, Ordering::Release);
            sockets.push(socket);
        }
    }
}
