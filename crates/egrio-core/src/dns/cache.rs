//! Bounded DNS Message caching and request-owned single-flight. A cancelled
//! leader drops its transport and wakes waiters to elect a replacement; no
//! detached query survives the caller that owns it. A negative answer that
//! carries an SOA is cached as RFC 2308 allows (see `wire::negative_ttl`):
//! a name without AAAA records otherwise sends every connection's AAAA
//! question upstream again. Other errors are shared with current waiters but
//! never retained, and no answer is to a query that began before the cache
//! was last cleared.

use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::fmt::Debug;
use std::future::Future;
use std::hash::{BuildHasher, Hash};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use hickory_proto::op::Message;
use tokio::sync::watch;
use tokio::time::{timeout_at, Instant};

use super::wire;

const SHARDS: usize = 16;
const CACHE_CAPACITY: usize = 1024;
#[cfg(test)]
const CACHE_FORGOTTEN: usize = CACHE_CAPACITY / 8;
const MAX_IN_FLIGHT_SLOTS: usize = 4096;

type QueryResult = Result<Message, String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QuerySharing {
    Shared,
    /// Dependency queries may reuse completed answers but cannot wait on a
    /// flight owned by another root query: two roots could otherwise form a
    /// wait cycle even when each individual dependency chain is acyclic.
    Independent,
}

enum Admission<'a, K: Eq + Hash> {
    Leader(Leader<'a, K>),
    Shared(watch::Receiver<Option<FlightResult>>),
    Independent,
}

#[derive(Debug, Clone)]
enum FlightResult {
    Finished {
        result: QueryResult,
        received: Instant,
    },
    Cancelled,
}

#[derive(Debug)]
struct Flight {
    result: watch::Sender<Option<FlightResult>>,
}

#[derive(Debug)]
struct CachedAnswer {
    message: Message,
    inserted: Instant,
    expires: Instant,
    /// The suspension mark at insertion: an answer from before the host
    /// slept has outlived its TTL by the length of the sleep, which the
    /// monotonic `expires` does not count.
    awake: i64,
}

#[derive(Debug)]
struct ShardState<K> {
    cached: HashMap<K, (CachedAnswer, u64)>,
    in_flight: HashMap<K, Arc<Flight>>,
    clock: u64,
}

#[derive(Debug)]
struct CacheShard<K> {
    capacity: usize,
    forgotten: usize,
    state: Mutex<ShardState<K>>,
}

#[derive(Debug)]
pub(crate) struct DnsCache<K> {
    hasher: RandomState,
    shard_mask: usize,
    shards: [CacheShard<K>; SHARDS],
    in_flight_count: AtomicUsize,
    max_in_flight: usize,
}

impl<K> Default for DnsCache<K> {
    fn default() -> Self {
        Self::with_capacity(CACHE_CAPACITY)
    }
}

impl<K> DnsCache<K> {
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        let active_shards = if capacity < SHARDS { 1 } else { SHARDS };
        let shard_mask = active_shards - 1;
        let shards = std::array::from_fn(|index| {
            let shard_cap = if index < active_shards {
                capacity / active_shards + usize::from(index < capacity % active_shards)
            } else {
                0
            };
            CacheShard {
                capacity: shard_cap,
                forgotten: (shard_cap / 8).max(1),
                state: Mutex::new(ShardState {
                    cached: HashMap::new(),
                    in_flight: HashMap::new(),
                    clock: 0,
                }),
            }
        });
        Self {
            hasher: RandomState::new(),
            shard_mask,
            shards,
            in_flight_count: AtomicUsize::new(0),
            max_in_flight: capacity.max(MAX_IN_FLIGHT_SLOTS),
        }
    }

    fn try_acquire_in_flight(&self) -> bool {
        let mut current = self.in_flight_count.load(Ordering::Relaxed);
        loop {
            if current >= self.max_in_flight {
                return false;
            }
            match self.in_flight_count.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }
}

impl<K: Eq + Hash + Clone + Debug> DnsCache<K> {
    fn shard(&self, key: &K) -> &CacheShard<K> {
        let index = (self.hasher.hash_one(key) as usize) & self.shard_mask;
        &self.shards[index]
    }

    /// Drops every cached answer; queries in flight finish for their waiters
    /// but keep nothing: they went out before whatever made the answers stale.
    pub(crate) fn clear(&self) {
        for shard in &self.shards[..=self.shard_mask] {
            let mut state = shard.state.lock().expect("DNS cache shard");
            state.cached.clear();
            state.in_flight.clear();
        }
    }

    pub(crate) async fn resolve(
        &self,
        key: K,
        request_id: u16,
        deadline: Instant,
        sharing: QuerySharing,
        fetch: impl Future<Output = QueryResult>,
    ) -> QueryResult {
        let shard = self.shard(&key);
        let mut fetch = Some(fetch);
        loop {
            let admission = {
                let mut state = shard.state.lock().expect("DNS cache shard");
                let now = Instant::now();
                let next_clock = state.clock.wrapping_add(1);
                if let Some((answer, used)) = state.cached.get_mut(&key) {
                    if answer.expires > now && !crate::suspension::slept_since(answer.awake) {
                        *used = next_clock;
                        let inserted = answer.inserted;
                        let mut message = answer.message.clone();
                        state.clock = next_clock;
                        drop(state);
                        wire::age_ttls(&mut message, now.saturating_duration_since(inserted));
                        message.metadata.id = request_id;
                        return Ok(message);
                    }
                    state.cached.remove(&key);
                }
                if let Some(flight) = state.in_flight.get(&key) {
                    match sharing {
                        QuerySharing::Shared => Admission::Shared(flight.result.subscribe()),
                        QuerySharing::Independent => Admission::Independent,
                    }
                } else if self.try_acquire_in_flight() {
                    let (result, _) = watch::channel(None);
                    let flight = Arc::new(Flight { result });
                    state.in_flight.insert(key.clone(), Arc::clone(&flight));
                    Admission::Leader(Leader {
                        cache: self,
                        shard,
                        key: Some(key.clone()),
                        flight,
                    })
                } else {
                    Admission::Independent
                }
            };
            let mut waiting = match admission {
                Admission::Leader(guard) => {
                    let Some(result) = fetch_before(
                        deadline,
                        fetch.take().expect("only a query owner polls its fetch"),
                    )
                    .await
                    else {
                        drop(guard);
                        return Err("DNS query deadline expired".into());
                    };
                    guard.finish(result.clone());
                    return result.map(|mut message| {
                        message.metadata.id = request_id;
                        message
                    });
                }
                Admission::Independent => {
                    return fetch_before(
                        deadline,
                        fetch.take().expect("independent query owns its fetch"),
                    )
                    .await
                    .ok_or_else(|| "DNS query deadline expired".to_string())?
                    .map(|mut message| {
                        message.metadata.id = request_id;
                        message
                    });
                }
                Admission::Shared(waiting) => waiting,
            };
            // Subscribe while holding the shard lock so publication cannot be
            // missed between finding the flight and beginning to wait.
            let finished = timeout_at(deadline, async {
                loop {
                    if let Some(result) = waiting.borrow_and_update().clone() {
                        return result;
                    }
                    if waiting.changed().await.is_err() {
                        return FlightResult::Cancelled;
                    }
                }
            })
            .await
            .map_err(|_| "DNS query deadline expired".to_string())?;
            match finished {
                FlightResult::Finished { result, received } => {
                    return result.map(|mut message| {
                        wire::age_ttls(
                            &mut message,
                            Instant::now().saturating_duration_since(received),
                        );
                        message.metadata.id = request_id;
                        message
                    })
                }
                FlightResult::Cancelled => continue,
            }
        }
    }

    #[cfg(test)]
    fn age_awake_for_test(&self, key: &K, delta_ms: i64) {
        let mut state = self.shard(key).state.lock().unwrap();
        state.cached.get_mut(key).unwrap().0.awake -= delta_ms;
    }

    #[cfg(test)]
    fn flight_subscribers_for_test(&self, key: &K) -> usize {
        let state = self.shard(key).state.lock().unwrap();
        state
            .in_flight
            .get(key)
            .map_or(0, |flight| flight.result.receiver_count())
    }

    #[cfg(test)]
    fn total_cached_for_test(&self) -> usize {
        self.shards[..=self.shard_mask]
            .iter()
            .map(|shard| shard.state.lock().unwrap().cached.len())
            .sum()
    }

    #[cfg(test)]
    fn total_in_flight_for_test(&self) -> usize {
        self.shards[..=self.shard_mask]
            .iter()
            .map(|shard| shard.state.lock().unwrap().in_flight.len())
            .sum()
    }

    #[cfg(test)]
    fn contains_cached_for_test(&self, key: &K) -> bool {
        self.shard(key)
            .state
            .lock()
            .unwrap()
            .cached
            .contains_key(key)
    }

    #[cfg(test)]
    fn populated_cached_shards_for_test(&self) -> usize {
        self.shards[..=self.shard_mask]
            .iter()
            .filter(|shard| !shard.state.lock().unwrap().cached.is_empty())
            .count()
    }
}

fn insert_cached_answer<K: Eq + Hash>(
    state: &mut ShardState<K>,
    capacity: usize,
    forgotten: usize,
    key: K,
    message: Message,
    ttl: std::time::Duration,
) {
    if capacity == 0 {
        return;
    }
    let inserted = Instant::now();
    state.clock = state.clock.wrapping_add(1);
    let clock = state.clock;
    let entry = CachedAnswer {
        message,
        inserted,
        expires: inserted + ttl,
        awake: crate::suspension::mark(),
    };
    if let Some(existing) = state.cached.get_mut(&key) {
        *existing = (entry, clock);
        return;
    }
    if state.cached.len() >= capacity {
        state.cached.retain(|_, (ans, _)| {
            ans.expires > inserted && !crate::suspension::slept_since(ans.awake)
        });
    }
    if state.cached.len() >= capacity {
        let need = (state.cached.len() + 1 - capacity).max(forgotten);
        evict_cached(&mut state.cached, need);
    }
    state.cached.insert(key, (entry, clock));
}

/// Evicts up to `count` least-recently-used entries from `cached`. Active
/// flights live in `ShardState::in_flight`, never in `cached`.
fn evict_cached<K>(cached: &mut HashMap<K, (CachedAnswer, u64)>, count: usize) {
    if count == 0 || cached.is_empty() {
        return;
    }
    if cached.len() <= count {
        cached.clear();
        return;
    }
    let mut marks: Vec<u64> = cached.values().map(|(_, used)| *used).collect();
    let (_, &mut cutoff, _) = marks.select_nth_unstable(count - 1);
    cached.retain(|_, (_, used)| *used > cutoff);
}

async fn fetch_before(
    deadline: Instant,
    fetch: impl Future<Output = QueryResult>,
) -> Option<QueryResult> {
    let result = timeout_at(deadline, fetch).await.ok()?;
    Some(result.map(|mut message| {
        wire::age_ttls(&mut message, std::time::Duration::ZERO);
        message
    }))
}

struct Leader<'a, K: Eq + Hash> {
    cache: &'a DnsCache<K>,
    shard: &'a CacheShard<K>,
    key: Option<K>,
    flight: Arc<Flight>,
}

impl<K: Eq + Hash> Leader<'_, K> {
    fn finish(mut self, result: QueryResult) {
        let Some(key) = self.key.take() else {
            return;
        };
        let mut state = self.shard.state.lock().expect("DNS cache shard");
        if state
            .in_flight
            .get(&key)
            .is_some_and(|flight| Arc::ptr_eq(flight, &self.flight))
        {
            state.in_flight.remove(&key);
            if let Ok(message) = &result {
                if let Some(ttl) =
                    wire::positive_ttl(message).or_else(|| wire::negative_ttl(message))
                {
                    insert_cached_answer(
                        &mut state,
                        self.shard.capacity,
                        self.shard.forgotten,
                        key,
                        message.clone(),
                        ttl,
                    );
                }
            }
        }
        self.cache.in_flight_count.fetch_sub(1, Ordering::AcqRel);
        drop(state);
        self.flight
            .result
            .send_replace(Some(FlightResult::Finished {
                result,
                received: Instant::now(),
            }));
    }
}

impl<K: Eq + Hash> Drop for Leader<'_, K> {
    fn drop(&mut self) {
        let Some(key) = self.key.take() else {
            return;
        };
        let mut state = self.shard.state.lock().expect("DNS cache shard");
        if state
            .in_flight
            .get(&key)
            .is_some_and(|flight| Arc::ptr_eq(flight, &self.flight))
        {
            state.in_flight.remove(&key);
        }
        self.cache.in_flight_count.fetch_sub(1, Ordering::AcqRel);
        drop(state);
        self.flight
            .result
            .send_replace(Some(FlightResult::Cancelled));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::ResponseCode;
    use hickory_proto::rr::{rdata::TXT, RData, Record, RecordType};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::time::Duration;

    fn answer(ttl: u32) -> Message {
        let request = wire::query("cache.test", RecordType::TXT).unwrap();
        let mut answer = wire::response(&request, ResponseCode::NoError);
        answer.add_answer(Record::from_rdata(
            request.queries.first().unwrap().name().clone(),
            ttl,
            RData::TXT(TXT::try_from(String::from("retained record data")).unwrap()),
        ));
        answer
    }

    /// The answer to an AAAA question for a name with only A records,
    /// with an SOA in authority when `soa` is given (its TTL).
    fn nodata(soa: Option<u32>) -> Message {
        let request = wire::query("v4only.test", RecordType::AAAA).unwrap();
        let mut answer = wire::response(&request, ResponseCode::NoError);
        if let Some(ttl) = soa {
            answer.add_authority(Record::from_rdata(
                hickory_proto::rr::Name::from_ascii("test.").unwrap(),
                ttl,
                RData::SOA(hickory_proto::rr::rdata::SOA::new(
                    hickory_proto::rr::Name::from_ascii("ns.test.").unwrap(),
                    hickory_proto::rr::Name::from_ascii("admin.test.").unwrap(),
                    1,
                    3600,
                    600,
                    86400,
                    3600,
                )),
            ));
        }
        answer
    }

    #[tokio::test(start_paused = true)]
    async fn a_negative_answer_with_an_soa_answers_again_until_its_soa_runs_out() {
        let cache = DnsCache::<String>::default();
        let calls = AtomicUsize::new(0);
        let ask = |key: &'static str, soa| {
            let calls = &calls;
            cache.resolve(
                key.into(),
                1,
                Instant::now() + Duration::from_secs(1),
                QuerySharing::Shared,
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(nodata(soa))
                },
            )
        };
        let first = ask("with soa", Some(300)).await.unwrap();
        assert!(first.answers.is_empty());
        tokio::time::advance(Duration::from_secs(100)).await;
        let again = ask("with soa", Some(300)).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1, "answered from the cache");
        assert!(again.answers.is_empty());
        assert_eq!(again.authorities[0].ttl, 200, "its SOA aged");
        tokio::time::advance(Duration::from_secs(201)).await;
        ask("with soa", Some(300)).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2, "asked again past the SOA");

        // Without an SOA nothing says how long it holds: every query asks.
        ask("without soa", None).await.unwrap();
        ask("without soa", None).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn shared_positive_answer_keeps_records_and_ages_each_callers_ttl_and_id() {
        let cache = DnsCache::<String>::default();
        let calls = AtomicUsize::new(0);
        let fetched = cache
            .resolve(
                "key".into(),
                1,
                Instant::now() + Duration::from_secs(1),
                QuerySharing::Shared,
                async {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(answer(60))
                },
            )
            .await
            .unwrap();
        tokio::time::advance(Duration::from_millis(1500)).await;
        let hit = cache
            .resolve(
                "key".into(),
                2,
                Instant::now() + Duration::from_secs(1),
                QuerySharing::Shared,
                async {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(answer(60))
                },
            )
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(hit.id, 2);
        assert_eq!(hit.answers[0].data, fetched.answers[0].data);
        assert_eq!(hit.answers[0].ttl, 58);
        tokio::time::advance(Duration::from_secs(59)).await;
        cache
            .resolve(
                "key".into(),
                3,
                Instant::now() + Duration::from_secs(1),
                QuerySharing::Shared,
                async {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(answer(60))
                },
            )
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_cleared_cache_fetches_again() {
        let cache = DnsCache::<String>::default();
        let calls = AtomicUsize::new(0);
        let resolve = |id| {
            cache.resolve(
                "key".into(),
                id,
                Instant::now() + Duration::from_secs(1),
                QuerySharing::Shared,
                async {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(answer(600))
                },
            )
        };
        resolve(1).await.unwrap();
        cache.clear();
        resolve(2).await.unwrap();
        resolve(3).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn an_answer_to_a_query_from_before_a_clear_is_not_kept() {
        let cache = DnsCache::<String>::default();
        let calls = AtomicUsize::new(0);
        let (reply, replied) = tokio::sync::oneshot::channel::<()>();
        let slow = cache.resolve(
            "key".into(),
            1,
            Instant::now() + Duration::from_secs(5),
            QuerySharing::Shared,
            async {
                calls.fetch_add(1, Ordering::SeqCst);
                replied.await.unwrap();
                Ok(answer(600))
            },
        );
        let clear_meanwhile = async {
            tokio::task::yield_now().await;
            cache.clear();
            let fresh = cache
                .resolve(
                    "key".into(),
                    7,
                    Instant::now() + Duration::from_secs(1),
                    QuerySharing::Shared,
                    async {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Ok(answer(45))
                    },
                )
                .await
                .unwrap();
            assert_eq!(fresh.answers[0].ttl, 45);
            reply.send(()).unwrap();
        };
        let (answered, ()) = tokio::join!(biased; slow, clear_meanwhile);
        assert_eq!(answered.unwrap().answers[0].ttl, 600);
        let cached = cache
            .resolve(
                "key".into(),
                2,
                Instant::now() + Duration::from_secs(1),
                QuerySharing::Shared,
                async {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(answer(600))
                },
            )
            .await
            .unwrap();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "asked again after the clear"
        );
        assert!(cached.answers[0].ttl <= 45, "the newer answer stays cached");
    }

    #[tokio::test]
    async fn an_answer_from_before_the_host_slept_is_fetched_again() {
        let cache = DnsCache::<String>::default();
        let calls = AtomicUsize::new(0);
        let resolve = |id| {
            cache.resolve(
                "key".into(),
                id,
                Instant::now() + Duration::from_secs(1),
                QuerySharing::Shared,
                async {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(answer(600))
                },
            )
        };
        resolve(1).await.unwrap();
        resolve(2).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // The host sleeps a minute: the wall clock moves on, the monotonic
        // clock the TTL is measured against does not.
        cache.age_awake_for_test(&"key".into(), 60_000);
        resolve(3).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn concurrent_waiters_share_success_errors_and_zero_ttl_without_serial_requeries() {
        for mode in 0..3 {
            let cache = Arc::new(DnsCache::<u8>::default());
            let calls = Arc::new(AtomicUsize::new(0));
            let release = Arc::new(tokio::sync::Notify::new());
            let mut tasks = tokio::task::JoinSet::new();
            for id in 0..16 {
                let cache = cache.clone();
                let calls = calls.clone();
                let release = release.clone();
                tasks.spawn(async move {
                    cache
                        .resolve(
                            1,
                            id,
                            Instant::now() + Duration::from_secs(2),
                            QuerySharing::Shared,
                            async {
                                calls.fetch_add(1, Ordering::SeqCst);
                                release.notified().await;
                                if mode == 1 {
                                    Err("upstream failed".into())
                                } else {
                                    Ok(answer(if mode == 2 { 0 } else { 60 }))
                                }
                            },
                        )
                        .await
                });
            }
            // Wait until all tasks have subscribed to the single current flight.
            loop {
                if cache.flight_subscribers_for_test(&1) == 15 {
                    break;
                }
                tokio::task::yield_now().await;
            }
            release.notify_one();
            while let Some(result) = tasks.join_next().await {
                assert_eq!(result.unwrap().is_err(), mode == 1);
            }
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            // Failure and TTL=0 are not retained for a later request.
            cache
                .resolve(
                    1,
                    99,
                    Instant::now() + Duration::from_secs(1),
                    QuerySharing::Shared,
                    async {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Ok(answer(60))
                    },
                )
                .await
                .unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), if mode == 0 { 1 } else { 2 });
        }
    }

    #[tokio::test]
    async fn cancelled_leader_releases_waiters_to_elect_a_new_owner() {
        let cache = Arc::new(DnsCache::<u8>::default());
        let (entered, started) = tokio::sync::oneshot::channel();
        let first_cache = cache.clone();
        let owner = tokio::spawn(async move {
            first_cache
                .resolve(
                    1,
                    1,
                    Instant::now() + Duration::from_secs(5),
                    QuerySharing::Shared,
                    async {
                        entered.send(()).unwrap();
                        std::future::pending().await
                    },
                )
                .await
        });
        started.await.unwrap();
        let waiter_cache = cache.clone();
        let waiter = tokio::spawn(async move {
            waiter_cache
                .resolve(
                    1,
                    2,
                    Instant::now() + Duration::from_secs(5),
                    QuerySharing::Shared,
                    async { Ok(answer(60)) },
                )
                .await
        });
        tokio::task::yield_now().await;
        owner.abort();
        assert!(owner.await.unwrap_err().is_cancelled());
        let answer = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(answer.id, 2);
    }

    #[tokio::test]
    async fn dependency_query_can_pass_a_pending_foreign_flight_without_replacing_it() {
        let cache = Arc::new(DnsCache::<u8>::default());
        let (entered, started) = tokio::sync::oneshot::channel();
        let (finish, waiting) = tokio::sync::oneshot::channel();
        let owner_cache = cache.clone();
        let owner = tokio::spawn(async move {
            owner_cache
                .resolve(
                    1,
                    1,
                    Instant::now() + Duration::from_secs(5),
                    QuerySharing::Shared,
                    async {
                        entered.send(()).unwrap();
                        waiting.await.unwrap();
                        Ok(answer(60))
                    },
                )
                .await
        });
        started.await.unwrap();
        let independent = tokio::time::timeout(
            Duration::from_secs(1),
            cache.resolve(
                1,
                2,
                Instant::now() + Duration::from_secs(2),
                QuerySharing::Independent,
                async { Ok(answer(20)) },
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(independent.id, 2);
        assert_eq!(independent.answers[0].ttl, 20);
        assert!(
            !owner.is_finished(),
            "independent query must not cancel or replace its peer"
        );
        finish.send(()).unwrap();
        assert_eq!(owner.await.unwrap().unwrap().answers[0].ttl, 60);
        let cached = cache
            .resolve(
                1,
                3,
                Instant::now() + Duration::from_secs(1),
                QuerySharing::Independent,
                async { panic!("dependency lookup should reuse a completed positive answer") },
            )
            .await
            .unwrap();
        assert_eq!(cached.id, 3);
        assert!(cached.answers[0].ttl >= 59);
    }

    #[tokio::test(start_paused = true)]
    async fn waiter_timeout_does_not_cancel_its_owner() {
        let cache = Arc::new(DnsCache::<u8>::default());
        let (finish, waiting) = tokio::sync::oneshot::channel();
        let owner_cache = cache.clone();
        let owner = tokio::spawn(async move {
            owner_cache
                .resolve(
                    1,
                    1,
                    Instant::now() + Duration::from_secs(20),
                    QuerySharing::Shared,
                    async {
                        waiting.await.unwrap();
                        Ok(answer(60))
                    },
                )
                .await
        });
        tokio::task::yield_now().await;
        let error = cache
            .resolve(
                1,
                2,
                Instant::now() + Duration::from_secs(1),
                QuerySharing::Shared,
                async { panic!("waiter must not become owner") },
            )
            .await
            .unwrap_err();
        assert!(error.contains("deadline"));
        assert!(!owner.is_finished());
        finish.send(()).unwrap();
        assert!(owner.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn negative_responses_and_empty_answers_remain_uncached_and_preserve_rcode() {
        for rcode in [
            ResponseCode::NoError,
            ResponseCode::NXDomain,
            ResponseCode::ServFail,
        ] {
            let cache = DnsCache::<u8>::default();
            let calls = AtomicUsize::new(0);
            for id in 0..2 {
                let answer = cache
                    .resolve(
                        1,
                        id,
                        Instant::now() + Duration::from_secs(1),
                        QuerySharing::Shared,
                        async {
                            calls.fetch_add(1, Ordering::SeqCst);
                            Ok(wire::response(
                                &wire::query("empty.test", RecordType::A).unwrap(),
                                rcode,
                            ))
                        },
                    )
                    .await
                    .unwrap();
                assert_eq!(answer.response_code, rcode);
            }
            assert_eq!(calls.load(Ordering::SeqCst), 2);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_expired_leader_hands_the_query_on_to_a_longer_waiter() {
        let cache = Arc::new(DnsCache::<u8>::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let now = Instant::now();

        let short_cache = Arc::clone(&cache);
        let short_calls = Arc::clone(&calls);
        let short = tokio::spawn(async move {
            short_cache
                .resolve(
                    7,
                    1,
                    now + Duration::from_millis(20),
                    QuerySharing::Shared,
                    async move {
                        short_calls.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        Ok(answer(60))
                    },
                )
                .await
        });
        tokio::task::yield_now().await;

        let long_cache = Arc::clone(&cache);
        let long_calls = Arc::clone(&calls);
        let long = tokio::spawn(async move {
            long_cache
                .resolve(
                    7,
                    2,
                    now + Duration::from_millis(500),
                    QuerySharing::Shared,
                    async move {
                        long_calls.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        Ok(answer(60))
                    },
                )
                .await
        });

        assert!(short.await.unwrap().is_err());
        let reply = long
            .await
            .unwrap()
            .expect("longer waiter elects new leader");
        assert_eq!(reply.id, 2);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn retained_slots_are_bounded_across_shards_and_uncacheable_queries_leave_no_shells() {
        let cache = DnsCache::<usize>::default();
        let deadline = Instant::now() + Duration::from_secs(5);
        for key in 0..CACHE_CAPACITY * 3 {
            let _ = cache
                .resolve(key, 1, deadline, QuerySharing::Shared, async {
                    Err("transient failure".into())
                })
                .await;
        }
        assert_eq!(cache.total_cached_for_test(), 0);
        assert_eq!(cache.total_in_flight_for_test(), 0);

        for key in 0..CACHE_CAPACITY * 3 + 5 {
            cache
                .resolve(key, 1, deadline, QuerySharing::Shared, async {
                    Ok(answer(60))
                })
                .await
                .unwrap();
        }
        assert_eq!(cache.populated_cached_shards_for_test(), SHARDS);
        let retained = cache.total_cached_for_test();
        assert!(retained <= CACHE_CAPACITY);
        assert!(retained > CACHE_CAPACITY - CACHE_FORGOTTEN);
        assert!(!cache.contains_cached_for_test(&0));
        assert_eq!(cache.total_in_flight_for_test(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn an_in_flight_query_survives_cache_eviction_pressure_and_coalesces_waiters() {
        let cache = Arc::new(DnsCache::<usize>::default());
        let slow_calls = Arc::new(AtomicUsize::new(0));
        let deadline = Instant::now() + Duration::from_secs(5);

        let leader_cache = Arc::clone(&cache);
        let leader_calls = Arc::clone(&slow_calls);
        let leader = tokio::spawn(async move {
            leader_cache
                .resolve(0, 11, deadline, QuerySharing::Shared, async move {
                    leader_calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    Ok(answer(60))
                })
                .await
        });
        tokio::task::yield_now().await;

        // Churn more than CACHE_CAPACITY distinct completed queries while key 0 is in flight.
        for key in 1..=CACHE_CAPACITY * 2 {
            cache
                .resolve(key, 1, deadline, QuerySharing::Shared, async {
                    Ok(answer(60))
                })
                .await
                .unwrap();
        }

        // A second caller for key 0 must still join the existing flight instead of starting a second query.
        let waiter_cache = Arc::clone(&cache);
        let waiter_calls = Arc::clone(&slow_calls);
        let waiter = tokio::spawn(async move {
            waiter_cache
                .resolve(0, 22, deadline, QuerySharing::Shared, async move {
                    waiter_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(answer(60))
                })
                .await
        });

        let first = leader.await.unwrap().unwrap();
        let second = waiter.await.unwrap().unwrap();
        assert_eq!(first.id, 11);
        assert_eq!(second.id, 22);
        assert_eq!(
            slow_calls.load(Ordering::SeqCst),
            1,
            "in-flight query must not be evicted and re-fetched under capacity churn"
        );

        // And the completed answer remains cached in key 0's shard afterwards.
        let cached = cache
            .resolve(0, 33, deadline, QuerySharing::Shared, async {
                panic!("completed in-flight answer should be served from cache")
            })
            .await
            .unwrap();
        assert_eq!(cached.id, 33);
    }

    #[tokio::test(start_paused = true)]
    async fn concurrent_in_flight_slots_are_bounded_and_drain_once_idle() {
        let cache = Arc::new(DnsCache::<usize>::default());
        let deadline = Instant::now() + Duration::from_secs(5);
        let (release_tx, release_rx) = watch::channel(false);

        let total = MAX_IN_FLIGHT_SLOTS + 64;
        let started = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::with_capacity(total);
        for key in 0..total {
            let cache = Arc::clone(&cache);
            let started = Arc::clone(&started);
            let mut rx = release_rx.clone();
            handles.push(tokio::spawn(async move {
                cache
                    .resolve(key, 1, deadline, QuerySharing::Shared, async move {
                        started.fetch_add(1, Ordering::Release);
                        while !*rx.borrow_and_update() {
                            rx.changed().await.unwrap();
                        }
                        Ok(answer(60))
                    })
                    .await
            }));
        }
        while started.load(Ordering::Acquire) < total {
            tokio::task::yield_now().await;
        }
        assert_eq!(cache.total_in_flight_for_test(), MAX_IN_FLIGHT_SLOTS);

        release_tx.send(true).unwrap();
        for handle in handles {
            handle.await.unwrap().unwrap();
        }

        // Separated `in_flight` drains immediately on completion, and `cached`
        // never exceeds `CACHE_CAPACITY`.
        assert_eq!(cache.total_in_flight_for_test(), 0);
        assert!(cache.total_cached_for_test() <= CACHE_CAPACITY);
    }
}
