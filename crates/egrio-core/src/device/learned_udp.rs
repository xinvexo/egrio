//! The captured UDP flows one packet pump sends for itself.
//!
//! Once a flow's association is up the pump keeps where its datagrams go
//! ([`PumpUdpSend`]), and the following ones skip routing, the session
//! table's lock and, on a transport the pump drives, the session's actor.
//!
//! A flow is kept while its association can take its datagrams. The pump
//! meets the end of one only when the same flow sends again, and most flows
//! never do: a query and its answer, a probe, a call that is over. So the
//! map is gone through as flows are learned, at most once in
//! [`LEARNED_FLOWS_PASS`], and what that pass finds without an association
//! leaves. Without it every flow a capture had carried stayed until the map
//! was full, each holding its association's allocation, and a pump that had
//! seen [`LEARNED_FLOWS`] of them kept that many for good.
//!
//! The pass rides on learning, which already costs a routing decision, so
//! nothing the pump does per packet or per wait reads a clock for it.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use hashbrown::HashMap;

use crate::udp::PumpUdpSend;

/// A captured flow: the client's endpoint and the destination it named.
pub(super) type UdpFlowEnds = (SocketAddr, SocketAddr);

/// Flows a pump keeps. Past this many it forgets the least recently used
/// [`LEARNED_FLOWS_FORGOTTEN`] of them, which the next datagram of each
/// relearns. Forgetting them all instead -- which is what it used to do --
/// cost every other application on the machine its fast path whenever one
/// client minted flows fast enough to fill the map: a BitTorrent peer sweep
/// does it every few seconds, and each forgotten flow's next datagram pays
/// an owner lookup, a routing pass and a session table walk again.
const LEARNED_FLOWS: usize = 4096;
/// Flows a full map forgets at once, so the pass behind it is paid once for
/// a batch of new flows instead of for each one (the same shape of batch as
/// the UDP session table's reclaim).
const LEARNED_FLOWS_FORGOTTEN: usize = LEARNED_FLOWS / 8;
/// The least time between two passes over a map that is not full. A pass
/// asks every flow whether it can still be sent on, a few dozen nanoseconds
/// each, so a full map costs it a few hundred microseconds: once in ten
/// seconds that is nothing, and a flow whose association ended is gone by
/// the first flow learned this long after.
const LEARNED_FLOWS_PASS: Duration = Duration::from_secs(10);

/// Where a learned flow's datagrams go, as far as keeping the flow goes.
pub(crate) trait LearnedSend {
    /// Whether the flow's association still takes its datagrams.
    fn is_live(&self) -> bool;
}

impl LearnedSend for PumpUdpSend {
    fn is_live(&self) -> bool {
        PumpUdpSend::is_live(self)
    }
}

impl LearnedSend for usize {
    fn is_live(&self) -> bool {
        true
    }
}

/// One learned flow, with the mark of its last datagram.
struct Learned<S> {
    send: S,
    used: u64,
}

pub(crate) struct LearnedUdpFlows<S = PumpUdpSend, K = UdpFlowEnds> {
    flows: HashMap<K, Learned<S>>,
    /// Counts every learn and every datagram of a learned flow, so a full
    /// map can tell which flows are still in use. One per datagram, so no
    /// two flows ever hold the same mark.
    mark: u64,
    /// When the map was last gone through.
    passed: Instant,
}

impl<S: LearnedSend, K: Eq + std::hash::Hash> LearnedUdpFlows<S, K> {
    pub(crate) fn new() -> Self {
        Self {
            flows: HashMap::new(),
            mark: 0,
            passed: Instant::now(),
        }
    }

    /// Where the flow's datagrams go, if the pump learned it.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn get(&self, flow: &K) -> Option<&S> {
        self.flows.get(flow).map(|learned| &learned.send)
    }

    /// [`Self::get`] for a datagram of the flow, which counts as its use.
    pub(crate) fn used(&mut self, flow: &K) -> Option<&S> {
        let learned = self.flows.get_mut(flow)?;
        self.mark += 1;
        learned.used = self.mark;
        Some(&learned.send)
    }

    pub(crate) fn forget(&mut self, flow: &K) {
        self.flows.remove(flow);
    }

    #[cfg(feature = "server")]
    pub(crate) fn forget_where(&mut self, mut predicate: impl FnMut(&K) -> bool) {
        self.flows.retain(|key, _| !predicate(key));
    }

    /// Keeps `send` for the flow.
    pub(crate) fn learn(&mut self, flow: K, send: S) {
        self.learn_at(flow, send, Instant::now());
    }

    fn learn_at(&mut self, flow: K, send: S, now: Instant) {
        let full = self.flows.len() >= LEARNED_FLOWS;
        if full || now.saturating_duration_since(self.passed) >= LEARNED_FLOWS_PASS {
            self.passed = now;
            self.flows.retain(|_, learned| learned.send.is_live());
            // A full map comes out with room for a batch whatever the pass
            // found, so the next one is a batch away.
            if full && self.flows.len() > LEARNED_FLOWS - LEARNED_FLOWS_FORGOTTEN {
                forget_least_used(&mut self.flows, |learned| learned.used);
            }
            // The table of a burst that is over goes back.
            if self.flows.capacity() > 4 * self.flows.len().max(16) {
                self.flows.shrink_to(2 * self.flows.len());
            }
        }
        self.mark += 1;
        self.flows.insert(
            flow,
            Learned {
                send,
                used: self.mark,
            },
        );
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.flows.len()
    }
}

/// Forgets the [`LEARNED_FLOWS_FORGOTTEN`] least recently used flows. Marks
/// are unique, so this drops exactly that many, and it costs one pass over
/// the map per batch rather than per new flow.
fn forget_least_used<K: Eq + std::hash::Hash, V>(
    flows: &mut HashMap<K, V>,
    mark: impl Fn(&V) -> u64,
) {
    let mut marks: Vec<u64> = flows.values().map(&mark).collect();
    let Some(last) = marks.len().checked_sub(1) else {
        return;
    };
    let cut = LEARNED_FLOWS_FORGOTTEN.saturating_sub(1).min(last);
    let (_, &mut oldest_kept, _) = marks.select_nth_unstable(cut);
    // The batch is counted as well as compared: marks the pump assigns are
    // unique, but nothing in the type says so, and under ties a comparison
    // alone would take the whole map -- which is the behaviour this replaced.
    let mut forgotten = 0;
    flows.retain(|_, flow| {
        if mark(flow) > oldest_kept || forgotten >= LEARNED_FLOWS_FORGOTTEN {
            return true;
        }
        forgotten += 1;
        false
    });
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::net::Ipv4Addr;
    use std::rc::Rc;

    use super::*;

    /// A flow's association, as far as keeping the flow goes: whether it is
    /// still there.
    type Association = Rc<Cell<bool>>;

    impl LearnedSend for Association {
        fn is_live(&self) -> bool {
            self.get()
        }
    }

    fn flow(index: usize) -> UdpFlowEnds {
        (
            SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 40_000)),
            SocketAddr::from((Ipv4Addr::from(0x0b00_0000 + index as u32), 443)),
        )
    }

    fn flows_at(started: Instant) -> LearnedUdpFlows<Association> {
        let mut flows = LearnedUdpFlows::new();
        flows.passed = started;
        flows
    }

    fn learn(flows: &mut LearnedUdpFlows<Association>, index: usize, now: Instant) -> Association {
        let association = Association::new(Cell::new(true));
        flows.learn_at(flow(index), Rc::clone(&association), now);
        association
    }

    /// A capture that goes on for days learns flows without end, and nearly
    /// all of them are over soon after: what the pump keeps has to follow
    /// the associations still there, not everything it has ever carried.
    #[test]
    fn flows_whose_association_ended_leave_at_the_next_pass() {
        // Ten new flows a second for an hour, each over after half a minute.
        const PER_SECOND: usize = 10;
        const OPEN_SECONDS: usize = 30;
        const FLOWS: usize = 3600 * PER_SECOND;
        let started = Instant::now();
        let mut flows = flows_at(started);
        let mut open = VecDeque::new();
        // What is still open, and what ended since the pass before.
        let bound = PER_SECOND * (OPEN_SECONDS + LEARNED_FLOWS_PASS.as_secs() as usize + 1);
        for index in 0..FLOWS {
            let now = started + Duration::from_millis((index * 1000 / PER_SECOND) as u64);
            open.push_back(learn(&mut flows, index, now));
            if open.len() > OPEN_SECONDS * PER_SECOND {
                open.pop_front().expect("an open association").set(false);
            }
            assert!(
                flows.len() <= bound,
                "{} flows are kept for {} associations",
                flows.len(),
                open.len()
            );
        }
        assert!(
            (0..open.len()).all(|back| flows.get(&flow(FLOWS - 1 - back)).is_some()),
            "the flows that still have an association stay learned"
        );
    }

    /// Between two passes nothing is asked of the flows already there: a
    /// storm of new ones must not walk the map for each.
    #[test]
    fn a_map_that_is_not_full_is_gone_through_once_in_the_interval() {
        let started = Instant::now();
        let mut flows = flows_at(started);
        let ended = learn(&mut flows, 0, started);
        ended.set(false);

        learn(&mut flows, 1, started + LEARNED_FLOWS_PASS / 2);
        assert!(flows.get(&flow(0)).is_some(), "no pass yet");

        learn(&mut flows, 2, started + LEARNED_FLOWS_PASS);
        assert!(flows.get(&flow(0)).is_none(), "the pass took it");
        assert_eq!(flows.len(), 2);
    }

    /// The table of a burst goes back once the burst has: a client that
    /// swept a few thousand peers and left must not size the map for good.
    #[test]
    fn the_map_gives_back_the_table_of_a_burst_that_ended() {
        let started = Instant::now();
        let mut flows = flows_at(started);
        let burst: Vec<_> = (0..LEARNED_FLOWS - 1)
            .map(|index| learn(&mut flows, index, started))
            .collect();
        let grown = flows.flows.capacity();
        for association in &burst[1..] {
            association.set(false);
        }

        learn(&mut flows, LEARNED_FLOWS, started + LEARNED_FLOWS_PASS);

        assert_eq!(flows.len(), 2);
        assert!(flows.get(&flow(0)).is_some(), "the flow still open stays");
        assert!(
            flows.flows.capacity() < grown / 32,
            "{} places are kept for two flows after a burst of {grown}",
            flows.flows.capacity()
        );
    }

    /// A full map of flows that can all still be sent on loses its oldest
    /// batch, not all of it: one client minting flows must not cost the rest
    /// of the machine its fast path.
    #[test]
    fn a_full_map_of_live_flows_forgets_its_least_used_batch() {
        let started = Instant::now();
        let mut flows = flows_at(started);
        let associations: Vec<_> = (0..LEARNED_FLOWS)
            .map(|index| learn(&mut flows, index, started))
            .collect();
        assert_eq!(flows.len(), LEARNED_FLOWS);
        // The oldest flow is in use again; the next oldest are not.
        assert!(flows.used(&flow(0)).is_some());

        learn(&mut flows, LEARNED_FLOWS, started);

        assert_eq!(flows.len(), LEARNED_FLOWS - LEARNED_FLOWS_FORGOTTEN + 1);
        assert!(flows.get(&flow(0)).is_some(), "a flow in use is kept");
        assert!(
            (1..=LEARNED_FLOWS_FORGOTTEN).all(|index| flows.get(&flow(index)).is_none()),
            "the batch that went is the least recently used one"
        );
        assert!((LEARNED_FLOWS_FORGOTTEN + 1..=LEARNED_FLOWS)
            .all(|index| flows.get(&flow(index)).is_some()));
        drop(associations);
    }

    /// A full map whose pass frees only a little still comes out with room
    /// for a batch: otherwise the next few flows would each pay a pass.
    #[test]
    fn a_full_map_comes_out_of_its_pass_with_room_for_a_batch() {
        let started = Instant::now();
        let mut flows = flows_at(started);
        let associations: Vec<_> = (0..LEARNED_FLOWS)
            .map(|index| learn(&mut flows, index, started))
            .collect();
        for association in &associations[..3] {
            association.set(false);
        }

        learn(&mut flows, LEARNED_FLOWS, started);

        assert!(flows.len() <= LEARNED_FLOWS - LEARNED_FLOWS_FORGOTTEN + 1);
        assert!(flows.len() > LEARNED_FLOWS - 2 * LEARNED_FLOWS_FORGOTTEN);
        assert!(
            (0..3).all(|index| flows.get(&flow(index)).is_none()),
            "what the pass found without an association went first"
        );
    }

    /// The marks a pump assigns are unique, but nothing in the map's type says
    /// so; ties must not take the whole map with them.
    #[test]
    fn forgetting_flows_that_share_a_mark_keeps_the_rest() {
        let mut flows: HashMap<u32, u64> =
            (0..LEARNED_FLOWS as u32).map(|index| (index, 7)).collect();

        forget_least_used(&mut flows, |mark| *mark);

        assert_eq!(
            flows.len(),
            LEARNED_FLOWS - LEARNED_FLOWS_FORGOTTEN,
            "one batch went, however old the rest looked"
        );
    }
}
