//! What the flows through one node share -- an OpenVPN session, a carrier's
//! connection -- and the opening of it: one at a time, run by a task of the
//! egress policy's, for every flow that waits.
//!
//! A flow that finds nothing to ride joins the opening in flight or starts
//! it, and all of them have its outcome together: what it opened, kept for
//! them and for the flows after them, or its failure. The opening belongs to
//! none of them. A flow that gives up, or whose client goes away, takes
//! nothing with it, and the next finds the opening as far along as it got.
//! Run instead by the flow that started it, with the others waiting at a
//! lock, an opening is lost with that flow, and a server that does not
//! answer fails its flows one handshake timeout after another.

use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::egress::{EgressBinding, EgressBindingRecorder, EgressRuntime, NetworkChange};
use crate::outbound::{OutboundError, OutboundStage};

/// What a node keeps for its flows, `S`, with the opening of more.
pub(crate) struct Shared<S> {
    book: Arc<Mutex<Book<S>>>,
}

struct Book<S> {
    kept: S,
    opening: Option<InFlight>,
    /// Openings started so far, which tells one from the next.
    started: u64,
}

struct InFlight {
    serial: u64,
    policy_id: u64,
    /// [`crate::suspension::mark`] when it started.
    awake: i64,
    binding: EgressBindingRecorder,
    cancel: CancellationToken,
    ended: watch::Receiver<Option<Result<(), OutboundError>>>,
}

impl<S> Shared<S> {
    pub(crate) fn new(kept: S) -> Self {
        Self {
            book: Arc::new(Mutex::new(Book {
                kept,
                opening: None,
                started: 0,
            })),
        }
    }

    /// What is kept, and with it the opening in flight: a flow looks for
    /// something to ride and joins the opening under the one lock, so it
    /// never starts a second for what the first is about to keep.
    pub(crate) fn lock(&self) -> Held<'_, S> {
        lock(&self.book)
    }

    /// The way to what is kept for a part of it that goes on by itself.
    pub(crate) fn handle(&self) -> SharedHandle<S> {
        SharedHandle {
            book: Arc::clone(&self.book),
        }
    }
}

fn lock<S>(book: &Arc<Mutex<Book<S>>>) -> Held<'_, S> {
    Held {
        book: book.lock().expect("shared book"),
        shared: book,
    }
}

/// The node is gone: nobody is left to ride what an opening would keep.
impl<S> Drop for Shared<S> {
    fn drop(&mut self) {
        if let Ok(mut book) = self.book.lock() {
            if let Some(opening) = book.opening.take() {
                opening.cancel.cancel();
            }
        }
    }
}

/// What a [`Shared`] keeps, as a part of it reaches it: a connection's
/// driver and the streams on it say there when they end, the node gone or
/// not.
pub(crate) struct SharedHandle<S> {
    book: Arc<Mutex<Book<S>>>,
}

impl<S> SharedHandle<S> {
    pub(crate) fn lock(&self) -> Held<'_, S> {
        lock(&self.book)
    }
}

/// What a [`Shared`] keeps, locked.
pub(crate) struct Held<'a, S> {
    book: MutexGuard<'a, Book<S>>,
    shared: &'a Arc<Mutex<Book<S>>>,
}

impl<S> Deref for Held<'_, S> {
    type Target = S;

    fn deref(&self) -> &S {
        &self.book.kept
    }
}

impl<S> DerefMut for Held<'_, S> {
    fn deref_mut(&mut self) -> &mut S {
        &mut self.book.kept
    }
}

impl<S: Send + 'static> Held<'_, S> {
    /// The opening a flow of `egress` waits for: the one in flight, or one
    /// started now with `open`, on an egress of its own that records where
    /// it dials from. When it has opened something, `keep` puts that with
    /// what is kept, under this lock; an opening given up meanwhile keeps
    /// nothing, and what it opened is dropped.
    ///
    /// One in flight for another egress policy, or from before the host
    /// slept, is given up first: its sockets are that policy's, or went
    /// with the sleep. A flow of a policy that has retired gives nothing
    /// up: the opening in flight is the policy's after it.
    pub(crate) fn opening<V, O>(
        &mut self,
        egress: &EgressRuntime,
        open: impl FnOnce(EgressRuntime) -> O,
        keep: impl FnOnce(&mut S, V) + Send + 'static,
    ) -> Result<Opening, OutboundError>
    where
        O: Future<Output = Result<V, OutboundError>> + Send + 'static,
        V: Send + 'static,
    {
        if egress.policy_cancel().is_cancelled() {
            return Err(retired());
        }
        let policy_id = egress.policy_id();
        if let Some(inflight) = &self.book.opening {
            if inflight.policy_id == policy_id && !crate::suspension::slept_since(inflight.awake) {
                return Ok(Opening(inflight.ended.clone()));
            }
            self.abandon_opening();
        }
        self.book.started += 1;
        let serial = self.book.started;
        let awake = crate::suspension::mark();
        let recording = egress.detached().with_binding_recorder();
        let binding = recording.binding_recorder();
        let cancel = CancellationToken::new();
        let (ended, waiting) = watch::channel(None);
        // The task takes this lock before it keeps anything, so the opening
        // is in the book by then.
        egress
            .spawn_policy_task(run(
                Arc::clone(self.shared),
                serial,
                awake,
                cancel.clone(),
                recording.policy_cancel(),
                open(recording),
                keep,
                ended,
            ))
            .map_err(|reason| OutboundError::new(OutboundStage::Local, reason))?;
        self.book.opening = Some(InFlight {
            serial,
            policy_id,
            awake,
            binding,
            cancel,
            ended: waiting.clone(),
        });
        Ok(Opening(waiting))
    }

    /// The host's network changed. The opening in flight is given up, for
    /// its flows to start another on the network there is now, when the
    /// change stranded the socket it dials from, moved the uplink off it or
    /// asks every connection to start over, and when it has recorded
    /// nothing of where it dials from yet: it may be on its way out by what
    /// the change took away, and would wait there for a timeout.
    pub(crate) fn network_changed(&mut self, change: &NetworkChange) {
        let Some(opening) = &self.book.opening else {
            return;
        };
        let binding = opening.binding.current();
        if binding == EgressBinding::default()
            || change.is_untargeted()
            || change.strands(&binding)
            || change.moves(&binding)
        {
            self.abandon_opening();
        }
    }

    /// Gives the opening in flight up: its task ends, it keeps nothing, and
    /// the flows that wait for it look again and start another.
    fn abandon_opening(&mut self) {
        if let Some(opening) = self.book.opening.take() {
            opening.cancel.cancel();
        }
    }
}

/// An opening in flight, as a flow waits for it.
pub(crate) struct Opening(watch::Receiver<Option<Result<(), OutboundError>>>);

impl Opening {
    /// Waits for the opening to end: `true` once what it opened is kept,
    /// `false` when it was given up, and in both cases the flow looks again;
    /// its failure otherwise, or that the flow's egress policy retired.
    pub(crate) async fn wait(mut self, egress: &EgressRuntime) -> Result<bool, OutboundError> {
        let retiring = egress.policy_cancel();
        loop {
            if let Some(ended) = self.0.borrow_and_update().clone() {
                return ended.map(|()| true);
            }
            tokio::select! {
                biased;
                () = retiring.cancelled() => return Err(retired()),
                changed = self.0.changed() => if changed.is_err() {
                    // Its task is gone; with an outcome only if it sent one
                    // on its way.
                    let ended = self.0.borrow().clone();
                    return ended.map_or(Ok(false), |ended| ended.map(|()| true));
                }
            }
        }
    }
}

/// What a flow has of a policy that retired.
fn retired() -> OutboundError {
    OutboundError::new(OutboundStage::Local, "egress policy retired")
}

/// Takes opening `serial` out of the book however its task ends: dropped
/// with its runtime, it would be waited for by every flow after.
struct Leave<S> {
    book: Arc<Mutex<Book<S>>>,
    serial: u64,
}

impl<S> Drop for Leave<S> {
    fn drop(&mut self) {
        if let Ok(mut book) = self.book.lock() {
            if book
                .opening
                .as_ref()
                .is_some_and(|opening| opening.serial == self.serial)
            {
                book.opening = None;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run<S, V>(
    book: Arc<Mutex<Book<S>>>,
    serial: u64,
    awake: i64,
    cancel: CancellationToken,
    policy_cancel: CancellationToken,
    open: impl Future<Output = Result<V, OutboundError>>,
    keep: impl FnOnce(&mut S, V),
    ended: watch::Sender<Option<Result<(), OutboundError>>>,
) {
    let _leave = Leave {
        book: Arc::clone(&book),
        serial,
    };
    let opened = tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        () = policy_cancel.cancelled() => return,
        opened = open => opened,
    };
    // What an opening given up has opened is dropped outside the lock.
    let mut unkept = None;
    let outcome = {
        let mut book = book.lock().expect("shared book");
        let current = book
            .opening
            .as_ref()
            .is_some_and(|opening| opening.serial == serial);
        if current {
            book.opening = None;
        }
        let stands = current
            && !cancel.is_cancelled()
            && !policy_cancel.is_cancelled()
            && !crate::suspension::slept_since(awake);
        match opened {
            Ok(value) if stands => {
                keep(&mut book.kept, value);
                Some(Ok(()))
            }
            Ok(value) => {
                unkept = Some(value);
                None
            }
            Err(error) => stands.then_some(Err(error)),
        }
    };
    drop(unkept);
    if let Some(outcome) = outcome {
        let _ = ended.send(Some(outcome));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;
    use crate::egress::EgressNetwork;

    /// A flow's ride on what `shared` keeps: the number kept, after the one
    /// opening when there is none yet. An opening takes `takes` and counts
    /// itself in `openings`; it opens `number`, or fails for none.
    async fn ride(
        shared: &Shared<Option<u32>>,
        egress: &EgressRuntime,
        openings: &Arc<AtomicUsize>,
        takes: Duration,
        number: Option<u32>,
    ) -> Result<u32, OutboundError> {
        loop {
            let opening = {
                let mut kept = shared.lock();
                if let Some(number) = *kept {
                    return Ok(number);
                }
                let openings = Arc::clone(openings);
                kept.opening(
                    egress,
                    move |_| async move {
                        openings.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(takes).await;
                        number.ok_or_else(|| {
                            OutboundError::new(OutboundStage::HopConnect, "the server is down")
                        })
                    },
                    |kept, number| *kept = Some(number),
                )?
            };
            opening.wait(egress).await?;
        }
    }

    const OPENING: Duration = Duration::from_millis(50);

    #[tokio::test(start_paused = true)]
    async fn flows_that_come_together_share_one_opening() {
        let shared = Shared::new(None);
        let egress = EgressRuntime::default();
        let openings = Arc::new(AtomicUsize::new(0));
        let flow = || ride(&shared, &egress, &openings, OPENING, Some(7));

        assert_eq!(tokio::join!(flow(), flow(), flow()), (Ok(7), Ok(7), Ok(7)));
        assert_eq!(flow().await, Ok(7), "and the flows after ride what is kept");
        assert_eq!(openings.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_flow_that_gives_up_leaves_the_opening_to_the_next() {
        let shared = Shared::new(None);
        let egress = EgressRuntime::default();
        let openings = Arc::new(AtomicUsize::new(0));
        let flow = || ride(&shared, &egress, &openings, OPENING, Some(7));

        let gave_up = tokio::time::timeout(OPENING / 5, flow()).await;
        assert!(gave_up.is_err(), "the first flow leaves while it opens");
        let began = tokio::time::Instant::now();
        assert_eq!(flow().await, Ok(7));
        assert_eq!(
            began.elapsed(),
            OPENING - OPENING / 5,
            "the next has what is left of the same opening to wait"
        );
        assert_eq!(openings.load(Ordering::SeqCst), 1);

        // With no flow waiting at all, what it opens is kept as well.
        let unwaited = Shared::new(None);
        let gave_up = tokio::time::timeout(
            OPENING / 5,
            ride(&unwaited, &egress, &openings, OPENING, Some(9)),
        )
        .await;
        assert!(gave_up.is_err());
        tokio::time::sleep(OPENING).await;
        assert_eq!(*unwaited.lock(), Some(9));
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_opening_fails_its_flows_together_and_the_next_opens_again() {
        let shared = Shared::new(None);
        let egress = EgressRuntime::default();
        let openings = Arc::new(AtomicUsize::new(0));
        let failing = || ride(&shared, &egress, &openings, OPENING, None);

        let began = tokio::time::Instant::now();
        let (first, second, third) = tokio::join!(failing(), failing(), failing());
        assert_eq!(
            began.elapsed(),
            OPENING,
            "one opening's time, not one after another"
        );
        let down = Err(OutboundError::new(
            OutboundStage::HopConnect,
            "the server is down",
        ));
        assert_eq!((&first, &second, &third), (&down, &down, &down));
        assert_eq!(openings.load(Ordering::SeqCst), 1);

        assert_eq!(
            ride(&shared, &egress, &openings, OPENING, Some(7)).await,
            Ok(7),
            "a failure is not kept: the next flow opens again"
        );
        assert_eq!(openings.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn an_opening_given_up_keeps_nothing_and_its_flows_open_again() {
        let shared = Shared::new(None);
        let egress = EgressRuntime::default();
        let openings = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicBool::new(false));

        // The first opening would keep 1, long after it is given up.
        struct Dropped(Arc<AtomicBool>);
        impl Drop for Dropped {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let first = {
            let witness = Dropped(Arc::clone(&dropped));
            shared
                .lock()
                .opening(
                    &egress,
                    move |_| async move {
                        let _witness = witness;
                        tokio::time::sleep(OPENING * 10).await;
                        Ok(1)
                    },
                    |kept, number| *kept = Some(number),
                )
                .expect("the opening starts")
        };
        let waiting = tokio::spawn({
            let egress = egress.clone();
            async move { first.wait(&egress).await }
        });
        tokio::time::sleep(OPENING).await;

        // It has dialed from nowhere yet, and any change of network gives
        // it up.
        let before = EgressNetwork::default();
        let after = network(3, &[(3, "198.51.100.20")]);
        shared
            .lock()
            .network_changed(&NetworkChange::between(&before, &after));
        assert_eq!(
            waiting.await.expect("the waiting flow"),
            Ok(false),
            "the flow that waited is told to look again"
        );
        assert!(dropped.load(Ordering::SeqCst), "and the opening has ended");

        assert_eq!(
            ride(&shared, &egress, &openings, OPENING, Some(2)).await,
            Ok(2),
            "it finds nothing kept and opens again"
        );
        tokio::time::sleep(OPENING * 10).await;
        assert_eq!(*shared.lock(), Some(2));
    }

    fn network(uplink: u32, addresses: &[(u32, &str)]) -> EgressNetwork {
        EgressNetwork {
            ipv4_uplink: Some(uplink),
            ipv6_uplink: None,
            addresses: addresses
                .iter()
                .map(|(index, ip)| (*index, ip.parse().unwrap()))
                .collect(),
            link_generations: Vec::new(),
        }
    }

    /// An opening that has a socket goes on through a change that leaves
    /// the socket's network and the uplink where they were, and is given up
    /// by one that does not: what it would open is on a network that is
    /// gone, or off the one dials take now.
    #[tokio::test(start_paused = true)]
    async fn a_network_change_gives_up_the_opening_it_leaves_without_its_network() {
        let egress = EgressRuntime::default();
        let dials_from = EgressBinding {
            interface_index: Some(3),
            local_address: Some("198.51.100.20".parse().unwrap()),
        };
        let wireless = network(3, &[(3, "198.51.100.20")]);
        let beside = network(3, &[(3, "198.51.100.20"), (9, "192.0.2.10")]);
        let wired = network(2, &[(2, "192.0.2.10"), (3, "198.51.100.20")]);
        let wire_only = network(2, &[(2, "192.0.2.10")]);
        let changes = [
            (
                "an interface beside it",
                NetworkChange::between(&wireless, &beside),
                true,
            ),
            (
                "the uplink moved off it",
                NetworkChange::between(&wireless, &wired),
                false,
            ),
            (
                "its address gone",
                NetworkChange::between(&wireless, &wire_only),
                false,
            ),
            (
                "every connection starts over",
                NetworkChange::default(),
                false,
            ),
        ];
        for (what, change, stands) in changes {
            let shared = Shared::new(None);
            let opening = shared
                .lock()
                .opening(
                    &egress,
                    move |egress| async move {
                        egress.record_binding(dials_from);
                        tokio::time::sleep(OPENING).await;
                        Ok(7)
                    },
                    |kept, number| *kept = Some(number),
                )
                .expect("the opening starts");
            tokio::time::sleep(OPENING / 5).await;

            shared.lock().network_changed(&change);
            assert_eq!(opening.wait(&egress).await, Ok(stands), "{what}");
            assert_eq!(*shared.lock(), stands.then_some(7), "{what}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_opening_of_a_retired_policy_is_not_joined() {
        let shared = Shared::new(None);
        let openings = Arc::new(AtomicUsize::new(0));
        let old = EgressRuntime::default();
        let new = EgressRuntime::default();
        assert_ne!(old.policy_id(), new.policy_id());

        let old_flow = tokio::time::timeout(
            OPENING / 5,
            ride(&shared, &old, &openings, OPENING, Some(1)),
        )
        .await;
        assert!(old_flow.is_err(), "the old policy's opening is in flight");
        let _ = old.retire_policy();

        // A flow of the retired policy that comes while the new one opens
        // leaves that opening be.
        let (new_flow, late) = tokio::join!(
            ride(&shared, &new, &openings, OPENING, Some(2)),
            ride(&shared, &old, &openings, OPENING, Some(1)),
        );
        assert_eq!(
            new_flow,
            Ok(2),
            "the new policy's flow opens with its own egress"
        );
        assert_eq!(late, Err(retired()));
        assert_eq!(openings.load(Ordering::SeqCst), 2);
        assert_eq!(
            ride(&shared, &old, &openings, OPENING, None).await,
            Ok(2),
            "what is kept is the node's to judge"
        );
        *shared.lock() = None;
        assert_eq!(
            ride(&shared, &old, &openings, OPENING, Some(3)).await,
            Err(retired()),
            "a retired policy opens nothing"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_opening_ends_with_its_node() {
        let shared = Shared::new(None::<u32>);
        let egress = EgressRuntime::default();
        let dropped = Arc::new(AtomicBool::new(false));
        struct Dropped(Arc<AtomicBool>);
        impl Drop for Dropped {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let witness = Dropped(Arc::clone(&dropped));
        let opening = shared
            .lock()
            .opening(
                &egress,
                move |_| async move {
                    let _witness = witness;
                    tokio::time::sleep(OPENING).await;
                    Ok(1)
                },
                |kept, number| *kept = Some(number),
            )
            .expect("the opening starts");
        tokio::time::sleep(OPENING / 5).await;

        // A part of what it keeps may still reach the book.
        let part = shared.handle();
        drop(shared);
        assert_eq!(opening.wait(&egress).await, Ok(false));
        assert!(dropped.load(Ordering::SeqCst));
        assert_eq!(*part.lock(), None);
    }
}
