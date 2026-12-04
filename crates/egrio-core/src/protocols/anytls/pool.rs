//! Idle TLS sessions belonging to a node. Active streams own their session.

use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::session::{AnyTlsTimers, SessionIo};
use crate::egress::{EgressRuntime, NetworkChange};

const MAX_IDLE: usize = 64;

struct Idle {
    session: Box<SessionIo>,
    since: Instant,
}

#[derive(Default)]
struct State {
    next_seq: u64,
    network: u64,
    /// Ordered by creation sequence. Checkout takes the newest connection.
    idle: Vec<Idle>,
    /// The policy that owns the idle sockets and its cleanup task. Replacing
    /// the sender also wakes the old task, including when it has no timer.
    cleanup: Option<(u64, watch::Sender<()>)>,
}

impl State {
    /// Select excess entries before checkout can promote them into the
    /// reserve. Creation order determines rank; return time determines age.
    fn take_expired(&mut self, now: Instant, timeout: Duration, keep: usize) -> Vec<Idle> {
        let excess = self.idle.len().saturating_sub(keep);
        self.idle
            .extract_if(..excess, |entry| now - entry.since >= timeout)
            .collect()
    }

    fn wake_cleanup(&self) {
        if let Some((_, wake)) = &self.cleanup {
            wake.send_replace(());
        }
    }
}

pub(super) struct AnyTlsPool {
    timers: AnyTlsTimers,
    keep: usize,
    state: Mutex<State>,
}

impl AnyTlsPool {
    pub(super) fn new(timers: AnyTlsTimers, keep: usize) -> Arc<Self> {
        Arc::new(Self {
            timers,
            keep: keep.min(MAX_IDLE),
            state: Mutex::default(),
        })
    }

    /// Taken before dialing so a network change during the handshake also
    /// prevents the resulting socket from being parked on the new path.
    pub(super) fn new_session(&self) -> (u64, u64) {
        let mut state = self.state.lock().expect("AnyTLS pool");
        state.next_seq += 1;
        (state.next_seq, state.network)
    }

    #[cfg(test)]
    pub(super) fn idle_len(&self) -> usize {
        self.state.lock().unwrap().idle.len()
    }

    pub(super) fn take_idle(&self, egress: &EgressRuntime) -> Option<Box<SessionIo>> {
        if egress.policy_cancel().is_cancelled() {
            return None;
        }
        loop {
            let (candidate, expired) = {
                let mut state = self.state.lock().expect("AnyTLS pool");
                if state.cleanup.as_ref()?.0 != egress.policy_id() {
                    return None;
                }
                let expired =
                    state.take_expired(Instant::now(), self.timers.idle_timeout, self.keep);
                let candidate = state.idle.pop().map(|mut entry| {
                    entry.session.network = state.network;
                    entry.session
                });
                if state.idle.len() <= self.keep {
                    state.wake_cleanup();
                }
                (candidate, expired)
            };
            drop(expired);
            let mut session = candidate?;
            if session.ready_for_reuse() {
                egress.record_binding(session.binding);
                return Some(session);
            }
        }
    }

    pub(super) fn put_idle(self: &Arc<Self>, session: Box<SessionIo>, egress: &EgressRuntime) {
        let policy = egress.policy_id();
        let cancel = egress.policy_cancel();
        let mut dropped = Vec::new();
        let mut state = self.state.lock().expect("AnyTLS pool");
        let now = Instant::now();
        if cancel.is_cancelled() || session.network != state.network {
            return;
        }
        if state
            .cleanup
            .as_ref()
            .is_none_or(|(owner, _)| *owner != policy)
        {
            if state
                .cleanup
                .as_ref()
                .is_some_and(|(owner, _)| *owner > policy)
            {
                return;
            }
            dropped = std::mem::take(&mut state.idle);
            let (wake, changed) = watch::channel(());
            let task = cleanup(Arc::downgrade(self), policy, now, changed, cancel);
            if egress.spawn_policy_task(task).is_err() {
                state.cleanup = None;
                return;
            }
            state.cleanup = Some((policy, wake));
        }
        let at = state
            .idle
            .partition_point(|entry| entry.session.seq < session.seq);
        state.idle.insert(
            at,
            Idle {
                session,
                since: now,
            },
        );
        if state.idle.len() > MAX_IDLE {
            dropped.push(state.idle.remove(0));
        }
        if state.idle.len() == self.keep + 1 {
            state.wake_cleanup();
        }
        drop(state);
        drop(dropped);
    }

    pub(super) fn network_changed(&self, change: &NetworkChange) {
        let mut state = self.state.lock().expect("AnyTLS pool");
        state.network += 1;
        let dropped: Vec<_> = state
            .idle
            .extract_if(.., |entry| {
                let binding = &entry.session.binding;
                change.is_untargeted() || change.strands(binding) || change.moves(binding)
            })
            .collect();
        state.wake_cleanup();
        drop(state);
        drop(dropped);
    }
}

async fn cleanup(
    pool: Weak<AnyTlsPool>,
    policy: u64,
    mut last_check: Instant,
    mut changed: watch::Receiver<()>,
    cancel: CancellationToken,
) {
    loop {
        let retired;
        let delay = {
            let Some(pool) = pool.upgrade() else { return };
            let mut state = pool.state.lock().expect("AnyTLS pool");
            if state
                .cleanup
                .as_ref()
                .is_none_or(|(owner, _)| *owner != policy)
            {
                return;
            }
            if cancel.is_cancelled() {
                retired = std::mem::take(&mut state.idle);
            } else if last_check.elapsed() >= pool.timers.idle_check_interval {
                last_check = Instant::now();
                retired = state.take_expired(last_check, pool.timers.idle_timeout, pool.keep);
            } else {
                retired = Vec::new();
            }
            if state.idle.is_empty() {
                state.cleanup = None;
                return;
            }
            (state.idle.len() > pool.keep).then(|| {
                pool.timers
                    .idle_check_interval
                    .saturating_sub(last_check.elapsed())
            })
        };
        drop(retired);
        tokio::select! {
            () = cancel.cancelled() => {},
            result = changed.changed() => if result.is_err() { return },
            () = tokio::time::sleep(delay.unwrap_or_default()), if delay.is_some() => {},
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::sync::OnceLock;
    use std::task::{Context, Wake, Waker};
    use tokio::io::{AsyncRead, ReadBuf};

    #[tokio::test]
    async fn network_eviction_releases_the_lock_before_closing_the_carrier() {
        struct OnClose {
            pool: Arc<AnyTlsPool>,
            unlocked: OnceLock<bool>,
        }
        impl Wake for OnClose {
            fn wake(self: Arc<Self>) {
                let _ = self.unlocked.set(self.pool.state.try_lock().is_ok());
            }
        }
        let (session, mut peer) = super::super::tests::buffered_session().await;
        let pool = AnyTlsPool::new(AnyTlsTimers::default(), 0);
        let egress = EgressRuntime::default();
        pool.put_idle(session, &egress);
        // Dropping the local endpoint synchronously wakes the peer's reader.
        let closed = Arc::new(OnClose {
            pool: pool.clone(),
            unlocked: OnceLock::new(),
        });
        let waker = Waker::from(closed.clone());
        assert!(Pin::new(peer.get_mut().0)
            .poll_read(
                &mut Context::from_waker(&waker),
                &mut ReadBuf::new(&mut [0])
            )
            .is_pending());
        pool.network_changed(&NetworkChange::default());
        assert_eq!(closed.unlocked.get(), Some(&true));
    }
}
