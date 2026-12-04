//! The ready hub: the session sockets that have responses waiting, which is
//! what a drain visits, and the notify the drains park on.

use super::*;

/// Minimum capacity retained across drains so up to [`UDP_SESSION_MAX_ENTRIES`]
/// concurrently active sockets do not shrink-and-grow the ready ring every
/// round (8 KiB worst-case at 1,024 thin `Weak` pointers).
const READY_SHRINK_FLOOR: usize = UDP_SESSION_MAX_ENTRIES;

/// The session sockets that have responses waiting, and the notify the drains
/// park on. A drain visits these sockets instead of every session, so its
/// cost follows the replies waiting rather than the sessions open.
struct ReadyHubInner {
    sockets: VecDeque<Weak<UdpSessionSocket>>,
    scratch: Vec<SessionUdpSocket>,
    notify: Arc<Notify>,
}

impl Default for ReadyHubInner {
    fn default() -> Self {
        Self {
            sockets: VecDeque::new(),
            scratch: Vec::new(),
            notify: Arc::new(Notify::new()),
        }
    }
}

/// Returns the drained socket slice's backing buffer to [`ReadyHubInner`] once
/// all `Arc<UdpSessionSocket>` references have been dropped, avoiding per-turn
/// `Vec` allocations even if a drain future is cancelled.
pub(super) struct TakenReady<'a> {
    hub: &'a ReadyHub,
    sockets: Vec<SessionUdpSocket>,
}

impl std::ops::Deref for TakenReady<'_> {
    type Target = [SessionUdpSocket];

    fn deref(&self) -> &Self::Target {
        &self.sockets
    }
}

impl<'a> IntoIterator for &'a TakenReady<'_> {
    type Item = &'a SessionUdpSocket;
    type IntoIter = std::slice::Iter<'a, SessionUdpSocket>;

    fn into_iter(self) -> Self::IntoIter {
        self.sockets.iter()
    }
}

impl Drop for TakenReady<'_> {
    fn drop(&mut self) {
        self.sockets.clear();
        let cap = self.sockets.capacity();
        if cap == 0 || cap > READY_SHRINK_FLOOR {
            return;
        }
        let mut inner = self.hub.0.inner.lock().expect("UDP ready list mutex");
        if inner.scratch.capacity() < cap {
            inner.scratch = std::mem::take(&mut self.sockets);
        }
    }
}

#[derive(Default)]
struct ReadyHubState {
    has_ready: AtomicBool,
    inner: Mutex<ReadyHubInner>,
    sends: Option<tokio_util::task::TaskTracker>,
}

#[derive(Clone, Default)]
pub(crate) struct ReadyHub(Arc<ReadyHubState>);

impl ReadyHub {
    pub(crate) fn for_face(sends: tokio_util::task::TaskTracker) -> Self {
        Self(Arc::new(ReadyHubState {
            sends: Some(sends),
            ..Default::default()
        }))
    }

    pub(super) fn sends(&self) -> Option<&tokio_util::task::TaskTracker> {
        self.0.sends.as_ref()
    }

    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn has_ready(&self) -> bool {
        self.0.has_ready.load(Ordering::Acquire)
    }

    pub(crate) fn notify(&self) -> Arc<Notify> {
        Arc::clone(&self.0.inner.lock().expect("UDP ready list mutex").notify)
    }

    pub(super) fn set_notify(&self, notify: Arc<Notify>) {
        let wake = {
            let mut inner = self.0.inner.lock().expect("UDP ready list mutex");
            inner.notify = notify;
            (!inner.sockets.is_empty()).then(|| Arc::clone(&inner.notify))
        };
        if let Some(notify) = wake {
            notify.notify_waiters();
            notify.notify_one();
        }
    }

    pub(super) fn take_ready(&self, mine: impl Fn(&UdpSessionSocket) -> bool) -> TakenReady<'_> {
        if !self.0.has_ready.load(Ordering::Acquire) {
            return TakenReady {
                hub: self,
                sockets: Vec::new(),
            };
        }
        let mut inner = self.0.inner.lock().expect("UDP ready list mutex");
        let mut taken = std::mem::take(&mut inner.scratch);
        let needed = inner.sockets.len();
        if taken.capacity() < needed {
            taken.reserve(needed - taken.capacity());
        }
        inner.sockets.retain(|socket| match socket.upgrade() {
            Some(socket) if mine(&socket) => {
                taken.push(socket);
                false
            }
            Some(_) => true,
            None => false,
        });
        let shrink_cap = (inner.sockets.len() * 2).max(READY_SHRINK_FLOOR);
        if inner.sockets.capacity() > shrink_cap {
            inner.sockets.shrink_to(shrink_cap);
        }
        self.0
            .has_ready
            .store(!inner.sockets.is_empty(), Ordering::Release);
        TakenReady {
            hub: self,
            sockets: taken,
        }
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.0
            .inner
            .lock()
            .expect("UDP ready list mutex")
            .sockets
            .len()
    }

    #[cfg(test)]
    pub(super) fn ring_capacity(&self) -> usize {
        self.0
            .inner
            .lock()
            .expect("UDP ready list mutex")
            .sockets
            .capacity()
    }
}

/// One session socket's place on the [`ReadyHub`].
pub(crate) struct ReadySignal {
    /// Set while the socket is on the ready list, so it is listed once.
    pub(super) queued: AtomicBool,
    /// Set once the socket's actor ended or was aborted: the socket then
    /// stays listed until a drain finds it drained and releases it.
    pub(super) ended: AtomicBool,
    pub(super) hub: ReadyHub,
    pub(super) socket: Weak<UdpSessionSocket>,
}

impl ReadySignal {
    /// A signal tied to no socket or table, for actors under test.
    #[cfg(test)]
    pub(crate) fn detached() -> Arc<Self> {
        Arc::new(Self {
            queued: AtomicBool::new(false),
            ended: AtomicBool::new(false),
            hub: ReadyHub::default(),
            socket: Weak::new(),
        })
    }

    /// Lists the socket for the drains unless it is listed already. Its
    /// actor raises after every response it queues and once more when it
    /// ends, so a finished socket is visited and released.
    pub(crate) fn raise(&self) {
        if let Some(notify) = self.list_and_notify() {
            // Several consumers (the packet pump, datagram faces) share this
            // notify and each drains only its own flows: wake every
            // registered waiter, and leave one permit for a consumer that
            // registers after.
            notify.notify_waiters();
            notify.notify_one();
        }
    }

    /// Marks the actor ended and lists the socket for release.
    pub(crate) fn end(&self) {
        self.ended.store(true, Ordering::Release);
        self.raise();
    }

    /// Lists the socket without waking anyone; whether it was not listed yet.
    pub(super) fn list(&self) -> bool {
        self.list_and_notify().is_some()
    }

    fn list_and_notify(&self) -> Option<Arc<Notify>> {
        if self.queued.swap(true, Ordering::AcqRel) {
            return None;
        }
        let mut inner = self.hub.0.inner.lock().expect("UDP ready list mutex");
        inner.sockets.push_back(self.socket.clone());
        self.hub.0.has_ready.store(true, Ordering::Release);
        Some(Arc::clone(&inner.notify))
    }
}
