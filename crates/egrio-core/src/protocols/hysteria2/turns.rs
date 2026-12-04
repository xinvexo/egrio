//! Turns at a QUIC connection's send space (and, on the server, its negotiated
//! send-rate token bucket) for the streams and datagram responder that share it.
//!
//! quinn admits a stream write only while the connection has send space left
//! (the peer's `MAX_DATA` and the local send window). A write it turns away
//! waits in a list that quinn-proto 0.11 drains whole, newest first, as soon
//! as any space frees (`StreamsState::poll`): every waiting writer wakes, the
//! first to run takes the space and the rest wait again, so which stream
//! loses is up to the scheduler. On the Core's one worker the task woken last
//! runs first (Tokio's LIFO slot), so one stream can repeatedly win while
//! other writers remain starved.
//!
//! [`SendTurns`] puts the writers of one connection in a single FIFO line.
//! On the server, it also owns the connection's token bucket (`ServerPacer`)
//! and at most one `tokio::time::Sleep` timer for the whole connection:
//! instead of every stream arming its own 4 ms timer and waking in a
//! thundering herd (starving UDP datagram replies), TCP streams and
//! `Hysteria2DatagramResponder` line up in the same FIFO queue, wake one head
//! writer at a time when tokens replenish, and deduct actual encoded bytes.
//!
//! How much send space there is to take turns at is the line's as well: the
//! local send window follows what the path carries (see [`SendWindow`]).

use std::collections::VecDeque;
#[cfg(any(test, feature = "server"))]
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::task::{Context, Poll, Wake, Waker};
#[cfg(any(test, feature = "server"))]
use std::time::Duration;

use hashbrown::HashMap;
use tokio::io::AsyncWrite;
#[cfg(any(test, feature = "server"))]
use tokio::time::{Instant as TokioInstant, Sleep};

use super::codec::HYSTERIA2_SEND_WINDOW;
use super::congestion::SendRate;
#[cfg(any(test, feature = "server"))]
use super::pacer::Bucket;

/// How many released writers may take their turn at once when unpaced: the
/// next one wakes while the one before it writes, so a release of more space
/// than one write takes is not drained one task wakeup at a time.
const TURNS_AT_ONCE: usize = 2;

/// Maximum debt (in seconds of `cap_bps`) that a single burst of QUIC
/// `on_congestion_event` lost-byte reports can push onto the hard-cap bucket.
#[cfg(any(test, feature = "server"))]
const MAX_LOSS_DEBT_SECS: f64 = 0.25;

/// Stack-backed waker list avoiding heap allocation for the production
/// `TURNS_AT_ONCE = 2` bound while remaining general for arbitrary test bounds.
#[derive(Default)]
struct WakeList {
    inline: [Option<Waker>; TURNS_AT_ONCE],
    len: usize,
    overflow: Vec<Waker>,
}

impl WakeList {
    fn push(&mut self, waker: Waker) {
        if self.len < TURNS_AT_ONCE {
            self.inline[self.len] = Some(waker);
            self.len += 1;
        } else {
            self.overflow.push(waker);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum WriterKind {
    #[default]
    Stream,
    #[cfg(any(test, feature = "server"))]
    Datagram,
}

/// Server connection-level token pacer: always retains [`SendRate`] (even when
/// `agreed_brutal == 0` so dynamic BBR [`Policer`] rates are enforced rather
/// than oversending 2.5x through `quinn`'s window pacer) alongside an optional
/// operator hard cap (`up`).
#[cfg(any(test, feature = "server"))]
struct ServerPacer {
    send_rate: Arc<SendRate>,
    cap_bps: Option<u64>,
    stream_bucket: Bucket,
    cap_bucket: Option<Bucket>,
}

#[cfg(any(test, feature = "server"))]
impl ServerPacer {
    fn new(send_rate: Arc<SendRate>, agreed_brutal: u64, cap_bps: Option<u64>) -> Self {
        let cap_bps = cap_bps.filter(|&cap| cap > 0);
        if agreed_brutal > 0 {
            send_rate.set(agreed_brutal);
        }
        let now = TokioInstant::now();
        Self {
            send_rate,
            cap_bps,
            stream_bucket: Bucket::new(now),
            cap_bucket: cap_bps.map(|_| Bucket::new(now)),
        }
    }

    #[inline]
    fn rate_bps(&self) -> u64 {
        let stream = self.send_rate.stream_pacing();
        match (stream, self.cap_bps) {
            (0, Some(cap)) => cap,
            (0, None) => 0,
            (rate, Some(cap)) => rate.min(cap),
            (rate, None) => rate,
        }
    }

    fn refill_and_debt(&mut self, now: TokioInstant) -> (u64, Option<Duration>) {
        let stream_rate = self.send_rate.stream_pacing();
        let stream_debt = if stream_rate > 0 {
            self.stream_bucket.refill(now, stream_rate);
            self.stream_bucket.debt(stream_rate)
        } else {
            None
        };
        let cap_debt = match (self.cap_bps, &mut self.cap_bucket) {
            (Some(cap), Some(bucket)) => {
                bucket.refill(now, cap);
                let lost = self.send_rate.take_lost();
                if lost > 0 {
                    bucket.charge_bounded(lost, cap as f64 * MAX_LOSS_DEBT_SECS);
                }
                bucket.debt(cap)
            }
            _ => None,
        };
        let rate = match (stream_rate, self.cap_bps) {
            (0, Some(cap)) => cap,
            (0, None) => 0,
            (r, Some(cap)) => r.min(cap),
            (r, None) => r,
        };
        let debt = match (stream_debt, cap_debt) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(d), None) | (None, Some(d)) => Some(d),
            (None, None) => None,
        };
        (rate, debt)
    }

    fn charge(&mut self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        if self.send_rate.stream_pacing() > 0 {
            self.stream_bucket.charge(bytes);
        }
        if let Some(bucket) = &mut self.cap_bucket {
            bucket.charge(bytes);
        }
    }

    #[inline]
    fn max_slice(rate: u64) -> usize {
        if rate == 0 {
            usize::MAX
        } else {
            usize::try_from(rate / 250)
                .unwrap_or(64 * 1024)
                .clamp(1400, 64 * 1024)
        }
    }
}

/// The least a connection's send window is: two of the relay's writes.
const SEND_WINDOW_FLOOR: u64 = 128 * 1024;
/// How many congestion windows the send window is for a sender that has
/// always had something to send.
const SEND_WINDOW_FLIGHTS: u64 = 2;
/// How many it is widened to, at most, for one that ran out.
const SEND_WINDOW_MOST_FLIGHTS: u64 = 8;

/// A connection's send window, kept at what its path carries.
///
/// quinn takes a write while the connection holds less than its send window
/// in bytes the peer has not acknowledged in order, whatever the path
/// delivers. At a fixed 16 MiB that was all of a stream's credit handed over
/// at once: megabytes its application believes sent, that whatever else it
/// writes on the same stream waits behind, and that are held until the path
/// has taken them. At twice the congestion window it is what a kernel keeps
/// in a TCP socket's send buffer, a window in flight and another waiting:
/// the sender does not run dry, and an upload is taken as fast as it is
/// carried.
///
/// Loss makes twice too little. What arrived after a lost packet counts
/// until the gap before it is filled, and at a rate that does not back off
/// for loss that comes to several congestion windows: the sender has room on
/// the path and nothing to send while its writers wait for the window. Over
/// a path that lost a fifth of its packets, twice the congestion window
/// carried a fifth less at 50 and 100 Mbps than the fixed window had. So
/// each time the connection's controller finds the sender so, the window is
/// widened by a congestion window, up to eight, and it falls back by an
/// eighth at a time.
///
/// quinn wakes its writers when one byte of the window frees, with every
/// acknowledgement. So the window is lowered by a quarter once it has turned
/// a writer away and raised again when a writer next tries: writers wake
/// when a quarter of it has freed, and write that much at once.
struct SendWindow {
    connection: quinn::Connection,
    /// What the connection's controller reports with each batch of
    /// acknowledgements.
    rate: Arc<SendRate>,
    /// The window writers write into; nothing before the first of them
    /// tries.
    open: AtomicU64,
    /// Lowered, until a writer next tries.
    lowered: AtomicBool,
    /// Held by the writer that changes quinn's window.
    changing: Mutex<()>,
}

impl SendWindow {
    /// The window of `connection`, whose controller wakes `line` with each
    /// batch of acknowledgements.
    fn watched(
        connection: &quinn::Connection,
        rate: &Arc<SendRate>,
        line: &Weak<SendTurns>,
    ) -> Self {
        rate.wake_when_acked(Waker::from(Arc::new(AckWake {
            turns: Weak::clone(line),
        })));
        Self {
            connection: connection.clone(),
            rate: Arc::clone(rate),
            open: AtomicU64::new(0),
            lowered: AtomicBool::new(true),
            changing: Mutex::new(()),
        }
    }

    fn changing(&self) -> MutexGuard<'_, ()> {
        self.changing
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The window to open in place of `open`, when the congestion window is
    /// `flight` and the sender was found with nothing to send (`dry`) or
    /// not.
    fn sized(open: u64, flight: u64, dry: bool) -> u64 {
        let widened = if dry {
            open.saturating_add(flight)
                .min(flight.saturating_mul(SEND_WINDOW_MOST_FLIGHTS))
                .max(open)
        } else {
            open
        };
        widened
            .max(flight.saturating_mul(SEND_WINDOW_FLIGHTS))
            .clamp(SEND_WINDOW_FLOOR, HYSTERIA2_SEND_WINDOW)
    }

    /// A writer is about to try: raises a lowered window, and says whether
    /// that widened it for a sender that had run out. The window is sized
    /// here and nowhere else: one that never turns a writer away holds
    /// nothing back, and one that does comes by here before the next write.
    /// It falls by an eighth at a time, not to the congestion window's every
    /// dip: the bytes written under the window before are what the sender
    /// sends once the congestion window is back.
    fn open(&self) -> bool {
        if !self.lowered.load(Ordering::Acquire) {
            return false;
        }
        let _changing = self.changing();
        if !self.lowered.swap(false, Ordering::AcqRel) {
            return false;
        }
        let dry = self.rate.take_dry();
        let open = self.open.load(Ordering::Relaxed);
        let open = Self::sized(
            if dry { open } else { open - open / 8 },
            self.rate.window(),
            dry,
        );
        self.open.store(open, Ordering::Relaxed);
        self.connection.set_send_window(open);
        dry
    }

    /// quinn turned a writer away.
    fn lower(&self) {
        if self.lowered.load(Ordering::Acquire) {
            return;
        }
        let _changing = self.changing();
        if self.lowered.swap(true, Ordering::AcqRel) {
            return;
        }
        // From here on, a sender with nothing to send is one the window
        // keeps short.
        self.rate.take_dry();
        let open = self.open.load(Ordering::Relaxed);
        self.connection.set_send_window(open - open / 4);
    }

    /// Whether a writer that tried now would open the lowered window an
    /// eighth wider or more: the congestion window has grown, or the sender
    /// has run out. Asked by the connection's controller, under quinn's lock
    /// on the connection: nothing here may call into quinn.
    fn falls_short(&self) -> bool {
        if !self.lowered.load(Ordering::Acquire) {
            return false;
        }
        let open = self.open.load(Ordering::Relaxed);
        Self::sized(open, self.rate.window(), self.rate.ran_dry()) >= open + open / 8
    }
}

/// The line of one connection's writers.
pub(super) struct SendTurns {
    line: Mutex<Line>,
    /// None for a line that stands alone, in its own tests.
    window: Option<SendWindow>,
    #[cfg(any(test, feature = "server"))]
    timer_waker: Option<Waker>,
}

struct Line {
    at_once: usize,
    next_key: u64,
    writers: HashMap<u64, Writer>,
    /// Writers quinn turned away, writers waiting on the connection token
    /// bucket, or writers that lined up behind a turn, oldest first.
    queue: VecDeque<u64>,
    /// Writers woken for their turn that have not polled yet, and writers
    /// whose attempt is out.
    active: usize,
    /// The released stream writer whose turn-away showed the connection's
    /// stream space (`MAX_DATA`/CWND) gone: no other stream tries until quinn
    /// releases a stream again. Never blocks datagram writers.
    spent: Option<u64>,
    #[cfg(any(test, feature = "server"))]
    pacer: Option<ServerPacer>,
    #[cfg(any(test, feature = "server"))]
    sleep: Option<Pin<Box<Sleep>>>,
}

#[derive(Default)]
struct Writer {
    kind: WriterKind,
    queued: bool,
    /// How often quinn released the writer.
    released: u64,
    /// The releases its attempts have used.
    used: u64,
    /// Lined up behind a turn or token wait without quinn turning it away.
    lined_up: bool,
    woken: bool,
    trying: bool,
    task: Option<Waker>,
}

impl Writer {
    #[inline]
    fn due(&self) -> bool {
        match self.kind {
            WriterKind::Stream => self.released > self.used || self.lined_up,
            #[cfg(any(test, feature = "server"))]
            WriterKind::Datagram => true,
        }
    }

    #[inline]
    fn ready_for_space(&self, stream_space_spent: bool) -> bool {
        match self.kind {
            WriterKind::Stream => !stream_space_spent && self.due(),
            #[cfg(any(test, feature = "server"))]
            WriterKind::Datagram => true,
        }
    }
}

/// What an attempt is based on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Ticket {
    released: u64,
    /// The attempt uses a release by quinn, which reports a stream writable
    /// only while it has room under its own limit: if it is turned away
    /// anyway, the connection's space is gone and quinn holds its waker for
    /// the next release, so the writers behind it need not try.
    spent_release: bool,
}

impl Line {
    fn any_due_for_kind(&self, kind: WriterKind) -> bool {
        self.queue.iter().any(|key| {
            let writer = &self.writers[key];
            match kind {
                WriterKind::Stream => writer.due(),
                #[cfg(any(test, feature = "server"))]
                WriterKind::Datagram => writer.ready_for_space(self.spent.is_some()),
            }
        })
    }

    fn any_ready(&self) -> bool {
        let stream_spent = self.spent.is_some();
        self.queue
            .iter()
            .any(|key| self.writers[key].ready_for_space(stream_spent))
    }

    #[inline]
    fn effective_limit(&self, rate: u64) -> usize {
        if rate > 0 {
            1
        } else {
            self.at_once
        }
    }

    /// Checks whether the connection pacer allows a send right now, arming the
    /// single connection-level `Sleep` with `timer_waker` if in debt and any
    /// writer is waiting. Returns `(rate_bps, pacer_ready)`.
    fn poll_pacer(&mut self, timer_waker: Option<&Waker>, arm_timer: bool) -> (u64, bool) {
        #[cfg(any(test, feature = "server"))]
        if let Some(pacer) = &mut self.pacer {
            loop {
                let now = TokioInstant::now();
                let (rate, Some(debt)) = pacer.refill_and_debt(now) else {
                    return (pacer.rate_bps(), true);
                };
                if !arm_timer {
                    return (rate, false);
                }
                let Some(waker) = timer_waker else {
                    return (rate, false);
                };
                let deadline = now + debt;
                let sleep = match &mut self.sleep {
                    Some(sleep) => {
                        sleep.as_mut().reset(deadline);
                        sleep
                    }
                    None => self
                        .sleep
                        .insert(Box::pin(tokio::time::sleep_until(deadline))),
                };
                if sleep
                    .as_mut()
                    .poll(&mut Context::from_waker(waker))
                    .is_pending()
                {
                    return (rate, false);
                }
            }
        }
        let _ = (timer_waker, arm_timer);
        (0, true)
    }

    /// Whether `key` is among the first ready writers allowed at once.
    fn has_turn(&self, key: u64, limit: usize) -> bool {
        let stream_spent = self.spent.is_some();
        let mut ahead = 0;
        for queued in &self.queue {
            if *queued == key {
                return ahead < limit;
            }
            if self.writers[queued].ready_for_space(stream_spent) {
                ahead += 1;
                if ahead >= limit {
                    return false;
                }
            }
        }
        false
    }

    /// Wakes the first ready writers that are neither woken nor trying, while
    /// fewer than the active limit are, or arms the single connection timer
    /// when token debt holds the head writer back.
    fn pass_turn(&mut self, timer_waker: Option<&Waker>) -> WakeList {
        let mut wake = WakeList::default();
        if !self.any_ready() {
            return wake;
        }
        let (rate, pacer_ready) = self.poll_pacer(timer_waker, true);
        if !pacer_ready {
            return wake;
        }
        let limit = self.effective_limit(rate);
        let stream_spent = self.spent.is_some();
        for key in &self.queue {
            if self.active >= limit {
                break;
            }
            let writer = self.writers.get_mut(key).expect("queued writers are known");
            if writer.ready_for_space(stream_spent) && !writer.woken && !writer.trying {
                writer.woken = true;
                self.active += 1;
                if let Some(task) = writer.task.clone() {
                    wake.push(task);
                }
            }
        }
        wake
    }

    fn end_attempt(&mut self, key: u64) {
        let writer = self.writers.get_mut(&key).expect("the writer is known");
        if std::mem::take(&mut writer.trying) {
            self.active -= 1;
        }
    }
}

/// The waker a connection's controller holds for its line.
struct AckWake {
    turns: Weak<SendTurns>,
}

impl Wake for AckWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if let Some(turns) = self.turns.upgrade() {
            turns.acked();
        }
    }
}

#[cfg(any(test, feature = "server"))]
struct TimerWake {
    turns: Weak<SendTurns>,
}

#[cfg(any(test, feature = "server"))]
impl Wake for TimerWake {
    fn wake(self: Arc<Self>) {
        if let Some(turns) = self.turns.upgrade() {
            turns.on_timer();
        }
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if let Some(turns) = self.turns.upgrade() {
            turns.on_timer();
        }
    }
}

impl SendTurns {
    /// The line of a connection whose writers are paced below it: a
    /// client's.
    pub(super) fn of(connection: &quinn::Connection, send_rate: &Arc<SendRate>) -> Arc<Self> {
        Arc::new_cyclic(|line| Self {
            window: Some(SendWindow::watched(connection, send_rate, line)),
            ..Self::with_turns_at_once(TURNS_AT_ONCE)
        })
    }

    fn with_turns_at_once(at_once: usize) -> Self {
        Self {
            line: Mutex::new(Line {
                at_once,
                next_key: 0,
                writers: HashMap::new(),
                queue: VecDeque::new(),
                active: 0,
                spent: None,
                #[cfg(any(test, feature = "server"))]
                pacer: None,
                #[cfg(any(test, feature = "server"))]
                sleep: None,
            }),
            window: None,
            #[cfg(any(test, feature = "server"))]
            timer_waker: None,
        }
    }

    /// Creates a server connection scheduler sharing `send_rate` and optional
    /// physical `cap_bps` across all proxied TCP streams and UDP responses.
    #[cfg(feature = "server")]
    pub(super) fn paced(
        connection: &quinn::Connection,
        send_rate: Arc<SendRate>,
        agreed_brutal: u64,
        cap_bps: Option<u64>,
    ) -> Arc<Self> {
        Self::paced_line(Some(connection), send_rate, agreed_brutal, cap_bps)
    }

    #[cfg(any(test, feature = "server"))]
    fn paced_line(
        connection: Option<&quinn::Connection>,
        send_rate: Arc<SendRate>,
        agreed_brutal: u64,
        cap_bps: Option<u64>,
    ) -> Arc<Self> {
        Arc::new_cyclic(|weak| Self {
            line: Mutex::new(Line {
                at_once: TURNS_AT_ONCE,
                next_key: 0,
                writers: HashMap::new(),
                queue: VecDeque::new(),
                active: 0,
                spent: None,
                pacer: Some(ServerPacer::new(
                    Arc::clone(&send_rate),
                    agreed_brutal,
                    cap_bps,
                )),
                sleep: None,
            }),
            window: connection.map(|connection| SendWindow::watched(connection, &send_rate, weak)),
            timer_waker: Some(Waker::from(Arc::new(TimerWake {
                turns: Weak::clone(weak),
            }))),
        })
    }

    fn line(&self) -> MutexGuard<'_, Line> {
        self.line
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[inline]
    fn timer_waker(&self) -> Option<&Waker> {
        #[cfg(any(test, feature = "server"))]
        {
            self.timer_waker.as_ref()
        }
        #[cfg(not(any(test, feature = "server")))]
        {
            None
        }
    }

    #[cfg(any(test, feature = "server"))]
    fn on_timer(&self) {
        let mut line = self.line();
        let next = line.pass_turn(self.timer_waker());
        drop(line);
        wake(next);
    }

    /// Acknowledgements came. If a writer waits for quinn at a window that
    /// now falls short, it tries again and opens the window wider as it
    /// does ([`SendWindow::open`]); quinn then releases the others it turned
    /// away.
    fn acked(&self) {
        if !self.window.as_ref().is_some_and(SendWindow::falls_short) {
            return;
        }
        let mut guard = self.line();
        let line = &mut *guard;
        let Some(waiting) = line.queue.iter().find(|key| {
            let writer = &line.writers[*key];
            writer.kind == WriterKind::Stream && !writer.due()
        }) else {
            return;
        };
        line.writers
            .get_mut(waiting)
            .expect("queued writers are known")
            .lined_up = true;
        line.spent = None;
        let next = line.pass_turn(self.timer_waker());
        drop(guard);
        wake(next);
    }

    /// Whether server rate pacing is currently active (`rate_bps > 0`).
    #[cfg(any(test, feature = "server"))]
    pub(super) fn is_paced(&self) -> bool {
        let line = self.line();
        line.pacer
            .as_ref()
            .is_some_and(|pacer| pacer.rate_bps() > 0)
    }

    /// Wraps a send stream of this connection.
    pub(super) fn stream(self: &Arc<Self>, send: quinn::SendStream) -> TurnSend {
        let key = self.join_kind(WriterKind::Stream);
        TurnSend {
            send,
            release: Waker::from(Arc::new(Release {
                turns: Arc::clone(self),
                key,
            })),
            turns: Arc::clone(self),
            key,
        }
    }

    /// Enters the FIFO token line as a datagram responder.
    #[cfg(any(test, feature = "server"))]
    pub(super) fn datagram_turn(self: &Arc<Self>) -> DatagramTurn {
        let key = self.join_kind(WriterKind::Datagram);
        DatagramTurn {
            turns: Arc::clone(self),
            key,
        }
    }

    #[cfg(test)]
    fn join(&self) -> u64 {
        self.join_kind(WriterKind::Stream)
    }

    fn join_kind(&self, kind: WriterKind) -> u64 {
        let mut line = self.line();
        let key = line.next_key;
        line.next_key += 1;
        line.writers.insert(
            key,
            Writer {
                kind,
                ..Writer::default()
            },
        );
        key
    }

    fn leave(&self, key: u64) {
        let mut line = self.line();
        let Some(writer) = line.writers.remove(&key) else {
            return;
        };
        if writer.woken || writer.trying {
            line.active -= 1;
        }
        if writer.queued {
            line.queue.retain(|queued| *queued != key);
        }
        if line.spent == Some(key) {
            // quinn will not release it any more.
            line.spent = None;
        }
        let next = line.pass_turn(self.timer_waker());
        drop(line);
        wake(next);
    }

    /// Whether the writer may send now (returning its ticket and maximum byte
    /// slice); otherwise it queues in FIFO order and `task` will be woken when
    /// both its turn and tokens arrive.
    fn try_turn(&self, key: u64, task: &Waker) -> Option<(Ticket, usize)> {
        let mut guard = self.line();
        let line = &mut *guard;
        let writer = line.writers.get_mut(&key)?;
        if !writer
            .task
            .as_ref()
            .is_some_and(|known| known.will_wake(task))
        {
            writer.task = Some(task.clone());
        }
        let kind = writer.kind;
        let was_woken = std::mem::take(&mut writer.woken);
        let queued = writer.queued;
        if was_woken {
            line.active -= 1;
        }
        let (rate, pacer_ready) = line.poll_pacer(self.timer_waker(), false);
        let limit = line.effective_limit(rate);
        let stream_spent = line.spent.is_some();
        let ready_space = line.writers[&key].ready_for_space(stream_spent);
        let allowed = pacer_ready
            && if queued {
                ready_space && line.has_turn(key, limit)
            } else {
                self_active_room(line.active, limit) && !line.any_due_for_kind(kind)
            };
        if allowed {
            let writer = line.writers.get_mut(&key).expect("the writer is known");
            let ticket = Ticket {
                released: writer.released,
                spent_release: matches!(kind, WriterKind::Stream) && writer.released > writer.used,
            };
            writer.lined_up = false;
            writer.trying = true;
            line.active += 1;
            #[cfg(any(test, feature = "server"))]
            let max_slice = ServerPacer::max_slice(rate);
            #[cfg(not(any(test, feature = "server")))]
            let max_slice = usize::MAX;
            return Some((ticket, max_slice));
        }
        let writer = line.writers.get_mut(&key).expect("the writer is known");
        if !queued {
            // Behind a turn in progress, behind writers waiting for quinn's
            // next release, or waiting for the connection token bucket.
            writer.queued = true;
            writer.lined_up = true;
            line.queue.push_back(key);
        }
        let next = line.pass_turn(self.timer_waker());
        drop(guard);
        wake(next);
        None
    }

    /// quinn turned the attempt away and will release the writer when it can
    /// write: it keeps its place in line without spending tokens.
    fn turned_away(&self, key: u64, ticket: Ticket) {
        let mut line = self.line();
        if !line.writers.contains_key(&key) {
            return;
        }
        line.end_attempt(key);
        let writer = line.writers.get_mut(&key).expect("the writer is known");
        writer.used = ticket.released;
        let released_meanwhile = writer.due();
        if !writer.queued {
            writer.queued = true;
            line.queue.push_back(key);
        }
        if ticket.spent_release && !released_meanwhile {
            line.spent = Some(key);
        }
        let next = line.pass_turn(self.timer_waker());
        drop(line);
        wake(next);
    }

    /// The attempt wrote `bytes` (or failed for good with `bytes == 0`):
    /// deducts `bytes` from the connection pacer, removes the writer from the
    /// front of the line, and wakes or schedules the next writer.
    fn wrote(&self, key: u64, bytes: usize) {
        let mut line = self.line();
        if !line.writers.contains_key(&key) {
            return;
        }
        line.end_attempt(key);
        #[cfg(any(test, feature = "server"))]
        if let Some(pacer) = &mut line.pacer {
            pacer.charge(bytes);
        }
        #[cfg(not(any(test, feature = "server")))]
        let _ = bytes;
        let writer = line.writers.get_mut(&key).expect("the writer is known");
        writer.used = writer.released;
        writer.lined_up = false;
        if writer.queued {
            writer.queued = false;
            line.queue.retain(|queued| *queued != key);
        }
        let next = line.pass_turn(self.timer_waker());
        drop(line);
        wake(next);
    }

    /// quinn woke the writer: space freed, or the stream was stopped or the
    /// connection lost.
    fn release(&self, key: u64) {
        let mut line = self.line();
        let Some(writer) = line.writers.get_mut(&key) else {
            return;
        };
        writer.released += 1;
        let queued = writer.queued;
        line.spent = None;
        // A writer released while its attempt is still out is not queued
        // yet; `turned_away` sees the release.
        let next = if queued {
            line.pass_turn(self.timer_waker())
        } else {
            WakeList::default()
        };
        drop(line);
        wake(next);
    }
}

#[inline]
fn self_active_room(active: usize, limit: usize) -> bool {
    // When unpaced (`limit == TURNS_AT_ONCE`), an unqueued writer with nobody
    // due is allowed immediately; when paced (`limit == 1`), only one writer
    // may hold the token slice at a time so concurrent writers serialize.
    limit > 1 || active < limit
}

fn wake(mut tasks: WakeList) {
    for slot in &mut tasks.inline[..tasks.len] {
        if let Some(task) = slot.take() {
            task.wake();
        }
    }
    for task in tasks.overflow {
        task.wake();
    }
}

/// The waker quinn holds for a stream it turned away.
struct Release {
    turns: Arc<SendTurns>,
    key: u64,
}

impl Wake for Release {
    fn wake(self: Arc<Self>) {
        self.turns.release(self.key);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.turns.release(self.key);
    }
}

/// Fair FIFO token handle for `Hysteria2DatagramResponder`.
#[cfg(any(test, feature = "server"))]
pub(super) struct DatagramTurn {
    turns: Arc<SendTurns>,
    key: u64,
}

#[cfg(any(test, feature = "server"))]
impl DatagramTurn {
    /// Waits in FIFO order alongside TCP streams until the connection token
    /// bucket admits a send, returning the byte quantum for this turn.
    pub(super) async fn wait(&mut self) -> usize {
        std::future::poll_fn(|cx| match self.turns.try_turn(self.key, cx.waker()) {
            Some((_ticket, max_slice)) => Poll::Ready(max_slice),
            None => Poll::Pending,
        })
        .await
    }

    /// Charges the actual encoded UDP frame bytes sent during this turn and
    /// yields the turn to the next waiting writer.
    pub(super) fn wrote(&mut self, encoded_bytes: usize) {
        self.turns.wrote(self.key, encoded_bytes);
    }
}

#[cfg(any(test, feature = "server"))]
impl Drop for DatagramTurn {
    fn drop(&mut self) {
        self.turns.leave(self.key);
    }
}

/// A QUIC send stream whose writes take turns (and share connection pacing)
/// with the other writers of its connection.
pub(super) struct TurnSend {
    send: quinn::SendStream,
    turns: Arc<SendTurns>,
    key: u64,
    release: Waker,
}

impl Drop for TurnSend {
    fn drop(&mut self) {
        self.turns.leave(self.key);
    }
}

impl AsyncWrite for TurnSend {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buffer.is_empty() {
            return AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buffer);
        }
        let stream = &mut *self;
        let Some((ticket, max_slice)) = stream.turns.try_turn(stream.key, cx.waker()) else {
            return Poll::Pending;
        };
        // After the turn is taken and outside the line's lock: the window
        // calls into quinn, which wakes writers under its own lock.
        let window = stream.turns.window.as_ref();
        let widened = window.is_some_and(SendWindow::open);
        let slice = &buffer[..buffer.len().min(max_slice)];
        let mut released = Context::from_waker(&stream.release);
        match Pin::new(&mut stream.send).poll_write(&mut released, slice) {
            Poll::Pending => {
                stream.turns.turned_away(stream.key, ticket);
                // A writer turned away from a window just widened is held by
                // its own stream's credit. The window stays open, so that a
                // sender with nothing else to send does not widen it for
                // this writer again.
                if let Some(window) = window.filter(|_| !widened) {
                    window.lower();
                }
                Poll::Pending
            }
            Poll::Ready(Ok(written)) => {
                stream.turns.wrote(stream.key, written);
                Poll::Ready(Ok(written))
            }
            Poll::Ready(Err(error)) => {
                stream.turns.wrote(stream.key, 0);
                // quinn's own conversion, the one its `AsyncWrite` makes: a
                // stream the peer stopped is a reset and a lost connection
                // is not connected, which is what tells a client's own
                // close from a failure of the relay.
                Poll::Ready(Err(io::Error::from(error)))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.send).poll_shutdown(cx);
        if poll.is_ready() {
            self.turns.leave(self.key);
        }
        poll
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "server")]
    use crate::protocols::hysteria2::test_server;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct Task(AtomicUsize);

    impl Wake for Task {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct Writers {
        turns: SendTurns,
        keys: Vec<u64>,
        tasks: Vec<(Arc<Task>, Waker)>,
    }

    impl Writers {
        fn new(count: usize) -> Self {
            Self::with_turns_at_once(count, 1)
        }

        fn with_turns_at_once(count: usize, at_once: usize) -> Self {
            let turns = SendTurns::with_turns_at_once(at_once);
            let keys = (0..count).map(|_| turns.join()).collect();
            let tasks = (0..count)
                .map(|_| {
                    let task = Arc::new(Task::default());
                    (task.clone(), Waker::from(task))
                })
                .collect();
            Self { turns, keys, tasks }
        }

        fn try_turn(&self, writer: usize) -> Option<Ticket> {
            self.turns
                .try_turn(self.keys[writer], &self.tasks[writer].1)
                .map(|(ticket, _)| ticket)
        }

        /// The writer tries and quinn turns it away.
        fn turned_away(&self, writer: usize) {
            let ticket = self.try_turn(writer).expect("the writer may try");
            self.turns.turned_away(self.keys[writer], ticket);
        }

        fn wrote(&self, writer: usize) {
            self.try_turn(writer).expect("the writer may try");
            self.turns.wrote(self.keys[writer], 1024);
        }

        /// quinn releases the writers newest first.
        fn release(&self, writers: &[usize]) {
            for writer in writers.iter().rev() {
                self.turns.release(self.keys[*writer]);
            }
        }

        fn leave(&self, writer: usize) {
            self.turns.leave(self.keys[writer]);
        }

        /// The writers woken since the last call.
        fn woken(&self) -> Vec<usize> {
            (0..self.keys.len())
                .filter(|writer| self.tasks[*writer].0 .0.swap(0, Ordering::SeqCst) > 0)
                .collect()
        }
    }

    const NONE: [usize; 0] = [];

    #[test]
    fn released_writers_try_oldest_first_one_woken_at_a_time() {
        let writers = Writers::new(3);
        for writer in 0..3 {
            writers.turned_away(writer);
        }
        writers.release(&[0, 1, 2]);
        // The first release woke the newest writer; it passes the turn to
        // the oldest instead of trying.
        assert_eq!(writers.woken(), [2]);
        assert_eq!(writers.try_turn(2), None);
        assert_eq!(writers.woken(), [0]);
        assert_eq!(writers.try_turn(1), None, "not its turn");
        writers.wrote(0);
        assert_eq!(writers.woken(), [1]);
        // A released writer turned away means the space is gone: the one
        // behind it waits for quinn's next release instead of trying.
        writers.turned_away(1);
        assert_eq!(writers.woken(), NONE);
        writers.release(&[1]);
        assert_eq!(writers.woken(), [1], "it kept its place");
        writers.wrote(1);
        assert_eq!(writers.woken(), [2]);
        writers.wrote(2);
        assert_eq!(writers.woken(), NONE);
    }

    #[test]
    fn a_writer_that_wrote_lines_up_behind_the_waiting_ones() {
        let writers = Writers::new(2);
        writers.turned_away(0);
        writers.release(&[0]);
        assert_eq!(writers.woken(), [0]);
        writers.wrote(0);
        // Writer 1 waits for the turn in progress; writer 0 writes again
        // and has to line up behind it.
        writers.turned_away(1);
        writers.release(&[1]);
        assert_eq!(writers.woken(), [1]);
        assert_eq!(writers.try_turn(0), None);
        writers.wrote(1);
        assert_eq!(writers.woken(), [0]);
        assert!(writers.try_turn(0).is_some());
    }

    #[test]
    fn a_writer_quinn_has_not_released_holds_nobody_up() {
        let writers = Writers::new(2);
        // Writer 0 waits for its stream's own limit and is never released.
        writers.turned_away(0);
        writers.turned_away(1);
        writers.release(&[1]);
        assert_eq!(writers.woken(), [1]);
        assert!(writers.try_turn(1).is_some());
    }

    #[test]
    fn a_newcomer_lines_up_behind_a_turn_in_progress() {
        let writers = Writers::new(2);
        writers.turned_away(0);
        writers.release(&[0]);
        assert_eq!(writers.woken(), [0]);
        assert_eq!(writers.try_turn(1), None);
        assert_eq!(writers.woken(), NONE);
        writers.wrote(0);
        assert_eq!(writers.woken(), [1], "the turn passes to the newcomer");
        assert!(writers.try_turn(1).is_some());
    }

    #[test]
    fn a_newcomer_turned_away_passes_the_turn_on() {
        let writers = Writers::new(3);
        writers.turned_away(0);
        writers.release(&[0]);
        assert_eq!(writers.woken(), [0]);
        assert_eq!(writers.try_turn(1), None);
        assert_eq!(writers.try_turn(2), None);
        writers.wrote(0);
        assert_eq!(writers.woken(), [1]);
        // Its own stream limit may have turned it away, which says nothing
        // about the connection's space.
        writers.turned_away(1);
        assert_eq!(writers.woken(), [2]);
    }

    #[test]
    fn a_release_during_the_attempt_is_not_lost() {
        let writers = Writers::new(1);
        let ticket = writers.try_turn(0).expect("nobody is due");
        // quinn registers the waker and releases it before the outcome is
        // recorded.
        writers.turns.release(writers.keys[0]);
        writers.turns.turned_away(writers.keys[0], ticket);
        assert_eq!(writers.woken(), [0], "woken to try again");
        assert!(writers.try_turn(0).is_some());
    }

    #[test]
    fn a_leaving_writer_passes_its_turn_on() {
        let writers = Writers::new(2);
        writers.turned_away(0);
        writers.turned_away(1);
        writers.release(&[0, 1]);
        assert_eq!(writers.woken(), [1]);
        assert_eq!(writers.try_turn(1), None);
        assert_eq!(writers.woken(), [0]);
        writers.leave(0);
        assert_eq!(writers.woken(), [1]);
        assert!(writers.try_turn(1).is_some());
    }

    #[test]
    fn a_woken_writer_that_leaves_passes_the_turn_on() {
        let writers = Writers::new(2);
        writers.turned_away(0);
        writers.turned_away(1);
        writers.release(&[0, 1]);
        assert_eq!(writers.woken(), [1]);
        writers.leave(1);
        assert_eq!(writers.woken(), [0]);
        assert!(writers.try_turn(0).is_some());
    }

    #[test]
    fn the_writers_behind_a_departed_waiter_try_without_a_release() {
        let writers = Writers::new(2);
        writers.turned_away(0);
        writers.turned_away(1);
        writers.release(&[0, 1]);
        assert_eq!(writers.woken(), [1]);
        assert_eq!(writers.try_turn(1), None);
        assert_eq!(writers.woken(), [0]);
        writers.turned_away(0);
        assert_eq!(
            writers.woken(),
            NONE,
            "writer 1 waits for writer 0's release"
        );
        // quinn will not release writer 0 any more; writer 1 tries instead.
        writers.leave(0);
        assert_eq!(writers.woken(), [1]);
    }

    #[test]
    fn two_released_writers_take_their_turns_at_once() {
        let writers = Writers::with_turns_at_once(3, 2);
        for writer in 0..3 {
            writers.turned_away(writer);
        }
        writers.release(&[0, 1, 2]);
        assert_eq!(writers.woken(), [1, 2]);
        // The newest is not among the first two due writers: it hands its
        // place to the oldest.
        assert_eq!(writers.try_turn(2), None);
        assert_eq!(writers.woken(), [0]);
        assert!(writers.try_turn(1).is_some());
        assert!(writers.try_turn(0).is_some());
    }

    #[test]
    fn a_spent_release_stops_the_line_while_another_attempt_is_out() {
        let writers = Writers::with_turns_at_once(3, 2);
        for writer in 0..3 {
            writers.turned_away(writer);
        }
        writers.release(&[0, 1, 2]);
        assert_eq!(writers.try_turn(2), None);
        let first = writers.try_turn(0).expect("its turn");
        let second = writers.try_turn(1).expect("its turn");
        writers.woken();
        writers.turns.turned_away(writers.keys[1], second);
        writers.turns.wrote(writers.keys[0], 1024);
        let _ = first;
        assert_eq!(writers.woken(), NONE, "writer 2 waits for the next release");
        writers.release(&[1]);
        assert_eq!(writers.woken(), [1, 2]);
    }

    #[tokio::test(start_paused = true)]
    async fn server_pacer_retains_send_rate_for_dynamic_policer_and_cap_minimum() {
        let send_rate = Arc::new(SendRate::default());
        // `agreed_brutal == 0` (BBR mode) with `cap_bps = Some(4_000_000)`:
        // must keep `send_rate` and dynamically enforce `min_nonzero(policed, cap)`.
        let turns = SendTurns::paced_line(None, Arc::clone(&send_rate), 0, Some(4_000_000));
        assert!(turns.is_paced());

        // Initially policed == 0, so effective rate is cap_bps (4 MB/s).
        let mut dg = turns.datagram_turn();
        let slice = dg.wait().await;
        assert_eq!(slice, 16_000);
        dg.wrote(4_000); // 1 ms of debt at 4 MB/s.

        // Policer detects a tighter 1 MB/s path policer: effective rate drops to 1 MB/s!
        send_rate.set_policed(1_000_000);
        tokio::time::advance(Duration::from_millis(2)).await;
        let task = Arc::new(Task::default());
        let waker = Waker::from(Arc::clone(&task));
        {
            let mut waiter = std::pin::pin!(dg.wait());
            // 4,000 bytes at 4 MB/s was cleared, and slice now reflects 1 MB/s (4,000 -> clamped >= 1400).
            assert_eq!(
                waiter.as_mut().poll(&mut Context::from_waker(&waker)),
                Poll::Ready(4_000)
            );
        }
        dg.wrote(10_000); // 10 ms debt at 1 MB/s (would be only 2.5 ms at 4 MB/s!).

        let mut next_wait = std::pin::pin!(dg.wait());
        assert_eq!(
            next_wait.as_mut().poll(&mut Context::from_waker(&waker)),
            Poll::Pending
        );
        tokio::time::advance(Duration::from_millis(5)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            next_wait.as_mut().poll(&mut Context::from_waker(&waker)),
            Poll::Pending,
            "still in debt under 1 MB/s policed rate"
        );
        tokio::time::advance(Duration::from_millis(5)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            next_wait.as_mut().poll(&mut Context::from_waker(&waker)),
            Poll::Ready(4_000)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn fifo_token_queue_wakes_one_head_writer_without_thundering_herd_or_udp_starvation() {
        let send_rate = Arc::new(SendRate::default());
        // 1 MB/s agreed rate; single connection timer wakes strictly 1 writer per debt cycle.
        let turns = SendTurns::paced_line(None, Arc::clone(&send_rate), 1_000_000, Some(1_000_000));
        let s0 = turns.join_kind(WriterKind::Stream);
        let s1 = turns.join_kind(WriterKind::Stream);
        let udp = turns.join_kind(WriterKind::Datagram);

        let tasks: Vec<(Arc<Task>, Waker)> = (0..3)
            .map(|_| {
                let t = Arc::new(Task::default());
                (Arc::clone(&t), Waker::from(t))
            })
            .collect();
        let woken = || -> Vec<usize> {
            (0..3)
                .filter(|i| tasks[*i].0 .0.swap(0, Ordering::SeqCst) > 0)
                .collect()
        };

        // Stream 0 takes the initial burst and puts the bucket into 10 ms debt.
        assert!(turns.try_turn(s0, &tasks[0].1).is_some());
        // While s0 is writing (and after it charges), s1, udp, and s0 again line up in FIFO order: [s1, udp, s0].
        assert!(turns.try_turn(s1, &tasks[1].1).is_none());
        assert!(turns.try_turn(udp, &tasks[2].1).is_none());
        turns.wrote(s0, 10_000);
        assert!(turns.try_turn(s0, &tasks[0].1).is_none());
        assert_eq!(woken(), NONE, "all 3 wait on the single connection timer");

        // After 10 ms, ONLY the FIFO head (s1) wakes — NOT all 3!
        tokio::time::advance(Duration::from_millis(10)).await;
        tokio::task::yield_now().await;
        assert_eq!(woken(), [1]);

        // Suppose s1 hits QUIC MAX_DATA (`turned_away` with spent_release):
        // stream space is spent, so s0 cannot write, yet UDP is NOT blocked by MAX_DATA
        // and immediately inherits the unused tokens!
        turns.release(s1);
        woken();
        let (ticket, _) = turns.try_turn(s1, &tasks[1].1).expect("s1 has turn");
        turns.turned_away(s1, ticket);
        assert_eq!(
            woken(),
            [2],
            "UDP responder bypasses stream MAX_DATA exhaustion"
        );
        assert!(turns.try_turn(udp, &tasks[2].1).is_some());
        // Deducts UDP frame bytes + any QUIC `lost_bytes` under `cap_bps`.
        send_rate.set_policed(0);
        turns.wrote(udp, 5_000);

        // Now release s1 from QUIC flow control; after 5 ms debt, s1 (kept head among streams) wakes, then s0!
        turns.release(s1);
        assert_eq!(woken(), NONE, "still repaying UDP's 5 ms token debt");
        tokio::time::advance(Duration::from_millis(5)).await;
        tokio::task::yield_now().await;
        assert_eq!(woken(), [1]);
        assert!(turns.try_turn(s1, &tasks[1].1).is_some());
        turns.wrote(s1, 5_000);
        tokio::time::advance(Duration::from_millis(5)).await;
        tokio::task::yield_now().await;
        assert_eq!(woken(), [0]);
    }

    #[test]
    fn a_window_is_sized_by_the_congestion_window() {
        const FLIGHT: u64 = 1_000_000;
        assert_eq!(SendWindow::sized(0, FLIGHT, false), 2 * FLIGHT);
        // It is not narrowed to a congestion window that has dropped.
        assert_eq!(SendWindow::sized(3 * FLIGHT, FLIGHT / 2, false), 3 * FLIGHT);
        // A sender that ran out gets a congestion window more, up to eight.
        assert_eq!(SendWindow::sized(2 * FLIGHT, FLIGHT, true), 3 * FLIGHT);
        assert_eq!(SendWindow::sized(8 * FLIGHT, FLIGHT, true), 8 * FLIGHT);
        assert_eq!(SendWindow::sized(0, 1_000, true), SEND_WINDOW_FLOOR);
        assert_eq!(
            SendWindow::sized(HYSTERIA2_SEND_WINDOW, u64::MAX, true),
            HYSTERIA2_SEND_WINDOW
        );
    }

    /// What `upload` takes at once.
    #[cfg(feature = "server")]
    fn taken(upload: &mut TurnSend) -> u64 {
        let chunk = [0x5a_u8; 64 * 1024];
        let mut context = Context::from_waker(Waker::noop());
        let mut taken = 0;
        while let Poll::Ready(written) = Pin::new(&mut *upload).poll_write(&mut context, &chunk) {
            taken += written.expect("stream write") as u64;
        }
        taken
    }

    /// A connection takes what its send window has room for, and its window
    /// is what its controller reports of the path: twice the congestion
    /// window, and a congestion window more each time the sender is found
    /// with nothing to send. A writer the window turned away tries again
    /// when a report would open it wider, not when it has nothing new.
    #[cfg(feature = "server")]
    #[tokio::test]
    async fn the_send_window_follows_what_the_controller_reports() {
        const FLIGHT: u64 = 100_000;
        let (server, path) = test_server::across(Duration::ZERO, test_server::quic_sink()).await;
        let endpoint = test_server::client_endpoint();
        let connection = endpoint
            .connect(server, test_server::SNI)
            .expect("begin quic dial")
            .await
            .expect("quic dial");
        // Nothing is acknowledged from here on: what the stream writes stays
        // in the window.
        path.abort();
        let rate = Arc::new(SendRate::default());
        let turns = SendTurns::of(&connection, &rate);
        let (send, _recv) = connection.open_bi().await.expect("open a stream");
        let mut upload = turns.stream(send);

        rate.acked(FLIGHT, false);
        assert_eq!(taken(&mut upload), 2 * FLIGHT);
        rate.acked(FLIGHT, false);
        assert_eq!(taken(&mut upload), 0, "the report has nothing new");
        rate.acked(2 * FLIGHT, false);
        assert_eq!(taken(&mut upload), 2 * FLIGHT, "the congestion window grew");
        rate.acked(2 * FLIGHT, true);
        assert_eq!(taken(&mut upload), 2 * FLIGHT, "the sender ran out");
        rate.acked(2 * FLIGHT, true);
        assert_eq!(taken(&mut upload), 2 * FLIGHT, "and ran out again");
    }
}
