//! One WireGuard client session: the link to the peer (this host's UDP
//! socket, or the datagrams of the node's `dialer-proxy`), the handshakes
//! that key it and the stack behind the tunnel's addresses
//! (`protocols::tunnel::stack::Stack`), driven by one task.
//!
//! The task keeps the protocol's timers (WireGuard section 6) as
//! wireguard-go does, with one difference: this end is a client and answers
//! no handshake, so it begins every one itself. It asks for keys
//!
//! - when it has a packet to send and no key that may seal it: the packet
//!   waits where it is, a segment in the engine and a datagram in the
//!   associations' queue, and goes out when the handshake has answered;
//! - when it has sent with a key older than `rekey_after`, a keepalive as
//!   much as data, and when the peer still sends with a key that has less
//!   than a handshake's time left, so that a tunnel in use changes keys
//!   without a moment in which it has none;
//! - when data it sent has had no packet of the peer's after it for
//!   `keepalive_timeout + rekey_timeout`: the peer may have lost the keys;
//! - when the peer begins a handshake, which says that it has a packet for
//!   this end and no key for it.
//!
//! A tunnel nothing is sent through keeps silent, and its key runs out
//! unreplaced; the next packet either way brings the next handshake.

use std::net::SocketAddr;
use std::pin::pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use super::config::ParsedConfig;
use super::noise::{
    PeerCrypto, PendingHandshake, SessionKeys, Tai64nGenerator, TransportPayload,
    KEEPALIVE_TIMEOUT, MSG_COOKIE_REPLY, MSG_INITIATION, MSG_RESPONSE, MSG_TRANSPORT_DATA,
    REJECT_AFTER_TIME, REKEY_AFTER_TIME, REKEY_ATTEMPT_TIME, REKEY_TIMEOUT,
};
use crate::egress::{EgressBinding, EgressRuntime};
use crate::outbound::{Dialer, OutboundError, OutboundStage};
use crate::packet::tcp::EngineWake;
use crate::protocols::tunnel::link::{self, Endpoint, Link, LinkPacket, Transport};
use crate::protocols::tunnel::stack::{Addresses, Stack, UdpPorts};
use crate::protocols::tunnel::{
    activity_tick, drain_outbound_packets, earliest, Connect, IpTunnel, DATAGRAM_QUEUE, IDLE_CLOSE,
    INITIAL_IDLE_CLOSE, LINK_BATCH,
};

/// Handshake initiations and the keepalive that confirms new keys, which
/// the link's writer writes ahead of data.
const CONTROL_QUEUE: usize = 8;
/// How long the first handshake has: three initiations, so two may be lost
/// or one answered with a cookie, and a peer that is not there fails its
/// dials well inside `OUTBOUND_DIAL_BUDGET`.
const INITIAL_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// The most that is added at random to the wait for a handshake's response
/// (`RekeyTimeoutJitterMaxMs` of wireguard-go).
const REKEY_JITTER: Duration = Duration::from_millis(334);

/// The session's clock: the protocol's timers (WireGuard section 6.1) and
/// the two that end a session nothing uses. Tests shorten them.
#[derive(Clone, Copy)]
pub(super) struct Timers {
    /// How long the first handshake has.
    pub(super) initial_handshake: Duration,
    /// How long an initiation waits for its response before the next one.
    pub(super) rekey_timeout: Duration,
    /// The most that is added to `rekey_timeout`, at random.
    pub(super) rekey_jitter: Duration,
    /// How long a handshake has once the session is up.
    pub(super) rekey_attempt: Duration,
    /// How long data of the peer's waits for a packet this way before a
    /// keepalive answers it.
    pub(super) keepalive_timeout: Duration,
    /// The age from which a key asks for the next when it is sent with.
    pub(super) rekey_after: Duration,
    /// The age from which a key carries nothing.
    pub(super) reject_after: Duration,
    pub(super) initial_idle: Duration,
    pub(super) idle_close: Duration,
}

impl Default for Timers {
    fn default() -> Self {
        Self {
            initial_handshake: INITIAL_HANDSHAKE_TIMEOUT,
            rekey_timeout: REKEY_TIMEOUT,
            rekey_jitter: REKEY_JITTER,
            rekey_attempt: REKEY_ATTEMPT_TIME,
            keepalive_timeout: KEEPALIVE_TIMEOUT,
            rekey_after: REKEY_AFTER_TIME,
            reject_after: REJECT_AFTER_TIME,
            initial_idle: INITIAL_IDLE_CLOSE,
            idle_close: IDLE_CLOSE,
        }
    }
}

pub(super) async fn open(
    egress: &EgressRuntime,
    dialer: &Dialer,
    config: &ParsedConfig,
    tai64n: Arc<Tai64nGenerator>,
) -> Result<Arc<IpTunnel>, OutboundError> {
    open_with_timers(egress, dialer, config, tai64n, Timers::default()).await
}

/// Opens a session to the node's peer: returns once the first handshake has
/// keyed it. `egress` carries the caller's binding recorder so
/// `network_changed` sees the socket's binding while the handshake is still
/// in flight.
pub(super) async fn open_with_timers(
    egress: &EgressRuntime,
    dialer: &Dialer,
    config: &ParsedConfig,
    tai64n: Arc<Tai64nGenerator>,
    timers: Timers,
) -> Result<Arc<IpTunnel>, OutboundError> {
    egress.record_binding(EgressBinding::unbound());
    let (link, packets) = link::connect(
        egress,
        dialer,
        Endpoint {
            host: &config.host,
            port: config.port,
            transport: Transport::Udp,
            stream_label: "WireGuard server",
            udp_label: "WireGuard UDP socket",
            control_queue: CONTROL_QUEUE,
        },
    )
    .await?;
    let binding = egress.recorded_binding();

    let options = &config.options;
    let (connects, connect_queue) = mpsc::unbounded_channel();
    let (datagrams, datagram_queue) = mpsc::channel(DATAGRAM_QUEUE);
    let (up, answer) = oneshot::channel();
    let driver = Driver {
        link,
        packets,
        connects: connect_queue,
        datagrams: datagram_queue,
        peer: PeerCrypto::new(
            Arc::clone(&options.client_static),
            options.peer_public,
            *options.psk.bytes(),
        ),
        reserved: options.reserved,
        tai64n,
        addresses: options.addresses,
        mtu: options.mtu,
        dns: options.dns.clone(),
        persistent_keepalive: options.keepalive,
        timers,
        initiated_at: None,
        key_wanted: true,
        closed: CancellationToken::new(),
        retire: egress.policy_cancel(),
        binding,
        policy_id: egress.policy_id(),
        udp: UdpPorts::default(),
    };
    egress
        .spawn_policy_task(driver.run((up, connects, datagrams)))
        .map_err(|error| OutboundError::new(OutboundStage::Local, error))?;
    match answer.await {
        Ok(Ok(tunnel)) => Ok(tunnel),
        Ok(Err(reason)) => Err(OutboundError::new(
            OutboundStage::HopConnect,
            format!("WireGuard: {reason}"),
        )),
        Err(_) => Err(OutboundError::new(
            OutboundStage::Local,
            "the WireGuard session ended before it came up",
        )),
    }
}

/// What the dial that opened the session waits for, and the tunnel's ends
/// of its two queues until the session has a tunnel to give them to.
type Up = (
    oneshot::Sender<Result<Arc<IpTunnel>, String>>,
    mpsc::UnboundedSender<Connect>,
    mpsc::Sender<Vec<u8>>,
);

/// The session once its first handshake has keyed it.
struct Session {
    stack: Stack,
    wake: Arc<EngineWake>,
    /// The engine's handoffs the task has yielded for.
    handoffs: u64,
    /// The keys of the last handshake: what the session sends is sealed
    /// with them.
    current: SessionKeys,
    /// The keys before them, which open what the peer sealed before it had
    /// the new ones.
    previous: Option<SessionKeys>,
    /// A datagram taken from the associations' queue when no key could seal
    /// it. The task takes no other while it holds one, so the queue's bound
    /// is the bound of what waits for a handshake.
    held: Option<Vec<u8>>,
    ever_used: bool,
    idle_since: Option<Instant>,
    /// Since when data this end sent has had no packet of the peer's after
    /// it.
    unanswered_since: Option<Instant>,
    /// When a keepalive answers the peer's data, unless something else is
    /// sent first.
    keepalive_due: Option<Instant>,
    /// When the last transport packet went out, data or keepalive.
    last_sent: Instant,
    verified_recv_tick: Arc<AtomicU64>,
}

impl Session {
    /// Answers a dial with the connection the stack opens for it.
    fn open(&mut self, connect: Connect, now: Instant) {
        self.ever_used = true;
        let _ = connect.reply.send(self.stack.connect(connect.peer, now));
    }

    /// A packet authenticated as the peer's: it is there.
    fn heard(&mut self, now: Instant) {
        self.unanswered_since = None;
        self.verified_recv_tick
            .store(activity_tick(now), Ordering::Relaxed);
    }

    /// A transport packet went out.
    fn sent(&mut self, now: Instant) {
        self.last_sent = now;
        self.keepalive_due = None;
    }
}

/// A handshake in flight: its last initiation, when the first one went out
/// and when the next one does.
struct HandshakeAttempt {
    pending: PendingHandshake,
    started: Instant,
    next_retry: Instant,
}

struct Driver {
    link: Link,
    packets: mpsc::Receiver<LinkPacket>,
    connects: mpsc::UnboundedReceiver<Connect>,
    datagrams: mpsc::Receiver<Vec<u8>>,
    peer: PeerCrypto,
    reserved: [u8; 3],
    tai64n: Arc<Tai64nGenerator>,
    addresses: Addresses,
    mtu: usize,
    dns: Vec<SocketAddr>,
    persistent_keepalive: Option<Duration>,
    timers: Timers,
    /// When the last initiation went out.
    initiated_at: Option<Instant>,
    /// Something asked for a handshake since the task last looked: the
    /// session's beginning, or a packet of the peer's.
    key_wanted: bool,
    closed: CancellationToken,
    retire: CancellationToken,
    binding: EgressBinding,
    policy_id: u64,
    udp: UdpPorts,
}

/// Why the task stopped.
enum Stop {
    /// Closed from this side: dropped, idle, a changed network, retired.
    Closed,
    Failed(String),
}

impl Driver {
    /// Whether `keys` still carry packets.
    fn in_time(&self, keys: &SessionKeys, now: Instant) -> bool {
        keys.age(now) < self.timers.reject_after
    }

    /// An index for a handshake's keys that neither of the session's has.
    fn fresh_index(session: Option<&Session>) -> u32 {
        loop {
            let index: u32 = rand::random();
            let taken = session.is_some_and(|active| {
                active.current.local_index() == index
                    || active
                        .previous
                        .as_ref()
                        .is_some_and(|keys| keys.local_index() == index)
            });
            if !taken {
                return index;
            }
        }
    }

    /// Sends a handshake initiation: the first of an attempt, or one more
    /// of the attempt that began at `started`. `None` when the host gives
    /// no key to make one with.
    fn initiate(
        &mut self,
        session: Option<&Session>,
        started: Instant,
        now: Instant,
    ) -> Option<HandshakeAttempt> {
        let (message, pending) = self.peer.create_initiation(
            Self::fresh_index(session),
            self.tai64n.next(),
            self.reserved,
            now,
        )?;
        self.link.queue_control(message.to_vec());
        self.initiated_at = Some(now);
        let jitter = self.timers.rekey_jitter.mul_f64(rand::random::<f64>());
        Some(HandshakeAttempt {
            pending,
            started,
            next_retry: now + self.timers.rekey_timeout + jitter,
        })
    }

    /// Seals `payload` with the session's current keys and queues it for
    /// the link: an IP packet, or nothing for a keepalive. `false` when it
    /// did not go out.
    fn send(&self, session: &mut Session, payload: &[u8], now: Instant) -> bool {
        let Some(sealed) = session.current.seal(payload, self.mtu, self.reserved) else {
            return false;
        };
        if !self.link.queue_data(sealed) {
            return false;
        }
        session.sent(now);
        if !payload.is_empty() {
            session.unanswered_since.get_or_insert(now);
        }
        true
    }

    async fn run(self, up: Up) {
        let link = self.drive(up).await;
        link.close().await;
    }

    /// Runs the session to its end and returns its link.
    async fn drive(mut self, up: Up) -> Link {
        let mut up = Some(up);
        let mut session: Option<Session> = None;
        let mut handshake: Option<HandshakeAttempt> = None;
        let mut timer = pin!(tokio::time::sleep_until(tokio::time::Instant::now()));
        let mut timer_at: Option<Instant> = None;

        let stop = 'run: loop {
            let now = Instant::now();
            let mut key_wanted = std::mem::take(&mut self.key_wanted);
            let mut deadline: Option<Instant> = None;
            let mut room = self.link.room();

            if let Some(active) = session.as_mut() {
                if active
                    .previous
                    .as_ref()
                    .is_some_and(|keys| !self.in_time(keys, now))
                {
                    active.previous = None;
                }
                while let Ok(connect) = self.connects.try_recv() {
                    active.open(connect, now);
                }

                // What the session has to send goes out while its key may
                // seal it. Past that the stack still runs, so its timers
                // are kept, and is asked for nothing: its segments stay in
                // the engine and the datagrams in their queue until a
                // handshake has answered.
                let keyed = self.in_time(&active.current, now);
                let held = active.held.take_if(|_| keyed);
                let space = if keyed {
                    room.saturating_sub(usize::from(held.is_some()))
                } else {
                    0
                };
                let packets =
                    drain_outbound_packets(&mut self.datagrams, &mut active.stack, now, space);
                let mut sent = false;
                for packet in held.into_iter().chain(packets) {
                    if self.send(active, &packet, now) {
                        room = room.saturating_sub(1);
                        sent = true;
                    }
                }
                key_wanted |= !keyed
                    && (active.held.is_some()
                        || !self.datagrams.is_empty()
                        || active.stack.has_output());

                if let Some(since) = active.unanswered_since {
                    let due = since + self.timers.keepalive_timeout + self.timers.rekey_timeout;
                    if now >= due {
                        key_wanted = true;
                    } else {
                        deadline = earliest(deadline, due);
                    }
                }
                if let Some(due) = active.keepalive_due {
                    if now >= due {
                        active.keepalive_due = None;
                        if keyed && room > 0 && self.send(active, &[], now) {
                            room -= 1;
                            sent = true;
                        }
                    } else {
                        deadline = earliest(deadline, due);
                    }
                }
                if let Some(interval) = self.persistent_keepalive {
                    if now >= active.last_sent + interval {
                        if keyed && room > 0 && self.send(active, &[], now) {
                            room -= 1;
                            sent = true;
                        } else {
                            // Without a key the keepalive is the handshake
                            // it asks for; with a full queue, the packets
                            // that fill it.
                            key_wanted |= !keyed;
                            active.last_sent = now;
                        }
                    }
                    deadline = earliest(deadline, active.last_sent + interval);
                }
                key_wanted |= sent
                    && (active.current.age(now) >= self.timers.rekey_after
                        || active.current.sealed_enough());

                active.ever_used |= self.udp.ever_opened() || !active.stack.is_idle();
                if active.stack.is_idle() {
                    let window = if active.ever_used {
                        self.timers.idle_close
                    } else {
                        self.timers.initial_idle
                    };
                    let idle_at = *active.idle_since.get_or_insert(now) + window;
                    if now >= idle_at {
                        break 'run Stop::Closed;
                    }
                    deadline = earliest(deadline, idle_at);
                } else {
                    active.idle_since = None;
                }
                if let Some(previous) = &active.previous {
                    deadline = earliest(deadline, previous.created_at() + self.timers.reject_after);
                }
                deadline = earliest(deadline, active.stack.next_deadline());
            }

            if key_wanted && handshake.is_none() {
                match self.initiate(session.as_ref(), now, now) {
                    Some(attempt) => handshake = Some(attempt),
                    None => break 'run Stop::Failed(NO_INITIATION.into()),
                }
            }
            if let Some(attempt) = handshake.as_mut() {
                let budget = if session.is_some() {
                    self.timers.rekey_attempt
                } else {
                    self.timers.initial_handshake
                };
                let give_up = attempt.started + budget;
                if now >= give_up {
                    break 'run Stop::Failed("handshake timed out".into());
                }
                if now >= attempt.next_retry {
                    match self.initiate(session.as_ref(), attempt.started, now) {
                        Some(again) => *attempt = again,
                        None => break 'run Stop::Failed(NO_INITIATION.into()),
                    }
                }
                deadline = earliest(deadline, give_up.min(attempt.next_retry));
            }

            if let Some(due) = deadline {
                if timer_at != Some(due) {
                    timer.as_mut().reset(tokio::time::Instant::from_std(due));
                    timer_at = Some(due);
                }
            } else {
                timer_at = None;
            }

            let wake = session.as_ref().map(|active| Arc::clone(&active.wake));
            let woken = async {
                match &wake {
                    Some(wake) => wake.notify.notified().await,
                    None => std::future::pending().await,
                }
            };
            // Before it is up, a session nobody waits for any more ends.
            let abandoned = async {
                match up.as_mut() {
                    Some((up, ..)) => up.closed().await,
                    None => std::future::pending().await,
                }
            };
            let takes_datagram =
                room > 0 && session.as_ref().is_some_and(|active| active.held.is_none());

            tokio::select! {
                biased;
                () = self.closed.cancelled() => break 'run Stop::Closed,
                () = self.retire.cancelled() => break 'run Stop::Closed,
                () = abandoned => break 'run Stop::Closed,
                error = self.link.failed() => {
                    break 'run Stop::Failed(format!("the link failed: {error}"));
                }
                packet = self.packets.recv() => {
                    let Some(packet) = packet else {
                        break 'run Stop::Failed("the link to the server closed".into());
                    };
                    let received = Instant::now();
                    let mut next = Some(packet);
                    let mut taken = 0;
                    while let Some(packet) = next.take() {
                        taken += 1;
                        if taken < LINK_BATCH {
                            next = self.packets.try_recv().ok();
                        }
                        if self.link.accepts_peer(packet.from)
                            && self.receive(
                                packet.bytes,
                                &mut handshake,
                                &mut session,
                                &mut up,
                                received,
                            )
                        {
                            if let Some(from) = packet.from {
                                self.link.lock_peer(from);
                            }
                        }
                    }
                }
                connect = self.connects.recv() => match (connect, session.as_mut()) {
                    (Some(connect), Some(active)) => active.open(connect, Instant::now()),
                    _ => break 'run Stop::Closed,
                },
                // Taken to be sealed at the top of the next turn, or held
                // there for the handshake that turn begins.
                packet = self.datagrams.recv(), if takes_datagram => {
                    match (packet, session.as_mut()) {
                        (Some(packet), Some(active)) => active.held = Some(packet),
                        _ => break 'run Stop::Closed,
                    }
                }
                () = self.link.freed(), if room == 0 => {}
                () = woken => {}
                () = timer.as_mut(), if deadline.is_some() => {
                    timer_at = None;
                }
            }

            if let Some(active) = session.as_mut() {
                let handed = active.wake.handoffs();
                if handed != active.handoffs {
                    active.handoffs = handed;
                    tokio::task::yield_now().await;
                }
            }
        };

        self.closed.cancel();
        self.udp.close();
        if let Some((up, ..)) = up.take() {
            let reason = match stop {
                Stop::Closed => "the session was closed".into(),
                Stop::Failed(reason) => reason,
            };
            let _ = up.send(Err(reason));
        }
        self.link
    }

    /// Takes one packet of the link's. `true` when it authenticated as the
    /// peer's.
    fn receive(
        &mut self,
        packet: Vec<u8>,
        handshake: &mut Option<HandshakeAttempt>,
        session: &mut Option<Session>,
        up: &mut Option<Up>,
        now: Instant,
    ) -> bool {
        match packet.first() {
            Some(&MSG_RESPONSE) => {
                let Some(keys) = handshake
                    .as_ref()
                    .and_then(|attempt| self.peer.consume_response(&attempt.pending, &packet, now))
                else {
                    return false;
                };
                *handshake = None;
                self.keyed(keys, session, up, now);
                true
            }
            Some(&MSG_COOKIE_REPLY) => self.peer.receive_cookie_reply(&packet, now),
            Some(&MSG_INITIATION) => {
                // The peer has a packet for this end and no key for it. Its
                // handshake is not answered: this end begins its own, one
                // for all the initiations that arrive in a `rekey_timeout`,
                // which is how often the peer repeats its own.
                let spaced = self.initiated_at.is_none_or(|at| {
                    now.saturating_duration_since(at) >= self.timers.rekey_timeout
                });
                self.key_wanted |= spaced && self.peer.is_initiation(&packet);
                false
            }
            Some(&MSG_TRANSPORT_DATA) => {
                let Some(active) = session.as_mut() else {
                    return false;
                };
                let keys = if active.current.receives(&packet) {
                    Some(&mut active.current)
                } else {
                    active
                        .previous
                        .as_mut()
                        .filter(|keys| keys.receives(&packet))
                };
                let Some(payload) = keys
                    .filter(|keys| keys.age(now) < self.timers.reject_after)
                    .and_then(|keys| keys.open(packet, Some(&self.addresses)))
                else {
                    return false;
                };
                active.heard(now);
                // The peer still sends, and the current key has less than a
                // handshake's time left: the next one is asked for now, for
                // a tunnel this end only receives through.
                let margin = self.timers.keepalive_timeout + self.timers.rekey_timeout;
                self.key_wanted |=
                    active.current.age(now) >= self.timers.reject_after.saturating_sub(margin);
                if let TransportPayload::Ip(ip) = payload {
                    active
                        .keepalive_due
                        .get_or_insert(now + self.timers.keepalive_timeout);
                    active.stack.input(ip, now);
                }
                true
            }
            _ => false,
        }
    }

    /// A handshake made `keys`: the session's from here on, or the first,
    /// which make it one.
    fn keyed(
        &mut self,
        mut keys: SessionKeys,
        session: &mut Option<Session>,
        up: &mut Option<Up>,
        now: Instant,
    ) {
        // The peer sends nothing with the new keys before a packet sealed
        // with them shows that this end has them. An empty one shows it at
        // once, ahead of what the data queue holds.
        if let Some(confirmation) = keys.seal(&[], self.mtu, self.reserved) {
            self.link.queue_control(confirmation);
        }
        if let Some(active) = session.as_mut() {
            active.previous = Some(std::mem::replace(&mut active.current, keys));
            active.sent(now);
            active.heard(now);
        } else if let Some((up, connects, datagrams)) = up.take() {
            let stack = Stack::new(self.addresses, self.mtu, self.udp.clone());
            let verified_recv_tick = Arc::new(AtomicU64::new(activity_tick(now)));
            let tunnel = IpTunnel::new(
                "WireGuard",
                connects,
                datagrams,
                self.addresses,
                self.mtu,
                self.dns.clone(),
                self.udp.clone(),
                self.binding,
                self.policy_id,
                Arc::clone(&verified_recv_tick),
                self.closed.clone(),
            );
            let wake = stack.wake();
            *session = Some(Session {
                handoffs: wake.handoffs(),
                wake,
                stack,
                current: keys,
                previous: None,
                held: None,
                ever_used: false,
                idle_since: Some(now),
                unanswered_since: None,
                keepalive_due: None,
                last_sent: now,
                verified_recv_tick,
            });
            let _ = up.send(Ok(tunnel));
        }
    }
}

/// The host gave no ephemeral key for a handshake.
const NO_INITIATION: &str = "no handshake initiation could be made";
