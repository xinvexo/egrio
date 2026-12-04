//! One OpenVPN session: the link to the server, the control channel, the
//! data channel's keys and the stack behind the assigned address, driven by
//! one task. The task keeps the session alive with the pings the server asks
//! for, ends it when the server falls silent past `ping-restart`, when it
//! says so, or after the tunnel has carried nothing for a while; the
//! connector opens another on the next dial.
//!
//! The task never waits for the link. What it sends it queues for the link's
//! writer, no more of it than the writer's queue has places for, so a link
//! that takes nothing holds back the session's output and nothing else of
//! it: the server's packets, the timers and the session's end go on.

use std::net::SocketAddr;
use std::pin::pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use super::config::{ClientConfig, Remote};
use super::control::{Control, Ending, Event};
use super::data::{occ_exit, DataKeys, Payload, PING};
use super::exchange::Credentials;
use super::reliable::{RECEIVE_WINDOW, SEND_WINDOW};
use super::wire::{key_id, opcode, P_DATA_V1, P_DATA_V2};
use crate::egress::EgressRuntime;
use crate::outbound::{Dialer, OutboundError, OutboundStage};
use crate::packet::tcp::EngineWake;
use crate::protocols::tunnel::link::{self, Endpoint, Link, LinkPacket};
use crate::protocols::tunnel::stack::{Addresses, Stack, UdpPorts, MIN_TUNNEL_MTU};
use crate::protocols::tunnel::{
    activity_tick, drain_outbound_packets, earliest, Connect, IpTunnel, DATAGRAM_QUEUE, IDLE_CLOSE,
    INITIAL_IDLE_CLOSE, LINK_BATCH,
};

/// Default OpenVPN tunnel MTU: with OpenVPN's data channel (24 bytes) and UDP
/// over IPv4 (28 bytes) around it, a packet still fits a 1500-byte path.
const TUNNEL_MTU: usize = 1400;
/// Control packets waiting for the writer, which writes them ahead of any
/// data. The reliability layer bounds what the control channel has to send
/// before it needs an acknowledgement that only a written packet brings
/// back: for a key state its send window of messages and an acknowledgement
/// for each message of the peer's, a receive window of them at most; a
/// renegotiation runs a second key state beside the first. Past that the
/// channel only repeats what already waits here, so a packet that finds the
/// queue full is dropped: a lost packet, which the layer sends again as it
/// does over UDP.
const CONTROL_QUEUE: usize = 2 * (SEND_WINDOW + RECEIVE_WINDOW as usize);
/// How long the previous key still opens packets after a renegotiation
/// (`transition-window`).
const TRANSITION_WINDOW: Duration = Duration::from_secs(60);

/// Opens a session to `remote`: returns once the server has authenticated
/// the client, pushed its configuration and keyed the data channel.
/// `egress` carries the caller's binding recorder so `network_changed` sees
/// the live socket binding while the TLS handshake is still in flight.
pub(super) async fn open(
    egress: &EgressRuntime,
    dialer: &Dialer,
    remote: &Remote,
    config: &ClientConfig,
    tls: Arc<rustls::ClientConfig>,
    credentials: Option<Credentials>,
) -> Result<Arc<IpTunnel>, OutboundError> {
    open_with_idle(
        egress,
        dialer,
        remote,
        config,
        tls,
        credentials,
        INITIAL_IDLE_CLOSE,
        IDLE_CLOSE,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn open_with_idle(
    egress: &EgressRuntime,
    dialer: &Dialer,
    remote: &Remote,
    config: &ClientConfig,
    tls: Arc<rustls::ClientConfig>,
    credentials: Option<Credentials>,
    initial_idle: Duration,
    idle_close: Duration,
) -> Result<Arc<IpTunnel>, OutboundError> {
    egress.record_binding(crate::egress::EgressBinding::unbound());
    let (link, packets) = link::connect(
        egress,
        dialer,
        Endpoint {
            host: &remote.host,
            port: remote.port,
            transport: remote.transport,
            stream_label: "OpenVPN server",
            udp_label: "OpenVPN UDP socket",
            control_queue: CONTROL_QUEUE,
        },
    )
    .await?;
    let binding = egress.recorded_binding();
    let now = Instant::now();
    let control = Control::new(config, tls, credentials, link.is_stream(), now);
    let (connects, connect_queue) = mpsc::unbounded_channel();
    let (datagrams, datagram_queue) = mpsc::channel(DATAGRAM_QUEUE);
    let (up, answer) = oneshot::channel();
    let driver = Driver {
        link,
        packets,
        connects: connect_queue,
        datagrams: datagram_queue,
        control,
        closed: CancellationToken::new(),
        retire: egress.policy_cancel(),
        binding,
        policy_id: egress.policy_id(),
        dns: config.dns.clone(),
        tun_mtu: config.tun_mtu,
        ping: config.ping,
        ping_restart: config.ping_restart,
        initial_idle,
        idle_close,
        exit_notify: config.explicit_exit_notify,
        udp: UdpPorts::default(),
    };
    egress
        .spawn_policy_task(driver.run(up, connects, datagrams))
        .map_err(|error| OutboundError::new(OutboundStage::Local, error))?;
    match answer.await {
        Ok(Ok(tunnel)) => Ok(tunnel),
        Ok(Err(ending)) => Err(refused(&ending)),
        Err(_) => Err(OutboundError::new(
            OutboundStage::Local,
            "the OpenVPN session ended before it came up",
        )),
    }
}

/// Whether `AUTH_FAILED`'s payload denotes a transient failure (`AUTH_FAILED,TEMP...`),
/// which should advance to the next `remote` rather than aborting as bad credentials.
pub(super) fn is_temp_auth_failure(reason: &str) -> bool {
    reason.starts_with("TEMP")
}

/// A session that ended before it came up, as a dial failure of the node.
pub(super) fn refused(ending: &Ending) -> OutboundError {
    let stage = match ending {
        Ending::AuthFailed(reason) if is_temp_auth_failure(reason) => OutboundStage::HopConnect,
        Ending::AuthFailed(_) => OutboundStage::HopAuth,
        Ending::Failed(reason) if reason.starts_with("TLS") => OutboundStage::HopProtocol,
        _ => OutboundStage::HopConnect,
    };
    OutboundError::new(stage, format!("OpenVPN: {ending}"))
}

/// The keyed data channel once the session is up.
struct Session {
    stack: Stack,
    wake: Arc<EngineWake>,
    keys: DataKeys,
    retiring: Option<(DataKeys, Instant)>,
    peer_id: Option<u32>,
    ping: Option<Duration>,
    ping_restart: Option<Duration>,
    cc_exit: bool,
    ever_used: bool,
    idle_since: Option<Instant>,
    verified_recv_tick: Arc<AtomicU64>,
}

impl Session {
    /// Answers a dial with the connection the stack opens for it.
    fn open(&mut self, connect: Connect, now: Instant) {
        self.ever_used = true;
        let _ = connect.reply.send(self.stack.connect(connect.peer, now));
    }

    /// An IP packet as the data channel carries it. A key whose packet ids
    /// ran out carries no more, which ends the session.
    fn seal(&mut self, packet: &[u8]) -> Result<Vec<u8>, Stop> {
        self.keys
            .seal(self.peer_id, packet)
            .ok_or_else(|| Stop::Link("the data channel's packet ids ran out".into()))
    }

    fn note_verified_recv(&self, now: Instant) {
        self.verified_recv_tick
            .store(activity_tick(now), Ordering::Relaxed);
    }
}

struct Driver {
    link: Link,
    packets: mpsc::Receiver<LinkPacket>,
    connects: mpsc::UnboundedReceiver<Connect>,
    datagrams: mpsc::Receiver<Vec<u8>>,
    control: Control,
    closed: CancellationToken,
    retire: CancellationToken,
    binding: crate::egress::EgressBinding,
    policy_id: u64,
    dns: Vec<SocketAddr>,
    tun_mtu: Option<u16>,
    ping: Option<Duration>,
    ping_restart: Option<Duration>,
    initial_idle: Duration,
    idle_close: Duration,
    exit_notify: bool,
    udp: UdpPorts,
}

/// Why the task stopped.
enum Stop {
    Ended(Ending),
    /// Closed from this side: dropped, idle, a changed network, retired.
    Closed,
    Link(String),
}

enum Dispatched {
    Ignored,
    Verified,
    Stop(Stop),
}

impl Driver {
    /// Runs the session, then leaves the link the moment it may need for
    /// what the session queued last.
    async fn run(
        self,
        up: oneshot::Sender<Result<Arc<IpTunnel>, Ending>>,
        connects: mpsc::UnboundedSender<Connect>,
        datagrams: mpsc::Sender<Vec<u8>>,
    ) {
        let link = self.drive(up, connects, datagrams).await;
        link.close().await;
    }

    /// Runs the session to its end and returns its link.
    async fn drive(
        mut self,
        up: oneshot::Sender<Result<Arc<IpTunnel>, Ending>>,
        connects: mpsc::UnboundedSender<Connect>,
        datagrams: mpsc::Sender<Vec<u8>>,
    ) -> Link {
        let mut up = Some((up, connects, datagrams));
        let mut session: Option<Session> = None;
        let mut last_sent = Instant::now();
        let mut last_received = last_sent;
        let mut handoffs: u64 = 0;
        let mut timer = pin!(tokio::time::sleep_until(tokio::time::Instant::now()));
        let mut timer_at: Option<Instant> = None;
        let stop = 'run: loop {
            let now = Instant::now();
            if session
                .as_ref()
                .is_some_and(|active| active.keys.needs_rekey())
            {
                self.control.request_renegotiation(now);
            }
            for packet in self.control.transmit(now) {
                self.link.queue_control(packet);
                last_sent = now;
            }
            while let Some(event) = self.control.event() {
                match event {
                    Event::Up(pushed, keys) => {
                        let addresses = Addresses {
                            ipv4: pushed.ipv4,
                            ipv6: pushed.ipv6,
                        };
                        let mtu = pushed.mtu.or(self.tun_mtu).map_or(TUNNEL_MTU, |mtu| {
                            usize::from(mtu).clamp(MIN_TUNNEL_MTU, TUNNEL_MTU)
                        });
                        let dns = if pushed.dns.is_empty() {
                            self.dns.clone()
                        } else {
                            pushed.dns
                        };
                        let stack = Stack::new(addresses, mtu, self.udp.clone());
                        let Some((up, connects, datagrams)) = up.take() else {
                            continue;
                        };
                        let verified_recv_tick = Arc::new(AtomicU64::new(activity_tick(now)));
                        let tunnel = IpTunnel::new(
                            "OpenVPN",
                            connects,
                            datagrams,
                            addresses,
                            mtu,
                            dns,
                            self.udp.clone(),
                            self.binding,
                            self.policy_id,
                            Arc::clone(&verified_recv_tick),
                            self.closed.clone(),
                        );
                        let wake = stack.wake();
                        handoffs = wake.handoffs();
                        session = Some(Session {
                            wake,
                            stack,
                            keys,
                            retiring: None,
                            peer_id: pushed.peer_id,
                            ping: pushed.ping.unwrap_or(self.ping),
                            ping_restart: pushed.ping_restart.unwrap_or(self.ping_restart),
                            cc_exit: pushed.cc_exit,
                            ever_used: false,
                            idle_since: Some(now),
                            verified_recv_tick,
                        });
                        let _ = up.send(Ok(tunnel));
                    }
                    Event::Rekeyed(keys) => {
                        if let Some(session) = session.as_mut() {
                            let old = std::mem::replace(&mut session.keys, keys);
                            session.retiring = Some((old, now + TRANSITION_WINDOW));
                        }
                    }
                    Event::Ended(ending) => break 'run Stop::Ended(ending),
                }
            }
            let mut deadline = self.control.next_deadline();
            let mut room = self.link.room();
            if let Some(session) = session.as_mut() {
                while let Ok(connect) = self.connects.try_recv() {
                    session.open(connect, now);
                }
                let packets =
                    drain_outbound_packets(&mut self.datagrams, &mut session.stack, now, room);
                room -= packets.len();
                for packet in packets {
                    let sealed = match session.seal(&packet) {
                        Ok(sealed) => sealed,
                        Err(stop) => break 'run stop,
                    };
                    self.link.queue_data(sealed);
                    last_sent = now;
                }
                if let Some(ping) = session.ping {
                    if now >= last_sent + ping {
                        if room > 0 {
                            if let Some(sealed) = session.keys.seal(session.peer_id, &PING) {
                                self.link.queue_data(sealed);
                                room -= 1;
                            }
                        }
                        last_sent = now;
                    }
                    deadline = earliest(deadline, last_sent + ping);
                }
                if let Some(restart) = session.ping_restart {
                    let restart_at = last_received + restart;
                    if now >= restart_at {
                        break 'run Stop::Ended(Ending::Failed(
                            "the server stopped answering (ping-restart)".into(),
                        ));
                    }
                    deadline = earliest(deadline, restart_at);
                }
                if session.ever_used || self.udp.ever_opened() || !session.stack.is_idle() {
                    session.ever_used = true;
                }
                if session.stack.is_idle() {
                    let idle_window = if session.ever_used {
                        self.idle_close
                    } else {
                        self.initial_idle
                    };
                    let since = *session.idle_since.get_or_insert(now);
                    let idle_at = since + idle_window;
                    if now >= idle_at {
                        break 'run Stop::Closed;
                    }
                    deadline = earliest(deadline, idle_at);
                } else {
                    session.idle_since = None;
                }
                if session
                    .retiring
                    .as_ref()
                    .is_some_and(|(_, until)| now >= *until)
                {
                    session.retiring = None;
                }
                deadline = earliest(deadline, session.stack.next_deadline());
            }
            if let Some(due) = deadline {
                if timer_at != Some(due) {
                    timer.as_mut().reset(tokio::time::Instant::from_std(due));
                    timer_at = Some(due);
                }
            } else {
                timer_at = None;
            }
            let wake = session.as_ref().map(|session| Arc::clone(&session.wake));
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
            tokio::select! {
                biased;
                () = self.closed.cancelled() => break 'run Stop::Closed,
                () = self.retire.cancelled() => break 'run Stop::Closed,
                () = abandoned => break 'run Stop::Closed,
                error = self.link.failed() => break 'run Stop::Link(error.to_string()),
                packet = self.packets.recv() => {
                    let Some(packet) = packet else {
                        break 'run Stop::Link("the link to the server closed".into());
                    };
                    let packet_now = Instant::now();
                    let mut next = Some(packet);
                    let mut taken = 0;
                    while let Some(packet) = next.take() {
                        taken += 1;
                        if taken < LINK_BATCH {
                            next = self.packets.try_recv().ok();
                        }
                        if !self.link.accepts_peer(packet.from) {
                            continue;
                        }
                        match self.dispatch(packet.bytes, session.as_mut(), packet_now) {
                            Dispatched::Ignored => {}
                            Dispatched::Verified => {
                                last_received = packet_now;
                                if let Some(from) = packet.from {
                                    self.link.lock_peer(from);
                                }
                                if let Some(active) = session.as_ref() {
                                    active.note_verified_recv(packet_now);
                                }
                            }
                            Dispatched::Stop(stop) => break 'run stop,
                        }
                    }
                }
                connect = self.connects.recv() => match (connect, session.as_mut()) {
                    (Some(connect), Some(session)) => session.open(connect, Instant::now()),
                    _ => break 'run Stop::Closed,
                },
                packet = self.datagrams.recv(), if room > 0 => {
                    match (packet, session.as_mut()) {
                        (Some(packet), Some(session)) => match session.seal(&packet) {
                            Ok(sealed) => {
                                self.link.queue_data(sealed);
                                last_sent = Instant::now();
                            }
                            Err(stop) => break 'run stop,
                        },
                        _ => break 'run Stop::Closed,
                    }
                }
                () = self.link.freed(), if room == 0 => {}
                () = woken => {}
                () = timer.as_mut(), if deadline.is_some() => {
                    timer_at = None;
                }
            }
            if let Some(active) = session.as_ref() {
                let handed = active.wake.handoffs();
                if handed != handoffs {
                    handoffs = handed;
                    tokio::task::yield_now().await;
                }
            }
        };
        if matches!(stop, Stop::Closed) {
            if let Some(session) = session.as_mut() {
                if session.cc_exit {
                    self.control.exit();
                    for packet in self.control.transmit(Instant::now()) {
                        self.link.queue_control(packet);
                    }
                } else if self.exit_notify {
                    if let Some(sealed) = session.keys.seal(session.peer_id, &occ_exit()) {
                        self.link.queue_data(sealed);
                    }
                }
            }
        }
        self.closed.cancel();
        self.udp.close();
        if let Some((up, ..)) = up.take() {
            let ending = match stop {
                Stop::Ended(ending) => ending,
                Stop::Closed => Ending::Failed("the session was closed".into()),
                Stop::Link(reason) => Ending::Failed(format!("the link failed: {reason}")),
            };
            let _ = up.send(Err(ending));
        }
        self.link
    }

    /// Takes one packet from the server and reports whether it passed wrapping
    /// or AEAD + replay verification, or whether the session ends.
    fn dispatch(
        &mut self,
        packet: Vec<u8>,
        session: Option<&mut Session>,
        now: Instant,
    ) -> Dispatched {
        let Some(&first) = packet.first() else {
            return Dispatched::Ignored;
        };
        if !matches!(opcode(first), P_DATA_V1 | P_DATA_V2) {
            return if self.control.receive(&packet, now) {
                Dispatched::Verified
            } else {
                Dispatched::Ignored
            };
        }
        let Some(session) = session else {
            return Dispatched::Ignored;
        };
        let key = key_id(first);
        let keys = if session.keys.key_id() == key {
            &mut session.keys
        } else {
            match session.retiring.as_mut() {
                Some((keys, _)) if keys.key_id() == key => keys,
                _ => return Dispatched::Ignored,
            }
        };
        let Some(payload) = keys.open(packet) else {
            return Dispatched::Ignored;
        };
        match payload {
            Payload::Ip(ip) => session.stack.input(ip, now),
            Payload::Exit => return Dispatched::Stop(Stop::Ended(Ending::Exit)),
            Payload::Ping | Payload::Other => {}
        }
        Dispatched::Verified
    }
}

#[cfg(test)]
mod tests {
    use super::super::config;
    use super::super::control::tls_config;
    use super::super::test_server::{self, Behavior, PASSWORD, USERNAME};
    use super::*;
    use crate::egress::NativeCoreEgressConfig;

    #[test]
    fn temp_auth_failure_maps_to_hop_connect_while_permanent_auth_maps_to_hop_auth() {
        let temp = refused(&Ending::AuthFailed("TEMP[advance]:server full".into()));
        assert_eq!(temp.stage, OutboundStage::HopConnect);

        let bare_temp = refused(&Ending::AuthFailed("TEMP".into()));
        assert_eq!(bare_temp.stage, OutboundStage::HopConnect);

        let perm = refused(&Ending::AuthFailed("bad password".into()));
        assert_eq!(perm.stage, OutboundStage::HopAuth);

        let empty_perm = refused(&Ending::AuthFailed(String::new()));
        assert_eq!(empty_perm.stage, OutboundStage::HopAuth);
    }

    #[tokio::test]
    async fn unused_session_reclaims_after_short_initial_idle_until_first_use_switches_to_idle_close(
    ) {
        let server = test_server::start(Behavior {
            ping_restart: Some(0),
            ..Behavior::default()
        })
        .await;
        let text = std::fs::read_to_string(&server.config).unwrap();
        let cfg = config::parse(&text).unwrap();
        let tls = tls_config(&cfg).unwrap();
        let creds = Some(Credentials {
            username: USERNAME.into(),
            password: PASSWORD.into(),
        });
        let egress = EgressRuntime::new(NativeCoreEgressConfig::default()).with_binding_recorder();
        let dialer = Dialer::default();

        // Session 1 never carries any stream or UDP port -> closes after `initial_idle` (80ms).
        let unused = open_with_idle(
            &egress,
            &dialer,
            &cfg.remotes[0],
            &cfg,
            tls.clone(),
            creds.clone(),
            Duration::from_millis(80),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while unused.is_open() {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("unused initial session closes on short initial_idle");

        // Session 2 opens and immediately drops a UDP port (`ever_used = true`),
        // switching its idle window to `idle_close` (5s) instead of 80ms.
        let used = open_with_idle(
            &egress,
            &dialer,
            &cfg.remotes[0],
            &cfg,
            tls,
            creds,
            Duration::from_millis(80),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        drop(used.udp.open().unwrap());
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            used.is_open(),
            "once used, session uses full IDLE_CLOSE rather than initial_idle"
        );
        used.close();
    }
}
