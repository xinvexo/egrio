use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Waker};
use std::time::{Duration, Instant};

use shadowsocks_crypto::v2::udp::UdpCipher;
use tokio::net::UdpSocket;

use super::replay::ReplayWindow;
use super::udp_wire::{decrypt_server_frame, now_unix_secs, seal_client_packet_raw_addr};
use super::Config;
use crate::outbound::{
    recv_datagram, DatagramCodec, DatagramError, DatagramFuture, DatagramSendCancellation,
    OutboundDatagramReceiver, OutboundDatagramSender, OutboundDatagramTransport, PumpDatagrams,
    PumpFrom, PumpTo,
};
use crate::target::{parse_socks_address, ConnectTarget};

// Retain associations for longer than SIP022's 60-second minimum, including
// old server sessions following a restart. Refuse new sessions at the bound;
// never evict a live replay window to accommodate an incoming session ID.
pub(super) const SESSION_TTL: Duration = Duration::from_secs(120);
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);
const MAX_SERVER_SESSIONS: usize = 128;

pub(in crate::protocols::shadowsocks) fn client_transport(
    socket: Arc<UdpSocket>,
    config: Arc<Config>,
) -> OutboundDatagramTransport {
    let io = Arc::new(ClientUdpIo {
        socket,
        codec: ClientCodec::new(config),
        pump: OnceLock::new(),
    });
    OutboundDatagramTransport {
        sender: Box::new(Sender(Arc::clone(&io))),
        receiver: Box::new(Receiver(io)),
    }
}

struct ServerReplay {
    cipher: Arc<UdpCipher>,
    window: ReplayWindow,
    last_seen: Instant,
}

struct ServerSessions {
    entries: HashMap<u64, ServerReplay>,
    last_sweep: Instant,
}

impl ServerSessions {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            last_sweep: Instant::now(),
        }
    }

    fn cipher(&self, server_session_id: u64) -> Option<Arc<UdpCipher>> {
        self.entries
            .get(&server_session_id)
            .map(|entry| Arc::clone(&entry.cipher))
    }

    fn accept(
        &mut self,
        server_session_id: u64,
        packet_id: u64,
        cipher: Arc<UdpCipher>,
        now: Instant,
    ) -> Result<(), String> {
        if let Some(session) = self.entries.get_mut(&server_session_id) {
            if now.saturating_duration_since(session.last_seen) >= SESSION_TTL {
                self.entries.remove(&server_session_id);
            } else {
                if !session.window.accept(packet_id) {
                    return Err("replayed Shadowsocks 2022 UDP response".into());
                }
                session.last_seen = now;
                if now.saturating_duration_since(self.last_sweep) >= SWEEP_INTERVAL {
                    self.sweep_expired(now);
                }
                return Ok(());
            }
        }

        if !self.entries.is_empty()
            && (self.entries.len() >= MAX_SERVER_SESSIONS
                || now.saturating_duration_since(self.last_sweep) >= SWEEP_INTERVAL)
        {
            self.sweep_expired(now);
        }
        if self.entries.len() >= MAX_SERVER_SESSIONS {
            return Err("Shadowsocks 2022 UDP server session limit reached".into());
        }
        let mut window = ReplayWindow::default();
        if !window.accept(packet_id) {
            return Err("replayed Shadowsocks 2022 UDP response".into());
        }
        self.entries.insert(
            server_session_id,
            ServerReplay {
                cipher,
                window,
                last_seen: now,
            },
        );
        Ok(())
    }

    fn sweep_expired(&mut self, now: Instant) {
        self.entries
            .retain(|_, session| now.saturating_duration_since(session.last_seen) < SESSION_TTL);
        self.last_sweep = now;
    }
}

/// The packets of one Shadowsocks 2022 association: the client session
/// every packet carries, its pre-derived uplink cipher, the packet counter,
/// and the replay window + verified cipher of each server session that answered.
pub(in crate::protocols::shadowsocks) struct ClientCodec {
    config: Arc<Config>,
    pub(super) client_id: u64,
    uplink_cipher: Arc<UdpCipher>,
    next_packet: AtomicU64,
    sessions: Mutex<ServerSessions>,
}

/// The proxy socket of one Shadowsocks 2022 association. The session actor
/// sends and reads through it, and once a captured flow's association is
/// learned, the packet pump does so itself.
struct ClientUdpIo {
    socket: Arc<UdpSocket>,
    codec: ClientCodec,
    /// Set once the packet pump reads the socket (see
    /// [`PumpDatagrams::hand_reads_to`]).
    pump: OnceLock<Waker>,
}

impl ClientCodec {
    /// A new association's: a client session of its own.
    pub(in crate::protocols::shadowsocks) fn new(config: Arc<Config>) -> Self {
        let client_id = rand::random();
        let uplink_cipher = config.udp.new_uplink_cipher(client_id);
        Self {
            config,
            client_id,
            uplink_cipher,
            next_packet: AtomicU64::new(0),
            sessions: Mutex::new(ServerSessions::new()),
        }
    }

    fn seal_raw_addr(&self, socks_addr: &[u8], payload: &[u8]) -> Result<Vec<u8>, String> {
        let packet_id = self
            .next_packet
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
                next.checked_add(1)
            })
            .map_err(|_| "Shadowsocks 2022 UDP packet counter exhausted".to_string())?;
        Ok(seal_client_packet_raw_addr(
            &self.config.udp,
            &self.uplink_cipher,
            self.client_id,
            packet_id,
            socks_addr,
            payload,
            now_unix_secs(),
        ))
    }

    fn seal_target(&self, target: &ConnectTarget, payload: &[u8]) -> Result<Vec<u8>, String> {
        let mut socks_addr = Vec::with_capacity(1 + 16 + 2);
        target.push_socks_address(&mut socks_addr)?;
        self.seal_raw_addr(&socks_addr, payload)
    }

    fn lookup_server_cipher(&self, server_session_id: u64) -> Option<Arc<UdpCipher>> {
        self.sessions
            .lock()
            .expect("Shadowsocks 2022 UDP sessions")
            .cipher(server_session_id)
    }

    /// Opens a response in place: the origin target it names and the length of
    /// the payload moved to the start of `datagram`.
    fn open_target_in_place(&self, datagram: &mut [u8]) -> Result<(ConnectTarget, usize), String> {
        let (meta, addr_and_payload, cipher) = decrypt_server_frame(
            &self.config.udp,
            self.client_id,
            now_unix_secs(),
            datagram,
            |server_session_id| self.lookup_server_cipher(server_session_id),
        )?;
        let (origin, addr_len) = parse_socks_address(&datagram[addr_and_payload.clone()])?;
        let now = Instant::now();
        self.sessions
            .lock()
            .expect("Shadowsocks 2022 UDP sessions")
            .accept(meta.server_session_id, meta.packet_id, cipher, now)?;

        let payload_start = addr_and_payload.start + addr_len;
        let payload_len = addr_and_payload.end - payload_start;
        datagram.copy_within(payload_start..addr_and_payload.end, 0);
        Ok((origin, payload_len))
    }

    /// Opens a response in place for the packet pump without formatting numeric
    /// IP addresses through text.
    fn open_pump_in_place(&self, datagram: &mut [u8]) -> Result<(PumpFrom, usize), String> {
        let (meta, addr_and_payload, cipher) = decrypt_server_frame(
            &self.config.udp,
            self.client_id,
            now_unix_secs(),
            datagram,
            |server_session_id| self.lookup_server_cipher(server_session_id),
        )?;
        let (from, addr_len) = PumpFrom::from_socks_address(&datagram[addr_and_payload.clone()])
            .ok_or_else(|| "invalid Shadowsocks 2022 UDP SOCKS address".to_string())?;
        let now = Instant::now();
        self.sessions
            .lock()
            .expect("Shadowsocks 2022 UDP sessions")
            .accept(meta.server_session_id, meta.packet_id, cipher, now)?;

        let payload_start = addr_and_payload.start + addr_len;
        let payload_len = addr_and_payload.end - payload_start;
        datagram.copy_within(payload_start..addr_and_payload.end, 0);
        Ok((from, payload_len))
    }
}

/// A chained node's packets, the same as on a socket of this host.
impl DatagramCodec for ClientCodec {
    fn seal(&self, target: &ConnectTarget, payload: &[u8]) -> Result<Vec<u8>, DatagramError> {
        Ok(self.seal_target(target, payload)?)
    }

    /// A malformed, replayed or cross-session packet is skipped and leaves
    /// the replay windows as they were.
    fn open(&self, packet: &mut [u8]) -> Option<(ConnectTarget, Vec<u8>)> {
        let (from, size) = self.open_target_in_place(packet).ok()?;
        Some((from, packet[..size].to_vec()))
    }
}

impl ClientUdpIo {
    /// Asks for the next packet to wake the pump; whether one is waiting
    /// already, in which case no wakeup is registered.
    fn arm(&self) -> bool {
        self.pump.get().is_some_and(|waker| {
            self.socket
                .poll_recv_ready(&mut Context::from_waker(waker))
                .is_ready()
        })
    }
}

impl PumpDatagrams for ClientUdpIo {
    fn try_send(&self, to: &PumpTo, payload: &[u8]) -> io::Result<()> {
        let mut socks_addr = Vec::with_capacity(1 + 16 + 2);
        to.push_socks_address(&mut socks_addr)?;
        let packet = self
            .codec
            .seal_raw_addr(&socks_addr, payload)
            .map_err(io::Error::other)?;
        // Sent at once: a new socket's readiness starts empty, so a
        // non-blocking send through the reactor would refuse it.
        socket2::SockRef::from(&*self.socket)
            .send(&packet)
            .map(drop)
    }

    fn hand_reads_to(&self, waker: Waker) {
        if self.pump.set(waker.clone()).is_ok() && self.arm() {
            waker.wake();
        }
    }

    fn try_recv(&self, buffer: &mut [u8]) -> io::Result<(usize, PumpFrom, usize)> {
        loop {
            let read = match self.socket.try_recv(buffer) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if self.arm() {
                        continue;
                    }
                    return Err(error);
                }
                read => read?,
            };
            // A malformed, replayed or cross-session datagram is skipped like
            // a lost one, and leaves the replay windows as they were.
            let Ok((from, size)) = self.codec.open_pump_in_place(&mut buffer[..read]) else {
                continue;
            };
            return Ok((size, from, size));
        }
    }
}

struct Sender(Arc<ClientUdpIo>);

impl OutboundDatagramSender for Sender {
    fn send_cancellation(&self) -> DatagramSendCancellation {
        DatagramSendCancellation::AtomicDatagram
    }

    fn send<'a>(&'a self, target: &'a ConnectTarget, payload: &'a [u8]) -> DatagramFuture<'a, ()> {
        Box::pin(async move {
            let packet = self.0.codec.seal_target(target, payload)?;
            self.0
                .socket
                .send(&packet)
                .await
                .map(|_| ())
                .map_err(DatagramError::NativeSocket)
        })
    }
}

struct Receiver(Arc<ClientUdpIo>);

impl OutboundDatagramReceiver for Receiver {
    fn recv(&mut self) -> DatagramFuture<'_, Option<(ConnectTarget, Vec<u8>)>> {
        Box::pin(async move {
            loop {
                let (mut buffer, read) = recv_datagram(&self.0.socket)
                    .await
                    .map_err(DatagramError::NativeSocket)?;
                // A malformed, replayed or cross-session datagram cannot
                // destroy a live UDP flow or mutate its valid replay window.
                if let Ok((from, size)) = self.0.codec.open_target_in_place(&mut buffer[..read]) {
                    return Ok(Some((from, buffer[..size].to_vec())));
                }
            }
        })
    }

    fn pump_datagrams(&self) -> Option<Arc<dyn PumpDatagrams>> {
        Some(Arc::clone(&self.0) as Arc<dyn PumpDatagrams>)
    }
}
