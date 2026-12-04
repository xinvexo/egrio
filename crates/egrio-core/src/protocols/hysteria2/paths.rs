//! Which of a few fresh sockets sees the fastest path to a QUIC server, and
//! how fast the path of a carrier's own socket is. A network that spreads
//! flows over paths by their ports gives each socket a path of its own. A
//! packet of a QUIC version no server speaks draws a Version Negotiation
//! packet from the server (RFC 9000 section 6), which times the round trip
//! on that socket's path without a handshake.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use rand::RngExt;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::egress::pending::Pending;

/// The version a probe claims: one of those reserved to exercise version
/// negotiation (RFC 9000 section 15).
const PROBE_VERSION: u32 = 0x1a2a_3a4a;
/// A server answers only datagrams of at least this size (RFC 9000 section
/// 14.1).
const PROBE_SIZE: usize = 1200;

/// A long-header packet of [`PROBE_VERSION`] whose source connection ID is
/// `id`, padded to [`PROBE_SIZE`].
fn probe_packet(id: &[u8; 8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(PROBE_SIZE);
    packet.push(0xc0);
    packet.extend_from_slice(&PROBE_VERSION.to_be_bytes());
    packet.push(8);
    packet.extend_from_slice(&rand::rng().random::<[u8; 8]>());
    packet.push(8);
    packet.extend_from_slice(id);
    packet.resize(PROBE_SIZE, 0);
    packet
}

/// Whether `datagram` is a Version Negotiation packet answering the probe
/// with source connection ID `id`: a long header of version 0 whose
/// destination connection ID is that ID (RFC 9000 section 17.2.1).
fn answers(datagram: &[u8], id: &[u8; 8]) -> bool {
    datagram.len() >= 14
        && datagram[0] & 0x80 != 0
        && datagram[1..5] == [0; 4]
        && datagram[5] == 8
        && datagram[6..14] == id[..]
}

/// Sends a probe to `server` from each socket and returns the index of the
/// first to hear the answer, with its round trip; none within `wait`.
pub(super) async fn fastest(
    sockets: &[&UdpSocket],
    server: SocketAddr,
    wait: Duration,
    obfs: Option<&[u8]>,
) -> Option<(usize, Duration)> {
    let probes = sockets
        .iter()
        .enumerate()
        .map(|(index, socket)| async move {
            let id = rand::rng().random::<[u8; 8]>();
            let raw = probe_packet(&id);
            let wire = match obfs {
                Some(psk) => super::salamander::obfuscate_packet(psk, &raw),
                None => raw,
            };
            let sent = Instant::now();
            socket.send_to(&wire, server).await.ok()?;
            let mut buffer = [0_u8; 1600];
            loop {
                let (length, from) = socket.recv_from(&mut buffer).await.ok()?;
                if from != server {
                    continue;
                }
                let plain_len = match obfs {
                    Some(psk) => {
                        let Some(plain_len) =
                            super::salamander::deobfuscate_in_place(psk, &mut buffer[..length])
                        else {
                            continue;
                        };
                        plain_len
                    }
                    None => length,
                };
                if answers(&buffer[..plain_len], &id) {
                    return Some((index, sent.elapsed()));
                }
            }
        });
    let mut pending = Pending::new();
    for probe in probes {
        pending.push(probe);
    }
    let first = async {
        while let Some(answer) = pending.next().await {
            if answer.is_some() {
                return answer;
            }
        }
        None
    };
    tokio::time::timeout(wait, first).await.ok().flatten()
}

/// A carrier's socket, which also times probes on the carrier's own path. A
/// probe sent from it travels as the connection's datagrams do, so what it
/// takes is what a fresh socket's probe is to be compared with: the
/// connection's round-trip estimate is smoothed over the packets before and
/// includes the time they queued behind each other. The answer arrives among
/// the connection's datagrams, where quinn drops it as a packet of no
/// connection.
pub(super) struct ProbedSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    /// Whether probes await their answer, so that a receive looks for it
    /// only then.
    probing: AtomicBool,
    awaited: Mutex<Option<Awaited>>,
}

/// Probes sent from a carrier's socket that the server has not answered.
struct Awaited {
    server: SocketAddr,
    ids: Vec<[u8; 8]>,
    sent: Instant,
    answered: oneshot::Sender<Duration>,
}

/// Stops a socket's look for answers when the wait for them ends.
struct Awaiting<'a>(&'a ProbedSocket);

impl Drop for Awaiting<'_> {
    fn drop(&mut self) {
        self.0.probing.store(false, Ordering::Release);
        self.0.awaited.lock().expect("Hysteria2 path probes").take();
    }
}

impl ProbedSocket {
    pub(super) fn new(inner: Arc<dyn AsyncUdpSocket>) -> Self {
        Self {
            inner,
            probing: AtomicBool::new(false),
            awaited: Mutex::new(None),
        }
    }

    /// Sends `count` probes to `server` from this socket and returns the
    /// round trip of the first the server answers; none within `wait`.
    pub(super) async fn round_trip(
        &self,
        server: SocketAddr,
        count: usize,
        wait: Duration,
    ) -> Option<Duration> {
        let ids: Vec<[u8; 8]> = (0..count).map(|_| rand::rng().random()).collect();
        let packets: Vec<_> = ids.iter().map(probe_packet).collect();
        let (answered, answer) = oneshot::channel();
        *self.awaited.lock().expect("Hysteria2 path probes") = Some(Awaited {
            server,
            ids,
            sent: Instant::now(),
            answered,
        });
        self.probing.store(true, Ordering::Release);
        let _awaiting = Awaiting(self);
        for packet in &packets {
            self.send(packet, server).await.ok()?;
        }
        tokio::time::timeout(wait, answer).await.ok()?.ok()
    }

    /// Sends `packet` as the connection's datagrams go, once the socket
    /// takes it.
    async fn send(&self, packet: &[u8], server: SocketAddr) -> io::Result<()> {
        let transmit = Transmit {
            destination: server,
            ecn: None,
            contents: packet,
            segment_size: None,
            src_ip: None,
        };
        let mut writable = Arc::clone(&self.inner).create_io_poller();
        loop {
            match self.inner.try_send(&transmit) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    std::future::poll_fn(|cx| writable.as_mut().poll_writable(cx)).await?;
                }
                sent => return sent,
            }
        }
    }

    /// Reports the round trip if `received` holds the answer to a probe.
    fn note_answer(&self, received: &[IoSliceMut<'_>], meta: &[RecvMeta]) {
        let mut awaited = self.awaited.lock().expect("Hysteria2 path probes");
        let answered = awaited.as_ref().is_some_and(|probes| {
            received.iter().zip(meta).any(|(buffer, meta)| {
                meta.addr == probes.server
                    && buffer[..meta.len]
                        .chunks(meta.stride.max(1))
                        .any(|datagram| probes.ids.iter().any(|id| answers(datagram, id)))
            })
        });
        if answered {
            if let Some(probes) = awaited.take() {
                self.probing.store(false, Ordering::Release);
                let _ = probes.answered.send(probes.sent.elapsed());
            }
        }
    }
}

impl fmt::Debug for ProbedSocket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProbedSocket")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for ProbedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let received = self.inner.poll_recv(cx, bufs, meta);
        if let Poll::Ready(Ok(count)) = received {
            if self.probing.load(Ordering::Acquire) {
                self.note_answer(&bufs[..count], &meta[..count]);
            }
        }
        received
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Answers every probe it receives after `delay`, as a server's Version
    /// Negotiation would.
    async fn negotiating_server(delay: Duration) -> SocketAddr {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0_u8; 1500];
            while let Ok((length, from)) = server.recv_from(&mut buffer).await {
                let probe = &buffer[..length];
                if length < PROBE_SIZE || probe[1..5] != PROBE_VERSION.to_be_bytes() {
                    continue;
                }
                // Destination ID = the probe's source ID, source ID = its
                // destination ID, then the versions the server speaks.
                let mut answer = vec![0x80, 0, 0, 0, 0, 8];
                answer.extend_from_slice(&probe[15..23]);
                answer.push(8);
                answer.extend_from_slice(&probe[6..14]);
                answer.extend_from_slice(&1_u32.to_be_bytes());
                tokio::time::sleep(delay).await;
                let _ = server.send_to(&answer, from).await;
            }
        });
        address
    }

    #[test]
    fn a_probe_is_a_padded_long_header_of_a_reserved_version() {
        let packet = probe_packet(&[7; 8]);
        assert_eq!(packet.len(), PROBE_SIZE);
        assert_eq!(packet[0] & 0xc0, 0xc0);
        assert_eq!(packet[1..5], PROBE_VERSION.to_be_bytes());
        assert_eq!(PROBE_VERSION & 0x0f0f_0f0f, 0x0a0a_0a0a);
        assert_eq!((packet[5], packet[14]), (8, 8));
        assert_eq!(packet[15..23], [7; 8]);
    }

    #[test]
    fn only_the_negotiation_for_this_probe_answers_it() {
        let id = [7; 8];
        let mut negotiation = vec![0x80, 0, 0, 0, 0, 8];
        negotiation.extend_from_slice(&id);
        negotiation.extend_from_slice(&[8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 1]);
        assert!(answers(&negotiation, &id));
        assert!(!answers(&negotiation, &[9; 8]), "another probe's answer");
        let mut versioned = negotiation.clone();
        versioned[4] = 1;
        assert!(!answers(&versioned, &id), "not version negotiation");
        assert!(!answers(&negotiation[..10], &id));
    }

    #[tokio::test]
    async fn the_socket_whose_answer_comes_first_wins() {
        let server = negotiating_server(Duration::ZERO).await;
        let sockets = [
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ];
        let (index, rtt) = fastest(
            &sockets.iter().collect::<Vec<_>>(),
            server,
            Duration::from_secs(2),
            None,
        )
        .await
        .expect("an answer");
        assert!(index < 2);
        assert!(rtt < Duration::from_secs(1));

        // A server that answers no probe gives no path.
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();
        assert_eq!(
            fastest(
                &[&sockets[0]],
                silent_addr,
                Duration::from_millis(100),
                None
            )
            .await,
            None
        );
    }

    #[tokio::test]
    async fn a_carriers_socket_times_its_own_path() {
        let delay = Duration::from_millis(40);
        let server = negotiating_server(delay).await;
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let socket = Arc::new(ProbedSocket::new(
            super::super::socket::client_socket(socket, server).unwrap(),
        ));
        // The endpoint over the socket reads what arrives on it.
        let endpoint = tokio::spawn({
            let socket = Arc::clone(&socket);
            async move {
                let mut datagram = vec![0_u8; 65536];
                let mut meta = [RecvMeta::default()];
                loop {
                    let mut buffers = [IoSliceMut::new(&mut datagram)];
                    let received =
                        std::future::poll_fn(|cx| socket.poll_recv(cx, &mut buffers, &mut meta));
                    if received.await.is_err() {
                        return;
                    }
                }
            }
        });

        let round_trip = socket
            .round_trip(server, 3, Duration::from_secs(2))
            .await
            .expect("an answer");
        assert!(
            round_trip >= delay && round_trip < Duration::from_secs(1),
            "the round trip is {round_trip:?}"
        );
        // Nothing is awaited once the answer came.
        assert!(!socket.probing.load(Ordering::Acquire));
        assert!(socket.awaited.lock().unwrap().is_none());
        endpoint.abort();
    }
}
