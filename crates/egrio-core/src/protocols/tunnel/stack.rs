//! What answers at a tunnel's assigned addresses: the Core's TCP engine
//! (`packet::tcp`), opening the connections the Core makes through the node
//! and refusing any the remote peer tries to open, and UDP associations framed
//! here, one local ephemeral port each. The tunnel task owns the engine;
//! associations register their ports in a table they share with it.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use bytes::Bytes;
use tokio::sync::mpsc;

use crate::attribution::ClientOwner;
use crate::packet::tcp::{CapturedTcpStream, EngineWake, TcpEngine};
use crate::packet::{build_udp_packet, udp_endpoints};

/// Minimum IPv4 path MTU floor accepted when constraining a tunnel MTU.
pub(crate) const MIN_TUNNEL_MTU: usize = 576;
/// Minimum IPv6 link MTU required by RFC 8200 section 5.
pub(crate) const MIN_IPV6_TUNNEL_MTU: usize = 1280;
/// Replies queued for one UDP association before newer ones are dropped.
const UDP_QUEUE: usize = 256;
const FIRST_EPHEMERAL: u16 = 49152;
const EPHEMERAL_PORTS: u16 = 16384;

type Replies = mpsc::Sender<(SocketAddr, Bytes)>;

#[derive(Default)]
struct UdpPortsState {
    closed: bool,
    ever_opened: bool,
    ports: HashMap<u16, Replies>,
}

/// The UDP associations' local ports inside an IP tunnel.
#[derive(Clone, Default)]
pub(crate) struct UdpPorts(Arc<Mutex<UdpPortsState>>);

impl UdpPorts {
    fn lock(&self) -> std::sync::MutexGuard<'_, UdpPortsState> {
        self.0.lock().expect("tunnel UDP ports")
    }

    /// Opens an association on a free local port.
    pub(crate) fn open(&self) -> io::Result<UdpPort> {
        let (sender, replies) = mpsc::channel(UDP_QUEUE);
        let mut state = self.lock();
        if state.closed {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "the tunnel closed",
            ));
        }
        let start = rand::random::<u16>() % EPHEMERAL_PORTS;
        let port = (0..EPHEMERAL_PORTS)
            .map(|step| FIRST_EPHEMERAL + (start + step) % EPHEMERAL_PORTS)
            .find(|port| !state.ports.contains_key(port))
            .ok_or(io::ErrorKind::AddrInUse)?;
        state.ever_opened = true;
        state.ports.insert(port, sender);
        Ok(UdpPort {
            ports: self.clone(),
            port,
            replies,
        })
    }

    /// Whether any association port has ever been opened on this session.
    pub(crate) fn ever_opened(&self) -> bool {
        self.lock().ever_opened
    }

    /// Closes every open port so waiting receivers observe tunnel teardown
    /// instead of hanging on the self-referential sender map.
    pub(crate) fn close(&self) {
        let mut state = self.lock();
        state.closed = true;
        state.ports.clear();
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.lock().ports.is_empty()
    }

    /// Hands a datagram slice to its association without copying under lock;
    /// `false` when none has the port.
    fn deliver(&self, from: SocketAddr, port: u16, payload: Bytes) -> bool {
        let sender = self.lock().ports.get(&port).cloned();
        let Some(replies) = sender else {
            return false;
        };
        // A full queue loses the datagram, as a full socket buffer would.
        let _ = replies.try_send((from, payload));
        true
    }
}

/// One UDP association's local port and its replies; closing it frees the
/// port.
pub(crate) struct UdpPort {
    ports: UdpPorts,
    port: u16,
    replies: mpsc::Receiver<(SocketAddr, Bytes)>,
}

impl UdpPort {
    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    pub(crate) async fn recv(&mut self) -> Option<(SocketAddr, Bytes)> {
        self.replies.recv().await
    }
}

impl Drop for UdpPort {
    fn drop(&mut self) {
        self.ports.lock().ports.remove(&self.port);
    }
}

/// The tunnel's assigned client addresses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Addresses {
    pub(crate) ipv4: Option<Ipv4Addr>,
    pub(crate) ipv6: Option<Ipv6Addr>,
}

impl Addresses {
    /// This end's address for a peer at `ip`.
    pub(crate) fn local_for(&self, ip: IpAddr) -> Option<IpAddr> {
        match ip {
            IpAddr::V4(_) => self.ipv4.map(IpAddr::V4),
            IpAddr::V6(_) => self.ipv6.map(IpAddr::V6),
        }
    }

    /// A UDP datagram from `port` to `to`, as an IP packet bounded by `mtu`.
    pub(crate) fn udp_packet(
        &self,
        port: u16,
        to: SocketAddr,
        payload: &[u8],
        mtu: usize,
    ) -> io::Result<Vec<u8>> {
        let local = self.local_for(to.ip()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "the tunnel has no address of the destination's family",
            )
        })?;
        let packet =
            build_udp_packet(local, to.ip(), port, to.port(), payload).map_err(io::Error::other)?;
        if packet.len() > mtu {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the datagram exceeds the tunnel's MTU",
            ));
        }
        Ok(packet)
    }
}

pub(crate) struct Stack {
    engine: TcpEngine,
    addresses: Addresses,
    udp: UdpPorts,
}

impl Stack {
    pub(crate) fn new(addresses: Addresses, mtu: usize, udp: UdpPorts) -> Self {
        Self {
            engine: TcpEngine::opening(mtu as u32),
            addresses,
            udp,
        }
    }

    /// What wakes the tunnel task when a connection's relay needs the engine.
    pub(crate) fn wake(&self) -> Arc<EngineWake> {
        self.engine.wake()
    }

    /// Opens a TCP connection to `peer`; usable once established.
    pub(crate) fn connect(
        &mut self,
        peer: SocketAddr,
        now: Instant,
    ) -> io::Result<CapturedTcpStream> {
        let local = self.addresses.local_for(peer.ip()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "the tunnel has no address of the destination's family",
            )
        })?;
        self.engine.connect(local, peer, now)
    }

    /// Takes one IP packet from the tunnel, if its checksums hold. The data
    /// channel vouches for the packet from the VPN server on; before that it
    /// crossed the internet from its sender, and this end is the host that
    /// has to tell (RFC 1122 section 4.2.2.7): the engine itself does not
    /// ask, its packets elsewhere being captured ones.
    pub(crate) fn input(&mut self, packet: Bytes, now: Instant) {
        let Some(protocol) = crate::packet::packet_protocol(&packet) else {
            return;
        };
        if !crate::packet::checksums_verify(&packet) {
            return;
        }
        match protocol {
            6 => self
                .engine
                .on_packet(packet, ClientOwner::Known(None), None, now),
            17 => {
                if let Some((from, to, payload)) = udp_endpoints(&packet) {
                    if self.addresses.local_for(to.ip()) == Some(to.ip()) {
                        self.udp.deliver(from, to.port(), packet.slice(payload));
                    }
                }
            }
            1 | 58 => {
                if let Some((local, peer)) = unreachable_tcp(&packet) {
                    self.engine.unreachable(local, peer, now);
                }
            }
            _ => {}
        }
    }

    /// Runs the engine and returns the packets it sends, `room` of them at
    /// most: as many as the link's queue has places for. What it has beyond
    /// them stays in its connections' send buffers, which are bounded, for
    /// a later call.
    pub(crate) fn poll(&mut self, now: Instant, room: usize) -> Vec<Vec<u8>> {
        self.engine.attend(now);
        if self.engine.next_deadline().is_some_and(|due| due <= now) {
            self.engine.on_timers(now);
        }
        let mut packets = Vec::new();
        self.engine.emit(now, room, &mut |mut segment| {
            segment.finish_checksum();
            let mut packet = Vec::with_capacity(segment.len());
            for part in segment.parts() {
                packet.extend_from_slice(part);
            }
            packets.push(packet);
        });
        packets
    }

    /// Whether [`Self::poll`] left packets it was given no room for.
    pub(crate) fn has_output(&self) -> bool {
        self.engine.has_output()
    }

    pub(crate) fn next_deadline(&mut self) -> Option<Instant> {
        self.engine.next_deadline()
    }

    /// No connection or association uses the tunnel.
    pub(crate) fn is_idle(&self) -> bool {
        self.engine.flow_count() == 0 && self.udp.is_empty()
    }
}

/// The TCP connection an ICMP or ICMPv6 destination-unreachable names, as
/// this end and the peer: the quoted packet's source and destination.
fn unreachable_tcp(packet: &[u8]) -> Option<(SocketAddr, SocketAddr)> {
    // ICMP type 3 or ICMPv6 type 1, the original packet 8 bytes in.
    let (icmp, unreachable) = match packet[0] >> 4 {
        4 => (packet.get(usize::from(packet[0] & 0x0f) * 4..)?, 3),
        _ => (packet.get(40..)?, 1),
    };
    if *icmp.first()? != unreachable {
        return None;
    }
    let quoted = icmp.get(8..)?;
    let (source, destination, transport) = match quoted.first()? >> 4 {
        4 => {
            let header = usize::from(quoted[0] & 0x0f) * 4;
            (quoted.get(9) == Some(&6)).then_some(())?;
            let source: [u8; 4] = quoted.get(12..16)?.try_into().ok()?;
            let destination: [u8; 4] = quoted.get(16..20)?.try_into().ok()?;
            (
                IpAddr::from(source),
                IpAddr::from(destination),
                quoted.get(header..header + 4)?,
            )
        }
        6 => {
            (quoted.get(6) == Some(&6)).then_some(())?;
            let source: [u8; 16] = quoted.get(8..24)?.try_into().ok()?;
            let destination: [u8; 16] = quoted.get(24..40)?.try_into().ok()?;
            (
                IpAddr::from(source),
                IpAddr::from(destination),
                quoted.get(40..44)?,
            )
        }
        _ => return None,
    };
    let ports = |at: usize| u16::from_be_bytes([transport[at], transport[at + 1]]);
    Some((
        SocketAddr::new(source, ports(0)),
        SocketAddr::new(destination, ports(2)),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addresses() -> Addresses {
        Addresses {
            ipv4: Some(Ipv4Addr::new(10, 8, 0, 2)),
            ipv6: None,
        }
    }

    #[tokio::test]
    async fn udp_associations_take_zero_copy_bytes_slices_and_respect_tunnel_mtu() {
        let ports = UdpPorts::default();
        assert!(!ports.ever_opened());
        let mut stack = Stack::new(addresses(), 1200, ports.clone());
        let mut association = ports.open().unwrap();
        assert!(ports.ever_opened());
        let server: SocketAddr = "10.8.0.1:53".parse().unwrap();
        let query = addresses()
            .udp_packet(association.port(), server, b"query", 1200)
            .unwrap();
        assert_eq!(
            udp_endpoints(&query).map(|(from, to, _)| (from.port(), to)),
            Some((association.port(), server))
        );
        let reply = Bytes::from(
            build_udp_packet(
                server.ip(),
                IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2)),
                53,
                association.port(),
                b"answer",
            )
            .unwrap(),
        );
        let expected_ptr = reply[28..].as_ptr();
        stack.input(reply, Instant::now());
        let (from, delivered) = association.recv().await.expect("delivered datagram");
        assert_eq!((from, &delivered[..]), (server, &b"answer"[..]));
        assert_eq!(
            delivered.as_ptr(),
            expected_ptr,
            "UDP payload slice shares the incoming Bytes backing buffer without copying"
        );
        assert!(!stack.is_idle());
        let port = association.port();
        drop(association);
        assert!(stack.is_idle());
        // Nobody holds the port now: the datagram goes nowhere.
        let stray = build_udp_packet(
            server.ip(),
            IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2)),
            53,
            port,
            b"late",
        )
        .unwrap();
        stack.input(Bytes::from(stray), Instant::now());
        assert!(addresses().udp_packet(1, server, &[0; 1180], 1200).is_err());

        // Constrained Stack MTU bounds TCP advertised MSS (1200 - 40 = 1160).
        let now = Instant::now();
        let _stream = stack.connect("10.8.0.1:80".parse().unwrap(), now).unwrap();
        let emitted = stack.poll(now, 4);
        assert_eq!(emitted.len(), 1);
        // IPv4 (20) + TCP SYN header with MSS option at offset 20 + 20 = 40: [2, 4, hi, lo]
        let syn = &emitted[0];
        let options = &syn[40..];
        let mss = u16::from_be_bytes([options[2], options[3]]);
        assert_eq!(mss, 1160);
    }

    /// A packet is sealed for the tunnel by the VPN server, after it crossed
    /// the internet from its sender: one damaged there arrives authentic and
    /// wrong. The stack takes it no more than a host's TCP would, and the
    /// sender's retransmission stands in for it.
    #[test]
    fn a_packet_damaged_before_the_tunnel_is_not_taken() {
        let now = Instant::now();
        let mut stack = Stack::new(addresses(), 1400, UdpPorts::default());
        let _stream = stack.connect("10.8.0.1:80".parse().unwrap(), now).unwrap();
        let syn = stack.poll(now, 4).pop().expect("the SYN");

        // The peer's SYN|ACK for it, with the checksums a sender computes.
        let (near, far): ([u8; 4], [u8; 4]) = (
            syn[12..16].try_into().unwrap(),
            syn[16..20].try_into().unwrap(),
        );
        let mut answer = vec![0x45, 0, 0, 40, 0, 0, 0x40, 0, 57, 6, 0, 0];
        answer.extend_from_slice(&far);
        answer.extend_from_slice(&near);
        let checksum = crate::packet::ipv4_header_checksum(&answer);
        answer[10..12].copy_from_slice(&checksum.to_be_bytes());
        let mut segment = vec![0_u8; 20];
        segment[0..2].copy_from_slice(&syn[22..24]);
        segment[2..4].copy_from_slice(&syn[20..22]);
        segment[4..8].copy_from_slice(&7000_u32.to_be_bytes());
        let acknowledged = u32::from_be_bytes(syn[24..28].try_into().unwrap()).wrapping_add(1);
        segment[8..12].copy_from_slice(&acknowledged.to_be_bytes());
        segment[12] = 0x50;
        segment[13] = 0x12;
        segment[14..16].copy_from_slice(&u16::MAX.to_be_bytes());
        let checksum = crate::packet::ipv4_tcp_checksum(far.into(), near.into(), &segment);
        segment[16..18].copy_from_slice(&checksum.to_be_bytes());
        answer.extend_from_slice(&segment);

        // One bit of the acknowledgement number flipped on the way.
        let mut damaged = answer.clone();
        damaged[31] ^= 0x04;
        stack.input(Bytes::from(damaged), now);
        assert!(
            stack.poll(now, 4).is_empty(),
            "a damaged SYN|ACK is answered with nothing, neither an ACK nor a reset"
        );

        stack.input(Bytes::from(answer), now);
        let sent = stack.poll(now, 4);
        assert_eq!(sent.len(), 1, "the intact one completes the handshake");
        assert_eq!(sent[0][33] & 0x17, 0x10, "with a plain ACK");
    }

    #[test]
    fn an_icmp_unreachable_names_the_tcp_connection_it_quotes() {
        // ICMP type 3 quoting 10.8.0.2:50000 -> 192.168.1.9:80 (TCP).
        let mut quoted = vec![
            0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0, 10, 8, 0, 2, 192, 168, 1, 9,
        ];
        quoted.extend_from_slice(&[0xc3, 0x50, 0, 80, 0, 0, 0, 0]);
        let mut packet = vec![
            0x45, 0, 0, 0, 0, 0, 0, 0, 64, 1, 0, 0, 10, 8, 0, 1, 10, 8, 0, 2,
        ];
        packet.extend_from_slice(&[3, 1, 0, 0, 0, 0, 0, 0]);
        packet.extend_from_slice(&quoted);
        assert_eq!(
            unreachable_tcp(&packet),
            Some((
                "10.8.0.2:50000".parse().unwrap(),
                "192.168.1.9:80".parse().unwrap()
            ))
        );
        packet[20] = 0;
        assert_eq!(
            unreachable_tcp(&packet),
            None,
            "an echo reply quotes nothing"
        );
    }

    #[tokio::test]
    async fn closing_udp_ports_ends_waiting_receivers_and_refuses_new_ports() {
        let ports = UdpPorts::default();
        let mut port = ports.open().expect("open port");
        ports.close();
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(1), port.recv())
                .await
                .expect("recv ends on close")
                .is_none(),
            "closing UdpPorts drops the self-referential sender so recv yields None"
        );
        assert!(ports.open().is_err(), "closed UdpPorts refuses new opens");
    }
}
