//! The outbound layer's object contract.
//!
//! Physical outbounds are protocol connectors behind one trait: the
//! dispatcher only ever asks for "one stream / one datagram transport to
//! this target" and relays whatever comes back. Handshake, crypto, and any
//! connection reuse (mux carriers, connection pools, QUIC streams) are
//! implementation details on the connector side: a connector is shared by
//! every session pinning its snapshot (`&self`, `Send + Sync`), so it can
//! hold pooled state internally, and the IO objects it returns are
//! `'static`, so they can carry shared handles into that state. Adding a
//! protocol therefore touches only the vocabulary match in
//! `RuntimeSnapshot::compile`, with no Dispatcher or Router changes.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::egress::EgressRuntime;
use crate::target::ConnectTarget;

pub(crate) mod carrier;
mod datagram;
#[cfg(feature = "bench-internals")]
pub use datagram::udp_buffer_borrows;
mod direct;
mod error;
mod hop;
mod shared;
mod warm;
pub(crate) use carrier::{
    dial_carrier, dial_carrier_via, dial_lasting_carrier, dial_server, CarrierPolicy, ProxyTls,
    ServerStream, StreamCarrier,
};
#[cfg(test)]
pub(crate) use carrier::{grpc_test, ws_test};
pub(crate) use datagram::{
    after_receive_error, receive_retry_at, recv_datagram, recv_datagram_from, DatagramError,
    DatagramFuture, DatagramOperation, DatagramSendCancellation, UDP_DATAGRAM_BUFFERS,
    UDP_DATAGRAM_CAPACITY,
};
pub use error::OutboundStage;
pub(crate) use error::{OutboundError, OutboundResultExt};
pub(crate) use hop::{
    chain_issue_detail, chained_datagrams, held_until_closed, DatagramCodec, Dialer, Hop, Hops,
};
pub(crate) use shared::{Shared, SharedHandle};
pub(crate) use warm::{CarrierDial, WarmCarriers};
pub(crate) mod probe;

pub(crate) use direct::DirectConnector;

/// Whole outbound transport establishment: DNS, socket connect, carrier
/// admission and protocol authentication share this ceiling for TCP and UDP.
pub(crate) const OUTBOUND_DIAL_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);

/// How many of the flows that share one multiplexed connection -- a
/// Hysteria2 carrier, a gRPC carrier's HTTP/2 connection -- may stop taking
/// what is sent them before the others wait for them: the connection's
/// receive window is this many of a stream's, at either end. QUIC and HTTP/2
/// both give a window back as its data is read, so a flow whose reader has
/// stopped -- a paused download, a player with its buffer full, an upload to
/// a slow target -- keeps its stream's whole window, and what is left of the
/// connection's is all that every other flow has, the answer to a new flow's
/// request included. A reader that is merely slower than the node counts the
/// same, its stream's window standing full, so this has to exceed what one
/// application opens at once: thirty-two is a download in sixteen
/// connections held to a speed limit, with as much again left for the rest.
/// The window reserves nothing: a stopped flow holds what it was sent, and
/// all of them together at most the connection's window.
pub(crate) const STOPPED_FLOWS_PER_CARRIER: u32 = 32;

/// Boxed future all connector methods return: keeps the trait
/// object-safe without an async-trait dependency.
pub(crate) type OutboundFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, OutboundError>> + Send + 'a>>;

/// Any duplex byte stream. This is the whole interface the relay stage
/// needs from an outbound protocol; framed/encrypted protocols present
/// their plaintext side as this.
pub(crate) trait OutboundStream: AsyncRead + AsyncWrite + Send + Unpin {
    /// Underlying bare OS `TcpStream` when this outbound speaks unframed
    /// plaintext over a kernel TCP socket (enabling Linux `splice(2)`).
    #[cfg(target_os = "linux")]
    fn as_raw_tcp(&mut self) -> Option<&mut tokio::net::TcpStream>;
}

impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> OutboundStream for T {
    #[cfg(target_os = "linux")]
    fn as_raw_tcp(&mut self) -> Option<&mut tokio::net::TcpStream> {
        if (self as &dyn std::any::Any).is::<tokio::net::TcpStream>() {
            return (self as &mut dyn std::any::Any).downcast_mut::<tokio::net::TcpStream>();
        }
        if (self as &dyn std::any::Any).is::<ServerStream>() {
            return (self as &mut dyn std::any::Any)
                .downcast_mut::<ServerStream>()?
                .as_raw_tcp();
        }
        None
    }
}

pub(crate) type BoxedOutboundStream = Box<dyn OutboundStream>;

/// The compiled snapshot's table of dialable outbounds by name.
pub(crate) type OutboundTable = HashMap<String, Arc<dyn OutboundConnector>>;

/// One physical outbound protocol.
pub(crate) trait OutboundConnector: Send + Sync + fmt::Debug {
    /// Dials one bidirectional byte stream to `target`.
    ///
    /// On success `early_data` (the client prefix the sniff stage consumed)
    /// has been accepted for in-order delivery ahead of relay bytes: protocols
    /// with an early-data slot fold it into their handshake; everything else
    /// writes it right after the handshake
    /// via [`write_early_data`]. The caller accounts it as upload.
    fn connect_stream<'a>(
        &'a self,
        egress: &'a EgressRuntime,
        target: &'a ConnectTarget,
        early_data: &'a [u8],
    ) -> OutboundFuture<'a, BoxedOutboundStream>;

    /// Dials one datagram transport to `target`. Only called when
    /// [`supports_udp`](Self::supports_udp) returns true.
    fn connect_datagram<'a>(
        &'a self,
        _egress: &'a EgressRuntime,
        _target: &'a ConnectTarget,
    ) -> OutboundFuture<'a, OutboundDatagramTransport> {
        Box::pin(std::future::ready(Err(OutboundError::new(
            OutboundStage::Config,
            "outbound protocol does not relay UDP",
        ))))
    }

    fn supports_tcp(&self) -> bool {
        true
    }

    fn supports_udp(&self) -> bool {
        false
    }

    /// The profile's `udp` switch: whether rule matching may send a UDP flow
    /// here. A UDP flow skips a rule whose outbound has it off and keeps
    /// matching, so a later rule decides instead of the flow being dropped.
    /// Global mode sends UDP to its outbound regardless, so this is a routing
    /// switch, not a capability; that is `supports_udp`.
    fn udp_enabled(&self) -> bool {
        self.supports_udp()
    }

    /// Whether this outbound dials the origin target itself instead of a
    /// proxy hop. Only then does the Core resolve a TCP target name; a proxy
    /// is handed the name. Also used for target-scope policy checks and the
    /// packet pipeline's direct/proxied action counters, not protocol-name
    /// dispatch.
    fn is_direct(&self) -> bool {
        false
    }

    /// The host's network changed. A connector that keeps a carrier for
    /// later dials moves it onto the network that is there now; `egress` is
    /// the policy to bind its new socket with. The Core ends stranded
    /// per-connection sockets itself.
    fn network_changed(
        &self,
        _change: &crate::egress::NetworkChange,
        _egress: &crate::egress::EgressRuntime,
    ) {
    }

    /// The runtime whose tasks drive the connection every stream of this
    /// outbound shares, while one is up (a Hysteria2 carrier). A flow through
    /// it does least work when it runs there too.
    fn carrier_runtime(&self) -> Option<tokio::runtime::Id> {
        None
    }
}

/// Send half of a datagram transport: frames/encrypts one payload toward
/// `target` per call. `&self` so the UDP session actor can send while the
/// receive half is parked in its background reader; implementations lock
/// internally when their wire form needs it.
///
/// `target` rides every send instead of being fixed at connect: one session
/// keyed by the client 2-tuple (capture-redesign R2) is endpoint-independent
/// (RFC 4787 EIM), so a single transport carries datagrams to every remote
/// the client addresses.
pub(crate) trait OutboundDatagramSender: Send + Sync {
    fn send_cancellation(&self) -> DatagramSendCancellation;

    fn send<'a>(&'a self, target: &'a ConnectTarget, payload: &'a [u8]) -> DatagramFuture<'a, ()>;

    /// Sends a batch of datagrams on stream-framed transports that can
    /// coalesce adjacent frames into one carrier write and flush.
    fn send_batch<'a>(
        &'a self,
        datagrams: &'a [(ConnectTarget, Vec<u8>)],
    ) -> DatagramFuture<'a, ()> {
        Box::pin(async move {
            for (target, payload) in datagrams {
                self.send(target, payload).await?;
            }
            Ok(())
        })
    }
}

/// Receive half of a datagram transport: yields decoded response payloads
/// paired with the remote they came from.
///
/// `Ok(Some((remote, payload)))` is one datagram and `Ok(None)` ends the
/// transport. Native socket packet errors preserve its mapping; carrier and
/// protocol failures terminate it. The remote makes filtering endpoint-independent (RFC 4787
/// EIF): a reply from a remote the client never sent to (a hole-punched
/// peer) is still delivered, and the session sources each reply's framing
/// from its real origin. Decode-policy belongs to the implementation:
/// datagram codecs skip a single undecodable packet internally (one corrupt
/// datagram must not tear down the session) while framed stream tunnels end
/// instead — a byte stream cannot resync mid-frame.
pub(crate) trait OutboundDatagramReceiver: Send {
    fn recv(&mut self) -> DatagramFuture<'_, Option<(ConnectTarget, Vec<u8>)>>;

    /// The transport's datagrams as the packet pump can drive them itself for
    /// a captured flow; `None` for a transport that only the actor can drive.
    fn pump_datagrams(&self) -> Option<Arc<dyn PumpDatagrams>> {
        None
    }

    /// While the packet pump drives the datagrams, resolves when the
    /// transport ends anyway: `Ok` when the carrier that holds it closed (a
    /// SOCKS5 association's control connection), an error when the carrier
    /// failed. Never by default: a transport the pump drives fails through
    /// its sends and reads.
    fn ended(&mut self) -> DatagramFuture<'_, ()> {
        Box::pin(std::future::pending())
    }
}

/// A datagram transport the packet pump drives itself for a captured flow:
/// sends that never wait, and replies it reads when their readiness wakes it.
pub(crate) trait PumpDatagrams: Send + Sync {
    /// Sends one datagram to `to` without waiting. `WouldBlock` loses it like
    /// any datagram; `NotConnected` means the transport cannot send there
    /// (yet), and the full send path must.
    fn try_send(&self, to: &PumpTo, payload: &[u8]) -> std::io::Result<()>;

    /// Sends a train of datagrams to `to`: `segment` payload bytes each, the
    /// last one fewer, without waiting. The number sent; an error only when
    /// none was, with [`Self::try_send`]'s meaning.
    fn try_send_train(
        &self,
        to: &PumpTo,
        payload: &[u8],
        segment: usize,
    ) -> std::io::Result<usize> {
        let mut sent = 0;
        for datagram in payload.chunks(segment) {
            match self.try_send(to, datagram) {
                Ok(()) => sent += 1,
                Err(error) if sent == 0 => return Err(error),
                Err(_) => break,
            }
        }
        Ok(sent)
    }

    /// From now on replies wake `waker`; the receive half is no longer polled.
    fn hand_reads_to(&self, waker: std::task::Waker);

    /// One read without waiting: the bytes (several datagrams of one sender
    /// when the platform coalesces them), their sender, and the size of each
    /// datagram but the last. `WouldBlock` once nothing waits, with the
    /// wakeup registered again.
    fn try_recv(&self, buffer: &mut [u8]) -> std::io::Result<(usize, PumpFrom, usize)>;
}

/// Where the packet pump sends a learned flow's datagrams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PumpTo {
    Addr(std::net::SocketAddr),
    /// A host name the proxy resolves (strict global mode), as `host:port`.
    Name(Arc<str>),
}

impl PumpTo {
    /// Appends where to send as a SOCKS address, the encoding of
    /// [`ConnectTarget::socks_address`], an address without going through
    /// text. A scoped IPv6 address is refused: its zone is node-local and
    /// the encoding has no field for it.
    pub(crate) fn push_socks_address(&self, out: &mut Vec<u8>) -> io::Result<()> {
        match self {
            PumpTo::Addr(std::net::SocketAddr::V4(remote)) => {
                out.push(0x01);
                out.extend_from_slice(&remote.ip().octets());
                out.extend_from_slice(&remote.port().to_be_bytes());
            }
            PumpTo::Addr(std::net::SocketAddr::V6(remote)) if remote.scope_id() == 0 => {
                out.push(0x04);
                out.extend_from_slice(&remote.ip().octets());
                out.extend_from_slice(&remote.port().to_be_bytes());
            }
            PumpTo::Addr(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "scoped IPv6 targets cannot be encoded for a remote proxy",
                ))
            }
            PumpTo::Name(authority) => out.extend(
                crate::target::parse_connect_authority(authority)
                    .and_then(|target| target.socks_address())
                    .map_err(io::Error::other)?,
            ),
        }
        Ok(())
    }
}

/// Who sent a datagram the packet pump read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PumpFrom {
    Addr(std::net::SocketAddr),
    /// A host name: a proxy may identify the sender of a reply by the name
    /// to which the request was addressed.
    Name(ConnectTarget),
}

impl PumpFrom {
    /// The sender a reply names: an address, or a name it was sent to.
    pub(crate) fn from_target(target: ConnectTarget) -> Self {
        match target.ip() {
            Some(ip) => PumpFrom::Addr(std::net::SocketAddr::new(ip, target.port)),
            None => PumpFrom::Name(target),
        }
    }

    /// The sender a SOCKS address at the front of `bytes` names, and the
    /// address's length; an address is read without going through text.
    pub(crate) fn from_socks_address(bytes: &[u8]) -> Option<(Self, usize)> {
        let port = |at: usize| u16::from_be_bytes([bytes[at], bytes[at + 1]]);
        match bytes.first() {
            Some(0x01) if bytes.len() >= 7 => {
                let ip: [u8; 4] = bytes[1..5].try_into().ok()?;
                Some((PumpFrom::Addr((ip, port(5)).into()), 7))
            }
            Some(0x04) if bytes.len() >= 19 => {
                let ip: [u8; 16] = bytes[1..17].try_into().ok()?;
                Some((PumpFrom::Addr((ip, port(17)).into()), 19))
            }
            Some(0x03) => crate::target::parse_socks_address(bytes)
                .ok()
                .map(|(target, length)| (PumpFrom::from_target(target), length)),
            _ => None,
        }
    }
}

/// What a connector hands the UDP session actor: the actor owns
/// queueing, response delivery, idle pruning, and teardown around these
/// halves for every protocol uniformly.
pub(crate) struct OutboundDatagramTransport {
    pub(crate) sender: Box<dyn OutboundDatagramSender>,
    pub(crate) receiver: Box<dyn OutboundDatagramReceiver>,
}

#[derive(Debug, Clone)]
pub(crate) struct OutboundAuth {
    pub(crate) username: String,
    pub(crate) password: String,
}

/// Writes sniffed early data during dial, for protocols without a native
/// early-data slot in their handshake. Flushed: the client may send nothing
/// more until this is answered, and the relay only flushes what it copied
/// itself, so data a TLS carrier buffered here would park both sides. The
/// caller classifies a failure: it knows whether the stream ends at the node
/// or at the destination.
pub(crate) async fn write_early_data(
    stream: &mut (impl AsyncWrite + Unpin),
    early_data: &[u8],
) -> io::Result<()> {
    if early_data.is_empty() {
        return Ok(());
    }
    stream.write_all(early_data).await?;
    stream.flush().await
}

pub(crate) fn proxy_auth(username: Option<&str>, password: Option<&str>) -> Option<OutboundAuth> {
    let username = username.filter(|s| !s.is_empty())?;
    let password = password.filter(|s| !s.is_empty())?;

    Some(OutboundAuth {
        username: username.to_owned(),
        password: password.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::*;

    /// The packet pump writes and reads SOCKS addresses without going
    /// through text, with [`ConnectTarget::socks_address`]'s encoding.
    #[test]
    fn pump_addresses_are_socks_addresses() {
        for (to, target) in [
            (
                "192.0.2.9:53",
                ConnectTarget {
                    host: "192.0.2.9".into(),
                    port: 53,
                },
            ),
            (
                "[2001:db8::7]:443",
                ConnectTarget {
                    host: "2001:db8::7".into(),
                    port: 443,
                },
            ),
        ] {
            let remote: SocketAddr = to.parse().unwrap();
            let mut encoded = Vec::new();
            PumpTo::Addr(remote)
                .push_socks_address(&mut encoded)
                .unwrap();
            assert_eq!(encoded, target.socks_address().unwrap());
            encoded.extend_from_slice(b"payload");
            assert_eq!(
                PumpFrom::from_socks_address(&encoded),
                Some((PumpFrom::Addr(remote), encoded.len() - 7))
            );
            assert_eq!(
                PumpFrom::from_socks_address(&encoded[..encoded.len() - 9]),
                None
            );
        }
        let mut named = Vec::new();
        PumpTo::Name("example.com:443".into())
            .push_socks_address(&mut named)
            .unwrap();
        assert_eq!(
            PumpFrom::from_socks_address(&named),
            Some((
                PumpFrom::Name(ConnectTarget {
                    host: "example.com".into(),
                    port: 443
                }),
                named.len()
            ))
        );
        assert_eq!(PumpFrom::from_socks_address(&[0x05, 0, 0]), None);
    }
}
