//! The inbound layer's object contract, the dual of the outbound layer's
//! `OutboundConnector`.
//!
//! An acceptor is one wire protocol's server half: on an accepted duplex
//! transport it runs the protocol handshake, authenticates the peer, and
//! deframes what the connection carries, yielding either one proxied byte
//! stream or one authenticated multi-flow datagram face. Everything the
//! acceptor yields feeds the same protocol-blind dispatch pipeline
//! (`inbound/dispatch.rs`) — a deployment's role is decided by which
//! acceptors and connectors its host composes, never by a mode flag.
//!
//! Protocol replies are data, not callbacks: plaintext proxy protocols
//! answer their client between pipeline stages (an HTTP status line, a
//! SOCKS5 reply byte), so an accepted stream carries those byte strings in
//! an [`InboundReplyPlan`] for the dispatcher to write at the fixed reply
//! points. Encrypted protocols leave every field empty — their only
//! "reply" is relayed bytes, and failure is closing the stream.

use std::borrow::Cow;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;

use crate::attribution::ClientOwner;
use crate::packet::tcp::CapturedTcpStream;
use crate::target::ConnectTarget;

/// Boxed future all acceptor methods return: keeps the trait object-safe
/// without an async-trait dependency (same shape as `OutboundFuture`).
pub(crate) type InboundFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, String>> + Send + 'a>>;

/// Any duplex byte stream an acceptor can hand the dispatcher: the
/// plaintext side of whatever wire protocol the acceptor terminates.
pub(crate) trait InboundStream: AsyncRead + AsyncWrite + Send + Unpin {
    /// The captured TCP flow this stream is, if it is one: the relay moves
    /// its bytes without copy buffers.
    fn as_captured_tcp(&mut self) -> Option<&mut CapturedTcpStream>;

    /// Underlying bare OS `TcpStream` when this inbound carries unframed
    /// plaintext directly on a kernel TCP socket (enabling Linux `splice(2)`).
    #[cfg(target_os = "linux")]
    fn as_raw_tcp(&mut self) -> Option<&mut tokio::net::TcpStream>;

    /// Extracts an attached per-credential revocation token and unwraps back to
    /// the inner transport before entering the relay loop.
    fn take_user_scoped(&mut self) -> Option<(BoxedInboundStream, CancellationToken)>;
}

impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> InboundStream for T {
    fn as_captured_tcp(&mut self) -> Option<&mut CapturedTcpStream> {
        (self as &mut dyn std::any::Any).downcast_mut::<CapturedTcpStream>()
    }

    #[cfg(target_os = "linux")]
    fn as_raw_tcp(&mut self) -> Option<&mut tokio::net::TcpStream> {
        if (self as &dyn std::any::Any).is::<tokio::net::TcpStream>() {
            return (self as &mut dyn std::any::Any).downcast_mut::<tokio::net::TcpStream>();
        }
        if (self as &dyn std::any::Any).is::<crate::prefixed::PrefixedStream<BoxedInboundStream>>()
        {
            return (self as &mut dyn std::any::Any)
                .downcast_mut::<crate::prefixed::PrefixedStream<BoxedInboundStream>>()?
                .as_drained_mut()?
                .as_mut()
                .as_raw_tcp();
        }
        if (self as &dyn std::any::Any)
            .is::<crate::prefixed::PrefixedStream<tokio::net::TcpStream>>()
        {
            return (self as &mut dyn std::any::Any)
                .downcast_mut::<crate::prefixed::PrefixedStream<tokio::net::TcpStream>>()?
                .as_drained_mut();
        }
        None
    }

    fn take_user_scoped(&mut self) -> Option<(BoxedInboundStream, CancellationToken)> {
        let scoped = (self as &mut dyn std::any::Any).downcast_mut::<UserScopedStream>()?;
        Some((scoped.inner.take()?, scoped.user_cancel.take()?))
    }
}

pub(crate) type BoxedInboundStream = Box<dyn InboundStream>;

struct UserScopedStream {
    inner: Option<BoxedInboundStream>,
    user_cancel: Option<CancellationToken>,
}

impl AsyncRead for UserScopedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.inner.as_mut() {
            Some(inner) => Pin::new(inner.as_mut()).poll_read(cx, buf),
            None => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncWrite for UserScopedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.inner.as_mut() {
            Some(inner) => Pin::new(inner.as_mut()).poll_write(cx, buf),
            None => Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.inner.as_mut() {
            Some(inner) => Pin::new(inner.as_mut()).poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.inner.as_mut() {
            Some(inner) => Pin::new(inner.as_mut()).poll_shutdown(cx),
            None => Poll::Ready(Ok(())),
        }
    }
}

/// How an inbound whose protocol has no refusal reply refuses a session: a
/// captured TCP flow is reset, as the server it stands in for would refuse
/// the connection. Called before the stream is dropped.
pub(crate) enum StreamReset {
    Captured(crate::packet::tcp::CapturedTcpReset),
    #[cfg(test)]
    Test(Box<dyn FnOnce() + Send>),
}

impl StreamReset {
    pub(crate) fn reset(self) {
        match self {
            Self::Captured(reset) => reset.reset(),
            #[cfg(test)]
            Self::Test(reset) => reset(),
        }
    }
}

/// One inbound wire protocol's server half.
pub(crate) trait InboundAcceptor: Send + Sync + fmt::Debug {
    /// Runs handshake, authentication, and deframing on one accepted
    /// transport. Handshake-phase replies (a SOCKS5 method refusal, an
    /// auth failure) are the acceptor's own business; from the returned
    /// session onward the dispatcher owns the reply points.
    fn accept(&self, io: BoxedInboundStream) -> InboundFuture<'_, InboundSession>;
}

/// What one accepted-and-authenticated connection carries.
pub(crate) enum InboundSession {
    /// One proxied TCP connection.
    Stream(AcceptedStream),
    /// One authenticated or associated connection multiplexing UDP flows
    /// (SOCKS5 `UDP ASSOCIATE`, Trojan `UDP ASSOCIATE`, VLESS `XUDP`, and
    /// Hysteria2 QUIC datagrams).
    Datagrams(AcceptedDatagramFace),
    /// An unauthenticated REALITY probe transparently relayed to the operator's
    /// configured camouflage `dest`.
    #[cfg(feature = "server")]
    Camouflage(crate::tls::reality_server::CamouflageRelay),
}

/// One proxied TCP connection as the acceptor's handshake left it: routing
/// metadata, the duplex IO the relay will drive,
/// and the protocol's reply vocabulary.
pub(crate) struct AcceptedStream {
    /// Ledger label for the session registry (`http-connect`, ...).
    pub(crate) inbound: &'static str,
    /// Authenticated peer identity; `None` on unauthenticated local
    /// capture inbounds. Multi-user credential tables are a `server`
    /// feature concern — the contract only carries what a handshake
    /// already proved.
    pub(crate) user: Option<Arc<str>>,
    /// The local process owning the client socket, from the Core's flow
    /// scanner: a captured flow's SYN, or a loopback listener client looked
    /// up during its handshake; still pending when no rule routes by
    /// process. A client can never assert it; unknown when remote.
    pub(crate) process: ClientOwner,
    pub(crate) target: ConnectTarget,
    pub(crate) io: BoxedInboundStream,
    pub(crate) replies: InboundReplyPlan,
    /// Run instead of a refusal reply when the session is refused (admission,
    /// REJECT, an unavailable outbound); `None` for protocols that answer
    /// with their reply bytes and close.
    pub(crate) reset: Option<StreamReset>,
}

impl AcceptedStream {
    pub(crate) fn with_user_cancel(mut self, user_cancel: CancellationToken) -> Self {
        self.io = Box::new(UserScopedStream {
            inner: Some(self.io),
            user_cancel: Some(user_cancel),
        });
        self
    }

    pub(crate) fn take_user_cancel(&mut self) -> Option<CancellationToken> {
        let (inner, token) = self.io.as_mut().take_user_scoped()?;
        self.io = inner;
        Some(token)
    }
}

/// Protocol reply bytes the dispatcher writes at its fixed pipeline reply
/// points. Empty fields write nothing.
#[derive(Debug, Clone, Default)]
pub(crate) struct InboundReplyPlan {
    /// Tunnel established (written early when a sniff needs the client's
    /// first flight, otherwise after the dial succeeds).
    pub(crate) success: Cow<'static, [u8]>,
    /// Session refused by admission control.
    pub(crate) admission_refused: Cow<'static, [u8]>,
    /// Routing decided REJECT/BLOCK.
    pub(crate) route_rejected: Cow<'static, [u8]>,
    /// The routed outbound does not exist or is not implemented.
    pub(crate) outbound_unavailable: Cow<'static, [u8]>,
    /// The outbound dial failed.
    pub(crate) dial_failed: Cow<'static, [u8]>,
}

/// The datagram face of one connection:
/// deliberately not a mirror of `connect_datagram`, because one connection
/// carries many client flows. The receiver yields deframed datagrams, the
/// responder frames replies back to their flow; the dispatcher pairs the
/// face's `user` with each frame's claimed source, so two users behind
/// identical private addresses stay separate flows in the UDP session
/// table (its key includes the user).
pub(crate) struct AcceptedDatagramFace {
    pub(crate) inbound: &'static str,
    pub(crate) user: Option<Arc<str>>,
    pub(crate) receiver: Box<dyn InboundDatagramReceiver>,
    pub(crate) responder: Box<dyn InboundDatagramResponder>,
    /// How long the face may move nothing before it ends, for a face that
    /// has its carrier to itself (a Trojan associate's stream): ending it
    /// frees the carrier, and the client opens another when it has
    /// datagrams again. `None` for a face that is the datagram plane of a
    /// connection its streams share (Hysteria2's): it ends with the
    /// connection, whose own idle timeout tells when the client is gone,
    /// and nothing else would take the datagrams the client sends after a
    /// quiet hour.
    pub(crate) idle: Option<Duration>,
}

struct UserScopedDatagramReceiver {
    inner: Option<Box<dyn InboundDatagramReceiver>>,
    user_cancel: Option<CancellationToken>,
}

impl InboundDatagramReceiver for UserScopedDatagramReceiver {
    fn next(&mut self) -> InboundFuture<'_, Option<InboundDatagram>> {
        match self.inner.as_mut() {
            Some(inner) => inner.next(),
            None => Box::pin(std::future::ready(Ok(None))),
        }
    }

    fn next_event(&mut self) -> InboundFuture<'_, Option<InboundDatagramEvent>> {
        match self.inner.as_mut() {
            Some(inner) => inner.next_event(),
            None => Box::pin(std::future::ready(Ok(None))),
        }
    }

    fn take_user_scoped(
        &mut self,
    ) -> Option<(Box<dyn InboundDatagramReceiver>, CancellationToken)> {
        Some((self.inner.take()?, self.user_cancel.take()?))
    }
}

impl AcceptedDatagramFace {
    pub(crate) fn with_user_cancel(mut self, user_cancel: CancellationToken) -> Self {
        self.receiver = Box::new(UserScopedDatagramReceiver {
            inner: Some(self.receiver),
            user_cancel: Some(user_cancel),
        });
        self
    }

    pub(crate) fn take_user_cancel(&mut self) -> Option<CancellationToken> {
        let (inner, token) = self.receiver.take_user_scoped()?;
        self.receiver = inner;
        Some(token)
    }
}

#[derive(Debug)]
pub(crate) struct InboundDatagram {
    /// Explicit per-packet client UDP peer address when the protocol carries
    /// one (e.g. SOCKS5 `UDP ASSOCIATE`); `None` when the connection's own
    /// peer address (`client_addr`) identifies the client.
    pub(crate) source: Option<SocketAddr>,
    /// Multiplexed sub-session discriminator (`Some(session_id)` for
    /// Hysteria2 / VLESS XUDP, `Some(0)` for single-flow stream faces like
    /// Trojan UDP / VLESS `CMD_UDP`, `None` for per-peer UDP sockets like
    /// SOCKS5 `UDP ASSOCIATE`).
    pub(crate) sub_session: Option<u32>,
    pub(crate) target: ConnectTarget,
    pub(crate) payload: Vec<u8>,
}

/// Event yielded by an [`InboundDatagramReceiver`]: either a proxied datagram
/// or an explicit sub-session teardown (`VLESS XUDP StatusEnd`).
#[derive(Debug)]
pub(crate) enum InboundDatagramEvent {
    Datagram(InboundDatagram),
    #[cfg(feature = "server")]
    CloseSubSession(u32),
}

/// Receive half of a datagram face: yields deframed datagrams.
/// `Ok(None)` is the connection's clean end. Decode policy mirrors the
/// outbound rule: a framed stream that cannot resync ends instead of
/// skipping.
pub(crate) trait InboundDatagramReceiver: Send {
    fn next(&mut self) -> InboundFuture<'_, Option<InboundDatagram>>;

    fn next_event(&mut self) -> InboundFuture<'_, Option<InboundDatagramEvent>> {
        Box::pin(async move {
            self.next()
                .await
                .map(|opt| opt.map(InboundDatagramEvent::Datagram))
        })
    }

    fn take_user_scoped(
        &mut self,
    ) -> Option<(Box<dyn InboundDatagramReceiver>, CancellationToken)> {
        None
    }
}

/// Send half of a datagram face: frames one response back to the client
/// flow that `(source, sub_session)` names, tagged with the remote it came
/// from. `&self` so late responses can be framed while the receive half is
/// parked in `next` (implementations lock internally when their wire needs it).
pub(crate) trait InboundDatagramResponder: Send + Sync {
    fn respond<'a>(
        &'a self,
        source: SocketAddr,
        sub_session: Option<u32>,
        from: &'a ConnectTarget,
        payload: &'a [u8],
    ) -> InboundFuture<'a, ()>;

    /// Frames and flushes a drained batch of responses together. Stream-backed
    /// protocols (VLESS XUDP/UDP, Trojan UDP) override this to coalesce all
    /// frames into one write and flush instead of issuing one TLS record per
    /// datagram.
    fn respond_batch<'a>(
        &'a self,
        responses: &'a [crate::udp::UdpFaceResponse],
    ) -> InboundFuture<'a, ()> {
        Box::pin(async move {
            for response in responses {
                self.respond(
                    response.source,
                    response.sub_session,
                    &response.source_endpoint,
                    &response.payload,
                )
                .await?;
            }
            Ok(())
        })
    }
}
