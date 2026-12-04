use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;

#[cfg(test)]
use super::codec::seal_socks5_udp;
use super::codec::{encode_socks5_udp_header, open_socks5_udp, MAX_SOCKS5_UDP_HEADER};
use crate::attribution::ClientOwner;
use crate::inbound::acceptor::{
    AcceptedDatagramFace, AcceptedStream, BoxedInboundStream, InboundAcceptor, InboundDatagram,
    InboundDatagramReceiver, InboundDatagramResponder, InboundFuture, InboundReplyPlan,
    InboundSession,
};
use crate::outbound::{after_receive_error, recv_datagram_from};
use crate::prefixed::PrefixedStream;
use crate::protocols::auth::ProxyUserTable;
use crate::target::{wire_host, ConnectTarget, TargetHost};

const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
const REJECT_DRAIN_TIMEOUT: Duration = Duration::from_millis(50);
const REJECT_DRAIN_MAX_BYTES: usize = 16 * 1024;

/// SOCKS5 server half (`CONNECT` and optional RFC 1928 §7 `UDP ASSOCIATE`),
/// optionally authenticating RFC 1929 (`0x02`) username/password credentials
/// against a pre-shared [`ProxyUserTable`].
#[derive(Clone, Default)]
pub(crate) struct Socks5Acceptor {
    users: Option<Arc<ArcSwap<ProxyUserTable>>>,
    udp_associate: bool,
}

impl fmt::Debug for Socks5Acceptor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Socks5Acceptor")
            .field("authenticated", &self.users.is_some())
            .field("udp_associate", &self.udp_associate)
            .finish()
    }
}

impl Socks5Acceptor {
    pub(crate) fn new() -> Self {
        Self {
            users: None,
            udp_associate: false,
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn configured(users: Option<Arc<ProxyUserTable>>, udp_associate: bool) -> Self {
        Self {
            users: users.map(|table| Arc::new(ArcSwap::from(table))),
            udp_associate,
        }
    }

    pub(crate) fn configured_reloadable(
        users: Option<Arc<ArcSwap<ProxyUserTable>>>,
        udp_associate: bool,
    ) -> Self {
        Self {
            users,
            udp_associate,
        }
    }

    /// Runs the SOCKS5 handshake with the accepted TCP socket's local and peer
    /// IP addresses so `UDP ASSOCIATE` binds its ephemeral relay socket on the
    /// matching interface and enforces RFC 1928 §7 source-IP admission.
    pub(crate) fn accept_with_endpoints(
        &self,
        io: BoxedInboundStream,
        local_ip: Option<IpAddr>,
        peer_ip: Option<IpAddr>,
    ) -> InboundFuture<'_, InboundSession> {
        self.accept_with_prefix(&[], io, local_ip, peer_ip)
    }

    /// [`Self::accept_with_endpoints`] seeded with `prefix` bytes already read
    /// during mixed-port protocol detection so the greeting parses from memory
    /// without an extra `peek` or `read` syscall.
    pub(crate) fn accept_with_prefix<'a>(
        &'a self,
        prefix: &'a [u8],
        mut io: BoxedInboundStream,
        local_ip: Option<IpAddr>,
        peer_ip: Option<IpAddr>,
    ) -> InboundFuture<'a, InboundSession> {
        let users = self.users.as_ref().map(|slot| slot.load_full());
        let udp_associate = self.udp_associate;
        Box::pin(async move {
            let mut reader = Socks5HandshakeReader::new(&mut io, prefix);
            let auth = negotiate_auth(&mut reader, users.as_deref()).await?;
            let (user, user_cancel) = match auth {
                Some((user, cancel)) => (Some(user), Some(cancel)),
                None => (None, None),
            };
            let (command, target) = read_socks5_request(&mut reader, udp_associate).await?;
            let leftover = reader.take_leftover();
            drop(reader);
            if !leftover.is_empty() {
                io = Box::new(PrefixedStream::new(leftover, io));
            }
            match command {
                CMD_CONNECT => {
                    let mut stream = AcceptedStream {
                        inbound: "socks5-connect",
                        user,
                        process: ClientOwner::Known(None),
                        target,
                        io,
                        replies: SOCKS5_REPLY_PLAN,
                        reset: None,
                    };
                    if let Some(cancel) = user_cancel {
                        stream = stream.with_user_cancel(cancel);
                    }
                    Ok(InboundSession::Stream(stream))
                }
                CMD_UDP_ASSOCIATE => {
                    accept_udp_associate(io, user, user_cancel, target, local_ip, peer_ip).await
                }
                other => unreachable!("validated SOCKS5 command {other}"),
            }
        })
    }
}

impl InboundAcceptor for Socks5Acceptor {
    fn accept(&self, io: BoxedInboundStream) -> InboundFuture<'_, InboundSession> {
        self.accept_with_endpoints(io, None, None)
    }
}

const SOCKS5_REPLY_PLAN: InboundReplyPlan = InboundReplyPlan {
    success: std::borrow::Cow::Borrowed(&SOCKS5_SUCCESS_REPLY),
    admission_refused: std::borrow::Cow::Borrowed(&socks5_reply(0x05)),
    route_rejected: std::borrow::Cow::Borrowed(&socks5_reply(0x02)),
    outbound_unavailable: std::borrow::Cow::Borrowed(&socks5_reply(0x07)),
    dial_failed: std::borrow::Cow::Borrowed(&socks5_reply(0x04)),
};

const SOCKS5_SUCCESS_REPLY: [u8; 10] = [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];

const fn socks5_reply(status: u8) -> [u8; 10] {
    [0x05, status, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
}

#[cfg(test)]
pub(crate) async fn write_socks5_reply<S: AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    status: u8,
) -> Result<(), String> {
    stream
        .write_all(&socks5_reply(status))
        .await
        .map_err(|error| error.to_string())?;
    stream.flush().await.map_err(|error| error.to_string())
}

async fn reject_socks5_client<S>(stream: &mut S, reply: &[u8])
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let _ = stream.write_all(reply).await;
    let _ = stream.flush().await;
    let _ = tokio::time::timeout(REJECT_DRAIN_TIMEOUT, async {
        let mut remaining = REJECT_DRAIN_MAX_BYTES;
        let mut scratch = [0_u8; 2048];
        while remaining > 0 {
            let cap = scratch.len().min(remaining);
            match stream.read(&mut scratch[..cap]).await {
                Ok(0) | Err(_) => break,
                Ok(read) => remaining -= read,
            }
        }
    })
    .await;
    let _ = stream.shutdown().await;
}

fn encode_socks5_bound_reply(bound: SocketAddr) -> ([u8; 22], usize) {
    let mut reply = [0_u8; 22];
    match bound {
        SocketAddr::V4(v4) => {
            reply[..4].copy_from_slice(&[0x05, 0x00, 0x00, 0x01]);
            reply[4..8].copy_from_slice(&v4.ip().octets());
            reply[8..10].copy_from_slice(&v4.port().to_be_bytes());
            (reply, 10)
        }
        SocketAddr::V6(v6) => {
            reply[..4].copy_from_slice(&[0x05, 0x00, 0x00, 0x04]);
            reply[4..20].copy_from_slice(&v6.ip().octets());
            reply[20..22].copy_from_slice(&v6.port().to_be_bytes());
            (reply, 22)
        }
    }
}

/// Stack-buffered reader that coalesces each SOCKS5 handshake flight into one
/// `read` syscall (instead of 5 separate `read_exact` syscalls across `VER`,
/// `METHODS`, `HEAD`, `DST.ADDR`, and `DST.PORT`) while preserving any
/// pipelined application bytes that trailed `CMD_CONNECT`.
struct Socks5HandshakeReader<'a> {
    stream: &'a mut BoxedInboundStream,
    buf: [u8; 516],
    pos: usize,
    cap: usize,
    overflow: Vec<u8>,
    overflow_pos: usize,
}

impl<'a> Socks5HandshakeReader<'a> {
    fn new(stream: &'a mut BoxedInboundStream, prefix: &[u8]) -> Self {
        let mut buf = [0_u8; 516];
        let inline = prefix.len().min(buf.len());
        buf[..inline].copy_from_slice(&prefix[..inline]);
        let overflow = if prefix.len() > inline {
            prefix[inline..].to_vec()
        } else {
            Vec::new()
        };
        Self {
            stream,
            buf,
            pos: 0,
            cap: inline,
            overflow,
            overflow_pos: 0,
        }
    }

    async fn read_exact(&mut self, dst: &mut [u8]) -> Result<(), String> {
        let mut written = 0;
        while written < dst.len() {
            if self.pos < self.cap {
                let take = (dst.len() - written).min(self.cap - self.pos);
                dst[written..written + take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
                self.pos += take;
                written += take;
                continue;
            }
            if self.overflow_pos < self.overflow.len() {
                let take = (dst.len() - written).min(self.overflow.len() - self.overflow_pos);
                dst[written..written + take]
                    .copy_from_slice(&self.overflow[self.overflow_pos..self.overflow_pos + take]);
                self.overflow_pos += take;
                if self.overflow_pos == self.overflow.len() {
                    self.overflow = Vec::new();
                    self.overflow_pos = 0;
                }
                written += take;
                continue;
            }
            self.pos = 0;
            self.cap = 0;
            let n = self
                .stream
                .read(&mut self.buf)
                .await
                .map_err(|error| error.to_string())?;
            if n == 0 {
                return Err("early eof".into());
            }
            self.cap = n;
        }
        Ok(())
    }

    async fn write_reply(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.stream
            .write_all(bytes)
            .await
            .map_err(|error| error.to_string())?;
        self.stream.flush().await.map_err(|error| error.to_string())
    }

    async fn reject(&mut self, reply: &[u8]) {
        reject_socks5_client(self.stream.as_mut(), reply).await;
    }

    fn take_leftover(&mut self) -> Vec<u8> {
        let inline_rem = self.cap.saturating_sub(self.pos);
        let overflow_rem = self.overflow.len().saturating_sub(self.overflow_pos);
        if inline_rem == 0 && overflow_rem == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(inline_rem + overflow_rem);
        if inline_rem > 0 {
            out.extend_from_slice(&self.buf[self.pos..self.cap]);
            self.pos = self.cap;
        }
        if overflow_rem > 0 {
            out.extend_from_slice(&self.overflow[self.overflow_pos..]);
            self.overflow = Vec::new();
            self.overflow_pos = 0;
        }
        out
    }
}

async fn negotiate_auth(
    reader: &mut Socks5HandshakeReader<'_>,
    users: Option<&ProxyUserTable>,
) -> Result<Option<(Arc<str>, tokio_util::sync::CancellationToken)>, String> {
    let mut greeting = [0_u8; 2];
    reader.read_exact(&mut greeting).await?;
    if greeting[0] != 0x05 {
        return Err(format!("invalid SOCKS version {}", greeting[0]));
    }

    let mlen = greeting[1] as usize;
    let mut methods_buf = [0_u8; 255];
    reader.read_exact(&mut methods_buf[..mlen]).await?;
    let methods = &methods_buf[..mlen];

    let Some(users) = users else {
        if !methods.contains(&0x00) {
            reader.reject(&[0x05, 0xff]).await;
            return Err("SOCKS5 client does not offer no-auth method".into());
        }
        reader.write_reply(&[0x05, 0x00]).await?;
        return Ok(None);
    };

    if !methods.contains(&0x02) {
        users.record_failure();
        reader.reject(&[0x05, 0xff]).await;
        return Err("SOCKS5 client does not offer username/password authentication".into());
    }
    reader.write_reply(&[0x05, 0x02]).await?;

    // RFC 1929 §2: [VER=0x01][ULEN][UNAME][PLEN][PASSWD]
    let mut sub_head = [0_u8; 2];
    reader.read_exact(&mut sub_head).await?;
    if sub_head[0] != 0x01 {
        users.record_failure();
        return Err(format!(
            "invalid SOCKS5 username/password auth version {}",
            sub_head[0]
        ));
    }
    let ulen = sub_head[1] as usize;
    let mut username_buf = [0_u8; 255];
    reader.read_exact(&mut username_buf[..ulen]).await?;
    let mut plen = [0_u8; 1];
    reader.read_exact(&mut plen).await?;
    let p_len = plen[0] as usize;
    let mut password_buf = [0_u8; 255];
    reader.read_exact(&mut password_buf[..p_len]).await?;

    let authenticated = match std::str::from_utf8(&username_buf[..ulen]) {
        Ok(uname) => users.authenticate_with_cancel(uname, &password_buf[..p_len]),
        Err(_) => {
            let _ = users.authenticate_with_cancel("", &password_buf[..p_len]);
            None
        }
    };
    match authenticated {
        Some((user, cancel)) => {
            reader.write_reply(&[0x01, 0x00]).await?;
            Ok(Some((user, cancel)))
        }
        None => {
            users.record_failure();
            reader.reject(&[0x01, 0x01]).await;
            Err("SOCKS5 username/password authentication failed".into())
        }
    }
}

async fn read_socks5_request(
    reader: &mut Socks5HandshakeReader<'_>,
    udp_associate: bool,
) -> Result<(u8, ConnectTarget), String> {
    let mut head = [0_u8; 4];
    reader.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Err(format!("invalid SOCKS request version {}", head[0]));
    }
    let command = head[1];
    if command != CMD_CONNECT && !(udp_associate && command == CMD_UDP_ASSOCIATE) {
        reader.reject(&socks5_reply(0x07)).await;
        return Err(format!("unsupported SOCKS command {command}"));
    }
    if head[2] != 0x00 {
        return Err("SOCKS request reserved byte must be zero".into());
    }

    let host = match head[3] {
        0x01 => {
            let mut octets = [0_u8; 4];
            reader.read_exact(&mut octets).await?;
            TargetHost::from_ipv4(Ipv4Addr::from(octets))
        }
        0x03 => {
            let mut length = [0_u8; 1];
            reader.read_exact(&mut length).await?;
            if length[0] == 0 {
                return Err("SOCKS5 domain target has zero length".into());
            }
            let len = length[0] as usize;
            let mut domain = [0_u8; 255];
            reader.read_exact(&mut domain[..len]).await?;
            wire_host(&domain[..len])?
        }
        0x04 => {
            let mut octets = [0_u8; 16];
            reader.read_exact(&mut octets).await?;
            TargetHost::from_ipv6(Ipv6Addr::from(octets))
        }
        unsupported => {
            reader.reject(&socks5_reply(0x08)).await;
            return Err(format!("unsupported SOCKS address type {unsupported}"));
        }
    };

    let mut port = [0_u8; 2];
    reader.read_exact(&mut port).await?;

    Ok((
        command,
        ConnectTarget {
            host,
            port: u16::from_be_bytes(port),
        },
    ))
}

async fn accept_udp_associate(
    mut control: BoxedInboundStream,
    user: Option<Arc<str>>,
    user_cancel: Option<tokio_util::sync::CancellationToken>,
    request_target: ConnectTarget,
    local_ip: Option<IpAddr>,
    peer_ip: Option<IpAddr>,
) -> Result<InboundSession, String> {
    let expected_peer_ip = peer_ip.map(|ip| ip.to_canonical());
    let bind_ip = match (local_ip.map(|ip| ip.to_canonical()), expected_peer_ip) {
        (Some(ip), _) => ip,
        (None, Some(IpAddr::V6(_))) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        (None, _) => IpAddr::V4(Ipv4Addr::LOCALHOST),
    };
    let socket = match UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await {
        Ok(socket) => socket,
        Err(error) => {
            reject_socks5_client(control.as_mut(), &socks5_reply(0x01)).await;
            return Err(format!("failed to bind SOCKS5 UDP relay socket: {error}"));
        }
    };
    let _ = crate::egress::size_association_udp_socket(socket2::SockRef::from(&socket));
    let bound_addr = match socket.local_addr() {
        Ok(addr) => addr,
        Err(error) => {
            reject_socks5_client(control.as_mut(), &socks5_reply(0x01)).await;
            return Err(format!(
                "failed to inspect SOCKS5 UDP relay socket: {error}"
            ));
        }
    };

    // On cloud/NAT interfaces (e.g. GCP VPC private NIC) a non-loopback client
    // cannot reach `local_ip` directly; advertise same-family unspecified
    // `0.0.0.0:<port>` / `[::]:<port>` so RFC 1928 clients dial the proxy's
    // public endpoint, while preserving bound loopback replies for local peers.
    let advertised_addr = match expected_peer_ip {
        Some(peer) if !peer.is_loopback() => {
            let unspec = match bound_addr {
                SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            };
            SocketAddr::new(unspec, bound_addr.port())
        }
        _ => bound_addr,
    };

    let (reply, reply_len) = encode_socks5_bound_reply(advertised_addr);
    control
        .write_all(&reply[..reply_len])
        .await
        .map_err(|error| error.to_string())?;
    control.flush().await.map_err(|error| error.to_string())?;

    let locked_peer = match (
        expected_peer_ip,
        request_target.ip().map(|ip| ip.to_canonical()),
        request_target.port,
    ) {
        (Some(peer), Some(dst_ip), dst_port) if dst_ip == peer && dst_port != 0 => {
            Some(SocketAddr::new(peer, dst_port))
        }
        _ => None,
    };

    let socket = Arc::new(socket);
    let mut face = AcceptedDatagramFace {
        inbound: "socks5-udp",
        user,
        receiver: Box::new(Socks5UdpReceiver {
            control,
            socket: Arc::clone(&socket),
            expected_peer_ip,
            locked_peer,
        }),
        responder: Box::new(Socks5UdpResponder { socket }),
        idle: Some(crate::relay::RELAY_IDLE_TIMEOUT),
    };
    if let Some(cancel) = user_cancel {
        face = face.with_user_cancel(cancel);
    }
    Ok(InboundSession::Datagrams(face))
}

/// Receive half of one SOCKS5 `UDP ASSOCIATE` session (RFC 1928 §7). Holds the
/// TCP/TLS control connection so its EOF terminates the association immediately,
/// verifies `peer_addr.ip()`, and locks onto the client's external `SocketAddr`
/// upon receiving the first valid SOCKS5 UDP packet (or up front when the
/// request explicitly specified `dst_ip == peer_addr.ip() && dst_port != 0`).
struct Socks5UdpReceiver {
    control: BoxedInboundStream,
    socket: Arc<UdpSocket>,
    expected_peer_ip: Option<IpAddr>,
    locked_peer: Option<SocketAddr>,
}

async fn wait_control_closed(control: &mut BoxedInboundStream) {
    let mut probe = [0_u8; 64];
    loop {
        match control.read(&mut probe).await {
            Ok(0) | Err(_) => return,
            Ok(_) => continue,
        }
    }
}

impl InboundDatagramReceiver for Socks5UdpReceiver {
    fn next(&mut self) -> InboundFuture<'_, Option<InboundDatagram>> {
        Box::pin(async move {
            let Self {
                control,
                socket,
                expected_peer_ip,
                locked_peer,
            } = self;
            let closed = wait_control_closed(control);
            tokio::pin!(closed);
            loop {
                tokio::select! {
                    biased;
                    () = &mut closed => return Ok(None),
                    received = recv_datagram_from(socket) => match received {
                        Ok((buffer, read, peer)) => {
                            let peer_ip = peer.ip().to_canonical();
                            if let Some(locked) = *locked_peer {
                                if peer_ip != locked.ip().to_canonical() || peer.port() != locked.port() {
                                    continue;
                                }
                            } else if let Some(expected_ip) = *expected_peer_ip {
                                if peer_ip != expected_ip {
                                    continue;
                                }
                            }
                            let Some((target, payload)) = open_socks5_udp(&buffer[..read]) else {
                                continue;
                            };
                            if locked_peer.is_none() {
                                *locked_peer = Some(peer);
                            }
                            return Ok(Some(InboundDatagram {
                                source: Some(peer),
                                sub_session: None,
                                target,
                                payload,
                            }));
                        }
                        Err(error) => {
                            after_receive_error(&error).await;
                        }
                    },
                }
            }
        })
    }
}

struct Socks5UdpResponder {
    socket: Arc<UdpSocket>,
}

impl InboundDatagramResponder for Socks5UdpResponder {
    fn respond<'a>(
        &'a self,
        source: SocketAddr,
        _sub_session: Option<u32>,
        from: &'a ConnectTarget,
        payload: &'a [u8],
    ) -> InboundFuture<'a, ()> {
        Box::pin(async move {
            let mut header = [0_u8; MAX_SOCKS5_UDP_HEADER];
            let Ok(hdr_len) = encode_socks5_udp_header(&mut header, from) else {
                // Unencodable origin (e.g. scoped IPv6 zone) drops this single
                // reply packet without tearing down the association.
                return Ok(());
            };
            let dest = socket2::SockAddr::from(source);
            let _ = self
                .socket
                .async_io(tokio::io::Interest::WRITABLE, || {
                    socket2::SockRef::from(&*self.socket).send_to_vectored(
                        &[
                            io::IoSlice::new(&header[..hdr_len]),
                            io::IoSlice::new(payload),
                        ],
                        &dest,
                    )
                })
                .await;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    //! Handshake-parser and UDP-associate tests: untrusted client bytes must
    //! error cleanly (never panic or park), RFC 1929 username/password auth
    //! must verify credentials and count failures, and RFC 1928 §7 UDP
    //! ASSOCIATE must relay datagrams from the client's IP, ignore spoofed IPs
    //! or fragmented packets, and end as soon as the control stream closes.

    use tokio::io::{duplex, DuplexStream};
    use tokio::time::{timeout, Duration};

    use super::*;

    const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

    async fn accept_scripted(script: &[u8]) -> (Result<InboundSession, String>, DuplexStream) {
        accept_scripted_with(Socks5Acceptor::new(), script).await
    }

    async fn accept_scripted_with(
        acceptor: Socks5Acceptor,
        script: &[u8],
    ) -> (Result<InboundSession, String>, DuplexStream) {
        let (mut client, server) = duplex(4096);
        client
            .write_all(script)
            .await
            .expect("script fits the duplex buffer");
        let outcome = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(Box::new(server)))
            .await
            .expect("SOCKS5 handshake must not hang");
        (outcome, client)
    }

    fn accepted_stream(outcome: Result<InboundSession, String>) -> AcceptedStream {
        match outcome.expect("handshake accepted") {
            InboundSession::Stream(stream) => stream,
            _ => panic!("SOCKS5 CONNECT yields a stream session"),
        }
    }

    fn rejected(outcome: Result<InboundSession, String>, why: &str) -> String {
        match outcome {
            Err(error) => error,
            Ok(_) => panic!("{why}: the handshake was accepted"),
        }
    }

    async fn written_to_client(mut client: DuplexStream) -> Vec<u8> {
        let mut written = Vec::new();
        timeout(HANDSHAKE_TIMEOUT, client.read_to_end(&mut written))
            .await
            .expect("client drain must not hang")
            .expect("client drain");
        written
    }

    fn connect_script(address: &[u8], port: u16) -> Vec<u8> {
        let mut script = vec![0x05, 0x01, 0x00];
        script.extend_from_slice(&[0x05, 0x01, 0x00]);
        script.extend_from_slice(address);
        script.extend_from_slice(&port.to_be_bytes());
        script
    }

    #[tokio::test]
    async fn accepts_a_connect_request_to_an_ipv4_target() {
        let (outcome, client) = accept_scripted(&connect_script(&[0x01, 192, 0, 2, 7], 443)).await;

        let stream = accepted_stream(outcome);
        assert_eq!(stream.inbound, "socks5-connect");
        assert_eq!(stream.user, None);
        assert_eq!(
            stream.target,
            ConnectTarget {
                host: "192.0.2.7".into(),
                port: 443,
            }
        );
        assert_eq!(&*stream.replies.success, &SOCKS5_SUCCESS_REPLY);

        drop(stream);
        assert_eq!(written_to_client(client).await, [0x05, 0x00]);
    }

    #[tokio::test]
    async fn accepts_a_connect_request_to_a_domain_target() {
        let mut address = vec![0x03, "example.com".len() as u8];
        address.extend_from_slice(b"example.com");
        let (outcome, _client) = accept_scripted(&connect_script(&address, 8080)).await;

        let stream = accepted_stream(outcome);
        assert_eq!(
            stream.target,
            ConnectTarget {
                host: "example.com".into(),
                port: 8080,
            }
        );
    }

    #[tokio::test]
    async fn accepts_a_connect_request_to_an_ipv6_target() {
        let ip: Ipv6Addr = "2001:db8::1".parse().expect("ipv6 literal");
        let mut address = vec![0x04];
        address.extend_from_slice(&ip.octets());
        let (outcome, _client) = accept_scripted(&connect_script(&address, 53)).await;

        let stream = accepted_stream(outcome);
        assert_eq!(
            stream.target,
            ConnectTarget {
                host: "2001:db8::1".into(),
                port: 53,
            }
        );
    }

    #[tokio::test]
    async fn rejects_a_greeting_with_the_wrong_socks_version() {
        let (outcome, _client) = accept_scripted(&[0x04, 0x01, 0x00]).await;
        let error = rejected(outcome, "SOCKS4 greeting");
        assert!(error.contains("invalid SOCKS version 4"), "{error}");
    }

    #[tokio::test]
    async fn refuses_a_client_that_offers_no_no_auth_method() {
        let (outcome, client) = accept_scripted(&[0x05, 0x01, 0x02]).await;
        let error = rejected(outcome, "auth-only client");
        assert!(error.contains("no-auth"), "{error}");
        assert_eq!(written_to_client(client).await, [0x05, 0xff]);
    }

    #[tokio::test]
    async fn rejects_a_udp_associate_command_with_the_unsupported_command_reply() {
        let (outcome, client) = accept_scripted(&[0x05, 0x01, 0x00, 0x05, 0x03, 0x00, 0x01]).await;
        let error = rejected(outcome, "UDP associate");
        assert!(error.contains("unsupported SOCKS command 3"), "{error}");

        let written = written_to_client(client).await;
        assert_eq!(written[..2], [0x05, 0x00], "method selection first");
        assert_eq!(
            &written[2..],
            socks5_reply(0x07).as_slice(),
            "then the command-not-supported reply"
        );
    }

    #[tokio::test]
    async fn rejects_an_unknown_address_type_with_the_address_type_reply() {
        let (outcome, client) = accept_scripted(&[0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x7f]).await;
        let error = rejected(outcome, "unknown address type");
        assert!(
            error.contains("unsupported SOCKS address type 127"),
            "{error}"
        );

        let written = written_to_client(client).await;
        assert_eq!(&written[2..], socks5_reply(0x08).as_slice());
    }

    #[tokio::test]
    async fn rejects_a_request_whose_reserved_byte_is_not_zero() {
        let (outcome, _client) = accept_scripted(&[0x05, 0x01, 0x00, 0x05, 0x01, 0x01, 0x01]).await;
        let error = rejected(outcome, "nonzero reserved byte");
        assert!(error.contains("reserved byte"), "{error}");
    }

    #[tokio::test]
    async fn rejects_a_request_with_the_wrong_version_byte() {
        let (outcome, _client) = accept_scripted(&[0x05, 0x01, 0x00, 0x04, 0x01, 0x00, 0x01]).await;
        let error = rejected(outcome, "wrong request version");
        assert!(error.contains("invalid SOCKS request version 4"), "{error}");
    }

    #[tokio::test]
    async fn rejects_a_domain_target_that_is_not_utf8() {
        let script = [
            0x05, 0x01, 0x00, // greeting
            0x05, 0x01, 0x00, // request head
            0x03, 0x02, 0xff, 0xfe, // domain of two non-UTF-8 bytes
            0x01, 0xbb, // port 443
        ];
        let (outcome, _client) = accept_scripted(&script).await;
        let error = rejected(outcome, "non-UTF-8 domain");
        assert!(error.contains("utf-8"), "{error}");
    }

    #[tokio::test]
    async fn rejects_a_domain_target_with_a_line_break() {
        let host = b"a.test\r\nProxy-Authorization: x";
        let mut address = vec![0x03, host.len() as u8];
        address.extend_from_slice(host);
        let (outcome, _client) = accept_scripted(&connect_script(&address, 443)).await;
        let error = rejected(outcome, "a domain with a line break");
        assert!(error.contains("control or whitespace"), "{error}");
    }

    #[tokio::test]
    async fn rejects_a_domain_target_of_zero_length() {
        let (outcome, _client) = accept_scripted(&connect_script(&[0x03, 0x00], 443)).await;
        let error = rejected(outcome, "zero-length domain");
        assert!(error.contains("zero length"), "{error}");
    }

    #[tokio::test]
    async fn errors_instead_of_hanging_when_the_client_truncates_the_handshake() {
        let (mut client, server) = duplex(4096);
        client
            .write_all(&[0x05, 0x02, 0x00])
            .await
            .expect("partial greeting");
        drop(client);

        let outcome = timeout(
            HANDSHAKE_TIMEOUT,
            Socks5Acceptor::new().accept(Box::new(server)),
        )
        .await
        .expect("truncated handshake must not hang");
        assert!(outcome.is_err(), "EOF mid-handshake is an error");
    }

    #[tokio::test]
    async fn rfc1929_username_password_authenticates_and_counts_failures() {
        let users = Arc::new(
            ProxyUserTable::from_users(&[("alice".into(), "s3cr3t".into())]).expect("user table"),
        );
        let acceptor = Socks5Acceptor::configured(Some(Arc::clone(&users)), false);

        // Client offering no-auth only is refused with 0xff and counted.
        let (outcome, client) = accept_scripted_with(acceptor.clone(), &[0x05, 0x01, 0x00]).await;
        let error = rejected(outcome, "no-auth client against authenticated SOCKS5");
        assert!(error.contains("username/password"), "{error}");
        assert_eq!(written_to_client(client).await, [0x05, 0xff]);
        assert_eq!(users.auth_failures(), 1);

        // Wrong password gets [0x05, 0x02] then [0x01, 0x01] and increments failures.
        let mut wrong_script = vec![0x05, 0x02, 0x00, 0x02, 0x01, 5];
        wrong_script.extend_from_slice(b"alice");
        wrong_script.push(5);
        wrong_script.extend_from_slice(b"wrong");
        let (outcome, client) = accept_scripted_with(acceptor.clone(), &wrong_script).await;
        let error = rejected(outcome, "wrong SOCKS5 password");
        assert!(error.contains("authentication failed"), "{error}");
        assert_eq!(written_to_client(client).await, [0x05, 0x02, 0x01, 0x01]);
        assert_eq!(users.auth_failures(), 2);

        // Correct password gets [0x05, 0x02] then [0x01, 0x00] and yields user "alice".
        let mut ok_script = vec![0x05, 0x02, 0x00, 0x02, 0x01, 5];
        ok_script.extend_from_slice(b"alice");
        ok_script.push(6);
        ok_script.extend_from_slice(b"s3cr3t");
        ok_script.extend_from_slice(&[0x05, 0x01, 0x00, 0x01, 192, 0, 2, 7, 0x01, 0xbb]);
        let (outcome, client) = accept_scripted_with(acceptor, &ok_script).await;
        let stream = accepted_stream(outcome);
        assert_eq!(stream.user.as_deref(), Some("alice"));
        assert_eq!(users.auth_failures(), 2);
        drop(stream);
        assert_eq!(written_to_client(client).await, [0x05, 0x02, 0x01, 0x00]);
    }

    #[tokio::test]
    async fn udp_associate_frames_datagrams_drops_wrong_ip_or_fragments_and_ends_on_control_eof() {
        let users = Arc::new(
            ProxyUserTable::from_users(&[("bob".into(), "pass".into())]).expect("user table"),
        );
        let acceptor = Socks5Acceptor::configured(Some(users), true);
        let (mut client_ctrl, server_ctrl) = duplex(4096);

        let client_task = tokio::spawn(async move {
            let mut handshake = vec![0x05, 0x01, 0x02, 0x01, 3];
            handshake.extend_from_slice(b"bob");
            handshake.push(4);
            handshake.extend_from_slice(b"pass");
            // UDP ASSOCIATE with 0.0.0.0:0
            handshake.extend_from_slice(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
            client_ctrl.write_all(&handshake).await.unwrap();

            let mut reply = [0_u8; 14];
            client_ctrl.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply[..4], &[0x05, 0x02, 0x01, 0x00]);
            assert_eq!(&reply[4..8], &[0x05, 0x00, 0x00, 0x01]);
            let relay_ip = Ipv4Addr::new(reply[8], reply[9], reply[10], reply[11]);
            let relay_port = u16::from_be_bytes([reply[12], reply[13]]);
            (
                client_ctrl,
                SocketAddr::new(IpAddr::V4(relay_ip), relay_port),
            )
        });

        let session = timeout(
            HANDSHAKE_TIMEOUT,
            acceptor.accept_with_endpoints(
                Box::new(server_ctrl),
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ),
        )
        .await
        .expect("accept timeout")
        .expect("UDP ASSOCIATE accepted");
        let InboundSession::Datagrams(mut face) = session else {
            panic!("expected datagram face");
        };
        assert_eq!(face.user.as_deref(), Some("bob"));

        let (client_ctrl, relay_addr) = client_task.await.expect("client handshake");
        let client_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let client_udp_addr = client_udp.local_addr().unwrap();

        // A fragmented datagram (FRAG=1) is ignored; the unfragmented one behind it arrives.
        let target = ConnectTarget {
            host: "198.51.100.9".into(),
            port: 5353,
        };
        let mut fragmented = seal_socks5_udp(&target, b"ignored-fragment").unwrap();
        fragmented[2] = 1;
        client_udp.send_to(&fragmented, relay_addr).await.unwrap();

        let valid = seal_socks5_udp(&target, b"hello-udp").unwrap();
        client_udp.send_to(&valid, relay_addr).await.unwrap();

        let datagram = timeout(HANDSHAKE_TIMEOUT, face.receiver.next())
            .await
            .expect("recv timeout")
            .expect("recv ok")
            .expect("one datagram");
        assert_eq!(datagram.source, Some(client_udp_addr));
        assert_eq!(datagram.sub_session, None);
        assert_eq!(datagram.target, target);
        assert_eq!(datagram.payload, b"hello-udp");

        // Responder frames the reply back to the client's UDP socket.
        face.responder
            .respond(datagram.source.unwrap(), None, &target, b"reply-udp")
            .await
            .expect("respond ok");
        let mut buf = [0_u8; 256];
        let (read, _) = timeout(HANDSHAKE_TIMEOUT, client_udp.recv_from(&mut buf))
            .await
            .expect("client udp recv timeout")
            .expect("client udp recv");
        let (origin, payload) = open_socks5_udp(&buf[..read]).expect("valid SOCKS5 UDP reply");
        assert_eq!(origin, target);
        assert_eq!(payload, b"reply-udp");

        // Dropping the control stream immediately terminates the association.
        drop(client_ctrl);
        let ended = timeout(HANDSHAKE_TIMEOUT, face.receiver.next())
            .await
            .expect("control close timeout")
            .expect("clean end");
        assert!(ended.is_none());
    }

    #[tokio::test]
    async fn udp_associate_advertises_unspecified_for_remote_peers_and_locks_client_socket_addr() {
        let acceptor = Socks5Acceptor::configured(None, true);

        // 1. Non-loopback IPv4 peer receives 0.0.0.0:<port> instead of internal interface IP.
        let (mut client_ctrl, server_ctrl) = duplex(4096);
        client_ctrl
            .write_all(&[0x05, 0x01, 0x00, 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let _remote_session = timeout(
            HANDSHAKE_TIMEOUT,
            acceptor.accept_with_endpoints(
                Box::new(server_ctrl),
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        let mut reply = [0_u8; 12];
        client_ctrl.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..2], &[0x05, 0x00]);
        assert_eq!(&reply[2..6], &[0x05, 0x00, 0x00, 0x01]);
        assert_eq!(&reply[6..10], &[0, 0, 0, 0]);
        assert_ne!(u16::from_be_bytes([reply[10], reply[11]]), 0);

        // 2. First valid SOCKS5 UDP packet locks the client's SocketAddr; malformed packets do not
        // poison the lock, and packets from another port on the same IP are ignored once locked.
        let (mut ctrl_a, srv_a) = duplex(4096);
        ctrl_a
            .write_all(&[0x05, 0x01, 0x00, 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let InboundSession::Datagrams(mut face) = acceptor
            .accept_with_endpoints(
                Box::new(srv_a),
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            )
            .await
            .unwrap()
        else {
            panic!("expected datagram face");
        };
        let mut local_reply = [0_u8; 12];
        ctrl_a.read_exact(&mut local_reply).await.unwrap();
        let relay_addr = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(
                local_reply[6],
                local_reply[7],
                local_reply[8],
                local_reply[9],
            )),
            u16::from_be_bytes([local_reply[10], local_reply[11]]),
        );
        assert_eq!(relay_addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));

        let spoof_port_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let legit_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let legit_addr = legit_udp.local_addr().unwrap();
        let target = ConnectTarget {
            host: "198.51.100.7".into(),
            port: 53,
        };

        // Junk from spoof_port_udp before lock must not claim the association.
        spoof_port_udp.send_to(b"junk", relay_addr).await.unwrap();
        legit_udp
            .send_to(&seal_socks5_udp(&target, b"first").unwrap(), relay_addr)
            .await
            .unwrap();
        let first = timeout(HANDSHAKE_TIMEOUT, face.receiver.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(first.source, Some(legit_addr));
        assert_eq!(first.payload, b"first");

        // After locking onto `legit_addr`, a valid SOCKS5 frame from `spoof_port_udp` is dropped.
        spoof_port_udp
            .send_to(&seal_socks5_udp(&target, b"spoofed").unwrap(), relay_addr)
            .await
            .unwrap();
        legit_udp
            .send_to(&seal_socks5_udp(&target, b"second").unwrap(), relay_addr)
            .await
            .unwrap();
        let second = timeout(HANDSHAKE_TIMEOUT, face.receiver.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(second.source, Some(legit_addr));
        assert_eq!(second.payload, b"second");

        // 3. Explicit DST.ADDR == peer_ip && DST.PORT != 0 pre-locks before any packet arrives.
        let prelocked_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let prelocked_port = prelocked_udp.local_addr().unwrap().port();
        let (mut ctrl_b, srv_b) = duplex(4096);
        let mut prelock_req = vec![0x05, 0x01, 0x00, 0x05, 0x03, 0x00, 0x01, 127, 0, 0, 1];
        prelock_req.extend_from_slice(&prelocked_port.to_be_bytes());
        ctrl_b.write_all(&prelock_req).await.unwrap();
        let InboundSession::Datagrams(mut pre_face) = acceptor
            .accept_with_endpoints(
                Box::new(srv_b),
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            )
            .await
            .unwrap()
        else {
            panic!("expected prelocked datagram face");
        };
        let mut pre_reply = [0_u8; 12];
        ctrl_b.read_exact(&mut pre_reply).await.unwrap();
        let pre_relay = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            u16::from_be_bytes([pre_reply[10], pre_reply[11]]),
        );

        spoof_port_udp
            .send_to(
                &seal_socks5_udp(&target, b"wrong-initial-port").unwrap(),
                pre_relay,
            )
            .await
            .unwrap();
        prelocked_udp
            .send_to(
                &seal_socks5_udp(&target, b"prelocked-ok").unwrap(),
                pre_relay,
            )
            .await
            .unwrap();
        let accepted = timeout(HANDSHAKE_TIMEOUT, pre_face.receiver.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(accepted.source.unwrap().port(), prelocked_port);
        assert_eq!(accepted.payload, b"prelocked-ok");
    }

    #[tokio::test]
    async fn socks5_refusal_drains_unread_bytes_over_tcp_without_rst() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            Socks5Acceptor::new().accept(Box::new(tcp)).await
        });

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        // Pipeline greeting + unsupported UDP ASSOCIATE + 6 unread address/port bytes + extra tail.
        let mut pipelined = vec![0x05, 0x01, 0x00, 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        pipelined.resize(pipelined.len() + 1024, 0xaa);
        client.write_all(&pipelined).await.unwrap();

        let mut reply = Vec::new();
        timeout(HANDSHAKE_TIMEOUT, client.read_to_end(&mut reply))
            .await
            .expect("SOCKS5 refusal read timeout")
            .expect("SOCKS5 refusal must not trigger ECONNRESET");
        assert_eq!(&reply[..2], &[0x05, 0x00]);
        assert_eq!(&reply[2..], socks5_reply(0x07).as_slice());
        let err = rejected(server_task.await.unwrap(), "unsupported UDP ASSOCIATE");
        assert!(err.contains("unsupported SOCKS command 3"), "{err}");
    }

    #[tokio::test]
    async fn coalesces_handshake_into_two_reads_and_preserves_pipelined_payload() {
        use std::pin::Pin;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Context, Poll};
        use tokio::io::ReadBuf;

        struct CountingIo<S> {
            inner: S,
            reads: Arc<AtomicUsize>,
        }

        impl<S: AsyncRead + Unpin> AsyncRead for CountingIo<S> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let res = Pin::new(&mut self.inner).poll_read(cx, buf);
                if matches!(res, Poll::Ready(Ok(()))) {
                    self.reads.fetch_add(1, Ordering::SeqCst);
                }
                res
            }
        }

        impl<S: AsyncWrite + Unpin> AsyncWrite for CountingIo<S> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }

            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        // 1. Standard 2-flight domain CONNECT executes exactly 2 `poll_read` calls.
        let (mut client, server) = duplex(4096);
        let reads = Arc::new(AtomicUsize::new(0));
        let counting = CountingIo {
            inner: server,
            reads: Arc::clone(&reads),
        };
        let accept_task =
            tokio::spawn(async move { Socks5Acceptor::new().accept(Box::new(counting)).await });

        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method_reply = [0_u8; 2];
        client.read_exact(&mut method_reply).await.unwrap();
        assert_eq!(method_reply, [0x05, 0x00]);

        let mut req = vec![0x05, 0x01, 0x00, 0x03, 11];
        req.extend_from_slice(b"example.com");
        req.extend_from_slice(&443_u16.to_be_bytes());
        client.write_all(&req).await.unwrap();

        let stream = accepted_stream(accept_task.await.unwrap());
        assert_eq!(
            reads.load(Ordering::SeqCst),
            2,
            "2-flight SOCKS5 handshake must complete in 2 read calls, not 5"
        );
        assert_eq!(stream.target.host.as_str(), "example.com");
        assert_eq!(stream.target.port, 443);

        // 2. Pipelined greeting + request + early application bytes in 1 flight
        // completes in 1 read and replays the trailing payload bytes intact.
        let (mut client, server) = duplex(4096);
        let reads = Arc::new(AtomicUsize::new(0));
        let counting = CountingIo {
            inner: server,
            reads: Arc::clone(&reads),
        };
        let mut single_flight = connect_script(&[0x01, 198, 51, 100, 9], 8443);
        single_flight.extend_from_slice(b"pipelined-early-body");
        client.write_all(&single_flight).await.unwrap();
        let mut accepted = accepted_stream(Socks5Acceptor::new().accept(Box::new(counting)).await);
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        let mut body = [0_u8; 20];
        accepted.io.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"pipelined-early-body");
    }
}
