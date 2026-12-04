//! The UDP socket under a Hysteria 2 client endpoint. Every client connection
//! owns its endpoint, so the socket talks to one server only. Without kernel
//! UDP segmentation offload, an unconnected send makes the kernel choose the
//! source address and check its route for every datagram (on macOS an
//! unconnected send takes more than twice the CPU of a connected one); there
//! the socket is connected to the server and its sends carry no address,
//! coalescing multi-segment QUIC bursts through XNU's `sendmsg_x` on macOS.
//! Where the kernel offloads segmentation itself (Linux `UDP_SEGMENT`, Windows
//! `UDP_SEND_MSG_SIZE`), quinn's own socket keeps it.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
#[cfg(target_os = "macos")]
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
#[cfg(not(target_os = "macos"))]
use quinn::Runtime;
use quinn::{AsyncUdpSocket, TokioRuntime, UdpPoller};
use tokio::io::Interest;

/// Wraps the endpoint's bound socket, connecting it to `server` unless the
/// kernel offloads UDP segmentation.
pub(super) fn client_socket(
    socket: std::net::UdpSocket,
    server: SocketAddr,
) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    let state = UdpSocketState::new((&socket).into())?;
    #[cfg(not(target_os = "macos"))]
    if state.max_gso_segments() > 1 {
        return TokioRuntime.wrap_udp_socket(socket);
    }
    let _ = TokioRuntime;
    Ok(Arc::new(ConnectedSocket::new(socket, state, server)?))
}

/// XNU `msghdr_x` (`bsd/sys/socket_private.h`) for batched connected sends via
/// `sendmsg_x` (`bsd/kern/uipc_syscalls.c`).
#[cfg(target_os = "macos")]
#[repr(C)]
struct MsghdrX {
    msg_name: *mut libc::c_void,
    msg_namelen: libc::socklen_t,
    msg_iov: *mut libc::iovec,
    msg_iovlen: libc::c_int,
    msg_control: *mut libc::c_void,
    msg_controllen: libc::socklen_t,
    msg_flags: libc::c_int,
    msg_datalen: usize,
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn sendmsg_x(
        s: libc::c_int,
        msgp: *const MsghdrX,
        cnt: libc::c_uint,
        flags: libc::c_int,
    ) -> isize;
}

/// Advances a batch slice across partial `sendmsg_x` completions and `EINTR`
/// interruptions.
///
/// Returns `Ok(true)` when all items in `items` were transmitted, `Ok(false)`
/// when `WouldBlock` or a non-fatal datagram error stopped progress *after* at
/// least one segment of the enclosing `Transmit` had already been put on the
/// wire (preventing `quinn` from replaying `buffered_transmit` from segment 0
/// and duplicating QUIC packet numbers), and `Err(WouldBlock)` only when zero
/// segments of the `Transmit` could be sent.
#[cfg(target_os = "macos")]
fn drive_batch_slices<T>(
    items: &[T],
    sent_any: &mut bool,
    mut send_fn: impl FnMut(&[T]) -> io::Result<usize>,
) -> io::Result<bool> {
    let mut offset = 0;
    while offset < items.len() {
        match send_fn(&items[offset..]) {
            Ok(0) => {
                if !*sent_any {
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
                return Ok(false);
            }
            Ok(sent) => {
                *sent_any = true;
                offset = offset.saturating_add(sent).min(items.len());
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if !*sent_any {
                    return Err(error);
                }
                return Ok(false);
            }
            Err(_) => return Ok(false),
        }
    }
    Ok(true)
}

/// Sends a single- or multi-segment `Transmit` on a connected macOS UDP socket
/// via `sendmsg_x` with null `msg_name`, looping through remaining slices when
/// XNU returns a partial count `0 < sent < batch`.
#[cfg(target_os = "macos")]
fn send_connected_batch(fd: libc::c_int, transmit: &Transmit<'_>) -> io::Result<()> {
    use quinn::udp::BATCH_SIZE;

    if transmit.contents.is_empty() {
        return Ok(());
    }
    let segment_size = transmit
        .segment_size
        .unwrap_or(transmit.contents.len())
        .max(1);
    let mut hdrs = unsafe { std::mem::zeroed::<[MsghdrX; BATCH_SIZE]>() };
    let mut iovs = unsafe { std::mem::zeroed::<[libc::iovec; BATCH_SIZE]>() };
    let mut sent_any = false;

    for window in transmit.contents.chunks(segment_size * BATCH_SIZE) {
        let mut count = 0;
        for (idx, chunk) in window.chunks(segment_size).enumerate() {
            iovs[idx] = libc::iovec {
                iov_base: chunk.as_ptr() as *mut libc::c_void,
                iov_len: chunk.len(),
            };
            hdrs[idx] = MsghdrX {
                msg_name: std::ptr::null_mut(),
                msg_namelen: 0,
                msg_iov: &mut iovs[idx],
                msg_iovlen: 1,
                msg_control: std::ptr::null_mut(),
                msg_controllen: 0,
                msg_flags: 0,
                msg_datalen: chunk.len(),
            };
            count += 1;
        }
        let completed = drive_batch_slices(&hdrs[..count], &mut sent_any, |slice| {
            let rc = unsafe { sendmsg_x(fd, slice.as_ptr(), slice.len() as libc::c_uint, 0) };
            if rc >= 0 {
                Ok(rc as usize)
            } else {
                Err(io::Error::last_os_error())
            }
        })?;
        if !completed {
            break;
        }
    }
    Ok(())
}

/// A socket connected to the endpoint's server.
struct ConnectedSocket {
    io: tokio::net::UdpSocket,
    state: UdpSocketState,
}

impl ConnectedSocket {
    fn new(
        socket: std::net::UdpSocket,
        state: UdpSocketState,
        server: SocketAddr,
    ) -> io::Result<Self> {
        socket.connect(server)?;
        Ok(Self {
            io: tokio::net::UdpSocket::from_std(socket)?,
            state,
        })
    }
}

impl fmt::Debug for ConnectedSocket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConnectedSocket")
            .field("io", &self.io)
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for ConnectedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(WritablePoller(self))
    }

    /// Only `WouldBlock` reaches quinn, which would end the connection on any
    /// other error. As quinn-udp does, every other failure loses just this
    /// datagram and QUIC recovers it like any loss: a full interface queue
    /// (ENOBUFS under a heavy upload), or an ICMP error that a connected socket
    /// reports on its next call (ECONNREFUSED).
    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        {
            return self.io.try_io(Interest::WRITABLE, || {
                send_connected_batch(self.io.as_raw_fd(), transmit)
            });
        }
        #[cfg(not(target_os = "macos"))]
        loop {
            match self.io.try_send(transmit.contents) {
                Ok(_) => return Ok(()),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Err(error),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return Ok(()),
            }
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        // Like quinn's own socket: a failed receive (WouldBlock, or an ICMP
        // error reported as ECONNREFUSED) waits for the next datagram rather
        // than ending the endpoint.
        loop {
            ready!(self.io.poll_recv_ready(cx))?;
            if let Ok(count) = self.io.try_io(Interest::READABLE, || {
                self.state.recv((&self.io).into(), bufs, meta)
            }) {
                return Poll::Ready(Ok(count));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.state.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        #[cfg(target_os = "macos")]
        {
            quinn::udp::BATCH_SIZE
        }
        #[cfg(not(target_os = "macos"))]
        {
            1
        }
    }

    fn max_receive_segments(&self) -> usize {
        self.state.gro_segments()
    }
}

#[derive(Debug)]
struct WritablePoller(Arc<ConnectedSocket>);

impl UdpPoller for WritablePoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.0.io.poll_send_ready(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
    use quinn::{ClientConfig, Endpoint, EndpointConfig, ServerConfig};

    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn partial_sendmsg_x_advances_slices_and_preserves_quinn_wouldblock_contract() {
        let items: Vec<usize> = (0..10).collect();
        let mut seen_heads = Vec::new();
        let mut steps = std::collections::VecDeque::from([
            Ok(3),
            Err(io::Error::from(io::ErrorKind::Interrupted)),
            Ok(4),
            Ok(3),
        ]);
        let mut sent_any = false;
        let done = drive_batch_slices(&items, &mut sent_any, |slice| {
            seen_heads.push((slice[0], slice.len()));
            steps.pop_front().unwrap()
        })
        .expect("completes all partial steps");
        assert!(done && sent_any);
        assert_eq!(seen_heads, vec![(0, 10), (3, 7), (3, 7), (7, 3)]);

        // Initial WouldBlock (0 packets on wire) propagates WouldBlock so quinn buffers Transmit.
        let mut sent_any = false;
        let err = drive_batch_slices(&items, &mut sent_any, |_| {
            Err(io::Error::from(io::ErrorKind::WouldBlock))
        })
        .expect_err("initial WouldBlock must surface to quinn");
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

        // Partial send followed by WouldBlock drops only the unsent tail instead of re-sending 0..4.
        let mut sent_any = false;
        let mut delivered = Vec::new();
        let mut steps = std::collections::VecDeque::from([
            Ok(4),
            Err(io::Error::from(io::ErrorKind::WouldBlock)),
        ]);
        let done = drive_batch_slices(&items, &mut sent_any, |slice| {
            let res = steps.pop_front().unwrap()?;
            delivered.extend_from_slice(&slice[..res]);
            Ok(res)
        })
        .expect("tail WouldBlock after partial send must not replay already-sent QUIC packets");
        assert!(!done && sent_any);
        assert_eq!(delivered, vec![0, 1, 2, 3]);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn send_connected_batch_delivers_all_segments_over_loopback() {
        let receiver = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind receiver");
        let target = receiver.local_addr().expect("receiver addr");
        let bound = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind sender");
        let state = UdpSocketState::new((&bound).into()).expect("socket state");
        bound.set_nonblocking(true).expect("nonblocking");
        let sender = ConnectedSocket::new(bound, state, target).expect("connect");

        let seg_size = 64;
        let total_segments = 20_u8;
        let mut train = Vec::with_capacity(seg_size * usize::from(total_segments));
        for idx in 0..total_segments {
            train.extend(std::iter::repeat_n(idx, seg_size));
        }
        sender.io.writable().await.expect("writable");
        sender
            .try_send(&Transmit {
                destination: target,
                ecn: None,
                contents: &train,
                segment_size: Some(seg_size),
                src_ip: None,
            })
            .expect("batch send");

        let mut buf = [0_u8; 128];
        for idx in 0..total_segments {
            let len = tokio::time::timeout(Duration::from_secs(2), receiver.recv(&mut buf))
                .await
                .expect("segment arrives")
                .expect("recv");
            assert_eq!(len, seg_size);
            assert!(buf[..len].iter().all(|&b| b == idx));
        }
    }

    /// A datagram the kernel refuses is lost alone: after a port unreachable
    /// the next send reports ECONNREFUSED, and the socket keeps sending.
    #[tokio::test]
    async fn a_refused_send_loses_only_that_datagram() {
        let closed = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let target = closed.local_addr().expect("address");
        drop(closed);
        let bound = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind client");
        let state = UdpSocketState::new((&bound).into()).expect("socket state");
        bound.set_nonblocking(true).expect("non-blocking");
        let socket = ConnectedSocket::new(bound, state, target).expect("connect");
        let transmit = Transmit {
            destination: target,
            ecn: None,
            contents: b"lost",
            segment_size: None,
            src_ip: None,
        };
        for _ in 0..3 {
            socket.io.writable().await.expect("writable");
            socket
                .try_send(&transmit)
                .expect("a refused datagram is only lost");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// A QUIC exchange both ways through a connected client socket: the
    /// handshake, a request and a reply of many datagrams.
    #[tokio::test]
    async fn a_connected_client_socket_carries_a_quic_exchange() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let key_pair = rcgen::KeyPair::generate().expect("keypair");
        let certificate = rcgen::CertificateParams::new(vec!["localhost".into()])
            .expect("params")
            .self_signed(&key_pair)
            .expect("self-signed cert");
        let mut server_tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key_pair.serialize_der().into()),
            )
            .expect("server tls");
        server_tls.alpn_protocols = vec![b"test".to_vec()];
        let server_config = ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(server_tls).expect("quic server tls"),
        ));
        let server = Endpoint::server(server_config, (Ipv4Addr::LOCALHOST, 0).into())
            .expect("server endpoint");
        let server_addr = server.local_addr().expect("server address");

        // Built directly: a platform with segmentation offload would keep
        // quinn's own socket in `client_socket`.
        let bound = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind client");
        let state = UdpSocketState::new((&bound).into()).expect("socket state");
        bound.set_nonblocking(true).expect("non-blocking");
        let socket = Arc::new(ConnectedSocket::new(bound, state, server_addr).expect("connect"));
        let mut client = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            socket,
            Arc::new(TokioRuntime),
        )
        .expect("client endpoint");
        let client_tls = crate::tls::client_config(true, &[b"test".to_vec()]);
        client.set_default_client_config(ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(client_tls).expect("quic client tls"),
        )));

        let reply = vec![7_u8; 200_000];
        let served = {
            let reply = reply.clone();
            tokio::spawn(async move {
                let connection = server
                    .accept()
                    .await
                    .expect("incoming")
                    .await
                    .expect("accept");
                let (mut send, mut recv) = connection.accept_bi().await.expect("stream");
                let request = recv.read_to_end(64).await.expect("request");
                send.write_all(&reply).await.expect("reply");
                send.finish().expect("finish");
                let _ = send.stopped().await;
                request
            })
        };
        let exchange = async {
            let connection = client
                .connect(server_addr, "localhost")
                .expect("dial")
                .await
                .expect("handshake");
            let (mut send, mut recv) = connection.open_bi().await.expect("stream");
            send.write_all(b"hello").await.expect("request");
            send.finish().expect("finish");
            recv.read_to_end(1 << 20).await.expect("reply")
        };
        let received = tokio::time::timeout(Duration::from_secs(10), exchange)
            .await
            .expect("the exchange finishes");
        assert_eq!(received, reply);
        assert_eq!(served.await.expect("server task"), b"hello");
    }
}
