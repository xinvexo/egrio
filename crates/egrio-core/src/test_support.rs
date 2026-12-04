use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;
use tokio::time::{timeout, Duration};

use crate::profile::{RouteRule, RuleKind, RuntimeProfile};
use crate::protocols::http::read_http_header;
use crate::target::parse_connect_authority;

/// How long test-helper peers wait for their one connection or datagram.
/// Generous on purpose: the unit-test suite runs helpers in parallel under CPU
/// contention, and a helper that times out mid-scenario tears its peer down and
/// turns into an unrelated-looking connection-reset failure elsewhere.
pub(crate) const SELF_TEST_PEER_TIMEOUT: Duration = Duration::from_secs(30);

/// What an empty `buffer` has allocated. Its capacity says less once it has
/// been advanced or split: that is what is left behind its position.
pub(crate) fn allocated(buffer: &mut bytes::BytesMut) -> usize {
    assert!(buffer.is_empty());
    let mut size = 0;
    for bit in (0..usize::BITS - 1).rev() {
        if buffer.try_reclaim(size | 1 << bit) {
            size |= 1 << bit;
        }
    }
    size
}

/// What a reloaded user table owes the sessions of the one it replaces.
/// `stays` is the token the old table handed a user the new one keeps as it
/// was, `gone` those of users that left or changed, `revoked` what the reload
/// returned for its caller to cancel; `stays_next` and `fresh` are what the
/// new table hands the user that stayed and the ones that are new to it.
pub(crate) fn assert_a_reload_kept_and_revoked(
    stays: &tokio_util::sync::CancellationToken,
    gone: &[tokio_util::sync::CancellationToken],
    revoked: Vec<tokio_util::sync::CancellationToken>,
    stays_next: &tokio_util::sync::CancellationToken,
    fresh: &[tokio_util::sync::CancellationToken],
) {
    assert_eq!(revoked.len(), gone.len());
    for token in revoked {
        token.cancel();
    }
    assert!(
        !stays.is_cancelled(),
        "the sessions of a user that stays go on"
    );
    assert!(
        gone.iter().all(|token| token.is_cancelled()),
        "the sessions of a user that left or changed end"
    );
    assert!(
        fresh.iter().all(|token| !token.is_cancelled()),
        "a user new to the table starts with a token of its own"
    );
    stays_next.cancel();
    assert!(
        stays.is_cancelled(),
        "the new table hands a user that stayed the token its sessions hold"
    );
}

/// What a stream owes two tasks that share it, one reading and one writing,
/// as the two halves of a datagram face do. `near` is the stream, over a
/// transport that holds far less than is written here, and `far` reads what
/// it writes. The writer waits for the transport, a read is polled meanwhile,
/// and when `far` has taken everything the writer must hear of it: a
/// transport keeps one task to wake for room, so a read that asks it for room
/// as well takes the writer's place there.
pub(crate) async fn assert_a_waiting_writer_is_woken_beside_a_reader<N, F>(near: N, mut far: F)
where
    N: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static,
    F: tokio::io::AsyncRead + Unpin,
{
    const SENT: usize = 4096;
    async fn settle() {
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }
    let (mut read, mut write) = tokio::io::split(near);
    let writer = tokio::spawn(async move {
        write.write_all(&[7_u8; SENT]).await.unwrap();
        write.flush().await.unwrap();
    });
    // The writer runs until the transport is full and waits for it.
    settle().await;
    let reader = tokio::spawn(async move {
        let mut byte = [0_u8; 1];
        let _ = read.read(&mut byte).await;
    });
    settle().await;
    let mut received = vec![0_u8; SENT];
    timeout(Duration::from_secs(5), far.read_exact(&mut received))
        .await
        .expect("what was written arrives")
        .unwrap();
    assert_eq!(received, [7_u8; SENT]);
    timeout(Duration::from_secs(5), writer)
        .await
        .expect("the writer hears that the transport took its bytes")
        .unwrap();
    reader.abort();
}

pub(crate) async fn serve_one_echo(listener: TcpListener) -> Result<(), String> {
    let (mut stream, _) = timeout(SELF_TEST_PEER_TIMEOUT, listener.accept())
        .await
        .map_err(|_| "timed out waiting for echo connection".to_string())?
        .map_err(|error| error.to_string())?;
    let mut buffer = [0_u8; 1024];
    let read = stream
        .read(&mut buffer)
        .await
        .map_err(|error| error.to_string())?;
    stream
        .write_all(&buffer[..read])
        .await
        .map_err(|error| error.to_string())?;
    Ok(())
}

/// A TCP proxy between `client` and `server` that takes the end of either
/// side's bytes for the end of the session, as nginx's `stream` does unless
/// `proxy_half_close` is on: it passes on what it has read and closes both
/// connections.
pub(crate) async fn proxy_ending_at_a_fin(
    client: tokio::io::DuplexStream,
    server: tokio::io::DuplexStream,
) {
    let (mut from_client, mut to_client) = tokio::io::split(client);
    let (mut from_server, mut to_server) = tokio::io::split(server);
    tokio::select! {
        _ = tokio::io::copy(&mut from_client, &mut to_server) => {}
        _ = tokio::io::copy(&mut from_server, &mut to_client) => {}
    }
}

/// A transport that keeps the writes it is given apart, as the segments a
/// socket without Nagle's algorithm sends them in.
pub(crate) struct Recording<S> {
    inner: S,
    writes: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
}

impl<S> Recording<S> {
    /// The transport over `inner`, and the writes it has taken.
    pub(crate) fn new(inner: S) -> (Self, Arc<std::sync::Mutex<Vec<Vec<u8>>>>) {
        let writes = Arc::default();
        (
            Self {
                inner,
                writes: Arc::clone(&writes),
            },
            writes,
        )
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Recording<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buffer)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Recording<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let written = std::pin::Pin::new(&mut self.inner).poll_write(cx, buffer);
        if let std::task::Poll::Ready(Ok(written)) = written {
            self.writes
                .lock()
                .expect("writes")
                .push(buffer[..written].to_vec());
        }
        written
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Generates a throwaway self-signed PEM certificate and private key for
/// `localhost`.
#[cfg(feature = "server")]
pub(crate) fn self_signed_pem() -> (String, String) {
    let key_pair = rcgen::KeyPair::generate().expect("keypair");
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .expect("params")
        .self_signed(&key_pair)
        .expect("self-signed cert");
    (cert.pem(), key_pair.serialize_pem())
}

/// Binds a multi-connection loopback TCP echo server for the duration of a test.
pub(crate) async fn spawn_tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind tcp echo");
    let addr = listener.local_addr().expect("tcp echo addr");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buffer = vec![0_u8; 4096];
                while let Ok(read) = stream.read(&mut buffer).await {
                    if read == 0 || stream.write_all(&buffer[..read]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

/// Binds a multi-datagram loopback UDP echo server for the duration of a test.
pub(crate) async fn spawn_udp_echo() -> SocketAddr {
    spawn_udp_echo_prefixed(b"").await
}

/// Binds a loopback UDP server that prepends `prefix` to every echoed datagram.
pub(crate) async fn spawn_udp_echo_prefixed(prefix: &'static [u8]) -> SocketAddr {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind udp echo");
    let addr = socket.local_addr().expect("udp echo addr");
    tokio::spawn(async move {
        let mut buffer = vec![0_u8; 65_536];
        while let Ok((read, peer)) = socket.recv_from(&mut buffer).await {
            if prefix.is_empty() {
                if socket.send_to(&buffer[..read], peer).await.is_err() {
                    break;
                }
            } else {
                let mut reply = Vec::with_capacity(prefix.len() + read);
                reply.extend_from_slice(prefix);
                reply.extend_from_slice(&buffer[..read]);
                if socket.send_to(&reply, peer).await.is_err() {
                    break;
                }
            }
        }
    });
    addr
}

/// An HTTP proxy that takes CONNECT requests until it is aborted, each in a
/// task of its own: a peer for tests that dial a node more than once.
pub(crate) async fn serve_http_connect_proxies() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind HTTP proxy");
    let address = listener.local_addr().expect("HTTP proxy address");
    let task = tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            tokio::spawn(relay_http_connect(client, |_| {}));
        }
    });
    (address, task)
}

/// Takes the CONNECT request on `client`, tells `asked` its authority and
/// relays the tunnel until either side ends it.
async fn relay_http_connect(mut client: TcpStream, asked: impl FnOnce(&str)) {
    let Ok((header, tunnel_start)) = read_http_header(&mut client).await else {
        return;
    };
    let authority = header.lines().next().and_then(|line| {
        let parts: Vec<&str> = line.split_whitespace().collect();
        (parts.len() == 3 && parts[0].eq_ignore_ascii_case("CONNECT")).then(|| parts[1].to_owned())
    });
    let Some(authority) = authority else {
        return;
    };
    let Ok(target) = parse_connect_authority(&authority) else {
        return;
    };
    asked(&authority);
    let Ok(mut upstream) = TcpStream::connect(target.authority()).await else {
        return;
    };
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
        || upstream.write_all(&tunnel_start).await.is_err()
    {
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
}

/// The server of an HTTP proxy node whose health a test follows: it takes
/// CONNECT requests while it is up and closes every connection while it is
/// down, and counts the requests it took by their authority.
pub(crate) struct HttpProxyServer {
    pub(crate) address: SocketAddr,
    up: Arc<std::sync::atomic::AtomicBool>,
    asked: Arc<std::sync::Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl HttpProxyServer {
    /// Starts one that is up.
    pub(crate) async fn start() -> Self {
        use std::sync::atomic::Ordering;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind HTTP proxy");
        let address = listener.local_addr().expect("HTTP proxy address");
        let up = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (serving, taken) = (up.clone(), asked.clone());
        let task = tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                if !serving.load(Ordering::SeqCst) {
                    continue;
                }
                let taken = taken.clone();
                tokio::spawn(relay_http_connect(client, move |authority| {
                    taken.lock().unwrap().push(authority.to_owned());
                }));
            }
        });
        Self {
            address,
            up,
            asked,
            task,
        }
    }

    pub(crate) fn set_up(&self, up: bool) {
        self.up.store(up, std::sync::atomic::Ordering::SeqCst);
    }

    /// How many requests for `authority` it has taken.
    pub(crate) fn asked_for(&self, authority: SocketAddr) -> usize {
        let authority = authority.to_string();
        let asked = self.asked.lock().unwrap();
        asked.iter().filter(|asked| **asked == authority).count()
    }
}

impl Drop for HttpProxyServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A DNS server on UDP that answers every question after `delay`: an A
/// question with 127.0.0.1, any other with no address. It counts the A
/// questions it was asked.
pub(crate) struct SlowDns {
    address: SocketAddr,
    a_questions: Arc<std::sync::atomic::AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl SlowDns {
    pub(crate) async fn start(delay: Duration) -> Self {
        use hickory_proto::op::ResponseCode;
        use hickory_proto::rr::{rdata::A, RData, Record, RecordType};
        use std::sync::atomic::Ordering;

        let socket = Arc::new(
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind DNS server"),
        );
        let address = socket.local_addr().expect("DNS server address");
        let a_questions = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = a_questions.clone();
        let task = tokio::spawn(async move {
            let mut buffer = [0_u8; 1500];
            while let Ok((length, sender)) = socket.recv_from(&mut buffer).await {
                let Ok(request) = crate::dns::wire::decode(&buffer[..length]) else {
                    continue;
                };
                let Some(question) = request.queries.first().cloned() else {
                    continue;
                };
                if question.query_type() == RecordType::A {
                    counted.fetch_add(1, Ordering::SeqCst);
                }
                let socket = socket.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let mut response = crate::dns::wire::response(&request, ResponseCode::NoError);
                    if question.query_type() == RecordType::A {
                        response.add_answer(Record::from_rdata(
                            question.name().clone(),
                            60,
                            RData::A(A(Ipv4Addr::LOCALHOST)),
                        ));
                    }
                    if let Ok(response) = crate::dns::wire::encode(&response) {
                        let _ = socket.send_to(&response, sender).await;
                    }
                });
            }
        });
        Self {
            address,
            a_questions,
            task,
        }
    }

    /// The server, as a profile names it for the Core to ask directly.
    pub(crate) fn upstream(&self) -> crate::dns::config::DnsUpstream {
        crate::dns::config::DnsUpstream {
            transport: crate::dns::config::DnsTransport::Udp,
            host: self.address.ip().to_string(),
            port: self.address.port(),
            path: String::new(),
            server_name: None,
            route: Some(crate::dns::config::DnsRoute::Direct),
        }
    }

    pub(crate) fn a_questions(&self) -> usize {
        self.a_questions.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Drop for SlowDns {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(crate) async fn serve_one_http_connect_proxy(
    listener: TcpListener,
    connect_authority: oneshot::Sender<String>,
) -> Result<(), String> {
    let (mut client, _) = timeout(SELF_TEST_PEER_TIMEOUT, listener.accept())
        .await
        .map_err(|_| "timed out waiting for HTTP proxy connection".to_string())?
        .map_err(|error| error.to_string())?;
    let (header, tunnel_start) = read_http_header(&mut client).await?;
    let request_line = header
        .lines()
        .next()
        .ok_or_else(|| "HTTP proxy request missing request line".to_string())?;
    let parts = request_line.split_whitespace().collect::<Vec<_>>();
    if parts.len() != 3 || !parts[0].eq_ignore_ascii_case("CONNECT") {
        return Err(format!("expected proxy CONNECT, got {request_line}"));
    }

    let target = parse_connect_authority(parts[1])?;
    let _ = connect_authority.send(target.authority());
    let mut upstream = TcpStream::connect(target.authority())
        .await
        .map_err(|error| error.to_string())?;
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|error| error.to_string())?;
    upstream
        .write_all(&tunnel_start)
        .await
        .map_err(|error| error.to_string())?;
    tokio::io::copy_bidirectional(&mut client, &mut upstream)
        .await
        .map_err(|error| error.to_string())?;
    Ok(())
}

/// An HTTP CONNECT proxy that never dials the authority — for sniff-stage
/// tests whose targets are unroutable TEST-NET addresses (the sniff happens
/// before the dial, so the "upstream" is this proxy, not the target). After
/// the 200 it optionally speaks first (`banner`, the server-first shape),
/// echoes every tunnel byte back, and reports the first `capture_len` tunnel
/// bytes through `captured_tunnel`.
pub(crate) async fn serve_one_sink_proxy(
    listener: TcpListener,
    connect_authority: oneshot::Sender<String>,
    captured_tunnel: oneshot::Sender<Vec<u8>>,
    banner: Option<Vec<u8>>,
    capture_len: usize,
) -> Result<(), String> {
    let (mut client, _) = timeout(SELF_TEST_PEER_TIMEOUT, listener.accept())
        .await
        .map_err(|_| "timed out waiting for sink proxy connection".to_string())?
        .map_err(|error| error.to_string())?;
    let (header, tunnel_start) = read_http_header(&mut client).await?;
    let request_line = header
        .lines()
        .next()
        .ok_or_else(|| "sink proxy request missing request line".to_string())?;
    let parts = request_line.split_whitespace().collect::<Vec<_>>();
    if parts.len() != 3 || !parts[0].eq_ignore_ascii_case("CONNECT") {
        return Err(format!("expected proxy CONNECT, got {request_line}"));
    }
    let target = parse_connect_authority(parts[1])?;
    let _ = connect_authority.send(target.authority());
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|error| error.to_string())?;
    if let Some(banner) = banner {
        client
            .write_all(&banner)
            .await
            .map_err(|error| error.to_string())?;
    }

    client
        .write_all(&tunnel_start)
        .await
        .map_err(|error| error.to_string())?;
    let mut captured = tunnel_start;
    let mut captured_tunnel = Some(captured_tunnel);
    let mut buffer = [0_u8; 4096];
    loop {
        if captured.len() >= capture_len {
            if let Some(sender) = captured_tunnel.take() {
                let _ = sender.send(captured.clone());
            }
        }
        let read = match timeout(SELF_TEST_PEER_TIMEOUT, client.read(&mut buffer)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(read)) => read,
        };
        captured.extend_from_slice(&buffer[..read]);
        if client.write_all(&buffer[..read]).await.is_err() {
            break;
        }
    }
    if let Some(sender) = captured_tunnel.take() {
        let _ = sender.send(captured);
    }
    Ok(())
}

pub(crate) async fn serve_one_udp_echo(socket: UdpSocket) -> Result<(), String> {
    let mut buffer = [0_u8; 2048];
    let (read, peer) = timeout(SELF_TEST_PEER_TIMEOUT, socket.recv_from(&mut buffer))
        .await
        .map_err(|_| "timed out waiting for UDP echo packet".to_string())?
        .map_err(|error| error.to_string())?;
    socket
        .send_to(&buffer[..read], peer)
        .await
        .map_err(|error| error.to_string())?;
    Ok(())
}

pub(crate) async fn run_connect_client(
    proxy_addr: SocketAddr,
    target_addr: SocketAddr,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let mut stream = TcpStream::connect(proxy_addr)
        .await
        .map_err(|error| error.to_string())?;
    let request = format!(
        "CONNECT {} HTTP/1.1\r\nHost: {}\r\n\r\n",
        target_addr, target_addr
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|error| error.to_string())?;
    let mut received = read_connect_response(&mut stream).await?;
    stream
        .write_all(payload)
        .await
        .map_err(|error| error.to_string())?;
    stream.shutdown().await.map_err(|error| error.to_string())?;

    stream
        .read_to_end(&mut received)
        .await
        .map_err(|error| error.to_string())?;
    Ok(received)
}

pub(crate) async fn run_socks5_client(
    proxy_addr: SocketAddr,
    target_addr: SocketAddr,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let mut stream = TcpStream::connect(proxy_addr)
        .await
        .map_err(|error| error.to_string())?;
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|error| error.to_string())?;
    let mut method = [0_u8; 2];
    stream
        .read_exact(&mut method)
        .await
        .map_err(|error| error.to_string())?;
    if method != [0x05, 0x00] {
        return Err(format!("SOCKS5 no-auth negotiation failed: {method:?}"));
    }

    let SocketAddr::V4(target_v4) = target_addr else {
        return Err("SOCKS5 self-test only uses IPv4 target".into());
    };
    let mut request = vec![0x05, 0x01, 0x00, 0x01];
    request.extend_from_slice(&target_v4.ip().octets());
    request.extend_from_slice(&target_v4.port().to_be_bytes());
    stream
        .write_all(&request)
        .await
        .map_err(|error| error.to_string())?;
    let mut reply = [0_u8; 10];
    stream
        .read_exact(&mut reply)
        .await
        .map_err(|error| error.to_string())?;
    if reply[1] != 0x00 {
        return Err(format!("SOCKS5 connect failed with status {}", reply[1]));
    }

    stream
        .write_all(payload)
        .await
        .map_err(|error| error.to_string())?;
    stream.shutdown().await.map_err(|error| error.to_string())?;

    let mut received = Vec::new();
    stream
        .read_to_end(&mut received)
        .await
        .map_err(|error| error.to_string())?;
    Ok(received)
}

/// Returns the tunnel bytes that arrived with the response.
async fn read_connect_response(stream: &mut TcpStream) -> Result<Vec<u8>, String> {
    let (header, tunnel_start) = read_http_header(stream).await?;
    let status_line = header
        .lines()
        .next()
        .ok_or_else(|| "CONNECT response is empty".to_string())?;
    if status_line.contains(" 200 ") {
        Ok(tunnel_start)
    } else {
        Err(format!("CONNECT failed: {status_line}"))
    }
}

pub(crate) fn self_test_profile() -> RuntimeProfile {
    let mut profile = RuntimeProfile::new("native-core-self-test");
    profile.rules = vec![
        RouteRule {
            kind: RuleKind::IpCidr,
            payload: Some("127.0.0.0/8"),
            outbound: "DIRECT",
            no_resolve: true,
        },
        RouteRule {
            kind: RuleKind::Match,
            payload: None,
            outbound: "REJECT",
            no_resolve: false,
        },
    ]
    .into();
    profile
}
