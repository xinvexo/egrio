//! Server-side HTTP/2 gRPC (`gun`) multiplexed stream carrier for inbound proxy
//! protocols (VLESS, Trojan).
//!
//! Terminates Plain (`h2c`), TLS (`ALPN h2`), or REALITY (`ALPN h2`, with
//! transparent camouflage fallback on unauthenticated probes), runs an HTTP/2
//! server connection, and dispatches every matching `POST /<serviceName>/Tun`
//! stream through an [`InboundAcceptor`] into the Core's session pipeline.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Response, StatusCode};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use tokio_util::sync::CancellationToken;

use crate::device::NativeCoreDevice;
use crate::inbound::acceptor::{BoxedInboundStream, InboundAcceptor, InboundSession};
use crate::inbound::dispatch::{prepare_session, run_session};
use crate::inbound::listener::accept::{
    acquire_session_permit, prepare_inbound_socket, ActiveSessionAccount, ListenerQuotas,
    AUTH_HANDSHAKE_TIMEOUT,
};
use crate::inbound::listener::state::{mark_listener_error, CoreSessionManagerInner};
use crate::inbound::listener::wait_for_shutdown;
use crate::outbound::carrier::grpc::{
    GrpcStream, DEFAULT_SERVICE_NAME, H2_CONN_WINDOW, H2_MAX_FRAME_SIZE, H2_STREAM_WINDOW,
};
use crate::tls::reality_server::{RealityAcceptOutcome, RealityServer};
use crate::tls::ServerTlsStream;

const H2_MAX_CONCURRENT_STREAMS: u32 = 256;
/// How many of one HTTP/2 connection's streams may be before their protocol's
/// authentication at a time, so that one peer cannot take the listener's
/// whole `pre_auth` pool. A stream past that waits in the connection for its
/// turn (see [`admit`]).
const H2_MAX_CONN_PRE_AUTH_STREAMS: usize = 16;
/// Idle timeout for an authenticated HTTP/2 carrier connection when no streams
/// are currently open.
const H2_IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(300);

/// Validated gRPC (`gun`) server carrier settings.
#[derive(Debug, Clone)]
pub(crate) struct GrpcServerConfig {
    path: String,
}

impl GrpcServerConfig {
    pub(crate) fn new(service_name: Option<&str>) -> Result<Self, String> {
        let raw = service_name.unwrap_or_default().trim();
        if raw.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
            return Err(format!("invalid gRPC service_name {raw:?}"));
        }
        let path = if raw.is_empty() {
            format!("/{DEFAULT_SERVICE_NAME}/Tun")
        } else if raw.starts_with('/') {
            raw.to_owned()
        } else {
            format!("/{raw}/Tun")
        };
        Ok(Self { path })
    }

    pub(crate) fn path(&self) -> &str {
        &self.path
    }
}

/// Outer security layer under a gRPC HTTP/2 server listener.
#[derive(Clone)]
pub(crate) enum GrpcServerSecurity {
    Plain,
    Tls(TlsAcceptor),
    Reality(Arc<RealityServer>),
}

/// Composed gRPC (`gun`) inbound server: accepts TCP connections, runs the
/// configured security layer + HTTP/2 server handshake, and feeds each
/// multiplexed gRPC stream into `protocol` (`VLESS` or `Trojan` preamble
/// acceptor).
#[derive(Clone)]
pub(crate) struct ComposedGrpcInbound {
    pub(crate) security: GrpcServerSecurity,
    pub(crate) grpc: GrpcServerConfig,
    pub(crate) protocol: Arc<dyn InboundAcceptor>,
}

impl ComposedGrpcInbound {
    /// Accepts one HTTP/2 connection and serves all its multiplexed `gun`
    /// streams until the peer disconnects, idle timeout fires, or `shutdown_rx`
    /// signals stop.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn serve_connection(
        self,
        client: TcpStream,
        peer: SocketAddr,
        pre_auth_permit: OwnedSemaphorePermit,
        inner: Arc<Mutex<CoreSessionManagerInner>>,
        generation: u64,
        device: NativeCoreDevice,
        quotas: ListenerQuotas,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let io: BoxedInboundStream = match &self.security {
            GrpcServerSecurity::Plain => Box::new(client),
            GrpcServerSecurity::Tls(tls) => {
                match timeout(AUTH_HANDSHAKE_TIMEOUT, ServerTlsStream::accept(tls, client)).await {
                    Ok(Ok(stream)) => Box::new(stream),
                    _ => return,
                }
            }
            GrpcServerSecurity::Reality(reality) => {
                match timeout(AUTH_HANDSHAKE_TIMEOUT, reality.accept(client)).await {
                    Ok(Ok(RealityAcceptOutcome::Authenticated(stream))) => Box::new(stream),
                    Ok(Ok(RealityAcceptOutcome::Camouflage(relay))) => {
                        drop(pre_auth_permit);
                        let Ok(_camo_permit) = Arc::clone(&quotas.camouflage).try_acquire_owned()
                        else {
                            return;
                        };
                        let egress = device.egress();
                        tokio::select! {
                            biased;
                            _ = wait_for_shutdown(&mut shutdown_rx) => {}
                            () = relay.run(&egress) => {}
                        }
                        return;
                    }
                    _ => return,
                }
            }
        };

        let mut builder = h2::server::Builder::new();
        builder
            .max_frame_size(H2_MAX_FRAME_SIZE)
            .initial_window_size(H2_STREAM_WINDOW)
            .initial_connection_window_size(H2_CONN_WINDOW)
            .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS);
        let Ok(Ok(mut conn)) =
            timeout(AUTH_HANDSHAKE_TIMEOUT, builder.handshake::<_, Bytes>(io)).await
        else {
            return;
        };
        drop(pre_auth_permit);
        let Ok(_h2_permit) = Arc::clone(&quotas.h2_connections).try_acquire_owned() else {
            return;
        };

        let has_authenticated = Arc::new(AtomicBool::new(false));
        let first_auth_deadline = tokio::time::Instant::now() + AUTH_HANDSHAKE_TIMEOUT;
        let conn_pre_auth = Arc::new(Semaphore::new(H2_MAX_CONN_PRE_AUTH_STREAMS));
        let conn_cancel = CancellationToken::new();
        let mut streams = JoinSet::new();
        loop {
            let idle_empty = streams.is_empty();
            let authed = has_authenticated.load(Ordering::Acquire);
            tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown_rx) => break,
                () = tokio::time::sleep_until(first_auth_deadline), if !authed => {
                    if !has_authenticated.load(Ordering::Acquire) {
                        break;
                    }
                }
                Some(_) = streams.join_next(), if !idle_empty => {}
                () = tokio::time::sleep(H2_IDLE_CONNECTION_TIMEOUT), if authed && idle_empty => break,
                admitted = admit(&mut conn, &conn_pre_auth) => {
                    let Some((request, mut respond, conn_pre_auth_permit)) = admitted else {
                        break;
                    };
                    if request.method() != Method::POST || request.uri().path() != self.grpc.path() {
                        if let Ok(resp) = Response::builder().status(StatusCode::NOT_FOUND).body(()) {
                            let _ = respond.send_response(resp, true);
                        }
                        continue;
                    }
                    let Ok(stream_pre_auth) = Arc::clone(&quotas.pre_auth).try_acquire_owned() else {
                        if let Ok(resp) = Response::builder().status(StatusCode::SERVICE_UNAVAILABLE).body(()) {
                            let _ = respond.send_response(resp, true);
                        }
                        continue;
                    };
                    let Ok(response) = Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/grpc")
                        .body(())
                    else {
                        continue;
                    };
                    let Ok(send) = respond.send_response(response, false) else {
                        continue;
                    };
                    let grpc_stream: BoxedInboundStream =
                        Box::new(GrpcStream::server(request.into_body(), send));

                    let protocol = Arc::clone(&self.protocol);
                    let inner_clone = Arc::clone(&inner);
                    let stream_device = device.clone();
                    let stream_quotas = quotas.clone();
                    let conn_authed = Arc::clone(&has_authenticated);
                    let stream_conn_cancel = conn_cancel.clone();
                    let mut stream_shutdown = shutdown_rx.clone();
                    streams.spawn(async move {
                        let admission_cancel = stream_device.admission_cancellation();
                        let accepted_session = tokio::select! {
                            biased;
                            () = stream_conn_cancel.cancelled() => None,
                            _ = wait_for_shutdown(&mut stream_shutdown) => None,
                            _ = admission_cancel.cancelled() => None,
                            res = timeout(AUTH_HANDSHAKE_TIMEOUT, protocol.accept(grpc_stream)) => {
                                match res {
                                                                         Ok(Ok(session)) => Some(session),
                                    _ => None,
                                }
                            }
                        };
                        drop((conn_pre_auth_permit, stream_pre_auth));
                        let Some(session) = accepted_session else {
                            return;
                        };
                        conn_authed.store(true, Ordering::Release);
                        if stream_conn_cancel.is_cancelled() {
                            return;
                        }
                        let Some(session_permit) = acquire_session_permit(
                            &inner_clone,
                            generation,
                            &stream_quotas.authenticated,
                        ) else {
                            if let InboundSession::Stream(mut stream) = session {
                                if !stream.replies.admission_refused.is_empty() {
                                    let _ = tokio::io::AsyncWriteExt::write_all(
                                        &mut stream.io,
                                        &stream.replies.admission_refused,
                                    )
                                    .await;
                                }
                            }
                            return;
                        };
                        let setup = stream_device
                            .tracked_session(move |runtime| {
                                prepare_session(runtime, Some(peer), session)
                            });
                        let _permit = session_permit;
                        let account = ActiveSessionAccount::open(inner_clone, generation);
                        tokio::select! {
                            biased;
                            () = stream_conn_cancel.cancelled() => {}
                            result = run_session(Box::pin(setup)) => account.finish(result),
                            _ = wait_for_shutdown(&mut stream_shutdown) => {}
                        }
                    });
                }
            }
        }
        conn_cancel.cancel();
        drop(conn);
        while streams.join_next().await.is_some() {}
    }
}

/// The connection's next stream, taken once the connection has room for
/// another that has not passed its protocol's authentication. Until then the
/// stream waits in the connection, which goes on carrying the ones it has.
///
/// Flows that waited for their node's connection open their streams on it
/// together, and the server reads them together: refused past the sixteenth,
/// as they once were, forty flows lost twenty-four. Authentication is the
/// reading of a header that comes with its stream or right behind it, so the
/// wait is a short one; a peer that sends no header keeps only its own
/// streams waiting.
async fn admit(
    conn: &mut h2::server::Connection<BoxedInboundStream, Bytes>,
    pre_auth: &Arc<Semaphore>,
) -> Option<(
    http::Request<h2::RecvStream>,
    h2::server::SendResponse<Bytes>,
    OwnedSemaphorePermit,
)> {
    let room = tokio::select! {
        biased;
        room = Arc::clone(pre_auth).acquire_owned() => room.ok()?,
        _ = std::future::poll_fn(|cx| conn.poll_closed(cx)) => return None,
    };
    let (request, respond) = conn.accept().await?.ok()?;
    Some((request, respond, room))
}

/// Runs the TCP accept loop for a multiplexed gRPC (`gun`) listener.
pub(crate) async fn run_grpc_listener(
    inner: Arc<Mutex<CoreSessionManagerInner>>,
    generation: u64,
    listener: TcpListener,
    device: NativeCoreDevice,
    quotas: ListenerQuotas,
    mut shutdown_rx: watch::Receiver<bool>,
    inbound: ComposedGrpcInbound,
) {
    let mut connections = JoinSet::new();
    let mut pause = Duration::ZERO;
    loop {
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            accepted = async {
                if !pause.is_zero() {
                    tokio::time::sleep(pause).await;
                }
                listener.accept().await
            } => {
                match accepted {
                    Ok((client, peer)) => {
                        pause = Duration::ZERO;
                        let Ok(pre_auth_permit) = Arc::clone(&quotas.pre_auth).try_acquire_owned() else {
                            continue;
                        };
                        prepare_inbound_socket(&client);
                        connections.spawn(inbound.clone().serve_connection(
                            client,
                            peer,
                            pre_auth_permit,
                            Arc::clone(&inner),
                            generation,
                            device.clone(),
                            quotas.clone(),
                            shutdown_rx.clone(),
                        ));
                    }
                    Err(error) if matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionRefused
                            | std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::WouldBlock
                    ) => {}
                    Err(error) => {
                        mark_listener_error(&inner, generation, "grpc accept", &error);
                        pause = (pause * 2).clamp(Duration::from_millis(10), Duration::from_secs(1));
                    }
                }
            }
        }
    }
    drop(listener);
    while connections.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::task::JoinHandle;

    use super::*;
    use crate::egress::EgressRuntime;
    use crate::outbound::{CarrierPolicy, Dialer, StreamCarrier};
    use crate::profile::{
        GrpcTransportOptions, NodeTlsOptions, NodeTransportOptions, RouteRule, RuleKind,
        RuntimeProfile,
    };
    use crate::protocols::socks5::Socks5Acceptor;

    const SERVICE: &str = "test-gun";

    /// A gRPC listener on loopback whose streams speak SOCKS5 and leave
    /// directly.
    struct Served {
        addr: SocketAddr,
        quotas: ListenerQuotas,
        inner: Arc<Mutex<CoreSessionManagerInner>>,
        device: NativeCoreDevice,
        shutdown: watch::Sender<bool>,
        listener: JoinHandle<()>,
    }

    async fn serve(protocol: Socks5Acceptor, quotas: ListenerQuotas) -> Served {
        let mut profile = RuntimeProfile::new("grpc-server-test");
        profile.rules = vec![RouteRule {
            kind: RuleKind::Match,
            payload: None,
            outbound: "DIRECT",
            no_resolve: true,
        }]
        .into();
        let device = NativeCoreDevice::compile(&profile);
        let inner = Arc::new(Mutex::new(CoreSessionManagerInner::default()));
        {
            let mut guard = inner.lock().unwrap();
            guard.generation = 1;
            guard.status.state = crate::status::NativeCoreState::Running;
        }
        let (shutdown, shutdown_rx) = watch::channel(false);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let inbound = ComposedGrpcInbound {
            security: GrpcServerSecurity::Plain,
            grpc: GrpcServerConfig::new(Some(SERVICE)).unwrap(),
            protocol: Arc::new(protocol),
        };
        let listener = tokio::spawn(run_grpc_listener(
            Arc::clone(&inner),
            1,
            listener,
            device.clone(),
            quotas.clone(),
            shutdown_rx,
            inbound,
        ));
        Served {
            addr,
            quotas,
            inner,
            device,
            shutdown,
            listener,
        }
    }

    impl Served {
        /// The node a client reaches it as.
        fn carrier(&self) -> StreamCarrier {
            StreamCarrier::new(
                self.addr.ip().to_string(),
                self.addr.port(),
                Dialer::default(),
                false,
                &NodeTlsOptions::default(),
                &NodeTransportOptions::Grpc(GrpcTransportOptions {
                    service_name: Some(SERVICE.into()),
                }),
                None,
                CarrierPolicy {
                    label: "test",
                    require_tls: false,
                    default_tcp_alpn: &[],
                    spliceable_tls: false,
                },
            )
            .unwrap()
        }

        /// An HTTP/2 connection to it whose streams the test opens itself.
        async fn connect(&self) -> (h2::client::SendRequest<Bytes>, JoinHandle<()>) {
            let tcp = TcpStream::connect(self.addr).await.unwrap();
            let (client, conn) = h2::client::handshake(tcp).await.unwrap();
            let driver = tokio::spawn(async move {
                let _ = conn.await;
            });
            (client, driver)
        }

        async fn stop(self) {
            let _ = self.shutdown.send(true);
            self.listener.await.unwrap();
            self.device.close();
        }
    }

    fn gun_request() -> http::Request<()> {
        http::Request::builder()
            .method(Method::POST)
            .uri(format!("http://localhost/{SERVICE}/Tun"))
            .header("content-type", "application/grpc")
            .body(())
            .unwrap()
    }

    async fn echo_server() -> SocketAddr {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0_u8; 1024];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        addr
    }

    /// A SOCKS5 greeting that offers no authentication, and a CONNECT to `to`.
    fn socks_connect(to: SocketAddr) -> Vec<u8> {
        let mut request = vec![0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x01];
        if let SocketAddr::V4(v4) = to {
            request.extend_from_slice(&v4.ip().octets());
        }
        request.extend_from_slice(&to.port().to_be_bytes());
        request
    }

    /// One flow through the node to the echo server `request` names: its word
    /// comes back.
    async fn echoed(
        carrier: &StreamCarrier,
        egress: &EgressRuntime,
        request: &[u8],
        word: &[u8],
    ) -> Result<(), String> {
        let failed = |error: std::io::Error| error.to_string();
        let mut stream = carrier
            .dial_stream(egress, request, false)
            .await
            .map_err(|error| error.to_string())?;
        let mut reply = [0_u8; 12];
        stream.read_exact(&mut reply).await.map_err(failed)?;
        if reply[..4] != [0x05, 0x00, 0x05, 0x00] {
            return Err(format!("SOCKS5 reply {reply:?}"));
        }
        stream.write_all(word).await.map_err(failed)?;
        stream.flush().await.map_err(failed)?;
        let mut back = vec![0_u8; word.len()];
        stream.read_exact(&mut back).await.map_err(failed)?;
        if back == word {
            Ok(())
        } else {
            Err("another flow's bytes came back".to_owned())
        }
    }

    #[tokio::test]
    async fn grpc_listener_multiplexes_streams_through_core_dispatch() {
        let echo = echo_server().await;
        let served = serve(
            Socks5Acceptor::new(),
            ListenerQuotas::new(16, Arc::new(Semaphore::new(64)), 8, 16),
        )
        .await;
        let carrier = served.carrier();
        let egress = EgressRuntime::default();
        let request = socks_connect(echo);

        // Two flows, one after the other, over the same HTTP/2 connection.
        for word in [b"grpc-mux-1".as_slice(), b"grpc-mux-2".as_slice()] {
            echoed(&carrier, &egress, &request, word).await.unwrap();
        }

        served.stop().await;
    }

    #[tokio::test]
    async fn unauthenticated_h2_streams_do_not_consume_authenticated_session_quota() {
        use crate::protocols::auth::ProxyUserTable;

        let echo_addr = echo_server().await;
        let users = Arc::new(
            ProxyUserTable::from_users(&[("alice".to_string(), "secret".to_string())]).unwrap(),
        );
        // One authenticated session, four streams before their authentication,
        // four HTTP/2 connections.
        let served = serve(
            Socks5Acceptor::configured(Some(users), false),
            ListenerQuotas::new(4, Arc::new(Semaphore::new(1)), 2, 4),
        )
        .await;

        // Two streams that send nothing of their protocol hold `pre_auth`
        // places, not the one authenticated session.
        let (mut client, _driver) = served.connect().await;
        let mut stalled = Vec::new();
        for _ in 0..2 {
            let (response, send) = client.send_request(gun_request(), false).unwrap();
            assert_eq!(response.await.unwrap().status(), StatusCode::OK);
            stalled.push(send);
        }
        assert_eq!(served.quotas.authenticated.available_permits(), 1);
        assert_eq!(served.inner.lock().unwrap().status.active_sessions, 0);

        // Meanwhile a client with the credentials gets the session.
        let carrier = served.carrier();
        let egress = EgressRuntime::default();
        // RFC 1929 SOCKS5 greeting + username/password ("alice" / "secret") + CONNECT
        let mut req = vec![
            0x05, 0x01, 0x02, // greeting: username/password
            0x01, 0x05, b'a', b'l', b'i', b'c', b'e', 0x06, b's', b'e', b'c', b'r', b'e', b't',
            0x05, 0x01, 0x00, 0x01, // CONNECT IPv4
        ];
        if let SocketAddr::V4(v4) = echo_addr {
            req.extend_from_slice(&v4.ip().octets());
        }
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        let mut authed = carrier.dial_stream(&egress, &req, false).await.unwrap();
        let mut reply = [0_u8; 14]; // 2 greeting + 2 auth + 10 connect reply
        authed.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..6], &[0x05, 0x02, 0x01, 0x00, 0x05, 0x00]);
        authed.write_all(b"ok").await.unwrap();
        authed.flush().await.unwrap();
        let mut echoed = [0_u8; 2];
        authed.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ok");

        drop(authed);
        drop(stalled);
        served.stop().await;
    }

    /// Flows that waited for their node's connection open their streams on it
    /// together. The connection lets sixteen at a time through their
    /// protocol's authentication, and the rest wait their turn: answered 503
    /// instead, as they once were, 24 of these 40 flows were lost.
    #[tokio::test]
    async fn streams_that_come_together_all_get_through() {
        let echo = echo_server().await;
        let served = serve(
            Socks5Acceptor::new(),
            ListenerQuotas::new(64, Arc::new(Semaphore::new(64)), 8, 16),
        )
        .await;
        let carrier = Arc::new(served.carrier());
        let egress = EgressRuntime::default();
        let request = socks_connect(echo);

        let flows: Vec<_> = (0..40)
            .map(|flow| {
                let (carrier, egress, request) =
                    (Arc::clone(&carrier), egress.clone(), request.clone());
                let word = format!("flow-{flow}");
                tokio::spawn(
                    async move { echoed(&carrier, &egress, &request, word.as_bytes()).await },
                )
            })
            .collect();
        let mut lost = Vec::new();
        for flow in flows {
            lost.extend(flow.await.unwrap().err());
        }
        assert!(
            lost.is_empty(),
            "{} of 40 flows lost: {:?}",
            lost.len(),
            lost.first()
        );

        served.stop().await;
    }

    /// However many streams one connection opens, `H2_MAX_CONN_PRE_AUTH_STREAMS`
    /// of them are before their authentication at a time and hold a place of
    /// the listener's; the rest wait for one of those to finish. When the
    /// connection goes, its streams go with it at once and do not keep their
    /// places for the ten seconds an authentication may take.
    #[tokio::test]
    async fn streams_past_the_sixteenth_wait_and_all_go_with_their_connection() {
        let served = serve(
            Socks5Acceptor::new(),
            ListenerQuotas::new(64, Arc::new(Semaphore::new(64)), 4, 8),
        )
        .await;
        let (mut client, driver) = served.connect().await;

        // None of them says anything of its protocol.
        let mut opened = Vec::new();
        for _ in 0..H2_MAX_CONN_PRE_AUTH_STREAMS + 8 {
            opened.push(client.send_request(gun_request(), false).unwrap());
        }
        let mut waiting = opened.split_off(H2_MAX_CONN_PRE_AUTH_STREAMS);
        let mut held = Vec::new();
        for (response, send) in opened {
            assert_eq!(response.await.unwrap().status(), StatusCode::OK);
            held.push(send);
        }
        assert_eq!(
            served.quotas.pre_auth.available_permits(),
            64 - H2_MAX_CONN_PRE_AUTH_STREAMS
        );

        // One of the sixteen ends, and the first that waited takes its place.
        held.remove(0).send_data(Bytes::new(), true).unwrap();
        let (response, send) = waiting.remove(0);
        let response = timeout(Duration::from_secs(5), response)
            .await
            .expect("a stream that waited is taken when another finishes")
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        held.push(send);
        assert_eq!(
            served.quotas.pre_auth.available_permits(),
            64 - H2_MAX_CONN_PRE_AUTH_STREAMS
        );

        // The client goes without closing a stream.
        drop((held, waiting, client));
        driver.abort();
        timeout(Duration::from_secs(1), async {
            while served.quotas.pre_auth.available_permits() < 64 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("a connection that goes frees its streams' places at once");

        served.stop().await;
    }

    /// Requests for another path do not put off the ten seconds an HTTP/2
    /// connection has for its first authenticated stream.
    #[tokio::test]
    async fn unauthenticated_h2_cannot_renew_deadline_via_404_requests() {
        let served = serve(
            Socks5Acceptor::new(),
            ListenerQuotas::new(8, Arc::new(Semaphore::new(8)), 2, 1),
        )
        .await;
        let (mut client, _driver) = served.connect().await;
        timeout(Duration::from_secs(2), async {
            while served.quotas.h2_connections.available_permits() == 1 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("server accepts H2 connection");

        // A request for another path at four seconds and at eight. The clock
        // is paused only around each jump, so that a wait on the loopback
        // socket never lets the paused clock advance by itself.
        for _ in 0..2 {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(4)).await;
            tokio::time::resume();
            let request = http::Request::builder()
                .method(Method::GET)
                .uri("http://localhost/wrong-path")
                .body(())
                .unwrap();
            let (response, _) = client.send_request(request, true).unwrap();
            assert_eq!(response.await.unwrap().status(), StatusCode::NOT_FOUND);
        }

        // Past ten seconds, three after the second request: the connection is
        // closed and its place among the HTTP/2 connections is free.
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(3)).await;
        tokio::time::resume();
        timeout(Duration::from_secs(2), async {
            while served.quotas.h2_connections.available_permits() == 0 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("unauthenticated H2 connection must expire at original 10s deadline");
        assert_eq!(served.quotas.h2_connections.available_permits(), 1);

        served.stop().await;
    }
}
