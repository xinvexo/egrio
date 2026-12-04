//! The Trojan connector-to-acceptor loopback gate: the real client and server
//! halves dial each other in-process over TLS, WebSocket, gRPC (`gun`), and
//! REALITY, and payloads ride byte-exact through `ComposedStreamInbound` /
//! `TrojanProtocolAcceptor` into the unmodified `dispatch_accepted_stream` and
//! `dispatch_accepted_datagrams` pipelines.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{sleep, timeout, Duration};

use crate::certificate::server_config_from_pem;
use crate::egress::NativeCoreEgressConfig;
use crate::inbound::acceptor::{InboundAcceptor, InboundSession};
use crate::inbound::carrier::{ComposedStreamInbound, ServerStreamSecurity, WsServerConfig};
use crate::inbound::dispatch::{dispatch_accepted_datagrams, dispatch_accepted_stream};
use crate::inbound::listener::RealityServerConfig;
use crate::outbound::{Dialer, OutboundConnector};
use crate::profile::{
    GrpcTransportOptions, NodeTlsOptions, NodeTransportOptions, ProxyNode, RealityNodeOptions,
    RouteRule, RuleKind, RuntimeProfile, TrojanNodeOptions, WsTransportOptions,
};
use crate::protocols::trojan::acceptor::{TrojanProtocolAcceptor, TrojanUserTable};
use crate::protocols::trojan::connector::TrojanConnector;
use crate::runtime::NativeCoreRuntime;
use crate::target::ConnectTarget;
use crate::test_support::{self_signed_pem, spawn_tcp_echo, spawn_udp_echo};
use crate::tls::reality_server::RealityServer;

const GATE_USER: &str = "alice";
pub(crate) const GATE_PASSWORD: &str = "s3cr3t-preshared-key";
pub(crate) const GATE_SNI: &str = "localhost";

pub(crate) fn match_direct_runtime() -> NativeCoreRuntime {
    let mut profile = RuntimeProfile::new("trojan-gate");
    profile.rules = vec![RouteRule {
        kind: RuleKind::Match,
        payload: None,
        outbound: "DIRECT",
        no_resolve: false,
    }]
    .into();
    NativeCoreRuntime::compile_with_egress_and_capture(
        &profile,
        NativeCoreEgressConfig::default(),
        crate::capture::NativeCoreCaptureConfig::default(),
    )
}

pub(crate) fn gate_acceptor() -> ComposedStreamInbound {
    gate_acceptor_with_counter().0
}

fn gate_acceptor_with_counter() -> (ComposedStreamInbound, Arc<AtomicU64>) {
    let (cert_pem, key_pem) = self_signed_pem();
    let tls = server_config_from_pem(cert_pem.as_bytes(), key_pem.as_bytes(), &[])
        .expect("server config builds");
    let users = TrojanUserTable::new()
        .with_user(GATE_USER, GATE_PASSWORD)
        .unwrap();
    let auth_failures = Arc::new(AtomicU64::new(0));
    let protocol = Arc::new(TrojanProtocolAcceptor::new(
        users,
        Arc::clone(&auth_failures),
    ));
    let inbound = ComposedStreamInbound::new(
        ServerStreamSecurity::Tls(tokio_rustls::TlsAcceptor::from(tls)),
        None,
        protocol,
    );
    (inbound, auth_failures)
}

fn gate_connector(server: SocketAddr, password: &str) -> TrojanConnector {
    TrojanConnector::new(
        server.ip().to_string(),
        server.port(),
        Dialer::default(),
        &TrojanNodeOptions {
            password: password.into(),
            udp: true,
            tls: NodeTlsOptions {
                server_name: Some(GATE_SNI.into()),
                insecure: true,
                alpn: None,
            },
            ..Default::default()
        },
    )
}

fn udp_target(addr: SocketAddr) -> ConnectTarget {
    ConnectTarget {
        host: addr.ip().to_string().into(),
        port: addr.port(),
    }
}

async fn dispatch_session(
    runtime: &NativeCoreRuntime,
    source: Option<SocketAddr>,
    session: InboundSession,
) {
    match session {
        InboundSession::Stream(accepted) => {
            let _ = dispatch_accepted_stream(runtime, source, accepted).await;
        }
        InboundSession::Datagrams(face) => {
            let device = runtime.clone().into_device_or_ephemeral();
            let _ = dispatch_accepted_datagrams(&device, source, None, face).await;
        }
        InboundSession::Camouflage(relay) => {
            relay.run(runtime.egress()).await;
        }
    }
}

/// Accepts Trojan connections through the production [`ComposedStreamInbound`]
/// and drives whichever session arm each yields through the unmodified
/// dispatcher.
pub(crate) async fn spawn_trojan_server(
    runtime: NativeCoreRuntime,
    inbound: ComposedStreamInbound,
) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind trojan server");
    let addr = listener.local_addr().expect("trojan server addr");
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let runtime = runtime.clone();
            let inbound = inbound.clone();
            let source = client.peer_addr().ok();
            tokio::spawn(async move {
                if let Ok(session) = inbound.accept(client).await {
                    dispatch_session(&runtime, source, session).await;
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn trojan_connector_and_acceptor_relay_through_the_unmodified_dispatcher() {
    let echo_addr = spawn_tcp_echo().await;
    let server_runtime = match_direct_runtime();
    let (inbound, auth_failures) = gate_acceptor_with_counter();
    let server_addr = spawn_trojan_server(server_runtime.clone(), inbound).await;

    let connector = gate_connector(server_addr, GATE_PASSWORD);
    let echo_target = ConnectTarget {
        host: echo_addr.ip().to_string().into(),
        port: echo_addr.port(),
    };
    let client_runtime = match_direct_runtime();
    let mut stream = timeout(
        Duration::from_secs(5),
        connector.connect_stream(client_runtime.egress(), &echo_target, b""),
    )
    .await
    .expect("trojan dial timeout")
    .expect("trojan dial");

    let payload = b"ping-through-the-trojan-pipeline";
    stream.write_all(payload).await.expect("write payload");
    let mut echoed = vec![0_u8; payload.len()];
    timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
        .await
        .expect("echo timeout")
        .expect("echo read");
    assert_eq!(&echoed, payload, "payload survived the TLS pipeline");

    let mut authenticated_user = None;
    for _ in 0..50 {
        if let Some(snapshot) = server_runtime
            .session_registry()
            .snapshot()
            .into_iter()
            .find(|snapshot| snapshot.inbound == "trojan")
        {
            authenticated_user = snapshot.user;
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(authenticated_user.as_deref(), Some(GATE_USER));
    assert_eq!(
        auth_failures.load(Ordering::Relaxed),
        0,
        "a good handshake never fails auth"
    );
}

#[tokio::test]
async fn trojan_relays_a_multi_chunk_payload_byte_exact() {
    let echo_addr = spawn_tcp_echo().await;
    let server_runtime = match_direct_runtime();
    let server_addr = spawn_trojan_server(server_runtime, gate_acceptor()).await;

    let connector = gate_connector(server_addr, GATE_PASSWORD);
    let echo_target = ConnectTarget {
        host: echo_addr.ip().to_string().into(),
        port: echo_addr.port(),
    };
    let client_runtime = match_direct_runtime();
    let stream = timeout(
        Duration::from_secs(5),
        connector.connect_stream(client_runtime.egress(), &echo_target, b""),
    )
    .await
    .expect("trojan dial timeout")
    .expect("trojan dial");

    let payload: Vec<u8> = (0..200_000_u32).map(|byte| byte as u8).collect();
    let expected = payload.clone();
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let writer = tokio::spawn(async move {
        write_half.write_all(&payload).await.expect("write payload");
        write_half.shutdown().await.expect("shutdown write half");
    });

    let mut echoed = vec![0_u8; expected.len()];
    timeout(Duration::from_secs(10), read_half.read_exact(&mut echoed))
        .await
        .expect("echo timeout")
        .expect("echo read");
    writer.await.expect("writer task");

    assert_eq!(echoed, expected, "multi-chunk payload survived byte-exact");
}

#[tokio::test]
async fn trojan_udp_associate_relays_datagrams_through_the_unmodified_dispatcher() {
    let echo_a = spawn_udp_echo().await;
    let echo_b = spawn_udp_echo().await;
    let server_runtime = match_direct_runtime();
    let (inbound, auth_failures) = gate_acceptor_with_counter();
    let server_addr = spawn_trojan_server(server_runtime.clone(), inbound).await;

    let connector = gate_connector(server_addr, GATE_PASSWORD);
    let client_runtime = match_direct_runtime();
    let transport = timeout(
        Duration::from_secs(5),
        connector.connect_datagram(client_runtime.egress(), &udp_target(echo_a)),
    )
    .await
    .expect("trojan associate timeout")
    .expect("trojan associate");
    let mut receiver = transport.receiver;

    for (echo_addr, payload) in [
        (echo_a, b"trojan-udp-to-a".as_slice()),
        (echo_b, b"trojan-udp-to-b".as_slice()),
    ] {
        let target = udp_target(echo_addr);
        timeout(
            Duration::from_secs(5),
            transport.sender.send(&target, payload),
        )
        .await
        .expect("send timeout")
        .expect("send frame");

        let (origin, echoed) = timeout(Duration::from_secs(5), receiver.recv())
            .await
            .expect("echo timeout")
            .expect("echo frame")
            .expect("one echoed datagram");
        assert_eq!(origin, target, "the reply is tagged with its origin");
        assert_eq!(echoed, payload, "payload survived the framed TLS tunnel");
    }

    let sessions = server_runtime.udp_sessions().snapshot_for_test();
    assert_eq!(sessions.len(), 1, "one associate is one EIM session");
    assert_eq!(sessions[0].key.user.as_deref(), Some(GATE_USER));
    assert_eq!(sessions[0].inbound, "trojan");
    assert_eq!(
        auth_failures.load(Ordering::Relaxed),
        0,
        "a good associate never fails auth"
    );
}

#[tokio::test]
async fn trojan_acceptor_counts_and_bounds_a_wrong_password_request() {
    let echo_addr = spawn_tcp_echo().await;
    let server_runtime = match_direct_runtime();
    let (inbound, auth_failures) = gate_acceptor_with_counter();
    let server_addr = spawn_trojan_server(server_runtime.clone(), inbound).await;

    let connector = gate_connector(server_addr, "not-the-preshared-key");
    let echo_target = ConnectTarget {
        host: echo_addr.ip().to_string().into(),
        port: echo_addr.port(),
    };
    let client_runtime = match_direct_runtime();
    let mut stream = timeout(
        Duration::from_secs(5),
        connector.connect_stream(client_runtime.egress(), &echo_target, b""),
    )
    .await
    .expect("trojan dial timeout")
    .expect("trojan dial writes the preamble");
    let _ = stream.write_all(b"payload-that-never-arrives").await;

    let mut failures = 0;
    for _ in 0..250 {
        failures = auth_failures.load(Ordering::Relaxed);
        if failures >= 1 {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(failures, 1, "the wrong-password request was counted once");
    assert!(
        !authenticated_any(&server_runtime),
        "a rejected request never reaches the dispatcher"
    );
}

fn authenticated_any(runtime: &NativeCoreRuntime) -> bool {
    runtime
        .session_registry()
        .snapshot()
        .iter()
        .any(|snapshot| snapshot.inbound == "trojan")
}

async fn targets_seen(runtime: &NativeCoreRuntime) -> Vec<String> {
    for _ in 0..50 {
        let targets: Vec<String> = runtime
            .session_registry()
            .snapshot()
            .into_iter()
            .filter(|snapshot| snapshot.inbound == "trojan")
            .map(|snapshot| snapshot.target.to_string())
            .collect();
        if !targets.is_empty() {
            return targets;
        }
        sleep(Duration::from_millis(20)).await;
    }
    Vec::new()
}

#[tokio::test]
async fn a_chained_trojan_node_relays_through_its_dialer_proxy() {
    let echo_addr = spawn_tcp_echo().await;
    let udp_echo = spawn_udp_echo().await;
    let hop_runtime = match_direct_runtime();
    let hop_addr = spawn_trojan_server(hop_runtime.clone(), gate_acceptor()).await;
    let exit_runtime = match_direct_runtime();
    let exit_addr = spawn_trojan_server(exit_runtime.clone(), gate_acceptor()).await;
    let node = |name: &str, server: SocketAddr, via: Option<&str>| {
        ProxyNode::trojan(
            name,
            name,
            server.ip().to_string(),
            server.port(),
            TrojanNodeOptions {
                password: GATE_PASSWORD.into(),
                udp: false,
                tls: NodeTlsOptions {
                    server_name: Some(GATE_SNI.into()),
                    insecure: true,
                    alpn: None,
                },
                ..Default::default()
            },
        )
        .with_optional_dialer_proxy(via.map(str::to_owned))
    };
    let mut profile = RuntimeProfile::new("trojan-chain");
    profile.proxies = vec![
        node("hop", hop_addr, None),
        node("exit", exit_addr, Some("hop")),
    ];
    let client = NativeCoreRuntime::compile(&profile);
    let echo_target = ConnectTarget {
        host: echo_addr.ip().to_string().into(),
        port: echo_addr.port(),
    };

    for payload in [
        b"first-through-two-trojan-hops",
        b"again-through-two-trojan-hops",
    ] {
        let (mut stream, _) = timeout(
            Duration::from_secs(5),
            crate::runtime::open_outbound_connection(&client, &echo_target, "exit", b""),
        )
        .await
        .expect("chained dial timeout")
        .expect("chained dial");
        stream.write_all(payload).await.expect("write payload");
        let mut echoed = vec![0_u8; payload.len()];
        timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
            .await
            .expect("echo timeout")
            .expect("echo read");
        assert_eq!(&echoed, payload);
    }
    let hop_targets = targets_seen(&hop_runtime).await;
    assert!(!hop_targets.is_empty());
    assert!(
        hop_targets
            .iter()
            .all(|target| *target == exit_addr.to_string()),
        "{hop_targets:?}"
    );
    assert!(targets_seen(&exit_runtime)
        .await
        .iter()
        .all(|target| *target == echo_addr.to_string()));

    let exit = client
        .resolve_outbound("exit", &udp_target(udp_echo))
        .expect("exit");
    let transport = timeout(
        Duration::from_secs(5),
        exit.connector
            .connect_datagram(client.egress(), &udp_target(udp_echo)),
    )
    .await
    .expect("chained associate timeout")
    .expect("chained associate");
    let mut receiver = transport.receiver;
    transport
        .sender
        .send(&udp_target(udp_echo), b"datagram-through-two-hops")
        .await
        .expect("send frame");
    let (origin, echoed) = timeout(Duration::from_secs(5), receiver.recv())
        .await
        .expect("echo timeout")
        .expect("echo frame")
        .expect("one echoed datagram");
    assert_eq!(origin, udp_target(udp_echo));
    assert_eq!(echoed, b"datagram-through-two-hops");
    assert_eq!(exit_runtime.udp_sessions().snapshot_for_test().len(), 1);
    assert!(hop_runtime.udp_sessions().snapshot_for_test().is_empty());
}

/// Trojan over WebSocket (with `?ed=2048` early-data header and custom `Host`)
/// relays both TCP streams and UDP associate datagrams end to end through
/// `ComposedStreamInbound` + `TrojanProtocolAcceptor`.
#[tokio::test]
async fn trojan_over_websocket_relays_tcp_early_data_and_udp() {
    let tcp_echo = spawn_tcp_echo().await;
    let udp_echo = spawn_udp_echo().await;

    let (cert_pem, key_pem) = self_signed_pem();
    let tls = server_config_from_pem(cert_pem.as_bytes(), key_pem.as_bytes(), &[b"http/1.1"])
        .expect("ws server tls config");
    let inbound = ComposedStreamInbound::new(
        ServerStreamSecurity::Tls(tokio_rustls::TlsAcceptor::from(tls)),
        Some(WsServerConfig::new(Some("/trojan-ws"), None).unwrap()),
        Arc::new(TrojanProtocolAcceptor::new(
            TrojanUserTable::new()
                .with_user(GATE_USER, GATE_PASSWORD)
                .unwrap(),
            Arc::new(AtomicU64::new(0)),
        )),
    );
    let server_addr = spawn_trojan_server(match_direct_runtime(), inbound).await;

    let connector = TrojanConnector::new(
        server_addr.ip().to_string(),
        server_addr.port(),
        Dialer::default(),
        &TrojanNodeOptions {
            password: GATE_PASSWORD.into(),
            udp: true,
            tls: NodeTlsOptions {
                server_name: Some(GATE_SNI.into()),
                insecure: true,
                alpn: None,
            },
            transport: NodeTransportOptions::Ws(WsTransportOptions {
                path: Some("/trojan-ws?ed=2048".into()),
                headers: vec![("Host".into(), "ws-front.example".into())],
                max_early_data: None,
                early_data_header_name: None,
            }),
            reality: None,
        },
    );

    let egress = crate::egress::EgressRuntime::default();
    let target = ConnectTarget {
        host: tcp_echo.ip().to_string().into(),
        port: tcp_echo.port(),
    };
    let mut stream = timeout(
        Duration::from_secs(5),
        connector.connect_stream(&egress, &target, b"early-flight-over-ws-"),
    )
    .await
    .expect("ws tcp dial timeout")
    .expect("ws tcp dial");
    stream
        .write_all(b"and-post-upgrade-bytes")
        .await
        .expect("write ws");
    stream.flush().await.expect("flush ws");

    let expected = b"early-flight-over-ws-and-post-upgrade-bytes";
    let mut received = vec![0_u8; expected.len()];
    timeout(Duration::from_secs(5), stream.read_exact(&mut received))
        .await
        .expect("ws tcp read timeout")
        .expect("ws tcp read");
    assert_eq!(&received, expected);

    let transport = timeout(
        Duration::from_secs(5),
        connector.connect_datagram(&egress, &udp_target(udp_echo)),
    )
    .await
    .expect("ws udp dial timeout")
    .expect("ws udp dial");
    let mut receiver = transport.receiver;
    transport
        .sender
        .send(&udp_target(udp_echo), b"trojan-ws-udp-datagram")
        .await
        .expect("send udp over ws");
    let (origin, echoed) = timeout(Duration::from_secs(5), receiver.recv())
        .await
        .expect("ws udp recv timeout")
        .expect("ws udp recv")
        .expect("one udp reply");
    assert_eq!(origin, udp_target(udp_echo));
    assert_eq!(echoed, b"trojan-ws-udp-datagram");
}

/// Spawns an HTTP/2 gRPC (`gun`) listener delegating each stream directly to
/// [`TrojanProtocolAcceptor`] and the Core dispatcher.
async fn spawn_trojan_grpc_server(expected_path: &'static str) -> SocketAddr {
    use crate::outbound::grpc_test::ServerGrpcStream;

    let (cert_pem, key_pem) = self_signed_pem();
    let tls = server_config_from_pem(cert_pem.as_bytes(), key_pem.as_bytes(), &[b"h2"])
        .expect("grpc server tls config");
    let tls_acceptor = tokio_rustls::TlsAcceptor::from(tls);
    let protocol = Arc::new(TrojanProtocolAcceptor::new(
        TrojanUserTable::new()
            .with_user(GATE_USER, GATE_PASSWORD)
            .unwrap(),
        Arc::new(AtomicU64::new(0)),
    ));
    let runtime = match_direct_runtime();

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind trojan grpc server");
    let addr = listener.local_addr().expect("trojan grpc addr");
    tokio::spawn(async move {
        while let Ok((tcp, peer)) = listener.accept().await {
            let tls_acceptor = tls_acceptor.clone();
            let protocol = Arc::clone(&protocol);
            let runtime = runtime.clone();
            tokio::spawn(async move {
                let Ok(tls_stream) = crate::tls::ServerTlsStream::accept(&tls_acceptor, tcp).await
                else {
                    return;
                };
                let Ok(mut conn) = h2::server::handshake(tls_stream).await else {
                    return;
                };
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    assert_eq!(req.uri().path(), expected_path);
                    let protocol = Arc::clone(&protocol);
                    let runtime = runtime.clone();
                    tokio::spawn(async move {
                        let response = http::Response::builder()
                            .status(http::StatusCode::OK)
                            .header("content-type", "application/grpc")
                            .body(())
                            .unwrap();
                        let Ok(send) = respond.send_response(response, false) else {
                            return;
                        };
                        let stream = ServerGrpcStream::new(req.into_body(), send);
                        if let Ok(session) = protocol.accept(Box::new(stream)).await {
                            dispatch_session(&runtime, Some(peer), session).await;
                        }
                    });
                }
            });
        }
    });
    addr
}

/// Trojan over gRPC (`gun`) relays both TCP streams and UDP associate
/// datagrams over one shared HTTP/2 TLS connection through `StreamCarrier`.
#[tokio::test]
async fn trojan_over_grpc_relays_tcp_and_udp_over_shared_h2() {
    let tcp_echo = spawn_tcp_echo().await;
    let udp_echo = spawn_udp_echo().await;
    let server_addr = spawn_trojan_grpc_server("/trojan-gun/Tun").await;

    let connector = TrojanConnector::new(
        server_addr.ip().to_string(),
        server_addr.port(),
        Dialer::default(),
        &TrojanNodeOptions {
            password: GATE_PASSWORD.into(),
            udp: true,
            tls: NodeTlsOptions {
                server_name: Some(GATE_SNI.into()),
                insecure: true,
                alpn: None,
            },
            transport: NodeTransportOptions::Grpc(GrpcTransportOptions {
                service_name: Some("trojan-gun".into()),
            }),
            reality: None,
        },
    );

    let egress = crate::egress::EgressRuntime::default();
    let target = ConnectTarget {
        host: tcp_echo.ip().to_string().into(),
        port: tcp_echo.port(),
    };
    let mut stream = timeout(
        Duration::from_secs(5),
        connector.connect_stream(&egress, &target, b"early-over-grpc-"),
    )
    .await
    .expect("grpc tcp dial timeout")
    .expect("grpc tcp dial");
    stream
        .write_all(b"and-subsequent-grpc-bytes")
        .await
        .expect("write grpc");
    stream.flush().await.expect("flush grpc");

    let expected = b"early-over-grpc-and-subsequent-grpc-bytes";
    let mut received = vec![0_u8; expected.len()];
    timeout(Duration::from_secs(5), stream.read_exact(&mut received))
        .await
        .expect("grpc tcp read timeout")
        .expect("grpc tcp read");
    assert_eq!(&received, expected);

    let transport = timeout(
        Duration::from_secs(5),
        connector.connect_datagram(&egress, &udp_target(udp_echo)),
    )
    .await
    .expect("grpc udp dial timeout")
    .expect("grpc udp dial");
    let mut receiver = transport.receiver;
    transport
        .sender
        .send(&udp_target(udp_echo), b"trojan-grpc-udp-datagram")
        .await
        .expect("send udp over grpc");
    let (origin, echoed) = timeout(Duration::from_secs(5), receiver.recv())
        .await
        .expect("grpc udp recv timeout")
        .expect("grpc udp recv")
        .expect("one udp reply");
    assert_eq!(origin, udp_target(udp_echo));
    assert_eq!(echoed, b"trojan-grpc-udp-datagram");
    assert!(connector.carrier_runtime().is_some());
}

/// Trojan over REALITY relays both TCP and UDP through `ComposedStreamInbound`
/// + `RealityServer` + `TrojanProtocolAcceptor`, and rejects wrong REALITY
/// credentials at `HopAuth`.
#[tokio::test]
async fn trojan_over_reality_relays_tcp_and_udp_and_classifies_auth_failure() {
    let tcp_echo = spawn_tcp_echo().await;
    let udp_echo = spawn_udp_echo().await;

    let (cert_pem, key_pem) = self_signed_pem();
    let decoy_tls = server_config_from_pem(cert_pem.as_bytes(), key_pem.as_bytes(), &[b"h2"])
        .expect("decoy tls config");
    let decoy_acceptor = tokio_rustls::TlsAcceptor::from(decoy_tls);
    let decoy_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let decoy_addr = decoy_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = decoy_listener.accept().await {
            let decoy_acceptor = decoy_acceptor.clone();
            tokio::spawn(async move {
                let _ = decoy_acceptor.accept(tcp).await;
            });
        }
    });

    let (priv_b64, pub_b64) = RealityServerConfig::generate_keypair();
    let reality = RealityServer::new(
        &RealityServerConfig {
            dest: decoy_addr.to_string(),
            server_names: vec![GATE_SNI.into()],
            private_key: priv_b64,
            short_ids: vec!["1234".into()],
            max_time_diff_secs: Some(120),
        },
        vec![b"h2".to_vec()],
    )
    .expect("reality server");
    let inbound = ComposedStreamInbound::new(
        ServerStreamSecurity::Reality(Arc::new(reality)),
        None,
        Arc::new(TrojanProtocolAcceptor::new(
            TrojanUserTable::new()
                .with_user(GATE_USER, GATE_PASSWORD)
                .unwrap(),
            Arc::new(AtomicU64::new(0)),
        )),
    );
    let server_addr = spawn_trojan_server(match_direct_runtime(), inbound).await;

    let egress = crate::egress::EgressRuntime::default();
    let connector = TrojanConnector::new(
        server_addr.ip().to_string(),
        server_addr.port(),
        Dialer::default(),
        &TrojanNodeOptions {
            password: GATE_PASSWORD.into(),
            udp: true,
            tls: NodeTlsOptions {
                server_name: Some(GATE_SNI.into()),
                insecure: false,
                alpn: None,
            },
            transport: NodeTransportOptions::Tcp,
            reality: Some(RealityNodeOptions {
                public_key: pub_b64.clone(),
                short_id: Some("1234".into()),
                spider_x: None,
            }),
        },
    );

    let target = ConnectTarget {
        host: tcp_echo.ip().to_string().into(),
        port: tcp_echo.port(),
    };
    let mut stream = timeout(
        Duration::from_secs(5),
        connector.connect_stream(&egress, &target, b"trojan-reality-tcp"),
    )
    .await
    .unwrap()
    .expect("trojan reality tcp");
    let mut received = [0_u8; 18];
    timeout(Duration::from_secs(5), stream.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&received, b"trojan-reality-tcp");

    let mut datagrams = connector
        .connect_datagram(&egress, &udp_target(udp_echo))
        .await
        .expect("trojan reality udp");
    datagrams
        .sender
        .send(&udp_target(udp_echo), b"trojan-reality-udp")
        .await
        .unwrap();
    let (origin, reply) = timeout(Duration::from_secs(5), datagrams.receiver.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(origin, udp_target(udp_echo));
    assert_eq!(reply, b"trojan-reality-udp");

    // Wrong short-id fails at HopAuth even when skip-cert-verify is set.
    let bad = TrojanConnector::new(
        server_addr.ip().to_string(),
        server_addr.port(),
        Dialer::default(),
        &TrojanNodeOptions {
            password: GATE_PASSWORD.into(),
            udp: false,
            tls: NodeTlsOptions {
                server_name: Some(GATE_SNI.into()),
                insecure: true,
                alpn: None,
            },
            transport: NodeTransportOptions::Tcp,
            reality: Some(RealityNodeOptions {
                public_key: pub_b64,
                short_id: Some("9999".into()),
                spider_x: None,
            }),
        },
    );
    let err = match bad.connect_stream(&egress, &target, b"nope").await {
        Ok(_) => panic!("wrong short-id must fail"),
        Err(error) => error,
    };
    assert_eq!(err.stage, crate::outbound::OutboundStage::HopAuth);
}
