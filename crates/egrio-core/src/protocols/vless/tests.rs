//! Loopback integration tests for VLESS v0 over Plain TCP, TLS, WebSocket
//! (with `?ed=` early data), gRPC (shared HTTP/2), XUDP full-cone relay, and
//! `dialer-proxy` chaining.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{timeout, Duration};
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

use crate::capture::NativeCoreCaptureConfig;
use crate::egress::{EgressRuntime, NativeCoreEgressConfig};
use crate::outbound::grpc_test::ServerGrpcStream;
use crate::outbound::ws_test::{accept_ws_upgrade, accepted_to_stream};
use crate::outbound::{Dialer, OutboundConnector};
use crate::profile::{
    GrpcTransportOptions, NodeTlsOptions, NodeTransportOptions, ProxyNode, RouteRule, RuleKind,
    RuntimeProfile, VlessNodeOptions, WsTransportOptions,
};
use crate::protocols::vless::codec::{
    ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, CMD_MUX, CMD_TCP, VLESS_VERSION,
};
use crate::protocols::vless::xudp::{
    encode_xudp_frame, read_xudp_frame, OPTION_DATA, STATUS_KEEP, XUDP_SESSION_ID,
};
use crate::protocols::vless::VlessConnector;
use crate::runtime::{
    open_outbound_connection, NativeCoreRuntime, NativeCoreSessionState, RuntimeSnapshot,
};
use crate::target::ConnectTarget;
use crate::test_support::{
    spawn_tcp_echo as spawn_tcp_echo_server, spawn_udp_echo_prefixed as spawn_udp_echo_server,
};

const TEST_UUID_STR: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

fn test_uuid() -> [u8; 16] {
    *Uuid::parse_str(TEST_UUID_STR).unwrap().as_bytes()
}

/// Builds a self-signed `TlsAcceptor` without depending on the `server`
/// feature (`certificate.rs`), so VLESS TLS tests run in default builds too.
fn self_signed_acceptor(alpn: &[&[u8]]) -> TlsAcceptor {
    let cert = rcgen::generate_simple_self_signed(vec![
        "localhost".into(),
        "vless.test".into(),
        "127.0.0.1".into(),
    ])
    .expect("generate self-signed cert");
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("tls versions")
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .expect("server cert");
    config.alpn_protocols = alpn.iter().map(|proto| proto.to_vec()).collect();
    TlsAcceptor::from(Arc::new(config))
}

#[derive(Clone, Default)]
struct ServerBehavior {
    /// Non-empty bytes to send inside the VLESS response header addons field.
    response_addons: Vec<u8>,
    /// Delay sending the VLESS response header until the upstream target sends
    /// its first byte (like Xray-core's default deferred response header).
    defer_response_header: bool,
    /// When set, omit origin address on every second XUDP reply to test
    /// `default_target` fallback alongside explicit EIF origin addresses.
    omit_origin_on_even_reply: bool,
    /// Recorded TCP targets received by the server.
    seen_targets: Arc<Mutex<Vec<ConnectTarget>>>,
}

async fn read_vless_address_from_stream<R: AsyncRead + Unpin>(
    stream: &mut R,
) -> std::io::Result<ConnectTarget> {
    let mut head = [0_u8; 3];
    stream.read_exact(&mut head).await?;
    let port = u16::from_be_bytes([head[0], head[1]]);
    let host = match head[2] {
        ATYP_IPV4 => {
            let mut octets = [0_u8; 4];
            stream.read_exact(&mut octets).await?;
            Ipv4Addr::from(octets).to_string()
        }
        ATYP_DOMAIN => {
            let mut len = [0_u8; 1];
            stream.read_exact(&mut len).await?;
            let mut bytes = vec![0_u8; len[0] as usize];
            stream.read_exact(&mut bytes).await?;
            String::from_utf8(bytes)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?
        }
        ATYP_IPV6 => {
            let mut octets = [0_u8; 16];
            stream.read_exact(&mut octets).await?;
            std::net::Ipv6Addr::from(octets).to_string()
        }
        other => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("unexpected atyp {other}"),
            ));
        }
    };
    Ok(ConnectTarget {
        host: host.into(),
        port,
    })
}

async fn handle_vless_stream<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut stream: S,
    expected_uuid: [u8; 16],
    behavior: ServerBehavior,
) {
    let mut head = [0_u8; 1 + 16 + 1];
    if stream.read_exact(&mut head).await.is_err() {
        return;
    }
    if head[0] != VLESS_VERSION || head[1..17] != expected_uuid {
        return;
    }
    let addons_len = head[17] as usize;
    if addons_len > 0 {
        let mut addons = vec![0_u8; addons_len];
        if stream.read_exact(&mut addons).await.is_err() {
            return;
        }
    }
    let mut cmd = [0_u8; 1];
    if stream.read_exact(&mut cmd).await.is_err() {
        return;
    }

    let mut resp_header = Vec::with_capacity(2 + behavior.response_addons.len());
    resp_header.push(VLESS_VERSION);
    resp_header.push(behavior.response_addons.len() as u8);
    resp_header.extend_from_slice(&behavior.response_addons);

    match cmd[0] {
        CMD_TCP => {
            let Ok(target) = read_vless_address_from_stream(&mut stream).await else {
                return;
            };
            behavior.seen_targets.lock().unwrap().push(target.clone());

            // Resolve loopback target (or synthetic domain `echo.test` mapped to port).
            let dial_host = if target.host == "echo.test" {
                "127.0.0.1"
            } else {
                target.host.as_str()
            };
            let Ok(mut upstream) = TcpStream::connect((dial_host, target.port)).await else {
                return;
            };

            if !behavior.defer_response_header {
                if stream.write_all(&resp_header).await.is_err() || stream.flush().await.is_err() {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
            } else {
                // Mimic Xray-core's lazy response header: wait for first
                // upstream bytes before prepending the VLESS response header.
                let (mut s_read, mut s_write) = tokio::io::split(stream);
                let (mut u_read, mut u_write) = upstream.into_split();
                let c2u = tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut s_read, &mut u_write).await;
                    let _ = u_write.shutdown().await;
                });
                let mut first = [0_u8; 4096];
                if let Ok(n) = u_read.read(&mut first).await {
                    let mut out = resp_header;
                    out.extend_from_slice(&first[..n]);
                    if s_write.write_all(&out).await.is_ok()
                        && s_write.flush().await.is_ok()
                        && n > 0
                    {
                        let _ = tokio::io::copy(&mut u_read, &mut s_write).await;
                    }
                }
                let _ = s_write.shutdown().await;
                let _ = c2u.await;
            }
        }
        CMD_MUX => {
            if stream.write_all(&resp_header).await.is_err() || stream.flush().await.is_err() {
                return;
            }
            let Ok(socket) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await else {
                return;
            };
            let fallback = ConnectTarget {
                host: "0.0.0.0".into(),
                port: 0,
            };
            let mut reply_count = 0usize;
            while let Ok(Some((target, payload))) = read_xudp_frame(&mut stream, &fallback).await {
                let addr: SocketAddr = format!("{}:{}", target.host, target.port).parse().unwrap();
                if socket.send_to(&payload, addr).await.is_err() {
                    break;
                }
                let mut buf = [0_u8; 4096];
                let Ok(Ok((len, origin))) =
                    timeout(Duration::from_secs(3), socket.recv_from(&mut buf)).await
                else {
                    break;
                };
                reply_count += 1;
                let frame = if behavior.omit_origin_on_even_reply && reply_count % 2 == 0 {
                    // Emit StatusKeep with meta_len == 4 (no address).
                    let mut raw = Vec::new();
                    raw.extend_from_slice(&4_u16.to_be_bytes());
                    raw.extend_from_slice(&XUDP_SESSION_ID.to_be_bytes());
                    raw.push(STATUS_KEEP);
                    raw.push(OPTION_DATA);
                    raw.extend_from_slice(&(len as u16).to_be_bytes());
                    raw.extend_from_slice(&buf[..len]);
                    raw
                } else {
                    let origin_target = ConnectTarget {
                        host: origin.ip().to_string().into(),
                        port: origin.port(),
                    };
                    encode_xudp_frame(false, &[0; 8], &origin_target, &buf[..len]).unwrap()
                };
                if stream.write_all(&frame).await.is_err() || stream.flush().await.is_err() {
                    break;
                }
            }
        }
        _ => {}
    }
}

/// Server-speaks-first TCP target: sends a greeting banner immediately upon
/// accept without waiting for client bytes, then echoes client input.
async fn spawn_banner_tcp_server(banner: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                if stream.write_all(banner).await.is_err() {
                    return;
                }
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

async fn spawn_plain_vless_server(behavior: ServerBehavior) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let b = behavior.clone();
            tokio::spawn(handle_vless_stream(stream, test_uuid(), b));
        }
    });
    addr
}

async fn spawn_tls_vless_server(behavior: ServerBehavior) -> SocketAddr {
    let acceptor = self_signed_acceptor(&[]);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let b = behavior.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    handle_vless_stream(tls, test_uuid(), b).await;
                }
            });
        }
    });
    addr
}

async fn spawn_ws_vless_server(
    expected_path: &'static str,
    expected_host: &'static str,
    early_data_seen: Arc<AtomicUsize>,
) -> SocketAddr {
    let acceptor = self_signed_acceptor(&[b"http/1.1"]);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let early_data_seen = Arc::clone(&early_data_seen);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let Ok((path, host, early_data, ws)) = accept_ws_upgrade(tls).await else {
                    return;
                };
                if path != expected_path || host != expected_host {
                    return;
                }
                if !early_data.is_empty() {
                    early_data_seen.fetch_add(1, Ordering::SeqCst);
                }
                let stream = accepted_to_stream(early_data, ws);
                handle_vless_stream(stream, test_uuid(), ServerBehavior::default()).await;
            });
        }
    });
    addr
}

async fn spawn_grpc_vless_server(
    expected_path: &'static str,
    h2_connections: Arc<AtomicUsize>,
) -> SocketAddr {
    let acceptor = self_signed_acceptor(&[b"h2"]);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let h2_connections = Arc::clone(&h2_connections);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let Ok(mut conn) = h2::server::handshake(tls).await else {
                    return;
                };
                h2_connections.fetch_add(1, Ordering::SeqCst);
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    if req.method() != http::Method::POST || req.uri().path() != expected_path {
                        continue;
                    }
                    let resp = http::Response::builder()
                        .status(200)
                        .header("content-type", "application/grpc")
                        .body(())
                        .unwrap();
                    let Ok(send) = respond.send_response(resp, false) else {
                        continue;
                    };
                    let stream = ServerGrpcStream::new(req.into_body(), send);
                    tokio::spawn(handle_vless_stream(
                        stream,
                        test_uuid(),
                        ServerBehavior::default(),
                    ));
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn vless_plain_tcp_relays_targets_addons_and_server_speaks_first() {
    let echo = spawn_tcp_echo_server().await;
    let banner = spawn_banner_tcp_server(b"220 ready\r\n").await;
    let behavior = ServerBehavior {
        response_addons: vec![0x0a, 0x02, b'h', b'i'],
        defer_response_header: true,
        ..Default::default()
    };
    let seen = Arc::clone(&behavior.seen_targets);
    let server = spawn_plain_vless_server(behavior).await;

    let egress = EgressRuntime::new(NativeCoreEgressConfig::default());
    let connector = VlessConnector::new(
        server.ip().to_string(),
        server.port(),
        Dialer::default(),
        &VlessNodeOptions {
            uuid: TEST_UUID_STR.into(),
            ..Default::default()
        },
    );

    // 1. IPv4 target with early data + deferred response header + non-empty addons.
    let target_v4 = ConnectTarget {
        host: echo.ip().to_string().into(),
        port: echo.port(),
    };
    let mut stream = connector
        .connect_stream(&egress, &target_v4, b"early-v4-")
        .await
        .expect("dial v4");
    stream.write_all(b"tail").await.unwrap();
    stream.flush().await.unwrap();
    let mut out = [0_u8; 13];
    timeout(Duration::from_secs(5), stream.read_exact(&mut out))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&out, b"early-v4-tail");

    // 2. Domain target (`echo.test`) with empty early data -> server-speaks-first banner!
    let target_domain = ConnectTarget {
        host: "echo.test".into(),
        port: banner.port(),
    };
    let mut stream = connector
        .connect_stream(&egress, &target_domain, &[])
        .await
        .expect("dial domain banner");
    let mut greeting = [0_u8; 11];
    timeout(Duration::from_secs(5), stream.read_exact(&mut greeting))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&greeting, b"220 ready\r\n");
    stream.write_all(b"QUIT\r\n").await.unwrap();
    let mut reply = [0_u8; 6];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"QUIT\r\n");

    // 3. Wrong UUID is dropped by server before emitting a VLESS response header ->
    //    must surface as an error (`UnexpectedEof` / `ConnectionReset` / `BrokenPipe`),
    //    never as a clean `Ok(0)` completion!
    let bad = VlessConnector::new(
        server.ip().to_string(),
        server.port(),
        Dialer::default(),
        &VlessNodeOptions {
            uuid: "00000000-0000-0000-0000-000000000000".into(),
            ..Default::default()
        },
    );
    let mut bad_stream = bad
        .connect_stream(&egress, &target_v4, b"secret")
        .await
        .unwrap();
    let mut scratch = [0_u8; 16];
    let outcome = timeout(Duration::from_secs(5), bad_stream.read(&mut scratch))
        .await
        .unwrap();
    match outcome {
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
            ) => {}
        other => panic!("wrong UUID must fail with EOF/reset error, got {other:?}"),
    }

    let recorded = seen.lock().unwrap().clone();
    assert_eq!(recorded, vec![target_v4, target_domain]);
}

#[tokio::test]
async fn vless_tls_xudp_relays_multiple_targets_and_eif_origins() {
    let udp_a = spawn_udp_echo_server(b"A:").await;
    let udp_b = spawn_udp_echo_server(b"B:").await;
    let server = spawn_tls_vless_server(ServerBehavior {
        omit_origin_on_even_reply: true,
        ..Default::default()
    })
    .await;

    let egress = EgressRuntime::new(NativeCoreEgressConfig::default());
    let connector = VlessConnector::new(
        server.ip().to_string(),
        server.port(),
        Dialer::default(),
        &VlessNodeOptions {
            uuid: TEST_UUID_STR.into(),
            tls: true,
            udp: true,
            tls_opts: NodeTlsOptions {
                server_name: Some("vless.test".into()),
                insecure: true,
                alpn: None,
            },
            ..Default::default()
        },
    );
    assert!(connector.supports_udp());
    assert!(connector.udp_enabled());

    let target_a = ConnectTarget {
        host: udp_a.ip().to_string().into(),
        port: udp_a.port(),
    };
    let target_b = ConnectTarget {
        host: udp_b.ip().to_string().into(),
        port: udp_b.port(),
    };
    let mut datagrams = connector
        .connect_datagram(&egress, &target_a)
        .await
        .expect("xudp connect");

    // 1st packet -> target_a (explicit origin returned).
    datagrams.sender.send(&target_a, b"one").await.unwrap();
    let (origin1, body1) = timeout(Duration::from_secs(5), datagrams.receiver.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(origin1, target_a);
    assert_eq!(body1, b"A:one");

    // 2nd packet -> target_a (server omits origin on even reply -> falls back to default_target = target_a).
    datagrams.sender.send(&target_a, b"two").await.unwrap();
    let (origin2, body2) = timeout(Duration::from_secs(5), datagrams.receiver.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(origin2, target_a);
    assert_eq!(body2, b"A:two");

    // 3rd packet -> target_b over the SAME XUDP association (EIM + EIF).
    datagrams.sender.send(&target_b, b"three").await.unwrap();
    let (origin3, body3) = timeout(Duration::from_secs(5), datagrams.receiver.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(origin3, target_b);
    assert_eq!(body3, b"B:three");
}

#[tokio::test]
async fn vless_over_websocket_with_early_data_relays_tcp_and_xudp() {
    let tcp_echo = spawn_tcp_echo_server().await;
    let udp_echo = spawn_udp_echo_server(b"WS:").await;
    let early_data_seen = Arc::new(AtomicUsize::new(0));
    let server =
        spawn_ws_vless_server("/vless-ws", "cdn.vless.test", Arc::clone(&early_data_seen)).await;

    let egress = EgressRuntime::new(NativeCoreEgressConfig::default());
    let connector = VlessConnector::new(
        server.ip().to_string(),
        server.port(),
        Dialer::default(),
        &VlessNodeOptions {
            uuid: TEST_UUID_STR.into(),
            tls: true,
            udp: true,
            tls_opts: NodeTlsOptions {
                server_name: None,
                insecure: true,
                alpn: None,
            },
            transport: NodeTransportOptions::Ws(WsTransportOptions {
                path: Some("/vless-ws?ed=2048".into()),
                headers: vec![("Host".into(), "cdn.vless.test".into())],
                max_early_data: None,
                early_data_header_name: None,
            }),
            ..Default::default()
        },
    );

    // TCP with early data riding inside Sec-WebSocket-Protocol.
    let tcp_target = ConnectTarget {
        host: tcp_echo.ip().to_string().into(),
        port: tcp_echo.port(),
    };
    let mut stream = connector
        .connect_stream(&egress, &tcp_target, b"ws-hello-")
        .await
        .expect("vless ws tcp");
    stream.write_all(b"world").await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = [0_u8; 14];
    timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"ws-hello-world");

    // XUDP over WS.
    let udp_target = ConnectTarget {
        host: udp_echo.ip().to_string().into(),
        port: udp_echo.port(),
    };
    let mut datagrams = connector
        .connect_datagram(&egress, &udp_target)
        .await
        .expect("vless ws xudp");
    datagrams.sender.send(&udp_target, b"ping").await.unwrap();
    let (origin, reply) = timeout(Duration::from_secs(5), datagrams.receiver.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(origin, udp_target);
    assert_eq!(reply, b"WS:ping");

    // Both dials carried the VLESS header in Sec-WebSocket-Protocol early data.
    assert_eq!(early_data_seen.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn vless_over_grpc_relays_tcp_and_xudp_over_shared_h2() {
    let tcp_echo = spawn_tcp_echo_server().await;
    let udp_echo = spawn_udp_echo_server(b"GRPC:").await;
    let h2_connections = Arc::new(AtomicUsize::new(0));
    let server = spawn_grpc_vless_server("/vless-gun/Tun", Arc::clone(&h2_connections)).await;

    let egress = EgressRuntime::new(NativeCoreEgressConfig::default());
    let connector = VlessConnector::new(
        server.ip().to_string(),
        server.port(),
        Dialer::default(),
        &VlessNodeOptions {
            uuid: TEST_UUID_STR.into(),
            tls: true,
            udp: true,
            tls_opts: NodeTlsOptions {
                server_name: Some("vless.test".into()),
                insecure: true,
                alpn: None,
            },
            transport: NodeTransportOptions::Grpc(GrpcTransportOptions {
                service_name: Some("vless-gun".into()),
            }),
            ..Default::default()
        },
    );

    let tcp_target = ConnectTarget {
        host: tcp_echo.ip().to_string().into(),
        port: tcp_echo.port(),
    };
    let mut s1 = connector
        .connect_stream(&egress, &tcp_target, b"grpc-one")
        .await
        .expect("vless grpc tcp 1");
    let mut s2 = connector
        .connect_stream(&egress, &tcp_target, b"grpc-two")
        .await
        .expect("vless grpc tcp 2");

    let mut b1 = [0_u8; 8];
    let mut b2 = [0_u8; 8];
    timeout(Duration::from_secs(5), s1.read_exact(&mut b1))
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(5), s2.read_exact(&mut b2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&b1, b"grpc-one");
    assert_eq!(&b2, b"grpc-two");

    // XUDP also multiplexes over the same shared HTTP/2 connection.
    let udp_target = ConnectTarget {
        host: udp_echo.ip().to_string().into(),
        port: udp_echo.port(),
    };
    let mut datagrams = connector
        .connect_datagram(&egress, &udp_target)
        .await
        .expect("vless grpc xudp");
    datagrams
        .sender
        .send(&udp_target, b"datagram")
        .await
        .unwrap();
    let (origin, reply) = timeout(Duration::from_secs(5), datagrams.receiver.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(origin, udp_target);
    assert_eq!(reply, b"GRPC:datagram");

    assert_eq!(h2_connections.load(Ordering::SeqCst), 1);
    assert!(connector.carrier_runtime().is_some());
}

#[tokio::test]
async fn a_chained_vless_node_relays_through_its_dialer_proxy() {
    let echo = spawn_tcp_echo_server().await;
    let entry_behavior = ServerBehavior::default();
    let entry_targets = Arc::clone(&entry_behavior.seen_targets);
    let entry_addr = spawn_plain_vless_server(entry_behavior).await;

    let exit_behavior = ServerBehavior::default();
    let exit_targets = Arc::clone(&exit_behavior.seen_targets);
    let exit_addr = spawn_tls_vless_server(exit_behavior).await;

    let mut profile = RuntimeProfile::new("vless-chain");
    profile.proxies = vec![
        ProxyNode::vless(
            "entry",
            "entry",
            entry_addr.ip().to_string(),
            entry_addr.port(),
            VlessNodeOptions {
                uuid: TEST_UUID_STR.into(),
                ..Default::default()
            },
        ),
        ProxyNode::vless(
            "exit",
            "exit",
            exit_addr.ip().to_string(),
            exit_addr.port(),
            VlessNodeOptions {
                uuid: TEST_UUID_STR.into(),
                tls: true,
                tls_opts: NodeTlsOptions {
                    server_name: Some("vless.test".into()),
                    insecure: true,
                    alpn: None,
                },
                ..Default::default()
            },
        )
        .with_dialer_proxy("entry"),
    ];
    profile.rules = vec![RouteRule {
        kind: RuleKind::Match,
        payload: None,
        outbound: "exit",
        no_resolve: false,
    }]
    .into();

    let snapshot = RuntimeSnapshot::compile(
        &profile,
        NativeCoreEgressConfig::default(),
        NativeCoreCaptureConfig::default(),
        None,
        crate::policy_group::GroupStateTable::default(),
    );
    let runtime = NativeCoreRuntime::pinned(Arc::new(snapshot), NativeCoreSessionState::default());

    let target = ConnectTarget {
        host: echo.ip().to_string().into(),
        port: echo.port(),
    };
    let (mut stream, _) = open_outbound_connection(&runtime, &target, "exit", b"chained-vless")
        .await
        .expect("chained vless dial");
    let mut got = [0_u8; 13];
    timeout(Duration::from_secs(5), stream.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got, b"chained-vless");

    assert_eq!(
        entry_targets.lock().unwrap().as_slice(),
        &[ConnectTarget {
            host: exit_addr.ip().to_string().into(),
            port: exit_addr.port(),
        }]
    );
    assert_eq!(exit_targets.lock().unwrap().as_slice(), &[target]);
}
