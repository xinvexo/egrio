//! Loopback integration tests for REALITY, Unbuffered TLS 1.3, and XTLS Vision
//! lossless splice (including coalesced TCP segments, inner TLS 1.3 vs TLS 1.2
//! / plaintext fallback, empty `early_data`, >8171B chunk reshaping, Vision +
//! XUDP, REALITY + gRPC, and `OutboundStage::HopAuth` classification).

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{timeout, Duration};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use uuid::Uuid;

use crate::egress::{EgressRuntime, NativeCoreEgressConfig};
use crate::inbound::listener::RealityServerConfig;
use crate::outbound::grpc_test::ServerGrpcStream;
use crate::outbound::{Dialer, OutboundConnector, OutboundStage};
use crate::profile::{
    GrpcTransportOptions, NodeTlsOptions, NodeTransportOptions, RealityNodeOptions,
    VlessNodeOptions,
};
use crate::protocols::vless::codec::{
    read_client_auth, read_client_request, VlessServerStream, CMD_MUX, CMD_TCP, VISION_FLOW,
};
use crate::protocols::vless::vision::VisionStream;
use crate::protocols::vless::xudp::{encode_xudp_frame, read_xudp_frame};
use crate::protocols::vless::VlessConnector;
use crate::target::ConnectTarget;
use crate::test_support::spawn_udp_echo_prefixed as spawn_udp_echo;
use crate::tls::reality_server::{RealityAcceptOutcome, RealityServer};
use crate::tls::{node_tls13_client_config, SpliceableStream};

const TEST_UUID_STR: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

fn test_uuid() -> [u8; 16] {
    *Uuid::parse_str(TEST_UUID_STR).unwrap().as_bytes()
}

fn inner_tls13_server_acceptor() -> TlsAcceptor {
    let cert = rcgen::generate_simple_self_signed(vec!["inner.test".into(), "localhost".into()])
        .expect("generate inner cert");
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("tls 1.3")
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .expect("server cert");
    TlsAcceptor::from(Arc::new(config))
}

#[derive(Default)]
struct VisionMetrics {
    read_spliced: AtomicBool,
    write_spliced: AtomicBool,
    encrypted_reads: AtomicUsize,
    encrypted_writes: AtomicUsize,
}

/// Thin observer around any [`SpliceableStream`] recording when the production
/// [`VisionStream`] invokes `enter_read_direct` / `enter_write_direct` vs
/// keeping outer TLS encryption active.
struct ObservedSpliceable<S> {
    inner: S,
    in_read_direct: bool,
    in_write_direct: bool,
    metrics: Arc<VisionMetrics>,
}

impl<S> ObservedSpliceable<S> {
    fn new(inner: S, metrics: Arc<VisionMetrics>) -> Self {
        Self {
            inner,
            in_read_direct: false,
            in_write_direct: false,
            metrics,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ObservedSpliceable<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before && !self.in_read_direct
        {
            self.metrics.encrypted_reads.fetch_add(1, Ordering::SeqCst);
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ObservedSpliceable<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res {
            if n > 0 && !self.in_write_direct {
                self.metrics.encrypted_writes.fetch_add(1, Ordering::SeqCst);
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: SpliceableStream> SpliceableStream for ObservedSpliceable<S> {
    fn enter_read_direct(&mut self) {
        self.in_read_direct = true;
        self.metrics.read_spliced.store(true, Ordering::SeqCst);
        self.inner.enter_read_direct();
    }

    fn enter_write_direct(&mut self) {
        self.in_write_direct = true;
        self.metrics.write_spliced.store(true, Ordering::SeqCst);
        self.inner.enter_write_direct();
    }
}

/// Drives the production server VLESS header parser (`read_client_auth` +
/// `read_client_request`) and [`VisionStream::accept`] over any
/// [`SpliceableStream`].
async fn handle_vision_spliceable<S: SpliceableStream + 'static>(
    stream: S,
    expected_uuid: [u8; 16],
    metrics: Arc<VisionMetrics>,
) {
    let mut observed = ObservedSpliceable::new(stream, metrics);
    let Ok(uuid) = read_client_auth(&mut observed).await else {
        return;
    };
    if uuid != expected_uuid {
        return;
    }
    let Ok(req) = read_client_request(&mut observed).await else {
        return;
    };
    assert_eq!(req.flow.as_deref(), Some(VISION_FLOW));

    let mut vision = VisionStream::accept(observed, expected_uuid);
    match req.command {
        CMD_TCP => {
            let Some(target) = req.target else {
                return;
            };
            let Ok(mut upstream) = TcpStream::connect((target.host.as_str(), target.port)).await
            else {
                return;
            };
            let _ = tokio::io::copy_bidirectional(&mut vision, &mut upstream).await;
            let _ = vision.shutdown().await;
        }
        CMD_MUX => {
            handle_vision_xudp(&mut vision).await;
            let _ = vision.shutdown().await;
        }
        _ => {}
    }
}

async fn handle_vision_xudp<S: SpliceableStream>(vision: &mut VisionStream<S>) {
    let Ok(sock) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await else {
        return;
    };
    let fallback = ConnectTarget {
        host: "0.0.0.0".into(),
        port: 0,
    };
    let mut xudp_buf: Vec<u8> = Vec::new();
    let mut raw_buf = [0_u8; 8192];

    loop {
        let Ok(n) = vision.read(&mut raw_buf).await else {
            break;
        };
        if n == 0 {
            break;
        }
        xudp_buf.extend_from_slice(&raw_buf[..n]);

        while !xudp_buf.is_empty() {
            let mut slice = &xudp_buf[..];
            match read_xudp_frame(&mut slice, &fallback).await {
                Ok(Some((dst, payload))) => {
                    let consumed = xudp_buf.len() - slice.len();
                    xudp_buf.drain(..consumed);

                    let addr: SocketAddr = format!("{}:{}", dst.host, dst.port).parse().unwrap();
                    if sock.send_to(&payload, addr).await.is_err() {
                        return;
                    }
                    let mut buf = [0_u8; 4096];
                    let Ok((len, from)) = sock.recv_from(&mut buf).await else {
                        return;
                    };
                    let origin = ConnectTarget {
                        host: from.ip().to_string().into(),
                        port: from.port(),
                    };
                    let reply = encode_xudp_frame(false, &[0; 8], &origin, &buf[..len]).unwrap();
                    if vision.write_all(&reply).await.is_err() || vision.flush().await.is_err() {
                        return;
                    }
                }
                Ok(None) | Err(_) => break,
            }
        }
    }
}

async fn spawn_camouflage_tls13_decoy() -> SocketAddr {
    let acceptor = inner_tls13_server_acceptor();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let _ = acceptor.accept(tcp).await;
            });
        }
    });
    addr
}

async fn spawn_reality_vision_server(
    priv_b64: String,
    short_id: &str,
    metrics: Arc<VisionMetrics>,
) -> SocketAddr {
    let decoy = spawn_camouflage_tls13_decoy().await;
    let server = Arc::new(
        RealityServer::new(
            &RealityServerConfig {
                dest: decoy.to_string(),
                server_names: vec!["www.example.com".into(), "localhost".into()],
                private_key: priv_b64,
                short_ids: if short_id.is_empty() {
                    Vec::new()
                } else {
                    vec![short_id.into()]
                },
                max_time_diff_secs: Some(120),
            },
            Vec::new(),
        )
        .expect("valid REALITY server"),
    );
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let server = Arc::clone(&server);
            let metrics = Arc::clone(&metrics);
            tokio::spawn(async move {
                match server.accept(tcp).await {
                    Ok(RealityAcceptOutcome::Authenticated(stream)) => {
                        handle_vision_spliceable(stream, test_uuid(), metrics).await;
                    }
                    Ok(RealityAcceptOutcome::Camouflage(relay)) => {
                        relay.run(&EgressRuntime::default()).await;
                    }
                    Err(_) => {}
                }
            });
        }
    });
    addr
}

async fn spawn_inner_tls13_echo_server(double_reply_on_first: bool) -> SocketAddr {
    let acceptor = inner_tls13_server_acceptor();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut first = true;
                let mut buf = [0_u8; 8192];
                while let Ok(n) = tls.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if first && double_reply_on_first {
                        first = false;
                        // Emit TWO separate inner TLS 1.3 ApplicationData records
                        // back-to-back so the Vision server sends record 1 under
                        // CMD_PADDING_DIRECT and IMMEDIATELY coalesces record 2 as
                        // raw direct bytes in the same TCP burst!
                        if tls.write_all(&buf[..n]).await.is_err()
                            || tls.write_all(b"+COALESCED-RAW-TLS13").await.is_err()
                            || tls.flush().await.is_err()
                        {
                            break;
                        }
                    } else if tls.write_all(&buf[..n]).await.is_err() || tls.flush().await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_plain_echo_server() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 16 * 1024];
                while let Ok(n) = tcp.read(&mut buf).await {
                    if n == 0 || tcp.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_banner_server(banner: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                if tcp.write_all(banner).await.is_err() {
                    return;
                }
                let mut buf = [0_u8; 32 * 1024];
                while let Ok(n) = tcp.read(&mut buf).await {
                    if n == 0 || tcp.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn vless_reality_vision_splices_inner_tls13_with_coalesced_bytes() {
    let inner_target = spawn_inner_tls13_echo_server(true).await;
    let (priv_b64, pub_b64) = RealityServerConfig::generate_keypair();
    let metrics = Arc::new(VisionMetrics::default());
    let server = spawn_reality_vision_server(priv_b64, "01234567", Arc::clone(&metrics)).await;

    let egress = EgressRuntime::new(NativeCoreEgressConfig::default());
    let connector = VlessConnector::new(
        server.ip().to_string(),
        server.port(),
        Dialer::default(),
        &VlessNodeOptions {
            uuid: TEST_UUID_STR.into(),
            tls: true,
            flow: Some("xtls-rprx-vision".into()),
            tls_opts: NodeTlsOptions {
                server_name: Some("www.example.com".into()),
                insecure: false,
                alpn: None,
            },
            reality: Some(RealityNodeOptions {
                public_key: pub_b64,
                short_id: Some("01234567".into()),
                spider_x: None,
            }),
            ..Default::default()
        },
    );

    let target = ConnectTarget {
        host: inner_target.ip().to_string().into(),
        port: inner_target.port(),
    };
    let tunnel = connector
        .connect_stream(&egress, &target, &[])
        .await
        .expect("vless reality vision connect");

    let inner_tls = TlsConnector::from(node_tls13_client_config(true, &[]));
    let mut inner = timeout(
        Duration::from_secs(5),
        inner_tls.connect(
            ServerName::try_from("inner.test".to_string()).unwrap(),
            tunnel,
        ),
    )
    .await
    .unwrap()
    .expect("inner tls 1.3 handshake");

    inner.write_all(b"first-tls13-flight").await.unwrap();
    inner.flush().await.unwrap();
    let expected = b"first-tls13-flight+COALESCED-RAW-TLS13";
    let mut got = vec![0_u8; expected.len()];
    timeout(Duration::from_secs(5), inner.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got, expected);

    let bulk = vec![0x42_u8; 32 * 1024];
    inner.write_all(&bulk).await.unwrap();
    inner.flush().await.unwrap();
    let mut echoed = vec![0_u8; bulk.len()];
    timeout(Duration::from_secs(5), inner.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, bulk);

    assert!(
        metrics.read_spliced.load(Ordering::SeqCst),
        "client must splice write -> server read_spliced"
    );
    assert!(
        metrics.write_spliced.load(Ordering::SeqCst),
        "server must splice write -> client read_spliced"
    );
}

/// Proves standard TLS (`UnbufferedTlsStream` over `rustls::UnbufferedClientConnection`
/// paired with `UnbufferedServerTlsStream`) splices cleanly on coalesced outer
/// `CMD_PADDING_DIRECT` + raw inner TLS 1.3 bytes.
#[cfg(feature = "server")]
#[tokio::test]
async fn vless_standard_tls_vision_splices_inner_tls13_over_unbuffered_tls() {
    use crate::tls::UnbufferedServerTlsStream;

    let inner_target = spawn_inner_tls13_echo_server(true).await;
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let server_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der())),
        )
        .unwrap(),
    );
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let metrics = Arc::new(VisionMetrics::default());
    let server_metrics = Arc::clone(&metrics);

    tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            if let Ok(outer) = UnbufferedServerTlsStream::accept(tcp, server_cfg).await {
                handle_vision_spliceable(outer, test_uuid(), server_metrics).await;
            }
        }
    });

    let egress = EgressRuntime::new(NativeCoreEgressConfig::default());
    let connector = VlessConnector::new(
        server_addr.ip().to_string(),
        server_addr.port(),
        Dialer::default(),
        &VlessNodeOptions {
            uuid: TEST_UUID_STR.into(),
            tls: true,
            flow: Some("xtls-rprx-vision-udp443".into()),
            tls_opts: NodeTlsOptions {
                server_name: Some("localhost".into()),
                insecure: true,
                alpn: None,
            },
            ..Default::default()
        },
    );

    let target = ConnectTarget {
        host: inner_target.ip().to_string().into(),
        port: inner_target.port(),
    };
    let tunnel = connector
        .connect_stream(&egress, &target, &[])
        .await
        .expect("standard tls vision connect");

    let inner_tls = TlsConnector::from(node_tls13_client_config(true, &[]));
    let mut inner = timeout(
        Duration::from_secs(5),
        inner_tls.connect(
            ServerName::try_from("inner.test".to_string()).unwrap(),
            tunnel,
        ),
    )
    .await
    .unwrap()
    .expect("inner tls 1.3 over unbuffered tls");

    inner.write_all(b"unbuf-tls13").await.unwrap();
    inner.flush().await.unwrap();
    let expected = b"unbuf-tls13+COALESCED-RAW-TLS13";
    let mut got = vec![0_u8; expected.len()];
    timeout(Duration::from_secs(5), inner.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got, expected);

    inner.write_all(b"post-splice-unbuffered").await.unwrap();
    inner.flush().await.unwrap();
    let mut post = [0_u8; 22];
    timeout(Duration::from_secs(5), inner.read_exact(&mut post))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&post, b"post-splice-unbuffered");
    assert!(metrics.read_spliced.load(Ordering::SeqCst));
    assert!(metrics.write_spliced.load(Ordering::SeqCst));
}

#[tokio::test]
async fn vless_vision_falls_back_to_padding_end_for_inner_tls12_and_plaintext() {
    let plain_target = spawn_plain_echo_server().await;
    let (priv_b64, pub_b64) = RealityServerConfig::generate_keypair();
    let metrics = Arc::new(VisionMetrics::default());
    let server = spawn_reality_vision_server(priv_b64, "", Arc::clone(&metrics)).await;

    // Synthetic TLS 1.2 target: reads a TLS ClientHello, answers with a TLS 1.2
    // ServerHello (cipher 0xc02f, no TLS 1.3 supported_versions extension),
    // then echoes inner TLS ApplicationData records.
    let tls12_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let tls12_target = tls12_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut tcp, _)) = tls12_listener.accept().await {
            let mut ch = [0_u8; 64];
            let _ = tcp.read(&mut ch).await;
            let mut sh = vec![0_u8; 90];
            sh[0..3].copy_from_slice(&[0x16, 0x03, 0x03]);
            sh[3..5].copy_from_slice(&(85_u16).to_be_bytes());
            sh[5] = 0x02; // ServerHello
            sh[6..9].copy_from_slice(&[0x00, 0x00, 81]); // Handshake u24 length = 90 - 9
            sh[43] = 32; // session_id len
            sh[76..78].copy_from_slice(&0xc02f_u16.to_be_bytes()); // TLS 1.2 cipher
            let _ = tcp.write_all(&sh).await;
            let mut buf = [0_u8; 1024];
            while let Ok(n) = tcp.read(&mut buf).await {
                if n == 0 || tcp.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        }
    });

    let egress = EgressRuntime::new(NativeCoreEgressConfig::default());
    let connector = VlessConnector::new(
        server.ip().to_string(),
        server.port(),
        Dialer::default(),
        &VlessNodeOptions {
            uuid: TEST_UUID_STR.into(),
            tls: true,
            flow: Some("xtls-rprx-vision".into()),
            tls_opts: NodeTlsOptions {
                server_name: Some("www.example.com".into()),
                insecure: false,
                alpn: None,
            },
            reality: Some(RealityNodeOptions {
                public_key: pub_b64,
                short_id: None,
                spider_x: None,
            }),
            ..Default::default()
        },
    );

    // 1. Inner TLS 1.2 -> Vision stops padding (CMD_PADDING_END) without splicing!
    let mut client_hello = vec![0_u8; 32];
    client_hello[0..3].copy_from_slice(&[0x16, 0x03, 0x01]);
    client_hello[3..5].copy_from_slice(&(27_u16).to_be_bytes());
    client_hello[5] = 0x01; // ClientHello
    let mut tunnel = connector
        .connect_stream(
            &egress,
            &ConnectTarget {
                host: tls12_target.ip().to_string().into(),
                port: tls12_target.port(),
            },
            &client_hello,
        )
        .await
        .unwrap();
    let mut sh_got = [0_u8; 90];
    timeout(Duration::from_secs(5), tunnel.read_exact(&mut sh_got))
        .await
        .unwrap()
        .unwrap();

    // Send complete inner TLS ApplicationData records past the filter window ->
    // transitions via CMD_PADDING_END (never CMD_PADDING_DIRECT).
    let mut app_rec = vec![0x17, 0x03, 0x03, 0x00, 0x0f];
    app_rec.extend_from_slice(b"tls12-no-splice");
    for _ in 0..8 {
        tunnel.write_all(&app_rec).await.unwrap();
        tunnel.flush().await.unwrap();
        let mut got = vec![0_u8; app_rec.len()];
        timeout(Duration::from_secs(5), tunnel.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, app_rec);
    }
    assert!(!metrics.read_spliced.load(Ordering::SeqCst));
    assert!(!metrics.write_spliced.load(Ordering::SeqCst));

    // 2. Plaintext TCP (>10 packets) -> transitions to CMD_PADDING_END and stays encrypted.
    let before_writes = metrics.encrypted_writes.load(Ordering::SeqCst);
    let mut plain = connector
        .connect_stream(
            &egress,
            &ConnectTarget {
                host: plain_target.ip().to_string().into(),
                port: plain_target.port(),
            },
            b"pkt-00",
        )
        .await
        .unwrap();
    let mut buf = [0_u8; 6];
    plain.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pkt-00");
    for i in 1..=12u8 {
        let msg = format!("pkt-{i:02}");
        plain.write_all(msg.as_bytes()).await.unwrap();
        plain.flush().await.unwrap();
        plain.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, msg.as_bytes());
    }
    assert!(!metrics.read_spliced.load(Ordering::SeqCst));
    assert!(!metrics.write_spliced.load(Ordering::SeqCst));
    assert!(metrics.encrypted_writes.load(Ordering::SeqCst) - before_writes >= 12);
}

#[tokio::test]
async fn vless_vision_handles_empty_early_data_banner_and_large_chunk_reshaping() {
    let banner_addr = spawn_banner_server(b"220 vision-banner\r\n").await;
    let (priv_b64, pub_b64) = RealityServerConfig::generate_keypair();
    let metrics = Arc::new(VisionMetrics::default());
    let server = spawn_reality_vision_server(priv_b64, "", Arc::clone(&metrics)).await;

    let egress = EgressRuntime::new(NativeCoreEgressConfig::default());
    let connector = VlessConnector::new(
        server.ip().to_string(),
        server.port(),
        Dialer::default(),
        &VlessNodeOptions {
            uuid: TEST_UUID_STR.into(),
            tls: true,
            flow: Some("xtls-rprx-vision".into()),
            tls_opts: NodeTlsOptions {
                server_name: Some("www.example.com".into()),
                insecure: false,
                alpn: None,
            },
            reality: Some(RealityNodeOptions {
                public_key: pub_b64,
                short_id: None,
                spider_x: None,
            }),
            ..Default::default()
        },
    );

    let mut stream = connector
        .connect_stream(
            &egress,
            &ConnectTarget {
                host: banner_addr.ip().to_string().into(),
                port: banner_addr.port(),
            },
            &[],
        )
        .await
        .unwrap();
    let mut greeting = [0_u8; 19];
    timeout(Duration::from_secs(5), stream.read_exact(&mut greeting))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&greeting, b"220 vision-banner\r\n");

    // Write > 8171 bytes in a single write call while still in padding mode ->
    // reshaped across multiple <=8171B Vision frames cleanly.
    let big: Vec<u8> = (0..20_000usize).map(|i| (i % 251) as u8).collect();
    stream.write_all(&big).await.unwrap();
    stream.flush().await.unwrap();
    let mut echoed = vec![0_u8; big.len()];
    timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, big);
    assert!(!metrics.read_spliced.load(Ordering::SeqCst));
    assert!(metrics.encrypted_reads.load(Ordering::SeqCst) >= 2);
}

#[tokio::test]
async fn vless_reality_vision_relays_xudp_beyond_filter_window() {
    let udp_a = spawn_udp_echo(b"VA:").await;
    let udp_b = spawn_udp_echo(b"VB:").await;
    let (priv_b64, pub_b64) = RealityServerConfig::generate_keypair();
    let metrics = Arc::new(VisionMetrics::default());
    let server =
        spawn_reality_vision_server(priv_b64, "abababababababab", Arc::clone(&metrics)).await;

    let egress = EgressRuntime::new(NativeCoreEgressConfig::default());
    let connector = VlessConnector::new(
        server.ip().to_string(),
        server.port(),
        Dialer::default(),
        &VlessNodeOptions {
            uuid: TEST_UUID_STR.into(),
            tls: true,
            udp: true,
            flow: Some("xtls-rprx-vision".into()),
            tls_opts: NodeTlsOptions {
                server_name: Some("www.example.com".into()),
                insecure: false,
                alpn: None,
            },
            reality: Some(RealityNodeOptions {
                public_key: pub_b64,
                short_id: Some("abababababababab".into()),
                spider_x: None,
            }),
            ..Default::default()
        },
    );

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
        .unwrap();

    for i in 0..10u8 {
        let (dst, prefix) = if i % 2 == 0 {
            (&target_a, "VA:")
        } else {
            (&target_b, "VB:")
        };
        let payload = format!("dgram-{i}");
        datagrams
            .sender
            .send(dst, payload.as_bytes())
            .await
            .unwrap();
        let (origin, reply) = timeout(Duration::from_secs(5), datagrams.receiver.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(&origin, dst);
        assert_eq!(reply, format!("{prefix}{payload}").as_bytes());
    }
    assert!(!metrics.read_spliced.load(Ordering::SeqCst));
    assert!(!metrics.write_spliced.load(Ordering::SeqCst));
    assert!(metrics.encrypted_writes.load(Ordering::SeqCst) >= 10);
}

#[tokio::test]
async fn vless_reality_auth_failure_reports_hop_auth_even_with_skip_cert_verify() {
    let (priv_b64, pub_b64) = RealityServerConfig::generate_keypair();
    let (_, other_pub_b64) = RealityServerConfig::generate_keypair();
    let metrics = Arc::new(VisionMetrics::default());
    let server = spawn_reality_vision_server(priv_b64, "dead", metrics).await;

    let egress = EgressRuntime::new(NativeCoreEgressConfig::default());
    let target = ConnectTarget {
        host: "127.0.0.1".into(),
        port: 443,
    };

    for (key, sid) in [(&pub_b64, "beef"), (&other_pub_b64, "dead")] {
        let connector = VlessConnector::new(
            server.ip().to_string(),
            server.port(),
            Dialer::default(),
            &VlessNodeOptions {
                uuid: TEST_UUID_STR.into(),
                tls: true,
                flow: Some("xtls-rprx-vision".into()),
                tls_opts: NodeTlsOptions {
                    server_name: Some("www.example.com".into()),
                    insecure: true,
                    alpn: None,
                },
                reality: Some(RealityNodeOptions {
                    public_key: key.clone(),
                    short_id: Some(sid.into()),
                    spider_x: None,
                }),
                ..Default::default()
            },
        );
        let err = match connector.connect_stream(&egress, &target, b"hi").await {
            Ok(_) => panic!("invalid REALITY credentials must fail"),
            Err(error) => error,
        };
        assert_eq!(err.stage, OutboundStage::HopAuth, "{err}");
    }
}

#[tokio::test]
async fn vless_over_reality_grpc_relays_tcp_over_shared_h2() {
    let echo = spawn_plain_echo_server().await;
    let decoy = spawn_camouflage_tls13_decoy().await;
    let (priv_b64, pub_b64) = RealityServerConfig::generate_keypair();
    let reality_server = Arc::new(
        RealityServer::new(
            &RealityServerConfig {
                dest: decoy.to_string(),
                server_names: vec!["www.example.com".into()],
                private_key: priv_b64,
                short_ids: vec!["42".into()],
                max_time_diff_secs: Some(120),
            },
            vec![b"h2".to_vec()],
        )
        .unwrap(),
    );
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let reality_server = Arc::clone(&reality_server);
            tokio::spawn(async move {
                let Ok(RealityAcceptOutcome::Authenticated(reality)) =
                    reality_server.accept(tcp).await
                else {
                    return;
                };
                let Ok(mut conn) = h2::server::handshake(reality).await else {
                    return;
                };
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    assert_eq!(req.uri().path(), "/reality-gun/Tun");
                    let resp = http::Response::builder()
                        .status(200)
                        .header("content-type", "application/grpc")
                        .body(())
                        .unwrap();
                    let Ok(send) = respond.send_response(resp, false) else {
                        continue;
                    };
                    let mut stream = ServerGrpcStream::new(req.into_body(), send);
                    tokio::spawn(async move {
                        let Ok(uuid) = read_client_auth(&mut stream).await else {
                            return;
                        };
                        if uuid != test_uuid() {
                            return;
                        }
                        let Ok(req) = read_client_request(&mut stream).await else {
                            return;
                        };
                        if req.command != CMD_TCP {
                            return;
                        }
                        let Some(target) = req.target else {
                            return;
                        };
                        let Ok(mut up) =
                            TcpStream::connect((target.host.as_str(), target.port)).await
                        else {
                            return;
                        };
                        let mut vless_srv = VlessServerStream::new(stream);
                        let _ = tokio::io::copy_bidirectional(&mut vless_srv, &mut up).await;
                    });
                }
            });
        }
    });

    let egress = EgressRuntime::new(NativeCoreEgressConfig::default());
    let connector = VlessConnector::new(
        server_addr.ip().to_string(),
        server_addr.port(),
        Dialer::default(),
        &VlessNodeOptions {
            uuid: TEST_UUID_STR.into(),
            tls: true,
            tls_opts: NodeTlsOptions {
                server_name: Some("www.example.com".into()),
                insecure: false,
                alpn: None,
            },
            transport: NodeTransportOptions::Grpc(GrpcTransportOptions {
                service_name: Some("reality-gun".into()),
            }),
            reality: Some(RealityNodeOptions {
                public_key: pub_b64,
                short_id: Some("42".into()),
                spider_x: None,
            }),
            ..Default::default()
        },
    );

    let target = ConnectTarget {
        host: echo.ip().to_string().into(),
        port: echo.port(),
    };
    let mut stream = connector
        .connect_stream(&egress, &target, b"reality-grpc-hello")
        .await
        .expect("vless reality grpc");
    let mut got = [0_u8; 18];
    timeout(Duration::from_secs(5), stream.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got, b"reality-grpc-hello");
}
