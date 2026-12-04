use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use super::codec::{
    append_frame, append_uot_datagram, password_sha256, FrameHeader, UotDatagramReader, CMD_FIN,
    CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_PSH, CMD_SERVER_SETTINGS, CMD_SETTINGS, CMD_SYN,
    CMD_SYNACK, CMD_UPDATE_PADDING_SCHEME, CMD_WASTE, HEADER_LEN, UOT_V2_MAGIC_HOST,
};
use super::connector::AnyTlsConnector;
use super::padding::PaddingScheme;
use super::pool::AnyTlsPool;
use super::session::{AnyTlsStream, AnyTlsTimers, MovableServerStream, SessionIo};
use crate::egress::EgressRuntime;
use crate::outbound::{DatagramError, DatagramOperation, Dialer, OutboundConnector, ServerStream};
use crate::profile::{AnyTlsNodeOptions, NodeTlsOptions};
use crate::target::{parse_socks_address, ConnectTarget};
use crate::tls::{TlsClient, TlsClientOptions};

fn tls_pair() -> (TlsAcceptor, TlsClient) {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let cert = CertificateDer::from(certified.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    let client = TlsClient::new(
        "localhost",
        &TlsClientOptions {
            server_name: Some("localhost".into()),
            insecure: true,
            alpn: Vec::new(),
        },
    )
    .unwrap();
    (TlsAcceptor::from(Arc::new(server_cfg)), client)
}

async fn read_auth(io: &mut (impl tokio::io::AsyncRead + Unpin)) -> io::Result<([u8; 32], usize)> {
    let mut pw = [0_u8; 32];
    io.read_exact(&mut pw).await?;
    let mut len_bytes = [0_u8; 2];
    io.read_exact(&mut len_bytes).await?;
    let pad_len = usize::from(u16::from_be_bytes(len_bytes));
    let mut pad = vec![0_u8; pad_len];
    io.read_exact(&mut pad).await?;
    Ok((pw, pad_len))
}

async fn read_raw_frame(
    io: &mut (impl tokio::io::AsyncRead + Unpin),
) -> io::Result<Option<(FrameHeader, Vec<u8>)>> {
    let mut hdr = [0_u8; HEADER_LEN];
    match io.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let header = FrameHeader::decode(hdr);
    let mut body = vec![0_u8; usize::from(header.len)];
    io.read_exact(&mut body).await?;
    Ok(Some((header, body)))
}

async fn write_raw_frame(
    io: &mut (impl tokio::io::AsyncWrite + Unpin),
    cmd: u8,
    sid: u32,
    payload: &[u8],
) -> io::Result<()> {
    let mut out = BytesMut::with_capacity(HEADER_LEN + payload.len());
    append_frame(&mut out, cmd, sid, payload);
    io.write_all(&out).await?;
    io.flush().await
}

pub(super) async fn buffered_session() -> (
    Box<SessionIo>,
    tokio_rustls::server::TlsStream<tokio::io::DuplexStream>,
) {
    let (acceptor, client) = tls_pair();
    // Tiny 256-byte duplex forces the writer to park on backpressure.
    let (client_raw, server_raw) = tokio::io::duplex(256);

    let accept_task = tokio::spawn(async move { acceptor.accept(server_raw).await.unwrap() });
    let client_tls = client
        .connect(MovableServerStream::new(ServerStream::Chained(Box::new(
            client_raw,
        ))))
        .await
        .unwrap();
    let server_tls = accept_task.await.unwrap();

    let padding = Arc::new(arc_swap::ArcSwap::from_pointee(PaddingScheme::default()));
    let mut session = Box::new(SessionIo::new(
        client_tls,
        1,
        false,
        padding,
        b"v=2".to_vec(),
        Default::default(),
        0,
    ));
    session.send_padding = false;
    (session, server_tls)
}

async fn cancel_backpressured_shutdown(
    timers: AnyTlsTimers,
) -> (
    Arc<AnyTlsPool>,
    EgressRuntime,
    tokio_rustls::server::TlsStream<tokio::io::DuplexStream>,
) {
    let (session, mut peer) = buffered_session().await;
    let egress = EgressRuntime::default();
    let pool = AnyTlsPool::new(timers, 1);
    let mut stream = AnyTlsStream::open(
        session,
        Arc::downgrade(&pool),
        egress.clone(),
        timers,
        b"first",
        &[],
    )
    .await
    .unwrap();
    for cmd in [CMD_SETTINGS, CMD_SYN, CMD_PSH] {
        assert_eq!(read_raw_frame(&mut peer).await.unwrap().unwrap().0.cmd, cmd);
    }
    // Fill the carrier and most of rustls's 64 KiB output buffer. TLS can
    // still accept the FIN when the upload ends, but cannot flush it yet.
    stream.write_all(&[1; 200]).await.unwrap();
    stream.write_all(&vec![2; 65_450]).await.unwrap();
    write_raw_frame(&mut peer, CMD_FIN, 1, &[]).await.unwrap();
    assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
    std::future::poll_fn(|cx| {
        assert!(
            tokio::io::AsyncWrite::poll_shutdown(std::pin::Pin::new(&mut stream), cx).is_pending()
        );
        std::task::Poll::Ready(())
    })
    .await;
    drop(stream);
    (pool, egress, peer)
}

#[tokio::test(start_paused = true)]
async fn cancelled_shutdown_flushes_the_upload_and_fin_before_reuse() {
    let timers = AnyTlsTimers::default();
    let (pool, egress, mut peer) = cancel_backpressured_shutdown(timers).await;
    assert_eq!(pool.idle_len(), 0, "TLS was still blocked at drop");
    tokio::time::timeout(timers.recycle_fin_timeout, async {
        for (byte, len) in [(1, 200), (2, 65_450)] {
            let (frame, body) = read_raw_frame(&mut peer).await.unwrap().unwrap();
            assert_eq!((frame.cmd, frame.sid, body.len()), (CMD_PSH, 1, len));
            assert!(body.iter().all(|&b| b == byte));
        }
        let (fin, _) = read_raw_frame(&mut peer).await.unwrap().unwrap();
        assert_eq!((fin.cmd, fin.sid, fin.len), (CMD_FIN, 1, 0));
    })
    .await
    .expect("the peer must receive the upload and FIN without a new checkout");
    write_raw_frame(&mut peer, CMD_HEART_REQUEST, 23, &[])
        .await
        .unwrap();

    let session = pool
        .take_idle(&egress)
        .expect("reuse the session when the peer resumes reading");
    let check_frames = async {
        for (cmd, sid) in [(CMD_HEART_RESPONSE, 23), (CMD_SYN, 2), (CMD_PSH, 2)] {
            let (frame, body) = read_raw_frame(&mut peer).await.unwrap().unwrap();
            assert_eq!((frame.cmd, frame.sid), (cmd, sid));
            if sid == 2 && cmd == CMD_PSH {
                assert_eq!(body, b"next");
            }
        }
    };
    let open = AnyTlsStream::open(session, Arc::downgrade(&pool), egress, timers, b"next", &[]);
    let (stream, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(open, check_frames)
    })
    .await
    .unwrap();
    drop(stream.unwrap());
}

#[tokio::test(start_paused = true)]
async fn cancelled_shutdown_closes_the_carrier_at_the_recycle_timeout() {
    let timers = AnyTlsTimers::default();
    let (pool, _egress, mut peer) = cancel_backpressured_shutdown(timers).await;
    tokio::time::advance(timers.recycle_fin_timeout).await;
    tokio::task::yield_now().await;
    assert_eq!(pool.idle_len(), 0);
    let err = write_raw_frame(&mut peer, CMD_HEART_REQUEST, 23, &[])
        .await
        .expect_err("the peer that never drained the upload must see a closed carrier");
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
}

#[tokio::test(start_paused = true)]
async fn idle_heartbeat_replies_share_the_next_streams_padded_open() {
    let (mut session, mut peer) = buffered_session().await;
    session.send_padding = true;
    session.padding.store(Arc::new(
        PaddingScheme::parse(b"stop=5\n3=512-512\n4=512-512").unwrap(),
    ));
    let egress = EgressRuntime::default();
    let timers = AnyTlsTimers::default();
    let pool = AnyTlsPool::new(timers, 1);
    let open = |session, target, early| {
        AnyTlsStream::open(
            session,
            Arc::downgrade(&pool),
            egress.clone(),
            timers,
            target,
            early,
        )
    };
    let mut first = open(session, b"first", &[]).await.unwrap();
    write_raw_frame(&mut peer, CMD_FIN, 1, &[]).await.unwrap();
    assert_eq!(first.read(&mut [0]).await.unwrap(), 0);
    first.shutdown().await.unwrap();
    drop(first);
    for cmd in [CMD_SETTINGS, CMD_SYN, CMD_PSH, CMD_FIN] {
        assert_eq!(read_raw_frame(&mut peer).await.unwrap().unwrap().0.cmd, cmd);
    }

    write_raw_frame(&mut peer, CMD_HEART_REQUEST, 23, &[])
        .await
        .unwrap();
    let reopen = open(pool.take_idle(&egress).unwrap(), b"next", b"probe");
    let read = async {
        let mut before_probe = Vec::new();
        loop {
            let (frame, body) = read_raw_frame(&mut peer).await.unwrap().unwrap();
            if frame.cmd == CMD_PSH && body == b"probe" {
                assert_eq!(frame.sid, 2);
                break;
            }
            before_probe.push((frame.cmd, frame.sid, usize::from(frame.len)));
        }
        assert_eq!(
            before_probe,
            [
                (CMD_HEART_RESPONSE, 23, 0),
                (CMD_SYN, 2, 0),
                (CMD_PSH, 2, 4),
                (CMD_WASTE, 0, 512 - 4 * HEADER_LEN - 4),
            ]
        );
        let (pad, body) = read_raw_frame(&mut peer).await.unwrap().unwrap();
        assert_eq!((pad.cmd, body.len()), (CMD_WASTE, 512 - 2 * HEADER_LEN - 5));
    };
    let (stream, ()) =
        tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(reopen, read) })
            .await
            .unwrap();
    drop(stream.unwrap());
}

#[tokio::test]
async fn waiting_writer_is_woken_beside_reader_even_when_heartbeat_is_answered() {
    let (session, mut server_tls) = buffered_session().await;
    let egress = EgressRuntime::default();

    let open_peer = tokio::spawn(async move {
        // Drain initial SYN + PSH frames from `AnyTlsStream::open`.
        let (h1, _) = read_raw_frame(&mut server_tls).await.unwrap().unwrap();
        assert_eq!(h1.cmd, CMD_SETTINGS);
        let (h2, _) = read_raw_frame(&mut server_tls).await.unwrap().unwrap();
        assert_eq!(h2.cmd, CMD_SYN);
        let (h3, _) = read_raw_frame(&mut server_tls).await.unwrap().unwrap();
        assert_eq!(h3.cmd, CMD_PSH);
        // Inject a HeartRequest so `poll_read` touches the write side while writer waits.
        write_raw_frame(&mut server_tls, CMD_HEART_REQUEST, 1, &[])
            .await
            .unwrap();
        server_tls
    });

    let stream = AnyTlsStream::open(
        session,
        Default::default(),
        egress,
        AnyTlsTimers::default(),
        b"init",
        &[],
    )
    .await
    .unwrap();
    let server_tls = open_peer.await.unwrap();

    struct FramePayloadReader<R> {
        inner: R,
        buf: BytesMut,
        data_left: usize,
        discard_left: usize,
    }

    impl<R: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for FramePayloadReader<R> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            out: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            use bytes::Buf as _;
            let this = &mut *self;
            loop {
                if this.data_left > 0 && !this.buf.is_empty() {
                    let n = this.buf.len().min(this.data_left).min(out.remaining());
                    out.put_slice(&this.buf[..n]);
                    this.buf.advance(n);
                    this.data_left -= n;
                    return std::task::Poll::Ready(Ok(()));
                }
                if this.discard_left > 0 && !this.buf.is_empty() {
                    let n = this.buf.len().min(this.discard_left);
                    this.buf.advance(n);
                    this.discard_left -= n;
                    continue;
                }
                if this.data_left == 0 && this.discard_left == 0 && this.buf.len() >= HEADER_LEN {
                    let mut hdr = [0_u8; HEADER_LEN];
                    hdr.copy_from_slice(&this.buf[..HEADER_LEN]);
                    this.buf.advance(HEADER_LEN);
                    let parsed = FrameHeader::decode(hdr);
                    if parsed.cmd == CMD_PSH {
                        this.data_left = usize::from(parsed.len);
                    } else {
                        this.discard_left = usize::from(parsed.len);
                    }
                    continue;
                }
                let mut tmp = [0_u8; 1024];
                let mut rb = tokio::io::ReadBuf::new(&mut tmp);
                std::task::ready!(std::pin::Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                if rb.filled().is_empty() {
                    return std::task::Poll::Ready(Ok(()));
                }
                this.buf.extend_from_slice(rb.filled());
            }
        }
    }

    crate::test_support::assert_a_waiting_writer_is_woken_beside_a_reader(
        stream,
        FramePayloadReader {
            inner: server_tls,
            buf: BytesMut::new(),
            data_left: 0,
            discard_left: 0,
        },
    )
    .await;
}

#[tokio::test]
async fn sequential_streams_reuse_newest_session_and_accept_pushed_padding_scheme() {
    let (acceptor, _) = tls_pair();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let expected_pw = password_sha256("s3cr3t");
    let accepted_conns = Arc::new(AtomicUsize::new(0));
    let accepted_counter = Arc::clone(&accepted_conns);

    let custom_scheme = b"stop=3\n0=12-12\n1=80-80\n2=90-90";

    let server_task = tokio::spawn(async move {
        // Session 1: accepts sid=1, pushes updated padding scheme, then serves sid=2!
        let (tcp1, _) = listener.accept().await.unwrap();
        accepted_counter.fetch_add(1, Ordering::SeqCst);
        let mut tls1 = acceptor.accept(tcp1).await.unwrap();
        let (pw, pad0) = read_auth(&mut tls1).await.unwrap();
        assert_eq!(pw, expected_pw);
        assert_eq!(pad0, 30, "first session uses default padding0=30");

        let mut seen_syn = 0_u32;
        let mut collected = Vec::new();
        while let Some((hdr, body)) = read_raw_frame(&mut tls1).await.unwrap() {
            match hdr.cmd {
                CMD_SETTINGS => {
                    let text = std::str::from_utf8(&body).unwrap();
                    assert!(text.contains("v=2"));
                    assert!(text.contains("client=egrio/"));
                    write_raw_frame(&mut tls1, CMD_UPDATE_PADDING_SCHEME, 0, custom_scheme)
                        .await
                        .unwrap();
                    write_raw_frame(&mut tls1, CMD_SERVER_SETTINGS, 0, b"v=2")
                        .await
                        .unwrap();
                }
                CMD_WASTE => {}
                CMD_SYN => {
                    seen_syn = hdr.sid;
                    write_raw_frame(&mut tls1, CMD_SYNACK, hdr.sid, &[])
                        .await
                        .unwrap();
                }
                CMD_PSH if hdr.sid == seen_syn => {
                    collected.extend_from_slice(&body);
                    // Wait until we have `[target_socks_addr] + "pingX"`
                    if collected.windows(5).any(|w| w.starts_with(b"ping")) {
                        let (_, addr_len) = parse_socks_address(&collected).unwrap();
                        let msg = &collected[addr_len..];
                        // Also inject a stale frame for sid=1 when serving sid=2 to prove isolation!
                        if seen_syn == 2 {
                            write_raw_frame(&mut tls1, CMD_PSH, 1, b"stale-sid1-garbage")
                                .await
                                .unwrap();
                            write_raw_frame(&mut tls1, CMD_FIN, 1, &[]).await.unwrap();
                        }
                        let mut reply = b"pong:".to_vec();
                        reply.extend_from_slice(msg);
                        write_raw_frame(&mut tls1, CMD_PSH, seen_syn, &reply)
                            .await
                            .unwrap();
                        write_raw_frame(&mut tls1, CMD_FIN, seen_syn, &[])
                            .await
                            .unwrap();
                        collected.clear();
                    }
                }
                CMD_FIN if hdr.sid == 2 => break,
                CMD_FIN => {}
                other => panic!("unexpected frame cmd {other}"),
            }
        }

        // Session 2 (opened concurrently later): must present updated padding0 == 12!
        let (tcp2, _) = listener.accept().await.unwrap();
        accepted_counter.fetch_add(1, Ordering::SeqCst);
        let mut tls2 = acceptor.accept(tcp2).await.unwrap();
        let (pw2, pad0_second) = read_auth(&mut tls2).await.unwrap();
        assert_eq!(pw2, expected_pw);
        assert_eq!(
            pad0_second, 12,
            "subsequent session uses server-pushed padding-scheme (0=12-12)"
        );
        while let Some((hdr, _)) = read_raw_frame(&mut tls2).await.unwrap() {
            if hdr.cmd == CMD_SYN {
                write_raw_frame(&mut tls2, CMD_SERVER_SETTINGS, 0, b"v=2")
                    .await
                    .unwrap();
                write_raw_frame(&mut tls2, CMD_SYNACK, hdr.sid, &[])
                    .await
                    .unwrap();
                write_raw_frame(&mut tls2, CMD_PSH, hdr.sid, b"second-session-ok")
                    .await
                    .unwrap();
                write_raw_frame(&mut tls2, CMD_FIN, hdr.sid, &[])
                    .await
                    .unwrap();
            } else if hdr.cmd == CMD_FIN {
                // Let the client finish its request and acknowledge the close
                // before dropping a socket that might still have unread data.
                break;
            }
        }
    });

    let connector = AnyTlsConnector::new(
        addr.ip().to_string(),
        addr.port(),
        Dialer::default(),
        &AnyTlsNodeOptions {
            password: "s3cr3t".into(),
            tls: NodeTlsOptions {
                server_name: Some("localhost".into()),
                insecure: true,
                alpn: None,
            },
            ..Default::default()
        },
    );
    let egress = EgressRuntime::default();
    let target = ConnectTarget {
        host: "example.com".into(),
        port: 443,
    };

    // Stream 1 (`sid = 1`)
    let mut s1 = connector
        .connect_stream(&egress, &target, b"ping1")
        .await
        .unwrap();
    let mut out1 = Vec::new();
    s1.read_to_end(&mut out1).await.unwrap();
    assert_eq!(out1, b"pong:ping1");
    assert_eq!(
        s1.write(b"late").await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    s1.shutdown().await.unwrap();
    drop(s1);
    assert_eq!(connector.idle_sessions(), 1);
    assert_eq!(accepted_conns.load(Ordering::SeqCst), 1);

    // Stream 2 (`sid = 2`) reuses the pooled TLS session (still 1 TCP accept!)
    let established = Arc::new(AtomicBool::new(false));
    let mut s2 = connector
        .connect_stream(&egress.with_hop_witness(&established), &target, b"ping2")
        .await
        .unwrap();
    assert!(
        !established.load(Ordering::Relaxed),
        "local writes do not confirm the reused hop"
    );
    let mut out2 = Vec::new();
    s2.read_to_end(&mut out2).await.unwrap();
    assert_eq!(out2, b"pong:ping2");
    s2.shutdown().await.unwrap();

    // While `s2` is still held out of the pool, opening `s3` dials a 2nd TLS session
    // which must use the server-pushed `paddingScheme` (`padding0 = 12`).
    let mut s3 = connector
        .connect_stream(&egress, &target, b"ping3")
        .await
        .unwrap();
    let mut out3 = Vec::new();
    s3.read_to_end(&mut out3).await.unwrap();
    assert_eq!(out3, b"second-session-ok");
    s3.shutdown().await.unwrap();
    drop((s2, s3));

    server_task.await.unwrap();
}

#[tokio::test]
async fn wrong_password_close_synack_refusal_and_synack_timeout_are_enforced() {
    let (acceptor, _) = tls_pair();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        // 1. Wrong password: close TLS immediately with 0 frames.
        let (tcp1, _) = listener.accept().await.unwrap();
        let mut tls1 = acceptor.accept(tcp1).await.unwrap();
        let _ = read_auth(&mut tls1).await.unwrap();
        drop(tls1);

        // 2. Target refused via v2 `CMD_SYNACK` error payload; then reused on sid=2
        //    where server stalls silently to trigger `synack_timeout`!
        let (tcp2, _) = listener.accept().await.unwrap();
        let mut tls2 = acceptor.accept(tcp2).await.unwrap();
        let _ = read_auth(&mut tls2).await.unwrap();
        while let Some((hdr, _)) = read_raw_frame(&mut tls2).await.unwrap() {
            if hdr.cmd == CMD_SYN && hdr.sid == 1 {
                write_raw_frame(&mut tls2, CMD_SERVER_SETTINGS, 0, b"v=2")
                    .await
                    .unwrap();
                write_raw_frame(
                    &mut tls2,
                    CMD_SYNACK,
                    1,
                    b"dial tcp 203.0.113.1:443: connection refused",
                )
                .await
                .unwrap();
                write_raw_frame(&mut tls2, CMD_FIN, 1, &[]).await.unwrap();
            } else if hdr.cmd == CMD_SYN && hdr.sid == 2 {
                // Blackhole sid=2: send no SYNACK so client's synack_timeout fires.
                tokio::time::sleep(Duration::from_millis(200)).await;
                break;
            }
        }
    });

    let timers = AnyTlsTimers {
        idle_check_interval: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(5),
        synack_timeout: Duration::from_millis(60),
        half_frame_timeout: Duration::from_secs(5),
        recycle_fin_timeout: Duration::from_secs(1),
    };
    let connector = AnyTlsConnector::with_timers(
        addr.ip().to_string(),
        addr.port(),
        Dialer::default(),
        &AnyTlsNodeOptions {
            password: "pw".into(),
            tls: NodeTlsOptions {
                server_name: Some("localhost".into()),
                insecure: true,
                alpn: None,
            },
            ..Default::default()
        },
        Some(timers),
    );
    let egress = EgressRuntime::default();
    let target = ConnectTarget {
        host: "203.0.113.1".into(),
        port: 443,
    };

    // 1. Server closes without `CMD_FIN` -> `UnexpectedEof`, never pooled.
    let mut bad = connector
        .connect_stream(&egress, &target, b"hello")
        .await
        .unwrap();
    let mut buf = [0_u8; 16];
    let err = bad.read(&mut buf).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    drop(bad);
    assert_eq!(connector.idle_sessions(), 0);

    // 2. Server reports target refusal via `CMD_SYNACK` error text; session stays reusable.
    let mut refused = connector
        .connect_stream(&egress, &target, &[])
        .await
        .unwrap();
    let err = refused.read(&mut buf).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
    assert!(err.to_string().contains("connection refused"), "{err}");
    refused.shutdown().await.unwrap();
    drop(refused);
    assert_eq!(connector.idle_sessions(), 1);

    // 3. Reused v2 session (`sid = 2`) blackholes -> `synack_timeout` fires and drops session.
    let mut blackholed = connector
        .connect_stream(&egress, &target, &[])
        .await
        .unwrap();
    let err = blackholed.read(&mut buf).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    drop(blackholed);
    assert_eq!(connector.idle_sessions(), 0);

    let _ = server_task.await;
}

#[tokio::test]
async fn idle_pool_honors_min_idle_session_and_evicts_excess_sessions() {
    let (acceptor, _) = tls_pair();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let mut peers = Vec::new();
        for _ in 0..2 {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let _ = read_auth(&mut tls).await.unwrap();
            while let Some((hdr, _)) = read_raw_frame(&mut tls).await.unwrap() {
                if hdr.cmd == CMD_SYN {
                    write_raw_frame(&mut tls, CMD_SERVER_SETTINGS, 0, b"v=2")
                        .await
                        .unwrap();
                    write_raw_frame(&mut tls, CMD_SYNACK, hdr.sid, &[])
                        .await
                        .unwrap();
                    write_raw_frame(&mut tls, CMD_FIN, hdr.sid, &[])
                        .await
                        .unwrap();
                    break;
                }
            }
            peers.push(tls);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    });

    let timers = AnyTlsTimers {
        idle_check_interval: Duration::from_millis(30),
        idle_timeout: Duration::from_millis(60),
        synack_timeout: Duration::from_secs(1),
        half_frame_timeout: Duration::from_secs(5),
        recycle_fin_timeout: Duration::from_secs(1),
    };
    let connector = AnyTlsConnector::with_timers(
        addr.ip().to_string(),
        addr.port(),
        Dialer::default(),
        &AnyTlsNodeOptions {
            password: "pw".into(),
            min_idle_session: Some(1),
            tls: NodeTlsOptions {
                server_name: Some("localhost".into()),
                insecure: true,
                alpn: None,
            },
            ..Default::default()
        },
        Some(timers),
    );
    let egress = EgressRuntime::default();
    let target = ConnectTarget {
        host: "example.com".into(),
        port: 80,
    };

    // Open two concurrent streams so two sessions enter the pool.
    let mut s1 = connector
        .connect_stream(&egress, &target, &[])
        .await
        .unwrap();
    let mut s2 = connector
        .connect_stream(&egress, &target, &[])
        .await
        .unwrap();
    let mut empty = Vec::new();
    s1.read_to_end(&mut empty).await.unwrap();
    s2.read_to_end(&mut empty).await.unwrap();
    s1.shutdown().await.unwrap();
    s2.shutdown().await.unwrap();
    drop((s1, s2));
    assert_eq!(connector.idle_sessions(), 2);

    // Wait past `idle_timeout`: excess session is evicted while `min_idle_session = 1` stays.
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(connector.idle_sessions(), 1);

    // Retiring the egress policy drops all remaining idle sessions immediately.
    let _ = egress.retire_policy();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(connector.idle_sessions(), 0);

    let _ = server_task.await;
}

async fn pool_connector(timers: AnyTlsTimers) -> AnyTlsConnector {
    let (acceptor, _) = tls_pair();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let mut tls = acceptor.accept(tcp).await.unwrap();
                read_auth(&mut tls).await.unwrap();
                while let Some((header, _)) = read_raw_frame(&mut tls).await.unwrap() {
                    if header.cmd == CMD_PSH {
                        write_raw_frame(&mut tls, CMD_FIN, header.sid, &[])
                            .await
                            .unwrap();
                    }
                }
            });
        }
    });
    AnyTlsConnector::with_timers(
        addr.ip().to_string(),
        addr.port(),
        Dialer::default(),
        &AnyTlsNodeOptions {
            password: "test".into(),
            tls: NodeTlsOptions {
                insecure: true,
                ..Default::default()
            },
            ..Default::default()
        },
        Some(timers),
    )
}

/// The peer has finished the stream, but it is checked out until dropped.
async fn finished_stream(
    connector: &AnyTlsConnector,
    egress: &EgressRuntime,
) -> crate::outbound::BoxedOutboundStream {
    let target = ConnectTarget::from_ipv4(Ipv4Addr::LOCALHOST, 80);
    let mut stream = connector
        .connect_stream(egress, &target, &[])
        .await
        .unwrap();
    assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
    stream.shutdown().await.unwrap();
    stream
}

#[tokio::test]
async fn returning_a_stream_after_a_network_change_does_not_repopulate_the_pool() {
    let connector = pool_connector(AnyTlsTimers::default()).await;
    let egress = EgressRuntime::default();
    let stream = finished_stream(&connector, &egress).await;
    connector.network_changed(&Default::default(), &egress);
    drop(stream);
    assert_eq!(connector.idle_sessions(), 0);
    drop(finished_stream(&connector, &egress).await);
    assert_eq!(connector.idle_sessions(), 1);
}

#[tokio::test]
async fn a_reused_connector_cleans_up_each_policy_independently() {
    let connector = pool_connector(AnyTlsTimers::default()).await;
    let old = EgressRuntime::default();
    let next = old.with_ipv6_policy(true);
    let late = finished_stream(&connector, &old).await;
    drop(finished_stream(&connector, &old).await);
    old.retire_policy().wait().await;
    drop(finished_stream(&connector, &next).await);
    drop(late);
    assert_eq!(connector.idle_sessions(), 1);
    next.retire_policy().wait().await;
    assert_eq!(connector.idle_sessions(), 0);
}

#[tokio::test]
async fn idle_cleanup_observes_the_configured_check_interval() {
    let connector = pool_connector(AnyTlsTimers {
        idle_check_interval: Duration::from_secs(30),
        idle_timeout: Duration::from_secs(10),
        ..Default::default()
    })
    .await;
    let egress = EgressRuntime::default();
    let stream = finished_stream(&connector, &egress).await;
    tokio::time::pause();
    drop(stream);
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(15)).await;
    tokio::task::yield_now().await;
    assert_eq!(connector.idle_sessions(), 1, "first check is due at 30 s");
    tokio::time::advance(Duration::from_secs(16)).await;
    tokio::task::yield_now().await;
    assert_eq!(connector.idle_sessions(), 0);
}

#[tokio::test]
async fn checkout_expires_excess_sessions_before_the_next_scan() {
    let timers = AnyTlsTimers {
        idle_timeout: Duration::from_secs(10),
        idle_check_interval: Duration::from_secs(30),
        ..Default::default()
    };
    let pool = AnyTlsPool::new(timers, 1);
    let egress = EgressRuntime::default();
    let (oldest, _first_peer) = buffered_session().await;
    let (mut middle, _second_peer) = buffered_session().await;
    let (mut newest, _third_peer) = buffered_session().await;
    middle.seq = 2;
    newest.seq = 3;
    tokio::time::pause();
    pool.put_idle(newest, &egress);
    pool.put_idle(oldest, &egress);
    tokio::time::advance(Duration::from_secs(8)).await;
    pool.put_idle(middle, &egress);
    tokio::time::advance(Duration::from_secs(3)).await;
    assert_eq!(pool.idle_len(), 3, "the scheduled scan is not due");
    assert_eq!(
        pool.take_idle(&egress).unwrap().seq,
        3,
        "reserved by creation order"
    );
    assert_eq!(
        pool.take_idle(&egress).unwrap().seq,
        2,
        "still fresh by return time"
    );
    assert!(
        pool.take_idle(&egress).is_none(),
        "expired excess must not become a reserve"
    );
}

#[tokio::test]
async fn the_first_idle_scan_is_anchored_at_the_first_return() {
    let connector = pool_connector(AnyTlsTimers::default()).await;
    let egress = EgressRuntime::default();
    let stream = finished_stream(&connector, &egress).await;
    tokio::time::pause();
    drop(stream);
    // The cleanup task first gets to run five seconds after the return.
    tokio::time::advance(Duration::from_secs(5)).await;
    tokio::task::yield_now().await;
    // Cross the first scheduled tick, still well before 35 s (a scan
    // measured from when the task first ran).
    tokio::time::advance(Duration::from_secs(26)).await;
    tokio::task::yield_now().await;
    assert_eq!(connector.idle_sessions(), 0);
}

#[tokio::test]
async fn a_failed_early_write_is_not_replayed_on_a_fresh_connection() {
    let (acceptor, _) = tls_pair();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (done, finished) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        read_auth(&mut tls).await.unwrap();
        while let Some((hdr, body)) = read_raw_frame(&mut tls).await.unwrap() {
            if hdr.cmd == CMD_PSH && hdr.sid == 1 {
                write_raw_frame(&mut tls, CMD_FIN, 1, &[]).await.unwrap();
            }
            if hdr.cmd == CMD_PSH && hdr.sid == 2 && body.starts_with(b"POST ") {
                break;
            }
        }
        // The peer has seen application bytes. Drop the carrier with the
        // rest of the upload still in flight.
        drop(tls);
        tokio::select! {
            accepted = listener.accept() => {
                let mut tls = acceptor.accept(accepted.unwrap().0).await.unwrap();
                read_auth(&mut tls).await.unwrap();
                while let Some((hdr, body)) = read_raw_frame(&mut tls).await.unwrap() {
                    assert!(!(hdr.cmd == CMD_PSH && body.starts_with(b"POST ")), "replayed request");
                }
            }
            _ = finished => {}
        }
    });
    let connector = AnyTlsConnector::new(
        addr.ip().to_string(),
        addr.port(),
        Dialer::default(),
        &AnyTlsNodeOptions {
            password: "test".into(),
            tls: NodeTlsOptions {
                insecure: true,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let egress = EgressRuntime::default();
    drop(finished_stream(&connector, &egress).await);
    let mut body = vec![0; 8 * 1024 * 1024];
    body[..5].copy_from_slice(b"POST ");
    let target = ConnectTarget::from_ipv4(Ipv4Addr::LOCALHOST, 80);
    assert!(tokio::time::timeout(
        Duration::from_secs(10),
        connector.connect_stream(&egress, &target, &body)
    )
    .await
    .unwrap()
    .is_err());
    let _ = done.send(());
    server.await.unwrap();
}

#[tokio::test]
async fn uot_v2_datagram_transport_relays_eim_batches_and_isolates_bad_targets() {
    let (acceptor, _) = tls_pair();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let _ = read_auth(&mut tls).await.unwrap();

        let mut stream_bytes = Vec::new();
        let mut sid = 0;
        while let Some((hdr, body)) = read_raw_frame(&mut tls).await.unwrap() {
            match hdr.cmd {
                CMD_SYN => {
                    sid = hdr.sid;
                    write_raw_frame(&mut tls, CMD_SERVER_SETTINGS, 0, b"v=2")
                        .await
                        .unwrap();
                    write_raw_frame(&mut tls, CMD_SYNACK, sid, &[])
                        .await
                        .unwrap();
                }
                CMD_PSH if hdr.sid == sid => {
                    stream_bytes.extend_from_slice(&body);
                    // Wait until preamble + 2 UoT datagrams arrive.
                    let (magic, c1) = parse_socks_address(&stream_bytes).unwrap();
                    assert_eq!(magic.host.as_str(), UOT_V2_MAGIC_HOST);
                    assert_eq!(magic.port, 0);
                    if stream_bytes.len() > c1 + 1 {
                        assert_eq!(stream_bytes[c1], 0x00, "IsConnect=false");
                        let (_, c2) = parse_socks_address(&stream_bytes[c1 + 1..]).unwrap();
                        let uot_frames = &stream_bytes[c1 + 1 + c2..];
                        let mut cursor = uot_frames;
                        let mut reader = UotDatagramReader::default();
                        if let Ok(Some((t1, p1))) = reader.read_frame(&mut cursor).await {
                            if let Ok(Some((t2, p2))) = reader.read_frame(&mut cursor).await {
                                let mut reply = Vec::new();
                                append_uot_datagram(&mut reply, &t1, &p1).unwrap();
                                append_uot_datagram(&mut reply, &t2, &p2).unwrap();
                                write_raw_frame(&mut tls, CMD_PSH, sid, &reply)
                                    .await
                                    .unwrap();
                                write_raw_frame(&mut tls, CMD_FIN, sid, &[]).await.unwrap();
                                break;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    });

    let connector = AnyTlsConnector::new(
        addr.ip().to_string(),
        addr.port(),
        Dialer::default(),
        &AnyTlsNodeOptions {
            password: "pw".into(),
            udp: true,
            tls: NodeTlsOptions {
                server_name: Some("localhost".into()),
                insecure: true,
                alpn: None,
            },
            ..Default::default()
        },
    );
    let egress = EgressRuntime::default();
    let first = ConnectTarget {
        host: "1.1.1.1".into(),
        port: 53,
    };
    let second = ConnectTarget {
        host: "dns.google".into(),
        port: 5353,
    };
    let bad_scoped = ConnectTarget {
        host: "fe80::1%en0".into(),
        port: 53,
    };

    let mut transport = connector.connect_datagram(&egress, &first).await.unwrap();
    let batch = vec![
        (bad_scoped, b"bad".to_vec()),
        (first.clone(), b"q1".to_vec()),
        (second.clone(), b"q2".to_vec()),
    ];
    let err = transport
        .sender
        .send_batch(&batch)
        .await
        .expect_err("scoped IPv6 rejected without killing valid items");
    assert!(matches!(err, DatagramError::Rejected(_)));
    assert!(err.is_packet_error(DatagramOperation::Send));

    assert_eq!(
        transport.receiver.recv().await.unwrap(),
        Some((first, b"q1".to_vec()))
    );
    assert_eq!(
        transport.receiver.recv().await.unwrap(),
        Some((second, b"q2".to_vec()))
    );
    assert_eq!(transport.receiver.recv().await.unwrap(), None);

    server_task.await.unwrap();
}

#[tokio::test]
async fn half_close_shutdown_does_not_truncate_server_reply_when_peer_treats_fin_as_full_close() {
    let (acceptor, _) = tls_pair();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let _ = read_auth(&mut tls).await.unwrap();

        let (mut rd, mut wr) = tokio::io::split(tls);
        let fin_received = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fin_flag = Arc::clone(&fin_received);
        let (req_ready_tx, req_ready_rx) = tokio::sync::oneshot::channel::<u32>();

        // Reader models `anytls-go` `session.recvLoop`: receiving `cmdFIN`
        // immediately sets `dieErr = net.ErrClosed` (`fin_received = true`).
        let reader = tokio::spawn(async move {
            let mut tx = Some(req_ready_tx);
            while let Some((hdr, body)) = read_raw_frame(&mut rd).await.unwrap() {
                if hdr.cmd == CMD_PSH && body.ends_with(b"GET /\r\n\r\n") {
                    if let Some(t) = tx.take() {
                        let _ = t.send(hdr.sid);
                    }
                } else if hdr.cmd == CMD_FIN {
                    fin_flag.store(true, Ordering::SeqCst);
                    break;
                }
            }
        });

        let sid = req_ready_rx.await.unwrap();
        write_raw_frame(&mut wr, CMD_SERVER_SETTINGS, 0, b"v=2")
            .await
            .unwrap();
        write_raw_frame(&mut wr, CMD_SYNACK, sid, &[])
            .await
            .unwrap();
        // Give client's `shutdown()` time to flush if it mistakenly sent `CMD_FIN`.
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            !fin_received.load(Ordering::SeqCst),
            "client poll_shutdown must not emit CMD_FIN before server finishes replying"
        );
        write_raw_frame(&mut wr, CMD_PSH, sid, &[0xab; 32 * 1024])
            .await
            .unwrap();
        write_raw_frame(&mut wr, CMD_FIN, sid, &[]).await.unwrap();
        reader.await.unwrap();
    });

    let connector = AnyTlsConnector::new(
        addr.ip().to_string(),
        addr.port(),
        Dialer::default(),
        &AnyTlsNodeOptions {
            password: "pw".into(),
            tls: NodeTlsOptions {
                server_name: Some("localhost".into()),
                insecure: true,
                alpn: None,
            },
            ..Default::default()
        },
    );
    let egress = EgressRuntime::default();
    let target = ConnectTarget {
        host: "example.com".into(),
        port: 80,
    };

    let mut stream = connector
        .connect_stream(&egress, &target, b"GET /\r\n\r\n")
        .await
        .unwrap();
    // Client half-closes upload before reading server's response.
    stream.shutdown().await.unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply.len(), 32 * 1024);
    assert!(reply.iter().all(|&b| b == 0xab));
    drop(stream);

    server_task.await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        connector.idle_sessions(),
        1,
        "session recycled after deferred CMD_FIN"
    );
}
