use std::net::Ipv4Addr;
use std::task::Context;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::certificate::server_config_from_pem;
use crate::egress::EgressRuntime;
use crate::outbound::{Dialer, OutboundConnector};
use crate::profile::{AnyTlsNodeOptions, NodeTlsOptions, RouteRule, RuleKind, RuntimeProfile};
use crate::protocols::anytls::codec::{append_frame, append_frame_header, encode_auth_packet};
use crate::protocols::anytls::connector::AnyTlsConnector;
use crate::target::ConnectTarget;
use crate::test_support::{
    assert_a_reload_kept_and_revoked, assert_a_waiting_writer_is_woken_beside_a_reader,
    self_signed_pem,
};

fn users(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(n, p)| ((*n).to_string(), (*p).to_string()))
        .collect()
}

#[tokio::test]
async fn a_carrier_ending_without_stream_fin_reports_truncation() {
    let (writer, _pump) = SessionWriter::new(1024, CancellationToken::new(), tokio::io::sink());
    let (tx, rx) = mpsc::unbounded_channel();
    let mut stream = AnyTlsServerStream::new(1, rx, writer);
    drop(tx);
    let error = stream.read(&mut [0; 1]).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn data_and_fin_stay_in_order_and_each_flush_waits_for_its_stream() {
    let (wire, mut peer) = tokio::io::duplex(8);
    let (writer, pump) = SessionWriter::new(1024, CancellationToken::new(), wire);
    let (_tx1, rx1) = mpsc::unbounded_channel();
    let (_tx2, rx2) = mpsc::unbounded_channel();
    let mut first = AnyTlsServerStream::new(1, rx1, writer.clone());
    let mut second = AnyTlsServerStream::new(2, rx2, writer.clone());
    first.write_all(b"first response").await.unwrap();
    let mut first_flushed = writer.flush().unwrap();
    second.write_all(b"second response").await.unwrap();
    let mut second_flushed = writer.flush().unwrap();
    writer.control(CMD_FIN, 1, &[]);

    let pump = tokio::spawn(pump);
    // The carrier only has room for a header and one byte of the first frame.
    let mut first_header = [0; HEADER_LEN];
    peer.read_exact(&mut first_header).await.unwrap();
    assert_eq!(
        FrameHeader::decode(first_header),
        FrameHeader {
            cmd: CMD_PSH,
            sid: 1,
            len: 14
        }
    );
    assert!(matches!(
        first_flushed.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));
    assert!(matches!(
        second_flushed.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));
    let mut body = [0; 14];
    peer.read_exact(&mut body).await.unwrap();
    assert_eq!(&body, b"first response");
    timeout(Duration::from_secs(2), first_flushed)
        .await
        .expect("a later blocked stream cannot delay this flush")
        .unwrap();
    assert!(matches!(
        second_flushed.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));
    let (header, body) = read_raw_frame(&mut peer).await.unwrap().unwrap();
    assert_eq!(
        (header.cmd, header.sid, body.as_slice()),
        (CMD_PSH, 2, b"second response".as_slice())
    );
    let (header, body) = read_raw_frame(&mut peer).await.unwrap().unwrap();
    assert_eq!((header.cmd, header.sid, body.len()), (CMD_FIN, 1, 0));
    second_flushed.await.unwrap();
    drop((writer, first, second));
    pump.await.unwrap().unwrap();
}

#[test]
fn user_table_rejects_empty_or_duplicate_entries() {
    assert!(AnyTlsUserTable::from_users(&[])
        .err()
        .unwrap()
        .contains("at least one user"));
    assert!(AnyTlsUserTable::from_users(&users(&[(" ", "pw")]))
        .err()
        .unwrap()
        .contains("empty"));
    assert!(AnyTlsUserTable::from_users(&users(&[("alice", "")]))
        .err()
        .unwrap()
        .contains("empty"));
    assert!(
        AnyTlsUserTable::from_users(&users(&[("alice", "pw1"), ("alice", "pw2")]))
            .err()
            .unwrap()
            .contains("duplicate AnyTLS user")
    );
    assert!(
        AnyTlsUserTable::from_users(&users(&[("alice", "same"), ("bob", "same")]))
            .err()
            .unwrap()
            .contains("duplicate AnyTLS password")
    );
}

#[test]
fn a_reload_keeps_the_token_of_a_user_that_stays_and_returns_the_others() {
    let token = |table: &AnyTlsUserTable, pw: &str| {
        table
            .authenticate(&password_sha256(pw))
            .expect("user exists")
            .1
    };
    let first = AnyTlsUserTable::from_users(&users(&[
        ("stays", "stays-pw"),
        ("rotates", "old-pw"),
        ("renamed", "renamed-pw"),
        ("leaves", "leaves-pw"),
    ]))
    .unwrap();
    let stays = token(&first, "stays-pw");
    let gone = [
        token(&first, "old-pw"),
        token(&first, "renamed-pw"),
        token(&first, "leaves-pw"),
    ];

    let (second, revoked) = first
        .reload_from(&users(&[
            ("stays", "stays-pw"),
            ("rotates", "new-pw"),
            ("renamed-new", "renamed-pw"),
            ("added", "added-pw"),
        ]))
        .unwrap();
    let stays_next = token(&second, "stays-pw");
    let fresh = [
        token(&second, "new-pw"),
        token(&second, "renamed-pw"),
        token(&second, "added-pw"),
    ];

    assert_a_reload_kept_and_revoked(&stays, &gone, revoked, &stays_next, &fresh);
}

#[tokio::test]
async fn server_stream_wakes_waiting_writer_beside_reader() {
    // Tiny 256-byte duplex + 1024-byte session write window forces `poll_write`
    // to park on `write_budget` while `poll_read` is polled concurrently.
    let (server_raw, client_raw) = tokio::io::duplex(256);
    let (writer, pump) = SessionWriter::new(1024, CancellationToken::new(), server_raw);
    let writer_task = tokio::spawn(pump);
    let (_rx_tx, rx) = mpsc::unbounded_channel();
    let stream = AnyTlsServerStream::new(1, rx, writer);

    struct Deframer<R> {
        inner: R,
        buf: BytesMut,
        data_left: usize,
        discard_left: usize,
    }

    impl<R: AsyncRead + Unpin> AsyncRead for Deframer<R> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            out: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = &mut *self;
            loop {
                if this.data_left > 0 && !this.buf.is_empty() {
                    let n = this.buf.len().min(this.data_left).min(out.remaining());
                    out.put_slice(&this.buf[..n]);
                    this.buf.advance(n);
                    this.data_left -= n;
                    return Poll::Ready(Ok(()));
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
                let mut tmp = [0_u8; 512];
                let mut rb = ReadBuf::new(&mut tmp);
                std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                if rb.filled().is_empty() {
                    return Poll::Ready(Ok(()));
                }
                this.buf.extend_from_slice(rb.filled());
            }
        }
    }

    assert_a_waiting_writer_is_woken_beside_a_reader(
        stream,
        Deframer {
            inner: client_raw,
            buf: BytesMut::new(),
            data_left: 0,
            discard_left: 0,
        },
    )
    .await;
    writer_task.await.unwrap().unwrap();
}

async fn read_raw_frame(
    io: &mut (impl AsyncRead + Unpin),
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

async fn spawn_test_server(
    limits: AnyTlsServerLimits,
    options: AnyTlsServerOptions,
) -> (
    SocketAddr,
    Arc<AnyTlsAcceptor>,
    watch::Sender<bool>,
    Arc<Semaphore>,
    NativeCoreDevice,
) {
    let (cert_pem, key_pem) = self_signed_pem();
    let server_cfg = server_config_from_pem(cert_pem.as_bytes(), key_pem.as_bytes(), &[]).unwrap();
    let security = Arc::new(ArcSwap::from_pointee(ServerStreamSecurity::Tls(
        tokio_rustls::TlsAcceptor::from(server_cfg),
    )));
    let table = AnyTlsUserTable::from_users(&users(&[("alice", "s3cr3t")])).unwrap();
    let padding = parse_server_padding(&options).unwrap();
    let auth_failures = Arc::new(AtomicU64::new(0));
    let acceptor = Arc::new(
        AnyTlsAcceptor::new(security, table, padding, auth_failures, 32).with_limits(limits),
    );

    let mut profile = RuntimeProfile::new("srv");
    profile.rules = vec![
        RouteRule {
            kind: RuleKind::DstPort,
            payload: Some("1".into()),
            outbound: "REJECT".into(),
            no_resolve: true,
        },
        RouteRule {
            kind: RuleKind::Match,
            payload: None,
            outbound: "DIRECT",
            no_resolve: true,
        },
    ]
    .into();
    let device = NativeCoreDevice::compile(&profile);
    let inner = Arc::new(StdMutex::new(CoreSessionManagerInner::default()));
    let session_slots = Arc::new(Semaphore::new(64));
    let quotas = ListenerQuotas::new(16, Arc::clone(&session_slots), 8, 16);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    tokio::spawn(run_anytls_listener(
        inner,
        1,
        listener,
        device.clone(),
        quotas,
        shutdown_rx,
        Arc::clone(&acceptor),
    ));
    (addr, acceptor, shutdown_tx, session_slots, device)
}

async fn open_v2_session(addr: SocketAddr) -> crate::tls::ClientTlsStream<TcpStream> {
    let tls_client = crate::tls::TlsClient::new(
        "localhost",
        &crate::tls::TlsClientOptions {
            insecure: true,
            ..Default::default()
        },
    )
    .unwrap();
    let mut tls = tls_client
        .connect(TcpStream::connect(addr).await.unwrap())
        .await
        .unwrap();
    let mut hello = BytesMut::from(encode_auth_packet(&password_sha256("s3cr3t"), 0).as_slice());
    append_frame(&mut hello, CMD_SETTINGS, 0, b"v=2");
    tls.write_all(&hello).await.unwrap();
    tls.flush().await.unwrap();
    tls
}

fn open_request(sid: u32, addr: SocketAddr) -> BytesMut {
    let mut request = BytesMut::new();
    append_frame_header(&mut request, CMD_SYN, sid, 0);
    let target = ConnectTarget::from_ip(addr.ip(), addr.port())
        .socks_address()
        .unwrap();
    append_frame(&mut request, CMD_PSH, sid, &target);
    request
}

async fn next_stream_frame(tls: &mut (impl AsyncRead + Unpin), sid: u32) -> (u8, Vec<u8>) {
    timeout(Duration::from_secs(3), async {
        loop {
            let (header, body) = read_raw_frame(tls)
                .await
                .unwrap()
                .expect("carrier remains open");
            if header.sid == sid {
                return (header.cmd, body);
            }
        }
    })
    .await
    .expect("stream frame arrives")
}

#[tokio::test]
async fn authenticated_carrier_releases_the_old_user_table_on_reload() {
    let (addr, acceptor, _shutdown, _, _) =
        spawn_test_server(Default::default(), Default::default()).await;
    let old = Arc::downgrade(&acceptor.users.load_full());
    let mut tls = open_v2_session(addr).await;
    loop {
        if next_stream_frame(&mut tls, 0).await.0 == CMD_SERVER_SETTINGS {
            break;
        }
    }
    let (table, padding, revoked) = acceptor
        .prepare_reload(
            &users(&[("alice", "s3cr3t"), ("bob", "other")]),
            &Default::default(),
        )
        .unwrap();
    assert!(revoked.is_empty());
    acceptor.commit_reload(table, padding);
    assert!(
        old.upgrade().is_none(),
        "authenticated carriers must release the credential snapshot"
    );
    let mut heart = BytesMut::new();
    append_frame_header(&mut heart, CMD_HEART_REQUEST, 0, 0);
    tls.write_all(&heart).await.unwrap();
    tls.flush().await.unwrap();
    assert_eq!(next_stream_frame(&mut tls, 0).await.0, CMD_HEART_RESPONSE);
}

#[tokio::test]
async fn rejected_route_reports_synack_before_fin() {
    let (addr, _, _shutdown, _, _) =
        spawn_test_server(Default::default(), Default::default()).await;
    let mut tls = open_v2_session(addr).await;
    tls.write_all(&open_request(1, (Ipv4Addr::LOCALHOST, 1).into()))
        .await
        .unwrap();
    tls.flush().await.unwrap();
    let (cmd, reason) = next_stream_frame(&mut tls, 1).await;
    assert_eq!(
        cmd, CMD_SYNACK,
        "route refusal must reach the client before EOF"
    );
    assert!(!reason.is_empty());
    assert_eq!(next_stream_frame(&mut tls, 1).await.0, CMD_FIN);
}

#[tokio::test]
async fn peer_fin_in_the_opening_burst_delivers_the_upload() {
    let (addr, _, _shutdown, _, _) =
        spawn_test_server(Default::default(), Default::default()).await;
    let mut tls = open_v2_session(addr).await;
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut open = open_request(1, target.local_addr().unwrap());
    append_frame(&mut open, CMD_PSH, 1, b"one-way request");
    append_frame_header(&mut open, CMD_FIN, 1, 0);
    tls.write_all(&open).await.unwrap();
    tls.shutdown().await.unwrap();

    let (mut peer, _) = timeout(Duration::from_secs(2), target.accept())
        .await
        .expect("the complete request before FIN is dialed")
        .unwrap();
    let mut upload = Vec::new();
    timeout(Duration::from_secs(2), peer.read_to_end(&mut upload))
        .await
        .expect("FIN follows all request bytes")
        .unwrap();
    assert_eq!(upload, b"one-way request");
}

#[tokio::test]
async fn uot_delivers_a_datagram_sent_immediately_before_fin() {
    use super::super::codec::{append_uot_connect_datagram, UOT_V2_MAGIC_HOST};
    let (addr, _, _shutdown, _, _) =
        spawn_test_server(Default::default(), Default::default()).await;
    let mut tls = open_v2_session(addr).await;
    let target = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let mut data = ConnectTarget {
        host: UOT_V2_MAGIC_HOST.into(),
        port: 0,
    }
    .socks_address()
    .unwrap();
    data.push(1);
    ConnectTarget::from_ip(
        Ipv4Addr::LOCALHOST.into(),
        target.local_addr().unwrap().port(),
    )
    .push_socks_address(&mut data)
    .unwrap();
    append_uot_connect_datagram(&mut data, b"last datagram").unwrap();
    let mut burst = BytesMut::new();
    append_frame_header(&mut burst, CMD_SYN, 1, 0);
    append_frame(&mut burst, CMD_PSH, 1, &data);
    append_frame_header(&mut burst, CMD_FIN, 1, 0);
    tls.write_all(&burst).await.unwrap();
    tls.flush().await.unwrap();
    let mut buf = [0; 32];
    let size = timeout(Duration::from_secs(2), target.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..size], b"last datagram");
}

#[tokio::test]
async fn peer_fin_frees_its_stream_id_and_target_eof_sends_one_fin() {
    let (addr, _, _shutdown, slots, device) = spawn_test_server(
        AnyTlsServerLimits {
            max_streams_per_session: 1,
            ..Default::default()
        },
        Default::default(),
    )
    .await;
    let mut tls = open_v2_session(addr).await;
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target_addr = target.local_addr().unwrap();
    tls.write_all(&open_request(1, target_addr)).await.unwrap();
    tls.flush().await.unwrap();
    assert_eq!(
        next_stream_frame(&mut tls, 1).await,
        (CMD_SYNACK, Vec::new())
    );
    let (mut first_peer, _) = target.accept().await.unwrap();
    let mut reuse = BytesMut::new();
    append_frame(&mut reuse, CMD_PSH, 1, b"last upload");
    append_frame_header(&mut reuse, CMD_FIN, 1, 0);
    reuse.extend_from_slice(&open_request(2, target_addr));
    tls.write_all(&reuse).await.unwrap();
    tls.flush().await.unwrap();
    let mut upload = Vec::new();
    timeout(Duration::from_secs(2), first_peer.read_to_end(&mut upload))
        .await
        .expect("the peer gets the upload and its end")
        .unwrap();
    assert_eq!(upload, b"last upload");
    let (header, body) = timeout(Duration::from_secs(3), read_raw_frame(&mut tls))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!((header.cmd, header.sid, body), (CMD_SYNACK, 2, Vec::new()));
    let (mut second_peer, _) = target.accept().await.unwrap();
    second_peer.write_all(b"last bytes").await.unwrap();
    second_peer.shutdown().await.unwrap();
    assert_eq!(
        next_stream_frame(&mut tls, 2).await,
        (CMD_PSH, b"last bytes".to_vec())
    );
    assert_eq!(next_stream_frame(&mut tls, 2).await.0, CMD_FIN);
    let mut heartbeat = BytesMut::new();
    append_frame_header(&mut heartbeat, CMD_HEART_REQUEST, 0, 0);
    tls.write_all(&heartbeat).await.unwrap();
    tls.flush().await.unwrap();
    let (header, _) = timeout(Duration::from_secs(2), read_raw_frame(&mut tls))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!((header.cmd, header.sid), (CMD_HEART_RESPONSE, 0));
    // The first target can keep reading until the upload and shutdown complete.
    first_peer.shutdown().await.unwrap();
    let _all = timeout(Duration::from_secs(2), slots.acquire_many(64))
        .await
        .expect("both relays release their slots with the carrier still open")
        .unwrap();
    let history = device.traffic_telemetry_snapshot();
    assert_eq!(
        history.completed_connections, 2,
        "{:?}",
        history.connections
    );
}

#[tokio::test]
async fn server_relays_client_connector_enforces_settings_alert_and_stream_caps() {
    let echo_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 1024];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                    let _ = s.shutdown().await;
                }
            });
        }
    });

    let limits = AnyTlsServerLimits {
        max_streams_per_session: 1,
        idle_session_timeout: Duration::from_millis(250),
        ..Default::default()
    };
    let (srv_addr, acceptor, shutdown_tx, _, _) = spawn_test_server(
        limits,
        AnyTlsServerOptions {
            padding_scheme: Some("stop=3\n0=16-16\n1=80-120\n2=100-150".into()),
        },
    )
    .await;

    // 1. Bad password increments `auth_failures` and fails client stream with `UnexpectedEof`.
    let bad_connector = AnyTlsConnector::new(
        srv_addr.ip().to_string(),
        srv_addr.port(),
        Dialer::default(),
        &AnyTlsNodeOptions {
            password: "wrong".into(),
            tls: NodeTlsOptions {
                server_name: Some("localhost".into()),
                insecure: true,
                alpn: None,
            },
            ..Default::default()
        },
    );
    let egress = EgressRuntime::default();
    let target = ConnectTarget::from_ip(echo_addr.ip(), echo_addr.port());
    let mut bad_stream = bad_connector
        .connect_stream(&egress, &target, b"hi")
        .await
        .unwrap();
    let mut rbuf = [0_u8; 16];
    assert_eq!(
        bad_stream.read(&mut rbuf).await.unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert_eq!(acceptor.auth_failures_handle().load(Ordering::Relaxed), 1);

    // 2. Valid `AnyTlsConnector` round-trips TCP + reuses session + receives updated padding scheme.
    let good_connector = AnyTlsConnector::new(
        srv_addr.ip().to_string(),
        srv_addr.port(),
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
    for msg in [b"hello-1".as_slice(), b"hello-2".as_slice()] {
        let mut s = good_connector
            .connect_stream(&egress, &target, msg)
            .await
            .unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, msg);
        s.shutdown().await.unwrap();
    }

    // 3. Raw protocol checks: sending `CMD_SYN` before `CMD_SETTINGS` triggers `CMD_ALERT`,
    //    and opening > `max_streams_per_session` (`1`) returns `CMD_SYNACK` error without
    //    killing stream 1!
    let tls_client = crate::tls::TlsClient::new(
        "localhost",
        &crate::tls::TlsClientOptions {
            server_name: Some("localhost".into()),
            insecure: true,
            alpn: Vec::new(),
        },
    )
    .unwrap();

    // 3a: SYN before SETTINGS -> CMD_ALERT
    {
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let mut tls = tls_client.connect(tcp).await.unwrap();
        let auth = encode_auth_packet(&password_sha256("s3cr3t"), 10);
        tls.write_all(&auth).await.unwrap();
        tls.flush().await.unwrap();
        let mut syn = BytesMut::new();
        append_frame_header(&mut syn, CMD_SYN, 1, 0);
        tls.write_all(&syn).await.unwrap();
        tls.flush().await.unwrap();
        let (hdr, body) = read_raw_frame(&mut tls).await.unwrap().unwrap();
        assert_eq!(hdr.cmd, CMD_ALERT);
        assert!(std::str::from_utf8(&body).unwrap().contains("settings"));
    }

    // 3b: Exceeding `max_streams_per_session = 1` rejects `sid = 2` via `CMD_SYNACK`
    {
        let hold_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let hold_addr = hold_listener.local_addr().unwrap();
        let _hold_srv = tokio::spawn(async move {
            let (_s, _) = hold_listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let mut tls = tls_client.connect(tcp).await.unwrap();
        let auth = encode_auth_packet(&password_sha256("s3cr3t"), 10);
        tls.write_all(&auth).await.unwrap();
        tls.flush().await.unwrap();

        let mut pkt1 = BytesMut::new();
        append_frame(&mut pkt1, CMD_SETTINGS, 0, b"v=2\npadding-md5=none");
        append_frame_header(&mut pkt1, CMD_SYN, 1, 0);
        let mut dst1 = Vec::new();
        ConnectTarget::from_ip(hold_addr.ip(), hold_addr.port())
            .push_socks_address(&mut dst1)
            .unwrap();
        append_frame(&mut pkt1, CMD_PSH, 1, &dst1);
        // Immediately open concurrent `sid = 2` while `sid = 1` is still open!
        append_frame_header(&mut pkt1, CMD_SYN, 2, 0);
        tls.write_all(&pkt1).await.unwrap();
        tls.flush().await.unwrap();

        let mut saw_sid2_refusal = false;
        while let Some((hdr, body)) = timeout(Duration::from_secs(2), read_raw_frame(&mut tls))
            .await
            .unwrap()
            .unwrap()
        {
            if hdr.cmd == CMD_SYNACK && hdr.sid == 2 {
                assert!(
                    std::str::from_utf8(&body).unwrap().contains("limit"),
                    "unexpected SYNACK body: {:?}",
                    String::from_utf8_lossy(&body)
                );
                saw_sid2_refusal = true;
                break;
            }
        }
        assert!(saw_sid2_refusal);
    }

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn server_reality_inbound_relays_authenticated_client_and_camouflages_probes() {
    let echo_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 1024];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                    let _ = s.shutdown().await;
                }
            });
        }
    });

    let decoy_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let decoy_addr = decoy_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = decoy_listener.accept().await {
            let mut sink = [0_u8; 256];
            let _ = s.read(&mut sink).await;
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\ndecoy-ok").await;
            let _ = s.shutdown().await;
        }
    });

    let (priv_b64, pub_b64) = crate::RealityServerConfig::generate_keypair();
    let auth_failures = Arc::new(AtomicU64::new(0));
    let reality_srv = crate::tls::reality_server::RealityServer::new_with_counter_and_replay(
        &crate::RealityServerConfig {
            dest: decoy_addr.to_string(),
            server_names: vec!["localhost".into()],
            private_key: priv_b64,
            short_ids: vec!["01ab".into()],
            max_time_diff_secs: Some(60),
        },
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        Arc::clone(&auth_failures),
        64,
    )
    .unwrap();
    let security = Arc::new(ArcSwap::from_pointee(ServerStreamSecurity::Reality(
        Arc::new(reality_srv),
    )));
    let table = AnyTlsUserTable::from_users(&users(&[("alice", "reality-pw")])).unwrap();
    let acceptor = Arc::new(AnyTlsAcceptor::new(
        security,
        table,
        PaddingScheme::default(),
        Arc::clone(&auth_failures),
        16,
    ));

    let mut profile = RuntimeProfile::new("srv");
    profile.rules = vec![RouteRule {
        kind: RuleKind::Match,
        payload: None,
        outbound: "DIRECT",
        no_resolve: true,
    }]
    .into();
    let device = NativeCoreDevice::compile(&profile);
    let inner = Arc::new(StdMutex::new(CoreSessionManagerInner::default()));
    let quotas = ListenerQuotas::new(16, Arc::new(Semaphore::new(64)), 8, 16);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    tokio::spawn(run_anytls_listener(
        inner,
        1,
        listener,
        device,
        quotas,
        shutdown_rx,
        Arc::clone(&acceptor),
    ));

    // Authenticated REALITY client relays a TCP payload.
    let reality_client = crate::tls::RealityClient::new(
        "127.0.0.1",
        Some("localhost".into()),
        Vec::new(),
        &crate::profile::RealityNodeOptions {
            public_key: pub_b64,
            short_id: Some("01ab".into()),
            spider_x: None,
        },
    )
    .unwrap();
    let tcp = TcpStream::connect(srv_addr).await.unwrap();
    let mut rtls = reality_client.connect(tcp).await.unwrap();
    let auth = encode_auth_packet(&password_sha256("reality-pw"), 8);
    rtls.write_all(&auth).await.unwrap();

    let mut open = BytesMut::new();
    append_frame(&mut open, CMD_SETTINGS, 0, b"v=2\npadding-md5=none");
    append_frame_header(&mut open, CMD_SYN, 1, 0);
    let mut req = Vec::new();
    ConnectTarget::from_ip(echo_addr.ip(), echo_addr.port())
        .push_socks_address(&mut req)
        .unwrap();
    req.extend_from_slice(b"reality-anytls-ping");
    append_frame(&mut open, CMD_PSH, 1, &req);
    rtls.write_all(&open).await.unwrap();
    rtls.flush().await.unwrap();

    let mut echoed = Vec::new();
    while echoed.len() < b"reality-anytls-ping".len() {
        let (hdr, body) = timeout(Duration::from_secs(2), read_raw_frame(&mut rtls))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if hdr.cmd == CMD_PSH && hdr.sid == 1 {
            echoed.extend_from_slice(&body);
        }
    }
    assert_eq!(echoed, b"reality-anytls-ping");
    assert_eq!(auth_failures.load(Ordering::Relaxed), 0);

    // 2. Unauthenticated probe diverts to decoy and increments `auth_failures`.
    let mut probe = TcpStream::connect(srv_addr).await.unwrap();
    probe.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    let mut reply = Vec::new();
    probe.read_to_end(&mut reply).await.unwrap();
    assert!(reply.ends_with(b"decoy-ok"));
    assert_eq!(auth_failures.load(Ordering::Relaxed), 1);

    let _ = shutdown_tx.send(true);
}
