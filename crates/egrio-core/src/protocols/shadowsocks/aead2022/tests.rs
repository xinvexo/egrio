use std::io::Cursor;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::BytesMut;
use shadowsocks::config::{ServerConfig, ServerType, ServerUser, ServerUserManager};
use shadowsocks::context::{Context, SharedContext};
use shadowsocks::relay::socks5::Address;
use shadowsocks::relay::tcprelay::{ProxyClientStream, ProxyServerStream};
use shadowsocks::relay::udprelay::{
    crypto_io::{
        decrypt_client_payload, decrypt_server_payload, encrypt_client_payload,
        encrypt_server_payload,
    },
    options::UdpSocketControlData,
};
use shadowsocks_crypto::v2::tcp::TcpCipher;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;

use super::*;
use crate::capture::NativeCoreCaptureConfig;
use crate::egress::NativeCoreEgressConfig;
use crate::inbound::acceptor::{InboundAcceptor, InboundSession};
use crate::outbound::{Dialer, OutboundConnector};
use crate::profile::{RouteRule, RuleKind, RuntimeProfile, ShadowsocksNodeOptions};
use crate::protocols::shadowsocks::acceptor::{ShadowsocksAcceptor, ShadowsocksUserTable};
use crate::protocols::shadowsocks::codec::parse_cipher;
use crate::protocols::shadowsocks::connector::ShadowsocksConnector;
use crate::runtime::NativeCoreRuntime;
use crate::target::ConnectTarget;
use crate::NativeCoreDevice;

const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const OTHER_KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
const METHODS: [&str; 3] = [
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
];
const WAIT: Duration = Duration::from_secs(5);

fn config(method: &str) -> Arc<Config> {
    Config::new(
        parse_cipher(method).unwrap(),
        if method.contains("128") {
            "AAAAAAAAAAAAAAAAAAAAAA=="
        } else {
            KEY
        },
    )
    .unwrap()
}

fn profile() -> RuntimeProfile {
    let mut profile = RuntimeProfile::new("ss2022-test");
    profile.rules = vec![RouteRule {
        kind: RuleKind::Match,
        payload: None,
        outbound: "DIRECT",
        no_resolve: false,
    }]
    .into();
    profile
}

fn runtime() -> NativeCoreRuntime {
    NativeCoreRuntime::compile_with_egress_and_capture(
        &profile(),
        NativeCoreEgressConfig::default(),
        NativeCoreCaptureConfig::default(),
    )
}

fn target() -> ConnectTarget {
    ConnectTarget {
        host: "example.com".into(),
        port: 443,
    }
}

fn ss_context() -> SharedContext {
    Context::new_shared(ServerType::Local)
}

fn ss_server_config(config: &Config) -> ServerConfig {
    ServerConfig::new(
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        config.password(),
        config.method(),
    )
    .expect("valid reference ServerConfig")
}

fn to_address(target: &ConnectTarget) -> Result<Address, String> {
    let bytes = target.socks_address()?;
    Address::read_cursor(&mut Cursor::new(bytes)).map_err(|error| error.to_string())
}

fn from_address(address: Address) -> Result<ConnectTarget, String> {
    match address {
        Address::SocketAddress(address) => Ok(ConnectTarget::from_ip(address.ip(), address.port())),
        Address::DomainNameAddress(host, port) => {
            if host.is_empty() {
                return Err("domain SOCKS address has zero length".into());
            }
            let host = crate::target::wire_host(host.as_bytes())?;
            Ok(ConnectTarget { host, port })
        }
    }
}

#[test]
fn keys_are_strict_psks_and_plaintext_ciphers_are_rejected() {
    let method = parse_cipher(METHODS[1]).unwrap();
    for invalid in ["password", "", "YWJj", "!:!", "YWJj:YWJj", ":"] {
        assert!(Config::new(method, invalid).is_err());
    }
    let config = config(METHODS[1]);
    assert_eq!(config.key(), &[0; 32]);
    assert!(parse_cipher("none").is_err());
    let identity = Config::new(method, &format!("{OTHER_KEY}:{KEY}")).unwrap();
    assert_eq!(identity.identity_keys().len(), 1);
    assert!(ShadowsocksUserTable::new(method)
        .with_user("alice", "invalid")
        .is_err());
    assert!(ShadowsocksUserTable::new(method)
        .with_user("alice", &format!("{OTHER_KEY}:{KEY}"))
        .is_err());
}

#[tokio::test]
async fn all_methods_interoperate_with_official_tcp_server_and_large_early_data() {
    for method in METHODS {
        let config = config(method);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let payload = vec![0x5a; 180_000];
        let expected = payload.clone();
        let server_config = config.clone();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut stream = ProxyServerStream::from_stream(
                Context::new_shared(ServerType::Server),
                socket,
                server_config.method(),
                server_config.key(),
            );
            assert_eq!(
                from_address(stream.handshake().await.unwrap()).unwrap(),
                target()
            );
            let mut body = vec![0; expected.len()];
            stream.read_exact(&mut body).await.unwrap();
            assert_eq!(body, expected);
            stream.write_all(&body).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let connector = ShadowsocksConnector::new(
            addr.ip().to_string(),
            addr.port(),
            Dialer::default(),
            &ShadowsocksNodeOptions {
                cipher: method.into(),
                password: config.password().into(),
                udp: false,
            },
        );
        let runtime = runtime();
        let mut stream = timeout(
            WAIT,
            connector.connect_stream(runtime.egress(), &target(), &payload),
        )
        .await
        .unwrap()
        .unwrap();
        stream.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        timeout(WAIT, stream.read_to_end(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echoed, payload);
        timeout(WAIT, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn server_first_tcp_works_without_client_payload() {
    let config = config(METHODS[1]);
    let table = ShadowsocksUserTable::new(config.method())
        .with_user("alice", KEY)
        .unwrap();
    let acceptor = ShadowsocksAcceptor::new(Arc::new(table));
    let (client_io, server_io) = tokio::io::duplex(4096);
    let target = target();
    let (client, server) = timeout(WAIT, async {
        tokio::join!(
            connect(client_io, &config, &target, b""),
            acceptor.accept(Box::new(server_io))
        )
    })
    .await
    .unwrap();
    let mut client = client.unwrap();
    let InboundSession::Stream(mut accepted) = server.unwrap() else {
        panic!("expected TCP")
    };
    accepted.io.write_all(b"server greeting").await.unwrap();
    let mut greeting = [0; 15];
    timeout(WAIT, client.read_exact(&mut greeting))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&greeting, b"server greeting");
}

fn sealed_request(config: &Config, timestamp: u64) -> Vec<u8> {
    let method = config.method();
    let salt: Vec<u8> = (0..method.salt_len()).map(|_| rand::random()).collect();
    let mut variable = target().socks_address().unwrap();
    variable.extend_from_slice(&0_u16.to_be_bytes());
    variable.extend_from_slice(b"early");
    let mut fixed = vec![0];
    fixed.extend_from_slice(&timestamp.to_be_bytes());
    fixed.extend_from_slice(&(variable.len() as u16).to_be_bytes());
    let mut cipher = TcpCipher::new(method, config.key(), &salt);
    let mut wire = salt;
    for mut chunk in [fixed, variable] {
        chunk.resize(chunk.len() + method.tag_len(), 0);
        cipher.encrypt_packet(&mut chunk);
        wire.extend_from_slice(&chunk);
    }
    wire
}

#[tokio::test]
async fn tcp_rejects_wrong_keys_tampering_stale_headers_and_replayed_salts() {
    for method in METHODS {
        let config = config(method);
        let acceptor = ShadowsocksAcceptor::new(Arc::new(
            ShadowsocksUserTable::new(config.method())
                .with_user("alice", config.password())
                .unwrap(),
        ));
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let valid = sealed_request(&config, now);
        assert!(acceptor
            .accept(Box::new(Cursor::new(valid.clone())))
            .await
            .is_ok());
        assert!(acceptor.accept(Box::new(Cursor::new(valid))).await.is_err());
        for time in [now - 60, now + 60] {
            assert!(acceptor
                .accept(Box::new(Cursor::new(sealed_request(&config, time))))
                .await
                .is_err());
        }
        let mut tampered = sealed_request(&config, now);
        *tampered.last_mut().unwrap() ^= 1;
        assert!(acceptor
            .accept(Box::new(Cursor::new(tampered)))
            .await
            .is_err());
        let other = Config::new(
            config.method(),
            if method.contains("128") {
                "AQEBAQEBAQEBAQEBAQEBAQ=="
            } else {
                OTHER_KEY
            },
        )
        .unwrap();
        assert!(acceptor
            .accept(Box::new(Cursor::new(sealed_request(&other, now))))
            .await
            .is_err());
        assert_eq!(
            acceptor.auth_failures(),
            1,
            "authenticated replays and malformed bodies are not bad credentials"
        );
    }
}

/// SIP022 section 3.1.4: a probe of any length is held while the prober
/// waits and closed with a FIN once it closes, never with an RST that would
/// show how many bytes the server read.
#[tokio::test]
async fn tcp_refused_probes_of_any_length_are_held_and_closed_with_a_fin() {
    let config = config(METHODS[1]);
    let acceptor = Arc::new(ShadowsocksAcceptor::new(Arc::new(
        ShadowsocksUserTable::new(config.method())
            .with_user("alice", config.password())
            .unwrap(),
    )));
    let header = config.method().salt_len() + 11 + config.method().tag_len();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    for length in [1, header - 1, header, 200, 50_000] {
        let mut prober = tokio::net::TcpStream::connect(address).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let acceptor = Arc::clone(&acceptor);
        let refused = tokio::spawn(async move { acceptor.accept(Box::new(server)).await });
        prober.write_all(&vec![0x5A_u8; length]).await.unwrap();
        let mut byte = [0_u8; 1];
        assert!(
            timeout(Duration::from_millis(200), prober.read(&mut byte))
                .await
                .is_err(),
            "a {length}-byte probe sees the connection open"
        );
        prober.shutdown().await.unwrap();
        assert!(timeout(WAIT, refused).await.unwrap().unwrap().is_err());
        let read = timeout(WAIT, prober.read(&mut byte)).await.unwrap();
        assert!(
            matches!(read, Ok(0)),
            "a {length}-byte probe ends with a FIN, got {read:?}"
        );
    }
}

#[tokio::test]
async fn tcp_client_rejects_response_bound_to_another_request() {
    for method in METHODS {
        let config = config(method);
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let mut client = connect(client_io, &config, &target(), b"early")
            .await
            .unwrap();
        let cipher = config.method();
        let mut request_salt = vec![0; cipher.salt_len()];
        server_io.read_exact(&mut request_salt).await.unwrap();
        request_salt[0] ^= 1;
        let salt = vec![0x5a; cipher.salt_len()];
        let mut fixed = vec![1];
        fixed.extend_from_slice(
            &SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                .to_be_bytes(),
        );
        fixed.extend_from_slice(&request_salt);
        fixed.extend_from_slice(&3_u16.to_be_bytes());
        let mut encryptor = TcpCipher::new(cipher, config.key(), &salt);
        let mut wire = salt;
        for mut chunk in [fixed, b"bad".to_vec()] {
            chunk.resize(chunk.len() + cipher.tag_len(), 0);
            encryptor.encrypt_packet(&mut chunk);
            wire.extend_from_slice(&chunk);
        }
        server_io.write_all(&wire).await.unwrap();
        assert!(timeout(WAIT, client.read(&mut [0; 3]))
            .await
            .unwrap()
            .is_err());
    }
}

#[tokio::test]
async fn official_tcp_client_authenticates_the_correct_inbound_user() {
    for method in METHODS {
        let config = config(method);
        let key = config.password();
        let other = if method.contains("128") {
            "AQEBAQEBAQEBAQEBAQEBAQ=="
        } else {
            OTHER_KEY
        };
        let table = ShadowsocksUserTable::new(config.method())
            .with_user("alice", other)
            .unwrap()
            .with_user("bob", key)
            .unwrap();
        let acceptor = ShadowsocksAcceptor::new(Arc::new(table));
        let (client_io, server_io) = tokio::io::duplex(4096);
        let svr_cfg = ss_server_config(&config);
        let mut client = ProxyClientStream::from_stream(
            ss_context(),
            client_io,
            &svr_cfg,
            to_address(&target()).unwrap(),
        );
        let (sent, accepted) = timeout(WAIT, async {
            tokio::join!(
                client.write_all(b"early"),
                acceptor.accept(Box::new(server_io))
            )
        })
        .await
        .unwrap();
        sent.unwrap();
        let InboundSession::Stream(mut accepted) = accepted.unwrap() else {
            panic!("expected TCP")
        };
        assert_eq!(accepted.user.as_deref(), Some("bob"));
        assert_eq!(accepted.target, target());
        let mut early = [0; 5];
        accepted.io.read_exact(&mut early).await.unwrap();
        assert_eq!(&early, b"early");
        accepted.io.write_all(b"reply").await.unwrap();
        let mut reply = [0; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
    }
}

#[tokio::test]
async fn identity_chain_tcp_interoperates_with_official_multi_user_server() {
    let config = Config::new(
        parse_cipher(METHODS[1]).unwrap(),
        &format!("{OTHER_KEY}:{KEY}"),
    )
    .unwrap();
    let root = Config::new(config.method(), OTHER_KEY).unwrap();
    let mut users = ServerUserManager::new();
    users.add_user(ServerUser::new("alice", config.key().to_vec()));
    let (client_io, server_io) = tokio::io::duplex(4096);
    let target = target();
    let mut server = ProxyServerStream::from_stream_with_user_manager(
        Context::new_shared(ServerType::Server),
        server_io,
        root.method(),
        root.key(),
        Some(Arc::new(users)),
    );
    let (client, address) = timeout(WAIT, async {
        tokio::join!(
            connect(client_io, &config, &target, b"early"),
            server.handshake()
        )
    })
    .await
    .unwrap();
    assert_eq!(from_address(address.unwrap()).unwrap(), target);
    assert_eq!(server.user_key().unwrap(), config.key());
    let mut early = [0; 5];
    server.read_exact(&mut early).await.unwrap();
    server.write_all(&early).await.unwrap();
    let mut reply = [0; 5];
    client.unwrap().read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, early);
}

#[tokio::test]
async fn udp_client_rejects_wrong_bindings_and_replays_for_all_methods() {
    let mut cases: Vec<_> = METHODS
        .into_iter()
        .map(|method| (method, config(method).password().to_string()))
        .collect();
    cases.extend([
        (
            METHODS[0],
            "AQEBAQEBAQEBAQEBAQEBAQ==:AAAAAAAAAAAAAAAAAAAAAA==".to_string(),
        ),
        (METHODS[1], format!("{OTHER_KEY}:{KEY}")),
    ]);
    for (method, password) in cases {
        let config = Config::new(parse_cipher(method).unwrap(), &password).unwrap();
        let ss_ctx = ss_context();
        let mut users = ServerUserManager::new();
        let identity = config.identity_keys().first();
        if identity.is_some() {
            users.add_user(ServerUser::new("alice", config.key().to_vec()));
        }
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = server.local_addr().unwrap();
        let runtime = runtime();
        let connector = ShadowsocksConnector::new(
            addr.ip().to_string(),
            addr.port(),
            Dialer::default(),
            &ShadowsocksNodeOptions {
                cipher: method.into(),
                password: password.clone(),
                udp: true,
            },
        );
        let mut transport = connector
            .connect_datagram(runtime.egress(), &target())
            .await
            .unwrap();
        transport.sender.send(&target(), b"request").await.unwrap();
        let mut request = vec![0; 65536];
        let (read, client) = timeout(WAIT, server.recv_from(&mut request))
            .await
            .unwrap()
            .unwrap();
        let (size, address, control) = decrypt_client_payload(
            &ss_ctx,
            config.method(),
            identity.map_or(config.key(), |key| key.as_ref()),
            &mut request[..read],
            identity.map(|_| &users),
        )
        .unwrap();
        assert_eq!(&request[..size], b"request");
        assert_eq!(from_address(address).unwrap(), target());
        let mut control = control.unwrap();
        control.server_session_id = 777;
        let client_id = control.client_session_id;
        // Wrong binding must not poison the valid session's packet-zero bit.
        for (id, packet_id, payload) in [
            (client_id ^ 1, 0, "bad"),
            (client_id, 0, "one"),
            (client_id, 0, "replay"),
            (client_id, 1, "two"),
        ] {
            control.client_session_id = id;
            control.packet_id = packet_id;
            let mut packet = BytesMut::new();
            encrypt_server_payload(
                &ss_ctx,
                config.method(),
                config.key(),
                &to_address(&target()).unwrap(),
                &control,
                payload.as_bytes(),
                &mut packet,
            );
            server.send_to(&packet, client).await.unwrap();
        }
        assert_eq!(
            timeout(WAIT, transport.receiver.recv())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .1,
            b"one"
        );
        assert_eq!(
            timeout(WAIT, transport.receiver.recv())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .1,
            b"two"
        );
    }
}

#[tokio::test]
async fn udp_inbound_keeps_sessions_across_nat_rebinding_and_rejects_replays() {
    for method in METHODS {
        let config = config(method);
        let ss_ctx = ss_context();
        let table = Arc::new(
            ShadowsocksUserTable::new(config.method())
                .with_user("alice", config.password())
                .unwrap(),
        );
        let device = NativeCoreDevice::compile_with_egress_and_capture(
            &profile(),
            NativeCoreEgressConfig::default(),
            NativeCoreCaptureConfig::default(),
        );
        device.start();
        let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let server_socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let server_addr = server_socket.local_addr().unwrap();
        let (stop, shutdown) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(serve(
            server_socket,
            device.clone(),
            table,
            Arc::new(AtomicU64::new(0)),
            shutdown,
        ));
        let mut control = UdpSocketControlData::default();
        control.client_session_id = 1234;
        let endpoint = ConnectTarget {
            host: echo_addr.ip().to_string().into(),
            port: echo_addr.port(),
        };
        let mut previous_source = None;
        let mut server_id = None;
        for packet_id in 0..2 {
            let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            control.packet_id = packet_id;
            let mut request = BytesMut::new();
            encrypt_client_payload(
                &ss_ctx,
                config.method(),
                config.key(),
                &to_address(&endpoint).unwrap(),
                &control,
                &[],
                b"ping",
                &mut request,
            );
            client.send_to(&request, server_addr).await.unwrap();
            let mut packet = vec![0; 65536];
            let (read, source) = timeout(WAIT, echo.recv_from(&mut packet))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&packet[..read], b"ping");
            if let Some(previous) = previous_source {
                assert_eq!(source, previous);
            }
            previous_source = Some(source);
            echo.send_to(b"pong", source).await.unwrap();
            let (read, _) = timeout(WAIT, client.recv_from(&mut packet))
                .await
                .unwrap()
                .unwrap();
            let (size, _, reply) =
                decrypt_server_payload(&ss_ctx, config.method(), config.key(), &mut packet[..read])
                    .unwrap();
            assert_eq!(&packet[..size], b"pong");
            let reply = reply.unwrap();
            assert_eq!(reply.client_session_id, 1234);
            assert_eq!(reply.packet_id, packet_id);
            if let Some(previous) = server_id {
                assert_eq!(reply.server_session_id, previous);
            }
            server_id = Some(reply.server_session_id);
            client.send_to(&request, server_addr).await.unwrap();
            assert!(
                timeout(Duration::from_millis(75), echo.recv_from(&mut packet))
                    .await
                    .is_err(),
                "replay reached target"
            );
        }
        stop.send(true).unwrap();
        timeout(WAIT, task).await.unwrap().unwrap();
        device.close();
    }
}

#[tokio::test]
async fn the_pump_seals_and_opens_a_udp_association_like_its_actor() {
    use crate::outbound::{PumpFrom, PumpTo};
    let config = config(METHODS[0]);
    let ss_ctx = ss_context();
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = server.local_addr().unwrap();
    let runtime = runtime();
    let connector = ShadowsocksConnector::new(
        addr.ip().to_string(),
        addr.port(),
        Dialer::default(),
        &ShadowsocksNodeOptions {
            cipher: METHODS[0].into(),
            password: config.password().into(),
            udp: true,
        },
    );
    let transport = connector
        .connect_datagram(runtime.egress(), &target())
        .await
        .unwrap();
    transport.sender.send(&target(), b"actor").await.unwrap();
    let io = transport
        .receiver
        .pump_datagrams()
        .expect("the pump can drive a Shadowsocks 2022 association");
    io.hand_reads_to(std::task::Waker::noop().clone());
    io.try_send(&PumpTo::Name("example.com:443".into()), b"pump")
        .unwrap();

    // Both sends share the client session; the pump's packet comes second.
    let mut packet_ids = Vec::new();
    let mut client = None;
    for expected in [&b"actor"[..], b"pump"] {
        let mut request = vec![0; 65536];
        let (read, from) = timeout(WAIT, server.recv_from(&mut request))
            .await
            .unwrap()
            .unwrap();
        let (size, address, control) = decrypt_client_payload(
            &ss_ctx,
            config.method(),
            config.key(),
            &mut request[..read],
            None,
        )
        .unwrap();
        assert_eq!(&request[..size], expected);
        assert_eq!(from_address(address).unwrap(), target());
        let control = control.unwrap();
        packet_ids.push(control.packet_id);
        client = Some((from, control.client_session_id));
    }
    assert_eq!(packet_ids, [0, 1]);

    let (from, client_id) = client.unwrap();
    let mut control = UdpSocketControlData::default();
    control.client_session_id = client_id;
    control.server_session_id = 9;
    let mut reply = BytesMut::new();
    encrypt_server_payload(
        &ss_ctx,
        config.method(),
        config.key(),
        &to_address(&target()).unwrap(),
        &control,
        b"pong",
        &mut reply,
    );
    server.send_to(&reply, from).await.unwrap();
    let mut buffer = [0_u8; 2048];
    let read = timeout(WAIT, async {
        loop {
            match io.try_recv(&mut buffer) {
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                read => break read.unwrap(),
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(&buffer[..read.0], b"pong");
    assert_eq!(read.1, PumpFrom::Name(target()));
}

/// Seals an arbitrary raw `Client -> Server` body (`after_session_packet_header`)
/// with valid SS2022 encryption so tests can exercise post-AEAD header, padding,
/// and address bounds deterministically.
fn seal_custom_client_udp(
    method: CipherKind,
    key: &[u8],
    client_session_id: u64,
    packet_id: u64,
    raw_body: &[u8],
) -> Vec<u8> {
    use aws_lc_rs::cipher::{EncryptingKey, EncryptionContext, UnboundCipherKey, AES_128, AES_256};
    use shadowsocks_crypto::{utils::random_iv_or_salt, v2::udp::UdpCipher};

    match method {
        CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305 => {
            let cipher = UdpCipher::new(method, key, 0);
            let mut out = vec![0_u8; 24];
            random_iv_or_salt(&mut out);
            out.extend_from_slice(&client_session_id.to_be_bytes());
            out.extend_from_slice(&packet_id.to_be_bytes());
            out.extend_from_slice(raw_body);
            out.resize(out.len() + method.tag_len(), 0);
            let (nonce, body) = out.split_at_mut(24);
            cipher.encrypt_packet(nonce, body);
            out
        }
        _ => {
            let cipher = UdpCipher::new(method, key, client_session_id);
            let mut out = Vec::new();
            out.extend_from_slice(&client_session_id.to_be_bytes());
            out.extend_from_slice(&packet_id.to_be_bytes());
            out.extend_from_slice(raw_body);
            out.resize(out.len() + method.tag_len(), 0);
            let (header, body) = out.split_at_mut(16);
            cipher.encrypt_packet(&header[4..16], body);
            let alg = if method == CipherKind::AEAD2022_BLAKE3_AES_128_GCM {
                &AES_128
            } else {
                &AES_256
            };
            let ecb = EncryptingKey::ecb(UnboundCipherKey::new(alg, key).unwrap()).unwrap();
            ecb.less_safe_encrypt(header, EncryptionContext::None)
                .unwrap();
            out
        }
    }
}

/// Seals an arbitrary raw `Server -> Client` body (`after_session_packet_header`)
/// with valid SS2022 encryption so tests can exercise truncated 27..=34B server
/// plaintexts and malformed addresses deterministically.
fn seal_custom_server_udp(
    method: CipherKind,
    key: &[u8],
    server_session_id: u64,
    packet_id: u64,
    raw_body: &[u8],
) -> Vec<u8> {
    seal_custom_client_udp(method, key, server_session_id, packet_id, raw_body)
}

#[tokio::test]
async fn malformed_29b_domain_without_port_and_short_27_to_34b_server_packets_never_panic() {
    use crate::outbound::DatagramCodec;

    for method_name in METHODS {
        let cfg = config(method_name);
        let method = cfg.method();
        let key = cfg.key();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // 1. Outbound client codec & pump: raw short packets (0..=80B, including
        // 27..=34B) AND authenticated short server plaintexts of 27..=34B total
        // (`16B [sid+pid] + 11..=18B` truncated body) + out-of-range padding +
        // `[0x03, 0x00]` missing-port address.
        let codec = ClientCodec::new(Arc::clone(&cfg));
        for raw_len in 0..=80 {
            let mut garbage = vec![0xA5_u8; raw_len];
            assert!(codec.open(&mut garbage).is_none());
        }

        let server_sid = 0xCAFE_BABE_u64;
        for plaintext_len in 27..=34_usize {
            let body_len = plaintext_len - 16;
            let mut body = vec![1_u8]; // SERVER_SOCKET_TYPE = 1
            body.extend_from_slice(&now.to_be_bytes());
            body.resize(body_len, 0x42);
            let mut wire = seal_custom_server_udp(method, key, server_sid, 0, &body);
            assert!(
                codec.open(&mut wire).is_none(),
                "{method_name}: {plaintext_len}B authenticated server plaintext must be dropped cleanly"
            );
        }

        // Out-of-bounds padding_len on server response.
        let mut over_padded = vec![1_u8];
        over_padded.extend_from_slice(&now.to_be_bytes());
        over_padded.extend_from_slice(&codec.client_id.to_be_bytes());
        over_padded.extend_from_slice(&4096_u16.to_be_bytes());
        let mut wire = seal_custom_server_udp(method, key, server_sid, 0, &over_padded);
        assert!(codec.open(&mut wire).is_none());

        // `[0x03, 0x00]` domain without port on server response.
        let mut no_port_resp = vec![1_u8];
        no_port_resp.extend_from_slice(&now.to_be_bytes());
        no_port_resp.extend_from_slice(&codec.client_id.to_be_bytes());
        no_port_resp.extend_from_slice(&0_u16.to_be_bytes());
        no_port_resp.extend_from_slice(&[0x03, 0x00]);
        let mut wire = seal_custom_server_udp(method, key, server_sid, 0, &no_port_resp);
        assert!(codec.open(&mut wire).is_none());

        // None of the rejected frames above may poison packet_id 0 on `server_sid`.
        let mut valid_resp = vec![1_u8];
        valid_resp.extend_from_slice(&now.to_be_bytes());
        valid_resp.extend_from_slice(&codec.client_id.to_be_bytes());
        valid_resp.extend_from_slice(&0_u16.to_be_bytes());
        valid_resp.extend_from_slice(&target().socks_address().unwrap());
        valid_resp.extend_from_slice(b"survived");
        let mut wire = seal_custom_server_udp(method, key, server_sid, 0, &valid_resp);
        let (origin, payload) = codec
            .open(&mut wire)
            .expect("valid packet_id=0 response after malformed probes");
        assert_eq!(origin, target());
        assert_eq!(payload, b"survived");

        // Also exercise `PumpDatagrams::try_recv` with 27..=34B short packets.
        let server_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let client_sock = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        client_sock
            .connect(server_sock.local_addr().unwrap())
            .await
            .unwrap();
        let client_addr = client_sock.local_addr().unwrap();
        let transport = client_transport(client_sock, Arc::clone(&cfg));
        let pump = transport.receiver.pump_datagrams().unwrap();
        for plaintext_len in 27..=34_usize {
            let mut body = vec![1_u8];
            body.extend_from_slice(&now.to_be_bytes());
            body.resize(plaintext_len - 16, 0x11);
            let wire = seal_custom_server_udp(method, key, 88, 0, &body);
            server_sock.send_to(&wire, client_addr).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut pump_buf = [0_u8; 2048];
        assert_eq!(
            pump.try_recv(&mut pump_buf).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );

        // 2. Inbound UDP server: 29B raw wire packet AND 29B decrypted plaintext
        // `[sid(8), pid=0(8), type=0(1), ts(8), pad_len=0(2), 0x03, 0x00]`
        // (malformed empty domain without port) + out-of-bounds padding.
        let table = Arc::new(
            ShadowsocksUserTable::new(method)
                .with_user("alice", cfg.password())
                .unwrap(),
        );
        let device = NativeCoreDevice::compile_with_egress_and_capture(
            &profile(),
            NativeCoreEgressConfig::default(),
            NativeCoreCaptureConfig::default(),
        );
        device.start();
        let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let inbound_sock = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let inbound_addr = inbound_sock.local_addr().unwrap();
        let (stop, shutdown) = tokio::sync::watch::channel(false);
        let serve_task = tokio::spawn(serve(
            inbound_sock,
            device.clone(),
            table,
            Arc::new(AtomicU64::new(0)),
            shutdown,
        ));

        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        sender.send_to(&[0x77_u8; 29], inbound_addr).await.unwrap();

        let client_sid = 0x1234_5678_u64;
        // Exact 29-byte plaintext (`16 + 13 = 29` bytes): `[0x03, 0x00]` with no port!
        let mut body_29b = vec![0_u8]; // CLIENT_SOCKET_TYPE = 0
        body_29b.extend_from_slice(&now.to_be_bytes());
        body_29b.extend_from_slice(&0_u16.to_be_bytes());
        body_29b.extend_from_slice(&[0x03, 0x00]);
        assert_eq!(16 + body_29b.len(), 29);
        let wire_29b = seal_custom_client_udp(method, key, client_sid, 0, &body_29b);
        sender.send_to(&wire_29b, inbound_addr).await.unwrap();

        // Truncated non-empty domain `[0x03, 0x05, b'a']` + out-of-bounds padding.
        let mut body_trunc_dom = vec![0_u8];
        body_trunc_dom.extend_from_slice(&now.to_be_bytes());
        body_trunc_dom.extend_from_slice(&0_u16.to_be_bytes());
        body_trunc_dom.extend_from_slice(&[0x03, 0x05, b'a']);
        sender
            .send_to(
                &seal_custom_client_udp(method, key, client_sid, 0, &body_trunc_dom),
                inbound_addr,
            )
            .await
            .unwrap();

        let mut body_bad_pad = vec![0_u8];
        body_bad_pad.extend_from_slice(&now.to_be_bytes());
        body_bad_pad.extend_from_slice(&9999_u16.to_be_bytes());
        sender
            .send_to(
                &seal_custom_client_udp(method, key, client_sid, 0, &body_bad_pad),
                inbound_addr,
            )
            .await
            .unwrap();

        // A valid packet with `packet_id = 0` on the same `client_sid` still
        // succeeds, proving the server neither panicked nor admitted a bad session.
        let echo_target = ConnectTarget::from_socket_addr(echo_addr);
        let mut valid_req = vec![0_u8];
        valid_req.extend_from_slice(&now.to_be_bytes());
        valid_req.extend_from_slice(&0_u16.to_be_bytes());
        valid_req.extend_from_slice(&echo_target.socks_address().unwrap());
        valid_req.extend_from_slice(b"healthy");
        sender
            .send_to(
                &seal_custom_client_udp(method, key, client_sid, 0, &valid_req),
                inbound_addr,
            )
            .await
            .unwrap();

        let mut recv_buf = [0_u8; 2048];
        let (read, upstream_src) = timeout(WAIT, echo.recv_from(&mut recv_buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&recv_buf[..read], b"healthy");
        echo.send_to(b"echo-healthy", upstream_src).await.unwrap();
        let (read, _) = timeout(WAIT, sender.recv_from(&mut recv_buf))
            .await
            .unwrap()
            .unwrap();
        assert!(read > 12);

        stop.send(true).unwrap();
        timeout(WAIT, serve_task).await.unwrap().unwrap();
        device.close();
    }
}

fn sealed_tcp_request_raw_addr(config: &Config, timestamp: u64, raw_socks_addr: &[u8]) -> Vec<u8> {
    let method = config.method();
    let salt: Vec<u8> = (0..method.salt_len()).map(|_| rand::random()).collect();
    let mut variable = raw_socks_addr.to_vec();
    variable.extend_from_slice(&0_u16.to_be_bytes());
    variable.extend_from_slice(b"early");
    let mut fixed = vec![0];
    fixed.extend_from_slice(&timestamp.to_be_bytes());
    fixed.extend_from_slice(&(variable.len() as u16).to_be_bytes());
    let mut cipher = TcpCipher::new(method, config.key(), &salt);
    let mut wire = salt;
    for mut chunk in [fixed, variable] {
        chunk.resize(chunk.len() + method.tag_len(), 0);
        cipher.encrypt_packet(&mut chunk);
        wire.extend_from_slice(&chunk);
    }
    wire
}

#[tokio::test]
async fn crlf_control_whitespace_and_empty_domains_are_rejected_in_tcp_and_udp() {
    use crate::outbound::DatagramCodec;

    let bad_domains: [&[u8]; 5] = [
        b"evil.example\r\nProxy-Authorization: Basic x",
        b"evil.example\n",
        b"evil example.com",
        b"evil\0.example",
        b"",
    ];

    for method_name in METHODS {
        let cfg = config(method_name);
        let ss_ctx = ss_context();
        let method = cfg.method();
        let key = cfg.key();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let acceptor = Arc::new(ShadowsocksAcceptor::new(Arc::new(
            ShadowsocksUserTable::new(method)
                .with_user("alice", cfg.password())
                .unwrap(),
        )));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let tcp_addr = listener.local_addr().unwrap();

        let codec = ClientCodec::new(Arc::clone(&cfg));

        let table = Arc::new(
            ShadowsocksUserTable::new(method)
                .with_user("alice", cfg.password())
                .unwrap(),
        );
        let device = NativeCoreDevice::compile_with_egress_and_capture(
            &profile(),
            NativeCoreEgressConfig::default(),
            NativeCoreCaptureConfig::default(),
        );
        device.start();
        let udp_inbound = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let udp_addr = udp_inbound.local_addr().unwrap();
        let (stop, shutdown) = tokio::sync::watch::channel(false);
        let serve_task = tokio::spawn(serve(
            udp_inbound,
            device.clone(),
            table,
            acceptor.auth_failures_handle(),
            shutdown,
        ));
        let udp_sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();

        for bad in bad_domains {
            let mut raw_addr = vec![0x03, bad.len() as u8];
            raw_addr.extend_from_slice(bad);
            raw_addr.extend_from_slice(&443_u16.to_be_bytes());

            // 1. SS2022 TCP inbound: rejected, held until peer closes (SIP022 §3.1.4),
            // and not counted as a credential failure.
            let wire_tcp = sealed_tcp_request_raw_addr(&cfg, now, &raw_addr);
            let mut prober = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
            let (server_io, _) = listener.accept().await.unwrap();
            let acc = Arc::clone(&acceptor);
            let accept_task = tokio::spawn(async move { acc.accept(Box::new(server_io)).await });
            prober.write_all(&wire_tcp).await.unwrap();

            let mut probe_byte = [0_u8; 1];
            assert!(
                timeout(Duration::from_millis(100), prober.read(&mut probe_byte))
                    .await
                    .is_err(),
                "{method_name}: refused bad-domain TCP stream must wait for peer FIN"
            );
            prober.shutdown().await.unwrap();
            assert!(timeout(WAIT, accept_task).await.unwrap().unwrap().is_err());
            assert!(matches!(
                timeout(WAIT, prober.read(&mut probe_byte)).await.unwrap(),
                Ok(0)
            ));

            // 2. SS2022 UDP client response (`DatagramCodec::open` + `PumpFrom`): rejected.
            let mut resp_body = vec![1_u8];
            resp_body.extend_from_slice(&now.to_be_bytes());
            resp_body.extend_from_slice(&codec.client_id.to_be_bytes());
            resp_body.extend_from_slice(&0_u16.to_be_bytes());
            resp_body.extend_from_slice(&raw_addr);
            resp_body.extend_from_slice(b"payload");
            let mut wire_resp = seal_custom_server_udp(method, key, 900, 0, &resp_body);
            assert!(codec.open(&mut wire_resp).is_none());

            // 3. SS2022 UDP server inbound: rejected without admitting session.
            let mut req_body = vec![0_u8];
            req_body.extend_from_slice(&now.to_be_bytes());
            req_body.extend_from_slice(&0_u16.to_be_bytes());
            req_body.extend_from_slice(&raw_addr);
            req_body.extend_from_slice(b"payload");
            let wire_req = seal_custom_client_udp(method, key, 7777, 0, &req_body);
            udp_sender.send_to(&wire_req, udp_addr).await.unwrap();
        }

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            acceptor.auth_failures(),
            0,
            "authenticated requests with invalid target domains are protocol errors, not auth failures"
        );
        assert!(
            device.status().udp_sessions == 0 && device.per_user_traffic().is_empty(),
            "no TCP or UDP session may be created for CRLF/empty domains"
        );

        // Verify `PumpDatagrams::try_recv` also drops CRLF domain responses
        // without poisoning packet_id 0 on the server session.
        let srv_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let cli_sock = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        cli_sock
            .connect(srv_sock.local_addr().unwrap())
            .await
            .unwrap();
        let cli_addr = cli_sock.local_addr().unwrap();
        let transport = client_transport(cli_sock, Arc::clone(&cfg));
        let pump = transport.receiver.pump_datagrams().unwrap();
        pump.try_send(
            &crate::outbound::PumpTo::Addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 53))),
            b"probe",
        )
        .unwrap();
        let mut probe_wire = [0_u8; 2048];
        let (probe_n, _) = timeout(WAIT, srv_sock.recv_from(&mut probe_wire))
            .await
            .unwrap()
            .unwrap();
        let (_, _, probe_ctrl) =
            decrypt_client_payload(&ss_ctx, method, key, &mut probe_wire[..probe_n], None).unwrap();
        let pump_client_id = probe_ctrl.unwrap().client_session_id;

        let mut bad_addr = vec![0x03, 14];
        bad_addr.extend_from_slice(b"bad.test\r\nHost");
        bad_addr.extend_from_slice(&53_u16.to_be_bytes());
        let mut resp_body = vec![1_u8];
        resp_body.extend_from_slice(&now.to_be_bytes());
        resp_body.extend_from_slice(&pump_client_id.to_be_bytes());
        resp_body.extend_from_slice(&0_u16.to_be_bytes());
        resp_body.extend_from_slice(&bad_addr);
        srv_sock
            .send_to(
                &seal_custom_server_udp(method, key, 1, 0, &resp_body),
                cli_addr,
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
        let mut buf = [0_u8; 512];
        assert_eq!(
            pump.try_recv(&mut buf).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );

        let mut good_resp = vec![1_u8];
        good_resp.extend_from_slice(&now.to_be_bytes());
        good_resp.extend_from_slice(&pump_client_id.to_be_bytes());
        good_resp.extend_from_slice(&0_u16.to_be_bytes());
        good_resp.extend_from_slice(&target().socks_address().unwrap());
        good_resp.extend_from_slice(b"ok");
        srv_sock
            .send_to(
                &seal_custom_server_udp(method, key, 1, 0, &good_resp),
                cli_addr,
            )
            .await
            .unwrap();
        let got = timeout(WAIT, async {
            loop {
                match pump.try_recv(&mut buf) {
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    res => break res.unwrap(),
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(&buf[..got.0], b"ok");

        stop.send(true).unwrap();
        timeout(WAIT, serve_task).await.unwrap().unwrap();
        device.close();
    }
}

#[tokio::test]
async fn sighup_reload_users_preserves_ss2022_tcp_anti_replay_and_udp_abort_guard_cleans_up() {
    for method_name in METHODS {
        let cfg = config(method_name);
        let method = cfg.method();
        let other_pw = if method_name.contains("128") {
            "AQEBAQEBAQEBAQEBAQEBAQ=="
        } else {
            OTHER_KEY
        };
        let other_cfg = Config::new(method, other_pw).unwrap();

        let table_v1 = Arc::new(
            ShadowsocksUserTable::new(method)
                .with_user("alice", cfg.password())
                .unwrap(),
        );
        let acceptor = Arc::new(ShadowsocksAcceptor::with_salt_capacity(table_v1, 64));

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let recorded_before_reload = sealed_request(&cfg, now);
        assert!(acceptor
            .accept(Box::new(Cursor::new(recorded_before_reload.clone())))
            .await
            .is_ok());

        // Simulate SIGHUP user-table reload (`alice` kept, `bob` added).
        let table_v2 = Arc::new(
            ShadowsocksUserTable::new(method)
                .with_user("alice", cfg.password())
                .unwrap()
                .with_user("bob", other_pw)
                .unwrap(),
        );
        acceptor.reload_users(table_v2);

        // Replaying the pre-reload handshake over TCP must still be rejected AND
        // held until the peer closes (SIP022 §3.1.4).
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut attacker = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server_io, _) = listener.accept().await.unwrap();
        let acc = Arc::clone(&acceptor);
        let replay_task = tokio::spawn(async move { acc.accept(Box::new(server_io)).await });
        attacker.write_all(&recorded_before_reload).await.unwrap();
        let mut byte = [0_u8; 1];
        assert!(
            timeout(Duration::from_millis(100), attacker.read(&mut byte))
                .await
                .is_err(),
            "{method_name}: replayed pre-reload handshake must be held until peer closes"
        );
        attacker.shutdown().await.unwrap();
        let replay_err = timeout(WAIT, replay_task)
            .await
            .unwrap()
            .unwrap()
            .err()
            .expect("pre-reload replay must be rejected after reload_users");
        assert!(
            replay_err.contains("replayed"),
            "unexpected replay error: {replay_err}"
        );
        assert_eq!(acceptor.auth_failures(), 0);

        // Fresh handshakes from both `alice` and newly-added `bob` succeed.
        assert!(acceptor
            .accept(Box::new(Cursor::new(sealed_request(&cfg, now))))
            .await
            .is_ok());
        let bob_accepted = acceptor
            .accept(Box::new(Cursor::new(sealed_request(&other_cfg, now))))
            .await
            .expect("new user bob authenticates after reload");
        let InboundSession::Stream(bob_stream) = bob_accepted else {
            panic!("expected TCP stream");
        };
        assert_eq!(bob_stream.user.as_deref(), Some("bob"));
    }

    // Verify SS2022 UDP listener RAII Drop guard cleans up responder & socket on abort.
    let cfg = config(METHODS[1]);
    let table = Arc::new(
        ShadowsocksUserTable::new(cfg.method())
            .with_user("alice", cfg.password())
            .unwrap(),
    );
    let device = NativeCoreDevice::compile_with_egress_and_capture(
        &profile(),
        NativeCoreEgressConfig::default(),
        NativeCoreCaptureConfig::default(),
    );
    device.start();
    let server_socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    let server_addr = server_socket.local_addr().unwrap();
    let (_stop, shutdown) = tokio::sync::watch::channel(false);
    let serve_task = tokio::spawn(serve(
        Arc::clone(&server_socket),
        device.clone(),
        table,
        Arc::new(AtomicU64::new(0)),
        shutdown,
    ));
    tokio::time::sleep(Duration::from_millis(20)).await;
    serve_task.abort();
    let _ = serve_task.await;
    for _ in 0..50 {
        if Arc::strong_count(&server_socket) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(server_socket);
    UdpSocket::bind(server_addr)
        .await
        .expect("aborted SS2022 UDP server guard aborts responder and releases socket");
    device.close();
}

#[tokio::test]
async fn empty_early_data_never_emits_zero_padding_and_server_rejects_unpadded_empty_request() {
    let cfg = config(METHODS[1]);
    let method = cfg.method();
    let salt_len = method.salt_len();
    let tag_len = method.tag_len();
    let addr_len = target().socks_address().unwrap().len();

    // 2,000 trials (vs 1/901 bug rate) verify `padding_len` is strictly in `1..=900`
    // and all padding bytes are zeroed.
    for _ in 0..2_000 {
        let (client_io, mut raw_wire) = tokio::io::duplex(4096);
        let _client = connect(client_io, &cfg, &target(), b"").await.unwrap();
        let mut buf = Vec::new();
        drop(_client);
        raw_wire.read_to_end(&mut buf).await.unwrap();

        let salt = &buf[..salt_len];
        let mut cipher = TcpCipher::new(method, cfg.key(), salt);
        let fixed_end = salt_len + 11 + tag_len;
        let mut fixed = buf[salt_len..fixed_end].to_vec();
        assert!(cipher.decrypt_packet(&mut fixed));
        let var_len = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;
        let mut var = buf[fixed_end..fixed_end + var_len + tag_len].to_vec();
        assert!(cipher.decrypt_packet(&mut var));
        var.truncate(var_len);

        let padding_len = u16::from_be_bytes([var[addr_len], var[addr_len + 1]]) as usize;
        assert!(
            (1..=900).contains(&padding_len),
            "empty early_data must pad with 1..=900 bytes, got {padding_len}"
        );
        assert_eq!(var.len(), addr_len + 2 + padding_len);
        assert!(var[addr_len + 2..].iter().all(|&b| b == 0));
    }

    // Server explicitly rejects a crafted `padding_len == 0` empty-payload header.
    let acceptor = ShadowsocksAcceptor::new(Arc::new(
        ShadowsocksUserTable::new(method)
            .with_user("alice", cfg.password())
            .unwrap(),
    ));
    let mut bad_salt = vec![0_u8; salt_len];
    shadowsocks_crypto::utils::random_iv_or_salt(&mut bad_salt);
    let mut bad_var = target().socks_address().unwrap();
    bad_var.extend_from_slice(&0_u16.to_be_bytes());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut bad_fixed = vec![0_u8];
    bad_fixed.extend_from_slice(&now.to_be_bytes());
    bad_fixed.extend_from_slice(&(bad_var.len() as u16).to_be_bytes());
    let mut enc = TcpCipher::new(method, cfg.key(), &bad_salt);
    let mut wire = bad_salt;
    for mut chunk in [bad_fixed, bad_var] {
        chunk.resize(chunk.len() + tag_len, 0);
        enc.encrypt_packet(&mut chunk);
        wire.extend_from_slice(&chunk);
    }
    let err = acceptor
        .accept(Box::new(Cursor::new(wire)))
        .await
        .err()
        .expect("zero-padding empty payload must be rejected");
    assert!(err.contains("non-zero padding"), "{err}");
}

#[tokio::test]
async fn byte_by_byte_fragmented_tcp_headers_succeed_on_both_server_and_client() {
    for method_name in METHODS {
        let cfg = config(method_name);
        let acceptor = Arc::new(ShadowsocksAcceptor::new(Arc::new(
            ShadowsocksUserTable::new(cfg.method())
                .with_user("alice", cfg.password())
                .unwrap(),
        )));

        // Capture a real client request wire sequence, then drip-feed 1 byte at a time
        // to `ShadowsocksAcceptor::accept`, and drip-feed the server's response 1 byte
        // at a time back to the client!
        let (client_front, mut middle_req) = tokio::io::duplex(4096);
        let (mut middle_srv, server_back) = tokio::io::duplex(4096);
        let (mut middle_resp_w, client_back) = tokio::io::duplex(4096);

        let pump = tokio::spawn(async move {
            let (mut req_r, mut resp_w) = tokio::io::split(&mut middle_req);
            let (mut srv_r, mut srv_w) = tokio::io::split(&mut middle_srv);
            let to_srv = async {
                let mut b = [0_u8; 1];
                while req_r.read(&mut b).await.unwrap() == 1 {
                    srv_w.write_all(&b).await.unwrap();
                    srv_w.flush().await.unwrap();
                    tokio::task::yield_now().await;
                }
                srv_w.shutdown().await.unwrap();
            };
            let to_cli = async {
                let mut b = [0_u8; 1];
                while srv_r.read(&mut b).await.unwrap() == 1 {
                    resp_w.write_all(&b).await.unwrap();
                    resp_w.flush().await.unwrap();
                    tokio::task::yield_now().await;
                }
                resp_w.shutdown().await.unwrap();
            };
            let _ = &mut middle_resp_w;
            tokio::join!(to_srv, to_cli);
        });
        drop(client_back);

        let acc = Arc::clone(&acceptor);
        let srv_task = tokio::spawn(async move {
            let InboundSession::Stream(mut accepted) =
                acc.accept(Box::new(server_back)).await.unwrap()
            else {
                panic!("expected stream");
            };
            let mut got = [0_u8; 9];
            accepted.io.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"frag-ping");
            accepted.io.write_all(b"frag-pong").await.unwrap();
            accepted.io.shutdown().await.unwrap();
        });

        let mut client = connect(client_front, &cfg, &target(), b"frag-")
            .await
            .unwrap();
        client.write_all(b"ping").await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"frag-pong");

        timeout(WAIT, srv_task).await.unwrap().unwrap();
        timeout(WAIT, pump).await.unwrap().unwrap();
    }
}
