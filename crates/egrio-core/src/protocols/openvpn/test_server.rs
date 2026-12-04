//! An OpenVPN server for the tests, over UDP on loopback: tls-crypt, TLS
//! with the client's certificate required, the key exchange with a username
//! and password, a push reply, and the data channel. Behind its address the
//! Core's TCP engine accepts connections and echoes them; UDP datagrams are
//! echoed, and port 53 (or a configured custom port) answers `intranet.test`
//! and `truncated.test` over both UDP and TCP. It listens on UDP or, as
//! `proto tcp` servers do, takes one TCP connection's length-prefixed packets;
//! port 3128 behind it is an HTTP CONNECT proxy whose tunnels echo, for a node
//! chained through the VPN.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::server::WebPkiClientVerifier;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;

use super::config::DataCipher;
use super::crypt::{StaticKey, TlsCrypt};
use super::data::{DataKeys, Payload};
use super::reliable::Reliable;
use super::wire::{
    key_id, opcode, ControlPlain, Wrap, ACKS_ALONE, ACKS_WITH_MESSAGE, P_ACK_V1,
    P_CONTROL_HARD_RESET_CLIENT_V2, P_CONTROL_HARD_RESET_SERVER_V2, P_CONTROL_V1, P_DATA_V1,
    P_DATA_V2,
};
use crate::profile::ProxyNode;
use crate::protocols::tunnel::test_peer::{DnsTestOptions, TestTunnelPeer};

pub(crate) const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 8, 0, 1);
pub(super) const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 8, 0, 2);
pub(super) const USERNAME: &str = "egrio";
pub(crate) const PASSWORD: &str = "test-password";
const PEER_ID: u32 = 7;

/// A running server and the client config that reaches it.
pub(crate) struct TestServer {
    /// The client's `.ovpn` file, removed with the server.
    pub(crate) config: String,
    /// Listening port on `127.0.0.1`.
    pub(super) port: u16,
    /// Sessions clients opened so far.
    pub(super) sessions: Arc<AtomicUsize>,
    /// UDP DNS questions the server received so far.
    pub(super) questions: Arc<AtomicUsize>,
    /// TCP DNS questions the server answered so far.
    pub(super) tcp_questions: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_file(&self.config);
    }
}

/// What the server pushes besides the address and keys, and how it answers.
#[derive(Clone, Default)]
pub(crate) struct Behavior {
    /// Pushed `ping-restart`; the server answers no ping, so a client
    /// following it ends the session after this long without traffic.
    pub(super) ping_restart: Option<u64>,
    /// Answers the push request with permanent `AUTH_FAILED` whatever the credentials.
    pub(super) refuse: bool,
    /// Answers the push request with `AUTH_FAILED,TEMP[advance]:server busy`.
    pub(super) temp_refuse: bool,
    /// Answers the first session's push request with `AUTH_FAILED,TEMP...`,
    /// then accepts subsequent sessions (for multi-remote failover testing).
    pub(super) temp_refuse_once: bool,
    /// While `ping_restart` is set, sends forged/corrupted control and data
    /// packets every tick to verify unauthenticated packets never refresh `last_received`.
    pub(super) unauthenticated_noise: bool,
    /// Listens on TCP instead of UDP.
    pub(super) tcp: bool,
    /// Takes this long to answer a new session, as a slow server does.
    pub(super) delay: Option<Duration>,
    /// Once the session is keyed, reads nothing more from its link and sends
    /// nothing, with the connection left open.
    pub(super) stall: bool,
    /// Omits `dhcp-option DNS` from `PUSH_REPLY` so static `.ovpn` DNS is used.
    pub(super) omit_pushed_dns: bool,
    /// Also pushes `ifconfig-ipv6 fd00::2/64` alongside `CLIENT_IP`.
    pub(super) push_ipv6: bool,
    /// DNS port inside the tunnel (`0` defaults to `53`).
    pub(super) dns_port: u16,
    /// Drops the first UDP DNS packet so the client's 250ms retransmit fires.
    pub(super) drop_first_dns_udp: bool,
    /// Marks UDP DNS answers `TC=1` (`truncation`) to exercise TCP DNS fallback.
    pub(super) truncate_udp_dns: bool,
    /// Ignores UDP DNS queries unless they advertise EDNS0 `max_payload = 1232`.
    pub(super) require_edns_1232: bool,
    /// Extra `.ovpn` lines appended to the generated config.
    pub(super) extra_config: String,
}

/// What the server reads from its wire.
enum Incoming {
    Packet(Vec<u8>, SocketAddr),
    /// A TCP client connected; packets go back on it.
    Connection(OwnedWriteHalf),
}

/// Where the server writes packets.
enum Wire {
    Udp(Arc<UdpSocket>),
    Tcp(Option<OwnedWriteHalf>),
}

impl Wire {
    async fn send(&mut self, packet: &[u8], to: SocketAddr) {
        match self {
            Self::Udp(socket) => {
                let _ = socket.send_to(packet, to).await;
            }
            Self::Tcp(Some(write)) => {
                let mut framed = (packet.len() as u16).to_be_bytes().to_vec();
                framed.extend_from_slice(packet);
                let _ = write.write_all(&framed).await;
            }
            Self::Tcp(None) => {}
        }
    }
}

/// Reads the wire into `incoming`.
async fn read_wire(wire: WireListener, incoming: mpsc::Sender<Incoming>) {
    match wire {
        WireListener::Udp(socket) => {
            let mut buffer = vec![0_u8; 65536];
            loop {
                match socket.recv_from(&mut buffer).await {
                    Ok((read, from)) => {
                        if incoming
                            .send(Incoming::Packet(buffer[..read].to_vec(), from))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    // Windows reports ICMP Port Unreachable from a prior client
                    // closing its UDP socket as ConnectionReset on recv_from.
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Err(_) => return,
                }
            }
        }
        WireListener::Tcp(listener) => {
            while let Ok((stream, from)) = listener.accept().await {
                let (mut read, write) = stream.into_split();
                if incoming.send(Incoming::Connection(write)).await.is_err() {
                    return;
                }
                let incoming = incoming.clone();
                tokio::spawn(async move {
                    loop {
                        let Ok(length) = read.read_u16().await else {
                            return;
                        };
                        let mut packet = vec![0_u8; usize::from(length)];
                        if read.read_exact(&mut packet).await.is_err() {
                            return;
                        }
                        if incoming.send(Incoming::Packet(packet, from)).await.is_err() {
                            return;
                        }
                    }
                });
            }
        }
    }
}

enum WireListener {
    Udp(Arc<UdpSocket>),
    Tcp(TcpListener),
}

fn pem_block(tag: &str, pem: &str) -> String {
    format!("<{tag}>\n{pem}</{tag}>\n")
}

/// The node `vpn` reading `config`, with `password`.
pub(crate) fn proxy_node(config: &str, password: &str) -> ProxyNode {
    ProxyNode::openvpn(
        "vpn",
        "vpn",
        crate::profile::OpenVpnNodeOptions {
            config: config.into(),
            username: Some(USERNAME.into()),
            password: Some(password.into()),
            udp: true,
        },
    )
}

pub(crate) async fn start(behavior: Behavior) -> TestServer {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, "Egrio test CA");
    let ca = ca.self_signed(&ca_key).unwrap();
    let leaf = |name: &str, usage: rcgen::ExtendedKeyUsagePurpose| {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![usage];
        let cert = params.signed_by(&key, &ca, &ca_key).unwrap();
        (cert, key)
    };
    let (server_cert, server_key) = leaf("server_test", rcgen::ExtendedKeyUsagePurpose::ServerAuth);
    let (client_cert, client_key) = leaf("client_test", rcgen::ExtendedKeyUsagePurpose::ClientAuth);
    let mut static_key = String::from("-----BEGIN OpenVPN Static key V1-----\n");
    for _ in 0..16 {
        let line: [u8; 16] = rand::random();
        static_key.extend(line.iter().map(|byte| format!("{byte:02x}")));
        static_key.push('\n');
    }
    static_key.push_str("-----END OpenVPN Static key V1-----\n");

    let (listener, wire, port) = if behavior.tcp {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        (WireListener::Tcp(listener), Wire::Tcp(None), port)
    } else {
        let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let port = socket.local_addr().unwrap().port();
        (
            WireListener::Udp(Arc::clone(&socket)),
            Wire::Udp(socket),
            port,
        )
    };
    let proto = if behavior.tcp { "tcp" } else { "udp" };
    let config = format!(
        "client\ndev tun\nproto {proto}\nremote 127.0.0.1 {port}\nnobind\nremote-cert-tls server\n\
         verify-x509-name server_test name\nauth-user-pass\n{}{}{}{}{}",
        behavior.extra_config,
        pem_block("ca", &ca.pem()),
        pem_block("cert", &client_cert.pem()),
        pem_block("key", &client_key.serialize_pem()),
        pem_block("tls-crypt", &static_key),
    );

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .unwrap();
    let tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![server_cert.der().clone()],
            rustls_pki_types::PrivateKeyDer::try_from(server_key.serialize_der()).unwrap(),
        )
        .unwrap();
    let key = StaticKey::parse(&static_key).unwrap();
    let peer = TestTunnelPeer::new(
        SERVER_IP,
        DnsTestOptions {
            dns_port: behavior.dns_port,
            drop_first_udp: behavior.drop_first_dns_udp,
            truncate_udp: behavior.truncate_udp_dns,
            require_edns_1232: behavior.require_edns_1232,
        },
    );
    let sessions = Arc::new(AtomicUsize::new(0));
    let questions = Arc::clone(&peer.questions);
    let tcp_questions = Arc::clone(&peer.tcp_questions);
    let (incoming, packets) = mpsc::channel(1024);
    let reader = tokio::spawn(read_wire(listener, incoming));
    let task = tokio::spawn(serve(
        packets,
        wire,
        reader,
        Arc::new(tls),
        key,
        behavior,
        peer,
        Arc::clone(&sessions),
    ));
    let path = std::env::temp_dir().join(format!("egrio-openvpn-{}.ovpn", rand::random::<u64>()));
    std::fs::write(&path, config).unwrap();
    TestServer {
        config: path.to_string_lossy().into_owned(),
        port,
        sessions,
        questions,
        tcp_questions,
        task,
    }
}

struct Session {
    client: SocketAddr,
    peer: [u8; 8],
    reliable: Reliable,
    tls: rustls::ServerConnection,
    plaintext: Vec<u8>,
    got_exchange: bool,
    refused: bool,
    temp_refused: bool,
    keys: Option<DataKeys>,
}

#[allow(clippy::too_many_arguments)]
async fn serve(
    mut packets: mpsc::Receiver<Incoming>,
    mut wire: Wire,
    reader: tokio::task::JoinHandle<()>,
    tls: Arc<rustls::ServerConfig>,
    key: StaticKey,
    behavior: Behavior,
    mut peer: TestTunnelPeer,
    sessions: Arc<AtomicUsize>,
) {
    let mut wrap = Wrap::Crypt(TlsCrypt::server(&key));
    let ours: [u8; 8] = rand::random();
    let mut session: Option<Session> = None;
    let wake = peer.wake();
    // The reader ends with the server.
    let _reader = AbortOnDrop(reader);
    loop {
        let now = Instant::now();
        let segments = peer.poll(now);
        if let Some(state) = session.as_mut() {
            if let Some(keys) = state.keys.as_mut() {
                for packet in segments {
                    let sealed = keys.seal(Some(PEER_ID), &packet).unwrap();
                    wire.send(&sealed, state.client).await;
                }
            }
            for packet in transmit(&mut wrap, &ours, state, now) {
                wire.send(&packet, state.client).await;
            }
            if behavior.unauthenticated_noise && state.keys.is_some() {
                // Unauthenticated control & data frames: neither valid tls-crypt
                // nor valid AEAD tag, so the client must ignore them for `last_received`.
                wire.send(&[0x20; 64], state.client).await;
                wire.send(&[0x48; 40], state.client).await;
            }
            if behavior.stall && state.keys.is_some() {
                packets.close();
                return std::future::pending().await;
            }
        }
        let deadline = peer
            .next_deadline()
            .unwrap_or(now + Duration::from_millis(50))
            .min(now + Duration::from_millis(50));
        let (packet, from) = tokio::select! {
            received = packets.recv() => match received {
                Some(Incoming::Packet(packet, from)) => (packet, from),
                Some(Incoming::Connection(write)) => {
                    wire = Wire::Tcp(Some(write));
                    continue;
                }
                None => return,
            },
            () = wake.notify.notified() => continue,
            () = tokio::time::sleep_until(deadline.into()) => continue,
        };
        if packet.is_empty() {
            continue;
        }
        let first = packet[0];
        if matches!(opcode(first), P_DATA_V1 | P_DATA_V2) {
            let Some(state) = session.as_mut() else {
                continue;
            };
            let Some(keys) = state.keys.as_mut() else {
                continue;
            };
            let Some(Payload::Ip(ip)) = keys.open(packet) else {
                continue;
            };
            if behavior.ping_restart.is_some() {
                // A server gone silent: it takes nothing more.
                continue;
            }
            if let Some(reply) = peer.input(ip, Instant::now()) {
                let sealed = keys.seal(Some(PEER_ID), &reply).unwrap();
                wire.send(&sealed, state.client).await;
            }
            continue;
        }
        // A new session from the client gets a fresh per-session replay window
        // (matching OpenVPN's per-session tls_wrap_ctx) so a reconnect in the
        // same second is not rejected against the previous session's packet ids.
        let is_new_session = opcode(first) == P_CONTROL_HARD_RESET_CLIENT_V2
            && packet.len() >= 9
            && session
                .as_ref()
                .is_none_or(|state| state.peer.as_slice() != &packet[1..9]);
        if is_new_session {
            wrap = Wrap::Crypt(TlsCrypt::server(&key));
        }
        let Some((sender, plain)) = wrap.open(&packet) else {
            continue;
        };
        // A new session from the client replaces the old one.
        if opcode(first) == P_CONTROL_HARD_RESET_CLIENT_V2
            && session.as_ref().is_none_or(|state| state.peer != sender)
        {
            if let Some(delay) = behavior.delay {
                tokio::time::sleep(delay).await;
            }
            let session_num = sessions.fetch_add(1, Ordering::SeqCst) + 1;
            let mut reliable = Reliable::new(Duration::from_secs(2));
            reliable.queue(P_CONTROL_HARD_RESET_SERVER_V2, Vec::new());
            session = Some(Session {
                client: from,
                peer: sender,
                reliable,
                tls: rustls::ServerConnection::new(tls.clone()).unwrap(),
                plaintext: Vec::new(),
                got_exchange: false,
                refused: false,
                temp_refused: behavior.temp_refuse
                    || (behavior.temp_refuse_once && session_num == 1),
                keys: None,
            });
        }
        let Some(state) = session.as_mut() else {
            continue;
        };
        if sender != state.peer || key_id(first) != 0 {
            continue;
        }
        state.reliable.acknowledge(&plain.acks);
        let Some(id) = plain.message_id else {
            continue;
        };
        for (opcode, payload) in state.reliable.receive(id, opcode(first), plain.payload) {
            if opcode != P_CONTROL_V1 {
                continue;
            }
            let mut bytes = &payload[..];
            while !bytes.is_empty() {
                state.tls.read_tls(&mut bytes).unwrap();
                state.tls.process_new_packets().unwrap();
            }
            let mut chunk = [0_u8; 4096];
            while let Ok(read) = std::io::Read::read(&mut state.tls.reader(), &mut chunk) {
                if read == 0 {
                    break;
                }
                state.plaintext.extend_from_slice(&chunk[..read]);
            }
            handle_plaintext(state, &behavior);
            flush_tls(state);
        }
    }
}

/// Moves TLS records into control messages.
fn flush_tls(state: &mut Session) {
    let mut out = Vec::new();
    while state.tls.wants_write() {
        state.tls.write_tls(&mut out).unwrap();
    }
    for chunk in out.chunks(1100) {
        state.reliable.queue(P_CONTROL_V1, chunk.to_vec());
    }
}

fn string(bytes: &[u8], at: &mut usize) -> Option<String> {
    let length = usize::from(u16::from_be_bytes(
        bytes.get(*at..*at + 2)?.try_into().ok()?,
    ));
    let text = bytes.get(*at + 2..*at + 2 + length)?;
    *at += 2 + length;
    Some(
        String::from_utf8_lossy(text)
            .trim_end_matches('\0')
            .to_owned(),
    )
}

fn handle_plaintext(state: &mut Session, behavior: &Behavior) {
    if !state.got_exchange {
        let mut at = 4 + 1 + 48 + 32 + 32;
        let Some(_options) = string(&state.plaintext, &mut at) else {
            return;
        };
        let (Some(username), Some(password), Some(_peer_info)) = (
            string(&state.plaintext, &mut at),
            string(&state.plaintext, &mut at),
            string(&state.plaintext, &mut at),
        ) else {
            return;
        };
        state.plaintext.drain(..at);
        state.got_exchange = true;
        let mut exchange = vec![0, 0, 0, 0, 2];
        exchange.extend_from_slice(&rand::random::<[u8; 64]>());
        for text in ["V4,dev-type tun", "", "", ""] {
            if text.is_empty() {
                exchange.extend_from_slice(&[0, 0]);
            } else {
                exchange.extend_from_slice(&((text.len() + 1) as u16).to_be_bytes());
                exchange.extend_from_slice(text.as_bytes());
                exchange.push(0);
            }
        }
        std::io::Write::write_all(&mut state.tls.writer(), &exchange).unwrap();
        state.refused = behavior.refuse || username != USERNAME || password != PASSWORD;
    }
    while let Some(end) = state.plaintext.iter().position(|&byte| byte == 0) {
        let message: Vec<u8> = state.plaintext.drain(..=end).collect();
        if message.starts_with(b"PUSH_REQUEST") {
            if state.temp_refused {
                std::io::Write::write_all(
                    &mut state.tls.writer(),
                    b"AUTH_FAILED,TEMP[advance]:server busy\0",
                )
                .unwrap();
                continue;
            }
            if state.refused {
                std::io::Write::write_all(&mut state.tls.writer(), b"AUTH_FAILED\0").unwrap();
                continue;
            }
            if state.keys.is_some() {
                continue;
            }
            let mut reply = format!(
                "PUSH_REPLY,topology subnet,ping 10,ifconfig {CLIENT_IP} 255.255.255.0,\
                 peer-id {PEER_ID},cipher AES-256-GCM,protocol-flags cc-exit tls-ekm"
            );
            if !behavior.omit_pushed_dns {
                if behavior.dns_port == 0 || behavior.dns_port == 53 {
                    reply.push_str(&format!(",dhcp-option DNS {SERVER_IP}"));
                } else {
                    reply.push_str(&format!(
                        ",dns server 0 address {SERVER_IP}:{}",
                        behavior.dns_port
                    ));
                }
            }
            if behavior.push_ipv6 {
                reply.push_str(",ifconfig-ipv6 fd00::2/64");
            }
            if let Some(restart) = behavior.ping_restart {
                reply.push_str(&format!(",ping-restart {restart}"));
            }
            reply.push('\0');
            std::io::Write::write_all(&mut state.tls.writer(), reply.as_bytes()).unwrap();
            let material = state
                .tls
                .export_keying_material([0_u8; 256], b"EXPORTER-OpenVPN-datakeys", None)
                .unwrap();
            state.keys = Some(DataKeys::server(DataCipher::Aes256Gcm, &material, 0));
        }
    }
}

fn transmit(wrap: &mut Wrap, ours: &[u8; 8], state: &mut Session, now: Instant) -> Vec<Vec<u8>> {
    let mut packets = Vec::new();
    for (id, opcode, payload) in state.reliable.due(now) {
        let acks = state.reliable.take_acks(ACKS_WITH_MESSAGE);
        let plain = ControlPlain {
            acked_session: (!acks.is_empty()).then_some(state.peer),
            acks,
            message_id: Some(id),
            payload,
        };
        packets.push(wrap.seal(opcode, 0, ours, &plain));
    }
    while state.reliable.has_acks() {
        let plain = ControlPlain {
            acks: state.reliable.take_acks(ACKS_ALONE),
            acked_session: Some(state.peer),
            message_id: None,
            payload: Vec::new(),
        };
        packets.push(wrap.seal(P_ACK_V1, 0, ours, &plain));
    }
    packets
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}
