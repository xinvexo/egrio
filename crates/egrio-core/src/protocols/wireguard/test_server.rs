//! In-process WireGuard responder on loopback UDP for end-to-end tests:
//! validates `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` handshakes (including
//! monotonic `TAI64N` replay checks, optional pre-shared key, `CookieReply`
//! challenges, WARP `reserved` header bytes, and initiator Type 4 key
//! confirmation before sending responder transport frames) and routes inner IP
//! traffic through [`TestTunnelPeer`].

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Notify};

use super::crypto::StaticKey;
use super::noise::responder::{accept_initiation, build_cookie_reply};
use super::noise::{
    PeerCrypto, SessionKeys, Tai64nGenerator, TransportPayload, MSG_INITIATION, MSG_TRANSPORT_DATA,
};
use crate::profile::{ProxyNode, WireGuardNodeOptions};
use crate::protocols::tunnel::test_peer::{DnsTestOptions, TestTunnelPeer};

pub(crate) const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 1);
pub(crate) const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 2);

pub(crate) struct TestServer {
    pub(crate) port: u16,
    pub(crate) client_private_key: String,
    pub(crate) server_public_key: String,
    pub(crate) psk: Option<String>,
    pub(crate) reserved: Option<[u8; 3]>,
    pub(crate) handshakes: Arc<AtomicUsize>,
    pub(crate) keepalives_received: Arc<AtomicUsize>,
    pub(crate) questions: Arc<AtomicUsize>,
    pub(crate) tcp_questions: Arc<AtomicUsize>,
    pub(crate) silent: Arc<AtomicBool>,
    /// Notified, the server begins a handshake of its own with the client,
    /// as a peer does that has a packet for it and no key.
    pub(crate) knock: Arc<Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl TestServer {
    pub(crate) fn proxy_node(&self) -> ProxyNode {
        ProxyNode::wireguard("wg", "wg", "127.0.0.1", self.port, self.node_options())
    }

    pub(crate) fn node_options(&self) -> WireGuardNodeOptions {
        WireGuardNodeOptions {
            ip: Some(format!("{CLIENT_IP}/32")),
            ipv6: None,
            private_key: self.client_private_key.clone(),
            public_key: self.server_public_key.clone(),
            pre_shared_key: self.psk.clone(),
            reserved: self.reserved,
            mtu: None,
            keepalive: None,
            dns: vec![SERVER_IP.to_string()],
            remote_dns_resolve: Some(true),
            udp: true,
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Clone, Default)]
pub(crate) struct Behavior {
    pub(crate) use_psk: bool,
    pub(crate) require_cookie: bool,
    pub(crate) reserved: [u8; 3],
    pub(crate) delay: Option<Duration>,
    pub(crate) stall_after_handshake: bool,
    pub(crate) unauthenticated_noise: bool,
    pub(crate) dns: DnsTestOptions,
}

struct ServerEpoch {
    keys: SessionKeys,
    confirmed: bool,
}

/// The keys the server sends with: the last handshake's once a packet of
/// the client's has shown that it has them, and until then the ones before,
/// as a responder does.
fn sending<'a>(
    current: &'a mut Option<ServerEpoch>,
    previous: &'a mut Option<ServerEpoch>,
) -> Option<&'a mut ServerEpoch> {
    match current {
        Some(epoch) if epoch.confirmed => Some(epoch),
        _ => previous.as_mut().filter(|epoch| epoch.confirmed),
    }
}

pub(crate) async fn start(behavior: Behavior) -> TestServer {
    let (client_priv_raw, client_static) = StaticKey::generate_for_test();
    let client_pub = *client_static.public_bytes();
    let (_, server_static) = StaticKey::generate_for_test();
    let server_static = Arc::new(server_static);
    let server_pub = *server_static.public_bytes();
    let psk_bytes: [u8; 32] = if behavior.use_psk {
        rand::random()
    } else {
        [0_u8; 32]
    };

    let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    let port = socket.local_addr().unwrap().port();
    let peer = TestTunnelPeer::new(SERVER_IP, behavior.dns.clone());
    let handshakes = Arc::new(AtomicUsize::new(0));
    let keepalives_received = Arc::new(AtomicUsize::new(0));
    let questions = Arc::clone(&peer.questions);
    let tcp_questions = Arc::clone(&peer.tcp_questions);
    let silent = Arc::new(AtomicBool::new(false));
    let knock = Arc::new(Notify::new());

    let (incoming_tx, incoming_rx) = mpsc::channel(1024);
    let reader_sock = Arc::clone(&socket);
    let reader = tokio::spawn(async move {
        let mut buf = vec![0_u8; 65_536];
        loop {
            match reader_sock.recv_from(&mut buf).await {
                Ok((n, from)) => {
                    if incoming_tx.send((buf[..n].to_vec(), from)).await.is_err() {
                        return;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => continue,
                Err(_) => return,
            }
        }
    });

    let task = tokio::spawn(serve(
        socket,
        incoming_rx,
        reader,
        server_static,
        client_pub,
        psk_bytes,
        behavior.clone(),
        peer,
        Arc::clone(&handshakes),
        Arc::clone(&keepalives_received),
        Arc::clone(&silent),
        Arc::clone(&knock),
    ));

    TestServer {
        port,
        client_private_key: B64.encode(client_priv_raw),
        server_public_key: B64.encode(server_pub),
        psk: behavior.use_psk.then(|| B64.encode(psk_bytes)),
        reserved: (behavior.reserved != [0, 0, 0]).then_some(behavior.reserved),
        handshakes,
        keepalives_received,
        questions,
        tcp_questions,
        silent,
        knock,
        task,
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve(
    socket: Arc<UdpSocket>,
    mut packets: mpsc::Receiver<(Vec<u8>, SocketAddr)>,
    reader: tokio::task::JoinHandle<()>,
    server_static: Arc<StaticKey>,
    client_pub: [u8; 32],
    psk: [u8; 32],
    behavior: Behavior,
    mut peer: TestTunnelPeer,
    handshakes: Arc<AtomicUsize>,
    keepalives_received: Arc<AtomicUsize>,
    silent: Arc<AtomicBool>,
    knock: Arc<Notify>,
) {
    let _reader = AbortOnDrop(reader);
    let cookie_secret: [u8; 16] = rand::random();
    let mut client_addr: Option<SocketAddr> = None;
    let mut greatest_timestamp = [0_u8; 12];
    let mut next_responder_index: u32 = 100;
    let mut current: Option<ServerEpoch> = None;
    let mut previous: Option<ServerEpoch> = None;
    let wake = peer.wake();

    loop {
        let now = Instant::now();
        let segments = peer.poll(now);
        if !silent.load(Ordering::Relaxed) {
            if let (Some(addr), Some(epoch)) = (client_addr, sending(&mut current, &mut previous)) {
                for packet in segments {
                    if let Some(sealed) = epoch.keys.seal(&packet, 1408, behavior.reserved) {
                        let _ = socket.send_to(&sealed, addr).await;
                    }
                }
            }
            if behavior.unauthenticated_noise {
                if let Some(addr) = client_addr {
                    let _ = socket.send_to(&[MSG_TRANSPORT_DATA; 48], addr).await;
                    let _ = socket.send_to(&[2; 92], addr).await;
                }
            }
            if behavior.stall_after_handshake && current.is_some() {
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
                Some(pair) => pair,
                None => return,
            },
            () = wake.notify.notified() => continue,
            () = knock.notified() => {
                if let Some(addr) = client_addr {
                    let initiation = PeerCrypto::new(Arc::clone(&server_static), client_pub, psk)
                        .create_initiation(
                            rand::random(),
                            Tai64nGenerator::default().next(),
                            behavior.reserved,
                            now,
                        );
                    if let Some((initiation, _)) = initiation {
                        let _ = socket.send_to(&initiation, addr).await;
                    }
                }
                continue;
            }
            () = tokio::time::sleep_until(deadline.into()) => continue,
        };
        if silent.load(Ordering::Relaxed) || packet.is_empty() {
            continue;
        }

        match packet[0] {
            MSG_INITIATION => {
                if let Some(delay) = behavior.delay {
                    tokio::time::sleep(delay).await;
                }
                let cookie_opt = behavior.require_cookie.then_some(&cookie_secret);
                let idx = next_responder_index;
                next_responder_index = next_responder_index.wrapping_add(1).max(1);
                if let Some(accepted) = accept_initiation(
                    &server_static,
                    &client_pub,
                    &psk,
                    cookie_opt,
                    behavior.reserved,
                    idx,
                    &packet,
                    Instant::now(),
                ) {
                    // Enforce WireGuard responder TAI64N replay check (§5.1).
                    if accepted.timestamp <= greatest_timestamp {
                        continue;
                    }
                    greatest_timestamp = accepted.timestamp;
                    client_addr = Some(from);
                    handshakes.fetch_add(1, Ordering::SeqCst);
                    let new_epoch = ServerEpoch {
                        keys: accepted.keys,
                        confirmed: false,
                    };
                    if let Some(old) = current.replace(new_epoch) {
                        previous = Some(old);
                    }
                    let _ = socket.send_to(&accepted.response, from).await;
                } else if behavior.require_cookie {
                    // Validate without cookie first; if `mac1` matches, issue a
                    // Type 3 `CookieReply` challenge.
                    if accept_initiation(
                        &server_static,
                        &client_pub,
                        &psk,
                        None,
                        behavior.reserved,
                        idx,
                        &packet,
                        Instant::now(),
                    )
                    .is_some()
                    {
                        if let Some(reply) = build_cookie_reply(
                            server_static.public_bytes(),
                            &packet,
                            &cookie_secret,
                            behavior.reserved,
                        ) {
                            let _ = socket.send_to(&reply, from).await;
                        }
                    }
                }
            }
            MSG_TRANSPORT_DATA => {
                if packet.len() < 8 || packet[1..4] != behavior.reserved {
                    continue;
                }
                let receiver = u32::from_le_bytes([packet[4], packet[5], packet[6], packet[7]]);
                let recv_now = Instant::now();
                let opened = if let Some(epoch) = current
                    .as_mut()
                    .filter(|e| e.keys.local_index() == receiver)
                {
                    let res = epoch.keys.open(packet, None);
                    if res.is_some() {
                        epoch.confirmed = true;
                        client_addr = Some(from);
                    }
                    res
                } else if let Some(epoch) = previous
                    .as_mut()
                    .filter(|e| e.keys.local_index() == receiver)
                {
                    let res = epoch.keys.open(packet, None);
                    if res.is_some() {
                        epoch.confirmed = true;
                        client_addr = Some(from);
                    }
                    res
                } else {
                    None
                };

                match opened {
                    Some(TransportPayload::Keepalive) => {
                        keepalives_received.fetch_add(1, Ordering::SeqCst);
                    }
                    Some(TransportPayload::Ip(ip)) => {
                        if let Some(reply) = peer.input(ip, recv_now) {
                            if let Some(epoch) = sending(&mut current, &mut previous) {
                                if let Some(sealed) =
                                    epoch.keys.seal(&reply, 1408, behavior.reserved)
                                {
                                    let _ = socket.send_to(&sealed, from).await;
                                }
                            }
                        }
                    }
                    None => {}
                }
            }
            _ => {}
        }
    }
}
