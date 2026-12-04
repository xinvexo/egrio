//! End-to-end tests for the WireGuard client outbound against [`super::test_server`]:
//! shared session TCP/UDP relay, `pre-shared-key` + `CookieReply` + WARP `reserved`
//! header bytes, in-tunnel DNS caching/EDNS0/retransmit/TCP-fallback, passive and
//! dead-peer timers, the keys' lifetime (what is sent or received near and past
//! its end, and the peer's own handshake), single-flight opening, network-change
//! stranding, and bidirectional `dialer-proxy` chaining.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::config::ParsedConfig;
use super::connector::WireGuardConnector;
use super::crypto::StaticKey;
use super::noise::Tai64nGenerator;
use super::test_server::{self, Behavior, SERVER_IP};
use super::tunnel::{open_with_timers, Timers};
use crate::egress::NativeCoreEgressConfig;
use crate::outbound::{Dialer, OutboundConnector, OutboundStage};
#[cfg(feature = "server")]
use crate::profile::{NodeTlsOptions, TrojanNodeOptions};
use crate::profile::{ProxyNode, RuntimeProfile};
use crate::protocols::tunnel::test_peer::{DnsTestOptions, PUSH, PUSHES, PUSH_INTERVAL, PUSH_PORT};
use crate::runtime::{open_outbound_connection, NativeCoreRuntime};
use crate::target::ConnectTarget;
use crate::tcp_flow::TcpFlowFailure;

fn target(host: &str, port: u16) -> ConnectTarget {
    ConnectTarget {
        host: host.into(),
        port,
    }
}

fn runtime_for(node: ProxyNode) -> NativeCoreRuntime {
    let mut profile = RuntimeProfile::new("wireguard-test");
    profile.proxies = vec![node];
    NativeCoreRuntime::compile(&profile)
}

async fn echo_through(runtime: &NativeCoreRuntime, outbound: &str, payload: &[u8]) {
    let (mut stream, _) =
        open_outbound_connection(runtime, &target(&SERVER_IP.to_string(), 7), outbound, b"")
            .await
            .expect("connection through WireGuard");
    stream.write_all(payload).await.unwrap();
    let mut echoed = vec![0_u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
        .await
        .expect("echo reply")
        .unwrap();
    assert_eq!(&echoed[..], payload);
}

#[tokio::test]
async fn node_relays_tcp_and_udp_over_one_shared_session_with_key_confirmation() {
    let server = test_server::start(Behavior::default()).await;
    let runtime = runtime_for(server.proxy_node());

    let (mut stream, _) =
        open_outbound_connection(&runtime, &target(&SERVER_IP.to_string(), 7), "wg", b"early")
            .await
            .expect("TCP stream through WireGuard");
    stream.write_all(b" and body").await.unwrap();
    let mut echoed = [0_u8; 14];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
        .await
        .expect("TCP echo")
        .unwrap();
    assert_eq!(&echoed, b"early and body");

    let echo = target(&SERVER_IP.to_string(), 9);
    let connector = runtime.resolve_outbound("wg", &echo).unwrap().connector;
    let transport = connector
        .connect_datagram(runtime.egress(), &echo)
        .await
        .expect("UDP association");
    transport
        .sender
        .send(&echo, b"wg-udp-payload")
        .await
        .unwrap();
    let mut receiver = transport.receiver;
    let (from, payload) = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
        .await
        .expect("UDP echo")
        .unwrap()
        .unwrap();
    assert_eq!((from, payload), (echo, b"wg-udp-payload".to_vec()));
    assert_eq!(server.handshakes.load(Ordering::SeqCst), 1);
    assert!(
        server.keepalives_received.load(Ordering::SeqCst) >= 1,
        "initiator sends immediate Type 4 key-confirmation keepalive upon handshake response"
    );
}

#[tokio::test]
async fn psk_cookie_reply_and_warp_reserved_bytes_authenticate_and_relay() {
    let server = test_server::start(Behavior {
        use_psk: true,
        require_cookie: true,
        reserved: [159, 163, 74],
        ..Behavior::default()
    })
    .await;
    let cfg = ParsedConfig::parse("127.0.0.1", server.port, &server.node_options()).unwrap();
    let egress = crate::egress::EgressRuntime::new(NativeCoreEgressConfig::default())
        .with_binding_recorder();
    let tai64n = Arc::new(Tai64nGenerator::default());

    // First initiation draws a Type 3 `CookieReply`; fast 80ms `rekey_timeout`
    // sends the second initiation with valid `mac2` and completes handshake.
    let tunnel = open_with_timers(
        &egress,
        &Dialer::default(),
        &cfg,
        Arc::clone(&tai64n),
        Timers {
            initial_handshake: Duration::from_secs(2),
            rekey_timeout: Duration::from_millis(80),
            rekey_jitter: Duration::ZERO,
            ..Timers::default()
        },
    )
    .await
    .expect("handshake succeeds after CookieReply challenge");

    let mut stream = tunnel
        .connect(format!("{SERVER_IP}:7").parse().unwrap())
        .await
        .unwrap();
    stream.write_all(b"warp-cookie-psk").await.unwrap();
    let mut echoed = [0_u8; 15];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"warp-cookie-psk");
    drop(stream);
    tunnel.close();

    // Wrong pre-shared key fails handshake deterministically as `HopConnect`.
    let mut bad_opts = server.node_options();
    let (_, random_key) = StaticKey::generate_for_test();
    bad_opts.pre_shared_key = Some(B64.encode(random_key.public_bytes()));
    let bad_cfg = ParsedConfig::parse("127.0.0.1", server.port, &bad_opts).unwrap();
    let err = open_with_timers(
        &egress,
        &Dialer::default(),
        &bad_cfg,
        tai64n,
        Timers {
            initial_handshake: Duration::from_millis(160),
            rekey_timeout: Duration::from_millis(60),
            rekey_jitter: Duration::ZERO,
            ..Timers::default()
        },
    )
    .await
    .err()
    .expect("mismatched PSK must fail");
    assert_eq!(err.stage, OutboundStage::HopConnect);
}

#[tokio::test]
async fn tunnel_dns_caches_answers_retransmits_udp_falls_back_to_tcp_and_reports_nxdomain() {
    let server = test_server::start(Behavior {
        dns: DnsTestOptions {
            dns_port: 5353,
            drop_first_udp: true,
            truncate_udp: false,
            require_edns_1232: true,
        },
        ..Behavior::default()
    })
    .await;
    let mut opts = server.node_options();
    opts.dns = vec![format!("{SERVER_IP}:5353")];
    let node = ProxyNode::wireguard("wg", "wg", "127.0.0.1", server.port, opts);
    let runtime = runtime_for(node);

    // 1. First lookup drops UDP query #1, succeeds on 250ms retransmit (#2), and caches TTL.
    for _ in 0..2 {
        let (mut s, _) = open_outbound_connection(&runtime, &target("intranet.test", 7), "wg", b"")
            .await
            .expect("intranet.test resolves inside WireGuard tunnel");
        s.write_all(b"dns-ok").await.unwrap();
        let mut buf = [0_u8; 6];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"dns-ok");
    }
    assert_eq!(
        server.questions.load(Ordering::SeqCst),
        2,
        "second connection hits the tunnel DnsCache without re-querying"
    );

    // 2. `truncated.test` returns `TC=1` over UDP and seamlessly retries over tunnel TCP.
    let (mut trunc, _) =
        open_outbound_connection(&runtime, &target("truncated.test", 7), "wg", b"")
            .await
            .expect("TC=1 falls back to TCP DNS inside WireGuard tunnel");
    trunc.write_all(b"tcp-dns").await.unwrap();
    let mut buf = [0_u8; 7];
    trunc.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"tcp-dns");
    assert_eq!(server.tcp_questions.load(Ordering::SeqCst), 1);

    // 3. Authoritative `NXDomain` fails immediately at `TargetResolve`.
    let nx = open_outbound_connection(&runtime, &target("unknown.test", 7), "wg", b"").await;
    assert!(matches!(
        nx.err(),
        Some(TcpFlowFailure::Outbound {
            stage: OutboundStage::TargetResolve,
            ..
        })
    ));
}

#[tokio::test]
async fn passive_keepalive_dead_peer_timeout_and_idle_reclamation_behave_cleanly() {
    let server = test_server::start(Behavior {
        unauthenticated_noise: true,
        ..Behavior::default()
    })
    .await;
    let cfg = ParsedConfig::parse("127.0.0.1", server.port, &server.node_options()).unwrap();
    let egress = crate::egress::EgressRuntime::new(NativeCoreEgressConfig::default())
        .with_binding_recorder();
    let tai64n = Arc::new(Tai64nGenerator::default());

    // Unused session reclaims after `initial_idle` (70ms).
    let unused = open_with_timers(
        &egress,
        &Dialer::default(),
        &cfg,
        Arc::clone(&tai64n),
        Timers {
            initial_idle: Duration::from_millis(70),
            idle_close: Duration::from_secs(5),
            ..Timers::default()
        },
    )
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while unused.is_open() {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("unused WireGuard session closes after initial_idle");

    // Active session sends passive keepalive once after receiving inner IP reply,
    // and terminates when peer goes silent while data is sent (even amidst forged noise).
    let tunnel = open_with_timers(
        &egress,
        &Dialer::default(),
        &cfg,
        Arc::clone(&tai64n),
        Timers {
            rekey_timeout: Duration::from_millis(60),
            rekey_jitter: Duration::ZERO,
            rekey_attempt: Duration::from_millis(180),
            keepalive_timeout: Duration::from_millis(60),
            initial_idle: Duration::from_secs(10),
            idle_close: Duration::from_secs(10),
            ..Timers::default()
        },
    )
    .await
    .unwrap();

    let mut port = tunnel.udp.open().unwrap();
    // Wait for the initial handshake key-confirmation keepalive to land first
    // so `before_ka` isolates passive keepalive behavior deterministically.
    tokio::time::timeout(Duration::from_secs(2), async {
        while server.keepalives_received.load(Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("initial key-confirmation keepalives received");
    let before_ka = server.keepalives_received.load(Ordering::SeqCst);
    let pkt = tunnel
        .udp_packet(
            port.port(),
            format!("{SERVER_IP}:9").parse().unwrap(),
            b"ping",
        )
        .unwrap();
    tunnel.try_send(pkt).unwrap();
    let (_, echoed) = tokio::time::timeout(Duration::from_secs(2), port.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed[..], b"ping");

    // Wait past `keepalive_timeout` (60ms): exactly ONE passive keepalive is sent,
    // not a continuous loop.
    tokio::time::sleep(Duration::from_millis(180)).await;
    let after_ka = server.keepalives_received.load(Ordering::SeqCst);
    assert_eq!(
        after_ka - before_ka,
        1,
        "passive keepalive fires once after incoming data and then stays silent"
    );

    // Send a UDP datagram to an unanswered inner destination (`10.9.0.99:9`):
    // after `keepalive_timeout + rekey_timeout` (120ms), the client performs a
    // live in-session rekey handshake (`handshakes` advances from 2 to 3) while
    // keeping the tunnel open and continuing to relay traffic on the new keypair.
    let before_rekey = server.handshakes.load(Ordering::SeqCst);
    let unanswered_inner = tunnel
        .udp_packet(port.port(), "10.9.0.99:9".parse().unwrap(), b"unanswered")
        .unwrap();
    tunnel.try_send(unanswered_inner).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while server.handshakes.load(Ordering::SeqCst) <= before_rekey {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("live rekey completes with responsive server");
    let post_rekey_ping = tunnel
        .udp_packet(
            port.port(),
            format!("{SERVER_IP}:9").parse().unwrap(),
            b"after-rekey",
        )
        .unwrap();
    tunnel.try_send(post_rekey_ping).unwrap();
    let (_, post_rekey_echo) = tokio::time::timeout(Duration::from_secs(2), port.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&post_rekey_echo[..], b"after-rekey");

    // Silence the server and send outbound data: unauthenticated noise from the
    // server must not reset `unanswered_send_since`, so dead-peer rekey times out
    // and closes the tunnel.
    server.silent.store(true, Ordering::SeqCst);
    let pkt2 = tunnel
        .udp_packet(
            port.port(),
            format!("{SERVER_IP}:9").parse().unwrap(),
            b"lost",
        )
        .unwrap();
    tunnel.try_send(pkt2).unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while tunnel.is_open() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("dead peer closes WireGuard session despite unauthenticated noise");
}

/// Timers a key lives through in a fraction of a second, with the time a
/// receiving tunnel asks for the next key ahead of its end
/// (`keepalive_timeout + rekey_timeout`) well inside it.
fn short_lived(rekey_after: Duration, reject_after: Duration) -> Timers {
    Timers {
        rekey_timeout: Duration::from_millis(40),
        rekey_jitter: Duration::ZERO,
        rekey_attempt: Duration::from_secs(2),
        keepalive_timeout: Duration::from_millis(40),
        rekey_after,
        reject_after,
        initial_idle: Duration::from_secs(10),
        idle_close: Duration::from_secs(10),
        ..Timers::default()
    }
}

async fn handshakes_reach(server: &test_server::TestServer, count: usize) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while server.handshakes.load(Ordering::SeqCst) < count {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "{} handshakes, waiting for {count}",
            server.handshakes.load(Ordering::SeqCst)
        )
    });
}

/// A tunnel nothing is sent through keeps silent and its key runs out. The
/// packet that then has to go, a datagram as much as a connection's first
/// segment, begins the handshake and goes out with its keys.
#[tokio::test]
async fn a_packet_that_finds_the_key_run_out_waits_for_the_handshake_it_begins() {
    let server = test_server::start(Behavior::default()).await;
    let cfg = ParsedConfig::parse("127.0.0.1", server.port, &server.node_options()).unwrap();
    let egress = crate::egress::EgressRuntime::new(NativeCoreEgressConfig::default())
        .with_binding_recorder();
    let reject_after = Duration::from_millis(500);
    let past_the_key = reject_after + Duration::from_millis(100);
    let tunnel = open_with_timers(
        &egress,
        &Dialer::default(),
        &cfg,
        Arc::new(Tai64nGenerator::default()),
        short_lived(Duration::from_secs(60), reject_after),
    )
    .await
    .unwrap();
    let mut port = tunnel.udp.open().unwrap();

    tokio::time::sleep(past_the_key).await;
    assert_eq!(
        server.handshakes.load(Ordering::SeqCst),
        1,
        "a tunnel with nothing to send asks for no keys"
    );
    let ping = tunnel
        .udp_packet(
            port.port(),
            format!("{SERVER_IP}:9").parse().unwrap(),
            b"after the key",
        )
        .unwrap();
    tunnel.try_send(ping).unwrap();
    let (_, echoed) = tokio::time::timeout(Duration::from_secs(2), port.recv())
        .await
        .expect("the datagram went out with the next keys")
        .unwrap();
    assert_eq!(&echoed[..], b"after the key");
    assert_eq!(server.handshakes.load(Ordering::SeqCst), 2);

    tokio::time::sleep(past_the_key).await;
    let mut stream = tokio::time::timeout(
        Duration::from_secs(2),
        tunnel.connect(format!("{SERVER_IP}:7").parse().unwrap()),
    )
    .await
    .expect("the connection opened with the next keys")
    .unwrap();
    stream.write_all(b"and a connection").await.unwrap();
    let mut echoed = [0_u8; 16];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"and a connection");
    assert_eq!(server.handshakes.load(Ordering::SeqCst), 3);
}

/// A keepalive is sent with the key as much as data is: a tunnel that only
/// keeps its path open changes keys as they age, and never comes to the end
/// of one.
#[tokio::test]
async fn a_keepalive_sent_with_an_old_key_asks_for_the_next() {
    let server = test_server::start(Behavior::default()).await;
    let mut cfg = ParsedConfig::parse("127.0.0.1", server.port, &server.node_options()).unwrap();
    cfg.options.keepalive = Some(Duration::from_millis(30));
    let egress = crate::egress::EgressRuntime::new(NativeCoreEgressConfig::default())
        .with_binding_recorder();
    let tunnel = open_with_timers(
        &egress,
        &Dialer::default(),
        &cfg,
        Arc::new(Tai64nGenerator::default()),
        short_lived(Duration::from_millis(120), Duration::from_secs(60)),
    )
    .await
    .unwrap();

    handshakes_reach(&server, 3).await;
    assert!(tunnel.is_open());
}

/// Through a tunnel this end only receives through, the key is replaced
/// while it still opens the peer's packets. The peer goes on sending with
/// it to its end, and nothing this end sends would ask for the next one:
/// what arrived after that would be lost.
#[tokio::test]
async fn a_tunnel_that_receives_changes_keys_before_they_run_out() {
    let server = test_server::start(Behavior::default()).await;
    let cfg = ParsedConfig::parse("127.0.0.1", server.port, &server.node_options()).unwrap();
    let egress = crate::egress::EgressRuntime::new(NativeCoreEgressConfig::default())
        .with_binding_recorder();
    // The peer's datagrams take longer than a key lasts, and a handshake has
    // a fifth of a second before the key it replaces runs out.
    let reject_after = Duration::from_millis(600);
    assert!(PUSH_INTERVAL * PUSHES as u32 > reject_after);
    let tunnel = open_with_timers(
        &egress,
        &Dialer::default(),
        &cfg,
        Arc::new(Tai64nGenerator::default()),
        Timers {
            rekey_timeout: Duration::from_millis(100),
            keepalive_timeout: Duration::from_millis(100),
            ..short_lived(Duration::from_secs(60), reject_after)
        },
    )
    .await
    .unwrap();

    let mut port = tunnel.udp.open().unwrap();
    let ask = tunnel
        .udp_packet(
            port.port(),
            format!("{SERVER_IP}:{PUSH_PORT}").parse().unwrap(),
            b"begin",
        )
        .unwrap();
    tunnel.try_send(ask).unwrap();
    for pushed in 0..PUSHES {
        let (_, payload) = tokio::time::timeout(Duration::from_secs(2), port.recv())
            .await
            .unwrap_or_else(|_| panic!("{pushed} of the peer's {PUSHES} datagrams arrived"))
            .unwrap();
        assert_eq!(&payload[..], PUSH);
    }
    assert!(server.handshakes.load(Ordering::SeqCst) >= 2);
}

/// A peer that has a packet for this end and no key for it begins a
/// handshake. This end answers none, and begins its own.
#[tokio::test]
async fn the_peers_handshake_brings_this_ends_own() {
    let server = test_server::start(Behavior::default()).await;
    let cfg = ParsedConfig::parse("127.0.0.1", server.port, &server.node_options()).unwrap();
    let egress = crate::egress::EgressRuntime::new(NativeCoreEgressConfig::default())
        .with_binding_recorder();
    let timers = short_lived(Duration::from_secs(60), Duration::from_secs(60));
    let tunnel = open_with_timers(
        &egress,
        &Dialer::default(),
        &cfg,
        Arc::new(Tai64nGenerator::default()),
        timers,
    )
    .await
    .unwrap();

    // One handshake answers the initiations of a `rekey_timeout`.
    tokio::time::sleep(timers.rekey_timeout * 2).await;
    assert_eq!(server.handshakes.load(Ordering::SeqCst), 1);
    server.knock.notify_one();
    handshakes_reach(&server, 2).await;
    assert!(tunnel.is_open());
}

#[tokio::test]
async fn single_flight_opening_hop_witness_and_network_stranding_work() {
    use crate::egress::{
        EgressBinding, EgressNetwork, EgressSocketContext, EgressSocketGuard, NetworkChange,
    };
    use std::net::{IpAddr, Ipv4Addr};

    #[derive(Debug)]
    struct FixedGuard(u32);
    impl EgressSocketGuard for FixedGuard {
        fn protect_socket(
            &self,
            _: crate::egress::EgressSocketDescriptor,
            _: EgressSocketContext,
        ) -> Result<EgressBinding, String> {
            Ok(EgressBinding::bound(self.0))
        }
    }

    let server = test_server::start(Behavior {
        delay: Some(Duration::from_millis(220)),
        stall_after_handshake: true,
        ..Behavior::default()
    })
    .await;
    let connector = WireGuardConnector::new(
        "127.0.0.1".into(),
        server.port,
        Dialer::default(),
        &server.node_options(),
    );
    let egress = crate::egress::EgressRuntime::with_socket_guard(
        NativeCoreEgressConfig::default(),
        Some(Arc::new(FixedGuard(42))),
    );

    // Caller #1 abandons at 50ms while handshake is still in flight.
    assert!(tokio::time::timeout(
        Duration::from_millis(50),
        connector.connect_stream(&egress, &target("10.9.0.1", 7), b""),
    )
    .await
    .is_err());

    // Unrelated interface addition keeps opening alive; session self-installs.
    let before = EgressNetwork {
        ipv4_uplink: Some(42),
        ipv6_uplink: None,
        addresses: vec![(42, IpAddr::V4(Ipv4Addr::LOCALHOST))],
        link_generations: Vec::new(),
    };
    let added = EgressNetwork {
        ipv4_uplink: Some(42),
        ipv6_uplink: None,
        addresses: vec![
            (42, IpAddr::V4(Ipv4Addr::LOCALHOST)),
            (99, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
        ],
        link_generations: Vec::new(),
    };
    connector.network_changed(&NetworkChange::between(&before, &added), &egress);

    tokio::time::timeout(Duration::from_secs(3), async {
        while connector.carrier_runtime().is_none() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("detached opening self-installs WireGuard session");
    assert_eq!(server.handshakes.load(Ordering::SeqCst), 1);

    // Recent verified activity marks hop established; stale tunnel does not.
    let blackhole = target("10.9.0.99", 7);
    let fresh_witness = Arc::new(AtomicBool::new(false));
    let _ = tokio::time::timeout(
        Duration::from_millis(80),
        connector.connect_stream(&egress.with_hop_witness(&fresh_witness), &blackhole, b""),
    )
    .await;
    assert!(fresh_witness.load(Ordering::Relaxed));

    connector.clear_cached_activity_for_test();
    let stale_witness = Arc::new(AtomicBool::new(false));
    let _ = tokio::time::timeout(
        Duration::from_millis(80),
        connector.connect_stream(&egress.with_hop_witness(&stale_witness), &blackhole, b""),
    )
    .await;
    assert!(!stale_witness.load(Ordering::Relaxed));

    // Stranding network change closes the cached session immediately.
    let dropped = EgressNetwork {
        ipv4_uplink: Some(99),
        ipv6_uplink: None,
        addresses: vec![(99, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)))],
        link_generations: Vec::new(),
    };
    connector.network_changed(&NetworkChange::between(&added, &dropped), &egress);
    assert!(connector.carrier_runtime().is_none());
}

#[tokio::test]
async fn proxy_chains_through_wireguard_and_wireguard_chains_through_udp_hop() {
    // Direction 1: HTTP CONNECT proxy behind the WireGuard tunnel (`dialer-proxy: wg`).
    let server = test_server::start(Behavior::default()).await;
    let mut profile = RuntimeProfile::new("wg-chain-inner");
    profile.proxies = vec![
        server.proxy_node(),
        ProxyNode::http(
            "corp",
            "corp",
            SERVER_IP.to_string(),
            3128,
            Default::default(),
        )
        .with_dialer_proxy("wg"),
    ];
    let runtime = NativeCoreRuntime::compile(&profile);
    echo_through(&runtime, "corp", b"chained-inside-wireguard").await;
    assert_eq!(server.handshakes.load(Ordering::SeqCst), 1);

    // Direction 2 (when `server` feature is active): WireGuard's own UDP packets
    // ride a Trojan `UDP ASSOCIATE` hop (`dialer-proxy: entry`).
    #[cfg(feature = "server")]
    {
        use crate::protocols::trojan::gate;

        let trojan =
            gate::spawn_trojan_server(gate::match_direct_runtime(), gate::gate_acceptor()).await;
        let server2 = test_server::start(Behavior::default()).await;
        let mut profile2 = RuntimeProfile::new("wg-chain-outer");
        profile2.proxies = vec![
            server2.proxy_node().with_dialer_proxy("entry"),
            ProxyNode::trojan(
                "entry",
                "entry",
                trojan.ip().to_string(),
                trojan.port(),
                TrojanNodeOptions {
                    password: gate::GATE_PASSWORD.into(),
                    udp: true,
                    tls: NodeTlsOptions {
                        server_name: Some(gate::GATE_SNI.into()),
                        insecure: true,
                        alpn: None,
                    },
                    ..Default::default()
                },
            ),
        ];
        let runtime2 = NativeCoreRuntime::compile(&profile2);
        echo_through(&runtime2, "wg", b"wireguard-over-trojan-udp").await;
        assert_eq!(server2.handshakes.load(Ordering::SeqCst), 1);
    }
}
