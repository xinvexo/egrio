//! The OpenVPN node end to end against the tests' server
//! ([`super::test_server`]): its session, TCP and UDP through the Core's TCP
//! engine and the tunnel, names through the pushed or static DNS server, a
//! refusal of the credentials, a server gone silent and one that stopped
//! reading.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::connector::OpenVpnConnector;
use super::test_server::{self, Behavior, PASSWORD};
use crate::outbound::{DatagramError, Dialer, OutboundConnector, OutboundStage};
#[cfg(feature = "server")]
use crate::profile::{NodeTlsOptions, TrojanNodeOptions};
use crate::profile::{OpenVpnNodeOptions, ProxyNode, RuntimeProfile};
use crate::runtime::{open_outbound_connection, NativeCoreRuntime};
use crate::target::ConnectTarget;
use crate::tcp_flow::TcpFlowFailure;

fn runtime(config: &str, password: &str) -> NativeCoreRuntime {
    let mut profile = RuntimeProfile::new("openvpn");
    profile.proxies = vec![test_server::proxy_node(config, password)];
    NativeCoreRuntime::compile(&profile)
}

/// The node `vpn` with a dialer-proxy.
fn chained(config: &str, hop: &str) -> ProxyNode {
    test_server::proxy_node(config, PASSWORD).with_dialer_proxy(hop)
}

fn target(host: &str, port: u16) -> ConnectTarget {
    ConnectTarget {
        host: host.into(),
        port,
    }
}

#[tokio::test]
async fn the_node_relays_tcp_and_udp_through_its_session() {
    let server = test_server::start(Behavior::default()).await;
    let runtime = runtime(&server.config, PASSWORD);

    let (mut stream, _) =
        open_outbound_connection(&runtime, &target("10.8.0.1", 7), "vpn", b"early")
            .await
            .expect("a connection through the tunnel");
    stream.write_all(b" and late").await.unwrap();
    let mut echoed = [0_u8; 14];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
        .await
        .expect("the echo")
        .unwrap();
    assert_eq!(&echoed, b"early and late");

    // A name the pushed DNS server knows, on the same session.
    let (mut named, _) =
        open_outbound_connection(&runtime, &target("intranet.test", 7), "vpn", b"")
            .await
            .expect("the name resolves through the tunnel");
    named.write_all(b"by name").await.unwrap();
    let mut echoed = [0_u8; 7];
    tokio::time::timeout(Duration::from_secs(5), named.read_exact(&mut echoed))
        .await
        .expect("the echo")
        .unwrap();
    assert_eq!(&echoed, b"by name");
    let unknown = open_outbound_connection(&runtime, &target("unknown.test", 7), "vpn", b"").await;
    assert!(matches!(
        unknown.err(),
        Some(TcpFlowFailure::Outbound {
            stage: OutboundStage::TargetResolve,
            ..
        })
    ));

    let echo = target("10.8.0.1", 9);
    let connector = runtime.resolve_outbound("vpn", &echo).unwrap().connector;
    let transport = connector
        .connect_datagram(runtime.egress(), &echo)
        .await
        .expect("an association");
    transport.sender.send(&echo, b"datagram").await.unwrap();
    let mut receiver = transport.receiver;
    let (from, payload) = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
        .await
        .expect("the echo")
        .unwrap()
        .unwrap();
    assert_eq!((from, payload), (echo, b"datagram".to_vec()));
    assert_eq!(
        server.sessions.load(Ordering::SeqCst),
        1,
        "one session for all"
    );
}

#[tokio::test]
async fn refused_credentials_fail_the_dial_as_the_nodes_authentication() {
    let server = test_server::start(Behavior::default()).await;
    let runtime = runtime(&server.config, "wrong-password");
    let refused = open_outbound_connection(&runtime, &target("10.8.0.1", 7), "vpn", b"").await;
    let Some(TcpFlowFailure::Outbound { stage, message }) = refused.err() else {
        panic!("the dial must fail at the node");
    };
    assert_eq!(stage, OutboundStage::HopAuth);
    assert!(message.contains("refused the credentials"), "{message}");
}

#[tokio::test]
async fn temp_auth_failure_advances_to_the_next_remote_instead_of_failing_as_hop_auth() {
    let busy = test_server::start(Behavior {
        temp_refuse: true,
        ..Behavior::default()
    })
    .await;
    let runtime_busy = runtime(&busy.config, PASSWORD);
    let temp_err = open_outbound_connection(&runtime_busy, &target("10.8.0.1", 7), "vpn", b"")
        .await
        .err()
        .expect("TEMP auth failure fails single-remote dial");
    let TcpFlowFailure::Outbound { stage, message } = temp_err else {
        panic!("expected outbound failure");
    };
    assert_eq!(stage, OutboundStage::HopConnect, "{message}");
    assert!(message.contains("TEMP"), "{message}");

    // Multi-remote failover when remote #1 returns `AUTH_FAILED,TEMP...` on the
    // wire (`HopConnect`) and `open_session` advances to remote #2.
    let failover = test_server::start(Behavior {
        temp_refuse_once: true,
        ..Behavior::default()
    })
    .await;
    let doubled = std::fs::read_to_string(&failover.config).unwrap().replace(
        &format!("remote 127.0.0.1 {}", failover.port),
        &format!(
            "remote 127.0.0.1 {port}\nremote 127.0.0.1 {port}",
            port = failover.port
        ),
    );
    let merged_path = std::env::temp_dir().join(format!(
        "egrio-openvpn-failover-{}.ovpn",
        rand::random::<u64>()
    ));
    std::fs::write(&merged_path, doubled).unwrap();
    let failover_runtime = runtime(&merged_path.to_string_lossy(), PASSWORD);
    echo_through(&failover_runtime, "vpn", b"after TEMP failover").await;
    let _ = std::fs::remove_file(&merged_path);
    assert_eq!(
        failover.sessions.load(Ordering::SeqCst),
        2,
        "remote #1 returned AUTH_FAILED,TEMP and open_session advanced to remote #2"
    );
}

#[tokio::test]
async fn a_dial_that_gives_up_leaves_the_opening_session_to_the_next() {
    let server = test_server::start(Behavior {
        delay: Some(Duration::from_millis(300)),
        ..Behavior::default()
    })
    .await;
    let runtime = runtime(&server.config, PASSWORD);
    let echo = target("10.8.0.1", 7);
    let gave_up = tokio::time::timeout(
        Duration::from_millis(100),
        open_outbound_connection(&runtime, &echo, "vpn", b""),
    )
    .await;
    assert!(
        gave_up.is_err(),
        "the first dial gives up while the session opens"
    );
    assert!(
        open_outbound_connection(&runtime, &echo, "vpn", b"")
            .await
            .is_ok(),
        "the next dial takes the session the first one started"
    );
    assert_eq!(
        server.sessions.load(Ordering::SeqCst),
        1,
        "one session, not one per dial"
    );
}

#[tokio::test]
async fn the_node_reads_its_file_when_a_session_opens() {
    let server = test_server::start(Behavior::default()).await;
    let path = std::env::temp_dir().join(format!("egrio-openvpn-{}.ovpn", rand::random::<u64>()));
    // Compiled before its file exists, the node fails the dial, not the
    // compile.
    let runtime = runtime(&path.to_string_lossy(), PASSWORD);
    let missing = open_outbound_connection(&runtime, &target("10.8.0.1", 7), "vpn", b"").await;
    let Some(TcpFlowFailure::Outbound { stage, message }) = missing.err() else {
        panic!("the dial must fail at the node");
    };
    assert_eq!(stage, OutboundStage::Config);
    assert!(message.contains("cannot read"), "{message}");

    std::fs::copy(&server.config, &path).unwrap();
    let opened = open_outbound_connection(&runtime, &target("10.8.0.1", 7), "vpn", b"").await;
    let _ = std::fs::remove_file(&path);
    assert!(opened.is_ok(), "the next dial reads the file there now");
}

#[tokio::test]
async fn a_server_gone_silent_ends_the_session_even_under_unauthenticated_noise_and_reopens() {
    let server = test_server::start(Behavior {
        ping_restart: Some(1),
        unauthenticated_noise: true,
        ..Behavior::default()
    })
    .await;
    let runtime = runtime(&server.config, PASSWORD);
    let echo = target("10.8.0.1", 9);
    let connector = runtime.resolve_outbound("vpn", &echo).unwrap().connector;
    let first = connector
        .connect_datagram(runtime.egress(), &echo)
        .await
        .expect("an association");
    assert_eq!(server.sessions.load(Ordering::SeqCst), 1);
    // Forged control and data packets arrive every 50ms, yet none authenticates,
    // so `ping-restart` still expires on schedule.
    tokio::time::sleep(Duration::from_millis(1600)).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while connector.carrier_runtime().is_some() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the session ends despite unauthenticated packet noise");
    drop(first);
    let _second = connector
        .connect_datagram(runtime.egress(), &echo)
        .await
        .expect("a new session");
    assert_eq!(server.sessions.load(Ordering::SeqCst), 2);
}

/// A pushed `ping-restart 0` switches the timer off (OpenVPN manual,
/// `--ping-restart`): the session stays though nothing comes back.
#[tokio::test]
async fn a_pushed_ping_restart_of_zero_keeps_the_session() {
    let server = test_server::start(Behavior {
        ping_restart: Some(0),
        ..Behavior::default()
    })
    .await;
    let runtime = runtime(&server.config, PASSWORD);
    let echo = target("10.8.0.1", 9);
    let connector = runtime.resolve_outbound("vpn", &echo).unwrap().connector;
    let _association = connector
        .connect_datagram(runtime.egress(), &echo)
        .await
        .expect("an association");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(connector.carrier_runtime().is_some(), "the session is up");
    assert_eq!(server.sessions.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_server_that_stops_reading_is_given_up_on_while_its_link_holds_a_bounded_queue() {
    const FLOOD: usize = 64 * 1024 * 1024;

    let server = test_server::start(Behavior {
        tcp: true,
        stall: true,
        ping_restart: Some(2),
        ..Behavior::default()
    })
    .await;
    let runtime = runtime(&server.config, PASSWORD);
    let echo = target("10.8.0.1", 9);
    let connector = runtime.resolve_outbound("vpn", &echo).unwrap().connector;
    let transport = connector
        .connect_datagram(runtime.egress(), &echo)
        .await
        .expect("an association");

    let datagram = [0_u8; 1300];
    let mut accepted = 0;
    let mut sends = 0_usize;
    let refused = loop {
        if let Err(error) = transport.sender.send(&echo, &datagram).await {
            break Some(error);
        }
        accepted += datagram.len();
        sends += 1;
        if accepted >= FLOOD {
            break None;
        }
        if sends.is_multiple_of(16) {
            tokio::task::yield_now().await;
        }
    };
    assert!(
        matches!(refused, Some(DatagramError::Rejected(_))),
        "after {accepted} bytes: {refused:?}"
    );

    tokio::time::timeout(Duration::from_secs(6), async {
        while connector.carrier_runtime().is_some() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the session ends on ping-restart");
}

#[tokio::test]
async fn a_name_is_asked_of_the_pushed_dns_server_once_while_its_answer_lasts() {
    let server = test_server::start(Behavior::default()).await;
    let runtime = runtime(&server.config, PASSWORD);
    let named = target("intranet.test", 9);
    let connector = runtime.resolve_outbound("vpn", &named).unwrap().connector;
    let transport = connector
        .connect_datagram(runtime.egress(), &named)
        .await
        .expect("an association");
    let mut receiver = transport.receiver;
    for number in 0..5_u8 {
        transport.sender.send(&named, &[number]).await.unwrap();
        let (_, payload) = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
            .await
            .expect("the echo")
            .unwrap()
            .unwrap();
        assert_eq!(payload, [number]);
    }
    let (mut stream, _) =
        open_outbound_connection(&runtime, &target("intranet.test", 7), "vpn", b"")
            .await
            .expect("a connection by the same name");
    stream.write_all(b"by name").await.unwrap();
    let mut echoed = [0_u8; 7];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
        .await
        .expect("the echo")
        .unwrap();
    assert_eq!(&echoed, b"by name");

    assert_eq!(
        server.questions.load(Ordering::SeqCst),
        1,
        "five datagrams and a connection to one name"
    );
}

#[tokio::test]
async fn static_tunnel_dns_edns0_retransmit_tcp_fallback_nxdomain_and_server_timeout_work() {
    // Static `.ovpn` DNS on custom port 5353 (server omits pushed DNS), requires
    // EDNS0(1232), drops first UDP DNS query (exercising 250ms retransmit), and
    // sets TC=1 on `truncated.test` (exercising TCP fallback via `exchange_tcp`),
    // followed by a dead fallback server `10.8.0.99:53` that `NXDomain` must skip.
    let server = test_server::start(Behavior {
        omit_pushed_dns: true,
        push_ipv6: true,
        dns_port: 5353,
        drop_first_dns_udp: true,
        require_edns_1232: true,
        extra_config: "dns server 1 address 10.8.0.1:5353 10.8.0.99:53\n".into(),
        ..Behavior::default()
    })
    .await;
    let runtime = runtime(&server.config, PASSWORD);

    // 1. First UDP query is dropped -> 250ms retransmit succeeds with EDNS0(1232).
    let (mut stream, _) =
        open_outbound_connection(&runtime, &target("intranet.test", 7), "vpn", b"ok")
            .await
            .expect("static DNS on custom port 5353 resolves after 250ms retransmit");
    let mut echoed = [0_u8; 2];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"ok");
    assert!(server.questions.load(Ordering::SeqCst) >= 2);

    // 2. Truncated UDP response (`TC=1`) falls back to `exchange_tcp` on 10.8.0.1:5353.
    let (mut tcp_dns_stream, _) =
        open_outbound_connection(&runtime, &target("truncated.test", 7), "vpn", b"tc")
            .await
            .expect("truncated UDP DNS falls back to TCP inside the tunnel");
    tokio::time::timeout(
        Duration::from_secs(5),
        tcp_dns_stream.read_exact(&mut echoed),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(&echoed, b"tc");
    assert_eq!(server.tcp_questions.load(Ordering::SeqCst), 1);

    // 3. Authoritative NXDomain from server #1 returns immediately without waiting
    //    out the 2s timeout of dead server #2 (`10.8.0.99:53`).
    let started = std::time::Instant::now();
    let nx = open_outbound_connection(&runtime, &target("missing.test", 7), "vpn", b"").await;
    assert!(matches!(
        nx.err(),
        Some(TcpFlowFailure::Outbound {
            stage: OutboundStage::TargetResolve,
            ..
        })
    ));
    assert!(
        started.elapsed() < Duration::from_millis(1200),
        "NXDomain short-circuits without querying dead second server: {:?}",
        started.elapsed()
    );

    // 4. Dead server #1 (`10.8.0.99:53`) ahead of live server #2 (`10.8.0.1:5353`)
    //    on a dual-stack tunnel times out once (~2s, not 4s across A+AAAA) and
    //    switches directly to server #2.
    let server_two = test_server::start(Behavior {
        omit_pushed_dns: true,
        push_ipv6: true,
        dns_port: 5353,
        extra_config: "dns server 1 address 10.8.0.99:53 10.8.0.1:5353\n".into(),
        ..Behavior::default()
    })
    .await;
    let runtime_two = super::tests::runtime(&server_two.config, PASSWORD);
    // Warm up the tunnel first so elapsed measures DNS failover alone.
    echo_through(&runtime_two, "vpn", b"warm").await;
    let failover_start = std::time::Instant::now();
    let (mut stream2, _) =
        open_outbound_connection(&runtime_two, &target("intranet.test", 7), "vpn", b"v2")
            .await
            .expect("dead first DNS server switches to second server");
    tokio::time::timeout(Duration::from_secs(5), stream2.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"v2");
    assert!(
        failover_start.elapsed() < Duration::from_millis(3500),
        "single-server timeout skipped AAAA on the dead server: {:?}",
        failover_start.elapsed()
    );
}

/// An HTTP CONNECT proxy on loopback that relays each tunnel and records
/// the authority it was asked for.
async fn connect_proxy() -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = std::sync::Arc::clone(&asked);
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let log = std::sync::Arc::clone(&log);
            tokio::spawn(async move {
                let (header, rest) = crate::protocols::http::read_http_header(&mut client)
                    .await
                    .unwrap();
                let authority = header.split_whitespace().nth(1).unwrap().to_owned();
                log.lock().unwrap().push(authority.clone());
                let mut upstream = tokio::net::TcpStream::connect(&authority).await.unwrap();
                client
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .unwrap();
                upstream.write_all(&rest).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    (port, asked)
}

async fn echo_through(runtime: &NativeCoreRuntime, outbound: &str, payload: &[u8]) {
    let (mut stream, _) = open_outbound_connection(runtime, &target("10.8.0.1", 7), outbound, b"")
        .await
        .expect("a connection");
    stream.write_all(payload).await.unwrap();
    let mut echoed = vec![0_u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
        .await
        .expect("the echo")
        .unwrap();
    assert_eq!(echoed, payload);
}

/// A proxy on the network behind the VPN, as a node whose dialer-proxy is
/// the OpenVPN node.
#[tokio::test]
async fn a_node_chained_through_the_vpn_reaches_the_network_behind_it() {
    let server = test_server::start(Behavior::default()).await;
    let mut profile = RuntimeProfile::new("openvpn");
    profile.proxies = vec![
        test_server::proxy_node(&server.config, PASSWORD),
        ProxyNode::http("corp", "corp", "10.8.0.1", 3128, Default::default())
            .with_dialer_proxy("vpn"),
    ];
    let runtime = NativeCoreRuntime::compile(&profile);
    echo_through(&runtime, "corp", b"through the corporate proxy").await;
}

/// The VPN's own TCP link through a dialer-proxy's stream.
#[tokio::test]
async fn the_vpn_reaches_its_server_through_a_dialer_proxy() {
    let server = test_server::start(Behavior {
        tcp: true,
        ..Behavior::default()
    })
    .await;
    let (entry, asked) = connect_proxy().await;
    let mut profile = RuntimeProfile::new("openvpn");
    profile.proxies = vec![
        chained(&server.config, "entry"),
        ProxyNode::http("entry", "entry", "127.0.0.1", entry, Default::default()),
    ];
    let runtime = NativeCoreRuntime::compile(&profile);
    echo_through(&runtime, "vpn", b"over a chained TCP link").await;
    let asked = asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 1, "one link for the session: {asked:?}");
    assert!(asked[0].starts_with("127.0.0.1:"), "{asked:?}");
}

/// The VPN's UDP link through a dialer-proxy's datagrams: a Trojan node's
/// UDP associate carries every packet of the session.
#[cfg(feature = "server")]
#[tokio::test]
async fn the_vpn_reaches_its_server_through_a_dialer_proxys_datagrams() {
    use crate::protocols::trojan::gate;

    let server = test_server::start(Behavior::default()).await;
    let trojan =
        gate::spawn_trojan_server(gate::match_direct_runtime(), gate::gate_acceptor()).await;
    let mut profile = RuntimeProfile::new("openvpn");
    profile.proxies = vec![
        chained(&server.config, "entry"),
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
    let runtime = NativeCoreRuntime::compile(&profile);
    echo_through(&runtime, "vpn", b"over a chained UDP link").await;
    assert_eq!(server.sessions.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn udp_receiver_ends_and_network_change_only_closes_stranded_tunnels() {
    use crate::egress::{
        EgressBinding, EgressNetwork, EgressSocketContext, EgressSocketGuard,
        NativeCoreEgressConfig, NetworkChange,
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

    let server = test_server::start(Behavior::default()).await;
    let mut profile = RuntimeProfile::new("openvpn-network");
    profile.proxies = vec![test_server::proxy_node(&server.config, PASSWORD)];
    let snapshot = crate::runtime::RuntimeSnapshot::compile(
        &profile,
        NativeCoreEgressConfig::default(),
        crate::capture::NativeCoreCaptureConfig::default(),
        Some(Arc::new(FixedGuard(42))),
        crate::policy_group::GroupStateTable::default(),
    );
    let runtime = NativeCoreRuntime::pinned(
        Arc::new(snapshot),
        crate::runtime::NativeCoreSessionState::default(),
    );
    let echo = target("10.8.0.1", 9);
    let connector = runtime.resolve_outbound("vpn", &echo).unwrap().connector;

    let first_egress = runtime.egress().with_binding_recorder();
    let transport = connector
        .connect_datagram(&first_egress, &echo)
        .await
        .expect("initial UDP association");
    assert_eq!(first_egress.recorded_binding(), EgressBinding::bound(42));

    let second_egress = runtime.egress().with_binding_recorder();
    let _stream = connector
        .connect_stream(&second_egress, &target("10.8.0.1", 7), b"")
        .await
        .expect("reused stream");
    assert_eq!(second_egress.recorded_binding(), EgressBinding::bound(42));
    assert_eq!(server.sessions.load(Ordering::SeqCst), 1);

    let mut before = EgressNetwork::default();
    before.addresses.push((42, IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let mut added = before.clone();
    added
        .addresses
        .push((99, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))));
    let unrelated = NetworkChange::between(&before, &added);
    connector.network_changed(&unrelated, runtime.egress());
    let _stream2 = connector
        .connect_stream(runtime.egress(), &target("10.8.0.1", 7), b"")
        .await
        .expect("tunnel stayed open");
    assert_eq!(server.sessions.load(Ordering::SeqCst), 1);

    let mut dropped = EgressNetwork::default();
    dropped
        .addresses
        .push((99, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))));
    let stranding = NetworkChange::between(&added, &dropped);
    let mut receiver = transport.receiver;
    connector.network_changed(&stranding, runtime.egress());
    assert!(
        tokio::time::timeout(Duration::from_secs(2), receiver.recv())
            .await
            .expect("UDP receiver wakes when tunnel closes")
            .unwrap()
            .is_none(),
        "UDP receiver observes tunnel close as None"
    );

    let _stream3 = connector
        .connect_stream(runtime.egress(), &target("10.8.0.1", 7), b"")
        .await
        .expect("fresh tunnel after stranding change");
    assert_eq!(server.sessions.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn aborting_an_opening_session_does_not_poison_the_next_dial() {
    let server = test_server::start(Behavior {
        delay: Some(Duration::from_millis(300)),
        ..Behavior::default()
    })
    .await;
    let runtime = runtime(&server.config, PASSWORD);
    let echo = target("10.8.0.1", 7);
    let connector = runtime.resolve_outbound("vpn", &echo).unwrap().connector;

    // Start opening and give up mid-handshake, leaving the Opening task in flight.
    let gave_up = tokio::time::timeout(
        Duration::from_millis(50),
        connector.connect_stream(runtime.egress(), &echo, b""),
    )
    .await;
    assert!(gave_up.is_err());

    // Abort the in-flight opening via network_changed; the next dial must open cleanly.
    connector.network_changed(&crate::egress::NetworkChange::default(), runtime.egress());
    let _stream = tokio::time::timeout(
        Duration::from_secs(5),
        connector.connect_stream(runtime.egress(), &echo, b""),
    )
    .await
    .expect("dial after aborted opening completes")
    .expect("aborted opening does not poison the next dial");
}

#[tokio::test]
async fn single_lock_opening_survives_unrelated_network_change_self_installs_and_guards_hop_witness(
) {
    use crate::egress::{
        EgressBinding, EgressNetwork, EgressSocketContext, EgressSocketGuard,
        NativeCoreEgressConfig, NetworkChange,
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
        delay: Some(Duration::from_millis(250)),
        stall: true,
        ..Behavior::default()
    })
    .await;
    let connector = OpenVpnConnector::new(
        &OpenVpnNodeOptions {
            config: server.config.clone(),
            username: Some(test_server::USERNAME.into()),
            password: Some(PASSWORD.into()),
            udp: true,
        },
        Dialer::default(),
    );
    let egress = crate::egress::EgressRuntime::with_socket_guard(
        NativeCoreEgressConfig::default(),
        Some(Arc::new(FixedGuard(42))),
    );

    // 1. Caller times out at 60ms while `open_session` is still shaking hands.
    let gave_up = tokio::time::timeout(
        Duration::from_millis(60),
        connector.connect_stream(&egress, &target("10.8.0.1", 7), b""),
    )
    .await;
    assert!(gave_up.is_err());

    // 2. Unrelated link change (uplink 42 stays intact, link 99 appears) does NOT
    //    abort the in-flight handshake.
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

    // 3. Even with zero active waiters, `open_session` self-installs `Open(tunnel)`.
    tokio::time::timeout(Duration::from_secs(3), async {
        while connector.carrier_runtime().is_none() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("waiter-less opening self-installed Open(tunnel)");
    assert_eq!(server.sessions.load(Ordering::SeqCst), 1);

    // 4. Recent activity attests hop establishment on cached reuse; once activity
    //    goes stale and target fails to connect, `hop_established` stays false.
    let blackhole = target("10.8.0.99", 7);
    let fresh_witness = Arc::new(AtomicBool::new(false));
    let _ = tokio::time::timeout(
        Duration::from_millis(80),
        connector.connect_stream(&egress.with_hop_witness(&fresh_witness), &blackhole, b""),
    )
    .await;
    assert!(
        fresh_witness.load(Ordering::Relaxed),
        "cached tunnel with recent verified packets notes hop established"
    );

    connector.clear_cached_activity_for_test();
    let stale_witness = Arc::new(AtomicBool::new(false));
    let _ = tokio::time::timeout(
        Duration::from_millis(80),
        connector.connect_stream(&egress.with_hop_witness(&stale_witness), &blackhole, b""),
    )
    .await;
    assert!(
        !stale_witness.load(Ordering::Relaxed),
        "quiet cached tunnel does not prematurely mark hop established before target connect"
    );

    // 5. A stranding network change sees and closes the self-installed `Open(tunnel)`.
    let dropped = EgressNetwork {
        ipv4_uplink: Some(99),
        ipv6_uplink: None,
        addresses: vec![(99, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)))],
        link_generations: Vec::new(),
    };
    connector.network_changed(&NetworkChange::between(&added, &dropped), &egress);
    assert!(
        connector.carrier_runtime().is_none(),
        "stranded self-installed session is closed immediately"
    );
}
