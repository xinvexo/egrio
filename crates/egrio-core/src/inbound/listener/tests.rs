use std::net::{Ipv4Addr, SocketAddr};

use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{timeout, Duration};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::accept::acquire_session_permit;
use super::accept::ActiveSessionAccount;
use super::*;
use crate::profile::{RouteRule, RuleKind};
use crate::test_support::{
    run_connect_client, run_socks5_client, self_test_profile, serve_one_echo,
};
use crate::ConnectionTermination;

#[tokio::test]
async fn apply_profile_closes_live_tunnels_even_when_the_new_route_is_identical() {
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind echo target");
    let target_addr = target_listener.local_addr().expect("target addr");
    let echo_task = tokio::spawn(async move {
        let (mut stream, _) = target_listener
            .accept()
            .await
            .map_err(|error| error.to_string())?;
        let mut buffer = vec![0_u8; 8192];
        loop {
            let read = stream
                .read(&mut buffer)
                .await
                .map_err(|error| error.to_string())?;
            if read == 0 {
                return Ok::<_, String>(());
            }
            stream
                .write_all(&buffer[..read])
                .await
                .map_err(|error| error.to_string())?;
        }
    });

    let manager = CoreSessionManager::default();
    let running = manager
        .start(match_profile("direct-a", "DIRECT"))
        .await
        .expect("manager starts");
    let proxy_addr = running
        .listen_addr
        .as_deref()
        .expect("listen addr")
        .parse::<SocketAddr>()
        .expect("valid listen addr");

    // Establish a SOCKS5 tunnel under the first profile.
    let mut stream = TcpStream::connect(proxy_addr)
        .await
        .expect("connect listener");
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("send greeting");
    let mut method = [0_u8; 2];
    stream.read_exact(&mut method).await.expect("read method");
    assert_eq!(method, [0x05, 0x00]);
    let SocketAddr::V4(target_v4) = target_addr else {
        panic!("IPv4 echo target expected");
    };
    let mut request = vec![0x05, 0x01, 0x00, 0x01];
    request.extend_from_slice(&target_v4.ip().octets());
    request.extend_from_slice(&target_v4.port().to_be_bytes());
    stream.write_all(&request).await.expect("send CONNECT");
    let mut reply = [0_u8; 10];
    stream
        .read_exact(&mut reply)
        .await
        .expect("read CONNECT reply");
    assert_eq!(reply[1], 0x00);

    stream
        .write_all(b"before")
        .await
        .expect("write before apply");
    let mut echoed = [0; 6];
    stream
        .read_exact(&mut echoed)
        .await
        .expect("echo before apply");
    manager
        .apply_profile(&match_profile("direct-b", "DIRECT"))
        .expect("apply unchanged routing");
    assert_eq!(
        timeout(Duration::from_secs(2), stream.read(&mut echoed))
            .await
            .expect("old tunnel closes")
            .expect("read close"),
        0
    );

    // Sessions accepted after a swap follow the new profile: under
    // MATCH -> REJECT a fresh SOCKS5 CONNECT is refused...
    manager
        .apply_profile(&match_profile("reject-all", "REJECT"))
        .expect("apply reject profile");
    let rejected = run_socks5_client(proxy_addr, target_addr, b"post-swap")
        .await
        .expect_err("new session is rejected by the swapped profile");
    assert!(
        rejected.contains("status 2"),
        "expected SOCKS5 rejection, got: {rejected}"
    );

    wait_for_finished_sessions(&manager, 2).await;
    let status = manager.status();
    assert_eq!(status.completed_sessions, 0);
    assert_eq!(status.failed_sessions, 0);
    assert!(status.last_error.is_none());
    let finished = manager.finished_connections_snapshot();
    assert!(finished
        .iter()
        .any(|flow| flow.termination == Some(ConnectionTermination::Cancelled)));
    assert!(finished
        .iter()
        .any(|flow| flow.termination == Some(ConnectionTermination::RouteRejected)));
    assert_eq!(manager.traffic_telemetry_snapshot().failed_connections, 0);
    assert_eq!(
        manager.traffic_telemetry_snapshot().completed_connections,
        0
    );

    drop(stream);
    echo_task.await.expect("echo join").expect("echo completes");
    manager.stop();
}

async fn wait_for_finished_sessions(manager: &CoreSessionManager, accepted: u64) {
    timeout(Duration::from_secs(2), async {
        while manager.status().accepted_sessions != accepted
            || manager.status().active_sessions != 0
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("listener accounts for finished sessions");
}

#[tokio::test]
async fn listener_reports_real_dial_failures_for_both_families_with_dns_ipv6_disabled() {
    let manager = CoreSessionManager::default();
    let running = manager
        .start(match_profile("direct", "DIRECT"))
        .await
        .expect("start listener");
    let proxy_addr: SocketAddr = running.listen_addr.unwrap().parse().unwrap();
    // Reserve non-listening loopback ports so both families fail at the
    // actual socket dial, rather than a DNS or address-family policy.
    let reserved_v6 = tokio::net::TcpSocket::new_v6().unwrap();
    reserved_v6.bind((Ipv6Addr::LOCALHOST, 0).into()).unwrap();
    let refused = run_connect_client(proxy_addr, reserved_v6.local_addr().unwrap(), b"").await;
    assert!(refused.is_err());
    wait_for_finished_sessions(&manager, 1).await;
    assert_eq!(manager.status().failed_sessions, 1);
    assert_eq!(manager.status().completed_sessions, 0);
    assert!(manager.status().last_error.is_some());
    assert!(matches!(
        manager.finished_connections_snapshot()[0].termination,
        Some(ConnectionTermination::Failed {
            stage: crate::TcpFlowStage::Dial,
            ..
        })
    ));

    // Binding without listening keeps this loopback port reserved while
    // making connect deterministically fail, with no remote network use.
    let reserved = tokio::net::TcpSocket::new_v4().unwrap();
    reserved.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let refused = run_socks5_client(proxy_addr, reserved.local_addr().unwrap(), b"").await;
    assert!(refused.is_err());
    wait_for_finished_sessions(&manager, 2).await;
    assert_eq!(manager.status().failed_sessions, 2);
    assert_eq!(manager.status().completed_sessions, 0);
    assert!(manager.status().last_error.is_some());
    let telemetry = manager.traffic_telemetry_snapshot();
    assert_eq!(telemetry.failed_connections, 2);
    assert_eq!(telemetry.completed_connections, 0);
    assert!(manager
        .finished_connections_snapshot()
        .iter()
        .any(|flow| matches!(
            flow.termination,
            Some(ConnectionTermination::Failed {
                stage: crate::TcpFlowStage::Dial,
                ..
            })
        )));
    manager.stop();
}

#[tokio::test]
async fn client_reset_is_expected_but_upstream_reset_remains_a_failure() {
    let manager = CoreSessionManager::default();
    let running = manager
        .start(match_profile("direct", "DIRECT"))
        .await
        .expect("start listener");
    let proxy_addr: SocketAddr = running.listen_addr.unwrap().parse().unwrap();
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    for (index, client_reset) in [true, false].into_iter().enumerate() {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client
            .write_all(
                format!("CONNECT {} HTTP/1.1\r\n\r\n", target.local_addr().unwrap()).as_bytes(),
            )
            .await
            .unwrap();
        let (upstream, _) = timeout(Duration::from_secs(2), target.accept())
            .await
            .unwrap()
            .unwrap();
        let mut header = Vec::new();
        timeout(Duration::from_secs(2), async {
            while !header.ends_with(b"\r\n\r\n") {
                header.push(client.read_u8().await.unwrap());
            }
        })
        .await
        .unwrap();
        assert!(header.starts_with(b"HTTP/1.1 200"));
        if client_reset {
            client.set_zero_linger().unwrap();
            drop(client);
            wait_for_finished_sessions(&manager, index as u64 + 1).await;
            drop(upstream);
        } else {
            upstream.set_zero_linger().unwrap();
            drop(upstream);
            wait_for_finished_sessions(&manager, index as u64 + 1).await;
            drop(client);
        }
        assert_eq!(manager.status().failed_sessions, index as u64);
        assert_eq!(manager.status().completed_sessions, 0);
        assert_eq!(
            manager.traffic_telemetry_snapshot().failed_connections,
            index as u64
        );
    }
    let finished = manager.finished_connections_snapshot();
    assert!(finished.iter().any(|flow| matches!(
        flow.termination,
        Some(ConnectionTermination::ClientClosed { .. })
    )));
    assert!(finished.iter().any(|flow| matches!(
        flow.termination,
        Some(ConnectionTermination::Failed {
            stage: crate::TcpFlowStage::Relay,
            ..
        })
    )));
    assert!(manager.status().last_error.is_some());
    manager.stop();
}

#[tokio::test]
async fn routing_cutover_during_inbound_handshake_is_not_a_failure() {
    let manager = CoreSessionManager::default();
    let running = manager
        .start(self_test_profile())
        .await
        .expect("start listener");
    let mut client = TcpStream::connect(running.listen_addr.unwrap())
        .await
        .unwrap();
    client.write_all(b"CONNECT ").await.unwrap();
    timeout(Duration::from_secs(2), async {
        while manager.status().active_sessions != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("handshake admitted");
    manager.apply_profile(&self_test_profile()).unwrap();
    wait_for_finished_sessions(&manager, 1).await;
    let status = manager.status();
    assert_eq!(status.failed_sessions, 0);
    assert_eq!(status.completed_sessions, 0);
    assert!(status.last_error.is_none());
    assert!(manager.finished_connections_snapshot().is_empty());
    manager.stop();
}

#[tokio::test]
async fn apply_profile_requires_running_listener() {
    let manager = CoreSessionManager::default();

    let error = manager
        .apply_profile(&match_profile("direct", "DIRECT"))
        .expect_err("apply without start fails");

    assert!(error.contains("not running"));
}

#[test]
fn connections_snapshot_is_empty_when_core_is_not_running() {
    let manager = CoreSessionManager::default();

    assert!(manager.connections_snapshot().is_empty());
}

#[test]
fn traffic_telemetry_snapshot_is_empty_when_core_is_not_running() {
    let manager = CoreSessionManager::default();

    let snapshot = manager.traffic_telemetry_snapshot();

    assert!(snapshot.connections.is_empty());
    assert_eq!(snapshot.active_connections, 0);
}

fn match_profile(rule_id: &str, outbound: &str) -> RuntimeProfile {
    let mut profile = RuntimeProfile::new(rule_id);
    profile.rules = vec![RouteRule {
        kind: RuleKind::Match,
        payload: None,
        outbound: outbound,
        no_resolve: false,
    }]
    .into();
    profile
}

#[tokio::test]
async fn native_core_manager_starts_and_stops_listener() {
    let manager = CoreSessionManager::default();

    let running = manager
        .start(self_test_profile())
        .await
        .expect("manager starts");
    assert_eq!(running.state, NativeCoreState::Running);
    assert!(running.listen_addr.is_some());
    assert!(running.dns_listen_addr.is_some());
    let listen_addr = running
        .listen_addr
        .as_deref()
        .expect("TCP listen address")
        .parse::<SocketAddr>()
        .expect("valid TCP listen address");
    let dns_listen_addr = running
        .dns_listen_addr
        .as_deref()
        .expect("DNS listen address")
        .parse::<SocketAddr>()
        .expect("valid DNS listen address");

    let stopping = manager.stop();
    assert_eq!(stopping.state, NativeCoreState::Stopping);
    timeout(Duration::from_secs(1), async {
        while manager.status().state != NativeCoreState::Stopped {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("listener reaches the release barrier");
    assert_eq!(manager.status().state, NativeCoreState::Stopped);
    TcpListener::bind(listen_addr)
        .await
        .expect("Stopped releases the TCP listener port");
    TcpListener::bind(dns_listen_addr)
        .await
        .expect("Stopped releases TCP DNS");
    UdpSocket::bind(dns_listen_addr)
        .await
        .expect("Stopped releases the DNS listener port");
}

#[tokio::test]
async fn stale_generation_completion_cannot_stop_a_restarted_listener() {
    let manager = CoreSessionManager::default();
    manager
        .start(self_test_profile())
        .await
        .expect("start first generation");
    let first_generation = manager
        .inner
        .lock()
        .expect("native core manager mutex")
        .generation;

    manager.stop();
    for _ in 0..100 {
        if manager.status().state == NativeCoreState::Stopped {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(manager.status().state, NativeCoreState::Stopped);

    let restarted = manager
        .start(self_test_profile())
        .await
        .expect("start second generation");
    finish_listener_generation(&manager.inner, first_generation);

    assert_eq!(manager.status().state, NativeCoreState::Running);
    let listen_addr = restarted
        .listen_addr
        .as_deref()
        .expect("restarted listen address")
        .parse::<SocketAddr>()
        .expect("valid listen address");
    TcpStream::connect(listen_addr)
        .await
        .expect("restarted listener remains live");
    manager.stop();
}

#[test]
fn abandoned_start_reservation_does_not_advance_the_serving_generation() {
    let manager = CoreSessionManager::default();

    let reservation = manager
        .reserve_listener_start()
        .expect("reserve listener start")
        .expect("start reservation");
    drop(reservation);

    let inner = manager.inner.lock().expect("native core manager mutex");
    assert_eq!(inner.generation, 0);
    assert_eq!(inner.next_generation, 1);
    assert_eq!(inner.starting_generation, None);
}

#[tokio::test]
async fn failed_generation_is_not_relabelled_as_stopped_by_shutdown() {
    let manager = CoreSessionManager::default();
    manager
        .start(self_test_profile())
        .await
        .expect("start listener");
    let generation = manager
        .inner
        .lock()
        .expect("native core manager mutex")
        .generation;

    mark_failed(&manager.inner, generation, "listener failed".into());
    assert_eq!(manager.status().state, NativeCoreState::Stopping);
    finish_listener_generation(&manager.inner, generation);

    let status = manager.status();
    assert_eq!(status.state, NativeCoreState::Failed);
    assert_eq!(status.last_error.as_deref(), Some("listener failed"));
}

#[tokio::test]
async fn stop_waits_for_a_failed_generation_release_barrier() {
    let manager = CoreSessionManager::default();
    manager
        .start(self_test_profile())
        .await
        .expect("start listener");
    let generation = manager
        .inner
        .lock()
        .expect("native core manager mutex")
        .generation;

    mark_failed(&manager.inner, generation, "listener failed".into());
    assert_eq!(manager.stop().state, NativeCoreState::Stopping);

    timeout(Duration::from_secs(1), async {
        while manager.status().state != NativeCoreState::Stopped {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("failed generation reaches the release barrier");
    assert_eq!(manager.status().state, NativeCoreState::Stopped);
}

#[tokio::test]
async fn native_core_manager_accepts_socks5_connect() {
    let payload = b"socks5-native-core-poc";
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind echo target");
    let target_addr = target_listener.local_addr().expect("target addr");
    let echo_task = tokio::spawn(async move { serve_one_echo(target_listener).await });
    let manager = CoreSessionManager::default();
    let running = manager
        .start(self_test_profile())
        .await
        .expect("manager starts");
    let proxy_addr = running
        .listen_addr
        .as_deref()
        .expect("listen addr")
        .parse::<SocketAddr>()
        .expect("valid listen addr");

    let received = run_socks5_client(proxy_addr, target_addr, payload)
        .await
        .expect("SOCKS5 payload tunnels");

    assert_eq!(received, payload);
    echo_task.await.expect("echo join").expect("echo completes");
    manager.stop();
}

#[tokio::test]
async fn explicit_dns_retries_truncated_udp_over_tcp_and_serves_another_query() {
    let manager = CoreSessionManager::default();
    let mut profile = match_profile("dns", "DIRECT");
    profile.dns.hosts.push(crate::DnsHost {
        pattern: "records.test".parse().unwrap(),
        addresses: (1..=40)
            .map(|n| Ipv4Addr::new(192, 0, 2, n).into())
            .collect(),
    });
    manager.start(profile).await.unwrap();
    let addr = manager.dns_listen_addr().unwrap();
    let query = dns_query(123, "records.test", 1);
    timeout(Duration::from_secs(3), async {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        udp.send_to(&query, addr).await.unwrap();
        let mut reply = [0; 512];
        let (n, _) = udp.recv_from(&mut reply).await.unwrap();
        assert!(crate::dns::wire::decode(&reply[..n]).unwrap().truncation);
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        for id in [123, 124] {
            let query = dns_query(id, "records.test", 1);
            tcp.write_u16(query.len() as u16).await.unwrap();
            tcp.write_all(&query).await.unwrap();
            let mut answer = Vec::new();
            assert!(crate::dns::tcp::read_frame(&mut tcp, &mut answer)
                .await
                .unwrap());
            let answer = crate::dns::wire::decode(&answer).unwrap();
            assert_eq!(answer.id, id);
            assert!(!answer.truncation);
            assert_eq!(answer.answers.len(), 40);
        }
    })
    .await
    .unwrap();
    manager.stop();
}

#[tokio::test]
async fn dns_port_requires_both_transports() {
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    assert!(dns::DnsListener::bind(tcp.local_addr().unwrap())
        .await
        .is_err());
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = udp.local_addr().unwrap();
    assert!(dns::DnsListener::bind(addr).await.is_err());
    TcpListener::bind(addr)
        .await
        .expect("failed DNS bind releases TCP");
}

#[tokio::test]
async fn native_core_manager_answers_udp_dns_queries() {
    let manager = CoreSessionManager::default();
    let running = manager
        .start(self_test_profile())
        .await
        .expect("manager starts");
    let dns_addr = running
        .dns_listen_addr
        .as_deref()
        .expect("DNS listen addr")
        .parse::<SocketAddr>()
        .expect("valid DNS listen addr");
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind DNS client socket");

    socket
        .send_to(&dns_query(0x1234, "blocked.example", 1), dns_addr)
        .await
        .expect("send DNS query");
    let mut response = [0_u8; 512];
    let (bytes_read, _) = timeout(Duration::from_secs(1), socket.recv_from(&mut response))
        .await
        .expect("DNS response timeout")
        .expect("receive DNS response");
    let response = &response[..bytes_read];

    assert_eq!(response.get(0..2), Some(&0x1234_u16.to_be_bytes()[..]));
    assert_ne!(response[2] & 0x80, 0);
    assert_eq!(response[3] & 0x0f, 3);
    manager.stop();
}

#[tokio::test]
async fn native_core_manager_stop_cancels_active_sessions() {
    let manager = CoreSessionManager::default();
    let running = manager
        .start(self_test_profile())
        .await
        .expect("manager starts");
    let proxy_addr = running
        .listen_addr
        .as_deref()
        .expect("listen addr")
        .parse::<SocketAddr>()
        .expect("valid listen addr");
    let mut client = TcpStream::connect(proxy_addr)
        .await
        .expect("connect native core listener");

    for _ in 0..20 {
        if manager.status().active_sessions == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(manager.status().active_sessions, 1);

    manager.stop();
    for _ in 0..20 {
        if manager.status().state == NativeCoreState::Stopped {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let status = manager.status();
    assert_eq!(status.state, NativeCoreState::Stopped);
    assert_eq!(status.active_sessions, 0);
    let mut probe = [0_u8; 1];
    let closed = timeout(Duration::from_secs(1), client.read(&mut probe))
        .await
        .expect("Stopped closes active client sessions");
    assert!(matches!(closed, Ok(0) | Err(_)));
}

/// A session leaves the count however its task ends: one that panicked is a
/// failed session, one that was dropped before its end only leaves.
#[tokio::test]
async fn a_session_whose_task_panicked_or_was_dropped_leaves_the_active_session_count() {
    let manager = CoreSessionManager::default();
    manager
        .start(self_test_profile())
        .await
        .expect("start listener");
    let generation = manager
        .inner
        .lock()
        .expect("native core manager mutex")
        .generation;

    let account = ActiveSessionAccount::open(Arc::clone(&manager.inner), generation);
    assert_eq!(manager.status().active_sessions, 1);
    tokio::spawn(async move {
        let _account = account;
        panic!("session task panic")
    })
    .await
    .expect_err("task panics");
    let status = manager.status();
    assert_eq!(status.active_sessions, 0);
    assert_eq!(status.failed_sessions, 1);
    assert!(status
        .last_error
        .as_deref()
        .is_some_and(|error| error.contains("session task panicked")));

    let account = ActiveSessionAccount::open(Arc::clone(&manager.inner), generation);
    assert_eq!(manager.status().active_sessions, 1);
    drop(account);
    let status = manager.status();
    assert_eq!(status.active_sessions, 0);
    assert_eq!(status.failed_sessions, 1, "a dropped session did not fail");
    manager.stop();
}

#[test]
fn native_core_manager_rejects_sessions_when_limit_is_exhausted() {
    let inner = Arc::new(Mutex::new(CoreSessionManagerInner {
        generation: 7,
        next_generation: 7,
        active_generation: Some(7),
        status: NativeCoreStatus {
            state: NativeCoreState::Running,
            listen_addr: Some("127.0.0.1:7890".into()),
            listener_fallback: None,
            dns_listen_addr: Some("127.0.0.1:5353".into()),
            started_at_unix: Some(now_unix()),
            updated_at_unix: now_unix(),
            active_sessions: 0,
            accepted_sessions: 0,
            completed_sessions: 0,
            failed_sessions: 0,
            last_error: None,
        },
        ..Default::default()
    }));
    let session_limit = Arc::new(Semaphore::new(0));

    let permit = acquire_session_permit(&inner, 7, &session_limit);

    assert!(permit.is_none());
    let status = inner
        .lock()
        .expect("native core manager mutex")
        .status
        .clone();
    assert_eq!(status.active_sessions, 0);
    assert_eq!(status.accepted_sessions, 0);
    assert_eq!(status.failed_sessions, 1);
    assert_eq!(
        status.last_error.as_deref(),
        Some("native core active session limit reached")
    );
}

#[tokio::test]
async fn native_core_manager_starts_with_custom_egress_config() {
    let payload = b"socks5-native-core-custom-egress";
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind echo target");
    let target_addr = target_listener.local_addr().expect("target addr");
    let echo_task = tokio::spawn(async move { serve_one_echo(target_listener).await });
    let manager = CoreSessionManager::default();
    let running = manager
        .start_with_egress(self_test_profile(), NativeCoreEgressConfig::default(), None)
        .await
        .expect("manager starts with egress config");
    let proxy_addr = running
        .listen_addr
        .as_deref()
        .expect("listen addr")
        .parse::<SocketAddr>()
        .expect("valid listen addr");

    let received = run_socks5_client(proxy_addr, target_addr, payload)
        .await
        .expect("SOCKS5 payload tunnels through custom egress manager");

    assert_eq!(received, payload);
    echo_task.await.expect("echo join").expect("echo completes");
    manager.stop();
}

#[tokio::test]
async fn native_core_manager_starts_with_requested_listener_addresses() {
    let manager = CoreSessionManager::default();

    let running = manager
        .start_with_config(CoreSessionStartConfig {
            profile: self_test_profile(),
            egress: NativeCoreEgressConfig::default(),
            inbounds: vec![CoreInboundListener::new(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                CoreInbound::default(),
            )],
            dns_listen_addr: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            socket_guard: None,
            capacities: Default::default(),
        })
        .await
        .expect("manager starts with requested listener addresses");

    assert!(running
        .listen_addr
        .as_deref()
        .is_some_and(|addr| addr.starts_with("127.0.0.1:")));
    assert!(running
        .dns_listen_addr
        .as_deref()
        .is_some_and(|addr| addr.starts_with("127.0.0.1:")));
    manager.stop();
}

fn dns_query(id: u16, domain: &str, qtype: u16) -> Vec<u8> {
    let mut query = Vec::new();
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&0x0100_u16.to_be_bytes());
    query.extend_from_slice(&1_u16.to_be_bytes());
    query.extend_from_slice(&0_u16.to_be_bytes());
    query.extend_from_slice(&0_u16.to_be_bytes());
    query.extend_from_slice(&0_u16.to_be_bytes());
    for label in domain.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&qtype.to_be_bytes());
    query.extend_from_slice(&1_u16.to_be_bytes());
    query
}

#[test]
fn bind_failures_name_the_port_and_the_way_out() {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 7890));
    let reserved = super::bind_failure(
        addr,
        &std::io::Error::from(std::io::ErrorKind::PermissionDenied),
    );
    assert!(reserved.starts_with("cannot listen on 127.0.0.1:7890: the system reserves this port"));
    assert!(reserved.contains("choose another port"));
    let taken = super::bind_failure(addr, &std::io::Error::from(std::io::ErrorKind::AddrInUse));
    assert!(taken.contains("another program already uses this port; choose another port"));
    let other = super::bind_failure(
        addr,
        &std::io::Error::from(std::io::ErrorKind::InvalidInput),
    );
    assert!(other.starts_with("cannot listen on 127.0.0.1:7890: ") && !other.contains("choose"));
}

/// A listener that is refused for its users is refused with what is wrong
/// with them: the operator reads this when the server does not start.
#[cfg(feature = "server")]
#[test]
fn a_listener_refused_for_its_users_says_what_is_wrong_with_them() {
    use super::compose::compose_inbound_listener;

    let (cert_pem, key_pem) = crate::test_support::self_signed_pem();
    let refusal = |users: &[(&str, &str)]| {
        compose_inbound_listener(
            CoreInboundListener::new(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                CoreInbound::Trojan {
                    security: ServerSecurityConfig::Tls {
                        cert_pem: cert_pem.clone().into_bytes(),
                        key_pem: key_pem.clone().into_bytes(),
                    },
                    transport: ServerTransportConfig::Tcp,
                    users: users
                        .iter()
                        .map(|(name, password)| (name.to_string(), password.to_string()))
                        .collect(),
                },
            ),
            crate::CoreCapacityConfig::default(),
        )
        .err()
        .expect("the users are refused")
    };

    let shared = refusal(&[("alice", "shared-secret"), ("bob", "shared-secret")]);
    assert!(shared.contains("duplicate Trojan password"), "{shared}");
    let empty = refusal(&[("alice", "")]);
    assert!(empty.contains("must not be empty"), "{empty}");
    let none = refusal(&[]);
    assert!(none.contains("at least one user"), "{none}");
}

#[cfg(feature = "server")]
#[tokio::test]
async fn slow_loris_and_reality_camouflage_do_not_starve_authenticated_session_quota() {
    use super::accept::{run_listener, ListenerQuotas};
    use super::compose::{compose_inbound_listener, ComposedListenerKind};

    let echo_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 512];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // Decoy server that keeps connections open to simulate active camouflage sessions.
    let decoy_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let decoy_addr = decoy_listener.local_addr().unwrap();
    let decoy_accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let decoy_count = Arc::clone(&decoy_accepted);
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = decoy_listener.accept().await {
            decoy_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            held.push(s);
        }
    });

    let (priv_key, pub_key) = RealityServerConfig::generate_keypair();
    let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
    let composed = compose_inbound_listener(
        CoreInboundListener::new(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            CoreInbound::Vless {
                security: ServerSecurityConfig::Reality(RealityServerConfig {
                    dest: decoy_addr.to_string(),
                    server_names: vec!["www.example.com".into()],
                    private_key: priv_key,
                    short_ids: vec!["01ab".into()],
                    max_time_diff_secs: None,
                }),
                transport: ServerTransportConfig::Tcp,
                users: vec![VlessInboundUser {
                    name: "alice".into(),
                    uuid: uuid.into(),
                    flow: None,
                }],
            },
        ),
        crate::CoreCapacityConfig::default(),
    )
    .unwrap();
    let ComposedListenerKind::Stream { strategy, .. } = composed.kind else {
        panic!("expected stream strategy");
    };

    let device = NativeCoreDevice::compile(&match_profile("quota-isolation", "DIRECT"));
    let inner = Arc::new(Mutex::new(CoreSessionManagerInner::default()));
    {
        let mut state = inner.lock().unwrap();
        state.generation = 1;
        state.status.state = NativeCoreState::Running;
    }
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    // Only 1 authenticated session slot, 2 camouflage slots, and 8 pre-auth slots.
    let serve = tokio::spawn(run_listener(
        Arc::clone(&inner),
        1,
        listener,
        device.clone(),
        ListenerQuotas::new(8, Arc::new(Semaphore::new(1)), 2, 4),
        shutdown_rx,
        strategy,
        None,
        false,
        None,
    ));

    // 1. Hold 4 slow-loris connections (sending zero bytes) and 4 REALITY
    // camouflage probes (sending plaintext HTTP GET).
    let mut slow_loris = Vec::new();
    for _ in 0..4 {
        slow_loris.push(TcpStream::connect(server_addr).await.unwrap());
    }
    let mut camo_probes = Vec::new();
    for _ in 0..4 {
        let mut s = TcpStream::connect(server_addr).await.unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n")
            .await
            .unwrap();
        camo_probes.push(s);
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        decoy_accepted.load(std::sync::atomic::Ordering::SeqCst) <= 2,
        "camouflage fallback must obey its independent concurrency cap"
    );
    assert_eq!(
        inner.lock().unwrap().status.active_sessions,
        0,
        "neither slow-loris nor camouflage probes occupy authenticated sessions"
    );

    // 2. Despite 8 unauthenticated/camouflage peers exceeding the single
    // authenticated slot (`1`), the legitimate VLESS+REALITY client connects
    // and relays unimpeded!
    let mut client_profile = RuntimeProfile::new("vless-client");
    client_profile.proxies = vec![crate::ProxyNode::vless(
        "vless-node",
        "vless-node",
        server_addr.ip().to_string(),
        server_addr.port(),
        crate::VlessNodeOptions {
            uuid: uuid.to_string(),
            tls: true,
            tls_opts: crate::NodeTlsOptions {
                server_name: Some("www.example.com".into()),
                insecure: false,
                alpn: None,
            },
            reality: Some(crate::RealityNodeOptions {
                public_key: pub_key,
                short_id: Some("01ab".into()),
                spider_x: None,
            }),
            ..Default::default()
        },
    )];
    let client_device = NativeCoreDevice::compile(&client_profile);
    let mut stream = client_device
        .connect_outbound(
            Some("vless-node"),
            &echo_addr.ip().to_string(),
            echo_addr.port(),
        )
        .await
        .expect("authenticated VLESS+REALITY client connects despite unauthenticated flood");
    stream.write_all(b"quota-isolated-ok").await.unwrap();
    stream.flush().await.unwrap();
    let mut echoed = [0_u8; 17];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"quota-isolated-ok");
    drop(stream);

    client_device.close();
    let _ = shutdown_tx.send(true);
    serve.await.unwrap();
    device.close();
}

#[tokio::test]
async fn listener_active_sessions_quota_is_shared_across_multiple_inbounds() {
    let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 64];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let mut capacities = crate::CoreCapacityConfig::default();
    capacities.listener_active_sessions = 1;
    let manager = CoreSessionManager::default();
    manager
        .start_with_config(CoreSessionStartConfig {
            profile: self_test_profile(),
            egress: NativeCoreEgressConfig::default(),
            inbounds: vec![
                CoreInboundListener::new(
                    SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                    CoreInbound::Http {
                        tls: None,
                        users: vec![("alice".into(), "secret".into())],
                    },
                )
                .with_tag("http-a"),
                CoreInboundListener::new(
                    SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                    CoreInbound::Http {
                        tls: None,
                        users: vec![("bob".into(), "secret".into())],
                    },
                )
                .with_tag("http-b"),
            ],
            dns_listen_addr: None,
            socket_guard: None,
            capacities,
        })
        .await
        .expect("multi-inbound start");

    let inbounds = manager.bound_inbounds();
    assert_eq!(inbounds.len(), 2);
    let addr_a = inbounds[0].listen_addr;
    let addr_b = inbounds[1].listen_addr;
    assert_eq!(manager.listen_addr(), Some(addr_a));
    assert!(manager.dns_listen_addr().is_some());

    use base64::Engine as _;
    let auth_a = base64::engine::general_purpose::STANDARD.encode("alice:secret");
    let mut c1 = TcpStream::connect(addr_a).await.unwrap();
    c1.write_all(
        format!(
            "CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\nProxy-Authorization: Basic {auth_a}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut resp = [0_u8; 128];
    let n = c1.read(&mut resp).await.unwrap();
    assert!(std::str::from_utf8(&resp[..n]).unwrap().contains("200"));

    // While `c1` holds the single generation-wide active session permit on
    // `http-a`, a second authenticated request on `http-b` is refused with 503.
    let auth_b = base64::engine::general_purpose::STANDARD.encode("bob:secret");
    let mut c2 = TcpStream::connect(addr_b).await.unwrap();
    c2.write_all(
        format!(
            "CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\nProxy-Authorization: Basic {auth_b}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let n2 = c2.read(&mut resp).await.unwrap();
    assert!(
        std::str::from_utf8(&resp[..n2]).unwrap().contains("503"),
        "expected 503 admission_refused on second listener, got {:?}",
        std::str::from_utf8(&resp[..n2])
    );

    drop(c1);
    manager.stop();
}

#[tokio::test]
async fn reload_rejects_changing_explicit_dns_listen_addr_to_none_or_another_port() {
    let _port_guard = PORT_TESTS.lock().await;
    let probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let explicit_dns = probe.local_addr().unwrap();
    drop(probe);

    let manager = CoreSessionManager::default();
    manager
        .start_with_config(CoreSessionStartConfig {
            profile: self_test_profile(),
            egress: NativeCoreEgressConfig::default(),
            inbounds: vec![CoreInboundListener::new(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                CoreInbound::Mixed,
            )],
            dns_listen_addr: Some(explicit_dns),
            socket_guard: None,
            capacities: Default::default(),
        })
        .await
        .expect("start with explicit dns_listen_addr");
    drop(_port_guard);

    let bound_tcp = manager.listen_addr().unwrap();
    let inbounds = || vec![CoreInboundListener::new(bound_tcp, CoreInbound::Mixed)];

    // Reloading with the same explicit `dns_listen_addr` succeeds.
    manager
        .reload_inbounds_and_profile(
            inbounds(),
            &self_test_profile(),
            NativeCoreEgressConfig::default(),
            Some(explicit_dns),
        )
        .expect("reload keeping explicit dns_listen_addr succeeds");

    // Reloading from `Some(explicit_dns)` -> `None` must be rejected as requiring restart!
    let err_none = manager
        .reload_inbounds_and_profile(
            inbounds(),
            &self_test_profile(),
            NativeCoreEgressConfig::default(),
            None,
        )
        .expect_err("dropping explicit dns_listen_addr to None must fail");
    assert!(
        err_none.contains("changing `dns_listen_addr` requires a server restart"),
        "{err_none}"
    );

    // Reloading to a different explicit port must also fail.
    let other_dns = SocketAddr::from((Ipv4Addr::LOCALHOST, explicit_dns.port().wrapping_add(1)));
    let err_other = manager
        .reload_inbounds_and_profile(
            inbounds(),
            &self_test_profile(),
            NativeCoreEgressConfig::default(),
            Some(other_dns),
        )
        .expect_err("changing explicit dns_listen_addr port must fail");
    assert!(
        err_other.contains("changing `dns_listen_addr` requires a server restart"),
        "{err_other}"
    );
    manager.stop();

    // Conversely, a manager started with `dns_listen_addr: None` accepts both
    // `None` and its bound ephemeral DNS address on reload.
    let ephemeral_mgr = CoreSessionManager::default();
    ephemeral_mgr
        .start_with_config(CoreSessionStartConfig {
            profile: self_test_profile(),
            egress: NativeCoreEgressConfig::default(),
            inbounds: vec![CoreInboundListener::new(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                CoreInbound::Mixed,
            )],
            dns_listen_addr: None,
            socket_guard: None,
            capacities: Default::default(),
        })
        .await
        .expect("start with ephemeral dns_listen_addr");
    let eph_tcp = ephemeral_mgr.listen_addr().unwrap();
    let eph_dns = ephemeral_mgr.dns_listen_addr().unwrap();
    ephemeral_mgr
        .reload_inbounds_and_profile(
            vec![CoreInboundListener::new(eph_tcp, CoreInbound::Mixed)],
            &self_test_profile(),
            NativeCoreEgressConfig::default(),
            None,
        )
        .expect("reload with None on ephemeral DNS succeeds");
    ephemeral_mgr
        .reload_inbounds_and_profile(
            vec![CoreInboundListener::new(eph_tcp, CoreInbound::Mixed)],
            &self_test_profile(),
            NativeCoreEgressConfig::default(),
            Some(eph_dns),
        )
        .expect("reload with bound DNS addr succeeds");
    ephemeral_mgr.stop();
}

#[tokio::test]
async fn reload_revokes_removed_and_rotated_users_tcp_and_udp_sessions_while_keeping_unchanged_user_open(
) {
    let tcp_echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let tcp_echo_addr = tcp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp_echo.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 256];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let udp_echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let udp_echo_addr = udp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0_u8; 256];
        while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
            let _ = udp_echo.send_to(&buf[..n], peer).await;
        }
    });

    let manager = CoreSessionManager::default();
    manager
        .start_with_config(CoreSessionStartConfig {
            profile: match_profile("socks5-revocation", "DIRECT"),
            egress: NativeCoreEgressConfig::default(),
            inbounds: vec![CoreInboundListener::new(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                CoreInbound::Socks5 {
                    tls: None,
                    users: vec![
                        ("keep".into(), "keep-pass".into()),
                        ("alice".into(), "alice-pass-1".into()),
                        ("bob".into(), "bob-pass-1".into()),
                    ],
                    udp: true,
                },
            )
            .with_tag("s5")],
            dns_listen_addr: None,
            socket_guard: None,
            capacities: Default::default(),
        })
        .await
        .expect("start socks5 inbound");
    let s5_addr = manager.listen_addr().unwrap();

    let socks5_auth_stream = |user: &str, pass: &str| {
        let user = user.to_string();
        let pass = pass.to_string();
        async move {
            let mut s = TcpStream::connect(s5_addr).await.unwrap();
            s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
            let mut method = [0_u8; 2];
            s.read_exact(&mut method).await.unwrap();
            assert_eq!(method, [0x05, 0x02]);
            let mut auth = vec![0x01, user.len() as u8];
            auth.extend_from_slice(user.as_bytes());
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass.as_bytes());
            s.write_all(&auth).await.unwrap();
            let mut status = [0_u8; 2];
            s.read_exact(&mut status).await.unwrap();
            assert_eq!(status, [0x01, 0x00]);
            s
        }
    };

    let open_tcp_tunnel = |user: &str, pass: &str| {
        let user = user.to_string();
        let pass = pass.to_string();
        async move {
            let mut s = socks5_auth_stream(&user, &pass).await;
            let SocketAddr::V4(v4) = tcp_echo_addr else {
                panic!("expected ipv4 echo");
            };
            let mut req = vec![0x05, 0x01, 0x00, 0x01];
            req.extend_from_slice(&v4.ip().octets());
            req.extend_from_slice(&v4.port().to_be_bytes());
            s.write_all(&req).await.unwrap();
            let mut rep = [0_u8; 10];
            s.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], 0x00);
            s
        }
    };

    // 1. Open active TCP streams for `keep` and `alice`, plus an active UDP ASSOCIATE face for `bob`.
    let mut keep_tcp = open_tcp_tunnel("keep", "keep-pass").await;
    let mut alice_tcp = open_tcp_tunnel("alice", "alice-pass-1").await;
    let mut buf6 = [0_u8; 6];
    keep_tcp.write_all(b"before").await.unwrap();
    keep_tcp.read_exact(&mut buf6).await.unwrap();
    assert_eq!(&buf6, b"before");
    alice_tcp.write_all(b"before").await.unwrap();
    alice_tcp.read_exact(&mut buf6).await.unwrap();
    assert_eq!(&buf6, b"before");

    let mut bob_udp_ctrl = socks5_auth_stream("bob", "bob-pass-1").await;
    bob_udp_ctrl
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut assoc_rep = [0_u8; 10];
    bob_udp_ctrl.read_exact(&mut assoc_rep).await.unwrap();
    assert_eq!(assoc_rep[1], 0x00);
    let relay_udp_addr = SocketAddr::from((
        Ipv4Addr::new(assoc_rep[4], assoc_rep[5], assoc_rep[6], assoc_rep[7]),
        u16::from_be_bytes([assoc_rep[8], assoc_rep[9]]),
    ));
    let bob_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let SocketAddr::V4(udp_v4) = udp_echo_addr else {
        panic!("expected ipv4 udp echo");
    };
    let mut s5_dgram = vec![0x00, 0x00, 0x00, 0x01];
    s5_dgram.extend_from_slice(&udp_v4.ip().octets());
    s5_dgram.extend_from_slice(&udp_v4.port().to_be_bytes());
    s5_dgram.extend_from_slice(b"udp-ok");
    bob_udp.send_to(&s5_dgram, relay_udp_addr).await.unwrap();
    let mut dgram_buf = [0_u8; 64];
    let (n, _) = timeout(Duration::from_secs(2), bob_udp.recv_from(&mut dgram_buf))
        .await
        .expect("bob UDP associate echoes before reload")
        .unwrap();
    assert_eq!(&dgram_buf[10..n], b"udp-ok");

    // 2. Reload: keep `keep` unchanged, rotate `alice`'s password, and delete `bob`.
    manager
        .reload_inbounds_and_profile(
            vec![CoreInboundListener::new(
                s5_addr,
                CoreInbound::Socks5 {
                    tls: None,
                    users: vec![
                        ("keep".into(), "keep-pass".into()),
                        ("alice".into(), "alice-pass-2".into()),
                    ],
                    udp: true,
                },
            )
            .with_tag("s5")],
            &match_profile("socks5-revocation", "DIRECT"),
            NativeCoreEgressConfig::default(),
            None,
        )
        .expect("reload user table");

    // 3. Rotated `alice` TCP stream and removed `bob` UDP face close immediately!
    let mut probe = [0_u8; 1];
    let alice_closed = timeout(Duration::from_secs(2), alice_tcp.read(&mut probe))
        .await
        .expect("rotated user TCP stream must close promptly on reload");
    assert!(matches!(alice_closed, Ok(0) | Err(_)));

    let bob_closed = timeout(Duration::from_secs(2), bob_udp_ctrl.read(&mut probe))
        .await
        .expect("removed user UDP ASSOCIATE control stream must close promptly on reload");
    assert!(matches!(bob_closed, Ok(0) | Err(_)));

    timeout(Duration::from_secs(2), async {
        loop {
            let active = manager
                .per_user_traffic()
                .into_iter()
                .find(|row| row.user == "bob")
                .map_or(0, |row| row.active_udp_flows);
            if active == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("removed user active UDP flows drop to zero on reload");

    // 4. Unchanged sibling `keep` TCP stream continues relaying uninterrupted!
    let mut after = [0_u8; 12];
    keep_tcp.write_all(b"after-reload").await.unwrap();
    keep_tcp.read_exact(&mut after).await.unwrap();
    assert_eq!(&after, b"after-reload");

    drop(keep_tcp);
    manager.stop();
}
