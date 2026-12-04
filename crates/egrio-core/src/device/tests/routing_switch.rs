use super::*;
use crate::inbound::{CoreSessionManager, CoreSessionStartConfig};
use crate::outbound::DatagramFuture;
use crate::udp::{send_udp_flow_datagram, UdpDatagram};

fn global_profile(outbound: &str) -> RuntimeProfile {
    let mut profile = direct_profile();
    profile.traffic_policy_mode = TrafficPolicyMode::Global;
    profile.global_outbound = Some(outbound.into());
    profile
}

fn flow_datagram(target: SocketAddr, source_port: u16, payload: &[u8]) -> NativeUdpFlowDatagram {
    NativeUdpFlowDatagram {
        flow_id: Some(format!("routing-{source_port}")),
        source: SocketAddr::from((Ipv4Addr::LOCALHOST, source_port)),
        target: NativeUdpFlowTarget {
            host: target.ip().to_string(),
            port: target.port(),
            process_name: None,
            process_path: None,
        },
        payload: payload.to_vec(),
    }
}

async fn udp_round_trip(core: &NativeCoreDevice, peer: &UdpSocket, source_port: u16) {
    udp_round_trip_from(core, peer, source_port).await;
}

/// One datagram out and its echo back, returning the address the peer saw it
/// come from: the session's egress port, which is what the peer tracks the
/// flow by.
async fn udp_round_trip_from(
    core: &NativeCoreDevice,
    peer: &UdpSocket,
    source_port: u16,
) -> SocketAddr {
    let target = peer.local_addr().unwrap();
    core.send_udp_flow_datagram(flow_datagram(target, source_port, b"request"))
        .await
        .unwrap();
    let mut buffer = [0; 32];
    let (read, client) = timeout(Duration::from_secs(2), peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    peer.send_to(&buffer[..read], client).await.unwrap();
    let replies = core
        .drain_pending_udp_flow_responses(32, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].payload, b"request");
    client
}

#[tokio::test]
async fn direct_to_global_reject_removes_udp_and_discards_old_responses() {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = peer.local_addr().unwrap();
    let core = NativeCoreDevice::compile(&direct_profile());
    udp_round_trip(&core, &peer, 54301).await;
    let stale_runtime = core.pinned_runtime();
    let fake = core
        .inner
        .sessions
        .fake_dns
        .allocate_ipv4("keep.example")
        .unwrap();

    core.send_udp_flow_datagram(flow_datagram(target, 54301, b"old-buffer"))
        .await
        .unwrap();
    let mut buffer = [0; 32];
    let (_, client) = timeout(Duration::from_secs(2), peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    peer.send_to(b"old-buffer", client).await.unwrap();
    core.apply_profile(&global_profile("REJECT"));

    assert_eq!(core.status().udp_sessions, 0);
    assert_eq!(core.state_audit().udp_session_sockets, 0);
    assert_eq!(
        core.inner.sessions.fake_dns.lookup_ipv4(fake).as_deref(),
        Some("keep.example")
    );
    assert!(core
        .drain_pending_udp_flow_responses(32, Duration::from_millis(30))
        .await
        .unwrap()
        .is_empty());
    let error = core
        .send_udp_flow_datagram(flow_datagram(target, 54301, b"new"))
        .await
        .unwrap_err();
    assert!(error.contains("rejected"), "{error}");
    let error = send_udp_flow_datagram(
        &stale_runtime,
        UdpDatagram {
            flow_id: Some("stale-admission".into()),
            pump_queue: None,
            inbound: "tun",
            user: None,
            sub_session: None,
            source: SocketAddr::from((Ipv4Addr::LOCALHOST, 54302)),
            target: ConnectTarget {
                host: target.ip().to_string().into(),
                port: target.port(),
            },
            payload: b"stale".to_vec(),
            process_name: None,
            process_path: None,
        },
    )
    .await
    .unwrap_err();
    assert!(error.contains("routing changed"), "{error}");
    assert!(
        timeout(Duration::from_millis(30), peer.recv_from(&mut buffer))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn every_profile_refresh_cuts_off_udp_even_when_the_route_is_unchanged() {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = peer.local_addr().unwrap();
    let core = NativeCoreDevice::compile(&direct_profile());
    udp_round_trip(&core, &peer, 54303).await;
    core.apply_profile(&direct_profile());
    assert_eq!(core.status().udp_sessions, 0);
    udp_round_trip(&core, &peer, 54303).await;
    let mut profile = direct_profile();
    profile.rules = vec![
        dst_port_rule(&target.port().to_string(), "REJECT"),
        match_rule("DIRECT"),
    ]
    .into();
    core.apply_profile(&profile);
    assert_eq!(core.status().udp_sessions, 0);
    assert!(core
        .send_udp_flow_datagram(flow_datagram(target, 54303, b"rejected"))
        .await
        .is_err());
}

/// Both members dial out the same way, but they are different outbounds
/// with their own sockets and health, so the session is re-routed and ends.
#[tokio::test]
async fn selector_switch_removes_old_udp_even_when_both_nodes_are_direct() {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut profile = two_direct_nodes_fallback_profile();
    profile.groups[0].kind = PolicyGroupKind::Select;
    let group = profile.groups[0].name.clone();
    let core = NativeCoreDevice::compile(&profile);
    udp_round_trip(&core, &peer, 54304).await;
    select_group_member(&core, &group, "NodeB").unwrap();
    assert_eq!(core.status().udp_sessions, 0);
    let target = peer.local_addr().unwrap();
    core.send_udp_flow_datagram(flow_datagram(target, 54304, b"new-node"))
        .await
        .unwrap();
    assert_eq!(
        &*core.inner.sessions.udp_sessions.sessions_snapshot()[0].outbound,
        "NodeB"
    );
    let mut buffer = [0; 32];
    let (read, _) = timeout(Duration::from_secs(2), peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..read], b"new-node");
    core.close();
}

#[tokio::test]
async fn mode_change_cuts_off_tcp_even_when_the_concrete_route_stays_direct() {
    let (target, echo) = spawn_echo_server().await;
    let core = NativeCoreDevice::compile(&direct_profile());
    let (mut app, flow) = loopback_stream_pair().await;
    let flow_core = core.clone();
    let task = tokio::spawn(async move {
        flow_core
            .route_tcp_flow(
                flow,
                NativeTcpFlowTarget {
                    host: target.ip().to_string(),
                    port: target.port(),
                    process_name: None,
                    process_path: None,
                },
            )
            .await
    });
    app.write_all(b"before").await.unwrap();
    let mut buffer = [0; 6];
    app.read_exact(&mut buffer).await.unwrap();
    core.apply_profile(&global_profile("DIRECT"));
    timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(
        timeout(Duration::from_secs(2), app.read(&mut buffer))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    echo.abort();
}

#[tokio::test]
async fn mode_change_closes_pre_handshake_connections_and_new_handshakes_use_new_policy() {
    let manager = CoreSessionManager::default();
    let status = manager
        .start_with_config(CoreSessionStartConfig {
            profile: direct_profile(),
            egress: NativeCoreEgressConfig::default(),
            inbounds: vec![crate::CoreInboundListener::new(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                crate::CoreInbound::Mixed,
            )],
            dns_listen_addr: None,
            socket_guard: None,
            capacities: Default::default(),
        })
        .await
        .unwrap();
    let address: SocketAddr = status.listen_addr.unwrap().parse().unwrap();
    let mut old = TcpStream::connect(address).await.unwrap();
    // Complete only SOCKS authentication, leaving the target request pending.
    old.write_all(&[5, 1, 0]).await.unwrap();
    let mut auth = [0; 2];
    old.read_exact(&mut auth).await.unwrap();
    assert_eq!(auth, [5, 0]);
    manager.apply_profile(&global_profile("REJECT")).unwrap();
    let mut buffer = [0; 32];
    assert_eq!(
        timeout(Duration::from_secs(2), old.read(&mut buffer))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    let mut new = TcpStream::connect(address).await.unwrap();
    new.write_all(b"CONNECT 127.0.0.1:9 HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n")
        .await
        .unwrap();
    let read = timeout(Duration::from_secs(2), new.read(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert!(std::str::from_utf8(&buffer[..read])
        .unwrap()
        .contains("403"));
    manager.stop();
}

#[tokio::test(start_paused = true)]
async fn mode_change_cancels_an_enriching_platform_flow_before_old_route_can_commit() {
    let mut profile = direct_profile();
    profile.rules = [RouteRule {
        kind: RuleKind::Domain,
        payload: Some("sniff.example"),
        outbound: "DIRECT",
        no_resolve: false,
    }]
    .into_iter()
    .chain(&profile.rules)
    .collect();
    let core = NativeCoreDevice::compile(&profile);
    let (_app, flow) = tokio::io::duplex(256);
    let flow_core = core.clone();
    let task = tokio::spawn(async move {
        flow_core
            .route_tcp_flow_io(
                flow,
                None,
                NativeTcpFlowTarget {
                    host: "127.0.0.1".into(),
                    port: 443,
                    process_name: None,
                    process_path: None,
                },
            )
            .await
    });
    timeout(Duration::from_secs(2), async {
        loop {
            if core
                .inner
                .sessions
                .registry
                .snapshot()
                .iter()
                .any(|session| session.phase == crate::SessionPhase::Enriching)
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    core.apply_profile(&global_profile("REJECT"));
    let error = timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(error.cause, crate::tcp_flow::TcpFlowFailure::Cancelled),
        "{error}"
    );
    assert_eq!(core.state_audit().tcp_relay_sessions.active, 0);
}

#[tokio::test]
async fn explicit_cutover_fences_old_runtime_and_keeps_device_available() {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let core = NativeCoreDevice::compile(&direct_profile());
    udp_round_trip(&core, &peer, 54305).await;
    let old = core.pinned_runtime();
    let report = core
        .cutover_sessions_and_wait(Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(report.udp_sessions, 1);
    assert!(old.connection_cancellation().is_cancelled());
    assert!(old.with_route_admission(|| ()).is_err());
    udp_round_trip(&core, &peer, 54305).await;
    assert_eq!(core.status().udp_sessions, 1);
    core.close();
    core.cutover_sessions_and_wait(Duration::from_secs(2))
        .await
        .unwrap();
    assert!(core.inner.sessions.udp_sessions.admission_epoch().is_none());
}

#[tokio::test]
async fn direct_to_global_proxy_closes_old_tcp_and_only_new_connections_use_the_proxy() {
    let (target, echo) = spawn_echo_server().await;
    let proxy_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let proxy_address = proxy_listener.local_addr().unwrap();
    let (observed_tx, observed_rx) = oneshot::channel();
    let proxy =
        tokio::spawn(
            async move { serve_one_http_connect_proxy(proxy_listener, observed_tx).await },
        );
    let core = NativeCoreDevice::compile(&direct_profile());
    let open_flow = |core: NativeCoreDevice| async move {
        let (app, flow) = loopback_stream_pair().await;
        let task = tokio::spawn(async move {
            core.route_tcp_flow(
                flow,
                NativeTcpFlowTarget {
                    host: target.ip().to_string(),
                    port: target.port(),
                    process_name: None,
                    process_path: None,
                },
            )
            .await
        });
        (app, task)
    };
    let (mut old_app, old_task) = open_flow(core.clone()).await;
    old_app.write_all(b"before").await.unwrap();
    let mut reply = [0; 6];
    old_app.read_exact(&mut reply).await.unwrap();
    let mut profile = http_proxy_profile("GlobalProxy", proxy_address);
    profile.traffic_policy_mode = TrafficPolicyMode::Global;
    profile.global_outbound = Some("GlobalProxy".into());
    core.apply_profile(&profile);
    timeout(Duration::from_secs(2), old_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    let (mut new_app, new_task) = open_flow(core.clone()).await;
    new_app.write_all(b"after!").await.unwrap();
    new_app.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"after!");
    assert_eq!(
        timeout(Duration::from_secs(2), observed_rx)
            .await
            .unwrap()
            .unwrap(),
        target.to_string()
    );
    assert!(core
        .connections_snapshot()
        .iter()
        .any(|entry| &*entry.outbound == "GlobalProxy"));
    core.cutover_sessions_and_wait(Duration::from_secs(2))
        .await
        .unwrap();
    timeout(Duration::from_secs(2), new_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    echo.abort();
    proxy.abort();
}

#[tokio::test]
async fn mode_change_cancels_a_live_proxy_handshake_and_closes_its_socket() {
    let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = proxy.local_addr().unwrap();
    let core = NativeCoreDevice::compile(&http_proxy_profile("PendingProxy", address));
    let (_app, flow) = loopback_stream_pair().await;
    let flow_core = core.clone();
    let task = tokio::spawn(async move {
        flow_core
            .route_tcp_flow(
                flow,
                NativeTcpFlowTarget {
                    host: "127.0.0.1".into(),
                    port: 9,
                    process_name: None,
                    process_path: None,
                },
            )
            .await
    });
    let (mut upstream, _) = timeout(Duration::from_secs(2), proxy.accept())
        .await
        .unwrap()
        .unwrap();
    let mut buffer = [0; 512];
    assert!(
        timeout(Duration::from_secs(2), upstream.read(&mut buffer))
            .await
            .unwrap()
            .unwrap()
            > 0
    );
    core.apply_profile(&global_profile("REJECT"));
    let error = timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(error.cause, crate::tcp_flow::TcpFlowFailure::Cancelled),
        "{error}"
    );
    assert_eq!(error.stage, crate::TcpFlowStage::Dial);
    assert_eq!(
        timeout(Duration::from_secs(2), upstream.read(&mut buffer))
            .await
            .unwrap()
            .unwrap(),
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_waiting_for_admission_cannot_commit_after_cutover() {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = peer.local_addr().unwrap();
    let core = NativeCoreDevice::compile(&direct_profile());
    let old = core.pinned_runtime();
    let gate = core.inner.sessions.route_admission.clone();
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let sender_barrier = barrier.clone();
    let sender = {
        let mut admission = gate.write().unwrap();
        let sender = tokio::spawn(async move {
            sender_barrier.wait();
            send_udp_flow_datagram(
                &old,
                UdpDatagram {
                    flow_id: Some("waiting-old-admission".into()),
                    pump_queue: None,
                    inbound: "tun",
                    user: None,
                    sub_session: None,
                    source: SocketAddr::from((Ipv4Addr::LOCALHOST, 54306)),
                    target: ConnectTarget {
                        host: target.ip().to_string().into(),
                        port: target.port(),
                    },
                    payload: b"old".to_vec(),
                    process_name: None,
                    process_path: None,
                },
            )
            .await
        });
        barrier.wait();
        admission.advance();
        core.cutover_sessions_locked();
        sender
    };
    let error = timeout(Duration::from_secs(2), sender)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(error.contains("routing changed"), "{error}");
    assert_eq!(core.status().udp_sessions, 0);
    let mut buffer = [0; 16];
    assert!(
        timeout(Duration::from_millis(30), peer.recv_from(&mut buffer))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn selector_and_explicit_cutover_close_unregistered_handshakes() {
    for selector in [true, false] {
        let core = NativeCoreDevice::compile(&select_group_profile());
        let manager = CoreSessionManager::default();
        let status = manager
            .start_on_device(
                core.clone(),
                Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
                None,
                false,
            )
            .await
            .unwrap();
        let address: SocketAddr = status.listen_addr.unwrap().parse().unwrap();
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut response = [0; 2];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(core.state_audit().tcp_relay_sessions.active, 0);
        if selector {
            select_group_member(&core, "Choice", "NodeB").unwrap();
        } else {
            core.cutover_sessions_and_wait(Duration::from_secs(2))
                .await
                .unwrap();
        }
        assert_eq!(
            timeout(Duration::from_secs(2), client.read(&mut response))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        manager.stop();
        core.close();
    }
}

#[tokio::test]
async fn async_cutover_returns_only_after_old_tcp_socket_and_registry_are_closed() {
    let (target, echo) = spawn_echo_server().await;
    let core = NativeCoreDevice::compile(&direct_profile());
    let (mut app, flow) = loopback_stream_pair().await;
    let task = tokio::spawn(core.route_tcp_flow(
        flow,
        NativeTcpFlowTarget {
            host: target.ip().to_string(),
            port: target.port(),
            process_name: None,
            process_path: None,
        },
    ));
    app.write_all(b"before").await.unwrap();
    let mut reply = [0; 6];
    app.read_exact(&mut reply).await.unwrap();
    let report = core
        .cutover_sessions_and_wait(Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(report.tcp_relay_sessions, 1);
    assert_eq!(core.state_audit().tcp_relay_sessions.active, 0);
    assert_eq!(app.read(&mut reply).await.unwrap(), 0);
    task.await.unwrap().unwrap_err();
    echo.abort();
}

#[tokio::test]
async fn unpolled_old_flow_is_in_the_completion_ticket_and_timeout_is_reported() {
    let core = NativeCoreDevice::compile(&direct_profile());
    let (mut app, flow) = loopback_stream_pair().await;
    let unpolled = core.route_tcp_flow(
        flow,
        NativeTcpFlowTarget {
            host: "127.0.0.1".into(),
            port: 9,
            process_name: None,
            process_path: None,
        },
    );
    let error = core
        .cutover_sessions_and_wait(Duration::from_millis(20))
        .await
        .unwrap_err();
    assert!(error.contains("timed out"), "{error}");
    core.close();
    drop(unpolled);
    core.cutover_sessions_and_wait(Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(app.read(&mut [0; 1]).await.unwrap(), 0);
    assert!(core.inner.sessions.udp_sessions.admission_epoch().is_none());
}

#[tokio::test]
async fn async_cutover_waits_prior_sync_cutover_but_not_new_connections() {
    let core = NativeCoreDevice::compile(&direct_profile());
    let (cancelled_tx, cancelled_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let retiring = tokio::spawn(core.tracked_session(move |runtime| async move {
        runtime.connection_cancellation().cancelled().await;
        cancelled_tx.send(()).unwrap();
        release_rx.await.unwrap();
    }));
    core.apply_profile(&direct_profile());
    cancelled_rx.await.unwrap();
    let second_epoch = core.pinned_runtime().connection_cancellation();
    let wait_core = core.clone();
    let waiting = tokio::spawn(async move {
        wait_core
            .cutover_sessions_and_wait(Duration::from_secs(2))
            .await
    });
    second_epoch.cancelled().await;
    assert!(
        !waiting.is_finished(),
        "prior generation has not released its resources"
    );

    let (target, echo) = spawn_echo_server().await;
    let (mut app, flow) = loopback_stream_pair().await;
    let new_flow = tokio::spawn(core.route_tcp_flow(
        flow,
        NativeTcpFlowTarget {
            host: target.ip().to_string(),
            port: target.port(),
            process_name: None,
            process_path: None,
        },
    ));
    app.write_all(b"new").await.unwrap();
    let mut reply = [0; 3];
    app.read_exact(&mut reply).await.unwrap();
    release_tx.send(()).unwrap();
    waiting.await.unwrap().unwrap();
    retiring.await.unwrap();
    assert_eq!(core.state_audit().tcp_relay_sessions.active, 1);
    app.write_all(b"new").await.unwrap();
    app.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"new");
    core.cutover_sessions_and_wait(Duration::from_secs(2))
        .await
        .unwrap();
    new_flow.await.unwrap().unwrap_err();
    echo.abort();
}

#[tokio::test]
async fn async_cutover_waits_for_the_udp_transport_destructor() {
    use crate::egress::EgressRuntime;
    use crate::outbound::{
        BoxedOutboundStream, OutboundConnector, OutboundDatagramReceiver, OutboundDatagramSender,
        OutboundDatagramTransport, OutboundFuture,
    };
    use crate::runtime::RuntimeSnapshot;

    #[derive(Debug)]
    struct DropConnector {
        dropped: Arc<AtomicBool>,
        connected: Arc<Notify>,
    }
    struct DropSender(Arc<AtomicBool>);
    impl Drop for DropSender {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    impl OutboundDatagramSender for DropSender {
        fn send_cancellation(&self) -> crate::outbound::DatagramSendCancellation {
            crate::outbound::DatagramSendCancellation::AtomicDatagram
        }

        fn send<'a>(&'a self, _: &'a ConnectTarget, _: &'a [u8]) -> DatagramFuture<'a, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
    }
    struct PendingReceiver;
    impl OutboundDatagramReceiver for PendingReceiver {
        fn recv(&mut self) -> DatagramFuture<'_, Option<(ConnectTarget, Vec<u8>)>> {
            Box::pin(std::future::pending())
        }
    }
    impl OutboundConnector for DropConnector {
        fn connect_stream<'a>(
            &'a self,
            _: &'a EgressRuntime,
            _: &'a ConnectTarget,
            _: &'a [u8],
        ) -> OutboundFuture<'a, BoxedOutboundStream> {
            Box::pin(std::future::ready(Err(
                crate::outbound::OutboundError::new(
                    crate::outbound::OutboundStage::Config,
                    "UDP-only fixture",
                ),
            )))
        }
        fn supports_udp(&self) -> bool {
            true
        }
        fn connect_datagram<'a>(
            &'a self,
            _: &'a EgressRuntime,
            _: &'a ConnectTarget,
        ) -> OutboundFuture<'a, OutboundDatagramTransport> {
            Box::pin(async move {
                let transport = OutboundDatagramTransport {
                    sender: Box::new(DropSender(self.dropped.clone())),
                    receiver: Box::new(PendingReceiver),
                };
                self.connected.notify_one();
                Ok(transport)
            })
        }
    }
    let dropped = Arc::new(AtomicBool::new(false));
    let connected = Arc::new(Notify::new());
    let mut profile = direct_profile();
    profile.rules = vec![match_rule("TrackedUdp")].into();
    let mut snapshot = RuntimeSnapshot::compile(
        &profile,
        NativeCoreEgressConfig::default(),
        NativeCoreCaptureConfig::default(),
        None,
        crate::policy_group::GroupStateTable::default(),
    );
    snapshot.insert_outbound_for_test(
        "TrackedUdp",
        Arc::new(DropConnector {
            dropped: dropped.clone(),
            connected: connected.clone(),
        }),
    );
    let core = NativeCoreDevice::from_snapshot(snapshot, None, None);
    core.start();
    core.send_udp_flow_datagram(flow_datagram(
        "127.0.0.1:9".parse().unwrap(),
        54307,
        b"probe",
    ))
    .await
    .unwrap();
    connected.notified().await;
    assert!(!dropped.load(Ordering::SeqCst));
    let report = core
        .cutover_sessions_and_wait(Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(report.udp_sessions, 1);
    assert!(
        dropped.load(Ordering::SeqCst),
        "actor transport must be destroyed before success"
    );
}

#[tokio::test]
async fn async_cutover_ends_the_engines_flows_and_pending_syn_state() {
    let core = NativeCoreDevice::compile(&direct_profile());
    let mut client = CapturedTcpClient::start(
        &core,
        Ipv4Addr::new(10, 0, 0, 2),
        54308,
        Ipv4Addr::LOCALHOST,
        9,
    );
    client.send(1000, 0, 0x02, &[]);
    client
        .recv_until(|packet| captured_tcp_flags(packet) & 0x12 == 0x12)
        .await;
    let engine = core.packet_tcp_engine().unwrap();
    core.cutover_sessions_and_wait(Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(core.state_audit().packet_tcp_sessions, 0);
    // The engine is the capture's and stays; the flow it held is reset
    // toward its client.
    assert!(Arc::ptr_eq(&engine, &core.packet_tcp_engine().unwrap()));
    client
        .recv_until(|packet| captured_tcp_flags(packet) & 0x04 != 0)
        .await;
    drop(client);
    core.close();
    core.cutover_sessions_and_wait(Duration::from_secs(2))
        .await
        .unwrap();
}

/// A session an IP rule claimed after its name was resolved keeps its route
/// across a selection: the question is asked again with the address the
/// rules were given, so the same rule answers. Asked without it, the IP
/// rules could not match and the session would look re-routed and end --
/// which is every name's session under a profile with a GEOIP rule.
#[test]
fn a_session_an_ip_rule_claimed_keeps_its_route_across_a_selection() {
    use crate::rule_engine::{RuleAddress, TransportNetwork};
    use crate::session_registry::RouteQuestion;

    let mut profile = RuntimeProfile::new("ip-rule-then-group");
    profile.groups = vec![policy_group(
        "Choice",
        PolicyGroupKind::Select,
        &["REJECT", "DIRECT"],
    )];
    profile.rules = vec![
        RouteRule {
            kind: RuleKind::IpCidr,
            payload: Some("203.0.113.0/24"),
            outbound: "DIRECT",
            no_resolve: false,
        },
        match_rule("Choice"),
    ]
    .into();
    let core = NativeCoreDevice::compile(&profile);
    let runtime = core.pinned_runtime();
    let previous = core.inner.snapshot.load_full();
    let question = RouteQuestion {
        input: crate::RouteMatchInput {
            host: Some("named.example".into()),
            destination_port: Some(443),
            network: Some(TransportNetwork::Tcp),
            ..Default::default()
        },
        address: Some(RuleAddress {
            from_rule: 0,
            ip: Some("203.0.113.7".parse().unwrap()),
        }),
        dial_target: crate::target::ConnectTarget {
            host: "named.example".into(),
            port: 443,
        },
        rule_engine_id: runtime.rule_engine().id(),
    };
    assert!(
        super::keeps_its_route(&previous, &runtime, &question, "DIRECT"),
        "the IP rule still claims it"
    );
    assert!(
        !super::keeps_its_route(
            &previous,
            &runtime,
            &RouteQuestion {
                address: None,
                ..question.clone()
            },
            "DIRECT"
        ),
        "without the address the rules fall through to the group"
    );

    select_group_member(&core, "Choice", "DIRECT").expect("select DIRECT");
    let runtime = core.pinned_runtime();
    assert!(
        super::keeps_its_route(&previous, &runtime, &question, "DIRECT"),
        "and the selection the rule never reads cannot move it"
    );
    core.close();
}

/// New rule-set contents end the sessions the rules now route somewhere else
/// and leave the rest running: a refreshed list that starts refusing one
/// destination resets the connection to it, and a connection the new rules
/// route as before goes on moving bytes on the Core it was accepted by.
#[tokio::test]
async fn new_rules_end_the_sessions_they_reroute_and_keep_the_rest() {
    use crate::profile::{RuleSetBehavior, RuleSetContent};

    let (listed_target, listed_echo) = spawn_echo_server().await;
    let (other_target, other_echo) = spawn_echo_server().await;
    let listed_port = format!("DST-PORT,{}", listed_target.port());
    let mut profile = RuntimeProfile::new("refreshed-rule-set");
    profile.rules = vec![
        RouteRule {
            kind: RuleKind::RuleSet,
            payload: Some("refused"),
            outbound: "REJECT",
            no_resolve: false,
        },
        match_rule("DIRECT"),
    ]
    .into();
    profile.rule_sets = vec![RuleSetContent {
        name: "refused".into(),
        behavior: RuleSetBehavior::Classical,
        entries: ["DST-PORT,1"].into_iter().collect(),
    }];
    let core = NativeCoreDevice::compile(&profile);

    let relay = |target: SocketAddr, flow| {
        let core = core.clone();
        tokio::spawn(async move {
            core.route_tcp_flow(
                flow,
                NativeTcpFlowTarget {
                    host: target.ip().to_string(),
                    port: target.port(),
                    process_name: None,
                    process_path: None,
                },
            )
            .await
        })
    };
    let mut echoed = [0_u8; 6];
    let (mut listed_app, flow) = loopback_stream_pair().await;
    let listed_task = relay(listed_target, flow);
    listed_app.write_all(b"listed").await.unwrap();
    listed_app.read_exact(&mut echoed).await.unwrap();
    let (mut other_app, flow) = loopback_stream_pair().await;
    let other_task = relay(other_target, flow);
    other_app.write_all(b"others").await.unwrap();
    other_app.read_exact(&mut echoed).await.unwrap();

    profile.rule_sets[0].entries = [listed_port.as_str()].into_iter().collect();
    let prepared = core
        .prepare_policy_update(&[crate::CorePolicyUpdate::Rules(Arc::new(
            crate::RuleEngine::compile(&profile),
        ))])
        .expect("prepare the rules");
    core.apply_policy_update(prepared).expect("apply them");

    let ended = timeout(Duration::from_secs(2), listed_task)
        .await
        .expect("the session the rules now refuse ends promptly")
        .unwrap()
        .expect_err("and reports why");
    assert!(
        matches!(ended.cause, crate::tcp_flow::TcpFlowFailure::Cancelled),
        "{ended}"
    );
    other_app.write_all(b"again!").await.unwrap();
    other_app
        .read_exact(&mut echoed)
        .await
        .expect("the session the rules route as before still moves bytes");
    assert_eq!(&echoed, b"again!");
    assert!(!other_task.is_finished());

    // A new connection to the listed destination is refused.
    let (_refused_app, flow) = loopback_stream_pair().await;
    timeout(Duration::from_secs(2), relay(listed_target, flow))
        .await
        .unwrap()
        .unwrap()
        .expect_err("the new rules refuse it");

    drop(other_app);
    let _ = timeout(Duration::from_secs(2), other_task).await;
    listed_echo.abort();
    other_echo.abort();
    core.close();
}

/// A selection leaves the UDP sessions it does not re-route alone, egress
/// port included: a flow a rule sends DIRECT keeps the four-tuple its peer
/// tracks it by, which is what a QUIC connection or a game session is.
#[tokio::test]
async fn selector_switch_keeps_a_udp_session_it_does_not_reroute() {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = peer.local_addr().unwrap();
    let mut profile = two_direct_nodes_fallback_profile();
    profile.groups[0].kind = PolicyGroupKind::Select;
    let group = profile.groups[0].name.clone();
    profile.rules = vec![
        dst_port_rule(&target.port().to_string(), "DIRECT"),
        match_rule(&group),
    ]
    .into();
    let core = NativeCoreDevice::compile(&profile);
    let before = udp_round_trip_from(&core, &peer, 54309).await;

    let prepared = core
        .prepare_policy_update(&[crate::CorePolicyUpdate::SelectGroup {
            group: group.clone(),
            member: "NodeB".into(),
        }])
        .expect("prepare the selection");
    let report = core.apply_policy_update(prepared).expect("apply it");
    assert!(
        report.retirement.wait(Duration::from_secs(2)).await,
        "the kept session took its place in the epoch the switch opened"
    );

    assert_eq!(
        core.status().udp_sessions,
        1,
        "the rule that routes it never reads the group"
    );
    let after = udp_round_trip_from(&core, &peer, 54309).await;
    assert_eq!(before, after, "and it kept the session, so also its port");
    core.close();
}

/// Changing the mode gives the Core a new DNS generation and retires the one
/// its live UDP sessions resolve their targets through, so they end with it
/// even where the route they end up with is the same one; the next datagram
/// rebuilds the session. Selecting a node leaves that generation alone, which
/// is what lets those sessions keep their port.
#[tokio::test]
async fn a_mode_change_ends_the_udp_sessions_with_their_dns_generation() {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let core = NativeCoreDevice::compile(&direct_profile());
    udp_round_trip(&core, &peer, 54310).await;
    assert_eq!(core.status().udp_sessions, 1);

    let prepared = core
        .prepare_policy_update(&[crate::CorePolicyUpdate::TrafficPolicy {
            mode: TrafficPolicyMode::Global,
            global_outbound: Some("DIRECT".into()),
        }])
        .expect("prepare the mode change");
    core.apply_policy_update(prepared).expect("apply it");

    assert_eq!(
        core.status().udp_sessions,
        0,
        "the generation they resolved through is gone"
    );
    udp_round_trip(&core, &peer, 54310).await;
    core.close();
}

/// A kept UDP session goes on resolving its targets: it does that through the
/// DNS generation that admitted it, and a selection leaves that generation --
/// with its cache -- in place, because what the service reads of the policy
/// is the rules, the mode and the global outbound, and selections it reads
/// live.
#[tokio::test]
async fn a_kept_udp_session_still_resolves_its_name_after_a_selection() {
    use crate::dns::config::DnsHost;

    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = peer.local_addr().unwrap().port();
    let mut profile = two_direct_nodes_fallback_profile();
    profile.groups[0].kind = PolicyGroupKind::Select;
    let group = profile.groups[0].name.clone();
    profile.dns.enabled = true;
    profile.dns.hosts = vec![DnsHost {
        pattern: "named.example".parse().unwrap(),
        addresses: vec![Ipv4Addr::LOCALHOST.into()],
    }];
    profile.rules = vec![
        RouteRule {
            kind: RuleKind::Domain,
            payload: Some("named.example"),
            outbound: "DIRECT",
            no_resolve: false,
        },
        match_rule(&group),
    ]
    .into();
    let core = NativeCoreDevice::compile(&profile);
    let before = named_udp_round_trip(&core, &peer, port, 54311).await;

    select_group_member(&core, &group, "NodeB").expect("select NodeB");

    assert_eq!(
        core.status().udp_sessions,
        1,
        "its rule never read the group"
    );
    let after = named_udp_round_trip(&core, &peer, port, 54311).await;
    assert_eq!(
        before, after,
        "the name resolved again through the generation it was admitted in"
    );
    core.close();
}

/// [`udp_round_trip_from`] for a target the client named, which the session
/// resolves on every datagram.
async fn named_udp_round_trip(
    core: &NativeCoreDevice,
    peer: &UdpSocket,
    port: u16,
    source_port: u16,
) -> SocketAddr {
    core.send_udp_flow_datagram(NativeUdpFlowDatagram {
        flow_id: Some(format!("named-{source_port}")),
        source: SocketAddr::from((Ipv4Addr::LOCALHOST, source_port)),
        target: NativeUdpFlowTarget {
            host: "named.example".into(),
            port,
            process_name: None,
            process_path: None,
        },
        payload: b"request".to_vec(),
    })
    .await
    .unwrap();
    let mut buffer = [0; 32];
    let (read, client) = timeout(Duration::from_secs(2), peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    peer.send_to(&buffer[..read], client).await.unwrap();
    let replies = core
        .drain_pending_udp_flow_responses(32, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(replies.len(), 1);
    client
}

/// Selecting a node leaves the DNS generation answering: it is the same
/// generation, so a name resolved after the selection still reaches the
/// upstream. Retiring it here would take the cache and the connections to
/// the servers with it -- and the live service is the one the new policy
/// uses, because a selection does not rebuild it.
#[tokio::test]
async fn a_selection_leaves_the_dns_generation_answering() {
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let mut profile = two_direct_nodes_fallback_profile();
    profile.groups[0].kind = PolicyGroupKind::Select;
    let group = profile.groups[0].name.clone();
    profile.dns.enabled = true;
    profile.dns.nameservers = vec![crate::dns::config::DnsUpstream {
        transport: crate::dns::config::DnsTransport::Udp,
        host: upstream_addr.ip().to_string(),
        port: upstream_addr.port(),
        path: String::new(),
        server_name: None,
        route: Some(crate::dns::config::DnsRoute::Direct),
    }];
    profile.rules = vec![
        RouteRule {
            kind: RuleKind::Domain,
            payload: Some("named.example"),
            outbound: "DIRECT",
            no_resolve: false,
        },
        match_rule(&group),
    ]
    .into();
    let core = NativeCoreDevice::compile(&profile);

    select_group_member(&core, &group, "NodeB").expect("select NodeB");

    let sender = core.clone();
    let send = tokio::spawn(async move {
        sender
            .send_udp_flow_datagram(NativeUdpFlowDatagram {
                flow_id: Some("named-after-switch".into()),
                source: SocketAddr::from((Ipv4Addr::LOCALHOST, 54313)),
                target: NativeUdpFlowTarget {
                    host: "named.example".into(),
                    port: 9,
                    process_name: None,
                    process_path: None,
                },
                payload: b"request".to_vec(),
            })
            .await
    });
    let mut buffer = [0_u8; 1500];
    let (length, asked_from) = timeout(Duration::from_secs(2), upstream.recv_from(&mut buffer))
        .await
        .expect("the name is asked of the upstream after the selection")
        .unwrap();
    let query = crate::dns::wire::decode(&buffer[..length]).unwrap();
    let answer = crate::dns::wire::response(&query, hickory_proto::op::ResponseCode::NXDomain);
    upstream
        .send_to(&crate::dns::wire::encode(&answer).unwrap(), asked_from)
        .await
        .unwrap();
    let _ = timeout(Duration::from_secs(2), send).await;
    core.close();
}

/// A policy update holds the admission lock while it swaps the snapshot. A
/// captured flow the engine hands over meanwhile joins the epoch the update
/// opened, so it routes by the update's policy: here rule mode, which
/// rejects it, where the direct mode it replaced would have dialed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flow_handed_over_during_a_policy_update_routes_by_the_new_policy() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind the destination");
    let target = listener.local_addr().expect("destination address");
    let mut profile = reject_all_profile();
    profile.traffic_policy_mode = TrafficPolicyMode::Direct;
    let core = NativeCoreDevice::compile(&profile);
    core.ensure_packet_tcp(PacketQueue::ONLY)
        .expect("the engine and its accept loop");
    let mut client = CapturedTcpClient::start(
        &core,
        Ipv4Addr::new(10, 0, 0, 2),
        54311,
        Ipv4Addr::LOCALHOST,
        target.port(),
    );
    let prepared = core
        .prepare_policy_update(&[crate::CorePolicyUpdate::TrafficPolicy {
            mode: TrafficPolicyMode::Rule,
            global_outbound: None,
        }])
        .expect("prepare rule mode");

    // The update waits for the lock behind this reader, and the flow's
    // hand-over waits behind the update.
    let reader = core
        .inner
        .sessions
        .route_admission
        .read()
        .expect("route admission lock");
    let update = std::thread::spawn({
        let core = core.clone();
        move || {
            core.apply_policy_update(prepared).expect("apply rule mode");
        }
    });
    sleep(Duration::from_millis(100)).await;
    client.send(1000, 0, 0x02, &[]);
    sleep(Duration::from_millis(100)).await;
    drop(reader);
    update.join().expect("the update returns");

    assert!(
        timeout(Duration::from_millis(300), listener.accept())
            .await
            .is_err(),
        "the flow was dialed by the mode the update replaced"
    );
    let _reset = client
        .recv_until(|packet| captured_tcp_flags(packet) & 0x04 != 0)
        .await;
    drop(client);
    core.close();
}

/// A captured flow reset by a profile cutover before dispatch runs (still in
/// the accept channel or waiting for the route admission lock) is already
/// closed on the engine side: serving it must exit before dialing upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flow_reset_before_dispatch_does_not_dial_upstream() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind the destination");
    let target = listener.local_addr().expect("destination address");
    let profile = direct_profile();
    let core = NativeCoreDevice::compile(&profile);
    core.ensure_packet_tcp(PacketQueue::ONLY)
        .expect("the engine and its accept loop");
    let client = CapturedTcpClient::start(
        &core,
        Ipv4Addr::new(10, 0, 0, 2),
        54312,
        Ipv4Addr::LOCALHOST,
        target.port(),
    );

    // Hold the admission lock so the cutover queues behind it and the
    // accepted flow queues behind the cutover; apply_profile resets every
    // engine flow under the write lock before dispatch can run.
    let reader = core
        .inner
        .sessions
        .route_admission
        .read()
        .expect("route admission lock");
    let cutover = std::thread::spawn({
        let core = core.clone();
        let next = direct_profile();
        move || {
            core.apply_profile(&next);
        }
    });
    sleep(Duration::from_millis(100)).await;
    client.send(1000, 0, 0x02, &[]);
    sleep(Duration::from_millis(100)).await;
    drop(reader);
    cutover.join().expect("the cutover returns");

    assert!(
        timeout(Duration::from_millis(300), listener.accept())
            .await
            .is_err(),
        "an already-reset flow must not dial upstream after cutover"
    );
    drop(client);
    core.close();
}

#[test]
fn prepended_ip_rule_on_reload_re_evaluates_resolved_sessions_from_index_zero() {
    let mut profile = RuntimeProfile::new("prepend-ip-rule");
    profile.rules = vec![
        RouteRule {
            kind: RuleKind::Domain,
            payload: Some("other.example"),
            outbound: "DIRECT",
            no_resolve: false,
        },
        match_rule("DIRECT"),
    ]
    .into();
    let core = NativeCoreDevice::compile(&profile);
    let initial_snap = core.inner.snapshot.load_full();
    let initial_runtime = core.pinned_runtime();
    let question = crate::session_registry::RouteQuestion {
        input: crate::RouteMatchInput {
            host: Some("named.example".into()),
            destination_port: Some(443),
            network: Some(crate::rule_engine::TransportNetwork::Tcp),
            ..Default::default()
        },
        // Originally resolved after advancing past rule index 0 (`from_rule: 1`).
        address: Some(crate::rule_engine::RuleAddress {
            from_rule: 1,
            ip: Some("203.0.113.7".parse().unwrap()),
        }),
        dial_target: crate::target::ConnectTarget {
            host: "named.example".into(),
            port: 443,
        },
        rule_engine_id: initial_runtime.rule_engine().id(),
    };
    assert!(super::keeps_its_route(
        &initial_snap,
        &initial_runtime,
        &question,
        "DIRECT"
    ));

    // Prepending an IP-CIDR REJECT rule at index 0 compiles a new RuleEngine
    // with a fresh `engine_id`, forcing `keeps_its_route` to reset `from_rule`
    // to 0 instead of skipping index 0.
    profile.rules = vec![
        RouteRule {
            kind: RuleKind::IpCidr,
            payload: Some("203.0.113.0/24"),
            outbound: "REJECT",
            no_resolve: false,
        },
        RouteRule {
            kind: RuleKind::Domain,
            payload: Some("other.example"),
            outbound: "DIRECT",
            no_resolve: false,
        },
        match_rule("DIRECT"),
    ]
    .into();
    core.reload_profile_and_egress(&profile, NativeCoreEgressConfig::default());

    let next_runtime = core.pinned_runtime();
    assert_ne!(next_runtime.rule_engine().id(), question.rule_engine_id);
    assert!(
        !super::keeps_its_route(&initial_snap, &next_runtime, &question, "DIRECT"),
        "prepended IP-CIDR REJECT rule at index 0 must claim the resolved session"
    );
    core.close();
}

#[tokio::test]
async fn same_name_proxy_node_edit_on_reload_cuts_over_its_sessions_while_reusing_unchanged_connectors(
) {
    use crate::inbound::{CoreInbound, CoreInboundListener};

    let echo_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_listener.accept().await {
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

    let start_socks5 = |password: &str| {
        let password = password.to_string();
        async move {
            let mgr = CoreSessionManager::default();
            mgr.start_with_config(CoreSessionStartConfig {
                profile: direct_profile(),
                egress: NativeCoreEgressConfig::default(),
                inbounds: vec![CoreInboundListener::new(
                    SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                    CoreInbound::Socks5 {
                        tls: None,
                        users: vec![("u".into(), password)],
                        udp: true,
                    },
                )],
                dns_listen_addr: None,
                socket_guard: None,
                capacities: Default::default(),
            })
            .await
            .expect("start socks5 upstream");
            let addr = mgr.listen_addr().expect("bound socks5 addr");
            (mgr, addr)
        }
    };

    let (keep_mgr, keep_addr) = start_socks5("keep-pass").await;
    let (edit_mgr_v1, edit_v1_addr) = start_socks5("edit-pass-1").await;
    let (edit_mgr_v2, edit_v2_addr) = start_socks5("edit-pass-2").await;

    let build_profile = |edit_addr: SocketAddr, edit_pass: &str| {
        let mut profile = RuntimeProfile::new("node-fingerprint-reload");
        profile.proxies = vec![
            ProxyNode::socks5(
                "KeepNode",
                "KeepNode",
                keep_addr.ip().to_string(),
                keep_addr.port(),
                crate::Socks5NodeOptions {
                    username: Some("u".into()),
                    password: Some("keep-pass".into()),
                    tls: None,
                    udp: true,
                },
            ),
            ProxyNode::socks5(
                "EditNode",
                "EditNode",
                edit_addr.ip().to_string(),
                edit_addr.port(),
                crate::Socks5NodeOptions {
                    username: Some("u".into()),
                    password: Some(edit_pass.into()),
                    tls: None,
                    udp: true,
                },
            ),
        ];
        profile.rules = vec![
            RouteRule {
                kind: RuleKind::ProcessName,
                payload: Some("keep-proc"),
                outbound: "KeepNode",
                no_resolve: true,
            },
            match_rule("EditNode"),
        ]
        .into();
        profile
    };

    let initial_profile = build_profile(edit_v1_addr, "edit-pass-1");
    let core = NativeCoreDevice::compile(&initial_profile);
    let rt_before = core.pinned_runtime();
    let keep_connector_before = Arc::clone(rt_before.outbound_table().get("KeepNode").unwrap());
    let edit_connector_before = Arc::clone(rt_before.outbound_table().get("EditNode").unwrap());
    let policy_id_before = rt_before.egress().policy_id();
    drop(rt_before);

    // Open one TCP session on `KeepNode` and one TCP + one UDP session on `EditNode`.
    let (mut keep_app, keep_flow) = loopback_stream_pair().await;
    let keep_core = core.clone();
    let keep_task = tokio::spawn(async move {
        keep_core
            .route_tcp_flow(
                keep_flow,
                NativeTcpFlowTarget {
                    host: echo_addr.ip().to_string(),
                    port: echo_addr.port(),
                    process_name: Some("keep-proc".into()),
                    process_path: None,
                },
            )
            .await
    });
    let mut buf6 = [0_u8; 6];
    keep_app.write_all(b"keep-1").await.unwrap();
    keep_app.read_exact(&mut buf6).await.unwrap();
    assert_eq!(&buf6, b"keep-1");

    let (mut edit_app, edit_flow) = loopback_stream_pair().await;
    let edit_core = core.clone();
    let edit_task = tokio::spawn(async move {
        edit_core
            .route_tcp_flow(
                edit_flow,
                NativeTcpFlowTarget {
                    host: echo_addr.ip().to_string(),
                    port: echo_addr.port(),
                    process_name: Some("edit-proc".into()),
                    process_path: None,
                },
            )
            .await
    });
    edit_app.write_all(b"edit-1").await.unwrap();
    edit_app.read_exact(&mut buf6).await.unwrap();
    assert_eq!(&buf6, b"edit-1");

    core.send_udp_flow_datagram(flow_datagram(udp_echo_addr, 54400, b"udp-v1"))
        .await
        .unwrap();
    let udp_replies = core
        .drain_pending_udp_flow_responses(8, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(udp_replies.len(), 1);
    assert_eq!(udp_replies[0].payload, b"udp-v1");
    assert_eq!(core.status().udp_sessions, 1);

    // Edit `EditNode`'s endpoint and password under the SAME node name and reload!
    let updated_profile = build_profile(edit_v2_addr, "edit-pass-2");
    core.reload_profile_and_egress(&updated_profile, NativeCoreEgressConfig::default());

    let rt_after = core.pinned_runtime();
    assert!(
        Arc::ptr_eq(
            rt_after.outbound_table().get("KeepNode").unwrap(),
            &keep_connector_before
        ),
        "unchanged KeepNode connector must be reused across reload"
    );
    assert!(
        !Arc::ptr_eq(
            rt_after.outbound_table().get("EditNode").unwrap(),
            &edit_connector_before
        ),
        "edited EditNode connector must be rebuilt"
    );
    assert_eq!(
        rt_after.egress().policy_id(),
        policy_id_before,
        "unchanged egress config must preserve policy_id without churning policy_cancel"
    );
    drop(rt_after);

    // `EditNode` TCP and UDP sessions are cut over immediately.
    let ended = timeout(Duration::from_secs(2), edit_task)
        .await
        .expect("edited node TCP session ends promptly")
        .unwrap()
        .expect_err("cutover cancels session on edited node");
    assert!(
        matches!(ended.cause, crate::tcp_flow::TcpFlowFailure::Cancelled),
        "{ended}"
    );
    assert_eq!(
        core.status().udp_sessions,
        0,
        "edited node UDP session must be evicted on reload"
    );

    // `KeepNode` TCP session continues relaying uninterrupted!
    keep_app.write_all(b"keep-2").await.unwrap();
    keep_app.read_exact(&mut buf6).await.unwrap();
    assert_eq!(&buf6, b"keep-2");
    assert!(!keep_task.is_finished());

    // Subsequent UDP traffic on `EditNode` dials the updated v2 endpoint/password!
    core.send_udp_flow_datagram(flow_datagram(udp_echo_addr, 54401, b"udp-v2"))
        .await
        .unwrap();
    let v2_replies = core
        .drain_pending_udp_flow_responses(8, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(v2_replies.len(), 1);
    assert_eq!(v2_replies[0].payload, b"udp-v2");

    drop(keep_app);
    drop(edit_app);
    core.close();
    keep_mgr.stop();
    edit_mgr_v1.stop();
    edit_mgr_v2.stop();
}

#[tokio::test]
async fn hot_reload_of_unrelated_outbound_preserves_dns_generation_and_surviving_domain_udp_session(
) {
    use crate::dns::config::{DnsRoute, DnsTransport, DnsUpstream};
    use crate::udp::{
        drain_pending_udp_flow_responses_for_hub, send_udp_flow_datagram_for_hub, ReadyHub,
    };
    use hickory_proto::op::ResponseCode;
    use hickory_proto::rr::{rdata::A, RData, Record, RecordType};

    let dns_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let dns_addr = dns_socket.local_addr().unwrap();
    let observed_queries = Arc::new(Mutex::new(Vec::<String>::new()));
    let queries_log = Arc::clone(&observed_queries);
    let dns_task = tokio::spawn(async move {
        let mut buf = [0_u8; 2048];
        while let Ok((len, peer)) = dns_socket.recv_from(&mut buf).await {
            let query = crate::dns::wire::decode(&buf[..len]).unwrap();
            let mut reply = crate::dns::wire::response(&query, ResponseCode::NoError);
            if let Some(question) = query.queries.first() {
                queries_log
                    .lock()
                    .unwrap()
                    .push(question.name().to_utf8().trim_end_matches('.').to_owned());
                if question.query_type() == RecordType::A {
                    reply.add_answer(Record::from_rdata(
                        question.name().clone(),
                        60,
                        RData::A(A(Ipv4Addr::LOCALHOST)),
                    ));
                }
            }
            let encoded = crate::dns::wire::encode(&reply).unwrap();
            let _ = dns_socket.send_to(&encoded, peer).await;
        }
    });

    let echo_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let echo_port = echo_socket.local_addr().unwrap().port();
    let echo_peers = Arc::new(Mutex::new(Vec::<SocketAddr>::new()));
    let peers_log = Arc::clone(&echo_peers);
    let echo_task = tokio::spawn(async move {
        let mut buf = [0_u8; 512];
        while let Ok((len, peer)) = echo_socket.recv_from(&mut buf).await {
            peers_log.lock().unwrap().push(peer);
            let _ = echo_socket.send_to(&buf[..len], peer).await;
        }
    });

    let build_profile = |node_b_port: u16| {
        let mut profile = RuntimeProfile::new("reload-domain-udp-dns");
        profile.dns.enabled = true;
        profile.dns.nameservers = vec![DnsUpstream {
            transport: DnsTransport::Udp,
            host: dns_addr.ip().to_string(),
            port: dns_addr.port(),
            path: String::new(),
            server_name: None,
            route: Some(DnsRoute::Direct),
        }];
        profile.proxies = vec![
            ProxyNode::socks5(
                "NodeA",
                "NodeA",
                "127.0.0.1",
                19001,
                crate::Socks5NodeOptions {
                    udp: true,
                    ..Default::default()
                },
            ),
            ProxyNode::socks5(
                "NodeB",
                "NodeB",
                "127.0.0.1",
                node_b_port,
                crate::Socks5NodeOptions {
                    udp: true,
                    ..Default::default()
                },
            ),
        ];
        profile.rules = vec![
            RouteRule {
                kind: RuleKind::DomainSuffix,
                payload: Some("only-b.test"),
                outbound: "NodeB",
                no_resolve: false,
            },
            match_rule("DIRECT"),
        ]
        .into();
        profile
    };

    let core = NativeCoreDevice::compile(&build_profile(19010));
    let rt_before = core.pinned_runtime();
    let dns_before = Arc::clone(rt_before.dns_service());
    let node_a_before = Arc::clone(rt_before.outbound_table().get("NodeA").unwrap());
    let node_b_before = Arc::clone(rt_before.outbound_table().get("NodeB").unwrap());
    let hub = ReadyHub::new();
    let client_src: SocketAddr = "127.0.0.1:54550".parse().unwrap();
    let flow_id = "udp-face/7/127.0.0.1:54550";

    // Pre-reload domain-targeted UDP datagram to `echo1.test` establishes the EIM session.
    send_udp_flow_datagram_for_hub(
        &rt_before,
        UdpDatagram {
            flow_id: Some(flow_id.into()),
            pump_queue: None,
            inbound: "udp-associate",
            user: None,
            sub_session: None,
            source: client_src,
            target: ConnectTarget {
                host: "echo1.test".into(),
                port: echo_port,
            },
            payload: b"ping-1".to_vec(),
            process_name: None,
            process_path: None,
        },
        hub.clone(),
    )
    .await
    .unwrap();
    let first_replies =
        drain_pending_udp_flow_responses_for_hub(&rt_before, &hub, 8, Duration::from_secs(2)).await;
    assert_eq!(first_replies.len(), 1);
    assert_eq!(first_replies[0].payload, b"ping-1");
    drop(rt_before);

    // Modify unrelated `NodeB`'s port and hot-reload in place.
    core.reload_profile_and_egress(&build_profile(19011), NativeCoreEgressConfig::default());

    let rt_after = core.pinned_runtime();
    assert!(
        Arc::ptr_eq(rt_after.dns_service(), &dns_before),
        "modifying an outbound node must retain the live DnsService generation"
    );
    assert!(
        dns_before.dials_through(rt_after.outbound_table()),
        "the kept DnsService dials through the published snapshot's outbounds"
    );
    assert!(Arc::ptr_eq(
        rt_after.outbound_table().get("NodeA").unwrap(),
        &node_a_before
    ));
    assert!(!Arc::ptr_eq(
        rt_after.outbound_table().get("NodeB").unwrap(),
        &node_b_before
    ));
    assert_eq!(
        core.status().udp_sessions,
        1,
        "unchanged domain UDP session must survive reload"
    );

    // Send to a second uncached domain `echo2.test` on the surviving EIM session:
    // its pre-reload `TargetResolver` upgrades `Weak<DnsService>` and resolves `echo2.test`.
    send_udp_flow_datagram_for_hub(
        &rt_after,
        UdpDatagram {
            flow_id: Some(flow_id.into()),
            pump_queue: None,
            inbound: "udp-associate",
            user: None,
            sub_session: None,
            source: client_src,
            target: ConnectTarget {
                host: "echo2.test".into(),
                port: echo_port,
            },
            payload: b"ping-2".to_vec(),
            process_name: None,
            process_path: None,
        },
        hub.clone(),
    )
    .await
    .unwrap();
    let second_replies =
        drain_pending_udp_flow_responses_for_hub(&rt_after, &hub, 8, Duration::from_secs(2)).await;
    assert_eq!(second_replies.len(), 1);
    assert_eq!(second_replies[0].payload, b"ping-2");
    assert_eq!(core.state_audit().udp_transport.packet_errors, 0);

    let queries = observed_queries.lock().unwrap().clone();
    assert!(queries.iter().any(|q| q == "echo1.test"), "{queries:?}");
    assert!(queries.iter().any(|q| q == "echo2.test"), "{queries:?}");
    let peers = echo_peers.lock().unwrap().clone();
    assert_eq!(peers.len(), 2);
    assert_eq!(
        peers[0], peers[1],
        "both domains rode the same surviving EIM UDP socket across reload"
    );

    drop(rt_after);
    core.close();
    dns_task.abort();
    echo_task.abort();
}

#[tokio::test]
async fn transitive_dialer_proxy_chain_rebuilds_connectors_and_cuts_over_sessions_on_reload_and_select(
) {
    async fn spawn_recording_connect_proxy() -> (
        SocketAddr,
        Arc<Mutex<Vec<String>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_log = Arc::clone(&seen);
        let task = tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let seen_log = Arc::clone(&seen_log);
                tokio::spawn(async move {
                    let Ok((header, rest)) =
                        crate::protocols::http::read_http_header(&mut client).await
                    else {
                        return;
                    };
                    let Some(authority) = header.split_whitespace().nth(1).map(str::to_owned)
                    else {
                        return;
                    };
                    seen_log.lock().unwrap().push(authority.clone());
                    let Ok(mut upstream) = TcpStream::connect(&authority).await else {
                        return;
                    };
                    if client
                        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .await
                        .is_err()
                    {
                        return;
                    }
                    if !rest.is_empty() && upstream.write_all(&rest).await.is_err() {
                        return;
                    }
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });
        (addr, seen, task)
    }

    let (echo_addr, echo_task) = spawn_echo_server().await;
    let (b1_addr, b1_seen, b1_task) = spawn_recording_connect_proxy().await;
    let (b2_addr, b2_seen, b2_task) = spawn_recording_connect_proxy().await;
    let (exit_a_addr, exit_a_seen, exit_a_task) = spawn_recording_connect_proxy().await;
    let (keep_addr, _keep_seen, keep_task) = spawn_recording_connect_proxy().await;

    // 1. Direct `dialer-proxy` chain (`ExitA -> HopB`): editing ONLY `HopB`'s
    // endpoint on reload must rebuild `ExitA`'s connector and cut over live
    // sessions routed via `ExitA`, while reusing unrelated `KeepNode`.
    let build_chained_profile = |hop_b_addr: SocketAddr| {
        let mut profile = RuntimeProfile::new("transitive-dialer-reload");
        profile.proxies = vec![
            ProxyNode::http(
                "KeepNode",
                "KeepNode",
                keep_addr.ip().to_string(),
                keep_addr.port(),
                Default::default(),
            ),
            ProxyNode::http(
                "HopB",
                "HopB",
                hop_b_addr.ip().to_string(),
                hop_b_addr.port(),
                Default::default(),
            ),
            ProxyNode::http(
                "ExitA",
                "ExitA",
                exit_a_addr.ip().to_string(),
                exit_a_addr.port(),
                Default::default(),
            )
            .with_dialer_proxy("HopB"),
        ];
        profile.rules = vec![
            RouteRule {
                kind: RuleKind::ProcessName,
                payload: Some("keep-proc"),
                outbound: "KeepNode",
                no_resolve: true,
            },
            match_rule("ExitA"),
        ]
        .into();
        profile
    };

    let core = NativeCoreDevice::compile(&build_chained_profile(b1_addr));
    let rt_before = core.pinned_runtime();
    let exit_a_before = Arc::clone(rt_before.outbound_table().get("ExitA").unwrap());
    let keep_before = Arc::clone(rt_before.outbound_table().get("KeepNode").unwrap());
    drop(rt_before);

    let (mut keep_app, keep_flow) = loopback_stream_pair().await;
    let keep_core = core.clone();
    let keep_relay = tokio::spawn(async move {
        keep_core
            .route_tcp_flow(
                keep_flow,
                NativeTcpFlowTarget {
                    host: echo_addr.ip().to_string(),
                    port: echo_addr.port(),
                    process_name: Some("keep-proc".into()),
                    process_path: None,
                },
            )
            .await
    });
    let mut buf6 = [0_u8; 6];
    keep_app.write_all(b"keep-1").await.unwrap();
    keep_app.read_exact(&mut buf6).await.unwrap();
    assert_eq!(&buf6, b"keep-1");

    let (mut exit_app_v1, exit_flow_v1) = loopback_stream_pair().await;
    let exit_core = core.clone();
    let exit_relay_v1 = tokio::spawn(async move {
        exit_core
            .route_tcp_flow(
                exit_flow_v1,
                NativeTcpFlowTarget {
                    host: echo_addr.ip().to_string(),
                    port: echo_addr.port(),
                    process_name: Some("exit-proc".into()),
                    process_path: None,
                },
            )
            .await
    });
    exit_app_v1.write_all(b"via-b1").await.unwrap();
    exit_app_v1.read_exact(&mut buf6).await.unwrap();
    assert_eq!(&buf6, b"via-b1");
    assert_eq!(*b1_seen.lock().unwrap(), [exit_a_addr.to_string()]);
    assert!(b2_seen.lock().unwrap().is_empty());
    assert_eq!(*exit_a_seen.lock().unwrap(), [echo_addr.to_string()]);

    // Reload changing ONLY `HopB`'s address (`b1_addr` -> `b2_addr`).
    core.reload_profile_and_egress(
        &build_chained_profile(b2_addr),
        NativeCoreEgressConfig::default(),
    );

    let rt_after = core.pinned_runtime();
    assert!(
        !Arc::ptr_eq(
            rt_after.outbound_table().get("ExitA").unwrap(),
            &exit_a_before
        ),
        "ExitA connector must be rebuilt when its dialer-proxy HopB changes"
    );
    assert!(
        Arc::ptr_eq(
            rt_after.outbound_table().get("KeepNode").unwrap(),
            &keep_before
        ),
        "unrelated KeepNode connector must be reused"
    );
    drop(rt_after);

    let cutover_err = timeout(Duration::from_secs(2), exit_relay_v1)
        .await
        .expect("live session via ExitA must be cut over when HopB changes")
        .unwrap()
        .expect_err("cancelled on transitive hop change");
    assert!(
        matches!(
            cutover_err.cause,
            crate::tcp_flow::TcpFlowFailure::Cancelled
        ),
        "{cutover_err}"
    );

    // Unrelated `KeepNode` TCP session stays up.
    keep_app.write_all(b"keep-2").await.unwrap();
    keep_app.read_exact(&mut buf6).await.unwrap();
    assert_eq!(&buf6, b"keep-2");

    // New TCP session via `ExitA` dials through `HopB` v2 (`b2_addr`).
    let (mut exit_app_v2, exit_flow_v2) = loopback_stream_pair().await;
    let exit_core_v2 = core.clone();
    let exit_relay_v2 = tokio::spawn(async move {
        exit_core_v2
            .route_tcp_flow(
                exit_flow_v2,
                NativeTcpFlowTarget {
                    host: echo_addr.ip().to_string(),
                    port: echo_addr.port(),
                    process_name: Some("exit-proc".into()),
                    process_path: None,
                },
            )
            .await
    });
    exit_app_v2.write_all(b"via-b2").await.unwrap();
    exit_app_v2.read_exact(&mut buf6).await.unwrap();
    assert_eq!(&buf6, b"via-b2");
    assert_eq!(*b2_seen.lock().unwrap(), [exit_a_addr.to_string()]);
    assert_eq!(b1_seen.lock().unwrap().len(), 1);

    drop(keep_app);
    drop(exit_app_v1);
    drop(exit_app_v2);
    let _ = timeout(Duration::from_secs(1), keep_relay).await;
    let _ = timeout(Duration::from_secs(1), exit_relay_v2).await;
    core.close();

    // 2. `Select` group `dialer-proxy` (`ExitA -> HopGroup`): switching `HopGroup`
    // from `B1` to `B2` via `prepare_policy_update` + `apply_policy_update`
    // rebuilds `ExitA`'s connector, cuts over live sessions on `ExitA`, and
    // routes subsequent dials through `B2`.
    b1_seen.lock().unwrap().clear();
    b2_seen.lock().unwrap().clear();
    let mut group_profile = RuntimeProfile::new("select-dialer-chain");
    group_profile.proxies = vec![
        ProxyNode::http(
            "B1",
            "B1",
            b1_addr.ip().to_string(),
            b1_addr.port(),
            Default::default(),
        ),
        ProxyNode::http(
            "B2",
            "B2",
            b2_addr.ip().to_string(),
            b2_addr.port(),
            Default::default(),
        ),
        ProxyNode::http(
            "ExitA",
            "ExitA",
            exit_a_addr.ip().to_string(),
            exit_a_addr.port(),
            Default::default(),
        )
        .with_dialer_proxy("HopGroup"),
    ];
    group_profile.groups = vec![PolicyGroup {
        id: "HopGroup".into(),
        name: "HopGroup".into(),
        kind: PolicyGroupKind::Select,
        members: vec!["B1".into(), "B2".into()].into(),
        interval_seconds: None,
        test_url: None,
        selected: Some("B1".into()),
    }];
    group_profile.rules = vec![match_rule("ExitA")].into();

    let group_core = NativeCoreDevice::compile(&group_profile);
    let grp_rt_before = group_core.pinned_runtime();
    let grp_exit_before = Arc::clone(grp_rt_before.outbound_table().get("ExitA").unwrap());
    let grp_dns_before = Arc::clone(grp_rt_before.dns_service());
    drop(grp_rt_before);

    let (mut grp_app_1, grp_flow_1) = loopback_stream_pair().await;
    let grp_core_1 = group_core.clone();
    let grp_relay_1 = tokio::spawn(async move {
        grp_core_1
            .route_tcp_flow(
                grp_flow_1,
                NativeTcpFlowTarget {
                    host: echo_addr.ip().to_string(),
                    port: echo_addr.port(),
                    process_name: None,
                    process_path: None,
                },
            )
            .await
    });
    grp_app_1.write_all(b"sel-b1").await.unwrap();
    grp_app_1.read_exact(&mut buf6).await.unwrap();
    assert_eq!(&buf6, b"sel-b1");
    assert_eq!(*b1_seen.lock().unwrap(), [exit_a_addr.to_string()]);

    // Dropping an uncommitted candidate must leave the live Core untouched.
    let uncommitted = group_core
        .prepare_policy_update(&[crate::CorePolicyUpdate::SelectGroup {
            group: "HopGroup".into(),
            member: "B2".into(),
        }])
        .unwrap();
    drop(uncommitted);
    assert!(Arc::ptr_eq(
        group_core
            .pinned_runtime()
            .outbound_table()
            .get("ExitA")
            .unwrap(),
        &grp_exit_before
    ));

    select_group_member(&group_core, "HopGroup", "B2").unwrap();

    let grp_rt_after = group_core.pinned_runtime();
    assert!(
        !Arc::ptr_eq(
            grp_rt_after.outbound_table().get("ExitA").unwrap(),
            &grp_exit_before
        ),
        "switching Select group in ExitA's dialer-proxy chain must rebuild ExitA connector"
    );
    assert!(Arc::ptr_eq(grp_rt_after.dns_service(), &grp_dns_before));
    drop(grp_rt_after);

    let grp_cutover = timeout(Duration::from_secs(2), grp_relay_1)
        .await
        .expect("live session via ExitA cuts over when HopGroup switches member")
        .unwrap()
        .expect_err("cancelled on HopGroup switch");
    assert!(
        matches!(
            grp_cutover.cause,
            crate::tcp_flow::TcpFlowFailure::Cancelled
        ),
        "{grp_cutover}"
    );

    let (mut grp_app_2, grp_flow_2) = loopback_stream_pair().await;
    let grp_core_2 = group_core.clone();
    let grp_relay_2 = tokio::spawn(async move {
        grp_core_2
            .route_tcp_flow(
                grp_flow_2,
                NativeTcpFlowTarget {
                    host: echo_addr.ip().to_string(),
                    port: echo_addr.port(),
                    process_name: None,
                    process_path: None,
                },
            )
            .await
    });
    grp_app_2.write_all(b"sel-b2").await.unwrap();
    grp_app_2.read_exact(&mut buf6).await.unwrap();
    assert_eq!(&buf6, b"sel-b2");
    assert_eq!(*b2_seen.lock().unwrap(), [exit_a_addr.to_string()]);

    drop(grp_app_1);
    drop(grp_app_2);
    let _ = timeout(Duration::from_secs(1), grp_relay_2).await;
    group_core.close();
    echo_task.abort();
    b1_task.abort();
    b2_task.abort();
    exit_a_task.abort();
    keep_task.abort();
}
