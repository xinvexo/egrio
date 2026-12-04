use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

use tokio::net::UdpSocket;

use super::*;
use crate::capture::NativeCoreCaptureConfig;
use crate::egress::{
    EgressBinding, EgressRuntime, EgressSocketContext, EgressSocketDescriptor, EgressSocketGuard,
    NativeCoreEgressConfig,
};
use crate::outbound::{
    OutboundConnector, OutboundDatagramReceiver, OutboundDatagramSender, OutboundFuture,
};
use crate::profile::{RouteRule, RuleKind, RuntimeProfile};
use crate::runtime::{NativeCoreRuntime, NativeCoreSessionState, RuntimeSnapshot};
use crate::test_support::{self_test_profile, serve_one_udp_echo};

struct SilentDatagramSender;

impl OutboundDatagramSender for SilentDatagramSender {
    fn send_cancellation(&self) -> crate::outbound::DatagramSendCancellation {
        crate::outbound::DatagramSendCancellation::AtomicDatagram
    }

    fn send<'a>(
        &'a self,
        _target: &'a ConnectTarget,
        _payload: &'a [u8],
    ) -> DatagramFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}

struct BlockingDatagramSender;

impl OutboundDatagramSender for BlockingDatagramSender {
    fn send_cancellation(&self) -> crate::outbound::DatagramSendCancellation {
        crate::outbound::DatagramSendCancellation::MayLeavePartialFrame
    }

    fn send<'a>(
        &'a self,
        _target: &'a ConnectTarget,
        _payload: &'a [u8],
    ) -> DatagramFuture<'a, ()> {
        Box::pin(std::future::pending::<Result<(), DatagramError>>())
    }
}

struct PendingDatagramReceiver;

impl OutboundDatagramReceiver for PendingDatagramReceiver {
    fn recv(&mut self) -> DatagramFuture<'_, Option<(ConnectTarget, Vec<u8>)>> {
        Box::pin(std::future::pending::<
            Result<Option<(ConnectTarget, Vec<u8>)>, DatagramError>,
        >())
    }
}

#[derive(Debug)]
struct CountingDatagramConnector {
    connects: Arc<AtomicUsize>,
}

#[derive(Debug)]
struct BlockingDatagramConnector;

#[derive(Debug)]
struct BoundEgressGuard;

impl EgressSocketGuard for BoundEgressGuard {
    fn protect_socket(
        &self,
        _descriptor: EgressSocketDescriptor,
        _context: EgressSocketContext,
    ) -> Result<EgressBinding, String> {
        Ok(EgressBinding::bound(42))
    }
}

impl OutboundConnector for BlockingDatagramConnector {
    fn connect_stream<'a>(
        &'a self,
        _egress: &'a crate::egress::EgressRuntime,
        _target: &'a ConnectTarget,
        _early_data: &'a [u8],
    ) -> OutboundFuture<'a, crate::outbound::BoxedOutboundStream> {
        Box::pin(async {
            Err(crate::outbound::OutboundError::new(
                crate::outbound::OutboundStage::Config,
                "blocking connector is UDP-only",
            ))
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        _egress: &'a crate::egress::EgressRuntime,
        _target: &'a ConnectTarget,
    ) -> OutboundFuture<'a, OutboundDatagramTransport> {
        Box::pin(async {
            Ok(OutboundDatagramTransport {
                sender: Box::new(BlockingDatagramSender),
                receiver: Box::new(PendingDatagramReceiver),
            })
        })
    }

    fn supports_udp(&self) -> bool {
        true
    }
}

impl OutboundConnector for CountingDatagramConnector {
    fn connect_stream<'a>(
        &'a self,
        _egress: &'a crate::egress::EgressRuntime,
        _target: &'a ConnectTarget,
        _early_data: &'a [u8],
    ) -> OutboundFuture<'a, crate::outbound::BoxedOutboundStream> {
        Box::pin(async {
            Err(crate::outbound::OutboundError::new(
                crate::outbound::OutboundStage::Config,
                "counting connector is UDP-only",
            ))
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        _egress: &'a crate::egress::EgressRuntime,
        _target: &'a ConnectTarget,
    ) -> OutboundFuture<'a, OutboundDatagramTransport> {
        let connects = Arc::clone(&self.connects);
        Box::pin(async move {
            connects.fetch_add(1, AtomicOrdering::Relaxed);
            Ok(OutboundDatagramTransport {
                sender: Box::new(SilentDatagramSender),
                receiver: Box::new(PendingDatagramReceiver),
            })
        })
    }

    fn supports_udp(&self) -> bool {
        true
    }
}

/// Receiver fed by a test-held channel: yields exactly the responses the
/// test pushes, and stays pending otherwise (a peer that never answers).
/// Every reply is framed as coming from one scripted remote.
struct ScriptedDatagramReceiver {
    responses: mpsc::Receiver<Vec<u8>>,
}

impl OutboundDatagramReceiver for ScriptedDatagramReceiver {
    fn recv(&mut self) -> DatagramFuture<'_, Option<(ConnectTarget, Vec<u8>)>> {
        Box::pin(async move {
            Ok(self.responses.recv().await.map(|payload| {
                (
                    ConnectTarget {
                        host: "192.0.2.1".into(),
                        port: 9,
                    },
                    payload,
                )
            }))
        })
    }
}

fn direct_route() -> crate::rule_engine::RouteDecision {
    crate::rule_engine::RouteDecision {
        traffic_policy_mode: crate::profile::TrafficPolicyMode::Rule,
        outbound: "DIRECT".into(),
        matched_rule: None,
        matched_kind: None,
        matched_payload: None,
        no_resolve: false,
    }
}

/// A socket owned by `datagram`'s session in `table`, whose responses
/// the test scripts through the returned sender.
fn scripted_session_socket(
    table: &UdpSessionTable,
    datagram: &UdpDatagram,
) -> (SessionUdpSocket, mpsc::Sender<Vec<u8>>) {
    scripted_session_socket_with_slot(
        table,
        datagram,
        Arc::new(tokio::sync::Semaphore::new(1))
            .try_acquire_owned()
            .unwrap(),
    )
}

fn scripted_session_socket_with_slot(
    table: &UdpSessionTable,
    datagram: &UdpDatagram,
    slot: tokio::sync::OwnedSemaphorePermit,
) -> (SessionUdpSocket, mpsc::Sender<Vec<u8>>) {
    let (response_tx, responses) = mpsc::channel(16);
    let socket = UdpSessionSocket::spawn(
        "DIRECT",
        true,
        table.socket_owner(
            &super::udp_session_key(datagram),
            datagram.flow_id.clone(),
            datagram.pump_queue,
        ),
        EgressRuntime::default(),
        &tokio_util::task::TaskTracker::new(),
        Arc::default(),
        crate::policy_group::GroupStateTable::default(),
        Arc::default(),
        None,
        slot,
        std::future::ready(Ok(OutboundDatagramTransport {
            sender: Box::new(SilentDatagramSender),
            receiver: Box::new(ScriptedDatagramReceiver { responses }),
        })),
    );
    (socket, response_tx)
}

#[tokio::test]
async fn ended_transport_retains_quota_until_valid_replies_are_drained() {
    let mut sessions = NativeCoreSessionState::default();
    sessions.udp_sessions.association_slots = Arc::new(tokio::sync::Semaphore::new(1));
    let snapshot = RuntimeSnapshot::compile(
        &self_test_profile(),
        Default::default(),
        Default::default(),
        None,
        sessions.group_state.clone(),
    );
    let runtime = NativeCoreRuntime::pinned(Arc::new(snapshot), sessions);
    let table = runtime.udp_sessions();
    let first = udp_datagram("127.0.0.1:55600".parse().unwrap(), "retained-replies");
    let (socket, responses) = scripted_session_socket_with_slot(
        table,
        &first,
        table.association_slots.clone().try_acquire_owned().unwrap(),
    );
    table.store_session_socket(&first, &direct_route(), socket.clone(), now_unix());
    responses.send(b"queued-a".to_vec()).await.unwrap();
    responses.send(b"queued-b".to_vec()).await.unwrap();
    drop(responses);
    timeout(Duration::from_secs(1), async {
        while socket.accepts_sends() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    drop(socket);
    assert_eq!(
        table.association_slots.available_permits(),
        0,
        "finished actor does not release the retained reply object's lease"
    );
    let second = udp_datagram("127.0.0.1:55601".parse().unwrap(), "next-association");
    let error = send_udp_flow_datagram(&runtime, second.clone())
        .await
        .unwrap_err();
    assert!(error.contains("Core association limit"));
    assert_eq!(table.session_socket_count(), 1);
    let replies = drain_pending_udp_flow_responses(&runtime, 16, Duration::from_secs(1)).await;
    assert_eq!(
        replies.len(),
        2,
        "quota pressure must not discard deliverable replies"
    );
    assert_eq!(replies[0].payload, b"queued-a");
    assert_eq!(replies[1].payload, b"queued-b");
    assert_eq!(table.association_slots.available_permits(), 1);
    assert!(
        send_udp_flow_datagram(&runtime, second)
            .await
            .unwrap()
            .enqueued
    );
    table.close();
    runtime.task_tracker().close();
    runtime.task_tracker().wait().await;
    assert_eq!(table.association_slots.available_permits(), 1);
}

#[tokio::test]
async fn udp_session_snapshot_records_bound_egress_interface() {
    let egress = EgressRuntime::with_socket_guard(
        NativeCoreEgressConfig::default(),
        Some(Arc::new(BoundEgressGuard)),
    )
    .with_binding_recorder();
    let connector_egress = egress.clone();
    let (response_tx, responses) = mpsc::channel(1);
    let table = UdpSessionTable::default();
    let datagram = udp_datagram(SocketAddr::from((Ipv4Addr::LOCALHOST, 54_100)), "bound");
    let socket = UdpSessionSocket::spawn(
        "DIRECT",
        true,
        table.socket_owner(
            &super::udp_session_key(&datagram),
            datagram.flow_id.clone(),
            datagram.pump_queue,
        ),
        egress,
        &tokio_util::task::TaskTracker::new(),
        Arc::default(),
        crate::policy_group::GroupStateTable::default(),
        Arc::default(),
        None,
        Arc::new(tokio::sync::Semaphore::new(1))
            .try_acquire_owned()
            .unwrap(),
        async move {
            let _socket = connector_egress
                .connect_udp_host("127.0.0.1", 9, "UDP egress binding test")
                .await
                .map_err(crate::outbound::OutboundError::hop_dial)?;
            Ok(OutboundDatagramTransport {
                sender: Box::new(SilentDatagramSender),
                receiver: Box::new(ScriptedDatagramReceiver { responses }),
            })
        },
    );
    for _ in 0..100 {
        if socket.egress_interface() == Some(42) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(socket.egress_interface(), Some(42));

    table.store_session_socket(&datagram, &direct_route(), Arc::clone(&socket), now_unix());
    assert_eq!(table.sessions_snapshot()[0].egress_interface, Some(42));
    drop(response_tx);
}

async fn drain_flow_responses(
    runtime: &NativeCoreRuntime,
    expected: usize,
) -> Vec<UdpPendingFlowDatagram> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut responses = Vec::new();
    while responses.len() < expected {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let mut batch =
            drain_pending_udp_flow_responses(runtime, expected - responses.len(), deadline - now)
                .await;
        if batch.is_empty() {
            break;
        }
        responses.append(&mut batch);
    }
    responses
}

fn counting_runtime(connects: Arc<AtomicUsize>) -> NativeCoreRuntime {
    let mut profile = RuntimeProfile::new("udp-counting");
    profile.rules = vec![RouteRule {
        kind: RuleKind::Match,
        payload: None,
        outbound: "Counting",
        no_resolve: false,
    }]
    .into();
    let mut snapshot = RuntimeSnapshot::compile(
        &profile,
        NativeCoreEgressConfig::default(),
        NativeCoreCaptureConfig::default(),
        None,
        crate::policy_group::GroupStateTable::default(),
    );
    snapshot.insert_outbound_for_test("Counting", Arc::new(CountingDatagramConnector { connects }));
    NativeCoreRuntime::pinned(Arc::new(snapshot), NativeCoreSessionState::default())
}

fn blocking_runtime() -> NativeCoreRuntime {
    let mut profile = RuntimeProfile::new("udp-blocking");
    profile.rules = vec![RouteRule {
        kind: RuleKind::Match,
        payload: None,
        outbound: "Blocking",
        no_resolve: false,
    }]
    .into();
    let mut snapshot = RuntimeSnapshot::compile(
        &profile,
        NativeCoreEgressConfig::default(),
        NativeCoreCaptureConfig::default(),
        None,
        crate::policy_group::GroupStateTable::default(),
    );
    snapshot.insert_outbound_for_test("Blocking", Arc::new(BlockingDatagramConnector));
    NativeCoreRuntime::pinned(Arc::new(snapshot), NativeCoreSessionState::default())
}

#[tokio::test]
async fn remote_scoped_udp_target_is_rejected_before_transport_creation() {
    let connects = Arc::new(AtomicUsize::new(0));
    let runtime = counting_runtime(Arc::clone(&connects));
    for host in ["fe80::1%7", "fe80::1%test-interface"] {
        let mut datagram = udp_datagram("127.0.0.1:54120".parse().unwrap(), "scoped-remote");
        datagram.target.host = host.into();
        let error = send_udp_flow_datagram(&runtime, datagram)
            .await
            .unwrap_err();
        assert!(error.contains("requires a DIRECT outbound"), "{error}");
    }
    assert_eq!(connects.load(AtomicOrdering::Relaxed), 0);
    assert_eq!(runtime.udp_sessions().len(), 0);
    assert_eq!(runtime.udp_sessions().session_socket_count(), 0);
}

#[tokio::test]
async fn remote_udp_eim_revalidates_each_target_without_replacing_valid_transport() {
    let connects = Arc::new(AtomicUsize::new(0));
    let runtime = counting_runtime(Arc::clone(&connects));
    let datagram = udp_datagram("127.0.0.1:54121".parse().unwrap(), "remote-eim");
    assert!(
        send_udp_flow_datagram(&runtime, datagram.clone())
            .await
            .unwrap()
            .enqueued
    );
    tokio::time::timeout(Duration::from_secs(1), async {
        while connects.load(AtomicOrdering::Relaxed) != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let mut scoped = datagram.clone();
    scoped.target.host = "fe80::1%7".into();
    let error = send_udp_flow_datagram(&runtime, scoped).await.unwrap_err();
    assert!(error.contains("requires a DIRECT outbound"), "{error}");
    assert_eq!(
        runtime.udp_sessions().snapshot_for_test()[0].packets_sent,
        1
    );
    assert!(
        send_udp_flow_datagram(&runtime, datagram)
            .await
            .unwrap()
            .enqueued
    );
    assert_eq!(connects.load(AtomicOrdering::Relaxed), 1);
    assert_eq!(
        runtime.udp_sessions().snapshot_for_test()[0].packets_sent,
        2
    );
    close_udp_sessions(&runtime);
}

#[tokio::test]
async fn concurrent_admission_for_one_key_spawns_one_actor() {
    let connects = Arc::new(AtomicUsize::new(0));
    let runtime = counting_runtime(Arc::clone(&connects));
    let mut sends = tokio::task::JoinSet::new();
    for index in 0..32_u8 {
        let runtime = runtime.clone();
        sends.spawn(async move {
            send_udp_flow_datagram(
                &runtime,
                UdpDatagram {
                    flow_id: Some("shared-flow".into()),
                    pump_queue: None,
                    inbound: "tun",
                    user: None,
                    sub_session: None,
                    source: SocketAddr::from((Ipv4Addr::LOCALHOST, 54_000)),
                    target: ConnectTarget {
                        host: "203.0.113.9".into(),
                        port: 4_500,
                    },
                    payload: vec![index],
                    process_name: None,
                    process_path: None,
                },
            )
            .await
        });
    }
    while let Some(result) = sends.join_next().await {
        assert!(
            result
                .expect("send task joins")
                .expect("send succeeds")
                .enqueued
        );
    }
    for _ in 0..100 {
        if connects.load(AtomicOrdering::Relaxed) == 1 {
            break;
        }
        tokio::task::yield_now().await;
    }

    assert_eq!(connects.load(AtomicOrdering::Relaxed), 1);
    assert_eq!(runtime.udp_sessions().session_socket_count(), 1);
    assert_eq!(runtime.udp_sessions().len(), 1);
}

#[tokio::test]
async fn mailbox_full_counts_a_drop_without_counting_a_send() {
    let runtime = blocking_runtime();
    let mut enqueued = 0_u64;
    let mut dropped = 0_u64;
    for index in 0..(UDP_SEND_MAILBOX as u64 + 16) {
        let outcome = send_udp_flow_datagram(
            &runtime,
            UdpDatagram {
                flow_id: Some("blocked-mailbox".into()),
                pump_queue: None,
                inbound: "tun",
                user: None,
                sub_session: None,
                source: SocketAddr::from((Ipv4Addr::LOCALHOST, 54_005)),
                target: ConnectTarget {
                    host: "203.0.113.9".into(),
                    port: 4_500,
                },
                payload: index.to_be_bytes().to_vec(),
                process_name: None,
                process_path: None,
            },
        )
        .await
        .expect("mailbox pressure send returns a report");
        if outcome.enqueued {
            enqueued += 1;
        } else {
            dropped += 1;
        }
        tokio::task::yield_now().await;
    }
    assert!(dropped > 0, "blocking sender must fill the mailbox");
    assert_eq!(runtime.udp_sessions().send_drops(), dropped);
    let session = runtime
        .udp_sessions()
        .sessions_snapshot()
        .into_iter()
        .next()
        .expect("session stats exist");
    assert_eq!(session.packets_sent, enqueued);
    assert_eq!(session.bytes_sent, enqueued * 8);
}

#[tokio::test]
async fn finished_actor_keeps_buffered_response_through_idle_sweep() {
    let runtime = NativeCoreRuntime::compile(&self_test_profile());
    let datagram = udp_datagram(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 54_001)),
        "finished-flow",
    );
    let route = runtime.route(&udp_route_input(&datagram));
    let (socket, response_tx) = scripted_session_socket(runtime.udp_sessions(), &datagram);
    runtime
        .udp_sessions()
        .store_session_socket(&datagram, &route, Arc::clone(&socket), now_unix());
    runtime.udp_sessions().record_sent(
        &datagram,
        &route,
        &socket,
        datagram.payload.len(),
        now_unix(),
    );
    response_tx
        .send(b"buffered-after-finish".to_vec())
        .await
        .expect("queue response");
    drop(response_tx);
    for _ in 0..100 {
        if !socket.accepts_sends() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(!socket.accepts_sends());

    assert_eq!(runtime.udp_sessions().sweep_idle(now_unix()), 0);
    assert_eq!(runtime.udp_sessions().session_socket_count(), 1);
    let responses = drain_flow_responses(&runtime, 1).await;
    assert_eq!(responses[0].payload, b"buffered-after-finish");
}

#[tokio::test]
async fn replacement_drains_the_finished_actor_before_retiring_it() {
    let runtime = counting_runtime(Arc::new(AtomicUsize::new(0)));
    let datagram = UdpDatagram {
        flow_id: Some("replacement-flow".into()),
        pump_queue: None,
        inbound: "tun",
        user: None,
        sub_session: None,
        source: SocketAddr::from((Ipv4Addr::LOCALHOST, 54_004)),
        target: ConnectTarget {
            host: "203.0.113.9".into(),
            port: 4_500,
        },
        payload: b"replacement-send".to_vec(),
        process_name: None,
        process_path: None,
    };
    let route = runtime.route(&udp_route_input(&datagram));
    let (old_socket, response_tx) = scripted_session_socket(runtime.udp_sessions(), &datagram);
    runtime.udp_sessions().store_session_socket(
        &datagram,
        &route,
        Arc::clone(&old_socket),
        now_unix(),
    );
    runtime.udp_sessions().record_sent(
        &datagram,
        &route,
        &old_socket,
        datagram.payload.len(),
        now_unix(),
    );
    response_tx
        .send(b"retired-response".to_vec())
        .await
        .expect("queue retired response");
    drop(response_tx);
    for _ in 0..100 {
        if !old_socket.accepts_sends() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(!old_socket.accepts_sends());

    let send = send_udp_flow_datagram(&runtime, datagram)
        .await
        .expect("fresh generation sends");
    assert!(send.enqueued);
    assert_eq!(runtime.udp_sessions().session_socket_count(), 2);
    let responses = drain_flow_responses(&runtime, 1).await;
    assert_eq!(responses[0].payload, b"retired-response");
    assert_eq!(runtime.udp_sessions().session_socket_count(), 1);
}

#[tokio::test]
async fn authenticated_faces_with_the_same_user_drain_only_their_own_flows() {
    let runtime = NativeCoreRuntime::compile(&self_test_profile());
    let user = Some(Arc::<str>::from("alice"));
    let source = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 55_000));
    let route = direct_route();
    let mut hubs = Vec::new();
    let mut response_txs = Vec::new();
    for (face_id, payload) in [(1_u64, b"face-one".as_slice()), (2, b"face-two")] {
        let hub = ReadyHub::default();
        let datagram = UdpDatagram {
            flow_id: Some(format!("udp-face/{face_id}/{source}")),
            pump_queue: None,
            inbound: "udp-associate",
            user: user.clone(),
            sub_session: None,
            source,
            target: ConnectTarget {
                host: "192.0.2.1".into(),
                port: 9,
            },
            payload: b"request".to_vec(),
            process_name: None,
            process_path: None,
        };
        let (response_tx, responses) = mpsc::channel(16);
        let socket = UdpSessionSocket::spawn(
            "DIRECT",
            true,
            runtime.udp_sessions().socket_owner(
                &super::udp_session_key(&datagram),
                datagram.flow_id.clone(),
                UdpConsumer::Dedicated(hub.clone()),
            ),
            EgressRuntime::default(),
            &tokio_util::task::TaskTracker::new(),
            Arc::default(),
            crate::policy_group::GroupStateTable::default(),
            Arc::default(),
            None,
            Arc::new(tokio::sync::Semaphore::new(1))
                .try_acquire_owned()
                .unwrap(),
            std::future::ready(Ok(OutboundDatagramTransport {
                sender: Box::new(SilentDatagramSender),
                receiver: Box::new(ScriptedDatagramReceiver { responses }),
            })),
        );
        runtime.udp_sessions().store_session_socket(
            &datagram,
            &route,
            Arc::clone(&socket),
            now_unix(),
        );
        runtime.udp_sessions().record_sent(
            &datagram,
            &route,
            &socket,
            datagram.payload.len(),
            now_unix(),
        );
        response_tx
            .send(payload.to_vec())
            .await
            .expect("queue face response");
        hubs.push(hub);
        response_txs.push(response_tx);
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(runtime.udp_sessions().len(), 2);

    let cancel = tokio_util::sync::CancellationToken::new();
    let first = timeout(
        Duration::from_secs(1),
        drain_udp_hub_responses(runtime.udp_sessions(), &hubs[0], 16, &cancel),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].payload, b"face-one");
    let second = timeout(
        Duration::from_secs(1),
        drain_udp_hub_responses(runtime.udp_sessions(), &hubs[1], 16, &cancel),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].payload, b"face-two");
    drop(response_txs);
}

/// A reply on a dedicated face hub lists only on that face's hub, never on
/// another face's hub or a capture pump hub.
#[tokio::test]
async fn a_reply_lists_where_its_own_users_drain_looks() {
    let runtime = NativeCoreRuntime::compile(&self_test_profile());
    let table = runtime.udp_sessions();
    let route = direct_route();
    let mut hubs = Vec::new();
    let mut response_txs = Vec::new();
    for (name, port) in [("alice", 55_000_u16), ("bob", 55_001)] {
        let hub = ReadyHub::default();
        let user = Some(Arc::<str>::from(name));
        let source = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), port));
        let datagram = UdpDatagram {
            flow_id: Some(format!("udp-face/1/{source}")),
            pump_queue: None,
            inbound: "udp-associate",
            user,
            sub_session: None,
            source,
            target: ConnectTarget {
                host: "192.0.2.1".into(),
                port: 9,
            },
            payload: b"request".to_vec(),
            process_name: None,
            process_path: None,
        };
        let (response_tx, responses) = mpsc::channel(16);
        let socket = UdpSessionSocket::spawn(
            "DIRECT",
            true,
            table.socket_owner(
                &super::udp_session_key(&datagram),
                datagram.flow_id.clone(),
                UdpConsumer::Dedicated(hub.clone()),
            ),
            EgressRuntime::default(),
            &tokio_util::task::TaskTracker::new(),
            Arc::default(),
            crate::policy_group::GroupStateTable::default(),
            Arc::default(),
            None,
            Arc::new(tokio::sync::Semaphore::new(1))
                .try_acquire_owned()
                .unwrap(),
            std::future::ready(Ok(OutboundDatagramTransport {
                sender: Box::new(SilentDatagramSender),
                receiver: Box::new(ScriptedDatagramReceiver { responses }),
            })),
        );
        table.store_session_socket(&datagram, &route, Arc::clone(&socket), now_unix());
        table.record_sent(
            &datagram,
            &route,
            &socket,
            datagram.payload.len(),
            now_unix(),
        );
        response_tx
            .send(b"reply".to_vec())
            .await
            .expect("queue a reply");
        hubs.push((name, hub));
        response_txs.push(response_tx);
    }
    tokio::time::sleep(Duration::from_millis(20)).await;

    let listed = |hub: &ReadyHub| hub.len();
    for (name, hub) in &hubs {
        assert_eq!(listed(hub), 1, "{name}'s reply waits on its own hub");
    }
    assert_eq!(
        listed(&table.pump_hub(0)),
        0,
        "a dedicated face reply never lists on a capture pump hub"
    );
    drop(response_txs);
}

/// A socket whose peer is gone: every datagram sent to it comes back as
/// an ICMP error, which the platform hands over on the next read. It
/// reports `errors` of them before falling quiet.
struct FailingPumpIo {
    left: std::sync::atomic::AtomicUsize,
}

impl crate::outbound::PumpDatagrams for FailingPumpIo {
    fn try_send(&self, _to: &crate::outbound::PumpTo, _payload: &[u8]) -> std::io::Result<()> {
        Ok(())
    }

    fn hand_reads_to(&self, _waker: std::task::Waker) {}

    fn try_recv(
        &self,
        _buffer: &mut [u8],
    ) -> std::io::Result<(usize, crate::outbound::PumpFrom, usize)> {
        if self
            .left
            .try_update(Ordering::AcqRel, Ordering::Acquire, |left| {
                left.checked_sub(1)
            })
            .is_err()
        {
            return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
        }
        Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused))
    }
}

/// What waited for a name that never resolved is counted: those
/// datagrams were taken from a client that will never see them sent, and
/// a preparation that fails drops them.
#[tokio::test]
async fn datagrams_that_waited_for_a_name_count_when_it_fails_to_resolve() {
    let runtime = NativeCoreRuntime::compile(&self_test_profile());
    let table = runtime.udp_sessions();
    let key = UdpSessionKey {
        user: None,
        face_flow: None,
        sub_session: None,
        source: SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 55_000)),
    };
    let identity = AssociationKey::for_target(
        &ConnectTarget {
            host: "198.18.0.7".into(),
            port: 443,
        },
        &ConnectTarget {
            host: "name.example".into(),
            port: 443,
        },
    );
    let target = ConnectTarget {
        host: "name.example".into(),
        port: 443,
    };
    let waiting = 3;
    {
        let mut state = table.state.lock().expect("UDP sessions mutex");
        let entry = state.entry_for(
            &key,
            &table.live_entries,
            &table.user_traffic,
            |user_traffic| UdpSessionEntry::new(udp_session(key.clone(), now_unix()), user_traffic),
        );
        entry.identities.insert(
            identity.clone(),
            Identity {
                route: direct_route(),
                outbound: "DIRECT".into(),
                used_seq: 0,
                lease: IdentityOwnerLease::new(now_unix()),
                state: IdentityState::Preparing(Preparation {
                    id: 1,
                    pending: (0..waiting)
                        .map(|_| (target.clone(), b"waiting".to_vec()))
                        .collect(),
                    pending_bytes: waiting * b"waiting".len(),
                    budget: None,
                    slot: None,
                    task: None,
                }),
            },
        );
    }

    let before = table.send_drops();
    PreparationTask {
        key: key.clone(),
        identity,
        id: 1,
        target,
        resolver: Arc::new(target::TargetResolver::new(runtime.clone(), true, "DIRECT")),
        flow_id: None,
        consumer: UdpConsumer::Dedicated(ReadyHub::new()),
    }
    .attach(
        &runtime,
        Err(PreparationFailure::Failed(
            crate::outbound::OutboundError::new(
                crate::outbound::OutboundStage::TargetResolve,
                "no answer for the name",
            ),
        )),
    );

    assert_eq!(
        table.send_drops() - before,
        waiting as u64,
        "each datagram that waited for the name is a loss"
    );
}

/// A transport that takes `takes` datagrams of a train and then has no
/// room, which is what a full socket buffer does mid-train.
struct PartialTrainPumpIo {
    takes: std::sync::atomic::AtomicUsize,
}

impl crate::outbound::PumpDatagrams for PartialTrainPumpIo {
    fn try_send(&self, _to: &crate::outbound::PumpTo, _payload: &[u8]) -> std::io::Result<()> {
        if self
            .takes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |left| {
                left.checked_sub(1)
            })
            .is_err()
        {
            return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
        }
        Ok(())
    }

    fn hand_reads_to(&self, _waker: std::task::Waker) {}

    fn try_recv(
        &self,
        _buffer: &mut [u8],
    ) -> std::io::Result<(usize, crate::outbound::PumpFrom, usize)> {
        Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
    }
}

/// A train the transport takes only part of loses the rest, and the
/// count says so: the send reports what it sent, and the difference is
/// as much a loss as the datagram a full socket buffer refuses.
#[tokio::test]
async fn a_train_the_transport_half_takes_counts_what_it_left() {
    let runtime = NativeCoreRuntime::compile(&self_test_profile());
    let table = runtime.udp_sessions();
    let datagram = udp_datagram(
        SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 55_000)),
        "pump-flow-with-a-half-taken-train",
    );
    let (socket, _response_tx) = scripted_session_socket(table, &datagram);
    assert!(
        socket
            .pump_io
            .set(Arc::new(PartialTrainPumpIo {
                takes: std::sync::atomic::AtomicUsize::new(2),
            }) as Arc<dyn crate::outbound::PumpDatagrams>)
            .is_ok(),
        "the socket hands its sends to the pump"
    );
    let send = PumpUdpSend {
        socket: Arc::downgrade(&socket),
        lease: IdentityLease::new(now_unix()),
        to: PumpTo::Addr(SocketAddr::from((Ipv4Addr::new(203, 0, 113, 9), 443))),
        target: ConnectTarget {
            host: "203.0.113.9".into(),
            port: 443,
        },
        direct: true,
        group: None,
    };

    let segment = 1200;
    let before = table.send_drops();
    let outcome = send.send_train(table, &vec![b'u'; segment * 5], segment);

    assert!(matches!(outcome, PumpSend::Sent), "two of five went");
    assert_eq!(
        table.send_drops() - before,
        3,
        "the three the transport had no room for are losses"
    );
}

/// A socket whose platform hands over the datagrams that arrived
/// together as one read ([`PumpFrom`] of `length` bytes in `segment`
/// sized datagrams), once.
struct CoalescedPumpIo {
    length: usize,
    segment: usize,
    read: AtomicBool,
}

impl crate::outbound::PumpDatagrams for CoalescedPumpIo {
    fn try_send(&self, _to: &crate::outbound::PumpTo, _payload: &[u8]) -> std::io::Result<()> {
        Ok(())
    }

    fn hand_reads_to(&self, _waker: std::task::Waker) {}

    fn try_recv(
        &self,
        buffer: &mut [u8],
    ) -> std::io::Result<(usize, crate::outbound::PumpFrom, usize)> {
        if self.read.swap(true, Ordering::AcqRel) {
            return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
        }
        assert!(
            self.length <= buffer.len(),
            "the read fits the pump's buffer"
        );
        buffer[..self.length].fill(b'u');
        Ok((
            self.length,
            crate::outbound::PumpFrom::Addr(SocketAddr::from((Ipv4Addr::new(203, 0, 113, 9), 443))),
            self.segment,
        ))
    }
}

/// A coalesced read stays within the MTU-sized places the output queue keeps
/// for one datagram at every MTU, so the queue never refuses part of the read.
#[tokio::test]
async fn a_coalesced_read_becomes_trains_the_output_queue_can_take() {
    for (mtu, segment, datagrams) in [(1500, 100, 95), (65535, 1200, 54)] {
        let frames = crate::packet::datagram_frames(mtu);
        let runtime = NativeCoreRuntime::compile(&self_test_profile());
        let table = runtime.udp_sessions();
        let datagram = udp_datagram(
            SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 55_000)),
            "pump-flow-with-a-coalesced-read",
        );
        let (socket, _response_tx) = scripted_session_socket(table, &datagram);
        assert!(
            socket
                .pump_io
                .set(Arc::new(CoalescedPumpIo {
                    length: segment * datagrams,
                    segment,
                    read: AtomicBool::new(false),
                })
                    as Arc<dyn crate::outbound::PumpDatagrams>)
                .is_ok(),
            "the socket hands its reads to the pump"
        );

        let mut out = Vec::new();
        socket.read_pump_io(PUMP_READ_QUANTUM, Some(mtu), &mut out);

        let mut carried = 0;
        let mut places = 0;
        for (reply, _) in &out {
            match reply {
                UdpReply::Train(train) => {
                    carried += train.payload.len().div_ceil(train.segment);
                    places += train.payload.len().div_ceil(mtu).max(1);
                }
                UdpReply::Packet(_) => {
                    carried += 1;
                    places += 1;
                }
                UdpReply::Response(..) => panic!("pump_io emits packets or trains"),
            }
        }
        assert!(
            places <= frames,
            "mtu={mtu}: {places} places exceeds the {frames} places the queue keeps for one datagram"
        );
        assert_eq!(
            carried,
            datagrams,
            "mtu={mtu}: every datagram of the read is carried, in {} replies",
            out.len()
        );
    }
}

/// A train's datagrams are written as they are, marked DF. A tunnel takes
/// 65535 bytes, but what it delivers may be forwarded over a 1500-byte link
/// (the computer's hotspot): datagrams larger than that go one by one, so
/// the output packetizes each for the link beyond the device.
#[tokio::test]
async fn datagrams_an_ethernet_link_does_not_carry_are_not_a_train() {
    const MTU: usize = 65535;
    for (segment, train) in [(1472, true), (1473, false)] {
        let runtime = NativeCoreRuntime::compile(&self_test_profile());
        let table = runtime.udp_sessions();
        let datagram = udp_datagram(
            SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 55_000)),
            "pump-flow-with-large-coalesced-datagrams",
        );
        let (socket, _response_tx) = scripted_session_socket(table, &datagram);
        assert!(
            socket
                .pump_io
                .set(Arc::new(CoalescedPumpIo {
                    length: segment * 2,
                    segment,
                    read: AtomicBool::new(false),
                })
                    as Arc<dyn crate::outbound::PumpDatagrams>)
                .is_ok(),
            "the socket hands its reads to the pump"
        );

        let mut out = Vec::new();
        socket.read_pump_io(PUMP_READ_QUANTUM, Some(MTU), &mut out);

        if train {
            assert_eq!(out.len(), 1, "{segment}-byte datagrams are one train");
            assert!(matches!(out[0].0, UdpReply::Train(_)));
        } else {
            assert_eq!(out.len(), 2, "{segment}-byte datagrams go one by one");
            for (reply, length) in &out {
                let UdpReply::Packet(packet) = reply else {
                    panic!("a datagram larger than an Ethernet link is a packet");
                };
                assert_eq!(*length, segment);
                assert_eq!(packet.len(), 28 + segment);
            }
        }
    }
}

#[tokio::test]
async fn a_gro_read_on_a_65535_mtu_tunnel_stays_one_train_and_counts_all_datagrams() {
    const MTU: usize = 65535;
    const SEGMENT: usize = 1200;
    const DATAGRAMS: usize = 44;

    let runtime = NativeCoreRuntime::compile(&self_test_profile());
    let table = runtime.udp_sessions();
    let route = direct_route();
    let mut datagram = udp_datagram(
        SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 55_010)),
        "gro-65535-mtu",
    );
    datagram.pump_queue = Some(0);
    let (socket, _response_tx) = scripted_session_socket(table, &datagram);
    table.store_session_socket(&datagram, &route, Arc::clone(&socket), now_unix());
    table.record_sent(
        &datagram,
        &route,
        &socket,
        datagram.payload.len(),
        now_unix(),
    );
    assert!(socket
        .pump_io
        .set(Arc::new(CoalescedPumpIo {
            length: SEGMENT * DATAGRAMS,
            segment: SEGMENT,
            read: AtomicBool::new(false),
        }) as Arc<dyn crate::outbound::PumpDatagrams>)
        .is_ok());
    socket.ready.raise();

    let replies = drain_pump_replies(&runtime, 0, 64, Some(MTU)).await;
    assert_eq!(
        replies.trains.len(),
        1,
        "44 coalesced 1200-byte datagrams form one GSO train on a 65535-byte tunnel"
    );
    assert_eq!(replies.trains[0].payload.len(), SEGMENT * DATAGRAMS);
    assert!(replies.packets.is_empty());
    let stats = table
        .session_for_flow("gro-65535-mtu")
        .expect("session stats recorded");
    assert_eq!(
        stats.packets_received, DATAGRAMS as u64,
        "packets_received counts every datagram inside the train"
    );

    // A read that crosses the single-train IP/UDP length limit splits into a
    // maximal train plus a plain Packet for a trailing single datagram.
    let (socket2, _rx2) = scripted_session_socket(table, &datagram);
    assert!(socket2
        .pump_io
        .set(Arc::new(CoalescedPumpIo {
            length: 65535,
            segment: SEGMENT,
            read: AtomicBool::new(false),
        }) as Arc<dyn crate::outbound::PumpDatagrams>)
        .is_ok());
    let mut out = Vec::new();
    socket2.read_pump_io(PUMP_READ_QUANTUM, Some(MTU), &mut out);
    assert_eq!(out.len(), 2);
    assert!(matches!(out[0].0, UdpReply::Train(_)));
    assert_eq!(out[0].1, 54 * SEGMENT);
    assert!(matches!(out[1].0, UdpReply::Packet(_)));
    assert_eq!(out[1].1, 65535 - 54 * SEGMENT);
}

/// The read quantum bounds a turn's work, and an error a socket reports
/// is work: a peer that is gone answers every datagram with an ICMP
/// error, and a socket handing those over as fast as the pump takes them
/// would otherwise hold the pump for as long as they kept coming.
#[tokio::test]
async fn a_socket_reporting_errors_gives_the_pump_its_turn_back() {
    let runtime = NativeCoreRuntime::compile(&self_test_profile());
    let table = runtime.udp_sessions();
    let datagram = udp_datagram(
        SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 55_000)),
        "pump-flow-with-a-dead-peer",
    );
    let (socket, _response_tx) = scripted_session_socket(table, &datagram);
    let errors = Arc::new(FailingPumpIo {
        left: std::sync::atomic::AtomicUsize::new(4 * PUMP_READ_QUANTUM),
    });
    assert!(
        socket
            .pump_io
            .set(Arc::clone(&errors) as Arc<dyn crate::outbound::PumpDatagrams>)
            .is_ok(),
        "the socket hands its reads to the pump"
    );

    let mut out = Vec::new();
    assert!(
        !socket.read_pump_io(PUMP_READ_QUANTUM, None, &mut out),
        "the socket is not empty, so the pump comes back to it"
    );
    assert!(out.is_empty(), "an error is not a reply");
    assert!(
        errors.left.load(Ordering::Acquire) > 0,
        "the turn ended with errors still waiting, instead of draining them all"
    );
}

/// A capture that reopens with fewer queues than the one before it
/// leaves sockets listed on hubs no pump looks at any more. The first
/// queue's pump takes what is there, so a client still sending hears
/// back instead of waiting out its session.
#[tokio::test]
async fn the_first_pump_takes_the_replies_of_a_queue_the_capture_dropped() {
    let runtime = NativeCoreRuntime::compile(&self_test_profile());
    let table = runtime.udp_sessions();
    let route = direct_route();
    // A captured flow the old capture gave to its fourth queue.
    let mut datagram = udp_datagram(
        SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 55_000)),
        "pump-flow-on-a-dropped-queue",
    );
    datagram.pump_queue = Some(3);
    let (socket, response_tx) = scripted_session_socket(table, &datagram);
    table.store_session_socket(&datagram, &route, Arc::clone(&socket), now_unix());
    table.record_sent(
        &datagram,
        &route,
        &socket,
        datagram.payload.len(),
        now_unix(),
    );
    response_tx
        .send(b"reply".to_vec())
        .await
        .expect("queue a reply");
    // This capture has one queue, so nothing serves the fourth's hub.
    // Wait until the first reply is queued on hub 3 before shrinking so
    // `note_capture_queues(1)` wakes queue 0 for the already-queued reply.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let primary_notify = table.pump_notify_handle(0);
    let pre_queued = primary_notify.notified();
    tokio::pin!(pre_queued);
    pre_queued.as_mut().enable();
    table.note_capture_queues(1);
    tokio::time::timeout(Duration::from_secs(2), pre_queued)
        .await
        .expect("shrinking queues wakes queue 0 for replies already queued on dropped hubs");

    let replies = drain_pump_replies(&runtime, 0, 16, None).await;
    assert_eq!(
        replies.responses.len(),
        1,
        "the first queue's pump took the reply left on the dropped queue's hub"
    );

    // Later replies on the dropped queue's socket must wake queue 0's pump.
    // Consume any leftover stored permit so `woken` truly waits for reply #2.
    let _ = tokio::time::timeout(Duration::from_millis(1), primary_notify.notified()).await;
    let woken = primary_notify.notified();
    tokio::pin!(woken);
    woken.as_mut().enable();
    response_tx
        .send(b"second-reply".to_vec())
        .await
        .expect("queue a second reply");
    tokio::time::timeout(Duration::from_secs(2), woken)
        .await
        .expect("a reply on a dropped queue wakes queue 0's pump");
    let replies = drain_pump_replies(&runtime, 0, 16, None).await;
    assert_eq!(replies.responses.len(), 1);
    assert_eq!(replies.responses[0].payload, b"second-reply");

    // Reopening with 4 queues gives queue 3 its own Notify back.
    table.note_capture_queues(4);
    assert!(!Arc::ptr_eq(
        &table.pump_notify_handle(0),
        &table.pump_notify_handle(3)
    ));
    drop(response_tx);
}

#[tokio::test]
async fn response_drain_round_robins_busy_flows() {
    let runtime = NativeCoreRuntime::compile(&self_test_profile());
    let route = direct_route();
    let mut response_txs = Vec::new();
    for (port, flow_id, byte) in [(55_001, "fair-flow-a", b'a'), (55_002, "fair-flow-b", b'b')] {
        let datagram = udp_datagram(SocketAddr::from((Ipv4Addr::LOCALHOST, port)), flow_id);
        let (socket, response_tx) = scripted_session_socket(runtime.udp_sessions(), &datagram);
        runtime.udp_sessions().store_session_socket(
            &datagram,
            &route,
            Arc::clone(&socket),
            now_unix(),
        );
        runtime.udp_sessions().record_sent(
            &datagram,
            &route,
            &socket,
            datagram.payload.len(),
            now_unix(),
        );
        for _ in 0..4 {
            response_tx
                .send(vec![byte])
                .await
                .expect("queue fair response");
        }
        response_txs.push(response_tx);
    }
    tokio::time::sleep(Duration::from_millis(20)).await;

    let mut flow_ids = drain_pending_udp_flow_responses(&runtime, 2, Duration::from_secs(1))
        .await
        .into_iter()
        .map(|response| response.flow_id)
        .collect::<Vec<_>>();
    flow_ids.sort();
    assert_eq!(flow_ids, vec!["fair-flow-a", "fair-flow-b"]);
    drop(response_txs);
}

#[tokio::test]
async fn flow_ids_are_trimmed_consistently_for_send_snapshot_and_close() {
    let runtime = counting_runtime(Arc::new(AtomicUsize::new(0)));
    let mut datagram = udp_datagram(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 55_003)),
        "trimmed-flow",
    );
    datagram.flow_id = Some("  trimmed-flow  ".into());
    let report = send_udp_flow_datagram(&runtime, datagram)
        .await
        .expect("trimmed flow sends");
    assert!(report.enqueued);
    assert_eq!(
        runtime.udp_sessions().sessions_snapshot()[0]
            .flow_id
            .as_deref(),
        Some("trimmed-flow")
    );
    assert_eq!(
        close_udp_flow_sessions(&runtime, "  trimmed-flow  ").expect("trimmed close succeeds"),
        1
    );
}

#[tokio::test]
async fn live_source_cannot_change_flow_identity() {
    let runtime = counting_runtime(Arc::new(AtomicUsize::new(0)));
    let source = SocketAddr::from((Ipv4Addr::LOCALHOST, 54_002));
    let first = send_udp_flow_datagram(
        &runtime,
        UdpDatagram {
            flow_id: Some("first-flow".into()),
            pump_queue: None,
            inbound: "tun",
            user: None,
            sub_session: None,
            source,
            target: ConnectTarget {
                host: "203.0.113.9".into(),
                port: 4_500,
            },
            payload: b"first".to_vec(),
            process_name: None,
            process_path: None,
        },
    )
    .await
    .expect("first flow sends");
    assert!(first.enqueued);

    let error = send_udp_flow_datagram(
        &runtime,
        UdpDatagram {
            flow_id: Some("second-flow".into()),
            pump_queue: None,
            inbound: "tun",
            user: None,
            sub_session: None,
            source,
            target: ConnectTarget {
                host: "203.0.113.9".into(),
                port: 4_500,
            },
            payload: b"second".to_vec(),
            process_name: None,
            process_path: None,
        },
    )
    .await
    .expect_err("live source keeps its original flow id");
    assert!(error.contains("already owned by flow"), "{error}");
}

#[tokio::test]
async fn closed_table_rejects_admission() {
    let runtime = counting_runtime(Arc::new(AtomicUsize::new(0)));
    runtime.udp_sessions().close();
    let error = send_udp_flow_datagram(
        &runtime,
        udp_datagram(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 54_003)),
            "closed-flow",
        ),
    )
    .await
    .expect_err("closed table rejects new actors");
    assert!(error.contains("closed"), "{error}");
    assert_eq!(runtime.udp_sessions().len(), 0);
}

#[tokio::test]
async fn connect_failure_recycles_the_session_actor() {
    let table = UdpSessionTable::default();
    let datagram = udp_datagram(SocketAddr::from((Ipv4Addr::LOCALHOST, 54_101)), "failing");
    let socket = UdpSessionSocket::spawn(
        "DIRECT",
        true,
        table.socket_owner(
            &super::udp_session_key(&datagram),
            datagram.flow_id.clone(),
            datagram.pump_queue,
        ),
        EgressRuntime::default(),
        &tokio_util::task::TaskTracker::new(),
        Arc::default(),
        crate::policy_group::GroupStateTable::default(),
        Arc::default(),
        None,
        Arc::new(tokio::sync::Semaphore::new(1))
            .try_acquire_owned()
            .unwrap(),
        std::future::ready(Err::<OutboundDatagramTransport, _>(
            crate::outbound::OutboundError::new(
                crate::outbound::OutboundStage::HopConnect,
                "scripted connect failure",
            ),
        )),
    );

    let _ = socket.send_nowait(
        ConnectTarget {
            host: "192.0.2.1".into(),
            port: 9,
        },
        b"never-sent".to_vec(),
    );

    // The failed actor refuses new sends, so lookups rebuild instead of
    // queueing datagrams into a dead session.
    for _ in 0..100 {
        if !socket.accepts_sends() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(!socket.accepts_sends());
}

#[tokio::test]
async fn stalled_socks_handshake_ends_only_transport() {
    use tokio::io::AsyncReadExt;
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let (waiting_tx, waiting_rx) = tokio::sync::oneshot::channel();
    let proxy = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut greeting = [0; 3];
        socket.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        waiting_tx.send(()).unwrap();
        let mut byte = [0];
        assert_eq!(socket.read(&mut byte).await.unwrap(), 0);
    });
    let mut profile = RuntimeProfile::new("udp-stalled-handshake");
    profile.proxies.push(crate::profile::ProxyNode::socks5(
        "stalled",
        "stalled",
        "127.0.0.1",
        port,
        crate::profile::Socks5NodeOptions {
            udp: true,
            ..Default::default()
        },
    ));
    profile.rules = profile
        .rules
        .iter()
        .chain([RouteRule {
            kind: RuleKind::Match,
            payload: None,
            outbound: "stalled",
            no_resolve: false,
        }])
        .collect();
    let core = crate::NativeCoreDevice::compile(&profile);
    let runtime = core.pinned_runtime();
    let mut datagram = udp_datagram("127.0.0.1:54123".parse().unwrap(), "stalled-flow");
    datagram.target = ConnectTarget {
        host: "192.0.2.1".into(),
        port: 443,
    };
    datagram.payload = vec![42; 1024];
    for _ in 0..8 {
        assert!(
            send_udp_flow_datagram(&runtime, datagram.clone())
                .await
                .unwrap()
                .enqueued
        );
    }
    timeout(Duration::from_secs(3), waiting_rx)
        .await
        .unwrap()
        .unwrap();
    tokio::time::pause();
    tokio::time::advance(actor::Budgets::default().dial + Duration::from_millis(1)).await;
    tokio::time::resume();
    timeout(Duration::from_secs(1), async {
        while core.state_audit().udp_transport.failures == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    assert!(
        runtime.udp_sessions().flow_session_count("stalled-flow") > 0,
        "a child transport failure cannot close its UDP flow"
    );
    let audit = core.state_audit();
    assert_eq!(audit.udp_transport.failures, 1);
    assert_eq!(
        audit.udp_transport.recent_failures[0].stage,
        UdpTransportStage::Dial
    );
    assert!(
        core.pinned_runtime()
            .group_state()
            .health_snapshot("stalled")
            .is_none(),
        "unclassified transport failure must not poison node health"
    );
    assert_eq!(audit.udp_sessions, 1);
    close_udp_flow_sessions(&runtime, "stalled-flow").unwrap();
    assert_eq!(core.state_audit().udp_sessions, 0);
    timeout(Duration::from_secs(3), proxy)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn native_core_relays_udp_direct_datagram() {
    let payload = b"udp-direct-poc";
    let target_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind UDP target");
    let target_addr = target_socket.local_addr().expect("target addr");
    let echo_task = tokio::spawn(async move { serve_one_udp_echo(target_socket).await });
    let source_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind source");
    let source_addr = source_socket.local_addr().expect("source addr");
    drop(source_socket);
    let profile = self_test_profile();
    let runtime = NativeCoreRuntime::compile(&profile);

    let outcome = send_udp_flow_datagram(
        &runtime,
        UdpDatagram {
            flow_id: Some("direct-flow-1".into()),
            pump_queue: None,
            inbound: "tun",
            user: None,
            sub_session: None,
            source: source_addr,
            target: ConnectTarget {
                host: target_addr.ip().to_string().into(),
                port: target_addr.port(),
            },
            payload: payload.to_vec(),
            process_name: Some("Google Chrome".into()),
            process_path: Some("/Applications/Google Chrome.app".into()),
        },
    )
    .await
    .expect("UDP direct send succeeds");
    assert!(outcome.enqueued);
    let responses = drain_flow_responses(&runtime, 1).await;
    let response = responses.first().expect("UDP direct response");

    let session = runtime
        .udp_sessions()
        .session_for_flow("direct-flow-1")
        .unwrap();
    assert_eq!(&*session.outbound, "DIRECT");
    assert_eq!(
        session.matched_rule.as_deref(),
        Some("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve")
    );
    assert_eq!(response.payload, payload);
    echo_task.await.expect("echo join").expect("echo completes");

    let sessions = runtime.udp_sessions().snapshot_for_test();
    assert_eq!(sessions.len(), 1);
    let session = sessions.first().expect("session recorded");
    assert_eq!(session.key.source, source_addr);
    assert_eq!(session.flow_id.as_deref(), Some("direct-flow-1"));
    assert_eq!(session.process_name.as_deref(), Some("Google Chrome"));
    assert_eq!(
        session.process_path.as_deref(),
        Some("/Applications/Google Chrome.app")
    );
    assert_eq!(&*session.outbound, "DIRECT");
    assert_eq!(
        session.matched_rule.as_deref(),
        Some("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve")
    );
    assert!(session.created_at_unix <= session.updated_at_unix);
    assert_eq!(session.packets_sent, 1);
    assert_eq!(session.packets_received, 1);
    assert_eq!(session.bytes_sent, payload.len() as u64);
    assert_eq!(session.bytes_received, payload.len() as u64);
    // The device's volume counts the same datagrams.
    assert_eq!(
        runtime.udp_sessions().volume.volume(),
        crate::TrafficVolume {
            upload_bytes: payload.len() as u64,
            download_bytes: payload.len() as u64,
        }
    );
}

#[tokio::test]
async fn late_udp_response_keeps_session_and_reaches_flow_drain() {
    let payload = b"late-response-request";
    let late_response = b"late-response-answer";
    let target_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind UDP target");
    let target_addr = target_socket.local_addr().expect("target addr");
    let responder = tokio::spawn(async move {
        let mut buffer = [0_u8; 128];
        let (_read, peer) = target_socket
            .recv_from(&mut buffer)
            .await
            .expect("late target receives datagram");
        // Answer well past the first-response budget so the relay outcome
        // must come back empty and the answer must travel via drain.
        tokio::time::sleep(Duration::from_millis(300)).await;
        target_socket
            .send_to(late_response, peer)
            .await
            .expect("late target answers");
    });
    let source_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 53211));
    let profile = self_test_profile();
    let runtime = NativeCoreRuntime::compile(&profile);

    let outcome = send_udp_flow_datagram(
        &runtime,
        UdpDatagram {
            flow_id: Some("late-flow".into()),
            pump_queue: None,
            inbound: "tun",
            user: None,
            sub_session: None,
            source: source_addr,
            target: ConnectTarget {
                host: target_addr.ip().to_string().into(),
                port: target_addr.port(),
            },
            payload: payload.to_vec(),
            process_name: None,
            process_path: None,
        },
    )
    .await
    .expect("no-wait send succeeds");

    assert!(outcome.enqueued);
    assert_eq!(
        runtime.udp_sessions().session_socket_count(),
        1,
        "session socket must stay cached for late responses"
    );

    // The long-poll parks on the actors' notify and wakes when the late
    // answer lands, well before its own deadline.
    let drain_started = std::time::Instant::now();
    let drained = drain_pending_udp_flow_responses(&runtime, 32, Duration::from_secs(5)).await;
    responder.await.expect("late responder");

    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].payload, late_response);
    assert_eq!(drained[0].flow_id, "late-flow");
    assert!(
        drain_started.elapsed() < Duration::from_secs(2),
        "drain must wake on arrival, not on its deadline (elapsed {:?})",
        drain_started.elapsed()
    );
}

#[tokio::test]
async fn flow_send_never_waits_and_responses_arrive_via_drain() {
    let payload = b"nowait-request";
    let target_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind UDP target");
    let target_addr = target_socket.local_addr().expect("target addr");
    let responder = tokio::spawn(async move {
        let mut buffer = [0_u8; 128];
        let (read, peer) = target_socket
            .recv_from(&mut buffer)
            .await
            .expect("target receives datagram");
        // Answer slower than any inline budget: a blocking send path
        // would stall here, the no-wait path must not.
        tokio::time::sleep(Duration::from_millis(250)).await;
        target_socket
            .send_to(&buffer[..read], peer)
            .await
            .expect("target answers");
    });
    let profile = self_test_profile();
    let runtime = NativeCoreRuntime::compile(&profile);

    let send_started = std::time::Instant::now();
    let outcome = send_udp_flow_datagram(
        &runtime,
        UdpDatagram {
            flow_id: Some("nowait-flow".into()),
            pump_queue: None,
            inbound: "tun",
            user: None,
            sub_session: None,
            source: SocketAddr::from((Ipv4Addr::LOCALHOST, 53321)),
            target: ConnectTarget {
                host: target_addr.ip().to_string().into(),
                port: target_addr.port(),
            },
            payload: payload.to_vec(),
            process_name: None,
            process_path: None,
        },
    )
    .await
    .expect("no-wait send succeeds");

    assert!(outcome.enqueued);
    assert!(
        send_started.elapsed() < Duration::from_millis(100),
        "no-wait send must return before the upstream answers (elapsed {:?})",
        send_started.elapsed()
    );

    let drained = drain_pending_udp_flow_responses(&runtime, 32, Duration::from_secs(5)).await;
    responder.await.expect("responder");
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].flow_id, "nowait-flow");
    assert_eq!(drained[0].payload, payload);

    let sessions = runtime.udp_sessions().snapshot_for_test();
    assert_eq!(sessions.len(), 1);
    let session = sessions.first().expect("session recorded");
    assert_eq!(session.packets_sent, 1);
    assert_eq!(session.packets_received, 1);
}

#[tokio::test]
async fn flow_send_requires_a_flow_id() {
    let runtime = NativeCoreRuntime::compile(&self_test_profile());

    let error = send_udp_flow_datagram(
        &runtime,
        UdpDatagram {
            flow_id: None,
            pump_queue: None,
            inbound: "tun",
            user: None,
            sub_session: None,
            source: SocketAddr::from((Ipv4Addr::LOCALHOST, 53322)),
            target: ConnectTarget {
                host: Ipv4Addr::LOCALHOST.to_string().into(),
                port: 9,
            },
            payload: b"unowned".to_vec(),
            process_name: None,
            process_path: None,
        },
    )
    .await
    .expect_err("flow id is required");

    assert!(error.contains("flow id"), "{error}");
}

#[tokio::test]
async fn flow_sends_before_connect_completes_stay_ordered() {
    let target_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind UDP target");
    let target_addr = target_socket.local_addr().expect("target addr");
    let collector = tokio::spawn(async move {
        let mut received = Vec::new();
        let mut buffer = [0_u8; 128];
        for _ in 0..3 {
            let (read, _peer) = target_socket
                .recv_from(&mut buffer)
                .await
                .expect("target receives datagram");
            received.push(buffer[..read].to_vec());
        }
        received
    });
    let profile = self_test_profile();
    let runtime = NativeCoreRuntime::compile(&profile);

    // All three sends land in the mailbox before the actor's connect can
    // plausibly have finished; the actor flushes them in order.
    for payload in [b"first".as_slice(), b"second", b"third"] {
        let outcome = send_udp_flow_datagram(
            &runtime,
            UdpDatagram {
                flow_id: Some("ordered-flow".into()),
                pump_queue: None,
                inbound: "tun",
                user: None,
                sub_session: None,
                source: SocketAddr::from((Ipv4Addr::LOCALHOST, 53323)),
                target: ConnectTarget {
                    host: target_addr.ip().to_string().into(),
                    port: target_addr.port(),
                },
                payload: payload.to_vec(),
                process_name: None,
                process_path: None,
            },
        )
        .await
        .expect("no-wait send succeeds");
        assert!(outcome.enqueued);
    }

    let received = tokio::time::timeout(Duration::from_secs(5), collector)
        .await
        .expect("collector finishes")
        .expect("collector joins");
    assert_eq!(
        received,
        vec![b"first".to_vec(), b"second".to_vec(), b"third".to_vec()]
    );
    assert_eq!(
        runtime.udp_sessions().session_socket_count(),
        1,
        "one actor owns the whole ordered burst"
    );
}

#[tokio::test]
async fn native_core_reuses_direct_udp_socket_for_same_flow() {
    let first_payload = b"udp-direct-first";
    let second_payload = b"udp-direct-second";
    let target_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind UDP target");
    let target_addr = target_socket.local_addr().expect("target addr");
    let echo_task = tokio::spawn(async move {
        let mut peers = Vec::new();
        let mut payloads = Vec::new();
        for _ in 0..2 {
            let mut buffer = vec![0_u8; 65535];
            let (read, peer) = target_socket
                .recv_from(&mut buffer)
                .await
                .map_err(|error| error.to_string())?;
            buffer.truncate(read);
            target_socket
                .send_to(&buffer, peer)
                .await
                .map_err(|error| error.to_string())?;
            peers.push(peer);
            payloads.push(buffer);
        }
        Ok::<_, String>((peers, payloads))
    });
    let source_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 53123));
    let profile = self_test_profile();
    let runtime = NativeCoreRuntime::compile(&profile);

    for payload in [first_payload.as_slice(), second_payload.as_slice()] {
        let outcome = send_udp_flow_datagram(
            &runtime,
            UdpDatagram {
                flow_id: Some("reused-flow".into()),
                pump_queue: None,
                inbound: "tun",
                user: None,
                sub_session: None,
                source: source_addr,
                target: ConnectTarget {
                    host: target_addr.ip().to_string().into(),
                    port: target_addr.port(),
                },
                payload: payload.to_vec(),
                process_name: None,
                process_path: None,
            },
        )
        .await
        .expect("UDP direct send succeeds");
        assert!(outcome.enqueued);
    }

    let responses = drain_flow_responses(&runtime, 2).await;
    assert_eq!(responses.len(), 2);

    let (peers, payloads) = echo_task.await.expect("echo join").expect("echo completes");
    assert_eq!(
        payloads,
        vec![first_payload.to_vec(), second_payload.to_vec()]
    );
    assert_eq!(peers.len(), 2);
    assert_eq!(peers[0], peers[1]);
    assert_eq!(runtime.udp_sessions().session_socket_count_for_test(), 1);
    let sessions = runtime.udp_sessions().snapshot_for_test();
    let session = sessions.first().expect("session recorded");
    assert_eq!(session.packets_sent, 2);
    assert_eq!(session.packets_received, 2);
}

#[tokio::test]
async fn native_core_rejects_udp_by_rule() {
    let mut profile = RuntimeProfile::new("udp-reject");
    profile.rules = vec![RouteRule {
        kind: RuleKind::Match,
        payload: None,
        outbound: "REJECT",
        no_resolve: false,
    }]
    .into();
    let runtime = NativeCoreRuntime::compile(&profile);

    let result = send_udp_flow_datagram(
        &runtime,
        UdpDatagram {
            flow_id: Some("rejected-flow".into()),
            pump_queue: None,
            inbound: "tun",
            user: None,
            sub_session: None,
            source: SocketAddr::from((Ipv4Addr::LOCALHOST, 53123)),
            target: ConnectTarget {
                host: Ipv4Addr::LOCALHOST.to_string().into(),
                port: 9,
            },
            payload: b"blocked".to_vec(),
            process_name: None,
            process_path: None,
        },
    )
    .await;

    assert!(result
        .expect_err("UDP datagram should be rejected")
        .contains("rejected"));
    assert_eq!(runtime.udp_sessions().len(), 0);
}

/// The NE flow path hands the raw fake IP over (QUIC dials the fake-IP
/// answer directly); the reverse lookup must feed the domain into the
/// rule match, the session key, and the dial target.
#[tokio::test]
async fn flow_datagram_to_fake_ip_routes_and_dials_by_domain() {
    let mut profile = RuntimeProfile::new("udp-fake-ip");
    profile.dns.enabled = true;
    profile.dns.enhanced_mode = crate::dns::config::DnsMode::FakeIp;
    profile.rules = vec![
        RouteRule {
            kind: RuleKind::Domain,
            payload: Some("fake-quic.test"),
            outbound: "DIRECT",
            no_resolve: false,
        },
        RouteRule {
            kind: RuleKind::Match,
            payload: None,
            outbound: "REJECT",
            no_resolve: false,
        },
    ]
    .into();
    let runtime = NativeCoreRuntime::compile(&profile);
    let fake_ip = runtime
        .fake_dns()
        .allocate_ipv4("fake-quic.test")
        .expect("allocate fake IP");

    let outcome = send_udp_flow_datagram(
        &runtime,
        UdpDatagram {
            flow_id: Some("fake-ip-flow".into()),
            pump_queue: None,
            inbound: "tun",
            user: None,
            sub_session: None,
            source: SocketAddr::from((Ipv4Addr::LOCALHOST, 53400)),
            target: ConnectTarget {
                host: fake_ip.to_string().into(),
                port: 443,
            },
            payload: b"quic-initial".to_vec(),
            process_name: None,
            process_path: None,
        },
    )
    .await
    .expect("fake-IP flow datagram routes by domain");

    // Without the reverse lookup the datagram falls through to the
    // MATCH reject; the domain rule firing proves routing saw the domain.
    let session = runtime
        .udp_sessions()
        .session_for_flow("fake-ip-flow")
        .unwrap();
    assert_eq!(&*session.outbound, "DIRECT");
    assert_eq!(
        session.matched_rule.as_deref(),
        Some("DOMAIN,fake-quic.test,DIRECT")
    );
    assert!(outcome.enqueued);

    // The recorded session (and with it the dial target the actor was
    // spawned around) carries the domain, not the unroutable fake IP.
    let sessions = runtime.udp_sessions().snapshot_for_test();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].target.host, "fake-quic.test");
}

/// A fake-range IP with no live mapping (for example, minted by an
/// earlier capture session) must be refused: the match-all DIRECT rule
/// would otherwise dial the configured virtual address into the void.
#[tokio::test]
async fn stale_fake_ip_datagram_is_rejected_instead_of_dialed() {
    let mut profile = RuntimeProfile::new("udp-stale-fake");
    profile.dns.enabled = true;
    profile.dns.enhanced_mode = crate::dns::config::DnsMode::FakeIp;
    profile.rules = vec![RouteRule {
        kind: RuleKind::Match,
        payload: None,
        outbound: "DIRECT",
        no_resolve: false,
    }]
    .into();
    let runtime = NativeCoreRuntime::compile(&profile);

    // An unmapped pool address and the reserved tunnel-gateway slot are
    // both stale fake targets.
    for host in ["198.18.5.5", "198.18.0.1"] {
        let error = send_udp_flow_datagram(
            &runtime,
            UdpDatagram {
                flow_id: Some("stale-fake-flow".into()),
                pump_queue: None,
                inbound: "tun",
                user: None,
                sub_session: None,
                source: SocketAddr::from((Ipv4Addr::LOCALHOST, 53401)),
                target: ConnectTarget {
                    host: host.into(),
                    port: 443,
                },
                payload: b"doomed".to_vec(),
                process_name: None,
                process_path: None,
            },
        )
        .await
        .expect_err("stale fake target must be rejected");
        assert!(error.contains("stale fake IP"), "{error}");
    }

    assert_eq!(runtime.udp_sessions().len(), 0);
    assert_eq!(runtime.udp_sessions().session_socket_count(), 0);
}

/// A face drain is what sweeps while no capture is open: a host serving
/// only authenticated faces must not hold an idle session's place and
/// association slot until one of its clients happens to send.
#[tokio::test]
async fn a_face_drain_sweeps_the_idle_sessions_no_capture_would() {
    let runtime = NativeCoreRuntime::compile(&self_test_profile());
    let table = runtime.udp_sessions();
    let now = now_unix();
    table.insert_for_test(udp_session(
        udp_session_key(53_124),
        now - UDP_SESSION_IDLE_SECONDS - 1,
    ));
    assert_eq!(table.len(), 1);

    let hub = ReadyHub::default();
    let cancel = tokio_util::sync::CancellationToken::new();
    let drained = timeout(
        Duration::from_millis(10),
        drain_udp_hub_responses(table, &hub, 16, &cancel),
    )
    .await;

    assert!(drained.is_err(), "it has no replies of its own");
    assert_eq!(table.len(), 0, "the idle session's place came back");
}

#[tokio::test]
async fn udp_session_sweep_removes_idle_session_and_socket_together() {
    let runtime = NativeCoreRuntime::compile(&self_test_profile());
    let active_key = udp_session_key(53123);
    let idle_key = udp_session_key(53124);
    let now = now_unix();

    runtime.udp_sessions().insert_for_test(udp_session(
        active_key.clone(),
        now - UDP_SESSION_IDLE_SECONDS,
    ));
    runtime.udp_sessions().insert_for_test(udp_session(
        idle_key.clone(),
        now - UDP_SESSION_IDLE_SECONDS - 1,
    ));
    let idle_datagram = udp_datagram(idle_key.source, "idle-flow");
    let (idle_socket, _responses) = scripted_session_socket(runtime.udp_sessions(), &idle_datagram);
    runtime
        .udp_sessions()
        .store_session_socket(&idle_datagram, &direct_route(), idle_socket, now);
    assert_eq!(runtime.udp_sessions().session_socket_count(), 1);

    assert_eq!(sweep_idle_udp_sessions(&runtime), 1);
    let sessions = runtime.udp_sessions().snapshot_for_test();
    assert!(sessions.iter().any(|session| session.key == active_key));
    assert!(!sessions.iter().any(|session| session.key == idle_key));
    assert_eq!(runtime.udp_sessions().session_socket_count(), 0);
}

/// RFC 4787 REQ-5 c (5-minute default) and REQ-6 (outbound-only refresh):
/// inbound keepalives from a remote peer must update bidirectional telemetry
/// without extending idle expiry once the client stops sending.
#[tokio::test]
async fn inbound_replies_do_not_refresh_udp_idle_timer() {
    assert_eq!(UDP_SESSION_IDLE_SECONDS, 300);
    let runtime = NativeCoreRuntime::compile(&self_test_profile());
    let table = runtime.udp_sessions();
    let now = now_unix();
    let created = now - UDP_SESSION_IDLE_SECONDS + 10;
    let key = udp_session_key(53_125);
    let datagram = udp_datagram(key.source, "inbound-only-keepalive");
    let (socket, responses) = scripted_session_socket(table, &datagram);
    table.store_session_socket(&datagram, &direct_route(), socket, created);
    table.set_activity_for_test(&key, created, created, 0);

    responses
        .send(b"\xff".to_vec())
        .await
        .expect("queue remote keepalive");
    let drained = drain_pending_udp_flow_responses(&runtime, 4, Duration::from_secs(1)).await;
    assert_eq!(drained.len(), 1);

    let snapshot = table
        .session_for_flow("inbound-only-keepalive")
        .expect("session stays live before 300s outbound idle");
    assert_eq!(snapshot.packets_received, 1);
    assert!(
        snapshot.updated_at_unix >= now,
        "inbound reply still advances bidirectional activity timestamp"
    );

    assert_eq!(
        table.sweep_idle(created + UDP_SESSION_IDLE_SECONDS),
        0,
        "mapping survives through the exact 300-second outbound idle window"
    );
    assert_eq!(
        table.sweep_idle(created + UDP_SESSION_IDLE_SECONDS + 1),
        1,
        "remote keepalives must not keep an outbound-silent mapping alive past 300 seconds"
    );
    assert_eq!(table.len(), 0);
    assert_eq!(table.session_socket_count(), 0);
}

/// RFC 4787 REQ-6: client-originated datagrams — both on the table send path
/// and on the packet pump fast path (including after a socket retires) —
/// refresh the 300-second idle timer.
#[tokio::test]
async fn outbound_sends_and_pump_fast_path_refresh_udp_idle_timer() {
    let runtime = NativeCoreRuntime::compile(&self_test_profile());
    let table = runtime.udp_sessions();
    let t0 = now_unix() - 250;

    // 1. Table send path (`record_sent`).
    let actor_key = udp_session_key(53_126);
    let actor_datagram = udp_datagram(actor_key.source, "outbound-actor");
    let (actor_socket, _actor_rx) = scripted_session_socket(table, &actor_datagram);
    table.store_session_socket(&actor_datagram, &direct_route(), actor_socket.clone(), t0);
    let t1 = t0 + 200;
    assert!(table.record_sent(&actor_datagram, &direct_route(), &actor_socket, 32, t1));

    // 2. Packet pump fast path (`PumpSent`), surviving socket retirement & prune.
    let pump_key = udp_session_key(53_127);
    let pump_datagram = udp_datagram(pump_key.source, "outbound-pump");
    let (pump_socket, _pump_rx) = scripted_session_socket(table, &pump_datagram);
    table.store_session_socket(&pump_datagram, &direct_route(), pump_socket.clone(), t0);
    let t2 = t0 + 240;
    pump_socket.pump_sent.record(1, 64, t2);
    // Retiring and aborting the socket lets `prune_drained` fold `pump_sent`
    // into the entry's `last_outbound_unix`.
    pump_socket.abort();
    while !pump_socket.is_drained() {
        tokio::task::yield_now().await;
    }

    assert_eq!(
        table.sweep_idle(t0 + UDP_SESSION_IDLE_SECONDS + 1),
        0,
        "both outbound paths refreshed the idle deadline past t0 + 300s"
    );
    assert_eq!(
        table.sweep_idle(t1 + UDP_SESSION_IDLE_SECONDS + 1),
        1,
        "actor-path session expires 300s after its last outbound send at t1"
    );
    assert!(table.session_for_flow("outbound-pump").is_some());
    assert_eq!(
        table.sweep_idle(t2 + UDP_SESSION_IDLE_SECONDS + 1),
        1,
        "pump-path session preserves folded t2 and expires 300s after it"
    );
    assert_eq!(table.len(), 0);
}

/// Separating `last_outbound_unix` from bidirectional `stats.updated_at_unix`
/// ensures a client that sends one request and receives a multi-second
/// download stream is not misclassified as a `< 2s` finished exchange under
/// table pressure, while still idling out 300s after its last outbound send.
#[tokio::test]
async fn inbound_replies_keep_download_stream_non_reclaimable_under_pressure() {
    let runtime = NativeCoreRuntime::compile(&self_test_profile());
    let table = runtime.udp_sessions();
    let created = 1_700_000_000;
    let key = udp_session_key(53_128);
    let datagram = udp_datagram(key.source, "download-stream");
    let (socket, _rx) = scripted_session_socket(table, &datagram);
    table.store_session_socket(&datagram, &direct_route(), socket.clone(), created);
    assert!(table.record_sent(&datagram, &direct_route(), &socket, 16, created));

    // Replies keep arriving past `UDP_EXCHANGE_SECONDS` without another
    // outbound packet.
    let reply_at = created + UDP_EXCHANGE_SECONDS + 3;
    assert!(table.record_received(&socket, 1, 1200, reply_at));

    {
        let state = table.state.lock().expect("udp session state");
        let entry = state.entries.get(&key).expect("download stream present");
        assert!(
            !entry.reclaimable(reply_at + 5),
            "active server-to-client stream must not be reclaimed as a short exchange"
        );
        assert_eq!(entry.last_outbound_unix(), created);
        assert_eq!(entry.last_active_unix(), reply_at);
    }

    assert_eq!(table.sweep_idle(created + UDP_SESSION_IDLE_SECONDS), 0);
    assert_eq!(table.sweep_idle(created + UDP_SESSION_IDLE_SECONDS + 1), 1);
}

/// Fills the table with sessions on live sockets, see [`live_sessions`].
fn fill_with_live_sessions(
    table: &UdpSessionTable,
    now: i64,
    activity: impl Fn(usize) -> Option<(i64, i64, u64)>,
) -> Vec<(SessionUdpSocket, mpsc::Sender<Vec<u8>>)> {
    live_sessions(
        table,
        now,
        captured_datagrams(UDP_SESSION_MAX_ENTRIES),
        activity,
    )
}

/// The first datagrams of `count` captured flows, a source port each.
fn captured_datagrams(count: usize) -> impl Iterator<Item = UdpDatagram> {
    (0..count).map(|index| udp_datagram(udp_session_key(10_000 + index as u16).source, "live-flow"))
}

/// The first datagrams of `count` flows of `user` on a datagram face, each
/// from a source the client claims.
fn user_datagrams<'a>(user: &'a Arc<str>, count: usize) -> impl Iterator<Item = UdpDatagram> + 'a {
    (0..count).map(move |index| {
        user_face_datagram(
            user,
            50_000 + index as u16,
            &format!("udp-face/{user}/{index}"),
        )
    })
}

/// A session on a live socket for each of `datagrams`: streams whose
/// traffic ran from a minute ago until 30 seconds ago, except those
/// `activity` gives as `(created, updated, received)`.
fn live_sessions(
    table: &UdpSessionTable,
    now: i64,
    datagrams: impl Iterator<Item = UdpDatagram>,
    activity: impl Fn(usize) -> Option<(i64, i64, u64)>,
) -> Vec<(SessionUdpSocket, mpsc::Sender<Vec<u8>>)> {
    datagrams
        .enumerate()
        .map(|(index, datagram)| {
            let (socket, responses) = scripted_session_socket(table, &datagram);
            table.store_session_socket(&datagram, &direct_route(), socket.clone(), now);
            let (created, updated, received) = activity(index).unwrap_or((now - 60, now - 30, 10));
            table.set_activity_for_test(
                &super::udp_session_key(&datagram),
                created,
                updated,
                received,
            );
            (socket, responses)
        })
        .collect()
}

#[tokio::test]
async fn a_full_table_of_streams_and_waiting_exchanges_refuses_a_new_owner() {
    let runtime = NativeCoreRuntime::compile(&self_test_profile());
    let table = runtime.udp_sessions();
    let now = now_unix();
    // One exchange still waits for its reply.
    let _live = fill_with_live_sessions(table, now, |index| (index == 0).then_some((now, now, 0)));
    let new_datagram = udp_datagram(SocketAddr::from((Ipv4Addr::LOCALHOST, 20_000)), "new-flow");
    let error = send_udp_flow_datagram(&runtime, new_datagram.clone())
        .await
        .unwrap_err();
    assert!(error.contains("Core flow limit"));
    let sessions = table.snapshot_for_test();
    assert_eq!(sessions.len(), UDP_SESSION_MAX_ENTRIES);
    assert!(!sessions
        .iter()
        .any(|session| session.key.source == new_datagram.source));
    assert_eq!(table.session_socket_count(), UDP_SESSION_MAX_ENTRIES);
}

#[tokio::test]
async fn a_full_table_reclaims_a_batch_of_the_least_recently_active_exchanges() {
    let runtime = NativeCoreRuntime::compile(&self_test_profile());
    let table = runtime.udp_sessions();
    let now = now_unix();
    // A batch of finished exchanges and six more recent ones, every third
    // one unanswered; every other session is a stream idle for longer
    // than any of them, short of the idle sweep.
    let exchanges = UDP_RECLAIM_BATCH + 6;
    let live = fill_with_live_sessions(table, now, |index| {
        Some(if index < UDP_RECLAIM_BATCH {
            let at = now - 110 + (index * 100 / UDP_RECLAIM_BATCH) as i64;
            (at, at, u64::from(index % 3 != 0))
        } else if index < exchanges {
            (now - 5, now - 5, u64::from(index % 3 != 0))
        } else {
            (now - 118, now - 115, 10)
        })
    });
    let new_datagram = udp_datagram(SocketAddr::from((Ipv4Addr::LOCALHOST, 20_000)), "new-flow");
    assert!(
        send_udp_flow_datagram(&runtime, new_datagram.clone())
            .await
            .unwrap()
            .enqueued
    );
    let sessions = table.snapshot_for_test();
    assert_eq!(
        sessions.len(),
        UDP_SESSION_MAX_ENTRIES - UDP_RECLAIM_BATCH + 1
    );
    let held = |index: usize| {
        sessions
            .iter()
            .any(|session| session.key == udp_session_key(10_000 + index as u16))
    };
    for index in 0..exchanges {
        assert_eq!(
            held(index),
            index >= UDP_RECLAIM_BATCH,
            "exchange {index} is reclaimed with the stalest"
        );
        assert_eq!(live[index].0.accepts_sends(), index >= UDP_RECLAIM_BATCH);
    }
    assert!(
        (exchanges..UDP_SESSION_MAX_ENTRIES).all(held),
        "streams stay"
    );
    assert!(sessions
        .iter()
        .any(|session| session.key.source == new_datagram.source));
}

#[tokio::test]
async fn a_full_table_keeps_an_answered_exchange_whose_port_asks_again() {
    let runtime = NativeCoreRuntime::compile(&self_test_profile());
    let table = runtime.udp_sessions();
    let now = now_unix();
    // A batch of exchanges answered this second; every fourth client port
    // has since sent again, as a new socket on a reused port does.
    let _live = fill_with_live_sessions(table, now, |index| {
        (index < UDP_RECLAIM_BATCH).then_some((now, now, 1))
    });
    for index in (0..UDP_RECLAIM_BATCH).step_by(4) {
        let source = udp_session_key(10_000 + index as u16).source;
        assert!(
            send_udp_flow_datagram(&runtime, udp_datagram(source, "live-flow"))
                .await
                .unwrap()
                .enqueued
        );
    }
    let new_datagram = udp_datagram(SocketAddr::from((Ipv4Addr::LOCALHOST, 20_000)), "new-flow");
    assert!(
        send_udp_flow_datagram(&runtime, new_datagram)
            .await
            .unwrap()
            .enqueued
    );
    let sessions = table.snapshot_for_test();
    let held = |index: usize| {
        sessions
            .iter()
            .any(|session| session.key == udp_session_key(10_000 + index as u16))
    };
    for index in 0..UDP_RECLAIM_BATCH {
        assert_eq!(
            held(index),
            index % 4 == 0,
            "exchange {index} waits for its new answer or goes"
        );
    }
}

#[tokio::test]
async fn a_reclaimed_exchange_hands_its_association_slot_back_at_once() {
    let mut sessions = NativeCoreSessionState::default();
    sessions.udp_sessions.association_slots = Arc::new(tokio::sync::Semaphore::new(1));
    let snapshot = RuntimeSnapshot::compile(
        &self_test_profile(),
        Default::default(),
        Default::default(),
        None,
        sessions.group_state.clone(),
    );
    let runtime = NativeCoreRuntime::pinned(Arc::new(snapshot), sessions);
    let table = runtime.udp_sessions();
    let now = now_unix();
    let first = udp_datagram("127.0.0.1:55610".parse().unwrap(), "answered");
    let (socket, _responses) = scripted_session_socket_with_slot(
        table,
        &first,
        table.association_slots.clone().try_acquire_owned().unwrap(),
    );
    table.store_session_socket(&first, &direct_route(), socket.clone(), now);
    table.set_activity_for_test(&udp_session_key(55_610), now - 10, now - 10, 1);
    let second = udp_datagram("127.0.0.1:55611".parse().unwrap(), "next");
    assert!(
        send_udp_flow_datagram(&runtime, second)
            .await
            .unwrap()
            .enqueued
    );
    assert!(!socket.accepts_sends());
    assert!(!table
        .snapshot_for_test()
        .iter()
        .any(|session| session.key == udp_session_key(55_610)));
    table.close();
    runtime.task_tracker().close();
    runtime.task_tracker().wait().await;
    assert_eq!(table.association_slots.available_permits(), 1);
}

#[tokio::test]
async fn closed_session_is_not_recreated_by_late_send_accounting() {
    let runtime = NativeCoreRuntime::compile(&self_test_profile());
    let datagram = udp_datagram(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 20_001)),
        "closed-flow",
    );
    let route = runtime.route(&udp_route_input(&datagram));
    let (socket, _responses) = scripted_session_socket(runtime.udp_sessions(), &datagram);
    runtime
        .udp_sessions()
        .store_session_socket(&datagram, &route, Arc::clone(&socket), now_unix());

    assert_eq!(runtime.udp_sessions().close(), 1);
    runtime.udp_sessions().record_sent(
        &datagram,
        &route,
        &socket,
        datagram.payload.len(),
        now_unix(),
    );

    assert_eq!(runtime.udp_sessions().len(), 0);
    assert_eq!(runtime.udp_sessions().session_socket_count(), 0);
}

#[tokio::test]
async fn send_rejects_a_different_flow_in_the_source_entry() {
    let runtime = NativeCoreRuntime::compile(&self_test_profile());
    let source: SocketAddr = "127.0.0.1:49003".parse().unwrap();
    assert!(
        send_udp_flow_datagram(&runtime, udp_datagram(source, "first-lifetime"))
            .await
            .unwrap()
            .enqueued
    );
    let error = send_udp_flow_datagram(&runtime, udp_datagram(source, "another-lifetime"))
        .await
        .unwrap_err();
    assert!(error.contains("already owned by flow"), "{error}");
    assert_eq!(
        runtime.udp_sessions().snapshot_for_test()[0].packets_sent,
        1,
        "the rejected send must not enter the old mailbox"
    );
    close_udp_sessions(&runtime);
}

#[tokio::test]
async fn packet_drain_preserves_other_flow_response_namespaces() {
    let runtime = NativeCoreRuntime::compile(&self_test_profile());
    let table = runtime.udp_sessions();
    let mut response_txs = Vec::new();
    for (index, id) in ["consumer-a:a", "ptun-udp|b", "consumer-a:c"]
        .into_iter()
        .enumerate()
    {
        let datagram = udp_datagram(SocketAddr::from(([127, 0, 0, 1], 49010 + index as u16)), id);
        let (socket, tx) = scripted_session_socket(table, &datagram);
        table.store_session_socket(&datagram, &direct_route(), socket.clone(), now_unix());
        tx.send(vec![1]).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if socket.holds_replies() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        response_txs.push(tx);
    }
    let packet = drain_pending_udp_flow_responses_for_prefix(
        &runtime,
        Some("ptun-udp|"),
        16,
        Duration::from_secs(1),
    )
    .await;
    assert_eq!(packet.len(), 1);
    assert_eq!(packet[0].flow_id, "ptun-udp|b");
    let mut consumer = Vec::new();
    for _ in 0..2 {
        consumer.extend(
            drain_pending_udp_flow_responses_for_prefix(
                &runtime,
                Some("consumer-a:"),
                16,
                Duration::from_secs(1),
            )
            .await,
        );
        if consumer.len() == 2 {
            break;
        }
    }
    let mut ids = consumer
        .into_iter()
        .map(|item| item.flow_id)
        .collect::<Vec<_>>();
    ids.sort();
    assert_eq!(ids, ["consumer-a:a", "consumer-a:c"]);
    table.close();
    drop(response_txs);
}

pub(super) fn udp_session_key(source_port: u16) -> UdpSessionKey {
    UdpSessionKey {
        user: None,
        face_flow: None,
        sub_session: None,
        source: SocketAddr::from((Ipv4Addr::LOCALHOST, source_port)),
    }
}

fn udp_datagram(source: SocketAddr, flow_id: &str) -> UdpDatagram {
    UdpDatagram {
        flow_id: Some(flow_id.into()),
        pump_queue: None,
        inbound: "tun",
        user: None,
        sub_session: None,
        source,
        target: ConnectTarget {
            host: Ipv4Addr::LOCALHOST.to_string().into(),
            port: 9,
        },
        payload: b"session-datagram".to_vec(),
        process_name: None,
        process_path: None,
    }
}

fn udp_session(key: UdpSessionKey, updated_at_unix: i64) -> NativeUdpSession {
    let target = ConnectTarget {
        host: Ipv4Addr::LOCALHOST.to_string().into(),
        port: 9,
    };
    NativeUdpSession {
        id: 0,
        profile_id: None,
        table_id: "".into(),
        source_text: key.source.to_string().into(),
        key,
        inbound: "tun",
        target_authority: target.authority().into(),
        target,
        flow_id: None,
        process_name: None,
        process_path: None,
        outbound: "DIRECT".into(),
        matched_rule: None,
        egress_interface: None,
        created_at_unix: updated_at_unix,
        updated_at_unix,
        packets_sent: 0,
        packets_received: 0,
        bytes_sent: 0,
        bytes_received: 0,
    }
}
/// A session with only a name on its way to a transport holds its place
/// while the preparation could still work, and yields it once the
/// preparation has outlasted one: a node that went unreachable after a
/// network change otherwise held every slot for the whole 30-second dial
/// budget, refusing every new UDP flow including the tunnel's own DNS.
/// Refusing the newcomer is what keeps a burst of new flows stable, so
/// the yield waits.
#[test]
fn a_preparation_that_outlasted_a_working_one_yields_its_place() {
    let created = 1_700_000_000;
    // The client keeps sending, so the session is a stream rather than a
    // finished exchange: the exchange rule below never reclaims it.
    let mut stats = udp_session(udp_session_key(40000), created);
    stats.created_at_unix = created;
    stats.updated_at_unix = created + 20;
    stats.packets_sent = 100;
    let mut entry = UdpSessionEntry::new(stats, None);
    entry.identities.insert(
        AssociationKey::Real(ConnectTarget {
            host: "203.0.113.1".into(),
            port: 443,
        }),
        Identity {
            route: direct_route(),
            outbound: "DIRECT".into(),
            used_seq: 0,
            lease: IdentityOwnerLease::new(created),
            state: IdentityState::Preparing(Preparation {
                id: 1,
                pending_bytes: 0,
                pending: VecDeque::new(),
                budget: None,
                slot: None,
                task: None,
            }),
        },
    );
    assert!(
        !entry.reclaimable(created + UDP_PREPARING_YIELD_SECONDS - 1),
        "a preparation that could still work keeps its place"
    );
    assert!(
        entry.reclaimable(created + UDP_PREPARING_YIELD_SECONDS),
        "one that has outlasted a working preparation yields it"
    );
    assert!(
        entry.reclaimable(created + 29),
        "and keeps yielding for the rest of the dial budget"
    );

    // An answer, however late it came, is evidence of a working flow.
    entry.stats.packets_received = 1;
    assert!(
        !entry.reclaimable(created + 600),
        "a session that got an answer keeps its place"
    );
}

#[tokio::test]
async fn reroute_clears_preparing_identities_and_releases_their_slots() {
    let table = UdpSessionTable::default();
    let permits_before = table.association_slots.available_permits();
    let datagram = udp_datagram(
        SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 55_100)),
        "preparing-on-reroute",
    );
    let key = super::udp_session_key(&datagram);
    let permit = table
        .association_slots
        .clone()
        .try_acquire_owned()
        .expect("permit available");
    let pending_task = tokio::spawn(std::future::pending::<()>());
    let mut entry = UdpSessionEntry::new(
        new_udp_session(
            table.next_session_id(),
            None,
            &datagram,
            &direct_route(),
            &key,
            "DIRECT",
            now_unix(),
        ),
        None,
    );
    let virtual_key = AssociationKey::Virtual {
        client_host: "198.18.0.7".into(),
        logical_host: "example.com".into(),
        port: 443,
    };
    entry.identities.insert(
        virtual_key,
        Identity {
            route: direct_route(),
            outbound: "DIRECT".into(),
            used_seq: 0,
            lease: IdentityOwnerLease::new(now_unix()),
            state: IdentityState::Preparing(Preparation {
                id: 1,
                pending: VecDeque::from([(
                    ConnectTarget {
                        host: "example.com".into(),
                        port: 443,
                    },
                    b"hello".to_vec(),
                )]),
                pending_bytes: 5,
                budget: None,
                slot: Some(permit),
                task: Some(pending_task),
            }),
        },
    );
    table
        .state
        .lock()
        .expect("table lock")
        .entries
        .insert(key.clone(), entry);

    let next_epoch = tokio_util::task::TaskTracker::new();
    let closed = table.reroute(&|_, _, _| true, &next_epoch);
    assert_eq!(
        closed, 1,
        "an entry with only a preparing identity is removed"
    );
    assert!(
        !table
            .state
            .lock()
            .expect("table lock")
            .entries
            .contains_key(&key),
        "no wedged preparing entry remains after reroute"
    );
    assert_eq!(
        table.association_slots.available_permits(),
        permits_before,
        "the preparation's association permit is released"
    );
    assert_eq!(table.send_drops.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn actor_publishes_pump_io_before_handing_reads_to_pump() {
    use crate::outbound::{
        DatagramFuture, OutboundDatagramReceiver, OutboundDatagramSender,
        OutboundDatagramTransport, PumpDatagrams,
    };
    use std::sync::atomic::AtomicBool;

    struct CheckSlotOnHandoff {
        slot: Arc<OnceLock<Arc<dyn PumpDatagrams>>>,
        saw_published: Arc<AtomicBool>,
        handed_off: Arc<tokio::sync::Notify>,
    }
    impl PumpDatagrams for CheckSlotOnHandoff {
        fn try_send(&self, _: &crate::outbound::PumpTo, _: &[u8]) -> std::io::Result<()> {
            Ok(())
        }
        fn try_recv(
            &self,
            _: &mut [u8],
        ) -> std::io::Result<(usize, crate::outbound::PumpFrom, usize)> {
            Err(std::io::ErrorKind::WouldBlock.into())
        }
        fn hand_reads_to(&self, waker: std::task::Waker) {
            self.saw_published
                .store(self.slot.get().is_some(), Ordering::SeqCst);
            waker.wake();
            self.handed_off.notify_one();
        }
    }
    struct NoopSender;
    impl OutboundDatagramSender for NoopSender {
        fn send_cancellation(&self) -> crate::outbound::DatagramSendCancellation {
            crate::outbound::DatagramSendCancellation::AtomicDatagram
        }
        fn send<'a>(&'a self, _: &'a ConnectTarget, _: &'a [u8]) -> DatagramFuture<'a, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
    }
    struct PumpReceiver(Arc<CheckSlotOnHandoff>);
    impl OutboundDatagramReceiver for PumpReceiver {
        fn recv(&mut self) -> DatagramFuture<'_, Option<(ConnectTarget, Vec<u8>)>> {
            Box::pin(std::future::pending())
        }
        fn pump_datagrams(&self) -> Option<Arc<dyn PumpDatagrams>> {
            Some(Arc::clone(&self.0) as Arc<dyn PumpDatagrams>)
        }
    }

    let table = UdpSessionTable::default();
    let mut datagram = udp_datagram(
        SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 55_200)),
        "pump-io-order",
    );
    datagram.pump_queue = Some(0);
    let saw_published = Arc::new(AtomicBool::new(false));
    let handed_off = Arc::new(tokio::sync::Notify::new());
    let (slot_tx, slot_rx) = tokio::sync::oneshot::channel();
    let saw = Arc::clone(&saw_published);
    let done = Arc::clone(&handed_off);
    let socket = UdpSessionSocket::spawn(
        "hysteria2",
        false,
        table.socket_owner(
            &super::udp_session_key(&datagram),
            datagram.flow_id.clone(),
            datagram.pump_queue,
        ),
        EgressRuntime::default(),
        &tokio_util::task::TaskTracker::new(),
        Arc::default(),
        crate::policy_group::GroupStateTable::default(),
        Arc::default(),
        None,
        Arc::new(tokio::sync::Semaphore::new(1))
            .try_acquire_owned()
            .unwrap(),
        async move {
            let slot = slot_rx.await.expect("slot wired");
            let check = Arc::new(CheckSlotOnHandoff {
                slot,
                saw_published: saw,
                handed_off: done,
            });
            Ok(OutboundDatagramTransport {
                sender: Box::new(NoopSender),
                receiver: Box::new(PumpReceiver(check)),
            })
        },
    );
    let _ = slot_tx.send(Arc::clone(&socket.pump_io));
    tokio::time::timeout(Duration::from_secs(2), handed_off.notified())
        .await
        .expect("actor hands reads to pump");
    assert!(
        saw_published.load(Ordering::SeqCst),
        "pump_io must be set before hand_reads_to wakes the pump"
    );
    socket.abort();
}
/// The send mailbox is bounded in bytes as well as in datagrams: a
/// captured datagram carries up to 65 535 bytes once the pump has
/// reassembled its fragments, so the datagram count alone let the
/// mailboxes of a thousand associations against a stalled transport
/// reach gigabytes.
#[tokio::test]
async fn the_send_mailbox_is_bounded_in_bytes_as_well_as_datagrams() {
    let table = UdpSessionTable::default();
    let datagram = udp_datagram(SocketAddr::from((Ipv4Addr::LOCALHOST, 54_201)), "stalled");
    // A connect that never finishes, so the actor never takes a datagram
    // out of the mailbox.
    let socket = UdpSessionSocket::spawn(
        "DIRECT",
        true,
        table.socket_owner(
            &super::udp_session_key(&datagram),
            datagram.flow_id.clone(),
            datagram.pump_queue,
        ),
        EgressRuntime::default(),
        &tokio_util::task::TaskTracker::new(),
        Arc::default(),
        crate::policy_group::GroupStateTable::default(),
        Arc::default(),
        None,
        Arc::new(tokio::sync::Semaphore::new(1))
            .try_acquire_owned()
            .unwrap(),
        std::future::pending::<Result<OutboundDatagramTransport, crate::outbound::OutboundError>>(),
    );

    let target = ConnectTarget {
        host: "192.0.2.1".into(),
        port: 9,
    };
    let big = vec![0_u8; 64 * 1024];
    let mut enqueued = 0;
    for _ in 0..UDP_SEND_MAILBOX {
        match socket.send_nowait(target.clone(), big.clone()) {
            UdpSendNowait::Enqueued => enqueued += 1,
            _ => break,
        }
    }
    assert!(
        enqueued < UDP_SEND_MAILBOX,
        "the datagram count alone did not stop it: {enqueued} queued"
    );
    assert_eq!(
        enqueued,
        UDP_QUEUE_BYTES / big.len(),
        "the byte bound stopped it"
    );
}
/// The datagrams waiting for a name to resolve are bounded: the send path
/// never waits on DNS, so each one holds its payload in a task of its own
/// for up to the DNS query budget, and a client streaming to a fake IP
/// otherwise had tens of thousands of them alive at once.
#[tokio::test]
async fn the_datagrams_waiting_on_a_name_are_bounded() {
    let runtime = counting_runtime(Arc::new(AtomicUsize::new(0)));
    let table = runtime.udp_sessions();
    assert_eq!(
        table.resolving.available_permits(),
        UDP_RESOLVING_DATAGRAMS,
        "the bound starts whole"
    );

    // Every place is taken, as a flood of first datagrams to one fake IP
    // takes them while the name resolves.
    let held = Arc::clone(&table.resolving)
        .acquire_many_owned(UDP_RESOLVING_DATAGRAMS as u32)
        .await
        .expect("the bound's places");
    let dropped = table.send_drops.load(Ordering::Relaxed);
    let mut datagram = udp_datagram(SocketAddr::from((Ipv4Addr::LOCALHOST, 54_301)), "resolving");
    datagram.target.host = "localhost".into();
    let input = super::udp_route_input(&datagram);
    send_once_resolved(&runtime, datagram, input, None);
    assert_eq!(
        table.send_drops.load(Ordering::Relaxed),
        dropped + 1,
        "past the bound the datagram is dropped and counted"
    );

    // A place given back admits the next one.
    drop(held);
    let mut datagram = udp_datagram(SocketAddr::from((Ipv4Addr::LOCALHOST, 54_302)), "resolving");
    datagram.target.host = "localhost".into();
    let input = super::udp_route_input(&datagram);
    send_once_resolved(&runtime, datagram, input, None);
    assert!(
        table.resolving.available_permits() < UDP_RESOLVING_DATAGRAMS,
        "the admitted datagram holds a place while it waits"
    );
}
/// A client of an authenticated datagram face chooses the source it
/// claims and the face gives each one its own flow id, so one user's
/// frames mint a session entry each: the table keeps places for local
/// capture so that cannot refuse every application's UDP.
#[tokio::test]
async fn an_inbound_user_cannot_take_the_places_kept_for_capture() {
    let runtime = counting_runtime(Arc::new(AtomicUsize::new(0)));
    // Streams, which keep their places.
    let _live = live_sessions(
        runtime.udp_sessions(),
        now_unix(),
        captured_datagrams(UDP_SESSION_MAX_ENTRIES - UDP_SESSION_CAPTURE_RESERVE),
        |_| None,
    );

    let mut face = udp_datagram(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 60_001)),
        "udp-face/1/claimed",
    );
    face.inbound = "udp-associate";
    let error = send_udp_flow_datagram(&runtime, face)
        .await
        .expect_err("the reserve refuses an inbound user");
    assert!(error.contains("capture reserve"), "{error}");

    let captured = udp_datagram(SocketAddr::from((Ipv4Addr::LOCALHOST, 60_002)), "captured");
    send_udp_flow_datagram(&runtime, captured)
        .await
        .expect("capture keeps the places kept for it");
}

/// The reserve is a limit like the table's own: an inbound flow that
/// reaches it takes the places of finished exchanges, where it used to be
/// refused until they idled out -- on a host that serves only faces nothing
/// ever fills the table past the reserve, so nothing else reclaimed them.
#[tokio::test]
async fn an_inbound_flow_at_the_reserve_takes_the_places_of_finished_exchanges() {
    let runtime = counting_runtime(Arc::new(AtomicUsize::new(0)));
    let table = runtime.udp_sessions();
    let now = now_unix();
    let inbound = UDP_SESSION_MAX_ENTRIES - UDP_SESSION_CAPTURE_RESERVE;
    // Sixteen users, none at its cap: a stream each, and lookups answered
    // ten seconds ago.
    let users: Vec<Arc<str>> = (0..16)
        .map(|user| Arc::from(format!("user-{user}")))
        .collect();
    let live: Vec<_> = users
        .iter()
        .map(|user| {
            live_sessions(
                table,
                now,
                user_datagrams(user, inbound / users.len()),
                |index| (index > 0).then_some((now - 10, now - 10, 1)),
            )
        })
        .collect();
    assert_eq!(table.len(), inbound);

    let next: Arc<str> = Arc::from("next");
    send_udp_flow_datagram(
        &runtime,
        user_face_datagram(&next, 60_001, "udp-face/next/0"),
    )
    .await
    .expect("finished exchanges give way at the reserve");

    assert_eq!(table.len(), inbound - UDP_RECLAIM_BATCH + 1);
    assert!(
        live.iter().all(|sessions| sessions[0].0.accepts_sends()),
        "streams stay"
    );
}

fn user_session_key(user: &Arc<str>, source_port: u16) -> UdpSessionKey {
    UdpSessionKey {
        user: Some(Arc::clone(user)),
        face_flow: None,
        sub_session: None,
        source: SocketAddr::from((Ipv4Addr::LOCALHOST, source_port)),
    }
}

fn user_face_datagram(user: &Arc<str>, source_port: u16, flow_id: &str) -> UdpDatagram {
    let mut datagram = udp_datagram(
        SocketAddr::from((Ipv4Addr::LOCALHOST, source_port)),
        flow_id,
    );
    datagram.inbound = "udp-associate";
    datagram.user = Some(Arc::clone(user));
    datagram
}

/// Fills one authenticated user's places and asks for one more, then asks
/// for the first of another user's.
#[tokio::test]
async fn one_user_cannot_take_the_places_left_to_the_other_users() {
    let runtime = counting_runtime(Arc::new(AtomicUsize::new(0)));
    let table = runtime.udp_sessions();
    let flood: Arc<str> = Arc::from("flood");
    // Streams, which keep their places.
    let _live = live_sessions(
        table,
        now_unix(),
        user_datagrams(&flood, UDP_SESSION_PER_USER_ENTRIES),
        |_| None,
    );
    assert_eq!(
        table
            .state
            .lock()
            .expect("udp session state")
            .held_by(&flood),
        UDP_SESSION_PER_USER_ENTRIES
    );

    let error = send_udp_flow_datagram(
        &runtime,
        user_face_datagram(&flood, 60_001, "udp-face/1/claimed"),
    )
    .await
    .expect_err("the user has its places");
    assert!(error.contains("per-user"), "{error}");

    let other: Arc<str> = Arc::from("other");
    send_udp_flow_datagram(
        &runtime,
        user_face_datagram(&other, 60_002, "udp-face/2/claimed"),
    )
    .await
    .expect("another user still has places of its own");
}

/// A user's cap counts its finished exchanges until they idle out, so a
/// user that made its share of lookups within two minutes was refused every
/// new flow: at its cap they give way, all of them, and its streams and
/// what belongs to anyone not at a cap stay.
#[tokio::test]
async fn a_user_at_its_cap_gives_up_its_finished_exchanges() {
    let runtime = counting_runtime(Arc::new(AtomicUsize::new(0)));
    let table = runtime.udp_sessions();
    let now = now_unix();
    let user: Arc<str> = Arc::from("lookups");
    // Lookups answered ten seconds ago, and eight streams.
    let exchanges = UDP_SESSION_PER_USER_ENTRIES - 8;
    let live = live_sessions(
        table,
        now,
        user_datagrams(&user, UDP_SESSION_PER_USER_ENTRIES),
        |index| (index < exchanges).then_some((now - 10, now - 10, 1)),
    );
    // Another user's answered lookup and a captured one: nobody needs
    // their places.
    let other: Arc<str> = Arc::from("other");
    let bystanders = live_sessions(
        table,
        now,
        user_datagrams(&other, 1).chain(captured_datagrams(1)),
        |_| Some((now - 10, now - 10, 1)),
    );

    send_udp_flow_datagram(
        &runtime,
        user_face_datagram(&user, 60_001, "udp-face/lookups/next"),
    )
    .await
    .expect("the user's finished exchanges give way");

    for (index, (socket, _)) in live.iter().enumerate() {
        assert_eq!(
            socket.accepts_sends(),
            index >= exchanges,
            "session {index}"
        );
    }
    assert!(bystanders.iter().all(|(socket, _)| socket.accepts_sends()));
    let state = table.state.lock().expect("udp session state");
    assert_eq!(
        state.held_by(&user),
        UDP_SESSION_PER_USER_ENTRIES - exchanges + 1
    );
    assert_eq!(state.held_by(&other), 1);
}

/// A sweep that found nothing stands for a moment, for everyone: so it
/// looks at every user at its cap, and one user's streams cannot keep
/// another from the places its own finished exchanges hold.
#[tokio::test]
async fn a_user_full_of_streams_does_not_keep_another_from_its_places() {
    let runtime = counting_runtime(Arc::new(AtomicUsize::new(0)));
    let table = runtime.udp_sessions();
    let now = now_unix();
    let streams: Arc<str> = Arc::from("streams");
    let lookups: Arc<str> = Arc::from("lookups");
    let _streams = live_sessions(
        table,
        now,
        user_datagrams(&streams, UDP_SESSION_PER_USER_ENTRIES),
        |_| None,
    );
    let _lookups = live_sessions(
        table,
        now,
        user_datagrams(&lookups, UDP_SESSION_PER_USER_ENTRIES),
        |_| Some((now - 10, now - 10, 1)),
    );

    // Twice: the first sweep reclaims the other user's exchanges, the
    // second finds nothing and stands.
    for _ in 0..2 {
        let error = send_udp_flow_datagram(
            &runtime,
            user_face_datagram(&streams, 60_001, "udp-face/streams/next"),
        )
        .await
        .expect_err("streams keep their places");
        assert!(error.contains("per-user"), "{error}");
    }
    send_udp_flow_datagram(
        &runtime,
        user_face_datagram(&lookups, 60_002, "udp-face/lookups/next"),
    )
    .await
    .expect("its own finished exchanges gave way");
}

/// Closing every session at once gives the users their places back with
/// the entries, like every other way an entry leaves.
#[tokio::test]
async fn a_cutover_gives_the_users_their_places_back() {
    let runtime = counting_runtime(Arc::new(AtomicUsize::new(0)));
    let table = runtime.udp_sessions();
    let user: Arc<str> = Arc::from("user");
    let _live = live_sessions(
        table,
        now_unix(),
        user_datagrams(&user, UDP_SESSION_PER_USER_ENTRIES),
        |_| None,
    );

    assert_eq!(table.cutover(), UDP_SESSION_PER_USER_ENTRIES);

    assert_eq!(
        table
            .state
            .lock()
            .expect("udp session state")
            .held_by(&user),
        0
    );
}

/// The cap counts what a user holds now, so its places come back as its
/// sessions end -- every path that drops an entry walks them all, and the
/// count follows from there.
#[tokio::test]
async fn a_users_places_come_back_as_its_sessions_end() {
    let runtime = counting_runtime(Arc::new(AtomicUsize::new(0)));
    let flood: Arc<str> = Arc::from("flood");
    let now = now_unix();
    {
        let table = runtime.udp_sessions();
        let mut state = table.state.lock().expect("udp session state");
        for port in 0..UDP_SESSION_PER_USER_ENTRIES as u16 {
            let key = user_session_key(&flood, 50_000 + port);
            state.entry_for(
                &key,
                &table.live_entries,
                &table.user_traffic,
                |user_traffic| UdpSessionEntry::new(udp_session(key.clone(), now), user_traffic),
            );
        }
    }

    let swept = runtime
        .udp_sessions()
        .sweep_idle(now + UDP_SESSION_IDLE_SECONDS + 1);
    assert_eq!(swept, UDP_SESSION_PER_USER_ENTRIES);
    assert_eq!(
        runtime
            .udp_sessions()
            .state
            .lock()
            .expect("udp session state")
            .held_by(&flood),
        0
    );

    send_udp_flow_datagram(
        &runtime,
        user_face_datagram(&flood, 60_001, "udp-face/1/claimed"),
    )
    .await
    .expect("the user's places came back with its sessions");
}

#[tokio::test]
async fn ready_hub_retains_bounded_capacity_and_reuses_taken_buffer() {
    let runtime = counting_runtime(Arc::new(AtomicUsize::new(0)));
    let table = runtime.udp_sessions();
    let live = live_sessions(table, now_unix(), captured_datagrams(64), |_| None);
    let hub = table.pump_hub(0);

    let mut ring_cap = 0;
    let mut taken_ptr = std::ptr::null();
    for round in 0..1_000 {
        for (socket, _) in &live {
            assert!(socket.ready.list());
        }
        let taken = hub.take_ready(|_| true);
        assert_eq!(taken.len(), 64);
        for socket in &taken {
            socket.ready.queued.store(false, Ordering::Release);
        }
        let current_cap = hub.ring_capacity();
        let current_ptr = taken.as_ptr();
        if round == 0 {
            ring_cap = current_cap;
            taken_ptr = current_ptr;
            assert!(ring_cap >= 64);
        } else {
            assert_eq!(
                current_cap, ring_cap,
                "ready ring reallocated on round {round}"
            );
            assert_eq!(
                current_ptr, taken_ptr,
                "taken slice reallocated on round {round}"
            );
        }
    }
    table.close();
}

#[tokio::test]
async fn two_datagram_post_quantum_quic_initial_holds_and_routes_both_in_order() {
    let mut profile = RuntimeProfile::new("quic-two-dgram-route");
    profile.proxies = vec![crate::ProxyNode::socks5(
        "proxy",
        "Proxy",
        "198.51.100.10",
        1080,
        crate::Socks5NodeOptions {
            udp: true,
            ..Default::default()
        },
    )];
    profile.rules = vec![
        RouteRule {
            kind: RuleKind::DomainSuffix,
            payload: Some("douyinvod.com"),
            outbound: "DIRECT",
            no_resolve: false,
        },
        RouteRule {
            kind: RuleKind::Match,
            payload: None,
            outbound: "Proxy",
            no_resolve: false,
        },
    ]
    .into();
    let runtime = NativeCoreRuntime::compile(&profile);
    let (dgram1_bytes, dgram2_bytes) =
        crate::sniff::quic::build_two_datagram_quic_initial_for_test("v26-web.douyinvod.com");

    let make = |payload: Vec<u8>| UdpDatagram {
        flow_id: Some("tun-quic-pq".into()),
        pump_queue: Some(0),
        inbound: "tun",
        user: None,
        sub_session: None,
        source: SocketAddr::from(([192, 168, 137, 50], 55_123)),
        target: ConnectTarget {
            host: "203.0.113.88".into(),
            port: 443,
        },
        payload,
        process_name: None,
        process_path: None,
    };

    // Datagram #1 (key_share prefix before SNI) is held without prematurely
    // pinning the session to Proxy.
    send_udp_flow_datagram(&runtime, make(dgram1_bytes))
        .await
        .expect("hold first initial datagram");
    assert_eq!(
        runtime.udp_sessions().len(),
        0,
        "partial first Initial datagram must not pin route before SNI arrives"
    );

    // Datagram #2 completes SNI extraction and flushes both datagrams in order
    // onto the DIRECT outbound.
    send_udp_flow_datagram(&runtime, make(dgram2_bytes))
        .await
        .expect("reassemble and flush both initial datagrams");
    let sessions = runtime.udp_sessions().sessions_snapshot();
    assert_eq!(sessions.len(), 1);
    assert_eq!(&*sessions[0].outbound, "DIRECT");
    assert_eq!(sessions[0].packets_sent, 2);
    runtime.udp_sessions().close();
}

#[test]
fn late_owner_lookup_backfills_finished_udp_session_and_advances_cursor() {
    let table = UdpSessionTable::default();
    let now = 1_700_000_000;
    let key = udp_session_key(55_901);
    table.insert_for_test(udp_session(key.clone(), now));
    let first_id = {
        let mut state = table.state.lock().expect("udp session state");
        let entry = state.entries.get_mut(&key).expect("first UDP session");
        entry.owner_ticket = 7;
        entry.stats.id
    };

    assert_eq!(table.sweep_idle(now + UDP_SESSION_IDLE_SECONDS + 1), 1);
    let (initial_finished, cursor) = table.finished_since(0);
    assert_eq!(initial_finished.len(), 1);
    assert_eq!(initial_finished[0].session.id, first_id);
    assert_eq!(
        initial_finished[0].termination,
        crate::ConnectionTermination::Completed
    );
    assert!(initial_finished[0].session.process_name.is_none());

    // Even if the client reuses the same 2-tuple for a fresh session before the
    // first lookup completes, the late owner attribution updates the finished
    // record of `first_id` without polluting the replacement session.
    table.insert_for_test(udp_session(key.clone(), now + UDP_SESSION_IDLE_SECONDS + 2));
    table.finish_owner_lookup(
        &key,
        first_id,
        7,
        Some(&crate::attribution::ProcessInfo {
            name: Some("aweme".into()),
            path: Some("/Applications/Aweme".into()),
        }),
    );

    let (updates, next_cursor) = table.finished_since(cursor);
    assert!(next_cursor > cursor);
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].session.id, first_id);
    assert_eq!(updates[0].session.process_name.as_deref(), Some("aweme"));
    assert_eq!(
        updates[0].session.process_path.as_deref(),
        Some("/Applications/Aweme")
    );

    let live = table.sessions_snapshot();
    assert_eq!(live.len(), 1);
    assert_ne!(live[0].id, first_id);
    assert!(live[0].process_name.is_none());
}

#[tokio::test]
async fn zero_capture_reserve_allows_inbound_flows_to_fill_configured_udp_capacity() {
    let capacities = crate::CoreCapacityConfig {
        max_udp_sessions: 12,
        max_udp_associations: 16,
        udp_capture_reserve: 0,
        max_udp_sessions_per_user: 12,
        ..crate::CoreCapacityConfig::high_throughput()
    };
    let sessions = crate::runtime::NativeCoreSessionState::with_capacities(capacities);
    let snapshot = RuntimeSnapshot::compile_with_capacities(
        &self_test_profile(),
        NativeCoreEgressConfig::default(),
        NativeCoreCaptureConfig::default(),
        None,
        sessions.group_state.clone(),
        capacities,
    );
    let runtime = NativeCoreRuntime::pinned(Arc::new(snapshot), sessions);
    let alice: Arc<str> = Arc::from("alice");

    for port in 0..12_u16 {
        send_udp_flow_datagram(
            &runtime,
            user_face_datagram(&alice, 40_000 + port, &format!("udp-face/1/{port}")),
        )
        .await
        .expect("inbound user reaches 100% of configured UDP table when capture_reserve is 0");
    }
    assert_eq!(runtime.udp_sessions().len(), 12);

    let overflow = send_udp_flow_datagram(
        &runtime,
        user_face_datagram(&alice, 40_999, "udp-face/1/overflow"),
    )
    .await
    .expect_err("13th live stream exceeds configured max_udp_sessions");
    assert_eq!(overflow, "UDP Core flow limit reached");
}

#[tokio::test]
async fn server_datagram_face_and_shadowsocks_udp_ride_direct_pump_fast_path() {
    use crate::inbound::acceptor::{
        AcceptedDatagramFace, InboundDatagram, InboundDatagramReceiver, InboundDatagramResponder,
        InboundFuture,
    };
    use crate::inbound::dispatch::dispatch_accepted_datagrams;
    use crate::protocols::shadowsocks::acceptor::ShadowsocksUserTable;
    use crate::protocols::shadowsocks::codec::{open_udp_packet, parse_cipher, seal_udp_packet};
    use crate::protocols::shadowsocks::udp::serve_shadowsocks_udp_with_capacity;

    // Local UDP echo target.
    let echo = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0_u8; 2048];
        while let Ok((n, peer)) = echo.recv_from(&mut buf).await {
            let _ = echo.send_to(&buf[..n], peer).await;
        }
    });

    // 1. `AcceptedDatagramFace` fast path: packet 1 admits, packets 2..=6 go
    // directly through `LearnedUdpFlows` + `PumpDatagrams` (`pump_sent_packets >= 4`),
    // and batched responses return via `respond_batch`.
    struct ChannelReceiver(mpsc::Receiver<InboundDatagram>);
    impl InboundDatagramReceiver for ChannelReceiver {
        fn next(&mut self) -> InboundFuture<'_, Option<InboundDatagram>> {
            Box::pin(async move { Ok(self.0.recv().await) })
        }
    }
    struct BatchCountingResponder {
        tx: mpsc::UnboundedSender<Vec<u8>>,
        batches: Arc<AtomicUsize>,
    }
    impl InboundDatagramResponder for BatchCountingResponder {
        fn respond<'a>(
            &'a self,
            _source: SocketAddr,
            _sub_session: Option<u32>,
            _from: &'a ConnectTarget,
            payload: &'a [u8],
        ) -> InboundFuture<'a, ()> {
            let _ = self.tx.send(payload.to_vec());
            Box::pin(std::future::ready(Ok(())))
        }
        fn respond_batch<'a>(
            &'a self,
            responses: &'a [super::UdpFaceResponse],
        ) -> InboundFuture<'a, ()> {
            self.batches.fetch_add(1, Ordering::Relaxed);
            for r in responses {
                let _ = self.tx.send(r.payload.clone());
            }
            Box::pin(std::future::ready(Ok(())))
        }
    }

    let device = crate::NativeCoreDevice::compile(&self_test_profile());
    let (in_tx, in_rx) = mpsc::channel(16);
    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let batches = Arc::new(AtomicUsize::new(0));
    let face = AcceptedDatagramFace {
        inbound: "udp-associate",
        user: Some(Arc::from("alice")),
        receiver: Box::new(ChannelReceiver(in_rx)),
        responder: Box::new(BatchCountingResponder {
            tx: out_tx,
            batches: Arc::clone(&batches),
        }),
        idle: None,
    };
    let target = ConnectTarget {
        host: echo_addr.ip().to_string().into(),
        port: echo_addr.port(),
    };
    let client_src: SocketAddr = "198.51.100.10:50000".parse().unwrap();
    let face_device = device.clone();
    let face_task = tokio::spawn(async move {
        dispatch_accepted_datagrams(&face_device, Some(client_src), None, face).await
    });

    // First packet opens the `DIRECT` transport and arms `PumpDatagrams`.
    in_tx
        .send(InboundDatagram {
            source: Some(client_src),
            sub_session: None,
            target: target.clone(),
            payload: b"pkt-0".to_vec(),
        })
        .await
        .unwrap();
    assert_eq!(
        timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .unwrap()
            .unwrap(),
        b"pkt-0"
    );

    // Subsequent packets on the learned `(source, target)` ride `PumpDatagrams`
    // directly without touching the actor mailbox.
    for i in 1..=5_u8 {
        let msg = format!("pkt-{i}").into_bytes();
        in_tx
            .send(InboundDatagram {
                source: Some(client_src),
                sub_session: None,
                target: target.clone(),
                payload: msg.clone(),
            })
            .await
            .unwrap();
        assert_eq!(
            timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .unwrap()
                .unwrap(),
            msg
        );
    }
    assert!(
        device.udp_session_table().pump_sent_packets() >= 5,
        "established face datagrams must send directly via PumpDatagrams"
    );
    assert!(batches.load(Ordering::Relaxed) >= 1);
    drop(in_tx);
    face_task.await.unwrap().unwrap();

    // 2. Multi-user Shadowsocks UDP listener fast path: 1 responder task serves
    // multiple users on its dedicated hub, caches `client -> user` in O(1), and
    // sends packet 2+ directly via `PumpDatagrams`.
    let method = parse_cipher("aes-256-gcm").unwrap();
    let table = Arc::new(
        ShadowsocksUserTable::new(method)
            .with_user("u0", "pass-0")
            .unwrap()
            .with_user("u1", "pass-1")
            .unwrap()
            .with_user("bob", "bob-secret")
            .unwrap(),
    );
    let bob_key = table.user_key_by_name("bob").unwrap().to_vec();
    let ss_sock = Arc::new(
        tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap(),
    );
    let ss_addr = ss_sock.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let ss_device = device.clone();
    let ss_task = tokio::spawn(serve_shadowsocks_udp_with_capacity(
        ss_sock,
        ss_device,
        crate::protocols::shadowsocks::acceptor::ShadowsocksReloadableUsers::new(table),
        Arc::new(AtomicU64::new(0)),
        128,
        shutdown_rx,
    ));

    let client_sock = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let mut recv_buf = [0_u8; 2048];
    for i in 0..5_u8 {
        let plain = format!("ss-fast-{i}").into_bytes();
        let wire = seal_udp_packet(method, &bob_key, &target, &plain).unwrap();
        client_sock.send_to(&wire, ss_addr).await.unwrap();
        let (n, _) = timeout(Duration::from_secs(2), client_sock.recv_from(&mut recv_buf))
            .await
            .unwrap()
            .unwrap();
        let (_, echoed) = open_udp_packet(method, &bob_key, &recv_buf[..n]).unwrap();
        assert_eq!(echoed, plain);
    }
    assert!(
        device.udp_session_table().pump_sent_packets() >= 4,
        "established Shadowsocks server UDP datagrams must send directly via PumpDatagrams"
    );

    let _ = shutdown_tx.send(true);
    ss_task.await.unwrap();
    let users = device.per_user_traffic();
    let bob = users.iter().find(|u| u.user == "bob").expect("bob ledger");
    assert_eq!(bob.total_udp_flows, 1);
    assert_eq!(bob.active_udp_flows, 0);
    assert!(bob.upload_bytes >= 45 && bob.download_bytes >= 45);
    device.close();
}

#[tokio::test]
async fn a_capped_user_and_full_table_evict_quiet_streams_oldest_first_while_keeping_active_ones() {
    let runtime = counting_runtime(Arc::new(AtomicUsize::new(0)));
    let table = runtime.udp_sessions();
    let now = now_unix();
    let alice: Arc<str> = Arc::from("alice");

    // Fill `alice`'s 64-session cap: first 16 are abandoned streams quiet for
    // 70..85s (`>= UDP_STREAM_QUIET_YIELD_SECONDS`), remaining 48 are active
    // streams (`now - 10s`).
    let live = live_sessions(
        table,
        now,
        user_datagrams(&alice, UDP_SESSION_PER_USER_ENTRIES),
        |index| {
            Some(if index < 16 {
                let quiet_at = now - 85 + index as i64;
                (quiet_at - 10, quiet_at, 20)
            } else {
                (now - 20, now - 10, 20)
            })
        },
    );

    send_udp_flow_datagram(
        &runtime,
        user_face_datagram(&alice, 61_000, "udp-face/alice/new"),
    )
    .await
    .expect("abandoned >=60s quiet streams yield LRU slots to the user's new flow");

    let user_batch = (UDP_SESSION_PER_USER_ENTRIES / 8).max(1);
    for (index, (socket, _)) in live.iter().enumerate() {
        assert_eq!(
            socket.accepts_sends(),
            index >= user_batch,
            "oldest {user_batch} quiet streams should be evicted first (index {index})"
        );
    }
}

#[tokio::test]
async fn identity_lease_invalidates_evicted_pump_send_and_fast_path_refreshes_lru() {
    let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = echo.local_addr().unwrap().port();
    let mut profile = self_test_profile();
    profile.dns.enabled = true;
    profile.dns.enhanced_mode = crate::dns::config::DnsMode::FakeIp;
    profile.dns.use_system_hosts = false;
    profile.dns.hosts = vec![crate::dns::config::DnsHost {
        pattern: "+.localhost".parse().unwrap(),
        addresses: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    }];
    profile.rules = vec![
        RouteRule {
            kind: RuleKind::DomainSuffix,
            payload: Some("localhost"),
            outbound: "DIRECT",
            no_resolve: false,
        },
        RouteRule {
            kind: RuleKind::Match,
            payload: None,
            outbound: "REJECT",
            no_resolve: false,
        },
    ]
    .into();
    let core = crate::NativeCoreDevice::compile(&profile);
    let runtime = core.pinned_runtime();
    let table = runtime.udp_sessions();
    let client: SocketAddr = "10.0.0.2:41000".parse().unwrap();

    let fake_ips: Vec<Ipv4Addr> = (0..=UDP_ASSOCIATIONS_PER_OWNER)
        .map(|i| {
            runtime
                .fake_dns()
                .allocate_ipv4(&format!("h{i}.localhost"))
                .unwrap()
        })
        .collect();

    let send_tun = |ip: Ipv4Addr, payload: &'static [u8]| {
        send_udp_flow_datagram(
            &runtime,
            UdpDatagram {
                flow_id: Some(format!("{PUMP_FLOW_PREFIX}{client}")),
                pump_queue: Some(0),
                inbound: "tun",
                user: None,
                sub_session: None,
                source: client,
                target: ConnectTarget::from_ipv4(ip, port),
                payload: payload.to_vec(),
                process_name: None,
                process_path: None,
            },
        )
    };

    let mut buf = [0_u8; 64];
    for &ip in &fake_ips[..UDP_ASSOCIATIONS_PER_OWNER] {
        assert!(send_tun(ip, b"open").await.unwrap().enqueued);
        timeout(Duration::from_secs(2), echo.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
    }

    let dst0 = SocketAddr::new(IpAddr::V4(fake_ips[0]), port);
    let dst1 = SocketAddr::new(IpAddr::V4(fake_ips[1]), port);
    let key = UdpSessionKey {
        user: None,
        face_flow: None,
        sub_session: None,
        source: client,
    };
    let old_unix = now_unix() - 30;
    {
        let mut state = table.state.lock().expect("udp session state");
        let entry = state.entries.get_mut(&key).unwrap();
        for idx in [0, 1] {
            let assoc = AssociationKey::Virtual {
                client_host: fake_ips[idx].into(),
                logical_host: format!("h{idx}.localhost").into(),
                port,
            };
            entry
                .identities
                .get_mut(&assoc)
                .unwrap()
                .lease
                .set_used_at_for_test(old_unix);
        }
    }

    let pump0 = table
        .pump_send(&runtime, client, dst0)
        .expect("pump0 ready");
    let pump1 = table
        .pump_send(&runtime, client, dst1)
        .expect("pump1 ready");
    assert!(pump0.is_live() && pump1.is_live());

    // Wait until the DIRECT socket publishes `pump_io` or sends via mailbox,
    // refreshing `pump0`'s `IdentityLease::used_at_unix` to `now_unix()`.
    assert!(matches!(
        pump0.send(table, b"fast-refresh"),
        PumpSend::Sent | PumpSend::Queued
    ));
    timeout(Duration::from_secs(2), echo.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();

    // Admitting the 65th Virtual identity must evict `dst1` (still at `old_unix`)
    // rather than active fast-path `dst0`, and immediately kill `pump1`'s lease.
    assert!(
        send_tun(fake_ips[UDP_ASSOCIATIONS_PER_OWNER], b"evict")
            .await
            .unwrap()
            .enqueued
    );
    timeout(Duration::from_secs(2), echo.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();

    assert!(
        pump0.is_live(),
        "fast-path send refreshed LRU so active flow was preserved"
    );
    assert!(
        !pump1.is_live(),
        "evicted Virtual identity must immediately invalidate its PumpUdpSend lease"
    );
    assert!(matches!(pump1.send(table, b"stale"), PumpSend::Stale));
    core.close();
}

#[tokio::test]
async fn face_pump_send_rejects_explicit_domains_unless_strict_global_passes_name() {
    use crate::dns::config::{DnsRoute, DnsUpstream};

    // 1. Rule mode over a proxy connector: explicit domain must return `None`
    // so `TargetResolver` honours `hosts`, split DNS, and TTL; IP literal hits.
    let connects = Arc::new(AtomicUsize::new(0));
    let runtime = counting_runtime(Arc::clone(&connects));
    let table = runtime.udp_sessions();
    let user: Option<Arc<str>> = Some(Arc::from("alice"));
    let src_a: SocketAddr = "198.51.100.10:51000".parse().unwrap();
    let domain_target = ConnectTarget {
        host: "example.com".into(),
        port: 443,
    };
    let ip_target = ConnectTarget {
        host: "203.0.113.20".into(),
        port: 443,
    };
    let hub = ReadyHub::default();

    for target in [&domain_target, &ip_target] {
        send_udp_flow_datagram_for_hub(
            &runtime,
            UdpDatagram {
                flow_id: Some("udp-face/9".into()),
                pump_queue: None,
                inbound: "socks5-udp",
                user: user.clone(),
                sub_session: None,
                source: src_a,
                target: target.clone(),
                payload: b"hello".to_vec(),
                process_name: None,
                process_path: None,
            },
            hub.clone(),
        )
        .await
        .unwrap();
    }
    assert!(
        table
            .face_pump_send(&runtime, &user, "udp-face/9", None, src_a, &domain_target)
            .is_none(),
        "explicit domain outside strict-global pass-through must not bypass TargetResolver"
    );
    assert!(
        table
            .face_pump_send(&runtime, &user, "udp-face/9", None, src_a, &ip_target)
            .is_some(),
        "numeric target on non-tun inbound face rides PumpUdpSend"
    );

    // 2. Strict global mode with only the local system resolver (`passes_name == true`)
    // + `sub_session: Some(77)` surviving client `SocketAddr` migration.
    let mut strict_profile = RuntimeProfile::new("strict-pass-face");
    strict_profile.traffic_policy_mode = crate::profile::TrafficPolicyMode::Global;
    strict_profile.global_outbound = Some("Counting".into());
    strict_profile.dns.enabled = true;
    strict_profile.dns.nameservers = vec![DnsUpstream {
        route: Some(DnsRoute::Direct),
        ..DnsUpstream::system()
    }];
    let mut snapshot = RuntimeSnapshot::compile(
        &strict_profile,
        NativeCoreEgressConfig::default(),
        NativeCoreCaptureConfig::default(),
        None,
        crate::policy_group::GroupStateTable::default(),
    );
    snapshot.insert_outbound_for_test(
        "Counting",
        Arc::new(CountingDatagramConnector {
            connects: Arc::default(),
        }),
    );
    let strict_runtime =
        NativeCoreRuntime::pinned(Arc::new(snapshot), NativeCoreSessionState::default());
    let strict_table = strict_runtime.udp_sessions();
    send_udp_flow_datagram_for_hub(
        &strict_runtime,
        UdpDatagram {
            flow_id: Some("udp-face/strict".into()),
            pump_queue: None,
            inbound: "vless",
            user: user.clone(),
            sub_session: Some(77),
            source: src_a,
            target: domain_target.clone(),
            payload: b"xudp-0".to_vec(),
            process_name: None,
            process_path: None,
        },
        ReadyHub::default(),
    )
    .await
    .unwrap();
    let migrated_src: SocketAddr = "203.0.113.88:62000".parse().unwrap();
    assert!(
        strict_table
            .face_pump_send(
                &strict_runtime,
                &user,
                "udp-face/strict",
                Some(77),
                migrated_src,
                &domain_target,
            )
            .is_some(),
        "strict-global pass-through domain with sub_session survives client address migration"
    );
}

#[tokio::test]
async fn global_max_udp_queued_bytes_caps_mailboxes_and_releases_on_close() {
    let capacities = crate::CoreCapacityConfig {
        max_udp_queued_bytes: 512 * 1024,
        ..crate::CoreCapacityConfig::default()
    };
    let sessions = NativeCoreSessionState::with_capacities(capacities);
    let mut profile = RuntimeProfile::new("udp-global-byte-cap");
    profile.rules = vec![RouteRule {
        kind: RuleKind::Match,
        payload: None,
        outbound: "Blocking",
        no_resolve: false,
    }]
    .into();
    let mut snapshot = RuntimeSnapshot::compile_with_capacities(
        &profile,
        NativeCoreEgressConfig::default(),
        NativeCoreCaptureConfig::default(),
        None,
        sessions.group_state.clone(),
        capacities,
    );
    snapshot.insert_outbound_for_test("Blocking", Arc::new(BlockingDatagramConnector));
    let runtime = NativeCoreRuntime::pinned(Arc::new(snapshot), sessions);
    let table = runtime.udp_sessions();

    // First send on `flow-a` wakes the actor, which pops 1 chunk and parks on
    // `BlockingDatagramSender`; 8 more 64 KiB chunks fill the 512 KiB global budget.
    let chunk = vec![0x5a_u8; 64 * 1024];
    for _ in 0..16 {
        let out = send_udp_flow_datagram(
            &runtime,
            UdpDatagram {
                flow_id: Some("udp-face/1/a".into()),
                pump_queue: None,
                inbound: "udp-associate",
                user: None,
                sub_session: None,
                source: "127.0.0.1:54501".parse().unwrap(),
                target: ConnectTarget {
                    host: "203.0.113.9".into(),
                    port: 443,
                },
                payload: chunk.clone(),
                process_name: None,
                process_path: None,
            },
        )
        .await
        .unwrap();
        tokio::task::yield_now().await;
        if !out.enqueued {
            break;
        }
    }
    assert_eq!(table.queued_bytes(), 512 * 1024);

    // A brand-new session `flow-b` has an empty local mailbox, yet is refused
    // without blocking because the global `max_udp_queued_bytes` cap is full.
    let drops_before = table.send_drops();
    let b_first = send_udp_flow_datagram(
        &runtime,
        UdpDatagram {
            flow_id: Some("udp-face/2/b".into()),
            pump_queue: None,
            inbound: "udp-associate",
            user: None,
            sub_session: None,
            source: "127.0.0.1:54502".parse().unwrap(),
            target: ConnectTarget {
                host: "203.0.113.10".into(),
                port: 443,
            },
            payload: vec![0x11; 4096],
            process_name: None,
            process_path: None,
        },
    )
    .await
    .unwrap();
    assert!(!b_first.enqueued);
    assert_eq!(table.send_drops(), drops_before + 1);

    // Scoped prefix close tears down `flow-a`, releasing all 512 KiB back to the budget.
    assert_eq!(table.close_flows_with_prefix("udp-face/1/"), 1);
    timeout(Duration::from_secs(2), async {
        while table.queued_bytes() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let b_retry = send_udp_flow_datagram(
        &runtime,
        UdpDatagram {
            flow_id: Some("udp-face/2/b".into()),
            pump_queue: None,
            inbound: "udp-associate",
            user: None,
            sub_session: None,
            source: "127.0.0.1:54502".parse().unwrap(),
            target: ConnectTarget {
                host: "203.0.113.10".into(),
                port: 443,
            },
            payload: vec![0x11; 4096],
            process_name: None,
            process_path: None,
        },
    )
    .await
    .unwrap();
    assert!(b_retry.enqueued);
    table.close();
}

#[tokio::test]
async fn per_identity_reroute_keeps_unchanged_sibling_identities_and_sockets_alive() {
    use crate::profile::{PolicyGroup, PolicyGroupKind, ProxyNode};

    let mut profile = RuntimeProfile::new("udp-per-identity-reroute");
    profile.proxies = vec![
        ProxyNode::direct("node-a", "NodeA", Some("127.0.0.1".into()), Some(1)),
        ProxyNode::direct("node-b", "NodeB", Some("127.0.0.1".into()), Some(1)),
    ];
    profile.groups = vec![PolicyGroup {
        id: "choice".into(),
        name: "Choice".into(),
        kind: PolicyGroupKind::Select,
        members: vec!["NodeA".into(), "NodeB".into()].into(),
        interval_seconds: None,
        test_url: None,
        selected: Some("NodeA".into()),
    }];
    profile.rules = vec![
        RouteRule {
            kind: RuleKind::DstPort,
            payload: Some("3478"),
            outbound: "DIRECT",
            no_resolve: false,
        },
        RouteRule {
            kind: RuleKind::Match,
            payload: None,
            outbound: "Choice",
            no_resolve: false,
        },
    ]
    .into();
    let core = crate::NativeCoreDevice::compile(&profile);
    let runtime = core.pinned_runtime();
    let table = runtime.udp_sessions();
    let src: SocketAddr = "10.0.0.2:54600".parse().unwrap();
    let stun_dst: SocketAddr = "127.0.0.1:3478".parse().unwrap();
    let app_dst: SocketAddr = "127.0.0.1:4443".parse().unwrap();

    for dst in [stun_dst, app_dst] {
        send_udp_flow_datagram(
            &runtime,
            UdpDatagram {
                flow_id: Some(format!("{PUMP_FLOW_PREFIX}{src}")),
                pump_queue: Some(0),
                inbound: "tun",
                user: None,
                sub_session: None,
                source: src,
                target: ConnectTarget::from_socket_addr(dst),
                payload: b"ping".to_vec(),
                process_name: None,
                process_path: None,
            },
        )
        .await
        .unwrap();
    }
    assert_eq!(table.len(), 1);
    assert_eq!(table.session_socket_count(), 2);

    let pump_direct = table
        .pump_send(&runtime, src, stun_dst)
        .expect("direct pump");
    let pump_node_a = table.pump_send(&runtime, src, app_dst).expect("NodeA pump");
    assert!(pump_direct.is_live() && pump_node_a.is_live());

    // Switch `Choice` from `NodeA` to `NodeB`: only `app_dst` changes route;
    // `stun_dst` (`DIRECT`) must stay alive on the same session entry and socket!
    let prepared = core
        .prepare_policy_update(&[crate::CorePolicyUpdate::SelectGroup {
            group: "Choice".into(),
            member: "NodeB".into(),
        }])
        .unwrap();
    core.apply_policy_update(prepared).unwrap();

    assert_eq!(
        table.len(),
        1,
        "entry with surviving DIRECT identity stays open"
    );
    assert_eq!(
        table.session_socket_count(),
        1,
        "only NodeA's socket was closed"
    );
    assert!(
        pump_direct.is_live(),
        "unchanged sibling identity keeps its EIM socket and lease"
    );
    assert!(
        !pump_node_a.is_live(),
        "rerouted identity's lease is killed immediately"
    );
    core.close();
}

#[tokio::test]
async fn deferred_udp_tasks_closed_mid_flight_never_create_orphan_sessions_or_upstream_dials() {
    use crate::dns::config::{DnsRoute, DnsTransport, DnsUpstream};
    use hickory_proto::op::ResponseCode;
    use hickory_proto::rr::{rdata::A, RData, Record, RecordType};

    let dns_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let dns_addr = dns_socket.local_addr().unwrap();

    let mut profile = RuntimeProfile::new("deferred-udp-close-fence");
    profile.dns.enabled = true;
    profile.dns.nameservers = vec![DnsUpstream {
        transport: DnsTransport::Udp,
        host: dns_addr.ip().to_string(),
        port: dns_addr.port(),
        path: String::new(),
        server_name: None,
        route: Some(DnsRoute::Direct),
    }];
    profile.rules = vec![
        RouteRule {
            kind: RuleKind::DomainSuffix,
            payload: Some("quic.example"),
            outbound: "Counting",
            no_resolve: false,
        },
        RouteRule {
            kind: RuleKind::IpCidr,
            payload: Some("203.0.113.0/24"),
            outbound: "Counting",
            no_resolve: false,
        },
        RouteRule {
            kind: RuleKind::Match,
            payload: None,
            outbound: "REJECT",
            no_resolve: false,
        },
    ]
    .into();

    let connects = Arc::new(AtomicUsize::new(0));
    let mut snapshot = RuntimeSnapshot::compile(
        &profile,
        NativeCoreEgressConfig {
            ipv6_enabled: false,
            ..Default::default()
        },
        NativeCoreCaptureConfig::default(),
        None,
        crate::policy_group::GroupStateTable::default(),
    );
    snapshot.insert_outbound_for_test(
        "Counting",
        Arc::new(CountingDatagramConnector {
            connects: Arc::clone(&connects),
        }),
    );
    let runtime = NativeCoreRuntime::pinned(Arc::new(snapshot), NativeCoreSessionState::default());
    let table = runtime.udp_sessions();
    let hub = ReadyHub::new();

    // 1. `NeedsAddress` deferred task closed via `close_flows_with_prefix` while DNS is in flight.
    send_udp_flow_datagram_for_hub(
        &runtime,
        UdpDatagram {
            flow_id: Some("udp-face/42/1".into()),
            pump_queue: None,
            inbound: "udp-associate",
            user: Some(Arc::from("alice")),
            sub_session: None,
            source: "198.51.100.10:50001".parse().unwrap(),
            target: ConnectTarget {
                host: "deferred-prefix.test".into(),
                port: 443,
            },
            payload: b"hello-prefix".to_vec(),
            process_name: None,
            process_path: None,
        },
        hub.clone(),
    )
    .await
    .unwrap();

    let mut dns_buf = [0_u8; 1500];
    let (dns_len_1, dns_peer_1) =
        timeout(Duration::from_secs(2), dns_socket.recv_from(&mut dns_buf))
            .await
            .expect("DNS query arrives while deferred UDP task waits in rule_address")
            .unwrap();
    assert_eq!(
        table.resolving.available_permits(),
        UDP_RESOLVING_DATAGRAMS - 1
    );
    assert_eq!(table.len(), 0);

    // Close the face namespace while DNS resolution is parked in flight.
    assert_eq!(table.close_flows_with_prefix("udp-face/42/"), 0);

    // Release the DNS response resolving to 203.0.113.7 (matching IP-CIDR -> Counting).
    let req_1 = crate::dns::wire::decode(&dns_buf[..dns_len_1]).unwrap();
    let mut resp_1 = crate::dns::wire::response(&req_1, ResponseCode::NoError);
    if let Some(q) = req_1.queries.first() {
        assert_eq!(q.query_type(), RecordType::A);
        resp_1.add_answer(Record::from_rdata(
            q.name().clone(),
            60,
            RData::A(A(Ipv4Addr::new(203, 0, 113, 7))),
        ));
    }
    dns_socket
        .send_to(&crate::dns::wire::encode(&resp_1).unwrap(), dns_peer_1)
        .await
        .unwrap();

    timeout(Duration::from_secs(2), async {
        while table.resolving.available_permits() != UDP_RESOLVING_DATAGRAMS {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("deferred DNS-resolving task finishes");
    assert_eq!(
        connects.load(AtomicOrdering::SeqCst),
        0,
        "fenced prefix close must prevent post-DNS upstream dial"
    );
    assert_eq!(table.len(), 0, "no orphan UDP session entry may be created");
    assert_eq!(table.live_entries.load(Ordering::Acquire), 0);

    // 2. `NeedsAddress` deferred task closed via exact `close_flow` while DNS is in flight.
    send_udp_flow_datagram_for_hub(
        &runtime,
        UdpDatagram {
            flow_id: Some("udp-face/99/exact".into()),
            pump_queue: None,
            inbound: "udp-associate",
            user: Some(Arc::from("bob")),
            sub_session: None,
            source: "198.51.100.20:50002".parse().unwrap(),
            target: ConnectTarget {
                host: "deferred-exact.test".into(),
                port: 443,
            },
            payload: b"hello-exact".to_vec(),
            process_name: None,
            process_path: None,
        },
        hub.clone(),
    )
    .await
    .unwrap();

    let (dns_len_2, dns_peer_2) =
        timeout(Duration::from_secs(2), dns_socket.recv_from(&mut dns_buf))
            .await
            .expect("second DNS query arrives")
            .unwrap();
    assert_eq!(table.close_flow("udp-face/99/exact"), 0);

    let req_2 = crate::dns::wire::decode(&dns_buf[..dns_len_2]).unwrap();
    let mut resp_2 = crate::dns::wire::response(&req_2, ResponseCode::NoError);
    if let Some(q) = req_2.queries.first() {
        resp_2.add_answer(Record::from_rdata(
            q.name().clone(),
            60,
            RData::A(A(Ipv4Addr::new(203, 0, 113, 8))),
        ));
    }
    dns_socket
        .send_to(&crate::dns::wire::encode(&resp_2).unwrap(), dns_peer_2)
        .await
        .unwrap();

    timeout(Duration::from_secs(2), async {
        while table.resolving.available_permits() != UDP_RESOLVING_DATAGRAMS {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("second deferred task finishes");
    assert_eq!(connects.load(AtomicOrdering::SeqCst), 0);
    assert_eq!(table.len(), 0);
    assert_eq!(table.live_entries.load(Ordering::Acquire), 0);

    // 3. `HoldQuicInitial` buffered fragment cancelled immediately on `close_flows_with_prefix`.
    let (part1, _part2) =
        crate::sniff::quic::build_two_datagram_quic_initial_for_test("media.quic.example");
    send_udp_flow_datagram_for_hub(
        &runtime,
        UdpDatagram {
            flow_id: Some("udp-face/77/quic".into()),
            pump_queue: None,
            inbound: "udp-associate",
            user: Some(Arc::from("carol")),
            sub_session: None,
            source: "198.51.100.30:50003".parse().unwrap(),
            target: ConnectTarget {
                host: "203.0.113.55".into(),
                port: 443,
            },
            payload: part1,
            process_name: None,
            process_path: None,
        },
        hub,
    )
    .await
    .unwrap();
    assert_eq!(table.pending_quic_count.load(Ordering::Acquire), 1);
    assert_eq!(table.close_flows_with_prefix("udp-face/77/"), 0);
    assert_eq!(
        table.pending_quic_count.load(Ordering::Acquire),
        0,
        "scoped flow close must immediately cancel and drop held QUIC Initial fragments"
    );

    runtime.task_tracker().close();
    runtime.task_tracker().wait().await;
    assert_eq!(connects.load(AtomicOrdering::SeqCst), 0);
    assert_eq!(table.len(), 0);
}
