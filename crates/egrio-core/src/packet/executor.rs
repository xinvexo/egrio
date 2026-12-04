#[cfg(test)]
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::sync::{mpsc, Semaphore};

use super::frame::{
    build_udp_packet, parse_packet_flow, parse_udp_datagram, udp_endpoints, IpTransportProtocol,
};
use super::icmp::EchoRequest;
use super::pipeline::{
    classify_captured_packet, classify_icmp_packet, is_dns_hijack, is_multicast_or_interface_drop,
    PacketCoreAction,
};
use crate::attribution::ClientOwner;
use crate::dns::resolver::{plan_dns_query, DnsQueryPlan, DnsQueryTransport};
use crate::packet::CapturedPacket;
use crate::runtime::NativeCoreRuntime;
use crate::udp::{
    drain_pump_replies_from_hub, send_captured_udp_datagram, CapturedUdpOutcome, PumpReplies,
    ReadyHub, UdpSessionTable, UdpTrain,
};

/// Lean execution outcome for the capture pump.
pub(crate) struct PumpPacketOutcome {
    pub(crate) action: PacketCoreAction,
    pub(crate) emitted_packet: Option<Vec<u8>>,
}

/// Packets the Core answers after the packet that asked: a DNS answer from an
/// upstream, a relayed ICMP echo reply.
#[derive(Debug)]
pub(crate) enum Answer {
    /// A UDP datagram the pump fragments to the link MTU.
    Dns(Vec<u8>),
    /// A whole packet no larger than the request that asked for it.
    Echo(Vec<u8>),
}

/// Captured DNS queries the Core answers itself (blocked, Fake-IP, empty,
/// loopback) are answered on the packet pump at once; a query bound for an
/// upstream resolves off the pump, so a slow upstream never stalls other
/// flows, and a relayed echo waits off the pump for its reply. Those answers
/// return through this bounded queue, and at most `IN_FLIGHT` resolve at
/// once; excess requests are dropped like any lost datagram and the client
/// retries.
#[derive(Clone, Debug)]
pub(crate) struct AnswerSink {
    answers: mpsc::Sender<Answer>,
    in_flight: Arc<Semaphore>,
}

impl AnswerSink {
    const IN_FLIGHT: usize = 256;

    pub(crate) fn channel() -> (Self, mpsc::Receiver<Answer>) {
        let (answers, receiver) = mpsc::channel(Self::IN_FLIGHT);
        (
            Self {
                answers,
                in_flight: Arc::new(Semaphore::new(Self::IN_FLIGHT)),
            },
            receiver,
        )
    }
}

/// Executes one non-TCP packet capture queue `queue` read for the capture pump:
/// parses the packet once, handles ICMP, multicast, DNS hijack, and stale
/// Fake-IPs with zero payload copy, and dispatches captured UDP in a single
/// pass (avoiding duplicate QUIC AEAD decryption and duplicate rule matching).
pub(crate) async fn execute_pump_packet(
    runtime: &NativeCoreRuntime,
    queue: usize,
    packet: &CapturedPacket,
    answers: &AnswerSink,
) -> Result<PumpPacketOutcome, String> {
    let flow = parse_packet_flow(&packet.bytes).map_err(|error| error.to_string())?;
    if flow.protocol == IpTransportProtocol::Icmp {
        let action = classify_icmp_packet(runtime, &flow, packet);
        let emitted_packet = match action {
            PacketCoreAction::IcmpEchoReply => answer_echo_raw(packet),
            PacketCoreAction::IcmpEchoRelay => {
                relay_echo_raw(runtime, packet, answers)?;
                None
            }
            _ => None,
        };
        return Ok(PumpPacketOutcome {
            action,
            emitted_packet,
        });
    }
    let hijacked_dns = is_dns_hijack(runtime, &flow);
    if is_multicast_or_interface_drop(runtime, &flow, hijacked_dns) {
        return Ok(PumpPacketOutcome {
            action: PacketCoreAction::MulticastDrop,
            emitted_packet: None,
        });
    }
    if hijacked_dns {
        let emitted_packet = if flow.protocol == IpTransportProtocol::Udp {
            answer_dns_packet_raw(runtime, packet, answers)?
        } else {
            None
        };
        return Ok(PumpPacketOutcome {
            action: PacketCoreAction::DnsCapture,
            emitted_packet,
        });
    }
    if flow.protocol != IpTransportProtocol::Udp {
        let (action, _) = classify_captured_packet(runtime, packet)?;
        return Ok(PumpPacketOutcome {
            action,
            emitted_packet: None,
        });
    }
    let action = relay_udp_packet_single_pass(runtime, queue, packet)?;
    Ok(PumpPacketOutcome {
        action,
        emitted_packet: None,
    })
}

/// How long a relayed echo waits for its reply.
const ECHO_WAIT: std::time::Duration = std::time::Duration::from_secs(4);

/// Answers an echo request to the fake-IP range on the spot: the block is
/// virtual, so there is no host to ask.
fn answer_echo_raw(packet: &CapturedPacket) -> Option<Vec<u8>> {
    EchoRequest::parse(&packet.bytes).and_then(|request| request.reply())
}

/// Sends an echo request routed DIRECT over the physical uplink, to the
/// name's address when it was sent to a fake IP; its reply arrives later
/// through `answers`, framed as from the address pinged. A lost or refused
/// echo, or a name that does not resolve, simply gets no reply.
fn relay_echo_raw(
    runtime: &NativeCoreRuntime,
    packet: &CapturedPacket,
    answers: &AnswerSink,
) -> Result<(), String> {
    let request = EchoRequest::parse(&packet.bytes).ok_or("ICMP echo request is malformed")?;
    let permit = Arc::clone(&answers.in_flight)
        .try_acquire_owned()
        .map_err(|_| "ICMP echo dropped: answer queue is full".to_string())?;
    let sender = answers.answers.clone();
    let cancel = runtime.connection_cancellation();
    let task_runtime = runtime.clone();
    let name = runtime.fake_dns_domain_for_ip(request.destination);
    // Tracked like any Core session, so cutover and close wait for it.
    runtime.task_tracker().spawn(async move {
        let _permit = permit;
        let echo = async {
            let target = match name {
                Some(host) => task_runtime
                    .egress()
                    .udp_direct_addr_for_target(&crate::target::ConnectTarget {
                        host: host.into(),
                        port: 0,
                    })
                    .await?
                    .ip(),
                None => request.destination,
            };
            task_runtime
                .egress()
                .echo(target, &request.payload, ECHO_WAIT)
                .await
        };
        let echoed = tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            echoed = echo => echoed,
        };
        if let Some(reply) = echoed.ok().and_then(|()| request.reply()) {
            let _ = sender.send(Answer::Echo(reply)).await;
        }
    });
    Ok(())
}

fn answer_dns_packet_raw(
    runtime: &NativeCoreRuntime,
    packet: &CapturedPacket,
    dns: &AnswerSink,
) -> Result<Option<Vec<u8>>, String> {
    let (source, destination, payload_range) = match udp_endpoints(&packet.bytes) {
        Some(parts) => parts,
        None => {
            let err = parse_udp_datagram(&packet.bytes).unwrap_err();
            return Err(err.to_string());
        }
    };
    let payload = &packet.bytes[payload_range];
    let plan = plan_dns_query(
        runtime,
        payload,
        packet.process_name_str(),
        packet.process_path_str(),
        DnsQueryTransport::Udp,
    );
    let query = match plan {
        Ok(DnsQueryPlan::Answered(reply)) => {
            let answer = build_udp_packet(
                destination.ip(),
                source.ip(),
                destination.port(),
                source.port(),
                &reply,
            );
            return Ok(match answer {
                Ok(answer) => Some(answer),
                Err(_) => {
                    runtime.udp_sessions().record_dns_answer_failure();
                    None
                }
            });
        }
        Ok(DnsQueryPlan::Upstream(query)) => query,
        Err(_) => {
            runtime.udp_sessions().record_dns_answer_failure();
            return Ok(None);
        }
    };
    let permit = Arc::clone(&dns.in_flight)
        .try_acquire_owned()
        .map_err(|_| "captured DNS query dropped: answer queue is full".to_string())?;
    let answers = dns.answers.clone();
    let cancel = runtime.connection_cancellation();
    let task_runtime = runtime.clone();
    // Tracked like any Core session, so cutover and close wait for it.
    runtime.task_tracker().spawn(async move {
        let _permit = permit;
        let response = tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            response = query.exchange(&task_runtime) => response,
        };
        let packet = response.and_then(|response| {
            build_udp_packet(
                destination.ip(),
                source.ip(),
                destination.port(),
                source.port(),
                &response,
            )
            .map_err(|error| error.to_string())
        });
        match packet {
            Ok(packet) => {
                let _ = answers.send(Answer::Dns(packet)).await;
            }
            Err(_) => task_runtime.udp_sessions().record_dns_answer_failure(),
        }
    });
    Ok(None)
}

fn relay_udp_packet_single_pass(
    runtime: &NativeCoreRuntime,
    queue: usize,
    packet: &CapturedPacket,
) -> Result<PacketCoreAction, String> {
    let (source, destination, payload_range) = match udp_endpoints(&packet.bytes) {
        Some(parts) => parts,
        None => {
            let err = parse_udp_datagram(&packet.bytes).unwrap_err();
            return Err(err.to_string());
        }
    };
    let mapped_domain = runtime.fake_dns_domain_for_ip(destination.ip());
    if mapped_domain.is_none() && runtime.is_stale_fake_target(destination.ip()) {
        return Ok(PacketCoreAction::Reject);
    }
    let ready_process;
    let (process, pending_owner) = match &packet.process {
        ClientOwner::Known(process) => (process.as_deref(), None),
        ClientOwner::Pending(lookup) => match lookup.ready() {
            Some(process) => {
                ready_process = process;
                (ready_process.as_deref(), None)
            }
            None => (None, Some(lookup.clone())),
        },
    };
    let outcome = send_captured_udp_datagram(
        runtime,
        queue,
        source,
        destination,
        mapped_domain,
        &packet.bytes[payload_range],
        process,
        pending_owner,
    )?;
    Ok(match outcome {
        CapturedUdpOutcome::DirectUdp => PacketCoreAction::DirectUdp,
        CapturedUdpOutcome::ProxyUdp => PacketCoreAction::ProxyUdp,
        CapturedUdpOutcome::Rejected => PacketCoreAction::Reject,
        CapturedUdpOutcome::Unsupported => PacketCoreAction::Unsupported,
    })
}

/// Bound on datagrams drained per device-loop sweep ("一切有界").
const PACKET_UDP_DRAIN_MAX_DATAGRAMS: usize = 64;

#[cfg(test)]
fn packet_udp_flow_id(source: SocketAddr) -> String {
    format!("{}{source}", crate::udp::PUMP_FLOW_PREFIX)
}

/// Drains upstream UDP replies directly for a capture pump without pinning a
/// `NativeCoreRuntime`.
pub(crate) async fn drain_pump_udp_packets(
    table: &UdpSessionTable,
    hub: &ReadyHub,
    queue: usize,
    max_datagrams: usize,
    train_mtu: Option<usize>,
) -> UdpOutput {
    if max_datagrams == 0 {
        return UdpOutput::default();
    }
    let PumpReplies {
        mut packets,
        trains,
        responses,
    } = drain_pump_replies_from_hub(
        table,
        hub,
        queue,
        max_datagrams.min(PACKET_UDP_DRAIN_MAX_DATAGRAMS),
        train_mtu,
    )
    .await;
    if !responses.is_empty() {
        packets.extend(frame_udp_responses(responses));
    }
    UdpOutput { packets, trains }
}

/// UDP bound for the device: whole packets, and trains for a device that
/// takes them.
#[derive(Default)]
pub(crate) struct UdpOutput {
    pub(crate) packets: Vec<Vec<u8>>,
    pub(crate) trains: Vec<UdpTrain>,
}

impl UdpOutput {
    pub(crate) fn is_empty(&self) -> bool {
        self.packets.is_empty() && self.trains.is_empty()
    }
}

fn frame_udp_responses(drained: Vec<crate::udp::UdpPendingFlowDatagram>) -> Vec<Vec<u8>> {
    let mut packets = Vec::with_capacity(drained.len());
    for pending in drained {
        let source = pending.source;
        // The reply's client-facing source (EIF): the real remote, or a fake
        // IP the client addressed. A client always addresses an IP, so a
        // non-IP endpoint cannot be framed into a packet and is skipped.
        let Some(remote_ip) = pending.source_endpoint.ip() else {
            continue;
        };
        let Ok(payload) = build_udp_packet(
            remote_ip,
            source.ip(),
            pending.source_endpoint.port,
            source.port(),
            &pending.payload,
        ) else {
            continue;
        };
        packets.push(payload);
    }
    packets
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use tokio::net::UdpSocket;
    use tokio::time::{sleep, Duration};

    use super::*;
    use crate::profile::{
        ProxyNode, ProxyNodeOptions, ProxyProtocol, RouteRule, RuleKind, RuntimeProfile,
    };
    use crate::target::ConnectTarget;
    use crate::test_support::{self_test_profile, serve_one_udp_echo};
    use crate::udp::UdpPendingFlowDatagram;

    async fn execute(
        runtime: &NativeCoreRuntime,
        packet: Vec<u8>,
    ) -> Result<PumpPacketOutcome, String> {
        let (answers, _answers_back) = AnswerSink::channel();
        execute_pump_packet(runtime, 0, &CapturedPacket::from_bytes(packet), &answers).await
    }

    async fn drain_udp(runtime: &NativeCoreRuntime) -> Vec<Vec<u8>> {
        let table = runtime.udp_sessions();
        let hub = table.pump_hub(0);
        drain_pump_udp_packets(table, &hub, 0, PACKET_UDP_DRAIN_MAX_DATAGRAMS, None)
            .await
            .packets
    }

    /// Executes a captured DNS query and returns its answer: made on the
    /// spot for the Core's own decisions, from the answer queue otherwise.
    async fn answer(runtime: &NativeCoreRuntime, packet: Vec<u8>) -> (PumpPacketOutcome, Vec<u8>) {
        let (answers, mut answers_back) = AnswerSink::channel();
        let mut outcome =
            execute_pump_packet(runtime, 0, &CapturedPacket::from_bytes(packet), &answers)
                .await
                .expect("DNS packet executes");
        let answer = match outcome.emitted_packet.take() {
            Some(answer) => answer,
            None => match tokio::time::timeout(Duration::from_secs(5), answers_back.recv())
                .await
                .expect("DNS answer arrives")
                .expect("DNS answer channel open")
            {
                Answer::Dns(answer) => answer,
                Answer::Echo(_) => panic!("a DNS query came back as an echo reply"),
            },
        };
        (outcome, answer)
    }

    #[tokio::test]
    async fn an_echo_to_a_fake_ipv6_address_is_answered_locally() {
        let mut profile = self_test_profile();
        profile.dns.enabled = true;
        profile.dns.enhanced_mode = crate::dns::config::DnsMode::FakeIp;
        let runtime = NativeCoreRuntime::compile(&profile);
        let fake = runtime.fake_dns().allocate_ipv6("echo6.example").unwrap();
        let client: IpAddr = "fd00::2".parse().unwrap();
        let message = super::super::icmp::echo_message(true, false, 0x77, 5, b"ping6");
        let request =
            super::super::frame::build_icmp_packet(client, IpAddr::V6(fake), &message).unwrap();

        let outcome = execute(&runtime, request).await.unwrap();

        assert_eq!(outcome.action, PacketCoreAction::IcmpEchoReply);
        let reply =
            super::super::frame::icmp_message(outcome.emitted_packet.as_deref().unwrap()).unwrap();
        assert_eq!(
            (reply.source, reply.destination),
            (IpAddr::V6(fake), client)
        );
        assert_eq!(reply.message[0], 129);
        assert_eq!(&reply.message[4..], b"\x00\x77\x00\x05ping6");
    }

    #[tokio::test]
    async fn relays_udp_flow_and_drains_upstream_reply_back_to_client() {
        let payload = b"packet-udp-direct";
        let target_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind UDP target");
        let target_addr = target_socket.local_addr().expect("target addr");
        let echo_task = tokio::spawn(async move { serve_one_udp_echo(target_socket).await });
        let runtime = NativeCoreRuntime::compile(&self_test_profile());
        let request = build_udp_packet(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            53123,
            target_addr.port(),
            payload,
        )
        .expect("request packet builds");

        let outcome = execute(&runtime, request)
            .await
            .expect("UDP packet executes");

        assert_eq!(outcome.action, PacketCoreAction::DirectUdp);
        // The flow send is fire-and-forget; the upstream reply is delivered by
        // the device drain, not inline, so nothing is emitted here.
        assert!(outcome.emitted_packet.is_none());

        let emitted = drain_udp_until_response(&runtime)
            .await
            .expect("upstream reply drains back to the client");
        let response = parse_udp_datagram(&emitted).expect("response packet parses");
        assert_eq!(response.source_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(
            response.destination_ip,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
        );
        assert_eq!(response.source_port, target_addr.port());
        assert_eq!(response.destination_port, 53123);
        assert_eq!(response.payload, payload);
        echo_task.await.expect("echo join").expect("echo completes");
    }

    /// The bidirectional-relay fix: a UDP upstream that pushes several datagrams
    /// after one client send (a media/screen stream, a game tick) must deliver
    /// every datagram back to the client.
    #[tokio::test]
    async fn udp_flow_delivers_every_upstream_datagram_not_just_one() {
        const BURST: usize = 6;
        let target_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind UDP target");
        let target_addr = target_socket.local_addr().expect("target addr");
        let push_task = tokio::spawn(async move {
            let mut buffer = vec![0_u8; 2048];
            let (_read, from) = target_socket
                .recv_from(&mut buffer)
                .await
                .map_err(|error| error.to_string())?;
            for index in 0..BURST {
                target_socket
                    .send_to(format!("push-{index}").as_bytes(), from)
                    .await
                    .map_err(|error| error.to_string())?;
            }
            Ok::<(), String>(())
        });
        let runtime = NativeCoreRuntime::compile(&self_test_profile());
        let request = build_udp_packet(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            53123,
            target_addr.port(),
            b"kick",
        )
        .expect("request packet builds");

        execute(&runtime, request)
            .await
            .expect("UDP packet executes");

        let mut received = Vec::new();
        for _ in 0..300 {
            for packet in drain_udp(&runtime).await {
                let datagram = parse_udp_datagram(&packet).expect("response parses");
                assert_eq!(datagram.destination_port, 53123);
                assert_eq!(datagram.source_port, target_addr.port());
                received.push(datagram.payload);
            }
            if received.len() >= BURST {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }

        assert_eq!(
            received.len(),
            BURST,
            "every upstream datagram must reach the client, not just the first"
        );
        push_task.await.expect("push join").expect("push completes");
    }

    #[test]
    fn udp_framing_skips_unframeable_reply_and_keeps_valid_batch_items() {
        let source = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 53123));
        let flow_id = packet_udp_flow_id(source);
        let source_endpoint = ConnectTarget {
            host: Ipv4Addr::LOCALHOST.to_string().into(),
            port: 53_000,
        };
        // 65,508 bytes exceed IPv4's 16-bit total packet length.
        let packets = frame_udp_responses(vec![
            UdpPendingFlowDatagram {
                flow_id: flow_id.clone(),
                source,
                source_endpoint: source_endpoint.clone(),
                payload: vec![0; 65_508],
            },
            UdpPendingFlowDatagram {
                flow_id,
                source,
                source_endpoint,
                payload: b"valid-reply".to_vec(),
            },
        ]);
        assert_eq!(packets.len(), 1);
        let datagram = parse_udp_datagram(&packets[0]).unwrap();
        assert_eq!(datagram.payload, b"valid-reply");
        assert_eq!(datagram.destination_port, 53_123);
    }

    async fn drain_udp_until_response(runtime: &NativeCoreRuntime) -> Option<Vec<u8>> {
        for _ in 0..300 {
            if let Some(packet) = drain_udp(runtime).await.pop() {
                return Some(packet);
            }
            sleep(Duration::from_millis(10)).await;
        }
        None
    }

    /// R2 EIM+EIF: one client 2-tuple that addresses two different remotes is
    /// served by a single upstream session (endpoint-independent mapping), and
    /// each reply frames back from the remote it actually came from
    /// (endpoint-independent filtering).
    #[tokio::test]
    async fn one_client_socket_reaches_two_remotes_and_frames_each_reply_from_its_origin() {
        let target_a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind target A");
        let addr_a = target_a.local_addr().expect("A addr");
        let target_b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind target B");
        let addr_b = target_b.local_addr().expect("B addr");
        let echo_a = tokio::spawn(async move { serve_one_udp_echo(target_a).await });
        let echo_b = tokio::spawn(async move { serve_one_udp_echo(target_b).await });

        let runtime = NativeCoreRuntime::compile(&self_test_profile());
        let client_port = 53123;
        for target_port in [addr_a.port(), addr_b.port()] {
            let request = build_udp_packet(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                client_port,
                target_port,
                b"probe",
            )
            .expect("request packet builds");
            execute(&runtime, request)
                .await
                .expect("UDP packet executes");
        }

        // EIM: both remotes ride one upstream session socket.
        assert_eq!(runtime.udp_sessions().session_socket_count(), 1);

        // EIF: each reply frames back to the client from its own origin port.
        let mut reply_ports = std::collections::HashSet::new();
        for _ in 0..300 {
            for packet in drain_udp(&runtime).await {
                let datagram = parse_udp_datagram(&packet).expect("reply parses");
                assert_eq!(
                    datagram.destination_ip,
                    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
                );
                assert_eq!(datagram.destination_port, client_port);
                reply_ports.insert(datagram.source_port);
            }
            if reply_ports.len() >= 2 {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
        assert!(
            reply_ports.contains(&addr_a.port()),
            "the reply from A must frame from A"
        );
        assert!(
            reply_ports.contains(&addr_b.port()),
            "the reply from B must frame from B"
        );
        echo_a
            .await
            .expect("echo A join")
            .expect("echo A completes");
        echo_b
            .await
            .expect("echo B join")
            .expect("echo B completes");
    }

    #[tokio::test]
    async fn executes_dns_query_to_fake_ip_before_udp_outbound_capability_check() {
        let runtime = NativeCoreRuntime::compile(&proxy_profile(
            "HttpProxy",
            ProxyProtocol::Http,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 18080)),
            ProxyNodeOptions::None,
        ));
        let dns_payload = dns_query(0x2345, "example.com", 1);
        let request = build_udp_packet(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            53123,
            53,
            &dns_payload,
        )
        .expect("DNS request packet builds");

        let (outcome, answer) = answer(&runtime, request).await;

        assert_eq!(outcome.action, PacketCoreAction::DnsCapture);
        let response = parse_udp_datagram(&answer).expect("DNS response packet parses");
        let fake_ip = first_dns_a_answer(&response.payload).expect("fake DNS A answer");
        assert!(matches!(fake_ip.octets(), [198, 18 | 19, _, _]));
        assert_eq!(
            runtime.fake_dns().lookup_ipv4(fake_ip).as_deref(),
            Some("example.com")
        );
    }

    #[tokio::test]
    async fn executes_dns_query_to_virtual_dns_target() {
        let runtime = NativeCoreRuntime::compile_with_egress_and_capture(
            &proxy_profile(
                "HttpProxy",
                ProxyProtocol::Http,
                SocketAddr::from((Ipv4Addr::LOCALHOST, 18080)),
                ProxyNodeOptions::None,
            ),
            crate::NativeCoreEgressConfig::default(),
            crate::NativeCoreCaptureConfig::with_dns_hijack(
                crate::NativeCoreDnsHijackConfig::capture_virtual_dns_targets([IpAddr::V4(
                    Ipv4Addr::new(10, 255, 255, 2),
                )]),
            ),
        );
        let dns_payload = dns_query(0x3456, "example.com", 1);
        let request = build_udp_packet(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(10, 255, 255, 2)),
            53123,
            53,
            &dns_payload,
        )
        .expect("DNS request packet builds");

        let (outcome, answer) = answer(&runtime, request).await;

        assert_eq!(outcome.action, PacketCoreAction::DnsCapture);
        let response = parse_udp_datagram(&answer).expect("DNS response packet parses");
        assert_eq!(
            response.source_ip,
            IpAddr::V4(Ipv4Addr::new(10, 255, 255, 2))
        );
        let fake_ip = first_dns_a_answer(&response.payload).expect("fake DNS A answer");
        assert_eq!(
            runtime.fake_dns().lookup_ipv4(fake_ip).as_deref(),
            Some("example.com")
        );
    }

    #[tokio::test]
    async fn packet_udp_preserves_each_fake_alias_for_shared_real_peers_and_all_payload_sizes() {
        use crate::dns::config::{DnsMode, DnsRoute, DnsTransport, DnsUpstream};
        use hickory_proto::op::ResponseCode;
        use hickory_proto::rr::{rdata::A, RData, Record, RecordType};
        use std::net::Ipv6Addr;

        let dns_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let dns_addr = dns_socket.local_addr().unwrap();
        let dns_task = tokio::spawn(async move {
            let mut bytes = [0u8; 4096];
            loop {
                let (length, peer) = dns_socket.recv_from(&mut bytes).await.unwrap();
                let query = crate::dns::wire::decode(&bytes[..length]).unwrap();
                let mut response = crate::dns::wire::response(&query, ResponseCode::NoError);
                let question = query.queries.first().unwrap();
                if question.query_type() == RecordType::A {
                    response.add_answer(Record::from_rdata(
                        question.name().clone(),
                        60,
                        RData::A(A(Ipv4Addr::LOCALHOST)),
                    ));
                }
                dns_socket
                    .send_to(&crate::dns::wire::encode(&response).unwrap(), peer)
                    .await
                    .unwrap();
            }
        });
        let echo_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let echo_addr = echo_socket.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut bytes = [0u8; 65_535];
            loop {
                let (length, peer) = echo_socket.recv_from(&mut bytes).await.unwrap();
                echo_socket.send_to(&bytes[..length], peer).await.unwrap();
            }
        });
        let mut profile = RuntimeProfile::new("packet-fake-udp-reply-alias");
        profile.dns.enabled = true;
        profile.dns.enhanced_mode = DnsMode::FakeIp;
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
                payload: Some("alias.test"),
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
        for ipv6 in [false, true] {
            let client_ip = if ipv6 {
                IpAddr::V6("fd00::2".parse::<Ipv6Addr>().unwrap())
            } else {
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
            };
            for domain in ["first.alias.test", "second.alias.test"] {
                let fake = if ipv6 {
                    IpAddr::V6(runtime.fake_dns().allocate_ipv6(domain).unwrap())
                } else {
                    IpAddr::V4(runtime.fake_dns().allocate_ipv4(domain).unwrap())
                };
                for size in [0, 1, 1200, 4096, 8192] {
                    let payload: Vec<u8> = (0..size).map(|n| (n % 251) as u8).collect();
                    let request =
                        build_udp_packet(client_ip, fake, 53123, echo_addr.port(), &payload)
                            .unwrap();
                    let outcome = execute(&runtime, request).await.unwrap();
                    assert_eq!(outcome.action, PacketCoreAction::DirectUdp);
                    let reply = drain_udp_until_response(&runtime)
                        .await
                        .expect("loopback echo produced a packet");
                    let reply = parse_udp_datagram(&reply).unwrap();
                    assert_eq!(reply.source_ip, fake, "reply must retain the numeric alias for {domain}, ipv6={ipv6}, size={size}");
                    assert_eq!(reply.destination_ip, client_ip);
                    assert_eq!(reply.source_port, echo_addr.port());
                    assert_eq!(reply.destination_port, 53123);
                    assert_eq!(reply.payload, payload);
                }
            }
        }
        crate::udp::close_udp_sessions(&runtime);
        dns_task.abort();
        echo_task.abort();
        let _ = dns_task.await;
        let _ = echo_task.await;
    }

    fn proxy_profile(
        name: &str,
        protocol: ProxyProtocol,
        proxy_addr: SocketAddr,
        options: ProxyNodeOptions,
    ) -> RuntimeProfile {
        let mut profile = RuntimeProfile::new("packet-proxy");
        profile.dns.enabled = true;
        profile.dns.enhanced_mode = crate::dns::config::DnsMode::FakeIp;
        profile.proxies = vec![ProxyNode::new(
            format!("proxy-{name}"),
            name,
            protocol,
            Some(proxy_addr.ip().to_string()),
            Some(proxy_addr.port()),
            options,
        )];
        profile.rules = vec![RouteRule {
            kind: RuleKind::Match,
            payload: None,
            outbound: name,
            no_resolve: false,
        }]
        .into();
        profile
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

    fn first_dns_a_answer(payload: &[u8]) -> Option<Ipv4Addr> {
        let answer_count = u16::from_be_bytes([payload[6], payload[7]]);
        if answer_count == 0 {
            return None;
        }
        let mut offset = 12;
        while payload.get(offset).copied()? != 0 {
            offset += payload[offset] as usize + 1;
        }
        offset += 1 + 4;
        if payload.get(offset).copied()? != 0xc0 {
            return None;
        }
        let rdata_len = u16::from_be_bytes([payload[offset + 10], payload[offset + 11]]) as usize;
        if rdata_len != 4 {
            return None;
        }
        Some(Ipv4Addr::new(
            payload[offset + 12],
            payload[offset + 13],
            payload[offset + 14],
            payload[offset + 15],
        ))
    }

    #[tokio::test]
    async fn executes_ipv6_dns_query_to_virtual_dns_target() {
        use std::net::Ipv6Addr;

        let virtual_dns = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0xff, 2);
        let runtime = NativeCoreRuntime::compile_with_egress_and_capture(
            &proxy_profile(
                "Proxy",
                ProxyProtocol::Http,
                SocketAddr::from((Ipv4Addr::LOCALHOST, 18080)),
                ProxyNodeOptions::None,
            ),
            Default::default(),
            crate::NativeCoreCaptureConfig::with_dns_hijack(
                crate::NativeCoreDnsHijackConfig::capture_virtual_dns_targets([IpAddr::V6(
                    virtual_dns,
                )]),
            ),
        );
        let dns_payload = dns_query(0x6666, "example.com", 1);
        let request = build_udp_packet(
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 9)),
            IpAddr::V6(virtual_dns),
            53123,
            53,
            &dns_payload,
        )
        .expect("IPv6 DNS request packet builds");

        let (outcome, answer) = answer(&runtime, request).await;

        assert_eq!(outcome.action, PacketCoreAction::DnsCapture);
        let response = parse_udp_datagram(&answer).expect("IPv6 DNS response packet parses");
        assert_eq!(response.source_ip, IpAddr::V6(virtual_dns));
        assert_eq!(
            response.destination_ip,
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 9))
        );
        let fake_ip = first_dns_a_answer(&response.payload).expect("fake DNS A answer");
        assert_eq!(
            runtime.fake_dns().lookup_ipv4(fake_ip).as_deref(),
            Some("example.com")
        );
    }

    #[tokio::test]
    async fn single_pass_captured_udp_reports_reject_and_reassembles_fragmented_quic_under_match_reject(
    ) {
        let mut profile = RuntimeProfile::new("single-pass-captured-udp");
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
                outbound: "REJECT",
                no_resolve: false,
            },
        ]
        .into();
        let runtime = NativeCoreRuntime::compile(&profile);

        // 1. Plain non-matching UDP returns `Ok(Reject)` rather than `Err(...)`.
        let blocked = build_udp_packet(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50)),
            53100,
            9999,
            b"opaque",
        )
        .unwrap();
        let outcome = execute(&runtime, blocked)
            .await
            .expect("clean reject outcome");
        assert_eq!(outcome.action, PacketCoreAction::Reject);
        assert_eq!(runtime.udp_sessions().len(), 0);

        // 2. Fragmented 2-packet QUIC Initial for an allowed domain holds fragment #1
        // and flushes both onto DIRECT once fragment #2 completes SNI reassembly.
        let (allow1, allow2) =
            crate::sniff::quic::build_two_datagram_quic_initial_for_test("v26-web.douyinvod.com");
        for (idx, payload) in [allow1, allow2].into_iter().enumerate() {
            let pkt = build_udp_packet(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88)),
                53101,
                443,
                &payload,
            )
            .unwrap();
            let out = execute(&runtime, pkt).await.expect("fragment executes");
            if idx == 1 {
                assert_eq!(out.action, PacketCoreAction::DirectUdp);
            }
        }
        let sessions = runtime.udp_sessions().sessions_snapshot();
        assert_eq!(sessions.len(), 1);
        assert_eq!(&*sessions[0].outbound, "DIRECT");
        assert_eq!(sessions[0].packets_sent, 2);

        // 3. Fragmented 2-packet QUIC Initial for an unwhitelisted domain holds
        // fragment #1, reassembles SNI on fragment #2, and cleanly returns `Reject`.
        let (deny1, deny2) =
            crate::sniff::quic::build_two_datagram_quic_initial_for_test("blocked.example.org");
        let pkt1 = build_udp_packet(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 89)),
            53102,
            443,
            &deny1,
        )
        .unwrap();
        let pkt2 = build_udp_packet(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 89)),
            53102,
            443,
            &deny2,
        )
        .unwrap();
        let _ = execute(&runtime, pkt1).await.expect("hold deny fragment 1");
        let deny_out = execute(&runtime, pkt2)
            .await
            .expect("clean deny fragment 2");
        assert_eq!(deny_out.action, PacketCoreAction::Reject);
        assert_eq!(runtime.udp_sessions().len(), 1);
        runtime.udp_sessions().close();
    }
}
