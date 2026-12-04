//! The packet-device pump split off `NativeCoreDevice`: the loop that moves
//! whole IP packets between one queue of a platform capture ([`PacketDevice`])
//! and the Core. A capture with several queues gets a pump per queue, each
//! on its own executor with the tasks it starts.
//!
//! Inbound packets are reassembled, attributed, then either handed to the TCP
//! engine (TCP) or executed (UDP relay, DNS capture, ICMP). The pump drives
//! the engine inline: relay events, timers and its segments. Outbound packets
//! — TCP segments, DNS answers, UDP replies — pass one MTU-enforcing output
//! queue. The loop never polls: when there is nothing to do it parks on device
//! readiness, TCP engine wakeups and timers, UDP/DNS wakeups, attribution
//! completion, reassembly expiry, or cancellation.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;

use tokio::time::Instant as TokioInstant;
use tokio_util::sync::CancellationToken;

use super::learned_udp::LearnedUdpFlows;
use super::*;
use crate::attribution::{AttributionGate, ClientOwner, FlowKey, FlowProtocol};
use crate::packet::tcp::{OutSegment, MAX_PIECES};
use crate::packet::{
    attribution_flow, drain_pump_udp_packets, reassembly::PacketReassembler,
    source_fragment::packetize_local_udp, split_udp_train, Answer, AnswerSink, PacketCoreAction,
    PacketDevice, PacketInterest, PacketQueue, PacketSend,
};
use crate::udp::{PumpSend, PumpUdpSend, UdpTrain};

/// Packets read, executed or drained per turn before the other direction
/// gets a turn.
const PUMP_BATCH: usize = 64;
/// Datagrams one turn reads, when the platform hands them over glued
/// together: a read is one of [`PUMP_BATCH`] but carries as many datagrams
/// as it carries, and each one costs the pipeline the work of a packet.
/// Eight batches' worth leaves a turn of ordinary packets untouched and
/// still lets a turn of Linux GRO reads take several of them, while bounding
/// what the TCP engine and the output wait behind.
pub(super) const PUMP_DATAGRAM_BATCH: usize = 8 * PUMP_BATCH;
const _: () = assert!(
    PUMP_DATAGRAM_BATCH >= PUMP_BATCH,
    "a turn of ordinary packets must not stop on the datagram bound"
);
/// Busy turns in a row after which the pump yields although it handed no
/// task work. After a turn that did (client bytes or a wakeup for a relay, a
/// datagram for a UDP session, a DNS query bound for an upstream) it yields
/// at once, so those tasks, which share its executor's one thread, run before
/// it goes on. After the turns of a download, which only send the relays'
/// bytes and take acknowledgements, it goes straight on: a yielded task runs
/// again only after its worker has polled the I/O driver with a zero timeout,
/// one more system call per turn. Bounded busy turns amortize that cost
/// while keeping other tasks runnable.
const BUSY_TURNS_PER_YIELD: u32 = 8;
/// Places for the output held for a backpressured device; the queue never
/// charges more. Every producer takes work only while its worst-case output
/// still fits: inbound reads (at most one direct reply each), TCP segments
/// (one packet each) and Core UDP (one datagram, up to
/// [`PacketOutput::datagram_slots`] places). While full, the pump stops
/// reading and draining, so the device's pace reaches every producer.
const OUTPUT_QUEUE: usize = 256;
/// How long an ending capture waits for the device to take the resets of
/// its TCP flows: a utun or TUN takes them at once, and a device that stays
/// full past this leaves the rest of its clients to their timeouts.
const RESET_FLUSH: std::time::Duration = std::time::Duration::from_millis(200);
/// Queue places the TCP engine leaves for the replies a read may produce.
/// The pump admits a read only while the queue could hold that packet's
/// reply -- a DNS answer never generated beats one dropped, since either way
/// the client waits out its own timeout -- so with the engine free to fill
/// the queue, a download stopped the pump reading anything at all: the
/// client's ACKs, which are what let that download go on, and every other
/// flow's upload with them. Eight is a trickle rather than a batch, on
/// purpose: only a DNS query or an ICMP echo answers from the read path, a
/// turn is microseconds, and taking a whole batch's worth off the engine
/// cost 2-3% of an eight-flow download for room nothing asks for.
const OUTPUT_REPLY_RESERVE: usize = 8;
/// The attribution key of the UDP flow from `source` to `destination`.
fn udp_flow(source: SocketAddr, destination: SocketAddr) -> FlowKey {
    FlowKey {
        protocol: FlowProtocol::Udp,
        source_ip: source.ip(),
        source_port: source.port(),
        destination_ip: destination.ip(),
        destination_port: destination.port(),
    }
}

/// The datagrams in a train of UDP payload `segment` bytes each, the last one
/// fewer; one when the packet is not a train the Core can read.
fn udp_train_datagrams(packet: &[u8], segment: usize) -> u64 {
    crate::packet::udp_endpoints(packet)
        .filter(|_| segment > 0)
        .map_or(1, |(_, _, payload)| {
            payload.len().div_ceil(segment).max(1) as u64
        })
}

/// Classifies an ordinary non-SYN TCP segment on a single-queue capture while
/// no packets wait in [`AttributionGate`]: returns `Some(has_payload)` so
/// zero-payload segments (pure ACKs, window updates, bare FIN/RST) stay in
/// `ack_arena` with zero heap allocations.
fn classify_established_tcp_packet(packet: &[u8]) -> Option<bool> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= 40 && packet[9] == 6 => {
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if !(20..=60).contains(&ihl) || total < ihl + 20 || total > packet.len() {
                return None;
            }
            if packet[ihl + 13] & 0x12 == 0x02 {
                return None;
            }
            let data_off = usize::from(packet[ihl + 12] >> 4) * 4;
            if !(20..=60).contains(&data_off) || total < ihl + data_off {
                return Some(true);
            }
            Some(total > ihl + data_off)
        }
        Some(6) if packet.len() >= 60 && packet[6] == 6 => {
            let total = 40 + usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if total < 60 || total > packet.len() || packet[40 + 13] & 0x12 == 0x02 {
                return None;
            }
            let data_off = usize::from(packet[40 + 12] >> 4) * 4;
            if !(20..=60).contains(&data_off) || total < 40 + data_off {
                return Some(true);
            }
            Some(total > 40 + data_off)
        }
        _ => None,
    }
}

impl NativeCoreDevice {
    /// Serves each queue of a capture on the executor paired with it until
    /// `cancel` fires or a queue's device fails, which stops the others. A
    /// queue's pump runs there with the tasks it starts: the relays of the
    /// TCP flows that arrive on it and the sessions of the UDP flows it
    /// opens. Returns the queues' reports added up.
    pub async fn run_packet_queues(
        &self,
        queues: Vec<(Box<dyn PacketDevice>, tokio::runtime::Handle)>,
        cancel: CancellationToken,
    ) -> NativeCoreDeviceRunReport {
        let count = queues.len();
        if count == 0 {
            let mut report = NativeCoreDeviceRunReport::default();
            report.record_fatal("the packet capture opened no queues".into());
            return report;
        }
        let stop = cancel.child_token();
        // Dropping this future stops the queues too.
        let _stop_queues = stop.clone().drop_guard();
        let runs = queues
            .into_iter()
            .enumerate()
            .map(|(index, (mut device, executor))| {
                let core = self.clone();
                let stop = stop.clone();
                // Owned by the spawned future even if its executor stops before its first poll.
                let stop_peers = stop.clone().drop_guard();
                executor.spawn(async move {
                    let _stop_peers = stop_peers;
                    core.run_packet_queue(PacketQueue { index, count }, device.as_mut(), stop)
                        .await
                })
            })
            .collect::<Vec<_>>();
        let mut reports = Vec::with_capacity(count);
        let mut panic = None;
        for run in runs {
            match run.await {
                Ok(report) => reports.push(report),
                Err(error) => match error.try_into_panic() {
                    Ok(payload) => panic = panic.or(Some(payload)),
                    Err(error) => {
                        let mut report = NativeCoreDeviceRunReport::default();
                        report.record_fatal(format!("a capture queue's pump ended: {error}"));
                        reports.push(report);
                    }
                },
            }
        }
        if let Some(payload) = panic {
            std::panic::resume_unwind(payload);
        }
        NativeCoreDeviceRunReport::sum(reports)
    }

    /// Drives `device`, queue `queue` of the capture, until `cancel` fires or
    /// the device fails. The report survives every exit: a fatal device error
    /// lands in `report.fatal_error`, so counters accumulated before it stay
    /// readable. Captured flows are attributed by the Core's own scanner
    /// worker.
    pub async fn run_packet_queue(
        &self,
        queue: PacketQueue,
        device: &mut dyn PacketDevice,
        cancel: CancellationToken,
    ) -> NativeCoreDeviceRunReport {
        let mtu = self.capture_mtu();
        let mut report = NativeCoreDeviceRunReport::default();
        if let Err(error) = NativeCoreCaptureConfig::validate_mtu(mtu) {
            report.record_fatal(error);
            return report;
        }
        if queue.index >= queue.count {
            report.record_fatal(format!(
                "capture queue {} of {} does not exist",
                queue.index, queue.count
            ));
            return report;
        }
        self.start();
        if let Ok(executor) = tokio::runtime::Handle::try_current() {
            self.inner
                .sessions
                .pump_runtimes
                .register(queue, executor.id());
        }
        self.inner
            .sessions
            .udp_sessions
            .note_capture_queues(queue.count);
        // The capture serve owns the active health-probe scheduler; spawning
        // is idempotent per device and the loop exits on close.
        drop(self.spawn_health_probe_loop());
        let Some(tcp) = self.ensure_packet_tcp(queue) else {
            report.record_fatal("native core device is closed".into());
            return report;
        };
        // Reassembly and the attribution gate belong to this run: stopping or
        // replacing the pump releases incomplete datagrams and held packets.
        let mut reassembly = PacketReassembler::default();
        let mut gate = AttributionGate::new(self.attribution());
        let (answers, mut answers_back) = AnswerSink::channel();
        let udp_table = self.inner.sessions.udp_sessions.clone();
        let udp_hub = udp_table.pump_hub(queue.index);
        let udp_replies = udp_hub.notify();
        let mut output = PacketOutput::new(mtu, device.completes_tcp_checksums());
        // A device that takes UDP trains gets the datagrams a socket read
        // together as one frame.
        let udp_train_mtu = device.sends_udp_trains().then_some(mtu as usize);
        let mut admitted = Vec::new();
        let mut reattributed = Vec::new();
        let mut tcp_batch: Vec<super::captured_tcp::TcpBatchItem> = Vec::new();
        let mut ack_arena: Vec<u8> = Vec::new();
        // The engine's next deadline. The sleep stays registered across turns
        // and is reset only when the deadline changes: a fresh timer per wait
        // that ends before the time driver's next wakeup makes Tokio wake the
        // driver's thread.
        let mut tcp_timer = pin!(tokio::time::sleep_until(TokioInstant::now()));
        let mut tcp_timer_at = None;
        let mut udp_sweep_timer = pin!(tokio::time::sleep_until(TokioInstant::now()));
        let mut udp_sweep_armed = false;
        let mut busy_turns = 0;
        let mut handoffs = 0;
        // Established flows whose association the pump can drive (a DIRECT
        // socket, a Hysteria2 session, or an actor mailbox): the pump sends
        // their datagrams on its transport itself, without routing or the
        // session table's lock.
        let mut learned: LearnedUdpFlows = LearnedUdpFlows::new();

        'serve: loop {
            if cancel.is_cancelled() {
                report.shutdown_requested = true;
                break;
            }
            // Registered before draining, so a reply landing in between
            // leaves this wakeup armed.
            let mut udp_ready = pin!(udp_replies.notified());
            udp_ready.as_mut().enable();
            let mut progressed = output.flush(device, &mut report);
            // Whether this turn handed tasks work they should do before the
            // next.
            let mut handed_off = false;

            // Packets read before a device failure are still handled; the
            // failure ends the run afterwards.
            let mut device_failure = None;
            // New flows wait for their owner only while a routing rule reads
            // the process; queries to the tunnel's own resolver then need no
            // owner at all.
            let policy = self.inner.snapshot.load();
            let routes_by_process = policy
                .rule_engine
                .routes_by_process_for(policy.traffic_policy_mode);
            gate.set_holding(routes_by_process);
            // An inbound packet emits at most one direct reply (ICMP echo);
            // UDP and TCP output flow through their own bounded producers.
            // Reads are what the device and that reply room are counted in,
            // and datagrams are what the pipeline's work is: a read the
            // platform coalesced carries as many as it carries (a Linux GRO
            // read of small ones carries dozens), each costing a whole
            // packet's route, session and send. Counting reads alone let a
            // turn do that work thousands of times over while the TCP
            // engine and the output waited behind it; the second bound is
            // loose enough that a turn of ordinary packets never reaches it
            // and a turn of trains still reads several.
            let read_limit = PUMP_BATCH.min(output.free());
            let mut datagrams_read = 0;
            let ingest_single = |pkt: std::borrow::Cow<'_, [u8]>,
                                 gate: &mut AttributionGate,
                                 admitted: &mut Vec<crate::attribution::Attributed>,
                                 tcp_batch: &mut Vec<super::captured_tcp::TcpBatchItem>,
                                 ack_arena: &mut Vec<u8>,
                                 learned: &mut LearnedUdpFlows,
                                 report: &mut NativeCoreDeviceRunReport,
                                 handed_off: &mut bool| {
                if !gate.has_pending() {
                    if queue.count == 1 {
                        if let Some(has_payload) = classify_established_tcp_packet(&pkt) {
                            report.packets_captured_tcp += 1;
                            if !has_payload {
                                let start = ack_arena.len();
                                ack_arena.extend_from_slice(&pkt);
                                tcp_batch.push(super::captured_tcp::TcpBatchItem::BorrowedAck(
                                    start..ack_arena.len(),
                                ));
                            } else {
                                tcp_batch.push(super::captured_tcp::TcpBatchItem::Owned(
                                    CapturedPacket {
                                        bytes: pkt.into_owned(),
                                        process: ClientOwner::Known(None),
                                    },
                                    None,
                                ));
                            }
                            return;
                        }
                    }
                    if let Some((source, destination, payload)) = crate::packet::udp_endpoints(&pkt)
                    {
                        let flow = (source, destination);
                        let earlier_admitted = !admitted.is_empty()
                            && admitted.iter().any(|prev| {
                                crate::packet::udp_endpoints(&prev.bytes)
                                    .is_some_and(|(s, d, _)| (s, d) == flow)
                            });
                        if !earlier_admitted {
                            if let Some(send) = learned.used(&flow) {
                                match send.send(&udp_table, &pkt[payload]) {
                                    sent @ (PumpSend::Sent
                                    | PumpSend::Queued
                                    | PumpSend::Dropped) => {
                                        *handed_off |= matches!(sent, PumpSend::Queued);
                                        if send.is_direct() {
                                            report.packets_action_direct_udp += 1;
                                        } else {
                                            report.packets_action_proxy_udp += 1;
                                        }
                                        return;
                                    }
                                    PumpSend::Stale => learned.forget(&flow),
                                }
                            }
                        }
                    }
                }
                let flow = attribution_flow(&pkt).filter(|(flow, _)| {
                    if flow.protocol != FlowProtocol::Udp {
                        return true;
                    }
                    let key = (
                        SocketAddr::new(flow.source_ip, flow.source_port),
                        SocketAddr::new(flow.destination_ip, flow.destination_port),
                    );
                    match learned.get(&key).map(PumpUdpSend::is_live) {
                        Some(true) if !gate.holds(flow) => return false,
                        Some(true) | None => {}
                        Some(false) => learned.forget(&key),
                    }
                    routes_by_process
                        || !policy.capture.dns_hijack.captures_udp_destination(
                            flow.destination_ip,
                            Some(flow.destination_port),
                        )
                });
                gate.admit(pkt.into_owned(), flow, admitted);
            };

            for _ in 0..read_limit {
                if datagrams_read >= PUMP_DATAGRAM_BATCH {
                    break;
                }
                let received = device.try_recv_with(&mut |raw, udp_segment| {
                    progressed = true;
                    datagrams_read +=
                        udp_segment.map_or(1, |segment| udp_train_datagrams(raw, segment) as usize);
                    let Some(segment) = udp_segment else {
                        report.packets_received += 1;
                        match reassembly.push(raw) {
                            Ok(Some(pkt)) => ingest_single(
                                pkt,
                                &mut gate,
                                &mut admitted,
                                &mut tcp_batch,
                                &mut ack_arena,
                                &mut learned,
                                &mut report,
                                &mut handed_off,
                            ),
                            Ok(None) => {}
                            Err(error) => report.record_failure(error),
                        }
                        return;
                    };
                    let datagrams = udp_train_datagrams(raw, segment);
                    report.packets_received += datagrams;
                    let endpoints = crate::packet::udp_endpoints(raw);
                    if let Some((source, destination, payload)) = &endpoints {
                        let flow = (*source, *destination);
                        let earlier_admitted = !admitted.is_empty()
                            && admitted.iter().any(|prev| {
                                crate::packet::udp_endpoints(&prev.bytes)
                                    .is_some_and(|(s, d, _)| (s, d) == flow)
                            });
                        if let Some(send) = learned
                            .used(&flow)
                            .filter(|_| !earlier_admitted && !gate.holds(&udp_flow(flow.0, flow.1)))
                        {
                            match send.send_train(&udp_table, &raw[payload.clone()], segment) {
                                sent @ (PumpSend::Sent | PumpSend::Queued | PumpSend::Dropped) => {
                                    handed_off |= matches!(sent, PumpSend::Queued);
                                    if send.is_direct() {
                                        report.packets_action_direct_udp += datagrams;
                                    } else {
                                        report.packets_action_proxy_udp += datagrams;
                                    }
                                    return;
                                }
                                PumpSend::Stale => learned.forget(&flow),
                            }
                        }
                    }
                    if let Err(error) =
                        split_udp_train(raw, segment, |datagram| match reassembly.push(datagram) {
                            Ok(Some(pkt)) => ingest_single(
                                pkt,
                                &mut gate,
                                &mut admitted,
                                &mut tcp_batch,
                                &mut ack_arena,
                                &mut learned,
                                &mut report,
                                &mut handed_off,
                            ),
                            Ok(None) => {}
                            Err(error) => report.record_failure(error),
                        })
                    {
                        report.record_failure(error);
                    }
                });
                match received {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(error) => {
                        device_failure = Some(error);
                        break;
                    }
                }
            }
            if device_failure.is_none() {
                if let Err(error) = device.flush_recv() {
                    device_failure = Some(error);
                }
            }
            drop(policy);
            gate.release_ready(&mut admitted);
            while !admitted.is_empty() {
                for attributed in admitted.drain(..) {
                    progressed = true;
                    let packet = CapturedPacket {
                        bytes: attributed.bytes,
                        process: attributed.process,
                    };
                    if is_tcp_packet(&packet.bytes) {
                        report.packets_captured_tcp += 1;
                        let prefer = if queue.count > 1 {
                            self.carrier_queue(&packet)
                        } else {
                            None
                        };
                        tcp_batch.push(super::captured_tcp::TcpBatchItem::Owned(packet, prefer));
                        continue;
                    }
                    let udp = crate::packet::udp_endpoints(&packet.bytes);
                    if let Some((source, destination, payload)) = &udp {
                        let flow = (*source, *destination);
                        if let Some(send) = learned.used(&flow) {
                            match send.send(&udp_table, &packet.bytes[payload.clone()]) {
                                sent @ (PumpSend::Sent | PumpSend::Queued | PumpSend::Dropped) => {
                                    handed_off |= matches!(sent, PumpSend::Queued);
                                    if send.is_direct() {
                                        report.packets_action_direct_udp += 1;
                                    } else {
                                        report.packets_action_proxy_udp += 1;
                                    }
                                    continue;
                                }
                                PumpSend::Stale => {
                                    learned.forget(&flow);
                                    if routes_by_process
                                        && matches!(packet.process, ClientOwner::Known(None))
                                    {
                                        let flow = attribution_flow(&packet.bytes);
                                        gate.admit(packet.bytes, flow, &mut reattributed);
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                    let inbound = self
                        .handle_inbound(queue.index, packet, &answers, &mut output, &mut report)
                        .await;
                    handed_off |= inbound.handed_off;
                    if let (true, Some((source, destination, _))) = (inbound.udp_session, udp) {
                        if let Some(send) = self.pump_udp_send(source, destination) {
                            learned.learn((source, destination), send);
                        }
                    }
                }
                std::mem::swap(&mut admitted, &mut reattributed);
            }
            // One engine lock for the batch's TCP packets.
            if !tcp_batch.is_empty() {
                self.inject_captured_tcp_batch(&tcp, &ack_arena, tcp_batch.drain(..));
                ack_arena.clear();
                if ack_arena.capacity() > 64 * 1024 {
                    ack_arena.shrink_to(16 * 1024);
                }
            }
            if let Some(error) = device_failure {
                report.record_fatal(error);
                break 'serve;
            }

            if !tcp.retired.load(Ordering::Acquire) {
                progressed |= self.drive_tcp(&tcp, &mut output, &mut report);
                let handed = tcp.wake.handoffs();
                handed_off |= handed != handoffs;
                handoffs = handed;
            }
            if output.has_datagram_room() {
                while output.has_datagram_room() {
                    let Ok(answer) = answers_back.try_recv() else {
                        break;
                    };
                    progressed = true;
                    output.push_answer(answer, &mut report);
                }
                // A pull takes only as many replies as would fit if each were
                // a maximal datagram, but most fill one packet: pull again
                // while the room for a maximal one remains.
                while output.has_datagram_room() {
                    let replies = drain_pump_udp_packets(
                        &udp_table,
                        &udp_hub,
                        queue.index,
                        output.datagram_capacity(),
                        udp_train_mtu,
                    )
                    .await;
                    if replies.is_empty() {
                        break;
                    }
                    progressed = true;
                    report.pending_drain_attempts += 1;
                    for reply in replies.packets {
                        output.push_local_udp(reply, &mut report);
                    }
                    for train in replies.trains {
                        output.push_udp_train(train, &mut report);
                    }
                }
            }

            if progressed {
                busy_turns += 1;
                if handed_off || busy_turns >= BUSY_TURNS_PER_YIELD {
                    busy_turns = 0;
                    tokio::task::yield_now().await;
                }
                continue;
            }
            busy_turns = 0;

            let room = output.free() > 0;
            let datagram_room = output.has_datagram_room();
            // A full queue stops reads: wait for writability, not readability.
            let interest = PacketInterest {
                read: room,
                write: !output.is_empty(),
            };
            let active_tcp = (!tcp.retired.load(Ordering::Acquire)).then_some(&tcp);
            let tcp_wake = active_tcp.map(|tcp| &*tcp.wake);
            let tcp_deadline = active_tcp
                .and_then(|tcp| tcp.engine().next_deadline())
                .map(TokioInstant::from_std);
            if let Some(deadline) = tcp_deadline {
                if tcp_timer_at != Some(deadline) {
                    tcp_timer.as_mut().reset(deadline);
                    tcp_timer_at = Some(deadline);
                }
            }
            let held_deadline = gate.next_deadline().map(TokioInstant::from_std);
            let reassembly_deadline = reassembly.next_expiry().map(TokioInstant::from_std);
            let attribution_completed = gate.completed();
            let has_udp_entries = queue.index == 0 && udp_table.has_entries();
            if has_udp_entries {
                if !udp_sweep_armed {
                    udp_sweep_timer
                        .as_mut()
                        .reset(TokioInstant::now() + std::time::Duration::from_secs(30));
                    udp_sweep_armed = true;
                }
            } else {
                udp_sweep_armed = false;
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    report.shutdown_requested = true;
                    break 'serve;
                }
                ready = device.ready(interest) => {
                    if let Err(error) = ready {
                        report.record_fatal(error);
                        break 'serve;
                    }
                }
                () = tcp_woken(tcp_wake), if room => {}
                () = &mut tcp_timer, if tcp_deadline.is_some() => {
                    // An elapsed sleep stays ready: rearm it next turn.
                    tcp_timer_at = None;
                }
                answer = answers_back.recv(), if datagram_room => {
                    if let Some(answer) = answer {
                        output.push_answer(answer, &mut report);
                    }
                }
                () = &mut udp_ready, if datagram_room => {}
                () = &mut udp_sweep_timer, if udp_sweep_armed => {
                    udp_sweep_armed = false;
                    udp_table.sweep_idle_if_due(now_unix());
                }
                () = sleep_until_deadline(held_deadline), if held_deadline.is_some() => {}
                () = wait_attribution(attribution_completed), if held_deadline.is_some() => {}
                () = sleep_until_deadline(reassembly_deadline), if reassembly_deadline.is_some() => {
                    reassembly.expire();
                }
            }
        }

        // Final sweep so a download's last segments and pending replies still
        // reach the device before the pump returns; a capture that ends then
        // resets its flows.
        if !tcp.retired.load(Ordering::Acquire) {
            self.drive_tcp(&tcp, &mut output, &mut report);
            if report.shutdown_requested {
                self.reset_captured_tcp(&tcp, device, &mut output, &mut report)
                    .await;
            }
        }
        output.flush(device, &mut report);
        report
    }

    /// Resets the queue's captured flows toward their clients and writes the
    /// resets while the device is still there, waiting for room up to
    /// [`RESET_FLUSH`]. A client then learns at once that its connection
    /// ended, as when a capture starts and the engine resets the segments of
    /// connections it never saw, and can reconnect over the network: a
    /// socket on the address of a tunnel that is gone stays established
    /// until its own retransmissions or timeouts fail it.
    async fn reset_captured_tcp(
        &self,
        tcp: &Arc<PacketTcp>,
        device: &mut dyn PacketDevice,
        output: &mut PacketOutput,
        report: &mut NativeCoreDeviceRunReport,
    ) {
        tcp.engine().reset_all();
        let deadline = TokioInstant::now() + RESET_FLUSH;
        loop {
            self.drive_tcp(tcp, output, report);
            output.flush(device, report);
            // An engine taken out meanwhile (the device closing) writes
            // nothing more.
            if output.is_empty()
                && (!tcp.engine().has_output() || tcp.retired.load(Ordering::Acquire))
            {
                return;
            }
            let writable = PacketInterest {
                read: false,
                write: true,
            };
            tokio::select! {
                ready = device.ready(writable) => {
                    if ready.is_err() {
                        return;
                    }
                }
                () = tokio::time::sleep_until(deadline) => return,
            }
        }
    }

    /// Runs the TCP engine's segments from other queues, relay events and due
    /// timers, then takes the segments that fit the output queue. Returns
    /// whether it took any.
    fn drive_tcp(
        &self,
        tcp: &Arc<PacketTcp>,
        output: &mut PacketOutput,
        report: &mut NativeCoreDeviceRunReport,
    ) -> bool {
        let now = std::time::Instant::now();
        let mut engine = tcp.engine();
        let (forwarded, dropped) = tcp
            .forwarded
            .lock()
            .expect("captured TCP forwarded segments")
            .take();
        // Segments another queue read for this engine that did not fit its
        // hold: dropped as the device drops, and the client resends them.
        report.packets_forwarded_dropped += dropped;
        for (packet, process) in forwarded {
            engine.on_packet(packet, process, None, now);
        }
        engine.attend(now);
        engine.on_timers(now);
        let room = output.segment_room();
        // An engine that was taken out (the device closing, a capture with
        // another number of queues) must not write beside the one after it.
        let emitted = room > 0
            && !tcp.retired.load(Ordering::Acquire)
            && engine.emit(now, room, &mut |segment| output.push_segment(segment)) > 0;
        // A forwarded segment whose flow moved on meanwhile.
        let foreign = engine.take_foreign();
        drop(engine);
        self.forward_tcp(foreign);
        emitted
    }

    /// UDP, DNS and ICMP; TCP goes to the engine in batches.
    async fn handle_inbound(
        &self,
        queue: usize,
        packet: CapturedPacket,
        answers: &AnswerSink,
        output: &mut PacketOutput,
        report: &mut NativeCoreDeviceRunReport,
    ) -> Inbound {
        match self.execute_pump_packet(queue, &packet, answers).await {
            Ok(outcome) => {
                record_packet_action(&outcome.action, report);
                let dns = outcome.action == PacketCoreAction::DnsCapture;
                let udp_session = matches!(
                    outcome.action,
                    PacketCoreAction::DirectUdp | PacketCoreAction::ProxyUdp
                );
                let handed_off = match outcome.action {
                    PacketCoreAction::DirectUdp
                    | PacketCoreAction::ProxyUdp
                    | PacketCoreAction::IcmpEchoRelay => true,
                    PacketCoreAction::DnsCapture => outcome.emitted_packet.is_none(),
                    _ => false,
                };
                if let Some(packet) = outcome.emitted_packet {
                    if dns {
                        // A DNS answer is Core-originated UDP, packetized to
                        // the MTU like the answers that come back later.
                        output.push_local_udp(packet, report);
                    } else {
                        // Locally answered ICMP is already a whole MTU-sized
                        // packet.
                        output.push_packetized(packet, report);
                    }
                }
                Inbound {
                    handed_off,
                    udp_session,
                }
            }
            Err(error) => {
                report.record_failure(error);
                Inbound {
                    handed_off: false,
                    udp_session: false,
                }
            }
        }
    }

    /// The pump's own send for a captured flow, once its association is up
    /// and its transport is one the pump drives.
    fn pump_udp_send(&self, source: SocketAddr, destination: SocketAddr) -> Option<PumpUdpSend> {
        let runtime = self.pinned_runtime();
        self.inner
            .sessions
            .udp_sessions
            .pump_send(&runtime, source, destination)
    }

    /// For a new flow's SYN, the queue whose pump runs where the flow's
    /// outbound carrier does: when the route the flow will take is known
    /// before it opens (from its destination, a fake IP's name, and its owner
    /// if already found) and leads through a connection every flow of that
    /// outbound shares, so the flow, its relay and the carrier share a thread.
    fn carrier_queue(&self, packet: &CapturedPacket) -> Option<usize> {
        let (flow, true) = attribution_flow(&packet.bytes)? else {
            return None;
        };
        if flow.protocol != FlowProtocol::Tcp {
            return None;
        }
        let runtime = self.pinned_runtime();
        let target = ConnectTarget {
            host: runtime
                .fake_dns_domain_for_ip(flow.destination_ip)
                .map(crate::target::TargetHost::from)
                .unwrap_or_else(|| crate::target::TargetHost::from_ip(flow.destination_ip)),
            port: flow.destination_port,
        };
        let source = SocketAddr::new(flow.source_ip, flow.source_port);
        let mut input = crate::runtime::tcp_route_match_input(&target, None, Some(source));
        if let ClientOwner::Known(Some(process)) = &packet.process {
            input.process_name = process.name.clone();
            input.process_path = process.path.clone();
        }
        let route = runtime.route(&input);
        if crate::rule_engine::is_reject_outbound(&route.outbound) {
            return None;
        }
        let carrier = runtime
            .resolve_outbound(&route.outbound, &target)?
            .connector
            .carrier_runtime()?;
        self.inner.sessions.pump_runtimes.queue_of(carrier)
    }
}

/// What handling one inbound packet did.
struct Inbound {
    /// It handed work to another task (a datagram for a UDP session, a DNS
    /// query bound for an upstream), which should run before the next turn.
    handed_off: bool,
    /// It was a datagram for a UDP session, DIRECT or through a proxy.
    udp_session: bool,
}

async fn tcp_woken(wake: Option<&crate::packet::tcp::EngineWake>) {
    match wake {
        Some(wake) => wake.notify.notified().await,
        None => std::future::pending().await,
    }
}

async fn sleep_until_deadline(deadline: Option<TokioInstant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

async fn wait_attribution(completed: Option<impl std::future::Future<Output = ()>>) {
    match completed {
        Some(completed) => completed.await,
        None => std::future::pending().await,
    }
}

/// Packets bound for the device, in order, never more than [`OUTPUT_QUEUE`].
/// Everything entering is already within the link MTU: Core-originated UDP is
/// source-packetized here, and other packets (TCP segments, ICMP replies) must
/// already respect the MTU.
#[derive(Debug)]
struct PacketOutput {
    mtu: u32,
    /// The device's OS finishes TCP checksums; see
    /// [`PacketDevice::completes_tcp_checksums`].
    tcp_checksums_offloaded: bool,
    datagram_slots: usize,
    queue: VecDeque<OutPacket>,
    /// Places the queue's packets take, by [`Self::places`].
    charged: usize,
}

enum OutPacket {
    Whole(Vec<u8>),
    /// A TCP segment: its header and slices of the relay's buffers, written
    /// with one gathering send.
    Segment(OutSegment),
    /// Datagrams one socket read together, for a device that takes them as
    /// one frame.
    UdpTrain(UdpTrain),
    /// One datagram the Core fragmented, written a fragment at a time.
    Fragments(Fragments),
}

/// The fragments of one datagram still to write, and the places the
/// datagram holds until the last is gone.
struct Fragments {
    left: VecDeque<Vec<u8>>,
    places: usize,
}

impl std::fmt::Debug for OutPacket {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Whole(packet) => formatter.debug_tuple("Whole").field(&packet.len()).finish(),
            Self::Segment(segment) => formatter.debug_tuple("Segment").field(segment).finish(),
            Self::UdpTrain(train) => formatter
                .debug_struct("UdpTrain")
                .field("bytes", &train.payload.len())
                .field("segment", &train.segment)
                .finish(),
            Self::Fragments(fragments) => formatter
                .debug_struct("Fragments")
                .field("left", &fragments.left.len())
                .field("places", &fragments.places)
                .finish(),
        }
    }
}

impl PacketOutput {
    fn new(mtu: u32, tcp_checksums_offloaded: bool) -> Self {
        let datagram_slots = Self::datagram_slots(mtu);
        debug_assert!(datagram_slots <= OUTPUT_QUEUE);
        Self {
            mtu,
            tcp_checksums_offloaded,
            datagram_slots,
            queue: VecDeque::with_capacity(OUTPUT_QUEUE),
            charged: 0,
        }
    }

    fn datagram_slots(mtu: u32) -> usize {
        crate::packet::datagram_frames(mtu as usize)
    }

    fn free(&self) -> usize {
        OUTPUT_QUEUE - self.charged
    }

    /// Queues `packet` and charges it its places.
    fn push(&mut self, packet: OutPacket) {
        self.charged += self.places(&packet);
        self.queue.push_back(packet);
    }

    /// The places a queued packet takes: one MTU-sized frame each, which is
    /// what the queue's places are. A train is the exception -- the device
    /// writes it as one frame and its OS cuts it into datagrams -- so it is
    /// charged its payload in MTU-sized frames. Counting it as one left the
    /// queue bounded in places but not in bytes: 256 maximal trains are 16 MiB,
    /// against the 384 KiB a 1500-byte link's 256 places mean.
    /// A fragmented datagram is the other exception, the other way round: it
    /// is many frames and still the bytes of one datagram.
    fn places(&self, packet: &OutPacket) -> usize {
        match packet {
            OutPacket::UdpTrain(train) => self.frames(train.payload.len()),
            OutPacket::Fragments(fragments) => fragments.places,
            _ => 1,
        }
    }

    /// The MTU-sized frames `bytes` fill.
    fn frames(&self, bytes: usize) -> usize {
        bytes.div_ceil((self.mtu as usize).max(1)).max(1)
    }

    fn has_datagram_room(&self) -> bool {
        self.free() >= self.datagram_slots
    }

    /// Room for the TCP engine's segments: the queue minus what one datagram
    /// may need and minus the replies one read batch may produce. The engine
    /// runs before the DNS answers and the UDP replies in a turn, and both
    /// are skipped -- their wakeups included, so the pump does not even come
    /// back for them -- while `has_datagram_room` is false. Handed the whole
    /// queue the engine filled it for as long as a download had segments
    /// ready, and an answered DNS query or a game's replies waited behind it
    /// the whole time.
    ///
    /// It also leaves [`OUTPUT_REPLY_RESERVE`] places, which is what keeps
    /// the pump reading while the engine has segments ready.
    fn segment_room(&self) -> usize {
        self.free()
            .saturating_sub(self.datagram_slots + OUTPUT_REPLY_RESERVE)
    }

    /// Datagrams that fit even if each fragments maximally. A drain returns
    /// what it reads, which can be more datagrams than this -- one read can
    /// be a train of many -- and still fits: one GRO read's trains take at
    /// most [`Self::datagram_slots`] MTU-sized frames (see `read_pump_io`),
    /// and a batch stops at the first reply past the limit, so the worst batch
    /// is the limit's small replies plus one maximal reply, which is what
    /// [`Self::has_datagram_room`] keeps the room for.
    ///
    /// Asking in frames instead (`free()`, so one drain could fill the
    /// queue) is slower, not faster: the drain takes one reply per socket
    /// per pass, so a larger limit means more passes and more awaits per
    /// call. Use `e2e_udp_throughput` to compare limits under load.
    fn datagram_capacity(&self) -> usize {
        self.free() / self.datagram_slots
    }

    fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    fn push_packetized(&mut self, packet: Vec<u8>, report: &mut NativeCoreDeviceRunReport) {
        if packet.len() > self.mtu as usize {
            report.record_failure(format!(
                "Core packet output has {} bytes, exceeds link MTU {}; TCP/non-UDP must be packetized by its transport",
                packet.len(),
                self.mtu
            ));
            return;
        }
        if self.free() == 0 {
            report.record_failure("Core packet output queue is full; dropped a packet".into());
            return;
        }
        self.push(OutPacket::Whole(packet));
    }

    /// The TCP engine sizes segments to the MTU and takes only the room the
    /// queue has.
    fn push_segment(&mut self, mut segment: OutSegment) {
        debug_assert!(segment.len() <= self.mtu as usize);
        debug_assert!(self.free() > 0);
        if !self.tcp_checksums_offloaded {
            segment.finish_checksum();
        }
        self.push(OutPacket::Segment(segment));
    }

    fn push_answer(&mut self, answer: Answer, report: &mut NativeCoreDeviceRunReport) {
        match answer {
            Answer::Dns(packet) => self.push_local_udp(packet, report),
            Answer::Echo(packet) => self.push_packetized(packet, report),
        }
    }

    /// A datagram is admitted whole or not at all, and takes the places of
    /// its bytes however it is written. The Core fragments one for a link
    /// beyond the device (see `packet/source_fragment`), into pieces smaller
    /// than the device's frames: counted a place each, the largest datagram
    /// on a 65535-byte tunnel would need 54 where the queue keeps two for it
    /// ([`Self::datagram_slots`]), and would be dropped whenever fewer were
    /// free.
    fn push_local_udp(&mut self, packet: Vec<u8>, report: &mut NativeCoreDeviceRunReport) {
        let places = self.frames(packet.len());
        let mut packets = match packetize_local_udp(packet, self.mtu) {
            Ok(packets) => packets,
            Err(error) => return report.record_failure(error),
        };
        if places > self.free() {
            report
                .record_failure("Core packet output queue is full; dropped a UDP datagram".into());
            return;
        }
        match packets.len() {
            0 => {}
            1 => self.push(OutPacket::Whole(packets.remove(0))),
            _ => self.push(OutPacket::Fragments(Fragments {
                left: packets.into(),
                places,
            })),
        }
    }

    /// A train is written as one frame but takes the places of the datagrams
    /// it carries, so the queue stays bounded in bytes as well.
    fn push_udp_train(&mut self, train: UdpTrain, report: &mut NativeCoreDeviceRunReport) {
        let packet = OutPacket::UdpTrain(train);
        if self.places(&packet) > self.free() {
            report.record_failure("Core packet output queue is full; dropped a UDP train".into());
            return;
        }
        self.push(packet);
    }

    /// Hands queued packets to the device until it reports `Full`. A send
    /// error is scoped to its packet; a dead device surfaces through reads.
    fn flush(
        &mut self,
        device: &mut dyn PacketDevice,
        report: &mut NativeCoreDeviceRunReport,
    ) -> bool {
        let mut progressed = false;
        while let Some(packet) = self.queue.front_mut() {
            let sent = match &*packet {
                OutPacket::Whole(packet) => device.try_send(packet),
                OutPacket::Segment(segment) => {
                    let mut parts: [&[u8]; MAX_PIECES + 1] = [&[]; MAX_PIECES + 1];
                    let mut count = 0;
                    for part in segment.parts() {
                        parts[count] = part;
                        count += 1;
                    }
                    device.try_send_parts(&parts[..count])
                }
                OutPacket::UdpTrain(train) => {
                    device.try_send_udp_train(&train.header, &train.payload, train.segment)
                }
                OutPacket::Fragments(fragments) => match fragments.left.front() {
                    Some(fragment) => device.try_send(fragment),
                    None => Ok(PacketSend::Sent),
                },
            };
            // Whether the queue is done with the packet: a datagram's
            // fragments leave one at a time, and one that failed takes the
            // rest with it -- no receiver rebuilds a datagram short of one.
            let done = match sent {
                Ok(PacketSend::Sent) => {
                    report.packets_written += 1;
                    match packet {
                        OutPacket::Fragments(fragments) => {
                            fragments.left.pop_front();
                            fragments.left.is_empty()
                        }
                        _ => true,
                    }
                }
                Ok(PacketSend::Full) => break,
                Err(error) => {
                    report.record_failure(error);
                    true
                }
            };
            if done {
                if let Some(packet) = self.queue.pop_front() {
                    self.charged -= self.places(&packet);
                }
            }
            progressed = true;
        }
        if progressed {
            if let Err(error) = device.flush_send() {
                report.record_failure(error);
            }
        }
        progressed
    }
}

fn record_packet_action(action: &PacketCoreAction, report: &mut NativeCoreDeviceRunReport) {
    match action {
        PacketCoreAction::DnsCapture => report.packets_action_dns_capture += 1,
        PacketCoreAction::DirectUdp => report.packets_action_direct_udp += 1,
        PacketCoreAction::ProxyUdp => report.packets_action_proxy_udp += 1,
        PacketCoreAction::IcmpEchoReply => report.packets_action_icmp_echo_reply += 1,
        PacketCoreAction::IcmpEchoRelay => report.packets_action_icmp_echo_relay += 1,
        PacketCoreAction::IcmpDrop => report.packets_action_icmp_drop += 1,
        PacketCoreAction::MulticastDrop => report.packets_action_multicast_drop += 1,
        PacketCoreAction::Reject | PacketCoreAction::Unsupported => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{ipv4_header_checksum, ipv4_tcp_checksum, PacketReady, ReceivedPacket};

    /// A train is one frame to the device and as many datagrams to the link,
    /// so it takes the places of what it carries: the queue is bounded in
    /// bytes and not only in frames.
    #[test]
    fn a_udp_train_takes_the_places_of_its_datagrams() {
        let mut output = PacketOutput::new(1500, false);
        let mut report = NativeCoreDeviceRunReport::default();
        let free = output.free();
        let train = UdpTrain {
            header: vec![0; 28],
            payload: vec![0; 1500 * 8],
            segment: 1500,
        };

        output.push_udp_train(train, &mut report);

        assert_eq!(output.queue.len(), 1, "one frame for the device");
        assert_eq!(output.free(), free - 8, "eight places for the link");
        assert_eq!(report.packets_failed, 0);

        // A train that does not fit is dropped whole, not queued.
        let huge = UdpTrain {
            header: vec![0; 28],
            payload: vec![0; 1500 * OUTPUT_QUEUE],
            segment: 1500,
        };
        output.push_udp_train(huge, &mut report);
        assert_eq!(output.queue.len(), 1, "it did not fit");
        assert_eq!(
            report.packets_failed, 1,
            "the train that did not fit was dropped"
        );
    }

    #[derive(Debug, Default)]
    struct RecordingDevice(Vec<Vec<u8>>);
    impl PacketDevice for RecordingDevice {
        fn name(&self) -> &str {
            "output-boundary-test"
        }
        fn try_recv(&mut self) -> Result<Option<ReceivedPacket>, String> {
            Ok(None)
        }
        fn try_send(&mut self, packet: &[u8]) -> Result<PacketSend, String> {
            self.0.push(packet.to_vec());
            Ok(PacketSend::Sent)
        }
        fn ready(&mut self, _: PacketInterest) -> PacketReady<'_> {
            PacketReady::pending()
        }
    }

    fn tcp_packet(payload: usize) -> Vec<u8> {
        let source = "203.0.113.1".parse().unwrap();
        let destination = "10.23.0.2".parse().unwrap();
        let mut bytes = vec![0_u8; 40 + payload];
        bytes[0] = 0x45;
        let length = bytes.len() as u16;
        bytes[2..4].copy_from_slice(&length.to_be_bytes());
        bytes[8] = 64;
        bytes[9] = 6;
        bytes[12..16].copy_from_slice(&std::net::Ipv4Addr::octets(&source));
        bytes[16..20].copy_from_slice(&std::net::Ipv4Addr::octets(&destination));
        let checksum = ipv4_header_checksum(&bytes[..20]);
        bytes[10..12].copy_from_slice(&checksum.to_be_bytes());
        bytes[20..22].copy_from_slice(&443_u16.to_be_bytes());
        bytes[22..24].copy_from_slice(&54321_u16.to_be_bytes());
        bytes[32] = 5 << 4;
        bytes[33] = 0x18;
        let checksum = ipv4_tcp_checksum(source, destination, &bytes[20..]);
        bytes[36..38].copy_from_slice(&checksum.to_be_bytes());
        bytes
    }

    #[test]
    fn output_queue_admits_datagrams_whole_and_never_exceeds_its_capacity() {
        let mut report = NativeCoreDeviceRunReport::default();
        let mut output = PacketOutput::new(1280, false);
        assert_eq!(PacketOutput::datagram_slots(1280), 54);
        assert!(PacketOutput::datagram_slots(1280) <= OUTPUT_QUEUE);
        for _ in 0..OUTPUT_QUEUE + 3 {
            output.push_packetized(tcp_packet(0), &mut report);
        }
        assert_eq!(output.queue.len(), OUTPUT_QUEUE);
        assert_eq!(report.packets_failed, 3);
        assert!(!output.has_datagram_room());
        assert_eq!(output.datagram_capacity(), 0);
    }

    /// The device stays unwritable while the pump is fed far more ICMP echo
    /// requests than the output queue holds: reads stop at the queue's
    /// capacity instead of queueing a reply per request, and every request is
    /// answered once the device drains.
    #[tokio::test]
    async fn blocked_device_bounds_direct_replies_and_resumes_when_writable() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Mutex;

        #[derive(Debug, Default)]
        struct Shared {
            inbound: Mutex<VecDeque<Vec<u8>>>,
            writable: AtomicBool,
            received: AtomicUsize,
            written: AtomicUsize,
            changed: tokio::sync::Notify,
        }
        #[derive(Debug)]
        struct BlockedDevice(Arc<Shared>);
        impl PacketDevice for BlockedDevice {
            fn name(&self) -> &str {
                "blocked-output-test"
            }
            fn try_recv(&mut self) -> Result<Option<ReceivedPacket>, String> {
                let packet = self.0.inbound.lock().unwrap().pop_front();
                if packet.is_some() {
                    self.0.received.fetch_add(1, Ordering::SeqCst);
                }
                Ok(packet.map(Into::into))
            }
            fn try_send(&mut self, _: &[u8]) -> Result<PacketSend, String> {
                if !self.0.writable.load(Ordering::SeqCst) {
                    return Ok(PacketSend::Full);
                }
                self.0.written.fetch_add(1, Ordering::SeqCst);
                Ok(PacketSend::Sent)
            }
            fn ready(&mut self, interest: PacketInterest) -> PacketReady<'_> {
                let shared = Arc::clone(&self.0);
                PacketReady::boxed(async move {
                    loop {
                        let changed = shared.changed.notified();
                        let readable = interest.read && !shared.inbound.lock().unwrap().is_empty();
                        let writable = interest.write && shared.writable.load(Ordering::SeqCst);
                        if readable || writable {
                            return Ok(());
                        }
                        changed.await;
                    }
                })
            }
        }

        fn echo_request(sequence: u16) -> Vec<u8> {
            let mut bytes = vec![0_u8; 28];
            bytes[0] = 0x45;
            bytes[2..4].copy_from_slice(&28_u16.to_be_bytes());
            bytes[8] = 64;
            bytes[9] = 1;
            bytes[12..16].copy_from_slice(&[10, 255, 255, 1]);
            bytes[16..20].copy_from_slice(&[198, 18, 0, 9]);
            let checksum = ipv4_header_checksum(&bytes[..20]);
            bytes[10..12].copy_from_slice(&checksum.to_be_bytes());
            bytes[20] = 8;
            bytes[24..26].copy_from_slice(&7_u16.to_be_bytes());
            bytes[26..28].copy_from_slice(&sequence.to_be_bytes());
            let checksum = ipv4_header_checksum(&bytes[20..]);
            bytes[22..24].copy_from_slice(&checksum.to_be_bytes());
            bytes
        }

        const REQUESTS: usize = 4096;
        let mut profile = crate::RuntimeProfile::new("blocked-output");
        profile.dns.enabled = true;
        profile.dns.enhanced_mode = crate::dns::config::DnsMode::FakeIp;
        let core = NativeCoreDevice::compile(&profile);
        let shared = Arc::new(Shared::default());
        shared
            .inbound
            .lock()
            .unwrap()
            .extend((0..REQUESTS).map(|sequence| echo_request(sequence as u16)));
        let cancel = CancellationToken::new();
        let pump = tokio::spawn({
            let core = core.clone();
            let cancel = cancel.clone();
            let mut device = BlockedDevice(Arc::clone(&shared));
            async move {
                core.run_packet_queue(PacketQueue::ONLY, &mut device, cancel)
                    .await
            }
        });

        tokio::time::timeout(Duration::from_secs(5), async {
            while shared.received.load(Ordering::SeqCst) < OUTPUT_QUEUE {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the pump reads until the output queue fills");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            shared.received.load(Ordering::SeqCst),
            OUTPUT_QUEUE,
            "a blocked device must stop the pump from reading more requests"
        );
        assert_eq!(shared.written.load(Ordering::SeqCst), 0);

        shared.writable.store(true, Ordering::SeqCst);
        shared.changed.notify_waiters();
        tokio::time::timeout(Duration::from_secs(10), async {
            while shared.written.load(Ordering::SeqCst) < REQUESTS {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("every request is answered once the device drains");
        cancel.cancel();
        let report = pump.await.unwrap();
        assert_eq!(report.packets_received, REQUESTS as u64);
        assert_eq!(report.packets_action_icmp_echo_reply, REQUESTS as u64);
        assert_eq!(report.packets_written, REQUESTS as u64);
        assert_eq!(report.packets_failed, 0, "{:?}", report.last_error);
        core.close();
    }

    /// A device that always has a packet keeps every turn busy without
    /// handing any task work: stray ACKs for no connection draw RSTs. The
    /// pump still yields, so the other tasks on its thread run.
    #[test]
    fn an_always_busy_pump_lets_the_other_tasks_on_its_thread_run() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Debug)]
        struct FloodDevice(Arc<AtomicUsize>);
        impl PacketDevice for FloodDevice {
            fn name(&self) -> &str {
                "flood-test"
            }
            fn try_recv(&mut self) -> Result<Option<ReceivedPacket>, String> {
                Ok(Some(tcp_packet(0).into()))
            }
            fn try_send(&mut self, _: &[u8]) -> Result<PacketSend, String> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(PacketSend::Sent)
            }
            fn ready(&mut self, _: PacketInterest) -> PacketReady<'_> {
                PacketReady::ready(Ok(()))
            }
        }

        // The runtime runs on its own thread so a pump that never yields
        // fails the test instead of hanging it.
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            runtime.block_on(async {
                let core = NativeCoreDevice::compile(&crate::RuntimeProfile::new("busy-pump"));
                let resets = Arc::new(AtomicUsize::new(0));
                let cancel = CancellationToken::new();
                let pump = tokio::spawn({
                    let core = core.clone();
                    let cancel = cancel.clone();
                    let mut device = FloodDevice(Arc::clone(&resets));
                    async move {
                        core.run_packet_queue(PacketQueue::ONLY, &mut device, cancel)
                            .await
                    }
                });
                // This task shares the pump's thread: each of its turns waits
                // for the pump to yield.
                for _ in 0..20 {
                    tokio::task::yield_now().await;
                }
                assert!(resets.load(Ordering::Relaxed) > 0, "the pump answered");
                cancel.cancel();
                let report = pump.await.expect("pump task");
                assert!(report.shutdown_requested);
                core.close();
            });
            let _ = done.send(());
        });
        finished
            .recv_timeout(Duration::from_secs(30))
            .expect("tasks beside a busy pump run");
    }

    fn udp_reply(v6: bool, payload: usize) -> Vec<u8> {
        let (source, destination) = if v6 {
            ("2001:db8::1", "fd11:5ca1:ab1e::1")
        } else {
            ("203.0.113.1", "10.23.0.2")
        };
        crate::packet::build_udp_packet(
            source.parse().unwrap(),
            destination.parse().unwrap(),
            4500,
            54321,
            &vec![0x5a; payload],
        )
        .unwrap()
    }

    /// A tunnel takes 65535 bytes and keeps two places for a datagram. One
    /// the Core fragments for a link beyond the device is dozens of small
    /// packets and still one datagram's bytes: charged a place a fragment,
    /// it would not fit whenever fewer places than fragments were free --
    /// and the drain was told it would.
    #[test]
    fn a_fragmented_datagram_takes_the_places_of_its_bytes() {
        let mut device = RecordingDevice::default();
        let mut report = NativeCoreDeviceRunReport::default();
        let mut output = PacketOutput::new(65535, false);
        let slots = PacketOutput::datagram_slots(65535);
        assert_eq!(slots, 2);
        // Leave exactly the room the queue promises a datagram.
        for _ in 0..OUTPUT_QUEUE - slots {
            output.push_packetized(tcp_packet(0), &mut report);
        }
        assert!(output.has_datagram_room());

        output.push_local_udp(udp_reply(true, 65527), &mut report);

        assert_eq!(report.packets_failed, 0, "{:?}", report.last_error);
        assert_eq!(
            output.free(),
            0,
            "the largest datagram takes what was kept for it"
        );
        output.flush(&mut device, &mut report);
        assert_eq!(output.free(), OUTPUT_QUEUE);
        let fragments = &device.0[OUTPUT_QUEUE - slots..];
        assert_eq!(fragments.len(), 54, "65535 bytes in 1232-byte pieces");
        assert!(fragments.iter().all(|fragment| fragment.len() <= 1280));

        // IPv4 a link beyond the device may not carry stays one packet.
        let mut device = RecordingDevice::default();
        output.push_local_udp(udp_reply(false, 3000), &mut report);
        assert_eq!(output.free(), OUTPUT_QUEUE - 1);
        output.flush(&mut device, &mut report);
        assert_eq!(device.0.len(), 1);
        assert_eq!(device.0[0].len(), 3028);
        assert_eq!(report.packets_failed, 0, "{:?}", report.last_error);
    }

    /// A device that fills up between two fragments gets the rest when it
    /// has room again, in order; one that refuses a fragment is spared the
    /// rest of that datagram, and the packets behind it still go.
    #[test]
    fn a_datagrams_fragments_wait_for_the_device_and_end_with_one_it_refuses() {
        #[derive(Debug, Default)]
        struct Device {
            written: Vec<Vec<u8>>,
            /// Sends left before the device reports full.
            room: usize,
            /// The send, counted from one, that fails.
            refuse: Option<usize>,
            sends: usize,
        }
        impl PacketDevice for Device {
            fn name(&self) -> &str {
                "fragment-test"
            }
            fn try_recv(&mut self) -> Result<Option<ReceivedPacket>, String> {
                Ok(None)
            }
            fn try_send(&mut self, packet: &[u8]) -> Result<PacketSend, String> {
                if self.room == 0 {
                    return Ok(PacketSend::Full);
                }
                self.room -= 1;
                self.sends += 1;
                if self.refuse == Some(self.sends) {
                    return Err("refused".into());
                }
                self.written.push(packet.to_vec());
                Ok(PacketSend::Sent)
            }
            fn ready(&mut self, _: PacketInterest) -> PacketReady<'_> {
                PacketReady::pending()
            }
        }

        let mut report = NativeCoreDeviceRunReport::default();
        let mut output = PacketOutput::new(1500, false);
        output.push_local_udp(udp_reply(true, 3000), &mut report);
        output.push_packetized(tcp_packet(0), &mut report);
        assert_eq!(
            output.free(),
            OUTPUT_QUEUE - 4,
            "3048 bytes are three frames"
        );

        let mut device = Device {
            room: 2,
            ..Device::default()
        };
        assert!(output.flush(&mut device, &mut report));
        assert_eq!(device.written.len(), 2);
        assert_eq!(
            output.free(),
            OUTPUT_QUEUE - 4,
            "the datagram is not gone yet"
        );
        device.room = 8;
        output.flush(&mut device, &mut report);
        assert_eq!(
            device.written.len(),
            4,
            "the last fragment, then the segment"
        );
        assert_eq!(device.written[3].len(), 40);
        assert_eq!(output.free(), OUTPUT_QUEUE);
        let offsets: Vec<u16> = device.written[..3]
            .iter()
            .map(|fragment| u16::from_be_bytes([fragment[42], fragment[43]]) & 0xfff8)
            .collect();
        assert_eq!(offsets, [0, 1232, 2464], "in order");

        let mut device = Device {
            room: 8,
            refuse: Some(2),
            ..Device::default()
        };
        output.push_local_udp(udp_reply(true, 3000), &mut report);
        output.push_packetized(tcp_packet(0), &mut report);
        output.flush(&mut device, &mut report);
        assert_eq!(
            device.written.len(),
            2,
            "the first fragment and the segment"
        );
        assert_eq!(device.written[1].len(), 40);
        assert_eq!(report.packets_failed, 1);
        assert_eq!(output.free(), OUTPUT_QUEUE);
    }

    #[test]
    fn oversized_tcp_never_reaches_the_device_and_does_not_stop_other_frames() {
        let mut device = RecordingDevice::default();
        let mut report = NativeCoreDeviceRunReport::default();
        let mut output = PacketOutput::new(1500, false);
        output.push_packetized(tcp_packet(1461), &mut report);
        output.push_packetized(tcp_packet(0), &mut report);
        output.flush(&mut device, &mut report);
        assert_eq!(device.0.len(), 1);
        assert_eq!(device.0[0].len(), 40);
        assert_eq!(report.packets_written, 1);
        assert_eq!(report.packets_failed, 1);
        assert!(report.last_error.unwrap().contains("exceeds link MTU 1500"));
        assert_eq!(report.fatal_error, None);
    }
    /// The engine runs before the DNS answers and the UDP replies in a turn,
    /// and both are skipped while the queue has no datagram room, so the
    /// engine must not be handed the whole queue: a download with segments
    /// ready for every slot would otherwise keep an answered query waiting
    /// for as long as it ran.
    #[test]
    fn the_engine_leaves_the_queue_room_for_a_datagram() {
        for mtu in [1500, 65535] {
            let mut output = PacketOutput::new(mtu, false);
            let room = output.segment_room();
            assert!(room > 0, "mtu {mtu}: the engine has room of its own");
            assert!(
                room < OUTPUT_QUEUE,
                "mtu {mtu}: the engine is not handed the whole queue"
            );
            let mut report = NativeCoreDeviceRunReport::default();
            for _ in 0..room {
                output.push_packetized(vec![0; 40], &mut report);
            }
            assert_eq!(output.segment_room(), 0, "mtu {mtu}: the engine is full");
            assert!(
                output.has_datagram_room(),
                "mtu {mtu}: a datagram still fits behind it"
            );
            assert!(
                output.free() >= OUTPUT_REPLY_RESERVE,
                "mtu {mtu}: a read's reply still fits, so the pump keeps reading"
            );
        }
    }
}
