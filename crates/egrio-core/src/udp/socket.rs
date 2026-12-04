//! One transport of a session: the actor task around a connector's datagram
//! transport, the bounded mailbox datagrams reach it through, and the bounded
//! queue its responses wait in.

use super::*;

pub(super) enum UdpSendNowait {
    Enqueued,
    MailboxFull,
    /// The actor's transport already ended; the payload comes back so the
    /// caller can retry it against a rebuilt session.
    Closed(Vec<u8>),
}

/// The UDP session actor around a connector-provided datagram transport.
/// One task owns the whole transport lifecycle:
/// it awaits the connect, then moves datagrams from the bounded send mailbox
/// to the protocol sender and decoded responses into the bounded response
/// queue for immediate replies and flow drain. Handing a datagram to the
/// actor never waits on connect, hostname resolution, or upstream I/O, which
/// is what keeps one slow session from head-of-line-blocking the serial
/// callers above it (provider IPC loop, packet loop). The actor is
/// protocol-blind; a datagram carries its own target (EIM) and a response its
/// own remote (EIF).
pub(super) struct UdpQueuedSend {
    pub(super) target: ConnectTarget,
    pub(super) payload: Vec<u8>,
}

/// One of the Core's association slots. A session socket and its actor
/// share it; it returns once both are gone, or at once when the table
/// reclaims the socket.
#[derive(Debug)]
pub(super) struct AssociationSlot(std::sync::Mutex<Option<tokio::sync::OwnedSemaphorePermit>>);

impl AssociationSlot {
    pub(super) fn new(permit: tokio::sync::OwnedSemaphorePermit) -> Arc<Self> {
        Arc::new(Self(std::sync::Mutex::new(Some(permit))))
    }

    fn release(&self) {
        self.0.lock().expect("association slot mutex").take();
    }
}

/// Bounded non-blocking send mailbox between callers/pump and the UDP actor.
/// Starts with zero heap allocation (`VecDeque::new()`), avoiding Tokio's
/// upfront 32-slot `mpsc` block (~1.9 KiB) on every session, and shrinks back
/// to zero once the packet pump takes direct ownership of the socket.
#[derive(Default)]
struct SendMailboxState {
    queue: VecDeque<UdpQueuedSend>,
    bytes: usize,
    closed: bool,
    // Held through the actual send, including a batch already out of the queue.
    pending: Option<tokio_util::task::task_tracker::TaskTrackerToken>,
}

pub(super) struct SendMailboxShared {
    state: Mutex<SendMailboxState>,
    notify: Notify,
    budget: Arc<UdpQueueBudget>,
    sends: Option<tokio_util::task::TaskTracker>,
}

#[derive(Clone)]
pub(super) struct SendMailboxTx(Arc<SendMailboxShared>);

pub(super) struct SendMailboxRx(Arc<SendMailboxShared>);

#[cfg(test)]
pub(super) fn send_mailbox() -> (SendMailboxTx, SendMailboxRx) {
    send_mailbox_with_budget(Arc::default(), None)
}

pub(super) fn send_mailbox_with_budget(
    budget: Arc<UdpQueueBudget>,
    sends: Option<tokio_util::task::TaskTracker>,
) -> (SendMailboxTx, SendMailboxRx) {
    let shared = Arc::new(SendMailboxShared {
        state: Mutex::default(),
        notify: Notify::new(),
        budget,
        sends,
    });
    (SendMailboxTx(Arc::clone(&shared)), SendMailboxRx(shared))
}

impl SendMailboxTx {
    pub(super) fn send_nowait(&self, target: ConnectTarget, payload: Vec<u8>) -> UdpSendNowait {
        let len = payload.len();
        let notify = {
            let mut state = self.0.state.lock().expect("UDP send mailbox");
            if state.closed {
                return UdpSendNowait::Closed(payload);
            }
            if state.queue.len() >= UDP_SEND_MAILBOX || state.bytes + len > UDP_QUEUE_BYTES {
                return UdpSendNowait::MailboxFull;
            }
            if !self.0.budget.try_reserve(len) {
                return UdpSendNowait::MailboxFull;
            }
            let was_empty = state.queue.is_empty();
            if was_empty && state.pending.is_none() {
                state.pending = self.0.sends.as_ref().map(|sends| sends.token());
            }
            state.bytes += len;
            state.queue.push_back(UdpQueuedSend { target, payload });
            was_empty
        };
        if notify {
            self.0.notify.notify_one();
        }
        UdpSendNowait::Enqueued
    }

    #[cfg(test)]
    pub(super) fn try_send(&self, msg: UdpQueuedSend) -> Result<(), UdpSendNowait> {
        match self.send_nowait(msg.target, msg.payload) {
            UdpSendNowait::Enqueued => Ok(()),
            other => Err(other),
        }
    }

    #[cfg(test)]
    pub(super) fn is_closed(&self) -> bool {
        self.0.state.lock().expect("UDP send mailbox").closed
    }
}

impl SendMailboxRx {
    pub(super) async fn recv(&mut self, shrink_when_empty: bool) -> Option<UdpQueuedSend> {
        loop {
            let notified = self.0.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = self.0.state.lock().expect("UDP send mailbox");
                if let Some(msg) = state.queue.pop_front() {
                    let len = msg.payload.len();
                    state.bytes = state.bytes.saturating_sub(len);
                    if shrink_when_empty && state.queue.is_empty() && state.queue.capacity() > 0 {
                        state.queue.shrink_to_fit();
                    }
                    drop(state);
                    self.0.budget.release(len);
                    return Some(msg);
                }
                state.pending = None;
                if state.closed {
                    return None;
                }
            }
            notified.await;
        }
    }

    /// Pops additional queued messages up to `max` total items in `out` while
    /// `resolve` can synchronously prepare their targets, leaving any cold-DNS
    /// miss untouched at the front of the mailbox so send order is preserved.
    pub(super) fn drain_ready_into(
        &mut self,
        out: &mut Vec<(ConnectTarget, Vec<u8>)>,
        max: usize,
        errors: &mut Vec<String>,
        mut resolve: impl FnMut(&ConnectTarget) -> Option<Result<ConnectTarget, String>>,
    ) {
        let mut released = 0_usize;
        {
            let mut state = self.0.state.lock().expect("UDP send mailbox");
            while out.len() < max {
                let Some(front) = state.queue.front() else {
                    break;
                };
                let Some(outcome) = resolve(&front.target) else {
                    break;
                };
                let msg = state.queue.pop_front().expect("checked front");
                let len = msg.payload.len();
                state.bytes = state.bytes.saturating_sub(len);
                released += len;
                match outcome {
                    Ok(resolved) => out.push((resolved, msg.payload)),
                    Err(error) => errors.push(error),
                }
            }
        }
        self.0.budget.release(released);
    }

    pub(super) fn shrink_if_empty(&self) {
        let mut state = self.0.state.lock().expect("UDP send mailbox");
        if state.queue.is_empty() && state.queue.capacity() > 0 {
            state.queue.shrink_to_fit();
        }
    }
}

impl Drop for SendMailboxRx {
    fn drop(&mut self) {
        let remaining = {
            let mut state = self.0.state.lock().expect("UDP send mailbox");
            state.closed = true;
            state.pending = None;
            let remaining = std::mem::replace(&mut state.bytes, 0);
            state.queue.clear();
            state.queue.shrink_to_fit();
            remaining
        };
        self.0.budget.release(remaining);
    }
}

pub(super) type ResponseQueue = OnceLock<AsyncMutex<mpsc::Receiver<(ConnectTarget, Vec<u8>)>>>;

pub(super) struct UdpSessionSocket {
    /// The session this socket belongs to, and its flow id: what a drain
    /// filters on and credits a reply to.
    pub(super) key: UdpSessionKey,
    pub(super) flow_id: Option<String>,
    /// This session's place in the route epoch that admitted it, the same one
    /// its actor holds, so a policy change reaches it through the table.
    pub(super) epoch: Arc<crate::runtime::EpochMembership>,
    pub(super) ready: Arc<ReadySignal>,
    send_tx: SendMailboxTx,
    pub(super) responses: Arc<ResponseQueue>,
    pub(super) actor_task: JoinHandle<()>,
    // Retained reply queues and the running task share this admission lease.
    association_slot: Arc<AssociationSlot>,
    /// The outbound this socket dials: every identity of the session routed
    /// there shares it (EIM) until its actor ends, then it is rebuilt.
    pub(super) outbound: String,
    pub(super) binding: EgressBindingRecorder,
    /// Which replies come from the fake IPs of the identities on it (EIF).
    pub(super) replies: Arc<ReplyTable>,
    pub(super) target_resolver: Option<Arc<target::TargetResolver>>,
    /// For a captured flow: its transport, once connected, where the packet
    /// pump can drive it; the pump then sends and reads on it itself.
    pub(super) pump_io: Arc<OnceLock<Arc<dyn PumpDatagrams>>>,
    /// Whether the transport is DIRECT, whose destinations the egress floor
    /// may refuse.
    pub(super) direct: bool,
    pub(super) pump_sent: PumpSent,
    pub(super) pump_received: PumpReceived,
    pub(super) session_counters: Arc<SessionCounters>,
    pub(super) user_traffic: Option<Arc<crate::telemetry::UserTrafficCounters>>,
    /// Whether this socket is still owned by an entry in the session table
    /// (live or retired), checked lock-free by `drain_ready`.
    pub(super) in_table: AtomicBool,
    /// Set by abort and retirement, before the actor has finished unwinding.
    closed: AtomicBool,
    /// Ends the pump's sends and reads as soon as a policy change cancels the
    /// actor.
    policy_cancel: tokio_util::sync::CancellationToken,
    diagnostics: Arc<actor::Diagnostics>,
}

impl std::fmt::Debug for UdpSessionSocket {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("UdpSessionSocket")
            .field("actor_task_finished", &self.actor_task.is_finished())
            .finish_non_exhaustive()
    }
}

impl Drop for UdpSessionSocket {
    fn drop(&mut self) {
        self.actor_task.abort();
    }
}

/// Who a session socket belongs to and where it reports waiting replies.
pub(super) struct SocketOwner {
    pub(super) hub: ReadyHub,
    pub(super) key: UdpSessionKey,
    pub(super) flow_id: Option<String>,
    pub(super) user_traffic: Option<Arc<crate::telemetry::UserTrafficCounters>>,
    pub(super) session_counters: Arc<SessionCounters>,
    pub(super) queue_budget: Arc<UdpQueueBudget>,
}

impl UdpSessionSocket {
    pub(super) fn spawn<F>(
        outbound: &str,
        direct: bool,
        owner: SocketOwner,
        egress: EgressRuntime,
        tasks: &tokio_util::task::TaskTracker,
        diagnostics: Arc<actor::Diagnostics>,
        node_health: crate::policy_group::GroupStateTable,
        replies: Arc<ReplyTable>,
        target_resolver: Option<Arc<target::TargetResolver>>,
        association_slot: tokio::sync::OwnedSemaphorePermit,
        connect: F,
    ) -> SessionUdpSocket
    where
        F: std::future::Future<
                Output = Result<OutboundDatagramTransport, crate::outbound::OutboundError>,
            > + Send
            + 'static,
    {
        // The session's place in the route epoch that admitted it, held by
        // its actor and by the socket the table keeps.
        let epoch = crate::runtime::EpochMembership::of(tasks);
        let (send_tx, send_rx) =
            send_mailbox_with_budget(owner.queue_budget, owner.hub.sends().cloned());
        let responses = Arc::new(OnceLock::new());
        let association_slot = AssociationSlot::new(association_slot);
        let pump_io = Arc::new(OnceLock::new());
        let user_traffic = owner.user_traffic;
        let session_counters = owner.session_counters;
        let policy_cancel = egress.policy_cancel();
        Arc::new_cyclic(|socket| {
            let ready = Arc::new(ReadySignal {
                queued: AtomicBool::new(false),
                ended: AtomicBool::new(false),
                hub: owner.hub,
                socket: socket.clone(),
            });
            let actor_task = actor::Actor {
                outbound: outbound.to_string(),
                diagnostics: diagnostics.clone(),
                node_health,
                policy_cancel: policy_cancel.clone(),
                send_rx,
                responses: Arc::clone(&responses),
                ready: ready.clone(),
                replies: replies.clone(),
                target_resolver: target_resolver.clone(),
                _association_slot: association_slot.clone(),
                budgets: actor::Budgets::default(),
                pump_io: Some(Arc::clone(&pump_io)),
            }
            .spawn(Arc::clone(&epoch), connect);
            Self {
                key: owner.key,
                epoch,
                flow_id: owner.flow_id,
                ready,
                send_tx,
                responses,
                actor_task,
                association_slot,
                outbound: outbound.to_string(),
                binding: egress.binding_recorder(),
                replies,
                target_resolver,
                pump_io,
                direct,
                pump_sent: PumpSent::default(),
                pump_received: PumpReceived::default(),
                session_counters,
                user_traffic,
                in_table: AtomicBool::new(false),
                closed: AtomicBool::new(false),
                policy_cancel,
                diagnostics,
            }
        })
    }

    pub(super) fn egress_interface(&self) -> Option<u32> {
        self.binding.current().interface_index
    }

    /// A finished actor can still be drained, but must not take new
    /// datagrams: lookups treat it as a miss so the next send rebuilds the
    /// session around a fresh transport.
    pub(super) fn accepts_sends(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
            && !self.policy_cancel.is_cancelled()
            && !self.actor_task.is_finished()
    }

    pub(super) fn abort(&self) {
        self.closed.store(true, Ordering::Release);
        self.actor_task.abort();
    }

    /// Ends the actor of a socket that stays in its session until its queued
    /// responses are drained, and lists it so a drain visits and releases it.
    pub(super) fn retire(&self) {
        self.abort();
        self.ready.end();
    }

    /// Closes a socket the table reclaimed to new datagrams and hands its
    /// association slot back at once; [`Reclaimed`] ends its actor.
    pub(super) fn reclaim(&self) {
        self.in_table.store(false, Ordering::Release);
        self.closed.store(true, Ordering::Release);
        self.association_slot.release();
    }

    /// Whether replies wait in its queue for a drain. The pump reads its
    /// sockets on demand: none wait there.
    pub(super) fn holds_replies(&self) -> bool {
        self.pump_io.get().is_none()
            && self
                .responses
                .get()
                .is_some_and(|rx| !rx.try_lock().is_ok_and(|responses| responses.is_empty()))
    }

    pub(super) fn is_drained(&self) -> bool {
        if self.accepts_sends() {
            return false;
        }
        // The pump reads its sockets on demand: nothing waits once they close.
        self.pump_io.get().is_some()
            || self
                .responses
                .get()
                .is_none_or(|rx| rx.try_lock().is_ok_and(|responses| responses.is_empty()))
    }

    /// Reads up to `max` datagrams from the DIRECT sockets this socket handed
    /// to the packet pump, framing them to the client from their
    /// client-facing source, each reply with its payload length: datagrams
    /// read together as one train when `train_mtu` (the device's MTU, if it
    /// takes trains) and an Ethernet link fit them, otherwise each as a
    /// packet. Returns whether the sockets are empty and armed to wake the
    /// pump again.
    pub(super) fn read_pump_io(
        &self,
        max: usize,
        train_mtu: Option<usize>,
        out: &mut Vec<(UdpReply, usize)>,
    ) -> bool {
        let Some(sockets) = self.pump_io.get() else {
            return true;
        };
        if !self.accepts_sends() {
            return true;
        }
        let client = self.key.source;
        let mut buffer = UDP_DATAGRAM_BUFFERS.take();
        let mut read = 0;
        {
            loop {
                if read >= max {
                    return false;
                }
                match sockets.try_recv(&mut buffer) {
                    Ok((length, from, segment)) => {
                        let Some(source) = self.replies.pump_source(from) else {
                            // A name the client cannot be answered from.
                            read += 1;
                            continue;
                        };
                        let data = &buffer[..length];
                        let segment = segment.clamp(1, length.max(1));
                        let header = if client.is_ipv6() { 48 } else { 28 };
                        // A train's datagrams leave the device as they
                        // are, marked DF: ones a link beyond it may not carry
                        // go one by one instead, through the output's source
                        // packetization.
                        let train = length > segment
                            && train_mtu.is_some_and(|mtu| {
                                segment + header <= mtu.min(crate::packet::ETHERNET_MTU)
                            });
                        if train {
                            read += length.div_ceil(segment);
                            // One train carries as many whole datagrams as one
                            // IP/UDP header can express. At every MTU its
                            // MTU-sized frames fit within `datagram_frames`,
                            // which is the room the output queue guarantees a
                            // drain; a trailing single datagram goes as a
                            // plain packet rather than a 1-datagram GSO frame.
                            let max_payload = ((u16::MAX as usize - header) / segment) * segment;
                            for part in data.chunks(max_payload) {
                                if part.len() <= segment {
                                    if let Ok(packet) = crate::packet::build_udp_packet(
                                        source.ip(),
                                        client.ip(),
                                        source.port(),
                                        client.port(),
                                        part,
                                    ) {
                                        out.push((UdpReply::Packet(packet), part.len()));
                                    }
                                    continue;
                                }
                                if let Ok(header) =
                                    crate::packet::udp_train_header(source, client, part.len())
                                {
                                    out.push((
                                        UdpReply::Train(UdpTrain {
                                            header,
                                            payload: part.to_vec(),
                                            segment,
                                        }),
                                        part.len(),
                                    ));
                                }
                            }
                            continue;
                        }
                        // An empty datagram is one datagram too.
                        let datagrams = data.chunks(segment).chain(data.is_empty().then_some(data));
                        for datagram in datagrams {
                            read += 1;
                            if let Ok(packet) = crate::packet::build_udp_packet(
                                source.ip(),
                                client.ip(),
                                source.port(),
                                client.port(),
                                datagram,
                            ) {
                                out.push((UdpReply::Packet(packet), datagram.len()));
                            }
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(error) => {
                        let error = DatagramError::NativeSocket(error);
                        if error.is_packet_error(DatagramOperation::Receive) {
                            self.diagnostics.record_packet_error(
                                &self.outbound,
                                UdpTransportStage::Receive,
                                error,
                            );
                            // It counts against the read quantum like a
                            // datagram: a dead peer answers every datagram
                            // sent to it with an ICMP error, and a socket
                            // handing those over as fast as the pump can
                            // take them would otherwise hold the pump for as
                            // long as they kept coming -- the quantum bounds
                            // the work of a turn, and this is work.
                            read += 1;
                            continue;
                        }
                        // A socket that fails otherwise cannot be read again:
                        // end the transport, and the next datagram builds anew.
                        self.diagnostics.record_failure(
                            &self.outbound,
                            UdpTransportStage::Receive,
                            error,
                        );
                        self.abort();
                        return true;
                    }
                }
            }
        }
        true
    }

    /// Reads up to `max` datagrams directly from a [`PumpDatagrams`] transport
    /// owned by an inbound datagram face or UDP server listener, translating
    /// each reply's remote endpoint via [`ReplyTable::face_source`] without
    /// allocating an intermediate actor channel.
    pub(super) fn read_pump_io_face(&self, max: usize, out: &mut Vec<(UdpReply, usize)>) -> bool {
        let Some(sockets) = self.pump_io.get() else {
            return true;
        };
        if !self.accepts_sends() {
            return true;
        }
        let mut buffer = UDP_DATAGRAM_BUFFERS.take();
        let mut read = 0;
        loop {
            if read >= max {
                return false;
            }
            match sockets.try_recv(&mut buffer) {
                Ok((length, from, segment)) => {
                    let source = self.replies.face_source(from);
                    let data = &buffer[..length];
                    let segment = segment.clamp(1, length.max(1));
                    let mut datagrams = data
                        .chunks(segment)
                        .chain(data.is_empty().then_some(data))
                        .peekable();
                    let mut source = Some(source);
                    while let Some(datagram) = datagrams.next() {
                        read += 1;
                        let remote = if datagrams.peek().is_some() {
                            source.as_ref().expect("reply source").clone()
                        } else {
                            source.take().expect("reply source")
                        };
                        out.push((
                            UdpReply::Response(remote, datagram.to_vec()),
                            datagram.len(),
                        ));
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => {
                    let error = DatagramError::NativeSocket(error);
                    if error.is_packet_error(DatagramOperation::Receive) {
                        self.diagnostics.record_packet_error(
                            &self.outbound,
                            UdpTransportStage::Receive,
                            error,
                        );
                        read += 1;
                        continue;
                    }
                    self.diagnostics.record_failure(
                        &self.outbound,
                        UdpTransportStage::Receive,
                        error,
                    );
                    self.abort();
                    return true;
                }
            }
        }
        true
    }

    pub(super) fn note_client_target(&self, facing: &ConnectTarget) {
        self.replies.note_real_target(facing);
    }

    /// Hands one datagram to the actor without waiting for connect or
    /// upstream I/O. A full mailbox drops the datagram (normal UDP loss
    /// semantics under overload); a closed mailbox returns it so the caller
    /// can retry against a rebuilt session.
    pub(super) fn send_nowait(&self, target: ConnectTarget, payload: Vec<u8>) -> UdpSendNowait {
        self.send_tx.send_nowait(target, payload)
    }

    /// Drains queued responses, each already framed to its client-facing
    /// source (EIF), for the flow/face drains.
    pub(super) async fn drain_available(
        &self,
        limit: usize,
    ) -> (Vec<(ConnectTarget, Vec<u8>)>, bool) {
        let Some(responses) = self.responses.get() else {
            return (Vec::new(), true);
        };
        let mut drained = Vec::new();
        let mut response_rx = responses.lock().await;
        while drained.len() < limit {
            match response_rx.try_recv() {
                Ok((remote, payload)) => drained.push((remote, payload)),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => break,
            }
        }
        let queue_empty = response_rx.is_empty();
        (drained, queue_empty)
    }
}
