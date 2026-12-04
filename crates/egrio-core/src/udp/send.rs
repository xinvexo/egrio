//! The send path of one datagram: admission, the route of its target
//! identity, and the transport it joins or opens.

use super::*;

const MAX_PENDING_QUIC_FLOWS: usize = 64;
const MAX_PENDING_QUIC_DATAGRAMS: usize = 4;
const QUIC_INITIAL_WAIT: Duration = Duration::from_millis(50);

#[derive(Clone, Copy, Debug)]
pub(super) struct ObservedAdmission {
    pub(super) epoch: u64,
    pub(super) flow_close_seq: u64,
}

#[derive(Clone)]
pub(super) enum UdpConsumer {
    CaptureQueue(usize),
    Dedicated(ReadyHub),
}

impl UdpConsumer {
    pub(super) fn pending_send(&self) -> Option<tokio_util::task::task_tracker::TaskTrackerToken> {
        match self {
            Self::Dedicated(hub) => hub.sends().map(|sends| sends.token()),
            Self::CaptureQueue(_) => None,
        }
    }
}

#[cfg(test)]
impl From<Option<usize>> for UdpConsumer {
    fn from(pump_queue: Option<usize>) -> Self {
        Self::CaptureQueue(pump_queue.unwrap_or(0))
    }
}

#[cfg(test)]
impl UdpConsumer {
    fn from_datagram(datagram: &UdpDatagram) -> Self {
        Self::from(datagram.pump_queue)
    }
}

pub(super) struct PendingQuicInitial {
    fragments: Vec<(usize, Vec<u8>)>,
    buffered: Vec<(
        UdpDatagram,
        ObservedAdmission,
        Option<crate::attribution::OwnerLookup>,
        UdpConsumer,
    )>,
    pub(super) cancel: tokio_util::sync::CancellationToken,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl PendingQuicInitial {
    pub(super) fn flow_id(&self) -> Option<&str> {
        self.buffered
            .first()
            .and_then(|(datagram, ..)| datagram.flow_id.as_deref())
    }
}

#[derive(Clone)]
enum QuicSniffState {
    Pending,
    Resolved(Option<String>),
}

/// Typed classification/dispatch outcome for one captured TUN UDP datagram so
/// the packet pump executes Fake-IP lookup, QUIC Initial inspection, and rule
/// evaluation once without mapping policy `REJECT` to `packets_failed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CapturedUdpOutcome {
    DirectUdp,
    ProxyUdp,
    Rejected,
    Unsupported,
}

enum UdpDispatchError {
    Rejected(String),
    Unsupported(String),
    Error(String),
}

impl From<UdpDispatchError> for String {
    fn from(error: UdpDispatchError) -> Self {
        match error {
            UdpDispatchError::Rejected(msg)
            | UdpDispatchError::Unsupported(msg)
            | UdpDispatchError::Error(msg) => msg,
        }
    }
}

enum PayloadInput<'a> {
    Borrowed(&'a [u8]),
    Owned(Vec<u8>),
}

impl PayloadInput<'_> {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed(slice) => slice,
            Self::Owned(vec) => vec,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.as_slice().len()
    }

    #[inline]
    fn take_owned(&mut self) -> Vec<u8> {
        match std::mem::replace(self, Self::Borrowed(&[])) {
            Self::Borrowed(slice) => slice.to_vec(),
            Self::Owned(vec) => vec,
        }
    }
}

struct ReservedQueueBytes<'a> {
    budget: &'a UdpQueueBudget,
    bytes: usize,
}

impl<'a> ReservedQueueBytes<'a> {
    fn try_reserve(budget: &'a UdpQueueBudget, bytes: usize) -> Option<Self> {
        budget.try_reserve(bytes).then_some(Self { budget, bytes })
    }

    fn disarm(mut self) -> usize {
        std::mem::replace(&mut self.bytes, 0)
    }
}

impl Drop for ReservedQueueBytes<'_> {
    fn drop(&mut self) {
        self.budget.release(self.bytes);
    }
}

/// The no-wait flow send: route, hand the payload to the session actor, and
/// return. Responses are delivered exclusively through
/// [`drain_pending_udp_flow_responses`]; nothing on this path waits on
/// connect, hostname resolution, or upstream RTT.
#[cfg(test)]
pub(crate) async fn send_udp_flow_datagram(
    runtime: &NativeCoreRuntime,
    datagram: UdpDatagram,
) -> Result<UdpSendOutcome, String> {
    send_udp_flow_datagram_with_owner(runtime, datagram, None).await
}

pub(crate) async fn send_udp_flow_datagram_for_hub(
    runtime: &NativeCoreRuntime,
    datagram: UdpDatagram,
    hub: ReadyHub,
) -> Result<UdpSendOutcome, String> {
    let payload = PayloadInput::Owned(datagram.payload);
    let datagram = UdpDatagram {
        payload: Vec::new(),
        ..datagram
    };
    dispatch_udp_datagram(
        runtime,
        datagram,
        payload,
        None,
        None,
        UdpConsumer::Dedicated(hub),
        QuicSniffState::Pending,
    )
    .map(|(outcome, _)| outcome)
    .map_err(Into::into)
}

#[cfg(test)]
pub(crate) async fn send_udp_flow_datagram_with_owner(
    runtime: &NativeCoreRuntime,
    datagram: UdpDatagram,
    owner: Option<crate::attribution::OwnerLookup>,
) -> Result<UdpSendOutcome, String> {
    let consumer = UdpConsumer::from_datagram(&datagram);
    let payload = PayloadInput::Owned(datagram.payload);
    let datagram = UdpDatagram {
        payload: Vec::new(),
        ..datagram
    };
    dispatch_udp_datagram(
        runtime,
        datagram,
        payload,
        None,
        owner,
        consumer,
        QuicSniffState::Pending,
    )
    .map(|(outcome, _)| outcome)
    .map_err(Into::into)
}

/// Single-pass captured TUN UDP admission and dispatch: borrows `payload`
/// across QUIC Initial inspection and rule matching so rejected or unsupported
/// datagrams never copy their payload onto the heap, and returns a typed
/// [`CapturedUdpOutcome`] for [`crate::packet::execute_pump_packet`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn send_captured_udp_datagram(
    runtime: &NativeCoreRuntime,
    queue: usize,
    source: SocketAddr,
    destination: SocketAddr,
    mapped_domain: Option<String>,
    payload: &[u8],
    process: Option<&crate::attribution::ProcessInfo>,
    owner: Option<crate::attribution::OwnerLookup>,
) -> Result<CapturedUdpOutcome, String> {
    let datagram = UdpDatagram {
        flow_id: Some(format!("{PUMP_FLOW_PREFIX}{source}")),
        #[cfg(test)]
        pump_queue: Some(queue),
        inbound: "tun",
        user: None,
        sub_session: None,
        source,
        target: ConnectTarget::from_ip(destination.ip(), destination.port()),
        payload: Vec::new(),
        process_name: process.and_then(|p| p.name.clone()),
        process_path: process.and_then(|p| p.path.clone()),
    };
    let pre_mapped = mapped_domain.map(crate::target::TargetHost::from);
    match dispatch_udp_datagram(
        runtime,
        datagram,
        PayloadInput::Borrowed(payload),
        pre_mapped,
        owner,
        UdpConsumer::CaptureQueue(queue),
        QuicSniffState::Pending,
    ) {
        Ok((_, true)) => Ok(CapturedUdpOutcome::DirectUdp),
        Ok((_, false)) => Ok(CapturedUdpOutcome::ProxyUdp),
        Err(UdpDispatchError::Rejected(_)) => Ok(CapturedUdpOutcome::Rejected),
        Err(UdpDispatchError::Unsupported(_)) => Ok(CapturedUdpOutcome::Unsupported),
        Err(UdpDispatchError::Error(error)) => Err(error),
    }
}

fn dispatch_udp_datagram(
    runtime: &NativeCoreRuntime,
    datagram: UdpDatagram,
    payload: PayloadInput<'_>,
    pre_mapped: Option<crate::target::TargetHost>,
    owner: Option<crate::attribution::OwnerLookup>,
    consumer: UdpConsumer,
    quic_sniff: QuicSniffState,
) -> Result<(UdpSendOutcome, bool), UdpDispatchError> {
    dispatch_udp_datagram_observed(
        runtime, datagram, payload, pre_mapped, None, owner, consumer, quic_sniff,
    )
}

#[allow(clippy::too_many_arguments)]
fn dispatch_udp_datagram_observed(
    runtime: &NativeCoreRuntime,
    datagram: UdpDatagram,
    payload: PayloadInput<'_>,
    pre_mapped: Option<crate::target::TargetHost>,
    observed: Option<ObservedAdmission>,
    owner: Option<crate::attribution::OwnerLookup>,
    consumer: UdpConsumer,
    quic_sniff: QuicSniffState,
) -> Result<(UdpSendOutcome, bool), UdpDispatchError> {
    let sent = runtime
        .with_route_admission(|| {
            send_udp_flow_datagram_admitted(
                runtime,
                datagram,
                payload,
                pre_mapped,
                observed,
                owner,
                consumer,
                AddressLookup::Pending,
                quic_sniff,
            )
        })
        .map_err(UdpDispatchError::Error)??;
    match sent {
        UdpSend::Sent(outcome, direct) => Ok((outcome, direct)),
        UdpSend::NeedsAddress(deferred) => {
            let (datagram, input, obs, owner, consumer, quic_sniff) = *deferred;
            send_once_resolved_with_sniff(
                runtime, datagram, input, obs, owner, consumer, quic_sniff,
            );
            Ok((
                UdpSendOutcome {
                    #[cfg(test)]
                    enqueued: true,
                },
                false,
            ))
        }
        UdpSend::FlushQuicInitial(flushed) => {
            let (buffered, domain) = *flushed;
            let resolved = QuicSniffState::Resolved(domain);
            let mut last = (
                UdpSendOutcome {
                    #[cfg(test)]
                    enqueued: true,
                },
                false,
            );
            for (mut dgram, dgram_obs, dgram_owner, dgram_consumer) in buffered {
                let dgram_payload = PayloadInput::Owned(std::mem::take(&mut dgram.payload));
                last = dispatch_udp_datagram_observed(
                    runtime,
                    dgram,
                    dgram_payload,
                    None,
                    Some(dgram_obs),
                    dgram_owner,
                    dgram_consumer,
                    resolved.clone(),
                )?;
            }
            Ok(last)
        }
    }
}

/// A new association whose IP rules ask for its name's address. The send
/// path never waits on DNS, so this datagram waits in its own task while the
/// name resolves and is then admitted with the address; datagrams that come
/// meanwhile do the same, and the first admitted opens the association.
#[cfg(test)]
pub(super) fn send_once_resolved(
    runtime: &NativeCoreRuntime,
    datagram: UdpDatagram,
    input: RouteMatchInput,
    owner: Option<crate::attribution::OwnerLookup>,
) {
    let Ok(obs) = runtime.udp_sessions().observe_admission() else {
        runtime.udp_sessions().record_send_drop();
        return;
    };
    let consumer = UdpConsumer::from_datagram(&datagram);
    send_once_resolved_with_sniff(
        runtime,
        datagram,
        (input, 0),
        obs,
        owner,
        consumer,
        QuicSniffState::Pending,
    );
}

fn send_once_resolved_with_sniff(
    runtime: &NativeCoreRuntime,
    datagram: UdpDatagram,
    (input, from_rule): (RouteMatchInput, usize),
    observed: ObservedAdmission,
    owner: Option<crate::attribution::OwnerLookup>,
    consumer: UdpConsumer,
    quic_sniff: QuicSniffState,
) {
    // Bounded, so the first datagrams of a new association cannot pile up
    // while its name resolves; see `UDP_RESOLVING_DATAGRAMS`.
    let Ok(waiting) = Arc::clone(&runtime.udp_sessions().resolving).try_acquire_owned() else {
        runtime.udp_sessions().record_send_drop();
        return;
    };
    let tasks = runtime.task_tracker().clone();
    let cancel = runtime.connection_cancellation();
    let runtime = runtime.clone();
    let pending = consumer.pending_send();
    tasks.spawn(async move {
        let _pending = pending;
        let _waiting = waiting;
        let address = tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            address = runtime.resolve_rule_address(&input, from_rule) => address,
        };
        let sent = runtime.with_route_admission(|| {
            let mut datagram = datagram;
            let payload = PayloadInput::Owned(std::mem::take(&mut datagram.payload));
            send_udp_flow_datagram_admitted(
                &runtime,
                datagram,
                payload,
                None,
                Some(observed),
                owner,
                consumer,
                AddressLookup::Done(address),
                quic_sniff,
            )
        });
        if !matches!(
            sent,
            Ok(Ok(UdpSend::Sent(_, _))) | Ok(Err(UdpDispatchError::Rejected(_)))
        ) {
            runtime.udp_sessions().record_send_drop();
        }
    });
}

fn spawn_quic_initial_timeout(
    runtime: &NativeCoreRuntime,
    pending_key: (UdpSessionKey, SocketAddr),
    item_cancel: tokio_util::sync::CancellationToken,
    pending: Option<tokio_util::task::task_tracker::TaskTrackerToken>,
) {
    let tasks = runtime.task_tracker().clone();
    let conn_cancel = runtime.connection_cancellation();
    let runtime = runtime.clone();
    tasks.spawn(async move {
        let _pending = pending;
        tokio::select! {
            biased;
            _ = conn_cancel.cancelled() => return,
            _ = item_cancel.cancelled() => return,
            () = tokio::time::sleep(QUIC_INITIAL_WAIT) => {}
        }
        let table = runtime.udp_sessions();
        let removed = {
            let mut map = table.pending_quic.lock().expect("pending QUIC initials");
            let entry = map.remove(&pending_key);
            table.pending_quic_count.store(map.len(), Ordering::Release);
            entry
        };
        let Some(entry) = removed else {
            return;
        };
        runtime.sniff_stats().record_outcome(None);
        for (mut dgram, dgram_obs, dgram_owner, dgram_consumer) in entry.buffered {
            let payload = PayloadInput::Owned(std::mem::take(&mut dgram.payload));
            if matches!(
                dispatch_udp_datagram_observed(
                    &runtime,
                    dgram,
                    payload,
                    None,
                    Some(dgram_obs),
                    dgram_owner,
                    dgram_consumer,
                    QuicSniffState::Resolved(None),
                ),
                Err(UdpDispatchError::Error(_) | UdpDispatchError::Unsupported(_))
            ) {
                table.record_send_drop();
            }
        }
    });
}

/// Whether a new association has had its name resolved for the IP rules.
#[derive(Clone, Copy)]
enum AddressLookup {
    /// Not yet: admission hands the datagram back to resolve it first.
    Pending,
    /// Done, or no rule asked: route with this.
    Done(RuleAddress),
}

enum UdpSend {
    Sent(UdpSendOutcome, bool),
    /// The datagram, handed back, and the input whose name to resolve.
    NeedsAddress(
        Box<(
            UdpDatagram,
            (RouteMatchInput, usize),
            ObservedAdmission,
            Option<crate::attribution::OwnerLookup>,
            UdpConsumer,
            QuicSniffState,
        )>,
    ),
    /// Multi-datagram QUIC Initial completed (or gave up); flush in order.
    FlushQuicInitial(
        Box<(
            Vec<(
                UdpDatagram,
                ObservedAdmission,
                Option<crate::attribution::OwnerLookup>,
                UdpConsumer,
            )>,
            Option<String>,
        )>,
    ),
}

enum Admission {
    /// Goes to this transport, sent to the target given.
    Routed(
        crate::rule_engine::RouteDecision,
        SessionUdpSocket,
        ConnectTarget,
    ),
    /// Waits, counted, while its identity's name resolves (`bool` = `direct`).
    Queued(bool),
    /// Lost like any UDP datagram: its identity's waiting room is full (`bool` = `direct`).
    Dropped(bool),
    NeedsAddress((RouteMatchInput, usize), ObservedAdmission),
    HoldQuicInitial(Vec<(usize, Vec<u8>)>, SocketAddr, ObservedAdmission),
}

#[allow(clippy::too_many_arguments)]
fn send_udp_flow_datagram_admitted(
    runtime: &NativeCoreRuntime,
    mut datagram: UdpDatagram,
    mut payload: PayloadInput<'_>,
    pre_mapped: Option<crate::target::TargetHost>,
    observed: Option<ObservedAdmission>,
    mut owner: Option<crate::attribution::OwnerLookup>,
    consumer: UdpConsumer,
    lookup: AddressLookup,
    quic_sniff: QuicSniffState,
) -> Result<UdpSend, UdpDispatchError> {
    let Some(flow_id) = datagram
        .flow_id
        .take()
        .map(|flow_id| {
            let trimmed = flow_id.trim();
            if trimmed.len() == flow_id.len() {
                flow_id
            } else {
                trimmed.to_string()
            }
        })
        .filter(|flow_id| !flow_id.is_empty())
    else {
        return Err(UdpDispatchError::Error(
            "UDP flow datagram requires a flow id".into(),
        ));
    };
    datagram.flow_id = Some(flow_id);
    if datagram.process_name.is_none() && datagram.process_path.is_none() {
        if let Some(pending) = &owner {
            if let Some(ready) = pending.ready() {
                owner = None;
                if let Some(process) = ready {
                    datagram.process_name = process.name.clone();
                    datagram.process_path = process.path.clone();
                }
            }
        }
    }

    runtime.udp_sessions().sweep_idle_if_due(now_unix());
    let client_target = datagram.target.clone();
    let waited = |enqueued: bool, direct: bool| {
        if !enqueued {
            runtime.udp_sessions().record_send_drop();
        }
        Ok(UdpSend::Sent(
            UdpSendOutcome {
                #[cfg(test)]
                enqueued,
            },
            direct,
        ))
    };

    if matches!(quic_sniff, QuicSniffState::Pending)
        && pre_mapped.is_none()
        && runtime
            .udp_sessions()
            .pending_quic_count
            .load(Ordering::Acquire)
            > 0
    {
        if let Some(dest_ip) = client_target
            .ip()
            .filter(|ip| !runtime.is_fake_range_target(*ip))
        {
            if runtime.should_sniff_udp_port(Some(client_target.port)) {
                let dgram_key = udp_session_key(&datagram);
                let table = runtime.udp_sessions();
                let dgram_obs = match observed {
                    Some(obs) => {
                        let state = table.state.lock().expect("native core UDP sessions mutex");
                        check_admission(
                            &state,
                            obs.epoch,
                            obs.flow_close_seq,
                            &dgram_key,
                            &datagram,
                        )
                        .map_err(UdpDispatchError::Error)?;
                        obs
                    }
                    None => {
                        let state = table.state.lock().expect("native core UDP sessions mutex");
                        if !state.accepting {
                            return Err(UdpDispatchError::Error(
                                "UDP session table is closed".into(),
                            ));
                        }
                        let obs = ObservedAdmission {
                            epoch: state.admission_epoch,
                            flow_close_seq: state.flow_close_seq,
                        };
                        check_admission(
                            &state,
                            obs.epoch,
                            obs.flow_close_seq,
                            &dgram_key,
                            &datagram,
                        )
                        .map_err(UdpDispatchError::Error)?;
                        obs
                    }
                };
                let pending_key = (dgram_key, SocketAddr::new(dest_ip, client_target.port));
                let mut map = table.pending_quic.lock().expect("pending QUIC initials");
                if let Some(mut entry) = map.remove(&pending_key) {
                    let finish =
                        |mut entry: PendingQuicInitial,
                         mut dgram: UdpDatagram,
                         dgram_payload: Vec<u8>,
                         dgram_obs: ObservedAdmission,
                         dgram_owner: Option<crate::attribution::OwnerLookup>,
                         dgram_consumer: UdpConsumer,
                         domain: Option<String>,
                         map: &mut HashMap<(UdpSessionKey, SocketAddr), PendingQuicInitial>|
                         -> UdpSend {
                            table.pending_quic_count.store(map.len(), Ordering::Release);
                            entry.cancel.cancel();
                            runtime.sniff_stats().record_outcome(domain.as_deref());
                            dgram.payload = dgram_payload;
                            entry
                                .buffered
                                .push((dgram, dgram_obs, dgram_owner, dgram_consumer));
                            UdpSend::FlushQuicInitial(Box::new((entry.buffered, domain)))
                        };
                    match crate::sniff::inspect_quic_datagram(payload.as_slice()) {
                        crate::sniff::QuicInitialOutcome::Domain(domain) => {
                            return Ok(finish(
                                entry,
                                datagram,
                                payload.take_owned(),
                                dgram_obs,
                                owner,
                                consumer,
                                Some(domain),
                                &mut map,
                            ));
                        }
                        crate::sniff::QuicInitialOutcome::Partial(more) => {
                            match crate::sniff::merge_quic_fragments(&mut entry.fragments, more) {
                                crate::sniff::QuicInitialOutcome::Domain(domain) => {
                                    return Ok(finish(
                                        entry,
                                        datagram,
                                        payload.take_owned(),
                                        dgram_obs,
                                        owner,
                                        consumer,
                                        Some(domain),
                                        &mut map,
                                    ));
                                }
                                crate::sniff::QuicInitialOutcome::Miss => {
                                    return Ok(finish(
                                        entry,
                                        datagram,
                                        payload.take_owned(),
                                        dgram_obs,
                                        owner,
                                        consumer,
                                        None,
                                        &mut map,
                                    ));
                                }
                                crate::sniff::QuicInitialOutcome::Partial(_) => {
                                    if entry.buffered.len() < MAX_PENDING_QUIC_DATAGRAMS {
                                        datagram.payload = payload.take_owned();
                                        entry.buffered.push((datagram, dgram_obs, owner, consumer));
                                        map.insert(pending_key, entry);
                                        return waited(true, false);
                                    }
                                    return Ok(finish(
                                        entry,
                                        datagram,
                                        payload.take_owned(),
                                        dgram_obs,
                                        owner,
                                        consumer,
                                        None,
                                        &mut map,
                                    ));
                                }
                            }
                        }
                        crate::sniff::QuicInitialOutcome::Miss => {
                            if entry.buffered.len() < MAX_PENDING_QUIC_DATAGRAMS {
                                datagram.payload = payload.take_owned();
                                entry.buffered.push((datagram, dgram_obs, owner, consumer));
                                map.insert(pending_key, entry);
                                return waited(true, false);
                            }
                            return Ok(finish(
                                entry,
                                datagram,
                                payload.take_owned(),
                                dgram_obs,
                                owner,
                                consumer,
                                None,
                                &mut map,
                            ));
                        }
                    }
                }
            }
        }
    }

    let mut quic_sniff = quic_sniff;
    let (mut route, mut socket, target) = loop {
        match route_and_session_socket(
            runtime,
            &mut datagram,
            &mut payload,
            pre_mapped.as_ref(),
            observed,
            &mut owner,
            &consumer,
            lookup,
            &quic_sniff,
        )? {
            Admission::Routed(route, socket, target) => break (route, socket, target),
            Admission::Queued(direct) => return waited(true, direct),
            Admission::Dropped(direct) => return waited(false, direct),
            Admission::NeedsAddress(input, obs) => {
                datagram.target = client_target;
                datagram.payload = payload.take_owned();
                return Ok(UdpSend::NeedsAddress(Box::new((
                    datagram, input, obs, owner, consumer, quic_sniff,
                ))));
            }
            Admission::HoldQuicInitial(fragments, dest_addr, obs) => {
                datagram.target = client_target.clone();
                let table = runtime.udp_sessions();
                let pending_key = (udp_session_key(&datagram), dest_addr);
                let mut map = table.pending_quic.lock().expect("pending QUIC initials");
                if map.len() < MAX_PENDING_QUIC_FLOWS {
                    if let Ok(permit) = Arc::clone(&table.resolving).try_acquire_owned() {
                        let cancel = tokio_util::sync::CancellationToken::new();
                        let pending = consumer.pending_send();
                        datagram.payload = payload.take_owned();
                        map.insert(
                            pending_key.clone(),
                            PendingQuicInitial {
                                fragments,
                                buffered: vec![(datagram, obs, owner, consumer)],
                                cancel: cancel.clone(),
                                _permit: permit,
                            },
                        );
                        table.pending_quic_count.store(map.len(), Ordering::Release);
                        drop(map);
                        spawn_quic_initial_timeout(runtime, pending_key, cancel, pending);
                        return waited(true, false);
                    }
                }
                drop(map);
                runtime.sniff_stats().record_outcome(None);
                quic_sniff = QuicSniffState::Resolved(None);
            }
        }
    };
    let owned_payload = payload.take_owned();
    let bytes_sent = owned_payload.len();

    let handed_to_actor = match socket.send_nowait(target, owned_payload) {
        UdpSendNowait::Enqueued => true,
        UdpSendNowait::MailboxFull => false,
        UdpSendNowait::Closed(returned_payload) => {
            runtime
                .udp_sessions()
                .invalidate_socket(&udp_session_key(&datagram), &socket);
            datagram.target = client_target.clone();
            let mut retry_payload = PayloadInput::Owned(returned_payload);
            let target = match route_and_session_socket(
                runtime,
                &mut datagram,
                &mut retry_payload,
                pre_mapped.as_ref(),
                observed,
                &mut owner,
                &consumer,
                lookup,
                &quic_sniff,
            )? {
                Admission::Routed(retry_route, retry_socket, target) => {
                    route = retry_route;
                    socket = retry_socket;
                    target
                }
                Admission::Queued(direct) => return waited(true, direct),
                Admission::HoldQuicInitial(_, _, _) => return waited(true, false),
                Admission::Dropped(direct) => return waited(false, direct),
                Admission::NeedsAddress(input, obs) => {
                    datagram.target = client_target;
                    datagram.payload = retry_payload.take_owned();
                    return Ok(UdpSend::NeedsAddress(Box::new((
                        datagram, input, obs, owner, consumer, quic_sniff,
                    ))));
                }
            };
            match socket.send_nowait(target, retry_payload.take_owned()) {
                UdpSendNowait::Enqueued => true,
                UdpSendNowait::MailboxFull => false,
                UdpSendNowait::Closed(_) => {
                    runtime
                        .udp_sessions()
                        .invalidate_socket(&udp_session_key(&datagram), &socket);
                    false
                }
            }
        }
    };
    let direct = socket.direct;
    let enqueued = handed_to_actor
        && runtime
            .udp_sessions()
            .record_sent(&datagram, &route, &socket, bytes_sent, now_unix());
    waited(enqueued, direct)
}

/// The rule-match input of a datagram whose fake-IP target has already
/// given way to its domain, optionally enriched with a sniffed QUIC SNI.
#[cfg(test)]
pub(super) fn udp_route_input(datagram: &UdpDatagram) -> RouteMatchInput {
    udp_route_input_with_host(datagram, None)
}

fn udp_route_input_with_host(
    datagram: &UdpDatagram,
    sniffed_host: Option<&str>,
) -> RouteMatchInput {
    RouteMatchInput {
        host: sniffed_host
            .map(str::to_string)
            .or_else(|| datagram.target.host_for_route()),
        destination_ip: datagram.target.ip(),
        destination_port: Some(datagram.target.port),
        source_ip: Some(datagram.source.ip()),
        source_port: Some(datagram.source.port()),
        network: Some(crate::rule_engine::TransportNetwork::Udp),
        process_name: datagram.process_name.clone(),
        process_path: datagram.process_path.clone(),
    }
}

/// The UDP arm of the fake-IP enrich stage: flow targets arrive as raw IPs
/// (QUIC to a fake-IP answer, most visibly), so a fake-range hit rewrites
/// the target to its domain before anything else reads it — the domain then
/// feeds the rule match, the session key, and the dial, exactly like the
/// TCP paths and the packet executor. A fake-range IP the store cannot name
/// is rejected instead of dialed: a configured virtual address has no
/// known target until a mapping or original hostname is available.
pub(super) fn rewrite_fake_ip_target(
    runtime: &NativeCoreRuntime,
    target: &mut ConnectTarget,
) -> Result<(), String> {
    let Some(ip) = target.ip() else {
        return Ok(());
    };
    if let Some(domain) = runtime.fake_dns_domain_for_ip(ip) {
        target.host = domain.into();
    } else if runtime.is_stale_fake_target(ip) {
        return Err(format!(
            "UDP datagram targets stale fake IP {}:{} with no live domain mapping",
            target.host, target.port
        ));
    }
    Ok(())
}

/// Routes a datagram to the transport of its identity within its unique
/// client owner. The real targets are one identity; each fake IP and the name
/// it stands for is another, every destination port of it included. An
/// identity's route is pinned while it lives, and the identities routed to
/// one outbound share its transport, so one mapping serves every remote
/// (EIM). A fake IP's name resolves before its identity joins the transport,
/// in a task of its own while its datagrams wait in order ([`Preparation`]);
/// a name the proxy resolves gets a transport of its own. Only a new
/// datagram can replace an ended transport, and previously queued or lost
/// payloads are never replayed. Admission never waits on DNS or upstream IO:
/// a new identity whose IP rules ask for its name's address is handed back
/// until `lookup` carries it.
#[allow(clippy::too_many_arguments)]
fn route_and_session_socket(
    runtime: &NativeCoreRuntime,
    datagram: &mut UdpDatagram,
    payload: &mut PayloadInput<'_>,
    pre_mapped: Option<&crate::target::TargetHost>,
    observed: Option<ObservedAdmission>,
    owner: &mut Option<crate::attribution::OwnerLookup>,
    consumer: &UdpConsumer,
    lookup: AddressLookup,
    quic_sniff: &QuicSniffState,
) -> Result<Admission, UdpDispatchError> {
    let client_facing = datagram.target.clone();
    if let Some(domain) = pre_mapped {
        datagram.target.host = domain.clone();
    } else {
        rewrite_fake_ip_target(runtime, &mut datagram.target)
            .map_err(UdpDispatchError::Rejected)?;
    }
    let identity_key = AssociationKey::for_target(&client_facing, &datagram.target);
    let key = udp_session_key(datagram);
    let table = runtime.udp_sessions();
    let obs = match observed {
        Some(obs) => obs,
        None => {
            let state = table.state.lock().expect("native core UDP sessions mutex");
            if !state.accepting {
                return Err(UdpDispatchError::Error(
                    "UDP session table is closed".into(),
                ));
            }
            ObservedAdmission {
                epoch: state.admission_epoch,
                flow_close_seq: state.flow_close_seq,
            }
        }
    };

    let mut sniffed_quic_host: Option<Option<String>> = match quic_sniff {
        QuicSniffState::Pending => None,
        QuicSniffState::Resolved(host) => Some(host.clone()),
    };
    loop {
        let (observed_identity, pinned) = {
            let state = table.state.lock().expect("native core UDP sessions mutex");
            check_admission(&state, obs.epoch, obs.flow_close_seq, &key, datagram)
                .map_err(UdpDispatchError::Error)?;
            let (observed_identity, identity) =
                Observed::of(state.entries.get(&key), &identity_key);
            (
                observed_identity,
                identity.map(|identity| identity.route.clone()),
            )
        };

        // The rule decision is pinned while a live identity holds it (EIM).
        // One whose transport ended is drainable but no longer owns
        // admission, so the next send re-routes it.
        let route = match (pinned, lookup) {
            (Some(route), _) => route,
            (None, lookup_step) => {
                if sniffed_quic_host.is_none() {
                    let resolved = if let Some(dest_ip) = datagram.target.ip() {
                        if runtime.should_sniff_udp_port(Some(datagram.target.port)) {
                            match crate::sniff::inspect_quic_datagram_recorded(
                                payload.as_slice(),
                                runtime.sniff_stats(),
                            ) {
                                crate::sniff::QuicInitialOutcome::Domain(domain) => Some(domain),
                                crate::sniff::QuicInitialOutcome::Miss => None,
                                crate::sniff::QuicInitialOutcome::Partial(fragments) => {
                                    return Ok(Admission::HoldQuicInitial(
                                        fragments,
                                        SocketAddr::new(dest_ip, datagram.target.port),
                                        obs,
                                    ));
                                }
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    sniffed_quic_host = Some(resolved);
                }
                let sniffed = sniffed_quic_host.as_ref().and_then(Option::as_deref);
                let input = udp_route_input_with_host(datagram, sniffed);
                match lookup_step {
                    AddressLookup::Done(address) => {
                        runtime.route_with_address(&input, Some(address))
                    }
                    AddressLookup::Pending => match runtime.route_step(&input, None) {
                        RouteStep::Decided(route) => runtime.settled(route, &input),
                        RouteStep::NeedsAddress(from_rule) => {
                            return Ok(Admission::NeedsAddress((input, from_rule), obs))
                        }
                    },
                }
            }
        };
        if crate::rule_engine::is_reject_outbound(&route.outbound) {
            return Err(UdpDispatchError::Rejected(format!(
                "UDP datagram rejected by outbound {}",
                route.outbound
            )));
        }
        let (outbound_name, is_direct) = {
            let resolved = runtime
                .resolve_outbound(&route.outbound, &datagram.target)
                .ok_or_else(|| {
                    UdpDispatchError::Error(format!(
                        "UDP outbound '{}' is not implemented",
                        route.outbound
                    ))
                })?;
            if !resolved.connector.supports_udp() {
                return Err(UdpDispatchError::Unsupported(format!(
                    "outbound '{}' does not support UDP yet",
                    route.outbound
                )));
            }
            let direct = resolved.connector.is_direct();
            runtime
                .egress()
                .validate_outbound_target(&datagram.target, direct)
                .map_err(|reason| UdpDispatchError::Error(reason.to_string()))?;
            (resolved.name, direct)
        };
        let connector = runtime
            .outbound_table()
            .get(&outbound_name)
            .cloned()
            .ok_or_else(|| {
                UdpDispatchError::Error(format!(
                    "UDP outbound '{outbound_name}' is not implemented"
                ))
            })?;

        let mut reclaimed = Reclaimed {
            runtime,
            entries: Vec::new(),
        };
        let mut state = table.state.lock().expect("native core UDP sessions mutex");
        check_admission(&state, obs.epoch, obs.flow_close_seq, &key, datagram)
            .map_err(UdpDispatchError::Error)?;
        if !observed_identity.is(&Observed::of(state.entries.get(&key), &identity_key).0) {
            drop(state);
            continue;
        }
        if let Some(entry) = state.entries.get_mut(&key) {
            let mut hit: Option<(SessionUdpSocket, Option<Arc<Claim>>)> = None;
            let now = now_unix();
            if let Some(identity) = entry
                .identities
                .get_mut(&identity_key)
                .filter(|identity| identity.outbound == outbound_name)
            {
                match &mut identity.state {
                    IdentityState::Ready { socket, claim } if socket.accepts_sends() => {
                        identity.lease.touch(now);
                        identity.used_seq = next_identity_use();
                        hit = Some((Arc::clone(socket), claim.clone()));
                    }
                    IdentityState::Preparing(preparation) => {
                        let bytes = payload.len();
                        if preparation.pending.len() >= UDP_SEND_MAILBOX
                            || preparation.pending_bytes + bytes > UDP_QUEUE_BYTES
                        {
                            return Ok(Admission::Dropped(is_direct));
                        }
                        let Some(reserved) =
                            ReservedQueueBytes::try_reserve(&table.queue_budget, bytes)
                        else {
                            return Ok(Admission::Dropped(is_direct));
                        };
                        identity.lease.touch(now);
                        identity.used_seq = next_identity_use();
                        let owned = payload.take_owned();
                        preparation.pending_bytes += reserved.disarm();
                        if preparation.budget.is_none() {
                            preparation.budget = Some(Arc::clone(&table.queue_budget));
                        }
                        preparation
                            .pending
                            .push_back((datagram.target.clone(), owned));
                        record_session_send(entry, datagram, &route, &outbound_name, bytes, now);
                        attach_owner_lookup(runtime, &key, entry, owner);
                        if let Some(user) = entry.user_counters() {
                            user.add_upload(bytes as u64);
                        }
                        table.volume.add_upload(bytes as u64);
                        return Ok(Admission::Queued(is_direct));
                    }
                    _ => {}
                }
            }
            if let Some((socket, claim)) = hit {
                let target = match claim {
                    Some(claim) => claim.send_target(datagram.target.port),
                    None => {
                        socket.note_client_target(&client_facing);
                        datagram.target.clone()
                    }
                };
                attach_owner_lookup(runtime, &key, entry, owner);
                return Ok(Admission::Routed(route, socket, target));
            }
        }

        // A new identity, or one whose transport ended or whose route now
        // leads to another outbound.
        let resolver = Arc::new(target::TargetResolver::new(
            runtime.clone(),
            is_direct,
            &outbound_name,
        ));
        let prepares = matches!(identity_key, AssociationKey::Virtual { .. })
            && !resolver.passes_name(&datagram.target.host);
        let shared_key = SocketKey::Shared(outbound_name.clone());
        let new_owner = !state.entries.contains_key(&key);
        if let Some(entry) = state.entries.get_mut(&key) {
            entry.prune_drained();
        }
        let shared = state
            .entries
            .get(&key)
            .and_then(|entry| entry.sockets.get(&shared_key))
            .filter(|socket| socket.accepts_sends())
            .cloned();
        // Where it puts a transport it opens; a preparation holds a slot
        // until it joins one.
        let installs = match &identity_key {
            AssociationKey::Real(_) => shared.is_none().then(|| shared_key.clone()),
            AssociationKey::Virtual { .. } => {
                (!prepares).then(|| SocketKey::Own(identity_key.clone()))
            }
        };
        let needs_slot = installs.is_some() || prepares;
        let reserve = table.capture_reserve.min(table.max_entries);
        let places = if datagram.inbound == "tun" {
            table.max_entries
        } else {
            table.max_entries - reserve
        };
        let full = |entries: &HashMap<UdpSessionKey, UdpSessionEntry>| {
            (new_owner && entries.len() >= places)
                || (needs_slot && table.association_slots.available_permits() == 0)
        };
        let user = key.user.as_ref().filter(|_| new_owner);
        let user_full = |state: &UdpSessionState| user.is_some_and(|user| state.at_cap(user));
        if full(&state.entries) || user_full(&state) {
            let seen = (
                state.entries.len(),
                table.association_slots.available_permits(),
            );
            let stood = state.swept_full.is_some_and(|(at, entries, permits)| {
                (entries, permits) == seen && at.elapsed() < UDP_FULL_SWEEP_STANDS
            });
            if !stood {
                reclaimed.entries = table.reclaim_locked(&mut state, &key, now_unix(), full);
                state.swept_full = reclaimed.entries.is_empty().then(|| {
                    (
                        Instant::now(),
                        state.entries.len(),
                        table.association_slots.available_permits(),
                    )
                });
            }
        }
        if new_owner && state.entries.len() >= places {
            return Err(UdpDispatchError::Error(
                if places == table.max_entries {
                    "UDP Core flow limit reached"
                } else {
                    "UDP inbound flow limit reached, capture reserve"
                }
                .into(),
            ));
        }
        if user_full(&state) {
            return Err(UdpDispatchError::Error(
                "UDP per-user flow limit reached".into(),
            ));
        }
        if let Some(entry) = state.entries.get_mut(&key) {
            if !entry.identities.contains_key(&identity_key) {
                match &identity_key {
                    AssociationKey::Virtual { .. } => {
                        if entry.virtual_identity_count() >= UDP_PREPARING_PER_OWNER
                            && !entry.evict_lru_ready_virtual()
                        {
                            return Err(UdpDispatchError::Error(
                                "UDP per-owner association limit reached".into(),
                            ));
                        }
                    }
                    AssociationKey::Real(_) => {
                        if entry.real_identity_count() >= UDP_REAL_IDENTITIES_PER_OWNER
                            && !entry.evict_lru_ready_real()
                        {
                            return Err(UdpDispatchError::Error(
                                "UDP per-owner association limit reached".into(),
                            ));
                        }
                    }
                }
            }
        }
        if state.entries.get(&key).is_some_and(|entry| {
            installs
                .as_ref()
                .is_some_and(|installs| entry.sockets.contains_key(installs))
                && entry.retired_sockets.len() >= UDP_RETIRED_SOCKET_MAX
        }) {
            return Err(UdpDispatchError::Error(
                "UDP pending reply association limit reached".into(),
            ));
        }
        let prep_reserved = if prepares {
            let bytes = payload.len();
            if bytes > UDP_QUEUE_BYTES {
                return Ok(Admission::Dropped(is_direct));
            }
            let Some(reserved) = ReservedQueueBytes::try_reserve(&table.queue_budget, bytes) else {
                return Ok(Admission::Dropped(is_direct));
            };
            Some(reserved)
        } else {
            None
        };
        let slot = needs_slot
            .then(|| table.association_slots.clone().try_acquire_owned())
            .transpose()
            .map_err(|_| UdpDispatchError::Error("UDP Core association limit reached".into()))?;

        let now = now_unix();
        let entry = state.entry_for(
            &key,
            &table.live_entries,
            &table.user_traffic,
            |user_traffic| {
                UdpSessionEntry::new(
                    new_udp_session(
                        table.next_session_id(),
                        Some(runtime.profile_id()),
                        datagram,
                        &route,
                        &key,
                        &outbound_name,
                        now,
                    ),
                    user_traffic,
                )
            },
        );
        attach_owner_lookup(runtime, &key, entry, owner);
        if &*entry.stats.outbound != outbound_name {
            entry.stats.outbound = outbound_name.as_str().into();
        }
        if entry.stats.matched_rule.as_deref() != route.matched_rule.as_deref() {
            entry.stats.matched_rule = route.matched_rule.as_deref().map(Arc::from);
        }
        if let Some(previous) = entry.identities.remove(&identity_key) {
            entry.release_identity(&identity_key, previous);
        }
        let counters = Arc::clone(&entry.counters);
        let open = |replies: Arc<ReplyTable>, slot| {
            open_session_socket(
                runtime,
                &key,
                datagram.flow_id.clone(),
                consumer.clone(),
                counters,
                &outbound_name,
                Arc::clone(&connector),
                replies,
                Arc::clone(&resolver),
                slot,
                datagram.target.clone(),
            )
        };
        let (socket, claim) = match (installs, slot) {
            // The real targets join the shared transport.
            (None, None) => (shared.expect("a live shared transport"), None),
            // A name that resolves first waits for its transport.
            (None, Some(slot)) => {
                let id = NEXT_PREPARATION.fetch_add(1, Ordering::Relaxed);
                let owned = payload.take_owned();
                let bytes = prep_reserved.expect("reserved for preparation").disarm();
                let task = PreparationTask {
                    key: key.clone(),
                    identity: identity_key.clone(),
                    id,
                    target: datagram.target.clone(),
                    resolver,
                    flow_id: datagram.flow_id.clone(),
                    consumer: consumer.clone(),
                }
                .spawn(runtime);
                entry.identities.insert(
                    identity_key,
                    Identity {
                        route: route.clone(),
                        outbound: outbound_name.clone(),
                        used_seq: next_identity_use(),
                        lease: IdentityOwnerLease::new(now),
                        state: IdentityState::Preparing(Preparation {
                            id,
                            pending_bytes: bytes,
                            pending: VecDeque::from([(datagram.target.clone(), owned)]),
                            budget: Some(Arc::clone(&table.queue_budget)),
                            slot: Some(slot),
                            task: Some(task),
                        }),
                    },
                );
                record_session_send(entry, datagram, &route, &outbound_name, bytes, now);
                if let Some(user) = entry.user_counters() {
                    user.add_upload(bytes as u64);
                }
                table.volume.add_upload(bytes as u64);
                return Ok(Admission::Queued(is_direct));
            }
            (Some(installs), Some(slot)) => {
                // The proxy resolves the name: the identity's own transport
                // knows its replies by the first one.
                let claim = Claim::new(&identity_key, datagram.target.clone()).map(Arc::new);
                let replies = claim.as_ref().map_or_else(ReplyTable::default, |claim| {
                    ReplyTable::with_claim(Arc::clone(claim))
                });
                let socket = open(Arc::new(replies), slot);
                entry.install(installs, Arc::clone(&socket));
                (socket, claim)
            }
            (Some(_), None) => unreachable!("a transport opens with a slot"),
        };
        let target = match &claim {
            Some(claim) => claim.send_target(datagram.target.port),
            None => {
                socket.note_client_target(&client_facing);
                datagram.target.clone()
            }
        };
        entry.identities.insert(
            identity_key,
            Identity {
                route: route.clone(),
                outbound: outbound_name,
                used_seq: next_identity_use(),
                lease: IdentityOwnerLease::new(now),
                state: IdentityState::Ready {
                    socket: Arc::clone(&socket),
                    claim,
                },
            },
        );
        drop(state);
        drop(reclaimed);
        return Ok(Admission::Routed(route, socket, target));
    }
}

/// Whether `datagram` may still be admitted to the session `key` under the
/// admission generation and scoped flow close fence it started in.
fn check_admission(
    state: &UdpSessionState,
    admission_epoch: u64,
    flow_close_seq: u64,
    key: &UdpSessionKey,
    datagram: &UdpDatagram,
) -> Result<(), String> {
    if !state.accepting
        || state.admission_epoch != admission_epoch
        || state.flow_fenced_since(flow_close_seq, key, datagram.flow_id.as_deref())
    {
        return Err("UDP session admission generation changed".into());
    }
    if let Some(entry) = state.entries.get(key) {
        if entry.stats.flow_id != datagram.flow_id {
            return Err(format!(
                "UDP source {} is already owned by flow {:?}",
                key.source, entry.stats.flow_id
            ));
        }
    }
    Ok(())
}

/// Opens a transport through `outbound` for the session `key`, its first
/// datagram going to `first`: an address, a name the proxy resolves, or a
/// name the Core resolves once for the connector and that datagram alike (a
/// datagram face's real target).
#[allow(clippy::too_many_arguments)]
pub(super) fn open_session_socket(
    runtime: &NativeCoreRuntime,
    key: &UdpSessionKey,
    flow_id: Option<String>,
    consumer: UdpConsumer,
    session_counters: Arc<SessionCounters>,
    outbound: &str,
    connector: Arc<dyn OutboundConnector>,
    replies: Arc<ReplyTable>,
    resolver: Arc<target::TargetResolver>,
    slot: tokio::sync::OwnedSemaphorePermit,
    first: ConnectTarget,
) -> SessionUdpSocket {
    let table = runtime.udp_sessions();
    let egress = runtime.egress().with_binding_recorder();
    let connector_egress = egress.clone();
    let prepare_target = Arc::clone(&resolver);
    // A captured flow through a connection every flow of its outbound shares
    // goes to the queue whose pump runs where that connection's tasks do.
    let consumer = match consumer {
        UdpConsumer::CaptureQueue(queue) => UdpConsumer::CaptureQueue(
            connector
                .carrier_runtime()
                .and_then(|carrier| runtime.pump_runtimes().queue_of(carrier))
                .unwrap_or(queue),
        ),
        other => other,
    };
    UdpSessionSocket::spawn(
        outbound,
        connector.is_direct(),
        table.socket_owner_with_counters(key, flow_id, consumer, session_counters),
        egress,
        runtime.task_tracker(),
        table.transport_diagnostics.clone(),
        runtime.group_state().clone(),
        replies,
        Some(resolver),
        slot,
        async move {
            let target = prepare_target.prepare(&first, true).await?;
            connector.connect_datagram(&connector_egress, &target).await
        },
    )
}

pub(super) fn new_udp_session(
    id: u64,
    profile_id: Option<&Arc<str>>,
    datagram: &UdpDatagram,
    route: &crate::rule_engine::RouteDecision,
    key: &UdpSessionKey,
    outbound: &str,
    now: i64,
) -> NativeUdpSession {
    NativeUdpSession {
        id,
        profile_id: profile_id.cloned(),
        table_id: Arc::from(format!("udp-{id}")),
        key: key.clone(),
        source_text: Arc::from(datagram.source.to_string()),
        inbound: datagram.inbound,
        target_authority: Arc::from(datagram.target.authority()),
        target: datagram.target.clone(),
        flow_id: datagram.flow_id.clone(),
        process_name: datagram.process_name.as_deref().map(Arc::from),
        process_path: datagram.process_path.as_deref().map(Arc::from),
        outbound: outbound.into(),
        matched_rule: route.matched_rule.as_deref().map(Arc::from),
        egress_interface: None,
        created_at_unix: now,
        updated_at_unix: now,
        packets_sent: 0,
        packets_received: 0,
        bytes_sent: 0,
        bytes_received: 0,
    }
}

pub(super) fn record_session_send(
    entry: &mut UdpSessionEntry,
    datagram: &UdpDatagram,
    route: &crate::rule_engine::RouteDecision,
    outbound: &str,
    bytes_sent: usize,
    now: i64,
) {
    let session = &mut entry.stats;
    debug_assert!(session.key.sub_session.is_some() || session.key.source == datagram.source);
    debug_assert!(session.created_at_unix <= now);
    if &*session.outbound != outbound {
        session.outbound = outbound.into();
    }
    debug_assert_eq!(session.flow_id, datagram.flow_id);
    // A datagram that passed before its owner was found carries none; it
    // never clears an owner an earlier datagram brought.
    if datagram.process_name.is_some() || datagram.process_path.is_some() {
        if session.process_name.as_deref() != datagram.process_name.as_deref() {
            session.process_name = datagram.process_name.as_deref().map(Arc::from);
        }
        if session.process_path.as_deref() != datagram.process_path.as_deref() {
            session.process_path = datagram.process_path.as_deref().map(Arc::from);
        }
    }
    if session.matched_rule.as_deref() != route.matched_rule.as_deref() {
        session.matched_rule = route.matched_rule.as_deref().map(Arc::from);
    }
    session.updated_at_unix = session.updated_at_unix.max(now);
    session.packets_sent += 1;
    session.bytes_sent += bytes_sent as u64;
    entry.counters.total_sent.fetch_add(1, Ordering::Relaxed);
    entry.last_outbound_unix = entry.last_outbound_unix.max(now);
}

pub(super) fn udp_session_key(datagram: &UdpDatagram) -> UdpSessionKey {
    match datagram.sub_session {
        Some(sid) => UdpSessionKey {
            user: datagram.user.clone(),
            face_flow: datagram.flow_id.clone(),
            sub_session: Some(sid),
            source: SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0)),
        },
        None => UdpSessionKey {
            user: datagram.user.clone(),
            face_flow: (datagram.inbound != "tun")
                .then(|| datagram.flow_id.clone())
                .flatten(),
            sub_session: None,
            source: datagram.source,
        },
    }
}

fn attach_owner_lookup(
    runtime: &NativeCoreRuntime,
    key: &UdpSessionKey,
    entry: &mut UdpSessionEntry,
    owner: &mut Option<crate::attribution::OwnerLookup>,
) {
    if entry.stats.process_name.is_some()
        || entry.stats.process_path.is_some()
        || entry.owner_ticket != 0
    {
        *owner = None;
        return;
    }
    let Some(lookup) = owner.take() else {
        return;
    };
    if let Some(ready) = lookup.ready() {
        if let Some(process) = ready {
            entry.stats.process_name = process.name.as_deref().map(Arc::from);
            entry.stats.process_path = process.path.as_deref().map(Arc::from);
        }
        return;
    }
    let ticket = NEXT_OWNER_TICKET
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(1)
        .max(1);
    entry.owner_ticket = ticket;
    let session_id = entry.stats.id;
    let table = runtime.udp_sessions().clone();
    let key = key.clone();
    let cancel = runtime.connection_cancellation();
    runtime.task_tracker().spawn(async move {
        let process = tokio::select! {
            biased;
            _ = cancel.cancelled() => None,
            process = lookup.resolve_for_record() => process,
        };
        table.finish_owner_lookup(&key, session_id, ticket, process.as_deref());
    });
}
