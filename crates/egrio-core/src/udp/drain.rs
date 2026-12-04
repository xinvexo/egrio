//! Draining responses: what the packet pumps and the datagram faces take
//! from the sockets listed as ready, each from its own flows.

use super::*;

#[derive(Clone, Copy)]
pub(super) enum PumpDrainMode {
    Tun { train_mtu: Option<usize> },
    Face,
}

/// Drains responses from every flow session, polling for up to `max_wait`
/// when nothing is queued. Production consumers use the packet pumps' drains
/// and the face drains; this lets tests observe any flow, or the flows under
/// one prefix.
#[cfg(test)]
pub(crate) async fn drain_pending_udp_flow_responses(
    runtime: &NativeCoreRuntime,
    max_datagrams: usize,
    max_wait: Duration,
) -> Vec<UdpPendingFlowDatagram> {
    drain_pending_udp_flow_responses_for_prefix(runtime, None, max_datagrams, max_wait).await
}

#[cfg(test)]
pub(crate) async fn drain_pending_udp_flow_responses_for_hub(
    runtime: &NativeCoreRuntime,
    hub: &ReadyHub,
    max_datagrams: usize,
    max_wait: Duration,
) -> Vec<UdpPendingFlowDatagram> {
    let cancel = tokio_util::sync::CancellationToken::new();
    match tokio::time::timeout(
        max_wait,
        drain_udp_hub_responses(runtime.udp_sessions(), hub, max_datagrams, &cancel),
    )
    .await
    {
        Ok(Some(batch)) => batch
            .into_iter()
            .map(|item| UdpPendingFlowDatagram {
                flow_id: item.flow_id.unwrap_or_default(),
                source: item.source,
                source_endpoint: item.source_endpoint,
                payload: item.payload,
            })
            .collect(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
pub(crate) async fn drain_pending_udp_flow_responses_for_prefix(
    runtime: &NativeCoreRuntime,
    prefix: Option<&str>,
    max_datagrams: usize,
    max_wait: Duration,
) -> Vec<UdpPendingFlowDatagram> {
    let limit = max_datagrams.clamp(1, UDP_FLOW_DRAIN_MAX_DATAGRAMS);
    let table = runtime.udp_sessions();
    let deadline = Instant::now() + max_wait;
    let mine = |socket: &UdpSessionSocket| {
        socket.key.user.is_none()
            && socket.key.face_flow.is_none()
            && socket.key.sub_session.is_none()
            && socket
                .flow_id
                .as_deref()
                .is_some_and(|flow_id| prefix.is_none_or(|prefix| flow_id.starts_with(prefix)))
    };

    loop {
        if table.has_entries() {
            table.sweep_idle_if_due(now_unix());
        }
        let hubs = table
            .pump_ready
            .lock()
            .expect("UDP pump ready hubs mutex")
            .clone();
        let mut drained = Vec::new();
        for hub in &hubs {
            table
                .drain_ready(
                    hub,
                    &mine,
                    limit - drained.len(),
                    PumpDrainMode::Face,
                    |socket, reply| {
                        if let (Some(flow_id), UdpReply::Response(source_endpoint, payload)) =
                            (&socket.flow_id, reply)
                        {
                            drained.push(UdpPendingFlowDatagram {
                                flow_id: flow_id.clone(),
                                source: socket.key.source,
                                source_endpoint,
                                payload,
                            });
                        }
                    },
                )
                .await;
            if drained.len() >= limit {
                break;
            }
        }
        if !drained.is_empty() {
            return drained;
        }
        if Instant::now() >= deadline {
            return Vec::new();
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Capture queue `queue`'s pump drain, without waiting: up to
/// `max_datagrams` replies of the captured flows its packets opened, read
/// from the sockets they handed to the pump or queued by their session
/// actors.
#[cfg(test)]
pub(crate) async fn drain_pump_replies(
    runtime: &NativeCoreRuntime,
    queue: usize,
    max_datagrams: usize,
    train_mtu: Option<usize>,
) -> PumpReplies {
    let table = runtime.udp_sessions();
    let hub = table.pump_hub(queue);
    drain_pump_replies_from_hub(table, &hub, queue, max_datagrams, train_mtu).await
}

pub(crate) async fn drain_pump_replies_from_hub(
    table: &UdpSessionTable,
    hub: &ReadyHub,
    queue: usize,
    max_datagrams: usize,
    train_mtu: Option<usize>,
) -> PumpReplies {
    if table.has_entries() {
        table.sweep_idle_if_due(now_unix());
    }
    let has_dropped = queue == 0 && table.dropped_hubs.load(Ordering::Acquire);
    if !hub.has_ready() && !has_dropped {
        return PumpReplies::default();
    }
    let mut replies = PumpReplies::default();
    // Only the queue's captured flows list on its hub. The first queue also
    // takes what is left on the hubs of queues this capture does not have
    // (see `pump_hubs_above`); they are empty unless a capture reopened with
    // fewer queues than the one before it.
    let dropped = match has_dropped {
        true => table.pump_hubs_above(table.pump_queues.load(Ordering::Relaxed).max(1)),
        false => Vec::new(),
    };
    let mut budget = max_datagrams.clamp(1, UDP_FLOW_DRAIN_MAX_DATAGRAMS);
    for hub in std::iter::once(hub).chain(dropped.iter()) {
        if !hub.has_ready() {
            continue;
        }
        let drained = table
            .drain_ready(
                hub,
                |_| true,
                budget,
                PumpDrainMode::Tun { train_mtu },
                |socket, reply| match reply {
                    UdpReply::Packet(packet) => replies.packets.push(packet),
                    UdpReply::Train(train) => replies.trains.push(train),
                    UdpReply::Response(source_endpoint, payload) => {
                        if let Some(flow_id) = &socket.flow_id {
                            replies.responses.push(UdpPendingFlowDatagram {
                                flow_id: flow_id.clone(),
                                source: socket.key.source,
                                source_endpoint,
                                payload,
                            });
                        }
                    }
                },
            )
            .await;
        budget = budget.saturating_sub(drained);
        if budget == 0 {
            break;
        }
    }
    replies
}

/// One drained datagram-face response: the client flow it belongs to
/// (`source`, the session key's client 2-tuple), the client-facing address to
/// frame the reply from (`source_endpoint`, EIF — the reply's real remote
/// unless it maps back to a fake IP the client addressed), and the payload.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct UdpFaceResponse {
    /// Stable authenticated face identity, including protocols whose wire
    /// session survives changes to the client's source address (SS2022).
    pub(crate) flow_id: Option<String>,
    pub(crate) sub_session: Option<u32>,
    pub(crate) source: SocketAddr,
    pub(crate) source_endpoint: ConnectTarget,
    pub(crate) payload: Vec<u8>,
}

/// Event-driven drain for a dedicated [`ReadyHub`] owned by one inbound
/// datagram face or UDP listener. Every socket listed on `hub` belongs to this
/// consumer, so draining needs no per-socket user or prefix filter and parks
/// without idle polling (arming a 30-second lazy idle sweep only while the
/// table holds entries). Returns `None` once `cancel` fires.
pub(crate) async fn drain_udp_hub_responses(
    table: &UdpSessionTable,
    hub: &ReadyHub,
    max_datagrams: usize,
    cancel: &tokio_util::sync::CancellationToken,
) -> Option<Vec<UdpFaceResponse>> {
    const IDLE_SWEEP_INTERVAL: Duration = Duration::from_secs(30);
    let limit = max_datagrams.clamp(1, UDP_FLOW_DRAIN_MAX_DATAGRAMS);
    let notify = hub.notify();

    loop {
        if cancel.is_cancelled() {
            return None;
        }
        if table.has_entries() {
            table.sweep_idle_if_due(now_unix());
        }

        let mut notified = std::pin::pin!(notify.notified());
        notified.as_mut().enable();

        let mut drained = Vec::new();
        table
            .drain_ready(
                hub,
                |_| true,
                limit,
                PumpDrainMode::Face,
                |socket, reply| {
                    if let UdpReply::Response(source_endpoint, payload) = reply {
                        drained.push(UdpFaceResponse {
                            flow_id: socket.key.face_flow.clone(),
                            sub_session: socket.key.sub_session,
                            source: socket.key.source,
                            source_endpoint,
                            payload,
                        });
                    }
                },
            )
            .await;
        if !drained.is_empty() {
            return Some(drained);
        }

        let has_entries = table.has_entries();
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return None,
            () = &mut notified => {}
            () = tokio::time::sleep(IDLE_SWEEP_INTERVAL), if has_entries => {}
        }
    }
}
