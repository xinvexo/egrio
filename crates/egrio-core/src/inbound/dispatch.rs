//! The dispatcher: the fixed enrich → route → dial → relay
//! pipeline every accepted session rides. Acceptors produce sessions;
//! nothing here can name a wire protocol — protocol
//! replies arrive as data in the session's `InboundReplyPlan`, and the
//! IO is any duplex stream, so an acceptor-produced decrypting wrapper
//! relays exactly like a plaintext socket.
//!
//! A session has two stages, and each inbound runs them as two futures. A
//! task is as large as the largest state its future passes through and stays
//! that large for as long as it runs, so a session that ran its whole
//! pipeline in one future would keep what only the stages before the relay
//! need (the handshake, the sniffed first flight, the reply plan, the route
//! question, the dial) allocated beside every established connection. The
//! setup, an inbound's own first steps and then [`prepare_session`] or
//! [`prepare_accepted_stream`], therefore runs in an allocation of its own
//! that ends with it, and [`run_session`] or [`run_stream`], which the task
//! runs, holds only what the setup leaves: an [`EstablishedStream`] and its
//! relay.
//!
//! The same arithmetic shapes the code on the way from one stage to the
//! other. A future keeps a slot for each value it was given, whether or not
//! the value has since moved on, and for each value still being taken apart
//! when it waits. So what the relay stage owns is built where it will stay,
//! and nothing is destructured in a statement that also awaits the relay.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::attribution::ClientOwner;
use crate::device::learned_udp::LearnedUdpFlows;
use crate::device::NativeTcpFlowOutcome;
use crate::inbound::acceptor::{
    AcceptedDatagramFace, AcceptedStream, InboundDatagramEvent, InboundSession, InboundStream,
};
use crate::outbound::BoxedOutboundStream;
use crate::protocols::http::HttpProxyAcceptor;
use crate::protocols::socks5::Socks5Acceptor;
use crate::relay::{relay_registered_session, RelayFailure};
use crate::runtime::{
    open_outbound_connection_for_session, tcp_route_match_input, NativeCoreRuntime,
};
use crate::session_registry::{SessionGuard, SessionPhase};
use crate::sniff::sniff_stream_first_data;
use crate::target::ConnectTarget;
use crate::tcp_flow::{
    NativeTcpFlowError, TcpFlowContext, TcpFlowFailure, TcpFlowIoAction, TcpFlowIoSide,
    TcpFlowStage,
};
use crate::udp::{
    drain_udp_hub_responses, send_udp_flow_datagram_for_hub, PumpSend, PumpUdpSend, ReadyHub,
    UdpDatagram,
};
use crate::ConnectionTermination;

/// Terminal facts survive dispatch until the listener accounts for them.
/// Protocol diagnostics that are still textual remain failures; only an
/// explicit cancellation or a typed TCP cause can classify an expected end.
#[derive(Debug)]
pub(crate) enum InboundSessionError {
    Cancelled,
    Handshake(String),
    Tcp(NativeTcpFlowError),
    Datagrams(String),
}

impl InboundSessionError {
    pub(crate) fn termination(&self) -> ConnectionTermination {
        match self {
            Self::Cancelled => ConnectionTermination::Cancelled,
            Self::Tcp(error) => ConnectionTermination::from_failure(error.stage, &error.cause),
            Self::Handshake(message) => ConnectionTermination::from_failure(
                TcpFlowStage::Admission,
                &TcpFlowFailure::Message(message.clone()),
            ),
            Self::Datagrams(message) => ConnectionTermination::from_failure(
                TcpFlowStage::Relay,
                &TcpFlowFailure::Message(message.clone()),
            ),
        }
    }
}

impl std::fmt::Display for InboundSessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled => f.write_str("inbound session cancelled"),
            Self::Handshake(message) | Self::Datagrams(message) => message.fmt(f),
            Self::Tcp(error) => error.fmt(f),
        }
    }
}

#[derive(Debug)]
pub(crate) struct InboundSessionOutcome {
    pub(crate) termination: ConnectionTermination,
}

impl From<NativeTcpFlowOutcome> for InboundSessionOutcome {
    fn from(stream: NativeTcpFlowOutcome) -> Self {
        Self {
            termination: if crate::rule_engine::is_reject_outbound(&stream.outbound) {
                ConnectionTermination::RouteRejected
            } else {
                ConnectionTermination::Completed
            },
        }
    }
}

/// The enrich stage for one session, cheapest link first:
/// a fake-IP reverse hit replaces the unroutable fake IP end to end;
/// otherwise, a first-flight sniff can recover an unmapped fake IP or refine
/// routing when a reachable rule could use a domain. A domain target skips
/// the stage entirely.
pub(crate) struct EnrichedTarget {
    /// Target to dial: a fake IP must be replaced by its recovered domain.
    pub(crate) dial_target: ConnectTarget,
    /// Domain for the routing decision, when the raw target had none.
    pub(crate) route_host: Option<String>,
    /// Client bytes the sniff consumed; forwarded ahead of the relay.
    pub(crate) early_data: Vec<u8>,
    /// Whether `success_reply` was already written: the client only sends
    /// the first flight a sniff waits for after the inbound reports success,
    /// so a sniffing handler must not reply a second time (nor can it still
    /// deliver a protocol error).
    pub(crate) replied_early: bool,
}

pub(crate) async fn enrich_ip_target<S>(
    runtime: &NativeCoreRuntime,
    client: &mut S,
    target: &ConnectTarget,
    session: &SessionGuard,
    success_reply: &[u8],
) -> Result<EnrichedTarget, TcpFlowFailure>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + ?Sized,
{
    let mut enriched = EnrichedTarget {
        dial_target: target.clone(),
        route_host: None,
        early_data: Vec::new(),
        replied_early: false,
    };
    let Some(ip) = target.ip() else {
        return Ok(enriched);
    };
    let mapped_domain = runtime.fake_dns_domain_for_ip(ip);
    let stale_fake_target = mapped_domain.is_none() && runtime.is_fake_range_target(ip);
    if let Some(domain) = mapped_domain {
        enriched.dial_target.host = domain.as_str().into();
        enriched.route_host = Some(domain);
    } else if runtime.should_sniff(target)
        || (stale_fake_target && crate::sniff::is_sniffable_port(target.port))
    {
        session.set_phase(SessionPhase::Enriching);
        if !success_reply.is_empty() {
            client.write_all(success_reply).await.map_err(|error| {
                TcpFlowFailure::io(TcpFlowIoSide::Client, TcpFlowIoAction::Write, error)
            })?;
            enriched.replied_early = true;
        }
        let sniffed = sniff_stream_first_data(client, runtime.sniff_stats()).await;
        if stale_fake_target {
            if let Some(domain) = &sniffed.domain {
                enriched.dial_target.host = domain.as_str().into();
            }
        }
        enriched.route_host = sniffed.domain;
        enriched.early_data = sniffed.prefix;
    }
    // Neither the current mapping nor the first flight named this fake IP.
    // Refuse instead of sending the virtual address to an outbound.
    if enriched.route_host.is_none() && stale_fake_target {
        return Err(TcpFlowFailure::Message(format!(
            "refusing stale fake-IP target {ip}: no mapping in this capture session"
        )));
    }
    if let Some(host) = &enriched.route_host {
        session.set_host(host);
    }
    Ok(enriched)
}

#[cfg(test)]
/// The mixed plaintext entry: runs the SOCKS5/HTTP proxy handshake, then
/// hands the accepted session to the dispatch pipeline. Returns the outbound
/// the session routed to.
pub(crate) async fn handle_connect_client(
    client: TcpStream,
    runtime: &NativeCoreRuntime,
) -> Result<String, String> {
    let source = client.peer_addr().ok();
    let InboundSession::Stream(accepted) = accept_mixed_session(client).await? else {
        return Err("mixed CONNECT handshake produced a datagram face".into());
    };
    dispatch_accepted_stream(runtime, source, accepted)
        .await
        .map(|outcome| outcome.outbound)
        .map_err(|error| error.to_string())
}

/// Runs the mixed plaintext handshake: reads the initial flight once into a
/// stack buffer (eliminating a separate `MSG_PEEK` syscall) and hands that
/// prefix to the SOCKS5 or HTTP CONNECT acceptor while keeping `AcceptedStream.io`
/// as the bare `TcpStream` whenever no bytes were pipelined past the handshake.
pub(crate) async fn accept_mixed_session(mut client: TcpStream) -> Result<InboundSession, String> {
    let mut first = [0_u8; 512];
    let read = client
        .read(&mut first)
        .await
        .map_err(|error| format!("failed to inspect inbound protocol: {error}"))?;
    if read == 0 {
        return Err("connection closed before inbound protocol detection".into());
    }
    let prefix = &first[..read];
    let io: crate::inbound::acceptor::BoxedInboundStream = Box::new(client);
    if prefix[0] == 0x05 {
        Socks5Acceptor::new()
            .accept_with_prefix(prefix, io, None, None)
            .await
    } else {
        HttpProxyAcceptor::new()
            .accept_with_prefix(prefix, io)
            .await
    }
}

/// What the setup of an accepted session leaves for its task to run.
pub(crate) enum PreparedSession {
    Stream(PreparedStream),
    /// An acceptor that authenticated a UDP associate (Trojan) yields a
    /// datagram face instead of a stream; it rides the same no-wait pump the
    /// Hysteria2 QUIC datagram face uses, on the runtime its session pinned.
    /// The pump has an allocation of its own, so that its states are not
    /// among those a stream's task is sized by.
    Datagrams(Pin<Box<dyn Future<Output = Result<(), InboundSessionError>> + Send>>),
}

/// The setup of one accepted session, whatever acceptor produced it: a
/// stream's stages up to its dial ([`prepare_accepted_stream`]); a datagram
/// face has none. Unauthenticated REALITY camouflage relays are intercepted by
/// the listener's own camouflage budget before ever entering Core dispatch.
pub(crate) async fn prepare_session(
    runtime: NativeCoreRuntime,
    source: Option<SocketAddr>,
    session: InboundSession,
) -> Result<PreparedSession, InboundSessionError> {
    match session {
        InboundSession::Stream(accepted) => prepare_accepted_stream(runtime, source, accepted)
            .await
            .map(PreparedSession::Stream)
            .map_err(InboundSessionError::Tcp),
        InboundSession::Datagrams(mut face) => {
            let user_cancel = face.take_user_cancel();
            let device = runtime.into_device_or_ephemeral();
            Ok(PreparedSession::Datagrams(Box::pin(async move {
                dispatch_accepted_datagrams(&device, source, user_cancel, face).await
            })))
        }
        #[cfg(feature = "server")]
        InboundSession::Camouflage(_) => Err(InboundSessionError::Handshake(
            "camouflage fallback must run outside authenticated session dispatch".into(),
        )),
    }
}

/// Runs a session whose setup is `setup` to its end: the setup, whose
/// allocation ends with it, then a stream's relay or a datagram face's pump.
/// This future is what the session's task holds.
pub(crate) async fn run_session<S>(
    setup: Pin<Box<S>>,
) -> Result<InboundSessionOutcome, InboundSessionError>
where
    S: Future<Output = Result<PreparedSession, InboundSessionError>> + ?Sized,
{
    let established = match setup.await? {
        PreparedSession::Stream(PreparedStream::Relay(established)) => established,
        PreparedSession::Stream(PreparedStream::Terminal(outcome)) => return Ok(outcome.into()),
        PreparedSession::Datagrams(pump) => {
            return pump.await.map(|()| InboundSessionOutcome {
                termination: ConnectionTermination::Completed,
            });
        }
    };
    established
        .relay()
        .await
        .map(|()| InboundSessionOutcome {
            termination: ConnectionTermination::Completed,
        })
        .map_err(InboundSessionError::Tcp)
}

/// [`run_session`] for an inbound that carries streams only and accounts for
/// none of their ends: the setup, then the relay of the stream it leaves, if
/// it leaves one. An upstream close or failure drops the stream, which
/// closes it toward the client.
pub(crate) async fn run_stream<S>(setup: Pin<Box<S>>)
where
    S: Future<Output = Option<EstablishedStream>> + ?Sized,
{
    let Some(established) = setup.await else {
        return;
    };
    let _ = established.relay().await;
}

/// Drives one accepted stream through the pipeline: admission → enrich →
/// route → dial → relay, writing the acceptor's reply bytes at each fixed
/// reply point. `source` is the client's end of the stream: the connection
/// row shows it and the source rules route by it. Returns the outbound the
/// routing decision named.
#[cfg(test)]
pub(crate) async fn dispatch_accepted_stream(
    runtime: &NativeCoreRuntime,
    source: Option<SocketAddr>,
    accepted: AcceptedStream,
) -> Result<NativeTcpFlowOutcome, NativeTcpFlowError> {
    match prepare_accepted_stream(runtime.clone(), source, accepted).await? {
        PreparedStream::Terminal(outcome) => Ok(outcome),
        PreparedStream::Relay(mut established) => {
            let routed = established.routed.take().expect("the stream's route");
            established.relay().await.map(|()| routed)
        }
    }
}

/// How a stream leaves its setup.
pub(crate) enum PreparedStream {
    /// It ended there: its route rejects it.
    Terminal(NativeTcpFlowOutcome),
    /// Its upstream is dialed and the relay is what remains.
    Relay(EstablishedStream),
}

impl PreparedStream {
    /// The stream to relay, when the setup left one.
    pub(crate) fn established(self) -> Option<EstablishedStream> {
        match self {
            Self::Terminal(_) => None,
            Self::Relay(established) => Some(established),
        }
    }
}

/// A stream whose upstream is dialed: all its session keeps for as long as
/// the connection lasts. The pinned `RuntimeSnapshot` is not part of it, so
/// a long-lived connection does not keep the rules, GeoData and DNS of a
/// policy the device has since replaced; its place in the route epoch is.
pub(crate) struct EstablishedStream {
    upstream: BoxedOutboundStream,
    /// Sniffed client bytes the dial already delivered upstream.
    early_len: u64,
    /// What the routing decision named, which [`dispatch_accepted_stream`]
    /// returns. The session's row cannot stand in for it: the row names the
    /// outbound a policy group resolved to, the decision names the group.
    #[cfg(test)]
    routed: Option<NativeTcpFlowOutcome>,
    accepted: AcceptedSide,
}

/// The accepted side of an established stream, which outlives the relay to
/// settle how it ended.
///
/// The fields drop in this order: the session leaves the ledger, an armed
/// reset reaches the stream before `io` closes it gracefully, and the epoch
/// is given up last.
struct AcceptedSide {
    trace_started: Option<Instant>,
    session: SessionGuard,
    reset_on_drop: ResetOnDrop,
    io: Box<dyn InboundStream>,
    _epoch: Option<Arc<crate::runtime::EpochMembership>>,
}

/// The setup of one accepted stream: admission → enrich → route → dial,
/// writing the acceptor's reply bytes at each fixed reply point. `source` is
/// the client's end of the stream: the connection row shows it and the
/// source rules route by it. Takes `runtime` by value: the snapshot it pins
/// is released here, and only its epoch membership goes on with the relay.
pub(crate) async fn prepare_accepted_stream(
    runtime: NativeCoreRuntime,
    source: Option<SocketAddr>,
    mut accepted: AcceptedStream,
) -> Result<PreparedStream, NativeTcpFlowError> {
    let user_cancel = accepted.take_user_cancel();
    let AcceptedStream {
        inbound,
        user,
        process,
        target,
        mut io,
        replies,
        reset,
    } = accepted;
    // Declared after `io` so it drops first and resets the stream before `io`
    // closes it gracefully, unless disarmed after the relay reaches a normal
    // end.
    let reset_on_drop = ResetOnDrop(reset);
    let target_authority = target.authority();

    let session = match runtime.session_registry().admit_with_cancel(
        inbound,
        source,
        &target_authority,
        runtime.epoch_membership(),
        user_cancel.as_ref(),
        user.as_ref(),
        Some(runtime.profile_id()),
    ) {
        Ok(session) => session,
        Err(refusal) => {
            let cause = if runtime.session_registry().is_closed() {
                TcpFlowFailure::Cancelled
            } else {
                TcpFlowFailure::Message(refusal)
            };
            let _ = write_reply(&mut io, &replies.admission_refused).await;
            let context = TcpFlowContext {
                target: target_authority,
                ..Default::default()
            };
            return Err(flow_error(context, TcpFlowStage::Admission, cause, None));
        }
    };
    let spawn_owner_backfill =
        |runtime: &NativeCoreRuntime,
         session: &SessionGuard,
         lookup: crate::attribution::OwnerLookup| {
            if let Some(ready) = lookup.ready() {
                if let Some(process) = ready {
                    session.process_slot().fill(&process);
                }
                return;
            }
            let slot = session.process_slot();
            let cancel = runtime.connection_cancellation();
            runtime.task_tracker().spawn(async move {
                let process = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => None,
                    process = lookup.resolve_for_record() => process,
                };
                if let Some(process) = process {
                    slot.fill(&process);
                }
            });
        };
    // Stamp a known owner or start the non-blocking backfill at admission so
    // sessions that end during sniff, DNS resolution or a REJECT rule still
    // carry their process in the live and finished ledgers.
    let mut pending_route_owner = match process {
        ClientOwner::Known(Some(process)) => {
            session.process_slot().fill(&process);
            Some(ClientOwner::Known(Some(process)))
        }
        ClientOwner::Known(None) => None,
        ClientOwner::Pending(lookup) if runtime.routes_by_process() => {
            Some(ClientOwner::Pending(lookup))
        }
        ClientOwner::Pending(lookup) => {
            spawn_owner_backfill(&runtime, &session, lookup);
            None
        }
    };
    let trace = relay_trace_enabled();
    let trace_started = trace.then(Instant::now);
    if trace {
        eprintln!(
            "[relay-trace] t={:.3} flow={} accept inbound={inbound} target={target_authority}",
            trace_clock(),
            session.id()
        );
    }

    let early_context = |target_authority: String| TcpFlowContext {
        session_id: Some(session.id()),
        target: target_authority,
        ..Default::default()
    };

    let admission_cancel = runtime.connection_cancellation();
    let session_cancel = session.cancellation();
    let enriched = tokio::select! {
        biased;
        _ = admission_cancel.cancelled() => return Err(flow_error(early_context(target_authority), TcpFlowStage::Admission, TcpFlowFailure::Cancelled, Some(&session))),
        _ = session_cancel.cancelled() => return Err(flow_error(early_context(target_authority), TcpFlowStage::Enrich, TcpFlowFailure::Cancelled, Some(&session))),
        result = enrich_ip_target(&runtime, io.as_mut(), &target, &session, &replies.success) => match result {
            Ok(enriched) => enriched,
            Err(cause) => {
                if let Some(ClientOwner::Pending(lookup)) = pending_route_owner.take() {
                    spawn_owner_backfill(&runtime, &session, lookup);
                }
                return Err(flow_error(early_context(target_authority), TcpFlowStage::Enrich, cause, Some(&session)));
            }
        },
    };
    let enriched_context = |target_authority: String, enriched: &EnrichedTarget| TcpFlowContext {
        session_id: Some(session.id()),
        target: target_authority,
        route_host: enriched
            .route_host
            .clone()
            .or_else(|| target.ip().is_none().then(|| target.host.to_string())),
        dial_target: Some(enriched.dial_target.authority()),
        ..Default::default()
    };
    session.set_phase(SessionPhase::Routing);
    // A rule reading the process waits for an owner still being looked up;
    // otherwise the backfill started at admission already owns the lookup.
    let process = match pending_route_owner.take() {
        Some(ClientOwner::Known(process)) => process,
        Some(ClientOwner::Pending(lookup)) => tokio::select! {
            biased;
            _ = admission_cancel.cancelled() => return Err(flow_error(enriched_context(target_authority, &enriched), TcpFlowStage::Route, TcpFlowFailure::Cancelled, Some(&session))),
            _ = session_cancel.cancelled() => return Err(flow_error(enriched_context(target_authority, &enriched), TcpFlowStage::Route, TcpFlowFailure::Cancelled, Some(&session))),
            process = lookup.resolve() => process,
        },
        None => None,
    };
    let mut route_input = tcp_route_match_input(
        &enriched.dial_target,
        enriched.route_host.as_deref(),
        source,
    );
    if let Some(process) = process {
        route_input.process_name = process.name.clone();
        route_input.process_path = process.path.clone();
    }
    // A name an IP rule asks about resolves before routing, outside the
    // admission section, which must not wait on DNS.
    let (decision, address) = tokio::select! {
        biased;
        _ = admission_cancel.cancelled() => return Err(flow_error(enriched_context(target_authority, &enriched), TcpFlowStage::Route, TcpFlowFailure::Cancelled, Some(&session))),
        _ = session_cancel.cancelled() => return Err(flow_error(enriched_context(target_authority, &enriched), TcpFlowStage::Route, TcpFlowFailure::Cancelled, Some(&session))),
        matched = runtime.match_route(&route_input) => matched,
    };
    let (route, resolved) = match runtime.with_route_admission(|| {
        let route = runtime.settled(decision, &route_input);
        let rejected = crate::rule_engine::is_reject_outbound(&route.outbound);
        let resolved = if rejected {
            None
        } else {
            runtime.resolve_outbound(&route.outbound, &enriched.dial_target)
        };
        // The connection row names the process, rule and outbound of a
        // rejected flow as well as of a dialed one.
        let routed_to = match &resolved {
            Some(resolved) if resolved.connector.supports_tcp() => Some(resolved.name.as_str()),
            None if rejected => Some(route.outbound.as_str()),
            _ => None,
        };
        if let Some(outbound) = routed_to {
            session.set_route(crate::session_registry::SessionRoute {
                outbound,
                matched_rule: route.matched_rule.as_deref(),
                process_name: route_input.process_name.as_deref(),
                process_path: route_input.process_path.as_deref(),
                source,
                dial_target: &enriched.dial_target,
                address,
                rule_engine_id: runtime.rule_engine().id(),
            });
        }
        (route, resolved)
    }) {
        Ok(pair) => pair,
        Err(error) => {
            return Err(flow_error(
                enriched_context(target_authority, &enriched),
                TcpFlowStage::Route,
                if admission_cancel.is_cancelled() {
                    TcpFlowFailure::Cancelled
                } else {
                    TcpFlowFailure::Message(error)
                },
                Some(&session),
            ));
        }
    };
    let routed_context =
        |target_authority: String, route: &crate::RouteDecision, resolved_name: Option<String>| {
            let mut ctx = enriched_context(target_authority, &enriched);
            ctx.outbound = Some(route.outbound.clone());
            ctx.resolved_outbound = resolved_name;
            ctx.matched_rule = route.matched_rule.clone();
            ctx.matched_kind = route.matched_kind;
            ctx.matched_payload = route.matched_payload.clone();
            ctx
        };

    if crate::rule_engine::is_reject_outbound(&route.outbound) {
        session.record_termination(ConnectionTermination::RouteRejected);
        if !enriched.replied_early {
            if let Err(cause) = write_reply(&mut io, &replies.route_rejected).await {
                return Err(flow_error(
                    routed_context(target_authority, &route, None),
                    TcpFlowStage::Reply,
                    cause,
                    Some(&session),
                ));
            }
        }
        return Ok(PreparedStream::Terminal(NativeTcpFlowOutcome {
            outbound: route.outbound,
            #[cfg(test)]
            matched_rule: route.matched_rule,
            #[cfg(test)]
            matched_kind: route.matched_kind,
            #[cfg(test)]
            target: target_authority,
        }));
    }

    let Some(resolved) = resolved else {
        if !enriched.replied_early {
            let _ = write_reply(&mut io, &replies.outbound_unavailable).await;
        }
        let message = format!(
            "native core outbound '{}' is not implemented yet",
            route.outbound
        );
        return Err(flow_error(
            routed_context(target_authority, &route, None),
            TcpFlowStage::Route,
            TcpFlowFailure::Message(message),
            Some(&session),
        ));
    };
    if !resolved.connector.supports_tcp() {
        if !enriched.replied_early {
            let _ = write_reply(&mut io, &replies.outbound_unavailable).await;
        }
        let message = format!("outbound '{}' does not support TCP flows", route.outbound);
        return Err(flow_error(
            routed_context(target_authority, &route, Some(resolved.name)),
            TcpFlowStage::Route,
            TcpFlowFailure::Message(message),
            Some(&session),
        ));
    };
    if trace {
        eprintln!(
            "[relay-trace] t={:.3} flow={} routed outbound={} rule={:?} dial_target={} elapsed_ms={}",
            trace_clock(),
            session.id(),
            route.outbound,
            route.matched_rule,
            enriched.dial_target.authority(),
            trace_started
                .as_ref()
                .expect("relay trace start")
                .elapsed()
                .as_millis()
        );
    }

    session.set_phase(SessionPhase::Dialing);
    let upstream = open_outbound_connection_for_session(
        &runtime,
        &enriched.dial_target,
        &resolved,
        &enriched.early_data,
        &session,
    )
    .await;
    if trace {
        eprintln!(
            "[relay-trace] t={:.3} flow={} dialed result={} elapsed_ms={}",
            trace_clock(),
            session.id(),
            upstream
                .as_ref()
                .map_or_else(|error| format!("err({error})"), |_| "ok".into()),
            trace_started
                .as_ref()
                .expect("relay trace start")
                .elapsed()
                .as_millis()
        );
    }
    let upstream = match upstream {
        Ok(upstream) => upstream,
        Err(cause) => {
            let error = flow_error(
                routed_context(target_authority, &route, Some(resolved.name)),
                TcpFlowStage::Dial,
                cause,
                Some(&session),
            );
            if !enriched.replied_early {
                // Preserve the primary result even if this secondary reply
                // fails or the owner task is cancelled while writing it.
                let _ = write_reply(&mut io, &replies.dial_failed).await;
            }
            return Err(error);
        }
    };
    if !enriched.replied_early {
        if let Err(cause) = write_reply(&mut io, &replies.success).await {
            return Err(flow_error(
                routed_context(target_authority, &route, Some(resolved.name)),
                TcpFlowStage::Reply,
                cause,
                Some(&session),
            ));
        }
    }
    Ok(PreparedStream::Relay(EstablishedStream {
        upstream,
        early_len: enriched.early_data.len() as u64,
        #[cfg(test)]
        routed: Some(NativeTcpFlowOutcome {
            outbound: route.outbound,
            matched_rule: route.matched_rule,
            matched_kind: route.matched_kind,
            target: target_authority,
        }),
        accepted: AcceptedSide {
            trace_started,
            session,
            reset_on_drop,
            io,
            _epoch: runtime.into_epoch_membership(),
        },
    }))
}

impl EstablishedStream {
    /// Relays until both directions end, the session is cancelled or a
    /// budget runs out, and records how it ended. The returned future is
    /// what a session's task holds for as long as its connection lasts. It
    /// is a block over the stream's parts, not an `async fn`, which would
    /// keep the stream it is given a second time. Private: an inbound
    /// reaches it through [`run_session`] or [`run_stream`], which take the
    /// setup in an allocation of its own.
    fn relay(self) -> impl Future<Output = Result<(), NativeTcpFlowError>> + Send {
        let Self {
            upstream,
            early_len,
            mut accepted,
            ..
        } = self;
        async move {
            let relayed = relay_registered_session(
                accepted.io.as_mut(),
                upstream,
                &accepted.session,
                early_len,
            )
            .await;
            accepted.settle(relayed)
        }
    }
}

impl AcceptedSide {
    /// Records how the relay ended and closes the stream accordingly.
    fn settle(mut self, relayed: Result<(), RelayFailure>) -> Result<(), NativeTcpFlowError> {
        if let Some(started) = &self.trace_started {
            let counters = self.session.byte_counters();
            eprintln!(
                "[relay-trace] t={:.3} flow={} closed result={} up={} down={} elapsed_ms={}",
                trace_clock(),
                self.session.id(),
                relayed
                    .as_ref()
                    .map_or_else(|error| format!("err({error})"), |()| "ok".into()),
                counters.up.load(Ordering::Relaxed),
                counters.down.load(Ordering::Relaxed),
                started.elapsed().as_millis()
            );
        }
        // A relay Core itself ends, cancelled (its network gone, a kill) or
        // out of budget, is aborted toward the client, which must not take
        // the cut for the end of the data; an upstream close or failure
        // flushes and FINs.
        if !matches!(
            &relayed,
            Err(failure)
                if matches!(
                    failure.cause,
                    TcpFlowFailure::Cancelled | TcpFlowFailure::Budget { .. }
                )
        ) {
            self.reset_on_drop.disarm();
        }
        if let Err(error) = relayed {
            self.session
                .record_termination(ConnectionTermination::from_failure(
                    TcpFlowStage::Relay,
                    &error.cause,
                ));
            return Err(NativeTcpFlowError {
                stage: TcpFlowStage::Relay,
                context: self.session.flow_context(),
                upload_bytes: error.upload_bytes,
                download_bytes: error.download_bytes,
                cause: error.cause,
            });
        }
        self.session
            .record_termination(ConnectionTermination::Completed);
        Ok(())
    }
}

/// Datagram-face drain quantum: maximum responses coalesced into one responder
/// batch per wakeup on the face's dedicated [`ReadyHub`].
const FACE_DRAIN_MAX_DATAGRAMS: usize = 256;
/// Returns once a face moved nothing either way for its budget
/// ([`AcceptedDatagramFace::idle`]), with the budget; never for a face that
/// has none. An associate its client forgot would otherwise hold its
/// listener permit, its connection and a drain task waking every second for
/// as long as the client's host answered keepalives. Activity-based like the
/// established relay's budget, never a lifetime, so an associate that moves
/// a datagram now and then outlives any number of budgets.
async fn face_idle(moved: &AtomicU64, budget: Option<Duration>) -> Duration {
    let Some(budget) = budget else {
        return std::future::pending().await;
    };
    let mut seen = moved.load(Ordering::Relaxed);
    let mut changed = tokio::time::Instant::now();
    loop {
        tokio::time::sleep_until(changed + budget).await;
        let now = moved.load(Ordering::Relaxed);
        if now == seen {
            return budget;
        }
        seen = now;
        changed = tokio::time::Instant::now();
    }
}

/// Per-face flow-id counter: the UDP session key already keys flows by user, so
/// this only keeps two connections' flow ledgers (and `close_flow`) addressable
/// apart in the rare same-user, same-source case.
static NEXT_FACE_ID: AtomicU64 = AtomicU64::new(0);

/// Resets an accepted stream on drop unless disarmed after its relay finishes
/// normally or on an upstream error. Every refusal, pre-dial cancellation,
/// dial failure, and task abort therefore ends as RST from one place.
struct ResetOnDrop(Option<crate::inbound::acceptor::StreamReset>);

impl ResetOnDrop {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for ResetOnDrop {
    fn drop(&mut self) {
        if let Some(reset) = self.0.take() {
            reset.reset();
        }
    }
}

/// Aborts the wrapped task and signals its drain token on drop, so the
/// background drain never outlives the face — including when the whole pump
/// future is cancelled rather than ending through its own path.
struct AbortOnDrop {
    cancel: tokio_util::sync::CancellationToken,
    handle: tokio::task::JoinHandle<Result<(), String>>,
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.handle.abort();
    }
}

/// Closes the face's UDP sessions when the face ends, by the flow-id prefix
/// only this face mints, without holding a `NativeCoreRuntime` or pinning any
/// `RuntimeSnapshot`.
struct CloseFlowsOnDrop {
    udp_table: crate::udp::UdpSessionTable,
    flow_prefix: String,
}

impl Drop for CloseFlowsOnDrop {
    fn drop(&mut self) {
        self.udp_table.close_flows_with_prefix(&self.flow_prefix);
    }
}

const UNSPECIFIED_SOURCE: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0);

/// Pumps one authenticated datagram face on the no-wait actor path without
/// holding a `NativeCoreRuntime` or pinning a `RuntimeSnapshot` across awaits.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn dispatch_accepted_datagrams(
    device: &crate::NativeCoreDevice,
    client_addr: Option<SocketAddr>,
    user_cancel: Option<tokio_util::sync::CancellationToken>,
    mut face: AcceptedDatagramFace,
) -> Result<(), InboundSessionError> {
    let face_user_cancel = face.take_user_cancel();
    let user_cancel = user_cancel.or(face_user_cancel);
    let AcceptedDatagramFace {
        inbound,
        user,
        mut receiver,
        responder,
        idle,
    } = face;
    let face_id = NEXT_FACE_ID.fetch_add(1, Ordering::Relaxed);
    let flow_prefix = format!("udp-face/{face_id}/");
    let udp_table = device.udp_session_table();
    let device_cancel = device.session_cancellation();
    // Every flow this face opens is namespaced under it, so teardown can
    // reclaim exactly its own sessions.
    let _close_flows = CloseFlowsOnDrop {
        udp_table: udp_table.clone(),
        flow_prefix: flow_prefix.clone(),
    };
    // Datagrams this face moved either way, which its idle budget reads.
    let moved = Arc::new(AtomicU64::new(0));
    let sends = tokio_util::task::TaskTracker::new();
    let hub = ReadyHub::for_face(sends.clone());

    // Dedicated event-driven drain for this face alone: wakes only for this
    // connection's sockets, reads `PumpDatagrams` transports directly without
    // an actor channel, and batches stream frames into a single flush.
    let drain = {
        let udp_table = udp_table.clone();
        let hub = hub.clone();
        let drain_cancel = device_cancel.child_token();
        let loop_cancel = drain_cancel.clone();
        let moved = Arc::clone(&moved);
        AbortOnDrop {
            cancel: drain_cancel,
            handle: tokio::spawn(async move {
                while let Some(responses) = drain_udp_hub_responses(
                    &udp_table,
                    &hub,
                    FACE_DRAIN_MAX_DATAGRAMS,
                    &loop_cancel,
                )
                .await
                {
                    moved.fetch_add(responses.len() as u64, Ordering::Relaxed);
                    responder.respond_batch(&responses).await?;
                }
                std::future::pending::<Result<(), String>>().await
            }),
        }
    };

    // Packet 1 admits and learns `(sub_session, key_source, target) -> PumpUdpSend`;
    // subsequent datagrams bypass routing, `UdpSessionTable` locks, and actor mailboxes.
    let send_loop = async {
        let mut learned: LearnedUdpFlows<PumpUdpSend, (Option<u32>, SocketAddr, ConnectTarget)> =
            LearnedUdpFlows::new();
        loop {
            match receiver.next_event().await? {
                Some(InboundDatagramEvent::Datagram(datagram)) => {
                    moved.fetch_add(1, Ordering::Relaxed);
                    let real_source = datagram
                        .source
                        .or(client_addr)
                        .unwrap_or(UNSPECIFIED_SOURCE);
                    let sub_session = datagram.sub_session;
                    let key_source = if sub_session.is_some() {
                        UNSPECIFIED_SOURCE
                    } else {
                        real_source
                    };
                    let flow_key = (sub_session, key_source, datagram.target.clone());
                    if let Some(pump_send) = learned.used(&flow_key) {
                        match pump_send.send(&udp_table, &datagram.payload) {
                            PumpSend::Sent | PumpSend::Queued | PumpSend::Dropped => continue,
                            PumpSend::Stale => learned.forget(&flow_key),
                        }
                    }
                    let flow_id = match sub_session {
                        Some(sid) => format!("{flow_prefix}sub/{sid}"),
                        None => format!("{flow_prefix}{real_source}"),
                    };
                    let target_for_learn = datagram.target.clone();
                    let flow_id_for_learn = flow_id.clone();
                    let pump_send = {
                        let runtime = device.pinned_runtime();
                        let _ = send_udp_flow_datagram_for_hub(
                            &runtime,
                            UdpDatagram {
                                flow_id: Some(flow_id),
                                #[cfg(test)]
                                pump_queue: None,
                                inbound,
                                user: user.clone(),
                                sub_session,
                                source: real_source,
                                target: datagram.target,
                                payload: datagram.payload,
                                process_name: None,
                                process_path: None,
                            },
                            hub.clone(),
                        )
                        .await;
                        udp_table.face_pump_send(
                            &runtime,
                            &user,
                            &flow_id_for_learn,
                            sub_session,
                            real_source,
                            &target_for_learn,
                        )
                    };
                    if let Some(pump_send) = pump_send {
                        learned.learn(flow_key, pump_send);
                    }
                }
                #[cfg(feature = "server")]
                Some(InboundDatagramEvent::CloseSubSession(sid)) => {
                    learned.forget_where(|(sub, _, _)| *sub == Some(sid));
                    let flow_id = format!("{flow_prefix}sub/{sid}");
                    udp_table.close_flow(&flow_id);
                }
                None => return Ok::<(), String>(()),
            }
        }
    };

    let user_cancelled = async {
        match &user_cancel {
            Some(token) => token.cancelled().await,
            None => std::future::pending().await,
        }
    };

    let pump = async {
        let mut drain = drain;
        tokio::select! {
            biased;
            result = send_loop => result.map_err(InboundSessionError::Datagrams)?,
            result = &mut drain.handle => return Err(InboundSessionError::Datagrams(match result {
                Ok(Ok(())) => "datagram face responder ended".into(),
                Ok(Err(error)) => error,
                Err(error) => format!("datagram face responder task failed: {error}"),
            })),
        }
        drop(drain);
        // EOF ends replies. Allow already admitted sends to finish without
        // holding the listener permit through a stalled upstream dial.
        sends.close();
        let _ = tokio::time::timeout(Duration::from_secs(2), sends.wait()).await;
        Ok(())
    };
    tokio::select! {
        biased;
        _ = device_cancel.cancelled() => Err(InboundSessionError::Cancelled),
        _ = user_cancelled => Err(InboundSessionError::Cancelled),
        budget = face_idle(&moved, idle) => Err(InboundSessionError::Datagrams(format!(
            "datagram face moved nothing for {budget:?}"
        ))),
        result = pump => result,
    }
}

async fn write_reply<S: AsyncWrite + Unpin + ?Sized>(
    io: &mut S,
    reply: &[u8],
) -> Result<(), TcpFlowFailure> {
    if reply.is_empty() {
        return Ok(());
    }
    io.write_all(reply)
        .await
        .map_err(|error| TcpFlowFailure::io(TcpFlowIoSide::Client, TcpFlowIoAction::Write, error))
}

fn flow_error(
    context: TcpFlowContext,
    stage: TcpFlowStage,
    cause: TcpFlowFailure,
    session: Option<&SessionGuard>,
) -> NativeTcpFlowError {
    let mut error = NativeTcpFlowError::new(stage, context, cause);
    if let Some(session) = session {
        session.record_termination(ConnectionTermination::from_failure(stage, &error.cause));
        let counters = session.byte_counters();
        error.upload_bytes = counters.up.load(Ordering::Relaxed);
        error.download_bytes = counters.down.load(Ordering::Relaxed);
    }
    error
}

/// Unix time in seconds for a relay trace line, so a trace read beside other
/// records lines up with them whatever host wrote it.
fn trace_clock() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |elapsed| elapsed.as_secs_f64())
}

/// Whether `EGRIO_RELAY_TRACE` per-flow stage tracing is on (any value but
/// `0`). Read once: the toggle is a process-start diagnostic decision, and the
/// hot path pays one atomic load instead of an env lookup per flow.
fn relay_trace_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var("EGRIO_RELAY_TRACE").is_ok_and(|value| value != "0"))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::io::AsyncReadExt;

    use super::*;
    use crate::capture::NativeCoreCaptureConfig;
    use crate::egress::{EgressRuntime, NativeCoreEgressConfig};
    use crate::outbound::{BoxedOutboundStream, OutboundConnector, OutboundFuture};
    use crate::profile::{RouteRule, RuleKind, RuntimeProfile};
    use crate::relay::RELAY_IDLE_TIMEOUT;
    use crate::runtime::{NativeCoreSessionState, RuntimeSnapshot};

    #[derive(Debug)]
    struct DatagramOnlyConnector;

    impl OutboundConnector for DatagramOnlyConnector {
        fn connect_stream<'a>(
            &'a self,
            _egress: &'a EgressRuntime,
            _target: &'a ConnectTarget,
            _early_data: &'a [u8],
        ) -> OutboundFuture<'a, BoxedOutboundStream> {
            Box::pin(std::future::ready(Err(
                crate::outbound::OutboundError::new(
                    crate::outbound::OutboundStage::Config,
                    "TCP dial must not run for a datagram-only connector",
                ),
            )))
        }

        fn supports_tcp(&self) -> bool {
            false
        }
    }

    #[derive(Debug)]
    struct FailingDialConnector;

    impl OutboundConnector for FailingDialConnector {
        fn connect_stream<'a>(
            &'a self,
            _egress: &'a EgressRuntime,
            target: &'a ConnectTarget,
            _early_data: &'a [u8],
        ) -> OutboundFuture<'a, BoxedOutboundStream> {
            assert!(target.ip().is_none(), "a proxy is handed the name");
            Box::pin(std::future::ready(Err(
                crate::outbound::OutboundError::new(
                    crate::outbound::OutboundStage::HopConnect,
                    "TLS handshake failed: timed out after 8s",
                ),
            )))
        }
    }

    #[derive(Debug)]
    struct PendingDialConnector;
    impl OutboundConnector for PendingDialConnector {
        fn connect_stream<'a>(
            &'a self,
            _: &'a EgressRuntime,
            _: &'a ConnectTarget,
            _: &'a [u8],
        ) -> OutboundFuture<'a, BoxedOutboundStream> {
            Box::pin(std::future::pending())
        }
    }

    #[derive(Debug)]
    struct AnswerThenResetConnector;
    struct AnswerThenReset(bool);
    impl tokio::io::AsyncRead for AnswerThenReset {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buffer: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if self.0 {
                self.0 = false;
                buffer.put_slice(b"pong");
                std::task::Poll::Ready(Ok(()))
            } else {
                std::task::Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()))
            }
        }
    }
    impl tokio::io::AsyncWrite for AnswerThenReset {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            bytes: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }
    impl OutboundConnector for AnswerThenResetConnector {
        fn connect_stream<'a>(
            &'a self,
            _: &'a EgressRuntime,
            target: &'a ConnectTarget,
            _: &'a [u8],
        ) -> OutboundFuture<'a, BoxedOutboundStream> {
            assert_eq!(target.host, "target.example");
            Box::pin(async { Ok(Box::new(AnswerThenReset(true)) as BoxedOutboundStream) })
        }
    }
    fn terminal_test_runtime(connector: Arc<dyn OutboundConnector>) -> NativeCoreRuntime {
        NativeCoreRuntime::pinned(
            terminal_test_snapshot(connector),
            NativeCoreSessionState::default(),
        )
    }
    fn terminal_test_snapshot(connector: Arc<dyn OutboundConnector>) -> Arc<RuntimeSnapshot> {
        let mut profile = RuntimeProfile::new("terminal-facts");
        profile.rules = vec![RouteRule {
            kind: RuleKind::Match,
            payload: None,
            outbound: "test-node",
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
        snapshot.insert_outbound_for_test("test-node", connector);
        Arc::new(snapshot)
    }
    fn terminal_test_stream(io: tokio::io::DuplexStream) -> AcceptedStream {
        AcceptedStream {
            inbound: "test",
            user: None,
            process: ClientOwner::Known(None),
            target: ConnectTarget {
                host: "target.example".into(),
                port: 443,
            },
            io: Box::new(io),
            replies: Default::default(),
            reset: None,
        }
    }

    /// A node that takes what it is sent and never answers or closes.
    #[derive(Debug)]
    struct SilentConnector;
    struct Silent;
    impl tokio::io::AsyncRead for Silent {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }
    impl tokio::io::AsyncWrite for Silent {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            bytes: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }
    impl OutboundConnector for SilentConnector {
        fn connect_stream<'a>(
            &'a self,
            _: &'a EgressRuntime,
            _: &'a ConnectTarget,
            _: &'a [u8],
        ) -> OutboundFuture<'a, BoxedOutboundStream> {
            Box::pin(async { Ok(Box::new(Silent) as BoxedOutboundStream) })
        }
    }

    fn observed_reset(accepted: &mut AcceptedStream) -> Arc<std::sync::atomic::AtomicBool> {
        let reset = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed = Arc::clone(&reset);
        accepted.reset = Some(crate::inbound::acceptor::StreamReset::Test(Box::new(
            move || {
                observed.store(true, std::sync::atomic::Ordering::SeqCst);
            },
        )));
        reset
    }

    /// A task is as large as the largest state of its future for as long
    /// as it runs. A session's is its relay; the stages that lead there are
    /// several times that and belong to the setup's own allocation.
    #[test]
    fn a_session_task_is_as_large_as_its_relay() {
        // A relay on Linux first tries the kernel's splice between two OS
        // sockets, and keeps through the try what the copy it may fall back
        // to takes: 40 bytes, less the 8 its lock is smaller by there.
        let bound = if cfg!(target_os = "linux") {
            1376
        } else {
            1344
        };
        let stream = run_stream(Box::pin(async { None }));
        let session = run_session(Box::pin(async { Err(InboundSessionError::Cancelled) }));
        for (task, size) in [
            ("stream", std::mem::size_of_val(&stream)),
            ("session", std::mem::size_of_val(&session)),
        ] {
            assert!(size <= bound, "the future of a {task} task is {size} bytes");
        }
    }

    /// The snapshot a session routed and dialed by goes with its setup: the
    /// connections a policy admitted do not keep its rules, GeoData and DNS
    /// once the device has replaced it.
    #[tokio::test]
    async fn an_established_stream_holds_no_snapshot() {
        let snapshot = terminal_test_snapshot(Arc::new(SilentConnector));
        let pinned = Arc::downgrade(&snapshot);
        let sessions = NativeCoreSessionState::default();
        let runtime = NativeCoreRuntime::pinned(snapshot, sessions.clone());
        let (_client, server) = tokio::io::duplex(128);
        let accepted = terminal_test_stream(server);
        let task = tokio::spawn(run_stream(Box::pin(async move {
            prepare_accepted_stream(runtime, None, accepted)
                .await
                .ok()?
                .established()
        })));
        tokio::time::timeout(Duration::from_secs(2), async {
            while !sessions
                .registry
                .snapshot()
                .iter()
                .any(|s| s.phase == SessionPhase::Established)
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(pinned.strong_count(), 0);
        sessions.registry.kill_all();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn a_relay_core_cancels_runs_the_inbound_reset() {
        let runtime = terminal_test_runtime(Arc::new(SilentConnector));
        let running = runtime.clone();
        let (_client, server) = tokio::io::duplex(128);
        let mut accepted = terminal_test_stream(server);
        let reset = observed_reset(&mut accepted);
        let task =
            tokio::spawn(async move { dispatch_accepted_stream(&running, None, accepted).await });
        tokio::time::timeout(Duration::from_secs(2), async {
            while !runtime
                .session_registry()
                .snapshot()
                .iter()
                .any(|s| s.phase == SessionPhase::Established)
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(!reset.load(std::sync::atomic::Ordering::SeqCst));
        // A network change ends the sessions its lost egress strands this way.
        runtime.session_registry().kill_all();
        let error = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(matches!(error.cause, TcpFlowFailure::Cancelled));
        assert!(reset.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn pre_dial_cancellation_and_stale_fake_ip_refusal_run_the_inbound_reset() {
        let mut profile = RuntimeProfile::new("pre-dial-reset");
        profile.dns.enabled = true;
        profile.dns.enhanced_mode = crate::dns::config::DnsMode::FakeIp;
        let runtime = NativeCoreRuntime::compile(&profile);

        // 1. Stale fake-IP refusal during enrich runs reset instead of FIN.
        let (_client, server) = tokio::io::duplex(128);
        let mut accepted = terminal_test_stream(server);
        accepted.target = ConnectTarget {
            host: "198.18.0.99".into(),
            port: 9999,
        };
        let reset = observed_reset(&mut accepted);
        let error = tokio::time::timeout(
            Duration::from_secs(2),
            dispatch_accepted_stream(&runtime, None, accepted),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error.stage, TcpFlowStage::Enrich);
        assert!(reset.load(std::sync::atomic::Ordering::SeqCst));

        // 2. Admission cancellation while waiting in enrich/sniff runs reset.
        let running = runtime.clone();
        let (_client, server) = tokio::io::duplex(128);
        let mut accepted = terminal_test_stream(server);
        accepted.target = ConnectTarget {
            host: "198.18.0.99".into(),
            port: 443,
        };
        let reset = observed_reset(&mut accepted);
        let task =
            tokio::spawn(async move { dispatch_accepted_stream(&running, None, accepted).await });
        tokio::time::timeout(Duration::from_secs(2), async {
            while !runtime
                .session_registry()
                .snapshot()
                .iter()
                .any(|s| s.phase == SessionPhase::Enriching)
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        runtime.connection_cancellation().cancel();
        let error = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(error.stage, TcpFlowStage::Admission);
        assert!(matches!(error.cause, TcpFlowFailure::Cancelled));
        assert!(reset.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn dispatcher_preserves_real_upstream_failure_after_answered_bytes() {
        let runtime = terminal_test_runtime(Arc::new(AnswerThenResetConnector));
        let (_client, server) = tokio::io::duplex(128);
        let mut accepted = terminal_test_stream(server);
        let reset = observed_reset(&mut accepted);
        let error = tokio::time::timeout(
            Duration::from_secs(2),
            dispatch_accepted_stream(&runtime, None, accepted),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error.download_bytes, 4);
        // The upstream's own end reaches the client as a close.
        assert!(!reset.load(std::sync::atomic::Ordering::SeqCst));
        let finished = runtime.session_registry().finished_snapshot();
        assert!(matches!(
            finished[0].termination,
            ConnectionTermination::Failed {
                stage: TcpFlowStage::Relay,
                cause: crate::ConnectionFailureCause::Io {
                    side: TcpFlowIoSide::Upstream,
                    action: TcpFlowIoAction::Read,
                    ..
                },
            }
        ));
        assert_eq!(runtime.session_registry().terminal_counts(), (0, 1));
    }

    #[tokio::test]
    async fn dispatcher_distinguishes_control_cancellation_from_an_unreported_owner_abort() {
        for control_cancel in [false, true] {
            let runtime = terminal_test_runtime(Arc::new(PendingDialConnector));
            let running = runtime.clone();
            let (_client, server) = tokio::io::duplex(128);
            let task = tokio::spawn(async move {
                dispatch_accepted_stream(&running, None, terminal_test_stream(server)).await
            });
            tokio::time::timeout(Duration::from_secs(2), async {
                while !runtime
                    .session_registry()
                    .snapshot()
                    .iter()
                    .any(|s| s.phase == SessionPhase::Dialing)
                {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            if control_cancel {
                runtime.session_registry().kill_all();
            } else {
                task.abort();
            }
            let result = tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .unwrap();
            if control_cancel {
                assert!(matches!(
                    result.unwrap().unwrap_err().cause,
                    TcpFlowFailure::Cancelled
                ));
            } else {
                assert!(result.unwrap_err().is_cancelled());
            }
            let finished = runtime.session_registry().finished_snapshot();
            assert_eq!(
                finished[0].termination,
                if control_cancel {
                    ConnectionTermination::Cancelled
                } else {
                    ConnectionTermination::Unknown
                }
            );
            assert_eq!(runtime.session_registry().terminal_counts(), (0, 0));
        }
    }

    #[tokio::test]
    async fn aborting_a_pending_failure_reply_does_not_erase_the_dial_failure() {
        static FAILURE_REPLY: &[u8] = &[b'x'; 4096];
        let runtime = terminal_test_runtime(Arc::new(FailingDialConnector));
        let running = runtime.clone();
        let (mut client, server) = tokio::io::duplex(64);
        let mut accepted = terminal_test_stream(server);
        accepted.replies.dial_failed = std::borrow::Cow::Borrowed(FAILURE_REPLY);
        let task =
            tokio::spawn(async move { dispatch_accepted_stream(&running, None, accepted).await });
        let mut byte = [0];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut byte))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(byte, [b'x']);
        assert!(!task.is_finished());
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        let finished = runtime.session_registry().finished_snapshot();
        assert!(matches!(&finished[0].termination,
            ConnectionTermination::Failed { stage: TcpFlowStage::Dial, cause: crate::ConnectionFailureCause::Outbound { stage: crate::OutboundStage::HopConnect, message } }
                if message.contains("timed out after 8s")));
        assert_eq!(runtime.session_registry().terminal_counts(), (0, 1));
    }

    #[tokio::test]
    async fn dial_failure_keeps_fake_ip_domain_rule_and_concrete_node_without_hiding_timeout() {
        let mut profile = RuntimeProfile::new("fake-ip-failure");
        profile.dns.enabled = true;
        profile.dns.enhanced_mode = crate::dns::config::DnsMode::FakeIp;
        profile.rules = vec![RouteRule {
            kind: RuleKind::Match,
            payload: None,
            outbound: "Selection",
            no_resolve: false,
        }]
        .into();
        profile.groups.push(crate::PolicyGroup {
            id: "select".into(),
            name: "Selection".into(),
            kind: crate::PolicyGroupKind::Select,
            members: vec!["TW".into()].into(),
            selected: Some("TW".into()),
            interval_seconds: None,
            test_url: None,
        });
        let mut snapshot = RuntimeSnapshot::compile(
            &profile,
            NativeCoreEgressConfig::default(),
            NativeCoreCaptureConfig::default(),
            None,
            crate::policy_group::GroupStateTable::default(),
        );
        snapshot.insert_outbound_for_test("TW", Arc::new(FailingDialConnector));
        let runtime =
            NativeCoreRuntime::pinned(Arc::new(snapshot), NativeCoreSessionState::default());
        let ip = runtime.fake_dns().allocate_ipv4("image.example").unwrap();
        let (client, server) = tokio::io::duplex(128);
        // Even if the failure reply also fails, it must not erase the original
        // dial timeout or downgrade it to an expected client close.
        drop(client);
        let error = dispatch_accepted_stream(
            &runtime,
            None,
            AcceptedStream {
                inbound: "test",
                user: None,
                process: ClientOwner::Known(None),
                target: ConnectTarget {
                    host: ip.to_string().into(),
                    port: 443,
                },
                io: Box::new(server),
                replies: crate::inbound::acceptor::InboundReplyPlan {
                    dial_failed: std::borrow::Cow::Borrowed(b"failed"),
                    ..Default::default()
                },
                reset: None,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(error.stage, TcpFlowStage::Dial);
        assert!(error.context.session_id.is_some());
        assert_eq!(error.context.target, format!("{ip}:443"));
        assert_eq!(error.context.route_host.as_deref(), Some("image.example"));
        assert_eq!(
            error.context.dial_target.as_deref(),
            Some("image.example:443")
        );
        assert_eq!(error.context.outbound.as_deref(), Some("Selection"));
        assert_eq!(error.context.resolved_outbound.as_deref(), Some("TW"));
        assert_eq!(
            error.context.matched_rule.as_deref(),
            Some("MATCH,Selection")
        );
        assert!(
            matches!(&error.cause, TcpFlowFailure::Outbound { stage: crate::OutboundStage::HopConnect, message } if message.contains("timed out after 8s")),
            "{error}"
        );
        assert_eq!((error.upload_bytes, error.download_bytes), (0, 0));
        let finished = runtime.session_registry().finished_snapshot();
        assert_eq!(finished.len(), 1);
        assert!(matches!(&finished[0].termination,
            ConnectionTermination::Failed { stage: TcpFlowStage::Dial, cause: crate::ConnectionFailureCause::Outbound { stage: crate::OutboundStage::HopConnect, message } }
                if message.contains("timed out after 8s")));
    }

    #[tokio::test]
    async fn a_rejected_session_records_its_route_and_runs_the_inbound_reset() {
        let mut profile = RuntimeProfile::new("reject-reset");
        profile.rules = vec![RouteRule {
            kind: RuleKind::Match,
            payload: None,
            outbound: "REJECT",
            no_resolve: false,
        }]
        .into();
        let runtime = NativeCoreRuntime::pinned(
            Arc::new(RuntimeSnapshot::compile(
                &profile,
                NativeCoreEgressConfig::default(),
                NativeCoreCaptureConfig::default(),
                None,
                crate::policy_group::GroupStateTable::default(),
            )),
            NativeCoreSessionState::default(),
        );
        let (mut client, server) = tokio::io::duplex(128);
        let reset = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed = Arc::clone(&reset);
        let accepted = AcceptedStream {
            inbound: "test",
            user: None,
            process: ClientOwner::Known(Some(Arc::new(crate::attribution::ProcessInfo {
                name: Some("curl.exe".into()),
                path: None,
            }))),
            target: ConnectTarget {
                host: "example.com".into(),
                port: 443,
            },
            io: Box::new(server),
            replies: Default::default(),
            reset: Some(crate::inbound::acceptor::StreamReset::Test(Box::new(
                move || {
                    observed.store(true, std::sync::atomic::Ordering::SeqCst);
                },
            ))),
        };

        let outcome = dispatch_accepted_stream(&runtime, None, accepted)
            .await
            .expect("a REJECT route is an outcome");
        assert_eq!(outcome.outbound, "REJECT");
        assert!(reset.load(std::sync::atomic::Ordering::SeqCst));
        let finished = runtime.session_registry().finished_snapshot();
        assert_eq!(finished.len(), 1);
        let row = &finished[0].snapshot;
        assert_eq!(row.outbound.as_deref(), Some("REJECT"));
        assert_eq!(row.matched_rule.as_deref(), Some("MATCH,REJECT"));
        assert_eq!(row.process_name.as_deref(), Some("curl.exe"));
        assert_eq!(
            finished[0].termination,
            crate::ConnectionTermination::RouteRejected
        );
        let mut received = Vec::new();
        client
            .read_to_end(&mut received)
            .await
            .expect("stream ends");
        assert!(received.is_empty(), "a reset inbound writes no reply");
    }

    /// The source rules read the client's end of a stream, as they read a
    /// datagram's: a rule on the client's network, a rule on its port, and
    /// neither for a stream from elsewhere.
    #[tokio::test]
    async fn a_stream_routes_by_its_clients_address_and_port() {
        let mut profile = RuntimeProfile::new("source-rules");
        profile.rules = vec![
            RouteRule {
                kind: RuleKind::SrcIpCidr,
                payload: Some("192.168.137.0/24"),
                outbound: "REJECT",
                no_resolve: false,
            },
            RouteRule {
                kind: RuleKind::SrcPort,
                payload: Some("41002"),
                outbound: "REJECT",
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
        let runtime = NativeCoreRuntime::pinned(
            Arc::new(RuntimeSnapshot::compile(
                &profile,
                NativeCoreEgressConfig::default(),
                NativeCoreCaptureConfig::default(),
                None,
                crate::policy_group::GroupStateTable::default(),
            )),
            NativeCoreSessionState::default(),
        );
        for (source, rule) in [
            (
                "192.168.137.148:50000",
                "SRC-IP-CIDR,192.168.137.0/24,REJECT",
            ),
            // A dual-stack listener reports an IPv4 client mapped into IPv6.
            (
                "[::ffff:192.168.137.9]:50001",
                "SRC-IP-CIDR,192.168.137.0/24,REJECT",
            ),
            ("10.0.0.7:41002", "SRC-PORT,41002,REJECT"),
            ("10.0.0.7:50000", "MATCH,REJECT"),
        ] {
            let (_client, server) = tokio::io::duplex(128);
            let source: SocketAddr = source.parse().expect("a socket address");
            dispatch_accepted_stream(&runtime, Some(source), terminal_test_stream(server))
                .await
                .expect("a REJECT route is an outcome");
            let finished = runtime.session_registry().finished_snapshot();
            let row = &finished.last().expect("the stream's row").snapshot;
            assert_eq!(row.matched_rule.as_deref(), Some(rule), "from {source}");
            assert_eq!(row.source.as_deref(), Some(source.to_string().as_str()));
        }
    }

    /// The selector most converted subscriptions carry for ad blocking,
    /// `REJECT` or `DIRECT`: while it chooses `REJECT` its flows are
    /// rejected routes, not dials of an outbound that does not exist.
    #[tokio::test]
    async fn a_group_that_chooses_reject_rejects_its_flows() {
        use crate::profile::{PolicyGroup, PolicyGroupKind};
        let group = |name: &str, members: &[&str]| PolicyGroup {
            id: name.into(),
            name: name.into(),
            kind: PolicyGroupKind::Select,
            members: members.iter().map(|member| (*member).to_string()).collect(),
            interval_seconds: None,
            test_url: None,
            selected: None,
        };
        let mut profile = RuntimeProfile::new("group-reject");
        profile.groups = vec![
            group("Ads", &["REJECT", "DIRECT"]),
            group("Outer", &["Ads", "DIRECT"]),
            group("Plain", &["DIRECT"]),
        ];
        profile.rules = vec![
            RouteRule {
                kind: RuleKind::DomainSuffix,
                payload: Some("ads.test"),
                outbound: "Ads",
                no_resolve: false,
            },
            RouteRule {
                kind: RuleKind::DomainSuffix,
                payload: Some("nested.test"),
                outbound: "Outer",
                no_resolve: false,
            },
            RouteRule {
                kind: RuleKind::Match,
                payload: None,
                outbound: "Plain",
                no_resolve: false,
            },
        ]
        .into();
        let sessions = NativeCoreSessionState::default();
        let runtime = NativeCoreRuntime::pinned(
            Arc::new(RuntimeSnapshot::compile(
                &profile,
                NativeCoreEgressConfig::default(),
                NativeCoreCaptureConfig::default(),
                None,
                sessions.group_state.clone(),
            )),
            sessions,
        );
        let routed = |host: &str| {
            runtime
                .route(&crate::RouteMatchInput {
                    host: Some(host.into()),
                    destination_port: Some(443),
                    ..Default::default()
                })
                .outbound
        };
        assert_eq!(routed("x.ads.test"), "REJECT");
        assert_eq!(routed("x.nested.test"), "REJECT", "through a nested group");
        assert_eq!(routed("other.test"), "Plain", "a group that cannot reject");

        let (mut client, server) = tokio::io::duplex(128);
        let mut accepted = terminal_test_stream(server);
        accepted.target = ConnectTarget {
            host: "x.ads.test".into(),
            port: 443,
        };
        let reset = observed_reset(&mut accepted);
        let outcome = dispatch_accepted_stream(&runtime, None, accepted)
            .await
            .expect("a rejected route is an outcome");
        assert_eq!(outcome.outbound, "REJECT");
        assert!(reset.load(std::sync::atomic::Ordering::SeqCst));
        let finished = runtime.session_registry().finished_snapshot();
        assert_eq!(
            finished[0].termination,
            crate::ConnectionTermination::RouteRejected
        );
        assert_eq!(finished[0].snapshot.outbound.as_deref(), Some("REJECT"));
        assert_eq!(
            finished[0].snapshot.matched_rule.as_deref(),
            Some("DOMAIN-SUFFIX,ads.test,Ads")
        );
        let mut received = Vec::new();
        client
            .read_to_end(&mut received)
            .await
            .expect("stream ends");

        // The user's other choice routes the same names through the group.
        runtime.group_state().select("Ads", "DIRECT");
        assert_eq!(routed("x.ads.test"), "Ads");
        assert_eq!(routed("x.nested.test"), "Outer");
        let target = ConnectTarget {
            host: "x.ads.test".into(),
            port: 443,
        };
        assert_eq!(
            runtime
                .resolve_outbound("Ads", &target)
                .map(|resolved| resolved.name),
            Some("DIRECT".into())
        );
    }

    #[tokio::test]
    async fn a_failed_dial_runs_the_inbound_reset() {
        let mut profile = RuntimeProfile::new("dial-reset");
        profile.rules = vec![RouteRule {
            kind: RuleKind::Match,
            payload: None,
            outbound: "TW",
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
        snapshot.insert_outbound_for_test("TW", Arc::new(FailingDialConnector));
        let runtime =
            NativeCoreRuntime::pinned(Arc::new(snapshot), NativeCoreSessionState::default());
        let (mut client, server) = tokio::io::duplex(128);
        let reset = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed = Arc::clone(&reset);
        let error = dispatch_accepted_stream(
            &runtime,
            None,
            AcceptedStream {
                inbound: "test",
                user: None,
                process: ClientOwner::Known(None),
                target: ConnectTarget {
                    host: "example.com".into(),
                    port: 443,
                },
                io: Box::new(server),
                replies: Default::default(),
                reset: Some(crate::inbound::acceptor::StreamReset::Test(Box::new(
                    move || {
                        observed.store(true, std::sync::atomic::Ordering::SeqCst);
                    },
                ))),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(error.stage, TcpFlowStage::Dial);
        assert!(reset.load(std::sync::atomic::Ordering::SeqCst));
        let mut received = Vec::new();
        client
            .read_to_end(&mut received)
            .await
            .expect("stream ends");
        assert!(received.is_empty(), "a reset inbound writes no reply");
    }

    #[tokio::test]
    async fn tcp_unsupported_outbound_writes_unavailable_reply_without_dialing() {
        let mut profile = RuntimeProfile::new("tcp-unsupported");
        profile.rules = vec![RouteRule {
            kind: RuleKind::Match,
            payload: None,
            outbound: "datagram-only",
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
        snapshot.insert_outbound_for_test("datagram-only", Arc::new(DatagramOnlyConnector));
        let runtime =
            NativeCoreRuntime::pinned(Arc::new(snapshot), NativeCoreSessionState::default());
        let (mut client, server) = tokio::io::duplex(128);
        let reply = b"outbound unavailable";
        let accepted = AcceptedStream {
            inbound: "test",
            user: None,
            process: ClientOwner::Known(None),
            target: ConnectTarget {
                host: "example.com".into(),
                port: 443,
            },
            io: Box::new(server),
            replies: crate::inbound::acceptor::InboundReplyPlan {
                outbound_unavailable: std::borrow::Cow::Borrowed(reply),
                ..Default::default()
            },
            reset: None,
        };

        let error = dispatch_accepted_stream(&runtime, None, accepted)
            .await
            .expect_err("datagram-only outbound must reject TCP");
        assert!(
            matches!(&error.cause, TcpFlowFailure::Message(message) if message.contains("does not support TCP flows")),
            "{error}"
        );
        assert_eq!(error.stage, TcpFlowStage::Route);

        let mut received = Vec::new();
        client
            .read_to_end(&mut received)
            .await
            .expect("read unavailable reply");
        assert_eq!(received, reply);
    }
    /// A client that sends nothing, on a carrier that stays up.
    struct QuietReceiver;

    impl crate::inbound::acceptor::InboundDatagramReceiver for QuietReceiver {
        fn next(
            &mut self,
        ) -> crate::inbound::acceptor::InboundFuture<
            '_,
            Option<crate::inbound::acceptor::InboundDatagram>,
        > {
            Box::pin(std::future::pending())
        }
    }

    struct NoResponder;

    impl crate::inbound::acceptor::InboundDatagramResponder for NoResponder {
        fn respond<'a>(
            &'a self,
            _: std::net::SocketAddr,
            _: Option<u32>,
            _: &'a ConnectTarget,
            _: &'a [u8],
        ) -> crate::inbound::acceptor::InboundFuture<'a, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
    }

    fn quiet_face(idle: Option<Duration>) -> AcceptedDatagramFace {
        AcceptedDatagramFace {
            inbound: "test-udp",
            user: Some(Arc::from("user")),
            receiver: Box::new(QuietReceiver),
            responder: Box::new(NoResponder),
            idle,
        }
    }

    /// A quiet face that has its carrier to itself ends with its budget.
    #[tokio::test(start_paused = true)]
    async fn a_quiet_face_of_its_own_carrier_ends_with_its_budget() {
        let device = crate::NativeCoreDevice::compile(&RuntimeProfile::new("quiet-face"));
        let face =
            dispatch_accepted_datagrams(&device, None, None, quiet_face(Some(RELAY_IDLE_TIMEOUT)));
        let ended = tokio::time::timeout(RELAY_IDLE_TIMEOUT * 2, face)
            .await
            .expect("the budget ends the face");
        assert!(
            matches!(&ended, Err(InboundSessionError::Datagrams(reason)) if reason.contains("moved nothing")),
            "{ended:?}"
        );
        device.close();
    }

    /// A face that is the datagram plane of a connection its streams share
    /// has no budget: quiet for hours, it is still there for the datagram
    /// the client sends next, which nothing else on the connection would
    /// take.
    #[tokio::test(start_paused = true)]
    async fn a_quiet_face_of_a_shared_carrier_stays_with_it() {
        let device = crate::NativeCoreDevice::compile(&RuntimeProfile::new("quiet-face"));
        let face = dispatch_accepted_datagrams(&device, None, None, quiet_face(None));
        assert!(
            tokio::time::timeout(RELAY_IDLE_TIMEOUT * 3, face)
                .await
                .is_err(),
            "the face ended while its carrier stood"
        );
        device.close();
    }

    /// A face whose client stopped moving datagrams ends with its budget;
    /// neither half of the face can tell on its own.
    #[tokio::test(start_paused = true)]
    async fn a_face_that_moves_nothing_runs_out_of_its_budget() {
        let moved = AtomicU64::new(0);
        tokio::time::timeout(
            RELAY_IDLE_TIMEOUT * 2,
            face_idle(&moved, Some(RELAY_IDLE_TIMEOUT)),
        )
        .await
        .expect("the budget ends a face that moved nothing");
    }

    /// The budget follows activity, not the face's age, so an associate that
    /// keeps moving datagrams outlives any number of budgets.
    #[tokio::test(start_paused = true)]
    async fn a_face_that_keeps_moving_datagrams_outlives_its_budget() {
        let moved = AtomicU64::new(0);
        let budget = face_idle(&moved, Some(RELAY_IDLE_TIMEOUT));
        tokio::pin!(budget);
        for _ in 0..4 {
            tokio::select! {
                _ = &mut budget => panic!("the budget ended a face that kept moving"),
                () = tokio::time::sleep(RELAY_IDLE_TIMEOUT - Duration::from_secs(1)) => {}
            }
            moved.fetch_add(1, Ordering::Relaxed);
        }
    }

    type ResponderLog = Arc<std::sync::Mutex<Vec<(std::net::SocketAddr, Vec<u8>)>>>;

    struct ScriptedReceiver {
        items: std::collections::VecDeque<crate::inbound::acceptor::InboundDatagram>,
    }

    impl crate::inbound::acceptor::InboundDatagramReceiver for ScriptedReceiver {
        fn next(
            &mut self,
        ) -> crate::inbound::acceptor::InboundFuture<
            '_,
            Option<crate::inbound::acceptor::InboundDatagram>,
        > {
            match self.items.pop_front() {
                Some(item) => Box::pin(std::future::ready(Ok(Some(item)))),
                None => Box::pin(std::future::pending()),
            }
        }
    }

    struct RecordingResponder {
        seen: ResponderLog,
    }

    impl crate::inbound::acceptor::InboundDatagramResponder for RecordingResponder {
        fn respond<'a>(
            &'a self,
            source: std::net::SocketAddr,
            _sub_session: Option<u32>,
            _from: &'a ConnectTarget,
            payload: &'a [u8],
        ) -> crate::inbound::acceptor::InboundFuture<'a, ()> {
            self.seen
                .lock()
                .expect("responder log")
                .push((source, payload.to_vec()));
            Box::pin(std::future::ready(Ok(())))
        }
    }

    struct LiveFace(tokio::task::JoinHandle<()>);

    impl Drop for LiveFace {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    async fn pump_face(
        device: &crate::NativeCoreDevice,
        user: &str,
        datagrams: Vec<crate::inbound::acceptor::InboundDatagram>,
    ) -> (ResponderLog, LiveFace) {
        let expected = datagrams.len();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let face = AcceptedDatagramFace {
            inbound: "socks5-udp",
            user: Some(Arc::from(user)),
            receiver: Box::new(ScriptedReceiver {
                items: datagrams.into(),
            }),
            idle: Some(RELAY_IDLE_TIMEOUT),
            responder: Box::new(RecordingResponder {
                seen: Arc::clone(&seen),
            }),
        };
        let pump = {
            let device = device.clone();
            tokio::spawn(async move {
                let _ = dispatch_accepted_datagrams(&device, None, None, face).await;
            })
        };
        for _ in 0..250 {
            if seen.lock().expect("responder log").len() >= expected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        (seen, LiveFace(pump))
    }

    #[tokio::test]
    async fn foreign_datagram_face_isolates_flows_by_user() {
        let echo_addr = crate::test_support::spawn_udp_echo().await;
        let mut profile = RuntimeProfile::new("datagram-face-isolation");
        profile.rules = vec![RouteRule {
            kind: RuleKind::Match,
            payload: None,
            outbound: "DIRECT",
            no_resolve: false,
        }]
        .into();
        let device = crate::NativeCoreDevice::compile_with_egress_and_capture(
            &profile,
            NativeCoreEgressConfig::default(),
            NativeCoreCaptureConfig::default(),
        );
        let mk_datagram = |source: std::net::SocketAddr, payload: &[u8]| {
            crate::inbound::acceptor::InboundDatagram {
                source: Some(source),
                sub_session: None,
                target: ConnectTarget {
                    host: echo_addr.ip().to_string().into(),
                    port: echo_addr.port(),
                },
                payload: payload.to_vec(),
            }
        };

        let flow_a: std::net::SocketAddr = "10.0.0.1:40000".parse().expect("flow a");
        let flow_b: std::net::SocketAddr = "10.0.0.2:40000".parse().expect("flow b");
        let (alice_seen, alice_face) = pump_face(
            &device,
            "alice",
            vec![
                mk_datagram(flow_a, b"alice-a"),
                mk_datagram(flow_b, b"alice-b"),
            ],
        )
        .await;

        let (bob_seen, bob_face) =
            pump_face(&device, "bob", vec![mk_datagram(flow_a, b"bob-a")]).await;

        let alice_seen = alice_seen.lock().expect("alice log").clone();
        assert!(alice_seen.contains(&(flow_a, b"alice-a".to_vec())));
        assert!(alice_seen.contains(&(flow_b, b"alice-b".to_vec())));
        let bob_seen = bob_seen.lock().expect("bob log").clone();
        assert_eq!(bob_seen, vec![(flow_a, b"bob-a".to_vec())]);

        let sessions = device.udp_session_table().snapshot_for_test();
        let echo_target = ConnectTarget {
            host: echo_addr.ip().to_string().into(),
            port: echo_addr.port(),
        };
        let flow_a_users: Vec<Option<String>> = sessions
            .iter()
            .filter(|session| session.key.source == flow_a && session.target == echo_target)
            .map(|session| session.key.user.as_deref().map(str::to_string))
            .collect();
        assert_eq!(flow_a_users.len(), 2, "user key split the shared flow");
        assert!(flow_a_users.contains(&Some("alice".to_string())));
        assert!(flow_a_users.contains(&Some("bob".to_string())));
        assert_eq!(sessions.len(), 3, "three isolated flow sessions total");

        drop(alice_face);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let after_alice = device.udp_session_table().snapshot_for_test();
        assert_eq!(
            after_alice.len(),
            1,
            "alice's flows are reclaimed, bob's survives"
        );
        assert_eq!(after_alice[0].key.user.as_deref(), Some("bob"));

        drop(bob_face);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            device.udp_session_table().snapshot_for_test().is_empty(),
            "the last face's flows are reclaimed too"
        );
        device.close();
    }
}
