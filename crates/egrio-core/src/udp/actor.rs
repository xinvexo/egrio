//! One owner for a UDP transport's dial, relay, cancellation and terminal fact.
//! A datagram may be lost; an actor must never park forever while dialing or
//! writing it. Receive silence is not evidence of failure for UDP.

use std::future::Future;
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::Waker;

use crate::outbound::{
    DatagramError, DatagramOperation, DatagramSendCancellation, OutboundError, OutboundStage,
    PumpDatagrams,
};
use crate::policy_group::GroupStateTable;
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use super::*;

const RECENT_FAILURES: usize = 16;
const MAX_ERROR_BYTES: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum UdpTransportStage {
    Dial,
    Send,
    Receive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum UdpTransportErrorSource {
    NativeSocket,
    Carrier,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum UdpTransportFailureCause {
    Timeout {
        duration_ms: u64,
    },
    Message {
        message: String,
    },
    /// The outbound failed to establish, at the stage its connector observed.
    Outbound {
        stage: OutboundStage,
        message: String,
    },
    Io {
        source: UdpTransportErrorSource,
        error_kind: String,
        os_code: Option<i32>,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UdpTransportFailure {
    pub outbound: String,
    pub stage: UdpTransportStage,
    pub cause: UdpTransportFailureCause,
    pub at_unix: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct UdpTransportDiagnostics {
    pub completed: u64,
    pub cancelled: u64,
    pub failures: u64,
    pub packet_errors: u64,
    /// Oldest first, bounded independently of session churn. No payloads are
    /// stored; connector diagnostics retain their stage.
    pub recent_failures: Vec<UdpTransportFailure>,
    pub recent_packet_errors: Vec<UdpTransportFailure>,
}

#[derive(Debug, Default)]
pub(super) struct Diagnostics(Mutex<UdpTransportDiagnostics>);

impl Diagnostics {
    pub(super) fn snapshot(&self) -> UdpTransportDiagnostics {
        self.0.lock().expect("UDP transport diagnostics").clone()
    }

    pub(super) fn record_packet_error(
        &self,
        outbound: &str,
        stage: UdpTransportStage,
        error: DatagramError,
    ) {
        self.record_packet_end(outbound, ActorEnd::datagram(stage, error));
    }

    /// A transport the packet pump drove ended on `error`.
    pub(super) fn record_failure(
        &self,
        outbound: &str,
        stage: UdpTransportStage,
        error: DatagramError,
    ) {
        self.record(outbound, ActorEnd::datagram(stage, error));
    }

    /// A fake IP's name failed to resolve for its transport: a dial failure,
    /// as it is when the transport resolves its first target itself.
    pub(super) fn record_dial_failure(&self, outbound: &str, error: OutboundError) {
        self.record(outbound, ActorEnd::outbound(UdpTransportStage::Dial, error));
    }

    pub(super) fn record_dial_timeout(&self, outbound: &str, budget: Duration) {
        self.record(
            outbound,
            ActorEnd::timed_out(UdpTransportStage::Dial, budget),
        );
    }

    fn record_packet_end(&self, outbound: &str, end: ActorEnd) {
        let ActorEnd::Failed { stage, cause } = end else {
            unreachable!()
        };
        let mut diagnostics = self.0.lock().expect("UDP transport diagnostics");
        diagnostics.packet_errors += 1;
        if diagnostics.recent_packet_errors.len() == RECENT_FAILURES {
            diagnostics.recent_packet_errors.remove(0);
        }
        diagnostics.recent_packet_errors.push(UdpTransportFailure {
            outbound: outbound.into(),
            stage,
            cause,
            at_unix: now_unix(),
        });
    }

    fn record(&self, outbound: &str, end: ActorEnd) {
        let mut diagnostics = self.0.lock().expect("UDP transport diagnostics");
        match end {
            ActorEnd::Completed => diagnostics.completed += 1,
            ActorEnd::Cancelled => diagnostics.cancelled += 1,
            ActorEnd::Failed { stage, cause } => {
                diagnostics.failures += 1;
                if diagnostics.recent_failures.len() == RECENT_FAILURES {
                    diagnostics.recent_failures.remove(0);
                }
                diagnostics.recent_failures.push(UdpTransportFailure {
                    outbound: outbound.into(),
                    stage,
                    cause,
                    at_unix: now_unix(),
                });
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Budgets {
    pub dial: Duration,
    pub send: Duration,
}

impl Default for Budgets {
    fn default() -> Self {
        Self {
            // The same end-to-end ceiling as TCP, including carrier lock
            // wait, DNS and proxy authentication rather than only TCP dial.
            dial: crate::outbound::OUTBOUND_DIAL_BUDGET,
            // One queued datagram is no longer timely after ten seconds of
            // blocked transport progress. Terminate the transport: dropping
            // a partial TLS-framed send and reusing it corrupts framing.
            send: Duration::from_secs(10),
        }
    }
}

fn bounded_message(mut message: String) -> String {
    if message.len() > MAX_ERROR_BYTES {
        let mut end = MAX_ERROR_BYTES;
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        message.truncate(end);
    }
    message
}

enum ActorEnd {
    Completed,
    Cancelled,
    Failed {
        stage: UdpTransportStage,
        cause: UdpTransportFailureCause,
    },
}

impl ActorEnd {
    fn datagram(stage: UdpTransportStage, error: DatagramError) -> Self {
        let (source, error) = match error {
            DatagramError::NativeSocket(error) => (UdpTransportErrorSource::NativeSocket, error),
            DatagramError::Carrier(error) => (UdpTransportErrorSource::Carrier, error),
            DatagramError::Protocol(message) | DatagramError::Rejected(message) => {
                return Self::message(stage, message)
            }
        };
        Self::Failed {
            stage,
            cause: UdpTransportFailureCause::Io {
                source,
                error_kind: format!("{:?}", error.kind()),
                os_code: error.raw_os_error(),
                message: bounded_message(error.to_string()),
            },
        }
    }
    fn message(stage: UdpTransportStage, message: String) -> Self {
        let message = bounded_message(message);
        Self::Failed {
            stage,
            cause: UdpTransportFailureCause::Message { message },
        }
    }

    fn outbound(stage: UdpTransportStage, error: OutboundError) -> Self {
        Self::Failed {
            stage,
            cause: UdpTransportFailureCause::Outbound {
                stage: error.stage,
                message: bounded_message(error.message),
            },
        }
    }

    fn timed_out(stage: UdpTransportStage, duration: Duration) -> Self {
        Self::Failed {
            stage,
            cause: UdpTransportFailureCause::Timeout {
                duration_ms: u64::try_from(duration.as_millis()).unwrap_or(u64::MAX),
            },
        }
    }
}

/// Constructed before spawning so an abort before the task's first poll also
/// records its cancellation. The client owner outlives individual transports.
struct Completion {
    outbound: String,
    diagnostics: Arc<Diagnostics>,
    end: Option<ActorEnd>,
}

impl Drop for Completion {
    fn drop(&mut self) {
        self.diagnostics.record(
            &self.outbound,
            self.end.take().unwrap_or(ActorEnd::Cancelled),
        );
    }
}

pub(super) struct Actor {
    pub outbound: String,
    pub diagnostics: Arc<Diagnostics>,
    /// Charged when the dial fails at a stage that is the node's fault; a
    /// datagram path gives no other unambiguous health evidence.
    pub node_health: GroupStateTable,
    pub policy_cancel: CancellationToken,
    pub send_rx: super::SendMailboxRx,
    pub responses: Arc<super::ResponseQueue>,
    /// Lists the socket for the drains after a response is queued and once
    /// the actor ends.
    pub ready: Arc<super::ReadySignal>,
    pub replies: Arc<ReplyTable>,
    pub target_resolver: Option<Arc<super::target::TargetResolver>>,
    pub _association_slot: Arc<super::AssociationSlot>,
    pub budgets: Budgets,
    /// For a captured flow: where a transport the packet pump can drive is
    /// published once connected, so the pump sends and reads on it itself.
    pub pump_io: Option<Arc<OnceLock<Arc<dyn PumpDatagrams>>>>,
}

type ConnectFuture =
    Pin<Box<dyn Future<Output = Result<OutboundDatagramTransport, OutboundError>> + Send>>;

impl Actor {
    pub(super) fn spawn<F>(
        self,
        epoch: std::sync::Arc<crate::runtime::EpochMembership>,
        connect: F,
    ) -> JoinHandle<()>
    where
        F: Future<Output = Result<OutboundDatagramTransport, OutboundError>> + Send + 'static,
    {
        let mut completion = Completion {
            outbound: self.outbound.clone(),
            diagnostics: self.diagnostics.clone(),
            end: None,
        };
        let policy_cancel = self.policy_cancel.clone();
        let ready = self.ready.clone();
        // Box the one-shot dial future so the long-lived actor task does not
        // keep the setup state machine in its allocation for the full 300s
        // idle association lifetime.
        let connect: ConnectFuture = Box::pin(connect);
        tokio::spawn(async move {
            // The session's place in its epoch, held for exactly as long as
            // the actor runs.
            let _epoch = epoch;
            let end = tokio::select! { biased;
                _ = policy_cancel.cancelled() => ActorEnd::Cancelled,
                end = self.run(connect) => end,
            };
            completion.end = Some(end);
            drop(completion);
            ready.end();
        })
    }

    async fn run(mut self, connect: ConnectFuture) -> ActorEnd {
        let transport = match timeout(self.budgets.dial, connect).await {
            Ok(Ok(transport)) => transport,
            Ok(Err(error)) => {
                if error.stage.charges_node() {
                    self.node_health.record_failure(&self.outbound);
                }
                return ActorEnd::outbound(UdpTransportStage::Dial, error);
            }
            // A dial that never answered names no stage: not node evidence.
            Err(_) => return ActorEnd::timed_out(UdpTransportStage::Dial, self.budgets.dial),
        };
        let OutboundDatagramTransport { sender, receiver } = transport;
        // A captured flow's transport goes to the packet pump where it can
        // drive it: the pump sends and reads on it, waking on its readiness,
        // so the receive half stays idle and this actor only sends what the
        // pump hands it.
        let pump_reads = match (&self.pump_io, receiver.pump_datagrams()) {
            (Some(slot), Some(datagrams)) => {
                // Publish the pump handle before handing reads over: the
                // handoff wakes the pump immediately, and a drain that runs
                // before `slot.set` would read the empty actor queue instead
                // and leave an mpsc-backed transport without a waker.
                let _ = slot.set(Arc::clone(&datagrams));
                datagrams.hand_reads_to(Waker::from(Arc::new(super::PumpWake(self.ready.clone()))));
                true
            }
            _ => false,
        };
        if pump_reads {
            self.send_rx.shrink_if_empty();
            return self.run_pump_owned(sender, receiver).await;
        }
        Box::pin(self.run_actor_owned(sender, receiver)).await
    }

    async fn send_one(
        outbound: &str,
        diagnostics: &Diagnostics,
        budgets: Budgets,
        target_resolver: &Option<Arc<super::target::TargetResolver>>,
        sender: &dyn crate::outbound::OutboundDatagramSender,
        message: UdpQueuedSend,
    ) -> Result<(), ActorEnd> {
        let deadline = Instant::now() + budgets.send;
        let target = if let Some(resolver) = target_resolver {
            match tokio::time::timeout_at(deadline, resolver.resolve(&message.target)).await {
                Ok(Ok(target)) => target,
                Ok(Err(error)) => {
                    diagnostics.record_packet_end(
                        outbound,
                        ActorEnd::message(UdpTransportStage::Send, error),
                    );
                    return Ok(());
                }
                Err(_) => {
                    diagnostics.record_packet_end(
                        outbound,
                        ActorEnd::timed_out(UdpTransportStage::Send, budgets.send),
                    );
                    return Ok(());
                }
            }
        } else {
            message.target
        };
        match tokio::time::timeout_at(deadline, sender.send(&target, &message.payload)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) if error.is_packet_error(DatagramOperation::Send) => {
                diagnostics.record_packet_error(outbound, UdpTransportStage::Send, error);
                tokio::task::yield_now().await;
                Ok(())
            }
            Ok(Err(error)) => Err(ActorEnd::datagram(UdpTransportStage::Send, error)),
            Err(_) if sender.send_cancellation() == DatagramSendCancellation::AtomicDatagram => {
                diagnostics.record_packet_end(
                    outbound,
                    ActorEnd::timed_out(UdpTransportStage::Send, budgets.send),
                );
                Ok(())
            }
            Err(_) => Err(ActorEnd::timed_out(UdpTransportStage::Send, budgets.send)),
        }
    }

    /// Slim established loop for captured transports driven directly by the
    /// packet pump (`DIRECT`, `Shadowsocks`, `SOCKS5`, `Hysteria2`): allocates
    /// no response channel and omits the stream-coalescing and `receiver.recv`
    /// state machines from the task allocation.
    async fn run_pump_owned(
        &mut self,
        sender: Box<dyn crate::outbound::OutboundDatagramSender>,
        mut receiver: Box<dyn crate::outbound::OutboundDatagramReceiver>,
    ) -> ActorEnd {
        let Self {
            outbound,
            diagnostics,
            send_rx,
            target_resolver,
            budgets,
            ..
        } = self;
        let send_half = async {
            while let Some(message) = send_rx.recv(true).await {
                if let Err(end) = Self::send_one(
                    outbound,
                    diagnostics,
                    *budgets,
                    target_resolver,
                    sender.as_ref(),
                    message,
                )
                .await
                {
                    return end;
                }
            }
            ActorEnd::Completed
        };
        let receive_half = async {
            match receiver.ended().await {
                Ok(()) => ActorEnd::Completed,
                Err(error) => ActorEnd::datagram(UdpTransportStage::Receive, error),
            }
        };
        tokio::select! { end = send_half => end, end = receive_half => end }
    }

    async fn run_actor_owned(
        &mut self,
        sender: Box<dyn crate::outbound::OutboundDatagramSender>,
        mut receiver: Box<dyn crate::outbound::OutboundDatagramReceiver>,
    ) -> ActorEnd {
        let (response_tx, response_rx) = mpsc::channel(UDP_RESPONSE_QUEUE);
        let _ = self.responses.set(AsyncMutex::new(response_rx));
        let Self {
            outbound,
            diagnostics,
            send_rx,
            ready,
            replies,
            target_resolver,
            budgets,
            ..
        } = self;
        // One message at a time, each under its own send budget. Nothing
        // queues behind a destination that is slow to resolve: the transport
        // every real destination of one client shares carries literal
        // addresses only, which resolve without asking DNS, and a name gets a
        // transport of its own (see `AssociationKey`). What can wait here is
        // the socket, and a socket whose buffer is full is backpressure for
        // every destination of it alike.
        let coalesce_sends =
            sender.send_cancellation() == DatagramSendCancellation::MayLeavePartialFrame;
        let mut send_batch: Vec<(ConnectTarget, Vec<u8>)> = Vec::new();
        let mut resolve_errors: Vec<String> = Vec::new();
        let send_half = async {
            while let Some(message) = send_rx.recv(false).await {
                if coalesce_sends {
                    let ready_first = match target_resolver {
                        None => Some(Ok(message.target.clone())),
                        Some(resolver) => resolver.resolve_ready(&message.target),
                    };
                    match ready_first {
                        Some(Ok(resolved)) => {
                            send_batch.push((resolved, message.payload));
                            resolve_errors.clear();
                            send_rx.drain_ready_into(
                                &mut send_batch,
                                32,
                                &mut resolve_errors,
                                |target| match target_resolver {
                                    None => Some(Ok(target.clone())),
                                    Some(resolver) => resolver.resolve_ready(target),
                                },
                            );
                            for err in resolve_errors.drain(..) {
                                diagnostics.record_packet_error(
                                    outbound,
                                    UdpTransportStage::Send,
                                    DatagramError::Protocol(err),
                                );
                            }
                            let deadline = Instant::now() + budgets.send;
                            let sent =
                                tokio::time::timeout_at(deadline, sender.send_batch(&send_batch))
                                    .await;
                            // Sent or lost, the payloads are done with: the
                            // actor may wait a long while for its next message.
                            send_batch.clear();
                            match sent {
                                Ok(Ok(())) => continue,
                                Ok(Err(error))
                                    if error.is_packet_error(DatagramOperation::Send) =>
                                {
                                    diagnostics.record_packet_error(
                                        outbound,
                                        UdpTransportStage::Send,
                                        error,
                                    );
                                    tokio::task::yield_now().await;
                                    continue;
                                }
                                Ok(Err(error)) => {
                                    return ActorEnd::datagram(UdpTransportStage::Send, error)
                                }
                                Err(_) => {
                                    return ActorEnd::timed_out(
                                        UdpTransportStage::Send,
                                        budgets.send,
                                    )
                                }
                            }
                        }
                        Some(Err(err)) => {
                            diagnostics.record_packet_error(
                                outbound,
                                UdpTransportStage::Send,
                                DatagramError::Protocol(err),
                            );
                            continue;
                        }
                        None => {}
                    }
                }
                if let Err(end) = Self::send_one(
                    outbound,
                    diagnostics,
                    *budgets,
                    target_resolver,
                    sender.as_ref(),
                    message,
                )
                .await
                {
                    return end;
                }
            }
            ActorEnd::Completed
        };
        let receive_half = async {
            loop {
                let (remote, payload) = match receiver.recv().await {
                    Ok(Some(datagram)) => datagram,
                    Ok(None) => return ActorEnd::Completed,
                    Err(error) if error.is_packet_error(DatagramOperation::Receive) => {
                        diagnostics.record_packet_error(
                            outbound,
                            UdpTransportStage::Receive,
                            error,
                        );
                        tokio::task::yield_now().await;
                        continue;
                    }
                    Err(error) => return ActorEnd::datagram(UdpTransportStage::Receive, error),
                };
                let remote = replies.source(remote);
                // Parking here is the reply side's backpressure: the receive
                // half stops reading, the upstream socket's buffer fills and
                // the kernel drops at the source, which is what a UDP peer
                // should see. Its bound is the queue's datagram count.
                if response_tx.send((remote, payload)).await.is_err() {
                    return ActorEnd::Cancelled;
                }
                ready.raise();
            }
        };
        tokio::select! { end = send_half => end, end = receive_half => end }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::outbound::{DatagramFuture, OutboundDatagramReceiver, OutboundDatagramSender};

    use super::*;

    struct DropCount(Arc<AtomicUsize>);
    impl Drop for DropCount {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct BlockedSender(DropCount);
    impl OutboundDatagramSender for BlockedSender {
        fn send_cancellation(&self) -> crate::outbound::DatagramSendCancellation {
            crate::outbound::DatagramSendCancellation::MayLeavePartialFrame
        }

        fn send<'a>(&'a self, _: &'a ConnectTarget, _: &'a [u8]) -> DatagramFuture<'a, ()> {
            let _ = &self.0;
            Box::pin(std::future::pending())
        }
    }

    struct Receiver {
        _drop: DropCount,
        error: Option<String>,
    }

    struct EventReceiver(VecDeque<Result<Option<(ConnectTarget, Vec<u8>)>, DatagramError>>);
    impl OutboundDatagramReceiver for EventReceiver {
        fn recv(&mut self) -> DatagramFuture<'_, Option<(ConnectTarget, Vec<u8>)>> {
            Box::pin(async move {
                match self.0.pop_front() {
                    Some(event) => event,
                    None => std::future::pending().await,
                }
            })
        }
    }

    struct PacketErrorSender(Arc<Mutex<Vec<Vec<u8>>>>);
    impl OutboundDatagramSender for PacketErrorSender {
        fn send_cancellation(&self) -> crate::outbound::DatagramSendCancellation {
            crate::outbound::DatagramSendCancellation::AtomicDatagram
        }

        fn send<'a>(&'a self, _: &'a ConnectTarget, payload: &'a [u8]) -> DatagramFuture<'a, ()> {
            Box::pin(async move {
                let mut sent = self.0.lock().unwrap();
                sent.push(payload.to_vec());
                if sent.len() == 1 {
                    Err(DatagramError::NativeSocket(
                        io::ErrorKind::ConnectionRefused.into(),
                    ))
                } else {
                    Ok(())
                }
            })
        }
    }
    impl OutboundDatagramReceiver for Receiver {
        fn recv(&mut self) -> DatagramFuture<'_, Option<(ConnectTarget, Vec<u8>)>> {
            Box::pin(async move {
                match self.error.take() {
                    Some(message) => Err(DatagramError::Protocol(message)),
                    None => std::future::pending().await,
                }
            })
        }
    }

    fn actor() -> (
        Actor,
        super::super::SendMailboxTx,
        Arc<super::super::ResponseQueue>,
    ) {
        let (send_tx, send_rx) = super::super::send_mailbox();
        let responses = Arc::new(OnceLock::new());
        (
            Actor {
                outbound: "proxy".into(),
                diagnostics: Arc::default(),
                node_health: GroupStateTable::default(),
                policy_cancel: CancellationToken::new(),
                send_rx,
                responses: Arc::clone(&responses),
                ready: super::super::ReadySignal::detached(),
                replies: Arc::default(),
                target_resolver: None,
                _association_slot: super::super::AssociationSlot::new(
                    Arc::new(tokio::sync::Semaphore::new(1))
                        .try_acquire_owned()
                        .unwrap(),
                ),
                budgets: Budgets::default(),
                pump_io: None,
            },
            send_tx,
            responses,
        )
    }

    fn message() -> UdpQueuedSend {
        UdpQueuedSend {
            target: ConnectTarget {
                host: "192.0.2.1".into(),
                port: 443,
            },
            payload: vec![1, 2, 3],
        }
    }

    #[tokio::test]
    async fn atomic_send_timeout_drops_only_that_packet_and_keeps_real_socket_mapping() {
        struct AtomicSender {
            socket: Arc<tokio::net::UdpSocket>,
            calls: Arc<AtomicUsize>,
        }
        impl OutboundDatagramSender for AtomicSender {
            fn send_cancellation(&self) -> DatagramSendCancellation {
                DatagramSendCancellation::AtomicDatagram
            }
            fn send<'a>(
                &'a self,
                target: &'a ConnectTarget,
                payload: &'a [u8],
            ) -> DatagramFuture<'a, ()> {
                Box::pin(async move {
                    if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                        return std::future::pending().await;
                    }
                    self.socket
                        .send_to(payload, target.authority().parse::<SocketAddr>().unwrap())
                        .await
                        .map(|_| ())
                        .map_err(DatagramError::NativeSocket)
                })
            }
        }
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sender = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        sender
            .send_to(b"prime", receiver.local_addr().unwrap())
            .await
            .unwrap();
        let mut buffer = [0; 32];
        let (_, original_peer) = receiver.recv_from(&mut buffer).await.unwrap();
        let (actor, send_tx, _responses) = actor();
        let cancel = actor.policy_cancel.clone();
        let diagnostics = actor.diagnostics.clone();
        let duration = actor.budgets.send;
        let calls = Arc::new(AtomicUsize::new(0));
        let task = actor.spawn(
            crate::runtime::EpochMembership::of(&tokio_util::task::TaskTracker::new()),
            std::future::ready(Ok(OutboundDatagramTransport {
                sender: Box::new(AtomicSender {
                    socket: sender,
                    calls: calls.clone(),
                }),
                receiver: Box::new(Receiver {
                    _drop: DropCount(Arc::default()),
                    error: None,
                }),
            })),
        );
        for payload in [b"cancelled-packet".as_slice(), b"next-packet".as_slice()] {
            let mut packet = message();
            packet.target = ConnectTarget {
                host: "127.0.0.1".into(),
                port: receiver.local_addr().unwrap().port(),
            };
            packet.payload = payload.to_vec();
            assert!(send_tx.try_send(packet).is_ok());
        }
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        tokio::time::pause();
        tokio::time::advance(duration + Duration::from_millis(1)).await;
        tokio::time::resume();
        let (len, peer) = timeout(Duration::from_secs(1), receiver.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..len], b"next-packet");
        assert_eq!(peer, original_peer);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "the timed-out payload is never replayed"
        );
        assert!(!task.is_finished());
        let stats = diagnostics.snapshot();
        assert_eq!(stats.packet_errors, 1);
        assert_eq!(stats.failures, 0);
        assert!(matches!(
            stats.recent_packet_errors[0].cause,
            UdpTransportFailureCause::Timeout { .. }
        ));
        cancel.cancel();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn native_packet_errors_preserve_transport_and_never_replay_failed_payload() {
        let (actor, send_tx, received) = actor();
        let diagnostics = actor.diagnostics.clone();
        let cancel = actor.policy_cancel.clone();
        let sent = Arc::new(Mutex::new(Vec::new()));
        let task = actor.spawn(
            crate::runtime::EpochMembership::of(&tokio_util::task::TaskTracker::new()),
            std::future::ready(Ok(OutboundDatagramTransport {
                sender: Box::new(PacketErrorSender(sent.clone())),
                receiver: Box::new(EventReceiver(VecDeque::from([
                    Err(DatagramError::NativeSocket(
                        io::ErrorKind::ConnectionRefused.into(),
                    )),
                    Ok(Some((message().target, b"valid-after-icmp".to_vec()))),
                ]))),
            })),
        );
        assert!(send_tx.try_send(message()).is_ok());
        let mut second = message();
        second.payload = b"next-packet".to_vec();
        assert!(send_tx.try_send(second).is_ok());
        let (_, payload) = timeout(Duration::from_secs(1), async {
            loop {
                if let Some(rx) = received.get() {
                    return rx.lock().await.recv().await;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(payload, b"valid-after-icmp");
        timeout(Duration::from_secs(1), async {
            while sent.lock().unwrap().len() < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(!task.is_finished());
        assert_eq!(
            *sent.lock().unwrap(),
            vec![vec![1, 2, 3], b"next-packet".to_vec()]
        );
        let stats = diagnostics.snapshot();
        assert_eq!(stats.packet_errors, 2);
        assert_eq!(stats.failures, 0);
        assert!(stats.recent_packet_errors.iter().all(|event| matches!(
            &event.cause, UdpTransportFailureCause::Io { source: UdpTransportErrorSource::NativeSocket, error_kind, .. } if error_kind == "ConnectionRefused"
        )));
        cancel.cancel();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn carrier_connection_reset_is_terminal_even_when_native_reset_is_not() {
        let (actor, _send_tx, _responses) = actor();
        let diagnostics = actor.diagnostics.clone();
        let task = actor.spawn(
            crate::runtime::EpochMembership::of(&tokio_util::task::TaskTracker::new()),
            std::future::ready(Ok(OutboundDatagramTransport {
                sender: Box::new(PacketErrorSender(Arc::default())),
                receiver: Box::new(EventReceiver(VecDeque::from([Err(
                    DatagramError::Carrier(io::ErrorKind::ConnectionReset.into()),
                )]))),
            })),
        );
        task.await.unwrap();
        let stats = diagnostics.snapshot();
        assert_eq!(stats.failures, 1);
        assert_eq!(stats.packet_errors, 0);
        assert!(matches!(&stats.recent_failures[0].cause,
            UdpTransportFailureCause::Io { source: UdpTransportErrorSource::Carrier, error_kind, .. }
            if error_kind == "ConnectionReset"));
    }

    #[tokio::test]
    async fn repeated_ready_native_errors_yield_to_cancellation_and_bound_diagnostics() {
        struct FailingReceiver;
        impl OutboundDatagramReceiver for FailingReceiver {
            fn recv(&mut self) -> DatagramFuture<'_, Option<(ConnectTarget, Vec<u8>)>> {
                Box::pin(std::future::ready(Err(DatagramError::NativeSocket(
                    io::ErrorKind::NetworkUnreachable.into(),
                ))))
            }
        }
        let (actor, _send_tx, _responses) = actor();
        let diagnostics = actor.diagnostics.clone();
        let cancel = actor.policy_cancel.clone();
        let task = actor.spawn(
            crate::runtime::EpochMembership::of(&tokio_util::task::TaskTracker::new()),
            std::future::ready(Ok(OutboundDatagramTransport {
                sender: Box::new(PacketErrorSender(Arc::default())),
                receiver: Box::new(FailingReceiver),
            })),
        );
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        cancel.cancel();
        timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
        let stats = diagnostics.snapshot();
        assert!(stats.packet_errors >= 16);
        assert_eq!(stats.recent_packet_errors.len(), RECENT_FAILURES);
        assert_eq!(stats.failures, 0);
        assert_eq!(stats.cancelled, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_dial_expires_drops_future_and_closes_mailbox() {
        let (actor, send_tx, _responses) = actor();
        let diagnostics = actor.diagnostics.clone();
        let drops = Arc::new(AtomicUsize::new(0));
        let guard = DropCount(drops.clone());
        let dial_budget = actor.budgets.dial;
        assert!(send_tx.try_send(message()).is_ok());
        let task = actor.spawn(
            crate::runtime::EpochMembership::of(&tokio_util::task::TaskTracker::new()),
            async move {
                let _guard = guard;
                std::future::pending().await
            },
        );
        tokio::task::yield_now().await;
        tokio::time::advance(dial_budget).await;
        task.await.unwrap();
        assert!(send_tx.is_closed());
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        let stats = diagnostics.snapshot();
        assert_eq!(stats.failures, 1);
        assert_eq!(stats.recent_failures[0].stage, UdpTransportStage::Dial);
        assert_eq!(
            stats.recent_failures[0].cause,
            UdpTransportFailureCause::Timeout {
                duration_ms: 30_000
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_send_expires_and_drops_both_transport_halves() {
        let (actor, send_tx, _responses) = actor();
        let diagnostics = actor.diagnostics.clone();
        let send_budget = actor.budgets.send;
        let drops = Arc::new(AtomicUsize::new(0));
        let transport = OutboundDatagramTransport {
            sender: Box::new(BlockedSender(DropCount(drops.clone()))),
            receiver: Box::new(Receiver {
                _drop: DropCount(drops.clone()),
                error: None,
            }),
        };
        for _ in 0..4 {
            assert!(send_tx.try_send(message()).is_ok());
        }
        let task = actor.spawn(
            crate::runtime::EpochMembership::of(&tokio_util::task::TaskTracker::new()),
            std::future::ready(Ok(transport)),
        );
        tokio::task::yield_now().await;
        tokio::time::advance(send_budget).await;
        task.await.unwrap();
        assert!(send_tx.is_closed());
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        let stats = diagnostics.snapshot();
        assert_eq!(stats.failures, 1);
        assert_eq!(stats.recent_failures[0].stage, UdpTransportStage::Send);
        assert_eq!(
            stats.recent_failures[0].cause,
            UdpTransportFailureCause::Timeout {
                duration_ms: 10_000
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn receive_failure_keeps_stage_and_bounded_diagnostic() {
        let (actor, _send_tx, _responses) = actor();
        let diagnostics = actor.diagnostics.clone();
        let drops = Arc::new(AtomicUsize::new(0));
        let task = actor.spawn(
            crate::runtime::EpochMembership::of(&tokio_util::task::TaskTracker::new()),
            std::future::ready(Ok(OutboundDatagramTransport {
                sender: Box::new(BlockedSender(DropCount(drops.clone()))),
                receiver: Box::new(Receiver {
                    _drop: DropCount(drops.clone()),
                    error: Some("接收失败".repeat(400)),
                }),
            })),
        );
        task.await.unwrap();
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        let stats = diagnostics.snapshot();
        assert_eq!(stats.failures, 1);
        assert_eq!(stats.recent_failures[0].stage, UdpTransportStage::Receive);
        let UdpTransportFailureCause::Message { message } = &stats.recent_failures[0].cause else {
            panic!("message cause")
        };
        assert!(message.starts_with("接收失败"));
        assert!(message.len() <= MAX_ERROR_BYTES);
    }

    #[tokio::test(start_paused = true)]
    async fn receive_silence_is_not_failure_and_policy_cancellation_is_neutral() {
        let (actor, send_tx, _responses) = actor();
        let diagnostics = actor.diagnostics.clone();
        let cancel = actor.policy_cancel.clone();
        let drops = Arc::new(AtomicUsize::new(0));
        let task = actor.spawn(
            crate::runtime::EpochMembership::of(&tokio_util::task::TaskTracker::new()),
            std::future::ready(Ok(OutboundDatagramTransport {
                sender: Box::new(BlockedSender(DropCount(drops.clone()))),
                receiver: Box::new(Receiver {
                    _drop: DropCount(drops.clone()),
                    error: None,
                }),
            })),
        );
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(3600)).await;
        assert!(!task.is_finished());
        cancel.cancel();
        task.await.unwrap();
        assert!(send_tx.is_closed());
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        let stats = diagnostics.snapshot();
        assert_eq!(stats.cancelled, 1);
        assert_eq!(stats.failures, 0);
    }

    #[tokio::test]
    async fn abort_before_first_poll_records_cancellation_once() {
        let (actor, send_tx, _responses) = actor();
        let diagnostics = actor.diagnostics.clone();
        let task = actor.spawn(
            crate::runtime::EpochMembership::of(&tokio_util::task::TaskTracker::new()),
            std::future::pending(),
        );
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(send_tx.is_closed());
        let stats = diagnostics.snapshot();
        assert_eq!(stats.cancelled, 1);
        assert_eq!(stats.failures, 0);
    }

    #[tokio::test]
    async fn only_a_node_failure_at_dial_charges_the_node() {
        for (stage, charged) in [
            (OutboundStage::HopAuth, true),
            (OutboundStage::HopConnect, true),
            (OutboundStage::Target, false),
            (OutboundStage::TargetResolve, false),
            (OutboundStage::Local, false),
        ] {
            let (mut actor, _send_tx, _responses) = actor();
            let node_health = GroupStateTable::default();
            actor.node_health = node_health.clone();
            let diagnostics = actor.diagnostics.clone();
            actor
                .spawn(
                    crate::runtime::EpochMembership::of(&tokio_util::task::TaskTracker::new()),
                    std::future::ready(Err(OutboundError::new(stage, "scripted"))),
                )
                .await
                .unwrap();
            assert_eq!(
                node_health
                    .health_snapshot("proxy")
                    .map(|health| health.consecutive_failures),
                charged.then_some(1),
                "{stage:?}"
            );
            assert_eq!(
                diagnostics.snapshot().recent_failures[0].cause,
                UdpTransportFailureCause::Outbound {
                    stage,
                    message: "scripted".into()
                }
            );
        }
    }

    #[test]
    fn failure_history_is_bounded_while_counts_remain_cumulative() {
        let diagnostics = Diagnostics::default();
        for index in 0..100 {
            diagnostics.record(
                "proxy",
                ActorEnd::message(UdpTransportStage::Dial, index.to_string()),
            );
        }
        let stats = diagnostics.snapshot();
        assert_eq!(stats.failures, 100);
        assert_eq!(stats.recent_failures.len(), RECENT_FAILURES);
        assert_eq!(
            stats.recent_failures[0].cause,
            UdpTransportFailureCause::Message {
                message: "84".into()
            }
        );
    }

    #[tokio::test]
    async fn coalesce_sends_batches_resolved_targets_with_target_resolver_and_stops_at_dns_miss() {
        struct BatchRecordingSender(Arc<Mutex<Vec<Vec<(ConnectTarget, Vec<u8>)>>>>);
        impl OutboundDatagramSender for BatchRecordingSender {
            fn send_cancellation(&self) -> DatagramSendCancellation {
                DatagramSendCancellation::MayLeavePartialFrame
            }
            fn send<'a>(
                &'a self,
                target: &'a ConnectTarget,
                payload: &'a [u8],
            ) -> DatagramFuture<'a, ()> {
                Box::pin(async move {
                    self.0
                        .lock()
                        .unwrap()
                        .push(vec![(target.clone(), payload.to_vec())]);
                    Ok(())
                })
            }
            fn send_batch<'a>(
                &'a self,
                datagrams: &'a [(ConnectTarget, Vec<u8>)],
            ) -> DatagramFuture<'a, ()> {
                Box::pin(async move {
                    self.0.lock().unwrap().push(datagrams.to_vec());
                    Ok(())
                })
            }
        }

        let mut profile = crate::test_support::self_test_profile();
        profile.dns.use_system_hosts = false;
        profile.dns.hosts = vec![crate::dns::config::DnsHost {
            pattern: "localhost".parse().unwrap(),
            addresses: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
        }];
        let runtime = NativeCoreRuntime::compile(&profile);
        let resolver = Arc::new(super::super::target::TargetResolver::new(
            runtime.clone(),
            false,
            "proxy",
        ));
        let (mut actor, send_tx, _responses) = actor();
        actor.target_resolver = Some(resolver);
        let cancel = actor.policy_cancel.clone();
        let batches = Arc::new(Mutex::new(Vec::new()));

        for (host, payload) in [
            ("192.0.2.1", b"b1".as_slice()),
            ("192.0.2.2", b"b2".as_slice()),
            ("192.0.2.3", b"b3".as_slice()),
            ("localhost", b"miss".as_slice()),
            ("192.0.2.4", b"b4".as_slice()),
            ("192.0.2.5", b"b5".as_slice()),
        ] {
            assert!(send_tx
                .try_send(UdpQueuedSend {
                    target: ConnectTarget {
                        host: host.into(),
                        port: 443,
                    },
                    payload: payload.to_vec(),
                })
                .is_ok());
        }

        let task = actor.spawn(
            crate::runtime::EpochMembership::of(&tokio_util::task::TaskTracker::new()),
            std::future::ready(Ok(OutboundDatagramTransport {
                sender: Box::new(BatchRecordingSender(Arc::clone(&batches))),
                receiver: Box::new(Receiver {
                    _drop: DropCount(Arc::default()),
                    error: None,
                }),
            })),
        );

        timeout(Duration::from_secs(2), async {
            while batches.lock().unwrap().iter().map(Vec::len).sum::<usize>() < 6 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        let recorded = batches.lock().unwrap().clone();
        assert_eq!(
            recorded.len(),
            3,
            "expected [batch(3), single(localhost), batch(2)], got {recorded:?}"
        );
        assert_eq!(recorded[0].len(), 3);
        assert_eq!(recorded[0][0].1, b"b1");
        assert_eq!(recorded[0][1].1, b"b2");
        assert_eq!(recorded[0][2].1, b"b3");
        assert_eq!(recorded[1].len(), 1);
        assert_eq!(
            recorded[1][0].0,
            ConnectTarget {
                host: "127.0.0.1".into(),
                port: 443,
            }
        );
        assert_eq!(recorded[1][0].1, b"miss");
        assert_eq!(recorded[2].len(), 2);
        assert_eq!(recorded[2][0].1, b"b4");
        assert_eq!(recorded[2][1].1, b"b5");

        cancel.cancel();
        task.await.unwrap();
    }
}
