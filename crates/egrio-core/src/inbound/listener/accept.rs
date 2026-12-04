//! The accept loop of one listener generation: admits each connection under
//! the session limit and the listener's scope, runs its inbound handshake
//! while the client's owner lookup runs, and drives the session through
//! dispatch.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{timeout, Duration, Instant};

use super::binding::{BindingChange, ListenerBinding};
use super::compose::InboundStrategy;
use super::state::{
    mark_failed, mark_listener_error, mark_session_accepted, mark_session_cancelled,
    mark_session_finished, mark_session_rejected, CoreSessionManagerInner,
};
use super::wait_for_shutdown;
use crate::attribution::{ClientOwner, FlowKey, FlowProtocol, OwnerLookup};
use crate::device::NativeCoreDevice;
use crate::inbound::acceptor::InboundSession;
use crate::inbound::dispatch::{
    prepare_session, run_session, InboundSessionError, PreparedSession,
};
use crate::runtime::NativeCoreRuntime;
use crate::status::{now_unix, NativeCoreState};

/// How long a freshly accepted connection has to finish its inbound
/// handshake before the listener drops it. This bounds a slow-loris on a
/// public port — a peer that connects and then stalls mid-handshake would
/// otherwise park an accept task and hold its session permit indefinitely.
/// It wraps only the handshake: the relay that follows a completed handshake
/// is unbounded, as a live tunnel must be. Every acceptor (SOCKS5, HTTP
/// CONNECT, Shadowsocks) defers its handshake-read timeout to this one
/// listener-level wrap rather than arming its own. The one exception is the
/// Hysteria2 acceptor: it serves its own QUIC endpoint, so no connection of
/// its own ever passes through here and it arms this budget itself, per
/// proxied stream.
pub(crate) const INBOUND_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// Tighter pre-authentication handshake budget for credential-gated listeners
/// so slow-loris TCP/TLS/WS/gRPC peers turn over their pre-auth slots quickly.
pub(crate) const AUTH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Two-stage concurrency budgets for one listener: pre-handshake attempts,
/// REALITY camouflage relays, and carrier-level HTTP/2 connections are bounded
/// independently of authenticated user sessions so unauthenticated floods
/// cannot starve legitimate users or hammer a camouflage target.
#[derive(Clone)]
pub(crate) struct ListenerQuotas {
    pub(crate) pre_auth: Arc<Semaphore>,
    pub(crate) authenticated: Arc<Semaphore>,
    #[cfg(feature = "server")]
    pub(crate) camouflage: Arc<Semaphore>,
    #[cfg(feature = "server")]
    pub(crate) h2_connections: Arc<Semaphore>,
}

impl ListenerQuotas {
    pub(crate) fn new(
        pre_auth: usize,
        authenticated: Arc<Semaphore>,
        #[cfg(feature = "server")] camouflage: usize,
        #[cfg(feature = "server")] h2_connections: usize,
    ) -> Self {
        Self {
            pre_auth: Arc::new(Semaphore::new(pre_auth.max(1))),
            authenticated,
            #[cfg(feature = "server")]
            camouflage: Arc::new(Semaphore::new(camouflage)),
            #[cfg(feature = "server")]
            h2_connections: Arc::new(Semaphore::new(h2_connections.max(1))),
        }
    }
}

/// TCP keepalive on every accepted connection: the first probe after this
/// long without traffic, then one every [`INBOUND_KEEPALIVE_INTERVAL`] until
/// the client answers or the OS gives up. Without it a half-open inbound
/// connection never errors: when a client disappears without a FIN -- a phone
/// that loses its network, a NAT that drops the mapping -- and the upstream
/// is quiet too, neither socket reports anything, and the session sits in
/// Established for the whole hour of the relay's idle budget holding a
/// registry row, a listener permit and two sockets. The egress side's
/// keepalive cannot stand in for it: it only proves the *upstream* is alive.
/// The ledger does not flag such a session either, because bytes did come
/// down once.
const INBOUND_KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
const INBOUND_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// Nagle off, send-buffer ceiling raised where the OS needs it (Windows
/// `afd.sys`), keepalive on. The relay forwards small, latency-sensitive
/// control frames back to the client -- an HTTP/2 WINDOW_UPDATE the upstream
/// sends during an upload -- and Nagle holding them against the client's
/// delayed ACK stalls the tunnel, collapsing upload throughput; on Windows,
/// raising `SO_SNDBUF` above `afd.sys`'s 64 KiB default prevents every 64 KiB
/// relay download chunk from stalling in `WSAEWOULDBLOCK`. All options are
/// best effort, as on the egress side: a socket that refuses an option still
/// relays.
pub(crate) fn prepare_inbound_socket(client: &TcpStream) {
    let _ = client.set_nodelay(true);
    let socket = socket2::SockRef::from(client);
    if let Some(size) = crate::egress::tcp_send_buffer() {
        let _ = socket.set_send_buffer_size(size as usize);
    }
    let _ = socket.set_tcp_keepalive(
        &socket2::TcpKeepalive::new()
            .with_time(INBOUND_KEEPALIVE_IDLE)
            .with_interval(INBOUND_KEEPALIVE_INTERVAL),
    );
}

/// The pause before the next `accept` after one that failed for anything but
/// the connection it was about to return: the first is this long, and each
/// further failure in a row doubles it up to [`ACCEPT_PAUSE_MAX`]. Out of
/// descriptors is the usual reason, and accepting again at once only spins
/// until a session ends and gives one back.
const ACCEPT_PAUSE_MIN: Duration = Duration::from_millis(10);
const ACCEPT_PAUSE_MAX: Duration = Duration::from_secs(1);

/// Whether a failed `accept` lost only the connection it was about to return,
/// so the next can be taken at once: the client reset or aborted it while it
/// waited in the queue (POSIX `ECONNABORTED`; Winsock's `accept` reports
/// `WSAECONNRESET` for a connection "terminated by the remote peer prior to
/// accepting the call"), or the call was interrupted.
pub(crate) fn lost_one_connection(error: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        error.kind(),
        ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionRefused
            | ErrorKind::Interrupted
            | ErrorKind::WouldBlock
    )
}

/// When the listener may accept again after a failure that was not one
/// connection's. No `accept` error ends the listener: the socket is the
/// listener's own and stays valid, and every error the call reports is about
/// what was arriving or what the process ran out of. Out of descriptors
/// (`EMFILE`, `ENFILE`) or buffers (`ENOBUFS`, `ENOMEM`) passes when a session
/// ends (the connection that met it stays queued on Linux and is closed by
/// XNU); Linux also returns the pending network error of the new connection
/// here and asks that it be retried like `EAGAIN` (accept(2), "Error
/// handling"). Ending on any of these took the whole listener generation down
/// with it -- on a desktop the system proxy then points at a closed port until
/// someone turns it off and on, and on a public port whoever can open
/// connections can stop the service for good.
#[derive(Default)]
pub(crate) struct AcceptPause {
    until: Option<Instant>,
    pause: Duration,
}

impl AcceptPause {
    pub(crate) async fn wait(&self) {
        if let Some(after) = self.until {
            tokio::time::sleep_until(after).await;
        }
    }

    pub(crate) fn failed(&mut self) {
        self.pause = (self.pause * 2).clamp(ACCEPT_PAUSE_MIN, ACCEPT_PAUSE_MAX);
        self.until = Some(Instant::now() + self.pause);
    }

    pub(crate) fn accepted(&mut self) {
        *self = Self::default();
    }
}

pub(super) async fn run_listener(
    inner: Arc<Mutex<CoreSessionManagerInner>>,
    generation: u64,
    listener: TcpListener,
    device: NativeCoreDevice,
    quotas: ListenerQuotas,
    mut shutdown_rx: watch::Receiver<bool>,
    strategy: InboundStrategy,
    fallback: Option<crate::ListenerFallback>,
    port_fallback: bool,
    mut binding_changes: Option<mpsc::Receiver<BindingChange>>,
) {
    let mut binding = match ListenerBinding::new(listener, fallback, port_fallback) {
        Ok(binding) => binding,
        Err(error) => {
            mark_failed(
                &inner,
                generation,
                format!("failed to inspect listener: {error}"),
            );
            return;
        }
    };
    let requires_auth = strategy.requires_auth();
    let mut sessions = JoinSet::new();
    let mut accept_pause = AcceptPause::default();
    loop {
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                break;
            }
            change = async {
                match binding_changes.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                let Some(change) = change else {
                    binding_changes = None;
                    continue;
                };
                let requested_addr = change.address;
                let result = tokio::select! {
                    biased;
                    _ = wait_for_shutdown(&mut shutdown_rx) => break,
                    result = binding.rebind(requested_addr) => result,
                };
                if let Ok(report) = &result {
                    let mut state = inner.lock().expect("native core manager mutex");
                    if state.generation == generation && state.status.state == NativeCoreState::Running {
                        state.status.listen_addr = report.effective_addr.map(|address| address.to_string());
                        if let Some(first) = state.inbound.listeners.first_mut() {
                            if let Some(effective) = report.effective_addr {
                                first.listen_addr = effective;
                                first.requested_addr = requested_addr;
                            }
                            first.fallback = report.fallback.clone();
                        }
                        state.status.listener_fallback = report.fallback.clone();
                        state.binding_cleanup = binding.pending_cleanup();
                        state.status.last_error = report.error.clone();
                        state.status.updated_at_unix = now_unix();
                    }
                }
                let _ = change.reply.send(result);
            }
            // A session that ended is joined here; its account is settled
            // by the session itself (`ActiveSessionAccount`).
            Some(_) = sessions.join_next(), if !sessions.is_empty() => {}
            accepted = async {
                // Sessions that end meanwhile are still joined above, which
                // is what gives descriptors back.
                accept_pause.wait().await;
                match binding.listener.as_ref() {
                    Some(listener) => listener.accept().await,
                    None => std::future::pending().await,
                }
            } => {
                match accepted {
                    Ok((client, peer)) => {
                        accept_pause.accepted();
                        if !binding.accepts(peer) {
                            mark_session_rejected(&inner, generation, "listener only permits loopback clients");
                            continue;
                        }
                        prepare_inbound_socket(&client);
                        let remote_scope = binding.session_scope(peer);
                        let scope_cancel = remote_scope.as_ref().map(|(cancel, _)| cancel.clone());
                        if requires_auth {
                            let Ok(pre_auth_permit) = Arc::clone(&quotas.pre_auth).try_acquire_owned() else {
                                continue;
                            };
                            let owner = local_client_owner(&device, &client, peer);
                            let future = run_authenticated_inbound(
                                client,
                                owner,
                                pre_auth_permit,
                                quotas.clone(),
                                device.clone(),
                                inner.clone(),
                                generation,
                                strategy.clone(),
                                scope_cancel,
                                shutdown_rx.clone(),
                            );
                            if let Some((_, tracker)) = remote_scope {
                                sessions.spawn(tracker.track_future(future));
                            } else {
                                sessions.spawn(future);
                            }
                        } else {
                            let Some(session_permit) =
                                acquire_session_permit(&inner, generation, &quotas.authenticated)
                            else {
                                continue;
                            };
                            let account = ActiveSessionAccount::open(inner.clone(), generation);
                            let owner = local_client_owner(&device, &client, peer);
                            let strategy = strategy.clone();
                            let mut session_shutdown_rx = shutdown_rx.clone();
                            let future = device.tracked_session(move |runtime| {
                                let setup = inbound_session_setup(client, owner, runtime, strategy);
                                async move {
                                    let _session_permit = session_permit;
                                    tokio::select! {
                                        biased;
                                        _ = async {
                                            match scope_cancel {
                                                Some(cancel) => cancel.cancelled().await,
                                                None => std::future::pending().await,
                                            }
                                        } => {}
                                        result = run_session(setup) => account.finish(result),
                                        _ = wait_for_shutdown(&mut session_shutdown_rx) => {}
                                    }
                                }
                            });
                            if let Some((_, tracker)) = remote_scope {
                                sessions.spawn(tracker.track_future(future));
                            } else {
                                sessions.spawn(future);
                            }
                        }
                    }
                    Err(error) if lost_one_connection(&error) => {}
                    Err(error) => {
                        mark_listener_error(&inner, generation, "accept", &error);
                        accept_pause.failed();
                    }
                }
            }
        }
    }
    drop(binding);
    while sessions.join_next().await.is_some() {}
}

enum AuthHandshakeOutcome {
    Rejected,
    #[cfg(feature = "server")]
    Camouflage(
        crate::tls::reality_server::CamouflageRelay,
        OwnedSemaphorePermit,
    ),
    Authenticated {
        prepared: Result<PreparedSession, InboundSessionError>,
        session_permit: OwnedSemaphorePermit,
    },
}

/// One session's place among `active_sessions`, from the moment it is
/// counted in. A session that ran to its end leaves through
/// [`ActiveSessionAccount::finish`] with its result; one that is dropped
/// before -- cancelled with its listener, its scope or its user -- only
/// leaves the count, and one whose task panicked is counted as failed.
pub(crate) struct ActiveSessionAccount {
    inner: Arc<Mutex<CoreSessionManagerInner>>,
    generation: u64,
    open: bool,
}

impl ActiveSessionAccount {
    pub(crate) fn open(inner: Arc<Mutex<CoreSessionManagerInner>>, generation: u64) -> Self {
        mark_session_accepted(&inner, generation);
        Self {
            inner,
            generation,
            open: true,
        }
    }

    pub(crate) fn finish(
        mut self,
        result: Result<crate::inbound::dispatch::InboundSessionOutcome, InboundSessionError>,
    ) {
        self.open = false;
        mark_session_finished(&self.inner, self.generation, result);
    }
}

impl Drop for ActiveSessionAccount {
    fn drop(&mut self) {
        if !self.open {
            return;
        }
        if std::thread::panicking() {
            mark_session_finished(
                &self.inner,
                self.generation,
                Err(InboundSessionError::Handshake(
                    "native core session task panicked".into(),
                )),
            );
        } else {
            mark_session_cancelled(&self.inner, self.generation);
        }
    }
}

/// Two-stage pipeline for credential-gated stream listeners:
/// 1. Runs TLS/REALITY/WS + protocol credential verification under
///    `pre_auth_permit` and [`AUTH_HANDSHAKE_TIMEOUT`], without touching
///    `quotas.authenticated` or pinning `RuntimeSnapshot`.
/// 2. Routes unauthenticated REALITY probes into `quotas.camouflage` (dropping
///    immediately when full) and upgrades authenticated sessions to
///    `quotas.authenticated` before entering `tracked_session`.
#[allow(clippy::too_many_arguments)]
async fn run_authenticated_inbound(
    client: TcpStream,
    owner: Option<OwnerLookup>,
    pre_auth_permit: OwnedSemaphorePermit,
    quotas: ListenerQuotas,
    device: NativeCoreDevice,
    inner: Arc<Mutex<CoreSessionManagerInner>>,
    generation: u64,
    strategy: InboundStrategy,
    scope_cancel: Option<tokio_util::sync::CancellationToken>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let setup_device = device.clone();
    let setup_inner = Arc::clone(&inner);
    let setup_scope = scope_cancel.clone();
    let mut setup_shutdown = shutdown_rx.clone();
    let stage_one = Box::pin(async move {
        let source = client.peer_addr().ok();
        let admission_cancel = setup_device.admission_cancellation();
        let handshake = async {
            timeout(AUTH_HANDSHAKE_TIMEOUT, strategy.accept(client))
                .await
                .map_err(|_| "inbound handshake timed out".to_string())?
        };
        let resolve_owner = setup_device.routes_by_process();
        let (owner, late_owner) = match owner {
            Some(owner) if !resolve_owner => (None, Some(owner)),
            owner => (owner, None),
        };
        let owner_fut = async {
            Ok::<_, String>(match owner {
                Some(owner) => owner.resolve().await,
                None => None,
            })
        };
        let accepted = tokio::select! {
            biased;
            _ = async {
                match &setup_scope {
                    Some(cancel) => cancel.cancelled().await,
                    None => std::future::pending().await,
                }
            } => return AuthHandshakeOutcome::Rejected,
            _ = wait_for_shutdown(&mut setup_shutdown) => return AuthHandshakeOutcome::Rejected,
            _ = admission_cancel.cancelled() => return AuthHandshakeOutcome::Rejected,
            result = async { tokio::try_join!(handshake, owner_fut) } => match result {
                Ok(pair) => pair,
                Err(_) => return AuthHandshakeOutcome::Rejected,
            },
        };
        // Handshake completed: release pre-auth slot before either camouflage
        // relay or authenticated session dispatch.
        drop(pre_auth_permit);

        let (mut session, process) = accepted;
        #[cfg(feature = "server")]
        if let InboundSession::Camouflage(relay) = session {
            return match Arc::clone(&quotas.camouflage).try_acquire_owned() {
                Ok(permit) => AuthHandshakeOutcome::Camouflage(relay, permit),
                Err(_) => AuthHandshakeOutcome::Rejected,
            };
        }
        if let InboundSession::Stream(stream) = &mut session {
            stream.process = match late_owner {
                Some(lookup) => ClientOwner::Pending(lookup),
                None => ClientOwner::Known(process),
            };
        }
        let Some(session_permit) =
            acquire_session_permit(&setup_inner, generation, &quotas.authenticated)
        else {
            if let InboundSession::Stream(mut stream) = session {
                if !stream.replies.admission_refused.is_empty() {
                    let _ = tokio::io::AsyncWriteExt::write_all(
                        &mut stream.io,
                        &stream.replies.admission_refused,
                    )
                    .await;
                }
            }
            return AuthHandshakeOutcome::Rejected;
        };
        let prepared = setup_device
            .tracked_session(move |runtime| prepare_session(runtime, source, session))
            .await;
        AuthHandshakeOutcome::Authenticated {
            prepared,
            session_permit,
        }
    });

    match stage_one.await {
        AuthHandshakeOutcome::Rejected => {}
        #[cfg(feature = "server")]
        AuthHandshakeOutcome::Camouflage(relay, _camouflage_permit) => {
            let egress = device.egress();
            tokio::select! {
                biased;
                _ = async {
                    match scope_cancel {
                        Some(cancel) => cancel.cancelled().await,
                        None => std::future::pending().await,
                    }
                } => {}
                _ = wait_for_shutdown(&mut shutdown_rx) => {}
                () = relay.run(&egress) => {}
            }
        }
        AuthHandshakeOutcome::Authenticated {
            prepared,
            session_permit,
        } => {
            let _session_permit = session_permit;
            let account = ActiveSessionAccount::open(inner, generation);
            let relay_fut = run_session(Box::pin(async move { prepared }));
            tokio::select! {
                biased;
                _ = async {
                    match scope_cancel {
                        Some(cancel) => cancel.cancelled().await,
                        None => std::future::pending().await,
                    }
                } => {}
                result = relay_fut => account.finish(result),
                _ = wait_for_shutdown(&mut shutdown_rx) => {}
            }
        }
    }
}

/// Starts the owner lookup of a loopback client's socket, keyed as the client
/// sees it: from its own address to the listener address it dialed. A
/// remote client has no local owner.
fn local_client_owner(
    device: &NativeCoreDevice,
    client: &TcpStream,
    peer: SocketAddr,
) -> Option<OwnerLookup> {
    let source_ip = peer.ip().to_canonical();
    if !source_ip.is_loopback() {
        return None;
    }
    let listener = client.local_addr().ok()?;
    // The routing waits on the answer only while a rule reads the process.
    device.request_owner(
        FlowKey {
            protocol: FlowProtocol::Tcp,
            source_ip,
            source_port: peer.port(),
            destination_ip: listener.ip().to_canonical(),
            destination_port: listener.port(),
        },
        device.routes_by_process(),
    )
}

/// The setup of one accepted connection, in the allocation that ends with it
/// (`inbound/dispatch.rs`): its inbound handshake under
/// [`INBOUND_HANDSHAKE_TIMEOUT`] while the client's owner lookup runs, then
/// the dispatch pipeline's setup of the resulting session. Only the
/// handshake is bounded — the relay that follows a completed handshake is a
/// live tunnel and must not be cut short. The lookup is bounded by the
/// attribution budget from accept, and an unknown owner routes like the TUN.
fn inbound_session_setup(
    client: TcpStream,
    owner: Option<OwnerLookup>,
    runtime: NativeCoreRuntime,
    strategy: InboundStrategy,
) -> Pin<Box<impl Future<Output = Result<PreparedSession, InboundSessionError>> + Send>> {
    Box::pin(async move {
        let source = client.peer_addr().ok();
        let admission_cancel = runtime.connection_cancellation();
        let handshake = async {
            timeout(INBOUND_HANDSHAKE_TIMEOUT, strategy.accept(client))
                .await
                .map_err(|_| InboundSessionError::Handshake("inbound handshake timed out".into()))?
                .map_err(InboundSessionError::Handshake)
        };
        // The lookup is waited for beside the handshake only while a rule
        // reads the process; otherwise the session goes on and takes the
        // owner later.
        let (owner, late_owner) = match owner {
            Some(owner) if !runtime.routes_by_process() => (None, Some(owner)),
            owner => (owner, None),
        };
        let owner = async {
            Ok::<_, InboundSessionError>(match owner {
                Some(owner) => owner.resolve().await,
                None => None,
            })
        };
        let (mut session, process) = tokio::select! {
            biased;
            _ = admission_cancel.cancelled() => return Err(InboundSessionError::Cancelled),
            result = async { tokio::try_join!(handshake, owner) } => result?,
        };
        if let InboundSession::Stream(stream) = &mut session {
            stream.process = match late_owner {
                Some(lookup) => ClientOwner::Pending(lookup),
                None => ClientOwner::Known(process),
            };
        }
        prepare_session(runtime, source, session).await
    })
}

pub(crate) fn acquire_session_permit(
    inner: &Arc<Mutex<CoreSessionManagerInner>>,
    generation: u64,
    session_limit: &Arc<Semaphore>,
) -> Option<OwnedSemaphorePermit> {
    match Arc::clone(session_limit).try_acquire_owned() {
        Ok(permit) => Some(permit),
        Err(_) => {
            mark_session_rejected(
                inner,
                generation,
                "native core active session limit reached",
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A client that disappears without a FIN has to be found by the socket,
    /// not waited out by the relay's hour.
    #[tokio::test]
    async fn an_accepted_socket_carries_keepalive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let address = listener.local_addr().expect("listener address");
        let client = TcpStream::connect(address).await.expect("client");
        let (accepted, _) = listener.accept().await.expect("accept");

        prepare_inbound_socket(&accepted);

        let socket = socket2::SockRef::from(&accepted);
        assert!(socket.keepalive().expect("keepalive flag"));
        assert!(accepted.nodelay().expect("nodelay flag"));
        #[cfg(windows)]
        assert!(
            socket.send_buffer_size().expect("send buffer size") >= 4 * 1024 * 1024,
            "Windows accepted socket must raise afd.sys SO_SNDBUF quota"
        );
        drop(client);
    }

    #[test]
    fn an_accept_that_lost_its_connection_is_not_waited_out() {
        use std::io::{Error, ErrorKind};
        for kind in [
            ErrorKind::ConnectionAborted,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionRefused,
            ErrorKind::Interrupted,
            ErrorKind::WouldBlock,
        ] {
            assert!(lost_one_connection(&Error::from(kind)), "{kind:?}");
        }
        // Out of descriptors, and an error the platform does not explain.
        #[cfg(unix)]
        assert!(!lost_one_connection(&Error::from_raw_os_error(
            libc::EMFILE
        )));
        assert!(!lost_one_connection(&Error::from(ErrorKind::Other)));
    }

    /// Failures in a row wait longer each time up to the bound, and one
    /// accepted connection starts over.
    #[tokio::test(start_paused = true)]
    async fn the_pause_doubles_to_its_bound_and_ends_with_an_accept() {
        let mut pause = AcceptPause::default();
        assert!(pause.until.is_none());
        let mut waits = Vec::new();
        for _ in 0..9 {
            pause.failed();
            waits.push(pause.until.unwrap() - Instant::now());
        }
        assert_eq!(waits[0], ACCEPT_PAUSE_MIN);
        assert_eq!(waits[1], ACCEPT_PAUSE_MIN * 2);
        assert!(waits.windows(2).all(|pair| pair[0] <= pair[1]));
        assert_eq!(waits[8], ACCEPT_PAUSE_MAX);
        pause.accepted();
        assert!(pause.until.is_none());
        pause.failed();
        assert_eq!(pause.until.unwrap() - Instant::now(), ACCEPT_PAUSE_MIN);
    }
}
