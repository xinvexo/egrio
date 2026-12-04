//! The Hysteria2 server half: the mirror of the
//! `hysteria2` connector. Hysteria2's transport is a QUIC connection that
//! multiplexes many proxied-TCP streams (and, later, UDP flows), so — unlike a
//! byte-stream protocol — the "acceptor" is not an [`InboundAcceptor`]: it is a
//! QUIC connection server that authenticates once over HTTP/3 and then drives
//! one dispatch pipeline per accepted bidirectional stream.
//!
//! Auth and raw streams coexist on one connection by riding quinn's separate
//! accept queues: HTTP/3's control/QPACK streams are unidirectional and stay
//! with the h3 layer, while Hysteria2's proxied-TCP streams are the
//! bidirectional ones this module takes with `accept_bi` — the exact mirror of
//! how the in-tree client keeps its h3 driver alive alongside raw `open_bi`.
//!
//! Server-only (behind the `server` feature): it terminates TLS with the
//! certificate subsystem, which a client build never links.

use std::borrow::Cow;
use std::fmt;
use std::io::{self, Write as _};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::Duration;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{digest, SHA256};
use bytes::{BufMut, Bytes, BytesMut};
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Connection, Endpoint, IdleTimeout, RecvStream, VarInt};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::codec::{
    get_varint, parse_strict_bandwidth_bps, put_varint, random_padding, send_udp_message,
    Hysteria2UdpMessage, Hysteria2UdpSessionDefraggers, UdpSendError, AUTH_OK_STATUS,
    HYSTERIA2_CONNECTION_RECEIVE_WINDOW, HYSTERIA2_QUEUED_DATAGRAMS, HYSTERIA2_SEND_WINDOW,
    HYSTERIA2_STREAM_RECEIVE_WINDOW, HYSTERIA2_TCP_REQUEST_FRAME_TYPE, MAX_DATAGRAM_FRAME_SIZE,
    MAX_MESSAGE_LENGTH, MAX_PADDING_LENGTH, TCP_PADDING_MAX, TCP_PADDING_MIN,
};
use super::congestion::{RateControlFactory, SendRate};
use super::salamander::{validate_salamander_psk, SalamanderSocket};
use super::turns::{SendTurns, TurnSend};
use crate::attribution::ClientOwner;
use crate::inbound::acceptor::{
    AcceptedDatagramFace, AcceptedStream, InboundDatagram, InboundDatagramReceiver,
    InboundDatagramResponder, InboundFuture, InboundReplyPlan,
};
use crate::inbound::dispatch::{dispatch_accepted_datagrams, prepare_accepted_stream, run_stream};
use crate::inbound::listener::Hysteria2ServerOptions;
#[cfg(not(test))]
use crate::inbound::listener::INBOUND_HANDSHAKE_TIMEOUT;
use crate::prefixed::PrefixedStream;
use crate::runtime::NativeCoreRuntime;
use crate::target::{literal_socket_addr, parse_connect_authority, ConnectTarget};
use crate::NativeCoreDevice;

/// QUIC idle timeout for a served connection (the client keep-alives well
/// inside it).
const HYSTERIA2_SERVER_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Whole-connection auth budget: a peer that opens QUIC but never completes the
/// HTTP/3 auth request is dropped here instead of pinning an accept task.
const HYSTERIA2_AUTH_TIMEOUT: Duration = Duration::from_secs(10);
/// What a connection may send on its streams, in all, before it has
/// authenticated: an allowance, not a window. quinn buffers what a peer sends
/// whether or not the application has accepted the stream, so what an attempt
/// is granted is what it can park on the host, and a public port must not let
/// that be a tunnel's window apiece. A window would not hold it to this
/// either: a window is given back as its bytes are read, and before auth the
/// HTTP/3 layer reads -- keeping a frame until it has the length the frame's
/// header declares, with no size checked until then -- so the layer above
/// quinn would grow at the peer's rate for as long as the auth budget ran.
/// The handshake therefore grants this much and [`grant_no_more`] sees that
/// reading it returns nothing; an attempt holds at most this between quinn
/// and the HTTP/3 layer, beside its datagram queue. The auth exchange is one
/// HTTP/3 request with no body, so this is a hundred times what it needs;
/// the tunnel's window ([`HYSTERIA2_CONNECTION_RECEIVE_WINDOW`]) is granted
/// the moment the credential matches.
const HYSTERIA2_UNAUTHENTICATED_RECEIVE_ALLOWANCE: u32 = 256 * 1024;
/// Proxied-TCP streams one connection may have open at once. Each one is a
/// client TCP connection, and a client multiplexes every flow it proxies onto
/// a single QUIC connection, so this has to cover what one client can hold at
/// once -- a captured client's engine allows a thousand flows. Below that a
/// busy client's stream opens would wait on QUIC flow control; above it one
/// connection could park more tasks than any client can use. Quinn's default
/// is a hundred, which is a throttle, not a bound. What a parked stream costs
/// is bounded by the request budget and the connection's receive window.
const HYSTERIA2_MAX_PROXIED_STREAMS: u32 = 1024;
/// Authenticated QUIC client connections one inbound serves concurrently.
/// Separated from [`HYSTERIA2_MAX_PRE_AUTH`] and [`HYSTERIA2_MAX_REFUSED_LINGER`]
/// so unauthenticated QUIC handshakes and 404 masquerade linger connections
/// can never starve or lock out legitimate users.
const HYSTERIA2_MAX_CONNECTIONS: usize = 256;
/// Concurrent unauthenticated QUIC + HTTP/3 auth handshakes in flight on one
/// Hysteria2 endpoint; released the instant `authenticate` returns.
const HYSTERIA2_MAX_PRE_AUTH: usize = 256;
/// Maximum rejected 404 masquerade connections lingering concurrently. When
/// a credential-probing flood exceeds this ring, the oldest lingering 404
/// closes cleanly with `H3_NO_ERROR` to make room for the newest one.
const HYSTERIA2_MAX_REFUSED_LINGER: usize = 64;
/// How long an admitted attempt has to finish its QUIC handshake before the
/// inbound takes its place back. A client is one round trip away, so this is
/// really the budget for an attempt that stops there -- and a refused dial
/// leaves one behind: a client's dial arrives as more than one Initial
/// packet, and refusing the first statelessly leaves the endpoint no state
/// for the rest, so the next packet of the same dial becomes an attempt of
/// its own. If a place frees in between, that attempt is admitted with no
/// client left to finish it, and without a budget it would hold the place
/// for the whole idle timeout. Tests shrink it, because what it bounds is
/// only visible once it runs out.
#[cfg(not(test))]
const HYSTERIA2_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(test)]
const HYSTERIA2_HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(500);
/// The budget one proxied stream's request frame gets. It is the listener's
/// handshake budget: these streams never pass that wrap, so they carry it
/// here. Tests shrink it, because what it bounds is only visible once it runs
/// out.
#[cfg(not(test))]
const HYSTERIA2_TCP_REQUEST_TIMEOUT: Duration = INBOUND_HANDSHAKE_TIMEOUT;
#[cfg(test)]
const HYSTERIA2_TCP_REQUEST_TIMEOUT: Duration = Duration::from_millis(250);
/// How long an attempt whose credential was refused keeps its place after
/// its answer. It is the idle timeout, counted from the answer instead of
/// from the peer's last packet: a peer that goes quiet leaves on the idle
/// timeout anyway, and one that keeps the connection alive would never reach
/// it, so as many of them as the inbound has places would hold every place
/// with a ping apiece. Tests shrink it, because what it bounds is only
/// visible once it runs out.
#[cfg(not(test))]
const HYSTERIA2_REFUSED_LINGER: Duration = HYSTERIA2_SERVER_IDLE_TIMEOUT;
#[cfg(test)]
const HYSTERIA2_REFUSED_LINGER: Duration = Duration::from_millis(500);
/// HTTP/3's "no error" (RFC 9114 section 8.1): the connection is closed and
/// there is nothing to signal.
const H3_NO_ERROR: VarInt = VarInt::from_u32(0x100);

const DUMMY_HYSTERIA2_SECRET: &[u8] = b"egrio-hysteria2-constant-time-dummy-secret";

fn sha256_credential(secret: &[u8]) -> [u8; 32] {
    digest(&SHA256, secret)
        .as_ref()
        .try_into()
        .expect("SHA-256 digest is 32 bytes")
}

struct Hysteria2UserEntry {
    user: Arc<str>,
    auth_sha256: [u8; 32],
    cancel: CancellationToken,
}

/// The static user table the Hysteria2 acceptor authenticates against: each
/// user's credential is pre-hashed with `SHA-256` and matched in constant time
/// across all entries.
pub(crate) struct Hysteria2UserTable {
    users: Vec<Hysteria2UserEntry>,
    dummy_sha256: [u8; 32],
}

impl Hysteria2UserTable {
    pub(crate) fn new() -> Self {
        Self {
            users: Vec::new(),
            dummy_sha256: sha256_credential(DUMMY_HYSTERIA2_SECRET),
        }
    }

    /// The table of a listener's configured users, which name at least one.
    pub(crate) fn from_users(entries: &[(String, String)]) -> Result<Self, String> {
        if entries.is_empty() {
            return Err("Hysteria2 inbound requires at least one user".into());
        }
        entries.iter().try_fold(Self::new(), |table, (name, auth)| {
            table.with_user(name.as_str(), auth)
        })
    }

    /// Adds a pre-shared user. An empty name or credential, control
    /// characters in either, a name the table already has and a credential
    /// another user of it has (it would stand for the two of them) are
    /// refused.
    pub(crate) fn with_user(
        mut self,
        name: impl Into<Arc<str>>,
        auth: &str,
    ) -> Result<Self, String> {
        let user: Arc<str> = name.into();
        if user.is_empty() {
            return Err("Hysteria2 username must not be empty".into());
        }
        if auth.is_empty() {
            return Err(format!(
                "Hysteria2 credential for user '{user}' must not be empty"
            ));
        }
        if user.chars().any(char::is_control) || auth.chars().any(char::is_control) {
            return Err(format!(
                "Hysteria2 credentials for user '{user}' must not contain control characters"
            ));
        }
        let auth_sha256 = sha256_credential(auth.as_bytes());
        if self
            .users
            .iter()
            .any(|entry| entry.user.as_ref() == user.as_ref())
        {
            return Err(format!("duplicate Hysteria2 user '{user}'"));
        }
        if self
            .users
            .iter()
            .any(|entry| verify_slices_are_equal(&entry.auth_sha256, &auth_sha256).is_ok())
        {
            return Err(format!(
                "duplicate Hysteria2 credential configured for user '{user}'"
            ));
        }
        self.users.push(Hysteria2UserEntry {
            user,
            auth_sha256,
            cancel: CancellationToken::new(),
        });
        Ok(self)
    }

    /// The table that replaces `self` when the listener's users change to
    /// `entries`, and the tokens of the users it no longer has under the name
    /// and credential they had, for the caller to cancel once it is in place.
    fn reload_from(
        &self,
        entries: &[(String, String)],
    ) -> Result<(Self, Vec<CancellationToken>), String> {
        let mut next = Self::from_users(entries)?;
        let mut revoked = Vec::new();
        for old in &self.users {
            let kept = next.users.iter_mut().find(|kept| {
                kept.user == old.user
                    && verify_slices_are_equal(&kept.auth_sha256, &old.auth_sha256).is_ok()
            });
            match kept {
                // The sessions of a user that stays go on under its token.
                Some(kept) => kept.cancel = old.cancel.clone(),
                None => revoked.push(old.cancel.clone()),
            }
        }
        Ok((next, revoked))
    }

    /// Returns the authenticated user whose precomputed `SHA-256` credential
    /// digest matches `presented` in constant time without short-circuiting.
    #[cfg(test)]
    fn authenticate(&self, presented: &str) -> Option<Arc<str>> {
        self.authenticate_with_cancel(presented)
            .map(|(user, _)| user)
    }

    fn authenticate_with_cancel(&self, presented: &str) -> Option<(Arc<str>, CancellationToken)> {
        let candidate = sha256_credential(presented.as_bytes());
        if presented.is_empty() {
            let _ = verify_slices_are_equal(&self.dummy_sha256, &candidate);
            for entry in &self.users {
                let _ = verify_slices_are_equal(&entry.auth_sha256, &candidate);
            }
            return None;
        }
        if self.users.is_empty() {
            let _ = verify_slices_are_equal(&self.dummy_sha256, &candidate);
            return None;
        }
        let mut matched: Option<usize> = None;
        for (idx, entry) in self.users.iter().enumerate() {
            if verify_slices_are_equal(&entry.auth_sha256, &candidate).is_ok() {
                matched = Some(idx);
            }
        }
        matched.map(|idx| {
            let entry = &self.users[idx];
            (Arc::clone(&entry.user), entry.cancel.clone())
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Hysteria2BandwidthPolicy {
    up_bps: u64,
    down_bps: u64,
    ignore_client_bandwidth: bool,
}

impl Hysteria2BandwidthPolicy {
    pub(crate) fn from_options(options: &Hysteria2ServerOptions) -> Result<Self, String> {
        let up_bps = parse_strict_bandwidth_bps("up", options.up.as_deref())?;
        let down_bps = parse_strict_bandwidth_bps("down", options.down.as_deref())?;
        Ok(Self {
            up_bps,
            down_bps,
            ignore_client_bandwidth: options.ignore_client_bandwidth,
        })
    }

    fn cc_rx_header_value(self) -> String {
        if self.ignore_client_bandwidth {
            "auto".into()
        } else {
            self.down_bps.to_string()
        }
    }

    /// Returns `(agreed_brutal_bps, cap_bps)` for server egress pacing:
    /// `cap_bps` always preserves `up_bps` when non-zero so operator hard caps
    /// bound wire retransmissions and BBR/Policer alike.
    fn negotiate_server_send(self, client_rx_bps: u64) -> (u64, Option<u64>) {
        let cap_bps = (self.up_bps > 0).then_some(self.up_bps);
        if !self.ignore_client_bandwidth && client_rx_bps > 0 {
            let agreed = match cap_bps {
                Some(cap) => cap.min(client_rx_bps),
                None => client_rx_bps,
            };
            (agreed, cap_bps)
        } else {
            (0, cap_bps)
        }
    }
}

/// Bounded FIFO ring of rejected Hysteria2 HTTP/3 connections lingering to
/// flush their 404 masquerade response. When full, admitting a new rejected
/// probe signals the oldest lingering connection to close cleanly with
/// `H3_NO_ERROR` so active probing neither truncates responses immediately nor
/// accumulates unbounded state.
struct RefusedLingerPool {
    cap: usize,
    entries: StdMutex<std::collections::VecDeque<(u64, tokio_util::sync::CancellationToken)>>,
    next_id: AtomicU64,
}

impl RefusedLingerPool {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            entries: StdMutex::new(std::collections::VecDeque::new()),
            next_id: AtomicU64::new(1),
        }
    }

    fn admit(&self) -> Option<(u64, tokio_util::sync::CancellationToken)> {
        if self.cap == 0 {
            return None;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let token = tokio_util::sync::CancellationToken::new();
        let mut evicted = Vec::new();
        {
            let mut entries = self.entries.lock().expect("Hysteria2 refused linger ring");
            while entries.len() >= self.cap {
                if let Some((_, oldest)) = entries.pop_front() {
                    evicted.push(oldest);
                }
            }
            entries.push_back((id, token.clone()));
        }
        for oldest in evicted {
            oldest.cancel();
        }
        Some((id, token))
    }

    fn remove(&self, id: u64) {
        let mut entries = self.entries.lock().expect("Hysteria2 refused linger ring");
        if let Some(pos) = entries.iter().position(|(entry_id, _)| *entry_id == id) {
            entries.remove(pos);
        }
    }
}

/// One Hysteria2 QUIC/H3 inbound: a server config, its user table, optional
/// Salamander UDP obfuscator and bandwidth limits, and the count of connections
/// that reached auth but presented no valid credential.
pub(crate) struct Hysteria2Acceptor {
    server_config: quinn::ServerConfig,
    users: Arc<arc_swap::ArcSwap<Hysteria2UserTable>>,
    obfs: Option<Arc<[u8]>>,
    bandwidth: Arc<arc_swap::ArcSwap<Hysteria2BandwidthPolicy>>,
    auth_failures: Arc<AtomicU64>,
    max_connections: usize,
    max_pre_auth: usize,
    max_refused_linger: usize,
}

impl Hysteria2Acceptor {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn new(
        tls: Arc<rustls::ServerConfig>,
        users: Hysteria2UserTable,
    ) -> Result<Self, String> {
        Self::with_options(tls, users, &Hysteria2ServerOptions::default())
    }

    pub(crate) fn with_options(
        tls: Arc<rustls::ServerConfig>,
        users: Hysteria2UserTable,
        options: &Hysteria2ServerOptions,
    ) -> Result<Self, String> {
        let obfs = match options.obfs_password.as_deref() {
            Some(psk) => Some(validate_salamander_psk(psk)?),
            None => None,
        };
        let bandwidth = Hysteria2BandwidthPolicy::from_options(options)?;
        let quic_crypto = QuicServerConfig::try_from(tls)
            .map_err(|error| format!("failed to build Hysteria2 QUIC server config: {error}"))?;
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
        server_config.transport_config(Arc::new(transport_config(None)));
        Ok(Self {
            server_config,
            users: Arc::new(arc_swap::ArcSwap::from_pointee(users)),
            obfs,
            bandwidth: Arc::new(arc_swap::ArcSwap::from_pointee(bandwidth)),
            auth_failures: Arc::new(AtomicU64::new(0)),
            max_connections: HYSTERIA2_MAX_CONNECTIONS,
            max_pre_auth: HYSTERIA2_MAX_PRE_AUTH,
            max_refused_linger: HYSTERIA2_MAX_REFUSED_LINGER,
        })
    }

    pub(crate) fn prepare_reload(
        &self,
        users: &[(String, String)],
        options: &Hysteria2ServerOptions,
    ) -> Result<
        (
            Hysteria2UserTable,
            Hysteria2BandwidthPolicy,
            Vec<CancellationToken>,
        ),
        String,
    > {
        let next_obfs = match options.obfs_password.as_deref() {
            Some(psk) => Some(validate_salamander_psk(psk)?),
            None => None,
        };
        if next_obfs.as_deref() != self.obfs.as_deref() {
            return Err(
                "changing Hysteria2 Salamander obfuscation requires a server restart".into(),
            );
        }
        let bandwidth = Hysteria2BandwidthPolicy::from_options(options)?;
        let current = self.users.load();
        let (table, revoked) = current.reload_from(users)?;
        Ok((table, bandwidth, revoked))
    }

    pub(crate) fn reload_users_and_bandwidth(
        &self,
        users: Hysteria2UserTable,
        bandwidth: Hysteria2BandwidthPolicy,
    ) {
        self.users.store(Arc::new(users));
        self.bandwidth.store(Arc::new(bandwidth));
    }

    pub(crate) fn with_capacities(
        mut self,
        max_connections: usize,
        max_pre_auth: usize,
        max_refused_linger: usize,
    ) -> Self {
        self.max_connections = max_connections.max(1);
        self.max_pre_auth = max_pre_auth.max(1);
        self.max_refused_linger = max_refused_linger;
        self
    }

    /// The same acceptor serving at most `connections` authenticated clients at
    /// once, for a test that fills it.
    #[cfg(test)]
    pub(crate) fn serving_at_most(mut self, connections: usize) -> Self {
        self.max_connections = connections;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_linger_cap(mut self, linger: usize) -> Self {
        self.max_refused_linger = linger;
        self
    }

    /// A shared handle to the auth-failure counter — connections that
    /// authenticated over HTTP/3 with no matching credential. A composing
    /// listener surfaces it on its control surface without holding the whole
    /// acceptor, so a host can alarm on credential probing.
    pub(crate) fn auth_failures_handle(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.auth_failures)
    }

    /// Binds a QUIC server endpoint for this acceptor at `addr`.
    pub(crate) fn bind(&self, addr: std::net::SocketAddr) -> Result<Endpoint, String> {
        let failed = |error: io::Error| format!("failed to bind Hysteria2 QUIC endpoint: {error}");
        let socket = std::net::UdpSocket::bind(addr).map_err(failed)?;
        crate::egress::size_udp_socket_buffers(socket2::SockRef::from(&socket))?;
        match &self.obfs {
            Some(psk) => {
                let abstract_socket = SalamanderSocket::wrap_server_socket(socket, Arc::clone(psk))
                    .map_err(failed)?;
                Endpoint::new_with_abstract_socket(
                    quinn::EndpointConfig::default(),
                    Some(self.server_config.clone()),
                    abstract_socket,
                    Arc::new(quinn::TokioRuntime),
                )
                .map_err(failed)
            }
            None => Endpoint::new(
                quinn::EndpointConfig::default(),
                Some(self.server_config.clone()),
                socket,
                Arc::new(quinn::TokioRuntime),
            )
            .map_err(failed),
        }
    }

    /// Accepts connections until `endpoint` closes, isolating pre-auth QUIC/H3
    /// handshakes and 404 masquerade lingers from authenticated client quotas.
    pub(crate) async fn serve(&self, endpoint: Endpoint, device: NativeCoreDevice) {
        let pre_auth_slots = Arc::new(tokio::sync::Semaphore::new(self.max_pre_auth.max(1)));
        let auth_slots = Arc::new(tokio::sync::Semaphore::new(self.max_connections));
        let linger_pool = Arc::new(RefusedLingerPool::new(self.max_refused_linger));
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
                incoming = endpoint.accept() => {
                    let Some(incoming) = incoming else {
                        break;
                    };
                    while connections.try_join_next().is_some() {}
                    if auth_slots.available_permits() == 0 {
                        incoming.refuse();
                        continue;
                    }
                    let Ok(pre_auth_permit) = Arc::clone(&pre_auth_slots).try_acquire_owned() else {
                        incoming.refuse();
                        continue;
                    };
                    let send_rate = Arc::new(SendRate::default());
                    let mut conn_config = self.server_config.clone();
                    conn_config
                        .transport_config(Arc::new(transport_config(Some(&send_rate))));
                    let Ok(connecting) = incoming.accept_with(Arc::new(conn_config)) else {
                        continue;
                    };
                    let users = self.users.load_full();
                    let auth_failures = Arc::clone(&self.auth_failures);
                    let auth_slots = Arc::clone(&auth_slots);
                    let linger_pool = Arc::clone(&linger_pool);
                    let conn_device = device.clone();
                    let bandwidth = **self.bandwidth.load();
                    connections.spawn(async move {
                        let admission_cancel = conn_device.admission_cancellation();
                        let handshake = timeout(HYSTERIA2_HANDSHAKE_TIMEOUT, connecting);
                        let connection = tokio::select! {
                            biased;
                            _ = admission_cancel.cancelled() => return,
                            handshaken = handshake => match handshaken {
                                Ok(Ok(connection)) => connection,
                                Ok(Err(_)) | Err(_) => return,
                            },
                        };
                        grant_no_more(&connection);
                        let authentication = tokio::select! {
                            biased;
                            _ = admission_cancel.cancelled() => {
                                connection.close(VarInt::from_u32(0), b"runtime switched");
                                return;
                            }
                            result = timeout(
                                HYSTERIA2_AUTH_TIMEOUT,
                                authenticate(&connection, &users, bandwidth),
                            ) => result,
                        };
                        // Pre-auth handshake finished: release the handshake
                        // permit immediately regardless of auth outcome.
                        drop(pre_auth_permit);

                        match authentication {
                            Ok(Ok(Some(AuthOutcome::Authenticated {
                                user,
                                user_cancel,
                                client_rx_bps,
                                keepalive,
                            }))) => {
                                let Ok(auth_permit) = auth_slots.try_acquire_owned() else {
                                    connection.close(
                                        VarInt::from_u32(0),
                                        b"connection limit reached",
                                    );
                                    drop(keepalive);
                                    return;
                                };
                                serve_authenticated_connection(
                                    connection,
                                    user,
                                    user_cancel,
                                    client_rx_bps,
                                    keepalive,
                                    bandwidth,
                                    send_rate,
                                    auth_permit,
                                    conn_device,
                                )
                                .await;
                            }
                            Ok(Ok(Some(AuthOutcome::Rejected { keepalive }))) => {
                                auth_failures.fetch_add(1, Ordering::Relaxed);
                                if let Some((linger_id, evict_token)) = linger_pool.admit() {
                                    tokio::select! {
                                        biased;
                                        _ = admission_cancel.cancelled() => {
                                            connection.close(VarInt::from_u32(0), b"runtime switched");
                                        }
                                        _ = evict_token.cancelled() => {
                                            connection.close(H3_NO_ERROR, b"");
                                        }
                                        _ = connection.closed() => {}
                                        _ = tokio::time::sleep(HYSTERIA2_REFUSED_LINGER) => {
                                            connection.close(H3_NO_ERROR, b"");
                                        }
                                    }
                                    linger_pool.remove(linger_id);
                                } else {
                                    connection.close(H3_NO_ERROR, b"");
                                }
                                drop(keepalive);
                            }
                            Ok(Ok(None)) => {
                                auth_failures.fetch_add(1, Ordering::Relaxed);
                            }
                            Ok(Err(_)) | Err(_) => {}
                        }
                    });
                }
            }
        }
        while connections.join_next().await.is_some() {}
        endpoint.wait_idle().await;
    }
}

impl fmt::Debug for Hysteria2Acceptor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Hysteria2Acceptor")
            .field("users", &self.users.load().users.len())
            .finish_non_exhaustive()
    }
}

fn transport_config(send_rate: Option<&Arc<SendRate>>) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        IdleTimeout::try_from(HYSTERIA2_SERVER_IDLE_TIMEOUT).expect("valid idle timeout"),
    ));
    transport.stream_receive_window(VarInt::from_u32(HYSTERIA2_STREAM_RECEIVE_WINDOW));
    transport.receive_window(VarInt::from_u32(
        HYSTERIA2_UNAUTHENTICATED_RECEIVE_ALLOWANCE,
    ));
    transport.send_window(HYSTERIA2_SEND_WINDOW);
    if let Some(rate) = send_rate {
        transport
            .congestion_controller_factory(Arc::new(RateControlFactory::new(Arc::clone(rate))));
    }
    transport
        .datagram_receive_buffer_size(Some(MAX_DATAGRAM_FRAME_SIZE * HYSTERIA2_QUEUED_DATAGRAMS));
    transport.datagram_send_buffer_size(MAX_DATAGRAM_FRAME_SIZE * HYSTERIA2_QUEUED_DATAGRAMS);
    transport.max_concurrent_bidi_streams(VarInt::from_u32(HYSTERIA2_MAX_PROXIED_STREAMS));
    transport
}

/// Makes what the handshake granted `connection` all it is granted until
/// its window is raised again. When a connection's window shrinks, quinn
/// returns no credit for as many bytes read as it shrank by; shrunk to
/// nothing, that is every byte the grant lets the peer send.
fn grant_no_more(connection: &Connection) {
    connection.set_receive_window(VarInt::from_u32(0));
}

/// Keeps the authenticated connection's HTTP/3 control streams open for its
/// lifetime: dropping the h3 connection would FIN the critical control stream
/// (RFC 9114 §6.2.1) and tear the QUIC connection down under the proxied
/// streams. We never call `accept` on it again, so it does not compete for the
/// bidirectional streams `serve_connection` relays.
struct H3Keepalive {
    _connection: h3::server::Connection<h3_quinn::Connection, Bytes>,
}

#[allow(clippy::too_many_arguments)]
async fn serve_authenticated_connection(
    connection: Connection,
    user: Arc<str>,
    user_cancel: CancellationToken,
    client_rx_bps: u64,
    h3_keepalive: H3Keepalive,
    bandwidth: Hysteria2BandwidthPolicy,
    send_rate: Arc<SendRate>,
    _auth_permit: tokio::sync::OwnedSemaphorePermit,
    device: NativeCoreDevice,
) {
    let device_cancel = device.session_cancellation();
    // A user's connection now, so it gets a user's window: the peer is told
    // by MAX_DATA, which goes out before any proxied stream is accepted.
    connection.set_receive_window(VarInt::from_u32(HYSTERIA2_CONNECTION_RECEIVE_WINDOW));
    let (agreed_brutal, cap_bps) = bandwidth.negotiate_server_send(client_rx_bps);
    let turns = SendTurns::paced(&connection, send_rate, agreed_brutal, cap_bps);

    // This connection's UDP flows: one datagram face pumps them all through
    // the UDP dispatcher for the connection's lifetime without pinning a
    // `RuntimeSnapshot`. It ends when the connection closes, `device.close()`
    // runs, or the user's credential is revoked on reload.
    let mut tasks = JoinSet::new();
    {
        let connection = connection.clone();
        let user = Arc::clone(&user);
        let turns = Arc::clone(&turns);
        let face_device = device.clone();
        let face_user_cancel = user_cancel.clone();
        tasks.spawn(async move {
            let client_addr = connection.remote_address();
            let face = AcceptedDatagramFace {
                inbound: "hysteria2",
                user: Some(user),
                receiver: Box::new(Hysteria2DatagramReceiver {
                    connection: connection.clone(),
                    defraggers: Hysteria2UdpSessionDefraggers::default(),
                }),
                responder: Box::new(Hysteria2DatagramResponder {
                    connection,
                    next_packet_id: AtomicU16::new(0),
                    turns,
                }),
                idle: None,
            };
            let _ = dispatch_accepted_datagrams(
                &face_device,
                Some(client_addr),
                Some(face_user_cancel),
                face,
            )
            .await;
        });
    }

    // Each proxied-TCP request is one bidirectional QUIC stream; read
    // `connection.remote_address()` dynamically per stream so QUIC path
    // migration updates source-IP rules and connection telemetry.
    loop {
        tokio::select! {
            biased;
            _ = device_cancel.cancelled() => break,
            _ = user_cancel.cancelled() => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            accepted = connection.accept_bi() => {
                let (send, recv) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let source = connection.remote_address();
                let send = turns.stream(send);
                let user = Arc::clone(&user);
                let stream_user_cancel = user_cancel.clone();
                let stream_device = device.clone();
                tasks.spawn(stream_device.tracked_session(move |stream_rt| {
                    serve_tcp_stream(send, recv, user, stream_user_cancel, source, stream_rt)
                }));
            }
        }
    }
    connection.close(VarInt::from_u32(0), b"connection ended");
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    drop(h3_keepalive);
}

/// The outcome of the HTTP/3 auth exchange for a connection that sent a
/// request: a valid credential (proceed to relay) or a rejected one (the
/// masquerade response has already been written). Both carry the keepalive
/// holding the connection's HTTP/3 control streams open — on the reject path so
/// the masquerade flushes exactly as an ordinary web server's response would.
enum AuthOutcome {
    Authenticated {
        user: Arc<str>,
        user_cancel: CancellationToken,
        client_rx_bps: u64,
        keepalive: H3Keepalive,
    },
    Rejected {
        keepalive: H3Keepalive,
    },
}

/// Runs the HTTP/3 auth exchange: read the one request and match its
/// `Hysteria-Auth` header against the user table. A match answers 233 with
/// `Hysteria-UDP: true` and `Hysteria-CC-RX` (`"auto"` when
/// `ignore_client_bandwidth` is set, else `<down_bps>`), while recording the
/// client's reported `Hysteria-CC-RX` receive rate; a miss answers as an
/// ordinary HTTP/3 web server (`404 page not found`) with no `Hysteria-*`
/// header.
async fn authenticate(
    connection: &Connection,
    users: &Hysteria2UserTable,
    bandwidth: Hysteria2BandwidthPolicy,
) -> Result<Option<AuthOutcome>, String> {
    let mut h3_connection =
        h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(connection.clone()))
            .await
            .map_err(|error| format!("hysteria2 HTTP/3 setup failed: {error}"))?;
    let resolver = match h3_connection
        .accept()
        .await
        .map_err(|error| format!("hysteria2 HTTP/3 accept failed: {error}"))?
    {
        Some(resolver) => resolver,
        None => return Ok(None),
    };
    let (request, mut stream) = resolver
        .resolve_request()
        .await
        .map_err(|error| format!("hysteria2 HTTP/3 request failed: {error}"))?;

    let is_auth_endpoint =
        request.method() == http::Method::POST && request.uri().path() == "/auth";
    let presented = request
        .headers()
        .get("Hysteria-Auth")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let client_rx_bps = request
        .headers()
        .get("Hysteria-CC-RX")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(0);

    let authenticated = if is_auth_endpoint {
        users.authenticate_with_cancel(presented)
    } else {
        None
    };

    match authenticated {
        Some((user, user_cancel)) => {
            let cc_rx = bandwidth.cc_rx_header_value();
            let response = http::Response::builder()
                .status(AUTH_OK_STATUS)
                .header("Hysteria-UDP", "true")
                .header("Hysteria-CC-RX", cc_rx)
                .body(())
                .map_err(|error| format!("hysteria2 auth response build failed: {error}"))?;
            stream
                .send_response(response)
                .await
                .map_err(|error| format!("hysteria2 auth response send failed: {error}"))?;
            stream
                .finish()
                .await
                .map_err(|error| format!("hysteria2 auth response finish failed: {error}"))?;
            Ok(Some(AuthOutcome::Authenticated {
                user,
                user_cancel,
                client_rx_bps,
                keepalive: H3Keepalive {
                    _connection: h3_connection,
                },
            }))
        }
        None => {
            let (response, body) = masquerade_rejection_response()?;
            stream
                .send_response(response)
                .await
                .map_err(|error| format!("hysteria2 masquerade response send failed: {error}"))?;
            stream
                .send_data(body)
                .await
                .map_err(|error| format!("hysteria2 masquerade body send failed: {error}"))?;
            stream
                .finish()
                .await
                .map_err(|error| format!("hysteria2 masquerade response finish failed: {error}"))?;
            Ok(Some(AuthOutcome::Rejected {
                keepalive: H3Keepalive {
                    _connection: h3_connection,
                },
            }))
        }
    }
}

/// The auth-failure masquerade: the ordinary-web-server response the reference
/// hysteria2 server returns by default on a bad/absent credential — Go's
/// `http.NotFound`, i.e. `net/http`'s `Error` (apernet/hysteria
/// `core/server/server.go` -> default `masqHandler`): a 404 with a `text/plain`
/// body, the `nosniff` guard, and — the point — no `Hysteria-*` header, so the
/// failure path is indistinguishable from a plain HTTP/3 site. Returns the
/// response head and its body; h3 sends them in separate calls.
fn masquerade_rejection_response() -> Result<(http::Response<()>, Bytes), String> {
    let body = Bytes::from_static(b"404 page not found\n");
    let response = http::Response::builder()
        .status(http::StatusCode::NOT_FOUND)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header("x-content-type-options", "nosniff")
        .header(http::header::CONTENT_LENGTH, body.len().to_string())
        .body(())
        .map_err(|error| format!("hysteria2 masquerade response build failed: {error}"))?;
    Ok((response, body))
}

/// One proxied TCP stream, end to end: its request frame, the pipeline's
/// setup and the relay. Only the `ok = true` response frame is built for the
/// happy path; the failure response frame is encoded on demand only when the
/// setup actually rejects or fails to dial the stream.
fn serve_tcp_stream(
    send: TurnSend,
    mut recv: RecvStream,
    user: Arc<str>,
    user_cancel: CancellationToken,
    source: SocketAddr,
    runtime: NativeCoreRuntime,
) -> impl std::future::Future<Output = ()> + Send {
    run_stream(Box::pin(async move {
        let (address, leftover) =
            timeout(HYSTERIA2_TCP_REQUEST_TIMEOUT, read_tcp_request(&mut recv))
                .await
                .ok()?
                .ok()?;
        let target = parse_connect_authority(&address).ok()?;
        let unreplied = Arc::new(StdMutex::new(None));
        let accepted = AcceptedStream {
            inbound: "hysteria2",
            user: Some(user),
            process: ClientOwner::Known(None),
            target,
            io: Box::new(Hysteria2ServerStream::new(
                send,
                recv,
                leftover,
                Arc::clone(&unreplied),
            )),
            replies: InboundReplyPlan {
                success: Cow::Owned(encode_tcp_response(true)),
                admission_refused: Cow::Borrowed(&[]),
                route_rejected: Cow::Borrowed(&[]),
                outbound_unavailable: Cow::Borrowed(&[]),
                dial_failed: Cow::Borrowed(&[]),
            },
            reset: None,
        }
        .with_user_cancel(user_cancel);
        match prepare_accepted_stream(runtime, Some(source), accepted).await {
            Ok(prepared) => {
                let established = prepared.established();
                if established.is_none() {
                    send_failure_tcp_response(&unreplied).await;
                }
                established
            }
            Err(error) => {
                if !matches!(error.cause, crate::tcp_flow::TcpFlowFailure::Cancelled) {
                    send_failure_tcp_response(&unreplied).await;
                }
                None
            }
        }
    }))
}

async fn send_failure_tcp_response(unreplied: &StdMutex<Option<TurnSend>>) {
    let send = unreplied.lock().expect("Hysteria2 unreplied send").take();
    if let Some(mut send) = send {
        let frame = encode_tcp_response(false);
        let _ = timeout(HYSTERIA2_TCP_REQUEST_TIMEOUT, send.write_all(&frame)).await;
    }
}

/// Reads the proxied-TCP request frame off the QUIC stream, returning the
/// target authority and any relay bytes that trailed it (fast-open payload).
async fn read_tcp_request(recv: &mut RecvStream) -> Result<(String, Vec<u8>), String> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 512];
    loop {
        match parse_tcp_request(&buffer) {
            TcpRequestParse::Done { address, consumed } => {
                return Ok((address, buffer[consumed..].to_vec()));
            }
            TcpRequestParse::Invalid => {
                return Err("hysteria2: malformed TCP request frame".into());
            }
            TcpRequestParse::NeedMore => {
                match recv
                    .read(&mut chunk)
                    .await
                    .map_err(|error| format!("hysteria2 TCP request read failed: {error}"))?
                {
                    Some(0) | None => {
                        return Err("hysteria2: stream closed before the TCP request".into());
                    }
                    Some(read) => buffer.extend_from_slice(&chunk[..read]),
                }
            }
        }
    }
}

enum TcpRequestParse {
    NeedMore,
    Done { address: String, consumed: usize },
    Invalid,
}

/// Parses a proxied-TCP request frame (mirror of the connector's
/// `encode_tcp_request`): `varint(0x401) varint(len) address varint(len)
/// padding`.
fn parse_tcp_request(buffer: &[u8]) -> TcpRequestParse {
    let Some((frame_type, mut cursor)) = get_varint(buffer) else {
        return TcpRequestParse::NeedMore;
    };
    if frame_type != HYSTERIA2_TCP_REQUEST_FRAME_TYPE {
        return TcpRequestParse::Invalid;
    }

    let Some((address_length, used)) = buffer.get(cursor..).and_then(get_varint) else {
        return TcpRequestParse::NeedMore;
    };
    if address_length > MAX_MESSAGE_LENGTH {
        return TcpRequestParse::Invalid;
    }
    cursor += used;
    let address_end = cursor + address_length as usize;
    if buffer.len() < address_end {
        return TcpRequestParse::NeedMore;
    }
    let Ok(address) = std::str::from_utf8(&buffer[cursor..address_end]) else {
        return TcpRequestParse::Invalid;
    };
    let address = address.to_string();
    cursor = address_end;

    let Some((padding_length, used)) = buffer.get(cursor..).and_then(get_varint) else {
        return TcpRequestParse::NeedMore;
    };
    if padding_length > MAX_PADDING_LENGTH {
        return TcpRequestParse::Invalid;
    }
    cursor += used + padding_length as usize;
    if buffer.len() < cursor {
        return TcpRequestParse::NeedMore;
    }
    TcpRequestParse::Done {
        address,
        consumed: cursor,
    }
}

/// Encodes the proxied-TCP response the client strips before relay: a status
/// byte (0 = accepted), an empty message, and random padding.
fn encode_tcp_response(ok: bool) -> Vec<u8> {
    let padding = random_padding(TCP_PADDING_MIN, TCP_PADDING_MAX);
    let mut response = BytesMut::with_capacity(8 + padding.len());
    response.put_u8(u8::from(!ok));
    put_varint(&mut response, 0);
    put_varint(&mut response, padding.len() as u64);
    response.put_slice(&padding);
    response.to_vec()
}

/// Yields one deframed inbound datagram per authenticated connection: read a
/// QUIC datagram, reassemble it, and present `(live remote_address, session_id,
/// target, payload)`. An undecodable datagram is skipped (UDP loss semantics);
/// a closed connection ends the face.
struct Hysteria2DatagramReceiver {
    connection: Connection,
    defraggers: Hysteria2UdpSessionDefraggers,
}

impl InboundDatagramReceiver for Hysteria2DatagramReceiver {
    fn next(&mut self) -> InboundFuture<'_, Option<InboundDatagram>> {
        Box::pin(async move {
            loop {
                let datagram = match self.connection.read_datagram().await {
                    Ok(datagram) => datagram,
                    Err(_) => return Ok(None),
                };
                let Some(message) = Hysteria2UdpMessage::parse(datagram) else {
                    continue;
                };
                let Some(message) = self.defraggers.feed(message) else {
                    continue;
                };
                let Ok(target) = parse_connect_authority(&message.addr) else {
                    continue;
                };
                return Ok(Some(InboundDatagram {
                    source: Some(self.connection.remote_address()),
                    sub_session: Some(message.session_id),
                    target,
                    payload: Vec::from(message.data),
                }));
            }
        })
    }
}

/// Formats `target` (`host:port` or `[ipv6]:port`) onto a 64-byte stack buffer
/// without heap allocation whenever it fits (every IPv4, IPv6, scoped IPv6, and
/// short domain), falling back to [`ConnectTarget::authority`] only for long
/// domain names.
fn with_formatted_target<R>(target: &ConnectTarget, f: impl FnOnce(&str) -> R) -> R {
    let mut text = [0_u8; 64];
    let mut cursor = io::Cursor::new(&mut text[..]);
    let wrote_stack = if let Some(addr) = literal_socket_addr(&target.host, target.port) {
        write!(cursor, "{addr}").is_ok()
    } else if target.host.contains(':') {
        write!(cursor, "[{}]:{}", target.host, target.port).is_ok()
    } else {
        write!(cursor, "{}:{}", target.host, target.port).is_ok()
    };
    if wrote_stack {
        let len = cursor.position() as usize;
        if let Ok(formatted) = std::str::from_utf8(&text[..len]) {
            return f(formatted);
        }
    }
    let fallback = target.authority();
    f(&fallback)
}

/// Frames relay responses back onto the QUIC connection for the flows their
/// `source` addresses name, sharing the connection's FIFO token queue with TCP
/// streams and dropping oversized single packets without terminating the
/// connection's UDP forwarding task.
struct Hysteria2DatagramResponder {
    connection: Connection,
    next_packet_id: AtomicU16,
    turns: Arc<SendTurns>,
}

impl Hysteria2DatagramResponder {
    fn send_one(
        &self,
        session_id: u32,
        from: &ConnectTarget,
        payload: &[u8],
    ) -> Result<usize, String> {
        let packet_id = self.next_packet_id.fetch_add(1, Ordering::Relaxed);
        let outcome = with_formatted_target(from, |authority| {
            send_udp_message(&self.connection, session_id, packet_id, authority, payload)
        });
        match outcome {
            Ok(encoded_bytes) => Ok(encoded_bytes),
            // A single oversized or unencodable UDP datagram is dropped alone
            // instead of tearing down the connection's shared UDP face.
            Err(UdpSendError::PacketTooLarge(_)) => Ok(0),
            Err(UdpSendError::ConnectionClosed(error)) => Err(error),
        }
    }
}

impl InboundDatagramResponder for Hysteria2DatagramResponder {
    fn respond<'a>(
        &'a self,
        _source: SocketAddr,
        sub_session: Option<u32>,
        from: &'a ConnectTarget,
        payload: &'a [u8],
    ) -> InboundFuture<'a, ()> {
        Box::pin(async move {
            let session_id = sub_session.unwrap_or(0);
            if !self.turns.is_paced() {
                self.send_one(session_id, from, payload)?;
                return Ok(());
            }
            let mut turn = self.turns.datagram_turn();
            let _ = turn.wait().await;
            let encoded_bytes = self.send_one(session_id, from, payload)?;
            turn.wrote(encoded_bytes);
            Ok(())
        })
    }

    fn respond_batch<'a>(
        &'a self,
        responses: &'a [crate::udp::UdpFaceResponse],
    ) -> InboundFuture<'a, ()> {
        Box::pin(async move {
            if responses.is_empty() {
                return Ok(());
            }
            if !self.turns.is_paced() {
                for response in responses {
                    self.send_one(
                        response.sub_session.unwrap_or(0),
                        &response.source_endpoint,
                        &response.payload,
                    )?;
                }
                return Ok(());
            }

            let mut turn = self.turns.datagram_turn();
            let mut idx = 0;
            while idx < responses.len() {
                let max_slice = turn.wait().await;
                let mut slice_bytes = 0_usize;
                while idx < responses.len() && (slice_bytes == 0 || slice_bytes < max_slice) {
                    let response = &responses[idx];
                    idx += 1;
                    let sent = self.send_one(
                        response.sub_session.unwrap_or(0),
                        &response.source_endpoint,
                        &response.payload,
                    )?;
                    slice_bytes = slice_bytes.saturating_add(sent);
                }
                turn.wrote(slice_bytes);
            }
            Ok(())
        })
    }
}

/// The proxied byte stream a Hysteria2 bi-stream carries: relay reads drain the
/// fast-open prefix through [`PrefixedStream`] (freeing the buffer once read),
/// then the QUIC recv stream; relay writes go to [`TurnSend`], which shares the
/// connection's FIFO token scheduler.
struct Hysteria2ServerStream {
    recv: PrefixedStream<RecvStream>,
    send: Option<TurnSend>,
    unreplied: Option<Arc<StdMutex<Option<TurnSend>>>>,
}

impl Hysteria2ServerStream {
    fn new(
        send: TurnSend,
        recv: RecvStream,
        leftover: Vec<u8>,
        unreplied: Arc<StdMutex<Option<TurnSend>>>,
    ) -> Self {
        Self {
            recv: PrefixedStream::new(leftover, recv),
            send: Some(send),
            unreplied: Some(unreplied),
        }
    }
}

impl Drop for Hysteria2ServerStream {
    fn drop(&mut self) {
        if let (Some(slot), Some(send)) = (self.unreplied.take(), self.send.take()) {
            *slot.lock().expect("Hysteria2 unreplied send") = Some(send);
        }
    }
}

impl AsyncRead for Hysteria2ServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buffer)
    }
}

impl AsyncWrite for Hysteria2ServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream = &mut *self;
        if !buffer.is_empty() {
            stream.unreplied = None;
        }
        let Some(send) = &mut stream.send else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        };
        Pin::new(send).poll_write(cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(send) = &mut self.send else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.unreplied = None;
        let Some(send) = &mut self.send else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(send).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    //! Acceptor-side tests in two layers. The pure layer pins every decision
    //! function that judges untrusted client bytes — the auth-string table,
    //! the proxied-TCP request parser (fed the exact frame the in-tree client
    //! encodes), the response framing, the auth-failure masquerade, and the
    //! UDP session-id bridge. The loopback layer stands up the real QUIC/H3
    //! endpoint with a raw quinn+h3 client (the connector's transport half,
    //! minus its dialing machinery) to drive the two abuse paths the connector
    //! never produces: a missing `Hysteria-Auth` header — refused with the
    //! ordinary-web-server masquerade, carrying no `Hysteria-*` fingerprint —
    //! and a malformed request frame on an authenticated connection. The full
    //! connector↔acceptor pipeline is `gate.rs`'s standing coverage.

    use std::net::Ipv4Addr;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;
    use tokio::time::sleep;

    use super::*;
    use crate::protocols::hysteria2::test_server::{self, match_direct_device};

    const TEST_AUTH: &str = "unit-hysteria2-auth";
    const TEST_TIMEOUT: Duration = Duration::from_secs(10);

    // ---- The pure decision functions.

    #[test]
    fn user_table_authenticates_only_the_exact_auth_string() {
        let table = Hysteria2UserTable::new()
            .with_user("alice", "alice-auth")
            .unwrap()
            .with_user("bob", "bob-auth")
            .unwrap();

        assert_eq!(table.authenticate("alice-auth").as_deref(), Some("alice"));
        assert_eq!(table.authenticate("bob-auth").as_deref(), Some("bob"));
        assert!(
            table.authenticate("").is_none(),
            "an absent header never authenticates"
        );
        assert!(
            table.authenticate("alice-auth ").is_none(),
            "credentials match exactly, never loosely"
        );
        assert!(
            Hysteria2UserTable::new().authenticate("anything").is_none(),
            "an empty table rejects everyone"
        );
    }

    fn user_entries(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(name, auth)| (name.to_string(), auth.to_string()))
            .collect()
    }

    #[test]
    fn user_table_rejects_empty_or_duplicate_credentials() {
        let refusal = |pairs: &[(&str, &str)]| {
            Hysteria2UserTable::from_users(&user_entries(pairs))
                .err()
                .expect("the users are refused")
        };
        assert!(refusal(&[("misconfigured", ""), ("alice", "alice-auth")])
            .contains("must not be empty"));
        assert!(
            refusal(&[("alice", "shared-secret"), ("bob", "shared-secret")])
                .contains("duplicate Hysteria2 credential")
        );
        assert!(refusal(&[("alice", "secret-1"), ("alice", "secret-2")])
            .contains("duplicate Hysteria2 user"));
        assert!(refusal(&[]).contains("at least one user"));

        let valid =
            Hysteria2UserTable::from_users(&user_entries(&[("alice", "alice-auth")])).unwrap();
        assert!(valid.authenticate("").is_none());
        assert_eq!(valid.authenticate("alice-auth").as_deref(), Some("alice"));
    }

    #[test]
    fn a_reload_keeps_the_token_of_a_user_that_stays_and_returns_the_others() {
        let token = |table: &Hysteria2UserTable, auth: &str| {
            table
                .authenticate_with_cancel(auth)
                .expect("the credential is a user's")
                .1
        };
        let first = Hysteria2UserTable::from_users(&user_entries(&[
            ("stays", "stays-auth"),
            ("rotates", "old-auth"),
            ("leaves", "leaves-auth"),
        ]))
        .unwrap();
        let stays = token(&first, "stays-auth");
        let gone = [token(&first, "old-auth"), token(&first, "leaves-auth")];

        let (second, revoked) = first
            .reload_from(&user_entries(&[
                ("stays", "stays-auth"),
                ("rotates", "new-auth"),
            ]))
            .unwrap();
        crate::test_support::assert_a_reload_kept_and_revoked(
            &stays,
            &gone,
            revoked,
            &token(&second, "stays-auth"),
            &[token(&second, "new-auth")],
        );
    }

    #[test]
    fn stack_target_formatter_matches_connect_target_authority() {
        for raw in [
            "1.1.1.1:53",
            "[2001:db8::1]:443",
            "[fe80::1%2]:853",
            "dns.google:53",
            &format!("{}.example.com:8443", "sub".repeat(25)),
        ] {
            let target = parse_connect_authority(raw).expect("valid authority");
            let expected = target.authority();
            with_formatted_target(&target, |actual| {
                assert_eq!(actual, expected, "authority={raw}");
            });
        }
    }

    #[test]
    fn masquerade_rejection_is_a_plain_web_server_404_with_no_hysteria_headers() {
        let (response, body) = masquerade_rejection_response().expect("masquerade response builds");

        assert_eq!(
            response.status(),
            http::StatusCode::NOT_FOUND,
            "the reference default masquerade is Go's http.NotFound"
        );
        // The point of the masquerade: nothing on the failure path may name
        // Hysteria, or an active prober could positively fingerprint the server.
        for name in response.headers().keys() {
            assert!(
                !name.as_str().to_ascii_lowercase().starts_with("hysteria"),
                "the auth-failure response must carry no Hysteria-* header, found {name}"
            );
        }
        assert_eq!(
            response
                .headers()
                .get(http::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("text/plain; charset=utf-8"),
            "an ordinary web server's 404 is text/plain"
        );
        assert_eq!(
            response
                .headers()
                .get("x-content-type-options")
                .and_then(|value| value.to_str().ok()),
            Some("nosniff"),
            "net/http's Error sets the nosniff guard"
        );
        assert_eq!(
            body.as_ref(),
            b"404 page not found\n",
            "the body is the reference 404 page, byte for byte"
        );
        assert_eq!(
            response
                .headers()
                .get(http::header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok()),
            Some("19"),
            "content-length matches the 404-page body an ordinary server sends"
        );
    }

    /// The proxied-TCP request frame exactly as the in-tree client encodes it
    /// (`connector::encode_tcp_request` on the shared codec): `varint(0x401)
    /// varint(len) address varint(len) padding` — with caller-fixed padding
    /// so the byte layout is deterministic.
    fn client_tcp_request(address: &str, padding: &[u8]) -> Vec<u8> {
        let mut frame = BytesMut::new();
        put_varint(&mut frame, HYSTERIA2_TCP_REQUEST_FRAME_TYPE);
        put_varint(&mut frame, address.len() as u64);
        frame.put_slice(address.as_bytes());
        put_varint(&mut frame, padding.len() as u64);
        frame.put_slice(padding);
        frame.to_vec()
    }

    #[test]
    fn parse_tcp_request_accepts_a_client_frame_and_returns_the_fast_open_leftover() {
        let mut wire = client_tcp_request("example.com:443", &[b'x'; 70]);
        let frame_len = wire.len();
        wire.extend_from_slice(b"fast-open-payload");

        match parse_tcp_request(&wire) {
            TcpRequestParse::Done { address, consumed } => {
                assert_eq!(address, "example.com:443");
                assert_eq!(
                    consumed, frame_len,
                    "padding is consumed, relay bytes are not"
                );
                assert_eq!(&wire[consumed..], b"fast-open-payload");
            }
            TcpRequestParse::NeedMore | TcpRequestParse::Invalid => {
                panic!("a client-encoded frame must parse")
            }
        }
    }

    #[test]
    fn parse_tcp_request_needs_more_on_every_partial_prefix() {
        let wire = client_tcp_request("example.com:443", &[b'x'; 70]);
        for cut in 0..wire.len() {
            match parse_tcp_request(&wire[..cut]) {
                TcpRequestParse::NeedMore => {}
                TcpRequestParse::Done { .. } => panic!("a {cut}-byte prefix parsed early"),
                TcpRequestParse::Invalid => panic!("a {cut}-byte prefix misread as invalid"),
            }
        }
    }

    #[test]
    fn parse_tcp_request_rejects_malformed_frames() {
        // A frame type that is not the proxied-TCP request.
        let mut wrong_type = BytesMut::new();
        put_varint(&mut wrong_type, 0x400);
        assert!(matches!(
            parse_tcp_request(&wrong_type),
            TcpRequestParse::Invalid
        ));

        // An address length above the protocol cap: rejected before any
        // attempt to buffer it (anti-abuse).
        let mut oversized_address = BytesMut::new();
        put_varint(&mut oversized_address, HYSTERIA2_TCP_REQUEST_FRAME_TYPE);
        put_varint(&mut oversized_address, MAX_MESSAGE_LENGTH + 1);
        assert!(matches!(
            parse_tcp_request(&oversized_address),
            TcpRequestParse::Invalid
        ));

        // A padding length above the protocol cap.
        let mut oversized_padding = BytesMut::new();
        put_varint(&mut oversized_padding, HYSTERIA2_TCP_REQUEST_FRAME_TYPE);
        put_varint(&mut oversized_padding, 1);
        oversized_padding.put_slice(b"a");
        put_varint(&mut oversized_padding, MAX_PADDING_LENGTH + 1);
        assert!(matches!(
            parse_tcp_request(&oversized_padding),
            TcpRequestParse::Invalid
        ));

        // Address bytes that are not UTF-8.
        let mut bad_utf8 = BytesMut::new();
        put_varint(&mut bad_utf8, HYSTERIA2_TCP_REQUEST_FRAME_TYPE);
        put_varint(&mut bad_utf8, 2);
        bad_utf8.put_slice(&[0xFF, 0xFE]);
        assert!(matches!(
            parse_tcp_request(&bad_utf8),
            TcpRequestParse::Invalid
        ));
    }

    #[test]
    fn encode_tcp_response_frames_status_empty_message_and_bounded_padding() {
        for (ok, expected_status) in [(true, 0_u8), (false, 1_u8)] {
            let response = encode_tcp_response(ok);
            assert_eq!(response[0], expected_status);
            let (message_length, used) = get_varint(&response[1..]).expect("message length");
            assert_eq!(message_length, 0, "the response carries no message");
            let mut cursor = 1 + used;
            let (padding_length, used) = get_varint(&response[cursor..]).expect("padding length");
            assert!(
                ((TCP_PADDING_MIN as u64)..(TCP_PADDING_MAX as u64)).contains(&padding_length),
                "padding length {padding_length} stays in the anti-fingerprint band"
            );
            cursor += used + padding_length as usize;
            assert_eq!(response.len(), cursor, "nothing trails the padding");
        }
    }

    // ---- The live QUIC/H3 loopback layer.

    /// A raw QUIC connection to `server` that speaks h3 — the connector's
    /// transport half without its profile and dialing machinery, so a test
    /// can present hand-built headers and frames.
    async fn connect_client(endpoint: &Endpoint, server: SocketAddr) -> Connection {
        timeout(
            TEST_TIMEOUT,
            endpoint
                .connect(server, test_server::SNI)
                .expect("begin quic dial"),
        )
        .await
        .expect("quic dial must not hang")
        .expect("quic dial")
    }

    /// Runs the client half of the HTTP/3 auth exchange, presenting
    /// `auth_header` (`None` sends no `Hysteria-Auth` at all). Returns the
    /// response status and headers (or the transport error), plus the driver
    /// and sender that must stay alive for the connection's lifetime.
    async fn h3_auth(
        connection: &Connection,
        auth_header: Option<&str>,
    ) -> (
        Result<(u16, http::HeaderMap), String>,
        h3::client::Connection<h3_quinn::Connection, Bytes>,
        h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    ) {
        let (driver, mut sender) = h3::client::new(h3_quinn::Connection::new(connection.clone()))
            .await
            .expect("h3 client setup");
        let mut request = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://hysteria/auth");
        if let Some(auth) = auth_header {
            request = request.header("Hysteria-Auth", auth);
        }
        let request = request.body(()).expect("auth request");
        let mut stream = sender
            .send_request(request)
            .await
            .expect("send auth request");
        stream.finish().await.expect("finish auth request");
        let outcome = stream
            .recv_response()
            .await
            .map(|response| (response.status().as_u16(), response.headers().clone()))
            .map_err(|error| error.to_string());
        (outcome, driver, sender)
    }

    async fn wait_for_auth_failures(acceptor: &Hysteria2Acceptor, at_least: u64) -> u64 {
        let failures = acceptor.auth_failures_handle();
        let mut seen = 0;
        for _ in 0..250 {
            seen = failures.load(Ordering::Relaxed);
            if seen >= at_least {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
        seen
    }

    #[tokio::test]
    async fn a_missing_credential_gets_a_web_server_masquerade_and_is_counted() {
        let acceptor = test_server::acceptor(TEST_AUTH);
        let server_addr = test_server::spawn(Arc::clone(&acceptor), match_direct_device()).await;

        let endpoint = test_server::client_endpoint();
        let connection = connect_client(&endpoint, server_addr).await;
        let (outcome, _driver, _sender) = timeout(TEST_TIMEOUT, h3_auth(&connection, None))
            .await
            .expect("auth exchange must not hang");

        // The acceptor keeps the refused connection alive to flush the
        // masquerade, so the client reads it deterministically: a plain 404
        // an active prober cannot tell apart from an ordinary web server, with
        // no `Hysteria-*` header to fingerprint on the failure path.
        let (code, headers) = outcome.expect("the masquerade response is delivered, not truncated");
        assert_eq!(code, 404, "an absent credential gets an ordinary 404");
        assert!(
            headers
                .keys()
                .all(|name| !name.as_str().to_ascii_lowercase().starts_with("hysteria")),
            "the failure path leaks no Hysteria-* header, found {headers:?}"
        );
        assert_eq!(
            wait_for_auth_failures(&acceptor, 1).await,
            1,
            "the credential-less connection was counted once"
        );
    }

    use crate::test_support::spawn_tcp_echo;

    /// `Some(consumed)` once `buffer` holds one whole ok-status TCP response
    /// frame (status byte, message, padding).
    fn parse_ok_response_frame(buffer: &[u8]) -> Option<usize> {
        let status = *buffer.first()?;
        assert_eq!(status, 0, "the server accepted the request");
        let (message_length, used) = get_varint(buffer.get(1..)?)?;
        let mut cursor = 1 + used + message_length as usize;
        let (padding_length, used) = get_varint(buffer.get(cursor..)?)?;
        cursor += used + padding_length as usize;
        (buffer.len() >= cursor).then_some(cursor)
    }

    /// Reads and strips the server's TCP response frame from `recv`,
    /// returning any relay bytes that arrived behind it.
    async fn read_ok_tcp_response(recv: &mut RecvStream) -> Vec<u8> {
        let mut buffer = Vec::new();
        let mut chunk = [0_u8; 512];
        loop {
            if let Some(consumed) = parse_ok_response_frame(&buffer) {
                return buffer[consumed..].to_vec();
            }
            let read = recv
                .read(&mut chunk)
                .await
                .expect("response read")
                .expect("response before EOF");
            buffer.extend_from_slice(&chunk[..read]);
        }
    }

    #[tokio::test]
    async fn a_malformed_tcp_request_stream_is_refused_without_killing_the_connection() {
        let echo_addr = spawn_tcp_echo().await;
        let acceptor = test_server::acceptor(TEST_AUTH);
        let server_device = match_direct_device();
        let server_addr = test_server::spawn(Arc::clone(&acceptor), server_device.clone()).await;

        let endpoint = test_server::client_endpoint();
        let connection = connect_client(&endpoint, server_addr).await;
        let (outcome, _driver, _sender) =
            timeout(TEST_TIMEOUT, h3_auth(&connection, Some(TEST_AUTH)))
                .await
                .expect("auth exchange must not hang");
        let (code, headers) = outcome.expect("authenticated response");
        assert_eq!(
            code, AUTH_OK_STATUS,
            "the pre-shared credential authenticates"
        );
        assert_eq!(
            headers
                .get("Hysteria-UDP")
                .and_then(|value| value.to_str().ok()),
            Some("true"),
            "auth success advertises the UDP relay the acceptor drives"
        );
        assert_eq!(
            headers
                .get("Hysteria-CC-RX")
                .and_then(|value| value.to_str().ok()),
            Some("0"),
            "auth success states the server's receive rate: no limit"
        );

        // Stream one: a frame type that is not a proxied-TCP request. The
        // server must refuse the stream — no tunnel-established response, no
        // dispatched session — without tearing the connection down.
        let (mut send, mut recv) = connection.open_bi().await.expect("open malformed stream");
        let mut junk = BytesMut::new();
        put_varint(&mut junk, 0x17);
        junk.put_slice(&[0xFF_u8; 16]);
        send.write_all(&junk).await.expect("write junk frame");
        let outcome = timeout(TEST_TIMEOUT, recv.read_to_end(64 * 1024))
            .await
            .expect("the refused stream settles instead of hanging");
        assert!(
            outcome.is_err() || outcome.is_ok_and(|bytes| bytes.is_empty()),
            "a malformed request never receives a tunnel-established response"
        );
        assert!(
            server_device
                .pinned_runtime()
                .session_registry()
                .snapshot()
                .iter()
                .all(|snapshot| snapshot.inbound != "hysteria2"),
            "no session was dispatched for the malformed stream"
        );

        // Stream two, same connection: a well-formed client frame with
        // fast-open payload still relays through the dispatcher to the echo.
        let (mut send, mut recv) = connection.open_bi().await.expect("open good stream");
        let mut wire = client_tcp_request(
            &format!("{}:{}", echo_addr.ip(), echo_addr.port()),
            &[b'x'; 70],
        );
        wire.extend_from_slice(b"fast-open-ping");
        send.write_all(&wire).await.expect("write request");

        let mut echoed = timeout(TEST_TIMEOUT, read_ok_tcp_response(&mut recv))
            .await
            .expect("tcp response must not hang");
        while echoed.len() < b"fast-open-ping".len() {
            let mut chunk = [0_u8; 512];
            let read = timeout(TEST_TIMEOUT, recv.read(&mut chunk))
                .await
                .expect("echo must not hang")
                .expect("echo read")
                .expect("echo before EOF");
            echoed.extend_from_slice(&chunk[..read]);
        }
        assert_eq!(
            &echoed, b"fast-open-ping",
            "the fast-open payload rode the same connection the probe used"
        );
    }

    /// A client that stops a proxied stream it was reading, as a QUIC
    /// client drops a download (STOP_SENDING), closed the session itself:
    /// the write the relay could not finish is the client's reset, as a TCP
    /// client's is, not a failure of the relay.
    #[tokio::test]
    async fn a_client_that_stops_its_stream_closed_the_session_itself() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind the target");
        let target = listener.local_addr().expect("target addr");
        tokio::spawn(async move {
            // A download: the target keeps sending.
            let (mut stream, _) = listener.accept().await.expect("the relay's connection");
            let chunk = [0_u8; 16 * 1024];
            while stream.write_all(&chunk).await.is_ok() {}
        });
        let acceptor = test_server::acceptor(TEST_AUTH);
        let server_device = match_direct_device();
        let server_addr = test_server::spawn(Arc::clone(&acceptor), server_device.clone()).await;
        let endpoint = test_server::client_endpoint();
        let connection = connect_client(&endpoint, server_addr).await;
        let (outcome, _driver, _sender) =
            timeout(TEST_TIMEOUT, h3_auth(&connection, Some(TEST_AUTH)))
                .await
                .expect("auth exchange must not hang");
        outcome.expect("authenticated response");

        let (mut send, mut recv) = connection.open_bi().await.expect("open the stream");
        send.write_all(&client_tcp_request(&target.to_string(), &[]))
            .await
            .expect("write request");
        timeout(TEST_TIMEOUT, read_ok_tcp_response(&mut recv))
            .await
            .expect("tcp response must not hang");
        recv.stop(VarInt::from_u32(0)).expect("stop the stream");

        let runtime = server_device.pinned_runtime();
        let finished = timeout(TEST_TIMEOUT, async {
            loop {
                let finished = runtime.session_registry().finished_snapshot();
                if let Some(session) = finished
                    .into_iter()
                    .find(|session| session.snapshot.inbound == "hysteria2")
                {
                    break session;
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the session ends");
        assert!(
            matches!(
                finished.termination,
                crate::connection_termination::ConnectionTermination::ClientClosed { .. }
            ),
            "{:?}",
            finished.termination
        );
    }

    /// What a connection that has not authenticated can park on the host.
    /// A peer whose credential was refused is kept for the masquerade, and
    /// past the auth request nothing reads its streams -- not the HTTP/3
    /// layer, which is never asked for another request, and not the
    /// dispatcher, which this connection never reaches. Quinn buffers a
    /// stream's bytes whether or not the application takes them, so what is
    /// left between such a peer and the host's memory is what it was granted.
    #[tokio::test]
    async fn an_attempt_that_has_not_authenticated_parks_little() {
        let acceptor = test_server::acceptor(TEST_AUTH);
        let server_addr = test_server::spawn(Arc::clone(&acceptor), match_direct_device()).await;

        let endpoint = test_server::client_endpoint();
        let connection = connect_client(&endpoint, server_addr).await;
        let (outcome, _driver, _sender) = timeout(TEST_TIMEOUT, h3_auth(&connection, None))
            .await
            .expect("auth exchange must not hang");
        assert_eq!(
            outcome.expect("the masquerade response").0,
            404,
            "no credential, so the connection is only being kept for the masquerade"
        );

        // Push on a stream of its own until the writes stop completing. What
        // reaches the host is what the grant allows, however much the
        // client buffers for itself.
        let (mut send, _recv) = connection.open_bi().await.expect("open a stream");
        let chunk = vec![0_u8; 256 * 1024];
        let mut written = 0;
        for _ in 0..128 {
            match timeout(Duration::from_millis(100), send.write_all(&chunk)).await {
                Ok(Ok(())) => written += chunk.len(),
                Ok(Err(error)) => panic!("the stream was held off, not failed: {error}"),
                Err(_) => break,
            }
        }
        let parked = connection.stats().udp_tx.bytes;
        assert!(
            parked < 1024 * 1024,
            "a refused credential put {parked} bytes on the host ({written} written)"
        );
    }

    /// The same peer before its request is whole, which is when something
    /// does read: the HTTP/3 layer keeps a frame until it has the length the
    /// frame's header declares, so one declared as long as a varint goes is
    /// read for as long as the peer cares to send. Were the attempt's
    /// allowance a window, every chunk the layer took would hand it back.
    #[tokio::test]
    async fn an_attempt_is_granted_nothing_more_while_its_request_is_read() {
        let acceptor = test_server::acceptor(TEST_AUTH);
        let server_addr = test_server::spawn(Arc::clone(&acceptor), match_direct_device()).await;

        let endpoint = test_server::client_endpoint();
        let connection = connect_client(&endpoint, server_addr).await;
        // The request stream, opening with a HEADERS frame of 2^62 - 1 bytes.
        let (mut send, _recv) = connection.open_bi().await.expect("open a stream");
        let header = [0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        send.write_all(&header).await.expect("the frame's header");
        let allowance = HYSTERIA2_UNAUTHENTICATED_RECEIVE_ALLOWANCE as usize;
        let chunk = vec![0_u8; 64 * 1024];
        let mut written = header.len();
        while written <= 4 * allowance {
            match timeout(Duration::from_millis(250), send.write(&chunk)).await {
                Ok(Ok(count)) => written += count,
                Ok(Err(error)) => panic!("the stream was held off, not failed: {error}"),
                Err(_) => break,
            }
        }
        assert_eq!(
            written, allowance,
            "the attempt sent what the handshake granted it and was granted no more"
        );
    }

    /// Full means the next attempt is told no -- not that a connection being
    /// served is closed to make room for it. Two places here; the two
    /// clients that take them keep relaying while the third is refused.
    #[tokio::test]
    async fn a_full_inbound_refuses_the_attempt_and_keeps_what_it_serves() {
        let echo_addr = spawn_tcp_echo().await;
        let acceptor = test_server::acceptor_serving_at_most(TEST_AUTH, 2);
        let server_addr = test_server::spawn(Arc::clone(&acceptor), match_direct_device()).await;

        let endpoint = test_server::client_endpoint();
        let mut served = Vec::new();
        for _ in 0..2 {
            let connection = connect_client(&endpoint, server_addr).await;
            let (outcome, driver, sender) =
                timeout(TEST_TIMEOUT, h3_auth(&connection, Some(TEST_AUTH)))
                    .await
                    .expect("auth exchange must not hang");
            assert_eq!(
                outcome.expect("authenticated response").0,
                AUTH_OK_STATUS,
                "the inbound has a place for this client"
            );
            served.push((connection, driver, sender));
        }

        // A place comes back when a client leaves: what the inbound counts
        // is what it holds, not what has ever reached it.
        drop(served.pop().expect("a served client leaves"));
        let mut admitted = None;
        for _ in 0..250 {
            match endpoint
                .connect(server_addr, test_server::SNI)
                .expect("begin the dial that takes the freed place")
                .await
            {
                Ok(connection) => {
                    admitted = Some(connection);
                    break;
                }
                Err(_) => sleep(Duration::from_millis(20)).await,
            }
        }
        let connection = admitted.expect("the place the leaving client held is served again");
        let (outcome, driver, sender) =
            timeout(TEST_TIMEOUT, h3_auth(&connection, Some(TEST_AUTH)))
                .await
                .expect("auth exchange must not hang");
        assert_eq!(
            outcome.expect("authenticated response").0,
            AUTH_OK_STATUS,
            "the client that took the freed place is served like any other"
        );
        served.push((connection, driver, sender));

        // Full again, and the next attempt is told so at once -- in the QUIC
        // transport's own words -- instead of waiting out its handshake.
        let refused = timeout(
            TEST_TIMEOUT,
            endpoint
                .connect(server_addr, test_server::SNI)
                .expect("begin the dial that finds no place"),
        )
        .await
        .expect("a refused dial does not hang");
        assert!(
            matches!(
                &refused,
                Err(quinn::ConnectionError::ConnectionClosed(close))
                    if close.error_code == quinn::TransportErrorCode::CONNECTION_REFUSED
            ),
            "the full inbound refuses the attempt, got {refused:?}"
        );

        // And both connections it holds still relay: nothing was closed to
        // make room for the attempt.
        for (connection, _driver, _sender) in &served {
            let (mut send, mut recv) = connection.open_bi().await.expect("open stream");
            let wire = client_tcp_request(
                &format!("{}:{}", echo_addr.ip(), echo_addr.port()),
                &[b'x'; 70],
            );
            send.write_all(&wire).await.expect("write request");
            timeout(TEST_TIMEOUT, read_ok_tcp_response(&mut recv))
                .await
                .expect("a served connection still relays");
        }
    }

    /// A refused attempt keeps its place to read its answer, not for as long
    /// as it likes: one that keeps its connection alive would otherwise never
    /// reach the idle timeout, and as many of them as the inbound has places
    /// would keep every client out with a ping apiece.
    #[tokio::test]
    async fn a_refused_attempt_that_stays_gives_its_place_back() {
        let acceptor = test_server::acceptor_serving_at_most(TEST_AUTH, 1);
        let server_addr = test_server::spawn(Arc::clone(&acceptor), match_direct_device()).await;

        let endpoint = test_server::client_endpoint();
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let tls = crate::tls::client_config(true, &[b"h3".to_vec()]);
        let mut staying = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("quic client tls"),
        ));
        let mut transport = quinn::TransportConfig::default();
        transport.keep_alive_interval(Some(Duration::from_millis(50)));
        staying.transport_config(Arc::new(transport));
        let refused = timeout(
            TEST_TIMEOUT,
            endpoint
                .connect_with(staying, server_addr, test_server::SNI)
                .expect("begin quic dial"),
        )
        .await
        .expect("quic dial must not hang")
        .expect("quic dial");
        let (outcome, _driver, _sender) =
            timeout(TEST_TIMEOUT, h3_auth(&refused, Some("not-the-auth-string")))
                .await
                .expect("auth exchange must not hang");
        assert_eq!(outcome.expect("the answer arrives").0, 404);

        let mut admitted = None;
        for _ in 0..150 {
            match endpoint
                .connect(server_addr, test_server::SNI)
                .expect("begin the dial that takes the place")
                .await
            {
                Ok(connection) => {
                    admitted = Some(connection);
                    break;
                }
                Err(_) => sleep(Duration::from_millis(20)).await,
            }
        }
        let connection = admitted.expect("the refused attempt's place is served again");
        let (outcome, _driver, _sender) =
            timeout(TEST_TIMEOUT, h3_auth(&connection, Some(TEST_AUTH)))
                .await
                .expect("auth exchange must not hang");
        assert_eq!(outcome.expect("authenticated response").0, AUTH_OK_STATUS);
        // It was told as a web server closing an idle connection tells it.
        let closed = timeout(TEST_TIMEOUT, refused.closed())
            .await
            .expect("the refused connection is closed");
        assert!(
            matches!(
                &closed,
                quinn::ConnectionError::ApplicationClosed(close)
                    if close.error_code == VarInt::from_u32(0x100)
            ),
            "closed with H3_NO_ERROR, got {closed:?}"
        );
    }

    /// A stream that starts its request frame and stops. Without a budget on
    /// the frame its task parks until the client disconnects, holding a
    /// tracked task, a QUIC stream and a place in the connection's stream
    /// allowance -- and none of it shows in the session registry, which only
    /// sees a stream once its request has parsed. (A stream the client opens
    /// and never writes on does not reach the server at all; QUIC carries the
    /// open with the first bytes.)
    #[tokio::test]
    async fn a_half_sent_request_frame_runs_out_of_its_budget() {
        let echo_addr = spawn_tcp_echo().await;
        let acceptor = test_server::acceptor(TEST_AUTH);
        let server_device = match_direct_device();
        let server_addr = test_server::spawn(Arc::clone(&acceptor), server_device.clone()).await;

        let endpoint = test_server::client_endpoint();
        let connection = connect_client(&endpoint, server_addr).await;
        let (outcome, _driver, _sender) =
            timeout(TEST_TIMEOUT, h3_auth(&connection, Some(TEST_AUTH)))
                .await
                .expect("auth exchange must not hang");
        assert_eq!(
            outcome.expect("authenticated response").0,
            AUTH_OK_STATUS,
            "the pre-shared credential authenticates"
        );

        // One byte of the frame type's two-byte varint: enough for the stream
        // to reach the server and park its task, never enough to parse.
        let (mut send, mut recv) = connection.open_bi().await.expect("open silent stream");
        send.write_all(&[0x44])
            .await
            .expect("write a partial varint");
        let outcome = timeout(TEST_TIMEOUT, recv.read_to_end(64 * 1024))
            .await
            .expect("the silent stream settles instead of hanging");
        assert!(
            outcome.is_err() || outcome.is_ok_and(|bytes| bytes.is_empty()),
            "a stream that sent no request never receives a tunnel-established response"
        );

        // The connection still serves: the budget ends one stream, not the
        // client.
        let (mut send, mut recv) = connection.open_bi().await.expect("open good stream");
        let wire = client_tcp_request(
            &format!("{}:{}", echo_addr.ip(), echo_addr.port()),
            &[b'x'; 70],
        );
        send.write_all(&wire).await.expect("write request");
        timeout(TEST_TIMEOUT, read_ok_tcp_response(&mut recv))
            .await
            .expect("tcp response must not hang");
    }

    #[tokio::test]
    async fn a_rejected_tcp_request_receives_a_failure_response_frame() {
        let acceptor = test_server::acceptor(TEST_AUTH);
        let mut profile = crate::profile::RuntimeProfile::new("hysteria2-reject");
        profile.rules = vec![crate::profile::RouteRule {
            kind: crate::profile::RuleKind::Match,
            payload: None,
            outbound: "REJECT".into(),
            no_resolve: false,
        }]
        .into();
        let server_device = NativeCoreDevice::compile(&profile);
        let server_addr = test_server::spawn(Arc::clone(&acceptor), server_device.clone()).await;

        let endpoint = test_server::client_endpoint();
        let connection = connect_client(&endpoint, server_addr).await;
        let (outcome, _driver, _sender) =
            timeout(TEST_TIMEOUT, h3_auth(&connection, Some(TEST_AUTH)))
                .await
                .expect("auth exchange must not hang");
        assert_eq!(outcome.expect("authenticated response").0, AUTH_OK_STATUS);

        let (mut send, mut recv) = connection.open_bi().await.expect("open rejected stream");
        let wire = client_tcp_request("blocked.example:443", &[]);
        send.write_all(&wire).await.expect("write request");
        let response = timeout(TEST_TIMEOUT, recv.read_to_end(64 * 1024))
            .await
            .expect("rejected stream closes cleanly")
            .expect("response bytes");
        assert_eq!(
            response.first().copied(),
            Some(1),
            "rejected TCP request must return non-zero status, got {response:?}"
        );
    }

    #[tokio::test]
    async fn refused_masquerade_flood_does_not_starve_authenticated_clients_and_evicts_oldest() {
        let echo_addr = spawn_tcp_echo().await;
        let (cert_pem, key_pem) = test_server::self_signed_pem();
        let tls = crate::certificate::server_config_from_pem(
            cert_pem.as_bytes(),
            key_pem.as_bytes(),
            &[b"h3"],
        )
        .expect("server tls config");
        let acceptor = Arc::new(
            Hysteria2Acceptor::new(
                tls,
                Hysteria2UserTable::new()
                    .with_user(test_server::USER, TEST_AUTH)
                    .unwrap(),
            )
            .expect("acceptor")
            .serving_at_most(2)
            .with_linger_cap(3),
        );
        let server_addr = test_server::spawn(Arc::clone(&acceptor), match_direct_device()).await;
        let endpoint = test_server::client_endpoint();

        // Fire 6 wrong-password probes (exceeding both `max_connections = 2` and
        // `max_refused_linger = 3`). Every probe gets its 404 masquerade, and
        // the oldest lingering probes close cleanly with H3_NO_ERROR without
        // taking a single authenticated client slot.
        let mut probes = Vec::new();
        for _ in 0..6 {
            let conn = connect_client(&endpoint, server_addr).await;
            let (outcome, driver, sender) =
                timeout(TEST_TIMEOUT, h3_auth(&conn, Some("wrong-password")))
                    .await
                    .expect("probe auth");
            assert_eq!(outcome.expect("404 masquerade").0, 404);
            probes.push((conn, driver, sender));
        }
        assert_eq!(wait_for_auth_failures(&acceptor, 6).await, 6);

        // Two real users must STILL connect and relay immediately on the first
        // attempt while the latest 3 rejected probes are still lingering!
        let mut users = Vec::new();
        for _ in 0..2 {
            let conn = connect_client(&endpoint, server_addr).await;
            let (outcome, driver, sender) = timeout(TEST_TIMEOUT, h3_auth(&conn, Some(TEST_AUTH)))
                .await
                .expect("user auth");
            assert_eq!(outcome.expect("authenticated").0, AUTH_OK_STATUS);
            let (mut send, mut recv) = conn.open_bi().await.expect("open user stream");
            let wire = client_tcp_request(
                &format!("{}:{}", echo_addr.ip(), echo_addr.port()),
                &[b'p'; 64],
            );
            send.write_all(&wire).await.expect("write request");
            timeout(TEST_TIMEOUT, read_ok_tcp_response(&mut recv))
                .await
                .expect("authenticated user relays unimpeded");
            users.push((conn, driver, sender));
        }

        // The evicted earliest probe was closed cleanly with H3_NO_ERROR.
        let oldest_closed = timeout(TEST_TIMEOUT, probes[0].0.closed())
            .await
            .expect("oldest probe evicted");
        assert!(matches!(
            oldest_closed,
            quinn::ConnectionError::ApplicationClosed(close)
                if close.error_code == VarInt::from_u32(0x100)
        ));
        drop(users);
    }

    #[tokio::test]
    async fn h3_auth_rejects_non_post_method_or_non_auth_path_even_with_valid_credential() {
        let acceptor = test_server::acceptor(TEST_AUTH);
        let server_addr = test_server::spawn(Arc::clone(&acceptor), match_direct_device()).await;
        let endpoint = test_server::client_endpoint();

        for (method, uri) in [
            (http::Method::GET, "https://hysteria/auth"),
            (http::Method::POST, "https://hysteria/"),
            (http::Method::POST, "https://hysteria/auth/extra"),
        ] {
            let connection = connect_client(&endpoint, server_addr).await;
            let (_driver, mut sender) =
                h3::client::new(h3_quinn::Connection::new(connection.clone()))
                    .await
                    .expect("h3 client setup");
            let request = http::Request::builder()
                .method(method.clone())
                .uri(uri)
                .header("Hysteria-Auth", TEST_AUTH)
                .body(())
                .expect("request builds");
            let mut stream = sender.send_request(request).await.expect("send request");
            stream.finish().await.expect("finish request");
            let response = timeout(TEST_TIMEOUT, stream.recv_response())
                .await
                .expect("response timeout")
                .expect("masquerade 404 response");
            assert_eq!(
                response.status(),
                http::StatusCode::NOT_FOUND,
                "{method} {uri} must return 404 masquerade"
            );
        }
        assert_eq!(wait_for_auth_failures(&acceptor, 3).await, 3);
    }

    #[tokio::test]
    async fn datagram_responder_batch_drops_oversized_packet_without_killing_udp_face() {
        let acceptor = test_server::acceptor(TEST_AUTH);
        let server_addr = test_server::spawn(Arc::clone(&acceptor), match_direct_device()).await;
        let endpoint = test_server::client_endpoint();
        let connection = connect_client(&endpoint, server_addr).await;

        let send_rate = Arc::new(SendRate::default());
        let turns = SendTurns::paced(&connection, send_rate, 5_000_000, Some(5_000_000));
        let responder = Hysteria2DatagramResponder {
            connection: connection.clone(),
            next_packet_id: AtomicU16::new(10),
            turns,
        };
        let peer: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let responses = vec![
            crate::udp::UdpFaceResponse {
                flow_id: None,
                sub_session: Some(42),
                source: peer,
                source_endpoint: parse_connect_authority("8.8.8.8:53").unwrap(),
                // 400 KiB > 255 QUIC datagram fragments -> PacketTooLarge (must be dropped alone).
                payload: vec![0xaa; 400 * 1024],
            },
            crate::udp::UdpFaceResponse {
                flow_id: None,
                sub_session: Some(42),
                source: peer,
                source_endpoint: parse_connect_authority("[2001:4860:4860::8888]:53").unwrap(),
                payload: b"surviving-dns-reply".to_vec(),
            },
        ];

        responder
            .respond_batch(&responses)
            .await
            .expect("oversized single datagram must not fail respond_batch");
    }
}
