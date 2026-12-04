//! The Shadowsocks UDP-associate server face. Unlike Trojan and
//! Hysteria2 — one connection multiplexing one authenticated user's flows behind
//! an `AcceptedDatagramFace` — Shadowsocks UDP is a single socket carrying many
//! users' independently-keyed packets (`salt || AEAD(socks_address || payload)`).
//! So it is a direct-drive server in the packet loop's shape, not
//! an `InboundAcceptor`: each packet is trial-decrypted against the user table
//! (trying a learned `client -> user` hint in `O(1)` first), checked against a
//! listener-private bounded `SaltFilter` isolated from TCP, relayed on the
//! `LearnedUdpFlows` + `PumpDatagrams` direct fast path once established, and
//! drained by a single event-driven responder task over this listener's
//! dedicated `ReadyHub`.
//!
//! Not server-gated: like the Shadowsocks TCP acceptor it needs no TLS, so a
//! deployment composes it in any build via `CoreInbound::Shadowsocks`.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::device::learned_udp::LearnedUdpFlows;
#[cfg(test)]
use crate::protocols::shadowsocks::acceptor::ShadowsocksUserTable;
use crate::protocols::shadowsocks::acceptor::{
    SaltFilter, ShadowsocksReloadableUsers, SALT_FILTER_CAPACITY,
};
use crate::protocols::shadowsocks::codec::seal_udp_packet;
use crate::target::ConnectTarget;
use crate::udp::{
    drain_udp_hub_responses, send_udp_flow_datagram_for_hub, PumpSend, PumpUdpSend, ReadyHub,
    UdpDatagram, UdpSessionTable,
};
use crate::NativeCoreDevice;

/// Room for a jumbo datagram plus the salt/tag/address envelope (mirrors the
/// connector's receive buffer).
const SHADOWSOCKS_UDP_BUFFER: usize = 64 * 1024;
const UDP_DRAIN_MAX_DATAGRAMS: usize = 256;

static NEXT_LISTENER: AtomicU64 = AtomicU64::new(1);

/// RAII teardown guard shared by both Classic AEAD and SS2022 UDP listeners.
/// Cancels the hub drain, aborts the background responder task, and reclaims
/// every Core UDP session opened under `prefix` even if the listener future is
/// dropped mid-flight without reaching the end of its receive loop.
pub(super) struct UdpListenerGuard {
    drain_cancel: CancellationToken,
    responder: Option<JoinHandle<()>>,
    udp_table: UdpSessionTable,
    prefix: String,
}

impl UdpListenerGuard {
    pub(super) fn new(
        drain_cancel: CancellationToken,
        responder: JoinHandle<()>,
        udp_table: UdpSessionTable,
        prefix: String,
    ) -> Self {
        Self {
            drain_cancel,
            responder: Some(responder),
            udp_table,
            prefix,
        }
    }

    pub(super) fn poll_responder(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        match &mut self.responder {
            Some(handle) => Pin::new(handle).poll(cx).map(|_| ()),
            None => Poll::Ready(()),
        }
    }

    pub(super) async fn shutdown(mut self) {
        self.drain_cancel.cancel();
        if let Some(responder) = self.responder.take() {
            responder.abort();
            let _ = responder.await;
        }
    }
}

impl Drop for UdpListenerGuard {
    fn drop(&mut self) {
        self.drain_cancel.cancel();
        if let Some(responder) = self.responder.take() {
            responder.abort();
        }
        self.udp_table.close_flows_with_prefix(&self.prefix);
    }
}

#[cfg(test)]
pub(crate) async fn serve_shadowsocks_udp(
    socket: Arc<UdpSocket>,
    device: NativeCoreDevice,
    table: Arc<ShadowsocksUserTable>,
    auth_failures: Arc<AtomicU64>,
    shutdown_rx: watch::Receiver<bool>,
) {
    serve_shadowsocks_udp_with_capacity(
        socket,
        device,
        ShadowsocksReloadableUsers::new(table),
        auth_failures,
        1024,
        shutdown_rx,
    )
    .await;
}

pub(crate) async fn serve_shadowsocks_udp_with_capacity(
    socket: Arc<UdpSocket>,
    device: NativeCoreDevice,
    users: Arc<ShadowsocksReloadableUsers>,
    auth_failures: Arc<AtomicU64>,
    max_sessions: usize,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    if users.method().is_aead_2022() {
        super::aead2022::serve_with_capacity(
            socket,
            device,
            users,
            auth_failures,
            max_sessions,
            shutdown_rx,
        )
        .await;
        return;
    }

    let method = users.method();
    let salt_len = method.salt_len();
    let udp_salts = SaltFilter::new(max_sessions.max(SALT_FILTER_CAPACITY));
    let prefix = format!("ss-udp/{}/", NEXT_LISTENER.fetch_add(1, Ordering::Relaxed));
    let hub = ReadyHub::default();
    let udp_table = device.udp_session_table();
    let drain_cancel = CancellationToken::new();

    // One event-driven responder task for the entire listener, parked on `hub`
    // with zero per-user idle polling tasks.
    let responder = {
        let udp_table = udp_table.clone();
        let hub = hub.clone();
        let socket = Arc::clone(&socket);
        let users = Arc::clone(&users);
        let prefix = prefix.clone();
        let cancel = drain_cancel.clone();
        tokio::spawn(async move {
            while let Some(responses) =
                drain_udp_hub_responses(&udp_table, &hub, UDP_DRAIN_MAX_DATAGRAMS, &cancel).await
            {
                let table = users.load();
                for response in responses {
                    let Some(user_name) = response
                        .flow_id
                        .as_deref()
                        .and_then(|id| parse_flow_user_name(id, &prefix))
                    else {
                        continue;
                    };
                    let Some(key) = table.user_key_by_name(user_name) else {
                        continue;
                    };
                    if let Ok(packet) =
                        seal_udp_packet(method, key, &response.source_endpoint, &response.payload)
                    {
                        let _ = socket.send_to(&packet, response.source).await;
                    }
                }
            }
        })
    };
    let mut guard =
        UdpListenerGuard::new(drain_cancel, responder, udp_table.clone(), prefix.clone());

    let mut buffer = vec![0_u8; SHADOWSOCKS_UDP_BUFFER];
    let mut seen_version = users.version();
    let mut active_users: std::collections::HashMap<Arc<str>, Arc<[u8]>> =
        std::collections::HashMap::new();
    let mut client_hints: LearnedUdpFlows<usize, SocketAddr> = LearnedUdpFlows::new();
    let mut learned: LearnedUdpFlows<PumpUdpSend, (Arc<str>, SocketAddr, ConnectTarget)> =
        LearnedUdpFlows::new();

    loop {
        let received = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => break,
            _ = std::future::poll_fn(|cx| guard.poll_responder(cx)) => break,
            () = users.reloaded() => {
                seen_version = users.version();
                let current_table = users.load();
                active_users.retain(|user_name, user_key| {
                    if current_table.contains_user_key(user_name, user_key) {
                        true
                    } else {
                        udp_table.close_flows_with_prefix(&format!("{prefix}{user_name}/"));
                        false
                    }
                });
                drop(current_table);
                client_hints = LearnedUdpFlows::new();
                learned = LearnedUdpFlows::new();
                continue;
            }
            received = socket.recv_from(&mut buffer) => received,
        };
        let (read, client) = match received {
            Ok(pair) => pair,
            Err(error) => {
                crate::outbound::after_receive_error(&error).await;
                continue;
            }
        };
        let current_version = users.version();
        if current_version != seen_version {
            seen_version = current_version;
            let current_table = users.load();
            active_users.retain(|user_name, user_key| {
                if current_table.contains_user_key(user_name, user_key) {
                    true
                } else {
                    udp_table.close_flows_with_prefix(&format!("{prefix}{user_name}/"));
                    false
                }
            });
            drop(current_table);
            client_hints = LearnedUdpFlows::new();
            learned = LearnedUdpFlows::new();
        }
        let table = users.load();
        let hint = client_hints.used(&client).copied();
        let Some((user_index, user, target, payload)) =
            table.open_udp_indexed(hint, &buffer[..read])
        else {
            auth_failures.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let user_key = Arc::clone(&table.users[user_index].key);
        drop(table);
        if udp_salts.is_replay(&buffer[..salt_len]) {
            continue;
        }
        if hint != Some(user_index) {
            client_hints.learn(client, user_index);
        }

        let flow_key = (Arc::clone(&user), client, target.clone());
        if let Some(pump_send) = learned.used(&flow_key) {
            match pump_send.send(&udp_table, &payload) {
                PumpSend::Sent | PumpSend::Queued | PumpSend::Dropped => continue,
                PumpSend::Stale => learned.forget(&flow_key),
            }
        }

        active_users.insert(Arc::clone(&user), user_key);
        let flow_id = format!("{prefix}{user}/{client}");
        let user_opt = Some(user);
        let target_for_learn = target.clone();
        let flow_id_for_learn = flow_id.clone();
        let user_for_learn = user_opt.clone();
        let datagram = UdpDatagram {
            flow_id: Some(flow_id),
            #[cfg(test)]
            pump_queue: None,
            inbound: "udp-associate",
            user: user_opt,
            sub_session: None,
            source: client,
            target,
            payload,
            process_name: None,
            process_path: None,
        };
        let learned_send = {
            let runtime = device.pinned_runtime();
            let _ = send_udp_flow_datagram_for_hub(&runtime, datagram, hub.clone()).await;
            udp_table.face_pump_send(
                &runtime,
                &user_for_learn,
                &flow_id_for_learn,
                None,
                client,
                &target_for_learn,
            )
        };
        if let Some(pump_send) = learned_send {
            learned.learn(flow_key, pump_send);
        }
    }

    guard.shutdown().await;
}

pub(super) async fn wait_for_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    if *shutdown_rx.borrow() {
        return;
    }
    loop {
        if shutdown_rx.changed().await.is_err() || *shutdown_rx.borrow() {
            return;
        }
    }
}

fn parse_flow_user_name<'a>(flow_id: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = flow_id.strip_prefix(prefix)?;
    // `SocketAddr` formatting never contains '/', so splitting at the last '/'
    // unambiguously recovers any UTF-8 username.
    let (name, _) = rest.rsplit_once('/')?;
    Some(name)
}
