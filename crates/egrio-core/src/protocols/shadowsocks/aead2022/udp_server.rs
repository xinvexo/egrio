//! Session-based SS2022 server UDP. The wire session survives client NAT
//! rebinding; Egrio's core flow keeps its original source and stable flow ID.
//!
//! Uses a single event-driven responder task over a listener-dedicated
//! `ReadyHub`, `O(1)` `client -> user` trial-decryption hints into a reusable
//! scratch buffer, `(user_name, client_session_id)` session indexing with
//! inline `Arc<UdpCipher>` handles, RAII teardown guards, and
//! `LearnedUdpFlows` + `PumpDatagrams` zero-copy fast sends on established
//! flows.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aws_lc_rs::cipher::EncryptingKey;
use shadowsocks_crypto::v2::udp::UdpCipher;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use super::replay::ReplayWindow;
use super::udp::SESSION_TTL;
use super::udp_wire::{
    min_client_wire_len, now_unix_secs, open_client_packet_for_user, seal_server_packet,
    ClientOpenOutcome, ClientPacketMeta, UdpUserCrypto,
};
use crate::device::learned_udp::LearnedUdpFlows;
use crate::protocols::shadowsocks::acceptor::{ShadowsocksReloadableUsers, ShadowsocksUserTable};
use crate::protocols::shadowsocks::udp::{wait_for_shutdown, UdpListenerGuard};
use crate::target::ConnectTarget;
use crate::udp::{
    drain_udp_hub_responses, send_udp_flow_datagram_for_hub, PumpSend, PumpUdpSend, ReadyHub,
    UdpDatagram,
};
use crate::NativeCoreDevice;

#[cfg(test)]
const MAX_SESSIONS: usize = 1024;
const UDP_DRAIN_MAX_DATAGRAMS: usize = 256;
/// Minimum silence before a full SS2022 UDP session table evicts its oldest
/// session (`> 2 * 30s` SIP022 timestamp window, so no packet accepted before
/// `last_seen` can ever pass timestamp validation as a fresh session).
const QUIET_SESSION_YIELD: Duration = Duration::from_secs(61);
static NEXT_LISTENER: AtomicU64 = AtomicU64::new(1);

type SessionKey = (Arc<str>, u64);

struct Session {
    flow_id: Arc<str>,
    user_name: Arc<str>,
    user_key: Arc<[u8]>,
    client_cipher: Arc<UdpCipher>,
    server_cipher: Arc<UdpCipher>,
    aes_header_enc: Option<Arc<EncryptingKey>>,
    client_id: u64,
    server_id: u64,
    next_packet: u64,
    source: SocketAddr,
    client: SocketAddr,
    replay: ReplayWindow,
    last_seen: Instant,
}

struct Sessions {
    max_sessions: usize,
    entries: HashMap<SessionKey, Session>,
    by_flow_id: HashMap<String, SessionKey>,
}

impl Sessions {
    fn new(max_sessions: usize) -> Self {
        Self {
            max_sessions: max_sessions.max(1),
            entries: HashMap::new(),
            by_flow_id: HashMap::new(),
        }
    }

    fn client_cipher(
        &self,
        user_name: &Arc<str>,
        user_key: &[u8],
        client_session_id: u64,
    ) -> Option<Arc<UdpCipher>> {
        let session = self
            .entries
            .get(&(Arc::clone(user_name), client_session_id))?;
        (session.user_key.as_ref() == user_key).then(|| Arc::clone(&session.client_cipher))
    }

    #[allow(clippy::too_many_arguments)]
    fn admit(
        &mut self,
        prefix: &str,
        user_name: Arc<str>,
        user_key: Arc<[u8]>,
        user_crypto: &UdpUserCrypto,
        client_cipher: Arc<UdpCipher>,
        meta: ClientPacketMeta,
        client: SocketAddr,
        now: Instant,
    ) -> (Option<(SocketAddr, Arc<str>)>, Vec<Arc<str>>) {
        let key = (Arc::clone(&user_name), meta.client_session_id);
        if let Some(session) = self.entries.get_mut(&key) {
            if session.user_key == user_key {
                if !session.replay.accept(meta.packet_id) {
                    return (None, Vec::new());
                }
                session.client = client;
                session.last_seen = now;
                return (
                    Some((session.source, Arc::clone(&session.flow_id))),
                    Vec::new(),
                );
            }
            // User's PSK rotated: evict old session before admitting fresh one.
            let mut evicted = Vec::new();
            if let Some(removed) = self.entries.remove(&key) {
                self.by_flow_id.remove(&*removed.flow_id);
                evicted.push(removed.flow_id);
            }
            return self.insert_fresh(
                prefix,
                key,
                user_name,
                user_key,
                user_crypto,
                client_cipher,
                meta,
                client,
                now,
                evicted,
            );
        }
        let mut evicted = Vec::new();
        if self.entries.len() >= self.max_sessions {
            evicted = self.sweep_expired(now);
            if self.entries.len() >= self.max_sessions {
                let quiet_victim = self
                    .entries
                    .iter()
                    .filter(|(_, s)| {
                        now.saturating_duration_since(s.last_seen) >= QUIET_SESSION_YIELD
                    })
                    .min_by_key(|(_, s)| s.last_seen)
                    .map(|(k, _)| k.clone());
                let Some(victim_key) = quiet_victim else {
                    return (None, evicted);
                };
                if let Some(removed) = self.entries.remove(&victim_key) {
                    self.by_flow_id.remove(&*removed.flow_id);
                    evicted.push(removed.flow_id);
                }
            }
        }
        self.insert_fresh(
            prefix,
            key,
            user_name,
            user_key,
            user_crypto,
            client_cipher,
            meta,
            client,
            now,
            evicted,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_fresh(
        &mut self,
        prefix: &str,
        key: SessionKey,
        user_name: Arc<str>,
        user_key: Arc<[u8]>,
        user_crypto: &UdpUserCrypto,
        client_cipher: Arc<UdpCipher>,
        meta: ClientPacketMeta,
        client: SocketAddr,
        now: Instant,
        evicted: Vec<Arc<str>>,
    ) -> (Option<(SocketAddr, Arc<str>)>, Vec<Arc<str>>) {
        let mut replay = ReplayWindow::default();
        if !replay.accept(meta.packet_id) {
            return (None, evicted);
        }
        let server_id: u64 = rand::random();
        let server_cipher = user_crypto.new_session_cipher(&user_key, server_id);
        let aes_header_enc = user_crypto.aes_header_enc();
        let flow_str = format!("{prefix}{user_name}/{:016x}/", meta.client_session_id);
        let flow_id: Arc<str> = Arc::from(flow_str.as_str());
        self.by_flow_id.insert(flow_str, key.clone());
        self.entries.insert(
            key,
            Session {
                flow_id: Arc::clone(&flow_id),
                user_name,
                user_key,
                client_cipher,
                server_cipher,
                aes_header_enc,
                client_id: meta.client_session_id,
                server_id,
                next_packet: 0,
                source: client,
                client,
                replay,
                last_seen: now,
            },
        );
        (Some((client, flow_id)), evicted)
    }

    fn retain_active_users(&mut self, table: &ShadowsocksUserTable) -> Vec<Arc<str>> {
        let mut removed_flows = Vec::new();
        let by_flow_id = &mut self.by_flow_id;
        self.entries.retain(|_, session| {
            if table.contains_user_key(&session.user_name, &session.user_key) {
                true
            } else {
                by_flow_id.remove(&*session.flow_id);
                removed_flows.push(Arc::clone(&session.flow_id));
                false
            }
        });
        removed_flows
    }

    fn sweep_expired(&mut self, now: Instant) -> Vec<Arc<str>> {
        let mut expired = Vec::new();
        let by_flow_id = &mut self.by_flow_id;
        self.entries.retain(|_, session| {
            if now.saturating_duration_since(session.last_seen) >= SESSION_TTL {
                by_flow_id.remove(&*session.flow_id);
                expired.push(Arc::clone(&session.flow_id));
                false
            } else {
                true
            }
        });
        expired
    }
}

#[cfg(test)]
pub(in crate::protocols::shadowsocks) async fn serve(
    socket: Arc<UdpSocket>,
    device: NativeCoreDevice,
    table: Arc<ShadowsocksUserTable>,
    auth_failures: Arc<AtomicU64>,
    shutdown: watch::Receiver<bool>,
) {
    serve_with_capacity(
        socket,
        device,
        ShadowsocksReloadableUsers::new(table),
        auth_failures,
        MAX_SESSIONS,
        shutdown,
    )
    .await;
}

pub(in crate::protocols::shadowsocks) async fn serve_with_capacity(
    socket: Arc<UdpSocket>,
    device: NativeCoreDevice,
    users: Arc<ShadowsocksReloadableUsers>,
    auth_failures: Arc<AtomicU64>,
    max_sessions: usize,
    mut shutdown: watch::Receiver<bool>,
) {
    let prefix = format!(
        "ss2022-udp/{}/",
        NEXT_LISTENER.fetch_add(1, Ordering::Relaxed)
    );
    let sessions = Arc::new(Mutex::new(Sessions::new(max_sessions)));
    let hub = ReadyHub::default();
    let udp_table = device.udp_session_table();
    let drain_cancel = CancellationToken::new();

    let responder = {
        let socket = Arc::clone(&socket);
        let udp_table = udp_table.clone();
        let users = Arc::clone(&users);
        let sessions = Arc::clone(&sessions);
        let hub = hub.clone();
        let cancel = drain_cancel.clone();
        tokio::spawn(async move {
            while let Some(responses) =
                drain_udp_hub_responses(&udp_table, &hub, UDP_DRAIN_MAX_DATAGRAMS, &cancel).await
            {
                let table = users.load();
                let now_secs = now_unix_secs();
                for response in responses {
                    let Some(flow_id) = response.flow_id.as_deref() else {
                        continue;
                    };
                    let state = {
                        let mut guard = sessions.lock().expect("SS2022 sessions mutex");
                        guard.by_flow_id.get(flow_id).cloned().and_then(|key| {
                            let session = guard.entries.get_mut(&key)?;
                            if !table.contains_user_key(&session.user_name, &session.user_key) {
                                return None;
                            }
                            let packet_id = session.next_packet;
                            session.next_packet = packet_id.checked_add(1)?;
                            Some((
                                Arc::clone(&session.server_cipher),
                                session.aes_header_enc.clone(),
                                session.server_id,
                                packet_id,
                                session.client_id,
                                session.client,
                            ))
                        })
                    };
                    let Some((
                        server_cipher,
                        aes_header_enc,
                        server_id,
                        packet_id,
                        client_id,
                        client,
                    )) = state
                    else {
                        continue;
                    };
                    if let Ok(packet) = seal_server_packet(
                        &server_cipher,
                        aes_header_enc.as_deref(),
                        server_id,
                        packet_id,
                        client_id,
                        &response.source_endpoint,
                        &response.payload,
                        now_secs,
                    ) {
                        let _ = socket.send_to(&packet, client).await;
                    }
                }
            }
        })
    };
    let mut guard =
        UdpListenerGuard::new(drain_cancel, responder, udp_table.clone(), prefix.clone());

    let mut buffer = vec![0_u8; 65536];
    let mut scratch = Vec::with_capacity(65536);
    let mut seen_version = users.version();
    let mut client_hints: LearnedUdpFlows<usize, SocketAddr> = LearnedUdpFlows::new();
    let mut learned: LearnedUdpFlows<PumpUdpSend, (Arc<str>, u64, ConnectTarget)> =
        LearnedUdpFlows::new();
    let mut sweep = tokio::time::interval(Duration::from_secs(1));

    loop {
        let received = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown) => break,
            _ = std::future::poll_fn(|cx| guard.poll_responder(cx)) => break,
            () = users.reloaded() => {
                seen_version = users.version();
                client_hints = LearnedUdpFlows::new();
                learned = LearnedUdpFlows::new();
                let current_table = users.load();
                let removed = sessions
                    .lock()
                    .expect("SS2022 sessions mutex")
                    .retain_active_users(&current_table);
                drop(current_table);
                for id in removed {
                    udp_table.close_flows_with_prefix(&id);
                }
                continue;
            }
            _ = sweep.tick() => {
                let now = Instant::now();
                let expired = sessions
                    .lock()
                    .expect("SS2022 sessions mutex")
                    .sweep_expired(now);
                for id in expired {
                    udp_table.close_flows_with_prefix(&id);
                }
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
            client_hints = LearnedUdpFlows::new();
            learned = LearnedUdpFlows::new();
            let current_table = users.load();
            let removed = sessions
                .lock()
                .expect("SS2022 sessions mutex")
                .retain_active_users(&current_table);
            drop(current_table);
            for id in removed {
                udp_table.close_flows_with_prefix(&id);
            }
        }

        let table = users.load();
        let hint = client_hints.used(&client).copied();
        let opened = match try_decrypt_ss2022(
            &table,
            &sessions,
            hint,
            &buffer[..read],
            &mut scratch,
            now_unix_secs(),
        ) {
            DecryptOutcome::Unauthenticated => {
                auth_failures.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            DecryptOutcome::InvalidAuthenticated => continue,
            DecryptOutcome::Authenticated(opened) => opened,
        };
        let DecryptedClientPacket {
            user_index,
            meta,
            target,
            payload_range,
            client_cipher,
        } = opened;
        let user = &table.users[user_index];
        let user_name = Arc::clone(&user.name);
        let user_key = Arc::clone(&user.key);
        let Some(user_crypto) = user.udp_2022.as_ref().map(Arc::clone) else {
            continue;
        };
        drop(table);
        if hint != Some(user_index) {
            client_hints.learn(client, user_index);
        }

        let now = Instant::now();
        let (admitted, evicted) = sessions.lock().expect("SS2022 sessions mutex").admit(
            &prefix,
            Arc::clone(&user_name),
            user_key,
            &user_crypto,
            client_cipher,
            meta,
            client,
            now,
        );
        for id in evicted {
            udp_table.close_flows_with_prefix(&id);
        }
        let Some((source, flow_id)) = admitted else {
            continue;
        };

        let flow_key = (
            Arc::clone(&user_name),
            meta.client_session_id,
            target.clone(),
        );
        if let Some(pump_send) = learned.used(&flow_key) {
            match pump_send.send(&udp_table, &scratch[payload_range.clone()]) {
                PumpSend::Sent | PumpSend::Queued | PumpSend::Dropped => continue,
                PumpSend::Stale => learned.forget(&flow_key),
            }
        }

        let user_opt = Some(user_name);
        let user_for_learn = user_opt.clone();
        let target_for_learn = target.clone();
        let flow_id_str = flow_id.to_string();
        let flow_id_for_learn = flow_id.clone();
        let datagram = UdpDatagram {
            flow_id: Some(flow_id_str),
            #[cfg(test)]
            pump_queue: None,
            inbound: "udp-associate",
            user: user_opt,
            sub_session: None,
            source,
            target,
            payload: scratch[payload_range].to_vec(),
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
                source,
                &target_for_learn,
            )
        };
        if let Some(pump_send) = learned_send {
            learned.learn(flow_key, pump_send);
        }
    }

    guard.shutdown().await;
}

struct DecryptedClientPacket {
    user_index: usize,
    meta: ClientPacketMeta,
    target: ConnectTarget,
    payload_range: Range<usize>,
    client_cipher: Arc<UdpCipher>,
}

enum DecryptOutcome {
    Unauthenticated,
    InvalidAuthenticated,
    Authenticated(DecryptedClientPacket),
}

fn try_decrypt_ss2022(
    table: &ShadowsocksUserTable,
    sessions: &Mutex<Sessions>,
    hint: Option<usize>,
    ciphertext: &[u8],
    scratch: &mut Vec<u8>,
    now_secs: u64,
) -> DecryptOutcome {
    if ciphertext.len() < min_client_wire_len(table.method()) {
        return DecryptOutcome::Unauthenticated;
    }

    let try_user = |idx: usize, scratch: &mut Vec<u8>| -> ClientOpenOutcome {
        let user = &table.users[idx];
        let Some(user_crypto) = user.udp_2022.as_deref() else {
            return ClientOpenOutcome::Unauthenticated;
        };
        open_client_packet_for_user(
            user_crypto,
            &user.key,
            ciphertext,
            scratch,
            now_secs,
            |client_session_id| {
                sessions
                    .lock()
                    .expect("SS2022 sessions mutex")
                    .client_cipher(&user.name, &user.key, client_session_id)
            },
        )
    };

    if let Some(idx) = hint.filter(|&idx| idx < table.users.len()) {
        match try_user(idx, scratch) {
            ClientOpenOutcome::Authenticated {
                meta,
                target,
                payload_range,
                client_cipher,
            } => {
                return DecryptOutcome::Authenticated(DecryptedClientPacket {
                    user_index: idx,
                    meta,
                    target,
                    payload_range,
                    client_cipher,
                });
            }
            ClientOpenOutcome::InvalidAuthenticated => return DecryptOutcome::InvalidAuthenticated,
            ClientOpenOutcome::Unauthenticated => {}
        }
    }

    for idx in 0..table.users.len() {
        if Some(idx) == hint {
            continue;
        }
        match try_user(idx, scratch) {
            ClientOpenOutcome::Authenticated {
                meta,
                target,
                payload_range,
                client_cipher,
            } => {
                return DecryptOutcome::Authenticated(DecryptedClientPacket {
                    user_index: idx,
                    meta,
                    target,
                    payload_range,
                    client_cipher,
                });
            }
            ClientOpenOutcome::InvalidAuthenticated => return DecryptOutcome::InvalidAuthenticated,
            ClientOpenOutcome::Unauthenticated => {}
        }
    }

    DecryptOutcome::Unauthenticated
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use shadowsocks_crypto::CipherKind;

    use super::*;

    #[test]
    fn ss2022_sessions_evict_quiet_session_past_replay_horizon_while_keeping_fresh_windows() {
        let mut sessions = Sessions::new(2);
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 40_000));
        let t0 = Instant::now();

        let method = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let user: Arc<str> = "alice".into();
        let key: Arc<[u8]> = Arc::from([0x11_u8; 16]);
        let crypto = UdpUserCrypto::new(method, &key).unwrap();
        let cipher_for = |session_id| crypto.new_session_cipher(&key, session_id);

        let c1 = ClientPacketMeta {
            client_session_id: 1,
            packet_id: 1,
        };
        assert!(sessions
            .admit(
                "ss/",
                Arc::clone(&user),
                Arc::clone(&key),
                &crypto,
                cipher_for(1),
                c1,
                addr,
                t0,
            )
            .0
            .is_some());

        let c2 = ClientPacketMeta {
            client_session_id: 2,
            packet_id: 1,
        };
        assert!(sessions
            .admit(
                "ss/",
                Arc::clone(&user),
                Arc::clone(&key),
                &crypto,
                cipher_for(2),
                c2,
                addr,
                t0 + Duration::from_secs(10),
            )
            .0
            .is_some());

        // Within the 61s replay horizon, both windows are live -> new session is refused.
        let c3 = ClientPacketMeta {
            client_session_id: 3,
            packet_id: 1,
        };
        assert!(sessions
            .admit(
                "ss/",
                Arc::clone(&user),
                Arc::clone(&key),
                &crypto,
                cipher_for(3),
                c3,
                addr,
                t0 + Duration::from_secs(30),
            )
            .0
            .is_none());

        // Past 61s for session 1 (while session 2 was seen 52s ago), session 1 yields cleanly.
        let (admitted, evicted) = sessions.admit(
            "ss/",
            Arc::clone(&user),
            Arc::clone(&key),
            &crypto,
            cipher_for(3),
            c3,
            addr,
            t0 + Duration::from_secs(62),
        );
        assert!(admitted.is_some());
        assert_eq!(evicted.len(), 1);
        assert!(evicted[0].contains("/0000000000000001/"));
        assert!(sessions.entries.contains_key(&(Arc::clone(&user), 2)));
        assert!(sessions.entries.contains_key(&(user, 3)));
    }
}
