//! Server-side VLESS v0 acceptor (`InboundAcceptor` + `ServerProtocolAcceptor`):
//! authenticates the 16-byte client UUID against a static user table, enforces
//! per-user `xtls-rprx-vision` flow policy, and yields a proxied TCP stream
//! (`CMD_TCP`) or an authenticated UDP datagram face (`CMD_MUX` XUDP full-cone
//! EIM/EIF or standard `CMD_UDP` single-target framing).

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::attribution::ClientOwner;
use crate::inbound::acceptor::{
    AcceptedDatagramFace, AcceptedStream, BoxedInboundStream, InboundAcceptor, InboundDatagram,
    InboundDatagramEvent, InboundDatagramReceiver, InboundDatagramResponder, InboundFuture,
    InboundReplyPlan, InboundSession,
};
use crate::inbound::carrier::ServerProtocolAcceptor;
use crate::protocols::framed_udp::{FramedDatagramReader, FramedWriteBuf};
use crate::protocols::vless::codec::{
    append_vless_udp_frame, read_client_auth, read_client_request, VlessServerStream,
    VlessUdpCodec, CMD_MUX, CMD_TCP, CMD_UDP, VISION_FLOW, VISION_FLOW_UDP443,
};
use crate::protocols::vless::vision::VisionStream;
use crate::protocols::vless::xudp::{
    append_xudp_frame_for_session, XudpFrame, XudpFrameReader, STATUS_NEW,
};
use crate::target::ConnectTarget;
use crate::tls::SpliceableStream;

/// Maximum concurrent sub-session fallback targets remembered per `CMD_MUX` stream.
const MAX_XUDP_SUBSESSIONS: usize = 512;
const NONE_IDX: u16 = u16::MAX;

struct SubSessionNode {
    session_id: u16,
    target: ConnectTarget,
    prev: u16,
    next: u16,
}

/// Bounded `O(1)` LRU table mapping XUDP `session_id` -> fallback `ConnectTarget`.
struct XudpSubSessionTargets {
    capacity: usize,
    by_session: HashMap<u16, u16>,
    nodes: Vec<SubSessionNode>,
    free: Vec<u16>,
    lru_head: u16,
    mru_tail: u16,
}

impl Default for XudpSubSessionTargets {
    fn default() -> Self {
        Self::with_capacity(MAX_XUDP_SUBSESSIONS)
    }
}

impl XudpSubSessionTargets {
    fn with_capacity(capacity: usize) -> Self {
        let capacity = capacity.clamp(1, (NONE_IDX - 1) as usize);
        Self {
            capacity,
            by_session: HashMap::new(),
            nodes: Vec::new(),
            free: Vec::new(),
            lru_head: NONE_IDX,
            mru_tail: NONE_IDX,
        }
    }

    fn detach(&mut self, idx: u16) {
        let prev = self.nodes[idx as usize].prev;
        let next = self.nodes[idx as usize].next;
        if prev != NONE_IDX {
            self.nodes[prev as usize].next = next;
        } else {
            self.lru_head = next;
        }
        if next != NONE_IDX {
            self.nodes[next as usize].prev = prev;
        } else {
            self.mru_tail = prev;
        }
        self.nodes[idx as usize].prev = NONE_IDX;
        self.nodes[idx as usize].next = NONE_IDX;
    }

    fn attach_mru(&mut self, idx: u16) {
        self.nodes[idx as usize].prev = self.mru_tail;
        self.nodes[idx as usize].next = NONE_IDX;
        if self.mru_tail != NONE_IDX {
            self.nodes[self.mru_tail as usize].next = idx;
        } else {
            self.lru_head = idx;
        }
        self.mru_tail = idx;
    }

    fn touch(&mut self, idx: u16) {
        if self.mru_tail != idx {
            self.detach(idx);
            self.attach_mru(idx);
        }
    }

    fn set(&mut self, session_id: u16, target: ConnectTarget) {
        if let Some(&idx) = self.by_session.get(&session_id) {
            self.nodes[idx as usize].target = target;
            self.touch(idx);
            return;
        }
        let idx = if self.by_session.len() >= self.capacity {
            let victim = self.lru_head;
            debug_assert_ne!(victim, NONE_IDX);
            self.detach(victim);
            let old_sid = self.nodes[victim as usize].session_id;
            self.by_session.remove(&old_sid);
            self.nodes[victim as usize] = SubSessionNode {
                session_id,
                target,
                prev: NONE_IDX,
                next: NONE_IDX,
            };
            victim
        } else if let Some(slot) = self.free.pop() {
            self.nodes[slot as usize] = SubSessionNode {
                session_id,
                target,
                prev: NONE_IDX,
                next: NONE_IDX,
            };
            slot
        } else {
            let slot = self.nodes.len() as u16;
            self.nodes.push(SubSessionNode {
                session_id,
                target,
                prev: NONE_IDX,
                next: NONE_IDX,
            });
            slot
        };
        self.attach_mru(idx);
        self.by_session.insert(session_id, idx);
    }

    fn touch_or_insert(&mut self, session_id: u16, target: &ConnectTarget) {
        if let Some(&idx) = self.by_session.get(&session_id) {
            self.touch(idx);
        } else {
            self.set(session_id, target.clone());
        }
    }

    fn get_and_touch(&mut self, session_id: u16) -> Option<&ConnectTarget> {
        let &idx = self.by_session.get(&session_id)?;
        self.touch(idx);
        Some(&self.nodes[idx as usize].target)
    }

    fn remove(&mut self, session_id: u16) {
        if let Some(idx) = self.by_session.remove(&session_id) {
            self.detach(idx);
            self.free.push(idx);
        }
    }
}

#[derive(Debug, Clone)]
struct VlessUserEntry {
    name: Arc<str>,
    vision: bool,
    cancel: CancellationToken,
}

/// Static pre-shared VLESS user table keyed by 16-byte binary UUID.
pub(crate) struct VlessUserTable {
    users: HashMap<[u8; 16], VlessUserEntry>,
    has_vision: bool,
}

impl VlessUserTable {
    pub(crate) fn new() -> Self {
        Self {
            users: HashMap::new(),
            has_vision: false,
        }
    }

    pub(crate) fn with_user(
        mut self,
        name: impl Into<String>,
        uuid_str: &str,
        flow: Option<&str>,
    ) -> Result<Self, String> {
        let name = name.into();
        if name.trim().is_empty() {
            return Err("VLESS user name must not be empty".into());
        }
        let parsed = Uuid::parse_str(uuid_str.trim())
            .map_err(|error| format!("invalid VLESS UUID for user '{name}': {error}"))?;
        let vision = match flow.map(str::trim).filter(|s| !s.is_empty()) {
            None => false,
            Some(VISION_FLOW) | Some(VISION_FLOW_UDP443) => true,
            Some(other) => {
                return Err(format!(
                    "unsupported VLESS flow '{other}' for user '{name}'"
                ));
            }
        };
        let key = *parsed.as_bytes();
        if self.users.contains_key(&key) {
            return Err(format!("duplicate VLESS user UUID '{parsed}'"));
        }
        self.has_vision |= vision;
        self.users.insert(
            key,
            VlessUserEntry {
                name: Arc::from(name),
                vision,
                cancel: CancellationToken::new(),
            },
        );
        Ok(self)
    }

    /// The table of a listener's configured users, which name at least one.
    pub(crate) fn from_users(
        entries: &[crate::inbound::listener::VlessInboundUser],
    ) -> Result<Self, String> {
        if entries.is_empty() {
            return Err("VLESS inbound requires at least one user".into());
        }
        entries.iter().try_fold(Self::new(), |table, user| {
            table.with_user(user.name.as_str(), &user.uuid, user.flow.as_deref())
        })
    }

    /// The table that replaces `self` when the listener's users change to
    /// `entries`, and the tokens of the users it no longer has under the
    /// name, UUID and flow they had, for the caller to cancel once it is in
    /// place.
    pub(crate) fn reload_from(
        &self,
        entries: &[crate::inbound::listener::VlessInboundUser],
    ) -> Result<(Self, Vec<CancellationToken>), String> {
        let mut next = Self::from_users(entries)?;
        let mut revoked = Vec::new();
        for (uuid, old) in &self.users {
            match next
                .users
                .get_mut(uuid)
                .filter(|kept| kept.name == old.name && kept.vision == old.vision)
            {
                // The sessions of a user that stays go on under its token.
                Some(kept) => kept.cancel = old.cancel.clone(),
                None => revoked.push(old.cancel.clone()),
            }
        }
        Ok((next, revoked))
    }

    pub(crate) fn has_vision_users(&self) -> bool {
        self.has_vision
    }

    fn authenticate(&self, uuid: &[u8; 16]) -> Option<&VlessUserEntry> {
        self.users.get(uuid)
    }
}

/// Server-side VLESS v0 protocol acceptor over any decrypted carrier stream or
/// [`SpliceableStream`].
pub(crate) struct VlessAcceptor {
    users: arc_swap::ArcSwap<VlessUserTable>,
    auth_failures: Arc<AtomicU64>,
}

impl VlessAcceptor {
    pub(crate) fn new(users: VlessUserTable, auth_failures: Arc<AtomicU64>) -> Self {
        Self {
            users: arc_swap::ArcSwap::from_pointee(users),
            auth_failures,
        }
    }

    pub(crate) fn prepare_reload(
        &self,
        entries: &[crate::inbound::listener::VlessInboundUser],
    ) -> Result<(VlessUserTable, Vec<CancellationToken>), String> {
        self.users.load().reload_from(entries)
    }

    pub(crate) fn reload_users(&self, users: VlessUserTable) {
        self.users.store(Arc::new(users));
    }

    #[cfg(test)]
    pub(crate) fn auth_failures(&self) -> u64 {
        self.auth_failures.load(Ordering::Relaxed)
    }
}

impl fmt::Debug for VlessAcceptor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VlessAcceptor")
            .field("users", &self.users.load().users.len())
            .finish_non_exhaustive()
    }
}

impl InboundAcceptor for VlessAcceptor {
    fn accept(&self, io: BoxedInboundStream) -> InboundFuture<'_, InboundSession> {
        let users = self.users.load_full();
        Box::pin(async move {
            accept_vless_session(VlessOuterStream::Plain(io), &users, &self.auth_failures).await
        })
    }
}

impl ServerProtocolAcceptor for VlessAcceptor {
    fn accept_spliceable(
        &self,
        io: Box<dyn SpliceableStream>,
    ) -> InboundFuture<'_, InboundSession> {
        let users = self.users.load_full();
        Box::pin(async move {
            accept_vless_session(
                VlessOuterStream::Spliceable(io),
                &users,
                &self.auth_failures,
            )
            .await
        })
    }
}

enum VlessOuterStream {
    Plain(BoxedInboundStream),
    Spliceable(Box<dyn SpliceableStream>),
}

impl VlessOuterStream {
    fn as_reader(&mut self) -> &mut (dyn AsyncRead + Unpin + Send) {
        match self {
            Self::Plain(io) => io,
            Self::Spliceable(io) => io,
        }
    }

    fn into_plain(self) -> BoxedInboundStream {
        match self {
            Self::Plain(io) => io,
            Self::Spliceable(io) => Box::new(io),
        }
    }
}

async fn accept_vless_session(
    mut outer: VlessOuterStream,
    users: &VlessUserTable,
    auth_failures: &AtomicU64,
) -> Result<InboundSession, String> {
    let uuid = read_client_auth(outer.as_reader()).await?;
    let Some(user) = users.authenticate(&uuid) else {
        auth_failures.fetch_add(1, Ordering::Relaxed);
        return Err("vless: unknown user UUID".into());
    };

    let request = read_client_request(outer.as_reader()).await?;
    let client_wants_vision = match request.flow.as_deref() {
        None | Some("") => false,
        Some(VISION_FLOW) | Some(VISION_FLOW_UDP443) => true,
        Some(other) => return Err(format!("vless: unsupported client flow '{other}'")),
    };

    match request.command {
        CMD_UDP => {
            if client_wants_vision {
                return Err("vless: xtls-rprx-vision flow is not allowed on CMD_UDP".into());
            }
        }
        CMD_TCP | CMD_MUX => {
            if user.vision && !client_wants_vision {
                return Err("vless: user requires xtls-rprx-vision flow".into());
            }
            if !user.vision && client_wants_vision {
                return Err("vless: user is not configured for xtls-rprx-vision flow".into());
            }
        }
        other => return Err(format!("vless: unsupported command {other}")),
    }

    let payload_stream: BoxedInboundStream = if client_wants_vision {
        let VlessOuterStream::Spliceable(splice_io) = outer else {
            return Err(
                "vless: xtls-rprx-vision requires TCP with spliceable TLS 1.3 or REALITY".into(),
            );
        };
        Box::new(VisionStream::accept(splice_io, uuid))
    } else {
        Box::new(VlessServerStream::new(outer.into_plain()))
    };

    let user_name = Arc::clone(&user.name);
    let user_cancel = user.cancel.clone();
    match request.command {
        CMD_TCP => {
            let target = request
                .target
                .ok_or_else(|| "vless: TCP request missing target".to_string())?;
            Ok(InboundSession::Stream(
                AcceptedStream {
                    inbound: "vless",
                    user: Some(user_name),
                    process: ClientOwner::Known(None),
                    target,
                    io: payload_stream,
                    replies: InboundReplyPlan::default(),
                    reset: None,
                }
                .with_user_cancel(user_cancel),
            ))
        }
        CMD_MUX => {
            let (read_half, write_half) = tokio::io::split(payload_stream);
            Ok(InboundSession::Datagrams(
                AcceptedDatagramFace {
                    inbound: "vless",
                    user: Some(user_name),
                    receiver: Box::new(VlessXudpReceiver {
                        read: Box::new(read_half),
                        frames: XudpFrameReader::default(),
                        sessions: XudpSubSessionTargets::default(),
                    }),
                    responder: Box::new(VlessXudpResponder {
                        writer: FramedWriteBuf::new(Box::new(write_half)),
                    }),
                    idle: Some(crate::relay::RELAY_IDLE_TIMEOUT),
                }
                .with_user_cancel(user_cancel),
            ))
        }
        CMD_UDP => {
            let target = request
                .target
                .ok_or_else(|| "vless: UDP request missing target".to_string())?;
            let (read_half, write_half) = tokio::io::split(payload_stream);
            Ok(InboundSession::Datagrams(
                AcceptedDatagramFace {
                    inbound: "vless",
                    user: Some(user_name),
                    receiver: Box::new(VlessUdpReceiver {
                        read: Box::new(read_half),
                        frames: FramedDatagramReader::default(),
                        target,
                    }),
                    responder: Box::new(VlessUdpResponder {
                        writer: FramedWriteBuf::new(Box::new(write_half)),
                    }),
                    idle: Some(crate::relay::RELAY_IDLE_TIMEOUT),
                }
                .with_user_cancel(user_cancel),
            ))
        }
        other => Err(format!("vless: unsupported command {other}")),
    }
}

struct VlessXudpReceiver {
    read: Box<dyn AsyncRead + Send + Unpin>,
    frames: XudpFrameReader,
    sessions: XudpSubSessionTargets,
}

impl InboundDatagramReceiver for VlessXudpReceiver {
    fn next(&mut self) -> InboundFuture<'_, Option<InboundDatagram>> {
        Box::pin(async move {
            loop {
                match self.next_event().await? {
                    Some(InboundDatagramEvent::Datagram(datagram)) => return Ok(Some(datagram)),
                    Some(InboundDatagramEvent::CloseSubSession(_)) => continue,
                    None => return Ok(None),
                }
            }
        })
    }

    fn next_event(&mut self) -> InboundFuture<'_, Option<InboundDatagramEvent>> {
        Box::pin(async move {
            loop {
                let Some(frame) = self
                    .frames
                    .read_raw_frame(&mut self.read)
                    .await
                    .map_err(|error| error.to_string())?
                else {
                    return Ok(None);
                };
                match frame {
                    XudpFrame::Open {
                        session_id, target, ..
                    } => {
                        if target.host.is_empty() {
                            return Err("vless xudp: StatusNew frame missing target".into());
                        }
                        self.sessions.set(session_id, target);
                    }
                    XudpFrame::Datagram {
                        session_id,
                        status,
                        target,
                        payload,
                        ..
                    } => {
                        let resolved_target = match target.filter(|t| !t.host.is_empty()) {
                            Some(explicit) => {
                                if status == STATUS_NEW {
                                    self.sessions.set(session_id, explicit.clone());
                                } else {
                                    self.sessions.touch_or_insert(session_id, &explicit);
                                }
                                explicit
                            }
                            None => self
                                .sessions
                                .get_and_touch(session_id)
                                .cloned()
                                .ok_or_else(|| {
                                    "vless xudp: datagram frame omitted target before StatusNew"
                                        .to_string()
                                })?,
                        };
                        return Ok(Some(InboundDatagramEvent::Datagram(InboundDatagram {
                            source: None,
                            sub_session: Some(u32::from(session_id)),
                            target: resolved_target,
                            payload,
                        })));
                    }
                    XudpFrame::End { session_id } => {
                        self.sessions.remove(session_id);
                        return Ok(Some(InboundDatagramEvent::CloseSubSession(u32::from(
                            session_id,
                        ))));
                    }
                }
            }
        })
    }
}

struct VlessXudpResponder {
    writer: FramedWriteBuf<Box<dyn AsyncWrite + Send + Unpin>>,
}

impl InboundDatagramResponder for VlessXudpResponder {
    fn respond<'a>(
        &'a self,
        _source: SocketAddr,
        sub_session: Option<u32>,
        from: &'a ConnectTarget,
        payload: &'a [u8],
    ) -> InboundFuture<'a, ()> {
        Box::pin(async move {
            let session_id = u16::try_from(sub_session.unwrap_or(0)).unwrap_or(0);
            self.writer
                .respond_one(|(), buf| {
                    append_xudp_frame_for_session(buf, session_id, false, &[0; 8], from, payload)
                })
                .await
        })
    }

    fn respond_batch<'a>(
        &'a self,
        responses: &'a [crate::udp::UdpFaceResponse],
    ) -> InboundFuture<'a, ()> {
        Box::pin(async move {
            self.writer
                .respond_batch(responses, |(), response, buf| {
                    let session_id = u16::try_from(response.sub_session.unwrap_or(0)).unwrap_or(0);
                    append_xudp_frame_for_session(
                        buf,
                        session_id,
                        false,
                        &[0; 8],
                        &response.source_endpoint,
                        &response.payload,
                    )
                })
                .await
        })
    }
}

/// Standard VLESS `CMD_UDP (0x02)` receiver: `[len: u16 BE][payload]` bound to
/// the single destination in the VLESS request header.
struct VlessUdpReceiver {
    read: Box<dyn AsyncRead + Send + Unpin>,
    frames: FramedDatagramReader<VlessUdpCodec>,
    target: ConnectTarget,
}

impl InboundDatagramReceiver for VlessUdpReceiver {
    fn next(&mut self) -> InboundFuture<'_, Option<InboundDatagram>> {
        Box::pin(async move {
            Ok(self
                .frames
                .next_frame(&mut self.read)
                .await
                .map_err(|error| error.to_string())?
                .map(|payload| InboundDatagram {
                    source: None,
                    sub_session: Some(0),
                    target: self.target.clone(),
                    payload,
                }))
        })
    }
}

struct VlessUdpResponder {
    writer: FramedWriteBuf<Box<dyn AsyncWrite + Send + Unpin>>,
}

impl InboundDatagramResponder for VlessUdpResponder {
    fn respond<'a>(
        &'a self,
        _source: SocketAddr,
        _sub_session: Option<u32>,
        _from: &'a ConnectTarget,
        payload: &'a [u8],
    ) -> InboundFuture<'a, ()> {
        Box::pin(async move {
            self.writer
                .respond_one(|(), buf| append_vless_udp_frame(buf, payload))
                .await
        })
    }

    fn respond_batch<'a>(
        &'a self,
        responses: &'a [crate::udp::UdpFaceResponse],
    ) -> InboundFuture<'a, ()> {
        Box::pin(async move {
            self.writer
                .respond_batch(responses, |(), response, buf| {
                    append_vless_udp_frame(buf, &response.payload)
                })
                .await
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use rustls_pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use super::*;
    use crate::certificate::{server_config_from_pem, server_tls13_config_from_pem};
    use crate::egress::EgressRuntime;
    use crate::inbound::carrier::{ComposedStreamInbound, ServerStreamSecurity};
    use crate::inbound::listener::RealityServerConfig;
    use crate::outbound::Dialer;
    use crate::outbound::OutboundConnector;
    use crate::profile::{NodeTlsOptions, RealityNodeOptions, VlessNodeOptions};
    use crate::protocols::vless::VlessConnector;
    use crate::test_support::self_signed_pem;
    use crate::tls::reality_server::RealityServer;

    const USER_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

    #[test]
    fn a_reload_keeps_the_token_of_a_user_that_stays_and_returns_the_others() {
        const RENAMED_UUID: &str = "0e6f5a51-2c0c-4f3e-9d7b-51c0a1f4b7a2";
        const REFLOWED_UUID: &str = "5b0c1f7e-8a3d-4c59-b6a4-0d1e2f3a4b5c";
        const LEAVES_UUID: &str = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d";
        const NEW_UUID: &str = "3c2d1e0f-9a8b-4c6d-9e4f-a3b8c2d1e0f9";
        let user = |name: &str, uuid: &str, flow: Option<&str>| {
            crate::inbound::listener::VlessInboundUser {
                name: name.into(),
                uuid: uuid.into(),
                flow: flow.map(Into::into),
            }
        };
        let token = |table: &VlessUserTable, uuid: &str| {
            table
                .authenticate(Uuid::parse_str(uuid).unwrap().as_bytes())
                .expect("the UUID is a user's")
                .cancel
                .clone()
        };
        let first = VlessUserTable::from_users(&[
            user("stays", USER_UUID, None),
            user("renamed", RENAMED_UUID, None),
            user("reflowed", REFLOWED_UUID, None),
            user("leaves", LEAVES_UUID, None),
        ])
        .unwrap();
        let stays = token(&first, USER_UUID);
        let gone = [
            token(&first, RENAMED_UUID),
            token(&first, REFLOWED_UUID),
            token(&first, LEAVES_UUID),
        ];

        let (second, revoked) = first
            .reload_from(&[
                user("stays", USER_UUID, None),
                user("other-name", RENAMED_UUID, None),
                user("reflowed", REFLOWED_UUID, Some(VISION_FLOW)),
                user("new", NEW_UUID, None),
            ])
            .unwrap();
        assert!(second.has_vision_users());
        crate::test_support::assert_a_reload_kept_and_revoked(
            &stays,
            &gone,
            revoked,
            &token(&second, USER_UUID),
            &[
                token(&second, RENAMED_UUID),
                token(&second, REFLOWED_UUID),
                token(&second, NEW_UUID),
            ],
        );

        assert!(VlessUserTable::from_users(&[])
            .err()
            .expect("a listener without users is refused")
            .contains("at least one user"));
    }

    #[tokio::test]
    async fn vless_reality_vision_splices_inner_tls13_relays_xudp_and_camouflages_probes() {
        // 1. Spawn an inner TLS 1.3 HTTPS-like echo server as the proxied target.
        let (inner_cert, inner_key) = self_signed_pem();
        let inner_tls_cfg = server_tls13_config_from_pem(
            inner_cert.as_bytes(),
            inner_key.as_bytes(),
            &[b"h2", b"http/1.1"],
        )
        .unwrap();
        let inner_acceptor = TlsAcceptor::from(inner_tls_cfg);
        let inner_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let inner_addr = inner_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = inner_listener.accept().await {
                let acc = inner_acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(tcp).await else {
                        return;
                    };
                    let mut buf = vec![0_u8; 8192];
                    loop {
                        let Ok(n) = tls.read(&mut buf).await else {
                            break;
                        };
                        if n == 0 || tls.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                        let _ = tls.flush().await;
                    }
                });
            }
        });

        // 2. Spawn a camouflage decoy server for REALITY fallback verification.
        let decoy_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let decoy_addr = decoy_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = decoy_listener.accept().await {
                let mut req = [0_u8; 64];
                let _ = s.read(&mut req).await;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\ndecoy-origin").await;
                let _ = s.shutdown().await;
            }
        });

        // 3. Compose VLESS + REALITY + Vision server inbound.
        let (priv_b64, pub_b64) = RealityServerConfig::generate_keypair();
        let shared_failures = Arc::new(AtomicU64::new(0));
        let reality = Arc::new(
            RealityServer::new_with_counter(
                &RealityServerConfig {
                    dest: decoy_addr.to_string(),
                    server_names: vec!["www.example.com".into()],
                    private_key: priv_b64,
                    short_ids: vec!["01ab".into()],
                    max_time_diff_secs: Some(60),
                },
                vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                Arc::clone(&shared_failures),
            )
            .unwrap(),
        );
        let users = VlessUserTable::new()
            .with_user("alice", USER_UUID, Some("xtls-rprx-vision"))
            .unwrap();
        let vless_acceptor = Arc::new(VlessAcceptor::new(users, Arc::clone(&shared_failures)));
        let composed = ComposedStreamInbound::new(
            ServerStreamSecurity::Reality(reality),
            None,
            vless_acceptor.clone(),
        );

        let server_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let server_addr = server_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((client, peer)) = server_listener.accept().await {
                let composed = composed.clone();
                tokio::spawn(async move {
                    match composed.accept(client).await {
                        Ok(InboundSession::Stream(mut accepted)) => {
                            assert_eq!(accepted.user.as_deref(), Some("alice"));
                            let mut target = tokio::net::TcpStream::connect(format!(
                                "{}:{}",
                                accepted.target.host, accepted.target.port
                            ))
                            .await
                            .unwrap();
                            let _ =
                                tokio::io::copy_bidirectional(&mut accepted.io, &mut target).await;
                        }
                        Ok(InboundSession::Datagrams(mut face)) => {
                            assert_eq!(face.user.as_deref(), Some("alice"));
                            while let Ok(Some(dgram)) = face.receiver.next().await {
                                let mut echoed = b"xudp:".to_vec();
                                echoed.extend_from_slice(&dgram.payload);
                                face.responder
                                    .respond(peer, dgram.sub_session, &dgram.target, &echoed)
                                    .await
                                    .unwrap();
                            }
                        }
                        Ok(InboundSession::Camouflage(relay)) => {
                            relay.run(&EgressRuntime::default()).await;
                        }
                        Err(_) => {}
                    }
                });
            }
        });

        // 4. Dial with shipping VlessConnector (REALITY + xtls-rprx-vision) and run
        //    an inner TLS 1.3 session across multiple large application records so
        //    CMD_PADDING_DIRECT splices BOTH directions cleanly!
        let connector = VlessConnector::new(
            server_addr.ip().to_string(),
            server_addr.port(),
            Dialer::default(),
            &VlessNodeOptions {
                uuid: USER_UUID.into(),
                tls: true,
                udp: true,
                flow: Some("xtls-rprx-vision".into()),
                tls_opts: NodeTlsOptions {
                    server_name: Some("www.example.com".into()),
                    insecure: false,
                    alpn: None,
                },
                reality: Some(RealityNodeOptions {
                    public_key: pub_b64,
                    short_id: Some("01ab".into()),
                    spider_x: None,
                }),
                ..Default::default()
            },
        );
        let egress = EgressRuntime::default();
        let target = ConnectTarget {
            host: inner_addr.ip().to_string().into(),
            port: inner_addr.port(),
        };
        let tunnel = connector
            .connect_stream(&egress, &target, &[])
            .await
            .unwrap();
        let inner_client_tls = TlsConnector::from(crate::tls::node_tls13_client_config(true, &[]));
        let mut inner_tls = inner_client_tls
            .connect(ServerName::try_from("localhost").unwrap(), tunnel)
            .await
            .unwrap();

        for round in 0..4_u8 {
            let msg = vec![0xa0 + round; 12 * 1024];
            inner_tls.write_all(&msg).await.unwrap();
            inner_tls.flush().await.unwrap();
            let mut reply = vec![0_u8; msg.len()];
            inner_tls.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, msg);
        }
        inner_tls.shutdown().await.unwrap();

        // 5. Also verify XUDP over REALITY + Vision!
        let udp_target1 = ConnectTarget {
            host: "1.1.1.1".into(),
            port: 53,
        };
        let udp_target2 = ConnectTarget {
            host: "8.8.8.8".into(),
            port: 5353,
        };
        let mut xudp = connector
            .connect_datagram(&egress, &udp_target1)
            .await
            .unwrap();
        xudp.sender.send(&udp_target1, b"pkt-one").await.unwrap();
        let (from1, got1) = xudp.receiver.recv().await.unwrap().unwrap();
        assert_eq!(from1, udp_target1);
        assert_eq!(got1, b"xudp:pkt-one");

        xudp.sender.send(&udp_target2, b"pkt-two").await.unwrap();
        let (from2, got2) = xudp.receiver.recv().await.unwrap().unwrap();
        assert_eq!(from2, udp_target2);
        assert_eq!(got2, b"xudp:pkt-two");
        assert_eq!(vless_acceptor.auth_failures(), 0);

        // 6. Plain HTTP probe on the same port transparently reaches decoy-origin and increments auth_failures!
        let mut probe = tokio::net::TcpStream::connect(server_addr).await.unwrap();
        probe.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut decoy_resp = Vec::new();
        probe.read_to_end(&mut decoy_resp).await.unwrap();
        assert!(decoy_resp.ends_with(b"decoy-origin"));
        assert_eq!(vless_acceptor.auth_failures(), 1);
    }

    #[tokio::test]
    async fn vless_spliceable_tls13_vision_and_wrong_uuid_accounting() {
        let (cert_pem, key_pem) = self_signed_pem();
        let tls13 = server_tls13_config_from_pem(cert_pem.as_bytes(), key_pem.as_bytes(), &[])
            .expect("tls13 server config");
        let shared_failures = Arc::new(AtomicU64::new(0));
        let users = VlessUserTable::new()
            .with_user("bob", USER_UUID, Some("xtls-rprx-vision"))
            .unwrap();
        let vless_acceptor = Arc::new(VlessAcceptor::new(users, Arc::clone(&shared_failures)));
        let composed = ComposedStreamInbound::new(
            ServerStreamSecurity::SpliceableTls(tls13),
            None,
            vless_acceptor.clone(),
        );

        let echo_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let composed = composed.clone();
                tokio::spawn(async move {
                    if let Ok(InboundSession::Stream(mut accepted)) = composed.accept(client).await
                    {
                        let mut upstream = tokio::net::TcpStream::connect(format!(
                            "{}:{}",
                            accepted.target.host, accepted.target.port
                        ))
                        .await
                        .unwrap();
                        let _ =
                            tokio::io::copy_bidirectional(&mut accepted.io, &mut upstream).await;
                    }
                });
            }
        });

        let egress = EgressRuntime::default();
        let target = ConnectTarget {
            host: echo_addr.ip().to_string().into(),
            port: echo_addr.port(),
        };
        let good = VlessConnector::new(
            addr.ip().to_string(),
            addr.port(),
            Dialer::default(),
            &VlessNodeOptions {
                uuid: USER_UUID.into(),
                tls: true,
                flow: Some("xtls-rprx-vision".into()),
                tls_opts: NodeTlsOptions {
                    server_name: Some("localhost".into()),
                    insecure: true,
                    alpn: None,
                },
                ..Default::default()
            },
        );
        let mut stream = good
            .connect_stream(&egress, &target, b"early-vision-tcp")
            .await
            .unwrap();
        let mut got = [0_u8; 16];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"early-vision-tcp");
        assert_eq!(vless_acceptor.auth_failures(), 0);

        // Wrong UUID increments auth_failures!
        let bad = VlessConnector::new(
            addr.ip().to_string(),
            addr.port(),
            Dialer::default(),
            &VlessNodeOptions {
                uuid: "00000000-0000-4000-8000-000000000001".into(),
                tls: true,
                flow: Some("xtls-rprx-vision".into()),
                tls_opts: NodeTlsOptions {
                    server_name: Some("localhost".into()),
                    insecure: true,
                    alpn: None,
                },
                ..Default::default()
            },
        );
        if let Ok(mut bad_stream) = bad.connect_stream(&egress, &target, b"bad").await {
            let mut probe = [0_u8; 4];
            let _ = bad_stream.read(&mut probe).await;
        }
        for _ in 0..100 {
            if vless_acceptor.auth_failures() >= 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(vless_acceptor.auth_failures(), 1);
        let _ = server_config_from_pem;
    }

    #[tokio::test]
    async fn vless_xudp_multiplexes_subsessions_preserves_session_ids_and_closes_ended_flow() {
        use tokio::io::duplex;
        use tokio::net::UdpSocket;

        use crate::inbound::dispatch::dispatch_accepted_datagrams;
        use crate::protocols::vless::codec::{VlessStream, VLESS_VERSION};
        use crate::protocols::vless::xudp::{OPTION_DATA, STATUS_END, STATUS_KEEP};
        use crate::{NativeCoreDevice, RuntimeProfile};

        let udp1 = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr1 = udp1.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0_u8; 256];
            while let Ok((n, peer)) = udp1.recv_from(&mut buf).await {
                let mut reply = b"u1:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                let _ = udp1.send_to(&reply, peer).await;
            }
        });

        let udp2 = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr2 = udp2.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0_u8; 256];
            while let Ok((n, peer)) = udp2.recv_from(&mut buf).await {
                let mut reply = b"u2:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                let _ = udp2.send_to(&reply, peer).await;
            }
        });

        let device = NativeCoreDevice::compile(&RuntimeProfile::new("vless-xudp-mux"));
        let users = VlessUserTable::new()
            .with_user("mux-user", USER_UUID, None)
            .unwrap();
        let acceptor = VlessAcceptor::new(users, Arc::new(AtomicU64::new(0)));

        let (client_raw, server_raw) = duplex(64 * 1024);
        let server_task = tokio::spawn({
            let device = device.clone();
            async move {
                let InboundSession::Datagrams(face) =
                    acceptor.accept(Box::new(server_raw)).await.unwrap()
                else {
                    panic!("expected CMD_MUX datagram face");
                };
                dispatch_accepted_datagrams(&device, None, None, face).await
            }
        });

        let uuid = *Uuid::parse_str(USER_UUID).unwrap().as_bytes();
        let mut client = VlessStream::new(Box::new(client_raw));
        let mut wire = vec![VLESS_VERSION];
        wire.extend_from_slice(&uuid);
        wire.extend_from_slice(&[0x00, CMD_MUX]);
        let target1 = ConnectTarget {
            host: addr1.ip().to_string().into(),
            port: addr1.port(),
        };
        let target2 = ConnectTarget {
            host: addr2.ip().to_string().into(),
            port: addr2.port(),
        };

        // Open sub-session 0 -> target1 and sub-session 9 -> target2 on the same stream.
        append_xudp_frame_for_session(&mut wire, 0, true, &[1; 8], &target1, b"alpha").unwrap();
        append_xudp_frame_for_session(&mut wire, 9, true, &[2; 8], &target2, b"beta").unwrap();
        client.write_all(&wire).await.unwrap();
        client.flush().await.unwrap();

        let mut reader = XudpFrameReader::default();
        let mut seen = HashMap::new();
        for _ in 0..2 {
            let Some(XudpFrame::Datagram {
                session_id,
                target,
                payload,
                ..
            }) = reader.read_raw_frame(&mut client).await.unwrap()
            else {
                panic!("expected echoed XUDP datagram");
            };
            seen.insert(session_id, (target.unwrap(), payload));
        }
        assert_eq!(seen.get(&0), Some(&(target1.clone(), b"u1:alpha".to_vec())));
        assert_eq!(seen.get(&9), Some(&(target2.clone(), b"u2:beta".to_vec())));
        assert_eq!(device.state_audit().udp_sessions, 2);

        // Send StatusKeep with omitted target on BOTH sub-sessions, then close sub-session 0
        // with StatusEnd carrying OPTION_DATA, followed immediately by another StatusKeep on 9!
        wire.clear();
        for (sid, msg) in [(0_u16, &b"alpha-2"[..]), (9_u16, &b"beta-2"[..])] {
            wire.extend_from_slice(&4_u16.to_be_bytes());
            wire.extend_from_slice(&sid.to_be_bytes());
            wire.push(STATUS_KEEP);
            wire.push(OPTION_DATA);
            wire.extend_from_slice(&(msg.len() as u16).to_be_bytes());
            wire.extend_from_slice(msg);
        }
        client.write_all(&wire).await.unwrap();
        client.flush().await.unwrap();

        seen.clear();
        for _ in 0..2 {
            let Some(XudpFrame::Datagram {
                session_id,
                target,
                payload,
                ..
            }) = reader.read_raw_frame(&mut client).await.unwrap()
            else {
                panic!("expected echoed XUDP datagram on StatusKeep");
            };
            seen.insert(session_id, (target.unwrap(), payload));
        }
        assert_eq!(
            seen.get(&0),
            Some(&(target1.clone(), b"u1:alpha-2".to_vec()))
        );
        assert_eq!(
            seen.get(&9),
            Some(&(target2.clone(), b"u2:beta-2".to_vec()))
        );

        // End sub-session 0 (with OPTION_DATA bytes attached) + send one more frame on sub-session 9.
        wire.clear();
        wire.extend_from_slice(&4_u16.to_be_bytes());
        wire.extend_from_slice(&0_u16.to_be_bytes());
        wire.push(STATUS_END);
        wire.push(OPTION_DATA);
        wire.extend_from_slice(&3_u16.to_be_bytes());
        wire.extend_from_slice(b"bye");

        wire.extend_from_slice(&4_u16.to_be_bytes());
        wire.extend_from_slice(&9_u16.to_be_bytes());
        wire.push(STATUS_KEEP);
        wire.push(OPTION_DATA);
        wire.extend_from_slice(&6_u16.to_be_bytes());
        wire.extend_from_slice(b"beta-3");
        client.write_all(&wire).await.unwrap();
        client.flush().await.unwrap();

        let Some(XudpFrame::Datagram {
            session_id,
            target,
            payload,
            ..
        }) = reader.read_raw_frame(&mut client).await.unwrap()
        else {
            panic!("sub-session 9 must continue working after sub-session 0 StatusEnd");
        };
        assert_eq!(session_id, 9);
        assert_eq!(target, Some(target2));
        assert_eq!(payload, b"u2:beta-3");
        // Sub-session 0's UDP session was reclaimed while sub-session 9 stays live.
        assert_eq!(device.state_audit().udp_sessions, 1);

        drop(client);
        server_task.await.unwrap().unwrap();
        assert_eq!(device.state_audit().udp_sessions, 0);
        device.close();
    }

    #[test]
    fn xudp_subsession_targets_evicts_least_recently_used_entry() {
        let mut lru = XudpSubSessionTargets::with_capacity(4);
        let mk = |port| ConnectTarget {
            host: "198.51.100.1".into(),
            port,
        };
        for sid in 0..4_u16 {
            lru.set(sid, mk(1000 + sid));
        }
        // Order from LRU to MRU: [0, 1, 2, 3].
        // Refresh 0 via omitted-target `StatusKeep` lookup and 1 via explicit-target `StatusKeep`.
        assert_eq!(lru.get_and_touch(0), Some(&mk(1000)));
        lru.touch_or_insert(1, &mk(9999));
        // Order is now [2, 3, 0, 1]. Inserting 4 and 5 must evict 2 and 3!
        lru.set(4, mk(1004));
        lru.set(5, mk(1005));

        assert_eq!(lru.get_and_touch(2), None);
        assert_eq!(lru.get_and_touch(3), None);
        assert_eq!(lru.get_and_touch(0), Some(&mk(1000)));
        assert_eq!(lru.get_and_touch(1), Some(&mk(1001)));
        assert_eq!(lru.get_and_touch(4), Some(&mk(1004)));
        assert_eq!(lru.get_and_touch(5), Some(&mk(1005)));

        // Explicit `StatusEnd` removal frees a slot for reuse without evicting live peers.
        lru.remove(4);
        lru.set(6, mk(1006));
        assert_eq!(lru.get_and_touch(0), Some(&mk(1000)));
        assert_eq!(lru.get_and_touch(6), Some(&mk(1006)));
    }

    #[tokio::test]
    async fn vision_user_allows_unflowed_cmd_udp_and_rejects_vision_on_cmd_udp() {
        use tokio::io::duplex;

        use crate::protocols::vless::codec::{encode_addons, encode_request_header, VlessStream};
        use crate::udp::UdpFaceResponse;

        let users = VlessUserTable::new()
            .with_user("vision-user", USER_UUID, Some(VISION_FLOW))
            .unwrap();
        let acceptor = VlessAcceptor::new(users, Arc::new(AtomicU64::new(0)));
        let uuid = *Uuid::parse_str(USER_UUID).unwrap().as_bytes();
        let target = ConnectTarget {
            host: "1.1.1.1".into(),
            port: 53,
        };
        let vision_addons = encode_addons(Some(VISION_FLOW)).unwrap();

        // 1. `CMD_UDP` + Vision flow is illegal -> rejected.
        let (mut c_bad, s_bad) = duplex(4096);
        let bad_hdr = encode_request_header(&uuid, &vision_addons, CMD_UDP, Some(&target)).unwrap();
        c_bad.write_all(&bad_hdr).await.unwrap();
        let err = match acceptor.accept(Box::new(s_bad)).await {
            Ok(_) => panic!("CMD_UDP with Vision flow must be rejected"),
            Err(err) => err,
        };
        assert!(err.contains("CMD_UDP"), "{err}");

        // 2. `CMD_TCP` without Vision flow for a Vision user -> still rejected.
        let (mut c_tcp, s_tcp) = duplex(4096);
        let tcp_hdr = encode_request_header(&uuid, &[], CMD_TCP, Some(&target)).unwrap();
        c_tcp.write_all(&tcp_hdr).await.unwrap();
        let err = match acceptor.accept(Box::new(s_tcp)).await {
            Ok(_) => panic!("CMD_TCP without Vision must be rejected for Vision user"),
            Err(err) => err,
        };
        assert!(err.contains("requires xtls-rprx-vision"), "{err}");

        // 3. Standard `CMD_UDP` without flow for a Vision user -> accepted and relays!
        let (client_raw, server_raw) = duplex(128 * 1024);
        let mut client = VlessStream::new(client_raw);
        let udp_hdr = encode_request_header(&uuid, &[], CMD_UDP, Some(&target)).unwrap();
        let mut init = udp_hdr;
        append_vless_udp_frame(&mut init, b"dns-q1").unwrap();
        append_vless_udp_frame(&mut init, b"dns-q2").unwrap();
        client.write_all(&init).await.unwrap();
        client.flush().await.unwrap();

        let InboundSession::Datagrams(mut face) =
            acceptor.accept(Box::new(server_raw)).await.unwrap()
        else {
            panic!("expected CMD_UDP datagram face");
        };
        assert_eq!(face.user.as_deref(), Some("vision-user"));

        let d1 = face.receiver.next().await.unwrap().unwrap();
        let d2 = face.receiver.next().await.unwrap().unwrap();
        assert_eq!(d1.target, target);
        assert_eq!(d1.payload, b"dns-q1");
        assert_eq!(d2.payload, b"dns-q2");

        // `respond_batch` skips an oversized (>65535B) bad item without killing
        // the connection and coalesces valid replies cleanly.
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let responses = vec![
            UdpFaceResponse {
                flow_id: None,
                sub_session: Some(0),
                source: peer,
                source_endpoint: target.clone(),
                payload: vec![0u8; 70_000],
            },
            UdpFaceResponse {
                flow_id: None,
                sub_session: Some(0),
                source: peer,
                source_endpoint: target.clone(),
                payload: b"dns-a1".to_vec(),
            },
            UdpFaceResponse {
                flow_id: None,
                sub_session: Some(0),
                source: peer,
                source_endpoint: target.clone(),
                payload: b"dns-a2".to_vec(),
            },
        ];
        face.responder.respond_batch(&responses).await.unwrap();
        drop(face);

        let mut reader = FramedDatagramReader::<VlessUdpCodec>::default();
        assert_eq!(
            reader.next_frame(&mut client).await.unwrap().as_deref(),
            Some(&b"dns-a1"[..])
        );
        assert_eq!(
            reader.next_frame(&mut client).await.unwrap().as_deref(),
            Some(&b"dns-a2"[..])
        );
        assert!(reader.next_frame(&mut client).await.unwrap().is_none());
    }
}
