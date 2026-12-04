//! The Trojan server half (`TrojanProtocolAcceptor`): over an already-decrypted
//! carrier stream (`TLS` or `REALITY`, over `TCP`, `WebSocket`, or `gRPC`) it
//! reads the Trojan preamble, authenticates the 56-byte password hash against a
//! static user table, and hands the stream or framed UDP-associate face to the
//! unmodified dispatch pipeline carrying the authenticated `user`.
//!
//! A request whose hash no user table entry matches is an auth failure —
//! bounded (a fixed 56-byte hash is all that was read) and counted (so a host
//! can alarm on it). Unlike stock Trojan there is no fallback to a camouflage
//! web server; the connection is simply dropped, which keeps the failure
//! path from being turned into an amplifier.
//!
//! The loopback gate (`gate.rs`) is this acceptor's exhaustive standing gate;
//! the live constructor is the listener's `CoreInbound::Trojan` arm
//! (`inbound/listener/compose.rs`), which composes `ServerStreamSecurity` /
//! `GrpcServerSecurity` ahead of `TrojanProtocolAcceptor` and surfaces its
//! auth-failure count on the manager's control surface.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;

use crate::attribution::ClientOwner;
use crate::inbound::acceptor::{
    AcceptedDatagramFace, AcceptedStream, BoxedInboundStream, InboundAcceptor, InboundDatagram,
    InboundDatagramReceiver, InboundDatagramResponder, InboundFuture, InboundReplyPlan,
    InboundSession,
};
use crate::inbound::carrier::ServerProtocolAcceptor;
use crate::protocols::framed_udp::FramedWriteBuf;
use crate::protocols::trojan::codec::{
    append_udp_frame, password_hash_hex, read_auth_hash, read_request, UdpFrameReader, CMD_CONNECT,
    CMD_UDP_ASSOCIATE, TROJAN_HASH_LEN,
};
use crate::target::ConnectTarget;

#[derive(Clone)]
struct TrojanUserEntry {
    name: Arc<str>,
    cancel: CancellationToken,
}

/// The static user table the acceptor authenticates against. Each user is a
/// `(name, password)` the server pre-shares; the table keys on
/// `hex(SHA224(password))`.
pub(crate) struct TrojanUserTable {
    users: HashMap<[u8; TROJAN_HASH_LEN], TrojanUserEntry>,
}

impl TrojanUserTable {
    pub(crate) fn new() -> Self {
        Self {
            users: HashMap::new(),
        }
    }

    /// The table of a listener's configured users, which name at least one.
    pub(crate) fn from_users(entries: &[(String, String)]) -> Result<Self, String> {
        if entries.is_empty() {
            return Err("Trojan inbound requires at least one user".into());
        }
        entries
            .iter()
            .try_fold(Self::new(), |table, (name, password)| {
                table.with_user(name.as_str(), password)
            })
    }

    /// Adds a pre-shared user. An empty name, an empty password (whose
    /// SHA-224 digest is publicly known) and a password another user of the
    /// table has (it would stand for the two of them) are refused.
    pub(crate) fn with_user(
        mut self,
        name: impl Into<Arc<str>>,
        password: &str,
    ) -> Result<Self, String> {
        let name = name.into();
        if name.trim().is_empty() {
            return Err("Trojan user name must not be empty".into());
        }
        if password.is_empty() {
            return Err(format!(
                "Trojan password for user '{name}' must not be empty"
            ));
        }
        let hash = password_hash_hex(password);
        if let Some(existing) = self.users.get(&hash) {
            return Err(format!(
                "duplicate Trojan password for user '{name}' (already used by '{}')",
                existing.name
            ));
        }
        self.users.insert(
            hash,
            TrojanUserEntry {
                name,
                cancel: CancellationToken::new(),
            },
        );
        Ok(self)
    }

    /// The table that replaces `self` when the listener's users change to
    /// `entries`, and the tokens of the users it no longer has under the name
    /// and password they had, for the caller to cancel once it is in place.
    pub(crate) fn reload_from(
        &self,
        entries: &[(String, String)],
    ) -> Result<(Self, Vec<CancellationToken>), String> {
        let mut next = Self::from_users(entries)?;
        let mut revoked = Vec::new();
        for (hash, old) in &self.users {
            match next
                .users
                .get_mut(hash)
                .filter(|kept| kept.name == old.name)
            {
                // The sessions of a user that stays go on under its token.
                Some(kept) => kept.cancel = old.cancel.clone(),
                None => revoked.push(old.cancel.clone()),
            }
        }
        Ok((next, revoked))
    }

    /// The user whose hash the peer presented, or `None` if none match.
    fn authenticate(&self, hash: &[u8; TROJAN_HASH_LEN]) -> Option<(Arc<str>, CancellationToken)> {
        self.users
            .get(hash)
            .map(|entry| (Arc::clone(&entry.name), entry.cancel.clone()))
    }
}

/// Carrier-agnostic Trojan preamble acceptor over an already-decrypted stream
/// (`TLS` or `REALITY`, over `TCP`, `WebSocket`, or `gRPC`).
pub(crate) struct TrojanProtocolAcceptor {
    users: arc_swap::ArcSwap<TrojanUserTable>,
    auth_failures: Arc<AtomicU64>,
}

impl TrojanProtocolAcceptor {
    pub(crate) fn new(users: TrojanUserTable, auth_failures: Arc<AtomicU64>) -> Self {
        Self {
            users: arc_swap::ArcSwap::from_pointee(users),
            auth_failures,
        }
    }

    pub(crate) fn prepare_reload(
        &self,
        entries: &[(String, String)],
    ) -> Result<(TrojanUserTable, Vec<CancellationToken>), String> {
        self.users.load().reload_from(entries)
    }

    pub(crate) fn reload_users(&self, users: TrojanUserTable) {
        self.users.store(Arc::new(users));
    }

    #[cfg(test)]
    pub(crate) fn auth_failures(&self) -> u64 {
        self.auth_failures.load(Ordering::Relaxed)
    }
}

impl fmt::Debug for TrojanProtocolAcceptor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TrojanProtocolAcceptor")
            .field("users", &self.users.load().users.len())
            .finish_non_exhaustive()
    }
}

impl InboundAcceptor for TrojanProtocolAcceptor {
    fn accept(&self, io: BoxedInboundStream) -> InboundFuture<'_, InboundSession> {
        let users = self.users.load_full();
        Box::pin(async move { accept_trojan_plaintext(io, &users, &self.auth_failures).await })
    }
}

impl ServerProtocolAcceptor for TrojanProtocolAcceptor {}

async fn accept_trojan_plaintext(
    mut stream: BoxedInboundStream,
    users: &TrojanUserTable,
    auth_failures: &AtomicU64,
) -> Result<InboundSession, String> {
    // The password hash is the credential: one map lookup authenticates the peer
    // and names the user. An unknown hash is bounded (56 bytes) and counted.
    let hash = read_auth_hash(&mut stream).await?;
    let Some((user, user_cancel)) = users.authenticate(&hash) else {
        auth_failures.fetch_add(1, Ordering::Relaxed);
        return Err("trojan: no user hash authenticated the request".into());
    };

    let (command, target) = read_request(&mut stream).await?;
    match command {
        CMD_CONNECT => Ok(InboundSession::Stream(
            AcceptedStream {
                inbound: "trojan",
                user: Some(user),
                process: ClientOwner::Known(None),
                target,
                io: stream,
                // Encrypted protocol: no plaintext replies, failure is a dropped
                // stream. Every reply-plan field stays empty.
                replies: InboundReplyPlan::default(),
                reset: None,
            }
            .with_user_cancel(user_cancel),
        )),
        // UDP associate rides the same decrypted carrier stream as length-framed
        // datagrams (trojan spec). The request names the client's desired
        // destination, but every datagram carries its own target, which is what
        // the face relays. Split the duplex so the receive half deframes client
        // datagrams while the send half frames responses back.
        CMD_UDP_ASSOCIATE => {
            let (read_half, write_half) = tokio::io::split(stream);
            Ok(InboundSession::Datagrams(
                AcceptedDatagramFace {
                    inbound: "trojan",
                    user: Some(user),
                    receiver: Box::new(TrojanUdpReceiver {
                        read: Box::new(read_half),
                        frames: UdpFrameReader::default(),
                    }),
                    responder: Box::new(TrojanUdpResponder {
                        writer: FramedWriteBuf::new(Box::new(write_half)),
                    }),
                    idle: Some(crate::relay::RELAY_IDLE_TIMEOUT),
                }
                .with_user_cancel(user_cancel),
            ))
        }
        other => Err(format!("trojan: unsupported command {other}")),
    }
}

/// The receive half of a Trojan datagram face: deframes one client datagram per
/// call off the TLS read half. `Ok(None)` ends the face when the client closes
/// the associate at a frame boundary.
struct TrojanUdpReceiver {
    read: Box<dyn AsyncRead + Send + Unpin>,
    frames: UdpFrameReader,
}

impl InboundDatagramReceiver for TrojanUdpReceiver {
    fn next(&mut self) -> InboundFuture<'_, Option<InboundDatagram>> {
        Box::pin(async move {
            Ok(self
                .frames
                .read_frame(&mut self.read)
                .await
                .map_err(|error| error.to_string())?
                .map(|(target, payload)| InboundDatagram {
                    source: None,
                    sub_session: Some(0),
                    target,
                    payload,
                }))
        })
    }
}

/// The send half of a Trojan datagram face backed by [`FramedWriteBuf`].
struct TrojanUdpResponder {
    writer: FramedWriteBuf<Box<dyn AsyncWrite + Send + Unpin>>,
}

impl InboundDatagramResponder for TrojanUdpResponder {
    fn respond<'a>(
        &'a self,
        _source: SocketAddr,
        _sub_session: Option<u32>,
        from: &'a ConnectTarget,
        payload: &'a [u8],
    ) -> InboundFuture<'a, ()> {
        Box::pin(async move {
            self.writer
                .respond_one(|(), buf| append_udp_frame(buf, from, payload))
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
                    append_udp_frame(buf, &response.source_endpoint, &response.payload)
                })
                .await
        })
    }
}

#[cfg(test)]
mod tests {
    //! Preamble-parser unit tests driving [`TrojanProtocolAcceptor`] directly
    //! over `tokio::io::duplex` plus outer TLS rejection through the production
    //! [`ComposedStreamInbound`].

    use std::net::Ipv4Addr;

    use tokio::io::{duplex, AsyncWriteExt, DuplexStream};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::task::JoinHandle;
    use tokio::time::{timeout, Duration};

    use super::*;
    use crate::certificate::server_config_from_pem;
    use crate::inbound::carrier::{ComposedStreamInbound, ServerStreamSecurity};
    use crate::protocols::trojan::codec::{encode_client_preamble, encode_udp_frame};
    use crate::test_support::self_signed_pem;

    const TEST_USER: &str = "alice";
    const TEST_PASSWORD: &str = "s3cr3t-preshared-key";
    const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

    fn test_acceptor() -> TrojanProtocolAcceptor {
        TrojanProtocolAcceptor::new(
            TrojanUserTable::new()
                .with_user(TEST_USER, TEST_PASSWORD)
                .unwrap(),
            Arc::new(AtomicU64::new(0)),
        )
    }

    fn spawn_preamble_writer(mut io: DuplexStream, bytes: Vec<u8>) -> JoinHandle<DuplexStream> {
        tokio::spawn(async move {
            io.write_all(&bytes).await.expect("write preamble");
            io.flush().await.expect("flush preamble");
            io
        })
    }

    fn preamble(password: &str, command: u8, target: &ConnectTarget) -> Vec<u8> {
        encode_client_preamble(&password_hash_hex(password), command, target)
            .expect("preamble encodes")
    }

    /// Runs one authenticated CONNECT preamble against [`TrojanProtocolAcceptor`]
    /// and returns the yielded stream session plus its auth-failure count.
    async fn accept_connect(target: &ConnectTarget) -> (AcceptedStream, u64) {
        let acceptor = test_acceptor();
        let (client_io, server_io) = duplex(64 * 1024);
        let client = spawn_preamble_writer(client_io, preamble(TEST_PASSWORD, CMD_CONNECT, target));

        let session = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(Box::new(server_io)))
            .await
            .expect("accept must not hang")
            .expect("authenticated CONNECT accepted");
        let _client = client.await.expect("client task");
        match session {
            InboundSession::Stream(accepted) => (accepted, acceptor.auth_failures()),
            _ => panic!("CONNECT yields a stream session"),
        }
    }

    /// Runs [`TrojanProtocolAcceptor`] against `bytes` and returns the accept error.
    async fn rejected_preamble(bytes: Vec<u8>, why: &str) -> (String, u64) {
        let acceptor = test_acceptor();
        let (client_io, server_io) = duplex(64 * 1024);
        let client = spawn_preamble_writer(client_io, bytes);

        let outcome = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(Box::new(server_io)))
            .await
            .expect("accept must not hang");
        let _client = client.await.expect("client task");
        match outcome {
            Err(error) => (error, acceptor.auth_failures()),
            Ok(_) => panic!("{why}: the request was accepted"),
        }
    }

    #[tokio::test]
    async fn authenticates_a_connect_request_and_yields_the_user_and_target() {
        let target = ConnectTarget {
            host: "example.com".into(),
            port: 443,
        };
        let (accepted, auth_failures) = accept_connect(&target).await;

        assert_eq!(accepted.inbound, "trojan");
        assert_eq!(accepted.user.as_deref(), Some(TEST_USER));
        assert_eq!(accepted.target, target);
        assert!(
            accepted.replies.success.is_empty(),
            "an encrypted protocol carries no plaintext replies"
        );
        assert_eq!(auth_failures, 0, "a good hash never counts as a failure");
    }

    #[tokio::test]
    async fn parses_an_ipv4_connect_target() {
        let target = ConnectTarget {
            host: "192.0.2.7".into(),
            port: 443,
        };
        let (accepted, _) = accept_connect(&target).await;
        assert_eq!(accepted.target, target);
    }

    #[tokio::test]
    async fn parses_an_ipv6_connect_target() {
        let target = ConnectTarget {
            host: "2001:db8::1".into(),
            port: 53,
        };
        let (accepted, _) = accept_connect(&target).await;
        assert_eq!(accepted.target, target);
    }

    #[tokio::test]
    async fn counts_and_rejects_a_request_with_an_unknown_password_hash() {
        let target = ConnectTarget {
            host: "example.com".into(),
            port: 443,
        };
        let bytes = preamble("not-the-preshared-key", CMD_CONNECT, &target);
        let (error, auth_failures) = rejected_preamble(bytes, "wrong password").await;

        assert!(error.contains("no user hash authenticated"), "{error}");
        assert_eq!(auth_failures, 1, "the unknown hash was counted once");
    }

    #[tokio::test]
    async fn rejects_an_authenticated_request_with_an_unsupported_command() {
        let target = ConnectTarget {
            host: "example.com".into(),
            port: 443,
        };
        let bytes = preamble(TEST_PASSWORD, 0x7f, &target);
        let (error, auth_failures) = rejected_preamble(bytes, "unknown command").await;

        assert!(error.contains("unsupported command 127"), "{error}");
        assert_eq!(
            auth_failures, 0,
            "the hash authenticated; the command failed"
        );
    }

    #[tokio::test]
    async fn rejects_a_preamble_missing_its_crlf_separator() {
        let mut bytes = password_hash_hex(TEST_PASSWORD).to_vec();
        bytes.extend_from_slice(b"XX");
        let (error, _) = rejected_preamble(bytes, "missing CRLF").await;
        assert!(error.contains("not CRLF-terminated"), "{error}");
    }

    #[tokio::test]
    async fn rejects_an_unknown_address_type_in_the_request() {
        let mut bytes = password_hash_hex(TEST_PASSWORD).to_vec();
        bytes.extend_from_slice(b"\r\n");
        bytes.push(CMD_CONNECT);
        bytes.push(0x02); // no such SOCKS address type
        let (error, _) = rejected_preamble(bytes, "unknown address type").await;
        assert!(
            error.contains("unsupported SOCKS address type 2"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn errors_instead_of_hanging_on_a_truncated_preamble() {
        let acceptor = test_acceptor();
        let (mut client_io, server_io) = duplex(64 * 1024);
        let client = tokio::spawn(async move {
            client_io
                .write_all(&password_hash_hex(TEST_PASSWORD)[..10])
                .await
                .expect("write partial hash");
            client_io.shutdown().await.expect("clean EOF");
            client_io
        });

        let outcome = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(Box::new(server_io)))
            .await
            .expect("truncated preamble must not hang");
        assert!(outcome.is_err(), "EOF mid-hash is an error");
        let _client = client.await.expect("client task");
    }

    #[tokio::test]
    async fn fails_the_tls_handshake_on_plaintext_garbage() {
        let (cert_pem, key_pem) = self_signed_pem();
        let tls = server_config_from_pem(cert_pem.as_bytes(), key_pem.as_bytes(), &[])
            .expect("server config builds");
        let inbound = ComposedStreamInbound::new(
            ServerStreamSecurity::Tls(tokio_rustls::TlsAcceptor::from(tls)),
            None,
            Arc::new(test_acceptor()),
        );
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut tcp = TcpStream::connect(addr).await.unwrap();
            tcp.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
            tcp.shutdown().await.unwrap();
        });
        let (server_tcp, _) = listener.accept().await.unwrap();

        let outcome = timeout(HANDSHAKE_TIMEOUT, inbound.accept(server_tcp))
            .await
            .expect("garbage handshake must not hang");
        client.await.unwrap();
        match outcome {
            Err(error) => assert!(error.contains("server TLS handshake failed"), "{error}"),
            Ok(_) => panic!("plaintext garbage: the request was accepted"),
        }
    }

    #[tokio::test]
    async fn udp_associate_yields_an_authenticated_datagram_face_that_frames_both_ways() {
        let acceptor = test_acceptor();
        let (mut client_io, server_io) = duplex(64 * 1024);

        // The associate request's own address is a placeholder (trojan
        // spec); every datagram carries its own target.
        let placeholder = ConnectTarget {
            host: "0.0.0.0".into(),
            port: 0,
        };
        let associate = preamble(TEST_PASSWORD, CMD_UDP_ASSOCIATE, &placeholder);
        let query_target = ConnectTarget {
            host: "192.0.2.53".into(),
            port: 53,
        };
        let request_frame =
            encode_udp_frame(&query_target, b"query-bytes").expect("request frame encodes");

        let client = tokio::spawn(async move {
            client_io
                .write_all(&associate)
                .await
                .expect("write associate");
            client_io
                .write_all(&request_frame)
                .await
                .expect("write frame");
            client_io.flush().await.expect("flush");
            let mut reader = UdpFrameReader::default();
            let response = reader
                .read_frame(&mut client_io)
                .await
                .expect("read response frame")
                .expect("one response frame");
            client_io.shutdown().await.expect("close associate");
            response
        });

        let session = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(Box::new(server_io)))
            .await
            .expect("accept must not hang")
            .expect("authenticated associate accepted");
        let InboundSession::Datagrams(mut face) = session else {
            panic!("UDP associate yields a datagram face");
        };
        assert_eq!(face.user.as_deref(), Some(TEST_USER));

        // The client's frame deframes into a datagram on sub-session 0.
        let datagram = timeout(HANDSHAKE_TIMEOUT, face.receiver.next())
            .await
            .expect("receive must not hang")
            .expect("deframe ok")
            .expect("one datagram");
        assert_eq!(datagram.source, None);
        assert_eq!(datagram.sub_session, Some(0));
        assert_eq!(datagram.target, query_target);
        assert_eq!(datagram.payload, b"query-bytes");

        // A relay response frames back tagged with its origin.
        let origin = ConnectTarget {
            host: "192.0.2.53".into(),
            port: 53,
        };
        let dummy_peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        timeout(
            HANDSHAKE_TIMEOUT,
            face.responder
                .respond(dummy_peer, datagram.sub_session, &origin, b"answer-bytes"),
        )
        .await
        .expect("respond must not hang")
        .expect("response framed");

        let (from, payload) = client.await.expect("client task");
        assert_eq!(from, origin, "the client demuxes replies by origin");
        assert_eq!(payload, b"answer-bytes");

        // The client's close_notify ends the face cleanly at the frame
        // boundary.
        let end = timeout(HANDSHAKE_TIMEOUT, face.receiver.next())
            .await
            .expect("clean end must not hang")
            .expect("clean end");
        assert!(end.is_none(), "a closed associate ends the face");
    }

    #[test]
    fn user_table_rejects_empty_and_duplicate_passwords() {
        let empty_err = TrojanUserTable::new()
            .with_user("alice", "")
            .err()
            .expect("empty password must fail");
        assert!(empty_err.contains("empty"), "{empty_err}");

        let dup_err = TrojanUserTable::new()
            .with_user("alice", "shared-secret")
            .expect("first user ok")
            .with_user("bob", "shared-secret")
            .err()
            .expect("duplicate password must fail");
        assert!(
            dup_err.contains("duplicate") && dup_err.contains("alice"),
            "{dup_err}"
        );

        // A listener's table is built and reloaded by the one path, so both
        // say what is wrong with it.
        let shared = [
            ("alice".to_string(), "shared-secret".to_string()),
            ("bob".to_string(), "shared-secret".to_string()),
        ];
        for refusal in [
            TrojanUserTable::from_users(&shared).err(),
            TrojanUserTable::new().reload_from(&shared).err(),
        ] {
            let refusal = refusal.expect("a shared password is refused");
            assert!(refusal.contains("duplicate"), "{refusal}");
        }
        for refusal in [
            TrojanUserTable::from_users(&[]).err(),
            TrojanUserTable::new().reload_from(&[]).err(),
        ] {
            let refusal = refusal.expect("a listener without users is refused");
            assert!(refusal.contains("at least one user"), "{refusal}");
        }
    }

    #[test]
    fn a_reload_keeps_the_token_of_a_user_that_stays_and_returns_the_others() {
        let users = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            pairs
                .iter()
                .map(|(name, password)| (name.to_string(), password.to_string()))
                .collect()
        };
        let first = TrojanUserTable::from_users(&users(&[
            ("stays", "stays-password"),
            ("rotates", "old-password"),
            ("renamed", "renamed-password"),
            ("leaves", "leaves-password"),
        ]))
        .unwrap();
        let token = |table: &TrojanUserTable, password: &str| {
            table
                .authenticate(&password_hash_hex(password))
                .expect("the password is a user's")
                .1
        };
        let stays = token(&first, "stays-password");
        let gone = [
            token(&first, "old-password"),
            token(&first, "renamed-password"),
            token(&first, "leaves-password"),
        ];

        let (second, revoked) = first
            .reload_from(&users(&[
                ("stays", "stays-password"),
                ("rotates", "new-password"),
                ("other-name", "renamed-password"),
            ]))
            .unwrap();
        crate::test_support::assert_a_reload_kept_and_revoked(
            &stays,
            &gone,
            revoked,
            &token(&second, "stays-password"),
            &[
                token(&second, "new-password"),
                token(&second, "renamed-password"),
            ],
        );
    }

    #[tokio::test]
    async fn trojan_udp_responder_skips_bad_responses_without_corrupting_batch() {
        use crate::udp::UdpFaceResponse;

        let (server_write, mut client_read) = duplex(128 * 1024);
        let responder = TrojanUdpResponder {
            writer: FramedWriteBuf::new(Box::new(server_write)),
        };
        let valid = ConnectTarget {
            host: "198.51.100.53".into(),
            port: 53,
        };
        let bad_scoped = ConnectTarget {
            host: "fe80::1%en0".into(),
            port: 53,
        };

        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let responses = vec![
            UdpFaceResponse {
                flow_id: None,
                sub_session: Some(0),
                source: peer,
                source_endpoint: bad_scoped,
                payload: b"skip-scoped".to_vec(),
            },
            UdpFaceResponse {
                flow_id: None,
                sub_session: Some(0),
                source: peer,
                source_endpoint: valid.clone(),
                payload: b"ok-one".to_vec(),
            },
            UdpFaceResponse {
                flow_id: None,
                sub_session: Some(0),
                source: peer,
                source_endpoint: valid.clone(),
                payload: vec![0_u8; 70_000],
            },
            UdpFaceResponse {
                flow_id: None,
                sub_session: Some(0),
                source: peer,
                source_endpoint: valid.clone(),
                payload: b"ok-two".to_vec(),
            },
        ];
        responder.respond_batch(&responses).await.unwrap();
        drop(responder);

        let mut reader = UdpFrameReader::default();
        assert_eq!(
            reader.read_frame(&mut client_read).await.unwrap(),
            Some((valid.clone(), b"ok-one".to_vec()))
        );
        assert_eq!(
            reader.read_frame(&mut client_read).await.unwrap(),
            Some((valid, b"ok-two".to_vec()))
        );
        assert!(reader.read_frame(&mut client_read).await.unwrap().is_none());
    }
}
