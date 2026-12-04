use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use base64::Engine as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::attribution::ClientOwner;
use crate::inbound::acceptor::{
    AcceptedStream, BoxedInboundStream, InboundAcceptor, InboundFuture, InboundReplyPlan,
    InboundSession,
};
use crate::prefixed::PrefixedStream;
use crate::protocols::auth::ProxyUserTable;
use crate::target::{parse_connect_authority, ConnectTarget};

use super::codec::{
    is_http_token, parse_request_head, read_http_header_with_prefix, validate_field_value,
};
use super::forward::ForwardRequest;

const REJECT_DRAIN_TIMEOUT: Duration = Duration::from_millis(50);
const REJECT_DRAIN_MAX_BYTES: usize = 16 * 1024;

/// HTTP proxy server half (`CONNECT` tunnel and absolute-form `http://`
/// forward), optionally authenticating `Proxy-Authorization: Basic` against a
/// pre-shared [`ProxyUserTable`]. Request headers never assert local process
/// identity: process attribution comes only from the Core's flow scanner.
#[derive(Clone, Default)]
pub(crate) struct HttpProxyAcceptor {
    users: Option<Arc<ArcSwap<ProxyUserTable>>>,
}

impl fmt::Debug for HttpProxyAcceptor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpProxyAcceptor")
            .field("authenticated", &self.users.is_some())
            .finish()
    }
}

impl HttpProxyAcceptor {
    pub(crate) fn new() -> Self {
        Self { users: None }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn with_users(users: Arc<ProxyUserTable>) -> Self {
        Self {
            users: Some(Arc::new(ArcSwap::from(users))),
        }
    }

    pub(crate) fn with_reloadable_users(users: Arc<ArcSwap<ProxyUserTable>>) -> Self {
        Self { users: Some(users) }
    }

    pub(crate) fn accept_with_prefix<'a>(
        &'a self,
        prefix: &'a [u8],
        mut io: BoxedInboundStream,
    ) -> InboundFuture<'a, InboundSession> {
        let users = self.users.as_ref().map(|slot| slot.load_full());
        Box::pin(async move {
            let (header, rest) = read_http_header_with_prefix(io.as_mut(), prefix).await?;
            let (user, user_cancel) = match users {
                Some(users) => match authenticate_basic(&header, &users) {
                    Some((user, cancel)) => (Some(user), Some(cancel)),
                    None => {
                        users.record_failure();
                        reject_http_client(io.as_mut(), PROXY_AUTH_REQUIRED_REPLY).await;
                        return Err("HTTP proxy authentication failed".into());
                    }
                },
                None => (None, None),
            };
            let request = parse_proxy_request(&header)?;
            // Usually empty: a client waits for the tunnel before sending.
            if !rest.is_empty() {
                io = Box::new(PrefixedStream::new(rest, io));
            }
            let mut stream = match request {
                ProxyRequest::Connect(target) => AcceptedStream {
                    inbound: "http-connect",
                    user,
                    process: ClientOwner::Known(None),
                    target,
                    io,
                    replies: CONNECT_REPLY_PLAN,
                    reset: None,
                },
                ProxyRequest::Forward(request) => AcceptedStream {
                    inbound: "http-forward",
                    user,
                    process: ClientOwner::Known(None),
                    target: request.target.clone(),
                    io: Box::new(request.into_stream(io)),
                    replies: FORWARD_REPLY_PLAN,
                    reset: None,
                },
            };
            if let Some(cancel) = user_cancel {
                stream = stream.with_user_cancel(cancel);
            }
            Ok(InboundSession::Stream(stream))
        })
    }
}

const PROXY_AUTH_REQUIRED_REPLY: &[u8] = concat!(
    "HTTP/1.1 407 Proxy Authentication Required\r\n",
    "Proxy-Authenticate: Basic realm=\"egrio\"\r\n",
    "Connection: close\r\n",
    "Content-Length: 0\r\n",
    "\r\n",
)
.as_bytes();

impl InboundAcceptor for HttpProxyAcceptor {
    fn accept(&self, io: BoxedInboundStream) -> InboundFuture<'_, InboundSession> {
        self.accept_with_prefix(&[], io)
    }
}

async fn reject_http_client<S>(io: &mut S, reply: &[u8])
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let _ = io.write_all(reply).await;
    let _ = io.flush().await;
    let _ = tokio::time::timeout(REJECT_DRAIN_TIMEOUT, async {
        let mut remaining = REJECT_DRAIN_MAX_BYTES;
        let mut scratch = [0_u8; 2048];
        while remaining > 0 {
            let cap = scratch.len().min(remaining);
            match io.read(&mut scratch[..cap]).await {
                Ok(0) | Err(_) => break,
                Ok(read) => remaining -= read,
            }
        }
    })
    .await;
    let _ = io.shutdown().await;
}

fn authenticate_basic(
    header: &str,
    users: &ProxyUserTable,
) -> Option<(Arc<str>, tokio_util::sync::CancellationToken)> {
    let block = header.strip_suffix("\r\n\r\n").unwrap_or(header);
    let mut lines = block.split("\r\n");
    let Some(request_line) = lines.next() else {
        let _ = users.authenticate("", b"");
        return None;
    };
    if request_line.is_empty() {
        let _ = users.authenticate("", b"");
        return None;
    }

    let mut auth_value: Option<&str> = None;
    for line in lines {
        if line.is_empty() || line.starts_with([' ', '\t']) {
            let _ = users.authenticate("", b"");
            return None;
        }
        let Some((name, raw_value)) = line.split_once(':') else {
            let _ = users.authenticate("", b"");
            return None;
        };
        if !is_http_token(name) {
            let _ = users.authenticate("", b"");
            return None;
        }
        let Ok(value) = validate_field_value(raw_value) else {
            let _ = users.authenticate("", b"");
            return None;
        };
        if name.eq_ignore_ascii_case("proxy-authorization") && auth_value.replace(value).is_some() {
            let _ = users.authenticate("", b"");
            return None;
        }
    }

    let Some(value) = auth_value else {
        let _ = users.authenticate("", b"");
        return None;
    };
    let Some((scheme, token)) = value.split_once([' ', '\t']) else {
        let _ = users.authenticate("", b"");
        return None;
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        let _ = users.authenticate("", b"");
        return None;
    }
    let Ok(decoded) =
        base64::engine::general_purpose::STANDARD.decode(token.trim_matches([' ', '\t']))
    else {
        let _ = users.authenticate("", b"");
        return None;
    };
    let Some(split) = decoded.iter().position(|&byte| byte == b':') else {
        let _ = users.authenticate("", b"");
        return None;
    };
    let Ok(username) = std::str::from_utf8(&decoded[..split]) else {
        let _ = users.authenticate("", b"");
        return None;
    };
    let password = &decoded[split + 1..];
    users.authenticate_with_cancel(username, password)
}

const CONNECT_REPLY_PLAN: InboundReplyPlan = InboundReplyPlan {
    success: std::borrow::Cow::Borrowed(b"HTTP/1.1 200 Connection Established\r\n\r\n"),
    admission_refused: std::borrow::Cow::Borrowed(b"HTTP/1.1 503 Service Unavailable\r\n\r\n"),
    route_rejected: std::borrow::Cow::Borrowed(b"HTTP/1.1 403 Forbidden\r\n\r\n"),
    outbound_unavailable: std::borrow::Cow::Borrowed(b"HTTP/1.1 501 Not Implemented\r\n\r\n"),
    dial_failed: std::borrow::Cow::Borrowed(b"HTTP/1.1 502 Bad Gateway\r\n\r\n"),
};

/// A forwarded request's success reply is the origin's own response.
const FORWARD_REPLY_PLAN: InboundReplyPlan = InboundReplyPlan {
    success: std::borrow::Cow::Borrowed(b""),
    admission_refused: std::borrow::Cow::Borrowed(b"HTTP/1.1 503 Service Unavailable\r\n\r\n"),
    route_rejected: std::borrow::Cow::Borrowed(b"HTTP/1.1 403 Forbidden\r\n\r\n"),
    outbound_unavailable: std::borrow::Cow::Borrowed(b"HTTP/1.1 501 Not Implemented\r\n\r\n"),
    dial_failed: std::borrow::Cow::Borrowed(b"HTTP/1.1 502 Bad Gateway\r\n\r\n"),
};

enum ProxyRequest {
    Connect(ConnectTarget),
    Forward(ForwardRequest),
}

fn validate_connect_framing(fields: &[(&str, &str)]) -> Result<(), String> {
    if fields
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding"))
    {
        return Err("CONNECT request must not carry Transfer-Encoding".into());
    }
    for (_, value) in fields
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
    {
        for raw_part in value.split(',') {
            let part = raw_part.trim_matches([' ', '\t']);
            if part.is_empty()
                || !part.bytes().all(|b| b.is_ascii_digit())
                || part.parse::<u64>() != Ok(0)
            {
                return Err(format!(
                    "CONNECT request must not carry non-zero Content-Length: {value}"
                ));
            }
        }
    }
    Ok(())
}

fn parse_proxy_request(header: &str) -> Result<ProxyRequest, String> {
    let parsed = parse_request_head(header)?;
    if parsed.method.eq_ignore_ascii_case("CONNECT") {
        validate_connect_framing(&parsed.fields)?;
        parse_connect_authority(parsed.target).map(ProxyRequest::Connect)
    } else {
        ForwardRequest::parse(parsed.method, parsed.target, parsed.version, &parsed.fields)
            .map(ProxyRequest::Forward)
    }
}

#[cfg(test)]
mod tests {
    //! Request-parser tests over an in-memory duplex: the acceptor reads
    //! untrusted client bytes, so malformed requests must error (never
    //! panic or park), the header read must stay byte-capped, and a
    //! forwarded request must reach its origin rewritten for that hop.

    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::time::{timeout, Duration};

    use super::*;

    const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

    /// Runs the acceptor against a fully scripted client. The script is
    /// written up front (the duplex buffers it); the accept future is
    /// bounded so a stalled parser fails the test instead of hanging it.
    async fn accept_scripted(script: &[u8]) -> (Result<InboundSession, String>, DuplexStream) {
        accept_scripted_with(HttpProxyAcceptor::new(), script).await
    }

    async fn accept_scripted_with(
        acceptor: HttpProxyAcceptor,
        script: &[u8],
    ) -> (Result<InboundSession, String>, DuplexStream) {
        let (mut client, server) = duplex(16 * 1024);
        client
            .write_all(script)
            .await
            .expect("script fits the duplex buffer");
        let outcome = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(Box::new(server)))
            .await
            .expect("HTTP proxy handshake must not hang");
        (outcome, client)
    }

    fn accepted_stream(outcome: Result<InboundSession, String>) -> AcceptedStream {
        match outcome.expect("request accepted") {
            InboundSession::Stream(stream) => stream,
            _ => panic!("an HTTP proxy yields a stream session"),
        }
    }

    /// The handshake error, or a panic if the malformed input was accepted.
    /// (`expect_err` needs `Debug` on the session, which it deliberately
    /// does not carry.)
    fn rejected(outcome: Result<InboundSession, String>, why: &str) -> String {
        match outcome {
            Err(error) => error,
            Ok(_) => panic!("{why}: the request was accepted"),
        }
    }

    #[tokio::test]
    async fn accepts_a_connect_request_to_a_domain_authority() {
        let script = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
        let (outcome, mut client) = accept_scripted(script).await;

        let stream = accepted_stream(outcome);
        assert_eq!(stream.inbound, "http-connect");
        assert_eq!(stream.user, None);
        assert_eq!(
            stream.target,
            ConnectTarget {
                host: "example.com".into(),
                port: 443,
            }
        );
        assert_eq!(
            &*stream.replies.success,
            b"HTTP/1.1 200 Connection Established\r\n\r\n"
        );

        // Accept writes nothing itself: the 200 belongs to the dispatcher's
        // reply plan.
        drop(stream);
        let mut written = Vec::new();
        timeout(HANDSHAKE_TIMEOUT, client.read_to_end(&mut written))
            .await
            .expect("client drain must not hang")
            .expect("client drain");
        assert!(written.is_empty(), "no reply is written during accept");
    }

    #[tokio::test]
    async fn accepts_a_connect_request_to_an_ipv4_authority() {
        let script = b"CONNECT 127.0.0.1:8080 HTTP/1.1\r\n\r\n";
        let (outcome, _client) = accept_scripted(script).await;

        let stream = accepted_stream(outcome);
        assert_eq!(
            stream.target,
            ConnectTarget {
                host: "127.0.0.1".into(),
                port: 8080,
            }
        );
    }

    #[tokio::test]
    async fn accepts_a_connect_request_to_a_bracketed_ipv6_authority() {
        let script = b"CONNECT [2001:db8::1]:8443 HTTP/1.1\r\n\r\n";
        let (outcome, _client) = accept_scripted(script).await;

        let stream = accepted_stream(outcome);
        assert_eq!(
            stream.target,
            ConnectTarget {
                host: "2001:db8::1".into(),
                port: 8443,
            }
        );
    }

    #[tokio::test]
    async fn request_headers_never_assert_a_process_identity() {
        // Any local client could forge another app's identity to steer its
        // own routing, so identity-looking headers stay plain headers.
        let script = concat!(
            "CONNECT example.com:443 HTTP/1.1\r\n",
            "X-Egrio-Process-Name: firefox\r\n",
            "X-Egrio-Process-Path: C:\\Programs\\firefox.exe\r\n",
            "\r\n",
        );
        let (outcome, _client) = accept_scripted(script.as_bytes()).await;

        assert!(accepted_stream(outcome).process.known().is_none());
    }

    /// What the origin receives: the replayed head, then whatever the
    /// client sent after it, up to `len` bytes.
    async fn origin_bytes(stream: &mut AcceptedStream, len: usize) -> String {
        let mut bytes = vec![0; len];
        timeout(HANDSHAKE_TIMEOUT, stream.io.read_exact(&mut bytes))
            .await
            .expect("the forwarded bytes are readable")
            .expect("forwarded bytes");
        String::from_utf8(bytes).unwrap()
    }

    #[tokio::test]
    async fn forwards_an_absolute_form_request_with_a_head_rewritten_for_its_origin() {
        let script = concat!(
            "GET http://example.com/index.html?q=1#top HTTP/1.1\r\n",
            "Host: stale.example\r\n",
            "Proxy-Connection: keep-alive\r\n",
            "Proxy-Authorization: Basic c2VjcmV0\r\n",
            "User-Agent: test\r\n",
            "Connection: keep-alive, X-Hop\r\n",
            "X-Hop: 1\r\n",
            "Accept: */*\r\n",
            "\r\n",
        );
        let (outcome, _client) = accept_scripted(script.as_bytes()).await;
        let mut stream = accepted_stream(outcome);
        assert_eq!(stream.inbound, "http-forward");
        assert_eq!(
            stream.target,
            ConnectTarget {
                host: "example.com".into(),
                port: 80,
            }
        );
        assert!(
            stream.replies.success.is_empty(),
            "the origin's response is the reply"
        );
        let expected = concat!(
            "GET /index.html?q=1 HTTP/1.1\r\n",
            "Host: example.com\r\n",
            "User-Agent: test\r\n",
            "Accept: */*\r\n",
            "Connection: close\r\n",
            "\r\n",
        );
        assert_eq!(origin_bytes(&mut stream, expected.len()).await, expected);
    }

    #[tokio::test]
    async fn a_forwarded_body_follows_its_rewritten_head_with_framing_intact() {
        let script = concat!(
            "POST http://[2001:db8::1]:8080?x=1 HTTP/1.0\r\n",
            "Content-Length: 5\r\n",
            "Connection: Content-Length\r\n",
            "\r\n",
            "hello",
        );
        let (outcome, _client) = accept_scripted(script.as_bytes()).await;
        let mut stream = accepted_stream(outcome);
        assert_eq!(
            stream.target,
            ConnectTarget {
                host: "2001:db8::1".into(),
                port: 8080,
            }
        );
        let expected = concat!(
            "POST /?x=1 HTTP/1.0\r\n",
            "Host: [2001:db8::1]:8080\r\n",
            "Content-Length: 5\r\n",
            "Connection: close\r\n",
            "\r\n",
            "hello",
        );
        assert_eq!(origin_bytes(&mut stream, expected.len()).await, expected);
    }

    #[tokio::test]
    async fn a_websocket_upgrade_holds_trailing_frames_until_101_and_cuts_off_on_non_101() {
        let script = concat!(
            "GET http://example.com/ws HTTP/1.1\r\n",
            "Connection: Upgrade\r\n",
            "Upgrade: websocket\r\n",
            "Sec-WebSocket-Key: a2V5\r\n",
            "\r\n",
            "frames after the upgrade",
        );
        let (outcome, mut client) = accept_scripted(script.as_bytes()).await;
        let mut stream = accepted_stream(outcome);
        let expected_head = concat!(
            "GET /ws HTTP/1.1\r\n",
            "Host: example.com\r\n",
            "Upgrade: websocket\r\n",
            "Sec-WebSocket-Key: a2V5\r\n",
            "Connection: Upgrade\r\n",
            "\r\n",
        );
        assert_eq!(
            origin_bytes(&mut stream, expected_head.len()).await,
            expected_head
        );

        // Before 101 arrives, post-request bytes stay gated (poll_read is Pending).
        let mut gated = [0_u8; 32];
        assert!(
            timeout(Duration::from_millis(30), stream.io.read(&mut gated))
                .await
                .is_err(),
            "post-request bytes must not reach origin before 101"
        );

        // An interim 100 Continue still keeps the gate closed.
        stream
            .io
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(20), stream.io.read(&mut gated))
                .await
                .is_err(),
            "100 Continue must not unlock Upgrade stream"
        );

        // Once the origin answers 101, the held WebSocket frames unlock cleanly.
        stream
            .io
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            )
            .await
            .unwrap();
        assert_eq!(
            origin_bytes(&mut stream, "frames after the upgrade".len()).await,
            "frames after the upgrade"
        );
        drop(stream);
        let mut client_rx = Vec::new();
        client.read_to_end(&mut client_rx).await.unwrap();
        assert!(client_rx.starts_with(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 101"));

        // Fake Upgrade answered with 200 OK must return clean Ok(0) EOF without leaking smuggled request.
        let fake_upgrade = concat!(
            "GET http://example.com/not-ws HTTP/1.1\r\n",
            "Connection: Upgrade\r\n",
            "Upgrade: websocket\r\n",
            "\r\n",
            "GET http://evil.example/admin HTTP/1.1\r\nHost: evil.example\r\n\r\n",
        );
        let (outcome, _client) = accept_scripted(fake_upgrade.as_bytes()).await;
        let mut stream = accepted_stream(outcome);
        let expected_fake_head = concat!(
            "GET /not-ws HTTP/1.1\r\n",
            "Host: example.com\r\n",
            "Upgrade: websocket\r\n",
            "Connection: Upgrade\r\n",
            "\r\n",
        );
        assert_eq!(
            origin_bytes(&mut stream, expected_fake_head.len()).await,
            expected_fake_head
        );
        stream
            .io
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
        assert_eq!(
            after_message(&mut stream).await.unwrap(),
            0,
            "non-101 response must cut off pipelined bytes with clean EOF"
        );
    }

    /// The next read after the forwarded message.
    async fn after_message(stream: &mut AcceptedStream) -> std::io::Result<usize> {
        let mut rest = [0_u8; 64];
        timeout(HANDSHAKE_TIMEOUT, stream.io.read(&mut rest))
            .await
            .expect("the read after the message must not hang")
    }

    #[tokio::test]
    async fn a_reused_connection_never_carries_a_next_request_to_the_pinned_origin() {
        let script = concat!(
            "POST http://example.com/form HTTP/1.1\r\n",
            "Content-Length: 5\r\n",
            "\r\n",
            "hello",
            "GET http://other.example/ HTTP/1.1\r\n",
            "\r\n",
        );
        let (outcome, _client) = accept_scripted(script.as_bytes()).await;
        let mut stream = accepted_stream(outcome);
        let expected = concat!(
            "POST /form HTTP/1.1\r\n",
            "Host: example.com\r\n",
            "Content-Length: 5\r\n",
            "Connection: close\r\n",
            "\r\n",
            "hello",
        );
        assert_eq!(origin_bytes(&mut stream, expected.len()).await, expected);
        assert_eq!(
            after_message(&mut stream)
                .await
                .expect("the next request ends this message, it does not fail it"),
            0,
            "the next request is not carried to the pinned origin"
        );
    }

    #[tokio::test]
    async fn a_chunked_body_ends_after_its_last_chunk() {
        let script = concat!(
            "PUT http://example.com/upload HTTP/1.1\r\n",
            "Transfer-Encoding: chunked\r\n",
            "\r\n",
            "4\r\nwiki\r\n0\r\n\r\n",
            "GET http://other.example/ HTTP/1.1\r\n\r\n",
        );
        let (outcome, _client) = accept_scripted(script.as_bytes()).await;
        let mut stream = accepted_stream(outcome);
        let expected = concat!(
            "PUT /upload HTTP/1.1\r\n",
            "Host: example.com\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Connection: close\r\n",
            "\r\n",
            "4\r\nwiki\r\n0\r\n\r\n",
        );
        assert_eq!(origin_bytes(&mut stream, expected.len()).await, expected);
        assert_eq!(
            after_message(&mut stream)
                .await
                .expect("the next request ends this message, it does not fail it"),
            0,
            "the next request is not carried to the pinned origin"
        );
    }

    #[tokio::test]
    async fn stray_crlf_after_a_request_is_not_a_next_request() {
        let (mut client, server) = duplex(16 * 1024);
        client
            .write_all(b"GET http://example.com/ HTTP/1.1\r\n\r\n\r\n")
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        let outcome = timeout(
            HANDSHAKE_TIMEOUT,
            HttpProxyAcceptor::new().accept(Box::new(server)),
        )
        .await
        .expect("HTTP proxy handshake must not hang");
        let mut stream = accepted_stream(outcome);
        let expected = "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
        assert_eq!(origin_bytes(&mut stream, expected.len()).await, expected);
        assert_eq!(after_message(&mut stream).await.unwrap(), 0, "a clean end");
    }

    #[tokio::test]
    async fn rejects_requests_that_are_not_proxyable_in_the_clear() {
        for (request_line, why) in [
            (
                "GET https://example.com/ HTTP/1.1",
                "expected CONNECT or an absolute http://",
            ),
            (
                "GET /relative HTTP/1.1",
                "expected CONNECT or an absolute http://",
            ),
            (
                "GET http://user@example.com/ HTTP/1.1",
                "invalid http:// authority",
            ),
            ("GET http:///path HTTP/1.1", "invalid http:// authority"),
            (
                "GET http://example.com/ HTTP/2.0",
                "unsupported HTTP proxy request version",
            ),
        ] {
            let script = format!("{request_line}\r\n\r\n");
            let (outcome, _client) = accept_scripted(script.as_bytes()).await;
            let error = rejected(outcome, request_line);
            assert!(error.contains(why), "{request_line}: {error}");
        }
        let folded = b"GET http://example.com/ HTTP/1.1\r\nX-A: 1\r\n 2\r\n\r\n";
        let (outcome, _client) = accept_scripted(folded).await;
        let error = rejected(outcome, "folded header");
        assert!(error.contains("folding"), "{error}");
        let smuggled = concat!(
            "POST http://example.com/ HTTP/1.1\r\n",
            "Content-Length: 4\r\n",
            "Transfer-Encoding: chunked\r\n",
            "\r\n",
        );
        let (outcome, _client) = accept_scripted(smuggled.as_bytes()).await;
        let error = rejected(outcome, "ambiguous framing");
        assert!(
            error.contains("both Transfer-Encoding and Content-Length"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn rejects_request_lines_with_missing_or_extra_fields() {
        for request_line in [
            "CONNECT",
            "CONNECT example.com:443",
            "CONNECT example.com:443 HTTP/1.1 extra",
        ] {
            let script = format!("{request_line}\r\n\r\n");
            let (outcome, _client) = accept_scripted(script.as_bytes()).await;
            let error = rejected(outcome, "malformed CONNECT request line");
            assert!(
                error.contains("malformed HTTP proxy request line"),
                "{error}"
            );
        }
    }

    #[tokio::test]
    async fn rejects_a_connect_authority_without_a_port() {
        let script = b"CONNECT example.com HTTP/1.1\r\n\r\n";
        let (outcome, _client) = accept_scripted(script).await;
        let error = rejected(outcome, "portless authority");
        assert!(error.contains("missing port"), "{error}");
    }

    #[tokio::test]
    async fn rejects_a_header_block_that_is_not_utf8() {
        let mut script = vec![0xff, 0xfe];
        script.extend_from_slice(b"\r\n\r\n");
        let (outcome, _client) = accept_scripted(&script).await;
        let error = rejected(outcome, "non-UTF-8 header");
        assert!(error.contains("utf-8"), "{error}");
    }

    #[tokio::test]
    async fn caps_an_unterminated_header_at_the_read_limit() {
        // A client that never sends the blank line must hit the byte cap,
        // not grow the buffer forever.
        let mut script = b"CONNECT example.com:443 HTTP/1.1\r\n".to_vec();
        script.resize(script.len() + 9000, b'a');
        let (outcome, _client) = accept_scripted(&script).await;
        let error = rejected(outcome, "unterminated header");
        assert!(error.contains("8192"), "{error}");
    }

    #[tokio::test]
    async fn errors_instead_of_hanging_when_the_client_truncates_the_request() {
        let (mut client, server) = duplex(16 * 1024);
        client
            .write_all(b"CONNECT exam")
            .await
            .expect("partial request");
        drop(client);

        let outcome = timeout(
            HANDSHAKE_TIMEOUT,
            HttpProxyAcceptor::new().accept(Box::new(server)),
        )
        .await
        .expect("truncated request must not hang");
        let error = rejected(outcome, "truncated request");
        assert!(error.contains("connection closed"), "{error}");
    }

    #[tokio::test]
    async fn authenticates_basic_credentials_and_challenges_missing_or_wrong_ones_with_407() {
        let users = Arc::new(
            ProxyUserTable::from_users(&[("alice".into(), "sec:ret".into())]).expect("user table"),
        );
        let acceptor = HttpProxyAcceptor::with_users(Arc::clone(&users));

        // Valid Basic auth on CONNECT (password containing ':').
        let valid_token = base64::engine::general_purpose::STANDARD.encode("alice:sec:ret");
        let valid_connect = format!(
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic {valid_token}\r\n\r\n"
        );
        let (outcome, _client) =
            accept_scripted_with(acceptor.clone(), valid_connect.as_bytes()).await;
        let stream = accepted_stream(outcome);
        assert_eq!(stream.user.as_deref(), Some("alice"));
        assert_eq!(users.auth_failures(), 0);

        // Valid Basic auth on plain http-forward strips Proxy-Authorization before origin replay.
        let valid_forward = format!(
            "GET http://example.com/hello HTTP/1.1\r\nProxy-Authorization: basic {valid_token}\r\n\r\n"
        );
        let (outcome, _client) =
            accept_scripted_with(acceptor.clone(), valid_forward.as_bytes()).await;
        let mut stream = accepted_stream(outcome);
        assert_eq!(stream.user.as_deref(), Some("alice"));
        let expected_head = "GET /hello HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
        assert_eq!(
            origin_bytes(&mut stream, expected_head.len()).await,
            expected_head
        );

        // Missing, wrong password, and non-Basic headers all return 407 and increment auth_failures.
        let wrong_token = base64::engine::general_purpose::STANDARD.encode("alice:wrong");
        for (idx, bad_request) in [
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n".to_string(),
            format!("CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic {wrong_token}\r\n\r\n"),
            "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Bearer tok\r\n\r\n".to_string(),
        ]
        .into_iter()
        .enumerate()
        {
            let (outcome, mut client) =
                accept_scripted_with(acceptor.clone(), bad_request.as_bytes()).await;
            let error = rejected(outcome, "unauthenticated request");
            assert!(error.contains("authentication failed"), "{error}");
            assert_eq!(users.auth_failures(), (idx + 1) as u64);

            let mut reply = Vec::new();
            timeout(HANDSHAKE_TIMEOUT, client.read_to_end(&mut reply))
                .await
                .expect("407 drain")
                .expect("read reply");
            let reply_text = String::from_utf8(reply).expect("utf-8 407");
            assert!(
                reply_text.starts_with("HTTP/1.1 407 Proxy Authentication Required\r\n"),
                "{reply_text}"
            );
            assert!(
                reply_text.contains("Proxy-Authenticate: Basic realm=\"egrio\"\r\n"),
                "{reply_text}"
            );
        }

        // Unauthenticated requests with invalid targets or trailing body bytes still challenge
        // with 407 first (target is not parsed before auth) and deliver 407 cleanly over real TCP
        // without triggering a kernel RST.
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor_clone = acceptor.clone();
        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            acceptor_clone.accept(Box::new(tcp)).await
        });
        let mut tcp_client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut unauth_post =
            b"POST http://invalid_authority_@!/upload HTTP/1.1\r\nContent-Length: 4096\r\n\r\n"
                .to_vec();
        unauth_post.resize(unauth_post.len() + 4096, b'P');
        tcp_client.write_all(&unauth_post).await.unwrap();
        let mut tcp_reply = Vec::new();
        timeout(HANDSHAKE_TIMEOUT, tcp_client.read_to_end(&mut tcp_reply))
            .await
            .expect("407 over TCP must not hang")
            .expect("407 over TCP must not reset with ECONNRESET");
        assert!(tcp_reply.starts_with(b"HTTP/1.1 407 Proxy Authentication Required\r\n"));
        let err = rejected(
            server_task.await.unwrap(),
            "unauthenticated malformed target",
        );
        assert!(err.contains("authentication failed"), "{err}");
    }

    #[tokio::test]
    async fn rejects_smuggled_whitespace_bare_lf_and_control_bytes_in_headers() {
        for bad in [
            "GET http://example.com/ HTTP/1.1\r\nHost : example.com\r\n\r\n",
            "GET http://example.com/ HTTP/1.1\r\nX-Bad\0: 1\r\n\r\n",
            "GET http://example.com/ HTTP/1.1\r\nX-Bad: a\nb\r\n\r\n",
            "GET http://example.com/ HTTP/1.1\r\nX-Bad: a\rb\r\n\r\n",
            "GET http://example.com/ HTTP/1.1\r\nX-Bad: a\0b\r\n\r\n",
            "GET\thttp://example.com/ HTTP/1.1\r\n\r\n",
            "GET  http://example.com/ HTTP/1.1\r\n\r\n",
            "B@D http://example.com/ HTTP/1.1\r\n\r\n",
            "CONNECT example.com:443 HTTP/1.1\r\nBad Header: 1\r\n\r\n",
            "CONNECT example.com:443 HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
        ] {
            let (outcome, _client) = accept_scripted(bad.as_bytes()).await;
            let _ = rejected(outcome, bad);
        }
    }
}
