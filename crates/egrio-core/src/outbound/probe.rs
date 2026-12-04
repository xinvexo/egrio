//! End-to-end reachability probes over the selected outbound stream.
//! A proxy handshake is not evidence that the probe origin is reachable.

use std::sync::{Arc, OnceLock};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::BoxedOutboundStream;
use crate::target::ConnectTarget;

const MAX_RESPONSE_HEAD: usize = 16 * 1024;
const MAX_WARMUP_BODY: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OutboundProbeRequest {
    pub(crate) target: ConnectTarget,
    pub(crate) tls: bool,
    pub(crate) warmup_request: Vec<u8>,
    pub(crate) http_request: Vec<u8>,
}

pub(crate) fn parse_probe_url(url: &str) -> Option<OutboundProbeRequest> {
    // URI parsing also excludes whitespace/control characters in the request.
    if url.contains('#') {
        return None;
    }
    let uri = url.parse::<http::Uri>().ok()?;
    let (tls, default_port) = match uri.scheme_str()? {
        "http" => (false, 80),
        "https" => (true, 443),
        _ => return None,
    };
    let authority = uri.authority()?;
    if authority.as_str().contains('@') {
        return None;
    }
    let host = authority.host().trim_matches(['[', ']']);
    if host.is_empty() || host.contains('%') {
        return None;
    }
    let suffix = authority.as_str().strip_prefix(authority.host())?;
    let port = if suffix.is_empty() {
        default_port
    } else {
        suffix.strip_prefix(':')?.parse::<u16>().ok()?
    };
    if port == 0 {
        return None;
    }
    let path = uri.path_and_query().map_or("/", |path| path.as_str());
    Some(OutboundProbeRequest {
        target: ConnectTarget {
            host: host.into(),
            port,
        },
        tls,
        warmup_request: format!(
            "GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: keep-alive\r\n\r\n"
        )
        .into_bytes(),
        http_request: format!(
            "GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
        )
        .into_bytes(),
    })
}

fn probe_tls_config() -> &'static Arc<rustls::ClientConfig> {
    // All probe origins use ordinary certificate verification, independently
    // of any skip-cert-verify option configured on the proxy hop.
    static TLS_CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    TLS_CONFIG.get_or_init(|| crate::tls::client_config(false, &[b"http/1.1".to_vec()]))
}

#[cfg(test)]
pub(crate) async fn verify_response(
    stream: BoxedOutboundStream,
    probe: &OutboundProbeRequest,
) -> Result<(), String> {
    measure_response_with_tls(stream, probe, false, probe_tls_config())
        .await
        .map(drop)
}

/// Completes the end-to-end HTTP(S) probe on `stream` and returns the
/// post-handshake 1-RTT round-trip latency when the origin allows measuring a
/// request over the established stream (`Some`), or `None` when the first
/// HTTP response succeeded (`200..400`) on a connection the origin immediately
/// closed, leaving the caller to fall back to total connect+response time.
pub(crate) async fn measure_response(
    stream: BoxedOutboundStream,
    probe: &OutboundProbeRequest,
    warmup_sent: bool,
) -> Result<Option<std::time::Duration>, String> {
    measure_response_with_tls(stream, probe, warmup_sent, probe_tls_config()).await
}

async fn measure_response_with_tls(
    mut stream: BoxedOutboundStream,
    probe: &OutboundProbeRequest,
    warmup_sent: bool,
    config: &Arc<rustls::ClientConfig>,
) -> Result<Option<std::time::Duration>, String> {
    if probe.tls {
        let name = rustls_pki_types::ServerName::try_from(probe.target.host.to_string())
            .map_err(|error| format!("invalid probe TLS server name: {error}"))?;
        // Completing the origin TLS handshake establishes both the proxy hop
        // and the proxy-to-origin TCP+TLS session before the HTTP round trip
        // is timed.
        stream = Box::new(
            tokio_rustls::TlsConnector::from(config.clone())
                .connect(name, stream)
                .await
                .map_err(|error| format!("probe TLS handshake failed: {error}"))?,
        );
        let started = std::time::Instant::now();
        stream
            .write_all(&probe.http_request)
            .await
            .map_err(|error| format!("probe request failed: {error}"))?;
        // tokio-rustls buffers encrypted writes; flush before waiting on the peer.
        stream
            .flush()
            .await
            .map_err(|error| format!("probe request flush failed: {error}"))?;
        let mut leftover = Vec::new();
        read_response_head(&mut stream, &mut leftover, false).await?;
        return Ok(Some(started.elapsed()));
    }

    if !warmup_sent {
        stream
            .write_all(&probe.warmup_request)
            .await
            .map_err(|error| format!("probe request failed: {error}"))?;
        stream
            .flush()
            .await
            .map_err(|error| format!("probe request flush failed: {error}"))?;
    }

    let mut leftover = Vec::new();
    let Some(framing) = read_response_head(&mut stream, &mut leftover, false).await? else {
        unreachable!("first response never treats an empty stream as clean close");
    };
    if !drain_warmup_body(&mut stream, &mut leftover, framing).await {
        return Ok(None);
    }

    let started = std::time::Instant::now();
    if stream.write_all(&probe.http_request).await.is_err() || stream.flush().await.is_err() {
        return Ok(None);
    }
    match read_response_head(&mut stream, &mut leftover, true).await? {
        Some(_) => Ok(Some(started.elapsed())),
        None => Ok(None),
    }
}

#[derive(Debug, Clone, Copy)]
enum BodyFraming {
    Fixed(usize),
    Chunked,
    NotReusable,
}

async fn read_response_head(
    stream: &mut BoxedOutboundStream,
    buf_acc: &mut Vec<u8>,
    allow_clean_close: bool,
) -> Result<Option<BodyFraming>, String> {
    if buf_acc.capacity() < 1024 {
        buf_acc.reserve(1024 - buf_acc.capacity());
    }
    let mut buf = [0_u8; 1024];
    let mut received_any = !buf_acc.is_empty();
    loop {
        if let Some(end) = buf_acc.windows(4).position(|window| window == b"\r\n\r\n") {
            let line_end = buf_acc
                .windows(2)
                .position(|window| window == b"\r\n")
                .unwrap();
            let line = &buf_acc[..line_end];
            if line.len() < 13
                || !(line.starts_with(b"HTTP/1.1 ") || line.starts_with(b"HTTP/1.0 "))
                || line[12] != b' '
                || !line[9..12].iter().all(u8::is_ascii_digit)
            {
                return Err("probe returned an invalid HTTP status line".into());
            }
            let status = (line[9] - b'0') as u16 * 100
                + (line[10] - b'0') as u16 * 10
                + (line[11] - b'0') as u16;
            if (100..200).contains(&status) && status != 101 {
                buf_acc.drain(..end + 4);
                continue;
            }
            if !(200..400).contains(&status) {
                return Err(format!("probe returned HTTP status {status}"));
            }
            let headers = buf_acc.get(line_end + 2..end).unwrap_or(&[]);
            let framing = classify_body_framing(line, headers, status);
            buf_acc.drain(..end + 4);
            return Ok(Some(framing));
        }
        if buf_acc.len() >= MAX_RESPONSE_HEAD {
            return Err("probe HTTP response headers exceeded 16 KiB".into());
        }
        let remaining = buf.len().min(MAX_RESPONSE_HEAD - buf_acc.len());
        let read = match stream.read(&mut buf[..remaining]).await {
            Ok(read) => read,
            Err(_) if allow_clean_close && !received_any => return Ok(None),
            Err(error) => return Err(format!("probe response failed: {error}")),
        };
        if read == 0 {
            if allow_clean_close && !received_any {
                return Ok(None);
            }
            return Err("probe target closed before a complete HTTP response header".into());
        }
        received_any = true;
        buf_acc.extend_from_slice(&buf[..read]);
    }
}

fn classify_body_framing(status_line: &[u8], raw_headers: &[u8], status: u16) -> BodyFraming {
    let http_11 = status_line.starts_with(b"HTTP/1.1 ");
    let mut connection_close = false;
    let mut connection_keep_alive = false;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut unknown_transfer_encoding = false;

    for header in raw_headers.split(|&b| b == b'\n') {
        let header = header.strip_suffix(b"\r").unwrap_or(header);
        let Some(colon) = header.iter().position(|&b| b == b':') else {
            continue;
        };
        let name = &header[..colon];
        let value = trim_ascii(&header[colon + 1..]);
        if name.eq_ignore_ascii_case(b"connection") {
            for token in value.split(|&b| b == b',') {
                let token = trim_ascii(token);
                if token.eq_ignore_ascii_case(b"close") {
                    connection_close = true;
                } else if token.eq_ignore_ascii_case(b"keep-alive") {
                    connection_keep_alive = true;
                }
            }
        } else if name.eq_ignore_ascii_case(b"content-length") {
            let parsed = std::str::from_utf8(value)
                .ok()
                .and_then(|text| text.parse::<usize>().ok());
            match (content_length, parsed) {
                (None, Some(len)) => content_length = Some(len),
                (Some(prev), Some(len)) if prev == len => {}
                _ => return BodyFraming::NotReusable,
            }
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            if value.eq_ignore_ascii_case(b"chunked") {
                chunked = true;
            } else {
                unknown_transfer_encoding = true;
            }
        }
    }

    let keep_alive = (http_11 && !connection_close) || (!http_11 && connection_keep_alive);
    if !keep_alive || unknown_transfer_encoding {
        return BodyFraming::NotReusable;
    }
    if matches!(status, 204 | 304) {
        return BodyFraming::Fixed(0);
    }
    if chunked {
        return BodyFraming::Chunked;
    }
    match content_length {
        Some(len) if len <= MAX_WARMUP_BODY => BodyFraming::Fixed(len),
        _ => BodyFraming::NotReusable,
    }
}

fn trim_ascii(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(start, |idx| idx + 1);
    &bytes[start..end]
}

async fn drain_warmup_body(
    stream: &mut BoxedOutboundStream,
    buf_acc: &mut Vec<u8>,
    framing: BodyFraming,
) -> bool {
    match framing {
        BodyFraming::NotReusable => false,
        BodyFraming::Fixed(0) => true,
        BodyFraming::Fixed(len) => {
            while buf_acc.len() < len {
                let mut chunk = [0_u8; 1024];
                let want = (len - buf_acc.len()).min(chunk.len());
                match stream.read(&mut chunk[..want]).await {
                    Ok(0) | Err(_) => return false,
                    Ok(read) => buf_acc.extend_from_slice(&chunk[..read]),
                }
            }
            buf_acc.drain(..len);
            true
        }
        BodyFraming::Chunked => drain_chunked_body(stream, buf_acc).await,
    }
}

async fn drain_chunked_body(stream: &mut BoxedOutboundStream, buf_acc: &mut Vec<u8>) -> bool {
    let mut consumed_body = 0_usize;
    loop {
        let line_end = loop {
            if let Some(pos) = buf_acc.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if buf_acc.len() >= MAX_WARMUP_BODY {
                return false;
            }
            let mut tmp = [0_u8; 512];
            match stream.read(&mut tmp).await {
                Ok(0) | Err(_) => return false,
                Ok(read) => buf_acc.extend_from_slice(&tmp[..read]),
            }
        };
        let size_part = buf_acc[..line_end]
            .split(|&b| b == b';')
            .next()
            .unwrap_or(&[]);
        let Ok(size_str) = std::str::from_utf8(trim_ascii(size_part)) else {
            return false;
        };
        let Ok(chunk_size) = usize::from_str_radix(size_str, 16) else {
            return false;
        };
        buf_acc.drain(..line_end + 2);
        if chunk_size == 0 {
            // Drain optional trailers up to the terminating empty line (`\r\n`).
            loop {
                if buf_acc.starts_with(b"\r\n") {
                    buf_acc.drain(..2);
                    return true;
                }
                if let Some(end) = buf_acc.windows(4).position(|w| w == b"\r\n\r\n") {
                    buf_acc.drain(..end + 4);
                    return true;
                }
                if buf_acc.len() >= MAX_WARMUP_BODY {
                    return false;
                }
                let mut tmp = [0_u8; 256];
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => return false,
                    Ok(read) => buf_acc.extend_from_slice(&tmp[..read]),
                }
            }
        }
        consumed_body = consumed_body.saturating_add(chunk_size);
        if consumed_body > MAX_WARMUP_BODY {
            return false;
        }
        let need = chunk_size + 2;
        while buf_acc.len() < need {
            let mut tmp = [0_u8; 1024];
            let want = (need - buf_acc.len()).min(tmp.len());
            match stream.read(&mut tmp[..want]).await {
                Ok(0) | Err(_) => return false,
                Ok(read) => buf_acc.extend_from_slice(&tmp[..read]),
            }
        }
        if &buf_acc[chunk_size..need] != b"\r\n" {
            return false;
        }
        buf_acc.drain(..need);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    #[test]
    fn parses_http_https_ipv6_and_rejects_invalid_urls() {
        for (url, host, port, tls, path) in [
            (
                "http://example.com/check?q=1",
                "example.com",
                80,
                false,
                "/check?q=1",
            ),
            ("https://example.com/", "example.com", 443, true, "/"),
            ("http://[::1]:8080/", "::1", 8080, false, "/"),
        ] {
            let probe = parse_probe_url(url).unwrap();
            assert_eq!(probe.target.host, host);
            assert_eq!(probe.target.port, port);
            assert_eq!(probe.tls, tls);
            assert!(probe
                .http_request
                .starts_with(format!("GET {path} HTTP/1.1\r\n").as_bytes()));
        }
        for url in [
            "ftp://example.com",
            "http://",
            "http://user:password@example.com/",
            "http://example.com/\r\nX: y",
            "https://example.com:0/",
            "https://example.com:70000/",
            "https://example.com:bad/",
            "https://example.com:/",
            "https://example.com/#fragment",
        ] {
            assert!(parse_probe_url(url).is_none(), "{url:?}");
        }
    }

    #[tokio::test]
    async fn requires_complete_valid_success_response() {
        for (response, succeeds) in [
            ("HTTP/1.1 204 No Content\r\n\r\n", true),
            (
                "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\n\r\n",
                true,
            ),
            ("HTTP/1.1 503 Unavailable\r\n\r\n", false),
            ("HTTP/1.1 101 Switching Protocols\r\n\r\n", false),
            ("HTTP/1.1 204 No Content\r\n", false),
            ("this is not HTTP\r\n\r\n", false),
            ("", false),
        ] {
            let (client, mut peer) = duplex(1024);
            let server = tokio::spawn(async move {
                let mut request = [0; 1024];
                peer.read(&mut request).await.unwrap();
                for byte in response.as_bytes() {
                    peer.write_all(&[*byte]).await.unwrap();
                }
            });
            let result = verify_response(
                Box::new(client),
                &parse_probe_url("http://example.com/").unwrap(),
            )
            .await;
            assert_eq!(result.is_ok(), succeeds, "{response:?}: {result:?}");
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn bounds_response_header_memory() {
        let (client, mut peer) = duplex(MAX_RESPONSE_HEAD * 2);
        peer.write_all(&vec![b'x'; MAX_RESPONSE_HEAD + 1])
            .await
            .unwrap();
        let mut buf_acc = Vec::new();
        let result = read_response_head(
            &mut (Box::new(client) as BoxedOutboundStream),
            &mut buf_acc,
            false,
        )
        .await;
        assert!(result.unwrap_err().contains("16 KiB"));
    }

    fn tls_configs() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls_pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
            )
            .unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        (Arc::new(server), Arc::new(client))
    }

    #[tokio::test]
    async fn https_requires_origin_tls_and_http_response() {
        let (server_config, client_config) = tls_configs();
        let (client, peer) = duplex(8192);
        let server = tokio::spawn(async move {
            let mut tls = tokio_rustls::TlsAcceptor::from(server_config)
                .accept(peer)
                .await
                .unwrap();
            let mut request = [0; 1024];
            let n = tls.read(&mut request).await.unwrap();
            assert!(request[..n].starts_with(b"GET /check HTTP/1.1\r\n"));
            tls.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
            tls.flush().await.unwrap();
        });
        let measured = measure_response_with_tls(
            Box::new(client),
            &parse_probe_url("https://localhost/check").unwrap(),
            false,
            &client_config,
        )
        .await
        .unwrap();
        assert!(measured.is_some());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn keep_alive_probe_measures_second_request_rtt_and_excludes_warmup_delay() {
        let (client, mut peer) = duplex(8192);
        let server = tokio::spawn(async move {
            let mut req1 = [0_u8; 1024];
            let n1 = peer.read(&mut req1).await.unwrap();
            assert!(std::str::from_utf8(&req1[..n1])
                .unwrap()
                .contains("Connection: keep-alive"));
            tokio::time::sleep(std::time::Duration::from_millis(90)).await;
            peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                .await
                .unwrap();

            let mut req2 = [0_u8; 1024];
            let n2 = peer.read(&mut req2).await.unwrap();
            assert!(std::str::from_utf8(&req2[..n2])
                .unwrap()
                .contains("Connection: close"));
            tokio::time::sleep(std::time::Duration::from_millis(12)).await;
            peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                .await
                .unwrap();
        });

        let rtt = measure_response(
            Box::new(client),
            &parse_probe_url("http://example.com/generate_204").unwrap(),
            false,
        )
        .await
        .unwrap()
        .expect("keep-alive server yields unified 1-RTT sample");
        assert!(
            rtt >= std::time::Duration::from_millis(10)
                && rtt < std::time::Duration::from_millis(60),
            "expected ~12ms post-warmup RTT, got {rtt:?}"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn chunked_keep_alive_warmup_body_drains_cleanly_for_second_request() {
        let (client, mut peer) = duplex(8192);
        let server = tokio::spawn(async move {
            let mut req1 = [0_u8; 1024];
            let _ = peer.read(&mut req1).await.unwrap();
            peer.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
            let mut req2 = [0_u8; 1024];
            let n2 = peer.read(&mut req2).await.unwrap();
            assert!(n2 > 0);
            peer.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });

        let rtt = measure_response(
            Box::new(client),
            &parse_probe_url("http://example.com/").unwrap(),
            false,
        )
        .await
        .unwrap();
        assert!(rtt.is_some());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn https_rejects_untrusted_origin_certificates() {
        let (server_config, _) = tls_configs();
        let (client, peer) = duplex(8192);
        let server = tokio::spawn(async move {
            tokio_rustls::TlsAcceptor::from(server_config)
                .accept(peer)
                .await
        });
        let error = verify_response(
            Box::new(client),
            &parse_probe_url("https://localhost/").unwrap(),
        )
        .await
        .unwrap_err();
        assert!(error.contains("TLS handshake failed"), "{error}");
        assert!(server.await.unwrap().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn accepted_transport_without_origin_response_is_not_a_success() {
        let (client, _peer) = duplex(8192);
        let probe = parse_probe_url("https://localhost/").unwrap();
        assert!(tokio::time::timeout(
            std::time::Duration::from_secs(5),
            verify_response(Box::new(client), &probe)
        )
        .await
        .is_err());
    }
}
