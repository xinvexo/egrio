//! RFC 6455 WebSocket server carrier for inbound proxy protocols (VLESS,
//! Trojan).
//!
//! Terminates the HTTP/1.1 Upgrade handshake, validates the configured request
//! path (ignoring `?ed=<N>` client hints), decodes optional base64url early
//! data from `early_data_header_name` (defaulting to `Sec-WebSocket-Protocol`),
//! and hands the connection on as the server's end of a [`WsStream`], the
//! framed stream both ends speak through: it unmasks client frames in place
//! per RFC 6455 §5.1 (rejecting unmasked ones), answers `Ping` with unmasked
//! `Pong`, and frames server writes as unmasked `Binary` frames with zero
//! spawned background tasks.

use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::inbound::acceptor::BoxedInboundStream;
use crate::outbound::carrier::ws::{
    expected_accept_key, split_path_early_data, validate_header_name, validate_header_value,
    WsStream, DEFAULT_EARLY_DATA_HEADER, MAX_EARLY_DATA_CAP,
};
use crate::prefixed::PrefixedStream;
use crate::protocols::http::read_http_header;

/// Validated WebSocket server carrier settings.
#[derive(Debug, Clone)]
pub(crate) struct WsServerConfig {
    path: String,
    early_data_header_name: String,
}

impl WsServerConfig {
    pub(crate) fn new(
        raw_path: Option<&str>,
        early_data_header_name: Option<&str>,
    ) -> Result<Self, String> {
        let raw_path = raw_path.unwrap_or("/");
        if raw_path
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
        {
            return Err(format!(
                "invalid WebSocket server path {raw_path:?}: contains whitespace or control characters"
            ));
        }
        let normalized = if raw_path.starts_with('/') {
            raw_path.to_owned()
        } else {
            format!("/{raw_path}")
        };
        let (path, _) = split_path_early_data(&normalized)?;

        let header = early_data_header_name
            .filter(|name| !name.is_empty())
            .unwrap_or(DEFAULT_EARLY_DATA_HEADER);
        validate_header_name(header, "ws early_data_header_name")?;

        Ok(Self {
            path,
            early_data_header_name: header.to_owned(),
        })
    }
}

const BAD_REQUEST_REPLY: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const NOT_FOUND_REPLY: &[u8] =
    b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

/// Runs the RFC 6455 HTTP/1.1 server Upgrade handshake on `io` and returns a
/// framed [`BoxedInboundStream`] with any decoded early-data header bytes
/// replayed ahead of the first WebSocket frame.
pub(crate) async fn accept_ws<S>(
    mut io: S,
    config: &WsServerConfig,
) -> Result<BoxedInboundStream, String>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (header, leftover) = read_http_header(&mut io).await?;
    let mut lines = header.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(raw_target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        let _ = io.write_all(BAD_REQUEST_REPLY).await;
        let _ = io.flush().await;
        return Err(format!(
            "malformed WebSocket upgrade request line: {request_line}"
        ));
    };
    if !method.eq_ignore_ascii_case("GET") || !version.eq_ignore_ascii_case("HTTP/1.1") {
        let _ = io.write_all(BAD_REQUEST_REPLY).await;
        let _ = io.flush().await;
        return Err(format!(
            "invalid WebSocket upgrade method or version: {request_line}"
        ));
    }

    let (clean_target, _) = match split_path_early_data(raw_target) {
        Ok(pair) => pair,
        Err(error) => {
            let _ = io.write_all(BAD_REQUEST_REPLY).await;
            let _ = io.flush().await;
            return Err(error);
        }
    };
    if clean_target != config.path {
        let _ = io.write_all(NOT_FOUND_REPLY).await;
        let _ = io.flush().await;
        return Err(format!(
            "WebSocket request path {clean_target:?} did not match configured {:?}",
            config.path
        ));
    }

    let mut has_upgrade = false;
    let mut has_connection = false;
    let mut version_13 = false;
    let mut ws_key: Option<&str> = None;
    let mut early_data = Vec::new();
    let mut echoed_subprotocol: Option<&str> = None;

    for line in lines.filter(|line| !line.is_empty()) {
        let Some((name, value)) = line.split_once(':') else {
            let _ = io.write_all(BAD_REQUEST_REPLY).await;
            let _ = io.flush().await;
            return Err("malformed HTTP header in WebSocket upgrade".into());
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("upgrade") {
            has_upgrade |= value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("websocket"));
        } else if name.eq_ignore_ascii_case("connection") {
            has_connection |= value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"));
        } else if name.eq_ignore_ascii_case("sec-websocket-version") {
            version_13 |= value == "13";
        } else if name.eq_ignore_ascii_case("sec-websocket-key") && !value.is_empty() {
            ws_key = Some(value);
        } else if name.eq_ignore_ascii_case(&config.early_data_header_name) && !value.is_empty() {
            if let Err(error) = validate_header_value(value, &config.early_data_header_name) {
                let _ = io.write_all(BAD_REQUEST_REPLY).await;
                let _ = io.flush().await;
                return Err(error);
            }
            if value.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
                let _ = io.write_all(BAD_REQUEST_REPLY).await;
                let _ = io.flush().await;
                return Err("WebSocket early-data header contains invalid characters".into());
            }
            let decoded = match URL_SAFE_NO_PAD
                .decode(value)
                .or_else(|_| URL_SAFE.decode(value))
                .or_else(|_| STANDARD.decode(value))
            {
                Ok(decoded) => decoded,
                Err(error) => {
                    let _ = io.write_all(BAD_REQUEST_REPLY).await;
                    let _ = io.flush().await;
                    return Err(format!("invalid WebSocket early-data base64: {error}"));
                }
            };
            if decoded.len() > MAX_EARLY_DATA_CAP {
                let _ = io.write_all(BAD_REQUEST_REPLY).await;
                let _ = io.flush().await;
                return Err(format!(
                    "WebSocket early-data ({}) exceeds {MAX_EARLY_DATA_CAP}",
                    decoded.len()
                ));
            }
            if config
                .early_data_header_name
                .eq_ignore_ascii_case(DEFAULT_EARLY_DATA_HEADER)
            {
                echoed_subprotocol = Some(value);
            }
            early_data = decoded;
        }
    }

    let Some(ws_key) = ws_key.filter(|_| has_upgrade && has_connection && version_13) else {
        let _ = io.write_all(BAD_REQUEST_REPLY).await;
        let _ = io.flush().await;
        return Err("missing required RFC 6455 WebSocket upgrade headers".into());
    };

    let accept = expected_accept_key(ws_key);
    let response = match echoed_subprotocol {
        Some(proto) => format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\
             Sec-WebSocket-Protocol: {proto}\r\n\r\n"
        ),
        None => format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\r\n"
        ),
    };
    io.write_all(response.as_bytes())
        .await
        .map_err(|error| format!("WebSocket 101 write failed: {error}"))?;
    io.flush()
        .await
        .map_err(|error| format!("WebSocket 101 flush failed: {error}"))?;

    let ws_stream: BoxedInboundStream = if leftover.is_empty() {
        Box::new(WsStream::server(io))
    } else {
        Box::new(WsStream::server(PrefixedStream::new(leftover, io)))
    };

    if early_data.is_empty() {
        Ok(ws_stream)
    } else {
        Ok(Box::new(PrefixedStream::new(early_data, ws_stream)))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::outbound::carrier::ws::{connect_ws, WsConfig};
    use crate::profile::WsTransportOptions;

    #[tokio::test]
    async fn server_ws_interoperates_with_client_ws_early_data_small_reads_and_large_frames() {
        let server_cfg = WsServerConfig::new(Some("/vless?ed=16"), None).unwrap();
        let client_cfg = WsConfig::from_options(
            "origin.example",
            None,
            &WsTransportOptions {
                path: Some("/vless?ed=10".into()),
                ..Default::default()
            },
        )
        .unwrap();

        let (client_io, server_io) = duplex(128 * 1024);
        let server_task = tokio::spawn(async move {
            let mut ws = accept_ws(server_io, &server_cfg).await.expect("accept ws");
            // Read in tiny 3-byte slices to exercise streaming unmask_offset across chunks!
            let mut got = Vec::new();
            let mut chunk = [0_u8; 3];
            while got.len() < 70_020 {
                let n = ws.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                got.extend_from_slice(&chunk[..n]);
            }
            assert_eq!(&got[..20], b"0123456789abcdefghij");
            assert_eq!(&got[20..], &vec![b'M'; 70_000][..]);

            ws.write_all(&vec![b'R'; 70_000]).await.unwrap();
            ws.flush().await.unwrap();
            ws.shutdown().await.unwrap();
        });

        let mut client = connect_ws(
            Box::new(client_io),
            &client_cfg,
            b"0123456789abcdefghij",
            "test",
        )
        .await
        .expect("connect ws");
        client.write_all(&vec![b'M'; 70_000]).await.unwrap();
        client.flush().await.unwrap();

        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, vec![b'R'; 70_000]);
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn server_ws_rejects_wrong_path() {
        let server_cfg = WsServerConfig::new(Some("/expected"), None).unwrap();
        let client_cfg = WsConfig::from_options(
            "origin.example",
            None,
            &WsTransportOptions {
                path: Some("/wrong".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let (client_io, server_io) = duplex(16 * 1024);
        let server_task = tokio::spawn(async move { accept_ws(server_io, &server_cfg).await });
        assert!(connect_ws(Box::new(client_io), &client_cfg, b"", "test")
            .await
            .is_err());
        let Err(err) = server_task.await.unwrap() else {
            panic!("wrong path must be rejected");
        };
        assert!(err.contains("did not match"), "{err}");
    }

    /// INB-6: Server `101 Switching Protocols` echoes `Sec-WebSocket-Protocol`
    /// when early data arrives in `Sec-WebSocket-Protocol`, and omits it when
    /// early data uses a custom header or is absent.
    #[tokio::test]
    async fn server_ws_echoes_sec_websocket_protocol_for_early_data_and_omits_for_custom_header() {
        let ed_b64 = URL_SAFE_NO_PAD.encode(b"early-bytes");

        // 1. Default `Sec-WebSocket-Protocol` header is echoed in 101 response.
        let default_cfg = WsServerConfig::new(Some("/ws"), None).unwrap();
        let (mut raw_client, server_io) = duplex(4096);
        let srv = tokio::spawn(async move {
            let mut ws = accept_ws(server_io, &default_cfg).await.unwrap();
            let mut got = [0_u8; 11];
            ws.read_exact(&mut got).await.unwrap();
            got
        });
        let req = format!(
            "GET /ws HTTP/1.1\r\n\
             Host: example.com\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Protocol: {ed_b64}\r\n\r\n"
        );
        raw_client.write_all(req.as_bytes()).await.unwrap();
        raw_client.flush().await.unwrap();
        let (resp_hdr, _) = read_http_header(&mut raw_client).await.unwrap();
        assert!(
            resp_hdr.contains(&format!("Sec-WebSocket-Protocol: {ed_b64}\r\n")),
            "101 response must echo Sec-WebSocket-Protocol: {resp_hdr}"
        );
        assert_eq!(&srv.await.unwrap(), b"early-bytes");

        // 2. Custom `X-Early-Data` header decodes early data without emitting
        //    an unsolicited `Sec-WebSocket-Protocol` response header.
        let custom_cfg = WsServerConfig::new(Some("/ws"), Some("X-Early-Data")).unwrap();
        let (mut raw_client, server_io) = duplex(4096);
        let srv = tokio::spawn(async move {
            let mut ws = accept_ws(server_io, &custom_cfg).await.unwrap();
            let mut got = [0_u8; 11];
            ws.read_exact(&mut got).await.unwrap();
            got
        });
        let req2 = format!(
            "GET /ws HTTP/1.1\r\n\
             Host: example.com\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             X-Early-Data: {ed_b64}\r\n\r\n"
        );
        raw_client.write_all(req2.as_bytes()).await.unwrap();
        raw_client.flush().await.unwrap();
        let (resp_hdr2, _) = read_http_header(&mut raw_client).await.unwrap();
        assert!(
            !resp_hdr2
                .to_ascii_lowercase()
                .contains("sec-websocket-protocol"),
            "custom early-data header must not emit Sec-WebSocket-Protocol: {resp_hdr2}"
        );
        assert_eq!(&srv.await.unwrap(), b"early-bytes");
    }
}
