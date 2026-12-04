//! AnyTLS wire framing, credential digest, settings map, and SagerNet
//! UDP-over-TCP v2 (`sp.v2.udp-over-tcp.arpa`) datagram codec.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use aws_lc_rs::digest::{digest, SHA256};
use bytes::{Buf, BytesMut};
use tokio::io::AsyncRead;

use crate::protocols::framed_udp::{DecodeStep, FramedDatagramCodec, FramedDatagramReader};
use crate::target::{wire_host, ConnectTarget, TargetHost};

/// Wire frame header size: `cmd (1) + stream_id (4 BE) + length (2 BE)`.
pub(crate) const HEADER_LEN: usize = 7;

/// Maximum payload carried in a single AnyTLS frame (`u16::MAX`).
pub(crate) const MAX_FRAME_PAYLOAD: usize = u16::MAX as usize;

pub(crate) const CMD_WASTE: u8 = 0;
pub(crate) const CMD_SYN: u8 = 1;
pub(crate) const CMD_PSH: u8 = 2;
pub(crate) const CMD_FIN: u8 = 3;
pub(crate) const CMD_SETTINGS: u8 = 4;
pub(crate) const CMD_ALERT: u8 = 5;
pub(crate) const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
pub(crate) const CMD_SYNACK: u8 = 7;
pub(crate) const CMD_HEART_REQUEST: u8 = 8;
pub(crate) const CMD_HEART_RESPONSE: u8 = 9;
pub(crate) const CMD_SERVER_SETTINGS: u8 = 10;

/// SagerNet UDP-over-TCP v2 magic destination (`uot.MagicAddress`, port `0`).
pub(crate) const UOT_V2_MAGIC_HOST: &str = "sp.v2.udp-over-tcp.arpa";

/// SagerNet legacy UDP-over-TCP v1 magic destination (`uot.LegacyMagicAddress`).
#[cfg(feature = "server")]
pub(crate) const UOT_V1_MAGIC_HOST: &str = "sp.udp-over-tcp.arpa";

/// Default `client` metadata reported in `cmdSettings` when not overridden.
pub(crate) const DEFAULT_CLIENT_METADATA: &str = concat!("egrio/", env!("CARGO_PKG_VERSION"));

/// `SHA256(password)` (32 raw bytes).
pub(crate) fn password_sha256(password: &str) -> [u8; 32] {
    let sum = digest(&SHA256, password.as_bytes());
    sum.as_ref().try_into().expect("SHA-256 is 32 bytes")
}

/// Encodes packet `0`: `[sha256(password): 32B][padding0_len: u16 BE][zeros]`.
pub(crate) fn encode_auth_packet(password_hash: &[u8; 32], padding0_len: u16) -> Vec<u8> {
    let total = 32 + 2 + usize::from(padding0_len);
    let mut out = vec![0_u8; total];
    out[..32].copy_from_slice(password_hash);
    out[32..34].copy_from_slice(&padding0_len.to_be_bytes());
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FrameHeader {
    pub(crate) cmd: u8,
    pub(crate) sid: u32,
    pub(crate) len: u16,
}

impl FrameHeader {
    pub(crate) fn decode(bytes: [u8; HEADER_LEN]) -> Self {
        Self {
            cmd: bytes[0],
            sid: u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]),
            len: u16::from_be_bytes([bytes[5], bytes[6]]),
        }
    }
}

pub(crate) fn append_frame_header(out: &mut BytesMut, cmd: u8, sid: u32, len: u16) {
    out.reserve(HEADER_LEN);
    out.extend_from_slice(&[cmd]);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
}

pub(crate) fn append_frame(out: &mut BytesMut, cmd: u8, sid: u32, payload: &[u8]) {
    debug_assert!(payload.len() <= MAX_FRAME_PAYLOAD);
    append_frame_header(out, cmd, sid, payload.len() as u16);
    out.extend_from_slice(payload);
}

/// Appends one or more `CMD_PSH` frames for `data`, splitting writes larger
/// than `65535` bytes into contiguous `CMD_PSH` frames as `sing-anytls` does.
pub(crate) fn append_data_frames(out: &mut BytesMut, sid: u32, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let frames = data.len().div_ceil(MAX_FRAME_PAYLOAD);
    out.reserve(data.len() + frames * HEADER_LEN);
    for chunk in data.chunks(MAX_FRAME_PAYLOAD) {
        append_frame(out, CMD_PSH, sid, chunk);
    }
}

/// Validates `client-metadata` so it cannot inject newline-delimited settings keys.
pub(crate) fn validate_client_metadata(metadata: &str) -> Result<(), String> {
    if metadata.chars().any(char::is_control) {
        return Err("AnyTLS client-metadata must not contain control characters".into());
    }
    Ok(())
}

/// Encodes `cmdSettings` payload:
/// - `client_metadata == None` -> `client=egrio/<version>`
/// - `client_metadata == Some("")` -> `client` key omitted
/// - `client_metadata == Some(custom)` -> `client=<custom>`
pub(crate) fn encode_client_settings(client_metadata: Option<&str>, padding_md5: &str) -> Vec<u8> {
    let client = match client_metadata {
        None => Some(DEFAULT_CLIENT_METADATA),
        Some("") => None,
        Some(custom) => Some(custom),
    };
    let mut text = String::with_capacity(64);
    text.push_str("v=2\n");
    if let Some(client) = client {
        text.push_str("client=");
        text.push_str(client);
        text.push('\n');
    }
    text.push_str("padding-md5=");
    text.push_str(padding_md5);
    text.into_bytes()
}

/// Iterates newline-separated `key=value` entries in an AnyTLS settings frame.
fn for_each_setting<'a>(payload: &'a [u8], mut f: impl FnMut(&'a str, &'a str)) {
    let Ok(text) = std::str::from_utf8(payload) else {
        return;
    };
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if let Some((k, v)) = line.split_once('=') {
            f(k.trim(), v.trim());
        }
    }
}

/// Parses `v=<N>` from a `cmdServerSettings` payload.
pub(crate) fn parse_server_version(payload: &[u8]) -> Option<u8> {
    let mut version = None;
    for_each_setting(payload, |k, v| {
        if k == "v" {
            version = v.parse::<u8>().ok();
        }
    });
    version
}

/// Parsed client `cmdSettings` fields used by the AnyTLS server session.
#[cfg(feature = "server")]
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ClientSettings<'a> {
    pub(crate) version: u8,
    pub(crate) padding_md5: Option<&'a str>,
}

/// Parses `v` and `padding-md5` from a client `cmdSettings` payload.
#[cfg(feature = "server")]
pub(crate) fn parse_client_settings(payload: &[u8]) -> ClientSettings<'_> {
    let mut out = ClientSettings::default();
    for_each_setting(payload, |k, v| match k {
        "v" => {
            if let Ok(ver) = v.parse::<u8>() {
                out.version = ver;
            }
        }
        "padding-md5" => out.padding_md5 = Some(v),
        _ => {}
    });
    out
}

/// Encodes the initial UoT v2 stream preamble (`sp.v2.udp-over-tcp.arpa:0`
/// SOCKS5 target followed by `uot.Request { IsConnect: false, Destination }`).
///
/// Note: `uot.Request` uses standard SOCKS5 `ATYP` (`0x01`/`0x03`/`0x04`),
/// whereas subsequent EIM datagram headers use `uot.AddrParser`
/// (`0x00=IPv4`, `0x01=IPv6`, `0x02=Fqdn`).
pub(crate) fn encode_uot_v2_stream_open(initial_target: &ConnectTarget) -> Result<Vec<u8>, String> {
    let magic = ConnectTarget {
        host: UOT_V2_MAGIC_HOST.into(),
        port: 0,
    };
    let mut out = Vec::with_capacity(64);
    magic.push_socks_address(&mut out)?;
    // `uot.Request`: `IsConnect = false` (1 byte `0x00`) + SOCKS5 `Destination`.
    out.push(0x00);
    initial_target.push_socks_address(&mut out)?;
    Ok(out)
}

/// Appends one EIM (`IsConnect = false`) UoT v2 datagram frame onto `out`:
/// `[atyp: 0x00|0x01|0x02][addr][port: u16 BE][length: u16 BE][payload]`.
pub(crate) fn append_uot_datagram(
    out: &mut Vec<u8>,
    target: &ConnectTarget,
    payload: &[u8],
) -> Result<(), String> {
    if payload.len() > u16::MAX as usize {
        return Err(format!(
            "AnyTLS UDP payload of {} bytes exceeds 65535-byte UoT frame limit",
            payload.len()
        ));
    }
    if target.has_ipv6_scope() {
        return Err("scoped IPv6 targets cannot be encoded for a remote proxy".into());
    }
    if let Some(ip) = target.ip() {
        match ip {
            IpAddr::V4(v4) => {
                out.reserve(1 + 4 + 2 + 2 + payload.len());
                out.push(0x00);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.reserve(1 + 16 + 2 + 2 + payload.len());
                out.extend_from_slice(&[0x01]);
                out.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let host = target.host.as_bytes();
        if host.is_empty() {
            return Err("AnyTLS UDP target host is empty".into());
        }
        if host.len() > u8::MAX as usize {
            return Err(format!("target host is too long: {}", target.host));
        }
        out.reserve(1 + 1 + host.len() + 2 + 2 + payload.len());
        out.push(0x02);
        out.push(host.len() as u8);
        out.extend_from_slice(host);
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

#[derive(Default)]
struct UotDatagramCodec;

impl FramedDatagramCodec for UotDatagramCodec {
    type Item = (ConnectTarget, Vec<u8>);
    const PROTOCOL_LABEL: &'static str = "AnyTLS UoT";

    fn decode(&mut self, buf: &mut BytesMut) -> io::Result<DecodeStep<(ConnectTarget, Vec<u8>)>> {
        let Some(&family) = buf.first() else {
            return Ok(DecodeStep::NeedMore);
        };
        let addr_port_len = match family {
            0x00 => 1 + 4 + 2,
            0x01 => 1 + 16 + 2,
            0x02 => {
                if buf.len() < 2 {
                    return Ok(DecodeStep::NeedMore);
                }
                let domain_len = usize::from(buf[1]);
                if domain_len == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "AnyTLS UoT domain address has zero length",
                    ));
                }
                1 + 1 + domain_len + 2
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported AnyTLS UoT address family {other:#x}"),
                ));
            }
        };
        if buf.len() < addr_port_len + 2 {
            return Ok(DecodeStep::NeedMore);
        }
        let target = match family {
            0x00 => {
                let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
                let port = u16::from_be_bytes([buf[5], buf[6]]);
                ConnectTarget::from_ipv4(ip, port)
            }
            0x01 => {
                let mut octets = [0_u8; 16];
                octets.copy_from_slice(&buf[1..17]);
                let port = u16::from_be_bytes([buf[17], buf[18]]);
                ConnectTarget {
                    host: TargetHost::from_ipv6(Ipv6Addr::from(octets)),
                    port,
                }
            }
            0x02 => {
                let len = usize::from(buf[1]);
                let host = wire_host(&buf[2..2 + len])
                    .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
                let port = u16::from_be_bytes([buf[2 + len], buf[2 + len + 1]]);
                ConnectTarget { host, port }
            }
            _ => unreachable!(),
        };
        let payload_len = usize::from(u16::from_be_bytes([
            buf[addr_port_len],
            buf[addr_port_len + 1],
        ]));
        let total = addr_port_len + 2 + payload_len;
        if buf.len() < total {
            return Ok(DecodeStep::NeedMore);
        }
        let payload = buf[addr_port_len + 2..total].to_vec();
        buf.advance(total);
        Ok(DecodeStep::Frame((target, payload)))
    }
}

#[derive(Default)]
pub(crate) struct UotDatagramReader {
    inner: FramedDatagramReader<UotDatagramCodec>,
}

impl UotDatagramReader {
    pub(crate) async fn read_frame<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        io: &mut R,
    ) -> io::Result<Option<(ConnectTarget, Vec<u8>)>> {
        self.inner.next_frame(io).await
    }
}

/// Appends one connect-mode (`IsConnect = true`) UoT v2 datagram frame:
/// `[length: u16 BE][payload]`.
#[cfg(feature = "server")]
pub(crate) fn append_uot_connect_datagram(out: &mut Vec<u8>, payload: &[u8]) -> Result<(), String> {
    if payload.len() > u16::MAX as usize {
        return Err(format!(
            "AnyTLS UDP payload of {} bytes exceeds 65535-byte UoT frame limit",
            payload.len()
        ));
    }
    out.reserve(2 + payload.len());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

#[cfg(feature = "server")]
#[derive(Default)]
struct UotConnectDatagramCodec;

#[cfg(feature = "server")]
impl FramedDatagramCodec for UotConnectDatagramCodec {
    type Item = Vec<u8>;
    const PROTOCOL_LABEL: &'static str = "AnyTLS UoT connect";

    fn decode(&mut self, buf: &mut BytesMut) -> io::Result<DecodeStep<Vec<u8>>> {
        if buf.len() < 2 {
            return Ok(DecodeStep::NeedMore);
        }
        let payload_len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
        let total = 2 + payload_len;
        if buf.len() < total {
            return Ok(DecodeStep::NeedMore);
        }
        let payload = buf[2..total].to_vec();
        buf.advance(total);
        Ok(DecodeStep::Frame(payload))
    }
}

/// Reader for connect-mode (`IsConnect = true`) UoT v2 streams where every
/// datagram is `[length: u16 BE][payload]` addressed to the stream's initial
/// request destination.
#[cfg(feature = "server")]
#[derive(Default)]
pub(crate) struct UotConnectDatagramReader {
    inner: FramedDatagramReader<UotConnectDatagramCodec>,
}

#[cfg(feature = "server")]
impl UotConnectDatagramReader {
    pub(crate) async fn read_frame<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        io: &mut R,
    ) -> io::Result<Option<Vec<u8>>> {
        self.inner.next_frame(io).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_packet_matches_sha256_and_big_endian_padding_wire_layout() {
        let hash = password_sha256("abc");
        // NIST FIPS 180-4 SHA-256("abc")
        assert_eq!(
            hash,
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad
            ]
        );
        let pkt = encode_auth_packet(&hash, 30);
        assert_eq!(pkt.len(), 32 + 2 + 30);
        assert_eq!(&pkt[..32], &hash);
        assert_eq!(&pkt[32..34], &30_u16.to_be_bytes());
        assert!(pkt[34..].iter().all(|&b| b == 0));
    }

    #[test]
    fn client_settings_supports_default_override_and_omission() {
        let default_bytes = encode_client_settings(None, "deadbeef");
        assert_eq!(
            std::str::from_utf8(&default_bytes).unwrap(),
            format!("v=2\nclient={DEFAULT_CLIENT_METADATA}\npadding-md5=deadbeef")
        );

        let omitted = encode_client_settings(Some(""), "deadbeef");
        assert_eq!(
            std::str::from_utf8(&omitted).unwrap(),
            "v=2\npadding-md5=deadbeef"
        );

        let custom = encode_client_settings(Some("custom/1.0"), "deadbeef");
        assert_eq!(
            std::str::from_utf8(&custom).unwrap(),
            "v=2\nclient=custom/1.0\npadding-md5=deadbeef"
        );
        assert_eq!(parse_server_version(b"v=2\nother=1"), Some(2));
        assert!(validate_client_metadata("bad\nline").is_err());
    }

    #[tokio::test]
    async fn uot_v2_preamble_and_eim_datagrams_match_sagernet_wire_format() {
        let first = ConnectTarget {
            host: "8.8.8.8".into(),
            port: 53,
        };
        let open = encode_uot_v2_stream_open(&first).unwrap();
        let expected_magic = b"\x03\x17sp.v2.udp-over-tcp.arpa\x00\x00";
        assert_eq!(&open[..expected_magic.len()], expected_magic);
        // IsConnect=0x00 + SOCKS5 IPv4 8.8.8.8:53
        assert_eq!(
            &open[expected_magic.len()..],
            &[0x00, 0x01, 8, 8, 8, 8, 0, 53]
        );

        let mut wire = Vec::new();
        let targets = [
            (
                ConnectTarget {
                    host: "1.1.1.1".into(),
                    port: 53,
                },
                b"v4-dns".as_slice(),
                &[0x00, 1, 1, 1, 1, 0, 53, 0, 6][..],
            ),
            (
                ConnectTarget {
                    host: "2001:4860:4860::8888".into(),
                    port: 853,
                },
                b"v6".as_slice(),
                &[
                    0x01, 0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88,
                    0x03, 0x55, 0, 2,
                ][..],
            ),
            (
                ConnectTarget {
                    host: "dns.google".into(),
                    port: 443,
                },
                b"fqdn".as_slice(),
                &[
                    0x02, 10, b'd', b'n', b's', b'.', b'g', b'o', b'o', b'g', b'l', b'e', 0x01,
                    0xbb, 0, 4,
                ][..],
            ),
        ];

        for (target, payload, expected_prefix) in &targets {
            let start = wire.len();
            append_uot_datagram(&mut wire, target, payload).unwrap();
            assert_eq!(
                &wire[start..start + expected_prefix.len()],
                *expected_prefix
            );
        }

        let mut cursor = &wire[..];
        let mut reader = UotDatagramReader::default();
        for (expected_target, expected_payload, _) in &targets {
            let (got_target, got_payload) = reader.read_frame(&mut cursor).await.unwrap().unwrap();
            assert_eq!(&got_target, expected_target);
            assert_eq!(got_payload.as_slice(), *expected_payload);
        }
        assert!(reader.read_frame(&mut cursor).await.unwrap().is_none());
    }
}
