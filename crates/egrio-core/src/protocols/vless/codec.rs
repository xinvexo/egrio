//! VLESS v0 wire vocabulary: request header, minimal Protobuf `Addons`,
//! port-first VLESS address encoding, and [`VlessStream`] which lazily strips
//! the server's `[version, addons_len, addons]` response header on first read.
//!
//! Wire reference: XTLS/Xray-core `proxy/vless/encoding/encoding.go`:
//! - Request: `[version=0x00][uuid:16][addons_len:1][addons][cmd:1]` followed
//!   when `cmd != 0x03 (Mux)` by `[port:u16 BE][atyp:1][addr]`.
//! - Address types: `0x01 = IPv4 (4B)`, `0x02 = Domain (u8 len + UTF-8)`,
//!   `0x03 = IPv6 (16B)` (distinct from SOCKS5's `0x03`/`0x04`).
//! - Response: `[version=0x00][addons_len:1][addons]` before payload bytes.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::target::{check_host, wire_host, ConnectTarget, TargetHost};

/// VLESS protocol version 0.
pub(crate) const VLESS_VERSION: u8 = 0x00;

/// VLESS request commands.
pub(crate) const CMD_TCP: u8 = 0x01;
#[cfg_attr(not(feature = "server"), allow(dead_code))]
pub(crate) const CMD_UDP: u8 = 0x02;
pub(crate) const CMD_MUX: u8 = 0x03;

/// VLESS address type tags (note: NOT SOCKS5 values).
pub(crate) const ATYP_IPV4: u8 = 0x01;
pub(crate) const ATYP_DOMAIN: u8 = 0x02;
pub(crate) const ATYP_IPV6: u8 = 0x03;

/// Canonical wire flow identifier for XTLS Vision.
pub(crate) const VISION_FLOW: &str = "xtls-rprx-vision";
/// Clash compatibility alias that maps to [`VISION_FLOW`] on the wire.
pub(crate) const VISION_FLOW_UDP443: &str = "xtls-rprx-vision-udp443";

/// Encodes VLESS Protobuf `Addons { string Flow = 1; }` without a Protobuf
/// runtime dependency. Returns an empty buffer when `flow` is `None` or empty.
pub(crate) fn encode_addons(flow: Option<&str>) -> Result<Vec<u8>, String> {
    let Some(flow) = flow.filter(|value| !value.is_empty()) else {
        return Ok(Vec::new());
    };
    let bytes = flow.as_bytes();
    let mut out = Vec::with_capacity(2 + bytes.len());
    // Field 1, wire type 2 (length-delimited): (1 << 3) | 2 = 0x0a.
    out.push(0x0a);
    encode_varint(bytes.len() as u64, &mut out);
    out.extend_from_slice(bytes);
    if out.len() > u8::MAX as usize {
        return Err(format!(
            "VLESS addons exceed 255 bytes ({} bytes)",
            out.len()
        ));
    }
    Ok(out)
}

fn encode_varint(mut value: u64, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

#[cfg(any(feature = "server", test))]
fn decode_varint(bytes: &[u8], pos: &mut usize) -> Result<u64, String> {
    let mut value = 0_u64;
    let mut shift = 0_u32;
    loop {
        let Some(&byte) = bytes.get(*pos) else {
            return Err("truncated VLESS addons varint".into());
        };
        *pos += 1;
        if shift == 63 && byte > 1 {
            return Err("VLESS addons varint overflows u64".into());
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
        if shift > 63 {
            return Err("VLESS addons varint is too long".into());
        }
    }
}

/// Decodes VLESS Protobuf `Addons { string Flow = 1; bytes Seed = 2; }`,
/// returning `Flow` when non-empty and skipping unknown fields cleanly.
#[cfg(any(feature = "server", test))]
pub(crate) fn decode_addons(bytes: &[u8]) -> Result<Option<String>, String> {
    let mut pos = 0;
    let mut flow = None;
    while pos < bytes.len() {
        let tag = decode_varint(bytes, &mut pos)?;
        let field_number = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        if field_number == 0 {
            return Err("VLESS addons protobuf contains field number 0".into());
        }
        match wire_type {
            0 => {
                let _ = decode_varint(bytes, &mut pos)?;
            }
            1 => {
                if bytes.len() - pos < 8 {
                    return Err("truncated 64-bit field in VLESS addons".into());
                }
                pos += 8;
            }
            2 => {
                let len = usize::try_from(decode_varint(bytes, &mut pos)?)
                    .map_err(|_| "VLESS addons field length overflows usize".to_string())?;
                if bytes.len() - pos < len {
                    return Err("truncated length-delimited field in VLESS addons".into());
                }
                let slice = &bytes[pos..pos + len];
                pos += len;
                if field_number == 1 {
                    let parsed = std::str::from_utf8(slice)
                        .map_err(|_| "VLESS addons flow is not valid UTF-8".to_string())?;
                    if !parsed.is_empty() {
                        flow = Some(parsed.to_owned());
                    }
                }
            }
            5 => {
                if bytes.len() - pos < 4 {
                    return Err("truncated 32-bit field in VLESS addons".into());
                }
                pos += 4;
            }
            other => {
                return Err(format!(
                    "unsupported VLESS addons protobuf wire type {other}"
                ));
            }
        }
    }
    Ok(flow)
}

/// Appends `[port: u16 BE][atyp: u8][addr]` in VLESS / Xray Mux order.
/// Refuses scoped IPv6 literals and domain names containing control or
/// whitespace characters.
pub(crate) fn encode_vless_address(
    target: &ConnectTarget,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if target.has_ipv6_scope() {
        return Err("scoped IPv6 targets cannot be encoded for a remote proxy".into());
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    if let Some(ip) = target.ip() {
        match ip {
            std::net::IpAddr::V4(v4) => {
                out.push(ATYP_IPV4);
                out.extend_from_slice(&v4.octets());
            }
            std::net::IpAddr::V6(v6) => {
                out.push(ATYP_IPV6);
                out.extend_from_slice(&v6.octets());
            }
        }
    } else {
        if target.host.is_empty() {
            return Err("VLESS target host is empty".into());
        }
        check_host(&target.host)?;
        let bytes = target.host.as_bytes();
        if bytes.len() > u8::MAX as usize {
            return Err(format!("target host is too long: {}", target.host));
        }
        out.push(ATYP_DOMAIN);
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    Ok(())
}

/// Decodes `[port: u16 BE][atyp: u8][addr]` from the front of `packet`,
/// returning the parsed target and total bytes consumed.
pub(crate) fn parse_vless_address(packet: &[u8]) -> Result<(ConnectTarget, usize), String> {
    if packet.len() < 3 {
        return Err(format!(
            "VLESS address is truncated ({} bytes)",
            packet.len()
        ));
    }
    let port = u16::from_be_bytes([packet[0], packet[1]]);
    let atyp = packet[2];
    let rest = &packet[3..];
    match atyp {
        ATYP_IPV4 => {
            if rest.len() < 4 {
                return Err(format!(
                    "truncated VLESS IPv4 address ({} bytes)",
                    rest.len()
                ));
            }
            let host = TargetHost::from_ipv4(Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]));
            Ok((ConnectTarget { host, port }, 3 + 4))
        }
        ATYP_DOMAIN => {
            let Some((&len, body)) = rest.split_first() else {
                return Err("VLESS domain address is missing length".into());
            };
            let len = len as usize;
            if len == 0 {
                return Err("VLESS domain address has zero length".into());
            }
            if body.len() < len {
                return Err(format!(
                    "truncated VLESS domain address (need {len}, have {})",
                    body.len()
                ));
            }
            let host = wire_host(&body[..len])?;
            Ok((ConnectTarget { host, port }, 3 + 1 + len))
        }
        ATYP_IPV6 => {
            if rest.len() < 16 {
                return Err(format!(
                    "truncated VLESS IPv6 address ({} bytes)",
                    rest.len()
                ));
            }
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&rest[..16]);
            let host = TargetHost::from_ipv6(Ipv6Addr::from(octets));
            Ok((ConnectTarget { host, port }, 3 + 16))
        }
        other => Err(format!("unsupported VLESS address type {other}")),
    }
}

/// Encodes a VLESS v0 request header. `target` is required for `CMD_TCP` /
/// `CMD_UDP` and omitted on the wire for `CMD_MUX`.
pub(crate) fn encode_request_header(
    uuid: &[u8; 16],
    addons: &[u8],
    command: u8,
    target: Option<&ConnectTarget>,
) -> Result<Vec<u8>, String> {
    if addons.len() > u8::MAX as usize {
        return Err(format!(
            "VLESS addons exceed 255 bytes ({} bytes)",
            addons.len()
        ));
    }
    let mut header = Vec::with_capacity(1 + 16 + 1 + addons.len() + 1 + 24);
    header.push(VLESS_VERSION);
    header.extend_from_slice(uuid);
    header.push(addons.len() as u8);
    header.extend_from_slice(addons);
    header.push(command);
    if command != CMD_MUX {
        let target = target.ok_or("VLESS non-mux request requires a target")?;
        encode_vless_address(target, &mut header)?;
    }
    Ok(header)
}

/// Client-side VLESS v0 byte stream that lazily consumes the server's
/// `[version=0x00][addons_len][addons]` response header on the first
/// `poll_read`. Consuming it lazily avoids deadlocking with servers that
/// defer sending the VLESS response header until the target writes its first
/// bytes (or that expect client payload first).
pub(crate) struct VlessStream<S> {
    inner: S,
    response: ResponseState,
}

enum ResponseState {
    Header { buf: [u8; 2], read: usize },
    Addons { remaining: usize },
    Ready,
}

impl<S> VlessStream<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self {
            inner,
            response: ResponseState::Header {
                buf: [0; 2],
                read: 0,
            },
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VlessStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.response {
                ResponseState::Ready => {
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
                ResponseState::Header { buf: hdr, read } => {
                    while *read < 2 {
                        let mut rb = ReadBuf::new(&mut hdr[*read..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Ready(Ok(())) => {
                                let got = rb.filled().len();
                                if got == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "EOF before VLESS response header",
                                    )));
                                }
                                *read += got;
                            }
                        }
                    }
                    if hdr[0] != VLESS_VERSION {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unexpected VLESS response version {}", hdr[0]),
                        )));
                    }
                    let addons_len = hdr[1] as usize;
                    this.response = if addons_len == 0 {
                        ResponseState::Ready
                    } else {
                        ResponseState::Addons {
                            remaining: addons_len,
                        }
                    };
                }
                ResponseState::Addons { remaining } => {
                    let mut discard = [0_u8; 256];
                    while *remaining > 0 {
                        let want = (*remaining).min(discard.len());
                        let mut rb = ReadBuf::new(&mut discard[..want]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Ready(Ok(())) => {
                                let got = rb.filled().len();
                                if got == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated VLESS response addons",
                                    )));
                                }
                                *remaining -= got;
                            }
                        }
                    }
                    this.response = ResponseState::Ready;
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VlessStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Parsed post-UUID VLESS v0 client request header.
#[cfg(any(feature = "server", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VlessClientRequest {
    pub(crate) flow: Option<String>,
    pub(crate) command: u8,
    pub(crate) target: Option<ConnectTarget>,
}

/// Reads the fixed 17-byte VLESS v0 client prefix `[version=0x00][uuid:16]` so
/// unauthenticated peers cost one bounded read before user-table lookup.
#[cfg(any(feature = "server", test))]
pub(crate) async fn read_client_auth<R: AsyncRead + Unpin + ?Sized>(
    io: &mut R,
) -> Result<[u8; 16], String> {
    use tokio::io::AsyncReadExt as _;
    let mut prefix = [0_u8; 17];
    io.read_exact(&mut prefix)
        .await
        .map_err(|error| format!("failed to read VLESS request prefix: {error}"))?;
    if prefix[0] != VLESS_VERSION {
        return Err(format!("unsupported VLESS request version {}", prefix[0]));
    }
    let mut uuid = [0_u8; 16];
    uuid.copy_from_slice(&prefix[1..17]);
    Ok(uuid)
}

/// Reads `[addons_len:1][addons][command:1]` and (when `command != CMD_MUX`)
/// `[port:2][atyp:1][addr]` from a VLESS v0 client stream without reading a
/// single payload byte past the header.
#[cfg(any(feature = "server", test))]
pub(crate) async fn read_client_request<R: AsyncRead + Unpin + ?Sized>(
    io: &mut R,
) -> Result<VlessClientRequest, String> {
    use tokio::io::AsyncReadExt as _;
    let mut addons_len_buf = [0_u8; 1];
    io.read_exact(&mut addons_len_buf)
        .await
        .map_err(|error| format!("failed to read VLESS addons length: {error}"))?;
    let addons_len = addons_len_buf[0] as usize;
    let flow = if addons_len > 0 {
        let mut addons_buf = [0_u8; 255];
        io.read_exact(&mut addons_buf[..addons_len])
            .await
            .map_err(|error| format!("failed to read VLESS addons: {error}"))?;
        decode_addons(&addons_buf[..addons_len])?
    } else {
        None
    };

    let mut cmd_buf = [0_u8; 1];
    io.read_exact(&mut cmd_buf)
        .await
        .map_err(|error| format!("failed to read VLESS command: {error}"))?;
    let command = cmd_buf[0];
    match command {
        CMD_MUX => Ok(VlessClientRequest {
            flow,
            command,
            target: None,
        }),
        CMD_TCP | CMD_UDP => {
            let mut head = [0_u8; 3];
            io.read_exact(&mut head)
                .await
                .map_err(|error| format!("failed to read VLESS target header: {error}"))?;
            let port = u16::from_be_bytes([head[0], head[1]]);
            let host = match head[2] {
                ATYP_IPV4 => {
                    let mut octets = [0_u8; 4];
                    io.read_exact(&mut octets)
                        .await
                        .map_err(|error| format!("failed to read VLESS IPv4 target: {error}"))?;
                    TargetHost::from_ipv4(Ipv4Addr::from(octets))
                }
                ATYP_DOMAIN => {
                    let mut len_buf = [0_u8; 1];
                    io.read_exact(&mut len_buf)
                        .await
                        .map_err(|error| format!("failed to read VLESS domain length: {error}"))?;
                    let len = len_buf[0] as usize;
                    if len == 0 {
                        return Err("VLESS domain address has zero length".into());
                    }
                    let mut domain = [0_u8; 255];
                    io.read_exact(&mut domain[..len])
                        .await
                        .map_err(|error| format!("failed to read VLESS domain target: {error}"))?;
                    wire_host(&domain[..len])?
                }
                ATYP_IPV6 => {
                    let mut octets = [0_u8; 16];
                    io.read_exact(&mut octets)
                        .await
                        .map_err(|error| format!("failed to read VLESS IPv6 target: {error}"))?;
                    TargetHost::from_ipv6(Ipv6Addr::from(octets))
                }
                other => return Err(format!("unsupported VLESS address type {other}")),
            };
            Ok(VlessClientRequest {
                flow,
                command,
                target: Some(ConnectTarget { host, port }),
            })
        }
        other => Err(format!("unsupported VLESS command {other}")),
    }
}

/// Server-side VLESS v0 byte stream that lazily coalesces `[version=0x00, 0x00]`
/// (empty response addons) onto the first downlink `poll_write` — or onto
/// `poll_shutdown` when the upstream closes cleanly after 0 downlink bytes.
#[cfg(any(feature = "server", test))]
pub(crate) struct VlessServerStream<S> {
    inner: S,
    header_written: usize,
    shutdown_flushed: bool,
}

#[cfg(any(feature = "server", test))]
const SERVER_RESPONSE_HEADER: [u8; 2] = [VLESS_VERSION, 0x00];

#[cfg(any(feature = "server", test))]
impl<S> VlessServerStream<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self {
            inner,
            header_written: 0,
            shutdown_flushed: false,
        }
    }
}

#[cfg(any(feature = "server", test))]
impl<S: AsyncRead + Unpin> AsyncRead for VlessServerStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

#[cfg(any(feature = "server", test))]
impl<S: AsyncWrite + Unpin> AsyncWrite for VlessServerStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        while this.header_written < SERVER_RESPONSE_HEADER.len() {
            let rem_hdr = &SERVER_RESPONSE_HEADER[this.header_written..];
            let rem_len = rem_hdr.len();
            let take = buf.len().min(16 * 1024);
            let mut combined = Vec::with_capacity(rem_len + take);
            combined.extend_from_slice(rem_hdr);
            combined.extend_from_slice(&buf[..take]);
            match Pin::new(&mut this.inner).poll_write(cx, &combined) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VLESS stream closed before response header completed",
                    )));
                }
                Poll::Ready(Ok(written)) if written < rem_len => {
                    this.header_written += written;
                }
                Poll::Ready(Ok(written)) if written == rem_len => {
                    this.header_written = SERVER_RESPONSE_HEADER.len();
                    break;
                }
                Poll::Ready(Ok(written)) => {
                    this.header_written = SERVER_RESPONSE_HEADER.len();
                    return Poll::Ready(Ok(written - rem_len));
                }
            }
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.header_written < SERVER_RESPONSE_HEADER.len() {
            let rem_hdr = &SERVER_RESPONSE_HEADER[this.header_written..];
            match Pin::new(&mut this.inner).poll_write(cx, rem_hdr) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VLESS stream closed before response header completed",
                    )));
                }
                Poll::Ready(Ok(written)) => this.header_written += written,
            }
        }
        if !this.shutdown_flushed {
            match Pin::new(&mut this.inner).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => this.shutdown_flushed = true,
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Standard VLESS `CMD_UDP (0x02)` frame encoder: `[len: u16 BE][payload]`.
#[cfg(feature = "server")]
pub(crate) fn append_vless_udp_frame(out: &mut Vec<u8>, payload: &[u8]) -> Result<(), String> {
    let len = u16::try_from(payload.len())
        .map_err(|_| format!("vless udp payload {} exceeds 65535 bytes", payload.len()))?;
    out.reserve(2 + payload.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

/// Deframes `[len: u16 BE][payload]` chunks for standard VLESS `CMD_UDP (0x02)`
/// over [`FramedDatagramReader`](crate::protocols::framed_udp::FramedDatagramReader).
#[cfg(feature = "server")]
#[derive(Default)]
pub(crate) struct VlessUdpCodec;

#[cfg(feature = "server")]
impl crate::protocols::framed_udp::FramedDatagramCodec for VlessUdpCodec {
    type Item = Vec<u8>;
    const PROTOCOL_LABEL: &'static str = "VLESS UDP";

    fn decode(
        &mut self,
        buf: &mut bytes::BytesMut,
    ) -> io::Result<crate::protocols::framed_udp::DecodeStep<Vec<u8>>> {
        use crate::protocols::framed_udp::DecodeStep;
        use bytes::Buf as _;

        if buf.len() < 2 {
            return Ok(DecodeStep::NeedMore);
        }
        let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        let frame_len = 2 + len;
        if buf.len() < frame_len {
            return Ok(DecodeStep::NeedMore);
        }
        let payload = buf[2..frame_len].to_vec();
        buf.advance(frame_len);
        Ok(DecodeStep::Frame(payload))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[test]
    fn encodes_and_parses_vless_addresses_port_first() {
        for (target, expected_atyp) in [
            (
                ConnectTarget {
                    host: "198.51.100.42".into(),
                    port: 443,
                },
                ATYP_IPV4,
            ),
            (
                ConnectTarget {
                    host: "example.com".into(),
                    port: 8443,
                },
                ATYP_DOMAIN,
            ),
            (
                ConnectTarget {
                    host: "2001:db8::1".into(),
                    port: 53,
                },
                ATYP_IPV6,
            ),
        ] {
            let mut wire = Vec::new();
            encode_vless_address(&target, &mut wire).expect("encode");
            assert_eq!(&wire[..2], &target.port.to_be_bytes());
            assert_eq!(wire[2], expected_atyp);
            let (parsed, consumed) = parse_vless_address(&wire).expect("parse");
            assert_eq!(parsed, target);
            assert_eq!(consumed, wire.len());
        }
    }

    #[test]
    fn rejects_scoped_ipv6_and_invalid_domain_hosts() {
        let mut out = Vec::new();
        let scoped = ConnectTarget {
            host: "fe80::1%en0".into(),
            port: 443,
        };
        assert!(encode_vless_address(&scoped, &mut out)
            .unwrap_err()
            .contains("scoped IPv6"));

        let empty = ConnectTarget {
            host: String::new().into(),
            port: 80,
        };
        assert!(encode_vless_address(&empty, &mut out).is_err());

        let ctrl = ConnectTarget {
            host: "bad\r\nhost".into(),
            port: 80,
        };
        assert!(encode_vless_address(&ctrl, &mut out)
            .unwrap_err()
            .contains("control or whitespace"));

        // Zero-length domain on wire is refused at parse time.
        let zero_domain = [0x01, 0xbb, ATYP_DOMAIN, 0x00];
        assert!(parse_vless_address(&zero_domain)
            .unwrap_err()
            .contains("zero length"));
    }

    #[test]
    fn encodes_addons_protobuf_and_request_headers() {
        assert!(encode_addons(None).unwrap().is_empty());
        assert!(encode_addons(Some("")).unwrap().is_empty());
        let vision = encode_addons(Some(VISION_FLOW)).unwrap();
        assert_eq!(vision[0], 0x0a);
        assert_eq!(vision[1] as usize, VISION_FLOW.len());
        assert_eq!(&vision[2..], VISION_FLOW.as_bytes());

        let uuid = [0x11_u8; 16];
        let target = ConnectTarget {
            host: "1.1.1.1".into(),
            port: 443,
        };
        let tcp = encode_request_header(&uuid, &vision, CMD_TCP, Some(&target)).unwrap();
        assert_eq!(tcp[0], VLESS_VERSION);
        assert_eq!(&tcp[1..17], &uuid);
        assert_eq!(tcp[17] as usize, vision.len());
        assert_eq!(&tcp[18..18 + vision.len()], &vision);
        let cmd_pos = 18 + vision.len();
        assert_eq!(tcp[cmd_pos], CMD_TCP);
        assert_eq!(&tcp[cmd_pos + 1..cmd_pos + 3], &443_u16.to_be_bytes());
        assert_eq!(tcp[cmd_pos + 3], ATYP_IPV4);
        assert_eq!(&tcp[cmd_pos + 4..], &[1, 1, 1, 1]);

        let mux = encode_request_header(&uuid, &[], CMD_MUX, None).unwrap();
        assert_eq!(mux.len(), 1 + 16 + 1 + 1);
        assert_eq!(mux[18], CMD_MUX);
    }

    #[tokio::test]
    async fn vless_stream_strips_fragmented_response_header_and_addons() {
        let (client_io, mut server_io) = duplex(1024);
        let mut stream = VlessStream::new(client_io);

        let writer = tokio::spawn(async move {
            // Drip version, addons_len=3, 3 addon bytes, then payload byte-by-byte.
            let bytes: &[u8] = &[0x00, 0x03, 0xaa, 0xbb, 0xcc, b'o', b'k', b'!'];
            for byte in bytes {
                server_io.write_all(&[*byte]).await.unwrap();
                tokio::task::yield_now().await;
            }
            server_io.shutdown().await.unwrap();
        });

        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        writer.await.unwrap();
        assert_eq!(received, b"ok!");
    }

    #[tokio::test]
    async fn vless_stream_rejects_bad_version_and_truncated_headers() {
        // Non-zero version -> InvalidData.
        let (client_io, mut server_io) = duplex(64);
        server_io.write_all(&[0x01, 0x00]).await.unwrap();
        let mut stream = VlessStream::new(client_io);
        let mut buf = [0_u8; 8];
        let error = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);

        // 1 byte then EOF -> UnexpectedEof.
        let (client_io, mut server_io) = duplex(64);
        server_io.write_all(&[0x00]).await.unwrap();
        drop(server_io);
        let mut stream = VlessStream::new(client_io);
        let error = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);

        // Truncated addons -> UnexpectedEof.
        let (client_io, mut server_io) = duplex(64);
        server_io
            .write_all(&[0x00, 0x04, 0x01, 0x02])
            .await
            .unwrap();
        drop(server_io);
        let mut stream = VlessStream::new(client_io);
        let error = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);

        // 0 bytes then close (server rejected UUID or dial failed) -> UnexpectedEof.
        let (client_io, server_io) = duplex(64);
        drop(server_io);
        let mut stream = VlessStream::new(client_io);
        let error = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);

        // Clean 0-byte `VlessServerStream::shutdown` emits `[0x00, 0x00]` -> clean EOF.
        let (client_io, server_io) = duplex(64);
        let mut server = VlessServerStream::new(server_io);
        server.shutdown().await.unwrap();
        let mut stream = VlessStream::new(client_io);
        assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn server_decodes_addons_request_headers_and_roundtrips_response_stream() {
        assert_eq!(decode_addons(&[]).unwrap(), None);
        let encoded_vision = encode_addons(Some(VISION_FLOW)).unwrap();
        assert_eq!(
            decode_addons(&encoded_vision).unwrap().as_deref(),
            Some(VISION_FLOW)
        );
        // Unknown protobuf field 2 (bytes Seed) alongside field 1 is skipped cleanly.
        let mut with_seed = encoded_vision.clone();
        with_seed.extend_from_slice(&[0x12, 0x03, 0xde, 0xad, 0xbe]);
        assert_eq!(
            decode_addons(&with_seed).unwrap().as_deref(),
            Some(VISION_FLOW)
        );

        let uuid = [0x42_u8; 16];
        for (cmd, target) in [
            (
                CMD_TCP,
                Some(ConnectTarget {
                    host: "example.com".into(),
                    port: 443,
                }),
            ),
            (
                CMD_UDP,
                Some(ConnectTarget {
                    host: "2001:db8::53".into(),
                    port: 53,
                }),
            ),
            (CMD_MUX, None),
        ] {
            let mut wire = encode_request_header(&uuid, &with_seed, cmd, target.as_ref()).unwrap();
            wire.extend_from_slice(b"early-payload");
            let mut cursor = &wire[..];
            let parsed_uuid = read_client_auth(&mut cursor).await.unwrap();
            assert_eq!(parsed_uuid, uuid);
            let req = read_client_request(&mut cursor).await.unwrap();
            assert_eq!(req.flow.as_deref(), Some(VISION_FLOW));
            assert_eq!(req.command, cmd);
            assert_eq!(req.target, target);
            assert_eq!(cursor, b"early-payload");
        }

        let (client_raw, server_raw) = duplex(128);
        let mut client = VlessStream::new(client_raw);
        let mut server = VlessServerStream::new(server_raw);
        server.write_all(b"server-first-reply").await.unwrap();
        server.write_all(b"-tail").await.unwrap();
        server.shutdown().await.unwrap();
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"server-first-reply-tail");
    }
}
