//! RFC 1928 §7 UDP relay datagram framing shared by the SOCKS5 connector and
//! acceptor: `[RSV=0x00, RSV=0x00, FRAG=0x00][ATYP, ADDR, PORT][DATA]`.

use std::io;
use std::net::{IpAddr, SocketAddr};

use crate::outbound::{DatagramError, PumpTo};
use crate::target::{parse_connect_authority, parse_socks_address, ConnectTarget};

/// Maximum wire length of `[RSV, RSV, FRAG][ATYP, ADDR, PORT]`:
/// `3 + 1 + 1 + 255 + 2 = 262` bytes.
pub(super) const MAX_SOCKS5_UDP_HEADER: usize = 3 + 1 + 1 + 255 + 2;

/// Encodes the RFC 1928 §7 UDP header for `endpoint` into `out` on the stack,
/// returning the encoded header length without heap allocation.
pub(super) fn encode_socks5_udp_header(
    out: &mut [u8; MAX_SOCKS5_UDP_HEADER],
    endpoint: &ConnectTarget,
) -> Result<usize, String> {
    if endpoint.has_ipv6_scope() {
        return Err("scoped IPv6 targets cannot be encoded for a remote proxy".into());
    }
    out[..3].copy_from_slice(&[0x00, 0x00, 0x00]);
    let pos = match endpoint.ip() {
        Some(IpAddr::V4(ip)) => {
            out[3] = 0x01;
            out[4..8].copy_from_slice(&ip.octets());
            8
        }
        Some(IpAddr::V6(ip)) => {
            out[3] = 0x04;
            out[4..20].copy_from_slice(&ip.octets());
            20
        }
        None => {
            let host = endpoint.host.as_bytes();
            if host.is_empty() {
                return Err("SOCKS5 UDP target host is empty".into());
            }
            if host.len() > u8::MAX as usize {
                return Err(format!("target host is too long: {}", endpoint.host));
            }
            out[3] = 0x03;
            out[4] = host.len() as u8;
            out[5..5 + host.len()].copy_from_slice(host);
            5 + host.len()
        }
    };
    out[pos..pos + 2].copy_from_slice(&endpoint.port.to_be_bytes());
    Ok(pos + 2)
}

/// Encodes the RFC 1928 §7 UDP header for a packet-pump destination `to`
/// into `out` on the stack without heap allocation.
pub(super) fn encode_pump_udp_header(
    out: &mut [u8; MAX_SOCKS5_UDP_HEADER],
    to: &PumpTo,
) -> io::Result<usize> {
    match to {
        PumpTo::Addr(SocketAddr::V4(remote)) => {
            out[..4].copy_from_slice(&[0x00, 0x00, 0x00, 0x01]);
            out[4..8].copy_from_slice(&remote.ip().octets());
            out[8..10].copy_from_slice(&remote.port().to_be_bytes());
            Ok(10)
        }
        PumpTo::Addr(SocketAddr::V6(remote)) if remote.scope_id() == 0 => {
            out[..4].copy_from_slice(&[0x00, 0x00, 0x00, 0x04]);
            out[4..20].copy_from_slice(&remote.ip().octets());
            out[20..22].copy_from_slice(&remote.port().to_be_bytes());
            Ok(22)
        }
        PumpTo::Addr(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "scoped IPv6 targets cannot be encoded for a remote proxy",
        )),
        PumpTo::Name(authority) => {
            let target = parse_connect_authority(authority).map_err(io::Error::other)?;
            encode_socks5_udp_header(out, &target).map_err(io::Error::other)
        }
    }
}

/// Seals one unfragmented SOCKS5 UDP relay datagram carrying `payload` for or
/// from `endpoint` in a single allocation.
pub(super) fn seal_socks5_udp(
    endpoint: &ConnectTarget,
    payload: &[u8],
) -> Result<Vec<u8>, DatagramError> {
    let mut header = [0_u8; MAX_SOCKS5_UDP_HEADER];
    let hdr_len = encode_socks5_udp_header(&mut header, endpoint)?;
    let mut datagram = Vec::with_capacity(hdr_len + payload.len());
    datagram.extend_from_slice(&header[..hdr_len]);
    datagram.extend_from_slice(payload);
    Ok(datagram)
}

/// Splits one unfragmented SOCKS5 UDP relay datagram into its header endpoint
/// and payload. Returns `None` for truncated, non-zero `RSV`, fragmented
/// (`FRAG != 0`), or malformed address headers so callers skip them as lost
/// UDP packets per RFC 1928 §7.
pub(super) fn open_socks5_udp(datagram: &[u8]) -> Option<(ConnectTarget, Vec<u8>)> {
    if datagram.len() < 4 || datagram[..3] != [0x00, 0x00, 0x00] {
        return None;
    }
    let (endpoint, consumed) = parse_socks_address(&datagram[3..]).ok()?;
    let payload = datagram.get(3 + consumed..)?;
    Some((endpoint, payload.to_vec()))
}
