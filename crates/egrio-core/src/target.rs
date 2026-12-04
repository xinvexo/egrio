use std::borrow::{Borrow, Cow};
use std::fmt::{self, Write as _};
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::ops::Deref;
use std::sync::Arc;

const INLINE_HOST_CAP: usize = 22;

/// Compact host identifier (24 bytes on 64-bit, matching `size_of::<String>()`):
/// stores IPv4 literals, compact IPv6 literals, and short domain names up to 22
/// bytes inline on the stack with zero heap allocations, and uses `Arc<str>` for
/// longer hosts so cloning a `ConnectTarget` never allocates on the heap.
#[derive(Clone)]
pub(crate) struct TargetHost(HostRepr);

#[derive(Clone)]
enum HostRepr {
    Inline {
        len: u8,
        bytes: [u8; INLINE_HOST_CAP],
    },
    Heap(Arc<str>),
}

impl Default for TargetHost {
    fn default() -> Self {
        Self::empty()
    }
}

impl TargetHost {
    pub(crate) const fn empty() -> Self {
        Self(HostRepr::Inline {
            len: 0,
            bytes: [0; INLINE_HOST_CAP],
        })
    }

    pub(crate) fn from_str_slice(s: &str) -> Self {
        let raw = s.as_bytes();
        if raw.len() <= INLINE_HOST_CAP {
            let mut bytes = [0_u8; INLINE_HOST_CAP];
            bytes[..raw.len()].copy_from_slice(raw);
            Self(HostRepr::Inline {
                len: raw.len() as u8,
                bytes,
            })
        } else {
            Self(HostRepr::Heap(Arc::from(s)))
        }
    }

    pub(crate) fn from_ipv4(ip: Ipv4Addr) -> Self {
        let mut bytes = [0_u8; INLINE_HOST_CAP];
        let mut len = 0;
        for (idx, mut val) in ip.octets().into_iter().enumerate() {
            if idx > 0 {
                bytes[len] = b'.';
                len += 1;
            }
            if val >= 100 {
                bytes[len] = b'0' + (val / 100);
                len += 1;
                val %= 100;
                bytes[len] = b'0' + (val / 10);
                len += 1;
                bytes[len] = b'0' + (val % 10);
                len += 1;
            } else if val >= 10 {
                bytes[len] = b'0' + (val / 10);
                len += 1;
                bytes[len] = b'0' + (val % 10);
                len += 1;
            } else {
                bytes[len] = b'0' + val;
                len += 1;
            }
        }
        Self(HostRepr::Inline {
            len: len as u8,
            bytes,
        })
    }

    pub(crate) fn from_ipv6(ip: Ipv6Addr) -> Self {
        let mut stack = StackFmt::<48>::new();
        let _ = write!(&mut stack, "{ip}");
        Self::from_str_slice(stack.as_str())
    }

    pub(crate) fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::from_ipv4(v4),
            IpAddr::V6(v6) => Self::from_ipv6(v6),
        }
    }

    pub(crate) fn from_socket_addr_host(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(v4) => Self::from_ipv4(*v4.ip()),
            SocketAddr::V6(v6) if v6.scope_id() != 0 => {
                let mut stack = StackFmt::<64>::new();
                let _ = write!(&mut stack, "{}%{}", v6.ip(), v6.scope_id());
                Self::from_str_slice(stack.as_str())
            }
            SocketAddr::V6(v6) => Self::from_ipv6(*v6.ip()),
        }
    }

    #[inline]
    pub(crate) fn as_str(&self) -> &str {
        match &self.0 {
            HostRepr::Inline { len, bytes } => {
                std::str::from_utf8(&bytes[..usize::from(*len)]).expect("TargetHost UTF-8")
            }
            HostRepr::Heap(arc) => arc,
        }
    }
}

struct StackFmt<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackFmt<N> {
    const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len]).expect("StackFmt UTF-8")
    }
}

impl<const N: usize> fmt::Write for StackFmt<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let raw = s.as_bytes();
        if self.len + raw.len() > N {
            return Err(fmt::Error);
        }
        self.buf[self.len..self.len + raw.len()].copy_from_slice(raw);
        self.len += raw.len();
        Ok(())
    }
}

impl Deref for TargetHost {
    type Target = str;

    #[inline]
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for TargetHost {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for TargetHost {
    #[inline]
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq for TargetHost {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for TargetHost {}

impl PartialEq<str> for TargetHost {
    #[inline]
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for TargetHost {
    #[inline]
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<String> for TargetHost {
    #[inline]
    fn eq(&self, other: &String) -> bool {
        self.as_str() == other.as_str()
    }
}

impl PartialEq<TargetHost> for str {
    #[inline]
    fn eq(&self, other: &TargetHost) -> bool {
        self == other.as_str()
    }
}

impl PartialEq<TargetHost> for &str {
    #[inline]
    fn eq(&self, other: &TargetHost) -> bool {
        *self == other.as_str()
    }
}

impl PartialEq<TargetHost> for String {
    #[inline]
    fn eq(&self, other: &TargetHost) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Hash for TargetHost {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl fmt::Display for TargetHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for TargetHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl From<&str> for TargetHost {
    #[inline]
    fn from(value: &str) -> Self {
        Self::from_str_slice(value)
    }
}

impl From<String> for TargetHost {
    #[inline]
    fn from(value: String) -> Self {
        Self::from_str_slice(&value)
    }
}

impl From<&String> for TargetHost {
    #[inline]
    fn from(value: &String) -> Self {
        Self::from_str_slice(value.as_str())
    }
}

impl From<Arc<str>> for TargetHost {
    #[inline]
    fn from(value: Arc<str>) -> Self {
        if value.len() <= INLINE_HOST_CAP {
            Self::from_str_slice(&value)
        } else {
            Self(HostRepr::Heap(value))
        }
    }
}

impl From<Cow<'_, str>> for TargetHost {
    #[inline]
    fn from(value: Cow<'_, str>) -> Self {
        Self::from_str_slice(&value)
    }
}

impl From<IpAddr> for TargetHost {
    #[inline]
    fn from(ip: IpAddr) -> Self {
        Self::from_ip(ip)
    }
}

impl From<Ipv4Addr> for TargetHost {
    #[inline]
    fn from(ip: Ipv4Addr) -> Self {
        Self::from_ipv4(ip)
    }
}

impl From<Ipv6Addr> for TargetHost {
    #[inline]
    fn from(ip: Ipv6Addr) -> Self {
        Self::from_ipv6(ip)
    }
}

impl From<TargetHost> for String {
    fn from(host: TargetHost) -> Self {
        host.as_str().to_owned()
    }
}

impl From<TargetHost> for Arc<str> {
    fn from(host: TargetHost) -> Self {
        match host.0 {
            HostRepr::Inline { len, bytes } => {
                let s = std::str::from_utf8(&bytes[..usize::from(len)]).expect("TargetHost UTF-8");
                Arc::from(s)
            }
            HostRepr::Heap(arc) => arc,
        }
    }
}

struct IpLiteral<'a> {
    address: IpAddr,
    zone: Option<&'a str>,
}

/// Zone qualifiers are local IPv6 metadata, never part of a DNS name. Keep
/// their presence even before validating or resolving the zone itself.
fn parse_ip_literal(host: &str) -> Option<IpLiteral<'_>> {
    if let Ok(address) = host.parse() {
        return Some(IpLiteral {
            address,
            zone: None,
        });
    }
    let (address, zone) = host.split_once('%')?;
    Some(IpLiteral {
        address: IpAddr::V6(address.parse().ok()?),
        zone: Some(zone),
    })
}

/// Parses numeric IP authorities without dropping an IPv6 interface scope.
pub(crate) fn literal_socket_addr(host: &str, port: u16) -> Option<SocketAddr> {
    let literal = parse_ip_literal(host)?;
    match (literal.address, literal.zone) {
        (IpAddr::V6(ip), Some(scope)) => Some(SocketAddr::V6(SocketAddrV6::new(
            ip,
            port,
            0,
            scope.parse().ok()?,
        ))),
        (ip, None) => Some(SocketAddr::new(ip, port)),
        _ => None,
    }
}

/// `host:port`, with an IPv6 literal (scoped or not) in brackets.
pub(crate) fn authority(host: &str, port: u16) -> String {
    if matches!(
        parse_ip_literal(host),
        Some(IpLiteral {
            address: IpAddr::V6(_),
            ..
        })
    ) {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ConnectTarget {
    pub(crate) host: TargetHost,
    pub(crate) port: u16,
}

impl ConnectTarget {
    #[inline]
    pub(crate) fn from_ip(ip: IpAddr, port: u16) -> Self {
        Self {
            host: TargetHost::from_ip(ip),
            port,
        }
    }

    #[inline]
    pub(crate) fn from_ipv4(ip: Ipv4Addr, port: u16) -> Self {
        Self {
            host: TargetHost::from_ipv4(ip),
            port,
        }
    }

    #[inline]
    pub(crate) fn from_socket_addr(addr: SocketAddr) -> Self {
        Self {
            host: TargetHost::from_socket_addr_host(addr),
            port: addr.port(),
        }
    }

    pub(crate) fn ip(&self) -> Option<IpAddr> {
        parse_ip_literal(&self.host).map(|literal| literal.address)
    }

    pub(crate) fn has_ipv6_scope(&self) -> bool {
        parse_ip_literal(&self.host).is_some_and(|literal| literal.zone.is_some())
    }

    pub(crate) fn host_for_route(&self) -> Option<String> {
        self.ip().is_none().then(|| self.host.to_string())
    }

    pub(crate) fn authority(&self) -> String {
        authority(&self.host, self.port)
    }

    /// Encodes the target as a SOCKS address (`[type][addr][port]`): the
    /// address vocabulary Shadowsocks and Trojan share on the wire, written
    /// once. A literal IP encodes as its family;
    /// a domain encodes verbatim so the proxy resolves it (no DNS leak).
    pub(crate) fn socks_address(&self) -> Result<Vec<u8>, String> {
        let mut address = Vec::with_capacity(1 + 16 + 2);
        self.push_socks_address(&mut address)?;
        Ok(address)
    }

    /// Appends the SOCKS address encoding of `self` to `address` without an
    /// intermediate allocation.
    pub(crate) fn push_socks_address(&self, address: &mut Vec<u8>) -> Result<(), String> {
        let literal = parse_ip_literal(&self.host);
        // RFC 4007 zones are node-local; SOCKS5/Trojan have no zone field.
        if literal
            .as_ref()
            .is_some_and(|literal| literal.zone.is_some())
        {
            return Err("scoped IPv6 targets cannot be encoded for a remote proxy".into());
        }
        if let Some(IpLiteral { address: ip, .. }) = literal {
            match ip {
                IpAddr::V4(ip) => {
                    address.push(0x01);
                    address.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    address.push(0x04);
                    address.extend_from_slice(&ip.octets());
                }
            }
        } else {
            let host = self.host.as_bytes();
            if host.len() > u8::MAX as usize {
                return Err(format!("target host is too long: {}", self.host));
            }
            address.push(0x03);
            address.push(host.len() as u8);
            address.extend_from_slice(host);
        }
        address.extend_from_slice(&self.port.to_be_bytes());
        Ok(())
    }
}

/// The host name a peer wrote on the wire, as text. Names are not held to
/// hostname or IDNA rules here (`dns/wire.rs` takes underscores and UTF-8
/// labels), but no name holds a control or whitespace character, and what a
/// name is written into later is delimited by exactly those: the request line
/// of an HTTP proxy's CONNECT, a line of the log.
pub(crate) fn wire_host(bytes: &[u8]) -> Result<TargetHost, String> {
    let host = std::str::from_utf8(bytes).map_err(|error| error.to_string())?;
    check_host(host)?;
    Ok(TargetHost::from_str_slice(host))
}

pub(crate) fn check_host(host: &str) -> Result<(), String> {
    if host
        .chars()
        .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(format!(
            "target host {host:?} holds a control or whitespace character"
        ));
    }
    Ok(())
}

fn parse_connect_port(port: &str) -> Result<u16, String> {
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("invalid CONNECT target port '{port}'"));
    }
    port.parse::<u16>()
        .map_err(|error| format!("invalid CONNECT target port '{port}': {error}"))
}

pub(crate) fn parse_connect_authority(authority: &str) -> Result<ConnectTarget, String> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after_bracket) = rest
            .split_once(']')
            .ok_or_else(|| format!("unclosed '[' in CONNECT target: {authority}"))?;
        if host.is_empty() {
            return Err(format!("CONNECT target host is empty: {authority}"));
        }
        if host.contains('[') {
            return Err(format!("invalid '[' in CONNECT target: {authority}"));
        }
        check_host(host)?;
        if after_bracket.is_empty() {
            return Err(format!("CONNECT target is missing port: {authority}"));
        }
        let port_str = after_bracket
            .strip_prefix(':')
            .ok_or_else(|| format!("invalid CONNECT target after ']': {authority}"))?;
        let port = parse_connect_port(port_str)?;
        let target_host = match host.split_once('%') {
            None => {
                let ip = host
                    .parse::<Ipv6Addr>()
                    .map_err(|_| format!("invalid bracketed IPv6 target in {authority}"))?;
                TargetHost::from_ipv6(ip)
            }
            Some((ip_str, zone)) => {
                if zone.is_empty() || zone.contains('%') {
                    return Err(format!("invalid IPv6 zone in CONNECT target: {authority}"));
                }
                let ip = ip_str
                    .parse::<Ipv6Addr>()
                    .map_err(|_| format!("invalid bracketed IPv6 target in {authority}"))?;
                let mut stack = StackFmt::<64>::new();
                if write!(&mut stack, "{ip}%{zone}").is_ok() {
                    TargetHost::from_str_slice(stack.as_str())
                } else {
                    TargetHost::from_str_slice(&format!("{ip}%{zone}"))
                }
            }
        };
        return Ok(ConnectTarget {
            host: target_host,
            port,
        });
    }

    let (host, port_str) = authority
        .rsplit_once(':')
        .ok_or_else(|| format!("CONNECT target is missing port: {authority}"))?;
    if host.is_empty() {
        return Err(format!("CONNECT target host is empty: {authority}"));
    }
    check_host(host)?;
    if host.contains(['[', ']']) || port_str.contains(['[', ']']) {
        return Err(format!(
            "mismatched brackets in CONNECT target: {authority}"
        ));
    }
    if host.contains(':') {
        return Err(format!(
            "unbracketed IPv6 or extra ':' in CONNECT target: {authority}"
        ));
    }
    let port = parse_connect_port(port_str)?;
    let target_host = match host.parse::<Ipv4Addr>() {
        Ok(ip) => TargetHost::from_ipv4(ip),
        Err(_) => TargetHost::from_str_slice(host),
    };
    Ok(ConnectTarget {
        host: target_host,
        port,
    })
}

/// Decodes a SOCKS address from the front of `packet`, returning the target
/// and how many bytes it consumed (so a caller can find the payload that
/// follows). The dual of [`ConnectTarget::socks_address`]; both the
/// Shadowsocks acceptor's request header and its UDP packets carry this.
pub(crate) fn parse_socks_address(packet: &[u8]) -> Result<(ConnectTarget, usize), String> {
    let Some((&address_type, rest)) = packet.split_first() else {
        return Err("SOCKS address packet is empty".into());
    };
    match address_type {
        0x01 => {
            if rest.len() < 6 {
                return Err(format!("invalid IPv4 SOCKS address length {}", rest.len()));
            }
            Ok((
                ConnectTarget::from_ipv4(
                    Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]),
                    u16::from_be_bytes([rest[4], rest[5]]),
                ),
                1 + 4 + 2,
            ))
        }
        0x03 => {
            let Some((&length, rest)) = rest.split_first() else {
                return Err("domain SOCKS address is missing length".into());
            };
            let length = length as usize;
            if length == 0 {
                return Err("domain SOCKS address has zero length".into());
            }
            if rest.len() < length + 2 {
                return Err(format!(
                    "invalid domain SOCKS address length {}",
                    rest.len()
                ));
            }
            let host = wire_host(&rest[..length])?;
            Ok((
                ConnectTarget {
                    host,
                    port: u16::from_be_bytes([rest[length], rest[length + 1]]),
                },
                1 + 1 + length + 2,
            ))
        }
        0x04 => {
            if rest.len() < 18 {
                return Err(format!("invalid IPv6 SOCKS address length {}", rest.len()));
            }
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&rest[..16]);
            Ok((
                ConnectTarget {
                    host: TargetHost::from_ipv6(Ipv6Addr::from(octets)),
                    port: u16::from_be_bytes([rest[16], rest[17]]),
                },
                1 + 16 + 2,
            ))
        }
        unsupported => Err(format!("unsupported SOCKS address type {unsupported}")),
    }
}

/// Maximum wire length of one SOCKS5 address (`ATYP + domain_len + 255 + port`).
#[cfg(any(test, feature = "server"))]
const MAX_SOCKS_ADDRESS_LEN: usize = 1 + 1 + u8::MAX as usize + 2;

/// Reads one SOCKS5 target address (`0x01` IPv4, `0x03` Domain, `0x04` IPv6)
/// from `io` without reading past the trailing 2-byte big-endian port, then
/// validates it through [`parse_socks_address`].
#[cfg(feature = "server")]
pub(crate) async fn read_socks_address<R: tokio::io::AsyncRead + Unpin + ?Sized>(
    io: &mut R,
) -> Result<ConnectTarget, String> {
    use tokio::io::AsyncReadExt as _;
    let mut address_type = [0_u8; 1];
    io.read_exact(&mut address_type)
        .await
        .map_err(|error| error.to_string())?;
    read_socks_address_body(io, address_type[0])
        .await
        .map_err(|error| error.to_string())
}

/// Decodes a SOCKS5 target address whose leading `ATYP` byte was already read.
#[cfg(any(test, feature = "server"))]
pub(crate) async fn read_socks_address_body<R: tokio::io::AsyncRead + Unpin + ?Sized>(
    io: &mut R,
    address_type: u8,
) -> std::io::Result<ConnectTarget> {
    use std::io;
    use tokio::io::AsyncReadExt as _;

    async fn read_more<R: tokio::io::AsyncRead + Unpin + ?Sized>(
        io: &mut R,
        buffer: &mut Vec<u8>,
        count: usize,
    ) -> io::Result<()> {
        let start = buffer.len();
        buffer.resize(start + count, 0);
        io.read_exact(&mut buffer[start..]).await.map(|_| ())
    }

    let mut buffer = Vec::with_capacity(MAX_SOCKS_ADDRESS_LEN);
    buffer.push(address_type);
    match address_type {
        0x01 => read_more(io, &mut buffer, 4 + 2).await?,
        0x04 => read_more(io, &mut buffer, 16 + 2).await?,
        0x03 => {
            let mut length = [0_u8; 1];
            io.read_exact(&mut length).await?;
            buffer.push(length[0]);
            read_more(io, &mut buffer, usize::from(length[0]) + 2).await?;
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported SOCKS address type {other}"),
            ))
        }
    }
    let (target, _consumed) = parse_socks_address(&buffer)
        .map_err(|message| io::Error::new(io::ErrorKind::InvalidData, message))?;
    Ok(target)
}

#[cfg(test)]
mod tests {
    #[test]
    fn scoped_ipv6_remains_numeric_and_preserves_authority() {
        let target = super::ConnectTarget {
            host: "fe80::1234%7".into(),
            port: 4242,
        };
        assert!(target.ip().unwrap().is_ipv6());
        assert!(target.host_for_route().is_none());
        assert_eq!(target.authority(), "[fe80::1234%7]:4242");
        assert_eq!(
            super::literal_socket_addr(&target.host, target.port).unwrap(),
            "[fe80::1234%7]:4242"
                .parse::<std::net::SocketAddr>()
                .unwrap()
        );
    }

    #[test]
    fn named_ipv6_zone_remains_ip_metadata_not_a_domain() {
        let target = super::ConnectTarget {
            host: "fe80::1234%en0".into(),
            port: 4242,
        };
        assert_eq!(target.ip(), Some("fe80::1234".parse().unwrap()));
        assert!(target.host_for_route().is_none());
        assert!(target.has_ipv6_scope());
        assert_eq!(target.authority(), "[fe80::1234%en0]:4242");
        // Numeric socket construction is distinct from preserving zone metadata.
        assert!(super::literal_socket_addr(&target.host, target.port).is_none());
    }

    #[test]
    fn connect_authority_preserves_named_numeric_and_default_zones() {
        for zone in ["en0", "7", "0"] {
            let authority = format!("[fe80::1234%{zone}]:4242");
            let target = super::parse_connect_authority(&authority).unwrap();
            assert_eq!(target.host, format!("fe80::1234%{zone}"));
            assert_eq!(target.authority(), authority);
            assert!(target.has_ipv6_scope());
            assert!(target.host_for_route().is_none());
        }
    }

    #[test]
    fn remote_proxy_encoding_cannot_drop_or_reinterpret_an_ipv6_zone() {
        for host in [
            "fe80::1234%en0",
            "fe80::1234%7",
            "fe80::1234%0",
            "fe80::1234%",
        ] {
            let target = super::ConnectTarget {
                host: host.into(),
                port: 4242,
            };
            assert!(target.socks_address().unwrap_err().contains("scoped IPv6"));
            assert!(target.host_for_route().is_none());
        }
        let plain = super::ConnectTarget {
            host: "2001:db8::1".into(),
            port: 443,
        };
        assert!(!plain.has_ipv6_scope());
        assert_eq!(plain.socks_address().unwrap()[0], 0x04);
        let domain = super::ConnectTarget {
            host: "example.com".into(),
            port: 443,
        };
        assert!(!domain.has_ipv6_scope());
        assert_eq!(domain.socks_address().unwrap()[0], 0x03);
    }

    use super::*;

    #[test]
    fn parses_domain_connect_authority() {
        let target = parse_connect_authority("example.com:443").expect("valid target");

        assert_eq!(target.host, "example.com");
        assert_eq!(target.port, 443);
        assert_eq!(target.ip(), None);
    }

    #[test]
    fn parses_ipv4_connect_authority() {
        let target = parse_connect_authority("127.0.0.1:8080").expect("valid target");

        assert_eq!(target.host, "127.0.0.1");
        assert_eq!(target.port, 8080);
        assert_eq!(target.ip(), Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }

    /// A domain on the wire is a length and that many bytes, so it can carry
    /// the line break that ends an HTTP proxy's CONNECT request line and
    /// begins a header of the sender's choosing. Names are otherwise taken as
    /// written: underscores and UTF-8 labels are names.
    #[test]
    fn a_host_on_the_wire_holds_no_control_or_whitespace_character() {
        let socks = |host: &str| {
            let mut packet = vec![0x03, host.len() as u8];
            packet.extend_from_slice(host.as_bytes());
            packet.extend_from_slice(&443_u16.to_be_bytes());
            parse_socks_address(&packet).map(|(target, _)| target)
        };
        let connect = |host: &str| parse_connect_authority(&format!("{host}:443"));
        for host in [
            "a.test\r\nProxy-Authorization: x",
            "a.test\n",
            "a b.test",
            "a\tb.test",
            "a.test\0",
            "a.test\u{7f}",
            "a\u{a0}b.test",
            "a\u{2028}b.test",
        ] {
            for parsed in [socks(host), connect(host)] {
                let error = parsed.expect_err(host);
                assert!(error.contains("control or whitespace"), "{host:?}: {error}");
            }
        }
        for host in ["example.com", "_service._tcp.test", "例子.test"] {
            assert_eq!(socks(host).unwrap().host, host);
            assert_eq!(connect(host).unwrap().host, host);
        }
    }

    #[test]
    fn rejects_a_zero_length_domain_socks_address() {
        // ATYP=domain (0x03), length 0, then a port: an empty host must fail
        // here at parse time, not slip through as "" to fail later at
        // route/dial. Every protocol that shares this vocabulary (Shadowsocks,
        // Trojan) inherits the guard.
        let packet = [0x03, 0x00, 0x01, 0xbb];
        let error =
            parse_socks_address(&packet).expect_err("a zero-length domain must be rejected");
        assert!(error.contains("zero length"), "got: {error}");
    }

    #[test]
    fn target_host_keeps_pointer_sized_footprint_and_inline_ip_formatting() {
        assert_eq!(
            std::mem::size_of::<super::TargetHost>(),
            std::mem::size_of::<String>()
        );
        let v4 = ConnectTarget::from_ipv4(Ipv4Addr::new(192, 168, 1, 254), 443);
        assert!(matches!(v4.host.0, super::HostRepr::Inline { .. }));
        assert_eq!(v4.host, "192.168.1.254");
        assert_eq!(v4.authority(), "192.168.1.254:443");

        let v6_short = ConnectTarget::from_ip("2001:4860:4860::8888".parse().unwrap(), 53);
        assert!(matches!(v6_short.host.0, super::HostRepr::Inline { .. }));
        assert_eq!(v6_short.authority(), "[2001:4860:4860::8888]:53");

        let long_domain = ConnectTarget::from((
            "sub.very-long-hostname-beyond-inline-limit.example.com",
            8443,
        ));
        assert!(matches!(long_domain.host.0, super::HostRepr::Heap(_)));
        assert_eq!(
            long_domain.host,
            "sub.very-long-hostname-beyond-inline-limit.example.com"
        );
    }

    #[test]
    fn rejects_empty_mismatched_bracketed_non_ipv6_and_unbracketed_ipv6_authorities() {
        for malformed in [
            "[]:443",
            "[:443",
            "[::1:443",
            "::1]:443",
            "[[::1]]:443",
            "[::1]extra:443",
            "[::1]:443:80",
            "[::1]",
            "[fe80::1%]:443",
            "[fe80::1%en0%1]:443",
            "[example.com]:443",
            "[127.0.0.1]:443",
            "example[1].com:443",
            "example.com]:443",
            "::1:443",
            "2001:db8::1:443",
            "example.com:80:443",
            ":443",
            "example.com:",
            "example.com:+443",
        ] {
            assert!(
                parse_connect_authority(malformed).is_err(),
                "must reject malformed authority {malformed:?}"
            );
        }

        let canonical_v6 = parse_connect_authority("[2001:0db8:0:0::1]:0443").unwrap();
        assert_eq!(canonical_v6.host, "2001:db8::1");
        assert_eq!(canonical_v6.port, 443);
        assert_eq!(canonical_v6.authority(), "[2001:db8::1]:443");
    }
}

impl<H: Into<TargetHost>> From<(H, u16)> for ConnectTarget {
    fn from((host, port): (H, u16)) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }
}
