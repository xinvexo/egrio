//! Single-entry validation and parsing of [`WireGuardNodeOptions`] into
//! strongly-typed cryptographic keys, tunnel addresses, MTU, keepalive, and
//! in-tunnel DNS servers.

use std::fmt::Display;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;

use super::crypto::{ct_eq, scrub, StaticKey};
use crate::profile::WireGuardNodeOptions;
use crate::protocols::tunnel::stack::{Addresses, MIN_IPV6_TUNNEL_MTU, MIN_TUNNEL_MTU};
use crate::protocols::tunnel::{parse_dns_addr, push_dns};

/// Default WireGuard tunnel MTU (`88 × 16` bytes, so a full packet takes no
/// padding). WireGuard adds 32 bytes to a packet, a 16-byte header and a
/// 16-byte tag, UDP 8 and IP 20 or 40: the datagram is at most 1468 bytes
/// over IPv4 and 1488 over IPv6, and fits 1500-byte Ethernet and 1492-byte
/// PPPoE unfragmented.
pub(crate) const DEFAULT_MTU: usize = 1408;
/// The largest `mtu` a node may configure: a jumbo frame's.
const MAX_MTU: usize = 9000;

const DEFAULT_FALLBACK_V4_DNS: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const DEFAULT_FALLBACK_V6_DNS: Ipv6Addr = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);

pub(crate) struct ZeroizingPsk([u8; 32]);

impl ZeroizingPsk {
    pub(super) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for ZeroizingPsk {
    fn drop(&mut self) {
        scrub(&mut self.0);
    }
}

/// Validated WireGuard node options independent of endpoint `server`/`port`.
pub(crate) struct ParsedOptions {
    pub(crate) addresses: Addresses,
    pub(crate) client_static: Arc<StaticKey>,
    pub(crate) peer_public: [u8; 32],
    pub(crate) psk: ZeroizingPsk,
    pub(crate) reserved: [u8; 3],
    pub(crate) mtu: usize,
    pub(crate) keepalive: Option<Duration>,
    pub(crate) dns: Vec<SocketAddr>,
}

impl std::fmt::Debug for ParsedOptions {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ParsedOptions")
            .field("addresses", &self.addresses)
            .field("mtu", &self.mtu)
            .field("keepalive", &self.keepalive)
            .field("dns", &self.dns)
            .finish_non_exhaustive()
    }
}

/// Complete validated WireGuard node configuration.
pub(crate) struct ParsedConfig {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) options: ParsedOptions,
}

/// Decodes Base64 in the forms keys are passed around in: the standard or
/// the URL-safe alphabet, padded or not.
fn decode_base64(raw: &str) -> Option<Vec<u8>> {
    [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
        .iter()
        .find_map(|alphabet| alphabet.decode(raw).ok())
}

/// Decodes a 4-character Base64 string into a 3-byte WireGuard `reserved` header.
pub fn parse_wireguard_reserved_base64(raw: &str) -> Result<[u8; 3], String> {
    decode_base64(raw.trim())
        .ok_or("WireGuard reserved must be a 3-byte array [a, b, c] or Base64")?
        .try_into()
        .map_err(|_| "WireGuard reserved Base64 must decode to exactly 3 bytes".to_string())
}

/// Decodes a Base64 32-byte key.
pub(crate) fn decode_key_32(raw: &str, label: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("WireGuard {label} is required"));
    }
    let decoded =
        decode_base64(trimmed).ok_or_else(|| format!("invalid Base64 in WireGuard {label}"))?;
    decoded.as_slice().try_into().map_err(|_| {
        format!(
            "WireGuard {label} must decode to 32 bytes (got {})",
            decoded.len()
        )
    })
}

/// The tunnel's address of one family, as the node gives it: alone, or with
/// the prefix length an interface address is written with. The length is
/// checked and not kept: the tunnel carries what the node's policy sends it,
/// whatever the destination.
fn parse_interface_addr<A>(raw: &str, family: &str, widest: u8) -> Result<A, String>
where
    A: FromStr + Display + Copy + Into<IpAddr>,
{
    let (address, prefix) = match raw.split_once('/') {
        Some((address, prefix)) => (address.trim(), Some(prefix.trim())),
        None => (raw, None),
    };
    if let Some(prefix) = prefix {
        let bits = prefix
            .parse::<u8>()
            .map_err(|_| format!("invalid WireGuard {family} prefix length in '{raw}'"))?;
        if bits > widest {
            return Err(format!(
                "WireGuard {family} prefix length /{bits} exceeds /{widest} in '{raw}'"
            ));
        }
    }
    let address = address
        .parse::<A>()
        .map_err(|_| format!("invalid WireGuard {family} address '{raw}'"))?;
    let ip: IpAddr = address.into();
    if ip.is_unspecified() || ip.is_multicast() {
        return Err(format!(
            "WireGuard tunnel {family} address '{address}' cannot be unspecified or multicast"
        ));
    }
    Ok(address)
}

/// An option the node may leave out or leave empty.
fn given(option: &Option<String>) -> Option<&str> {
    option.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

impl ParsedOptions {
    pub(crate) fn parse(options: &WireGuardNodeOptions) -> Result<Self, String> {
        let ipv4 = given(&options.ip)
            .map(|raw| parse_interface_addr::<Ipv4Addr>(raw, "IPv4", 32))
            .transpose()?;
        let ipv6 = given(&options.ipv6)
            .map(|raw| parse_interface_addr::<Ipv6Addr>(raw, "IPv6", 128))
            .transpose()?;
        if ipv4.is_none() && ipv6.is_none() {
            return Err("WireGuard node requires a tunnel address (`ip` or `ipv6`)".into());
        }
        let addresses = Addresses { ipv4, ipv6 };

        let priv_raw = decode_key_32(&options.private_key, "`private-key`")?;
        let client_static = Arc::new(StaticKey::from_bytes(priv_raw)?);

        let peer_public = decode_key_32(&options.public_key, "`public-key`")?;
        if ct_eq(&peer_public, &[0_u8; 32]) || client_static.dh(&peer_public).is_none() {
            return Err("invalid WireGuard `public-key` (low-order X25519 point)".into());
        }
        if ct_eq(&peer_public, client_static.public_bytes()) {
            return Err(
                "WireGuard `public-key` equals the client's own `private-key` public key".into(),
            );
        }

        let psk = match given(&options.pre_shared_key) {
            Some(raw) => ZeroizingPsk(decode_key_32(raw, "`pre-shared-key`")?),
            None => ZeroizingPsk([0_u8; 32]),
        };

        let min_mtu = if ipv6.is_some() {
            MIN_IPV6_TUNNEL_MTU
        } else {
            MIN_TUNNEL_MTU
        };
        let mtu = match options.mtu {
            Some(raw) => {
                let val = usize::from(raw);
                if !(min_mtu..=MAX_MTU).contains(&val) {
                    return Err(format!(
                        "WireGuard `mtu` {val} must be between {min_mtu} and {MAX_MTU}"
                    ));
                }
                val
            }
            None => DEFAULT_MTU,
        };

        let keepalive = options
            .keepalive
            .filter(|&secs| secs > 0)
            .map(|secs| Duration::from_secs(u64::from(secs)));

        let mut parsed_dns = Vec::new();
        for item in &options.dns {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }
            let addr = parse_dns_addr(trimmed)
                .ok_or_else(|| format!("invalid WireGuard tunnel DNS server '{trimmed}'"))?;
            push_dns(&mut parsed_dns, addr);
        }

        let dns = match options.remote_dns_resolve {
            Some(false) => Vec::new(),
            Some(true) if parsed_dns.is_empty() => {
                let mut defaults = Vec::new();
                if ipv4.is_some() {
                    defaults.push(SocketAddr::new(IpAddr::V4(DEFAULT_FALLBACK_V4_DNS), 53));
                }
                if ipv6.is_some() {
                    defaults.push(SocketAddr::new(IpAddr::V6(DEFAULT_FALLBACK_V6_DNS), 53));
                }
                defaults
            }
            _ => {
                if !parsed_dns.is_empty()
                    && !parsed_dns
                        .iter()
                        .any(|addr| addresses.local_for(addr.ip()).is_some())
                {
                    return Err(
                        "WireGuard `dns` contains no server matching the tunnel's address family"
                            .into(),
                    );
                }
                parsed_dns
            }
        };

        Ok(Self {
            addresses,
            client_static,
            peer_public,
            psk,
            reserved: options.reserved.unwrap_or([0, 0, 0]),
            mtu,
            keepalive,
            dns,
        })
    }
}

impl ParsedConfig {
    pub(crate) fn parse(
        host: &str,
        port: u16,
        options: &WireGuardNodeOptions,
    ) -> Result<Self, String> {
        let host = host.trim();
        if host.is_empty() {
            return Err("WireGuard `server` cannot be empty".into());
        }
        if port == 0 {
            return Err("WireGuard `port` cannot be 0".into());
        }
        Ok(Self {
            host: host.to_owned(),
            port,
            options: ParsedOptions::parse(options)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::STANDARD as B64;

    use super::*;

    fn valid_options() -> WireGuardNodeOptions {
        let (priv_raw, _) = StaticKey::generate_for_test();
        let (_, peer) = StaticKey::generate_for_test();
        WireGuardNodeOptions {
            ip: Some("172.16.0.2/32".into()),
            ipv6: Some("2606:4700:110::2/128".into()),
            private_key: B64.encode(priv_raw),
            public_key: B64.encode(peer.public_bytes()),
            ..Default::default()
        }
    }

    #[test]
    fn options_validate_cidr_suffixes_keys_mtu_and_tunnel_dns() {
        let mut opts = valid_options();
        let parsed = ParsedOptions::parse(&opts).expect("valid dual-stack config");
        assert_eq!(parsed.addresses.ipv4, Some(Ipv4Addr::new(172, 16, 0, 2)));
        assert_eq!(parsed.mtu, DEFAULT_MTU);
        assert!(parsed.dns.is_empty());

        // `remote-dns-resolve: true` without `dns` populates family-matching defaults.
        opts.remote_dns_resolve = Some(true);
        let with_default_dns = ParsedOptions::parse(&opts).unwrap();
        assert_eq!(with_default_dns.dns.len(), 2);

        // `remote-dns-resolve: false` suppresses tunnel DNS even if `dns` is listed.
        opts.dns = vec!["1.1.1.1".into()];
        opts.remote_dns_resolve = Some(false);
        assert!(ParsedOptions::parse(&opts).unwrap().dns.is_empty());

        // IPv6 tunnel rejects MTU below 1280.
        opts.mtu = Some(1200);
        assert!(ParsedOptions::parse(&opts).unwrap_err().contains("1280"));

        // IPv4-only tunnel accepts MTU 1200 (>= 576).
        opts.ipv6 = None;
        assert_eq!(ParsedOptions::parse(&opts).unwrap().mtu, 1200);

        // Self-key copy-paste error is caught.
        let (same_raw, same_key) = StaticKey::generate_for_test();
        opts.private_key = B64.encode(same_raw);
        opts.public_key = B64.encode(same_key.public_bytes());
        assert!(ParsedOptions::parse(&opts)
            .unwrap_err()
            .contains("equals the client's own"));
    }
}
