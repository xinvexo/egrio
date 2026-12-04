//! The `.ovpn` client configuration an OpenVPN node names (its `config`
//! option), read into what this client implements: TLS with the
//! inline CA, certificate and key, tls-crypt, AEAD data ciphers, and the
//! server's pushed configuration. Directives that only shape the host's own
//! interface, routes or scripts mean nothing here and are skipped; those
//! whose wire behavior this client lacks (compression, tls-auth, static-key
//! mode, TAP) make the node unusable with a reason, never a silently
//! different connection. Semantics follow OpenVPN 2.6's `options.c`.

use std::net::{IpAddr, SocketAddr};
use std::num::IntErrorKind;
use std::time::Duration;

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use super::crypt::StaticKey;
pub(crate) use crate::protocols::tunnel::link::Transport;
pub(super) use crate::protocols::tunnel::{parse_dns_addr, push_dns};

/// Upper bound on protocol timer directives and pushed intervals (one year),
/// keeping every duration within a sane protocol domain and Tokio's timer
/// wheel. Every duration the session adds to an instant has passed it.
pub(super) const MAX_TIMER_SECS: u64 = 365 * 86_400;
pub(super) const MAX_TIMER_DURATION: Duration = Duration::from_secs(MAX_TIMER_SECS);

/// Parses a non-negative integer number of seconds, clamping values past
/// [`MAX_TIMER_SECS`] into the protocol timer domain.
pub(super) fn bounded_seconds(value: &str) -> Option<u64> {
    let value = value.trim();
    if value.starts_with('-') {
        return None;
    }
    match value.parse::<u64>() {
        Ok(secs) => Some(secs.min(MAX_TIMER_SECS)),
        Err(error) if *error.kind() == IntErrorKind::PosOverflow => Some(MAX_TIMER_SECS),
        Err(_) => None,
    }
}

/// Applies a `dhcp-option DNS`/`DNS6` or OpenVPN 2.6 `dns server <n> address`
/// option from either a `.ovpn` file or a `PUSH_REPLY` into `dns`.
pub(super) fn apply_dns_directive(directive: &str, args: &[&str], dns: &mut Vec<SocketAddr>) {
    match directive {
        "dhcp-option" => {
            if matches!(args.first(), Some(&"DNS") | Some(&"DNS6")) {
                if let Some(ip) = args.get(1).and_then(|value| value.parse::<IpAddr>().ok()) {
                    push_dns(dns, SocketAddr::new(ip, 53));
                }
            }
        }
        "dns" if args.first() == Some(&"server") && args.get(2) == Some(&"address") => {
            for raw in &args[3..] {
                if let Some(addr) = parse_dns_addr(raw) {
                    push_dns(dns, addr);
                }
            }
        }
        _ => {}
    }
}

/// One `remote`: tried in order, unless `remote-random` shuffles them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Remote {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) transport: Transport,
}

/// `verify-x509-name`: what the server certificate's subject must say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum X509Name {
    /// `subject` (OpenVPN 2.6's default when type is omitted): the whole Subject DN.
    Subject(String),
    /// `name`: the common name, exactly.
    CommonName(String),
    /// `name-prefix`: the common name begins with it.
    CommonNamePrefix(String),
}

/// The AEAD data channel ciphers this client speaks, by OpenVPN name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DataCipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl DataCipher {
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_uppercase().as_str() {
            "AES-128-GCM" => Some(Self::Aes128Gcm),
            "AES-256-GCM" => Some(Self::Aes256Gcm),
            "CHACHA20-POLY1305" => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "AES-128-GCM",
            Self::Aes256Gcm => "AES-256-GCM",
            Self::ChaCha20Poly1305 => "CHACHA20-POLY1305",
        }
    }
}

/// OpenVPN 2.6's `data-ciphers` default.
const DEFAULT_CIPHERS: [DataCipher; 3] = [
    DataCipher::Aes256Gcm,
    DataCipher::Aes128Gcm,
    DataCipher::ChaCha20Poly1305,
];

pub(crate) struct ClientConfig {
    pub(crate) remotes: Vec<Remote>,
    pub(crate) remote_random: bool,
    pub(crate) ca: Vec<CertificateDer<'static>>,
    /// The client certificate, then any `extra-certs`.
    pub(crate) cert_chain: Vec<CertificateDer<'static>>,
    pub(crate) key: PrivateKeyDer<'static>,
    pub(crate) tls_crypt: Option<StaticKey>,
    pub(crate) verify_name: Option<X509Name>,
    /// `remote-cert-tls server`: the server certificate carries server key
    /// usage and the TLS Web Server Authentication extended key usage.
    pub(crate) remote_cert_tls_server: bool,
    /// Offered to the server in this order (`data-ciphers`).
    pub(crate) ciphers: Vec<DataCipher>,
    /// `cipher`: what a server that negotiates nothing is taken to use.
    pub(crate) fallback_cipher: Option<DataCipher>,
    /// `auth-user-pass`: the server wants a username and password.
    pub(crate) auth_user_pass: bool,
    /// Static tunnel resolvers from `dhcp-option DNS`/`DNS6` or `dns server`;
    /// used when the server pushes none.
    pub(crate) dns: Vec<SocketAddr>,
    /// Configured `tun-mtu`, when present.
    pub(crate) tun_mtu: Option<u16>,
    /// `None` when disabled with `0`; pushed values override `ping` and
    /// `ping_restart`. Defaults `ping_restart` to OpenVPN's 120 seconds.
    pub(crate) reneg: Option<Duration>,
    pub(crate) hand_window: Duration,
    pub(crate) tls_timeout: Duration,
    pub(crate) ping: Option<Duration>,
    pub(crate) ping_restart: Option<Duration>,
    pub(crate) explicit_exit_notify: bool,
}

impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Keys and certificates stay out of logs.
        formatter
            .debug_struct("ClientConfig")
            .field("remotes", &self.remotes)
            .field("tls_crypt", &self.tls_crypt.is_some())
            .field("verify_name", &self.verify_name)
            .field("ciphers", &self.ciphers)
            .field("dns", &self.dns)
            .field("tun_mtu", &self.tun_mtu)
            .finish_non_exhaustive()
    }
}

/// Whether a compression directive frames the data channel's packets
/// (OpenVPN 2.6 `options.c`, `comp.h`). Every form of `comp-lzo` and of
/// `compress` does, the stubs that compress nothing included: they put a
/// byte on each packet. The exceptions are `compress stub-v2`, which frames
/// only a packet whose first byte is 0x50, as no IP packet's is, and
/// `compress migrate`, a server's instruction to itself.
pub(super) fn frames_compression(directive: &str, algorithm: Option<&str>) -> bool {
    match directive {
        "comp-lzo" => true,
        "compress" => !matches!(algorithm, Some("stub-v2" | "migrate")),
        _ => false,
    }
}

/// Directives whose wire behavior this client does not implement.
fn unsupported(directive: &str, args: &[String]) -> Option<String> {
    let reason = match directive {
        _ if frames_compression(directive, args.first().map(String::as_str)) => {
            "compression is not supported (it is unsafe and OpenVPN 2.6 disables it)"
        }
        "fragment" => "OpenVPN's own fragmentation is not supported",
        "tls-auth" => "tls-auth is not supported yet; tls-crypt is",
        "tls-crypt-v2" => "tls-crypt-v2 is not supported yet; tls-crypt is",
        "secret" => "static-key mode is not supported",
        "pkcs12" => "PKCS#12 bundles are not supported; inline <cert> and <key> are",
        "http-proxy" | "socks-proxy" => {
            "OpenVPN's own proxy settings are not supported; use dialer-proxy"
        }
        "connection" => "<connection> blocks are not supported",
        "ns-cert-type" => "ns-cert-type is obsolete; use remote-cert-tls server",
        "remote-cert-ku" | "remote-cert-eku" => {
            "remote-cert-ku and remote-cert-eku are not supported; remote-cert-tls server is"
        }
        "tls-server" | "server" | "mode" => "the configuration is not a client's",
        "dev" if args.first().is_some_and(|dev| dev.starts_with("tap")) => {
            "TAP (layer 2) tunnels are not supported"
        }
        "dev-type" if args.first().is_some_and(|dev| dev == "tap") => {
            "TAP (layer 2) tunnels are not supported"
        }
        _ => return None,
    };
    Some(format!("{directive}: {reason}"))
}

fn transport(proto: &str) -> Result<Transport, String> {
    match proto {
        "udp" | "udp4" | "udp6" => Ok(Transport::Udp),
        "tcp" | "tcp4" | "tcp6" | "tcp-client" | "tcp4-client" | "tcp6-client" => {
            Ok(Transport::Tcp)
        }
        other => Err(format!("proto {other} is not supported")),
    }
}

fn optional_seconds(directive: &str, value: Option<&String>) -> Result<Option<Duration>, String> {
    let secs = value
        .and_then(|value| bounded_seconds(value))
        .ok_or_else(|| format!("{directive} needs a number of seconds"))?;
    Ok((secs > 0).then(|| Duration::from_secs(secs)))
}

fn nonzero_seconds(directive: &str, value: Option<&String>) -> Result<Duration, String> {
    let secs = value
        .and_then(|value| bounded_seconds(value))
        .ok_or_else(|| format!("{directive} needs a number of seconds"))?;
    if secs == 0 {
        return Err(format!("{directive} must be at least 1 second"));
    }
    Ok(Duration::from_secs(secs))
}

/// Splits a directive line into words following OpenVPN 2.6's `parse_line`:
/// single quotes are literal, double quotes and unquoted words honor `\`
/// escapes, unquoted `#` or `;` at the start of a token begins a comment, and
/// unclosed quotes or trailing backslashes fail parsing.
fn words(line: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut started = false;
    let mut chars = line.chars();
    while let Some(ch) = chars.next() {
        match quote {
            Some(open) if ch == open => quote = None,
            Some('"') if ch == '\\' => {
                let escaped = chars
                    .next()
                    .ok_or_else(|| String::from("trailing backslash in configuration line"))?;
                word.push(escaped);
            }
            Some(_) => word.push(ch),
            None if !started && (ch == '#' || ch == ';') => break,
            None if ch == '\\' => {
                let escaped = chars
                    .next()
                    .ok_or_else(|| String::from("trailing backslash in configuration line"))?;
                word.push(escaped);
                started = true;
            }
            None if ch == '"' || ch == '\'' => {
                quote = Some(ch);
                started = true;
            }
            None if ch.is_whitespace() => {
                if started {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            None => {
                word.push(ch);
                started = true;
            }
        }
    }
    if quote.is_some() {
        return Err("unclosed quote in configuration line".into());
    }
    if started {
        words.push(word);
    }
    Ok(words)
}

/// Reads a config. Every certificate and key must be inline in it, so the one
/// file is the node's whole configuration.
pub(crate) fn parse(text: &str) -> Result<ClientConfig, String> {
    let mut client = false;
    let mut pull = false;
    let mut tls_client = false;
    let mut default_transport = Transport::Udp;
    let mut default_port = 1194_u16;
    let mut remotes: Vec<(String, Option<u16>, Option<Transport>)> = Vec::new();
    let mut remote_random = false;
    let mut blocks: Vec<(String, String)> = Vec::new();
    let mut verify_name = None;
    let mut remote_cert_tls_server = false;
    let mut data_ciphers: Option<Vec<String>> = None;
    let mut fallback_cipher = None;
    let mut auth_user_pass = false;
    let mut dns: Vec<SocketAddr> = Vec::new();
    let mut tun_mtu: Option<u16> = None;
    let mut reneg = Some(Duration::from_secs(3600));
    let mut hand_window = Duration::from_secs(60);
    let mut tls_timeout = Duration::from_secs(2);
    let mut ping = None;
    let mut ping_restart = Some(Duration::from_secs(120));
    let mut explicit_exit_notify = false;
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(tag) = line
            .strip_prefix('<')
            .and_then(|rest| rest.strip_suffix('>'))
        {
            if tag.starts_with('/') {
                return Err(format!("unexpected <{tag}>"));
            }
            let close = format!("</{tag}>");
            let mut body = String::new();
            loop {
                let Some(line) = lines.next() else {
                    return Err(format!("<{tag}> is not closed"));
                };
                if line.trim() == close {
                    break;
                }
                body.push_str(line);
                body.push('\n');
            }
            blocks.push((tag.to_owned(), body));
            continue;
        }
        let tokens = words(line)?;
        let Some((raw_directive, args)) = tokens.split_first() else {
            continue;
        };
        let directive = raw_directive
            .strip_prefix("--")
            .unwrap_or(raw_directive.as_str());
        if let Some(reason) = unsupported(directive, args) {
            return Err(reason);
        }
        let first = args.first();
        match directive {
            "client" => client = true,
            "pull" => pull = true,
            "tls-client" => tls_client = true,
            "proto" => {
                default_transport = transport(first.ok_or("proto needs a protocol")?)?;
            }
            "port" | "rport" => {
                default_port = first
                    .and_then(|port| port.parse::<u16>().ok())
                    .filter(|&port| port != 0)
                    .ok_or_else(|| format!("{directive} needs a port"))?;
            }
            "remote" => {
                let host = first.ok_or("remote needs a host")?.clone();
                let port = args
                    .get(1)
                    .map(|port| {
                        port.parse::<u16>()
                            .ok()
                            .filter(|&port| port != 0)
                            .ok_or_else(|| format!("bad remote port {port}"))
                    })
                    .transpose()?;
                let transport = args.get(2).map(|proto| transport(proto)).transpose()?;
                remotes.push((host, port, transport));
            }
            "remote-random" => remote_random = true,
            "ca" | "cert" | "key" | "extra-certs" | "tls-crypt"
                if first.is_some_and(|value| value != "[inline]") =>
            {
                return Err(format!(
                    "{directive} must be inline (<{directive}>) in a node's configuration"
                ));
            }
            "verify-x509-name" => {
                let name = first.ok_or("verify-x509-name needs a name")?.clone();
                verify_name = Some(match args.get(1).map(String::as_str) {
                    None | Some("subject") => X509Name::Subject(name),
                    Some("name") => X509Name::CommonName(name),
                    Some("name-prefix") => X509Name::CommonNamePrefix(name),
                    Some(kind) => {
                        return Err(format!("verify-x509-name {kind} is not supported"));
                    }
                });
            }
            "remote-cert-tls" => match first.map(String::as_str) {
                Some("server") => remote_cert_tls_server = true,
                _ => return Err("remote-cert-tls must name server".into()),
            },
            "data-ciphers" | "ncp-ciphers" => {
                data_ciphers = Some(
                    first
                        .ok_or_else(|| format!("{directive} needs a cipher list"))?
                        .split(':')
                        .map(str::to_owned)
                        .collect(),
                );
            }
            "cipher" | "data-ciphers-fallback" => {
                let name = first.ok_or_else(|| format!("{directive} needs a cipher"))?;
                fallback_cipher = DataCipher::from_name(name);
            }
            "auth-user-pass" => auth_user_pass = true,
            "dhcp-option" | "dns" => {
                let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
                apply_dns_directive(directive, &borrowed, &mut dns);
            }
            "tun-mtu" => {
                let mtu = first
                    .and_then(|value| value.parse::<u16>().ok())
                    .ok_or("tun-mtu needs a byte count")?;
                if mtu < 576 {
                    return Err("tun-mtu must be at least 576".into());
                }
                tun_mtu = Some(mtu);
            }
            "reneg-sec" => reneg = optional_seconds(directive, first)?,
            "hand-window" => hand_window = nonzero_seconds(directive, first)?,
            "tls-timeout" => tls_timeout = nonzero_seconds(directive, first)?,
            "ping" => ping = optional_seconds(directive, first)?,
            "ping-restart" => ping_restart = optional_seconds(directive, first)?,
            "keepalive" => {
                ping = optional_seconds(directive, first)?;
                ping_restart = optional_seconds(directive, args.get(1))?;
            }
            "explicit-exit-notify" => match first {
                None => explicit_exit_notify = true,
                Some(count) => {
                    let count = count
                        .parse::<u8>()
                        .map_err(|_| String::from("explicit-exit-notify needs a count"))?;
                    explicit_exit_notify = count > 0;
                }
            },
            _ => {}
        }
    }
    if !client && !(pull && tls_client) {
        return Err("the configuration is not a client's (no `client` directive)".into());
    }
    let block = |tag: &str| {
        blocks
            .iter()
            .filter(|(name, _)| name == tag)
            .map(|(_, body)| body.as_str())
            .collect::<Vec<_>>()
    };
    if let Some((tag, _)) = blocks.iter().find(|(tag, _)| {
        matches!(
            tag.as_str(),
            "tls-auth"
                | "tls-crypt-v2"
                | "secret"
                | "pkcs12"
                | "connection"
                | "http-proxy-user-pass"
        )
    }) {
        return Err(unsupported(tag, &[]).unwrap_or_else(|| format!("<{tag}> is not supported")));
    }
    let certificates = |tag: &str| -> Result<Vec<CertificateDer<'static>>, String> {
        block(tag)
            .into_iter()
            .flat_map(|body| CertificateDer::pem_slice_iter(body.as_bytes()))
            .collect::<Result<_, _>>()
            .map_err(|error| format!("<{tag}> is not a PEM certificate: {error}"))
    };
    let ca = certificates("ca")?;
    if ca.is_empty() {
        return Err("the configuration has no <ca>".into());
    }
    let mut cert_chain = certificates("cert")?;
    if cert_chain.is_empty() {
        return Err("the configuration has no client <cert>".into());
    }
    cert_chain.extend(certificates("extra-certs")?);
    let key = block("key")
        .first()
        .ok_or("the configuration has no client <key>")
        .and_then(|body| {
            if body.contains("ENCRYPTED") {
                return Err("an encrypted <key> is not supported");
            }
            PrivateKeyDer::from_pem_slice(body.as_bytes())
                .map_err(|_| "<key> is not a PEM private key")
        })?;
    let tls_crypt = block("tls-crypt")
        .first()
        .map(|body| StaticKey::parse(body))
        .transpose()?;
    let remotes = remotes
        .into_iter()
        .map(|(host, port, transport)| Remote {
            host,
            port: port.unwrap_or(default_port),
            transport: transport.unwrap_or(default_transport),
        })
        .collect::<Vec<_>>();
    if remotes.is_empty() {
        return Err("the configuration has no remote".into());
    }
    let ciphers: Vec<DataCipher> = match data_ciphers {
        Some(names) => names
            .iter()
            .filter_map(|name| DataCipher::from_name(name))
            .collect(),
        None => DEFAULT_CIPHERS.to_vec(),
    };
    if ciphers.is_empty() {
        return Err("data-ciphers names no AEAD cipher (AES-GCM or CHACHA20-POLY1305)".into());
    }
    Ok(ClientConfig {
        remotes,
        remote_random,
        ca,
        cert_chain,
        key,
        tls_crypt,
        verify_name,
        remote_cert_tls_server,
        ciphers,
        fallback_cipher,
        auth_user_pass,
        dns,
        tun_mtu,
        reneg,
        hand_window,
        tls_timeout,
        ping,
        ping_restart,
        explicit_exit_notify,
    })
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// A config shaped like the ones OpenVPN's installers write, with
    /// throwaway credentials.
    pub(in crate::protocols::openvpn) fn sample(extra: &str) -> String {
        let key_pair = rcgen::KeyPair::generate().expect("keypair");
        let cert = rcgen::CertificateParams::new(vec!["client".into()])
            .expect("params")
            .self_signed(&key_pair)
            .expect("cert");
        let mut static_key = String::from("-----BEGIN OpenVPN Static key V1-----\n");
        for line in 0..16 {
            static_key.push_str(&format!("{:032x}\n", line));
        }
        static_key.push_str("-----END OpenVPN Static key V1-----\n");
        format!(
            "client\nproto udp\nremote 192.0.2.1 7005\nremote vpn.example 443 tcp\ndev tun\n\
             resolv-retry infinite\nnobind\npersist-key\npersist-tun\nremote-cert-tls server\n\
             verify-x509-name server_abc name\nauth SHA256\nauth-user-pass\ncipher AES-128-GCM\n\
             tls-client\ntls-version-min 1.2\ntls-cipher TLS-ECDHE-ECDSA-WITH-AES-128-GCM-SHA256\n\
             verb 3\nroute 192.168.88.0 255.255.255.0\n{extra}\
             <ca>\n{ca}</ca>\n<cert>\n{ca}</cert>\n<key>\n{key}</key>\n<tls-crypt>\n{static_key}</tls-crypt>\n",
            ca = cert.pem(),
            key = key_pair.serialize_pem(),
        )
    }

    #[test]
    fn an_installer_style_config_reads_whole() {
        let config = parse(&sample("")).expect("a client config");
        assert_eq!(
            config.remotes,
            [
                Remote {
                    host: "192.0.2.1".into(),
                    port: 7005,
                    transport: Transport::Udp
                },
                Remote {
                    host: "vpn.example".into(),
                    port: 443,
                    transport: Transport::Tcp
                },
            ]
        );
        assert_eq!(config.ca.len(), 1);
        assert_eq!(config.cert_chain.len(), 1);
        assert!(config.tls_crypt.is_some());
        assert_eq!(
            config.verify_name,
            Some(X509Name::CommonName("server_abc".into()))
        );
        assert!(config.remote_cert_tls_server);
        assert!(config.auth_user_pass);
        assert_eq!(config.ciphers, DEFAULT_CIPHERS);
        assert_eq!(config.fallback_cipher, Some(DataCipher::Aes128Gcm));
    }

    #[test]
    fn ping_restart_is_the_clients_two_minutes_unless_the_file_sets_it() {
        let ping_restart = |extra: &str| parse(&sample(extra)).expect("a config").ping_restart;
        assert_eq!(ping_restart(""), Some(Duration::from_secs(120)));
        assert_eq!(ping_restart("ping-restart 0\n"), None);
        assert_eq!(
            ping_restart("keepalive 10 60\n"),
            Some(Duration::from_secs(60))
        );
    }

    #[test]
    fn timers_reject_zero_handshake_windows_disable_optional_zeros_and_clamp_extremes() {
        assert!(parse(&sample("tls-timeout 0\n")).is_err());
        assert!(parse(&sample("hand-window 0\n")).is_err());
        let disabled = parse(&sample("reneg-sec 0\nping 0\nping-restart 0\n")).unwrap();
        assert_eq!(disabled.reneg, None);
        assert_eq!(disabled.ping, None);
        assert_eq!(disabled.ping_restart, None);

        let huge = parse(&sample(
            "reneg-sec 18446744073709551615\n\
             tls-timeout 99999999999999999999999999\n\
             hand-window 99999999999\n\
             ping 99999999999\n\
             ping-restart 99999999999\n",
        ))
        .unwrap();
        assert_eq!(huge.reneg, Some(MAX_TIMER_DURATION));
        assert_eq!(huge.tls_timeout, MAX_TIMER_DURATION);
        assert_eq!(huge.hand_window, MAX_TIMER_DURATION);
        assert_eq!(huge.ping, Some(MAX_TIMER_DURATION));
        assert_eq!(huge.ping_restart, Some(MAX_TIMER_DURATION));
    }

    #[test]
    fn verify_x509_name_defaults_to_subject_and_static_dns_and_mtu_parse() {
        let config = parse(&sample(
            "verify-x509-name \"C=US, O=Example, CN=vpn.example\"\n\
             dhcp-option DNS 10.8.0.1\n\
             dhcp-option DNS6 fd00::1\n\
             dns server 1 address 10.8.0.2:5353 [fd00::2]:8053 [fd00::3]\n\
             tun-mtu 1280\n\
             explicit-exit-notify 2\n",
        ))
        .unwrap();
        assert_eq!(
            config.verify_name,
            Some(X509Name::Subject("C=US, O=Example, CN=vpn.example".into()))
        );
        assert_eq!(
            config.dns,
            vec![
                "10.8.0.1:53".parse().unwrap(),
                "[fd00::1]:53".parse().unwrap(),
                "10.8.0.2:5353".parse().unwrap(),
                "[fd00::2]:8053".parse().unwrap(),
                "[fd00::3]:53".parse().unwrap(),
            ]
        );
        assert_eq!(config.tun_mtu, Some(1280));
        assert!(config.explicit_exit_notify);

        let exit_off = parse(&sample("explicit-exit-notify 0\n")).unwrap();
        assert!(!exit_off.explicit_exit_notify);
        assert!(parse(&sample("tun-mtu 400\n")).is_err());
    }

    #[test]
    fn wire_options_it_lacks_fail_with_a_reason() {
        for (extra, named) in [
            ("comp-lzo\n", "compression"),
            ("comp-lzo no\n", "compression"),
            ("compress\n", "compression"),
            ("compress lz4-v2\n", "compression"),
            ("tls-auth ta.key 1\n", "tls-auth"),
            ("dev tap\n", "TAP"),
            ("http-proxy 127.0.0.1 8080\n", "dialer-proxy"),
            ("ca ca.crt\n", "inline"),
            ("data-ciphers AES-256-CBC\n", "AEAD"),
        ] {
            let Err(reason) = parse(&sample(extra)) else {
                panic!("{extra} must not be ignored");
            };
            assert!(reason.contains(named), "{extra}: {reason}");
        }
        assert!(parse("remote 192.0.2.1\n").unwrap_err().contains("client"));
        // The one form of `compress` that leaves an IP packet as it is.
        assert!(parse(&sample("compress stub-v2\n")).is_ok());
    }

    #[test]
    fn quoted_words_inline_comments_and_escapes_follow_openvpn_lexer() {
        assert_eq!(
            words(r#"verify-x509-name "C=US, CN=server one" subject"#).unwrap(),
            ["verify-x509-name", "C=US, CN=server one", "subject"]
        );
        assert_eq!(
            words("remote 192.0.2.1 1194 # primary server").unwrap(),
            ["remote", "192.0.2.1", "1194"]
        );
        assert_eq!(words("ping 10 ; inline comment").unwrap(), ["ping", "10"]);
        assert_eq!(
            words(r#"verify-x509-name C=US,\ CN=\"srv\" name"#).unwrap(),
            ["verify-x509-name", "C=US, CN=\"srv\"", "name"]
        );
        assert_eq!(
            words(r#"verify-x509-name 'literal\backslash #not-comment' name"#).unwrap(),
            [
                "verify-x509-name",
                r"literal\backslash #not-comment",
                "name"
            ]
        );
        assert_eq!(
            words(r"verify-x509-name \#hash mid#word").unwrap(),
            ["verify-x509-name", "#hash", "mid#word"]
        );
        assert!(words(r#"verify-x509-name "unclosed"#).is_err());
        assert!(words("verify-x509-name trailing\\").is_err());
    }
}
