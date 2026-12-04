//! Inbound composition: which inbound wire protocols a listener generation
//! terminates, built from configuration before any socket binds so a bad cipher,
//! bad certificate material, duplicate tag, or empty user table fails the start
//! without leaving bound sockets behind.

use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use arc_swap::ArcSwap;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

#[cfg(feature = "server")]
use crate::certificate::{
    certified_key_from_pem, reloadable_server_config_from_pem,
    reloadable_server_tls13_config_from_pem, ReloadableCertResolver,
};
use crate::inbound::acceptor::{BoxedInboundStream, InboundAcceptor, InboundSession};
#[cfg(feature = "server")]
use crate::inbound::carrier::{
    ComposedGrpcInbound, ComposedStreamInbound, GrpcServerConfig, GrpcServerSecurity,
    ServerProtocolAcceptor, ServerStreamSecurity, WsServerConfig,
};
use crate::inbound::dispatch::accept_mixed_session;
#[cfg(feature = "server")]
use crate::protocols::anytls::acceptor::{parse_server_padding, AnyTlsAcceptor, AnyTlsUserTable};
use crate::protocols::auth::ProxyUserTable;
use crate::protocols::http::HttpProxyAcceptor;
#[cfg(feature = "server")]
use crate::protocols::hysteria2::{Hysteria2Acceptor, Hysteria2UserTable};
use crate::protocols::shadowsocks::acceptor::{
    ShadowsocksAcceptor, ShadowsocksReloadableUsers, ShadowsocksUserTable,
};
use crate::protocols::shadowsocks::codec::parse_cipher;
use crate::protocols::socks5::Socks5Acceptor;
#[cfg(feature = "server")]
use crate::protocols::trojan::{TrojanProtocolAcceptor, TrojanUserTable};
#[cfg(feature = "server")]
use crate::protocols::vless::{VlessAcceptor, VlessUserTable};
#[cfg(feature = "server")]
use crate::tls::reality_server::RealityServer;

/// Input configuration for one REALITY TLS 1.3 server inbound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealityServerConfig {
    /// Camouflage target `host:port` (e.g. `"www.example.com:443"` or
    /// `"127.0.0.1:8443"`).
    pub dest: String,
    /// Allowed TLS SNI hostnames; at least one is required.
    pub server_names: Vec<String>,
    /// Base64URL (or standard Base64) encoded 32-byte X25519 private key.
    pub private_key: String,
    /// Allowed hex short IDs (each even-length `0..=16` hex chars); an empty
    /// list permits the empty `""` (`[0; 8]`) short ID.
    pub short_ids: Vec<String>,
    /// Optional maximum clock difference in seconds (`None` or `Some(0)`
    /// disables timestamp window enforcement while retaining replay protection).
    pub max_time_diff_secs: Option<u64>,
}

impl RealityServerConfig {
    /// Generates a fresh `(private_key_base64url, public_key_base64url)` X25519
    /// keypair suitable for REALITY server and client configurations.
    pub fn generate_keypair() -> (String, String) {
        use aws_lc_rs::agreement::{self, PrivateKey};
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine as _;
        use rand::Rng as _;

        let mut raw_priv = [0_u8; 32];
        rand::rng().fill_bytes(&mut raw_priv);
        let priv_key = PrivateKey::from_private_key(&agreement::X25519, &raw_priv)
            .expect("32 random bytes form a valid X25519 private key");
        let pub_key = priv_key
            .compute_public_key()
            .expect("X25519 public key derivation");
        (
            URL_SAFE_NO_PAD.encode(raw_priv),
            URL_SAFE_NO_PAD.encode(pub_key.as_ref()),
        )
    }
}

/// Outer transport encryption for stream-based server inbounds (`VLESS`,
/// `Trojan`).
#[derive(Debug, Clone, Default)]
pub enum ServerSecurityConfig {
    /// No outer TLS encryption (valid for `VLESS` without Vision; rejected for
    /// `Trojan` and `xtls-rprx-vision`).
    #[default]
    None,
    /// Standard TLS terminated from PEM certificate chain and private key.
    Tls { cert_pem: Vec<u8>, key_pem: Vec<u8> },
    /// TLS 1.3 REALITY handshake with transparent TCP camouflage fallback to
    /// `dest` on unauthenticated probes.
    Reality(RealityServerConfig),
}

/// Stream transport carrier beneath a `VLESS` or `Trojan` server inbound.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ServerTransportConfig {
    /// Raw byte stream over TCP (or TLS/REALITY over TCP).
    #[default]
    Tcp,
    /// RFC 6455 WebSocket stream carrier.
    Ws {
        path: Option<String>,
        early_data_header_name: Option<String>,
    },
    /// HTTP/2 gRPC (`gun`) multiplexed stream carrier.
    Grpc { service_name: Option<String> },
}

/// One pre-shared user credential on a `VLESS` server inbound.
#[derive(Debug, Clone)]
pub struct VlessInboundUser {
    pub name: String,
    pub uuid: String,
    /// Optional VLESS flow (`None` or `"xtls-rprx-vision"`).
    pub flow: Option<String>,
}

/// Optional Salamander obfuscation and bandwidth settings for a `Hysteria2`
/// server inbound.
#[derive(Debug, Clone, Default)]
pub struct Hysteria2ServerOptions {
    /// Optional Salamander UDP obfuscation pre-shared password (`>= 4` bytes).
    pub obfs_password: Option<String>,
    /// Optional server upload (send) bandwidth limit, e.g. `"100 Mbps"`.
    pub up: Option<String>,
    /// Optional server download (receive) bandwidth limit advertised to clients
    /// in `Hysteria-CC-RX`, e.g. `"100 Mbps"`.
    pub down: Option<String>,
    /// When `true`, replies `Hysteria-CC-RX: auto` and ignores client-reported
    /// `Hysteria-CC-RX`, keeping BBR congestion control.
    pub ignore_client_bandwidth: bool,
}

/// Optional settings for an `AnyTLS` server inbound.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnyTlsServerOptions {
    /// Optional custom `paddingScheme` text pushed via `cmdUpdatePaddingScheme`
    /// to clients whose `padding-md5` differs. Uses the standard default scheme
    /// when `None`.
    pub padding_scheme: Option<String>,
}

/// One configured inbound listener in a [`CoreSessionStartConfig`](super::CoreSessionStartConfig):
/// an optional unique operator `tag`, the socket address to bind, and the wire
/// protocol terminated there.
#[derive(Debug, Clone)]
pub struct CoreInboundListener {
    pub tag: Option<String>,
    pub listen_addr: SocketAddr,
    pub inbound: CoreInbound,
}

impl CoreInboundListener {
    pub fn new(listen_addr: SocketAddr, inbound: CoreInbound) -> Self {
        Self {
            tag: None,
            listen_addr,
            inbound,
        }
    }

    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tag = Some(tag.into());
        self
    }
}

/// Which inbound wire protocol an inbound listener terminates: a deployment's
/// role is the acceptors it composes, never a mode flag.
#[derive(Debug, Clone, Default)]
pub enum CoreInbound {
    /// SOCKS5 + HTTP CONNECT/forward, chosen per connection by a first-byte
    /// peek. No inbound authentication, no TLS, no SOCKS5 `UDP ASSOCIATE`.
    #[default]
    Mixed,
    /// Configurable mixed SOCKS5 + HTTP proxy inbound, with optional TLS
    /// termination (`cert_pem, key_pem`, requiring the `server` feature),
    /// optional `(username, password)` user table, and optional SOCKS5
    /// `UDP ASSOCIATE`.
    MixedProxy {
        tls: Option<(Vec<u8>, Vec<u8>)>,
        users: Vec<(String, String)>,
        udp: bool,
    },
    /// Dedicated HTTP (`CONNECT` + forward) proxy inbound, with optional TLS
    /// termination (`HTTPS` proxy, requiring the `server` feature) and optional
    /// HTTP Basic `(username, password)` user table.
    Http {
        tls: Option<(Vec<u8>, Vec<u8>)>,
        users: Vec<(String, String)>,
    },
    /// Dedicated SOCKS5 inbound (`CONNECT` + optional `UDP ASSOCIATE`), with
    /// optional TLS termination on the control stream (requiring the `server`
    /// feature) and optional RFC 1929 `(username, password)` user table.
    Socks5 {
        tls: Option<(Vec<u8>, Vec<u8>)>,
        users: Vec<(String, String)>,
        udp: bool,
    },
    /// Shadowsocks AEAD / AEAD-2022 over TCP and UDP on the same listen port,
    /// authenticating against a pre-shared `(name, password)` user table.
    Shadowsocks {
        cipher: String,
        users: Vec<(String, String)>,
    },
    /// Trojan inbound over TLS or REALITY (`TCP`, `WebSocket`, or `gRPC`
    /// carrier), authenticating against a pre-shared `(name, password)` user
    /// table by `hex(SHA224(password))`. Requires the `server` feature.
    #[cfg(feature = "server")]
    Trojan {
        security: ServerSecurityConfig,
        transport: ServerTransportConfig,
        users: Vec<(String, String)>,
    },
    /// VLESS v0 inbound over Plain, TLS, or REALITY (`TCP`, `WebSocket`, or
    /// `gRPC` carrier), supporting per-user `xtls-rprx-vision` flow and XUDP
    /// (`CommandMux = 0x03`) / `CommandUDP = 0x02` datagram relay. Requires the
    /// `server` feature.
    #[cfg(feature = "server")]
    Vless {
        security: ServerSecurityConfig,
        transport: ServerTransportConfig,
        users: Vec<VlessInboundUser>,
    },
    /// Hysteria2 QUIC/HTTP-3 inbound terminating TLS with `cert_pem`/`key_pem`
    /// and authenticating against `(name, auth)` users on its own UDP/QUIC
    /// endpoint, with optional Salamander obfuscation and bandwidth limits.
    /// Requires the `server` feature.
    #[cfg(feature = "server")]
    Hysteria2 {
        cert_pem: Vec<u8>,
        key_pem: Vec<u8>,
        users: Vec<(String, String)>,
        options: Hysteria2ServerOptions,
    },
    /// AnyTLS inbound over TLS or REALITY, authenticating `(name, password)`
    /// users by `SHA256(password)` and multiplexing TCP + SagerNet UoT v1/v2
    /// UDP streams. Requires the `server` feature.
    #[cfg(feature = "server")]
    AnyTls {
        security: ServerSecurityConfig,
        users: Vec<(String, String)>,
        options: AnyTlsServerOptions,
    },
}

#[derive(Clone)]
pub(super) enum ProxyInboundMode {
    Http(HttpProxyAcceptor),
    Socks5(Socks5Acceptor),
    Mixed {
        http: HttpProxyAcceptor,
        socks5: Socks5Acceptor,
    },
}

#[derive(Clone)]
pub(super) struct ComposedProxyInbound {
    #[cfg(feature = "server")]
    tls: Option<tokio_rustls::TlsAcceptor>,
    requires_auth: bool,
    mode: ProxyInboundMode,
}

impl ComposedProxyInbound {
    async fn accept(&self, client: TcpStream) -> Result<InboundSession, String> {
        let local_ip = client.local_addr().ok().map(|addr| addr.ip());
        let peer_ip = client.peer_addr().ok().map(|addr| addr.ip());
        #[cfg(feature = "server")]
        let mut io: BoxedInboundStream = match &self.tls {
            Some(tls) => {
                let stream = crate::tls::ServerTlsStream::accept(tls, client)
                    .await
                    .map_err(|error| format!("proxy TLS handshake failed: {error}"))?;
                Box::new(stream)
            }
            None => Box::new(client),
        };
        #[cfg(not(feature = "server"))]
        let mut io: BoxedInboundStream = Box::new(client);

        match &self.mode {
            ProxyInboundMode::Http(http) => http.accept(io).await,
            ProxyInboundMode::Socks5(socks5) => {
                socks5.accept_with_endpoints(io, local_ip, peer_ip).await
            }
            ProxyInboundMode::Mixed { http, socks5 } => {
                let mut first = [0_u8; 512];
                let read = io
                    .read(&mut first)
                    .await
                    .map_err(|error| format!("failed to inspect inbound protocol: {error}"))?;
                if read == 0 {
                    return Err("connection closed before inbound protocol detection".into());
                }
                let prefix = &first[..read];
                if prefix[0] == 0x05 {
                    socks5
                        .accept_with_prefix(prefix, io, local_ip, peer_ip)
                        .await
                } else {
                    http.accept_with_prefix(prefix, io).await
                }
            }
        }
    }
}

/// The composed byte-stream inbound an accept loop drives. Cheap to clone per
/// accepted connection via `Arc`.
#[derive(Clone)]
pub(super) enum InboundStrategy {
    Mixed,
    Proxy(Arc<ComposedProxyInbound>),
    Shadowsocks(Arc<ShadowsocksAcceptor>),
    #[cfg(feature = "server")]
    Composed(ComposedStreamInbound),
}

impl InboundStrategy {
    /// Whether peers must prove credentials during the inbound handshake before
    /// claiming an authenticated session slot.
    pub(super) fn requires_auth(&self) -> bool {
        match self {
            InboundStrategy::Mixed => false,
            InboundStrategy::Proxy(proxy) => proxy.requires_auth,
            InboundStrategy::Shadowsocks(_) => true,
            #[cfg(feature = "server")]
            InboundStrategy::Composed(_) => true,
        }
    }

    /// Runs one connection's protocol handshake and yields the accepted
    /// session. The accept loop bounds this with the inbound handshake timeout
    /// and reads the peer address first.
    pub(super) async fn accept(&self, client: TcpStream) -> Result<InboundSession, String> {
        match self {
            InboundStrategy::Mixed => accept_mixed_session(client).await,
            InboundStrategy::Proxy(proxy) => proxy.accept(client).await,
            InboundStrategy::Shadowsocks(acceptor) => acceptor.accept(Box::new(client)).await,
            #[cfg(feature = "server")]
            InboundStrategy::Composed(composed) => composed.accept(client).await,
        }
    }
}

/// What a composed [`CoreInboundListener`] needs to bind and serve.
pub(super) enum ComposedListenerKind {
    Stream {
        strategy: InboundStrategy,
        shadowsocks_udp: Option<(Arc<ShadowsocksReloadableUsers>, Arc<AtomicU64>)>,
    },
    #[cfg(feature = "server")]
    Grpc { inbound: ComposedGrpcInbound },
    #[cfg(feature = "server")]
    Hysteria2 { acceptor: Arc<Hysteria2Acceptor> },
    #[cfg(feature = "server")]
    AnyTls { acceptor: Arc<AnyTlsAcceptor> },
}

#[cfg(feature = "server")]
pub(super) enum CarrierReloadSecurity {
    Plain,
    Tls {
        resolver: Arc<ReloadableCertResolver>,
        stream_security: Option<Arc<ArcSwap<ServerStreamSecurity>>>,
    },
    Reality(RealityServerConfig),
}

pub(super) enum InboundReloadHandle {
    Mixed,
    Proxy {
        spec: ProxySpec,
        has_tls: bool,
        #[cfg(feature = "server")]
        cert_resolver: Option<Arc<ReloadableCertResolver>>,
        users: Option<(Arc<ArcSwap<ProxyUserTable>>, Arc<AtomicU64>)>,
    },
    Shadowsocks {
        acceptor: Arc<ShadowsocksAcceptor>,
    },
    #[cfg(feature = "server")]
    Trojan {
        transport: ServerTransportConfig,
        security: CarrierReloadSecurity,
        acceptor: Arc<TrojanProtocolAcceptor>,
    },
    #[cfg(feature = "server")]
    Vless {
        transport: ServerTransportConfig,
        security: CarrierReloadSecurity,
        acceptor: Arc<VlessAcceptor>,
    },
    #[cfg(feature = "server")]
    Hysteria2 {
        cert_resolver: Arc<ReloadableCertResolver>,
        acceptor: Arc<Hysteria2Acceptor>,
    },
    #[cfg(feature = "server")]
    AnyTls {
        security: CarrierReloadSecurity,
        acceptor: Arc<AnyTlsAcceptor>,
    },
}

impl fmt::Debug for InboundReloadHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::Mixed => "Mixed",
            Self::Proxy { .. } => "Proxy",
            Self::Shadowsocks { .. } => "Shadowsocks",
            #[cfg(feature = "server")]
            Self::Trojan { .. } => "Trojan",
            #[cfg(feature = "server")]
            Self::Vless { .. } => "Vless",
            #[cfg(feature = "server")]
            Self::Hysteria2 { .. } => "Hysteria2",
            #[cfg(feature = "server")]
            Self::AnyTls { .. } => "AnyTls",
        };
        formatter.write_str(kind)
    }
}

pub(super) enum PreparedInboundReload {
    Noop,
    Proxy {
        #[cfg(feature = "server")]
        cert: Option<(Arc<ReloadableCertResolver>, Arc<rustls::sign::CertifiedKey>)>,
        users: Option<(Arc<ArcSwap<ProxyUserTable>>, Arc<ProxyUserTable>)>,
        revoked: Vec<CancellationToken>,
    },
    Shadowsocks {
        acceptor: Arc<ShadowsocksAcceptor>,
        table: Arc<ShadowsocksUserTable>,
        revoked: Vec<CancellationToken>,
    },
    #[cfg(feature = "server")]
    Trojan {
        cert: Option<(Arc<ReloadableCertResolver>, Arc<rustls::sign::CertifiedKey>)>,
        stream_security: Option<(Arc<ArcSwap<ServerStreamSecurity>>, ServerStreamSecurity)>,
        acceptor: Arc<TrojanProtocolAcceptor>,
        table: TrojanUserTable,
        revoked: Vec<CancellationToken>,
    },
    #[cfg(feature = "server")]
    Vless {
        cert: Option<(Arc<ReloadableCertResolver>, Arc<rustls::sign::CertifiedKey>)>,
        stream_security: Option<(Arc<ArcSwap<ServerStreamSecurity>>, ServerStreamSecurity)>,
        acceptor: Arc<VlessAcceptor>,
        table: VlessUserTable,
        revoked: Vec<CancellationToken>,
    },
    #[cfg(feature = "server")]
    Hysteria2 {
        cert_resolver: Arc<ReloadableCertResolver>,
        cert: Arc<rustls::sign::CertifiedKey>,
        acceptor: Arc<Hysteria2Acceptor>,
        table: Hysteria2UserTable,
        bandwidth: crate::protocols::hysteria2::Hysteria2BandwidthPolicy,
        revoked: Vec<CancellationToken>,
    },
    #[cfg(feature = "server")]
    AnyTls {
        cert: Option<(Arc<ReloadableCertResolver>, Arc<rustls::sign::CertifiedKey>)>,
        stream_security: Option<(Arc<ArcSwap<ServerStreamSecurity>>, ServerStreamSecurity)>,
        acceptor: Arc<AnyTlsAcceptor>,
        table: AnyTlsUserTable,
        padding: crate::protocols::anytls::padding::PaddingScheme,
        revoked: Vec<CancellationToken>,
    },
}

impl InboundReloadHandle {
    pub(super) fn prepare_reload(
        &self,
        next: &CoreInbound,
    ) -> Result<PreparedInboundReload, String> {
        match (self, next) {
            (Self::Mixed, CoreInbound::Mixed) => Ok(PreparedInboundReload::Noop),
            (
                Self::Proxy {
                    spec: ProxySpec::Mixed { udp: cur_udp },
                    has_tls,
                    #[cfg(feature = "server")]
                    cert_resolver,
                    users: cur_users,
                },
                CoreInbound::MixedProxy { tls, users, udp },
            ) if cur_udp == udp => prepare_proxy_reload(
                ProxySpec::Mixed { udp: *udp },
                *has_tls,
                #[cfg(feature = "server")]
                cert_resolver.as_ref(),
                cur_users.as_ref(),
                tls.as_ref(),
                users,
            ),
            (
                Self::Proxy {
                    spec: ProxySpec::Http,
                    has_tls,
                    #[cfg(feature = "server")]
                    cert_resolver,
                    users: cur_users,
                },
                CoreInbound::Http { tls, users },
            ) => prepare_proxy_reload(
                ProxySpec::Http,
                *has_tls,
                #[cfg(feature = "server")]
                cert_resolver.as_ref(),
                cur_users.as_ref(),
                tls.as_ref(),
                users,
            ),
            (
                Self::Proxy {
                    spec: ProxySpec::Socks5 { udp: cur_udp },
                    has_tls,
                    #[cfg(feature = "server")]
                    cert_resolver,
                    users: cur_users,
                },
                CoreInbound::Socks5 { tls, users, udp },
            ) if cur_udp == udp => prepare_proxy_reload(
                ProxySpec::Socks5 { udp: *udp },
                *has_tls,
                #[cfg(feature = "server")]
                cert_resolver.as_ref(),
                cur_users.as_ref(),
                tls.as_ref(),
                users,
            ),
            (Self::Shadowsocks { acceptor }, CoreInbound::Shadowsocks { cipher, users }) => {
                let method = parse_cipher(cipher)?;
                if method != acceptor.method() {
                    return Err(
                        "changing Shadowsocks inbound cipher requires a server restart".into(),
                    );
                }
                let (table, revoked) = acceptor.prepare_reload(users)?;
                Ok(PreparedInboundReload::Shadowsocks {
                    acceptor: Arc::clone(acceptor),
                    table,
                    revoked,
                })
            }
            #[cfg(feature = "server")]
            (
                Self::Trojan {
                    transport: cur_transport,
                    security: cur_security,
                    acceptor,
                },
                CoreInbound::Trojan {
                    security,
                    transport,
                    users,
                },
            ) => {
                if cur_transport != transport {
                    return Err(
                        "changing Trojan inbound transport requires a server restart".into(),
                    );
                }
                let (cert, stream_security) =
                    prepare_carrier_security_reload(cur_security, security, false, "Trojan")?;
                let (table, revoked) = acceptor.prepare_reload(users)?;
                Ok(PreparedInboundReload::Trojan {
                    cert,
                    stream_security,
                    acceptor: Arc::clone(acceptor),
                    table,
                    revoked,
                })
            }
            #[cfg(feature = "server")]
            (
                Self::Vless {
                    transport: cur_transport,
                    security: cur_security,
                    acceptor,
                },
                CoreInbound::Vless {
                    security,
                    transport,
                    users,
                },
            ) => {
                if cur_transport != transport {
                    return Err("changing VLESS inbound transport requires a server restart".into());
                }
                let (table, revoked) = acceptor.prepare_reload(users)?;
                let require_spliceable = table.has_vision_users();
                if require_spliceable && !matches!(transport, ServerTransportConfig::Tcp) {
                    return Err(
                        "VLESS flow 'xtls-rprx-vision' requires TCP transport (not WebSocket or gRPC)"
                            .into(),
                    );
                }
                let (cert, stream_security) = prepare_carrier_security_reload(
                    cur_security,
                    security,
                    require_spliceable,
                    "VLESS",
                )?;
                Ok(PreparedInboundReload::Vless {
                    cert,
                    stream_security,
                    acceptor: Arc::clone(acceptor),
                    table,
                    revoked,
                })
            }
            #[cfg(feature = "server")]
            (
                Self::Hysteria2 {
                    cert_resolver,
                    acceptor,
                },
                CoreInbound::Hysteria2 {
                    cert_pem,
                    key_pem,
                    users,
                    options,
                },
            ) => {
                let cert = certified_key_from_pem(cert_pem, key_pem)?;
                let (table, bandwidth, revoked) = acceptor.prepare_reload(users, options)?;
                Ok(PreparedInboundReload::Hysteria2 {
                    cert_resolver: Arc::clone(cert_resolver),
                    cert,
                    acceptor: Arc::clone(acceptor),
                    table,
                    bandwidth,
                    revoked,
                })
            }
            #[cfg(feature = "server")]
            (
                Self::AnyTls {
                    security: cur_security,
                    acceptor,
                },
                CoreInbound::AnyTls {
                    security,
                    users,
                    options,
                },
            ) => {
                let (cert, stream_security) =
                    prepare_carrier_security_reload(cur_security, security, false, "AnyTLS")?;
                let (table, padding, revoked) = acceptor.prepare_reload(users, options)?;
                Ok(PreparedInboundReload::AnyTls {
                    cert,
                    stream_security,
                    acceptor: Arc::clone(acceptor),
                    table,
                    padding,
                    revoked,
                })
            }
            _ => Err(
                "changing inbound protocol or listener topology requires a server restart".into(),
            ),
        }
    }
}

impl PreparedInboundReload {
    pub(super) fn commit(self) {
        match self {
            Self::Noop => {}
            Self::Proxy {
                #[cfg(feature = "server")]
                cert,
                users,
                revoked,
            } => {
                #[cfg(feature = "server")]
                if let Some((resolver, key)) = cert {
                    resolver.store(key);
                }
                if let Some((slot, table)) = users {
                    slot.store(table);
                }
                for token in revoked {
                    token.cancel();
                }
            }
            Self::Shadowsocks {
                acceptor,
                table,
                revoked,
            } => {
                acceptor.reload_users(table);
                for token in revoked {
                    token.cancel();
                }
            }
            #[cfg(feature = "server")]
            Self::Trojan {
                cert,
                stream_security,
                acceptor,
                table,
                revoked,
            } => {
                if let Some((resolver, key)) = cert {
                    resolver.store(key);
                }
                if let Some((slot, next)) = stream_security {
                    slot.store(Arc::new(next));
                }
                acceptor.reload_users(table);
                for token in revoked {
                    token.cancel();
                }
            }
            #[cfg(feature = "server")]
            Self::Vless {
                cert,
                stream_security,
                acceptor,
                table,
                revoked,
            } => {
                if let Some((resolver, key)) = cert {
                    resolver.store(key);
                }
                if let Some((slot, next)) = stream_security {
                    slot.store(Arc::new(next));
                }
                acceptor.reload_users(table);
                for token in revoked {
                    token.cancel();
                }
            }
            #[cfg(feature = "server")]
            Self::Hysteria2 {
                cert_resolver,
                cert,
                acceptor,
                table,
                bandwidth,
                revoked,
            } => {
                cert_resolver.store(cert);
                acceptor.reload_users_and_bandwidth(table, bandwidth);
                for token in revoked {
                    token.cancel();
                }
            }
            #[cfg(feature = "server")]
            Self::AnyTls {
                cert,
                stream_security,
                acceptor,
                table,
                padding,
                revoked,
            } => {
                if let Some((resolver, key)) = cert {
                    resolver.store(key);
                }
                if let Some((slot, next)) = stream_security {
                    slot.store(Arc::new(next));
                }
                acceptor.commit_reload(table, padding);
                for token in revoked {
                    token.cancel();
                }
            }
        }
    }
}

#[cfg(feature = "server")]
type PreparedSecurityReload = (
    Option<(Arc<ReloadableCertResolver>, Arc<rustls::sign::CertifiedKey>)>,
    Option<(Arc<ArcSwap<ServerStreamSecurity>>, ServerStreamSecurity)>,
);

#[cfg(feature = "server")]
fn server_config_for_resolver(
    resolver: &Arc<ReloadableCertResolver>,
    tls13_only: bool,
) -> Result<Arc<rustls::ServerConfig>, String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider);
    let builder = if tls13_only {
        builder
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|error| format!("failed to select TLS 1.3 protocol version: {error}"))?
    } else {
        builder
            .with_safe_default_protocol_versions()
            .map_err(|error| format!("failed to select TLS protocol versions: {error}"))?
    };
    let config = builder
        .with_no_client_auth()
        .with_cert_resolver(Arc::clone(resolver) as Arc<dyn rustls::server::ResolvesServerCert>);
    Ok(Arc::new(config))
}

#[cfg(feature = "server")]
fn prepare_carrier_security_reload(
    cur_security: &CarrierReloadSecurity,
    next_security: &ServerSecurityConfig,
    require_spliceable: bool,
    label: &str,
) -> Result<PreparedSecurityReload, String> {
    match (cur_security, next_security) {
        (CarrierReloadSecurity::Plain, ServerSecurityConfig::None) => {
            if require_spliceable {
                return Err(
                    "VLESS flow 'xtls-rprx-vision' requires TLS or REALITY security".into(),
                );
            }
            Ok((None, None))
        }
        (
            CarrierReloadSecurity::Tls {
                resolver,
                stream_security,
            },
            ServerSecurityConfig::Tls { cert_pem, key_pem },
        ) => {
            if require_spliceable && stream_security.is_none() {
                return Err(
                    "VLESS flow 'xtls-rprx-vision' requires TCP transport (not WebSocket or gRPC)"
                        .into(),
                );
            }
            let key = certified_key_from_pem(cert_pem, key_pem)?;
            let security_swap = match stream_security {
                Some(slot) => {
                    let currently_spliceable =
                        matches!(slot.load().as_ref(), ServerStreamSecurity::SpliceableTls(_));
                    if require_spliceable != currently_spliceable {
                        let cfg = server_config_for_resolver(resolver, require_spliceable)?;
                        let next_mode = if require_spliceable {
                            ServerStreamSecurity::SpliceableTls(cfg)
                        } else {
                            ServerStreamSecurity::Tls(tokio_rustls::TlsAcceptor::from(cfg))
                        };
                        Some((Arc::clone(slot), next_mode))
                    } else {
                        None
                    }
                }
                None => None,
            };
            Ok((Some((Arc::clone(resolver), key)), security_swap))
        }
        (CarrierReloadSecurity::Reality(cur_cfg), ServerSecurityConfig::Reality(next_cfg)) => {
            if cur_cfg != next_cfg {
                return Err(format!(
                    "changing {label} REALITY handshake parameters requires a server restart"
                ));
            }
            Ok((None, None))
        }
        _ => Err(format!(
            "changing {label} outer security mode requires a server restart"
        )),
    }
}

fn prepare_proxy_reload(
    spec: ProxySpec,
    has_tls: bool,
    #[cfg(feature = "server")] cert_resolver: Option<&Arc<ReloadableCertResolver>>,
    cur_users: Option<&(Arc<ArcSwap<ProxyUserTable>>, Arc<AtomicU64>)>,
    next_tls: Option<&(Vec<u8>, Vec<u8>)>,
    next_users: &[(String, String)],
) -> Result<PreparedInboundReload, String> {
    if next_tls.is_some() != has_tls {
        return Err("toggling proxy TLS termination requires a server restart".into());
    }
    if (!next_users.is_empty()) != cur_users.is_some() {
        return Err(
            "toggling proxy authentication between open and credentialed requires a server restart"
                .into(),
        );
    }
    #[cfg(feature = "server")]
    let cert = match (cert_resolver, next_tls) {
        (Some(resolver), Some((cert_pem, key_pem))) => {
            let key = certified_key_from_pem(cert_pem, key_pem)?;
            Some((Arc::clone(resolver), key))
        }
        _ => None,
    };
    #[cfg(not(feature = "server"))]
    if next_tls.is_some() {
        return Err("proxy TLS termination requires the `server` feature".into());
    }
    let (users, revoked) = match cur_users {
        Some((slot, _counter)) => {
            let current = slot.load();
            let (table, revoked) = current.reload_from(next_users)?;
            spec.check_users(&table)?;
            (Some((Arc::clone(slot), Arc::new(table))), revoked)
        }
        None => (None, Vec::new()),
    };
    Ok(PreparedInboundReload::Proxy {
        #[cfg(feature = "server")]
        cert,
        users,
        revoked,
    })
}

pub(super) struct ComposedInboundListener {
    pub(super) tag: Option<String>,
    pub(super) listen_addr: SocketAddr,
    pub(super) auth_failures: Option<Arc<AtomicU64>>,
    pub(super) reload: InboundReloadHandle,
    pub(super) kind: ComposedListenerKind,
}

/// Composes one [`CoreInboundListener`], deriving its keys and TLS config up
/// front so invalid credentials or PEM material fail before any socket binds.
pub(super) fn compose_inbound_listener(
    listener: CoreInboundListener,
    capacities: crate::CoreCapacityConfig,
) -> Result<ComposedInboundListener, String> {
    let capacities = capacities.sanitized();
    if let Some(tag) = &listener.tag {
        if tag.trim().is_empty() {
            return Err("inbound listener tag must not be empty".into());
        }
    }
    match listener.inbound {
        CoreInbound::Mixed => Ok(ComposedInboundListener {
            tag: listener.tag,
            listen_addr: listener.listen_addr,
            auth_failures: None,
            reload: InboundReloadHandle::Mixed,
            kind: ComposedListenerKind::Stream {
                strategy: InboundStrategy::Mixed,
                shadowsocks_udp: None,
            },
        }),
        CoreInbound::MixedProxy { tls, users, udp } => compose_proxy_inbound(
            listener.tag,
            listener.listen_addr,
            tls,
            users,
            ProxySpec::Mixed { udp },
        ),
        CoreInbound::Http { tls, users } => compose_proxy_inbound(
            listener.tag,
            listener.listen_addr,
            tls,
            users,
            ProxySpec::Http,
        ),
        CoreInbound::Socks5 { tls, users, udp } => compose_proxy_inbound(
            listener.tag,
            listener.listen_addr,
            tls,
            users,
            ProxySpec::Socks5 { udp },
        ),
        CoreInbound::Shadowsocks { cipher, users } => {
            let table = ShadowsocksUserTable::from_users(parse_cipher(&cipher)?, &users)?;
            let acceptor = Arc::new(ShadowsocksAcceptor::with_salt_capacity(
                Arc::new(table),
                capacities.replay_filter_capacity,
            ));
            let auth_failures = acceptor.auth_failures_handle();
            let reload = InboundReloadHandle::Shadowsocks {
                acceptor: Arc::clone(&acceptor),
            };
            Ok(ComposedInboundListener {
                tag: listener.tag,
                listen_addr: listener.listen_addr,
                auth_failures: Some(Arc::clone(&auth_failures)),
                reload,
                kind: ComposedListenerKind::Stream {
                    shadowsocks_udp: Some((acceptor.reloadable_users(), auth_failures)),
                    strategy: InboundStrategy::Shadowsocks(acceptor),
                },
            })
        }
        #[cfg(feature = "server")]
        CoreInbound::Trojan {
            security,
            transport,
            users,
        } => compose_trojan(
            listener.tag,
            listener.listen_addr,
            security,
            transport,
            users,
            capacities.replay_filter_capacity,
        ),
        #[cfg(feature = "server")]
        CoreInbound::Vless {
            security,
            transport,
            users,
        } => compose_vless(
            listener.tag,
            listener.listen_addr,
            security,
            transport,
            users,
            capacities.replay_filter_capacity,
        ),
        #[cfg(feature = "server")]
        CoreInbound::Hysteria2 {
            cert_pem,
            key_pem,
            users,
            options,
        } => compose_hysteria2(
            listener.tag,
            listener.listen_addr,
            cert_pem,
            key_pem,
            users,
            options,
            capacities,
        ),
        #[cfg(feature = "server")]
        CoreInbound::AnyTls {
            security,
            users,
            options,
        } => compose_anytls(
            listener.tag,
            listener.listen_addr,
            security,
            users,
            options,
            capacities,
        ),
    }
}

#[cfg(feature = "server")]
fn compose_trojan(
    tag: Option<String>,
    listen_addr: SocketAddr,
    security: ServerSecurityConfig,
    transport: ServerTransportConfig,
    users: Vec<(String, String)>,
    replay_capacity: usize,
) -> Result<ComposedInboundListener, String> {
    if matches!(security, ServerSecurityConfig::None) {
        return Err("Trojan inbound requires TLS or REALITY security".into());
    }
    let table = TrojanUserTable::from_users(&users)?;
    let auth_failures = Arc::new(AtomicU64::new(0));
    let protocol = Arc::new(TrojanProtocolAcceptor::new(
        table,
        Arc::clone(&auth_failures),
    ));
    let reload_transport = transport.clone();
    let (kind, reload_security) = compose_carrier_inbound(
        security,
        transport,
        false,
        Arc::clone(&auth_failures),
        replay_capacity,
        Arc::clone(&protocol) as Arc<dyn ServerProtocolAcceptor>,
    )?;
    Ok(ComposedInboundListener {
        tag,
        listen_addr,
        auth_failures: Some(auth_failures),
        reload: InboundReloadHandle::Trojan {
            transport: reload_transport,
            security: reload_security,
            acceptor: protocol,
        },
        kind,
    })
}

#[cfg(feature = "server")]
fn compose_vless(
    tag: Option<String>,
    listen_addr: SocketAddr,
    security: ServerSecurityConfig,
    transport: ServerTransportConfig,
    users: Vec<VlessInboundUser>,
    replay_capacity: usize,
) -> Result<ComposedInboundListener, String> {
    let table = VlessUserTable::from_users(&users)?;
    let require_spliceable = table.has_vision_users();
    if require_spliceable {
        if !matches!(transport, ServerTransportConfig::Tcp) {
            return Err(
                "VLESS flow 'xtls-rprx-vision' requires TCP transport (not WebSocket or gRPC)"
                    .into(),
            );
        }
        if matches!(security, ServerSecurityConfig::None) {
            return Err("VLESS flow 'xtls-rprx-vision' requires TLS or REALITY security".into());
        }
    }
    let auth_failures = Arc::new(AtomicU64::new(0));
    let protocol = Arc::new(VlessAcceptor::new(table, Arc::clone(&auth_failures)));
    let reload_transport = transport.clone();
    let (kind, reload_security) = compose_carrier_inbound(
        security,
        transport,
        require_spliceable,
        Arc::clone(&auth_failures),
        replay_capacity,
        Arc::clone(&protocol) as Arc<dyn ServerProtocolAcceptor>,
    )?;
    Ok(ComposedInboundListener {
        tag,
        listen_addr,
        auth_failures: Some(auth_failures),
        reload: InboundReloadHandle::Vless {
            transport: reload_transport,
            security: reload_security,
            acceptor: protocol,
        },
        kind,
    })
}

#[cfg(feature = "server")]
fn compose_carrier_inbound(
    security: ServerSecurityConfig,
    transport: ServerTransportConfig,
    require_spliceable: bool,
    auth_failures: Arc<AtomicU64>,
    replay_capacity: usize,
    protocol: Arc<dyn ServerProtocolAcceptor>,
) -> Result<(ComposedListenerKind, CarrierReloadSecurity), String> {
    match transport {
        ServerTransportConfig::Tcp => {
            let (security_slot, reload_security) = match security {
                ServerSecurityConfig::None => (
                    Arc::new(ArcSwap::from_pointee(ServerStreamSecurity::Plain)),
                    CarrierReloadSecurity::Plain,
                ),
                ServerSecurityConfig::Tls { cert_pem, key_pem } => {
                    let (stream_security, resolver) = if require_spliceable {
                        let (cfg, resolver) =
                            reloadable_server_tls13_config_from_pem(&cert_pem, &key_pem, &[])?;
                        (ServerStreamSecurity::SpliceableTls(cfg), resolver)
                    } else {
                        let (cfg, resolver) =
                            reloadable_server_config_from_pem(&cert_pem, &key_pem, &[])?;
                        (
                            ServerStreamSecurity::Tls(tokio_rustls::TlsAcceptor::from(cfg)),
                            resolver,
                        )
                    };
                    let slot = Arc::new(ArcSwap::from_pointee(stream_security));
                    (
                        Arc::clone(&slot),
                        CarrierReloadSecurity::Tls {
                            resolver,
                            stream_security: Some(slot),
                        },
                    )
                }
                ServerSecurityConfig::Reality(reality_cfg) => {
                    let reality = RealityServer::new_with_counter_and_replay(
                        &reality_cfg,
                        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                        Arc::clone(&auth_failures),
                        replay_capacity,
                    )?;
                    (
                        Arc::new(ArcSwap::from_pointee(ServerStreamSecurity::Reality(
                            Arc::new(reality),
                        ))),
                        CarrierReloadSecurity::Reality(reality_cfg),
                    )
                }
            };
            Ok((
                ComposedListenerKind::Stream {
                    strategy: InboundStrategy::Composed(
                        ComposedStreamInbound::with_shared_security(security_slot, None, protocol),
                    ),
                    shadowsocks_udp: None,
                },
                reload_security,
            ))
        }
        ServerTransportConfig::Ws {
            path,
            early_data_header_name,
        } => {
            let ws = WsServerConfig::new(path.as_deref(), early_data_header_name.as_deref())?;
            let (stream_security, reload_security) = match security {
                ServerSecurityConfig::None => {
                    (ServerStreamSecurity::Plain, CarrierReloadSecurity::Plain)
                }
                ServerSecurityConfig::Tls { cert_pem, key_pem } => {
                    let (cfg, resolver) =
                        reloadable_server_config_from_pem(&cert_pem, &key_pem, &[b"http/1.1"])?;
                    (
                        ServerStreamSecurity::Tls(tokio_rustls::TlsAcceptor::from(cfg)),
                        CarrierReloadSecurity::Tls {
                            resolver,
                            stream_security: None,
                        },
                    )
                }
                ServerSecurityConfig::Reality(reality_cfg) => {
                    let reality = RealityServer::new_with_counter_and_replay(
                        &reality_cfg,
                        vec![b"http/1.1".to_vec()],
                        Arc::clone(&auth_failures),
                        replay_capacity,
                    )?;
                    (
                        ServerStreamSecurity::Reality(Arc::new(reality)),
                        CarrierReloadSecurity::Reality(reality_cfg),
                    )
                }
            };
            Ok((
                ComposedListenerKind::Stream {
                    strategy: InboundStrategy::Composed(ComposedStreamInbound::new(
                        stream_security,
                        Some(ws),
                        protocol,
                    )),
                    shadowsocks_udp: None,
                },
                reload_security,
            ))
        }
        ServerTransportConfig::Grpc { service_name } => {
            let grpc = GrpcServerConfig::new(service_name.as_deref())?;
            let (grpc_security, reload_security) = match security {
                ServerSecurityConfig::None => {
                    (GrpcServerSecurity::Plain, CarrierReloadSecurity::Plain)
                }
                ServerSecurityConfig::Tls { cert_pem, key_pem } => {
                    let (cfg, resolver) =
                        reloadable_server_config_from_pem(&cert_pem, &key_pem, &[b"h2"])?;
                    (
                        GrpcServerSecurity::Tls(tokio_rustls::TlsAcceptor::from(cfg)),
                        CarrierReloadSecurity::Tls {
                            resolver,
                            stream_security: None,
                        },
                    )
                }
                ServerSecurityConfig::Reality(reality_cfg) => {
                    let reality = RealityServer::new_with_counter_and_replay(
                        &reality_cfg,
                        vec![b"h2".to_vec()],
                        Arc::clone(&auth_failures),
                        replay_capacity,
                    )?;
                    (
                        GrpcServerSecurity::Reality(Arc::new(reality)),
                        CarrierReloadSecurity::Reality(reality_cfg),
                    )
                }
            };
            Ok((
                ComposedListenerKind::Grpc {
                    inbound: ComposedGrpcInbound {
                        security: grpc_security,
                        grpc,
                        protocol: protocol as Arc<dyn InboundAcceptor>,
                    },
                },
                reload_security,
            ))
        }
    }
}

#[cfg(feature = "server")]
fn compose_hysteria2(
    tag: Option<String>,
    listen_addr: SocketAddr,
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
    users: Vec<(String, String)>,
    options: Hysteria2ServerOptions,
    capacities: crate::CoreCapacityConfig,
) -> Result<ComposedInboundListener, String> {
    let table = Hysteria2UserTable::from_users(&users)?;
    let (tls, cert_resolver) = reloadable_server_config_from_pem(&cert_pem, &key_pem, &[b"h3"])?;
    let acceptor = Arc::new(
        Hysteria2Acceptor::with_options(tls, table, &options)?.with_capacities(
            capacities.hysteria2_max_connections,
            capacities.hysteria2_max_pre_auth,
            capacities.hysteria2_max_refused_linger,
        ),
    );
    Ok(ComposedInboundListener {
        tag,
        listen_addr,
        auth_failures: Some(acceptor.auth_failures_handle()),
        reload: InboundReloadHandle::Hysteria2 {
            cert_resolver,
            acceptor: Arc::clone(&acceptor),
        },
        kind: ComposedListenerKind::Hysteria2 { acceptor },
    })
}

#[cfg(feature = "server")]
fn compose_anytls(
    tag: Option<String>,
    listen_addr: SocketAddr,
    security: ServerSecurityConfig,
    users: Vec<(String, String)>,
    options: AnyTlsServerOptions,
    capacities: crate::CoreCapacityConfig,
) -> Result<ComposedInboundListener, String> {
    let table = AnyTlsUserTable::from_users(&users)?;
    let padding = parse_server_padding(&options)?;
    let auth_failures = Arc::new(AtomicU64::new(0));
    let (security_slot, reload_security) = match security {
        ServerSecurityConfig::None => {
            return Err("AnyTLS inbound requires TLS or REALITY security".into());
        }
        ServerSecurityConfig::Tls { cert_pem, key_pem } => {
            let (cfg, resolver) = reloadable_server_config_from_pem(&cert_pem, &key_pem, &[])?;
            let slot = Arc::new(ArcSwap::from_pointee(ServerStreamSecurity::Tls(
                tokio_rustls::TlsAcceptor::from(cfg),
            )));
            (
                Arc::clone(&slot),
                CarrierReloadSecurity::Tls {
                    resolver,
                    stream_security: Some(slot),
                },
            )
        }
        ServerSecurityConfig::Reality(reality_cfg) => {
            let reality = RealityServer::new_with_counter_and_replay(
                &reality_cfg,
                vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                Arc::clone(&auth_failures),
                capacities.replay_filter_capacity,
            )?;
            (
                Arc::new(ArcSwap::from_pointee(ServerStreamSecurity::Reality(
                    Arc::new(reality),
                ))),
                CarrierReloadSecurity::Reality(reality_cfg),
            )
        }
    };
    let acceptor = Arc::new(AnyTlsAcceptor::new(
        security_slot,
        table,
        padding,
        Arc::clone(&auth_failures),
        capacities.anytls_max_connections,
    ));
    Ok(ComposedInboundListener {
        tag,
        listen_addr,
        auth_failures: Some(auth_failures),
        reload: InboundReloadHandle::AnyTls {
            security: reload_security,
            acceptor: Arc::clone(&acceptor),
        },
        kind: ComposedListenerKind::AnyTls { acceptor },
    })
}

#[derive(Clone, Copy)]
pub(super) enum ProxySpec {
    Http,
    Socks5 { udp: bool },
    Mixed { udp: bool },
}

impl ProxySpec {
    /// Whether every user of `table` can sign in over each protocol the
    /// listener speaks.
    fn check_users(self, table: &ProxyUserTable) -> Result<(), String> {
        if matches!(self, Self::Http | Self::Mixed { .. }) {
            table.validate_http_basic()?;
        }
        if matches!(self, Self::Socks5 { .. } | Self::Mixed { .. }) {
            table.validate_socks5()?;
        }
        Ok(())
    }
}

fn compose_proxy_inbound(
    tag: Option<String>,
    listen_addr: SocketAddr,
    tls_pem: Option<(Vec<u8>, Vec<u8>)>,
    users: Vec<(String, String)>,
    spec: ProxySpec,
) -> Result<ComposedInboundListener, String> {
    let user_slot = if users.is_empty() {
        None
    } else {
        let table = ProxyUserTable::from_users(&users)?;
        spec.check_users(&table)?;
        let counter = table.auth_failures_handle();
        Some((Arc::new(ArcSwap::from_pointee(table)), counter))
    };
    let requires_auth = user_slot.is_some();
    let auth_failures = user_slot.as_ref().map(|(_, counter)| Arc::clone(counter));
    let has_tls = tls_pem.is_some();

    #[cfg(feature = "server")]
    let (tls, cert_resolver) = match tls_pem {
        Some((cert_pem, key_pem)) => {
            let alpn: &[&[u8]] = match spec {
                ProxySpec::Http => &[b"http/1.1"],
                ProxySpec::Socks5 { .. } | ProxySpec::Mixed { .. } => &[],
            };
            let (config, resolver) = reloadable_server_config_from_pem(&cert_pem, &key_pem, alpn)?;
            (
                Some(tokio_rustls::TlsAcceptor::from(config)),
                Some(resolver),
            )
        }
        None => (None, None),
    };
    #[cfg(not(feature = "server"))]
    if tls_pem.is_some() {
        return Err("proxy TLS termination requires the `server` feature".into());
    }

    let slot_only = user_slot.as_ref().map(|(slot, _)| Arc::clone(slot));
    let mode = match spec {
        ProxySpec::Http => ProxyInboundMode::Http(match slot_only {
            Some(slot) => HttpProxyAcceptor::with_reloadable_users(slot),
            None => HttpProxyAcceptor::new(),
        }),
        ProxySpec::Socks5 { udp } => {
            ProxyInboundMode::Socks5(Socks5Acceptor::configured_reloadable(slot_only, udp))
        }
        ProxySpec::Mixed { udp } => {
            let http = match slot_only.clone() {
                Some(slot) => HttpProxyAcceptor::with_reloadable_users(slot),
                None => HttpProxyAcceptor::new(),
            };
            let socks5 = Socks5Acceptor::configured_reloadable(slot_only, udp);
            ProxyInboundMode::Mixed { http, socks5 }
        }
    };

    Ok(ComposedInboundListener {
        tag,
        listen_addr,
        auth_failures,
        reload: InboundReloadHandle::Proxy {
            spec,
            has_tls,
            #[cfg(feature = "server")]
            cert_resolver,
            users: user_slot,
        },
        kind: ComposedListenerKind::Stream {
            strategy: InboundStrategy::Proxy(Arc::new(ComposedProxyInbound {
                #[cfg(feature = "server")]
                tls,
                requires_auth,
                mode,
            })),
            shadowsocks_udp: None,
        },
    })
}
