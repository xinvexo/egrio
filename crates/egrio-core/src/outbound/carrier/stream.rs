//! Shared stream carrier for proxy protocols whose framing rides a byte
//! stream (Trojan, VLESS): underlay dial (`ServerStream` via this host or
//! `dialer-proxy`), optional security layer (`Plain`, standard `TLS`, or
//! `REALITY`), and stream transport (`tcp`, `ws`, or `grpc`), plus a
//! record-boundary [`SpliceableStream`] path for XTLS Vision.

use std::sync::Arc;

use tokio::io::AsyncWriteExt;

use crate::egress::EgressRuntime;
use crate::outbound::carrier::grpc::{GrpcCarrier, GrpcConfig};
use crate::outbound::carrier::ws::{connect_ws, ws_host_header, WsConfig};
use crate::outbound::carrier::{dial_server, ServerStream};
use crate::outbound::{
    BoxedOutboundStream, CarrierDial, Dialer, OutboundError, OutboundResultExt, OutboundStage,
    WarmCarriers,
};
use crate::profile::{NodeTlsOptions, NodeTransportOptions, RealityNodeOptions};
use crate::tls::{
    unsupported_reality_option, PreparedRealityClient, RealityClient, RealityError,
    SpliceableStream, TlsClient, TlsClientOptions,
};

/// Default ALPN offered by a REALITY-over-TCP carrier when the profile omits
/// `alpn`: mirrors browser HTTPS ClientHello (`h2`, `http/1.1`) so REALITY
/// decoy servers negotiate matching `EncryptedExtensions` lengths.
const DEFAULT_REALITY_TCP_ALPN: [&[u8]; 2] = [b"h2", b"http/1.1"];

/// Default ALPN offered by a WebSocket-over-TLS carrier when the profile does
/// not specify `alpn`: RFC 6455 Upgrade runs on HTTP/1.1, so negotiating `h2`
/// would fail the handshake.
const DEFAULT_WS_ALPN: [&[u8]; 1] = [b"http/1.1"];

/// Default ALPN offered by a gRPC-over-TLS carrier: gRPC rides HTTP/2.
const DEFAULT_GRPC_ALPN: [&[u8]; 1] = [b"h2"];

/// Security layer shared by `StreamCarrier` and `GrpcCarrier`.
pub(super) enum SecurityLayer {
    Plain,
    Tls(TlsClient),
    Reality(RealityClient),
}

/// Pre-dial security state produced *before* opening the TCP carrier so any
/// expensive ephemeral cryptography (REALITY `ML-KEM-768` + `X25519` keygen)
/// finishes before the TCP `SYN` goes on the wire.
pub(super) enum PreparedSecurity<'a> {
    Plain,
    Tls(&'a TlsClient),
    Reality(PreparedRealityClient<'a>),
}

impl SecurityLayer {
    pub(super) fn sni(&self) -> Option<&str> {
        match self {
            Self::Plain => None,
            Self::Tls(tls) => Some(tls.server_name()),
            Self::Reality(reality) => Some(reality.server_name()),
        }
    }

    #[cfg(test)]
    pub(super) fn tls(&self) -> Option<&TlsClient> {
        match self {
            Self::Tls(tls) => Some(tls),
            Self::Plain | Self::Reality(_) => None,
        }
    }

    pub(super) fn map_reality_error(label: &'static str, error: RealityError) -> OutboundError {
        match error {
            RealityError::AuthFailed(message) => OutboundError::new(
                OutboundStage::HopAuth,
                format!("{label} REALITY authentication failed: {message}"),
            ),
            RealityError::Handshake(message) => OutboundError::new(
                OutboundStage::HopConnect,
                format!("{label} REALITY handshake failed: {message}"),
            ),
            RealityError::Io(io_err) => OutboundError::new(
                OutboundStage::HopConnect,
                format!("{label} REALITY I/O failed: {io_err}"),
            ),
        }
    }

    pub(super) fn prepare(
        &self,
        label: &'static str,
    ) -> Result<PreparedSecurity<'_>, OutboundError> {
        match self {
            Self::Plain => Ok(PreparedSecurity::Plain),
            Self::Tls(tls) => Ok(PreparedSecurity::Tls(tls)),
            Self::Reality(reality) => reality
                .prepare()
                .map(PreparedSecurity::Reality)
                .map_err(|error| Self::map_reality_error(label, error)),
        }
    }
}

impl PreparedSecurity<'_> {
    pub(super) async fn connect_stream(
        self,
        server: ServerStream,
        label: &'static str,
    ) -> Result<BoxedOutboundStream, OutboundError> {
        self.connect_stream_checked(server, label, |_| Ok(())).await
    }

    pub(super) async fn connect_stream_checked(
        self,
        server: ServerStream,
        label: &'static str,
        check_alpn: impl FnOnce(Option<&[u8]>) -> Result<(), OutboundError>,
    ) -> Result<BoxedOutboundStream, OutboundError> {
        match self {
            Self::Plain => {
                check_alpn(None)?;
                Ok(Box::new(server))
            }
            Self::Tls(tls) => {
                let stream = tls.connect(server).await.map_err(|error| {
                    OutboundError::new(
                        OutboundStage::HopConnect,
                        format!("{label} TLS handshake failed: {error}"),
                    )
                })?;
                check_alpn(stream.alpn_protocol())?;
                Ok(Box::new(stream))
            }
            Self::Reality(prepared) => {
                let stream = prepared
                    .connect(server)
                    .await
                    .map_err(|error| SecurityLayer::map_reality_error(label, error))?;
                check_alpn(stream.alpn_protocol())?;
                Ok(Box::new(stream))
            }
        }
    }

    pub(super) async fn connect_spliceable(
        self,
        server: ServerStream,
        label: &'static str,
    ) -> Result<Box<dyn SpliceableStream>, OutboundError> {
        match self {
            Self::Plain => Err(OutboundError::new(
                OutboundStage::Config,
                format!("{label} splice requires TLS or REALITY"),
            )),
            Self::Tls(tls) => {
                let stream = tls.connect_spliceable(server).await.map_err(|error| {
                    OutboundError::new(
                        OutboundStage::HopConnect,
                        format!("{label} TLS 1.3 handshake failed: {error}"),
                    )
                })?;
                Ok(Box::new(stream))
            }
            Self::Reality(prepared) => {
                let stream = prepared
                    .connect(server)
                    .await
                    .map_err(|error| SecurityLayer::map_reality_error(label, error))?;
                Ok(Box::new(stream))
            }
        }
    }
}

/// Protocol-level policy handed to [`StreamCarrier`] once when compiling a
/// proxy node, keeping protocol differences declarative rather than branching
/// on protocol names inside the carrier.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CarrierPolicy {
    /// Human-readable hop label for error diagnostics (e.g. `"Trojan proxy"`).
    pub(crate) label: &'static str,
    /// Whether TLS/REALITY is always active regardless of a `tls` option
    /// (Trojan = `true`; VLESS = `false`).
    pub(crate) require_tls: bool,
    /// Default ALPN when `network` is `tcp` and the profile omits `alpn`.
    pub(crate) default_tcp_alpn: &'static [&'static [u8]],
    /// Whether the protocol requires a spliceable outer TLS 1.3 stream (XTLS
    /// Vision).
    pub(crate) spliceable_tls: bool,
}

/// Compiled stream carrier for one proxy node: owns its warm TCP/TLS pool,
/// direct REALITY/spliceable dialer, or shared gRPC HTTP/2 carrier, shared
/// across every session on that node.
pub(crate) struct StreamCarrier {
    label: &'static str,
    transport: StreamTransport,
}

enum StreamTransport {
    TcpWarm {
        carriers: Arc<WarmCarriers>,
    },
    TcpDirect {
        host: String,
        port: u16,
        dialer: Dialer,
        security: SecurityLayer,
    },
    WsWarm {
        carriers: Arc<WarmCarriers>,
        ws: WsConfig,
    },
    WsReality {
        host: String,
        port: u16,
        dialer: Dialer,
        security: SecurityLayer,
        ws: WsConfig,
    },
    Grpc(GrpcCarrier),
}

fn warm_carriers(
    host: String,
    port: u16,
    dialer: Dialer,
    label: &'static str,
    tls: Option<TlsClient>,
) -> Arc<WarmCarriers> {
    Arc::new(WarmCarriers::new(CarrierDial {
        host,
        port,
        dialer,
        label,
        tls,
    }))
}

impl StreamCarrier {
    /// Returns the reason a node's carrier options are unsupported, if any.
    /// Shared between `proxy_support_issue` and [`Self::new`] so UI listing
    /// and dial-time validation never drift.
    pub(crate) fn unsupported_option(
        transport: &NodeTransportOptions,
        tls_enabled: bool,
        reality: Option<&RealityNodeOptions>,
        policy: CarrierPolicy,
    ) -> Option<String> {
        let tls_enabled = policy.require_tls || tls_enabled;
        match transport {
            NodeTransportOptions::Tcp => {}
            NodeTransportOptions::Ws(ws) => {
                if let Err(issue) = WsConfig::from_options("proxy.example", None, ws) {
                    return Some(issue);
                }
                if policy.spliceable_tls {
                    return Some("XTLS Vision requires 'network: tcp'".into());
                }
            }
            NodeTransportOptions::Grpc(grpc) => {
                if let Err(issue) =
                    GrpcConfig::from_options("proxy.example", None, grpc, tls_enabled)
                {
                    return Some(issue);
                }
                if policy.spliceable_tls {
                    return Some("XTLS Vision requires 'network: tcp'".into());
                }
            }
        }
        if let Some(issue) = unsupported_reality_option(reality, tls_enabled) {
            return Some(issue);
        }
        if !tls_enabled && policy.spliceable_tls {
            return Some("XTLS Vision requires TLS or REALITY".into());
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        host: String,
        port: u16,
        dialer: Dialer,
        tls_enabled: bool,
        tls: &NodeTlsOptions,
        transport: &NodeTransportOptions,
        reality: Option<&RealityNodeOptions>,
        policy: CarrierPolicy,
    ) -> Result<Self, String> {
        let tls_enabled = policy.require_tls || tls_enabled;
        if let Some(issue) = Self::unsupported_option(transport, tls_enabled, reality, policy) {
            return Err(issue);
        }

        let mut tls_opts = TlsClientOptions::from_node(tls);
        if tls_opts.server_name.is_none() {
            if let NodeTransportOptions::Ws(ws) = transport {
                tls_opts.server_name = ws_host_header(ws);
            }
        }

        if tls_enabled && tls.alpn.is_none() {
            let default_alpn: &[&[u8]] = match transport {
                NodeTransportOptions::Tcp if reality.is_some() => &DEFAULT_REALITY_TCP_ALPN,
                NodeTransportOptions::Tcp => policy.default_tcp_alpn,
                NodeTransportOptions::Ws(_) => &DEFAULT_WS_ALPN,
                NodeTransportOptions::Grpc(_) => &DEFAULT_GRPC_ALPN,
            };
            tls_opts.alpn = default_alpn
                .iter()
                .map(|protocol| protocol.to_vec())
                .collect();
        }

        let security = if !tls_enabled {
            SecurityLayer::Plain
        } else if let Some(reality) = reality {
            let client =
                RealityClient::new(&host, tls_opts.server_name.clone(), tls_opts.alpn, reality)
                    .map_err(|error| {
                        format!("invalid {} REALITY settings: {error}", policy.label)
                    })?;
            SecurityLayer::Reality(client)
        } else {
            let client = TlsClient::new(&host, &tls_opts)
                .map_err(|error| format!("invalid {} TLS settings: {error}", policy.label))?;
            SecurityLayer::Tls(client)
        };

        let transport = match transport {
            NodeTransportOptions::Tcp => {
                if policy.spliceable_tls || matches!(security, SecurityLayer::Reality(_)) {
                    StreamTransport::TcpDirect {
                        host,
                        port,
                        dialer,
                        security,
                    }
                } else {
                    let tls = match security {
                        SecurityLayer::Plain => None,
                        SecurityLayer::Tls(client) => Some(client),
                        SecurityLayer::Reality(_) => unreachable!(),
                    };
                    StreamTransport::TcpWarm {
                        carriers: warm_carriers(host, port, dialer, policy.label, tls),
                    }
                }
            }
            NodeTransportOptions::Ws(ws_opts) => {
                let ws = WsConfig::from_options(&host, tls_opts.server_name.as_deref(), ws_opts)?;
                match security {
                    SecurityLayer::Reality(_) => StreamTransport::WsReality {
                        host,
                        port,
                        dialer,
                        security,
                        ws,
                    },
                    SecurityLayer::Plain => StreamTransport::WsWarm {
                        carriers: warm_carriers(host, port, dialer, policy.label, None),
                        ws,
                    },
                    SecurityLayer::Tls(client) => StreamTransport::WsWarm {
                        carriers: warm_carriers(host, port, dialer, policy.label, Some(client)),
                        ws,
                    },
                }
            }
            NodeTransportOptions::Grpc(grpc_opts) => {
                let grpc = GrpcConfig::from_options(
                    &host,
                    tls_opts.server_name.as_deref(),
                    grpc_opts,
                    tls_enabled,
                )?;
                StreamTransport::Grpc(GrpcCarrier::new(
                    host,
                    port,
                    dialer,
                    policy.label,
                    security,
                    grpc,
                ))
            }
        };

        Ok(Self {
            label: policy.label,
            transport,
        })
    }

    /// Dials the carrier, runs any transport handshake (WebSocket Upgrade or
    /// gRPC HTTP/2 stream open), delivers `initial_data`, and returns the
    /// ready byte stream.
    pub(crate) async fn dial_stream(
        &self,
        egress: &EgressRuntime,
        initial_data: &[u8],
        lasting: bool,
    ) -> Result<BoxedOutboundStream, OutboundError> {
        match &self.transport {
            StreamTransport::TcpWarm { carriers } => {
                let mut stream = if lasting {
                    carriers.dial_lasting(egress).await?
                } else {
                    carriers.dial(egress).await?
                };
                write_initial(&mut stream, initial_data).await?;
                Ok(stream)
            }
            StreamTransport::TcpDirect {
                host,
                port,
                dialer,
                security,
            } => {
                let prepared = security.prepare(self.label)?;
                let server = dial_server(egress, dialer, host, *port, self.label, lasting).await?;
                let mut stream = prepared.connect_stream(server, self.label).await?;
                write_initial(&mut stream, initial_data).await?;
                Ok(stream)
            }
            StreamTransport::WsWarm { carriers, ws } => {
                let (stream, from_warm_pool) = carriers.dial_with_source(egress, lasting).await?;
                match connect_ws(stream, ws, initial_data, self.label).await {
                    Ok(ws_stream) => Ok(ws_stream),
                    Err(error) if from_warm_pool && error.stage == OutboundStage::HopConnect => {
                        let fresh = carriers.dial_fresh(egress, lasting).await?;
                        connect_ws(fresh, ws, initial_data, self.label).await
                    }
                    Err(error) => Err(error),
                }
            }
            StreamTransport::WsReality {
                host,
                port,
                dialer,
                security,
                ws,
            } => {
                let prepared = security.prepare(self.label)?;
                let server = dial_server(egress, dialer, host, *port, self.label, lasting).await?;
                let stream = prepared.connect_stream(server, self.label).await?;
                connect_ws(stream, ws, initial_data, self.label).await
            }
            StreamTransport::Grpc(grpc) => grpc.dial_stream(egress, initial_data).await,
        }
    }

    /// Dials a spliceable outer TLS 1.3 stream (`UnbufferedTlsStream` or
    /// `RealityTlsStream`) for XTLS Vision.
    pub(crate) async fn dial_spliceable(
        &self,
        egress: &EgressRuntime,
        lasting: bool,
    ) -> Result<Box<dyn SpliceableStream>, OutboundError> {
        match &self.transport {
            StreamTransport::TcpDirect {
                host,
                port,
                dialer,
                security,
            } => {
                let prepared = security.prepare(self.label)?;
                let server = dial_server(egress, dialer, host, *port, self.label, lasting).await?;
                prepared.connect_spliceable(server, self.label).await
            }
            _ => Err(OutboundError::new(
                OutboundStage::Config,
                format!("{} splice requires TCP with TLS or REALITY", self.label),
            )),
        }
    }

    /// Clears warm pre-dialed carriers or tears down a stranded shared gRPC
    /// HTTP/2 connection when the host network changes.
    pub(crate) fn network_changed(&self, change: &crate::egress::NetworkChange) {
        match &self.transport {
            StreamTransport::TcpWarm { carriers } | StreamTransport::WsWarm { carriers, .. } => {
                carriers.clear();
            }
            StreamTransport::Grpc(grpc) => grpc.network_changed(change),
            StreamTransport::TcpDirect { .. } | StreamTransport::WsReality { .. } => {}
        }
    }

    /// Runtime driving a shared multiplexed carrier, if any (gRPC).
    pub(crate) fn carrier_runtime(&self) -> Option<tokio::runtime::Id> {
        match &self.transport {
            StreamTransport::Grpc(grpc) => grpc.carrier_runtime(),
            StreamTransport::TcpWarm { .. }
            | StreamTransport::TcpDirect { .. }
            | StreamTransport::WsWarm { .. }
            | StreamTransport::WsReality { .. } => None,
        }
    }

    /// The TLS or REALITY server name (SNI) presented on dials, if encrypted.
    pub(crate) fn sni(&self) -> Option<&str> {
        match &self.transport {
            StreamTransport::TcpWarm { carriers } | StreamTransport::WsWarm { carriers, .. } => {
                carriers.tls().map(TlsClient::server_name)
            }
            StreamTransport::TcpDirect { security, .. }
            | StreamTransport::WsReality { security, .. } => security.sni(),
            StreamTransport::Grpc(grpc) => grpc.sni(),
        }
    }

    #[cfg(test)]
    pub(crate) fn tls(&self) -> Option<&TlsClient> {
        match &self.transport {
            StreamTransport::TcpWarm { carriers } | StreamTransport::WsWarm { carriers, .. } => {
                carriers.tls()
            }
            StreamTransport::TcpDirect { security, .. }
            | StreamTransport::WsReality { security, .. } => security.tls(),
            StreamTransport::Grpc(grpc) => grpc.tls(),
        }
    }
}

async fn write_initial(
    stream: &mut BoxedOutboundStream,
    initial_data: &[u8],
) -> Result<(), OutboundError> {
    if !initial_data.is_empty() {
        stream
            .write_all(initial_data)
            .await
            .at(OutboundStage::HopConnect)?;
        stream.flush().await.at(OutboundStage::HopConnect)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::profile::{GrpcTransportOptions, WsTransportOptions};
    use crate::tls::reality::test_support::generate_reality_keypair;

    use super::*;

    const TROJAN_POLICY: CarrierPolicy = CarrierPolicy {
        label: "Trojan proxy",
        require_tls: true,
        default_tcp_alpn: &[b"h2", b"http/1.1"],
        spliceable_tls: false,
    };

    #[test]
    fn ws_defaults_alpn_to_http11_and_falls_back_sni_to_host_header() {
        let carrier = StreamCarrier::new(
            "198.51.100.1".into(),
            443,
            Dialer::default(),
            true,
            &NodeTlsOptions::default(),
            &NodeTransportOptions::Ws(WsTransportOptions {
                path: Some("/trojan".into()),
                headers: vec![("Host".into(), "cdn.example".into())],
                ..Default::default()
            }),
            None,
            TROJAN_POLICY,
        )
        .unwrap();
        let tls = carrier.tls().expect("TLS enabled");
        assert_eq!(tls.server_name(), "cdn.example");
        assert_eq!(tls.alpn(), [b"http/1.1".to_vec()]);
    }

    #[test]
    fn grpc_defaults_alpn_to_h2() {
        let carrier = StreamCarrier::new(
            "proxy.example".into(),
            443,
            Dialer::default(),
            true,
            &NodeTlsOptions::default(),
            &NodeTransportOptions::Grpc(GrpcTransportOptions {
                service_name: Some("gun".into()),
            }),
            None,
            TROJAN_POLICY,
        )
        .unwrap();
        let tls = carrier.tls().expect("TLS enabled");
        assert_eq!(tls.server_name(), "proxy.example");
        assert_eq!(tls.alpn(), [b"h2".to_vec()]);
    }

    #[test]
    fn reality_supports_tcp_ws_and_grpc_and_reports_sni() {
        let (_, _, pub_b64) = generate_reality_keypair();
        for transport in [
            NodeTransportOptions::Tcp,
            NodeTransportOptions::Ws(WsTransportOptions::default()),
            NodeTransportOptions::Grpc(GrpcTransportOptions::default()),
        ] {
            let carrier = StreamCarrier::new(
                "198.51.100.9".into(),
                443,
                Dialer::default(),
                true,
                &NodeTlsOptions {
                    server_name: Some("www.example.com".into()),
                    ..Default::default()
                },
                &transport,
                Some(&RealityNodeOptions {
                    public_key: pub_b64.clone(),
                    short_id: Some("0123".into()),
                    ..Default::default()
                }),
                TROJAN_POLICY,
            )
            .expect("valid reality carrier");
            assert_eq!(carrier.sni(), Some("www.example.com"));
        }

        // VLESS policy has empty default_tcp_alpn for standard TLS, while
        // REALITY over TCP defaults to browser HTTPS ALPN (`h2`, `http/1.1`).
        let vless_policy = CarrierPolicy {
            label: "VLESS proxy",
            require_tls: false,
            default_tcp_alpn: &[],
            spliceable_tls: false,
        };
        let std_tls = StreamCarrier::new(
            "198.51.100.9".into(),
            443,
            Dialer::default(),
            true,
            &NodeTlsOptions {
                server_name: Some("www.example.com".into()),
                ..Default::default()
            },
            &NodeTransportOptions::Tcp,
            None,
            vless_policy,
        )
        .unwrap();
        assert!(std_tls.tls().unwrap().alpn().is_empty());

        let reality = StreamCarrier::new(
            "198.51.100.9".into(),
            443,
            Dialer::default(),
            true,
            &NodeTlsOptions {
                server_name: Some("www.example.com".into()),
                ..Default::default()
            },
            &NodeTransportOptions::Tcp,
            Some(&RealityNodeOptions {
                public_key: pub_b64,
                ..Default::default()
            }),
            vless_policy,
        )
        .unwrap();
        let StreamTransport::TcpDirect {
            security: SecurityLayer::Reality(client),
            ..
        } = &reality.transport
        else {
            panic!("expected TcpDirect REALITY");
        };
        assert_eq!(client.alpn(), &[b"h2".to_vec(), b"http/1.1".to_vec()]);
    }

    #[test]
    fn rejects_vision_over_non_tcp_and_plain_carriers() {
        let vision_policy = CarrierPolicy {
            label: "VLESS proxy",
            require_tls: false,
            default_tcp_alpn: &[],
            spliceable_tls: true,
        };
        assert!(StreamCarrier::unsupported_option(
            &NodeTransportOptions::Ws(WsTransportOptions::default()),
            true,
            None,
            vision_policy,
        )
        .is_some_and(|issue| issue.contains("network: tcp")));

        assert!(StreamCarrier::unsupported_option(
            &NodeTransportOptions::Tcp,
            false,
            None,
            vision_policy,
        )
        .is_some_and(|issue| issue.contains("TLS or REALITY")));
    }

    #[tokio::test]
    async fn ws_warm_retries_once_on_fresh_carrier_when_warm_upgrade_hits_eof() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        use crate::outbound::carrier::ws::test_support::{accept_ws_upgrade, accepted_to_stream};
        use crate::protocols::http::read_http_header;

        let vless_policy = CarrierPolicy {
            label: "VLESS proxy",
            require_tls: false,
            default_tcp_alpn: &[],
            spliceable_tls: false,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted_count = Arc::new(AtomicUsize::new(0));
        let count_for_server = Arc::clone(&accepted_count);

        let server = tokio::spawn(async move {
            // Connections 1 & 2: fresh dials that put WarmCarriers into repeated use.
            for expected in [b"one".as_slice(), b"two".as_slice()] {
                let (tcp, _) = listener.accept().await.unwrap();
                count_for_server.fetch_add(1, Ordering::SeqCst);
                let (_, _, early, ws) = accept_ws_upgrade(tcp).await.unwrap();
                let mut stream = accepted_to_stream(early, ws);
                let mut got = vec![0_u8; expected.len()];
                stream.read_exact(&mut got).await.unwrap();
                assert_eq!(got, expected);
                stream.write_all(b"ok").await.unwrap();
                stream.flush().await.unwrap();
            }

            // Connections 3 & 4: pre-warmed TCP sockets dialed ahead. Keep them
            // quiet before the dial so `Parked::quiet()` hands #3 out from the
            // warm pool, then close #3 right as its HTTP Upgrade arrives!
            let (mut warm_stale, _) = listener.accept().await.unwrap();
            count_for_server.fetch_add(1, Ordering::SeqCst);
            let (_warm_spare, _) = listener.accept().await.unwrap();
            count_for_server.fetch_add(1, Ordering::SeqCst);

            let stale_drop = tokio::spawn(async move {
                let _ = read_http_header(&mut warm_stale).await;
                drop(warm_stale);
            });

            // Connection 5: single fresh fallback dial after the warm socket
            // closed during WebSocket Upgrade (plus any replacement dial-ahead).
            let mut served_retry = false;
            while !served_retry {
                let (tcp, _) = listener.accept().await.unwrap();
                count_for_server.fetch_add(1, Ordering::SeqCst);
                let Ok(Ok((_, _, early, ws))) =
                    tokio::time::timeout(Duration::from_millis(300), accept_ws_upgrade(tcp)).await
                else {
                    // A background dial_ahead replacement socket sends no HTTP Upgrade yet.
                    continue;
                };
                let mut stream = accepted_to_stream(early, ws);
                let mut got = [0_u8; 5];
                stream.read_exact(&mut got).await.unwrap();
                assert_eq!(&got, b"three");
                stream.write_all(b"fresh").await.unwrap();
                stream.flush().await.unwrap();
                served_retry = true;
            }
            stale_drop.await.unwrap();
        });

        let ws_transport = NodeTransportOptions::Ws(WsTransportOptions {
            path: Some("/ws".into()),
            ..Default::default()
        });
        let carrier = StreamCarrier::new(
            "127.0.0.1".into(),
            port,
            Dialer::default(),
            false,
            &NodeTlsOptions::default(),
            &ws_transport,
            None,
            vless_policy,
        )
        .unwrap();
        let egress = EgressRuntime::default();

        for payload in [b"one".as_slice(), b"two".as_slice()] {
            let mut s = carrier.dial_stream(&egress, payload, false).await.unwrap();
            let mut ack = [0_u8; 2];
            s.read_exact(&mut ack).await.unwrap();
            assert_eq!(&ack, b"ok");
        }

        // Wait until both warm-ahead TCP sockets have been accepted and parked.
        for _ in 0..200 {
            if accepted_count.load(Ordering::SeqCst) >= 4 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;

        let mut retried = carrier.dial_stream(&egress, b"three", false).await.unwrap();
        let mut reply = [0_u8; 5];
        retried.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"fresh");
        server.await.unwrap();

        // A fresh (non-warm) dial whose WebSocket Upgrade hits EOF must fail
        // immediately without retrying a second time.
        let eof_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let eof_port = eof_listener.local_addr().unwrap().port();
        let eof_accepts = Arc::new(AtomicUsize::new(0));
        let eof_count = Arc::clone(&eof_accepts);
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = eof_listener.accept().await {
                eof_count.fetch_add(1, Ordering::SeqCst);
                let _ = read_http_header(&mut tcp).await;
                drop(tcp);
            }
        });
        let fresh_carrier = StreamCarrier::new(
            "127.0.0.1".into(),
            eof_port,
            Dialer::default(),
            false,
            &NodeTlsOptions::default(),
            &ws_transport,
            None,
            vless_policy,
        )
        .unwrap();
        let err = match fresh_carrier.dial_stream(&egress, b"once", false).await {
            Ok(_) => panic!("fresh EOF must fail without retry"),
            Err(err) => err,
        };
        assert_eq!(err.stage, OutboundStage::HopConnect);
        assert_eq!(eof_accepts.load(Ordering::SeqCst), 1);
    }
}
