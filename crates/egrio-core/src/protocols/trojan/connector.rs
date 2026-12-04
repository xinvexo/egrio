//! The Trojan client half, an `OutboundConnector`: dial the proxy over the
//! shared [`StreamCarrier`] (TCP or WebSocket/gRPC over TLS/REALITY), and
//! relay the plaintext duplex. The Trojan preamble folds the SOCKS target
//! header and any sniffed early data into the carrier's initial bytes, so on
//! TCP it rides the first TLS record and on WebSocket with `max-early-data` it
//! rides the Upgrade header; Trojan adds no per-frame layer over the carrier.
//! UDP associate rides the same carrier as a framed datagram stream: one
//! associate per UDP session, every frame carrying its own target (EIM), so a
//! single transport reaches every remote the client addresses.

use std::fmt;

use tokio::io::{ReadHalf, WriteHalf};

use crate::egress::EgressRuntime;
use crate::outbound::{
    BoxedOutboundStream, CarrierPolicy, DatagramError, DatagramFuture, Dialer, OutboundConnector,
    OutboundDatagramReceiver, OutboundDatagramSender, OutboundDatagramTransport, OutboundFuture,
    OutboundResultExt, OutboundStage, StreamCarrier,
};
use crate::profile::TrojanNodeOptions;
use crate::protocols::framed_udp::FramedWriteBuf;
use crate::protocols::trojan::codec::{
    append_udp_frame, encode_client_preamble, password_hash_hex, UdpFrameReader, CMD_CONNECT,
    CMD_UDP_ASSOCIATE,
};
use crate::target::ConnectTarget;

/// The ALPN a Trojan TCP hop offers when its profile names none. Trojan is
/// meant to pass as HTTPS, and browsers offer these two (RFC 7301); a
/// ClientHello without ALPN would stand out.
const DEFAULT_ALPN: [&[u8]; 2] = [b"h2", b"http/1.1"];

const TROJAN_CARRIER_POLICY: CarrierPolicy = CarrierPolicy {
    label: "Trojan proxy",
    require_tls: true,
    default_tcp_alpn: &DEFAULT_ALPN,
    spliceable_tls: false,
};

/// One Trojan proxy hop. The carrier/auth config is parsed once at compile
/// time; a missing password or unsupported option surfaces as a dial error,
/// never a silently dropped proxy.
pub(crate) struct TrojanConnector {
    host: String,
    port: u16,
    config: Result<TrojanClientConfig, String>,
    udp: bool,
}

/// Everything a Trojan dial needs beyond the server address: the precomputed
/// auth hash and the shared stream carrier.
struct TrojanClientConfig {
    hash: [u8; 56],
    carrier: StreamCarrier,
}

/// A transport, handshake, extension or trust option this connector does not
/// speak, which must fail loudly rather than connect with the wrong framing.
pub(crate) fn unsupported_option(options: &TrojanNodeOptions) -> Option<String> {
    StreamCarrier::unsupported_option(
        &options.transport,
        true,
        options.reality.as_ref(),
        TROJAN_CARRIER_POLICY,
    )
}

impl TrojanClientConfig {
    fn from_options(
        host: &str,
        port: u16,
        dialer: Dialer,
        options: &TrojanNodeOptions,
    ) -> Result<Self, String> {
        if options.password.is_empty() {
            return Err("Trojan password is required".into());
        }
        if let Some(issue) = unsupported_option(options) {
            return Err(issue);
        }
        let carrier = StreamCarrier::new(
            host.to_string(),
            port,
            dialer,
            true,
            &options.tls,
            &options.transport,
            options.reality.as_ref(),
            TROJAN_CARRIER_POLICY,
        )?;
        Ok(Self {
            hash: password_hash_hex(&options.password),
            carrier,
        })
    }
}

impl TrojanConnector {
    pub(crate) fn new(
        host: String,
        port: u16,
        dialer: Dialer,
        options: &TrojanNodeOptions,
    ) -> Self {
        Self {
            config: TrojanClientConfig::from_options(&host, port, dialer, options),
            host,
            port,
            udp: options.udp,
        }
    }

    fn config(&self) -> Result<&TrojanClientConfig, String> {
        self.config.as_ref().map_err(String::clone)
    }
}

impl fmt::Debug for TrojanConnector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never render the auth hash. `configured` distinguishes a valid profile
        // from one that will fail at dial.
        formatter
            .debug_struct("TrojanConnector")
            .field("server", &format_args!("{}:{}", self.host, self.port))
            .field(
                "sni",
                &self
                    .config
                    .as_ref()
                    .ok()
                    .and_then(|config| config.carrier.sni())
                    .unwrap_or("<unset>"),
            )
            .field("configured", &self.config.is_ok())
            .finish_non_exhaustive()
    }
}

impl OutboundConnector for TrojanConnector {
    fn connect_stream<'a>(
        &'a self,
        egress: &'a EgressRuntime,
        target: &'a ConnectTarget,
        early_data: &'a [u8],
    ) -> OutboundFuture<'a, BoxedOutboundStream> {
        Box::pin(async move {
            let config = self.config().at(OutboundStage::Config)?;
            let mut preamble = encode_client_preamble(&config.hash, CMD_CONNECT, target)
                .at(OutboundStage::Local)?;
            preamble.extend_from_slice(early_data);
            config.carrier.dial_stream(egress, &preamble, false).await
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        egress: &'a EgressRuntime,
        target: &'a ConnectTarget,
    ) -> OutboundFuture<'a, OutboundDatagramTransport> {
        Box::pin(async move {
            let config = self.config().at(OutboundStage::Config)?;
            // The request names the desired destination (trojan spec), the
            // association's first target: a server that opens its UDP session
            // for it resolves a name there. Every datagram frame below still
            // carries its own target, which keeps one associate
            // endpoint-independent (EIM).
            let preamble = encode_client_preamble(&config.hash, CMD_UDP_ASSOCIATE, target)
                .at(OutboundStage::Local)?;
            let stream = config.carrier.dial_stream(egress, &preamble, true).await?;

            let (read, write) = tokio::io::split(stream);
            Ok(OutboundDatagramTransport {
                sender: Box::new(TrojanDatagramSender {
                    writer: FramedWriteBuf::new(write),
                }),
                receiver: Box::new(TrojanDatagramReceiver {
                    read,
                    frames: UdpFrameReader::default(),
                }),
            })
        })
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn udp_enabled(&self) -> bool {
        self.udp
    }

    /// Carriers dialed ahead (or multiplexed H2 carriers) on the old network
    /// may be stranded.
    fn network_changed(&self, change: &crate::egress::NetworkChange, _egress: &EgressRuntime) {
        if let Ok(config) = &self.config {
            config.carrier.network_changed(change);
        }
    }

    fn carrier_runtime(&self) -> Option<tokio::runtime::Id> {
        self.config
            .as_ref()
            .ok()
            .and_then(|config| config.carrier.carrier_runtime())
    }
}

/// Frames datagrams onto the associate's write half via [`FramedWriteBuf`].
struct TrojanDatagramSender {
    writer: FramedWriteBuf<WriteHalf<BoxedOutboundStream>>,
}

impl OutboundDatagramSender for TrojanDatagramSender {
    fn send_cancellation(&self) -> crate::outbound::DatagramSendCancellation {
        crate::outbound::DatagramSendCancellation::MayLeavePartialFrame
    }

    fn send<'a>(&'a self, target: &'a ConnectTarget, payload: &'a [u8]) -> DatagramFuture<'a, ()> {
        Box::pin(async move {
            self.writer
                .send_one(|(), buf| append_udp_frame(buf, target, payload))
                .await
        })
    }

    fn send_batch<'a>(
        &'a self,
        datagrams: &'a [(ConnectTarget, Vec<u8>)],
    ) -> DatagramFuture<'a, ()> {
        Box::pin(async move {
            self.writer
                .send_batch(datagrams, |(), (target, payload), buf| {
                    append_udp_frame(buf, target, payload)
                })
                .await
        })
    }
}

/// Decodes response frames off the associate's read half. Each frame's
/// address is the origin the datagram came from, which the UDP session uses
/// for endpoint-independent filtering (EIF). A decode error ends the transport
/// — a length-framed stream cannot resync mid-frame — and a clean close at a
/// frame boundary is the `Ok(None)` end.
struct TrojanDatagramReceiver {
    read: ReadHalf<BoxedOutboundStream>,
    frames: UdpFrameReader,
}

impl OutboundDatagramReceiver for TrojanDatagramReceiver {
    fn recv(&mut self) -> DatagramFuture<'_, Option<(ConnectTarget, Vec<u8>)>> {
        Box::pin(async move {
            self.frames
                .read_frame(&mut self.read)
                .await
                .map_err(DatagramError::Carrier)
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::profile::{
        GrpcTransportOptions, NodeTlsOptions, NodeTransportOptions, RealityNodeOptions,
        WsTransportOptions,
    };
    use crate::tls::TlsClient;

    use super::*;

    fn tls(connector: &TrojanConnector) -> &TlsClient {
        connector
            .config()
            .expect("valid config")
            .carrier
            .tls()
            .expect("a Trojan carrier is TLS")
    }

    #[test]
    fn requires_a_password() {
        let connector = TrojanConnector::new(
            "proxy.example.com".into(),
            443,
            Dialer::default(),
            &TrojanNodeOptions::default(),
        );
        assert!(connector.config().is_err());
    }

    #[test]
    fn transports_and_reality_options_are_validated() {
        let config = |options| {
            TrojanConnector::new("proxy.example.com".into(), 443, Dialer::default(), &options)
        };
        assert!(config(TrojanNodeOptions {
            password: "x".into(),
            reality: Some(RealityNodeOptions {
                public_key: "invalid-short".into(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .config
        .is_err());
        assert!(config(TrojanNodeOptions {
            password: "x".into(),
            tls: NodeTlsOptions {
                server_name: Some("www.example.com".into()),
                ..Default::default()
            },
            reality: Some(RealityNodeOptions {
                public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
                short_id: Some("01ab".into()),
                ..Default::default()
            }),
            ..Default::default()
        })
        .config
        .is_ok());
        assert!(config(TrojanNodeOptions {
            password: "x".into(),
            transport: NodeTransportOptions::Ws(WsTransportOptions {
                path: Some("/trojan?ed=2048".into()),
                headers: vec![("Host".into(), "cdn.example".into())],
                ..Default::default()
            }),
            ..Default::default()
        })
        .config
        .is_ok());
        assert!(config(TrojanNodeOptions {
            password: "x".into(),
            transport: NodeTransportOptions::Grpc(GrpcTransportOptions {
                service_name: Some("trojan-gun".into()),
            }),
            ..Default::default()
        })
        .config
        .is_ok());
    }

    #[test]
    fn sni_defaults_to_the_server_host() {
        let connector = TrojanConnector::new(
            "proxy.example.com".into(),
            443,
            Dialer::default(),
            &TrojanNodeOptions {
                password: "pw".into(),
                ..Default::default()
            },
        );
        assert_eq!(tls(&connector).server_name(), "proxy.example.com");
        assert_eq!(
            tls(&connector).alpn(),
            [b"h2".to_vec(), b"http/1.1".to_vec()]
        );
    }

    #[test]
    fn an_alpn_the_profile_gives_is_used_as_given_even_when_empty() {
        for (alpn, expected) in [
            (Vec::<String>::new(), Vec::<Vec<u8>>::new()),
            (vec!["http/1.1".to_string()], vec![b"http/1.1".to_vec()]),
        ] {
            let connector = TrojanConnector::new(
                "proxy.example.com".into(),
                443,
                Dialer::default(),
                &TrojanNodeOptions {
                    password: "pw".into(),
                    tls: NodeTlsOptions {
                        alpn: Some(alpn),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            );
            assert_eq!(tls(&connector).alpn(), expected);
        }
    }

    #[test]
    fn reads_sni_insecure_and_alpn_options() {
        let connector = TrojanConnector::new(
            "1.2.3.4".into(),
            443,
            Dialer::default(),
            &TrojanNodeOptions {
                password: "pw".into(),
                tls: NodeTlsOptions {
                    server_name: Some("front.example.com".into()),
                    insecure: true,
                    alpn: Some(vec!["h2".into(), "http/1.1".into()]),
                },
                ..Default::default()
            },
        );
        assert_eq!(tls(&connector).server_name(), "front.example.com");
        assert_eq!(
            tls(&connector).alpn(),
            [b"h2".to_vec(), b"http/1.1".to_vec()]
        );
    }

    #[tokio::test]
    async fn trojan_datagram_sender_maps_invalid_target_to_rejected_and_preserves_siblings() {
        use tokio::io::duplex;

        use crate::outbound::DatagramOperation;

        let (client_io, mut server_io) = duplex(16 * 1024);
        let (_read, write) = tokio::io::split(Box::new(client_io) as BoxedOutboundStream);
        let sender = TrojanDatagramSender {
            writer: FramedWriteBuf::new(write),
        };
        let bad = ConnectTarget {
            host: "fe80::1%en0".into(),
            port: 53,
        };
        let good = ConnectTarget {
            host: "8.8.8.8".into(),
            port: 53,
        };

        let err = sender
            .send(&bad, b"drop-me")
            .await
            .expect_err("scoped IPv6 rejected");
        assert!(matches!(err, DatagramError::Rejected(_)));
        assert!(err.is_packet_error(DatagramOperation::Send));

        let batch = vec![
            (bad, b"bad".to_vec()),
            (good.clone(), b"one".to_vec()),
            (good.clone(), b"two".to_vec()),
        ];
        let err = sender
            .send_batch(&batch)
            .await
            .expect_err("batch reports rejected item");
        assert!(matches!(err, DatagramError::Rejected(_)));
        drop((_read, sender));

        let mut reader = UdpFrameReader::default();
        assert_eq!(
            reader.read_frame(&mut server_io).await.unwrap(),
            Some((good.clone(), b"one".to_vec()))
        );
        assert_eq!(
            reader.read_frame(&mut server_io).await.unwrap(),
            Some((good, b"two".to_vec()))
        );
        assert!(reader.read_frame(&mut server_io).await.unwrap().is_none());
    }
}
