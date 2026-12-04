//! The VLESS v0 client half, an `OutboundConnector`: dials the proxy over the
//! shared [`StreamCarrier`] (Plain TCP, TLS, REALITY, WebSocket, or gRPC),
//! prepends the VLESS v0 request header (and sniffed early data), lazily
//! strips the response header via [`VlessStream`] (or runs XTLS Vision framing
//! and lossless outer-TLS splice via [`VisionStream`]), and relays UDP
//! datagrams via XUDP (`CommandMux = 0x03`).

use std::fmt;

use uuid::Uuid;

use crate::egress::EgressRuntime;
use crate::outbound::{
    BoxedOutboundStream, CarrierPolicy, Dialer, OutboundConnector, OutboundDatagramTransport,
    OutboundFuture, OutboundResultExt, OutboundStage, StreamCarrier,
};
use crate::profile::VlessNodeOptions;
use crate::protocols::vless::codec::{
    encode_addons, encode_request_header, VlessStream, CMD_MUX, CMD_TCP, VISION_FLOW,
    VISION_FLOW_UDP443,
};
use crate::protocols::vless::vision::VisionStream;
use crate::protocols::vless::xudp::new_xudp_transport;
use crate::target::ConnectTarget;

fn carrier_policy(vision: bool) -> CarrierPolicy {
    CarrierPolicy {
        label: "VLESS proxy",
        require_tls: false,
        default_tcp_alpn: &[],
        spliceable_tls: vision,
    }
}

/// Parses the optional `flow` option: returns `Ok(true)` for Vision
/// (`xtls-rprx-vision` / `xtls-rprx-vision-udp443`), `Ok(false)` when empty or
/// omitted, and `Err(reason)` for legacy or unknown flows.
fn parse_vision_flow(flow: Option<&str>) -> Result<bool, String> {
    let Some(flow) = flow.filter(|s| !s.is_empty()) else {
        return Ok(false);
    };
    match flow {
        VISION_FLOW | VISION_FLOW_UDP443 => Ok(true),
        other => Err(format!("VLESS flow '{other}' is not supported")),
    }
}

/// One VLESS proxy hop. Configuration errors are preserved at compile time so
/// every dial fails cleanly at `OutboundStage::Config`.
pub(crate) struct VlessConnector {
    host: String,
    port: u16,
    config: Result<VlessClientConfig, String>,
    udp: bool,
}

struct VlessClientConfig {
    uuid: [u8; 16],
    addons: Vec<u8>,
    vision: bool,
    carrier: StreamCarrier,
}

/// Validates VLESS protocol options and delegates transport/security option
/// validation to [`StreamCarrier::unsupported_option`]. Shared between
/// `proxy_support_issue` and [`VlessClientConfig::from_options`].
pub(crate) fn unsupported_option(options: &VlessNodeOptions) -> Option<String> {
    let vision = match parse_vision_flow(options.flow.as_deref()) {
        Ok(vision) => vision,
        Err(issue) => return Some(issue),
    };
    StreamCarrier::unsupported_option(
        &options.transport,
        options.tls,
        options.reality.as_ref(),
        carrier_policy(vision),
    )
}

impl VlessClientConfig {
    fn from_options(
        host: &str,
        port: u16,
        dialer: Dialer,
        options: &VlessNodeOptions,
    ) -> Result<Self, String> {
        if options.uuid.is_empty() {
            return Err("VLESS uuid is required".into());
        }
        let uuid = Uuid::parse_str(&options.uuid)
            .map_err(|error| format!("invalid VLESS uuid: {error}"))?;
        if let Some(issue) = unsupported_option(options) {
            return Err(issue);
        }
        let vision = parse_vision_flow(options.flow.as_deref())?;
        // Both `xtls-rprx-vision` and `xtls-rprx-vision-udp443` send the
        // canonical wire flow string `"xtls-rprx-vision"`.
        let addons = encode_addons(vision.then_some(VISION_FLOW))?;
        let carrier = StreamCarrier::new(
            host.to_string(),
            port,
            dialer,
            options.tls,
            &options.tls_opts,
            &options.transport,
            options.reality.as_ref(),
            carrier_policy(vision),
        )?;
        Ok(Self {
            uuid: *uuid.as_bytes(),
            addons,
            vision,
            carrier,
        })
    }
}

impl VlessConnector {
    pub(crate) fn new(host: String, port: u16, dialer: Dialer, options: &VlessNodeOptions) -> Self {
        Self {
            config: VlessClientConfig::from_options(&host, port, dialer, options),
            host,
            port,
            udp: options.udp,
        }
    }

    fn config(&self) -> Result<&VlessClientConfig, String> {
        self.config.as_ref().map_err(String::clone)
    }
}

impl fmt::Debug for VlessConnector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never render the UUID credential.
        formatter
            .debug_struct("VlessConnector")
            .field("server", &format_args!("{}:{}", self.host, self.port))
            .field(
                "sni",
                &self
                    .config
                    .as_ref()
                    .ok()
                    .and_then(|config| config.carrier.sni())
                    .unwrap_or("<plain>"),
            )
            .field("configured", &self.config.is_ok())
            .finish_non_exhaustive()
    }
}

impl OutboundConnector for VlessConnector {
    fn connect_stream<'a>(
        &'a self,
        egress: &'a EgressRuntime,
        target: &'a ConnectTarget,
        early_data: &'a [u8],
    ) -> OutboundFuture<'a, BoxedOutboundStream> {
        Box::pin(async move {
            let config = self.config().at(OutboundStage::Config)?;
            let header = encode_request_header(&config.uuid, &config.addons, CMD_TCP, Some(target))
                .at(OutboundStage::Local)?;
            if config.vision {
                let outer = config.carrier.dial_spliceable(egress, false).await?;
                let vision = VisionStream::connect(outer, config.uuid, &header, early_data).await?;
                Ok(Box::new(vision) as BoxedOutboundStream)
            } else {
                let mut preamble = header;
                preamble.extend_from_slice(early_data);
                let stream = config.carrier.dial_stream(egress, &preamble, false).await?;
                Ok(Box::new(VlessStream::new(stream)) as BoxedOutboundStream)
            }
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        egress: &'a EgressRuntime,
        target: &'a ConnectTarget,
    ) -> OutboundFuture<'a, OutboundDatagramTransport> {
        Box::pin(async move {
            let config = self.config().at(OutboundStage::Config)?;
            let header = encode_request_header(&config.uuid, &config.addons, CMD_MUX, None)
                .at(OutboundStage::Local)?;
            let vless: BoxedOutboundStream = if config.vision {
                let outer = config.carrier.dial_spliceable(egress, true).await?;
                Box::new(VisionStream::connect(outer, config.uuid, &header, &[]).await?)
            } else {
                let stream = config.carrier.dial_stream(egress, &header, true).await?;
                Box::new(VlessStream::new(stream))
            };
            Ok(new_xudp_transport(vless, target.clone()))
        })
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn udp_enabled(&self) -> bool {
        self.udp
    }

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

#[cfg(test)]
mod tests {
    use crate::profile::{
        GrpcTransportOptions, NodeTlsOptions, NodeTransportOptions, RealityNodeOptions,
        WsTransportOptions,
    };
    use crate::tls::reality::test_support::generate_reality_keypair;

    use super::*;

    const SAMPLE_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

    #[test]
    fn requires_valid_uuid_and_never_exposes_it_in_debug() {
        let missing = VlessConnector::new(
            "proxy.example".into(),
            443,
            Dialer::default(),
            &VlessNodeOptions::default(),
        );
        let Err(error) = missing.config() else {
            panic!("missing uuid must fail");
        };
        assert!(error.contains("uuid"), "{error}");

        let bad = VlessConnector::new(
            "proxy.example".into(),
            443,
            Dialer::default(),
            &VlessNodeOptions {
                uuid: "not-a-uuid".into(),
                ..Default::default()
            },
        );
        let Err(error) = bad.config() else {
            panic!("invalid uuid must fail");
        };
        assert!(error.contains("uuid"), "{error}");

        let ok = VlessConnector::new(
            "proxy.example".into(),
            443,
            Dialer::default(),
            &VlessNodeOptions {
                uuid: SAMPLE_UUID.into(),
                tls: true,
                ..Default::default()
            },
        );
        assert!(ok.config().is_ok());
        assert!(!format!("{ok:?}").contains(SAMPLE_UUID));
    }

    #[test]
    fn defaults_to_plain_unless_tls_is_true_and_keeps_tcp_alpn_empty() {
        let plain = VlessConnector::new(
            "proxy.example".into(),
            80,
            Dialer::default(),
            &VlessNodeOptions {
                uuid: SAMPLE_UUID.into(),
                ..Default::default()
            },
        );
        assert!(plain.config().unwrap().carrier.tls().is_none());

        let tls = VlessConnector::new(
            "proxy.example".into(),
            443,
            Dialer::default(),
            &VlessNodeOptions {
                uuid: SAMPLE_UUID.into(),
                tls: true,
                tls_opts: NodeTlsOptions {
                    server_name: Some("sni.example".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        let client = tls.config().unwrap().carrier.tls().expect("TLS enabled");
        assert_eq!(client.server_name(), "sni.example");
        assert!(client.alpn().is_empty());
    }

    #[test]
    fn validates_vless_vision_reality_and_shared_carrier_options() {
        let make =
            |opts| VlessConnector::new("proxy.example".into(), 443, Dialer::default(), &opts);
        let (_, _, pub_b64) = generate_reality_keypair();

        for ok in [
            VlessNodeOptions {
                uuid: SAMPLE_UUID.into(),
                tls: true,
                udp: true,
                transport: NodeTransportOptions::Tcp,
                ..Default::default()
            },
            VlessNodeOptions {
                uuid: SAMPLE_UUID.into(),
                tls: true,
                flow: Some("xtls-rprx-vision".into()),
                tls_opts: NodeTlsOptions {
                    server_name: Some("www.example.com".into()),
                    ..Default::default()
                },
                reality: Some(RealityNodeOptions {
                    public_key: pub_b64.clone(),
                    short_id: Some("01ab".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            VlessNodeOptions {
                uuid: SAMPLE_UUID.into(),
                tls: true,
                flow: Some("xtls-rprx-vision-udp443".into()),
                tls_opts: NodeTlsOptions {
                    server_name: Some("www.example.com".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
            VlessNodeOptions {
                uuid: SAMPLE_UUID.into(),
                tls: true,
                transport: NodeTransportOptions::Ws(WsTransportOptions {
                    path: Some("/vless?ed=2048".into()),
                    headers: vec![("Host".into(), "cdn.example".into())],
                    ..Default::default()
                }),
                ..Default::default()
            },
            VlessNodeOptions {
                uuid: SAMPLE_UUID.into(),
                tls: true,
                transport: NodeTransportOptions::Grpc(GrpcTransportOptions {
                    service_name: Some("vless-gun".into()),
                }),
                ..Default::default()
            },
        ] {
            assert!(make(ok.clone()).config.is_ok(), "should accept {ok:?}");
        }

        // Vision udp443 alias encodes canonical `"xtls-rprx-vision"` in addons.
        let udp443 = make(VlessNodeOptions {
            uuid: SAMPLE_UUID.into(),
            tls: true,
            flow: Some("xtls-rprx-vision-udp443".into()),
            ..Default::default()
        });
        let expected_addons = encode_addons(Some(VISION_FLOW)).unwrap();
        assert_eq!(udp443.config().unwrap().addons, expected_addons);

        for (bad, expected) in [
            (
                VlessNodeOptions {
                    uuid: SAMPLE_UUID.into(),
                    tls: true,
                    flow: Some("xtls-rprx-direct".into()),
                    ..Default::default()
                },
                "xtls-rprx-direct",
            ),
            (
                VlessNodeOptions {
                    uuid: SAMPLE_UUID.into(),
                    tls: false,
                    flow: Some("xtls-rprx-vision".into()),
                    ..Default::default()
                },
                "TLS or REALITY",
            ),
            (
                VlessNodeOptions {
                    uuid: SAMPLE_UUID.into(),
                    tls: true,
                    flow: Some("xtls-rprx-vision".into()),
                    transport: NodeTransportOptions::Ws(WsTransportOptions::default()),
                    ..Default::default()
                },
                "network: tcp",
            ),
            (
                VlessNodeOptions {
                    uuid: SAMPLE_UUID.into(),
                    tls: true,
                    flow: Some("xtls-rprx-vision".into()),
                    transport: NodeTransportOptions::Grpc(GrpcTransportOptions::default()),
                    ..Default::default()
                },
                "network: tcp",
            ),
            (
                VlessNodeOptions {
                    uuid: SAMPLE_UUID.into(),
                    tls: false,
                    reality: Some(RealityNodeOptions {
                        public_key: pub_b64,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                "tls: true",
            ),
        ] {
            let Err(error) = make(bad.clone()).config else {
                panic!("must reject {bad:?}");
            };
            assert!(error.contains(expected), "{bad:?} -> {error}");
        }
    }
}
