//! The WireGuard node as an `OutboundConnector`: one session to its configured
//! peer, opened on demand via `TunnelSession` (`outbound::Shared`) and shared
//! across every TCP connection and UDP association routed through the node.

use std::fmt;
use std::sync::Arc;

use super::config::{ParsedConfig, ParsedOptions};
use super::noise::Tai64nGenerator;
use super::tunnel;
use crate::egress::{EgressRuntime, NetworkChange};
use crate::outbound::{
    BoxedOutboundStream, Dialer, OutboundConnector, OutboundDatagramTransport, OutboundError,
    OutboundFuture, OutboundStage,
};
use crate::profile::WireGuardNodeOptions;
use crate::protocols::tunnel::TunnelSession;
use crate::target::ConnectTarget;

pub(crate) fn unsupported_option(options: &WireGuardNodeOptions) -> Option<String> {
    ParsedOptions::parse(options).err()
}

pub(crate) struct WireGuardConnector {
    config: Result<Arc<ParsedConfig>, String>,
    dialer: Dialer,
    udp: bool,
    tai64n: Arc<Tai64nGenerator>,
    session: TunnelSession,
}

impl WireGuardConnector {
    pub(crate) fn new(
        host: String,
        port: u16,
        dialer: Dialer,
        options: &WireGuardNodeOptions,
    ) -> Self {
        Self {
            config: ParsedConfig::parse(&host, port, options).map(Arc::new),
            dialer,
            udp: options.udp,
            tai64n: Arc::new(Tai64nGenerator::default()),
            session: TunnelSession::new(),
        }
    }

    fn config(&self) -> Result<&Arc<ParsedConfig>, OutboundError> {
        self.config
            .as_ref()
            .map_err(|error| OutboundError::new(OutboundStage::Config, error.clone()))
    }

    #[cfg(test)]
    pub(super) fn clear_cached_activity_for_test(&self) {
        self.session.clear_cached_activity_for_test();
    }
}

impl fmt::Debug for WireGuardConnector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WireGuardConnector")
            .field(
                "endpoint",
                &self
                    .config
                    .as_ref()
                    .map(|cfg| (&cfg.host, cfg.port, cfg.options.mtu)),
            )
            .finish_non_exhaustive()
    }
}

impl OutboundConnector for WireGuardConnector {
    fn connect_stream<'a>(
        &'a self,
        egress: &'a EgressRuntime,
        target: &'a ConnectTarget,
        early_data: &'a [u8],
    ) -> OutboundFuture<'a, BoxedOutboundStream> {
        Box::pin(async move {
            let config = self.config()?;
            self.session
                .connect_stream(egress, target, early_data, |egress| {
                    let cfg = Arc::clone(config);
                    let dialer = self.dialer.clone();
                    let tai64n = Arc::clone(&self.tai64n);
                    async move { tunnel::open(&egress, &dialer, &cfg, tai64n).await }
                })
                .await
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        egress: &'a EgressRuntime,
        _target: &'a ConnectTarget,
    ) -> OutboundFuture<'a, OutboundDatagramTransport> {
        Box::pin(async move {
            let config = self.config()?;
            self.session
                .connect_datagram(egress, |egress| {
                    let cfg = Arc::clone(config);
                    let dialer = self.dialer.clone();
                    let tai64n = Arc::clone(&self.tai64n);
                    async move { tunnel::open(&egress, &dialer, &cfg, tai64n).await }
                })
                .await
        })
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn udp_enabled(&self) -> bool {
        self.udp
    }

    fn network_changed(&self, change: &NetworkChange, egress: &EgressRuntime) {
        self.session.network_changed(change, egress);
    }

    fn carrier_runtime(&self) -> Option<tokio::runtime::Id> {
        self.session.carrier_runtime()
    }
}
