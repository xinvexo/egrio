//! AnyTLS client outbound connector (`OutboundConnector`) over standard TLS,
//! supporting sequential session pooling, dynamic `paddingScheme` updates,
//! protocol v2 `SYNACK` diagnostics, and SagerNet UDP-over-TCP v2 (`UoT`).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};

use super::codec::{
    append_uot_datagram, encode_auth_packet, encode_client_settings, encode_uot_v2_stream_open,
    password_sha256, validate_client_metadata, UotDatagramReader,
};
use super::padding::PaddingScheme;
use super::pool::AnyTlsPool;
use super::session::{AnyTlsStream, AnyTlsTimers, MovableServerStream, SessionIo};
use crate::egress::{EgressRuntime, NetworkChange};
use crate::outbound::{
    dial_server, BoxedOutboundStream, DatagramError, DatagramFuture, Dialer, OutboundConnector,
    OutboundDatagramReceiver, OutboundDatagramSender, OutboundDatagramTransport, OutboundFuture,
    OutboundResultExt, OutboundStage,
};
use crate::profile::AnyTlsNodeOptions;
use crate::protocols::framed_udp::FramedWriteBuf;
use crate::target::ConnectTarget;
use crate::tls::{TlsClient, TlsClientOptions};

const LABEL: &str = "AnyTLS proxy";

/// Validates `AnyTlsNodeOptions` for options this implementation rejects.
pub(crate) fn unsupported_option(options: &AnyTlsNodeOptions) -> Option<String> {
    configured_padding(options).err()
}

/// Validate the node and return its custom scheme, if one was supplied.
fn configured_padding(options: &AnyTlsNodeOptions) -> Result<Option<PaddingScheme>, String> {
    if options.password.is_empty() {
        return Err("AnyTLS password is required".into());
    }
    if let Some(metadata) = &options.client_metadata {
        validate_client_metadata(metadata)?;
    }
    options
        .padding_scheme
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|scheme| PaddingScheme::parse(scheme.as_bytes()))
        .transpose()
}

struct AnyTlsClientConfig {
    password_hash: [u8; 32],
    dialer: Dialer,
    tls: TlsClient,
    client_metadata: Option<String>,
    pinned_padding: bool,
    padding: Arc<ArcSwap<PaddingScheme>>,
    timers: AnyTlsTimers,
    pool: Arc<AnyTlsPool>,
    reuse: bool,
}

impl AnyTlsClientConfig {
    fn from_options(
        host: &str,
        options: &AnyTlsNodeOptions,
        dialer: Dialer,
        timers_override: Option<AnyTlsTimers>,
    ) -> Result<Self, String> {
        let custom = configured_padding(options)?;
        let tls = TlsClient::new(host, &TlsClientOptions::from_node(&options.tls))?;

        let mut timers = timers_override.unwrap_or_default();
        if timers_override.is_none() {
            // Upstream `sing-anytls` floors intervals <= 5s when unset/defaulted
            // to 30s; explicit positive profile values are honored.
            if let Some(secs) = options.idle_session_check_interval.filter(|&s| s > 0) {
                timers.idle_check_interval = Duration::from_secs(secs);
            }
            if let Some(secs) = options.idle_session_timeout.filter(|&s| s > 0) {
                timers.idle_timeout = Duration::from_secs(secs);
            }
        }

        let pool = AnyTlsPool::new(timers, options.min_idle_session.unwrap_or(0));

        Ok(Self {
            password_hash: password_sha256(&options.password),
            dialer,
            tls,
            client_metadata: options.client_metadata.clone(),
            pinned_padding: custom.is_some(),
            padding: Arc::new(ArcSwap::from_pointee(custom.unwrap_or_default())),
            timers,
            pool,
            reuse: !options.disable_reuse,
        })
    }
}

pub(crate) struct AnyTlsConnector {
    host: String,
    port: u16,
    config: Result<AnyTlsClientConfig, String>,
    udp: bool,
}

impl AnyTlsConnector {
    pub(crate) fn new(
        host: String,
        port: u16,
        dialer: Dialer,
        options: &AnyTlsNodeOptions,
    ) -> Self {
        Self::with_timers(host, port, dialer, options, None)
    }

    pub(crate) fn with_timers(
        host: String,
        port: u16,
        dialer: Dialer,
        options: &AnyTlsNodeOptions,
        timers: Option<AnyTlsTimers>,
    ) -> Self {
        Self {
            config: AnyTlsClientConfig::from_options(&host, options, dialer, timers),
            host,
            port,
            udp: options.udp,
        }
    }

    fn config(&self) -> Result<&AnyTlsClientConfig, String> {
        self.config.as_ref().map_err(String::clone)
    }

    #[cfg(test)]
    pub(crate) fn idle_sessions(&self) -> usize {
        self.config.as_ref().map_or(0, |cfg| cfg.pool.idle_len())
    }

    async fn open_stream_with_payload(
        &self,
        egress: &EgressRuntime,
        open_payload: &[u8],
        early_data: &[u8],
    ) -> Result<BoxedOutboundStream, crate::outbound::OutboundError> {
        let config = self.config().at(OutboundStage::Config)?;
        let pool = (config.reuse && !egress.is_probe()).then_some(&config.pool);
        let open = |session, early_data| {
            AnyTlsStream::open(
                session,
                pool.map(Arc::downgrade).unwrap_or_default(),
                egress.detached(),
                config.timers,
                open_payload,
                early_data,
            )
        };
        let hop_error = |error| {
            crate::outbound::OutboundError::new(
                OutboundStage::HopConnect,
                format!("{LABEL} session stream open failed: {error}"),
            )
        };
        if let Some(session) = pool.and_then(|pool| pool.take_idle(egress)) {
            if let Ok(mut stream) = open(session, &[]).await {
                if !early_data.is_empty() {
                    stream.write_all(early_data).await.map_err(hop_error)?;
                    stream.flush().await.map_err(hop_error)?;
                }
                return Ok(Box::new(stream));
            }
        }
        let session = self
            .dial_fresh_session(config, egress, pool.is_some())
            .await?;
        let stream = open(session, early_data).await.map_err(hop_error)?;
        Ok(Box::new(stream))
    }

    async fn dial_fresh_session(
        &self,
        config: &AnyTlsClientConfig,
        egress: &EgressRuntime,
        reuse_allowed: bool,
    ) -> Result<Box<SessionIo>, crate::outbound::OutboundError> {
        let (seq, network) = config.pool.new_session();
        let recorded = egress.with_binding_recorder();
        let server = dial_server(
            &recorded,
            &config.dialer,
            &self.host,
            self.port,
            LABEL,
            reuse_allowed,
        )
        .await?;
        if reuse_allowed {
            server.watch();
        }
        let binding = recorded.recorded_binding();
        egress.record_binding(binding);

        let movable = MovableServerStream::new(server);
        let mut tls_stream = config.tls.connect(movable).await.map_err(|error| {
            crate::outbound::OutboundError::new(
                OutboundStage::HopConnect,
                format!("{LABEL} TLS handshake failed: {error}"),
            )
        })?;

        let scheme = config.padding.load();
        let auth_pkt = encode_auth_packet(&config.password_hash, scheme.sample_padding0());
        tls_stream.write_all(&auth_pkt).await.map_err(|error| {
            crate::outbound::OutboundError::new(
                OutboundStage::HopConnect,
                format!("{LABEL} auth write failed: {error}"),
            )
        })?;
        tls_stream.flush().await.map_err(|error| {
            crate::outbound::OutboundError::new(
                OutboundStage::HopConnect,
                format!("{LABEL} auth flush failed: {error}"),
            )
        })?;

        let settings = encode_client_settings(config.client_metadata.as_deref(), scheme.md5_str());
        Ok(Box::new(SessionIo::new(
            tls_stream,
            seq,
            config.pinned_padding,
            Arc::clone(&config.padding),
            settings,
            binding,
            network,
        )))
    }
}

impl fmt::Debug for AnyTlsConnector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AnyTlsConnector")
            .field("server", &format_args!("{}:{}", self.host, self.port))
            .field(
                "sni",
                &self
                    .config
                    .as_ref()
                    .ok()
                    .map(|cfg| cfg.tls.server_name())
                    .unwrap_or("<unset>"),
            )
            .field("configured", &self.config.is_ok())
            .finish_non_exhaustive()
    }
}

impl OutboundConnector for AnyTlsConnector {
    fn connect_stream<'a>(
        &'a self,
        egress: &'a EgressRuntime,
        target: &'a ConnectTarget,
        early_data: &'a [u8],
    ) -> OutboundFuture<'a, BoxedOutboundStream> {
        Box::pin(async move {
            let mut dest = Vec::with_capacity(32);
            target
                .push_socks_address(&mut dest)
                .at(OutboundStage::Local)?;
            self.open_stream_with_payload(egress, &dest, early_data)
                .await
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        egress: &'a EgressRuntime,
        target: &'a ConnectTarget,
    ) -> OutboundFuture<'a, OutboundDatagramTransport> {
        Box::pin(async move {
            let preamble = encode_uot_v2_stream_open(target).at(OutboundStage::Local)?;
            let stream = self
                .open_stream_with_payload(egress, &preamble, &[])
                .await?;
            let (read, write) = tokio::io::split(stream);
            Ok(OutboundDatagramTransport {
                sender: Box::new(AnyTlsDatagramSender {
                    writer: FramedWriteBuf::new(write),
                }),
                receiver: Box::new(AnyTlsDatagramReceiver {
                    read,
                    frames: UotDatagramReader::default(),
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

    fn network_changed(&self, change: &NetworkChange, _egress: &EgressRuntime) {
        if let Ok(config) = &self.config {
            config.pool.network_changed(change);
        }
    }
}

struct AnyTlsDatagramSender {
    writer: FramedWriteBuf<WriteHalf<BoxedOutboundStream>>,
}

impl OutboundDatagramSender for AnyTlsDatagramSender {
    fn send_cancellation(&self) -> crate::outbound::DatagramSendCancellation {
        crate::outbound::DatagramSendCancellation::MayLeavePartialFrame
    }

    fn send<'a>(&'a self, target: &'a ConnectTarget, payload: &'a [u8]) -> DatagramFuture<'a, ()> {
        Box::pin(async move {
            self.writer
                .send_one(|(), buf| append_uot_datagram(buf, target, payload))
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
                    append_uot_datagram(buf, target, payload)
                })
                .await
        })
    }
}

struct AnyTlsDatagramReceiver {
    read: ReadHalf<BoxedOutboundStream>,
    frames: UotDatagramReader,
}

impl OutboundDatagramReceiver for AnyTlsDatagramReceiver {
    fn recv(&mut self) -> DatagramFuture<'_, Option<(ConnectTarget, Vec<u8>)>> {
        Box::pin(async move {
            self.frames
                .read_frame(&mut self.read)
                .await
                .map_err(DatagramError::Carrier)
        })
    }
}
