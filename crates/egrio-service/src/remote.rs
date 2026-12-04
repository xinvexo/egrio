//! The desktop's adapter for the privileged service (the Windows service,
//! the Linux root helper or the macOS launchd service). Route, DNS and
//! Firewall map one-to-one onto control requests; PacketCapture does too,
//! except that opening it hands over a platform packet channel the OS module
//! attaches to (`windows/`, `linux/`, `macos/`).

use std::sync::Arc;
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
use std::task::{Context, Poll};

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
use egrio_core::{PacketDevice, PacketInterest, PacketReady, PacketSend, ReceivedPacket};
use egrio_runtime::{
    CapabilityCheckpoint, CapabilityError, CapabilityErrorCode, CapabilityFuture, CapabilityKind,
    CapabilityOperationReport, ConnectionHealth, ConnectionHealthFuture, DnsControl, DnsSettings,
    FirewallControl, FirewallSettings, RouteControl, RouteSettings,
};
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
use egrio_runtime::{PacketCapture, PacketCaptureOpen, PacketCaptureSettings};
use serde::Serialize;

use crate::client::ControlClient;
use crate::protocol::{ControlRequest, ControlResponse};

/// Egress state that follows the service-held TUN while a packet session is
/// open, shared with the Core's egress guard.
#[cfg(windows)]
pub type ServiceTunEgress = egrio_platform_windows::WindowsTunEgress;
#[cfg(target_os = "linux")]
pub type ServiceTunEgress = egrio_platform_linux::LinuxTunEgress;
#[cfg(target_os = "macos")]
pub type ServiceTunEgress = egrio_platform_macos::MacosTunEgress;

/// Keeps one activated [`ServiceTunEgress`] generation alive while any queue
/// of the packet session remains open, automatically withdrawing stale egress
/// bindings if the open fails, is cancelled, or the service disconnects and
/// the Runtime drops its packet devices without completing `restore`.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
#[derive(Debug)]
pub(crate) struct TunEgressLease {
    egress: Arc<ServiceTunEgress>,
    generation: u64,
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
impl TunEgressLease {
    pub(crate) fn new(egress: Arc<ServiceTunEgress>, generation: u64) -> Self {
        Self { egress, generation }
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
impl Drop for TunEgressLease {
    fn drop(&mut self) {
        self.egress.deactivate_generation(self.generation);
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
#[derive(Debug)]
pub(crate) struct LeasedPacketDevice {
    inner: Box<dyn PacketDevice>,
    _lease: Arc<TunEgressLease>,
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
impl LeasedPacketDevice {
    pub(crate) fn wrap(
        devices: Vec<Box<dyn PacketDevice>>,
        lease: Arc<TunEgressLease>,
    ) -> Vec<Box<dyn PacketDevice>> {
        devices
            .into_iter()
            .map(|inner| {
                Box::new(Self {
                    inner,
                    _lease: Arc::clone(&lease),
                }) as Box<dyn PacketDevice>
            })
            .collect()
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
impl PacketDevice for LeasedPacketDevice {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn try_recv(&mut self) -> Result<Option<ReceivedPacket>, String> {
        self.inner.try_recv()
    }

    fn try_recv_with(
        &mut self,
        visit: &mut dyn FnMut(&[u8], Option<usize>),
    ) -> Result<bool, String> {
        self.inner.try_recv_with(visit)
    }

    fn try_send(&mut self, packet: &[u8]) -> Result<PacketSend, String> {
        self.inner.try_send(packet)
    }

    fn completes_tcp_checksums(&self) -> bool {
        self.inner.completes_tcp_checksums()
    }

    fn try_send_parts(&mut self, parts: &[&[u8]]) -> Result<PacketSend, String> {
        self.inner.try_send_parts(parts)
    }

    fn sends_udp_trains(&self) -> bool {
        self.inner.sends_udp_trains()
    }

    fn try_send_udp_train(
        &mut self,
        header: &[u8],
        payload: &[u8],
        segment: usize,
    ) -> Result<PacketSend, String> {
        self.inner.try_send_udp_train(header, payload, segment)
    }

    fn flush_recv(&mut self) -> Result<(), String> {
        self.inner.flush_recv()
    }

    fn flush_send(&mut self) -> Result<(), String> {
        self.inner.flush_send()
    }

    fn poll_ready(
        &mut self,
        interest: PacketInterest,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), String>> {
        self.inner.poll_ready(interest, cx)
    }

    fn ready(&mut self, interest: PacketInterest) -> PacketReady<'_> {
        self.inner.ready(interest)
    }
}

#[derive(Debug)]
pub struct ServicePlatform {
    client: Arc<ControlClient>,
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    tun_egress: Arc<ServiceTunEgress>,
}

impl ServicePlatform {
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    pub fn new(client: Arc<ControlClient>, tun_egress: Arc<ServiceTunEgress>) -> Self {
        Self { client, tun_egress }
    }

    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    pub fn new(client: Arc<ControlClient>) -> Self {
        Self { client }
    }

    pub(crate) fn client(&self) -> &ControlClient {
        &self.client
    }

    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    pub(crate) fn tun_egress(&self) -> &ServiceTunEgress {
        &self.tun_egress
    }

    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    pub(crate) fn tun_egress_arc(&self) -> Arc<ServiceTunEgress> {
        Arc::clone(&self.tun_egress)
    }
}

impl ConnectionHealth for ServicePlatform {
    fn wait_disconnected<'a>(&'a self) -> ConnectionHealthFuture<'a> {
        Box::pin(async move { self.client.wait_disconnected().await })
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
const PACKET_CAPTURE: CapabilityKind = CapabilityKind::PacketCapture;

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
impl PacketCapture for ServicePlatform {
    fn reserved_addresses(&self) -> Vec<std::net::IpAddr> {
        self.tun_reserved_addresses()
    }

    fn queue_limit(&self) -> usize {
        self.tun_queue_limit()
    }

    fn prepare<'a>(
        &'a self,
        settings: &'a PacketCaptureSettings,
    ) -> CapabilityFuture<'a, CapabilityCheckpoint> {
        Box::pin(remote_prepare(self.client(), PACKET_CAPTURE, settings))
    }

    fn open<'a>(
        &'a self,
        settings: &'a PacketCaptureSettings,
        queues: usize,
    ) -> CapabilityFuture<'a, PacketCaptureOpen> {
        Box::pin(async move {
            let code = CapabilityErrorCode::ApplyFailed;
            #[cfg(target_os = "macos")]
            let pre_open_lease = self
                .bind_egress_before_open()
                .map_err(|error| capability_error(PACKET_CAPTURE, code, error))?;
            let request = ControlRequest::OpenPacketCapture {
                settings: settings.clone(),
            };
            let (response, attachment) = self
                .client()
                .request_with_attachment(request)
                .await
                .map_err(|error| capability_error(PACKET_CAPTURE, code, error.to_string()))?;
            let channel = match response {
                ControlResponse::PacketChannel(channel) => channel,
                response => {
                    drop(attachment);
                    return Err(unexpected_response(PACKET_CAPTURE, "open", code, response));
                }
            };
            #[cfg(target_os = "macos")]
            let queues = self
                .attach_packet_channel(channel, attachment, pre_open_lease, queues)
                .map_err(|error| capability_error(PACKET_CAPTURE, code, error))?;
            #[cfg(not(target_os = "macos"))]
            let queues = self
                .attach_packet_channel(channel, attachment, queues)
                .map_err(|error| capability_error(PACKET_CAPTURE, code, error))?;
            Ok(PacketCaptureOpen {
                queues,
                report: CapabilityOperationReport {
                    capability: PACKET_CAPTURE,
                    changed: true,
                    verified: true,
                },
            })
        })
    }

    fn restore<'a>(
        &'a self,
        checkpoint: &'a CapabilityCheckpoint,
    ) -> CapabilityFuture<'a, CapabilityOperationReport> {
        Box::pin(async move {
            let report = remote_restore(self.client(), PACKET_CAPTURE, checkpoint).await?;
            self.tun_egress().deactivate();
            Ok(report)
        })
    }

    /// The macOS tunnel installs its own routes and changes its prefixes in
    /// place.
    #[cfg(target_os = "macos")]
    fn update_prefixes<'a>(
        &'a self,
        excluded: &'a [egrio_runtime::IpPrefix],
        fake_ip: &'a [egrio_runtime::IpPrefix],
    ) -> CapabilityFuture<'a, CapabilityOperationReport> {
        Box::pin(async move {
            let request = ControlRequest::UpdateCapturePrefixes {
                excluded: excluded.to_vec(),
                fake_ip: fake_ip.to_vec(),
            };
            let code = CapabilityErrorCode::ApplyFailed;
            match send(self.client(), request, PACKET_CAPTURE, code).await? {
                ControlResponse::Operation(report) if report.capability == PACKET_CAPTURE => {
                    Ok(report)
                }
                response => Err(unexpected_response(
                    PACKET_CAPTURE,
                    "update prefixes",
                    code,
                    response,
                )),
            }
        })
    }
}

macro_rules! mutable_remote_capability {
    ($trait_name:ident, $settings:ty, $kind:expr) => {
        impl $trait_name for ServicePlatform {
            fn prepare<'a>(
                &'a self,
                settings: &'a $settings,
            ) -> CapabilityFuture<'a, CapabilityCheckpoint> {
                Box::pin(remote_prepare(self.client(), $kind, settings))
            }

            fn apply<'a>(
                &'a self,
                settings: &'a $settings,
            ) -> CapabilityFuture<'a, CapabilityOperationReport> {
                Box::pin(remote_apply(self.client(), $kind, settings))
            }

            fn restore<'a>(
                &'a self,
                checkpoint: &'a CapabilityCheckpoint,
            ) -> CapabilityFuture<'a, CapabilityOperationReport> {
                Box::pin(remote_restore(self.client(), $kind, checkpoint))
            }
        }
    };
}

mutable_remote_capability!(RouteControl, RouteSettings, CapabilityKind::Route);
mutable_remote_capability!(DnsControl, DnsSettings, CapabilityKind::Dns);
mutable_remote_capability!(FirewallControl, FirewallSettings, CapabilityKind::Firewall);

fn encode_settings<T: Serialize>(
    kind: CapabilityKind,
    settings: &T,
) -> Result<serde_json::Value, CapabilityError> {
    serde_json::to_value(settings).map_err(|error| {
        capability_error(kind, CapabilityErrorCode::InvalidRequest, error.to_string())
    })
}

async fn remote_prepare<T: Serialize>(
    client: &ControlClient,
    kind: CapabilityKind,
    settings: &T,
) -> Result<CapabilityCheckpoint, CapabilityError> {
    let request = ControlRequest::Prepare {
        capability: kind,
        settings: encode_settings(kind, settings)?,
    };
    let code = CapabilityErrorCode::ObserveFailed;
    match send(client, request, kind, code).await? {
        ControlResponse::Checkpoint(checkpoint) if checkpoint.lease_key == kind.lease_key() => {
            Ok(checkpoint)
        }
        response => Err(unexpected_response(kind, "prepare", code, response)),
    }
}

async fn remote_apply<T: Serialize>(
    client: &ControlClient,
    kind: CapabilityKind,
    settings: &T,
) -> Result<CapabilityOperationReport, CapabilityError> {
    let request = ControlRequest::Apply {
        capability: kind,
        settings: encode_settings(kind, settings)?,
    };
    let code = CapabilityErrorCode::ApplyFailed;
    match send(client, request, kind, code).await? {
        ControlResponse::Operation(report) if report.capability == kind => Ok(report),
        response => Err(unexpected_response(kind, "apply", code, response)),
    }
}

async fn remote_restore(
    client: &ControlClient,
    kind: CapabilityKind,
    checkpoint: &CapabilityCheckpoint,
) -> Result<CapabilityOperationReport, CapabilityError> {
    if checkpoint.lease_key != kind.lease_key() {
        return Err(capability_error(
            kind,
            CapabilityErrorCode::InvalidRequest,
            "checkpoint lease key does not match remote capability",
        ));
    }
    let request = ControlRequest::Restore {
        checkpoint: checkpoint.clone(),
    };
    let code = CapabilityErrorCode::RestoreFailed;
    match send(client, request, kind, code).await? {
        ControlResponse::Operation(report) if report.capability == kind => Ok(report),
        response => Err(unexpected_response(kind, "restore", code, response)),
    }
}

async fn send(
    client: &ControlClient,
    request: ControlRequest,
    kind: CapabilityKind,
    code: CapabilityErrorCode,
) -> Result<ControlResponse, CapabilityError> {
    client
        .request(request)
        .await
        .map_err(|error| capability_error(kind, code, error.to_string()))
}

fn capability_error(
    kind: CapabilityKind,
    code: CapabilityErrorCode,
    message: impl Into<String>,
) -> CapabilityError {
    CapabilityError::new(kind, code, message)
}

fn unexpected_response(
    kind: CapabilityKind,
    operation: &str,
    code: CapabilityErrorCode,
    response: ControlResponse,
) -> CapabilityError {
    match response {
        ControlResponse::Error { message, .. } => capability_error(kind, code, message),
        response => capability_error(
            kind,
            CapabilityErrorCode::InvalidRequest,
            format!("unexpected {kind:?} {operation} response: {response:?}"),
        ),
    }
}
