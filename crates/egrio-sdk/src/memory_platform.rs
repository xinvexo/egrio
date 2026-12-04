use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};

use egrio_core::{PacketDevice, PacketInterest, PacketReady, PacketSend};
use egrio_runtime::{
    CapabilityCheckpoint, CapabilityError, CapabilityErrorCode, CapabilityFuture, CapabilityKind,
    CapabilityOperationReport, DnsControl, DnsSettings, FirewallControl, FirewallSettings,
    IpPrefix, PacketCapture, PacketCaptureOpen, PacketCaptureSettings, RouteControl, RouteSettings,
    SystemProxyControl, SystemProxySettings,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InMemorySystemProxyCheckpoint {
    pub baseline: Option<SystemProxySettings>,
    pub owned_targets: Vec<SystemProxySettings>,
}

#[derive(Debug)]
struct MutableState<T> {
    current: Option<T>,
}

/// The in-memory "TUN": emitted packets wait here and wake the device.
#[derive(Debug, Default)]
struct PacketQueue {
    packets: Mutex<VecDeque<Vec<u8>>>,
    pushed: Notify,
}

#[derive(Debug)]
struct InMemoryPacketDevice {
    inbound: Arc<PacketQueue>,
    outbound: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl PacketDevice for InMemoryPacketDevice {
    fn name(&self) -> &str {
        "memory-packet-device"
    }

    fn try_recv(&mut self) -> Result<Option<egrio_core::ReceivedPacket>, String> {
        Ok(self
            .inbound
            .packets
            .lock()
            .expect("inbound mutex")
            .pop_front()
            .map(Into::into))
    }

    fn try_send(&mut self, packet: &[u8]) -> Result<PacketSend, String> {
        self.outbound
            .lock()
            .expect("outbound mutex")
            .push(packet.to_vec());
        Ok(PacketSend::Sent)
    }

    fn ready(&mut self, _: PacketInterest) -> PacketReady<'_> {
        if !self
            .inbound
            .packets
            .lock()
            .expect("inbound mutex")
            .is_empty()
        {
            return PacketReady::ready(Ok(()));
        }
        let inbound = Arc::clone(&self.inbound);
        PacketReady::boxed(async move {
            // `notify_one` keeps a permit, so an emit racing this check wakes us.
            if inbound.packets.lock().expect("inbound mutex").is_empty() {
                inbound.pushed.notified().await;
            }
            Ok(())
        })
    }
}

impl<T> Default for MutableState<T> {
    fn default() -> Self {
        Self { current: None }
    }
}

pub struct InMemoryPlatform {
    apply_failures: Mutex<BTreeMap<CapabilityKind, String>>,
    unverified_applies: Mutex<BTreeSet<CapabilityKind>>,
    restore_failures: Mutex<BTreeMap<CapabilityKind, String>>,
    unverified_restores: Mutex<BTreeSet<CapabilityKind>>,
    packet_capture: Mutex<MutableState<PacketCaptureSettings>>,
    packet_inbound: Arc<PacketQueue>,
    packet_outbound: Arc<Mutex<Vec<Vec<u8>>>>,
    system_proxy: Mutex<MutableState<SystemProxySettings>>,
    route: Mutex<MutableState<RouteSettings>>,
    dns: Mutex<MutableState<DnsSettings>>,
    firewall: Mutex<MutableState<FirewallSettings>>,
    reserved_addresses: Mutex<Vec<std::net::IpAddr>>,
    event_log: Option<Arc<Mutex<Vec<&'static str>>>>,
}

impl fmt::Debug for InMemoryPlatform {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InMemoryPlatform")
            .finish_non_exhaustive()
    }
}

impl Default for InMemoryPlatform {
    fn default() -> Self {
        Self {
            apply_failures: Mutex::new(BTreeMap::new()),
            unverified_applies: Mutex::new(BTreeSet::new()),
            restore_failures: Mutex::new(BTreeMap::new()),
            unverified_restores: Mutex::new(BTreeSet::new()),
            packet_capture: Mutex::new(MutableState::default()),
            packet_inbound: Arc::default(),
            packet_outbound: Arc::new(Mutex::new(Vec::new())),
            system_proxy: Mutex::new(MutableState::default()),
            route: Mutex::new(MutableState::default()),
            dns: Mutex::new(MutableState::default()),
            firewall: Mutex::new(MutableState::default()),
            reserved_addresses: Mutex::new(Vec::new()),
            event_log: None,
        }
    }
}

impl InMemoryPlatform {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_event_log(event_log: Arc<Mutex<Vec<&'static str>>>) -> Self {
        Self {
            event_log: Some(event_log),
            ..Self::default()
        }
    }

    /// Addresses the in-memory TUN declares as its own.
    pub fn set_reserved_addresses(&self, addresses: Vec<std::net::IpAddr>) {
        *self
            .reserved_addresses
            .lock()
            .expect("reserved addresses mutex") = addresses;
    }

    pub fn fail_next_apply(&self, capability: CapabilityKind, message: impl Into<String>) {
        self.apply_failures
            .lock()
            .expect("apply failures mutex")
            .insert(capability, message.into());
    }

    pub fn unverify_next_apply(&self, capability: CapabilityKind) {
        self.unverified_applies
            .lock()
            .expect("unverified applies mutex")
            .insert(capability);
    }

    pub fn fail_next_restore(&self, capability: CapabilityKind, message: impl Into<String>) {
        self.restore_failures
            .lock()
            .expect("restore failures mutex")
            .insert(capability, message.into());
    }

    pub fn unverify_next_restore(&self, capability: CapabilityKind) {
        self.unverified_restores
            .lock()
            .expect("unverified restores mutex")
            .insert(capability);
    }

    /// Whether `capability` currently holds applied settings in memory.
    #[must_use]
    pub fn is_active(&self, capability: CapabilityKind) -> bool {
        match capability {
            CapabilityKind::PacketCapture => self
                .packet_capture
                .lock()
                .expect("packet capture mutex")
                .current
                .is_some(),
            CapabilityKind::SystemProxy => self
                .system_proxy
                .lock()
                .expect("memory capability mutex")
                .current
                .is_some(),
            CapabilityKind::Route => self
                .route
                .lock()
                .expect("memory capability mutex")
                .current
                .is_some(),
            CapabilityKind::Dns => self
                .dns
                .lock()
                .expect("memory capability mutex")
                .current
                .is_some(),
            CapabilityKind::Firewall => self
                .firewall
                .lock()
                .expect("memory capability mutex")
                .current
                .is_some(),
            _ => false,
        }
    }

    /// Delivers whole IP packets as if the OS captured them.
    pub fn emit_packets(&self, packets: Vec<Vec<u8>>) -> Result<usize, CapabilityError> {
        let state = self.packet_capture.lock().expect("packet capture mutex");
        if state.current.is_none() {
            return Err(CapabilityError::new(
                CapabilityKind::PacketCapture,
                CapabilityErrorCode::Conflict,
                "packet capture is not active",
            ));
        }
        let count = packets.len();
        self.packet_inbound
            .packets
            .lock()
            .expect("inbound mutex")
            .extend(packets);
        self.packet_inbound.pushed.notify_one();
        Ok(count)
    }

    /// The settings the capture is open with.
    #[must_use]
    pub fn packet_capture_settings(&self) -> Option<PacketCaptureSettings> {
        self.packet_capture
            .lock()
            .expect("packet capture mutex")
            .current
            .clone()
    }

    /// The system proxy as it is set now.
    #[must_use]
    pub fn system_proxy_settings(&self) -> Option<SystemProxySettings> {
        self.system_proxy
            .lock()
            .expect("memory capability mutex")
            .current
            .clone()
    }

    #[must_use]
    pub fn written_packets(&self) -> Vec<Vec<u8>> {
        self.packet_outbound.lock().expect("outbound mutex").clone()
    }

    fn record_event(&self, event: &'static str) {
        if let Some(log) = &self.event_log {
            log.lock().expect("event log mutex").push(event);
        }
    }

    fn take_apply_failure(&self, capability: CapabilityKind) -> Option<String> {
        self.apply_failures
            .lock()
            .expect("apply failures mutex")
            .remove(&capability)
    }

    fn take_unverified_apply(&self, capability: CapabilityKind) -> bool {
        self.unverified_applies
            .lock()
            .expect("unverified applies mutex")
            .remove(&capability)
    }

    fn take_restore_failure(&self, capability: CapabilityKind) -> Option<String> {
        self.restore_failures
            .lock()
            .expect("restore failures mutex")
            .remove(&capability)
    }

    fn take_unverified_restore(&self, capability: CapabilityKind) -> bool {
        self.unverified_restores
            .lock()
            .expect("unverified restores mutex")
            .remove(&capability)
    }
}

fn prepare_state<T>(
    state: &Mutex<MutableState<T>>,
    kind: CapabilityKind,
) -> Result<CapabilityCheckpoint, CapabilityError>
where
    T: Serialize,
{
    let state = state.lock().expect("memory capability mutex");
    let payload = serde_json::to_value(&state.current).map_err(|error| {
        CapabilityError::new(kind, CapabilityErrorCode::ObserveFailed, error.to_string())
    })?;
    Ok(CapabilityCheckpoint {
        lease_key: kind.lease_key(),
        schema_version: 1,
        payload,
    })
}

fn apply_state<T>(
    state: &Mutex<MutableState<T>>,
    kind: CapabilityKind,
    settings: &T,
) -> CapabilityOperationReport
where
    T: Clone + PartialEq,
{
    let mut state = state.lock().expect("memory capability mutex");
    let changed = state.current.as_ref() != Some(settings);
    state.current = Some(settings.clone());
    CapabilityOperationReport {
        capability: kind,
        changed,
        verified: true,
    }
}

fn restore_state<T>(
    state: &Mutex<MutableState<T>>,
    kind: CapabilityKind,
    checkpoint: &CapabilityCheckpoint,
) -> Result<CapabilityOperationReport, CapabilityError>
where
    T: DeserializeOwned + PartialEq,
{
    if checkpoint.lease_key != kind.lease_key() || checkpoint.schema_version != 1 {
        return Err(CapabilityError::new(
            kind,
            CapabilityErrorCode::InvalidRequest,
            "checkpoint does not match capability contract",
        ));
    }
    let baseline =
        serde_json::from_value::<Option<T>>(checkpoint.payload.clone()).map_err(|error| {
            CapabilityError::new(kind, CapabilityErrorCode::InvalidRequest, error.to_string())
        })?;
    let mut state = state.lock().expect("memory capability mutex");
    let changed = state.current != baseline;
    state.current = baseline;
    Ok(CapabilityOperationReport {
        capability: kind,
        changed,
        verified: true,
    })
}

macro_rules! impl_mutable_capability {
    ($trait_name:ident, $field:ident, $settings:ty, $kind:expr) => {
        impl $trait_name for InMemoryPlatform {
            fn prepare<'a>(
                &'a self,
                _settings: &'a $settings,
            ) -> CapabilityFuture<'a, CapabilityCheckpoint> {
                Box::pin(async move { prepare_state(&self.$field, $kind) })
            }
            fn apply<'a>(
                &'a self,
                settings: &'a $settings,
            ) -> CapabilityFuture<'a, CapabilityOperationReport> {
                Box::pin(async move {
                    let mut report = apply_state(&self.$field, $kind, settings);
                    if let Some(message) = self.take_apply_failure($kind) {
                        return Err(CapabilityError::new(
                            $kind,
                            CapabilityErrorCode::ApplyFailed,
                            message,
                        ));
                    }
                    if self.take_unverified_apply($kind) {
                        report.verified = false;
                    }
                    Ok(report)
                })
            }
            fn restore<'a>(
                &'a self,
                checkpoint: &'a CapabilityCheckpoint,
            ) -> CapabilityFuture<'a, CapabilityOperationReport> {
                Box::pin(async move {
                    if let Some(message) = self.take_restore_failure($kind) {
                        return Err(CapabilityError::new(
                            $kind,
                            CapabilityErrorCode::RestoreFailed,
                            message,
                        ));
                    }
                    let mut report = restore_state(&self.$field, $kind, checkpoint)?;
                    if self.take_unverified_restore($kind) {
                        report.verified = false;
                    }
                    Ok(report)
                })
            }
        }
    };
}

fn decode_in_memory_proxy_checkpoint(
    checkpoint: &CapabilityCheckpoint,
) -> Result<InMemorySystemProxyCheckpoint, CapabilityError> {
    if checkpoint.lease_key != CapabilityKind::SystemProxy.lease_key() {
        return Err(CapabilityError::new(
            CapabilityKind::SystemProxy,
            CapabilityErrorCode::InvalidRequest,
            "checkpoint does not match capability contract",
        ));
    }
    if checkpoint.schema_version != 1 {
        return Err(CapabilityError::new(
            CapabilityKind::SystemProxy,
            CapabilityErrorCode::UnsupportedCheckpoint,
            format!(
                "in-memory system proxy checkpoint schema version {} is unsupported",
                checkpoint.schema_version
            ),
        ));
    }
    let decoded =
        serde_json::from_value::<InMemorySystemProxyCheckpoint>(checkpoint.payload.clone())
            .map_err(|error| {
                CapabilityError::new(
                    CapabilityKind::SystemProxy,
                    CapabilityErrorCode::InvalidRequest,
                    error.to_string(),
                )
            })?;
    if !(1..=2).contains(&decoded.owned_targets.len())
        || (decoded.owned_targets.len() == 2
            && decoded.owned_targets[0] == decoded.owned_targets[1])
    {
        return Err(CapabilityError::new(
            CapabilityKind::SystemProxy,
            CapabilityErrorCode::InvalidRequest,
            "in-memory system proxy checkpoint has invalid owned targets",
        ));
    }
    Ok(decoded)
}

impl SystemProxyControl for InMemoryPlatform {
    fn prepare<'a>(
        &'a self,
        settings: &'a SystemProxySettings,
    ) -> CapabilityFuture<'a, CapabilityCheckpoint> {
        Box::pin(async move {
            let baseline = self
                .system_proxy
                .lock()
                .expect("memory capability mutex")
                .current
                .clone();
            let payload = serde_json::to_value(InMemorySystemProxyCheckpoint {
                baseline,
                owned_targets: vec![settings.clone()],
            })
            .map_err(|error| {
                CapabilityError::new(
                    CapabilityKind::SystemProxy,
                    CapabilityErrorCode::ObserveFailed,
                    error.to_string(),
                )
            })?;
            Ok(CapabilityCheckpoint {
                lease_key: CapabilityKind::SystemProxy.lease_key(),
                schema_version: 1,
                payload,
            })
        })
    }

    fn apply<'a>(
        &'a self,
        settings: &'a SystemProxySettings,
    ) -> CapabilityFuture<'a, CapabilityOperationReport> {
        Box::pin(async move {
            let mut report = apply_state(&self.system_proxy, CapabilityKind::SystemProxy, settings);
            if let Some(message) = self.take_apply_failure(CapabilityKind::SystemProxy) {
                return Err(CapabilityError::new(
                    CapabilityKind::SystemProxy,
                    CapabilityErrorCode::ApplyFailed,
                    message,
                ));
            }
            if self.take_unverified_apply(CapabilityKind::SystemProxy) {
                report.verified = false;
            }
            Ok(report)
        })
    }

    fn restore<'a>(
        &'a self,
        checkpoint: &'a CapabilityCheckpoint,
    ) -> CapabilityFuture<'a, CapabilityOperationReport> {
        Box::pin(async move {
            if let Some(message) = self.take_restore_failure(CapabilityKind::SystemProxy) {
                return Err(CapabilityError::new(
                    CapabilityKind::SystemProxy,
                    CapabilityErrorCode::RestoreFailed,
                    message,
                ));
            }
            let decoded = decode_in_memory_proxy_checkpoint(checkpoint)?;
            let mut state = self.system_proxy.lock().expect("memory capability mutex");
            let changed = if state.current == decoded.baseline {
                false
            } else if state
                .current
                .as_ref()
                .is_some_and(|current| decoded.owned_targets.contains(current))
            {
                state.current = decoded.baseline;
                true
            } else {
                false
            };
            let mut report = CapabilityOperationReport {
                capability: CapabilityKind::SystemProxy,
                changed,
                verified: true,
            };
            if self.take_unverified_restore(CapabilityKind::SystemProxy) {
                report.verified = false;
            }
            Ok(report)
        })
    }

    fn applying_checkpoint(
        &self,
        current: &CapabilityCheckpoint,
        prepared: &CapabilityCheckpoint,
    ) -> Result<CapabilityCheckpoint, CapabilityError> {
        let current_decoded = decode_in_memory_proxy_checkpoint(current)?;
        let candidate = decode_in_memory_proxy_checkpoint(prepared)?;
        if candidate.owned_targets.len() != 1 {
            return Err(CapabilityError::new(
                CapabilityKind::SystemProxy,
                CapabilityErrorCode::InvalidRequest,
                "candidate checkpoint must declare one target",
            ));
        }
        let active = current_decoded
            .owned_targets
            .last()
            .expect("validated owned target")
            .clone();
        let next = candidate.owned_targets[0].clone();
        let owned_targets = if active == next {
            vec![active]
        } else {
            vec![active, next]
        };
        let payload = serde_json::to_value(InMemorySystemProxyCheckpoint {
            baseline: current_decoded.baseline,
            owned_targets,
        })
        .map_err(|error| {
            CapabilityError::new(
                CapabilityKind::SystemProxy,
                CapabilityErrorCode::InvalidRequest,
                error.to_string(),
            )
        })?;
        Ok(CapabilityCheckpoint {
            lease_key: CapabilityKind::SystemProxy.lease_key(),
            schema_version: 1,
            payload,
        })
    }

    fn committed_checkpoint(
        &self,
        applying: &CapabilityCheckpoint,
        prepared: &CapabilityCheckpoint,
    ) -> Result<CapabilityCheckpoint, CapabilityError> {
        let applying_decoded = decode_in_memory_proxy_checkpoint(applying)?;
        let candidate = decode_in_memory_proxy_checkpoint(prepared)?;
        if candidate.owned_targets.len() != 1 {
            return Err(CapabilityError::new(
                CapabilityKind::SystemProxy,
                CapabilityErrorCode::InvalidRequest,
                "candidate checkpoint must declare one target",
            ));
        }
        let committed = candidate.owned_targets[0].clone();
        if !applying_decoded.owned_targets.contains(&committed) {
            return Err(CapabilityError::new(
                CapabilityKind::SystemProxy,
                CapabilityErrorCode::InvalidRequest,
                "applying checkpoint does not cover committed target",
            ));
        }
        let payload = serde_json::to_value(InMemorySystemProxyCheckpoint {
            baseline: applying_decoded.baseline,
            owned_targets: vec![committed],
        })
        .map_err(|error| {
            CapabilityError::new(
                CapabilityKind::SystemProxy,
                CapabilityErrorCode::InvalidRequest,
                error.to_string(),
            )
        })?;
        Ok(CapabilityCheckpoint {
            lease_key: CapabilityKind::SystemProxy.lease_key(),
            schema_version: 1,
            payload,
        })
    }
}

impl_mutable_capability!(RouteControl, route, RouteSettings, CapabilityKind::Route);
impl_mutable_capability!(DnsControl, dns, DnsSettings, CapabilityKind::Dns);
impl_mutable_capability!(
    FirewallControl,
    firewall,
    FirewallSettings,
    CapabilityKind::Firewall
);

impl PacketCapture for InMemoryPlatform {
    fn reserved_addresses(&self) -> Vec<std::net::IpAddr> {
        self.reserved_addresses
            .lock()
            .expect("reserved addresses mutex")
            .clone()
    }
    fn prepare<'a>(
        &'a self,
        _settings: &'a PacketCaptureSettings,
    ) -> CapabilityFuture<'a, CapabilityCheckpoint> {
        Box::pin(async move {
            self.record_event("capture.prepare");
            prepare_state(&self.packet_capture, CapabilityKind::PacketCapture)
        })
    }
    fn open<'a>(
        &'a self,
        settings: &'a PacketCaptureSettings,
        _queues: usize,
    ) -> CapabilityFuture<'a, PacketCaptureOpen> {
        Box::pin(async move {
            self.record_event("capture.open");
            let report = apply_state(
                &self.packet_capture,
                CapabilityKind::PacketCapture,
                settings,
            );
            Ok(PacketCaptureOpen {
                queues: vec![Box::new(InMemoryPacketDevice {
                    inbound: Arc::clone(&self.packet_inbound),
                    outbound: Arc::clone(&self.packet_outbound),
                })],
                report,
            })
        })
    }
    fn restore<'a>(
        &'a self,
        checkpoint: &'a CapabilityCheckpoint,
    ) -> CapabilityFuture<'a, CapabilityOperationReport> {
        Box::pin(async move {
            self.record_event("capture.restore");
            restore_state(
                &self.packet_capture,
                CapabilityKind::PacketCapture,
                checkpoint,
            )
        })
    }
    fn update_prefixes<'a>(
        &'a self,
        excluded: &'a [IpPrefix],
        fake_ip: &'a [IpPrefix],
    ) -> CapabilityFuture<'a, CapabilityOperationReport> {
        Box::pin(async move {
            self.record_event("capture.update");
            if let Some(message) = self.take_apply_failure(CapabilityKind::PacketCapture) {
                return Err(CapabilityError::new(
                    CapabilityKind::PacketCapture,
                    CapabilityErrorCode::ApplyFailed,
                    message,
                ));
            }
            let mut state = self.packet_capture.lock().expect("packet capture mutex");
            let Some(current) = state.current.as_mut() else {
                return Err(CapabilityError::new(
                    CapabilityKind::PacketCapture,
                    CapabilityErrorCode::Conflict,
                    "packet capture is not active",
                ));
            };
            current.excluded_prefixes = excluded.to_vec();
            current.fake_ip_prefixes = fake_ip.to_vec();
            Ok(CapabilityOperationReport {
                capability: CapabilityKind::PacketCapture,
                changed: true,
                verified: true,
            })
        })
    }
}
