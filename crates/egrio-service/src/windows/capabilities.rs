use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use egrio_platform_windows::{
    apply_windows_runtime_dns, apply_windows_runtime_routes, open_windows_raw_packet_session,
    resolve_windows_ipv6_mode, restore_windows_runtime_dns, restore_windows_runtime_routes,
    start_windows_firewall_kill_switch_session, windows_firewall_kill_switch_filter_plan,
    windows_firewall_observe_kill_switch_filter_keys, windows_wintun_observe_capture_dns_servers,
    windows_wintun_observe_capture_route_keys, WindowsFirewallIpv6Mode,
    WindowsFirewallKillSwitchFilterPlan, WindowsFirewallKillSwitchFilterPlanInput,
    WindowsFirewallKillSwitchSession, WindowsRawPacketSession, WindowsTunnelHotspot,
    WindowsTunnelHotspotHost, WindowsWintunConfig,
};
use egrio_runtime::{
    CapabilityCheckpoint, CapabilityKind, CapabilityOperationReport, DnsSettings, FirewallSettings,
    PacketCaptureSettings, PacketCaptureSource, RouteSettings,
};

use crate::protocol::{
    ControlErrorCode, ControlRequest, ControlResponse, PacketChannel, SharedRingChannel,
};
use crate::session::ControlRequestHandler;

use super::handles::{duplicate_for_current_process, DuplicatedPacketHandles};
use super::identity::{AuthenticatedClient, OwnedHandle};
use super::packet::WindowsPacketSession;
use super::pipe::Event;

/// How long opening the tunnel waits for a session that still holds it. A
/// desktop that starts while the one before it is still closing its tunnel
/// finds it held; the old session lets go within the time its teardown
/// takes, and failing the new one at once would leave the user to turn TUN
/// on again by hand.
const TUNNEL_HANDOVER: Duration = Duration::from_secs(3);

#[derive(Debug)]
pub struct WindowsPacketControlHandler {
    config: WindowsWintunConfig,
    client_executable_path: String,
    target_process: OwnedHandle,
    active: Mutex<Option<ActivePacketSession>>,
    /// Set when the packet session this connection opened stops carrying
    /// packets on its own.
    fault: Arc<Event>,
    resources: Arc<WindowsServiceResources>,
}

/// What the service's sessions share. Each control connection is a session
/// on a thread of its own, and the machine has one tunnel: its adapter, and
/// the routes, DNS servers and filters on it, belong to the session whose
/// packet capture is open.
#[derive(Debug, Default)]
pub struct WindowsServiceResources {
    /// The leak-protection firewall, which ends with the packet session it
    /// guards, whichever connection asks.
    firewall: Mutex<Option<ActiveFirewallSession>>,
    /// Held for each request and each session's end, so no two sessions'
    /// checks and changes of the machine's state interleave.
    operations: Mutex<()>,
    /// Whether a session holds the tunnel, and what tells a session waiting
    /// for it that it was let go.
    tunnel_held: Mutex<bool>,
    tunnel_released: Condvar,
    /// Set when the service is to stop.
    stop: Option<&'static Event>,
}

/// The tunnel, held by the session whose packet capture is open.
#[derive(Debug)]
struct TunnelHold(Arc<WindowsServiceResources>);

impl TunnelHold {
    fn take(resources: &Arc<WindowsServiceResources>) -> Option<Self> {
        let mut held = lock(&resources.tunnel_held);
        if *held {
            return None;
        }
        *held = true;
        Some(Self(Arc::clone(resources)))
    }
}

impl Drop for TunnelHold {
    fn drop(&mut self) {
        *lock(&self.0.tunnel_held) = false;
        self.0.tunnel_released.notify_all();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn failed(error: impl Into<String>) -> (ControlErrorCode, String) {
    (ControlErrorCode::CapabilityFailed, error.into())
}

fn settings_of<T: serde::de::DeserializeOwned>(
    settings: serde_json::Value,
) -> Result<T, (ControlErrorCode, String)> {
    serde_json::from_value(settings).map_err(|error| failed(error.to_string()))
}

fn checkpoint(
    kind: CapabilityKind,
    payload: impl serde::Serialize,
) -> Result<ControlResponse, (ControlErrorCode, String)> {
    Ok(ControlResponse::Checkpoint(CapabilityCheckpoint {
        lease_key: kind.lease_key(),
        schema_version: 1,
        payload: serde_json::to_value(payload)
            .map_err(|error| (ControlErrorCode::Internal, error.to_string()))?,
    }))
}

fn decode_checkpoint<T: serde::de::DeserializeOwned>(
    checkpoint: CapabilityCheckpoint,
    kind: CapabilityKind,
) -> Result<T, (ControlErrorCode, String)> {
    if checkpoint.lease_key != kind.lease_key() || checkpoint.schema_version != 1 {
        return Err(failed(format!(
            "checkpoint does not match {kind:?} contract"
        )));
    }
    serde_json::from_value(checkpoint.payload).map_err(|error| failed(error.to_string()))
}

impl WindowsServiceResources {
    /// The resources of a service that `stop` tells to stop.
    pub fn stopped_by(stop: &'static Event) -> Self {
        Self {
            stop: Some(stop),
            ..Self::default()
        }
    }

    fn stopping(&self) -> bool {
        self.stop.is_some_and(Event::is_set)
    }

    fn tunnel_held(&self) -> bool {
        *lock(&self.tunnel_held)
    }

    /// Waits, at most [`TUNNEL_HANDOVER`], for the session holding the
    /// tunnel to let it go.
    fn await_tunnel(&self) {
        let deadline = Instant::now() + TUNNEL_HANDOVER;
        let mut held = lock(&self.tunnel_held);
        while *held {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            held = self
                .tunnel_released
                .wait_timeout(held, left)
                .unwrap_or_else(|poison| poison.into_inner())
                .0;
        }
    }

    /// Whether the leak-protection firewall guards the tunnel on
    /// `interface_index`.
    fn firewall_guards(&self, interface_index: u32) -> bool {
        lock(&self.firewall)
            .as_ref()
            .is_some_and(|active| active.tunnel == interface_index)
    }

    /// Ends the firewall guarding the tunnel on `interface_index`, which no
    /// longer carries packets: BFE releases its filters with the dynamic
    /// session, so the network works as it does without Egrio.
    fn end_firewall_of(&self, interface_index: u32) {
        let mut firewall = lock(&self.firewall);
        if firewall
            .as_ref()
            .is_some_and(|active| active.tunnel == interface_index)
        {
            if let Some(active) = firewall.take() {
                active.session.stop();
            }
        }
    }
}

#[derive(Debug)]
struct ActivePacketSession {
    settings: PacketCaptureSettings,
    /// The session's IPv6 posture, decided once when it opened. The adapter
    /// was set up for it, and the routes, the resolvers and the filters put
    /// on the adapter later, an in-place update of them included, take it
    /// from here: asking the uplink again would answer for another network
    /// than the one the adapter was set up on.
    ipv6: WindowsFirewallIpv6Mode,
    /// Released while the session's adapter exists (field order): Windows
    /// turns off a hotspot whose connection goes away.
    hotspot: WindowsTunnelHotspot,
    /// Stopped before the hold below is let go (field order).
    session: WindowsPacketSession,
    _tunnel: TunnelHold,
}

impl ActivePacketSession {
    /// Gives the hotspot back to the uplink, then closes the tunnel.
    fn stop(&mut self) -> Result<(), String> {
        self.hotspot.release();
        self.session.stop()
    }
}

/// What ends a session whose tunnel can no longer capture, as a lost service
/// would: the firewall goes with the tunnel it guards, and the desktop
/// reports TUN interrupted.
struct TunnelFault {
    resources: Arc<WindowsServiceResources>,
    fault: Arc<Event>,
    tunnel: u32,
}

impl TunnelFault {
    fn raise(&self, reason: &str) {
        eprintln!(
            "egrio-service: the tunnel on interface {} stopped capturing: {reason}",
            self.tunnel
        );
        self.resources.end_firewall_of(self.tunnel);
        self.fault.set();
    }
}

impl WindowsTunnelHotspotHost for TunnelFault {
    fn stopping(&self) -> bool {
        self.resources.stopping()
    }

    fn interrupted(&self, reason: &str) {
        self.raise(reason);
    }

    fn log(&self, message: &str) {
        eprintln!("egrio-service: {message}");
    }
}

struct ActiveFirewallSession {
    settings: FirewallSettings,
    expected_keys: Vec<String>,
    session: WindowsFirewallKillSwitchSession,
    /// The interface of the packet session it guards, which it ends with.
    tunnel: u32,
}

impl std::fmt::Debug for ActiveFirewallSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ActiveFirewallSession")
            .field("settings", &self.settings)
            .field("expected_keys", &self.expected_keys)
            .field("tunnel", &self.tunnel)
            .finish()
    }
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
struct RouteCheckpointPayload {
    baseline_keys: Vec<String>,
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
struct DnsCheckpointPayload {
    baseline_servers: Vec<std::net::IpAddr>,
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
struct FirewallCheckpointPayload {
    baseline_keys: Vec<String>,
    /// The settings in force at prepare time, so a rollback can rebuild the
    /// filter set an in-place update replaced.
    #[serde(default)]
    baseline_settings: Option<FirewallSettings>,
}

impl WindowsPacketControlHandler {
    pub fn new(config: WindowsWintunConfig, client: &AuthenticatedClient) -> Result<Self, String> {
        Self::with_resources(config, client, Arc::new(WindowsServiceResources::default()))
    }

    pub fn with_resources(
        config: WindowsWintunConfig,
        client: &AuthenticatedClient,
        resources: Arc<WindowsServiceResources>,
    ) -> Result<Self, String> {
        Ok(Self {
            config,
            client_executable_path: client.executable_path.clone(),
            target_process: duplicate_for_current_process(client.process.raw())?,
            active: Mutex::new(None),
            fault: Arc::new(
                Event::new().map_err(|error| format!("failed to create an event: {error}"))?,
            ),
            resources,
        })
    }

    /// Set when the packet session this connection opened stops carrying
    /// packets on its own (its Wintun session ended, e.g. the adapter was
    /// disabled). The connection's session ends with it, as a lost service
    /// would: the desktop reports TUN interrupted and restores it through a
    /// new session.
    pub fn fault(&self) -> &Event {
        &self.fault
    }

    /// Ends the session: what it holds of the machine is released.
    pub fn disconnect(&self) {
        let _operation = lock(&self.resources.operations);
        let active = self
            .active
            .lock()
            .expect("Windows packet session mutex")
            .take();
        if let Some(mut active) = active {
            // Drop the firewall and clear the adapter's capture routes and DNS
            // before tearing down the hotspot and tunnel: handing a mobile
            // hotspot back to the uplink can take 4–18 seconds, during which
            // host traffic and DNS must already route over the physical uplink
            // rather than blackholing into an unserviced Wintun ring.
            self.resources
                .end_firewall_of(active.session.interface_index());
            let _ = restore_windows_runtime_routes(&self.config, &[]);
            let _ = restore_windows_runtime_dns(&self.config, &[]);
            let _ = active.stop();
        }
    }

    fn prepare_packet_capture(
        &self,
        settings: serde_json::Value,
    ) -> Result<ControlResponse, (ControlErrorCode, String)> {
        let settings: PacketCaptureSettings = settings_of(settings)?;
        settings.validate().map_err(failed)?;
        let current = lock(&self.active)
            .as_ref()
            .map(|active| active.settings.clone());
        checkpoint(CapabilityKind::PacketCapture, current)
    }

    fn open_packet_capture(
        &self,
        settings: PacketCaptureSettings,
    ) -> Result<ControlResponse, (ControlErrorCode, String)> {
        let mut active = lock(&self.active);
        if active.is_some() {
            return Err(failed("packet capture session is already active"));
        }
        settings.validate().map_err(failed)?;
        let tunnel =
            TunnelHold::take(&self.resources).ok_or_else(|| failed(ANOTHER_SESSIONS_TUNNEL))?;
        // The request is the session's single desired MTU. Other adapter
        // properties keep their existing service configuration and mechanisms.
        let mut capture_config = self.config.clone();
        capture_config.mtu = u16::try_from(settings.mtu)
            .map_err(|_| failed("capture MTU exceeds the Wintun IP packet limit"))?;
        let ipv6 = resolve_windows_ipv6_mode(&capture_config);
        let raw = open_windows_raw_packet_session(&capture_config, ipv6).map_err(failed)?;
        let fault = Arc::new(TunnelFault {
            resources: Arc::clone(&self.resources),
            fault: Arc::clone(&self.fault),
            tunnel: raw.interface_index(),
        });
        let session = WindowsPacketSession::open(
            Box::new(raw),
            Box::new({
                let fault = Arc::clone(&fault);
                move |error| fault.raise(error)
            }),
        )
        .map_err(failed)?;
        // Before the capture routes exist; released ahead of the session
        // should what follows fail (declared after it).
        let hotspot =
            WindowsTunnelHotspot::keep(session.interface_index(), ipv6.tunnels_v6(), fault)
                .map_err(failed)?;
        let handles = session
            .duplicate_into(&self.target_process)
            .map_err(failed)?;
        let response = ControlResponse::PacketChannel(PacketChannel::SharedRing(
            SharedRingChannel::from((handles, session.interface_index(), ipv6.tunnels_v6())),
        ));
        *active = Some(ActivePacketSession {
            settings,
            ipv6,
            hotspot,
            session,
            _tunnel: tunnel,
        });
        Ok(response)
    }

    /// The interface of this session's open packet capture.
    fn tunnel(&self) -> Option<u32> {
        lock(&self.active)
            .as_ref()
            .map(|active| active.session.interface_index())
    }

    /// The IPv6 posture of this session's open packet capture, which what
    /// is applied on its adapter follows.
    fn ipv6(&self) -> Result<WindowsFirewallIpv6Mode, (ControlErrorCode, String)> {
        lock(&self.active)
            .as_ref()
            .map(|active| active.ipv6)
            .ok_or_else(|| failed("Windows routes and DNS are applied on an open packet session"))
    }

    fn close_packet_capture(&self) -> Result<(), (ControlErrorCode, String)> {
        let Some(tunnel) = self.tunnel() else {
            return Ok(());
        };
        if self.resources.firewall_guards(tunnel) {
            return Err(failed(
                "restore the Windows firewall session before closing packet capture",
            ));
        }
        if let Some(mut active) = lock(&self.active).take() {
            active.stop().map_err(failed)?;
        }
        Ok(())
    }

    fn restore_packet_capture(
        &self,
        checkpoint: CapabilityCheckpoint,
    ) -> Result<ControlResponse, (ControlErrorCode, String)> {
        let baseline: Option<PacketCaptureSettings> =
            decode_checkpoint(checkpoint, CapabilityKind::PacketCapture)?;
        if baseline.is_some() {
            return Err(failed(
                "adopting an active packet checkpoint is not implemented",
            ));
        }
        let changed = lock(&self.active).is_some();
        self.close_packet_capture()?;
        Ok(ControlResponse::Operation(CapabilityOperationReport {
            capability: CapabilityKind::PacketCapture,
            changed,
            verified: true,
        }))
    }

    fn prepare_routes(
        &self,
        settings: serde_json::Value,
    ) -> Result<ControlResponse, (ControlErrorCode, String)> {
        let _: RouteSettings = settings_of(settings)?;
        let baseline_keys = if self.beside_anothers_tunnel() {
            Vec::new()
        } else {
            windows_wintun_observe_capture_route_keys(&self.config).map_err(failed)?
        };
        checkpoint(
            CapabilityKind::Route,
            RouteCheckpointPayload { baseline_keys },
        )
    }

    fn apply_routes(
        &self,
        settings: serde_json::Value,
    ) -> Result<ControlResponse, (ControlErrorCode, String)> {
        let settings: RouteSettings = settings_of(settings)?;
        let before = windows_wintun_observe_capture_route_keys(&self.config).map_err(failed)?;
        let observed =
            apply_windows_runtime_routes(&self.config, self.ipv6()?, &settings).map_err(failed)?;
        let verified = if settings.default_route {
            !observed.is_empty()
        } else {
            observed.is_empty()
        };
        Ok(ControlResponse::Operation(CapabilityOperationReport {
            capability: CapabilityKind::Route,
            changed: before != observed,
            verified,
        }))
    }

    fn restore_routes(
        &self,
        checkpoint: CapabilityCheckpoint,
    ) -> Result<ControlResponse, (ControlErrorCode, String)> {
        let payload: RouteCheckpointPayload = decode_checkpoint(checkpoint, CapabilityKind::Route)?;
        let before = windows_wintun_observe_capture_route_keys(&self.config).map_err(failed)?;
        let observed =
            restore_windows_runtime_routes(&self.config, &payload.baseline_keys).map_err(failed)?;
        Ok(ControlResponse::Operation(CapabilityOperationReport {
            capability: CapabilityKind::Route,
            changed: before != observed,
            verified: observed == payload.baseline_keys,
        }))
    }

    fn prepare_dns(
        &self,
        settings: serde_json::Value,
    ) -> Result<ControlResponse, (ControlErrorCode, String)> {
        let _: DnsSettings = settings_of(settings)?;
        let baseline_servers = if self.beside_anothers_tunnel() {
            Vec::new()
        } else {
            windows_wintun_observe_capture_dns_servers(&self.config).map_err(failed)?
        };
        checkpoint(
            CapabilityKind::Dns,
            DnsCheckpointPayload { baseline_servers },
        )
    }

    fn apply_dns(
        &self,
        settings: serde_json::Value,
    ) -> Result<ControlResponse, (ControlErrorCode, String)> {
        let settings: DnsSettings = settings_of(settings)?;
        let before = windows_wintun_observe_capture_dns_servers(&self.config).map_err(failed)?;
        let observed =
            apply_windows_runtime_dns(&self.config, self.ipv6()?, &settings).map_err(failed)?;
        Ok(ControlResponse::Operation(CapabilityOperationReport {
            capability: CapabilityKind::Dns,
            changed: before != observed,
            verified: true,
        }))
    }

    fn restore_dns(
        &self,
        checkpoint: CapabilityCheckpoint,
    ) -> Result<ControlResponse, (ControlErrorCode, String)> {
        let payload: DnsCheckpointPayload = decode_checkpoint(checkpoint, CapabilityKind::Dns)?;
        let before = windows_wintun_observe_capture_dns_servers(&self.config).map_err(failed)?;
        let observed =
            restore_windows_runtime_dns(&self.config, &payload.baseline_servers).map_err(failed)?;
        let mut baseline = payload.baseline_servers;
        baseline.sort();
        baseline.dedup();
        Ok(ControlResponse::Operation(CapabilityOperationReport {
            capability: CapabilityKind::Dns,
            changed: before != observed,
            verified: observed == baseline,
        }))
    }

    fn prepare_firewall(
        &self,
        settings: serde_json::Value,
    ) -> Result<ControlResponse, (ControlErrorCode, String)> {
        let _: FirewallSettings = settings_of(settings)?;
        let (baseline_keys, baseline_settings) = if self.beside_anothers_tunnel() {
            (Vec::new(), None)
        } else {
            (
                windows_firewall_observe_kill_switch_filter_keys().map_err(failed)?,
                lock(&self.resources.firewall)
                    .as_ref()
                    .map(|active| active.settings.clone()),
            )
        };
        checkpoint(
            CapabilityKind::Firewall,
            FirewallCheckpointPayload {
                baseline_keys,
                baseline_settings,
            },
        )
    }

    fn apply_firewall(
        &self,
        settings: serde_json::Value,
    ) -> Result<ControlResponse, (ControlErrorCode, String)> {
        let settings: FirewallSettings = settings_of(settings)?;
        if settings.kill_switch && !settings.allow_lan {
            return Err(failed(
                "Windows runtime firewall without LAN bypass is not implemented",
            ));
        }

        let before = windows_firewall_observe_kill_switch_filter_keys().map_err(failed)?;
        let mut active_firewall = lock(&self.resources.firewall);
        if !settings.kill_switch {
            let changed = active_firewall.take().is_some();
            let observed = windows_firewall_observe_kill_switch_filter_keys().map_err(failed)?;
            return Ok(ControlResponse::Operation(CapabilityOperationReport {
                capability: CapabilityKind::Firewall,
                changed,
                verified: observed.is_empty(),
            }));
        }
        if let Some(active) = active_firewall.as_mut() {
            if active.settings == settings {
                return Ok(ControlResponse::Operation(CapabilityOperationReport {
                    capability: CapabilityKind::Firewall,
                    changed: false,
                    verified: before == active.expected_keys,
                }));
            }
            let (plan, tunnel) = self.kill_switch_plan(&settings)?;
            active
                .session
                .reconcile_filter_plan(&plan)
                .map_err(failed)?;
            active.expected_keys = plan_keys(&plan);
            active.settings = settings;
            active.tunnel = tunnel;
            let observed = windows_firewall_observe_kill_switch_filter_keys().map_err(failed)?;
            return Ok(ControlResponse::Operation(CapabilityOperationReport {
                capability: CapabilityKind::Firewall,
                changed: before != observed,
                verified: observed == active.expected_keys,
            }));
        }
        if !before.is_empty() {
            return Err(failed("another Egrio WFP filter session is already active"));
        }
        let (plan, tunnel) = self.kill_switch_plan(&settings)?;
        let mut session = start_windows_firewall_kill_switch_session().map_err(failed)?;
        session.install_filter_plan(&plan).map_err(failed)?;
        let expected_keys = plan_keys(&plan);
        let observed = windows_firewall_observe_kill_switch_filter_keys().map_err(failed)?;
        let verified = observed == expected_keys;
        if !verified {
            session.stop();
            return Err(failed(
                "Windows WFP observation did not match the installed filter set",
            ));
        }
        *active_firewall = Some(ActiveFirewallSession {
            settings,
            expected_keys,
            session,
            tunnel,
        });
        Ok(ControlResponse::Operation(CapabilityOperationReport {
            capability: CapabilityKind::Firewall,
            changed: before != observed,
            verified,
        }))
    }

    fn restore_firewall(
        &self,
        checkpoint: CapabilityCheckpoint,
    ) -> Result<ControlResponse, (ControlErrorCode, String)> {
        let payload: FirewallCheckpointPayload =
            decode_checkpoint(checkpoint, CapabilityKind::Firewall)?;
        let before = windows_firewall_observe_kill_switch_filter_keys().map_err(failed)?;
        let mut active_firewall = lock(&self.resources.firewall);
        match (payload.baseline_settings, active_firewall.as_mut()) {
            // Rolling back an in-place update: rebuild the filters the
            // update replaced.
            (Some(settings), Some(active)) if !payload.baseline_keys.is_empty() => {
                let (plan, tunnel) = self.kill_switch_plan(&settings)?;
                active
                    .session
                    .reconcile_filter_plan(&plan)
                    .map_err(failed)?;
                active.expected_keys = plan_keys(&plan);
                active.settings = settings;
                active.tunnel = tunnel;
            }
            _ => {
                if let Some(active) = active_firewall.take() {
                    active.session.stop();
                }
            }
        }
        drop(active_firewall);
        let observed = windows_firewall_observe_kill_switch_filter_keys().map_err(failed)?;
        Ok(ControlResponse::Operation(CapabilityOperationReport {
            capability: CapabilityKind::Firewall,
            changed: before != observed,
            verified: observed == payload.baseline_keys,
        }))
    }
}

impl WindowsPacketControlHandler {
    /// The leak-protection filter plan for `settings` on this connection's
    /// packet session, in the IPv6 posture the session opened with, and the
    /// interface it guards. A session that stopped carrying packets gets
    /// none: its firewall ended with it.
    fn kill_switch_plan(
        &self,
        settings: &FirewallSettings,
    ) -> Result<(WindowsFirewallKillSwitchFilterPlan, u32), (ControlErrorCode, String)> {
        let (interface_index, ipv6) = lock(&self.active)
            .as_ref()
            .filter(|active| active.session.carries_packets())
            .map(|active| (active.session.interface_index(), active.ipv6))
            .ok_or_else(|| {
                failed("Windows firewall apply requires a packet session that carries packets")
            })?;
        let plan =
            windows_firewall_kill_switch_filter_plan(WindowsFirewallKillSwitchFilterPlanInput {
                wintun_interface_index: interface_index,
                protected_app_paths: vec![self.client_executable_path.clone()],
                ipv6,
                allow_lan: settings.allow_lan,
                excluded_prefixes: settings.excluded_prefixes.clone(),
                fake_ip_prefixes: settings.fake_ip_prefixes.clone(),
            });
        if !plan.production_ready {
            return Err(failed(format!(
                "Windows WFP filter plan is not ready: {}",
                plan.blockers.join("; ")
            )));
        }
        Ok((plan, interface_index))
    }
}

fn plan_keys(plan: &WindowsFirewallKillSwitchFilterPlan) -> Vec<String> {
    let mut keys = plan
        .filters
        .iter()
        .map(|filter| filter.key.clone())
        .collect::<Vec<_>>();
    keys.sort();
    keys.dedup();
    keys
}

const ANOTHER_SESSIONS_TUNNEL: &str = "another Egrio session holds the tunnel";

impl WindowsPacketControlHandler {
    /// Whether another session's packet capture is open. The adapter, and
    /// the routes, DNS servers and filters on it, are then that session's:
    /// this one has nothing of its own on the machine.
    fn beside_anothers_tunnel(&self) -> bool {
        self.resources.tunnel_held() && self.tunnel().is_none()
    }

    /// What a request gets while another session holds the tunnel, where
    /// serving it as usual would take that session's state for this one's.
    /// Applying anything would change the other session's routes, DNS
    /// servers or filters under it. A checkpoint this session restores has
    /// nothing left to put back: the adapter and everything on it went with
    /// its own tunnel when that closed. Preparing is served as usual, with an
    /// empty baseline (see the `prepare_*` methods): recording the other
    /// session's state as what to restore to would have this one's restore
    /// put it back.
    fn answer_beside_anothers_tunnel(
        &self,
        request: &ControlRequest,
    ) -> Option<Result<ControlResponse, (ControlErrorCode, String)>> {
        if !self.beside_anothers_tunnel() {
            return None;
        }
        match request {
            ControlRequest::Apply { .. } | ControlRequest::OpenPacketCapture { .. } => {
                Some(Err(failed(ANOTHER_SESSIONS_TUNNEL)))
            }
            ControlRequest::Restore { checkpoint } => checkpoint
                .lease_key
                .capability_kind()
                .filter(|kind| *kind != CapabilityKind::SystemProxy)
                .map(|capability| {
                    Ok(ControlResponse::Operation(CapabilityOperationReport {
                        capability,
                        changed: false,
                        verified: true,
                    }))
                }),
            _ => None,
        }
    }
}

impl ControlRequestHandler for WindowsPacketControlHandler {
    fn handle(
        &self,
        request: ControlRequest,
    ) -> Result<ControlResponse, (ControlErrorCode, String)> {
        if matches!(request, ControlRequest::OpenPacketCapture { .. }) && self.tunnel().is_none() {
            self.resources.await_tunnel();
        }
        let _operation = lock(&self.resources.operations);
        if let Some(answer) = self.answer_beside_anothers_tunnel(&request) {
            return answer;
        }
        match request {
            ControlRequest::Prepare {
                capability: CapabilityKind::PacketCapture,
                settings,
            } => self.prepare_packet_capture(settings),
            ControlRequest::Prepare {
                capability: CapabilityKind::Route,
                settings,
            } => self.prepare_routes(settings),
            ControlRequest::Apply {
                capability: CapabilityKind::Route,
                settings,
            } => self.apply_routes(settings),
            ControlRequest::Prepare {
                capability: CapabilityKind::Dns,
                settings,
            } => self.prepare_dns(settings),
            ControlRequest::Apply {
                capability: CapabilityKind::Dns,
                settings,
            } => self.apply_dns(settings),
            ControlRequest::Prepare {
                capability: CapabilityKind::Firewall,
                settings,
            } => self.prepare_firewall(settings),
            ControlRequest::Apply {
                capability: CapabilityKind::Firewall,
                settings,
            } => self.apply_firewall(settings),
            ControlRequest::Restore { checkpoint } => {
                match checkpoint.lease_key.capability_kind() {
                    Some(CapabilityKind::PacketCapture) => self.restore_packet_capture(checkpoint),
                    Some(CapabilityKind::Route) => self.restore_routes(checkpoint),
                    Some(CapabilityKind::Dns) => self.restore_dns(checkpoint),
                    Some(CapabilityKind::Firewall) => self.restore_firewall(checkpoint),
                    _ => Err((
                        ControlErrorCode::UnsupportedMethod,
                        "control method is not implemented by the packet handler".into(),
                    )),
                }
            }
            ControlRequest::OpenPacketCapture { settings }
                if settings.source == PacketCaptureSource::Tun =>
            {
                self.open_packet_capture(settings)
            }
            ControlRequest::OpenPacketCapture { .. } => Err(failed(
                "Windows service packet capture requires the tun source",
            )),
            _ => Err((
                ControlErrorCode::UnsupportedMethod,
                "control method is not implemented by the packet handler".into(),
            )),
        }
    }

    fn response_failed(&self, response: &ControlResponse) {
        let ControlResponse::PacketChannel(PacketChannel::SharedRing(handles)) = response else {
            return;
        };
        DuplicatedPacketHandles::from(handles).close_in_target(&self.target_process);
        self.disconnect();
    }
}

impl Drop for WindowsPacketControlHandler {
    fn drop(&mut self) {
        self.disconnect();
    }
}
