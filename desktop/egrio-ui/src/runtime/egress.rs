//! Event-driven lifecycle for the Activity page's public egress lookup.
//!
//! There is no periodic timer: a lookup runs at most once per distinct
//! [`EgressKey`] while the Activity page is visible and unminimized, or when
//! the user explicitly presses manual refresh. Switching pages, minimizing, or
//! closing and reopening the main window reuses the cached result whenever the
//! effective [`EgressKey`] has not changed.

use egrio_core::{NativeCoreState, TrafficPolicyMode};
use egrio_desktop::network_probe::PublicIpInfo;
use egrio_desktop::operations::egress;
use egrio_platform::CaptureLayers;

use super::{RequestFence, Ui};
use crate::backend::Backend;
use crate::msg::Msg;
use crate::state::{Change, Remote, Section, State};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EgressHop {
    pub name: String,
    pub endpoint: Option<(String, Option<String>, Option<u16>, Option<String>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EgressRoute {
    /// Active profile summary arrived before its node/group inventory loaded.
    /// Upgraded in place when the topology loads so initial launch does not
    /// fire a second probe.
    Unloaded,
    /// Global mode: resolved hop chain of the effective global outbound.
    Global(Vec<EgressHop>),
    /// Rule mode: resolved active hop chains of the profile's policy groups
    /// (or testable proxy endpoints when the profile defines no groups).
    Rule(Vec<(String, Vec<EgressHop>)>),
}

impl EgressRoute {
    fn is_unloaded(&self) -> bool {
        matches!(self, Self::Unloaded)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct EgressKey {
    pub profile_id: String,
    pub mode: TrafficPolicyMode,
    pub route: EgressRoute,
    pub capture_on_epoch: u64,
    pub outbound_config_epoch: u64,
}

impl EgressKey {
    /// Upgrades an `Unloaded` route to the newly loaded topology of the same
    /// profile and epochs without treating it as a route change.
    fn try_upgrade_unloaded(&mut self, incoming: &Self) -> bool {
        if self.profile_id == incoming.profile_id
            && self.mode == incoming.mode
            && self.capture_on_epoch == incoming.capture_on_epoch
            && self.outbound_config_epoch == incoming.outbound_config_epoch
            && self.route.is_unloaded()
            && !incoming.route.is_unloaded()
        {
            self.route = incoming.route.clone();
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) enum EgressPhase {
    /// No active proxy egress (no profile, Core stopped, or Direct/terminal outbound).
    #[default]
    Idle,
    /// Effective egress changed while Activity was hidden, minimized, or closed;
    /// waits quietly without network traffic until Activity is shown.
    Stale(EgressKey),
    /// Single-flight probe bound to `(key, token)`.
    Probing { key: EgressKey, token: u64 },
    /// Cached lookup result for `key`.
    Ready(EgressKey),
    /// Failed lookup for `key`; not retried until `key` changes or manual refresh.
    Failed(EgressKey),
}

impl EgressPhase {
    fn key(&self) -> Option<&EgressKey> {
        match self {
            Self::Idle => None,
            Self::Stale(key) | Self::Probing { key, .. } | Self::Ready(key) | Self::Failed(key) => {
                Some(key)
            }
        }
    }

    fn key_mut(&mut self) -> Option<&mut EgressKey> {
        match self {
            Self::Idle => None,
            Self::Stale(key) | Self::Probing { key, .. } | Self::Ready(key) | Self::Failed(key) => {
                Some(key)
            }
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct EgressLifecycle {
    pub phase: EgressPhase,
    pub fence: RequestFence,
    prev_layers: Option<CaptureLayers>,
    pub capture_on_epoch: u64,
    pub outbound_config_epoch: u64,
}

/// A profile-wide terminal outbound sends nothing through a proxy.
pub(crate) fn is_terminal_outbound(outbound: &str) -> bool {
    matches!(
        outbound.trim().to_ascii_uppercase().as_str(),
        "DIRECT" | "REJECT" | "REJECT-DROP" | "BLOCK"
    )
}

enum EvalKey {
    /// Waiting for initial `ActiveProfile` read to finish.
    WaitingProfile,
    /// No proxy egress applies; enter `Idle`.
    Idle,
    /// Active proxy egress identified by `EgressKey`.
    Active(EgressKey),
}

fn evaluate_key(
    state: &State,
    tray_cache: &crate::tray::Cache,
    capture_on_epoch: u64,
    outbound_config_epoch: u64,
) -> EvalKey {
    let capturing = state
        .capture
        .as_ref()
        .is_some_and(|status| status.layers.system_proxy || status.layers.tun);
    let core_listening = state
        .core
        .as_ref()
        .is_some_and(|core| core.state == NativeCoreState::Running && core.listen_addr.is_some());
    let core_known_stopped = state
        .core
        .as_ref()
        .is_some_and(|core| core.state != NativeCoreState::Running || core.listen_addr.is_none());
    if !(core_listening || (capturing && !core_known_stopped)) {
        return EvalKey::Idle;
    }

    let profile = match &state.active_profile {
        Remote::Loading => return EvalKey::WaitingProfile,
        Remote::Ready(Some(profile)) => profile,
        Remote::Ready(None) | Remote::Failed(_) => return EvalKey::Idle,
    };

    let mode = profile.traffic_policy_mode;
    if mode == TrafficPolicyMode::Direct {
        return EvalKey::Idle;
    }
    if mode == TrafficPolicyMode::Global
        && is_terminal_outbound(profile.global_outbound.as_deref().unwrap_or_default())
    {
        return EvalKey::Idle;
    }

    // The topology kept for the tray is read with every inventory and
    // outlives the main window, so the route is the same one whether the
    // window is open or closed.
    let route = match tray_cache.resolve_egress_route(
        &profile.id,
        &profile.source_revision,
        mode,
        profile.global_outbound.as_deref(),
    ) {
        Some(Some(route)) => route,
        Some(None) => return EvalKey::Idle,
        None => EgressRoute::Unloaded,
    };

    EvalKey::Active(EgressKey {
        profile_id: profile.id.clone(),
        mode,
        route,
        capture_on_epoch,
        outbound_config_epoch,
    })
}

impl<B: Backend> Ui<B> {
    /// Records `off -> on` capture layer activations. Turning a layer off
    /// (`on -> off`) leaves `capture_on_epoch` untouched so existing egress
    /// information is not re-fetched needlessly.
    pub(super) fn observe_capture_layers(&mut self, next: CaptureLayers) {
        let mut tun_stopped = false;
        if let Some(prev) = self.egress.prev_layers {
            if (!prev.system_proxy && next.system_proxy) || (!prev.tun && next.tun) {
                self.egress.capture_on_epoch += 1;
            }
            tun_stopped = prev.tun && !next.tun;
        }
        self.egress.prev_layers = Some(next);
        if tun_stopped {
            self.load_tun_environment();
        }
    }

    pub(super) fn note_tun_recovered(&mut self) {
        self.egress.capture_on_epoch += 1;
        let _ = self.sync_egress();
    }

    /// Marks an applied outbound-affecting configuration mutation (manual
    /// Reapply, IPv6 toggle, DNS save, Rule-mode rule change, or active YAML
    /// save) so `EgressKey` advances once.
    pub(super) fn note_outbound_config_changed(&mut self) {
        self.egress.outbound_config_epoch += 1;
        let _ = self.sync_egress();
    }

    /// Preserves `Ready` / `Failed` egress state across window close so
    /// reopening the window reuses the cached IP when nothing changed, while
    /// parking any unfinished in-flight probe back to `Stale`.
    pub(super) fn on_window_closed_egress(&mut self) {
        if let EgressPhase::Probing { key, .. } = &self.egress.phase {
            let key = key.clone();
            self.egress.fence.invalidate();
            self.egress.phase = EgressPhase::Stale(key);
            self.state.public_ip = Remote::Loading;
        }
    }

    /// Explicit manual refresh (`↻` button): always starts a fresh probe for
    /// the current `EgressKey` when proxy egress is active.
    pub(super) fn force_refresh_egress(&mut self) {
        match evaluate_key(
            &self.state,
            &self.tray_cache,
            self.egress.capture_on_epoch,
            self.egress.outbound_config_epoch,
        ) {
            EvalKey::Idle => {
                self.egress.fence.invalidate();
                self.egress.phase = EgressPhase::Idle;
                self.state.public_ip = Remote::Loading;
            }
            EvalKey::WaitingProfile => {}
            EvalKey::Active(key) => {
                self.start_egress_probe(key);
            }
        }
    }

    /// Reconciles the 5-state egress machine against current runtime state,
    /// probing lazily only when Activity is visible and unminimized.
    pub(super) fn sync_egress(&mut self) -> bool {
        let eval = evaluate_key(
            &self.state,
            &self.tray_cache,
            self.egress.capture_on_epoch,
            self.egress.outbound_config_epoch,
        );
        let key = match eval {
            EvalKey::WaitingProfile => return false,
            EvalKey::Idle => {
                self.egress.fence.invalidate();
                let was_idle = matches!(self.egress.phase, EgressPhase::Idle);
                self.egress.phase = EgressPhase::Idle;
                let was_loading = matches!(self.state.public_ip, Remote::Loading);
                self.state.public_ip = Remote::Loading;
                return !was_idle || !was_loading;
            }
            EvalKey::Active(key) => key,
        };

        if let Some(existing) = self.egress.phase.key_mut() {
            let _ = existing.try_upgrade_unloaded(&key);
        }

        // When `ActiveProfile` advances `source_revision` (e.g. toggling
        // `AllowLan` or editing an unused node) before the matching
        // `Inventory` read finishes, hold the already-resolved route for the
        // same `(profile_id, mode, capture_on_epoch, outbound_config_epoch)`
        // until `Msg::Inventory` arrives instead of transiently dropping to
        // `Unloaded` and re-probing.
        if key.route.is_unloaded()
            && self.egress.phase.key().is_some_and(|existing| {
                existing.profile_id == key.profile_id
                    && existing.mode == key.mode
                    && existing.capture_on_epoch == key.capture_on_epoch
                    && existing.outbound_config_epoch == key.outbound_config_epoch
                    && !existing.route.is_unloaded()
            })
        {
            return false;
        }

        let mut changed = false;
        if self.egress.phase.key() != Some(&key) {
            self.egress.fence.invalidate();
            self.egress.phase = EgressPhase::Stale(key.clone());
            if !matches!(self.state.public_ip, Remote::Loading) {
                self.state.public_ip = Remote::Loading;
                changed = true;
            }
        }

        let routing_transition_in_flight = matches!(
            self.state.change.as_ref().map(|r| &r.change),
            Some(
                Change::Mode(_)
                    | Change::GlobalOutbound(_)
                    | Change::Member { .. }
                    | Change::Profile(_)
                    | Change::Reapply
            )
        );
        let activity_visible =
            self.main.is_some() && !self.minimized && self.state.section == Section::Activity;
        if activity_visible
            && !routing_transition_in_flight
            && matches!(self.egress.phase, EgressPhase::Stale(_))
        {
            changed |= self.start_egress_probe(key);
        }
        changed
    }

    fn start_egress_probe(&mut self, key: EgressKey) -> bool {
        let token = self.egress.fence.next();
        self.egress.phase = EgressPhase::Probing { key, token };
        let changed = !matches!(self.state.public_ip, Remote::Loading);
        self.state.public_ip = Remote::Loading;
        let runtime = self.desktop.runtime.clone();
        self.spawn(async move {
            Msg::PublicIp {
                request: token,
                result: Box::new(egress::public_ip_info(&runtime).await),
            }
        });
        changed
    }

    pub(super) fn public_ip(&mut self, request: u64, result: Result<PublicIpInfo, String>) {
        if !self.egress.fence.is_current(request) {
            return;
        }
        let Some(key) = (match &self.egress.phase {
            EgressPhase::Probing { key, token } if *token == request => Some(key.clone()),
            _ => None,
        }) else {
            return;
        };
        match result {
            Ok(info) => {
                self.egress.phase = EgressPhase::Ready(key);
                self.state.public_ip = Remote::Ready(info);
            }
            Err(error) => {
                self.egress.phase = EgressPhase::Failed(key);
                self.state.public_ip = Remote::Failed(error);
            }
        }
    }
}
