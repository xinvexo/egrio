//! The capture layers, the traffic mode, the active profile and the Core's
//! listener: reading them, switching them, and recording what went wrong.

use egrio_core::TrafficPolicyMode;
use egrio_desktop::operations::{capture, profiles, telemetry};
use egrio_desktop::profile_configuration::{
    ProfileConfigurationPhase, ProfileConfigurationUpdateReport,
};
use egrio_desktop::profile_store::SavedProfileSummary;
use egrio_desktop::user_error::UserError;
use egrio_platform::{CaptureLayer, CaptureLayers};

use super::Ui;
use crate::backend::Backend;
use crate::messages::{Level, Source, Title};
use crate::msg::Msg;
use crate::state::{Change, Remote, Section};

impl<B: Backend> Ui<B> {
    pub(super) fn load_capture(&self) {
        self.sender.send(Msg::CaptureStatus(capture::capture_status(
            &self.desktop.runtime,
        )));
    }

    pub(super) fn load_core(&mut self) -> bool {
        let next = telemetry::native_core_status(&self.desktop.runtime);
        let changed = self.state.core.as_ref().is_none_or(|prev| {
            prev.state != next.state
                || prev.listen_addr != next.listen_addr
                || prev.listener_fallback != next.listener_fallback
                || prev.dns_listen_addr != next.dns_listen_addr
                || prev.last_error != next.last_error
        });
        self.state.core = Some(next);
        changed | self.announce_listener_fallback() | self.sync_egress()
    }

    pub(super) fn load_active_profile(&mut self) {
        let request = self.active_profile_fence.next();
        let runtime = self.desktop.runtime.clone();
        self.spawn_blocking(move || Msg::ActiveProfile {
            request,
            result: profiles::active_profile(&runtime),
        });
    }

    pub(super) fn capture_status(&mut self, status: capture::CaptureStatus) -> bool {
        let changed = self.state.capture.as_ref() != Some(&status);
        let layers = status.layers;
        self.state.capture = Some(status);
        self.observe_capture_layers(layers);
        changed | self.sync_egress()
    }

    pub(super) fn active_profile_loaded(
        &mut self,
        request: u64,
        result: Result<Option<SavedProfileSummary>, String>,
    ) -> bool {
        if !self.active_profile_fence.is_current(request) {
            return false;
        }
        self.apply_active_profile(result)
    }

    pub(super) fn set_active_profile(
        &mut self,
        result: Result<Option<SavedProfileSummary>, String>,
    ) {
        self.active_profile_fence.invalidate();
        self.apply_active_profile(result);
    }

    fn apply_active_profile(
        &mut self,
        result: Result<Option<SavedProfileSummary>, String>,
    ) -> bool {
        let next: Remote<Option<SavedProfileSummary>> = result.into();
        let changed = self.state.active_profile != next;
        self.state.active_profile = next;
        if self.main.is_some() && self.state.section == Section::Rules {
            self.rules_follow_profile();
        }
        if self.main.is_some()
            && matches!(self.state.section, Section::Settings | Section::Activity)
        {
            self.load_network_settings();
        }
        self.inventory_follows_profile();
        changed | self.sync_egress()
    }

    /// Records a listener port switch once per switch.
    fn announce_listener_fallback(&mut self) -> bool {
        let fallback = self.state.port_fallback();
        if fallback == self.announced_fallback {
            return false;
        }
        self.announced_fallback = fallback;
        if let Some(fallback) = fallback {
            self.note(
                Level::Warning,
                Source::Listener,
                Title::PortFallback {
                    requested: fallback.requested,
                    actual: fallback.actual,
                },
                Some(fallback.message_detail()),
            );
            return true;
        }
        false
    }

    pub(super) fn toggle_capture(&mut self, layer: CaptureLayer) {
        if self.state.transition_pending() {
            return;
        }
        let on = self.state.layer_on(layer);
        if !on && self.state.needs_profile() {
            return;
        }
        let runtime = self.desktop.runtime.clone();
        self.begin_change(Change::Capture { layer, enabled: !on }, async move {
            Msg::CaptureChanged(capture::set_capture_layer(&runtime, layer, !on).await)
        });
    }

    /// A capture switch ended: its switches show the layers it left at
    /// once, and the status read next confirms them.
    pub(super) fn capture_changed(
        &mut self,
        result: Result<capture::CaptureLayersReport, UserError>,
    ) {
        let change = self.state.change.take().map(|running| running.change);
        let Some(Change::Capture { layer, enabled }) = change else {
            self.load_capture();
            return;
        };
        let (source, failed) = match (layer, enabled) {
            (CaptureLayer::SystemProxy, true) => (Source::SystemProxy, Title::SystemProxyOnFailed),
            (CaptureLayer::SystemProxy, false) => {
                (Source::SystemProxy, Title::SystemProxyOffFailed)
            }
            (CaptureLayer::Tun, true) => (Source::Tun, Title::TunOnFailed),
            (CaptureLayer::Tun, false) => (Source::Tun, Title::TunOffFailed),
        };
        match result {
            Ok(report) => {
                if let Some(status) = &mut self.state.capture {
                    status.layers = report.layers;
                    status.preparation = report.preparation;
                }
                self.observe_capture_layers(report.layers);
                if report.approval_required {
                    self.note(Level::Warning, source, Title::TunApproval, None);
                } else if let Some(error) = report.error {
                    self.note(Level::Error, source, failed, Some(error.into()));
                }
            }
            Err(error) => self.note(Level::Error, source, failed, Some(error.into())),
        }
        if layer == CaptureLayer::Tun && enabled {
            self.load_tun_environment();
        }
        self.load_capture();
        self.load_core();
        let _ = self.sync_egress();
    }

    /// The layers that waited for rule sets did not turn on once they
    /// arrived: each says why.
    pub(super) fn capture_start_failed(&mut self, layers: CaptureLayers, error: UserError) {
        for (layer, source, failed) in [
            (
                CaptureLayer::SystemProxy,
                Source::SystemProxy,
                Title::SystemProxyOnFailed,
            ),
            (CaptureLayer::Tun, Source::Tun, Title::TunOnFailed),
        ] {
            if layers.get(layer) {
                self.note(Level::Error, source, failed, Some(error.clone().into()));
            }
        }
    }

    /// Turns the layers the user left on when the app last ran back on,
    /// once at launch; their switches show them on meanwhile.
    pub(super) fn restore_capture(&mut self, wanted: CaptureLayers) {
        if !wanted.any() || self.state.transition_pending() {
            return;
        }
        let runtime = self.desktop.runtime.clone();
        self.begin_change(Change::Restore(wanted), async move {
            Msg::CaptureRestored(capture::restore_capture_layers(&runtime, wanted).await)
        });
    }

    /// The launch's restore ended: the switches show the layers it left,
    /// and each remembered layer it could not turn on says why.
    pub(super) fn capture_restored(
        &mut self,
        result: Result<capture::CaptureRestoreReport, UserError>,
    ) {
        let change = self.state.change.take().map(|running| running.change);
        let Some(Change::Restore(wanted)) = change else {
            self.load_capture();
            return;
        };
        let (layers, error, tun_not_ready) = match result {
            Ok(restore) => {
                if restore.tun_not_ready {
                    self.note(Level::Warning, Source::Tun, Title::TunNotRestored, None);
                }
                if let Some(status) = &mut self.state.capture {
                    status.preparation = restore.report.preparation;
                }
                (
                    Some(restore.report.layers),
                    restore.report.error,
                    restore.tun_not_ready,
                )
            }
            Err(error) => (None, Some(error), false),
        };
        if let Some(layers) = layers {
            if let Some(status) = &mut self.state.capture {
                status.layers = layers;
            }
            self.observe_capture_layers(layers);
        }
        if let Some(error) = error {
            let reached = layers.unwrap_or(CaptureLayers::NONE);
            let mut expected = wanted;
            if tun_not_ready {
                expected.tun = false;
            }
            for (layer, source, failed) in [
                (
                    CaptureLayer::SystemProxy,
                    Source::SystemProxy,
                    Title::SystemProxyOnFailed,
                ),
                (CaptureLayer::Tun, Source::Tun, Title::TunOnFailed),
            ] {
                if expected.get(layer) && !reached.get(layer) {
                    self.note(Level::Error, source, failed, Some(error.clone().into()));
                }
            }
        }
        self.load_capture();
        self.load_core();
        let _ = self.sync_egress();
    }

    pub(super) fn set_traffic_policy(&mut self, mode: TrafficPolicyMode) {
        if self.state.selection_locked() {
            return;
        }
        let Some(profile) = self.state.active_profile.ready().and_then(Option::as_ref) else {
            return;
        };
        if profile.traffic_policy_mode == mode {
            return;
        }
        let (runtime, profile_id) = (self.desktop.runtime.clone(), profile.id.clone());
        self.begin_change(Change::Mode(mode), async move {
            Msg::PolicyChanged(
                profiles::set_profile_traffic_policy(&runtime, profile_id, mode, None).await,
            )
        });
    }

    /// A change of the traffic mode, the global outbound or a group's
    /// member ended; `failed` names its failure. A saved mode, outbound or
    /// member shows at once, and the profile read next confirms it.
    pub(super) fn policy_changed(
        &mut self,
        result: Result<ProfileConfigurationUpdateReport, UserError>,
        failed: Title,
    ) {
        let change = self.state.change.take().map(|running| running.change);
        let saved = result
            .as_ref()
            .is_ok_and(|report| report.phase != ProfileConfigurationPhase::Rejected);
        if let (true, Remote::Ready(Some(profile))) = (saved, &mut self.state.active_profile) {
            match change {
                Some(Change::Mode(mode)) => profile.traffic_policy_mode = mode,
                Some(Change::GlobalOutbound(outbound)) => profile.global_outbound = Some(outbound),
                Some(Change::Member { group_id, member }) => {
                    self.state
                        .inventory
                        .set_choice(&profile.id, &group_id, &member);
                    self.tray_cache.set_choice(
                        &profile.id,
                        &group_id,
                        &member,
                        &mut self.state.latency,
                    );
                }
                _ => {}
            }
        }
        self.configuration_changed(result, failed);
        let _ = self.sync_egress();
        self.load_active_profile();
        self.load_capture();
        self.load_core();
    }

    /// Records how a profile configuration change ended where the user
    /// cannot see it in place: not yet applied, applied with cleanup still
    /// running, refused or incomplete, or failed with `failed` as its title.
    pub(super) fn configuration_changed(
        &mut self,
        result: Result<ProfileConfigurationUpdateReport, UserError>,
        failed: Title,
    ) {
        match result {
            Ok(report) => {
                let notice = match report.phase {
                    ProfileConfigurationPhase::PendingApply => {
                        Some((Level::Warning, Title::ConfigurationPending))
                    }
                    ProfileConfigurationPhase::AppliedCleanupPending => {
                        Some((Level::Warning, Title::ConfigurationCleanupPending))
                    }
                    ProfileConfigurationPhase::Rejected => {
                        Some((Level::Error, Title::ConfigurationRejected))
                    }
                    ProfileConfigurationPhase::Degraded => {
                        Some((Level::Error, Title::ConfigurationDegraded))
                    }
                    _ => None,
                };
                if let Some((level, title)) = notice {
                    self.note(
                        level,
                        Source::Configuration,
                        title,
                        report.error.map(Into::into),
                    );
                }
            }
            Err(error) => self.note(
                Level::Error,
                Source::Configuration,
                failed,
                Some(error.into()),
            ),
        }
    }
}

impl<T> From<Result<T, String>> for Remote<T> {
    fn from(result: Result<T, String>) -> Self {
        match result {
            Ok(value) => Remote::Ready(value),
            Err(error) => Remote::Failed(error),
        }
    }
}
