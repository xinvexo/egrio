//! The settings page's reads and actions. Startup switches, the log level,
//! the look and the language are app preferences saved off the main thread;
//! each changes at once and goes back if saving fails. The IPv6 and LAN
//! switches are profile configuration changes, like the traffic mode.

use egrio_desktop::desktop_behavior::{DesktopBehaviorSettings, ThemePreference};
use egrio_desktop::logging;
use egrio_desktop::operations::{capture, settings};
use egrio_desktop::profile_configuration::ProfileConfigurationPhase;
use egrio_desktop::profile_network_settings::{ProfileNetworkSetting, ProfileNetworkSettings};
use egrio_desktop::tun_environment::TunEnvironment;
use egrio_desktop::ui_text;
use egrio_desktop::user_error::UserError;

use super::Ui;
use crate::backend::{Appearance, Backend};
use crate::messages::{Level, Source, Title};
use crate::msg::{Msg, SavedSetting, SettingsMsg};
use crate::state::{Change, Remote};

pub(super) fn appearance(theme: ThemePreference) -> Appearance {
    match theme {
        ThemePreference::System => Appearance::System,
        ThemePreference::Light => Appearance::Light,
        ThemePreference::Dark => Appearance::Dark,
    }
}

impl<B: Backend> Ui<B> {
    /// Everything the page shows that the other pages do not read, plus a
    /// fresh read of TUN mode's environment state.
    pub(super) fn load_settings(&mut self) {
        self.load_tun_environment();
        self.load_behavior();
        self.load_log_level();
        self.load_geodata();
        self.load_network_settings();
    }

    pub(super) fn load_tun_environment(&mut self) {
        // The switch can already show on while capture is waiting for rule sets.
        if self.main.is_none()
            || self.state.section != crate::state::Section::Settings
            || self
                .state
                .capture
                .as_ref()
                .is_some_and(|status| status.layers.tun)
            || self.desktop.runtime.capture_layers().tun
        {
            return;
        }
        let request = self.tun_environment_fence.next();
        self.spawn(async move {
            Msg::Settings(SettingsMsg::TunEnvironment {
                request,
                state: egrio_desktop::tun_environment::state().await,
            })
        });
    }

    fn load_log_level(&mut self) {
        let request = self.log_level_fence.next();
        self.spawn_blocking(move || {
            Msg::Settings(SettingsMsg::LogLevel {
                request,
                result: logging::load(),
            })
        });
    }

    /// The page polls GEODATA while a download runs in the background.
    pub(super) fn poll_settings(&self) {
        if self
            .state
            .geodata
            .ready()
            .is_some_and(|status| status.updating)
        {
            self.load_geodata();
        }
    }

    fn load_behavior(&mut self) {
        // An in-flight save returns the complete set of preferences.
        if self.behavior_before_save.is_some() {
            return;
        }
        let request = self.behavior_fence.next();
        self.spawn_blocking(move || {
            Msg::Settings(SettingsMsg::Behavior {
                request,
                result: settings::desktop_behavior(),
            })
        });
    }

    pub(super) fn load_geodata(&self) {
        self.spawn_blocking(|| Msg::Settings(SettingsMsg::Geodata(settings::geodata_status())));
    }

    pub(super) fn load_network_settings(&self) {
        let runtime = self.desktop.runtime.clone();
        self.spawn_blocking(move || {
            Msg::Settings(SettingsMsg::Network(settings::profile_network_settings(
                &runtime,
            )))
        });
    }

    pub(super) fn settings(&mut self, msg: SettingsMsg) {
        match msg {
            SettingsMsg::TunEnvironment { request, state } => {
                if self.tun_environment_fence.is_current(request) {
                    self.state.tun_environment = Some(state);
                }
            }
            SettingsMsg::PrepareTun => {
                if self.state.tun_preparing || self.state.removing_environment() {
                    return;
                }
                self.state.tun_preparing = true;
                self.spawn(async {
                    Msg::Settings(SettingsMsg::TunPrepared(
                        capture::prepare_tun_environment().await,
                    ))
                });
            }
            SettingsMsg::TunPrepared(environment) => {
                self.state.tun_preparing = false;
                match environment {
                    // The page shows a ready environment in place.
                    TunEnvironment::Ready => {}
                    TunEnvironment::ApprovalRequired => {
                        self.note(Level::Warning, Source::Tun, Title::TunApproval, None)
                    }
                    TunEnvironment::Blocked { error } => self.note(
                        Level::Error,
                        Source::Tun,
                        Title::EnvironmentInstallFailed,
                        Some(error.into()),
                    ),
                }
                self.load_tun_environment();
            }
            SettingsMsg::RemoveTun => {
                if self.state.transition_pending() || self.state.tun_preparing {
                    return;
                }
                let runtime = self.desktop.runtime.clone();
                self.begin_change(Change::RemoveEnvironment, async move {
                    Msg::Settings(SettingsMsg::TunRemoved(
                        capture::remove_tun_environment(&runtime).await,
                    ))
                });
            }
            SettingsMsg::TunRemoved(result) => {
                self.state.change = None;
                if let Err(error) = result {
                    self.note(
                        Level::Error,
                        Source::Tun,
                        Title::EnvironmentRemoveFailed,
                        Some(error.into()),
                    );
                }
                self.load_tun_environment();
            }
            SettingsMsg::SetNetwork(setting, enabled) => {
                if self.state.transition_pending() {
                    return;
                }
                let Some(network) = self.state.network.ready().and_then(Option::as_ref) else {
                    return;
                };
                let runtime = self.desktop.runtime.clone();
                let (profile_id, revision) =
                    (network.profile_id.clone(), network.source_revision.clone());
                self.begin_change(Change::Network { setting, enabled }, async move {
                    let result = settings::set_profile_network_setting(
                        &runtime, profile_id, setting, enabled, revision,
                    )
                    .await;
                    Msg::Settings(SettingsMsg::NetworkChanged(result))
                });
            }
            SettingsMsg::NetworkChanged(result) => {
                // A saved setting shows at once; the settings read next
                // confirm it.
                let change = self.state.change.take().map(|running| running.change);
                let saved = result
                    .as_ref()
                    .is_ok_and(|report| report.phase != ProfileConfigurationPhase::Rejected);
                let ipv6_changed = saved
                    && matches!(
                        change,
                        Some(Change::Network {
                            setting: ProfileNetworkSetting::Ipv6,
                            ..
                        })
                    );
                if let (
                    true,
                    Some(Change::Network { setting, enabled }),
                    Remote::Ready(Some(network)),
                ) = (saved, change, &mut self.state.network)
                {
                    show_saved(network, setting, enabled);
                }
                self.configuration_changed(result, Title::SaveFailed);
                if ipv6_changed {
                    self.note_outbound_config_changed();
                }
                self.load_network_settings();
                self.load_active_profile();
                self.load_capture();
                self.load_core();
            }
            SettingsMsg::Network(result) => self.state.network = result.into(),
            SettingsMsg::SetAutostart(enabled) => {
                self.save_behavior(
                    SavedSetting::Startup,
                    |behavior| behavior.autostart = enabled,
                    move || settings::set_autostart_enabled(enabled),
                );
            }
            SettingsMsg::SetSilentStart(enabled) => {
                self.save_behavior(
                    SavedSetting::Startup,
                    |behavior| behavior.silent_start = enabled,
                    move || settings::set_silent_start(enabled),
                );
            }
            SettingsMsg::SetCheckUpdates(enabled) => {
                self.save_behavior(
                    SavedSetting::Startup,
                    |behavior| behavior.check_updates = enabled,
                    move || settings::set_check_updates(enabled),
                );
            }
            SettingsMsg::SetTheme(theme) => {
                self.save_behavior(
                    SavedSetting::Theme,
                    |behavior| behavior.theme = theme,
                    move || settings::set_theme_preference(theme),
                );
            }
            SettingsMsg::SetLanguage(language) => {
                self.save_behavior(
                    SavedSetting::Language,
                    |behavior| behavior.language = language,
                    move || settings::set_language_preference(language),
                );
            }
            SettingsMsg::Behavior { request, result } => {
                if self.behavior_fence.is_current(request) {
                    match result {
                        Ok(behavior) => self.apply_behavior(behavior),
                        Err(error) => self.state.behavior = Remote::Failed(error),
                    }
                }
            }
            SettingsMsg::BehaviorSaved(setting, result) => {
                let Some(previous) = self.behavior_before_save.take() else {
                    return;
                };
                match result {
                    Ok(behavior) => self.apply_behavior(behavior),
                    Err(error) => {
                        self.apply_behavior(previous);
                        let title = match setting {
                            SavedSetting::Startup => Title::SaveFailed,
                            SavedSetting::Theme => Title::ThemeFailed,
                            SavedSetting::Language => Title::LanguageFailed,
                        };
                        self.note(Level::Error, Source::Settings, title, Some(error.into()));
                        self.load_behavior();
                    }
                }
            }
            SettingsMsg::SetLogLevel(level) => {
                self.log_level_fence.invalidate();
                self.state.log_level = Remote::Ready(level);
                if self.log_level_saving {
                    self.pending_log_level = Some(level);
                } else {
                    self.log_level_saving = true;
                    self.spawn_blocking(move || {
                        Msg::Settings(SettingsMsg::LogLevelSaved(logging::save(level)))
                    });
                }
            }
            SettingsMsg::LogLevelSaved(result) => {
                if let Some(level) = self.pending_log_level.take() {
                    self.spawn_blocking(move || {
                        Msg::Settings(SettingsMsg::LogLevelSaved(logging::save(level)))
                    });
                    return;
                }
                self.log_level_saving = false;
                if let Err(error) = result {
                    self.note(
                        Level::Error,
                        Source::Settings,
                        Title::LogLevelFailed,
                        Some(error.into()),
                    );
                    self.load_log_level();
                }
            }
            SettingsMsg::LogLevel { request, result } => {
                if self.log_level_fence.is_current(request) && !self.log_level_saving {
                    self.state.log_level = result.into();
                }
            }
            SettingsMsg::UpdateGeodata => {
                if self.state.geodata_updating {
                    return;
                }
                self.state.geodata_updating = true;
                let runtime = self.desktop.runtime.clone();
                self.spawn(async move {
                    Msg::Settings(SettingsMsg::GeodataUpdated(
                        settings::update_geodata(&runtime).await,
                    ))
                });
            }
            SettingsMsg::GeodataUpdated(result) => {
                self.state.geodata_updating = false;
                match result {
                    Ok(report) => {
                        let title = if report.changed {
                            Title::GeodataUpdated
                        } else {
                            Title::GeodataCurrent
                        };
                        self.note(Level::Info, Source::Geodata, title, None);
                        self.state.geodata = Remote::Ready(report.status);
                    }
                    Err(error) => {
                        self.note(
                            Level::Error,
                            Source::Geodata,
                            Title::GeodataUpdateFailed,
                            Some(error.into()),
                        );
                        self.load_geodata();
                    }
                }
            }
            SettingsMsg::Geodata(result) => self.state.geodata = result.into(),
        }
    }

    /// Shows a preference changed by `show` at once and saves it off the
    /// main thread, unless another is being saved: two saves never race,
    /// and the refused control goes back. A failed save goes back to what
    /// is stored.
    fn save_behavior(
        &mut self,
        setting: SavedSetting,
        show: impl FnOnce(&mut DesktopBehaviorSettings),
        save: impl FnOnce() -> Result<DesktopBehaviorSettings, UserError> + Send + 'static,
    ) {
        if self.behavior_before_save.is_some() {
            return;
        }
        let Some(mut behavior) = self.state.behavior.ready().copied() else {
            return;
        };
        self.behavior_before_save = Some(behavior);
        self.behavior_fence.invalidate();
        show(&mut behavior);
        self.apply_behavior(behavior);
        self.spawn_blocking(move || Msg::Settings(SettingsMsg::BehaviorSaved(setting, save())));
    }

    fn apply_behavior(&mut self, behavior: DesktopBehaviorSettings) {
        let stored = self.state.behavior.ready().copied();
        if stored.is_none_or(|stored| stored.theme != behavior.theme) {
            self.backend.set_appearance(appearance(behavior.theme));
        }
        self.set_lang(ui_text::resolve(behavior.language));
        self.state.behavior = Remote::Ready(behavior);
    }
}

/// Shows a saved network setting, in the profile and in the running Core,
/// until the settings read next confirm it.
fn show_saved(network: &mut ProfileNetworkSettings, setting: ProfileNetworkSetting, enabled: bool) {
    let (saved, effective) = match setting {
        ProfileNetworkSetting::Ipv6 => (&mut network.ipv6, &mut network.effective_ipv6),
        ProfileNetworkSetting::AllowLan => {
            (&mut network.allow_lan, &mut network.effective_allow_lan)
        }
    };
    *saved = enabled;
    if let Some(effective) = effective {
        *effective = enabled;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::tests::recorded;
    use crate::text::Lang;
    use egrio_desktop::desktop_behavior::LanguagePreference;
    use std::time::Duration;

    #[test]
    fn late_preference_reads_cannot_replace_a_language_save_or_its_rollback() {
        let english = DesktopBehaviorSettings {
            autostart: false,
            silent_start: false,
            check_updates: true,
            theme: ThemePreference::System,
            language: LanguagePreference::EnUs,
        };
        let chinese = DesktopBehaviorSettings {
            language: LanguagePreference::ZhCn,
            ..english
        };
        for (saved, expected, lang) in [
            (Ok(chinese), chinese, Lang::Zh),
            (Err(UserError::NoDataDir), english, Lang::En),
        ] {
            let (mut ui, _) = recorded("late-preference-read");
            ui.apply_behavior(english);
            let old_read = Msg::Settings(SettingsMsg::Behavior {
                request: ui.behavior_fence.next(),
                result: Ok(english),
            });
            ui.save_behavior(
                SavedSetting::Language,
                |next| next.language = chinese.language,
                move || saved,
            );
            ui.dispatch(old_read.clone());
            assert_eq!(ui.state.lang, Lang::Zh);
            assert_eq!(ui.state.behavior.ready(), Some(&chinese));

            let completion = ui.inbox.recv_timeout(Duration::from_secs(5)).unwrap();
            ui.dispatch(completion);
            assert_eq!(ui.state.lang, lang);
            ui.dispatch(old_read);
            assert_eq!(ui.state.lang, lang);
            assert_eq!(ui.state.behavior.ready(), Some(&expected));
        }
    }

    #[test]
    fn tun_switch_refreshes_settings_environment_on_stop_and_unfinished_enable() {
        use crate::state::{Running, Section};
        use egrio_desktop::operations::capture::CaptureLayersReport;
        use egrio_desktop::runtime::CorePreparation;
        use egrio_desktop::tun_environment::TunEnvironmentState;
        use egrio_platform::{CaptureLayer, CaptureLayers};

        let (mut ui, _) = recorded("tun-switch-settings-env");
        let tun = CaptureLayers::NONE.with(CaptureLayer::Tun, true);
        let mut status = capture::capture_status(&ui.desktop.runtime);
        status.layers = tun;
        ui.dispatch(Msg::CaptureStatus(status.clone()));
        ui.state.section = Section::Settings;
        ui.open_main();
        assert_eq!(ui.tun_environment_fence.0, 0);

        let mut finish = |ui: &mut Ui<_>, enabled, report: CaptureLayersReport| {
            ui.state.change = Some(Running {
                change: Change::Capture {
                    layer: CaptureLayer::Tun,
                    enabled,
                },
                id: 1,
                slow: false,
            });
            status.layers = report.layers;
            status.preparation = report.preparation.clone();
            ui.dispatch(Msg::CaptureChanged(Ok(report)));
            ui.dispatch(Msg::CaptureStatus(status.clone()));
        };
        let off = CaptureLayersReport {
            layers: CaptureLayers::NONE,
            error: None,
            approval_required: false,
            preparation: None,
        };
        finish(&mut ui, false, off.clone());
        assert_eq!(ui.tun_environment_fence.0, 1, "stop and its confirmation");

        let mut awaiting_approval = off.clone();
        awaiting_approval.approval_required = true;
        finish(&mut ui, true, awaiting_approval);
        assert_eq!(ui.tun_environment_fence.0, 2, "awaiting approval");

        let mut preparing = off.clone();
        preparing.preparation = Some(CorePreparation {
            layers: tun,
            error: None,
        });
        finish(&mut ui, true, preparing);
        assert!(ui.state.layer_on(CaptureLayer::Tun));
        assert_eq!(ui.tun_environment_fence.0, 3, "waiting for rule sets");
        finish(&mut ui, false, off.clone());
        assert_eq!(ui.tun_environment_fence.0, 3, "cancelled preparation");
        ui.dispatch(Msg::Settings(SettingsMsg::TunEnvironment {
            request: 3,
            state: TunEnvironmentState::Ready,
        }));
        let page = crate::pages::settings::view(&ui.state);
        assert!(page.find_key("tun-environment").is_none());
        assert!(page.find_key("tun-environment-remove").is_some());

        finish(&mut ui, true, CaptureLayersReport { layers: tun, ..off });
        assert_eq!(ui.tun_environment_fence.0, 3, "TUN is running");
    }

    #[test]
    fn opening_settings_during_restore_reads_the_environment() {
        use crate::state::{Running, Section};
        use egrio_platform::{CaptureLayer, CaptureLayers};

        let (mut ui, _) = recorded("tun-restore-settings-env");
        ui.state.change = Some(Running {
            change: Change::Restore(CaptureLayers::NONE.with(CaptureLayer::Tun, true)),
            id: 1,
            slow: false,
        });
        ui.state.section = Section::Settings;
        ui.open_main();
        assert!(ui.state.layer_on(CaptureLayer::Tun));
        assert_eq!(ui.tun_environment_fence.0, 1);
    }
}
