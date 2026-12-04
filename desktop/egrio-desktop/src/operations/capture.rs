//! The two capture-layer switches, system proxy and TUN mode. They are
//! independent: any combination is valid, and the committed Runtime spec is
//! their only state. With both on, applications that honor the system proxy
//! reach the Core listener through it and TUN captures everything else.

use crate::desktop_behavior;
use crate::runtime::DesktopRuntime;
use crate::tun_environment::{self, TunEnvironment};
use crate::user_error::UserError;
use egrio_platform::{capture_support_for_os, CaptureLayer, CaptureLayers, CaptureSupport};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureStatus {
    pub running_profile_id: Option<String>,
    /// The layers the running Runtime carries.
    pub layers: CaptureLayers,
    /// The layers this platform implements.
    pub support: CaptureSupport,
    /// Why TUN mode stopped working on its own (its platform session ended),
    /// while it is being restored or after it could not be.
    pub tun_interruption: Option<UserError>,
    /// The layers wait for the profile's rule sets to download.
    pub preparation: Option<crate::runtime::CorePreparation>,
}

#[derive(Debug, Clone)]
pub struct CaptureLayersReport {
    /// The layers the Runtime carries after the request.
    pub layers: CaptureLayers,
    /// Why the requested layers were not reached.
    pub error: Option<UserError>,
    /// Set instead of `error` while TUN mode's environment awaits the user's
    /// approval; no layer changed.
    pub approval_required: bool,
    /// The request was taken; its layers turn on once the profile's rule
    /// sets are downloaded.
    pub preparation: Option<crate::runtime::CorePreparation>,
}

pub fn capture_status(runtime: &DesktopRuntime) -> CaptureStatus {
    CaptureStatus {
        running_profile_id: runtime.running_profile_id(),
        layers: runtime.capture_layers(),
        support: capture_support(),
        tun_interruption: runtime.tun_interruption(),
        preparation: runtime.core_preparation(),
    }
}

/// Switches one layer and keeps the other. The request carries an intent,
/// not a cached pair of switches: it resolves against the committed layers
/// under the transition lock, so a concurrent tray switch is never undone.
/// The layers it leaves on are the ones the next launch turns back on.
pub async fn set_capture_layer(
    runtime: &DesktopRuntime,
    layer: CaptureLayer,
    enabled: bool,
) -> Result<CaptureLayersReport, UserError> {
    change_capture_layers(runtime.clone(), LayerChange::Set(layer, enabled))
        .await
        .map(|result| result.report)
}

/// Keeps the layers a user's switch left for the next launch; a failure to
/// keep them costs only that.
async fn remember(layers: CaptureLayers) {
    let saved =
        crate::async_runtime::spawn_blocking(move || desktop_behavior::save_capture_layers(layers))
            .await;
    if let Err(error) = saved
        .map_err(|error| error.to_string())
        .and_then(|saved| saved)
    {
        log::warn!("couldn't keep the capture layers for the next launch: {error}");
    }
}

/// The layers the user left on when the app last ran; none when they cannot
/// be read.
pub fn remembered_capture_layers() -> CaptureLayers {
    desktop_behavior::load_capture_layers().unwrap_or_else(|error| {
        log::warn!("couldn't read the capture layers to restore: {error}");
        CaptureLayers::NONE
    })
}

/// How turning the remembered layers back on at launch ended.
#[derive(Debug, Clone)]
pub struct CaptureRestoreReport {
    /// The layers the Runtime carries afterwards, and why the remembered
    /// ones were not reached.
    pub report: CaptureLayersReport,
    /// TUN mode stayed off: its environment is not ready, and a launch
    /// asks the user for nothing.
    pub tun_not_ready: bool,
}

/// Turns `wanted`, the layers the user left on, back on at launch for the
/// active profile, without asking for anything: without a profile nothing
/// turns on, and a TUN environment that is not ready (the service not
/// allowed or not answering) leaves TUN off. Layers already on stay on.
pub async fn restore_capture_layers(
    runtime: &DesktopRuntime,
    wanted: CaptureLayers,
) -> Result<CaptureRestoreReport, UserError> {
    let has_profile = crate::async_runtime::spawn_blocking(|| {
        crate::profile_store::ProfileStore::open()
            .and_then(|store| store.active_profile())
            .map(|profile| profile.is_some())
            .map_err(UserError::from)
    })
    .await
    .map_err(|error| UserError::message(format!("read the active profile: {error}")))??;
    if !has_profile || !wanted.any() {
        return Ok(CaptureRestoreReport {
            report: CaptureLayersReport {
                layers: runtime.capture_layers(),
                error: None,
                approval_required: false,
                preparation: runtime.core_preparation(),
            },
            tun_not_ready: false,
        });
    }
    change_capture_layers(runtime.clone(), LayerChange::Restore(wanted)).await
}

pub async fn prepare_tun_environment() -> TunEnvironment {
    let _notify = crate::events::notify_on_return();
    tun_environment::ensure().await
}

/// Removes TUN mode's environment. No capture switch runs meanwhile, and
/// it is refused while TUN mode is on or asked for: the tunnel's session
/// lives in the service this stops.
pub async fn remove_tun_environment(runtime: &DesktopRuntime) -> Result<(), UserError> {
    let runtime = runtime.clone();
    detached(async move {
        let _notify = crate::events::notify_on_return();
        let _transition = runtime.begin_user_transition().await;
        if runtime.requested_capture_layers().tun || runtime.capture_layers().tun {
            return Err(UserError::TunModeIsOn);
        }
        log::info!(target: "network", "removing TUN environment");
        let removed = tun_environment::remove().await;
        match &removed {
            Ok(()) => log::info!(target: "network", "TUN environment removed"),
            Err(error) => log::warn!(target: "network", "removing TUN environment failed: {error}"),
        }
        removed
    })
    .await
}

fn capture_support() -> CaptureSupport {
    capture_support_for_os(std::env::consts::OS)
}

fn describe_layers(layers: CaptureLayers) -> &'static str {
    match (layers.system_proxy, layers.tun) {
        (true, true) => "System Proxy, TUN",
        (true, false) => "System Proxy",
        (false, true) => "TUN",
        (false, false) => "off",
    }
}

fn format_capture_outcome(report: &CaptureLayersReport) -> (log::Level, String) {
    let active = describe_layers(report.layers);
    if let Some(error) = &report.error {
        (
            log::Level::Warn,
            format!("capture change failed: {error} (active: {active})"),
        )
    } else if report.approval_required {
        (
            log::Level::Info,
            format!("capture paused: TUN environment awaits approval (active: {active})"),
        )
    } else if report.preparation.is_some() {
        (
            log::Level::Info,
            format!("capture waiting for rule sets (active: {active})"),
        )
    } else if report.layers == CaptureLayers::NONE {
        (log::Level::Info, "capture stopped".into())
    } else {
        (log::Level::Info, format!("capture active: {active}"))
    }
}

enum LayerChange {
    Set(CaptureLayer, bool),
    Restore(CaptureLayers),
}

async fn change_capture_layers(
    runtime: DesktopRuntime,
    change: LayerChange,
) -> Result<CaptureRestoreReport, UserError> {
    detached(async move {
        let _notify = crate::events::notify_on_return();
        let _transition = runtime.begin_user_transition().await;
        let requested = runtime.requested_capture_layers();
        let interactive = matches!(change, LayerChange::Set(..));
        if interactive {
            runtime.supersede_tun_recovery();
        }
        let (target, tun_not_ready) = match change {
            LayerChange::Set(layer, enabled) => (requested.with(layer, enabled), false),
            LayerChange::Restore(wanted) => {
                let tun_not_ready = wanted.tun
                    && !requested.tun
                    && !runtime.capture_layers().tun
                    && !matches!(
                        tun_environment::ensure_for_recovery().await,
                        TunEnvironment::Ready
                    );
                (
                    CaptureLayers {
                        system_proxy: requested.system_proxy || wanted.system_proxy,
                        tun: requested.tun || (wanted.tun && !tun_not_ready),
                    },
                    tun_not_ready,
                )
            }
        };
        log::info!(
            target: "network",
            "switching capture: {} -> {}",
            describe_layers(requested),
            describe_layers(target),
        );
        let report = switch_layers(&runtime, requested, target, interactive).await;
        if interactive && report.error.is_none() && !report.approval_required {
            remember(runtime.requested_capture_layers()).await;
        }
        let (level, summary) = format_capture_outcome(&report);
        log::log!(target: "network", level, "{summary}");
        Ok(CaptureRestoreReport {
            report,
            tun_not_ready,
        })
    })
    .await
}

/// Brings the layers from `requested`, those the user last asked for, to
/// `target`. Layers that wait for rule sets are requested but not on yet.
async fn switch_layers(
    runtime: &DesktopRuntime,
    requested: CaptureLayers,
    target: CaptureLayers,
    interactive: bool,
) -> CaptureLayersReport {
    let report = |error: Option<UserError>, approval_required: bool| CaptureLayersReport {
        layers: runtime.capture_layers(),
        error,
        approval_required,
        preparation: runtime.core_preparation(),
    };
    if target == requested && runtime.tun_interruption().is_none() {
        return report(None, false);
    }
    if !capture_support().covers(target) {
        return report(
            Some(UserError::message(format!(
                "{} does not support the requested capture layers",
                std::env::consts::OS
            ))),
            false,
        );
    }
    let tun_on = runtime.capture_layers().tun;
    if target.tun && !tun_on && interactive {
        match tun_environment::ensure().await {
            TunEnvironment::Ready => {}
            TunEnvironment::ApprovalRequired => return report(None, true),
            TunEnvironment::Blocked { error } => return report(Some(error), false),
        }
    } else if tun_on && !target.tun {
        // Removing or recovering a TUN layer restores its capabilities through
        // the same environment (the Windows service may have stopped since).
        // Never prompt interactively when turning TUN off: an environment that
        // cannot be readied quietly lets the restore report its own error and
        // keep the checkpoint.
        let _ = tun_environment::ensure_for_recovery().await;
    }
    let error = runtime.apply_capture_layers(target).await.err();
    report(error, false)
}

/// Runs a network transition as its own task: a closed window or dropped
/// caller cannot cancel it halfway, nor let another start before it ends.
async fn detached<T: Send + 'static>(
    transition: impl std::future::Future<Output = Result<T, UserError>> + Send + 'static,
) -> Result<T, UserError> {
    crate::async_runtime::spawn(transition)
        .await
        .map_err(|error| {
            UserError::message(format!("capture-layer transition task failed: {error}"))
        })?
}

#[cfg(test)]
mod tests {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    use super::{
        describe_layers, detached, format_capture_outcome, CaptureLayersReport, UserError,
    };
    use crate::runtime::CorePreparation;
    use egrio_platform::CaptureLayers;

    #[test]
    fn capture_log_summaries_are_plain_readable_text() {
        let proxy = CaptureLayers {
            system_proxy: true,
            tun: false,
        };
        let tun = CaptureLayers {
            system_proxy: false,
            tun: true,
        };
        let both = CaptureLayers {
            system_proxy: true,
            tun: true,
        };
        assert_eq!(describe_layers(CaptureLayers::NONE), "off");
        assert_eq!(describe_layers(proxy), "System Proxy");
        assert_eq!(describe_layers(tun), "TUN");
        assert_eq!(describe_layers(both), "System Proxy, TUN");

        let report =
            |layers, error: Option<&str>, approval_required, preparing: bool| CaptureLayersReport {
                layers,
                error: error.map(UserError::message),
                approval_required,
                preparation: preparing.then(|| CorePreparation {
                    layers,
                    error: None,
                }),
            };

        assert_eq!(
            format_capture_outcome(&report(tun, None, false, false)),
            (log::Level::Info, "capture active: TUN".into())
        );
        assert_eq!(
            format_capture_outcome(&report(CaptureLayers::NONE, None, false, false)),
            (log::Level::Info, "capture stopped".into())
        );
        assert_eq!(
            format_capture_outcome(&report(CaptureLayers::NONE, None, true, false)),
            (
                log::Level::Info,
                "capture paused: TUN environment awaits approval (active: off)".into()
            )
        );
        assert_eq!(
            format_capture_outcome(&report(CaptureLayers::NONE, None, false, true)),
            (
                log::Level::Info,
                "capture waiting for rule sets (active: off)".into()
            )
        );
        assert_eq!(
            format_capture_outcome(&report(proxy, Some("service down"), false, false)),
            (
                log::Level::Warn,
                "capture change failed: service down (active: System Proxy)".into()
            )
        );
    }

    #[tokio::test]
    async fn a_dropped_caller_does_not_cancel_the_network_transition() {
        let completed = Arc::new(AtomicBool::new(false));
        let completed_by_transition = completed.clone();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let caller = tokio::spawn(async move {
            detached(async move {
                let _ = started_tx.send(());
                let _ = release_rx.await;
                completed_by_transition.store(true, Ordering::SeqCst);
                Ok(())
            })
            .await
        });

        started_rx.await.expect("transition started");
        caller.abort();
        let _ = caller.await;
        let _ = release_tx.send(());

        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while !completed.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("detached transition completes after caller cancellation");
    }
}
