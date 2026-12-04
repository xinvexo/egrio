//! The runtime against a backend that only records what it is told.

use std::cell::RefCell;
use std::rc::Rc;

use super::*;
use crate::backend::{Appearance, FileRequest, TrayView};
use crate::reconcile::Patch;

pub(super) struct Recorder {
    calls: Rc<RefCell<Vec<&'static str>>>,
    last_tray: RefCell<Option<TrayView>>,
    copied: Rc<RefCell<Vec<String>>>,
}

impl Recorder {
    fn note(&self, call: &'static str) {
        self.calls.borrow_mut().push(call);
    }

    fn tray(&self) -> Option<TrayView> {
        self.last_tray.borrow().clone()
    }
}

impl Backend for Recorder {
    fn open_main(&mut self, _: &MainView, _: &Mounted, _: &Mounted) {
        self.note("open_main");
    }
    fn close_main(&mut self) {
        self.note("close_main");
    }
    fn update_main(&mut self, _: &MainView) {
        self.note("update_main");
    }
    fn patch(&mut self, surface: Surface, _: &[Patch]) {
        self.note(match surface {
            Surface::Content => "patch:content",
            Surface::Drawer => "patch:drawer",
            Surface::Dialog => "patch:dialog",
            Surface::Alert => "patch:alert",
            Surface::Editor => "patch:editor",
        });
    }
    fn open_dialog(&mut self, _: &Mounted) {
        self.note("open_dialog");
    }
    fn close_dialog(&mut self) {
        self.note("close_dialog");
    }
    fn open_alert(&mut self, _: &Mounted) {
        self.note("open_alert");
    }
    fn close_alert(&mut self) {
        self.note("close_alert");
    }
    fn choose_file(&mut self, _: &FileRequest) {
        self.note("choose_file");
    }
    fn open_editor(&mut self, _: &EditorView, _: &Mounted) {
        self.note("open_editor");
    }
    fn update_editor(&mut self, _: &EditorView) {
        self.note("update_editor");
    }
    fn close_editor(&mut self) {
        self.note("close_editor");
    }
    fn bring_editor_to_front(&mut self) {
        self.note("bring_editor_to_front");
    }
    fn set_tray(&mut self, tray: &TrayView) {
        *self.last_tray.borrow_mut() = Some(tray.clone());
        self.note("set_tray");
    }
    fn set_menu(&mut self, _: &MenuView) {
        self.note("set_menu");
    }
    fn set_appearance(&mut self, _: Appearance) {
        self.note("set_appearance");
    }
    fn open_installer(&mut self, _: &std::path::Path) -> Result<(), String> {
        self.note("open_installer");
        Ok(())
    }
    fn open_url(&mut self, _: &str) -> Result<(), String> {
        self.note("open_url");
        Ok(())
    }
    fn copy_text(&mut self, text: &str) {
        self.copied.borrow_mut().push(text.to_owned());
        self.note("copy_text");
    }
    fn settle(&mut self) {
        self.note("settle");
    }
    fn bring_to_front(&mut self) {
        self.note("bring_to_front");
    }
    fn exit(&mut self) {
        self.note("exit");
    }
}

/// A runtime over a recording backend, with the calls it records. Its
/// Runtime host keeps its checkpoints in a directory of the test's own.
pub(super) fn recorded(name: &str) -> (Ui<Recorder>, Rc<RefCell<Vec<&'static str>>>) {
    let directory =
        std::env::temp_dir().join(format!("egrio-ui-runtime-{}-{name}", std::process::id()));
    let runtime = DesktopRuntime::with_checkpoint_directory(directory).expect("a Runtime host");
    let calls = Rc::new(RefCell::new(Vec::new()));
    let ui = Ui::new(
        Recorder {
            calls: calls.clone(),
            last_tray: RefCell::new(None),
            copied: Rc::default(),
        },
        Desktop {
            runtime,
            history: Arc::default(),
        },
        Arc::new(|| {}),
    );
    (ui, calls)
}

#[test]
fn the_exit_is_the_last_the_backend_hears() {
    let (mut ui, calls) = recorded("exit");
    let sender = ui.sender();

    // The quit's teardown changed what the interface shows, and its report
    // waits in the inbox behind the exit.
    sender.send(Msg::ExitReady);
    sender.send(Msg::ChangeSlow(0));
    ui.drain();
    assert_eq!(*calls.borrow(), ["exit"]);

    // What arrives while the platform ends its loop.
    sender.send(Msg::ChangeSlow(0));
    ui.drain();
    ui.handle(UiEvent::CloseDrawer);
    assert_eq!(*calls.borrow(), ["exit"]);
}

#[test]
fn stale_public_ip_response_is_ignored() {
    use super::egress::{EgressKey, EgressPhase, EgressRoute};
    use egrio_desktop::network_probe::{PublicIpAddressInfo, PublicIpInfo};

    let (mut ui, _) = recorded("public-ip-fence");
    let stale = ui.egress.fence.next();
    let current = ui.egress.fence.next();
    let key = EgressKey {
        profile_id: "p".into(),
        mode: TrafficPolicyMode::Rule,
        route: EgressRoute::Unloaded,
        capture_on_epoch: 0,
        outbound_config_epoch: 0,
    };
    ui.egress.phase = EgressPhase::Probing {
        key: key.clone(),
        token: current,
    };
    let info = |ip: &str| PublicIpInfo {
        ipv4: Some(PublicIpAddressInfo {
            ip: ip.into(),
            country: None,
            country_code: None,
            region: None,
            city: None,
            isp: None,
            organization: None,
            asn: None,
            flag_emoji: None,
            flag_svg: None,
        }),
        ipv6: None,
    };

    ui.dispatch(Msg::PublicIp {
        request: stale,
        result: Box::new(Ok(info("1.1.1.1"))),
    });
    assert!(ui.state().public_ip.ready().is_none());

    ui.dispatch(Msg::PublicIp {
        request: current,
        result: Box::new(Ok(info("2.2.2.2"))),
    });
    assert_eq!(ui.egress.phase, EgressPhase::Ready(key));
    assert_eq!(
        ui.state()
            .public_ip
            .ready()
            .and_then(|p| p.ipv4.as_ref())
            .map(|a| a.ip.as_str()),
        Some("2.2.2.2")
    );
}

#[test]
fn stale_active_profile_read_cannot_overwrite_applied_profile() {
    let (mut ui, _) = recorded("active-profile-fence");
    let summary = |id: &str| crate::latency::tests::profile_summary(id, id);

    let stale = ui.active_profile_fence.next();
    ui.set_active_profile(Ok(Some(summary("new-profile"))));
    assert!(!ui.active_profile_fence.is_current(stale));

    ui.dispatch(Msg::ActiveProfile {
        request: stale,
        result: Ok(Some(summary("old-profile"))),
    });
    assert_eq!(
        ui.state()
            .active_profile
            .ready()
            .and_then(Option::as_ref)
            .map(|p| p.id.as_str()),
        Some("new-profile")
    );
}

#[test]
fn capture_restore_skips_tun_error_when_tun_was_not_ready() {
    use egrio_desktop::operations::capture::{CaptureLayersReport, CaptureRestoreReport};
    use egrio_platform::CaptureLayers;

    let (mut ui, _) = recorded("restore-tun-not-ready");
    ui.state.change = Some(Running {
        change: Change::Restore(CaptureLayers {
            system_proxy: true,
            tun: true,
        }),
        id: 1,
        slow: false,
    });
    ui.dispatch(Msg::CaptureRestored(Ok(CaptureRestoreReport {
        report: CaptureLayersReport {
            layers: CaptureLayers::NONE,
            preparation: None,
            approval_required: false,
            error: Some(egrio_desktop::user_error::UserError::message(
                "system proxy failed",
            )),
        },
        tun_not_ready: true,
    })));
    let messages: Vec<_> = ui
        .state()
        .messages
        .entries()
        .map(|entry| (entry.level, entry.source))
        .collect();
    assert_eq!(
        messages,
        vec![
            (Level::Error, Source::SystemProxy),
            (Level::Warning, Source::Tun),
        ]
    );
}

#[test]
fn closing_main_window_closes_the_message_drawer() {
    let (mut ui, _) = recorded("close-drawer-with-window");
    ui.dispatch(Msg::ToggleDrawer);
    assert!(ui.state().drawer_open);
    ui.dispatch(Msg::MainWindowClosed);
    assert!(!ui.state().drawer_open);
}

#[test]
fn main_window_lifetime_controls_finished_connection_retention() {
    use egrio_core::{
        ConnectionTermination, TrafficConnectionProtocol, TrafficConnectionSnapshot,
        TrafficConnectionState,
    };

    let sample =
        |id: &str, state: TrafficConnectionState, closed: Option<i64>| TrafficConnectionSnapshot {
            id: id.into(),
            profile_id: None,
            protocol: TrafficConnectionProtocol::Tcp,
            process_name: None,
            process_path: None,
            client: None,
            source: None,
            destination: "example.com:443".into(),
            host: None,
            rule: None,
            inbound: "tun".into(),
            outbound: "DIRECT".into(),
            egress_interface: None,
            upload_bytes: 0,
            download_bytes: 0,
            opened_at_unix: 100,
            updated_at_unix: closed.unwrap_or(100),
            state,
            termination: (state != TrafficConnectionState::Active)
                .then_some(ConnectionTermination::Completed),
            closed_at_unix: closed,
        };

    let (mut ui, _) = recorded("window-controls-finished-retention");
    ui.open_main();
    {
        let mut history = ui.desktop.history.lock().unwrap();
        assert!(history.retain_finished());
        history.absorb(
            vec![
                sample("live-1", TrafficConnectionState::Active, None),
                sample("done-1", TrafficConnectionState::Completed, Some(101)),
            ],
            101,
        );
        assert_eq!(history.changes_since(None).rows.len(), 2);
    }

    ui.dispatch(Msg::MainWindowClosed);
    {
        let mut history = ui.desktop.history.lock().unwrap();
        assert!(!history.retain_finished());
        let rows = history.changes_since(None).rows;
        assert_eq!(rows.len(), 1);
        assert_eq!(&*rows[0].id, "live-1");

        // While closed, newly finished rows do not accumulate.
        history.absorb(
            vec![
                sample("live-1", TrafficConnectionState::Active, None),
                sample("done-2", TrafficConnectionState::Completed, Some(102)),
            ],
            102,
        );
        assert_eq!(history.changes_since(None).rows.len(), 1);
    }
}

#[test]
fn periodic_ticks_skip_render_when_nothing_visible_changed() {
    use egrio_desktop::operations::capture::CaptureStatus;
    use egrio_platform::{CaptureLayers, CaptureSupport};

    let (mut ui, calls) = recorded("periodic-ticks-idle");
    ui.state.section = Section::Settings;
    ui.open_main();
    ui.render();
    calls.borrow_mut().clear();

    // Coalesced periodic ticks (traffic + logs + 2s page poll) and unchanged
    // state replies on a static page leave the runtime clean so `render()` does no work.
    ui.dispatch(Msg::Tick(2));
    assert!(!ui.main_dirty && !ui.editor_dirty);

    // Minimizing pauses the window ticker until restored.
    ui.dispatch(Msg::WindowMinimized(true));
    assert!(!ui.window_open.load(std::sync::atomic::Ordering::Acquire));
    ui.dispatch(Msg::WindowMinimized(false));
    assert!(ui.window_open.load(std::sync::atomic::Ordering::Acquire));
    ui.main_dirty = false;

    let status = CaptureStatus {
        layers: CaptureLayers::NONE,
        support: CaptureSupport {
            system_proxy: true,
            tun: true,
        },
        running_profile_id: None,
        tun_interruption: None,
        preparation: None,
    };
    ui.dispatch(Msg::CaptureStatus(status.clone()));
    assert!(ui.main_dirty);
    ui.render();
    calls.borrow_mut().clear();

    ui.dispatch(Msg::CaptureStatus(status));
    assert!(!ui.main_dirty);
    ui.render();
    assert!(calls.borrow().is_empty());

    // On the activity page, a flat zero-traffic chart stays clean across
    // samples; once traffic appears, sampling marks the view dirty so the wave
    // keeps advancing.
    ui.state.section = Section::Activity;
    ui.dispatch(Msg::Tick(0));
    assert!(!ui.main_dirty);

    let at = ui.clock.elapsed().as_secs_f64() * 1000.0;
    ui.state.series.append(
        Some(egrio_core::TrafficVolume {
            upload_bytes: 0,
            download_bytes: 0,
        }),
        at,
    );
    ui.state.series.append(
        Some(egrio_core::TrafficVolume {
            upload_bytes: 1024,
            download_bytes: 2048,
        }),
        at + 500.0,
    );
    ui.dispatch(Msg::Tick(0));
    assert!(ui.main_dirty);
}

#[test]
fn typing_in_editor_does_not_reconcile_main_window() {
    let (mut ui, calls) = recorded("editor-isolated-dirty");
    ui.open_main();
    ui.dispatch(Msg::Editor(EditorMsg::New {
        name: "Draft".into(),
    }));
    ui.render();
    calls.borrow_mut().clear();

    // Keystrokes and YAML checks in the editor only update the editor surface.
    ui.dispatch(Msg::Editor(EditorMsg::Changed("mixed-port: 7891\n".into())));
    assert!(!ui.main_dirty && ui.editor_dirty);
    ui.render();
    let recorded_calls = calls.borrow().clone();
    assert!(
        !recorded_calls.iter().any(|call| matches!(
            *call,
            "update_main" | "patch:content" | "patch:drawer" | "set_tray"
        )),
        "editor typing must not touch the main window or tray: {recorded_calls:?}"
    );
}

#[test]
fn closing_main_window_releases_cached_rules_inventory_and_logs() {
    use crate::inventory::Inventory;
    use crate::latency::tests::{group, inventory, node, profile_summary};
    use crate::state::Remote;
    use egrio_desktop::logging::{LogRecord, LogRecordLevel};
    use egrio_desktop::profile_store::ProfileRuleList;
    use std::collections::HashMap;

    let (mut ui, _) = recorded("close-releases-datasets");
    ui.state.active_profile = Remote::Ready(Some(profile_summary("p", "Profile")));
    ui.open_main();
    ui.state.inventory.set(Remote::Ready(Inventory {
        inventory: inventory(
            vec![node("HK"), node("JP")],
            vec![group("Proxy", "select", &["HK", "JP"])],
        ),
        selections: HashMap::new(),
        automatic: HashMap::new(),
    }));
    ui.state.rules.set_list(Remote::Ready(ProfileRuleList {
        profile_id: "p".into(),
        source_revision: "s1".into(),
        rules: Vec::new().into(),
        unknown_kinds: HashMap::new(),
        unsupported: HashMap::new(),
        rule_providers: Vec::new(),
    }));
    ui.state.logs.absorb(vec![LogRecord {
        seq: 1,
        at: 1_000,
        level: LogRecordLevel::Info,
        target: "egrio".into(),
        message: "booted".into(),
    }]);
    ui.render();
    assert!(ui.state().inventory.read().ready().is_some());
    assert!(ui.state().rules.list().ready().is_some());
    assert_eq!(ui.state().logs.buffered_len(), 1);

    let stale_inventory = ui.inventory_fence.next();
    let stale_rules = ui.rules_fence.next();
    ui.dispatch(Msg::MainWindowClosed);
    ui.render();
    assert!(
        matches!(ui.state().inventory.read(), Remote::Loading),
        "closing the main window must release cached ProfileInventory"
    );
    assert!(
        matches!(ui.state().rules.list(), Remote::Loading),
        "closing the main window must release cached ProfileRuleList"
    );
    assert_eq!(
        ui.state().logs.buffered_len(),
        0,
        "closing the main window must release buffered log records"
    );

    // Pre-close background reads arriving after `MainWindowClosed` must be
    // rejected by `RequestFence` so tray residency stays clean.
    ui.dispatch(Msg::Inventory {
        request: stale_inventory,
        result: Ok(Inventory {
            inventory: inventory(vec![node("HK")], Vec::new()),
            selections: HashMap::new(),
            automatic: HashMap::new(),
        }),
    });
    ui.dispatch(Msg::Rules(RulesMsg::Loaded {
        request: stale_rules,
        profile_id: "p".into(),
        result: Ok(ProfileRuleList {
            profile_id: "p".into(),
            source_revision: "s1".into(),
            rules: Vec::new().into(),
            unknown_kinds: HashMap::new(),
            unsupported: HashMap::new(),
            rule_providers: Vec::new(),
        }),
    }));
    assert!(matches!(ui.state().inventory.read(), Remote::Loading));
    assert!(matches!(ui.state().rules.list(), Remote::Loading));
}

#[test]
fn egress_lifecycle_is_event_driven_lazy_off_page_and_cached_across_close_reopen() {
    use super::egress::EgressPhase;
    use crate::inventory::Inventory;
    use crate::latency::tests::{group, inventory, node, profile_summary};
    use crate::msg::{ActivityMsg, SettingsMsg};
    use crate::state::Remote;
    use egrio_core::{NativeCoreState, NativeCoreStatus};
    use egrio_desktop::network_probe::{PublicIpAddressInfo, PublicIpInfo};
    use egrio_desktop::operations::capture::CaptureStatus;
    use egrio_desktop::profile_configuration::{
        ProfileConfigurationPhase, ProfileConfigurationUpdateReport,
    };
    use egrio_desktop::profile_network_settings::{ProfileNetworkSetting, ProfileNetworkSettings};
    use egrio_platform::{CaptureLayers, CaptureSupport};
    use std::collections::HashMap;

    let (mut ui, _) = recorded("egress-event-driven-lifecycle");
    let ok_report = || ProfileConfigurationUpdateReport {
        phase: ProfileConfigurationPhase::Applied,
        error: None,
    };
    let ip_info = |ip: &str| PublicIpInfo {
        ipv4: Some(PublicIpAddressInfo {
            ip: ip.into(),
            country: Some("HK".into()),
            country_code: Some("HK".into()),
            region: None,
            city: None,
            isp: Some("ISP".into()),
            organization: None,
            asn: Some(100),
            flag_emoji: Some("🇭🇰".into()),
            flag_svg: None,
        }),
        ipv6: None,
    };
    let status_with = |system_proxy: bool, tun: bool| CaptureStatus {
        layers: CaptureLayers { system_proxy, tun },
        support: CaptureSupport {
            system_proxy: true,
            tun: true,
        },
        running_profile_id: None,
        tun_interruption: None,
        preparation: None,
    };

    let running_core = NativeCoreStatus {
        state: NativeCoreState::Running,
        listen_addr: Some("127.0.0.1:7890".into()),
        listener_fallback: None,
        dns_listen_addr: None,
        started_at_unix: Some(100),
        updated_at_unix: 100,
        active_sessions: 0,
        accepted_sessions: 0,
        completed_sessions: 0,
        failed_sessions: 0,
        last_error: None,
    };
    ui.state.core = Some(running_core);
    ui.capture_status(status_with(true, false));
    ui.state.active_profile = Remote::Ready(Some(profile_summary("p", "Profile")));
    let inv = Inventory {
        inventory: inventory(
            vec![node("HK"), node("JP"), node("Unused")],
            vec![group("Proxy", "select", &["HK", "JP"])],
        ),
        selections: HashMap::from([("group-Proxy".into(), "HK".into())]),
        automatic: HashMap::new(),
    };
    ui.tray_cache.sync_from_inventory(&inv);
    ui.state.inventory.set(Remote::Ready(inv.clone()));

    // 1. Opening on Nodes stays Stale without spawning any egress probe.
    ui.state.section = Section::Nodes;
    ui.open_main();
    assert!(
        matches!(ui.egress.phase, EgressPhase::Stale(_)),
        "off Activity page must stay Stale without probing"
    );

    // 2. Navigating to Activity starts exactly one probe; completion caches Ready(key).
    ui.dispatch(Msg::Navigate(Section::Activity));
    let token_1 = match &ui.egress.phase {
        EgressPhase::Probing { token, .. } => *token,
        other => panic!("expected Probing on Activity, got {other:?}"),
    };
    ui.dispatch(Msg::PublicIp {
        request: token_1,
        result: Box::new(Ok(ip_info("1.1.1.1"))),
    });
    assert!(matches!(ui.egress.phase, EgressPhase::Ready(_)));

    // 3. Periodic ticks (avoiding tick % 8 == 0 which polls idle mock DesktopRuntime),
    //    tab switches, on->off capture, and unused node edits must NEVER re-probe!
    for tick in [2, 6, 10, 122, 242, 602] {
        ui.dispatch(Msg::Tick(tick));
    }
    ui.dispatch(Msg::Navigate(Section::Nodes));
    ui.dispatch(Msg::Navigate(Section::Activity));
    ui.capture_status(status_with(false, false)); // on -> off while Core still running
    let mut prof_s2 = profile_summary("p", "Profile");
    prof_s2.source_revision = "s2".into();
    let req_prof = ui.active_profile_fence.next();
    ui.dispatch(Msg::ActiveProfile {
        request: req_prof,
        result: Ok(Some(prof_s2)),
    });
    assert!(
        matches!(ui.egress.phase, EgressPhase::Ready(_)),
        "ActiveProfile arriving ahead of Inventory for an unchanged outbound must not drop Ready to Unloaded"
    );
    let mut inv_unused_edited = inv.clone();
    inv_unused_edited.inventory.source_revision = "s2".into();
    inv_unused_edited.inventory.proxies[2].port = Some(9999);
    let req_inv = ui.inventory_fence.next();
    ui.dispatch(Msg::Inventory {
        request: req_inv,
        result: Ok(inv_unused_edited),
    });
    assert!(
        matches!(ui.egress.phase, EgressPhase::Ready(_)),
        "ticks, navigation, on->off capture, and unused node edits must reuse Ready cache"
    );
    assert_eq!(
        ui.state()
            .public_ip
            .ready()
            .and_then(|p| p.ipv4.as_ref())
            .map(|a| a.ip.as_str()),
        Some("1.1.1.1")
    );

    // 4. Closing the main window and reopening it reuses the cached egress IP
    //    with zero network probes when nothing changed!
    ui.dispatch(Msg::MainWindowClosed);
    assert!(ui.main.is_none());
    assert!(matches!(ui.egress.phase, EgressPhase::Ready(_)));
    ui.dispatch(Msg::ShowMainWindow);
    assert!(matches!(ui.egress.phase, EgressPhase::Ready(_)));
    assert_eq!(
        ui.state()
            .public_ip
            .ready()
            .and_then(|p| p.ipv4.as_ref())
            .map(|a| a.ip.as_str()),
        Some("1.1.1.1")
    );

    // 5. Switching selected node while off Activity marks Stale lazily, then
    //    probes once upon returning to Activity.
    ui.dispatch(Msg::Navigate(Section::Policies));
    ui.dispatch(Msg::GroupMembers {
        profile_id: "p".into(),
        result: Ok(egrio_desktop::operations::profiles::GroupMembers {
            chosen: HashMap::from([("group-Proxy".into(), "JP".into())]),
            automatic: HashMap::new(),
        }),
    });
    assert!(
        matches!(ui.egress.phase, EgressPhase::Stale(_)),
        "member change off Activity must wait in Stale without probing"
    );
    ui.dispatch(Msg::Navigate(Section::Activity));
    let token_2 = match &ui.egress.phase {
        EgressPhase::Probing { token, .. } => *token,
        other => panic!("expected Probing after returning to Activity, got {other:?}"),
    };
    assert_ne!(token_1, token_2);
    // Simulate probe failure: stays Failed without periodic retry until manual RefreshEgress or state change.
    ui.dispatch(Msg::PublicIp {
        request: token_2,
        result: Box::new(Err("timeout".into())),
    });
    assert!(matches!(ui.egress.phase, EgressPhase::Failed(_)));
    ui.dispatch(Msg::Tick(2));
    assert!(
        matches!(ui.egress.phase, EgressPhase::Failed(_)),
        "Failed state must not auto-retry on ticks"
    );

    // 6. Turning TUN ON (`off -> on`) triggers a fresh probe!
    ui.capture_status(status_with(false, true));
    let token_3 = match &ui.egress.phase {
        EgressPhase::Probing { token, .. } => *token,
        other => panic!("expected Probing on off->on TUN activation, got {other:?}"),
    };
    ui.dispatch(Msg::PublicIp {
        request: token_3,
        result: Box::new(Ok(ip_info("2.2.2.2"))),
    });
    assert!(matches!(ui.egress.phase, EgressPhase::Ready(_)));

    // 7. Switching to Direct enters Idle; switching back to Global enters Probing;
    //    manual RefreshEgress always forces a fresh probe; AllowLan skips epoch while Ipv6 advances it.
    let mut direct_prof = profile_summary("p", "Profile");
    direct_prof.source_revision = "s2".into();
    direct_prof.traffic_policy_mode = TrafficPolicyMode::Direct;
    let req_p1 = ui.active_profile_fence.next();
    ui.dispatch(Msg::ActiveProfile {
        request: req_p1,
        result: Ok(Some(direct_prof)),
    });
    assert_eq!(ui.egress.phase, EgressPhase::Idle);

    let mut global_prof = profile_summary("p", "Profile");
    global_prof.source_revision = "s2".into();
    global_prof.traffic_policy_mode = TrafficPolicyMode::Global;
    global_prof.global_outbound = Some("Proxy".into());
    let req_p2 = ui.active_profile_fence.next();
    ui.dispatch(Msg::ActiveProfile {
        request: req_p2,
        result: Ok(Some(global_prof)),
    });
    let token_4 = match &ui.egress.phase {
        EgressPhase::Probing { token, .. } => *token,
        other => panic!("expected Probing when leaving Direct to Global, got {other:?}"),
    };
    ui.dispatch(Msg::PublicIp {
        request: token_4,
        result: Box::new(Ok(ip_info("3.3.3.3"))),
    });
    assert!(matches!(ui.egress.phase, EgressPhase::Ready(_)));

    ui.dispatch(Msg::Activity(ActivityMsg::RefreshEgress));
    assert!(matches!(ui.egress.phase, EgressPhase::Probing { .. }));

    ui.state.network = Remote::Ready(Some(ProfileNetworkSettings {
        profile_id: "p".into(),
        source_revision: "s2".into(),
        mixed_port: 7890,
        allow_lan: false,
        bind_address: "*".into(),
        ipv6: false,
        route_exclude_address: Vec::new(),
        dns: Default::default(),
        effective_ipv6: Some(false),
        effective_allow_lan: Some(false),
    }));
    let epoch_before = ui.egress.outbound_config_epoch;
    ui.state.change = Some(crate::state::Running {
        change: Change::Network {
            setting: ProfileNetworkSetting::AllowLan,
            enabled: true,
        },
        id: 5,
        slow: false,
    });
    ui.dispatch(Msg::Settings(SettingsMsg::NetworkChanged(Ok(ok_report()))));
    assert_eq!(ui.egress.outbound_config_epoch, epoch_before);
    ui.state.change = Some(crate::state::Running {
        change: Change::Network {
            setting: ProfileNetworkSetting::Ipv6,
            enabled: true,
        },
        id: 6,
        slow: false,
    });
    ui.dispatch(Msg::Settings(SettingsMsg::NetworkChanged(Ok(ok_report()))));
    assert_eq!(ui.egress.outbound_config_epoch, epoch_before + 1);
}

#[test]
fn drain_coalesces_queued_ticks_into_single_pass() {
    let (mut ui, _) = recorded("drain-coalesces-ticks");
    ui.state.section = Section::Activity;
    ui.open_main();
    ui.render();

    let sender = ui.sender();
    // Seed non-zero traffic so each tick pass marks `main_dirty` and appends one sample.
    let at = ui.clock.elapsed().as_secs_f64() * 1000.0;
    ui.state.series.append(
        Some(egrio_core::TrafficVolume {
            upload_bytes: 100,
            download_bytes: 200,
        }),
        at,
    );
    ui.state.series.append(
        Some(egrio_core::TrafficVolume {
            upload_bytes: 500,
            download_bytes: 900,
        }),
        at + 500.0,
    );
    let before = ui.state.series.points.len();
    for tick in 1..=5 {
        sender.send(Msg::Tick(tick));
    }
    ui.drain();
    assert_eq!(
        ui.state.series.points.len() - before,
        1,
        "five queued ticks in one drain must coalesce into one sample pass"
    );
}

#[test]
fn silent_start_and_closed_window_tray_show_groups_and_bounded_latency_results() {
    use std::collections::HashMap;

    use crate::backend::{TrayAction, TrayItem, TrayLatency};
    use crate::inventory::Inventory;
    use crate::latency::tests::{group, inventory, node, profile_summary};
    use crate::latency::CONCURRENCY;

    let (mut ui, _) = recorded("silent-start-and-closed-tray-latency");
    // Simulate silent start (`self.main` is `None`).
    let profile_req = ui.active_profile_fence.next();
    ui.dispatch(Msg::ActiveProfile {
        request: profile_req,
        result: Ok(Some(profile_summary("p", "Profile"))),
    });
    // `apply_active_profile` must request inventory even with `main == None`;
    // simulate that read completing.
    let inv_req = ui.inventory_fence.0;
    assert_ne!(
        inv_req, 0,
        "silent start must trigger an inventory read for tray groups"
    );
    let node_names: Vec<String> = (0..14).map(|i| format!("N{i}")).collect();
    let member_refs: Vec<&str> = node_names.iter().map(String::as_str).collect();
    let nodes: Vec<_> = node_names.iter().map(|n| node(n)).collect();
    ui.dispatch(Msg::Inventory {
        request: inv_req,
        result: Ok(Inventory {
            inventory: inventory(nodes, vec![group("Proxy", "select", &member_refs)]),
            selections: HashMap::from([("group-Proxy".to_string(), "N1".to_string())]),
            automatic: HashMap::new(),
        }),
    });
    ui.render();

    assert!(
        matches!(ui.state().inventory.read(), crate::state::Remote::Loading),
        "silent start must not retain full ProfileInventory in state.inventory"
    );
    let tray = ui.backend().tray().expect("tray rendered on silent start");
    let proxy_group = tray
        .items
        .iter()
        .find_map(|item| match item {
            TrayItem::Group(g) if g.group_id == "group-Proxy" => Some(g.clone()),
            _ => None,
        })
        .expect("silent-start tray must list the profile's policy groups");
    assert_eq!(proxy_group.label, "Proxy · N1");
    assert_eq!(proxy_group.members.len(), 14);

    // Trigger latency test from the tray while the main window is closed:
    // must enqueue into `Latency` (capped at `CONCURRENCY` = 10), mark the
    // group as testing, and display completed results instead of dropping them.
    ui.handle(UiEvent::Tray(TrayAction::TestGroup {
        profile_id: "p".into(),
        group_id: "group-Proxy".into(),
    }));
    let testing_tray = ui.backend().tray().expect("tray updated to testing");
    let testing_group = testing_tray
        .items
        .iter()
        .find_map(|item| match item {
            TrayItem::Group(g) if g.group_id == "group-Proxy" => Some(g.clone()),
            _ => None,
        })
        .unwrap();
    assert!(!testing_group.test_enabled);
    assert_eq!(
        testing_group.members[0].latency,
        Some(TrayLatency::Testing),
        "tray members must show Testing state while closed"
    );

    let first_target = ui
        .tray_cache
        .targets_for("p", &crate::latency::Tested::Named("N0".into()))
        .unwrap()
        .pop()
        .unwrap();
    // Simulate all 14 probes finishing through `Msg::Measured`; verify N0's
    // latency is accepted (not discarded as stale) and rendered in the tray,
    // and ensure concurrency never exceeded CONCURRENCY.
    let all_targets = ui
        .tray_cache
        .targets_for("p", &crate::latency::Tested::Group("group-Proxy".into()))
        .unwrap();
    assert_eq!(all_targets.len(), 14);
    // Only the first CONCURRENCY (10) were started; the remaining 4 are still queued.
    let started_before = ui.state.latency.start();
    assert!(
        started_before.is_empty(),
        "in-flight count must already be capped at {CONCURRENCY}"
    );
    ui.dispatch(Msg::Measured {
        target: first_target,
        result: Ok(35),
    });
    ui.render();

    let measured_tray = ui.backend().tray().expect("tray updated with result");
    let measured_group = measured_tray
        .items
        .iter()
        .find_map(|item| match item {
            TrayItem::Group(g) if g.group_id == "group-Proxy" => Some(g.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        measured_group.members[0].latency,
        Some(TrayLatency::Ready(35)),
        "closed-window tray latency result must be retained and displayed"
    );
}

#[test]
fn tray_policy_changes_release_unused_sources() {
    use egrio_desktop::profile_store::ProfileStore;

    // The production store and its cache are process-wide. Run these real
    // tray actions in a child with its own profile and no other UI tests.
    const CHILD: &str = "EGRIO_TRAY_POLICY_TEST";
    if std::env::var_os(CHILD).is_none() {
        let dir = std::env::temp_dir().join(format!("egrio-tray-policy-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let run = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "runtime::tests::tray_policy_changes_release_unused_sources",
            ])
            .env(CHILD, "1")
            .env("EGRIO_DATA_DIR", &dir)
            .status();
        std::fs::remove_dir_all(dir).unwrap();
        assert!(run.unwrap().success());
        return;
    }

    let store = ProfileStore::open().unwrap();
    let yaml = "proxy-groups: [{name: Route, type: select, proxies: [DIRECT, REJECT]}]\n\
                rules: ['DOMAIN,example.test,DIRECT']\n";
    let profile = store.create_profile("Tray".into(), yaml.into()).unwrap();
    let inventory = store.profile_inventory(&profile.id).unwrap();
    let group_id = inventory.groups[0].id.clone();
    let (mut ui, _) = recorded("tray-policy");
    ui.state.active_profile = crate::state::Remote::Ready(Some(profile.clone()));
    ui.tray_cache
        .sync_from_inventory(&crate::inventory::Inventory {
            inventory,
            selections: Default::default(),
            automatic: Default::default(),
        });

    let mode = |mode| TrayAction::SetMode {
        profile_id: profile.id.clone(),
        mode,
    };
    let check = |ui: &mut Ui<Recorder>, action, retained| {
        let rules = || store.profile_rules(&profile.id).unwrap().rules;
        let before = rules();
        ui.handle(UiEvent::Tray(action));
        assert!(ui.state.change.is_some());
        while ui.state.change.is_some() {
            let reply = ui.inbox.recv_timeout(Duration::from_secs(10)).unwrap();
            ui.dispatch(reply);
        }
        assert!(ui.state.messages.is_empty());
        // Keep both rule blocks alive so only a reused parse can give the
        // two nonempty payloads the same address.
        let after = rules();
        let before = before.get(0).unwrap().payload.unwrap();
        let after = after.get(0).unwrap().payload.unwrap();
        assert_eq!(std::ptr::eq(before, after), retained);
    };
    check(&mut ui, mode(TrafficPolicyMode::Direct), false);
    check(
        &mut ui,
        TrayAction::SelectMember {
            profile_id: profile.id.clone(),
            group_id,
            member: "REJECT".into(),
        },
        false,
    );
    ui.probe_batch = Some(Default::default());
    check(&mut ui, mode(TrafficPolicyMode::Rule), true);
    ui.probe_batch = None;

    ui.open_main();
    check(&mut ui, mode(TrafficPolicyMode::Direct), true);
    ui.dispatch(Msg::Editor(EditorMsg::New {
        name: "Draft".into(),
    }));
    ui.dispatch(Msg::MainWindowClosed);
    check(&mut ui, mode(TrafficPolicyMode::Rule), true);
}

#[test]
fn a_closing_drawer_keeps_the_rows_its_collapse_clips() {
    let (mut ui, calls) = recorded("drawer-collapse-keeps-rows");
    ui.open_main();
    ui.state.messages.push(
        Level::Info,
        Source::Tun,
        crate::messages::Title::TunRecovered,
        None,
        1,
    );

    ui.dispatch(Msg::ToggleDrawer);
    ui.render();
    let opening = calls.borrow().clone();
    let position = |call: &str| opening.iter().position(|recorded| *recorded == call);
    assert!(
        position("patch:drawer") < position("update_main"),
        "the rows are there before the panel expands: {opening:?}"
    );

    calls.borrow_mut().clear();
    ui.dispatch(Msg::ToggleDrawer);
    ui.render();
    let closing = calls.borrow().clone();
    assert!(
        closing.contains(&"update_main") && !closing.contains(&"patch:drawer"),
        "the panel collapses over the rows it showed: {closing:?}"
    );
}

/// Editing a node opens its dialog once what its entry writes is read, on
/// the fields that read gives; an answer that is no longer the one waited
/// for opens nothing.
#[test]
fn a_nodes_edit_dialog_opens_on_its_options_once_they_are_read() {
    use std::collections::HashMap;

    use crate::inventory::Inventory;
    use crate::latency::tests::{inventory, node, profile_summary};
    use crate::pages::entry_form::EntryForm;
    use crate::state::{Dialog, Remote};

    let (mut ui, _) = recorded("node-edit-options");
    ui.state.active_profile = Remote::Ready(Some(profile_summary("p", "Profile")));
    ui.state.section = Section::Nodes;
    ui.open_main();
    ui.state.inventory.set(Remote::Ready(Inventory {
        inventory: inventory(vec![node("HK")], Vec::new()),
        selections: HashMap::new(),
        automatic: HashMap::new(),
    }));
    let read = |request: u64, source_revision: &str| {
        Msg::Nodes(NodesMsg::Options {
            request,
            name: "HK".into(),
            source_revision: source_revision.into(),
            result: Ok(serde_json::json!({"password": "secret", "sni": "front.example"})),
        })
    };
    let edit = |ui: &mut Ui<Recorder>| {
        ui.dispatch(Msg::Nodes(NodesMsg::Edit("HK".into())));
        ui.node_options_fence.0
    };

    let first = edit(&mut ui);
    assert_ne!(first, 0, "pressing a node asks for its options");
    assert!(
        ui.state().dialog.is_none(),
        "nothing opens before the answer"
    );

    let second = edit(&mut ui);
    ui.dispatch(read(first, "r"));
    assert!(ui.state().dialog.is_none(), "the press before the last one");

    ui.dispatch(Msg::Navigate(Section::Logs));
    ui.dispatch(read(second, "r"));
    assert!(
        ui.state().dialog.is_none(),
        "the nodes page no longer shows"
    );
    ui.dispatch(Msg::Navigate(Section::Nodes));

    let third = edit(&mut ui);
    ui.dispatch(read(third, "another-revision"));
    assert!(ui.state().dialog.is_none(), "options of another file");

    ui.dispatch(read(third, "r"));
    let Dialog::Entry(draft) = &ui.state().dialog.as_ref().unwrap().form else {
        panic!("the entry dialog is open")
    };
    let EntryForm::Node(form) = &draft.form else {
        panic!("the dialog edits a node")
    };
    assert_eq!(form.entry(), Some("HK"));
    assert_eq!(form.values.password, "secret");
    assert_eq!(form.values.sni, "front.example");

    let open = ui.node_options_fence.0;
    assert_eq!(
        edit(&mut ui),
        open,
        "nothing is read while a dialog is open"
    );
}

#[test]
fn activity_copy_and_open_group_drive_clipboard_and_connections_navigation() {
    use crate::msg::ActivityMsg;
    use crate::pages::activity::CopySlot;
    use crate::state::GroupBy;

    let (mut ui, calls) = recorded("activity-actions");
    ui.dispatch(Msg::Activity(ActivityMsg::Copy {
        slot: CopySlot::ListenAddr,
        text: "127.0.0.1:7890".into(),
    }));
    assert_eq!(
        ui.backend.copied.borrow().as_slice(),
        &["127.0.0.1:7890".to_string()]
    );
    assert!(calls.borrow().contains(&"copy_text"));
    let Some((slot, seq)) = ui.state().activity.copied else {
        panic!("copy sets visual confirmation token");
    };
    assert_eq!(slot, CopySlot::ListenAddr);

    // Stale clear token leaves a newer copy untouched; matching token clears it.
    ui.dispatch(Msg::Activity(ActivityMsg::ClearCopied(seq.wrapping_add(1))));
    assert!(ui.state().activity.copied.is_some());
    ui.dispatch(Msg::Activity(ActivityMsg::ClearCopied(seq)));
    assert!(ui.state().activity.copied.is_none());

    ui.dispatch(Msg::Activity(ActivityMsg::OpenGroup {
        group_by: GroupBy::Host,
        key: "example.com".into(),
    }));
    assert_eq!(ui.state().section, Section::Connections);
    assert_eq!(ui.state().group_by, GroupBy::Host);
    assert_eq!(ui.state().selected_group.as_deref(), Some("example.com"));
}

#[test]
fn dialog_errors_open_a_separate_alert_without_posting_to_bell_messages() {
    use crate::msg::{DnsMsg, EntryMsg, EntryWrite, ImportFailure, TunMsg};
    use crate::pages::dns_form::DnsDraft;
    use crate::pages::entry_form::{EntryDraft, EntryForm};
    use crate::pages::node_form::NodeForm;
    use crate::pages::profiles::EditProfile;
    use crate::pages::rules::RuleDraft;
    use crate::pages::tun_form::TunDraft;
    use crate::state::Dialog;
    use egrio_desktop::profile_network_settings::ProfileNetworkSettings;
    use egrio_desktop::profile_source::DnsSource;
    use egrio_desktop::profile_store::{EntryKind, ProfileRuleList};

    let (mut ui, calls) = recorded("dialog-alert-routing");
    ui.open_main();
    ui.render();
    calls.borrow_mut().clear();

    // 1. AddProfile import failure -> opens alert, preserves draft, 0 bell messages.
    ui.dispatch(Msg::Profiles(ProfilesMsg::OpenAdd));
    ui.dispatch(Msg::Profiles(ProfilesMsg::AddName("My Sub".into())));
    ui.dispatch(Msg::Profiles(ProfilesMsg::AddUrl(
        "https://bad.example/sub.yaml".into(),
    )));
    ui.render();
    assert_eq!(calls.borrow().as_slice(), &["open_dialog"]);
    calls.borrow_mut().clear();

    use egrio_desktop::user_error::UserError;

    let request = ui.begin_dialog_write();
    ui.dispatch(Msg::Profiles(ProfilesMsg::Imported(
        request,
        Err(ImportFailure::Download(UserError::HttpStatus(404))),
    )));
    ui.render();
    assert_eq!(calls.borrow().as_slice(), &["open_alert"]);
    assert!(
        ui.state().messages.is_empty(),
        "errors shown over an open dialog must not duplicate into the bell drawer"
    );
    let err_text = |ui: &Ui<Recorder>| {
        ui.state()
            .dialog_error()
            .map(|e| e.detail.text(ui.state().text()).into_owned())
    };
    assert_eq!(err_text(&ui).as_deref(), Some("HTTP 404"));

    // Dismissing the alert closes only the alert and keeps the draft intact.
    calls.borrow_mut().clear();
    ui.dispatch(Msg::DismissDialogError);
    ui.render();
    assert_eq!(calls.borrow().as_slice(), &["close_alert"]);
    let Dialog::AddProfile(add_draft) = &ui.state().dialog.as_ref().unwrap().form else {
        panic!("AddProfile dialog must remain open after dismissing the error alert");
    };
    assert_eq!(add_draft.name, "My Sub");
    assert_eq!(add_draft.url, "https://bad.example/sub.yaml");

    // Closing a dialog while an alert is open tears down alert before dialog.
    let request = ui.begin_dialog_write();
    ui.dispatch(Msg::Profiles(ProfilesMsg::Imported(
        request,
        Err(ImportFailure::Import(UserError::SubscriptionLinkList)),
    )));
    ui.render();
    calls.borrow_mut().clear();
    ui.dispatch(Msg::CloseDialog);
    ui.render();
    assert_eq!(calls.borrow().as_slice(), &["close_alert", "close_dialog"]);
    assert!(ui.state().dialog.is_none());

    // 2. EditProfile, Entry, Rule (sync + async), Dns, and Tun failures while open -> 0 bell messages.
    let profile = crate::latency::tests::profile_summary("p1", "Work");
    ui.state
        .open_dialog(Dialog::EditProfile(EditProfile::new(&profile)));
    let request = ui.begin_dialog_write();
    ui.dispatch(Msg::Profiles(ProfilesMsg::Renamed(
        request,
        Err(UserError::ProfileNameEmpty),
    )));
    assert!(ui.state().dialog_error().is_some());
    assert!(ui.state().messages.is_empty());

    ui.set_lang(crate::text::Lang::En);
    let inv = crate::latency::tests::inventory(vec![], vec![]);
    ui.state.open_dialog(Dialog::Entry(EntryDraft::new(
        &inv,
        EntryForm::Node(NodeForm::new()),
    )));
    let request = ui.begin_dialog_write();
    ui.dispatch(Msg::Entry(EntryMsg::Written {
        request,
        kind: EntryKind::Node,
        write: EntryWrite::Added,
        result: Err(UserError::NameAlreadyUsed("HK".into())),
    }));
    assert_eq!(
        err_text(&ui).as_deref(),
        Some("The name 'HK' is already used")
    );
    ui.set_lang(crate::text::Lang::Zh);
    assert_eq!(err_text(&ui).as_deref(), Some("名称“HK”已被使用"));
    ui.set_lang(crate::text::Lang::En);
    assert!(ui.state().messages.is_empty());

    let rule_list = ProfileRuleList {
        profile_id: "p1".into(),
        source_revision: "r1".into(),
        rules: vec![].into(),
        rule_providers: vec![],
        unknown_kinds: Default::default(),
        unsupported: Default::default(),
    };
    let mut rule_draft = RuleDraft::new(&rule_list);
    rule_draft.set_kind("RULE-SET");
    rule_draft.rule_set.name = "bad-inline".into();
    rule_draft.rule_set.behavior = "ipcidr".into();
    rule_draft.rule_set.source_kind = "inline".into();
    rule_draft.rule_set.ensure_inline_row();
    rule_draft.rule_set.set_inline_row(0, "not-a-cidr".into());
    ui.state.open_dialog(Dialog::Rule(rule_draft));
    ui.dispatch(Msg::Rules(RulesMsg::Save));
    assert!(
        ui.state().dialog_error().is_some(),
        "synchronous rule-set validation error opens dialog_error"
    );
    assert!(ui.state().messages.is_empty());

    ui.dispatch(Msg::DismissDialogError);
    let request = ui.begin_dialog_write();
    ui.dispatch(Msg::Rules(RulesMsg::Saved {
        request,
        profile_id: "p1".into(),
        result: Err(UserError::ProfileChanged),
        added: true,
    }));
    assert_eq!(
        err_text(&ui).as_deref(),
        Some("The profile changed while this edit was open")
    );
    assert!(ui.state().messages.is_empty());

    let net = ProfileNetworkSettings {
        profile_id: "p1".into(),
        source_revision: "r1".into(),
        mixed_port: 7890,
        allow_lan: false,
        bind_address: "*".into(),
        ipv6: false,
        route_exclude_address: vec![],
        dns: DnsSource::default(),
        effective_ipv6: None,
        effective_allow_lan: None,
    };
    ui.state.open_dialog(Dialog::Dns(DnsDraft::new(&net)));
    let request = ui.begin_dialog_write();
    ui.dispatch(Msg::Dns(DnsMsg::Saved(
        request,
        Err(UserError::InvalidDnsServer),
    )));
    assert_eq!(
        err_text(&ui).as_deref(),
        Some("A DNS server must be system, an IP address, or a DNS URL")
    );
    assert!(ui.state().messages.is_empty());

    ui.state.open_dialog(Dialog::Tun(TunDraft::new(&net)));
    let request = ui.begin_dialog_write();
    ui.dispatch(Msg::Tun(TunMsg::Saved(
        request,
        Err(UserError::message("bad prefix")),
    )));
    assert_eq!(err_text(&ui).as_deref(), Some("bad prefix"));
    assert!(ui.state().messages.is_empty());

    // Conversely, if the dialog was already closed when an async error arrived,
    // it still falls back to the message panel so the failure is not lost.
    ui.dispatch(Msg::DismissDialogError);
    let request = ui.begin_dialog_write();
    ui.close_dialog();
    ui.dispatch(Msg::Tun(TunMsg::Saved(
        request,
        Err(UserError::message("late failure")),
    )));
    assert!(ui.state().dialog_error().is_none());
    assert_eq!(ui.state().messages.len(), 1);
}

#[test]
fn reopening_the_import_dialog_keeps_its_own_draft_and_pending_write() {
    use crate::msg::ImportFailure;
    use egrio_desktop::user_error::UserError;

    let (mut ui, _) = recorded("dialog-reopen");
    for result in [
        Ok(crate::latency::tests::profile_summary("old", "Old")),
        Err(ImportFailure::Download(UserError::message(
            "old request failed",
        ))),
    ] {
        ui.dispatch(Msg::Profiles(ProfilesMsg::OpenAdd));
        let old = ui.begin_dialog_write();
        ui.close_dialog();
        ui.dispatch(Msg::Profiles(ProfilesMsg::OpenAdd));
        ui.dispatch(Msg::Profiles(ProfilesMsg::AddName("New".into())));
        let current = ui.begin_dialog_write();

        ui.dispatch(Msg::Profiles(ProfilesMsg::Imported(old, result)));
        let dialog = ui.state().dialog.as_ref().unwrap();
        assert_eq!(dialog.phase, DialogPhase::Saving(current));
        assert!(matches!(&dialog.form, Dialog::AddProfile(draft) if draft.name == "New"));
        ui.dispatch(Msg::Profiles(ProfilesMsg::Imported(
            current,
            Ok(crate::latency::tests::profile_summary("new", "New")),
        )));
        assert!(ui.state().dialog.is_none());
    }
    assert_eq!(ui.state().messages.len(), 1);
    assert_eq!(
        ui.state()
            .messages
            .newest_unread()
            .unwrap()
            .detail
            .as_ref()
            .map(|d| d.text(ui.state().text()).into_owned())
            .as_deref(),
        Some("old request failed")
    );
}

#[test]
fn language_switch_rerenders_existing_messages_and_folds_repeats_across_languages() {
    use crate::text::Lang;
    use egrio_desktop::user_error::UserError;

    let (mut ui, calls) = recorded("lang-switch-messages");
    ui.set_lang(Lang::En);
    ui.open_main();
    let failure = DesktopEvent::RuleSetDownloadFailed {
        error: UserError::ItemFailures(vec![("Block".into(), UserError::RuleProviderEmptyContent)]),
    };
    ui.dispatch(Msg::Desktop(failure.clone()));
    ui.render();
    assert_eq!(
        view::views(ui.state())
            .main
            .toolbar
            .messages
            .preview
            .as_ref()
            .map(|p| p.text.as_str()),
        Some("Couldn't download the rule sets; switch nodes: Block: The rule set has no parseable entries")
    );

    calls.borrow_mut().clear();
    ui.set_lang(Lang::Zh);
    ui.render();
    assert!(calls.borrow().contains(&"update_main"));
    assert_eq!(
        view::views(ui.state())
            .main
            .toolbar
            .messages
            .preview
            .as_ref()
            .map(|p| p.text.as_str()),
        Some("规则集下载失败，请切换节点：Block：规则集内容没有可解析的条目")
    );

    // A repeat arriving after switching languages still folds into the same entry.
    ui.dispatch(Msg::Desktop(failure));
    assert_eq!(ui.state().messages.len(), 1);
    assert_eq!(ui.state().messages.newest_unread().unwrap().count, 2);
}
