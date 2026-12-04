//! The interface runtime: it owns the state, turns the backend's events and
//! the operations' results into state changes, runs the product backend's
//! operations, and renders the main window when something changed.
//!
//! It runs on the platform's main thread. Work that touches the disk or the
//! network runs on the desktop tokio runtime and comes back as a message
//! through [`Sender`], which wakes the main thread; in-memory reads (the
//! traffic volume, the connection history) run in place. Each area keeps its
//! reads and actions in its own module: the capture layers and the traffic
//! mode, the pages, and the editor window.

mod activity;
mod capture;
mod connections;
mod dns;
mod editor;
pub(crate) mod egress;
mod entries;
mod inventory;
mod latency;
mod logs;
mod nodes;
mod policies;
mod profiles;
mod rules;
mod settings;
mod tun;
mod update;

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use egrio_core::TrafficPolicyMode;
use egrio_desktop::connection_history::ConnectionHistory;
use egrio_desktop::desktop_behavior::DesktopBehaviorSettings;
use egrio_desktop::events::{
    DesktopEvent, GeoDataDownload, SystemProxyGuardNotice, TunSessionNotice,
};
use egrio_desktop::runtime::DesktopRuntime;
use egrio_platform::CaptureLayer;

use crate::backend::{
    Backend, EditorAction, EditorView, Event, FilePurpose, MainView, MenuView, Surface,
    ToolbarAction, TrayAction, UiEvent,
};
use crate::format;
use crate::latency::Tested;
use crate::messages::{Detail, Level, Source, Title};
use crate::msg::{EditorMsg, Msg, NodesMsg, ProfilesMsg, RulesMsg, UpdateMsg};
use crate::node::Kind;
use crate::reconcile::{find, mount, reconcile, Ids, Mounted};
use crate::remembered::{self, Remembered};
use crate::state::{
    Change, Dialog, DialogPhase, PortFallback, Running, Section, State, SLOW_CHANGE,
};
use crate::text::Lang;
use crate::tray;
use crate::view;

/// The product backend's per-process objects the operations act on.
#[derive(Clone)]
pub struct Desktop {
    pub runtime: DesktopRuntime,
    pub history: Arc<Mutex<ConnectionHistory>>,
}

impl Desktop {
    /// The process's backend: its Runtime host, with what runs beside the
    /// interface from the launch on, window or none. The history takes in
    /// the connections the Core ends, the guard answers other programs'
    /// changes to the system proxy, the watch follows the members the
    /// automatic policy groups use, the schedule refreshes the rule
    /// providers, and the GEODATA upkeep downloads the files the running
    /// profile's rules read and the app lacks.
    pub fn launch() -> Result<Self, String> {
        let runtime = DesktopRuntime::new()?;
        let history = Arc::new(Mutex::new(ConnectionHistory::without_finished_retention()));
        egrio_desktop::async_runtime::spawn(
            egrio_desktop::operations::telemetry::absorb_connection_history(
                runtime.clone(),
                history.clone(),
            ),
        );
        egrio_desktop::system_proxy_guard::init(&runtime);
        egrio_desktop::policy_watch::init(&runtime);
        egrio_desktop::rule_provider_schedule::init(&runtime);
        egrio_desktop::geodata::init(&runtime);
        Ok(Self { runtime, history })
    }
}

/// Delivers messages to the runtime from any thread and wakes the main thread.
#[derive(Clone)]
pub struct Sender {
    tx: mpsc::Sender<Msg>,
    wake: Arc<dyn Fn() + Send + Sync>,
}

impl Sender {
    pub fn send(&self, msg: Msg) {
        if self.tx.send(msg).is_ok() {
            (self.wake)();
        }
    }
}

struct MainWindow {
    _sources: egrio_desktop::profile_store::SourceCacheLease,
    view: MainView,
    content: Mounted,
    drawer: Mounted,
    /// The open dialog's tree.
    dialog: Option<Mounted>,
    /// The modal error box stacked over `dialog`.
    alert: Option<Mounted>,
}

struct EditorWindow {
    view: EditorView,
    content: Mounted,
}

impl MainWindow {
    /// Shows `state` in the window: its shell, its trees, its dialog and any
    /// error box over that dialog.
    fn render<B: Backend>(&mut self, backend: &mut B, ids: &mut Ids, state: &State) {
        let views = view::views(state);
        let patches = reconcile(&mut self.content, views.content, ids);
        if !patches.is_empty() {
            backend.patch(Surface::Content, &patches);
        }
        // An opening drawer has its rows before the panel expands over them;
        // a closing one keeps them, and the collapse clips what was showing.
        if let Some(drawer) = views.drawer {
            let patches = reconcile(&mut self.drawer, drawer, ids);
            if !patches.is_empty() {
                backend.patch(Surface::Drawer, &patches);
            }
        }
        if views.main != self.view {
            backend.update_main(&views.main);
            self.view = views.main;
        }
        // Tear down an inner alert before touching or closing the dialog it
        // stacks over.
        if self.alert.is_some() && views.alert.is_none() {
            self.alert = None;
            backend.close_alert();
        }
        match (&mut self.dialog, views.dialog) {
            (None, Some(tree)) => {
                let mounted = mount(tree, ids);
                backend.open_dialog(&mounted);
                self.dialog = Some(mounted);
            }
            (Some(mounted), Some(tree)) => {
                let patches = reconcile(mounted, tree, ids);
                if !patches.is_empty() {
                    backend.patch(Surface::Dialog, &patches);
                }
            }
            (Some(_), None) => {
                self.dialog = None;
                backend.close_dialog();
            }
            (None, None) => {}
        }
        if let Some(tree) = views.alert {
            if let Some(mounted) = &mut self.alert {
                let patches = reconcile(mounted, tree, ids);
                if !patches.is_empty() {
                    backend.patch(Surface::Alert, &patches);
                }
            } else {
                let mounted = mount(tree, ids);
                backend.open_alert(&mounted);
                self.alert = Some(mounted);
            }
        }
    }
}

/// Monotonic token fence that rejects stale async responses and lets
/// synchronous mutations or window-close eviction invalidate in-flight work.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct RequestFence(u64);

impl RequestFence {
    pub(super) fn next(&mut self) -> u64 {
        self.0 += 1;
        self.0
    }

    pub(super) fn invalidate(&mut self) {
        self.0 += 1;
    }

    pub(super) fn is_current(self, token: u64) -> bool {
        token != 0 && self.0 == token
    }
}

#[derive(Default, Clone, Copy)]
struct CoalescedTick {
    any_nonzero: bool,
    poll_page: bool,
    poll_slow: bool,
}

pub struct Ui<B: Backend> {
    backend: B,
    desktop: Desktop,
    state: State,
    main: Option<MainWindow>,
    minimized: bool,
    /// The open editor window.
    editor: Option<EditorWindow>,
    /// Editors opened so far, which numbers the next one.
    editor_instances: u64,
    ids: Ids,
    inbox: mpsc::Receiver<Msg>,
    sender: Sender,
    clock: Instant,
    window_open: Arc<AtomicBool>,
    window_opened: Arc<tokio::sync::Notify>,
    announced_fallback: Option<PortFallback>,
    egress: egress::EgressLifecycle,
    active_profile_fence: RequestFence,
    inventory_fence: RequestFence,
    /// The read the node edit dialog waits for.
    node_options_fence: RequestFence,
    rules_fence: RequestFence,
    profiles_fence: RequestFence,
    behavior_fence: RequestFence,
    tun_environment_fence: RequestFence,
    behavior_before_save: Option<DesktopBehaviorSettings>,
    log_level_fence: RequestFence,
    log_level_saving: bool,
    pending_log_level: Option<egrio_desktop::logging::LogLevel>,
    /// What the interface remembers for the next launch, as last saved.
    remembered: Remembered,
    /// What the tray's menu shows, as last given to the backend.
    tray: Option<tray::Key>,
    tray_cache: tray::Cache,
    probe_batch: Option<Arc<egrio_desktop::runtime::NodeProbeBatch>>,
    /// Changes started so far, which numbers the next one.
    changes: u64,
    copy_seq: u64,
    main_dirty: bool,
    editor_dirty: bool,
    /// The backend was told to exit. Messages still arrive after that: the
    /// quit's teardown turns the capture layers off, and the state that
    /// reports it can reach the inbox beside the exit or behind it. A
    /// backend that has given up what it held hears of none of them.
    exited: bool,
}

impl<B: Backend> Ui<B> {
    pub fn new(backend: B, desktop: Desktop, wake: Arc<dyn Fn() + Send + Sync>) -> Self {
        let (tx, inbox) = mpsc::channel();
        Self {
            backend,
            desktop,
            state: State::new(Lang::current()),
            main: None,
            minimized: false,
            editor: None,
            editor_instances: 0,
            ids: Ids::default(),
            inbox,
            sender: Sender { tx, wake },
            clock: Instant::now(),
            window_open: Arc::new(AtomicBool::new(false)),
            window_opened: Arc::new(tokio::sync::Notify::new()),
            announced_fallback: None,
            egress: egress::EgressLifecycle::default(),
            active_profile_fence: RequestFence::default(),
            inventory_fence: RequestFence::default(),
            node_options_fence: RequestFence::default(),
            rules_fence: RequestFence::default(),
            profiles_fence: RequestFence::default(),
            behavior_fence: RequestFence::default(),
            tun_environment_fence: RequestFence::default(),
            behavior_before_save: None,
            log_level_fence: RequestFence::default(),
            log_level_saving: false,
            pending_log_level: None,
            remembered: Remembered::default(),
            tray: None,
            tray_cache: tray::Cache::default(),
            probe_batch: None,
            changes: 0,
            copy_seq: 0,
            main_dirty: false,
            editor_dirty: false,
            exited: false,
        }
    }

    pub fn is_exited(&self) -> bool {
        self.exited
    }

    pub fn sender(&self) -> Sender {
        self.sender.clone()
    }

    /// The platform host's own windows and surfaces. A host whose toolkit
    /// keeps no list of what is open (WinUI) reaches them through here; its
    /// test control channel is the only caller.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    /// Takes the stored look, shows the tray and the app menu, starts the
    /// timers and the event forwarding, reads the state, and opens the main
    /// window unless the app starts silently. `recovery` is how the restore
    /// of what the previous session left changed in the OS ended. A failed
    /// one is recorded, and the layers that session had on stay off: no
    /// layer turns on before a switch of one has restored it.
    pub fn start(&mut self, recovery: Result<(), String>) {
        self.remembered = remembered::load();
        self.state.section = self.remembered.section;
        self.state.policies.shown = self.remembered.policy_entry.clone();
        let theme = egrio_desktop::desktop_behavior::load_theme_preference().unwrap_or_default();
        self.backend.set_appearance(settings::appearance(theme));
        self.show_chrome();
        self.forward_events();
        self.start_ticker();
        self.load_capture();
        self.load_core();
        self.load_active_profile();
        match recovery {
            Ok(()) => self.spawn_blocking(|| {
                Msg::CaptureRemembered(
                    egrio_desktop::operations::capture::remembered_capture_layers(),
                )
            }),
            Err(reason) => {
                self.note(
                    Level::Error,
                    Source::Startup,
                    Title::SessionRestoreFailed,
                    Some(reason.into()),
                );
            }
        }
        if self.state.update.supported
            && egrio_desktop::desktop_behavior::load_check_updates().unwrap_or(true)
        {
            self.dispatch(Msg::Update(UpdateMsg::Check { asked: false }));
        }
        if !egrio_desktop::desktop_behavior::load_silent_start().unwrap_or(false) {
            self.open_main();
        }
    }

    /// One event from the backend, on the main thread.
    pub fn handle(&mut self, event: UiEvent) {
        if self.exited {
            return;
        }
        if let Some(msg) = self.message_for(event) {
            self.dispatch(msg);
        }
        self.render();
        self.backend.settle();
    }

    /// Every message waiting in the inbox, coalescing queued [`Msg::Tick`]
    /// messages into at most one tick pass per drain, then one render. The
    /// exit ends it: what waits behind it stays there.
    pub fn drain(&mut self) {
        let mut coalesced: Option<CoalescedTick> = None;
        while !self.exited {
            let Ok(msg) = self.inbox.try_recv() else {
                if let Some(tick) = coalesced {
                    self.main_dirty |= self.run_tick(tick);
                }
                self.render();
                return;
            };
            if let Msg::Tick(tick) = msg {
                let entry = coalesced.get_or_insert_with(CoalescedTick::default);
                if tick > 0 {
                    entry.any_nonzero = true;
                    entry.poll_page |= tick.is_multiple_of(2);
                    entry.poll_slow |= tick.is_multiple_of(8);
                }
            } else {
                self.dispatch(msg);
            }
        }
    }

    fn message_for(&self, event: UiEvent) -> Option<Msg> {
        match event {
            UiEvent::Node { id, event } => {
                let in_main = self.main.as_ref().and_then(|main| {
                    main.alert
                        .as_ref()
                        .and_then(|alert| find(alert, id))
                        .or_else(|| main.dialog.as_ref().and_then(|dialog| find(dialog, id)))
                        .or_else(|| find(&main.drawer, id))
                        .or_else(|| find(&main.content, id))
                });
                let node = in_main.or_else(|| {
                    self.editor
                        .as_ref()
                        .and_then(|editor| find(&editor.content, id))
                })?;
                match (&node.kind, event) {
                    (Kind::Button(button), Event::Press) => {
                        button.on_press.as_ref().map(|handler| handler.call(()))
                    }
                    (Kind::Switch(switch), Event::Toggle(on)) => {
                        switch.on_toggle.as_ref().map(|handler| handler.call(on))
                    }
                    (Kind::Placeholder(placeholder), Event::Press) => placeholder
                        .action
                        .as_ref()
                        .map(|action| action.on_press.call(())),
                    (Kind::TextField(field) | Kind::SearchField(field), Event::Changed(value)) => {
                        field.on_change.as_ref().map(|handler| handler.call(value))
                    }
                    (Kind::TextEditor(editor), Event::Changed(text)) => {
                        editor.on_change.as_ref().map(|handler| handler.call(text))
                    }
                    (Kind::Segmented(segmented), Event::Select(index)) => segmented
                        .on_select
                        .as_ref()
                        .map(|handler| handler.call(index)),
                    (Kind::Select(select), Event::Select(index)) => {
                        select.on_select.as_ref().map(|handler| handler.call(index))
                    }
                    (Kind::Table(table), Event::RowsSelected(keys)) => {
                        table.on_select.as_ref().map(|handler| handler.call(keys))
                    }
                    (Kind::Table(table), Event::RowActivated(key)) => {
                        table.on_activate.as_ref().map(|handler| handler.call(key))
                    }
                    (Kind::Table(table), Event::Sort(sort)) => {
                        table.on_sort.as_ref().map(|handler| handler.call(sort))
                    }
                    (Kind::Table(table), Event::Moved(moved)) => {
                        table.on_move.as_ref().map(|handler| handler.call(moved))
                    }
                    (Kind::Tiles(tiles), Event::TilePressed(key)) => {
                        tiles.on_press.as_ref().map(|handler| handler.call(key))
                    }
                    (Kind::Tiles(tiles), Event::TileButton { key, index }) => tiles
                        .buttons
                        .get(index)
                        .map(|button| button.on_press.call(key)),
                    (Kind::Tiles(tiles), Event::Moved(moved)) => {
                        tiles.on_move.as_ref().map(|handler| handler.call(moved))
                    }
                    _ => None,
                }
            }
            UiEvent::Navigate(section) => Some(Msg::Navigate(section)),
            UiEvent::Toolbar(ToolbarAction::ToggleSystemProxy) => {
                Some(Msg::ToggleCapture(CaptureLayer::SystemProxy))
            }
            UiEvent::Toolbar(ToolbarAction::ToggleTun) => {
                Some(Msg::ToggleCapture(CaptureLayer::Tun))
            }
            UiEvent::Toolbar(ToolbarAction::Policy(index)) => {
                Some(Msg::SetTrafficPolicy(match index {
                    1 => TrafficPolicyMode::Global,
                    2 => TrafficPolicyMode::Direct,
                    _ => TrafficPolicyMode::Rule,
                }))
            }
            UiEvent::Toolbar(ToolbarAction::Messages) => Some(Msg::ToggleDrawer),
            UiEvent::CloseDrawer => Some(Msg::CloseDrawer),
            UiEvent::FileChosen { purpose, path } => Some(match purpose {
                FilePurpose::ImportProfile => Msg::Profiles(ProfilesMsg::FileChosen(path)),
                FilePurpose::RuleExecutable => Msg::Rules(RulesMsg::ExecutableChosen(path)),
                FilePurpose::RuleSetFile => Msg::Rules(RulesMsg::RuleSetFileChosen(path)),
                FilePurpose::NodeConfig => Msg::Nodes(NodesMsg::ConfigChosen(path)),
            }),
            UiEvent::WindowClosed => Some(Msg::MainWindowClosed),
            UiEvent::WindowMinimized(minimized) => Some(Msg::WindowMinimized(minimized)),
            UiEvent::Editor(action) => Some(Msg::Editor(match action {
                EditorAction::Save => EditorMsg::Save,
                EditorAction::Revert => EditorMsg::Revert,
                EditorAction::Format => EditorMsg::Format,
                EditorAction::Close => EditorMsg::Close,
            })),
            UiEvent::Tray(TrayAction::ShowMainWindow) | UiEvent::Reopen => {
                Some(Msg::ShowMainWindow)
            }
            UiEvent::Tray(TrayAction::Quit) | UiEvent::QuitRequested => Some(Msg::Quit),
            UiEvent::Tray(TrayAction::ToggleCapture(layer)) => Some(Msg::ToggleCapture(layer)),
            // A choice from a menu of another profile than the active one
            // does nothing.
            UiEvent::Tray(TrayAction::SetMode { profile_id, mode }) => self
                .is_active(&profile_id)
                .then_some(Msg::SetTrafficPolicy(mode)),
            UiEvent::Tray(TrayAction::TestGroup {
                profile_id,
                group_id,
            }) => self
                .is_active(&profile_id)
                .then_some(Msg::Test(Tested::Group(group_id))),
            UiEvent::Tray(TrayAction::SelectMember {
                profile_id,
                group_id,
                member,
            }) => self
                .is_active(&profile_id)
                .then_some(Msg::SelectMember { group_id, member }),
        }
    }

    fn is_active(&self, profile_id: &str) -> bool {
        self.state
            .active_profile
            .ready()
            .and_then(Option::as_ref)
            .is_some_and(|profile| profile.id == profile_id)
    }

    fn run_tick(&mut self, tick: CoalescedTick) -> bool {
        let mut changed = self.sample_traffic();
        if tick.any_nonzero {
            changed |= self.poll_logs();
            if tick.poll_page && self.main.is_some() && !self.minimized {
                changed |= self.poll_page();
            }
            if tick.poll_slow {
                self.load_capture();
                changed |= self.load_core();
                self.load_active_profile();
            }
        }
        changed
    }

    fn dispatch(&mut self, msg: Msg) {
        let main_dirty = match msg {
            Msg::Tick(0) => self.run_tick(CoalescedTick::default()),
            Msg::Tick(tick) => self.run_tick(CoalescedTick {
                any_nonzero: true,
                poll_page: tick.is_multiple_of(2),
                poll_slow: tick.is_multiple_of(8),
            }),
            Msg::WindowMinimized(minimized) => {
                if self.minimized == minimized {
                    false
                } else {
                    self.minimized = minimized;
                    self.sync_ticker();
                    if !minimized && self.main.is_some() {
                        let changed = self.sample_traffic();
                        self.load_page();
                        changed
                    } else {
                        false
                    }
                }
            }
            Msg::CaptureStatus(status) => self.capture_status(status),
            Msg::ActiveProfile { request, result } => self.active_profile_loaded(request, result),
            Msg::GroupMembers { profile_id, result } => {
                self.group_members_loaded(&profile_id, result)
            }
            Msg::Editor(msg) => {
                let (main_changed, editor_changed) = self.editor(msg);
                self.editor_dirty |= editor_changed;
                main_changed
            }
            msg => {
                self.dispatch_dirty(msg);
                true
            }
        };
        self.main_dirty |= main_dirty;
    }

    fn dispatch_dirty(&mut self, msg: Msg) {
        match msg {
            Msg::Navigate(section) => {
                self.state.section = section;
                self.remember();
                self.release_hidden_pages();
                self.load_page();
            }
            Msg::Activity(msg) => self.activity(msg),
            Msg::ToggleDrawer => {
                self.state.drawer_open = !self.state.drawer_open;
                if self.state.drawer_open {
                    self.state.messages.mark_read();
                }
            }
            Msg::CloseDrawer => self.state.drawer_open = false,
            Msg::ClearMessages => self.state.messages.clear(),
            Msg::ShowMainWindow => {
                if self.main.is_some() {
                    self.backend.bring_to_front();
                } else {
                    self.open_main();
                }
            }
            Msg::MainWindowClosed => {
                self.main = None;
                self.minimized = false;
                self.state.drawer_open = false;
                self.close_dialog();
                egrio_desktop::operations::telemetry::set_retain_finished_connections(
                    &self.desktop.history,
                    false,
                );
                self.backend.close_main();
                self.sync_ticker();
                self.release_hidden_pages();
                self.inventory_follows_profile();
            }
            Msg::Quit => self.quit(),
            Msg::ExitReady => {
                self.backend.exit();
                self.exited = true;
            }
            Msg::ToggleCapture(layer) => self.toggle_capture(layer),
            Msg::SetTrafficPolicy(mode) => self.set_traffic_policy(mode),
            Msg::SelectMember { group_id, member } => self.select_member(group_id, member),
            Msg::MemberSelected(result) => {
                self.policy_changed(result, Title::SelectFailed);
                self.load_group_members();
            }
            Msg::Test(of) => self.test(of),
            Msg::QueueTests(targets) => self.queue_tests(targets),
            Msg::Nodes(msg) => self.nodes(msg),
            Msg::Policies(msg) => self.policies(msg),
            Msg::Entry(msg) => self.entry(msg),
            Msg::Rules(msg) => self.rules(msg),
            Msg::Connections(msg) => self.connections(msg),
            Msg::Logs(msg) => self.logs(msg),
            Msg::Settings(msg) => self.settings(msg),
            Msg::Dns(msg) => self.dns(msg),
            Msg::Tun(msg) => self.tun(msg),
            Msg::Update(msg) => self.update(msg),
            Msg::Profiles(msg) => self.profiles(msg),
            // A dialog's cancel button, which is held while its write runs.
            Msg::CloseDialog => self.close_dialog(),
            Msg::DismissDialogError => {
                if let Some(dialog) = &mut self.state.dialog {
                    if matches!(dialog.phase, DialogPhase::Error(_)) {
                        dialog.phase = DialogPhase::Editing;
                    }
                }
            }
            Msg::Desktop(event) => self.desktop_event(event),
            Msg::Inventory { request, result } => self.inventory_loaded(request, result),
            Msg::PublicIp { request, result } => self.public_ip(request, *result),
            Msg::ProcessIdentities {
                queries,
                identities,
            } => self.process_identities(queries, identities),
            Msg::CaptureChanged(result) => self.capture_changed(result),
            Msg::CaptureRemembered(layers) => self.restore_capture(layers),
            Msg::CaptureRestored(result) => self.capture_restored(result),
            Msg::PolicyChanged(result) => {
                self.policy_changed(result, Title::ModeFailed);
            }
            Msg::ChangeSlow(id) => {
                if let Some(running) = self
                    .state
                    .change
                    .as_mut()
                    .filter(|running| running.id == id)
                {
                    running.slow = true;
                }
            }
            Msg::Measured { target, result } => self.measured(target, result),
            Msg::Tick(_)
            | Msg::WindowMinimized(_)
            | Msg::CaptureStatus(_)
            | Msg::ActiveProfile { .. }
            | Msg::GroupMembers { .. }
            | Msg::Editor(_) => unreachable!("handled in dispatch"),
        }
    }

    fn render(&mut self) {
        let render_main = std::mem::take(&mut self.main_dirty);
        let render_editor = std::mem::take(&mut self.editor_dirty);
        if !render_main && !render_editor {
            return;
        }
        if render_main {
            if let Some(main) = self.main.as_mut() {
                main.render(&mut self.backend, &mut self.ids, &self.state);
            }
            self.render_tray();
        }
        if render_editor {
            let Self {
                main,
                editor,
                backend,
                ids,
                state,
                profiles_fence,
                ..
            } = self;
            let view = state
                .editor
                .as_ref()
                .map(|open| crate::editor::view(open, state.text()));
            match (editor.as_mut(), view) {
                (None, Some((view, tree))) => {
                    let content = mount(tree, ids);
                    backend.open_editor(&view, &content);
                    *editor = Some(EditorWindow { view, content });
                }
                (Some(window), Some((view, tree))) => {
                    if view != window.view {
                        backend.update_editor(&view);
                        window.view = view;
                    }
                    let patches = reconcile(&mut window.content, tree, ids);
                    if !patches.is_empty() {
                        backend.patch(Surface::Editor, &patches);
                    }
                }
                (Some(_), None) => {
                    *editor = None;
                    backend.close_editor();
                    if main.is_none() {
                        profiles_fence.invalidate();
                        state.profiles = crate::state::Remote::Loading;
                    }
                }
                (None, None) => {}
            }
        }
    }

    /// The tray's menu, built again only when something it shows changed.
    fn render_tray(&mut self) {
        let key = tray::key_cached(&self.state, self.tray_cache.revision());
        if self.tray.as_ref() == Some(&key) {
            return;
        }
        self.backend
            .set_tray(&tray::view_cached(&self.state, &mut self.tray_cache));
        self.tray = Some(key);
    }

    fn open_main(&mut self) {
        let sources = Default::default();
        egrio_desktop::operations::telemetry::set_retain_finished_connections(
            &self.desktop.history,
            true,
        );
        self.hydrate_before_open();
        let views = view::views(&self.state);
        let content = mount(views.content, &mut self.ids);
        let drawer = mount(
            views.drawer.unwrap_or_else(view::unopened_drawer),
            &mut self.ids,
        );
        self.backend.open_main(&views.main, &content, &drawer);
        self.main = Some(MainWindow {
            _sources: sources,
            view: views.main,
            content,
            drawer,
            dialog: None,
            alert: None,
        });
        // An open dialog comes back with the next render.
        self.main_dirty = true;
        self.minimized = false;
        self.sync_ticker();
        self.dispatch(Msg::Tick(0));
        self.inventory_follows_profile();
        self.load_page();
        let _ = self.sync_egress();
    }

    fn sync_ticker(&self) {
        let active = self.main.is_some() && !self.minimized;
        let was_active = self.window_open.swap(active, Ordering::AcqRel);
        if active && !was_active {
            self.window_opened.notify_one();
        }
    }

    /// Saves the section and the policies page's entry when one of them
    /// changed.
    fn remember(&mut self) {
        let now = Remembered {
            section: self.state.section,
            policy_entry: self.state.policies.shown.clone(),
        };
        if now != self.remembered {
            remembered::save(now.clone());
            self.remembered = now;
        }
    }

    /// A quit that already began takes no second one.
    fn quit(&mut self) {
        let sender = self.sender.clone();
        egrio_desktop::exit::request_quit(&self.desktop.runtime, move || {
            sender.send(Msg::ExitReady)
        });
    }

    /// Gives back what only a shown page holds: the connection table's rows,
    /// and the table rows and log lines each page built for its last render.
    /// With the window closed or another page showing they would stay for as
    /// long as the app runs, megabytes of them for a full connection history
    /// or a long rule list; a page reads and builds them again when it shows.
    fn release_hidden_pages(&mut self) {
        let shown = self.main.as_ref().map(|_| self.state.section);
        if shown != Some(Section::Connections) {
            self.state.connections.release();
        }
        if shown != Some(Section::Activity) {
            self.state.activity.forget_rows();
        }
        if shown != Some(Section::Rules) {
            self.state.rules.forget_rows();
        }
        if shown != Some(Section::Logs) {
            self.state.logs.forget_lines();
        }
        if shown != Some(Section::Nodes) {
            self.state.nodes.forget_rows();
            // The page a node's edit dialog opens on is gone.
            self.node_options_fence.invalidate();
        }
        if shown != Some(Section::Policies) {
            self.state.policies.forget_rows();
        }
        if self.main.is_none() {
            self.state.activity.release();
            self.rules_fence.invalidate();
            self.state.rules.release();
            self.inventory_fence.invalidate();
            self.state.inventory.release();
            self.state.logs.release();
            self.on_window_closed_egress();
            if self.state.editor.is_none() {
                self.profiles_fence.invalidate();
                self.state.profiles = crate::state::Remote::Loading;
            }
        }
    }

    /// Everything the shown page reads when it appears.
    fn load_page(&mut self) {
        match self.state.section {
            Section::Activity => {
                self.inventory_follows_profile();
                self.load_network_settings();
                self.load_activity();
            }
            Section::Connections => {
                self.load_connections();
            }
            Section::Logs => {
                self.load_logs();
            }
            Section::Settings => self.load_settings(),
            Section::Profiles => self.load_profiles(),
            Section::Nodes | Section::Policies => self.inventory_follows_profile(),
            Section::Rules => self.load_rules_page(),
        }
    }

    /// What the shown page reads again every two seconds. Reports whether
    /// anything on the page changed synchronously.
    fn poll_page(&mut self) -> bool {
        match self.state.section {
            Section::Activity => self.load_activity(),
            Section::Connections => self.load_connections(),
            Section::Settings => {
                self.poll_settings();
                false
            }
            Section::Rules => self.poll_rules(),
            Section::Logs | Section::Nodes | Section::Policies | Section::Profiles => false,
        }
    }

    /// The tray and the app menu, in the interface's language.
    fn show_chrome(&mut self) {
        let text = self.state.text();
        self.render_tray();
        self.backend.set_menu(&MenuView {
            hide: text.menu_hide().into(),
            quit: text.menu_quit().into(),
            file: text.menu_file().into(),
            save: text.save().into(),
            revert: text.revert().into(),
            edit: text.menu_edit().into(),
            undo: text.menu_undo().into(),
            redo: text.menu_redo().into(),
            cut: text.menu_cut().into(),
            copy: text.menu_copy().into(),
            paste: text.menu_paste().into(),
            select_all: text.menu_select_all().into(),
            window: text.menu_window().into(),
            minimize: text.menu_minimize().into(),
            close: text.menu_close().into(),
        });
    }

    /// Shows the interface in `lang` from the next render on.
    fn set_lang(&mut self, lang: Lang) {
        if self.state.lang == lang {
            return;
        }
        self.state.lang = lang;
        self.main_dirty = true;
        self.editor_dirty = true;
        self.show_chrome();
    }

    /// Runs `work` on the desktop runtime and delivers its message.
    fn spawn(&self, work: impl Future<Output = Msg> + Send + 'static) {
        let sender = self.sender.clone();
        egrio_desktop::async_runtime::spawn(async move { sender.send(work.await) });
    }

    /// Starts `change`, which `work` makes; the other changes wait for it.
    /// Its controls show what it asks for at once, and the controls waiting
    /// for it dim only once it has run for [`SLOW_CHANGE`].
    fn begin_change(&mut self, change: Change, work: impl Future<Output = Msg> + Send + 'static) {
        let id = self.next_change_id();
        self.state.change = Some(Running {
            change,
            id,
            slow: false,
        });
        self.spawn(work);
        self.spawn(async move {
            tokio::time::sleep(SLOW_CHANGE).await;
            Msg::ChangeSlow(id)
        });
    }

    /// Runs blocking `work` (store reads) off the main thread.
    fn spawn_blocking(&self, work: impl FnOnce() -> Msg + Send + 'static) {
        let sender = self.sender.clone();
        egrio_desktop::async_runtime::spawn_blocking(move || sender.send(work()));
    }

    fn forward_events(&self) {
        let sender = self.sender.clone();
        let mut events = egrio_desktop::events::subscribe();
        egrio_desktop::async_runtime::spawn(async move {
            while let Some(event) = events.recv().await {
                sender.send(Msg::Desktop(event));
            }
        });
    }

    /// One timer for the main window: the chart and the logs read every
    /// second, the shown page every two, the state that events keep current
    /// every eight. Parks while the window is closed or minimized so tray-only
    /// idle never wakes a timer tick.
    fn start_ticker(&self) {
        let sender = self.sender.clone();
        let window_open = self.window_open.clone();
        let window_opened = self.window_opened.clone();
        egrio_desktop::async_runtime::spawn(async move {
            let period = Duration::from_secs(1);
            let mut interval =
                tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut tick: u64 = 0;
            loop {
                while !window_open.load(Ordering::Acquire) {
                    let notified = window_opened.notified();
                    if window_open.load(Ordering::Acquire) {
                        break;
                    }
                    notified.await;
                    interval.reset();
                }
                interval.tick().await;
                if !window_open.load(Ordering::Acquire) {
                    continue;
                }
                tick += 1;
                sender.send(Msg::Tick(tick));
            }
        });
    }

    pub(super) fn close_dialog(&mut self) {
        self.state.dialog = None;
    }

    fn next_change_id(&mut self) -> u64 {
        self.changes += 1;
        self.changes
    }

    fn begin_dialog_write(&mut self) -> u64 {
        let id = self.next_change_id();
        self.state
            .dialog
            .as_mut()
            .expect("a write starts from an open draft")
            .phase = DialogPhase::Saving(id);
        id
    }

    fn close_saved_dialog(&mut self, request: u64) -> Option<Dialog> {
        self.state
            .dialog
            .take_if(|dialog| dialog.phase == DialogPhase::Saving(request))
            .map(|dialog| dialog.form)
    }

    fn dialog_write_failed(
        &mut self,
        request: u64,
        source: Source,
        title: Title,
        detail: impl Into<Detail>,
    ) {
        let detail = detail.into();
        if let Some(dialog) = self
            .state
            .dialog
            .as_mut()
            .filter(|dialog| dialog.phase == DialogPhase::Saving(request))
        {
            dialog.show_error(title, detail);
        } else {
            self.note(Level::Error, source, title, Some(detail));
        }
    }

    fn note(&mut self, level: Level, source: Source, title: Title, detail: Option<Detail>) {
        self.state
            .messages
            .push(level, source, title, detail, format::now_unix());
        // The open panel shows it as it arrives; otherwise the capsule shows
        // it until it is read.
        if self.state.drawer_open {
            self.state.messages.mark_read();
        }
    }

    fn desktop_event(&mut self, event: DesktopEvent) {
        match event {
            DesktopEvent::RuleSetDownloadFailed { error } => {
                self.note(
                    Level::Error,
                    Source::Rules,
                    Title::RuleSetsFailed,
                    Some(error.into()),
                );
            }
            DesktopEvent::CaptureStartFailed { layers, error } => {
                self.capture_start_failed(layers, error);
            }
            DesktopEvent::GeoDataDownload(download) => {
                match download {
                    GeoDataDownload::Finished => {
                        self.note(Level::Info, Source::Geodata, Title::GeodataDownloaded, None);
                    }
                    GeoDataDownload::Failed(message) => self.note(
                        Level::Warning,
                        Source::Geodata,
                        Title::GeodataDownloadFailed,
                        Some(message.into()),
                    ),
                    GeoDataDownload::Started | GeoDataDownload::Stopped => {}
                }
                // The settings page says whether a download runs and when
                // the files were written.
                if self.main.is_some() && self.state.section == Section::Settings {
                    self.load_geodata();
                }
            }
            DesktopEvent::NativeStateChanged => {
                self.load_capture();
                self.load_core();
                self.load_active_profile();
                if self.main.is_some()
                    && matches!(self.state.section, Section::Settings | Section::Activity)
                {
                    self.load_network_settings();
                }
            }
            // A profile's groups may be other groups, with other members.
            DesktopEvent::ProfilesChanged => {
                self.load_active_profile();
                self.load_group_members();
                self.profiles_changed();
                self.editor_profiles_changed();
                self.rules_profiles_changed();
                if self.main.is_some()
                    && matches!(self.state.section, Section::Settings | Section::Activity)
                {
                    self.load_network_settings();
                }
            }
            DesktopEvent::GroupMembersChanged => {
                self.load_group_members();
            }
            DesktopEvent::TunSession(notice) => {
                // The interruption and the recovery say all in their titles;
                // a failed recovery carries the error that stopped it.
                let recovered = matches!(notice, TunSessionNotice::Recovered);
                let (level, title, detail) = match notice {
                    TunSessionNotice::Interrupted => (Level::Warning, Title::TunInterrupted, None),
                    TunSessionNotice::Recovered => (Level::Info, Title::TunRecovered, None),
                    TunSessionNotice::Failed(error) => {
                        (Level::Error, Title::TunRecoveryFailed, Some(error.into()))
                    }
                };
                self.note(level, Source::Tun, title, detail);
                if recovered {
                    self.note_tun_recovered();
                }
            }
            DesktopEvent::SystemProxyGuard(notice) => match notice {
                SystemProxyGuardNotice::Yielded(reason) => self.note(
                    Level::Warning,
                    Source::SystemProxy,
                    Title::GuardYielded,
                    Some(reason.into()),
                ),
                SystemProxyGuardNotice::Reasserted => self.note(
                    Level::Info,
                    Source::SystemProxy,
                    Title::GuardReasserted,
                    None,
                ),
            },
        }
    }
}

#[cfg(test)]
mod tests;
