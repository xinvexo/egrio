//! Platform-neutral startup and shutdown lifecycle driver around [`Ui`].
//!
//! While [`DesktopRuntime::recover`] runs asynchronously after launch, the
//! native event loop is already live (macOS `NSApplication`, GTK `Application`,
//! WinUI `DispatcherQueue`). [`HostDriver`] buffers a `Reopen` request until
//! [`Ui::start`] finishes, and routes an early `QuitRequested` straight into
//! clean Runtime teardown and [`Backend::exit`] without ever opening a window
//! or creating a tray icon.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use egrio_desktop::runtime::DesktopRuntime;
use egrio_ui::backend::{queue_event, Backend, TrayAction, UiEvent};
use egrio_ui::runtime::{Desktop, Ui};

type QuitFn = Box<dyn FnMut(&DesktopRuntime, Box<dyn FnOnce() + Send>)>;

enum Phase<B: Backend> {
    Starting {
        backend: B,
        desktop: Desktop,
        wake: Arc<dyn Fn() + Send + Sync>,
        reopen_requested: bool,
        quit_requested: bool,
        quit_ready: Arc<AtomicBool>,
    },
    Running(Ui<B>),
    Exited(B),
    Empty,
}

pub struct HostDriver<B: Backend> {
    phase: Phase<B>,
    quit: QuitFn,
}

impl<B: Backend> HostDriver<B> {
    pub fn new(backend: B, desktop: Desktop, wake: Arc<dyn Fn() + Send + Sync>) -> Self {
        Self::with_quit_fn(
            backend,
            desktop,
            wake,
            Box::new(|runtime, done| egrio_desktop::exit::request_quit(runtime, done)),
        )
    }

    fn with_quit_fn(
        backend: B,
        desktop: Desktop,
        wake: Arc<dyn Fn() + Send + Sync>,
        quit: QuitFn,
    ) -> Self {
        Self {
            phase: Phase::Starting {
                backend,
                desktop,
                wake,
                reopen_requested: false,
                quit_requested: false,
                quit_ready: Arc::new(AtomicBool::new(false)),
            },
            quit,
        }
    }

    // The Linux test control reads the interface through its own handle.
    #[cfg(all(feature = "test-control", not(target_os = "linux")))]
    pub fn ui(&self) -> Option<&Ui<B>> {
        match &self.phase {
            Phase::Running(ui) => Some(ui),
            _ => None,
        }
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn is_exited(&self) -> bool {
        match &self.phase {
            Phase::Running(ui) => ui.is_exited(),
            Phase::Exited(_) => true,
            Phase::Starting { .. } | Phase::Empty => false,
        }
    }

    /// Transitions from `Starting` to `Running` once `recover()` completes,
    /// returning `true` when [`Ui`] started, or `false` when an early quit
    /// superseded startup.
    pub fn finish_start(&mut self, recovery: Result<(), String>) -> bool {
        match std::mem::replace(&mut self.phase, Phase::Empty) {
            Phase::Starting {
                mut backend,
                desktop,
                wake,
                reopen_requested,
                quit_requested,
                quit_ready,
            } => {
                if quit_requested {
                    if quit_ready.load(Ordering::Acquire) {
                        backend.exit();
                        self.phase = Phase::Exited(backend);
                    } else {
                        self.phase = Phase::Starting {
                            backend,
                            desktop,
                            wake,
                            reopen_requested,
                            quit_requested,
                            quit_ready,
                        };
                    }
                    false
                } else {
                    let mut ui = Ui::new(backend, desktop, wake);
                    ui.start(recovery);
                    if reopen_requested {
                        ui.handle(UiEvent::Reopen);
                    }
                    self.phase = Phase::Running(ui);
                    true
                }
            }
            other => {
                self.phase = other;
                false
            }
        }
    }

    pub fn handle(&mut self, event: UiEvent) {
        match &mut self.phase {
            Phase::Starting {
                desktop,
                wake,
                reopen_requested,
                quit_requested,
                quit_ready,
                ..
            } => match event {
                UiEvent::Reopen | UiEvent::Tray(TrayAction::ShowMainWindow) => {
                    *reopen_requested = true;
                }
                UiEvent::QuitRequested | UiEvent::Tray(TrayAction::Quit) => {
                    if !*quit_requested {
                        *quit_requested = true;
                        let ready = quit_ready.clone();
                        let wake = wake.clone();
                        (self.quit)(
                            &desktop.runtime,
                            Box::new(move || {
                                ready.store(true, Ordering::Release);
                                wake();
                            }),
                        );
                    }
                }
                _ => {}
            },
            Phase::Running(ui) => ui.handle(event),
            Phase::Exited(_) | Phase::Empty => {}
        }
        self.finish_starting_quit();
    }

    pub fn drain(&mut self) {
        match &mut self.phase {
            Phase::Starting { .. } => self.finish_starting_quit(),
            Phase::Running(ui) => ui.drain(),
            Phase::Exited(_) | Phase::Empty => {}
        }
    }

    fn finish_starting_quit(&mut self) {
        let ready = matches!(
            &self.phase,
            Phase::Starting { quit_ready, .. } if quit_ready.load(Ordering::Acquire)
        );
        if ready {
            if let Phase::Starting { mut backend, .. } =
                std::mem::replace(&mut self.phase, Phase::Empty)
            {
                backend.exit();
                self.phase = Phase::Exited(backend);
            }
        }
    }
}

/// Cross-thread coalescing flag for waking the UI thread to drain the runtime
/// inbox at most once per pending burst.
pub struct WakeState {
    scheduled: AtomicBool,
}

impl WakeState {
    pub const fn new() -> Self {
        Self {
            scheduled: AtomicBool::new(false),
        }
    }

    /// Marks a drain as scheduled and invokes `dispatch_to_main` only on the
    /// `false -> true` transition.
    pub fn request(&self, dispatch_to_main: impl FnOnce()) {
        if !self.scheduled.swap(true, Ordering::AcqRel) {
            dispatch_to_main();
        }
    }

    /// Clears the scheduled flag at the start of a UI-thread inbox drain so
    /// concurrent background notifications schedule another wakeup.
    pub fn ack(&self) {
        self.scheduled.store(false, Ordering::Release);
    }
}

/// UI-thread state owning [`HostDriver`], the coalesced [`UiEvent`] queue, and
/// reentrancy tracking when a platform callback (such as `ShellExecuteW`, a
/// modal alert, or a synchronous activation signal) re-enters while [`HostDriver`]
/// is already mutably borrowed.
pub struct DriverSlot<B: Backend> {
    driver: RefCell<Option<HostDriver<B>>>,
    events: RefCell<VecDeque<UiEvent>>,
    events_scheduled: Cell<bool>,
    missed: Cell<bool>,
}

impl<B: Backend> DriverSlot<B> {
    pub const fn new() -> Self {
        Self {
            driver: RefCell::new(None),
            events: RefCell::new(VecDeque::new()),
            events_scheduled: Cell::new(false),
            missed: Cell::new(false),
        }
    }

    pub fn install(&self, driver: HostDriver<B>) {
        *self.driver.borrow_mut() = Some(driver);
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn clear_events(&self) {
        self.events.borrow_mut().clear();
    }

    /// Appends `event` to the UI queue (coalescing consecutive `Event::Changed`
    /// values on the same node) and schedules a UI-thread drain if none is pending.
    pub fn post(&self, event: UiEvent, schedule_on_ui: impl FnOnce()) {
        queue_event(&mut self.events.borrow_mut(), event);
        self.schedule_events(schedule_on_ui);
    }

    pub fn schedule_events(&self, schedule_on_ui: impl FnOnce()) {
        if !self.events_scheduled.replace(true) {
            schedule_on_ui();
        }
    }

    /// Runs `work` against the installed [`HostDriver`]. If the driver is
    /// currently borrowed on an outer stack frame, records `missed` so
    /// `replay_missed` reschedules work once the outer call returns. When
    /// `drop_on_exit` is set and the driver reaches `Exited`, drops the driver
    /// and invokes `on_exit` immediately (used on Windows before `DXamlCore`
    /// tears down).
    pub fn with_driver(
        &self,
        drop_on_exit: bool,
        work: impl FnOnce(&mut HostDriver<B>),
        on_exit: impl FnOnce(),
        replay_missed: impl FnOnce(),
    ) {
        let mut exited = false;
        let ran = match self.driver.try_borrow_mut() {
            Ok(mut slot) => {
                if let Some(active) = slot.as_mut() {
                    work(active);
                    if drop_on_exit && active.is_exited() {
                        *slot = None;
                        exited = true;
                    }
                }
                true
            }
            Err(_) => false,
        };
        if exited {
            self.events.borrow_mut().clear();
            on_exit();
            return;
        }
        if !ran {
            self.missed.set(true);
        } else if self.missed.replace(false) {
            replay_missed();
        }
    }

    /// Drains all queued [`UiEvent`]s on the UI thread. If the driver is busy
    /// below a nested loop, queued events remain intact for replay.
    pub fn drain_events(
        &self,
        drop_on_exit: bool,
        on_exit: impl FnOnce(),
        replay_missed: impl FnOnce(),
    ) {
        self.events_scheduled.set(false);
        self.with_driver(
            drop_on_exit,
            |driver| loop {
                let next = self.events.borrow_mut().pop_front();
                let Some(event) = next else {
                    break;
                };
                driver.handle(event);
                if drop_on_exit && driver.is_exited() {
                    break;
                }
            },
            on_exit,
            replay_missed,
        );
    }

    /// Acknowledges `wake` and drains the runtime inbox on the UI thread.
    pub fn drain_inbox(
        &self,
        wake: &WakeState,
        drop_on_exit: bool,
        on_exit: impl FnOnce(),
        replay_missed: impl FnOnce(),
    ) {
        wake.ack();
        self.with_driver(drop_on_exit, HostDriver::drain, on_exit, replay_missed);
    }

    /// Handles `event` synchronously when the driver is free, or queues it via
    /// [`Self::post`] when re-entered during an active borrow.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn handle_now_or_post(
        &self,
        event: UiEvent,
        schedule_on_ui: impl FnOnce(),
        replay_missed: impl FnOnce(),
    ) {
        let mut deferred = Some(event);
        self.with_driver(
            false,
            |driver| {
                if let Some(ev) = deferred.take() {
                    driver.handle(ev);
                }
            },
            || {},
            replay_missed,
        );
        if let Some(ev) = deferred {
            self.post(ev, schedule_on_ui);
        }
    }

    /// Completes `DesktopRuntime::recover` startup transition and starts the
    /// optional `test-control` listener once [`Ui`] is live.
    pub fn finish_start(
        &self,
        recovery: Result<(), String>,
        drop_on_exit: bool,
        on_exit: impl FnOnce(),
        replay_missed: impl FnOnce(),
        #[cfg(feature = "test-control")] start_test_control: impl FnOnce(std::path::PathBuf),
    ) {
        let mut started = false;
        self.with_driver(
            drop_on_exit,
            |driver| started = driver.finish_start(recovery),
            on_exit,
            replay_missed,
        );
        if started {
            #[cfg(feature = "test-control")]
            if let Ok(directory) = egrio_desktop::app_paths::app_data_dir() {
                start_test_control(directory);
            }
            log::info!("Egrio {} started", env!("CARGO_PKG_VERSION"));
        }
    }

    #[cfg(all(feature = "test-control", not(target_os = "linux")))]
    pub fn try_with_ui<R>(&self, work: impl FnOnce(&Ui<B>) -> R) -> Result<R, &'static str> {
        let driver = self
            .driver
            .try_borrow()
            .map_err(|_| "the interface is busy")?;
        let ui = driver
            .as_ref()
            .and_then(HostDriver::ui)
            .ok_or("the interface is not ready")?;
        Ok(work(ui))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    use egrio_ui::backend::{
        Appearance, EditorView, FileRequest, MainView, MenuView, Surface, TrayView,
    };
    use egrio_ui::reconcile::{Mounted, Patch};

    struct MockBackend {
        calls: Rc<RefCell<Vec<&'static str>>>,
    }

    impl MockBackend {
        fn record(&self, call: &'static str) {
            self.calls.borrow_mut().push(call);
        }
    }

    impl Backend for MockBackend {
        fn open_main(&mut self, _: &MainView, _: &Mounted, _: &Mounted) {
            self.record("open_main");
        }
        fn close_main(&mut self) {
            self.record("close_main");
        }
        fn update_main(&mut self, _: &MainView) {
            self.record("update_main");
        }
        fn patch(&mut self, _: Surface, _: &[Patch]) {
            self.record("patch");
        }
        fn open_dialog(&mut self, _: &Mounted) {
            self.record("open_dialog");
        }
        fn close_dialog(&mut self) {
            self.record("close_dialog");
        }
        fn open_alert(&mut self, _: &Mounted) {
            self.record("open_alert");
        }
        fn close_alert(&mut self) {
            self.record("close_alert");
        }
        fn choose_file(&mut self, _: &FileRequest) {
            self.record("choose_file");
        }
        fn open_editor(&mut self, _: &EditorView, _: &Mounted) {
            self.record("open_editor");
        }
        fn update_editor(&mut self, _: &EditorView) {
            self.record("update_editor");
        }
        fn close_editor(&mut self) {
            self.record("close_editor");
        }
        fn bring_editor_to_front(&mut self) {
            self.record("bring_editor_to_front");
        }
        fn set_tray(&mut self, _: &TrayView) {
            self.record("set_tray");
        }
        fn set_menu(&mut self, _: &MenuView) {
            self.record("set_menu");
        }
        fn set_appearance(&mut self, _: Appearance) {
            self.record("set_appearance");
        }
        fn open_installer(&mut self, _: &std::path::Path) -> Result<(), String> {
            Ok(())
        }
        fn open_url(&mut self, _: &str) -> Result<(), String> {
            Ok(())
        }
        fn copy_text(&mut self, _: &str) {
            self.record("copy_text");
        }
        fn settle(&mut self) {
            self.record("settle");
        }
        fn bring_to_front(&mut self) {
            self.record("bring_to_front");
        }
        fn exit(&mut self) {
            self.record("exit");
        }
    }

    fn test_desktop(name: &str) -> Desktop {
        let dir = std::env::temp_dir().join(format!("egrio-driver-{}-{name}", std::process::id()));
        let runtime = DesktopRuntime::with_checkpoint_directory(dir).expect("desktop runtime");
        Desktop {
            runtime,
            history: Arc::default(),
        }
    }

    #[test]
    fn normal_startup_transitions_to_running_and_forwards_events() {
        let calls = Rc::new(RefCell::new(Vec::new()));
        let backend = MockBackend {
            calls: calls.clone(),
        };
        let mut driver = HostDriver::with_quit_fn(
            backend,
            test_desktop("normal"),
            Arc::new(|| {}),
            Box::new(|_, done| done()),
        );
        assert!(driver.finish_start(Ok(())));
        assert!(calls.borrow().contains(&"set_tray"));

        calls.borrow_mut().clear();
        driver.handle(UiEvent::Reopen);
        assert!(
            calls.borrow().contains(&"open_main") || calls.borrow().contains(&"bring_to_front")
        );
    }

    #[test]
    fn reopen_during_starting_replays_once_running() {
        let calls = Rc::new(RefCell::new(Vec::new()));
        let backend = MockBackend {
            calls: calls.clone(),
        };
        let mut driver = HostDriver::with_quit_fn(
            backend,
            test_desktop("reopen"),
            Arc::new(|| {}),
            Box::new(|_, done| done()),
        );
        driver.handle(UiEvent::Reopen);
        assert!(
            calls.borrow().is_empty(),
            "nothing touches the backend before recovery finishes"
        );
        assert!(driver.finish_start(Ok(())));
        // Whether silent-start opened the window on start or not, the replayed
        // Reopen either opened the main window or brought it to the front.
        let recorded = calls.borrow().clone();
        assert!(
            recorded.contains(&"bring_to_front")
                || recorded.iter().filter(|&&c| c == "open_main").count() == 1,
            "replayed Reopen must show or focus the main window: {recorded:?}"
        );
    }

    #[test]
    fn quit_during_starting_skips_ui_start_and_exits_cleanly() {
        // Case 1: async teardown finishes after `recover()` completes.
        let calls = Rc::new(RefCell::new(Vec::new()));
        let pending_done: Rc<RefCell<Option<Box<dyn FnOnce() + Send>>>> =
            Rc::new(RefCell::new(None));
        let pending_slot = pending_done.clone();
        let woken = Arc::new(AtomicBool::new(false));
        let woken_flag = woken.clone();
        let mut driver = HostDriver::with_quit_fn(
            MockBackend {
                calls: calls.clone(),
            },
            test_desktop("quit-after-recover"),
            Arc::new(move || woken_flag.store(true, Ordering::Release)),
            Box::new(move |_, done| {
                *pending_slot.borrow_mut() = Some(done);
            }),
        );

        driver.handle(UiEvent::QuitRequested);
        driver.handle(UiEvent::QuitRequested);
        assert!(calls.borrow().is_empty());

        // Recovery finishes while teardown is still in flight: `ui.start` must be skipped.
        assert!(!driver.finish_start(Ok(())));
        assert!(
            calls.borrow().is_empty(),
            "must never open a window or create a tray after QuitRequested: {:?}",
            *calls.borrow()
        );

        // Teardown completes and wakes the main loop.
        pending_done.borrow_mut().take().expect("quit started")();
        assert!(woken.load(Ordering::Acquire));
        driver.drain();
        assert_eq!(*calls.borrow(), ["exit"]);

        // Post-exit events and drains do nothing.
        driver.handle(UiEvent::Reopen);
        driver.drain();
        assert_eq!(*calls.borrow(), ["exit"]);

        // Case 2: teardown completes before `finish_start` runs on the main queue.
        let calls2 = Rc::new(RefCell::new(Vec::new()));
        let mut driver2 = HostDriver::with_quit_fn(
            MockBackend {
                calls: calls2.clone(),
            },
            test_desktop("quit-before-recover"),
            Arc::new(|| {}),
            Box::new(|_, done| done()),
        );
        driver2.handle(UiEvent::QuitRequested);
        assert_eq!(*calls2.borrow(), ["exit"]);
        assert!(!driver2.finish_start(Ok(())));
        assert_eq!(*calls2.borrow(), ["exit"]);
    }

    #[test]
    fn slot_coalesces_wake_preserves_events_during_reentrant_borrow_and_drops_on_exit() {
        let wake = WakeState::new();
        let dispatches = Cell::new(0usize);
        wake.request(|| dispatches.set(dispatches.get() + 1));
        wake.request(|| dispatches.set(dispatches.get() + 1));
        assert_eq!(dispatches.get(), 1);
        wake.ack();
        wake.request(|| dispatches.set(dispatches.get() + 1));
        assert_eq!(dispatches.get(), 2);

        let calls = Rc::new(RefCell::new(Vec::new()));
        let slot = DriverSlot::new();
        slot.install(HostDriver::with_quit_fn(
            MockBackend {
                calls: calls.clone(),
            },
            test_desktop("slot-reentrant"),
            Arc::new(|| {}),
            Box::new(|_, done| done()),
        ));
        let scheduled = Cell::new(0usize);
        slot.post(UiEvent::Reopen, || scheduled.set(scheduled.get() + 1));
        slot.post(UiEvent::Reopen, || scheduled.set(scheduled.get() + 1));
        assert_eq!(scheduled.get(), 1);

        // Simulate a nested modal loop firing `drain_events` while `with_driver`
        // already holds the mutable borrow: the queued `Reopen` must stay in the
        // queue and trigger `replay_missed` once the outer frame finishes.
        let replayed = Cell::new(false);
        slot.with_driver(
            true,
            |_driver| {
                slot.drain_events(true, || {}, || {});
                assert_eq!(
                    slot.events.borrow().len(),
                    2,
                    "reentrant drain must not pop or drop queued events"
                );
            },
            || {},
            || replayed.set(true),
        );
        assert!(replayed.get());

        // Now drain the preserved events, then finish start and verify exit cleanup.
        slot.drain_events(true, || {}, || {});
        assert!(slot.events.borrow().is_empty());

        let exited_hook = Cell::new(false);
        slot.post(UiEvent::QuitRequested, || {});
        slot.drain_events(true, || exited_hook.set(true), || {});
        assert!(exited_hook.get());
        assert!(slot.driver.borrow().is_none());
    }

    #[test]
    fn synchronous_post_inside_drain_events_queues_and_drains_without_panicking() {
        struct ReentrantBackend {
            calls: Rc<RefCell<Vec<&'static str>>>,
            on_open_main: Option<Box<dyn FnMut()>>,
        }

        impl Backend for ReentrantBackend {
            fn open_main(&mut self, _: &MainView, _: &Mounted, _: &Mounted) {
                self.calls.borrow_mut().push("open_main");
                if let Some(cb) = self.on_open_main.as_mut() {
                    cb();
                }
            }
            fn close_main(&mut self) {
                self.calls.borrow_mut().push("close_main");
            }
            fn update_main(&mut self, _: &MainView) {}
            fn patch(&mut self, _: Surface, _: &[Patch]) {}
            fn open_dialog(&mut self, _: &Mounted) {}
            fn close_dialog(&mut self) {}
            fn open_alert(&mut self, _: &Mounted) {}
            fn close_alert(&mut self) {}
            fn choose_file(&mut self, _: &FileRequest) {}
            fn open_editor(&mut self, _: &EditorView, _: &Mounted) {}
            fn update_editor(&mut self, _: &EditorView) {}
            fn close_editor(&mut self) {}
            fn bring_editor_to_front(&mut self) {}
            fn set_tray(&mut self, _: &TrayView) {}
            fn set_menu(&mut self, _: &MenuView) {}
            fn set_appearance(&mut self, _: Appearance) {}
            fn open_installer(&mut self, _: &std::path::Path) -> Result<(), String> {
                Ok(())
            }
            fn open_url(&mut self, _: &str) -> Result<(), String> {
                Ok(())
            }
            fn copy_text(&mut self, _: &str) {}
            fn settle(&mut self) {}
            fn bring_to_front(&mut self) {}
            fn exit(&mut self) {}
        }

        let slot = Rc::new(DriverSlot::new());
        let calls = Rc::new(RefCell::new(Vec::new()));
        let slot_in_cb = slot.clone();
        let backend = ReentrantBackend {
            calls: calls.clone(),
            on_open_main: Some(Box::new(move || {
                slot_in_cb.post(UiEvent::Navigate(egrio_ui::state::Section::Activity), || {});
            })),
        };
        let mut driver = HostDriver::with_quit_fn(
            backend,
            test_desktop("sync-post-in-drain"),
            Arc::new(|| {}),
            Box::new(|_, done| done()),
        );
        assert!(driver.finish_start(Ok(())));
        // Close the window first so `ShowMainWindow` calls `open_main`, firing the
        // synchronous `slot.post(...)` callback inside `drain_events`.
        driver.handle(UiEvent::WindowClosed);
        calls.borrow_mut().clear();

        slot.install(driver);
        slot.post(UiEvent::Tray(TrayAction::ShowMainWindow), || {});
        slot.drain_events(false, || {}, || {});
        assert_eq!(*calls.borrow(), ["open_main"]);
        assert!(
            slot.events.borrow().is_empty(),
            "synchronously posted event must queue without RefCell panic and drain cleanly"
        );
    }
}
