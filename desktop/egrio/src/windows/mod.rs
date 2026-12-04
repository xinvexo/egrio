//! The Windows app: WinUI 3 realizes the interface `egrio-ui` describes. The
//! interface runtime lives on the UI thread; messages from the desktop
//! runtime, events from the native controls and work from other threads
//! each enqueue one drain on the thread's `DispatcherQueue`, so no native
//! callback runs inside a render. A call into the runtime can itself run a
//! nested message loop (`ShellExecuteW` waits in one while Windows asks to
//! elevate a setup program), in which queued drains find the runtime busy:
//! they wait until that call returns.

#[allow(
    clippy::all,
    dead_code,
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    unused_qualifications
)]
mod bindings;

mod app;
mod bootstrap;
mod chart;
mod code_completion;
mod code_gutter;
mod code_hover;
mod code_menu;
mod code_popup;
mod dialog;
mod editor;
mod floating;
mod hwnd;
mod images;
mod instance;
mod items;
mod keys;
mod log_view;
mod messages;
mod picker;
mod popover;
mod rich_edit;
mod routed_pointer;
mod surface;
mod table;
#[cfg(feature = "test-control")]
mod test_control;
mod text_editor;
mod tiles;
mod title_bar;
mod tray;
mod window;
mod window_state;
mod xaml;

use std::cell::RefCell;
use std::sync::{Arc, Mutex, OnceLock};

use windows_core::Interface;

use egrio_ui::backend::{
    Appearance, Backend, EditorView, FileRequest, MainView, MenuView, Surface, TrayView, UiEvent,
};
use egrio_ui::reconcile::{Mounted, Patch};
use egrio_ui::runtime::Desktop;

use crate::driver::{DriverSlot, HostDriver, WakeState};
use bindings::{
    CoInitializeEx, DispatcherQueue, DispatcherQueueHandler, DispatcherQueuePriority, IWindow2,
    COINIT_APARTMENTTHREADED,
};
use editor::EditorWindow;
use surface::check;
use tray::Tray;
use window::MainWindow;

thread_local! {
    static SLOT: DriverSlot<WindowsBackend> = const { DriverSlot::new() };
}

/// The UI thread's queue, which any thread may enqueue work on.
static QUEUE: OnceLock<DispatcherQueue> = OnceLock::new();
static WAKE: WakeState = WakeState::new();

/// Runs `work` on the UI thread after what it is doing; callable from any
/// thread.
fn on_main(work: impl FnOnce() + Send + 'static) {
    let work = Mutex::new(Some(work));
    enqueue(DispatcherQueueHandler::new(move || {
        if let Some(work) = work.lock().ok().and_then(|mut work| work.take()) {
            work();
        }
    }));
}

/// Runs `work` on the UI thread after what it is doing: a control's event
/// may arrive where the control cannot be changed, during layout or inside
/// another of its events. UI thread only.
fn later(work: impl FnOnce() + 'static) {
    let work = RefCell::new(Some(work));
    enqueue(DispatcherQueueHandler::new(move || {
        if let Some(work) = work.borrow_mut().take() {
            work();
        }
    }));
}

fn enqueue(handler: DispatcherQueueHandler) {
    let Some(queue) = QUEUE.get() else {
        log::warn!("work for the UI thread arrived before it was ready");
        return;
    };
    if !matches!(
        queue.TryEnqueueWithPriority(DispatcherQueuePriority::Normal, &handler),
        Ok(true)
    ) {
        log::warn!("the UI thread's queue refused work; the app is shutting down");
    }
}

/// Queues a native event for the runtime; it runs after the current call
/// stack. UI thread only.
pub fn post(event: UiEvent) {
    SLOT.with(|slot| slot.post(event, || on_main(drain_events)));
}

fn schedule_events() {
    SLOT.with(|slot| slot.schedule_events(|| on_main(drain_events)));
}

fn drain_events() {
    SLOT.with(|slot| slot.drain_events(true, clear_xaml_tls, replay_missed));
}

fn replay_missed() {
    wake();
    schedule_events();
}

/// Wakes the UI thread to read the runtime's inbox; callable from any thread.
fn wake() {
    WAKE.request(|| {
        on_main(|| {
            SLOT.with(|slot| slot.drain_inbox(&WAKE, true, clear_xaml_tls, replay_missed));
        });
    });
}

/// Releases thread-local WinUI XAML objects while `DXamlCore` is still alive
/// on the UI thread, preventing access violations during Rust TLS teardown
/// after `Application::Start` returns.
fn clear_xaml_tls() {
    #[cfg(feature = "test-control")]
    test_control::clear_tls();
    tray::clear_tls();
    table::clear_tls();
    images::clear_tls();
    xaml::clear_tls();
    app::clear_tls();
    SLOT.with(DriverSlot::clear_events);
}

pub struct WindowsBackend {
    window: Option<MainWindow>,
    /// The open editor window.
    editor: Option<EditorWindow>,
    tray: Option<Tray>,
    appearance: Appearance,
}

/// The installer's switch for updating the installed app: it only shows its
/// progress, then starts the app again (`desktop/egrio/windows/installer.nsi`).
const INSTALLER_UPDATE: &str = "/UPDATE";

/// Opens a file or a page with its default app, the shell's open verb
/// (`ShellExecuteW`, which answers above 32 when it did): a setup program
/// runs with `parameters`, a page opens in the browser.
fn shell_open(target: &std::ffi::OsStr, parameters: Option<&str>) -> Result<(), String> {
    let wide = windows_core::HSTRING::from(target);
    let parameters = parameters.map(windows_core::HSTRING::from);
    // SAFETY: null-terminated strings that outlive the call.
    let result = unsafe {
        bindings::ShellExecuteW(
            std::ptr::null_mut(),
            windows_core::w!("open"),
            windows_core::PCWSTR(wide.as_ptr()),
            parameters
                .as_ref()
                .map_or(windows_core::PCWSTR::null(), |parameters| {
                    windows_core::PCWSTR(parameters.as_ptr())
                }),
            windows_core::PCWSTR::null(),
            bindings::SW_SHOWNORMAL,
        )
    };
    if result as isize > 32 {
        Ok(())
    } else {
        Err(format!(
            "Windows could not open {} ({})",
            target.display(),
            result as isize
        ))
    }
}

impl Backend for WindowsBackend {
    fn open_main(&mut self, view: &MainView, content: &Mounted, drawer: &Mounted) {
        match MainWindow::open(view, content, drawer, self.appearance, post) {
            Ok(window) => self.window = Some(window),
            Err(error) => {
                log::error!("open the main window: {error}");
                // The interface must not go on thinking it has a window;
                // it hears of this one as it would of the user's close.
                post(UiEvent::WindowClosed);
            }
        }
    }

    fn close_main(&mut self) {
        if let Some(window) = self.window.take() {
            window.close();
        }
    }

    fn update_main(&mut self, view: &MainView) {
        if let Some(window) = self.window.as_mut() {
            check(window.update(view), "update the main window");
        }
    }

    fn patch(&mut self, surface: Surface, patches: &[Patch]) {
        if surface == Surface::Editor {
            if let Some(editor) = self.editor.as_mut() {
                editor.surface.apply(patches);
            }
            return;
        }
        if let Some(window) = self.window.as_mut() {
            match surface {
                Surface::Content => window.content.apply(patches),
                Surface::Drawer => window.drawer.apply(patches),
                Surface::Dialog => {
                    if let Some(dialog) = window.dialog.as_ref() {
                        dialog.apply(patches);
                    }
                }
                Surface::Alert => {
                    if let Some(alert) = window.alert.as_ref() {
                        alert.apply(patches);
                    }
                }
                Surface::Editor => {}
            }
        }
    }

    fn set_tray(&mut self, view: &TrayView) {
        match self.tray.as_ref() {
            Some(tray) => tray.update(view),
            None => match Tray::new(view, self.appearance, post) {
                Ok(tray) => self.tray = Some(tray),
                Err(error) => log::error!("add the notification area icon: {error}"),
            },
        }
    }

    fn open_dialog(&mut self, dialog: &Mounted) {
        if let Some(window) = self.window.as_mut() {
            check(
                window.open_dialog(dialog, self.appearance),
                "open the dialog",
            );
        }
    }

    fn close_dialog(&mut self) {
        if let Some(window) = self.window.as_mut() {
            window.close_dialog();
        }
    }

    fn open_alert(&mut self, alert: &Mounted) {
        if let Some(window) = self.window.as_mut() {
            check(window.open_alert(alert, self.appearance), "open the alert");
        }
    }

    fn close_alert(&mut self) {
        if let Some(window) = self.window.as_mut() {
            window.close_alert();
        }
    }

    fn choose_file(&mut self, request: &FileRequest) {
        let owner = self
            .window
            .as_ref()
            .map(MainWindow::window)
            .or(self.editor.as_ref().map(EditorWindow::window))
            .and_then(|window| window.cast::<IWindow2>().ok()?.AppWindow().ok()?.Id().ok());
        let asked = owner.map(|owner| picker::choose_file(owner, request));
        if !matches!(asked, Some(Ok(()))) {
            if let Some(Err(error)) = asked {
                log::warn!("open the file picker: {error}");
            }
            // Nothing to ask over: no file.
            post(UiEvent::FileChosen {
                purpose: request.purpose,
                path: None,
            });
        }
    }

    fn open_editor(&mut self, view: &EditorView, content: &Mounted) {
        if let Some(editor) = self.editor.take() {
            editor.close();
        }
        let over = self.window.as_ref().map(MainWindow::window);
        match EditorWindow::open(over, view, content, self.appearance, post) {
            Ok(editor) => self.editor = Some(editor),
            Err(error) => log::error!("open the editor window: {error}"),
        }
    }

    fn update_editor(&mut self, view: &EditorView) {
        if let Some(editor) = self.editor.as_ref() {
            check(editor.update(view), "update the editor window");
        }
    }

    fn close_editor(&mut self) {
        if let Some(editor) = self.editor.take() {
            editor.close();
        }
    }

    fn bring_editor_to_front(&mut self) {
        if let Some(editor) = self.editor.as_ref() {
            editor.bring_to_front();
        }
    }

    /// Windows apps have no app menu; the editor's commands are its buttons
    /// and Ctrl+S.
    fn set_menu(&mut self, _menu: &MenuView) {}

    fn open_installer(&mut self, path: &std::path::Path) -> Result<(), String> {
        shell_open(path.as_os_str(), Some(INSTALLER_UPDATE))
    }

    fn open_url(&mut self, url: &str) -> Result<(), String> {
        shell_open(std::ffi::OsStr::new(url), None)
    }

    fn copy_text(&mut self, text: &str) {
        check(rich_edit::copy_text(text), "copy text to clipboard");
    }

    fn set_appearance(&mut self, appearance: Appearance) {
        self.appearance = appearance;
        if let Some(window) = self.window.as_ref() {
            check(
                window.set_appearance(appearance),
                "set the main window's theme",
            );
        }
        if let Some(editor) = self.editor.as_ref() {
            check(editor.set_appearance(appearance), "set the editor's theme");
        }
        if let Some(tray) = self.tray.as_ref() {
            check(tray.set_appearance(appearance), "set the tray menu's theme");
        }
    }

    fn settle(&mut self) {
        if let Some(window) = self.window.as_ref() {
            window.settle();
        }
        if let Some(editor) = self.editor.as_ref() {
            editor.surface.settle();
        }
    }

    fn bring_to_front(&mut self) {
        if let Some(window) = self.window.as_ref() {
            check(window.bring_to_front(), "bring the main window forward");
        }
    }

    fn exit(&mut self) {
        if let Some(editor) = self.editor.take() {
            editor.close();
        }
        if let Some(mut window) = self.window.take() {
            window.close_dialog();
            window.close();
        }
        self.tray = None;
        clear_xaml_tls();
        if tray::session_ending() {
            // The cleanup is done; Windows ends the process with the session.
            log::info!("the session's end quit is done");
            std::process::exit(0);
        }
        app::exit();
    }
}

pub fn run() {
    if let Err(error) = bootstrap::initialize() {
        bootstrap::fail(&error);
    }
    // Before the UI thread's apartment: a second process waits here while
    // it hands its activation to the first.
    let _instance = instance::claim()
        .unwrap_or_else(|error| bootstrap::fail(&format!("app instancing: {error}")));
    // SAFETY: before any window; WinUI runs in a single-threaded apartment.
    unsafe {
        let _ = CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32);
    }
    let desktop = Desktop::launch().unwrap_or_else(|error| bootstrap::fail(&error));

    let result = app::run(move || {
        match DispatcherQueue::GetForCurrentThread() {
            Ok(queue) => {
                let _ = QUEUE.set(queue);
            }
            Err(error) => bootstrap::fail(&format!("the UI thread's queue: {error}")),
        }
        let backend = WindowsBackend {
            window: None,
            editor: None,
            tray: None,
            appearance: Appearance::System,
        };
        SLOT.with(|slot| {
            slot.install(HostDriver::new(backend, desktop.clone(), Arc::new(wake)));
        });
        egrio_desktop::async_runtime::spawn(async move {
            // What the previous session left changed in the OS is restored
            // before the interface reads a configuration.
            let recovery = desktop.runtime.recover().await;
            on_main(move || {
                SLOT.with(|slot| {
                    slot.finish_start(
                        recovery,
                        true,
                        clear_xaml_tls,
                        replay_missed,
                        #[cfg(feature = "test-control")]
                        test_control::start,
                    );
                });
            });
        });
    });
    if let Err(error) = result {
        bootstrap::fail(&format!("WinUI: {error}"));
    }
}
