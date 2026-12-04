//! The macOS app: AppKit realizes the interface `egrio-ui` describes. The
//! interface runtime lives on the main thread; messages from the desktop
//! runtime and events from the native controls each schedule one drain on
//! the main queue, so no native callback runs inside a render.

mod app;
mod button;
mod chart;
mod editor;
mod hover_help;
mod log_view;
mod messages;
mod panels;
mod popover;
mod style;
mod table;
mod target;
#[cfg(feature = "test-control")]
mod test_control;
pub(crate) mod text;
pub(crate) mod text_editor;
mod tiles;
mod tray;
mod widgets;
mod window;

use std::sync::Arc;

use dispatch2::DispatchQueue;
use objc2::MainThreadMarker;
use objc2_app_kit::{
    NSAlert, NSAppearance, NSAppearanceName, NSAppearanceNameAqua, NSAppearanceNameDarkAqua,
    NSApplication, NSApplicationActivationPolicy,
};
use objc2_foundation::NSString;

use egrio_desktop::runtime_owner::RuntimeOwnerError;
use egrio_ui::backend::{
    Appearance, Backend, EditorView, FileRequest, MainView, MenuView, Surface, TrayView, UiEvent,
};
use egrio_ui::reconcile::{Mounted, Patch};
use egrio_ui::runtime::Desktop;

use crate::driver::{DriverSlot, HostDriver, WakeState};
use editor::EditorWindow;
use tray::Tray;
use window::MainWindow;

thread_local! {
    static SLOT: DriverSlot<MacBackend> = const { DriverSlot::new() };
}

static WAKE: WakeState = WakeState::new();

fn schedule_events() {
    SLOT.with(|slot| {
        slot.schedule_events(|| {
            DispatchQueue::main().exec_async(drain_events);
        });
    });
}

fn drain_events() {
    SLOT.with(|slot| slot.drain_events(false, || {}, replay_missed));
}

fn replay_missed() {
    wake();
    schedule_events();
}

/// Queues a native event for the runtime; it runs after the current call stack.
pub fn post(event: UiEvent) {
    SLOT.with(|slot| {
        slot.post(event, || {
            DispatchQueue::main().exec_async(drain_events);
        });
    });
}

/// Wakes the main thread to read the runtime's inbox; callable from any thread.
fn wake() {
    WAKE.request(|| {
        DispatchQueue::main().exec_async(|| {
            SLOT.with(|slot| slot.drain_inbox(&WAKE, false, || {}, replay_missed));
        });
    });
}

#[cfg(feature = "test-control")]
fn with_ui(work: impl FnOnce(&egrio_ui::runtime::Ui<MacBackend>)) {
    let _ = SLOT.with(|slot| slot.try_with_ui(work));
}

pub struct MacBackend {
    mtm: MainThreadMarker,
    window: Option<MainWindow>,
    /// The open editor window.
    editor: Option<EditorWindow>,
    tray: Option<Tray>,
}

/// Opens a file or a page with its default app (`NSWorkspace openURL:`).
fn open(url: &objc2_foundation::NSURL) -> bool {
    objc2_app_kit::NSWorkspace::sharedWorkspace().openURL(url)
}

impl Backend for MacBackend {
    fn open_main(&mut self, view: &MainView, content: &Mounted, drawer: &Mounted) {
        self.window = Some(MainWindow::open(self.mtm, view, content, drawer, post));
        self.follow_windows(true);
    }

    fn close_main(&mut self) {
        if let Some(window) = self.window.take() {
            window.close();
        }
        self.follow_windows(false);
    }

    fn update_main(&mut self, view: &MainView) {
        if let Some(window) = self.window.as_mut() {
            window.update(view);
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
                    if let Some(dialog) = window.dialog.as_mut() {
                        dialog.apply(patches);
                    }
                }
                Surface::Alert => {
                    if let Some(alert) = window.alert.as_mut() {
                        alert.apply(patches);
                    }
                }
                Surface::Editor => {}
            }
        }
    }

    fn set_tray(&mut self, view: &TrayView) {
        match self.tray.as_mut() {
            Some(tray) => tray.update(self.mtm, view),
            None => self.tray = Some(Tray::new(self.mtm, view, post)),
        }
    }

    fn open_dialog(&mut self, dialog: &Mounted) {
        if let Some(window) = self.window.as_mut() {
            window.open_dialog(self.mtm, dialog, post);
        }
    }

    fn close_dialog(&mut self) {
        if let Some(window) = self.window.as_mut() {
            window.close_dialog();
        }
    }

    fn open_alert(&mut self, alert: &Mounted) {
        if let Some(window) = self.window.as_mut() {
            window.open_alert(self.mtm, alert, post);
        }
    }

    fn close_alert(&mut self) {
        if let Some(window) = self.window.as_mut() {
            window.close_alert();
        }
    }

    fn choose_file(&mut self, request: &FileRequest) {
        match self.window.as_ref() {
            Some(window) => panels::choose_file(self.mtm, window.sheet_parent(), request, post),
            // Nothing to ask over: no file.
            None => post(UiEvent::FileChosen {
                purpose: request.purpose,
                path: None,
            }),
        }
    }

    fn open_editor(&mut self, view: &EditorView, content: &Mounted) {
        if let Some(editor) = self.editor.take() {
            editor.close();
        }
        let over = self.window.as_ref().map(MainWindow::window);
        self.editor = Some(EditorWindow::open(self.mtm, over, view, content, post));
        self.follow_windows(true);
    }

    fn update_editor(&mut self, view: &EditorView) {
        if let Some(editor) = self.editor.as_ref() {
            editor.update(view);
        }
    }

    fn close_editor(&mut self) {
        if let Some(editor) = self.editor.take() {
            editor.close();
        }
        self.follow_windows(false);
    }

    fn bring_editor_to_front(&mut self) {
        if let Some(editor) = self.editor.as_ref() {
            editor.bring_to_front();
        }
    }

    fn set_menu(&mut self, menu: &MenuView) {
        app::install_menu(self.mtm, menu);
    }

    fn set_appearance(&mut self, appearance: Appearance) {
        let named = |name: &NSAppearanceName| NSAppearance::appearanceNamed(name);
        let appearance = match appearance {
            Appearance::System => None,
            Appearance::Light => named(unsafe { NSAppearanceNameAqua }),
            Appearance::Dark => named(unsafe { NSAppearanceNameDarkAqua }),
        };
        NSApplication::sharedApplication(self.mtm).setAppearance(appearance.as_deref());
    }

    fn open_installer(&mut self, path: &std::path::Path) -> Result<(), String> {
        let url =
            objc2_foundation::NSURL::fileURLWithPath(&NSString::from_str(&path.to_string_lossy()));
        open(&url)
            .then_some(())
            .ok_or_else(|| format!("macOS could not open {}", path.display()))
    }

    fn open_url(&mut self, url: &str) -> Result<(), String> {
        objc2_foundation::NSURL::URLWithString(&NSString::from_str(url))
            .filter(|url| open(url))
            .map(|_| ())
            .ok_or_else(|| format!("macOS could not open {url}"))
    }

    fn copy_text(&mut self, text: &str) {
        let board = objc2_app_kit::NSPasteboard::generalPasteboard();
        board.clearContents();
        board.setString_forType(&NSString::from_str(text), unsafe {
            objc2_app_kit::NSPasteboardTypeString
        });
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
        #[allow(deprecated)]
        NSApplication::sharedApplication(self.mtm).activateIgnoringOtherApps(true);
        if let Some(window) = self.window.as_ref() {
            window.bring_to_front();
        }
    }

    fn exit(&mut self) {
        // AppKit does not terminate while a sheet is attached to a window.
        if let Some(window) = self.window.as_mut() {
            window.close_dialog();
            panels::end_sheets(window.window());
        }
        app::finish_termination(self.mtm);
    }
}

impl MacBackend {
    /// In the Dock only while a window exists: the main window or the
    /// editor. A window that just opened brings the app forward.
    fn follow_windows(&self, opened: bool) {
        let app = NSApplication::sharedApplication(self.mtm);
        let policy = if self.window.is_some() || self.editor.is_some() {
            NSApplicationActivationPolicy::Regular
        } else {
            NSApplicationActivationPolicy::Accessory
        };
        app.setActivationPolicy(policy);
        if opened {
            #[allow(deprecated)]
            app.activateIgnoringOtherApps(true);
        }
    }
}

fn fail(mtm: MainThreadMarker, message: &str) -> ! {
    log::error!("desktop startup failed: {message}");
    let alert = NSAlert::new(mtm);
    alert.setMessageText(&NSString::from_str("Egrio"));
    alert.setInformativeText(&NSString::from_str(
        &egrio_ui::text::Text::current().startup_failed(message),
    ));
    alert.runModal();
    std::process::exit(1);
}

pub fn run() {
    let mtm = MainThreadMarker::new().expect("the app runs on the main thread");
    text::register_autofill_defaults();
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    let _delegate = app::AppDelegate::install(mtm, post);

    let _owner = match egrio_desktop::runtime_owner::acquire() {
        Ok(owner) => owner,
        // A launch LaunchServices routes to the running app never gets here;
        // another process of this user has nothing to do.
        Err(RuntimeOwnerError::Held(message)) => {
            log::info!("Egrio is running already, so this process ends: {message}");
            std::process::exit(0);
        }
        Err(error) => fail(mtm, &error.to_string()),
    };
    let desktop = Desktop::launch().unwrap_or_else(|error| fail(mtm, &error));
    let backend = MacBackend {
        mtm,
        window: None,
        editor: None,
        tray: None,
    };
    SLOT.with(|slot| {
        slot.install(HostDriver::new(backend, desktop.clone(), Arc::new(wake)));
    });
    egrio_desktop::async_runtime::spawn(async move {
        // What the previous session left changed in the OS is restored
        // before the interface reads a configuration.
        let recovery = desktop.runtime.recover().await;
        DispatchQueue::main().exec_async(move || {
            SLOT.with(|slot| {
                slot.finish_start(
                    recovery,
                    false,
                    || {},
                    replay_missed,
                    #[cfg(feature = "test-control")]
                    test_control::start,
                );
            });
        });
    });

    app.run();
}
