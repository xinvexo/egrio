//! The editor window: a window of its own under a header bar, which holds
//! all there is around the text: the profile's name as its title, marked
//! with `•` while the text has unsaved changes, and at its end, beside the
//! window buttons, the window's commands, of which Ctrl+S presses Save. The
//! text takes the rest of the window. Closing asks the interface (the close
//! request is refused), which closes the window in its render. Wayland
//! leaves a new window's place to the compositor, so it opens where GNOME
//! puts it, at the size it had last.

use std::cell::Cell;
use std::rc::Rc;

use adw::prelude::*;
use gtk::glib;

use egrio_ui::backend::{EditorAction, EditorCommand, EditorView, UiEvent};
use egrio_ui::reconcile::Mounted;

use super::widgets::{Post, Surface};
use super::window_state::{self, WindowSize};

/// The window's first size, in logical pixels.
const DEFAULT_SIZE: (i32, i32) = (820, 640);
/// The distance between the commands.
const COMMAND_SPACING: i32 = 4;

pub struct EditorWindow {
    window: adw::ApplicationWindow,
    title: adw::WindowTitle,
    /// The commands' buttons, in the view's order.
    commands: Vec<gtk::Button>,
    pub surface: Surface,
    /// Set while the interface closes the window, which then may close.
    closing: Rc<Cell<bool>>,
}

fn command_button(command: &EditorCommand, post: Post) -> gtk::Button {
    let button = gtk::Button::new();
    // A click leaves the keyboard with the text the command is for
    // (`gtk_widget_set_focus_on_click`).
    button.set_focus_on_click(false);
    button.add_css_class("flat");
    style_command(&button, command);
    let action = command.action;
    button.connect_clicked(move |_| post(UiEvent::Editor(action)));
    button
}

fn style_command(button: &gtk::Button, command: &EditorCommand) {
    button.set_label(&command.label);
    button.set_sensitive(command.enabled);
}

fn title(view: &EditorView) -> String {
    if view.edited {
        format!("• {}", view.title)
    } else {
        view.title.clone()
    }
}

fn remember_size(window: &adw::ApplicationWindow) {
    let (width, height) = window.default_size();
    window_state::save_editor(WindowSize {
        width,
        height,
        maximized: false,
    });
}

impl EditorWindow {
    pub fn open(app: &adw::Application, view: &EditorView, content: &Mounted, post: Post) -> Self {
        let window = adw::ApplicationWindow::new(app);
        window.set_widget_name("egrio-editor");
        window.set_title(Some(&title(view)));
        let size = window_state::editor().unwrap_or(WindowSize {
            width: DEFAULT_SIZE.0,
            height: DEFAULT_SIZE.1,
            maximized: false,
        });
        window.set_default_size(size.width, size.height);
        window.set_size_request(480, 320);

        let heading = adw::WindowTitle::new(&title(view), "");
        let header = adw::HeaderBar::new();
        header.set_title_widget(Some(&heading));
        let row = gtk::Box::new(gtk::Orientation::Horizontal, COMMAND_SPACING);
        row.set_valign(gtk::Align::Center);
        row.add_css_class("egrio-title-controls");
        let commands: Vec<gtk::Button> = view
            .commands
            .iter()
            .map(|command| command_button(command, post))
            .collect();
        for button in &commands {
            row.append(button);
        }
        header.pack_end(&row);

        let shortcuts = gtk::ShortcutController::new();
        shortcuts.set_scope(gtk::ShortcutScope::Managed);
        shortcuts.add_shortcut(gtk::Shortcut::new(
            gtk::ShortcutTrigger::parse_string("<Control>s"),
            Some(gtk::CallbackAction::new(move |_, _| {
                post(UiEvent::Editor(EditorAction::Save));
                glib::Propagation::Stop
            })),
        ));
        window.add_controller(shortcuts);

        let host = gtk::Box::new(gtk::Orientation::Vertical, 0);
        let mut surface = Surface::new(host.clone(), post);
        surface.set_root(content);
        let body = adw::ToolbarView::new();
        body.add_top_bar(&header);
        body.set_content(Some(&host));
        window.set_content(Some(&body));

        let closing = Rc::new(Cell::new(false));
        {
            let closing = closing.clone();
            window.connect_close_request(move |window| {
                if closing.get() {
                    remember_size(window);
                    return glib::Propagation::Proceed;
                }
                post(UiEvent::Editor(EditorAction::Close));
                glib::Propagation::Stop
            });
        }
        window.present();
        Self {
            window,
            title: heading,
            commands,
            surface,
            closing,
        }
    }

    pub fn update(&self, view: &EditorView) {
        let title = title(view);
        self.window.set_title(Some(&title));
        self.title.set_title(&title);
        for (button, command) in self.commands.iter().zip(&view.commands) {
            style_command(button, command);
        }
    }

    pub fn present(&self, token: Option<&str>) {
        if let Some(token) = token {
            self.window.set_startup_id(token);
        }
        self.window.present();
    }

    pub fn window(&self) -> &adw::ApplicationWindow {
        &self.window
    }

    /// Saves the window's size for the next editor, as closing it does.
    pub fn remember(&self) {
        remember_size(&self.window);
    }

    pub fn close(self) {
        self.closing.set(true);
        self.window.close();
    }
}
