//! The editor window: a window of its own, as large as it was last time
//! (`window_state.rs`), centered over the main window when that is open and
//! on the screen otherwise, and kept within the display's work area. Its
//! title bar is the main window's (`title_bar.rs`): the app's icon, the
//! profile's name, marked with `*` while the text has unsaved changes as
//! Windows editors do, and before the caption buttons the window's commands,
//! of which Ctrl+S presses Save. All of the window under the title bar is
//! the text, on one surface from edge to edge. Closing asks the interface
//! (`AppWindow.Closing`, cancelled), which closes the window in its render.

use windows_core::{EventRevoker, Interface, Result};

use egrio_ui::backend::{Appearance, EditorAction, EditorCommand, EditorView, UiEvent};
use egrio_ui::reconcile::Mounted;

use super::bindings::{
    Border, Button, ColumnDefinition, DisplayArea, DisplayAreaFallback, ElementTheme,
    FrameworkElement, Grid, IButtonBase, IContentControl, IControl, IPanel, IUIElement, IWindow2,
    KeyboardAccelerator, Orientation, PointInt32, RowDefinition, SizeInt32, StackPanel, Thickness,
    TitleBarTheme, UIElement, VerticalAlignment, VirtualKey, VirtualKeyModifiers, Window,
};
use super::surface::{check, Post, Surface};
use super::title_bar::{self, Brand, Regions};
use super::window_state;
use super::xaml::{self, Element};

/// The window's first size and the least it takes, in device-independent
/// pixels.
const SIZE: (f64, f64) = (820.0, 640.0);
const MIN_SIZE: (f64, f64) = (480.0, 320.0);

pub struct EditorWindow {
    window: Window,
    root: Grid,
    _regions: Regions,
    _minimum: super::hwnd::MinimumSize,
    brand: Brand,
    /// The commands' buttons, in the view's order.
    commands: Vec<Button>,
    pub surface: Surface,
    _events: Vec<EventRevoker>,
}

fn command_button(command: &EditorCommand, post: Post) -> Result<(Button, EventRevoker)> {
    let button = title_bar::text_button()?;
    // A click leaves the keyboard with the text the command is for.
    button.fe().SetAllowFocusOnInteraction(false)?;
    style_command(&button, command)?;
    if command.action == EditorAction::Save {
        let accelerator = KeyboardAccelerator::new()?;
        accelerator.SetKey(VirtualKey::S)?;
        accelerator.SetModifiers(VirtualKeyModifiers::Control)?;
        button
            .cast::<IUIElement>()?
            .KeyboardAccelerators()?
            .Append(&accelerator)?;
    }
    let action = command.action;
    let click = button
        .cast::<IButtonBase>()?
        .Click(move |_, _| post(UiEvent::Editor(action)))?;
    Ok((button, click))
}

fn style_command(button: &Button, command: &EditorCommand) -> Result<()> {
    button
        .cast::<IContentControl>()?
        .SetContent(&xaml::boxed(&command.label)?)?;
    button.cast::<IControl>()?.SetIsEnabled(command.enabled)
}

fn title(view: &EditorView) -> String {
    if view.edited {
        format!("*{}", view.title)
    } else {
        view.title.clone()
    }
}

impl EditorWindow {
    pub fn open(
        over: Option<&Window>,
        view: &EditorView,
        content: &Mounted,
        appearance: Appearance,
        post: Post,
    ) -> Result<Self> {
        let window = Window::new()?;
        window.SetTitle(&title(view))?;
        title_bar::extend(&window)?;

        let root = Grid::new()?;
        for length in [xaml::pixels(title_bar::HEIGHT), xaml::star()] {
            let row = RowDefinition::new()?;
            row.SetHeight(length)?;
            root.RowDefinitions()?.Append(&row)?;
        }
        // The title bar's row: the icon and the title, which takes what the
        // commands leave, the commands, and a column under the caption
        // buttons.
        let header = Grid::new()?;
        let mut columns = Vec::new();
        for length in [xaml::star(), xaml::auto(), xaml::pixels(0.0)] {
            let column = ColumnDefinition::new()?;
            column.SetWidth(length)?;
            header.ColumnDefinitions()?.Append(&column)?;
            columns.push(column);
        }
        let caption = columns.pop().expect("the caption buttons' column");
        let brand = Brand::new(super::hwnd::scale(over.unwrap_or(&window))?, &title(view))?;
        let row = StackPanel::new()?;
        row.SetOrientation(Orientation::Horizontal)?;
        row.SetSpacing(title_bar::BUTTON_SPACING)?;
        row.fe().SetVerticalAlignment(VerticalAlignment::Center)?;
        row.fe().SetMargin(Thickness {
            left: 0.0,
            top: 0.0,
            right: title_bar::BUTTON_SPACING,
            bottom: 0.0,
        })?;
        Grid::SetColumn(&row, 1)?;
        let mut commands = Vec::new();
        let mut events = Vec::new();
        for command in &view.commands {
            let (button, click) = command_button(command, post)?;
            row.panel()
                .Children()?
                .Append(&button.cast::<UIElement>()?)?;
            commands.push(button);
            events.push(click);
        }
        let header_children = header.cast::<IPanel>()?.Children()?;
        header_children.Append(&brand.element()?.cast::<UIElement>()?)?;
        header_children.Append(&row.cast::<UIElement>()?)?;
        root.cast::<IPanel>()?
            .Children()?
            .Append(&header.cast::<UIElement>()?)?;

        // The text's surface, with a line where it meets the title bar: the
        // content layer's color ("Mica", app layering) as a solid one. WinUI
        // draws the caret by inverting what the app drew under it
        // (`ElementCompositeMode::DestInvert`), which the window's material
        // is no part of, and the translucent layer's half white inverts to
        // itself.
        let host: Border = xaml::load(
            "Border",
            "Background='{ThemeResource SolidBackgroundFillColorTertiaryBrush}' \
             BorderBrush='{ThemeResource CardStrokeColorDefaultBrush}' BorderThickness='0,1,0,0'",
            "",
        )?;
        Grid::SetRow(&host, 1)?;
        root.cast::<IPanel>()?
            .Children()?
            .Append(&host.cast::<UIElement>()?)?;
        window.SetContent(&root)?;
        let regions = Regions::track(
            &window,
            &header,
            &caption,
            &brand.icon()?,
            &[row.cast::<FrameworkElement>()?],
        )?;
        events.push(brand.follow(&window)?);
        let mut surface = Surface::new(host, post);
        surface.set_root(content);

        let app_window = window.cast::<IWindow2>()?.AppWindow()?;
        events.push(app_window.Closing(move |_, args| {
            if let Ok(args) = args.ok() {
                check(args.SetCancel(true), "keep the editor open");
            }
            post(UiEvent::Editor(EditorAction::Close));
        })?);
        let maximized = place(&window, over)?;
        let minimum = super::hwnd::MinimumSize::track(&window, &root, MIN_SIZE)?;
        super::hwnd::set_icon(&window);

        let this = Self {
            window,
            root,
            _regions: regions,
            _minimum: minimum,
            brand,
            commands,
            surface,
            _events: events,
        };
        this.set_appearance(appearance)?;
        xaml::backdrop(&this.window)?;
        this.window.Activate()?;
        if maximized {
            check(
                app_window
                    .Presenter()
                    .and_then(|presenter| presenter.cast::<super::bindings::IOverlappedPresenter>())
                    .and_then(|presenter| presenter.Maximize()),
                "maximize the editor again",
            );
        }
        Ok(this)
    }

    pub fn update(&self, view: &EditorView) -> Result<()> {
        let title = title(view);
        self.window.SetTitle(&title)?;
        self.brand.set_name(&title)?;
        for (button, command) in self.commands.iter().zip(&view.commands) {
            style_command(button, command)?;
        }
        Ok(())
    }

    pub fn set_appearance(&self, appearance: Appearance) -> Result<()> {
        let (theme, bar) = match appearance {
            Appearance::System => (ElementTheme::Default, TitleBarTheme::UseDefaultAppMode),
            Appearance::Light => (ElementTheme::Light, TitleBarTheme::Light),
            Appearance::Dark => (ElementTheme::Dark, TitleBarTheme::Dark),
        };
        self.root.fe().SetRequestedTheme(theme)?;
        self.window
            .cast::<IWindow2>()?
            .AppWindow()?
            .TitleBar()?
            .cast::<super::bindings::IAppWindowTitleBar3>()?
            .SetPreferredTheme(bar)
    }

    /// Saves the window's size, for the next time it opens.
    pub fn remember_place(&self) {
        window_state::remember_editor(&self.window);
    }

    pub fn bring_to_front(&self) {
        check(
            super::hwnd::restore_and_focus(&self.window),
            "bring the editor forward",
        );
    }

    pub fn window(&self) -> &Window {
        &self.window
    }

    pub fn close(self) {
        self.remember_place();
        check(title_bar::close(&self.window), "close the editor");
    }
}

/// Sizes the window as it was last time, or at its first size, keeps it
/// from getting smaller than it can be used at, and centers it over `over`,
/// or on the screen, within the display's work area.
fn place(window: &Window, over: Option<&Window>) -> Result<bool> {
    let app_window = window.cast::<IWindow2>()?.AppWindow()?;
    let scale = super::hwnd::scale(over.unwrap_or(window))?;
    let fallback = if over.is_some() {
        DisplayAreaFallback::Nearest
    } else {
        DisplayAreaFallback::Primary
    };
    let area = DisplayArea::GetFromWindowId(
        match over {
            Some(over) => over.cast::<IWindow2>()?.AppWindow()?.Id()?,
            None => app_window.Id()?,
        },
        fallback,
    )?
    .WorkArea()?;
    let saved = window_state::saved_editor();
    let logical = saved.map_or(SIZE, |saved| {
        (
            f64::from(saved.width).max(MIN_SIZE.0),
            f64::from(saved.height).max(MIN_SIZE.1),
        )
    });
    let wanted = (
        (logical.0 * scale).round() as i32,
        (logical.1 * scale).round() as i32,
    );
    let size = SizeInt32 {
        width: wanted.0.min(area.width),
        height: wanted.1.min(area.height),
    };
    app_window.Resize(size)?;
    let (left, top, width, height) = match over {
        Some(over) => {
            let main = over.cast::<IWindow2>()?.AppWindow()?;
            let (position, size) = (main.Position()?, main.Size()?);
            (position.x, position.y, size.width, size.height)
        }
        None => (area.x, area.y, area.width, area.height),
    };
    let x = (left + (width - size.width) / 2).clamp(area.x, area.x + area.width - size.width);
    let y = (top + (height - size.height) / 2).clamp(area.y, area.y + area.height - size.height);
    app_window.Move(PointInt32 { x, y })?;
    Ok(saved.is_some_and(|saved| saved.maximized))
}
