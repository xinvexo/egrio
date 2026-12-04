//! The main window's shell: a WinUI window whose content runs up under the
//! title bar ("Title bar customization"). The title bar's row carries the
//! app's icon and name over the sidebar, and over the page the message
//! capsule (`messages.rs`), in line with the page, and the toolbar (the
//! capture switches and the traffic mode), the capsule and the toolbar as
//! the window's interactive title bar content (`title_bar.rs`); there is no
//! page title, the sidebar's selection names the page. Under it a navigation
//! view has the sections down its side and the page beside them. The message
//! panel is the capsule's surface grown out of it over the page, as wide as
//! the open capsule and as tall as its messages, without moving the page; a
//! click in the sidebar or the page closes it and still acts on what it
//! lands on, and Esc closes it unless a text field takes the key. While the
//! window is inactive, the title bar's icon and name fade as the system's do
//! ("Windows app title bar").

use std::cell::Cell;
use std::rc::Rc;

use windows_core::{EventRevoker, IInspectable, Interface, Result};

use egrio_ui::backend::{
    Appearance, CaptureToggle, MainView, NavItem, PolicyControl, ToggleState, ToolbarAction,
    UiEvent, DRAWER_HEIGHT, PAGE_MIN_WIDTH,
};
use egrio_ui::node::{TextStyle, Tone};
use egrio_ui::reconcile::Mounted;
use egrio_ui::state::Section;

use super::bindings::{
    AutomationProperties, Border, Button, ColumnDefinition, ElementTheme, FlyoutPlacementMode,
    FocusManager, FocusState, FontIcon, FrameworkElement, Grid, HorizontalAlignment, IButtonBase,
    IContentControl, IControl, IFlyoutBase, IMenuFlyoutItem, IPanel, IToggleButton, IUIElement,
    IWindow2, MenuFlyout, NavigationView, NavigationViewBackButtonVisible, NavigationViewItem,
    NavigationViewPaneDisplayMode, Orientation, RadioMenuFlyoutItem, RowDefinition, StackPanel,
    TextBlock, ThemeShadow, Thickness, TitleBarTheme, ToggleButton, ToolTipService, UIElement,
    VerticalAlignment, VirtualKey, Window,
};
use super::dialog::{Alert, Dialog};
use super::messages::{self, Capsule};
use super::surface::{check, label, Post, Surface};
use super::title_bar::{self, Brand, Regions};
use super::window_state;
use super::xaml::{self, Element};

/// The window's first size and the least it takes, in device-independent
/// pixels: the page's least width beside the sidebar.
const DEFAULT_SIZE: (f64, f64) = (1120.0, 720.0);
const MIN_HEIGHT: f64 = 640.0;
/// The sidebar's one width; the page takes the rest of the window.
const SIDEBAR_WIDTH: f64 = 180.0;
/// The distance between the title bar's row and the messages under it, and
/// the panel's inner margin elsewhere.
const DRAWER_GAP: f64 = 4.0;
const DRAWER_INSET: f64 = 16.0;
/// The page's distance from its pane's edges (and the open message panel's
/// bottom margin), which the message capsule keeps from the sidebar too,
/// matching macOS and Linux.
const PAGE_INSET: f64 = 10.0;
/// The window's name, which the taskbar and the task switcher show.
const APP_NAME: &str = "Egrio";

struct Toggle {
    button: ToggleButton,
    dot: FontIcon,
    label: TextBlock,
}

struct Toolbar {
    system_proxy: Option<Toggle>,
    tun: Toggle,
    policy: Button,
    modes: Vec<RadioMenuFlyoutItem>,
}

pub struct MainWindow {
    window: Window,
    root: Grid,
    _regions: Regions,
    _minimum: super::hwnd::MinimumSize,
    _page_press: super::routed_pointer::Listener,
    nav: NavigationView,
    nav_items: Vec<(Section, NavigationViewItem)>,
    /// The message panel's surface, which is the capsule's, and the host of
    /// its messages over it.
    panel_surface: Border,
    panel_host: Border,
    drawer_growth: Rc<Growth>,
    drawer_open: Rc<Cell<bool>>,
    capsule: Rc<Capsule>,
    toolbar: Toolbar,
    quiet: Rc<Cell<bool>>,
    /// Set as the window closes.
    closed: Rc<Cell<bool>>,
    pub content: Surface,
    pub drawer: Surface,
    /// The open dialog, over the window.
    pub dialog: Option<Dialog>,
    /// The modal error box stacked over `dialog`.
    pub alert: Option<Alert>,
    view: MainView,
    post: Post,
    _events: Vec<EventRevoker>,
}

fn toggle(post: Post, action: ToolbarAction) -> Result<(Toggle, EventRevoker)> {
    // The dot shows capture state. Both toggle states use the mode
    // button's subtle fills for pointer and keyboard interaction.
    let button: ToggleButton = xaml::load(
        "ToggleButton",
        "Background='Transparent' BorderThickness='0'",
        "<ToggleButton.Resources>
            <SolidColorBrush x:Key='ToggleButtonBackgroundChecked' Color='Transparent'/>
            <SolidColorBrush x:Key='ToggleButtonBackgroundDisabled' Color='Transparent'/>
            <SolidColorBrush x:Key='ToggleButtonBackgroundCheckedDisabled' Color='Transparent'/>
            <SolidColorBrush x:Key='ToggleButtonBackgroundPointerOver' Color='{ThemeResource SubtleFillColorSecondary}'/>
            <SolidColorBrush x:Key='ToggleButtonBackgroundCheckedPointerOver' Color='{ThemeResource SubtleFillColorSecondary}'/>
            <SolidColorBrush x:Key='ToggleButtonBackgroundPressed' Color='{ThemeResource SubtleFillColorTertiary}'/>
            <SolidColorBrush x:Key='ToggleButtonBackgroundCheckedPressed' Color='{ThemeResource SubtleFillColorTertiary}'/>
         </ToggleButton.Resources>",
    )?;
    title_bar::size_button(&button)?;
    let content = StackPanel::new()?;
    content.SetOrientation(Orientation::Horizontal)?;
    content.SetSpacing(6.0)?;
    let dot = FontIcon::new()?;
    let label = label("", TextStyle::Caption, Tone::Default)?;
    content
        .panel()
        .Children()?
        .Append(&dot.cast::<UIElement>()?)?;
    content
        .panel()
        .Children()?
        .Append(&label.cast::<UIElement>()?)?;
    button.cast::<IContentControl>()?.SetContent(&content)?;
    let click = button
        .cast::<IButtonBase>()?
        .Click(move |_, _| post(UiEvent::Toolbar(action.clone())))?;
    Ok((Toggle { button, dot, label }, click))
}

fn style_toggle(toggle: &Toggle, view: &CaptureToggle) -> Result<()> {
    toggle.label.SetText(&view.label)?;
    let brush = match (view.state, view.on) {
        (ToggleState::Pending | ToggleState::Warning, _) => xaml::tone_brush(Tone::Warning),
        (ToggleState::Idle, true) => "CaptureActiveBrush",
        (ToggleState::Idle, false) => "ControlStrongStrokeColorDisabledBrush",
    };
    toggle.dot.fe().SetStyle(&xaml::style(
        "FontIcon",
        None,
        &[("FontSize", "8".into()), ("Foreground", xaml::theme(brush))],
    )?)?;
    // CircleFill.
    toggle.dot.SetGlyph("\u{EA3B}")?;
    toggle
        .button
        .cast::<IToggleButton>()?
        .SetIsChecked(Some(view.on))?;
    toggle
        .button
        .cast::<IControl>()?
        .SetIsEnabled(view.enabled)?;
    AutomationProperties::SetName(&toggle.button, &view.label)?;
    set_tooltip(&toggle.button, view.tooltip.as_deref())
}

fn set_tooltip(element: &impl Interface, tooltip: Option<&str>) -> Result<()> {
    match tooltip {
        Some(text) => ToolTipService::SetToolTip(&xaml::as_element(element)?, &xaml::boxed(text)?),
        None => ToolTipService::SetToolTip(&xaml::as_element(element)?, None::<&IInspectable>),
    }
}

impl Toolbar {
    fn new(view: &MainView, post: Post) -> Result<(Self, StackPanel, Vec<EventRevoker>)> {
        let panel = StackPanel::new()?;
        panel.SetOrientation(Orientation::Horizontal)?;
        panel.SetSpacing(title_bar::BUTTON_SPACING)?;
        panel.fe().SetVerticalAlignment(VerticalAlignment::Center)?;
        let mut events = Vec::new();
        let system_proxy = match view.toolbar.system_proxy {
            Some(_) => {
                let (toggle, click) = toggle(post, ToolbarAction::ToggleSystemProxy)?;
                events.push(click);
                Some(toggle)
            }
            None => None,
        };
        let (tun, click) = toggle(post, ToolbarAction::ToggleTun)?;
        events.push(click);

        let policy = title_bar::text_button()?;
        let flyout = MenuFlyout::new()?;
        events.push(super::floating::menu(&policy, &flyout)?);
        flyout
            .cast::<IFlyoutBase>()?
            .SetPlacement(FlyoutPlacementMode::BottomEdgeAlignedLeft)?;
        let mut modes = Vec::new();
        for index in 0..view.toolbar.policy.labels.len() {
            let item = RadioMenuFlyoutItem::new()?;
            events.push(item.cast::<IMenuFlyoutItem>()?.Click(move |_, _| {
                post(UiEvent::Toolbar(ToolbarAction::Policy(index)));
            })?);
            flyout.Items()?.Append(&item)?;
            modes.push(item);
        }
        policy.SetFlyout(&flyout)?;
        // The traffic mode first, then the capture switches.
        let children = panel.panel().Children()?;
        children.Append(&policy.cast::<UIElement>()?)?;
        if let Some(toggle) = &system_proxy {
            children.Append(&toggle.button.cast::<UIElement>()?)?;
        }
        children.Append(&tun.button.cast::<UIElement>()?)?;

        let toolbar = Self {
            system_proxy,
            tun,
            policy,
            modes,
        };
        toolbar.update(view)?;
        Ok((toolbar, panel, events))
    }

    fn update(&self, view: &MainView) -> Result<()> {
        if let (Some(toggle), Some(view)) = (&self.system_proxy, &view.toolbar.system_proxy) {
            style_toggle(toggle, view)?;
        }
        style_toggle(&self.tun, &view.toolbar.tun)?;
        self.style_policy(&view.toolbar.policy)
    }

    /// Reconciles only stateful controls (toggle checked flags and radio mode
    /// selection) without rebuilding XAML styles, labels or tooltips on every event.
    fn settle(&self, view: &MainView) -> Result<()> {
        if let (Some(toggle), Some(view)) = (&self.system_proxy, &view.toolbar.system_proxy) {
            let button = toggle.button.cast::<IToggleButton>()?;
            if button.IsChecked().ok() != Some(view.on) {
                button.SetIsChecked(Some(view.on))?;
            }
        }
        let tun = self.tun.button.cast::<IToggleButton>()?;
        if tun.IsChecked().ok() != Some(view.toolbar.tun.on) {
            tun.SetIsChecked(Some(view.toolbar.tun.on))?;
        }
        for (index, item) in self.modes.iter().enumerate() {
            item.SetIsChecked(view.toolbar.policy.selected == Some(index))?;
        }
        Ok(())
    }

    fn style_policy(&self, policy: &PolicyControl) -> Result<()> {
        self.policy
            .cast::<IContentControl>()?
            .SetContent(&xaml::boxed(policy.menu_label())?)?;
        self.policy
            .cast::<IControl>()?
            .SetIsEnabled(policy.enabled)?;
        for (index, (item, label)) in self.modes.iter().zip(&policy.labels).enumerate() {
            item.cast::<IMenuFlyoutItem>()?.SetText(label)?;
            item.SetIsChecked(policy.selected == Some(index))?;
        }
        set_tooltip(&self.policy, policy.tooltip.as_deref())
    }
}

fn nav_item(item: &NavItem) -> Result<NavigationViewItem> {
    let entry = NavigationViewItem::new()?;
    entry
        .cast::<IContentControl>()?
        .SetContent(&xaml::boxed(&item.label)?)?;
    let icon = FontIcon::new()?;
    icon.SetGlyph(xaml::glyph(item.icon))?;
    entry.SetIcon(&icon)?;
    Ok(entry)
}

/// The title bar's row: the app's icon and name over the sidebar, over the
/// page the message capsule's space, in line with the page, then the toolbar
/// (placed by the window) and a column under the caption buttons.
struct Header {
    grid: Grid,
    caption: ColumnDefinition,
    brand: Brand,
}

/// The header's columns for the capsule's space and the toolbar.
const CAPSULE_COLUMN: i32 = 1;
const TOOLBAR_COLUMN: i32 = 2;

impl Header {
    fn new(scale: f64, space: &FrameworkElement) -> Result<Self> {
        let grid = Grid::new()?;
        let mut columns = Vec::new();
        for length in [
            xaml::pixels(SIDEBAR_WIDTH),
            xaml::star(),
            xaml::auto(),
            xaml::pixels(0.0),
        ] {
            let column = ColumnDefinition::new()?;
            column.SetWidth(length)?;
            grid.ColumnDefinitions()?.Append(&column)?;
            columns.push(column);
        }
        let brand = Brand::new(scale, APP_NAME)?;

        space.SetMargin(Thickness {
            left: PAGE_INSET,
            top: 0.0,
            right: 0.0,
            bottom: 0.0,
        })?;
        Grid::SetColumn(space, CAPSULE_COLUMN)?;
        let children = grid.cast::<IPanel>()?.Children()?;
        children.Append(&brand.element()?.cast::<UIElement>()?)?;
        children.Append(&space.cast::<UIElement>()?)?;
        let caption = columns.pop().expect("the caption buttons' column");
        Ok(Self {
            grid,
            caption,
            brand,
        })
    }
}

/// The message panel, which is the capsule's surface grown out of it: it
/// starts at the capsule's top under the title bar's row, which draws the
/// capsule over it as the panel's head, and has the capsule's width and
/// rounded ends; closed, it is the capsule's own size. The surface is drawn
/// as WinUI draws a flyout, so it is the same kind of surface as the other
/// transient panels: in-app acrylic and a 1-pixel stroke (`FlyoutPresenter`'s
/// style), raised to 32 while open ("Layering and elevation in Windows") and
/// resting on the title bar while closed. A theme shadow outside a popup
/// falls only on the elements it names (`ThemeShadow`), here the page under
/// the panel. The messages lie in a host of their own over the surface,
/// which cuts them off while the panel moves: an element given less room
/// than its content is drawn at the content's size and clipped, which would
/// cut the surface's rounded bottom off with them. Returns the surface and
/// the host.
fn drawer_panel(page: &Border) -> Result<(Border, Border)> {
    let radius = messages::HEIGHT / 2.0;
    let surface: Border = xaml::load(
        "Border",
        &format!(
            "BorderThickness='1' CornerRadius='{radius}' Height='{}' \
             Background='{{ThemeResource AcrylicInAppFillColorDefaultBrush}}' \
             BorderBrush='{{ThemeResource SurfaceStrokeColorFlyoutBrush}}'",
            messages::HEIGHT
        ),
        "<Border.Shadow><ThemeShadow/></Border.Shadow>",
    )?;
    let shadow: ThemeShadow = surface.ui().Shadow()?.cast()?;
    shadow.Receivers()?.Append(&page.cast::<UIElement>()?)?;
    let host = Border::new()?;
    Ok((surface, host))
}

/// Hangs the panel's surface and its messages' host from the capsule: the
/// same top, leading edge and width, its messages under the title bar's row,
/// at most `DRAWER_HEIGHT` tall and clear of the window's bottom margin.
fn place_drawer(capsule: &Capsule, surface: &Border, host: &Border, root: &Grid) -> Result<()> {
    let element = capsule.element();
    if element.ActualWidth()? <= 0.0 {
        return Ok(());
    }
    let origin = element
        .ui()
        .TransformToVisual(&root.cast::<UIElement>()?)?
        .TransformBounds(super::bindings::Rect {
            x: 0.0,
            y: 0.0,
            width: 1.0,
            height: 1.0,
        })?;
    let (left, top) = (f64::from(origin.x), f64::from(origin.y));
    for element in [surface.fe(), host.fe()] {
        element.SetMargin(Thickness {
            left,
            top,
            right: 0.0,
            bottom: 0.0,
        })?;
        element.SetWidth(capsule.width())?;
    }
    host.SetPadding(Thickness {
        left: DRAWER_INSET,
        top: (title_bar::HEIGHT - top).max(messages::HEIGHT) + DRAWER_GAP,
        right: DRAWER_INSET,
        bottom: DRAWER_INSET,
    })?;
    let actual = root.fe().ActualHeight()?;
    let max_height = if actual > 0.0 {
        DRAWER_HEIGHT.min((actual - top - PAGE_INSET).max(0.0))
    } else {
        DRAWER_HEIGHT
    };
    host.fe().SetMaxHeight(max_height)
}

/// How high the open panel is raised over the page.
const ELEVATION: f32 = 32.0;

/// The panel growing out of the capsule or shrinking back into it: its height
/// moves between the capsule's and its messages', its messages fade in or
/// out, and it rises to its elevation or settles back onto the title bar,
/// over a few frames of a dispatcher timer, as the capsule moves. While it
/// moves its messages keep the open panel's size, so it uncovers them rather
/// than laying them out again at every step.
struct Growth {
    surface: Border,
    host: Border,
    timer: super::bindings::DispatcherQueueTimer,
    motion: Cell<Option<GrowthMotion>>,
    /// The height it was given last and how open it is, from 0 to 1.
    height: Cell<f64>,
    openness: Cell<f64>,
}

#[derive(Clone, Copy)]
struct GrowthMotion {
    height: (f64, f64),
    openness: (f64, f64),
    started: std::time::Instant,
}

impl Growth {
    fn new(surface: &Border, host: &Border) -> Result<(Rc<Self>, Vec<EventRevoker>)> {
        let timer = super::bindings::DispatcherQueue::GetForCurrentThread()?.CreateTimer()?;
        timer.SetInterval(windows_time::TimeSpan::from_millis(messages::FRAME))?;
        timer.SetIsRepeating(true)?;
        let growth = Rc::new(Self {
            surface: surface.clone(),
            host: host.clone(),
            timer: timer.clone(),
            motion: Cell::new(None),
            height: Cell::new(messages::HEIGHT),
            openness: Cell::new(0.0),
        });
        growth.show(messages::HEIGHT, 0.0)?;
        let weak = Rc::downgrade(&growth);
        let tick = timer.Tick(move |_, _| {
            if let Some(growth) = weak.upgrade() {
                check(growth.step(), "grow the message panel");
            }
        })?;
        // The open panel's surface is as tall as its messages.
        let weak = Rc::downgrade(&growth);
        let follow = host.fe().SizeChanged(move |_, _| {
            let Some(growth) = weak.upgrade() else { return };
            if growth.motion.get().is_none() && growth.openness.get() > 0.0 {
                check(
                    growth.host.fe().ActualHeight().and_then(|height| {
                        growth.height.set(height);
                        growth.surface.fe().SetHeight(height)
                    }),
                    "fit the message panel to its messages",
                );
            }
        })?;
        Ok((growth, vec![tick, follow]))
    }

    /// What the panel shows, its messages.
    fn messages(&self) -> Option<FrameworkElement> {
        self.host.Child().ok()?.cast().ok()
    }

    /// Opens the panel from where it is to its messages' height at
    /// `open_width`, or closes it back to the capsule's height.
    fn start(&self, open: bool, open_width: f64) -> Result<()> {
        let host = self.host.fe();
        let padding = self.host.Padding()?;
        let (vertical, horizontal) = (padding.top + padding.bottom, padding.left + padding.right);
        let to = match self.messages() {
            Some(messages) if open => {
                let width = (open_width - horizontal).max(0.0);
                messages.SetWidth(width)?;
                messages.SetHeight(f64::NAN)?;
                messages.ui().Measure(super::bindings::Size {
                    width: width as f32,
                    height: f32::INFINITY,
                })?;
                let content = f64::from(messages.ui().DesiredSize()?.height);
                let height = (content + vertical).min(host.MaxHeight()?);
                messages.SetHeight((height - vertical).max(0.0))?;
                height
            }
            Some(messages) => {
                messages.SetWidth(messages.ActualWidth()?)?;
                messages.SetHeight(messages.ActualHeight()?)?;
                messages::HEIGHT
            }
            None if open => vertical,
            None => messages::HEIGHT,
        };
        self.motion.set(Some(GrowthMotion {
            height: (self.height.get(), to),
            openness: (self.openness.get(), if open { 1.0 } else { 0.0 }),
            started: std::time::Instant::now(),
        }));
        self.timer.Start()
    }

    fn step(&self) -> Result<()> {
        let Some(motion) = self.motion.get() else {
            return self.timer.Stop();
        };
        let progress =
            (motion.started.elapsed().as_secs_f64() / messages::DURATION.as_secs_f64()).min(1.0);
        let eased = messages::ease(progress);
        let along = |(from, to): (f64, f64)| from + (to - from) * eased;
        self.show(along(motion.height), along(motion.openness))?;
        if progress < 1.0 {
            return Ok(());
        }
        self.motion.set(None);
        self.timer.Stop()?;
        // Open, it follows its messages again; closed, it stays the
        // capsule's surface.
        if motion.openness.1 > 0.0 {
            self.host.fe().SetHeight(f64::NAN)?;
            if let Some(messages) = self.messages() {
                messages.SetWidth(f64::NAN)?;
                messages.SetHeight(f64::NAN)?;
            }
        }
        Ok(())
    }

    /// Shows where it is again, on messages put in it since.
    fn reshow(&self) -> Result<()> {
        self.show(self.height.get(), self.openness.get())
    }

    fn show(&self, height: f64, openness: f64) -> Result<()> {
        self.height.set(height);
        self.openness.set(openness);
        self.surface.fe().SetHeight(height)?;
        self.host.fe().SetHeight(height)?;
        if let Some(messages) = self.messages() {
            messages.ui().SetOpacity(openness)?;
        }
        self.surface.ui().SetTranslation(super::bindings::Vector3 {
            x: 0.0,
            y: 0.0,
            z: ELEVATION * openness as f32,
        })
    }
}

impl Drop for Growth {
    fn drop(&mut self) {
        let _ = self.timer.Stop();
    }
}

impl MainWindow {
    pub fn open(
        view: &MainView,
        content: &Mounted,
        drawer: &Mounted,
        appearance: Appearance,
        post: Post,
    ) -> Result<Self> {
        let window = Window::new()?;
        window.SetTitle(APP_NAME)?;
        title_bar::extend(&window)?;
        let app_window = window.cast::<IWindow2>()?.AppWindow()?;
        let scale = super::hwnd::scale(&window)?;

        let root = Grid::new()?;
        for length in [xaml::pixels(title_bar::HEIGHT), xaml::star()] {
            let row = RowDefinition::new()?;
            row.SetHeight(length)?;
            root.RowDefinitions()?.Append(&row)?;
        }
        let capsule = Rc::new(Capsule::new(post)?);
        let header = Header::new(scale, &capsule.space())?;
        let (toolbar, toolbar_panel, mut events) = Toolbar::new(view, post)?;
        toolbar_panel.fe().SetMargin(Thickness {
            left: 0.0,
            top: 0.0,
            right: title_bar::BUTTON_SPACING,
            bottom: 0.0,
        })?;
        Grid::SetColumn(&toolbar_panel, TOOLBAR_COLUMN)?;
        header
            .grid
            .cast::<IPanel>()?
            .Children()?
            .Append(&toolbar_panel.cast::<UIElement>()?)?;

        let nav = NavigationView::new()?;
        Grid::SetRow(&nav, 1)?;
        let nav2 = nav.cast::<super::bindings::INavigationView2>()?;
        nav2.SetPaneDisplayMode(NavigationViewPaneDisplayMode::Left)?;
        nav2.SetIsBackButtonVisible(NavigationViewBackButtonVisible::Collapsed)?;
        nav.SetIsPaneToggleButtonVisible(false)?;
        nav.SetIsSettingsVisible(false)?;
        nav.SetOpenPaneLength(SIDEBAR_WIDTH)?;
        nav.SetAlwaysShowHeader(false)?;
        let mut nav_items = Vec::new();
        for item in &view.nav {
            let entry = nav_item(item)?;
            nav.MenuItems()?.Append(&entry.cast::<IInspectable>()?)?;
            nav_items.push((item.section, entry));
        }
        root.cast::<IPanel>()?
            .Children()?
            .Append(&nav.cast::<UIElement>()?)?;

        let page_host = Border::new()?;
        page_host.fe().SetMargin(xaml::uniform(PAGE_INSET))?;
        nav.cast::<IContentControl>()?.SetContent(&page_host)?;

        // The panel lies in the window's grid beside the navigation view
        // rather than in a split view's pane, whose clip would cut its shadow
        // off. It spans the title bar's row too, under the header, which
        // comes last and so draws the capsule over the panel as its head.
        let (panel_surface, panel_host) = drawer_panel(&page_host)?;
        for part in [&panel_surface, &panel_host] {
            Grid::SetRow(part, 0)?;
            Grid::SetRowSpan(part, 2)?;
            part.fe()
                .SetHorizontalAlignment(HorizontalAlignment::Left)?;
            part.fe().SetVerticalAlignment(VerticalAlignment::Top)?;
            root.cast::<IPanel>()?
                .Children()?
                .Append(&part.cast::<UIElement>()?)?;
        }
        root.cast::<IPanel>()?
            .Children()?
            .Append(&header.grid.cast::<UIElement>()?)?;
        let (drawer_growth, grow) = Growth::new(&panel_surface, &panel_host)?;
        events.extend(grow);
        let drawer_open = Rc::new(Cell::new(false));
        // Observe even presses consumed by controls such as scroll bars,
        // without handling them again or taking their normal action away.
        let close_drawer = {
            let drawer_open = drawer_open.clone();
            Rc::new(move || {
                if drawer_open.get() {
                    post(UiEvent::CloseDrawer);
                }
            })
        };
        let page_press = {
            let close = close_drawer.clone();
            super::routed_pointer::Listener::new(
                &nav.ui(),
                UIElement::PointerPressedEvent()?,
                move |_| close(),
            )?
        };
        {
            let close = close_drawer.clone();
            events.push(nav.ui().GotFocus(move |_, _| close())?);
        }
        {
            let drawer_open = drawer_open.clone();
            events.push(root.cast::<IUIElement>()?.KeyDown(move |_, args| {
                let Ok(args) = args.ok() else { return };
                if drawer_open.get() && args.Key() == Ok(VirtualKey::Escape) {
                    let _ = args.SetHandled(true);
                    post(UiEvent::CloseDrawer);
                }
            })?);
        }

        let quiet = Rc::new(Cell::new(true));
        {
            let quiet = quiet.clone();
            let sections: Vec<(Section, NavigationViewItem)> = nav_items.clone();
            events.push(nav.SelectionChanged(move |_, args| {
                if quiet.get() {
                    return;
                }
                let Some(selected) = args.ok().ok().and_then(|args| args.SelectedItem().ok())
                else {
                    return;
                };
                if let Some((section, _)) = sections
                    .iter()
                    .find(|(_, item)| item.cast::<IInspectable>().ok().as_ref() == Some(&selected))
                {
                    post(UiEvent::Navigate(*section));
                }
            })?);
        }
        let closed = Rc::new(Cell::new(false));

        events.push(header.brand.follow(&window)?);

        // The panel follows the window's size and the capsule's.
        {
            let place = {
                let capsule = capsule.clone();
                let (surface, host) = (panel_surface.clone(), panel_host.clone());
                let root = root.clone();
                move || {
                    check(
                        place_drawer(&capsule, &surface, &host, &root),
                        "place the message panel",
                    )
                }
            };
            for element in [root.cast::<FrameworkElement>()?, capsule.element()] {
                let place = place.clone();
                events.push(element.SizeChanged(move |_, _| place())?);
            }
            let (surface, host) = (panel_surface.clone(), panel_host.clone());
            capsule.on_width(move |width| {
                for element in [surface.fe(), host.fe()] {
                    check(element.SetWidth(width), "widen the message panel");
                }
            });
        }

        window.SetContent(&root)?;
        let regions = Regions::track(
            &window,
            &header.grid,
            &header.caption,
            &header.brand.icon()?,
            &[toolbar_panel.cast::<FrameworkElement>()?, capsule.element()],
        )?;
        let caption_press = regions.on_caption_press(move || close_drawer())?;

        let mut content_surface = Surface::new(page_host, post);
        content_surface.set_root(content);
        let mut drawer_surface = Surface::new(panel_host.clone(), post);
        drawer_surface.set_root(drawer);
        drawer_growth.reshow()?;

        // Where it was last time, or the default size where Windows puts it.
        let saved = window_state::saved_main();
        match saved {
            Some(placement) => window_state::restore(&window, placement),
            None => app_window.Resize(super::bindings::SizeInt32 {
                width: (DEFAULT_SIZE.0 * scale) as i32,
                height: (DEFAULT_SIZE.1 * scale) as i32,
            })?,
        }
        {
            // The interface closes the window the user closes.
            events.push(app_window.Closing(move |_, args| {
                if let Ok(args) = args.ok() {
                    check(args.SetCancel(true), "keep the window open");
                }
                post(UiEvent::WindowClosed);
            })?);
            let hwnd = super::hwnd::handle(&window)?;
            let app_window_state = app_window.clone();
            let closed = closed.clone();
            let minimized = Cell::new(false);
            events.push(app_window.Changed(move |_, _| {
                if closed.get() {
                    return;
                }
                let is_minimized = app_window_state
                    .Presenter()
                    .and_then(|presenter| presenter.cast::<super::bindings::IOverlappedPresenter>())
                    .and_then(|presenter| presenter.State())
                    .map(|state| state == super::bindings::OverlappedPresenterState::Minimized)
                    .unwrap_or_else(|_| unsafe { super::bindings::IsIconic(hwnd) }.as_bool());
                if minimized.replace(is_minimized) != is_minimized {
                    post(UiEvent::WindowMinimized(is_minimized));
                }
            })?);
        }
        let minimum = super::hwnd::MinimumSize::track(
            &window,
            &root,
            (SIDEBAR_WIDTH + PAGE_MIN_WIDTH, MIN_HEIGHT),
        )?;

        events.push(caption_press);
        let this = Self {
            window,
            root,
            _regions: regions,
            _minimum: minimum,
            _page_press: page_press,
            nav,
            nav_items,
            panel_surface,
            panel_host,
            drawer_growth,
            drawer_open,
            capsule,
            toolbar,
            quiet,
            closed,
            content: content_surface,
            drawer: drawer_surface,
            dialog: None,
            alert: None,
            view: view.clone(),
            post,
            _events: events,
        };
        this.select_section(view)?;
        this.capsule.initialize(&view.toolbar.messages)?;
        this.set_appearance(appearance)?;
        xaml::backdrop(&this.window)?;
        this.quiet.set(false);
        super::hwnd::set_icon(&this.window);
        this.window.Activate()?;
        if saved.is_some_and(|placement| placement.maximized) {
            check(
                app_window
                    .Presenter()
                    .and_then(|presenter| presenter.cast::<super::bindings::IOverlappedPresenter>())
                    .and_then(|presenter| presenter.Maximize()),
                "maximize the window again",
            );
        }
        Ok(this)
    }

    fn select_section(&self, view: &MainView) -> Result<()> {
        let Some((_, item)) = self
            .nav_items
            .iter()
            .find(|(section, _)| *section == view.section)
        else {
            return Ok(());
        };
        let previous = self.quiet.replace(true);
        let result = self.nav.SetSelectedItem(&item.cast::<IInspectable>()?);
        self.quiet.set(previous);
        result
    }

    pub fn update(&mut self, view: &MainView) -> Result<()> {
        if view.nav != self.view.nav {
            for ((_, entry), item) in self.nav_items.iter().zip(&view.nav) {
                entry
                    .cast::<IContentControl>()?
                    .SetContent(&xaml::boxed(&item.label)?)?;
            }
        }
        if view.section != self.view.section {
            self.select_section(view)?;
        }
        if view.toolbar != self.view.toolbar {
            self.toolbar.update(view)?;
            self.capsule.update(&view.toolbar.messages)?;
        }
        if view.drawer_open != self.view.drawer_open {
            self.show_drawer(view.drawer_open)?;
        }
        self.view = view.clone();
        Ok(())
    }

    fn show_drawer(&self, open: bool) -> Result<()> {
        if self.drawer_open.replace(open) == open {
            return Ok(());
        }
        place_drawer(
            &self.capsule,
            &self.panel_surface,
            &self.panel_host,
            &self.root,
        )?;
        self.drawer_growth.start(open, self.capsule.open_width())?;
        // The keyboard follows into the panel, so Tab reaches its controls
        // rather than the sidebar, whose focus closes it.
        if open {
            if let Ok(first) = FocusManager::FindFirstFocusableElement(&self.panel_host) {
                first
                    .cast::<IUIElement>()?
                    .Focus(FocusState::Programmatic)?;
            }
        }
        Ok(())
    }

    /// The toolbar's controls and the pages' show the interface's values
    /// again after the user moved one.
    pub fn settle(&self) {
        check(self.toolbar.settle(&self.view), "settle the toolbar");
        check(self.select_section(&self.view), "settle the sidebar");
        self.content.settle();
        self.drawer.settle();
        if let Some(dialog) = self.dialog.as_ref() {
            dialog.settle();
        }
        if let Some(alert) = self.alert.as_ref() {
            alert.settle();
        }
    }

    pub fn open_dialog(&mut self, tree: &Mounted, appearance: Appearance) -> Result<()> {
        self.close_dialog();
        self.dialog = Some(Dialog::open(&self.root, tree, appearance, self.post)?);
        Ok(())
    }

    pub fn close_dialog(&mut self) {
        self.close_alert();
        if let Some(dialog) = self.dialog.take() {
            dialog.close();
        }
    }

    pub fn open_alert(&mut self, tree: &Mounted, appearance: Appearance) -> Result<()> {
        self.close_alert();
        let alert = Alert::open(&self.root, tree, appearance, self.post)?;
        if let Some(dialog) = self.dialog.as_ref() {
            dialog.set_alert(Some(alert.surface().clone()));
        }
        self.alert = Some(alert);
        Ok(())
    }

    pub fn close_alert(&mut self) {
        if let Some(alert) = self.alert.take() {
            alert.close();
            if let Some(dialog) = self.dialog.as_ref() {
                dialog.set_alert(None);
            }
        }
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
            .SetPreferredTheme(bar)?;
        if let Some(dialog) = &self.dialog {
            dialog.set_appearance(appearance)?;
        }
        if let Some(alert) = &self.alert {
            alert.set_appearance(appearance)?;
        }
        Ok(())
    }

    pub fn bring_to_front(&self) -> Result<()> {
        super::hwnd::restore_and_focus(&self.window)
    }

    pub fn window(&self) -> &Window {
        &self.window
    }

    /// Closes the window, remembering where it was.
    pub fn close(&self) {
        self.closed.set(true);
        window_state::remember_main(&self.window);
        check(title_bar::close(&self.window), "close the main window");
    }
}
