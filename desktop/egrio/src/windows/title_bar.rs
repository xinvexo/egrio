//! The title bar row of the app's windows. A window's content runs up under
//! the title bar and the system still draws the caption buttons; with no
//! element given to `Window.SetTitleBar`, WinUI's own drag region spans the
//! window's width at the standard title bar's height ("Title bar customization").
//! The row starts with the app's icon and a name ([`Brand`]). The controls
//! in the row take pointer input as passthrough regions of the window's
//! non-client input, and the app icon is its icon region, which opens the
//! system menu (`InputNonClientPointerSource.SetRegionRects`). The regions
//! are in physical pixels, so they are set again whenever the row or one of
//! them changes size or the window's root changes (its display scale, or
//! the window coming back from being minimized, when it has no client area
//! to lay out); a column as wide as the caption buttons
//! (`AppWindowTitleBar.RightInset`, also in physical pixels) keeps the row's
//! controls clear of them.

use std::cell::RefCell;
use std::rc::Rc;

use windows_core::{EventRevoker, Interface, Result};

use egrio_ui::node::{TextStyle, Tone};

use super::bindings::{
    AppWindow, Button, ColumnDefinition, FrameworkElement, Grid, IAppWindow2, IAppWindowTitleBar2,
    IControl, IInputNonClientPointerSource2, IWindow2, Image, InputNonClientPointerSource,
    NonClientRegionKind, Rect, RectInt32, TextBlock, Thickness, TitleBarHeightOption, UIElement,
    VerticalAlignment, Window, WindowActivationState,
};
use super::surface::{check, label};
use super::xaml::{self, Element};

/// The standard Windows title bar, including its caption buttons.
pub const HEIGHT: f64 = 32.0;
pub const BUTTON_HEIGHT: f64 = 26.0;
/// The gap between title bar controls and before the caption buttons.
pub const BUTTON_SPACING: f64 = 4.0;
/// The app icon's size and its distance from the window's edge and from the
/// name, and how far the title bar's text fades in an inactive window
/// ("Windows app title bar"; `TitleBarDeactivatedOpacity`).
const ICON_SIZE: f64 = 16.0;
const ICON_SPACING: f64 = 16.0;
const INACTIVE_OPACITY: f64 = 0.5;

/// Runs the window's content up under the standard title bar.
pub fn extend(window: &Window) -> Result<()> {
    window.SetExtendsContentIntoTitleBar(true)?;
    window
        .cast::<IWindow2>()?
        .AppWindow()?
        .TitleBar()?
        .cast::<IAppWindowTitleBar2>()?
        .SetPreferredHeightOption(TitleBarHeightOption::Standard)
}

/// Closes a window whose content runs up under the title bar ([`extend`]).
/// The Windows App SDK does not release the native title bar of such a
/// window as the window closes: each one that closed left about 24 GDI
/// objects behind, memory device contexts with their bitmaps and a font, of
/// the 10,000 a process may have, and about 25 kernel handles (Windows App
/// Runtime 2.7, 2026-11-30; microsoft/microsoft-ui-xaml#12210). Resetting
/// the title bar releases it. The window is hidden first, which is when it
/// fades out, so it is not seen with the system's title bar.
///
/// `Window.ExtendsContentIntoTitleBar` is left as it is: XAML, told to take
/// the content back, sets the caption's drag region on an input source it
/// only has once `Window.SetTitleBar` was given an element, and with a
/// dialog open, which is when it finds that region changed, that is a null
/// pointer (`CWindowChrome::OnTitleBarSizeChanged`, `SetDragRegion`).
pub fn close(window: &Window) -> Result<()> {
    let released = window
        .cast::<IWindow2>()?
        .AppWindow()
        .and_then(|app_window| {
            app_window.Hide()?;
            app_window.TitleBar()?.ResetToDefault()
        });
    check(released, "give the window's title bar back");
    window.Close()
}

/// Leaves room above and below the toolbar controls and editor commands.
pub fn size_button(button: &impl Element) -> Result<()> {
    button.fe().SetMinHeight(0.0)?;
    button.fe().SetHeight(BUTTON_HEIGHT)?;
    let control = button.cast::<IControl>()?;
    control.SetFontSize(12.0)?;
    control.SetPadding(Thickness {
        left: 8.0,
        right: 8.0,
        top: 0.0,
        bottom: 0.0,
    })
}

/// A text command with WinUI's hover, pressed and focus feedback.
pub fn text_button() -> Result<Button> {
    let button = xaml::load(
        "Button",
        "Style='{StaticResource SubtleButtonStyle}' BorderThickness='0'",
        "",
    )?;
    size_button(&button)?;
    Ok(button)
}

/// The app's icon and a name beside it, at the start of the row. The name
/// takes the width the row leaves it and ends in an ellipsis beyond that.
pub struct Brand {
    panel: Grid,
    icon: Image,
    name: TextBlock,
}

impl Brand {
    /// `scale` is device pixels per device-independent pixel, for the icon.
    pub fn new(scale: f64, name: &str) -> Result<Self> {
        let panel = Grid::new()?;
        for width in [xaml::auto(), xaml::star()] {
            let column = ColumnDefinition::new()?;
            column.SetWidth(width)?;
            panel.ColumnDefinitions()?.Append(&column)?;
        }
        panel.fe().SetMargin(Thickness {
            left: ICON_SPACING,
            top: 0.0,
            right: ICON_SPACING,
            bottom: 0.0,
        })?;
        panel.fe().SetVerticalAlignment(VerticalAlignment::Center)?;
        let icon = Image::new()?;
        icon.fe().SetWidth(ICON_SIZE)?;
        icon.fe().SetHeight(ICON_SIZE)?;
        if let Some(png) = super::hwnd::mark_image((ICON_SIZE * scale).round() as i32) {
            icon.SetSource(&super::images::bitmap(png)?)?;
        }
        let name = label(name, TextStyle::Caption, Tone::Default)?;
        name.fe().SetVerticalAlignment(VerticalAlignment::Center)?;
        name.fe().SetMargin(Thickness {
            left: ICON_SPACING,
            top: 0.0,
            right: 0.0,
            bottom: 0.0,
        })?;
        Grid::SetColumn(&name, 1)?;
        let children = panel.panel().Children()?;
        children.Append(&icon.cast::<UIElement>()?)?;
        children.Append(&name.cast::<UIElement>()?)?;
        Ok(Self { panel, icon, name })
    }

    pub fn element(&self) -> Result<FrameworkElement> {
        xaml::as_element(&self.panel)
    }

    /// The icon, which is the window's icon region.
    pub fn icon(&self) -> Result<FrameworkElement> {
        xaml::as_element(&self.icon)
    }

    pub fn set_name(&self, name: &str) -> Result<()> {
        self.name.SetText(name)
    }

    /// Fades the icon and the name while `window` is not the active one.
    pub fn follow(&self, window: &Window) -> Result<EventRevoker> {
        let panel = self.panel.clone();
        window.Activated(move |_, args| {
            let state = args
                .ok()
                .ok()
                .and_then(|args| args.WindowActivationState().ok());
            let opacity = if state == Some(WindowActivationState::Deactivated) {
                INACTIVE_OPACITY
            } else {
                1.0
            };
            check(panel.ui().SetOpacity(opacity), "fade the title bar");
        })
    }
}

struct Parts {
    app_window: AppWindow,
    source: InputNonClientPointerSource,
    bar: Grid,
    /// The column under the caption buttons.
    caption: ColumnDefinition,
    icon: FrameworkElement,
    interactive: Vec<FrameworkElement>,
}

/// Keeps the window's non-client regions on the title bar's icon and
/// interactive content for as long as it lives.
pub struct Regions {
    source: InputNonClientPointerSource,
    _events: Vec<EventRevoker>,
    /// The root's registration, made once the bar is in the window.
    _root: Rc<RefCell<Option<EventRevoker>>>,
}

impl Regions {
    pub fn track(
        window: &Window,
        bar: &Grid,
        caption: &ColumnDefinition,
        icon: &FrameworkElement,
        interactive: &[FrameworkElement],
    ) -> Result<Self> {
        let app_window = window.cast::<IWindow2>()?.AppWindow()?;
        let source = InputNonClientPointerSource::GetForWindowId(app_window.Id()?)?;
        let parts = Rc::new(Parts {
            app_window,
            source: source.clone(),
            bar: bar.clone(),
            caption: caption.clone(),
            icon: icon.clone(),
            interactive: interactive.to_vec(),
        });
        let refresh = {
            let parts = parts.clone();
            move || check(parts.refresh(), "set the title bar's regions")
        };
        let changed = Rc::new(RefCell::new(None));
        let loaded = {
            let refresh = refresh.clone();
            let changed = changed.clone();
            bar.fe().Loaded(move |_, _| {
                refresh();
                // The root changes when the window moves to a display of
                // another scale and when it shows again.
                if changed.borrow().is_none() {
                    if let Ok(root) = parts.bar.ui().XamlRoot() {
                        let refresh = refresh.clone();
                        *changed.borrow_mut() = root.Changed(move |_, _| refresh()).ok();
                    }
                }
            })?
        };
        let mut events = vec![loaded];
        {
            let refresh = refresh.clone();
            events.push(bar.fe().SizeChanged(move |_, _| refresh())?);
        }
        for element in interactive {
            let refresh = refresh.clone();
            events.push(element.SizeChanged(move |_, _| refresh())?);
        }
        Ok(Self {
            source,
            _events: events,
            _root: changed,
        })
    }

    /// Calls `pressed` when a press lands on the title bar's caption, outside
    /// its controls, the app icon and the caption buttons: the press the
    /// window is about to move by, which the source reports before the move
    /// begins (`EnteringMoveSize`, "This corresponds to the WM_NCLBUTTONDOWN
    /// windows message prior to entering the move-size loop"). The source's
    /// `PointerPressed` is not raised for such a press.
    pub fn on_caption_press(&self, pressed: impl Fn() + 'static) -> Result<EventRevoker> {
        self.source
            .cast::<IInputNonClientPointerSource2>()?
            .EnteringMoveSize(move |_, _| pressed())
    }
}

impl Parts {
    fn refresh(&self) -> Result<()> {
        // Not in the window yet: loading it refreshes.
        let Ok(root) = self.bar.ui().XamlRoot() else {
            return Ok(());
        };
        // A minimized window has no client area, and no caption buttons to
        // keep clear of (their inset is negative then): the row is laid out
        // again when the window comes back, which changes its root.
        let client = self.app_window.cast::<IAppWindow2>()?.ClientSize()?;
        if client.width <= 0 || client.height <= 0 {
            return Ok(());
        }
        let scale = root.RasterizationScale()?;
        let inset = self.app_window.TitleBar()?.RightInset()?;
        self.caption
            .SetWidth(xaml::pixels(f64::from(inset) / scale))?;
        for (kind, elements) in [
            (
                NonClientRegionKind::Passthrough,
                self.interactive.as_slice(),
            ),
            (NonClientRegionKind::Icon, std::slice::from_ref(&self.icon)),
        ] {
            let mut rects = Vec::new();
            for element in elements {
                rects.extend(bounds(element, scale)?);
            }
            if rects.is_empty() {
                self.source.ClearRegionRects(kind)?;
            } else {
                self.source.SetRegionRects(kind, &rects)?;
            }
        }
        Ok(())
    }
}

/// An element's bounds in the window in physical pixels, while it has a size.
fn bounds(element: &FrameworkElement, scale: f64) -> Result<Option<RectInt32>> {
    let (width, height) = (element.ActualWidth()?, element.ActualHeight()?);
    if width <= 0.0 || height <= 0.0 {
        return Ok(None);
    }
    let rect = element
        .ui()
        .TransformToVisual(None::<&UIElement>)?
        .TransformBounds(Rect {
            x: 0.0,
            y: 0.0,
            width: width as f32,
            height: height as f32,
        })?;
    let pixels = |value: f32| (f64::from(value) * scale).round() as i32;
    Ok(Some(RectInt32 {
        x: pixels(rect.x),
        y: pixels(rect.y),
        width: pixels(rect.width),
        height: pixels(rect.height),
    }))
}
