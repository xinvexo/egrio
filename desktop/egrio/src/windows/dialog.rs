//! A dialog over the main window: a `ContentDialog` in the window's XAML
//! root, whose content is the dialog's component tree ("Dialog controls").
//! The dialog has none of `ContentDialog`'s own buttons; the tree's buttons
//! act, and the interface closes the dialog. Esc, which `ContentDialog`
//! answers by closing itself, presses the tree's cancel button instead, and
//! the interface decides.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use windows_core::{EventRevoker, Interface, Result};

use egrio_ui::backend::{Appearance, Event, UiEvent};
use egrio_ui::node::ButtonKey;
use egrio_ui::reconcile::{Mounted, Patch};

use super::bindings::{
    Border, ContentDialog, ElementTheme, FocusManager, FocusState, Grid, IContentControl,
    IUIElement, Popup, ThemeShadow, UIElement, Vector3, VirtualKey,
};
use super::surface::{check, Post, Surface};
use super::xaml::{self, Element};

/// The space around a dialog's content, inside the dialog's own margin.
const DIALOG_INSET: f64 = 4.0;

pub struct Dialog {
    dialog: ContentDialog,
    host: Border,
    surface: Rc<RefCell<Surface>>,
    /// When an [`Alert`] is stacked over this dialog, Esc routes to the alert
    /// instead of cancelling the underlying dialog.
    alert_surface: Rc<RefCell<Option<Rc<RefCell<Surface>>>>>,
    /// Set while the interface closes the dialog, which then may close.
    closing: Rc<Cell<bool>>,
    /// Set once `ShowAsync` has been called on an attached `XamlRoot`.
    shown: Rc<Cell<bool>>,
    _events: Vec<EventRevoker>,
}

impl Dialog {
    pub fn open(root: &Grid, tree: &Mounted, appearance: Appearance, post: Post) -> Result<Self> {
        let dialog = ContentDialog::new()?;
        let host = Border::new()?;
        host.SetPadding(xaml::uniform(DIALOG_INSET))?;
        dialog.cast::<IContentControl>()?.SetContent(&host)?;
        let mut surface = Surface::new(host.clone(), post);
        surface.set_root(tree);
        let surface = Rc::new(RefCell::new(surface));
        let alert_surface: Rc<RefCell<Option<Rc<RefCell<Surface>>>>> = Rc::new(RefCell::new(None));
        let closing = Rc::new(Cell::new(false));
        let shown = Rc::new(Cell::new(false));
        let close_requested = {
            let surface = Rc::downgrade(&surface);
            let alert_surface = alert_surface.clone();
            let closing = closing.clone();
            dialog.Closing(move |_, args| {
                if closing.get() {
                    return;
                }
                if let Ok(args) = args.ok() {
                    check(args.SetCancel(true), "keep the dialog open");
                }
                let action = if let Some(alert) = alert_surface.borrow().as_ref() {
                    alert
                        .try_borrow()
                        .ok()
                        .and_then(|s| s.button_with_key(ButtonKey::Dismiss))
                } else {
                    surface.upgrade().and_then(|surface| {
                        surface
                            .try_borrow()
                            .ok()?
                            .button_with_key(ButtonKey::Escape)
                    })
                };
                if let Some(id) = action {
                    post(UiEvent::Node {
                        id,
                        event: Event::Press,
                    });
                }
            })?
        };
        let mut this = Self {
            dialog,
            host,
            surface,
            alert_surface,
            closing,
            shown,
            _events: vec![close_requested],
        };
        this.set_appearance(appearance)?;
        // `ContentDialog.ShowAsync` requires an attached `XamlRoot`; when a
        // dialog opens before the window's root grid finishes loading, attach
        // and show it on `FrameworkElement.Loaded`.
        if root.fe().IsLoaded().unwrap_or(false) {
            if let Ok(xaml_root) = root.ui().XamlRoot() {
                this.dialog.ui().SetXamlRoot(&xaml_root)?;
                // The operation completes when the dialog closes; nothing waits on it.
                this.dialog.ShowAsync()?;
                this.shown.set(true);
            }
        }
        if !this.shown.get() {
            let dialog = this.dialog.clone();
            let root = root.clone();
            let closing = this.closing.clone();
            let shown = this.shown.clone();
            this._events.push(root.fe().Loaded(move |_, _| {
                if closing.get() || shown.get() {
                    return;
                }
                check(
                    root.ui().XamlRoot().and_then(|xaml_root| {
                        dialog.ui().SetXamlRoot(&xaml_root)?;
                        dialog.ShowAsync()?;
                        shown.set(true);
                        Ok(())
                    }),
                    "show the dialog once loaded",
                );
            })?);
        }
        Ok(this)
    }

    /// The surface its content tree realizes, for the test control
    /// channel's scope.
    #[cfg(feature = "test-control")]
    pub fn surface(&self) -> &Rc<RefCell<Surface>> {
        &self.surface
    }

    pub fn apply(&self, patches: &[Patch]) {
        self.surface.borrow_mut().apply(patches);
    }

    pub fn settle(&self) {
        self.surface.borrow().settle();
    }

    pub fn set_appearance(&self, appearance: Appearance) -> Result<()> {
        self.dialog.fe().SetRequestedTheme(match appearance {
            Appearance::System => ElementTheme::Default,
            Appearance::Light => ElementTheme::Light,
            Appearance::Dark => ElementTheme::Dark,
        })
    }

    /// Blocks or restores interaction with this dialog while an [`Alert`]
    /// modal is stacked above it.
    pub fn set_alert(&self, alert: Option<Rc<RefCell<Surface>>>) {
        let blocked = alert.is_some();
        *self.alert_surface.borrow_mut() = alert;
        check(
            self.host.ui().SetIsHitTestVisible(!blocked),
            "toggle dialog hit testing under alert",
        );
        if !blocked {
            if let Ok(first) = FocusManager::FindFirstFocusableElement(&self.host) {
                if let Ok(ui) = first.cast::<IUIElement>() {
                    let _ = ui.Focus(FocusState::Programmatic);
                }
            }
        }
    }

    pub fn close(self) {
        self.closing.set(true);
        if self.shown.get() {
            check(self.dialog.Hide(), "close the dialog");
        }
    }
}

/// A modal error box stacked over an open [`Dialog`]. WinUI 3 forbids opening
/// a second `ContentDialog` on the same `XamlRoot`, so the alert opens a
/// `Popup` after the `ContentDialog` (placing it above `ContentDialog` in
/// `PopupRoot`) with a full-window smoke backdrop and an elevated card.
pub struct Alert {
    popup: Popup,
    backdrop: Grid,
    surface: Rc<RefCell<Surface>>,
    _events: Vec<EventRevoker>,
}

fn focus_first(scope: &Border) {
    if let Ok(first) = FocusManager::FindFirstFocusableElement(scope) {
        if let Ok(ui) = first.cast::<IUIElement>() {
            let _ = ui.Focus(FocusState::Programmatic);
        }
    }
}

impl Alert {
    pub fn open(root: &Grid, tree: &Mounted, appearance: Appearance, post: Post) -> Result<Self> {
        let backdrop: Grid = xaml::load(
            "Grid",
            "Background='{ThemeResource SmokeFillColorDefaultBrush}'",
            "",
        )?;
        backdrop.ui().SetIsHitTestVisible(true)?;
        let sync_size = {
            let backdrop = backdrop.clone();
            let root = root.clone();
            move || -> Result<()> {
                let w = root.fe().ActualWidth()?;
                let h = root.fe().ActualHeight()?;
                if w > 0.0 && h > 0.0 {
                    backdrop.fe().SetWidth(w)?;
                    backdrop.fe().SetHeight(h)?;
                }
                Ok(())
            }
        };
        sync_size()?;

        let card: Border = xaml::load(
            "Border",
            "BorderThickness='1' CornerRadius='8' Padding='24' \
             HorizontalAlignment='Center' VerticalAlignment='Center' \
             Background='{ThemeResource SolidBackgroundFillColorTertiaryBrush}' \
             BorderBrush='{ThemeResource SurfaceStrokeColorFlyoutBrush}'",
            "<Border.Shadow><ThemeShadow/></Border.Shadow>",
        )?;
        card.ui().SetTranslation(Vector3 {
            x: 0.0,
            y: 0.0,
            z: 32.0,
        })?;
        let shadow: ThemeShadow = card.ui().Shadow()?.cast()?;
        shadow.Receivers()?.Append(&backdrop.cast::<UIElement>()?)?;
        backdrop
            .panel()
            .Children()?
            .Append(&card.cast::<UIElement>()?)?;

        let mut surface = Surface::new(card.clone(), post);
        surface.set_root(tree);
        let surface = Rc::new(RefCell::new(surface));

        let popup = Popup::new()?;
        popup.SetChild(&backdrop.cast::<UIElement>()?)?;

        let mut events = Vec::new();
        events.push(root.fe().SizeChanged({
            let sync_size = sync_size.clone();
            move |_, _| check(sync_size(), "size alert backdrop")
        })?);
        events.push(backdrop.ui().PointerPressed(move |_, args| {
            if let Ok(args) = args.ok() {
                let _ = args.SetHandled(true);
            }
        })?);
        {
            let surface = Rc::downgrade(&surface);
            let card = card.clone();
            events.push(backdrop.ui().KeyDown(move |_, args| {
                let Ok(args) = args.ok() else { return };
                match args.Key() {
                    Ok(VirtualKey::Escape) => {
                        let _ = args.SetHandled(true);
                        let dismiss = surface
                            .upgrade()
                            .and_then(|s| s.try_borrow().ok()?.button_with_key(ButtonKey::Dismiss));
                        if let Some(id) = dismiss {
                            post(UiEvent::Node {
                                id,
                                event: Event::Press,
                            });
                        }
                    }
                    Ok(VirtualKey::Tab) => {
                        let _ = args.SetHandled(true);
                        focus_first(&card);
                    }
                    _ => {}
                }
            })?);
        }
        {
            let card_for_load = card.clone();
            events.push(card.fe().Loaded(move |_, _| {
                focus_first(&card_for_load);
            })?);
        }

        let this = Self {
            popup,
            backdrop,
            surface,
            _events: events,
        };
        this.set_appearance(appearance)?;
        if root.fe().IsLoaded().unwrap_or(false) {
            if let Ok(xaml_root) = root.ui().XamlRoot() {
                this.popup.ui().SetXamlRoot(&xaml_root)?;
                this.popup.SetIsOpen(true)?;
                focus_first(&card);
            }
        } else {
            let popup = this.popup.clone();
            let root = root.clone();
            let card = card.clone();
            let mut this = this;
            this._events.push(root.fe().Loaded(move |_, _| {
                check(
                    root.ui().XamlRoot().and_then(|xaml_root| {
                        popup.ui().SetXamlRoot(&xaml_root)?;
                        popup.SetIsOpen(true)?;
                        focus_first(&card);
                        Ok(())
                    }),
                    "show the alert once loaded",
                );
            })?);
            return Ok(this);
        }
        Ok(this)
    }

    pub fn surface(&self) -> &Rc<RefCell<Surface>> {
        &self.surface
    }

    pub fn apply(&self, patches: &[Patch]) {
        self.surface.borrow_mut().apply(patches);
    }

    pub fn settle(&self) {
        self.surface.borrow().settle();
    }

    pub fn set_appearance(&self, appearance: Appearance) -> Result<()> {
        self.backdrop.fe().SetRequestedTheme(match appearance {
            Appearance::System => ElementTheme::Default,
            Appearance::Light => ElementTheme::Light,
            Appearance::Dark => ElementTheme::Dark,
        })
    }

    pub fn close(self) {
        check(self.popup.SetIsOpen(false), "close the alert");
    }
}
