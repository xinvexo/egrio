//! The tray's menu: a WinUI `MenuFlyout` and where it opens from.
//!
//! WinUI shows a flyout at an element of a XAML tree
//! (`MenuFlyout.ShowAt(UIElement, Point)`), and the app may have no window
//! open, so the tray's window hosts a XAML island (`DesktopWindowXamlSource`,
//! initialized with the window's `WindowId` as `Microsoft.UI.Interop.h` of
//! the Windows App SDK gets it) whose content is the element the menu is
//! shown at. The element also gives the menu its light or dark look.
//!
//! A command is a `MenuFlyoutItem`, or a `ToggleMenuFlyoutItem` when it
//! sets a state, whose mark is the interface's: the control flips it when
//! it is clicked, and the click puts it back. A submenu is a
//! `MenuFlyoutSubItem`, a policy group one with rows of its own
//! (`group.rs`).
//!
//! WinUI makes a menu's items as high as suits the device its XAML root
//! last took input from, lower for the mouse, a pen and the keyboard than
//! for touch (`MenuFlyout::CacheInputDeviceTypeUsedToOpen` and
//! `MenuFlyoutItemBase::GetShouldBeNarrow` in microsoft-ui-xaml). The
//! island takes input only in a menu that is open, never the click on the
//! icon, so the first menu would be higher than the ones after it. Every
//! item therefore has the lower state's padding as its own
//! (`MenuFlyoutItemThemePaddingNarrow` in the SDK's `generic.xaml`), and is
//! the same in both states.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use windows_collections::IVector;
use windows_core::{Error, EventRevoker, Interface, Result, HRESULT, PCSTR, PCWSTR};
use windows_reference::IReference;

use egrio_ui::backend::{Appearance, TrayAction, TrayItem, UiEvent};

use super::super::bindings::{
    DesktopWindowXamlSource, ElementTheme, GetModuleHandleW, GetProcAddress, Grid, IClosable,
    IControl, IFlyoutBase, IMenuFlyoutItem, LoadLibraryExW, MenuFlyout, MenuFlyoutItem,
    MenuFlyoutItemBase, MenuFlyoutSeparator, MenuFlyoutSubItem, Point, Thickness,
    ToggleMenuFlyoutItem, WindowId, HWND,
};
use super::super::surface::Post;
use super::super::xaml::{self, Element};
use super::group::Group;

/// The library of the Windows App Runtime that knows a window's id.
const WINDOWING: &str = "Microsoft.Internal.FrameworkUdk.dll";

/// The `WindowId` of a window, as `GetWindowIdFromWindow` in the SDK's
/// `Microsoft.UI.Interop.h` gets it: from the runtime's
/// `Windowing_GetWindowIdFromWindow`, which is there once the bootstrapper
/// has made the runtime available.
fn window_id(hwnd: HWND) -> Result<WindowId> {
    type GetWindowId = unsafe extern "system" fn(HWND, *mut WindowId) -> HRESULT;
    let name: Vec<u16> = WINDOWING.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: a NUL-terminated name; the library stays loaded for the
    // process's life, and the export has the signature the header declares.
    unsafe {
        let mut module = GetModuleHandleW(PCWSTR(name.as_ptr()));
        if module.is_null() {
            module = LoadLibraryExW(PCWSTR(name.as_ptr()), std::ptr::null_mut(), 0);
        }
        if module.is_null() {
            return Err(Error::from_thread());
        }
        let address = GetProcAddress(
            module,
            PCSTR(c"Windowing_GetWindowIdFromWindow".as_ptr().cast()),
        )
        .ok_or_else(Error::from_thread)?;
        let get: GetWindowId = std::mem::transmute(address);
        let mut id = WindowId::default();
        get(hwnd, &mut id).ok()?;
        Ok(id)
    }
}

/// The XAML island in the tray's window and the element in it the menu is
/// shown at.
pub struct Host {
    source: DesktopWindowXamlSource,
    anchor: Grid,
}

impl Host {
    pub fn new(hwnd: HWND, appearance: Appearance) -> Result<Self> {
        let source = DesktopWindowXamlSource::new()?;
        source.Initialize(window_id(hwnd)?)?;
        let anchor = Grid::new()?;
        source.SetContent(&anchor)?;
        let host = Self { source, anchor };
        host.set_appearance(appearance)?;
        Ok(host)
    }

    /// The look the next menu opens with.
    pub fn set_appearance(&self, appearance: Appearance) -> Result<()> {
        self.anchor.fe().SetRequestedTheme(match appearance {
            Appearance::System => ElementTheme::Default,
            Appearance::Light => ElementTheme::Light,
            Appearance::Dark => ElementTheme::Dark,
        })
    }

    pub fn anchor(&self) -> &Grid {
        &self.anchor
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        // The island goes before the window it is in.
        if let Ok(source) = self.source.cast::<IClosable>() {
            let _ = source.Close();
        }
    }
}

/// The controls behind one item of the menu.
enum Native {
    Command {
        item: IMenuFlyoutItem,
        /// The mark of a command that sets a state.
        mark: Option<ToggleMenuFlyoutItem>,
        /// What a click reports and the mark the interface gave.
        shown: Rc<RefCell<(TrayAction, bool)>>,
        _click: EventRevoker,
    },
    Submenu {
        item: MenuFlyoutSubItem,
        children: Vec<Native>,
    },
    Group(Rc<Group>),
    Separator,
}

/// One opening of the tray's menu.
pub struct Menu {
    /// Which opening it is, which tells its closing from a later menu's.
    pub serial: u64,
    flyout: MenuFlyout,
    items: Vec<Native>,
    /// It was told to close, and takes no view any more.
    closing: Cell<bool>,
    _closed: EventRevoker,
}

impl Menu {
    /// A menu of `items`; `closed` hears when it has closed.
    pub fn new(
        serial: u64,
        items: &[TrayItem],
        post: Post,
        closed: impl Fn() + 'static,
    ) -> Result<Self> {
        let flyout = MenuFlyout::new()?;
        let padding =
            xaml::resource::<IReference<Thickness>>("MenuFlyoutItemThemePaddingNarrow")?.Value()?;
        let natives = build(items, post, padding, &flyout.Items()?)?;
        let closed = flyout.cast::<IFlyoutBase>()?.Closed(move |_, _| closed())?;
        Ok(Self {
            serial,
            flyout,
            items: natives,
            closing: Cell::new(false),
            _closed: closed,
        })
    }

    /// Shows the menu at `anchor`, whose window is at the tray's icon: WinUI
    /// keeps the menu inside the monitor's work area, so at an icon in the
    /// taskbar it opens above it.
    pub fn show(&self, anchor: &Grid) -> Result<()> {
        self.flyout.ShowAt(anchor, Point { x: 0.0, y: 0.0 })
    }

    /// Tells the menu to close; it takes no view from then on, whose shape
    /// may be another than its own.
    pub fn hide(&self) {
        self.closing.set(true);
        if let Ok(flyout) = self.flyout.cast::<IFlyoutBase>() {
            let _ = flyout.Hide();
        }
    }

    /// Gives the open menu the titles and states of `items`, which have the
    /// shape of those it shows. `false` when it cannot show them in place:
    /// a group whose rows are there has other members now.
    pub fn restyle(&self, items: &[TrayItem]) -> bool {
        if self.closing.get() {
            return true;
        }
        restyle(&self.items, items).unwrap_or_else(|error| {
            log::warn!("WinUI update the tray's menu: {error}");
            false
        })
    }
}

/// Makes the controls of `items`, each with `padding`, in `into`.
fn build(
    items: &[TrayItem],
    post: Post,
    padding: Thickness,
    into: &IVector<MenuFlyoutItemBase>,
) -> Result<Vec<Native>> {
    let mut natives = Vec::with_capacity(items.len());
    for item in items {
        natives.push(match item {
            TrayItem::Command {
                action, checked, ..
            } => {
                let (item, mark): (IMenuFlyoutItem, _) = if action.is_checkable() {
                    let toggle = ToggleMenuFlyoutItem::new()?;
                    into.Append(&toggle)?;
                    (toggle.cast()?, Some(toggle))
                } else {
                    let plain = MenuFlyoutItem::new()?;
                    into.Append(&plain)?;
                    (plain.cast()?, None)
                };
                item.cast::<IControl>()?.SetPadding(padding)?;
                let shown = Rc::new(RefCell::new((action.clone(), *checked)));
                let click = {
                    let (mark, shown) = (mark.clone(), shown.clone());
                    item.Click(move |_, _| {
                        let (action, checked) = shown.borrow().clone();
                        if let Some(mark) = &mark {
                            let _ = mark.SetIsChecked(checked);
                        }
                        post(UiEvent::Tray(action));
                    })?
                };
                Native::Command {
                    item,
                    mark,
                    shown,
                    _click: click,
                }
            }
            TrayItem::Submenu { items, .. } => {
                let entry = MenuFlyoutSubItem::new()?;
                entry.cast::<IControl>()?.SetPadding(padding)?;
                let children = build(items, post, padding, &entry.Items()?)?;
                into.Append(&entry)?;
                Native::Submenu {
                    item: entry,
                    children,
                }
            }
            TrayItem::Group(group) => {
                let group = Group::new(group, post, padding)?;
                into.Append(group.item())?;
                Native::Group(group)
            }
            TrayItem::Separator => {
                into.Append(&MenuFlyoutSeparator::new()?)?;
                Native::Separator
            }
        });
    }
    restyle(&natives, items)?;
    Ok(natives)
}

/// Gives the controls the titles and states of `items`; whether every group
/// could take its own in place.
fn restyle(natives: &[Native], items: &[TrayItem]) -> Result<bool> {
    let mut in_place = true;
    for (native, item) in natives.iter().zip(items) {
        match (native, item) {
            (
                Native::Command {
                    item: entry,
                    mark,
                    shown,
                    ..
                },
                TrayItem::Command {
                    label,
                    action,
                    enabled,
                    checked,
                },
            ) => {
                entry.SetText(label)?;
                entry.cast::<IControl>()?.SetIsEnabled(*enabled)?;
                if let Some(mark) = mark {
                    mark.SetIsChecked(*checked)?;
                }
                *shown.borrow_mut() = (action.clone(), *checked);
            }
            (
                Native::Submenu {
                    item: entry,
                    children,
                },
                TrayItem::Submenu {
                    label,
                    enabled,
                    items,
                },
            ) => {
                entry.SetText(label)?;
                entry.cast::<IControl>()?.SetIsEnabled(*enabled)?;
                in_place &= restyle(children, items)?;
            }
            (Native::Group(group), TrayItem::Group(shown)) => in_place &= group.show(shown)?,
            _ => {}
        }
    }
    Ok(in_place)
}

#[cfg(feature = "test-control")]
pub(super) use test::{enabled, line, loaded};

/// What the test control channel reads and does in the open menu.
#[cfg(feature = "test-control")]
mod test {
    use windows_core::Interface;

    use super::super::super::bindings::{
        DependencyObject, FrameworkElement, FrameworkElementAutomationPeer, IControl,
        IExpandCollapseProvider, IInvokeProvider, IToggleProvider, MenuFlyoutPresenter,
        PatternInterface, UIElement, VisualTreeHelper,
    };
    use super::super::super::xaml::Element;
    use super::{Menu, Native};

    /// One item in the form of `TrayView::lines`: a check, the title, a
    /// latency in brackets and whether the item is disabled.
    pub fn line(
        depth: usize,
        checked: bool,
        title: &str,
        latency: Option<&str>,
        enabled: bool,
    ) -> String {
        format!(
            "{}{}{title}{}{}",
            "  ".repeat(depth),
            if checked { "✓ " } else { "" },
            latency
                .filter(|latency| !latency.is_empty())
                .map_or_else(String::new, |latency| format!(" [{latency}]")),
            if enabled { "" } else { " (disabled)" },
        )
    }

    pub fn enabled(control: &impl Interface) -> bool {
        control
            .cast::<IControl>()
            .and_then(|control| control.IsEnabled())
            .unwrap_or(false)
    }

    /// Whether the control is in a menu that is open.
    pub fn loaded(control: &impl Interface) -> bool {
        control.fe().IsLoaded().unwrap_or(false)
    }

    /// Does what a click on the control does, through the pattern its
    /// automation peer offers: a toggle item's, a plain item's, or a sub
    /// item's, whose menu opens.
    pub fn press(control: &UIElement) -> Result<(), String> {
        let peer = FrameworkElementAutomationPeer::CreatePeerForElement(control)
            .map_err(|error| error.message())?;
        let pattern = |pattern| peer.GetPattern(pattern).ok();
        let done = if let Some(toggle) = pattern(PatternInterface::Toggle) {
            toggle
                .cast::<IToggleProvider>()
                .and_then(|toggle| toggle.Toggle())
        } else if let Some(invoke) = pattern(PatternInterface::Invoke) {
            invoke
                .cast::<IInvokeProvider>()
                .and_then(|invoke| invoke.Invoke())
        } else if let Some(expand) = pattern(PatternInterface::ExpandCollapse) {
            expand
                .cast::<IExpandCollapseProvider>()
                .and_then(|expand| expand.Expand())
        } else {
            return Err("the item takes no click".into());
        };
        done.map_err(|error| error.message())
    }

    impl Native {
        /// The control of the item, which a separator's place needs none of.
        fn control(&self) -> Option<FrameworkElement> {
            match self {
                Self::Command { item, .. } => item.cast().ok(),
                Self::Submenu { item, .. } => item.cast().ok(),
                Self::Group(group) => group.item().cast().ok(),
                Self::Separator => None,
            }
        }
    }

    fn describe(natives: &[Native], depth: usize, lines: &mut Vec<String>) {
        for native in natives {
            match native {
                Native::Command { item, mark, .. } => {
                    let checked = mark
                        .as_ref()
                        .is_some_and(|mark| mark.IsChecked().unwrap_or(false));
                    let title = item.Text().unwrap_or_default();
                    lines.push(line(depth, checked, &title, None, enabled(item)));
                }
                Native::Submenu { item, children } => {
                    let title = format!("{} ▸", item.Text().unwrap_or_default());
                    let mut text = line(depth, false, &title, None, enabled(item));
                    if open(children) {
                        text.push_str(" open");
                    }
                    lines.push(text);
                    describe(children, depth + 1, lines);
                }
                Native::Group(group) => group.describe(depth, lines),
                Native::Separator => lines.push(format!("{}—", "  ".repeat(depth))),
            }
        }
    }

    /// Whether the menu of these items is open.
    fn open(natives: &[Native]) -> bool {
        natives
            .iter()
            .find_map(Native::control)
            .is_some_and(|control| loaded(&control))
    }

    /// The first enabled control titled `title` in a menu that is open.
    fn find(natives: &[Native], title: &str) -> Option<UIElement> {
        natives.iter().find_map(|native| match native {
            Native::Command { item, .. } => {
                (item.Text().is_ok_and(|text| text == title) && enabled(item) && loaded(item))
                    .then(|| item.cast().ok())
                    .flatten()
            }
            Native::Submenu { item, children } => {
                if item.Text().is_ok_and(|text| text == title) && enabled(item) && loaded(item) {
                    item.cast().ok()
                } else {
                    find(children, title)
                }
            }
            Native::Group(group) => group.find(title),
            Native::Separator => None,
        })
    }

    /// A control of the innermost menu that is open.
    fn innermost(natives: &[Native]) -> Option<FrameworkElement> {
        natives
            .iter()
            .find_map(|native| match native {
                Native::Submenu { children, .. } if open(children) => innermost(children),
                Native::Group(group) => group.first_row(),
                _ => None,
            })
            .or_else(|| natives.iter().find_map(Native::control))
    }

    impl Menu {
        /// The controls of the menu as they are, one per line; a submenu
        /// that is open is marked, a group also when it has rows.
        pub fn describe(&self) -> Vec<String> {
            let mut lines = Vec::new();
            describe(&self.items, 0, &mut lines);
            lines
        }

        /// Clicks the first enabled item titled `title` that is shown.
        pub fn click(&self, title: &str) -> Result<(), String> {
            let control =
                find(&self.items, title).ok_or_else(|| format!("no enabled tray item {title}"))?;
            press(&control)
        }

        /// What draws the innermost menu that is open: its presenter.
        pub fn shown(&self) -> Option<UIElement> {
            let mut element: DependencyObject = innermost(&self.items)?.cast().ok()?;
            loop {
                if element.cast::<MenuFlyoutPresenter>().is_ok() {
                    return element.cast().ok();
                }
                element = VisualTreeHelper::GetParent(&element).ok()?;
            }
        }
    }
}
