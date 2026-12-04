//! The menu bar item: a template icon and the tray's menu, which either
//! click on the icon opens. Commands and submenus are standard menu items;
//! a policy group's submenu holds rows of its own (`group.rs`, `row.rs`): a
//! member's latency sits in a column at the end, and choosing the group's
//! latency test keeps the menu open so its results land in place.
//! https://developer.apple.com/library/archive/documentation/Cocoa/Conceptual/MenuList/Articles/ViewsInMenuItems.html
//!
//! A group's rows last from its submenu being asked for them until the
//! tray's menu has closed. The menu's delegate lets them go then: not in
//! `menuDidClose:`, where a menu's items may not change (`NSMenu.h`: "Do
//! not modify the structure of the menu or the menu items from within these
//! callbacks"), but when the run loop is next in its default mode, which is
//! after the tracking that showed the menu and after the action of a chosen
//! item has been sent.
//!
//! A new menu with the same items in the same places changes them in place,
//! so an open menu stays open; any other change closes an open menu and
//! builds it again. Changes reach an open menu through the main queue,
//! which the run loop serves in its tracking mode too.

mod group;
mod row;

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use block2::RcBlock;
use dispatch2::MainThreadBound;
use objc2::rc::Retained;
use objc2::runtime::{AnyObject, NSObject, NSObjectProtocol, ProtocolObject};
use objc2::{define_class, msg_send, AnyThread, DeclaredClass, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSControlStateValueOff, NSControlStateValueOn, NSImage, NSMenu, NSMenuDelegate, NSMenuItem,
    NSStatusBar, NSStatusItem, NSVariableStatusItemLength,
};
use objc2_foundation::{NSArray, NSData, NSDefaultRunLoopMode, NSRunLoop, NSSize, NSString};

use egrio_ui::backend::{TrayAction, TrayItem, TrayView, UiEvent};

use super::target::ActionTarget;
use group::GroupMenu;

/// The menu bar's snowflake: template images AppKit draws in the menu bar's
/// own color, the one without capture at 42% opacity. Each stays still until
/// the state changes.
const ICON: &[u8] = include_bytes!("../../../icons/tray-macos-on.png");
const ICON_OFF: &[u8] = include_bytes!("../../../icons/tray-macos-off.png");

pub struct SessionIvars {
    /// From the menu being about to open until it has closed.
    open: Cell<bool>,
}

define_class!(
    /// The tray menu's delegate, which follows the menu from its opening to
    /// its closing: that long the groups keep the rows they made.
    #[unsafe(super(NSObject))]
    #[name = "EgrioTraySession"]
    #[thread_kind = MainThreadOnly]
    #[ivars = SessionIvars]
    struct Session;

    unsafe impl NSObjectProtocol for Session {}

    unsafe impl NSMenuDelegate for Session {
        #[unsafe(method(menuWillOpen:))]
        fn menu_will_open(&self, _menu: &NSMenu) {
            self.ivars().open.set(true);
        }

        #[unsafe(method(menuDidClose:))]
        fn menu_did_close(&self, menu: &NSMenu) {
            self.ivars().open.set(false);
            let mtm = MainThreadMarker::from(self);
            let closed = MainThreadBound::new(
                (objc2::Message::retain(self), objc2::Message::retain(menu)),
                mtm,
            );
            let release = RcBlock::new(move || {
                let mtm = MainThreadMarker::new().expect("the main run loop");
                let (session, menu) = closed.get(mtm);
                // The menu may be open again by now: its groups keep their
                // rows, which no later `menuNeedsUpdate:` would make again.
                if !session.ivars().open.get() {
                    for group in groups(menu) {
                        group.release();
                    }
                }
            });
            // SAFETY: the block holds only what is bound to the main
            // thread, where the main run loop runs it.
            unsafe {
                NSRunLoop::mainRunLoop()
                    .performInModes_block(&NSArray::from_slice(&[NSDefaultRunLoopMode]), &release);
            }
        }
    }
);

impl Session {
    fn new(mtm: MainThreadMarker) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(SessionIvars {
            open: Cell::new(false),
        });
        unsafe { msg_send![super(this), init] }
    }
}

/// The groups of a menu, wherever among its submenus they are.
fn groups(menu: &NSMenu) -> Vec<Retained<GroupMenu>> {
    let mut found = Vec::new();
    for item in menu.itemArray().iter() {
        let Some(submenu) = item.submenu() else {
            continue;
        };
        match GroupMenu::of(&submenu) {
            Some(group) => found.push(group),
            None => found.extend(groups(&submenu)),
        }
    }
    found
}

/// The views behind one item of the menu.
enum Native {
    Command {
        item: Retained<NSMenuItem>,
        _target: Retained<ActionTarget>,
        action: Rc<RefCell<TrayAction>>,
    },
    Submenu {
        item: Retained<NSMenuItem>,
        children: Vec<Native>,
    },
    Group {
        item: Retained<NSMenuItem>,
        group: Retained<GroupMenu>,
    },
    Separator,
}

pub struct Tray {
    item: Retained<NSStatusItem>,
    view: TrayView,
    post: fn(UiEvent),
    session: Retained<Session>,
    items: Vec<Native>,
}

/// Shows on the status item's button whether traffic goes through Egrio.
fn show_connection(item: &NSStatusItem, mtm: MainThreadMarker, connected: bool) {
    let bytes = if connected { ICON } else { ICON_OFF };
    let image = NSImage::initWithData(NSImage::alloc(), &NSData::with_bytes(bytes));
    if let (Some(button), Some(image)) = (item.button(mtm), image) {
        image.setTemplate(true);
        image.setSize(NSSize::new(22.0, 22.0));
        button.setImage(Some(&image));
    }
}

impl Tray {
    pub fn new(mtm: MainThreadMarker, view: &TrayView, post: fn(UiEvent)) -> Self {
        let item = NSStatusBar::systemStatusBar().statusItemWithLength(NSVariableStatusItemLength);
        show_connection(&item, mtm, view.connected);
        if let Some(button) = item.button(mtm) {
            button.setToolTip(Some(&NSString::from_str(&view.tooltip)));
        }
        let mut tray = Self {
            item,
            view: view.clone(),
            post,
            session: Session::new(mtm),
            items: Vec::new(),
        };
        tray.build(mtm);
        tray
    }

    pub fn update(&mut self, mtm: MainThreadMarker, view: &TrayView) {
        if *view == self.view {
            return;
        }
        if view.connected != self.view.connected {
            show_connection(&self.item, mtm, view.connected);
        }
        let in_place = self.view.same_shape(view);
        self.view = view.clone();
        if in_place {
            restyle(&self.items, &self.view.items);
        } else {
            self.build(mtm);
        }
    }

    /// Gives the status item a new menu. One that is open closes first: its
    /// items lose their targets with the old views.
    fn build(&mut self, mtm: MainThreadMarker) {
        if let Some(menu) = self.item.menu(mtm) {
            menu.cancelTracking();
        }
        let (menu, items) = build_menu(mtm, &self.view.items, self.post);
        menu.setDelegate(Some(ProtocolObject::from_ref(&*self.session)));
        self.item.setMenu(Some(&menu));
        self.items = items;
    }
}

fn build_menu(
    mtm: MainThreadMarker,
    items: &[TrayItem],
    post: fn(UiEvent),
) -> (Retained<NSMenu>, Vec<Native>) {
    let menu = NSMenu::new(mtm);
    // Items take the states the interface gives them.
    menu.setAutoenablesItems(false);
    let mut natives = Vec::new();
    for item in items {
        let native = match item {
            TrayItem::Command { action, .. } => {
                let shared = Rc::new(RefCell::new(action.clone()));
                let pressed = shared.clone();
                let target = ActionTarget::new(mtm, move |_| {
                    post(UiEvent::Tray(pressed.borrow().clone()));
                });
                let entry = unsafe {
                    NSMenuItem::initWithTitle_action_keyEquivalent(
                        NSMenuItem::alloc(mtm),
                        &NSString::new(),
                        Some(ActionTarget::selector()),
                        &NSString::new(),
                    )
                };
                let object: &AnyObject = target.as_ref();
                unsafe { entry.setTarget(Some(object)) };
                menu.addItem(&entry);
                Native::Command {
                    item: entry,
                    _target: target,
                    action: shared,
                }
            }
            TrayItem::Submenu { items, .. } => {
                let entry = NSMenuItem::new(mtm);
                let (submenu, children) = build_menu(mtm, items, post);
                entry.setSubmenu(Some(&submenu));
                menu.addItem(&entry);
                Native::Submenu {
                    item: entry,
                    children,
                }
            }
            TrayItem::Group(group) => {
                let entry = NSMenuItem::new(mtm);
                let group = GroupMenu::new(mtm, group, post);
                entry.setSubmenu(Some(group.menu()));
                menu.addItem(&entry);
                Native::Group { item: entry, group }
            }
            TrayItem::Separator => {
                menu.addItem(&NSMenuItem::separatorItem(mtm));
                Native::Separator
            }
        };
        natives.push(native);
    }
    restyle(&natives, items);
    (menu, natives)
}

/// Gives the views the titles and states of `items`, which have the shape
/// the views were built for.
fn restyle(natives: &[Native], items: &[TrayItem]) {
    for (native, item) in natives.iter().zip(items) {
        match (native, item) {
            (
                Native::Command {
                    item: entry,
                    action: shared,
                    ..
                },
                TrayItem::Command {
                    label,
                    action,
                    enabled,
                    checked,
                },
            ) => {
                entry.setTitle(&NSString::from_str(label));
                entry.setEnabled(*enabled);
                entry.setState(if *checked {
                    NSControlStateValueOn
                } else {
                    NSControlStateValueOff
                });
                *shared.borrow_mut() = action.clone();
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
                let title = NSString::from_str(label);
                entry.setTitle(&title);
                if let Some(submenu) = entry.submenu() {
                    submenu.setTitle(&title);
                }
                entry.setEnabled(*enabled);
                restyle(children, items);
            }
            (Native::Group { item: entry, group }, TrayItem::Group(shown)) => {
                let title = NSString::from_str(&shown.label);
                entry.setTitle(&title);
                group.menu().setTitle(&title);
                entry.setEnabled(shown.enabled);
                group.show(shown);
            }
            _ => {}
        }
    }
}

#[cfg(feature = "test-control")]
impl Tray {
    /// The status item, which test control opens and closes.
    pub fn status_item(&self) -> &NSStatusItem {
        &self.item
    }

    /// Whether the status item currently shows the connected icon.
    pub fn connected(&self) -> bool {
        self.view.connected
    }

    /// What choosing the first enabled item titled `title` does.
    pub fn choice(&self, title: &str) -> Option<TrayAction> {
        self.view.choice(title)
    }

    /// The menu as it is, one item per line: a check, the title, a row's
    /// latency in brackets, whether the item is disabled and whether it is
    /// lit. A group whose submenu has rows is marked and lists them; one
    /// without rows lists what its rows would show.
    pub fn describe(&self, mtm: MainThreadMarker) -> Vec<String> {
        let mut lines = Vec::new();
        if let Some(menu) = self.item.menu(mtm) {
            describe(&menu, 0, &mut lines);
        }
        lines
    }
}

/// One item as test control reads it.
#[cfg(feature = "test-control")]
fn line(
    depth: usize,
    checked: bool,
    title: &str,
    latency: Option<&str>,
    enabled: bool,
    lit: bool,
) -> String {
    format!(
        "{}{}{title}{}{}{}",
        "  ".repeat(depth),
        if checked { "✓" } else { "" },
        latency.map_or_else(String::new, |latency| format!(" [{latency}]")),
        if enabled { "" } else { " disabled" },
        if lit { " lit" } else { "" },
    )
}

#[cfg(feature = "test-control")]
fn describe(menu: &NSMenu, depth: usize, lines: &mut Vec<String>) {
    for item in menu.itemArray().iter() {
        if item.isSeparatorItem() {
            lines.push(format!("{}-", "  ".repeat(depth)));
            continue;
        }
        let (enabled, lit) = (item.isEnabled(), item.isHighlighted());
        if let Some(row) = item
            .view()
            .and_then(|view| view.downcast::<row::MenuRow>().ok())
        {
            let (checked, title, latency) = row.shown();
            lines.push(line(depth, checked, &title, Some(&latency), enabled, lit));
            continue;
        }
        let checked = item.state() == NSControlStateValueOn;
        let title = item.title().to_string();
        lines.push(line(depth, checked, &title, None, enabled, lit));
        let Some(submenu) = item.submenu() else {
            continue;
        };
        match GroupMenu::of(&submenu).map(|group| group.described()) {
            Some((_, true)) => {
                if let Some(last) = lines.last_mut() {
                    last.push_str(" rows");
                }
                describe(&submenu, depth + 1, lines);
            }
            Some((group, false)) => {
                let test = (group.test_label, group.test_enabled);
                lines.push(line(depth + 1, false, test.0, Some(""), test.1, false));
                lines.push(format!("{}-", "  ".repeat(depth + 1)));
                for member in &group.members {
                    let latency = member.latency.map(|latency| latency.text());
                    lines.push(line(
                        depth + 1,
                        member.checked,
                        &member.label(),
                        Some(latency.as_deref().unwrap_or_default()),
                        member.enabled,
                        false,
                    ));
                }
            }
            None => describe(&submenu, depth + 1, lines),
        }
    }
}
