//! A policy group's submenu and its rows: the latency test's, a separator
//! and the members'. A profile from a subscription lists every node in most
//! of its groups, so a group has rows only once its submenu is asked for
//! them, and until the tray's menu has closed.
//!
//! The submenu's delegate makes the rows in `menuNeedsUpdate:`, where a
//! delegate may add and remove items (`NSMenuDelegate`,
//! "menuNeedsUpdate(_:)": "Invoked when a menu is about to be displayed at
//! the start of a tracking session"). A submenu gets it before it first
//! shows and not again when it shows a second time while the tray's menu
//! stays open, so the rows last until the tray's menu has closed, when
//! `mod.rs` lets them go.
//!
//! A row's item carries the row's title, which type select goes by, and an
//! action whose target is the group. The row sends it when it is chosen: by
//! a click, by the keyboard or through accessibility (`row.rs`).

use std::borrow::Cow;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use objc2::rc::Retained;
use objc2::runtime::{AnyObject, NSObject, NSObjectProtocol, ProtocolObject};
use objc2::{define_class, msg_send, sel, DeclaredClass, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{NSMenu, NSMenuDelegate, NSMenuItem};
use objc2_foundation::NSString;

use egrio_ui::backend::{TrayGroup, TrayMember, UiEvent};

use super::row::{MenuRow, RowLook};

pub struct GroupIvars {
    post: fn(UiEvent),
    /// The group's submenu, whose items are the rows'.
    menu: Retained<NSMenu>,
    group: RefCell<Arc<TrayGroup>>,
    /// The test's row, then the members'; none until the submenu is asked
    /// for them and after the tray's menu has closed.
    rows: RefCell<Vec<Retained<MenuRow>>>,
}

define_class!(
    /// A policy group's submenu, the delegate that fills it and the target
    /// of its rows' items.
    #[unsafe(super(NSObject))]
    #[name = "EgrioTrayGroup"]
    #[thread_kind = MainThreadOnly]
    #[ivars = GroupIvars]
    pub struct GroupMenu;

    unsafe impl NSObjectProtocol for GroupMenu {}

    unsafe impl NSMenuDelegate for GroupMenu {
        #[unsafe(method(menuNeedsUpdate:))]
        fn menu_needs_update(&self, _menu: &NSMenu) {
            self.fill();
        }
    }

    impl GroupMenu {
        /// The action of a row's item, whose tag is the row's place.
        #[unsafe(method(chooseRow:))]
        fn choose_row(&self, item: &NSMenuItem) {
            self.choose(item.tag() as usize);
        }
    }
);

impl GroupMenu {
    pub fn new(mtm: MainThreadMarker, group: &Arc<TrayGroup>, post: fn(UiEvent)) -> Retained<Self> {
        let menu = NSMenu::new(mtm);
        // Items take the states the interface gives them.
        menu.setAutoenablesItems(false);
        let this = Self::alloc(mtm).set_ivars(GroupIvars {
            post,
            menu,
            group: RefCell::new(group.clone()),
            rows: RefCell::new(Vec::new()),
        });
        let this: Retained<Self> = unsafe { msg_send![super(this), init] };
        this.ivars()
            .menu
            .setDelegate(Some(ProtocolObject::from_ref(&*this)));
        this
    }

    /// The group whose submenu `menu` is.
    pub fn of(menu: &NSMenu) -> Option<Retained<Self>> {
        let delegate = menu.delegate()?;
        let object: &AnyObject = (*delegate).as_ref();
        object.downcast_ref::<Self>().map(objc2::Message::retain)
    }

    pub fn menu(&self) -> &NSMenu {
        &self.ivars().menu
    }

    /// Makes the rows, unless the submenu has them.
    fn fill(&self) {
        let ivars = self.ivars();
        if !ivars.rows.borrow().is_empty() {
            return;
        }
        let mtm = MainThreadMarker::from(self);
        let group = ivars.group.borrow().clone();
        let titles: Vec<Cow<'_, str>> = std::iter::once(group.test_label.into())
            .chain(group.members.iter().map(TrayMember::label))
            .collect();
        let look = Rc::new(RowLook::of(&ivars.menu, &titles));
        let target: &AnyObject = self.as_ref();
        let mut rows = Vec::with_capacity(titles.len());
        for (place, title) in titles.iter().enumerate() {
            let title = NSString::from_str(title);
            let row = MenuRow::new(mtm, &look, &title, place > 0);
            let entry = unsafe {
                NSMenuItem::initWithTitle_action_keyEquivalent(
                    NSMenuItem::alloc(mtm),
                    &title,
                    Some(sel!(chooseRow:)),
                    &NSString::new(),
                )
            };
            // SAFETY: the group implements the action, which takes the item.
            unsafe { entry.setTarget(Some(target)) };
            entry.setTag(place as isize);
            entry.setView(Some(&row));
            ivars.menu.addItem(&entry);
            if place == 0 {
                ivars.menu.addItem(&NSMenuItem::separatorItem(mtm));
            }
            rows.push(row);
        }
        *ivars.rows.borrow_mut() = rows;
        self.restyle(None);
    }

    /// Lets the rows go.
    pub fn release(&self) {
        let ivars = self.ivars();
        ivars.menu.removeAllItems();
        ivars.rows.borrow_mut().clear();
    }

    /// Takes the group as it now is. A submenu with rows shows it at once:
    /// in its rows when they stand for the same members, in new rows
    /// otherwise.
    pub fn show(&self, group: &Arc<TrayGroup>) {
        let ivars = self.ivars();
        let before = ivars.group.replace(group.clone());
        if ivars.rows.borrow().is_empty() || Arc::ptr_eq(&before, group) {
            return;
        }
        let same_members = before.members.len() == group.members.len()
            && before
                .members
                .iter()
                .zip(&group.members)
                .all(|(old, new)| old.name == new.name && old.badge == new.badge);
        if same_members {
            self.restyle(Some(&before));
        } else {
            self.release();
            self.fill();
        }
    }

    /// Gives the rows what the group shows: every row its states, or, to
    /// rows that showed `before`, what has changed since, which for the
    /// test's row may be its title.
    fn restyle(&self, before: Option<&TrayGroup>) {
        let ivars = self.ivars();
        let group = ivars.group.borrow();
        let rows = ivars.rows.borrow();
        let Some((test, members)) = rows.split_first() else {
            return;
        };
        if before.is_some_and(|before| before.test_label != group.test_label) {
            test.retitle(&NSString::from_str(group.test_label));
        }
        if before.map(|before| before.test_enabled) != Some(group.test_enabled) {
            test.show(group.test_enabled, false, None);
        }
        for (index, (row, member)) in members.iter().zip(&group.members).enumerate() {
            if before.and_then(|before| before.members.get(index)) != Some(member) {
                row.show(member.enabled, member.checked, member.latency);
            }
        }
    }

    /// What choosing the row at `place` does: the group's latency test,
    /// whose results come back into the menu, which stays open for them, or
    /// the choice of a member, which closes the menu as any item does.
    fn choose(&self, place: usize) {
        let ivars = self.ivars();
        let group = ivars.group.borrow().clone();
        let action = match place.checked_sub(1) {
            None => group.test(),
            Some(index) => {
                let Some(member) = group.members.get(index) else {
                    return;
                };
                ivars.menu.cancelTracking();
                group.select(member)
            }
        };
        (ivars.post)(UiEvent::Tray(action));
    }

    /// The group as the interface last described it, and whether its
    /// submenu has rows, for test control.
    #[cfg(feature = "test-control")]
    pub fn described(&self) -> (Arc<TrayGroup>, bool) {
        let ivars = self.ivars();
        (
            ivars.group.borrow().clone(),
            !ivars.rows.borrow().is_empty(),
        )
    }
}
