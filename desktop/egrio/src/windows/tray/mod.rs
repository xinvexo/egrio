//! The notification area icon and the tray's menu. The icon belongs to a
//! top-level window that receives its messages ("Notifications and the
//! Notification Area", `NOTIFYICON_VERSION_4`): a click, a right click and
//! the keyboard (Enter or Space on the icon, the context menu key) all open
//! the menu, whose first item shows the main window.
//!
//! The menu is a WinUI `MenuFlyout` (`menu.rs`), built from the latest tray
//! view each time it opens and shown from a XAML island in the icon's
//! window. While a menu is open the window stands at the icon: a pixel in
//! size, see-through and passing clicks on, yet shown, as WinUI renders
//! only while a window of its own or an island's is visible
//! (`CCoreServices::IsXamlVisible` and `OnVisibilityChanged` in
//! microsoft-ui-xaml) and the app may have none open, and in the
//! foreground, as the island closes its menus when its window loses the
//! focus (`CXamlIslandRoot::OnIslandLostFocus`), which is how a click
//! anywhere else dismisses the menu. Once the menu has closed the window
//! is hidden again, and Windows activates another (`ShowWindow`, `SW_HIDE`).
//!
//! A view that comes while the menu is open goes into its items where it
//! has the same shape, so the results of a group's latency test come into
//! the rows the user is looking at; a view of another shape, or one whose
//! group has other members than the rows shown, closes the menu, and the
//! next one opens from it.
//!
//! When Explorer restarts, the `TaskbarCreated` message has the icon added
//! again. When the session ends (sign-out, restart, shutdown), the window's
//! `WM_ENDSESSION` quits as the tray's Quit does and waits, pumping the
//! thread's messages, until the quit's cleanup has restored the network
//! settings or a few seconds have passed: the process may end at any time
//! after the message returns ("Shutting Down", `WM_ENDSESSION`). The quit
//! then ends the process from inside that wait (`session_ending`), as
//! ending the WinUI application there would wait on the very message loop
//! the wait runs in.

mod group;
mod menu;

use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use windows_core::{Result, PCWSTR};

use egrio_ui::backend::{Appearance, TrayView, UiEvent};

use super::bindings::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetModuleHandleW,
    MsgWaitForMultipleObjects, PeekMessageW, RegisterClassExW, RegisterWindowMessageW,
    SetForegroundWindow, SetLayeredWindowAttributes, SetWindowPos, Shell_NotifyIconW, ShowWindow,
    TranslateMessage, HWND, HWND_TOPMOST, LPARAM, LRESULT, LWA_ALPHA, MSG, NIF_ICON, NIF_MESSAGE,
    NIF_SHOWTIP, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIM_SETVERSION, NIN_KEYSELECT,
    NIN_SELECT, NOTIFYICONDATAW, NOTIFYICONDATAW_0, NOTIFYICON_VERSION_4, PM_REMOVE, POINT,
    QS_ALLINPUT, SWP_NOACTIVATE, SWP_NOSIZE, SWP_SHOWWINDOW, SW_HIDE, WM_CONTEXTMENU,
    WM_ENDSESSION, WM_USER, WNDCLASSEXW, WPARAM, WS_EX_LAYERED, WS_EX_TOOLWINDOW, WS_EX_TOPMOST,
    WS_EX_TRANSPARENT, WS_POPUP,
};
use super::hwnd::AppIcon;
use super::surface::Post;
use menu::{Host, Menu};

const CLASS: &str = "EgrioTray";
const CALLBACK_MESSAGE: u32 = WM_USER as u32 + 1;
const ICON_ID: u32 = 1;
/// How long an ending session waits for the quit's cleanup, within the
/// time Windows gives an app before it lists it as blocking.
const SESSION_END_WAIT: Duration = Duration::from_secs(4);

struct State {
    hwnd: HWND,
    view: TrayView,
    post: Post,
    taskbar_created: u32,
    /// The icon while traffic goes through Egrio, and while none does.
    icon: Option<AppIcon>,
    icon_off: Option<AppIcon>,
    /// The menu that is open, or is about to be, until it has closed.
    menu: Option<Rc<Menu>>,
    /// How many menus have opened, which numbers them.
    opened: u64,
    /// The island the menus open from; it goes after them.
    host: Host,
}

thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
    static SESSION_ENDING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Drops cached tray XAML styles and state before `DXamlCore` tears down.
pub fn clear_tls() {
    group::clear_tls();
    STATE.with(|slot| *slot.borrow_mut() = None);
}

/// The session is ending, and the quit runs inside the window's wait.
pub fn session_ending() -> bool {
    SESSION_ENDING.with(std::cell::Cell::get)
}

pub struct Tray;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// The tooltip as the notification area takes it: at most 127 UTF-16 units,
/// never splitting a surrogate pair at the boundary.
fn tip(text: &str) -> [u16; 128] {
    let mut tip = [0u16; 128];
    let mut used = 0;
    for ch in text.chars() {
        let len = ch.len_utf16();
        if used + len > 127 {
            break;
        }
        ch.encode_utf16(&mut tip[used..used + len]);
        used += len;
    }
    tip
}

fn icon_data(state: &State) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: state.hwnd,
        uID: ICON_ID,
        uFlags: (NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP) as u32,
        uCallbackMessage: CALLBACK_MESSAGE,
        hIcon: if state.view.connected {
            &state.icon
        } else {
            &state.icon_off
        }
        .as_ref()
        .map_or(std::ptr::null_mut(), AppIcon::raw),
        szTip: tip(&state.view.tooltip),
        ..Default::default()
    }
}

fn add_icon(state: &State) {
    let data = icon_data(state);
    let version = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: state.hwnd,
        uID: ICON_ID,
        Anonymous: NOTIFYICONDATAW_0 {
            uVersion: NOTIFYICON_VERSION_4 as u32,
        },
        ..Default::default()
    };
    // SAFETY: filled structures of the documented size.
    unsafe {
        if !Shell_NotifyIconW(NIM_ADD as u32, &data).as_bool()
            || !Shell_NotifyIconW(NIM_SETVERSION as u32, &version).as_bool()
        {
            log::warn!(
                "add the notification area icon: {}",
                std::io::Error::last_os_error()
            );
        }
    }
}

/// The icon's window: a pixel that shows nothing and takes no click, which
/// is shown only while a menu is open.
fn create_window() -> Result<HWND> {
    let class = wide(CLASS);
    // SAFETY: the class and window name outlive the calls; the window
    // procedure is a plain function.
    let hwnd = unsafe {
        let instance = GetModuleHandleW(PCWSTR::null());
        let description = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(window_proc),
            hInstance: instance,
            lpszClassName: PCWSTR(class.as_ptr()),
            ..std::mem::zeroed()
        };
        RegisterClassExW(&description);
        // A top-level window: message-only windows do not get the
        // broadcast `TaskbarCreated`. It stays out of the taskbar and
        // above it, where the icon is.
        CreateWindowExW(
            (WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_LAYERED | WS_EX_TRANSPARENT) as u32,
            PCWSTR(class.as_ptr()),
            PCWSTR(class.as_ptr()),
            WS_POPUP,
            0,
            0,
            1,
            1,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            instance,
            std::ptr::null(),
        )
    };
    if hwnd.is_null() {
        return Err(windows_core::Error::from_thread());
    }
    // SAFETY: the window just created; an opacity of none.
    unsafe {
        let _ = SetLayeredWindowAttributes(hwnd, 0, 0, LWA_ALPHA as u32);
    }
    Ok(hwnd)
}

impl Tray {
    pub fn new(view: &TrayView, appearance: Appearance, post: Post) -> Result<Self> {
        let hwnd = create_window()?;
        let host = match Host::new(hwnd, appearance) {
            Ok(host) => host,
            Err(error) => {
                // SAFETY: the window this created.
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
                return Err(error);
            }
        };
        let name = wide("TaskbarCreated");
        // SAFETY: a NUL-terminated name.
        let taskbar_created = unsafe { RegisterWindowMessageW(PCWSTR(name.as_ptr())) };
        let state = State {
            hwnd,
            view: view.clone(),
            post,
            taskbar_created,
            icon: AppIcon::tray(true),
            icon_off: AppIcon::tray(false),
            menu: None,
            opened: 0,
            host,
        };
        add_icon(&state);
        STATE.with(|slot| *slot.borrow_mut() = Some(state));
        Ok(Self)
    }

    pub fn update(&self, view: &TrayView) {
        let open = STATE.with(|slot| {
            let mut slot = slot.borrow_mut();
            let state = slot.as_mut()?;
            let changed =
                state.view.tooltip != view.tooltip || state.view.connected != view.connected;
            let in_place = state.view.same_shape(view);
            state.view = view.clone();
            if changed {
                let data = icon_data(state);
                // SAFETY: a filled structure of the documented size.
                unsafe {
                    let _ = Shell_NotifyIconW(NIM_MODIFY as u32, &data);
                }
            }
            state.menu.clone().map(|menu| (menu, in_place))
        });
        if let Some((menu, in_place)) = open {
            if !(in_place && menu.restyle(&view.items)) {
                menu.hide();
            }
        }
    }

    /// The look the next menu opens with.
    pub fn set_appearance(&self, appearance: Appearance) -> Result<()> {
        STATE.with(|slot| match slot.borrow().as_ref() {
            Some(state) => state.host.set_appearance(appearance),
            None => Ok(()),
        })
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        close_menu();
        if let Some(state) = STATE.with(|slot| slot.borrow_mut().take()) {
            let data = icon_data(&state);
            let hwnd = state.hwnd;
            // SAFETY: the icon this added.
            unsafe {
                let _ = Shell_NotifyIconW(NIM_DELETE as u32, &data);
            }
            // The menus and the island go before the window they are in.
            drop(state);
            // SAFETY: the window this created.
            unsafe {
                let _ = DestroyWindow(hwnd);
            }
        }
    }
}

/// Opens the menu of the latest view at `at`, where the icon is. A menu
/// that is open gives way to it: WinUI closes that one and then opens this
/// (`FlyoutBase::CheckAndHandleOpenFlyout`), so a click on the icon always
/// ends with a menu at it.
fn open(at: POINT) {
    let Some((hwnd, view, post, serial)) = STATE.with(|slot| {
        let mut slot = slot.borrow_mut();
        let state = slot.as_mut()?;
        state.opened += 1;
        Some((state.hwnd, state.view.clone(), state.post, state.opened))
    }) else {
        return;
    };
    // The event comes from inside WinUI's closing of the menu; what
    // follows it lets the menu go and hides the window, after that.
    let on_closed = move || super::later(move || closed(serial));
    let menu = match Menu::new(serial, &view.items, post, on_closed) {
        Ok(menu) => Rc::new(menu),
        Err(error) => {
            log::warn!("WinUI build the tray's menu: {error}");
            return;
        }
    };
    // SAFETY: the window this owns. It comes to the icon and to the
    // foreground, which the window of a notification icon's menu takes
    // before the menu opens (`TrackPopupMenuEx`, remarks).
    unsafe {
        let _ = SetWindowPos(
            hwnd,
            HWND_TOPMOST,
            at.x,
            at.y,
            0,
            0,
            (SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW) as u32,
        );
        let _ = SetForegroundWindow(hwnd);
    }
    // The menu this takes the place of lives until this one is shown.
    let Some((anchor, _replaced)) = STATE.with(|slot| {
        let mut slot = slot.borrow_mut();
        let state = slot.as_mut()?;
        let replaced = state.menu.replace(menu.clone());
        Some((state.host.anchor().clone(), replaced))
    }) else {
        return;
    };
    if let Err(error) = menu.show(&anchor) {
        log::warn!("WinUI show the tray's menu: {error}");
        closed(serial);
    }
}

/// Tells the open menu to close.
fn close_menu() {
    let menu = STATE.with(|slot| slot.borrow().as_ref()?.menu.clone());
    if let Some(menu) = menu {
        menu.hide();
    }
}

/// The menu numbered `serial` has closed: it goes, and the window hides.
/// A menu that another has taken the place of is not heard of here.
fn closed(serial: u64) {
    let done = STATE.with(|slot| {
        let mut slot = slot.borrow_mut();
        let state = slot.as_mut()?;
        if state.menu.as_ref()?.serial != serial {
            return None;
        }
        Some((state.menu.take(), state.hwnd))
    });
    if let Some((_menu, hwnd)) = done {
        // SAFETY: the window this owns.
        unsafe {
            let _ = ShowWindow(hwnd, SW_HIDE);
        }
    }
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let known = STATE.with(|slot| {
        slot.try_borrow().ok().and_then(|state| {
            state
                .as_ref()
                .map(|state| (state.taskbar_created, state.post))
        })
    });
    if let Some((taskbar_created, post)) = known {
        if message == taskbar_created {
            STATE.with(|slot| {
                if let Some(state) = slot.borrow().as_ref() {
                    add_icon(state);
                }
            });
            return 0;
        }
        if message == CALLBACK_MESSAGE {
            // Version 4: the event in the low word of `lparam`.
            if matches!(
                (lparam as u32 & 0xffff) as i32,
                NIN_SELECT | NIN_KEYSELECT | WM_CONTEXTMENU
            ) {
                open(icon_point(wparam));
            }
            return 0;
        }
        // `wparam` is nonzero when the session really ends.
        if message == WM_ENDSESSION as u32 && wparam != 0 {
            end_session(post);
            return 0;
        }
    }
    // SAFETY: the arguments Windows passed in.
    unsafe { DefWindowProcW(hwnd, message, wparam, lparam) }
}

/// Quits and keeps the thread's messages moving, which carry the quit
/// through the runtime until `WindowsBackend::exit` ends the process or the
/// wait is over.
fn end_session(post: Post) {
    log::info!("the session is ending; quitting");
    SESSION_ENDING.with(|ending| ending.set(true));
    post(UiEvent::QuitRequested);
    let deadline = Instant::now() + SESSION_END_WAIT;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            log::warn!("the session ended before the quit's cleanup finished");
            return;
        }
        let mut message = MSG::default();
        // SAFETY: a message structure for this thread's queue.
        unsafe {
            while PeekMessageW(&mut message, std::ptr::null_mut(), 0, 0, PM_REMOVE as u32).as_bool()
            {
                let _ = TranslateMessage(&message);
                DispatchMessageW(&message);
            }
            MsgWaitForMultipleObjects(
                0,
                std::ptr::null(),
                false.into(),
                left.as_millis().min(50) as u32,
                QS_ALLINPUT as u32,
            );
        }
    }
}

/// Where the shell says the icon is, which version 4 of the notification
/// puts in the message's `wparam`: `NOTIFYICONDATA`, `uCallbackMessage`
/// names it for `NIN_SELECT` and `NIN_KEYSELECT`, and Microsoft's
/// NotificationIcon sample reads it for `WM_CONTEXTMENU`. The keyboard
/// opens the menu there too, where the pointer may be anywhere else.
fn icon_point(wparam: usize) -> POINT {
    POINT {
        x: i32::from(wparam as u16 as i16),
        y: i32::from((wparam >> 16) as u16 as i16),
    }
}

/// What the test control channel reads and does with the tray.
#[cfg(feature = "test-control")]
pub(super) mod test {
    use std::rc::Rc;

    use egrio_ui::backend::TrayView;

    use super::super::bindings::POINT;
    use super::super::surface::Post;
    pub use super::menu::Menu;
    use super::STATE;

    /// The tray's menu as the interface last described it, and whom its
    /// items report to.
    pub fn view() -> Option<(TrayView, Post)> {
        STATE.with(|slot| {
            slot.borrow()
                .as_ref()
                .map(|state| (state.view.clone(), state.post))
        })
    }

    /// The open menu.
    pub fn menu() -> Option<Rc<Menu>> {
        STATE.with(|slot| slot.borrow().as_ref()?.menu.clone())
    }

    /// Opens the menu at a point of the screen, as the icon's messages do
    /// at the icon.
    pub fn open(x: i32, y: i32) {
        super::open(POINT { x, y });
    }

    /// Closes the open menu.
    pub fn close() {
        super::close_menu();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tooltip_is_cut_to_what_the_shell_takes() {
        let long = "x".repeat(200);
        let tip = tip(&long);
        assert_eq!(tip[126], u16::from(b'x'));
        assert_eq!(tip[127], 0);
    }

    #[test]
    fn tooltip_never_splits_utf16_surrogate_pair() {
        // 126 ASCII units followed by a 2-unit emoji: must stop at 126 rather
        // than leaving a lone high surrogate in slot 126.
        let boundary = format!("{}😀", "a".repeat(126));
        let cut = tip(&boundary);
        assert_eq!(cut[125], u16::from(b'a'));
        assert_eq!(cut[126], 0);
        assert_eq!(cut[127], 0);

        // 125 ASCII units + 2-unit emoji = 127 UTF-16 units: fits whole.
        let exact = format!("{}😀", "a".repeat(125));
        let kept = tip(&exact);
        let expected: Vec<u16> = "😀".encode_utf16().collect();
        assert_eq!(kept[125], expected[0]);
        assert_eq!(kept[126], expected[1]);
        assert_eq!(kept[127], 0);
    }
}
