//! The contract a platform backend implements: realize the main window's
//! shell and the editor window's, and their content trees, apply patches,
//! show the tray, and report the user's actions back as [`UiEvent`]s. The
//! shells' parts (sidebar, toolbar, drawer, the editor's commands) are fixed
//! semantic pieces each platform places its own way; the page, the drawer,
//! a dialog and the editor's content are component trees.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::Arc;

use egrio_core::TrafficPolicyMode;
use egrio_platform::CaptureLayer;

use crate::latency::{milliseconds_text, milliseconds_tone};
use crate::messages::Level;
use crate::node::{Icon, SortDirection, Tone};
use crate::order::Move;
use crate::reconcile::{Mounted, NodeId, Patch};
use crate::state::Section;

/// The narrowest the page pane gets, its margins included: the widest page's
/// fixed parts, the grouped connections table's columns beside its group
/// list, fit at this width.
pub const PAGE_MIN_WIDTH: f64 = 780.0;

/// The message panel's width. It drops from the message capsule, which is
/// as wide while the panel is open and never wider when it expands.
pub const DRAWER_WIDTH: f64 = 400.0;

/// The tallest the message panel gets; it is as tall as its messages up to
/// this, or the window's bottom margin, and scrolls past it.
pub const DRAWER_HEIGHT: f64 = 480.0;

/// What the main window shows around its content.
#[derive(Debug, Clone, PartialEq)]
pub struct MainView {
    /// The page title, which the window carries.
    pub title: String,
    pub nav: Vec<NavItem>,
    pub section: Section,
    pub toolbar: ToolbarView,
    pub drawer_open: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NavItem {
    pub section: Section,
    pub label: String,
    pub icon: Icon,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ToolbarView {
    /// Absent where the platform has no system proxy layer.
    pub system_proxy: Option<CaptureToggle>,
    pub tun: CaptureToggle,
    pub policy: PolicyControl,
    pub messages: MessagesButton,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToggleState {
    Idle,
    /// The switch is changing this layer.
    Pending,
    /// Something stopped the layer on its own.
    Warning,
}

/// A capture layer's switch in the toolbar: its label never changes, a
/// status mark carries the state.
#[derive(Debug, Clone, PartialEq)]
pub struct CaptureToggle {
    pub label: String,
    pub on: bool,
    pub state: ToggleState,
    pub enabled: bool,
    pub tooltip: Option<String>,
}

/// The traffic mode: rule, global or direct.
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyControl {
    /// The menu's label when there is no active profile.
    pub label: String,
    pub labels: [String; 3],
    pub selected: Option<usize>,
    pub enabled: bool,
    pub tooltip: Option<String>,
}

impl PolicyControl {
    pub fn menu_label(&self) -> &str {
        self.selected
            .map_or(&self.label, |index| &self.labels[index])
    }
}

/// The message capsule right after the page title, always there: a small
/// capsule with the bell and the number of messages the panel holds, which
/// keep one size and place in every state. With unread messages it stays
/// expanded into the free space after it, tinted by the most severe of them
/// and showing the newest one cut to one line, until they are read; only the
/// free space changes, so nothing else moves. Pressing it opens or closes the
/// message panel, which is the capsule's own surface grown out of it: it
/// widens to [`DRAWER_WIDTH`] and grows down over the page under the bell and
/// the number, which head it, and shrinks back into the capsule when the
/// panel closes. The open panel reads what arrives, so nothing is unread then.
#[derive(Debug, Clone, PartialEq)]
pub struct MessagesButton {
    pub label: String,
    /// The messages the panel holds.
    pub count: usize,
    /// The most severe unread message's level, which tints the capsule.
    pub level: Option<Level>,
    /// The newest unread message.
    pub preview: Option<MessagePreview>,
    /// The drawer is open.
    pub open: bool,
}

impl MessagesButton {
    /// Unread messages' tone while the panel is closed.
    pub fn alert_tone(&self) -> Option<Tone> {
        if self.open || self.preview.is_none() {
            return None;
        }
        Some(match self.level {
            Some(Level::Error) => Tone::Danger,
            Some(Level::Warning) => Tone::Warning,
            Some(Level::Info) | None => Tone::Accent,
        })
    }

    /// The unread preview shown on the closed capsule.
    pub fn active_preview(&self) -> Option<&MessagePreview> {
        self.alert_tone().and(self.preview.as_ref())
    }

    /// Hover help for the capsule.
    pub fn tooltip(&self) -> &str {
        self.active_preview()
            .map_or(self.label.as_str(), |preview| preview.help.as_str())
    }

    /// Accessible name for the capsule.
    pub fn accessible_name(&self) -> String {
        let mut parts = vec![self.label.as_str()];
        let count;
        if self.count > 0 {
            count = self.count.to_string();
            parts.push(&count);
        }
        if let Some(preview) = self.active_preview() {
            parts.push(&preview.text);
        }
        parts.join(", ")
    }

    /// Width of the closed capsule showing only the bell and optional count
    /// (`count_width` includes the gap before the count).
    pub fn compact_width(&self, padding: f64, bell: f64, count_width: f64) -> f64 {
        padding * 2.0 + bell + if self.count > 0 { count_width } else { 0.0 }
    }

    /// Width of the open message panel within `room`, bounded by
    /// [`DRAWER_WIDTH`] and never narrower than `compact`.
    pub fn open_width(compact: f64, room: f64) -> f64 {
        DRAWER_WIDTH.min(room).max(compact).ceil()
    }

    /// Target width of the capsule: [`Self::open_width`] while open, expanded
    /// by `preview_extra` up to the open panel bound while an unread preview is
    /// active, or `compact` otherwise.
    pub fn target_width(&self, compact: f64, preview_extra: f64, room: f64) -> f64 {
        let limit = DRAWER_WIDTH.min(room).max(compact);
        if self.open {
            limit.ceil()
        } else if self.active_preview().is_some() {
            (compact + preview_extra).min(limit).ceil()
        } else {
            compact.ceil()
        }
    }
}

/// The newest unread message as the capsule shows it: one line, cut at its
/// end where it does not fit.
#[derive(Debug, Clone, PartialEq)]
pub struct MessagePreview {
    /// The title and the first line of the detail, which the capsule shows.
    pub text: String,
    /// The title and the whole detail, the capsule's help.
    pub help: String,
}

/// What the editor window shows around its text, all of it in the window's
/// title bar: the profile's name, whether the text has unsaved changes, and
/// the window's commands. Everything under the title bar is the text.
#[derive(Debug, Clone, PartialEq)]
pub struct EditorView {
    pub title: String,
    /// The text differs from the saved profile.
    pub edited: bool,
    /// The commands in the order they read, which the platform places in
    /// its title bar beside the window's buttons.
    pub commands: Vec<EditorCommand>,
}

impl EditorView {
    /// Whether the command that does `action` can run now.
    pub fn enabled(&self, action: EditorAction) -> bool {
        self.commands
            .iter()
            .any(|command| command.action == action && command.enabled)
    }
}

/// A command of the editor window: what it does, what it is called and
/// whether it can run now. [`EditorAction::Save`] is the window's main
/// command, which the platform also puts on its save shortcut.
#[derive(Debug, Clone, PartialEq)]
pub struct EditorCommand {
    pub action: EditorAction,
    pub label: String,
    pub enabled: bool,
}

/// The app menu's items where the platform has an app menu (macOS).
#[derive(Debug, Clone, PartialEq)]
pub struct MenuView {
    pub hide: String,
    pub quit: String,
    /// The file menu, whose items are the editor window's Save and Revert.
    pub file: String,
    pub save: String,
    pub revert: String,
    pub edit: String,
    pub undo: String,
    pub redo: String,
    pub cut: String,
    pub copy: String,
    pub paste: String,
    pub select_all: String,
    pub window: String,
    pub minimize: String,
    pub close: String,
}

/// The app's light or dark look: the system's, or one of them pinned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Appearance {
    System,
    Light,
    Dark,
}

/// The tray's menu: its items in order, which the platform renders as its
/// tray menu.
#[derive(Debug, Clone, PartialEq)]
pub struct TrayView {
    pub tooltip: String,
    /// Whether traffic goes through Egrio, the system proxy or TUN mode on:
    /// the icon is plain then and dimmed or gray otherwise.
    pub connected: bool,
    pub items: Vec<TrayItem>,
}

impl TrayView {
    /// The menu as text, one item per line: a check, the title, a member's
    /// latency in brackets and whether the item is disabled, a submenu's
    /// items indented under it. A host whose menu is not a tree of its own
    /// views describes it to its test control channel with this.
    pub fn lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        tray_lines(&self.items, 0, &mut lines);
        lines
    }

    /// What choosing the first enabled item titled `title` does.
    pub fn choice(&self, title: &str) -> Option<TrayAction> {
        tray_choice(&self.items, title)
    }

    /// Whether `other` has the same items in the same places, whatever
    /// their titles and states, and whatever members their groups have: a
    /// platform's menu then takes it in place, so an open menu stays open.
    pub fn same_shape(&self, other: &Self) -> bool {
        same_tray_shape(&self.items, &other.items)
    }
}

fn same_tray_shape(old: &[TrayItem], new: &[TrayItem]) -> bool {
    old.len() == new.len()
        && old.iter().zip(new).all(|pair| match pair {
            (TrayItem::Command { action: a, .. }, TrayItem::Command { action: b, .. }) => a == b,
            (TrayItem::Submenu { items: a, .. }, TrayItem::Submenu { items: b, .. }) => {
                same_tray_shape(a, b)
            }
            (TrayItem::Group(a), TrayItem::Group(b)) => {
                a.profile_id == b.profile_id && a.group_id == b.group_id
            }
            (TrayItem::Separator, TrayItem::Separator) => true,
            _ => false,
        })
}

fn tray_lines(items: &[TrayItem], depth: usize, lines: &mut Vec<String>) {
    let indent = "  ".repeat(depth);
    let check = |checked: bool| if checked { "✓ " } else { "" };
    let disabled = |enabled: bool| if enabled { "" } else { " (disabled)" };
    for item in items {
        match item {
            TrayItem::Command {
                label,
                enabled,
                checked,
                ..
            } => lines.push(format!(
                "{indent}{}{label}{}",
                check(*checked),
                disabled(*enabled)
            )),
            TrayItem::Submenu {
                label,
                enabled,
                items,
            } => {
                lines.push(format!("{indent}{label} ▸{}", disabled(*enabled)));
                tray_lines(items, depth + 1, lines);
            }
            TrayItem::Group(group) => {
                lines.push(format!(
                    "{indent}{} ▸{}",
                    group.label,
                    disabled(group.enabled)
                ));
                lines.push(format!(
                    "{indent}  {}{}",
                    group.test_label,
                    disabled(group.test_enabled)
                ));
                lines.push(format!("{indent}  —"));
                for member in &group.members {
                    let latency = member
                        .latency
                        .map(|latency| format!(" [{}]", latency.text()))
                        .unwrap_or_default();
                    lines.push(format!(
                        "{indent}  {}{}{latency}{}",
                        check(member.checked),
                        member.label(),
                        disabled(member.enabled)
                    ));
                }
            }
            TrayItem::Separator => lines.push(format!("{indent}—")),
        }
    }
}

fn tray_choice(items: &[TrayItem], title: &str) -> Option<TrayAction> {
    items.iter().find_map(|item| match item {
        TrayItem::Command {
            label,
            action,
            enabled: true,
            ..
        } if label == title => Some(action.clone()),
        TrayItem::Submenu { items, .. } => tray_choice(items, title),
        TrayItem::Group(group) if group.test_enabled && group.test_label == title => {
            Some(group.test())
        }
        TrayItem::Group(group) => group
            .members
            .iter()
            .find(|member| member.enabled && member.label() == title)
            .map(|member| group.select(member)),
        _ => None,
    })
}

#[derive(Debug, Clone, PartialEq)]
pub enum TrayItem {
    /// A command; `checked` puts a check mark before it.
    Command {
        label: String,
        action: TrayAction,
        enabled: bool,
        checked: bool,
    },
    Submenu {
        label: String,
        enabled: bool,
        items: Vec<TrayItem>,
    },
    /// A policy group. It is shared, so a platform that keeps the menu to
    /// show it later copies none of the members.
    Group(Arc<TrayGroup>),
    Separator,
}

/// A policy group in the tray: a submenu of its latency test and, under a
/// separator, its members. A profile from a subscription lists every node
/// in most of its groups, thousands of members in all, so a platform makes
/// the rows of a group when it shows them, not when it is told of them, and
/// names what a row does when the row is chosen.
#[derive(Debug, Clone, PartialEq)]
pub struct TrayGroup {
    /// The group's name and, after it, the member it uses.
    pub label: String,
    pub enabled: bool,
    pub profile_id: String,
    pub group_id: String,
    /// The latency test's title. Its results come back into the menu, so
    /// choosing it keeps the menu open where the platform can.
    pub test_label: &'static str,
    pub test_enabled: bool,
    pub members: Vec<TrayMember>,
}

impl TrayGroup {
    /// What choosing the group's latency test does.
    pub fn test(&self) -> TrayAction {
        TrayAction::TestGroup {
            profile_id: self.profile_id.clone(),
            group_id: self.group_id.clone(),
        }
    }

    /// What choosing `member` does.
    pub fn select(&self, member: &TrayMember) -> TrayAction {
        TrayAction::SelectMember {
            profile_id: self.profile_id.clone(),
            group_id: self.group_id.clone(),
            member: member.name.to_string(),
        }
    }
}

/// A policy group's member: its name, a check mark when it is the member
/// the group uses, and its latency in a column of its own.
#[derive(Debug, Clone, PartialEq)]
pub struct TrayMember {
    pub name: Arc<str>,
    /// What follows the name of a member that cannot be used.
    pub badge: Option<&'static str>,
    pub enabled: bool,
    pub checked: bool,
    pub latency: Option<TrayLatency>,
}

impl TrayMember {
    /// The member as its row names it.
    pub fn label(&self) -> Cow<'_, str> {
        match self.badge {
            Some(badge) => format!("{} · {badge}", self.name).into(),
            None => (&*self.name).into(),
        }
    }
}

/// A member's latency as the tray shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayLatency {
    Testing,
    /// The round trip, in milliseconds.
    Ready(u32),
    /// The test failed, in the interface's words.
    Failed(&'static str),
}

impl TrayLatency {
    pub fn text(&self) -> Cow<'static, str> {
        match self {
            Self::Testing => "…".into(),
            Self::Ready(milliseconds) => milliseconds_text(*milliseconds).into(),
            Self::Failed(text) => (*text).into(),
        }
    }

    /// The color that rates it.
    pub fn tone(&self) -> Tone {
        match self {
            Self::Testing => Tone::Muted,
            Self::Ready(milliseconds) => milliseconds_tone(*milliseconds),
            Self::Failed(_) => Tone::Danger,
        }
    }
}

/// Which content tree a patch belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Surface {
    Content,
    Drawer,
    /// The main window's open dialog.
    Dialog,
    /// A modal error box stacked over the open dialog.
    Alert,
    /// The editor window's content.
    Editor,
}

/// What a file the user is asked for is for, which its answer names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilePurpose {
    ImportProfile,
    /// The program a process rule names.
    RuleExecutable,
    /// The local file a `file` rule set reads.
    RuleSetFile,
    /// The file an OpenVPN node names.
    NodeConfig,
}

/// A request for one existing file.
#[derive(Debug, Clone, PartialEq)]
pub struct FileRequest {
    pub purpose: FilePurpose,
    /// The extensions offered, such as `yaml`.
    pub extensions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum UiEvent {
    /// An event on a node of the content or drawer tree.
    Node {
        id: NodeId,
        event: Event,
    },
    Navigate(Section),
    Toolbar(ToolbarAction),
    /// The user dismissed the open drawer, as with Esc.
    CloseDrawer,
    /// The user chose a file, or none, for a request.
    FileChosen {
        purpose: FilePurpose,
        path: Option<std::path::PathBuf>,
    },
    /// The user closed the main window, which [`Backend::close_main`] then
    /// releases.
    WindowClosed,
    /// The main window was minimized to or restored from the Dock/taskbar.
    WindowMinimized(bool),
    /// A command of the editor window, or the user closing it, which the
    /// runtime decides on.
    Editor(EditorAction),
    Tray(TrayAction),
    /// The app was opened again (Dock icon, a second launch).
    Reopen,
    /// The OS or the app menu asked the app to quit.
    QuitRequested,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ToolbarAction {
    ToggleSystemProxy,
    ToggleTun,
    Policy(usize),
    Messages,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditorAction {
    Save,
    Revert,
    Format,
    /// The user asked to close the window.
    Close,
}

/// What a tray command does. A choice names the profile and the group it
/// was made in, so a click on a menu built before the profile changed never
/// acts on another one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayAction {
    ShowMainWindow,
    Quit,
    SetMode {
        profile_id: String,
        mode: TrafficPolicyMode,
    },
    ToggleCapture(CaptureLayer),
    TestGroup {
        profile_id: String,
        group_id: String,
    },
    SelectMember {
        profile_id: String,
        group_id: String,
        member: String,
    },
}

impl TrayAction {
    /// Whether this command holds on/off or mode state shown with a check mark.
    pub fn is_checkable(&self) -> bool {
        matches!(
            self,
            TrayAction::SetMode { .. } | TrayAction::ToggleCapture(_)
        )
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    Press,
    Toggle(bool),
    /// A text field's new value.
    Changed(String),
    Select(usize),
    RowsSelected(Vec<String>),
    RowActivated(String),
    Sort(Option<(usize, SortDirection)>),
    /// Rows of a table or a tile of a grid dragged to another place.
    Moved(Move),
    /// A tile of a grid, by its key, was pressed.
    TilePressed(String),
    /// One of a tile's buttons was pressed: the tile's key, and which of
    /// the grid's buttons.
    TileButton {
        key: String,
        index: usize,
    },
}

/// Queues a native event behind those that wait for the runtime. A text's
/// new value takes the place of the same text's value at the queue's end:
/// nothing was queued between the two, so the later one says all there is
/// to say, and the interface renders no text its view has moved on from.
/// A view may report one edit in steps, as GTK's text buffer reports what
/// was typed over a selection: once for the deletion, once for the
/// insertion.
pub fn queue_event(queue: &mut VecDeque<UiEvent>, event: UiEvent) {
    if let (
        UiEvent::Node {
            id,
            event: Event::Changed(_),
        },
        Some(UiEvent::Node {
            id: waiting,
            event: Event::Changed(_),
        }),
    ) = (&event, queue.back())
    {
        if id == waiting {
            queue.pop_back();
        }
    }
    queue.push_back(event);
}

pub trait Backend {
    /// Creates the main window with its first content and drawer trees.
    fn open_main(&mut self, view: &MainView, content: &Mounted, drawer: &Mounted);
    /// Releases the main window; the runtime keeps running.
    fn close_main(&mut self);
    fn update_main(&mut self, view: &MainView);
    fn patch(&mut self, surface: Surface, patches: &[Patch]);
    /// Shows a dialog over the main window with its content tree.
    fn open_dialog(&mut self, dialog: &Mounted);
    fn close_dialog(&mut self);
    /// Shows a modal error box stacked over the open dialog.
    fn open_alert(&mut self, alert: &Mounted);
    fn close_alert(&mut self);
    /// Asks the user for a file; the answer comes back as
    /// [`UiEvent::FileChosen`].
    fn choose_file(&mut self, request: &FileRequest);
    /// Opens the editor window with its content tree, a window of its own
    /// centered over the main window when that is open.
    fn open_editor(&mut self, view: &EditorView, content: &Mounted);
    fn update_editor(&mut self, view: &EditorView);
    /// Closes the editor window.
    fn close_editor(&mut self);
    fn bring_editor_to_front(&mut self);
    fn set_tray(&mut self, tray: &TrayView);
    fn set_menu(&mut self, menu: &MenuView);
    fn set_appearance(&mut self, appearance: Appearance);
    /// Hands a downloaded installer to the system, which updates the app
    /// with it: macOS mounts the disk image, Windows runs the setup program
    /// in its update mode, Linux opens the package with its default app.
    fn open_installer(&mut self, path: &std::path::Path) -> Result<(), String>;
    /// Opens a web page in the default browser.
    fn open_url(&mut self, url: &str) -> Result<(), String>;
    /// Writes plain text to the system clipboard.
    fn copy_text(&mut self, text: &str);
    /// The user's event was handled and rendered: the controls show what the
    /// interface says again, also where it refused the change.
    fn settle(&mut self);
    fn bring_to_front(&mut self);
    /// The quit's cleanup is done: end the process. It is the last call the
    /// runtime makes.
    fn exit(&mut self);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn changed(id: NodeId, text: &str) -> UiEvent {
        UiEvent::Node {
            id,
            event: Event::Changed(text.into()),
        }
    }

    #[test]
    fn a_text_waits_with_its_last_value_only() {
        let mut queue = VecDeque::new();
        queue_event(&mut queue, changed(1, "a"));
        queue_event(&mut queue, changed(1, "ab"));
        assert_eq!(queue, [changed(1, "ab")]);
        // Another text's value, and anything queued in between, keeps both.
        queue_event(&mut queue, changed(2, "x"));
        queue_event(&mut queue, UiEvent::Editor(EditorAction::Save));
        queue_event(&mut queue, changed(2, "xy"));
        queue_event(&mut queue, changed(2, "xyz"));
        assert_eq!(
            queue,
            [
                changed(1, "ab"),
                changed(2, "x"),
                UiEvent::Editor(EditorAction::Save),
                changed(2, "xyz"),
            ]
        );
        // Only a value replaces a value.
        let press = UiEvent::Node {
            id: 2,
            event: Event::Press,
        };
        queue_event(&mut queue, press.clone());
        queue_event(&mut queue, press.clone());
        assert_eq!(queue.len(), 6);
    }

    #[test]
    fn a_tray_menu_keeps_its_shape_while_titles_states_and_members_change() {
        let command = |label: &str, action: TrayAction, checked| TrayItem::Command {
            label: label.into(),
            action,
            enabled: true,
            checked,
        };
        let group = |label: &str, members: &[&str]| {
            TrayItem::Group(Arc::new(TrayGroup {
                label: label.into(),
                enabled: true,
                profile_id: "p".into(),
                group_id: "g".into(),
                test_label: "Test",
                test_enabled: true,
                members: members
                    .iter()
                    .map(|name| TrayMember {
                        name: (*name).into(),
                        badge: None,
                        enabled: true,
                        checked: false,
                        latency: None,
                    })
                    .collect(),
            }))
        };
        let view = |items| TrayView {
            tooltip: String::new(),
            connected: false,
            items,
        };
        let show = || command("Show", TrayAction::ShowMainWindow, false);
        let menu = view(vec![
            show(),
            TrayItem::Separator,
            group("Proxy · A", &["A", "B"]),
        ]);
        assert!(menu.same_shape(&view(vec![
            command("Open", TrayAction::ShowMainWindow, true),
            TrayItem::Separator,
            group("Proxy · B", &["B"]),
        ])));
        // Another command, another order or another count is another menu.
        assert!(!menu.same_shape(&view(vec![
            command("Show", TrayAction::Quit, false),
            TrayItem::Separator,
            group("Proxy · A", &["A", "B"]),
        ])));
        assert!(!menu.same_shape(&view(vec![
            TrayItem::Separator,
            show(),
            group("Proxy · A", &["A", "B"]),
        ])));
        assert!(!menu.same_shape(&view(vec![show()])));
    }

    #[test]
    fn messages_capsule_widths_respect_compact_preview_room_and_drawer_bounds() {
        let mut button = MessagesButton {
            label: "Messages".into(),
            count: 0,
            level: None,
            preview: None,
            open: false,
        };
        let compact_zero = button.compact_width(9.0, 15.0, 18.0);
        assert_eq!(compact_zero, 33.0);
        assert_eq!(button.target_width(compact_zero, 120.0, 600.0), 33.0);

        button.count = 3;
        let compact_counted = button.compact_width(9.0, 15.0, 18.2);
        assert_eq!(compact_counted, 51.2);
        assert_eq!(button.target_width(compact_counted, 120.0, 600.0), 52.0);

        // Unread preview expands while closed, capped at both `room` and `DRAWER_WIDTH`.
        button.level = Some(Level::Warning);
        button.preview = Some(MessagePreview {
            text: "DNS fallback".into(),
            help: "DNS fallback detail".into(),
        });
        assert_eq!(button.target_width(51.2, 100.0, 600.0), 152.0);
        assert_eq!(button.target_width(51.2, 500.0, 600.0), DRAWER_WIDTH);
        assert_eq!(button.target_width(51.2, 500.0, 220.0), 220.0);
        assert_eq!(button.target_width(51.2, 500.0, 20.0), 52.0);

        // Open panel uses `open_width`, bounded by `DRAWER_WIDTH` and `room.max(compact)`.
        button.open = true;
        assert_eq!(
            button.target_width(51.2, 100.0, f64::INFINITY),
            DRAWER_WIDTH
        );
        assert_eq!(button.target_width(51.2, 100.0, 260.4), 261.0);
    }
}
