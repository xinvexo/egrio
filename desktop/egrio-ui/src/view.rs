//! The main window as a whole: the shell around the page (title, sidebar,
//! toolbar, drawer) and its content trees, the page, the drawer and an open
//! dialog. The editor window's view is in [`crate::editor`].

use egrio_core::TrafficPolicyMode;
use egrio_platform::CaptureLayer;

use crate::backend::{
    CaptureToggle, MainView, MessagePreview, MessagesButton, NavItem, PolicyControl, ToggleState,
    ToolbarView,
};
use crate::format;
use crate::messages::{Level, Message, Source};
use crate::msg::Msg;
use crate::node::{
    badge, button, caption, column, heading, paragraph, placeholder, row, scroll, spacer, text,
    ButtonKey, ButtonStyle, Icon, Node, TextStyle, Tone,
};
use crate::pages;
use crate::state::{Dialog, DialogError, Section, State};
use crate::text::Text;

pub struct Views {
    pub main: MainView,
    pub content: Node,
    /// The message drawer while it is open. A closed drawer keeps the tree it
    /// last showed: its collapse clips those rows, and nothing is built for
    /// a panel no one sees.
    pub drawer: Option<Node>,
    /// The open dialog's content.
    pub dialog: Option<Node>,
    /// A modal error box stacked over `dialog`.
    pub alert: Option<Node>,
}

pub fn section_label(section: Section, text: Text) -> &'static str {
    match section {
        Section::Activity => text.nav_activity(),
        Section::Policies => text.nav_policies(),
        Section::Nodes => text.nav_nodes(),
        Section::Profiles => text.nav_profiles(),
        Section::Rules => text.nav_rules(),
        Section::Connections => text.nav_connections(),
        Section::Logs => text.nav_logs(),
        Section::Settings => text.nav_settings(),
    }
}

fn section_icon(section: Section) -> Icon {
    match section {
        Section::Activity => Icon::Activity,
        Section::Policies => Icon::Route,
        Section::Nodes => Icon::Nodes,
        Section::Profiles => Icon::Profiles,
        Section::Rules => Icon::Rules,
        Section::Connections => Icon::Connections,
        Section::Logs => Icon::Logs,
        Section::Settings => Icon::Settings,
    }
}

/// A layer's toolbar toggle. A switch shows what it asks for at once; one
/// that runs long shows as pending, and the other controls wait dimmed.
fn capture_toggle(state: &State, layer: CaptureLayer) -> CaptureToggle {
    let text = state.text();
    let status = state.capture.as_ref();
    let (label, supported) = match layer {
        CaptureLayer::SystemProxy => (
            text.system_proxy(),
            status.is_none_or(|status| status.support.system_proxy),
        ),
        CaptureLayer::Tun => (text.tun(), status.is_none_or(|status| status.support.tun)),
    };
    let on = state.layer_on(layer);
    let interruption = (layer == CaptureLayer::Tun)
        .then(|| status.and_then(|status| status.tun_interruption.as_ref()))
        .flatten();
    let preparing = status
        .and_then(|status| status.preparation.as_ref())
        .filter(|preparing| preparing.layers.get(layer));
    let needs_profile = !on && state.needs_profile();
    CaptureToggle {
        label: label.into(),
        on,
        state: if state.transition_slow() && state.changing_layers().get(layer) {
            ToggleState::Pending
        } else if preparing.is_some_and(|preparing| preparing.error.is_some()) {
            ToggleState::Warning
        } else if preparing.is_some() {
            ToggleState::Pending
        } else if interruption.is_some() {
            ToggleState::Warning
        } else {
            ToggleState::Idle
        },
        enabled: supported && !needs_profile && !state.transition_slow(),
        tooltip: preparing
            .map(|preparing| {
                match preparing.error {
                    Some(_) => text.rule_sets_failed(),
                    None => text.rule_sets_downloading(),
                }
                .into()
            })
            .or_else(|| {
                interruption
                    .map(|reason| text.tun_interrupted_tooltip(reason))
                    .or_else(|| needs_profile.then(|| text.needs_profile().into()))
            }),
    }
}

fn toolbar(state: &State) -> ToolbarView {
    let text = state.text();
    let profile = state.active_profile.ready().and_then(Option::as_ref);
    let system_proxy_supported = state
        .capture
        .as_ref()
        .is_none_or(|status| status.support.system_proxy);
    ToolbarView {
        system_proxy: system_proxy_supported
            .then(|| capture_toggle(state, CaptureLayer::SystemProxy)),
        tun: capture_toggle(state, CaptureLayer::Tun),
        policy: PolicyControl {
            label: text.mode().into(),
            labels: [
                text.mode_rule().into(),
                text.mode_global().into(),
                text.mode_direct().into(),
            ],
            selected: profile.map(|profile| match state.mode(profile) {
                TrafficPolicyMode::Rule => 0,
                TrafficPolicyMode::Global => 1,
                TrafficPolicyMode::Direct => 2,
            }),
            enabled: profile.is_some() && !state.selection_waiting(),
            tooltip: state.needs_profile().then(|| text.needs_profile().into()),
        },
        messages: MessagesButton {
            label: text.messages().into(),
            count: state.messages.len(),
            level: state.messages.highest_unread(),
            preview: state
                .messages
                .newest_unread()
                .map(|entry| preview(entry, text)),
            open: state.drawer_open,
        },
    }
}

/// The newest unread message as the capsule shows it: its title and
/// the first line of its detail, the whole of it in its help.
fn preview(entry: &Message, text: Text) -> MessagePreview {
    let title = entry.title.text(text);
    let detail_cow = entry.detail.as_ref().map(|detail| detail.text(text));
    let detail = detail_cow
        .as_deref()
        .map(str::trim)
        .filter(|detail| !detail.is_empty());
    let first_line =
        detail.and_then(|detail| detail.lines().map(str::trim).find(|line| !line.is_empty()));
    MessagePreview {
        text: first_line.map_or_else(
            || title.clone().into_owned(),
            |line| text.message_line(&title, line),
        ),
        help: match detail {
            None => title.into_owned(),
            Some(detail) => format!("{title}\n{detail}"),
        },
    }
}

pub fn source_label(source: Source, text: Text) -> &'static str {
    match source {
        Source::Tun => text.source_tun(),
        Source::SystemProxy => text.source_system_proxy(),
        Source::Configuration => text.source_configuration(),
        Source::Connections => text.source_connections(),
        Source::Listener => text.source_listener(),
        Source::Settings => text.source_settings(),
        Source::Geodata => text.source_geodata(),
        Source::Rules => text.source_rules(),
        Source::Update => text.source_update(),
        Source::Startup => text.source_startup(),
    }
}

fn level_tone(level: Level) -> Tone {
    match level {
        Level::Info => Tone::Accent,
        Level::Warning => Tone::Warning,
        Level::Error => Tone::Danger,
    }
}

fn message(entry: &Message, text: Text) -> Node {
    let mut when = format::time_of_day(entry.at_unix);
    if entry.count > 1 {
        when = format!("{when} ×{}", entry.count);
    }
    let title = entry.title.text(text);
    let mut children = vec![
        row(
            8.0,
            vec![
                badge(source_label(entry.source, text), level_tone(entry.level)),
                spacer(),
                caption(when),
            ],
        ),
        text_node(&title),
    ];
    if let Some(detail) = &entry.detail {
        children.push(paragraph(detail.text(text).into_owned(), Tone::Muted));
    }
    column(6.0, children).key(entry.id.to_string())
}

fn text_node(value: &str) -> Node {
    let mut node = text(value, TextStyle::Body, Tone::Default);
    if let crate::node::Kind::Text(text) = &mut node.kind {
        text.wraps = true;
    }
    node
}

/// How tall the message panel's placeholder stands while there are none.
const EMPTY_DRAWER_HEIGHT: f64 = 96.0;
const DRAWER_SPACING: f64 = 12.0;

/// The message panel under the capsule, which names it: a count and the
/// clear button over the list, as tall as the messages up to the panel's
/// cap, then scrolling.
fn drawer(state: &State) -> Node {
    let text = state.text();
    let count = match state.messages.len() {
        0 => String::new(),
        count => text.message_count(count),
    };
    let header = row(
        8.0,
        vec![
            caption(count),
            spacer(),
            button(text.messages_clear(), ButtonStyle::Plain)
                .enabled(!state.messages.is_empty())
                .on_press(Msg::ClearMessages),
        ],
    );
    let body = if state.messages.is_empty() {
        placeholder(text.messages_empty(), None).height(EMPTY_DRAWER_HEIGHT)
    } else {
        scroll(column(
            16.0,
            state
                .messages
                .entries()
                .map(|entry| message(entry, text))
                .collect(),
        ))
        .grow()
    };
    column(DRAWER_SPACING, vec![header, body])
}

/// What the drawer's surface holds until its first opening.
pub fn unopened_drawer() -> Node {
    column(DRAWER_SPACING, Vec::new())
}

const ALERT_WIDTH: f64 = 380.0;

fn alert(error: &DialogError, text: Text) -> Node {
    let title = error.title.text(text);
    let mut children = vec![heading(title.into_owned())];
    let detail_cow = error.detail.text(text);
    let detail = detail_cow.trim();
    if !detail.is_empty() {
        children.push(paragraph(detail.to_owned(), Tone::Muted));
    }
    children.push(row(
        8.0,
        vec![
            spacer(),
            button(text.ok(), ButtonStyle::Primary)
                .key(ButtonKey::Dismiss)
                .on_press(Msg::DismissDialogError),
        ],
    ));
    column(14.0, children).width(ALERT_WIDTH)
}

pub fn views(state: &State) -> Views {
    let text = state.text();
    Views {
        main: MainView {
            title: section_label(state.section, text).into(),
            nav: Section::ALL
                .into_iter()
                .map(|section| NavItem {
                    section,
                    label: section_label(section, text).into(),
                    icon: section_icon(section),
                })
                .collect(),
            section: state.section,
            toolbar: toolbar(state),
            drawer_open: state.drawer_open,
        },
        content: pages::view(state),
        drawer: state.drawer_open.then(|| drawer(state)),
        dialog: state.dialog.as_ref().map(|dialog| match &dialog.form {
            Dialog::AddProfile(draft) => {
                pages::profiles::add_dialog(state, draft, dialog.pending())
            }
            Dialog::EditProfile(draft) => {
                pages::profiles::edit_dialog(state, draft, dialog.pending())
            }
            Dialog::Rule(draft) => pages::rules::dialog(state, draft, dialog.pending()),
            Dialog::Entry(draft) => pages::entry_form::dialog(state, draft, dialog.pending()),
            Dialog::Dns(draft) => pages::dns_form::dialog(state, draft, dialog.pending()),
            Dialog::Tun(draft) => pages::tun_form::dialog(state, draft, dialog.pending()),
        }),
        alert: state.dialog_error().map(|error| alert(error, text)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::latency::tests::profile_summary;
    use crate::node::Kind;
    use crate::state::{Change, Remote, Running};
    use crate::text::Lang;
    use egrio_desktop::operations::capture::CaptureStatus;
    use egrio_platform::{CaptureLayers, CaptureSupport};

    /// A Rule mode profile with both layers off.
    fn with_profile() -> State {
        let mut state = State::new(Lang::En);
        state.active_profile = Remote::Ready(Some(profile_summary("p", "Profile")));
        state.capture = Some(CaptureStatus {
            layers: CaptureLayers::NONE,
            support: CaptureSupport {
                system_proxy: true,
                tun: true,
            },
            running_profile_id: None,
            tun_interruption: None,
            preparation: None,
        });
        state
    }

    fn running(state: &mut State, change: Change, slow: bool) {
        state.change = Some(Running {
            change,
            id: 1,
            slow,
        });
    }

    #[test]
    fn rule_download_locks_selections_but_keeps_the_capture_stop_available() {
        let mut state = with_profile();
        state.capture.as_mut().unwrap().preparation =
            Some(egrio_desktop::runtime::CorePreparation {
                layers: CaptureLayers::NONE.with(CaptureLayer::Tun, true),
                error: None,
            });
        let preparing = toolbar(&state);
        assert!(preparing.tun.on && preparing.tun.enabled);
        assert_eq!(preparing.tun.state, ToggleState::Pending);
        assert_eq!(
            preparing.tun.tooltip.as_deref(),
            Some("Downloading rule sets")
        );
        assert!(!preparing.policy.enabled);
        assert!(state.downloading_rule_sets());
        state
            .capture
            .as_mut()
            .unwrap()
            .preparation
            .as_mut()
            .unwrap()
            .error = Some(egrio_desktop::user_error::UserError::HttpStatus(503));
        let failed = toolbar(&state);
        assert_eq!(failed.tun.state, ToggleState::Warning);
        assert_eq!(
            failed.tun.tooltip.as_deref(),
            Some("Couldn't download the rule sets; switch nodes"),
            "the switch says what to do, not the transport's error"
        );
        assert!(
            failed.policy.enabled,
            "selection can change after the download has ended"
        );
    }

    #[test]
    fn a_switch_shows_what_it_asks_for_and_only_a_long_one_makes_the_others_wait() {
        let mut state = with_profile();
        let tun_on = Change::Capture {
            layer: CaptureLayer::Tun,
            enabled: true,
        };
        running(&mut state, tun_on.clone(), false);
        let quick = toolbar(&state);
        assert!(quick.tun.on, "the toggle shows the layer it turns on");
        assert_eq!(quick.tun.state, ToggleState::Idle);
        assert!(
            quick.tun.enabled && quick.policy.enabled,
            "nothing dims at once"
        );

        running(&mut state, tun_on, true);
        let slow = toolbar(&state);
        assert!(slow.tun.on);
        assert_eq!(slow.tun.state, ToggleState::Pending);
        assert!(!slow.policy.enabled && !slow.system_proxy.is_some_and(|toggle| toggle.enabled));
    }

    #[test]
    fn the_layers_turned_back_on_at_launch_show_on_while_they_start() {
        let mut state = with_profile();
        running(
            &mut state,
            Change::Restore(CaptureLayers {
                system_proxy: false,
                tun: true,
            }),
            true,
        );
        let toolbar = toolbar(&state);
        assert!(toolbar.tun.on);
        assert_eq!(toolbar.tun.state, ToggleState::Pending);
        let system_proxy = toolbar.system_proxy.expect("macOS has a system proxy");
        assert!(!system_proxy.on);
        assert_eq!(system_proxy.state, ToggleState::Idle);
    }

    #[test]
    fn the_mode_control_shows_the_mode_it_changes_to() {
        let mut state = with_profile();
        running(&mut state, Change::Mode(TrafficPolicyMode::Global), false);
        assert_eq!(toolbar(&state).policy.selected, Some(1));
        state.change = None;
        assert_eq!(toolbar(&state).policy.selected, Some(0));
    }

    #[test]
    fn the_title_bar_previews_the_newest_unread_message_until_it_is_read() {
        let mut state = with_profile();
        assert_eq!(toolbar(&state).messages.preview, None);
        state.messages.push(
            Level::Info,
            Source::Geodata,
            crate::messages::Title::GeodataUpdated,
            None,
            1,
        );
        state.messages.push(
            Level::Error,
            Source::Tun,
            crate::messages::Title::TunOnFailed,
            Some("\nthe service didn't answer\nretry later".into()),
            2,
        );
        let messages = toolbar(&state).messages;
        assert_eq!(messages.level, Some(Level::Error));
        let preview = messages.preview.expect("unread messages");
        assert_eq!(
            preview.text,
            "Couldn't turn on TUN Mode: the service didn't answer"
        );
        assert_eq!(
            preview.help,
            "Couldn't turn on TUN Mode\nthe service didn't answer\nretry later"
        );
        state.messages.mark_read();
        assert_eq!(toolbar(&state).messages.preview, None);
    }

    #[test]
    fn an_empty_drawer_shows_its_placeholder_and_cannot_be_cleared() {
        let tree = drawer(&State::new(Lang::En));
        let Some(Kind::Button(clear)) = tree.children[0].children.last().map(|node| &node.kind)
        else {
            panic!("the header ends with the clear button");
        };
        assert!(!clear.enabled);
        assert!(matches!(tree.children[1].kind, Kind::Placeholder(_)));
    }

    #[test]
    fn messages_scroll_newest_first_each_under_its_own_key() {
        let mut state = State::new(Lang::En);
        state.messages.push(
            Level::Info,
            Source::Tun,
            crate::messages::Title::TunRecovered,
            None,
            1,
        );
        state.messages.push(
            Level::Error,
            Source::Configuration,
            crate::messages::Title::ConfigurationRejected,
            Some("why".into()),
            2,
        );
        let tree = drawer(&state);
        assert!(
            matches!(&tree.children[0].children[0].kind, Kind::Text(count) if count.text == "2 messages")
        );
        let list = &tree.children[1];
        assert!(
            matches!(list.kind, Kind::Scroll) && list.attrs.grow,
            "the list takes the drawer's height and scrolls"
        );
        let keys: Vec<_> = list.children[0]
            .children
            .iter()
            .map(|entry| entry.key.as_deref())
            .collect();
        assert_eq!(keys, [Some("2"), Some("1")]);
    }

    #[test]
    fn closed_drawer_skips_building_message_rows_until_opened() {
        let mut state = with_profile();
        for i in 0..32 {
            state.messages.push(
                Level::Info,
                Source::Update,
                crate::messages::Title::NewVersion(i.to_string()),
                Some("detail".into()),
                i,
            );
        }
        assert!(!state.drawer_open);
        assert!(views(&state).drawer.is_none());

        state.drawer_open = true;
        let opened = views(&state).drawer.expect("an open drawer has a tree");
        assert_eq!(opened.children.len(), 2);
        assert_eq!(opened.children[1].children[0].children.len(), 32);
    }

    #[test]
    fn alert_view_renders_only_while_a_dialog_is_open_with_dismiss_button() {
        let mut state = with_profile();
        assert!(views(&state).alert.is_none());
        state
            .open_dialog(Dialog::AddProfile(Default::default()))
            .show_error(crate::messages::Title::RuleAddFailed, "invalid CIDR prefix");
        let alert = views(&state).alert.expect("alert renders over open dialog");
        assert!(
            matches!(&alert.children[0].kind, Kind::Text(title) if title.text == "Couldn't add the rule")
        );
        assert!(
            matches!(&alert.children[1].kind, Kind::Text(detail) if detail.text == "invalid CIDR prefix")
        );
        let Some(Kind::Button(ok)) = alert.children[2].children.last().map(|n| &n.kind) else {
            panic!("alert ends with a primary OK button");
        };
        assert_eq!(ok.label.as_deref(), Some("OK"));
        assert_eq!(ok.key, Some(ButtonKey::Dismiss));
        assert_eq!(toolbar(&state).messages.count, 0);

        state.lang = Lang::Zh;
        let zh_alert = views(&state).alert.expect("alert re-renders in Chinese");
        assert!(
            matches!(&zh_alert.children[0].kind, Kind::Text(title) if title.text == "添加规则失败")
        );
        let Some(Kind::Button(zh_ok)) = zh_alert.children[2].children.last().map(|n| &n.kind)
        else {
            panic!("alert ends with a primary OK button");
        };
        assert_eq!(zh_ok.label.as_deref(), Some("确定"));
    }
}
