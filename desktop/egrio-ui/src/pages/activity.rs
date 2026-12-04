//! The activity page (Scheme A):
//! 1. A compact 60-second continuous traffic pulse card hydrated immediately
//!    from the Core's zero-timer second ring, with session cumulative totals,
//!    live TCP/UDP breakdown, active process count, and Core uptime.
//! 2. Side-by-side equal-width Current Route and Dual-Stack Egress cards with
//!    live outbound chain + latency probe, protocol posture badges, manual
//!    egress refresh, per-family GeoIP/ASN, and one-click clipboard copy.
//! 3. A segmented Active Processes / Active Hosts live table whose rows jump
//!    straight into the corresponding Connections group on click.

use std::cell::RefCell;
use std::rc::Rc;

use egrio_core::{NativeCoreState, TrafficPolicyMode};
use egrio_desktop::connection_history::{ActivityConnectionsSnapshot, ConnectionRow};
use egrio_desktop::network_probe::PublicIpAddressInfo;

use super::connections::{summarize_active_connections, ActiveHostSummary, ActiveProcessSummary};
use super::nodes::Reading;
use super::policies::active_route_summary;
use crate::chart;
use crate::format;
use crate::latency::{milliseconds_text, milliseconds_tone};
use crate::msg::{ActivityMsg, Msg};
use crate::node::{
    badge, button, caption, card, chart as chart_node, column, heading, icon_button, row,
    segmented, separator, spacer, stack, symbol, table, text, Axis, ButtonStyle, Cell, Chart,
    Column, ColumnAlign, ColumnWidth, CrossAlign, Handler, Icon, Node, Row, Selection, Table,
    TextStyle, Tone,
};
use crate::runtime::egress::is_terminal_outbound;
use crate::state::{GroupBy, Remote, Section, State};
use crate::text::{Lang, Text};

const TRAFFIC_CARD_HEIGHT: f64 = 216.0;
const RATE_READOUT_WIDTH: f64 = 164.0;
const ACTIVE_ROW_HEIGHT: f64 = 30.0;
const MAX_ACTIVE_GROUPS_SHOWN: usize = 12;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ActivityTab {
    #[default]
    Processes,
    Hosts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopySlot {
    ListenAddr,
    EgressIpv4,
    EgressIpv6,
}

#[derive(Debug, Default)]
pub struct ActivityPage {
    pub tab: ActivityTab,
    pub copied: Option<(CopySlot, u64)>,
    snapshot: Option<ActivityConnectionsSnapshot>,
    memo: RefCell<Option<CachedBreakdown>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BreakdownKey {
    revision: Option<u64>,
    displays: u64,
    lang: Lang,
}

#[derive(Debug, Clone)]
struct CachedBreakdown {
    key: BreakdownKey,
    process_count: usize,
    host_count: usize,
    process_rows: Rc<Vec<Rc<Row>>>,
    host_rows: Rc<Vec<Rc<Row>>>,
}

impl Clone for ActivityPage {
    fn clone(&self) -> Self {
        Self {
            tab: self.tab,
            copied: self.copied,
            snapshot: self.snapshot.clone(),
            memo: RefCell::new(self.memo.borrow().clone()),
        }
    }
}

impl PartialEq for ActivityPage {
    fn eq(&self, other: &Self) -> bool {
        self.tab == other.tab && self.copied == other.copied && self.snapshot == other.snapshot
    }
}

impl ActivityPage {
    pub fn revision(&self) -> Option<u64> {
        self.snapshot.as_ref().map(|snap| snap.revision)
    }

    pub fn active_rows(&self) -> &[ConnectionRow] {
        self.snapshot
            .as_ref()
            .map_or(&[], |snap| snap.active_rows.as_slice())
    }

    pub fn apply(&mut self, next: ActivityConnectionsSnapshot) -> bool {
        if self.snapshot.as_ref() == Some(&next) {
            return false;
        }
        self.snapshot = Some(next);
        true
    }

    /// Releases cached rendered table rows when navigating away from Activity.
    pub fn forget_rows(&mut self) {
        *self.memo.get_mut() = None;
    }

    /// Releases all held row pointers and cached table rows when the main
    /// window closes so tray residency retains zero UI row clones.
    pub fn release(&mut self) {
        self.copied = None;
        self.snapshot = None;
        *self.memo.get_mut() = None;
    }

    fn breakdown(&self, state: &State) -> CachedBreakdown {
        let key = BreakdownKey {
            revision: self.revision(),
            displays: state.displays_revision,
            lang: state.lang,
        };
        if let Some(cached) = self.memo.borrow().as_ref() {
            if cached.key == key {
                return cached.clone();
            }
        }
        let text_set = state.text();
        let (processes, hosts) =
            summarize_active_connections(self.active_rows(), &state.process_displays, text_set);
        let process_count = processes.len();
        let host_count = hosts.len();
        let process_rows = Rc::new(
            processes
                .into_iter()
                .take(MAX_ACTIVE_GROUPS_SHOWN)
                .map(|entry| Rc::new(process_row(entry, text_set)))
                .collect(),
        );
        let host_rows = Rc::new(
            hosts
                .into_iter()
                .take(MAX_ACTIVE_GROUPS_SHOWN)
                .map(|entry| Rc::new(host_row(entry, text_set)))
                .collect(),
        );
        let built = CachedBreakdown {
            key,
            process_count,
            host_count,
            process_rows,
            host_rows,
        };
        *self.memo.borrow_mut() = Some(built.clone());
        built
    }
}

fn process_row(entry: ActiveProcessSummary, text_set: Text) -> Row {
    Row {
        key: entry.key,
        cells: vec![
            Cell::Process {
                name: entry.name,
                icon: entry.icon,
                fallback: entry.fallback,
            },
            Cell::Text {
                text: text_set.tcp_udp_counts(entry.tcp, entry.udp),
                tone: Tone::Muted,
                mono: true,
            },
            Cell::Number(format::bytes(entry.download_bytes)),
            Cell::Number(format::bytes(entry.upload_bytes)),
        ],
    }
}

fn host_row(entry: ActiveHostSummary, text_set: Text) -> Row {
    Row {
        key: entry.key,
        cells: vec![
            Cell::Process {
                name: entry.host,
                icon: None,
                fallback: Icon::Globe,
            },
            Cell::Badge {
                text: entry.outbound,
                tone: Tone::Accent,
            },
            Cell::Text {
                text: text_set.tcp_udp_counts(entry.tcp, entry.udp),
                tone: Tone::Muted,
                mono: true,
            },
            Cell::Number(format::bytes(entry.download_bytes)),
        ],
    }
}

/// Whether the egress is worth looking up: the Core listener is running and
/// the active profile sends traffic through a proxy (including listener-only
/// mode when System Proxy and TUN are off).
pub fn egress_useful(state: &State) -> bool {
    let capturing = state
        .capture
        .as_ref()
        .is_some_and(|status| status.layers.system_proxy || status.layers.tun);
    let core_listening = state
        .core
        .as_ref()
        .is_some_and(|core| core.state == NativeCoreState::Running && core.listen_addr.is_some());
    let core_known_stopped = state
        .core
        .as_ref()
        .is_some_and(|core| core.state != NativeCoreState::Running || core.listen_addr.is_none());
    let active_path = core_listening || (capturing && !core_known_stopped);
    let proxied = match state.active_profile.ready().and_then(Option::as_ref) {
        Some(profile) => match state.mode(profile) {
            TrafficPolicyMode::Direct => false,
            TrafficPolicyMode::Global => {
                !is_terminal_outbound(state.global_outbound(profile).unwrap_or_default())
            }
            TrafficPolicyMode::Rule => true,
        },
        None => !state.needs_profile(),
    };
    active_path && proxied
}

fn rate_readout(label: &str, rate: f64, icon: Icon, tone: Tone) -> Node {
    let (figure, unit) = format::rate(rate);
    row(
        8.0,
        vec![
            symbol(icon, tone),
            column(
                2.0,
                vec![
                    caption(label),
                    row(
                        4.0,
                        vec![
                            text(figure, TextStyle::Figure, tone),
                            text(unit, TextStyle::Mono, Tone::Muted),
                        ],
                    ),
                ],
            ),
        ],
    )
    .width(RATE_READOUT_WIDTH)
}

fn stat_slot(label: &str, value: String, width: Option<f64>) -> Node {
    let item = row(
        6.0,
        vec![caption(label), text(value, TextStyle::Mono, Tone::Default)],
    );
    match width {
        Some(w) => item.width(w),
        None => item,
    }
}

fn copy_button(state: &State, slot: CopySlot, value: &str, text_set: Text) -> Node {
    let is_copied = state
        .activity
        .copied
        .is_some_and(|(active_slot, _)| active_slot == slot);
    icon_button(if is_copied { Icon::Check } else { Icon::Copy })
        .tone(if is_copied {
            Tone::Success
        } else {
            Tone::Muted
        })
        .on_press(Msg::Activity(ActivityMsg::Copy {
            slot,
            text: value.to_string(),
        }))
        .tooltip(Some(
            if is_copied {
                text_set.copied()
            } else {
                text_set.copy()
            }
            .into(),
        ))
}

fn core_uptime_secs(state: &State) -> Option<u64> {
    if let Some(secs) = state.uptime_secs {
        let running = state
            .core
            .as_ref()
            .is_none_or(|core| core.state == NativeCoreState::Running);
        if running {
            return Some(secs);
        }
    }
    let started = state
        .core
        .as_ref()
        .filter(|core| core.state == NativeCoreState::Running)
        .and_then(|core| core.started_at_unix)?;
    let now = format::now_unix();
    (now >= started).then_some((now - started) as u64)
}

fn traffic_card(state: &State, breakdown: &CachedBreakdown) -> Node {
    let text_set = state.text();
    let latest = state.series.latest();
    let paths = chart::view_paths(&state.series);
    let (download_figure, download_unit) = format::rate(latest.download);
    let (upload_figure, upload_unit) = format::rate(latest.upload);

    let (dl_total, ul_total) = match state.volume {
        Some(vol) => (
            format::bytes(vol.download_bytes),
            format::bytes(vol.upload_bytes),
        ),
        None => match state.totals.ready() {
            Some(totals) => (
                format::bytes(totals.download_bytes),
                format::bytes(totals.upload_bytes),
            ),
            None => ("0 B".into(), "0 B".into()),
        },
    };

    let active_connections_text = match &state.activity.snapshot {
        Some(snap) => text_set.active_connections_breakdown(
            snap.active_connections,
            snap.active_tcp,
            snap.active_udp,
        ),
        None => match state.totals.ready() {
            Some(totals) => totals.active_connections.to_string(),
            None => "0".into(),
        },
    };

    let uptime_text = core_uptime_secs(state)
        .map(|secs| format::duration(secs as i64))
        .unwrap_or_else(|| "—".into());
    let (conn_slot_width, proc_slot_width) = match state.lang {
        Lang::Zh => (208.0, 108.0),
        Lang::En => (272.0, 148.0),
    };

    card(vec![
        row(
            12.0,
            vec![
                heading(text_set.traffic_title()),
                spacer(),
                text(
                    text_set.session_totals(&dl_total, &ul_total),
                    TextStyle::Mono,
                    Tone::Muted,
                ),
                text(
                    text_set.peak(&format::rounded_rate(state.series.peak_in_view())),
                    TextStyle::Mono,
                    Tone::Faint,
                ),
            ],
        ),
        row(
            24.0,
            vec![
                rate_readout(
                    text_set.download(),
                    latest.download,
                    Icon::Download,
                    Tone::Accent,
                ),
                rate_readout(
                    text_set.upload(),
                    latest.upload,
                    Icon::Upload,
                    Tone::Success,
                ),
            ],
        ),
        chart_node(Chart {
            download_area: paths.download_area,
            download_line: paths.download,
            upload_area: paths.upload_area,
            upload_line: paths.upload,
            description: text_set.chart_description(
                &format!("{download_figure} {download_unit}"),
                &format!("{upload_figure} {upload_unit}"),
            ),
        })
        .grow(),
        row(
            20.0,
            vec![
                stat_slot(
                    text_set.active_connections(),
                    active_connections_text,
                    Some(conn_slot_width),
                ),
                stat_slot(
                    text_set.active_processes(),
                    breakdown.process_count.to_string(),
                    Some(proc_slot_width),
                ),
                stat_slot(text_set.uptime(), uptime_text, None),
            ],
        ),
    ])
    .height(TRAFFIC_CARD_HEIGHT)
    .key("traffic")
}

fn posture_badges(state: &State, profile_id: &str) -> Vec<Node> {
    let text_set = state.text();
    let mut badges = Vec::new();
    if let Some(net) = state
        .network
        .ready()
        .and_then(Option::as_ref)
        .filter(|net| net.profile_id == profile_id)
    {
        if net.dns.enable {
            let mode = match net
                .dns
                .enhanced_mode
                .as_deref()
                .map(str::trim)
                .map(str::to_ascii_lowercase)
                .as_deref()
            {
                Some("redir-host") => "Redir-Host",
                _ => "Fake-IP",
            };
            badges.push(badge(mode, Tone::Accent));
        }
        if net.effective_ipv6.unwrap_or(net.ipv6) {
            badges.push(badge(text_set.ipv6_badge(), Tone::Muted));
        }
        if net.effective_allow_lan.unwrap_or(net.allow_lan) {
            badges.push(badge(text_set.lan_badge(), Tone::Muted));
        }
    }
    badges
}

fn route_card(state: &State) -> Node {
    let text_set = state.text();
    let profile = state.active_profile.ready().and_then(Option::as_ref);
    let inventory = profile.and_then(|summary| state.inventory.for_profile(&summary.id));
    let route = profile.map(|summary| active_route_summary(state, summary, inventory));

    let mut header_items = vec![heading(text_set.route_title()), spacer()];
    if let Some(summary) = &route {
        match summary.reading {
            Some(Reading::Ready(ms)) => {
                header_items.push(text(
                    milliseconds_text(ms),
                    TextStyle::Mono,
                    milliseconds_tone(ms),
                ));
            }
            Some(Reading::Failed) => {
                header_items.push(text(
                    text_set.latency_timeout(),
                    TextStyle::Compact,
                    Tone::Danger,
                ));
            }
            Some(Reading::Testing) | None => {}
        }
        if let Some(target) = summary.test.clone() {
            let testing = summary.reading == Some(Reading::Testing);
            header_items.push(
                icon_button(Icon::Zap)
                    .busy(testing)
                    .enabled(!testing && summary.reaches_testable)
                    .on_press(Msg::Test(target))
                    .tooltip(Some(text_set.press_to_test().into())),
            );
        }
    }
    header_items.push(
        icon_button(Icon::Route)
            .on_press(Msg::Navigate(Section::Policies))
            .tooltip(Some(text_set.nav_policies().into())),
    );

    let profile_row = match profile {
        Some(summary) => {
            let mut items = vec![
                caption(text_set.route_profile()),
                spacer(),
                text(summary.name.clone(), TextStyle::Compact, Tone::Default),
            ];
            items.extend(posture_badges(state, &summary.id));
            row(6.0, items)
        }
        None => row(
            6.0,
            vec![
                caption(text_set.route_profile()),
                spacer(),
                text(
                    if matches!(state.active_profile, Remote::Loading) {
                        text_set.loading()
                    } else {
                        text_set.needs_profile()
                    },
                    TextStyle::Compact,
                    Tone::Muted,
                ),
            ],
        ),
    };

    let outbound_row = match (&route, profile) {
        (Some(summary), Some(prof)) => {
            let direct = state.mode(prof) == TrafficPolicyMode::Direct;
            row(
                6.0,
                vec![
                    caption(text_set.route_outbound()),
                    spacer(),
                    text(
                        summary.chain.clone(),
                        TextStyle::Compact,
                        if direct { Tone::Muted } else { Tone::Default },
                    ),
                ],
            )
        }
        _ => row(
            6.0,
            vec![
                caption(text_set.route_outbound()),
                spacer(),
                text("—", TextStyle::Compact, Tone::Muted),
            ],
        ),
    };

    let listen = state
        .core
        .as_ref()
        .and_then(|core| core.listen_addr.clone());
    let mut listen_items = vec![caption(text_set.local_proxy_short()), spacer()];
    if let Some(fallback) = state.port_fallback() {
        let tip = format!(
            "{}\n{}",
            text_set.port_fallback(fallback.requested, fallback.actual),
            fallback.detail(text_set)
        );
        listen_items.push(symbol(Icon::Warning, Tone::Warning).tooltip(Some(tip)));
    }
    match listen {
        Some(addr) => {
            let copy = copy_button(state, CopySlot::ListenAddr, &addr, text_set);
            listen_items.push(text(addr, TextStyle::Mono, Tone::Default));
            listen_items.push(copy);
        }
        None => {
            let label = if state.core.is_none() {
                text_set.loading()
            } else {
                text_set.not_listening()
            };
            listen_items.push(text(label, TextStyle::Compact, Tone::Muted));
        }
    }

    card(vec![
        row(6.0, header_items),
        profile_row,
        outbound_row,
        separator(),
        row(6.0, listen_items),
    ])
    .key("route")
}

fn location(info: &PublicIpAddressInfo) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in [&info.city, &info.region, &info.country]
        .into_iter()
        .flatten()
    {
        if !parts.contains(&part.as_str()) {
            parts.push(part);
        }
    }
    if parts.is_empty() {
        "—".into()
    } else {
        parts.join(", ")
    }
}

fn provider(info: &PublicIpAddressInfo) -> String {
    let name = info.isp.as_deref().or(info.organization.as_deref());
    let asn = info.asn.map(|asn| format!("AS{asn}"));
    let joined: Vec<String> = name.map(str::to_string).into_iter().chain(asn).collect();
    if joined.is_empty() {
        "—".into()
    } else {
        joined.join(" / ")
    }
}

fn country_flag_emoji(code: &str) -> Option<String> {
    let trimmed = code.trim();
    if trimmed.len() != 2 || !trimmed.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let mut bytes = trimmed.bytes();
    let first = char::from_u32(0x1F1E6 + u32::from(bytes.next()?.to_ascii_uppercase() - b'A'))?;
    let second = char::from_u32(0x1F1E6 + u32::from(bytes.next()?.to_ascii_uppercase() - b'A'))?;
    let mut flag = String::with_capacity(8);
    flag.push(first);
    flag.push(second);
    Some(flag)
}

fn egress_meta_line(entry: &PublicIpAddressInfo, show_icon: bool) -> Node {
    let meta = format!("{}  |  {}", location(entry), provider(entry));
    if !show_icon {
        return caption(meta);
    }
    let icon = match entry.country_code.as_deref().and_then(country_flag_emoji) {
        Some(flag) => text(flag, TextStyle::Caption, Tone::Default),
        None => symbol(Icon::Globe, Tone::Muted),
    };
    row(5.0, vec![icon, caption(meta)])
}

fn family_egress_block(
    state: &State,
    family_label: &'static str,
    slot: CopySlot,
    info: Option<&PublicIpAddressInfo>,
    empty_label: &str,
    text_set: Text,
) -> Node {
    match info {
        Some(entry) => column(
            2.0,
            vec![
                row(
                    6.0,
                    vec![
                        badge(family_label, Tone::Muted),
                        text(entry.ip.clone(), TextStyle::Mono, Tone::Default),
                        spacer(),
                        copy_button(state, slot, &entry.ip, text_set),
                    ],
                ),
                egress_meta_line(entry, !cfg!(target_os = "windows")),
            ],
        ),
        None => row(
            6.0,
            vec![badge(family_label, Tone::Faint), caption(empty_label)],
        ),
    }
}

fn egress_card(state: &State) -> Node {
    let text_set = state.text();
    let useful = egress_useful(state);
    let loading = useful && matches!(state.public_ip, Remote::Loading);

    let header = vec![
        heading(text_set.egress_title()),
        spacer(),
        icon_button(Icon::Refresh)
            .busy(loading)
            .enabled(useful && !loading)
            .on_press(Msg::Activity(ActivityMsg::RefreshEgress))
            .tooltip(Some(text_set.refresh_egress().into())),
    ];

    let body = if useful {
        match &state.public_ip {
            Remote::Ready(info) => {
                if info.ipv4.is_none() && info.ipv6.is_none() {
                    caption(text_set.egress_no_address())
                } else {
                    column(
                        8.0,
                        vec![
                            family_egress_block(
                                state,
                                "IPv4",
                                CopySlot::EgressIpv4,
                                info.ipv4.as_ref(),
                                text_set.egress_no_address(),
                                text_set,
                            ),
                            separator(),
                            family_egress_block(
                                state,
                                "IPv6",
                                CopySlot::EgressIpv6,
                                info.ipv6.as_ref(),
                                text_set.egress_ipv6_none(),
                                text_set,
                            ),
                        ],
                    )
                }
            }
            Remote::Loading => caption(text_set.loading()),
            Remote::Failed(_) => caption(text_set.fetch_failed()),
        }
    } else if state.needs_profile() {
        text(text_set.needs_profile(), TextStyle::Compact, Tone::Muted)
    } else if state
        .active_profile
        .ready()
        .and_then(Option::as_ref)
        .is_some_and(|p| {
            state.mode(p) == TrafficPolicyMode::Direct
                || (state.mode(p) == TrafficPolicyMode::Global
                    && is_terminal_outbound(state.global_outbound(p).unwrap_or_default()))
        })
    {
        text(text_set.egress_direct(), TextStyle::Compact, Tone::Muted)
    } else {
        text(
            text_set.egress_core_stopped(),
            TextStyle::Compact,
            Tone::Muted,
        )
    };

    card(vec![row(6.0, header), body]).key("egress")
}

fn active_breakdown_card(state: &State, breakdown: &CachedBreakdown) -> Node {
    let text_set = state.text();
    let tab = state.activity.tab;
    let selected_idx = match tab {
        ActivityTab::Processes => 0,
        ActivityTab::Hosts => 1,
    };

    let tabs = segmented(
        vec![
            text_set.tab_count(text_set.active_processes(), breakdown.process_count),
            text_set.tab_count(text_set.active_hosts(), breakdown.host_count),
        ],
        Some(selected_idx),
        true,
        |idx| {
            Msg::Activity(ActivityMsg::Tab(if idx == 0 {
                ActivityTab::Processes
            } else {
                ActivityTab::Hosts
            }))
        },
    );

    let (columns, rows, group_by) = match tab {
        ActivityTab::Processes => (
            vec![
                Column {
                    title: text_set.col_process().into(),
                    width: ColumnWidth::Flexible { min: 180.0 },
                    align: ColumnAlign::Leading,
                    sortable: false,
                },
                Column {
                    title: text_set.col_connections().into(),
                    width: ColumnWidth::Fixed(128.0),
                    align: ColumnAlign::Leading,
                    sortable: false,
                },
                Column {
                    title: text_set.col_download().into(),
                    width: ColumnWidth::Fixed(96.0),
                    align: ColumnAlign::Trailing,
                    sortable: false,
                },
                Column {
                    title: text_set.col_upload().into(),
                    width: ColumnWidth::Fixed(96.0),
                    align: ColumnAlign::Trailing,
                    sortable: false,
                },
            ],
            breakdown.process_rows.clone(),
            GroupBy::Process,
        ),
        ActivityTab::Hosts => (
            vec![
                Column {
                    title: text_set.col_target().into(),
                    width: ColumnWidth::Flexible { min: 200.0 },
                    align: ColumnAlign::Leading,
                    sortable: false,
                },
                Column {
                    title: text_set.col_outbound().into(),
                    width: ColumnWidth::Fixed(120.0),
                    align: ColumnAlign::Leading,
                    sortable: false,
                },
                Column {
                    title: text_set.col_connections().into(),
                    width: ColumnWidth::Fixed(120.0),
                    align: ColumnAlign::Leading,
                    sortable: false,
                },
                Column {
                    title: text_set.col_download().into(),
                    width: ColumnWidth::Fixed(96.0),
                    align: ColumnAlign::Trailing,
                    sortable: false,
                },
            ],
            breakdown.host_rows.clone(),
            GroupBy::Host,
        ),
    };

    let list = table(Table {
        columns,
        rows: rows.into(),
        header: true,
        row_height: ACTIVE_ROW_HEIGHT,
        selection: Selection::Single,
        selected: Vec::new(),
        sort: None,
        empty: Some(text_set.active_empty().into()),
        on_select: Some(Handler::new(move |keys: Vec<String>| {
            if let Some(key) = keys.into_iter().next() {
                Msg::Activity(ActivityMsg::OpenGroup { group_by, key })
            } else {
                Msg::Activity(ActivityMsg::Tab(tab))
            }
        })),
        on_activate: Some(Handler::new(move |key: String| {
            Msg::Activity(ActivityMsg::OpenGroup { group_by, key })
        })),
        on_sort: None,
        on_move: None,
    })
    .grow()
    .key(match tab {
        ActivityTab::Processes => "active-processes-table",
        ActivityTab::Hosts => "active-hosts-table",
    });

    card(vec![
        row(
            8.0,
            vec![
                tabs,
                spacer(),
                button(text_set.view_all(), ButtonStyle::Plain)
                    .on_press(Msg::Navigate(Section::Connections)),
            ],
        ),
        list,
    ])
    .grow()
    .key("active-breakdown")
}

pub fn view(state: &State) -> Node {
    let breakdown = state.activity.breakdown(state);
    column(
        12.0,
        vec![
            traffic_card(state, &breakdown),
            stack(
                Axis::Horizontal,
                12.0,
                CrossAlign::Fill,
                vec![route_card(state).grow(), egress_card(state).grow()],
            )
            .key("posture-row"),
            active_breakdown_card(state, &breakdown),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use egrio_core::{
        NativeCoreStatus, TrafficConnectionProtocol, TrafficConnectionSnapshot,
        TrafficConnectionState,
    };
    use egrio_desktop::profile_store::SavedProfileSummary;
    use std::sync::Arc;

    #[test]
    fn terminal_outbounds_need_no_egress() {
        assert!(is_terminal_outbound(" direct "));
        assert!(is_terminal_outbound("REJECT"));
        assert!(!is_terminal_outbound("Proxy"));
    }

    #[test]
    fn locations_drop_repeated_parts_and_preserve_both_families() {
        let v4 = PublicIpAddressInfo {
            ip: "1.2.3.4".into(),
            isp: None,
            organization: Some("Example".into()),
            asn: Some(64500),
            city: Some("Hong Kong".into()),
            region: Some("Hong Kong".into()),
            country: Some("Hong Kong".into()),
            country_code: Some("HK".into()),
        };
        let v6 = PublicIpAddressInfo {
            ip: "2001:db8::9".into(),
            isp: Some("IIJ".into()),
            organization: None,
            asn: Some(2497),
            city: Some("Tokyo".into()),
            region: Some("Tokyo".into()),
            country: Some("Japan".into()),
            country_code: Some("JP".into()),
        };
        let unknown = PublicIpAddressInfo {
            country_code: None,
            ..v6.clone()
        };
        assert_eq!(location(&v4), "Hong Kong");
        assert_eq!(provider(&v4), "Example / AS64500");
        assert_eq!(country_flag_emoji("HK").as_deref(), Some("🇭🇰"));
        assert_eq!(country_flag_emoji("jp").as_deref(), Some("🇯🇵"));
        assert_eq!(country_flag_emoji("HKG"), None);
        assert_eq!(
            egress_meta_line(&v4, false),
            caption("Hong Kong  |  Example / AS64500")
        );
        assert_eq!(
            egress_meta_line(&v4, true),
            row(
                5.0,
                vec![
                    text("🇭🇰", TextStyle::Caption, Tone::Default),
                    caption("Hong Kong  |  Example / AS64500"),
                ],
            )
        );
        assert_eq!(
            egress_meta_line(&unknown, true),
            row(
                5.0,
                vec![
                    symbol(Icon::Globe, Tone::Muted),
                    caption("Tokyo, Japan  |  IIJ / AS2497"),
                ],
            )
        );
        assert_eq!(location(&v6), "Tokyo, Japan");
        assert_eq!(provider(&v6), "IIJ / AS2497");
    }

    #[test]
    fn listener_only_running_core_still_qualifies_for_egress_probe() {
        let mut state = State::new(Lang::Zh);
        state.core = Some(NativeCoreStatus {
            state: NativeCoreState::Running,
            listen_addr: Some("127.0.0.1:7890".into()),
            listener_fallback: None,
            dns_listen_addr: None,
            started_at_unix: Some(100),
            updated_at_unix: 120,
            active_sessions: 0,
            accepted_sessions: 0,
            completed_sessions: 0,
            failed_sessions: 0,
            last_error: None,
        });
        state.active_profile = Remote::Ready(Some(SavedProfileSummary {
            id: "p1".into(),
            name: "Main".into(),
            revision: "rev1".into(),
            source_revision: "r1".into(),
            traffic_policy_mode: TrafficPolicyMode::Rule,
            global_outbound: None,
            proxies: 2,
            groups: 1,
            rules: 10,
            updated_at_unix: 100,
        }));
        assert!(
            egress_useful(&state),
            "listener-only Core in Rule mode probes egress without requiring TUN/System Proxy"
        );
    }

    #[test]
    fn activity_breakdown_counts_only_active_rows_and_builds_both_tabs() {
        let mut state = State::new(Lang::Zh);
        let row = Arc::new(TrafficConnectionSnapshot {
            id: "c1".into(),
            profile_id: None,
            protocol: TrafficConnectionProtocol::Tcp,
            process_name: Some("Chrome".into()),
            process_path: Some("/Applications/Chrome.app".into()),
            client: None,
            source: Some("127.0.0.1:51000".into()),
            destination: "203.0.113.10:443".into(),
            host: Some("example.com".into()),
            rule: None,
            inbound: "tun",
            outbound: "Proxy".into(),
            egress_interface: None,
            upload_bytes: 1024,
            download_bytes: 4096,
            opened_at_unix: 10,
            updated_at_unix: 12,
            state: TrafficConnectionState::Active,
            termination: None,
            closed_at_unix: None,
        });
        state.activity.apply(ActivityConnectionsSnapshot {
            revision: 1,
            active_connections: 1,
            active_tcp: 1,
            active_udp: 0,
            active_rows: vec![row],
        });

        let tree_proc = view(&state);
        let traffic = tree_proc.find_key("traffic").expect("traffic card");
        let crate::node::Kind::Text(peak_label) = &traffic.children[0].children[3].kind else {
            panic!("expected peak text in traffic header");
        };
        assert_eq!(peak_label.text, "峰值 0 B/s");
        let breakdown_card = tree_proc
            .find_key("active-breakdown")
            .expect("active breakdown card");
        let crate::node::Kind::Segmented(tabs) = &breakdown_card.children[0].children[0].kind
        else {
            panic!("expected segmented tabs");
        };
        assert_eq!(tabs.options, vec!["活跃进程 (1)", "活跃域名 (1)"]);
        assert_eq!(
            traffic.children[1].children[0].attrs.width,
            Some(RATE_READOUT_WIDTH)
        );
        assert_eq!(
            traffic.children[1].children[1].attrs.width,
            Some(RATE_READOUT_WIDTH)
        );
        assert!(traffic.children[3].children[0].attrs.width.is_some());
        assert!(traffic.children[3].children[1].attrs.width.is_some());
        assert!(tree_proc.find_key("route").is_some());
        assert!(tree_proc.find_key("egress").is_some());
        assert!(tree_proc.find_key("active-processes-table").is_some());

        state.activity.tab = ActivityTab::Hosts;
        let tree_host = view(&state);
        assert!(tree_host.find_key("active-hosts-table").is_some());
    }

    #[test]
    fn capture_layers_are_not_duplicated_in_route_or_egress_cards_and_dialer_hops_resolve() {
        use crate::inventory::Inventory;
        use crate::latency::tests::{group, node};
        use crate::node::Kind;
        use egrio_desktop::operations::capture::CaptureStatus;
        use egrio_desktop::profile_store::ProfileInventory;
        use egrio_platform::{CaptureLayers, CaptureSupport};
        use std::collections::HashMap;

        let mut state = State::new(Lang::Zh);
        state.capture = Some(CaptureStatus {
            layers: CaptureLayers {
                system_proxy: true,
                tun: true,
            },
            support: CaptureSupport {
                system_proxy: true,
                tun: true,
            },
            running_profile_id: None,
            tun_interruption: None,
            preparation: None,
        });
        state.core = Some(NativeCoreStatus {
            state: NativeCoreState::Running,
            listen_addr: Some("0.0.0.0:7890".into()),
            listener_fallback: None,
            dns_listen_addr: None,
            started_at_unix: Some(90),
            updated_at_unix: 100,
            active_sessions: 0,
            accepted_sessions: 0,
            completed_sessions: 0,
            failed_sessions: 0,
            last_error: None,
        });
        state.active_profile = Remote::Ready(Some(SavedProfileSummary {
            id: "p1".into(),
            name: "Main".into(),
            revision: "rev1".into(),
            source_revision: "r1".into(),
            traffic_policy_mode: TrafficPolicyMode::Rule,
            global_outbound: None,
            proxies: 2,
            groups: 1,
            rules: 2,
            updated_at_unix: 100,
        }));
        let mut exit_jp = node("Exit-JP");
        exit_jp.dialer_proxy = Some("Relay-HK".into());
        state.inventory.set(Remote::Ready(Inventory {
            inventory: ProfileInventory {
                profile_id: "p1".into(),
                source_revision: "r1".into(),
                proxies: vec![node("Relay-HK"), exit_jp],
                groups: vec![group("MainGroup", "select", &["Exit-JP", "Relay-HK"])],
            },
            selections: HashMap::new(),
            automatic: HashMap::new(),
        }));

        let tree = view(&state);
        let egress = tree.find_key("egress").expect("egress card");
        assert!(
            !egress.children[0]
                .children
                .iter()
                .any(|child| matches!(child.kind, Kind::Badge(_))),
            "egress header must not repeat toolbar capture badges"
        );
        let route = tree.find_key("route").expect("route card");
        assert!(
            !route.children[1]
                .children
                .iter()
                .any(|child| matches!(&child.kind, Kind::Badge(b) if b.text.contains("TUN"))),
            "profile row must only show profile settings, not toolbar TUN state"
        );
        let (chain_text, chain_style, chain_tone) = match &route.children[2].children[2].kind {
            Kind::Text(t) => (t.text.as_str(), t.style, t.tone),
            other => panic!("expected chain text, got {other:?}"),
        };
        assert_eq!(chain_text, "MainGroup → Exit-JP → Relay-HK");
        assert_eq!(chain_style, TextStyle::Compact);
        assert_eq!(chain_tone, Tone::Default);
    }
}
