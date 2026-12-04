//! The connections page: the history's rows, flat or grouped by host or by
//! program and narrowed by a search, the details of the selected connection,
//! and the totals.
//!
//! The table keeps only the columns worth scanning (protocol, the program in
//! the flat view, target, outbound, state, download); everything else lives
//! in the details under the table.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;

use egrio_core::{
    ConnectionFailureCause, ConnectionTermination, EgressPolicyRejection, OutboundStage,
    TcpFlowBudget, TcpFlowIoAction, TcpFlowIoSide, TcpFlowStage, TrafficConnectionProtocol,
    TrafficConnectionSnapshot, TrafficConnectionState,
};
use egrio_desktop::connection_history::{ConnectionRow, ConnectionsUpdate, TrafficTotals};

use crate::format;
use crate::msg::{ConnectionsMsg, Msg};
use crate::node::{
    self, badge, button, card, column, fact, facts, field, fields, icon_button, row, search_field,
    segmented, spacer, split, table, Cell, Column, ColumnAlign, ColumnWidth, Handler, Icon, Image,
    Node, Row, Selection, SortDirection, Table, TextStyle, Tone,
};
use crate::state::{GroupBy, ProcessDisplay, ProcessKey, ProcessLookup, State};
use crate::text::Text;

/// The table as of a history revision: its rows newest first. They are the
/// history's own rows, held with it.
#[derive(Debug, Clone, Default)]
pub struct ConnectionsView {
    pub revision: Option<u64>,
    pub connections: Vec<ConnectionRow>,
    pub totals: Option<TrafficTotals>,
    memo: Memo,
}

/// The table rows built for the last render, reused while nothing they show
/// changed.
#[derive(Debug, Clone, Default)]
struct Memo(RefCell<Option<MemoEntry>>);

/// The last projection and its rows. A new revision reuses each unchanged
/// connection's row; rows no longer shown leave the cache at the same time.
#[derive(Debug, Clone)]
struct MemoEntry {
    key: MemoKey,
    table: Rc<Vec<Rc<Row>>>,
    groups: Rc<Vec<Rc<Row>>>,
    active_ids: Rc<Vec<String>>,
    rendered: HashMap<Arc<str>, (ConnectionRow, Rc<Row>)>,
}

/// The projected rows for the current search, grouping and sort, together with
/// the ids of the active connections currently shown in the table.
struct Projection {
    table: Rc<Vec<Rc<Row>>>,
    groups: Rc<Vec<Rc<Row>>>,
    active_ids: Rc<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq)]
struct MemoKey {
    revision: Option<u64>,
    group_by: GroupBy,
    group: Option<String>,
    search: String,
    sort: Option<(SortKey, SortDirection)>,
    displays: u64,
    lang: crate::text::Lang,
}

/// The history's order: newest connection first, then by id.
fn newer_first(a: &ConnectionRow, b: &ConnectionRow) -> std::cmp::Ordering {
    b.opened_at_unix
        .cmp(&a.opened_at_unix)
        .then_with(|| a.id.cmp(&b.id))
}

impl ConnectionsView {
    /// Gives the rows back to the history, and with them the table rows
    /// built from them: a table that is not shown asks for no updates, so
    /// the rows it went on holding would be the ones the history has since
    /// replaced. The table reads every row again when it shows, a pointer
    /// each.
    pub fn release(&mut self) {
        *self = Self::default();
    }

    /// Applies one update from the history: rows the update leaves alone stay
    /// where they are, changed rows keep their place, new rows merge in the
    /// history's order. Reports whether anything in the view changed.
    pub fn apply(&mut self, update: ConnectionsUpdate) -> bool {
        let changed = update.full
            || self.revision != Some(update.revision)
            || self.totals.as_ref() != Some(&update.totals)
            || !update.rows.is_empty()
            || !update.removed.is_empty();
        if !changed {
            return false;
        }
        if update.full || self.revision.is_none() {
            self.connections = update.rows;
        } else if !update.rows.is_empty() || !update.removed.is_empty() {
            let removed: std::collections::HashSet<_> = update.removed.into_iter().collect();
            let mut changed: HashMap<std::sync::Arc<str>, ConnectionRow> = update
                .rows
                .into_iter()
                .map(|row| (row.id.clone(), row))
                .collect();
            let mut kept = Vec::with_capacity(self.connections.len());
            for row in self.connections.drain(..) {
                match changed.remove(&row.id) {
                    // The same connection keeps its place; an id that now names
                    // another connection (a restarted Core reuses ids) goes where
                    // that one sorts.
                    Some(next) if next.opened_at_unix == row.opened_at_unix => kept.push(next),
                    Some(next) => {
                        changed.insert(next.id.clone(), next);
                    }
                    None if !removed.contains(&row.id) => kept.push(row),
                    None => {}
                }
            }
            let mut added: Vec<_> = changed.into_values().collect();
            added.sort_by(newer_first);
            self.connections = merge_sorted(kept, added);
        }
        self.revision = Some(update.revision);
        self.totals = Some(update.totals);
        true
    }

    /// Whether `selected` names an active connection whose detail duration ticks.
    pub fn has_selected_active(&self, selected: Option<&str>) -> bool {
        selected.is_some_and(|id| {
            self.connections.iter().any(|connection| {
                &*connection.id == id && connection.state == TrafficConnectionState::Active
            })
        })
    }
}

fn merge_sorted(a: Vec<ConnectionRow>, b: Vec<ConnectionRow>) -> Vec<ConnectionRow> {
    if b.is_empty() {
        return a;
    }
    let mut merged = Vec::with_capacity(a.len() + b.len());
    let mut a = a.into_iter().peekable();
    let mut b = b.into_iter().peekable();
    loop {
        match (a.peek(), b.peek()) {
            (Some(left), Some(right)) => {
                if newer_first(left, right).is_le() {
                    merged.push(a.next().unwrap());
                } else {
                    merged.push(b.next().unwrap());
                }
            }
            (Some(_), None) => merged.push(a.next().unwrap()),
            (None, Some(_)) => merged.push(b.next().unwrap()),
            (None, None) => return merged,
        }
    }
}

/// The key that tells programs apart: the attributed name and the executable
/// path, so two executables with the same filename never share an icon.
pub fn process_key(identifier: &str, path: Option<&str>) -> ProcessKey {
    ProcessKey::new(identifier, path)
}

fn connection_process_parts(
    connection: &TrafficConnectionSnapshot,
) -> Option<(&str, Option<&str>)> {
    let name = connection.process_name.as_deref()?.trim();
    (!name.is_empty()).then_some((name, connection.process_path.as_deref()))
}

/// A program's icon as an image: the one a program showing the same icon
/// already has, so the programs that show one icon share one image and the
/// group list tells by the image that they show the same.
pub fn shared_icon(state: &State, png: Arc<[u8]>) -> Image {
    state
        .process_displays
        .values()
        .filter_map(|display| display.icon.as_ref())
        .find(|icon| Arc::ptr_eq(&icon.0, &png) || *icon.0 == *png)
        .cloned()
        .unwrap_or(Image(png))
}

/// How many resolved programs are kept before the ones no row names go.
const DISPLAYS_KEPT: usize = 512;

/// Lets go of the names and icons of programs no row names any more, once
/// more are kept than a table of programs needs. A display is kept past its
/// rows so that a program that comes back shows its icon at once; kept
/// without end, the map held every executable that ever had a connection
/// while the table showed, a few KiB each, for as long as the app ran.
pub fn forget_unnamed_displays(state: &mut State) {
    if state.process_displays.len() <= DISPLAYS_KEPT {
        return;
    }
    let named: std::collections::HashSet<(&str, Option<&str>)> = state
        .connections
        .connections
        .iter()
        .chain(state.activity.active_rows().iter())
        .filter_map(|connection| connection_process_parts(connection))
        .collect();
    state
        .process_displays
        .retain(|key, _| named.contains(&key.parts()));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortKey {
    Protocol,
    Process,
    Target,
    Outbound,
    State,
    Download,
}

fn columns_for(group_by: GroupBy) -> Vec<SortKey> {
    let mut keys = vec![SortKey::Protocol];
    if group_by == GroupBy::None {
        keys.push(SortKey::Process);
    }
    keys.extend([
        SortKey::Target,
        SortKey::Outbound,
        SortKey::State,
        SortKey::Download,
    ]);
    keys
}

/// The sort the table shows, as a column of the current layout.
pub fn sort_column(state: &State) -> Option<(usize, SortDirection)> {
    let (key, direction) = state.sort?;
    columns_for(state.group_by)
        .iter()
        .position(|candidate| *candidate == key)
        .map(|index| (index, direction))
}

/// The table's sort event, as the key it names in the current layout.
pub fn sort_key(
    group_by: GroupBy,
    column: Option<(usize, SortDirection)>,
) -> Option<(SortKey, SortDirection)> {
    let (index, direction) = column?;
    columns_for(group_by)
        .get(index)
        .map(|key| (*key, direction))
}

fn state_order(state: TrafficConnectionState) -> u8 {
    match state {
        TrafficConnectionState::Active => 0,
        TrafficConnectionState::Completed => 1,
        TrafficConnectionState::Cancelled => 2,
        TrafficConnectionState::Rejected => 3,
        TrafficConnectionState::Failed => 4,
        TrafficConnectionState::Unknown => 5,
    }
}

fn sorted<'a>(
    mut rows: Vec<&'a ConnectionRow>,
    sort: Option<(SortKey, SortDirection)>,
    displays: &HashMap<ProcessKey, ProcessDisplay>,
    text: Text,
) -> Vec<&'a ConnectionRow> {
    let Some((key, direction)) = sort else {
        return rows;
    };
    rows.sort_by(|a, b| {
        let ordering = match key {
            SortKey::Protocol => protocol_label(&a.protocol).cmp(protocol_label(&b.protocol)),
            SortKey::Process => {
                subject_label(a, displays, text).cmp(subject_label(b, displays, text))
            }
            SortKey::Target => target(a).cmp(target(b)),
            SortKey::Outbound => a.outbound.cmp(&b.outbound),
            SortKey::State => state_order(a.state).cmp(&state_order(b.state)),
            SortKey::Download => a.download_bytes.cmp(&b.download_bytes),
        };
        match direction {
            SortDirection::Ascending => ordering,
            SortDirection::Descending => ordering.reverse(),
        }
    });
    rows
}

fn target(connection: &TrafficConnectionSnapshot) -> &str {
    connection
        .host
        .as_deref()
        .unwrap_or(&connection.destination)
}

fn protocol_label(protocol: &TrafficConnectionProtocol) -> &'static str {
    match protocol {
        TrafficConnectionProtocol::Tcp => "TCP",
        TrafficConnectionProtocol::Udp => "UDP",
    }
}

/// A row of the group list and the connections it stands for.
#[derive(Debug, Clone)]
struct Group<'a> {
    key: String,
    title: String,
    icon: Option<Image>,
    fallback: Icon,
    connections: Vec<&'a ConnectionRow>,
    bytes: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum SubjectBucket<'a> {
    Process(&'a str, Option<&'a str>),
    Client(&'a str),
    Unknown,
}

enum Subject<'a> {
    Process {
        name: &'a str,
        display: Option<&'a ProcessDisplay>,
    },
    Client(&'a str),
    Unknown,
}

/// The key of the group of the programs that show `name` and `icon`. An
/// icon is told by its image: programs that show one icon share one image
/// ([`shared_icon`]).
fn program_key(name: &str, icon: Option<&Image>) -> String {
    match icon {
        Some(icon) => format!("{name}\u{0}{:p}", icon.0),
        None => format!("{name}\u{0}"),
    }
}

fn client_key(client: &str) -> String {
    format!("client\u{0}{client}")
}

/// Connections bucketed by host or by process/client, busiest first. Local
/// executables that show one name and one icon, as an app and the helpers in
/// its bundle do, are one group; non-host LAN or shared-link clients group by
/// their client identity.
fn groups<'a>(
    connections: &[&'a ConnectionRow],
    group_by: GroupBy,
    displays: &HashMap<ProcessKey, ProcessDisplay>,
    text: Text,
) -> Vec<Group<'a>> {
    fn place<'a>(
        groups: &mut Vec<Group<'a>>,
        index: &mut HashMap<String, usize>,
        key: String,
        title: &str,
        icon: Option<Image>,
        fallback: Icon,
    ) -> usize {
        *index.entry(key).or_insert_with_key(|key| {
            groups.push(Group {
                key: key.clone(),
                title: title.into(),
                icon,
                fallback,
                connections: Vec::new(),
                bytes: 0,
            });
            groups.len() - 1
        })
    }
    let mut groups: Vec<Group<'a>> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    // The group of each executable or client, so what it shows is looked up once without allocating keys.
    let mut subjects: HashMap<SubjectBucket<'a>, usize> = HashMap::new();
    for &connection in connections {
        let position = if group_by == GroupBy::Host {
            let host = connection
                .host
                .as_deref()
                .map(str::trim)
                .filter(|host| !host.is_empty())
                .unwrap_or(&connection.destination);
            if let Some(&existing) = index.get(host) {
                existing
            } else {
                place(
                    &mut groups,
                    &mut index,
                    host.into(),
                    host,
                    None,
                    Icon::Globe,
                )
            }
        } else {
            let bucket = match connection_process_parts(connection) {
                Some((name, path)) => SubjectBucket::Process(name, path),
                None => match connection
                    .client
                    .as_deref()
                    .map(str::trim)
                    .filter(|client| !client.is_empty())
                {
                    Some(client) => SubjectBucket::Client(client),
                    None => SubjectBucket::Unknown,
                },
            };
            *subjects
                .entry(bucket)
                .or_insert_with(|| match subject(connection, displays) {
                    Subject::Process { name, display } => {
                        let icon = display.and_then(|display| display.icon.clone());
                        let key = program_key(name, icon.as_ref());
                        place(&mut groups, &mut index, key, name, icon, Icon::App)
                    }
                    Subject::Client(client) => place(
                        &mut groups,
                        &mut index,
                        client_key(client),
                        client,
                        None,
                        Icon::Nodes,
                    ),
                    Subject::Unknown => {
                        let unknown = text.unknown_process();
                        place(
                            &mut groups,
                            &mut index,
                            String::new(),
                            unknown,
                            None,
                            Icon::App,
                        )
                    }
                })
        };
        let group = &mut groups[position];
        group.connections.push(connection);
        group.bytes += connection.upload_bytes + connection.download_bytes;
    }
    groups.sort_by_key(|group| std::cmp::Reverse(group.bytes));
    groups
}

/// Active process/client group summary for the activity page's live ranking,
/// sharing the exact group keys (`program_key`, `client_key`, `""`) used by
/// [`GroupBy::Process`] in the connections view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ActiveProcessSummary {
    pub key: String,
    pub name: String,
    pub icon: Option<Image>,
    pub fallback: Icon,
    pub tcp: u64,
    pub udp: u64,
    pub download_bytes: u64,
    pub upload_bytes: u64,
}

/// Active destination host summary for the activity page's live ranking,
/// sharing the exact group key used by [`GroupBy::Host`] in the connections view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ActiveHostSummary {
    pub key: String,
    pub host: String,
    pub outbound: String,
    pub tcp: u64,
    pub udp: u64,
    pub download_bytes: u64,
    pub upload_bytes: u64,
}

pub(crate) fn summarize_active_connections(
    rows: &[ConnectionRow],
    displays: &HashMap<ProcessKey, ProcessDisplay>,
    text: Text,
) -> (Vec<ActiveProcessSummary>, Vec<ActiveHostSummary>) {
    let mut processes: Vec<ActiveProcessSummary> = Vec::new();
    let mut proc_index: HashMap<String, usize> = HashMap::new();
    let mut subjects: HashMap<SubjectBucket<'_>, usize> = HashMap::new();

    let mut hosts: Vec<ActiveHostSummary> = Vec::new();
    let mut host_index: HashMap<String, usize> = HashMap::new();

    for connection in rows {
        if connection.state != TrafficConnectionState::Active {
            continue;
        }
        let is_tcp = connection.protocol == TrafficConnectionProtocol::Tcp;

        let bucket = match connection_process_parts(connection) {
            Some((name, path)) => SubjectBucket::Process(name, path),
            None => match connection
                .client
                .as_deref()
                .map(str::trim)
                .filter(|client| !client.is_empty())
            {
                Some(client) => SubjectBucket::Client(client),
                None => SubjectBucket::Unknown,
            },
        };
        let proc_pos = *subjects.entry(bucket).or_insert_with(|| {
            let (key, name, icon, fallback) = match subject(connection, displays) {
                Subject::Process { name, display } => {
                    let icon = display.and_then(|display| display.icon.clone());
                    let key = program_key(name, icon.as_ref());
                    (key, name.to_string(), icon, Icon::App)
                }
                Subject::Client(client) => {
                    (client_key(client), client.to_string(), None, Icon::Nodes)
                }
                Subject::Unknown => (
                    String::new(),
                    text.unknown_process().to_string(),
                    None,
                    Icon::App,
                ),
            };
            *proc_index.entry(key).or_insert_with_key(|key| {
                processes.push(ActiveProcessSummary {
                    key: key.clone(),
                    name,
                    icon,
                    fallback,
                    tcp: 0,
                    udp: 0,
                    download_bytes: 0,
                    upload_bytes: 0,
                });
                processes.len() - 1
            })
        });
        let proc_entry = &mut processes[proc_pos];
        if is_tcp {
            proc_entry.tcp += 1;
        } else {
            proc_entry.udp += 1;
        }
        proc_entry.download_bytes += connection.download_bytes;
        proc_entry.upload_bytes += connection.upload_bytes;

        let host_name = connection
            .host
            .as_deref()
            .map(str::trim)
            .filter(|host| !host.is_empty())
            .unwrap_or(&connection.destination);
        let host_pos = if let Some(&existing) = host_index.get(host_name) {
            existing
        } else {
            let idx = hosts.len();
            host_index.insert(host_name.to_string(), idx);
            hosts.push(ActiveHostSummary {
                key: host_name.to_string(),
                host: host_name.to_string(),
                outbound: connection.outbound.to_string(),
                tcp: 0,
                udp: 0,
                download_bytes: 0,
                upload_bytes: 0,
            });
            idx
        };
        let host_entry = &mut hosts[host_pos];
        if is_tcp {
            host_entry.tcp += 1;
        } else {
            host_entry.udp += 1;
        }
        host_entry.download_bytes += connection.download_bytes;
        host_entry.upload_bytes += connection.upload_bytes;
    }

    processes.sort_by(|a, b| {
        (b.download_bytes + b.upload_bytes)
            .cmp(&(a.download_bytes + a.upload_bytes))
            .then_with(|| (b.tcp + b.udp).cmp(&(a.tcp + a.udp)))
            .then_with(|| a.name.cmp(&b.name))
    });
    hosts.sort_by(|a, b| {
        (b.download_bytes + b.upload_bytes)
            .cmp(&(a.download_bytes + a.upload_bytes))
            .then_with(|| (b.tcp + b.udp).cmp(&(a.tcp + a.udp)))
            .then_with(|| a.host.cmp(&b.host))
    });
    (processes, hosts)
}

fn state_cell(state: TrafficConnectionState, text: Text) -> Cell {
    let (label, tone) = match state {
        TrafficConnectionState::Active => (text.state_active(), Tone::Success),
        TrafficConnectionState::Completed => (text.state_completed(), Tone::Muted),
        TrafficConnectionState::Cancelled => (text.state_cancelled(), Tone::Muted),
        TrafficConnectionState::Rejected => (text.state_rejected(), Tone::Warning),
        TrafficConnectionState::Failed => (text.state_failed(), Tone::Danger),
        TrafficConnectionState::Unknown => (text.state_unknown(), Tone::Muted),
    };
    Cell::Status {
        text: label.into(),
        tone,
    }
}

fn display_name<'a>(
    connection: &'a TrafficConnectionSnapshot,
    displays: &'a HashMap<ProcessKey, ProcessDisplay>,
) -> Option<(&'a str, Option<&'a ProcessDisplay>)> {
    let parts = connection_process_parts(connection)?;
    let display = displays.get(&parts as &dyn ProcessLookup);
    Some((
        display
            .and_then(|display| display.name.as_deref())
            .unwrap_or(parts.0),
        display,
    ))
}

fn subject<'a>(
    connection: &'a TrafficConnectionSnapshot,
    displays: &'a HashMap<ProcessKey, ProcessDisplay>,
) -> Subject<'a> {
    if let Some((name, display)) = display_name(connection, displays) {
        return Subject::Process { name, display };
    }
    if let Some(client) = connection
        .client
        .as_deref()
        .map(str::trim)
        .filter(|client| !client.is_empty())
    {
        return Subject::Client(client);
    }
    Subject::Unknown
}

fn subject_label<'a>(
    connection: &'a TrafficConnectionSnapshot,
    displays: &'a HashMap<ProcessKey, ProcessDisplay>,
    text: Text,
) -> &'a str {
    match subject(connection, displays) {
        Subject::Process { name, .. } => name,
        Subject::Client(client) => client,
        Subject::Unknown => text.unknown_process(),
    }
}

fn connection_row(
    connection: &TrafficConnectionSnapshot,
    with_process: bool,
    displays: &HashMap<ProcessKey, ProcessDisplay>,
    text: Text,
) -> Row {
    let mut cells = vec![Cell::Badge {
        text: protocol_label(&connection.protocol).into(),
        tone: Tone::Muted,
    }];
    if with_process {
        cells.push(match subject(connection, displays) {
            Subject::Process { name, display } => Cell::Process {
                name: name.into(),
                icon: display.and_then(|display| display.icon.clone()),
                fallback: Icon::App,
            },
            Subject::Client(client) => Cell::Process {
                name: client.into(),
                icon: None,
                fallback: Icon::Nodes,
            },
            Subject::Unknown => Cell::Process {
                name: text.unknown_process().into(),
                icon: None,
                fallback: Icon::App,
            },
        });
    }
    cells.push(Cell::Text {
        text: target(connection).into(),
        tone: Tone::Default,
        mono: false,
    });
    cells.push(Cell::Badge {
        text: connection.outbound.to_string(),
        tone: Tone::Accent,
    });
    cells.push(state_cell(connection.state, text));
    cells.push(Cell::Number(format::bytes(connection.download_bytes)));
    Row {
        key: connection.id.to_string(),
        cells,
    }
}

fn table_columns(group_by: GroupBy, text: Text) -> Vec<Column> {
    columns_for(group_by)
        .into_iter()
        .map(|key| {
            let (title, width) = match key {
                SortKey::Protocol => (text.col_protocol(), ColumnWidth::Fixed(56.0)),
                SortKey::Process => (text.col_process(), ColumnWidth::Fixed(150.0)),
                // Beside the group list the target gives way further.
                SortKey::Target => (
                    text.col_target(),
                    ColumnWidth::Flexible {
                        min: if group_by == GroupBy::None {
                            140.0
                        } else {
                            100.0
                        },
                    },
                ),
                SortKey::Outbound => (text.col_outbound(), ColumnWidth::Fixed(110.0)),
                SortKey::State => (text.col_state(), ColumnWidth::Fixed(80.0)),
                SortKey::Download => (text.col_download(), ColumnWidth::Fixed(80.0)),
            };
            Column {
                title: title.into(),
                width,
                align: if key == SortKey::Download {
                    ColumnAlign::Trailing
                } else {
                    ColumnAlign::Leading
                },
                sortable: true,
            }
        })
        .collect()
}

pub fn termination_text(termination: &ConnectionTermination, text: Text) -> String {
    match termination {
        ConnectionTermination::Completed => text.termination_completed().into(),
        ConnectionTermination::Cancelled => text.termination_cancelled().into(),
        ConnectionTermination::ClientClosed { .. } => text.termination_client_closed().into(),
        ConnectionTermination::RouteRejected => text.termination_route_rejected().into(),
        ConnectionTermination::PolicyRejected { reason } => match reason {
            EgressPolicyRejection::ScopedTargetRequiresDirect => {
                text.termination_scoped_requires_direct().into()
            }
            EgressPolicyRejection::UnresolvedIpv6Scope => {
                text.termination_scope_unresolved().into()
            }
        },
        ConnectionTermination::Failed { stage, cause } => {
            text.termination_failure(stage_label(*stage, text), &failure_text(cause, text))
        }
        ConnectionTermination::Unknown => text.termination_unknown().into(),
    }
}

fn stage_label(stage: TcpFlowStage, text: Text) -> &'static str {
    match stage {
        TcpFlowStage::Admission => text.stage_admission(),
        TcpFlowStage::Enrich => text.stage_enrich(),
        TcpFlowStage::Route => text.stage_route(),
        TcpFlowStage::Dial => text.stage_dial(),
        TcpFlowStage::Reply => text.stage_reply(),
        TcpFlowStage::Relay => text.stage_relay(),
    }
}

fn io_message(message: &str, error_kind: &str, os_code: Option<i32>, text: Text) -> String {
    if !message.is_empty() {
        return message.into();
    }
    match os_code {
        Some(code) => format!("{error_kind} ({})", text.failure_os_code(code)),
        None => error_kind.into(),
    }
}

fn failure_text(cause: &ConnectionFailureCause, text: Text) -> String {
    match cause {
        ConnectionFailureCause::Io {
            side,
            action,
            error_kind,
            os_code,
            message,
        } => {
            let side = match side {
                TcpFlowIoSide::Client => text.side_client(),
                TcpFlowIoSide::Upstream => text.side_upstream(),
            };
            text.failure_io(
                side,
                action_label(*action, text),
                &io_message(message, error_kind, *os_code, text),
            )
        }
        ConnectionFailureCause::UnattributedIo {
            error_kind,
            os_code,
            message,
        } => text.failure_unattributed_io(&io_message(message, error_kind, *os_code, text)),
        ConnectionFailureCause::Budget {
            budget,
            duration_ms,
        } => {
            let seconds = format::seconds(*duration_ms);
            match budget {
                TcpFlowBudget::Dial => text.failure_dial_timeout(&seconds),
                TcpFlowBudget::FirstUpstreamByte => text.failure_first_byte_timeout(&seconds),
                TcpFlowBudget::HalfClose => text.failure_half_close_timeout(&seconds),
                TcpFlowBudget::Idle => text.failure_idle_timeout(&seconds),
            }
        }
        ConnectionFailureCause::Outbound { stage, message } => {
            let stage = match stage {
                OutboundStage::Config => text.outbound_config(),
                OutboundStage::Local => text.outbound_local(),
                OutboundStage::HopResolve => text.outbound_hop_resolve(),
                OutboundStage::HopConnect => text.outbound_hop_connect(),
                OutboundStage::HopAuth => text.outbound_hop_auth(),
                OutboundStage::HopProtocol => text.outbound_hop_protocol(),
                OutboundStage::TargetResolve => text.outbound_target_resolve(),
                OutboundStage::Target => text.outbound_target(),
            };
            text.failure_outbound(stage, message)
        }
        ConnectionFailureCause::Message { message } => message.clone(),
    }
}

fn action_label(action: TcpFlowIoAction, text: Text) -> &'static str {
    match action {
        TcpFlowIoAction::Read => text.action_read(),
        TcpFlowIoAction::Write => text.action_write(),
        TcpFlowIoAction::Flush => text.action_flush(),
        TcpFlowIoAction::Shutdown => text.action_shutdown(),
    }
}

/// The search's words, lowercase.
/// Every word is in the connection's host, address, program, outbound or
/// protocol.
fn matches(
    connection: &TrafficConnectionSnapshot,
    terms: &[String],
    displays: &HashMap<ProcessKey, ProcessDisplay>,
    scratch: &mut String,
) -> bool {
    if terms.is_empty() {
        return true;
    }
    let fields = [
        connection.host.as_deref(),
        Some(&*connection.destination),
        display_name(connection, displays).map(|(name, _)| name),
        connection.process_name.as_deref(),
        connection.client.as_deref(),
        Some(&*connection.outbound),
        Some(protocol_label(&connection.protocol)),
    ];
    terms.iter().all(|term| {
        fields
            .iter()
            .flatten()
            .any(|field| format::contains_case_insensitive(field, term, scratch))
    })
}

/// Processes the shown rows name that have no display yet, to resolve.
pub fn unresolved_processes(state: &State) -> Vec<(ProcessKey, String, Option<String>)> {
    let mut seen = std::collections::HashSet::new();
    state
        .connections
        .connections
        .iter()
        .chain(state.activity.active_rows().iter())
        .filter_map(|connection| {
            let parts = connection_process_parts(connection)?;
            if !seen.insert(parts) {
                return None;
            }
            // Resolve programs, not their connections: a full table often
            // names only a handful of executables.
            let lookup = &parts as &dyn ProcessLookup;
            (!state.process_displays.contains_key(lookup) && !state.resolving.contains(lookup))
                .then(|| {
                    (
                        process_key(parts.0, parts.1),
                        parts.0.to_string(),
                        parts.1.map(str::to_string),
                    )
                })
        })
        .collect()
}

fn projection(state: &State) -> Projection {
    let text = state.text();
    let key = MemoKey {
        revision: state.connections.revision,
        group_by: state.group_by,
        group: state.selected_group.clone(),
        search: state.connection_search.clone(),
        sort: state.sort,
        displays: state.displays_revision,
        lang: state.lang,
    };
    let mut memo = state.connections.memo.0.borrow_mut();
    if let Some(cached) = memo.as_ref() {
        if cached.key == key {
            return Projection {
                table: cached.table.clone(),
                groups: cached.groups.clone(),
                active_ids: cached.active_ids.clone(),
            };
        }
    }
    // Filtering and sorting change the order, not a row's content. Language,
    // process displays and the presence of the program column change content.
    let mut previous = memo
        .take()
        .filter(|cached| {
            cached.key.lang == key.lang
                && cached.key.displays == key.displays
                && (cached.key.group_by == GroupBy::None) == (key.group_by == GroupBy::None)
        })
        .map(|cached| cached.rendered)
        .unwrap_or_default();
    let mut rendered =
        HashMap::with_capacity(previous.len().max(state.connections.connections.len()));
    let mut active_ids = Vec::new();
    let mut render = |connection: &ConnectionRow| {
        let row = previous
            .remove(&connection.id)
            .filter(|(source, _)| Arc::ptr_eq(source, connection))
            .map(|(_, row)| row)
            .unwrap_or_else(|| {
                Rc::new(connection_row(
                    connection,
                    state.group_by == GroupBy::None,
                    &state.process_displays,
                    text,
                ))
            });
        if connection.state == TrafficConnectionState::Active {
            active_ids.push(row.key.clone());
        }
        rendered.insert(connection.id.clone(), (connection.clone(), row.clone()));
        row
    };
    let terms = format::search_terms(&state.connection_search);
    let mut search_scratch = String::new();
    let connections: Vec<&ConnectionRow> = state
        .connections
        .connections
        .iter()
        .filter(|connection| {
            matches(
                connection,
                &terms,
                &state.process_displays,
                &mut search_scratch,
            )
        })
        .collect();
    let (table_rows, group_rows) = if state.group_by == GroupBy::None {
        let rows: Vec<Rc<Row>> = sorted(connections, state.sort, &state.process_displays, text)
            .into_iter()
            .map(&mut render)
            .collect();
        (rows, Vec::new())
    } else {
        let groups = groups(&connections, state.group_by, &state.process_displays, text);
        let selected = state
            .selected_group
            .as_ref()
            .and_then(|key| groups.iter().find(|group| &group.key == key))
            .or(groups.first());
        let table_rows = selected
            .map(|group| {
                sorted(
                    group.connections.clone(),
                    state.sort,
                    &state.process_displays,
                    text,
                )
                .into_iter()
                .map(&mut render)
                .collect()
            })
            .unwrap_or_default();
        let group_rows = groups
            .iter()
            .map(|group| {
                Rc::new(Row {
                    key: group.key.clone(),
                    cells: vec![Cell::TwoLine {
                        title: group.title.clone(),
                        detail: text.connection_count(group.connections.len()),
                        icon: group.icon.clone(),
                        fallback: group.fallback,
                        trailing: format::bytes(group.bytes),
                        trailing_tone: Tone::Muted,
                    }],
                })
            })
            .collect();
        (table_rows, group_rows)
    };
    let table_rows = Rc::new(table_rows);
    let group_rows = Rc::new(group_rows);
    let active_ids = Rc::new(active_ids);
    *memo = Some(MemoEntry {
        key,
        table: table_rows.clone(),
        groups: group_rows.clone(),
        active_ids: active_ids.clone(),
        rendered,
    });
    Projection {
        table: table_rows,
        groups: group_rows,
        active_ids,
    }
}

/// The active connections currently shown in the table (matching the search
/// and, in a grouped view, the shown group).
pub fn shown_active_ids(state: &State) -> Vec<String> {
    (*projection(state).active_ids).clone()
}

/// The group whose connections the table shows: the chosen one while it
/// exists, otherwise the busiest.
pub fn shown_group(state: &State) -> Option<String> {
    if state.group_by == GroupBy::None {
        return None;
    }
    let group_rows = projection(state).groups;
    state
        .selected_group
        .as_ref()
        .filter(|key| group_rows.iter().any(|row| &row.key == *key))
        .cloned()
        .or_else(|| group_rows.first().map(|row| row.key.clone()))
}

pub fn view(state: &State) -> Node {
    let text = state.text();
    let Projection {
        table: table_rows,
        groups: group_rows,
        active_ids,
    } = projection(state);
    let totals = state.connections.totals.clone().unwrap_or(TrafficTotals {
        upload_bytes: 0,
        download_bytes: 0,
        active_connections: 0,
        processes: 0,
    });
    let group_by_index = match state.group_by {
        GroupBy::None => 0,
        GroupBy::Host => 1,
        GroupBy::Process => 2,
    };
    let narrowed = state.group_by != GroupBy::None || !state.connection_search.trim().is_empty();
    let can_close = if narrowed {
        !active_ids.is_empty()
    } else {
        totals.active_connections > 0 || !active_ids.is_empty()
    };
    let close_button = if narrowed {
        button(text.close_shown_connections(), node::ButtonStyle::Plain)
            .icon(Icon::Stop)
            .enabled(can_close)
            .on_press(Msg::Connections(ConnectionsMsg::CloseShown))
            .tooltip(Some(text.close_shown_connections_tooltip(active_ids.len())))
    } else {
        button(text.close_all_connections(), node::ButtonStyle::Plain)
            .icon(Icon::Stop)
            .enabled(can_close)
            .on_press(Msg::Connections(ConnectionsMsg::CloseAll))
            .tooltip(Some(text.close_all_connections_tooltip().into()))
    };
    let toolbar = row(
        12.0,
        vec![
            segmented(
                vec![
                    text.flat().into(),
                    text.by_host().into(),
                    text.by_process().into(),
                ],
                Some(group_by_index),
                true,
                |index| {
                    Msg::Connections(ConnectionsMsg::GroupBy(match index {
                        1 => GroupBy::Host,
                        2 => GroupBy::Process,
                        _ => GroupBy::None,
                    }))
                },
            ),
            spacer(),
            search_field(
                state.connection_search.clone(),
                text.search_connections(),
                |search| Msg::Connections(ConnectionsMsg::Search(search)),
            ),
            close_button,
            button(text.clear(), node::ButtonStyle::Plain)
                .icon(Icon::Clear)
                .on_press(Msg::Connections(ConnectionsMsg::Clear))
                .tooltip(Some(text.clear_tooltip().into())),
        ],
    );
    let empty = if state.connections.revision.is_none() {
        text.loading()
    } else if !state.connection_search.trim().is_empty() {
        text.connections_no_match()
    } else {
        text.connections_empty()
    };
    let selected = state
        .selected_connection
        .as_ref()
        .filter(|id| table_rows.iter().any(|row| &row.key == *id));
    let connection_table = table(Table {
        columns: table_columns(state.group_by, text),
        rows: table_rows.into(),
        header: true,
        row_height: 32.0,
        selection: Selection::Single,
        selected: selected.cloned().into_iter().collect(),
        sort: sort_column(state),
        empty: Some(empty.into()),
        on_select: Some(Handler::new(|keys: Vec<String>| {
            Msg::Connections(ConnectionsMsg::Select(keys.into_iter().next()))
        })),
        on_activate: None,
        on_sort: Some(Handler::new(|column| {
            Msg::Connections(ConnectionsMsg::Sort(column))
        })),
        on_move: None,
    })
    .grow()
    .key("connections");
    let body = if state.group_by == GroupBy::None {
        connection_table
    } else {
        let group_list = table(Table {
            columns: vec![Column {
                title: String::new(),
                width: ColumnWidth::Flexible { min: 160.0 },
                align: ColumnAlign::Leading,
                sortable: false,
            }],
            rows: group_rows.into(),
            header: false,
            row_height: 44.0,
            selection: Selection::Single,
            selected: shown_group(state).into_iter().collect(),
            sort: None,
            empty: None,
            on_select: Some(Handler::new(|keys: Vec<String>| {
                match keys.into_iter().next() {
                    Some(key) => Msg::Connections(ConnectionsMsg::SelectGroup(key)),
                    None => Msg::Connections(ConnectionsMsg::Select(None)),
                }
            })),
            on_activate: None,
            on_sort: None,
            on_move: None,
        })
        .key("groups");
        split(220.0, group_list, connection_table).grow()
    };
    let mut children = vec![toolbar, body];
    if let Some(connection) = selected.and_then(|id| {
        state
            .connections
            .connections
            .iter()
            .find(|connection| &*connection.id == id.as_str())
    }) {
        children.push(detail(connection, state));
    }
    // The totals close the page, where the search row leaves them room.
    children.push(facts(vec![
        fact(
            text.connections_active(),
            totals.active_connections.to_string(),
        ),
        fact(text.process_count(), totals.processes.to_string()),
        fact(text.upload_total(), format::bytes(totals.upload_bytes)),
        fact(text.download_total(), format::bytes(totals.download_bytes)),
    ]));
    card(children).grow()
}

fn detail(connection: &TrafficConnectionSnapshot, state: &State) -> Node {
    let text = state.text();
    let name = subject_label(connection, &state.process_displays, text).to_string();
    let Cell::Status {
        text: state_label,
        tone,
    } = state_cell(connection.state, text)
    else {
        unreachable!()
    };
    let duration =
        connection.closed_at_unix.unwrap_or_else(format::now_unix) - connection.opened_at_unix;
    let mut items = vec![
        field(text.field_target(), target(connection)),
        field(text.field_address(), &*connection.destination),
        field(
            text.field_source(),
            connection.source.as_deref().unwrap_or("—"),
        ),
        field(text.field_rule(), connection.rule.as_deref().unwrap_or("—")),
        field(text.field_inbound(), connection.inbound),
        field(text.field_outbound(), &*connection.outbound),
        field(
            text.field_egress_interface(),
            connection
                .egress_interface
                .map(|index| format!("#{index}"))
                .unwrap_or_else(|| "—".into()),
        ),
        field(
            text.field_opened_at(),
            format::clock(connection.opened_at_unix),
        ),
        field(text.field_duration(), format::duration(duration)),
        field(text.upload(), format::bytes(connection.upload_bytes)),
        field(text.download(), format::bytes(connection.download_bytes)),
    ];
    if let Some(termination) = &connection.termination {
        let mut item = field(
            text.field_termination(),
            termination_text(termination, text),
        );
        item.wide = true;
        items.push(item);
    }
    let mut header = vec![
        badge(protocol_label(&connection.protocol), Tone::Muted),
        node::text(name, TextStyle::Heading, Tone::Default),
        badge(state_label, tone),
        spacer(),
    ];
    if connection.state == TrafficConnectionState::Active {
        header.push(
            button(text.close_connection(), node::ButtonStyle::Plain)
                .icon(Icon::Stop)
                .on_press(Msg::Connections(ConnectionsMsg::Close(
                    connection.id.to_string(),
                )))
                .tooltip(Some(text.close_connection().into())),
        );
    }
    header.push(
        icon_button(Icon::Close)
            .on_press(Msg::Connections(ConnectionsMsg::Select(None)))
            .tooltip(Some(text.close_detail().into())),
    );
    column(10.0, vec![row(10.0, header), fields(3, items)]).key("detail")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connection(id: &str, opened: i64) -> TrafficConnectionSnapshot {
        TrafficConnectionSnapshot {
            id: id.into(),
            profile_id: None,
            protocol: TrafficConnectionProtocol::Tcp,
            process_name: None,
            process_path: None,
            client: None,
            source: None,
            destination: "1.1.1.1:443".into(),
            host: None,
            rule: None,
            inbound: "tun".into(),
            outbound: "DIRECT".into(),
            egress_interface: None,
            upload_bytes: 0,
            download_bytes: 0,
            opened_at_unix: opened,
            updated_at_unix: opened,
            state: TrafficConnectionState::Active,
            termination: None,
            closed_at_unix: None,
        }
    }

    fn update(
        revision: u64,
        rows: Vec<TrafficConnectionSnapshot>,
        removed: &[&str],
        full: bool,
    ) -> ConnectionsUpdate {
        let active_connections = rows
            .iter()
            .filter(|row| row.state == TrafficConnectionState::Active)
            .count() as u64;
        ConnectionsUpdate {
            revision,
            full,
            totals: TrafficTotals {
                upload_bytes: 0,
                download_bytes: 0,
                active_connections,
                processes: 0,
            },
            rows: rows.into_iter().map(std::sync::Arc::new).collect(),
            removed: removed.iter().map(|id| (*id).into()).collect(),
        }
    }

    fn ids(view: &ConnectionsView) -> Vec<&str> {
        view.connections
            .iter()
            .map(|connection| &*connection.id)
            .collect()
    }

    fn start() -> ConnectionsView {
        let mut view = ConnectionsView::default();
        view.apply(update(
            1,
            vec![
                connection("c", 30),
                connection("b", 20),
                connection("a", 10),
            ],
            &[],
            true,
        ));
        view
    }

    #[test]
    fn displays_of_programs_no_row_names_go_once_there_are_many() {
        let mut state = State::new(crate::text::Lang::En);
        let named = |name: &str| {
            let mut row = connection(name, 10);
            row.process_name = Some(name.into());
            row.process_path = Some(format!("/Applications/{name}").into());
            row
        };
        state
            .connections
            .apply(update(1, vec![named("a"), named("b")], &[], true));
        let display = || ProcessDisplay {
            name: None,
            icon: None,
        };
        for key in ["a", "b"] {
            let key = process_key(key, Some(&format!("/Applications/{key}")));
            state.process_displays.insert(key, display());
        }
        // A program that left the table keeps its display for when it comes
        // back, while there are few of them.
        for gone in 0..DISPLAYS_KEPT - 2 {
            state
                .process_displays
                .insert(process_key(&format!("gone-{gone}"), None), display());
        }
        forget_unnamed_displays(&mut state);
        assert_eq!(state.process_displays.len(), DISPLAYS_KEPT);

        state
            .process_displays
            .insert(process_key("one-more", None), display());
        forget_unnamed_displays(&mut state);
        let mut kept: Vec<_> = state.process_displays.keys().cloned().collect();
        kept.sort();
        assert_eq!(
            kept,
            [
                process_key("a", Some("/Applications/a")),
                process_key("b", Some("/Applications/b")),
            ]
        );
    }

    #[test]
    fn a_released_view_holds_no_row_and_asks_for_all_of_them() {
        let mut view = start();
        let row = view.connections[0].clone();
        assert_eq!(std::sync::Arc::strong_count(&row), 2);
        view.release();
        assert_eq!(std::sync::Arc::strong_count(&row), 1);
        assert!(view.connections.is_empty());
        assert_eq!(view.revision, None, "the next read is of every row");
    }

    #[test]
    fn a_full_update_replaces_the_view() {
        let mut view = start();
        view.apply(update(5, vec![connection("z", 1)], &[], true));
        assert_eq!(ids(&view), ["z"]);
        assert_eq!(view.revision, Some(5));
    }

    #[test]
    fn changed_rows_keep_their_place() {
        let mut view = start();
        let mut changed = connection("b", 20);
        changed.download_bytes = 9;
        view.apply(update(2, vec![changed], &[], false));
        assert_eq!(ids(&view), ["c", "b", "a"]);
        assert_eq!(view.connections[1].download_bytes, 9);
    }

    #[test]
    fn history_updates_rebuild_only_the_rows_that_changed() {
        let mut state = State::new(crate::text::Lang::En);
        state.connections = start();
        let before = projection(&state).table;
        let mut changed = connection("b", 20);
        changed.download_bytes = 4096;
        state
            .connections
            .apply(update(2, vec![connection("d", 40), changed], &["a"], false));
        let after = projection(&state).table;
        assert_eq!(
            after.iter().map(|row| row.key.as_str()).collect::<Vec<_>>(),
            ["d", "c", "b"]
        );
        assert!(Rc::ptr_eq(&before[0], &after[1]), "unchanged c is shared");
        assert!(!Rc::ptr_eq(&before[1], &after[2]), "b has new content");
        assert_eq!(
            after[2].cells.last(),
            Some(&Cell::Number(format::bytes(4096)))
        );
        assert!(!state
            .connections
            .memo
            .0
            .borrow()
            .as_ref()
            .unwrap()
            .rendered
            .contains_key("a"));
    }

    #[test]
    fn filtering_and_sorting_reuse_rows_but_changed_display_text_rebuilds_them() {
        let mut state = State::new(crate::text::Lang::En);
        let mut first = connection("a", 20);
        first.host = Some("example.org".into());
        first.process_name = Some("curl".into());
        let second = connection("b", 10);
        state
            .connections
            .apply(update(1, vec![first, second], &[], true));
        let before = projection(&state).table;
        state.connection_search = "example".into();
        state.sort = Some((SortKey::Target, SortDirection::Ascending));
        let filtered = projection(&state).table;
        assert_eq!(filtered.len(), 1);
        assert!(Rc::ptr_eq(&before[0], &filtered[0]));
        assert_eq!(
            state
                .connections
                .memo
                .0
                .borrow()
                .as_ref()
                .unwrap()
                .rendered
                .len(),
            1
        );

        state.process_displays.insert(
            process_key("curl", None),
            ProcessDisplay {
                name: Some("New name".into()),
                icon: None,
            },
        );
        state.displays_revision += 1;
        let renamed = projection(&state).table;
        assert!(matches!(&renamed[0].cells[1], Cell::Process { name, .. } if name == "New name"));
        state.lang = crate::text::Lang::Zh;
        let translated = projection(&state).table;
        assert!(!Rc::ptr_eq(&renamed[0], &translated[0]));
        assert_ne!(renamed[0].cells[4], translated[0].cells[4]);

        let row = Rc::downgrade(&translated[0]);
        drop((before, filtered, renamed, translated));
        state.connections.release();
        assert!(
            row.upgrade().is_none(),
            "closing the page releases rendered rows"
        );
    }

    #[test]
    fn new_rows_merge_in_order_and_removed_ones_go() {
        let mut view = start();
        view.apply(update(
            2,
            vec![
                connection("d", 40),
                connection("b2", 20),
                connection("aa", 15),
            ],
            &["c"],
            false,
        ));
        assert_eq!(ids(&view), ["d", "b", "b2", "aa", "a"]);
    }

    #[test]
    fn a_reused_id_moves_to_where_its_new_connection_sorts() {
        let mut view = start();
        view.apply(update(
            2,
            vec![connection("a", 50), connection("a@10", 10)],
            &[],
            false,
        ));
        assert_eq!(ids(&view), ["a", "c", "b", "a@10"]);
    }

    #[test]
    fn groups_come_busiest_first() {
        let text = Text(crate::text::Lang::En);
        let mut first = connection("1", 1);
        first.host = Some("example.com".into());
        first.download_bytes = 10;
        let mut second = connection("2", 2);
        second.download_bytes = 100;
        let mut third = connection("3", 3);
        third.host = Some("example.com".into());
        third.upload_bytes = 5;
        let (first, second, third) = (Arc::new(first), Arc::new(second), Arc::new(third));
        let connections = vec![&first, &second, &third];
        let by_host = groups(&connections, GroupBy::Host, &HashMap::new(), text);
        let shown: Vec<_> = by_host
            .iter()
            .map(|group| (group.title.as_str(), group.connections.len(), group.bytes))
            .collect();
        assert_eq!(shown, [("1.1.1.1:443", 1, 100), ("example.com", 2, 15)]);
        let by_program = groups(&connections, GroupBy::Process, &HashMap::new(), text);
        assert_eq!(by_program.len(), 1, "no connection names its program");
        assert_eq!(by_program[0].title, text.unknown_process());
    }

    #[test]
    fn programs_that_show_one_name_and_one_icon_are_one_group() {
        let mut state = State::new(crate::text::Lang::En);
        let mut shows = |id: &str, name: &str, path: &str, title: Option<&str>, png: &[u8]| {
            let icon = (!png.is_empty()).then(|| shared_icon(&state, Arc::from(png)));
            state.process_displays.insert(
                process_key(name, Some(path)),
                ProcessDisplay {
                    name: title.map(String::from),
                    icon,
                },
            );
            let mut row = connection(id, 1);
            row.process_name = Some(name.into());
            row.process_path = Some(path.into());
            row.download_bytes = 1;
            row
        };
        let connections = vec![
            // An app and the helper in its bundle show as the app.
            shows(
                "app",
                "Browser",
                "/Applications/Browser.app/Contents/MacOS/Browser",
                Some("Browser"),
                b"browser",
            ),
            shows(
                "helper",
                "Browser Helper",
                "/Applications/Browser.app/Contents/Helpers/Browser Helper",
                Some("Browser"),
                b"browser",
            ),
            // Two programs of one name show different icons.
            shows(
                "beta",
                "Browser",
                "/Applications/Browser Beta.app/Contents/MacOS/Browser",
                Some("Browser"),
                b"beta",
            ),
            // Two executables of one name show nothing of their own.
            shows("system", "curl", "/usr/bin/curl", None, b""),
            shows("other", "curl", "/opt/curl", None, b""),
        ];
        state.connections.apply(update(1, connections, &[], true));
        state.group_by = GroupBy::Process;
        let group_rows = projection(&state).groups;
        let mut shown: Vec<_> = group_rows
            .iter()
            .map(|row| match &row.cells[0] {
                Cell::TwoLine {
                    title,
                    detail,
                    icon,
                    ..
                } => (
                    title.clone(),
                    detail.clone(),
                    icon.as_ref().map(|icon| icon.0.to_vec()),
                ),
                other => panic!("a group shows two lines, not {other:?}"),
            })
            .collect();
        shown.sort();
        assert_eq!(
            shown,
            [
                (
                    "Browser".into(),
                    "1 connection".into(),
                    Some(b"beta".to_vec())
                ),
                (
                    "Browser".into(),
                    "2 connections".into(),
                    Some(b"browser".to_vec())
                ),
                ("curl".into(), "2 connections".into(), None),
            ]
        );
        let keys: std::collections::HashSet<_> = group_rows.iter().map(|row| &row.key).collect();
        assert_eq!(keys.len(), 3, "each group has a key of its own");
    }

    fn searched(search: &str, group_by: GroupBy) -> (Vec<String>, Vec<String>) {
        let mut state = State::new(crate::text::Lang::En);
        let mut chrome = connection("chrome", 3);
        chrome.host = Some("www.Example.com".into());
        chrome.process_name = Some("com.google.Chrome".into());
        chrome.outbound = "Proxy".into();
        let mut curl = connection("curl", 2);
        curl.host = Some("api.example.org".into());
        curl.process_name = Some("curl".into());
        let mut dns = connection("dns", 1);
        dns.protocol = TrafficConnectionProtocol::Udp;
        dns.destination = "8.8.8.8:53".into();
        state
            .connections
            .apply(update(1, vec![chrome, curl, dns], &[], true));
        state.group_by = group_by;
        state.connection_search = search.into();
        let projected = projection(&state);
        let keys = |rows: &[Rc<Row>]| rows.iter().map(|row| row.key.clone()).collect();
        (keys(&projected.table), keys(&projected.groups))
    }

    #[test]
    fn the_search_finds_every_word_in_any_column_ignoring_case() {
        assert_eq!(searched("", GroupBy::None).0, ["chrome", "curl", "dns"]);
        assert_eq!(searched("EXAMPLE", GroupBy::None).0, ["chrome", "curl"]);
        assert_eq!(searched("example proxy", GroupBy::None).0, ["chrome"]);
        assert_eq!(searched("chrome", GroupBy::None).0, ["chrome"]);
        assert_eq!(searched("8.8.8", GroupBy::None).0, ["dns"]);
        assert_eq!(searched("udp", GroupBy::None).0, ["dns"]);
        assert!(searched("example dns", GroupBy::None).0.is_empty());
    }

    #[test]
    fn grouped_the_search_keeps_the_groups_with_a_match() {
        let (table_rows, group_rows) = searched("example", GroupBy::Host);
        assert_eq!(group_rows, ["www.Example.com", "api.example.org"]);
        assert_eq!(table_rows.len(), 1, "the busiest matching group shows");
        assert!(searched("nothing", GroupBy::Process).1.is_empty());
    }

    #[test]
    fn sort_columns_follow_the_layout() {
        assert_eq!(
            sort_key(GroupBy::None, Some((5, SortDirection::Descending))),
            Some((SortKey::Download, SortDirection::Descending))
        );
        assert_eq!(
            sort_key(GroupBy::Host, Some((4, SortDirection::Ascending))),
            Some((SortKey::Download, SortDirection::Ascending))
        );
        assert_eq!(
            sort_key(GroupBy::Host, Some((1, SortDirection::Ascending))),
            Some((SortKey::Target, SortDirection::Ascending))
        );
    }

    #[test]
    fn failures_read_as_their_stage_and_cause() {
        let text = Text(crate::text::Lang::En);
        let termination = ConnectionTermination::Failed {
            stage: TcpFlowStage::Dial,
            cause: ConnectionFailureCause::Budget {
                budget: TcpFlowBudget::Dial,
                duration_ms: 1500,
            },
        };
        assert_eq!(
            termination_text(&termination, text),
            "Connection setup: Connection timed out (1.5s)"
        );
    }

    fn buttons_in(node: &Node) -> Vec<&node::Button> {
        let mut out = Vec::new();
        fn visit<'a>(node: &'a Node, out: &mut Vec<&'a node::Button>) {
            if let node::Kind::Button(button) = &node.kind {
                out.push(button);
            }
            for child in &node.children {
                visit(child, out);
            }
        }
        visit(node, &mut out);
        out
    }

    #[test]
    fn shown_active_ids_follow_search_and_selected_group_and_skip_finished_rows() {
        let mut state = State::new(crate::text::Lang::En);
        let mut a = connection("a", 30);
        a.host = Some("alpha.example".into());
        a.download_bytes = 200;
        let mut b = connection("b", 20);
        b.host = Some("alpha.example".into());
        b.state = TrafficConnectionState::Completed;
        b.termination = Some(ConnectionTermination::Completed);
        b.closed_at_unix = Some(25);
        let mut c = connection("c", 10);
        c.host = Some("beta.example".into());
        c.download_bytes = 50;
        state.connections.apply(update(1, vec![a, b, c], &[], true));

        assert_eq!(shown_active_ids(&state), ["a", "c"]);

        state.connection_search = "beta".into();
        assert_eq!(shown_active_ids(&state), ["c"]);

        state.connection_search.clear();
        state.group_by = GroupBy::Host;
        assert_eq!(shown_active_ids(&state), ["a"]);
        state.selected_group = Some("beta.example".into());
        assert_eq!(shown_active_ids(&state), ["c"]);
    }

    #[test]
    fn toolbar_close_button_switches_between_close_all_and_close_shown_and_disables_when_idle() {
        let mut state = State::new(crate::text::Lang::En);
        let mut active = connection("live", 20);
        active.host = Some("alpha.example".into());
        let mut done = connection("done", 10);
        done.host = Some("beta.example".into());
        done.state = TrafficConnectionState::Completed;
        state
            .connections
            .apply(update(1, vec![active, done], &[], true));

        let flat_tree = view(&state);
        let flat_close = buttons_in(&flat_tree)
            .into_iter()
            .find(|button| button.label.as_deref() == Some("Close All"))
            .expect("flat view shows Close All");
        assert!(flat_close.enabled);
        assert_eq!(flat_close.icon, Some(Icon::Stop));
        assert_eq!(flat_close.tone, Tone::Default);
        assert!(matches!(
            flat_close.on_press.as_ref().map(|handler| handler.call(())),
            Some(Msg::Connections(ConnectionsMsg::CloseAll))
        ));

        state.connection_search = "beta".into();
        let filtered_tree = view(&state);
        let filtered_close = buttons_in(&filtered_tree)
            .into_iter()
            .find(|button| button.label.as_deref() == Some("Close Shown"))
            .expect("filtered view shows Close Shown");
        assert!(
            !filtered_close.enabled,
            "filtered view has only a finished row"
        );
        assert_eq!(filtered_close.icon, Some(Icon::Stop));
        assert_eq!(filtered_close.tone, Tone::Default);

        state.connection_search = "alpha".into();
        let matched_tree = view(&state);
        let matched_close = buttons_in(&matched_tree)
            .into_iter()
            .find(|button| button.label.as_deref() == Some("Close Shown"))
            .expect("filtered active view shows Close Shown");
        assert!(matched_close.enabled);
        assert_eq!(matched_close.icon, Some(Icon::Stop));
        assert_eq!(matched_close.tone, Tone::Default);
        assert!(matches!(
            matched_close
                .on_press
                .as_ref()
                .map(|handler| handler.call(())),
            Some(Msg::Connections(ConnectionsMsg::CloseShown))
        ));
    }

    #[test]
    fn detail_header_offers_close_button_only_for_active_connections() {
        let mut state = State::new(crate::text::Lang::En);
        let active = connection("core-1-tcp-7", 20);
        let mut cancelled = connection("core-1-tcp-8", 10);
        cancelled.state = TrafficConnectionState::Cancelled;
        cancelled.termination = Some(ConnectionTermination::Cancelled);
        cancelled.closed_at_unix = Some(15);
        state
            .connections
            .apply(update(1, vec![active, cancelled], &[], true));

        state.selected_connection = Some("core-1-tcp-7".into());
        let active_tree = view(&state);
        let close_btn = buttons_in(&active_tree)
            .into_iter()
            .find(|button| button.label.as_deref() == Some("Close Connection"))
            .expect("active detail header has Close Connection");
        assert_eq!(close_btn.icon, Some(Icon::Stop));
        assert_eq!(close_btn.tone, Tone::Default);
        assert!(matches!(
            close_btn.on_press.as_ref().map(|handler| handler.call(())),
            Some(Msg::Connections(ConnectionsMsg::Close(id))) if id == "core-1-tcp-7"
        ));

        state.selected_connection = Some("core-1-tcp-8".into());
        let finished_tree = view(&state);
        assert!(
            buttons_in(&finished_tree)
                .into_iter()
                .all(|button| button.label.as_deref() != Some("Close Connection")),
            "finished detail header hides Close Connection"
        );
    }

    #[test]
    fn remote_clients_show_and_group_apart_from_unknown_processes() {
        assert_eq!(Text(crate::text::Lang::Zh).by_process(), "进程");
        assert_eq!(Text(crate::text::Lang::Zh).unknown_process(), "未知进程");

        let mut state = State::new(crate::text::Lang::Zh);
        let mut lan_a1 = connection("lan-a1", 40);
        lan_a1.client = Some("192.168.3.25".into());
        lan_a1.download_bytes = 300;
        let mut lan_a2 = connection("lan-a2", 30);
        lan_a2.client = Some("192.168.3.25".into());
        lan_a2.download_bytes = 200;
        let mut lan_b = connection("lan-b", 20);
        lan_b.client = Some("192.168.3.41".into());
        lan_b.download_bytes = 100;
        let unknown = connection("unknown", 10);

        state
            .connections
            .apply(update(1, vec![lan_a1, lan_a2, lan_b, unknown], &[], true));
        assert!(
            unresolved_processes(&state).is_empty(),
            "remote client IPs never trigger executable icon lookups"
        );

        let flat = projection(&state).table;
        assert_eq!(
            flat[0].cells[1],
            Cell::Process {
                name: "192.168.3.25".into(),
                icon: None,
                fallback: Icon::Nodes,
            }
        );
        assert_eq!(
            flat[3].cells[1],
            Cell::Process {
                name: "未知进程".into(),
                icon: None,
                fallback: Icon::App,
            }
        );

        state.group_by = GroupBy::Process;
        let grouped = projection(&state).groups;
        let summaries: Vec<_> = grouped
            .iter()
            .map(|row| match &row.cells[0] {
                Cell::TwoLine {
                    title,
                    detail,
                    fallback,
                    ..
                } => (title.as_str(), detail.as_str(), *fallback),
                other => panic!("unexpected group cell {other:?}"),
            })
            .collect();
        assert_eq!(
            summaries,
            [
                ("192.168.3.25", "2 个连接", Icon::Nodes),
                ("192.168.3.41", "1 个连接", Icon::Nodes),
                ("未知进程", "1 个连接", Icon::App),
            ]
        );

        state.connection_search = "192.168.3.41".into();
        let filtered = projection(&state);
        assert_eq!(filtered.table.len(), 1);
        assert_eq!(filtered.table[0].key, "lan-b");
    }
}
