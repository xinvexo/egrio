//! Everything that changes the interface state: the user's actions, timers,
//! the backend's events and the results of the operations the runtime ran.

use egrio_core::RouteEvaluation;
use egrio_core::TrafficPolicyMode;
use egrio_desktop::desktop_behavior::{
    DesktopBehaviorSettings, LanguagePreference, ThemePreference,
};
use egrio_desktop::events::DesktopEvent;
use egrio_desktop::geodata::{GeoDataStatus, GeoDataUpdateReport};
use egrio_desktop::logging::LogLevel;
use egrio_desktop::network_probe::PublicIpInfo;
use egrio_desktop::operations::capture::{
    CaptureLayersReport, CaptureRestoreReport, CaptureStatus,
};
use egrio_desktop::operations::profiles::GroupMembers;
use egrio_desktop::operations::profiles::ProfileUpdateReport;
use egrio_desktop::profile_configuration::ProfileConfigurationUpdateReport;
use egrio_desktop::profile_network_settings::{ProfileNetworkSetting, ProfileNetworkSettings};
use egrio_desktop::rule_provider_fetch::RuleProviderRefreshReport;
use egrio_desktop::tun_environment::TunEnvironment;
use egrio_desktop::user_error::UserError;
use egrio_platform::{CaptureLayer, CaptureLayers, ProcessDisplayIdentity, ProcessDisplayQuery};

use std::path::PathBuf;
use std::sync::Arc;

use egrio_desktop::profile_source::YamlProblem;
use egrio_desktop::profile_store::{
    EntryKind, EntryList, ProfileRuleList, ProfileSourceDocument, SavedProfileSummary,
};

use crate::inventory::Inventory;
use crate::latency::{ProbeTarget, Tested};
use crate::node::SortDirection;
use crate::order::Move;
use crate::pages::activity::{ActivityTab, CopySlot};
use crate::pages::dns_form::{DnsField, DnsFlag, DnsMode};
use crate::pages::logs::LogFilter;
use crate::pages::node_form::{NodeField, NodeFlag};
use crate::state::{GroupBy, Section};

#[derive(Debug, Clone)]
pub enum Msg {
    Navigate(Section),
    Activity(ActivityMsg),
    ToggleDrawer,
    CloseDrawer,
    ClearMessages,
    ShowMainWindow,
    MainWindowClosed,
    WindowMinimized(bool),
    Quit,
    /// The quit's cleanup finished: the process may end.
    ExitReady,
    ToggleCapture(CaptureLayer),
    SetTrafficPolicy(TrafficPolicyMode),
    /// Choose a Select group's member in the active profile.
    SelectMember {
        group_id: String,
        member: String,
    },
    MemberSelected(Result<ProfileConfigurationUpdateReport, UserError>),
    /// Test the latency of nodes of the active profile.
    Test(Tested),
    /// Enqueue resolved probe targets into the shared concurrency-bounded queue.
    QueueTests(Vec<ProbeTarget>),
    Nodes(NodesMsg),
    Policies(PoliciesMsg),
    Entry(EntryMsg),
    Rules(RulesMsg),
    Connections(ConnectionsMsg),
    Logs(LogsMsg),
    Settings(SettingsMsg),
    Dns(DnsMsg),
    Tun(TunMsg),
    Update(UpdateMsg),
    Profiles(ProfilesMsg),
    Editor(EditorMsg),
    /// Closes the open dialog, unless work it started is running.
    CloseDialog,
    /// Dismisses the modal error box shown over the open dialog, keeping the
    /// dialog and its draft open.
    DismissDialogError,

    /// One coalesced 1 Hz main-window tick (`0` = immediate traffic sample on
    /// window open/restore; `> 0` = periodic traffic + log + 2s page + 8s state).
    Tick(u64),

    Desktop(DesktopEvent),

    CaptureStatus(CaptureStatus),
    ActiveProfile {
        request: u64,
        result: Result<Option<SavedProfileSummary>, String>,
    },
    /// The active profile's nodes and groups, with the members its groups
    /// use.
    Inventory {
        request: u64,
        result: Result<Inventory, String>,
    },
    /// The members a profile's groups use, by group id.
    GroupMembers {
        profile_id: String,
        result: Result<GroupMembers, String>,
    },
    /// Boxed: the lookup's answer is much larger than every other message.
    PublicIp {
        request: u64,
        result: Box<Result<PublicIpInfo, String>>,
    },
    ProcessIdentities {
        queries: Vec<ProcessDisplayQuery>,
        identities: Vec<ProcessDisplayIdentity>,
    },
    CaptureChanged(Result<CaptureLayersReport, UserError>),
    /// The layers the user left on when the app last ran.
    CaptureRemembered(CaptureLayers),
    CaptureRestored(Result<CaptureRestoreReport, UserError>),
    PolicyChanged(Result<ProfileConfigurationUpdateReport, UserError>),
    /// The change with this id has run for [`crate::state::SLOW_CHANGE`].
    ChangeSlow(u64),
    /// A latency test's result.
    Measured {
        target: ProbeTarget,
        result: Result<u32, String>,
    },
}

/// The activity page's actions: switching the live breakdown tab, manually
/// refreshing the egress lookup, copying an address with temporary visual
/// feedback, and jumping straight to a process or host group in Connections.
#[derive(Debug, Clone)]
pub enum ActivityMsg {
    Tab(ActivityTab),
    RefreshEgress,
    Copy { slot: CopySlot, text: String },
    ClearCopied(u64),
    OpenGroup { group_by: GroupBy, key: String },
}

/// The nodes page's actions and the changes of a node's fields in the
/// entry dialog.
#[derive(Debug, Clone)]
pub enum NodesMsg {
    Add,
    /// Edit a node, by its name.
    Edit(String),
    /// The read of the options of the node to edit ended: the node's name,
    /// the version of the file it was listed from, and what its entry
    /// writes there.
    Options {
        request: u64,
        name: String,
        source_revision: String,
        result: Result<serde_json::Value, String>,
    },
    /// A node dragged to another place.
    Move(Move),
    DraftText(NodeField, String),
    DraftFlag(NodeFlag, bool),
    /// Ask for the file an OpenVPN node names.
    PickConfig,
    ConfigChosen(Option<PathBuf>),
}

/// The policies page's actions and their results, and the changes of a
/// group's fields in the entry dialog.
#[derive(Debug, Clone)]
pub enum PoliciesMsg {
    /// Show a listed entry, by its key.
    Show(String),
    SetGlobalOutbound(String),
    GlobalOutboundSet(Result<ProfileConfigurationUpdateReport, UserError>),
    Add,
    /// Edit a group, by its id.
    Edit(String),
    /// A listed entry dragged to another place.
    MoveGroup(Move),
    /// A member of the group with this id dragged to another place.
    MoveMember {
        group_id: String,
        moved: Move,
    },
    DraftName(String),
    DraftKind(String),
    DraftUrl(String),
    DraftInterval(String),
    /// Take a member in or out of the draft, by its name.
    DraftMember(String),
}

/// The writes of the active profile's nodes and policy groups, and how they
/// ended: the entry dialog's of the entry it edits, and a page's of a list's
/// new order.
#[derive(Debug, Clone)]
pub enum EntryMsg {
    Save,
    /// Delete the entry the dialog edits; the first press asks.
    Delete,
    Written {
        request: u64,
        kind: EntryKind,
        write: EntryWrite,
        result: Result<(), UserError>,
    },
    /// A list was saved in the order a page put it in.
    Ordered {
        list: EntryList,
        result: Result<(), UserError>,
    },
}

/// What a write of the entry dialog's did, which names its failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryWrite {
    Added,
    Updated,
    Deleted,
}

/// The rules page's actions, its dialog's and route test's, and their
/// results.
#[derive(Debug, Clone)]
pub enum RulesMsg {
    Loaded {
        request: u64,
        profile_id: String,
        result: Result<ProfileRuleList, String>,
    },
    Filter(String),
    /// The table's selection, by rule id.
    Select(Vec<String>),
    /// Edit a rule, by id.
    Edit(String),
    Add,
    Delete,
    Deleted(Result<(), UserError>),
    /// Rules dragged to another place.
    Move(Move),
    Moved(Result<(), UserError>),
    RefreshProviders,
    ProvidersRefreshed(Result<RuleProviderRefreshReport, UserError>),
    ProviderFetched(Result<(), UserError>),
    ResetHits,
    RouteTarget(String),
    TestRoute,
    RouteTested {
        target: String,
        result: Box<Result<RouteEvaluation, String>>,
    },
    DraftKind(String),
    DraftPayload(String),
    DraftRuleSetChoice(String),
    DraftRuleSetName(String),
    DraftRuleSetBehavior(String),
    DraftRuleSetType(String),
    DraftRuleSetUrl(String),
    DraftRuleSetPath(String),
    DraftRuleSetInterval(String),
    AddInlineEntry,
    RemoveInlineEntry(u64),
    SetInlineEntry(u64, String),
    DraftOutbound(String),
    DraftNoResolve(bool),
    /// Ask for the program a process rule names.
    PickExecutable,
    ExecutableChosen(Option<PathBuf>),
    /// Ask for the local file a `file` rule set reads.
    PickRuleSetFile,
    RuleSetFileChosen(Option<PathBuf>),
    Save,
    Saved {
        request: u64,
        profile_id: String,
        /// `Ok(Some(provider))` names the rule set whose content still needs
        /// to be loaded now that the rule was saved.
        result: Result<Option<String>, UserError>,
        added: bool,
    },
}

#[derive(Debug, Clone)]
pub enum ConnectionsMsg {
    GroupBy(GroupBy),
    SelectGroup(String),
    /// The search field's new text.
    Search(String),
    /// The table's selection: one connection whose details show, or none.
    Select(Option<String>),
    Sort(Option<(usize, SortDirection)>),
    /// Close one active connection by its table id.
    Close(String),
    /// Close the active connections currently shown in the table.
    CloseShown,
    /// Close every active connection in the running Core.
    CloseAll,
    /// A connection-close operation finished and refreshed the history.
    Closed,
    Clear,
}

#[derive(Debug, Clone)]
pub enum LogsMsg {
    Filter(LogFilter),
    Clear,
}

/// The settings page's actions and the results of its reads and writes.
#[derive(Debug, Clone)]
pub enum SettingsMsg {
    TunEnvironment {
        request: u64,
        state: egrio_desktop::tun_environment::TunEnvironmentState,
    },
    PrepareTun,
    TunPrepared(TunEnvironment),
    RemoveTun,
    TunRemoved(Result<(), UserError>),
    SetNetwork(ProfileNetworkSetting, bool),
    NetworkChanged(Result<ProfileConfigurationUpdateReport, UserError>),
    Network(Result<Option<ProfileNetworkSettings>, String>),
    SetAutostart(bool),
    SetSilentStart(bool),
    SetCheckUpdates(bool),
    SetTheme(ThemePreference),
    SetLanguage(LanguagePreference),
    Behavior {
        request: u64,
        result: Result<DesktopBehaviorSettings, String>,
    },
    BehaviorSaved(SavedSetting, Result<DesktopBehaviorSettings, UserError>),
    SetLogLevel(LogLevel),
    LogLevelSaved(Result<LogLevel, String>),
    LogLevel {
        request: u64,
        result: Result<LogLevel, String>,
    },
    UpdateGeodata,
    GeodataUpdated(Result<GeoDataUpdateReport, UserError>),
    Geodata(Result<GeoDataStatus, String>),
}

/// The active profile's `dns` section: the settings page's switch, the DNS
/// dialog's fields, and how their writes ended.
#[derive(Debug, Clone)]
pub enum DnsMsg {
    /// Turn the section on or off.
    Enable(bool),
    Enabled(Result<ProfileConfigurationUpdateReport, UserError>),
    /// Open the dialog on the section.
    Edit,
    DraftMode(DnsMode),
    DraftText(DnsField, String),
    DraftFlag(DnsFlag, bool),
    AddPolicy,
    /// Take out the domain policy with this id.
    RemovePolicy(u64),
    /// The domains of the policy with this id.
    PolicyDomains(u64, String),
    /// The servers of the policy with this id.
    PolicyServers(u64, String),
    Save,
    Saved(u64, Result<ProfileConfigurationUpdateReport, UserError>),
}

/// The active profile's `tun` section (`route-exclude-address`) dialog.
#[derive(Debug, Clone)]
pub enum TunMsg {
    Edit,
    AddAddress,
    RemoveAddress(u64),
    SetAddress(u64, String),
    Save,
    Saved(u64, Result<ProfileConfigurationUpdateReport, UserError>),
}

/// Egrio's own update: the check, at launch or asked for, and the upgrade.
#[derive(Debug, Clone)]
pub enum UpdateMsg {
    /// `asked`: the user asked, so the answer shows in place and a failure
    /// is a message; the check at launch reports only a newer version.
    Check {
        asked: bool,
    },
    Checked {
        asked: bool,
        result: Result<Option<egrio_desktop::updates::Release>, UserError>,
    },
    Upgrade,
    Downloaded(Result<std::path::PathBuf, UserError>),
}

/// Which preference a save was for, which names its failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SavedSetting {
    Startup,
    Theme,
    Language,
}

/// The profiles page's actions, its dialogs', and their results.
#[derive(Debug, Clone)]
pub enum ProfilesMsg {
    Loaded {
        request: u64,
        result: Result<Vec<SavedProfileSummary>, String>,
    },
    /// Use a profile, by its id.
    Apply(String),
    Applied(Result<ProfileUpdateReport, UserError>),
    /// Apply the active profile again.
    Reapply,
    Reapplied(Result<ProfileConfigurationUpdateReport, UserError>),
    /// Open the edit dialog on a profile, by its id.
    Edit(String),
    /// The edit dialog's name.
    EditName(String),
    /// Save the edit dialog's name.
    Rename,
    Renamed(u64, Result<SavedProfileSummary, UserError>),
    /// Delete the profile the edit dialog is of; the first press asks.
    Delete,
    Deleted(u64, Result<(), UserError>),
    OpenAdd,
    AddName(String),
    AddUrl(String),
    Download,
    ChooseFile,
    FileChosen(Option<PathBuf>),
    /// Closes the add dialog for the editor with a new profile's template.
    NewBlank,
    Imported(u64, Result<SavedProfileSummary, ImportFailure>),
}

/// Why an import from the add dialog failed.
#[derive(Debug, Clone)]
pub enum ImportFailure {
    Download(UserError),
    ReadFile(UserError),
    Import(UserError),
}

/// The editor window's actions and the results of its reads, checks and
/// saves; a result names the editor it is for, since the editor may have
/// closed and another opened while it ran.
#[derive(Debug, Clone)]
pub enum EditorMsg {
    /// Edit a saved profile's file, by the profile's id.
    Edit(String),
    /// Write a new profile, under `name`, from the template.
    New {
        name: String,
    },
    Loaded {
        instance: u64,
        result: Result<ProfileSourceDocument, String>,
    },
    /// The text editor's new text.
    Changed(String),
    Checked {
        instance: u64,
        revision: u64,
        problem: Option<YamlProblem>,
    },
    Save,
    Saved {
        instance: u64,
        yaml: Arc<str>,
        result: Result<EditorSave, UserError>,
    },
    Revert,
    /// Lay the text out the one way ([`crate::code::format`]).
    Format,
    Formatted {
        instance: u64,
        revision: u64,
        formatted: Option<Arc<str>>,
    },
    Close,
}

/// A saved editor's profile, and how its running configuration took the
/// change (`None` for a new profile).
#[derive(Debug, Clone)]
pub struct EditorSave {
    pub profile: SavedProfileSummary,
    pub application: Option<ProfileConfigurationUpdateReport>,
}
