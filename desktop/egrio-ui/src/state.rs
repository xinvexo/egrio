//! The interface state: what the pages keep of their own (the section, the
//! table's grouping and selection) and the backend data they show. It lives
//! in the runtime, not in a window, so a closed and rebuilt main window comes
//! back as it was.

use std::borrow::Borrow;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};

use egrio_core::{NativeCoreStatus, PortUnavailable, TrafficPolicyMode};
use egrio_desktop::connection_history::TrafficTotals;
use egrio_desktop::desktop_behavior::DesktopBehaviorSettings;
use egrio_desktop::geodata::GeoDataStatus;
use egrio_desktop::logging::LogLevel;
use egrio_desktop::network_probe::PublicIpInfo;
use egrio_desktop::operations::capture::CaptureStatus;
use egrio_desktop::profile_network_settings::{ProfileNetworkSetting, ProfileNetworkSettings};
use egrio_desktop::profile_store::SavedProfileSummary;
use egrio_platform::{CaptureLayer, CaptureLayers};

use crate::chart::RateSeries;
use crate::editor::Editor;
use crate::inventory::InventoryState;
use crate::latency::Latency;
use crate::messages::{Detail, MessageLog, Title};
use crate::node::{Image, SortDirection};
use crate::pages::activity::ActivityPage;
use crate::pages::connections::ConnectionsView;
use crate::pages::dns_form::DnsDraft;
use crate::pages::entry_form::EntryDraft;
use crate::pages::logs::{LogFilter, LogsView};
use crate::pages::nodes::NodesPage;
use crate::pages::policies::PoliciesPage;
use crate::pages::profiles::{AddProfile, EditProfile};
use crate::pages::rules::{RuleDraft, RulesPage};
use crate::pages::tun_form::TunDraft;
use crate::text::{Lang, Text};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Section {
    Activity,
    Policies,
    Nodes,
    Profiles,
    Rules,
    Connections,
    Logs,
    Settings,
}

impl Section {
    pub const ALL: [Section; 8] = [
        Section::Activity,
        Section::Policies,
        Section::Nodes,
        Section::Profiles,
        Section::Rules,
        Section::Connections,
        Section::Logs,
        Section::Settings,
    ];

    /// The section a name stands for, as it is saved: `nodes`, `policies`.
    pub fn named(name: &str) -> Option<Section> {
        use serde::de::value::{Error, StrDeserializer};
        use serde::Deserialize;

        Section::deserialize(StrDeserializer::<Error>::new(name)).ok()
    }
}

/// A value read from the backend: not yet, read, or the read failed.
#[derive(Debug, Clone, PartialEq)]
pub enum Remote<T> {
    Loading,
    Ready(T),
    Failed(String),
}

impl<T> Remote<T> {
    pub fn ready(&self) -> Option<&T> {
        match self {
            Remote::Ready(value) => Some(value),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupBy {
    None,
    Host,
    Process,
}

/// The attributed name and optional executable path that distinguish two
/// programs in the connections view without allocating on read-only lookups.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProcessKey {
    pub identifier: Box<str>,
    pub path: Option<Box<str>>,
}

impl ProcessKey {
    pub fn new(identifier: &str, path: Option<&str>) -> Self {
        Self {
            identifier: identifier.into(),
            path: path.map(Into::into),
        }
    }

    pub fn parts(&self) -> (&str, Option<&str>) {
        (&self.identifier, self.path.as_deref())
    }
}

pub trait ProcessLookup {
    fn parts(&self) -> (&str, Option<&str>);
}

impl ProcessLookup for ProcessKey {
    fn parts(&self) -> (&str, Option<&str>) {
        self.parts()
    }
}

impl ProcessLookup for (&str, Option<&str>) {
    fn parts(&self) -> (&str, Option<&str>) {
        *self
    }
}

impl Hash for ProcessKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.parts().hash(state);
    }
}

impl<'a> Borrow<dyn ProcessLookup + 'a> for ProcessKey {
    fn borrow(&self) -> &(dyn ProcessLookup + 'a) {
        self
    }
}

impl PartialEq for dyn ProcessLookup + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.parts() == other.parts()
    }
}

impl Eq for dyn ProcessLookup + '_ {}

impl Hash for dyn ProcessLookup + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.parts().hash(state);
    }
}

/// An app's display name and icon for the connections table.
#[derive(Debug, Clone, PartialEq)]
pub struct ProcessDisplay {
    pub name: Option<String>,
    pub icon: Option<Image>,
}

#[derive(Debug)]
pub struct State {
    pub lang: Lang,
    pub section: Section,
    pub drawer_open: bool,
    pub messages: MessageLog,

    pub capture: Option<CaptureStatus>,
    pub tun_environment: Option<egrio_desktop::tun_environment::TunEnvironmentState>,
    /// The capture switch, the profile switch or the profile configuration
    /// change that runs.
    pub change: Option<Running>,
    pub active_profile: Remote<Option<SavedProfileSummary>>,
    pub core: Option<NativeCoreStatus>,
    pub totals: Remote<TrafficTotals>,
    pub volume: Option<egrio_core::TrafficVolume>,
    pub uptime_secs: Option<u64>,
    pub activity: ActivityPage,
    pub series: RateSeries,
    pub public_ip: Remote<PublicIpInfo>,

    pub inventory: InventoryState,
    pub nodes: NodesPage,
    pub policies: PoliciesPage,
    pub latency: Latency,
    pub rules: RulesPage,

    pub connections: ConnectionsView,
    pub group_by: GroupBy,
    pub selected_group: Option<String>,
    /// What the connections search looks for; empty shows every connection.
    pub connection_search: String,
    pub sort: Option<(crate::pages::connections::SortKey, SortDirection)>,
    pub selected_connection: Option<String>,
    /// Resolved app names and icons by process key; keys being resolved.
    pub process_displays: HashMap<ProcessKey, ProcessDisplay>,
    /// Counts the changes to `process_displays`, which tells the table rows
    /// built from them that they are out of date.
    pub displays_revision: u64,
    pub resolving: HashSet<ProcessKey>,

    pub logs: LogsView,
    pub log_filter: LogFilter,

    /// The active profile's network settings, `None` without a profile.
    pub network: Remote<Option<ProfileNetworkSettings>>,
    pub behavior: Remote<DesktopBehaviorSettings>,
    pub log_level: Remote<LogLevel>,
    pub geodata: Remote<GeoDataStatus>,
    pub geodata_updating: bool,
    pub tun_preparing: bool,
    pub update: Update,

    pub profiles: Remote<Vec<SavedProfileSummary>>,
    /// The main window's open dialog.
    pub dialog: Option<OpenDialog>,
    /// The editor window, while it is open.
    pub editor: Option<Editor>,
}

/// Egrio's own update: the newest release, when it is newer than this
/// build, and what the check and the upgrade are doing.
#[derive(Debug)]
pub struct Update {
    /// Whether this build supports checking and installing GitHub releases.
    pub supported: bool,
    pub checking: bool,
    pub available: Option<egrio_desktop::updates::Release>,
    /// The last check found nothing newer.
    pub current: bool,
    /// The last check the user asked for failed.
    pub failed: bool,
    /// The installer is downloading.
    pub downloading: bool,
}

impl Default for Update {
    fn default() -> Self {
        Self {
            supported: egrio_desktop::updates::is_supported(),
            checking: false,
            available: None,
            current: false,
            failed: false,
            downloading: false,
        }
    }
}

/// How long a change runs before the controls waiting for it dim: a quick
/// change ends before anything flickers.
pub const SLOW_CHANGE: std::time::Duration = std::time::Duration::from_millis(500);

/// A change the user asked for, while it runs. Its controls show what it
/// asks for from the click on; the other changes wait for it.
#[derive(Debug, Clone, PartialEq)]
pub struct Running {
    pub change: Change,
    /// Tells the timer that marks it slow which change it timed.
    pub id: u64,
    /// It has run for [`SLOW_CHANGE`]: the controls waiting for it dim.
    pub slow: bool,
}

/// A capture switch, another profile, a change to the active profile's
/// configuration, or the removal of TUN mode's environment.
#[derive(Debug, Clone, PartialEq)]
pub enum Change {
    Capture {
        layer: CaptureLayer,
        enabled: bool,
    },
    /// The layers the user left on, turned back on at launch.
    Restore(CaptureLayers),
    /// The profile to use, by its id.
    Profile(String),
    /// The active profile, applied again.
    Reapply,
    Mode(TrafficPolicyMode),
    GlobalOutbound(String),
    /// A Select group's member, by the group's id and the member's name.
    Member {
        group_id: String,
        member: String,
    },
    Network {
        setting: ProfileNetworkSetting,
        enabled: bool,
    },
    /// The active profile's `dns` section, turned on or off.
    Dns(bool),
    /// TUN mode's environment, uninstalled.
    RemoveEnvironment,
}

/// A dialog and its draft.
#[derive(Debug, Clone, PartialEq)]
pub enum Dialog {
    AddProfile(AddProfile),
    EditProfile(EditProfile),
    Rule(RuleDraft),
    /// A node or a policy group.
    Entry(EntryDraft),
    /// The active profile's `dns` section.
    Dns(DnsDraft),
    /// The active profile's `tun` section (`route-exclude-address`).
    Tun(TunDraft),
}

#[derive(Debug, Clone, PartialEq)]
pub struct OpenDialog {
    pub form: Dialog,
    pub phase: DialogPhase,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DialogPhase {
    Editing,
    Saving(u64),
    Error(DialogError),
}

impl OpenDialog {
    pub fn pending(&self) -> bool {
        matches!(self.phase, DialogPhase::Saving(_))
    }

    pub fn show_error(&mut self, title: Title, detail: impl Into<Detail>) {
        match &mut self.form {
            Dialog::EditProfile(draft) => draft.confirming_delete = false,
            Dialog::Entry(draft) => draft.confirming_delete = false,
            _ => {}
        }
        self.phase = DialogPhase::Error(DialogError {
            title,
            detail: detail.into(),
        });
    }
}

/// A failure shown in its own modal box over the open dialog rather than
/// inline inside the form or duplicated in the message panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialogError {
    pub title: Title,
    pub detail: Detail,
}

/// The port the Core listens on instead of the profile's, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortFallback {
    pub requested: u16,
    pub actual: u16,
    pub cause: PortUnavailable,
}

impl PortFallback {
    /// Why the profile's port could not be used.
    pub fn detail(&self, text: Text) -> String {
        match self.cause {
            PortUnavailable::InUse => text.port_in_use(self.requested),
            PortUnavailable::Reserved => text.port_reserved(self.requested),
        }
    }

    pub fn message_detail(&self) -> Detail {
        Detail::PortUnavailable {
            requested: self.requested,
            cause: self.cause,
        }
    }
}

fn port_of(address: &str) -> Option<u16> {
    address.rsplit_once(':')?.1.parse().ok()
}

impl State {
    pub fn open_dialog(&mut self, form: Dialog) -> &mut OpenDialog {
        self.dialog.insert(OpenDialog {
            form,
            phase: DialogPhase::Editing,
        })
    }

    pub fn editable_form(&mut self) -> Option<&mut Dialog> {
        let dialog = self.dialog.as_mut()?;
        matches!(dialog.phase, DialogPhase::Editing).then_some(&mut dialog.form)
    }

    pub fn dialog_error(&self) -> Option<&DialogError> {
        match &self.dialog.as_ref()?.phase {
            DialogPhase::Error(error) => Some(error),
            _ => None,
        }
    }

    pub fn new(lang: Lang) -> Self {
        Self {
            lang,
            section: Section::Activity,
            drawer_open: false,
            messages: MessageLog::default(),
            capture: None,
            tun_environment: None,
            change: None,
            active_profile: Remote::Loading,
            core: None,
            totals: Remote::Loading,
            volume: None,
            uptime_secs: None,
            activity: ActivityPage::default(),
            series: RateSeries::default(),
            public_ip: Remote::Loading,
            inventory: InventoryState::default(),
            nodes: NodesPage::default(),
            policies: PoliciesPage::default(),
            latency: Latency::default(),
            rules: RulesPage::default(),
            connections: ConnectionsView::default(),
            group_by: GroupBy::None,
            selected_group: None,
            connection_search: String::new(),
            sort: None,
            selected_connection: None,
            process_displays: HashMap::new(),
            displays_revision: 0,
            resolving: HashSet::new(),
            logs: LogsView::default(),
            log_filter: LogFilter::All,
            network: Remote::Loading,
            behavior: Remote::Loading,
            log_level: Remote::Loading,
            geodata: Remote::Loading,
            geodata_updating: false,
            tun_preparing: false,
            update: Update::default(),
            profiles: Remote::Loading,
            dialog: None,
            editor: None,
        }
    }

    pub fn text(&self) -> Text {
        Text(self.lang)
    }

    /// No profile to run: the capture layers and the mode wait for one.
    pub fn needs_profile(&self) -> bool {
        matches!(self.active_profile, Remote::Ready(None))
    }

    /// The capture layers wait for rule sets that are downloading through
    /// the chosen node.
    pub fn downloading_rule_sets(&self) -> bool {
        self.capture
            .as_ref()
            .and_then(|status| status.preparation.as_ref())
            .is_some_and(|preparing| preparing.error.is_none())
    }

    /// A capture switch or a profile configuration change runs; the others
    /// wait for it.
    pub fn transition_pending(&self) -> bool {
        self.change.is_some()
    }

    /// The node and mode choices take no change now: one runs, or the rule
    /// set download goes through the chosen node.
    pub fn selection_locked(&self) -> bool {
        self.transition_pending() || self.downloading_rule_sets()
    }

    /// The node and mode choices dim: as [`Self::selection_locked`], once
    /// the running change is slow.
    pub fn selection_waiting(&self) -> bool {
        self.transition_slow() || self.downloading_rule_sets()
    }

    /// The running change has taken long enough that the controls waiting
    /// for it dim.
    pub fn transition_slow(&self) -> bool {
        self.change.as_ref().is_some_and(|running| running.slow)
    }

    fn changing(&self) -> Option<&Change> {
        self.change.as_ref().map(|running| &running.change)
    }

    /// The layers a running capture switch or restore changes.
    pub fn changing_layers(&self) -> CaptureLayers {
        match self.changing() {
            Some(Change::Capture { layer, .. }) => CaptureLayers::NONE.with(*layer, true),
            Some(Change::Restore(layers)) => *layers,
            _ => CaptureLayers::NONE,
        }
    }

    /// Whether the layer's switches show it on: as the status has it, or as
    /// a switch or restore changing it asks.
    pub fn layer_on(&self, layer: CaptureLayer) -> bool {
        let on = self.capture.as_ref().is_some_and(|status| {
            status
                .preparation
                .as_ref()
                .map_or(status.layers, |preparing| preparing.layers)
                .get(layer)
        });
        match self.changing() {
            Some(Change::Capture {
                layer: changing,
                enabled,
            }) if *changing == layer => *enabled,
            Some(Change::Restore(layers)) => on || layers.get(layer),
            _ => on,
        }
    }

    /// The saved profile with `id`, once the profiles are read.
    pub fn profile(&self, id: &str) -> Option<&SavedProfileSummary> {
        self.profiles
            .ready()?
            .iter()
            .find(|profile| profile.id == id)
    }

    /// The profile the profiles page shows in use, by its id: the active
    /// one, or the one a running change asks for.
    pub fn profile_in_use(&self) -> Option<&str> {
        match self.changing() {
            Some(Change::Profile(id)) => Some(id),
            _ => self
                .active_profile
                .ready()
                .and_then(Option::as_ref)
                .map(|profile| profile.id.as_str()),
        }
    }

    pub(crate) fn stop_before_deleting(&self, id: &str) -> bool {
        self.profile_in_use() == Some(id)
            || self
                .capture
                .as_ref()
                .and_then(|s| s.running_profile_id.as_deref())
                == Some(id)
    }

    /// The active profile is being applied again.
    pub fn reapplying(&self) -> bool {
        self.changing() == Some(&Change::Reapply)
    }

    /// The traffic mode the controls show for `profile`, the active one.
    pub fn mode(&self, profile: &SavedProfileSummary) -> TrafficPolicyMode {
        match self.changing() {
            Some(Change::Mode(mode)) => *mode,
            _ => profile.traffic_policy_mode,
        }
    }

    /// The Global mode outbound the controls show for `profile`.
    pub fn global_outbound<'a>(&'a self, profile: &'a SavedProfileSummary) -> Option<&'a str> {
        match self.changing() {
            Some(Change::GlobalOutbound(outbound)) => Some(outbound),
            _ => profile.global_outbound.as_deref(),
        }
    }

    /// The member a running change chooses for the Select group with
    /// `group_id`.
    pub fn choosing(&self, group_id: &str) -> Option<&str> {
        match self.changing() {
            Some(Change::Member {
                group_id: changing,
                member,
            }) if changing == group_id => Some(member),
            _ => None,
        }
    }

    /// Whether a network setting's switch shows it on, given its value in
    /// the profile.
    pub fn network_on(&self, setting: ProfileNetworkSetting, saved: bool) -> bool {
        match self.changing() {
            Some(Change::Network {
                setting: changing,
                enabled,
            }) if *changing == setting => *enabled,
            _ => saved,
        }
    }

    /// Whether the DNS switch shows the section on, given what the profile
    /// says.
    pub fn dns_on(&self, saved: bool) -> bool {
        match self.changing() {
            Some(Change::Dns(enabled)) => *enabled,
            _ => saved,
        }
    }

    /// TUN mode's environment is being uninstalled.
    pub fn removing_environment(&self) -> bool {
        self.changing() == Some(&Change::RemoveEnvironment)
    }

    /// The port the Core listens on instead of the profile's, when it could
    /// not use the profile's.
    pub fn port_fallback(&self) -> Option<PortFallback> {
        let core = self.core.as_ref()?;
        let fallback = core.listener_fallback.as_ref()?;
        Some(PortFallback {
            requested: port_of(&fallback.requested)?,
            actual: port_of(core.listen_addr.as_deref()?)?,
            cause: fallback.cause,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_section_is_named_as_it_is_saved() {
        for section in Section::ALL {
            let saved = serde_json::to_value(section).unwrap();
            assert_eq!(Section::named(saved.as_str().unwrap()), Some(section));
        }
        assert_eq!(Section::named("policies"), Some(Section::Policies));
        assert_eq!(Section::named("nowhere"), None);
    }
}
