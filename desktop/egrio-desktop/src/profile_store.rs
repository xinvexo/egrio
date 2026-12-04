//! GUI configuration repository. A Profile is its source document and the
//! choices made while using it: the traffic mode, group selections and the
//! global outbound. Every setting the app changes is written into the source
//! itself. Source blobs are immutable; publishing their pointer is one
//! manifest replacement.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};

use egrio_core::{
    ProxySupportIssue, RouteRule, RouteRules, RuleKind, RuleSetBehavior, RuleSetContent,
    RuntimeProfile, TrafficPolicyMode,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::configuration::{
    compose, selectable_group, traffic_mode, EffectiveConfigSnapshot, ProfileChoices,
};
use crate::profile_network_settings::ProfileNetworkSettings;
use crate::profile_source::{
    parse_rule_provider_entries, ParsedSource, RuleProvider, RuleProviderSource,
};
pub use crate::profile_source::{RuleSetDefinition, RuleSetSourceInput};
use crate::user_error::UserError;

mod entries;
pub use entries::{EntryEdit, EntryKind, EntryList};
mod host_state;
mod parsed_sources;
use parsed_sources::{ParsedSources, SourceFacts};
mod projection;
mod providers;
use providers::{providers_for_record, retain_source_provider_cache};
mod rules;
mod sources;
#[cfg(test)]
mod tests;

const CURRENT_SCHEMA_VERSION: i64 = 2;
const MANIFEST_FILE: &str = "configuration/manifest.json";
static STORE_WRITE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProviderCacheReference {
    name: String,
    descriptor_hash: String,
    content_hash: String,
    fetched_at_unix: i64,
    entry_count: i64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredProfile {
    id: String,
    name: String,
    revision: u64,
    source_content_hash: String,
    /// The mode the user picked. Writing another `mode` into the source
    /// clears it, so the file's new mode takes effect.
    #[serde(default)]
    traffic_mode: Option<TrafficPolicyMode>,
    #[serde(default)]
    group_choices: BTreeMap<String, String>,
    #[serde(default)]
    global_outbound: Option<String>,
    #[serde(default)]
    provider_cache: Vec<ProviderCacheReference>,
    created_at_unix: i64,
    /// When the source last changed: imported, saved in the editor, or
    /// rewritten by the app's own controls. Choices made while using the
    /// profile do not count, so this tells how current the file is.
    updated_at_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedProfileSummary {
    pub id: String,
    pub name: String,
    pub revision: String,
    pub source_revision: String,
    pub traffic_policy_mode: TrafficPolicyMode,
    pub global_outbound: Option<String>,
    pub proxies: usize,
    pub groups: usize,
    pub rules: usize,
    /// When the profile's file last changed: imported, saved in the editor
    /// or rewritten by the app's controls. Picking nodes or a mode does not
    /// count.
    pub updated_at_unix: i64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileSourceDocument {
    pub profile_id: String,
    pub yaml: String,
    pub source_revision: String,
}
/// What a profile offers to choose from. It carries no rules, so choosing a
/// node costs the same whatever the size of the rule list.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileInventory {
    pub profile_id: String,
    /// The source revision edits of the nodes and groups must name.
    pub source_revision: String,
    pub proxies: Vec<SavedProxyNode>,
    pub groups: Vec<SavedPolicyGroup>,
}
/// The source's rule list with the providers its RULE-SET rules name.
#[derive(Debug, Clone)]
pub struct ProfileRuleList {
    pub profile_id: String,
    /// The source revision rule edits must name: a rule's id is its place
    /// in this source.
    pub source_revision: String,
    /// The rules, in the block the source was read into and the Core's
    /// profile shares: listing them copies none of them.
    pub rules: RouteRules,
    /// What the source calls the type of each rule the Core holds as one of
    /// unknown type, by the rule's place.
    pub unknown_kinds: HashMap<usize, String>,
    /// Why the Core leaves a rule out of routing whatever data it is given,
    /// by the rule's place (`egrio_core::rule_support_issues`): a type it
    /// does not implement or content the type cannot read. Such a rule is
    /// listed, and marked.
    pub unsupported: HashMap<usize, String>,
    pub rule_providers: Vec<SavedRuleProvider>,
}

impl ProfileRuleList {
    /// The id of the rule at `place`, which an edit names it by.
    pub fn rule_id(place: usize) -> String {
        crate::profile_source::rule_id(place)
    }

    /// The place of the rule `id` names, if the list has it.
    pub fn place(&self, id: &str) -> Option<usize> {
        Self::rule_index(id).filter(|&place| place < self.rules.len())
    }

    pub fn rule_index(id: &str) -> Option<usize> {
        crate::profile_source::rule_index(id)
    }

    /// The type of the rule at `place` in capitals, as Clash configurations
    /// write it: for a type the Core does not know, the source's own word,
    /// which is what an edit of the rule writes back.
    pub fn kind(&self, place: usize) -> Option<String> {
        let rule = self.rules.get(place)?;
        Some(match self.unknown_kinds.get(&place) {
            Some(written) => written.to_ascii_uppercase(),
            None => rule.kind.as_str().to_ascii_uppercase(),
        })
    }
}
/// A rule provider as the profile's entry writes it, with what the cache
/// holds of its content.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedRuleProvider {
    pub name: String,
    /// Where the content is loaded from; `None` when the entry names
    /// nothing its `type` reads.
    pub source: Option<RuleProviderSource>,
    pub behavior: Option<String>,
    /// The seconds between the timed downloads an `http` entry asks for.
    pub interval: Option<u64>,
    pub fetched_at_unix: Option<i64>,
    pub entry_count: Option<i64>,
}
/// Non-default protocol carrier or capability trait surfaced on node tiles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SavedNodeTrait {
    /// Stream carrier on multi-carrier protocols (`TCP`, `WS`, `gRPC`).
    Transport(String),
    /// Non-default security or obfuscation feature (`REALITY`, `Salamander`).
    Feature(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedProxyNode {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub server: Option<String>,
    pub port: Option<u16>,
    pub sort_order: i64,
    /// Why the Core cannot connect through this node, if it cannot
    /// (`egrio_core::proxy_support_issue_detail`); such nodes are listed, not offered.
    pub unsupported: Option<ProxySupportIssue>,
    /// The node's own `test-url`, if it names one; its tests otherwise
    /// request `egrio_core::DEFAULT_PROBE_TEST_URL`.
    pub test_url: Option<String>,
    /// The node or policy group the node reaches its server through
    /// (`dialer-proxy`), if it names one.
    pub dialer_proxy: Option<String>,
    /// Whether this node accepts UDP traffic in the Core (`egrio_core::proxy_udp_enabled`).
    #[serde(default)]
    pub udp: bool,
    /// Distinguishing protocol traits (`TCP`/`WS`/`gRPC`, `REALITY`, `2022`, `Salamander`).
    #[serde(default)]
    pub traits: Vec<SavedNodeTrait>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedPolicyGroup {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub members: Arc<[String]>,
    pub sort_order: i64,
    /// The group's `url`, what its health probes request.
    pub test_url: Option<String>,
    /// The group's `interval`, the seconds between its health probes.
    pub interval: Option<u64>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Manifest {
    schema_version: i64,
    active_profile_id: Option<String>,
    profiles: Vec<StoredProfile>,
    // Host preferences and recovery remain product state, never engine overlays.
    #[serde(default)]
    app_settings: BTreeMap<String, String>,
}
impl Default for Manifest {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            active_profile_id: None,
            profiles: Vec::new(),
            app_settings: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Error)]
pub enum ProfileStoreError {
    #[error("could not resolve application data directory")]
    NoDataDir,
    #[error("profile store io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("profile store JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid profile configuration: {0}")]
    Configuration(#[source] UserError),
    #[error("unsupported profile store schema {0}")]
    UnsupportedSchema(i64),
    #[error("profile changed; reload before retrying")]
    RevisionConflict,
    #[error("the profile's rule provider changed; discarded the outdated download")]
    StaleRefresh,
    #[error("record not found")]
    NotFound,
    #[error("global outbound is not available in this profile: {0}")]
    InvalidGlobalOutbound(String),
}

impl From<ProfileStoreError> for UserError {
    fn from(error: ProfileStoreError) -> Self {
        match error {
            ProfileStoreError::NoDataDir => UserError::NoDataDir,
            ProfileStoreError::Io(err) => UserError::message(err.to_string()),
            ProfileStoreError::Json(err) => UserError::message(err.to_string()),
            ProfileStoreError::Configuration(err) => err,
            ProfileStoreError::UnsupportedSchema(v) => UserError::UnsupportedStoreSchema(v),
            ProfileStoreError::RevisionConflict => UserError::ProfileChanged,
            ProfileStoreError::StaleRefresh => UserError::RuleProviderChanged,
            ProfileStoreError::NotFound => UserError::RecordNotFound,
            ProfileStoreError::InvalidGlobalOutbound(name) => {
                UserError::InvalidGlobalOutbound(name)
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProfileStore {
    data_dir: PathBuf,
    parsed: Arc<ParsedSources>,
    /// How many times a stored source's text was read from its file.
    #[cfg(test)]
    source_reads: Arc<std::sync::atomic::AtomicUsize>,
}
pub use parsed_sources::SourceCacheLease;

static PARSED: LazyLock<Arc<ParsedSources>> = LazyLock::new(Default::default);

impl Default for SourceCacheLease {
    fn default() -> Self {
        PARSED.lease()
    }
}

impl ProfileStore {
    /// Every command opens the application store anew; its parsed sources
    /// outlive the handle.
    pub fn open() -> Result<Self, ProfileStoreError> {
        let data_dir =
            crate::app_paths::app_data_dir().map_err(|_| ProfileStoreError::NoDataDir)?;
        Self::open_with(&data_dir, PARSED.clone())
    }
    /// An isolated store with parsed sources of its own.
    #[cfg(test)]
    pub fn open_at(data_dir: impl AsRef<Path>) -> Result<Self, ProfileStoreError> {
        Self::open_with(data_dir.as_ref(), Arc::default())
    }
    fn open_with(data_dir: &Path, parsed: Arc<ParsedSources>) -> Result<Self, ProfileStoreError> {
        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            parsed,
            #[cfg(test)]
            source_reads: Arc::default(),
        })
    }
    fn manifest_path(&self) -> PathBuf {
        self.data_dir.join(MANIFEST_FILE)
    }
    fn source_path(&self, hash: &str) -> PathBuf {
        self.data_dir
            .join("configuration/sources")
            .join(format!("{hash}.yaml"))
    }
    fn provider_path(&self, descriptor: &str, hash: &str) -> PathBuf {
        self.data_dir
            .join("configuration/provider-cache")
            .join(descriptor)
            .join(hash)
    }
    fn load(&self) -> Result<Manifest, ProfileStoreError> {
        let path = self.manifest_path();
        let meta = match fs::metadata(&path) {
            Ok(meta) if meta.is_file() => meta,
            Ok(_) => {
                self.parsed.clear_manifest();
                return Ok(Manifest::default());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.parsed.clear_manifest();
                return Ok(Manifest::default());
            }
            Err(error) => return Err(ProfileStoreError::Io(error)),
        };
        let stamp = (meta.modified().ok(), meta.len());
        if let Some(cached) = self.parsed.cached_manifest(stamp) {
            return Ok(cached);
        }
        let doc: Manifest = serde_json::from_str(&fs::read_to_string(&path)?)?;
        if doc.schema_version != CURRENT_SCHEMA_VERSION {
            return Err(ProfileStoreError::UnsupportedSchema(doc.schema_version));
        }
        self.parsed.store_manifest(stamp, doc.clone());
        Ok(doc)
    }
    fn save(&self, doc: &Manifest) -> Result<(), ProfileStoreError> {
        let path = self.manifest_path();
        let serialized = serde_json::to_string_pretty(doc)?;
        if let Err(error) = write_text_file(&path, &serialized) {
            self.parsed.clear_manifest();
            return Err(error);
        }
        if let Ok(meta) = fs::metadata(&path) {
            self.parsed
                .store_manifest((meta.modified().ok(), meta.len()), doc.clone());
        } else {
            self.parsed.clear_manifest();
        }
        Ok(())
    }
    fn write<T>(
        &self,
        f: impl FnOnce(&mut Manifest) -> Result<T, ProfileStoreError>,
    ) -> Result<T, ProfileStoreError> {
        let _guard = STORE_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        self.commit_manifest(f)
    }

    fn write_source<T>(
        &self,
        f: impl FnOnce(&mut Manifest) -> Result<(T, Arc<ParsedSource>), ProfileStoreError>,
    ) -> Result<T, ProfileStoreError> {
        let _guard = STORE_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let (result, source) = self.commit_manifest(f)?;
        self.parsed.publish(&source.revision, Arc::clone(&source));
        Ok(result)
    }

    fn commit_manifest<T>(
        &self,
        f: impl FnOnce(&mut Manifest) -> Result<T, ProfileStoreError>,
    ) -> Result<T, ProfileStoreError> {
        let mut doc = self.load()?;
        let result = f(&mut doc)?;
        self.save(&doc)?;
        Ok(result)
    }
    fn record<'a>(doc: &'a Manifest, id: &str) -> Result<&'a StoredProfile, ProfileStoreError> {
        doc.profiles
            .iter()
            .find(|p| p.id == id)
            .ok_or(ProfileStoreError::NotFound)
    }
    fn record_mut<'a>(
        doc: &'a mut Manifest,
        id: &str,
    ) -> Result<&'a mut StoredProfile, ProfileStoreError> {
        doc.profiles
            .iter_mut()
            .find(|p| p.id == id)
            .ok_or(ProfileStoreError::NotFound)
    }
    fn raw(&self, record: &StoredProfile) -> Result<String, ProfileStoreError> {
        #[cfg(test)]
        self.source_reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(fs::read_to_string(
            self.source_path(&record.source_content_hash),
        )?)
    }
    fn put_source(&self, raw: &str) -> Result<String, ProfileStoreError> {
        let hash = content_hash(raw);
        let path = self.source_path(&hash);
        if !path.is_file() {
            write_text_file(&path, raw)?;
        }
        Ok(hash)
    }
    /// The record's stored source, parsed at most once while it stays recent.
    fn parsed(&self, record: &StoredProfile) -> Result<Arc<ParsedSource>, ProfileStoreError> {
        self.parsed
            .get_or_parse(&record.source_content_hash, || self.raw(record))
    }
    /// A source that is about to be stored.
    fn parse_new(&self, raw: &str) -> Result<Arc<ParsedSource>, ProfileStoreError> {
        self.parsed
            .get(&content_hash(raw))
            .map_or_else(|| self.parsed.decode(raw), Ok)
    }
    fn compose(
        &self,
        record: &StoredProfile,
        providers: bool,
    ) -> Result<EffectiveConfigSnapshot, ProfileStoreError> {
        self.compose_source(record, &*self.parsed(record)?, providers)
    }
    fn compose_source(
        &self,
        record: &StoredProfile,
        source: &ParsedSource,
        providers: bool,
    ) -> Result<EffectiveConfigSnapshot, ProfileStoreError> {
        let choices = ProfileChoices {
            traffic_mode: record.traffic_mode,
            group_selections: record.group_choices.clone(),
            global_outbound: record.global_outbound.clone(),
        };
        let mut snapshot = compose(&record.id, &record.name, source, &choices)
            .map_err(ProfileStoreError::Configuration)?;
        if providers {
            snapshot.profile.rule_sets = self.load_required_provider_contents(record, source)?;
        }
        Ok(snapshot)
    }
    /// Read from the stored choices, which were validated when saved, and a
    /// few facts of the source, so a summary composes nothing and the list
    /// of profiles keeps no source parsed (see [`ParsedSources`]).
    fn summary(&self, record: &StoredProfile) -> Result<SavedProfileSummary, ProfileStoreError> {
        let facts = self
            .parsed
            .facts(&record.source_content_hash, || self.raw(record))?;
        Ok(Self::summary_from_facts(record, &facts))
    }

    fn summary_from_facts(record: &StoredProfile, facts: &SourceFacts) -> SavedProfileSummary {
        SavedProfileSummary {
            id: record.id.clone(),
            name: record.name.clone(),
            revision: record.revision.to_string(),
            source_revision: record.source_content_hash.clone(),
            traffic_policy_mode: traffic_mode(facts.mode, record.traffic_mode),
            global_outbound: record.global_outbound.clone(),
            proxies: facts.proxies,
            groups: facts.groups,
            rules: facts.rules,
            updated_at_unix: record.updated_at_unix,
        }
    }
    pub(crate) fn profile_configuration_snapshot(
        &self,
        id: &str,
    ) -> Result<EffectiveConfigSnapshot, ProfileStoreError> {
        let _guard = STORE_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let doc = self.load()?;
        self.compose(Self::record(&doc, id)?, false)
    }
    /// The active profile with the content of every rule set its rules
    /// name, all of which have to be cached.
    pub(crate) fn active_configuration_snapshot(
        &self,
    ) -> Result<Option<EffectiveConfigSnapshot>, ProfileStoreError> {
        let _guard = STORE_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let doc = self.load()?;
        doc.active_profile_id
            .as_deref()
            .map(|id| self.compose(Self::record(&doc, id)?, true))
            .transpose()
    }

    /// The active profile as a Core start takes it: complete, or, while rule
    /// sets its rules name are missing, without any rule, so the Core that
    /// downloads them never routes by a partial list.
    pub(crate) fn active_start_snapshot(
        &self,
    ) -> Result<Option<EffectiveConfigSnapshot>, ProfileStoreError> {
        let _guard = STORE_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let doc = self.load()?;
        let Some(id) = doc.active_profile_id.as_deref() else {
            return Ok(None);
        };
        let record = Self::record(&doc, id)?;
        let source = self.parsed(record)?;
        if self.missing_required_providers(record, &source)?.is_empty() {
            return self.compose_source(record, &source, true).map(Some);
        }
        let mut snapshot = self.compose_source(record, &source, false)?;
        snapshot.profile.rules = Default::default();
        snapshot.awaiting_rule_sets = true;
        Ok(Some(snapshot))
    }

    pub fn list_profiles(&self) -> Result<Vec<SavedProfileSummary>, ProfileStoreError> {
        let _guard = STORE_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let mut summaries = self
            .load()?
            .profiles
            .iter()
            .map(|record| self.summary(record))
            .collect::<Result<Vec<_>, _>>()?;
        summaries.sort_by_key(|s| std::cmp::Reverse(s.updated_at_unix));
        Ok(summaries)
    }
    pub fn profile_summary_by_id(
        &self,
        id: &str,
    ) -> Result<SavedProfileSummary, ProfileStoreError> {
        let _guard = STORE_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        self.summary(Self::record(&self.load()?, id)?)
    }
    /// The revision of the profile's source as it is now.
    pub(crate) fn source_revision(&self, id: &str) -> Result<String, ProfileStoreError> {
        let _guard = STORE_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        Ok(Self::record(&self.load()?, id)?.source_content_hash.clone())
    }
    pub(crate) fn active_profile_id(&self) -> Result<Option<String>, ProfileStoreError> {
        let _guard = STORE_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        Ok(self.load()?.active_profile_id)
    }
    pub fn active_profile(&self) -> Result<Option<SavedProfileSummary>, ProfileStoreError> {
        let _guard = STORE_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let doc = self.load()?;
        doc.active_profile_id
            .as_deref()
            .map(|id| self.summary(Self::record(&doc, id)?))
            .transpose()
    }
    /// The settings the active profile's source writes, read from the
    /// parsed source: nothing is composed for them.
    pub fn active_network_settings(
        &self,
    ) -> Result<Option<ProfileNetworkSettings>, ProfileStoreError> {
        let _guard = STORE_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let doc = self.load()?;
        doc.active_profile_id
            .as_deref()
            .map(|id| {
                let source = self.parsed(Self::record(&doc, id)?)?;
                Ok(ProfileNetworkSettings::of(id, &source))
            })
            .transpose()
    }
    pub fn active_profile_document(&self) -> Result<Option<RuntimeProfile>, ProfileStoreError> {
        Ok(self.active_configuration_snapshot()?.map(|s| s.profile))
    }
    pub fn set_active_profile(&self, id: &str) -> Result<SavedProfileSummary, ProfileStoreError> {
        self.write(|doc| {
            let summary = self.summary(Self::record(doc, id)?)?;
            doc.active_profile_id = Some(id.into());
            Ok(summary)
        })
    }
    /// Runtime stop/cleanup, if required, is performed by the configuration service first.
    pub fn delete_profile(&self, id: &str) -> Result<(), ProfileStoreError> {
        self.write(|doc| {
            let before = doc.profiles.len();
            doc.profiles.retain(|p| p.id != id);
            if before == doc.profiles.len() {
                return Err(ProfileStoreError::NotFound);
            }
            if doc.active_profile_id.as_deref() == Some(id) {
                doc.active_profile_id = None;
            }
            Ok(())
        })?;
        // Logical deletion has committed. Cleanup failure must not resurrect it.
        self.cleanup_unreferenced_blobs();
        Ok(())
    }
    pub fn rename_profile(
        &self,
        id: &str,
        name: &str,
    ) -> Result<SavedProfileSummary, ProfileStoreError> {
        self.write(|doc| {
            let record = Self::record_mut(doc, id)?;
            record.name = name.into();
            bump(record);
            self.summary(record)
        })
    }
    pub(crate) fn selection_group_name(
        &self,
        id: &str,
        group_id: &str,
        member: &str,
    ) -> Result<String, ProfileStoreError> {
        let _guard = STORE_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let doc = self.load()?;
        let source = self.parsed(Self::record(&doc, id)?)?;
        selectable_group(&source.content.groups, group_id, member)
            .map(|group| group.name.clone())
            .map_err(ProfileStoreError::Configuration)
    }
    pub fn set_group_selection(
        &self,
        id: &str,
        group_id: &str,
        member: &str,
    ) -> Result<(), ProfileStoreError> {
        self.write(|doc| {
            let record = Self::record_mut(doc, id)?;
            // A choice depends only on the source groups, so validating it
            // there spares composing the rule list.
            selectable_group(&self.parsed(record)?.content.groups, group_id, member)
                .map_err(ProfileStoreError::Configuration)?;
            record.group_choices.insert(group_id.into(), member.into());
            bump(record);
            Ok(())
        })
    }
    pub fn group_selections(&self, id: &str) -> Result<Vec<(String, String)>, ProfileStoreError> {
        let _guard = STORE_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        Ok(Self::record(&self.load()?, id)?
            .group_choices
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }
    pub fn set_profile_traffic_policy(
        &self,
        id: &str,
        mode: TrafficPolicyMode,
        outbound: Option<String>,
    ) -> Result<SavedProfileSummary, ProfileStoreError> {
        self.write(|doc| {
            let record = Self::record_mut(doc, id)?;
            record.traffic_mode = Some(mode);
            if let Some(outbound) = outbound {
                if outbound.trim().is_empty() {
                    return Err(ProfileStoreError::InvalidGlobalOutbound(outbound));
                }
                record.global_outbound = Some(outbound);
            }
            self.compose(record, false)?;
            bump(record);
            self.summary(record)
        })
    }
    /// Read from the parsed source: composing only adds the choices, which
    /// the inventory does not carry.
    pub fn profile_inventory(&self, id: &str) -> Result<ProfileInventory, ProfileStoreError> {
        let _guard = STORE_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let doc = self.load()?;
        let record = Self::record(&doc, id)?;
        let source = self.parsed(record)?;
        Ok(projection::inventory(record, &source.content))
    }
    /// Every key the node writes besides its name, type, server and port,
    /// as the profile's file spells them, keys it takes from a merge key
    /// among them. The parsed source holds a node's options typed, so this
    /// reads the file's text: the node edit dialog asks for it, for the one
    /// node it opens on, and nothing else does. `expected_source_revision`
    /// is the version of the file the node was listed from.
    pub fn proxy_options(
        &self,
        id: &str,
        node_id: &str,
        expected_source_revision: &str,
    ) -> Result<serde_json::Value, ProfileStoreError> {
        let _guard = STORE_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let doc = self.load()?;
        let record = Self::record(&doc, id)?;
        check_source(record, expected_source_revision)?;
        // A node's place in the parsed source is its entry's place in the
        // file's `proxies`.
        let source = self.parsed(record)?;
        let nodes = &source.content.proxies;
        let place = nodes.iter().position(|node| node.id == node_id);
        let place = place.ok_or(ProfileStoreError::NotFound)?;
        crate::profile_source::raw_proxy_options(&self.raw(record)?, place)
            .ok_or(ProfileStoreError::NotFound)
    }
    pub fn profile_rules(&self, id: &str) -> Result<ProfileRuleList, ProfileStoreError> {
        let _guard = STORE_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let doc = self.load()?;
        let record = Self::record(&doc, id)?;
        let source = self.parsed(record)?;
        Ok(ProfileRuleList {
            profile_id: record.id.clone(),
            source_revision: record.source_content_hash.clone(),
            rules: source.content.rules.clone(),
            unknown_kinds: source.unknown_rule_kinds.clone(),
            unsupported: egrio_core::rule_support_issues(&source.content.rules)
                .into_iter()
                .map(|issue| (issue.rule, issue.message))
                .collect(),
            rule_providers: providers_for_record(record, &source.rule_providers),
        })
    }

    /// What a latency test of the profile's nodes compiles without a Core:
    /// its nodes, groups and DNS, none of its rules.
    pub fn probe_profile(&self, id: &str) -> Result<RuntimeProfile, ProfileStoreError> {
        self.probe_profile_revision(id).map(|(_, profile)| profile)
    }
    pub(crate) fn probe_profile_revision(
        &self,
        id: &str,
    ) -> Result<(u64, RuntimeProfile), ProfileStoreError> {
        let _guard = STORE_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let doc = self.load()?;
        let record = Self::record(&doc, id)?;
        let mut profile = self.compose(record, false)?.profile;
        profile.rules = RouteRules::default();
        Ok((record.revision, profile))
    }

    /// The node and its probe URL as configured in this revision of the file.
    pub(crate) fn probe_url(&self, id: &str, node: &str) -> Result<(u64, String), UserError> {
        let _guard = STORE_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let doc = self.load()?;
        let record = Self::record(&doc, id)?;
        let source = self.parsed(record)?;
        Ok((
            record.revision,
            Self::node_probe_url(&source.content, node)?,
        ))
    }

    pub(crate) fn prepare_probe(
        &self,
        id: &str,
        node: &str,
        prepared: Option<u64>,
    ) -> Result<(u64, String, Option<(RuntimeProfile, bool)>), UserError> {
        let _guard = STORE_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let doc = self.load()?;
        let record = Self::record(&doc, id)?;
        let source = self.parsed(record)?;
        let url = Self::node_probe_url(&source.content, node)?;
        let profile = if prepared == Some(record.revision) {
            None
        } else {
            let mut profile = self.compose_source(record, &source, false)?.profile;
            profile.rules = Default::default();
            Some((profile, source.network.ipv6))
        };
        Ok((record.revision, url, profile))
    }

    fn node_probe_url(content: &RuntimeProfile, node: &str) -> Result<String, UserError> {
        let proxy = content
            .proxies
            .iter()
            .find(|proxy| proxy.name == node)
            .ok_or_else(|| UserError::message(format!("profile has no node named {node}")))?;
        if let Some(issue) = egrio_core::proxy_support_issue_detail(content, proxy) {
            return Err(UserError::UnsupportedNode(issue));
        }
        Ok(proxy
            .test_url()
            .unwrap_or(egrio_core::DEFAULT_PROBE_TEST_URL)
            .to_string())
    }
    /// All source/provider reads and preparing writes use STORE_WRITE_LOCK. A
    /// returned effective snapshot owns decoded data and never reopens these blobs.
    pub(crate) fn cleanup_unreferenced_blobs(&self) {
        let cleanup = (|| -> Result<(), ProfileStoreError> {
            let _guard = STORE_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
            let doc = self.load()?;
            let hashes: HashSet<_> = doc
                .profiles
                .iter()
                .map(|p| p.source_content_hash.as_str())
                .collect();
            self.parsed.retain_sources(&hashes);
            let sources = hashes
                .into_iter()
                .map(|hash| self.source_path(hash))
                .collect();
            let providers: HashSet<_> = doc
                .profiles
                .iter()
                .flat_map(|p| p.provider_cache.iter())
                .map(|p| self.provider_path(&p.descriptor_hash, &p.content_hash))
                .collect();
            remove_unreferenced(&self.data_dir.join("configuration/sources"), &sources)?;
            remove_unreferenced(
                &self.data_dir.join("configuration/provider-cache"),
                &providers,
            )?;
            Ok(())
        })();
        if let Err(error) = cleanup {
            log::warn!("configuration blob cleanup deferred: {error}");
        }
    }
}

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}
fn bump(record: &mut StoredProfile) {
    record.revision = record.revision.saturating_add(1);
}
/// An edit of the source names the source it was made against.
fn check_source(record: &StoredProfile, expected: &str) -> Result<(), ProfileStoreError> {
    if record.source_content_hash != expected {
        Err(ProfileStoreError::RevisionConflict)
    } else {
        Ok(())
    }
}
fn content_hash(raw: &str) -> String {
    format!("{:x}", Sha256::digest(raw.as_bytes()))
}
/// What a cached content was loaded for: the provider's name, where its
/// content comes from and what its entries mean. An entry that changes one
/// of them has no content until it is loaded again; its `interval` is not
/// among them.
fn provider_descriptor(provider: &RuleProvider) -> String {
    let location = match &provider.source {
        Some(RuleProviderSource::Http(url)) => url.clone(),
        Some(RuleProviderSource::File(path)) => format!("file:{path}"),
        Some(RuleProviderSource::Inline(_)) | None => String::new(),
    };
    content_hash(&format!(
        "{}\0{}\0{}",
        provider.name,
        location,
        provider.behavior.as_deref().unwrap_or("")
    ))
}
fn remove_unreferenced(dir: &Path, referenced: &HashSet<PathBuf>) -> Result<(), ProfileStoreError> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            remove_unreferenced(&path, referenced)?;
            if fs::read_dir(&path)?.next().is_none() {
                fs::remove_dir(path)?;
            }
        } else if !referenced.contains(&path) {
            fs::remove_file(path)?;
        }
    }
    Ok(())
}

pub(crate) fn write_text_file(path: &Path, text: &str) -> Result<(), ProfileStoreError> {
    use std::io::Write;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    #[cfg(not(unix))]
    fs::create_dir_all(parent)?;
    let temp = parent.join(format!(
        ".{}.tmp-{}",
        path.file_name().unwrap_or_default().to_string_lossy(),
        Uuid::new_v4()
    ));
    let result = (|| -> Result<(), ProfileStoreError> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        // Close the temp handle before renaming so Windows never fails with
        // ERROR_ACCESS_DENIED on the open file.
        drop(file);
        fs::rename(&temp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}
