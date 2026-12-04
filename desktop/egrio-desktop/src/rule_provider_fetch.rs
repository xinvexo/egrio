//! Loads the content of a profile's rule providers into the cache: a
//! download or a file read, several providers at a time, each parsed and
//! committed on the blocking pool.
//!
//! Loads take no turns. The cache takes each content whole and checks it
//! against the profile's source as it is by then, so a start that loads what
//! it lacks while a refresh runs is refused nothing and waits for nothing;
//! the two may at most load one provider twice.

use std::sync::Arc;

use futures_util::stream::{self, StreamExt};
use tokio::io::AsyncReadExt;

use crate::profile_source::{parse_rule_provider_entries, RuleProviderSource};
use crate::profile_store::{ProfileStore, SavedRuleProvider};
use crate::remote_fetch::{Bounds, Downloader, MAX_REMOTE_DOCUMENT_BYTES};
use crate::user_error::UserError;
use egrio_runtime::Runtime;

/// How many providers load at a time: as many as a browser's connections to
/// one origin, which is where a profile's rule sets usually all come from.
const CONCURRENT_LOADS: usize = 6;

/// How a refresh ended, by provider name: one bad mirror or missing file
/// does not hide the rest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleProviderRefreshReport {
    /// Loaded, with content the cache did not hold.
    pub updated: Vec<String>,
    /// Loaded, with the content the cache held.
    pub unchanged: Vec<String>,
    /// Not loaded: the provider's name and why.
    pub failures: Vec<(String, UserError)>,
}

/// The loads of one operation on a profile's providers: its store and one
/// connection pool for all of its downloads.
struct Loads {
    profile_id: String,
    store: ProfileStore,
    downloader: Downloader,
}

impl Loads {
    /// For the application's store, downloads through `core`'s Core when
    /// given.
    async fn open(profile_id: String, core: Option<Arc<Runtime>>) -> Result<Self, UserError> {
        let store = blocking(|| ProfileStore::open().map_err(UserError::from)).await?;
        Ok(Self {
            profile_id,
            store,
            downloader: Downloader::new(core)?,
        })
    }

    /// Loads the providers the profile's rules name and the cache lacks.
    /// What arrived stays cached when another did not.
    async fn missing(&self) -> Result<(), UserError> {
        let (store, profile_id) = (self.store.clone(), self.profile_id.clone());
        let missing = blocking(move || {
            store
                .missing_rule_provider_fetch_targets(&profile_id)
                .map_err(UserError::from)
        })
        .await?;
        let failures: Vec<(String, UserError)> = self
            .load(missing)
            .await
            .into_iter()
            .filter_map(|(name, loaded)| loaded.err().map(|error| (name, error)))
            .collect();
        if failures.is_empty() {
            Ok(())
        } else {
            Err(UserError::ItemFailures(failures))
        }
    }

    /// Loads again the content of the providers `wanted` picks; failures are
    /// collected rather than ending the refresh.
    async fn refresh(
        &self,
        wanted: impl Fn(&SavedRuleProvider) -> bool,
    ) -> Result<RuleProviderRefreshReport, UserError> {
        let (store, profile_id) = (self.store.clone(), self.profile_id.clone());
        let mut targets = blocking(move || {
            store
                .rule_provider_fetch_targets(&profile_id)
                .map_err(UserError::from)
        })
        .await?;
        targets.retain(wanted);
        let mut report = RuleProviderRefreshReport::default();
        for (name, loaded) in self.load(targets).await {
            match loaded {
                Ok(true) => report.updated.push(name),
                Ok(false) => report.unchanged.push(name),
                Err(error) => report.failures.push((name, error)),
            }
        }
        Ok(report)
    }

    /// Loads the provider named `name`, which the profile has to have;
    /// whether the cache held another content of it.
    async fn one(&self, name: &str) -> Result<bool, UserError> {
        let report = self.refresh(|provider| provider.name == name).await?;
        match report.failures.into_iter().next() {
            Some((name, failure)) => Err(UserError::ItemFailures(vec![(name, failure)])),
            None if report.updated.is_empty() && report.unchanged.is_empty() => {
                Err(UserError::RuleProviderNotFound(name.to_owned()))
            }
            None => Ok(!report.updated.is_empty()),
        }
    }

    /// Loads `targets`, several at a time: each one's name and whether its
    /// content changed, in their order.
    async fn load(
        &self,
        targets: Vec<SavedRuleProvider>,
    ) -> Vec<(String, Result<bool, UserError>)> {
        if targets.is_empty() {
            return Vec::new();
        }
        let loaded: Vec<_> = stream::iter(targets)
            .map(|target| async move { (target.name.clone(), self.load_one(target).await) })
            .buffered(CONCURRENT_LOADS)
            .collect()
            .await;
        // The contents these replaced are no longer referenced.
        let store = self.store.clone();
        let _ =
            crate::async_runtime::spawn_blocking(move || store.cleanup_unreferenced_blobs()).await;
        loaded
    }

    /// Loads `target`'s content from where its entry says and caches it;
    /// whether the cache held another.
    async fn load_one(&self, target: SavedRuleProvider) -> Result<bool, UserError> {
        let body = match &target.source {
            Some(RuleProviderSource::Http(url)) => {
                self.downloader.text(url, Bounds::DOCUMENT).await?
            }
            Some(RuleProviderSource::File(path)) => read_rule_set_file(path).await?,
            Some(RuleProviderSource::Inline(_)) => return Ok(false),
            None => return Err(UserError::RuleProviderNoSource(target.name.clone())),
        };
        let (store, profile_id) = (self.store.clone(), self.profile_id.clone());
        // Parsing a rule set and committing it to the store both take their
        // time; a running Core's traffic shares this runtime's workers.
        blocking(move || {
            let entries = parse_rule_provider_entries(&body).len();
            if entries == 0 {
                return Err(UserError::RuleProviderEmptyContent);
            }
            store
                .save_rule_provider_content(&profile_id, &target, &body, entries as i64)
                .map_err(UserError::from)
        })
        .await
    }
}

/// `work` on the blocking pool.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, UserError> + Send + 'static,
) -> Result<T, UserError> {
    crate::async_runtime::spawn_blocking(work)
        .await
        .map_err(|error| UserError::message(format!("the rule set store: {error}")))?
}

/// The text of the file a `file` provider's `path` names, bounded as a
/// download is.
async fn read_rule_set_file(path: &str) -> Result<String, UserError> {
    let path = egrio_core::file_path(path)
        .map_err(|error| UserError::message(format!("`path` {error}")))?;
    let failed = |error: std::io::Error| UserError::path_io(&path, error);
    let mut body = Vec::new();
    tokio::fs::File::open(&path)
        .await
        .map_err(failed)?
        .take(MAX_REMOTE_DOCUMENT_BYTES + 1)
        .read_to_end(&mut body)
        .await
        .map_err(failed)?;
    if body.len() as u64 > MAX_REMOTE_DOCUMENT_BYTES {
        return Err(UserError::DownloadTooLarge(MAX_REMOTE_DOCUMENT_BYTES));
    }
    String::from_utf8(body)
        .map_err(|error| UserError::message(format!("{} is not UTF-8: {error}", path.display())))
}

/// Loads the rule sets the profile's rules name and the cache lacks: a
/// download goes through `runtime`'s Core, a file is read. Existing caches
/// whose descriptors still match are reused; providers no rule names are
/// not loaded.
pub(crate) async fn prepare_via_core(
    profile_id: String,
    runtime: Arc<Runtime>,
) -> Result<(), UserError> {
    Loads::open(profile_id, Some(runtime))
        .await?
        .missing()
        .await
}

/// Loads the content of every provider of the profile again, downloads
/// through `core`'s Core when given. An entry that names no content has
/// none to load.
pub async fn update_all_rule_providers(
    profile_id: String,
    core: Option<Arc<Runtime>>,
) -> Result<RuleProviderRefreshReport, UserError> {
    Loads::open(profile_id, core)
        .await?
        .refresh(|provider| {
            provider
                .source
                .as_ref()
                .is_some_and(RuleProviderSource::is_remote_or_file)
        })
        .await
}

/// Loads the content of the profile's providers with these names again, as
/// [`update_all_rule_providers`] does every one's.
pub(crate) async fn update_rule_providers(
    profile_id: String,
    names: &[String],
    core: Option<Arc<Runtime>>,
) -> Result<RuleProviderRefreshReport, UserError> {
    Loads::open(profile_id, core)
        .await?
        .refresh(|provider| provider.source.is_some() && names.contains(&provider.name))
        .await
}

/// Loads one rule provider's content and caches it; whether the cache held
/// another. The caller gives changed content to the running profile.
pub async fn update_rule_provider(
    profile_id: String,
    provider_name: String,
    core: Option<Arc<Runtime>>,
) -> Result<bool, UserError> {
    Loads::open(profile_id, core)
        .await?
        .one(&provider_name)
        .await
}

#[cfg(test)]
mod tests;
