//! The GEODATA files GEOIP and GEOSITE rules read, `geoip.dat` and
//! `geosite.dat`, shared by every profile in the app data directory.
//!
//! They come from Loyalsoldier's v2ray-rules-dat: its `geoip:cn` holds the
//! networks that mainland China's carriers announce (china-operator-ip)
//! rather than only a geolocation database's estimate, and its GeoSite adds
//! mainland China lists to v2fly's domain lists. A file is downloaded while
//! the rules of the profile a Core runs read it and it is missing, and
//! whenever the user updates GEODATA in Settings; a Core that serves carries
//! the download, through the node chosen in it. The Core receives only the
//! codes the active profile names.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use egrio_core::{
    extract_geoip, extract_geosite, geoip_file_codes, geosite_file_codes, referenced_codes,
    GeoDataCodes, GeoDataContent, RuntimeProfile,
};
use tokio::time::Instant;

use crate::events::{DesktopEvent, GeoDataDownload};
use crate::remote_fetch::{Bounds, Downloader, Route};
use crate::runtime::DesktopRuntime;
use crate::user_error::UserError;

/// When each file was last written and its size; `None` while missing.
#[derive(Debug, Clone)]
pub struct GeoDataStatus {
    pub geoip: Option<GeoDataFileStatus>,
    pub geosite: Option<GeoDataFileStatus>,
    /// A download is running.
    pub updating: bool,
}

#[derive(Debug, Clone)]
pub struct GeoDataFileStatus {
    pub updated_at_unix: i64,
    pub size_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct GeoDataUpdateReport {
    pub status: GeoDataStatus,
    /// Either file's content changed.
    pub changed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GeoDataFile {
    GeoIp,
    GeoSite,
}

impl GeoDataFile {
    const ALL: [Self; 2] = [Self::GeoIp, Self::GeoSite];

    fn name(self) -> &'static str {
        match self {
            Self::GeoIp => "geoip.dat",
            Self::GeoSite => "geosite.dat",
        }
    }

    /// The project's jsDelivr mirror and its GitHub release, as its README
    /// lists them. The mirror goes first: it is usually reachable where
    /// GitHub is not, when no proxy carries the download.
    fn sources(self) -> [String; 2] {
        let name = self.name();
        [
            format!("https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/{name}"),
            format!(
                "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/{name}"
            ),
        ]
    }

    /// Whether the bytes decode as this kind of file.
    fn validate(self, bytes: &[u8]) -> Result<(), String> {
        match self {
            Self::GeoIp => geoip_file_codes(bytes),
            Self::GeoSite => geosite_file_codes(bytes),
        }
        .map(|_| ())
    }
}

/// Which of the two files a profile's rules read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct GeoDataUse {
    geoip: bool,
    geosite: bool,
}

impl GeoDataUse {
    pub(crate) fn of(codes: &GeoDataCodes) -> Self {
        Self {
            geoip: !codes.geoip.is_empty(),
            geosite: !codes.geosite.is_empty(),
        }
    }

    fn reads(self, kind: GeoDataFile) -> bool {
        match kind {
            GeoDataFile::GeoIp => self.geoip,
            GeoDataFile::GeoSite => self.geosite,
        }
    }

    /// The files it reads that `directory` does not have.
    fn missing_in(self, directory: &Path) -> Vec<GeoDataFile> {
        GeoDataFile::ALL
            .into_iter()
            .filter(|kind| self.reads(*kind) && !directory.join(kind.name()).is_file())
            .collect()
    }
}

/// One download at a time, the user's or the one a running profile needs.
static UPDATING: AtomicBool = AtomicBool::new(false);

struct UpdatePermit;

impl UpdatePermit {
    fn acquire() -> Result<Self, UserError> {
        UPDATING
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Self)
            .map_err(|_| UserError::GeoDataUpdating)
    }
}

impl Drop for UpdatePermit {
    fn drop(&mut self) {
        UPDATING.store(false, Ordering::Release);
    }
}

fn directory() -> Result<PathBuf, String> {
    Ok(crate::app_paths::app_data_dir()?.join("geodata"))
}

pub fn status() -> Result<GeoDataStatus, String> {
    Ok(status_in(&directory()?))
}

fn status_in(directory: &Path) -> GeoDataStatus {
    let file = |kind: GeoDataFile| {
        let metadata = std::fs::metadata(directory.join(kind.name()))
            .ok()
            .filter(|metadata| metadata.is_file())?;
        Some(GeoDataFileStatus {
            updated_at_unix: metadata
                .modified()
                .ok()
                .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |elapsed| elapsed.as_secs() as i64),
            size_bytes: metadata.len(),
        })
    };
    GeoDataStatus {
        geoip: file(GeoDataFile::GeoIp),
        geosite: file(GeoDataFile::GeoSite),
        updating: UPDATING.load(Ordering::Acquire),
    }
}

/// Downloads both files, replacing those whose content changed, and gives
/// them to the running profile when its rules read a changed one. A Core
/// that serves carries the downloads; without one they take the system's
/// network path.
pub async fn update(runtime: &DesktopRuntime) -> Result<GeoDataUpdateReport, UserError> {
    let downloaded = {
        let _permit = UpdatePermit::acquire()?;
        download(
            &directory().map_err(|_| UserError::NoDataDir)?,
            &GeoDataFile::ALL,
            runtime.download_runtime().into(),
        )
        .await?
    };
    // What changed reaches the running profile whatever became of the rest.
    let applied = apply(runtime, &downloaded.changed).await;
    let changed = !downloaded.changed.is_empty();
    downloaded.outcome(applied)?;
    Ok(GeoDataUpdateReport {
        status: status()?,
        changed,
    })
}

/// How the download of some files ended.
struct Downloaded {
    /// The kinds whose content changed.
    changed: Vec<GeoDataFile>,
    /// Why the kinds that are not here are not, as [`failures`] words it.
    failures: Vec<(String, UserError)>,
}

impl Downloaded {
    /// The failures, with the running profile's when it did not take what
    /// changed.
    fn outcome(self, applied: Result<(), UserError>) -> Result<(), UserError> {
        let mut failures = self.failures;
        if failures.is_empty() {
            return applied;
        }
        if let Err(error) = applied {
            failures.push(("GEODATA".into(), error));
        }
        Err(UserError::ItemFailures(failures))
    }
}

/// Downloads `kinds` over `route` into `directory`, both at a time.
async fn download(
    directory: &Path,
    kinds: &[GeoDataFile],
    route: Route,
) -> Result<Downloaded, UserError> {
    let downloader = Downloader::new(route)?;
    let fetched = futures_util::future::join_all(kinds.iter().map(|&kind| {
        let downloader = &downloader;
        async move {
            (
                kind,
                fetch(downloader, directory, kind, &kind.sources()).await,
            )
        }
    }))
    .await;
    let mut changed = Vec::new();
    let mut failed = Vec::new();
    for (kind, fetched) in fetched {
        match fetched {
            Ok(true) => changed.push(kind),
            Ok(false) => {}
            Err(cause) => failed.push((kind, cause)),
        }
    }
    Ok(Downloaded {
        changed,
        failures: failures(failed),
    })
}

/// Each cause with the files it kept away. What is wrong on this side, the
/// node or the network, keeps every file away the same way and is said once.
fn failures(failed: Vec<(GeoDataFile, UserError)>) -> Vec<(String, UserError)> {
    let mut causes: Vec<(Vec<&str>, UserError)> = Vec::new();
    for (kind, cause) in failed {
        match causes.iter_mut().find(|(_, known)| *known == cause) {
            Some((names, _)) => names.push(kind.name()),
            None => causes.push((vec![kind.name()], cause)),
        }
    }
    causes
        .into_iter()
        .map(|(names, cause)| (names.join(", "), cause))
        .collect()
}

/// Downloads `kind` from the first of `sources` that has it; a file that
/// does not decode counts as a failed source. Whether its content changed,
/// or why it is not here: each source's failure, or the one they share.
async fn fetch(
    downloader: &Downloader,
    directory: &Path,
    kind: GeoDataFile,
    sources: &[String],
) -> Result<bool, UserError> {
    let mut failed = Vec::new();
    for source in sources {
        let bytes = match downloader
            .bytes(source, Bounds::file(MAX_GEODATA_BYTES))
            .await
        {
            Ok(bytes) => bytes,
            Err(error) => {
                failed.push((source.clone(), error));
                continue;
            }
        };
        let directory = directory.to_path_buf();
        // Decoding megabytes and writing them through to the disk take their
        // time; a running Core's traffic shares this runtime's workers.
        let stored = crate::async_runtime::spawn_blocking(move || {
            kind.validate(&bytes)
                .map(|()| store(&directory, kind, &bytes))
        })
        .await
        .map_err(|error| UserError::message(error.to_string()))?;
        match stored {
            Ok(stored) => return stored,
            Err(error) => failed.push((source.clone(), UserError::message(error))),
        }
    }
    let mut errors = failed.iter().map(|(_, error)| error);
    Err(match errors.next() {
        Some(first) if errors.all(|error| error == first) => first.clone(),
        _ => UserError::ItemFailures(failed),
    })
}

/// Larger than either file has grown to, with room to grow.
const MAX_GEODATA_BYTES: u64 = 96 * 1024 * 1024;

/// Writes the file unless it already holds these bytes; whether it changed.
fn store(directory: &Path, kind: GeoDataFile, bytes: &[u8]) -> Result<bool, UserError> {
    let path = directory.join(kind.name());
    if std::fs::read(&path).is_ok_and(|current| current == bytes) {
        return Ok(false);
    }
    std::fs::create_dir_all(directory).map_err(|error| UserError::path_io(directory, error))?;
    // A finished download replaces the file in one rename, so a reader never
    // sees half of one. Its bytes reach the disk first: the rename is
    // journaled at once and the bytes are not, so a power loss in between
    // would leave the name on an empty file, which nothing downloads again
    // because the file is there.
    let partial = directory.join(format!("{}.download", kind.name()));
    let publish = || {
        use std::io::Write;
        let mut file = std::fs::File::create(&partial)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&partial, &path)
    };
    publish().map_err(|error| UserError::path_io(&path, error))?;
    Ok(true)
}

/// The entries of the codes the profile's rules name, and which of the
/// files they read. A kind whose file is missing or unreadable has no
/// entries, and its rules wait for the data.
pub(crate) fn read_for(profile: &RuntimeProfile) -> (GeoDataContent, GeoDataUse) {
    let codes = referenced_codes(profile);
    let content = match directory() {
        Ok(directory) if !codes.is_empty() => content_in(&directory, &codes),
        _ => GeoDataContent::default(),
    };
    (content, GeoDataUse::of(&codes))
}

fn content_in(directory: &Path, codes: &GeoDataCodes) -> GeoDataContent {
    let reads = GeoDataUse::of(codes);
    let read = |kind: GeoDataFile| {
        if !reads.reads(kind) {
            return None;
        }
        std::fs::read(directory.join(kind.name())).ok()
    };
    GeoDataContent {
        geoip: read(GeoDataFile::GeoIp)
            .and_then(|bytes| loaded(GeoDataFile::GeoIp, extract_geoip(&bytes, &codes.geoip))),
        geosite: read(GeoDataFile::GeoSite).and_then(|bytes| {
            loaded(
                GeoDataFile::GeoSite,
                extract_geosite(&bytes, &codes.geosite),
            )
        }),
    }
}

/// The extracted entries, or `None` with a warning for a file that does not
/// decode.
fn loaded<T>(kind: GeoDataFile, content: Result<T, String>) -> Option<T> {
    content
        .map_err(|error| log::warn!(target: "geodata", "{} is unusable: {error}", kind.name()))
        .ok()
}

/// How long a download that failed waits for its next try, while the Core
/// it went through keeps its policy.
const RETRY: Duration = Duration::from_secs(600);

/// A Core and the policy it has: its generation and its policy's epoch. A
/// download through it takes the node that policy chose.
type CorePolicy = (egrio_runtime::RuntimeCoreGeneration, u64);

/// The download that failed last.
struct Failed {
    /// What it would go through again.
    policy: Option<CorePolicy>,
    at: Instant,
}

impl Failed {
    /// Whether the next try has to wait: the Core's policy is the one it
    /// failed under, and not for long.
    fn holds(&self, policy: CorePolicy, now: Instant) -> bool {
        self.policy == Some(policy) && now.duration_since(self.at) < RETRY
    }
}

/// Keeps the files the running profile's rules read present: starts the
/// download of a missing one as soon as a Core serves such a profile, and
/// again after a failure. Until a file arrives the rules that read it match
/// nothing; a start does not wait for it. Call once, after the Runtime host
/// exists.
pub fn init(runtime: &DesktopRuntime) {
    let runtime = runtime.clone();
    crate::async_runtime::spawn(async move {
        let mut events = crate::events::subscribe();
        let mut failed: Option<Failed> = None;
        fetch_missing(&runtime, &mut failed).await;
        loop {
            let retry_at = failed.as_ref().map(|failed| failed.at + RETRY);
            tokio::select! {
                () = async {
                    match retry_at {
                        Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
                        None => std::future::pending().await,
                    }
                }, if retry_at.is_some() => {}
                // A Core started, stopped or took other rules or another node.
                event = events.recv() => match event {
                    Some(DesktopEvent::NativeStateChanged | DesktopEvent::ProfilesChanged) => {}
                    Some(_) => continue,
                    None => return,
                },
            }
            fetch_missing(&runtime, &mut failed).await;
        }
    });
}

/// Downloads, through the serving Core, the files its profile's rules read
/// and the app lacks, and gives them to it.
async fn fetch_missing(runtime: &DesktopRuntime, failed: &mut Option<Failed>) {
    let (Some(core), Some(policy), Ok(directory)) = (
        runtime.download_runtime(),
        runtime.core_policy(),
        directory(),
    ) else {
        return;
    };
    let missing = runtime.geodata_use().missing_in(&directory);
    if missing.is_empty() {
        *failed = None;
        return;
    }
    if failed
        .as_ref()
        .is_some_and(|failed| failed.holds(policy, Instant::now()))
    {
        return;
    }
    // The user's update downloads both files.
    let Ok(permit) = UpdatePermit::acquire() else {
        return;
    };
    crate::events::notify_geodata_download(GeoDataDownload::Started);
    let downloaded = download(&directory, &missing, Route::Core(core)).await;
    drop(permit);
    // The Core that stopped or took another node meanwhile cut the download
    // short; the change that did it brings the next try.
    let cut_short = runtime.core_policy() != Some(policy);
    let outcome = match downloaded {
        Ok(downloaded) => {
            let applied = apply(runtime, &downloaded.changed).await;
            downloaded.outcome(applied)
        }
        Err(error) => Err(error),
    };
    let told = match outcome {
        Ok(()) => {
            log::info!(target: "geodata", "downloaded the GEODATA the running profile reads");
            *failed = None;
            GeoDataDownload::Finished
        }
        Err(error) if cut_short => {
            log::info!(target: "geodata", "GEODATA download cut short: {error}");
            GeoDataDownload::Stopped
        }
        Err(error) => {
            log::warn!(target: "geodata", "GEODATA download failed: {error}");
            // Told once for a policy: the tries that follow under it fail
            // the same way.
            let again = failed
                .as_ref()
                .is_some_and(|failed| failed.policy == Some(policy));
            *failed = Some(Failed {
                // Giving the profile one file moved its policy on.
                policy: runtime.core_policy(),
                at: Instant::now(),
            });
            if again {
                GeoDataDownload::Stopped
            } else {
                GeoDataDownload::Failed(error)
            }
        }
    };
    crate::events::notify_geodata_download(told);
}

/// Gives the running Core the files that changed when its profile's rules
/// read one: it routes by the rules compiled with the new data.
async fn apply(runtime: &DesktopRuntime, changed: &[GeoDataFile]) -> Result<(), UserError> {
    let reads = runtime.geodata_use();
    if !changed.iter().any(|kind| reads.reads(*kind)) {
        return Ok(());
    }
    let Some(profile_id) = runtime.running_profile_id() else {
        return Ok(());
    };
    match crate::active_profile_propagation::propagate_rule_data_if_active_profile(
        runtime,
        &profile_id,
    )
    .await
    {
        crate::active_profile_propagation::ProfilePropagationOutcome::Failed(error) => {
            Err(UserError::GeoDataApply(Box::new(error)))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests;
