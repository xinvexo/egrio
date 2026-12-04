//! Egrio's own updates. Releases are published on GitHub, tagged
//! `v<version>`, each with one installer per platform and a `SHA256SUMS`
//! list (`.github/workflows/release.yml`). The
//! newest release is read from GitHub's REST API
//! (`GET /repos/{owner}/{repo}/releases/latest`, which leaves drafts and
//! prereleases out) and compared with this build's version; this platform's
//! installer is downloaded into the data directory and checked against the
//! list before the system opens it. A release's description is what a
//! server sent: its tag has to be a version before it names a file here, and
//! nothing of an update is fetched except over HTTPS.

use std::path::{Path, PathBuf};

use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use crate::remote_fetch::{Bounds, Downloader, Route};
use crate::user_error::UserError;

/// The repository whose releases are Egrio's: the one the release workflow
/// publishes to, which a build names in `EGRIO_RELEASES_REPOSITORY`.
const RELEASES: &str = match option_env!("EGRIO_RELEASES_REPOSITORY") {
    Some(repository) => repository,
    None => "xinvexo/egrio",
};
const CHECKSUMS: &str = "SHA256SUMS";
/// Larger than any installer has grown to, with room to grow.
const MAX_INSTALLER_BYTES: u64 = 512 * 1024 * 1024;
const MAX_CHECKSUMS_BYTES: u64 = 64 * 1024;

/// The installer replaces the running app, which it cannot while the app
/// runs: macOS does not replace a running app bundle and Windows a running
/// executable, so the app quits once the system has the installer. A Linux
/// package manager replaces a running program's files.
pub const INSTALLER_REPLACES_APP: bool = cfg!(any(target_os = "macos", windows));

/// A release newer than this build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    /// Its version, without the tag's `v`.
    pub version: Version,
    /// Its page on GitHub.
    pub page: String,
    /// This platform's installer, when the release carries one.
    pub installer: Option<Asset>,
    checksums: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    pub name: String,
    url: String,
}

#[derive(Deserialize)]
struct ReleaseJson {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    assets: Vec<AssetJson>,
}

#[derive(Deserialize)]
struct AssetJson {
    name: String,
    browser_download_url: String,
}

/// Whether this build checks for and installs GitHub releases.
///
/// Public macOS releases are signed ad hoc (`--identity -`), so a macOS build
/// signed with an Apple Developer team certificate (a local signed/notarized
/// build using `SMAppService`) disables self-updates so it never replaces
/// itself with an ad-hoc release. Windows, Linux, and ad-hoc macOS builds keep
/// full update support.
pub fn is_supported() -> bool {
    #[cfg(target_os = "macos")]
    {
        #[cfg(debug_assertions)]
        if std::env::var_os("EGRIO_UPDATE_FEED").is_some() {
            return true;
        }
        egrio_platform_macos::macos_process_team_identifier().is_none()
    }
    #[cfg(not(target_os = "macos"))]
    {
        true
    }
}

/// The newest release when it is newer than this build; none when it is
/// not, when self-updates are unsupported on this build, or when nothing has
/// been published yet.
pub async fn newer_release() -> Result<Option<Release>, UserError> {
    if !is_supported() {
        return Ok(None);
    }
    let release = latest_release().await?;
    let current = Version::parse(env!("CARGO_PKG_VERSION")).expect("Cargo package version");
    Ok(release.filter(|release| release.version.cmp_precedence(&current).is_gt()))
}

async fn latest_release() -> Result<Option<Release>, UserError> {
    #[cfg(debug_assertions)]
    if let Some(feed) = std::env::var_os("EGRIO_UPDATE_FEED") {
        let path = PathBuf::from(&feed);
        let body =
            std::fs::read_to_string(&path).map_err(|error| UserError::path_io(&path, error))?;
        return parse(&body).map(Some);
    }
    let release = downloader()?
        .accept("application/vnd.github+json")
        .open(
            &format!("https://api.github.com/repos/{RELEASES}/releases/latest"),
            Bounds::DOCUMENT,
        )
        .await?;
    // A repository without a published release answers 404.
    if release.status() == 404 {
        return Ok(None);
    }
    let release = release.success()?;
    parse(&release.text().await?).map(Some)
}

/// Nothing of an update is fetched except over HTTPS.
fn downloader() -> Result<Downloader, UserError> {
    Ok(Downloader::new(Route::System)?.https_only())
}

fn parse(body: &str) -> Result<Release, UserError> {
    let json: ReleaseJson = serde_json::from_str(body).map_err(|error| {
        UserError::message(format!("the release's description is unreadable: {error}"))
    })?;
    let tag = json.tag_name.trim();
    let version = Version::parse(tag.strip_prefix('v').unwrap_or(tag)).map_err(|_| {
        UserError::message(format!(
            "the release's tag {:?} is not a version",
            json.tag_name
        ))
    })?;
    let asset = |name: &str| json.assets.iter().find(|asset| asset.name == name);
    let installer = installer_name(&version.to_string())
        .as_deref()
        .and_then(asset)
        .map(|asset| Asset {
            name: asset.name.clone(),
            url: asset.browser_download_url.clone(),
        });
    let checksums = asset(CHECKSUMS).map(|asset| asset.browser_download_url.clone());
    Ok(Release {
        version,
        page: json.html_url,
        installer,
        checksums,
    })
}

/// This platform's installer as a release names it: the disk image for this
/// Mac's architecture, the Windows setup program, the Debian package on a
/// Debian-based Linux. Other systems get none and are pointed at the page.
fn installer_name(version: &str) -> Option<String> {
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Some(format!("Egrio_{version}_aarch64.dmg"))
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        Some(format!("Egrio_{version}_x64.dmg"))
    } else if cfg!(all(windows, target_arch = "x86_64")) {
        Some(format!("Egrio_{version}_x64-setup.exe"))
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) && debian_like() {
        Some(format!("egrio_{version}_amd64.deb"))
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) && debian_like() {
        Some(format!("egrio_{version}_arm64.deb"))
    } else {
        None
    }
}

/// Whether os-release(5) names Debian or a system based on it.
fn debian_like() -> bool {
    std::fs::read_to_string("/etc/os-release").is_ok_and(|release| {
        release.lines().any(|line| {
            line.split_once('=').is_some_and(|(key, value)| {
                (key == "ID" || key == "ID_LIKE")
                    && value
                        .trim_matches('"')
                        .split_whitespace()
                        .any(|id| id == "debian" || id == "ubuntu")
            })
        })
    })
}

/// Downloads the release's installer for this platform into the data
/// directory, checks it against the release's SHA-256 list, and returns
/// where it is. Only the newest download stays.
pub async fn download_installer(release: &Release) -> Result<PathBuf, UserError> {
    let installer = release
        .installer
        .as_ref()
        .ok_or_else(|| UserError::message("this release has no installer for this system"))?;
    let checksums = release
        .checksums
        .as_ref()
        .ok_or_else(|| UserError::message("this release lists no SHA-256 checksums"))?;
    let downloader = downloader()?;
    let list = checksum_list(&downloader, checksums).await?;
    let expected = expected_sha256(&list, &installer.name)
        .ok_or_else(|| UserError::message(format!("{CHECKSUMS} lists no {}", installer.name)))?;
    let directory = crate::app_paths::app_data_dir()
        .map_err(|_| UserError::NoDataDir)?
        .join("updates");
    save_installer(&downloader, installer, &expected, &directory).await
}

/// The release's `SHA256SUMS`.
async fn checksum_list(downloader: &Downloader, url: &str) -> Result<String, UserError> {
    #[cfg(debug_assertions)]
    if let Some(path) = url.strip_prefix("file://") {
        return std::fs::read_to_string(path)
            .map_err(|error| UserError::path_io(Path::new(path), error));
    }
    let bounds = Bounds {
        size: MAX_CHECKSUMS_BYTES,
        ..Bounds::DOCUMENT
    };
    downloader.text(url, bounds).await
}

/// Empties `directory` and writes the installer into it as it arrives. The
/// file gets the installer's name once it has the SHA-256 `expected`, so
/// nothing unchecked is there under a name the system would open.
async fn save_installer(
    downloader: &Downloader,
    installer: &Asset,
    expected: &str,
    directory: &Path,
) -> Result<PathBuf, UserError> {
    let failed = |path: &Path, error: std::io::Error| UserError::path_io(path, error);
    match tokio::fs::remove_dir_all(directory).await {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(failed(directory, error))
        }
        _ => {}
    }
    tokio::fs::create_dir_all(directory)
        .await
        .map_err(|error| failed(directory, error))?;
    let partial = directory.join(format!("{}.download", installer.name));
    let checked = async {
        save(downloader, &installer.url, &partial).await?;
        let written = partial.clone();
        let sha256 = crate::async_runtime::spawn_blocking(move || sha256_of(&written))
            .await
            .map_err(|error| UserError::message(format!("{}: {error}", installer.name)))?
            .map_err(|error| failed(&partial, error))?;
        if sha256 != expected {
            return Err(UserError::Sha256Mismatch(installer.name.clone()));
        }
        let path = directory.join(&installer.name);
        tokio::fs::rename(&partial, &path)
            .await
            .map_err(|error| failed(&path, error))?;
        Ok(path)
    }
    .await;
    if checked.is_err() {
        let _ = tokio::fs::remove_file(&partial).await;
    }
    checked
}

/// Writes what `url` has into the file at `path`, piece by piece: an
/// installer is tens of megabytes, which nothing here needs in memory.
async fn save(downloader: &Downloader, url: &str, path: &Path) -> Result<(), UserError> {
    #[cfg(debug_assertions)]
    if let Some(local) = url.strip_prefix("file://") {
        return tokio::fs::copy(local, path)
            .await
            .map(drop)
            .map_err(|error| UserError::path_io(Path::new(local), error));
    }
    let mut download = downloader
        .open(url, Bounds::file(MAX_INSTALLER_BYTES))
        .await?
        .success()?;
    let failed = |error: std::io::Error| UserError::path_io(path, error);
    let mut file = tokio::fs::File::create(path).await.map_err(failed)?;
    while let Some(piece) = download.chunk().await? {
        file.write_all(&piece).await.map_err(failed)?;
    }
    // A write returns before its bytes are in the file.
    file.flush().await.map_err(failed)
}

/// The SHA-256 of the file at `path`, in hex.
fn sha256_of(path: &Path) -> std::io::Result<String> {
    let mut hasher = Sha256::new();
    std::io::copy(&mut std::fs::File::open(path)?, &mut hasher)?;
    Ok(hex(&hasher.finalize()))
}

/// The SHA-256 a `sha256sum`-style list gives `name`.
fn expected_sha256(list: &str, name: &str) -> Option<String> {
    list.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        let hash = fields.next()?;
        let file = fields.next()?.trim_start_matches('*');
        (file == name && hash.len() == 64).then(|| hash.to_ascii_lowercase())
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_release_succeeds_its_prerelease_and_ignores_build_metadata() {
        let stable = release_tagged("v0.2.0").unwrap().version;
        assert!(stable
            .cmp_precedence(&Version::parse("0.2.0-beta.1").unwrap())
            .is_gt());
        assert!(stable
            .cmp_precedence(&Version::parse("0.2.0+local").unwrap())
            .is_eq());
    }

    fn release_tagged(tag: &str) -> Result<Release, String> {
        parse(&format!(
            r#"{{"tag_name":{},"html_url":"https://github.com/xinvexo/egrio/releases/latest"}}"#,
            serde_json::Value::from(tag)
        ))
        .map_err(|e| e.to_string())
    }

    /// The tag becomes part of the installer's file name in the data
    /// directory, so a release whose tag is not a version is no release.
    #[test]
    fn a_release_is_tagged_with_a_version() {
        assert_eq!(
            release_tagged("v1.2.3").unwrap().version.to_string(),
            "1.2.3"
        );
        assert_eq!(
            release_tagged("v1.2.3-beta.1+build-5")
                .unwrap()
                .version
                .to_string(),
            "1.2.3-beta.1+build-5"
        );
        for tag in [
            "nightly",
            "v1.2",
            "v1.2.3-../../evil",
            "v1.2.3-..\\evil",
            "v1.2.3+a b",
            "v1.2.3/4",
        ] {
            let error = release_tagged(tag).expect_err(tag);
            assert!(error.contains("is not a version"), "{tag}: {error}");
        }
    }

    /// The update's downloader refuses plain HTTP before it connects
    /// anywhere.
    #[tokio::test]
    async fn an_update_is_not_fetched_over_plain_http() {
        let error = checksum_list(&downloader().unwrap(), "http://example.com/SHA256SUMS")
            .await
            .expect_err("plain HTTP");
        assert!(
            error.to_string().contains("only https is allowed"),
            "{error}"
        );
    }

    fn names(directory: &Path) -> Vec<String> {
        std::fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    #[tokio::test]
    async fn an_installer_has_its_name_once_its_sha256_matches() {
        use crate::remote_fetch::testing::{response, serve};
        let directory =
            std::env::temp_dir().join(format!("egrio-updates-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("Egrio_1.2.2_x64.dmg"), b"the last one").unwrap();
        let body: Vec<u8> = (0..300_000u32).map(|byte| byte as u8).collect();
        let (downloader, origin, _) =
            serve(vec![response("200 OK", &body), response("200 OK", &body)]).await;
        let installer = Asset {
            name: "Egrio_1.2.3_x64.dmg".into(),
            url: format!("{origin}/Egrio_1.2.3_x64.dmg"),
        };

        let expected = hex(&Sha256::digest(&body));
        let path = save_installer(&downloader, &installer, &expected, &directory)
            .await
            .unwrap();
        assert_eq!(path, directory.join("Egrio_1.2.3_x64.dmg"));
        assert_eq!(std::fs::read(&path).unwrap(), body);
        assert_eq!(
            names(&directory),
            ["Egrio_1.2.3_x64.dmg"],
            "only the newest download stays"
        );

        let error = save_installer(&downloader, &installer, &"0".repeat(64), &directory)
            .await
            .unwrap_err();
        assert_eq!(
            error,
            UserError::Sha256Mismatch("Egrio_1.2.3_x64.dmg".into())
        );
        assert!(
            names(&directory).is_empty(),
            "what did not match is not kept, nor what was there before"
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_release_names_this_platforms_installer_and_its_checksums() {
        let installer = installer_name("1.2.3");
        let assets: Vec<String> = [
            "Egrio_1.2.3_aarch64.dmg",
            "Egrio_1.2.3_x64.dmg",
            "Egrio_1.2.3_x64-setup.exe",
            "egrio_1.2.3_amd64.deb",
            "egrio_1.2.3_arm64.deb",
            "SHA256SUMS",
        ]
        .iter()
        .map(|name| {
            format!(r#"{{"name":"{name}","browser_download_url":"https://example.com/{name}"}}"#)
        })
        .collect();
        let body = format!(
            r#"{{"tag_name":"v1.2.3","html_url":"https://github.com/xinvexo/egrio/releases/tag/v1.2.3","assets":[{}]}}"#,
            assets.join(",")
        );
        let release = parse(&body).unwrap();
        assert_eq!(release.version.to_string(), "1.2.3");
        assert_eq!(
            release.installer.as_ref().map(|asset| asset.name.clone()),
            installer
        );
        assert_eq!(
            release.checksums.as_deref(),
            Some("https://example.com/SHA256SUMS")
        );
    }

    #[test]
    fn the_checksum_list_gives_each_file_its_hash() {
        let hash = "a".repeat(64);
        let list = format!(
            "{hash}  Egrio_1.2.3_x64.dmg\n{}  *egrio_1.2.3_amd64.deb\n",
            "B".repeat(64)
        );
        assert_eq!(expected_sha256(&list, "Egrio_1.2.3_x64.dmg"), Some(hash));
        assert_eq!(
            expected_sha256(&list, "egrio_1.2.3_amd64.deb"),
            Some("b".repeat(64))
        );
        assert_eq!(expected_sha256(&list, "missing"), None);
    }
}
