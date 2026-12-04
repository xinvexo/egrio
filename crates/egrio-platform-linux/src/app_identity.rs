//! Display-only executable-path enrichment on Linux: resolves attributed
//! executables into application display names and PNG icons from freedesktop
//! `.desktop` entries and XDG icon themes for the connections UI. Never feeds
//! routing or telemetry; unresolved queries echo their identifier back so the
//! UI keeps its neutral glyph and executable-name fallback.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use egrio_platform::{ProcessDisplayIdentity, ProcessDisplayQuery, ProcessIdentityCache};

const BATCH_LIMIT: usize = 128;
const MAX_DESKTOP_FILES: usize = 2_048;
const MAX_DESKTOP_FILE_BYTES: u64 = 64 * 1024;
const ICON_PNG_LIMIT: u64 = 256 * 1024;
const MAX_ICON_EDGE: u32 = 512;
const ICON_CACHE_LIMIT: usize = 256;
const INDEX_TTL: Duration = Duration::from_secs(60);

const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n'];

/// Generic runtime or shell interpreters whose `.desktop` entries (if any)
/// must never label an unrelated script or CLI tool by basename alone.
const GENERIC_LAUNCHERS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "fish", "env", "python", "python2", "python3", "node", "nodejs",
    "perl", "ruby", "java", "javaw", "dotnet", "mono", "wine", "wine64", "flatpak", "snap",
];

static CACHE: ProcessIdentityCache = ProcessIdentityCache::new();
static INDEX_CACHE: Mutex<Option<CachedIndex>> = Mutex::new(None);
static ICON_CACHE: Mutex<Option<HashMap<String, Option<Arc<[u8]>>>>> = Mutex::new(None);

struct CachedIndex {
    built_at: Instant,
    locale: String,
    index: Arc<DesktopIndex>,
}

#[derive(Clone, Debug)]
struct DesktopApp {
    name: String,
    icon: Option<String>,
    no_display: bool,
}

#[derive(Default)]
struct DesktopIndex {
    by_exact_path: HashMap<PathBuf, DesktopApp>,
    by_basename: HashMap<String, DesktopApp>,
    by_desktop_id: HashMap<String, DesktopApp>,
}

/// Resolves attributed Linux executable paths or application identifiers into
/// localized `.desktop` display names and PNG icons.
pub fn resolve_app_display_identities(
    requests: &[ProcessDisplayQuery],
) -> Result<Vec<ProcessDisplayIdentity>, String> {
    if requests.len() > BATCH_LIMIT {
        return Err("identity request exceeds the 128-query batch limit".into());
    }
    let locale = current_locale();
    let index = cached_desktop_index(&locale);
    let icon_roots = default_icon_roots();
    Ok(requests
        .iter()
        .map(|query| CACHE.get_or_resolve(query, |q| resolve_one(q, &index, &icon_roots)))
        .collect())
}

fn cached_desktop_index(locale: &str) -> Arc<DesktopIndex> {
    let now = Instant::now();
    {
        let guard = INDEX_CACHE.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(cached) = guard.as_ref() {
            if cached.locale == locale && now.saturating_duration_since(cached.built_at) < INDEX_TTL
            {
                return Arc::clone(&cached.index);
            }
        }
    }
    let app_dirs = default_application_dirs();
    let built = Arc::new(DesktopIndex::scan(&app_dirs, locale));
    let mut guard = INDEX_CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    *guard = Some(CachedIndex {
        built_at: now,
        locale: locale.to_owned(),
        index: Arc::clone(&built),
    });
    built
}

fn resolve_one(
    query: &ProcessDisplayQuery,
    index: &DesktopIndex,
    icon_roots: &[PathBuf],
) -> ProcessDisplayIdentity {
    if query.identifier.is_empty() {
        return ProcessDisplayIdentity::unresolved(query.identifier.clone());
    }
    let matched = match &query.path {
        Some(raw_path) => {
            if !raw_path.starts_with('/') || raw_path.contains('\0') || raw_path.len() > 4096 {
                return ProcessDisplayIdentity::unresolved(query.identifier.clone());
            }
            let path = Path::new(raw_path);
            let canonical = std::fs::canonicalize(path).ok();
            // A supplied path that does not exist on disk and is not an exact
            // desktop entry command stays unresolved so stale paths do not
            // masquerade as another installed binary of the same basename.
            if let Some(exact) = index.by_exact_path.get(path).or_else(|| {
                canonical
                    .as_deref()
                    .and_then(|canon| index.by_exact_path.get(canon))
            }) {
                Some(exact)
            } else if path.is_file() || canonical.as_deref().is_some_and(Path::is_file) {
                let basename = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or_default();
                if is_generic_launcher(basename) {
                    None
                } else {
                    index.by_basename.get(basename)
                }
            } else {
                None
            }
        }
        None => {
            let id = query.identifier.trim();
            if is_generic_launcher(id) {
                None
            } else {
                index
                    .by_desktop_id
                    .get(&id.to_ascii_lowercase())
                    .or_else(|| index.by_basename.get(id))
            }
        }
    };

    let Some(app) = matched else {
        return ProcessDisplayIdentity::unresolved(query.identifier.clone());
    };
    let icon_png = app
        .icon
        .as_deref()
        .and_then(|icon| cached_icon_png(icon, icon_roots));
    ProcessDisplayIdentity {
        identifier: query.identifier.clone(),
        display_name: Some(app.name.clone()),
        icon_png,
    }
}

fn is_generic_launcher(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    GENERIC_LAUNCHERS.iter().any(|&item| item == lower)
        || lower.starts_with("python3.")
        || lower.starts_with("python2.")
}

fn cached_icon_png(icon: &str, icon_roots: &[PathBuf]) -> Option<Arc<[u8]>> {
    // Key by icon spec + first root so unit tests with isolated roots never
    // collide with host icon lookups.
    let cache_key = match icon_roots.first() {
        Some(first) => format!("{}::{}", first.display(), icon),
        None => icon.to_owned(),
    };
    {
        let guard = ICON_CACHE.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(found) = guard.as_ref().and_then(|map| map.get(&cache_key)) {
            return found.clone();
        }
    }
    let loaded = load_icon_png(icon, icon_roots);
    let mut guard = ICON_CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    let map = guard.get_or_insert_with(HashMap::new);
    if map.len() >= ICON_CACHE_LIMIT {
        map.clear();
    }
    map.insert(cache_key, loaded.clone());
    loaded
}

fn load_icon_png(icon: &str, icon_roots: &[PathBuf]) -> Option<Arc<[u8]>> {
    if icon.is_empty() || icon.contains('\0') {
        return None;
    }
    let as_path = Path::new(icon);
    if as_path.is_absolute() {
        return read_valid_png(as_path);
    }
    let stem = icon.strip_suffix(".png").unwrap_or(icon);
    if stem.contains('/') {
        return None;
    }

    const SIZES: &[&str] = &[
        "32x32", "48x48", "24x24", "64x64", "128x128", "256x256", "16x16",
    ];
    const THEMES: &[&str] = &["hicolor", "Yaru", "Adwaita", "Papirus", "breeze"];

    for root in icon_roots {
        for theme in THEMES {
            let theme_dir = root.join(theme);
            if !theme_dir.is_dir() {
                continue;
            }
            for size in SIZES {
                let candidate = theme_dir
                    .join(size)
                    .join("apps")
                    .join(format!("{stem}.png"));
                if let Some(bytes) = read_valid_png(&candidate) {
                    return Some(bytes);
                }
            }
            // Some packages install `<theme>/apps/<size>/<icon>.png`.
            for size in SIZES {
                let candidate = theme_dir
                    .join("apps")
                    .join(size)
                    .join(format!("{stem}.png"));
                if let Some(bytes) = read_valid_png(&candidate) {
                    return Some(bytes);
                }
            }
        }
        // `/usr/share/pixmaps/<stem>.png` or flat icon directory.
        let flat = root.join(format!("{stem}.png"));
        if let Some(bytes) = read_valid_png(&flat) {
            return Some(bytes);
        }
    }
    None
}

fn read_valid_png(path: &Path) -> Option<Arc<[u8]>> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() < 24 || meta.len() > ICON_PNG_LIMIT {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    if bytes.len() < 24 || bytes[..8] != PNG_SIGNATURE || &bytes[12..16] != b"IHDR" {
        return None;
    }
    let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    if width == 0 || height == 0 || width > MAX_ICON_EDGE || height > MAX_ICON_EDGE {
        return None;
    }
    Some(Arc::from(bytes))
}

impl DesktopIndex {
    fn scan(app_dirs: &[PathBuf], locale: &str) -> Self {
        let mut index = Self::default();
        let mut scanned = 0usize;
        for dir in app_dirs {
            if scanned >= MAX_DESKTOP_FILES {
                break;
            }
            index.scan_dir(dir, locale, 0, &mut scanned);
        }
        index
    }

    fn scan_dir(&mut self, dir: &Path, locale: &str, depth: usize, scanned: &mut usize) {
        if depth > 2 || *scanned >= MAX_DESKTOP_FILES {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut paths: Vec<PathBuf> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            if *scanned >= MAX_DESKTOP_FILES {
                break;
            }
            if path.is_dir() {
                self.scan_dir(&path, locale, depth + 1, scanned);
                continue;
            }
            if path.extension().and_then(|ext| ext.to_str()) != Some("desktop") {
                continue;
            }
            let Ok(meta) = std::fs::metadata(&path) else {
                continue;
            };
            if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_DESKTOP_FILE_BYTES {
                continue;
            }
            *scanned += 1;
            let Ok(contents) = std::fs::read_to_string(&path) else {
                continue;
            };
            if let Some(parsed) = parse_desktop_entry(&path, &contents, locale) {
                self.insert(parsed);
            }
        }
    }

    fn insert(&mut self, entry: ParsedDesktopEntry) {
        let app = DesktopApp {
            name: entry.name,
            icon: entry.icon,
            no_display: entry.no_display,
        };
        for exact in entry.exact_paths {
            Self::insert_preferred(&mut self.by_exact_path, exact, &app);
        }
        for base in entry.basenames {
            if !is_generic_launcher(&base) {
                Self::insert_preferred(&mut self.by_basename, base, &app);
            }
        }
        for id in entry.desktop_ids {
            Self::insert_preferred(&mut self.by_desktop_id, id, &app);
        }
    }

    fn insert_preferred<K: std::hash::Hash + Eq>(
        map: &mut HashMap<K, DesktopApp>,
        key: K,
        candidate: &DesktopApp,
    ) {
        match map.get(&key) {
            // Earlier XDG directories (`~/.local/share/applications` before
            // `/usr/share/applications`) win, except a visible entry replaces
            // a `NoDisplay=true` helper entry.
            Some(existing) if !existing.no_display || candidate.no_display => {}
            _ => {
                map.insert(key, candidate.clone());
            }
        }
    }
}

struct ParsedDesktopEntry {
    name: String,
    icon: Option<String>,
    no_display: bool,
    exact_paths: Vec<PathBuf>,
    basenames: Vec<String>,
    desktop_ids: Vec<String>,
}

fn parse_desktop_entry(path: &Path, contents: &str, locale: &str) -> Option<ParsedDesktopEntry> {
    let locale_variants = locale_keys(locale);
    let mut in_entry = false;
    let mut entry_type: Option<&str> = None;
    let mut hidden = false;
    let mut no_display = false;
    let mut default_name: Option<String> = None;
    let mut best_localized_name: Option<(usize, String)> = None;
    let mut icon: Option<String> = None;
    let mut exec: Option<String> = None;
    let mut try_exec: Option<String> = None;
    let mut wm_class: Option<String> = None;

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if in_entry {
                // Stop once `[Desktop Action ...]` or any subsequent group begins.
                break;
            }
            if line == "[Desktop Entry]" {
                in_entry = true;
            }
            continue;
        }
        if !in_entry {
            continue;
        }
        let Some((raw_key, raw_value)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        let value = raw_value.trim();
        if value.is_empty() {
            continue;
        }
        match key {
            "Type" => entry_type = Some(value),
            "Hidden" => hidden = value.eq_ignore_ascii_case("true"),
            "NoDisplay" => no_display = value.eq_ignore_ascii_case("true"),
            "Name" => default_name = Some(unescape_desktop_string(value)),
            "Icon" => icon = Some(unescape_desktop_string(value)),
            "Exec" => exec = Some(unescape_desktop_string(value)),
            "TryExec" => try_exec = Some(unescape_desktop_string(value)),
            "StartupWMClass" => wm_class = Some(unescape_desktop_string(value)),
            _ if key.starts_with("Name[") && key.ends_with(']') => {
                let tag = &key[5..key.len() - 1];
                if let Some(rank) = locale_variants
                    .iter()
                    .position(|candidate| candidate == tag)
                {
                    if best_localized_name
                        .as_ref()
                        .is_none_or(|(best_rank, _)| rank < *best_rank)
                    {
                        best_localized_name = Some((rank, unescape_desktop_string(value)));
                    }
                }
            }
            _ => {}
        }
    }

    if !in_entry || hidden || entry_type != Some("Application") {
        return None;
    }
    let name = best_localized_name
        .map(|(_, v)| v)
        .or(default_name)?
        .trim()
        .to_owned();
    if name.is_empty() {
        return None;
    }

    let mut exact_paths = Vec::new();
    let mut basenames = Vec::new();
    let mut record_program = |program: &str| {
        let p = Path::new(program);
        if p.is_absolute() {
            exact_paths.push(p.to_path_buf());
            if let Ok(canon) = std::fs::canonicalize(p) {
                if canon != p {
                    exact_paths.push(canon);
                }
            }
        }
        if let Some(base) = p.file_name().and_then(|s| s.to_str()) {
            let trimmed = base.trim();
            if !trimmed.is_empty() && !basenames.iter().any(|b| b == trimmed) {
                basenames.push(trimmed.to_owned());
            }
        }
    };

    if let Some(try_exec) = try_exec.as_deref() {
        record_program(try_exec);
    }
    if let Some(exec) = exec.as_deref() {
        if let Some(program) = extract_exec_program(exec) {
            record_program(&program);
        }
    }

    let mut desktop_ids = Vec::new();
    if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
        let lower = stem.to_ascii_lowercase();
        desktop_ids.push(lower.clone());
        if let Some((_, last)) = lower.rsplit_once('.') {
            if !last.is_empty() {
                desktop_ids.push(last.to_owned());
            }
        }
    }
    if let Some(wm) = wm_class {
        let lower = wm.trim().to_ascii_lowercase();
        if !lower.is_empty() {
            desktop_ids.push(lower);
        }
    }

    Some(ParsedDesktopEntry {
        name,
        icon,
        no_display,
        exact_paths,
        basenames,
        desktop_ids,
    })
}

fn unescape_desktop_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('s') => out.push(' '),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn split_exec_tokens(exec: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = exec.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '\\' if in_quotes => {
                if let Some(escaped) = chars.next() {
                    current.push(escaped);
                }
            }
            c if c.is_ascii_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn extract_exec_program(exec: &str) -> Option<String> {
    let tokens = split_exec_tokens(exec);
    let mut idx = 0;
    while idx < tokens.len() {
        let token = tokens[idx].as_str();
        let base = Path::new(token)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(token);
        if base == "env" {
            idx += 1;
            while idx < tokens.len()
                && (tokens[idx].starts_with('-') || is_env_assignment(&tokens[idx]))
            {
                idx += 1;
            }
            continue;
        }
        if is_env_assignment(token) {
            idx += 1;
            continue;
        }
        if base == "flatpak" && tokens.get(idx + 1).map(String::as_str) == Some("run") {
            let mut j = idx + 2;
            let mut command_override = None;
            let mut app_id = None;
            while j < tokens.len() {
                if let Some(cmd) = tokens[j].strip_prefix("--command=") {
                    command_override = Some(cmd.to_owned());
                } else if !tokens[j].starts_with('-') && app_id.is_none() {
                    app_id = Some(tokens[j].clone());
                }
                j += 1;
            }
            return command_override.or(app_id);
        }
        // Strip desktop field codes (`%u`, `%U`, `%f`, `%F`) if attached.
        if token.starts_with('%') {
            return None;
        }
        return Some(token.to_owned());
    }
    None
}

fn is_env_assignment(token: &str) -> bool {
    let Some((name, _)) = token.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && !name.contains('/')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn current_locale() -> String {
    for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() && trimmed != "C" && trimmed != "POSIX" {
                return trimmed.to_owned();
            }
        }
    }
    String::new()
}

fn locale_keys(locale: &str) -> Vec<String> {
    if locale.is_empty() {
        return Vec::new();
    }
    let without_encoding = locale.split('.').next().unwrap_or(locale);
    let mut keys = Vec::new();
    let push_unique = |list: &mut Vec<String>, item: &str| {
        if !item.is_empty() && !list.iter().any(|existing| existing == item) {
            list.push(item.to_owned());
        }
    };
    push_unique(&mut keys, without_encoding);
    let without_modifier = without_encoding
        .split('@')
        .next()
        .unwrap_or(without_encoding);
    push_unique(&mut keys, without_modifier);
    if let Some((lang, _)) = without_modifier.split_once('_') {
        push_unique(&mut keys, lang);
    }
    keys
}

fn xdg_data_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut push = |path: PathBuf| {
        if !roots.contains(&path) {
            roots.push(path);
        }
    };
    if let Some(data_home) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        push(PathBuf::from(data_home));
    } else if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        push(PathBuf::from(home).join(".local/share"));
    }
    let data_dirs = std::env::var_os("XDG_DATA_DIRS")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "/usr/local/share:/usr/share".into());
    for entry in std::env::split_paths(&data_dirs) {
        if !entry.as_os_str().is_empty() {
            push(entry);
        }
    }
    push(PathBuf::from("/var/lib/flatpak/exports/share"));
    push(PathBuf::from("/var/lib/snapd/desktop"));
    roots
}

fn default_application_dirs() -> Vec<PathBuf> {
    xdg_data_roots()
        .into_iter()
        .map(|root| root.join("applications"))
        .collect()
}

fn default_icon_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        roots.push(PathBuf::from(home).join(".icons"));
    }
    for data_root in xdg_data_roots() {
        roots.push(data_root.join("icons"));
    }
    roots.push(PathBuf::from("/usr/share/pixmaps"));
    roots
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal valid 1x1 RGBA PNG.
    const ONE_BY_ONE_PNG: &[u8] = &[
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f,
        0x15, 0xc4, 0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x00,
        0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49,
        0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
    ];

    fn temp_sandbox(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "egrio-linux-app-id-{tag}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn resolves_localized_desktop_entry_and_png_icon_while_ignoring_actions() {
        let root = temp_sandbox("localized");
        let apps = root.join("applications");
        let icons = root.join("icons");
        let bin = root.join("bin");
        std::fs::create_dir_all(&apps).unwrap();
        std::fs::create_dir_all(icons.join("hicolor/32x32/apps")).unwrap();
        std::fs::create_dir_all(&bin).unwrap();

        let firefox_bin = bin.join("firefox");
        std::fs::write(&firefox_bin, b"#!/bin/sh\n").unwrap();
        std::fs::write(icons.join("hicolor/32x32/apps/firefox.png"), ONE_BY_ONE_PNG).unwrap();
        std::fs::write(
            apps.join("org.mozilla.firefox.desktop"),
            "\
[Desktop Entry]
Type=Application
Name=Firefox Web Browser
Name[zh_CN]=火狐浏览器
Exec=env MOZ_ENABLE_WAYLAND=1 firefox %u
Icon=firefox

[Desktop Action new-private-window]
Name=New Private Window
Name[zh_CN]=新建隐私窗口
Exec=firefox --private-window
Icon=wrong-icon
",
        )
        .unwrap();

        let index = DesktopIndex::scan(&[apps], "zh_CN.UTF-8");
        let identity = resolve_one(
            &ProcessDisplayQuery {
                identifier: "firefox".into(),
                path: Some(firefox_bin.to_string_lossy().into_owned()),
            },
            &index,
            &[icons],
        );
        assert_eq!(identity.identifier, "firefox");
        assert_eq!(identity.display_name.as_deref(), Some("火狐浏览器"));
        assert_eq!(identity.icon_png.as_deref(), Some(ONE_BY_ONE_PNG));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn exact_paths_keep_equal_basenames_independent_and_reject_generic_interpreters() {
        let root = temp_sandbox("exact");
        let apps = root.join("applications");
        let icons = root.join("icons");
        let alpha_dir = root.join("opt/alpha");
        let beta_dir = root.join("opt/beta");
        let usr_bin = root.join("usr/bin");
        std::fs::create_dir_all(&apps).unwrap();
        std::fs::create_dir_all(&icons).unwrap();
        std::fs::create_dir_all(&alpha_dir).unwrap();
        std::fs::create_dir_all(&beta_dir).unwrap();
        std::fs::create_dir_all(&usr_bin).unwrap();

        let alpha_exe = alpha_dir.join("client");
        let beta_exe = beta_dir.join("client");
        let python_exe = usr_bin.join("python3");
        std::fs::write(&alpha_exe, b"bin").unwrap();
        std::fs::write(&beta_exe, b"bin").unwrap();
        std::fs::write(&python_exe, b"bin").unwrap();

        std::fs::write(
            apps.join("alpha.desktop"),
            format!(
                "[Desktop Entry]\nType=Application\nName=Alpha Client\nExec={} --gui\n",
                alpha_exe.display()
            ),
        )
        .unwrap();
        std::fs::write(
            apps.join("beta.desktop"),
            format!(
                "[Desktop Entry]\nType=Application\nName=Beta Suite\nExec={}\n",
                beta_exe.display()
            ),
        )
        .unwrap();
        std::fs::write(
            apps.join("python-tool.desktop"),
            "[Desktop Entry]\nType=Application\nName=Some Python GUI\nExec=python3 /usr/share/foo.py\n",
        )
        .unwrap();

        let index = DesktopIndex::scan(&[apps], "en_US.UTF-8");
        let icon_roots = [icons];

        let alpha = resolve_one(
            &ProcessDisplayQuery {
                identifier: "client".into(),
                path: Some(alpha_exe.to_string_lossy().into_owned()),
            },
            &index,
            &icon_roots,
        );
        let beta = resolve_one(
            &ProcessDisplayQuery {
                identifier: "client".into(),
                path: Some(beta_exe.to_string_lossy().into_owned()),
            },
            &index,
            &icon_roots,
        );
        let py = resolve_one(
            &ProcessDisplayQuery {
                identifier: "python3".into(),
                path: Some(python_exe.to_string_lossy().into_owned()),
            },
            &index,
            &icon_roots,
        );
        let missing = resolve_one(
            &ProcessDisplayQuery {
                identifier: "client".into(),
                path: Some(
                    root.join("nonexistent/client")
                        .to_string_lossy()
                        .into_owned(),
                ),
            },
            &index,
            &icon_roots,
        );

        assert_eq!(alpha.display_name.as_deref(), Some("Alpha Client"));
        assert_eq!(beta.display_name.as_deref(), Some("Beta Suite"));
        assert_eq!(py, ProcessDisplayIdentity::unresolved("python3".into()));
        assert_eq!(missing, ProcessDisplayIdentity::unresolved("client".into()));

        let _ = std::fs::remove_dir_all(&root);
    }
}
