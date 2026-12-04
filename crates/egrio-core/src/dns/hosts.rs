//! Names mapped to fixed addresses: the profile's `hosts`, then the system's
//! hosts file. Wherever the Core resolves a name itself, a mapped name has
//! its mapped addresses and no DNS server is asked for it; the apps' address
//! questions for it are answered from the mapping too (see `service.rs`).

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwap;

use super::config::{DnsHost, RuntimeDnsConfig};
use super::pattern::PatternTrie;
use super::resolver::{normalize_domain, normalize_domain_cow};

/// How long the system's hosts file goes unlooked-at after a look.
const SYSTEM_RECHECK: Duration = Duration::from_secs(5);
const SYSTEM_RECHECK_MS: u64 = SYSTEM_RECHECK.as_millis() as u64;
const UNCHECKED_MS: u64 = u64::MAX;

type Addresses = Arc<[IpAddr]>;

/// The profile's mappings, by the pattern that maps them, and whether the
/// system's hosts file maps the names they do not.
#[derive(Debug, Default)]
pub(crate) struct Hosts {
    mapped: PatternTrie<Addresses>,
    system: bool,
}

impl Hosts {
    pub(crate) fn new(config: &RuntimeDnsConfig) -> Self {
        let mut mapped = PatternTrie::default();
        // The first entry for a pattern is the one that counts.
        for DnsHost { pattern, addresses } in &config.hosts {
            mapped.insert(pattern, Arc::from(addresses.as_slice()));
        }
        Self {
            mapped,
            system: config.use_system_hosts,
        }
    }

    /// The addresses `name` maps to. The most specific of the profile's
    /// patterns wins (see [`PatternTrie`]);
    /// the system's hosts file, exact names only, maps what the profile does
    /// not.
    pub(crate) fn lookup(&self, name: &str) -> Option<Addresses> {
        let name = normalize_domain_cow(name);
        if name.is_empty() {
            return None;
        }
        self.mapped.get(&name).cloned().or_else(|| {
            self.system
                .then(|| SYSTEM_HOSTS.names().get(name.as_ref()).cloned())
                .flatten()
        })
    }
}

/// The system's hosts file, read again when it changed (hosts(5): an
/// address, then the names it has, `#` starting a comment).
static SYSTEM_HOSTS: LazyLock<Arc<SystemHostsFile>> =
    LazyLock::new(|| SystemHostsFile::new(system_hosts_path()));

/// Unix keeps the file at `/etc/hosts`; Windows at
/// `%SystemRoot%\System32\drivers\etc\hosts`. Unit tests read none.
fn system_hosts_path() -> Option<PathBuf> {
    if cfg!(test) {
        return None;
    }
    #[cfg(windows)]
    {
        std::env::var_os("SystemRoot")
            .map(|root| PathBuf::from(root).join(r"System32\drivers\etc\hosts"))
    }
    #[cfg(not(windows))]
    {
        Some(PathBuf::from("/etc/hosts"))
    }
}

#[derive(Debug, Default)]
struct HostsSnapshot {
    /// The file's modification time and length when it was read.
    stamp: Option<(SystemTime, u64)>,
    names: Arc<HashMap<String, Addresses>>,
}

#[derive(Debug)]
struct SystemHostsFile {
    path: Option<PathBuf>,
    epoch: Instant,
    checked_ms: AtomicU64,
    refreshing: AtomicBool,
    snapshot: ArcSwap<HostsSnapshot>,
}

impl SystemHostsFile {
    fn new(path: Option<PathBuf>) -> Arc<Self> {
        let epoch = Instant::now();
        let initial = path.as_deref().map(read_hosts_snapshot).unwrap_or_default();
        Arc::new(Self {
            path,
            epoch,
            checked_ms: AtomicU64::new(0),
            refreshing: AtomicBool::new(false),
            snapshot: ArcSwap::from_pointee(initial),
        })
    }

    fn now_ms(&self) -> u64 {
        (self.epoch.elapsed().as_millis() as u64).min(UNCHECKED_MS - 1)
    }

    #[cfg(test)]
    fn expire_recheck_for_test(&self) {
        self.checked_ms.store(UNCHECKED_MS, Ordering::Release);
    }

    /// The file's names, looking at it at most every [`SYSTEM_RECHECK`] and
    /// reading it again only when it changed; a missing or unreadable file
    /// maps nothing.
    ///
    /// Every capture queue's pump reaches this per DNS query it answers, so
    /// reads load the published [`ArcSwap`] snapshot lock-free while at most
    /// one caller claims a due recheck and runs `metadata` + `read` on the
    /// blocking pool off the async/pump thread.
    fn names(self: &Arc<Self>) -> Arc<HashMap<String, Addresses>> {
        let snapshot = self.snapshot.load_full();
        let Some(path) = &self.path else {
            return Arc::clone(&snapshot.names);
        };
        let now_ms = self.now_ms();
        let checked = self.checked_ms.load(Ordering::Acquire);
        let due = checked == UNCHECKED_MS || now_ms.saturating_sub(checked) >= SYSTEM_RECHECK_MS;
        if due
            && self
                .refreshing
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            self.checked_ms.store(now_ms, Ordering::Release);
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let this = Arc::clone(self);
                let path = path.clone();
                drop(handle.spawn_blocking(move || this.refresh_from_disk(&path)));
                return Arc::clone(&snapshot.names);
            }
            self.refresh_from_disk(path);
            return Arc::clone(&self.snapshot.load_full().names);
        }
        Arc::clone(&snapshot.names)
    }

    fn refresh_from_disk(&self, path: &Path) {
        struct ClearRefreshing<'a>(&'a AtomicBool);
        impl Drop for ClearRefreshing<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _guard = ClearRefreshing(&self.refreshing);
        let known = self.snapshot.load_full();
        let stamp = file_stamp(path);
        if stamp == known.stamp {
            return;
        }
        let next = match stamp {
            Some(meta_stamp) => match std::fs::read(path) {
                Ok(bytes) => HostsSnapshot {
                    stamp: Some(meta_stamp),
                    names: Arc::new(parse_hosts_file(&String::from_utf8_lossy(&bytes))),
                },
                Err(_) => HostsSnapshot::default(),
            },
            None => HostsSnapshot::default(),
        };
        self.snapshot.store(Arc::new(next));
    }
}

fn file_stamp(path: &Path) -> Option<(SystemTime, u64)> {
    std::fs::metadata(path).ok().map(|metadata| {
        (
            metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH),
            metadata.len(),
        )
    })
}

fn read_hosts_snapshot(path: &Path) -> HostsSnapshot {
    let Some(stamp) = file_stamp(path) else {
        return HostsSnapshot::default();
    };
    // Read as bytes: what is no UTF-8 in the file, a comment in the
    // system's code page for one, spoils its own line at most. Read as
    // text, one such byte anywhere lost every name the file maps.
    match std::fs::read(path) {
        Ok(bytes) => HostsSnapshot {
            stamp: Some(stamp),
            names: Arc::new(parse_hosts_file(&String::from_utf8_lossy(&bytes))),
        },
        Err(_) => HostsSnapshot::default(),
    }
}

/// Each name with the addresses its lines give, in the file's order. A line
/// whose first field is no address (a zoned IPv6 address among them) maps
/// nothing.
fn parse_hosts_file(text: &str) -> HashMap<String, Addresses> {
    let mut names: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for line in text.lines() {
        let line = line.split_once('#').map_or(line, |(content, _)| content);
        let mut fields = line.split_whitespace();
        let Some(address) = fields.next().and_then(|field| field.parse::<IpAddr>().ok()) else {
            continue;
        };
        let address = match address {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
            v4 => v4,
        };
        for name in fields {
            let name = normalize_domain(name);
            let addresses = names.entry(name).or_default();
            if !addresses.contains(&address) {
                addresses.push(address);
            }
        }
    }
    names
        .into_iter()
        .map(|(name, addresses)| (name, Arc::from(addresses)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn hosts(entries: &[(&str, &[&str])]) -> Hosts {
        Hosts::new(&RuntimeDnsConfig {
            hosts: entries
                .iter()
                .map(|(pattern, addresses)| DnsHost {
                    pattern: pattern.parse().unwrap(),
                    addresses: addresses.iter().map(|text| ip(text)).collect(),
                })
                .collect(),
            ..RuntimeDnsConfig::default()
        })
    }

    #[test]
    fn the_most_specific_pattern_maps_a_name() {
        let hosts = hosts(&[
            ("*", &["10.0.0.9"]),
            ("+.example.com", &["10.0.0.1"]),
            ("+.deep.example.com", &["10.0.0.2"]),
            ("*.example.com", &["10.0.0.3"]),
            ("www.example.com", &["10.0.0.4"]),
            ("ntp.*.example.com", &["10.0.0.5"]),
        ]);
        let first = |name: &str| hosts.lookup(name).map(|addresses| addresses[0]);
        assert_eq!(first("WWW.Example.com."), Some(ip("10.0.0.4")), "exact");
        assert_eq!(first("api.example.com"), Some(ip("10.0.0.3")), "one label");
        assert_eq!(
            first("example.com"),
            Some(ip("10.0.0.1")),
            "the suffix's own name"
        );
        assert_eq!(first("a.b.example.com"), Some(ip("10.0.0.1")), "suffix");
        assert_eq!(
            first("x.deep.example.com"),
            Some(ip("10.0.0.2")),
            "longest suffix"
        );
        assert_eq!(first("other.org"), Some(ip("10.0.0.9")), "any name");
        // A `+.` pattern's own name is as specific as an exact entry.
        assert_eq!(first("deep.example.com"), Some(ip("10.0.0.2")));
        assert_eq!(
            first("ntp.pool.example.com"),
            Some(ip("10.0.0.5")),
            "a `*` between labels"
        );
    }

    #[test]
    fn the_first_entry_for_a_pattern_counts_and_unmapped_names_have_none() {
        let hosts = hosts(&[
            ("nas.home", &["192.168.1.10", "fd00::10"]),
            ("nas.home", &["192.168.1.11"]),
        ]);
        assert_eq!(
            hosts.lookup("nas.home").as_deref(),
            Some([ip("192.168.1.10"), ip("fd00::10")].as_slice())
        );
        assert!(hosts.lookup("printer.home").is_none());
        assert!(hosts.lookup("").is_none());
    }

    #[test]
    fn a_hosts_file_maps_its_names_to_every_address_they_have() {
        let names = parse_hosts_file(
            "# comment\n\
             127.0.0.1\tlocalhost\n\
             185.199.108.133 raw.githubusercontent.com   # GitHub\n\
             185.199.109.133 RAW.githubusercontent.com. gist.githubusercontent.com\n\
             ::ffff:10.0.0.1 mapped.test\n\
             fe80::1%lo0 zoned.test\n\
             not-an-address broken.test\n",
        );
        assert_eq!(
            names["raw.githubusercontent.com"].as_ref(),
            &[ip("185.199.108.133"), ip("185.199.109.133")]
        );
        assert_eq!(
            names["gist.githubusercontent.com"].as_ref(),
            &[ip("185.199.109.133")]
        );
        assert_eq!(
            names["mapped.test"].as_ref(),
            &[ip("10.0.0.1")],
            "unmapped to IPv4"
        );
        assert!(!names.contains_key("zoned.test"));
        assert!(!names.contains_key("broken.test"));
    }

    #[test]
    fn the_system_file_is_read_again_once_it_changed() {
        let directory = std::env::temp_dir().join(format!("egrio-hosts-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("hosts");
        std::fs::write(&path, "10.0.0.1 one.test\n").unwrap();
        let file = SystemHostsFile::new(Some(path.clone()));
        assert!(file.names().contains_key("one.test"));
        std::fs::write(&path, "10.0.0.2 two.test longer\n").unwrap();
        // Not looked at again before the recheck interval.
        assert!(file.names().contains_key("one.test"));
        file.expire_recheck_for_test();
        let names = file.names();
        assert!(names.contains_key("two.test") && !names.contains_key("one.test"));
        std::fs::remove_file(&path).unwrap();
        file.expire_recheck_for_test();
        assert!(file.names().is_empty(), "a missing file maps nothing");
        let _ = std::fs::remove_dir(&directory);
    }

    #[tokio::test]
    async fn async_callers_refresh_the_hosts_file_on_the_blocking_pool() {
        let directory =
            std::env::temp_dir().join(format!("egrio-hosts-async-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("hosts");
        std::fs::write(&path, "10.0.0.1 initial.test\n").unwrap();
        let file = SystemHostsFile::new(Some(path.clone()));
        assert!(file.names().contains_key("initial.test"));
        std::fs::write(&path, "10.0.0.2 updated.test longer\n").unwrap();
        file.expire_recheck_for_test();
        let _ = file.names();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !file.names().contains_key("updated.test") {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("background spawn_blocking refresh publishes new snapshot");
        assert!(!file.names().contains_key("initial.test"));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&directory);
    }

    /// A comment in the system's code page, as editors on Windows wrote for
    /// years, is no UTF-8. It is a comment all the same: the lines around it
    /// map their names.
    #[test]
    fn a_comment_that_is_not_utf8_leaves_the_files_other_lines() {
        let directory =
            std::env::temp_dir().join(format!("egrio-hosts-ansi-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("hosts");
        // "# 本机" in GBK, then two entries, the second with such a comment
        // behind it.
        let mut bytes = b"# \xb1\xbe\xbb\xfa\r\n10.0.0.1 one.test\r\n".to_vec();
        bytes.extend_from_slice(b"10.0.0.2 two.test # \xb2\xe2\xca\xd4\r\n");
        std::fs::write(&path, bytes).unwrap();
        let names = SystemHostsFile::new(Some(path.clone())).names();
        assert_eq!(
            names.get("one.test").map(|ips| ips.to_vec()),
            Some(vec![ip("10.0.0.1")])
        );
        assert_eq!(
            names.get("two.test").map(|ips| ips.to_vec()),
            Some(vec![ip("10.0.0.2")])
        );
        assert_eq!(names.len(), 2);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&directory);
    }
}
