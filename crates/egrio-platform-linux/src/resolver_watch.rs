//! Notices when systemd-resolved's resolvers change. resolved rewrites its
//! uplink `resolv.conf` whenever a link's DNS servers change -- a new network,
//! a lost one, or a DHCP update -- so an inotify watch on its runtime directory
//! is the change signal, with no polling and no D-Bus client. If
//! `/run/systemd/resolve` has not been created yet at startup, an ancestor
//! directory (`/run/systemd` or `/run`) is watched first and promoted to the
//! target directory as soon as it appears.

const RESOLVED_RUNTIME_DIR: &str = "/run/systemd/resolve";

/// Runs `on_change` on a background thread after each change in resolved's
/// runtime directory, until dropped.
#[derive(Debug)]
pub(crate) struct ResolverWatch {
    #[cfg(target_os = "linux")]
    _watch: crate::poll_watch::PollWatch,
}

impl ResolverWatch {
    #[cfg(target_os = "linux")]
    pub(crate) fn start(on_change: impl Fn() + Send + 'static) -> Result<Self, String> {
        Self::watch(std::path::Path::new(RESOLVED_RUNTIME_DIR), on_change)
    }

    #[cfg(target_os = "linux")]
    fn watch(
        directory: &std::path::Path,
        on_change: impl Fn() + Send + 'static,
    ) -> Result<Self, String> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        let raw = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        if raw < 0 {
            return Err(format!(
                "inotify_init1: {}",
                std::io::Error::last_os_error()
            ));
        }
        let inotify = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut tracker = TargetWatchTracker::new(&inotify, directory)?;
        let mut buffer = [0u8; 4096];
        let watch = crate::poll_watch::PollWatch::start(
            "egrio-resolver-watch",
            inotify,
            move |inotify| {
                while unsafe {
                    libc::read(
                        inotify.as_raw_fd(),
                        buffer.as_mut_ptr().cast(),
                        buffer.len(),
                    )
                } > 0
                {}
                tracker.advance(inotify);
            },
            on_change,
        )
        .map_err(|error| format!("start the resolver watch: {error}"))?;
        Ok(Self { _watch: watch })
    }

    #[cfg(not(target_os = "linux"))]
    pub(crate) fn start(_on_change: impl Fn() + Send + 'static) -> Result<Self, String> {
        Err(format!("{RESOLVED_RUNTIME_DIR} exists only on Linux"))
    }
}

#[cfg(target_os = "linux")]
struct TargetWatchTracker {
    target: std::path::PathBuf,
    watched_path: std::path::PathBuf,
    wd: libc::c_int,
}

#[cfg(target_os = "linux")]
impl TargetWatchTracker {
    const TARGET_MASK: u32 = libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO | libc::IN_CREATE;
    const ANCESTOR_MASK: u32 = libc::IN_CREATE | libc::IN_MOVED_TO;

    fn new(inotify: &std::os::fd::OwnedFd, target: &std::path::Path) -> Result<Self, String> {
        let mut current = target;
        loop {
            let mask = if current == target {
                Self::TARGET_MASK
            } else {
                Self::ANCESTOR_MASK
            };
            match add_inotify_watch(inotify, current, mask) {
                Ok(wd) => {
                    let mut tracker = Self {
                        target: target.to_path_buf(),
                        watched_path: current.to_path_buf(),
                        wd,
                    };
                    // Close the race window if a child directory appeared
                    // right before the ancestor watch was armed.
                    tracker.advance(inotify);
                    return Ok(tracker);
                }
                Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {
                    if let Some(parent) = current
                        .parent()
                        .filter(|parent| !parent.as_os_str().is_empty())
                    {
                        current = parent;
                        continue;
                    }
                    return Err(format!("watch {}: {error}", target.display()));
                }
                Err(error) => return Err(format!("watch {}: {error}", current.display())),
            }
        }
    }

    fn advance(&mut self, inotify: &std::os::fd::OwnedFd) {
        use std::os::fd::AsRawFd;

        while self.watched_path != self.target {
            // Find the deepest now-existing path along `watched_path..=target`.
            let mut candidate = self.target.as_path();
            while candidate != self.watched_path && !candidate.exists() {
                let Some(parent) = candidate.parent() else {
                    return;
                };
                candidate = parent;
            }
            if candidate == self.watched_path {
                return;
            }
            let mask = if candidate == self.target {
                Self::TARGET_MASK
            } else {
                Self::ANCESTOR_MASK
            };
            let Ok(new_wd) = add_inotify_watch(inotify, candidate, mask) else {
                return;
            };
            if new_wd != self.wd {
                unsafe {
                    libc::inotify_rm_watch(inotify.as_raw_fd(), self.wd);
                }
            }
            self.wd = new_wd;
            self.watched_path = candidate.to_path_buf();
        }
    }
}

#[cfg(target_os = "linux")]
fn add_inotify_watch(
    inotify: &std::os::fd::OwnedFd,
    path: &std::path::Path,
    mask: u32,
) -> std::io::Result<libc::c_int> {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;

    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
    let wd = unsafe { libc::inotify_add_watch(inotify.as_raw_fd(), c_path.as_ptr(), mask) };
    if wd < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(wd)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_change_runs_the_callback_and_a_drop_ends_the_thread() {
        let directory =
            std::env::temp_dir().join(format!("egrio-resolver-watch-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let (changed, changes) = mpsc::channel();
        let watch = ResolverWatch::watch(&directory, move || {
            let _ = changed.send(());
        })
        .unwrap();
        std::fs::write(directory.join("resolv.conf"), "nameserver 192.0.2.1\n").unwrap();
        changes
            .recv_timeout(Duration::from_secs(5))
            .expect("the change is noticed");
        drop(watch);
        // The thread drops the callback, and the sender with it, as it ends.
        assert_eq!(
            changes.recv_timeout(Duration::from_secs(2)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn watches_ancestor_until_runtime_directory_is_created() {
        let root =
            std::env::temp_dir().join(format!("egrio-resolver-watch-late-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let target = root.join("systemd").join("resolve");
        let (changed, changes) = mpsc::channel();
        let watch = ResolverWatch::watch(&target, move || {
            let _ = changed.send(());
        })
        .expect("ancestor watch starts before target exists");

        std::fs::create_dir_all(&target).unwrap();
        changes
            .recv_timeout(Duration::from_secs(5))
            .expect("creation of target directory triggers watch promotion");
        while changes.try_recv().is_ok() {}

        std::fs::write(target.join("resolv.conf"), "nameserver 192.0.2.53\n").unwrap();
        changes
            .recv_timeout(Duration::from_secs(5))
            .expect("subsequent file change inside promoted target directory is noticed");

        drop(watch);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
