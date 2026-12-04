//! Event-driven file-descriptor watcher shared by [`crate::network_watch`] and
//! [`crate::resolver_watch`]: blocks on `poll(2)` alongside an `eventfd(2)`
//! stop signal, coalesces 100 ms event bursts without delaying `Drop`, drains
//! the watched descriptor, and runs `on_change`.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const DEBOUNCE_WINDOW: Duration = Duration::from_millis(100);

#[derive(Debug)]
pub(crate) struct PollWatch {
    stopped: Arc<AtomicBool>,
    stop: Arc<OwnedFd>,
    thread: Option<JoinHandle<()>>,
}

impl PollWatch {
    pub(crate) fn start(
        thread_name: &str,
        watched: OwnedFd,
        mut drain: impl FnMut(&OwnedFd) + Send + 'static,
        on_change: impl Fn() + Send + 'static,
    ) -> Result<Self, String> {
        let raw = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if raw < 0 {
            return Err(format!("eventfd: {}", std::io::Error::last_os_error()));
        }
        let stop = Arc::new(unsafe { OwnedFd::from_raw_fd(raw) });
        let stopped = Arc::new(AtomicBool::new(false));
        let (thread_stop, thread_stopped) = (Arc::clone(&stop), Arc::clone(&stopped));
        let thread = thread::Builder::new()
            .name(thread_name.into())
            .spawn(move || loop {
                let mut ready = [
                    libc::pollfd {
                        fd: watched.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: thread_stop.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                if unsafe { libc::poll(ready.as_mut_ptr(), 2, -1) } < 0 {
                    if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if ready[1].revents != 0 || thread_stopped.load(Ordering::Acquire) {
                    break;
                }
                if ready[0].revents == 0 {
                    continue;
                }
                if wait_debounce_or_stop(&thread_stop, &thread_stopped) {
                    break;
                }
                drain(&watched);
                if thread_stopped.load(Ordering::Acquire) {
                    break;
                }
                on_change();
            })
            .map_err(|error| error.to_string())?;
        Ok(Self {
            stopped,
            stop,
            thread: Some(thread),
        })
    }
}

/// Waits for [`DEBOUNCE_WINDOW`] so bursts settle, returning `true` early when
/// `stop` becomes readable or `stopped` is set.
fn wait_debounce_or_stop(stop: &OwnedFd, stopped: &AtomicBool) -> bool {
    let deadline = Instant::now() + DEBOUNCE_WINDOW;
    while !stopped.load(Ordering::Acquire) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return false;
        }
        let mut stop_poll = libc::pollfd {
            fd: stop.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let waited = unsafe {
            libc::poll(
                &mut stop_poll,
                1,
                remaining.as_millis().min(100) as libc::c_int,
            )
        };
        if waited > 0 {
            return true;
        }
        if waited < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return true;
        }
    }
    true
}

impl Drop for PollWatch {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        let one = 1u64.to_ne_bytes();
        unsafe {
            let _ = libc::write(self.stop.as_raw_fd(), one.as_ptr().cast(), one.len());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
