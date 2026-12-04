//! File-descriptor headroom for data-path and service processes.
//!
//! The Core's bounded session tables still imply real descriptor counts: the
//! UDP session table alone may hold up to 1024 sockets, plus TCP relays,
//! listeners, and IPC connections. macOS defaults the per-process soft
//! `RLIMIT_NOFILE` to 256 (SSH sessions, launchd daemons, and GUI apps alike),
//! so a loaded capture or service session would exhaust descriptors long before
//! any table cap is reached. Every long-running host entrypoint raises the soft
//! limit toward the hard limit at startup.
//!
//! This lives in `egrio-host`, not `egrio-core`: `setrlimit` mutates
//! process-level OS state, and the core crate owns only the proxy data plane.
//! Hosts that embed the core without this helper set their own descriptor
//! headroom.

/// Process descriptor limits observed before and after raising `RLIMIT_NOFILE`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FdLimitReport {
    /// Soft descriptor limit before attempting `setrlimit` (`0` on non-Unix or
    /// when `getrlimit` failed).
    pub previous_soft: u64,
    /// Soft descriptor limit in effect afterwards (`0` on non-Unix or when
    /// `getrlimit` failed).
    pub effective_soft: u64,
    /// Kernel hard descriptor limit (`RLIM_INFINITY` saturated to `u64::MAX`,
    /// `0` on non-Unix).
    pub hard: u64,
}

/// Raises the soft fd limit toward `desired_min` (at least 8192), clamped to
/// the hard limit, and returns the resulting [`FdLimitReport`]. Best-effort:
/// when the kernel refuses a high target (for instance macOS unprivileged
/// `OPEN_MAX`), steps down through 10 240 and 8192 before leaving the previous
/// limit in place.
#[cfg(unix)]
pub fn raise_fd_soft_limit_to(desired_min: u64) -> FdLimitReport {
    const MIN_TARGET: u64 = 8192;
    const MACOS_OPEN_MAX: u64 = 10_240;

    #[allow(clippy::unnecessary_cast)]
    let to_u64 = |value: libc::rlim_t| value as u64;
    let to_rlim = |value: u64| libc::rlim_t::try_from(value).unwrap_or(libc::rlim_t::MAX);

    let requested = to_rlim(desired_min.max(MIN_TARGET));

    // SAFETY: getrlimit/setrlimit with a properly initialized rlimit out
    // parameter; no memory is shared beyond the struct.
    unsafe {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
            return FdLimitReport::default();
        }
        let previous = limit.rlim_cur;
        let hard = limit.rlim_max;
        let desired = requested.min(hard);
        if previous >= desired {
            return FdLimitReport {
                previous_soft: to_u64(previous),
                effective_soft: to_u64(previous),
                hard: to_u64(hard),
            };
        }
        let fallbacks = [
            desired,
            to_rlim(MACOS_OPEN_MAX).min(hard),
            to_rlim(MIN_TARGET).min(hard),
        ];
        for candidate in fallbacks {
            if candidate <= previous {
                continue;
            }
            limit.rlim_cur = candidate;
            if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) == 0 {
                return FdLimitReport {
                    previous_soft: to_u64(previous),
                    effective_soft: to_u64(candidate),
                    hard: to_u64(hard),
                };
            }
        }
        FdLimitReport {
            previous_soft: to_u64(previous),
            effective_soft: to_u64(previous),
            hard: to_u64(hard),
        }
    }
}

/// Windows has no `RLIMIT_NOFILE` analogue that constrains sockets this way;
/// the call is a no-op there so hosts can call it unconditionally.
#[cfg(not(unix))]
pub fn raise_fd_soft_limit_to(_desired_min: u64) -> FdLimitReport {
    FdLimitReport::default()
}

/// Raises the soft fd limit toward the hard limit, bounded at 8192 (well past
/// every default table cap combined, and under macOS's `OPEN_MAX`). Returns
/// the resulting [`FdLimitReport`].
pub fn raise_fd_soft_limit() -> FdLimitReport {
    raise_fd_soft_limit_to(8192)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn soft_limit_covers_the_session_table_caps() {
        let report = raise_fd_soft_limit();
        // 1024 UDP session sockets + listeners/IPC/TCP headroom.
        assert!(
            report.effective_soft >= 2048,
            "soft fd limit {} leaves the UDP session table cap unusable",
            report.effective_soft
        );
        assert!(report.effective_soft >= report.previous_soft);
        assert!(report.hard >= report.effective_soft);
    }

    #[test]
    fn explicit_budget_clamps_within_hard_limit() {
        let report = raise_fd_soft_limit_to(16_384);
        assert!(report.effective_soft >= 2048);
        assert!(report.hard >= report.effective_soft);
    }
}
