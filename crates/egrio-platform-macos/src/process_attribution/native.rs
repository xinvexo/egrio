//! macOS flow-ownership snapshot boundary. Two sources answer the same
//! queries: libproc socket descriptors name the process that holds a flow's
//! socket, and the kernel's network statistics name the process a flow works
//! for when that is not a descriptor's holder. SDK structures and the private
//! statistics decoder stay in C; Rust receives only owned bridge records.
//! Sources are recorded beside native/{socket_scan,statistics_scan}.c.
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use egrio_core::{FlowKey, FlowProtocol};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Source {
    /// BSD socket descriptors of same-UID processes.
    Sockets,
    /// The kernel's network statistics: Network.framework userland flows,
    /// which have no BSD descriptor, and the delegates of sockets that their
    /// holders opened for another process.
    Statistics,
}

/// One observed owner of a flow tuple.
#[derive(Clone, Debug)]
pub(crate) struct FlowCandidate {
    /// The process to publish: the descriptor holder or userland-flow owner,
    /// or the delegate that the kernel recorded for it.
    pub pid: u32,
    /// The process that holds the descriptor or userland flow.
    pub owner_pid: u32,
    pub userland: bool,
    pub start_sec: u64,
    pub start_usec: u64,
    #[cfg_attr(not(test), allow(dead_code))] // Native descriptor recheck diagnostics.
    pub fd: u32,
    pub socket_id: u64,
    pub socket_generation: u64,
    pub protocol: FlowProtocol,
    pub local_endpoint: SocketAddr,
    pub remote_endpoint: Option<SocketAddr>,
    pub executable: PathBuf,
    pub reuse_port: bool,
    pub reuse_addr: bool,
    pub shared: bool,
    /// An unconnected wildcard IPv6 socket with both INI family flags.
    pub dual_stack: bool,
    /// A socket candidate on this `(protocol, local_port)` vanished or failed
    /// re-verification mid-scan, or works for a process that could not be
    /// verified; isolates that port without invalidating other verified ports
    /// or userland flows in the same batch.
    pub tainted: bool,
}

/// A BSD socket that its holder opened for another process, as the kernel's
/// statistics record it. The endpoints are the socket's, which the holder's
/// descriptor reports as well.
#[derive(Clone, Debug)]
pub(crate) struct Delegation {
    pub protocol: FlowProtocol,
    pub local_endpoint: SocketAddr,
    pub remote_endpoint: Option<SocketAddr>,
    /// `None` when the process could not be verified: the socket's flows stay
    /// unknown rather than name the holder.
    pub delegate: Option<Delegate>,
}

/// The process a delegated socket works for.
#[derive(Clone, Debug)]
pub(crate) struct Delegate {
    pub pid: u32,
    pub start_sec: u64,
    pub start_usec: u64,
    pub executable: PathBuf,
}

/// One source's bounded observation. Its candidates may be used only when it
/// is complete.
#[derive(Clone, Debug, Default)]
pub(crate) struct ScanReport {
    pub candidates: Vec<FlowCandidate>,
    /// Only the statistics record them.
    pub delegations: Vec<Delegation>,
    /// Complete only within the current effective-UID scope, never all users.
    pub complete: bool,
    /// At least one same-UID protected process refused descriptor listing
    /// (`EPERM`/`EACCES`), so unconnected UDP cannot assume uniqueness.
    pub partial_visibility: bool,
    pub elapsed: Duration,
    pub pids_scanned: u32,
    pub fds_scanned: u32,
    pub statistics_rows: u32,
    pub permission_denied: u32,
    pub raced: u32,
    pub syscall_errors: u32,
    pub limited: bool,
    pub timed_out: bool,
    pub cancelled: bool,
    pub unsupported: bool,
}

#[cfg(target_os = "macos")]
mod ffi;
#[cfg(target_os = "macos")]
#[path = "native_scan.rs"]
mod implementation;

pub(super) fn scan(
    source: Source,
    requests: &[FlowKey],
    budget: Duration,
    cancelled: &AtomicBool,
) -> ScanReport {
    #[cfg(target_os = "macos")]
    {
        implementation::scan(source, requests, budget, cancelled)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (source, requests, budget, cancelled);
        ScanReport {
            unsupported: true,
            ..Default::default()
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
#[path = "native_tests.rs"]
mod tests;

#[cfg(all(test, target_os = "macos"))]
#[path = "statistics_tests.rs"]
mod statistics_tests;
