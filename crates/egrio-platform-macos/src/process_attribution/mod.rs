//! macOS flow ownership, independent of TUN control and Core.
//! Observations describe current same-UID connections, not authenticated sender
//! identity. Ambiguous, shared or incomplete observations remain unknown.
mod native;

use egrio_core::{FlowKey, FlowProtocol, FlowScanner, ProcessInfo};
use native::{Delegation, FlowCandidate, ScanReport, Source};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::AtomicBool;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Core's attribution worker calls this with batches of raw capture tuples;
/// one poll of the kernel's network statistics and one bounded socket scan
/// answer the whole batch within one budget.
#[derive(Debug, Default)]
pub struct MacosFlowScanner {
    last_diagnostic: Mutex<Option<Instant>>,
}

impl FlowScanner for MacosFlowScanner {
    fn scan(
        &self,
        flows: &[FlowKey],
        budget: Duration,
        stop: &AtomicBool,
    ) -> Vec<Option<ProcessInfo>> {
        let started = Instant::now();
        let attribution = attribute(flows, |source, requests| {
            native::scan(
                source,
                requests,
                budget.saturating_sub(started.elapsed()),
                stop,
            )
        });
        if let Some((source, report)) = &attribution.incomplete {
            self.diagnose(*source, report);
        }
        attribution.owners
    }
}

impl MacosFlowScanner {
    /// Incomplete scans are expected (other users, races, budgets); log at
    /// most one summary every ten seconds.
    fn diagnose(&self, source: Source, report: &ScanReport) {
        let now = Instant::now();
        let mut last = self
            .last_diagnostic
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if last.is_some_and(|last| now.duration_since(last) < Duration::from_secs(10)) {
            return;
        }
        *last = Some(now);
        log::debug!("macOS process attribution {source:?} scan incomplete: pids={} fds={} statistics_rows={} denied={} races={} errors={} limited={} timeout={} cancelled={} unsupported={} elapsed_us={}",
            report.pids_scanned, report.fds_scanned, report.statistics_rows, report.permission_denied, report.raced,
            report.syscall_errors, report.limited, report.timed_out, report.cancelled, report.unsupported, report.elapsed.as_micros());
    }
}

struct Attribution {
    owners: Vec<Option<ProcessInfo>>,
    /// The source whose observation was discarded, for diagnostics.
    incomplete: Option<(Source, ScanReport)>,
}

/// Socket descriptors decide whether the batch is answerable at all: any doubt
/// about them leaves every flow unknown. The kernel's network statistics add
/// what a descriptor cannot say: the process a socket works for when its
/// holder opened it for another one, and the flows that have no descriptor.
/// They are polled first: a queried flow's socket was open before the batch,
/// so one the descriptor scan still finds was in the poll too, with its
/// delegate; the other order would name the holder of a delegated socket that
/// closed between the two. Their flows were verified one by one. The
/// interface is private and may be closed to us: then sockets are published
/// under their holders and the flows that no socket carries stay unknown.
fn attribute(
    flows: &[FlowKey],
    mut scan: impl FnMut(Source, &[FlowKey]) -> ScanReport,
) -> Attribution {
    let statistics = scan(Source::Statistics, flows);
    let sockets = scan(Source::Sockets, flows);
    if !sockets.complete {
        return Attribution {
            owners: flows.iter().map(|_| None).collect(),
            incomplete: Some((Source::Sockets, sockets)),
        };
    }
    let partial_visibility = sockets.partial_visibility;
    let mut candidates = sockets.candidates;
    let mut incomplete = None;
    if statistics.complete {
        for candidate in candidates.iter_mut().filter(|candidate| !candidate.tainted) {
            let delegation = statistics
                .delegations
                .iter()
                .find(|delegation| delegation.names(candidate));
            match delegation.map(|delegation| &delegation.delegate) {
                Some(Some(delegate)) => {
                    candidate.pid = delegate.pid;
                    candidate.start_sec = delegate.start_sec;
                    candidate.start_usec = delegate.start_usec;
                    candidate.executable.clone_from(&delegate.executable);
                }
                Some(None) => {
                    candidate.tainted = true;
                    candidate.executable = std::path::PathBuf::new();
                }
                None => {}
            }
        }
        candidates.extend(statistics.candidates);
    } else {
        incomplete = Some((Source::Statistics, statistics));
    }
    Attribution {
        owners: flows
            .iter()
            .map(|flow| resolve_with_visibility(flow, &candidates, partial_visibility))
            .collect(),
        incomplete,
    }
}

impl Delegation {
    /// Whether `socket` is the one this delegation is about: the two sources
    /// report the same endpoints for a socket (a link-local scope aside).
    fn names(&self, socket: &FlowCandidate) -> bool {
        let same = |left: SocketAddr, right: SocketAddr| {
            left.ip() == right.ip() && left.port() == right.port()
        };
        self.protocol == socket.protocol
            && same(self.local_endpoint, socket.local_endpoint)
            && match (self.remote_endpoint, socket.remote_endpoint) {
                (Some(left), Some(right)) => same(left, right),
                (None, None) => true,
                _ => false,
            }
    }
}

fn same_family(left: IpAddr, right: IpAddr) -> bool {
    matches!(
        (left, right),
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
    )
}

fn endpoint_matches(candidate: &FlowCandidate, flow: &FlowKey) -> bool {
    if candidate.protocol != flow.protocol || candidate.local_endpoint.port() != flow.source_port {
        return false;
    }
    if candidate.tainted {
        return true;
    }
    let local = candidate.local_endpoint.ip();
    let local_matches = (same_family(local, flow.source_ip)
        && (local.is_unspecified() || local == flow.source_ip))
        || (candidate.dual_stack && local.is_unspecified());
    if !local_matches {
        return false;
    }
    match candidate.remote_endpoint {
        Some(remote) => remote == SocketAddr::new(flow.destination_ip, flow.destination_port),
        None => flow.protocol == FlowProtocol::Udp,
    }
}

#[cfg(test)]
fn resolve(flow: &FlowKey, candidates: &[FlowCandidate]) -> Option<ProcessInfo> {
    resolve_with_visibility(flow, candidates, false)
}

/// Candidates come only from complete observations.
fn resolve_with_visibility(
    flow: &FlowKey,
    candidates: &[FlowCandidate],
    partial_visibility: bool,
) -> Option<ProcessInfo> {
    let mut owner: Option<&FlowCandidate> = None;
    for candidate in candidates
        .iter()
        .filter(|candidate| endpoint_matches(candidate, flow))
    {
        if candidate.tainted
            || candidate.shared
            || candidate.dual_stack
            || candidate.pid == 0
            || candidate.owner_pid == 0
            || !candidate.executable.is_absolute()
            || (partial_visibility && !candidate.userland && candidate.remote_endpoint.is_none())
            || (flow.protocol == FlowProtocol::Udp
                && (candidate.reuse_addr || candidate.reuse_port))
        {
            return None;
        }
        if let Some(previous) = owner {
            if (
                previous.pid,
                previous.owner_pid,
                previous.userland,
                previous.start_sec,
                previous.start_usec,
                previous.socket_id,
                previous.socket_generation,
                &previous.executable,
            ) != (
                candidate.pid,
                candidate.owner_pid,
                candidate.userland,
                candidate.start_sec,
                candidate.start_usec,
                candidate.socket_id,
                candidate.socket_generation,
                &candidate.executable,
            ) {
                return None;
            }
        } else {
            owner = Some(candidate);
        }
    }
    let owner = owner?;
    let path = owner.executable.to_str()?.to_owned();
    let name = owner.executable.file_name()?.to_str()?.to_owned();
    Some(ProcessInfo {
        name: Some(name),
        path: Some(path),
    })
}

#[cfg(test)]
mod tests;
