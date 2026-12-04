//! The listener manager's generation state and its transitions: the start
//! reservation, the session counters the accept loop moves, and the failure
//! and release paths that end a generation.

use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use tokio::sync::{mpsc, watch};

use super::binding::BindingChange;
use super::compose::InboundReloadHandle;
use crate::device::NativeCoreDevice;
use crate::inbound::dispatch::{InboundSessionError, InboundSessionOutcome};
use crate::status::{now_unix, NativeCoreState, NativeCoreStatus};
use crate::ConnectionTermination;

#[derive(Debug)]
pub(crate) struct CoreSessionManagerInner {
    pub(crate) generation: u64,
    pub(super) next_generation: u64,
    pub(super) starting_generation: Option<u64>,
    /// The reserved or serving generation whose sockets/tasks have not yet
    /// crossed their release barrier. This outlives `shutdown_tx` and
    /// `device`: failure takes those handles to trigger teardown, but `stop`
    /// must still wait for the generation supervisor before publishing
    /// `Stopped`.
    pub(super) active_generation: Option<u64>,
    /// Failure to publish after the active generation has fully released.
    /// Until then the public state remains `Stopping`, so callers cannot
    /// mistake a still-draining failure for a restartable terminal state.
    pub(super) pending_failure: Option<String>,
    pub(crate) status: NativeCoreStatus,
    pub(super) state_tx: watch::Sender<NativeCoreState>,
    pub(super) shutdown_tx: Option<watch::Sender<bool>>,
    pub(super) binding_changes: Option<mpsc::Sender<BindingChange>>,
    pub(super) binding_cleanup: Option<tokio_util::task::TaskTracker>,
    pub(super) device: Option<NativeCoreDevice>,
    /// Whether this listener owns the device and must close it. A listener
    /// started with `start_on_device` only stops its inbound tasks.
    pub(super) owns_device: bool,
    pub(super) inbound: InboundHandles,
}

impl Default for CoreSessionManagerInner {
    fn default() -> Self {
        let status = NativeCoreStatus::stopped();
        let (state_tx, _) = watch::channel(status.state.clone());
        Self {
            generation: 0,
            next_generation: 0,
            starting_generation: None,
            active_generation: None,
            pending_failure: None,
            status,
            state_tx,
            shutdown_tx: None,
            binding_changes: None,
            binding_cleanup: None,
            device: None,
            owns_device: true,
            inbound: InboundHandles::default(),
        }
    }
}

impl CoreSessionManagerInner {
    pub(super) fn publish_state(&self) {
        let next = self.status.state.clone();
        self.state_tx.send_if_modified(|current| {
            if *current != next {
                *current = next;
                true
            } else {
                false
            }
        });
    }
}

/// Live control-surface handles for each bound inbound listener.
#[derive(Debug)]
pub(super) struct BoundInboundHandle {
    pub(super) tag: Option<String>,
    pub(super) requested_addr: std::net::SocketAddr,
    pub(super) listen_addr: std::net::SocketAddr,
    pub(super) fallback: Option<crate::ListenerFallback>,
    pub(super) auth_failures: Option<Arc<AtomicU64>>,
    pub(super) reload: InboundReloadHandle,
}

/// What the running inbounds surface on the control surface. Plain handles
/// rather than the acceptors, so these fields — and the methods reading them —
/// stay ungated; only the code that populates them is server-only.
#[derive(Debug, Default)]
pub(super) struct InboundHandles {
    pub(super) listeners: Vec<BoundInboundHandle>,
    pub(super) requested_dns_listen_addr: Option<std::net::SocketAddr>,
    pub(super) dns_listen_addr: Option<std::net::SocketAddr>,
}

pub(super) struct CoreSessionStartReservation {
    inner: Arc<Mutex<CoreSessionManagerInner>>,
    pub(super) generation: u64,
    committed: bool,
}

impl CoreSessionStartReservation {
    pub(super) fn new(inner: Arc<Mutex<CoreSessionManagerInner>>, generation: u64) -> Self {
        Self {
            inner,
            generation,
            committed: false,
        }
    }

    pub(super) fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for CoreSessionStartReservation {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let mut inner = self.inner.lock().expect("native core manager mutex");
        if inner.starting_generation == Some(self.generation) {
            inner.starting_generation = None;
        }
        if inner.active_generation == Some(self.generation) {
            inner.active_generation = None;
            if inner.status.state == NativeCoreState::Stopping {
                inner.status = NativeCoreStatus::stopped();
                inner.publish_state();
            }
        }
    }
}

pub(crate) fn mark_session_accepted(inner: &Arc<Mutex<CoreSessionManagerInner>>, generation: u64) {
    let mut inner = inner.lock().expect("native core manager mutex");
    if inner.generation != generation {
        return;
    }
    inner.status.active_sessions += 1;
    inner.status.accepted_sessions += 1;
    inner.status.updated_at_unix = now_unix();
}

pub(crate) fn mark_session_finished(
    inner: &Arc<Mutex<CoreSessionManagerInner>>,
    generation: u64,
    result: Result<InboundSessionOutcome, InboundSessionError>,
) {
    let (termination, diagnostic) = match result {
        Ok(outcome) => (outcome.termination, None),
        Err(error) => {
            let termination = error.termination();
            let diagnostic = matches!(termination, ConnectionTermination::Failed { .. })
                .then(|| error.to_string());
            (termination, diagnostic)
        }
    };
    let mut inner = inner.lock().expect("native core manager mutex");
    if inner.generation != generation {
        return;
    }
    inner.status.active_sessions = inner.status.active_sessions.saturating_sub(1);
    match termination {
        ConnectionTermination::Completed => inner.status.completed_sessions += 1,
        ConnectionTermination::Failed { .. } => {
            inner.status.failed_sessions += 1;
            inner.status.last_error = diagnostic;
        }
        _ => {}
    }
    inner.status.updated_at_unix = now_unix();
}

pub(crate) fn mark_session_cancelled(inner: &Arc<Mutex<CoreSessionManagerInner>>, generation: u64) {
    let mut inner = inner.lock().expect("native core manager mutex");
    if inner.generation != generation {
        return;
    }
    inner.status.active_sessions = inner.status.active_sessions.saturating_sub(1);
    inner.status.updated_at_unix = now_unix();
}

pub(super) fn mark_session_rejected(
    inner: &Arc<Mutex<CoreSessionManagerInner>>,
    generation: u64,
    error: &str,
) {
    let mut inner = inner.lock().expect("native core manager mutex");
    if inner.generation != generation {
        return;
    }
    inner.status.failed_sessions += 1;
    inner.status.last_error = Some(error.into());
    inner.status.updated_at_unix = now_unix();
}

/// Records an error of a listening socket that the listener outlives -- an
/// `accept` or a datagram receive that failed without one peer to blame --
/// so the status says why new clients wait.
pub(crate) fn mark_listener_error(
    inner: &Arc<Mutex<CoreSessionManagerInner>>,
    generation: u64,
    operation: &str,
    error: &std::io::Error,
) {
    let mut inner = inner.lock().expect("native core manager mutex");
    if inner.generation != generation {
        return;
    }
    inner.status.last_error = Some(format!("native core {operation} failed: {error}"));
    inner.status.updated_at_unix = now_unix();
}

pub(super) fn mark_failed(
    inner: &Arc<Mutex<CoreSessionManagerInner>>,
    generation: u64,
    error: String,
) {
    let (device, owns_device) = {
        let mut inner = inner.lock().expect("native core manager mutex");
        if inner.generation != generation {
            return;
        }
        if inner.status.state == NativeCoreState::Stopping {
            return;
        }
        inner.status.state = NativeCoreState::Stopping;
        inner.status.last_error = Some(error.clone());
        inner.status.updated_at_unix = now_unix();
        inner.pending_failure = Some(error);
        inner.shutdown_tx = None;
        inner.inbound = InboundHandles::default();
        inner.binding_changes = None;
        inner.publish_state();
        (inner.device.take(), inner.owns_device)
    };
    if owns_device {
        if let Some(device) = device {
            device.close();
        }
    }
}

pub(super) fn finish_listener_generation(
    inner: &Arc<Mutex<CoreSessionManagerInner>>,
    generation: u64,
) {
    let mut inner = inner.lock().expect("native core manager mutex");
    if inner.active_generation == Some(generation) {
        inner.active_generation = None;
    }
    if inner.generation != generation {
        return;
    }
    inner.device = None;
    let pending_failure = inner.pending_failure.take();
    inner.status.state = if pending_failure.is_some() {
        NativeCoreState::Failed
    } else {
        NativeCoreState::Stopped
    };
    inner.status.listen_addr = None;
    inner.status.listener_fallback = None;
    inner.status.dns_listen_addr = None;
    inner.status.started_at_unix = None;
    inner.status.updated_at_unix = now_unix();
    inner.status.active_sessions = 0;
    inner.status.last_error = pending_failure;
    inner.shutdown_tx = None;
    inner.inbound = InboundHandles::default();
    inner.binding_changes = None;
    inner.binding_cleanup = None;
    inner.publish_state();
}
