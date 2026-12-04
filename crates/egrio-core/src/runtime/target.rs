//! Business destinations. A proxy is handed the destination as the client
//! named it, and the node resolves a name: the node connects to the target,
//! so its answer is the one that fits where it is, while an answer from this
//! network can be polluted, slow to come or a fake IP. A name the hosts map
//! is the exception: the proxy is handed the address it maps to. DIRECT
//! connects from here, so it alone resolves here, with the
//! profile's DNS, and races the candidates.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tokio::time::Instant;

use crate::dns::service::QueryPurpose;
use crate::egress::dial::{race_connections, AttemptError, RaceFailure};
use crate::egress::{EgressBinding, EgressRuntime};
use crate::outbound::{
    write_early_data, BoxedOutboundStream, Hop, OutboundConnector, OutboundError, OutboundStage,
};
use crate::target::ConnectTarget;
use crate::tcp_flow::TcpFlowFailure;

/// Per-dial attribution state across a `dialer-proxy` chain, distinguishing an
/// upstream hop failure from a failure of the downstream exit node.
#[derive(Debug, Default)]
pub(crate) struct ChainEvidence(Mutex<ChainState>);

#[derive(Debug, Default)]
struct ChainState {
    /// Active `Hop` dials currently suspended, outermost first, innermost last.
    active: Vec<(String, Arc<AtomicBool>)>,
    /// Set once an upstream hop itself failed, so downstream hops and the
    /// outer exit node are not charged for a connection that never reached them.
    via_hop_failed: bool,
}

impl ChainEvidence {
    pub(crate) fn via_hop_failed(&self) -> bool {
        self.0.lock().expect("chain evidence").via_hop_failed
    }

    /// When the outer dial budget or probe timeout cancelled a chained dial
    /// mid-flight, names the hop whose step stalled (`Some(hop_name)`), or
    /// `None` when attribution falls to the outer exit node itself.
    pub(crate) fn timed_out_outbound(&self) -> Option<String> {
        let state = self.0.lock().expect("chain evidence");
        let (inner_name, inner_established) = state.active.last()?;
        if !inner_established.load(Ordering::Relaxed) {
            return Some(inner_name.clone());
        }
        // The innermost hop completed its own handshake and timed out waiting
        // for the next hop's server in the chain to answer.
        if state.active.len() >= 2 {
            Some(state.active[state.active.len() - 2].0.clone())
        } else {
            None
        }
    }

    pub(crate) fn push_hop(&self, name: &str, established: &Arc<AtomicBool>) -> usize {
        let mut state = self.0.lock().expect("chain evidence");
        let depth = state.active.len();
        state
            .active
            .push((name.to_owned(), Arc::clone(established)));
        depth
    }

    /// Pops `depth` on completion and returns whether a deeper hop already
    /// failed, recording `via_hop_failed` if this hop itself failed.
    pub(crate) fn finish_hop(&self, depth: usize, this_hop_failed: bool) -> bool {
        let mut state = self.0.lock().expect("chain evidence");
        state.active.truncate(depth);
        let already_failed = state.via_hop_failed;
        if !already_failed && this_hop_failed {
            state.via_hop_failed = true;
        }
        already_failed
    }
}

/// Per-operation evidence: DNS failures and local policy refusals cannot mark
/// the selected proxy unhealthy when no connection to it was attempted.
#[derive(Default)]
pub(super) struct DialEvidence {
    attempted: AtomicBool,
    hop_established: Arc<AtomicBool>,
    chain: Arc<ChainEvidence>,
}

impl DialEvidence {
    pub(super) fn attempted(&self) -> bool {
        self.attempted.load(Ordering::Relaxed)
    }

    pub(super) fn hop_established(&self) -> bool {
        self.hop_established.load(Ordering::Relaxed)
    }

    pub(super) fn via_hop_failed(&self) -> bool {
        self.chain.via_hop_failed()
    }

    pub(super) fn timed_out_outbound(&self) -> Option<String> {
        self.chain.timed_out_outbound()
    }
}

pub(super) async fn connect(
    egress: &EgressRuntime,
    connector: &dyn OutboundConnector,
    target: &ConnectTarget,
    early_data: &[u8],
    deadline: Instant,
    evidence: &DialEvidence,
) -> Result<(BoxedOutboundStream, EgressBinding), TcpFlowFailure> {
    egress
        .validate_outbound_target(target, connector.is_direct())
        .map_err(TcpFlowFailure::PolicyRejected)?;
    if target.ip().is_some() || !connector.is_direct() {
        let mapped = (!connector.is_direct())
            .then(|| egress.hosts_target(target))
            .flatten();
        let target = mapped.as_ref().unwrap_or(target);
        return connect_one(egress, connector, target, early_data, evidence)
            .await
            .map_err(TcpFlowFailure::from);
    }
    let candidates = egress
        .resolve_candidates(&target.host, target.port, QueryPurpose::DirectTarget)
        .map_err(|error| OutboundError::new(OutboundStage::Local, error))?;
    // Each candidate owns its recorder and stream. Losing candidates have
    // never received client bytes; dropping them cannot replay a request.
    let (_, (mut stream, binding)) = race_connections(candidates, deadline, |address| {
        let numeric = ConnectTarget::from_ip(address.ip(), target.port);
        async move {
            connect_one(egress, connector, &numeric, &[], evidence)
                .await
                .map_err(TargetAttempt)
        }
    })
    .await
    .map_err(target_failure)?;
    // The target is confirmed: a failure now is the connection to it closing.
    write_early_data(&mut stream, early_data)
        .await
        .map_err(|error| OutboundError::new(OutboundStage::Target, error.to_string()))?;
    Ok((stream, binding))
}

async fn connect_one(
    egress: &EgressRuntime,
    connector: &dyn OutboundConnector,
    target: &ConnectTarget,
    early_data: &[u8],
    evidence: &DialEvidence,
) -> Result<(BoxedOutboundStream, EgressBinding), OutboundError> {
    egress
        .validate_outbound_target(target, connector.is_direct())
        .map_err(|reason| OutboundError::new(OutboundStage::Local, reason.to_string()))?;
    let recording = egress
        .socket_guard()
        .map(|_| egress.with_binding_recorder());
    let egress = recording.as_ref().unwrap_or(egress);
    let witnessed =
        (!connector.is_direct()).then(|| egress.with_hop_witness(&evidence.hop_established));
    let egress = witnessed.as_ref().unwrap_or(egress);
    evidence.attempted.store(true, Ordering::Relaxed);
    let stream = Hop::with_chain_evidence(
        &evidence.chain,
        connector.connect_stream(egress, target, early_data),
    )
    .await?;
    Ok((stream, egress.recorded_binding()))
}

/// One DIRECT attempt at one target address.
struct TargetAttempt(OutboundError);

impl fmt::Display for TargetAttempt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl AttemptError for TargetAttempt {}

/// The failure across every DIRECT target address: no address to try, only
/// local refusals, or else the target.
fn target_failure(failure: RaceFailure<TargetAttempt>) -> OutboundError {
    let stage = if failure.launched == 0 {
        OutboundStage::TargetResolve
    } else if failure.only_local(|TargetAttempt(error)| error.stage == OutboundStage::Local) {
        OutboundStage::Local
    } else {
        OutboundStage::Target
    };
    OutboundError::new(stage, failure.to_string())
}

#[cfg(test)]
mod tests;
