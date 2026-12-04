//! Failure information for one TCP pipeline. Socket errors remain typed until
//! the host decides how to report the flow; expected teardown is not inferred
//! from an operating system's error text.

use std::{fmt, io, time::Duration};

use crate::egress::EgressPolicyRejection;
use crate::outbound::OutboundStage;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TcpFlowStage {
    Admission,
    Enrich,
    Route,
    Dial,
    Reply,
    Relay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TcpFlowIoSide {
    Client,
    Upstream,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TcpFlowIoAction {
    Read,
    Write,
    Flush,
    Shutdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TcpFlowBudget {
    Dial,
    FirstUpstreamByte,
    HalfClose,
    Idle,
}

#[derive(Debug)]
pub(crate) enum TcpFlowFailure {
    Cancelled,
    Io {
        side: TcpFlowIoSide,
        action: TcpFlowIoAction,
        error: io::Error,
    },
    UnattributedIo(io::Error),
    Budget {
        budget: TcpFlowBudget,
        duration: Duration,
    },
    #[cfg(test)]
    RouteRejected,
    PolicyRejected(EgressPolicyRejection),
    /// The selected outbound failed to establish, at the stage its connector
    /// observed; the stage says whom the failure is evidence against.
    Outbound {
        stage: OutboundStage,
        message: String,
    },
    /// A failure that names no outbound stage, kept as its full message
    /// without guessing an IO endpoint or ErrorKind from it.
    Message(String),
}

impl TcpFlowFailure {
    pub(crate) fn io(side: TcpFlowIoSide, action: TcpFlowIoAction, error: io::Error) -> Self {
        Self::Io {
            side,
            action,
            error,
        }
    }
}

impl fmt::Display for TcpFlowFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("session cancelled"),
            Self::Io {
                side,
                action,
                error,
            } => write!(
                f,
                "{side:?}/{action:?}: kind={:?} os_code={:?} {error}",
                error.kind(),
                error.raw_os_error()
            ),
            Self::UnattributedIo(error) => write!(
                f,
                "unknown IO origin: kind={:?} os_code={:?} {error}",
                error.kind(),
                error.raw_os_error()
            ),
            Self::Budget { budget, duration } => {
                write!(f, "{budget:?} budget timed out after {duration:?}")
            }
            #[cfg(test)]
            Self::RouteRejected => f.write_str("TCP flow rejected by route"),
            Self::PolicyRejected(reason) => write!(f, "TCP flow rejected by policy: {reason}"),
            Self::Outbound { stage, message } => write!(f, "outbound {stage:?}: {message}"),
            Self::Message(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for TcpFlowFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { error, .. } | Self::UnattributedIo(error) => Some(error),
            Self::PolicyRejected(reason) => Some(reason),
            _ => None,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub(crate) struct TcpFlowContext {
    pub(crate) session_id: Option<u64>,
    /// The original capture/protocol destination, including fake IPs.
    pub(crate) target: String,
    /// The recovered fake-IP mapping or sniffed routing domain.
    pub(crate) route_host: Option<String>,
    /// The destination passed to the selected connector after enrichment.
    pub(crate) dial_target: Option<String>,
    pub(crate) outbound: Option<String>,
    /// The concrete node selected from an outbound group.
    pub(crate) resolved_outbound: Option<String>,
    pub(crate) matched_rule: Option<String>,
    pub(crate) matched_kind: Option<crate::RouteMatchKind>,
    pub(crate) matched_payload: Option<String>,
}

#[derive(Debug)]
pub(crate) struct NativeTcpFlowError {
    pub(crate) stage: TcpFlowStage,
    pub(crate) context: TcpFlowContext,
    pub(crate) upload_bytes: u64,
    pub(crate) download_bytes: u64,
    pub(crate) cause: TcpFlowFailure,
}

impl NativeTcpFlowError {
    pub(crate) fn new(stage: TcpFlowStage, context: TcpFlowContext, cause: TcpFlowFailure) -> Self {
        Self {
            stage,
            context,
            upload_bytes: 0,
            download_bytes: 0,
            cause,
        }
    }
}

impl fmt::Display for NativeTcpFlowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "stage={:?} session_id={:?} target={} route_host={:?} dial_target={:?} outbound={:?} resolved_outbound={:?} rule={:?} rule_kind={:?} rule_payload={:?} up={} down={} cause={}",
            self.stage, self.context.session_id, self.context.target, self.context.route_host,
            self.context.dial_target, self.context.outbound, self.context.resolved_outbound,
            self.context.matched_rule, self.context.matched_kind, self.context.matched_payload,
            self.upload_bytes, self.download_bytes, self.cause
        )
    }
}

impl std::error::Error for NativeTcpFlowError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}
