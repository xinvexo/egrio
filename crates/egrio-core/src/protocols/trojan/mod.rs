//! Trojan in the dual-half layout: `codec` writes the auth hash, request
//! framing, and command set once; `connector` is the client half
//! (`OutboundConnector`) and `acceptor` the carrier-agnostic server half
//! (`TrojanProtocolAcceptor`, composed under `ComposedStreamInbound` or
//! `ComposedGrpcInbound` behind the `server` feature).

pub(crate) mod codec;
pub(crate) mod connector;

#[cfg(feature = "server")]
pub(crate) mod acceptor;

#[cfg(all(test, feature = "server"))]
pub(crate) mod gate;

#[cfg(feature = "server")]
pub(crate) use acceptor::{TrojanProtocolAcceptor, TrojanUserTable};
pub(crate) use connector::{unsupported_option, TrojanConnector};
