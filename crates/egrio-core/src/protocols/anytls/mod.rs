//! AnyTLS client protocol (`OutboundConnector`): TLS-based proxy framing with
//! packet-length padding/splitting (`paddingScheme`), sequential session reuse,
//! protocol v2 `SYNACK` stream status reporting, and SagerNet UDP-over-TCP v2.

#[cfg(feature = "server")]
pub(crate) mod acceptor;
pub(crate) mod codec;
pub(crate) mod connector;
pub(crate) mod padding;
mod pool;
pub(crate) mod session;
#[cfg(test)]
mod tests;

pub(crate) use connector::{unsupported_option, AnyTlsConnector};
