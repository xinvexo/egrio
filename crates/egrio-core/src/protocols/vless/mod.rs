//! VLESS v0 client protocol over the shared [`StreamCarrier`](crate::outbound::StreamCarrier):
//!
//! - `codec`: VLESS v0 request header, minimal Protobuf `Addons` encoder,
//!   port-first VLESS address codec, and lazy response-header stripping stream;
//! - `xudp`: Xray Mux/XUDP (`CommandMux = 0x03`) datagram framing for full-cone
//!   endpoint-independent UDP relay (RFC 4787 EIM/EIF);
//! - `connector`: the `OutboundConnector` implementation wired into
//!   `RuntimeSnapshot::compile`.

#[cfg(feature = "server")]
pub(crate) mod acceptor;
pub(crate) mod codec;
mod connector;
mod vision;
mod xudp;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vision_tests;

#[cfg(feature = "server")]
pub(crate) use acceptor::{VlessAcceptor, VlessUserTable};
pub(crate) use connector::{unsupported_option, VlessConnector};
