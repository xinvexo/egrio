//! Client-only WireGuard outbound (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`,
//! Donenfeld NDSS 2017): authenticates one peer over UDP (or `dialer-proxy`
//! datagrams) and carries outbound TCP connections and UDP associations over
//! the shared userspace IP stack (`protocols::tunnel`).

mod config;
mod connector;
mod crypto;
mod noise;
mod tunnel;

pub use config::parse_wireguard_reserved_base64;
pub(crate) use connector::{unsupported_option, WireGuardConnector};

#[cfg(test)]
pub(crate) mod test_server;
#[cfg(test)]
mod tests;
