//! Pure-Rust + `aws-lc-rs` SIP022/SIP023 Shadowsocks-2022 codecs for TCP and UDP.
//!
//! Owns PSK / identity-chain parsing, TCP stream framing (`tcp.rs`), and UDP
//! packet framing (`udp_wire.rs`, `udp.rs`, `udp_server.rs`) without linking
//! the `shadowsocks` runtime crate into production binaries. Sockets and DNS
//! belong exclusively to `EgressRuntime`.

use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use bytes::Bytes;
use shadowsocks_crypto::CipherKind;

mod replay;
mod tcp;
mod udp;
mod udp_server;
mod udp_wire;

pub(super) use tcp::{accept, connect};
pub(super) use udp::{client_transport, ClientCodec};
#[cfg(test)]
pub(super) use udp_server::serve;
pub(super) use udp_server::serve_with_capacity;
pub(super) use udp_wire::UdpUserCrypto;

#[cfg(test)]
mod tests;

pub(super) struct Config {
    method: CipherKind,
    key: Box<[u8]>,
    identity_keys: Box<[Bytes]>,
    #[cfg(test)]
    password: Box<str>,
    pub(super) udp: udp_wire::ClientConfigCrypto,
}

impl Config {
    pub(super) fn new(method: CipherKind, password: &str) -> Result<Arc<Self>, String> {
        if password.is_empty() {
            return Err("invalid Shadowsocks 2022 key: empty password".into());
        }
        let expected_len = method.key_len();
        let mut segments = Vec::new();
        for part in password.split(':') {
            if part.is_empty() {
                return Err("invalid Shadowsocks 2022 key: empty key segment".into());
            }
            let decoded = STANDARD
                .decode(part)
                .map_err(|error| format!("invalid Shadowsocks 2022 Base64 key: {error}"))?;
            if decoded.len() != expected_len {
                return Err(format!(
                    "invalid Shadowsocks 2022 key length: expected {expected_len} bytes, got {}",
                    decoded.len()
                ));
            }
            segments.push(Bytes::from(decoded));
        }
        let user_key = segments
            .pop()
            .ok_or_else(|| "invalid Shadowsocks 2022 key: missing user PSK".to_string())?;
        let udp = udp_wire::ClientConfigCrypto::new(method, &user_key, &segments)?;
        Ok(Arc::new(Self {
            method,
            key: user_key.as_ref().into(),
            identity_keys: segments.into_boxed_slice(),
            #[cfg(test)]
            password: password.into(),
            udp,
        }))
    }

    #[inline]
    pub(super) fn method(&self) -> CipherKind {
        self.method
    }

    #[inline]
    pub(super) fn key(&self) -> &[u8] {
        &self.key
    }

    #[inline]
    pub(super) fn identity_keys(&self) -> &[Bytes] {
        &self.identity_keys
    }

    #[cfg(test)]
    pub(super) fn password(&self) -> &str {
        &self.password
    }
}
