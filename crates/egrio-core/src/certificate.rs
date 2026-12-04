//! The certificate-loading subsystem: turns an
//! operator's externally provided PEM certificate chain and private key into a
//! rustls server config for the encrypted server acceptors. No ACME, no
//! self-signing — the material is supplied out of band; this only parses and
//! validates it.
//!
//! Server-only: it lives behind the `server` feature, so a client build —
//! which never terminates an encrypted inbound — does not link it.

use std::fmt;
use std::sync::Arc;

use arc_swap::ArcSwap;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig;
use rustls_pki_types::pem::{self, PemObject};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

/// Live-reloadable TLS server certificate resolver backed by [`ArcSwap`].
/// Updating the stored [`CertifiedKey`] switches subsequent
/// [`ServerTlsStream`](crate::tls::ServerTlsStream),
/// [`UnbufferedServerTlsStream`](crate::tls::UnbufferedServerTlsStream), and
/// QUIC handshakes to the new certificate chain without rebinding sockets or
/// interrupting established connections.
pub(crate) struct ReloadableCertResolver {
    key: ArcSwap<CertifiedKey>,
}

impl fmt::Debug for ReloadableCertResolver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ReloadableCertResolver")
            .finish_non_exhaustive()
    }
}

impl ReloadableCertResolver {
    pub(crate) fn from_pem(
        cert_chain_pem: &[u8],
        private_key_pem: &[u8],
    ) -> Result<Arc<Self>, String> {
        let certified = certified_key_from_pem(cert_chain_pem, private_key_pem)?;
        Ok(Arc::new(Self {
            key: ArcSwap::from(certified),
        }))
    }

    pub(crate) fn store(&self, certified: Arc<CertifiedKey>) {
        self.key.store(certified);
    }
}

impl ResolvesServerCert for ReloadableCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.key.load_full())
    }
}

/// Parses and validates a PEM certificate chain and private key into a
/// [`CertifiedKey`] under the crate's pinned `aws-lc-rs` crypto provider.
pub(crate) fn certified_key_from_pem(
    cert_chain_pem: &[u8],
    private_key_pem: &[u8],
) -> Result<Arc<CertifiedKey>, String> {
    let certs = CertificateDer::pem_slice_iter(cert_chain_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("failed to parse certificate chain: {error}"))?;
    if certs.is_empty() {
        return Err("certificate chain contained no certificates".into());
    }
    let key = PrivateKeyDer::from_pem_slice(private_key_pem).map_err(|error| match error {
        pem::Error::NoItemsFound => "private-key material contained no key".to_string(),
        error => format!("failed to parse private key: {error}"),
    })?;

    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let certified = CertifiedKey::from_der(certs, key, &provider)
        .map_err(|error| format!("failed to build server TLS certified key: {error}"))?;
    Ok(Arc::new(certified))
}

/// Builds a rustls server config from PEM cert-chain and private-key bytes,
/// advertising `alpn` (e.g. `[b"h3"]` for the Hysteria2 QUIC endpoint). Pins
/// the aws-lc-rs provider, the client hops' TLS backend (see `tls.rs`).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn server_config_from_pem(
    cert_chain_pem: &[u8],
    private_key_pem: &[u8],
    alpn: &[&[u8]],
) -> Result<Arc<ServerConfig>, String> {
    reloadable_server_config_from_pem(cert_chain_pem, private_key_pem, alpn).map(|(cfg, _)| cfg)
}

/// Builds a rustls server config paired with its [`ReloadableCertResolver`] so
/// the listener manager can hot-swap PEM material in place.
pub(crate) fn reloadable_server_config_from_pem(
    cert_chain_pem: &[u8],
    private_key_pem: &[u8],
    alpn: &[&[u8]],
) -> Result<(Arc<ServerConfig>, Arc<ReloadableCertResolver>), String> {
    build_server_config_from_pem(cert_chain_pem, private_key_pem, alpn, false)
}

/// Builds a TLS 1.3-only rustls server config from PEM material for
/// [`UnbufferedServerTlsStream`](crate::tls::UnbufferedServerTlsStream) (XTLS
/// Vision over standard TLS).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn server_tls13_config_from_pem(
    cert_chain_pem: &[u8],
    private_key_pem: &[u8],
    alpn: &[&[u8]],
) -> Result<Arc<ServerConfig>, String> {
    reloadable_server_tls13_config_from_pem(cert_chain_pem, private_key_pem, alpn)
        .map(|(cfg, _)| cfg)
}

pub(crate) fn reloadable_server_tls13_config_from_pem(
    cert_chain_pem: &[u8],
    private_key_pem: &[u8],
    alpn: &[&[u8]],
) -> Result<(Arc<ServerConfig>, Arc<ReloadableCertResolver>), String> {
    build_server_config_from_pem(cert_chain_pem, private_key_pem, alpn, true)
}

fn build_server_config_from_pem(
    cert_chain_pem: &[u8],
    private_key_pem: &[u8],
    alpn: &[&[u8]],
    tls13_only: bool,
) -> Result<(Arc<ServerConfig>, Arc<ReloadableCertResolver>), String> {
    let resolver = ReloadableCertResolver::from_pem(cert_chain_pem, private_key_pem)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ServerConfig::builder_with_provider(provider);
    let builder = if tls13_only {
        builder
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|error| format!("failed to select TLS 1.3 protocol version: {error}"))?
    } else {
        builder
            .with_safe_default_protocol_versions()
            .map_err(|error| format!("failed to select TLS protocol versions: {error}"))?
    };
    let mut config = builder
        .with_no_client_auth()
        .with_cert_resolver(Arc::clone(&resolver) as Arc<dyn ResolvesServerCert>);
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Ok((Arc::new(config), resolver))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::self_signed_pem;

    #[test]
    fn loads_a_pem_chain_and_key_with_alpn() {
        let (cert_pem, key_pem) = self_signed_pem();
        let config = server_config_from_pem(cert_pem.as_bytes(), key_pem.as_bytes(), &[b"h3"])
            .expect("server config builds");
        assert_eq!(config.alpn_protocols, vec![b"h3".to_vec()]);
    }

    #[test]
    fn rejects_material_with_no_certificate() {
        let (_cert_pem, key_pem) = self_signed_pem();
        let error = server_config_from_pem(b"not a certificate", key_pem.as_bytes(), &[b"h3"])
            .expect_err("empty chain rejected");
        assert!(error.contains("no certificates"), "{error}");
    }

    #[test]
    fn rejects_material_with_no_key() {
        let (cert_pem, _key_pem) = self_signed_pem();
        let error = server_config_from_pem(cert_pem.as_bytes(), cert_pem.as_bytes(), &[b"h3"])
            .expect_err("a key file that holds only a certificate is rejected");
        assert!(error.contains("contained no key"), "{error}");
    }
}
