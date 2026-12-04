//! Shared TLS streams and client configuration: one rustls `ClientConfig`
//! builder the encrypted outbound connectors reuse, plus symmetric 64 KiB
//! pooled read-coalescing [`ClientTlsStream`] and [`ServerTlsStream`] wrappers.
//!
//! Submodules:
//! - `splice`: [`SpliceableStream`] contract for exact record-boundary Vision splice;
//! - `unbuffered`: [`UnbufferedTlsStream`] (and server alias [`UnbufferedServerTlsStream`])
//!   backed by `rustls`'s unbuffered TLS 1.3 connection API for standard TLS + Vision;
//! - `reality` / `reality_server`: pure-Rust RFC 8446 TLS 1.3 REALITY client and
//!   server over `aws-lc-rs`.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{ClientConfig, RootCertStore, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::profile::NodeTlsOptions;

pub(crate) mod reality;
#[cfg(any(feature = "server", test))]
pub(crate) mod reality_server;
pub(crate) mod splice;
pub(crate) mod unbuffered;

pub(crate) use reality::{
    unsupported_reality_option, PreparedRealityClient, RealityClient, RealityError,
};
pub(crate) use splice::SpliceableStream;
#[cfg(feature = "server")]
pub(crate) use unbuffered::UnbufferedServerTlsStream;
pub(crate) use unbuffered::UnbufferedTlsStream;

/// Seeds `aws-lc-rs`'s process-wide DRBG once at node or listener compilation
/// time. On in-order ARMv8 cores with low-frequency counters (such as 24 MHz
/// Cortex-A53), `aws-lc`'s initial CPU `jitterentropy` self-test can take >3 s;
/// running it before serving avoids stalling the first live TLS/REALITY
/// handshake past server read deadlines.
pub(crate) fn warm_crypto_rng() {
    static WARMED: std::sync::Once = std::sync::Once::new();
    WARMED.call_once(|| {
        let mut byte = [0_u8; 1];
        let _ = aws_lc_rs::rand::fill(&mut byte);
    });
}

/// A proxy node's TLS client settings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct TlsClientOptions {
    /// `server_name`; the hop uses the node's host when none is given.
    pub(crate) server_name: Option<String>,
    /// Accept any server certificate (`skip-cert-verify`).
    pub(crate) insecure: bool,
    pub(crate) alpn: Vec<Vec<u8>>,
}

impl TlsClientOptions {
    pub(crate) fn from_node(options: &NodeTlsOptions) -> Self {
        Self {
            server_name: options.server_name.clone().filter(|s| !s.is_empty()),
            insecure: options.insecure,
            alpn: options
                .alpn
                .as_ref()
                .map(|list| {
                    list.iter()
                        .filter(|s| !s.is_empty())
                        .map(|s| s.as_bytes().to_vec())
                        .collect()
                })
                .unwrap_or_default(),
        }
    }
}

/// One stream hop's TLS client: the config built once per node and shared by
/// every dial (so session resumption spans its flows), and the validated
/// server name.
pub(crate) struct TlsClient {
    connector: TlsConnector,
    tls13_config: OnceLock<Arc<ClientConfig>>,
    insecure: bool,
    name: String,
    server_name: ServerName<'static>,
}

impl TlsClient {
    pub(crate) fn new(host: &str, options: &TlsClientOptions) -> Result<Self, String> {
        warm_crypto_rng();
        let name = options
            .server_name
            .clone()
            .unwrap_or_else(|| host.to_string());
        let server_name = ServerName::try_from(name.clone())
            .map_err(|error| format!("invalid TLS server name '{name}': {error}"))?;
        Ok(Self {
            connector: TlsConnector::from(node_client_config(options.insecure, &options.alpn)),
            tls13_config: OnceLock::new(),
            insecure: options.insecure,
            name,
            server_name,
        })
    }

    /// The server name the handshake presents.
    pub(crate) fn server_name(&self) -> &str {
        &self.name
    }

    #[cfg(test)]
    pub(crate) fn alpn(&self) -> &[Vec<u8>] {
        &self.connector.config().alpn_protocols
    }

    pub(crate) async fn connect<IO>(&self, io: IO) -> io::Result<ClientTlsStream<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let transport = Transport::new(io);
        let inner = self
            .connector
            .connect(self.server_name.clone(), transport)
            .await?;
        Ok(ClientTlsStream { inner })
    }

    /// Handshakes a TLS 1.3-only [`UnbufferedTlsStream`] whose exact record
    /// boundaries allow XTLS Vision to switch cleanly to direct passthrough.
    pub(crate) async fn connect_spliceable<IO>(&self, io: IO) -> io::Result<UnbufferedTlsStream<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let config = self
            .tls13_config
            .get_or_init(|| {
                node_tls13_client_config(self.insecure, &self.connector.config().alpn_protocols)
            })
            .clone();
        UnbufferedTlsStream::connect(io, config, self.server_name.clone()).await
    }
}

impl fmt::Debug for TlsClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsClient")
            .field("server_name", &self.name)
            .finish_non_exhaustive()
    }
}

/// A client TLS stream that reads its node closing the transport without
/// close_notify as the end of the stream. Proxy servers commonly end a tunnel
/// that way once its target closes (Go's crypto/tls, behind most of them,
/// reads it as EOF); rustls reports it as `UnexpectedEof`, which would fail
/// every such flow after its data arrived. Only a clean close of the
/// transport counts: an error from below, such as a lower hop's truncated
/// frame, still fails the read.
pub(crate) struct ClientTlsStream<IO> {
    inner: TlsStream<Transport<IO>>,
}

impl<IO> ClientTlsStream<IO> {
    /// The transport under the TLS session.
    pub(crate) fn transport_mut(&mut self) -> &mut IO {
        &mut self.inner.get_mut().0.io
    }

    /// The ALPN protocol negotiated during the TLS handshake, if any.
    pub(crate) fn alpn_protocol(&self) -> Option<&[u8]> {
        self.inner.get_ref().1.alpn_protocol()
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for ClientTlsStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Err(error))
                if error.kind() == io::ErrorKind::UnexpectedEof
                    && this.inner.get_ref().0.closed =>
            {
                Poll::Ready(Ok(()))
            }
            read => read,
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ClientTlsStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Server-side counterpart of [`ClientTlsStream`]: coalesces socket reads
/// through the shared 64 KiB [`crate::buffer_pool::acquire_io_read_buffer`]
/// pool (releasing its buffer whenever drained) and normalizes a clean
/// transport close without `close_notify` into EOF while preserving underlying
/// transport errors.
#[cfg(feature = "server")]
pub(crate) struct ServerTlsStream<IO> {
    inner: tokio_rustls::server::TlsStream<Transport<IO>>,
}

#[cfg(feature = "server")]
impl<IO> ServerTlsStream<IO> {
    pub(crate) async fn accept(acceptor: &tokio_rustls::TlsAcceptor, io: IO) -> io::Result<Self>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let inner = acceptor.accept(Transport::new(io)).await?;
        Ok(Self { inner })
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn alpn_protocol(&self) -> Option<&[u8]> {
        self.inner.get_ref().1.alpn_protocol()
    }
}

#[cfg(feature = "server")]
impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for ServerTlsStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Err(error))
                if error.kind() == io::ErrorKind::UnexpectedEof
                    && this.inner.get_ref().0.closed =>
            {
                Poll::Ready(Ok(()))
            }
            read => read,
        }
    }
}

#[cfg(feature = "server")]
impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ServerTlsStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// The transport under [`ClientTlsStream`] and [`ServerTlsStream`], coalescing
/// ciphertext reads into a pooled 64 KiB buffer (released as soon as drained)
/// and noting when a read finds the underlying stream closed.
struct Transport<IO> {
    io: IO,
    closed: bool,
    read_buf: Option<crate::buffer_pool::PooledBuffer>,
    read_pos: usize,
    read_cap: usize,
}

impl<IO> Transport<IO> {
    fn new(io: IO) -> Self {
        Self {
            io,
            closed: false,
            read_buf: None,
            read_pos: 0,
            read_cap: 0,
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for Transport<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        if this.read_pos < this.read_cap {
            let buffered = this
                .read_buf
                .as_ref()
                .expect("non-empty range has a buffer");
            let take = buf.remaining().min(this.read_cap - this.read_pos);
            buf.put_slice(&buffered[this.read_pos..this.read_pos + take]);
            this.read_pos += take;
            if this.read_pos == this.read_cap {
                this.read_pos = 0;
                this.read_cap = 0;
                this.read_buf = None;
            }
            return Poll::Ready(Ok(()));
        }
        if buf.remaining() >= crate::buffer_pool::IO_READ_BUFFER_SIZE {
            let filled = buf.filled().len();
            let read = Pin::new(&mut this.io).poll_read(cx, buf);
            if matches!(read, Poll::Ready(Ok(()))) && buf.filled().len() == filled {
                this.closed = true;
            }
            return read;
        }
        let mut pooled = this
            .read_buf
            .take()
            .unwrap_or_else(crate::buffer_pool::acquire_io_read_buffer);
        let mut inner = ReadBuf::new(&mut pooled);
        match Pin::new(&mut this.io).poll_read(cx, &mut inner) {
            Poll::Ready(Ok(())) => {
                let filled = inner.filled().len();
                if filled == 0 {
                    this.closed = true;
                    return Poll::Ready(Ok(()));
                }
                let take = buf.remaining().min(filled);
                buf.put_slice(&inner.filled()[..take]);
                if take < filled {
                    this.read_pos = take;
                    this.read_cap = filled;
                    this.read_buf = Some(pooled);
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for Transport<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    /// Leaves the transport open. A TLS stream ends its side with
    /// `close_notify`, which its peer reads as the end of the stream; closing
    /// the transport as well would add a FIN, and a TCP proxy in front of the
    /// peer (nginx's `stream`, unless `proxy_half_close` is on) takes a FIN for
    /// the end of the whole session and drops what the peer still has to send.
    /// The transport closes when the stream is dropped.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }
}

/// Builds a client config trusting the webpki root store — or, when `insecure`,
/// accepting any certificate (the `skip-cert-verify` escape hatch some profiles
/// need) — advertising `alpn`. Pins the aws-lc-rs crypto provider so QUIC and
/// TCP hops share one TLS backend.
pub(crate) fn client_config(insecure: bool, alpn: &[Vec<u8>]) -> Arc<ClientConfig> {
    build_client_config(insecure, alpn, None, false)
}

/// [`client_config`] for a proxy node's hop, which handshakes with that one
/// server: it keeps one server's sessions.
pub(crate) fn node_client_config(insecure: bool, alpn: &[Vec<u8>]) -> Arc<ClientConfig> {
    build_client_config(insecure, alpn, Some(ONE_SERVER_SESSIONS), false)
}

/// [`node_client_config`] restricted to TLS 1.3 only, for XTLS Vision's
/// [`UnbufferedTlsStream`].
pub(crate) fn node_tls13_client_config(insecure: bool, alpn: &[Vec<u8>]) -> Arc<ClientConfig> {
    build_client_config(insecure, alpn, Some(ONE_SERVER_SESSIONS), true)
}

/// The sessions rustls keeps for one server: up to eight TLS 1.3 tickets
/// (`MAX_TLS13_TICKETS_PER_SERVER` in its `client/handy.rs`), and any store
/// of one to eight sessions remembers one server.
const ONE_SERVER_SESSIONS: usize = 8;

fn build_client_config(
    insecure: bool,
    alpn: &[Vec<u8>],
    sessions: Option<usize>,
    tls13_only: bool,
) -> Arc<ClientConfig> {
    // One provider and one set of trust roots for every config: both are
    // the same for all of them and neither changes.
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    let provider = PROVIDER
        .get_or_init(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .clone();
    let builder = ClientConfig::builder_with_provider(provider);
    let builder = if tls13_only {
        builder
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("aws-lc-rs provider supports TLS 1.3")
    } else {
        builder
            .with_safe_default_protocol_versions()
            .expect("aws-lc-rs provider supports the safe default TLS versions")
    };
    let mut config = if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
            .with_no_client_auth()
    } else {
        let roots = ROOTS
            .get_or_init(|| {
                let mut roots = RootCertStore::empty();
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                Arc::new(roots)
            })
            .clone();
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    config.alpn_protocols = alpn.to_vec();
    // The store is the config's own: a session made by a config that skips
    // verification must not be resumed by one that verifies.
    if let Some(sessions) = sessions {
        config.resumption = rustls::client::Resumption::in_memory_sessions(sessions);
    }
    Arc::new(config)
}

/// The `skip-cert-verify` verifier: accepts any certificate and signature. Only
/// reachable when a profile explicitly opts in (`insecure`); the default path
/// verifies against the webpki roots.
#[derive(Debug)]
struct NoCertificateVerification;

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _signed: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _signed: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        use SignatureScheme::*;
        vec![
            ECDSA_NISTP256_SHA256,
            ECDSA_NISTP384_SHA384,
            ED25519,
            RSA_PSS_SHA256,
            RSA_PSS_SHA384,
            RSA_PSS_SHA512,
            RSA_PKCS1_SHA256,
            RSA_PKCS1_SHA384,
            RSA_PKCS1_SHA512,
        ]
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    use super::*;

    #[test]
    fn configs_share_the_provider_and_keep_their_own_sessions() {
        let node = node_client_config(false, &[]);
        let insecure_node = node_client_config(true, &[b"h2".to_vec()]);
        let many = client_config(false, &[b"http/1.1".to_vec()]);
        assert!(Arc::ptr_eq(
            node.crypto_provider(),
            insecure_node.crypto_provider()
        ));
        assert!(Arc::ptr_eq(node.crypto_provider(), many.crypto_provider()));
        assert_eq!(insecure_node.alpn_protocols, [b"h2".to_vec()]);
        assert!(!Arc::ptr_eq(&node, &node_client_config(false, &[])));
    }

    fn acceptor() -> tokio_rustls::TlsAcceptor {
        let key_pair = rcgen::KeyPair::generate().expect("keypair");
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .expect("params")
            .self_signed(&key_pair)
            .expect("self-signed cert");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls_pki_types::PrivateKeyDer::Pkcs8(key_pair.serialize_der().into()),
            )
            .expect("server config");
        tokio_rustls::TlsAcceptor::from(Arc::new(config))
    }

    async fn reply_and_close_bare(io: DuplexStream, reply: &'static [u8]) {
        let mut tls = acceptor().accept(io).await.expect("server handshake");
        tls.write_all(reply).await.expect("reply");
        tls.flush().await.expect("flush");
        drop(tls.into_inner().0);
    }

    fn insecure_client() -> TlsClient {
        let options = TlsClientOptions {
            insecure: true,
            ..Default::default()
        };
        TlsClient::new("localhost", &options).expect("client")
    }

    #[tokio::test]
    async fn a_node_closing_without_close_notify_ends_the_stream() {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let server = tokio::spawn(reply_and_close_bare(server_io, b"tunnel data"));
        let mut stream = insecure_client()
            .connect(client_io)
            .await
            .expect("handshake");
        let mut received = Vec::new();
        stream
            .read_to_end(&mut received)
            .await
            .expect("a bare close ends the stream");
        assert_eq!(received, b"tunnel data");
        server.await.expect("server");
    }

    /// A client that has sent its request and closed its side still gets
    /// the answer through a TCP proxy that ends a session at a FIN. The
    /// stream's `close_notify` tells the server the request is whole; the
    /// FIN that used to follow it made such a proxy drop the reply (through
    /// nginx 1.26 `stream` in front of a Trojan server, six half-closed HTTP
    /// requests of six got nothing back).
    #[tokio::test]
    async fn a_reply_to_a_half_closed_stream_passes_a_proxy_that_ends_at_a_fin() {
        let (client_io, proxy_client) = tokio::io::duplex(16 * 1024);
        let (proxy_server, server_io) = tokio::io::duplex(16 * 1024);
        tokio::spawn(crate::test_support::proxy_ending_at_a_fin(
            proxy_client,
            proxy_server,
        ));
        let server = tokio::spawn(async move {
            let mut tls = acceptor()
                .accept(server_io)
                .await
                .expect("server handshake");
            let mut request = Vec::new();
            tls.read_to_end(&mut request).await.expect("the request");
            tls.write_all(b"reply").await.expect("reply");
            tls.shutdown().await.expect("the server's end");
            request
        });

        let mut stream = insecure_client()
            .connect(client_io)
            .await
            .expect("handshake");
        stream.write_all(b"request").await.expect("request");
        stream.shutdown().await.expect("the client's end");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.expect("the reply");

        assert_eq!(reply, b"reply");
        assert_eq!(server.await.expect("server"), b"request");
    }

    struct Truncated(DuplexStream);

    impl AsyncRead for Truncated {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let filled = buf.filled().len();
            std::task::ready!(Pin::new(&mut self.get_mut().0).poll_read(cx, buf))?;
            if buf.filled().len() == filled {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "lower hop frame truncated",
                )));
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Truncated {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().0).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn an_error_below_the_tls_session_still_fails_the_read() {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let server = tokio::spawn(reply_and_close_bare(server_io, b"tunnel data"));
        let mut stream = insecure_client()
            .connect(Truncated(client_io))
            .await
            .expect("handshake");
        let mut received = Vec::new();
        let error = stream
            .read_to_end(&mut received)
            .await
            .expect_err("the transport's error fails the read");
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(error.to_string(), "lower hop frame truncated");
        assert_eq!(received, b"tunnel data");
        server.await.expect("server");
    }

    #[test]
    fn node_options_convert_typed_tls_settings() {
        let options = TlsClientOptions::from_node(&NodeTlsOptions {
            server_name: Some("front.example".into()),
            insecure: true,
            alpn: Some(vec!["h2".into(), "http/1.1".into()]),
        });
        assert!(options.insecure);
        assert_eq!(options.server_name.as_deref(), Some("front.example"));
        assert_eq!(options.alpn, [b"h2".to_vec(), b"http/1.1".to_vec()]);
    }

    #[tokio::test]
    async fn transport_coalesces_small_reads_and_releases_pool_buffer_when_drained() {
        struct CountingReader {
            data: Vec<u8>,
            pos: usize,
            polls: usize,
        }

        impl AsyncRead for CountingReader {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                self.polls += 1;
                let take = buf.remaining().min(self.data.len() - self.pos);
                let start = self.pos;
                buf.put_slice(&self.data[start..start + take]);
                self.pos += take;
                Poll::Ready(Ok(()))
            }
        }

        let payload: Vec<u8> = (0..(48 * 1024)).map(|i| (i % 251) as u8).collect();
        let mut transport = Transport::new(CountingReader {
            data: payload.clone(),
            pos: 0,
            polls: 0,
        });

        let mut out = Vec::with_capacity(payload.len());
        let mut slice = [0_u8; 4096];
        loop {
            let n = transport.read(&mut slice).await.expect("coalesced read");
            if n == 0 {
                break;
            }
            out.extend_from_slice(&slice[..n]);
        }

        assert_eq!(out, payload);
        assert!(
            transport.read_buf.is_none(),
            "drained transport must return its buffer to the pool"
        );
        assert!(transport.closed);
        assert_eq!(
            transport.io.polls, 2,
            "48 KiB read in twelve 4 KiB slices should take 1 fill poll + 1 EOF poll"
        );
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn server_tls_stream_coalesces_reads_and_normalizes_clean_bare_close() {
        use crate::certificate::server_config_from_pem;
        use crate::test_support::self_signed_pem;

        let (cert_pem, key_pem) = self_signed_pem();
        let cfg =
            server_config_from_pem(cert_pem.as_bytes(), key_pem.as_bytes(), &[b"h2"]).unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(cfg);

        // 1. Clean bare client close without close_notify reads as EOF on ServerTlsStream.
        let (client_io, server_io) = tokio::io::duplex(128 * 1024);
        let payload: Vec<u8> = (0..(48 * 1024)).map(|i| (i % 253) as u8).collect();
        let expected = payload.clone();
        let client_task = tokio::spawn(async move {
            let options = TlsClientOptions {
                insecure: true,
                alpn: vec![b"h2".to_vec()],
                ..Default::default()
            };
            let client = TlsClient::new("localhost", &options).unwrap();
            let mut tls = client.connect(client_io).await.unwrap();
            tls.write_all(&payload).await.unwrap();
            tls.flush().await.unwrap();
            // Half-close raw transport directly without sending TLS close_notify,
            // keeping the read half alive while the server writes post-handshake tickets.
            let mut raw = tls.inner.into_inner().0.io;
            raw.shutdown().await.unwrap();
            raw
        });

        let mut srv = ServerTlsStream::accept(&acceptor, server_io)
            .await
            .expect("server TLS accept");
        assert_eq!(srv.alpn_protocol(), Some(b"h2".as_slice()));
        let mut received = Vec::new();
        srv.read_to_end(&mut received)
            .await
            .expect("clean bare close must normalize to EOF");
        assert_eq!(received, expected);
        assert!(srv.inner.get_ref().0.read_buf.is_none());
        let _client_raw = client_task.await.unwrap();

        // 2. An underlying transport truncation error still fails ServerTlsStream reads.
        let (client_io, server_io) = tokio::io::duplex(32 * 1024);
        let client_task = tokio::spawn(async move {
            let mut tls = insecure_client().connect(client_io).await.unwrap();
            tls.write_all(b"partial").await.unwrap();
            tls.flush().await.unwrap();
            let mut raw = tls.inner.into_inner().0.io;
            raw.shutdown().await.unwrap();
            raw
        });
        let mut srv = ServerTlsStream::accept(&acceptor, Truncated(server_io))
            .await
            .unwrap();
        let mut partial = Vec::new();
        let err = srv.read_to_end(&mut partial).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(err.to_string(), "lower hop frame truncated");
        assert_eq!(partial, b"partial");
        let _client_raw = client_task.await.unwrap();
    }
}
