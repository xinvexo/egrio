//! Composable server security (`Plain`, `TLS`, `REALITY`) and stream transport
//! (`TCP`, `WebSocket`, `gRPC`) carriers shared by stream-based server inbounds
//! (`VLESS` and `Trojan`).

pub(crate) mod grpc;
pub(crate) mod ws;

use std::sync::Arc;

use arc_swap::ArcSwap;
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;

use crate::inbound::acceptor::{BoxedInboundStream, InboundAcceptor, InboundSession};
use crate::tls::reality_server::{RealityAcceptOutcome, RealityServer};
use crate::tls::{ServerTlsStream, SpliceableStream, UnbufferedServerTlsStream};

pub(crate) use grpc::{
    run_grpc_listener, ComposedGrpcInbound, GrpcServerConfig, GrpcServerSecurity,
};
pub(crate) use ws::{accept_ws, WsServerConfig};

/// Outer encryption layer for a per-connection (`TCP` or `WebSocket`) stream
/// inbound.
#[derive(Clone)]
pub(crate) enum ServerStreamSecurity {
    Plain,
    Tls(TlsAcceptor),
    SpliceableTls(Arc<rustls::ServerConfig>),
    Reality(Arc<RealityServer>),
}

/// Composed per-connection (`TCP` or `WebSocket`) stream inbound wrapping an
/// inner protocol acceptor (`Trojan` preamble or `VLESS` header).
#[derive(Clone)]
pub(crate) struct ComposedStreamInbound {
    pub(crate) security: Arc<ArcSwap<ServerStreamSecurity>>,
    pub(crate) ws: Option<WsServerConfig>,
    pub(crate) protocol: Arc<dyn ServerProtocolAcceptor>,
}

impl ComposedStreamInbound {
    pub(crate) fn new(
        security: ServerStreamSecurity,
        ws: Option<WsServerConfig>,
        protocol: Arc<dyn ServerProtocolAcceptor>,
    ) -> Self {
        Self::with_shared_security(Arc::new(ArcSwap::from_pointee(security)), ws, protocol)
    }

    pub(crate) fn with_shared_security(
        security: Arc<ArcSwap<ServerStreamSecurity>>,
        ws: Option<WsServerConfig>,
        protocol: Arc<dyn ServerProtocolAcceptor>,
    ) -> Self {
        Self {
            security,
            ws,
            protocol,
        }
    }
}

/// Protocol-layer server acceptor over an already-decrypted stream or
/// [`SpliceableStream`] (so `VLESS` Vision receives a `Box<dyn SpliceableStream>`
/// when running over `TCP + TLS 1.3 / REALITY`, while `WS` / plain `TCP` /
/// `Trojan` receive a `BoxedInboundStream`).
pub(crate) trait ServerProtocolAcceptor: InboundAcceptor {
    fn accept_spliceable(
        &self,
        io: Box<dyn SpliceableStream>,
    ) -> crate::inbound::acceptor::InboundFuture<'_, InboundSession> {
        self.accept(Box::new(io))
    }
}

impl ComposedStreamInbound {
    pub(crate) async fn accept(&self, client: TcpStream) -> Result<InboundSession, String> {
        let security = self.security.load_full();
        match (security.as_ref(), &self.ws) {
            (ServerStreamSecurity::Plain, None) => self.protocol.accept(Box::new(client)).await,
            (ServerStreamSecurity::Plain, Some(ws_cfg)) => {
                let ws_stream = accept_ws(client, ws_cfg).await?;
                self.protocol.accept(ws_stream).await
            }
            (ServerStreamSecurity::Tls(tls), None) => {
                let tls_stream = ServerTlsStream::accept(tls, client)
                    .await
                    .map_err(|error| format!("server TLS handshake failed: {error}"))?;
                self.protocol.accept(Box::new(tls_stream)).await
            }
            (ServerStreamSecurity::Tls(tls), Some(ws_cfg)) => {
                let tls_stream = ServerTlsStream::accept(tls, client)
                    .await
                    .map_err(|error| format!("server TLS handshake failed: {error}"))?;
                let ws_stream = accept_ws(tls_stream, ws_cfg).await?;
                self.protocol.accept(ws_stream).await
            }
            (ServerStreamSecurity::SpliceableTls(tls_cfg), None) => {
                let tls_stream = UnbufferedServerTlsStream::accept(client, Arc::clone(tls_cfg))
                    .await
                    .map_err(|error| format!("server TLS 1.3 handshake failed: {error}"))?;
                self.protocol.accept_spliceable(Box::new(tls_stream)).await
            }
            (ServerStreamSecurity::SpliceableTls(_), Some(_)) => {
                Err("spliceable TLS 1.3 cannot be combined with WebSocket framing".into())
            }
            (ServerStreamSecurity::Reality(reality), None) => match reality.accept(client).await? {
                RealityAcceptOutcome::Authenticated(stream) => {
                    self.protocol.accept_spliceable(Box::new(stream)).await
                }
                RealityAcceptOutcome::Camouflage(relay) => Ok(InboundSession::Camouflage(relay)),
            },
            (ServerStreamSecurity::Reality(reality), Some(ws_cfg)) => {
                match reality.accept(client).await? {
                    RealityAcceptOutcome::Authenticated(stream) => {
                        let ws_stream: BoxedInboundStream = accept_ws(stream, ws_cfg).await?;
                        self.protocol.accept(ws_stream).await
                    }
                    RealityAcceptOutcome::Camouflage(relay) => {
                        Ok(InboundSession::Camouflage(relay))
                    }
                }
            }
        }
    }
}
