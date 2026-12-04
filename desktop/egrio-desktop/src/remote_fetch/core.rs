//! HTTP over the Runtime's own outbounds, including before ordinary ingress.
use egrio_core::CoreOutboundStream;
use egrio_runtime::Runtime;
use http_body_util::Empty;
use hyper::body::{Bytes, Incoming};
use hyper::header::HeaderMap;
use hyper::{Request, Response, Uri};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::connect::{Connected, Connection},
    rt::{TokioExecutor, TokioIo},
};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tower_service::Service;

#[derive(Clone)]
struct CoreConnector(Arc<Runtime>);

struct CoreConnection(CoreOutboundStream);

impl Connection for CoreConnection {
    fn connected(&self) -> Connected {
        Connected::new()
    }
}
impl AsyncRead for CoreConnection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl AsyncWrite for CoreConnection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl Service<Uri> for CoreConnector {
    type Response = TokioIo<CoreConnection>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, io::Error>> + Send>>;
    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, uri: Uri) -> Self::Future {
        let runtime = self.0.clone();
        Box::pin(async move {
            let host = uri
                .host()
                .expect("validated download URI host")
                .trim_matches(['[', ']']);
            let port = uri
                .port_u16()
                .unwrap_or(if uri.scheme_str() == Some("https") {
                    443
                } else {
                    80
                });
            runtime
                .connect_outbound(None, host, port)
                .await
                .map(|stream| TokioIo::new(CoreConnection(stream)))
                .map_err(io::Error::other)
        })
    }
}

/// One connection pool over a Runtime's Core.
pub(super) struct Client(
    hyper_util::client::legacy::Client<HttpsConnector<CoreConnector>, Empty<Bytes>>,
);

impl Client {
    pub(super) fn new(runtime: Arc<Runtime>) -> Result<Self, String> {
        let connector = HttpsConnectorBuilder::new()
            .try_with_platform_verifier()
            .map_err(|error| error.to_string())?
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .wrap_connector(CoreConnector(runtime));
        Ok(Self(
            hyper_util::client::legacy::Client::builder(TokioExecutor::new())
                .retry_canceled_requests(false)
                .build(connector),
        ))
    }

    /// The response to a GET of `url`, which the caller admitted, once its
    /// headers arrived.
    pub(super) async fn get(
        &self,
        url: &reqwest::Url,
        headers: &HeaderMap,
    ) -> Result<Response<Incoming>, String> {
        let mut request = Request::get(url.as_str())
            .body(Empty::new())
            .map_err(|error| error.to_string())?;
        *request.headers_mut() = headers.clone();
        self.0.request(request).await.map_err(super::causes)
    }
}
