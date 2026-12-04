use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use egrio_runtime::RuntimeId;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::protocol::{
    protocol_version, ControlEnvelope, ControlErrorCode, ControlRequest, ControlResponse,
    SERVICE_PROTOCOL_MAJOR, SERVICE_PROTOCOL_MINOR,
};
use crate::session::{
    ControlSessionError, ResponseRouter, RoutedResponse, ServiceConnectionHealth,
};
use crate::transport::{
    ControlConnection, ControlTransport, ResponseAttachment, TransportError, TransportErrorKind,
};

/// How long the service has to answer a Hello, which it does as soon as it
/// has read it.
const HELLO_DEADLINE: Duration = Duration::from_secs(10);

/// How long the service has to answer a request. The slowest is the one that
/// opens the tunnel, where the system may first install the adapter's
/// driver. A service that has not answered by then is taken not to be
/// answering at all, and its session ends: a request -- one of a quit's
/// among them -- otherwise waits for as long as the service stays silent,
/// and so does everything queued behind it.
const RESPONSE_DEADLINE: Duration = Duration::from_secs(60);

#[derive(Debug)]
pub struct ControlClient {
    transport: Arc<dyn ControlTransport>,
    runtime_id: RuntimeId,
    hello_deadline: Duration,
    response_deadline: Duration,
    /// The current service session. Once its connection ends (the service
    /// stopped, crashed or was updated), the next request replaces it with a
    /// fresh session, exactly as a restarted app would get one; the service
    /// released the old session's resources with its connection.
    connected: Mutex<Option<Arc<ConnectedClient>>>,
    lifecycle: tokio::sync::Mutex<()>,
    closed: AtomicBool,
}

#[derive(Debug)]
struct ConnectedClient {
    inner: Arc<ClientInner>,
    reader: Mutex<Option<JoinHandle<()>>>,
    closed: AtomicBool,
}

struct CloseConnectionOnDrop(Option<Arc<dyn ControlConnection>>);

impl CloseConnectionOnDrop {
    fn new(connection: Arc<dyn ControlConnection>) -> Self {
        Self(Some(connection))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for CloseConnectionOnDrop {
    fn drop(&mut self) {
        if let Some(connection) = self.0.take() {
            connection.close_now();
        }
    }
}

impl ConnectedClient {
    fn abort_reader(&self) {
        if let Some(reader) = self.reader.lock().expect("control reader mutex").take() {
            reader.abort();
        }
    }
}

impl Drop for ConnectedClient {
    fn drop(&mut self) {
        self.inner.router.disconnect();
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.inner.connection.close_now();
        }
        self.abort_reader();
    }
}

#[derive(Debug)]
struct ClientInner {
    runtime_id: RuntimeId,
    session_id: Uuid,
    connection: Arc<dyn ControlConnection>,
    router: Arc<ResponseRouter>,
    writer: tokio::sync::Mutex<()>,
}

impl ControlClient {
    pub fn deferred(transport: Arc<dyn ControlTransport>, runtime_id: RuntimeId) -> Self {
        Self {
            transport,
            runtime_id,
            hello_deadline: HELLO_DEADLINE,
            response_deadline: RESPONSE_DEADLINE,
            connected: Mutex::new(None),
            lifecycle: tokio::sync::Mutex::new(()),
            closed: AtomicBool::new(false),
        }
    }

    /// The times the service has to answer a Hello and a request, for a
    /// test that waits them out.
    #[doc(hidden)]
    pub fn with_deadlines(mut self, hello: Duration, response: Duration) -> Self {
        self.hello_deadline = hello;
        self.response_deadline = response;
        self
    }

    pub async fn connect(
        transport: Arc<dyn ControlTransport>,
        runtime_id: RuntimeId,
    ) -> Result<Self, TransportError> {
        let client = Self::deferred(transport, runtime_id);
        client.ensure_connected().await?;
        Ok(client)
    }

    fn current(&self) -> Option<Arc<ConnectedClient>> {
        self.connected
            .lock()
            .expect("control session mutex")
            .clone()
    }

    /// The live session, establishing one when there is none yet or the
    /// previous one's connection ended.
    async fn ensure_connected(&self) -> Result<Arc<ConnectedClient>, TransportError> {
        let _lifecycle = self.lifecycle.lock().await;
        if self.closed.load(Ordering::Acquire) {
            return Err(TransportError::disconnected("control client is closed"));
        }
        if let Some(connected) = self.current() {
            if connected.inner.router.health() == ServiceConnectionHealth::Ready {
                return Ok(connected);
            }
        }
        let ended = self.connected.lock().expect("control session mutex").take();
        drop(ended);
        let connected = Arc::new(
            Self::establish(self.transport.clone(), self.runtime_id, self.hello_deadline).await?,
        );
        *self.connected.lock().expect("control session mutex") = Some(connected.clone());
        Ok(connected)
    }

    async fn establish(
        transport: Arc<dyn ControlTransport>,
        runtime_id: RuntimeId,
        hello_deadline: Duration,
    ) -> Result<ConnectedClient, TransportError> {
        let connection = transport.connect().await?;
        let mut cleanup = CloseConnectionOnDrop::new(connection.clone());
        let request_id = Uuid::new_v4();
        let hello = ControlEnvelope {
            protocol: protocol_version(),
            request_id,
            runtime_id,
            session_id: None,
            body: ControlRequest::Hello,
        };
        // A connection can be made to a service that serves nobody: the
        // system takes it for a process that has stopped running its code,
        // and either sending the Hello or waiting for its answer can stall.
        let (response, _attachment) = tokio::time::timeout(hello_deadline, async {
            connection.write_envelope(&hello).await?;
            connection.read_received().await
        })
        .await
        .map_err(|_| {
            TransportError::new(
                TransportErrorKind::ConnectFailed,
                format!(
                    "the Egrio service did not answer within {} seconds of the connection",
                    hello_deadline.as_secs()
                ),
            )
        })??;
        if response.request_id != request_id || response.runtime_id != runtime_id {
            return Err(TransportError::new(
                TransportErrorKind::Protocol,
                "invalid control hello response identity",
            ));
        }
        if response.protocol.major != SERVICE_PROTOCOL_MAJOR
            || (response.protocol.minor < SERVICE_PROTOCOL_MINOR
                && !matches!(response.body, ControlResponse::Error { .. }))
        {
            return Err(TransportError::new(
                TransportErrorKind::Protocol,
                format!("incompatible service protocol {}.{} (client {SERVICE_PROTOCOL_MAJOR}.{SERVICE_PROTOCOL_MINOR})", response.protocol.major, response.protocol.minor),
            ));
        }
        let session_id = match response.body {
            ControlResponse::Hello { session_id, .. }
                if response.session_id == Some(session_id) =>
            {
                session_id
            }
            ControlResponse::Error { code, message } => {
                let kind = match code {
                    ControlErrorCode::IncompatibleVersion => TransportErrorKind::Protocol,
                    _ => TransportErrorKind::Authentication,
                };
                return Err(TransportError::new(kind, message));
            }
            _ => {
                return Err(TransportError::new(
                    TransportErrorKind::Protocol,
                    "control hello did not establish a session",
                ));
            }
        };
        let router = Arc::new(ResponseRouter::new(runtime_id, session_id));
        let inner = Arc::new(ClientInner {
            runtime_id,
            session_id,
            connection,
            router,
            writer: tokio::sync::Mutex::new(()),
        });
        let reader_inner = inner.clone();
        let reader = tokio::spawn(async move {
            loop {
                match reader_inner.connection.read_received().await {
                    Ok((envelope, attachment)) => {
                        let _ = reader_inner
                            .router
                            .dispatch_with_attachment(envelope, attachment);
                    }
                    Err(_) => {
                        reader_inner.router.degrade();
                        break;
                    }
                }
            }
        });
        let connected = ConnectedClient {
            inner,
            reader: Mutex::new(Some(reader)),
            closed: AtomicBool::new(false),
        };
        cleanup.disarm();
        Ok(connected)
    }

    pub fn session_id(&self) -> Option<Uuid> {
        self.current().map(|connected| connected.inner.session_id)
    }

    pub fn health(&self) -> ServiceConnectionHealth {
        self.current()
            .map(|connected| connected.inner.router.health())
            .unwrap_or(ServiceConnectionHealth::Disconnected)
    }

    /// Completes once the current session's connection ends; at once when
    /// there is no live session.
    pub async fn wait_disconnected(&self) {
        let Some(connected) = self.current() else {
            return;
        };
        let mut health = connected.inner.router.subscribe_health();
        if *health.borrow() != ServiceConnectionHealth::Ready {
            return;
        }
        while health.changed().await.is_ok() {
            if *health.borrow() != ServiceConnectionHealth::Ready {
                return;
            }
        }
    }

    pub async fn request(&self, body: ControlRequest) -> Result<ControlResponse, TransportError> {
        let (response, _attachment) = self.request_with_attachment(body).await?;
        Ok(response)
    }

    /// Sends `body` and returns its response together with any descriptor
    /// that rode that exact response frame.
    #[cfg(unix)]
    pub async fn request_with_descriptor(
        &self,
        body: ControlRequest,
    ) -> Result<(ControlResponse, Option<std::os::fd::OwnedFd>), TransportError> {
        let (response, mut attachment) = self.request_with_attachment(body).await?;
        Ok((response, attachment.take_descriptor()))
    }

    /// Sends `body` and returns its response together with any RAII OS
    /// attachment that accompanied it.
    pub async fn request_with_attachment(
        &self,
        body: ControlRequest,
    ) -> Result<(ControlResponse, ResponseAttachment), TransportError> {
        let routed = self.exchange(body).await?;
        Ok((routed.envelope.body, routed.attachment))
    }

    async fn exchange(&self, body: ControlRequest) -> Result<RoutedResponse, TransportError> {
        let connected = self.ensure_connected().await?;
        let request_id = Uuid::new_v4();
        let receiver = connected
            .inner
            .router
            .register(request_id)
            .map_err(session_error)?;
        let mut guard = PendingRequestGuard {
            router: &connected.inner.router,
            request_id,
            armed: true,
        };
        let envelope = ControlEnvelope {
            protocol: protocol_version(),
            request_id,
            runtime_id: connected.inner.runtime_id,
            session_id: Some(connected.inner.session_id),
            body,
        };
        let outcome = tokio::time::timeout(self.response_deadline, async {
            {
                let _writer = connected.inner.writer.lock().await;
                connected.inner.connection.write_envelope(&envelope).await?;
            }
            receiver
                .await
                .map_err(|error| TransportError::disconnected(error.to_string()))?
                .map_err(session_error)
        })
        .await;
        let Ok(result) = outcome else {
            // The session ends with its connection: closing the transport
            // interrupts any blocked writer, the service (if still running)
            // releases what the session held, and queued requests fail with
            // this one. The next request opens a fresh session.
            guard.armed = false;
            connected.inner.router.cancel(request_id);
            connected.inner.router.degrade();
            if !connected.closed.swap(true, Ordering::AcqRel) {
                connected.inner.connection.close_now();
            }
            return Err(TransportError::disconnected(format!(
                "the Egrio service did not answer a request within {} seconds",
                self.response_deadline.as_secs()
            )));
        };
        let response = result?;
        guard.armed = false;
        drop(guard);
        Ok(response)
    }

    pub async fn close(&self) -> Result<(), TransportError> {
        let _lifecycle = self.lifecycle.lock().await;
        self.closed.store(true, Ordering::Release);
        let Some(connected) = self.connected.lock().expect("control session mutex").take() else {
            return Ok(());
        };
        connected.inner.router.disconnect();
        let close_result = if !connected.closed.swap(true, Ordering::AcqRel) {
            connected.inner.connection.close().await
        } else {
            Ok(())
        };
        connected.abort_reader();
        close_result
    }
}

struct PendingRequestGuard<'a> {
    router: &'a ResponseRouter,
    request_id: Uuid,
    armed: bool,
}

impl Drop for PendingRequestGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.router.cancel(self.request_id);
        }
    }
}

fn session_error(error: ControlSessionError) -> TransportError {
    TransportError::new(TransportErrorKind::Protocol, error.to_string())
}
