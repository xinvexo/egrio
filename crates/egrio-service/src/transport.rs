use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::framing::FrameError;
use crate::protocol::{ControlEnvelope, ControlRequest, ControlResponse};

pub type ControlFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, TransportError>> + Send + 'a>>;

/// OS handles or file descriptors that rode a control response into the
/// client process. Dropping an unclaimed attachment closes them immediately.
#[derive(Debug, Default)]
pub struct ResponseAttachment {
    #[cfg(unix)]
    descriptor: Option<std::os::fd::OwnedFd>,
    #[cfg(windows)]
    windows_handles: Option<[Option<crate::windows::OwnedHandle>; 5]>,
}

impl ResponseAttachment {
    #[must_use]
    pub const fn none() -> Self {
        Self {
            #[cfg(unix)]
            descriptor: None,
            #[cfg(windows)]
            windows_handles: None,
        }
    }

    #[cfg(unix)]
    #[must_use]
    pub fn from_descriptor(descriptor: std::os::fd::OwnedFd) -> Self {
        Self {
            descriptor: Some(descriptor),
        }
    }

    #[cfg(unix)]
    pub fn take_descriptor(&mut self) -> Option<std::os::fd::OwnedFd> {
        self.descriptor.take()
    }

    #[cfg(windows)]
    #[must_use]
    pub(crate) fn from_windows_handles(handles: [Option<crate::windows::OwnedHandle>; 5]) -> Self {
        Self {
            windows_handles: Some(handles),
        }
    }

    #[cfg(windows)]
    pub(crate) fn take_windows_handles(
        &mut self,
    ) -> Option<[Option<crate::windows::OwnedHandle>; 5]> {
        self.windows_handles.take()
    }
}

pub trait ControlTransport: Send + Sync + fmt::Debug {
    fn connect(&self) -> ControlFuture<'_, Arc<dyn ControlConnection>>;
}

pub trait ControlConnection: Send + Sync + fmt::Debug {
    fn read_envelope(&self) -> ControlFuture<'_, ControlEnvelope<ControlResponse>>;
    fn write_envelope<'a>(
        &'a self,
        envelope: &'a ControlEnvelope<ControlRequest>,
    ) -> ControlFuture<'a, ()>;
    fn close_now(&self);

    /// Reads the next response together with any OS descriptor or handle
    /// attachment that accompanied it.
    fn read_received(
        &self,
    ) -> ControlFuture<'_, (ControlEnvelope<ControlResponse>, ResponseAttachment)> {
        Box::pin(async move {
            let envelope = self.read_envelope().await?;
            Ok((envelope, ResponseAttachment::none()))
        })
    }

    fn close(&self) -> ControlFuture<'_, ()> {
        self.close_now();
        Box::pin(async { Ok(()) })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportErrorKind {
    ConnectFailed,
    PossiblyDelivered,
    Protocol,
    Authentication,
    Disconnected,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportError {
    kind: TransportErrorKind,
    message: String,
}

impl TransportError {
    pub fn new(kind: TransportErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub fn possibly_delivered(message: impl Into<String>) -> Self {
        Self::new(TransportErrorKind::PossiblyDelivered, message)
    }

    pub fn disconnected(message: impl Into<String>) -> Self {
        Self::new(TransportErrorKind::Disconnected, message)
    }

    pub const fn kind(&self) -> TransportErrorKind {
        self.kind
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.message.fmt(formatter)
    }
}

impl std::error::Error for TransportError {}

#[cfg(any(unix, windows))]
pub(crate) fn frame_read_error(error: FrameError) -> TransportError {
    let kind = match error {
        FrameError::Io(_) => TransportErrorKind::Disconnected,
        FrameError::Json(_) | FrameError::InvalidLength(_) => TransportErrorKind::Protocol,
    };
    TransportError::new(kind, error.to_string())
}

#[cfg(any(unix, windows))]
pub(crate) fn frame_write_error(error: FrameError) -> TransportError {
    let kind = match error {
        FrameError::Io(_) => TransportErrorKind::PossiblyDelivered,
        FrameError::Json(_) | FrameError::InvalidLength(_) => TransportErrorKind::Protocol,
    };
    TransportError::new(kind, error.to_string())
}
