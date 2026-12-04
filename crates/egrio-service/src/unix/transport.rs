//! Control transport over a Unix domain stream socket.
//!
//! The service socket is connectable by every local user; each connection
//! is authorized by the service's [`PeerPolicy`] from what the kernel
//! recorded of the peer at `connect(2)`: the uids allowed at installation on
//! Linux (`SO_PEERCRED`, unix(7)), the peer's code signature on macOS. An
//! unauthorized peer's hello is answered with an authentication error and
//! the connection ends; it has two seconds to send that hello whole, and at
//! most sixteen such peers are waiting at once, so a process that may not
//! use the service cannot hold its threads.
//!
//! A response may carry one descriptor (`SCM_RIGHTS`, unix(7) and unix(4)):
//! it rides the first bytes of that response's frame, and the desktop's
//! reader keeps it until the caller of the request takes it.

use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::framing::{encode_frame, read_frame, write_frame, FrameError};
use crate::protocol::{
    protocol_version, ControlEnvelope, ControlErrorCode, ControlRequest, ControlResponse,
};
use crate::session::{ControlRequestHandler, ControlServerSession};
use crate::transport::{
    frame_read_error, frame_write_error, ControlConnection, ControlFuture, ControlTransport,
    ResponseAttachment, TransportError, TransportErrorKind,
};

/// The peer process as the kernel recorded it at `connect(2)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerCredentials {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

/// Reads `SO_PEERCRED` from a connected Unix stream socket (socket(7),
/// unix(7)).
#[cfg(target_os = "linux")]
pub fn peer_credentials(stream: &UnixStream) -> io::Result<PeerCredentials> {
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::from_mut(&mut credentials).cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(PeerCredentials {
        pid: credentials.pid,
        uid: credentials.uid,
        gid: credentials.gid,
    })
}

/// The peer's effective ids (getpeereid(3)) and its process id
/// (sys/un.h `LOCAL_PEERPID`).
#[cfg(target_os = "macos")]
pub fn peer_credentials(stream: &UnixStream) -> io::Result<PeerCredentials> {
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: getpeereid writes the two ids.
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut pid: libc::pid_t = 0;
    let mut length = std::mem::size_of_val(&pid) as libc::socklen_t;
    // SAFETY: getsockopt writes one pid_t.
    let got = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            std::ptr::from_mut(&mut pid).cast(),
            &mut length,
        )
    };
    if got != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(PeerCredentials { pid, uid, gid })
}

/// Who may control the service, decided per connection.
pub trait PeerPolicy: Send + Sync + std::fmt::Debug {
    /// Why `peer` may not control the service, if it may not.
    fn authorize(&self, stream: &UnixStream, peer: &PeerCredentials) -> Result<(), String>;
}

/// The desktop's side: connects to the service socket.
#[derive(Clone, Debug)]
pub struct UnixSocketTransport {
    path: PathBuf,
}

impl UnixSocketTransport {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl ControlTransport for UnixSocketTransport {
    fn connect(&self) -> ControlFuture<'_, Arc<dyn ControlConnection>> {
        let path = self.path.clone();
        Box::pin(async move {
            let stream = tokio::task::spawn_blocking(move || {
                UnixStream::connect(&path).map_err(|error| {
                    TransportError::new(
                        TransportErrorKind::ConnectFailed,
                        format!(
                            "failed to connect to the Egrio service at {}: {error}",
                            path.display()
                        ),
                    )
                })
            })
            .await
            .map_err(|error| {
                TransportError::new(
                    TransportErrorKind::ConnectFailed,
                    format!("Unix socket connect task failed: {error}"),
                )
            })??;
            let connection: Arc<dyn ControlConnection> =
                Arc::new(UnixSocketConnection::new(stream)?);
            Ok(connection)
        })
    }
}

#[derive(Debug)]
struct UnixSocketConnection {
    reader: Arc<Mutex<DescriptorReader>>,
    writer: Arc<Mutex<UnixStream>>,
    /// Shuts the socket down without waiting for a reader blocked in a
    /// frame read, which holds the reader lock.
    control: UnixStream,
    closed: Arc<AtomicBool>,
}

impl UnixSocketConnection {
    fn new(stream: UnixStream) -> Result<Self, TransportError> {
        let clone = |stream: &UnixStream| {
            stream.try_clone().map_err(|error| {
                TransportError::new(TransportErrorKind::ConnectFailed, error.to_string())
            })
        };
        Ok(Self {
            reader: Arc::new(Mutex::new(DescriptorReader {
                stream: clone(&stream)?,
                frame_descriptors: Vec::new(),
            })),
            control: clone(&stream)?,
            writer: Arc::new(Mutex::new(stream)),
            closed: Arc::new(AtomicBool::new(false)),
        })
    }
}

impl Drop for UnixSocketConnection {
    fn drop(&mut self) {
        self.close_now();
    }
}

impl ControlConnection for UnixSocketConnection {
    fn read_envelope(&self) -> ControlFuture<'_, ControlEnvelope<ControlResponse>> {
        Box::pin(async move {
            let (envelope, _attachment) = self.read_received().await?;
            Ok(envelope)
        })
    }

    fn read_received(
        &self,
    ) -> ControlFuture<'_, (ControlEnvelope<ControlResponse>, ResponseAttachment)> {
        let reader = Arc::clone(&self.reader);
        let closed = Arc::clone(&self.closed);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let mut reader = reader.lock().expect("Unix socket reader mutex");
                reader.frame_descriptors.clear();
                let result = read_frame::<_, ControlEnvelope<ControlResponse>>(&mut *reader);
                let mut descriptors = std::mem::take(&mut reader.frame_descriptors);
                match result {
                    Ok(Some(envelope)) => {
                        if descriptors.len() > 1 {
                            return Err(TransportError::new(
                                TransportErrorKind::Protocol,
                                "control response carried multiple ancillary descriptors",
                            ));
                        }
                        let attachment = match descriptors.pop() {
                            Some(descriptor) => ResponseAttachment::from_descriptor(descriptor),
                            None => ResponseAttachment::none(),
                        };
                        Ok((envelope, attachment))
                    }
                    Ok(None) => Err(TransportError::disconnected(
                        "Egrio service closed the connection",
                    )),
                    Err(_) if closed.load(Ordering::Acquire) => Err(TransportError::disconnected(
                        "Unix socket control connection closed",
                    )),
                    Err(error) => Err(frame_read_error(error)),
                }
            })
            .await
            .map_err(|error| {
                TransportError::disconnected(format!("Unix socket read task failed: {error}"))
            })?
        })
    }

    fn write_envelope<'a>(
        &'a self,
        envelope: &'a ControlEnvelope<ControlRequest>,
    ) -> ControlFuture<'a, ()> {
        let writer = Arc::clone(&self.writer);
        let closed = Arc::clone(&self.closed);
        let envelope = envelope.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                if closed.load(Ordering::Acquire) {
                    return Err(TransportError::disconnected(
                        "Unix socket control connection closed",
                    ));
                }
                let mut writer = writer.lock().expect("Unix socket writer mutex");
                write_frame(&mut *writer, &envelope).map_err(frame_write_error)
            })
            .await
            .map_err(|error| {
                TransportError::possibly_delivered(format!(
                    "Unix socket write task failed: {error}"
                ))
            })?
        })
    }

    fn close_now(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let _ = self.control.shutdown(std::net::Shutdown::Both);
        }
    }
}

/// Reads one response frame, staging descriptors until the frame decodes whole.
#[derive(Debug)]
struct DescriptorReader {
    stream: UnixStream,
    frame_descriptors: Vec<OwnedFd>,
}

impl Read for DescriptorReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        receive(&self.stream, buffer, &mut self.frame_descriptors)
    }
}

/// Room for the descriptors one response may carry, with headroom so a
/// misbehaving peer's extras are received and closed instead of truncated.
const ANCILLARY_DESCRIPTORS: usize = 4;
const ANCILLARY_SPACE: usize =
    unsafe { libc::CMSG_SPACE((ANCILLARY_DESCRIPTORS * std::mem::size_of::<RawFd>()) as u32) }
        as usize;

/// `cmsghdr`-aligned ancillary data (cmsg(3)).
#[repr(C)]
union Ancillary {
    bytes: [u8; ANCILLARY_SPACE],
    _align: libc::cmsghdr,
}

/// One `recvmsg` into `buffer`; descriptors that came with it are pushed to
/// `descriptors`, close-on-exec.
fn receive(
    stream: &UnixStream,
    buffer: &mut [u8],
    descriptors: &mut Vec<OwnedFd>,
) -> io::Result<usize> {
    let mut data = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast(),
        iov_len: buffer.len(),
    };
    let mut ancillary = Ancillary {
        bytes: [0; ANCILLARY_SPACE],
    };
    // SAFETY: an all-zero msghdr is valid before its fields are set.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut data;
    message.msg_iovlen = 1;
    message.msg_control = std::ptr::from_mut(&mut ancillary).cast();
    message.msg_controllen = ANCILLARY_SPACE as _;
    let received = loop {
        // SAFETY: `message` points at live buffers.
        let received = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut message, 0) };
        if received >= 0 {
            break received as usize;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    };
    // SAFETY: recvmsg filled `message` and its ancillary buffer.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            if (*header).cmsg_level == libc::SOL_SOCKET && (*header).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(header).cast::<RawFd>();
                let length = (*header).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                for index in 0..length / std::mem::size_of::<RawFd>() {
                    let descriptor = OwnedFd::from_raw_fd(data.add(index).read_unaligned());
                    libc::fcntl(descriptor.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
                    descriptors.push(descriptor);
                }
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
    }
    Ok(received)
}

/// Writes `bytes`, the first of them carrying `descriptor`.
fn send_with_descriptor(
    stream: &UnixStream,
    bytes: &[u8],
    descriptor: BorrowedFd<'_>,
) -> io::Result<()> {
    let one = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    let mut ancillary = Ancillary {
        bytes: [0; ANCILLARY_SPACE],
    };
    let mut data = libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    };
    // SAFETY: an all-zero msghdr is valid before its fields are set.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut data;
    message.msg_iovlen = 1;
    message.msg_control = std::ptr::from_mut(&mut ancillary).cast();
    message.msg_controllen = one as _;
    // SAFETY: the ancillary buffer holds one cmsghdr plus one descriptor.
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&message);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
        libc::CMSG_DATA(header)
            .cast::<RawFd>()
            .write_unaligned(descriptor.as_raw_fd());
    }
    let sent = loop {
        // SAFETY: `message` points at live buffers. A peer that went away is
        // an error: Rust programs ignore SIGPIPE.
        let sent = unsafe { libc::sendmsg(stream.as_raw_fd(), &message, 0) };
        if sent > 0 {
            break sent as usize;
        }
        let error = io::Error::last_os_error();
        if sent == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "the response was not sent",
            ));
        }
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    };
    (&*stream).write_all(&bytes[sent..])
}

/// How long a peer the policy refused has to send the request its refusal
/// answers, and to take the answer. The socket is connectable by every local
/// user and the service gives each connection a thread, so a refused peer
/// that sent nothing held that thread for as long as it liked.
const REFUSED_PEER_TIMEOUT: Duration = Duration::from_secs(2);

/// A refused peer's stream, read until `deadline`: each read waits for what
/// is left of the time. The socket's receive timeout alone bounds one read
/// (`SO_RCVTIMEO`, socket(7) and setsockopt(2)), so a peer sending its
/// request a byte at a time would have that long for every byte of a frame
/// that may be a mebibyte.
struct UntilDeadline<'a> {
    stream: &'a UnixStream,
    deadline: Instant,
}

impl Read for UntilDeadline<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let left = self
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or(io::ErrorKind::TimedOut)?;
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(buffer)
    }
}

/// Refused peers that may be waiting for their answer at once; past it a
/// refused peer is dropped unanswered. With the time above, this bounds the
/// threads a process that may not use the service can hold in it. Peers the
/// policy accepts are not counted: they are the user the service runs for.
const REFUSED_PEERS: usize = 16;

/// One of the [`REFUSED_PEERS`] places, held until the connection ends.
#[derive(Debug)]
struct RefusedPlace {
    taken: Arc<AtomicUsize>,
    /// When the peer's request must have arrived whole.
    deadline: Instant,
}

impl RefusedPlace {
    fn take(taken: &Arc<AtomicUsize>, time: Duration) -> Option<Self> {
        taken
            .try_update(Ordering::AcqRel, Ordering::Acquire, |taken| {
                (taken < REFUSED_PEERS).then_some(taken + 1)
            })
            .ok()
            .map(|_| Self {
                taken: Arc::clone(taken),
                deadline: Instant::now() + time,
            })
    }
}

impl Drop for RefusedPlace {
    fn drop(&mut self) {
        self.taken.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The service's side: accepts control connections and authorizes them.
#[derive(Debug)]
pub struct UnixSocketListener {
    listener: UnixListener,
    policy: Arc<dyn PeerPolicy>,
    refused: Arc<AtomicUsize>,
    refused_timeout: Duration,
}

impl UnixSocketListener {
    /// Binds `path`, connectable by every local user: `policy` authorizes
    /// each connection.
    pub fn bind(path: &Path, policy: Arc<dyn PeerPolicy>) -> io::Result<Self> {
        Ok(Self {
            listener: bind_world_connectable(path)?,
            policy,
            refused: Arc::default(),
            refused_timeout: REFUSED_PEER_TIMEOUT,
        })
    }

    pub fn accept(&self) -> Result<UnixServerConnection, TransportError> {
        let (stream, _) = self.listener.accept().map_err(|error| {
            TransportError::new(TransportErrorKind::ConnectFailed, error.to_string())
        })?;
        let peer = peer_credentials(&stream).map_err(|error| {
            TransportError::new(
                TransportErrorKind::Authentication,
                format!("failed to read the peer credentials: {error}"),
            )
        })?;
        let authorized = self.policy.authorize(&stream, &peer);
        let refused = match &authorized {
            Ok(()) => None,
            Err(_) => {
                let place =
                    RefusedPlace::take(&self.refused, self.refused_timeout).ok_or_else(|| {
                        TransportError::new(
                            TransportErrorKind::Authentication,
                            "too many refused peers are waiting for their answer",
                        )
                    })?;
                // The request is read until the place's deadline; a peer
                // that never reads would park the write of its refusal
                // instead.
                stream
                    .set_write_timeout(Some(self.refused_timeout))
                    .map_err(|error| {
                        TransportError::new(TransportErrorKind::ConnectFailed, error.to_string())
                    })?;
                Some(place)
            }
        };
        let reader = stream.try_clone().map_err(|error| {
            TransportError::new(TransportErrorKind::ConnectFailed, error.to_string())
        })?;
        Ok(UnixServerConnection {
            authorized,
            peer,
            reader: Mutex::new(reader),
            writer: Mutex::new(stream),
            refused,
        })
    }
}

/// One accepted control connection.
#[derive(Debug)]
pub struct UnixServerConnection {
    peer: PeerCredentials,
    authorized: Result<(), String>,
    reader: Mutex<UnixStream>,
    writer: Mutex<UnixStream>,
    /// A refused peer's place among those being answered.
    refused: Option<RefusedPlace>,
}

impl UnixServerConnection {
    pub fn peer(&self) -> PeerCredentials {
        self.peer
    }

    pub fn is_authorized(&self) -> bool {
        self.authorized.is_ok()
    }

    fn read_request(&self) -> Result<Option<ControlEnvelope<ControlRequest>>, TransportError> {
        let mut reader = self.reader.lock().expect("Unix socket server reader mutex");
        match &self.refused {
            None => read_frame(&mut *reader),
            Some(place) => read_frame(&mut UntilDeadline {
                stream: &reader,
                deadline: place.deadline,
            }),
        }
        .map_err(frame_read_error)
    }

    fn write_response(
        &self,
        response: &ControlEnvelope<ControlResponse>,
        descriptor: Option<OwnedFd>,
    ) -> Result<(), TransportError> {
        let mut writer = self.writer.lock().expect("Unix socket server writer mutex");
        let Some(descriptor) = descriptor else {
            return write_frame(&mut *writer, response).map_err(frame_write_error);
        };
        let frame = encode_frame(response).map_err(frame_write_error)?;
        send_with_descriptor(&writer, &frame, std::os::fd::AsFd::as_fd(&descriptor))
            .map_err(|error| frame_write_error(FrameError::Io(error)))
    }

    /// Serves one request; `Ok(false)` ends the connection. An unauthorized
    /// peer gets an authentication error for its first request and nothing
    /// else.
    pub fn serve_once(
        &self,
        session: &ControlServerSession,
        handler: &dyn ControlRequestHandler,
    ) -> Result<bool, TransportError> {
        let Some(request) = self.read_request()? else {
            return Ok(false);
        };
        if let Err(reason) = &self.authorized {
            let refusal = ControlEnvelope {
                protocol: protocol_version(),
                request_id: request.request_id,
                runtime_id: request.runtime_id,
                session_id: None,
                body: ControlResponse::Error {
                    code: ControlErrorCode::AuthenticationFailed,
                    message: reason.clone(),
                },
            };
            let _ = self.write_response(&refusal, None);
            return Ok(false);
        }
        let response = session.handle(request, handler);
        if let Err(error) = self.write_response(&response, handler.take_descriptor()) {
            handler.response_failed(&response.body);
            return Err(error);
        }
        Ok(true)
    }

    /// Serves a control session on this connection until it closes or fails.
    pub fn serve(&self, handler: &dyn ControlRequestHandler) {
        let session = ControlServerSession::new();
        loop {
            match self.serve_once(&session, handler) {
                Ok(true) => {}
                Ok(false) => break,
                Err(error) => {
                    eprintln!("egrio-service: control request failed: {error}");
                    break;
                }
            }
        }
    }
}

/// Binds a service socket at `path`, replacing a stale socket file, and
/// lets every local user connect; each service authorizes its peers.
pub fn bind_world_connectable(path: &Path) -> io::Result<UnixListener> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use egrio_runtime::{CapabilityKind, CapabilityOperationReport, RuntimeId};

    use super::*;
    use crate::client::ControlClient;

    /// Serves the listed uids.
    #[derive(Debug)]
    struct AllowedUids(Vec<u32>);

    impl PeerPolicy for AllowedUids {
        fn authorize(&self, _stream: &UnixStream, peer: &PeerCredentials) -> Result<(), String> {
            if self.0.contains(&peer.uid) {
                Ok(())
            } else {
                Err(format!("uid {} is not allowed", peer.uid))
            }
        }
    }

    #[derive(Debug)]
    struct TestHandler;

    impl ControlRequestHandler for TestHandler {
        fn handle(
            &self,
            request: ControlRequest,
        ) -> Result<ControlResponse, (ControlErrorCode, String)> {
            match request {
                ControlRequest::Apply { capability, .. } => {
                    Ok(ControlResponse::Operation(CapabilityOperationReport {
                        capability,
                        changed: true,
                        verified: true,
                    }))
                }
                _ => Err((ControlErrorCode::UnsupportedMethod, "test handler".into())),
            }
        }
    }

    fn socket_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("egrio-{name}-{}.sock", std::process::id()))
    }

    /// Serves every connection on its own thread until the listener drops.
    fn serve(listener: UnixSocketListener) {
        std::thread::spawn(move || {
            while let Ok(connection) = listener.accept() {
                std::thread::spawn(move || {
                    connection.serve(&TestHandler);
                });
            }
        });
    }

    fn own_uid() -> u32 {
        unsafe { libc::geteuid() }
    }

    /// The socket takes connections from every local user and each gets a
    /// thread, so a peer the policy refuses must not be able to keep one: it
    /// has a bounded time to send the request its refusal answers.
    #[test]
    fn a_refused_peer_that_sends_nothing_is_dropped_when_its_time_is_up() {
        let path = socket_path("refused-silent");
        let mut listener = UnixSocketListener::bind(&path, Arc::new(AllowedUids(vec![]))).unwrap();
        listener.refused_timeout = Duration::from_millis(50);
        let silent = UnixStream::connect(&path).unwrap();
        let connection = listener.accept().expect("a refused peer is still answered");
        assert!(!connection.is_authorized());

        let session = ControlServerSession::new();
        let started = std::time::Instant::now();
        let served = connection.serve_once(&session, &TestHandler);
        assert!(
            served.is_err(),
            "the read gave up on the silent peer: {served:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        drop(silent);
        let _ = std::fs::remove_file(path);
    }

    /// The time is for the whole request, not for each read of it: a
    /// refused peer that sends its request a byte at a time, each well
    /// within the time, is dropped when the time is up all the same.
    #[test]
    fn a_refused_peer_that_trickles_its_request_is_dropped_when_its_time_is_up() {
        let path = socket_path("refused-trickle");
        let mut listener = UnixSocketListener::bind(&path, Arc::new(AllowedUids(vec![]))).unwrap();
        listener.refused_timeout = Duration::from_millis(200);
        let mut trickle = UnixStream::connect(&path).unwrap();
        let connection = listener.accept().expect("a refused peer is still answered");
        let peer = std::thread::spawn(move || {
            // A frame of a thousand bytes, of which one arrives every
            // twenty milliseconds for two seconds.
            let _ = trickle.write_all(&1000_u32.to_le_bytes());
            for _ in 0..100 {
                if trickle.write_all(b" ").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });

        let session = ControlServerSession::new();
        let started = std::time::Instant::now();
        let served = connection.serve_once(&session, &TestHandler);
        let took = started.elapsed();
        assert!(served.is_err(), "the read gave up on the peer: {served:?}");
        assert!(
            took < Duration::from_secs(1),
            "the peer held the thread for {took:?}"
        );
        drop(connection);
        peer.join().unwrap();
        let _ = std::fs::remove_file(path);
    }

    /// Past the bound a refused peer is dropped unanswered, and a place comes
    /// back when a refused connection ends; peers the policy accepts are not
    /// counted.
    #[test]
    fn refused_peers_wait_for_their_answer_in_bounded_number() {
        let path = socket_path("refused-bound");
        let listener = UnixSocketListener::bind(&path, Arc::new(AllowedUids(vec![]))).unwrap();
        let mut peers = Vec::new();
        let mut held = Vec::new();
        for _ in 0..REFUSED_PEERS {
            peers.push(UnixStream::connect(&path).unwrap());
            held.push(listener.accept().expect("a place is free"));
        }
        peers.push(UnixStream::connect(&path).unwrap());
        let over = listener.accept().expect_err("no place is left");
        assert_eq!(over.kind(), TransportErrorKind::Authentication);

        held.pop();
        peers.push(UnixStream::connect(&path).unwrap());
        assert!(listener.accept().is_ok(), "the place came back");
        let _ = std::fs::remove_file(path);

        let path = socket_path("accepted-unbounded");
        let listener =
            UnixSocketListener::bind(&path, Arc::new(AllowedUids(vec![own_uid()]))).unwrap();
        let mut accepted = Vec::new();
        for _ in 0..REFUSED_PEERS + 4 {
            peers.push(UnixStream::connect(&path).unwrap());
            accepted.push(listener.accept().expect("an accepted peer takes no place"));
        }
        assert!(accepted.iter().all(UnixServerConnection::is_authorized));
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_allowed_peer_runs_a_control_session_over_the_socket() {
        let path = socket_path("allowed");
        serve(UnixSocketListener::bind(&path, Arc::new(AllowedUids(vec![own_uid()]))).unwrap());
        let client =
            ControlClient::connect(Arc::new(UnixSocketTransport::new(&path)), RuntimeId::new())
                .await
                .expect("an allowed uid completes the hello");
        let answer = client
            .request(ControlRequest::Apply {
                capability: CapabilityKind::Dns,
                settings: serde_json::json!({}),
            })
            .await
            .unwrap();
        assert!(matches!(
            answer,
            ControlResponse::Operation(CapabilityOperationReport { changed: true, .. })
        ));
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_peer_outside_the_allowed_uids_is_refused_at_hello() {
        let path = socket_path("refused");
        let stranger = own_uid().wrapping_add(1);
        serve(UnixSocketListener::bind(&path, Arc::new(AllowedUids(vec![stranger]))).unwrap());
        let error =
            ControlClient::connect(Arc::new(UnixSocketTransport::new(&path)), RuntimeId::new())
                .await
                .expect_err("the peer uid is not allowed");
        assert_eq!(error.kind(), TransportErrorKind::Authentication, "{error}");
        assert!(error.to_string().contains("not allowed"), "{error}");
        let _ = std::fs::remove_file(&path);
    }

    /// Answers a request with a descriptor riding the response.
    #[derive(Debug)]
    struct DescriptorHandler(Mutex<Option<OwnedFd>>);

    impl ControlRequestHandler for DescriptorHandler {
        fn handle(
            &self,
            request: ControlRequest,
        ) -> Result<ControlResponse, (ControlErrorCode, String)> {
            TestHandler.handle(request)
        }

        fn take_descriptor(&self) -> Option<OwnedFd> {
            self.0.lock().unwrap().take()
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_descriptor_rides_its_response_to_the_caller() {
        let path = socket_path("descriptor");
        let listener =
            UnixSocketListener::bind(&path, Arc::new(AllowedUids(vec![own_uid()]))).unwrap();
        let (sent, mut kept) = UnixStream::pair().unwrap();
        std::thread::spawn(move || {
            let connection = listener.accept().unwrap();
            let session = ControlServerSession::new();
            let handler = DescriptorHandler(Mutex::new(None));
            // The hello carries none; the apply carries `sent`.
            connection.serve_once(&session, &handler).unwrap();
            *handler.0.lock().unwrap() = Some(OwnedFd::from(sent));
            connection.serve_once(&session, &handler).unwrap();
        });
        let client =
            ControlClient::connect(Arc::new(UnixSocketTransport::new(&path)), RuntimeId::new())
                .await
                .unwrap();
        let (_, descriptor) = client
            .request_with_descriptor(ControlRequest::Apply {
                capability: CapabilityKind::Dns,
                settings: serde_json::json!({}),
            })
            .await
            .unwrap();
        let mut received = UnixStream::from(descriptor.expect("the descriptor"));
        received.write_all(b"through").unwrap();
        let mut echoed = [0u8; 7];
        kept.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"through");
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancelled_requests_late_descriptor_is_discarded_before_next_request() {
        let path = socket_path("cancelled_descriptor");
        let listener =
            UnixSocketListener::bind(&path, Arc::new(AllowedUids(vec![own_uid()]))).unwrap();
        let (stale_sent, mut stale_peer) = UnixStream::pair().unwrap();
        let (fresh_sent, mut fresh_peer) = UnixStream::pair().unwrap();
        std::thread::spawn(move || {
            let connection = listener.accept().unwrap();
            let session = ControlServerSession::new();
            let handler = DescriptorHandler(Mutex::new(None));
            // Hello
            connection.serve_once(&session, &handler).unwrap();
            // Request 1: client cancels before we answer with `stale_sent`.
            std::thread::sleep(std::time::Duration::from_millis(40));
            *handler.0.lock().unwrap() = Some(OwnedFd::from(stale_sent));
            connection.serve_once(&session, &handler).unwrap();
            // Request 2: carries no descriptor.
            connection.serve_once(&session, &handler).unwrap();
            // Request 3: carries `fresh_sent`.
            *handler.0.lock().unwrap() = Some(OwnedFd::from(fresh_sent));
            connection.serve_once(&session, &handler).unwrap();
        });

        let client =
            ControlClient::connect(Arc::new(UnixSocketTransport::new(&path)), RuntimeId::new())
                .await
                .unwrap();
        let apply = || ControlRequest::Apply {
            capability: CapabilityKind::Dns,
            settings: serde_json::json!({}),
        };

        // Cancel Request 1 before the server sends `stale_sent`.
        let cancelled = tokio::time::timeout(
            std::time::Duration::from_millis(15),
            client.request_with_descriptor(apply()),
        )
        .await;
        assert!(cancelled.is_err());

        // Request 2 arrives after the server sent Request 1's late response + descriptor.
        let (_, second_fd) = client.request_with_descriptor(apply()).await.unwrap();
        assert!(
            second_fd.is_none(),
            "stale descriptor from cancelled request must not leak to the next request"
        );
        let mut probe = [0u8; 1];
        assert_eq!(
            stale_peer.read(&mut probe).unwrap(),
            0,
            "discarded descriptor must be closed rather than kept open"
        );

        // Request 3 receives its own descriptor cleanly.
        let (_, third_fd) = client.request_with_descriptor(apply()).await.unwrap();
        let mut received = UnixStream::from(third_fd.expect("fresh descriptor"));
        received.write_all(b"fresh").unwrap();
        let mut buf = [0u8; 5];
        fresh_peer.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"fresh");
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_already_dispatched_descriptor_closes_if_its_caller_is_aborted_before_wakeup() {
        #[derive(Debug)]
        struct GatedDescriptorHandler {
            arrived: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
            proceed: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
            descriptor: Mutex<Option<OwnedFd>>,
        }

        impl ControlRequestHandler for GatedDescriptorHandler {
            fn handle(
                &self,
                request: ControlRequest,
            ) -> Result<ControlResponse, (ControlErrorCode, String)> {
                if let Some(tx) = self.arrived.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.proceed.lock().unwrap().take() {
                    let _ = rx.recv();
                }
                TestHandler.handle(request)
            }

            fn take_descriptor(&self) -> Option<OwnedFd> {
                self.descriptor.lock().unwrap().take()
            }
        }

        let path = socket_path("dispatched_abort");
        let listener =
            UnixSocketListener::bind(&path, Arc::new(AllowedUids(vec![own_uid()]))).unwrap();
        let (sent, mut peer) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let (arrived_tx, mut arrived_rx) = tokio::sync::oneshot::channel();
        let (proceed_tx, proceed_rx) = std::sync::mpsc::channel();
        let (answered_tx, answered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let connection = listener.accept().unwrap();
            let session = ControlServerSession::new();
            let handler = GatedDescriptorHandler {
                arrived: Mutex::new(Some(arrived_tx)),
                proceed: Mutex::new(Some(proceed_rx)),
                descriptor: Mutex::new(None),
            };
            // Hello
            connection.serve_once(&session, &handler).unwrap();
            // Request 1: notify once received, wait until caller stops polling, then send fd.
            *handler.descriptor.lock().unwrap() = Some(OwnedFd::from(sent));
            connection.serve_once(&session, &handler).unwrap();
            let _ = answered_tx.send(());
            let _ = release_rx.recv();
        });

        let client = Arc::new(
            ControlClient::connect(Arc::new(UnixSocketTransport::new(&path)), RuntimeId::new())
                .await
                .unwrap(),
        );
        let caller_client = Arc::clone(&client);
        let dropped_after_dispatch = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let mut fut = Box::pin(caller_client.request_with_descriptor(
                    ControlRequest::Apply {
                        capability: CapabilityKind::Dns,
                        settings: serde_json::json!({}),
                    },
                ));
                tokio::select! {
                    biased;
                    _ = &mut arrived_rx => {}
                    result = fut.as_mut() => panic!("completed before server answered: {result:?}"),
                }
                // `fut` is still alive (registered in `ResponseRouter`), but we stop polling it.
                proceed_tx.send(()).unwrap();
                answered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
                // Allow the outer runtime's reader task to read the frame and dispatch into oneshot.
                std::thread::sleep(Duration::from_millis(40));
                drop(fut);
            });
        });
        dropped_after_dispatch.join().unwrap();

        let mut probe = [0u8; 1];
        assert_eq!(
            peer.read(&mut probe).unwrap(),
            0,
            "dropping a caller after router dispatch must close the attached descriptor"
        );
        let _ = release_tx.send(());
        server.join().unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stalled_unix_peer_times_out_during_send_and_degrades_session() {
        let path = socket_path("send_timeout");
        let listener =
            UnixSocketListener::bind(&path, Arc::new(AllowedUids(vec![own_uid()]))).unwrap();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let connection = listener.accept().unwrap();
            let session = ControlServerSession::new();
            connection.serve_once(&session, &TestHandler).unwrap();
            // Hold the accepted socket open without reading any further frames.
            let _ = release_rx.recv();
            drop(connection);
        });

        let client = Arc::new(
            ControlClient::connect(Arc::new(UnixSocketTransport::new(&path)), RuntimeId::new())
                .await
                .unwrap()
                .with_deadlines(
                    std::time::Duration::from_secs(10),
                    std::time::Duration::from_millis(80),
                ),
        );
        let large_payload = "x".repeat(32 * 1024);
        let mut tasks = Vec::new();
        for _ in 0..32 {
            let client = Arc::clone(&client);
            let payload = large_payload.clone();
            tasks.push(tokio::spawn(async move {
                client
                    .request(ControlRequest::Apply {
                        capability: CapabilityKind::Dns,
                        settings: serde_json::json!({ "blob": payload }),
                    })
                    .await
            }));
        }

        let start = std::time::Instant::now();
        let results = tokio::time::timeout(std::time::Duration::from_millis(500), async {
            let mut out = Vec::with_capacity(tasks.len());
            for task in tasks {
                out.push(task.await.unwrap());
            }
            out
        })
        .await
        .expect("blocked writers and queued senders must finish near the 80 ms deadline");
        assert!(
            start.elapsed() < std::time::Duration::from_millis(500),
            "elapsed {:?}",
            start.elapsed()
        );
        assert!(results.iter().all(Result::is_err));
        assert_eq!(
            client.health(),
            crate::session::ServiceConnectionHealth::Degraded
        );
        let _ = release_tx.send(());
        server.join().unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn peer_credentials_name_this_process() {
        let (left, _right) = UnixStream::pair().unwrap();
        let peer = peer_credentials(&left).unwrap();
        assert_eq!(peer.uid, own_uid());
        assert_eq!(peer.pid, std::process::id() as i32);
    }
}
