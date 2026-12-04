//! The Core egress guard of a Linux desktop that runs TUN mode through the
//! service.

use std::os::fd::BorrowedFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use egrio_core::{
    CaptureEgressOverlay, EgressBinding, EgressNetwork, EgressSocketContext,
    EgressSocketDescriptor, EgressSocketGuard,
};
use egrio_platform_linux::{LinuxTunEgress, LINUX_MARK_SOCKET};

use super::marking::MarkClient;

/// Marks every new Core socket through the service while TUN is active so the
/// TUN's policy routing and kill switch let it past.
///
/// While TUN is off (`egress.overlay().is_none()`), dials bypass cross-process
/// IPC and record `unmarked`, so the host renews those connections once it
/// turns TUN on. While TUN is on, an unmarked socket would be captured by its
/// own TUN, so a marking failure fails the dial closed.
#[derive(Debug)]
pub struct ServiceMarkingSocketGuard {
    marks: MarkClient,
    egress: Arc<LinuxTunEgress>,
    unmarked: AtomicBool,
}

impl ServiceMarkingSocketGuard {
    pub fn new(egress: Arc<LinuxTunEgress>) -> Self {
        Self::with_socket(LINUX_MARK_SOCKET, egress)
    }

    pub fn with_socket(path: impl Into<PathBuf>, egress: Arc<LinuxTunEgress>) -> Self {
        Self {
            marks: MarkClient::new(path),
            egress,
            unmarked: AtomicBool::new(false),
        }
    }

    /// Whether a socket dialed unmarked since the last call.
    pub fn take_unmarked(&self) -> bool {
        self.unmarked.swap(false, Ordering::AcqRel)
    }
}

impl EgressSocketGuard for ServiceMarkingSocketGuard {
    fn protect_socket(
        &self,
        descriptor: EgressSocketDescriptor,
        _context: EgressSocketContext,
    ) -> Result<EgressBinding, String> {
        if self.egress.overlay().is_none() {
            self.unmarked.store(true, Ordering::Release);
            return Ok(EgressBinding::unbound());
        }
        // SAFETY: the Core keeps the socket open for the whole call.
        let socket = unsafe { BorrowedFd::borrow_raw(descriptor) };
        self.marks
            .mark(socket)
            .map(|()| EgressBinding::unbound())
            .map_err(|error| format!("mark the Core socket through the Egrio service: {error}"))
    }

    fn capture_overlay(&self) -> Option<Arc<CaptureEgressOverlay>> {
        self.egress.overlay()
    }

    fn network(&self) -> Option<tokio::sync::watch::Receiver<EgressNetwork>> {
        Some(self.egress.network())
    }

    fn sends_echo(&self) -> bool {
        true
    }

    /// From a ping socket the service marks like every other egress socket.
    fn echo(&self, target: std::net::IpAddr, payload: &[u8], wait: Duration) -> Result<(), String> {
        egrio_platform::ping_socket_echo(target, payload, wait, |socket| {
            self.protect_socket(socket, EgressSocketContext::for_remote(target))
                .map(drop)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::AtomicUsize;

    use egrio_core::EgressAddressFamily;

    use super::*;

    fn context() -> EgressSocketContext {
        EgressSocketContext {
            family: EgressAddressFamily::Ipv4,
            remote: None,
        }
    }

    fn tcp_socket() -> OwnedFd {
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        assert!(fd >= 0);
        unsafe { OwnedFd::from_raw_fd(fd) }
    }

    #[test]
    fn without_the_service_sockets_dial_unmarked_until_tun_is_on() {
        let egress = Arc::new(LinuxTunEgress::default());
        let absent = std::env::temp_dir().join(format!("egrio-no-service-{}", std::process::id()));
        let guard = ServiceMarkingSocketGuard::with_socket(absent, egress.clone());
        let socket = tcp_socket();
        assert!(guard.protect_socket(socket.as_raw_fd(), context()).is_ok());
        assert!(guard.take_unmarked());
        assert!(!guard.take_unmarked());

        egress.activate(vec!["192.0.2.53:53".parse().unwrap()], true, Vec::new());
        let error = guard
            .protect_socket(socket.as_raw_fd(), context())
            .unwrap_err();
        assert!(error.contains("Egrio service"), "{error}");
        assert!(!guard.take_unmarked());
        assert_eq!(
            guard.capture_overlay().unwrap().dns_servers,
            vec!["192.0.2.53:53".parse::<std::net::SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn inactive_tun_skips_mark_ipc_and_active_tun_marks_or_fails_closed() {
        let path =
            std::env::temp_dir().join(format!("egrio-mark-fastpath-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let server_accepts = Arc::clone(&accepts);
        let server = std::thread::spawn(move || {
            for reply_errno in [0i32, libc::EPERM] {
                let (mut stream, _) = listener.accept().unwrap();
                server_accepts.fetch_add(1, Ordering::SeqCst);
                let mut byte = [0u8; 1];
                let mut iov = libc::iovec {
                    iov_base: byte.as_mut_ptr().cast(),
                    iov_len: 1,
                };
                let mut cmsg_space = [0u8; 64];
                let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
                msg.msg_iov = &mut iov;
                msg.msg_iovlen = 1;
                msg.msg_control = cmsg_space.as_mut_ptr().cast();
                msg.msg_controllen = cmsg_space.len() as _;
                let got =
                    unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
                assert_eq!(got, 1);
                unsafe {
                    let hdr = libc::CMSG_FIRSTHDR(&msg);
                    if !hdr.is_null() {
                        let fd = libc::CMSG_DATA(hdr).cast::<i32>().read_unaligned();
                        let _ = OwnedFd::from_raw_fd(fd);
                    }
                }
                stream.write_all(&reply_errno.to_le_bytes()).unwrap();
                // Close connection so the second protect_socket opens the second scripted stream.
                drop(stream);
            }
        });

        let egress = Arc::new(LinuxTunEgress::default());
        let guard = ServiceMarkingSocketGuard::with_socket(&path, Arc::clone(&egress));
        let sock = tcp_socket();

        // While TUN is inactive, protect_socket must NOT contact the Unix mark socket.
        assert_eq!(
            guard.protect_socket(sock.as_raw_fd(), context()).unwrap(),
            EgressBinding::unbound()
        );
        assert!(guard.take_unmarked());
        assert_eq!(accepts.load(Ordering::SeqCst), 0);

        // Once TUN activates, protect_socket marks through the service (0 -> Ok) and
        // fails closed on service error (EPERM -> Err).
        egress.activate(vec!["192.0.2.53:53".parse().unwrap()], false, Vec::new());
        assert_eq!(
            guard.protect_socket(sock.as_raw_fd(), context()).unwrap(),
            EgressBinding::unbound()
        );
        assert!(!guard.take_unmarked());
        assert_eq!(accepts.load(Ordering::SeqCst), 1);

        // Force a fresh connection for the scripted EPERM response by using a second guard.
        let failing_guard = ServiceMarkingSocketGuard::with_socket(&path, Arc::clone(&egress));
        let error = failing_guard
            .protect_socket(sock.as_raw_fd(), context())
            .unwrap_err();
        assert!(error.contains("Egrio service"), "{error}");

        server.join().unwrap();
        let _ = std::fs::remove_file(&path);
    }
}
