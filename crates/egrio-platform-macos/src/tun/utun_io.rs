//! Packets on the tunnel's utun socket, which the service handed over. Each
//! packet carries a 4-byte protocol-family header in network byte order
//! (`net/if_utun.h`; XNU `bsd/net/if_utun.c` `UTUN_HEADER_SIZE`).
//!
//! Reads drain up to [`RECV_BATCH`] queued packets in one XNU `recvmsg_x`
//! syscall (`bsd/sys/socket_private.h`, `bsd/kern/uipc_syscalls.c`
//! `recvmsg_x_array`, matching `UTUN_OPT_MAX_PENDING_PACKETS = 16`). Writes
//! use per-packet `writev` rather than `sendmsg_x`: when a `utun` interface
//! queue fills mid-batch and `utun_ctl_send` returns `ENOSPC`, XNU's
//! `sendmsg_x` (`bsd/kern/uipc_syscalls.c`) does not include `ENOSPC` in its
//! partial-completion errno mask and returns `-1` instead of the count already
//! transmitted by `ctl_send_list` (`bsd/kern/kern_control.c`), whereas single-
//! packet `writev` is atomic with respect to `PacketSend::Full`.

use std::future::Future;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use egrio_core::{PacketInterest, PacketSend};
use tokio::io::{unix::AsyncFd, Interest};
use tokio::time::{Instant, Sleep};

pub(super) const FAMILY_HEADER: usize = 4;
/// Matches `MAX_PENDING_PACKETS = 16` configured on the utun control socket.
pub(super) const RECV_BATCH: usize = 16;
/// The utun header plus the parts of one packet the Core hands over: a TCP
/// segment's header and payload slices.
pub(super) const MAX_VECTORS: usize = 16;

/// A write the kernel refuses for lack of room (ENOSPC, ENOBUFS) signals
/// nothing when room returns, so it is retried after this long; meanwhile
/// the packet waits and the TCP engine is held back instead of losing it.
const FULL_RETRY: Duration = Duration::from_millis(1);

/// XNU `struct msghdr_x` (`bsd/sys/socket_private.h`).
#[repr(C)]
struct MsghdrX {
    msg_name: *mut libc::c_void,
    msg_namelen: libc::socklen_t,
    msg_iov: *mut libc::iovec,
    msg_iovlen: libc::c_int,
    msg_control: *mut libc::c_void,
    msg_controllen: libc::socklen_t,
    msg_flags: libc::c_int,
    msg_datalen: usize,
}

unsafe extern "C" {
    fn recvmsg_x(
        s: libc::c_int,
        msgp: *mut MsghdrX,
        cnt: libc::c_uint,
        flags: libc::c_int,
    ) -> isize;
}

#[derive(Debug)]
pub(super) struct UtunIo {
    io: AsyncFd<OwnedFd>,
    retry_at: Option<Instant>,
    retry_sleep: Option<Pin<Box<Sleep>>>,
}

impl UtunIo {
    pub(super) fn adopt(fd: OwnedFd) -> Result<Self, String> {
        let raw = fd.as_raw_fd();
        // SAFETY: fcntl on a descriptor this function owns.
        let status = unsafe { libc::fcntl(raw, libc::F_GETFL) };
        // SAFETY: as above.
        if status < 0 || unsafe { libc::fcntl(raw, libc::F_SETFL, status | libc::O_NONBLOCK) } < 0 {
            return Err(format!(
                "make the utun non-blocking: {}",
                io::Error::last_os_error()
            ));
        }
        // SAFETY: the OwnedFd owns its descriptor for the AsyncFd's whole
        // lifetime and always reports the same fd.
        let io = unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE) }
            .map_err(|error| format!("register the utun: {error}"))?;
        Ok(Self {
            io,
            retry_at: None,
            retry_sleep: None,
        })
    }

    /// Reads up to `buffers.len()` (`<= RECV_BATCH`) packets in one `recvmsg_x`
    /// syscall, writing each frame's raw length (including the 4-byte family
    /// header; `0` if truncated) into `lengths` and returning the packet count
    /// (`0` when `WouldBlock`).
    pub(super) fn try_recv_batch<const N: usize>(
        &self,
        buffers: &mut [[u8; N]],
        lengths: &mut [usize],
    ) -> Result<usize, String> {
        let batch = buffers.len().min(lengths.len()).min(RECV_BATCH);
        if batch == 0 {
            return Ok(0);
        }
        let mut iovs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }; RECV_BATCH];
        // `recvmsg_x_array` (`bsd/kern/uipc_syscalls.c`) requires `msg_flags == 0`
        // on every input `msghdr_x` entry.
        let mut hdrs: [MsghdrX; RECV_BATCH] = unsafe { std::mem::zeroed() };
        for i in 0..batch {
            iovs[i] = libc::iovec {
                iov_base: buffers[i].as_mut_ptr().cast(),
                iov_len: N,
            };
            hdrs[i].msg_iov = &mut iovs[i];
            hdrs[i].msg_iovlen = 1;
        }

        loop {
            let read = self.io.try_io(Interest::READABLE, |fd| {
                // SAFETY: `hdrs[0..batch]` and `iovs[0..batch]` point into live
                // caller buffers for the duration of the syscall.
                let rc = unsafe {
                    recvmsg_x(
                        fd.as_raw_fd(),
                        hdrs.as_mut_ptr(),
                        batch as libc::c_uint,
                        libc::MSG_DONTWAIT,
                    )
                };
                if rc < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(rc as usize)
                }
            });
            match read {
                Ok(0) => return Err("utun closed".into()),
                Ok(count) => {
                    let count = count.min(batch);
                    for i in 0..count {
                        if hdrs[i].msg_flags & libc::MSG_TRUNC != 0 {
                            lengths[i] = 0;
                        } else {
                            lengths[i] = hdrs[i].msg_datalen.min(N);
                        }
                    }
                    return Ok(count);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(0),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(format!("read utun: {error}")),
            }
        }
    }

    /// Writes one packet given as consecutive parts, gathered behind the
    /// utun header in one `writev`, or reports `Full` while the input queue
    /// is full.
    pub(super) fn try_send_parts(&mut self, parts: &[&[u8]]) -> Result<PacketSend, String> {
        if parts.len() >= MAX_VECTORS {
            return Err(format!("utun packet in {} parts", parts.len()));
        }
        if self.retry_at.is_some_and(|at| Instant::now() < at) {
            return Ok(PacketSend::Full);
        }
        self.retry_at = None;
        let version = parts
            .iter()
            .find_map(|part| part.first())
            .map_or(0, |byte| byte >> 4);
        let family = if version == 6 {
            libc::AF_INET6
        } else {
            libc::AF_INET
        } as u32;
        let mut header = family.to_be_bytes();
        let mut vectors = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }; MAX_VECTORS];
        vectors[0] = libc::iovec {
            iov_base: header.as_mut_ptr().cast(),
            iov_len: FAMILY_HEADER,
        };
        for (vector, part) in vectors[1..].iter_mut().zip(parts) {
            *vector = libc::iovec {
                iov_base: part.as_ptr() as *mut _,
                iov_len: part.len(),
            };
        }
        let count = (parts.len() + 1) as libc::c_int;
        loop {
            // SAFETY: every vector points at a buffer that outlives the call.
            if unsafe { libc::writev(self.io.get_ref().as_raw_fd(), vectors.as_ptr(), count) } >= 0
            {
                return Ok(PacketSend::Sent);
            }
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::EINTR) => {}
                Some(libc::ENOSPC | libc::ENOBUFS | libc::EAGAIN) => {
                    let deadline = Instant::now() + FULL_RETRY;
                    self.retry_at = Some(deadline);
                    match &mut self.retry_sleep {
                        Some(sleep) => sleep.as_mut().reset(deadline),
                        None => {
                            self.retry_sleep = Some(Box::pin(tokio::time::sleep_until(deadline)))
                        }
                    }
                    return Ok(PacketSend::Full);
                }
                _ => return Err(format!("write utun: {error}")),
            }
        }
    }

    pub(super) fn poll_ready(
        &mut self,
        interest: PacketInterest,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), String>> {
        if interest.read {
            if let Poll::Ready(ready) = self.io.poll_read_ready(cx) {
                let mut guard = ready.map_err(|error| format!("wait for the utun: {error}"))?;
                guard.retain_ready();
                return Poll::Ready(Ok(()));
            }
        }
        if interest.write {
            match &mut self.retry_sleep {
                Some(sleep) => {
                    if sleep.as_mut().poll(cx).is_ready() {
                        self.retry_at = None;
                        return Poll::Ready(Ok(()));
                    }
                }
                None => return Poll::Ready(Ok(())),
            }
        }
        Poll::Pending
    }
}
