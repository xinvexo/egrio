//! Zero-copy bidirectional TCP relay on Linux via non-blocking anonymous
//! kernel pipes and `splice(2)`.
//!
//! Invariants:
//! - One RAII `OwnedFd` pipe pair per direction (`O_NONBLOCK | O_CLOEXEC`) so
//!   cancellation, errors, or task aborts never leak file descriptors.
//! - `splice(reader -> pipe_w)` is invoked ONLY when `in_pipe == 0`, guaranteeing
//!   all 16 kernel `pipe_buffer` ring slots are empty so `EAGAIN` exclusively
//!   reflects `reader` socket emptiness (preserving Tokio `EPOLLET` readiness).
//! - `splice(pipe_r -> writer)` is invoked ONLY when `in_pipe > 0`, guaranteeing
//!   the pipe has buffered data so `EAGAIN` exclusively reflects `writer` send
//!   backpressure.
//! - Live byte totals stream directly into [`SessionByteCounters`], reader EOF
//!   signals [`HalfCloseSignal`] and drives `poll_shutdown`, and I/O errors
//!   record `(TcpFlowIoSide, TcpFlowIoAction)` into `first_error`.
//! - If `pipe2` fails (e.g. `EMFILE`) or the initial `splice` returns
//!   `EINVAL`/`ENOSYS` before any byte moves, returns `None` so the caller
//!   falls back seamlessly to `copy::copy_bidirectional`.

use std::future::poll_fn;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::pin::Pin;
use std::ptr;
use std::sync::Mutex;
use std::task::{ready, Context, Poll};

use tokio::io::{AsyncWrite, Interest};
use tokio::net::TcpStream;
use tokio::task::coop;

use super::{DirectionEnds, HalfCloseSignal};
use crate::session_registry::SessionByteCounters;
use crate::tcp_flow::{TcpFlowIoAction, TcpFlowIoSide};

const MAX_SPLICE_BYTES: usize = 64 * 1024;
const SPLICE_FLAGS: libc::c_uint = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;

struct PipePair {
    read: OwnedFd,
    write: OwnedFd,
}

impl PipePair {
    fn open() -> io::Result<Self> {
        let mut fds = [-1_i32; 2];
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `pipe2` succeeded and returned two fresh owned file descriptors.
        unsafe {
            Ok(Self {
                read: OwnedFd::from_raw_fd(fds[0]),
                write: OwnedFd::from_raw_fd(fds[1]),
            })
        }
    }
}

fn raw_splice(fd_in: RawFd, fd_out: RawFd, len: usize) -> io::Result<usize> {
    loop {
        let rc = unsafe {
            libc::splice(
                fd_in,
                ptr::null_mut(),
                fd_out,
                ptr::null_mut(),
                len,
                SPLICE_FLAGS,
            )
        };
        if rc >= 0 {
            return Ok(rc as usize);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

fn is_splice_unsupported(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS))
}

struct SpliceDirection {
    pipe: PipePair,
    in_pipe: u32,
    read_eof: bool,
    shut_done: bool,
    amt: u64,
}

enum StepOutcome {
    Ready(u64),
    Unsupported,
}

impl SpliceDirection {
    fn new(pipe: PipePair) -> Self {
        Self {
            pipe,
            in_pipe: 0,
            read_eof: false,
            shut_done: false,
            amt: 0,
        }
    }

    #[inline]
    fn untouched(&self) -> bool {
        self.amt == 0 && self.in_pipe == 0 && !self.read_eof && !self.shut_done
    }

    #[allow(clippy::too_many_arguments)]
    fn poll_step(
        &mut self,
        cx: &mut Context<'_>,
        reader: &TcpStream,
        writer: &mut TcpStream,
        read_side: TcpFlowIoSide,
        write_side: TcpFlowIoSide,
        credit_upload: bool,
        counters: &SessionByteCounters,
        first_error: &Mutex<Option<(TcpFlowIoSide, TcpFlowIoAction)>>,
        ends: DirectionEnds<'_>,
        can_fallback: bool,
    ) -> Poll<io::Result<StepOutcome>> {
        let record_err = |side: TcpFlowIoSide, action: TcpFlowIoAction| {
            first_error
                .lock()
                .expect("relay error origin")
                .get_or_insert((side, action));
        };

        loop {
            if self.shut_done {
                return Poll::Ready(Ok(StepOutcome::Ready(self.amt)));
            }

            let coop = ready!(coop::poll_proceed(cx));

            if self.in_pipe == 0 && !self.read_eof {
                match reader.poll_read_ready(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => {
                        coop.made_progress();
                        record_err(read_side, TcpFlowIoAction::Read);
                        return Poll::Ready(Err(error));
                    }
                    Poll::Ready(Ok(())) => {}
                }
                match reader.try_io(Interest::READABLE, || {
                    raw_splice(
                        reader.as_raw_fd(),
                        self.pipe.write.as_raw_fd(),
                        MAX_SPLICE_BYTES,
                    )
                }) {
                    Ok(0) => {
                        coop.made_progress();
                        self.read_eof = true;
                        ends.read_ended();
                    }
                    Ok(n) => {
                        coop.made_progress();
                        self.in_pipe = n as u32;
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(error)
                        if can_fallback && self.untouched() && is_splice_unsupported(&error) =>
                    {
                        return Poll::Ready(Ok(StepOutcome::Unsupported));
                    }
                    Err(error) => {
                        coop.made_progress();
                        record_err(read_side, TcpFlowIoAction::Read);
                        return Poll::Ready(Err(error));
                    }
                }
            }

            while self.in_pipe > 0 {
                match writer.poll_write_ready(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => {
                        coop.made_progress();
                        record_err(write_side, TcpFlowIoAction::Write);
                        return Poll::Ready(Err(error));
                    }
                    Poll::Ready(Ok(())) => {}
                }
                match writer.try_io(Interest::WRITABLE, || {
                    raw_splice(
                        self.pipe.read.as_raw_fd(),
                        writer.as_raw_fd(),
                        self.in_pipe as usize,
                    )
                }) {
                    Ok(0) => {
                        coop.made_progress();
                        record_err(write_side, TcpFlowIoAction::Write);
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "splice wrote zero bytes to socket",
                        )));
                    }
                    Ok(written) => {
                        coop.made_progress();
                        self.in_pipe -= written as u32;
                        let written_u64 = written as u64;
                        self.amt += written_u64;
                        if credit_upload {
                            counters.add_up(written_u64);
                        } else {
                            counters.add_down(written_u64);
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(error) => {
                        coop.made_progress();
                        record_err(write_side, TcpFlowIoAction::Write);
                        return Poll::Ready(Err(error));
                    }
                }
            }

            if self.read_eof {
                match Pin::new(&mut *writer).poll_shutdown(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => {
                        coop.made_progress();
                        record_err(write_side, TcpFlowIoAction::Shutdown);
                        return Poll::Ready(Err(error));
                    }
                    Poll::Ready(Ok(())) => {
                        coop.made_progress();
                        self.shut_done = true;
                        ends.finished();
                        return Poll::Ready(Ok(StepOutcome::Ready(self.amt)));
                    }
                }
            }
        }
    }
}

pub(super) async fn try_splice_bidirectional(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    counters: &SessionByteCounters,
    first_error: &Mutex<Option<(TcpFlowIoSide, TcpFlowIoAction)>>,
    half_close: &HalfCloseSignal,
) -> Option<io::Result<(u64, u64)>> {
    let Ok(up_pipe) = PipePair::open() else {
        return None;
    };
    let Ok(down_pipe) = PipePair::open() else {
        return None;
    };

    let mut up_dir = SpliceDirection::new(up_pipe);
    let mut down_dir = SpliceDirection::new(down_pipe);

    poll_fn(|cx| {
        let can_fallback = up_dir.untouched() && down_dir.untouched();
        let up_poll = up_dir.poll_step(
            cx,
            client,
            upstream,
            TcpFlowIoSide::Client,
            TcpFlowIoSide::Upstream,
            true,
            counters,
            first_error,
            half_close.upload(),
            can_fallback,
        )?;
        if matches!(up_poll, Poll::Ready(StepOutcome::Unsupported)) {
            return Poll::Ready(None);
        }

        let can_fallback = up_dir.untouched() && down_dir.untouched();
        let down_poll = down_dir.poll_step(
            cx,
            upstream,
            client,
            TcpFlowIoSide::Upstream,
            TcpFlowIoSide::Client,
            false,
            counters,
            first_error,
            half_close.download(),
            can_fallback,
        )?;
        if matches!(down_poll, Poll::Ready(StepOutcome::Unsupported)) {
            return Poll::Ready(None);
        }

        let StepOutcome::Ready(up_bytes) = ready!(up_poll) else {
            unreachable!();
        };
        let StepOutcome::Ready(down_bytes) = ready!(down_poll) else {
            unreachable!();
        };
        Poll::Ready(Some(Ok((up_bytes, down_bytes))))
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::session_registry::SessionRegistry;

    #[tokio::test]
    async fn splices_large_bidirectional_streams_with_exact_counters_and_half_close() {
        let client_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let upstream_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let c_addr = client_listener.local_addr().unwrap();
        let u_addr = upstream_listener.local_addr().unwrap();

        let total = 2 * 1024 * 1024;
        let up_payload: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();
        let down_payload: Vec<u8> = (0..total).map(|i| ((i * 7 + 3) % 253) as u8).collect();
        let up_expected = up_payload.clone();
        let down_expected = down_payload.clone();

        let app_client = tokio::spawn(async move {
            let mut s = TcpStream::connect(c_addr).await.unwrap();
            let (mut r, mut w) = s.split();
            let send = async {
                w.write_all(&up_payload).await.unwrap();
                w.shutdown().await.unwrap();
            };
            let recv = async {
                let mut got = Vec::with_capacity(total);
                r.read_to_end(&mut got).await.unwrap();
                got
            };
            let ((), got) = tokio::join!(send, recv);
            got
        });

        let origin_srv = tokio::spawn(async move {
            let (mut s, _) = upstream_listener.accept().await.unwrap();
            let mut got = Vec::with_capacity(total);
            s.read_to_end(&mut got).await.unwrap();
            // Client half-closed first; now stream response back on half-open socket.
            s.write_all(&down_payload).await.unwrap();
            s.shutdown().await.unwrap();
            got
        });

        let ((mut proxy_client, _), mut proxy_upstream) =
            tokio::try_join!(client_listener.accept(), TcpStream::connect(u_addr),).unwrap();

        let registry = SessionRegistry::default();
        let guard = registry
            .register("socks5-connect", None, "127.0.0.1:1".into())
            .unwrap();
        let counters = guard.byte_counters();
        let first_error = Mutex::new(None);
        let half_close = HalfCloseSignal::default();

        let res = tokio::time::timeout(
            Duration::from_secs(10),
            try_splice_bidirectional(
                &mut proxy_client,
                &mut proxy_upstream,
                &counters,
                &first_error,
                &half_close,
            ),
        )
        .await
        .expect("splice did not hang")
        .expect("splice supported on Linux TCP sockets")
        .expect("splice succeeded");

        assert_eq!(res, (total as u64, total as u64));
        assert!(half_close.is_half_closed());
        assert_eq!(counters.up.load(Ordering::Relaxed), total as u64);
        assert_eq!(counters.down.load(Ordering::Relaxed), total as u64);
        assert!(first_error.lock().unwrap().is_none());

        assert_eq!(origin_srv.await.unwrap(), up_expected);
        assert_eq!(app_client.await.unwrap(), down_expected);
    }

    #[tokio::test]
    async fn attributes_upstream_reset_to_upstream_read() {
        let client_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let upstream_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let c_addr = client_listener.local_addr().unwrap();
        let u_addr = upstream_listener.local_addr().unwrap();

        let _app_client = TcpStream::connect(c_addr).await.unwrap();
        let ((mut proxy_client, _), mut proxy_upstream, (origin, _)) = tokio::try_join!(
            client_listener.accept(),
            TcpStream::connect(u_addr),
            upstream_listener.accept(),
        )
        .unwrap();

        // Force TCP RST from upstream.
        let sock = socket2::SockRef::from(&origin);
        let _ = sock.set_linger(Some(Duration::ZERO));
        drop(origin);

        let registry = SessionRegistry::default();
        let guard = registry
            .register("socks5-connect", None, "127.0.0.1:1".into())
            .unwrap();
        let counters = guard.byte_counters();
        let first_error = Mutex::new(None);
        let half_close = HalfCloseSignal::default();

        let err = try_splice_bidirectional(
            &mut proxy_client,
            &mut proxy_upstream,
            &counters,
            &first_error,
            &half_close,
        )
        .await
        .expect("splice supported")
        .expect_err("upstream RST must fail splice");

        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(
            *first_error.lock().unwrap(),
            Some((TcpFlowIoSide::Upstream, TcpFlowIoAction::Read))
        );
    }

    #[tokio::test]
    async fn relay_registered_session_dispatches_boxed_streams_to_splice_without_pool_borrows() {
        use crate::inbound::acceptor::BoxedInboundStream;
        use crate::outbound::BoxedOutboundStream;
        use crate::relay::copy::relay_buffer_borrows;
        use crate::relay::relay_registered_session;

        let client_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let upstream_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let c_addr = client_listener.local_addr().unwrap();
        let u_addr = upstream_listener.local_addr().unwrap();

        let payload = vec![0x3c_u8; 512 * 1024];
        let expected = payload.clone();
        let app_task = tokio::spawn(async move {
            let mut c = TcpStream::connect(c_addr).await.unwrap();
            c.write_all(&payload).await.unwrap();
            c.shutdown().await.unwrap();
            let mut reply = Vec::new();
            c.read_to_end(&mut reply).await.unwrap();
            reply
        });
        let origin_task = tokio::spawn(async move {
            let (mut s, _) = upstream_listener.accept().await.unwrap();
            let mut req = Vec::new();
            s.read_to_end(&mut req).await.unwrap();
            s.write_all(&req).await.unwrap();
            s.shutdown().await.unwrap();
        });

        let ((proxy_client, _), proxy_upstream) =
            tokio::try_join!(client_listener.accept(), TcpStream::connect(u_addr),).unwrap();

        let mut inbound: BoxedInboundStream = Box::new(proxy_client);
        let outbound: BoxedOutboundStream = Box::new(proxy_upstream);
        let registry = SessionRegistry::default();
        let guard = registry
            .register("socks5-connect", None, "127.0.0.1:1".into())
            .unwrap();

        let before = relay_buffer_borrows();
        relay_registered_session(inbound.as_mut(), outbound, &guard, 0)
            .await
            .expect("boxed TCP-to-TCP relay succeeds");
        let after = relay_buffer_borrows();

        assert_eq!(
            after, before,
            "Linux TCP-to-TCP relay must use splice(2) with zero RELAY_BUFFERS borrows"
        );
        origin_task.await.unwrap();
        assert_eq!(app_task.await.unwrap(), expected);
    }
}
