//! What [`UnbufferedTlsStream`](super::UnbufferedTlsStream) (standard TLS 1.3
//! over rustls's unbuffered API) and [`RealityTlsStream`](super::RealityTlsStream)
//! (pure-Rust RFC 8446 REALITY TLS 1.3) share: the record-boundary splice
//! contract XTLS Vision asks of them, and the way their sealed records leave
//! for the transport.

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite};

/// An outer TLS 1.3 byte stream that can transition either direction cleanly
/// to raw unencrypted passthrough on an exact TLS record boundary without
/// losing bytes coalesced after the switching record.
pub(crate) trait SpliceableStream: AsyncRead + AsyncWrite + Send + Unpin {
    /// Stops outer TLS decryption on the read path: any unread raw wire bytes
    /// buffered after the last decrypted outer TLS record are delivered
    /// verbatim before further reads come directly from the underlying IO.
    fn enter_read_direct(&mut self);

    /// Stops outer TLS encryption on the write path: callers must flush the
    /// final outer TLS record before calling this. Once active, shutdown will
    /// not emit an outer TLS `close_notify` alert.
    fn enter_write_direct(&mut self);
}

impl SpliceableStream for Box<dyn SpliceableStream> {
    fn enter_read_direct(&mut self) {
        (**self).enter_read_direct();
    }

    fn enter_write_direct(&mut self) {
        (**self).enter_write_direct();
    }
}

/// Writes a stream's sealed records to its transport until none is left, and
/// gives their buffer back then: a stream keeps one only while it has bytes
/// in it.
///
/// Only a write, a flush or a shutdown of the stream comes here. A read never
/// asks the transport for room, not even to answer a `KeyUpdate`: the answer
/// is due before this side's next record (RFC 8446 §4.6.3) and goes out ahead
/// of it. A transport keeps one task to wake for room, and one task may read
/// the stream while another writes it, as the two halves of a datagram face
/// do. A read that asked for room would take the writer's place there and be
/// woken in its stead, and the writer would wait for good.
pub(super) fn poll_write_out<IO: AsyncWrite + Unpin>(
    io: &mut IO,
    raw_out: &mut BytesMut,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    while !raw_out.is_empty() {
        let written = ready!(Pin::new(&mut *io).poll_write(cx, raw_out))?;
        if written == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "transport closed during a TLS write",
            )));
        }
        raw_out.advance(written);
    }
    *raw_out = BytesMut::new();
    Poll::Ready(Ok(()))
}
