//! Shared stream-framed UDP datagram reader and coalescing write buffer used by
//! Trojan `UDP ASSOCIATE`, VLESS `XUDP` (`CMD_MUX`), and VLESS `CMD_UDP`.
//!
//! Design invariants:
//! - [`FramedDatagramReader`] grows its [`BytesMut`] incrementally in 8 KiB
//!   reads (`FRAMED_UDP_READ_CHUNK`) rather than pre-allocating up to 64 KiB
//!   from an untrusted peer's declared length field, bounds any half-arrived
//!   frame to `FRAMED_UDP_FRAME_TIMEOUT` (30s) while leaving clean inter-frame
//!   idle waits unbounded, resets the half-frame timer when a [`DecodeStep::Skip`]
//!   control frame drains the buffer, and releases backing heap capacity once
//!   drained past 32 KiB.
//! - [`FramedWriteBuf`] serializes concurrent datagram writes behind one async
//!   mutex, encodes single datagrams or batches in place with per-frame
//!   `checkpoint` rollback on validation errors (mapping client errors to
//!   non-fatal [`DatagramError::Rejected`] and skipping bad server responses
//!   without tearing down multiplexed associations), and shrinks oversized
//!   buffers back to 64 KiB once flushed.

use std::io;
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex;
use tokio::time::timeout;

use crate::outbound::DatagramError;

/// On-demand read increment when pulling framed datagrams from a stream.
pub(crate) const FRAMED_UDP_READ_CHUNK: usize = 8 * 1024;

/// Maximum time a started-but-incomplete datagram frame may take to finish.
pub(crate) const FRAMED_UDP_FRAME_TIMEOUT: Duration = Duration::from_secs(30);

/// Backing capacity threshold above which a drained reader buffer is released.
const RELEASE_DRAINED_READ_CAPACITY: usize = 32 * 1024;

/// Backing capacity threshold above which a flushed writer buffer shrinks.
const SHRINK_WRITE_BUF_CAPACITY: usize = 64 * 1024;

/// Three-state step returned by a [`FramedDatagramCodec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DecodeStep<T> {
    /// Not enough bytes in `buf` yet to finish the next frame.
    NeedMore,
    /// Consumed a control/keep-alive frame that yields no datagram item.
    Skip,
    /// Consumed one complete frame from `buf`.
    Frame(T),
}

/// Wire deframer plugged into [`FramedDatagramReader`].
pub(crate) trait FramedDatagramCodec {
    type Item;
    const PROTOCOL_LABEL: &'static str;

    fn decode(&mut self, buf: &mut BytesMut) -> io::Result<DecodeStep<Self::Item>>;
}

/// Incremental buffered reader for length-framed datagram streams.
#[derive(Default)]
pub(crate) struct FramedDatagramReader<C> {
    buf: BytesMut,
    codec: C,
}

impl<C: FramedDatagramCodec> FramedDatagramReader<C> {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn new(codec: C) -> Self {
        Self {
            buf: BytesMut::new(),
            codec,
        }
    }

    /// Discards any buffered bytes and releases backing capacity (used when a
    /// single-session multiplexed stream terminates via `StatusEnd`).
    pub(crate) fn clear_buffer(&mut self) {
        self.buf = BytesMut::new();
    }

    #[cfg(test)]
    pub(crate) fn buffered_capacity(&self) -> usize {
        self.buf.capacity()
    }

    fn release_if_drained(&mut self) {
        if self.buf.is_empty() {
            self.buf.clear();
            if self.buf.try_reclaim(RELEASE_DRAINED_READ_CAPACITY + 1)
                || self.buf.capacity() > RELEASE_DRAINED_READ_CAPACITY
            {
                self.buf = BytesMut::new();
            }
        }
    }

    /// Reads and decodes the next item from `io`, returning `Ok(None)` on clean
    /// EOF at a frame boundary.
    pub(crate) async fn next_frame<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        io: &mut R,
    ) -> io::Result<Option<C::Item>> {
        loop {
            loop {
                match self.codec.decode(&mut self.buf)? {
                    DecodeStep::Frame(item) => {
                        self.release_if_drained();
                        return Ok(Some(item));
                    }
                    DecodeStep::Skip => {
                        self.release_if_drained();
                    }
                    DecodeStep::NeedMore => break,
                }
            }

            if self.buf.is_empty() {
                if read_chunk(io, &mut self.buf).await? == 0 {
                    self.buf = BytesMut::new();
                    return Ok(None);
                }
                continue;
            }

            // A partial frame is already buffered: bound how long its remainder
            // may stall. If a skipped control frame drains `self.buf`, return to
            // the outer idle-read loop so inter-frame silence has no 30s limit.
            let completed = timeout(FRAMED_UDP_FRAME_TIMEOUT, async {
                loop {
                    if read_chunk(io, &mut self.buf).await? == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            format!("early eof mid-{} frame", C::PROTOCOL_LABEL),
                        ));
                    }
                    loop {
                        match self.codec.decode(&mut self.buf)? {
                            DecodeStep::Frame(item) => {
                                self.release_if_drained();
                                return Ok(Some(item));
                            }
                            DecodeStep::Skip => {
                                self.release_if_drained();
                                if self.buf.is_empty() {
                                    return Ok(None);
                                }
                            }
                            DecodeStep::NeedMore => break,
                        }
                    }
                }
            })
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "{} frame was started and left unfinished",
                        C::PROTOCOL_LABEL
                    ),
                )
            })??;

            if let Some(item) = completed {
                return Ok(Some(item));
            }
        }
    }
}

async fn read_chunk<R: AsyncRead + Unpin + ?Sized>(
    io: &mut R,
    buf: &mut BytesMut,
) -> io::Result<usize> {
    buf.reserve(FRAMED_UDP_READ_CHUNK);
    std::future::poll_fn(|cx| {
        let cap = buf.spare_capacity_mut();
        let limit = cap.len().min(FRAMED_UDP_READ_CHUNK);
        let mut read = ReadBuf::uninit(&mut cap[..limit]);
        match Pin::new(&mut *io).poll_read(cx, &mut read) {
            Poll::Ready(Ok(())) => {
                let filled = read.filled().len();
                // SAFETY: `poll_read` initialized `filled` bytes at the front of `cap`.
                unsafe { buf.set_len(buf.len() + filled) };
                Poll::Ready(Ok(filled))
            }
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

struct WriteSlot<W, S> {
    writer: W,
    buf: Vec<u8>,
    state: S,
}

/// Async-locked write half + reusable coalescing frame buffer with per-packet
/// checkpoint rollback and automatic post-flush capacity reclamation.
pub(crate) struct FramedWriteBuf<W, S = ()> {
    slot: Mutex<WriteSlot<W, S>>,
}

impl<W> FramedWriteBuf<W, ()> {
    pub(crate) fn new(writer: W) -> Self {
        Self::with_state(writer, ())
    }
}

impl<W, S> FramedWriteBuf<W, S> {
    pub(crate) fn with_state(writer: W, state: S) -> Self {
        Self {
            slot: Mutex::new(WriteSlot {
                writer,
                buf: Vec::new(),
                state,
            }),
        }
    }

    #[cfg(test)]
    pub(crate) async fn buffer_capacity(&self) -> usize {
        self.slot.lock().await.buf.capacity()
    }
}

impl<W: AsyncWrite + Unpin, S> FramedWriteBuf<W, S> {
    /// Encodes and flushes one client datagram. Validation failures roll back
    /// `buf` and return [`DatagramError::Rejected`] so the transport stays live.
    pub(crate) async fn send_one<F>(&self, encode: F) -> Result<(), DatagramError>
    where
        F: FnOnce(&mut S, &mut Vec<u8>) -> Result<(), String>,
    {
        let mut guard = self.slot.lock().await;
        let WriteSlot { writer, buf, state } = &mut *guard;
        buf.clear();
        let checkpoint = buf.len();
        if let Err(reason) = encode(state, buf) {
            buf.truncate(checkpoint);
            shrink_vec_if_oversized(buf);
            return Err(DatagramError::Rejected(reason));
        }
        if buf.is_empty() {
            shrink_vec_if_oversized(buf);
            return Ok(());
        }
        flush_vec(writer, buf).await.map_err(DatagramError::Carrier)
    }

    /// Encodes a batch of client datagrams in place and flushes all valid
    /// frames in one write+flush. Any single invalid item rolls back to its
    /// `checkpoint` without dropping valid neighbors; if one or more items were
    /// rejected while the carrier succeeded, returns [`DatagramError::Rejected`]
    /// so diagnostics record the drop without tearing down the association.
    pub(crate) async fn send_batch<T, F>(
        &self,
        items: &[T],
        mut encode: F,
    ) -> Result<(), DatagramError>
    where
        F: FnMut(&mut S, &T, &mut Vec<u8>) -> Result<(), String>,
    {
        if items.is_empty() {
            return Ok(());
        }
        let mut guard = self.slot.lock().await;
        let WriteSlot { writer, buf, state } = &mut *guard;
        buf.clear();
        let mut first_rejected: Option<String> = None;
        for item in items {
            let checkpoint = buf.len();
            if let Err(reason) = encode(state, item, buf) {
                buf.truncate(checkpoint);
                if first_rejected.is_none() {
                    first_rejected = Some(reason);
                }
            }
        }
        if !buf.is_empty() {
            flush_vec(writer, buf)
                .await
                .map_err(DatagramError::Carrier)?;
        } else {
            shrink_vec_if_oversized(buf);
        }
        if let Some(reason) = first_rejected {
            return Err(DatagramError::Rejected(reason));
        }
        Ok(())
    }

    /// Encodes and flushes one server-side datagram response. Validation
    /// failures roll back `buf` and skip the bad packet (`Ok(())`) instead of
    /// killing the multiplexed client connection.
    #[cfg(feature = "server")]
    pub(crate) async fn respond_one<F>(&self, encode: F) -> Result<(), String>
    where
        F: FnOnce(&mut S, &mut Vec<u8>) -> Result<(), String>,
    {
        let mut guard = self.slot.lock().await;
        let WriteSlot { writer, buf, state } = &mut *guard;
        buf.clear();
        let checkpoint = buf.len();
        if encode(state, buf).is_err() {
            buf.truncate(checkpoint);
            shrink_vec_if_oversized(buf);
            return Ok(());
        }
        if buf.is_empty() {
            shrink_vec_if_oversized(buf);
            return Ok(());
        }
        flush_vec(writer, buf)
            .await
            .map_err(|error| error.to_string())
    }

    /// Encodes and flushes a batch of server-side datagram responses in one
    /// write+flush, rolling back and skipping any unencodable response without
    /// terminating sibling flows on the connection.
    #[cfg(any(feature = "server", test))]
    pub(crate) async fn respond_batch<T, F>(&self, items: &[T], mut encode: F) -> Result<(), String>
    where
        F: FnMut(&mut S, &T, &mut Vec<u8>) -> Result<(), String>,
    {
        if items.is_empty() {
            return Ok(());
        }
        let mut guard = self.slot.lock().await;
        let WriteSlot { writer, buf, state } = &mut *guard;
        buf.clear();
        for item in items {
            let checkpoint = buf.len();
            if encode(state, item, buf).is_err() {
                buf.truncate(checkpoint);
            }
        }
        if buf.is_empty() {
            shrink_vec_if_oversized(buf);
            return Ok(());
        }
        flush_vec(writer, buf)
            .await
            .map_err(|error| error.to_string())
    }
}

async fn flush_vec<W: AsyncWrite + Unpin>(writer: &mut W, buf: &mut Vec<u8>) -> io::Result<()> {
    let outcome = async {
        writer.write_all(buf).await?;
        writer.flush().await
    }
    .await;
    buf.clear();
    shrink_vec_if_oversized(buf);
    outcome
}

fn shrink_vec_if_oversized(buf: &mut Vec<u8>) {
    if buf.capacity() > SHRINK_WRITE_BUF_CAPACITY {
        buf.shrink_to(SHRINK_WRITE_BUF_CAPACITY);
    }
}

#[cfg(test)]
mod tests {
    use std::task::Context;

    use bytes::Buf;
    use tokio::io::{duplex, AsyncReadExt};

    use super::*;
    use crate::outbound::DatagramOperation;

    /// Minimal test codec: `0x00` = 1-byte Skip keepalive; `0x01 [len: u16 BE][body]` = Frame.
    #[derive(Default)]
    struct TestCodec;

    impl FramedDatagramCodec for TestCodec {
        type Item = Vec<u8>;
        const PROTOCOL_LABEL: &'static str = "test-framed-udp";

        fn decode(&mut self, buf: &mut BytesMut) -> io::Result<DecodeStep<Vec<u8>>> {
            let Some(&tag) = buf.first() else {
                return Ok(DecodeStep::NeedMore);
            };
            match tag {
                0x00 => {
                    if buf.len() < 2 {
                        return Ok(DecodeStep::NeedMore);
                    }
                    buf.advance(2);
                    Ok(DecodeStep::Skip)
                }
                0x01 => {
                    if buf.len() < 3 {
                        return Ok(DecodeStep::NeedMore);
                    }
                    let len = u16::from_be_bytes([buf[1], buf[2]]) as usize;
                    if buf.len() < 3 + len {
                        return Ok(DecodeStep::NeedMore);
                    }
                    let body = buf[3..3 + len].to_vec();
                    buf.advance(3 + len);
                    Ok(DecodeStep::Frame(body))
                }
                other => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("bad tag {other}"),
                )),
            }
        }
    }

    struct StalledAfterHeader {
        header: [u8; 3],
        pos: usize,
    }

    impl AsyncRead for StalledAfterHeader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.pos < self.header.len() {
                let take = buf.remaining().min(self.header.len() - self.pos);
                let start = self.pos;
                buf.put_slice(&self.header[start..start + take]);
                self.pos += take;
                return Poll::Ready(Ok(()));
            }
            Poll::Pending
        }
    }

    #[tokio::test(start_paused = true)]
    async fn reader_never_preallocates_untrusted_64k_claim_and_times_out_stalled_half_frame() {
        // Peer claims a 65535-byte frame `[0x01, 0xff, 0xff]` and stalls.
        let mut stalled = StalledAfterHeader {
            header: [0x01, 0xff, 0xff],
            pos: 0,
        };
        let mut reader = FramedDatagramReader::new(TestCodec);

        let err = reader
            .next_frame(&mut stalled)
            .await
            .expect_err("stalled half-frame must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            reader.buffered_capacity() <= 2 * FRAMED_UDP_READ_CHUNK,
            "must not pre-allocate 64 KiB on untrusted length header (cap = {})",
            reader.buffered_capacity()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn skipped_control_frame_draining_buffer_resets_half_frame_timeout() {
        let (mut writer, mut reader_io) = duplex(1024);
        let mut reader = FramedDatagramReader::new(TestCodec);

        let driver = tokio::spawn(async move {
            // Drip a 2-byte `Skip` control frame across 5 seconds.
            writer.write_all(&[0x00]).await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
            writer.write_all(&[0xff]).await.unwrap();

            // Stay completely idle for 45 seconds (> 30s half-frame budget!) at
            // the clean frame boundary, then send a real frame.
            tokio::time::sleep(Duration::from_secs(45)).await;
            writer
                .write_all(&[0x01, 0x00, 0x02, b'o', b'k'])
                .await
                .unwrap();
        });

        let got = reader
            .next_frame(&mut reader_io)
            .await
            .expect("idle gap after Skip must not trigger half-frame timeout")
            .expect("frame");
        assert_eq!(got, b"ok");
        driver.await.unwrap();
    }

    #[tokio::test]
    async fn reader_releases_oversized_buffer_once_drained() {
        let big = vec![0x7a_u8; 40 * 1024];
        let mut wire = vec![0x01];
        wire.extend_from_slice(&(big.len() as u16).to_be_bytes());
        wire.extend_from_slice(&big);

        let mut cursor = &wire[..];
        let mut reader = FramedDatagramReader::new(TestCodec);
        let got = reader.next_frame(&mut cursor).await.unwrap().unwrap();
        assert_eq!(got, big);
        assert_eq!(reader.buffered_capacity(), 0);
        assert!(reader.next_frame(&mut cursor).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn write_buf_rolls_back_bad_packets_preserves_state_and_shrinks_after_burst() {
        let (client_io, mut server_io) = duplex(256 * 1024);
        // State tracks whether the initial marker has been sent.
        let writer = FramedWriteBuf::with_state(client_io, false);

        let encode_item =
            |sent_first: &mut bool, item: &&[u8], out: &mut Vec<u8>| -> Result<(), String> {
                // Simulate partial write before failing on `b"BAD"` to verify checkpoint rollback.
                out.push(if *sent_first { 0x02 } else { 0x01 });
                if *item == b"BAD" {
                    return Err("rejected bad item".into());
                }
                out.extend_from_slice(&(item.len() as u16).to_be_bytes());
                out.extend_from_slice(item);
                *sent_first = true;
                Ok(())
            };

        // 1. Single bad packet fails with non-fatal `DatagramError::Rejected`,
        //    rolls back partial byte, and preserves `sent_first == false`.
        let err = writer
            .send_one(|s, out| encode_item(s, &b"BAD".as_slice(), out))
            .await
            .expect_err("bad item rejected");
        assert!(matches!(err, DatagramError::Rejected(_)));
        assert!(err.is_packet_error(DatagramOperation::Send));

        // 2. Mixed batch `[BAD, first, BAD, second]`: `first` still gets `0x01`
        //    (`sent_first` was preserved!), `second` gets `0x02`, both flush
        //    cleanly while `send_batch` reports `DatagramError::Rejected`.
        let batch: Vec<&[u8]> = vec![b"BAD", b"first", b"BAD", b"second"];
        let err = writer
            .send_batch(&batch, encode_item)
            .await
            .expect_err("batch surfaces rejected item");
        assert!(matches!(err, DatagramError::Rejected(_)));

        // 3. Server-side `respond_batch` with oversized (> 64 KiB) + bad item
        //    skips bad item without error and shrinks `buf` back to <= 64 KiB.
        let huge = vec![0x42_u8; 80 * 1024];
        let server_items: Vec<&[u8]> = vec![b"BAD", &huge];
        writer
            .respond_batch(&server_items, |s, item, out| encode_item(s, item, out))
            .await
            .expect("server responder skips bad packet without failing");
        assert!(writer.buffer_capacity().await <= SHRINK_WRITE_BUF_CAPACITY);

        drop(writer);
        let mut wire = Vec::new();
        server_io.read_to_end(&mut wire).await.unwrap();

        let mut expected = Vec::new();
        expected.push(0x01);
        expected.extend_from_slice(&5_u16.to_be_bytes());
        expected.extend_from_slice(b"first");
        expected.push(0x02);
        expected.extend_from_slice(&6_u16.to_be_bytes());
        expected.extend_from_slice(b"second");
        expected.push(0x02);
        expected.extend_from_slice(&(huge.len() as u16).to_be_bytes());
        expected.extend_from_slice(&huge);
        assert_eq!(wire, expected);
    }
}
