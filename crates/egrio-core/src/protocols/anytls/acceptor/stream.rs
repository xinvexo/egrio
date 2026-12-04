use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::{CancellationToken, PollSemaphore};

use super::super::codec::{
    append_frame, append_frame_header, CMD_FIN, CMD_HEART_RESPONSE, CMD_PSH, HEADER_LEN,
    MAX_FRAME_PAYLOAD,
};

const WRITE_COALESCE_CAP: usize = 64 * 1024;
const MAX_QUEUED_HEARTBEATS: usize = 8;
const MAX_QUEUED_CONTROLS: usize = 600;
pub(super) const MIN_PERMIT_CHARGE: usize = 256;

pub(super) type ReadChunk = (BytesMut, OwnedSemaphorePermit);

enum WriteCommand {
    Frame(BytesMut, OwnedSemaphorePermit),
    Flush(oneshot::Sender<()>),
}

#[derive(Clone)]
pub(super) struct SessionWriter {
    queue: mpsc::UnboundedSender<WriteCommand>,
    data_budget: Arc<Semaphore>,
    controls: Arc<Semaphore>,
    heartbeats: Arc<Semaphore>,
    max_frame_chunk: usize,
    cancel: CancellationToken,
}

impl SessionWriter {
    pub(super) fn new(
        window: usize,
        cancel: CancellationToken,
        wr: impl AsyncWrite + Unpin,
    ) -> (Self, impl Future<Output = io::Result<()>>) {
        let window = window.max(MIN_PERMIT_CHARGE * 2);
        let (queue, rx) = mpsc::unbounded_channel();
        let writer = Self {
            queue,
            data_budget: Arc::new(Semaphore::new(window)),
            controls: Arc::new(Semaphore::new(MAX_QUEUED_CONTROLS)),
            heartbeats: Arc::new(Semaphore::new(MAX_QUEUED_HEARTBEATS)),
            max_frame_chunk: (window / 2).clamp(MIN_PERMIT_CHARGE, MAX_FRAME_PAYLOAD),
            cancel,
        };
        (writer, write_frames(wr, rx))
    }

    pub(super) fn control(&self, cmd: u8, sid: u32, payload: &[u8]) {
        let permit = if cmd == CMD_HEART_RESPONSE {
            let Ok(permit) = self.heartbeats.clone().try_acquire_owned() else {
                return;
            };
            permit
        } else {
            let Ok(permit) = self.controls.clone().try_acquire_owned() else {
                // Losing a required stream-status frame would leave the peer waiting.
                self.cancel.cancel();
                return;
            };
            permit
        };
        let mut frame = BytesMut::with_capacity(HEADER_LEN + payload.len());
        append_frame(&mut frame, cmd, sid, payload);
        let _ = self.queue.send(WriteCommand::Frame(frame, permit));
    }

    pub(super) fn finish(&self, sid: u32, fin: &AtomicBool) -> bool {
        let first = !fin.swap(true, Ordering::AcqRel);
        if first {
            self.control(CMD_FIN, sid, &[]);
        }
        first
    }

    // The marker follows the caller's writes in the same FIFO, including when
    // other streams submit frames concurrently. Only flush callers need a wakeup.
    pub(super) fn flush(&self) -> io::Result<oneshot::Receiver<()>> {
        let (ack, flushed) = oneshot::channel();
        self.queue
            .send(WriteCommand::Flush(ack))
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Ok(flushed)
    }
}

async fn write_frames(
    mut wr: impl AsyncWrite + Unpin,
    mut queue: mpsc::UnboundedReceiver<WriteCommand>,
) -> io::Result<()> {
    let mut permits = Vec::new();
    while let Some(mut command) = queue.recv().await {
        let mut batch = BytesMut::new();
        let flush = loop {
            match command {
                WriteCommand::Frame(bytes, permit) => {
                    permits.push(permit);
                    if batch.is_empty() {
                        batch = bytes;
                    } else {
                        batch.extend_from_slice(&bytes);
                    }
                }
                WriteCommand::Flush(ack) => break Some(ack),
            }
            if batch.len() >= WRITE_COALESCE_CAP {
                break None;
            }
            let Ok(next) = queue.try_recv() else {
                break None;
            };
            command = next;
        };
        if !batch.is_empty() {
            wr.write_all(&batch).await?;
            wr.flush().await?;
        }
        permits.clear();
        if let Some(ack) = flush {
            let _ = ack.send(());
        }
        if permits.capacity() > 16 {
            permits = Vec::new();
        }
    }
    Ok(())
}

pub(super) struct AnyTlsServerStream {
    pub(super) sid: u32,
    /// Set when either endpoint closes the wire stream.
    pub(super) fin: Arc<AtomicBool>,
    rx: Option<mpsc::UnboundedReceiver<ReadChunk>>,
    current: Option<ReadChunk>,
    writer: SessionWriter,
    write_budget: PollSemaphore,
    flush_wait: Option<oneshot::Receiver<()>>,
    dirty: bool,
}

impl AnyTlsServerStream {
    pub(super) fn new(
        sid: u32,
        rx: mpsc::UnboundedReceiver<ReadChunk>,
        writer: SessionWriter,
    ) -> Self {
        Self {
            sid,
            fin: Arc::default(),
            rx: Some(rx),
            current: None,
            write_budget: PollSemaphore::new(Arc::clone(&writer.data_budget)),
            writer,
            flush_wait: None,
            dirty: false,
        }
    }
}

impl AsyncRead for AnyTlsServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let Some(rx) = &mut this.rx else {
            return Poll::Ready(Ok(()));
        };
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let initial = out.filled().len();
        loop {
            if let Some((chunk, _)) = this.current.as_mut() {
                let take = chunk.len().min(out.remaining());
                out.put_slice(&chunk[..take]);
                chunk.advance(take);
                if chunk.is_empty() {
                    this.current = None;
                }
                if out.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
            }
            if out.filled().len() > initial {
                let Ok(chunk) = rx.try_recv() else {
                    return Poll::Ready(Ok(()));
                };
                this.current = Some(chunk);
            } else {
                let Some(chunk) = ready!(rx.poll_recv(cx)) else {
                    return if this.fin.load(Ordering::Acquire) {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "AnyTLS carrier ended before stream FIN",
                        )))
                    };
                };
                this.current = Some(chunk);
            }
        }
    }
}

impl AsyncWrite for AnyTlsServerStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_vectored(cx, &[io::IoSlice::new(bytes)])
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let accept = bufs
            .iter()
            .map(|buf| buf.len())
            .sum::<usize>()
            .min(self.writer.max_frame_chunk);
        if accept == 0 {
            return Poll::Ready(Ok(0));
        }
        if self.rx.is_none() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if self.fin.load(Ordering::Acquire) {
            // The client has closed its receiver. A reply has no recipient, but
            // an error here would also interrupt delivery of its pending upload.
            return Poll::Ready(Ok(accept));
        }
        let cost = accept.max(MIN_PERMIT_CHARGE) as u32;
        let permit = ready!(self.write_budget.poll_acquire_many(cx, cost))
            .ok_or(io::ErrorKind::BrokenPipe)?;
        let mut frame = BytesMut::with_capacity(HEADER_LEN + accept);
        append_frame_header(&mut frame, CMD_PSH, self.sid, accept as u16);
        let mut remaining = accept;
        for buf in bufs {
            let take = remaining.min(buf.len());
            frame.extend_from_slice(&buf[..take]);
            remaining -= take;
            if remaining == 0 {
                break;
            }
        }
        self.writer
            .queue
            .send(WriteCommand::Frame(frame, permit))
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        self.dirty = true;
        self.flush_wait = None;
        Poll::Ready(Ok(accept))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.dirty || self.fin.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        if self.flush_wait.is_none() {
            self.flush_wait = Some(self.writer.flush()?);
        }
        let ack = self.flush_wait.as_mut().expect("pending flush");
        let result = ready!(Pin::new(ack).poll(cx));
        self.flush_wait = None;
        result.map_err(|_| io::ErrorKind::BrokenPipe)?;
        self.dirty = false;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        if self.writer.finish(self.sid, &self.fin) {
            self.rx = None;
            self.current = None;
            // The relay may have polled its upload before this shutdown.
            cx.waker().wake_by_ref();
        }
        // If the peer already sent FIN, bytes preceding it still belong to the upload.
        Poll::Ready(Ok(()))
    }
}
