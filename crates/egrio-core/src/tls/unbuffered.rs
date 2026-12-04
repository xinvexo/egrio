//! Unbuffered TLS 1.3 client and server stream over `rustls`'s unbuffered
//! connection API, implementing [`SpliceableStream`] for standard TLS + XTLS
//! Vision without forking `rustls` or using `unsafe`.
//!
//! Why unbuffered: the wire bytes stay in a buffer of the stream's, and the
//! connection is shown them one record at a time (see [`Inbound`]). When
//! Vision reads `CMD_PADDING_DIRECT` out of a record and calls
//! [`enter_read_direct`], the bytes that arrived behind that record have not
//! been through the connection and are delivered verbatim on direct reads. A
//! TLS wrapper that buffers its own input has by then tried to decrypt them
//! (`BadRecordMac`).

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::{Buf, BytesMut};
use rustls::client::{ClientConnectionData, UnbufferedClientConnection};
#[cfg(feature = "server")]
use rustls::server::{ServerConnectionData, UnbufferedServerConnection};
use rustls::unbuffered::{ConnectionState, EncodeError, EncryptError, UnbufferedStatus};
use rustls::ClientConfig;
#[cfg(feature = "server")]
use rustls::ServerConfig;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::tls::splice::{poll_write_out, SpliceableStream};

/// Max plaintext bytes encrypted per TLS 1.3 record (RFC 8446 §5.1).
const MAX_PLAINTEXT_RECORD: usize = 16 * 1024;
/// Initial capacity for the peer's wire bytes during handshake.
const INITIAL_RAW_IN_CAP: usize = 8 * 1024;
/// A TLS record's header: type, version and the length of what follows.
const RECORD_HEADER: usize = 5;

pub(crate) trait UnbufferedSide: Send + Unpin {
    type Data;

    fn process_tls_records<'c, 'i>(
        &'c mut self,
        incoming_tls: &'i mut [u8],
    ) -> UnbufferedStatus<'c, 'i, Self::Data>;

    fn is_handshaking(&self) -> bool;

    #[cfg(feature = "server")]
    fn alpn_protocol(&self) -> Option<&[u8]>;
}

impl UnbufferedSide for UnbufferedClientConnection {
    type Data = ClientConnectionData;

    fn process_tls_records<'c, 'i>(
        &'c mut self,
        incoming_tls: &'i mut [u8],
    ) -> UnbufferedStatus<'c, 'i, Self::Data> {
        (**self).process_tls_records(incoming_tls)
    }

    fn is_handshaking(&self) -> bool {
        (**self).is_handshaking()
    }

    #[cfg(feature = "server")]
    fn alpn_protocol(&self) -> Option<&[u8]> {
        (**self).alpn_protocol()
    }
}

#[cfg(feature = "server")]
impl UnbufferedSide for UnbufferedServerConnection {
    type Data = ServerConnectionData;

    fn process_tls_records<'c, 'i>(
        &'c mut self,
        incoming_tls: &'i mut [u8],
    ) -> UnbufferedStatus<'c, 'i, Self::Data> {
        (**self).process_tls_records(incoming_tls)
    }

    fn is_handshaking(&self) -> bool {
        (**self).is_handshaking()
    }

    fn alpn_protocol(&self) -> Option<&[u8]> {
        (**self).alpn_protocol()
    }
}

/// The peer's wire bytes, and how many of them the TLS connection has been
/// shown.
///
/// rustls keeps no input of its own. What it has taken and is not done with,
/// a handshake message it has only part of, stays here, and it remembers
/// where: every call has to bring it the bytes it was shown before. So reads
/// and writes alike pass [`Self::shown`], and only a read shows it more, up
/// to the end of one record at a time. That record is then the last the
/// connection has seen: the bytes behind it are untouched when a caller
/// switches to direct reads.
///
/// A write used to pass an empty buffer instead, so as not to take a record
/// in. With part of a handshake message held, rustls then looked for the rest
/// at its offset in a buffer that had none and panicked.
struct Inbound {
    raw: BytesMut,
    shown: usize,
    /// How much of the record the connection is being shown has not been
    /// shown yet: none when `shown` ends where a record does.
    record_left: usize,
}

impl Inbound {
    fn new() -> Self {
        Self {
            raw: BytesMut::with_capacity(INITIAL_RAW_IN_CAP),
            shown: 0,
            record_left: 0,
        }
    }

    /// What the connection has been shown and has not discarded.
    fn shown(&mut self) -> &mut [u8] {
        &mut self.raw[..self.shown]
    }

    /// Drops the bytes the connection is done with from the front.
    fn discard(&mut self, count: usize) {
        self.raw.advance(count);
        self.shown -= count;
    }

    /// The stream is about to wait for its peer. With none of the peer's
    /// bytes in hand it keeps no buffer for the next of them: the buffer is
    /// as large as the largest read it has held, and a connection waits for
    /// far longer than it reads.
    fn wait(&mut self) {
        if self.raw.is_empty() {
            self.raw = BytesMut::new();
        }
    }

    /// Shows the connection more of what has arrived, as far as the end of
    /// the record it is in: the rest of that record, or the next one from its
    /// header on, which is where the connection refuses what is no record.
    /// For the connection to be shown more only once it is through with what
    /// it has. False when nothing more of that record is here.
    fn show_more(&mut self) -> bool {
        let unseen = &self.raw[self.shown..];
        if self.record_left == 0 {
            if unseen.len() < RECORD_HEADER {
                return false;
            }
            self.record_left =
                RECORD_HEADER + usize::from(u16::from_be_bytes([unseen[3], unseen[4]]));
        }
        let more = unseen.len().min(self.record_left);
        self.shown += more;
        self.record_left -= more;
        more != 0
    }
}

pub(crate) struct UnbufferedTlsStream<IO, Side = UnbufferedClientConnection> {
    io: IO,
    conn: Side,
    /// Wire bytes read from `io`. After `enter_read_direct` they go to the
    /// caller as they are, without passing through rustls.
    inbound: Inbound,
    /// Plaintext of a record the caller's buffer had no room for; allocated
    /// while it holds any.
    plain_out: BytesMut,
    /// Encrypted TLS records queued for writing to `io`; allocated while it
    /// holds any. A write, a flush or a shutdown sends them and a read never
    /// does (see [`poll_write_out`]).
    raw_out: BytesMut,
    read_direct: bool,
    write_direct: bool,
    peer_closed: bool,
    io_eof: bool,
    close_notify_queued: bool,
}

#[cfg(feature = "server")]
pub(crate) type UnbufferedServerTlsStream<IO> = UnbufferedTlsStream<IO, UnbufferedServerConnection>;

impl<IO: AsyncRead + AsyncWrite + Unpin> UnbufferedTlsStream<IO, UnbufferedClientConnection> {
    /// Drives the TLS 1.3 client handshake to completion and returns a
    /// [`SpliceableStream`] ready for application traffic.
    pub(crate) async fn connect(
        io: IO,
        config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
    ) -> io::Result<Self> {
        let conn = UnbufferedClientConnection::new(config, server_name)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        drive_handshake(io, conn).await
    }
}

#[cfg(feature = "server")]
impl<IO: AsyncRead + AsyncWrite + Unpin> UnbufferedTlsStream<IO, UnbufferedServerConnection> {
    /// Drives the TLS 1.3 server handshake (through `ClientFinished`) to
    /// completion and returns a [`SpliceableStream`] ready for application
    /// traffic without consuming any application record that came with the
    /// client's last flight.
    pub(crate) async fn accept(io: IO, config: Arc<ServerConfig>) -> io::Result<Self> {
        let conn = UnbufferedServerConnection::new(config)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        drive_handshake(io, conn).await
    }
}

impl<IO, Side: UnbufferedSide> UnbufferedTlsStream<IO, Side> {
    #[cfg(feature = "server")]
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn alpn_protocol(&self) -> Option<&[u8]> {
        self.conn.alpn_protocol()
    }
}

async fn read_handshake_chunk<IO: AsyncRead + Unpin>(
    io: &mut IO,
    dst: &mut BytesMut,
) -> io::Result<usize> {
    std::future::poll_fn(|cx| {
        let mut chunk = crate::buffer_pool::acquire_io_read_buffer();
        let mut rb = ReadBuf::new(&mut chunk);
        match Pin::new(&mut *io).poll_read(cx, &mut rb) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                let filled = rb.filled();
                let len = filled.len();
                if len > 0 {
                    dst.extend_from_slice(filled);
                }
                Poll::Ready(Ok(len))
            }
        }
    })
    .await
}

/// Writes out what the handshake has queued for the peer.
async fn send_flight<IO: AsyncWrite + Unpin>(
    io: &mut IO,
    raw_out: &mut BytesMut,
) -> io::Result<()> {
    if !raw_out.is_empty() {
        io.write_all(raw_out).await?;
        io.flush().await?;
        raw_out.clear();
    }
    Ok(())
}

/// Shows the connection more of the peer's handshake, reading for it when
/// none is here. False when the transport ends first.
async fn show_more_handshake<IO: AsyncRead + Unpin>(
    io: &mut IO,
    inbound: &mut Inbound,
) -> io::Result<bool> {
    while !inbound.show_more() {
        if read_handshake_chunk(io, &mut inbound.raw).await? == 0 {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn drive_handshake<IO, Side>(
    mut io: IO,
    mut conn: Side,
) -> io::Result<UnbufferedTlsStream<IO, Side>>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    Side: UnbufferedSide,
{
    let mut inbound = Inbound::new();
    let mut raw_out = BytesMut::with_capacity(4 * 1024);

    loop {
        let UnbufferedStatus { discard, state } = conn.process_tls_records(inbound.shown());
        let state = match state {
            Ok(state) => state,
            Err(error) => {
                inbound.discard(discard);
                return Err(tls_io_error(error));
            }
        };

        match state {
            ConnectionState::EncodeTlsData(mut encoder) => {
                let result = encode_into(&mut encoder, &mut raw_out);
                inbound.discard(discard);
                result?;
            }
            ConnectionState::TransmitTlsData(transmit) => {
                transmit.done();
                inbound.discard(discard);
                send_flight(&mut io, &mut raw_out).await?;
            }
            ConnectionState::BlockedHandshake => {
                inbound.discard(discard);
                send_flight(&mut io, &mut raw_out).await?;
                if !show_more_handshake(&mut io, &mut inbound).await? {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "TLS 1.3 handshake closed before completion",
                    ));
                }
            }
            ConnectionState::WriteTraffic(wt) => {
                drop(wt);
                inbound.discard(discard);
                send_flight(&mut io, &mut raw_out).await?;
                if !conn.is_handshaking() {
                    // Records that came with the peer's last flight have not
                    // been shown: `poll_read` takes them one at a time.
                    break;
                }
                // Server 0.5-RTT state before `ClientFinished`: wait for the
                // client's Finished flight so handshake completion and
                // authentication finish within the handshake budget.
                if !show_more_handshake(&mut io, &mut inbound).await? {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "TLS 1.3 peer closed before Finished",
                    ));
                }
            }
            ConnectionState::PeerClosed | ConnectionState::Closed => {
                inbound.discard(discard);
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer closed during TLS 1.3 handshake",
                ));
            }
            other => {
                let message = format!("unexpected rustls handshake state: {other:?}");
                inbound.discard(discard);
                return Err(io::Error::new(io::ErrorKind::InvalidData, message));
            }
        }
    }

    Ok(UnbufferedTlsStream {
        io,
        conn,
        inbound,
        plain_out: BytesMut::new(),
        raw_out: BytesMut::new(),
        read_direct: false,
        write_direct: false,
        peer_closed: false,
        io_eof: false,
        close_notify_queued: false,
    })
}

impl<IO: AsyncRead + AsyncWrite + Unpin, Side: UnbufferedSide> UnbufferedTlsStream<IO, Side> {
    fn poll_drain_raw_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        poll_write_out(&mut self.io, &mut self.raw_out, cx)
    }
}

impl<IO: AsyncRead + AsyncWrite + Send + Unpin, Side: UnbufferedSide> SpliceableStream
    for UnbufferedTlsStream<IO, Side>
{
    fn enter_read_direct(&mut self) {
        self.read_direct = true;
        self.inbound.wait();
    }

    fn enter_write_direct(&mut self) {
        self.write_direct = true;
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin, Side: UnbufferedSide> AsyncRead
    for UnbufferedTlsStream<IO, Side>
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if !this.plain_out.is_empty() {
            let take = this.plain_out.len().min(buf.remaining());
            buf.put_slice(&this.plain_out[..take]);
            this.plain_out.advance(take);
            if this.plain_out.is_empty() {
                this.plain_out = BytesMut::new();
            }
            return Poll::Ready(Ok(()));
        }

        if this.read_direct {
            let raw = &mut this.inbound.raw;
            if !raw.is_empty() {
                let take = raw.len().min(buf.remaining());
                buf.put_slice(&raw.split_to(take));
                if raw.is_empty() {
                    *raw = BytesMut::new();
                }
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut this.io).poll_read(cx, buf);
        }

        if this.peer_closed {
            return Poll::Ready(Ok(()));
        }

        loop {
            let UnbufferedStatus { mut discard, state } =
                this.conn.process_tls_records(this.inbound.shown());
            let state = match state {
                Ok(state) => state,
                Err(error) => {
                    this.inbound.discard(discard);
                    return Poll::Ready(Err(tls_io_error(error)));
                }
            };

            match state {
                ConnectionState::ReadTraffic(mut traffic) => {
                    // The plaintext of the one record the connection was
                    // shown: what the caller has no room for waits in
                    // `plain_out`.
                    while let Some(record) = traffic.next_record() {
                        let record = match record {
                            Ok(record) => record,
                            Err(error) => {
                                this.inbound.discard(discard);
                                return Poll::Ready(Err(tls_io_error(error)));
                            }
                        };
                        discard += record.discard;
                        let direct = record.payload.len().min(buf.remaining());
                        buf.put_slice(&record.payload[..direct]);
                        this.plain_out.extend_from_slice(&record.payload[direct..]);
                    }
                    this.inbound.discard(discard);
                    if !buf.filled().is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                }
                ConnectionState::EncodeTlsData(mut encoder) => {
                    // What the connection has to say waits in `raw_out` for
                    // this side's next write. Past the splice it is said to
                    // no one.
                    let result = if this.write_direct {
                        encode_into(&mut encoder, &mut BytesMut::new())
                    } else {
                        encode_into(&mut encoder, &mut this.raw_out)
                    };
                    this.inbound.discard(discard);
                    result?;
                }
                ConnectionState::TransmitTlsData(transmit) => {
                    transmit.done();
                    this.inbound.discard(discard);
                }
                ConnectionState::PeerClosed | ConnectionState::Closed => {
                    this.inbound.discard(discard);
                    this.peer_closed = true;
                    return Poll::Ready(Ok(()));
                }
                ConnectionState::WriteTraffic(_) | ConnectionState::BlockedHandshake => {
                    // The connection is through with what it was shown.
                    this.inbound.discard(discard);
                    while !this.inbound.show_more() {
                        if this.io_eof {
                            if this.inbound.raw.is_empty() {
                                // Clean transport close without close_notify (matches ClientTlsStream).
                                this.peer_closed = true;
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated TLS 1.3 record at EOF",
                            )));
                        }
                        let mut chunk = crate::buffer_pool::acquire_io_read_buffer();
                        let mut rb = ReadBuf::new(&mut chunk);
                        match Pin::new(&mut this.io).poll_read(cx, &mut rb) {
                            Poll::Pending => {
                                this.inbound.wait();
                                return Poll::Pending;
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Ready(Ok(())) if rb.filled().is_empty() => this.io_eof = true,
                            Poll::Ready(Ok(())) => this.inbound.raw.extend_from_slice(rb.filled()),
                        }
                    }
                }
                other => {
                    let message = format!("unexpected rustls read state: {other:?}");
                    this.inbound.discard(discard);
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, message)));
                }
            }
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin, Side: UnbufferedSide> AsyncWrite
    for UnbufferedTlsStream<IO, Side>
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this.poll_drain_raw_out(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }

        if this.write_direct {
            return Pin::new(&mut this.io).poll_write(cx, buf);
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk_len = buf.len().min(MAX_PLAINTEXT_RECORD);
        let chunk = &buf[..chunk_len];

        // The connection gets the bytes it was shown and no more, so a write
        // takes no record in: there is nothing here for it to discard.
        loop {
            let UnbufferedStatus { state, .. } =
                this.conn.process_tls_records(this.inbound.shown());
            let state = state.map_err(tls_io_error)?;
            match state {
                ConnectionState::WriteTraffic(mut wt) => {
                    encrypt_into(&mut wt, chunk, &mut this.raw_out)?;
                    break;
                }
                ConnectionState::TransmitTlsData(mut transmit) => {
                    if let Some(mut wt) = transmit.may_encrypt_app_data() {
                        encrypt_into(&mut wt, chunk, &mut this.raw_out)?;
                        transmit.done();
                        break;
                    }
                    transmit.done();
                    match this.poll_drain_raw_out(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Ready(Ok(())) => {}
                    }
                }
                ConnectionState::EncodeTlsData(mut encoder) => {
                    encode_into(&mut encoder, &mut this.raw_out)?;
                }
                ConnectionState::PeerClosed | ConnectionState::Closed => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "TLS 1.3 connection is closed",
                    )));
                }
                other => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected rustls write state: {other:?}"),
                    )));
                }
            }
        }

        // Best-effort write immediately; `poll_flush` drains anything left.
        if let Poll::Ready(Err(error)) = this.poll_drain_raw_out(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(chunk_len))
    }

    fn is_write_vectored(&self) -> bool {
        self.write_direct && self.raw_out.is_empty() && self.io.is_write_vectored()
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this.poll_drain_raw_out(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        if this.write_direct {
            return Pin::new(&mut this.io).poll_write_vectored(cx, bufs);
        }
        let first = bufs
            .iter()
            .find(|slice| !slice.is_empty())
            .map_or(&[][..], |slice| &**slice);
        Pin::new(this).poll_write(cx, first)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_raw_out(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_raw_out(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }

        if !this.write_direct && !this.close_notify_queued {
            this.close_notify_queued = true;
            loop {
                let UnbufferedStatus { state, .. } =
                    this.conn.process_tls_records(this.inbound.shown());
                match state {
                    Ok(ConnectionState::WriteTraffic(mut wt)) => {
                        let _ = queue_close_notify_into(&mut wt, &mut this.raw_out);
                        break;
                    }
                    Ok(ConnectionState::EncodeTlsData(mut encoder)) => {
                        if encode_into(&mut encoder, &mut this.raw_out).is_err() {
                            break;
                        }
                    }
                    Ok(ConnectionState::TransmitTlsData(transmit)) => {
                        transmit.done();
                    }
                    _ => break,
                }
            }
            match this.poll_drain_raw_out(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {}
            }
        }

        match Pin::new(&mut this.io).poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        if !this.write_direct {
            // The `close_notify` is this side's end; the transport stays open
            // until the stream is dropped (see `Transport::poll_shutdown` in
            // `tls/mod.rs`).
            return Poll::Ready(Ok(()));
        }
        // Past the splice there is no record to say it with: the transport's
        // own close is the only end the peer can see.
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

fn encode_into<Data>(
    encoder: &mut rustls::unbuffered::EncodeTlsData<'_, Data>,
    out: &mut BytesMut,
) -> io::Result<()> {
    let start = out.len();
    match encoder.encode(&mut []) {
        Ok(written) => {
            debug_assert_eq!(written, 0);
            Ok(())
        }
        Err(EncodeError::InsufficientSize(need)) => {
            out.resize(start + need.required_size, 0);
            match encoder.encode(&mut out[start..]) {
                Ok(written) => {
                    out.truncate(start + written);
                    Ok(())
                }
                Err(error) => {
                    out.truncate(start);
                    Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        error.to_string(),
                    ))
                }
            }
        }
        Err(error) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            error.to_string(),
        )),
    }
}

fn encrypt_into<Data>(
    wt: &mut rustls::unbuffered::WriteTraffic<'_, Data>,
    plaintext: &[u8],
    out: &mut BytesMut,
) -> io::Result<()> {
    let start = out.len();
    out.resize(start + plaintext.len() + 64, 0);
    match wt.encrypt(plaintext, &mut out[start..]) {
        Ok(written) => {
            out.truncate(start + written);
            Ok(())
        }
        Err(EncryptError::InsufficientSize(need)) => {
            out.resize(start + need.required_size, 0);
            match wt.encrypt(plaintext, &mut out[start..]) {
                Ok(written) => {
                    out.truncate(start + written);
                    Ok(())
                }
                Err(error) => {
                    out.truncate(start);
                    Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        error.to_string(),
                    ))
                }
            }
        }
        Err(error) => {
            out.truncate(start);
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                error.to_string(),
            ))
        }
    }
}

fn queue_close_notify_into<Data>(
    wt: &mut rustls::unbuffered::WriteTraffic<'_, Data>,
    out: &mut BytesMut,
) -> io::Result<()> {
    let start = out.len();
    out.resize(start + 64, 0);
    match wt.queue_close_notify(&mut out[start..]) {
        Ok(written) => {
            out.truncate(start + written);
            Ok(())
        }
        Err(EncryptError::InsufficientSize(need)) => {
            out.resize(start + need.required_size, 0);
            match wt.queue_close_notify(&mut out[start..]) {
                Ok(written) => {
                    out.truncate(start + written);
                    Ok(())
                }
                Err(error) => {
                    out.truncate(start);
                    Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        error.to_string(),
                    ))
                }
            }
        }
        Err(error) => {
            out.truncate(start);
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                error.to_string(),
            ))
        }
    }
}

fn tls_io_error(error: rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::tls::node_tls13_client_config;

    fn tls13_server_config() -> Arc<rustls::ServerConfig> {
        let key_pair = rcgen::KeyPair::generate().expect("keypair");
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .expect("params")
            .self_signed(&key_pair)
            .expect("self-signed");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("tls 1.3")
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone()],
                    rustls_pki_types::PrivateKeyDer::Pkcs8(key_pair.serialize_der().into()),
                )
                .expect("server config"),
        )
    }

    /// Proves that when the server sends an encrypted TLS 1.3 record followed
    /// IMMEDIATELY in the same TCP segment by raw unencrypted bytes, reading
    /// the decrypted record and calling `enter_read_direct()` delivers every
    /// coalesced raw byte verbatim with zero BadRecordMac corruption.
    #[tokio::test]
    async fn exact_record_boundary_splice_preserves_coalesced_raw_bytes() {
        let (client_io, server_io) = duplex(64 * 1024);
        let server_cfg = tls13_server_config();

        let server = tokio::spawn(async move {
            let mut tls = tokio_rustls::TlsAcceptor::from(server_cfg)
                .accept(server_io)
                .await
                .expect("server handshake");
            let mut req = [0_u8; 5];
            tls.read_exact(&mut req).await.unwrap();
            assert_eq!(&req, b"hello");

            tls.write_all(b"SWITCH").await.unwrap();
            tls.flush().await.unwrap();
            let (mut raw_server, _) = tls.into_inner();
            raw_server
                .write_all(b"\x17\x03\x03\x00\x11raw-inner-payload")
                .await
                .unwrap();
            raw_server.flush().await.unwrap();

            let mut back = [0_u8; 11];
            raw_server.read_exact(&mut back).await.unwrap();
            assert_eq!(&back, b"direct-back");
        });

        let config = node_tls13_client_config(true, &[]);
        let server_name = ServerName::try_from("localhost".to_string()).unwrap();
        let connect_fut = UnbufferedTlsStream::connect(client_io, config, server_name);
        assert!(
            std::mem::size_of_val(&connect_fut) < 4096,
            "handshake future must not hold an 8 KiB stack read array across await"
        );
        let mut client = connect_fut.await.expect("client handshake");

        client.write_all(b"hello").await.unwrap();
        client.flush().await.unwrap();

        tokio::task::yield_now().await;

        let mut switch = [0_u8; 6];
        client.read_exact(&mut switch).await.unwrap();
        assert_eq!(&switch, b"SWITCH");

        client.enter_read_direct();
        client.enter_write_direct();

        let mut raw = [0_u8; 22];
        client.read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, b"\x17\x03\x03\x00\x11raw-inner-payload");

        client.write_all(b"direct-back").await.unwrap();
        client.flush().await.unwrap();
        client.shutdown().await.unwrap();

        server.await.unwrap();
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn bidirectional_server_and_client_splice_preserves_coalesced_inner_tls_records() {
        use crate::certificate::server_tls13_config_from_pem;
        use crate::test_support::self_signed_pem;

        let (cert_pem, key_pem) = self_signed_pem();
        let server_cfg =
            server_tls13_config_from_pem(cert_pem.as_bytes(), key_pem.as_bytes(), &[]).unwrap();
        let client_cfg = node_tls13_client_config(true, &[]);

        let (client_io, server_io) = duplex(64 * 1024);

        let server_task = tokio::spawn(async move {
            let accept_fut = UnbufferedServerTlsStream::accept(server_io, server_cfg);
            assert!(
                std::mem::size_of_val(&accept_fut) < 4096,
                "server handshake future must not hold an 8 KiB stack read array"
            );
            let mut server = accept_fut.await.expect("server TLS 1.3 handshake");
            assert_eq!(server.alpn_protocol(), None);

            let mut switch = [0_u8; 6];
            server.read_exact(&mut switch).await.unwrap();
            assert_eq!(&switch, b"C2S_SW");
            server.enter_read_direct();

            let mut inner_c2s = [0_u8; 22];
            server.read_exact(&mut inner_c2s).await.unwrap();
            assert_eq!(&inner_c2s, b"\x17\x03\x03\x00\x11client-raw-record");

            server.write_all(b"S2C_SW").await.unwrap();
            server.flush().await.unwrap();
            server.enter_write_direct();
            server
                .write_all(b"\x17\x03\x03\x00\x11server-raw-record")
                .await
                .unwrap();
            server.flush().await.unwrap();
            server.shutdown().await.unwrap();
        });

        let sni = ServerName::try_from("localhost".to_string()).unwrap();
        let mut client = UnbufferedTlsStream::connect(client_io, client_cfg, sni)
            .await
            .expect("client TLS 1.3 handshake");

        client.write_all(b"C2S_SW").await.unwrap();
        client.flush().await.unwrap();
        client.enter_write_direct();
        client
            .write_all(b"\x17\x03\x03\x00\x11client-raw-record")
            .await
            .unwrap();
        client.flush().await.unwrap();

        let mut s2c_sw = [0_u8; 6];
        client.read_exact(&mut s2c_sw).await.unwrap();
        assert_eq!(&s2c_sw, b"S2C_SW");
        client.enter_read_direct();

        let mut inner_s2c = [0_u8; 22];
        client.read_exact(&mut inner_s2c).await.unwrap();
        assert_eq!(&inner_s2c, b"\x17\x03\x03\x00\x11server-raw-record");

        server_task.await.unwrap();
    }

    /// A peer may send a handshake message in two records. With the first of
    /// them held, a write used to panic inside rustls ("range start index 24
    /// out of range for slice of length 0"): it was given an empty buffer to
    /// look for the rest of the message in.
    #[tokio::test]
    async fn a_write_between_two_records_of_a_handshake_message_goes_through() {
        let (client_raw, server_raw) = duplex(64 * 1024);
        let server = tokio::spawn(async move {
            crate::tls::reality::test_support::accept_tls13_for_test(server_raw)
                .await
                .unwrap()
        });
        let sni = ServerName::try_from("localhost".to_string()).unwrap();
        let mut client =
            UnbufferedTlsStream::connect(client_raw, node_tls13_client_config(true, &[]), sni)
                .await
                .unwrap();
        let mut srv = server.await.unwrap();

        // A KeyUpdate (handshake type 24, one byte long, asking for none in
        // return): its first two bytes in a record of their own.
        srv.send_raw_handshake_for_test(&[24, 0]).await.unwrap();
        let mut byte = [0_u8; 1];
        let waits = std::future::poll_fn(|cx| {
            let mut buf = ReadBuf::new(&mut byte);
            Poll::Ready(Pin::new(&mut client).poll_read(cx, &mut buf).is_pending())
        })
        .await;
        assert!(waits, "half a handshake message is nothing to read");
        assert_eq!(client.inbound.shown, client.inbound.raw.len());
        assert_ne!(client.inbound.shown, 0, "the connection holds the record");

        client.write_all(b"written").await.unwrap();
        client.flush().await.unwrap();
        let mut written = [0_u8; 7];
        srv.read_exact(&mut written).await.unwrap();
        assert_eq!(&written, b"written");

        // The rest of the message, and bytes under the key it announced.
        srv.send_raw_handshake_for_test(&[0, 1, 0]).await.unwrap();
        srv.update_write_key_for_test().unwrap();
        srv.write_all(b"after").await.unwrap();
        srv.flush().await.unwrap();
        let mut after = [0_u8; 5];
        client.read_exact(&mut after).await.unwrap();
        assert_eq!(&after, b"after");
        assert_eq!(client.inbound.shown, 0);

        client.shutdown().await.unwrap();
    }

    /// The same for this stream and for the REALITY one, which is the server
    /// here: each ends its side with `close_notify` alone, and the other's
    /// bytes still pass a TCP proxy that ends a session at a FIN.
    #[tokio::test]
    async fn a_reply_to_a_half_closed_stream_passes_a_proxy_that_ends_at_a_fin() {
        for client_ends_first in [true, false] {
            let (client_io, proxy_client) = duplex(64 * 1024);
            let (proxy_server, server_io) = duplex(64 * 1024);
            tokio::spawn(crate::test_support::proxy_ending_at_a_fin(
                proxy_client,
                proxy_server,
            ));
            let server = tokio::spawn(async move {
                crate::tls::reality::test_support::accept_tls13_for_test(server_io)
                    .await
                    .unwrap()
            });
            let sni = ServerName::try_from("localhost".to_string()).unwrap();
            let mut client =
                UnbufferedTlsStream::connect(client_io, node_tls13_client_config(true, &[]), sni)
                    .await
                    .unwrap();
            let mut srv = server.await.unwrap();

            let mut heard = Vec::new();
            if client_ends_first {
                client.write_all(b"request").await.unwrap();
                client.shutdown().await.unwrap();
                srv.read_to_end(&mut heard).await.unwrap();
                assert_eq!(heard, b"request");
                srv.write_all(b"reply").await.unwrap();
                srv.shutdown().await.unwrap();
                heard.clear();
                client.read_to_end(&mut heard).await.unwrap();
            } else {
                srv.write_all(b"request").await.unwrap();
                srv.shutdown().await.unwrap();
                client.read_to_end(&mut heard).await.unwrap();
                assert_eq!(heard, b"request");
                client.write_all(b"reply").await.unwrap();
                client.shutdown().await.unwrap();
                heard.clear();
                srv.read_to_end(&mut heard).await.unwrap();
            }
            assert_eq!(heard, b"reply", "client ends first: {client_ends_first}");
        }
    }

    /// A stream that waits for its peer holds no buffer for what the peer
    /// sends next: this one, and the REALITY one, which is the server here.
    /// Each kept the wire bytes of its largest reads allocated, and the
    /// plaintext a short read had left of a record, for as long as it lived:
    /// 146 KiB here in either, where rustls's own buffered stream keeps 4.
    #[tokio::test]
    async fn a_stream_that_waits_for_its_peer_holds_no_read_buffer() {
        const BURST: usize = 1024 * 1024;
        let (client_io, server_io) = duplex(64 * 1024);
        let server = tokio::spawn(async move {
            crate::tls::reality::test_support::accept_tls13_for_test(server_io)
                .await
                .unwrap()
        });
        let sni = ServerName::try_from("localhost".to_string()).unwrap();
        let mut client =
            UnbufferedTlsStream::connect(client_io, node_tls13_client_config(true, &[]), sni)
                .await
                .unwrap();
        let mut srv = server.await.unwrap();

        // Each sends the other a megabyte, which the other reads through a
        // buffer shorter than a record first: the rest of the record waits
        // in the stream.
        async fn send(stream: &mut (impl AsyncWrite + Unpin)) {
            stream.write_all(&vec![0x5a_u8; BURST]).await.unwrap();
            stream.flush().await.unwrap();
        }
        async fn receive(stream: &mut (impl AsyncRead + Unpin)) {
            let mut short = [0_u8; 1024];
            stream.read_exact(&mut short).await.unwrap();
            let mut rest = vec![0_u8; BURST - short.len()];
            stream.read_exact(&mut rest).await.unwrap();
        }
        tokio::join!(send(&mut srv), receive(&mut client));
        tokio::join!(send(&mut client), receive(&mut srv));

        async fn waits(stream: &mut (impl AsyncRead + Unpin)) -> bool {
            let mut byte = [0_u8; 1];
            std::future::poll_fn(|cx| {
                let mut buf = ReadBuf::new(&mut byte);
                Poll::Ready(Pin::new(&mut *stream).poll_read(cx, &mut buf).is_pending())
            })
            .await
        }
        assert!(waits(&mut client).await);
        assert!(waits(&mut srv).await);
        assert_eq!(crate::test_support::allocated(&mut client.inbound.raw), 0);
        assert_eq!(crate::test_support::allocated(&mut client.plain_out), 0);
        assert_eq!(srv.read_buffers_for_test(), 0);
    }

    #[tokio::test]
    async fn a_writer_that_waits_is_woken_beside_a_task_that_reads() {
        let (client_io, server_io) = duplex(64);
        let server = tokio::spawn(async move {
            crate::tls::reality::test_support::accept_tls13_for_test(server_io)
                .await
                .unwrap()
        });
        let sni = ServerName::try_from("localhost".to_string()).unwrap();
        let client =
            UnbufferedTlsStream::connect(client_io, node_tls13_client_config(true, &[]), sni)
                .await
                .unwrap();
        let srv = server.await.unwrap();
        crate::test_support::assert_a_waiting_writer_is_woken_beside_a_reader(client, srv).await;
    }

    #[tokio::test]
    async fn shrinks_large_raw_out_when_drained_and_bounds_zero_window_key_update_flood() {
        /// Transport wrapper that records `poll_flush` calls and can simulate a
        /// zero TCP send window (`block_writes == true`) on demand.
        struct GatedTransport<S> {
            inner: S,
            drip_reads: Arc<AtomicBool>,
            block_writes: Arc<AtomicBool>,
            flushed: Arc<AtomicBool>,
        }

        impl<S: AsyncRead + Unpin> AsyncRead for GatedTransport<S> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.drip_reads.load(Ordering::Acquire) && buf.remaining() > 50 {
                    let mut tmp = [0_u8; 50];
                    let mut sub = ReadBuf::new(&mut tmp);
                    std::task::ready!(Pin::new(&mut self.inner).poll_read(cx, &mut sub))?;
                    buf.put_slice(sub.filled());
                    return Poll::Ready(Ok(()));
                }
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }

        impl<S: AsyncWrite + Unpin> AsyncWrite for GatedTransport<S> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.block_writes.load(Ordering::Acquire) {
                    return Poll::Pending;
                }
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }

            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                let res = Pin::new(&mut self.inner).poll_flush(cx);
                if res.is_ready() {
                    self.flushed.store(true, Ordering::Release);
                }
                res
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let (client_raw, server_raw) = duplex(512 * 1024);
        let drip_reads = Arc::new(AtomicBool::new(false));
        let block_writes = Arc::new(AtomicBool::new(false));
        let flushed = Arc::new(AtomicBool::new(false));
        let gated_client = GatedTransport {
            inner: client_raw,
            drip_reads: Arc::clone(&drip_reads),
            block_writes: Arc::clone(&block_writes),
            flushed: Arc::clone(&flushed),
        };

        let server_handle = tokio::spawn(async move {
            crate::tls::reality::test_support::accept_tls13_for_test(server_raw)
                .await
                .unwrap()
        });

        let client_cfg = node_tls13_client_config(true, &[]);
        let sni = ServerName::try_from("localhost".to_string()).unwrap();
        let mut client = UnbufferedTlsStream::connect(gated_client, client_cfg, sni)
            .await
            .unwrap();
        let mut srv = server_handle.await.unwrap();

        // 1. Once a record is written out, `raw_out` holds nothing.
        client.write_all(&vec![0xaa; 16 * 1024]).await.unwrap();
        client.flush().await.unwrap();
        assert_eq!(client.raw_out.capacity(), 0);

        // Drain that 16 KiB record on the server side.
        let mut sink_record = vec![0_u8; 16 * 1024];
        srv.read_exact(&mut sink_record).await.unwrap();
        assert!(sink_record.iter().all(|&b| b == 0xaa));

        // 2. Simulate peer zero receive window on client write side, then flood
        //    1500 `[1B AppData + KeyUpdate(update_requested = 1)]` pairs from the server:
        //    rustls coalesces pending KeyUpdate replies in O(1) without growing `raw_out`!
        block_writes.store(true, Ordering::Release);
        flushed.store(false, Ordering::Release);

        for _ in 0..1500 {
            srv.write_all(b"x").await.unwrap();
            srv.flush().await.unwrap();
            srv.send_key_update_for_test(true).await.unwrap();
        }
        let srv_reader = tokio::spawn(async move {
            let mut got = vec![0_u8; 16 * 1024];
            srv.read_exact(&mut got).await.unwrap();
            assert!(got.iter().all(|&b| b == 0xbb));
            srv.drain_into_sink_for_test().await;
        });

        let mut out_byte = [0_u8; 1];
        for _ in 0..1500 {
            client.read_exact(&mut out_byte).await.unwrap();
            assert_eq!(&out_byte, b"x");
        }
        assert!(
            client.raw_out.is_empty(),
            "reading 1500 KeyUpdate(1) records queues nothing for the transport"
        );

        // Queue one 16 KiB write + the coalesced KeyUpdate(0) into `raw_out` while
        // `block_writes` is still true.
        let wrote =
            std::future::poll_fn(|cx| Pin::new(&mut client).poll_write(cx, &[0xbb; 16 * 1024]))
                .await
                .unwrap();
        assert_eq!(wrote, 16 * 1024);
        assert!(client.raw_out.len() > 16 * 1024);

        // 3. Re-open write window: the flush sends the KeyUpdate(0) and the
        //    16 KiB of ciphertext behind it, and `raw_out` then holds nothing.
        block_writes.store(false, Ordering::Release);
        client.flush().await.unwrap();
        assert!(client.raw_out.is_empty());
        assert_eq!(client.raw_out.capacity(), 0);
        assert_eq!(client.read(&mut out_byte).await.unwrap(), 0);
        drop(client);
        srv_reader.await.unwrap();
    }
}
