//! VLESS XUDP (`CommandMux = 0x03`) datagram framing: Xray-core `common/mux`
//! single-session UDP relay over a byte stream, providing RFC 4787 EIM/EIF
//! (one VLESS connection per client UDP session, per-packet target on send
//! and per-packet origin on receive).
//!
//! Wire reference: XTLS/Xray-core `common/mux/frame.go` & `server.go`:
//! - `[meta_len: u16 BE][meta: meta_len bytes]`
//!   - `meta[0..2]`: `session_id: u16 BE` (`1` for single-session XUDP)
//!   - `meta[2]`: `status` (`0x01` New, `0x02` Keep, `0x03` End, `0x04` KeepAlive)
//!   - `meta[3]`: `option` bitmask (`0x01` OptionData, `0x02` OptionError)
//!   - `New` (and `Keep` carrying a UDP destination/origin):
//!     `[network = 0x02 (UDP)][port: u16 BE][atyp: u8][addr]`
//!   - `New` (UDP with OptionData): `[global_id: 8B]` appended to metadata
//! - When `option & OptionData != 0`: `[payload_len: u16 BE][payload]`.

use std::io;

use bytes::{Buf, BytesMut};
use rand::Rng;
use tokio::io::{AsyncRead, ReadHalf, WriteHalf};

use crate::outbound::{
    BoxedOutboundStream, DatagramError, DatagramFuture, DatagramSendCancellation,
    OutboundDatagramReceiver, OutboundDatagramSender, OutboundDatagramTransport,
};
use crate::protocols::framed_udp::{
    DecodeStep, FramedDatagramCodec, FramedDatagramReader, FramedWriteBuf,
};
use crate::protocols::vless::codec::{encode_vless_address, parse_vless_address};
use crate::target::ConnectTarget;

/// Fixed sub-session ID inside a single-session XUDP VLESS connection.
pub(crate) const XUDP_SESSION_ID: u16 = 1;

pub(crate) const STATUS_NEW: u8 = 0x01;
pub(crate) const STATUS_KEEP: u8 = 0x02;
pub(crate) const STATUS_END: u8 = 0x03;
pub(crate) const STATUS_KEEP_ALIVE: u8 = 0x04;

pub(crate) const OPTION_DATA: u8 = 0x01;
pub(crate) const TARGET_NETWORK_UDP: u8 = 0x02;

/// Maximum metadata length accepted by Xray-core's `FrameMetadata::Unmarshal`.
pub(crate) const MAX_META_LEN: usize = 512;

/// Generates a non-zero 8-byte XUDP GlobalID for one UDP association.
pub(crate) fn random_global_id() -> [u8; 8] {
    let mut id = [0_u8; 8];
    rand::rng().fill_bytes(&mut id);
    if id == [0_u8; 8] {
        id[0] = 1;
    }
    id
}

/// Wraps a VLESS `CommandMux` stream (with VLESS response header stripping
/// already attached on the read side) into Egrio's `OutboundDatagramTransport`.
pub(crate) fn new_xudp_transport(
    stream: BoxedOutboundStream,
    default_target: ConnectTarget,
) -> OutboundDatagramTransport {
    let (read, write) = tokio::io::split(stream);
    OutboundDatagramTransport {
        sender: Box::new(XudpSender {
            writer: FramedWriteBuf::with_state(
                write,
                XudpClientWriteState {
                    sent_new: false,
                    global_id: random_global_id(),
                },
            ),
        }),
        receiver: Box::new(XudpReceiver {
            read,
            frames: XudpFrameReader::default(),
            default_target,
        }),
    }
}

/// Appends one XUDP datagram frame onto `out` in place for `XUDP_SESSION_ID`:
/// `StatusNew` with `GlobalID` on the first datagram and `StatusKeep` with the
/// target address on subsequent datagrams.
pub(crate) fn append_xudp_frame(
    out: &mut Vec<u8>,
    is_new: bool,
    global_id: &[u8; 8],
    target: &ConnectTarget,
    payload: &[u8],
) -> Result<(), String> {
    append_xudp_frame_for_session(out, XUDP_SESSION_ID, is_new, global_id, target, payload)
}

/// Appends one XUDP datagram frame onto `out` in place for an explicit
/// `session_id` (used by server-side `CMD_MUX` responders to preserve each
/// client sub-session ID).
pub(crate) fn append_xudp_frame_for_session(
    out: &mut Vec<u8>,
    session_id: u16,
    is_new: bool,
    global_id: &[u8; 8],
    target: &ConnectTarget,
    payload: &[u8],
) -> Result<(), String> {
    if payload.len() > u16::MAX as usize {
        return Err(format!(
            "VLESS XUDP payload of {} bytes exceeds the frame length field",
            payload.len()
        ));
    }

    let meta_len_pos = out.len();
    out.reserve(2 + 4 + 1 + 24 + if is_new { 8 } else { 0 });
    out.extend_from_slice(&[0, 0]);
    let meta_start = out.len();
    out.extend_from_slice(&session_id.to_be_bytes());
    out.push(if is_new { STATUS_NEW } else { STATUS_KEEP });
    out.push(OPTION_DATA);
    out.push(TARGET_NETWORK_UDP);
    if let Err(error) = encode_vless_address(target, out) {
        out.truncate(meta_len_pos);
        return Err(error);
    }
    if is_new {
        out.extend_from_slice(global_id);
    }
    let meta_len = out.len() - meta_start;
    if meta_len > MAX_META_LEN {
        out.truncate(meta_len_pos);
        return Err(format!(
            "VLESS XUDP metadata length {meta_len} exceeds {MAX_META_LEN}"
        ));
    }
    out[meta_len_pos..meta_len_pos + 2].copy_from_slice(&(meta_len as u16).to_be_bytes());
    out.reserve(2 + payload.len());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

/// Encodes one XUDP datagram frame: `StatusNew` with `GlobalID` on the first
/// datagram and `StatusKeep` with the target address on subsequent datagrams.
#[cfg(test)]
pub(crate) fn encode_xudp_frame(
    is_new: bool,
    global_id: &[u8; 8],
    target: &ConnectTarget,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let mut frame = Vec::new();
    append_xudp_frame(&mut frame, is_new, global_id, target, payload)?;
    Ok(frame)
}

/// Exact single-frame XUDP reader for mock server loops in unit tests that do
/// not carry an [`XudpFrameReader`] across iterations.
#[cfg(test)]
pub(crate) async fn read_xudp_frame<R: AsyncRead + Unpin + ?Sized>(
    io: &mut R,
    default_target: &ConnectTarget,
) -> io::Result<Option<(ConnectTarget, Vec<u8>)>> {
    use tokio::io::AsyncReadExt as _;
    loop {
        let mut first = [0_u8; 1];
        if io.read(&mut first).await? == 0 {
            return Ok(None);
        }
        let mut second = [0_u8; 1];
        io.read_exact(&mut second).await?;
        let meta_len = u16::from_be_bytes([first[0], second[0]]) as usize;
        if !(4..=MAX_META_LEN).contains(&meta_len) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid VLESS XUDP metadata length {meta_len}"),
            ));
        }
        let mut buf = BytesMut::with_capacity(2 + meta_len + 2);
        buf.extend_from_slice(&[first[0], second[0]]);
        buf.resize(2 + meta_len, 0);
        io.read_exact(&mut buf[2..2 + meta_len]).await?;
        let has_data = (buf[5] & OPTION_DATA) != 0;
        if has_data {
            let mut plen = [0_u8; 2];
            io.read_exact(&mut plen).await?;
            let payload_len = u16::from_be_bytes(plen) as usize;
            let start = buf.len();
            buf.extend_from_slice(&plen);
            buf.resize(start + 2 + payload_len, 0);
            io.read_exact(&mut buf[start + 2..]).await?;
        }
        match XudpCodec.decode(&mut buf)? {
            DecodeStep::Frame(XudpFrame::Datagram {
                target, payload, ..
            }) => {
                return Ok(Some((
                    target.unwrap_or_else(|| default_target.clone()),
                    payload,
                )));
            }
            DecodeStep::Frame(XudpFrame::End { .. }) => return Ok(None),
            DecodeStep::Frame(XudpFrame::Open { .. }) | DecodeStep::Skip => continue,
            DecodeStep::NeedMore => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete XUDP frame",
                ))
            }
        }
    }
}

/// Decoded XUDP sub-session event yielded by [`XudpFrameReader::read_raw_frame`].
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum XudpFrame {
    /// `StatusNew` without `OPTION_DATA`, establishing a sub-session's target.
    Open {
        session_id: u16,
        target: ConnectTarget,
        global_id: Option<[u8; 8]>,
    },
    /// `StatusNew` or `StatusKeep` carrying a UDP datagram payload.
    Datagram {
        session_id: u16,
        status: u8,
        target: Option<ConnectTarget>,
        global_id: Option<[u8; 8]>,
        payload: Vec<u8>,
    },
    /// `StatusEnd` closing `session_id` without tearing down sibling sub-sessions.
    End { session_id: u16 },
}

#[derive(Default)]
struct XudpCodec;

impl FramedDatagramCodec for XudpCodec {
    type Item = XudpFrame;
    const PROTOCOL_LABEL: &'static str = "VLESS XUDP";

    fn decode(&mut self, buf: &mut BytesMut) -> io::Result<DecodeStep<XudpFrame>> {
        if buf.len() < 2 {
            return Ok(DecodeStep::NeedMore);
        }
        let meta_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        if !(4..=MAX_META_LEN).contains(&meta_len) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid VLESS XUDP metadata length {meta_len}"),
            ));
        }
        let meta_end = 2 + meta_len;
        if buf.len() < meta_end {
            return Ok(DecodeStep::NeedMore);
        }
        let session_id = u16::from_be_bytes([buf[2], buf[3]]);
        let status = buf[4];
        let option = buf[5];
        let has_data = (option & OPTION_DATA) != 0;

        match status {
            STATUS_END | STATUS_KEEP_ALIVE => {
                let total_len = if has_data {
                    if buf.len() < meta_end + 2 {
                        return Ok(DecodeStep::NeedMore);
                    }
                    let discard_len =
                        u16::from_be_bytes([buf[meta_end], buf[meta_end + 1]]) as usize;
                    meta_end + 2 + discard_len
                } else {
                    meta_end
                };
                if buf.len() < total_len {
                    return Ok(DecodeStep::NeedMore);
                }
                buf.advance(total_len);
                if status == STATUS_END {
                    Ok(DecodeStep::Frame(XudpFrame::End { session_id }))
                } else {
                    Ok(DecodeStep::Skip)
                }
            }
            STATUS_NEW | STATUS_KEEP => {
                let meta = &buf[2..meta_end];
                let (origin, global_id) = if meta.len() > 4 {
                    if meta[4] != TARGET_NETWORK_UDP {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unexpected VLESS XUDP network {}", meta[4]),
                        ));
                    }
                    let (target, consumed) = parse_vless_address(&meta[5..])
                        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
                    let rem = meta.len() - (5 + consumed);
                    let global_id = match rem {
                        0 => None,
                        8 => Some(
                            meta[5 + consumed..5 + consumed + 8]
                                .try_into()
                                .expect("8-byte XUDP GlobalID"),
                        ),
                        _ => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unexpected VLESS XUDP metadata tail ({rem} bytes)"),
                            ));
                        }
                    };
                    (Some(target), global_id)
                } else {
                    (None, None)
                };
                if !has_data {
                    buf.advance(meta_end);
                    if status == STATUS_NEW {
                        if let Some(target) = origin {
                            return Ok(DecodeStep::Frame(XudpFrame::Open {
                                session_id,
                                target,
                                global_id,
                            }));
                        }
                    }
                    return Ok(DecodeStep::Skip);
                }
                if buf.len() < meta_end + 2 {
                    return Ok(DecodeStep::NeedMore);
                }
                let payload_len = u16::from_be_bytes([buf[meta_end], buf[meta_end + 1]]) as usize;
                let frame_len = meta_end + 2 + payload_len;
                if buf.len() < frame_len {
                    return Ok(DecodeStep::NeedMore);
                }
                let payload = buf[meta_end + 2..frame_len].to_vec();
                buf.advance(frame_len);
                Ok(DecodeStep::Frame(XudpFrame::Datagram {
                    session_id,
                    status,
                    target: origin,
                    global_id,
                    payload,
                }))
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown VLESS XUDP session status {other}"),
            )),
        }
    }
}

/// Buffered reader for VLESS XUDP frames backed by [`FramedDatagramReader`].
#[derive(Default)]
pub(crate) struct XudpFrameReader {
    inner: FramedDatagramReader<XudpCodec>,
}

impl XudpFrameReader {
    #[cfg(test)]
    pub(crate) fn buffered_capacity(&self) -> usize {
        self.inner.buffered_capacity()
    }

    /// Reads the next sub-session event across a potentially multiplexed
    /// `CMD_MUX` stream. `StatusEnd` yields [`XudpFrame::End`] without
    /// discarding buffered bytes belonging to sibling sub-sessions.
    pub(crate) async fn read_raw_frame<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        io: &mut R,
    ) -> io::Result<Option<XudpFrame>> {
        self.inner.next_frame(io).await
    }

    pub(crate) async fn read_frame<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        io: &mut R,
        default_target: &ConnectTarget,
    ) -> io::Result<Option<(ConnectTarget, Vec<u8>)>> {
        loop {
            match self.read_raw_frame(io).await? {
                Some(XudpFrame::Datagram {
                    target, payload, ..
                }) => {
                    return Ok(Some((
                        target.unwrap_or_else(|| default_target.clone()),
                        payload,
                    )));
                }
                Some(XudpFrame::End { session_id }) => {
                    if session_id == XUDP_SESSION_ID || session_id == 0 {
                        self.inner.clear_buffer();
                        return Ok(None);
                    }
                }
                Some(XudpFrame::Open { .. }) => {}
                None => return Ok(None),
            }
        }
    }
}

struct XudpClientWriteState {
    sent_new: bool,
    global_id: [u8; 8],
}

struct XudpSender {
    writer: FramedWriteBuf<WriteHalf<BoxedOutboundStream>, XudpClientWriteState>,
}

impl OutboundDatagramSender for XudpSender {
    fn send_cancellation(&self) -> DatagramSendCancellation {
        DatagramSendCancellation::MayLeavePartialFrame
    }

    fn send<'a>(&'a self, target: &'a ConnectTarget, payload: &'a [u8]) -> DatagramFuture<'a, ()> {
        Box::pin(async move {
            self.writer
                .send_one(|state, out| {
                    let is_new = !state.sent_new;
                    append_xudp_frame(out, is_new, &state.global_id, target, payload)?;
                    state.sent_new = true;
                    Ok(())
                })
                .await
        })
    }

    fn send_batch<'a>(
        &'a self,
        datagrams: &'a [(ConnectTarget, Vec<u8>)],
    ) -> DatagramFuture<'a, ()> {
        Box::pin(async move {
            self.writer
                .send_batch(datagrams, |state, (target, payload), out| {
                    let is_new = !state.sent_new;
                    append_xudp_frame(out, is_new, &state.global_id, target, payload)?;
                    state.sent_new = true;
                    Ok(())
                })
                .await
        })
    }
}

struct XudpReceiver {
    read: ReadHalf<BoxedOutboundStream>,
    frames: XudpFrameReader,
    default_target: ConnectTarget,
}

impl OutboundDatagramReceiver for XudpReceiver {
    fn recv(&mut self) -> DatagramFuture<'_, Option<(ConnectTarget, Vec<u8>)>> {
        Box::pin(async move {
            self.frames
                .read_frame(&mut self.read, &self.default_target)
                .await
                .map_err(DatagramError::Carrier)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use tokio::io::duplex;

    use super::*;
    use crate::outbound::DatagramOperation;

    #[tokio::test]
    async fn xudp_new_and_keep_frames_roundtrip_and_handle_control_frames() {
        let default_target = ConnectTarget {
            host: "1.1.1.1".into(),
            port: 53,
        };
        let second_target = ConnectTarget {
            host: "dns.google".into(),
            port: 443,
        };
        let global_id = [1, 2, 3, 4, 5, 6, 7, 8];

        let mut wire = Vec::new();
        wire.extend(encode_xudp_frame(true, &global_id, &default_target, b"first").unwrap());
        wire.extend_from_slice(&4_u16.to_be_bytes());
        wire.extend_from_slice(&0_u16.to_be_bytes());
        wire.push(STATUS_KEEP_ALIVE);
        wire.push(OPTION_DATA);
        wire.extend_from_slice(&4_u16.to_be_bytes());
        wire.extend_from_slice(b"pad!");
        wire.extend(encode_xudp_frame(false, &global_id, &second_target, b"second").unwrap());
        wire.extend_from_slice(&4_u16.to_be_bytes());
        wire.extend_from_slice(&XUDP_SESSION_ID.to_be_bytes());
        wire.push(STATUS_KEEP);
        wire.push(OPTION_DATA);
        wire.extend_from_slice(&5_u16.to_be_bytes());
        wire.extend_from_slice(b"third");
        wire.extend_from_slice(&4_u16.to_be_bytes());
        wire.extend_from_slice(&XUDP_SESSION_ID.to_be_bytes());
        wire.push(STATUS_END);
        wire.push(0x00);

        let mut cursor = &wire[..];
        let mut reader = XudpFrameReader::default();
        let (addr1, body1) = reader
            .read_frame(&mut cursor, &default_target)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(addr1, default_target);
        assert_eq!(body1, b"first");

        let (addr2, body2) = reader
            .read_frame(&mut cursor, &default_target)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(addr2, second_target);
        assert_eq!(body2, b"second");

        let (addr3, body3) = reader
            .read_frame(&mut cursor, &default_target)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(addr3, default_target);
        assert_eq!(body3, b"third");

        assert!(reader
            .read_frame(&mut cursor, &default_target)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn xudp_payload_longer_than_read_chunk_arrives_whole() {
        let target = ConnectTarget {
            host: "198.51.100.7".into(),
            port: 5353,
        };
        let payload = vec![0x5a_u8; usize::from(u16::MAX)];
        let frame = encode_xudp_frame(false, &[1; 8], &target, &payload).unwrap();
        let mut cursor = &frame[..];
        let mut reader = XudpFrameReader::default();
        let (decoded_target, decoded_payload) = reader
            .read_frame(&mut cursor, &target)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(decoded_target, target);
        assert_eq!(decoded_payload, payload);
        assert_eq!(
            reader.buffered_capacity(),
            0,
            "oversized buffer released once drained"
        );
    }

    struct Stalled {
        bytes: Vec<u8>,
        sent: usize,
    }

    impl AsyncRead for Stalled {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.sent == self.bytes.len() {
                return Poll::Pending;
            }
            let take = buf.remaining().min(self.bytes.len() - self.sent);
            let from = self.sent;
            buf.put_slice(&self.bytes[from..from + take]);
            self.sent += take;
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn started_xudp_frame_that_stalls_times_out() {
        let target = ConnectTarget {
            host: "127.0.0.1".into(),
            port: 53,
        };
        let frame = encode_xudp_frame(true, &[9; 8], &target, b"hello").unwrap();
        let mut stalled = Stalled {
            bytes: frame[..3].to_vec(),
            sent: 0,
        };
        let mut reader = XudpFrameReader::default();
        let error = reader
            .read_frame(&mut stalled, &target)
            .await
            .expect_err("stalled frame must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn rejects_truncated_and_oversized_metadata_frames() {
        let target = ConnectTarget {
            host: "127.0.0.1".into(),
            port: 53,
        };
        let mut empty: &[u8] = &[];
        let mut reader = XudpFrameReader::default();
        assert!(reader
            .read_frame(&mut empty, &target)
            .await
            .unwrap()
            .is_none());

        let mut bad_meta_len: &[u8] = &[0x02, 0x01];
        let mut reader = XudpFrameReader::default();
        assert_eq!(
            reader
                .read_frame(&mut bad_meta_len, &target)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );

        let mut tiny_meta_len: &[u8] = &[0x00, 0x03, 0x00, 0x01, 0x01];
        let mut reader = XudpFrameReader::default();
        assert_eq!(
            reader
                .read_frame(&mut tiny_meta_len, &target)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[tokio::test]
    async fn raw_xudp_reader_preserves_session_id_global_id_and_skips_status_end_payload() {
        let target_a = ConnectTarget {
            host: "1.1.1.1".into(),
            port: 53,
        };
        let target_b = ConnectTarget {
            host: "8.8.8.8".into(),
            port: 5353,
        };
        let gid_a = [0x11; 8];
        let gid_b = [0x22; 8];

        let mut wire = Vec::new();
        append_xudp_frame_for_session(&mut wire, 0, true, &gid_a, &target_a, b"s0-one").unwrap();
        append_xudp_frame_for_session(&mut wire, 7, true, &gid_b, &target_b, b"s7-one").unwrap();
        wire.extend_from_slice(&4_u16.to_be_bytes());
        wire.extend_from_slice(&0_u16.to_be_bytes());
        wire.push(STATUS_END);
        wire.push(OPTION_DATA);
        wire.extend_from_slice(&6_u16.to_be_bytes());
        wire.extend_from_slice(b"reason");
        wire.extend_from_slice(&4_u16.to_be_bytes());
        wire.extend_from_slice(&7_u16.to_be_bytes());
        wire.push(STATUS_KEEP);
        wire.push(OPTION_DATA);
        wire.extend_from_slice(&6_u16.to_be_bytes());
        wire.extend_from_slice(b"s7-two");

        let mut cursor = &wire[..];
        let mut reader = XudpFrameReader::default();
        assert_eq!(
            reader.read_raw_frame(&mut cursor).await.unwrap(),
            Some(XudpFrame::Datagram {
                session_id: 0,
                status: STATUS_NEW,
                target: Some(target_a),
                global_id: Some(gid_a),
                payload: b"s0-one".to_vec(),
            })
        );
        assert_eq!(
            reader.read_raw_frame(&mut cursor).await.unwrap(),
            Some(XudpFrame::Datagram {
                session_id: 7,
                status: STATUS_NEW,
                target: Some(target_b),
                global_id: Some(gid_b),
                payload: b"s7-one".to_vec(),
            })
        );
        assert_eq!(
            reader.read_raw_frame(&mut cursor).await.unwrap(),
            Some(XudpFrame::End { session_id: 0 })
        );
        assert_eq!(
            reader.read_raw_frame(&mut cursor).await.unwrap(),
            Some(XudpFrame::Datagram {
                session_id: 7,
                status: STATUS_KEEP,
                target: None,
                global_id: None,
                payload: b"s7-two".to_vec(),
            })
        );
        assert_eq!(reader.read_raw_frame(&mut cursor).await.unwrap(), None);
    }

    #[tokio::test]
    async fn xudp_sender_maps_invalid_packet_to_rejected_and_preserves_status_new() {
        let (client_io, mut server_io) = duplex(16 * 1024);
        let good_target = ConnectTarget {
            host: "1.1.1.1".into(),
            port: 53,
        };
        let bad_target = ConnectTarget {
            host: "fe80::1%en0".into(),
            port: 53,
        };
        let transport = new_xudp_transport(Box::new(client_io), good_target.clone());

        // 1. Initial invalid packet fails with non-fatal `DatagramError::Rejected`
        //    without flipping `sent_new`.
        let err = transport
            .sender
            .send(&bad_target, b"bad")
            .await
            .expect_err("scoped IPv6 rejected");
        assert!(matches!(err, DatagramError::Rejected(_)));
        assert!(err.is_packet_error(DatagramOperation::Send));

        // 2. Mixed batch `[bad, good1, good2]` rolls back `bad`, still emits
        //    `StatusNew + GlobalID` on `good1` and `StatusKeep` on `good2`!
        let batch = vec![
            (bad_target, b"bad2".to_vec()),
            (good_target.clone(), b"good1".to_vec()),
            (good_target.clone(), b"good2".to_vec()),
        ];
        let err = transport
            .sender
            .send_batch(&batch)
            .await
            .expect_err("mixed batch reports rejected item");
        assert!(matches!(err, DatagramError::Rejected(_)));
        drop(transport);

        let mut reader = XudpFrameReader::default();
        let f1 = reader
            .read_raw_frame(&mut server_io)
            .await
            .unwrap()
            .unwrap();
        match f1 {
            XudpFrame::Datagram {
                status,
                global_id,
                payload,
                ..
            } => {
                assert_eq!(status, STATUS_NEW);
                assert!(global_id.is_some());
                assert_eq!(payload, b"good1");
            }
            other => panic!("expected StatusNew datagram, got {other:?}"),
        }
        let f2 = reader
            .read_raw_frame(&mut server_io)
            .await
            .unwrap()
            .unwrap();
        match f2 {
            XudpFrame::Datagram {
                status,
                global_id,
                payload,
                ..
            } => {
                assert_eq!(status, STATUS_KEEP);
                assert!(global_id.is_none());
                assert_eq!(payload, b"good2");
            }
            other => panic!("expected StatusKeep datagram, got {other:?}"),
        }
        assert!(reader
            .read_raw_frame(&mut server_io)
            .await
            .unwrap()
            .is_none());
    }
}
