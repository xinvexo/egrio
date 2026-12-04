//! Hysteria2 wire primitives: the QUIC varint codec, the
//! auth/frame constants, the anti-fingerprint padding, and the UDP datagram
//! frame both halves speak. Written once here so the connector (client half)
//! and the acceptor (server half) build their opposite directions of the same
//! wire on one vocabulary.
//!
//! Always compiled: the connector links it in every build, and the acceptor
//! (server feature) reuses the same items, so the frame format has a single
//! source of truth.

use std::fmt;

use bytes::{BufMut, Bytes, BytesMut};
use rand::RngExt;

use crate::outbound::STOPPED_FLOWS_PER_CARRIER;

/// HTTP/3 status the server returns on a successful `Hysteria-Auth` (the
/// protocol's chosen "authenticated" code).
pub(crate) const AUTH_OK_STATUS: u16 = 233;
/// QUIC varint frame type prefixing a proxied-TCP request on a bi stream.
pub(crate) const HYSTERIA2_TCP_REQUEST_FRAME_TYPE: u64 = 0x401;
/// Upper bound on a request address / response message length (anti-abuse).
pub(crate) const MAX_MESSAGE_LENGTH: u64 = 2048;
/// Upper bound on frame padding length.
pub(crate) const MAX_PADDING_LENGTH: u64 = 4096;
pub(crate) const TCP_PADDING_MIN: usize = 64;
pub(crate) const TCP_PADDING_MAX: usize = 512;
/// Datagram frame budget: the fallback max datagram size and the buffer sizing
/// both halves negotiate the QUIC datagram extension on.
pub(crate) const MAX_DATAGRAM_FRAME_SIZE: usize = 1200;
/// Datagrams one connection's QUIC datagram queues hold, each way.
///
/// The send queue drops its oldest to make room (quinn's `send_datagram`),
/// so its depth is not a bound on loss: it is how stale the datagram at the
/// front may be when it finally goes out. A hundred and twenty-eight is a
/// burst for the UDP sessions of one client, which share these queues.
pub(crate) const HYSTERIA2_QUEUED_DATAGRAMS: usize = 128;
/// One stream's receive window, at either end: hysteria's own default.
/// quinn's 1.25 MB caps one proxied TCP connection, which is one stream,
/// near 100 Mbps at 100 ms of round trip.
pub(crate) const HYSTERIA2_STREAM_RECEIVE_WINDOW: u32 = 8 * 1024 * 1024;
/// A connection's receive window, at either end: what its streams together
/// may hold that their readers have not taken (see
/// [`STOPPED_FLOWS_PER_CARRIER`]). hysteria's own default of 20 MiB is two
/// and a half streams: three flows whose readers had stopped stopped every
/// other flow of the node.
pub(crate) const HYSTERIA2_CONNECTION_RECEIVE_WINDOW: u32 =
    STOPPED_FLOWS_PER_CARRIER * HYSTERIA2_STREAM_RECEIVE_WINDOW;
/// The most a connection may have written that the peer has not
/// acknowledged. Below it, the send window follows what the path carries
/// (`turns.rs`).
pub(crate) const HYSTERIA2_SEND_WINDOW: u64 = 16 * 1024 * 1024;
const PADDING_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// Appends `value` as a QUIC variable-length integer (RFC 9000 §16).
pub(crate) fn put_varint(buffer: &mut BytesMut, value: u64) {
    if value <= 63 {
        buffer.put_u8(value as u8);
    } else if value <= 16_383 {
        buffer.put_u8((value >> 8) as u8 | 0x40);
        buffer.put_u8(value as u8);
    } else if value <= 1_073_741_823 {
        buffer.put_u8((value >> 24) as u8 | 0x80);
        buffer.put_u8((value >> 16) as u8);
        buffer.put_u8((value >> 8) as u8);
        buffer.put_u8(value as u8);
    } else {
        buffer.put_u8((value >> 56) as u8 | 0xc0);
        buffer.put_u8((value >> 48) as u8);
        buffer.put_u8((value >> 40) as u8);
        buffer.put_u8((value >> 32) as u8);
        buffer.put_u8((value >> 24) as u8);
        buffer.put_u8((value >> 16) as u8);
        buffer.put_u8((value >> 8) as u8);
        buffer.put_u8(value as u8);
    }
}

/// Reads a QUIC variable-length integer, returning its value and byte length,
/// or `None` when `buffer` does not yet hold the whole integer.
pub(crate) fn get_varint(buffer: &[u8]) -> Option<(u64, usize)> {
    let first = *buffer.first()?;
    let length = 1_usize << (first >> 6);
    if buffer.len() < length {
        return None;
    }
    let mut value = (first & 0x3f) as u64;
    for byte in &buffer[1..length] {
        value = (value << 8) | u64::from(*byte);
    }
    Some((value, length))
}

/// Encoded byte length of `value` as a QUIC varint.
#[inline]
fn varint_len(value: u64) -> usize {
    if value <= 63 {
        1
    } else if value <= 16_383 {
        2
    } else if value <= 1_073_741_823 {
        4
    } else {
        8
    }
}

#[inline]
fn udp_header_size(addr: &str) -> usize {
    4 + 2 + 1 + 1 + varint_len(addr.len() as u64) + addr.len()
}

/// Random ASCII padding of a length in `[min, max)`, the anti-fingerprinting
/// filler the TCP request/response frames carry.
pub(crate) fn random_padding(min: usize, max: usize) -> Vec<u8> {
    let mut rng = rand::rng();
    let length = if max > min {
        rng.random_range(min..max)
    } else {
        min
    };
    (0..length)
        .map(|_| PADDING_CHARS[rng.random_range(0..PADDING_CHARS.len())])
        .collect()
}

/// [`random_padding`] as a UTF-8 string, for header values (the auth request's
/// `Hysteria-Padding`). The alphabet is ASCII, so the conversion never fails.
pub(crate) fn random_padding_string(min: usize, max: usize) -> String {
    String::from_utf8(random_padding(min, max)).expect("padding alphabet is ASCII")
}

/// Parses a bandwidth string to bytes per second (`Some(bps)`), or `None` if
/// malformed: `<int>[K|M|G|T]?(B|b)ps` where uppercase `B` is bytes and
/// lowercase `b` is bits (divided by 8), decimal magnitudes (`×1000`), or a
/// bare non-negative integer treated as megabits per second.
fn try_parse_bandwidth_bps(value: &str) -> Option<u64> {
    let text = value.trim();
    if text.is_empty() {
        return None;
    }
    if text.bytes().all(|b| b.is_ascii_digit()) {
        let plain = text.parse::<u64>().ok()?;
        return Some(plain.saturating_mul(1_000_000) / 8);
    }

    let split = text
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(text.len());
    if split == 0 {
        return None;
    }
    let number = text[..split].parse::<u64>().ok()?;
    let (magnitude, is_bits) = match text[split..].trim() {
        "Bps" => (1_u64, false),
        "bps" => (1_u64, true),
        "KBps" => (1_000, false),
        "Kbps" => (1_000, true),
        "MBps" => (1_000_000, false),
        "Mbps" => (1_000_000, true),
        "GBps" => (1_000_000_000, false),
        "Gbps" => (1_000_000_000, true),
        "TBps" => (1_000_000_000_000, false),
        "Tbps" => (1_000_000_000_000, true),
        _ => return None,
    };
    if number == 0 {
        return Some(0);
    }
    let scaled = number.saturating_mul(magnitude);
    let bps = if is_bits { scaled / 8 } else { scaled };
    (bps > 0).then_some(bps)
}

/// Parses a bandwidth string to bytes per second, yielding `0` on empty or
/// malformed strings.
#[cfg(test)]
pub(crate) fn parse_bandwidth_bps(value: &str) -> u64 {
    try_parse_bandwidth_bps(value).unwrap_or(0)
}

/// Strict bandwidth parser shared by both client (`up`/`down` node options)
/// and server (`Hysteria2ServerOptions`): empty or `"0"` (with or without a
/// valid unit) means unlimited (`0`), while malformed strings such as `"100m"`
/// or `"fast"` fail explicitly instead of silently falling back to BBR.
pub(crate) fn parse_strict_bandwidth_bps(label: &str, value: Option<&str>) -> Result<u64, String> {
    let Some(raw) = value.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(0);
    };
    try_parse_bandwidth_bps(raw).ok_or_else(|| {
        format!(
            "invalid Hysteria2 {label} bandwidth '{raw}' (expected e.g. '100 Mbps' or '50 MBps')"
        )
    })
}

/// Decoded header of one Hysteria2 UDP datagram frame and the byte offset at
/// which its payload starts.
#[inline]
fn parse_udp_header(datagram: &[u8]) -> Option<(u32, u16, u8, u8, String, usize)> {
    if datagram.len() < 8 {
        return None;
    }
    let session_id = u32::from_be_bytes([datagram[0], datagram[1], datagram[2], datagram[3]]);
    let packet_id = u16::from_be_bytes([datagram[4], datagram[5]]);
    let frag_id = datagram[6];
    let frag_count = datagram[7];
    let (address_length, used) = get_varint(&datagram[8..])?;
    if address_length == 0 || address_length > MAX_MESSAGE_LENGTH {
        return None;
    }
    let address_start = 8 + used;
    let address_end = address_start.checked_add(address_length as usize)?;
    if datagram.len() < address_end {
        return None;
    }
    let addr = std::str::from_utf8(&datagram[address_start..address_end])
        .ok()?
        .to_owned();
    Some((
        session_id,
        packet_id,
        frag_id,
        frag_count,
        addr,
        address_end,
    ))
}

/// One Hysteria2 UDP datagram frame: a per-session id, a per-datagram packet
/// id its fragments share, the fragment index/count, the proxied target
/// authority, and a zero-copy [`Bytes`] slice into the received QUIC datagram.
#[derive(Clone, Debug)]
pub(super) struct Hysteria2UdpMessage {
    pub(super) session_id: u32,
    packet_id: u16,
    frag_id: u8,
    frag_count: u8,
    pub(super) addr: String,
    pub(super) data: Bytes,
}

impl Hysteria2UdpMessage {
    #[cfg(test)]
    fn header_size(&self) -> usize {
        udp_header_size(&self.addr)
    }

    #[cfg(test)]
    fn size(&self) -> usize {
        self.header_size() + self.data.len()
    }

    #[cfg(test)]
    fn to_bytes(&self) -> Bytes {
        encode_udp_message(
            self.session_id,
            self.packet_id,
            self.frag_id,
            self.frag_count,
            &self.addr,
            &self.data,
        )
    }

    pub(super) fn parse(datagram: Bytes) -> Option<Self> {
        let (session_id, packet_id, frag_id, frag_count, addr, payload_offset) =
            parse_udp_header(&datagram)?;
        let data = datagram.slice(payload_offset..);
        Some(Self {
            session_id,
            packet_id,
            frag_id,
            frag_count,
            addr,
            data,
        })
    }
}

/// How many packet ids past a fragmented datagram the defragger waits for
/// its missing fragments.
const STALE_PACKET_IDS: u16 = 256;
/// Concurrent incomplete fragmented datagrams one session may reassemble at
/// once, preventing mild reordering between two adjacent large packets from
/// mutually destroying each other.
const MAX_DEFRAG_SLOTS: usize = 4;
/// Strict per-session memory ceiling (`64 KiB`) across all active reassembly
/// slots, counting both `addr.len()` and buffered fragment payloads.
const MAX_DEFRAG_BUDGET: usize = 64 * 1024;

struct DefragSlot {
    packet_id: u16,
    frag_count: u8,
    received: u8,
    addr: String,
    fragments: Vec<Option<Bytes>>,
    buffered_bytes: usize,
}

/// Reassembles fragmented Hysteria2 UDP datagrams: unfragmented messages pass
/// straight through with zero copy, while up to [`MAX_DEFRAG_SLOTS`] concurrent
/// fragmented packets reassemble within a strict [`MAX_DEFRAG_BUDGET`] (`64 KiB`)
/// budget. Each slot stores only a single `addr: String` (charging `addr.len()`
/// to the budget and rejecting mismatched per-fragment addresses).
#[derive(Default)]
pub(super) struct Hysteria2UdpDefragger {
    slots: Vec<DefragSlot>,
    total_bytes: usize,
}

impl Hysteria2UdpDefragger {
    #[cfg(any(test, feature = "server"))]
    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    fn evict_stale(&mut self, current_packet_id: u16) {
        let mut idx = 0;
        while idx < self.slots.len() {
            let ahead = current_packet_id.wrapping_sub(self.slots[idx].packet_id);
            if ahead > STALE_PACKET_IDS && ahead < 0x8000 {
                let removed = self.slots.remove(idx);
                self.total_bytes -= removed.buffered_bytes;
            } else {
                idx += 1;
            }
        }
    }

    pub(super) fn feed(&mut self, message: Hysteria2UdpMessage) -> Option<Hysteria2UdpMessage> {
        self.evict_stale(message.packet_id);
        if message.frag_count == 0 || message.frag_id >= message.frag_count {
            return None;
        }
        if message.frag_count == 1 {
            return Some(message);
        }

        if let Some(mut idx) = self
            .slots
            .iter()
            .position(|slot| slot.packet_id == message.packet_id)
        {
            if self.slots[idx].frag_count != message.frag_count
                || self.slots[idx].addr != message.addr
            {
                let poisoned = self.slots.remove(idx);
                self.total_bytes -= poisoned.buffered_bytes;
                return None;
            }
            let frag_idx = message.frag_id as usize;
            if self.slots[idx].fragments[frag_idx].is_some() {
                return None;
            }
            let data_len = message.data.len();
            if self.slots[idx].buffered_bytes.saturating_add(data_len) > MAX_DEFRAG_BUDGET {
                let oversized = self.slots.remove(idx);
                self.total_bytes -= oversized.buffered_bytes;
                return None;
            }
            while self.total_bytes.saturating_add(data_len) > MAX_DEFRAG_BUDGET {
                let evict_at = if idx == 0 { 1 } else { 0 };
                let evicted = self.slots.remove(evict_at);
                self.total_bytes -= evicted.buffered_bytes;
                if evict_at < idx {
                    idx -= 1;
                }
            }
            let slot = &mut self.slots[idx];
            slot.fragments[frag_idx] = Some(message.data);
            slot.buffered_bytes += data_len;
            slot.received += 1;
            self.total_bytes += data_len;
            if slot.received != slot.frag_count {
                return None;
            }

            let finished = self.slots.remove(idx);
            self.total_bytes -= finished.buffered_bytes;
            let payload_len = finished.buffered_bytes - finished.addr.len();
            let mut combined = BytesMut::with_capacity(payload_len);
            for fragment in finished.fragments.into_iter().flatten() {
                combined.put_slice(&fragment);
            }
            return Some(Hysteria2UdpMessage {
                session_id: message.session_id,
                packet_id: finished.packet_id,
                frag_id: 0,
                frag_count: 1,
                addr: finished.addr,
                data: combined.freeze(),
            });
        }

        let initial_bytes = message.addr.len().saturating_add(message.data.len());
        if initial_bytes > MAX_DEFRAG_BUDGET {
            return None;
        }
        while !self.slots.is_empty()
            && (self.slots.len() >= MAX_DEFRAG_SLOTS
                || self.total_bytes.saturating_add(initial_bytes) > MAX_DEFRAG_BUDGET)
        {
            let evicted = self.slots.remove(0);
            self.total_bytes -= evicted.buffered_bytes;
        }
        let mut fragments = vec![None; message.frag_count as usize];
        fragments[message.frag_id as usize] = Some(message.data);
        self.slots.push(DefragSlot {
            packet_id: message.packet_id,
            frag_count: message.frag_count,
            received: 1,
            addr: message.addr,
            fragments,
            buffered_bytes: initial_bytes,
        });
        self.total_bytes += initial_bytes;
        None
    }
}

/// How many sessions of one connection can each have a datagram missing
/// fragments.
#[cfg(any(test, feature = "server"))]
const PARTIAL_SESSIONS: usize = 16;

/// Reassembly where one datagram stream carries the messages of every
/// session, as a server reads its connection's.
#[cfg(any(test, feature = "server"))]
#[derive(Default)]
pub(super) struct Hysteria2UdpSessionDefraggers {
    partial: std::collections::VecDeque<(u32, Hysteria2UdpDefragger)>,
}

#[cfg(any(test, feature = "server"))]
impl Hysteria2UdpSessionDefraggers {
    pub(super) fn feed(&mut self, message: Hysteria2UdpMessage) -> Option<Hysteria2UdpMessage> {
        if self.partial.is_empty() && message.frag_count == 1 && message.frag_id == 0 {
            return Some(message);
        }
        let session_id = message.session_id;
        let mut defragger = self
            .partial
            .iter()
            .position(|(id, _)| *id == session_id)
            .and_then(|index| self.partial.remove(index))
            .map(|(_, defragger)| defragger)
            .unwrap_or_default();
        let whole = defragger.feed(message);
        if !defragger.is_empty() {
            if self.partial.len() == PARTIAL_SESSIONS {
                self.partial.pop_front();
            }
            self.partial.push_back((session_id, defragger));
        }
        whole
    }
}

/// Structured outcome of [`send_udp_message`] separating terminal QUIC carrier
/// closure from single-datagram size rejection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum UdpSendError {
    ConnectionClosed(String),
    PacketTooLarge(String),
}

impl fmt::Display for UdpSendError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConnectionClosed(message) | Self::PacketTooLarge(message) => {
                formatter.write_str(message)
            }
        }
    }
}

/// One message framed into an exactly-sized buffer: `freeze` hands the
/// allocation to quinn without a second copy, so a send is one allocation and
/// one fill.
#[inline]
fn encode_udp_message(
    session_id: u32,
    packet_id: u16,
    frag_id: u8,
    frag_count: u8,
    addr: &str,
    data: &[u8],
) -> Bytes {
    let size = udp_header_size(addr) + data.len();
    let mut buffer = BytesMut::with_capacity(size);
    buffer.put_u32(session_id);
    buffer.put_u16(packet_id);
    buffer.put_u8(frag_id);
    buffer.put_u8(frag_count);
    put_varint(&mut buffer, addr.len() as u64);
    buffer.put_slice(addr.as_bytes());
    buffer.put_slice(data);
    buffer.freeze()
}

fn map_quinn_datagram_error(target: &str, error: quinn::SendDatagramError) -> UdpSendError {
    match error {
        quinn::SendDatagramError::TooLarge => UdpSendError::PacketTooLarge(format!(
            "payload for {target} exceeded QUIC max datagram size"
        )),
        quinn::SendDatagramError::ConnectionLost(closed) => {
            UdpSendError::ConnectionClosed(closed.to_string())
        }
        other => UdpSendError::ConnectionClosed(other.to_string()),
    }
}

/// Frames one UDP payload for `session_id`/`target` onto the QUIC connection,
/// reading `connection.max_datagram_size()` up front so unfragmented packets
/// allocate a single `BytesMut` and fragmented packets slice `payload` directly
/// into per-fragment `Bytes` with zero intermediate `Vec<Hysteria2UdpMessage>`.
/// Returns the total encoded wire bytes enqueued across the datagram's frame(s).
pub(super) fn send_udp_message(
    connection: &quinn::Connection,
    session_id: u32,
    packet_id: u16,
    target: &str,
    payload: &[u8],
) -> Result<usize, UdpSendError> {
    if target.is_empty() || target.len() as u64 > MAX_MESSAGE_LENGTH {
        return Err(UdpSendError::PacketTooLarge(format!(
            "invalid Hysteria2 UDP target authority length ({} bytes)",
            target.len()
        )));
    }
    let Some(mut max_datagram) = connection.max_datagram_size() else {
        if let Some(closed) = connection.close_reason() {
            return Err(UdpSendError::ConnectionClosed(closed.to_string()));
        }
        return Err(UdpSendError::ConnectionClosed(
            "QUIC datagrams are not enabled on this connection".into(),
        ));
    };

    let header_size = udp_header_size(target);
    let whole_size = header_size + payload.len();
    if whole_size <= max_datagram {
        let frame = encode_udp_message(session_id, packet_id, 0, 1, target, payload);
        match connection.send_datagram(frame) {
            Ok(()) => return Ok(whole_size),
            Err(quinn::SendDatagramError::TooLarge) => {
                // Path MTU shrank concurrently; re-read max_datagram_size and
                // fragment if the smaller limit still admits fragments.
                max_datagram = connection.max_datagram_size().unwrap_or(0);
                if whole_size <= max_datagram {
                    return Err(UdpSendError::PacketTooLarge(format!(
                        "payload of {} bytes for {target} exceeds QUIC datagram send buffer",
                        payload.len()
                    )));
                }
            }
            Err(error) => return Err(map_quinn_datagram_error(target, error)),
        }
    }

    let max_payload = max_datagram.saturating_sub(header_size);
    if max_payload == 0 {
        if let Some(closed) = connection.close_reason() {
            return Err(UdpSendError::ConnectionClosed(closed.to_string()));
        }
        return Err(UdpSendError::PacketTooLarge(format!(
            "payload for {target} is too large for Hysteria2 UDP datagram framing"
        )));
    }
    let fragment_count = payload.len().div_ceil(max_payload);
    if fragment_count > usize::from(u8::MAX) {
        if let Some(closed) = connection.close_reason() {
            return Err(UdpSendError::ConnectionClosed(closed.to_string()));
        }
        return Err(UdpSendError::PacketTooLarge(format!(
            "payload of {} bytes for {target} exceeds Hysteria2 255-fragment limit",
            payload.len()
        )));
    }

    let mut total_encoded = 0_usize;
    for (index, chunk) in payload.chunks(max_payload).enumerate() {
        let frame = encode_udp_message(
            session_id,
            packet_id,
            index as u8,
            fragment_count as u8,
            target,
            chunk,
        );
        let frame_len = frame.len();
        connection
            .send_datagram(frame)
            .map_err(|error| map_quinn_datagram_error(target, error))?;
        total_encoded += frame_len;
    }
    Ok(total_encoded)
}

/// Bench-only handle over the Hysteria2 UDP datagram frame (`--features
/// bench-internals`). The `outbound_hot_paths` criterion bench measures the
/// per-datagram framing cost without a QUIC connection: the single-allocation
/// build+serialize [`send_udp_message`] hands quinn on the whole-datagram
/// path, and the peer's parse back into frame fields.
#[cfg(feature = "bench-internals")]
pub mod bench {
    use bytes::Bytes;

    use super::{encode_udp_message, parse_udp_header};

    /// One UDP session's framing identity: the session id and the proxied
    /// target authority every datagram of the flow carries.
    pub struct BenchHysteria2UdpFrame {
        session_id: u32,
        packet_id: u16,
        addr: String,
    }

    impl BenchHysteria2UdpFrame {
        /// `addr` is the proxied target authority (`host:port`) carried
        /// verbatim in every datagram.
        pub fn new(addr: &str) -> Self {
            Self {
                session_id: 7,
                packet_id: 42,
                addr: addr.into(),
            }
        }

        /// The uplink per-datagram seal, exactly [`super::send_udp_message`]'s
        /// unfragmented path: one allocation into the `Bytes` buffer quinn takes.
        pub fn seal(&self, payload: &[u8]) -> Bytes {
            encode_udp_message(self.session_id, self.packet_id, 0, 1, &self.addr, payload)
        }

        /// The downlink per-datagram parse: header fields, authority UTF-8
        /// check, and payload extraction.
        pub fn parse(&self, datagram: &[u8]) -> Vec<u8> {
            let (_, _, _, _, _, payload_offset) =
                parse_udp_header(datagram).expect("bench datagram parses");
            datagram[payload_offset..].to_vec()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fragment_udp_message(
        message: &Hysteria2UdpMessage,
        max_size: usize,
    ) -> Vec<Hysteria2UdpMessage> {
        if message.size() <= max_size {
            return vec![message.clone()];
        }
        let max_payload = max_size.saturating_sub(message.header_size());
        if max_payload == 0 {
            return Vec::new();
        }
        let fragment_count = message.data.len().div_ceil(max_payload);
        if fragment_count > usize::from(u8::MAX) {
            return Vec::new();
        }
        message
            .data
            .chunks(max_payload)
            .enumerate()
            .map(|(index, chunk)| {
                let wire = encode_udp_message(
                    message.session_id,
                    message.packet_id,
                    index as u8,
                    fragment_count as u8,
                    &message.addr,
                    chunk,
                );
                Hysteria2UdpMessage::parse(wire).expect("encoded fragment parses")
            })
            .collect()
    }

    #[test]
    fn hysteria2_fragments_share_one_packet_id() {
        let message = Hysteria2UdpMessage {
            session_id: 3,
            packet_id: 4242,
            frag_id: 0,
            frag_count: 1,
            addr: "example.com:53".into(),
            data: Bytes::from(vec![7_u8; 300]),
        };
        let fragments = fragment_udp_message(&message, message.header_size() + 100);

        assert!(fragments.len() > 1);
        assert!(fragments.iter().all(|fragment| fragment.packet_id == 4242));
        let ordered: Vec<u8> = (0..fragments.len() as u8).collect();
        assert_eq!(
            fragments
                .iter()
                .map(|fragment| fragment.frag_id)
                .collect::<Vec<_>>(),
            ordered
        );
    }

    #[test]
    fn hysteria2_udp_message_roundtrips_with_zero_copy_payload_slice() {
        let message = Hysteria2UdpMessage {
            session_id: 7,
            packet_id: 9,
            frag_id: 0,
            frag_count: 1,
            addr: "example.com:53".into(),
            data: Bytes::from_static(b"dns-query"),
        };
        let buffer = message.to_bytes();
        assert_eq!(buffer.len(), message.size());
        let expected_payload_ptr = buffer[buffer.len() - b"dns-query".len()..].as_ptr();

        let parsed = Hysteria2UdpMessage::parse(buffer).expect("parses");

        assert_eq!(parsed.session_id, 7);
        assert_eq!(parsed.packet_id, 9);
        assert_eq!(parsed.addr, "example.com:53");
        assert_eq!(&parsed.data[..], b"dns-query");
        assert_eq!(
            parsed.data.as_ptr(),
            expected_payload_ptr,
            "parse slices payload out of the incoming Bytes with zero copy"
        );
    }

    #[test]
    fn hysteria2_udp_fragments_reassemble_in_order() {
        let message = Hysteria2UdpMessage {
            session_id: 7,
            packet_id: 99,
            frag_id: 0,
            frag_count: 1,
            addr: "example.com:53".into(),
            data: Bytes::from(vec![42_u8; 200]),
        };
        let fragments = fragment_udp_message(&message, message.header_size() + 80);
        let mut defragger = Hysteria2UdpDefragger::default();

        let mut reassembled = None;
        for fragment in fragments {
            reassembled = defragger.feed(fragment);
        }

        assert_eq!(
            &reassembled.expect("reassembled").data[..],
            &vec![42_u8; 200][..]
        );
    }

    fn unfragmented(packet_id: u16, data: Vec<u8>) -> Hysteria2UdpMessage {
        Hysteria2UdpMessage {
            session_id: 1,
            packet_id,
            frag_id: 0,
            frag_count: 1,
            addr: "example.com:53".into(),
            data: Bytes::from(data),
        }
    }

    #[test]
    fn interleaved_adjacent_fragmented_datagrams_both_reassemble() {
        let first = unfragmented(100, vec![0xaa; 2_400]);
        let second = unfragmented(101, vec![0xbb; 2_400]);
        let max_size = first.header_size() + 900;
        let frags_a = fragment_udp_message(&first, max_size);
        let frags_b = fragment_udp_message(&second, max_size);
        assert_eq!((frags_a.len(), frags_b.len()), (3, 3));

        let mut defragger = Hysteria2UdpDefragger::default();
        assert!(defragger.feed(frags_a[0].clone()).is_none());
        assert!(defragger.feed(frags_b[0].clone()).is_none());
        assert!(defragger.feed(frags_a[2].clone()).is_none());
        assert!(defragger.feed(frags_b[1].clone()).is_none());

        let out_a = defragger
            .feed(frags_a[1].clone())
            .expect("first packet completes despite interleaved second");
        assert_eq!(&out_a.data[..], &vec![0xaa; 2_400][..]);

        let out_b = defragger
            .feed(frags_b[2].clone())
            .expect("second packet completes");
        assert_eq!(&out_b.data[..], &vec![0xbb; 2_400][..]);
        assert_eq!(defragger.total_bytes, 0);
        assert!(defragger.is_empty());
    }

    #[test]
    fn defragger_rejects_mismatched_fragment_addr_and_enforces_64kib_budget() {
        let mut defragger = Hysteria2UdpDefragger::default();
        let frag0 = Hysteria2UdpMessage {
            session_id: 1,
            packet_id: 77,
            frag_id: 0,
            frag_count: 2,
            addr: "1.1.1.1:53".into(),
            data: Bytes::from_static(b"part-0"),
        };
        let spoofed_frag1 = Hysteria2UdpMessage {
            session_id: 1,
            packet_id: 77,
            frag_id: 1,
            frag_count: 2,
            addr: "8.8.8.8:53".into(),
            data: Bytes::from_static(b"part-1"),
        };
        assert!(defragger.feed(frag0).is_none());
        assert!(
            defragger.feed(spoofed_frag1).is_none(),
            "conflicting fragment addr must be rejected"
        );
        assert_eq!(
            defragger.total_bytes, 0,
            "poisoned slot immediately frees its buffered bytes"
        );

        // `addr.len()` counts toward the 64 KiB budget: a 2,000B addr + 64,000B payload > 65,536B.
        let long_addr = format!("{}.example:53", "a".repeat(1_988));
        let f0 = Hysteria2UdpMessage {
            session_id: 1,
            packet_id: 88,
            frag_id: 0,
            frag_count: 2,
            addr: long_addr.clone(),
            data: Bytes::from(vec![1_u8; 32_000]),
        };
        let f1 = Hysteria2UdpMessage {
            session_id: 1,
            packet_id: 88,
            frag_id: 1,
            frag_count: 2,
            addr: long_addr,
            data: Bytes::from(vec![2_u8; 32_000]),
        };
        assert!(defragger.feed(f0).is_none());
        assert!(defragger.total_bytes <= MAX_DEFRAG_BUDGET);
        assert!(
            defragger.feed(f1).is_none(),
            "addr.len() + fragments > 64 KiB must be rejected"
        );
        assert_eq!(defragger.total_bytes, 0);

        // Feeding many 20 KiB partial packets across distinct packet_ids never exceeds 64 KiB or 4 slots.
        for pid in 200..220_u16 {
            let partial = Hysteria2UdpMessage {
                session_id: 1,
                packet_id: pid,
                frag_id: 0,
                frag_count: 3,
                addr: "example.com:443".into(),
                data: Bytes::from(vec![0x55; 20 * 1024]),
            };
            assert!(defragger.feed(partial).is_none());
            assert!(defragger.slots.len() <= MAX_DEFRAG_SLOTS);
            assert!(defragger.total_bytes <= MAX_DEFRAG_BUDGET);
        }
    }

    #[test]
    fn a_datagram_missing_a_fragment_never_takes_a_later_ones() {
        let mut defragger = Hysteria2UdpDefragger::default();
        let first = unfragmented(5, vec![1; 300]);
        let size = first.header_size() + 100;
        let mut fragments = fragment_udp_message(&first, size);
        fragments.pop();
        for fragment in fragments {
            assert!(defragger.feed(fragment).is_none());
        }
        let mut packet_id = 5_u16;
        for _ in 0..u16::MAX {
            packet_id = packet_id.wrapping_add(1);
            assert!(defragger
                .feed(unfragmented(packet_id, vec![0; 10]))
                .is_some());
        }
        let second = unfragmented(packet_id.wrapping_add(1), vec![2; 300]);
        assert_eq!(second.packet_id, 5);
        let mut whole = None;
        for fragment in fragment_udp_message(&second, size) {
            whole = whole.or(defragger.feed(fragment));
        }
        assert_eq!(
            &whole.expect("the second datagram").data[..],
            &vec![2; 300][..]
        );
    }

    fn of_session(session_id: u32, packet_id: u16, data: Vec<u8>) -> Hysteria2UdpMessage {
        Hysteria2UdpMessage {
            session_id,
            ..unfragmented(packet_id, data)
        }
    }

    #[test]
    fn sessions_of_one_connection_reassemble_apart() {
        let first = of_session(1, 0, vec![1; 300]);
        let second = of_session(2, 0, vec![2; 300]);
        let size = first.header_size() + 200;
        let (first, second) = (
            fragment_udp_message(&first, size),
            fragment_udp_message(&second, size),
        );
        assert_eq!((first.len(), second.len()), (2, 2));

        let mut defraggers = Hysteria2UdpSessionDefraggers::default();
        assert!(defraggers.feed(first[0].clone()).is_none());
        assert!(defraggers.feed(second[0].clone()).is_none());
        let whole = defraggers.feed(second[1].clone()).expect("the second");
        assert_eq!((whole.session_id, &whole.data[..]), (2, &vec![2; 300][..]));

        let mut defraggers = Hysteria2UdpSessionDefraggers::default();
        assert!(defraggers.feed(first[0].clone()).is_none());
        assert!(defraggers.feed(second[1].clone()).is_none());
        let whole = defraggers.feed(first[1].clone()).expect("the first");
        assert_eq!((whole.session_id, &whole.data[..]), (1, &vec![1; 300][..]));
        let whole = defraggers.feed(second[0].clone()).expect("the second");
        assert_eq!((whole.session_id, &whole.data[..]), (2, &vec![2; 300][..]));
    }

    #[test]
    fn datagrams_missing_fragments_are_kept_for_few_sessions() {
        let mut defraggers = Hysteria2UdpSessionDefraggers::default();
        for session_id in 0..1_000 {
            let message = of_session(session_id, 0, vec![1; 300]);
            let mut fragments = fragment_udp_message(&message, message.header_size() + 200);
            fragments.pop();
            assert!(defraggers.feed(fragments.remove(0)).is_none());
        }
        assert_eq!(defraggers.partial.len(), PARTIAL_SESSIONS);
        let last = of_session(999, 0, vec![1; 300]);
        let mut fragments = fragment_udp_message(&last, last.header_size() + 200);
        assert!(defraggers.feed(fragments.remove(1)).is_some());
        assert_eq!(defraggers.partial.len(), PARTIAL_SESSIONS - 1);
        assert!(defraggers.feed(of_session(5_000, 7, vec![3; 10])).is_some());
        assert_eq!(defraggers.partial.len(), PARTIAL_SESSIONS - 1);
    }

    #[test]
    fn reassembled_datagrams_are_whole() {
        use rand::rngs::StdRng;
        use rand::{RngExt, SeedableRng};

        let mut rng = StdRng::seed_from_u64(0x4879);
        let mut defragger = Hysteria2UdpDefragger::default();
        let mut sent = std::collections::HashSet::new();
        let mut packet_id = rng.random::<u16>();
        let mut delivered = 0;
        for round in 0..5_000_u32 {
            packet_id = packet_id.wrapping_add(1);
            let length = rng.random_range(1..1_500);
            let data: Vec<u8> = round
                .to_be_bytes()
                .into_iter()
                .chain((0..length).map(|_| rng.random()))
                .collect();
            sent.insert(data.clone());
            let message = unfragmented(packet_id, data);
            let size = message.header_size() + rng.random_range(100..1_600);
            let mut fragments = fragment_udp_message(&message, size);
            if rng.random_bool(0.1) {
                fragments.remove(rng.random_range(0..fragments.len()));
            }
            if rng.random_bool(0.1) && !fragments.is_empty() {
                let copy = fragments[rng.random_range(0..fragments.len())].clone();
                fragments.push(copy);
            }
            if rng.random_bool(0.1) && fragments.len() > 1 {
                let at = rng.random_range(1..fragments.len());
                fragments.swap(at - 1, at);
            }
            for fragment in fragments {
                if let Some(whole) = defragger.feed(fragment) {
                    assert!(sent.contains(&whole.data[..]), "a datagram as sent");
                    delivered += 1;
                }
            }
        }
        assert!(delivered > 4_000, "{delivered} delivered");
    }

    #[test]
    fn empty_udp_payload_round_trips() {
        let message = unfragmented(42, Vec::new());
        let encoded = message.to_bytes();
        let decoded = Hysteria2UdpMessage::parse(encoded).expect("empty UDP payload is valid");
        assert_eq!(decoded.session_id, message.session_id);
        assert_eq!(decoded.packet_id, message.packet_id);
        assert_eq!(decoded.addr, message.addr);
        assert!(decoded.data.is_empty());
    }

    #[test]
    fn strict_bandwidth_parser_accepts_zeros_and_rejects_malformed_units() {
        assert_eq!(parse_strict_bandwidth_bps("up", None), Ok(0));
        assert_eq!(parse_strict_bandwidth_bps("up", Some("  ")), Ok(0));
        assert_eq!(parse_strict_bandwidth_bps("up", Some("0")), Ok(0));
        assert_eq!(parse_strict_bandwidth_bps("up", Some("0 Mbps")), Ok(0));
        assert_eq!(parse_strict_bandwidth_bps("up", Some("0Mbps")), Ok(0));
        assert_eq!(
            parse_strict_bandwidth_bps("up", Some("100 Mbps")),
            Ok(12_500_000)
        );
        assert_eq!(parse_strict_bandwidth_bps("up", Some("50")), Ok(6_250_000));
        for bad in [
            "100m", "100M", "fast", "-50", "-50 Mbps", "100 mbps", "1 bps",
        ] {
            assert!(
                parse_strict_bandwidth_bps("up", Some(bad)).is_err(),
                "{bad} must fail strict parsing"
            );
        }
    }
}
