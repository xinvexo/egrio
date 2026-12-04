//! The Trojan wire vocabulary: the auth hash, request framing,
//! and command set both halves speak, written once. Trojan runs inside a TLS
//! tunnel; this codec is the plaintext framing carried over it. The address is
//! the SOCKS vocabulary `target.rs` owns, shared with Shadowsocks.
//!
//! Wire reference: the trojan-gfw protocol spec
//! (<https://trojan-gfw.github.io/trojan/protocol>). After the TLS handshake the
//! client sends `hex(SHA224(password)) CRLF CMD ATYP DST.ADDR DST.PORT CRLF`
//! then the payload. Unlike stock Trojan the server does not proxy a camouflage
//! site on an unknown hash — it closes — so this
//! codec carries no fallback path.

use std::io;

use aws_lc_rs::digest::{digest, SHA224};
use bytes::{Buf, BytesMut};
use tokio::io::AsyncRead;
#[cfg(feature = "server")]
use tokio::io::AsyncReadExt as _;

use crate::protocols::framed_udp::{DecodeStep, FramedDatagramCodec, FramedDatagramReader};
#[cfg(feature = "server")]
use crate::target::read_socks_address;
#[cfg(test)]
use crate::target::read_socks_address_body;
use crate::target::{parse_socks_address, ConnectTarget};

/// Length of the hex-encoded SHA-224 password hash the client presents: 28
/// digest bytes render to 56 lowercase hex characters.
pub(crate) const TROJAN_HASH_LEN: usize = 56;

/// The CRLF that terminates each field of the Trojan preamble.
const CRLF: [u8; 2] = [0x0D, 0x0A];

/// Trojan request command: open a proxied TCP tunnel (mirrors SOCKS5 CONNECT).
pub(crate) const CMD_CONNECT: u8 = 0x01;

/// Trojan request command: UDP associate (mirrors SOCKS5). Both halves speak
/// it: the acceptor serves the framed datagram face and the connector opens it
/// for proxied UDP sessions.
pub(crate) const CMD_UDP_ASSOCIATE: u8 = 0x03;

/// `hex(SHA224(password))` — the 56-byte credential the client presents and the
/// server authenticates against. Lowercase hex, per the trojan spec.
pub(crate) fn password_hash_hex(password: &str) -> [u8; TROJAN_HASH_LEN] {
    let hash = digest(&SHA224, password.as_bytes());
    let mut hex = [0_u8; TROJAN_HASH_LEN];
    for (index, byte) in hash.as_ref().iter().enumerate() {
        hex[index * 2] = hex_nibble(byte >> 4);
        hex[index * 2 + 1] = hex_nibble(byte & 0x0f);
    }
    hex
}

fn hex_nibble(value: u8) -> u8 {
    match value {
        0..=9 => b'0' + value,
        _ => b'a' + (value - 10),
    }
}

/// Builds the client preamble that precedes the relayed payload: the auth hash,
/// the command, the SOCKS-encoded target, each field CRLF-terminated per the
/// spec. The connector appends the payload (and any folded early data) after it,
/// so the target's first flight rides the same TLS record.
pub(crate) fn encode_client_preamble(
    hash: &[u8; TROJAN_HASH_LEN],
    command: u8,
    target: &ConnectTarget,
) -> Result<Vec<u8>, String> {
    let mut preamble = Vec::with_capacity(TROJAN_HASH_LEN + 2 + 1 + 19 + 2);
    preamble.extend_from_slice(hash);
    preamble.extend_from_slice(&CRLF);
    preamble.push(command);
    target.push_socks_address(&mut preamble)?;
    preamble.extend_from_slice(&CRLF);
    Ok(preamble)
}

// ---- Server-handshake reads. The acceptor reads the
// hash first and authenticates it against the user table before reading the
// rest, so an unknown peer costs one bounded 56-byte read before the drop.

/// Reads the 56-byte hex password hash the client presents. Exact and bounded:
/// this is all the acceptor reads before it authenticates, so an unauthenticated
/// peer never drives an unbounded read.
#[cfg(feature = "server")]
pub(crate) async fn read_auth_hash<R: AsyncRead + Unpin + ?Sized>(
    io: &mut R,
) -> Result<[u8; TROJAN_HASH_LEN], String> {
    let mut hash = [0_u8; TROJAN_HASH_LEN];
    io.read_exact(&mut hash)
        .await
        .map_err(|error| error.to_string())?;
    Ok(hash)
}

/// Reads the request that follows the (already-authenticated) hash: the CRLF
/// after the hash, the command byte, the SOCKS target, and the trailing CRLF.
/// Every read is exact, so nothing of the client's payload is consumed — the
/// plaintext relay is the TLS stream itself, with no leftover to carry.
#[cfg(feature = "server")]
pub(crate) async fn read_request<R: AsyncRead + Unpin + ?Sized>(
    io: &mut R,
) -> Result<(u8, ConnectTarget), String> {
    expect_crlf(io).await.map_err(|error| error.to_string())?;
    let mut command = [0_u8; 1];
    io.read_exact(&mut command)
        .await
        .map_err(|error| error.to_string())?;
    let target = read_socks_address(io).await?;
    expect_crlf(io).await.map_err(|error| error.to_string())?;
    Ok((command[0], target))
}

/// Appends one Trojan UDP-associate frame — `ATYP DST.ADDR DST.PORT | LENGTH(2)
/// | CRLF | PAYLOAD` — onto `out`.
pub(crate) fn append_udp_frame(
    out: &mut Vec<u8>,
    target: &ConnectTarget,
    payload: &[u8],
) -> Result<(), String> {
    if payload.len() > u16::MAX as usize {
        return Err(format!(
            "Trojan UDP payload of {} bytes exceeds the frame length field",
            payload.len()
        ));
    }
    let checkpoint = out.len();
    out.reserve(19 + 2 + CRLF.len());
    if let Err(error) = target.push_socks_address(out) {
        out.truncate(checkpoint);
        return Err(error);
    }
    out.reserve(2 + CRLF.len() + payload.len());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(&CRLF);
    out.extend_from_slice(payload);
    Ok(())
}

/// Encodes one Trojan UDP-associate frame for test harnesses.
#[cfg(test)]
pub(crate) fn encode_udp_frame(target: &ConnectTarget, payload: &[u8]) -> Result<Vec<u8>, String> {
    let mut frame = Vec::with_capacity(19 + 2 + CRLF.len() + payload.len());
    append_udp_frame(&mut frame, target, payload)?;
    Ok(frame)
}

#[derive(Default)]
struct TrojanUdpCodec;

impl FramedDatagramCodec for TrojanUdpCodec {
    type Item = (ConnectTarget, Vec<u8>);
    const PROTOCOL_LABEL: &'static str = "Trojan UDP";

    fn decode(&mut self, buf: &mut BytesMut) -> io::Result<DecodeStep<(ConnectTarget, Vec<u8>)>> {
        let Some(&address_type) = buf.first() else {
            return Ok(DecodeStep::NeedMore);
        };
        let addr_len = match address_type {
            0x01 => 1 + 4 + 2,
            0x04 => 1 + 16 + 2,
            0x03 => {
                if buf.len() < 2 {
                    return Ok(DecodeStep::NeedMore);
                }
                1 + 1 + usize::from(buf[1]) + 2
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported Trojan address type {other}"),
                ))
            }
        };
        if buf.len() < addr_len {
            return Ok(DecodeStep::NeedMore);
        }
        let (target, consumed) = parse_socks_address(&buf[..addr_len])
            .map_err(|message| io::Error::new(io::ErrorKind::InvalidData, message))?;
        debug_assert_eq!(consumed, addr_len);
        if buf.len() < addr_len + 2 {
            return Ok(DecodeStep::NeedMore);
        }
        let payload_len = usize::from(u16::from_be_bytes([buf[addr_len], buf[addr_len + 1]]));
        if buf.len() < addr_len + 4 {
            return Ok(DecodeStep::NeedMore);
        }
        if buf[addr_len + 2..addr_len + 4] != CRLF {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Trojan preamble field is not CRLF-terminated",
            ));
        }
        let frame_len = addr_len + 4 + payload_len;
        if buf.len() < frame_len {
            return Ok(DecodeStep::NeedMore);
        }
        let payload = buf[addr_len + 4..frame_len].to_vec();
        buf.advance(frame_len);
        Ok(DecodeStep::Frame((target, payload)))
    }
}

/// Buffered reader for Trojan UDP-associate frames backed by [`FramedDatagramReader`].
#[derive(Default)]
pub(crate) struct UdpFrameReader {
    inner: FramedDatagramReader<TrojanUdpCodec>,
}

impl UdpFrameReader {
    #[cfg(test)]
    pub(crate) fn buffered_capacity(&self) -> usize {
        self.inner.buffered_capacity()
    }

    pub(crate) async fn read_frame<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        io: &mut R,
    ) -> io::Result<Option<(ConnectTarget, Vec<u8>)>> {
        self.inner.next_frame(io).await
    }
}

/// Reads two bytes and requires them to be CRLF, the Trojan field separator.
#[cfg(feature = "server")]
async fn expect_crlf<R: AsyncRead + Unpin + ?Sized>(io: &mut R) -> io::Result<()> {
    let mut separator = [0_u8; 2];
    io.read_exact(&mut separator).await?;
    if separator != CRLF {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Trojan preamble field is not CRLF-terminated",
        ));
    }
    Ok(())
}

/// Bench-only handle over the Trojan client vocabulary (`--features
/// bench-internals`). The `outbound_hot_paths` criterion bench measures the
/// connector's dial-path costs without the TLS transport: the per-profile
/// SHA-224 credential hash and the per-dial request preamble encode;
/// outbound/Trojan hot-path changes cite this gate.
#[cfg(feature = "bench-internals")]
pub mod bench {
    use super::{encode_client_preamble, password_hash_hex, CMD_CONNECT, TROJAN_HASH_LEN};
    use crate::target::ConnectTarget;

    /// Length of the hex-encoded SHA-224 hash, re-exposed for the bench's
    /// return type.
    pub const TROJAN_HASH_HEX_LEN: usize = TROJAN_HASH_LEN;

    /// The connector's per-node preamble state: the password hash derived
    /// once at profile compile time, reused for every dialed connection.
    pub struct BenchTrojanPreamble {
        hash: [u8; TROJAN_HASH_HEX_LEN],
        target: ConnectTarget,
    }

    impl BenchTrojanPreamble {
        pub fn new(password: &str, host: &str, port: u16) -> Self {
            Self {
                hash: password_hash_hex(password),
                target: ConnectTarget {
                    host: host.into(),
                    port,
                },
            }
        }

        /// The per-profile credential derivation, `hex(SHA224(password))`
        /// ([`password_hash_hex`]): the connector runs it once per node at
        /// profile compile time.
        pub fn password_hash(password: &str) -> [u8; TROJAN_HASH_HEX_LEN] {
            password_hash_hex(password)
        }

        /// The per-dial CONNECT preamble build
        /// ([`encode_client_preamble`]): hash, CRLF, command, SOCKS-encoded
        /// target, CRLF — the bytes the connector writes ahead of the first
        /// payload on every new flow.
        pub fn encode_connect_preamble(&self) -> Vec<u8> {
            encode_client_preamble(&self.hash, CMD_CONNECT, &self.target)
                .expect("bench preamble encodes")
        }
    }
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use tokio::io::ReadBuf;

    use super::*;

    #[test]
    fn password_hash_is_lowercase_hex_sha224() {
        assert_eq!(
            &password_hash_hex(""),
            b"d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f"
        );
        let hash = password_hash_hex("s3cr3t-preshared-key");
        assert_eq!(hash.len(), TROJAN_HASH_LEN);
        assert!(hash
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte)));
    }

    #[test]
    fn preamble_lays_out_hash_command_address_each_crlf_terminated() {
        let hash = password_hash_hex("pw");
        let target = ConnectTarget {
            host: "example.com".into(),
            port: 443,
        };
        let preamble = encode_client_preamble(&hash, CMD_CONNECT, &target).expect("preamble");

        assert_eq!(&preamble[..TROJAN_HASH_LEN], &hash);
        assert_eq!(&preamble[TROJAN_HASH_LEN..TROJAN_HASH_LEN + 2], &CRLF);
        let request = &preamble[TROJAN_HASH_LEN + 2..];
        assert_eq!(request[0], CMD_CONNECT);
        assert_eq!(request[1], 0x03);
        assert_eq!(request[2] as usize, "example.com".len());
        assert_eq!(&request[3..3 + 11], b"example.com");
        assert_eq!(&request[3 + 11..3 + 11 + 2], &443_u16.to_be_bytes());
        assert_eq!(&request[3 + 11 + 2..], &CRLF);
    }

    #[tokio::test]
    async fn udp_frame_roundtrips_and_ends_cleanly() {
        let target = ConnectTarget {
            host: "example.com".into(),
            port: 443,
        };
        let payload = b"trojan-udp-datagram-body";

        let frame = encode_udp_frame(&target, payload).expect("encode");
        let mut cursor = &frame[..];
        let mut reader = UdpFrameReader::default();
        let (decoded_target, decoded_payload) = reader
            .read_frame(&mut cursor)
            .await
            .expect("read")
            .expect("one frame");

        assert_eq!(decoded_target, target);
        assert_eq!(decoded_payload, payload);
        assert!(reader
            .read_frame(&mut cursor)
            .await
            .expect("clean end")
            .is_none());
    }

    #[tokio::test]
    async fn udp_frame_reader_decodes_coalesced_burst_without_extra_polls() {
        struct CountingSlice<'a> {
            bytes: &'a [u8],
            reads: usize,
        }

        impl AsyncRead for CountingSlice<'_> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                self.reads += 1;
                let take = buf.remaining().min(self.bytes.len());
                buf.put_slice(&self.bytes[..take]);
                self.bytes = &self.bytes[take..];
                std::task::Poll::Ready(Ok(()))
            }
        }

        let mut wire = Vec::new();
        for idx in 0..4_u16 {
            let target = ConnectTarget {
                host: "198.51.100.10".into(),
                port: 10_000 + idx,
            };
            append_udp_frame(&mut wire, &target, &[idx as u8; 256]).expect("append frame");
        }

        let mut source = CountingSlice {
            bytes: &wire,
            reads: 0,
        };
        let mut reader = UdpFrameReader::default();
        for idx in 0..4_u16 {
            let (target, payload) = reader
                .read_frame(&mut source)
                .await
                .expect("read burst frame")
                .expect("frame present");
            assert_eq!(target.port, 10_000 + idx);
            assert_eq!(payload, vec![idx as u8; 256]);
        }
        assert_eq!(source.reads, 1, "all 4 frames decoded from one poll_read");
        assert!(reader.read_frame(&mut source).await.expect("eof").is_none());
    }

    struct Stalled {
        bytes: Vec<u8>,
        sent: usize,
    }

    impl AsyncRead for Stalled {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            if self.sent == self.bytes.len() {
                return std::task::Poll::Pending;
            }
            let take = buf.remaining().min(self.bytes.len() - self.sent);
            let from = self.sent;
            buf.put_slice(&self.bytes[from..from + take]);
            self.sent += take;
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_started_udp_frame_that_stops_runs_out_of_its_budget() {
        let frame = encode_udp_frame(
            &ConnectTarget {
                host: "127.0.0.1".into(),
                port: 53,
            },
            b"payload",
        )
        .unwrap();
        let mut stalled = Stalled {
            bytes: frame[..3].to_vec(),
            sent: 0,
        };
        let mut reader = UdpFrameReader::default();

        let error = reader
            .read_frame(&mut stalled)
            .await
            .expect_err("a frame left unfinished runs out of its budget");

        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn a_udp_payload_longer_than_a_read_chunk_arrives_whole() {
        let target = ConnectTarget {
            host: "198.51.100.7".into(),
            port: 9,
        };
        let payload = vec![b'z'; usize::from(u16::MAX)];

        let frame = encode_udp_frame(&target, &payload).expect("encode");
        let mut cursor = &frame[..];
        let mut reader = UdpFrameReader::default();
        let (decoded_target, decoded_payload) = reader
            .read_frame(&mut cursor)
            .await
            .expect("read")
            .expect("one frame");

        assert_eq!(decoded_target, target);
        assert_eq!(decoded_payload, payload);
        assert_eq!(
            reader.buffered_capacity(),
            0,
            "oversized buffer released once drained"
        );
    }

    #[tokio::test]
    async fn read_udp_frame_reports_clean_end_on_empty_input() {
        let mut empty: &[u8] = &[];
        let mut reader = UdpFrameReader::default();
        assert!(reader
            .read_frame(&mut empty)
            .await
            .expect("clean end")
            .is_none());
    }

    #[tokio::test]
    async fn udp_frame_keeps_carrier_io_error_kinds_at_every_field_boundary() {
        let frame = encode_udp_frame(
            &ConnectTarget {
                host: "127.0.0.1".into(),
                port: 53,
            },
            b"payload",
        )
        .unwrap();
        for cut in [1, 4, 7, 9, frame.len() - 1] {
            let mut bytes = &frame[..cut];
            let mut reader = UdpFrameReader::default();
            assert_eq!(
                reader.read_frame(&mut bytes).await.unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
        }
        let mut invalid = &[0xff][..];
        let mut reader = UdpFrameReader::default();
        assert_eq!(
            reader.read_frame(&mut invalid).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[tokio::test]
    async fn read_socks_address_body_rejects_a_zero_length_domain() {
        let mut body: &[u8] = &[0x00, 0x01, 0xbb];
        let error = read_socks_address_body(&mut body, 0x03)
            .await
            .expect_err("a zero-length domain must be rejected");
        assert!(error.to_string().contains("zero length"), "got: {error}");
    }
}
