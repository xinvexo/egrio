//! WireGuard wire messages (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`), TAI64N
//! monotonic timestamps, cookie replies, transport AEAD framing, the
//! anti-replay window and the keys a handshake makes (Donenfeld, NDSS 2017).
//! How long the keys serve is the session's to say (`tunnel`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::aead::{Aad, LessSafeKey};
use bytes::Bytes;

use super::crypto::{
    aead_key, aead_open_into, aead_seal_into, blake2s_256, blake2s_mac_128, ct_eq, kdf1, kdf2,
    kdf3, scrub, wg_nonce, xaead_open_into, EphemeralKey, StaticKey, TAG_LEN,
};
use crate::protocols::tunnel::stack::Addresses;

pub(super) const MSG_INITIATION: u8 = 1;
pub(super) const MSG_RESPONSE: u8 = 2;
pub(super) const MSG_COOKIE_REPLY: u8 = 3;
pub(super) const MSG_TRANSPORT_DATA: u8 = 4;

pub(super) const INITIATION_LEN: usize = 148;
pub(super) const RESPONSE_LEN: usize = 92;
pub(super) const COOKIE_REPLY_LEN: usize = 64;
pub(super) const TRANSPORT_HEADER_LEN: usize = 16;
pub(super) const MIN_TRANSPORT_LEN: usize = TRANSPORT_HEADER_LEN + TAG_LEN;

/// WireGuard protocol timers and message limits (§6.1).
pub(super) const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
pub(super) const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);
pub(super) const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
pub(super) const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
pub(super) const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const REKEY_ATTEMPT_TIME: Duration = Duration::from_secs(90);
pub(super) const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
const COOKIE_REFRESH_TIME: Duration = Duration::from_secs(120);

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const LABEL_MAC1: &[u8] = b"mac1----";
const LABEL_COOKIE: &[u8] = b"cookie--";

/// Stamps the node's 3-byte `reserved` header (used by Cloudflare WARP) onto
/// bytes `1..4` of an outgoing WireGuard UDP packet *after* `mac1`/`mac2` have
/// been computed over zeroed `reserved` bytes.
#[inline]
pub(super) fn stamp_reserved(packet: &mut [u8], reserved: [u8; 3]) {
    if packet.len() >= 4 {
        packet[1..4].copy_from_slice(&reserved);
    }
}

/// Strictly monotonic 12-byte `TAI64N` timestamp generator shared across all
/// sessions of one WireGuard connector so rapid re-handshakes within the same
/// whitened nanosecond tick never trip the server's anti-replay check.
#[derive(Default)]
pub(crate) struct Tai64nGenerator {
    last: Mutex<[u8; 12]>,
}

impl Tai64nGenerator {
    pub(super) fn next(&self) -> [u8; 12] {
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO);
        let secs = 0x4000_0000_0000_000a_u64.wrapping_add(elapsed.as_secs());
        // Whiten subsecond precision per WireGuard `tai64n.Now()` (~16ms quantum).
        let nanos = elapsed.subsec_nanos() & !0x00ff_ffff;
        let mut candidate = [0_u8; 12];
        candidate[..8].copy_from_slice(&secs.to_be_bytes());
        candidate[8..12].copy_from_slice(&nanos.to_be_bytes());

        let mut guard = self.last.lock().expect("WireGuard TAI64N mutex");
        if candidate <= *guard {
            let mut prev_secs = u64::from_be_bytes(guard[..8].try_into().unwrap());
            let mut prev_nanos = u32::from_be_bytes(guard[8..12].try_into().unwrap());
            prev_nanos = prev_nanos.wrapping_add(1);
            if prev_nanos >= 1_000_000_000 {
                prev_nanos = 0;
                prev_secs = prev_secs.wrapping_add(1);
            }
            candidate[..8].copy_from_slice(&prev_secs.to_be_bytes());
            candidate[8..12].copy_from_slice(&prev_nanos.to_be_bytes());
        }
        *guard = candidate;
        candidate
    }
}

/// Blocks of 64 counters the window's ring holds.
const REPLAY_BLOCKS: usize = 128;
/// How far behind the greatest counter received a counter is still taken.
/// It is one block short of the ring: the block the greatest counter is in
/// took the place of the oldest one, so a counter that far back would be
/// asked of a block that no longer records it (RFC 6479 section 2, and
/// `replay.Filter` of wireguard-go, whose sizes these are).
const REPLAY_WINDOW: u64 = ((REPLAY_BLOCKS - 1) * 64) as u64;

/// The counters a key has received (WireGuard section 5.4.6): the greatest
/// one, and for it and the [`REPLAY_WINDOW`] counters before it whether each
/// has arrived. Counter `n` is bit `n % 64` of block `n / 64`, and the ring
/// keeps block `b` at `b % REPLAY_BLOCKS`.
pub(super) struct ReplayWindow {
    greatest: u64,
    ring: [u64; REPLAY_BLOCKS],
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self {
            greatest: 0,
            ring: [0; REPLAY_BLOCKS],
        }
    }
}

impl ReplayWindow {
    fn seen(&self, counter: u64) -> bool {
        self.ring[(counter / 64) as usize % REPLAY_BLOCKS] & (1 << (counter % 64)) != 0
    }

    /// Whether `counter` would be taken, asked before the packet is
    /// authenticated: one that would not is dropped without its
    /// decryption, which is what a flood of replayed packets costs.
    pub(super) fn may_accept(&self, counter: u64) -> bool {
        counter < REJECT_AFTER_MESSAGES
            && (counter > self.greatest
                || (self.greatest - counter <= REPLAY_WINDOW && !self.seen(counter)))
    }

    /// Takes the counter of a packet that authenticated: `false` for one
    /// received before or too far behind the greatest.
    pub(super) fn accept(&mut self, counter: u64) -> bool {
        if !self.may_accept(counter) {
            return false;
        }
        if counter > self.greatest {
            // The blocks from the greatest counter's to this one's are new:
            // each takes the place of the block a ring before it.
            let from = self.greatest / 64;
            let fresh = (counter / 64 - from).min(REPLAY_BLOCKS as u64);
            for block in from + 1..=from + fresh {
                self.ring[block as usize % REPLAY_BLOCKS] = 0;
            }
            self.greatest = counter;
        }
        self.ring[(counter / 64) as usize % REPLAY_BLOCKS] |= 1 << (counter % 64);
        true
    }
}

/// What one session's handshakes with its peer take: the two static keys,
/// the pre-shared key, the keys of the messages' MACs and the cookie the
/// peer last answered with.
pub(super) struct PeerCrypto {
    client_static: Arc<StaticKey>,
    peer_public: [u8; 32],
    psk: [u8; 32],
    /// Keys `mac1` of the messages sent to the peer.
    peer_mac1_key: [u8; 32],
    /// Keys `mac1` of the messages the peer sends here.
    own_mac1_key: [u8; 32],
    cookie_key: [u8; 32],
    cookie: Option<([u8; 16], Instant)>,
    last_sent_mac1: Option<(u32, [u8; 16])>,
}

impl Drop for PeerCrypto {
    fn drop(&mut self) {
        scrub(&mut self.psk);
        if let Some((ref mut cookie, _)) = self.cookie {
            scrub(cookie);
        }
    }
}

impl PeerCrypto {
    pub(super) fn new(client_static: Arc<StaticKey>, peer_public: [u8; 32], psk: [u8; 32]) -> Self {
        let peer_mac1_key = blake2s_256(&[LABEL_MAC1, &peer_public]);
        let own_mac1_key = blake2s_256(&[LABEL_MAC1, client_static.public_bytes()]);
        let cookie_key = blake2s_256(&[LABEL_COOKIE, &peer_public]);
        Self {
            client_static,
            peer_public,
            psk,
            peer_mac1_key,
            own_mac1_key,
            cookie_key,
            cookie: None,
            last_sent_mac1: None,
        }
    }

    fn active_cookie(&mut self, now: Instant) -> Option<[u8; 16]> {
        if let Some((cookie, expires)) = self.cookie {
            if now < expires {
                return Some(cookie);
            }
            self.cookie = None;
        }
        None
    }

    /// Builds a Type 1 `HandshakeInitiation` packet (`148` bytes) and returns
    /// it together with the initiator [`PendingHandshake`] state.
    pub(super) fn create_initiation(
        &mut self,
        sender_index: u32,
        tai64n: [u8; 12],
        reserved: [u8; 3],
        now: Instant,
    ) -> Option<([u8; INITIATION_LEN], PendingHandshake)> {
        let ephemeral = EphemeralKey::generate()?;

        let mut c = blake2s_256(&[CONSTRUCTION]);
        let mut h = blake2s_256(&[&c, IDENTIFIER]);
        h = blake2s_256(&[&h, &self.peer_public]);

        c = kdf1(&c, &ephemeral.public);
        h = blake2s_256(&[&h, &ephemeral.public]);

        let mut es = ephemeral.dh(&self.peer_public)?;
        let (next_c, mut k) = kdf2(&c, &es);
        scrub(&mut es);
        c = next_c;

        let mut msg = [0_u8; INITIATION_LEN];
        msg[0] = MSG_INITIATION;
        // Bytes 1..4 stay zero while computing `mac1` and `mac2`.
        msg[4..8].copy_from_slice(&sender_index.to_le_bytes());
        msg[8..40].copy_from_slice(&ephemeral.public);

        aead_seal_into(
            &k,
            0,
            self.client_static.public_bytes(),
            &h,
            &mut msg[40..88],
        )?;
        scrub(&mut k);
        h = blake2s_256(&[&h, &msg[40..88]]);

        let mut ss = self.client_static.dh(&self.peer_public)?;
        let (next_c, mut k) = kdf2(&c, &ss);
        scrub(&mut ss);
        c = next_c;

        aead_seal_into(&k, 0, &tai64n, &h, &mut msg[88..116])?;
        scrub(&mut k);
        h = blake2s_256(&[&h, &msg[88..116]]);

        let mac1 = blake2s_mac_128(&self.peer_mac1_key, &msg[..116]);
        msg[116..132].copy_from_slice(&mac1);
        if let Some(cookie) = self.active_cookie(now) {
            let mac2 = blake2s_mac_128(&cookie, &msg[..132]);
            msg[132..148].copy_from_slice(&mac2);
        }

        self.last_sent_mac1 = Some((sender_index, mac1));
        stamp_reserved(&mut msg, reserved);

        Some((
            msg,
            PendingHandshake {
                sender_index,
                ephemeral,
                chaining_key: c,
                hash: h,
            },
        ))
    }

    /// Processes a Type 3 `CookieReply` (`64` bytes), caching the 16-byte
    /// cookie for up to `COOKIE_REFRESH_TIME` (`120s`) if authentic.
    pub(super) fn receive_cookie_reply(&mut self, packet: &[u8], now: Instant) -> bool {
        if packet.len() != COOKIE_REPLY_LEN || packet[0] != MSG_COOKIE_REPLY {
            return false;
        }
        let receiver_index = u32::from_le_bytes([packet[4], packet[5], packet[6], packet[7]]);
        let Some((expected_index, last_mac1)) = self.last_sent_mac1 else {
            return false;
        };
        if receiver_index != expected_index {
            return false;
        }
        let nonce: &[u8; 24] = packet[8..32].try_into().expect("24-byte nonce");
        let mut cookie = [0_u8; 16];
        if xaead_open_into(
            &self.cookie_key,
            nonce,
            &packet[32..64],
            &last_mac1,
            &mut cookie,
        )
        .is_none()
        {
            scrub(&mut cookie);
            return false;
        }
        self.cookie = Some((cookie, now + COOKIE_REFRESH_TIME));
        true
    }

    /// Whether `packet` is a handshake initiation addressed to this end:
    /// its `mac1` is keyed by this end's public key, which is as much as a
    /// client that answers no initiation looks at. A peer sends one when it
    /// has a packet for this end and no key to send it with.
    pub(super) fn is_initiation(&self, packet: &[u8]) -> bool {
        if packet.len() != INITIATION_LEN || packet[0] != MSG_INITIATION {
            return false;
        }
        let mut signed = [0_u8; 116];
        signed.copy_from_slice(&packet[..116]);
        signed[1..4].fill(0);
        ct_eq(
            &blake2s_mac_128(&self.own_mac1_key, &signed),
            &packet[116..132],
        )
    }

    /// Verifies a Type 2 `HandshakeResponse` (`92` bytes) against `pending`
    /// without mutating `pending` on forged packets, returning transport
    /// [`SessionKeys`] on success.
    pub(super) fn consume_response(
        &self,
        pending: &PendingHandshake,
        packet: &[u8],
        now: Instant,
    ) -> Option<SessionKeys> {
        if packet.len() != RESPONSE_LEN || packet[0] != MSG_RESPONSE {
            return None;
        }
        let peer_index = u32::from_le_bytes([packet[4], packet[5], packet[6], packet[7]]);
        let receiver_index = u32::from_le_bytes([packet[8], packet[9], packet[10], packet[11]]);
        if receiver_index != pending.sender_index {
            return None;
        }

        // Zero bytes 1..4 before checking `mac1` so servers that echo WARP
        // reserved header bytes validate against the canonical WireGuard MAC.
        let mut header_for_mac = [0_u8; 60];
        header_for_mac.copy_from_slice(&packet[..60]);
        header_for_mac[1..4].fill(0);
        let expected_mac1 = blake2s_mac_128(&self.own_mac1_key, &header_for_mac);
        if !ct_eq(&expected_mac1, &packet[60..76]) {
            return None;
        }

        let peer_ephemeral: &[u8; 32] = packet[12..44].try_into().expect("32-byte ephemeral");
        let mut c = kdf1(&pending.chaining_key, peer_ephemeral);
        let mut h = blake2s_256(&[&pending.hash, peer_ephemeral]);

        let mut ee = pending.ephemeral.dh(peer_ephemeral)?;
        c = kdf1(&c, &ee);
        scrub(&mut ee);

        let mut se = self.client_static.dh(peer_ephemeral)?;
        c = kdf1(&c, &se);
        scrub(&mut se);

        let (next_c, mut tau, mut k) = kdf3(&c, &self.psk);
        c = next_c;
        h = blake2s_256(&[&h, &tau]);
        scrub(&mut tau);

        let result = aead_open_into(&k, 0, &packet[44..60], &h, &mut []);
        scrub(&mut k);
        result?;

        let (mut send_raw, mut recv_raw) = kdf2(&c, &[]);
        scrub(&mut c);
        scrub(&mut h);
        let keys = SessionKeys::new(pending.sender_index, peer_index, &send_raw, &recv_raw, now);
        scrub(&mut send_raw);
        scrub(&mut recv_raw);
        Some(keys)
    }
}

pub(super) struct PendingHandshake {
    pub(super) sender_index: u32,
    ephemeral: EphemeralKey,
    chaining_key: [u8; 32],
    hash: [u8; 32],
}

impl Drop for PendingHandshake {
    fn drop(&mut self) {
        scrub(&mut self.chaining_key);
        scrub(&mut self.hash);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum TransportPayload {
    Ip(Bytes),
    Keepalive,
}

/// The transport keys one handshake made, with the counters of what they
/// have sealed and opened. How long they serve is their session's to say
/// ([`Self::age`]).
pub(super) struct SessionKeys {
    local_index: u32,
    peer_index: u32,
    send: LessSafeKey,
    send_counter: u64,
    recv: LessSafeKey,
    replay: ReplayWindow,
    created_at: Instant,
}

impl SessionKeys {
    pub(super) fn new(
        local_index: u32,
        peer_index: u32,
        send_raw: &[u8; 32],
        recv_raw: &[u8; 32],
        created_at: Instant,
    ) -> Self {
        Self {
            local_index,
            peer_index,
            send: aead_key(send_raw),
            send_counter: 0,
            recv: aead_key(recv_raw),
            replay: ReplayWindow::default(),
            created_at,
        }
    }

    pub(super) fn local_index(&self) -> u32 {
        self.local_index
    }

    /// Whether `packet` names these keys as the ones that open it.
    pub(super) fn receives(&self, packet: &[u8]) -> bool {
        packet.get(4..8) == Some(&self.local_index.to_le_bytes()[..])
    }

    pub(super) fn created_at(&self) -> Instant {
        self.created_at
    }

    /// How long ago the handshake made the keys.
    pub(super) fn age(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.created_at)
    }

    /// Whether the keys have sealed as many packets as one key should.
    pub(super) fn sealed_enough(&self) -> bool {
        self.send_counter >= REKEY_AFTER_MESSAGES
    }

    /// Encrypts `payload` (an inner IP packet, or `&[]` for a keepalive) into
    /// a Type 4 `TransportData` UDP datagram.
    pub(super) fn seal(
        &mut self,
        payload: &[u8],
        mtu: usize,
        reserved: [u8; 3],
    ) -> Option<Vec<u8>> {
        if self.send_counter >= REJECT_AFTER_MESSAGES {
            return None;
        }
        let counter = self.send_counter;
        self.send_counter += 1;

        let padded_len = if payload.is_empty() {
            0
        } else {
            let rem = payload.len() % 16;
            let pad = if rem == 0 {
                0
            } else {
                (16 - rem).min(mtu.saturating_sub(payload.len()))
            };
            payload.len() + pad
        };

        let mut packet = vec![0_u8; TRANSPORT_HEADER_LEN + padded_len + TAG_LEN];
        packet[0] = MSG_TRANSPORT_DATA;
        packet[1..4].copy_from_slice(&reserved);
        packet[4..8].copy_from_slice(&self.peer_index.to_le_bytes());
        packet[8..16].copy_from_slice(&counter.to_le_bytes());
        packet[16..16 + payload.len()].copy_from_slice(payload);

        let (_, body_and_tag) = packet.split_at_mut(TRANSPORT_HEADER_LEN);
        let (body, tag_slot) = body_and_tag.split_at_mut(padded_len);
        let tag = self
            .send
            .seal_in_place_separate_tag(wg_nonce(counter), Aad::empty(), body)
            .ok()?;
        tag_slot.copy_from_slice(tag.as_ref());
        Some(packet)
    }

    /// Authenticates, anti-replay checks, and unpads a Type 4 `TransportData`
    /// UDP datagram in place, enforcing inner destination address ownership
    /// when `expected_local` is `Some`.
    pub(super) fn open(
        &mut self,
        mut packet: Vec<u8>,
        expected_local: Option<&Addresses>,
    ) -> Option<TransportPayload> {
        if packet.len() < MIN_TRANSPORT_LEN
            || packet[0] != MSG_TRANSPORT_DATA
            || !self.receives(&packet)
        {
            return None;
        }
        let counter = u64::from_le_bytes([
            packet[8], packet[9], packet[10], packet[11], packet[12], packet[13], packet[14],
            packet[15],
        ]);
        if !self.replay.may_accept(counter) {
            return None;
        }

        let plain_len = packet.len() - MIN_TRANSPORT_LEN;
        let (_, body_and_tag) = packet.split_at_mut(TRANSPORT_HEADER_LEN);
        let (body, tag) = body_and_tag.split_at_mut(plain_len);
        self.recv
            .open_in_place_separate_tag(wg_nonce(counter), Aad::empty(), tag, body)
            .ok()?;
        if !self.replay.accept(counter) {
            return None;
        }
        if plain_len == 0 {
            return Some(TransportPayload::Keepalive);
        }

        let (ip_len, dst_ip) = inner_ip_length_and_destination(body)?;
        if let Some(addresses) = expected_local {
            if addresses.local_for(dst_ip) != Some(dst_ip) {
                return None;
            }
        }
        Some(TransportPayload::Ip(
            Bytes::from(packet).slice(TRANSPORT_HEADER_LEN..TRANSPORT_HEADER_LEN + ip_len),
        ))
    }
}

fn inner_ip_length_and_destination(plain: &[u8]) -> Option<(usize, IpAddr)> {
    match plain.first()? >> 4 {
        4 => {
            if plain.len() < 20 {
                return None;
            }
            let ihl = usize::from(plain[0] & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([plain[2], plain[3]]));
            if ihl < 20 || total_len < ihl || total_len > plain.len() {
                return None;
            }
            let dst = IpAddr::V4(Ipv4Addr::new(plain[16], plain[17], plain[18], plain[19]));
            Some((total_len, dst))
        }
        6 => {
            if plain.len() < 40 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([plain[4], plain[5]]));
            let total_len = 40_usize.checked_add(payload_len)?;
            if total_len > plain.len() {
                return None;
            }
            let dst_bytes: [u8; 16] = plain[24..40].try_into().ok()?;
            Some((total_len, IpAddr::V6(Ipv6Addr::from(dst_bytes))))
        }
        _ => None,
    }
}

/// Test-only responder Noise_IKpsk2 implementation shared by unit tests and
/// `wireguard::test_server`.
#[cfg(test)]
pub(super) mod responder {
    use super::super::crypto::xaead_seal_into;
    use super::*;

    pub(in crate::protocols::wireguard) struct ResponderHandshake {
        pub(in crate::protocols::wireguard) response: [u8; RESPONSE_LEN],
        pub(in crate::protocols::wireguard) keys: SessionKeys,
        pub(in crate::protocols::wireguard) timestamp: [u8; 12],
    }

    pub(in crate::protocols::wireguard) fn build_cookie_reply(
        server_public: &[u8; 32],
        initiation: &[u8],
        cookie: &[u8; 16],
        reserved: [u8; 3],
    ) -> Option<[u8; COOKIE_REPLY_LEN]> {
        if initiation.len() != INITIATION_LEN || initiation[0] != MSG_INITIATION {
            return None;
        }
        let sender_index = u32::from_le_bytes(initiation[4..8].try_into().ok()?);
        let mac1 = &initiation[116..132];
        let cookie_key = blake2s_256(&[LABEL_COOKIE, server_public]);
        let nonce: [u8; 24] = rand::random();
        let mut pkt = [0_u8; COOKIE_REPLY_LEN];
        pkt[0] = MSG_COOKIE_REPLY;
        pkt[1..4].copy_from_slice(&reserved);
        pkt[4..8].copy_from_slice(&sender_index.to_le_bytes());
        pkt[8..32].copy_from_slice(&nonce);
        xaead_seal_into(&cookie_key, &nonce, cookie, mac1, &mut pkt[32..64])?;
        Some(pkt)
    }

    pub(in crate::protocols::wireguard) fn accept_initiation(
        server_static: &StaticKey,
        expected_client_public: &[u8; 32],
        psk: &[u8; 32],
        required_cookie: Option<&[u8; 16]>,
        expected_reserved: [u8; 3],
        responder_index: u32,
        initiation: &[u8],
        now: Instant,
    ) -> Option<ResponderHandshake> {
        if initiation.len() != INITIATION_LEN
            || initiation[0] != MSG_INITIATION
            || initiation[1..4] != expected_reserved
        {
            return None;
        }
        let mut msg = [0_u8; INITIATION_LEN];
        msg.copy_from_slice(initiation);
        msg[1..4].fill(0);

        let mac1_key = blake2s_256(&[LABEL_MAC1, server_static.public_bytes()]);
        let expected_mac1 = blake2s_mac_128(&mac1_key, &msg[..116]);
        if !ct_eq(&expected_mac1, &msg[116..132]) {
            return None;
        }
        if let Some(cookie) = required_cookie {
            let expected_mac2 = blake2s_mac_128(cookie, &msg[..132]);
            if !ct_eq(&expected_mac2, &msg[132..148]) {
                return None;
            }
        }

        let initiator_index = u32::from_le_bytes(msg[4..8].try_into().ok()?);
        let init_ephemeral: &[u8; 32] = msg[8..40].try_into().ok()?;

        let mut c = blake2s_256(&[CONSTRUCTION]);
        let mut h = blake2s_256(&[&c, IDENTIFIER]);
        h = blake2s_256(&[&h, server_static.public_bytes()]);

        c = kdf1(&c, init_ephemeral);
        h = blake2s_256(&[&h, init_ephemeral]);

        let es = server_static.dh(init_ephemeral)?;
        let (next_c, k) = kdf2(&c, &es);
        c = next_c;

        let mut client_pub = [0_u8; 32];
        aead_open_into(&k, 0, &msg[40..88], &h, &mut client_pub)?;
        if !ct_eq(&client_pub, expected_client_public) {
            return None;
        }
        h = blake2s_256(&[&h, &msg[40..88]]);

        let ss = server_static.dh(&client_pub)?;
        let (next_c, k) = kdf2(&c, &ss);
        c = next_c;

        let mut timestamp = [0_u8; 12];
        aead_open_into(&k, 0, &msg[88..116], &h, &mut timestamp)?;
        h = blake2s_256(&[&h, &msg[88..116]]);

        // Build Type 2 HandshakeResponse.
        let resp_ephem = EphemeralKey::generate()?;
        c = kdf1(&c, &resp_ephem.public);
        h = blake2s_256(&[&h, &resp_ephem.public]);

        let ee = resp_ephem.dh(init_ephemeral)?;
        c = kdf1(&c, &ee);
        let se = resp_ephem.dh(&client_pub)?;
        c = kdf1(&c, &se);

        let (next_c, tau, k) = kdf3(&c, psk);
        c = next_c;
        h = blake2s_256(&[&h, &tau]);

        let mut resp = [0_u8; RESPONSE_LEN];
        resp[0] = MSG_RESPONSE;
        resp[4..8].copy_from_slice(&responder_index.to_le_bytes());
        resp[8..12].copy_from_slice(&initiator_index.to_le_bytes());
        resp[12..44].copy_from_slice(&resp_ephem.public);
        aead_seal_into(&k, 0, &[], &h, &mut resp[44..60])?;

        let resp_mac1_key = blake2s_256(&[LABEL_MAC1, &client_pub]);
        let resp_mac1 = blake2s_mac_128(&resp_mac1_key, &resp[..60]);
        resp[60..76].copy_from_slice(&resp_mac1);
        stamp_reserved(&mut resp, expected_reserved);

        // Responder's transport keys are reversed: `(T_i_send, T_i_recv)` ->
        // responder receives on `out1` and sends on `out2`.
        let (init_send, init_recv) = kdf2(&c, &[]);
        let keys = SessionKeys::new(
            responder_index,
            initiator_index,
            &init_recv,
            &init_send,
            now,
        );
        Some(ResponderHandshake {
            response: resp,
            keys,
            timestamp,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::responder::{accept_initiation, build_cookie_reply};
    use super::*;
    use crate::packet::build_udp_packet;

    #[test]
    fn noise_ikpsk2_handshake_cookie_reply_reserved_bytes_and_transport_padding_work() {
        let (_, client_static) = StaticKey::generate_for_test();
        let client_pub = *client_static.public_bytes();
        let (_, server_static) = StaticKey::generate_for_test();
        let server_static = Arc::new(server_static);
        let server_pub = *server_static.public_bytes();
        let psk: [u8; 32] = rand::random();
        let reserved = [159, 163, 74];
        let now = Instant::now();

        let tai = Tai64nGenerator::default();
        let t1 = tai.next();
        let t2 = tai.next();
        assert!(t2 > t1, "TAI64N generator is strictly monotonic");

        let mut peer = PeerCrypto::new(Arc::new(client_static), server_pub, psk);
        let (init1, pending1) = peer.create_initiation(11, t1, reserved, now).unwrap();
        assert_eq!(&init1[1..4], &reserved);

        // Server demands a cookie first.
        let cookie: [u8; 16] = rand::random();
        assert!(accept_initiation(
            &server_static,
            &client_pub,
            &psk,
            Some(&cookie),
            reserved,
            22,
            &init1,
            now,
        )
        .is_none());
        let cookie_reply = build_cookie_reply(&server_pub, &init1, &cookie, reserved).unwrap();
        assert!(peer.receive_cookie_reply(&cookie_reply, now));

        // Second initiation automatically carries `mac2` derived from the cookie.
        let (init2, pending2) = peer.create_initiation(12, t2, reserved, now).unwrap();
        drop(pending1);
        let mut accepted = accept_initiation(
            &server_static,
            &client_pub,
            &psk,
            Some(&cookie),
            reserved,
            22,
            &init2,
            now,
        )
        .expect("initiation with cookie mac2 succeeds");
        assert_eq!(accepted.timestamp, t2);

        // Forged response must not corrupt `pending2`.
        let mut forged = accepted.response;
        forged[45] ^= 0x01;
        assert!(peer.consume_response(&pending2, &forged, now).is_none());

        let mut client_keys = peer
            .consume_response(&pending2, &accepted.response, now)
            .expect("authentic response derives session keys");

        // An initiation is for the end whose public key keys its `mac1`:
        // the client's own is not for the client, the server's is, with
        // the reserved bytes a WARP edge writes over it or without.
        assert!(!peer.is_initiation(&init2));
        let mut server_peer = PeerCrypto::new(Arc::clone(&server_static), client_pub, psk);
        let (mut knock, _) = server_peer
            .create_initiation(33, tai.next(), reserved, now)
            .unwrap();
        assert!(peer.is_initiation(&knock));
        knock[1..4].fill(0);
        assert!(peer.is_initiation(&knock));
        knock[100] ^= 0x01;
        assert!(!peer.is_initiation(&knock));

        // Keepalive (0-byte plaintext -> 32-byte wire packet).
        let keepalive = client_keys.seal(&[], 1408, reserved).unwrap();
        assert_eq!(keepalive.len(), MIN_TRANSPORT_LEN);
        assert_eq!(&keepalive[1..4], &reserved);
        assert_eq!(
            accepted.keys.open(keepalive.clone(), None),
            Some(TransportPayload::Keepalive)
        );
        // Replay of the exact same keepalive is rejected.
        assert_eq!(accepted.keys.open(keepalive, None), None);

        // Non-16-aligned IPv4 UDP packet is padded on wire and unpadded to exact IP length on open.
        let client_ip = IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2));
        let server_ip = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let inner = build_udp_packet(server_ip, client_ip, 53, 51000, b"hello").unwrap();
        assert_eq!(inner.len(), 33, "non-16-byte-multiple inner IPv4 packet");
        let wire_pkt = accepted.keys.seal(&inner, 1408, reserved).unwrap();
        assert_eq!(
            wire_pkt.len(),
            TRANSPORT_HEADER_LEN + 48 + TAG_LEN,
            "33-byte IP packet pads to 48 bytes"
        );
        let addrs = Addresses {
            ipv4: Some(Ipv4Addr::new(172, 16, 0, 2)),
            ipv6: None,
        };
        let Some(TransportPayload::Ip(unpadded)) = client_keys.open(wire_pkt, Some(&addrs)) else {
            panic!("expected decrypted IP packet");
        };
        assert_eq!(&unpadded[..], &inner[..]);

        // Spoofed inner destination IP not belonging to `addrs` is dropped.
        let spoofed = build_udp_packet(
            server_ip,
            IpAddr::V4(Ipv4Addr::new(172, 16, 0, 99)),
            53,
            51000,
            b"spoof",
        )
        .unwrap();
        let spoof_wire = accepted.keys.seal(&spoofed, 1408, reserved).unwrap();
        assert_eq!(client_keys.open(spoof_wire, Some(&addrs)), None);
    }

    #[test]
    fn the_replay_window_takes_each_counter_once_in_any_order() {
        let mut window = ReplayWindow::default();
        assert!(window.accept(0));
        assert!(!window.accept(0));
        assert!(window.accept(REPLAY_WINDOW));
        assert!(window.accept(1), "as far behind as the window reaches");
        assert!(!window.accept(1));

        // One further and the first counters are behind the window.
        assert!(window.accept(REPLAY_WINDOW + 2));
        assert!(!window.may_accept(1));
        assert!(window.accept(2));
        assert!(!window.accept(2));

        // A jump past the whole ring leaves nothing of the old counters.
        assert!(window.accept(1_000_000));
        assert!(window.accept(999_999));
        assert!(!window.accept(999_999));
        assert!(!window.may_accept(REJECT_AFTER_MESSAGES));
    }

    /// The block the greatest counter moves into held the counters a ring
    /// before it. Those are behind the window from then on: asked of the
    /// block as it is now, one of them received before would look new.
    #[test]
    fn a_counter_is_refused_once_its_block_holds_newer_ones() {
        let ring = (REPLAY_BLOCKS * 64) as u64;
        for behind in [1, 37, 63] {
            let mut window = ReplayWindow::default();
            let old = 64 + behind;
            assert!(window.accept(old));
            // The same block of the ring, a ring later, at an earlier bit.
            assert!(window.accept(64 + ring));
            assert!(
                !window.accept(old),
                "counter {old} was taken twice, the second time {} behind",
                64 + ring - old
            );
        }

        // Every counter the window does reach is told apart from its
        // neighbours across the whole ring.
        let mut window = ReplayWindow::default();
        let top = 3 * ring + 17;
        assert!(window.accept(top));
        for counter in top - REPLAY_WINDOW..top {
            assert!(window.accept(counter), "{counter} is inside the window");
        }
        for counter in top - REPLAY_WINDOW..=top {
            assert!(!window.accept(counter), "{counter} was taken already");
        }
        assert!(!window.may_accept(top - REPLAY_WINDOW - 1));
    }
}
