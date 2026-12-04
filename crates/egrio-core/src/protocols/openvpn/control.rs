//! The control channel: one session with the server, keyed by the session
//! ids both sides chose, and its key states — the first one TLS session that
//! authenticates the client and fetches the pushed configuration, then one
//! per renegotiation (OpenVPN `ssl.c`). Each key state's TLS records ride
//! `P_CONTROL_V1` messages of its own reliability layer; the data channel
//! keys each one produces come from TLS's keying material exporter.
//!
//! Sans-IO: the tunnel hands packets in, takes packets out, and asks when it
//! must call again.

use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::ClientConnection;
use rustls_pki_types::ServerName;

use super::config::{ClientConfig, DataCipher, MAX_TIMER_DURATION};
use super::crypt::TlsCrypt;
use super::data::DataKeys;
use super::exchange::{
    client_key_exchange, peer_info, server_key_exchange_len, Credentials, Pushed, ServerMessage,
};
use super::reliable::Reliable;
use super::wire::{
    ControlPlain, Wrap, ACKS_ALONE, ACKS_WITH_MESSAGE, P_ACK_V1, P_CONTROL_HARD_RESET_CLIENT_V2,
    P_CONTROL_HARD_RESET_SERVER_V2, P_CONTROL_SOFT_RESET_V1, P_CONTROL_V1,
};

/// TLS bytes one `P_CONTROL_V1` message carries: control packets stay within
/// the 1250 bytes OpenVPN 2.6 accepts (`tls-mtu`) with tls-crypt, the acks
/// and the ids around them.
const TLS_PER_MESSAGE: usize = 1100;
/// How often a push request goes out until the reply comes
/// (`PUSH_REQUEST_INTERVAL`).
const PUSH_REQUEST_INTERVAL: Duration = Duration::from_secs(5);
/// The exporter label of the data channel keys (`EXPORT_KEY_DATA_LABEL`).
const DATA_KEYS_LABEL: &[u8] = b"EXPORTER-OpenVPN-datakeys";
/// Hard cap on decrypted plaintext buffered while awaiting the binary
/// key-method-2 exchange (`64 KiB`).
const MAX_EXCHANGE_PLAINTEXT: usize = 64 * 1024;
/// Hard cap on decrypted plaintext buffered for a single NUL-terminated
/// control message (`16 KiB`).
const MAX_CONTROL_MESSAGE: usize = 16 * 1024;

/// What the session reports to the tunnel.
pub(super) enum Event {
    /// Authenticated, configured and keyed.
    Up(Pushed, DataKeys),
    /// A renegotiation's new data keys.
    Rekeyed(DataKeys),
    Ended(Ending),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Ending {
    AuthFailed(String),
    Halt(String),
    Restart(String),
    Exit,
    Failed(String),
}

impl std::fmt::Display for Ending {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AuthFailed(reason) if reason.is_empty() => {
                formatter.write_str("the server refused the credentials")
            }
            Self::AuthFailed(reason) => {
                write!(formatter, "the server refused the credentials: {reason}")
            }
            Self::Halt(reason) => write!(formatter, "the server halted the session: {reason}"),
            Self::Restart(reason) => {
                write!(formatter, "the server restarted the session: {reason}")
            }
            Self::Exit => formatter.write_str("the server closed the session"),
            Self::Failed(reason) => formatter.write_str(reason),
        }
    }
}

/// The TLS client every key state handshakes with: the config's client
/// certificate, its server check ([`super::verify`]), no SNI (OpenVPN sends
/// none) and no resumption (each key state is a full handshake).
pub(super) fn tls_config(config: &ClientConfig) -> Result<Arc<rustls::ClientConfig>, String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = super::verify::ServerVerifier::new(
        &config.ca,
        config.verify_name.clone(),
        config.remote_cert_tls_server,
        provider.clone(),
    )?;
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| error.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_auth_cert(config.cert_chain.clone(), config.key.clone_key())
        .map_err(|error| format!("the client certificate or key is unusable: {error}"))?;
    tls.enable_sni = false;
    tls.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(tls))
}

struct KeyState {
    key_id: u8,
    reliable: Reliable,
    tls: Option<ClientConnection>,
    sent_exchange: bool,
    got_exchange: bool,
    plaintext: Vec<u8>,
    /// Bytes at the front of `plaintext` already scanned and known to contain
    /// no NUL delimiter, avoiding `O(N^2)` rescanning across fragments.
    scanned: usize,
    /// When the key state must have produced its keys.
    deadline: Instant,
    keyed: bool,
}

impl KeyState {
    fn new(key_id: u8, reset: u8, now: Instant, timeout: Duration, window: Duration) -> Self {
        let mut reliable = Reliable::new(timeout);
        reliable.queue(reset, Vec::new());
        Self {
            key_id,
            reliable,
            tls: None,
            sent_exchange: false,
            got_exchange: false,
            plaintext: Vec::new(),
            scanned: 0,
            deadline: now + window,
            keyed: false,
        }
    }
}

struct PushWait {
    next_request: Instant,
    pushed: Pushed,
}

pub(super) struct Control {
    tls_config: Arc<rustls::ClientConfig>,
    options: String,
    peer_info: String,
    credentials: Option<Credentials>,
    auth_token: Option<String>,
    ciphers: Vec<DataCipher>,
    fallback_cipher: Option<DataCipher>,
    cipher: Option<DataCipher>,
    session: [u8; 8],
    peer_session: Option<[u8; 8]>,
    wrap: Wrap,
    tls_timeout: Duration,
    hand_window: Duration,
    /// `reneg-sec`; `None` when it is off.
    reneg: Option<Duration>,
    keys: Vec<KeyState>,
    next_key_id: u8,
    push: Option<PushWait>,
    up: bool,
    /// When the newest keys were made, for renegotiating on time.
    keyed_at: Option<Instant>,
    events: VecDeque<Event>,
    ended: bool,
}

impl Control {
    pub(super) fn new(
        config: &ClientConfig,
        tls_config: Arc<rustls::ClientConfig>,
        credentials: Option<Credentials>,
        tcp: bool,
        now: Instant,
    ) -> Self {
        let mut session: [u8; 8] = rand::random();
        if session == [0; 8] {
            session[0] = 1;
        }
        let fallback = config.fallback_cipher.unwrap_or(config.ciphers[0]);
        let tun_mtu = config.tun_mtu.unwrap_or(1500);
        let link_mtu = tun_mtu.saturating_add(49);
        let options = format!(
            "V4,dev-type tun,link-mtu {link_mtu},tun-mtu {tun_mtu},proto {},cipher {},auth [null-digest],keysize {},key-method 2,tls-client",
            if tcp { "TCPv4_CLIENT" } else { "UDPv4" },
            fallback.name(),
            if fallback == DataCipher::Aes128Gcm { 128 } else { 256 },
        );
        let wrap = match &config.tls_crypt {
            Some(key) => Wrap::Crypt(TlsCrypt::client(key)),
            None => Wrap::None,
        };
        Self {
            tls_config,
            options,
            peer_info: peer_info(&config.ciphers),
            credentials,
            auth_token: None,
            ciphers: config.ciphers.clone(),
            fallback_cipher: config.fallback_cipher,
            cipher: None,
            session,
            peer_session: None,
            wrap,
            tls_timeout: config.tls_timeout,
            hand_window: config.hand_window,
            reneg: config.reneg,
            keys: vec![KeyState::new(
                0,
                P_CONTROL_HARD_RESET_CLIENT_V2,
                now,
                config.tls_timeout,
                config.hand_window,
            )],
            next_key_id: 1,
            push: None,
            up: false,
            keyed_at: None,
            events: VecDeque::new(),
            ended: false,
        }
    }

    pub(super) fn event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    fn key_state(&self, key_id: u8) -> Option<&KeyState> {
        self.keys.iter().find(|state| state.key_id == key_id)
    }

    fn key_state_mut(&mut self, key_id: u8) -> Option<&mut KeyState> {
        self.keys.iter_mut().find(|state| state.key_id == key_id)
    }

    fn end(&mut self, ending: Ending) {
        if !self.ended {
            self.ended = true;
            self.events.push_back(Event::Ended(ending));
        }
    }

    /// Takes one control packet from the server; returns `true` iff the packet
    /// passed wrapping, session, and key-state validation.
    pub(super) fn receive(&mut self, packet: &[u8], now: Instant) -> bool {
        if self.ended || packet.is_empty() {
            return false;
        }
        let opcode = super::wire::opcode(packet[0]);
        let key_id = super::wire::key_id(packet[0]);
        let Some((sender, plain)) = self.wrap.open(packet) else {
            return false;
        };
        if opcode == P_ACK_V1 && plain.acks.is_empty() {
            return false;
        }
        if plain
            .acked_session
            .is_some_and(|acked| acked != self.session)
        {
            return false;
        }
        match self.peer_session {
            Some(peer) if peer != sender => return false,
            Some(_) => {}
            None if opcode == P_CONTROL_HARD_RESET_SERVER_V2 => {
                if matches!(self.wrap, Wrap::None) && plain.acked_session != Some(self.session) {
                    return false;
                }
                self.peer_session = Some(sender);
            }
            None => return false,
        }
        if self.key_state(key_id).is_none() {
            if opcode == P_CONTROL_SOFT_RESET_V1 && key_id == self.next_key_id && self.up {
                // Any earlier unfinished renegotiation is superseded by the
                // server's new soft reset and must not time out later.
                self.keys.retain(|state| state.keyed);
                self.begin_key_state(now);
            } else {
                return false;
            }
        } else if opcode == P_CONTROL_SOFT_RESET_V1 && self.up && key_id != 0 {
            if let Some(pos) = self.keys.iter().position(|state| state.key_id == key_id) {
                let mut index = 0;
                self.keys.retain(|state| {
                    let keep = index >= pos || state.keyed;
                    index += 1;
                    keep
                });
            }
        }
        let Some(state) = self.key_state_mut(key_id) else {
            return false;
        };
        state.reliable.acknowledge(&plain.acks);
        let Some(message_id) = plain.message_id else {
            return true;
        };
        let ready = state.reliable.receive(message_id, opcode, plain.payload);
        for (opcode, payload) in ready {
            if self.ended {
                break;
            }
            self.deliver(key_id, opcode, &payload, now);
        }
        true
    }

    /// Starts a key state for a renegotiation, ours or the server's.
    fn begin_key_state(&mut self, now: Instant) {
        let key_id = self.next_key_id;
        self.next_key_id = if key_id == 7 { 1 } else { key_id + 1 };
        self.keys.retain(|state| state.key_id != key_id);
        self.keys.push(KeyState::new(
            key_id,
            P_CONTROL_SOFT_RESET_V1,
            now,
            self.tls_timeout,
            self.hand_window,
        ));
    }

    /// Starts a renegotiation if the session is up and none is already in flight.
    pub(super) fn request_renegotiation(&mut self, now: Instant) {
        if self.up && !self.ended && !self.keys.iter().any(|state| !state.keyed) {
            self.begin_key_state(now);
        }
    }

    fn deliver(&mut self, key_id: u8, opcode: u8, payload: &[u8], now: Instant) {
        match opcode {
            P_CONTROL_HARD_RESET_SERVER_V2 | P_CONTROL_SOFT_RESET_V1 => {
                let needs_tls = self
                    .key_state(key_id)
                    .is_some_and(|state| state.tls.is_none());
                if needs_tls {
                    let name = ServerName::try_from("openvpn").expect("a DNS name");
                    match ClientConnection::new(self.tls_config.clone(), name) {
                        Ok(tls) => {
                            if let Some(state) = self.key_state_mut(key_id) {
                                state.tls = Some(tls);
                            }
                        }
                        Err(error) => return self.end(Ending::Failed(error.to_string())),
                    }
                    self.flush_tls(key_id);
                }
            }
            P_CONTROL_V1 => {
                let Some(state) = self.key_state_mut(key_id) else {
                    return;
                };
                let Some(tls) = state.tls.as_mut() else {
                    return;
                };
                let mut bytes = payload;
                while !bytes.is_empty() {
                    match tls.read_tls(&mut bytes) {
                        Ok(0) => {
                            return self.end(Ending::Failed("TLS closed by peer".into()));
                        }
                        Ok(_) => {}
                        Err(_) => {
                            return self.end(Ending::Failed("TLS input overflowed".into()));
                        }
                    }
                    if let Err(error) = tls.process_new_packets() {
                        return self.end(Ending::Failed(format!("TLS: {error}")));
                    }
                }
                self.after_tls(key_id, now);
            }
            _ => {}
        }
    }

    /// Moves TLS records into control messages.
    fn flush_tls(&mut self, key_id: u8) {
        let Some(state) = self.key_state_mut(key_id) else {
            return;
        };
        let Some(tls) = state.tls.as_mut() else {
            return;
        };
        let mut out = Vec::new();
        while tls.wants_write() {
            if tls.write_tls(&mut out).is_err() {
                break;
            }
        }
        for chunk in out.chunks(TLS_PER_MESSAGE) {
            state.reliable.queue(P_CONTROL_V1, chunk.to_vec());
        }
    }

    fn write_plaintext(&mut self, key_id: u8, message: &[u8]) {
        if let Some(tls) = self
            .key_state_mut(key_id)
            .and_then(|state| state.tls.as_mut())
        {
            let _ = tls.writer().write_all(message);
        }
        self.flush_tls(key_id);
    }

    fn after_tls(&mut self, key_id: u8, now: Instant) {
        let send_exchange = self.key_state(key_id).is_some_and(|state| {
            !state.sent_exchange && state.tls.as_ref().is_some_and(|tls| !tls.is_handshaking())
        });
        if send_exchange {
            if let Some(state) = self.key_state_mut(key_id) {
                state.sent_exchange = true;
            }
            let credentials = match (&self.credentials, &self.auth_token) {
                (Some(credentials), Some(token)) => Some(Credentials {
                    username: credentials.username.clone(),
                    password: token.clone(),
                }),
                (credentials, _) => credentials.clone(),
            };
            let exchange =
                client_key_exchange(&self.options, credentials.as_ref(), &self.peer_info);
            self.write_plaintext(key_id, &exchange);
        }

        // Drain TLS plaintext in bounded chunks, consuming the exchange and any
        // NUL-terminated messages as they arrive so a burst never buffers past
        // the per-phase ceiling.
        let mut buffer = [0_u8; 4096];
        loop {
            let read = {
                let Some(tls) = self
                    .key_state_mut(key_id)
                    .and_then(|state| state.tls.as_mut())
                else {
                    break;
                };
                match tls.reader().read(&mut buffer) {
                    Ok(0) => 0,
                    Ok(read) => read,
                    Err(error) if error.kind() == ErrorKind::WouldBlock => 0,
                    Err(_) => 0,
                }
            };
            if read > 0 {
                if let Some(state) = self.key_state_mut(key_id) {
                    state.plaintext.extend_from_slice(&buffer[..read]);
                }
            }
            self.consume_plaintext(key_id, now);
            if self.ended || read == 0 {
                break;
            }
        }
        if !self.ended {
            self.flush_tls(key_id);
        }
    }

    /// Consumes a completed key exchange and any complete NUL-terminated
    /// control messages from `key_id`'s plaintext buffer, enforcing phase caps
    /// and advancing the NUL scan cursor in `O(N)`.
    fn consume_plaintext(&mut self, key_id: u8, now: Instant) {
        let got_exchange = match self.key_state(key_id) {
            Some(state) => state.got_exchange,
            None => return,
        };
        if !got_exchange {
            let outcome = self
                .key_state(key_id)
                .and_then(|state| server_key_exchange_len(&state.plaintext));
            match outcome {
                None => {
                    if self
                        .key_state(key_id)
                        .is_some_and(|state| state.plaintext.len() > MAX_EXCHANGE_PLAINTEXT)
                    {
                        self.end(Ending::Failed(
                            "control channel key exchange exceeded 64 KiB".into(),
                        ));
                    }
                    return;
                }
                Some(Err(reason)) => return self.end(Ending::Failed(reason)),
                Some(Ok(length)) if length > MAX_EXCHANGE_PLAINTEXT => {
                    return self.end(Ending::Failed(
                        "control channel key exchange exceeded 64 KiB".into(),
                    ));
                }
                Some(Ok(length)) => {
                    if let Some(state) = self.key_state_mut(key_id) {
                        state.plaintext.drain(..length);
                        state.scanned = 0;
                        state.got_exchange = true;
                    }
                    if key_id == 0 {
                        self.push = Some(PushWait {
                            next_request: now,
                            pushed: Pushed::default(),
                        });
                    } else {
                        self.make_keys(key_id, now);
                        if self.ended {
                            return;
                        }
                    }
                }
            }
        }

        loop {
            let Some(search_from) = self.key_state(key_id).map(|state| state.scanned) else {
                return;
            };
            let found = self.key_state(key_id).and_then(|state| {
                state.plaintext[search_from..]
                    .iter()
                    .position(|&byte| byte == 0)
                    .map(|offset| search_from + offset)
            });
            match found {
                Some(end) => {
                    if end > MAX_CONTROL_MESSAGE {
                        return self.end(Ending::Failed(
                            "control channel message exceeded 16 KiB".into(),
                        ));
                    }
                    let text = {
                        let Some(state) = self.key_state_mut(key_id) else {
                            return;
                        };
                        let message: Vec<u8> = state.plaintext.drain(..=end).collect();
                        state.scanned = 0;
                        String::from_utf8_lossy(&message[..end]).into_owned()
                    };
                    self.message(&text, now);
                    if self.ended {
                        return;
                    }
                }
                None => {
                    if let Some(state) = self.key_state_mut(key_id) {
                        state.scanned = state.plaintext.len();
                        if state.plaintext.len() > MAX_CONTROL_MESSAGE {
                            return self.end(Ending::Failed(
                                "control channel message exceeded 16 KiB".into(),
                            ));
                        }
                    }
                    break;
                }
            }
        }
    }

    fn message(&mut self, text: &str, now: Instant) {
        match ServerMessage::parse(text) {
            ServerMessage::PushReply { options, more } => {
                if let Some(wait) = self.push.as_mut() {
                    for option in &options {
                        wait.pushed.apply(option);
                    }
                    if !more {
                        let pushed = self.push.take().expect("waiting for the push").pushed;
                        self.configure(pushed, now);
                    }
                } else if self.up {
                    let mut pushed = Pushed::default();
                    for option in &options {
                        pushed.apply(option);
                    }
                    if let Some(token) = pushed.auth_token.filter(|token| !token.is_empty()) {
                        self.auth_token = Some(token);
                    }
                }
            }
            ServerMessage::AuthFailed(reason) => self.end(Ending::AuthFailed(reason)),
            ServerMessage::AuthPending(timeout) => {
                let wait = timeout
                    .unwrap_or(Duration::from_secs(300))
                    .min(MAX_TIMER_DURATION);
                let deadline = now + wait;
                if let Some(state) = self.keys.iter_mut().find(|state| !state.keyed) {
                    state.deadline = state.deadline.max(deadline);
                }
            }
            ServerMessage::Restart(reason) => self.end(Ending::Restart(reason)),
            ServerMessage::Halt(reason) => self.end(Ending::Halt(reason)),
            ServerMessage::Exit => self.end(Ending::Exit),
            ServerMessage::Other => {}
        }
    }

    /// Applies the pushed configuration and keys the data channel.
    fn configure(&mut self, pushed: Pushed, now: Instant) {
        if pushed.ipv4.is_none() && pushed.ipv6.is_none() {
            return self.end(Ending::Failed(
                "the server pushed no usable tunnel IPv4 or IPv6 address".into(),
            ));
        }
        if let Some(directive) = &pushed.compression {
            return self.end(Ending::Failed(format!(
                "the server pushed {directive}: compression framing is not supported"
            )));
        }
        let cipher = match &pushed.cipher {
            Some(name) => match DataCipher::from_name(name) {
                Some(cipher) if self.ciphers.contains(&cipher) => cipher,
                _ => {
                    return self.end(Ending::Failed(format!(
                        "the server chose data cipher {name}, which this client does not offer"
                    )))
                }
            },
            None => match self.fallback_cipher {
                Some(cipher) => cipher,
                None => {
                    return self.end(Ending::Failed(
                        "the server negotiated no data cipher and the config names none".into(),
                    ))
                }
            },
        };
        if !pushed.tls_ekm {
            return self.end(Ending::Failed(
                "the server does not derive data keys with the TLS exporter (OpenVPN 2.6 or later does)"
                    .into(),
            ));
        }
        self.cipher = Some(cipher);
        if let Some(token) = pushed.auth_token.as_ref().filter(|token| !token.is_empty()) {
            self.auth_token = Some(token.clone());
        }
        let Some(keys) = self.export_keys(0) else {
            return self.end(Ending::Failed("TLS keying material export failed".into()));
        };
        if let Some(state) = self.key_state_mut(0) {
            state.keyed = true;
        }
        self.up = true;
        self.keyed_at = Some(now);
        self.events.push_back(Event::Up(pushed, keys));
    }

    fn export_keys(&self, key_id: u8) -> Option<DataKeys> {
        let state = self.key_state(key_id)?;
        let material = state
            .tls
            .as_ref()?
            .export_keying_material([0_u8; 256], DATA_KEYS_LABEL, None)
            .ok()?;
        Some(DataKeys::client(self.cipher?, &material, state.key_id))
    }

    /// A renegotiated key state's keys; older unkeyed key states retire.
    fn make_keys(&mut self, key_id: u8, now: Instant) {
        let Some(keys) = self.export_keys(key_id) else {
            return self.end(Ending::Failed("TLS keying material export failed".into()));
        };
        let Some(pos) = self.keys.iter().position(|state| state.key_id == key_id) else {
            return;
        };
        self.keys[pos].keyed = true;
        self.keyed_at = Some(now);
        self.events.push_back(Event::Rekeyed(keys));
        // Any earlier unkeyed renegotiation is superseded and must not later
        // fail the session on its handshake deadline.
        let mut index = 0;
        self.keys.retain(|state| {
            let keep = index >= pos || state.keyed;
            index += 1;
            keep
        });
    }

    /// Packets due now: messages and retransmissions, push requests, acks.
    pub(super) fn transmit(&mut self, now: Instant) -> Vec<Vec<u8>> {
        if self.ended {
            return Vec::new();
        }
        let newest_keyed = self.keys.iter().rposition(|state| state.keyed);
        if let Some(state) = self
            .keys
            .iter()
            .enumerate()
            .find(|(index, state)| {
                !state.keyed
                    && newest_keyed.is_none_or(|newest| *index > newest)
                    && now >= state.deadline
            })
            .map(|(_, state)| state)
        {
            let reason = if state.key_id == 0 {
                "the handshake with the server timed out"
            } else {
                "a key renegotiation timed out"
            };
            self.end(Ending::Failed(reason.into()));
            return Vec::new();
        }
        if self
            .push
            .as_ref()
            .is_some_and(|wait| now >= wait.next_request)
        {
            if let Some(wait) = self.push.as_mut() {
                wait.next_request = now + PUSH_REQUEST_INTERVAL;
            }
            self.write_plaintext(0, b"PUSH_REQUEST\0");
        }
        if self.renegotiation_due().is_some_and(|due| now >= due) {
            self.begin_key_state(now);
        }
        // Key states a newer keyed one replaced leave once settled.
        if let Some(newest) = self.keys.iter().rposition(|state| state.keyed) {
            let mut position = 0;
            self.keys.retain(|state| {
                let keep = position >= newest || !state.reliable.settled();
                position += 1;
                keep
            });
        }
        let Some(peer) = self.peer_session else {
            // Only the first reset goes out before the server answers.
            return self.send_due(now, [0; 8]);
        };
        self.send_due(now, peer)
    }

    /// When this side starts its next renegotiation: `reneg-sec` after the
    /// newest keys were made. Never with `reneg-sec 0`, and not while a
    /// renegotiation is under way, whose key state has its retransmissions
    /// and its deadline to wait for instead.
    fn renegotiation_due(&self) -> Option<Instant> {
        let renegotiating = self.keys.iter().any(|state| !state.keyed);
        if !self.up || renegotiating {
            return None;
        }
        Some(self.keyed_at? + self.reneg?)
    }

    fn send_due(&mut self, now: Instant, peer: [u8; 8]) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        for state in &mut self.keys {
            for (id, opcode, payload) in state.reliable.due(now) {
                let acks = state.reliable.take_acks(ACKS_WITH_MESSAGE);
                let plain = ControlPlain {
                    acked_session: (!acks.is_empty()).then_some(peer),
                    acks,
                    message_id: Some(id),
                    payload,
                };
                packets.push(self.wrap.seal(opcode, state.key_id, &self.session, &plain));
            }
            while state.reliable.has_acks() {
                let acks = state.reliable.take_acks(ACKS_ALONE);
                let plain = ControlPlain {
                    acks,
                    acked_session: Some(peer),
                    message_id: None,
                    payload: Vec::new(),
                };
                packets.push(
                    self.wrap
                        .seal(P_ACK_V1, state.key_id, &self.session, &plain),
                );
            }
        }
        packets
    }

    /// When [`Self::transmit`] next has something to do.
    pub(super) fn next_deadline(&self) -> Option<Instant> {
        if self.ended {
            return None;
        }
        let mut deadline = self
            .keys
            .iter()
            .filter_map(|state| {
                let retransmit = state.reliable.next_deadline();
                let keying = (!state.keyed).then_some(state.deadline);
                retransmit.into_iter().chain(keying).min()
            })
            .min();
        let push = self.push.as_ref().map(|wait| wait.next_request);
        for candidate in [push, self.renegotiation_due()].into_iter().flatten() {
            deadline = Some(deadline.map_or(candidate, |current| current.min(candidate)));
        }
        deadline
    }

    /// Tells the server the client is leaving (`EXIT`, when it accepts that
    /// over the control channel).
    pub(super) fn exit(&mut self) {
        if let Some(key_id) = self
            .keys
            .iter()
            .rfind(|state| state.keyed)
            .map(|state| state.key_id)
        {
            self.write_plaintext(key_id, b"EXIT\0");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::config;
    use super::*;

    /// A control channel whose session came up on keys made at `keyed`,
    /// with nothing left to send: the handshake is not what is tested.
    fn up(directives: &str, keyed: Instant) -> Control {
        let config = config::parse(&config::tests::sample(directives)).expect("a client config");
        let tls = tls_config(&config).expect("a TLS configuration");
        let mut control = Control::new(&config, tls, None, false, keyed);
        control.keys[0].reliable = Reliable::new(config.tls_timeout);
        control.keys[0].keyed = true;
        control.cipher = Some(DataCipher::Aes256Gcm);
        control.peer_session = Some([1; 8]);
        control.up = true;
        control.keyed_at = Some(keyed);
        control
    }

    fn renegotiating(control: &Control) -> bool {
        control.keys.iter().any(|state| !state.keyed)
    }

    fn tls_pair() -> (ClientConnection, rustls::ServerConnection) {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "test-ca");
        let ca = ca_params.self_signed(&ca_key).unwrap();

        let leaf = |cn: &str, eku: rcgen::ExtendedKeyUsagePurpose| {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, cn);
            params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![eku];
            (params.signed_by(&key, &ca, &ca_key).unwrap(), key)
        };
        let (server_cert, server_key) = leaf("srv", rcgen::ExtendedKeyUsagePurpose::ServerAuth);
        let (client_cert, client_key) = leaf("cli", rcgen::ExtendedKeyUsagePurpose::ClientAuth);

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let client_verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            provider.clone(),
        )
        .build()
        .unwrap();
        let server_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_client_cert_verifier(client_verifier)
                .with_single_cert(
                    vec![server_cert.der().clone()],
                    rustls_pki_types::PrivateKeyDer::try_from(server_key.serialize_der()).unwrap(),
                )
                .unwrap(),
        );
        let verifier = super::super::verify::ServerVerifier::new(
            std::slice::from_ref(ca.der()),
            None,
            true,
            provider.clone(),
        )
        .unwrap();
        let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_client_auth_cert(
                vec![client_cert.der().clone()],
                rustls_pki_types::PrivateKeyDer::try_from(client_key.serialize_der()).unwrap(),
            )
            .unwrap();
        client_cfg.enable_sni = false;
        let mut client = ClientConnection::new(
            Arc::new(client_cfg),
            ServerName::try_from("openvpn").unwrap(),
        )
        .unwrap();
        let mut server = rustls::ServerConnection::new(server_cfg).unwrap();
        loop {
            let mut progressed = false;
            if client.wants_write() {
                let mut buf = Vec::new();
                client.write_tls(&mut buf).unwrap();
                let mut slice = &buf[..];
                server.read_tls(&mut slice).unwrap();
                server.process_new_packets().unwrap();
                progressed = true;
            }
            if server.wants_write() {
                let mut buf = Vec::new();
                server.write_tls(&mut buf).unwrap();
                let mut slice = &buf[..];
                client.read_tls(&mut slice).unwrap();
                client.process_new_packets().unwrap();
                progressed = true;
            }
            if !progressed {
                break;
            }
        }
        (client, server)
    }

    fn valid_server_exchange() -> Vec<u8> {
        let mut exchange = vec![0, 0, 0, 0, 2];
        exchange.extend_from_slice(&[7_u8; 64]);
        exchange.extend_from_slice(&(16_u16).to_be_bytes());
        exchange.extend_from_slice(b"V4,dev-type tun\0");
        exchange.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        exchange
    }

    /// The renegotiation starts `reneg-sec` after the keys were made. While
    /// it runs, what the channel waits for is the new key state's own
    /// retransmission and deadline, not the time that started it, which has
    /// passed: a deadline in the past would have the session's task spin
    /// until the server had answered.
    #[test]
    fn a_renegotiation_under_way_does_not_ask_to_be_started_again() {
        let keyed = Instant::now();
        let mut control = up("reneg-sec 100\n", keyed);
        let due = keyed + Duration::from_secs(100);
        assert_eq!(control.next_deadline(), Some(due));
        assert!(control.transmit(due - Duration::from_secs(1)).is_empty());
        assert!(!renegotiating(&control));

        let reset = control.transmit(due);
        assert_eq!(reset.len(), 1, "the soft reset goes out");
        assert!(renegotiating(&control));
        let next = control.next_deadline().expect("the reset's retransmission");
        assert!(
            next > due,
            "{:?} after it started",
            next.duration_since(keyed)
        );
        assert!(control.transmit(due).is_empty());
        assert_eq!(control.keys.len(), 2, "one renegotiation at a time");
    }

    /// `reneg-sec 0` switches this side's renegotiation off (OpenVPN manual,
    /// `--reneg-sec`): the keys stay until the server renegotiates.
    #[test]
    fn reneg_sec_zero_never_renegotiates() {
        let keyed = Instant::now();
        let mut control = up("reneg-sec 0\n", keyed);
        assert_eq!(control.next_deadline(), None);
        for hours in [0, 1, 48] {
            let now = keyed + Duration::from_secs(hours * 3600);
            assert!(control.transmit(now).is_empty(), "after {hours} hours");
            assert!(!renegotiating(&control), "after {hours} hours");
        }
    }

    #[test]
    fn deliver_ends_session_instead_of_spinning_when_read_tls_returns_zero() {
        let now = Instant::now();
        let mut control = up("", now);
        let name = ServerName::try_from("openvpn").expect("a DNS name");
        control.keys[0].tls =
            Some(ClientConnection::new(control.tls_config.clone(), name).unwrap());
        // Unencrypted TLS 1.2 close_notify alert followed by a trailing byte:
        // rustls consumes the alert, marks EOF, and returns Ok(0) on the next
        // read_tls call without advancing the slice.
        let close_notify_and_extra = [0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00, 0x00];
        control.deliver(0, P_CONTROL_V1, &close_notify_and_extra, now);
        assert!(matches!(control.event(), Some(Event::Ended(_))));
    }

    #[test]
    fn make_keys_shrinking_earlier_unkeyed_state_never_panics_and_refreshes_auth_token() {
        let now = Instant::now();
        let mut control = up("", now);
        control.credentials = Some(Credentials {
            username: "alice".into(),
            password: "initial-password".into(),
        });
        // key_id=1 is an earlier unfinished renegotiation; key_id=2 completes
        // its key exchange and carries a trailing PUSH_REPLY,auth-token in the
        // same batch, shrinking `control.keys` mid-`after_tls`.
        control.begin_key_state(now); // key_id = 1 (!keyed)
        control.begin_key_state(now); // key_id = 2 (!keyed)
        assert_eq!(control.keys.len(), 3);

        let (client_tls, mut server_tls) = tls_pair();
        control.key_state_mut(2).unwrap().tls = Some(client_tls);

        let mut payload = valid_server_exchange();
        payload.extend_from_slice(b"PUSH_REPLY,auth-token rolling-token-42\0");
        server_tls.writer().write_all(&payload).unwrap();
        let mut tls_wire = Vec::new();
        server_tls.write_tls(&mut tls_wire).unwrap();

        control.deliver(2, P_CONTROL_V1, &tls_wire, now);
        assert!(!control.ended, "session stays alive without OOB panic");
        assert!(matches!(control.event(), Some(Event::Rekeyed(keys)) if keys.key_id() == 2));
        assert_eq!(
            control.keys.iter().map(|s| s.key_id).collect::<Vec<_>>(),
            vec![0, 2],
            "earlier unkeyed key_id=1 retired safely"
        );
        assert_eq!(control.auth_token.as_deref(), Some("rolling-token-42"));
    }

    #[test]
    fn server_soft_reset_retires_earlier_unfinished_renegotiation_and_ready_loop_stops_on_end() {
        let now = Instant::now();
        let mut control = up("", now);
        control.wrap = Wrap::None;
        let peer = [1; 8];
        control.peer_session = Some(peer);

        // Client starts key_id=1 with an early deadline, then server initiates key_id=2.
        control.begin_key_state(now);
        assert_eq!(control.next_key_id, 2);
        let reset = Wrap::None.seal(
            P_CONTROL_SOFT_RESET_V1,
            2,
            &peer,
            &ControlPlain {
                acks: Vec::new(),
                acked_session: None,
                message_id: Some(0),
                payload: Vec::new(),
            },
        );
        assert!(control.receive(&reset, now + Duration::from_secs(10)));
        assert_eq!(
            control.keys.iter().map(|s| s.key_id).collect::<Vec<_>>(),
            vec![0, 2],
            "stalled key_id=1 was cleaned up on new server soft reset"
        );
        // Past key_id=1's original hand_window (60s), key_id=2 (deadline 70s) is still valid.
        let _ = control.transmit(now + Duration::from_secs(65));
        assert!(!control.ended);

        // Out-of-order batch where message 1 ends the session before message 2 runs.
        let (client_tls, mut server_tls) = tls_pair();
        let state = control.key_state_mut(2).unwrap();
        state.tls = Some(client_tls);
        state.sent_exchange = true;
        state.got_exchange = true;

        server_tls
            .writer()
            .write_all(b"HALT,maintenance\0")
            .unwrap();
        let mut record_one = Vec::new();
        server_tls.write_tls(&mut record_one).unwrap();

        let pkt2 = Wrap::None.seal(
            P_CONTROL_V1,
            2,
            &peer,
            &ControlPlain {
                acks: Vec::new(),
                acked_session: None,
                message_id: Some(2),
                payload: vec![0xff, 0xff],
            },
        );
        let pkt1 = Wrap::None.seal(
            P_CONTROL_V1,
            2,
            &peer,
            &ControlPlain {
                acks: Vec::new(),
                acked_session: None,
                message_id: Some(1),
                payload: record_one,
            },
        );
        assert!(control.receive(&pkt2, now));
        assert!(!control.ended);
        assert!(control.receive(&pkt1, now));
        assert!(matches!(
            control.event(),
            Some(Event::Ended(Ending::Halt(reason))) if reason == "maintenance"
        ));
        assert!(control.event().is_none());
    }

    #[test]
    fn plaintext_caps_and_incremental_scan_cursor_bound_control_buffers() {
        let now = Instant::now();
        let mut exchange_overflow = up("", now);
        exchange_overflow.begin_key_state(now);
        {
            let state = exchange_overflow.key_state_mut(1).unwrap();
            // Valid key-method-2 prefix claiming two 32 KiB strings (> 64 KiB total).
            state.plaintext.extend_from_slice(&[0, 0, 0, 0, 2]);
            state.plaintext.extend_from_slice(&[0_u8; 64]);
            state.plaintext.extend_from_slice(&u16::MAX.to_be_bytes());
            state.plaintext.resize(MAX_EXCHANGE_PLAINTEXT + 1, b'x');
        }
        exchange_overflow.consume_plaintext(1, now);
        assert!(matches!(
            exchange_overflow.event(),
            Some(Event::Ended(Ending::Failed(reason))) if reason.contains("64 KiB")
        ));

        let mut msg_control = up("", now);
        msg_control.keys[0].got_exchange = true;
        for _ in 0..8 {
            msg_control.keys[0]
                .plaintext
                .extend_from_slice(&[b'a'; 1024]);
            msg_control.consume_plaintext(0, now);
            assert_eq!(
                msg_control.keys[0].scanned,
                msg_control.keys[0].plaintext.len()
            );
            assert!(!msg_control.ended);
        }
        msg_control.keys[0]
            .plaintext
            .extend_from_slice(b",AUTH_PENDING,timeout 999999999999999999999\0");
        msg_control.consume_plaintext(0, now);
        assert_eq!(msg_control.keys[0].plaintext.len(), 0);
        assert_eq!(msg_control.keys[0].scanned, 0);
        assert!(!msg_control.ended);

        // Exceeding 16 KiB without a NUL terminator fails immediately.
        msg_control.keys[0]
            .plaintext
            .resize(MAX_CONTROL_MESSAGE + 1, b'z');
        msg_control.consume_plaintext(0, now);
        assert!(matches!(
            msg_control.event(),
            Some(Event::Ended(Ending::Failed(reason))) if reason.contains("16 KiB")
        ));
    }

    #[test]
    fn wrap_none_locks_peer_session_only_with_matching_acked_session_and_configure_requires_ip() {
        let now = Instant::now();
        let raw = config::tests::sample("");
        // Strip <tls-crypt> so Wrap::None is active.
        let stripped = raw.split("<tls-crypt>").next().unwrap();
        let cfg = config::parse(stripped).unwrap();
        let tls = tls_config(&cfg).unwrap();
        let mut control = Control::new(&cfg, tls, None, false, now);

        let spoofed = Wrap::None.seal(
            P_CONTROL_HARD_RESET_SERVER_V2,
            0,
            &[9; 8],
            &ControlPlain {
                acks: Vec::new(),
                acked_session: None,
                message_id: Some(0),
                payload: Vec::new(),
            },
        );
        assert!(!control.receive(&spoofed, now));
        assert_eq!(control.peer_session, None);

        let wrong_ack = Wrap::None.seal(
            P_CONTROL_HARD_RESET_SERVER_V2,
            0,
            &[9; 8],
            &ControlPlain {
                acks: vec![0],
                acked_session: Some([0xaa; 8]),
                message_id: Some(0),
                payload: Vec::new(),
            },
        );
        assert!(!control.receive(&wrong_ack, now));
        assert_eq!(control.peer_session, None);

        let real_server = [7; 8];
        let valid_reset = Wrap::None.seal(
            P_CONTROL_HARD_RESET_SERVER_V2,
            0,
            &real_server,
            &ControlPlain {
                acks: vec![0],
                acked_session: Some(control.session),
                message_id: Some(0),
                payload: Vec::new(),
            },
        );
        assert!(control.receive(&valid_reset, now));
        assert_eq!(control.peer_session, Some(real_server));

        // Missing tunnel IP in PUSH_REPLY must fail `configure`.
        let mut no_ip = up("", now);
        no_ip.up = false;
        let mut pushed = Pushed::default();
        pushed.cipher = Some("AES-256-GCM".into());
        pushed.tls_ekm = true;
        no_ip.configure(pushed, now);
        assert!(matches!(
            no_ip.event(),
            Some(Event::Ended(Ending::Failed(reason))) if reason.contains("IPv4 or IPv6")
        ));
    }

    /// A server that pushes compression framing would send every packet
    /// behind a byte this client does not take off, and drop every packet
    /// that came without one: the session would come up and carry nothing.
    #[test]
    fn a_pushed_compression_framing_ends_the_session_with_its_reason() {
        let now = Instant::now();
        let mut framed = up("", now);
        framed.up = false;
        let mut pushed = Pushed::default();
        for option in [
            "ifconfig 10.8.0.2 255.255.255.0",
            "cipher AES-256-GCM",
            "protocol-flags tls-ekm",
            "comp-lzo no",
        ] {
            pushed.apply(option);
        }
        framed.configure(pushed, now);
        assert!(matches!(
            framed.event(),
            Some(Event::Ended(Ending::Failed(reason))) if reason.contains("comp-lzo no")
        ));
        assert!(!framed.up);
    }
}
