//! Server-side TLS 1.3 REALITY acceptor with bounded replay filtering and
//! transparent TCP camouflage fallback to `dest`.
//!
//! Wire behavior (aligned with XTLS/REALITY `handshake_server_tls13.go`):
//! - Inspects the client's opening bytes immediately as they arrive: any non-TLS
//!   first byte (`!= 0x16`), invalid TLS major/minor record version, non-ClientHello
//!   handshake type, or slow initial flight (`3s` deadline) triggers immediate
//!   transparent fallback to `dest` without waiting out the 10s auth budget.
//! - Validates a TLS 1.3 `ClientHello`, SNI against `server_names`, cipher
//!   suite (`0x1301`/`0x1302`/`0x1303`), `X25519` (+ optional `X25519MLKEM768`)
//!   key share, `HKDF-SHA256("REALITY")` + `AES-256-GCM` opening of the 32-byte
//!   `session_id` (with zeroed-`session_id` `ClientHello` as AAD), `short_ids`,
//!   optional clock-skew window (`max_time_diff_secs`), and a bounded
//!   `session_id` replay filter.
//! - On authentic credentials: completes the TLS 1.3 handshake (using hybrid PQ
//!   `X25519MLKEM768` when offered, else `X25519`), signs a throwaway Ed25519
//!   certificate with `HMAC-SHA512(auth_key, ed25519_pub)` plus valid Ed25519
//!   `CertificateVerify` and `Finished` padded with random-length RFC 8446 §5.4
//!   zero bytes (`1200..2200` B), writes that flight behind `ServerHello` and
//!   `ChangeCipherSpec` in one write, verifies `ClientFinished`, and yields a
//!   spliceable [`RealityTlsStream`].
//! - On ANY non-`ClientHello`, bad SNI, bad key/short-id, clock skew, or replay:
//!   increments `auth_failures` and yields a [`CamouflageRelay`] bounded by a
//!   bidirectional activity-based idle timeout (`60s`) and FIFO graceful
//!   eviction when the server's camouflage pool is full.

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, PrivateKey as AgreementPrivateKey, UnparsedPublicKey};
use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest;
use aws_lc_rs::hmac;
use aws_lc_rs::kem;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use bytes::{Bytes, BytesMut};
use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio::time::{timeout, timeout_at, Instant};
use tokio_util::sync::CancellationToken;

use super::reality::{
    derive_application_secrets, derive_handshake_secrets, hex_nibble, hkdf_expand_label,
    hkdf_extract_and_expand_sha256, push_ext_header, push_plaintext_record, read_encrypted_hs_msg,
    read_wire_chunk, verify_finished, CipherSuite, RealityError, RealityTlsStream, RecordCipher,
    Transcript, CLIENT_CCS_RECORD, CONTENT_HANDSHAKE, EXT_ALPN, EXT_KEY_SHARE, EXT_SERVER_NAME,
    EXT_SUPPORTED_VERSIONS, GROUP_X25519, GROUP_X25519_MLKEM768, HS_CERTIFICATE,
    HS_CERTIFICATE_VERIFY, HS_CLIENT_HELLO, HS_ENCRYPTED_EXTENSIONS, HS_FINISHED, HS_SERVER_HELLO,
    MAX_CIPHERTEXT_RECORD, ML_KEM_768_CT_LEN, ML_KEM_768_EK_LEN, OID_ED25519, RAW_READ_CHUNK,
    SIG_ED25519,
};
use crate::inbound::listener::RealityServerConfig;
use crate::target::{parse_connect_authority, ConnectTarget};

#[cfg(test)]
const REPLAY_CACHE_CAPACITY: usize = 8192;
/// Short deadline for receiving a complete `ClientHello` before falling back to
/// `dest` so slow-loris / banner-waiting probes behave identically to `dest`.
const CLIENT_HELLO_READ_TIMEOUT: Duration = Duration::from_secs(3);
const CAMOUFLAGE_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Bidirectional inactivity timeout for camouflage relays: active browsing stays
/// connected past 60s, while idle connections close after 60s of silence.
const CAMOUFLAGE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_CAMOUFLAGE_CAPACITY: usize = 64;
const CAMOUFLAGE_EVICT_WAIT: Duration = Duration::from_millis(50);

/// RFC 8446 §5.4 trailing zero-padding range appended to the encrypted server
/// certificate flight to mask the compact Ed25519 certificate length.
const SERVER_CERT_PADDING_MIN: usize = 1200;
const SERVER_CERT_PADDING_MAX: usize = 2200;

struct ReplayCache {
    capacity: usize,
    set: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
}

impl ReplayCache {
    fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        let initial = capacity.min(256);
        Self {
            capacity,
            set: HashSet::with_capacity(initial),
            order: VecDeque::with_capacity(initial),
        }
    }

    /// Inserts `token`, returning `true` when fresh and `false` if replayed.
    fn check_and_insert(&mut self, token: [u8; 32]) -> bool {
        if !self.set.insert(token) {
            return false;
        }
        if self.order.len() >= self.capacity {
            if let Some(evicted) = self.order.pop_front() {
                self.set.remove(&evicted);
            }
        }
        self.order.push_back(token);
        true
    }
}

/// Bounded FIFO ring of active camouflage fallback relays. When full, admitting
/// a new fallback connection signals the oldest resident relay to shut down
/// gracefully so slow-drip probes cannot pin all camouflage slots.
struct CamouflagePool {
    cap: usize,
    entries: Mutex<VecDeque<CamouflageEntry>>,
    next_id: AtomicU64,
}

struct CamouflageEntry {
    id: u64,
    cancel: CancellationToken,
    closed: Arc<Notify>,
}

struct CamouflageSlot {
    pool: Arc<CamouflagePool>,
    id: u64,
    cancel: CancellationToken,
    closed: Arc<Notify>,
}

impl Drop for CamouflageSlot {
    fn drop(&mut self) {
        self.pool.remove(self.id);
        self.closed.notify_one();
    }
}

impl CamouflagePool {
    fn new(cap: usize) -> Arc<Self> {
        Arc::new(Self {
            cap,
            entries: Mutex::new(VecDeque::new()),
            next_id: AtomicU64::new(1),
        })
    }

    fn admit(self: &Arc<Self>) -> (CamouflageSlot, Vec<Arc<Notify>>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let cancel = CancellationToken::new();
        let closed = Arc::new(Notify::new());
        if self.cap == 0 {
            cancel.cancel();
            return (
                CamouflageSlot {
                    pool: Arc::clone(self),
                    id,
                    cancel,
                    closed,
                },
                Vec::new(),
            );
        }

        let mut evicted = Vec::new();
        {
            let mut entries = self.entries.lock().expect("REALITY camouflage pool mutex");
            while entries.len() >= self.cap {
                if let Some(oldest) = entries.pop_front() {
                    oldest.cancel.cancel();
                    evicted.push(oldest.closed);
                }
            }
            entries.push_back(CamouflageEntry {
                id,
                cancel: cancel.clone(),
                closed: Arc::clone(&closed),
            });
        }
        (
            CamouflageSlot {
                pool: Arc::clone(self),
                id,
                cancel,
                closed,
            },
            evicted,
        )
    }

    fn remove(&self, id: u64) {
        let mut entries = self.entries.lock().expect("REALITY camouflage pool mutex");
        if let Some(pos) = entries.iter().position(|entry| entry.id == id) {
            entries.remove(pos);
        }
    }
}

/// Compiled REALITY server state shared across accepted connections.
pub(crate) struct RealityServer {
    dest: ConnectTarget,
    server_names: HashSet<String>,
    private_key: AgreementPrivateKey,
    short_ids: Vec<[u8; 8]>,
    max_time_diff_secs: Option<u64>,
    alpn: Vec<Vec<u8>>,
    replay: Mutex<ReplayCache>,
    auth_failures: Arc<AtomicU64>,
    camouflage_pool: Arc<CamouflagePool>,
    client_hello_timeout: Duration,
    camouflage_idle_timeout: Duration,
}

impl fmt::Debug for RealityServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RealityServer")
            .field("dest", &self.dest.authority())
            .field("server_names", &self.server_names.len())
            .field("short_ids", &self.short_ids.len())
            .finish_non_exhaustive()
    }
}

/// Outcome of [`RealityServer::accept`]: either an authenticated spliceable
/// REALITY TLS 1.3 stream or an unauthenticated connection ready to be relayed
/// transparently to the camouflage `dest`.
pub(crate) enum RealityAcceptOutcome {
    Authenticated(RealityTlsStream<TcpStream>),
    Camouflage(CamouflageRelay),
}

/// Transparent TCP fallback relay to `dest` replaying the client's exact
/// opening bytes under an activity-based idle timeout and FIFO eviction slot.
pub(crate) struct CamouflageRelay {
    client: TcpStream,
    initial: Bytes,
    dest: ConnectTarget,
    idle_timeout: Duration,
    slot: CamouflageSlot,
}

impl CamouflageRelay {
    pub(crate) async fn run(self, egress: &crate::egress::EgressRuntime) {
        let Self {
            mut client,
            initial,
            dest,
            idle_timeout,
            slot,
        } = self;
        if slot.cancel.is_cancelled() {
            let _ = client.shutdown().await;
            return;
        }
        let connect_res = tokio::select! {
            biased;
            () = slot.cancel.cancelled() => {
                let _ = client.shutdown().await;
                return;
            }
            res = timeout(CAMOUFLAGE_CONNECT_TIMEOUT, egress.connect_target_tcp(&dest)) => res,
        };
        let Ok(Ok(mut upstream)) = connect_res else {
            let _ = client.shutdown().await;
            return;
        };
        if !initial.is_empty() {
            let sent = tokio::select! {
                biased;
                () = slot.cancel.cancelled() => Err(()),
                res = timeout(idle_timeout, async {
                    upstream.write_all(&initial).await?;
                    upstream.flush().await
                }) => res.map_err(|_| ()).and_then(|r| r.map_err(|_| ())),
            };
            if sent.is_err() {
                let _ = client.shutdown().await;
                let _ = upstream.shutdown().await;
                return;
            }
        }
        copy_bidirectional_idle(&mut client, &mut upstream, idle_timeout, &slot.cancel).await;
    }
}

#[derive(Default)]
struct HalfCopy {
    buf: Option<crate::buffer_pool::PooledBuffer>,
    pos: usize,
    cap: usize,
    need_flush: bool,
    read_done: bool,
    shutdown_done: bool,
}

impl HalfCopy {
    fn poll_copy<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        writer: &mut W,
        progressed: &mut bool,
    ) -> Poll<io::Result<()>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        loop {
            if self.shutdown_done {
                return Poll::Ready(Ok(()));
            }
            while self.pos < self.cap {
                let slice = &self.buf.as_ref().expect("active slice")[self.pos..self.cap];
                match Pin::new(&mut *writer).poll_write(cx, slice) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "camouflage relay write zero",
                        )));
                    }
                    Poll::Ready(Ok(written)) => {
                        *progressed = true;
                        self.need_flush = true;
                        self.pos += written;
                    }
                }
            }
            if self.buf.is_some() {
                self.pos = 0;
                self.cap = 0;
                self.buf = None;
            }
            if self.need_flush {
                match Pin::new(&mut *writer).poll_flush(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(())) => {
                        self.need_flush = false;
                    }
                }
            }
            if self.read_done {
                match Pin::new(&mut *writer).poll_shutdown(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(())) => {
                        self.shutdown_done = true;
                        return Poll::Ready(Ok(()));
                    }
                }
            }

            let mut pooled = crate::buffer_pool::acquire_io_read_buffer();
            let mut rb = ReadBuf::new(&mut pooled);
            match Pin::new(&mut *reader).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled().len();
                    if filled == 0 {
                        self.read_done = true;
                    } else {
                        *progressed = true;
                        self.pos = 0;
                        self.cap = filled;
                        self.buf = Some(pooled);
                    }
                }
            }
        }
    }
}

async fn copy_bidirectional_idle(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    idle_timeout: Duration,
    cancel: &CancellationToken,
) {
    let mut c2u = HalfCopy::default();
    let mut u2c = HalfCopy::default();
    let idle_sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle_sleep);
    let cancelled = cancel.cancelled();
    tokio::pin!(cancelled);

    let graceful_abort = std::future::poll_fn(|cx| {
        if cancelled.as_mut().poll(cx).is_ready() {
            return Poll::Ready(true);
        }
        let mut progressed = false;
        let c2u_state = c2u.poll_copy(cx, client, upstream, &mut progressed);
        let u2c_state = u2c.poll_copy(cx, upstream, client, &mut progressed);
        if matches!(c2u_state, Poll::Ready(Err(_))) || matches!(u2c_state, Poll::Ready(Err(_))) {
            return Poll::Ready(false);
        }
        if matches!(
            (c2u_state, u2c_state),
            (Poll::Ready(Ok(())), Poll::Ready(Ok(())))
        ) {
            return Poll::Ready(false);
        }
        if progressed {
            idle_sleep.as_mut().reset(Instant::now() + idle_timeout);
        }
        if idle_sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(true);
        }
        Poll::Pending
    })
    .await;

    if graceful_abort {
        let _ = client.shutdown().await;
        let _ = upstream.shutdown().await;
    }
}

/// Checks whether the partial or complete opening wire prefix `buf` can still
/// be a valid TLS 1.3 `ClientHello` record (`0x16 0x03 0x01..=0x04 <len> 0x01`).
fn has_valid_tls_client_hello_prefix(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    if buf[0] != CONTENT_HANDSHAKE {
        return false;
    }
    if buf.len() >= 2 && buf[1] != 0x03 {
        return false;
    }
    if buf.len() >= 3 && !(0x01..=0x04).contains(&buf[2]) {
        return false;
    }
    if buf.len() >= 5 {
        let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
        if rec_len == 0 || rec_len > MAX_CIPHERTEXT_RECORD {
            return false;
        }
    }
    if buf.len() >= 6 && buf[5] != HS_CLIENT_HELLO {
        return false;
    }
    true
}

fn random_cert_flight_padding() -> usize {
    const SPAN: u16 = (SERVER_CERT_PADDING_MAX - SERVER_CERT_PADDING_MIN) as u16;
    const LIMIT: u16 = u16::MAX - (u16::MAX % SPAN);
    let mut rng = rand::rng();
    let mut bytes = [0_u8; 2];
    loop {
        rng.fill_bytes(&mut bytes);
        let candidate = u16::from_le_bytes(bytes);
        if candidate < LIMIT {
            return SERVER_CERT_PADDING_MIN + (candidate % SPAN) as usize;
        }
    }
}

impl RealityServer {
    #[cfg(test)]
    pub(crate) fn new(config: &RealityServerConfig, alpn: Vec<Vec<u8>>) -> Result<Self, String> {
        Self::new_with_counter(config, alpn, Arc::new(AtomicU64::new(0)))
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn new_with_counter(
        config: &RealityServerConfig,
        alpn: Vec<Vec<u8>>,
        auth_failures: Arc<AtomicU64>,
    ) -> Result<Self, String> {
        Self::new_with_counter_and_replay(config, alpn, auth_failures, 8192)
    }

    pub(crate) fn new_with_counter_and_replay(
        config: &RealityServerConfig,
        alpn: Vec<Vec<u8>>,
        auth_failures: Arc<AtomicU64>,
        replay_capacity: usize,
    ) -> Result<Self, String> {
        super::warm_crypto_rng();
        let dest = parse_connect_authority(config.dest.trim())
            .map_err(|error| format!("invalid REALITY dest '{}': {error}", config.dest))?;

        let mut server_names = HashSet::new();
        for raw_name in &config.server_names {
            let trimmed = raw_name.trim().to_ascii_lowercase();
            if trimmed.is_empty()
                || trimmed
                    .chars()
                    .any(|ch| ch.is_control() || ch.is_whitespace())
            {
                return Err(format!("invalid REALITY server_name {raw_name:?}"));
            }
            server_names.insert(trimmed);
        }
        if server_names.is_empty() {
            return Err("REALITY server requires at least one entry in `server_names`".into());
        }

        let key_bytes = decode_reality_private_key(&config.private_key)?;
        let private_key = AgreementPrivateKey::from_private_key(&agreement::X25519, &key_bytes)
            .map_err(|_| "invalid REALITY X25519 private_key".to_string())?;

        let mut short_ids = Vec::new();
        if config.short_ids.is_empty() {
            short_ids.push([0_u8; 8]);
        } else {
            for raw_sid in &config.short_ids {
                short_ids.push(parse_short_id_hex(raw_sid)?);
            }
        }

        let max_time_diff_secs = config.max_time_diff_secs.filter(|&secs| secs > 0);

        Ok(Self {
            dest,
            server_names,
            private_key,
            short_ids,
            max_time_diff_secs,
            alpn,
            replay: Mutex::new(ReplayCache::new(replay_capacity)),
            auth_failures,
            camouflage_pool: CamouflagePool::new(DEFAULT_CAMOUFLAGE_CAPACITY),
            client_hello_timeout: CLIENT_HELLO_READ_TIMEOUT,
            camouflage_idle_timeout: CAMOUFLAGE_IDLE_TIMEOUT,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_camouflage_capacity(mut self, capacity: usize) -> Self {
        self.camouflage_pool = CamouflagePool::new(capacity);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_timeouts(
        mut self,
        client_hello_timeout: Duration,
        camouflage_idle_timeout: Duration,
    ) -> Self {
        self.client_hello_timeout = client_hello_timeout;
        self.camouflage_idle_timeout = camouflage_idle_timeout;
        self
    }

    #[cfg(test)]
    pub(crate) fn auth_failures(&self) -> u64 {
        self.auth_failures.load(Ordering::Relaxed)
    }

    /// Inspects the client's first flight and either completes the authenticated
    /// REALITY TLS 1.3 handshake or prepares a transparent camouflage relay to
    /// `dest`.
    pub(crate) async fn accept(
        &self,
        mut client: TcpStream,
    ) -> Result<RealityAcceptOutcome, String> {
        let mut raw_in = BytesMut::with_capacity(RAW_READ_CHUNK);
        let ch_deadline = Instant::now() + self.client_hello_timeout;

        while raw_in.len() < 5 {
            match timeout_at(
                ch_deadline,
                read_wire_chunk(&mut client, &mut raw_in, RAW_READ_CHUNK),
            )
            .await
            {
                Err(_) => return Ok(self.fallback(client, raw_in.freeze()).await),
                Ok(Err(error)) => return Err(format!("REALITY initial read failed: {error}")),
                Ok(Ok(0)) => {
                    if raw_in.is_empty() {
                        return Err("connection closed before REALITY ClientHello".into());
                    }
                    return Ok(self.fallback(client, raw_in.freeze()).await);
                }
                Ok(Ok(_)) => {
                    if !has_valid_tls_client_hello_prefix(&raw_in) {
                        return Ok(self.fallback(client, raw_in.freeze()).await);
                    }
                }
            }
        }

        if !has_valid_tls_client_hello_prefix(&raw_in) {
            return Ok(self.fallback(client, raw_in.freeze()).await);
        }
        let rec_len = u16::from_be_bytes([raw_in[3], raw_in[4]]) as usize;

        while raw_in.len() < 5 + rec_len {
            match timeout_at(
                ch_deadline,
                read_wire_chunk(&mut client, &mut raw_in, RAW_READ_CHUNK),
            )
            .await
            {
                Err(_) | Ok(Ok(0)) => return Ok(self.fallback(client, raw_in.freeze()).await),
                Ok(Err(error)) => return Err(format!("REALITY ClientHello read failed: {error}")),
                Ok(Ok(_)) => {
                    if !has_valid_tls_client_hello_prefix(&raw_in) {
                        return Ok(self.fallback(client, raw_in.freeze()).await);
                    }
                }
            }
        }

        // Preserve the exact first wire record in case authentication fails and
        // we replay to `dest`, then split the ClientHello record off `raw_in`.
        let first_record_wire = raw_in[..5 + rec_len].to_vec();
        let ch = raw_in.split_to(5 + rec_len).split_off(5);

        let Some(parsed) = self.authenticate_client_hello(&ch) else {
            let mut initial = BytesMut::with_capacity(first_record_wire.len() + raw_in.len());
            initial.extend_from_slice(&first_record_wire);
            initial.extend_from_slice(&raw_in);
            return Ok(self.fallback(client, initial.freeze()).await);
        };

        let stream = complete_server_handshake(
            client,
            raw_in,
            ServerHandshakeParams {
                client_hello: &ch,
                session_id: parsed.session_id,
                suite: parsed.suite,
                negotiated_alpn: parsed.negotiated_alpn,
                reality_auth_key: Some(parsed.auth_key),
                pq_share: parsed.pq_share,
                client_x25519_pub: parsed.client_x25519_pub,
                cert_flight_padding: random_cert_flight_padding(),
            },
        )
        .await
        .map_err(|error| error.to_string())?;

        Ok(RealityAcceptOutcome::Authenticated(stream))
    }

    async fn fallback(&self, client: TcpStream, initial: Bytes) -> RealityAcceptOutcome {
        self.auth_failures.fetch_add(1, Ordering::Relaxed);
        let (slot, evicted) = self.camouflage_pool.admit();
        if !evicted.is_empty() {
            for closed in evicted {
                let _ = timeout(CAMOUFLAGE_EVICT_WAIT, closed.notified()).await;
            }
            tokio::task::yield_now().await;
        }
        RealityAcceptOutcome::Camouflage(CamouflageRelay {
            client,
            initial,
            dest: self.dest.clone(),
            idle_timeout: self.camouflage_idle_timeout,
            slot,
        })
    }

    fn authenticate_client_hello(&self, ch: &[u8]) -> Option<AuthenticatedClientHello> {
        if ch.len() < 4 + 2 + 32 + 1 + 32 + 2 + 2 + 2 || ch[0] != HS_CLIENT_HELLO {
            return None;
        }
        let body_len = ((ch[1] as usize) << 16) | ((ch[2] as usize) << 8) | (ch[3] as usize);
        if 4 + body_len != ch.len() || ch[4] != 0x03 || ch[5] != 0x03 {
            return None;
        }
        let client_random: [u8; 32] = ch[6..38].try_into().ok()?;
        if ch[38] != 32 {
            return None;
        }
        let session_id: [u8; 32] = ch[39..71].try_into().ok()?;

        let mut pos = 71;
        if pos + 2 > ch.len() {
            return None;
        }
        let cs_len = u16::from_be_bytes([ch[pos], ch[pos + 1]]) as usize;
        pos += 2;
        if cs_len == 0 || cs_len % 2 != 0 || pos + cs_len + 1 > ch.len() {
            return None;
        }
        let cs_bytes = &ch[pos..pos + cs_len];
        let mut chosen_suite: Option<CipherSuite> = None;
        for pair in cs_bytes.chunks_exact(2) {
            let id = u16::from_be_bytes([pair[0], pair[1]]);
            if let Ok(suite) = CipherSuite::from_id(id) {
                chosen_suite = Some(suite);
                break;
            }
        }
        let suite = chosen_suite?;
        pos += cs_len;

        let comp_len = ch[pos] as usize;
        pos += 1;
        if comp_len == 0 || pos + comp_len + 2 > ch.len() {
            return None;
        }
        pos += comp_len;

        let exts_len = u16::from_be_bytes([ch[pos], ch[pos + 1]]) as usize;
        pos += 2;
        if pos + exts_len != ch.len() {
            return None;
        }

        let mut exts = &ch[pos..];
        let mut sni: Option<String> = None;
        let mut tls13_supported = false;
        let mut client_alpns: Vec<Vec<u8>> = Vec::new();
        let mut pq_share: Option<(Box<[u8; ML_KEM_768_EK_LEN]>, [u8; 32])> = None;
        let mut x25519_share: Option<[u8; 32]> = None;

        while !exts.is_empty() {
            if exts.len() < 4 {
                return None;
            }
            let ext_type = u16::from_be_bytes([exts[0], exts[1]]);
            let ext_len = u16::from_be_bytes([exts[2], exts[3]]) as usize;
            if exts.len() < 4 + ext_len {
                return None;
            }
            let data = &exts[4..4 + ext_len];
            exts = &exts[4 + ext_len..];

            match ext_type {
                EXT_SERVER_NAME => {
                    sni = Some(parse_sni_extension(data)?);
                }
                EXT_SUPPORTED_VERSIONS => {
                    if data.is_empty() {
                        return None;
                    }
                    let list_len = data[0] as usize;
                    if 1 + list_len != data.len() || list_len % 2 != 0 {
                        return None;
                    }
                    tls13_supported = data[1..].chunks_exact(2).any(|v| v == [0x03, 0x04]);
                }
                EXT_ALPN => {
                    client_alpns = parse_alpn_extension(data)?;
                }
                EXT_KEY_SHARE => {
                    let (pq, x25519) = parse_key_share_extension(data)?;
                    pq_share = pq;
                    x25519_share = x25519;
                }
                _ => {}
            }
        }

        if !tls13_supported {
            return None;
        }
        let sni = sni?;
        if !self.server_names.contains(&sni.to_ascii_lowercase()) {
            return None;
        }

        let negotiated_alpn = if self.alpn.is_empty() || client_alpns.is_empty() {
            None
        } else {
            let matched = self
                .alpn
                .iter()
                .find(|server_proto| client_alpns.iter().any(|c| c == *server_proto))?
                .clone();
            Some(matched)
        };

        let client_x25519_pub = x25519_share?;

        let shared_auth = agreement::agree(
            &self.private_key,
            UnparsedPublicKey::new(&agreement::X25519, &client_x25519_pub[..]),
            (),
            |secret| Ok(secret.to_vec()),
        )
        .ok()?;
        let auth_key =
            hkdf_extract_and_expand_sha256(&client_random[..20], &shared_auth, b"REALITY").ok()?;

        let mut ch_aad = ch.to_vec();
        ch_aad[39..71].fill(0);
        let mut sid_ct = session_id.to_vec();
        let open_key = LessSafeKey::new(UnboundKey::new(&aead::AES_256_GCM, &auth_key).ok()?);
        let nonce = Nonce::try_assume_unique_for_key(&client_random[20..32]).ok()?;
        let plain = open_key
            .open_in_place(nonce, Aad::from(&ch_aad), &mut sid_ct)
            .ok()?;
        if plain.len() != 16 {
            return None;
        }

        if let Some(max_diff) = self.max_time_diff_secs {
            let client_ts = u64::from(u32::from_be_bytes([plain[4], plain[5], plain[6], plain[7]]));
            let now_ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            if now_ts.abs_diff(client_ts) > max_diff {
                return None;
            }
        }

        let presented_sid: [u8; 8] = plain[8..16].try_into().ok()?;
        let mut sid_matched = false;
        for expected in &self.short_ids {
            if verify_slices_are_equal(expected, &presented_sid).is_ok() {
                sid_matched = true;
            }
        }
        if !sid_matched {
            return None;
        }

        if !self
            .replay
            .lock()
            .expect("REALITY replay mutex")
            .check_and_insert(session_id)
        {
            return None;
        }

        Some(AuthenticatedClientHello {
            session_id,
            suite,
            negotiated_alpn,
            auth_key,
            pq_share,
            client_x25519_pub,
        })
    }
}

struct AuthenticatedClientHello {
    session_id: [u8; 32],
    suite: CipherSuite,
    negotiated_alpn: Option<Vec<u8>>,
    auth_key: [u8; 32],
    pq_share: Option<(Box<[u8; ML_KEM_768_EK_LEN]>, [u8; 32])>,
    client_x25519_pub: [u8; 32],
}

fn decode_reality_private_key(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    let decoded = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| STANDARD.decode(trimmed))
        .map_err(|error| format!("invalid REALITY private_key base64: {error}"))?;
    decoded.try_into().map_err(|bytes: Vec<u8>| {
        format!(
            "REALITY private_key must decode to 32 bytes (got {})",
            bytes.len()
        )
    })
}

fn parse_short_id_hex(raw: &str) -> Result<[u8; 8], String> {
    let hex = raw.trim();
    if hex.len() > 16 || hex.len() % 2 != 0 {
        return Err(format!(
            "REALITY short_id must be an even-length hex string of at most 16 chars (got '{hex}')"
        ));
    }
    let mut out = [0_u8; 8];
    for (idx, pair) in hex.as_bytes().chunks_exact(2).enumerate() {
        let hi = hex_nibble(pair[0])
            .ok_or_else(|| format!("REALITY short_id contains non-hex character in '{hex}'"))?;
        let lo = hex_nibble(pair[1])
            .ok_or_else(|| format!("REALITY short_id contains non-hex character in '{hex}'"))?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn parse_sni_extension(data: &[u8]) -> Option<String> {
    if data.len() < 5 {
        return None;
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    if 2 + list_len != data.len() {
        return None;
    }
    let mut entries = &data[2..];
    while !entries.is_empty() {
        if entries.len() < 3 {
            return None;
        }
        let name_type = entries[0];
        let name_len = u16::from_be_bytes([entries[1], entries[2]]) as usize;
        if entries.len() < 3 + name_len {
            return None;
        }
        let name = &entries[3..3 + name_len];
        entries = &entries[3 + name_len..];
        if name_type == 0x00 {
            return std::str::from_utf8(name).ok().map(str::to_owned);
        }
    }
    None
}

fn parse_alpn_extension(data: &[u8]) -> Option<Vec<Vec<u8>>> {
    if data.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    if 2 + list_len != data.len() {
        return None;
    }
    let mut out = Vec::new();
    let mut cursor = &data[2..];
    while !cursor.is_empty() {
        let plen = cursor[0] as usize;
        if plen == 0 || cursor.len() < 1 + plen {
            return None;
        }
        out.push(cursor[1..1 + plen].to_vec());
        cursor = &cursor[1..][plen..];
    }
    Some(out)
}

type PqClientShare = (Box<[u8; ML_KEM_768_EK_LEN]>, [u8; 32]);

fn parse_key_share_extension(data: &[u8]) -> Option<(Option<PqClientShare>, Option<[u8; 32]>)> {
    if data.len() < 2 {
        return None;
    }
    let shares_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    if 2 + shares_len != data.len() {
        return None;
    }
    let mut entries = &data[2..];
    let mut pq_share = None;
    let mut x25519_share = None;
    while !entries.is_empty() {
        if entries.len() < 4 {
            return None;
        }
        let group = u16::from_be_bytes([entries[0], entries[1]]);
        let klen = u16::from_be_bytes([entries[2], entries[3]]) as usize;
        if entries.len() < 4 + klen {
            return None;
        }
        let key = &entries[4..4 + klen];
        entries = &entries[4 + klen..];
        if group == GROUP_X25519_MLKEM768 && klen == ML_KEM_768_EK_LEN + 32 {
            let mut ek = Box::new([0_u8; ML_KEM_768_EK_LEN]);
            ek.copy_from_slice(&key[..ML_KEM_768_EK_LEN]);
            let pq_x: [u8; 32] = key[ML_KEM_768_EK_LEN..].try_into().ok()?;
            pq_share = Some((ek, pq_x));
        } else if group == GROUP_X25519 && klen == 32 {
            x25519_share = Some(key.try_into().ok()?);
        }
    }
    Some((pq_share, x25519_share))
}

struct ServerHandshakeParams<'a> {
    client_hello: &'a [u8],
    session_id: [u8; 32],
    suite: CipherSuite,
    negotiated_alpn: Option<Vec<u8>>,
    /// When `Some(auth_key)`, signs the leaf Ed25519 certificate with
    /// `HMAC-SHA512(auth_key, ed25519_pub)`; when `None` (test-only forged or
    /// unauthenticated TLS 1.3 cert simulation), emits a dummy signature.
    reality_auth_key: Option<[u8; 32]>,
    pq_share: Option<PqClientShare>,
    client_x25519_pub: [u8; 32],
    /// RFC 8446 §5.4 trailing zero-padding bytes appended inside the encrypted
    /// server certificate flight record.
    cert_flight_padding: usize,
}

async fn complete_server_handshake<IO: AsyncRead + AsyncWrite + Unpin>(
    mut io: IO,
    mut raw_in: BytesMut,
    params: ServerHandshakeParams<'_>,
) -> Result<RealityTlsStream<IO>, RealityError> {
    let suite = params.suite;
    let mut transcript = match suite {
        CipherSuite::Aes128GcmSha256 | CipherSuite::ChaCha20Poly1305Sha256 => {
            Transcript::new_from(digest::Context::new(&digest::SHA256), suite)
        }
        CipherSuite::Aes256GcmSha384 => {
            Transcript::new_from(digest::Context::new(&digest::SHA384), suite)
        }
    };
    transcript.update(params.client_hello);

    let server_ephem = AgreementPrivateKey::generate(&agreement::X25519)
        .map_err(|_| RealityError::Handshake("REALITY server X25519 keygen failed".into()))?;
    let server_ephem_pub: [u8; 32] = server_ephem
        .compute_public_key()
        .map_err(|_| RealityError::Handshake("REALITY server X25519 pubkey failed".into()))?
        .as_ref()
        .try_into()
        .map_err(|_| RealityError::Handshake("unexpected X25519 pubkey length".into()))?;
    let mut server_random = [0_u8; 32];
    rand::rng().fill_bytes(&mut server_random);

    let (server_hello, shared_tls) = if let Some((pq_ek, pq_x25519)) = params.pq_share {
        let ek = kem::EncapsulationKey::new(&kem::ML_KEM_768, &pq_ek[..]).map_err(|_| {
            RealityError::Handshake("invalid client ML-KEM-768 encapsulation key".into())
        })?;
        let (ct, mlkem_ss) = ek
            .encapsulate()
            .map_err(|_| RealityError::Handshake("ML-KEM-768 encapsulate failed".into()))?;
        let x25519_ss = agreement::agree(
            &server_ephem,
            UnparsedPublicKey::new(&agreement::X25519, &pq_x25519[..]),
            RealityError::Handshake("server PQ X25519 agreement failed".into()),
            |secret| Ok(secret.to_vec()),
        )?;
        let mut share_bytes = Vec::with_capacity(ML_KEM_768_CT_LEN + 32);
        share_bytes.extend_from_slice(ct.as_ref());
        share_bytes.extend_from_slice(&server_ephem_pub);
        let mut combined = Vec::with_capacity(mlkem_ss.as_ref().len() + x25519_ss.len());
        combined.extend_from_slice(mlkem_ss.as_ref());
        combined.extend_from_slice(&x25519_ss);
        (
            build_server_hello(
                &server_random,
                &params.session_id,
                suite.id(),
                GROUP_X25519_MLKEM768,
                &share_bytes,
            ),
            combined,
        )
    } else {
        let shared_tls = agreement::agree(
            &server_ephem,
            UnparsedPublicKey::new(&agreement::X25519, &params.client_x25519_pub[..]),
            RealityError::Handshake("server X25519 agreement failed".into()),
            |secret| Ok(secret.to_vec()),
        )?;
        (
            build_server_hello(
                &server_random,
                &params.session_id,
                suite.id(),
                GROUP_X25519,
                &server_ephem_pub,
            ),
            shared_tls,
        )
    };
    transcript.update(&server_hello);

    let hash_len = suite.hash_len();
    let (handshake_secret, client_hs_secret, server_hs_secret) =
        derive_handshake_secrets(suite, &shared_tls, &transcript.current_hash())?;

    let mut server_hs_cipher = RecordCipher::from_secret(suite, &server_hs_secret)?;
    let mut client_hs_cipher = RecordCipher::from_secret(suite, &client_hs_secret)?;

    let ee_msg = build_encrypted_extensions(params.negotiated_alpn.as_deref());
    transcript.update(&ee_msg);

    let ed_pair = Ed25519KeyPair::generate()
        .map_err(|_| RealityError::Handshake("REALITY Ed25519 keygen failed".into()))?;
    let ed_pub: [u8; 32] = ed_pair
        .public_key()
        .as_ref()
        .try_into()
        .map_err(|_| RealityError::Handshake("unexpected Ed25519 pubkey length".into()))?;
    let mut cert_sig = [0xee_u8; 64];
    if let Some(auth_key) = &params.reality_auth_key {
        let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA512, auth_key), &ed_pub);
        cert_sig.copy_from_slice(tag.as_ref());
    }
    let cert_der = build_minimal_ed25519_cert_der(&ed_pub, &cert_sig);
    let cert_msg = build_certificate_msg(&cert_der);
    transcript.update(&cert_msg);

    let before_cv = transcript.current_hash();
    let mut cv_content = Vec::with_capacity(64 + 34 + before_cv.len());
    cv_content.extend_from_slice(&[0x20_u8; 64]);
    cv_content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
    cv_content.extend_from_slice(&before_cv);
    let cv_sig = ed_pair.sign(&cv_content);
    let cv_msg = build_certificate_verify_msg(cv_sig.as_ref());
    transcript.update(&cv_msg);

    let before_fin = transcript.current_hash();
    let s_fin_key = hkdf_expand_label(suite, &server_hs_secret, b"finished", &[], hash_len)?;
    let s_fin_mac = hmac::sign(&hmac::Key::new(suite.hmac_alg(), &s_fin_key), &before_fin);
    let mut fin_msg = Vec::with_capacity(4 + hash_len);
    fin_msg.push(HS_FINISHED);
    fin_msg.extend_from_slice(&[0, 0, hash_len as u8]);
    fin_msg.extend_from_slice(s_fin_mac.as_ref());
    transcript.update(&fin_msg);

    let server_fin_hash = transcript.current_hash();
    let (client_app_secret, server_app_secret) =
        derive_application_secrets(suite, &handshake_secret, &server_fin_hash)?;

    let mut hs_flight =
        Vec::with_capacity(ee_msg.len() + cert_msg.len() + cv_msg.len() + fin_msg.len());
    hs_flight.extend_from_slice(&ee_msg);
    hs_flight.extend_from_slice(&cert_msg);
    hs_flight.extend_from_slice(&cv_msg);
    hs_flight.extend_from_slice(&fin_msg);

    // The flight leaves in one write. An accepted socket has Nagle off, so
    // each write is a segment of its own, and a flight that opens with a
    // segment holding the `ServerHello` record alone and a six-byte
    // `ChangeCipherSpec` behind it is told apart from a TLS server's by the
    // sizes of its packets.
    let mut flight = Vec::with_capacity(
        5 + server_hello.len()
            + CLIENT_CCS_RECORD.len()
            + hs_flight.len()
            + params.cert_flight_padding
            + 32,
    );
    push_plaintext_record(&mut flight, CONTENT_HANDSHAKE, 0x0303, &server_hello);
    flight.extend_from_slice(&CLIENT_CCS_RECORD);
    server_hs_cipher.encrypt_record_padded(
        CONTENT_HANDSHAKE,
        &hs_flight,
        params.cert_flight_padding,
        &mut flight,
    )?;
    io.write_all(&flight).await?;
    io.flush().await?;

    let mut hs_buf = BytesMut::new();
    let mut ccs_count = 0_usize;
    let c_fin = read_encrypted_hs_msg(
        &mut io,
        &mut raw_in,
        &mut hs_buf,
        &mut client_hs_cipher,
        HS_FINISHED,
        &mut ccs_count,
    )
    .await?;
    if !hs_buf.is_empty() {
        return Err(RealityError::Handshake(
            "trailing unconsumed handshake bytes after client Finished".into(),
        ));
    }
    verify_finished(suite, &client_hs_secret, &server_fin_hash, &c_fin)?;

    let read_cipher = RecordCipher::from_secret(suite, &client_app_secret)?;
    let write_cipher = RecordCipher::from_secret(suite, &server_app_secret)?;

    Ok(RealityTlsStream::new_server(
        io,
        suite,
        params.negotiated_alpn,
        client_app_secret,
        server_app_secret,
        read_cipher,
        write_cipher,
        raw_in,
    ))
}

fn build_server_hello(
    random: &[u8; 32],
    session_id: &[u8; 32],
    cipher_suite: u16,
    group: u16,
    share_bytes: &[u8],
) -> Vec<u8> {
    let mut exts = Vec::with_capacity(64 + share_bytes.len());
    push_ext_header(&mut exts, EXT_SUPPORTED_VERSIONS, 2);
    exts.extend_from_slice(&[0x03, 0x04]);
    push_ext_header(&mut exts, EXT_KEY_SHARE, 2 + 2 + share_bytes.len());
    exts.extend_from_slice(&group.to_be_bytes());
    exts.extend_from_slice(&(share_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(share_bytes);

    let mut body = Vec::with_capacity(80 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(random);
    body.push(32);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&cipher_suite.to_be_bytes());
    body.push(0x00);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut msg = Vec::with_capacity(4 + body.len());
    msg.push(HS_SERVER_HELLO);
    let len = body.len();
    msg.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
    msg.extend_from_slice(&body);
    msg
}

fn build_encrypted_extensions(alpn: Option<&[u8]>) -> Vec<u8> {
    let mut exts = Vec::new();
    if let Some(proto) = alpn {
        push_ext_header(&mut exts, EXT_ALPN, 2 + 1 + proto.len());
        exts.extend_from_slice(&((1 + proto.len()) as u16).to_be_bytes());
        exts.push(proto.len() as u8);
        exts.extend_from_slice(proto);
    }
    let mut msg = Vec::with_capacity(6 + exts.len());
    msg.push(HS_ENCRYPTED_EXTENSIONS);
    let len = 2 + exts.len();
    msg.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
    msg.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    msg.extend_from_slice(&exts);
    msg
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if value.len() < 0x80 {
        out.push(value.len() as u8);
    } else if value.len() <= 0xff {
        out.push(0x81);
        out.push(value.len() as u8);
    } else {
        out.push(0x82);
        out.push((value.len() >> 8) as u8);
        out.push(value.len() as u8);
    }
    out.extend_from_slice(value);
    out
}

fn build_minimal_ed25519_cert_der(ed25519_pub: &[u8; 32], sig: &[u8; 64]) -> Vec<u8> {
    let oid = der_tlv(0x06, &OID_ED25519);
    let alg_id = der_tlv(0x30, &oid);

    let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02])); // v3
    let serial = der_tlv(0x02, &[0x01]);
    let issuer = der_tlv(0x30, &[]);
    let not_before = der_tlv(0x17, b"700101000000Z");
    let not_after = der_tlv(0x17, b"491231235959Z");
    let mut validity_body = Vec::with_capacity(not_before.len() + not_after.len());
    validity_body.extend_from_slice(&not_before);
    validity_body.extend_from_slice(&not_after);
    let validity = der_tlv(0x30, &validity_body);
    let subject = der_tlv(0x30, &[]);

    let mut pk_bits = vec![0x00];
    pk_bits.extend_from_slice(ed25519_pub);
    let mut spki_body = Vec::new();
    spki_body.extend_from_slice(&alg_id);
    spki_body.extend_from_slice(&der_tlv(0x03, &pk_bits));
    let spki = der_tlv(0x30, &spki_body);

    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&version);
    tbs_body.extend_from_slice(&serial);
    tbs_body.extend_from_slice(&alg_id);
    tbs_body.extend_from_slice(&issuer);
    tbs_body.extend_from_slice(&validity);
    tbs_body.extend_from_slice(&subject);
    tbs_body.extend_from_slice(&spki);
    let tbs = der_tlv(0x30, &tbs_body);

    let mut sig_bits = vec![0x00];
    sig_bits.extend_from_slice(sig);
    let mut cert_body = Vec::new();
    cert_body.extend_from_slice(&tbs);
    cert_body.extend_from_slice(&alg_id);
    cert_body.extend_from_slice(&der_tlv(0x03, &sig_bits));
    der_tlv(0x30, &cert_body)
}

fn build_certificate_msg(cert_der: &[u8]) -> Vec<u8> {
    let mut entry = Vec::with_capacity(3 + cert_der.len() + 2);
    let clen = cert_der.len();
    entry.extend_from_slice(&[(clen >> 16) as u8, (clen >> 8) as u8, clen as u8]);
    entry.extend_from_slice(cert_der);
    entry.extend_from_slice(&[0x00, 0x00]);

    let mut body = Vec::with_capacity(1 + 3 + entry.len());
    body.push(0x00);
    let llen = entry.len();
    body.extend_from_slice(&[(llen >> 16) as u8, (llen >> 8) as u8, llen as u8]);
    body.extend_from_slice(&entry);

    let mut msg = Vec::with_capacity(4 + body.len());
    msg.push(HS_CERTIFICATE);
    let mlen = body.len();
    msg.extend_from_slice(&[(mlen >> 16) as u8, (mlen >> 8) as u8, mlen as u8]);
    msg.extend_from_slice(&body);
    msg
}

fn build_certificate_verify_msg(sig: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + sig.len());
    body.extend_from_slice(&SIG_ED25519.to_be_bytes());
    body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
    body.extend_from_slice(sig);
    let mut msg = Vec::with_capacity(4 + body.len());
    msg.push(HS_CERTIFICATE_VERIFY);
    let mlen = body.len();
    msg.extend_from_slice(&[(mlen >> 16) as u8, (mlen >> 8) as u8, mlen as u8]);
    msg.extend_from_slice(&body);
    msg
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::super::reality::{read_raw_record, HS_NEW_SESSION_TICKET};
    use super::*;

    pub(crate) struct ServerRealityTestConfig<'a> {
        pub(crate) private_key: &'a str,
        pub(crate) short_id: &'a str,
        pub(crate) cipher_suite: u16,
        pub(crate) alpn: Option<Vec<u8>>,
        /// When true, sends a dummy certificate signature (simulating MITM / fallback).
        pub(crate) forge_cert_sig: bool,
        /// When true, sends `NewSessionTicket` and `KeyUpdate(update_requested = 1)`
        /// right after handshake before application data.
        pub(crate) send_nst_and_key_update: bool,
    }

    pub(crate) async fn accept_reality<IO: AsyncRead + AsyncWrite + Unpin>(
        io: IO,
        cfg: &ServerRealityTestConfig<'_>,
    ) -> Result<RealityTlsStream<IO>, String> {
        accept_reality_with_group(io, cfg, false).await
    }

    pub(crate) async fn accept_reality_hybrid<IO: AsyncRead + AsyncWrite + Unpin>(
        io: IO,
        cfg: &ServerRealityTestConfig<'_>,
    ) -> Result<RealityTlsStream<IO>, String> {
        accept_reality_with_group(io, cfg, true).await
    }

    /// Standard TLS 1.3 test server handshake accepting any `X25519MLKEM768` or
    /// `X25519` client share so `UnbufferedTlsStream` tests can drive genuine
    /// `KeyUpdate(update_requested = 1)` records on the wire.
    pub(crate) async fn accept_tls13_for_test<IO: AsyncRead + AsyncWrite + Unpin>(
        mut io: IO,
    ) -> Result<RealityTlsStream<IO>, String> {
        let mut raw_in = BytesMut::with_capacity(RAW_READ_CHUNK);
        let ch = read_client_hello_for_test(&mut io, &mut raw_in).await?;
        complete_unauthenticated_tls13(io, raw_in, &ch).await
    }

    async fn accept_reality_with_group<IO: AsyncRead + AsyncWrite + Unpin>(
        mut io: IO,
        cfg: &ServerRealityTestConfig<'_>,
        use_mlkem768: bool,
    ) -> Result<RealityTlsStream<IO>, String> {
        let server = RealityServer::new(
            &RealityServerConfig {
                dest: "127.0.0.1:443".into(),
                server_names: vec!["www.example.com".into(), "localhost".into()],
                private_key: cfg.private_key.to_owned(),
                short_ids: if cfg.short_id.is_empty() {
                    Vec::new()
                } else {
                    vec![cfg.short_id.to_owned()]
                },
                max_time_diff_secs: Some(120),
            },
            cfg.alpn.clone().into_iter().collect(),
        )?;

        let mut raw_in = BytesMut::with_capacity(RAW_READ_CHUNK);
        let ch = read_client_hello_for_test(&mut io, &mut raw_in).await?;
        let Some(parsed) = server.authenticate_client_hello(&ch) else {
            return complete_unauthenticated_tls13(io, raw_in, &ch).await;
        };

        let suite = CipherSuite::from_id(cfg.cipher_suite).map_err(|e| e.to_string())?;
        let mut stream = complete_server_handshake(
            io,
            raw_in,
            ServerHandshakeParams {
                client_hello: &ch,
                session_id: parsed.session_id,
                suite,
                negotiated_alpn: parsed.negotiated_alpn,
                reality_auth_key: (!cfg.forge_cert_sig).then_some(parsed.auth_key),
                pq_share: if use_mlkem768 { parsed.pq_share } else { None },
                client_x25519_pub: parsed.client_x25519_pub,
                cert_flight_padding: 1500,
            },
        )
        .await
        .map_err(|e| e.to_string())?;

        if cfg.send_nst_and_key_update {
            let nst = [HS_NEW_SESSION_TICKET, 0x00, 0x00, 0x04, 0, 0, 0, 1];
            stream.send_raw_handshake_for_test(&nst).await?;
            stream.send_key_update_for_test(true).await?;
        }

        Ok(stream)
    }

    async fn read_client_hello_for_test<IO: AsyncRead + Unpin>(
        io: &mut IO,
        raw_in: &mut BytesMut,
    ) -> Result<Vec<u8>, String> {
        let (rec_type, ch_payload) = read_raw_record(io, raw_in)
            .await
            .map_err(|e| e.to_string())?;
        if rec_type != CONTENT_HANDSHAKE
            || ch_payload.len() < 75
            || ch_payload[0] != HS_CLIENT_HELLO
        {
            return Err("expected ClientHello".into());
        }
        Ok(ch_payload.to_vec())
    }

    async fn complete_unauthenticated_tls13<IO: AsyncRead + AsyncWrite + Unpin>(
        io: IO,
        raw_in: BytesMut,
        ch: &[u8],
    ) -> Result<RealityTlsStream<IO>, String> {
        let sid_len = ch[38] as usize;
        let mut session_id = [0_u8; 32];
        if sid_len == 32 {
            session_id.copy_from_slice(&ch[39..71]);
        }
        let mut pos = 39 + sid_len;
        let cs_len = u16::from_be_bytes([ch[pos], ch[pos + 1]]) as usize;
        pos += 2 + cs_len;
        let comp_len = ch[pos] as usize;
        pos += 1 + comp_len;
        let exts_len = u16::from_be_bytes([ch[pos], ch[pos + 1]]) as usize;
        pos += 2;
        let mut exts = &ch[pos..pos + exts_len];
        let mut key_shares = None;
        while exts.len() >= 4 {
            let ext_type = u16::from_be_bytes([exts[0], exts[1]]);
            let ext_len = u16::from_be_bytes([exts[2], exts[3]]) as usize;
            let data = &exts[4..4 + ext_len];
            exts = &exts[4 + ext_len..];
            if ext_type == EXT_KEY_SHARE {
                key_shares = parse_key_share_extension(data);
                break;
            }
        }
        let Some((pq_share, x25519_share)) = key_shares else {
            return Err("ClientHello missing supported TLS 1.3 key_share".into());
        };
        let client_x25519_pub = match (&pq_share, x25519_share) {
            (Some((_, pq_x)), maybe_x) => maybe_x.unwrap_or(*pq_x),
            (None, Some(x)) => x,
            (None, None) => return Err("ClientHello missing X25519/X25519MLKEM768 share".into()),
        };
        complete_server_handshake(
            io,
            raw_in,
            ServerHandshakeParams {
                client_hello: ch,
                session_id,
                suite: CipherSuite::Aes128GcmSha256,
                negotiated_alpn: None,
                reality_auth_key: None,
                pq_share,
                client_x25519_pub,
                cert_flight_padding: 0,
            },
        )
        .await
        .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::atomic::AtomicUsize;

    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    use super::*;
    use crate::tls::{RealityClient, RealityError, SpliceableStream, TlsClient, TlsClientOptions};

    async fn spawn_camouflage_tls_site() -> std::net::SocketAddr {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der())),
        )
        .unwrap();
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(tcp).await {
                        let mut req = [0_u8; 256];
                        let _ = tls.read(&mut req).await;
                        let _ = tls
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\ncamouflage")
                            .await;
                        let _ = tls.shutdown().await;
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn reality_server_authenticates_valid_client_falls_back_to_dest_on_probe_and_blocks_replay(
    ) {
        let camouflage_addr = spawn_camouflage_tls_site().await;
        let (priv_b64, pub_b64) = RealityServerConfig::generate_keypair();

        let server = Arc::new(
            RealityServer::new(
                &RealityServerConfig {
                    dest: camouflage_addr.to_string(),
                    server_names: vec!["localhost".into()],
                    private_key: priv_b64,
                    short_ids: vec!["01ab".into()],
                    max_time_diff_secs: Some(120),
                },
                vec![b"h2".to_vec()],
            )
            .expect("valid REALITY server"),
        );

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::clone(&server);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let srv = Arc::clone(&srv);
                tokio::spawn(async move {
                    match srv.accept(tcp).await {
                        Ok(RealityAcceptOutcome::Authenticated(mut tls)) => {
                            assert_eq!(tls.alpn_protocol(), Some(&b"h2"[..]));
                            let mut req = [0_u8; 6];
                            tls.read_exact(&mut req).await.unwrap();
                            assert_eq!(&req, b"SECRET");
                            tls.write_all(b"REALITY-OK").await.unwrap();
                            tls.flush().await.unwrap();
                            tls.enter_write_direct();
                            tls.write_all(b"RAW-TAIL").await.unwrap();
                            tls.flush().await.unwrap();
                            tls.shutdown().await.unwrap();
                        }
                        Ok(RealityAcceptOutcome::Camouflage(relay)) => {
                            relay.run(&crate::egress::EgressRuntime::default()).await;
                        }
                        Err(_) => {}
                    }
                });
            }
        });

        // 1. Authenticated REALITY client succeeds, negotiates ALPN `h2`, and splices cleanly.
        let valid_client = RealityClient::new(
            "127.0.0.1",
            Some("localhost".into()),
            vec![b"h2".to_vec()],
            &crate::profile::RealityNodeOptions {
                public_key: pub_b64.clone(),
                short_id: Some("01ab".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut reality_stream = valid_client.connect(tcp).await.expect("REALITY connect");
        assert_eq!(reality_stream.alpn_protocol(), Some(&b"h2"[..]));
        reality_stream.write_all(b"SECRET").await.unwrap();
        reality_stream.flush().await.unwrap();
        let mut resp = [0_u8; 10];
        reality_stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"REALITY-OK");
        reality_stream.enter_read_direct();
        let mut tail = [0_u8; 8];
        reality_stream.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"RAW-TAIL");
        assert_eq!(server.auth_failures(), 0);

        // 2. Wrong short-id REALITY client is rejected at HopAuth (AuthFailed) while server
        //    relays its ClientHello to `dest` and records an auth failure.
        let wrong_sid_client = RealityClient::new(
            "127.0.0.1",
            Some("localhost".into()),
            vec![],
            &crate::profile::RealityNodeOptions {
                public_key: pub_b64,
                short_id: Some("deadbeef".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let err = wrong_sid_client
            .connect(tcp)
            .await
            .err()
            .expect("wrong short-id must not authenticate as REALITY");
        assert!(matches!(err, RealityError::AuthFailed(_)), "{err}");
        assert_eq!(server.auth_failures(), 1);

        // 3. Active HTTPS browser/prober connecting with standard TLS sees the genuine
        //    `dest` server certificate and HTTP 200 camouflage page.
        let browser = TlsClient::new(
            "localhost",
            &TlsClientOptions {
                server_name: Some("localhost".into()),
                insecure: true,
                alpn: vec![b"http/1.1".to_vec()],
            },
        )
        .unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut https = browser
            .connect(tcp)
            .await
            .expect("camouflage TLS handshake");
        https
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        https.flush().await.unwrap();
        let mut page = Vec::new();
        https.read_to_end(&mut page).await.unwrap();
        let page_str = String::from_utf8(page).unwrap();
        assert!(page_str.ends_with("camouflage"), "{page_str}");
        assert_eq!(server.auth_failures(), 2);

        // 4. ReplayCache rejects a duplicate 32-byte session_id directly.
        let mut cache = ReplayCache::new(REPLAY_CACHE_CAPACITY);
        let token = [0x42_u8; 32];
        assert!(cache.check_and_insert(token));
        assert!(!cache.check_and_insert(token));
    }

    #[tokio::test]
    async fn reality_camouflage_relay_honors_server_private_destination_floor() {
        use std::sync::atomic::AtomicBool;

        let hit_local_origin = Arc::new(AtomicBool::new(false));
        let decoy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let decoy_addr = decoy.local_addr().unwrap();
        let hit_clone = Arc::clone(&hit_local_origin);
        tokio::spawn(async move {
            if decoy.accept().await.is_ok() {
                hit_clone.store(true, Ordering::SeqCst);
            }
        });

        let (priv_b64, _) = RealityServerConfig::generate_keypair();
        let server = Arc::new(
            RealityServer::new(
                &RealityServerConfig {
                    dest: decoy_addr.to_string(),
                    server_names: vec!["www.example.com".into()],
                    private_key: priv_b64,
                    short_ids: vec!["01ab".into()],
                    max_time_diff_secs: Some(60),
                },
                vec![],
            )
            .unwrap(),
        );
        let server_egress = crate::egress::EgressRuntime::new(crate::NativeCoreEgressConfig {
            refuse_private_destinations: true,
            ..Default::default()
        });

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            if let Ok(RealityAcceptOutcome::Camouflage(relay)) = server.accept(tcp).await {
                relay.run(&server_egress).await;
            }
        });

        let mut probe = TcpStream::connect(addr).await.unwrap();
        probe.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut resp = Vec::new();
        let _ = probe.read_to_end(&mut resp).await;
        assert!(resp.is_empty());
        assert!(
            !hit_local_origin.load(Ordering::SeqCst),
            "server safety floor must block loopback REALITY dest"
        );
    }

    /// INB-4: 1–4 byte non-TLS probes (`"\r\n"`, `[0x16, 0x02]`) immediately
    /// fall back to `dest` without waiting 3s or 10s, and server handshake
    /// certificate flights carry randomized `1200..2200` byte padding.
    #[tokio::test]
    async fn short_non_tls_probes_fallback_immediately_and_cert_flight_is_padded() {
        let decoy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let decoy_addr = decoy.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = decoy.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0_u8; 16];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let _ = s.write_all(b"DECOY:").await;
                    let _ = s.write_all(&buf[..n]).await;
                    let _ = s.shutdown().await;
                });
            }
        });

        let (priv_b64, _) = RealityServerConfig::generate_keypair();
        let server = Arc::new(
            RealityServer::new(
                &RealityServerConfig {
                    dest: decoy_addr.to_string(),
                    server_names: vec!["localhost".into()],
                    private_key: priv_b64,
                    short_ids: vec!["01ab".into()],
                    max_time_diff_secs: None,
                },
                vec![],
            )
            .unwrap(),
        );

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::clone(&server);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let srv = Arc::clone(&srv);
                tokio::spawn(async move {
                    if let Ok(RealityAcceptOutcome::Camouflage(relay)) = srv.accept(tcp).await {
                        relay.run(&crate::egress::EgressRuntime::default()).await;
                    }
                });
            }
        });

        for probe_bytes in [&b"\r\n"[..], &[0x16, 0x02][..], &[0x16, 0x03, 0x00][..]] {
            let mut probe = TcpStream::connect(addr).await.unwrap();
            probe.write_all(probe_bytes).await.unwrap();
            probe.flush().await.unwrap();
            // Do NOT close write side: prove server falls back immediately without EOF or 3s wait!
            let mut reply = Vec::new();
            timeout(Duration::from_millis(500), probe.read_to_end(&mut reply))
                .await
                .expect("short non-TLS probe must fallback immediately without timing out")
                .unwrap();
            let mut expected = b"DECOY:".to_vec();
            expected.extend_from_slice(probe_bytes);
            assert_eq!(reply, expected);
        }

        // Verify random_cert_flight_padding samples inside [1200, 2200) with variation.
        let samples: Vec<usize> = (0..32).map(|_| random_cert_flight_padding()).collect();
        assert!(samples
            .iter()
            .all(|&p| (SERVER_CERT_PADDING_MIN..SERVER_CERT_PADDING_MAX).contains(&p)));
        let distinct: HashSet<usize> = samples.into_iter().collect();
        assert!(distinct.len() > 8, "certificate padding must vary randomly");

        // Verify generated DER leaf certificate carries RFC 5280 UTCTime Validity
        // so Go `crypto/x509.ParseCertificate` (e.g. Xray-core) parses it.
        let cert_der = build_minimal_ed25519_cert_der(&[0x11; 32], &[0x22; 64]);
        let parsed = x509_cert_validity_utctime_pair(&cert_der);
        assert_eq!(parsed, Some((&b"700101000000Z"[..], &b"491231235959Z"[..])));
    }

    fn x509_cert_validity_utctime_pair(cert_der: &[u8]) -> Option<(&[u8], &[u8])> {
        use super::super::reality::read_der_tlv;
        let (0x30, cert_seq, &[]) = read_der_tlv(cert_der).ok()? else {
            return None;
        };
        let (0x30, mut tbs, _) = read_der_tlv(cert_seq).ok()? else {
            return None;
        };
        if tbs.first() == Some(&0xa0) {
            let (_, _, next) = read_der_tlv(tbs).ok()?;
            tbs = next;
        }
        // Skip serialNumber, signature, issuer -> reach validity.
        for _ in 0..3 {
            let (_, _, next) = read_der_tlv(tbs).ok()?;
            tbs = next;
        }
        let (0x30, val_seq, _) = read_der_tlv(tbs).ok()? else {
            return None;
        };
        let (0x17, not_before, rest) = read_der_tlv(val_seq).ok()? else {
            return None;
        };
        let (0x17, not_after, &[]) = read_der_tlv(rest).ok()? else {
            return None;
        };
        Some((not_before, not_after))
    }

    /// INB-4: CamouflageRelay uses bidirectional activity-based 60s idle timeout
    /// (staying alive past 60s when active) and FIFO graceful eviction when the
    /// camouflage pool is full.
    #[tokio::test]
    async fn camouflage_relay_enforces_fifo_eviction_when_pool_is_full() {
        let decoy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let decoy_addr = decoy.local_addr().unwrap();
        let accepted_count = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&accepted_count);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = decoy.accept().await {
                let idx = seen.fetch_add(1, Ordering::SeqCst) + 1;
                tokio::spawn(async move {
                    let _ = s.write_all(&[idx as u8]).await;
                    let _ = s.flush().await;
                    let mut buf = [0_u8; 64];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                    }
                });
            }
        });

        let (priv_b64, _) = RealityServerConfig::generate_keypair();
        let server = Arc::new(
            RealityServer::new(
                &RealityServerConfig {
                    dest: decoy_addr.to_string(),
                    server_names: vec!["localhost".into()],
                    private_key: priv_b64,
                    short_ids: vec!["01ab".into()],
                    max_time_diff_secs: None,
                },
                vec![],
            )
            .unwrap()
            .with_camouflage_capacity(2),
        );

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::clone(&server);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let srv = Arc::clone(&srv);
                tokio::spawn(async move {
                    if let Ok(RealityAcceptOutcome::Camouflage(relay)) = srv.accept(tcp).await {
                        relay.run(&crate::egress::EgressRuntime::default()).await;
                    }
                });
            }
        });

        // Open 2 slow-drip fallback connections filling both camouflage slots.
        let mut p1 = TcpStream::connect(addr).await.unwrap();
        p1.write_all(b"GET /1\r\n").await.unwrap();
        let mut id1 = [0_u8; 1];
        p1.read_exact(&mut id1).await.unwrap();
        assert_eq!(id1[0], 1);

        let mut p2 = TcpStream::connect(addr).await.unwrap();
        p2.write_all(b"GET /2\r\n").await.unwrap();
        let mut id2 = [0_u8; 1];
        p2.read_exact(&mut id2).await.unwrap();
        assert_eq!(id2[0], 2);

        // 3rd fallback connection must evict `p1` (FIFO oldest) gracefully with EOF
        // while `p2` and `p3` remain open!
        let mut p3 = TcpStream::connect(addr).await.unwrap();
        p3.write_all(b"GET /3\r\n").await.unwrap();
        let mut id3 = [0_u8; 1];
        p3.read_exact(&mut id3).await.unwrap();
        assert_eq!(id3[0], 3);

        let mut eof1 = [0_u8; 4];
        let n1 = timeout(Duration::from_secs(1), p1.read(&mut eof1))
            .await
            .expect("oldest camouflage relay p1 must be evicted promptly")
            .unwrap();
        assert_eq!(
            n1, 0,
            "evicted camouflage relay must close cleanly with FIN"
        );

        // `p2` must still be alive (not yet evicted).
        assert!(
            timeout(Duration::from_millis(50), p2.read(&mut eof1))
                .await
                .is_err(),
            "newer camouflage relay p2 must stay alive"
        );
    }

    #[tokio::test]
    async fn camouflage_relay_uses_activity_idle_timeout_and_3s_slow_client_hello_fallback() {
        let decoy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let decoy_addr = decoy.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = decoy.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0_u8; 64];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let (priv_b64, _) = RealityServerConfig::generate_keypair();
        let server = Arc::new(
            RealityServer::new(
                &RealityServerConfig {
                    dest: decoy_addr.to_string(),
                    server_names: vec!["localhost".into()],
                    private_key: priv_b64,
                    short_ids: vec!["01ab".into()],
                    max_time_diff_secs: None,
                },
                vec![],
            )
            .unwrap()
            .with_timeouts(Duration::from_millis(80), Duration::from_millis(180)),
        );

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::clone(&server);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let srv = Arc::clone(&srv);
                tokio::spawn(async move {
                    if let Ok(RealityAcceptOutcome::Camouflage(relay)) = srv.accept(tcp).await {
                        relay.run(&crate::egress::EgressRuntime::default()).await;
                    }
                });
            }
        });

        // Send a 2-byte valid TLS Handshake prefix `[0x16, 0x03]` and stall:
        // once `client_hello_timeout` elapses, server must fall back to `dest`!
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&[0x16, 0x03]).await.unwrap();
        client.flush().await.unwrap();

        let mut echoed = [0_u8; 2];
        timeout(Duration::from_secs(1), client.read_exact(&mut echoed))
            .await
            .expect("slow ClientHello prefix must fall back once timeout elapses")
            .unwrap();
        assert_eq!(echoed, [0x16, 0x03]);

        // Exchange bytes every 90ms across 360ms total (> 2 × 180ms idle budget):
        // connection must stay alive while active!
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_millis(90)).await;
            client.write_all(b"keep").await.unwrap();
            let mut pong = [0_u8; 4];
            client.read_exact(&mut pong).await.unwrap();
            assert_eq!(&pong, b"keep");
        }

        // Now go completely silent past `camouflage_idle_timeout` (180ms):
        // idle timeout must close the relay cleanly!
        let mut tail = [0_u8; 4];
        let n = timeout(Duration::from_secs(1), client.read(&mut tail))
            .await
            .expect("idle timeout must close camouflage relay")
            .unwrap();
        assert_eq!(n, 0);
    }

    /// The server's first flight -- `ServerHello`, `ChangeCipherSpec` and the
    /// encrypted handshake -- leaves in one write, whichever key share the
    /// client's hello is answered with. An accepted socket has Nagle off, so a
    /// write is a segment: a flight written piece by piece opens with a
    /// segment that is a `ServerHello` record to the byte and a six-byte one
    /// behind it, which is not how a TLS server's flight arrives.
    #[tokio::test]
    async fn the_first_flight_leaves_in_one_write() {
        struct CountedWrites<IO> {
            inner: IO,
            writes: Arc<AtomicUsize>,
        }

        impl<IO: AsyncRead + Unpin> AsyncRead for CountedWrites<IO> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }

        impl<IO: AsyncWrite + Unpin> AsyncWrite for CountedWrites<IO> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let written = Pin::new(&mut self.inner).poll_write(cx, buf);
                if written.is_ready() {
                    self.writes.fetch_add(1, Ordering::Relaxed);
                }
                written
            }

            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        for hybrid in [false, true] {
            let (priv_b64, pub_b64) = RealityServerConfig::generate_keypair();
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let writes = Arc::new(AtomicUsize::new(0));
            let server_io = CountedWrites {
                inner: server_io,
                writes: Arc::clone(&writes),
            };
            let server = tokio::spawn(async move {
                let config = test_support::ServerRealityTestConfig {
                    private_key: &priv_b64,
                    short_id: "",
                    cipher_suite: CipherSuite::Aes128GcmSha256.id(),
                    alpn: None,
                    forge_cert_sig: false,
                    send_nst_and_key_update: false,
                };
                let accepted = if hybrid {
                    test_support::accept_reality_hybrid(server_io, &config).await
                } else {
                    test_support::accept_reality(server_io, &config).await
                };
                accepted.map(drop)
            });
            RealityClient::new(
                "127.0.0.1",
                Some("www.example.com".into()),
                vec![],
                &crate::profile::RealityNodeOptions {
                    public_key: pub_b64,
                    ..Default::default()
                },
            )
            .unwrap()
            .connect(client_io)
            .await
            .unwrap();
            server.await.unwrap().unwrap();
            assert_eq!(
                writes.load(Ordering::Relaxed),
                1,
                "with the hybrid key share: {hybrid}"
            );
        }
    }
}
