use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use crate::{ConnectionTermination, NativeCoreStatus};

/// Monotonic/wrapping telemetry version vector of a `NativeCoreDevice`: when
/// two stamps compare equal on the same Core generation, no TCP/UDP session
/// opened, closed, expired, changed metadata, or transferred bytes in between.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TelemetryStamp([u64; 4]);

impl TelemetryStamp {
    pub(crate) const fn new(
        tcp_revision: u64,
        udp_revision: u64,
        upload_bytes: u64,
        download_bytes: u64,
    ) -> Self {
        Self([tcp_revision, udp_revision, upload_bytes, download_bytes])
    }
}

/// Sequence positions in a Core's TCP and UDP finished-session rings, passed
/// back to [`crate::NativeCoreDevice::traffic_telemetry_since`] so each poll
/// receives only terminal records newer than its previous read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FinishedSessionCursor {
    pub(crate) tcp: u64,
    pub(crate) udp: u64,
}

/// Bytes one Core has relayed since it started. Every TCP relay and UDP
/// session adds to it where it counts its own bytes, so it only grows: a
/// rate is its difference over time, unlike a sum over connection rows,
/// which shrinks when rows leave a bounded history.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficVolume {
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

/// Number of 1-second buckets kept in [`TrafficVolumeCounter`]: covers a full
/// 60-second visible chart plus 4 seconds of peak-scale fade without running
/// any background sampling timer while idle.
pub const TRAFFIC_HISTORY_SLOTS: usize = 64;

/// Bytes relayed during one 1-second bucket `age_secs` before the snapshot's
/// current second (`0` is the in-progress second).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficSecondSample {
    pub age_secs: u8,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

/// Snapshot of a Core generation's cumulative [`TrafficVolume`], uptime, and
/// non-zero 1-second buckets from the last [`TRAFFIC_HISTORY_SLOTS`] seconds
/// (ordered oldest first, i.e. descending `age_secs`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficRateHistory {
    pub volume: TrafficVolume,
    pub uptime_secs: u64,
    pub subsec_millis: u16,
    pub samples: Vec<TrafficSecondSample>,
}

#[derive(Debug, Default)]
struct TrafficSecondSlot {
    /// `sec + 1` (`0` means never written).
    second_plus_one: AtomicU64,
    upload_bytes: AtomicU64,
    download_bytes: AtomicU64,
}

/// The shared counter behind [`TrafficVolume`] and [`TrafficRateHistory`]:
/// relaxed adds next to the per-session counters, one per completed read, write
/// or datagram, plus a fixed 64-slot lazy second ring (`1.5 KiB`) so opening or
/// restoring a window renders the past 60 seconds immediately with zero idle
/// background timers.
#[derive(Debug)]
pub(crate) struct TrafficVolumeCounter {
    started_at: std::time::Instant,
    upload: CacheLine<AtomicU64>,
    download: CacheLine<AtomicU64>,
    sessions: CacheLine<AtomicU64>,
    probe_snoozed: CacheLine<AtomicBool>,
    probe_kick: Notify,
    rollover_lock: std::sync::Mutex<()>,
    buckets: [TrafficSecondSlot; TRAFFIC_HISTORY_SLOTS],
}

impl Default for TrafficVolumeCounter {
    fn default() -> Self {
        Self {
            started_at: std::time::Instant::now(),
            upload: CacheLine::default(),
            download: CacheLine::default(),
            sessions: CacheLine::default(),
            probe_snoozed: CacheLine::default(),
            probe_kick: Notify::new(),
            rollover_lock: std::sync::Mutex::new(()),
            buckets: std::array::from_fn(|_| TrafficSecondSlot::default()),
        }
    }
}

/// A value with a cache line to itself.
#[derive(Debug, Default)]
#[repr(align(64))]
struct CacheLine<T>(T);

impl TrafficVolumeCounter {
    pub(crate) fn add_upload(&self, bytes: u64) {
        self.upload.0.fetch_add(bytes, Ordering::Relaxed);
        if bytes > 0 {
            self.record_bucket_at_sec(self.started_at.elapsed().as_secs(), bytes, true);
            if self.probe_snoozed.0.load(Ordering::Relaxed) {
                self.wake_snoozed_probes();
            }
        }
    }

    pub(crate) fn add_download(&self, bytes: u64) {
        self.download.0.fetch_add(bytes, Ordering::Relaxed);
        if bytes > 0 {
            self.record_bucket_at_sec(self.started_at.elapsed().as_secs(), bytes, false);
            if self.probe_snoozed.0.load(Ordering::Relaxed) {
                self.wake_snoozed_probes();
            }
        }
    }

    #[inline]
    fn record_bucket_at_sec(&self, sec: u64, bytes: u64, is_upload: bool) {
        let target = sec.saturating_add(1);
        let slot = &self.buckets[(target as usize) & (TRAFFIC_HISTORY_SLOTS - 1)];
        let observed = slot.second_plus_one.load(Ordering::Acquire);
        if observed != target {
            if observed > target {
                // Another thread already advanced this ring slot to a newer
                // epoch; avoid corrupting the newer second's counters.
                return;
            }
            self.rollover_slot(slot, target);
        }
        if is_upload {
            slot.upload_bytes.fetch_add(bytes, Ordering::Relaxed);
        } else {
            slot.download_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    #[cold]
    fn rollover_slot(&self, slot: &TrafficSecondSlot, target: u64) {
        let _guard = self
            .rollover_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let current = slot.second_plus_one.load(Ordering::Relaxed);
        if current < target {
            slot.upload_bytes.store(0, Ordering::Relaxed);
            slot.download_bytes.store(0, Ordering::Relaxed);
            slot.second_plus_one.store(target, Ordering::Release);
        }
    }

    pub(crate) fn note_session(&self) {
        self.sessions.0.fetch_add(1, Ordering::Relaxed);
        if self.probe_snoozed.0.load(Ordering::Relaxed) {
            self.wake_snoozed_probes();
        }
    }

    pub(crate) fn activity_stamp(&self) -> u64 {
        self.upload
            .0
            .load(Ordering::Relaxed)
            .wrapping_add(self.download.0.load(Ordering::Relaxed))
            .wrapping_add(self.sessions.0.load(Ordering::Relaxed))
    }

    pub(crate) fn set_probe_snoozed(&self, snoozed: bool) {
        self.probe_snoozed.0.store(snoozed, Ordering::Release);
    }

    pub(crate) fn kick_probes(&self) {
        self.probe_snoozed.0.store(false, Ordering::Release);
        self.probe_kick.notify_waiters();
        self.probe_kick.notify_one();
    }

    pub(crate) fn probe_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.probe_kick.notified()
    }

    #[cold]
    fn wake_snoozed_probes(&self) {
        if self.probe_snoozed.0.swap(false, Ordering::AcqRel) {
            self.probe_kick.notify_waiters();
            self.probe_kick.notify_one();
        }
    }

    pub(crate) fn volume(&self) -> TrafficVolume {
        TrafficVolume {
            upload_bytes: self.upload.0.load(Ordering::Relaxed),
            download_bytes: self.download.0.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn rate_history(&self) -> TrafficRateHistory {
        self.rate_history_at(self.started_at.elapsed())
    }

    fn rate_history_at(&self, elapsed: std::time::Duration) -> TrafficRateHistory {
        let uptime_secs = elapsed.as_secs();
        let subsec_millis = elapsed.subsec_millis() as u16;
        let now_plus_one = uptime_secs.saturating_add(1);
        let min_plus_one = now_plus_one.saturating_sub((TRAFFIC_HISTORY_SLOTS - 1) as u64);
        let volume = self.volume();
        let mut samples = Vec::new();
        for slot in &self.buckets {
            let stamp = slot.second_plus_one.load(Ordering::Acquire);
            if stamp == 0 || stamp < min_plus_one || stamp > now_plus_one {
                continue;
            }
            let up = slot.upload_bytes.load(Ordering::Relaxed);
            let down = slot.download_bytes.load(Ordering::Relaxed);
            if slot.second_plus_one.load(Ordering::Acquire) != stamp || (up == 0 && down == 0) {
                continue;
            }
            samples.push(TrafficSecondSample {
                age_secs: (now_plus_one - stamp) as u8,
                upload_bytes: up,
                download_bytes: down,
            });
        }
        samples.sort_unstable_by(|a, b| b.age_secs.cmp(&a.age_secs));
        TrafficRateHistory {
            volume,
            uptime_secs,
            subsec_millis,
            samples,
        }
    }
}

/// What a host reads of a running Core's traffic: its counters and its
/// connection table. A host in the Core's process reads it as it is; one
/// that serves it elsewhere serializes it.
#[derive(Debug, Clone, Serialize)]
pub struct TrafficTelemetrySnapshot {
    pub sampled_at_unix: i64,
    pub active_connections: u64,
    pub accepted_connections: u64,
    pub completed_connections: u64,
    pub failed_connections: u64,
    /// The Core's [`TrafficVolume`] since it started.
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub connections: Vec<TrafficConnectionSnapshot>,
}

/// One connection as the connection table shows it.
///
/// Its texts are shared, not owned: a row of a live TCP session holds the
/// session ledger's own strings, so reading the table copies none of them,
/// and a host that keeps rows -- a history, the table that shows it -- keeps
/// them by cloning pointers rather than allocating every text again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrafficConnectionSnapshot {
    pub id: Arc<str>,
    /// Profile of the routing snapshot that admitted this connection.
    pub profile_id: Option<Arc<str>>,
    pub protocol: TrafficConnectionProtocol,
    pub process_name: Option<Arc<str>>,
    /// Absolute path of the owning executable when the capture layer
    /// attributed one (e.g. Windows Wintun flows). Display-only: the
    /// connections UI resolves the app icon from it. `None` on platforms or
    /// paths without process attribution.
    pub process_path: Option<Arc<str>>,
    /// Remote client identity when the connection entered from another device
    /// rather than this host — an authenticated inbound `user`, a LAN client
    /// dialing a listener, or a shared-link client routed into `tun` without
    /// source-address masquerading. `None` for this host's own connections.
    pub client: Option<Arc<str>>,
    pub source: Option<Arc<str>>,
    pub destination: Arc<str>,
    pub host: Option<Arc<str>>,
    /// The rule that routed the connection, as its profile writes it
    /// ([`crate::RouteRule::text`]: `DOMAIN-SUFFIX,example.com,Proxy`);
    /// `None` when no rule did (direct and global mode, or no rule matched).
    /// It names the rule by what the rule says, so a row a host keeps stays
    /// true after the profile's list of rules is edited or another profile
    /// takes its place.
    pub rule: Option<Arc<str>>,
    /// Which inbound admitted the connection: `http-connect`, `http-forward`
    /// or `socks5-connect` (the local listener's faces: a CONNECT tunnel, a
    /// forwarded plain `http://` request, a SOCKS5 CONNECT), `tun` (packet
    /// capture), `udp-associate` (a datagram face), or an authenticated server
    /// inbound's face id (`hysteria2`, `shadowsocks`, `trojan`). Pairs with
    /// `outbound` so a row answers "which path in, which path out".
    pub inbound: &'static str,
    pub outbound: Arc<str>,
    /// Physical egress interface index the dial bound to (Windows
    /// `IP_UNICAST_IF`). `None` on hosts without an interface-binding guard, and
    /// on rows whose dial funnel does not thread it (UDP sessions today).
    pub egress_interface: Option<u32>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub opened_at_unix: i64,
    pub updated_at_unix: i64,
    pub state: TrafficConnectionState,
    /// Explicit terminal fact. Active rows have no termination.
    pub termination: Option<ConnectionTermination>,
    /// Set exactly when `state` is a terminal one; duration is derived as
    /// `(closed_at_unix or now) - opened_at_unix` so active rows never
    /// carry a stale figure. For a host-inferred Unknown row, this is the
    /// observation-gap time, not proof of when the socket actually closed.
    pub closed_at_unix: Option<i64>,
}

/// Monotonic cumulative and live per-user traffic accounting for one
/// authenticated `user` identity across TCP relays and UDP sessions.
///
/// `upload_bytes`, `download_bytes`, `total_tcp_connections`, and
/// `total_udp_flows` grow monotonically for the lifetime of the Core
/// generation — bytes and session counts survive connection close, idle
/// expiry, policy cutover, and finished-ring wraparound. `active_tcp_connections`
/// and `active_udp_flows` reflect the sessions open right now. Local-capture
/// and unauthenticated sessions carry no user and never appear here.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerUserTraffic {
    pub user: String,
    pub active_tcp_connections: u64,
    pub active_udp_flows: u64,
    pub total_tcp_connections: u64,
    pub total_udp_flows: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

/// Lock-free monotonic and active counters for one authenticated user.
///
/// Upload and download bytes sit on separate cache lines so concurrent streams
/// of the same user across worker threads do not ping-pong one line.
#[derive(Debug, Default)]
pub(crate) struct UserTrafficCounters {
    upload_bytes: CacheLine<AtomicU64>,
    download_bytes: CacheLine<AtomicU64>,
    active_tcp: AtomicU64,
    total_tcp: AtomicU64,
    active_udp: AtomicU64,
    total_udp: AtomicU64,
}

impl UserTrafficCounters {
    #[inline]
    pub(crate) fn add_upload(&self, bytes: u64) {
        if bytes > 0 {
            self.upload_bytes.0.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn add_download(&self, bytes: u64) {
        if bytes > 0 {
            self.download_bytes.0.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn open_tcp(&self) {
        self.total_tcp.fetch_add(1, Ordering::Relaxed);
        self.active_tcp.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn close_tcp(&self) {
        self.active_tcp.fetch_sub(1, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn open_udp(&self) {
        self.total_udp.fetch_add(1, Ordering::Relaxed);
        self.active_udp.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn close_udp(&self) {
        self.active_udp.fetch_sub(1, Ordering::Relaxed);
    }

    fn snapshot(&self, user: &str) -> PerUserTraffic {
        PerUserTraffic {
            user: user.to_owned(),
            active_tcp_connections: self.active_tcp.load(Ordering::Relaxed),
            active_udp_flows: self.active_udp.load(Ordering::Relaxed),
            total_tcp_connections: self.total_tcp.load(Ordering::Relaxed),
            total_udp_flows: self.total_udp.load(Ordering::Relaxed),
            upload_bytes: self.upload_bytes.0.load(Ordering::Relaxed),
            download_bytes: self.download_bytes.0.load(Ordering::Relaxed),
        }
    }
}

/// RAII lease tying one live `UdpSessionEntry`'s lifetime to its user's
/// `active_udp_flows` gauge while keeping `counters` at hand for byte adds.
#[derive(Debug)]
pub(crate) struct UdpUserLease(Option<Arc<UserTrafficCounters>>);

impl UdpUserLease {
    pub(crate) fn open(counters: Arc<UserTrafficCounters>) -> Self {
        counters.open_udp();
        Self(Some(counters))
    }

    #[inline]
    pub(crate) fn counters(&self) -> Option<&Arc<UserTrafficCounters>> {
        self.0.as_ref()
    }

    /// Releases the active-flow gauge immediately when a session is reclaimed
    /// before its actors finish aborting in the background; idempotent with `Drop`.
    pub(crate) fn release(&mut self) {
        if let Some(counters) = self.0.take() {
            counters.close_udp();
        }
    }
}

impl Drop for UdpUserLease {
    fn drop(&mut self) {
        self.release();
    }
}

/// Device-durable ledger of per-user traffic counters.
///
/// User names come exclusively from pre-configured inbound credential tables,
/// so the map is strictly bounded by configured users. Each session resolves
/// its `Arc<UserTrafficCounters>` once at admission (`RwLock` read hit after
/// the user's first session ever) and updates atomics directly on the relay hot
/// path without touching this map again.
#[derive(Debug, Default)]
pub(crate) struct UserTrafficLedger {
    users: std::sync::RwLock<std::collections::BTreeMap<Arc<str>, Arc<UserTrafficCounters>>>,
}

impl UserTrafficLedger {
    pub(crate) fn for_user(&self, user: &Arc<str>) -> Arc<UserTrafficCounters> {
        if let Some(existing) = self
            .users
            .read()
            .expect("user traffic ledger read lock")
            .get(user.as_ref())
        {
            return Arc::clone(existing);
        }
        let mut users = self.users.write().expect("user traffic ledger write lock");
        Arc::clone(users.entry(Arc::clone(user)).or_default())
    }

    pub(crate) fn snapshot(&self) -> Vec<PerUserTraffic> {
        self.users
            .read()
            .expect("user traffic ledger read lock")
            .iter()
            .map(|(user, counters)| counters.snapshot(user))
            .collect()
    }
}

/// Lifecycle state derived from the explicit terminal fact, never traffic volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrafficConnectionState {
    Active,
    Completed,
    Cancelled,
    Rejected,
    Failed,
    Unknown,
}

impl From<&ConnectionTermination> for TrafficConnectionState {
    fn from(termination: &ConnectionTermination) -> Self {
        match termination {
            ConnectionTermination::Completed => Self::Completed,
            ConnectionTermination::Cancelled | ConnectionTermination::ClientClosed { .. } => {
                Self::Cancelled
            }
            ConnectionTermination::RouteRejected | ConnectionTermination::PolicyRejected { .. } => {
                Self::Rejected
            }
            ConnectionTermination::Failed { .. } => Self::Failed,
            ConnectionTermination::Unknown => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrafficConnectionProtocol {
    Tcp,
    Udp,
}

/// What a listener that runs no Core has to report: its counters, and no
/// connection.
pub fn traffic_telemetry_snapshot(status: &NativeCoreStatus) -> TrafficTelemetrySnapshot {
    TrafficTelemetrySnapshot {
        sampled_at_unix: crate::status::now_unix(),
        active_connections: status.active_sessions,
        accepted_connections: status.accepted_sessions,
        completed_connections: status.completed_sessions,
        failed_connections: status.failed_sessions,
        upload_bytes: 0,
        download_bytes: 0,
        connections: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NativeCoreState, NativeCoreStatus};

    #[test]
    fn telemetry_snapshot_exposes_manager_counters_without_fake_connections() {
        let status = NativeCoreStatus {
            state: NativeCoreState::Running,
            listen_addr: Some("127.0.0.1:7890".into()),
            listener_fallback: None,
            dns_listen_addr: Some("127.0.0.1:5353".into()),
            started_at_unix: Some(10),
            updated_at_unix: 20,
            active_sessions: 2,
            accepted_sessions: 5,
            completed_sessions: 2,
            failed_sessions: 1,
            last_error: None,
        };

        let snapshot = traffic_telemetry_snapshot(&status);

        assert_eq!(snapshot.active_connections, 2);
        assert_eq!(snapshot.accepted_connections, 5);
        assert_eq!(snapshot.completed_connections, 2);
        assert_eq!(snapshot.failed_connections, 1);
        assert_eq!(snapshot.connections.len(), 0);
        assert_eq!(snapshot.upload_bytes, 0);
        assert_eq!(snapshot.download_bytes, 0);
    }

    #[test]
    fn lazy_second_ring_tracks_sixty_four_seconds_and_wraps_cleanly() {
        let counter = TrafficVolumeCounter::default();
        let idle = counter.rate_history_at(std::time::Duration::from_millis(5200));
        assert!(idle.samples.is_empty());
        assert_eq!(idle.uptime_secs, 5);
        assert_eq!(idle.subsec_millis, 200);

        counter.upload.0.fetch_add(300, Ordering::Relaxed);
        counter.download.0.fetch_add(1500, Ordering::Relaxed);
        counter.record_bucket_at_sec(10, 100, true);
        counter.record_bucket_at_sec(10, 500, false);
        counter.record_bucket_at_sec(10, 200, true);
        counter.record_bucket_at_sec(12, 1000, false);

        let snap = counter.rate_history_at(std::time::Duration::from_millis(12_450));
        assert_eq!(snap.uptime_secs, 12);
        assert_eq!(snap.subsec_millis, 450);
        assert_eq!(
            snap.samples,
            vec![
                TrafficSecondSample {
                    age_secs: 2,
                    upload_bytes: 300,
                    download_bytes: 500,
                },
                TrafficSecondSample {
                    age_secs: 0,
                    upload_bytes: 0,
                    download_bytes: 1000,
                },
            ]
        );

        // Wrapping slot `10` at `10 + 64 = 74` resets stale `sec=10` bytes
        // cleanly while keeping `sec=12` (`age_secs = 62`, still within 64s).
        counter.record_bucket_at_sec(74, 42, true);
        let wrapped = counter.rate_history_at(std::time::Duration::from_secs(74));
        assert_eq!(
            wrapped.samples,
            vec![
                TrafficSecondSample {
                    age_secs: 62,
                    upload_bytes: 0,
                    download_bytes: 1000,
                },
                TrafficSecondSample {
                    age_secs: 0,
                    upload_bytes: 42,
                    download_bytes: 0,
                },
            ]
        );
    }
}
