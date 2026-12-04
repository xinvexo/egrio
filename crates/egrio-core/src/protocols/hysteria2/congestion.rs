//! Send-rate control for Hysteria 2 connections ([protocol, Congestion
//! Control](https://github.com/apernet/hysteria/blob/master/PROTOCOL.md#congestion-control)).
//! Authentication tells each side the other's receive rate. A sender with an
//! agreed rate sends at it whatever the loss; without one, or when the peer
//! answers `auto`, it keeps congestion control. Each connection's controller
//! runs BBR until authentication writes its [`SendRate`], so the handshake and
//! the authentication exchange are congestion controlled either way. Under
//! BBR, a policer on the path (`policer.rs`) sets the rate for a while.
//!
//! Wire-level socket pacing ([`PacedSocket`], client side) paces every UDP
//! packet leaving the socket — initial sends and QUIC retransmissions alike —
//! at [`SendRate::wire_pacing`] (`agreed / share`, or `policed` under BBR).
//! Application-level pacing (`turns.rs`, server side) sits above `quinn`,
//! where QUIC retransmits lost packets below the stream/datagram writer
//! without passing through `poll_write` a second time; it therefore paces
//! application writes at [`SendRate::stream_pacing`] (`agreed`, or `policed`
//! under BBR) so loss is not compensated twice, while deducting QUIC
//! `lost_bytes` when an operator hard cap (`up`) bounds total wire egress.
//!
//! [`PacedSocket`]: super::pacer::PacedSocket

use std::any::Any;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::Waker;
use std::time::{Duration, Instant};

use quinn::congestion::{BbrConfig, Controller, ControllerFactory};
use quinn_proto::RttEstimator;

use super::policer::Policer;

/// Seconds of acknowledgements and losses the loss share is taken over: long
/// enough to average a burst of loss, short enough to follow a path change.
const DELIVERY_SECONDS: usize = 5;
/// Below this many datagrams' worth of samples a single loss would swing the
/// share by several percent, so the rate is not compensated yet.
const MIN_SAMPLE_DATAGRAMS: u64 = 50;
/// The lowest delivered share compensated for. The agreed rate is exceeded
/// only to replace lost data, and by at most 1.25 times: beyond that, extra
/// sending mostly feeds the congestion that causes the loss.
const MIN_DELIVERED_SHARE: f64 = 0.8;
/// The smallest window quinn can always send through, two datagrams
/// (RFC 9002 section 7.2, `kMinimumWindow`).
const MIN_WINDOW_DATAGRAMS: u64 = 2;
/// The window over the bytes the rate keeps in flight.
const WINDOW_HEADROOM: f64 = 2.0;

/// A connection's agreed send rate, the share of its recent data that arrived,
/// any detected path-policer rate, recently declared QUIC packet losses, and
/// what its controller last reported of the congestion window.
#[derive(Debug)]
pub(super) struct SendRate {
    /// Bytes per second; 0 keeps congestion control.
    agreed: AtomicU64,
    /// `f64` bits of the delivered share, between [`MIN_DELIVERED_SHARE`]
    /// and 1.
    share: AtomicU64,
    /// Bytes per second a policer passes, while congestion control sends at
    /// it; else 0.
    policed: AtomicU64,
    /// Bytes `on_congestion_event` declared lost since the server hard-cap
    /// token bucket last drained them.
    lost_bytes: AtomicU64,
    /// How many times the connection has moved to another path of this
    /// host's choosing. What a controller has learned belongs to one path.
    path: AtomicU64,
    /// The congestion window, as of the last batch of acknowledgements.
    window: AtomicU64,
    /// A batch of acknowledgements found the path with room for more and
    /// the connection with nothing to send.
    dry: AtomicBool,
    /// Woken after each batch of acknowledgements.
    acked: OnceLock<Waker>,
}

impl Default for SendRate {
    fn default() -> Self {
        Self {
            agreed: AtomicU64::new(0),
            share: AtomicU64::new(1.0_f64.to_bits()),
            policed: AtomicU64::new(0),
            lost_bytes: AtomicU64::new(0),
            path: AtomicU64::new(0),
            window: AtomicU64::new(0),
            dry: AtomicBool::new(false),
            acked: OnceLock::new(),
        }
    }
}

impl SendRate {
    pub(super) fn set(&self, bytes_per_second: u64) {
        self.agreed.store(bytes_per_second, Ordering::Relaxed);
    }

    fn get(&self) -> u64 {
        self.agreed.load(Ordering::Relaxed)
    }

    fn share(&self) -> f64 {
        f64::from_bits(self.share.load(Ordering::Relaxed))
    }

    fn set_share(&self, share: f64) {
        self.share.store(share.to_bits(), Ordering::Relaxed);
    }

    pub(super) fn set_policed(&self, bytes_per_second: u64) {
        self.policed.store(bytes_per_second, Ordering::Relaxed);
    }

    pub(super) fn policed(&self) -> u64 {
        self.policed.load(Ordering::Relaxed)
    }

    /// The connection now rides another path: this host moved it to another
    /// socket. Its controller starts over with the next packet
    /// ([`RateControl::follow_path`]); what it published about the path left
    /// behind is withdrawn here, for whatever the socket paces before that.
    pub(super) fn moved(&self) {
        self.path.fetch_add(1, Ordering::Relaxed);
        self.set_policed(0);
        self.set_share(1.0);
    }

    fn path(&self) -> u64 {
        self.path.load(Ordering::Relaxed)
    }

    /// Has `line` woken after each batch of acknowledgements, under quinn's
    /// lock on the connection: the line of the connection's writers, which
    /// sizes its send window by what the batch reports (`turns.rs`).
    pub(super) fn wake_when_acked(&self, line: Waker) {
        self.acked
            .set(line)
            .expect("a connection has one line of writers");
    }

    /// A batch of acknowledgements leaves the congestion window at `window`
    /// and found the connection with room on its path and nothing to send
    /// (`dry`), or not.
    pub(super) fn acked(&self, window: u64, dry: bool) {
        self.window.store(window, Ordering::Relaxed);
        if dry {
            self.dry.store(true, Ordering::Relaxed);
        }
        if let Some(line) = self.acked.get() {
            line.wake_by_ref();
        }
    }

    /// The congestion window, as of the last batch of acknowledgements.
    pub(super) fn window(&self) -> u64 {
        self.window.load(Ordering::Relaxed)
    }

    /// Whether a batch of acknowledgements has found the sender with nothing
    /// to send since [`Self::take_dry`].
    pub(super) fn ran_dry(&self) -> bool {
        self.dry.load(Ordering::Relaxed)
    }

    /// The same, and forgets it.
    pub(super) fn take_dry(&self) -> bool {
        self.dry.swap(false, Ordering::Relaxed)
    }

    fn record_lost(&self, bytes: u64) {
        let _ = self
            .lost_bytes
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                Some(current.saturating_add(bytes))
            });
    }

    /// Drains bytes declared lost since the previous call so a server physical
    /// `up` cap can account for QUIC retransmissions on the wire.
    #[cfg(any(test, feature = "server"))]
    pub(super) fn take_lost(&self) -> u64 {
        self.lost_bytes.swap(0, Ordering::Relaxed)
    }

    /// Total wire-level bytes per second to send on a raw UDP socket
    /// ([`PacedSocket`]) and size the QUIC in-flight window for: `agreed / share`
    /// to cover lost packets on the wire, or `policed` under BBR, or 0 while
    /// unrestricted BBR is in charge.
    pub(super) fn wire_pacing(&self) -> u64 {
        match self.get() {
            0 => self.policed(),
            agreed => (agreed as f64 / self.share()) as u64,
        }
    }

    /// Application-layer bytes per second to admit above QUIC (server streams
    /// and datagrams), where QUIC itself retransmits lost stream data below
    /// the pacer: `agreed` directly without dividing by `share` a second time,
    /// or `policed` under BBR, or 0 while unrestricted BBR is in charge.
    #[cfg(any(test, feature = "server"))]
    pub(super) fn stream_pacing(&self) -> u64 {
        match self.get() {
            0 => self.policed(),
            agreed => agreed,
        }
    }
}

/// Builds each connection's controller around the [`SendRate`] its
/// authentication writes. One factory, and so one rate, per connection.
pub(super) struct RateControlFactory {
    rate: Arc<SendRate>,
    bbr: Arc<BbrConfig>,
}

impl RateControlFactory {
    pub(super) fn new(rate: Arc<SendRate>) -> Self {
        Self {
            rate,
            bbr: Arc::new(BbrConfig::default()),
        }
    }
}

impl ControllerFactory for RateControlFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(RateControl::new(
            Arc::clone(&self.rate),
            Arc::clone(&self.bbr).build(now, current_mtu),
            now,
            current_mtu,
        ))
    }
}

pub(super) struct RateControl {
    rate: Arc<SendRate>,
    bbr: Box<dyn Controller>,
    policer: Policer,
    delivery: Delivery,
    residence: Residence,
    mtu: u16,
    /// The path the estimates above describe ([`SendRate::path`]), and when
    /// they began: a packet sent before then crossed another path.
    path: u64,
    since: Instant,
}

impl RateControl {
    fn new(rate: Arc<SendRate>, bbr: Box<dyn Controller>, now: Instant, mtu: u16) -> Self {
        let path = rate.path();
        Self {
            rate,
            bbr,
            policer: Policer::new(),
            delivery: Delivery::new(now),
            residence: Residence::default(),
            mtu,
            path,
            since: now,
        }
    }

    /// Starts over when the connection has moved to another path since the
    /// estimates began: a policer's rate, BBR's bandwidth and round trip,
    /// the time in flight and the share that arrives all describe the path
    /// it left, and packets sent there must not count for this one (RFC
    /// 9000 section 9.4). quinn builds a new controller when the peer's
    /// address changes, not when its own socket does.
    fn follow_path(&mut self, now: Instant) {
        if self.rate.path() != self.path {
            let bbr = Arc::new(BbrConfig::default()).build(now, self.mtu);
            *self = Self::new(Arc::clone(&self.rate), bbr, now, self.mtu);
        }
    }

    /// The agreed rate in bytes per second, or 0 while BBR is in charge.
    #[cfg(all(test, feature = "server"))]
    pub(super) fn fixed_rate(&self) -> u64 {
        self.rate.get()
    }

    fn congestion_controlled(&self) -> bool {
        self.rate.get() == 0
    }

    /// Accounts bytes that left flight at `now`, acknowledged or lost, after
    /// being sent at `sent`.
    fn left_flight(&mut self, now: Instant, sent: Instant, acked: u64, lost: u64) {
        self.residence
            .add(acked + lost, now.saturating_duration_since(sent));
        let min_sample = MIN_SAMPLE_DATAGRAMS * u64::from(self.mtu);
        self.delivery.record(now, acked, lost, min_sample);
        self.rate.set_share(self.delivery.share);
    }

    /// Publishes the policer's current pacing rate and, when policing releases
    /// back to BBR after clean probes, reseeds BBR's window at the last clean
    /// probe BDP instead of keeping a stale micro-burst `max_bandwidth`.
    fn sync_policed(&mut self, now: Instant) {
        let before = self.rate.policed();
        let after = self.policer.policed_rate();
        self.rate.set_policed(after);
        if before > 0 && after == 0 {
            let mut bbr = BbrConfig::default();
            if let Some(residence) = self.residence.smoothed {
                bbr.initial_window(fixed_rate_window(before, residence, self.mtu));
            }
            self.bbr = Arc::new(bbr).build(now, self.mtu);
        }
    }
}

impl Controller for RateControl {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.follow_path(now);
        if self.congestion_controlled() {
            self.bbr.on_sent(now, bytes, last_packet_number);
        }
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.follow_path(now);
        if sent < self.since {
            return;
        }
        self.left_flight(now, sent, bytes, 0);
        if self.congestion_controlled() {
            self.policer.acked(now, bytes, rtt.get());
            self.bbr.on_ack(now, sent, bytes, app_limited, rtt);
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.follow_path(now);
        self.residence.end_batch();
        if self.congestion_controlled() {
            self.policer.end_acks(now, app_limited);
            self.sync_policed(now);
            self.bbr
                .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
        }
        self.rate.acked(self.window(), app_limited);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        // An ECN mark reports no lost bytes and changes nothing here: a fixed
        // rate does not back off for congestion it is told about.
        if lost_bytes > 0 {
            self.rate.record_lost(lost_bytes);
        }
        self.follow_path(now);
        if sent < self.since {
            return;
        }
        self.left_flight(now, sent, 0, lost_bytes);
        if self.congestion_controlled() {
            if lost_bytes > 0 {
                self.policer.lost(lost_bytes);
                self.sync_policed(now);
            }
            self.bbr
                .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu;
        self.bbr.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        match (self.rate.wire_pacing(), self.residence.smoothed) {
            (0, _) | (_, None) => self.bbr.window(),
            (pacing, Some(residence)) => fixed_rate_window(pacing, residence, self.mtu),
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            rate: Arc::clone(&self.rate),
            bbr: self.bbr.clone_box(),
            policer: self.policer.clone(),
            delivery: self.delivery.clone(),
            residence: self.residence.clone(),
            mtu: self.mtu,
            path: self.path,
            since: self.since,
        })
    }

    fn initial_window(&self) -> u64 {
        self.bbr.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// The window for sending at `pacing` bytes per second when each byte stays
/// in flight for `residence`.
fn fixed_rate_window(pacing: u64, residence: Duration, mtu: u16) -> u64 {
    let in_flight = pacing as f64 * residence.as_secs_f64();
    ((in_flight * WINDOW_HEADROOM) as u64).max(MIN_WINDOW_DATAGRAMS * u64::from(mtu))
}

/// How long bytes stay in flight: the byte-weighted mean over each ACK batch,
/// smoothed across batches with the 1/8 gain RFC 9002 section 5.3 gives the
/// smoothed RTT.
#[derive(Clone, Default)]
struct Residence {
    smoothed: Option<Duration>,
    batch_bytes: u64,
    batch_byte_nanos: u128,
}

impl Residence {
    fn add(&mut self, bytes: u64, stayed: Duration) {
        self.batch_bytes += bytes;
        self.batch_byte_nanos += u128::from(bytes) * stayed.as_nanos();
    }

    fn end_batch(&mut self) {
        if self.batch_bytes == 0 {
            return;
        }
        let sample = self.batch_byte_nanos / u128::from(self.batch_bytes);
        let sample = Duration::from_nanos(u64::try_from(sample).unwrap_or(u64::MAX));
        self.smoothed = Some(match self.smoothed {
            None => sample,
            Some(smoothed) => (smoothed * 7 + sample) / 8,
        });
        self.batch_bytes = 0;
        self.batch_byte_nanos = 0;
    }
}

/// Bytes acknowledged and declared lost in each of the last
/// [`DELIVERY_SECONDS`] seconds, and the share of them that arrived.
#[derive(Clone)]
struct Delivery {
    origin: Instant,
    seconds: [Second; DELIVERY_SECONDS],
    share: f64,
}

#[derive(Clone, Copy, Default)]
struct Second {
    index: u64,
    acked: u64,
    lost: u64,
}

impl Delivery {
    fn new(origin: Instant) -> Self {
        Self {
            origin,
            seconds: [Second::default(); DELIVERY_SECONDS],
            share: 1.0,
        }
    }

    fn record(&mut self, now: Instant, acked: u64, lost: u64, min_sample: u64) {
        let index = now.saturating_duration_since(self.origin).as_secs();
        let second = &mut self.seconds[index as usize % DELIVERY_SECONDS];
        if second.index != index {
            *second = Second {
                index,
                ..Second::default()
            };
        }
        second.acked += acked;
        second.lost += lost;
        let oldest = index.saturating_sub(DELIVERY_SECONDS as u64 - 1);
        let (acked, lost) = self
            .seconds
            .iter()
            .filter(|second| second.index >= oldest)
            .fold((0, 0), |(acked, lost), second| {
                (acked + second.acked, lost + second.lost)
            });
        self.share = if acked + lost < min_sample {
            1.0
        } else {
            (acked as f64 / (acked + lost) as f64).max(MIN_DELIVERED_SHARE)
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MTU: u16 = 1200;

    #[test]
    fn the_window_holds_twice_what_the_rate_keeps_in_flight() {
        let residence = Duration::from_millis(100);
        assert_eq!(fixed_rate_window(12_500_000, residence, MTU), 2_500_000);
        // A rate too low to fill two datagrams per residence still sends.
        assert_eq!(fixed_rate_window(5_000, residence, MTU), 2_400);
    }

    #[test]
    fn wire_pacing_compensates_loss_while_stream_pacing_avoids_double_multiplying() {
        let rate = SendRate::default();
        assert_eq!(rate.wire_pacing(), 0);
        assert_eq!(rate.stream_pacing(), 0);

        rate.set_policed(4_000_000);
        assert_eq!(rate.wire_pacing(), 4_000_000);
        assert_eq!(rate.stream_pacing(), 4_000_000);

        rate.set(10_000_000);
        assert_eq!(rate.wire_pacing(), 10_000_000);
        assert_eq!(rate.stream_pacing(), 10_000_000);

        // At 20% packet loss (`share = 0.8`), the raw UDP socket must send at
        // 1.25x (`12.5 MB/s`) to deliver `10 MB/s`, whereas QUIC stream pacing
        // stays at `10 MB/s` because QUIC retransmits lost frames underneath.
        rate.set_share(MIN_DELIVERED_SHARE);
        assert_eq!(rate.wire_pacing(), 12_500_000);
        assert_eq!(rate.stream_pacing(), 10_000_000);
    }

    /// Each batch of acknowledgements tells the line of the connection's
    /// writers what the congestion window is and whether the sender had
    /// nothing to send: what the line sizes the send window by. A line that
    /// heard nothing would hold a connection to the least of its windows.
    #[test]
    fn a_batch_of_acknowledgements_is_reported_to_the_line_of_writers() {
        struct Woken(std::sync::atomic::AtomicUsize);
        impl std::task::Wake for Woken {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let now = Instant::now();
        let rate = Arc::new(SendRate::default());
        let woken = Arc::new(Woken(std::sync::atomic::AtomicUsize::new(0)));
        rate.wake_when_acked(Waker::from(Arc::clone(&woken)));
        let bbr = Arc::new(BbrConfig::default()).build(now, MTU);
        let mut controller = RateControl::new(Arc::clone(&rate), bbr, now, MTU);
        assert_ne!(controller.window(), 0);

        controller.on_end_acks(now, 0, false, None);
        assert_eq!(rate.window(), controller.window());
        assert!(!rate.ran_dry());
        assert_eq!(woken.0.load(Ordering::Relaxed), 1);

        controller.on_end_acks(now, 0, true, None);
        assert!(rate.ran_dry(), "the sender had nothing to send");
        assert!(rate.take_dry());
        assert!(!rate.ran_dry(), "taken once");
        assert_eq!(woken.0.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn congestion_events_accumulate_and_drain_lost_bytes() {
        let now = Instant::now();
        let rate = Arc::new(SendRate::default());
        rate.set(10_000_000);
        let bbr = Arc::new(BbrConfig::default()).build(now, MTU);
        let mut controller = RateControl::new(Arc::clone(&rate), bbr, now, MTU);

        controller.on_congestion_event(now + Duration::from_millis(20), now, false, 1_200);
        controller.on_congestion_event(now + Duration::from_millis(25), now, false, 2_400);
        // ECN mark (`lost_bytes == 0`) adds nothing.
        controller.on_congestion_event(now + Duration::from_millis(30), now, false, 0);

        assert_eq!(rate.take_lost(), 3_600);
        assert_eq!(rate.take_lost(), 0);
    }

    #[test]
    fn residence_is_the_byte_weighted_batch_mean_smoothed_over_batches() {
        let mut residence = Residence::default();
        residence.end_batch();
        assert_eq!(residence.smoothed, None, "an empty batch is no sample");
        residence.add(3_000, Duration::from_millis(40));
        residence.add(1_000, Duration::from_millis(80));
        residence.end_batch();
        assert_eq!(residence.smoothed, Some(Duration::from_millis(50)));
        residence.add(1_000, Duration::from_millis(130));
        residence.end_batch();
        assert_eq!(residence.smoothed, Some(Duration::from_millis(60)));
    }

    #[test]
    fn loss_raises_the_rate_by_at_most_a_quarter_once_samples_suffice() {
        let start = Instant::now();
        let mut delivery = Delivery::new(start);
        delivery.record(start, 9_000, 1_000, 60_000);
        assert_eq!(delivery.share, 1.0, "too few samples to judge");
        delivery.record(start, 45_000, 5_000, 60_000);
        assert!((delivery.share - 0.9).abs() < 1e-9);
        delivery.record(start, 0, 100_000, 60_000);
        assert_eq!(delivery.share, MIN_DELIVERED_SHARE);
    }

    #[test]
    fn samples_older_than_the_delivery_seconds_stop_counting() {
        let start = Instant::now();
        let mut delivery = Delivery::new(start);
        delivery.record(start, 50_000, 50_000, 60_000);
        assert_eq!(delivery.share, MIN_DELIVERED_SHARE);
        let later = start + Duration::from_secs(DELIVERY_SECONDS as u64);
        delivery.record(later, 100_000, 0, 60_000);
        assert_eq!(delivery.share, 1.0);
    }

    #[test]
    fn bbr_runs_until_a_rate_is_agreed_and_the_rate_window_after() {
        let now = Instant::now();
        let rate = Arc::new(SendRate::default());
        let bbr = Arc::new(BbrConfig::default()).build(now, MTU);
        let bbr_window = bbr.window();
        let mut controller = RateControl::new(Arc::clone(&rate), bbr, now, MTU);
        rate.set(25_000_000);
        assert_eq!(
            controller.window(),
            bbr_window,
            "nothing has left flight yet"
        );

        rate.set(0);
        controller.left_flight(now + Duration::from_millis(50), now, 1_200, 0);
        controller.residence.end_batch();
        assert_eq!(controller.window(), bbr_window, "no rate yet: BBR decides");

        rate.set(25_000_000);
        assert_eq!(controller.window(), 2_500_000);
        assert_eq!(controller.clone_box().window(), 2_500_000);
    }

    /// A policer found on one Wi-Fi band says nothing of the next. Lifting
    /// only the published rate at the move left the controller's own copy,
    /// which published it again with the first acknowledgements from the new
    /// path, for the rest of its term and the two probe steps after it.
    #[test]
    fn a_move_to_another_path_starts_the_estimates_over() {
        const RTT: Duration = Duration::from_millis(60);
        let start = Instant::now();
        let rate = Arc::new(SendRate::default());
        let bbr = Arc::new(BbrConfig::default()).build(start, MTU);
        let mut controller = RateControl::new(Arc::clone(&rate), bbr, start, MTU);

        // Twelve round trips delivering 5 MB/s with as much again lost: two
        // lossy intervals at one rate, which is a policer.
        let mut now = start;
        for _ in 0..12 {
            for _ in 0..10 {
                now += RTT / 10;
                controller.policer.acked(now, 30_000, RTT);
                controller.on_end_acks(now, 0, false, None);
            }
            controller.on_congestion_event(now, now - RTT, false, 300_000);
        }
        assert!(
            (4_900_000..=5_100_000).contains(&rate.policed()),
            "policed at the delivered rate: {}",
            rate.policed()
        );
        assert_eq!(rate.share(), MIN_DELIVERED_SHARE);

        let moved = now;
        rate.moved();
        assert_eq!(rate.wire_pacing(), 0, "the socket paces to no rate at once");
        assert_eq!(rate.share(), 1.0);
        // The loss of what was in flight on the path left behind, and the
        // first acknowledgements from the new one.
        now += RTT;
        controller.on_congestion_event(now, moved - RTT / 2, false, 600_000);
        controller.on_end_acks(now, 0, false, None);
        assert_eq!(rate.policed(), 0, "the policer's rate went with its path");
        assert_eq!(controller.policer.policed_rate(), 0);
        assert_eq!(controller.residence.smoothed, None);
        assert_eq!(
            rate.share(),
            1.0,
            "what was lost on the old path is not this path's loss"
        );
        assert_eq!(
            rate.take_lost(),
            12 * 300_000 + 600_000,
            "though it was sent, and a hard cap counts it"
        );
    }

    #[test]
    fn releasing_policing_reseeds_bbr_at_the_clean_probe_window() {
        let now = Instant::now();
        let rate = Arc::new(SendRate::default());
        let bbr = Arc::new(BbrConfig::default()).build(now, MTU);
        let mut controller = RateControl::new(Arc::clone(&rate), bbr, now, MTU);
        controller.left_flight(now + Duration::from_millis(50), now, 12_000, 0);
        controller.residence.end_batch();

        // Simulate transitioning from a 10 MB/s clean probe (policed > 0) back
        // to unrestricted BBR (policer.policed_rate() == 0).
        rate.set_policed(10_000_000);
        controller.sync_policed(now + Duration::from_secs(1));
        assert_eq!(rate.wire_pacing(), 0);
        assert_eq!(
            controller.window(),
            fixed_rate_window(10_000_000, Duration::from_millis(50), MTU),
            "reseeded BBR starts at the last clean probe window"
        );
    }
}
