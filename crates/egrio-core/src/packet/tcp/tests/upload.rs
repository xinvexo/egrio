//! A client's upload as its stack sends it. A sender avoids silly windows
//! (RFC 9293 section 3.8.6.2.1): of more data than the window takes it sends
//! a segment only when that is a full one or half the largest window it was
//! ever offered, and otherwise waits for a window update or for its persist
//! timer -- five seconds at the least on macOS (`TCPTV_PERSMIN`, XNU
//! `bsd/netinet/tcp_timer.h`), 200 ms and backing off on Linux
//! (`tcp_probe0_base`). The engine must not leave such a client a window it
//! does not send into once the relay has taken what it sent.
//!
//! The turns here run in the pump's order: the engine acknowledges a batch
//! of segments in the turn they arrive, before the relay reads them, so the
//! acknowledgement advertises the limit less the batch still queued, and
//! only what the relay's reads call for follows it.

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

use super::*;

/// The segment a local client sends: the one the engine offers, since the
/// capture device carries more and no timestamps are negotiated.
const SEGMENT: usize = MAX_OFFERED_MSS;

/// Everything the engine has to send now, for whichever client.
fn emitted(harness: &mut Harness) -> Vec<Received> {
    harness.engine.attend(harness.now);
    let mut out = Vec::new();
    harness
        .engine
        .emit(harness.now, usize::MAX, &mut |segment: OutSegment| {
            out.push(segment.to_vec())
        });
    out.iter()
        .map(|packet| segment::parse(packet).expect("the engine sends valid segments"))
        .collect()
}

/// A local socket on the capture device, sending as XNU's `tcp_output` and
/// Linux's `tcp_write_xmit` do: a segment goes out when it is a full one
/// (`len >= t_maxseg`; `tcp_snd_wnd_test`), when it is half the largest
/// window the peer offered (`len >= max_sndwnd / 2`; `tcp_bound_to_half_wnd`
/// cuts the segment to that), or when it ends what the application wrote.
struct Uploader {
    port: u16,
    server: u32,
    /// SND.NXT, and SND.UNA whenever the client decides: the engine
    /// acknowledges every segment in the turn it arrives.
    seq: u32,
    /// The right edge of the window the engine offered.
    edge: u32,
    /// The largest window the engine offered.
    max_window: usize,
    stream: CapturedTcpStream,
}

impl Uploader {
    /// Opens a flow from `port` as a local socket does: the device's MSS,
    /// window scaling and SACK.
    fn open(harness: &mut Harness, port: u16) -> Self {
        let mut syn = harness.segment(1000, 0, SYN, 65535);
        syn.local = SocketAddr::new(harness.client.ip(), port);
        syn.mss = Some(65495);
        syn.window_scale = Some(6);
        syn.sack_permitted = true;
        harness.send(&syn, &[]);
        let syn_ack = emitted(harness)
            .into_iter()
            .find(|seg| seg.target.port() == port && seg.has(SYN))
            .expect("a SYN|ACK");
        assert_eq!(syn_ack.options.mss, Some(SEGMENT as u16));
        let stream = harness
            .accept
            .try_recv()
            .expect("the SYN surfaces a stream");
        // The window of a SYN is not scaled.
        let window = usize::from(syn_ack.window);
        let mut uploader = Self {
            port,
            server: syn_ack.seq.0.wrapping_add(1),
            seq: 1001,
            edge: 1001_u32.wrapping_add(window as u32),
            max_window: window,
            stream,
        };
        uploader.send(harness, 0, ACK);
        uploader.hear(harness);
        uploader
    }

    /// Opens a flow from `port` and uploads until the engine has offered it
    /// `window`.
    fn with_window(harness: &mut Harness, port: u16, window: usize) -> Self {
        let mut uploader = Self::open(harness, port);
        for _ in 0..64 {
            if uploader.usable() >= window {
                return uploader;
            }
            uploader.turn(harness);
        }
        panic!("the window never reached {window}");
    }

    /// What the window still takes.
    fn usable(&self) -> usize {
        self.edge.wrapping_sub(self.seq) as usize
    }

    fn send(&mut self, harness: &mut Harness, len: usize, flags: u8) {
        let mut segment = harness.segment(self.seq, self.server, flags, 2048);
        segment.local = SocketAddr::new(harness.client.ip(), self.port);
        harness.send(&segment, &vec![3; len]);
        self.seq = self.seq.wrapping_add(len as u32);
    }

    /// Takes the engine's segments for this client; returns how many.
    fn hear(&mut self, harness: &mut Harness) -> usize {
        let mut heard = 0;
        for seg in emitted(harness)
            .iter()
            .filter(|seg| seg.target.port() == self.port)
        {
            let window = usize::from(seg.window) << CAPTURE_WINDOWS.shift;
            let edge = seg.ack.0.wrapping_add(window as u32);
            assert!(
                edge.wrapping_sub(self.edge) < u32::MAX / 2,
                "the right edge moved left"
            );
            self.edge = edge;
            self.max_window = self.max_window.max(window);
            heard += 1;
        }
        heard
    }

    /// A write of `len` bytes that the window takes whole: it goes out on
    /// its own, as the last buffer of a write on an idle connection does.
    fn write(&mut self, harness: &mut Harness, len: usize) {
        assert!(len <= self.usable());
        self.send(harness, len, ACK | PSH);
    }

    /// Whether the client holds back a write larger than its window: the
    /// window takes neither a full segment nor half the largest one offered.
    fn held(&self) -> bool {
        let usable = self.usable();
        usable < SEGMENT && usable < self.max_window / 2
    }

    /// Sends every segment the stack sends now of a write larger than the
    /// window; returns the bytes.
    fn output(&mut self, harness: &mut Harness) -> usize {
        let mut sent = 0;
        while !self.held() {
            let len = self.usable().min(SEGMENT);
            if len == 0 {
                break;
            }
            self.send(harness, len, ACK);
            sent += len;
        }
        sent
    }

    /// One turn of the pump: the client sends what its stack lets it, the
    /// engine acknowledges the batch, the relay takes it, and the engine
    /// sends what the relay's reads call for. Returns the bytes sent.
    fn turn(&mut self, harness: &mut Harness) -> usize {
        let sent = self.output(harness);
        self.hear(harness);
        let _ = read_available(&mut self.stream);
        self.hear(harness);
        sent
    }

    /// Uploads for `turns` turns, each of which has to move data and leave
    /// the client a window it sends into; returns the bytes uploaded.
    fn upload(&mut self, harness: &mut Harness, turns: usize) -> usize {
        let mut uploaded = 0;
        for turn in 0..turns {
            let sent = self.turn(harness);
            assert!(
                sent > 0 && !self.held(),
                "turn {turn}: the client sent {sent} bytes and is left a window of {}, \
                 with the relay's queue empty and {} the largest window it was offered: \
                 it waits for its persist timer",
                self.usable(),
                self.max_window
            );
            uploaded += sent;
        }
        uploaded
    }
}

/// An upload that earned a large window, then a burst of new connections (a
/// browser restoring its tabs): each counts as receiving for a second, and
/// the share of the budget falls under two segments. The window the upload
/// is left then has to be one it sends into: left 12 384 bytes of a 20 971
/// byte share, more than half of it, the engine sent no update, and the
/// client, which had been offered 1 MiB, waited for its persist timer.
#[test]
fn a_burst_of_connections_leaves_an_upload_a_window_it_sends_into() {
    let mut harness = Harness::new();
    let mut upload = Uploader::with_window(&mut harness, 53123, 1024 * 1024);
    let _burst: Vec<Uploader> = (0..199)
        .map(|index| Uploader::open(&mut harness, 20000 + index))
        .collect();
    assert_eq!(harness.engine.budget.receiving(), 200);

    // A short write went out on its own, so the stream is off the segment
    // grid; then the application writes more than the window takes.
    upload.write(&mut harness, 4000);
    upload.upload(&mut harness, 64);

    // The burst is over a second later: the upload earns its window back.
    harness.advance(Duration::from_secs(2));
    assert_eq!(harness.engine.budget.receiving(), 0);
    upload.upload(&mut harness, 16);
    assert!(upload.usable() >= 512 * 1024, "{}", upload.usable());
}

/// Four uploads that earned the largest window hold the whole budget in
/// promises, so a fifth that had gone quiet and uploads again is held to its
/// floor: one segment, which it has to be able to send into whatever window
/// it was left.
#[test]
fn an_upload_held_to_its_floor_keeps_a_window_it_sends_into() {
    let mut harness = Harness::new();
    let mut upload = Uploader::with_window(&mut harness, 53123, 1024 * 1024);
    // The upload pauses: after a second its promise leaves the budget.
    harness.advance(Duration::from_secs(2));
    assert_eq!(harness.engine.budget.receiving(), 0);
    let _busy: Vec<Uploader> = (0..4)
        .map(|index| Uploader::with_window(&mut harness, 30000 + index, 1024 * 1024))
        .collect();
    assert_eq!(harness.engine.budget.promised, CAPTURE_WINDOWS.budget);

    upload.write(&mut harness, 4000);
    upload.upload(&mut harness, 64);
}

/// Past 256 receiving flows a share of the budget is under one segment (the
/// peers of a peer-to-peer client, a crawler's connections). An upload that
/// was offered more keeps a window of one segment all the same: offered its
/// share, it moved one window per persist timeout, 14 KiB in five seconds.
#[test]
fn an_upload_among_hundreds_of_receiving_flows_keeps_moving() {
    let mut harness = Harness::new();
    let mut upload = Uploader::with_window(&mut harness, 53123, 1024 * 1024);
    let mut others: Vec<Uploader> = (0..299)
        .map(|index| Uploader::open(&mut harness, 20000 + index))
        .collect();
    upload.write(&mut harness, 4000);
    let mut uploaded = 0;
    // Five seconds, each of the others sending a small request twice a
    // second.
    for tick in 0..50 {
        if tick % 5 == 0 {
            for other in &mut others {
                other.write(&mut harness, 64);
                let _ = read_available(&mut other.stream);
            }
            upload.hear(&mut harness);
            assert_eq!(harness.engine.budget.receiving(), 300);
        }
        uploaded += upload.upload(&mut harness, 1);
        harness.advance(Duration::from_millis(100));
    }
    assert!(uploaded >= 50 * SEGMENT, "{uploaded} bytes in five seconds");
}

/// A SYN|ACK sent again offers no less than the first did: a client that
/// heard the first is established and takes nothing from the copy, an old
/// duplicate to it, so it sends into the first window. Here hundreds of
/// receiving flows cut the share under the starting window before the
/// SYN|ACK goes out again.
#[test]
fn a_retransmitted_syn_ack_keeps_the_window_the_first_offered() {
    let mut harness = Harness::new();
    let port = 53123;
    let mut syn = harness.segment(1000, 0, SYN, 65535);
    syn.local = SocketAddr::new(harness.client.ip(), port);
    syn.mss = Some(65495);
    syn.window_scale = Some(6);
    syn.sack_permitted = true;
    harness.send(&syn, &[]);
    let syn_ack = |harness: &mut Harness| {
        emitted(harness)
            .into_iter()
            .find(|seg| seg.target.port() == port && seg.has(SYN))
    };
    let first = syn_ack(&mut harness).expect("a SYN|ACK");
    // The window of a SYN is not scaled.
    let window = usize::from(first.window);
    let server = first.seq.0.wrapping_add(1);
    let mut stream = harness
        .accept
        .try_recv()
        .expect("the SYN surfaces a stream");

    // The client's ACK is lost while 300 other flows start receiving.
    let mut others: Vec<Uploader> = (0..300)
        .map(|index| Uploader::open(&mut harness, 20000 + index))
        .collect();
    harness.advance(Duration::from_millis(900));
    for other in &mut others {
        other.write(&mut harness, 64);
        let _ = read_available(&mut other.stream);
    }
    // The offered window counts this flow among the receiving ones too.
    assert_eq!(harness.engine.budget.receiving(), 301);
    harness.advance(Duration::from_millis(200));
    let again = syn_ack(&mut harness).expect("the SYN|ACK again");
    assert!(
        usize::from(again.window) >= window,
        "the SYN|ACK offered {window}, then {}",
        again.window
    );

    // The client heard the first SYN|ACK and fills its window.
    let mut segment = harness.segment(1001, server, ACK, 2048);
    segment.local = SocketAddr::new(harness.client.ip(), port);
    harness.send(&segment, &vec![5; window]);
    let ack = emitted(&mut harness)
        .into_iter()
        .filter(|seg| seg.target.port() == port)
        .last()
        .expect("the bytes are acknowledged");
    assert_eq!(ack.ack, Seq(1001 + window as u32));
    assert_eq!(read_available(&mut stream).0.len(), window);
}

/// A request that leaves the client a window it still sends into draws no
/// update of its own: the acknowledgement is all the client hears, however
/// little of the window the request used.
#[test]
fn a_short_request_draws_no_window_update() {
    let mut harness = Harness::new();
    let mut client = Uploader::open(&mut harness, 53123);
    client.write(&mut harness, 517);
    assert_eq!(client.hear(&mut harness), 1, "the request is acknowledged");
    assert_eq!(read_available(&mut client.stream).0.len(), 517);
    assert_eq!(
        client.hear(&mut harness),
        0,
        "the client holds a window it sends into"
    );
    assert!(!client.held());
}

/// One upload alone, from its first window, with the relay taking the bytes
/// in any pattern: whenever the relay has taken everything, the client holds
/// a window it sends into.
#[test]
fn a_lone_upload_always_has_a_window_it_sends_into() {
    for seed in 0..8u64 {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut harness = Harness::new();
        let mut upload = Uploader::open(&mut harness, 53123);
        let mut cx = context();
        for round in 0..200 {
            if rng.random_bool(0.2) {
                // A write that ends on its own, off the segment grid.
                let len = rng.random_range(1..SEGMENT).min(upload.usable());
                if len > 0 {
                    upload.write(&mut harness, len);
                }
            }
            upload.output(&mut harness);
            upload.hear(&mut harness);
            // The relay takes some of what is queued, in pieces.
            for _ in 0..rng.random_range(0..6) {
                let limit = rng.random_range(1..=64 * 1024);
                let _ = upload.stream.poll_read_chunk(&mut cx, limit);
                if rng.random_bool(0.5) {
                    upload.hear(&mut harness);
                    upload.output(&mut harness);
                    upload.hear(&mut harness);
                }
            }
            // Then all of it.
            let _ = read_available(&mut upload.stream);
            upload.hear(&mut harness);
            assert!(
                !upload.held(),
                "seed {seed} round {round}: a window of {} with the relay's queue empty, \
                 the largest offered {}",
                upload.usable(),
                upload.max_window
            );
            if rng.random_bool(0.3) {
                harness.advance(Duration::from_millis(rng.random_range(1..120)));
            }
        }
    }
}

/// A hotspot client (1460-byte MSS) whose window is closed under a large
/// cap still waits for receiver SWS avoidance's step before a window update
/// goes out: freeing a single 1460-byte segment does not wake the engine
/// when the cap has room for a full step.
#[test]
fn a_small_mss_client_under_a_large_cap_waits_for_the_sws_step() {
    let mut harness = Harness::new();
    let mut syn = harness.segment(1000, 0, SYN, 65535);
    syn.mss = Some(1460);
    syn.window_scale = Some(6);
    syn.sack_permitted = true;
    harness.send(&syn, &[]);
    let syn_ack = harness.sent().remove(0).seg;
    let server = syn_ack.seq.0.wrapping_add(1);
    let mut stream = harness.accept.try_recv().unwrap();
    harness.send(&harness.segment(1001, server, ACK, 2048), &[]);
    harness.drain();

    // Grow the window to the cap so further delivery does not grow it again.
    let (mut seq, window) = harness.grow_window_to(server, 1001, 1024 * 1024, &mut stream);
    // Fill the window with 1460-byte segments until less than one segment
    // remains open, without letting the relay drain yet.
    let mut remaining = window;
    while remaining >= 1460 {
        harness.send(&harness.segment(seq, server, ACK, 2048), &[7; 1460]);
        seq = seq.wrapping_add(1460);
        remaining -= 1460;
    }
    let ack = emitted(&mut harness)
        .pop()
        .expect("the fill is acknowledged");
    let advertised = usize::from(ack.window) << CAPTURE_WINDOWS.shift;
    assert!(advertised < 1460, "window left under one client segment");

    // Reading one 1460-byte segment is not enough for the SWS step.
    let mut cx = context();
    let mut drained = 0;
    while drained < 1460 {
        match stream.poll_read_chunk(&mut cx, 1460 - drained) {
            Poll::Ready(Ok(Some(chunk))) => drained += chunk.len(),
            other => panic!("expected queued bytes, got {other:?}"),
        }
    }
    assert!(
        emitted(&mut harness).is_empty(),
        "a single 1460-byte read must not draw a window update under a 1 MiB cap"
    );

    // Draining a full offered MSS (plus scale rounding) does draw one.
    let target = SEGMENT + (advertised - remaining);
    while drained < target {
        match stream.poll_read_chunk(&mut cx, target - drained) {
            Poll::Ready(Ok(Some(chunk))) => drained += chunk.len(),
            other => panic!("expected queued bytes, got {other:?}"),
        }
    }
    let updates = emitted(&mut harness);
    assert_eq!(updates.len(), 1, "reading a full SWS step draws one update");
}
