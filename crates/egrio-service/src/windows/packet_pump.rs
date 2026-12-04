use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

use egrio_platform_windows::{RawPacketSend, WindowsRawPacketSession};

use crate::shared_memory::{ChannelBinding, RingError};

#[cfg(test)]
#[path = "packet_pump_tests.rs"]
mod tests;

pub trait PacketPumpSignals: Send + Sync + std::fmt::Debug {
    fn wait_rx_source(&self) -> Result<(), String>;
    fn wait_rx_space(&self) -> Result<(), String>;
    fn wait_tx_data(&self) -> Result<(), String>;
    /// Waits for TX data at most [`NUDGE_DELAY`]; `true` when data arrived.
    fn wait_tx_data_or_nudge(&self) -> Result<bool, String>;
    fn wait_tx_send_space(&self) -> Result<(), String>;
    fn signal_rx_data(&self) -> Result<(), String>;
    fn signal_tx_space(&self) -> Result<(), String>;
    fn cancelled(&self) -> bool;
    fn cancel(&self) -> Result<(), String>;
}

/// How long the writer, after the TX ring drained, waits for more packets
/// before nudging the raw session's reader (see
/// [`WindowsRawPacketSession::nudge_reader`]).
pub const NUDGE_DELAY: std::time::Duration = std::time::Duration::from_millis(1);

/// Called once, with the worker's error, when a worker stops on a fault
/// rather than on `stop`: the tunnel no longer carries packets.
pub type PacketPumpFault = Box<dyn Fn(&str) + Send + Sync>;

#[derive(Debug)]
pub struct PacketPump {
    signals: Arc<dyn PacketPumpSignals>,
    fault: Arc<FaultReport>,
    rx: Option<JoinHandle<Result<(), String>>>,
    tx: Option<JoinHandle<Result<(), String>>>,
}

struct FaultReport {
    faulted: AtomicBool,
    report: PacketPumpFault,
}

impl FaultReport {
    fn raise(&self, outcome: &Result<(), String>) {
        if let Err(error) = outcome {
            if !self.faulted.swap(true, Ordering::AcqRel) {
                (self.report)(error);
            }
        }
    }
}

impl std::fmt::Debug for FaultReport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FaultReport")
            .field("faulted", &self.faulted)
            .finish_non_exhaustive()
    }
}

impl PacketPump {
    /// Start the service-side raw-session ↔ shared-ring bridge.
    ///
    /// # Safety
    /// The mapping behind `channel` must remain valid until `stop` has joined
    /// both workers. RX and TX ownership must remain SPSC for that duration.
    ///
    /// The session is shared (`&self`) between the two workers with no lock:
    /// the reader owns the receive direction and the writer owns the send
    /// direction, and Wintun's send/receive primitives are each documented
    /// thread-safe for exactly this single-reader/single-writer split.
    pub unsafe fn start(
        session: Box<dyn WindowsRawPacketSession>,
        channel: ChannelBinding,
        signals: Arc<dyn PacketPumpSignals>,
        fault: PacketPumpFault,
    ) -> Self {
        let fault = Arc::new(FaultReport {
            faulted: AtomicBool::new(false),
            report: fault,
        });
        let session: SharedSession = Arc::from(session);
        let rx_session = session.clone();
        let rx_signals = signals.clone();
        let rx_fault = fault.clone();
        let rx_channel = channel;
        let rx = std::thread::spawn(move || {
            // A worker parked in a wait when `stop` cancels returns a
            // `Cancelled` ring error, not `Ok`; that is the normal stop path,
            // so any error observed after cancellation is swallowed. A real
            // fault (no cancel in flight) is reported and still propagates.
            let outcome = rx_worker(&rx_session, &rx_signals, &rx_channel);
            if rx_signals.cancelled() {
                Ok(())
            } else {
                rx_fault.raise(&outcome);
                outcome
            }
        });

        let tx_session = session;
        let tx_signals = signals.clone();
        let tx_fault = fault.clone();
        let tx_channel = channel;
        let tx = std::thread::spawn(move || {
            let outcome = tx_worker(&tx_session, &tx_signals, &tx_channel);
            if tx_signals.cancelled() {
                Ok(())
            } else {
                tx_fault.raise(&outcome);
                outcome
            }
        });

        Self {
            signals,
            fault,
            rx: Some(rx),
            tx: Some(tx),
        }
    }

    /// Whether a worker stopped on a fault.
    pub fn faulted(&self) -> bool {
        self.fault.faulted.load(Ordering::Acquire)
    }

    /// Stops and joins both workers. A fault was reported when it happened;
    /// the pump it stopped is stopped all the same.
    pub fn stop(mut self) -> Result<(), String> {
        self.signals.cancel()?;
        let rx = join(self.rx.take());
        let tx = join(self.tx.take());
        if self.faulted() {
            return Ok(());
        }
        match (rx, tx) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
            (Err(rx), Err(tx)) => Err(format!("RX worker: {rx}; TX worker: {tx}")),
        }
    }
}

type SharedSession = Arc<dyn WindowsRawPacketSession>;

/// Byte watermark (just below Wintun's 65,535-byte max packet) at which an
/// in-flight burst checks and wakes a parked peer immediately so full 65k MTU
/// segments pipeline across cores on packet #1 while smaller segments (9k MTU,
/// 16 KiB upload MSS, or 52 B ACKs) coalesce into one ~60 KiB batch wakeup.
pub const PIPELINE_WAKE_BYTES: usize = 60 * 1024;
pub const PIPELINE_WAKE_PACKETS: usize = 32;

fn rx_worker(
    session: &SharedSession,
    signals: &Arc<dyn PacketPumpSignals>,
    channel: &ChannelBinding,
) -> Result<(), String> {
    let mut ring = channel.rx_producer();
    let mut queued_packets = 0usize;
    let mut queued_bytes = 0usize;
    loop {
        if signals.cancelled() {
            return Ok(());
        }
        let mut pushed_len = None;
        let received = session.receive_with(&mut |packet: &[u8]| loop {
            match ring.try_push(packet) {
                Ok(()) => {
                    pushed_len = Some(packet.len());
                    return Ok(());
                }
                Err(RingError::WouldBlock) if signals.cancelled() => {
                    return Err(ring_error(RingError::Cancelled));
                }
                Err(RingError::WouldBlock) => {
                    if queued_packets > 0 {
                        queued_packets = 0;
                        queued_bytes = 0;
                        if ring.consumer_needs_wake() {
                            signals.signal_rx_data()?;
                        }
                    }
                    if ring.begin_producer_wait() {
                        signals.wait_rx_space()?;
                    }
                }
                Err(error) => return Err(ring_error(error)),
            }
        });
        if let Some(len) = pushed_len {
            queued_packets += 1;
            queued_bytes += len;
        }
        match received {
            Ok(true) => {
                if queued_bytes >= PIPELINE_WAKE_BYTES || queued_packets >= PIPELINE_WAKE_PACKETS {
                    queued_packets = 0;
                    queued_bytes = 0;
                    if ring.consumer_needs_wake() {
                        signals.signal_rx_data()?;
                    }
                }
            }
            Ok(false) => {
                if queued_packets > 0 {
                    queued_packets = 0;
                    queued_bytes = 0;
                    if ring.consumer_needs_wake() {
                        signals.signal_rx_data()?;
                    }
                }
                signals.wait_rx_source()?;
            }
            Err(error) => {
                if queued_packets > 0 && ring.consumer_needs_wake() {
                    let _ = signals.signal_rx_data();
                }
                return Err(error);
            }
        }
    }
}

fn tx_worker(
    session: &SharedSession,
    signals: &Arc<dyn PacketPumpSignals>,
    channel: &ChannelBinding,
) -> Result<(), String> {
    let mut ring = channel.tx_consumer();
    // Whether packets went out since the reader was last nudged.
    let mut nudge_due = false;
    let mut drained_packets = 0usize;
    let mut drained_bytes = 0usize;
    loop {
        if signals.cancelled() {
            return Ok(());
        }
        let pending = match ring.try_peek() {
            Ok(packet) => packet,
            Err(RingError::WouldBlock) => {
                if drained_packets > 0 {
                    drained_packets = 0;
                    drained_bytes = 0;
                    if ring.producer_needs_wake() {
                        signals.signal_tx_space()?;
                    }
                }
                if ring.begin_consumer_wait() {
                    if !nudge_due {
                        signals.wait_tx_data()?;
                    } else if !signals.wait_tx_data_or_nudge()? {
                        // A full ring means the reader is busy anyway.
                        session.nudge_reader()?;
                        nudge_due = false;
                    }
                }
                continue;
            }
            Err(error) => return Err(ring_error(error)),
        };
        let pkt_len = pending.len();
        // Copied straight from the shared ring into Wintun's send ring.
        let sent = session.try_send_with(pkt_len, &mut |packet| {
            ring.copy_peeked(&pending, packet);
        })?;
        match sent {
            RawPacketSend::Sent => {
                ring.commit_peek(&pending);
                nudge_due = true;
                drained_packets += 1;
                drained_bytes += pkt_len;
                if drained_bytes >= PIPELINE_WAKE_BYTES || drained_packets >= PIPELINE_WAKE_PACKETS
                {
                    drained_packets = 0;
                    drained_bytes = 0;
                    if ring.producer_needs_wake() {
                        signals.signal_tx_space()?;
                    }
                }
            }
            RawPacketSend::Backpressured => {
                if drained_packets > 0 {
                    drained_packets = 0;
                    drained_bytes = 0;
                    if ring.producer_needs_wake() {
                        signals.signal_tx_space()?;
                    }
                }
                signals.wait_tx_send_space()?;
            }
        }
    }
}

fn join(worker: Option<JoinHandle<Result<(), String>>>) -> Result<(), String> {
    worker
        .expect("packet pump worker")
        .join()
        .map_err(|_| "packet pump worker panicked".to_string())?
}

fn ring_error(error: RingError) -> String {
    format!("shared packet ring failed: {error:?}")
}
