use std::alloc::{alloc_zeroed, dealloc, Layout};
use std::collections::VecDeque;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::{PacketPump, PacketPumpSignals};
use crate::shared_memory::{ChannelBinding, ChannelLayout, RingError, CACHE_LINE_BYTES};
use egrio_platform_windows::{RawPacketSend, RawWaitHandle, WindowsRawPacketSession};
use uuid::Uuid;

struct TestChannel {
    base: NonNull<u8>,
    allocation: Layout,
    binding: ChannelBinding,
}

impl TestChannel {
    fn new(layout: ChannelLayout, channel_id: Uuid) -> Self {
        let allocation = Layout::from_size_align(layout.mapping_len(), CACHE_LINE_BYTES).unwrap();
        let base = NonNull::new(unsafe { alloc_zeroed(allocation) }).unwrap();
        let binding = unsafe {
            ChannelBinding::initialize(base.as_ptr(), layout.mapping_len(), layout, channel_id)
        }
        .unwrap();
        Self {
            base,
            allocation,
            binding,
        }
    }

    const fn binding(&self) -> ChannelBinding {
        self.binding
    }
}

impl Drop for TestChannel {
    fn drop(&mut self) {
        unsafe { dealloc(self.base.as_ptr(), self.allocation) }
    }
}

#[derive(Debug)]
struct FakeSession {
    inbound: Arc<Mutex<VecDeque<Vec<u8>>>>,
    outbound: Arc<Mutex<Vec<Vec<u8>>>>,
    send_attempts: Arc<AtomicUsize>,
    nudges: Arc<AtomicUsize>,
}

impl WindowsRawPacketSession for FakeSession {
    fn adapter_name(&self) -> &str {
        "fake-wintun"
    }

    fn interface_index(&self) -> u32 {
        7
    }

    fn receive_with(
        &self,
        deliver: &mut dyn FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<bool, String> {
        let Some(packet) = self.inbound.lock().unwrap().pop_front() else {
            return Ok(false);
        };
        deliver(&packet)?;
        Ok(true)
    }

    fn try_send_with(
        &self,
        len: usize,
        fill: &mut dyn FnMut(&mut [u8]),
    ) -> Result<RawPacketSend, String> {
        if self.send_attempts.fetch_add(1, Ordering::SeqCst) == 0 {
            return Ok(RawPacketSend::Backpressured);
        }
        let mut packet = vec![0; len];
        fill(&mut packet);
        self.outbound.lock().unwrap().push(packet);
        Ok(RawPacketSend::Sent)
    }

    fn nudge_reader(&self) -> Result<RawPacketSend, String> {
        self.nudges.fetch_add(1, Ordering::SeqCst);
        Ok(RawPacketSend::Sent)
    }

    fn read_wait_handle(&self) -> Result<RawWaitHandle, String> {
        Ok(RawWaitHandle::new(0))
    }
}

#[derive(Debug, Default)]
struct PollSignals {
    cancelled: AtomicBool,
}

impl PacketPumpSignals for PollSignals {
    fn wait_rx_source(&self) -> Result<(), String> {
        std::thread::sleep(Duration::from_millis(1));
        Ok(())
    }
    fn wait_rx_space(&self) -> Result<(), String> {
        std::thread::sleep(Duration::from_millis(1));
        Ok(())
    }
    fn wait_tx_data(&self) -> Result<(), String> {
        std::thread::sleep(Duration::from_millis(1));
        Ok(())
    }
    fn wait_tx_data_or_nudge(&self) -> Result<bool, String> {
        std::thread::sleep(Duration::from_millis(1));
        Ok(false)
    }
    fn wait_tx_send_space(&self) -> Result<(), String> {
        std::thread::sleep(Duration::from_millis(1));
        Ok(())
    }
    fn signal_rx_data(&self) -> Result<(), String> {
        Ok(())
    }
    fn signal_tx_space(&self) -> Result<(), String> {
        Ok(())
    }
    fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
    fn cancel(&self) -> Result<(), String> {
        self.cancelled.store(true, Ordering::Release);
        Ok(())
    }
}

#[test]
fn packet_pump_bridges_both_directions_and_retains_tx_during_backpressure() {
    let channel = TestChannel::new(
        ChannelLayout::new(8, 1024, 512).unwrap(),
        Uuid::from_u128(7),
    );
    let inbound = Arc::new(Mutex::new(VecDeque::from([vec![1, 2, 3]])));
    let outbound = Arc::new(Mutex::new(Vec::new()));
    let send_attempts = Arc::new(AtomicUsize::new(0));
    let nudges = Arc::new(AtomicUsize::new(0));
    let session = FakeSession {
        inbound,
        outbound: outbound.clone(),
        send_attempts: send_attempts.clone(),
        nudges: nudges.clone(),
    };
    let signals = Arc::new(PollSignals::default());
    let binding = channel.binding();
    let mut rx_consumer = binding.rx_consumer();
    let mut tx_producer = binding.tx_producer();
    let faults = Arc::new(AtomicUsize::new(0));
    let fault = {
        let faults = faults.clone();
        Box::new(move |_: &str| {
            faults.fetch_add(1, Ordering::SeqCst);
        })
    };
    let pump = unsafe { PacketPump::start(Box::new(session), binding, signals, fault) };

    let deadline = Instant::now() + Duration::from_secs(1);
    let received = loop {
        match rx_consumer.try_pop() {
            Ok(packet) => break packet.packet,
            Err(RingError::WouldBlock) if Instant::now() < deadline => std::thread::yield_now(),
            result => panic!("RX packet not delivered: {result:?}"),
        }
    };
    assert_eq!(received, [1, 2, 3]);

    tx_producer.try_push(&[4, 5, 6]).unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    while outbound.lock().unwrap().is_empty() && Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert_eq!(outbound.lock().unwrap().as_slice(), &[vec![4, 5, 6]]);
    assert!(send_attempts.load(Ordering::SeqCst) >= 2);
    // The pump frees the slot only after the send it observed here.
    let deadline = Instant::now() + Duration::from_secs(1);
    while !tx_producer.is_empty().unwrap() && Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert!(tx_producer.is_empty().unwrap());

    // With nothing more to send, the writer nudges the reader once.
    let deadline = Instant::now() + Duration::from_secs(1);
    while nudges.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        std::thread::yield_now();
    }
    std::thread::sleep(Duration::from_millis(20));
    assert_eq!(nudges.load(Ordering::SeqCst), 1);

    // Stopping is no fault.
    assert!(!pump.faulted());
    pump.stop().unwrap();
    assert_eq!(faults.load(Ordering::SeqCst), 0);
}

/// A Wintun session that ends under the pump (the adapter went away) fails
/// every receive.
#[derive(Debug)]
struct EndedSession;

impl WindowsRawPacketSession for EndedSession {
    fn adapter_name(&self) -> &str {
        "ended-wintun"
    }

    fn interface_index(&self) -> u32 {
        7
    }

    fn receive_with(
        &self,
        _deliver: &mut dyn FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<bool, String> {
        Err("Reached the end of the file. (os error 38)".into())
    }

    fn try_send_with(
        &self,
        _len: usize,
        _fill: &mut dyn FnMut(&mut [u8]),
    ) -> Result<RawPacketSend, String> {
        Err("Reached the end of the file. (os error 38)".into())
    }

    fn nudge_reader(&self) -> Result<RawPacketSend, String> {
        Ok(RawPacketSend::Sent)
    }

    fn read_wait_handle(&self) -> Result<RawWaitHandle, String> {
        Ok(RawWaitHandle::new(0))
    }
}

#[test]
fn a_pump_whose_session_ends_reports_one_fault() {
    let channel = TestChannel::new(
        ChannelLayout::new(8, 1024, 512).unwrap(),
        Uuid::from_u128(8),
    );
    let binding = channel.binding();
    let mut tx_producer = binding.tx_producer();
    let faults = Arc::new(Mutex::new(Vec::new()));
    let fault = {
        let faults = faults.clone();
        Box::new(move |error: &str| faults.lock().unwrap().push(error.to_string()))
    };
    let signals = Arc::new(PollSignals::default());
    let pump = unsafe { PacketPump::start(Box::new(EndedSession), binding, signals, fault) };
    // The writer fails too once it has a packet to send.
    tx_producer.try_push(&[4, 5, 6]).unwrap();

    let deadline = Instant::now() + Duration::from_secs(1);
    while !pump.faulted() && Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert!(pump.faulted());
    std::thread::sleep(Duration::from_millis(20));
    assert_eq!(
        faults.lock().unwrap().as_slice(),
        ["Reached the end of the file. (os error 38)"],
        "reported once, with the error"
    );
    // The fault is reported; stopping the pump it stopped succeeds.
    pump.stop().unwrap();
}

#[test]
fn rx_worker_pipelines_at_byte_watermark_and_coalesces_small_packet_bursts() {
    struct BurstSession {
        step: AtomicUsize,
        signals_before_second_small: Arc<AtomicUsize>,
        signals_before_second_large: Arc<AtomicUsize>,
        rx_signals: Arc<AtomicUsize>,
    }

    impl std::fmt::Debug for BurstSession {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("BurstSession")
        }
    }

    impl WindowsRawPacketSession for BurstSession {
        fn adapter_name(&self) -> &str {
            "burst-wintun"
        }
        fn interface_index(&self) -> u32 {
            7
        }
        fn receive_with(
            &self,
            deliver: &mut dyn FnMut(&[u8]) -> Result<(), String>,
        ) -> Result<bool, String> {
            match self.step.fetch_add(1, Ordering::SeqCst) {
                // Phase 1: two small packets in one Wintun burst coalesce into ONE
                // wakeup at end-of-burst (`Ok(false)`), NOT premature wake on #1.
                0 => {
                    deliver(&[0x45; 64])?;
                    Ok(true)
                }
                1 => {
                    self.signals_before_second_small
                        .store(self.rx_signals.load(Ordering::SeqCst), Ordering::SeqCst);
                    deliver(&[0x45; 64])?;
                    Ok(true)
                }
                2 => Ok(false),
                // Phase 2: a 64 KiB segment (`>= PIPELINE_WAKE_BYTES`) wakes a
                // parked consumer IMMEDIATELY on packet #1 BEFORE packet #2 is
                // pulled so 64 KiB Wintun segments pipeline across cores.
                3 => {
                    deliver(&vec![0x45; 65_535])?;
                    Ok(true)
                }
                4 => {
                    self.signals_before_second_large
                        .store(self.rx_signals.load(Ordering::SeqCst), Ordering::SeqCst);
                    Ok(false)
                }
                _ => Ok(false),
            }
        }
        fn try_send_with(
            &self,
            _len: usize,
            _fill: &mut dyn FnMut(&mut [u8]),
        ) -> Result<RawPacketSend, String> {
            Ok(RawPacketSend::Sent)
        }
        fn nudge_reader(&self) -> Result<RawPacketSend, String> {
            Ok(RawPacketSend::Sent)
        }
        fn read_wait_handle(&self) -> Result<RawWaitHandle, String> {
            Ok(RawWaitHandle::new(0))
        }
    }

    #[derive(Debug, Default)]
    struct CountingSignals {
        cancelled: AtomicBool,
        gate_phase2: AtomicBool,
        rx_signals: Arc<AtomicUsize>,
    }

    impl PacketPumpSignals for CountingSignals {
        fn wait_rx_source(&self) -> Result<(), String> {
            while !self.gate_phase2.load(Ordering::Acquire)
                && !self.cancelled.load(Ordering::Acquire)
            {
                std::thread::sleep(Duration::from_millis(1));
            }
            std::thread::sleep(Duration::from_millis(2));
            Ok(())
        }
        fn wait_rx_space(&self) -> Result<(), String> {
            Ok(())
        }
        fn wait_tx_data(&self) -> Result<(), String> {
            std::thread::sleep(Duration::from_millis(2));
            Ok(())
        }
        fn wait_tx_data_or_nudge(&self) -> Result<bool, String> {
            Ok(false)
        }
        fn wait_tx_send_space(&self) -> Result<(), String> {
            Ok(())
        }
        fn signal_rx_data(&self) -> Result<(), String> {
            self.rx_signals.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn signal_tx_space(&self) -> Result<(), String> {
            Ok(())
        }
        fn cancelled(&self) -> bool {
            self.cancelled.load(Ordering::Acquire)
        }
        fn cancel(&self) -> Result<(), String> {
            self.cancelled.store(true, Ordering::Release);
            Ok(())
        }
    }

    let channel = TestChannel::new(ChannelLayout::standard().unwrap(), Uuid::from_u128(99));
    let binding = channel.binding();
    let mut rx_consumer = binding.rx_consumer();
    assert!(rx_consumer.begin_consumer_wait());

    let rx_signals = Arc::new(AtomicUsize::new(0));
    let signals_before_second_small = Arc::new(AtomicUsize::new(0));
    let signals_before_second_large = Arc::new(AtomicUsize::new(0));
    let session = BurstSession {
        step: AtomicUsize::new(0),
        signals_before_second_small: Arc::clone(&signals_before_second_small),
        signals_before_second_large: Arc::clone(&signals_before_second_large),
        rx_signals: Arc::clone(&rx_signals),
    };
    let signals = Arc::new(CountingSignals {
        cancelled: AtomicBool::new(false),
        gate_phase2: AtomicBool::new(false),
        rx_signals: Arc::clone(&rx_signals),
    });
    let pump = unsafe {
        PacketPump::start(
            Box::new(session),
            binding,
            Arc::clone(&signals) as Arc<dyn PacketPumpSignals>,
            Box::new(|err| panic!("unexpected fault: {err}")),
        )
    };

    let deadline = Instant::now() + Duration::from_secs(1);
    while rx_signals.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert_eq!(
        signals_before_second_small.load(Ordering::SeqCst),
        0,
        "small back-to-back packets must coalesce until end-of-burst or byte watermark"
    );
    assert_eq!(rx_signals.load(Ordering::SeqCst), 1);
    let _ = rx_consumer.try_pop().unwrap();
    let _ = rx_consumer.try_pop().unwrap();

    // Re-arm consumer_waiting and release phase 2 (`65_535`-byte segment).
    assert!(rx_consumer.begin_consumer_wait());
    signals.gate_phase2.store(true, Ordering::Release);

    let deadline = Instant::now() + Duration::from_secs(1);
    while rx_signals.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
        std::thread::yield_now();
    }
    std::thread::sleep(Duration::from_millis(10));
    assert_eq!(
        signals_before_second_large.load(Ordering::SeqCst),
        2,
        "64 KiB segment must wake parked consumer immediately on packet #1 before packet #2 is pulled"
    );
    pump.stop().unwrap();
}
