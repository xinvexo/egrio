use std::ptr::null;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::thread::JoinHandle;

use egrio_core::{PacketDevice, PacketInterest, PacketReady, PacketSend, ReceivedPacket};
use egrio_platform_windows::{RawWaitHandle, WindowsRawPacketSession};
use uuid::Uuid;
use windows_sys::Win32::Foundation::{GetLastError, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateWaitableTimerExW, SetEvent, SetWaitableTimer, WaitForMultipleObjects,
    CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, INFINITE, TIMER_ALL_ACCESS,
};

use crate::packet_pump::{
    PacketPump, PacketPumpFault, PacketPumpSignals, NUDGE_DELAY, PIPELINE_WAKE_BYTES,
    PIPELINE_WAKE_PACKETS,
};
use crate::shared_memory::{ChannelLayout, RingConsumer, RingError, RingProducer};

use super::handles::{
    duplicate_for_current_process, DuplicatedPacketHandles, MappedPacketChannel,
    PacketKernelObjects,
};
use super::identity::OwnedHandle;

/// The desktop end of the shared packet rings. Ring operations never block,
/// incoming packets borrow a single session-lifetime scratch buffer via
/// [`PacketDevice::try_recv_with`], outbound batches pipeline at
/// [`PIPELINE_WAKE_BYTES`] and commit via [`PacketDevice::flush_send`], and
/// [`PacketDevice::poll_ready`] parks without heap allocation on a direct
/// event-waiter thread.
#[derive(Debug)]
pub struct RemoteWindowsPacketDevice {
    name: String,
    /// Stopped and joined before event handles or the shared mapping close.
    waiter: PacketEventWaiter,
    rx_data: OwnedHandle,
    tx_space: OwnedHandle,
    rx: RingConsumer,
    tx: RingProducer,
    recv_scratch: Box<[u8]>,
    rx_unsignaled_pkts: usize,
    rx_unsignaled_bytes: usize,
    tx_unsignaled_pkts: usize,
    tx_unsignaled_bytes: usize,
    _channel: MappedPacketChannel,
    /// Keeps the duplicated file-mapping handle alive for the view's lifetime.
    _mapping: OwnedHandle,
    rx_space: OwnedHandle,
    tx_data: OwnedHandle,
}

#[derive(Debug, Default)]
struct EventSlot {
    signaled: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl EventSlot {
    fn notify(&self) {
        let waker = {
            let mut slot = self.waker.lock().unwrap_or_else(PoisonError::into_inner);
            self.signaled.store(true, Ordering::SeqCst);
            slot.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    #[inline]
    fn clear(&self) {
        self.signaled.store(false, Ordering::SeqCst);
    }

    /// Atomically consumes a pending signal (returning `true`) or registers
    /// `waker` to be woken by the next [`Self::notify`].
    fn poll_or_register(&self, waker: &Waker) -> bool {
        if self.signaled.swap(false, Ordering::SeqCst) {
            return true;
        }
        let mut slot = self.waker.lock().unwrap_or_else(PoisonError::into_inner);
        if self.signaled.swap(false, Ordering::SeqCst) {
            return true;
        }
        match slot.as_mut() {
            Some(existing) if existing.will_wake(waker) => {}
            _ => *slot = Some(waker.clone()),
        }
        false
    }
}

/// Dedicated kernel-event waiter for one open packet device: waits on both
/// `rx_data` and `tx_space` in a single `WaitForMultipleObjects` loop and wakes
/// the parked Core task's [`Waker`] directly without routing through a Win32
/// ThreadPool callback worker or allocating per park.
#[derive(Debug)]
struct PacketEventWaiter {
    stop: OwnedHandle,
    rx_slot: Arc<EventSlot>,
    tx_slot: Arc<EventSlot>,
    thread: Option<JoinHandle<()>>,
}

impl PacketEventWaiter {
    fn new() -> Result<Self, String> {
        let stop = OwnedHandle::from_raw(unsafe { CreateEventW(null(), 1, 0, null()) })?;
        Ok(Self {
            stop,
            rx_slot: Arc::default(),
            tx_slot: Arc::default(),
            thread: None,
        })
    }

    fn arm(&mut self, rx_data: &OwnedHandle, tx_space: &OwnedHandle) -> Result<(), String> {
        if self.thread.is_some() {
            return Ok(());
        }
        let stop_h = duplicate_for_current_process(self.stop.raw())?;
        let rx_h = duplicate_for_current_process(rx_data.raw())?;
        let tx_h = duplicate_for_current_process(tx_space.raw())?;
        let rx_slot = Arc::clone(&self.rx_slot);
        let tx_slot = Arc::clone(&self.tx_slot);
        let handle = std::thread::Builder::new()
            .name("egrio-ring-wait".into())
            .spawn(move || loop {
                let handles = [stop_h.raw(), rx_h.raw(), tx_h.raw()];
                match unsafe { WaitForMultipleObjects(3, handles.as_ptr(), 0, INFINITE) } {
                    WAIT_OBJECT_0 => break,
                    v if v == WAIT_OBJECT_0 + 1 => rx_slot.notify(),
                    v if v == WAIT_OBJECT_0 + 2 => tx_slot.notify(),
                    _ => break,
                }
            })
            .map_err(|error| format!("spawn packet ring waiter: {error}"))?;
        self.thread = Some(handle);
        Ok(())
    }
}

impl Drop for PacketEventWaiter {
    fn drop(&mut self) {
        let _ = signal(self.stop.raw());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[derive(Debug)]
pub struct WindowsPacketSession {
    interface_index: u32,
    objects: PacketKernelObjects,
    pump: Option<PacketPump>,
}

impl WindowsPacketSession {
    /// Starts the pump between the Wintun session and the shared rings;
    /// `fault` is called if it stops carrying packets on its own.
    pub fn open(
        session: Box<dyn WindowsRawPacketSession>,
        fault: PacketPumpFault,
    ) -> Result<Self, String> {
        let interface_index = session.interface_index();
        let read_wait = session.read_wait_handle()?;
        let layout = ChannelLayout::standard().map_err(|error| format!("{error:?}"))?;
        let objects = PacketKernelObjects::new(layout, Uuid::new_v4())?;
        let signals = Arc::new(WindowsPacketPumpSignals::new(&objects, read_wait)?);
        let binding = objects.channel().binding();
        let pump = unsafe { PacketPump::start(session, binding, signals, fault) };
        Ok(Self {
            interface_index,
            objects,
            pump: Some(pump),
        })
    }

    pub const fn interface_index(&self) -> u32 {
        self.interface_index
    }

    /// Whether the tunnel carries packets: the pump runs and has not
    /// faulted.
    pub fn carries_packets(&self) -> bool {
        self.pump.as_ref().is_some_and(|pump| !pump.faulted())
    }

    pub fn duplicate_into(
        &self,
        target_process: &OwnedHandle,
    ) -> Result<DuplicatedPacketHandles, String> {
        self.objects.duplicate_into(target_process)
    }

    pub fn stop(&mut self) -> Result<(), String> {
        if let Some(pump) = self.pump.take() {
            pump.stop()?;
        }
        Ok(())
    }
}

impl Drop for WindowsPacketSession {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

/// How long the writer waits before retrying a full Wintun send ring, in
/// 100 ns units: 1 ms.
const SEND_RETRY_100NS: i64 = 10_000;

#[derive(Debug)]
struct WindowsPacketPumpSignals {
    rx_source: OwnedHandle,
    rx_data: OwnedHandle,
    rx_space: OwnedHandle,
    tx_data: OwnedHandle,
    tx_space: OwnedHandle,
    /// The writer's timer: it retries a full Wintun send ring, which signals
    /// no free space, and bounds the wait before nudging the reader. A
    /// high-resolution waitable timer fires on time without the service
    /// raising its timer resolution: since Windows 10 2004 a 1 ms wait in a
    /// process that never called `timeBeginPeriod` lasts a whole default
    /// timer period, about 15.6 ms. A stale signal only shortens one wait.
    writer_timer: OwnedHandle,
    cancelled: OwnedHandle,
    cancelled_flag: AtomicBool,
}

impl WindowsPacketPumpSignals {
    fn new(objects: &PacketKernelObjects, read_wait: RawWaitHandle) -> Result<Self, String> {
        let read_wait = usize::try_from(read_wait.get())
            .map_err(|_| "Wintun read wait handle does not fit usize".to_string())?;
        Ok(Self {
            rx_source: duplicate_for_current_process(read_wait as HANDLE)?,
            rx_data: duplicate_for_current_process(objects.rx_data_handle())?,
            rx_space: duplicate_for_current_process(objects.rx_space_handle())?,
            tx_data: duplicate_for_current_process(objects.tx_data_handle())?,
            tx_space: duplicate_for_current_process(objects.tx_space_handle())?,
            writer_timer: OwnedHandle::from_raw(unsafe {
                CreateWaitableTimerExW(
                    null(),
                    null(),
                    CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
                    TIMER_ALL_ACCESS,
                )
            })?,
            cancelled: OwnedHandle::from_raw(unsafe { CreateEventW(null(), 1, 0, null()) })?,
            cancelled_flag: AtomicBool::new(false),
        })
    }
}

impl WindowsPacketPumpSignals {
    /// Arms the writer's timer `delay_100ns` from now.
    fn arm_writer_timer(&self, delay_100ns: i64) -> Result<(), String> {
        // A negative due time is relative.
        let due = -delay_100ns;
        if unsafe { SetWaitableTimer(self.writer_timer.raw(), &due, 0, None, null(), 0) } == 0 {
            return Err(last_error());
        }
        Ok(())
    }
}

impl PacketPumpSignals for WindowsPacketPumpSignals {
    fn wait_rx_source(&self) -> Result<(), String> {
        wait_for(self.rx_source.raw(), self.cancelled.raw())
    }

    fn wait_rx_space(&self) -> Result<(), String> {
        wait_for(self.rx_space.raw(), self.cancelled.raw())
    }

    fn wait_tx_data(&self) -> Result<(), String> {
        wait_for(self.tx_data.raw(), self.cancelled.raw())
    }

    fn wait_tx_data_or_nudge(&self) -> Result<bool, String> {
        self.arm_writer_timer(NUDGE_DELAY.as_nanos() as i64 / 100)?;
        let handles = [
            self.cancelled.raw(),
            self.tx_data.raw(),
            self.writer_timer.raw(),
        ];
        match unsafe { WaitForMultipleObjects(3, handles.as_ptr(), 0, INFINITE) } {
            WAIT_OBJECT_0 => Err(ring_error(RingError::Cancelled)),
            value if value == WAIT_OBJECT_0 + 1 => Ok(true),
            value if value == WAIT_OBJECT_0 + 2 => Ok(false),
            _ => Err(last_error()),
        }
    }

    fn wait_tx_send_space(&self) -> Result<(), String> {
        self.arm_writer_timer(SEND_RETRY_100NS)?;
        wait_for(self.writer_timer.raw(), self.cancelled.raw())
    }

    fn signal_rx_data(&self) -> Result<(), String> {
        signal(self.rx_data.raw())
    }

    fn signal_tx_space(&self) -> Result<(), String> {
        signal(self.tx_space.raw())
    }

    fn cancelled(&self) -> bool {
        self.cancelled_flag.load(Ordering::Acquire)
    }

    fn cancel(&self) -> Result<(), String> {
        self.cancelled_flag.store(true, Ordering::Release);
        signal(self.cancelled.raw())
    }
}

impl RemoteWindowsPacketDevice {
    pub fn open(name: impl Into<String>, handles: DuplicatedPacketHandles) -> Result<Self, String> {
        let adopted = handles.adopt_raw();
        Self::open_adopted(name, handles.channel_id, handles.mapping_len, adopted)
    }

    pub(super) fn open_adopted(
        name: impl Into<String>,
        channel_id: Uuid,
        mapping_len: u64,
        handles: [Option<OwnedHandle>; 5],
    ) -> Result<Self, String> {
        let [mapping, rx_data, rx_space, tx_data, tx_space] = handles;
        let (Some(mapping), Some(rx_data), Some(rx_space), Some(tx_data), Some(tx_space)) =
            (mapping, rx_data, rx_space, tx_data, tx_space)
        else {
            return Err("invalid duplicated packet channel handle".into());
        };
        let len = usize::try_from(mapping_len)
            .map_err(|_| "packet mapping length does not fit usize".to_string())?;
        let channel = MappedPacketChannel::open(mapping.raw(), len)?;
        let binding = channel.binding();
        if binding.channel_id() != channel_id {
            return Err("packet channel UUID does not match control response".into());
        }
        let max_pkt = binding.layout().max_packet_bytes() as usize;
        let rx = binding.rx_consumer();
        let tx = binding.tx_producer();
        let waiter = PacketEventWaiter::new()?;
        Ok(Self {
            name: name.into(),
            waiter,
            rx_data,
            tx_space,
            rx,
            tx,
            recv_scratch: vec![0_u8; max_pkt].into_boxed_slice(),
            rx_unsignaled_pkts: 0,
            rx_unsignaled_bytes: 0,
            tx_unsignaled_pkts: 0,
            tx_unsignaled_bytes: 0,
            _channel: channel,
            _mapping: mapping,
            rx_space,
            tx_data,
        })
    }

    #[inline]
    fn flush_rx_wake(&mut self) -> Result<(), String> {
        if self.rx_unsignaled_pkts > 0 {
            self.rx_unsignaled_pkts = 0;
            self.rx_unsignaled_bytes = 0;
            if self.rx.producer_needs_wake() {
                signal(self.rx_space.raw())?;
            }
        }
        Ok(())
    }

    #[inline]
    fn flush_tx_wake(&mut self) -> Result<(), String> {
        if self.tx_unsignaled_pkts > 0 {
            self.tx_unsignaled_pkts = 0;
            self.tx_unsignaled_bytes = 0;
            if self.tx.consumer_needs_wake() {
                signal(self.tx_data.raw())?;
            }
        }
        Ok(())
    }

    #[inline]
    fn finish_ready(&self, interest: PacketInterest, clear_rx_slot: bool, clear_tx_slot: bool) {
        if clear_rx_slot {
            self.waiter.rx_slot.clear();
        }
        if clear_tx_slot {
            self.waiter.tx_slot.clear();
        }
        if interest.read {
            self.rx.cancel_consumer_wait();
        }
        if interest.write {
            self.tx.cancel_producer_wait();
        }
    }
}

impl PacketDevice for RemoteWindowsPacketDevice {
    fn name(&self) -> &str {
        &self.name
    }

    fn try_recv(&mut self) -> Result<Option<ReceivedPacket>, String> {
        let mut out = None;
        self.try_recv_with(&mut |packet, udp_segment| {
            out = Some(ReceivedPacket {
                bytes: packet.to_vec(),
                udp_segment,
            });
        })?;
        Ok(out)
    }

    fn try_recv_with(
        &mut self,
        visit: &mut dyn FnMut(&[u8], Option<usize>),
    ) -> Result<bool, String> {
        let len = match self.rx.try_pop_into(&mut self.recv_scratch) {
            Ok(len) => len,
            Err(RingError::WouldBlock) => {
                self.flush_rx_wake()?;
                return Ok(false);
            }
            Err(error) => return Err(ring_error(error)),
        };
        self.rx_unsignaled_pkts += 1;
        self.rx_unsignaled_bytes += len;
        if self.rx_unsignaled_bytes >= PIPELINE_WAKE_BYTES
            || self.rx_unsignaled_pkts >= PIPELINE_WAKE_PACKETS
        {
            self.rx_unsignaled_pkts = 0;
            self.rx_unsignaled_bytes = 0;
            if self.rx.producer_needs_wake() {
                signal(self.rx_space.raw())?;
            }
        }
        visit(&self.recv_scratch[..len], None);
        Ok(true)
    }

    fn try_send(&mut self, packet: &[u8]) -> Result<PacketSend, String> {
        self.try_send_parts(&[packet])
    }

    fn try_send_parts(&mut self, parts: &[&[u8]]) -> Result<PacketSend, String> {
        let len: usize = parts.iter().map(|part| part.len()).sum();
        match self.tx.try_push_parts(parts) {
            Ok(()) => {
                self.tx_unsignaled_pkts += 1;
                self.tx_unsignaled_bytes += len;
                if self.tx_unsignaled_bytes >= PIPELINE_WAKE_BYTES
                    || self.tx_unsignaled_pkts >= PIPELINE_WAKE_PACKETS
                {
                    self.tx_unsignaled_pkts = 0;
                    self.tx_unsignaled_bytes = 0;
                    if self.tx.consumer_needs_wake() {
                        signal(self.tx_data.raw())?;
                    }
                }
                Ok(PacketSend::Sent)
            }
            Err(RingError::WouldBlock) => {
                self.flush_tx_wake()?;
                Ok(PacketSend::Full)
            }
            Err(error) => Err(ring_error(error)),
        }
    }

    fn flush_recv(&mut self) -> Result<(), String> {
        self.flush_rx_wake()
    }

    fn flush_send(&mut self) -> Result<(), String> {
        self.flush_tx_wake()
    }

    fn poll_ready(
        &mut self,
        interest: PacketInterest,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), String>> {
        if let Err(error) = self.flush_tx_wake().and_then(|()| self.flush_rx_wake()) {
            return Poll::Ready(Err(error));
        }
        if !interest.read && !interest.write {
            return Poll::Pending;
        }

        let rx_ready = interest.read && self.rx.has_pending();
        let tx_ready = interest.write && self.tx.is_ready_for_write();
        if rx_ready || tx_ready {
            self.finish_ready(interest, rx_ready, tx_ready);
            return Poll::Ready(Ok(()));
        }

        if interest.read && !self.rx.begin_consumer_wait() {
            self.finish_ready(interest, true, false);
            return Poll::Ready(Ok(()));
        }
        if interest.write && !self.tx.begin_producer_wait() {
            self.finish_ready(interest, false, true);
            return Poll::Ready(Ok(()));
        }

        if let Err(error) = self.waiter.arm(&self.rx_data, &self.tx_space) {
            self.finish_ready(interest, false, false);
            return Poll::Ready(Err(error));
        }

        let rx_fired = interest.read && self.waiter.rx_slot.poll_or_register(cx.waker());
        let tx_fired = interest.write && self.waiter.tx_slot.poll_or_register(cx.waker());
        if rx_fired || tx_fired {
            self.finish_ready(interest, false, false);
            return Poll::Ready(Ok(()));
        }

        Poll::Pending
    }

    fn ready(&mut self, interest: PacketInterest) -> PacketReady<'_> {
        PacketReady::poll_device(self, interest)
    }
}

fn signal(handle: HANDLE) -> Result<(), String> {
    if unsafe { SetEvent(handle) } == 0 {
        Err(last_error())
    } else {
        Ok(())
    }
}

fn wait_for(event: HANDLE, cancelled: HANDLE) -> Result<(), String> {
    let handles = [cancelled, event];
    match unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) } {
        WAIT_OBJECT_0 => Err(ring_error(RingError::Cancelled)),
        value if value == WAIT_OBJECT_0 + 1 => Ok(()),
        _ => Err(last_error()),
    }
}

fn ring_error(error: RingError) -> String {
    format!("shared packet ring failed: {error:?}")
}

fn last_error() -> String {
    std::io::Error::from_raw_os_error(unsafe { GetLastError() } as i32).to_string()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use windows_sys::Win32::System::Threading::{
        GetCurrentProcessId, OpenProcess, PROCESS_DUP_HANDLE,
    };

    use super::*;

    fn device_pair() -> (PacketKernelObjects, RemoteWindowsPacketDevice) {
        let objects =
            PacketKernelObjects::new(ChannelLayout::new(2, 64, 64).unwrap(), Uuid::from_u128(9))
                .unwrap();
        let this_process = OwnedHandle::from_raw(unsafe {
            OpenProcess(PROCESS_DUP_HANDLE, 0, GetCurrentProcessId())
        })
        .unwrap();
        let handles = objects.duplicate_into(&this_process).unwrap();
        let device = RemoteWindowsPacketDevice::open("test-ring", handles).unwrap();
        (objects, device)
    }

    const READ: PacketInterest = PacketInterest {
        read: true,
        write: false,
    };
    const WRITE: PacketInterest = PacketInterest {
        read: false,
        write: true,
    };
    const BOTH: PacketInterest = PacketInterest {
        read: true,
        write: true,
    };

    #[tokio::test]
    async fn service_rx_signal_wakes_a_parked_reader() {
        let (objects, mut device) = device_pair();
        assert_eq!(device.try_recv().unwrap(), None);
        let mut rx_producer = objects.channel().binding().rx_producer();
        let waiter = tokio::spawn(async move {
            device.ready(READ).await.unwrap();
            let mut slice_copy = Vec::new();
            let got = device
                .try_recv_with(&mut |bytes, seg| {
                    assert!(seg.is_none());
                    slice_copy.extend_from_slice(bytes);
                })
                .unwrap();
            assert!(got);
            (device, slice_copy)
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiter.is_finished(), "an empty ring parks the reader");
        rx_producer.try_push(&[0x45, 1, 2]).unwrap();
        signal(objects.rx_data_handle()).unwrap();
        let (_device, packet) = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("RX event wakes the reader")
            .unwrap();
        assert_eq!(packet, vec![0x45, 1, 2]);
    }

    #[tokio::test]
    async fn a_full_tx_ring_reports_full_without_blocking_until_space_returns() {
        let (objects, mut device) = device_pair();
        assert_eq!(device.try_send(&[1; 16]).unwrap(), PacketSend::Sent);
        assert_eq!(device.try_send(&[2; 16]).unwrap(), PacketSend::Sent);
        assert_eq!(device.try_send(&[3; 16]).unwrap(), PacketSend::Full);
        let mut tx_consumer = objects.channel().binding().tx_consumer();
        let pending = tx_consumer.try_peek().unwrap();
        tx_consumer.commit_peek(&pending);
        signal(objects.tx_space_handle()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), device.ready(WRITE))
            .await
            .expect("TX space event wakes the writer")
            .unwrap();
        assert_eq!(device.try_send(&[3; 16]).unwrap(), PacketSend::Sent);
    }

    #[tokio::test]
    async fn ready_on_both_interests_never_leaves_dangling_wait_flags() {
        let (objects, mut device) = device_pair();
        let binding = objects.channel().binding();
        let mut rx_producer = binding.rx_producer();
        let mut tx_consumer = binding.tx_consumer();

        // Fill TX so write is NOT ready, while RX IS ready.
        assert_eq!(device.try_send(&[1; 16]).unwrap(), PacketSend::Sent);
        assert_eq!(device.try_send(&[2; 16]).unwrap(), PacketSend::Sent);
        rx_producer.try_push(&[9; 4]).unwrap();

        device.ready(BOTH).await.unwrap();
        // Draining TX down to its low watermark (0 bytes when `payload_capacity == max_packet_bytes`)
        // must NOT observe a dangling `producer_waiting` flag.
        let _ = tx_consumer.try_pop().unwrap();
        assert!(!tx_consumer.producer_needs_wake());
        let _ = tx_consumer.try_pop().unwrap();
        assert!(!tx_consumer.producer_needs_wake());
        let _ = device.try_recv().unwrap();

        // Empty RX so read is NOT ready, while TX IS ready (at low watermark).
        device.ready(BOTH).await.unwrap();
        // Pushing to RX must NOT observe a dangling `consumer_waiting` flag.
        rx_producer.try_push(&[8; 4]).unwrap();
        assert!(!rx_producer.consumer_needs_wake());
        let _ = device.try_recv().unwrap();

        // Fill TX while RX is empty so `ready(BOTH)` genuinely parks on BOTH
        // wait flags, then wake via RX and verify neither TX wait flag nor a
        // stale RX event permit remains behind.
        assert_eq!(device.try_send(&[3; 16]).unwrap(), PacketSend::Sent);
        assert_eq!(device.try_send(&[4; 16]).unwrap(), PacketSend::Sent);
        let waiter = tokio::spawn(async move {
            device.ready(BOTH).await.unwrap();
            device
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiter.is_finished());
        rx_producer.try_push(&[7; 4]).unwrap();
        assert!(rx_producer.consumer_needs_wake());
        signal(objects.rx_data_handle()).unwrap();
        let mut device = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("RX wake completes parked BOTH wait")
            .unwrap();
        let _ = tx_consumer.try_pop().unwrap();
        let _ = tx_consumer.try_pop().unwrap();
        assert!(!tx_consumer.producer_needs_wake());
        let _ = device.try_recv().unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(30), device.ready(READ))
                .await
                .is_err(),
            "waking via rx_ready must consume rx_slot signal so next park sleeps"
        );
    }

    #[tokio::test]
    async fn a_park_that_loses_its_select_keeps_the_wakeup() {
        let (objects, mut device) = device_pair();
        // The pump drops the ready future when another branch wins; the wait
        // stays armed and its signal must reach the next park.
        assert!(
            tokio::time::timeout(Duration::from_millis(20), device.ready(READ))
                .await
                .is_err()
        );
        signal(objects.rx_data_handle()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), device.ready(READ))
            .await
            .expect("the earlier armed wait delivered the signal")
            .unwrap();
    }

    #[tokio::test]
    async fn a_fired_wait_rearms_for_the_next_park() {
        let (objects, mut device) = device_pair();
        for round in 0..3 {
            signal(objects.rx_data_handle()).unwrap();
            tokio::time::timeout(Duration::from_secs(2), device.ready(READ))
                .await
                .unwrap_or_else(|_| panic!("round {round}: signal wakes the park"))
                .unwrap();
            // Consumed: without a new signal the next park stays parked.
            assert!(
                tokio::time::timeout(Duration::from_millis(30), device.ready(READ))
                    .await
                    .is_err(),
                "round {round}: a consumed signal must not wake again"
            );
        }
    }
}
