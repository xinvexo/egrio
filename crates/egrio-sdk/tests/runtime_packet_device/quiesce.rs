use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use egrio_core::{PacketDevice, PacketInterest, PacketReady, PacketSend};
use egrio_runtime::{
    CapabilityCheckpoint, CapabilityFuture, CapabilityOperationReport, CheckpointStore, IpPrefix,
    PacketCapture, PacketCaptureOpen, PacketCaptureSettings, RuntimeState,
};
use egrio_sdk::{EgrioSdk, InMemoryCheckpointStore, InMemoryPlatform};
use tokio::sync::Notify;

use super::{
    captured_ipv4_tcp_packet, eventually, packet_spec, FatalOnDropCapture, RecordingCapture,
    TestCoreConfig,
};

#[tokio::test]
async fn quiescing_capture_joins_the_packet_pump_before_closing_core() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let platform = Arc::new(InMemoryPlatform::with_event_log(events.clone()));
    let store = Arc::new(InMemoryCheckpointStore::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .platform(platform.clone())
        .packet_capture(Arc::new(RecordingCapture::new(platform, events.clone())))
        .core_config(Arc::new(TestCoreConfig("quiesce-capture")))
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(packet_spec()).await.unwrap();
    runtime.start().await.unwrap();
    assert!(eventually(|| events.lock().unwrap().contains(&"device.ready")).await);

    runtime.quiesce_core().await.unwrap();
    assert_eq!(events.lock().unwrap().last(), Some(&"device.stop"));

    runtime
        .stop()
        .await
        .expect("quiesced capture restores cleanly");
    assert_eq!(runtime.status().state, RuntimeState::Stopped);
    assert!(store.list_unresolved().await.unwrap().is_empty());
}

#[tokio::test]
async fn quiescing_capture_preserves_a_real_packet_failure_during_stop() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let capture = Arc::new(FatalOnDropCapture::new());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .packet_capture(capture)
        .core_config(Arc::new(TestCoreConfig("quiesce-capture-failure")))
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(packet_spec()).await.unwrap();
    runtime.start().await.unwrap();

    let error = runtime
        .quiesce_core()
        .await
        .expect_err("quiesce must report a real device failure during stop");
    assert!(error.contains("shared packet ring failed: Cancelled"));
    assert!(runtime
        .apply_core_with(|| panic!("failed quiesce must leave Core closed"))
        .await
        .is_err());

    // Once recorded, the exited worker must not prevent verified OS restore.
    runtime.stop().await.unwrap();
    assert!(store.list_unresolved().await.unwrap().is_empty());
}

/// Captures one SYN into the TCP engine, then blocks the shutdown RST flush in
/// `device.ready(writable)` until released so a cancelled `quiesce_core` caller
/// is observed mid-join on the real `run_packet_queues` path.
#[derive(Debug)]
struct PausedStopCapture {
    inner: InMemoryPlatform,
    /// Where the captured flow goes: a loopback listener that completes the
    /// handshake and never reads, so the relay lives until the stop whatever
    /// the host's network does with an address the test made up.
    upstream: std::net::TcpListener,
    syn_accepted: Arc<Notify>,
    stopping: Arc<Notify>,
    release: Arc<Notify>,
}

impl Default for PausedStopCapture {
    fn default() -> Self {
        Self {
            inner: InMemoryPlatform::default(),
            upstream: std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(),
            syn_accepted: Arc::default(),
            stopping: Arc::default(),
            release: Arc::default(),
        }
    }
}

#[derive(Debug)]
struct PausedStopDevice {
    upstream_port: u16,
    syn_pending: bool,
    paused_rst_once: bool,
    syn_accepted: Arc<Notify>,
    stopping: Arc<Notify>,
    release: Arc<Notify>,
}

impl PacketDevice for PausedStopDevice {
    fn name(&self) -> &str {
        "paused-stop-device"
    }

    fn try_recv(&mut self) -> Result<Option<egrio_core::ReceivedPacket>, String> {
        if self.syn_pending {
            self.syn_pending = false;
            return Ok(Some(
                captured_ipv4_tcp_packet(
                    Ipv4Addr::new(10, 0, 0, 2),
                    Ipv4Addr::LOCALHOST,
                    54_000,
                    self.upstream_port,
                    1_000,
                    0,
                    0x02,
                    &[],
                )
                .into(),
            ));
        }
        Ok(None)
    }

    fn try_send(&mut self, _packet: &[u8]) -> Result<PacketSend, String> {
        Ok(PacketSend::Sent)
    }

    fn try_send_parts(&mut self, parts: &[&[u8]]) -> Result<PacketSend, String> {
        let flags = parts
            .first()
            .and_then(|head| head.get(33))
            .copied()
            .unwrap_or(0);
        if flags & 0x12 == 0x12 {
            self.syn_accepted.notify_one();
            return Ok(PacketSend::Sent);
        }
        if flags & 0x04 != 0 && !self.paused_rst_once {
            self.paused_rst_once = true;
            return Ok(PacketSend::Full);
        }
        Ok(PacketSend::Sent)
    }

    fn ready(&mut self, interest: PacketInterest) -> PacketReady<'_> {
        if interest.write && !interest.read {
            let stopping = Arc::clone(&self.stopping);
            let release = Arc::clone(&self.release);
            return PacketReady::boxed(async move {
                stopping.notify_one();
                release.notified().await;
                Ok(())
            });
        }
        PacketReady::pending()
    }
}

impl PacketCapture for PausedStopCapture {
    fn prepare<'a>(
        &'a self,
        settings: &'a PacketCaptureSettings,
    ) -> CapabilityFuture<'a, CapabilityCheckpoint> {
        self.inner.prepare(settings)
    }

    fn open<'a>(
        &'a self,
        settings: &'a PacketCaptureSettings,
        queues: usize,
    ) -> CapabilityFuture<'a, PacketCaptureOpen> {
        let syn_accepted = Arc::clone(&self.syn_accepted);
        let stopping = Arc::clone(&self.stopping);
        let release = Arc::clone(&self.release);
        let upstream_port = self.upstream.local_addr().unwrap().port();
        Box::pin(async move {
            let mut opened = self.inner.open(settings, queues).await?;
            opened.queues = vec![Box::new(PausedStopDevice {
                upstream_port,
                syn_pending: true,
                paused_rst_once: false,
                syn_accepted,
                stopping,
                release,
            })];
            Ok(opened)
        })
    }

    fn restore<'a>(
        &'a self,
        checkpoint: &'a CapabilityCheckpoint,
    ) -> CapabilityFuture<'a, CapabilityOperationReport> {
        self.inner.restore(checkpoint)
    }

    fn update_prefixes<'a>(
        &'a self,
        excluded: &'a [IpPrefix],
        fake_ip: &'a [IpPrefix],
    ) -> CapabilityFuture<'a, CapabilityOperationReport> {
        self.inner.update_prefixes(excluded, fake_ip)
    }
}

#[tokio::test]
async fn cancelling_the_quiesce_caller_keeps_packet_join_and_core_close_owned() {
    let store = Arc::new(InMemoryCheckpointStore::new());
    let capture = Arc::new(PausedStopCapture::default());
    let sdk = EgrioSdk::builder()
        .checkpoint_store(store.clone())
        .packet_capture(capture.clone())
        .core_config(Arc::new(TestCoreConfig("cancel-quiesce-caller")))
        .build()
        .unwrap();
    let runtime = sdk.create_runtime(packet_spec()).await.unwrap();
    runtime.start().await.unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        capture.syn_accepted.notified(),
    )
    .await
    .expect("TCP SYN enters the packet engine");

    let caller = tokio::spawn({
        let runtime = runtime.clone();
        async move { runtime.quiesce_core().await }
    });
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        capture.stopping.notified(),
    )
    .await
    .expect("quiesce requests packet stop");
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    capture.release.notify_one();

    runtime.stop().await.unwrap();
    assert_eq!(runtime.status().state, RuntimeState::Stopped);
    assert!(store.list_unresolved().await.unwrap().is_empty());
}
