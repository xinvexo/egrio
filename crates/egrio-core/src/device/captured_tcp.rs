//! The captured TCP flows of a device: the engine of each capture queue,
//! the packets injected into it, the streams it accepts, and the DNS it
//! serves over TCP on the tunnel's own resolver address.

use super::*;
use crate::packet::tcp::PacketBuf;

pub(super) enum TcpBatchItem {
    BorrowedAck(std::ops::Range<usize>),
    Owned(CapturedPacket, Option<usize>),
}

impl NativeCoreDevice {
    /// Capture queue `queue`'s TCP engine, creating it and its accept loop on
    /// first use. Must run inside a tokio runtime — true for every packet
    /// entrypoint; the accept loop and the relays of the engine's flows run
    /// on the caller's.
    ///
    /// Returns `None` once the device is closing or closed. Creation is
    /// otherwise a resurrection: `close()` clears the engines exactly once, so
    /// an engine created after that point would never be shut down, and its
    /// accept loop would run for the rest of the device's life, silently,
    /// since the closed registry refuses every flow it accepts.
    pub(super) fn ensure_packet_tcp(&self, queue: PacketQueue) -> Option<Arc<PacketTcp>> {
        if NativeCoreCaptureConfig::validate_mtu(self.capture_mtu()).is_err()
            || queue.index >= queue.count
        {
            return None;
        }
        let mut engines = self
            .inner
            .packet_tcp
            .lock()
            .expect("native core packet TCP engines");
        if let Some(existing) = engines.get(queue) {
            return Some(existing);
        }
        // Checked under the engines lock, and `close()` clears the engines
        // under that same lock after publishing `Closing`, so the two cannot
        // interleave into a post-close create.
        if matches!(
            *self.inner.state.lock().expect("native core device state"),
            NativeCoreDeviceState::Closing | NativeCoreDeviceState::Closed
        ) {
            return None;
        }
        // The engines of a capture with another number of queues end, with
        // their flows: those flows' packets went with that capture.
        let retired = if engines.count == queue.count {
            Vec::new()
        } else {
            let retired = engines.take_all();
            engines.count = queue.count;
            engines.queues.resize_with(queue.count, || None);
            retired
        };
        let share = (queue.count > 1).then(|| QueueShare {
            queue: queue.index,
            holders: Arc::clone(
                engines
                    .holders
                    .get_or_insert_with(|| Arc::new(FlowHolders::new(queue.count))),
            ),
        });
        let (accept_tx, mut accept_rx) = tokio::sync::mpsc::unbounded_channel();
        let engine = TcpEngine::new(
            self.inner.snapshot.load().capture.mtu,
            accept_tx,
            Arc::clone(&self.inner.packet_tcp_active),
            share,
        );
        let tcp = Arc::new(PacketTcp {
            wake: engine.wake(),
            engine: Mutex::new(engine),
            forwarded: Mutex::default(),
            retired: AtomicBool::new(false),
        });
        // The loop belongs to the engine, not to a route epoch: it ends when
        // the engine goes (its channel closes) or the device does. Each flow
        // pins the snapshot current when the engine hands it over, under the
        // admission lock as every session does: a policy update holds that
        // lock while it swaps the snapshot, and a flow handed over meanwhile
        // joins the epoch the update opened with the update's policy.
        let device = Arc::downgrade(&self.inner);
        let lifetime = self.inner.sessions.lifetime.clone();
        tokio::spawn(async move {
            loop {
                let stream = tokio::select! {
                    biased;
                    _ = lifetime.cancelled() => break,
                    stream = accept_rx.recv() => match stream { Some(stream) => stream, None => break },
                };
                if stream.is_closed() {
                    continue;
                }
                let Some(inner) = device.upgrade() else {
                    break;
                };
                tokio::spawn(
                    Self { inner }.tracked_session(|runtime| {
                        Self::serve_captured_tcp_stream(runtime, stream)
                    }),
                );
            }
        });
        engines.queues[queue.index] = Some(Arc::clone(&tcp));
        // Under the engines lock, which forwarding takes, so a flow placed
        // on this queue finds its engine.
        if let Some(holders) = &engines.holders {
            holders.open(queue.index);
        }
        drop(engines);
        for old in retired {
            old.engine().shutdown();
        }
        Some(tcp)
    }

    pub(super) fn inject_captured_tcp_batch(
        &self,
        tcp: &PacketTcp,
        ack_arena: &[u8],
        items: impl IntoIterator<Item = TcpBatchItem>,
    ) {
        if tcp.retired.load(Ordering::Acquire) {
            return;
        }
        let now = std::time::Instant::now();
        let foreign = {
            let mut engine = tcp.engine();
            for item in items {
                match item {
                    TcpBatchItem::BorrowedAck(range) => {
                        engine.on_packet_buf(
                            PacketBuf::Borrowed(&ack_arena[range]),
                            crate::attribution::ClientOwner::Known(None),
                            None,
                            now,
                        );
                    }
                    TcpBatchItem::Owned(packet, prefer) => {
                        engine.on_packet_buf(
                            PacketBuf::OwnedVec(packet.bytes),
                            packet.process,
                            prefer,
                            now,
                        );
                    }
                }
            }
            engine.take_foreign()
        };
        self.forward_tcp(foreign);
    }

    /// Hands segments to the engines holding their flows and wakes their
    /// pumps. A segment whose engine has ended is dropped with it, and one
    /// its engine holds no more room for is dropped too; a SYN dropped
    /// either way gives back the place it took on that queue, where no
    /// flow of its will ever end.
    pub(super) fn forward_tcp(&self, foreign: Vec<ForeignSegment>) {
        if foreign.is_empty() {
            return;
        }
        let engines = self
            .inner
            .packet_tcp
            .lock()
            .expect("native core packet TCP engines");
        for segment in foreign {
            let held = engines
                .queues
                .get(segment.queue)
                .and_then(Option::as_ref)
                .is_some_and(|tcp| {
                    let held = tcp
                        .forwarded
                        .lock()
                        .expect("captured TCP forwarded segments")
                        .push(segment.packet, segment.process);
                    tcp.wake.notify.notify_one();
                    held
                });
            if let (false, Some(key), Some(holders)) = (held, segment.placed, &engines.holders) {
                holders.release(&key, segment.queue);
            }
        }
    }

    /// One accepted captured flow, end to end. Virtual-DNS targets are served
    /// by the DNS engine over the stream; everything else goes through the
    /// same enrich → route → dial → relay pipeline as any inbound listener,
    /// so the session registry (connection table, kill switch and byte
    /// accounting) covers TUN flows with no parallel
    /// bookkeeping. The flow's task holds its relay alone: the setup runs in
    /// an allocation of its own (`inbound/dispatch.rs`).
    fn serve_captured_tcp_stream(
        runtime: NativeCoreRuntime,
        stream: CapturedTcpStream,
    ) -> impl std::future::Future<Output = ()> + Send + 'static {
        run_stream(Box::pin(Self::prepare_captured_tcp_stream(runtime, stream)))
    }

    /// The setup of one captured flow, up to its dialed upstream: `None`
    /// when the flow ended here, answered (a DNS query over TCP), reset (a
    /// destination that is never dialed) or refused by the pipeline.
    async fn prepare_captured_tcp_stream(
        runtime: NativeCoreRuntime,
        mut stream: CapturedTcpStream,
    ) -> Option<EstablishedStream> {
        if stream.is_closed() {
            return None;
        }
        let target_addr = stream.target_addr();
        let hijack = &runtime.capture().dns_hijack;
        if hijack.captures_tcp_destination(target_addr.ip(), Some(target_addr.port())) {
            let process = stream.process().cloned();
            let device = runtime.into_device_or_ephemeral();
            let _ = crate::dns::tcp::serve(&device, &mut stream, process.as_deref(), None).await;
            return None;
        }
        // A fake-range destination with no live mapping is a stale resolver
        // cache from an earlier capture session, and the capture
        // interface's own subnet is never dialed out the physical uplink:
        // reset the client at once instead.
        let destination_ip = target_addr.ip();
        if runtime.capture().is_interface_destination(destination_ip)
            || (runtime.fake_dns_domain_for_ip(destination_ip).is_none()
                && runtime.is_stale_fake_target(destination_ip))
        {
            stream.reset_handle().reset();
            return None;
        }

        let process = stream.take_owner();
        let source = stream.client_addr();
        let reset = stream.reset_handle();
        let accepted = AcceptedStream {
            inbound: "tun",
            user: None,
            process,
            target: ConnectTarget {
                // Keep the capture destination for diagnostics. The shared
                // enrich stage recovers a fake-IP domain before routing
                // and dialing.
                host: destination_ip.into(),
                port: target_addr.port(),
            },
            io: Box::new(stream),
            replies: InboundReplyPlan::default(),
            // A flow refused, undialable or ended by Core is reset, as a
            // server refusing or aborting the connection would.
            reset: Some(crate::inbound::acceptor::StreamReset::Captured(reset)),
        };
        prepare_accepted_stream(runtime, Some(source), accepted)
            .await
            .ok()?
            .established()
    }

    /// Resets every captured flow toward its client, failing its relay, and
    /// wakes the pumps to write the resets. The engines stay with their
    /// accept loops: they are the capture's, and the flows they accept next
    /// route under the policy current then. A client that only waits (a
    /// download, a request it has sent) would otherwise learn nothing until
    /// its own timeout: it sends no segment for the engine to answer with a
    /// reset.
    pub(super) fn reset_packet_tcp(&self) {
        let engines: Vec<_> = self
            .inner
            .packet_tcp
            .lock()
            .expect("native core packet TCP engines")
            .queues
            .iter()
            .flatten()
            .cloned()
            .collect();
        for tcp in engines {
            tcp.engine().reset_all();
            tcp.wake.notify.notify_one();
        }
    }

    /// Takes out every engine and ends their flows at once, whoever still
    /// holds them: the device closes, after its capture has ended and the
    /// pump has reset the flows toward their clients.
    pub(super) fn retire_packet_tcp(&self) {
        let retired = self
            .inner
            .packet_tcp
            .lock()
            .expect("native core packet TCP engines")
            .take_all();
        for tcp in retired {
            tcp.engine().shutdown();
        }
    }

    /// The engine of a capture with one queue, if it has been made.
    #[cfg(test)]
    pub(super) fn packet_tcp_engine(&self) -> Option<Arc<PacketTcp>> {
        self.inner
            .packet_tcp
            .lock()
            .expect("native core packet TCP engines")
            .get(PacketQueue::ONLY)
    }

    /// How many queues' engines are up.
    #[cfg(test)]
    pub(super) fn packet_tcp_engines_up(&self) -> usize {
        self.inner
            .packet_tcp
            .lock()
            .expect("native core packet TCP engines")
            .queues
            .iter()
            .flatten()
            .count()
    }
}
