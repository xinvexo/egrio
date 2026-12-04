//! What a packet pump sends for itself: an established captured flow's
//! datagrams go out on its association's transport without routing, the
//! session table's lock or the session actor.

use super::*;

/// Wakes the drains when a socket the packet pump reads has datagrams: the
/// socket's readiness lists it on the ready hub like a queued response.
pub(crate) struct PumpWake(pub(crate) Arc<ReadySignal>);

impl Wake for PumpWake {
    fn wake(self: Arc<Self>) {
        self.0.raise();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.raise();
    }
}

/// Datagrams the packet pump sent itself, outside the session table's lock;
/// folded into the session's statistics when they are read.
#[derive(Default)]
pub(super) struct PumpSent {
    pub(super) packets: AtomicU64,
    bytes: AtomicU64,
    /// Unix seconds of the latest one.
    pub(super) at_unix: AtomicI64,
}

impl PumpSent {
    pub(super) fn record(&self, packets: u64, bytes: usize, now: i64) {
        self.packets.fetch_add(packets, Ordering::Relaxed);
        self.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        self.at_unix.fetch_max(now, Ordering::Relaxed);
    }

    /// Adds what was counted here to `stats` and starts over, returning the
    /// latest unix second recorded on this socket (`0` if none).
    pub(super) fn fold_into(&self, stats: &mut NativeUdpSession) -> i64 {
        stats.packets_sent += self.packets.swap(0, Ordering::Relaxed);
        stats.bytes_sent += self.bytes.swap(0, Ordering::Relaxed);
        let at = self.at_unix.load(Ordering::Relaxed);
        stats.updated_at_unix = stats.updated_at_unix.max(at);
        at
    }

    pub(super) fn add_to(&self, stats: &mut NativeUdpSession) {
        stats.packets_sent += self.packets.load(Ordering::Relaxed);
        stats.bytes_sent += self.bytes.load(Ordering::Relaxed);
        stats.updated_at_unix = stats
            .updated_at_unix
            .max(self.at_unix.load(Ordering::Relaxed));
    }
}

/// Datagrams drained outside the session table's lock; folded into the
/// session's statistics when read or when the socket leaves the entry.
#[derive(Default)]
pub(super) struct PumpReceived {
    pub(super) packets: AtomicU64,
    bytes: AtomicU64,
    /// Unix seconds of the latest inbound reply (advances bidirectional
    /// `updated_at_unix` without refreshing outbound-only RFC 4787 idle expiry).
    pub(super) at_unix: AtomicI64,
}

impl PumpReceived {
    pub(super) fn record(&self, packets: u64, bytes: usize, now: i64) {
        self.packets.fetch_add(packets, Ordering::Relaxed);
        self.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        self.at_unix.fetch_max(now, Ordering::Relaxed);
    }

    pub(super) fn fold_into(&self, stats: &mut NativeUdpSession) {
        stats.packets_received += self.packets.swap(0, Ordering::Relaxed);
        stats.bytes_received += self.bytes.swap(0, Ordering::Relaxed);
        let at = self.at_unix.load(Ordering::Relaxed);
        stats.updated_at_unix = stats.updated_at_unix.max(at);
    }

    pub(super) fn add_to(&self, stats: &mut NativeUdpSession) {
        stats.packets_received += self.packets.load(Ordering::Relaxed);
        stats.bytes_received += self.bytes.load(Ordering::Relaxed);
        stats.updated_at_unix = stats
            .updated_at_unix
            .max(self.at_unix.load(Ordering::Relaxed));
    }
}

/// A captured flow's datagrams to one destination, which the packet pump
/// sends on its association's transport without routing or the session table's
/// lock: directly when the transport supports [`PumpDatagrams`], or into its
/// actor's bounded mailbox otherwise.
pub(crate) struct PumpUdpSend {
    pub(super) socket: Weak<UdpSessionSocket>,
    pub(super) lease: Arc<IdentityLease>,
    pub(super) to: PumpTo,
    pub(super) target: ConnectTarget,
    /// Whether the association is DIRECT rather than through a proxy.
    pub(super) direct: bool,
    /// For a route through a policy group: the group state version it was
    /// resolved at. The group may choose another member once the version
    /// moves, which the full send path follows.
    pub(super) group: Option<(crate::policy_group::GroupStateTable, u64)>,
}

pub(crate) enum PumpSend {
    Sent,
    /// Enqueued into the session actor's send mailbox: the pump yields at the
    /// end of the batch so the actor drains it.
    Queued,
    /// Lost like any UDP datagram: the socket's buffer or mailbox was full, or
    /// the send failed.
    Dropped,
    /// The association is gone or no longer takes datagrams: route anew.
    Stale,
}

impl PumpUdpSend {
    /// Whether the flow's association is DIRECT rather than through a proxy.
    pub(crate) fn is_direct(&self) -> bool {
        self.direct
    }

    /// Whether this learned flow still points to a live transport under its
    /// pinned policy-group answer. Checked before bypassing process
    /// attribution so a stale entry re-attributes instead of falling into
    /// `handle_inbound` with no process owner.
    pub(crate) fn is_live(&self) -> bool {
        if !self.lease.is_alive() {
            return false;
        }
        let Some(socket) = self.socket.upgrade() else {
            return false;
        };
        if !socket.accepts_sends() {
            return false;
        }
        !self
            .group
            .as_ref()
            .is_some_and(|(groups, version)| groups.version() != *version)
    }

    pub(crate) fn send(&self, table: &UdpSessionTable, payload: &[u8]) -> PumpSend {
        self.send_with(
            table,
            1,
            |datagrams, to| datagrams.try_send(to, payload).map(|()| (1, payload.len())),
            |socket| match socket.send_nowait(self.target.clone(), payload.to_vec()) {
                UdpSendNowait::Enqueued => Ok((1, payload.len())),
                UdpSendNowait::MailboxFull => {
                    Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
                }
                UdpSendNowait::Closed(_) => {
                    Err(std::io::Error::from(std::io::ErrorKind::NotConnected))
                }
            },
        )
    }

    /// Sends a train of datagrams: `segment` payload bytes each, the last one
    /// fewer.
    pub(crate) fn send_train(
        &self,
        table: &UdpSessionTable,
        payload: &[u8],
        segment: usize,
    ) -> PumpSend {
        let step = segment.max(1);
        let offered = payload.len().div_ceil(step).max(1);
        self.send_with(
            table,
            offered,
            |datagrams, to| {
                datagrams
                    .try_send_train(to, payload, segment)
                    .map(|sent| (sent, payload.len().min(sent * step)))
            },
            |socket| {
                let mut sent = 0_usize;
                let mut bytes = 0_usize;
                let chunks = payload
                    .chunks(step)
                    .chain(payload.is_empty().then_some(payload));
                for chunk in chunks {
                    match socket.send_nowait(self.target.clone(), chunk.to_vec()) {
                        UdpSendNowait::Enqueued => {
                            sent += 1;
                            bytes += chunk.len();
                        }
                        UdpSendNowait::MailboxFull if sent == 0 => {
                            return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
                        }
                        UdpSendNowait::Closed(_) if sent == 0 => {
                            return Err(std::io::Error::from(std::io::ErrorKind::NotConnected));
                        }
                        UdpSendNowait::MailboxFull | UdpSendNowait::Closed(_) => break,
                    }
                }
                Ok((sent, bytes))
            },
        )
    }

    /// Sends through the association's transport while the flow may still
    /// use it; `send_direct` or `send_mailbox` reports the datagrams and bytes
    /// it sent, of the `offered` it was given.
    fn send_with(
        &self,
        table: &UdpSessionTable,
        offered: usize,
        send_direct: impl FnOnce(&dyn PumpDatagrams, &PumpTo) -> std::io::Result<(usize, usize)>,
        send_mailbox: impl FnOnce(&UdpSessionSocket) -> std::io::Result<(usize, usize)>,
    ) -> PumpSend {
        if !self.lease.is_alive() {
            return PumpSend::Stale;
        }
        let Some(socket) = self.socket.upgrade() else {
            return PumpSend::Stale;
        };
        if !socket.accepts_sends() {
            return PumpSend::Stale;
        }
        if self
            .group
            .as_ref()
            .is_some_and(|(groups, version)| groups.version() != *version)
        {
            return PumpSend::Stale;
        }
        let (result, queued) = match socket.pump_io.get() {
            Some(datagrams) => (send_direct(datagrams.as_ref(), &self.to), false),
            None => (send_mailbox(&socket), true),
        };
        match result {
            Ok((packets, bytes)) => {
                let now = now_unix();
                self.lease.touch(now);
                socket.pump_sent.record(packets as u64, bytes, now);
                socket
                    .session_counters
                    .total_sent
                    .fetch_add(packets as u64, Ordering::Relaxed);
                if let Some(user) = &socket.user_traffic {
                    user.add_upload(bytes as u64);
                }
                table.volume.add_upload(bytes as u64);
                // A train the transport took only part of: what it left is
                // lost like the datagram a full socket buffer refuses, and
                // counted the same way.
                table.record_send_drops(offered.saturating_sub(packets));
                if queued {
                    PumpSend::Queued
                } else {
                    PumpSend::Sent
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                table.record_send_drops(offered);
                PumpSend::Dropped
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotConnected => PumpSend::Stale,
            Err(error) => {
                table.transport_diagnostics.record_packet_error(
                    &socket.outbound,
                    UdpTransportStage::Send,
                    DatagramError::NativeSocket(error),
                );
                PumpSend::Dropped
            }
        }
    }
}
