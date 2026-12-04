//! The platform session's connection health: the watcher that degrades the
//! Runtime when the session behind its capabilities ends.
use super::*;

impl Runtime {
    /// Changes once for each platform session that ends under the applied
    /// capabilities: the connection-health port reports a lost service, or
    /// the packet data plane exits on its own (the service or the OS tunnel
    /// ended it). A host recovers by readying the platform and reloading:
    /// the degraded reload restores only what lived in that session and
    /// keeps the rest, unless a transaction met the loss first.
    pub fn subscribe_session_loss(&self) -> tokio::sync::watch::Receiver<u64> {
        self.session_loss.subscribe()
    }

    /// Ends the session-loss exemption: once a transaction touches the
    /// capabilities, nothing vouches that the retained ones are untouched.
    pub(super) fn clear_session_loss(&self) {
        self.control
            .lock()
            .expect("runtime control mutex")
            .session_lost = false;
    }

    /// Whether the platform session has ended. A Runtime without the
    /// connection-health port applies its capabilities in this process,
    /// where no session ends under them.
    pub(super) async fn platform_session_ended(&self) -> bool {
        let Some(health) = self.ports.connection_health.as_ref() else {
            return false;
        };
        tokio::select! {
            biased;
            () = health.wait_disconnected() => true,
            () = std::future::ready(()) => false,
        }
    }

    pub(super) fn sync_health_watcher(self: &Arc<Self>) {
        let should_watch = {
            let mut control = self.control.lock().expect("runtime control mutex");
            control.session_end_announced = false;
            control.state == RuntimeState::Running && spec_uses_platform_session(&control.spec)
        };
        if should_watch {
            self.start_health_watcher();
        } else {
            self.cancel_health_watcher();
        }
    }

    pub(super) fn start_health_watcher(self: &Arc<Self>) {
        let Some(health) = self.ports.connection_health.clone() else {
            return;
        };
        let mut slot = self.health_task.lock().expect("health task mutex");
        if let Some(previous) = slot.take() {
            previous.task.abort();
        }
        let watcher_id = self
            .next_health_watcher_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let runtime = Arc::downgrade(self);
        let task = self.spawn(async move {
            health.wait_disconnected().await;
            if let Some(runtime) = runtime.upgrade() {
                runtime.degrade_after_disconnect(watcher_id).await;
            }
        });
        *slot = Some(HealthWatcher {
            id: watcher_id,
            task,
        });
    }

    pub(super) fn cancel_health_watcher(&self) {
        if let Some(watcher) = self.health_task.lock().expect("health task mutex").take() {
            watcher.task.abort();
        }
    }

    pub(super) async fn degrade_after_disconnect(&self, watcher_id: u64) {
        let _operation = self.operation.lock().await;
        {
            let mut slot = self.health_task.lock().expect("health task mutex");
            if slot.as_ref().is_none_or(|watcher| watcher.id != watcher_id) {
                return;
            }
            *slot = None;
        }
        self.lose_session(SessionEnd::Disconnected).await;
    }

    /// Takes the end of the platform session behind the Runtime's
    /// capabilities, under the operation lock, and tells the host of it
    /// once. A Running Runtime degrades first: its checkpoint asks for
    /// recovery, and what it applied outside the session is vouched for
    /// untouched. A Runtime that a transaction degraded, having met the loss
    /// before any watcher, stays as the transaction left it: that touched
    /// the capabilities, so nothing is vouched for.
    pub(super) async fn lose_session(&self, end: SessionEnd) {
        // The data plane of a lost service is still to be stopped; one that
        // exited on its own says why.
        let (stop_data_plane, mut errors) = match end {
            SessionEnd::Disconnected => (true, Vec::new()),
            SessionEnd::PacketTaskExited(message) => (false, vec![message]),
        };
        let stored = {
            let mut control = self.control.lock().expect("runtime control mutex");
            if control.session_end_announced || !spec_uses_platform_session(&control.spec) {
                return;
            }
            match control.state {
                RuntimeState::Running => {}
                RuntimeState::Degraded => {
                    control.session_end_announced = true;
                    drop(control);
                    self.session_loss
                        .send_modify(|losses| *losses = losses.wrapping_add(1));
                    return;
                }
                _ => return,
            }
            control.session_end_announced = true;
            control.state = RuntimeState::Degraded;
            // With the state: a status read while the checkpoint is being
            // written shows the Runtime degraded and what its data plane
            // said, never the one without the other.
            control.degradation_error = errors.first().cloned();
            control.session_lost = true;
            let stored = control.checkpoint.clone();
            if let (Some(grant), Some(stored)) = (control.lease_grant.as_ref(), stored.as_ref()) {
                self.lease_coordinator
                    .mark_recovery_required(grant, stored.checkpoint.id);
            }
            stored
        };
        if stop_data_plane {
            if let Err(error) = self.stop_packet_task().await {
                errors.push(error.to_string());
            }
        }
        if let Some(mut stored) = stored {
            stored.checkpoint.phase = CheckpointPhase::RecoveryRequired;
            match self
                .checkpoint_store
                .replace(stored.revision, stored.checkpoint.clone())
                .await
            {
                Ok(replaced) => stored = replaced,
                Err(error) => errors.push(error.to_string()),
            }
            self.control
                .lock()
                .expect("runtime control mutex")
                .checkpoint = Some(stored);
        }
        self.control
            .lock()
            .expect("runtime control mutex")
            .degradation_error = (!errors.is_empty()).then(|| errors.join("; "));
        self.session_loss
            .send_modify(|losses| *losses = losses.wrapping_add(1));
    }
}

/// How the platform session was seen to end.
pub(super) enum SessionEnd {
    /// The connection-health port reported the service gone.
    Disconnected,
    /// The packet data plane exited on its own, with what it said.
    PacketTaskExited(String),
}

fn spec_uses_platform_session(spec: &RuntimeSpec) -> bool {
    spec.platform.packet_capture.is_some()
        || spec.platform.route.is_some()
        || spec.platform.dns.is_some()
        || spec.platform.firewall.is_some()
}
