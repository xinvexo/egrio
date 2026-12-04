//! The stop transaction: restore every capability in reverse order, delete
//! the checkpoint and release the leases, then stop the Core.
use super::*;

impl Runtime {
    pub async fn stop(self: &Arc<Self>) -> Result<RuntimeStopReport, RuntimeStopError> {
        let runtime = self.clone();
        self.try_spawn(async move { runtime.stop_transaction().await })
            .map_err(RuntimeStopError::Task)?
            .await
            .map_err(|error| RuntimeStopError::Task(error.to_string()))?
    }

    pub(super) async fn stop_transaction(&self) -> Result<RuntimeStopReport, RuntimeStopError> {
        let _operation = self.operation.lock().await;
        self.clear_session_loss();
        let _configuration_stop = configuration::ConfigurationStopCompletion(self);
        self.cancel_health_watcher();
        let (initial_state, had_core) = {
            let control = self.control.lock().expect("runtime control mutex");
            (control.state, control.core.is_some())
        };
        if initial_state == RuntimeState::Stopped {
            self.stop_owned_core_after_restore().await?;
            return Ok(RuntimeStopReport {
                generation: self.status().generation,
                changed: false,
                restored: true,
                resources: RuntimeDomainReport::default(),
            });
        }
        if matches!(
            initial_state,
            RuntimeState::Created | RuntimeState::Preparing
        ) {
            self.stop_owned_core_after_restore().await?;
            let mut control = self.control.lock().expect("runtime control mutex");
            control.state = RuntimeState::Stopped;
            let resources = had_core
                .then(|| {
                    RuntimeResourceChange::new(
                        RuntimeResource::Core,
                        RuntimeResourceOutcome::Restored,
                    )
                })
                .into_iter()
                .collect();
            return Ok(RuntimeStopReport {
                generation: control.generation,
                changed: true,
                restored: true,
                resources: RuntimeDomainReport::new(resources),
            });
        }
        let (previous_state, grant, stored, generation) = {
            let mut control = self.control.lock().expect("runtime control mutex");
            if control.state != RuntimeState::Running && control.state != RuntimeState::Degraded {
                return Err(RuntimeStopError::InvalidState(control.state));
            }
            let previous_state = control.state;
            control.state = RuntimeState::Stopping;
            (
                previous_state,
                control.lease_grant.take(),
                control.checkpoint.take(),
                control.generation,
            )
        };
        let mut unwind = TransactionUnwindGuard::new(self, grant, stored);
        let result = self
            .stop_transaction_entered(&mut unwind, previous_state, had_core, generation)
            .await;
        unwind.disarm();
        result
    }

    async fn stop_transaction_entered(
        &self,
        unwind: &mut TransactionUnwindGuard<'_>,
        previous_state: RuntimeState,
        had_core: bool,
        generation: RuntimeGeneration,
    ) -> Result<RuntimeStopReport, RuntimeStopError> {
        let Some(mut stored) = unwind.checkpoint.take() else {
            if let Some(value) = unwind.grant.take() {
                self.lease_coordinator.release(&value);
            }
            self.stop_owned_core_after_restore().await?;
            self.set_state(RuntimeState::Stopped);
            let resources = had_core
                .then(|| {
                    RuntimeResourceChange::new(
                        RuntimeResource::Core,
                        RuntimeResourceOutcome::Restored,
                    )
                })
                .into_iter()
                .collect();
            return Ok(RuntimeStopReport {
                generation,
                changed: true,
                restored: true,
                resources: RuntimeDomainReport::new(resources),
            });
        };

        let mut resources = RuntimeDomainReport::new(
            stored
                .checkpoint
                .capabilities
                .iter()
                .map(|capability| {
                    RuntimeResourceChange::new(
                        resource_for_key(&capability.lease_key),
                        RuntimeResourceOutcome::Restored,
                    )
                })
                .collect(),
        );

        if previous_state == RuntimeState::Degraded
            && stored.checkpoint.phase == CheckpointPhase::RecoveryRequired
        {
            if let Some(value) = unwind.grant.as_ref() {
                self.lease_coordinator.begin_recovery(value);
            }
        }

        // While the Core serves, a restore that fails ends the stop there:
        // what stays applied goes on carrying traffic through the Core, and
        // the stop can be tried again. A host that closed the Core first left
        // a capture nobody reads, which takes the network down with it, so the
        // rest is restored all the same. Either way the checkpoint keeps what
        // could not be restored. Once the platform session has ended, the
        // service behind it has released what it held, and asking it for each
        // capability in turn only waits.
        let core_closed = self.core.packet_device().is_some_and(|device| {
            device.status().state == egrio_core::NativeCoreDeviceState::Closed
        });
        let mut failure = None;
        let mut session_ended = false;
        unwind.checkpoint = Some(stored.clone());
        let mut restored_keys = Vec::new();
        for capability in stored.checkpoint.capabilities.iter().rev() {
            let in_session = capability.lease_key != PlatformLeaseKey::system_proxy();
            if session_ended && in_session {
                continue;
            }
            let failed = match self.restore_capability(capability).await {
                Ok(report) if report.verified => {
                    restored_keys.push(capability.lease_key.clone());
                    continue;
                }
                Ok(_) => RuntimeStopError::Cleanup {
                    message: "capability restore was not verified".into(),
                    capabilities_restored: false,
                },
                Err(error) => RuntimeStopError::Capability(error),
            };
            failure.get_or_insert(failed);
            if !core_closed {
                break;
            }
            session_ended = in_session && self.platform_session_ended().await;
        }
        if let Some(error) = failure {
            let message = error.to_string();
            stored.checkpoint.operation = CheckpointOperation::Stop;
            stored.checkpoint.phase = CheckpointPhase::RecoveryRequired;
            stored
                .checkpoint
                .capabilities
                .retain(|cap| !restored_keys.contains(&cap.lease_key));
            // Extra route/DNS leases belong to the packet capture that installed them.
            let capture_pending = stored
                .checkpoint
                .capabilities
                .iter()
                .any(|cap| cap.lease_key == PlatformLeaseKey::packet_capture());
            stored.checkpoint.leases.retain(|key| {
                stored
                    .checkpoint
                    .capabilities
                    .iter()
                    .any(|cap| &cap.lease_key == key)
                    || (capture_pending
                        && (*key == PlatformLeaseKey::default_route()
                            || *key == PlatformLeaseKey::system_dns()))
            });
            let stored = match self.persist_checkpoint(&stored).await {
                Ok(saved) => {
                    if let Some(held) = unwind.grant.as_ref() {
                        unwind.grant = Some(
                            self.lease_coordinator
                                .shrink(held, saved.checkpoint.leases.clone()),
                        );
                    }
                    saved
                }
                Err(_) => unwind.checkpoint.take().expect("stop checkpoint"),
            };
            self.retain_recovery(unwind.grant.take(), stored, message);
            return Err(error);
        }

        unwind.checkpoint = None;
        let grant = unwind.grant.take();
        if let Err(error) = self.delete_checkpoint_if_present(&stored).await {
            self.retain_recovery(grant, stored, error.to_string());
            return Err(RuntimeStopError::Store(error));
        }
        if let Some(value) = grant {
            self.lease_coordinator.release(&value);
        }

        self.stop_owned_core_after_restore().await?;
        if had_core {
            resources.push(RuntimeResourceChange::new(
                RuntimeResource::Core,
                RuntimeResourceOutcome::Restored,
            ));
        }
        let mut control = self.control.lock().expect("runtime control mutex");
        control.state = RuntimeState::Stopped;
        control.degradation_error = None;
        Ok(RuntimeStopReport {
            generation: control.generation,
            changed: true,
            restored: true,
            resources,
        })
    }
}
