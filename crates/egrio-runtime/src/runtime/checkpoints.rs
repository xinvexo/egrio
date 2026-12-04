//! Checkpoint persistence for the transactions, and recovery of an
//! unresolved checkpoint a previous process left.
use super::*;

impl Runtime {
    #[doc(hidden)]
    pub async fn recover_checkpoint(
        ports: RuntimePorts,
        lease_coordinator: Arc<PlatformLeaseCoordinator>,
        checkpoint_store: Arc<dyn CheckpointStore>,
        grant: &LeaseGrant,
        mut stored: StoredCheckpoint,
    ) -> Result<RuntimeRecoveryReport, RuntimeRecoveryError> {
        lease_coordinator.begin_recovery(grant);
        stored.checkpoint.operation = CheckpointOperation::Recover;
        stored.checkpoint.phase = CheckpointPhase::Restoring;
        stored = match checkpoint_store
            .replace(stored.revision, stored.checkpoint.clone())
            .await
        {
            Ok(value) => value,
            Err(error) => {
                lease_coordinator.mark_recovery_required(grant, stored.checkpoint.id);
                return Err(RuntimeRecoveryError::Store(error));
            }
        };

        let mut unsupported_error: Option<CapabilityError> = None;
        let mut restored_resources = Vec::new();
        for capability in stored.checkpoint.capabilities.clone().iter().rev() {
            let recovery_error = match restore_checkpoint(&ports, capability).await {
                Ok(report) if report.verified => {
                    restored_resources.push(RuntimeResourceChange::new(
                        resource_for_key(&capability.lease_key),
                        RuntimeResourceOutcome::Restored,
                    ));
                    continue;
                }
                Ok(_) => {
                    RuntimeRecoveryError::Cleanup("capability recovery was not verified".into())
                }
                Err(error) if error.code == crate::CapabilityErrorCode::UnsupportedCheckpoint => {
                    unsupported_error.get_or_insert(error);
                    continue;
                }
                Err(error) => RuntimeRecoveryError::Capability(error),
            };
            stored.checkpoint.phase = CheckpointPhase::RecoveryRequired;
            let stored = checkpoint_store
                .replace(stored.revision, stored.checkpoint.clone())
                .await
                .unwrap_or(stored);
            lease_coordinator.mark_recovery_required(grant, stored.checkpoint.id);
            return Err(recovery_error);
        }
        if let Some(error) = unsupported_error {
            match checkpoint_store
                .set_aside_unsupported(stored.checkpoint.id, stored.revision)
                .await
            {
                Ok(Some(_)) => {
                    lease_coordinator.release(grant);
                    restored_resources.reverse();
                    return Ok(RuntimeRecoveryReport {
                        checkpoint_id: stored.checkpoint.id,
                        restored: false,
                        resources: RuntimeDomainReport::new(restored_resources),
                    });
                }
                Ok(None) => {
                    stored.checkpoint.phase = CheckpointPhase::RecoveryRequired;
                    let stored = checkpoint_store
                        .replace(stored.revision, stored.checkpoint.clone())
                        .await
                        .unwrap_or(stored);
                    lease_coordinator.mark_recovery_required(grant, stored.checkpoint.id);
                    return Err(RuntimeRecoveryError::Capability(error));
                }
                Err(store_error) => {
                    stored.checkpoint.phase = CheckpointPhase::RecoveryRequired;
                    let _ = checkpoint_store
                        .replace(stored.revision, stored.checkpoint.clone())
                        .await;
                    lease_coordinator.mark_recovery_required(grant, stored.checkpoint.id);
                    return Err(RuntimeRecoveryError::Store(store_error));
                }
            }
        }
        if let Err(error) = checkpoint_store
            .delete(stored.checkpoint.id, stored.revision)
            .await
        {
            stored.checkpoint.phase = CheckpointPhase::RecoveryRequired;
            let _ = checkpoint_store
                .replace(stored.revision, stored.checkpoint.clone())
                .await;
            lease_coordinator.mark_recovery_required(grant, stored.checkpoint.id);
            return Err(RuntimeRecoveryError::Store(error));
        }
        lease_coordinator.release(grant);
        restored_resources.reverse();
        Ok(RuntimeRecoveryReport {
            checkpoint_id: stored.checkpoint.id,
            restored: true,
            resources: RuntimeDomainReport::new(restored_resources),
        })
    }

    pub(super) async fn restore_original_checkpoint(
        &self,
        original: Option<&StoredCheckpoint>,
        transaction: Option<&StoredCheckpoint>,
    ) -> Result<Option<StoredCheckpoint>, CheckpointStoreError> {
        let Some(transaction) = transaction else {
            return Ok(original.cloned());
        };
        if let Some(original) = original {
            self.checkpoint_store
                .replace(transaction.revision, original.checkpoint.clone())
                .await
                .map(Some)
        } else {
            self.checkpoint_store
                .delete(transaction.checkpoint.id, transaction.revision)
                .await?;
            Ok(None)
        }
    }

    pub(super) async fn persist_checkpoint(
        &self,
        stored: &StoredCheckpoint,
    ) -> Result<StoredCheckpoint, CheckpointStoreError> {
        match self
            .checkpoint_store
            .replace(stored.revision, stored.checkpoint.clone())
            .await
        {
            Ok(value) => Ok(value),
            Err(error) if error.code == CheckpointStoreErrorCode::NotFound => {
                self.checkpoint_store
                    .create(stored.checkpoint.clone())
                    .await
            }
            Err(error) => Err(error),
        }
    }

    pub(super) async fn delete_checkpoint_if_present(
        &self,
        stored: &StoredCheckpoint,
    ) -> Result<(), CheckpointStoreError> {
        match self
            .checkpoint_store
            .delete(stored.checkpoint.id, stored.revision)
            .await
        {
            Ok(()) => Ok(()),
            Err(error) if error.code == CheckpointStoreErrorCode::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    pub(super) async fn restore_capability(
        &self,
        checkpoint: &CapabilityCheckpoint,
    ) -> Result<CapabilityOperationReport, CapabilityError> {
        if checkpoint.lease_key == PlatformLeaseKey::packet_capture() {
            self.stop_packet_task().await?;
        }
        restore_checkpoint(&self.ports, checkpoint).await
    }

    pub(super) fn retain_recovery(
        &self,
        grant: Option<LeaseGrant>,
        mut checkpoint: StoredCheckpoint,
        message: impl Into<String>,
    ) {
        checkpoint.checkpoint.phase = CheckpointPhase::RecoveryRequired;
        if let Some(value) = grant.as_ref() {
            self.lease_coordinator
                .mark_recovery_required(value, checkpoint.checkpoint.id);
        }
        let mut control = self.control.lock().expect("runtime control mutex");
        control.state = RuntimeState::Degraded;
        control.lease_grant = grant;
        control.checkpoint = Some(checkpoint);
        control.degradation_error = Some(message.into());
    }
}
