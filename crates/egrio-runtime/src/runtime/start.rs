//! The start transaction: checkpoint first, then apply each capability in
//! order, committing only after every one is observed.
use super::*;

/// What a start transaction starts.
pub(super) enum StartRequest {
    /// The committed spec.
    Committed,
    /// A replacement spec.
    Spec(RuntimeSpec),
    /// The generation `prepare_core` made, with its complete profile.
    Prepared {
        generation: RuntimeCoreGeneration,
        profile: egrio_core::RuntimeProfile,
    },
}

impl Runtime {
    /// A spec a caller asks this Runtime to take: valid, its own, and served
    /// by the ports it was assembled with.
    pub(super) fn validate_requested_spec(&self, spec: &RuntimeSpec) -> Result<(), String> {
        spec.validate().map_err(|error| error.to_string())?;
        if spec.id != self.id() {
            return Err("a spec cannot change the runtime id".into());
        }
        validate_ports(spec, &self.ports).map_err(|error| error.to_string())
    }

    pub async fn start(self: &Arc<Self>) -> Result<RuntimeStartReport, RuntimeStartError> {
        let runtime = self.clone();
        self.try_spawn(async move { runtime.start_transaction(StartRequest::Committed).await })
            .map_err(RuntimeStartError::Task)?
            .await
            .map_err(|error| RuntimeStartError::Task(error.to_string()))?
    }

    /// Starts a Created or Stopped Runtime directly with a replacement spec.
    /// Running topology changes must use `reload`.
    pub async fn start_with_spec(
        self: &Arc<Self>,
        spec: RuntimeSpec,
    ) -> Result<RuntimeStartReport, RuntimeStartError> {
        let runtime = self.clone();
        self.try_spawn(async move { runtime.start_transaction(StartRequest::Spec(spec)).await })
            .map_err(RuntimeStartError::Task)?
            .await
            .map_err(|error| RuntimeStartError::Task(error.to_string()))?
    }

    pub(super) async fn rollback_uncheckpointed_start(
        &self,
        grant: Option<LeaseGrant>,
        started_core: Option<PreparedRuntimeCore>,
    ) -> Result<(), RuntimeStartError> {
        if !self.abandon_start_core(started_core).await {
            let message = "failed start could not stop the Core it started".to_string();
            self.degrade_without_checkpoint(grant, message);
            return Err(RuntimeStartError::Cleanup(
                "failed start could not stop the Core it started".into(),
            ));
        }

        if let Some(grant) = grant {
            self.lease_coordinator.release(&grant);
        }

        let mut control = self.control.lock().expect("runtime control mutex");
        control.state = RuntimeState::Created;
        control.lease_grant = None;
        control.checkpoint = None;
        control.degradation_error = None;
        Ok(())
    }

    pub(super) fn degrade_without_checkpoint(&self, grant: Option<LeaseGrant>, message: String) {
        let mut control = self.control.lock().expect("runtime control mutex");
        control.state = RuntimeState::Degraded;
        control.lease_grant = grant;
        control.checkpoint = None;
        control.degradation_error = Some(message);
    }

    pub(super) async fn start_transaction(
        self: &Arc<Self>,
        request: StartRequest,
    ) -> Result<RuntimeStartReport, RuntimeStartError> {
        let _operation = self.operation.lock().await;
        self.clear_session_loss();
        let (requested_spec, prepared) = match request {
            StartRequest::Committed => (None, None),
            StartRequest::Spec(spec) => {
                self.validate_requested_spec(&spec)
                    .map_err(RuntimeStartError::UnsupportedSpec)?;
                (Some(spec), None)
            }
            StartRequest::Prepared {
                generation,
                profile,
            } => {
                let status = self.domain_status();
                // Only the generation the caller prepared is activated: a stop
                // or another preparation since then made the request stale.
                let device = self
                    .core
                    .packet_device()
                    .filter(|_| {
                        status.runtime.state == RuntimeState::Preparing
                            && status.core.map(|core| core.generation) == Some(generation)
                    })
                    .ok_or(RuntimeStartError::InvalidState(status.runtime.state))?;
                self.validate_packet_core_mtu(&status.spec)
                    .map_err(RuntimeStartError::Core)?;
                (None, Some((device, profile)))
            }
        };
        {
            let mut control = self.control.lock().expect("runtime control mutex");
            if control.state == RuntimeState::Running {
                if requested_spec
                    .as_ref()
                    .is_some_and(|spec| spec != &control.spec)
                {
                    return Err(RuntimeStartError::UnsupportedSpec(
                        "running Runtime topology changes must use reload".into(),
                    ));
                }
                let listener = control
                    .spec
                    .core
                    .as_ref()
                    .and_then(|_| self.core_listener_addr());
                let plans =
                    MutableCapabilityPlan::from_spec(&control.spec, listener).unwrap_or_default();
                let mut resources = RuntimeDomainReport::default();
                if control.spec.core.is_some() {
                    resources.push(RuntimeResourceChange::new(
                        RuntimeResource::Core,
                        RuntimeResourceOutcome::Retained,
                    ));
                }
                for plan in &plans {
                    resources.push(resource_change(plan, RuntimeResourceOutcome::Retained));
                }
                return Ok(RuntimeStartReport {
                    generation: control.generation,
                    changed: false,
                    checkpoint_id: control.checkpoint.as_ref().map(|value| value.checkpoint.id),
                    resources,
                });
            }
            // A prepared generation starts only through its activation.
            let startable = match prepared {
                Some(_) => control.state == RuntimeState::Preparing,
                None => matches!(control.state, RuntimeState::Created | RuntimeState::Stopped),
            };
            if !startable {
                return Err(RuntimeStartError::InvalidState(control.state));
            }
            if let Some(spec) = requested_spec {
                control.spec = spec;
            }
            control.state = RuntimeState::Starting;
        }
        let mut unwind = TransactionUnwindGuard::new(self, None, None);
        let result = self.start_transaction_entered(&mut unwind, prepared).await;
        unwind.disarm();
        result
    }

    async fn start_transaction_entered(
        self: &Arc<Self>,
        unwind: &mut TransactionUnwindGuard<'_>,
        prepared: Option<(egrio_core::NativeCoreDevice, egrio_core::RuntimeProfile)>,
    ) -> Result<RuntimeStartReport, RuntimeStartError> {
        let spec = self.spec();
        if let Some((device, profile)) = prepared {
            let compiled = crate::core::compile_profile(
                &tokio::runtime::Handle::current(),
                device.clone(),
                profile,
                None,
            )
            .await;
            if let Err(error) = compiled.and_then(|next| device.apply_prepared_profile(next)) {
                self.set_state(RuntimeState::Preparing);
                return Err(RuntimeStartError::Core(error));
            }
        }

        // The spec-declared Core and its listener come first: a listener bind
        // failure must surface before any lease is acquired, any checkpoint
        // is written, or any OS adapter runs.
        let started_core = match self.start_spec_core(&spec).await {
            Ok(value) => value,
            Err(message) => {
                if self.status().state != RuntimeState::Degraded {
                    self.set_state(RuntimeState::Created);
                }
                return Err(RuntimeStartError::Core(message));
            }
        };
        let core_listener = started_core.map(|core| core.listener);
        let plans = match MutableCapabilityPlan::from_spec(&spec, core_listener) {
            Ok(value) => value,
            Err(error) => {
                if self.abandon_start_core(started_core).await {
                    self.set_state(RuntimeState::Created);
                }
                return Err(RuntimeStartError::Core(error.to_string()));
            }
        };

        let lease_request = spec
            .lease_request()
            .expect("validated start spec lease request");
        unwind.grant = match lease_request.clone() {
            Some(request) => match self.lease_coordinator.acquire_all(request) {
                Ok(value) => Some(value),
                Err(error) => {
                    if self.abandon_start_core(started_core).await {
                        self.set_state(RuntimeState::Created);
                    }
                    return Err(RuntimeStartError::LeaseConflict(error));
                }
            },
            None => None,
        };

        if plans.is_empty() {
            let mut resources = RuntimeDomainReport::default();
            if started_core.is_some() {
                resources.push(RuntimeResourceChange::new(
                    RuntimeResource::Core,
                    RuntimeResourceOutcome::Applied,
                ));
            }
            let generation = {
                let mut control = self.control.lock().expect("runtime control mutex");
                control.generation = control.generation.next();
                control.state = RuntimeState::Running;
                control.lease_grant = unwind.grant.take();
                control.generation
            };
            self.sync_health_watcher();
            return Ok(RuntimeStartReport {
                generation,
                changed: true,
                checkpoint_id: None,
                resources,
            });
        }
        let mut capabilities = Vec::with_capacity(plans.len());
        for plan in &plans {
            match plan.prepare(self).await {
                Ok(value) => capabilities.push(value),
                Err(error) => {
                    self.rollback_uncheckpointed_start(unwind.grant.take(), started_core)
                        .await?;
                    return Err(RuntimeStartError::Capability(error));
                }
            }
        }
        let checkpoint = RecoveryCheckpoint::new(
            CheckpointId::new(),
            self.id(),
            RuntimeGeneration::new(self.status().generation.get() + 1),
            CheckpointOperation::Start,
            CheckpointPhase::Applying,
            capabilities.clone(),
        )
        .and_then(|checkpoint| {
            let mut leases = checkpoint.leases.clone();
            if let Some(request) = lease_request.as_ref() {
                leases.extend_from_slice(request.keys());
            }
            checkpoint.with_leases(leases)
        });
        let checkpoint = match checkpoint {
            Ok(checkpoint) => checkpoint,
            Err(error) => {
                self.rollback_uncheckpointed_start(unwind.grant.take(), started_core)
                    .await?;
                let capability = plans
                    .first()
                    .map(MutableCapabilityPlan::capability)
                    .unwrap_or(CapabilityKind::Unknown);
                return Err(RuntimeStartError::Capability(checkpoint_contract_error(
                    capability,
                    "invalid start checkpoint",
                    error,
                )));
            }
        };
        let mut stored = match self.checkpoint_store.create(checkpoint).await {
            Ok(value) => value,
            Err(error) => {
                self.rollback_uncheckpointed_start(unwind.grant.take(), started_core)
                    .await?;
                return Err(RuntimeStartError::Store(error));
            }
        };

        // The final iteration is the commit gate: persistence may yield while
        // workers run, so check their completion again after that write and
        // compensate through the same undo path as an apply failure.
        for failed_index in 0..=plans.len() {
            let apply_error = if let Some(plan) = plans.get(failed_index) {
                match plan.apply(self).await {
                    Ok(report) if report.verified => self.completed_task_error(),
                    Ok(_) => Some(CapabilityError::new(
                        plan.capability(),
                        crate::CapabilityErrorCode::ApplyFailed,
                        "capability apply was not verified",
                    )),
                    Err(error) => Some(error),
                }
            } else {
                stored.checkpoint.phase = CheckpointPhase::Committed;
                stored = match self
                    .checkpoint_store
                    .replace(stored.revision, stored.checkpoint.clone())
                    .await
                {
                    Ok(value) => value,
                    Err(error) => {
                        self.retain_recovery(unwind.grant.take(), stored, error.to_string());
                        return Err(RuntimeStartError::Store(error));
                    }
                };
                self.completed_task_error()
            };
            if let Some(apply_error) = apply_error {
                let mut rollback_verified = true;
                for rollback_plan in plans[..=failed_index.min(plans.len() - 1)].iter().rev() {
                    let checkpoint = capabilities
                        .iter()
                        .find(|value| value.lease_key == rollback_plan.lease_key())
                        .expect("prepared capability checkpoint");
                    rollback_verified &= self
                        .restore_capability(checkpoint)
                        .await
                        .is_ok_and(|report| report.verified);
                }
                if rollback_verified {
                    let grant = unwind.grant.take();
                    if let Err(error) = self
                        .checkpoint_store
                        .delete(stored.checkpoint.id, stored.revision)
                        .await
                    {
                        self.retain_recovery(grant, stored, error.to_string());
                        return Err(RuntimeStartError::Store(error));
                    }
                    if let Some(value) = grant {
                        self.lease_coordinator.release(&value);
                    }
                    if !self.abandon_start_core(started_core).await {
                        return Err(RuntimeStartError::Cleanup(
                            "failed start could not stop the Core it started".into(),
                        ));
                    }
                    self.set_state(RuntimeState::Created);
                    return Err(RuntimeStartError::Capability(apply_error));
                } else {
                    stored.checkpoint.phase = CheckpointPhase::RecoveryRequired;
                    let stored = match self
                        .checkpoint_store
                        .replace(stored.revision, stored.checkpoint.clone())
                        .await
                    {
                        Ok(value) => value,
                        Err(error) => {
                            self.retain_recovery(unwind.grant.take(), stored, error.to_string());
                            return Err(RuntimeStartError::Store(error));
                        }
                    };
                    if let Some(value) = unwind.grant.as_ref() {
                        self.lease_coordinator
                            .mark_recovery_required(value, stored.checkpoint.id);
                    }
                    let mut control = self.control.lock().expect("runtime control mutex");
                    control.state = RuntimeState::Degraded;
                    control.lease_grant = unwind.grant.take();
                    control.checkpoint = Some(stored);
                    control.degradation_error = Some(apply_error.to_string());
                    return Err(RuntimeStartError::RecoveryRequired(apply_error));
                }
            }
        }

        let generation = {
            let mut control = self.control.lock().expect("runtime control mutex");
            control.generation = stored.checkpoint.generation;
            control.state = RuntimeState::Running;
            control.lease_grant = unwind.grant.take();
            control.checkpoint = Some(stored.clone());
            control.generation
        };
        self.sync_health_watcher();
        let mut resources = RuntimeDomainReport::default();
        if started_core.is_some() {
            resources.push(RuntimeResourceChange::new(
                RuntimeResource::Core,
                RuntimeResourceOutcome::Applied,
            ));
        }
        for plan in &plans {
            resources.push(resource_change(plan, RuntimeResourceOutcome::Applied));
        }
        Ok(RuntimeStartReport {
            generation,
            changed: true,
            checkpoint_id: Some(stored.checkpoint.id),
            resources,
        })
    }

    /// Destinations routed outside the tunnel must leave the capture's own
    /// addresses and the Core's fake-IP pool inside it. Checked before the
    /// routes are prepared.
    pub(super) fn validate_excluded_prefixes(
        &self,
        capability: crate::CapabilityKind,
        prefixes: &[crate::IpPrefix],
    ) -> Result<(), CapabilityError> {
        if prefixes.is_empty() {
            return Ok(());
        }
        let invalid = |message: String| {
            CapabilityError::new(
                capability,
                crate::CapabilityErrorCode::InvalidRequest,
                message,
            )
        };
        if let Some(message) = covered_capture_address(&self.capture_addresses(), prefixes) {
            return Err(invalid(message));
        }
        match self.core.packet_device() {
            Some(core) => core
                .validate_excluded_destinations(
                    prefixes
                        .iter()
                        .map(|prefix| (prefix.address, prefix.prefix_len)),
                )
                .map_err(invalid),
            None => Ok(()),
        }
    }

    /// Checked before any OS mutation, whether TUN starts with the Core or is
    /// added to a running one.
    pub(super) fn validate_capture_addresses(&self) -> Result<(), CapabilityError> {
        let Some(core) = self.core.packet_device() else {
            return Ok(());
        };
        core.validate_capture_addresses(&self.capture_addresses())
            .map_err(|message| {
                packet_capability_error(crate::CapabilityErrorCode::InvalidRequest, message)
            })
    }

    /// What a start checks of the prefixes it is given and of the Core it
    /// starts with, checked of a profile the running Core would take under
    /// the capture `spec` asks for: nothing `spec` routes outside the tunnel
    /// covers one of the capture's own addresses or overlaps the profile's
    /// fake-IP pool, and the pool hands out none of those addresses. A host
    /// that changes what the tunnel holds around the profile it gives the
    /// Core asks with the spec it ends at, before the first of those
    /// changes.
    pub fn validate_tunnel_prefixes(
        &self,
        spec: &RuntimeSpec,
        dns: &egrio_core::RuntimeDnsConfig,
    ) -> Result<(), String> {
        let platform = &spec.platform;
        let Some(capture) = platform.packet_capture.as_ref() else {
            return Ok(());
        };
        let reserved = self.capture_addresses();
        egrio_core::validate_fake_ip_capture_addresses(dns, reserved.iter().copied())?;
        let excluded = || {
            capture.excluded_prefixes.iter().chain(
                platform
                    .route
                    .iter()
                    .flat_map(|route| &route.excluded_prefixes),
            )
        };
        if let Some(message) = covered_capture_address(&reserved, excluded()) {
            return Err(message);
        }
        egrio_core::validate_fake_ip_excluded_destinations(
            dns,
            excluded().map(|prefix| (prefix.address, prefix.prefix_len)),
        )
    }

    /// The capture's own addresses, which stay inside the tunnel.
    fn capture_addresses(&self) -> Vec<std::net::IpAddr> {
        self.ports
            .packet_capture
            .as_ref()
            .map(|capture| capture.reserved_addresses())
            .unwrap_or_default()
    }
}

/// What is wrong with the first of `excluded` that covers one of the
/// capture's own addresses, `reserved`.
fn covered_capture_address<'a>(
    reserved: &[std::net::IpAddr],
    excluded: impl IntoIterator<Item = &'a crate::IpPrefix>,
) -> Option<String> {
    excluded.into_iter().find_map(|prefix| {
        reserved
            .iter()
            .find(|address| prefix.contains(**address))
            .map(|address| format!("excluded prefix {prefix} covers the capture address {address}"))
    })
}
