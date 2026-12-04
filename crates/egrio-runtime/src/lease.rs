use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::sync::Mutex;

use serde::de::Error as DeserializeError;
use serde::{Deserialize, Deserializer, Serialize};

use crate::{CapabilityKind, CheckpointId, RuntimeId, StoredCheckpoint};

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub struct PlatformLeaseKey {
    capability: String,
    scope: String,
}

impl<'de> Deserialize<'de> for PlatformLeaseKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct LeaseKeyRepr {
            capability: String,
            scope: String,
        }

        let value = LeaseKeyRepr::deserialize(deserializer)?;
        Self::new(value.capability, value.scope).map_err(D::Error::custom)
    }
}

impl PlatformLeaseKey {
    pub fn new(
        capability: impl Into<String>,
        scope: impl Into<String>,
    ) -> Result<Self, PlatformLeaseKeyError> {
        let capability = capability.into();
        let scope = scope.into();
        if capability.trim().is_empty() {
            return Err(PlatformLeaseKeyError::new(
                "lease capability must not be empty",
            ));
        }
        if scope.trim().is_empty() {
            return Err(PlatformLeaseKeyError::new("lease scope must not be empty"));
        }
        Ok(Self { capability, scope })
    }

    #[must_use]
    pub fn system_proxy() -> Self {
        Self::new("system-proxy", "global").expect("built-in lease key")
    }
    #[must_use]
    pub fn packet_capture() -> Self {
        Self::new("packet-capture", "global").expect("built-in lease key")
    }
    #[must_use]
    pub fn default_route() -> Self {
        Self::new("route", "default").expect("built-in lease key")
    }
    #[must_use]
    pub fn system_dns() -> Self {
        Self::new("dns", "system").expect("built-in lease key")
    }
    #[must_use]
    pub fn kill_switch() -> Self {
        Self::new("firewall", "kill-switch").expect("built-in lease key")
    }
    #[must_use]
    pub fn capability(&self) -> &str {
        &self.capability
    }
    #[must_use]
    pub fn scope(&self) -> &str {
        &self.scope
    }
    #[must_use]
    pub fn capability_kind(&self) -> Option<CapabilityKind> {
        match (self.capability.as_str(), self.scope.as_str()) {
            ("packet-capture", "global") => Some(CapabilityKind::PacketCapture),
            ("system-proxy", "global") => Some(CapabilityKind::SystemProxy),
            ("route", "default") => Some(CapabilityKind::Route),
            ("dns", "system") => Some(CapabilityKind::Dns),
            ("firewall", "kill-switch") => Some(CapabilityKind::Firewall),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlatformLeaseKeyError {
    message: String,
}
impl PlatformLeaseKeyError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}
impl fmt::Display for PlatformLeaseKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.message.fmt(f)
    }
}
impl Error for PlatformLeaseKeyError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LeaseRequestSet {
    owner: RuntimeId,
    keys: Vec<PlatformLeaseKey>,
}
impl LeaseRequestSet {
    pub fn new(
        owner: RuntimeId,
        keys: impl IntoIterator<Item = PlatformLeaseKey>,
    ) -> Result<Self, LeaseRequestError> {
        let mut keys = keys.into_iter().collect::<Vec<_>>();
        keys.sort();
        keys.dedup();
        if keys.is_empty() {
            return Err(LeaseRequestError::Empty);
        }
        Ok(Self { owner, keys })
    }
    #[must_use]
    pub const fn owner(&self) -> RuntimeId {
        self.owner
    }
    #[must_use]
    pub fn keys(&self) -> &[PlatformLeaseKey] {
        &self.keys
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseRequestError {
    Empty,
}
impl fmt::Display for LeaseRequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("lease request must contain at least one key")
    }
}
impl Error for LeaseRequestError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LeaseGrant {
    owner: RuntimeId,
    keys: Vec<PlatformLeaseKey>,
}

impl LeaseGrant {
    #[doc(hidden)]
    #[must_use]
    pub fn new(owner: RuntimeId, mut keys: Vec<PlatformLeaseKey>) -> Self {
        keys.sort();
        keys.dedup();
        Self { owner, keys }
    }

    #[must_use]
    pub const fn owner(&self) -> RuntimeId {
        self.owner
    }

    #[must_use]
    pub fn keys(&self) -> &[PlatformLeaseKey] {
        &self.keys
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(rename_all = "kebab-case")]
pub enum PlatformLeaseState {
    Available,
    Held,
    RecoveryRequired,
    Recovering,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PlatformLeaseConflict {
    pub requested: PlatformLeaseKey,
    pub requested_by: RuntimeId,
    pub current_owner: Option<RuntimeId>,
    pub state: PlatformLeaseState,
    pub checkpoint_id: Option<CheckpointId>,
}
impl fmt::Display for PlatformLeaseConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "platform lease {}:{} is unavailable in state {:?}",
            self.requested.capability(),
            self.requested.scope(),
            self.state
        )
    }
}
impl Error for PlatformLeaseConflict {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlatformLeaseStatus {
    pub state: PlatformLeaseState,
    pub owner: Option<RuntimeId>,
    pub checkpoint_id: Option<CheckpointId>,
}

#[derive(Debug)]
pub struct RecoveryReservationError {
    pub conflict: PlatformLeaseConflict,
}

#[derive(Debug)]
struct LeaseRecord {
    owner: RuntimeId,
    state: PlatformLeaseState,
    checkpoint_id: Option<CheckpointId>,
}

#[derive(Debug, Default)]
pub struct PlatformLeaseCoordinator {
    inner: Mutex<BTreeMap<PlatformLeaseKey, LeaseRecord>>,
}

impl PlatformLeaseCoordinator {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn status(&self, key: &PlatformLeaseKey) -> PlatformLeaseStatus {
        let leases = self.inner.lock().expect("lease coordinator mutex");
        match leases.get(key) {
            Some(record) => PlatformLeaseStatus {
                state: record.state,
                owner: Some(record.owner),
                checkpoint_id: record.checkpoint_id,
            },
            None => PlatformLeaseStatus {
                state: PlatformLeaseState::Available,
                owner: None,
                checkpoint_id: None,
            },
        }
    }

    #[doc(hidden)]
    pub fn reserve_recovery_batch(
        &self,
        checkpoints: &[StoredCheckpoint],
    ) -> Result<Vec<LeaseGrant>, RecoveryReservationError> {
        let mut leases = self.inner.lock().expect("lease coordinator mutex");
        let mut batch_keys = BTreeMap::<PlatformLeaseKey, (RuntimeId, CheckpointId)>::new();

        for stored in checkpoints {
            let checkpoint = &stored.checkpoint;
            for key in &checkpoint.leases {
                if let Some(record) = leases.get(key) {
                    let conflict = conflict(key.clone(), checkpoint.runtime_id, record);
                    poison_recovery_keys(&mut leases, checkpoints);
                    return Err(RecoveryReservationError { conflict });
                }
                if let Some((owner, checkpoint_id)) = batch_keys.get(key) {
                    poison_recovery_keys(&mut leases, checkpoints);
                    return Err(RecoveryReservationError {
                        conflict: PlatformLeaseConflict {
                            requested: key.clone(),
                            requested_by: checkpoint.runtime_id,
                            current_owner: Some(*owner),
                            state: PlatformLeaseState::RecoveryRequired,
                            checkpoint_id: Some(*checkpoint_id),
                        },
                    });
                }
                batch_keys.insert(key.clone(), (checkpoint.runtime_id, checkpoint.id));
            }
        }

        let mut grants = Vec::with_capacity(checkpoints.len());
        for stored in checkpoints {
            let checkpoint = &stored.checkpoint;
            for key in &checkpoint.leases {
                leases.insert(
                    key.clone(),
                    LeaseRecord {
                        owner: checkpoint.runtime_id,
                        state: PlatformLeaseState::RecoveryRequired,
                        checkpoint_id: Some(checkpoint.id),
                    },
                );
            }
            grants.push(LeaseGrant::new(
                checkpoint.runtime_id,
                checkpoint.leases.clone(),
            ));
        }
        Ok(grants)
    }

    pub fn acquire_all(
        &self,
        request: LeaseRequestSet,
    ) -> Result<LeaseGrant, PlatformLeaseConflict> {
        let mut leases = self.inner.lock().expect("lease coordinator mutex");
        for key in request.keys() {
            if let Some(record) = leases.get(key) {
                return Err(conflict(key.clone(), request.owner(), record));
            }
        }
        let owner = request.owner();
        let keys = request.keys().to_vec();
        for key in &keys {
            leases.insert(
                key.clone(),
                LeaseRecord {
                    owner,
                    state: PlatformLeaseState::Held,
                    checkpoint_id: None,
                },
            );
        }
        Ok(LeaseGrant::new(owner, keys))
    }

    pub fn expand(
        &self,
        grant: &LeaseGrant,
        request: LeaseRequestSet,
    ) -> Result<LeaseGrant, PlatformLeaseConflict> {
        debug_assert_eq!(request.owner(), grant.owner());
        debug_assert!(grant.keys().iter().all(|key| request.keys().contains(key)));
        let mut leases = self.inner.lock().expect("lease coordinator mutex");
        let added = request
            .keys()
            .iter()
            .filter(|key| !grant.keys().contains(key))
            .cloned()
            .collect::<Vec<_>>();
        for key in &added {
            if let Some(existing) = leases.get(key) {
                return Err(conflict(key.clone(), request.owner(), existing));
            }
        }
        for key in added {
            leases.insert(
                key,
                LeaseRecord {
                    owner: grant.owner(),
                    state: PlatformLeaseState::Held,
                    checkpoint_id: None,
                },
            );
        }
        Ok(LeaseGrant::new(grant.owner(), request.keys().to_vec()))
    }

    pub fn mark_recovery_required(&self, grant: &LeaseGrant, checkpoint_id: CheckpointId) {
        let mut leases = self.inner.lock().expect("lease coordinator mutex");
        for key in grant.keys() {
            if let Some(record) = leases.get_mut(key) {
                if record.owner == grant.owner() {
                    record.state = PlatformLeaseState::RecoveryRequired;
                    record.checkpoint_id = Some(checkpoint_id);
                }
            }
        }
    }

    pub fn begin_recovery(&self, grant: &LeaseGrant) {
        let mut leases = self.inner.lock().expect("lease coordinator mutex");
        for key in grant.keys() {
            if let Some(record) = leases.get_mut(key) {
                if record.owner == grant.owner() {
                    record.state = PlatformLeaseState::Recovering;
                }
            }
        }
    }

    /// Returns a recovering grant to holding when the recovery restored only
    /// part of its resources, so the owner can shrink it to what it keeps.
    pub fn resume(&self, grant: &LeaseGrant) {
        let mut leases = self.inner.lock().expect("lease coordinator mutex");
        for key in grant.keys() {
            if let Some(record) = leases.get_mut(key) {
                if record.owner == grant.owner() {
                    record.state = PlatformLeaseState::Held;
                    record.checkpoint_id = None;
                }
            }
        }
    }

    pub fn shrink(
        &self,
        grant: &LeaseGrant,
        mut retained_keys: Vec<PlatformLeaseKey>,
    ) -> LeaseGrant {
        retained_keys.sort();
        retained_keys.dedup();
        debug_assert!(!retained_keys.is_empty());
        debug_assert!(retained_keys.iter().all(|key| grant.keys().contains(key)));
        let mut leases = self.inner.lock().expect("lease coordinator mutex");
        for key in grant.keys() {
            if !retained_keys.contains(key)
                && leases
                    .get(key)
                    .is_some_and(|record| record.owner == grant.owner())
            {
                leases.remove(key);
            }
        }
        LeaseGrant::new(grant.owner(), retained_keys)
    }

    pub fn release(&self, grant: &LeaseGrant) {
        let mut leases = self.inner.lock().expect("lease coordinator mutex");
        for key in grant.keys() {
            if leases
                .get(key)
                .is_some_and(|record| record.owner == grant.owner())
            {
                leases.remove(key);
            }
        }
    }
}

fn poison_recovery_keys(
    leases: &mut BTreeMap<PlatformLeaseKey, LeaseRecord>,
    checkpoints: &[StoredCheckpoint],
) {
    for stored in checkpoints {
        for key in &stored.checkpoint.leases {
            leases.entry(key.clone()).or_insert_with(|| LeaseRecord {
                owner: stored.checkpoint.runtime_id,
                state: PlatformLeaseState::RecoveryRequired,
                checkpoint_id: Some(stored.checkpoint.id),
            });
        }
    }
}

fn conflict(
    requested: PlatformLeaseKey,
    requested_by: RuntimeId,
    record: &LeaseRecord,
) -> PlatformLeaseConflict {
    PlatformLeaseConflict {
        requested,
        requested_by,
        current_owner: Some(record.owner),
        state: record.state,
        checkpoint_id: record.checkpoint_id,
    }
}
