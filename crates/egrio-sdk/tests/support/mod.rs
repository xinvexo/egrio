#![allow(dead_code)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use egrio_runtime::{
    CheckpointFuture, CheckpointId, CheckpointPhase, CheckpointRevision, CheckpointStore,
    CheckpointStoreError, CheckpointStoreErrorCode, CoreConfigSource, RecoveryCheckpoint,
    StoredCheckpoint,
};
use egrio_sdk::InMemoryCheckpointStore;
use tokio::sync::Notify;

#[derive(Debug)]
pub struct TestCoreConfig(pub &'static str);

impl Default for TestCoreConfig {
    fn default() -> Self {
        Self("sdk-test")
    }
}

impl CoreConfigSource for TestCoreConfig {
    fn load(&self) -> Result<egrio_core::CoreStartInputs, String> {
        Ok(egrio_core::CoreStartInputs {
            capture: Default::default(),
            profile: egrio_core::RuntimeProfile::new(self.0),
            egress: egrio_core::NativeCoreEgressConfig::default(),
            egress_socket_guard: None,
            flow_scanner: None,
            fake_ip_mappings: None,
        })
    }
}

fn unavailable(message: &'static str) -> CheckpointStoreError {
    CheckpointStoreError::new(CheckpointStoreErrorCode::Unavailable, message)
}

#[derive(Debug, Default)]
pub struct ScriptedCheckpointStore {
    inner: InMemoryCheckpointStore,
    replace_calls: AtomicUsize,
    fail_all: AtomicBool,
    fail_all_replaces: AtomicBool,
    fail_replace_call: AtomicUsize,
    fail_restoring_replace: AtomicBool,
    fail_next_delete: AtomicBool,
}

impl ScriptedCheckpointStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn failing_all() -> Self {
        Self {
            fail_all: AtomicBool::new(true),
            ..Self::default()
        }
    }

    pub fn failing_replaces() -> Self {
        Self {
            fail_all_replaces: AtomicBool::new(true),
            ..Self::default()
        }
    }

    pub fn failing_replace_on(call: usize) -> Self {
        Self {
            fail_replace_call: AtomicUsize::new(call),
            ..Self::default()
        }
    }

    pub fn failing_once_on_delete() -> Self {
        Self {
            fail_next_delete: AtomicBool::new(true),
            ..Self::default()
        }
    }

    pub fn fail_next_restoring_replace(&self) {
        self.fail_restoring_replace.store(true, Ordering::Release);
    }

    pub fn fail_next_delete(&self) {
        self.fail_next_delete.store(true, Ordering::Release);
    }
}

impl CheckpointStore for ScriptedCheckpointStore {
    fn create<'a>(
        &'a self,
        checkpoint: RecoveryCheckpoint,
    ) -> CheckpointFuture<'a, StoredCheckpoint> {
        if self.fail_all.load(Ordering::Acquire) {
            return Box::pin(async { Err(unavailable("injected store failure")) });
        }
        self.inner.create(checkpoint)
    }

    fn replace<'a>(
        &'a self,
        expected: CheckpointRevision,
        checkpoint: RecoveryCheckpoint,
    ) -> CheckpointFuture<'a, StoredCheckpoint> {
        if self.fail_all.load(Ordering::Acquire) || self.fail_all_replaces.load(Ordering::Acquire) {
            return Box::pin(async { Err(unavailable("injected replace failure")) });
        }
        let call = self.replace_calls.fetch_add(1, Ordering::SeqCst) + 1;
        let fail_on = self.fail_replace_call.load(Ordering::Acquire);
        if fail_on != 0 && call == fail_on {
            return Box::pin(async { Err(unavailable("injected replace failure")) });
        }
        Box::pin(async move {
            if checkpoint.phase == CheckpointPhase::Restoring
                && self.fail_restoring_replace.swap(false, Ordering::AcqRel)
            {
                return Err(unavailable("injected store failure"));
            }
            self.inner.replace(expected, checkpoint).await
        })
    }

    fn list_unresolved<'a>(&'a self) -> CheckpointFuture<'a, Vec<StoredCheckpoint>> {
        if self.fail_all.load(Ordering::Acquire) {
            return Box::pin(async { Err(unavailable("injected store failure")) });
        }
        self.inner.list_unresolved()
    }

    fn delete<'a>(
        &'a self,
        id: CheckpointId,
        expected: CheckpointRevision,
    ) -> CheckpointFuture<'a, ()> {
        if self.fail_all.load(Ordering::Acquire)
            || self.fail_next_delete.swap(false, Ordering::AcqRel)
        {
            return Box::pin(async { Err(unavailable("injected delete failure")) });
        }
        self.inner.delete(id, expected)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckpointBlockPoint {
    ReplaceCall(usize),
    ReplacePhase { phase: CheckpointPhase, call: usize },
    AfterReplacePhase { phase: CheckpointPhase, call: usize },
    Delete,
}

#[derive(Debug)]
pub struct BlockingCheckpointStore {
    inner: InMemoryCheckpointStore,
    replace_calls: AtomicUsize,
    phase_calls: AtomicUsize,
    block: CheckpointBlockPoint,
    pub entered: Notify,
    pub release: Notify,
}

impl BlockingCheckpointStore {
    pub fn new(block: CheckpointBlockPoint) -> Self {
        Self {
            inner: InMemoryCheckpointStore::new(),
            replace_calls: AtomicUsize::new(0),
            phase_calls: AtomicUsize::new(0),
            block,
            entered: Notify::new(),
            release: Notify::new(),
        }
    }
}

impl CheckpointStore for BlockingCheckpointStore {
    fn create<'a>(
        &'a self,
        checkpoint: RecoveryCheckpoint,
    ) -> CheckpointFuture<'a, StoredCheckpoint> {
        self.inner.create(checkpoint)
    }

    fn replace<'a>(
        &'a self,
        revision: CheckpointRevision,
        checkpoint: RecoveryCheckpoint,
    ) -> CheckpointFuture<'a, StoredCheckpoint> {
        let call = self.replace_calls.fetch_add(1, Ordering::SeqCst) + 1;
        let (block_before, block_after) = match self.block {
            CheckpointBlockPoint::ReplaceCall(target) => (call == target, false),
            CheckpointBlockPoint::ReplacePhase {
                phase,
                call: target,
            } => (
                checkpoint.phase == phase
                    && self.phase_calls.fetch_add(1, Ordering::SeqCst) + 1 == target,
                false,
            ),
            CheckpointBlockPoint::AfterReplacePhase {
                phase,
                call: target,
            } => (
                false,
                checkpoint.phase == phase
                    && self.phase_calls.fetch_add(1, Ordering::SeqCst) + 1 == target,
            ),
            CheckpointBlockPoint::Delete => (false, false),
        };
        Box::pin(async move {
            if block_before {
                let release = self.release.notified();
                self.entered.notify_waiters();
                release.await;
            }
            let stored = self.inner.replace(revision, checkpoint).await?;
            if block_after {
                let release = self.release.notified();
                self.entered.notify_waiters();
                release.await;
            }
            Ok(stored)
        })
    }

    fn list_unresolved<'a>(&'a self) -> CheckpointFuture<'a, Vec<StoredCheckpoint>> {
        self.inner.list_unresolved()
    }

    fn delete<'a>(
        &'a self,
        id: CheckpointId,
        revision: CheckpointRevision,
    ) -> CheckpointFuture<'a, ()> {
        Box::pin(async move {
            if self.block == CheckpointBlockPoint::Delete {
                let release = self.release.notified();
                self.entered.notify_waiters();
                release.await;
            }
            self.inner.delete(id, revision).await
        })
    }
}
