//! The latency tests: what the pages and the tray ask to test waits in one
//! queue, and the tests start as places in it free up.

use egrio_desktop::operations::profiles;

use super::Ui;
use crate::backend::Backend;
use crate::latency::{ProbeTarget, Tested};
use crate::msg::Msg;

impl<B: Backend> Ui<B> {
    /// Asks for the tests of what `of` names in the active profile.
    pub(super) fn test(&mut self, of: Tested) {
        if let Some(inventory) = self.current_inventory() {
            let targets = of.targets(&inventory.inventory);
            self.queue_tests(targets);
            return;
        }
        let Some(profile) = self.state.active_profile.ready().and_then(Option::as_ref) else {
            return;
        };
        if let Some(targets) = self.tray_cache.targets_for(&profile.id, &of) {
            self.queue_tests(targets);
            return;
        }
        // When invoked before `tray_cache` has finished its initial read,
        // resolve the targets on the blocking pool and enqueue them on the
        // UI thread so they share `Latency`'s 10-concurrency queue and
        // `Probe::Testing` state.
        let profile_id = profile.id.clone();
        self.spawn_blocking(move || {
            let targets = profiles::profile_inventory(profile_id)
                .map(|inventory| of.targets(&inventory))
                .unwrap_or_default();
            Msg::QueueTests(targets)
        });
    }

    pub(super) fn queue_tests(&mut self, targets: Vec<ProbeTarget>) {
        let targets: Vec<ProbeTarget> = targets
            .into_iter()
            .filter(|target| self.is_active(&target.profile_id))
            .collect();
        if targets.is_empty() {
            return;
        }
        self.state.latency.request(targets);
        self.start_tests();
    }

    /// A test ended: its place goes to the next one waiting.
    pub(super) fn measured(&mut self, target: ProbeTarget, result: Result<u32, String>) {
        self.state.latency.finish(target, result);
        self.start_tests();
    }

    /// Starts the waiting tests that have a place.
    fn start_tests(&mut self) {
        if self.state.latency.is_idle() {
            self.probe_batch = None;
            return;
        }
        for target in self.state.latency.start() {
            let batch = self
                .probe_batch
                .get_or_insert_with(Default::default)
                .clone();
            let runtime = self.desktop.runtime.clone();
            self.spawn(async move {
                let (profile_id, node) = (target.profile_id.clone(), target.node.clone());
                // A test that panics still gives its place back.
                let result = egrio_desktop::async_runtime::spawn(async move {
                    batch.measure(&runtime, profile_id, node).await
                })
                .await
                .unwrap_or_else(|error| Err(error.to_string()));
                Msg::Measured { target, result }
            });
        }
    }
}
