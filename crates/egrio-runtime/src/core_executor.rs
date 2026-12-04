//! The threads the SDK's Runtimes run their Core on.
//!
//! Tokio runtimes with one worker each. The Core's packet pump, its relays and
//! the upstream tasks hand data to each other all the time; with a worker per
//! core each handoff parks one thread and wakes another. On one worker
//! those handoffs are queue pushes. A capture that spreads flows over
//! several queues gets an executor per queue, so several flows use several
//! cores while each flow's handoffs stay on one thread; the first executor
//! also runs the Runtime's own work. Blocking work still goes to the runtimes'
//! blocking pools, and the host's own runtime (a GUI's IPC, for one) never
//! shares the Core's threads.

use std::fmt;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, OnceLock};

/// Executors at most, whatever the cores and the capture's queues.
const MAX_CORE_EXECUTORS: usize = 8;

#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct CoreExecutors(Arc<CoreExecutorPool>);

struct CoreExecutorPool {
    handles: Vec<OnceLock<tokio::runtime::Handle>>,
    runtimes: Mutex<Vec<Option<tokio::runtime::Runtime>>>,
    thread_init: Option<fn()>,
}

impl fmt::Debug for CoreExecutorPool {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CoreExecutorPool")
            .field("limit", &self.handles.len())
            .finish()
    }
}

impl CoreExecutors {
    /// Reserves an executor slot per queue the capture can spread flows over,
    /// no more than the cores the process may use, and at least one. Worker
    /// threads start lazily on first use of each slot.
    #[must_use]
    pub fn new(queues: usize) -> Self {
        Self::with_thread_init(queues, None)
    }

    #[doc(hidden)]
    #[must_use]
    pub fn with_thread_init(queues: usize, thread_init: Option<fn()>) -> Self {
        let cores = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
        let count = queues.min(cores).clamp(1, MAX_CORE_EXECUTORS);
        let handles = (0..count).map(|_| OnceLock::new()).collect();
        let runtimes = (0..count).map(|_| None).collect();
        Self(Arc::new(CoreExecutorPool {
            handles,
            runtimes: Mutex::new(runtimes),
            thread_init,
        }))
    }

    pub(crate) fn limit(&self) -> usize {
        self.0.handles.len()
    }

    pub(crate) fn handle(&self, index: usize) -> Result<tokio::runtime::Handle, String> {
        let slot = self
            .0
            .handles
            .get(index)
            .ok_or_else(|| format!("core executor index {index} out of bounds"))?;
        if let Some(handle) = slot.get() {
            return Ok(handle.clone());
        }
        let mut runtimes = self.0.runtimes.lock().expect("core executors mutex");
        if let Some(handle) = slot.get() {
            return Ok(handle.clone());
        }
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder
            .worker_threads(1)
            .thread_name(format!("egrio-core-{index}"))
            .enable_all();
        if let Some(init) = self.0.thread_init {
            builder.on_thread_start(init);
        }
        let runtime = builder
            .build()
            .map_err(|error| format!("failed to start Core executor {index}: {error}"))?;
        let handle = runtime.handle().clone();
        let _ = slot.set(handle.clone());
        runtimes[index] = Some(runtime);
        Ok(handle)
    }
}

impl Drop for CoreExecutorPool {
    fn drop(&mut self) {
        // Dropping a runtime waits for its blocking pool, which an async
        // context forbids; what still runs on them ends with the SDK.
        let mut runtimes = self
            .runtimes
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        for runtime in runtimes.iter_mut().filter_map(Option::take) {
            runtime.shutdown_background();
        }
    }
}
