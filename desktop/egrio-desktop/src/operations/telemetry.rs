//! Core status, traffic telemetry and connection display commands.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::connection_history::{
    ActivityConnectionsSnapshot, ConnectionHistory, ConnectionsUpdate, TrafficTotals,
};
use crate::runtime::DesktopRuntime;
use egrio_core::NativeCoreStatus;

/// Display-only enrichment for the connections table: resolves process
/// identities into app display names and icons. Platform-dispatched —
/// macOS resolves attributed executable paths through Foundation/AppKit;
/// Windows extracts the icon from the executable path the
/// capture layer attributed (`query.path`); platforms without a resolver echo
/// the identifiers back so the UI keeps its raw-identifier fallback. Each
/// query's `identifier` is preserved as the answer key regardless of platform.
pub async fn resolve_process_display_identities(
    requests: Vec<egrio_platform::ProcessDisplayQuery>,
) -> Result<Vec<egrio_platform::ProcessDisplayIdentity>, String> {
    #[cfg(target_os = "macos")]
    {
        // Native file/bundle lookups and icon encoding run on a blocking
        // worker. Preserve query order, identifier and executable path.
        crate::async_runtime::spawn_blocking(move || {
            egrio_platform_macos::resolve_app_display_identities(&requests)
        })
        .await
        .map_err(|error| format!("identity resolution task failed: {error}"))?
    }
    #[cfg(target_os = "windows")]
    {
        // Windows extracts the icon from the executable path via SHGetFileInfo
        // + GDI, which are synchronous; keep them off the async runtime.
        crate::async_runtime::spawn_blocking(move || {
            egrio_platform_windows::resolve_app_display_identities(&requests)
        })
        .await
        .map_err(|error| format!("identity resolution task failed: {error}"))
    }
    #[cfg(target_os = "linux")]
    {
        // Linux scans XDG `.desktop` entries and icon themes synchronously on
        // cache misses; run on a blocking worker to keep the async runtime free.
        crate::async_runtime::spawn_blocking(move || {
            egrio_platform_linux::resolve_app_display_identities(&requests)
        })
        .await
        .map_err(|error| format!("identity resolution task failed: {error}"))?
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        Ok(requests
            .into_iter()
            .map(|request| egrio_platform::ProcessDisplayIdentity::unresolved(request.identifier))
            .collect())
    }
}

pub fn native_core_status(runtime: &DesktopRuntime) -> NativeCoreStatus {
    runtime
        .core_status()
        .unwrap_or_else(stopped_native_core_status)
}

/// The connection table's poll: what changed in the history since the
/// revision the table holds, or every row when it holds none.
pub fn traffic_connections(
    history: &Mutex<ConnectionHistory>,
    since: Option<u64>,
) -> ConnectionsUpdate {
    history
        .lock()
        .expect("connection history mutex")
        .changes_since(since)
}

/// The history's figures without its rows, for the activity page.
pub fn traffic_totals(history: &Mutex<ConnectionHistory>) -> TrafficTotals {
    history.lock().expect("connection history mutex").totals()
}

/// Incremental active-only snapshot for the activity page; returns `None` in
/// O(1) when `history`'s revision still equals `since`.
pub fn activity_connections(
    history: &Mutex<ConnectionHistory>,
    since: Option<u64>,
) -> Option<ActivityConnectionsSnapshot> {
    history
        .lock()
        .expect("connection history mutex")
        .activity_snapshot(since)
}

/// The rules page's hit counts: connections per rule of `profile_id`, each
/// rule named as the profile writes it.
pub fn rule_hits(history: &Mutex<ConnectionHistory>, profile_id: &str) -> HashMap<String, u64> {
    history
        .lock()
        .expect("connection history mutex")
        .rule_hits(profile_id)
}

pub fn reset_rule_hits(history: &Mutex<ConnectionHistory>, profile_id: &str) {
    history
        .lock()
        .expect("connection history mutex")
        .reset_rule_hits(profile_id);
}

/// How often the history takes in the Core's rows.
const HISTORY_POLL: Duration = Duration::from_secs(2);
/// Brief pause after signalling TCP cancellation so owning relay tasks finish
/// unwinding and push their `Cancelled` records before the immediate refresh.
const CLOSE_SETTLE: Duration = Duration::from_millis(25);

/// Pulls one incremental telemetry snapshot from the running Core into
/// `history`. Shared by the background poll loop and immediate refreshes after
/// user-initiated connection closes.
pub async fn sync_connection_history(runtime: &DesktopRuntime, history: &Mutex<ConnectionHistory>) {
    if runtime.core_status().is_none() {
        let settled = {
            let guard = history.lock().expect("connection history mutex");
            guard.cursor() == Default::default() && guard.totals().active_connections == 0
        };
        if settled {
            return;
        }
    }
    static SYNC_LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
        std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));
    let _sync = SYNC_LOCK.lock().await;
    let cursor = history.lock().expect("connection history mutex").cursor();
    let (connections, sampled_at_unix, cursor) = match runtime
        .traffic_telemetry_if_changed(cursor)
        .await
    {
        Some(None) => return,
        Some(Some((snapshot, cursor))) => (snapshot.connections, snapshot.sampled_at_unix, cursor),
        None => (Vec::new(), now_unix(), Default::default()),
    };
    let mut history = history.lock().expect("connection history mutex");
    history.absorb(connections, sampled_at_unix);
    history.set_cursor(cursor);
}

/// Keeps the connection history current for the app's lifetime, whether a
/// window shows or not: the Core keeps only live tables and a bounded ring of
/// terminal records, so a history that waited for a window to ask would lose
/// the connections that finished meanwhile.
pub async fn absorb_connection_history(
    runtime: DesktopRuntime,
    history: Arc<Mutex<ConnectionHistory>>,
) {
    let mut poll = tokio::time::interval(HISTORY_POLL);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        poll.tick().await;
        sync_connection_history(&runtime, &history).await;
    }
}

/// Closes the live connections named by `ids` on the running Core and
/// refreshes `history` so the table shows them ended without waiting for the
/// next periodic poll.
pub async fn close_connections(
    runtime: DesktopRuntime,
    history: Arc<Mutex<ConnectionHistory>>,
    ids: Vec<String>,
) -> usize {
    if ids.is_empty() {
        return 0;
    }
    let closed = runtime.close_connections(&ids);
    if !closed.is_empty() {
        tokio::time::sleep(CLOSE_SETTLE).await;
    }
    sync_connection_history(&runtime, &history).await;
    closed.len()
}

/// Closes every live connection on the running Core without stopping capture,
/// then refreshes `history` immediately.
pub async fn close_all_connections(
    runtime: DesktopRuntime,
    history: Arc<Mutex<ConnectionHistory>>,
) -> usize {
    let closed = runtime.close_all_connections();
    if closed > 0 {
        tokio::time::sleep(CLOSE_SETTLE).await;
    }
    sync_connection_history(&runtime, &history).await;
    closed
}

/// The connection page's clear button: drops finished (completed and
/// failed) history rows, keeps active ones, and returns how many were
/// removed.
pub fn clear_finished_connections(history: &Mutex<ConnectionHistory>) -> usize {
    history
        .lock()
        .expect("connection history mutex")
        .clear_finished(now_unix())
}

/// Binds finished-connection retention to whether the main window is open;
/// turning it off immediately clears all non-active rows.
pub fn set_retain_finished_connections(history: &Mutex<ConnectionHistory>, retain: bool) {
    history
        .lock()
        .expect("connection history mutex")
        .set_retain_finished(retain, now_unix());
}

fn now_unix() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

pub fn stopped_native_core_status() -> NativeCoreStatus {
    NativeCoreStatus {
        state: egrio_core::NativeCoreState::Stopped,
        listen_addr: None,
        listener_fallback: None,
        dns_listen_addr: None,
        started_at_unix: None,
        updated_at_unix: now_unix(),
        active_sessions: 0,
        accepted_sessions: 0,
        completed_sessions: 0,
        failed_sessions: 0,
        last_error: None,
    }
}
