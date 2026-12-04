//! The Windows mobile hotspot, through WinRT's
//! `Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager`.
//!
//! A manager is made from one connection profile and starts the hotspot
//! sharing that connection (`CreateFromConnectionProfile`,
//! `StartTetheringAsync`). The machine has one hotspot: every manager reports
//! the same state, whichever connection it was made from, and none says which
//! connection a running hotspot shares. Starting it on another connection
//! while it runs never completes, so a move is a stop and a start.
//!
//! WinRT needs no apartment set up here: `windows-core` enters the
//! multithreaded apartment when an activation finds none.

use std::thread;
use std::time::{Duration, Instant};

use windows_future::{AsyncStatus, IAsyncOperation};
use windows_sys::core::GUID;

use super::bindings::{
    ConnectionProfile, NetworkConnectivityLevel, NetworkInformation,
    NetworkOperatorTetheringManager, NetworkOperatorTetheringOperationResult,
    TetheringOperationStatus, TetheringOperationalState,
};

/// How often a wait here looks again.
const POLL: Duration = Duration::from_millis(100);
/// How long stopping the hotspot may take. Measured: 4 to 18 seconds.
const STOP_DEADLINE: Duration = Duration::from_secs(25);
/// How long starting it may take. Measured: under a second.
const START_DEADLINE: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum HotspotState {
    On,
    Off,
    /// Starting or stopping.
    InTransition,
}

/// The machine's hotspot state; off where there is no connection to read it
/// through or Windows offers no hotspot.
pub(super) fn hotspot_state() -> HotspotState {
    let state = connection_profiles().into_iter().find_map(|profile| {
        NetworkOperatorTetheringManager::CreateFromConnectionProfile(&profile)
            .and_then(|manager| manager.TetheringOperationalState())
            .ok()
    });
    match state {
        Some(TetheringOperationalState::On) => HotspotState::On,
        Some(TetheringOperationalState::InTransition) => HotspotState::InTransition,
        _ => HotspotState::Off,
    }
}

/// The hotspot as the connection of one adapter shares it.
pub(super) struct Hotspot {
    manager: NetworkOperatorTetheringManager,
}

impl Hotspot {
    /// For the connection of the adapter `adapter`, waiting at most
    /// `patience` for Windows to list it: a new adapter's connection profile
    /// appears a moment after the adapter.
    pub(super) fn sharing(adapter: &GUID, patience: Duration) -> Result<Self, String> {
        let until = Instant::now() + patience;
        loop {
            if let Some(profile) = connection_of(adapter) {
                return NetworkOperatorTetheringManager::CreateFromConnectionProfile(&profile)
                    .map(|manager| Self { manager })
                    .map_err(|error| format!("Windows offers no hotspot on it: {error}"));
            }
            if Instant::now() >= until {
                return Err("Windows lists no connection for the adapter".into());
            }
            thread::sleep(POLL);
        }
    }

    /// Stops the hotspot; `leaving` ends the wait early.
    pub(super) fn stop(&self, leaving: &dyn Fn() -> bool) -> Result<(), String> {
        let operation = self
            .manager
            .StopTetheringAsync()
            .map_err(|error| format!("stopping the hotspot: {error}"))?;
        finished(&operation, "stopping the hotspot", STOP_DEADLINE, leaving)
    }

    /// Starts the hotspot sharing this connection; `leaving` ends the wait
    /// early.
    pub(super) fn start(&self, leaving: &dyn Fn() -> bool) -> Result<(), String> {
        let operation = self
            .manager
            .StartTetheringAsync()
            .map_err(|error| format!("starting the hotspot: {error}"))?;
        finished(&operation, "starting the hotspot", START_DEADLINE, leaving)
    }
}

fn connection_profiles() -> Vec<ConnectionProfile> {
    let Ok(profiles) = NetworkInformation::GetConnectionProfiles() else {
        return Vec::new();
    };
    (0..profiles.Size().unwrap_or(0))
        .filter_map(|index| profiles.GetAt(index).ok())
        .collect()
}

/// The connection profile of the adapter `adapter`. A Wi-Fi adapter has one
/// for each network it knows; the connected one is the adapter's connection.
fn connection_of(adapter: &GUID) -> Option<ConnectionProfile> {
    let mut of_adapter = connection_profiles().into_iter().filter(|profile| {
        profile
            .NetworkAdapter()
            .and_then(|found| found.NetworkAdapterId())
            .is_ok_and(|id| {
                (id.data1, id.data2, id.data3, id.data4)
                    == (adapter.data1, adapter.data2, adapter.data3, adapter.data4)
            })
    });
    let first = of_adapter.next()?;
    let connected = |profile: &ConnectionProfile| {
        profile
            .GetNetworkConnectivityLevel()
            .is_ok_and(|level| level != NetworkConnectivityLevel::None)
    };
    if connected(&first) {
        return Some(first);
    }
    Some(of_adapter.find(connected).unwrap_or(first))
}

/// Waits for a tethering operation and reads its outcome.
fn finished(
    operation: &IAsyncOperation<NetworkOperatorTetheringOperationResult>,
    action: &str,
    deadline: Duration,
    leaving: &dyn Fn() -> bool,
) -> Result<(), String> {
    let until = Instant::now() + deadline;
    loop {
        match operation.Status() {
            Ok(AsyncStatus::Started) => {}
            Ok(_) => break,
            Err(error) => return Err(format!("{action}: {error}")),
        }
        if leaving() {
            return Err(format!("{action}: left unfinished"));
        }
        if Instant::now() >= until {
            let _ = operation.Cancel();
            return Err(format!(
                "{action} did not finish in {} seconds",
                deadline.as_secs()
            ));
        }
        thread::sleep(POLL);
    }
    let result = operation
        .GetResults()
        .map_err(|error| format!("{action}: {error}"))?;
    match result.Status() {
        Ok(TetheringOperationStatus::Success) => Ok(()),
        Ok(status) => Err(format!(
            "{action} failed with tethering status {}: {}",
            status.0,
            result.AdditionalErrorMessage().unwrap_or_default()
        )),
        Err(error) => Err(format!("{action}: {error}")),
    }
}
