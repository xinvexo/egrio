//! Non-GUI hosts for Egrio (`egrio-node` CLI and `egrio-server` host).
//!
//! `egrio-daemon` holds the `egrio-node` command line (`cli` and
//! `profile_handoff`, gated behind `capture`) and the headless server host
//! behind `egrio-server` (`server`, gated behind `server`). Process-level
//! bootstrap helpers live in `egrio-host`; privileged-service controls and
//! Runtime assembly live in `egrio-sdk`; the service protocol and capability
//! handlers live in `egrio-service`.

#[cfg(feature = "capture")]
pub mod cli;
#[cfg(feature = "capture")]
pub mod profile_handoff;
#[cfg(feature = "server")]
pub mod server;
