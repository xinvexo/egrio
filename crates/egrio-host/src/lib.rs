//! Process-level host utilities shared by Egrio entrypoints (`egrio`,
//! `egrio-service`, `egrio-server`, `egrio-node`): descriptor-headroom
//! raising, glibc arena trimming, and minimal stderr `log::Log` wiring.
//!
//! Kept in its own zero-workspace-dependency crate so GUI, service, and
//! headless server binaries share process bootstrap without linking each
//! other's assemblies.

pub mod fd_limit;
pub mod memory_reclaim;
pub mod stderr_log;

pub use fd_limit::{raise_fd_soft_limit, raise_fd_soft_limit_to, FdLimitReport};
pub use memory_reclaim::start_memory_reclaim;
pub use stderr_log::init_stderr_logger;
