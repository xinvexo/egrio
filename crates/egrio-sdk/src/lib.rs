mod bootstrap;
mod checkpoint;
mod file_checkpoint;
#[cfg(all(feature = "platform-macos", target_os = "macos"))]
mod macos_service;
#[cfg(any(test, feature = "test-support"))]
mod memory_platform;
#[cfg(any(
    feature = "platform-windows",
    feature = "platform-macos",
    feature = "platform-linux"
))]
pub mod privileged_service;

#[cfg(feature = "platform-linux")]
pub use bootstrap::LinuxServiceConfig;
#[cfg(feature = "platform-macos")]
pub use bootstrap::MacosServiceConfig;
#[cfg(feature = "platform-windows")]
pub use bootstrap::WindowsServiceConfig;
pub use bootstrap::{
    EgrioSdk, EgrioSdkBuilder, RecoveryBootstrapError, RecoveryBootstrapReport, RuntimeCreateError,
    RuntimeRemoveError, SdkBuildError, SdkBuildErrorCode,
};
pub use checkpoint::InMemoryCheckpointStore;
pub use egrio_runtime::{
    PlatformLeaseCoordinator, PlatformLeaseStatus, RecoveryReservationError, RuntimeGeneration,
    RuntimeId, RuntimeState,
};
/// The Core egress guard that pairs with [`EgrioSdkBuilder::linux_service`].
#[cfg(all(feature = "platform-linux", target_os = "linux"))]
pub use egrio_service::linux::ServiceMarkingSocketGuard;
pub use file_checkpoint::FileCheckpointStore;
#[cfg(all(feature = "platform-macos", target_os = "macos"))]
pub use macos_service::{macos_service_hello, MacosServiceHello};
#[cfg(any(test, feature = "test-support"))]
pub use memory_platform::{InMemoryPlatform, InMemorySystemProxyCheckpoint};
