//! macOS: the launchd service that applies TUN mode as root for the desktop
//! (see the macOS platform document), and the desktop's side of its packet
//! channel.

mod capabilities;
mod channel;
pub mod host;
mod identity;
mod install;

pub use capabilities::{MacosServiceHandler, MacosServiceResources};
pub use identity::SignedPeers;
pub use install::MACOS_DAEMON_BTM_DISABLED_MARKER;
