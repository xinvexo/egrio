use std::sync::Arc;

use egrio_core::{EgressSocketGuard, NativeCoreEgressConfig};

/// Read-only physical egress inputs shared by Core startup and standalone
/// probes. OS resolver discovery and interface binding stay in this platform.
#[derive(Debug)]
pub struct MacosPhysicalEgress {
    pub config: NativeCoreEgressConfig,
    pub socket_guard: Arc<dyn EgressSocketGuard>,
}

impl MacosPhysicalEgress {
    pub fn capture() -> Result<Self, String> {
        let binder = crate::MacosEgressInterfaceBinder::capture()?;
        Ok(Self {
            config: NativeCoreEgressConfig {
                dns_servers: binder.uplink_resolvers()?,
                // The host applies the profile's IPv6 DNS policy after assembling
                // these physical resolver inputs. Numeric IPv6 stays usable either way.
                ipv6_enabled: false,
                refuse_private_destinations: false,
            },
            socket_guard: Arc::new(binder),
        })
    }
}
