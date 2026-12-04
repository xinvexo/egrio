//! The desktop end of the macOS packet channel: binds Core egress to the
//! physical uplink before the tunnel's routes exist and adopts the utun
//! descriptor that rode the channel response.

use std::sync::Arc;

use egrio_core::PacketDevice;
use egrio_platform_macos::MacosTunDevice;

use crate::protocol::PacketChannel;
use crate::remote::{LeasedPacketDevice, ServicePlatform, TunEgressLease};
use crate::transport::ResponseAttachment;

impl ServicePlatform {
    /// Binds the Core's sockets to the physical uplink, with that uplink's
    /// resolvers, before the service publishes the tunnel's routes. Returns
    /// an RAII lease that withdraws the binding if opening is cancelled or
    /// fails.
    pub(crate) fn bind_egress_before_open(&self) -> Result<Arc<TunEgressLease>, String> {
        let generation = self.tun_egress().activate()?;
        Ok(Arc::new(TunEgressLease::new(
            self.tun_egress_arc(),
            generation,
        )))
    }

    /// The utun's one descriptor, whatever `queues` asks.
    pub(crate) fn attach_packet_channel(
        &self,
        channel: PacketChannel,
        mut attachment: ResponseAttachment,
        lease: Arc<TunEgressLease>,
        _queues: usize,
    ) -> Result<Vec<Box<dyn PacketDevice>>, String> {
        let PacketChannel::Utun(_) = channel else {
            return Err("the macOS service answered with another platform's packet channel".into());
        };
        let socket = attachment
            .take_descriptor()
            .ok_or("the macOS service sent no utun descriptor")?;
        Ok(LeasedPacketDevice::wrap(
            vec![Box::new(MacosTunDevice::adopt(socket))],
            lease,
        ))
    }

    /// A utun reads through one descriptor.
    pub(crate) fn tun_queue_limit(&self) -> usize {
        1
    }

    pub(crate) fn tun_reserved_addresses(&self) -> Vec<std::net::IpAddr> {
        egrio_platform_macos::macos_tun_reserved_addresses()
    }
}
