//! The desktop end of the Windows packet channel: maps the shared rings the
//! service duplicated into this process and binds Core egress away from the
//! service-held adapter, which the desktop never opens itself.

use std::sync::Arc;

use egrio_core::PacketDevice;

use crate::protocol::PacketChannel;
use crate::remote::{LeasedPacketDevice, ServicePlatform, TunEgressLease};
use crate::shared_memory::{CHANNEL_ABI_MAJOR, CHANNEL_ABI_MINOR};
use crate::transport::ResponseAttachment;

use super::handles::DuplicatedPacketHandles;
use super::packet::RemoteWindowsPacketDevice;

impl ServicePlatform {
    /// The adapter's one pair of rings, whatever `queues` asks.
    pub(crate) fn attach_packet_channel(
        &self,
        channel: PacketChannel,
        mut attachment: ResponseAttachment,
        _queues: usize,
    ) -> Result<Vec<Box<dyn PacketDevice>>, String> {
        let PacketChannel::SharedRing(handles) = channel else {
            return Err(
                "the Windows service answered with another platform's packet channel".into(),
            );
        };
        // Take RAII ownership of the 5 duplicated kernel handles immediately so
        // any error below closes them automatically on drop.
        let adopted = attachment
            .take_windows_handles()
            .unwrap_or_else(|| DuplicatedPacketHandles::from(&handles).adopt_raw());
        if handles.abi_major != CHANNEL_ABI_MAJOR || handles.abi_minor > CHANNEL_ABI_MINOR {
            return Err("packet channel ABI is incompatible".into());
        }
        let session_id = self
            .client()
            .session_id()
            .ok_or("control session disappeared after packet channel open")?;
        let device = RemoteWindowsPacketDevice::open_adopted(
            session_id.to_string(),
            handles.channel_id,
            handles.mapping_len,
            adopted,
        )?;
        let generation = self
            .tun_egress()
            .activate(handles.interface_index, handles.tunnels_ipv6)?;
        let lease = Arc::new(TunEgressLease::new(self.tun_egress_arc(), generation));
        Ok(LeasedPacketDevice::wrap(vec![Box::new(device)], lease))
    }

    /// Wintun reads through one ring.
    pub(crate) fn tun_queue_limit(&self) -> usize {
        1
    }

    pub(crate) fn tun_reserved_addresses(&self) -> Vec<std::net::IpAddr> {
        self.tun_egress().reserved_addresses()
    }
}
