mod device;
mod executor;
mod frame;
pub(crate) mod icmp;
mod pipeline;
pub(crate) mod reassembly;
#[cfg(test)]
mod robustness_tests;
pub(crate) mod source_fragment;
pub(crate) mod tcp;

pub(crate) use device::PumpRuntimes;
pub use device::{
    PacketDevice, PacketInterest, PacketQueue, PacketReady, PacketSend, ReceivedPacket,
};
pub(crate) use executor::{
    drain_pump_udp_packets, execute_pump_packet, Answer, AnswerSink, PumpPacketOutcome,
};
pub(crate) use frame::{
    attribution_flow, build_udp_packet, checksums_verify, datagram_frames, packet_protocol,
    split_udp_train, udp_endpoints, udp_train_header, CapturedPacket,
};
#[cfg(test)]
pub(crate) use frame::{ipv4_header_checksum, ipv4_tcp_checksum};
pub(crate) use pipeline::PacketCoreAction;
pub(crate) use source_fragment::ETHERNET_MTU;

#[cfg(feature = "bench-internals")]
pub(crate) mod bench {
    use super::{pipeline::classify_captured_packet, CapturedPacket};
    use crate::runtime::NativeCoreRuntime;
    use crate::RuntimeProfile;

    /// The per-packet classification the pump runs before UDP/ICMP
    /// execution: parse, Fake-IP lookup, DNS capture and rule decision.
    pub struct BenchPacketClassifier {
        runtime: NativeCoreRuntime,
    }

    impl BenchPacketClassifier {
        pub fn compile(profile: &RuntimeProfile) -> Self {
            Self {
                runtime: NativeCoreRuntime::compile_with_egress(profile, Default::default()),
            }
        }

        /// Returns the decided action's name, e.g. `DnsCapture`.
        pub fn classify(&self, packet: &[u8]) -> Result<String, String> {
            classify_captured_packet(&self.runtime, &CapturedPacket::from_bytes(packet))
                .map(|(action, _)| format!("{action:?}"))
        }
    }
}
