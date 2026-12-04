mod attribution;
mod buffer_pool;
mod capacity;
mod capture;
mod connection_termination;
pub use connection_termination::{ConnectionFailureCause, ConnectionTermination};
/// The server-role certificate-loading subsystem;
/// linked only into server builds.
#[cfg(feature = "server")]
mod certificate;
mod device;
mod dns;
mod egress;
mod geodata;
mod inbound;
mod outbound;
pub use outbound::OutboundStage;
mod packet;
mod policy_group;
mod prefixed;
mod profile;
mod protocols;
mod relay;
mod rule_engine;
mod runtime;
mod session_registry;
mod sniff;
mod status;
mod suspension;
mod target;
mod tcp_flow;
pub use tcp_flow::{TcpFlowBudget, TcpFlowIoAction, TcpFlowIoSide, TcpFlowStage};
mod telemetry;
#[cfg(test)]
mod test_support;
/// Shared client-side TLS (the rustls `ClientConfig` builder the encrypted
/// outbound hops reuse). Server-side TLS lives in `certificate.rs`.
mod tls;
mod udp;
pub use udp::{
    UdpTransportDiagnostics, UdpTransportErrorSource, UdpTransportFailure,
    UdpTransportFailureCause, UdpTransportStage,
};

/// Bench-only wrappers over crate-internal hot paths — the session tables
/// (`session_tables` bench) and the outbound protocol codec paths
/// (`outbound_hot_paths` bench). Never part of the shipping API.
#[cfg(feature = "bench-internals")]
pub mod bench_internals {
    pub use crate::buffer_pool::{pooled_buffer_bytes, pooled_buffers_in_class};
    pub use crate::outbound::udp_buffer_borrows;
    pub use crate::packet::bench::BenchPacketClassifier;
    pub use crate::protocols::hysteria2::bench::BenchHysteria2UdpFrame;
    pub use crate::protocols::shadowsocks::codec::bench::{
        BenchShadowsocksStreamCodec, BenchShadowsocksUdpCodec, SHADOWSOCKS_MAX_TCP_CHUNK,
    };
    pub use crate::protocols::trojan::codec::bench::BenchTrojanPreamble;
    pub use crate::relay::relay_buffer_borrows;
    pub use crate::session_registry::bench::BenchSessionRegistry;
    pub use crate::udp::bench::{BenchUdpDatagram, BenchUdpSessionTable};
}

pub use attribution::{FlowKey, FlowProtocol, FlowScanner, ProcessInfo, FLOW_SCAN_BATCH};
pub use capacity::CoreCapacityConfig;
pub use capture::{
    validate_fake_ip_capture_addresses, validate_fake_ip_excluded_destinations,
    NativeCoreCaptureConfig, NativeCoreDnsHijackConfig, NativeCoreDnsHijackMode,
    NativeCoreInterfaceNetwork,
};
pub use device::CoreOutboundStream;
pub use device::{
    ConnectionCutoverReport, CorePolicyApplyReport, CorePolicyState, CorePolicyUpdate,
    CoreStartInputs, CoreStateAudit, NativeCoreDevice, NativeCoreDeviceRunReport,
    NativeCoreDeviceState, NativeCoreDeviceStatus, PreparedCorePolicyUpdate, PreparedCoreProfile,
    RetirementTicket,
};
pub use dns::config::{
    DnsDomainPattern, DnsHost, DnsMode, DnsNameServerPolicy, DnsRoute, DnsTransport, DnsUpstream,
    FakeIpRange, RuntimeDnsConfig,
};
pub use egress::{
    is_forbidden_direct_destination, CaptureEgressOverlay, EgressAddressFamily, EgressBinding,
    EgressNetwork, EgressPolicyRejection, EgressSocketContext, EgressSocketDescriptor,
    EgressSocketGuard, NativeCoreEgressConfig,
};
pub use geodata::{
    extract_geoip, extract_geosite, geoip_code, geoip_file_codes, geosite_file_codes,
    geosite_selection, referenced_codes, GeoDataCodes, GeoDataContent, GeoIpContent,
    GeoSiteContent, GeoSiteContentBuilder, GeoSiteDomainKind,
};
pub use inbound::{
    local_listener_address, AnyTlsServerOptions, BoundInboundStatus, CoreInbound,
    CoreInboundListener, CoreSessionManager, CoreSessionStartConfig, Hysteria2ServerOptions,
    ListenerBindingReport, RealityServerConfig, ServerSecurityConfig, ServerTransportConfig,
    VlessInboundUser,
};
pub use packet::{
    PacketDevice, PacketInterest, PacketQueue, PacketReady, PacketSend, ReceivedPacket,
};
pub use policy_group::DEFAULT_PROBE_TEST_URL;
pub use profile::{
    file_path, rule_text, AnyTlsNodeOptions, GrpcTransportOptions, HttpNodeOptions,
    Hysteria2NodeOptions, NodeTlsOptions, NodeTransportOptions, OpenVpnNodeOptions, PolicyGroup,
    PolicyGroupKind, ProxyNode, ProxyNodeOptions, ProxyProtocol, RealityNodeOptions, RouteRule,
    RouteRules, RouteRulesBuilder, RouteRulesIter, RouteRulesTooLarge, RuleKind, RuleSetBehavior,
    RuleSetContent, RuleSetEntries, RuleSetEntriesBuilder, RuleSetTooLarge, RuntimeProfile,
    ShadowsocksNodeOptions, Socks5NodeOptions, TrafficPolicyMode, TrojanNodeOptions,
    VlessNodeOptions, WireGuardNodeOptions, WsTransportOptions,
};
pub use protocols::wireguard::parse_wireguard_reserved_base64;
pub use rule_engine::{
    default_global_outbound, rule_support_issues, validate_rule_set_entries, RouteDecision,
    RouteEvaluation, RouteMatchInput, RouteMatchKind, RuleEngine, RuleEngineCompileWarning,
    TransportNetwork,
};
pub use runtime::{
    option_support_issue, option_support_issue_detail, probe_profile_node, proxy_support_issue,
    proxy_support_issue_detail, proxy_udp_enabled, ProfileProbes, ProxySupportIssue,
};
pub use session_registry::{
    SessionPhase, SessionPhaseCounts, SessionRegistryCounters, SessionSnapshot,
};
pub use sniff::SniffCounters;
pub use status::{ListenerFallback, NativeCoreState, NativeCoreStatus, PortUnavailable};
pub use telemetry::{
    traffic_telemetry_snapshot, FinishedSessionCursor, PerUserTraffic, TelemetryStamp,
    TrafficConnectionProtocol, TrafficConnectionSnapshot, TrafficConnectionState,
    TrafficRateHistory, TrafficSecondSample, TrafficTelemetrySnapshot, TrafficVolume,
    TRAFFIC_HISTORY_SLOTS,
};
