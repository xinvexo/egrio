//! Configurable capacity and concurrency budgets for a compiled Core and its
//! inbound listeners.
//!
//! A deployment's role is composition rather than a mode flag: [`Default`]
//! yields the lean footprint of a local endpoint or embedded client, while
//! [`CoreCapacityConfig::high_throughput`] scales session ledgers, UDP
//! associations, DNS caches, replay filters, and listener quotas for multi-user
//! server deployments (with zero local-capture UDP reserve).

/// Capacity and concurrency budgets of a [`crate::NativeCoreDevice`] and its
/// [`crate::CoreSessionManager`] inbound listeners.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoreCapacityConfig {
    /// Maximum concurrently registered TCP relay sessions in the Core ledger.
    pub max_tcp_sessions: usize,
    /// Maximum concurrent UDP flow entries in the Core session table.
    pub max_udp_sessions: usize,
    /// Global cap on concurrent upstream UDP associations and pending fake-IP
    /// preparations.
    pub max_udp_associations: usize,
    /// Places in `max_udp_sessions` reserved exclusively for local TUN capture
    /// (`inbound == "tun"`). Set to `0` on deployments without packet capture
    /// so inbound faces and UDP listeners may use the entire session table.
    pub udp_capture_reserve: usize,
    /// Maximum concurrent UDP session entries one authenticated user may hold.
    pub max_udp_sessions_per_user: usize,
    /// Global byte ceiling across all UDP send mailboxes and pending fake-IP
    /// preparations; excess datagrams are dropped without blocking.
    pub max_udp_queued_bytes: usize,
    /// Resident slot capacity of the shared wire DNS cache.
    pub dns_cache_capacity: usize,
    /// Resident domain capacity of the decoded address-family DNS cache.
    pub dns_answers_capacity: usize,
    /// Per-listener cap on concurrent unauthenticated TCP/TLS/WS/gRPC
    /// handshakes.
    pub listener_pre_auth: usize,
    /// Per-listener cap on concurrent authenticated sessions.
    pub listener_active_sessions: usize,
    /// Per-listener cap on concurrent unauthenticated REALITY camouflage
    /// fallback relays.
    pub listener_camouflage: usize,
    /// Per-listener cap on concurrent open HTTP/2 gRPC (`gun`) carrier
    /// connections.
    pub listener_h2_connections: usize,
    /// Per-listener cap on concurrent authenticated AnyTLS TLS/REALITY carrier
    /// sessions.
    pub anytls_max_connections: usize,
    /// Concurrent DNS listener queries, and the maximum open TCP DNS clients.
    pub listener_active_dns_queries: usize,
    /// Per-endpoint cap on concurrent authenticated Hysteria2 QUIC client
    /// connections.
    pub hysteria2_max_connections: usize,
    /// Per-endpoint cap on concurrent unauthenticated Hysteria2 QUIC + HTTP/3
    /// handshakes.
    pub hysteria2_max_pre_auth: usize,
    /// Per-endpoint FIFO ring cap on lingering 404 masquerade Hysteria2
    /// connections after credential refusal.
    pub hysteria2_max_refused_linger: usize,
    /// Per-listener cap on concurrent Shadowsocks 2022 UDP client sessions.
    pub shadowsocks_udp_max_sessions: usize,
    /// Per-listener sliding-window capacity for Shadowsocks salt and REALITY
    /// `session_id` replay filters.
    pub replay_filter_capacity: usize,
}

impl Default for CoreCapacityConfig {
    fn default() -> Self {
        Self {
            max_tcp_sessions: 4096,
            max_udp_sessions: 1024,
            max_udp_associations: 1024,
            udp_capture_reserve: 256,
            max_udp_sessions_per_user: 64,
            max_udp_queued_bytes: 64 * 1024 * 1024,
            dns_cache_capacity: 1024,
            dns_answers_capacity: 4096,
            listener_pre_auth: 512,
            listener_active_sessions: 2048,
            listener_camouflage: 64,
            listener_h2_connections: 512,
            anytls_max_connections: 512,
            listener_active_dns_queries: 1024,
            hysteria2_max_connections: 256,
            hysteria2_max_pre_auth: 256,
            hysteria2_max_refused_linger: 64,
            shadowsocks_udp_max_sessions: 1024,
            replay_filter_capacity: 8192,
        }
    }
}

impl CoreCapacityConfig {
    /// High-concurrency preset for multi-user proxy server deployments without
    /// local packet capture.
    pub const fn high_throughput() -> Self {
        Self {
            max_tcp_sessions: 32_768,
            max_udp_sessions: 16_384,
            max_udp_associations: 16_384,
            udp_capture_reserve: 0,
            max_udp_sessions_per_user: 512,
            max_udp_queued_bytes: 256 * 1024 * 1024,
            dns_cache_capacity: 16_384,
            dns_answers_capacity: 16_384,
            listener_pre_auth: 2_048,
            listener_active_sessions: 32_768,
            listener_camouflage: 128,
            listener_h2_connections: 4_096,
            anytls_max_connections: 4_096,
            listener_active_dns_queries: 4_096,
            hysteria2_max_connections: 2_048,
            hysteria2_max_pre_auth: 512,
            hysteria2_max_refused_linger: 128,
            shadowsocks_udp_max_sessions: 16_384,
            replay_filter_capacity: 65_536,
        }
    }

    /// Clamps floor invariants so zero-valued caller inputs cannot construct
    /// unusable tables or underflow `max_udp_sessions - udp_capture_reserve`.
    pub(crate) fn sanitized(self) -> Self {
        let max_udp_sessions = self.max_udp_sessions.max(1);
        Self {
            max_tcp_sessions: self.max_tcp_sessions.max(1),
            max_udp_sessions,
            max_udp_associations: self.max_udp_associations.max(1),
            udp_capture_reserve: self.udp_capture_reserve.min(max_udp_sessions),
            max_udp_sessions_per_user: self.max_udp_sessions_per_user.max(1),
            max_udp_queued_bytes: self.max_udp_queued_bytes.max(512 * 1024),
            dns_cache_capacity: self.dns_cache_capacity.max(1),
            dns_answers_capacity: self.dns_answers_capacity.max(1),
            listener_pre_auth: self.listener_pre_auth.max(1),
            listener_active_sessions: self.listener_active_sessions.max(1),
            listener_camouflage: self.listener_camouflage,
            listener_h2_connections: self.listener_h2_connections.max(1),
            anytls_max_connections: self.anytls_max_connections.max(1),
            listener_active_dns_queries: self.listener_active_dns_queries.max(1),
            hysteria2_max_connections: self.hysteria2_max_connections.max(1),
            hysteria2_max_pre_auth: self.hysteria2_max_pre_auth.max(1),
            hysteria2_max_refused_linger: self.hysteria2_max_refused_linger,
            shadowsocks_udp_max_sessions: self.shadowsocks_udp_max_sessions.max(1),
            replay_filter_capacity: self.replay_filter_capacity.max(1),
        }
    }
}
