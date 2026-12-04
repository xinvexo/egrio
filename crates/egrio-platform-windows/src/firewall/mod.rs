mod plan;
#[cfg(windows)]
mod windows_wfp;

pub use plan::windows_firewall_kill_switch_filter_plan;
#[cfg(windows)]
pub use windows_wfp::{
    start_windows_firewall_kill_switch_session, windows_firewall_observe_kill_switch_filter_keys,
    WindowsFirewallKillSwitchSession,
};

use serde::{Deserialize, Serialize};

/// The IPv6 posture the filter plan enforces while capture is active. IPv6 is
/// either tunneled or blocked unless the operator explicitly chooses `Off`,
/// so global IPv6 never leaks alongside a captured IPv4 default route.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum WindowsFirewallIpv6Mode {
    /// IPv6 is routed into the tunnel like IPv4.
    Tunnel,
    /// No IPv6 enters the tunnel, so it is blocked but for loopback, the LAN
    /// scopes and excluded destinations: none leaks to the physical network.
    #[default]
    Block,
    /// No IPv6 filters at all: an explicit operator choice to leave global
    /// IPv6 to the OS (a leak relative to capture), warned about loudly.
    Off,
}

impl WindowsFirewallIpv6Mode {
    /// True when IPv6 DNS outside the tunnel is blocked: IPv6 is tunneled or
    /// blocked.
    pub fn guards_v6_dns(self) -> bool {
        !matches!(self, Self::Off)
    }

    /// True when IPv6 stays out of the tunnel and is blocked, with the
    /// loopback, LAN-scope and excluded-destination permits under the block.
    pub fn blocks_v6(self) -> bool {
        matches!(self, Self::Block)
    }

    /// True when IPv6 is routed into the tunnel.
    pub fn tunnels_v6(self) -> bool {
        matches!(self, Self::Tunnel)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowsFirewallKillSwitchFilterPlanInput {
    pub wintun_interface_index: u32,
    pub protected_app_paths: Vec<String>,
    pub ipv6: WindowsFirewallIpv6Mode,
    /// Whether LAN scopes (including `fc00::/7` unique-local IPv6) may pass
    /// when IPv6 is blocked outside the tunnel.
    pub allow_lan: bool,
    /// Destinations the capture routes leave outside the tunnel.
    pub excluded_prefixes: Vec<egrio_runtime::IpPrefix>,
    /// The Core's fake-IP pool and its IPv6 projection, blocked outside the
    /// tunnel.
    pub fake_ip_prefixes: Vec<egrio_runtime::IpPrefix>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowsFirewallKillSwitchFilterPlan {
    pub production_ready: bool,
    pub filters: Vec<WindowsFirewallKillSwitchFilterSpec>,
    pub blockers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowsFirewallKillSwitchFilterSpec {
    pub key: String,
    pub name: String,
    pub sublayer: WindowsFirewallSublayerKind,
    pub layer: WindowsFirewallKillSwitchLayer,
    pub action: WindowsFirewallKillSwitchAction,
    pub weight: u64,
    pub conditions: Vec<WfpCondition>,
    pub rationale: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum WindowsFirewallSublayerKind {
    Traffic,
    DnsLeakPrevention,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum WindowsFirewallKillSwitchLayer {
    AleAuthConnectV4,
    AleAuthConnectV6,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum WindowsFirewallKillSwitchAction {
    Permit,
    Block,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum WfpCondition {
    AppIdFromPath(String),
    InterfaceIndex(u32),
    InterfaceType(u32),
    RemoteAddress(egrio_runtime::IpPrefix),
    RemotePort(u16),
}
