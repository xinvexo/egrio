//! The PF sub-anchor that steers macOS Internet Sharing traffic into the TUN.
//!
//! When Internet Sharing is on, `com.apple.internet-sharing` installs
//! `pass on bridge100 all flags any keep state rtable <ext_if_index>` in both
//! `shared_v4` and `shared_v6`. XNU maps PF's `rtable` to `pftag_rtableid`,
//! which forces `ip_forward()` and `ip6_forward()` (`bsd/netinet/ip_input.c`,
//! `bsd/netinet6/ip6_forward.c`) to do an interface-scoped route lookup on the
//! shared uplink, bypassing the tunnel's unscoped routes. Meanwhile
//! `mDNSResponder`'s DNS proxy answers queries on the bridge using the uplink's
//! scoped resolvers, bypassing the tunnel's virtual DNS.
//!
//! `/etc/pf.conf` evaluates wildcard anchors `rdr-anchor "com.apple/*"` and
//! `anchor "com.apple/*"` ahead of the dynamically inserted
//! `com.apple.internet-sharing` anchor (`pf.c` `pf_step_into_anchor`). Loading
//! rules into `com.apple/com.xinvexo.egrio` via `pfctl(8)` therefore:
//! - never touches `/etc/pf.conf`, the main ruleset, or `pfd`'s anchors;
//! - preserves `com.apple.internet-sharing`'s `scrub` rules (MSS clamping and
//!   reassembly) and its `nat on <uplink>` rules for LAN and excluded traffic;
//! - redirects IPv4 DNS on the bridge directly to the virtual DNS (`198.18.0.1`)
//!   with `rdr pass` (skipping filter rules, `pf.c` `nr->natpass`);
//! - redirects IPv6 DNS on the bridge to the session's local port on the same
//!   interface address so link-local sources (`fe80::/10`) stay within scope
//!   (`ip6_forward.c` rejects cross-zone link-local forwarding);
//! - passes all other bridge traffic with `pass quick ... no state`, aborting
//!   filter evaluation before `com.apple.internet-sharing` sets `rtable`
//!   (`pf.conf(5)` ANCHORS; `pf.c` `pf_test_rule`) and letting STUN/EIF
//!   replies from alternate peers pass freely.
//!
//! Every active state-kill target is persisted to `/var/run/egrio-tun-pf.json`
//! before PF rules are loaded so a restarted service process flushes both the
//! anchor and stale states after a crash.

use std::fmt::Write as _;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::{Command, Stdio};

use egrio_runtime::IpPrefix;
use serde::{Deserialize, Serialize};

/// The child anchor under `/etc/pf.conf`'s `com.apple/*` wildcard point.
pub(super) const PF_ANCHOR: &str = "com.apple/com.xinvexo.egrio";
/// Crash-recovery record of PF state targets for active shared subnets
/// (`/var/run` is cleared at boot).
const STATE_FILE: &str = "/var/run/egrio-tun-pf.json";
const PFCTL: &str = "/sbin/pfctl";

/// One IPv6 address on a shared interface whose port-53 traffic is redirected
/// to a local DNS relay bound on the same address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Ipv6DnsRedirect {
    pub(super) address: Ipv6Addr,
    pub(super) udp_port: u16,
    pub(super) tcp_port: u16,
}

/// The PF rules needed for one shared internal interface (such as `bridge100`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PfInterfaceRules {
    pub(super) interface: String,
    pub(super) ipv4_addresses: Vec<Ipv4Addr>,
    pub(super) ipv6_redirects: Vec<Ipv6DnsRedirect>,
}

/// A PF state-table slice cleared when switching a shared interface onto or
/// off the tunnel (`pfctl -k`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum StateKillTarget {
    /// States whose source or destination lies in `prefix` (the shared IPv4
    /// subnet or IPv6 ULA/global prefix).
    Network { prefix: IpPrefix },
    /// States targeting a specific address (used for a shared bridge's
    /// link-local IPv6 DNS address without touching other interfaces).
    Destination { address: IpAddr },
}

/// Whether `name` is safe to interpolate into a PF rule as an interface name.
pub(super) fn valid_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() < libc::IFNAMSIZ
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

/// Renders the complete anchor ruleset for `interfaces`.
///
/// PF requires all translation (`rdr`) rules before all filter (`pass`) rules
/// (`pf.conf(5)`).
pub(super) fn render_rules(interfaces: &[PfInterfaceRules], virtual_dns: Ipv4Addr) -> String {
    let mut rules = String::new();
    for iface in interfaces {
        if !valid_interface_name(&iface.interface) {
            continue;
        }
        for address in &iface.ipv4_addresses {
            let _ = writeln!(
                rules,
                "rdr pass on {} inet proto {{ udp, tcp }} from any to {} port 53 -> {} port 53",
                iface.interface, address, virtual_dns
            );
        }
        for redirect in &iface.ipv6_redirects {
            let _ = writeln!(
                rules,
                "rdr pass on {} inet6 proto udp from any to {} port 53 -> {} port {}",
                iface.interface, redirect.address, redirect.address, redirect.udp_port
            );
            let _ = writeln!(
                rules,
                "rdr pass on {} inet6 proto tcp from any to {} port 53 -> {} port {}",
                iface.interface, redirect.address, redirect.address, redirect.tcp_port
            );
        }
    }
    for iface in interfaces {
        if !valid_interface_name(&iface.interface) {
            continue;
        }
        let _ = writeln!(rules, "pass quick on {} all no state", iface.interface);
    }
    rules
}

/// Abstraction over kernel PF operations for unit testing.
pub(super) trait PfTable {
    /// Loads `rules` into [`PF_ANCHOR`], persists `record_targets`, and kills
    /// existing states matching `kill_targets`.
    fn apply(
        &mut self,
        rules: &str,
        record_targets: &[StateKillTarget],
        kill_targets: &[StateKillTarget],
    ) -> Result<(), String>;

    /// Flushes [`PF_ANCHOR`], kills states matching `kill_targets`, and removes
    /// the crash-recovery record.
    fn clear(&mut self, kill_targets: &[StateKillTarget]);
}

/// The real kernel PF table driven through `/sbin/pfctl`.
#[derive(Debug, Default)]
pub(super) struct KernelPf;

impl PfTable for KernelPf {
    fn apply(
        &mut self,
        rules: &str,
        record_targets: &[StateKillTarget],
        kill_targets: &[StateKillTarget],
    ) -> Result<(), String> {
        record_state_file(record_targets);
        load_anchor(rules)?;
        kill_states(kill_targets);
        Ok(())
    }

    fn clear(&mut self, kill_targets: &[StateKillTarget]) {
        flush_anchor();
        kill_states(kill_targets);
        let _ = std::fs::remove_file(STATE_FILE);
    }
}

/// Removes any PF anchor rules and recorded shared-subnet states left behind by
/// a previous service process.
pub(super) fn remove_leftovers() {
    let targets = std::fs::read_to_string(STATE_FILE)
        .ok()
        .and_then(|text| serde_json::from_str::<Vec<StateKillTarget>>(&text).ok())
        .unwrap_or_default();
    flush_anchor();
    kill_states(&targets);
    let _ = std::fs::remove_file(STATE_FILE);
}

fn record_state_file(targets: &[StateKillTarget]) {
    let path = Path::new(STATE_FILE);
    if let Ok(bytes) = serde_json::to_vec(targets) {
        let temp = Path::new("/var/run/egrio-tun-pf.json.tmp");
        if std::fs::write(temp, bytes).is_ok() {
            let _ = std::fs::rename(temp, path);
        }
    }
}

fn load_anchor(rules: &str) -> Result<(), String> {
    let mut child = Command::new(PFCTL)
        .args(["-a", PF_ANCHOR, "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("run pfctl: {error}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(rules.as_bytes())
            .map_err(|error| format!("write PF rules to pfctl: {error}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|error| format!("wait for pfctl: {error}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "pfctl -a {PF_ANCHOR} -f - failed ({}): {}",
            output.status,
            stderr.trim()
        ));
    }
    Ok(())
}

fn flush_anchor() {
    let _ = Command::new(PFCTL)
        .args(["-a", PF_ANCHOR, "-F", "all"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn kill_states(targets: &[StateKillTarget]) {
    for target in targets {
        match target {
            StateKillTarget::Network { prefix } => {
                let net = prefix.to_string();
                let any = if prefix.address.is_ipv4() {
                    "0.0.0.0/0"
                } else {
                    "::/0"
                };
                run_pfctl_kill(&["-k", &net]);
                run_pfctl_kill(&["-k", any, "-k", &net]);
            }
            StateKillTarget::Destination { address } => {
                let dst = address.to_string();
                let any = if address.is_ipv4() {
                    "0.0.0.0/0"
                } else {
                    "::/0"
                };
                run_pfctl_kill(&["-k", any, "-k", &dst]);
            }
        }
    }
}

fn run_pfctl_kill(args: &[&str]) {
    let _ = Command::new(PFCTL)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_all_redirects_before_filter_rules() {
        let rules = render_rules(
            &[
                PfInterfaceRules {
                    interface: "bridge100".into(),
                    ipv4_addresses: vec![Ipv4Addr::new(192, 168, 2, 1)],
                    ipv6_redirects: vec![
                        Ipv6DnsRedirect {
                            address: "fe80::1cf6:4cff:fe69:dd64".parse().unwrap(),
                            udp_port: 53001,
                            tcp_port: 53002,
                        },
                        Ipv6DnsRedirect {
                            address: "fdb1:86fa:1ade:af1::1".parse().unwrap(),
                            udp_port: 53003,
                            tcp_port: 53004,
                        },
                    ],
                },
                PfInterfaceRules {
                    interface: "bridge101".into(),
                    ipv4_addresses: vec![Ipv4Addr::new(192, 168, 3, 1)],
                    ipv6_redirects: Vec::new(),
                },
            ],
            Ipv4Addr::new(198, 18, 0, 1),
        );

        let lines: Vec<&str> = rules.lines().collect();
        assert_eq!(
            lines,
            vec![
                "rdr pass on bridge100 inet proto { udp, tcp } from any to 192.168.2.1 port 53 -> 198.18.0.1 port 53",
                "rdr pass on bridge100 inet6 proto udp from any to fe80::1cf6:4cff:fe69:dd64 port 53 -> fe80::1cf6:4cff:fe69:dd64 port 53001",
                "rdr pass on bridge100 inet6 proto tcp from any to fe80::1cf6:4cff:fe69:dd64 port 53 -> fe80::1cf6:4cff:fe69:dd64 port 53002",
                "rdr pass on bridge100 inet6 proto udp from any to fdb1:86fa:1ade:af1::1 port 53 -> fdb1:86fa:1ade:af1::1 port 53003",
                "rdr pass on bridge100 inet6 proto tcp from any to fdb1:86fa:1ade:af1::1 port 53 -> fdb1:86fa:1ade:af1::1 port 53004",
                "rdr pass on bridge101 inet proto { udp, tcp } from any to 192.168.3.1 port 53 -> 198.18.0.1 port 53",
                "pass quick on bridge100 all no state",
                "pass quick on bridge101 all no state",
            ]
        );
    }

    #[test]
    fn pfctl_parses_rendered_rules() {
        let rules = render_rules(
            &[PfInterfaceRules {
                interface: "lo0".into(),
                ipv4_addresses: vec![Ipv4Addr::new(192, 168, 2, 1)],
                ipv6_redirects: vec![Ipv6DnsRedirect {
                    address: "fe80::1".parse().unwrap(),
                    udp_port: 53001,
                    tcp_port: 53002,
                }],
            }],
            Ipv4Addr::new(198, 18, 0, 1),
        );
        let mut child = Command::new(PFCTL)
            .args(["-nf", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn pfctl -nf -");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(rules.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "pfctl -nf - rejected rules: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn invalid_interface_names_are_rejected() {
        assert!(valid_interface_name("bridge100"));
        assert!(valid_interface_name("en0"));
        assert!(!valid_interface_name(""));
        assert!(!valid_interface_name("bridge100; block all"));
        assert!(!valid_interface_name("bridge100\npass"));
        assert!(!valid_interface_name("a_very_long_interface_name"));
    }

    #[test]
    fn state_kill_targets_round_trip_through_json() {
        let targets = vec![
            StateKillTarget::Network {
                prefix: "192.168.2.0/24".parse().unwrap(),
            },
            StateKillTarget::Network {
                prefix: "fdb1:86fa:1ade:af1::/64".parse().unwrap(),
            },
            StateKillTarget::Destination {
                address: "fe80::1cf6:4cff:fe69:dd64".parse().unwrap(),
            },
        ];
        let text = serde_json::to_string(&targets).unwrap();
        let decoded: Vec<StateKillTarget> = serde_json::from_str(&text).unwrap();
        assert_eq!(decoded, targets);
    }
}
