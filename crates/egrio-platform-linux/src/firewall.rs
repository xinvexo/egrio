use crate::network_state::{require_owned_link, TunCheckpoint};

/// Installs the kill switch, or replaces it in place without a moment
/// without the table.
pub(crate) fn apply(checkpoint: &TunCheckpoint) -> Result<(), String> {
    require_owned_link(checkpoint)?;
    crate::nft::replace(
        &checkpoint.config.nft_table(),
        &checkpoint.ownership,
        &nft_script(checkpoint),
    )
}
pub(crate) fn restore(checkpoint: &TunCheckpoint) -> Result<(), String> {
    if checkpoint.applied {
        // Rolling back an in-place update: the baseline's kill switch.
        return apply(checkpoint);
    }
    crate::nft::remove(&checkpoint.config.nft_table(), &checkpoint.ownership)
}
/// Hardware link types (`linux/if_arp.h`):
/// - `ARPHRD_ETHER` (`1`): Ethernet, Wi-Fi, USB-Ethernet (and virtual bridges/veths);
/// - `ARPHRD_PPP` (`512`): PPPoE / PPP dial-up;
/// - `ARPHRD_RAWIP` (`519`): modern `qmi_wwan` / `cdc_mbim` / `rmnet` WWAN cellular.
const ARPHRD_ETHER: u16 = 1;
const ARPHRD_PPP: u16 = 512;
const ARPHRD_RAWIP: u16 = 519;

fn parse_devtype(uevent: Option<&str>) -> Option<&str> {
    uevent?
        .lines()
        .find_map(|line| line.strip_prefix("DEVTYPE="))
}

fn classify_sysfs_link(
    link_type: u16,
    device_link_target: Option<&str>,
    uevent: Option<&str>,
    has_tun_flags: bool,
    carries_main_default_route: bool,
) -> bool {
    if has_tun_flags {
        return false;
    }
    let devtype = parse_devtype(uevent);
    if matches!(devtype, Some("wireguard")) {
        return false;
    }
    if link_type == ARPHRD_PPP || link_type == ARPHRD_RAWIP || matches!(devtype, Some("wwan")) {
        return true;
    }
    if link_type == ARPHRD_ETHER {
        let is_virtual = device_link_target
            .is_some_and(|target| target.contains("/devices/virtual/"))
            || matches!(devtype, Some("bridge" | "veth" | "vlan" | "bond"));
        return !is_virtual || carries_main_default_route;
    }
    false
}

fn link_carries_main_default_route(link: &str) -> bool {
    ["-4", "-6"].into_iter().any(|family| {
        crate::command::json(crate::command::OsCommand::new(
            "ip",
            ["-j", family, "route", "show", "table", "main", "default"],
        ))
        .ok()
        .is_some_and(|routes| {
            routes.iter().any(|route| {
                route["type"].as_str().is_none_or(|kind| kind == "unicast")
                    && route["dev"].as_str() == Some(link)
            })
        })
    })
}

/// Whether `link` is a physical uplink (`Documentation/ABI/testing/sysfs-class-net`).
/// Excludes TUN/TAP, WireGuard, and software bridges/veths (`docker0`, `virbr0`,
/// `lxdbr0`, `veth*`) that do not carry the host's `main` default route, while
/// recognizing Ethernet, Wi-Fi, PPP, and WWAN cellular (`ARPHRD_RAWIP` / `wwan`).
pub(crate) fn is_uplink(link: &str) -> bool {
    if link.is_empty() || link == "lo" || link.contains('/') {
        return false;
    }
    let sys_dir = format!("/sys/class/net/{link}");
    let Some(link_type) = std::fs::read_to_string(format!("{sys_dir}/type"))
        .ok()
        .and_then(|value| value.trim().parse::<u16>().ok())
    else {
        return false;
    };
    let has_tun_flags = std::path::Path::new(&format!("{sys_dir}/tun_flags")).exists();
    let uevent = std::fs::read_to_string(format!("{sys_dir}/uevent")).ok();
    let link_target = std::fs::read_link(&sys_dir)
        .ok()
        .map(|path| path.to_string_lossy().into_owned());
    // Fast path without spawning `ip route` unless this is a virtual Ethernet
    // device (e.g. a workstation LAN bridge `br0` vs `docker0`).
    if !classify_sysfs_link(
        link_type,
        link_target.as_deref(),
        uevent.as_deref(),
        has_tun_flags,
        true,
    ) {
        return false;
    }
    if classify_sysfs_link(
        link_type,
        link_target.as_deref(),
        uevent.as_deref(),
        has_tun_flags,
        false,
    ) {
        return true;
    }
    link_carries_main_default_route(link)
}

/// How the table refuses a packet: a TCP segment with a reset, anything else
/// as unreachable. The ICMP error of nft's plain `reject` reaches a SYN's
/// socket while its sender still holds it, so the kernel only queues the
/// error and fails the connect when the SYN is sent again, a second later
/// (`tcp_v4_err`, net/ipv4/tcp_ipv4.c). Until then epoll reports the socket
/// in error and not closed, an event systemd-resolved's TCP stream does
/// nothing about: asking an uplink's resolver over TCP, as it does once its
/// UDP send was refused, it spins for that second and answers no `resolvectl`
/// call meanwhile. A reset closes the connect at once.
const REFUSE: &str = "meta l4proto tcp reject with tcp reset\nreject\n";

/// Leak protection while the TUN runs: what goes through the TUN, Egrio's
/// own marked egress and loopback pass; DNS leaving by a physical uplink,
/// fake IPs outside the TUN and, when the TUN carries no IPv6, IPv6 are
/// refused. Everything else passes: what other software sends outside the
/// TUN on purpose (another VPN's own connections and its DNS, a socket bound
/// to an interface). The table goes with the session, so a stopped or
/// crashed Egrio leaves the network as it is without Egrio.
pub(crate) fn nft_script(checkpoint: &TunCheckpoint) -> String {
    let config = &checkpoint.config;
    let mut rules = format!(
        "oifname \"lo\" accept\nmeta mark {} accept\noifname \"{}\" accept\n",
        config.mark(),
        config.interface_name
    );
    if config.capture_dns {
        rules.push_str(
            "meta oiftype { ether, ppp, 519 } meta l4proto { tcp, udp } th dport { 53, 853 } goto refuse\n",
        );
    }
    let prefixes = |prefixes: &[egrio_runtime::IpPrefix], v4: bool| {
        prefixes
            .iter()
            .filter(|prefix| prefix.address.is_ipv4() == v4)
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    };
    // A fake IP means something only to the Core: outside the TUN the
    // connect fails at once instead of waiting for a peer that is not there.
    for (family, v4) in [("ip", true), ("ip6", false)] {
        let fake = prefixes(&checkpoint.fake_ip_prefixes, v4);
        if !fake.is_empty() {
            rules.push_str(&format!(
                "{family} daddr {{ {} }} goto refuse\n",
                fake.join(", ")
            ));
        }
    }
    if checkpoint.ipv4_only {
        // No IPv6 enters the TUN, so none leaves outside it but the link's
        // own (DHCPv6, neighbour discovery), the LAN scopes and the excluded
        // destinations.
        rules.push_str("udp sport 546 udp dport 547 accept\nicmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept\n");
        if config.allow_lan {
            rules.push_str("ip6 daddr { fc00::/7, fe80::/10, ff00::/8 } accept\n");
        }
        let excluded = prefixes(&checkpoint.excluded_prefixes, false);
        if !excluded.is_empty() {
            rules.push_str(&format!("ip6 daddr {{ {} }} accept\n", excluded.join(", ")));
        }
        rules.push_str("meta nfproto ipv6 goto refuse\n");
    }
    let table = config.nft_table();
    let chain = |name: &str, rules: &str| {
        rules
            .lines()
            .map(|rule| format!("add rule inet {table} {name} {rule}\n"))
            .collect::<String>()
    };
    format!(
        "add table inet {table} {{ comment \"{}\"; }}\n\
         add chain inet {table} refuse\n{}\
         add chain inet {table} output {{ type filter hook output priority -150; policy accept; }}\n{}",
        checkpoint.ownership,
        chain("refuse", REFUSE),
        chain("output", &rules),
    )
}

#[cfg(test)]
mod tests {
    use super::classify_sysfs_link;

    #[test]
    fn uplink_classifier_excludes_container_bridges_and_vpns_while_keeping_hardware_and_wwan() {
        // Hardware / VirtIO Ethernet and Wi-Fi.
        assert!(classify_sysfs_link(
            1,
            Some("../../devices/pci0000:00/0000:00:14.3/net/wlan0"),
            Some("DEVTYPE=wlan\nINTERFACE=wlan0\n"),
            false,
            false,
        ));
        // PPPoE and WWAN cellular (`ARPHRD_RAWIP = 519` or `DEVTYPE=wwan`).
        assert!(classify_sysfs_link(
            512,
            Some("../../devices/virtual/net/ppp0"),
            None,
            false,
            false,
        ));
        assert!(classify_sysfs_link(
            519,
            Some("../../devices/pci0000:00/0000:00:14.0/usb1/net/wwan0"),
            None,
            false,
            false,
        ));
        assert!(classify_sysfs_link(
            65534,
            Some("../../devices/pci0000:00/0000:00:14.0/usb1/net/wwan0"),
            Some("DEVTYPE=wwan\n"),
            false,
            false,
        ));
        // Container/VM bridges (`docker0`, `virbr0`, `lxdbr0`, `veth*`) without default route.
        assert!(!classify_sysfs_link(
            1,
            Some("../../devices/virtual/net/docker0"),
            Some("DEVTYPE=bridge\n"),
            false,
            false,
        ));
        assert!(!classify_sysfs_link(
            1,
            Some("../../devices/virtual/net/veth12ab"),
            None,
            false,
            false,
        ));
        // Workstation LAN bridge carrying the `main` unicast default route.
        assert!(classify_sysfs_link(
            1,
            Some("../../devices/virtual/net/br0"),
            Some("DEVTYPE=bridge\n"),
            false,
            true,
        ));
        // Foreign VPN TUN (`tailscale0`, `tun0`) and WireGuard (`wg0`) never qualify.
        assert!(!classify_sysfs_link(
            65534,
            Some("../../devices/virtual/net/tailscale0"),
            None,
            true,
            true,
        ));
        assert!(!classify_sysfs_link(
            65534,
            Some("../../devices/virtual/net/wg0"),
            Some("DEVTYPE=wireguard\n"),
            false,
            true,
        ));
    }
}
