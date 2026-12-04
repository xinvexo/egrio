//! The TUN link's resolver in systemd-resolved: the virtual resolver as its
//! DNS server, the default route, and routing domains that send it every name.
//!
//! resolved sends a name to the links whose routing domain matches it with the
//! most labels; `~.` matches every name only weakly, so a name under another
//! link's routing domain (a DHCP search domain, a VPN's route-only domain) goes
//! to that link alone (systemd-resolved.service(8), "Protocols and Routing").
//! While the tunnel runs, the leak rules reject DNS on the physical uplinks, a
//! lookup there fails, resolved's stub leaves the query unanswered, and glibc,
//! which tries the search domains after a name lacks the type asked for (AAAA
//! while IPv6 is off), waits out its timeouts: ten seconds. The TUN link
//! therefore carries the uplinks' routing domains too, and follows them while
//! applied: resolved then asks both links and returns the first successful
//! answer, the virtual resolver's. Another VPN's domains stay its own: its DNS
//! passes, and its resolver answers the names only it knows.

use std::sync::Mutex;

use crate::{
    command::{run, OsCommand},
    config::LINUX_TUN_VIRTUAL_DNS,
    network_state::{links, require_owned_link, TunCheckpoint},
    resolver_watch::ResolverWatch,
};

/// Per applied TUN link, the watch that keeps its routing domains in step.
static FOLLOWERS: Mutex<Vec<(String, ResolverWatch)>> = Mutex::new(Vec::new());

pub(crate) fn apply(checkpoint: &TunCheckpoint) -> Result<(), String> {
    require_owned_link(checkpoint)?;
    let listing = run(&OsCommand::new("resolvectl", ["domain"]))?;
    for command in dns_commands(checkpoint, &listing) {
        run(&command)?;
    }
    if !observe(checkpoint)? {
        return Err("Linux TUN DNS observation did not match".into());
    }
    follow(&checkpoint.config.interface_name);
    Ok(())
}

fn take_follower(
    followers: &mut Vec<(String, ResolverWatch)>,
    name: &str,
) -> Option<ResolverWatch> {
    followers
        .iter()
        .position(|(link, _)| link == name)
        .map(|index| followers.swap_remove(index).1)
}

/// Re-reads the other links' routing domains whenever resolved's state
/// changes. Best effort: without the watch the domains stay as applied.
fn follow(name: &str) {
    let link = name.to_owned();
    let watch = ResolverWatch::start(move || {
        if let Err(error) = follow_domains(&link) {
            log::warn!("Linux TUN routing domains not updated: {error}");
        }
    });
    let previous = {
        let mut followers = FOLLOWERS.lock().expect("Linux TUN DNS followers");
        let previous = take_follower(&mut followers, name);
        match watch {
            Ok(watch) => followers.push((name.to_owned(), watch)),
            Err(error) => {
                log::warn!("Linux TUN routing domains will not follow the network: {error}")
            }
        }
        previous
    };
    drop(previous);
}

fn unfollow(name: &str) {
    let previous = {
        let mut followers = FOLLOWERS.lock().expect("Linux TUN DNS followers");
        take_follower(&mut followers, name)
    };
    drop(previous);
}

/// Sets the TUN link's routing domains again when the other links' changed.
fn follow_domains(name: &str) -> Result<(), String> {
    let listing = run(&OsCommand::new("resolvectl", ["domain"]))?;
    let wanted = tun_domains(name, &listing, crate::firewall::is_uplink);
    if link_domains(name, &listing).as_deref() == Some(&wanted[..]) {
        return Ok(());
    }
    run(&domain_command(name, &wanted)).map(|_| ())
}
fn observe(checkpoint: &TunCheckpoint) -> Result<bool, String> {
    require_owned_link(checkpoint)?;
    let dns = run(&OsCommand::new(
        "resolvectl",
        ["dns", &checkpoint.config.interface_name],
    ))?;
    let domain = run(&OsCommand::new(
        "resolvectl",
        ["domain", &checkpoint.config.interface_name],
    ))?;
    Ok(lists_virtual_dns(&dns) && domain.split_whitespace().any(|value| value == "~."))
}
pub(crate) fn restore(checkpoint: &TunCheckpoint) -> Result<(), String> {
    if checkpoint.applied {
        // Rolling back an in-place update: the baseline's resolver.
        return apply(checkpoint);
    }
    unfollow(&checkpoint.config.interface_name);
    if !links()?
        .iter()
        .any(|link| link["ifname"] == checkpoint.config.interface_name)
    {
        return Ok(());
    }
    require_owned_link(checkpoint)?;
    run(&OsCommand::new(
        "resolvectl",
        ["revert", &checkpoint.config.interface_name],
    ))?;
    let dns = run(&OsCommand::new(
        "resolvectl",
        ["dns", &checkpoint.config.interface_name],
    ))?;
    let domain = run(&OsCommand::new(
        "resolvectl",
        ["domain", &checkpoint.config.interface_name],
    ))?;
    if lists_virtual_dns(&dns) || domain.split_whitespace().any(|value| value == "~.") {
        return Err("Linux TUN DNS cleanup could not be verified".into());
    }
    Ok(())
}
fn lists_virtual_dns(resolvectl_output: &str) -> bool {
    let virtual_dns = LINUX_TUN_VIRTUAL_DNS.to_string();
    resolvectl_output
        .split_whitespace()
        .any(|value| value == virtual_dns)
}
fn dns_commands(checkpoint: &TunCheckpoint, listing: &str) -> Vec<OsCommand> {
    let name = &checkpoint.config.interface_name;
    vec![
        OsCommand::new(
            "resolvectl",
            ["dns", name, &LINUX_TUN_VIRTUAL_DNS.to_string()],
        ),
        domain_command(
            name,
            &tun_domains(name, listing, crate::firewall::is_uplink),
        ),
        OsCommand::new("resolvectl", ["default-route", name, "yes"]),
    ]
}

fn domain_command(name: &str, domains: &[String]) -> OsCommand {
    OsCommand::new(
        "resolvectl",
        ["domain", name]
            .into_iter()
            .chain(domains.iter().map(String::as_str)),
    )
}

/// The TUN link's routing domains: `~.`, then, route-only, every routing
/// domain of the global settings and of the physical uplinks (`uplink`) in
/// `resolvectl domain`'s listing.
fn tun_domains(name: &str, listing: &str, uplink: impl Fn(&str) -> bool) -> Vec<String> {
    let mut domains = vec!["~.".to_owned()];
    for line in listing.lines() {
        let Some((scope, values)) = line.split_once(':') else {
            continue;
        };
        if scope_link(scope).is_some_and(|link| link == name || !uplink(link)) {
            continue;
        }
        for domain in values.split_whitespace() {
            let domain = domain.trim_start_matches('~').trim_end_matches('.');
            if domain.is_empty() {
                continue;
            }
            let route = format!("~{domain}");
            if !domains.contains(&route) {
                domains.push(route);
            }
        }
    }
    domains
}

/// The routing domains `listing` shows for link `name`.
fn link_domains(name: &str, listing: &str) -> Option<Vec<String>> {
    listing.lines().find_map(|line| {
        let (scope, values) = line.split_once(':')?;
        (scope_link(scope) == Some(name))
            .then(|| values.split_whitespace().map(str::to_owned).collect())
    })
}

/// The interface index and name a `resolvectl` line is for:
/// `Link 2 (eth0)` -> `(2, "eth0")`.
fn scope_link_info(scope: &str) -> Option<(u32, &str)> {
    let rest = scope.trim().strip_prefix("Link ")?;
    let (index_part, name_part) = rest.split_once('(')?;
    let index = index_part.trim().parse::<u32>().unwrap_or(0);
    let name = name_part.strip_suffix(')')?;
    Some((index, name))
}

/// The interface a `resolvectl domain` line is for: `Link 2 (eth0)` is eth0.
fn scope_link(scope: &str) -> Option<&str> {
    scope_link_info(scope).map(|(_, name)| name)
}

#[cfg(target_os = "linux")]
fn system_interface_index(name: &str) -> Option<u32> {
    let name = std::ffi::CString::new(name).ok()?;
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

#[cfg(not(target_os = "linux"))]
fn system_interface_index(_: &str) -> Option<u32> {
    None
}

/// Physical resolvers from systemd-resolved, excluding foreign VPN links and
/// the TUN's own virtual resolver.
pub(crate) fn linux_physical_dns_servers() -> Result<Vec<std::net::SocketAddr>, String> {
    let text = run(&OsCommand::new("resolvectl", ["dns"]))?;
    let servers = parse_physical_dns_servers_with_ifindex(
        &text,
        crate::firewall::is_uplink,
        system_interface_index,
    );
    if servers.is_empty() {
        return Err(
            "Linux TUN needs physical DNS servers from systemd-resolved before capture starts"
                .into(),
        );
    }
    Ok(servers)
}

#[cfg(test)]
fn parse_physical_dns_servers(
    listing: &str,
    uplink: impl Fn(&str) -> bool,
) -> Vec<std::net::SocketAddr> {
    parse_physical_dns_servers_with_ifindex(listing, uplink, |_| None)
}

fn parse_physical_dns_servers_with_ifindex(
    listing: &str,
    uplink: impl Fn(&str) -> bool,
    resolve_ifindex: impl Fn(&str) -> Option<u32>,
) -> Vec<std::net::SocketAddr> {
    use std::net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6};

    let mut link_indices: Vec<(&str, u32)> = Vec::new();
    for line in listing.lines() {
        if let Some((scope, _)) = line.split_once(':') {
            if let Some((index, name)) = scope_link_info(scope) {
                if index != 0 && !link_indices.iter().any(|(known, _)| *known == name) {
                    link_indices.push((name, index));
                }
            }
        }
    }
    let lookup_zone_index = |zone: &str| -> u32 {
        if let Ok(numeric) = zone.parse::<u32>() {
            if numeric != 0 {
                return numeric;
            }
        }
        link_indices
            .iter()
            .find_map(|(name, index)| (*name == zone).then_some(*index))
            .or_else(|| resolve_ifindex(zone))
            .unwrap_or(0)
    };

    let mut servers = Vec::new();
    for line in listing.lines() {
        let Some((scope, values)) = line.split_once(':') else {
            continue;
        };
        let scope = scope.trim();
        let line_scope_id = if scope == "Global" {
            0
        } else if let Some((index, name)) = scope_link_info(scope) {
            if !uplink(name) {
                continue;
            }
            if index != 0 {
                index
            } else {
                resolve_ifindex(name).unwrap_or(0)
            }
        } else {
            continue;
        };

        for token in values.split_whitespace() {
            let raw = token
                .trim_end_matches(',')
                .split('#')
                .next()
                .unwrap_or(token);
            let raw = raw
                .strip_prefix('[')
                .and_then(|s| s.split(']').next())
                .unwrap_or(raw);
            let (addr_part, zone_part) = match raw.split_once('%') {
                Some((addr, zone)) => (addr, Some(zone)),
                None => (raw, None),
            };
            let Ok(ip) = addr_part.parse::<IpAddr>() else {
                continue;
            };
            if ip.is_loopback() || ip.is_unspecified() {
                continue;
            }
            let addr = match ip {
                IpAddr::V4(v4) => {
                    let octets = v4.octets();
                    let is_benchmark = octets[0] == 198 && (octets[1] & 0xfe) == 18;
                    if v4 == LINUX_TUN_VIRTUAL_DNS || v4.is_link_local() || is_benchmark {
                        continue;
                    }
                    SocketAddr::V4(SocketAddrV4::new(v4, 53))
                }
                IpAddr::V6(v6) => {
                    let scope_id = if v6.is_unicast_link_local() {
                        match zone_part {
                            Some(zone) if !zone.is_empty() => lookup_zone_index(zone),
                            _ => line_scope_id,
                        }
                    } else {
                        0
                    };
                    if v6.is_unicast_link_local() && scope_id == 0 {
                        continue;
                    }
                    SocketAddr::V6(SocketAddrV6::new(v6, 53, 0, scope_id))
                }
            };
            if !servers.contains(&addr) {
                servers.push(addr);
            }
        }
    }
    servers
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTING: &str = "Global: corp.example\n\
        Link 2 (eth0): lan.example ~vpn.example\n\
        Link 3 (wg0): ~. ~tailnet.example\n\
        Link 120 (egrio0): ~. ~old.example\n";

    #[test]
    fn the_tun_link_carries_the_uplinks_routing_domains_and_leaves_other_vpns_theirs() {
        assert_eq!(
            tun_domains("egrio0", LISTING, |link| link == "eth0"),
            ["~.", "~corp.example", "~lan.example", "~vpn.example"]
        );
    }

    #[test]
    fn physical_dns_prefers_global_and_uplink_resolvers_over_foreign_vpns() {
        let dns_listing = "\
Global:
Link 3 (tailscale0): 100.100.100.100
Link 2 (eth0): 192.168.1.1 1.1.1.1#cloudflare-dns.com
Link 120 (egrio0): 198.18.0.1
";
        assert_eq!(
            parse_physical_dns_servers(dns_listing, |link| link == "eth0"),
            vec![
                "192.168.1.1:53".parse().unwrap(),
                "1.1.1.1:53".parse().unwrap(),
            ]
        );
    }

    #[test]
    fn the_listing_names_each_links_domains() {
        assert_eq!(
            link_domains("egrio0", LISTING),
            Some(vec!["~.".to_owned(), "~old.example".to_owned()])
        );
        assert_eq!(link_domains("eth1", LISTING), None);
        assert_eq!(scope_link("Link 120 (egrio0)"), Some("egrio0"));
        assert_eq!(scope_link("Global"), None);
    }

    #[test]
    fn physical_dns_preserves_link_local_ipv6_scope_and_never_falls_back_to_foreign_vpn() {
        use std::net::{SocketAddr, SocketAddrV6};

        let rdnss_listing = "\
Global: fe80::dead
Link 3 (tailscale0): 100.100.100.100
Link 7 (wlan0): fe80::1 fe80::2%wlan0 fe80::3%9#router.lan 169.254.1.1 198.18.0.2
";
        assert_eq!(
            parse_physical_dns_servers(rdnss_listing, |link| link == "wlan0"),
            vec![
                SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 53, 0, 7)),
                SocketAddr::V6(SocketAddrV6::new("fe80::2".parse().unwrap(), 53, 0, 7)),
                SocketAddr::V6(SocketAddrV6::new("fe80::3".parse().unwrap(), 53, 0, 9)),
            ]
        );

        // During Wi-Fi roam when physical uplinks transiently list no DNS,
        // foreign VPN resolvers (`tailscale0`) must NOT be adopted.
        let roam_listing = "\
Global:
Link 3 (tailscale0): 100.100.100.100
Link 7 (wlan0):
";
        assert!(parse_physical_dns_servers(roam_listing, |link| link == "wlan0").is_empty());
    }
}
