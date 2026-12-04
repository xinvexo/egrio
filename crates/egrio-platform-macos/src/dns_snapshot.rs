use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6};

// The scutil parsing path below is reached from the cfg(macos) capture entry
// (and its tests); on other hosts it still compiles for type-checking.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
const MACOS_SYSTEM_DNS_PORT: u16 = 53;

#[cfg(target_os = "macos")]
const SCUTIL_DNS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// The resolvers a socket bound to `uplinks` (most preferred first) can
/// reach, from `scutil --dns` (the `dns_configuration_copy` view configd
/// maintains; scutil(8) is the documented inspection tool for it): those
/// interfaces' scoped resolvers. The system's global resolver is the
/// tunnel's own while one runs, and another VPN's or DNS product's when one
/// owns the default resolver; neither answers on the uplink. Falls back to
/// the global list, then to every scoped one, when the uplinks have none.
#[cfg(target_os = "macos")]
pub(crate) fn capture_macos_uplink_dns_servers(uplinks: &[u32]) -> Result<Vec<SocketAddr>, String> {
    let output = run_command_bounded("scutil", &["--dns"], SCUTIL_DNS_TIMEOUT)?;
    if !output.status.success() {
        return Err(format!("scutil --dns failed with {}", output.status));
    }
    uplink_dns_servers(&String::from_utf8_lossy(&output.stdout), uplinks)
}

/// Runs `program` with `args` under a hard wall-clock `timeout`, draining
/// stdout and stderr non-blockingly so large output never deadlocks on pipe
/// buffers and killing/reaping the child if it exceeds `timeout`.
#[cfg(target_os = "macos")]
pub(crate) fn run_command_bounded(
    program: &str,
    args: &[&str],
    timeout: std::time::Duration,
) -> Result<std::process::Output, String> {
    use std::os::fd::AsRawFd;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("failed to run {program}: {error}"))?;

    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    for fd in [
        stdout.as_ref().map(AsRawFd::as_raw_fd),
        stderr.as_ref().map(AsRawFd::as_raw_fd),
    ]
    .into_iter()
    .flatten()
    {
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
    }

    let deadline = Instant::now() + timeout;
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let mut scratch = [0u8; 4096];

    let kill_and_reap = |child: &mut std::process::Child| -> String {
        let _ = child.kill();
        let _ = child.wait();
        format!("{program} timed out after {:?}", timeout)
    };

    fn drain_nonblocking<R: std::io::Read>(
        pipe: &mut Option<R>,
        dest: &mut Vec<u8>,
        scratch: &mut [u8],
    ) {
        if let Some(handle) = pipe.as_mut() {
            loop {
                match handle.read(scratch) {
                    Ok(0) => {
                        *pipe = None;
                        break;
                    }
                    Ok(read) => dest.extend_from_slice(&scratch[..read]),
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        *pipe = None;
                        break;
                    }
                }
            }
        }
    }

    while stdout.is_some() || stderr.is_some() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(kill_and_reap(&mut child));
        }
        let mut pollfds = [
            libc::pollfd {
                fd: stdout.as_ref().map_or(-1, AsRawFd::as_raw_fd),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: stderr.as_ref().map_or(-1, AsRawFd::as_raw_fd),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let wait_ms = remaining.as_millis().clamp(1, 100) as libc::c_int;
        let ready = unsafe { libc::poll(pollfds.as_mut_ptr(), 2, wait_ms) };
        if ready < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return Err(kill_and_reap(&mut child));
        }
        drain_nonblocking(&mut stdout, &mut stdout_buf, &mut scratch);
        drain_nonblocking(&mut stderr, &mut stderr_buf, &mut scratch);
    }

    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    return Err(kill_and_reap(&mut child));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed waiting on {program}: {error}"));
            }
        }
    };

    Ok(std::process::Output {
        status,
        stdout: stdout_buf,
        stderr: stderr_buf,
    })
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn uplink_dns_servers(text: &str, uplinks: &[u32]) -> Result<Vec<SocketAddr>, String> {
    let resolvers = parse_scutil_dns_resolvers(text);
    let mut servers = Vec::new();
    for uplink in uplinks {
        for resolver in resolvers.iter().filter(|resolver| {
            resolver.scoped && resolver.domain.is_none() && resolver.interface == Some(*uplink)
        }) {
            for server in &resolver.servers {
                if !servers.contains(server) {
                    servers.push(*server);
                }
            }
        }
    }
    if servers.is_empty() {
        return system_dns_servers(text);
    }
    Ok(servers)
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn system_dns_servers(text: &str) -> Result<Vec<SocketAddr>, String> {
    let (global, scoped) = parse_scutil_dns_nameserver_sections(text);
    // Another local proxy (its own enhanced mode active) rewrites the global
    // resolver to an address inside its fake-IP range -- 198.18.0.0/15, the
    // RFC 2544 benchmarking block every fake-IP implementation uses. Such an
    // address is not a reachable upstream for this process's egress sockets,
    // so fall back to the per-interface scoped resolvers, which still carry
    // the real upstream (the router / DHCP-provided servers).
    let servers = if !global.is_empty() { global } else { scoped };
    if servers.is_empty() {
        return Err(
            "scutil --dns reported no usable nameservers (global or interface-scoped) to \
             snapshot for egress DNS; every resolver was loopback, unscoped link-local, or \
             inside the fake-IP benchmarking range"
                .to_string(),
        );
    }

    Ok(servers)
}

/// Extracts usable nameserver addresses in listing order, split into the
/// global section and the "for scoped queries" section of `scutil --dns`.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn parse_scutil_dns_nameserver_sections(text: &str) -> (Vec<SocketAddr>, Vec<SocketAddr>) {
    let mut global = Vec::new();
    let mut scoped = Vec::new();
    for resolver in parse_scutil_dns_resolvers(text) {
        if resolver.domain.is_some() {
            continue;
        }
        let section = if resolver.scoped {
            &mut scoped
        } else {
            &mut global
        };
        for server in resolver.servers {
            if !section.contains(&server) {
                section.push(server);
            }
        }
    }
    (global, scoped)
}

/// One `resolver #n` block of `scutil --dns`.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
#[derive(Debug, Default)]
struct ScutilResolver {
    /// In the "for scoped queries" section.
    scoped: bool,
    /// Domain-specific split-DNS scope (`domain : <name>`), not a global default.
    domain: Option<String>,
    /// Its `if_index`.
    interface: Option<u32>,
    servers: Vec<SocketAddr>,
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
#[derive(Debug, Default)]
struct RawScutilResolver<'a> {
    scoped: bool,
    domain: Option<String>,
    interface: Option<u32>,
    interface_name: Option<&'a str>,
    nameservers: Vec<&'a str>,
}

/// The resolver blocks of `scutil --dns`, in listing order, with their
/// usable nameservers. Link-local IPv6 (`fe80::/10`) is accepted when its
/// interface scope is known (from `%<zone>` or the block's `if_index`) so
/// `SocketAddrV6::scope_id` carries the zone; unscoped link-local IPv6,
/// link-local IPv4 (`169.254.0.0/16`, RFC 3927), loopback, unspecified, and
/// the RFC 2544 benchmarking block `198.18.0.0/15` are dropped.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn parse_scutil_dns_resolvers(text: &str) -> Vec<ScutilResolver> {
    let mut raw_resolvers: Vec<RawScutilResolver<'_>> = Vec::new();
    let mut interface_names: BTreeMap<String, u32> = BTreeMap::new();
    let mut scoped = false;

    for line in text.lines() {
        let line = line.trim_start();
        if line.starts_with("DNS configuration (for scoped queries)") {
            scoped = true;
            continue;
        }
        if line.starts_with("resolver #") {
            raw_resolvers.push(RawScutilResolver {
                scoped,
                ..RawScutilResolver::default()
            });
            continue;
        }
        let (Some(resolver), Some((label, value))) =
            (raw_resolvers.last_mut(), line.split_once(':'))
        else {
            continue;
        };
        let (label, value) = (label.trim(), value.trim());
        if label == "domain" && !value.is_empty() {
            resolver.domain = Some(value.to_string());
        } else if label == "if_index" {
            if let Some((index, name)) = parse_if_index_line(value) {
                resolver.interface = Some(index);
                if let Some(name) = name {
                    resolver.interface_name = Some(name);
                    interface_names.entry(name.to_string()).or_insert(index);
                }
            }
        } else if label.starts_with("nameserver[") && !value.is_empty() {
            resolver.nameservers.push(value);
        }
    }

    raw_resolvers
        .into_iter()
        .map(|raw| {
            let mut servers = Vec::new();
            for entry in raw.nameservers {
                if let Some(server) =
                    resolve_nameserver(entry, raw.interface, raw.interface_name, &interface_names)
                {
                    if !servers.contains(&server) {
                        servers.push(server);
                    }
                }
            }
            ScutilResolver {
                scoped: raw.scoped,
                domain: raw.domain,
                interface: raw.interface,
                servers,
            }
        })
        .collect()
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn parse_if_index_line(value: &str) -> Option<(u32, Option<&str>)> {
    let mut parts = value.split_whitespace();
    let index: u32 = parts.next()?.parse().ok()?;
    if index == 0 {
        return None;
    }
    let name = parts
        .next()
        .and_then(|token| token.strip_prefix('(')?.strip_suffix(')'))
        .filter(|name| !name.is_empty());
    Some((index, name))
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn resolve_nameserver(
    raw: &str,
    block_interface: Option<u32>,
    block_interface_name: Option<&str>,
    interface_names: &BTreeMap<String, u32>,
) -> Option<SocketAddr> {
    let (ip_part, zone_part) = match raw.split_once('%') {
        Some((ip, zone)) => (ip.trim(), Some(zone.trim())),
        None => (raw.trim(), None),
    };
    let ip: IpAddr = ip_part.parse().ok()?;
    match ip {
        IpAddr::V4(v4) => {
            if zone_part.is_some() || !usable_egress_dns_ipv4(v4) {
                return None;
            }
            Some(SocketAddr::V4(SocketAddrV4::new(v4, MACOS_SYSTEM_DNS_PORT)))
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() {
                return None;
            }
            let link_local = (v6.segments()[0] & 0xffc0) == 0xfe80;
            let scope_id = match zone_part {
                Some(zone) if !zone.is_empty() => resolve_zone_scope_id(
                    zone,
                    block_interface,
                    block_interface_name,
                    interface_names,
                )?,
                Some(_) => return None,
                None if link_local => block_interface.filter(|&index| index != 0)?,
                None => 0,
            };
            if link_local && scope_id == 0 {
                return None;
            }
            Some(SocketAddr::V6(SocketAddrV6::new(
                v6,
                MACOS_SYSTEM_DNS_PORT,
                0,
                scope_id,
            )))
        }
    }
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn resolve_zone_scope_id(
    zone: &str,
    block_interface: Option<u32>,
    block_interface_name: Option<&str>,
    interface_names: &BTreeMap<String, u32>,
) -> Option<u32> {
    if let Ok(numeric) = zone.parse::<u32>() {
        return (numeric != 0).then_some(numeric);
    }
    if block_interface_name == Some(zone) {
        if let Some(index) = block_interface.filter(|&index| index != 0) {
            return Some(index);
        }
    }
    if let Some(&index) = interface_names.get(zone) {
        if index != 0 {
            return Some(index);
        }
    }
    os_interface_index(zone)
}

#[cfg(unix)]
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn os_interface_index(name: &str) -> Option<u32> {
    let c_name = std::ffi::CString::new(name).ok()?;
    let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    (index != 0).then_some(index)
}

#[cfg(not(unix))]
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn os_interface_index(_name: &str) -> Option<u32> {
    None
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn usable_egress_dns_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let octets = ip.octets();
    let benchmarking = octets[0] == 198 && (octets[1] & 0xfe) == 18;
    !(ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() || benchmarking)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCUTIL_DNS_FIXTURE: &str = "\
DNS configuration

resolver #1
  search domain[0] : lan.example
  nameserver[0] : 192.0.2.53
  nameserver[1] : 2001:4860:4860::8888
  if_index : 3 (en0)
  flags    : Request A records

resolver #2
  domain   : local
  options  : mdns
  timeout  : 5

resolver #3
  nameserver[0] : fe80::1%en0

DNS configuration (for scoped queries)

resolver #1
  search domain[0] : lan.example
  nameserver[0] : 10.9.9.9
  if_index : 3 (en0)
";

    #[test]
    fn snapshot_reads_global_nameservers_including_scoped_link_local_and_skips_scoped_section() {
        let snapshot = system_dns_servers(SCUTIL_DNS_FIXTURE).expect("fixture snapshot parses");

        assert_eq!(
            snapshot,
            vec![
                "192.0.2.53:53".parse().unwrap(),
                "[2001:4860:4860::8888]:53".parse().unwrap(),
                SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 53, 0, 3)),
            ]
        );
    }

    #[test]
    fn link_local_ipv6_requires_zone_or_block_interface_scope() {
        let scoped = "\
DNS configuration

resolver #1
  nameserver[0] : fe80::1
  if_index : 5 (en1)

resolver #2
  if_index : 7 (en2)
  nameserver[0] : fe80::2

resolver #3
  nameserver[0] : fe80::3%9

resolver #4
  nameserver[0] : fe80::dead
";
        let snapshot = system_dns_servers(scoped).expect("scoped link-local parses");
        assert_eq!(
            snapshot,
            vec![
                SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 53, 0, 5)),
                SocketAddr::V6(SocketAddrV6::new("fe80::2".parse().unwrap(), 53, 0, 7)),
                SocketAddr::V6(SocketAddrV6::new("fe80::3".parse().unwrap(), 53, 0, 9)),
            ]
        );

        let unscoped_only = "\
DNS configuration

resolver #1
  nameserver[0] : fe80::1
";
        let error = system_dns_servers(unscoped_only)
            .expect_err("unscoped link-local IPv6 without zone or if_index is rejected");
        assert!(error.contains("no usable nameservers"));
    }

    #[test]
    fn snapshot_deduplicates_repeated_nameservers() {
        let text = "\
DNS configuration

resolver #1
  nameserver[0] : 192.0.2.53

resolver #2
  nameserver[0] : 192.0.2.53
";
        let snapshot = system_dns_servers(text).expect("snapshot parses");

        assert_eq!(snapshot.len(), 1);
    }

    #[test]
    fn snapshot_without_any_nameservers_is_an_error() {
        let error = system_dns_servers("DNS configuration\n\nresolver #1\n  domain : local\n")
            .expect_err("empty nameserver list is rejected");

        assert!(error.contains("no usable nameservers"));
    }

    /// The stacked-proxy machine: another local proxy's enhanced mode has
    /// rewritten the global resolver to its fake-IP DNS (198.18.0.2), while
    /// the interface-scoped resolvers still carry the real router. The
    /// snapshot must skip the fake address and fall back to the scoped
    /// upstream: dialing 198.18/15 as an egress DNS server black-holes
    /// every DIRECT hostname dial.
    #[test]
    fn snapshot_skips_fake_ip_global_resolver_and_uses_scoped_upstream() {
        let text = "\
DNS configuration

resolver #1
  nameserver[0] : 198.18.0.2
  if_index : 3 (en0)

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : fe80::1%en0
  nameserver[1] : 192.0.2.1
  if_index : 3 (en0)
";
        let snapshot = system_dns_servers(text).expect("snapshot parses");

        assert_eq!(
            snapshot,
            vec![
                SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 53, 0, 3)),
                "192.0.2.1:53".parse().unwrap(),
            ]
        );
    }

    /// With the tunnel up, its resolver is the global one and each physical
    /// interface keeps its own scoped resolvers.
    const SCUTIL_DNS_UNDER_TUNNEL: &str = "\
DNS configuration

resolver #1
  nameserver[0] : 198.18.0.1
  if_index : 4 (utun1)
  flags    : Request A records, Request AAAA records

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 192.0.2.1
  if_index : 2 (en1)
  flags    : Scoped, Request A records

resolver #2
  nameserver[0] : 198.51.100.53
  if_index : 3 (en0)
  flags    : Scoped, Request A records

resolver #3
  nameserver[0] : 198.18.0.1
  if_index : 4 (utun1)
  flags    : Scoped, Request A records
";

    /// Another VPN's resolver as the system's global one answers on that
    /// VPN's interface: a socket bound to the uplink asks the uplink's.
    #[test]
    fn a_global_resolver_on_another_interface_is_not_the_uplinks() {
        let text = "\
DNS configuration

resolver #1
  nameserver[0] : 100.100.100.100
  if_index : 20 (utun3)
  flags    : Request A records, Request AAAA records

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 192.0.2.1
  if_index : 11 (en0)
  flags    : Scoped, Request A records

resolver #2
  nameserver[0] : 100.100.100.100
  if_index : 20 (utun3)
  flags    : Scoped, Request A records
";
        assert_eq!(
            system_dns_servers(text).unwrap(),
            vec!["100.100.100.100:53".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            uplink_dns_servers(text, &[11]).unwrap(),
            vec!["192.0.2.1:53".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn a_running_tunnel_takes_the_uplinks_scoped_resolvers() {
        assert_eq!(
            uplink_dns_servers(SCUTIL_DNS_UNDER_TUNNEL, &[3]).unwrap(),
            vec!["198.51.100.53:53".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            uplink_dns_servers(SCUTIL_DNS_UNDER_TUNNEL, &[2, 3]).unwrap(),
            vec![
                "192.0.2.1:53".parse::<SocketAddr>().unwrap(),
                "198.51.100.53:53".parse().unwrap()
            ]
        );
        // An uplink without scoped resolvers falls back to every usable one.
        assert_eq!(
            uplink_dns_servers(SCUTIL_DNS_UNDER_TUNNEL, &[7]).unwrap(),
            vec![
                "192.0.2.1:53".parse::<SocketAddr>().unwrap(),
                "198.51.100.53:53".parse().unwrap()
            ]
        );
    }

    #[test]
    fn snapshot_ignores_domain_specific_split_dns_resolvers() {
        let text = "\
DNS configuration

resolver #1
  domain   : tailnet.ts.net
  nameserver[0] : 100.100.100.100
  flags    : Supplemental, Request A records
  order    : 100000

resolver #2
  search domain[0] : lan.example
  nameserver[0] : 192.0.2.53
  if_index : 3 (en0)
  order    : 200000
";
        let snapshot = system_dns_servers(text).expect("snapshot parses");
        assert_eq!(snapshot, vec!["192.0.2.53:53".parse().unwrap()]);

        // With another proxy rewriting the default global resolver to fake-IP,
        // a split-DNS supplemental resolver must not prevent falling back to
        // the physical scoped upstream.
        let stacked = "\
DNS configuration

resolver #1
  nameserver[0] : 198.18.0.1
  flags    : Supplemental, Request A records
  order    : 102800

resolver #2
  domain   : corp.internal
  nameserver[0] : 10.0.0.53
  flags    : Supplemental, Request A records
  order    : 103000

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 192.0.2.1
  if_index : 3 (en0)
";
        let snapshot = system_dns_servers(stacked).expect("stacked snapshot parses");
        assert_eq!(snapshot, vec!["192.0.2.1:53".parse().unwrap()]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn bounded_command_runner_kills_stalled_subprocess() {
        let started = std::time::Instant::now();
        let error = run_command_bounded("/bin/sleep", &["5"], std::time::Duration::from_millis(60))
            .expect_err("stalled command must time out");
        assert!(error.contains("timed out"), "{error}");
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }
}
