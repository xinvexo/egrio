//! The host NetworkManager checks connectivity against.
//!
//! NetworkManager judges each device by fetching its check URI. It asks
//! systemd-resolved for the URI's host without naming a link
//! (`ResolveHostname` with interface index 0) and sends the request from a
//! socket bound to the device (`CURLOPT_INTERFACE`; `nm-connectivity.c`,
//! and "CONNECTIVITY SECTION" of NetworkManager.conf(5): "per-device
//! connectivity checking, which uses SO_BINDDEVICE to send requests on all
//! devices"). With TUN mode on, the Core therefore answers the name while
//! the connection leaves past the tunnel. A fake IP is no address there and
//! leak protection refuses it: the check fails, the device counts as
//! limited, and its default route gets "a penalty of +20000 to the
//! route-metric" (the same section), which moves the default route to
//! another uplink until that one's check fails too. So the Core answers the
//! host with its real address (`CaptureEgressOverlay::uncaptured_hosts`).

use crate::command::{run, OsCommand};

/// The names the system connects to past the TUN while asking the system
/// resolver for their addresses: the host of NetworkManager's connectivity
/// check, where NetworkManager runs and checks one. Lowercase, without a
/// trailing dot.
pub fn linux_uncaptured_hosts() -> Vec<String> {
    // busctl(1) prints the property as `{"type":"s","data":"http://…/"}`.
    let Ok(reply) = run(&OsCommand::new(
        "busctl",
        [
            "--system",
            "--timeout=2",
            "--json=short",
            "get-property",
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager",
            "org.freedesktop.NetworkManager",
            "ConnectivityCheckUri",
        ],
    )) else {
        return Vec::new();
    };
    serde_json::from_str::<serde_json::Value>(&reply)
        .ok()
        .and_then(|property| property.get("data")?.as_str().and_then(uri_host))
        .into_iter()
        .collect()
}

/// The host name of a URI (RFC 3986 section 3.2); none for an address,
/// which nobody resolves.
fn uri_host(uri: &str) -> Option<String> {
    let authority = uri.split_once("://")?.1.split(['/', '?', '#']).next()?;
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    // An IPv6 address stands in brackets.
    if host.starts_with('[') {
        return None;
    }
    let host = host.rsplit_once(':').map_or(host, |(host, _port)| host);
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty() && host.parse::<std::net::IpAddr>().is_err()).then_some(host)
}

#[cfg(test)]
mod tests {
    use super::uri_host;

    #[test]
    fn the_check_host_is_the_name_in_the_uri() {
        for (uri, host) in [
            (
                "http://connectivity-check.ubuntu.com/",
                Some("connectivity-check.ubuntu.com"),
            ),
            (
                "http://nmcheck.gnome.org/check_network_status.txt",
                Some("nmcheck.gnome.org"),
            ),
            (
                "HTTP://user@Check.Example.:8080/path?query#part",
                Some("check.example"),
            ),
            ("http://check.example", Some("check.example")),
            ("http://192.0.2.1/", None),
            ("http://[2001:db8::1]:80/", None),
            ("check.example/", None),
            ("", None),
        ] {
            assert_eq!(uri_host(uri).as_deref(), host, "{uri}");
        }
    }
}
