//! What the activity page asks of the network: the public addresses the
//! Core's traffic leaves from, and a node's latency.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use crate::remote_fetch::{Bounds, Downloader, Route};

const IPV4_ADDRESS_ENDPOINTS: &[&str] = &[
    "https://ipv4.icanhazip.com/",
    "https://api.ipify.org/",
    "https://4.ident.me/",
];
const IPV6_ADDRESS_ENDPOINTS: &[&str] = &[
    "https://ipv6.icanhazip.com/",
    "https://api6.ipify.org/",
    "https://6.ident.me/",
];
const PUBLIC_IP_INFO_ENDPOINT: &str = "https://ipwho.is/";

/// Hard cap on public IP / GeoIP lookup bodies so a hostile exit or captive
/// portal cannot stream megabytes into the desktop process.
const MAX_PROBE_RESPONSE_BYTES: u64 = 16 * 1024;
const MAX_FLAG_SVG_BYTES: u64 = 256 * 1024;
const PROBE_BOUNDS: Bounds = Bounds {
    size: MAX_PROBE_RESPONSE_BYTES,
    total: Duration::from_secs(8),
    idle: Duration::from_secs(8),
};
const FLAG_BOUNDS: Bounds = Bounds {
    size: MAX_FLAG_SVG_BYTES,
    total: Duration::from_secs(6),
    idle: Duration::from_secs(6),
};

/// The public addresses the Core's traffic leaves from: one for each
/// address family that has one.
#[derive(Debug, Clone, PartialEq)]
pub struct PublicIpInfo {
    pub ipv4: Option<PublicIpAddressInfo>,
    pub ipv6: Option<PublicIpAddressInfo>,
}

/// An address with where it is and whose it is, as far as the lookup
/// service says.
#[derive(Debug, Clone, PartialEq)]
pub struct PublicIpAddressInfo {
    pub ip: String,
    pub isp: Option<String>,
    pub organization: Option<String>,
    pub asn: Option<u32>,
    pub city: Option<String>,
    pub region: Option<String>,
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub flag_emoji: Option<String>,
    pub flag_svg: Option<Arc<[u8]>>,
}

#[derive(Debug, Default, Deserialize)]
struct IpWhoIsFlag {
    img: Option<String>,
    emoji: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct IpWhoIsConnection {
    asn: Option<u32>,
    isp: Option<String>,
    org: Option<String>,
}

/// What ipwho.is says of an address.
#[derive(Debug, Default, Deserialize)]
struct IpWhoIsResponse {
    success: Option<bool>,
    message: Option<String>,
    city: Option<String>,
    region: Option<String>,
    country: Option<String>,
    country_code: Option<String>,
    flag: Option<IpWhoIsFlag>,
    connection: Option<IpWhoIsConnection>,
}

#[derive(Clone, Copy)]
struct PublicIpProbeEndpoints<'a> {
    ipv4: &'a [&'a str],
    ipv6: &'a [&'a str],
    info: Option<&'a str>,
    /// Windows lacks country-flag glyphs in `Segoe UI Emoji`, so it fetches
    /// `flag.img` (`cdn.ipwhois.io/flags/<code>.svg`) for `SvgImageSource`.
    fetch_flag_svg: bool,
}

impl Default for PublicIpProbeEndpoints<'static> {
    fn default() -> Self {
        Self {
            ipv4: IPV4_ADDRESS_ENDPOINTS,
            ipv6: IPV6_ADDRESS_ENDPOINTS,
            info: Some(PUBLIC_IP_INFO_ENDPOINT),
            fetch_flag_svg: cfg!(windows),
        }
    }
}

/// Asks through the Core's listener at `core_listen_addr`, whatever proxy
/// the system has set: the answer is where the Core sends such a request
/// under the profile's rules and mode.
pub async fn get_public_ip_info(core_listen_addr: &str) -> Result<PublicIpInfo, String> {
    let downloader = public_ip_downloader(core_listen_addr, true)?;
    Ok(get_public_ip_info_with(&downloader, PublicIpProbeEndpoints::default()).await)
}

fn public_ip_downloader(core_listen_addr: &str, https_only: bool) -> Result<Downloader, String> {
    let listen_addr = core_listen_addr.parse::<SocketAddr>().map_err(|error| {
        format!("invalid native Core listen address '{core_listen_addr}': {error}")
    })?;
    let downloader = Downloader::new(Route::Proxy(listen_addr)).map_err(|e| e.to_string())?;
    Ok(if https_only {
        downloader.https_only()
    } else {
        downloader
    })
}

async fn get_public_ip_info_with(
    downloader: &Downloader,
    endpoints: PublicIpProbeEndpoints<'_>,
) -> PublicIpInfo {
    let (ipv4, ipv6) = tokio::join!(
        probe_address_family(
            downloader,
            endpoints.ipv4,
            endpoints.info,
            endpoints.fetch_flag_svg,
            false
        ),
        probe_address_family(
            downloader,
            endpoints.ipv6,
            endpoints.info,
            endpoints.fetch_flag_svg,
            true
        ),
    );
    PublicIpInfo { ipv4, ipv6 }
}

/// The family's address from the first of `address_endpoints` that gives
/// one, with what `info_endpoint` says of it. None when no endpoint gives
/// one, which is also what a path without that family looks like; why each
/// did not goes to the debug log.
async fn probe_address_family(
    downloader: &Downloader,
    address_endpoints: &[&str],
    info_endpoint: Option<&str>,
    fetch_flag_svg: bool,
    expect_ipv6: bool,
) -> Option<PublicIpAddressInfo> {
    for endpoint in address_endpoints {
        match public_address(downloader, endpoint, expect_ipv6).await {
            Ok(ip) => {
                let metadata = match info_endpoint {
                    Some(info) => public_ip_metadata(downloader, &format!("{info}{ip}"))
                        .await
                        .map_err(|error| log::debug!(target: "egress", "{info}{ip}: {error}"))
                        .ok(),
                    None => None,
                };
                let flag_svg = match (
                    fetch_flag_svg,
                    metadata
                        .as_ref()
                        .and_then(|meta| meta.flag.as_ref())
                        .and_then(|flag| flag.img.as_deref()),
                ) {
                    (true, Some(url)) => public_flag_svg(downloader, url).await,
                    _ => None,
                };
                return Some(address_info(ip, metadata, flag_svg));
            }
            Err(error) => log::debug!(target: "egress", "{endpoint}: {error}"),
        }
    }
    None
}

/// The address `endpoint` saw the request come from.
async fn public_address(
    downloader: &Downloader,
    endpoint: &str,
    expect_ipv6: bool,
) -> Result<IpAddr, String> {
    let body = downloader
        .text(endpoint, PROBE_BOUNDS)
        .await
        .map_err(|e| e.to_string())?;
    let ip = body
        .trim()
        .parse::<IpAddr>()
        .map_err(|error| format!("not an address: {error}"))?;
    if ip.is_ipv6() != expect_ipv6 {
        return Err(format!("{ip} is of the other address family"));
    }
    Ok(ip)
}

/// What the lookup service at `url` says of the address the URL names.
async fn public_ip_metadata(downloader: &Downloader, url: &str) -> Result<IpWhoIsResponse, String> {
    let body = downloader
        .bytes(url, PROBE_BOUNDS)
        .await
        .map_err(|e| e.to_string())?;
    let metadata =
        serde_json::from_slice::<IpWhoIsResponse>(&body).map_err(|error| error.to_string())?;
    if metadata.success == Some(false) {
        return Err(metadata.message.unwrap_or_else(|| "refused".into()));
    }
    Ok(metadata)
}

async fn public_flag_svg(downloader: &Downloader, url: &str) -> Option<Arc<[u8]>> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return None;
    }
    match downloader.bytes(trimmed, FLAG_BOUNDS).await {
        Ok(bytes) => normalize_svg_for_display(&bytes),
        Err(error) => {
            log::debug!(target: "egress", "{trimmed}: {error}");
            None
        }
    }
}

fn normalize_country_code(raw: Option<String>) -> Option<String> {
    let trimmed = raw?;
    let code = trimmed.trim();
    (code.len() == 2 && code.bytes().all(|b| b.is_ascii_alphabetic()))
        .then(|| code.to_ascii_uppercase())
}

fn country_flag_emoji(code: &str) -> Option<String> {
    let [first, second] = code.trim().as_bytes() else {
        return None;
    };
    if !first.is_ascii_alphabetic() || !second.is_ascii_alphabetic() {
        return None;
    }
    let a = char::from_u32(0x1F1E6 + u32::from(first.to_ascii_uppercase() - b'A'))?;
    let b = char::from_u32(0x1F1E6 + u32::from(second.to_ascii_uppercase() - b'A'))?;
    let mut out = String::with_capacity(8);
    out.push(a);
    out.push(b);
    Some(out)
}

fn normalize_flag_emoji(raw: Option<String>, country_code: Option<&str>) -> Option<String> {
    if let Some(raw) = raw {
        let trimmed = raw.trim();
        let mut chars = trimmed.chars();
        if let (Some(a), Some(b), None) = (chars.next(), chars.next(), chars.next()) {
            if ('\u{1F1E6}'..='\u{1F1FF}').contains(&a) && ('\u{1F1E6}'..='\u{1F1FF}').contains(&b)
            {
                return Some(trimmed.to_string());
            }
        }
    }
    country_code.and_then(country_flag_emoji)
}

/// Validates an SVG document and injects `viewBox="0 0 <width> <height>"` when
/// `<svg>` carries numeric `width`/`height` without a `viewBox` (as
/// `cdn.ipwhois.io/flags/*.svg` does), so Direct2D / `SvgImageSource` scales
/// the full canvas instead of clipping its top-left corner.
fn normalize_svg_for_display(raw: &[u8]) -> Option<Arc<[u8]>> {
    let text = std::str::from_utf8(raw).ok()?;
    let lower = text.to_ascii_lowercase();
    if lower.contains("<script") {
        return None;
    }
    let svg_start = lower.find("<svg")?;
    let after_name = lower.as_bytes().get(svg_start + 4).copied()?;
    if !after_name.is_ascii_whitespace() && after_name != b'>' && after_name != b'/' {
        return None;
    }
    let tag_len = text[svg_start..].find('>')?;
    let tag_end = svg_start + tag_len;
    let open_tag = &text[svg_start..=tag_end];
    if lower[svg_start..=tag_end].contains("viewbox=") {
        return Some(Arc::from(raw));
    }
    let (Some(width), Some(height)) = (
        svg_dimension_attr(open_tag, "width"),
        svg_dimension_attr(open_tag, "height"),
    ) else {
        return Some(Arc::from(raw));
    };
    let insert_at = if text.as_bytes()[..tag_end].ends_with(b"/") {
        tag_end - 1
    } else {
        tag_end
    };
    let mut normalized = String::with_capacity(text.len() + 32);
    normalized.push_str(&text[..insert_at]);
    normalized.push_str(&format!(" viewBox=\"0 0 {width} {height}\""));
    normalized.push_str(&text[insert_at..]);
    Some(Arc::from(normalized.into_bytes()))
}

fn svg_dimension_attr<'a>(open_tag: &'a str, name: &str) -> Option<&'a str> {
    let lower = open_tag.to_ascii_lowercase();
    let mut offset = 0;
    while let Some(pos) = lower[offset..].find(name) {
        let idx = offset + pos;
        offset = idx + name.len();
        let prev_ok = idx > 0 && lower.as_bytes()[idx - 1].is_ascii_whitespace();
        if !prev_ok {
            continue;
        }
        let rest = open_tag[offset..].trim_start();
        let Some(rest) = rest.strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim_start();
        let quote = rest.as_bytes().first().copied()?;
        if quote != b'"' && quote != b'\'' {
            continue;
        }
        let end = rest[1..].find(quote as char)?;
        let val = rest[1..1 + end].trim();
        let num = val.strip_suffix("px").unwrap_or(val).trim();
        if !num.is_empty() && num.parse::<f64>().is_ok_and(|v| v > 0.0 && v.is_finite()) {
            return Some(num);
        }
    }
    None
}

/// The address with its metadata; alone when the lookup gave none.
fn address_info(
    ip: IpAddr,
    metadata: Option<IpWhoIsResponse>,
    flag_svg: Option<Arc<[u8]>>,
) -> PublicIpAddressInfo {
    let metadata = metadata.unwrap_or_default();
    let connection = metadata.connection.unwrap_or_default();
    let country_code = normalize_country_code(metadata.country_code);
    let flag_emoji = normalize_flag_emoji(
        metadata.flag.and_then(|flag| flag.emoji),
        country_code.as_deref(),
    );
    PublicIpAddressInfo {
        ip: ip.to_string(),
        isp: connection.isp,
        organization: connection.org,
        asn: connection.asn,
        city: metadata.city,
        region: metadata.region,
        country: metadata.country,
        country_code,
        flag_emoji,
        flag_svg,
    }
}

/// The latency of a stored profile's node, in milliseconds: one request for
/// the node's `test-url` (or `egrio_core::DEFAULT_PROBE_TEST_URL`) through
/// it, including connection setup, counted from when the node's address is
/// known (see `egrio_core`'s probe). Only a
/// node of a stored profile and the URL that profile names can be tested,
/// so the interface cannot aim it anywhere else.
pub async fn test_node_latency(
    runtime: &crate::runtime::DesktopRuntime,
    profile_id: String,
    node: String,
) -> Result<u32, String> {
    crate::runtime::NodeProbeBatch::default()
        .measure(runtime, profile_id, node)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn endpoints(info: Option<&'static str>) -> PublicIpProbeEndpoints<'static> {
        PublicIpProbeEndpoints {
            ipv4: &["http://probe.invalid/v4"],
            ipv6: &["http://probe.invalid/v6"],
            info,
            fetch_flag_svg: false,
        }
    }

    fn address(info: &Option<PublicIpAddressInfo>) -> Option<&str> {
        info.as_ref().map(|info| info.ip.as_str())
    }

    fn public_ip_client(core_listen_addr: &str) -> Result<Downloader, String> {
        public_ip_downloader(core_listen_addr, false)
    }

    #[tokio::test]
    async fn both_families_are_asked_through_a_wildcard_core_listener() {
        let (listen_addr, requests, server) = spawn_mock_core_proxy(vec![
            ("http://probe.invalid/v4", 200, "198.51.100.4"),
            ("http://probe.invalid/v6", 200, "2001:db8::6"),
        ])
        .await;
        let wildcard = SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, listen_addr.port()));
        let client = public_ip_client(&wildcard.to_string()).expect("probe client");

        let info = get_public_ip_info_with(&client, endpoints(None)).await;
        server.await.expect("mock proxy task");

        assert_eq!(address(&info.ipv4), Some("198.51.100.4"));
        assert_eq!(address(&info.ipv6), Some("2001:db8::6"));
        let requests = requests.lock().expect("request log");
        assert!(requests
            .iter()
            .any(|request| request.contains("http://probe.invalid/v4")));
        assert!(requests
            .iter()
            .any(|request| request.contains("http://probe.invalid/v6")));
    }

    #[tokio::test]
    async fn a_family_no_endpoint_answers_for_has_no_address() {
        let (listen_addr, _requests, server) = spawn_mock_core_proxy(vec![
            ("http://probe.invalid/v4", 200, "198.51.100.4"),
            ("http://probe.invalid/v6", 503, "unavailable"),
        ])
        .await;
        let client = public_ip_client(&listen_addr.to_string()).expect("probe client");

        let info = get_public_ip_info_with(&client, endpoints(None)).await;
        server.await.expect("mock proxy task");

        assert_eq!(address(&info.ipv4), Some("198.51.100.4"));
        assert_eq!(info.ipv6, None);
    }

    #[tokio::test]
    async fn a_family_is_asked_of_the_next_endpoint_after_a_failure() {
        let (listen_addr, requests, server) = spawn_mock_core_proxy(vec![
            ("http://probe.invalid/v4-primary", 503, "unavailable"),
            ("http://probe.invalid/v6", 200, "2001:db8::6"),
            ("http://probe.invalid/v4-fallback", 200, "198.51.100.4"),
        ])
        .await;
        let client = public_ip_client(&listen_addr.to_string()).expect("probe client");

        let info = get_public_ip_info_with(
            &client,
            PublicIpProbeEndpoints {
                ipv4: &[
                    "http://probe.invalid/v4-primary",
                    "http://probe.invalid/v4-fallback",
                ],
                ipv6: &["http://probe.invalid/v6"],
                info: None,
                fetch_flag_svg: false,
            },
        )
        .await;
        server.await.expect("mock proxy task");

        assert_eq!(address(&info.ipv4), Some("198.51.100.4"));
        let requests = requests.lock().expect("request log");
        assert!(requests
            .iter()
            .any(|request| request.contains("http://probe.invalid/v4-primary")));
        assert!(requests
            .iter()
            .any(|request| request.contains("http://probe.invalid/v4-fallback")));
    }

    #[tokio::test]
    async fn an_address_of_the_other_family_is_not_this_familys() {
        let (listen_addr, _requests, server) = spawn_mock_core_proxy(vec![
            ("http://probe.invalid/v4", 200, "2001:db8::4"),
            ("http://probe.invalid/v6", 503, "v6 unavailable"),
        ])
        .await;
        let client = public_ip_client(&listen_addr.to_string()).expect("probe client");

        let info = get_public_ip_info_with(&client, endpoints(None)).await;
        server.await.expect("mock proxy task");

        assert_eq!(info.ipv4, None);
        assert_eq!(info.ipv6, None);
    }

    #[tokio::test]
    async fn an_address_carries_what_the_lookup_says_of_it() {
        let (listen_addr, _requests, server) = spawn_mock_core_proxy(vec![
            ("http://probe.invalid/v4", 200, "198.51.100.4"),
            ("http://probe.invalid/v6", 503, "v6 unavailable"),
            (
                "http://probe.invalid/info/198.51.100.4",
                200,
                r#"{"success":true,"city":"Example City","region":"Example Region","country":"Example Country","country_code":"hk","flag":{"img":"http://probe.invalid/flags/hk.svg","emoji":"🇭🇰"},"connection":{"asn":64512,"isp":"Example ISP","org":"Example Org"}}"#,
            ),
            (
                "http://probe.invalid/flags/hk.svg",
                200,
                r##"<svg xmlns="http://www.w3.org/2000/svg" height="480" width="640"><rect width="640" height="480" fill="#ba0000"/></svg>"##,
            ),
        ])
        .await;
        let client = public_ip_client(&listen_addr.to_string()).expect("probe client");

        let info = get_public_ip_info_with(
            &client,
            PublicIpProbeEndpoints {
                fetch_flag_svg: true,
                ..endpoints(Some("http://probe.invalid/info/"))
            },
        )
        .await;
        server.await.expect("mock proxy task");

        let expected_svg: Arc<[u8]> = Arc::from(
            br##"<svg xmlns="http://www.w3.org/2000/svg" height="480" width="640" viewBox="0 0 640 480"><rect width="640" height="480" fill="#ba0000"/></svg>"##
                .as_slice(),
        );
        assert_eq!(
            info.ipv4,
            Some(PublicIpAddressInfo {
                ip: "198.51.100.4".into(),
                isp: Some("Example ISP".into()),
                organization: Some("Example Org".into()),
                asn: Some(64512),
                city: Some("Example City".into()),
                region: Some("Example Region".into()),
                country: Some("Example Country".into()),
                country_code: Some("HK".into()),
                flag_emoji: Some("🇭🇰".into()),
                flag_svg: Some(expected_svg),
            })
        );
    }

    #[test]
    fn svg_display_normalizer_injects_viewbox_and_rejects_non_svg() {
        let existing =
            br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><path/></svg>"#;
        assert_eq!(
            normalize_svg_for_display(existing).as_deref(),
            Some(existing.as_slice())
        );
        assert!(normalize_svg_for_display(b"<html>404 Not Found</html>").is_none());
        assert!(normalize_svg_for_display(b"<svg><script>alert(1)</script></svg>").is_none());
    }

    #[tokio::test]
    async fn an_address_stands_alone_when_the_lookup_says_nothing() {
        for (status, body) in [
            (503, "metadata unavailable"),
            (200, r#"{"success":false,"message":"rate limited"}"#),
        ] {
            let (listen_addr, _requests, server) = spawn_mock_core_proxy(vec![
                ("http://probe.invalid/v4", 200, "198.51.100.4"),
                ("http://probe.invalid/v6", 503, "v6 unavailable"),
                ("http://probe.invalid/info/198.51.100.4", status, body),
            ])
            .await;
            let client = public_ip_client(&listen_addr.to_string()).expect("probe client");

            let info =
                get_public_ip_info_with(&client, endpoints(Some("http://probe.invalid/info/")))
                    .await;
            server.await.expect("mock proxy task");

            assert_eq!(
                info.ipv4,
                Some(address_info("198.51.100.4".parse().unwrap(), None, None)),
                "{body}"
            );
        }
    }

    async fn spawn_mock_core_proxy(
        responses: Vec<(&'static str, u16, &'static str)>,
    ) -> (
        SocketAddr,
        Arc<Mutex<Vec<String>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind mock proxy");
        let listen_addr = listener.local_addr().expect("mock proxy address");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let request_log = Arc::clone(&requests);
        let server = tokio::spawn(async move {
            for _ in 0..responses.len() {
                let (mut stream, _) = listener.accept().await.expect("accept probe request");
                let mut buffer = vec![0_u8; 4096];
                let count = stream.read(&mut buffer).await.expect("read probe request");
                let request = String::from_utf8_lossy(&buffer[..count]);
                let request_line = request.lines().next().unwrap_or_default().to_string();
                request_log
                    .lock()
                    .expect("request log")
                    .push(request_line.clone());
                let target = request_line.split_whitespace().nth(1).unwrap_or_default();
                let (_, status, body) = responses
                    .iter()
                    .find(|(expected, _, _)| *expected == target)
                    .unwrap_or_else(|| panic!("unexpected proxy request: {request_line}"));
                let reason = if *status == 200 {
                    "OK"
                } else {
                    "Service Unavailable"
                };
                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream
                    .write_all(response.as_bytes())
                    .await
                    .expect("write probe response");
            }
        });
        (listen_addr, requests, server)
    }

    #[tokio::test]
    async fn rejects_oversized_bodies_and_forbidden_or_downgraded_redirects() {
        let oversized = "x".repeat((MAX_PROBE_RESPONSE_BYTES as usize) + 1);
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind mock proxy");
        let listen_addr = listener.local_addr().expect("mock proxy address");
        let server = tokio::spawn(async move {
            for idx in 0..4 {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut buf = [0_u8; 2048];
                let n = stream.read(&mut buf).await.expect("read");
                let req = String::from_utf8_lossy(&buf[..n]);
                let response = match idx {
                    0 => format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{oversized}",
                        oversized.len()
                    ),
                    1 => "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
                    2 => "HTTP/1.1 302 Found\r\nLocation: http://localhost/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
                    _ => {
                        assert!(req.contains("http://probe.invalid/v4-ok"));
                        "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\n198.51.100.9".into()
                    }
                };
                stream.write_all(response.as_bytes()).await.expect("write");
            }
        });

        let client = public_ip_client(&listen_addr.to_string()).expect("probe client");
        let info = get_public_ip_info_with(
            &client,
            PublicIpProbeEndpoints {
                ipv4: &[
                    "http://probe.invalid/v4-oversized",
                    "http://probe.invalid/v4-redir-loopback",
                    "http://probe.invalid/v4-redir-localhost",
                    "http://probe.invalid/v4-ok",
                ],
                ipv6: &[],
                info: None,
                fetch_flag_svg: false,
            },
        )
        .await;
        server.await.expect("server");
        assert_eq!(address(&info.ipv4), Some("198.51.100.9"));

        let https_client =
            public_ip_downloader(&listen_addr.to_string(), true).expect("https-only probe client");
        let downgraded = public_address(&https_client, "http://probe.invalid/plain", false)
            .await
            .expect_err("https_only downloader rejects http URLs");
        assert!(downgraded.contains("only https"), "{downgraded}");
    }
}
