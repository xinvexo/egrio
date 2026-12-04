//! Downloads of remote documents: a profile imported from a URL, once, the
//! rule sets its rule-providers name, the GEODATA files and Egrio's own
//! updates. One request loop serves them all over either route, bounded in
//! time, size and redirects, with no hop into the host or its LAN.
use super::profile_store::{ProfileStore, SavedProfileSummary};
use crate::user_error::UserError;
use egrio_runtime::Runtime;
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderMap, HeaderValue, ACCEPT, CONTENT_LENGTH, LOCATION, USER_AGENT};
use reqwest::Url;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

mod core;

/// What every download but a profile's names itself as.
pub(crate) const APP_USER_AGENT: &str = concat!("Egrio/", env!("CARGO_PKG_VERSION"));

/// Identifies Egrio and requests the supported Clash YAML dialect from
/// subscription services. The `(clash.meta)` compatibility marker selects
/// a configuration response rather than a list of share links.
const PROFILE_USER_AGENT: &str = concat!("Egrio/", env!("CARGO_PKG_VERSION"), " (clash.meta)");

const MAX_REDIRECTS: usize = 5;
pub(crate) const MAX_REMOTE_DOCUMENT_BYTES: u64 = 32 * 1024 * 1024;

/// Downloads the document at `url` once and saves it as a new profile. The
/// profile keeps no link to the URL: importing again is how it gets newer
/// content.
pub async fn import_remote_profile(
    name: String,
    url: String,
) -> Result<SavedProfileSummary, UserError> {
    let body = Downloader::new(Route::System)?
        .user_agent(PROFILE_USER_AGENT)
        .text(&url, Bounds::DOCUMENT)
        .await?;
    if is_share_link_list(&body) {
        return Err(UserError::SubscriptionLinkList);
    }
    // Storing a profile parses its source; a running Core's traffic shares
    // this runtime's workers.
    crate::async_runtime::spawn_blocking(move || {
        let _notify = crate::events::notify_profiles_on_return();
        ProfileStore::open()
            .and_then(|store| store.import_profile(name, body))
            .map_err(UserError::from)
    })
    .await
    .map_err(|error| UserError::message(format!("store the profile: {error}")))?
}

/// Whether a download is what a subscription service sends a client it does
/// not take for a Clash one: share links (`ss://`, `trojan://`, ...) one a
/// line, or the base64 of such a list, which is one unbroken run of the
/// base64 alphabet. A Clash configuration is a YAML mapping, whose first
/// key ends in a colon.
fn is_share_link_list(body: &str) -> bool {
    let text = body.trim();
    if text.is_empty() {
        return false;
    }
    let is_link = |line: &str| {
        line.split_once("://").is_some_and(|(scheme, rest)| {
            !rest.is_empty()
                && !scheme.is_empty()
                && scheme
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    };
    let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
    if lines.clone().all(is_link) {
        return true;
    }
    lines.all(|line| {
        line.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'-' | b'_')
        })
    }) && text.len() >= 16
}

/// Where a download's connections are made.
pub(crate) enum Route {
    /// Over this Runtime's own Core, through the node chosen in it; its
    /// listeners need not be open.
    Core(Arc<Runtime>),
    /// Over an explicit local HTTP proxy listener (used by `network_probe` to
    /// inspect egress addresses through `core_listen_addr`).
    Proxy(std::net::SocketAddr),
    /// Over the system's network path: through the system proxy when one is
    /// set, and into the TUN like any other program's traffic when it is on.
    System,
}

impl From<Option<Arc<Runtime>>> for Route {
    /// Through the Core where one serves.
    fn from(core: Option<Arc<Runtime>>) -> Self {
        core.map_or(Self::System, Self::Core)
    }
}

/// What a download may take.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Bounds {
    /// The most bytes its body may have.
    pub size: u64,
    /// From the request to the end of the body.
    pub total: Duration,
    /// Without anything arriving: the response's headers, then each piece
    /// of its body.
    pub idle: Duration,
}

impl Bounds {
    /// A configuration, a rule set or a release's description: here within
    /// seconds or not at all.
    pub(crate) const DOCUMENT: Self = Self {
        size: MAX_REMOTE_DOCUMENT_BYTES,
        total: Duration::from_secs(20),
        idle: Duration::from_secs(20),
    };

    /// A file of up to `size` bytes. It may take minutes on a slow link, so
    /// what ends it early is a stall: half a minute with nothing arriving.
    pub(crate) const fn file(size: u64) -> Self {
        Self {
            size,
            total: Duration::from_secs(15 * 60),
            idle: Duration::from_secs(30),
        }
    }
}

/// One connection pool over one route, for every download made with it.
pub(crate) struct Downloader {
    transport: Transport,
    headers: HeaderMap,
    https_only: bool,
}

enum Transport {
    Core(core::Client),
    System(reqwest::Client),
}

impl Downloader {
    pub(crate) fn new(route: impl Into<Route>) -> Result<Self, UserError> {
        Ok(Self::over(match route.into() {
            Route::Core(runtime) => {
                Transport::Core(core::Client::new(runtime).map_err(UserError::message)?)
            }
            Route::Proxy(listen_addr) => {
                let listen_addr = egrio_core::local_listener_address(listen_addr);
                let proxy =
                    reqwest::Proxy::all(format!("http://{listen_addr}")).map_err(|error| {
                        UserError::message(format!("invalid native Core proxy address: {error}"))
                    })?;
                Transport::System(
                    reqwest::Client::builder()
                        .no_proxy()
                        .proxy(proxy)
                        // Every hop is admitted here, the same way on every route.
                        .redirect(reqwest::redirect::Policy::none())
                        .build()
                        .map_err(|error| {
                            UserError::message(format!(
                                "failed to build the probe HTTP client: {error}"
                            ))
                        })?,
                )
            }
            Route::System => Transport::System(
                reqwest::Client::builder()
                    // Every hop is admitted here, the same way on both routes.
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .map_err(|error| {
                        UserError::message(format!(
                            "failed to build the download HTTP client: {error}"
                        ))
                    })?,
            ),
        }))
    }

    /// Over the system route with `host` reaching a test's own listener at
    /// `address`, whatever proxy the machine has set: the requests stay
    /// inside the test, and their URL passes the checks a public one does.
    #[cfg(test)]
    pub(crate) fn for_test(host: &str, address: std::net::SocketAddr) -> Self {
        Self::over(Transport::System(
            reqwest::Client::builder()
                .no_proxy()
                .resolve(host, address)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("test HTTP client"),
        ))
    }

    fn over(transport: Transport) -> Self {
        let mut headers = HeaderMap::new();
        headers.insert(USER_AGENT, HeaderValue::from_static(APP_USER_AGENT));
        Self {
            transport,
            headers,
            https_only: false,
        }
    }

    /// Names `agent` to the servers instead of the app alone.
    pub(crate) fn user_agent(mut self, agent: &'static str) -> Self {
        self.headers
            .insert(USER_AGENT, HeaderValue::from_static(agent));
        self
    }

    /// Asks the servers for `media`.
    pub(crate) fn accept(mut self, media: &'static str) -> Self {
        self.headers.insert(ACCEPT, HeaderValue::from_static(media));
        self
    }

    /// For what is run once it is here, Egrio's own update: a URL that is not
    /// HTTPS is refused, and so is a redirect that leaves it.
    pub(crate) fn https_only(mut self) -> Self {
        self.https_only = true;
        self
    }

    /// The body at `url`, which answered with a success.
    pub(crate) async fn bytes(&self, url: &str, bounds: Bounds) -> Result<Vec<u8>, UserError> {
        self.open(url, bounds).await?.success()?.bytes().await
    }

    /// [`Self::bytes`] as text.
    pub(crate) async fn text(&self, url: &str, bounds: Bounds) -> Result<String, UserError> {
        self.open(url, bounds).await?.success()?.text().await
    }

    /// The response to a GET of `url` once its headers arrived, redirects
    /// followed. `bounds` hold from here to the end of its body.
    pub(crate) async fn open(&self, url: &str, bounds: Bounds) -> Result<Download, UserError> {
        let deadline = Instant::now() + bounds.total;
        let mut url = self.admit(url)?;
        let mut redirects = 0;
        loop {
            let answer = within(bounds, deadline, self.get(&url)).await??;
            let Some(location) = answer.redirect() else {
                if let Some(length) = answer.length {
                    within_size(length, bounds.size)?;
                }
                return Ok(Download {
                    status: answer.status,
                    length: answer.length,
                    body: answer.body,
                    bounds,
                    deadline,
                    received: 0,
                });
            };
            if redirects == MAX_REDIRECTS {
                return Err(UserError::TooManyRedirects(MAX_REDIRECTS));
            }
            redirects += 1;
            let next = url
                .join(location)
                .map_err(|error| UserError::message(format!("invalid redirect: {error}")))?;
            url = self.admit(next.as_str())?;
        }
    }

    /// A URL this downloader requests: the first one and each one a redirect
    /// names. A count-only redirect policy would let a remote URL that 302s
    /// to `127.0.0.1` or `169.254.169.254` reach the host-local services the
    /// first check keeps it away from.
    fn admit(&self, url: &str) -> Result<Url, UserError> {
        let url = validate_remote_url(url)?;
        if self.https_only && url.scheme() != "https" {
            return Err(UserError::UnsupportedUrlScheme {
                scheme: url.scheme().to_string(),
                https_only: true,
            });
        }
        Ok(url)
    }

    async fn get(&self, url: &Url) -> Result<Answer, UserError> {
        match &self.transport {
            Transport::Core(client) => {
                let (head, body) = client
                    .get(url, &self.headers)
                    .await
                    .map_err(UserError::message)?
                    .into_parts();
                let (location, length) = announced(&head.headers);
                Ok(Answer {
                    status: head.status.as_u16(),
                    location,
                    length,
                    body: Body::Core(body),
                })
            }
            Transport::System(client) => {
                let response = client
                    .get(url.clone())
                    .headers(self.headers.clone())
                    .send()
                    .await
                    .map_err(|error| UserError::message(request_error(error)))?;
                let (location, length) = announced(response.headers());
                Ok(Answer {
                    status: response.status().as_u16(),
                    location,
                    length,
                    body: Body::System(response),
                })
            }
        }
    }
}

/// A response whose headers arrived.
struct Answer {
    status: u16,
    location: Option<String>,
    /// How many bytes the body says it has.
    length: Option<u64>,
    body: Body,
}

/// Where a response's headers send the request on to, and how many bytes
/// they say its body has.
fn announced(headers: &HeaderMap) -> (Option<String>, Option<u64>) {
    let text = |name| headers.get(name).and_then(|value| value.to_str().ok());
    (
        text(LOCATION).map(str::to_owned),
        text(CONTENT_LENGTH).and_then(|length| length.parse().ok()),
    )
}

impl Answer {
    /// Where the response sends the request on to.
    fn redirect(&self) -> Option<&str> {
        matches!(self.status, 301 | 302 | 303 | 307 | 308)
            .then_some(self.location.as_deref())
            .flatten()
    }
}

enum Body {
    Core(Incoming),
    System(reqwest::Response),
}

impl Body {
    /// The next piece; `None` at the end.
    async fn chunk(&mut self) -> Result<Option<Bytes>, String> {
        match self {
            Self::Core(body) => {
                use http_body_util::BodyExt;
                while let Some(frame) = body.frame().await {
                    // Trailers are no part of the document.
                    if let Ok(data) = frame.map_err(causes)?.into_data() {
                        return Ok(Some(data));
                    }
                }
                Ok(None)
            }
            Self::System(response) => response.chunk().await.map_err(request_error),
        }
    }
}

/// A response whose body is still to arrive.
pub(crate) struct Download {
    status: u16,
    length: Option<u64>,
    body: Body,
    bounds: Bounds,
    deadline: Instant,
    received: u64,
}

impl Download {
    pub(crate) fn status(&self) -> u16 {
        self.status
    }

    /// The download, when the server answered with a success.
    pub(crate) fn success(self) -> Result<Self, UserError> {
        if (200..300).contains(&self.status) {
            Ok(self)
        } else {
            Err(UserError::HttpStatus(self.status))
        }
    }

    /// The next piece of the body; `None` at its end.
    pub(crate) async fn chunk(&mut self) -> Result<Option<Bytes>, UserError> {
        let chunk = within(self.bounds, self.deadline, self.body.chunk())
            .await?
            .map_err(UserError::message)?;
        if let Some(chunk) = &chunk {
            self.received += chunk.len() as u64;
            within_size(self.received, self.bounds.size)?;
        }
        Ok(chunk)
    }

    /// The whole body.
    pub(crate) async fn bytes(mut self) -> Result<Vec<u8>, UserError> {
        // The announced size was checked against the bound.
        let mut body = Vec::with_capacity(self.length.unwrap_or(0) as usize);
        while let Some(chunk) = self.chunk().await? {
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    /// The whole body as text.
    pub(crate) async fn text(self) -> Result<String, UserError> {
        String::from_utf8(self.bytes().await?)
            .map_err(|error| UserError::message(format!("download is not UTF-8: {error}")))
    }
}

/// `step`, unless nothing comes of it for as long as a stall is or the
/// download's time runs out first.
async fn within<T>(
    bounds: Bounds,
    deadline: Instant,
    step: impl Future<Output = T>,
) -> Result<T, UserError> {
    let stalled = Instant::now() + bounds.idle;
    match tokio::time::timeout_at(stalled.min(deadline), step).await {
        Ok(output) => Ok(output),
        Err(_) if stalled < deadline => Err(UserError::DownloadTimedOut {
            secs: bounds.idle.as_secs(),
            stalled: true,
        }),
        Err(_) => Err(UserError::DownloadTimedOut {
            secs: bounds.total.as_secs(),
            stalled: false,
        }),
    }
}

fn within_size(size: u64, limit: u64) -> Result<(), UserError> {
    if size > limit {
        Err(UserError::DownloadTooLarge(limit))
    } else {
        Ok(())
    }
}

/// A failed request with its causes (DNS, connect, TLS, timeout) but without
/// the URL, whose query often carries an access token.
fn request_error(error: reqwest::Error) -> String {
    causes(error.without_url())
}

/// An error and what caused it, down to the first cause.
fn causes(error: impl std::error::Error) -> String {
    let mut message = error.to_string();
    let mut cause = error.source();
    while let Some(error) = cause {
        message.push_str(": ");
        message.push_str(&error.to_string());
        cause = error.source();
    }
    message
}

pub(crate) fn validate_remote_url(raw_url: &str) -> Result<Url, UserError> {
    let url = Url::parse(raw_url.trim())
        .map_err(|error| UserError::message(format!("invalid URL: {error}")))?;
    match url.scheme() {
        "http" | "https" => {}
        scheme => {
            return Err(UserError::UnsupportedUrlScheme {
                scheme: scheme.to_string(),
                https_only: false,
            })
        }
    }
    let Some(host) = url.host_str() else {
        return Err(UserError::UrlMissingHost);
    };
    if !url.username().is_empty() || url.password().is_some() {
        return Err(UserError::UrlHasCredentials);
    }
    // A literal host-local address is refused outright. Names are left to DNS
    // — resolving here then dialing separately would only move the race, and
    // the fetch returns no body to the caller, so a name that resolves inward
    // is a far weaker oracle than a URL that names the target directly.
    //
    // `host_str` renders IPv6 literals bracketed and no `IpAddr` parse accepts
    // those, so the brackets come off first; otherwise every v6 address would
    // silently pass the check.
    let literal = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    if literal.eq_ignore_ascii_case("localhost")
        || literal.to_ascii_lowercase().ends_with(".localhost")
    {
        return Err(UserError::UrlForbiddenDestination("localhost".into()));
    }
    if let Ok(address) = literal.parse::<std::net::IpAddr>() {
        if egrio_core::is_forbidden_direct_destination(address) {
            return Err(UserError::UrlForbiddenDestination(address.to_string()));
        }
    }

    Ok(url)
}

/// A local origin for the tests of what downloads.
#[cfg(test)]
pub(crate) mod testing {
    use super::Downloader;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// A public-shaped name for the test's own listener: it passes the
    /// checks a real URL does.
    pub(crate) const HOST: &str = "download.egrio.test";

    /// Ends a response the server never finishes.
    pub(crate) const STALL: &str = "stalls here";

    /// A server that answers each request with the next of `responses`, each
    /// a whole HTTP response, and the downloader and the origin that reach
    /// it. A response that says `Connection: close` ends its connection, one
    /// that ends in [`STALL`] is never finished, and a request beyond the
    /// last response finds the connection closed. Requests arrive on the
    /// returned channel as their head.
    pub(crate) async fn serve<R: Into<Vec<u8>>>(
        responses: Vec<R>,
    ) -> (
        Downloader,
        String,
        tokio::sync::mpsc::UnboundedReceiver<String>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("listener address");
        let responses: VecDeque<Vec<u8>> = responses.into_iter().map(Into::into).collect();
        let responses = Arc::new(Mutex::new(responses));
        let (heads, requests) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (responses, heads) = (responses.clone(), heads.clone());
                tokio::spawn(async move {
                    loop {
                        let mut head = Vec::new();
                        while !head.ends_with(b"\r\n\r\n") {
                            match stream.read_u8().await {
                                Ok(byte) => head.push(byte),
                                Err(_) => return,
                            }
                        }
                        let _ = heads.send(String::from_utf8(head).expect("request head"));
                        let Some(response) = responses.lock().expect("responses").pop_front()
                        else {
                            return;
                        };
                        if stream.write_all(&response).await.is_err() {
                            return;
                        }
                        if response.ends_with(STALL.as_bytes()) {
                            // Keeps the connection open with nothing more to say.
                            std::future::pending::<()>().await;
                        }
                        let closes = b"Connection: close";
                        if response
                            .windows(closes.len())
                            .any(|window| window == closes)
                        {
                            return;
                        }
                    }
                });
            }
        });
        (
            Downloader::for_test(HOST, address),
            format!("http://{HOST}:{}", address.port()),
            requests,
        )
    }

    /// A response of `status` with `body`.
    pub(crate) fn response(status: &str, body: &[u8]) -> Vec<u8> {
        let mut response = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(body);
        response
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{serve, HOST, STALL};
    use super::*;
    use tokio::net::TcpListener;

    /// The download names Egrio and the dialect it reads, the flag a
    /// subscription panel looks for before it sends a Clash configuration.
    #[test]
    fn a_profile_download_names_the_dialect_it_reads() {
        assert_eq!(
            PROFILE_USER_AGENT,
            format!("Egrio/{} (clash.meta)", env!("CARGO_PKG_VERSION"))
        );
    }

    #[test]
    fn an_answer_of_share_links_is_told_from_a_configuration() {
        // The base64 fixtures contain only example.com share links with the
        // literal sample password "password", including nested SIP002 userinfo.
        for links in [
            "c3M6Ly9ZV1Z6TFRJMU5pMW5ZMjA2Y0dGemMzZHZjbVJBWlhoaGJYQnNaUzVqYjIwNk9ETTRPQT09I0hLCg==",
            "c3M6Ly9ZV1Z6TFRJMU5pMW5ZMjA2Y0dGemMzZHZjbVJBWlhoaGJYQnNaUzVqYjIwNk9ETTRPQT09I0hL\r\ndHJvamFuOi8vcGFzc3dvcmRAZXhhbXBsZS5jb206NDQzI1VT\n",
            "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@example.com:8388#HK\ntrojan://password@example.com:443#US\n",
            "  hysteria2://password@example.com:443?sni=example.com#JP  ",
        ] {
            assert!(is_share_link_list(links), "{links}");
        }
        for configuration in [
            "",
            "proxies: []\n",
            "mixed-port: 7890\nmode: Rule\nproxies:\n  - {name: A, type: ss}\n",
            "# a comment\nproxies: ~\n",
            "{proxies: []}",
            "short",
        ] {
            assert!(!is_share_link_list(configuration), "{configuration}");
        }
    }

    #[test]
    fn url_validation_allows_http_and_https_only() {
        assert!(validate_remote_url("https://example.com/sub.yaml").is_ok());
        assert!(validate_remote_url("http://example.com/sub.yaml").is_ok());

        let file_error =
            validate_remote_url("file:///tmp/sub.yaml").expect_err("file scheme must be rejected");
        assert!(file_error.to_string().contains("only http and https"));

        let credential_error = validate_remote_url("https://user:secret@example.com/sub.yaml")
            .expect_err("embedded credentials must be rejected");
        assert_eq!(credential_error, UserError::UrlHasCredentials);
    }

    #[test]
    fn url_validation_refuses_host_local_addresses() {
        for inward in [
            "http://127.0.0.1/sub.yaml",
            "http://169.254.169.254/latest/meta-data/",
            "http://192.168.1.1/sub.yaml",
            "http://10.0.0.5/sub.yaml",
            "http://[::1]/sub.yaml",
            // IPv4-mapped IPv6 must not slip loopback past the v6 arm.
            "http://[::ffff:127.0.0.1]/sub.yaml",
        ] {
            let error =
                validate_remote_url(inward).expect_err(&format!("{inward} must be rejected"));
            assert!(
                error.to_string().contains("host or its LAN"),
                "unexpected rejection for {inward}: {error}"
            );
        }

        // Public literals and names still fetch.
        assert!(validate_remote_url("http://93.184.216.34/sub.yaml").is_ok());
        assert!(validate_remote_url("https://example.com/sub.yaml").is_ok());
    }

    /// What a test asks its server for: small, and soon over.
    const QUICK: Bounds = Bounds {
        size: 64,
        total: Duration::from_secs(5),
        idle: Duration::from_secs(5),
    };

    fn ok(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    fn redirect(location: &str) -> String {
        format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n")
    }

    #[tokio::test]
    async fn a_body_arrives_whole_or_the_download_fails() {
        let (downloader, origin, _) = serve(vec![
            ok("proxies: []\nrules:"),
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n".to_string(),
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                QUICK.size + 1
            ),
            format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{}",
                "x".repeat(QUICK.size as usize + 1)
            ),
        ])
        .await;
        let url = format!("{origin}/profile.yaml");

        assert_eq!(
            downloader.text(&url, QUICK).await.unwrap(),
            "proxies: []\nrules:"
        );
        assert_eq!(
            downloader.text(&url, QUICK).await.unwrap_err(),
            UserError::HttpStatus(503)
        );
        let announced = downloader.text(&url, QUICK).await.unwrap_err();
        assert_eq!(announced, UserError::DownloadTooLarge(QUICK.size));
        let unannounced = downloader.bytes(&url, QUICK).await.unwrap_err();
        assert_eq!(unannounced, UserError::DownloadTooLarge(QUICK.size));
    }

    #[tokio::test]
    async fn a_refused_request_names_its_cause_but_not_the_url() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("listener address");
        drop(listener);

        let message = Downloader::for_test(HOST, address)
            .text(
                &format!("http://{HOST}:{}/sub?token=secret", address.port()),
                QUICK,
            )
            .await
            .expect_err("nothing listens on the port")
            .to_string();

        assert!(message.starts_with("error sending request: "), "{message}");
        assert!(!message.contains("secret"), "{message}");
    }

    #[tokio::test]
    async fn a_truncated_body_names_its_cause() {
        let (downloader, origin, _) = serve(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 40\r\nConnection: close\r\n\r\nproxies:"
                .to_string(),
        ])
        .await;

        let error = downloader
            .text(&format!("{origin}/profile.yaml"), QUICK)
            .await
            .expect_err("the body ends early")
            .to_string();

        assert!(
            error.starts_with("error decoding response body: "),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_redirect_is_followed_only_where_a_url_may_point() {
        let (downloader, origin, _) = serve(vec![
            redirect("/moved"),
            ok("payload: [one.example]\n"),
            redirect("http://127.0.0.1/private"),
        ])
        .await;
        let url = format!("{origin}/rule-set");

        assert_eq!(
            downloader.text(&url, QUICK).await.unwrap(),
            "payload: [one.example]\n"
        );
        let inward = downloader.text(&url, QUICK).await.unwrap_err();
        assert!(inward.to_string().contains("host or its LAN"), "{inward}");

        let (downloader, origin, _) = serve(vec![redirect("/again"); MAX_REDIRECTS + 1]).await;
        let endless = downloader
            .text(&format!("{origin}/rule-set"), QUICK)
            .await
            .unwrap_err();
        assert_eq!(endless, UserError::TooManyRedirects(MAX_REDIRECTS));
    }

    #[tokio::test]
    async fn an_https_only_download_refuses_a_plain_url() {
        let (downloader, origin, mut requests) = serve(vec![ok("installer")]).await;
        let error = downloader
            .https_only()
            .bytes(&format!("{origin}/Egrio.dmg"), QUICK)
            .await
            .expect_err("plain HTTP");
        assert!(
            error.to_string().contains("only https is allowed"),
            "{error}"
        );
        assert!(requests.try_recv().is_err(), "nothing was requested");
    }

    #[tokio::test]
    async fn a_download_that_stops_arriving_ends() {
        let stalled = Bounds {
            idle: Duration::from_millis(100),
            ..QUICK
        };
        let overdue = Bounds {
            total: Duration::from_millis(100),
            ..QUICK
        };
        let half = format!("HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n{STALL}");
        let (downloader, origin, _) = serve(vec![half.clone(), half]).await;
        let url = format!("{origin}/geoip.dat");

        let error = downloader.bytes(&url, stalled).await.unwrap_err();
        assert!(error.to_string().contains("stalled"), "{error}");
        let error = downloader.bytes(&url, overdue).await.unwrap_err();
        assert!(error.to_string().contains("timed out"), "{error}");
    }

    #[tokio::test]
    async fn a_request_names_the_app_or_what_the_caller_says() {
        let (downloader, origin, mut requests) = serve(vec![ok(""), ok("")]).await;
        downloader
            .text(&format!("{origin}/rule-set"), QUICK)
            .await
            .unwrap();
        let head = requests.recv().await.unwrap().to_ascii_lowercase();
        assert!(
            head.contains(&format!(
                "user-agent: egrio/{}\r\n",
                env!("CARGO_PKG_VERSION")
            )),
            "{head}"
        );

        downloader
            .user_agent(PROFILE_USER_AGENT)
            .accept("application/vnd.github+json")
            .text(&format!("{origin}/profile.yaml"), QUICK)
            .await
            .unwrap();
        let head = requests.recv().await.unwrap().to_ascii_lowercase();
        assert!(head.contains("(clash.meta)\r\n"), "{head}");
        assert!(
            head.contains("accept: application/vnd.github+json\r\n"),
            "{head}"
        );
    }
}
