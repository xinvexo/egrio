use super::*;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Notify;

struct StoreFixture {
    root: PathBuf,
    store: ProfileStore,
}
impl StoreFixture {
    fn new() -> Self {
        let root =
            std::env::temp_dir().join(format!("egrio-provider-refresh-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        Self {
            store: ProfileStore::open_at(&root).unwrap(),
            root,
        }
    }
    fn profile(&self, origin: &str, failed_target: bool) -> String {
        let failed = if failed_target {
            format!("  Broken:\n    type: http\n    behavior: domain\n    url: {origin}/broken\n")
        } else {
            String::new()
        };
        self.store.create_profile("Provider refresh".into(), format!(
            "mode: direct\nrule-providers:\n  One:\n    type: http\n    behavior: domain\n    url: {origin}/one\n  Two:\n    type: http\n    behavior: domain\n    url: {origin}/two\n{failed}rules: ['RULE-SET,One,DIRECT','RULE-SET,Two,DIRECT','MATCH,DIRECT']\n"
        )).unwrap().id
    }
    /// The loads of one operation on `profile_id`, over `downloader`.
    fn loads(&self, profile_id: &str, downloader: Downloader) -> Loads {
        Loads {
            profile_id: profile_id.to_owned(),
            store: self.store.clone(),
            downloader,
        }
    }
    fn missing(&self, profile_id: &str) -> usize {
        self.store
            .missing_rule_provider_fetch_targets(profile_id)
            .unwrap()
            .len()
    }
    fn revision(&self, profile_id: &str) -> String {
        self.store
            .profile_summary_by_id(profile_id)
            .unwrap()
            .revision
    }
}
impl Drop for StoreFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

async fn request_path(stream: &mut tokio::net::TcpStream) -> Option<String> {
    let mut header = Vec::new();
    loop {
        let byte = stream.read_u8().await.ok()?;
        header.push(byte);
        assert!(header.len() < 16_384);
        if header.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    Some(
        String::from_utf8(header)
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .to_owned(),
    )
}

fn client(address: std::net::SocketAddr) -> Downloader {
    // A public-shaped test hostname passes the production URL checks while
    // this injected resolver sends only to the test-owned loopback listener.
    Downloader::for_test("provider.egrio.test", address)
}

/// The downloader of an operation that downloads nothing.
fn offline() -> Downloader {
    client(std::net::SocketAddr::from(([127, 0, 0, 1], 9)))
}

/// A rule-set origin for the tests: it answers every connection at once,
/// each request with what `answer` says for its path, and counts what it
/// sees.
struct Origin {
    address: std::net::SocketAddr,
    connections: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Origin {
    /// `answer` gives a path's status line and body, once it lets the
    /// request through.
    async fn serve<A, F>(answer: A) -> Self
    where
        A: Fn(String) -> F + Send + Sync + 'static,
        F: std::future::Future<Output = (&'static str, &'static str)> + Send,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = Self {
            address: listener.local_addr().unwrap(),
            connections: Arc::default(),
            requests: Arc::default(),
        };
        let (connections, requests) = (origin.connections.clone(), origin.requests.clone());
        let answer = Arc::new(answer);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                connections.fetch_add(1, Ordering::SeqCst);
                let (requests, answer) = (requests.clone(), answer.clone());
                tokio::spawn(async move {
                    while let Some(path) = request_path(&mut stream).await {
                        requests.lock().unwrap().push(path.clone());
                        let (status, body) = answer(path).await;
                        let response = format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                            body.len()
                        );
                        if stream.write_all(response.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        origin
    }

    fn url(&self) -> String {
        format!("http://provider.egrio.test:{}", self.address.port())
    }

    fn requests(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
}

const OK: &str = "200 OK";
const UNAVAILABLE: &str = "503 Service Unavailable";

#[tokio::test]
async fn a_refresh_tells_changed_from_unchanged_from_failed_and_keeps_its_connections() {
    let fixture = StoreFixture::new();
    let down = Arc::new(AtomicBool::new(false));
    let origin = Origin::serve({
        let down = down.clone();
        move |path| {
            let down = down.load(Ordering::SeqCst);
            async move {
                match path.as_str() {
                    _ if down => (UNAVAILABLE, ""),
                    "/one" => (OK, "payload: [one.example]\n"),
                    "/two" => (OK, "payload: [two.example]\n"),
                    "/broken" => (UNAVAILABLE, ""),
                    _ => panic!("unexpected fixture request"),
                }
            }
        }
    })
    .await;
    let profile_id = fixture.profile(&origin.url(), true);
    let loads = fixture.loads(&profile_id, client(origin.address));

    let first = loads.refresh(|_| true).await.unwrap();
    assert_eq!(first.updated, ["One", "Two"]);
    assert!(first.unchanged.is_empty());
    assert_eq!(first.failures.len(), 1);
    assert_eq!(
        first.failures,
        [("Broken".into(), UserError::HttpStatus(503))]
    );
    let revision = fixture.revision(&profile_id);

    let second = loads.refresh(|_| true).await.unwrap();
    assert!(second.updated.is_empty());
    assert_eq!(second.unchanged, ["One", "Two"]);
    assert_eq!(second.failures.len(), 1);
    assert_eq!(fixture.revision(&profile_id), revision);

    down.store(true, Ordering::SeqCst);
    let all_failed = loads.refresh(|_| true).await.unwrap();
    assert!(all_failed.updated.is_empty());
    assert!(
        all_failed.unchanged.is_empty(),
        "cached content must not turn a failed download into an unchanged success"
    );
    assert_eq!(all_failed.failures.len(), 3);
    assert_eq!(fixture.revision(&profile_id), revision);
    assert_eq!(
        fixture
            .store
            .active_configuration_snapshot()
            .unwrap()
            .unwrap()
            .profile
            .rule_sets
            .len(),
        2,
        "the old usable contents remain available without being counted as refreshed"
    );

    assert_eq!(origin.requests(), 9);
    assert!(
        origin.connections.load(Ordering::SeqCst) <= 3,
        "the refreshes of three providers share the connections the first one opened"
    );
    assert!(fixture
        .store
        .rule_provider_fetch_target(&profile_id, "Broken")
        .unwrap()
        .fetched_at_unix
        .is_none());
}

/// A server that answers no request before all of them are in proves the
/// loads are in flight together: one after another, the first would wait
/// for the others forever.
#[tokio::test]
async fn providers_load_several_at_a_time() {
    let fixture = StoreFixture::new();
    let both_in = Arc::new(tokio::sync::Barrier::new(2));
    let origin = Origin::serve(move |_| {
        let both_in = both_in.clone();
        async move {
            both_in.wait().await;
            (OK, "payload: [example.org]\n")
        }
    })
    .await;
    let profile_id = fixture.profile(&origin.url(), false);
    let loads = fixture.loads(&profile_id, client(origin.address));

    let report = tokio::time::timeout(std::time::Duration::from_secs(5), loads.refresh(|_| true))
        .await
        .expect("the two downloads run together")
        .unwrap();

    assert_eq!(report.updated, ["One", "Two"], "in the profile's order");
}

/// A start loads what its profile lacks whatever else is loading: a refresh
/// that is still waiting for a server neither refuses it nor holds it up.
#[tokio::test]
async fn a_start_loads_what_it_lacks_while_a_refresh_waits_for_its_server() {
    let fixture = StoreFixture::new();
    let first = Arc::new(AtomicBool::new(true));
    let held = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let origin = Origin::serve({
        let (first, held, release) = (first.clone(), held.clone(), release.clone());
        move |path| {
            // The refresh's request for `One` waits; every later one is
            // answered at once.
            let holds = path == "/one" && first.swap(false, Ordering::SeqCst);
            let (held, release) = (held.clone(), release.clone());
            async move {
                if holds {
                    held.notify_one();
                    release.notified().await;
                }
                (OK, "payload: [example.org]\n")
            }
        }
    })
    .await;
    let profile_id = fixture.profile(&origin.url(), false);
    let refresh = fixture.loads(&profile_id, client(origin.address));
    let refreshing = tokio::spawn(async move { refresh.one("One").await });
    held.notified().await;
    assert_eq!(fixture.missing(&profile_id), 2);

    fixture
        .loads(&profile_id, client(origin.address))
        .missing()
        .await
        .expect("the start is not refused");
    assert_eq!(fixture.missing(&profile_id), 0);

    release.notify_one();
    assert_eq!(
        refreshing.await.unwrap(),
        Ok(false),
        "the refresh read what the start had cached"
    );
}

#[tokio::test]
async fn a_load_that_is_cancelled_never_reaches_the_cache() {
    let fixture = StoreFixture::new();
    let held = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let origin = Origin::serve({
        let (held, release) = (held.clone(), release.clone());
        move |_| {
            let (held, release) = (held.clone(), release.clone());
            async move {
                held.notify_one();
                release.notified().await;
                (OK, "payload: [late.example]\n")
            }
        }
    })
    .await;
    let profile_id = fixture.profile(&origin.url(), false);
    let loads = fixture.loads(&profile_id, client(origin.address));
    let worker = tokio::spawn(async move { loads.one("One").await });
    held.notified().await;

    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
    release.notify_one();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    assert!(
        fixture
            .store
            .rule_provider_fetch_target(&profile_id, "One")
            .unwrap()
            .fetched_at_unix
            .is_none(),
        "a cancelled response must never become a late cache write"
    );
}

#[tokio::test]
async fn a_start_loads_only_what_the_cache_lacks() {
    let fixture = StoreFixture::new();
    let origin = Origin::serve(|_| async { (OK, "payload: [prepared.example]\n") }).await;
    let profile_id = fixture.profile(&origin.url(), false);
    let loads = fixture.loads(&profile_id, client(origin.address));

    loads.missing().await.unwrap();
    assert_eq!(fixture.missing(&profile_id), 0);
    let revision = fixture.revision(&profile_id);

    loads.missing().await.unwrap();
    assert_eq!(fixture.revision(&profile_id), revision);
    assert_eq!(
        origin.requests(),
        2,
        "prepared caches must not be downloaded a second time"
    );

    let source = fixture.store.get_profile_source(&profile_id).unwrap();
    fixture
        .store
        .save_profile_source(
            &profile_id,
            source.yaml.replace("/one", "/new-one"),
            &source.source_revision,
        )
        .unwrap();
    assert_eq!(fixture.missing(&profile_id), 1);
    loads.missing().await.unwrap();
    assert_eq!(origin.requests(), 3, "only the entry that changed");
}

/// What arrived stays cached when another provider did not, and the error
/// names each one that did not.
#[tokio::test]
async fn a_start_keeps_what_arrived_and_names_what_did_not() {
    let fixture = StoreFixture::new();
    let origin = Origin::serve(|path| async move {
        match path.as_str() {
            "/one" => (UNAVAILABLE, ""),
            _ => (OK, "payload: [two.example]\n"),
        }
    })
    .await;
    let profile_id = fixture.profile(&origin.url(), false);

    let error = fixture
        .loads(&profile_id, client(origin.address))
        .missing()
        .await
        .unwrap_err();

    assert_eq!(error.to_string(), "One: HTTP 503");
    let missing: HashMap<_, _> = fixture
        .store
        .rule_provider_fetch_targets(&profile_id)
        .unwrap()
        .into_iter()
        .map(|provider| (provider.name, provider.entry_count))
        .collect();
    assert_eq!(missing["One"], None);
    assert_eq!(missing["Two"], Some(1));
}

/// A `file` provider's content is the file its `path` names: read into the
/// cache when the profile first needs it and again by a refresh, which a
/// provider that names no content takes no part in.
#[tokio::test]
async fn a_file_provider_is_read_from_its_path() {
    let fixture = StoreFixture::new();
    let file = fixture.root.join("local.yaml");
    std::fs::write(&file, "payload: [one.example]\n").unwrap();
    let profile_id = fixture
        .store
        .create_profile(
            "File provider".into(),
            format!(
                concat!(
                    "mode: direct\n",
                    "rule-providers:\n",
                    "  Local: {{type: file, behavior: domain, path: '{}'}}\n",
                    "  Elsewhere: {{type: file, behavior: domain, path: ./relative.yaml}}\n",
                    "  Inline: {{type: inline, behavior: domain, payload: [two.example]}}\n",
                    "  NoContent: {{type: inline, behavior: domain, payload: []}}\n",
                    "rules: ['RULE-SET,Local,DIRECT','MATCH,DIRECT']\n",
                ),
                file.display()
            ),
        )
        .unwrap()
        .id;
    let entries = || {
        fixture
            .store
            .active_configuration_snapshot()
            .unwrap()
            .unwrap()
            .profile
            .rule_sets[0]
            .entries
            .len()
    };
    let loads = fixture.loads(&profile_id, offline());
    let loadable = |provider: &SavedRuleProvider| {
        provider
            .source
            .as_ref()
            .is_some_and(RuleProviderSource::is_remote_or_file)
    };

    loads.missing().await.unwrap();
    assert_eq!(entries(), 1);

    std::fs::write(&file, "payload: [one.example, two.example]\n").unwrap();
    let report = loads.refresh(loadable).await.unwrap();
    assert_eq!(report.updated, ["Local"]);
    assert!(report.unchanged.is_empty());
    assert_eq!(report.failures.len(), 1, "{:?}", report.failures);
    assert_eq!(report.failures[0].0, "Elsewhere");
    assert!(
        report.failures[0]
            .1
            .to_string()
            .starts_with("`path` must be an absolute path"),
        "{:?}",
        report.failures[0]
    );
    assert_eq!(entries(), 2);

    let again = loads.refresh(loadable).await.unwrap();
    assert_eq!(again.unchanged, ["Local"]);
    assert!(again.updated.is_empty());

    std::fs::remove_file(&file).unwrap();
    let gone = loads.refresh(loadable).await.unwrap();
    assert!(gone.updated.is_empty() && gone.unchanged.is_empty());
    assert_eq!(gone.failures.len(), 2, "{:?}", gone.failures);
    assert_eq!(entries(), 2, "the content read last stays in use");

    let error = loads.one("NoContent").await.unwrap_err().to_string();
    assert!(error.contains("names no content"), "{error}");
    let error = loads.one("Nowhere").await.unwrap_err();
    assert_eq!(error, UserError::RuleProviderNotFound("Nowhere".into()));
}

/// A refresh of chosen providers, which is what the timer asks for those
/// whose `interval` passed, by name, leaves the others as they are.
#[tokio::test]
async fn a_refresh_of_chosen_providers_leaves_the_others_as_they_are() {
    let fixture = StoreFixture::new();
    let files = ["hourly", "daily"].map(|name| fixture.root.join(name));
    for file in &files {
        std::fs::write(file, "payload: [one.example]\n").unwrap();
    }
    let profile_id = fixture
        .store
        .create_profile(
            "Chosen providers".into(),
            format!(
                concat!(
                    "mode: direct\n",
                    "rule-providers:\n",
                    "  Hourly: {{type: file, behavior: domain, path: '{}'}}\n",
                    "  Daily: {{type: file, behavior: domain, path: '{}'}}\n",
                    "rules: ['RULE-SET,Hourly,DIRECT','RULE-SET,Daily,DIRECT','MATCH,DIRECT']\n",
                ),
                files[0].display(),
                files[1].display()
            ),
        )
        .unwrap()
        .id;
    let loads = fixture.loads(&profile_id, offline());
    loads.missing().await.unwrap();
    for file in &files {
        std::fs::write(file, "payload: [one.example, two.example]\n").unwrap();
    }

    let report = loads
        .refresh(|provider| provider.name == "Hourly")
        .await
        .unwrap();
    assert_eq!(report.updated, ["Hourly"]);
    assert!(report.unchanged.is_empty() && report.failures.is_empty());
    let held: Vec<_> = fixture
        .store
        .rule_provider_fetch_targets(&profile_id)
        .unwrap()
        .into_iter()
        .map(|provider| (provider.name, provider.entry_count))
        .collect();
    assert_eq!(
        held,
        [("Hourly".into(), Some(2)), ("Daily".into(), Some(1))]
    );
}

/// The contents a refresh replaced leave the cache with it.
#[tokio::test]
async fn a_refresh_leaves_no_content_it_replaced() {
    let fixture = StoreFixture::new();
    let file = fixture.root.join("local.yaml");
    std::fs::write(&file, "payload: [one.example]\n").unwrap();
    let profile_id = fixture
        .store
        .create_profile(
            "Replaced content".into(),
            format!(
                "mode: direct\nrule-providers:\n  Local: {{type: file, behavior: domain, path: '{}'}}\nrules: ['RULE-SET,Local,DIRECT','MATCH,DIRECT']\n",
                file.display()
            ),
        )
        .unwrap()
        .id;
    let loads = fixture.loads(&profile_id, offline());
    let blobs = || {
        let mut blobs = Vec::new();
        let cache = fixture.root.join("configuration/provider-cache");
        for descriptor in std::fs::read_dir(cache).unwrap() {
            for blob in std::fs::read_dir(descriptor.unwrap().path()).unwrap() {
                blobs.push(blob.unwrap().path());
            }
        }
        blobs
    };

    loads.missing().await.unwrap();
    let first = blobs();
    assert_eq!(first.len(), 1);

    std::fs::write(&file, "payload: [two.example]\n").unwrap();
    assert_eq!(loads.refresh(|_| true).await.unwrap().updated, ["Local"]);
    let second = blobs();
    assert_eq!(second.len(), 1);
    assert_ne!(first, second);
}

mod startup;
