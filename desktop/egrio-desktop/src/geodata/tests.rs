use super::*;

/// A directory of its own, removed afterwards.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("egrio-geodata-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn put_varint(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn put_bytes(number: u64, bytes: &[u8], out: &mut Vec<u8>) {
    put_varint(number << 3 | 2, out);
    put_varint(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

/// A `geoip.dat` with one code and one network.
fn geoip_file(code: &str, network: [u8; 4], prefix: u64) -> Vec<u8> {
    let mut cidr = Vec::new();
    put_bytes(1, &network, &mut cidr);
    put_varint(2 << 3, &mut cidr);
    put_varint(prefix, &mut cidr);
    let mut entry = Vec::new();
    put_bytes(1, code.as_bytes(), &mut entry);
    put_bytes(2, &cidr, &mut entry);
    let mut file = Vec::new();
    put_bytes(1, &entry, &mut file);
    file
}

/// A `geosite.dat` with one code and one domain with its subdomains.
fn geosite_file(code: &str, domain: &str) -> Vec<u8> {
    let mut site = Vec::new();
    put_varint(1 << 3, &mut site);
    put_varint(2, &mut site);
    put_bytes(2, domain.as_bytes(), &mut site);
    let mut entry = Vec::new();
    put_bytes(1, code.as_bytes(), &mut entry);
    put_bytes(2, &site, &mut entry);
    let mut file = Vec::new();
    put_bytes(1, &entry, &mut file);
    file
}

fn codes(geoip: &[&str], geosite: &[&str]) -> GeoDataCodes {
    GeoDataCodes {
        geoip: geoip.iter().map(|code| code.to_string()).collect(),
        geosite: geosite.iter().map(|code| code.to_string()).collect(),
    }
}

#[test]
fn a_stored_file_reports_its_size_and_is_rewritten_only_when_it_changes() {
    let directory = TempDir::new();
    assert!(status_in(directory.path()).geoip.is_none());

    let file = geoip_file("CN", [1, 0, 1, 0], 24);
    GeoDataFile::GeoIp.validate(&file).unwrap();
    assert!(store(directory.path(), GeoDataFile::GeoIp, &file).unwrap());
    assert!(!store(directory.path(), GeoDataFile::GeoIp, &file).unwrap());
    let status = status_in(directory.path());
    assert_eq!(status.geoip.unwrap().size_bytes, file.len() as u64);
    assert!(status.geosite.is_none());
    assert!(
        !directory.path().join("geoip.dat.download").exists(),
        "the partial download was renamed into place"
    );

    let newer = geoip_file("CN", [1, 0, 2, 0], 24);
    assert!(store(directory.path(), GeoDataFile::GeoIp, &newer).unwrap());
    assert_eq!(
        std::fs::read(directory.path().join("geoip.dat")).unwrap(),
        newer
    );
}

#[test]
fn a_download_that_does_not_decode_is_refused() {
    assert!(GeoDataFile::GeoIp
        .validate(b"<html>not found</html>")
        .is_err());
    assert!(GeoDataFile::GeoSite.validate(&[]).is_err());
    assert!(GeoDataFile::GeoSite
        .validate(&geosite_file("CN", "baidu.com"))
        .is_ok());
}

#[test]
fn only_the_named_codes_of_the_files_on_disk_reach_the_profile() {
    let directory = TempDir::new();
    let wanted = codes(&["CN"], &["cn"]);
    assert_eq!(
        content_in(directory.path(), &wanted),
        GeoDataContent::default(),
        "missing files leave the rules waiting"
    );

    store(
        directory.path(),
        GeoDataFile::GeoIp,
        &geoip_file("CN", [1, 0, 1, 0], 24),
    )
    .unwrap();
    std::fs::write(directory.path().join("geosite.dat"), b"corrupt").unwrap();
    let content = content_in(directory.path(), &wanted);
    assert_eq!(
        content.geoip.unwrap()[0].cidrs.iter().collect::<Vec<_>>(),
        ["1.0.1.0/24"]
    );
    assert_eq!(
        content.geosite, None,
        "an unreadable file counts as missing"
    );

    store(
        directory.path(),
        GeoDataFile::GeoSite,
        &geosite_file("CN", "baidu.com"),
    )
    .unwrap();
    let content = content_in(directory.path(), &codes(&[], &["cn"]));
    assert_eq!(content.geoip, None, "a kind no rule names is not read");
    assert_eq!(
        content.geosite.unwrap()[0].names.iter().collect::<Vec<_>>(),
        ["+.baidu.com"]
    );
}

#[test]
fn a_file_is_missing_when_the_rules_read_it_and_the_directory_lacks_it() {
    let directory = TempDir::new();
    let both = GeoDataUse::of(&codes(&["CN"], &["cn"]));
    assert_eq!(both.missing_in(directory.path()), GeoDataFile::ALL);

    store(
        directory.path(),
        GeoDataFile::GeoIp,
        &geoip_file("CN", [1, 0, 1, 0], 24),
    )
    .unwrap();
    assert_eq!(both.missing_in(directory.path()), [GeoDataFile::GeoSite]);
    assert!(GeoDataUse::of(&codes(&["CN"], &[]))
        .missing_in(directory.path())
        .is_empty());
    assert!(
        GeoDataUse::default()
            .missing_in(directory.path())
            .is_empty(),
        "no rule reads either file"
    );
}

/// A download that failed is tried again after its wait, and at once when
/// the Core has another policy: another node may reach the source.
#[test]
fn a_failed_download_waits_only_while_the_core_keeps_its_policy() {
    let core = egrio_runtime::RuntimeCoreGeneration::new(1);
    let at = Instant::now();
    let failed = Failed {
        policy: Some((core, 4)),
        at,
    };
    assert!(failed.holds((core, 4), at + RETRY - Duration::from_secs(1)));
    assert!(!failed.holds((core, 4), at + RETRY), "the wait is over");
    assert!(!failed.holds((core, 5), at), "another policy");
    assert!(
        !failed.holds((egrio_runtime::RuntimeCoreGeneration::new(2), 4), at),
        "another Core"
    );
}

#[test]
fn a_download_fails_with_what_did_not_arrive_and_what_the_profile_did_not_take() {
    let partial = || Downloaded {
        changed: vec![GeoDataFile::GeoIp],
        failures: vec![("geosite.dat".into(), UserError::HttpStatus(404))],
    };
    assert_eq!(
        partial().outcome(Ok(())).unwrap_err().to_string(),
        "geosite.dat: HTTP 404"
    );
    assert_eq!(
        partial().outcome(Err(UserError::CoreStopping)).unwrap_err(),
        UserError::ItemFailures(vec![
            ("geosite.dat".into(), UserError::HttpStatus(404)),
            ("GEODATA".into(), UserError::CoreStopping)
        ])
    );
    let complete = || Downloaded {
        changed: vec![GeoDataFile::GeoIp],
        failures: Vec::new(),
    };
    assert_eq!(complete().outcome(Ok(())), Ok(()));
    assert_eq!(
        complete().outcome(Err(UserError::CoreStopping)),
        Err(UserError::CoreStopping)
    );
}

#[tokio::test]
async fn a_file_comes_from_the_first_source_that_has_it() {
    use crate::remote_fetch::testing::{response, serve};
    let directory = TempDir::new();
    let file = geoip_file("CN", [1, 0, 1, 0], 24);
    let (downloader, origin, _) = serve(vec![
        response("503 Service Unavailable", b""),
        response("200 OK", b"<html>not found</html>"),
        response("200 OK", &file),
        response("200 OK", &file),
        response("404 Not Found", b""),
        response("404 Not Found", b""),
        response("503 Service Unavailable", b""),
        response("404 Not Found", b""),
    ])
    .await;
    let sources = ["down", "wrong", "right"].map(|name| format!("{origin}/{name}/geoip.dat"));

    let changed = fetch(&downloader, directory.path(), GeoDataFile::GeoIp, &sources).await;
    assert_eq!(changed, Ok(true));
    assert_eq!(
        std::fs::read(directory.path().join("geoip.dat")).unwrap(),
        file
    );

    let again = fetch(
        &downloader,
        directory.path(),
        GeoDataFile::GeoIp,
        &sources[2..],
    )
    .await;
    assert_eq!(again, Ok(false), "the same bytes are not written again");

    let absent = &sources[..2];
    let error = fetch(&downloader, directory.path(), GeoDataFile::GeoIp, absent)
        .await
        .unwrap_err();
    assert_eq!(
        error,
        UserError::HttpStatus(404),
        "what every source says is said once"
    );
    let error = fetch(&downloader, directory.path(), GeoDataFile::GeoIp, absent)
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        format!("{origin}/down/geoip.dat: HTTP 503; {origin}/wrong/geoip.dat: HTTP 404")
    );
}

#[test]
fn files_one_cause_kept_away_are_named_with_it_once() {
    let down = UserError::CoreStopping;
    assert_eq!(
        failures(vec![
            (GeoDataFile::GeoIp, down.clone()),
            (GeoDataFile::GeoSite, down.clone()),
        ]),
        [("geoip.dat, geosite.dat".into(), UserError::CoreStopping)]
    );
    assert_eq!(
        failures(vec![
            (GeoDataFile::GeoIp, down),
            (GeoDataFile::GeoSite, UserError::HttpStatus(404)),
        ]),
        [
            ("geoip.dat".into(), UserError::CoreStopping),
            ("geosite.dat".into(), UserError::HttpStatus(404))
        ]
    );
}

#[test]
fn sources_name_the_mirror_before_the_release() {
    let [mirror, release] = GeoDataFile::GeoSite.sources();
    assert_eq!(
        mirror,
        "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat"
    );
    assert!(release.starts_with("https://github.com/Loyalsoldier/v2ray-rules-dat/releases/"));
}
