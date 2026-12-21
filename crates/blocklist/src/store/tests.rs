use std::{
    collections::HashMap,
    io::Write,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use super::*;
use crate::{
    feed::tests::{Signer, list},
    pe::tests::TempDir,
};

const POLICY: &str = r#"<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy"><VersionEx>10.0.9.0</VersionEx>
<FileRules><Deny ID="ID_DENY_X" Hash="0102030405060708090A0B0C0D0E0F1011121314"/></FileRules></SiPolicy>"#;

#[derive(Default)]
struct Server {
    files: Mutex<HashMap<String, Vec<u8>>>,
    calls: AtomicUsize,
}

impl Server {
    fn put(&self, url: &str, bytes: Vec<u8>) {
        self.files.lock().unwrap().insert(url.to_owned(), bytes);
    }

    fn publish(&self, s: &Signer, serial: u64, expires: &str) {
        let b = list(serial, expires);
        self.put(&format!("{DETENT_URL}.minisig"), s.sign(&b));
        self.put(DETENT_URL, b);
    }
}

impl Fetch for Server {
    fn get(&self, url: &str, limit: u64) -> Result<Vec<u8>, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let b = self
            .files
            .lock()
            .unwrap()
            .get(url)
            .cloned()
            .ok_or("offline")?;
        if b.len() as u64 > limit {
            return Err("too large".into());
        }
        Ok(b)
    }
}

fn zip_with(name: &str, body: &[u8]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    w.start_file(name, zip::write::SimpleFileOptions::default())
        .unwrap();
    w.write_all(body).unwrap();
    w.finish().unwrap().into_inner()
}

fn at(date: &str) -> SystemTime {
    let (y, m, d) = DriverDate::parse(date).unwrap().ymd();
    // Days from civil (Howard Hinnant), enough for test dates.
    let (y, m) = (i64::from(y) - i64::from(m <= 2), i64::from(m));
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    UNIX_EPOCH + Duration::from_secs(u64::try_from(days).unwrap() * 86_400 + 3600)
}

fn open(
    dir: &TempDir,
    keys: Vec<PublicKey>,
    server: Option<Arc<Server>>,
    now: SystemTime,
) -> (Store, Arc<Mutex<Vec<String>>>) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let sink = log.clone();
    let fetch = server.map(|s| s as Arc<dyn Fetch>);
    let store = Store::open(
        dir.0.clone(),
        keys,
        fetch,
        Box::new(move |l| sink.lock().unwrap().push(l)),
        now,
    );
    (store, log)
}

#[test]
fn fetches_caches_and_reloads_both_lists() {
    let dir = TempDir::new("store-cache");
    let s = Signer::new();
    let server = Arc::new(Server::default());
    server.publish(&s, 2, "9999-12-31");
    server.put(
        MICROSOFT_URL,
        zip_with(
            "VulnerableDriverBlockList/DriverPolicy_Enforced.xml",
            POLICY.as_bytes(),
        ),
    );
    // The real clock: freshness is measured from the cached files' times.
    let now = SystemTime::now();
    let (store, _) = open(&dir, vec![s.public()], Some(server.clone()), now);
    let snap = store.current(now);
    assert_eq!(snap.detent_serial, Some(2));
    assert_eq!(snap.detent.entries.len(), 2);
    assert_eq!(snap.microsoft.as_ref().unwrap().version, "10.0.9.0");

    // Offline, from the cache alone.
    let (again, _) = open(&dir, vec![s.public()], None, now);
    let snap = again.current(now);
    assert_eq!(
        (snap.detent_serial, snap.microsoft.is_some()),
        (Some(2), true)
    );
    // A cache the compiled-in key doesn't verify is not used.
    let (other, log) = open(&dir, vec![Signer::new().public()], None, now);
    assert_eq!(other.current(now).detent_serial, None);
    assert!(log.lock().unwrap()[0].contains("ignored"));
    // Fresh copies are not fetched again until they are stale.
    let calls = server.calls.load(Ordering::SeqCst);
    let (fresh, _) = open(&dir, vec![s.public()], Some(server.clone()), now);
    fresh.current(now + Duration::from_secs(60));
    assert_eq!(server.calls.load(Ordering::SeqCst), calls);
}

#[test]
fn without_a_key_detents_list_is_off() {
    let dir = TempDir::new("store-nokey");
    let s = Signer::new();
    let server = Arc::new(Server::default());
    server.publish(&s, 2, "2027-06-30");
    let now = at("2027-01-01");
    let (store, _) = open(&dir, Vec::new(), Some(server.clone()), now);
    let snap = store.current(now);
    assert_eq!((snap.detent_serial, snap.detent.entries.len()), (None, 0));
    assert!(!server.files.lock().unwrap().is_empty());
    assert!(!dir.0.join(DETENT_FILE).exists());
}

#[test]
fn rollback_bad_signature_and_expiry_keep_the_list_in_use() {
    let dir = TempDir::new("store-rollback");
    let s = Signer::new();
    let server = Arc::new(Server::default());
    server.publish(&s, 5, "2027-06-30");
    let mut now = at("2027-01-01");
    let (store, log) = open(&dir, vec![s.public()], Some(server.clone()), now);
    assert_eq!(store.current(now).detent_serial, Some(5));

    server.publish(&s, 4, "2027-06-30");
    now += DETENT_TTL;
    assert_eq!(store.current(now).detent_serial, Some(5));
    assert!(log.lock().unwrap().iter().any(|l| l.contains("older")));

    server.publish(&Signer::new(), 9, "2027-06-30");
    now += RETRY;
    assert_eq!(store.current(now).detent_serial, Some(5));
    assert!(log.lock().unwrap().iter().any(|l| l.contains("signature")));

    server.publish(&s, 6, "2026-12-31");
    now += RETRY;
    assert_eq!(store.current(now).detent_serial, Some(5));
    assert!(
        log.lock()
            .unwrap()
            .iter()
            .any(|l| l.contains("expired on 2026-12-31"))
    );

    // Past its own expiry the list in use still applies, flagged.
    let late = at("2027-07-01");
    let snap = store.current(late);
    assert_eq!(
        (
            snap.detent_serial,
            snap.detent_expired,
            snap.detent.entries.len()
        ),
        (Some(5), true, 2)
    );
}

#[test]
fn failures_wait_before_retrying() {
    let dir = TempDir::new("store-retry");
    let server = Arc::new(Server::default());
    let now = at("2027-01-01");
    let (store, log) = open(
        &dir,
        vec![Signer::new().public()],
        Some(server.clone()),
        now,
    );
    let snap = store.current(now);
    assert!(snap.microsoft.is_none() && snap.detent.entries.is_empty());
    let calls = server.calls.load(Ordering::SeqCst);
    assert_eq!(calls, 2); // Detent's list (its signature is never asked for), Microsoft's
    store.current(now + RETRY - Duration::from_secs(1));
    assert_eq!(server.calls.load(Ordering::SeqCst), calls);
    store.current(now + RETRY);
    assert_eq!(server.calls.load(Ordering::SeqCst), calls + 2);
    assert!(
        log.lock()
            .unwrap()
            .iter()
            .all(|l| l.contains("not updated"))
    );
}

#[test]
fn microsoft_downloads_are_checked() {
    assert!(microsoft_xml_from_zip(b"not a zip").is_err());
    assert!(microsoft_xml_from_zip(&zip_with("other.xml", b"x")).is_err());
    assert!(
        microsoft_xml_from_zip(&zip_with("DriverPolicy_Enforced_LegacyFormat.xml", b"x")).is_err()
    );
    assert_eq!(
        microsoft_xml_from_zip(&zip_with("DriverPolicy_Enforced.xml", b"x")).unwrap(),
        b"x"
    );

    let dir = TempDir::new("store-ms");
    let server = Arc::new(Server::default());
    server.put(
        MICROSOFT_URL,
        zip_with("DriverPolicy_Enforced.xml", b"<SiPolicy/>"),
    );
    let now = at("2027-01-01");
    let (store, _) = open(&dir, Vec::new(), Some(server), now);
    assert!(store.current(now).microsoft.is_none());
    assert!(!dir.0.join(MICROSOFT_FILE).exists());
}

#[test]
fn fixed_lists_never_change() {
    let store = Store::fixed(
        Blocklist::default(),
        Some(MsPolicy::parse(POLICY.as_bytes()).unwrap()),
    );
    let snap = store.current(SystemTime::now());
    assert!(snap.microsoft.is_some() && snap.detent.entries.is_empty());
}
