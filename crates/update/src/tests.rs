//! End to end on Linux: sign a feed with a fresh minisign key, serve it and
//! a fake package from memory, and run check → download (Authenticode is
//! skipped: it needs Windows; scripts/win-tests/pkg.ps1 covers it there).
#![allow(clippy::unwrap_used, reason = "tests")]

use std::{collections::HashMap, path::PathBuf, sync::Mutex};

use crate::*;

struct MapFetch(Mutex<HashMap<String, Vec<u8>>>);

impl fetch::Fetch for MapFetch {
    fn get_bytes(&self, url: &str, limit: u64) -> Result<Vec<u8>, UpdateError> {
        let b = self
            .0
            .lock()
            .unwrap()
            .get(url)
            .cloned()
            .ok_or_else(|| UpdateError::Network(format!("404 {url}")))?;
        if b.len() as u64 > limit {
            return Err(UpdateError::TooLarge {
                what: "response",
                limit,
            });
        }
        Ok(b)
    }
    fn get_to(
        &self,
        url: &str,
        limit: u64,
        sink: &mut dyn FnMut(&[u8]) -> Result<(), UpdateError>,
    ) -> Result<u64, UpdateError> {
        let b = self.get_bytes(url, limit)?;
        for c in b.chunks(1000) {
            sink(c)?;
        }
        Ok(b.len() as u64)
    }
}

struct World {
    dir: PathBuf,
    keypair: minisign::KeyPair,
    files: HashMap<String, Vec<u8>>,
}

const FEED: &str = "https://example.test/latest/releases.win.json";
const BASE: &str = "https://example.test/download";

impl World {
    fn new(name: &str) -> World {
        let dir =
            std::env::temp_dir().join(format!("detent-update-e2e-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let keypair =
            minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519)
                .unwrap();
        World {
            dir,
            keypair,
            files: HashMap::new(),
        }
    }

    fn verify_key(&self) -> minisign_verify::PublicKey {
        minisign_verify::PublicKey::from_base64(&self.keypair.pk.to_base64()).unwrap()
    }

    /// Publishes version `v` (package + feed signed with `comment`).
    fn publish(&mut self, v: &str, comment: &str) {
        let pkg_path = self.dir.join("src.nupkg");
        package::tests::make_pkg(&pkg_path);
        let bytes = std::fs::read(&pkg_path).unwrap();
        let (sha, size) = package::sha256_file(&pkg_path).unwrap();
        let name = format!("Detent-{v}-full.nupkg");
        let feed = format!(
            r#"{{"Assets":[{{"PackageId":"Detent","Version":"{v}","Type":"Full","FileName":"{name}","SHA1":"","SHA256":"{sha}","Size":{size},"NotesMarkdown":"n"}}]}}"#
        );
        let sig = minisign::sign(
            Some(&self.keypair.pk),
            &self.keypair.sk,
            feed.as_bytes(),
            Some(comment),
            None,
        )
        .unwrap()
        .to_string();
        self.files.insert(FEED.into(), feed.into_bytes());
        self.files
            .insert(format!("{FEED}.minisig"), sig.into_bytes());
        self.files.insert(format!("{BASE}/v{v}/{name}"), bytes);
    }

    fn updater(&self, keys: Vec<minisign_verify::PublicKey>) -> Updater {
        let cfg = Config {
            feed_url: FEED.into(),
            release_download_base: BASE.into(),
            channel: "win".into(),
            package_id: "Detent".into(),
            current_version: semver::Version::new(1, 0, 0),
            dir: self.dir.join("updates"),
        };
        let policy = PublisherPolicy {
            skip: true,
            ..PublisherPolicy::release()
        };
        Updater::with_parts(
            cfg,
            Box::new(MapFetch(Mutex::new(self.files.clone()))),
            keys,
            policy,
        )
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn check_download_and_stage() {
    let mut w = World::new("ok");
    w.publish("1.1.0", &feed::trusted_comment("win", 100));
    let u = w.updater(vec![w.verify_key()]);
    assert!(u.due(true));
    let Check::Available(offer) = u.check().unwrap() else {
        panic!("no update")
    };
    assert!(!u.due(true), "a check was just recorded");
    assert_eq!(offer.version().to_string(), "1.1.0");
    let mut last = 0;
    let ready = u.download(&offer, &mut |d, _| last = d).unwrap();
    assert_eq!(last, ready.release.size);
    assert!(ready.package.is_file() && ready.feed.is_file() && ready.signature.is_file());

    // What the elevated helper does with the copies (minus Windows).
    let req = ApplyRequest {
        package: ready.package.clone(),
        feed: ready.feed.clone(),
        signature: ready.signature.clone(),
        wait_pid: 1,
        restart: false,
    };
    let staging = w.dir.join("staging");
    let keys = vec![w.verify_key()];
    std::fs::copy(&req.package, staging.with_extension("pkg")).unwrap();
    let r = apply::verify_bundle_with_keys(
        &req.package,
        &req.feed,
        &req.signature,
        &semver::Version::new(1, 0, 0),
        &u.policy,
        &staging.join("pe"),
        &keys,
        0,
    )
    .unwrap()
    .0;
    assert_eq!(r.version.to_string(), "1.1.0");
    // A newer timestamp watermark refuses the older feed.
    assert!(matches!(
        apply::verify_bundle_with_keys(
            &req.package,
            &req.feed,
            &req.signature,
            &semver::Version::new(1, 0, 0),
            &u.policy,
            &staging.join("pe-old"),
            &keys,
            101,
        ),
        Err(UpdateError::StaleFeed {
            seen: 101,
            got: 100
        })
    ));
}

#[test]
fn up_to_date() {
    let mut w = World::new("same");
    w.publish("1.0.0", &feed::trusted_comment("win", 100));
    assert_eq!(
        w.updater(vec![w.verify_key()]).check().unwrap(),
        Check::UpToDate
    );
}

#[test]
fn wrong_key_is_refused() {
    let mut w = World::new("key");
    w.publish("1.1.0", &feed::trusted_comment("win", 100));
    let other = World::new("other");
    assert!(matches!(
        w.updater(vec![other.verify_key()]).check(),
        Err(UpdateError::BadSignature(_))
    ));
    assert!(matches!(
        w.updater(vec![]).check(),
        Err(UpdateError::NoFeedKey)
    ));
}

#[test]
fn tampered_feed_is_refused() {
    let mut w = World::new("tamper");
    w.publish("1.1.0", &feed::trusted_comment("win", 100));
    let f = w.files.get_mut(FEED).unwrap();
    let pos = f.iter().position(|&b| b == b'n').unwrap();
    f[pos] = b'm';
    assert!(matches!(
        w.updater(vec![w.verify_key()]).check(),
        Err(UpdateError::BadSignature(_))
    ));
}

#[test]
fn wrong_channel_and_rollback_are_refused() {
    let mut w = World::new("chan");
    w.publish("1.1.0", &feed::trusted_comment("beta", 100));
    assert!(matches!(
        w.updater(vec![w.verify_key()]).check(),
        Err(UpdateError::BadTrustedComment(_))
    ));
    w.publish("1.1.0", "timestamp:100");
    assert!(matches!(
        w.updater(vec![w.verify_key()]).check(),
        Err(UpdateError::BadTrustedComment(_))
    ));

    w.publish("1.2.0", &feed::trusted_comment("win", 200));
    assert!(w.updater(vec![w.verify_key()]).check().is_ok());
    w.publish("1.1.0", &feed::trusted_comment("win", 150)); // older, validly signed
    assert!(matches!(
        w.updater(vec![w.verify_key()]).check(),
        Err(UpdateError::StaleFeed {
            seen: 200,
            got: 150
        })
    ));
}

#[test]
fn swapped_package_is_refused() {
    let mut w = World::new("swap");
    w.publish("1.1.0", &feed::trusted_comment("win", 100));
    let u0 = w.updater(vec![w.verify_key()]);
    let Check::Available(offer) = u0.check().unwrap() else {
        panic!()
    };
    let url = format!("{BASE}/v1.1.0/Detent-1.1.0-full.nupkg");
    let mut evil = w.files[&url].clone();
    let last = evil.len() - 1;
    evil[last] ^= 1;
    w.files.insert(url, evil);
    let u = w.updater(vec![w.verify_key()]);
    assert!(matches!(
        u.download(&offer, &mut |_, _| {}),
        Err(UpdateError::PackageMismatch(_))
    ));
}

#[test]
fn velopack_hooks() {
    use std::ffi::OsStr;
    assert!(is_velopack_hook(Some(OsStr::new("--veloapp-install"))));
    assert!(is_velopack_hook(Some(OsStr::new("--VELOAPP-UNINSTALL"))));
    assert!(!is_velopack_hook(Some(OsStr::new("--fake"))));
    assert!(!is_velopack_hook(None));
}
