//! End to end on Linux: sign a feed with a fresh (test-only) minisign key,
//! serve the release list, the feed and a fake package from memory, and run
//! check → download → the helper's re-verification. With no publisher pinned
//! Authenticode is not required (the trust rule in `authenticode.rs`); with
//! one pinned it is, and off Windows nothing passes it (scripts/win-tests/
//! pkg.ps1 checks real signatures on Windows).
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

const API: &str = "https://example.test/releases";
const BASE: &str = "https://example.test/download";

fn feed_url(v: &str) -> String {
    format!("{BASE}/v{v}/releases.win.json")
}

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

    /// Publishes version `v` (package + feed signed with `comment`) and
    /// makes it the newest in the release list.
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
        self.files.insert(feed_url(v), feed.into_bytes());
        self.files
            .insert(format!("{}.minisig", feed_url(v)), sig.into_bytes());
        self.files.insert(format!("{BASE}/v{v}/{name}"), bytes);
        self.list(&[v]);
    }

    /// Sets the release list to these tags (newest first), plus a draft.
    fn list(&mut self, versions: &[&str]) {
        let mut items = vec![r#"{"tag_name":"v9.9.9","draft":true,"prerelease":false}"#.to_owned()];
        items.extend(
            versions
                .iter()
                .map(|v| format!(r#"{{"tag_name":"v{v}","draft":false,"prerelease":true}}"#)),
        );
        self.files
            .insert(API.into(), format!("[{}]", items.join(",")).into_bytes());
    }

    /// An updater for version 1.0.0 with no publisher pinned (today's
    /// release builds).
    fn updater(&self, keys: Vec<minisign_verify::PublicKey>) -> Updater {
        self.updater_with(keys, PublisherPolicy::pinned(vec![], vec![]), "1.0.0")
    }

    fn updater_with(
        &self,
        keys: Vec<minisign_verify::PublicKey>,
        policy: PublisherPolicy,
        current: &str,
    ) -> Updater {
        let cfg = Config {
            releases_api_url: API.into(),
            release_download_base: BASE.into(),
            channel: "win".into(),
            package_id: "Detent".into(),
            current_version: semver::Version::parse(current).unwrap(),
            dir: self.dir.join("updates"),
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
    assert!(matches!(w.updater(vec![]).check(), Ok(Check::Manual(_))));
}

#[test]
fn tampered_feed_is_refused() {
    let mut w = World::new("tamper");
    w.publish("1.1.0", &feed::trusted_comment("win", 100));
    let f = w.files.get_mut(&feed_url("1.1.0")).unwrap();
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

/// What docs/RELEASING.md's key ceremony produces: a `release.pub` with the
/// public key line pasted under the comments. That alone makes a build
/// self-updating; without it the same build only points at the release page.
#[test]
fn adding_the_public_key_line_turns_on_self_update() {
    let mut w = World::new("keyfile");
    w.publish("1.1.0", &feed::trusted_comment("win", 100));
    let template = include_str!("../keys/release.pub");

    let none = trust::parse_keys(template).unwrap();
    let u = w.updater(none);
    assert!(!u.can_install());
    let Check::Manual(latest) = u.check().unwrap() else {
        panic!("no key: expected the release page")
    };
    assert_eq!(latest.version.to_string(), "1.1.0");
    assert_eq!(
        latest.page_url(),
        "https://github.com/ToTt0G/detent/releases/tag/v1.1.0"
    );

    let with_key = format!(
        "{template}untrusted comment: minisign public key: TEST\n{}\n",
        w.keypair.pk.to_base64()
    );
    let keys = trust::parse_keys(&with_key).unwrap();
    assert_eq!(keys.len(), 1);
    let u = w.updater(keys.clone());
    assert!(u.can_install());
    let Check::Available(offer) = u.check().unwrap() else {
        panic!("key: expected an installable update")
    };
    // No publisher pinned: signed feed + signed hash are enough, in the app...
    let ready = u.download(&offer, &mut |_, _| {}).unwrap();
    // ...and in the helper's re-check.
    let r = apply::verify_bundle_with_keys(
        &ready.package,
        &ready.feed,
        &ready.signature,
        &semver::Version::new(1, 0, 0),
        &PublisherPolicy::pinned(vec![], vec![]),
        &w.dir.join("pe"),
        &keys,
        0,
    );
    assert_eq!(r.unwrap().0.version.to_string(), "1.1.0");
}

#[test]
fn the_helper_refuses_without_a_key() {
    let mut w = World::new("helper-nokey");
    w.publish("1.1.0", &feed::trusted_comment("win", 100));
    let u = w.updater(vec![w.verify_key()]);
    let Check::Available(offer) = u.check().unwrap() else {
        panic!()
    };
    let ready = u.download(&offer, &mut |_, _| {}).unwrap();
    let r = apply::verify_bundle_with_keys(
        &ready.package,
        &ready.feed,
        &ready.signature,
        &semver::Version::new(1, 0, 0),
        &PublisherPolicy::pinned(vec![], vec![]),
        &w.dir.join("pe"),
        &[],
        0,
    );
    assert!(matches!(r, Err(UpdateError::NoFeedKey)), "{r:?}");
}

#[test]
fn a_pinned_publisher_makes_authenticode_mandatory() {
    let mut w = World::new("pinned");
    w.publish("1.1.0", &feed::trusted_comment("win", 100));
    let pin = PublisherPolicy::pinned(
        vec![trust::PublisherIdentity {
            subject_cn: "Jane Doe",
            subject_o: None,
            issuer_cn_prefix: "Microsoft ID Verified CS",
        }],
        vec![],
    );
    let u = w.updater_with(vec![w.verify_key()], pin, "1.0.0");
    let Check::Available(offer) = u.check().unwrap() else {
        panic!()
    };
    // The fake package's executables are unsigned.
    assert!(matches!(
        u.download(&offer, &mut |_, _| {}),
        Err(UpdateError::Publisher { .. })
    ));
}

#[test]
fn the_signed_feed_decides_not_the_list() {
    let mut w = World::new("hint");
    w.publish("1.1.0", &feed::trusted_comment("win", 100));
    // The list names 1.2.0, but there is no feed for it: no update.
    w.list(&["1.2.0", "1.1.0"]);
    assert!(matches!(
        w.updater(vec![w.verify_key()]).check(),
        Err(UpdateError::Network(_))
    ));
    // The list names 1.1.0, whose signed feed only has 1.0.0: up to date.
    let mut w = World::new("hint2");
    w.publish("1.0.0", &feed::trusted_comment("win", 100));
    let old = w.files[&feed_url("1.0.0")].clone();
    let old_sig = w.files[&format!("{}.minisig", feed_url("1.0.0"))].clone();
    w.files.insert(feed_url("1.1.0"), old);
    w.files
        .insert(format!("{}.minisig", feed_url("1.1.0")), old_sig);
    w.list(&["1.1.0"]);
    assert_eq!(
        w.updater(vec![w.verify_key()]).check().unwrap(),
        Check::UpToDate
    );
    // A garbled list is an error, never an update.
    w.files.insert(API.into(), b"<html>".to_vec());
    assert!(matches!(
        w.updater(vec![w.verify_key()]).check(),
        Err(UpdateError::BadReleaseList(_))
    ));
}

#[test]
fn a_ci_build_is_offered_the_next_release() {
    let mut w = World::new("ci");
    w.publish("1.0.0", &feed::trusted_comment("win", 100));
    let u = w.updater_with(
        vec![w.verify_key()],
        PublisherPolicy::pinned(vec![], vec![]),
        "1.0.0-ci.57",
    );
    assert_eq!(u.check().unwrap(), Check::UpToDate);
    w.publish("1.0.1", &feed::trusted_comment("win", 200));
    let u = w.updater_with(
        vec![w.verify_key()],
        PublisherPolicy::pinned(vec![], vec![]),
        "1.0.0-ci.57",
    );
    assert!(matches!(u.check().unwrap(), Check::Available(_)));
}

#[test]
fn a_check_works_when_none_is_due() {
    let mut w = World::new("manual");
    w.publish("1.1.0", &feed::trusted_comment("win", 100));
    let u = w.updater(vec![w.verify_key()]);
    assert!(u.check().is_ok());
    assert!(!u.due(true), "the daily schedule now waits a day");
    assert!(!u.due(false));
    assert!(matches!(u.check().unwrap(), Check::Available(_)));
}

#[test]
fn velopack_hooks() {
    use std::ffi::OsStr;
    assert!(is_velopack_hook(Some(OsStr::new("--veloapp-install"))));
    assert!(is_velopack_hook(Some(OsStr::new("--VELOAPP-UNINSTALL"))));
    assert!(!is_velopack_hook(Some(OsStr::new("--fake"))));
    assert!(!is_velopack_hook(None));
}
