//! End to end on Linux: serve the release list, GitHub's view of each
//! release (with digests), the feed (signed with a fresh, test-only minisign
//! key) and a fake package from memory, and run check → download → the
//! helper's verification and its staged re-check, under both anchors of
//! the rule in `policy.rs`. With no publisher pinned Authenticode is not
//! required; with one pinned it is, and off Windows nothing passes it
//! (scripts/win-tests/pkg.ps1 checks real signatures on Windows).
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
    /// GitHub's API view of each published version.
    api: HashMap<String, String>,
}

const API: &str = "https://example.test/releases";
/// The real download base: GitHub trust checks that every file comes from
/// this repository's release downloads (nothing here touches the network).
const BASE: &str = RELEASE_DOWNLOAD_BASE;

fn v(s: &str) -> semver::Version {
    semver::Version::parse(s).unwrap()
}

/// GitHub's API JSON for release `v` with these files (digests included).
fn api_json(v: &str, draft: bool, files: &[(&str, &[u8])]) -> String {
    let assets: Vec<String> = files
        .iter()
        .map(|(name, bytes)| {
            format!(
                r#"{{"name":"{name}","size":{},"digest":"sha256:{}","browser_download_url":"{BASE}/v{v}/{name}"}}"#,
                bytes.len(),
                github::sha256_hex(bytes)
            )
        })
        .collect();
    format!(
        r#"{{"tag_name":"v{v}","draft":{draft},"prerelease":true,"assets":[{}]}}"#,
        assets.join(",")
    )
}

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
            api: HashMap::new(),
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
        self.set_api(
            v,
            api_json(
                v,
                false,
                &[("releases.win.json", feed.as_bytes()), (&name, &bytes)],
            ),
        );
        self.files.insert(feed_url(v), feed.into_bytes());
        self.files
            .insert(format!("{}.minisig", feed_url(v)), sig.into_bytes());
        self.files.insert(format!("{BASE}/v{v}/{name}"), bytes);
        self.list(&[v]);
    }

    /// Sets GitHub's view of release `v` (the release-by-tag answer; the
    /// list picks it up on the next [`World::list`]).
    fn set_api(&mut self, v: &str, json: String) {
        self.files.insert(
            github::release_api_url(&self::v(v)),
            json.clone().into_bytes(),
        );
        self.api.insert(v.to_owned(), json);
    }

    /// Sets the release list to these tags (newest first), plus a draft.
    fn list(&mut self, versions: &[&str]) {
        let mut items = vec![r#"{"tag_name":"v9.9.9","draft":true,"prerelease":false}"#.to_owned()];
        items.extend(versions.iter().map(|v| {
            self.api.get(*v).cloned().unwrap_or_else(|| {
                format!(r#"{{"tag_name":"v{v}","draft":false,"prerelease":true,"assets":[]}}"#)
            })
        }));
        self.files
            .insert(API.into(), format!("[{}]", items.join(",")).into_bytes());
    }

    fn fetch(&self) -> MapFetch {
        MapFetch(Mutex::new(self.files.clone()))
    }

    /// An updater for version 1.0.0 with no publisher pinned (today's
    /// release builds).
    fn updater(&self, keys: Vec<minisign_verify::PublicKey>) -> Updater {
        self.updater_with(keys, no_pin(), "1.0.0")
    }

    fn updater_with(
        &self,
        keys: Vec<minisign_verify::PublicKey>,
        policy: PublisherPolicy,
        current: &str,
    ) -> Updater {
        self.updater_for(UpdateTrust::feed_key(keys, policy), current, true)
    }

    /// An updater for version 1.0.0 that trusts GitHub's releases (no feed
    /// key: today's release builds), installed in Program Files.
    fn github_updater(&self) -> Updater {
        self.updater_for(UpdateTrust::github(no_pin()), "1.0.0", true)
    }

    fn updater_for(&self, trust: UpdateTrust, current: &str, can_apply: bool) -> Updater {
        let cfg = Config {
            releases_api_url: API.into(),
            release_download_base: BASE.into(),
            channel: "win".into(),
            package_id: "Detent".into(),
            current_version: v(current),
            dir: self.dir.join("updates"),
            can_apply,
        };
        Updater::with_parts(cfg, Box::new(self.fetch()), trust)
    }

    /// The elevated helper's step 2 for `req`, as `trust` and the
    /// installed `current` decide, asking this world's GitHub.
    fn helper(
        &self,
        req: &ApplyRequest,
        trust: &UpdateTrust,
        current: &str,
        staging: &str,
    ) -> Result<apply::Staged, UpdateError> {
        let staging = self.dir.join(staging);
        let _ = std::fs::remove_dir_all(&staging);
        apply::stage_and_verify(req, &staging, trust, &self.fetch(), &v(current), 0)
    }
}

fn no_pin() -> PublisherPolicy {
    PublisherPolicy::pinned(vec![], vec![])
}

fn jane_doe() -> PublisherPolicy {
    PublisherPolicy::pinned(
        vec![trust::PublisherIdentity {
            subject_cn: "Jane Doe",
            subject_o: None,
            issuer_cn_prefix: "Microsoft ID Verified CS",
        }],
        vec![],
    )
}

/// What the app hands the helper for `ready`.
fn request(ready: &Ready) -> ApplyRequest {
    ApplyRequest {
        version: ready.release.version.clone(),
        package: ready.package.clone(),
        feed: ready.feed.clone(),
        wait_pid: 1,
        restart: false,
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
    let files = ready.feed.clone().unwrap();
    assert!(ready.package.is_file() && files.feed.is_file() && files.signature.is_file());

    // What the elevated helper does with the copies (minus Windows).
    let req = request(&ready);
    let trust = UpdateTrust::feed_key(vec![w.verify_key()], no_pin());
    let staged = w.helper(&req, &trust, "1.0.0", "staging").unwrap();
    assert_eq!(staged.release.version.to_string(), "1.1.0");
    assert_eq!(staged.feed_timestamp, Some(100));
    // A newer timestamp watermark refuses the older feed.
    let staging = w.dir.join("staging-old");
    assert!(matches!(
        apply::stage_and_verify(&req, &staging, &trust, &w.fetch(), &v("1.0.0"), 101),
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
    // A key file that doesn't parse leaves no key: nothing is trusted.
    assert!(matches!(
        w.updater(vec![]).check(),
        Err(UpdateError::NoFeedKey)
    ));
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
/// public key line pasted under the comments. Without it a build trusts the
/// project's GitHub releases; with it, the feed signature is required again.
#[test]
fn a_feed_key_makes_the_signature_required_again() {
    let mut w = World::new("keyfile");
    w.publish("1.1.0", &feed::trusted_comment("win", 100));
    let template = include_str!("../keys/release.pub");
    assert!(trust::parse_keys(template).unwrap().is_empty());
    // No key: GitHub trust installs it, without looking at any signature.
    assert!(matches!(
        w.github_updater().check().unwrap(),
        Check::Available(_)
    ));

    let with_key = format!(
        "{template}untrusted comment: minisign public key: TEST\n{}\n",
        w.keypair.pk.to_base64()
    );
    let keys = trust::parse_keys(&with_key).unwrap();
    assert_eq!(keys.len(), 1);
    let u = w.updater(keys.clone());
    let Check::Available(offer) = u.check().unwrap() else {
        panic!("key: expected an installable update")
    };
    let ready = u.download(&offer, &mut |_, _| {}).unwrap();
    let trust = UpdateTrust::feed_key(keys, no_pin());
    assert!(w.helper(&request(&ready), &trust, "1.0.0", "s1").is_ok());

    // With the key, a release whose feed signature is missing or wrong is
    // refused, by the app and the helper, whatever GitHub says.
    let mut req = request(&ready);
    req.feed = None;
    assert!(matches!(
        w.helper(&req, &trust, "1.0.0", "s2"),
        Err(UpdateError::Apply(_))
    ));
    let other = World::new("keyfile-other");
    let wrong = UpdateTrust::feed_key(vec![other.verify_key()], no_pin());
    assert!(matches!(
        w.helper(&request(&ready), &wrong, "1.0.0", "s3"),
        Err(UpdateError::BadSignature(_))
    ));
    w.files.insert(
        format!("{}.minisig", feed_url("1.1.0")),
        b"garbage".to_vec(),
    );
    assert!(matches!(
        w.updater(vec![w.verify_key()]).check(),
        Err(UpdateError::BadSignature(_))
    ));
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
    let r = w.helper(
        &request(&ready),
        &UpdateTrust::feed_key(vec![], no_pin()),
        "1.0.0",
        "s",
    );
    assert!(matches!(r, Err(UpdateError::NoFeedKey)), "{r:?}");
}

#[test]
fn a_pinned_publisher_makes_authenticode_mandatory() {
    let mut w = World::new("pinned");
    w.publish("1.1.0", &feed::trusted_comment("win", 100));
    let u = w.updater_with(vec![w.verify_key()], jane_doe(), "1.0.0");
    let Check::Available(offer) = u.check().unwrap() else {
        panic!()
    };
    // The fake package's executables are unsigned.
    assert!(matches!(
        u.download(&offer, &mut |_, _| {}),
        Err(UpdateError::Publisher { .. })
    ));
    // The same with GitHub trust, in the app and in the helper.
    let g = w.updater_for(UpdateTrust::github(jane_doe()), "1.0.0", true);
    let Check::Available(offer) = g.check().unwrap() else {
        panic!()
    };
    assert!(matches!(
        g.download(&offer, &mut |_, _| {}),
        Err(UpdateError::Publisher { .. })
    ));
    let ready = w.github_updater().download(&offer, &mut |_, _| {}).unwrap();
    assert!(matches!(
        w.helper(
            &request(&ready),
            &UpdateTrust::github(jane_doe()),
            "1.0.0",
            "s"
        ),
        Err(UpdateError::Publisher { .. })
    ));
}

// ---- GitHub trust (no feed key) ---------------------------------------

#[test]
fn github_trust_check_download_and_helper() {
    let mut w = World::new("gh-ok");
    w.publish("1.1.0", &feed::trusted_comment("win", 100));
    let u = w.github_updater();
    let Check::Available(offer) = u.check().unwrap() else {
        panic!("expected an installable update")
    };
    assert_eq!(offer.version().to_string(), "1.1.0");
    let ready = u.download(&offer, &mut |_, _| {}).unwrap();
    assert!(ready.feed.is_none(), "no feed or signature is kept");

    // The helper gets a version and a path, asks GitHub itself, and checks
    // its own copy.
    let req = request(&ready);
    assert_eq!(
        req.to_args().len(),
        7,
        "--apply-update --version V --package P --wait-pid N: {:?}",
        req.to_args()
    );
    let trust = UpdateTrust::github(no_pin());
    let staged = w.helper(&req, &trust, "1.0.0", "staging").unwrap();
    assert_eq!(staged.release.version.to_string(), "1.1.0");
    assert!(staged.package.starts_with(w.dir.join("staging")));
    assert_eq!(staged.feed_timestamp, None);
}

/// After a refused update Detent checks again: a good package that is still
/// there is used, a damaged one is downloaded again.
#[test]
fn only_a_missing_or_damaged_package_is_downloaded() {
    let mut w = World::new("again");
    w.publish("1.1.0", &feed::trusted_comment("win", 100));
    let u = w.github_updater();
    let Check::Available(offer) = u.check().unwrap() else {
        panic!("expected an installable update")
    };
    let ready = u.download(&offer, &mut |_, _| {}).unwrap();
    let good = std::fs::read(&ready.package).unwrap();

    std::fs::write(&ready.package, b"damaged").unwrap();
    assert_eq!(u.download(&offer, &mut |_, _| {}).unwrap(), ready);
    assert_eq!(std::fs::read(&ready.package).unwrap(), good);

    // GitHub no longer has it: only the copy that is there will do.
    w.files.retain(|url, _| !url.ends_with(".nupkg"));
    let offline = w.github_updater();
    let mut last = 0;
    let again = offline.download(&offer, &mut |done, _| last = done);
    assert_eq!((again.unwrap(), last), (ready.clone(), offer.release.size));
    std::fs::write(&ready.package, b"damaged").unwrap();
    assert!(offline.download(&offer, &mut |_, _| {}).is_err());
}

#[test]
fn github_trust_the_helper_ignores_the_app() {
    let mut w = World::new("gh-app");
    w.publish("1.1.0", &feed::trusted_comment("win", 100));
    let u = w.github_updater();
    let Check::Available(offer) = u.check().unwrap() else {
        panic!()
    };
    let ready = u.download(&offer, &mut |_, _| {}).unwrap();
    let trust = UpdateTrust::github(no_pin());

    // Malware swaps the downloaded package: GitHub's digest refuses it.
    let mut evil = std::fs::read(&ready.package).unwrap();
    let last = evil.len() - 1;
    evil[last] ^= 1;
    std::fs::write(&ready.package, &evil).unwrap();
    assert!(matches!(
        w.helper(&request(&ready), &trust, "1.0.0", "s1"),
        Err(UpdateError::PackageMismatch(_))
    ));
    // ...and a bigger one is never copied past the release's size.
    evil.extend_from_slice(&[0; 64]);
    std::fs::write(&ready.package, &evil).unwrap();
    assert!(matches!(
        w.helper(&request(&ready), &trust, "1.0.0", "s2"),
        Err(UpdateError::TooLarge { .. })
    ));

    // It can't hand over a hash or size: there are no such arguments, and a
    // feed of its own is refused.
    let mut args = request(&ready).to_args();
    args.extend(["--sha256".into(), "00".repeat(32).into()]);
    assert!(apply::parse_helper_args(args).is_err());
    let mut req = request(&ready);
    req.feed = Some(FeedFiles {
        feed: ready.package.clone(),
        signature: ready.package.clone(),
    });
    assert!(matches!(
        w.helper(&req, &trust, "1.0.0", "s3"),
        Err(UpdateError::Apply(_))
    ));
}

#[test]
fn github_trust_same_or_older_is_refused() {
    let mut w = World::new("gh-old");
    w.publish("1.1.0", &feed::trusted_comment("win", 100));
    let ready = {
        let u = w.github_updater();
        let Check::Available(offer) = u.check().unwrap() else {
            panic!()
        };
        u.download(&offer, &mut |_, _| {}).unwrap()
    };
    let trust = UpdateTrust::github(no_pin());
    for installed in ["1.1.0", "1.2.0"] {
        assert!(
            matches!(
                w.helper(&request(&ready), &trust, installed, "s"),
                Err(UpdateError::NotNewer { .. })
            ),
            "{installed}"
        );
    }
    // The app asks for an older genuine release than the installed one.
    w.publish("0.9.0", &feed::trusted_comment("win", 90));
    let mut req = request(&ready);
    req.version = v("0.9.0");
    assert!(matches!(
        w.helper(&req, &trust, "1.0.0", "s"),
        Err(UpdateError::NotNewer { .. })
    ));
    // The app finds nothing newer.
    w.list(&["1.0.0"]);
    let u = w.updater_for(UpdateTrust::github(no_pin()), "1.1.0", true);
    assert_eq!(u.check().unwrap(), Check::UpToDate);
}

#[test]
fn github_trust_digests_and_drafts() {
    let mut w = World::new("gh-digest");
    w.publish("1.1.0", &feed::trusted_comment("win", 100));
    let ready = {
        let u = w.github_updater();
        let Check::Available(offer) = u.check().unwrap() else {
            panic!()
        };
        u.download(&offer, &mut |_, _| {}).unwrap()
    };
    let trust = UpdateTrust::github(no_pin());
    let good = w.api["1.1.0"].clone();
    let pkg_digest = format!("sha256:{}", ready.release.sha256);
    for (what, api) in [
        (
            "missing",
            good.replacen(&format!(r#""digest":"{pkg_digest}","#), "", 1),
        ),
        (
            "null",
            good.replacen(&format!("\"{pkg_digest}\""), "null", 1),
        ),
        (
            "different",
            good.replacen(&ready.release.sha256, &"00".repeat(32), 1),
        ),
        (
            "draft",
            good.replacen(r#""draft":false"#, r#""draft":true"#, 1),
        ),
        (
            "other repo",
            good.replace("/ToTt0G/detent/", "/someone/detent/"),
        ),
    ] {
        assert_ne!(api, good, "{what}");
        w.set_api("1.1.0", api);
        w.list(&["1.1.0"]);
        assert!(
            matches!(
                w.helper(&request(&ready), &trust, "1.0.0", "s"),
                Err(UpdateError::GitHubRelease(_))
            ),
            "helper: {what}"
        );
        if what != "draft" {
            assert!(
                matches!(
                    w.github_updater().check(),
                    Err(UpdateError::GitHubRelease(_))
                ),
                "app: {what}"
            );
        }
    }
}

#[test]
fn github_trust_feed_and_api_must_agree() {
    let mut w = World::new("gh-feed");
    w.publish("1.1.0", &feed::trusted_comment("win", 100));
    let ready = {
        let u = w.github_updater();
        let Check::Available(offer) = u.check().unwrap() else {
            panic!()
        };
        u.download(&offer, &mut |_, _| {}).unwrap()
    };
    // The feed served is not the release's own (its digest differs).
    let f = w.files.get_mut(&feed_url("1.1.0")).unwrap();
    f.push(b' ');
    assert!(matches!(
        w.helper(
            &request(&ready),
            &UpdateTrust::github(no_pin()),
            "1.0.0",
            "s"
        ),
        Err(UpdateError::GitHubRelease(_))
    ));
    assert!(matches!(
        w.github_updater().check(),
        Err(UpdateError::GitHubRelease(_))
    ));
}

#[test]
fn github_trust_offline_changes_nothing() {
    let mut w = World::new("gh-offline");
    w.publish("1.1.0", &feed::trusted_comment("win", 100));
    let ready = {
        let u = w.github_updater();
        let Check::Available(offer) = u.check().unwrap() else {
            panic!()
        };
        u.download(&offer, &mut |_, _| {}).unwrap()
    };
    w.files.remove(&github::release_api_url(&v("1.1.0")));
    let e = w
        .helper(
            &request(&ready),
            &UpdateTrust::github(no_pin()),
            "1.0.0",
            "s",
        )
        .unwrap_err();
    assert!(matches!(e, UpdateError::GitHubUnreachable(_)), "{e:?}");
    assert_eq!(
        e.to_string(),
        "Couldn't check the update with GitHub, so nothing was changed."
    );
    assert!(
        !w.dir.join("s").join("package.nupkg").exists(),
        "nothing was copied"
    );
}

#[test]
fn github_trust_manual_when_this_copy_cant_update_itself() {
    let mut w = World::new("gh-manual");
    w.publish("1.1.0", &feed::trusted_comment("win", 100));
    // Not installed in Program Files (portable or development run).
    let u = w.updater_for(UpdateTrust::github(no_pin()), "1.0.0", false);
    assert!(!u.can_install());
    let Check::Manual(latest) = u.check().unwrap() else {
        panic!("expected the release page")
    };
    assert_eq!(
        latest.page_url(),
        "https://github.com/ToTt0G/detent/releases/tag/v1.1.0"
    );
    // A release with no package for this app.
    w.set_api(
        "1.2.0",
        api_json("1.2.0", false, &[("Detent-win.msi", b"msi")]),
    );
    w.list(&["1.2.0", "1.1.0"]);
    assert!(matches!(
        w.github_updater().check().unwrap(),
        Check::Manual(Latest { version }) if version.to_string() == "1.2.0"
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
    let u = w.updater_with(vec![w.verify_key()], no_pin(), "1.0.0-ci.57");
    assert_eq!(u.check().unwrap(), Check::UpToDate);
    w.publish("1.0.1", &feed::trusted_comment("win", 200));
    let u = w.updater_with(vec![w.verify_key()], no_pin(), "1.0.0-ci.57");
    assert!(matches!(u.check().unwrap(), Check::Available(_)));
    let g = w.updater_for(UpdateTrust::github(no_pin()), "1.0.0-ci.57", true);
    assert!(matches!(g.check().unwrap(), Check::Available(_)));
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
