//! "GitHub trust": how a build with no feed key decides that an update is
//! a genuine release of Detent (the rule as a whole is in [`crate::policy`]).
//!
//! The release must be a published (not draft) release of
//! [`REPO`], as GitHub's API reports it over HTTPS from pinned hosts, and
//! the package's size and SHA-256 must agree **three ways**: the release's
//! own feed (`releases.<channel>.json`), the `digest` GitHub's API reports
//! for the package asset (GitHub computes it when the file is uploaded), and
//! the downloaded bytes. The feed asset's own bytes must match its API
//! digest too. A missing digest refuses the update. Every asset used must be
//! served from this repository's release download path, nowhere else.
//!
//! What this trusts is the GitHub account that publishes the releases
//! (THREAT_MODEL T5): whoever controls it can publish an update.

use semver::Version;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::{
    RELEASE_DOWNLOAD_BASE, UpdateError,
    feed::{self, Release},
    fetch::Fetch,
};

/// The repository whose releases are trusted.
pub const REPO: &str = "ToTt0G/detent";
/// One release by tag (`<base>/v<version>`): what the helper asks for.
pub const RELEASE_BY_TAG_BASE: &str = "https://api.github.com/repos/ToTt0G/detent/releases/tags";
/// One release's JSON is a few KiB per asset; anything over this is refused.
pub const MAX_RELEASE_BYTES: u64 = 1024 * 1024;

/// A release as GitHub's API describes it (only the fields we use).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct ApiRelease {
    #[serde(default)]
    pub tag_name: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub assets: Vec<ApiAsset>,
}

/// One file of a release.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct ApiAsset {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub size: u64,
    /// `sha256:<hex>`, computed by GitHub; `null` for files uploaded before
    /// GitHub started recording digests.
    #[serde(default)]
    pub digest: Option<String>,
    #[serde(default)]
    pub browser_download_url: String,
}

impl ApiRelease {
    fn asset(&self, name: &str) -> Option<&ApiAsset> {
        self.assets.iter().find(|a| a.name == name)
    }

    /// Does the release carry a feed for `channel`?
    pub fn has_feed(&self, channel: &str) -> bool {
        self.asset(&feed_name(channel)).is_some()
    }
}

/// The API URL of release `v<version>`.
pub fn release_api_url(version: &Version) -> String {
    format!("{RELEASE_BY_TAG_BASE}/v{version}")
}

/// Where release `v<version>`'s file `name` must be downloaded from.
pub fn download_url(version: &Version, name: &str) -> String {
    format!("{RELEASE_DOWNLOAD_BASE}/v{version}/{name}")
}

fn feed_name(channel: &str) -> String {
    format!("releases.{channel}.json")
}

fn refuse(why: impl Into<String>) -> UpdateError {
    UpdateError::GitHubRelease(why.into())
}

/// Parses one release from the API.
pub fn parse_release(json: &[u8]) -> Result<ApiRelease, UpdateError> {
    if json.len() as u64 > MAX_RELEASE_BYTES {
        return Err(UpdateError::TooLarge {
            what: "release",
            limit: MAX_RELEASE_BYTES,
        });
    }
    serde_json::from_slice(json).map_err(|e| UpdateError::BadReleaseList(e.to_string()))
}

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Checks that `asset` is release `version`'s own file, of `size` bytes,
/// whose GitHub digest is `sha256` (lowercase hex).
fn check_asset(
    asset: &ApiAsset,
    version: &Version,
    sha256: &str,
    size: u64,
) -> Result<(), UpdateError> {
    if asset.browser_download_url != download_url(version, &asset.name) {
        return Err(refuse(format!(
            "{} is not served from this release ({})",
            asset.name,
            asset
                .browser_download_url
                .chars()
                .take(120)
                .collect::<String>()
        )));
    }
    let Some(digest) = asset.digest.as_deref() else {
        return Err(refuse(format!(
            "GitHub reports no digest for {}",
            asset.name
        )));
    };
    let hex = digest
        .strip_prefix("sha256:")
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| refuse(format!("{}: unusable digest {digest:?}", asset.name)))?;
    if !hex.eq_ignore_ascii_case(sha256) {
        return Err(refuse(format!(
            "{}: GitHub's digest {hex} is not {sha256}",
            asset.name
        )));
    }
    if asset.size != size {
        return Err(refuse(format!(
            "{}: GitHub says {} bytes, expected {size}",
            asset.name, asset.size
        )));
    }
    Ok(())
}

/// Decides whether release `version` (`api`, as GitHub's API returned it)
/// carries an installable package, given its feed's bytes as downloaded.
///
/// `Ok(Some(release))`: the full package of exactly `version`, whose size
/// and SHA-256 the feed and GitHub's digest agree on (the caller still
/// hashes the package itself). `Ok(None)`: the release has no package for
/// this app (no feed, no entry for `version`, or no such asset), so it can
/// only be downloaded by hand. An error: the release is not one to trust (a
/// draft, another tag, a digest missing or different, sizes that disagree,
/// a file served from elsewhere).
pub fn verify_release(
    api: &ApiRelease,
    version: &Version,
    feed_bytes: &[u8],
    channel: &str,
    package_id: &str,
) -> Result<Option<Release>, UpdateError> {
    if api.draft {
        return Err(refuse("the release is a draft"));
    }
    if api.tag_name != format!("v{version}") {
        return Err(refuse(format!(
            "asked for v{version}, GitHub answered {:?}",
            api.tag_name.chars().take(40).collect::<String>()
        )));
    }
    let Some(feed_asset) = api.asset(&feed_name(channel)) else {
        return Ok(None);
    };
    check_asset(
        feed_asset,
        version,
        &sha256_hex(feed_bytes),
        feed_bytes.len() as u64,
    )?;
    let releases = feed::releases(feed_bytes, package_id)?;
    let Some(release) = releases.into_iter().find(|r| r.version == *version) else {
        return Ok(None);
    };
    let Some(pkg_asset) = api.asset(&release.file_name) else {
        return Ok(None);
    };
    check_asset(pkg_asset, version, &release.sha256, release.size)?;
    Ok(Some(release))
}

/// Asks GitHub, through `fetch`, for release `version` and its feed, and
/// returns the package [`verify_release`] vouches for. What the elevated
/// helper runs: nothing here comes from the app. Network failures become
/// [`UpdateError::GitHubUnreachable`]; a release without a package for this
/// app is refused.
pub fn fetch_release(
    fetch: &dyn Fetch,
    version: &Version,
    channel: &str,
    package_id: &str,
) -> Result<Release, UpdateError> {
    let net = |e: UpdateError| match e {
        UpdateError::Network(detail) => UpdateError::GitHubUnreachable(detail),
        other => other,
    };
    let api = fetch
        .get_bytes(&release_api_url(version), MAX_RELEASE_BYTES)
        .map_err(net)?;
    let api = parse_release(&api)?;
    if !api.has_feed(channel) {
        return Err(refuse(format!("v{version} has no {}", feed_name(channel))));
    }
    let feed = fetch
        .get_bytes(
            &download_url(version, &feed_name(channel)),
            feed::MAX_FEED_BYTES,
        )
        .map_err(net)?;
    verify_release(&api, version, &feed, channel, package_id)?
        .ok_or_else(|| refuse(format!("v{version} has no package of {package_id}")))
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]
    use super::*;

    pub(crate) fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    pub(crate) fn feed_for(version: &str, sha: &str, size: u64) -> Vec<u8> {
        format!(
            r#"{{"Assets":[{{"PackageId":"Detent","Version":"{version}","Type":"Full","FileName":"Detent-{version}-full.nupkg","SHA256":"{}","Size":{size}}}]}}"#,
            sha.to_ascii_uppercase()
        )
        .into_bytes()
    }

    pub(crate) fn asset(version: &str, name: &str, sha: Option<&str>, size: u64) -> ApiAsset {
        ApiAsset {
            name: name.into(),
            size,
            digest: sha.map(|s| format!("sha256:{s}")),
            browser_download_url: download_url(&v(version), name),
        }
    }

    /// Release `version` with its feed and a package of `size` bytes whose
    /// SHA-256 is `sha`; returns the API view and the feed's bytes.
    pub(crate) fn release(version: &str, sha: &str, size: u64) -> (ApiRelease, Vec<u8>) {
        let feed = feed_for(version, sha, size);
        let api = ApiRelease {
            tag_name: format!("v{version}"),
            draft: false,
            assets: vec![
                asset(
                    version,
                    "releases.win.json",
                    Some(&sha256_hex(&feed)),
                    feed.len() as u64,
                ),
                asset(
                    version,
                    &format!("Detent-{version}-full.nupkg"),
                    Some(sha),
                    size,
                ),
            ],
        };
        (api, feed)
    }

    fn check(api: &ApiRelease, feed: &[u8]) -> Result<Option<Release>, UpdateError> {
        verify_release(api, &v("0.2.3"), feed, "win", "Detent")
    }

    const SHA: &str = "bc72f5bb590fdc35fd700ec3fa7f76efe4addd64279e85be7564e7fac5f37728";

    #[test]
    fn matching_digests_are_installable() {
        let (api, feed) = release("0.2.3", SHA, 1000);
        let r = check(&api, &feed).unwrap().unwrap();
        assert_eq!(r.version, v("0.2.3"));
        assert_eq!(r.sha256, SHA);
        assert_eq!(r.size, 1000);
        // GitHub's hex in capitals is the same digest.
        let mut api2 = api.clone();
        api2.assets[1].digest = Some(format!("sha256:{}", SHA.to_ascii_uppercase()));
        assert!(check(&api2, &feed).unwrap().is_some());
    }

    #[test]
    fn missing_or_different_digests_are_refused() {
        let (api, feed) = release("0.2.3", SHA, 1000);
        for (i, digest) in [
            (1, None),
            (1, Some(format!("sha256:{}", "00".repeat(32)))),
            (1, Some(format!("sha1:{}", "00".repeat(20)))),
            (1, Some("sha256:xyz".to_owned())),
            (0, None),
            (0, Some(format!("sha256:{}", "00".repeat(32)))),
        ] {
            let mut bad = api.clone();
            bad.assets[i].digest = digest.clone();
            assert!(
                matches!(check(&bad, &feed), Err(UpdateError::GitHubRelease(_))),
                "{i} {digest:?}"
            );
        }
    }

    #[test]
    fn feed_and_api_must_agree() {
        // The feed names another hash than GitHub's digest of the package.
        let (api, _) = release("0.2.3", SHA, 1000);
        let other = feed_for("0.2.3", &"ab".repeat(32), 1000);
        let mut api2 = api.clone();
        api2.assets[0].digest = Some(format!("sha256:{}", sha256_hex(&other)));
        api2.assets[0].size = other.len() as u64;
        assert!(matches!(
            check(&api2, &other),
            Err(UpdateError::GitHubRelease(_))
        ));
        // A feed that isn't the release's own file (its digest differs).
        let (api, feed) = release("0.2.3", SHA, 1000);
        let mut tampered = feed.clone();
        tampered.push(b' ');
        assert!(matches!(
            check(&api, &tampered),
            Err(UpdateError::GitHubRelease(_))
        ));
    }

    #[test]
    fn wrong_size_is_refused() {
        let (mut api, feed) = release("0.2.3", SHA, 1000);
        api.assets[1].size = 999;
        assert!(matches!(
            check(&api, &feed),
            Err(UpdateError::GitHubRelease(_))
        ));
    }

    #[test]
    fn drafts_other_tags_repos_and_hosts_are_refused() {
        let (api, feed) = release("0.2.3", SHA, 1000);
        let mut draft = api.clone();
        draft.draft = true;
        let mut tag = api.clone();
        tag.tag_name = "v0.2.4".into();
        let mut repo = api.clone();
        repo.assets[1].browser_download_url =
            "https://github.com/evil/detent/releases/download/v0.2.3/Detent-0.2.3-full.nupkg"
                .into();
        let mut host = api.clone();
        host.assets[1].browser_download_url =
            "https://evil.test/ToTt0G/detent/releases/download/v0.2.3/Detent-0.2.3-full.nupkg"
                .into();
        let mut other_release = api.clone();
        other_release.assets[0].browser_download_url =
            download_url(&v("0.2.2"), "releases.win.json");
        for (what, bad) in [
            ("draft", draft),
            ("tag", tag),
            ("repo", repo),
            ("host", host),
            ("release", other_release),
        ] {
            assert!(
                matches!(check(&bad, &feed), Err(UpdateError::GitHubRelease(_))),
                "{what}"
            );
        }
    }

    #[test]
    fn a_release_without_a_matching_package_is_manual() {
        let (api, feed) = release("0.2.3", SHA, 1000);
        let mut no_feed = api.clone();
        no_feed.assets.remove(0);
        assert_eq!(check(&no_feed, &feed).unwrap(), None);
        let mut no_pkg = api.clone();
        no_pkg.assets.remove(1);
        assert_eq!(check(&no_pkg, &feed).unwrap(), None);
        // The feed lists only another version.
        let (api, feed) = release("0.2.3", SHA, 1000);
        let older = feed_for("0.2.2", SHA, 1000);
        let mut api2 = api.clone();
        api2.assets[0].digest = Some(format!("sha256:{}", sha256_hex(&older)));
        api2.assets[0].size = older.len() as u64;
        assert_eq!(check(&api2, &older).unwrap(), None);
        assert!(check(&api, &feed).unwrap().is_some());
    }

    #[test]
    fn parses_the_api_shape() {
        let json = br#"{"tag_name":"v0.2.1","draft":false,"prerelease":true,"assets":[
            {"name":"releases.win.json","size":1465,"digest":"sha256:1d73df254973ad668c899bee0971a42dd3f6a3452ac93a7cebec9fb91d6e21ca",
             "browser_download_url":"https://github.com/ToTt0G/detent/releases/download/v0.2.1/releases.win.json","url":"x"},
            {"name":"old","size":1,"digest":null,"browser_download_url":"y"}]}"#;
        let r = parse_release(json).unwrap();
        assert_eq!(r.tag_name, "v0.2.1");
        assert!(r.has_feed("win") && !r.has_feed("beta"));
        assert_eq!(r.assets[1].digest, None);
        assert!(parse_release(b"<html>").is_err());
    }

    /// The real v0.2.1 release, read only, exactly as the elevated helper
    /// asks for it: its feed and package check out against GitHub's
    /// digests. `cargo test -p detent-update -- --ignored live`.
    #[test]
    #[ignore = "network"]
    fn live_v0_2_1_release() {
        let http = crate::fetch::Http::elevated(crate::fetch::SHORT_TIMEOUT);
        let r = fetch_release(&http, &v("0.2.1"), "win", "Detent").unwrap();
        assert_eq!(r.file_name, "Detent-0.2.1-full.nupkg");
        assert_eq!(r.sha256, SHA);
        assert_eq!(r.size, 27_453_242);
    }
}
