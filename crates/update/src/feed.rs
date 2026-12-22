//! The Velopack release feed (`releases.<channel>.json`), its minisign
//! signature, and choosing the update from it.
//!
//! The feed is only parsed **after** its signature verified. Even then every
//! field is checked: the package name must be a plain file name, the SHA-256
//! must be present (we never fall back to SHA-1), versions only go up.

use minisign_verify::{PublicKey, Signature};

/// The minisign public-key type [`verify_feed`] takes.
pub use minisign_verify::PublicKey as VerifyKey;
use semver::Version;
use serde::Deserialize;

use crate::UpdateError;

/// Feeds are a few KiB; anything bigger is refused before parsing.
pub const MAX_FEED_BYTES: u64 = 1024 * 1024;
/// minisign signatures are < 300 bytes (Ed25519) or ~10 KiB (SLH-DSA, base64).
pub const MAX_SIGNATURE_BYTES: u64 = 16 * 1024;
/// The full package of a release; Detent is ~20 MB.
pub const MAX_PACKAGE_BYTES: u64 = 512 * 1024 * 1024;

/// What the signed trusted comment must start with. Format:
/// `detent-feed v1 channel=<channel> timestamp=<unix seconds>`.
pub const TRUSTED_COMMENT_PREFIX: &str = "detent-feed v1";

/// The facts carried in the signed trusted comment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedFacts {
    pub channel: String,
    /// When the feed was signed (unix seconds); never goes backwards.
    pub timestamp: u64,
}

/// The trusted comment for a feed: what `cargo xtask sign-feed` writes.
pub fn trusted_comment(channel: &str, timestamp: u64) -> String {
    format!("{TRUSTED_COMMENT_PREFIX} channel={channel} timestamp={timestamp}")
}

/// Parses and checks a trusted comment against the expected channel.
pub fn parse_trusted_comment(comment: &str, channel: &str) -> Result<SignedFacts, UpdateError> {
    let bad = || UpdateError::BadTrustedComment(comment.chars().take(200).collect());
    let rest = comment
        .strip_prefix(TRUSTED_COMMENT_PREFIX)
        .ok_or_else(bad)?;
    if !rest.is_empty() && !rest.starts_with(|c: char| c.is_ascii_whitespace()) {
        return Err(bad());
    }
    let (mut ch, mut ts) = (None, None);
    for tok in rest.split_ascii_whitespace() {
        match tok.split_once('=') {
            Some(("channel", v)) => {
                if ch.is_some() || v.is_empty() {
                    return Err(bad());
                }
                ch = Some(v.to_owned());
            }
            Some(("timestamp", v)) => {
                if ts.is_some() {
                    return Err(bad());
                }
                ts = Some(v.parse::<u64>().map_err(|_| bad())?);
            }
            _ => {} // unknown fields are allowed for forward compatibility
        }
    }
    let (Some(ch), Some(timestamp)) = (ch, ts) else {
        return Err(bad());
    };
    if ch != channel {
        return Err(bad());
    }
    Ok(SignedFacts {
        channel: ch,
        timestamp,
    })
}

/// Verifies `signature` (the `.minisig` file's text) over `feed` with any of
/// `keys`, then checks the trusted comment for `channel` and that the feed
/// is not older than `min_timestamp` (the newest feed seen before).
pub fn verify_feed(
    feed: &[u8],
    signature: &str,
    keys: &[PublicKey],
    channel: &str,
    min_timestamp: u64,
) -> Result<SignedFacts, UpdateError> {
    if keys.is_empty() {
        return Err(UpdateError::NoFeedKey);
    }
    let sig = Signature::decode(signature).map_err(|e| UpdateError::BadSignature(e.to_string()))?;
    let mut last = None;
    let ok = keys.iter().any(|k| match k.verify(feed, &sig, false) {
        Ok(()) => true,
        Err(e) => {
            last = Some(e);
            false
        }
    });
    if !ok {
        return Err(UpdateError::BadSignature(
            last.map(|e| e.to_string()).unwrap_or_default(),
        ));
    }
    let facts = parse_trusted_comment(sig.trusted_comment(), channel)?;
    if facts.timestamp < min_timestamp {
        return Err(UpdateError::StaleFeed {
            seen: min_timestamp,
            got: facts.timestamp,
        });
    }
    Ok(facts)
}

#[derive(Debug, Deserialize)]
struct RawFeed {
    #[serde(rename = "Assets", alias = "assets")]
    assets: Vec<RawAsset>,
}

#[derive(Debug, Deserialize)]
struct RawAsset {
    #[serde(rename = "PackageId", alias = "packageId", default)]
    package_id: String,
    #[serde(rename = "Version", alias = "version", default)]
    version: String,
    #[serde(rename = "Type", alias = "type", default)]
    kind: String,
    #[serde(rename = "FileName", alias = "fileName", default)]
    file_name: String,
    #[serde(rename = "SHA256", alias = "sha256", default)]
    sha256: String,
    #[serde(rename = "Size", alias = "size", default)]
    size: u64,
    #[serde(rename = "NotesMarkdown", alias = "notesMarkdown", default)]
    notes_markdown: String,
}

/// One full release from a verified feed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub version: Version,
    /// A plain file name like `Detent-1.2.0-full.nupkg`.
    pub file_name: String,
    /// Lowercase hex.
    pub sha256: String,
    pub size: u64,
    /// Release notes (Markdown) from the signed feed. Render as plain text.
    pub notes_markdown: String,
}

fn valid_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && name.ends_with(".nupkg")
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn valid_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Every full release of `package_id` in the (already verified) feed. Malformed
/// entries make the whole feed invalid: a signed feed should never have them.
pub fn releases(feed: &[u8], package_id: &str) -> Result<Vec<Release>, UpdateError> {
    let raw: RawFeed =
        serde_json::from_slice(feed).map_err(|e| UpdateError::BadFeed(e.to_string()))?;
    let mut out = Vec::new();
    for a in raw.assets {
        if !a.kind.eq_ignore_ascii_case("Full") || !a.package_id.eq_ignore_ascii_case(package_id) {
            continue; // deltas (we only use full packages) and other apps
        }
        let version = Version::parse(&a.version)
            .map_err(|e| UpdateError::BadFeed(format!("version {:?}: {e}", a.version)))?;
        if !valid_file_name(&a.file_name) {
            return Err(UpdateError::BadFeed(format!("file name {:?}", a.file_name)));
        }
        if !valid_sha256(&a.sha256) {
            return Err(UpdateError::BadFeed(format!("{}: no SHA-256", a.file_name)));
        }
        if a.size == 0 || a.size > MAX_PACKAGE_BYTES {
            return Err(UpdateError::BadFeed(format!(
                "{}: size {}",
                a.file_name, a.size
            )));
        }
        out.push(Release {
            version,
            file_name: a.file_name,
            sha256: a.sha256.to_ascii_lowercase(),
            size: a.size,
            notes_markdown: a.notes_markdown,
        });
    }
    Ok(out)
}

/// Is `candidate` an update for `current`? Strictly newer, and a stable
/// install never moves to a pre-release.
///
/// A CI test build (`0.2.1-ci.57`, built after the 0.2.1 release) counts as
/// the release it follows: semver puts it *before* 0.2.1, but 0.2.1 is not
/// an update for it, while 0.2.2 is.
pub fn is_newer(candidate: &Version, current: &Version) -> bool {
    let mut cur = current.clone();
    if cur.pre.as_str().starts_with("ci.") {
        cur.pre = semver::Prerelease::EMPTY;
        cur.build = semver::BuildMetadata::EMPTY;
    }
    *candidate > cur && (candidate.pre.is_empty() || !cur.pre.is_empty())
}

/// The newest release that [`is_newer`] than `current`, if any.
pub fn newest_after(releases: &[Release], current: &Version) -> Option<Release> {
    releases
        .iter()
        .filter(|r| is_newer(&r.version, current))
        .max_by(|a, b| a.version.cmp(&b.version))
        .cloned()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]
    use super::*;

    fn sample_feed(version: &str, sha: &str) -> String {
        format!(
            r#"{{"Assets":[
              {{"PackageId":"Detent","Version":"0.0.9","Type":"Full","FileName":"Detent-0.0.9-full.nupkg","SHA1":"x","SHA256":"{sha}","Size":10,"NotesMarkdown":""}},
              {{"PackageId":"Detent","Version":"{version}","Type":"Delta","FileName":"Detent-{version}-delta.nupkg","SHA1":"x","SHA256":"{sha}","Size":5}},
              {{"PackageId":"Detent","Version":"{version}","Type":"Full","FileName":"Detent-{version}-full.nupkg","SHA1":"x","SHA256":"{sha}","Size":10,"NotesMarkdown":"fixes"}},
              {{"PackageId":"Other","Version":"9.0.0","Type":"Full","FileName":"Other-9.0.0-full.nupkg","SHA1":"x","SHA256":"{sha}","Size":10}}
            ]}}"#
        )
    }

    #[test]
    fn picks_newest_full_of_our_package() {
        let sha = "ab".repeat(32);
        let rel = releases(sample_feed("1.2.0", &sha).as_bytes(), "Detent").unwrap();
        assert_eq!(rel.len(), 2);
        let cur = Version::parse("1.0.0").unwrap();
        let n = newest_after(&rel, &cur).unwrap();
        assert_eq!(n.version, Version::parse("1.2.0").unwrap());
        assert_eq!(n.file_name, "Detent-1.2.0-full.nupkg");
        assert_eq!(n.notes_markdown, "fixes");
        assert!(newest_after(&rel, &Version::parse("1.2.0").unwrap()).is_none());
        assert!(newest_after(&rel, &Version::parse("2.0.0").unwrap()).is_none());
    }

    #[test]
    fn stable_never_moves_to_prerelease() {
        let sha = "ab".repeat(32);
        let rel = releases(sample_feed("1.3.0-beta.1", &sha).as_bytes(), "Detent").unwrap();
        assert!(newest_after(&rel, &Version::parse("1.2.0").unwrap()).is_none());
        assert!(newest_after(&rel, &Version::parse("1.2.0-beta.1").unwrap()).is_some());
    }

    #[test]
    fn ci_builds_count_as_the_release_they_follow() {
        let v = |s: &str| Version::parse(s).unwrap();
        assert!(!is_newer(&v("0.2.1"), &v("0.2.1-ci.57")));
        assert!(!is_newer(&v("0.2.0"), &v("0.2.1-ci.57")));
        assert!(is_newer(&v("0.2.2"), &v("0.2.1-ci.57")));
        assert!(!is_newer(&v("0.3.0-beta.1"), &v("0.2.1-ci.57")));
        // Other pre-releases keep semver's order.
        assert!(is_newer(&v("0.2.1"), &v("0.2.1-beta.1")));
        assert!(is_newer(&v("0.2.1-beta.2"), &v("0.2.1-beta.1")));
    }

    #[test]
    fn rejects_hostile_entries() {
        let sha = "ab".repeat(32);
        for (name, s) in [
            ("..\\..\\evil.nupkg", sha.as_str()),
            ("a/b.nupkg", sha.as_str()),
            ("x.exe", sha.as_str()),
            ("Detent-1.0.0-full.nupkg", ""),
            ("Detent-1.0.0-full.nupkg", "zz"),
        ] {
            let feed = format!(
                r#"{{"Assets":[{{"PackageId":"Detent","Version":"1.0.0","Type":"Full","FileName":{},"SHA256":"{s}","Size":10}}]}}"#,
                serde_json::to_string(name).unwrap()
            );
            assert!(releases(feed.as_bytes(), "Detent").is_err(), "{name} {s}");
        }
        let huge = format!(
            r#"{{"Assets":[{{"PackageId":"Detent","Version":"1.0.0","Type":"Full","FileName":"a.nupkg","SHA256":"{sha}","Size":{}}}]}}"#,
            MAX_PACKAGE_BYTES + 1
        );
        assert!(releases(huge.as_bytes(), "Detent").is_err());
        assert!(releases(b"not json", "Detent").is_err());
    }

    #[test]
    fn trusted_comment_round_trip() {
        let c = trusted_comment("win", 42);
        let f = parse_trusted_comment(&c, "win").unwrap();
        assert_eq!(f.timestamp, 42);
        assert!(parse_trusted_comment(&c, "beta").is_err());
        assert!(parse_trusted_comment("timestamp:42", "win").is_err());
        assert!(parse_trusted_comment("detent-feed v1 channel=win", "win").is_err());
        assert!(
            parse_trusted_comment("detent-feed v1 channel=win timestamp=1 extra=2", "win").is_ok()
        );
        // Must have a whitespace boundary after the prefix, and no duplicate keys.
        assert!(parse_trusted_comment("detent-feed v1x channel=win timestamp=1", "win").is_err());
        assert!(
            parse_trusted_comment("detent-feed v1 channel=win channel=win timestamp=1", "win")
                .is_err()
        );
        assert!(
            parse_trusted_comment("detent-feed v1 channel=win timestamp=1 timestamp=2", "win")
                .is_err()
        );
    }
}
