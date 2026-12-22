//! Which release is newest: GitHub's public releases list, read without a
//! token. Pre-releases count (Detent's releases are all marked pre-release
//! for now), drafts never do.
//!
//! With a feed key, the answer is **only a hint** of where to look: it names
//! a version, and that release's signed feed decides. With GitHub trust
//! ([`crate::policy`]) the chosen entry is also GitHub's word on that
//! release's files and their digests ([`crate::github::verify_release`]);
//! the elevated helper asks GitHub again itself.

use semver::Version;

use crate::{UpdateError, feed::is_newer, github::ApiRelease};

/// The release list (newest first; ten is plenty to skip a few drafts).
pub const RELEASES_API_URL: &str =
    "https://api.github.com/repos/ToTt0G/detent/releases?per_page=10";
/// The page a person opens to download a release by hand.
pub const RELEASE_PAGE_BASE: &str = "https://github.com/ToTt0G/detent/releases/tag";
/// Ten releases are ~200 KiB of JSON; anything over this is refused.
pub const MAX_LIST_BYTES: u64 = 1024 * 1024;

/// The release a list names as the update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub version: Version,
    pub release: ApiRelease,
}

/// The newest release in `list` (the API's JSON) that is an update for
/// `current`: not a draft, tagged exactly `v<semver>`, and [`is_newer`].
/// `None` when there is none; an error when `list` is not a release list.
pub fn newest_release(list: &[u8], current: &Version) -> Result<Option<Listed>, UpdateError> {
    if list.len() as u64 > MAX_LIST_BYTES {
        return Err(UpdateError::TooLarge {
            what: "release list",
            limit: MAX_LIST_BYTES,
        });
    }
    let raw: Vec<ApiRelease> =
        serde_json::from_slice(list).map_err(|e| UpdateError::BadReleaseList(e.to_string()))?;
    Ok(raw
        .into_iter()
        .filter(|r| !r.draft)
        .filter_map(|r| {
            tag_version(&r.tag_name).map(|version| Listed {
                version,
                release: r,
            })
        })
        .filter(|l| is_newer(&l.version, current))
        .max_by(|a, b| a.version.cmp(&b.version)))
}

/// `v1.2.3` → 1.2.3. Only canonical tags: whatever we build URLs from must
/// print back as the same tag.
fn tag_version(tag: &str) -> Option<Version> {
    let v = Version::parse(tag.strip_prefix('v')?).ok()?;
    (v.build.is_empty() && format!("v{v}") == tag).then_some(v)
}

/// The release page of `version`, for a person to download it by hand.
pub fn release_page(version: &Version) -> String {
    format!("{RELEASE_PAGE_BASE}/v{version}")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    fn newest_release(list: &[u8], current: &Version) -> Result<Option<Version>, UpdateError> {
        super::newest_release(list, current).map(|l| l.map(|l| l.version))
    }

    fn list(items: &[(&str, bool, bool)]) -> Vec<u8> {
        let items: Vec<String> = items
            .iter()
            .map(|(tag, draft, pre)| {
                format!(
                    r#"{{"tag_name":"{tag}","draft":{draft},"prerelease":{pre},"html_url":"https://evil.test/","body":"x","assets":[]}}"#
                )
            })
            .collect();
        format!("[{}]", items.join(",")).into_bytes()
    }

    #[test]
    fn picks_newest_published_including_prereleases() {
        let l = list(&[
            ("v0.3.0", true, false), // draft: never
            ("v0.2.2", false, true), // GitHub pre-release: counts
            ("v0.2.1", false, true),
            ("v0.2.0", false, false),
        ]);
        assert_eq!(newest_release(&l, &v("0.2.1")).unwrap(), Some(v("0.2.2")));
        assert_eq!(newest_release(&l, &v("0.2.2")).unwrap(), None);
        assert_eq!(newest_release(&l, &v("0.9.0")).unwrap(), None, "older only");
    }

    #[test]
    fn ci_build_gets_the_next_release() {
        let l = list(&[("v0.2.1", false, true), ("v0.2.0", false, false)]);
        assert_eq!(newest_release(&l, &v("0.2.1-ci.57")).unwrap(), None);
        let l = list(&[("v0.2.2", false, true), ("v0.2.1", false, true)]);
        assert_eq!(
            newest_release(&l, &v("0.2.1-ci.57")).unwrap(),
            Some(v("0.2.2"))
        );
    }

    #[test]
    fn skips_odd_tags() {
        let l = list(&[
            ("nightly", false, false),
            ("0.9.0", false, false),
            ("v0.9", false, false),
            ("v0.9.0+evil", false, false),
            ("v00.9.0", false, false),
            ("v0.9.0/../../x", false, false),
            ("v0.2.2", false, false),
        ]);
        assert_eq!(newest_release(&l, &v("0.2.1")).unwrap(), Some(v("0.2.2")));
        // Order in the list doesn't matter.
        let l = list(&[("v0.2.2", false, false), ("v0.2.5", false, false)]);
        assert_eq!(newest_release(&l, &v("0.2.1")).unwrap(), Some(v("0.2.5")));
    }

    #[test]
    fn refuses_garbage_and_oversized() {
        for bad in [
            &b"not json"[..],
            b"{\"message\":\"API rate limit exceeded\"}",
            b"",
        ] {
            assert!(matches!(
                newest_release(bad, &v("0.2.1")),
                Err(UpdateError::BadReleaseList(_))
            ));
        }
        assert_eq!(newest_release(b"[]", &v("0.2.1")).unwrap(), None);
        let huge = vec![b' '; usize::try_from(MAX_LIST_BYTES).unwrap() + 1];
        assert!(matches!(
            newest_release(&huge, &v("0.2.1")),
            Err(UpdateError::TooLarge { .. })
        ));
    }

    #[test]
    fn release_page_url() {
        assert_eq!(
            release_page(&v("0.2.2")),
            "https://github.com/ToTt0G/detent/releases/tag/v0.2.2"
        );
    }
}
