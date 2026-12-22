//! **The** rule that decides whether an update to Detent itself is genuine
//! (THREAT_MODEL T5). The app's quick pre-check and the elevated helper both
//! take it from [`UpdateTrust::for_this_build`]; nothing else decides.
//!
//! | This build | An update must |
//! |---|---|
//! | has a **feed key** compiled in (`keys/release.pub`; debug builds also `keys/dev.pub`) | come with its release's feed carrying a valid minisign signature from that key, for this channel, with a timestamp never older than one seen before; the package must match the signed size and SHA-256 ([`crate::feed`]) |
//! | has **no feed key** ("GitHub trust") | be a published (not draft) release of [`crate::github::REPO`], found through GitHub's API over HTTPS from pinned hosts; the package's size and SHA-256 must match both the release's own feed and the `digest` GitHub's API reports for it; no digest, no update ([`crate::github`]) |
//!
//! In both cases the update must be **strictly newer** than the installed
//! version ([`crate::feed::is_newer`]), and **once a publisher is pinned**
//! (`trust.rs`) every executable in the package, and `Update.exe`, must
//! carry its Authenticode signature ([`PublisherPolicy`]).
//!
//! The elevated helper never takes these facts from the app: with GitHub
//! trust it gets only a version and a package path, asks GitHub itself, and
//! checks its own admin-only copy of the package (see [`crate::apply`]).

use minisign_verify::PublicKey;

use crate::{PublisherPolicy, UpdateError};

/// What vouches for a release.
#[derive(Debug, Clone)]
pub enum Anchor {
    /// A minisign key over the release feed. An empty list (a key file that
    /// doesn't parse) trusts nothing: every check fails with
    /// [`UpdateError::NoFeedKey`].
    FeedKey(Vec<PublicKey>),
    /// The project's own GitHub releases.
    GitHubRelease,
}

/// The anchor for the compiled-in key file(s), as parsed.
fn anchor_from(keys: Result<Vec<PublicKey>, String>) -> Anchor {
    match keys {
        Ok(keys) if keys.is_empty() => Anchor::GitHubRelease,
        Ok(keys) => Anchor::FeedKey(keys),
        // A key file that doesn't parse must not fall back to anything.
        Err(_) => Anchor::FeedKey(Vec::new()),
    }
}

/// The whole rule: the anchor plus the publisher pin.
#[derive(Debug, Clone)]
pub struct UpdateTrust {
    pub anchor: Anchor,
    pub publisher: PublisherPolicy,
}

impl UpdateTrust {
    /// What this build trusts: a feed key when one is compiled in, otherwise
    /// GitHub's releases; and the compiled-in publisher pin.
    pub fn for_this_build() -> Self {
        UpdateTrust {
            anchor: anchor_from(crate::trust::feed_keys()),
            publisher: PublisherPolicy::for_this_build(),
        }
    }

    /// Trust these feed keys (tests and tools).
    pub fn feed_key(keys: Vec<PublicKey>, publisher: PublisherPolicy) -> Self {
        UpdateTrust {
            anchor: Anchor::FeedKey(keys),
            publisher,
        }
    }

    /// Trust the project's GitHub releases (tests and tools).
    pub fn github(publisher: PublisherPolicy) -> Self {
        UpdateTrust {
            anchor: Anchor::GitHubRelease,
            publisher,
        }
    }

    /// The feed keys, when the anchor is a feed key.
    pub fn feed_keys(&self) -> Option<&[PublicKey]> {
        match &self.anchor {
            Anchor::FeedKey(k) => Some(k),
            Anchor::GitHubRelease => None,
        }
    }

    /// The feed keys, or [`UpdateError::NoFeedKey`].
    pub(crate) fn require_keys(&self) -> Result<&[PublicKey], UpdateError> {
        match self.feed_keys() {
            Some(k) if !k.is_empty() => Ok(k),
            _ => Err(UpdateError::NoFeedKey),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_file_picks_the_anchor() {
        // The release key file as committed holds no key: GitHub trust.
        let committed = crate::trust::parse_keys(include_str!("../keys/release.pub"));
        assert!(matches!(anchor_from(committed), Anchor::GitHubRelease));
        // A key line pasted in: the feed key, and only it.
        let with_key = crate::trust::parse_keys(include_str!("../keys/dev.pub"));
        assert!(matches!(anchor_from(with_key), Anchor::FeedKey(ref k) if k.len() == 1));
        // A broken file: nothing is trusted (no fallback to GitHub).
        assert!(matches!(
            anchor_from(Err("bad".into())),
            Anchor::FeedKey(ref k) if k.is_empty()
        ));
    }

    #[test]
    fn an_empty_key_list_trusts_nothing() {
        let t = UpdateTrust::feed_key(vec![], PublisherPolicy::pinned(vec![], vec![]));
        assert!(matches!(t.require_keys(), Err(UpdateError::NoFeedKey)));
        let g = UpdateTrust::github(PublisherPolicy::pinned(vec![], vec![]));
        assert!(matches!(g.require_keys(), Err(UpdateError::NoFeedKey)));
        assert!(g.feed_keys().is_none());
    }
}
