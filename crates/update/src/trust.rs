//! Trust anchors compiled into the binary: the minisign key(s) for the
//! release feed (none today: then the project's GitHub releases are the
//! anchor, see [`crate::policy`]) and the Authenticode publisher identity.
//!
//! Changing anything here changes who can ship code to every user. Do it
//! only in a reviewed commit, as docs/RELEASING.md describes.

use minisign_verify::PublicKey;

/// Release feed keys (`keys/release.pub`), trusted by every build.
const RELEASE_FEED_KEYS: &str = include_str!("../keys/release.pub");

/// Development feed key (`keys/dev.pub`): trusted **only by debug builds**,
/// for testing the update path with `cargo xtask dist` output. Its secret
/// half lives on a developer machine (`~/.config/detent-dev-keys/`), never
/// in the repo or CI. Not in the `update-test` build either, which must take
/// the same path as a release build (GitHub trust).
#[cfg(all(debug_assertions, not(feature = "update-test")))]
const DEV_FEED_KEYS: &str = include_str!("../keys/dev.pub");

/// A code-signing publisher identity. We pin the identity, not a
/// certificate: Artifact Signing certificates rotate every few days.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublisherIdentity {
    /// Subject common name of the signing (leaf) certificate.
    pub subject_cn: &'static str,
    /// Subject organization, when the CA puts one in (`None` = don't care).
    pub subject_o: Option<&'static str>,
    /// Common name of the issuing CA must start with this
    /// (e.g. `"Microsoft ID Verified CS"` for Artifact Signing).
    pub issuer_cn_prefix: &'static str,
}

/// Publisher identities accepted for release builds.
///
/// EMPTY until a signing certificate exists (Artifact Signing or SignPath
/// Foundation, see docs/RELEASING.md). While it and
/// [`RELEASE_THUMBPRINTS_SHA256`] are both empty, updates are trusted on the
/// feed key or the GitHub release alone ([`crate::policy`]); once either
/// lists something, Authenticode from that
/// publisher is required (the rule is in [`crate::authenticode`]).
///
/// Example for Azure Artifact Signing (fill in the validated name exactly as
/// it appears in the certificate subject):
///
/// ```text
/// PublisherIdentity {
///     subject_cn: "Jane Doe",
///     subject_o: Some("Jane Doe"),
///     issuer_cn_prefix: "Microsoft ID Verified CS",
/// }
/// ```
pub const RELEASE_PUBLISHERS: &[PublisherIdentity] = &[];

/// Optional extra pin: SHA-256 thumbprints (hex, any case) of specific leaf
/// certificates, for a long-lived OV certificate. Either list may match.
pub const RELEASE_THUMBPRINTS_SHA256: &[&str] = &[];

/// Parses minisign public key files: `untrusted comment:` lines, `#`
/// comments and blank lines are skipped; every other line is one base64 key.
pub(crate) fn parse_keys(text: &str) -> Result<Vec<PublicKey>, String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("untrusted comment:"))
        .map(|l| PublicKey::from_base64(l).map_err(|e| format!("bad key {l:?}: {e}")))
        .collect()
}

/// The feed keys this build trusts: the release key(s), plus the dev key in
/// debug builds. Public for tools such as the `update-selftest` example.
pub fn feed_keys() -> Result<Vec<PublicKey>, String> {
    #[allow(unused_mut, reason = "debug builds add the dev key")]
    let mut keys = parse_keys(RELEASE_FEED_KEYS)?;
    #[cfg(all(debug_assertions, not(feature = "update-test")))]
    keys.extend(parse_keys(DEV_FEED_KEYS)?);
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiled_in_key_files_parse() {
        assert!(parse_keys(RELEASE_FEED_KEYS).is_ok());
        assert!(feed_keys().is_ok());
    }

    #[test]
    fn parse_skips_comments() {
        let text = "untrusted comment: minisign public key\n# hi\n\nRWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3\n";
        assert_eq!(parse_keys(text).map(|k| k.len()), Ok(1));
        assert!(parse_keys("garbage").is_err());
    }
}
