//! # detent-blocklist: drivers Detent refuses to install
//!
//! Two lists, both enforced by the elevated helper before every install
//! (THREAT_MODEL T3, docs/BLOCKLIST.md):
//!
//! - **Microsoft's vulnerable driver blocklist** ([`ms`]): the App Control
//!   policy Microsoft publishes, checked against the actual files of a
//!   driver package: Authenticode hashes ([`pe`]), version-resource names
//!   and version ranges, and signers ([`sig`]).
//! - **Detent's own list** ([`feed`]): bad driver/device pairs by hardware
//!   id, provider and version, signed with minisign; it feeds
//!   `detent_core::policy::Blocklist`.
//!
//! [`store::Store`] keeps the cached copies and refreshes them. This crate
//! is plain Rust: it reads files and bytes and has no network code of its
//! own ([`store::Fetch`] is the caller's).

#![cfg_attr(test, allow(clippy::unwrap_used))]

use std::path::Path;

use detent_core::policy::Blocklist;

mod der;
pub mod feed;
pub mod ms;
pub mod pe;
pub mod sig;
pub mod store;

pub use ms::{Hit, MsPolicy, ScanError};
pub use store::{Fetch, Snapshot, Store};

/// Detent's blocklist keys compiled into this build (`keys/blocklist.pub`).
/// Empty means the list is off.
///
/// # Errors
/// The key file has a line that is not a key (caught by a unit test).
pub fn compiled_keys() -> Result<Vec<minisign_verify::PublicKey>, String> {
    feed::parse_keys(include_str!("../keys/blocklist.pub"))
}

/// The folder in `%ProgramData%\Detent` where the helper caches both lists.
/// Everyone on the PC may read it; only administrators may write it.
pub const DIR: &str = "blocklist";

/// Detent's list as the helper last saved it in `dir`, verified again with
/// the compiled-in key, for frontends to leave blocked drivers out of their
/// offers without the network or the helper. Empty when the list is off,
/// missing or doesn't verify; the helper enforces the list either way.
#[must_use]
pub fn cached_detent_list(dir: &Path) -> Blocklist {
    let keys = compiled_keys().unwrap_or_default();
    if keys.is_empty() {
        return Blocklist::default();
    }
    store::read_cached_detent(dir, &keys)
        .ok()
        .flatten()
        .map(|(list, _)| list.blocklist)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #[test]
    fn compiled_in_key_file_parses() {
        assert!(super::compiled_keys().is_ok());
    }
}
