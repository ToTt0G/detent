//! Detent's own blocklist: a small JSON file of bad driver/device pairs,
//! signed with minisign (Ed25519) by a key whose public half is compiled
//! into the helper (`keys/blocklist.pub`).
//!
//! ```json
//! {
//!   "format": 1,
//!   "serial": 3,
//!   "expires": "2027-06-30",
//!   "entries": [
//!     { "hardware_id_prefix": "PCI\\VEN_10EC&DEV_8168", "provider": "Realtek",
//!       "versions": ["10.0.0.0", "10.0.0.9"], "reason": "drops the link after sleep" }
//!   ]
//! }
//! ```
//!
//! Every entry needs a hardware-id prefix or a provider (an entry with
//! neither would block every driver); `versions` is an inclusive range and
//! may be left out. The signature covers the file's exact bytes, so the
//! serial and expiry are signed with the entries:
//!
//! - **serial** never goes down: a list with a lower serial than the one
//!   Detent already has, or the same serial with different bytes, is
//!   refused (rollback);
//! - **expires** stops a frozen list from looking current: an expired list
//!   is not taken as new, and the one in use is reported as expired (its
//!   entries still apply; blocking a known-bad driver is never wrong).

use detent_core::{
    policy::{BlockEntry, Blocklist},
    version::{DriverDate, DriverVersion},
};
use minisign_verify::{PublicKey, Signature};
use serde::Deserialize;

/// Largest list accepted.
pub const MAX_LIST: usize = 512 << 10;
/// Largest `.minisig` accepted.
pub const MAX_SIGNATURE: usize = 16 << 10;
const MAX_ENTRIES: usize = 10_000;
const MAX_REASON: usize = 300;
const FORMAT: u32 = 1;

/// Why a list was not accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FeedError {
    /// No public key is compiled in: the list is off.
    #[error("no blocklist key is compiled into this build")]
    NoKey,
    /// The list or its signature is too large.
    #[error("the blocklist or its signature is too large")]
    TooLarge,
    /// The signature is missing, malformed or from another key.
    #[error("the blocklist's signature is not valid ({0})")]
    BadSignature(String),
    /// Signed, but not a list this build reads.
    #[error("the blocklist could not be read ({0})")]
    Malformed(String),
    /// An older list than the one Detent has.
    #[error("the blocklist (serial {got}) is older than the one in use (serial {have})")]
    Rollback {
        /// The serial in use.
        have: u64,
        /// The serial offered.
        got: u64,
    },
    /// Past its expiry date.
    #[error("the blocklist expired on {0}")]
    Expired(String),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawList {
    format: u32,
    serial: u64,
    expires: DriverDate,
    entries: Vec<RawEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    #[serde(default)]
    hardware_id_prefix: Option<String>,
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    versions: Option<(DriverVersion, DriverVersion)>,
    reason: String,
}

/// A verified list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedList {
    /// Never goes down.
    pub serial: u64,
    /// The last day the list is current.
    pub expires: DriverDate,
    /// Its entries, for `detent_core::policy`.
    pub blocklist: Blocklist,
}

impl SignedList {
    /// Whether `today` is past the expiry date.
    #[must_use]
    pub fn expired(&self, today: DriverDate) -> bool {
        today > self.expires
    }
}

/// Parses the minisign public keys in `text` (one base64 key per line;
/// `#` comments, `untrusted comment:` lines and blank lines are skipped).
///
/// # Errors
/// A line is not a key.
pub fn parse_keys(text: &str) -> Result<Vec<PublicKey>, String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("untrusted comment:"))
        .map(|l| PublicKey::from_base64(l).map_err(|e| format!("bad key {l:?}: {e}")))
        .collect()
}

/// Verifies `signature` (a `.minisig` file) over `list` with one of `keys`,
/// then reads the list.
///
/// # Errors
/// See [`FeedError`]; the signature is checked before anything is parsed.
pub fn verify(list: &[u8], signature: &[u8], keys: &[PublicKey]) -> Result<SignedList, FeedError> {
    if keys.is_empty() {
        return Err(FeedError::NoKey);
    }
    if list.len() > MAX_LIST || signature.len() > MAX_SIGNATURE {
        return Err(FeedError::TooLarge);
    }
    let sig = std::str::from_utf8(signature)
        .map_err(|_| FeedError::BadSignature("not text".into()))
        .and_then(|s| Signature::decode(s).map_err(|e| FeedError::BadSignature(e.to_string())))?;
    let mut last = String::new();
    // Prehashed (Ed25519ph) signatures only: what `minisign -S` makes.
    if !keys.iter().any(|k| {
        k.verify(list, &sig, false)
            .map_err(|e| last = e.to_string())
            .is_ok()
    }) {
        return Err(FeedError::BadSignature(last));
    }
    parse(list)
}

fn parse(list: &[u8]) -> Result<SignedList, FeedError> {
    let bad = |why: String| FeedError::Malformed(why);
    let raw: RawList = serde_json::from_slice(list).map_err(|e| bad(e.to_string()))?;
    if raw.format != FORMAT {
        return Err(bad(format!(
            "format {} (this build reads {FORMAT})",
            raw.format
        )));
    }
    if raw.entries.len() > MAX_ENTRIES {
        return Err(bad("too many entries".into()));
    }
    let entries = raw
        .entries
        .into_iter()
        .enumerate()
        .map(|(i, e)| {
            let text = |s: Option<String>| s.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
            let hardware_id_prefix = text(e.hardware_id_prefix).map(|s| s.to_ascii_uppercase());
            let provider = text(e.provider);
            if hardware_id_prefix.is_none() && provider.is_none() {
                return Err(bad(format!(
                    "entry {i} names neither a hardware id nor a provider"
                )));
            }
            if e.versions.is_some_and(|(lo, hi)| lo > hi) {
                return Err(bad(format!("entry {i} has an empty version range")));
            }
            let reason = e.reason.trim().to_owned();
            if reason.is_empty()
                || reason.len() > MAX_REASON
                || reason.chars().any(char::is_control)
            {
                return Err(bad(format!("entry {i} has no usable reason")));
            }
            Ok(BlockEntry {
                hardware_id_prefix,
                provider,
                versions: e.versions,
                reason,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(SignedList {
        serial: raw.serial,
        expires: raw.expires,
        blocklist: Blocklist { entries },
    })
}

/// Whether a newly fetched list may replace the one in use (`have`, with
/// its exact bytes `have_bytes`).
///
/// # Errors
/// [`FeedError::Rollback`] or [`FeedError::Expired`].
pub fn accept(
    new: &SignedList,
    new_bytes: &[u8],
    have: Option<(&SignedList, &[u8])>,
    today: DriverDate,
) -> Result<(), FeedError> {
    if let Some((have, have_bytes)) = have
        && (new.serial < have.serial || (new.serial == have.serial && new_bytes != have_bytes))
    {
        return Err(FeedError::Rollback {
            have: have.serial,
            got: new.serial,
        });
    }
    if new.expired(today) {
        return Err(FeedError::Expired(format_date(new.expires)));
    }
    Ok(())
}

fn format_date(d: DriverDate) -> String {
    let (y, m, day) = d.ymd();
    format!("{y:04}-{m:02}-{day:02}")
}

/// The UTC date of a Unix time.
#[must_use]
pub fn date_of_unix(secs: u64) -> DriverDate {
    // Howard Hinnant's civil_from_days.
    let z = i64::try_from(secs / 86_400).unwrap_or(i64::MAX / 2) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let narrow = |v: i64| u8::try_from(v).unwrap_or(1);
    DriverDate::new(
        u16::try_from(year).unwrap_or(9999),
        narrow(month),
        narrow(day),
    )
    .unwrap_or_else(|_| DriverDate::new(9999, 12, 31).unwrap_or_else(|_| unreachable!()))
}

#[cfg(test)]
pub(crate) mod tests;
