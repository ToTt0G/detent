//! The shelf: bundle files in `<data>/shelf/`, and what may be deleted.
//!
//! A bundle is **pinned** while some subscriber's plan holds the offer it
//! was fetched for. Garbage collection ([`collect`]):
//!
//! 1. Pinned bundles are never deleted. Their `last_used` is refreshed, so
//!    the grace period counts from the moment a bundle stops being pinned
//!    (or was last downloaded).
//! 2. Unpinned bundles unused for longer than the grace period are deleted.
//! 3. If the shelf is still over its quota, unpinned bundles are deleted
//!    least recently used first until it fits.
//! 4. If pinned bundles alone exceed the quota, nothing more can go; the
//!    status page reports it and the depot stops fetching new bundles until
//!    there is room.

use std::{collections::HashSet, path::Path};

use crate::store::BundleRow;

/// What one collection pass decided.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Collection {
    /// Bundles to delete (SHA-256).
    pub delete: Vec<String>,
    /// Bytes on the shelf after the deletions.
    pub bytes_after: u64,
    /// Bytes pinned bundles take.
    pub pinned_bytes: u64,
    /// Pinned bundles alone exceed the quota.
    pub over_quota: bool,
}

/// Decides which bundles to delete. `now` and `last_used` are Unix seconds.
#[must_use]
pub fn collect(
    bundles: &[BundleRow],
    pinned: &HashSet<String>,
    now: i64,
    grace_secs: i64,
    quota: u64,
) -> Collection {
    let mut out = Collection::default();
    let mut keep: Vec<&BundleRow> = Vec::new();
    for b in bundles {
        if pinned.contains(&b.sha256) {
            out.pinned_bytes += b.size_bytes;
            out.bytes_after += b.size_bytes;
        } else if now.saturating_sub(b.last_used) > grace_secs {
            out.delete.push(b.sha256.clone());
        } else {
            out.bytes_after += b.size_bytes;
            keep.push(b);
        }
    }
    keep.sort_by(|a, b| (a.last_used, &a.sha256).cmp(&(b.last_used, &b.sha256)));
    for b in keep {
        if out.bytes_after <= quota {
            break;
        }
        out.delete.push(b.sha256.clone());
        out.bytes_after -= b.size_bytes;
    }
    out.over_quota = out.pinned_bytes > quota;
    out
}

/// Whether `s` is a bundle name: 64 lowercase hex digits.
#[must_use]
pub fn is_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// At start: deletes partial writes and files the database does not know
/// in `shelf`, and returns the known bundles whose file is gone (the caller
/// forgets them).
pub fn reconcile(shelf: &Path, known: &[BundleRow]) -> std::io::Result<Vec<String>> {
    std::fs::create_dir_all(shelf)?;
    let known_set: HashSet<&str> = known.iter().map(|b| b.sha256.as_str()).collect();
    let mut present = HashSet::new();
    for e in std::fs::read_dir(shelf)? {
        let e = e?;
        let name = e.file_name();
        let name = name.to_string_lossy();
        let sha = name.strip_suffix(".zip").filter(|s| is_sha256(s));
        match sha {
            Some(s) if known_set.contains(s) && e.file_type()?.is_file() => {
                present.insert(s.to_owned());
            }
            _ => {
                let p = e.path();
                let r = if e.file_type()?.is_dir() {
                    std::fs::remove_dir_all(&p)
                } else {
                    std::fs::remove_file(&p)
                };
                if let Err(err) = r {
                    tracing::warn!("shelf: could not remove {}: {err}", p.display());
                } else {
                    tracing::info!("shelf: removed stray {}", p.display());
                }
            }
        }
    }
    Ok(known
        .iter()
        .filter(|b| !present.contains(&b.sha256))
        .map(|b| b.sha256.clone())
        .collect())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn b(sha: &str, size: u64, last_used: i64) -> BundleRow {
        BundleRow {
            sha256: sha.into(),
            size_bytes: size,
            offer_id: format!("sdio:{sha}"),
            last_used,
        }
    }

    fn pins(s: &[&str]) -> HashSet<String> {
        s.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn grace_period_then_lru() {
        let bundles = [
            b("pinned-old", 50, 0),
            b("stale", 10, 0),
            b("recent-a", 30, 900),
            b("recent-b", 30, 950),
        ];
        // Grace 500 s at t=1000: `stale` goes; `pinned-old` never does.
        let c = collect(&bundles, &pins(&["pinned-old"]), 1000, 500, 1_000);
        assert_eq!(c.delete, ["stale"]);
        assert_eq!(c.bytes_after, 110);
        assert!(!c.over_quota);
        // Quota 85: the least recently used unpinned bundle goes too.
        let c = collect(&bundles, &pins(&["pinned-old"]), 1000, 500, 85);
        assert_eq!(c.delete, ["stale", "recent-a"]);
        assert_eq!(c.bytes_after, 80);
        // Quota 40: pinned alone exceed it; every unpinned goes, pinned stays.
        let c = collect(&bundles, &pins(&["pinned-old"]), 1000, 500, 40);
        assert_eq!(c.delete, ["stale", "recent-a", "recent-b"]);
        assert_eq!(
            (c.bytes_after, c.pinned_bytes, c.over_quota),
            (50, 50, true)
        );
    }

    #[test]
    fn reconcile_removes_strays_and_reports_missing() {
        let d = tempfile::tempdir().unwrap();
        let a = "a".repeat(64);
        let gone = "b".repeat(64);
        std::fs::write(d.path().join(format!("{a}.zip")), b"x").unwrap();
        std::fs::write(d.path().join(".partial-123.zip"), b"x").unwrap();
        std::fs::write(d.path().join(format!("{}.zip", "c".repeat(64))), b"x").unwrap();
        let missing = reconcile(d.path(), &[b(&a, 1, 0), b(&gone, 1, 0)]).unwrap();
        assert_eq!(missing, [gone]);
        let left: Vec<_> = std::fs::read_dir(d.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(left, [format!("{a}.zip")]);
    }
}
