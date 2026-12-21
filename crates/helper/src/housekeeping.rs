//! Keeps the helper's folders small: driver packages are large (a GPU
//! driver's bundle is about 1 GB), and disk space on the person's PC
//! matters.
//!
//! | Folder | Removed |
//! |---|---|
//! | `staging\<token>` of an installed driver | right after its install succeeds ([`remove_staged`]) |
//! | everything in `staging` | when the batch lock is released ([`ClearingLock`]): after every batch, rollback or restore, and after a request that was declined |
//! | everything in `staging`, at start-up | if no batch runs on the PC (the helper gets the batch lock) |
//! | `intake` files older than [`STALE_AFTER`], at start-up | always; then the oldest until the folder holds at most [`INTAKE_CAP_BYTES`] |
//!
//! Every write to staging happens while the PC-wide batch lock is held
//! (requests are resolved, batches run, rollbacks and restores happen only
//! under it), so whoever holds the lock may empty staging: nothing else
//! uses it. A failed install keeps its staged files until the batch ends,
//! because a retry installs them again without downloading.
//!
//! Detent removes its own bundles from the intake folder when a batch ends;
//! the helper removes what is left behind (Detent closed mid-batch, a
//! request never sent). People cannot list that folder, so they could not
//! find those files themselves.
//!
//! Nothing here follows a link: a link in either folder is removed as a
//! link, and what it points to is left alone.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime},
};

use crate::services::{BatchGuard, BatchLock};

/// Intake files older than this are leftovers.
pub const STALE_AFTER: Duration = Duration::from_secs(60 * 60);

/// The most the intake folder keeps after the start-up sweep: room for a
/// batch's fresh bundles (a GPU driver's is about 1 GB).
pub const INTAKE_CAP_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// What a sweep removed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Removed {
    /// Files and folders removed.
    pub entries: usize,
    /// Their size.
    pub bytes: u64,
}

impl Removed {
    fn add(&mut self, other: Self) {
        self.entries += other.entries;
        self.bytes += other.bytes;
    }
}

/// Size of `path` without following links (a link counts as nothing).
fn size_of(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() || is_reparse_point(&meta) {
        0
    } else if meta.is_dir() {
        fs::read_dir(path).map_or(0, |rd| {
            rd.flatten().map(|e| size_of(&e.path())).sum::<u64>()
        })
    } else {
        meta.len()
    }
}

#[cfg(windows)]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt as _;
    meta.file_attributes() & 0x400 != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

/// Removes one entry (a link as a link; `remove_dir_all` does not follow
/// links). Returns its size, or `None` if it could not be removed.
fn remove_entry(path: &Path) -> Option<u64> {
    let meta = fs::symlink_metadata(path).ok()?;
    let bytes = size_of(path);
    let removed = if meta.is_dir() && !meta.file_type().is_symlink() {
        fs::remove_dir_all(path)
    } else {
        // A file, a file link, or (Windows) a folder link: `remove_file`
        // refuses the last, `remove_dir` removes the link only.
        fs::remove_file(path).or_else(|_| fs::remove_dir(path))
    };
    removed.ok().map(|()| bytes)
}

/// Removes every entry in `dir` (the folder itself stays).
pub fn clear(dir: &Path) -> Removed {
    let mut out = Removed::default();
    let Ok(rd) = fs::read_dir(dir) else {
        return out;
    };
    for e in rd.flatten() {
        if let Some(bytes) = remove_entry(&e.path()) {
            out.add(Removed { entries: 1, bytes });
        }
    }
    out
}

/// Removes a staged driver: `staging\<token>`, and any `<token>.*` file a
/// download left (the archive it was unpacked from). A token that is not a
/// plain name is ignored.
pub fn remove_staged(staging: &Path, token: &str) -> Removed {
    let plain = !token.is_empty()
        && token != "."
        && token != ".."
        && !token.contains(['/', '\\', ':'])
        && Path::new(token).components().count() == 1;
    let mut out = Removed::default();
    if !plain {
        return out;
    }
    let Ok(rd) = fs::read_dir(staging) else {
        return out;
    };
    let prefix = format!("{token}.");
    for e in rd.flatten() {
        let name = e.file_name();
        let name = name.to_string_lossy();
        if (name == token || name.starts_with(&prefix))
            && let Some(bytes) = remove_entry(&e.path())
        {
            out.add(Removed { entries: 1, bytes });
        }
    }
    out
}

/// The start-up sweep of the intake folder: entries older than
/// [`STALE_AFTER`] (by last change), then the oldest until at most `cap`
/// bytes are left.
pub fn sweep_intake(intake: &Path, now: SystemTime, cap: u64) -> Removed {
    let mut out = Removed::default();
    let Ok(rd) = fs::read_dir(intake) else {
        return out;
    };
    // (changed, size, path) of what is kept.
    let mut kept: Vec<(SystemTime, u64, PathBuf)> = Vec::new();
    for e in rd.flatten() {
        let path = e.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let changed = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        // A time in the future (a changed clock) counts as now.
        let age = now.duration_since(changed).unwrap_or_default();
        if age > STALE_AFTER {
            if let Some(bytes) = remove_entry(&path) {
                out.add(Removed { entries: 1, bytes });
            }
        } else {
            kept.push((changed, size_of(&path), path));
        }
    }
    let mut total: u64 = kept.iter().map(|k| k.1).sum();
    kept.sort_by_key(|k| k.0);
    for (_, size, path) in kept {
        if total <= cap {
            break;
        }
        if let Some(bytes) = remove_entry(&path) {
            total = total.saturating_sub(size);
            out.add(Removed { entries: 1, bytes });
        }
    }
    out
}

/// The helper's start-up sweep (see the module docs). `lock` is the
/// PC-wide batch lock: staging is emptied only if no batch runs.
pub fn at_startup(staging: &Path, intake: &Path, lock: &dyn BatchLock) -> String {
    let mut parts = Vec::new();
    if let Some(guard) = lock.try_acquire() {
        let r = clear(staging);
        drop(guard);
        parts.push(format!("staging: {} removed, {} bytes", r.entries, r.bytes));
    } else {
        parts.push("staging: kept (a batch runs)".to_owned());
    }
    let r = sweep_intake(intake, SystemTime::now(), INTAKE_CAP_BYTES);
    parts.push(format!("intake: {} removed, {} bytes", r.entries, r.bytes));
    parts.join("; ")
}

/// A [`BatchLock`] whose guard empties the staging folder when it is
/// released, before the lock itself is (see the module docs).
pub struct ClearingLock {
    inner: Arc<dyn BatchLock>,
    staging: PathBuf,
}

impl ClearingLock {
    /// Wraps `inner`; its guards clear `staging`.
    #[must_use]
    pub fn new(inner: Arc<dyn BatchLock>, staging: PathBuf) -> Self {
        Self { inner, staging }
    }
}

impl std::fmt::Debug for ClearingLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClearingLock")
            .field("staging", &self.staging)
            .finish_non_exhaustive()
    }
}

/// Clears staging on drop, then releases the lock (fields drop after
/// `drop` runs).
struct ClearingGuard {
    staging: PathBuf,
    _inner: BatchGuard,
}

impl Drop for ClearingGuard {
    fn drop(&mut self) {
        let r = clear(&self.staging);
        if r.entries > 0 {
            crate::log::line(format!(
                "staging emptied: {} removed, {} bytes",
                r.entries, r.bytes
            ));
        }
    }
}

impl BatchLock for ClearingLock {
    fn try_acquire(&self) -> Option<BatchGuard> {
        let inner = self.inner.try_acquire()?;
        Some(Box::new(ClearingGuard {
            staging: self.staging.clone(),
            _inner: inner,
        }))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::services::ProcessBatchLock;

    fn temp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "detent-housekeeping-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn file(path: &Path, bytes: usize) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![0u8; bytes]).unwrap();
    }

    fn age(path: &Path, by: Duration) {
        let t = SystemTime::now() - by;
        fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(t)
            .unwrap();
    }

    #[test]
    fn a_staged_driver_is_removed_with_its_archive_only() {
        let dir = temp("staged");
        file(&dir.join("upstream-ab/display/a.inf"), 10);
        file(&dir.join("upstream-ab.zip"), 5);
        file(&dir.join("upstream-abc/a.inf"), 7);
        file(&dir.join("catalog-1/a.inf"), 3);
        let r = remove_staged(&dir, "upstream-ab");
        assert_eq!(
            r,
            Removed {
                entries: 2,
                bytes: 15
            }
        );
        assert!(!dir.join("upstream-ab").exists());
        assert!(dir.join("upstream-abc/a.inf").exists());
        assert!(dir.join("catalog-1/a.inf").exists());
        // Not a plain name: nothing.
        for bad in [
            "",
            ".",
            "..",
            "../catalog-1",
            "catalog-1/a.inf",
            "C:x",
            "a\\b",
        ] {
            assert_eq!(remove_staged(&dir, bad), Removed::default(), "{bad}");
        }
        assert!(dir.join("catalog-1/a.inf").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn releasing_the_lock_empties_staging() {
        let dir = temp("lock");
        let staging = dir.join("staging");
        let lock = ClearingLock::new(Arc::new(ProcessBatchLock::default()), staging.clone());
        let guard = lock.try_acquire().unwrap();
        file(&staging.join("nvidia-1/setup.inf"), 4);
        file(&staging.join("upstream-1.zip"), 4);
        // Held: a second batch can't start, staging is kept.
        assert!(lock.try_acquire().is_none());
        assert!(staging.join("nvidia-1/setup.inf").exists());
        drop(guard);
        assert!(staging.exists());
        assert_eq!(fs::read_dir(&staging).unwrap().count(), 0);
        // And the lock is free again.
        assert!(lock.try_acquire().is_some());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn start_up_clears_staging_only_when_no_batch_runs() {
        let dir = temp("startup");
        let (staging, intake) = (dir.join("staging"), dir.join("intake"));
        file(&staging.join("catalog-1/a.inf"), 4);
        file(&intake.join("fresh.zip"), 4);
        let lock = ProcessBatchLock::default();
        let held = lock.try_acquire().unwrap();
        let said = at_startup(&staging, &intake, &lock);
        assert!(said.contains("kept"), "{said}");
        assert!(staging.join("catalog-1/a.inf").exists());
        drop(held);
        let said = at_startup(&staging, &intake, &lock);
        assert!(said.contains("staging: 1 removed, 4 bytes"), "{said}");
        assert!(!staging.join("catalog-1").exists());
        // A fresh intake file stays.
        assert!(intake.join("fresh.zip").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn intake_leftovers_go_after_an_hour_then_the_oldest_over_the_cap() {
        let dir = temp("intake");
        let stale = dir.join("stale.zip");
        file(&stale, 100);
        age(&stale, STALE_AFTER + Duration::from_secs(60));
        let partial = dir.join("partial.zip.tmp");
        file(&partial, 50);
        age(&partial, Duration::from_secs(2 * 60 * 60));
        let (old, mid, new) = (
            dir.join("old.zip"),
            dir.join("mid.zip"),
            dir.join("new.zip"),
        );
        for (p, mins) in [(&old, 50), (&mid, 30), (&new, 1)] {
            file(p, 40);
            age(p, Duration::from_secs(mins * 60));
        }
        // 120 bytes are fresh; at most 80 may stay: the oldest goes.
        let r = sweep_intake(&dir, SystemTime::now(), 80);
        assert_eq!(
            r,
            Removed {
                entries: 3,
                bytes: 190
            }
        );
        assert!(!stale.exists() && !partial.exists() && !old.exists());
        assert!(mid.exists() && new.exists());
        // Under the cap, fresh files are kept.
        assert_eq!(
            sweep_intake(&dir, SystemTime::now(), INTAKE_CAP_BYTES),
            Removed::default()
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn links_are_removed_as_links() {
        let dir = temp("links");
        let outside = dir.join("outside");
        file(&outside.join("keep.txt"), 9);
        let staging = dir.join("staging");
        fs::create_dir_all(&staging).unwrap();
        std::os::unix::fs::symlink(&outside, staging.join("upstream-x")).unwrap();
        std::os::unix::fs::symlink(outside.join("keep.txt"), staging.join("f")).unwrap();
        let r = clear(&staging);
        assert_eq!(
            r,
            Removed {
                entries: 2,
                bytes: 0
            }
        );
        assert!(outside.join("keep.txt").exists());
        fs::remove_dir_all(&dir).unwrap();
    }
}
