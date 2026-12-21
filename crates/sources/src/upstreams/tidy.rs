//! Keeps the per-user upstream cache small ([`tidy`]).
//!
//! What stays between runs is small: AMD's and Intel's feeds, the OEMs'
//! lists and SDIO's indexes (about 30 MB together). Packs are deleted as
//! soon as they are sliced and bundles once installed, but a crash or a
//! cancelled download can leave either behind, and a pack is up to a few
//! GB. So, before a process's first scan:
//!
//! 1. Leftovers nothing is writing to any more (untouched for
//!    [`STALE_AFTER`]) are removed: `tmp/`, SDIO's `packs/` (but its
//!    `swarm.json`, which notices missing packs itself) and the intake
//!    folder when it is ours to list (on Windows only the helper can).
//! 2. If the cache is still larger than [`CACHE_CAP`], whole upstream
//!    folders that are not in use are removed, largest first; they are
//!    read again on the next scan.

use std::{
    fs,
    path::Path,
    time::{Duration, SystemTime},
};

/// Largest cache kept between runs.
pub const CACHE_CAP: u64 = 256 * 1024 * 1024;

/// A file untouched this long belongs to no running download.
pub const STALE_AFTER: Duration = Duration::from_secs(60 * 60);

/// Tidies `cache` (and `intake`, if it can be listed). Errors are ignored:
/// whatever could not be removed is tried again next time.
pub fn tidy(cache: &Path, intake: &Path) {
    tidy_at(cache, intake, SystemTime::now(), CACHE_CAP);
}

fn tidy_at(cache: &Path, intake: &Path, now: SystemTime, cap: u64) {
    let stale = |m: &fs::Metadata| {
        m.modified()
            .ok()
            .and_then(|t| now.duration_since(t).ok())
            .is_some_and(|age| age >= STALE_AFTER)
    };
    remove_stale(&cache.join("tmp"), &stale, &[]);
    remove_stale(&cache.join("sdio").join("packs"), &stale, &["swarm.json"]);
    remove_stale(intake, &stale, &[]);

    let Ok(entries) = fs::read_dir(cache) else {
        return;
    };
    let mut dirs: Vec<_> = entries
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| {
            let (size, busy) = walk(&e.path(), &|m| !stale(m));
            (e.path(), size, busy)
        })
        .collect();
    let mut total: u64 = dirs.iter().map(|(_, s, _)| s).sum();
    if total <= cap {
        return;
    }
    dirs.sort_by_key(|(_, s, _)| std::cmp::Reverse(*s));
    for (dir, size, busy) in dirs {
        if total <= cap {
            break;
        }
        if busy || dir.as_path() == intake {
            continue;
        }
        if fs::remove_dir_all(&dir).is_ok() {
            total = total.saturating_sub(size);
        }
    }
}

/// Removes `dir`'s entries for which `stale` holds (a folder: all of its
/// files), keeping the names in `keep`.
fn remove_stale(dir: &Path, stale: &dyn Fn(&fs::Metadata) -> bool, keep: &[&str]) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.filter_map(Result::ok) {
        let name = e.file_name();
        if keep
            .iter()
            .any(|k| name.to_str().is_some_and(|n| n.starts_with(k)))
        {
            continue;
        }
        let path = e.path();
        // symlink_metadata: a link is removed, never followed.
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            let (_, busy) = walk(&path, &|m| !stale(m));
            if !busy {
                let _ = fs::remove_dir_all(&path);
            }
        } else if stale(&meta) {
            let _ = fs::remove_file(&path);
        }
    }
}

/// The total size of the files under `dir`, and whether `busy` holds for
/// any of them. Links are not followed.
fn walk(dir: &Path, busy: &dyn Fn(&fs::Metadata) -> bool) -> (u64, bool) {
    let (mut size, mut any) = (0u64, false);
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        let Ok(entries) = fs::read_dir(&d) else {
            continue;
        };
        for e in entries.filter_map(Result::ok) {
            let Ok(meta) = fs::symlink_metadata(e.path()) else {
                continue;
            };
            if meta.is_dir() {
                todo.push(e.path());
            } else {
                size = size.saturating_add(meta.len());
                any |= busy(&meta);
            }
        }
    }
    (size, any)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    /// A fresh folder, removed when dropped.
    struct Scratch(std::path::PathBuf);
    impl Scratch {
        fn new(tag: &str) -> Self {
            let d = std::env::temp_dir().join(format!(
                "detent-tidy-{tag}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir_all(&d).unwrap();
            Self(d)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn file(path: &Path, len: u64) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let f = fs::File::create(path).unwrap();
        f.set_len(len).unwrap();
    }

    #[test]
    fn leftovers_go_once_nothing_writes_to_them() {
        let dir = Scratch::new("leftovers");
        let (cache, intake) = (dir.path().join("cache"), dir.path().join("intake"));
        file(&cache.join("tmp/slice-1/a.inf"), 10);
        file(&cache.join("tmp/b.part"), 10);
        file(&cache.join("sdio/packs/DP_LAN.7z"), 10);
        file(&cache.join("sdio/packs/swarm.json"), 10);
        file(&cache.join("sdio/indexes/DP_LAN.bin"), 10);
        file(&cache.join("intel/feed.json"), 10);
        file(&intake.join("abc.zip"), 10);

        // Just written: all of it may be in use.
        tidy_at(&cache, &intake, SystemTime::now(), CACHE_CAP);
        assert!(cache.join("tmp/b.part").is_file());
        assert!(cache.join("tmp/slice-1/a.inf").is_file());
        assert!(cache.join("sdio/packs/DP_LAN.7z").is_file());
        assert!(intake.join("abc.zip").is_file());

        // Later: the leftovers go, the cache stays.
        tidy_at(
            &cache,
            &intake,
            SystemTime::now() + STALE_AFTER + Duration::from_secs(1),
            CACHE_CAP,
        );
        assert!(!cache.join("tmp/b.part").exists());
        assert!(!cache.join("tmp/slice-1").exists());
        assert!(!cache.join("sdio/packs/DP_LAN.7z").exists());
        assert!(!intake.join("abc.zip").exists());
        assert!(cache.join("sdio/packs/swarm.json").is_file());
        assert!(cache.join("sdio/indexes/DP_LAN.bin").is_file());
        assert!(cache.join("intel/feed.json").is_file());
    }

    #[test]
    fn over_the_cap_the_largest_idle_upstream_goes() {
        let dir = Scratch::new("cap");
        let cache = dir.path().join("cache");
        let intake = cache.join("intake");
        file(&cache.join("sdio/indexes/a.bin"), 600);
        file(&cache.join("asus/list.json"), 300);
        file(&cache.join("intel/feed.json"), 200);
        file(&intake.join("x.zip"), 50);
        let later = SystemTime::now() + STALE_AFTER + Duration::from_secs(1);

        tidy_at(&cache, &intake, later, 2000);
        assert!(cache.join("sdio/indexes/a.bin").is_file(), "under the cap");

        tidy_at(&cache, &intake, later, 600);
        assert!(!cache.join("sdio").exists(), "largest first");
        assert!(cache.join("asus/list.json").is_file());
        assert!(cache.join("intel/feed.json").is_file());

        // In use (just written): kept even over the cap.
        file(&cache.join("sdio/indexes/a.bin"), 600);
        tidy_at(&cache, &intake, SystemTime::now(), 100);
        assert!(cache.join("sdio/indexes/a.bin").is_file());
    }

    #[cfg(unix)]
    #[test]
    fn links_are_removed_not_followed() {
        let dir = Scratch::new("links");
        let cache = dir.path().join("cache");
        let outside = dir.path().join("outside");
        file(&outside.join("keep.txt"), 10);
        fs::create_dir_all(cache.join("tmp")).unwrap();
        std::os::unix::fs::symlink(&outside, cache.join("tmp/link")).unwrap();
        let later = SystemTime::now() + STALE_AFTER + Duration::from_secs(1);
        tidy_at(&cache, &dir.path().join("intake"), later, 0);
        assert!(outside.join("keep.txt").is_file());
    }
}
