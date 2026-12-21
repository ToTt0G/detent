// SPDX-License-Identifier: GPL-3.0-or-later

//! An on-disk cache of page and API answers, so scanning twice does not ask
//! the services twice.
//!
//! Neither service sends `ETag`/`Last-Modified` on these pages, so entries
//! live for a fixed time ([`Ttl`]): a search for a day, an update's details
//! (which never change for one update id) for a month.
//!
//! The cache holds answers, not verdicts: everything read back goes through
//! the same parsers as a fresh answer, and download links are never cached.
//! It lives in the user's profile (`%LOCALAPPDATA%\Detent\cache`), which the
//! user can write, so **the elevated helper must not use it** (it re-asks
//! the services itself; pass `None` there). Writes are atomic (temp file +
//! rename); a damaged or foreign entry is ignored and overwritten.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use sha2::{Digest, Sha256};

/// How long entries are good for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ttl {
    /// Search results and lookups: new drivers appear daily.
    Day,
    /// Details of one catalog update: fixed for its update id.
    Month,
}

impl Ttl {
    fn duration(self) -> Duration {
        match self {
            Self::Day => Duration::from_secs(24 * 3600),
            Self::Month => Duration::from_secs(30 * 24 * 3600),
        }
    }
}

/// Largest body we keep.
const MAX_ENTRY_BYTES: usize = 8 * 1024 * 1024;

/// A cache folder, or none (always miss, never write).
#[derive(Debug, Clone, Default)]
pub struct Cache {
    dir: Option<PathBuf>,
}

/// `%LOCALAPPDATA%\Detent\cache` on Windows; `$XDG_CACHE_HOME/detent` or
/// `~/.cache/detent` elsewhere (development).
#[must_use]
pub fn default_dir() -> Option<PathBuf> {
    let env = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if cfg!(windows) {
        env("LOCALAPPDATA").map(|d| d.join("Detent").join("cache"))
    } else {
        env("XDG_CACHE_HOME")
            .or_else(|| env("HOME").map(|h| h.join(".cache")))
            .map(|d| d.join("detent"))
    }
}

impl Cache {
    /// A cache in `dir` (created when first written), or none.
    #[must_use]
    pub fn new(dir: Option<PathBuf>) -> Self {
        Self { dir }
    }

    fn path(&self, key: &str) -> Option<PathBuf> {
        let digest = Sha256::digest(key.as_bytes());
        let name: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
        Some(self.dir.as_ref()?.join(format!("{name}.txt")))
    }

    /// The body stored for `key` if it is younger than `ttl`.
    #[must_use]
    pub fn get(&self, key: &str, ttl: Ttl) -> Option<String> {
        self.get_at(key, ttl, SystemTime::now())
    }

    fn get_at(&self, key: &str, ttl: Ttl, now: SystemTime) -> Option<String> {
        let path = self.path(key)?;
        let meta = fs::symlink_metadata(&path).ok()?;
        if !meta.is_file() || meta.len() > (MAX_ENTRY_BYTES + 4096) as u64 {
            return None;
        }
        let text = fs::read_to_string(&path).ok()?;
        let (stored_key, rest) = text.split_once('\n')?;
        let (stamp, body) = rest.split_once('\n')?;
        if stored_key != key {
            return None;
        }
        let at = UNIX_EPOCH + Duration::from_secs(stamp.parse().ok()?);
        let age = now.duration_since(at).ok()?;
        (age < ttl.duration()).then(|| body.to_owned())
    }

    /// Stores `body` for `key`. Best effort: a cache that can't be written
    /// is just a cache miss next time.
    pub fn put(&self, key: &str, body: &str) {
        if body.len() > MAX_ENTRY_BYTES || key.contains('\n') {
            return;
        }
        let Some(path) = self.path(key) else { return };
        let _ = Self::write(&path, key, body);
    }

    fn write(path: &Path, key: &str, body: &str) -> std::io::Result<()> {
        let dir = path.parent().unwrap_or(Path::new("."));
        fs::create_dir_all(dir)?;
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        // Unique per write: two workers caching the same key at once must
        // not interleave their bytes in one temporary file.
        static WRITES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = WRITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = path.with_extension(format!("tmp{}-{n}", std::process::id()));
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            write!(f, "{key}\n{stamp}\n")?;
            f.write_all(body.as_bytes())?;
        }
        fs::rename(&tmp, path).inspect_err(|_| {
            let _ = fs::remove_file(&tmp);
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_expiry() {
        let dir = crate::extract::tests::temp_dir("cache");
        let c = Cache::new(Some(dir.clone()));
        assert_eq!(c.get("k", Ttl::Day), None);
        c.put("k", "line1\nline2");
        assert_eq!(c.get("k", Ttl::Day).as_deref(), Some("line1\nline2"));
        let later = SystemTime::now() + Duration::from_secs(2 * 24 * 3600);
        assert_eq!(c.get_at("k", Ttl::Day, later), None);
        assert!(c.get_at("k", Ttl::Month, later).is_some());
        // A damaged entry is a miss.
        fs::write(c.path("k").unwrap(), "garbage").unwrap();
        assert_eq!(c.get("k", Ttl::Day), None);
        // No folder: never stores.
        let none = Cache::new(None);
        none.put("k", "v");
        assert_eq!(none.get("k", Ttl::Day), None);
        let _ = fs::remove_dir_all(dir);
    }
}
