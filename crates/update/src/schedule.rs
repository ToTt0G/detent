//! When to check: silently in the background, at most once a day, never when
//! the user turned it off. The state file only holds two numbers.

use std::{
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

/// Minimum time between background checks.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// Persisted between runs (`%LOCALAPPDATA%\Detent\update-state.json`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// Unix seconds of the last completed check (success or not).
    pub last_check: u64,
    /// Newest signed feed timestamp seen: an older feed is a rollback or
    /// freeze attempt and is refused.
    pub newest_feed: u64,
}

/// Maximum bytes read from `update-state.json`.
const MAX_STATE_BYTES: u64 = 64 * 1024;

impl State {
    /// Loads the state; a missing or unreadable file is a fresh state.
    pub fn load(path: &Path) -> State {
        use std::io::Read as _;
        let Ok(f) = std::fs::File::open(path) else {
            return State::default();
        };
        let mut buf = Vec::new();
        if f.take(MAX_STATE_BYTES + 1).read_to_end(&mut buf).is_err()
            || buf.len() as u64 > MAX_STATE_BYTES
        {
            return State::default();
        }
        serde_json::from_slice(&buf).unwrap_or_default()
    }

    /// Saves the state (best effort is fine for the caller: worst case we
    /// check again sooner, or accept a feed as old as the last one seen).
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        use std::io::Write as _;
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_file_name(format!("update-state.{}.{seq}.tmp", std::process::id()));
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        let write = || -> std::io::Result<()> {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            drop(f);
            std::fs::rename(&tmp, path)
        };
        let r = write();
        if r.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        r
    }

    /// Is a background check due? `enabled` is the user's setting
    /// ("check for updates", on by default). A clock that went backwards
    /// counts as due, so a bad clock can't stop updates forever.
    pub fn due(&self, enabled: bool, now: SystemTime) -> bool {
        if !enabled {
            return false;
        }
        let now = unix(now);
        now < self.last_check || now - self.last_check >= CHECK_INTERVAL.as_secs()
    }
}

/// Unix seconds (0 before 1970).
pub fn unix(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daily_and_opt_out() {
        let t0 = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let fresh = State::default();
        assert!(fresh.due(true, t0));
        assert!(!fresh.due(false, t0));
        let s = State {
            last_check: 1_000_000,
            newest_feed: 0,
        };
        assert!(!s.due(true, t0 + Duration::from_secs(3600)));
        assert!(s.due(true, t0 + CHECK_INTERVAL));
        assert!(s.due(true, t0 - Duration::from_secs(10)));
    }

    #[test]
    fn load_save_round_trip() {
        let dir = std::env::temp_dir().join(format!("detent-update-test-{}", std::process::id()));
        let p = dir.join("s.json");
        let s = State {
            last_check: 5,
            newest_feed: 7,
        };
        assert!(s.save(&p).is_ok());
        assert_eq!(State::load(&p), s);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(State::load(&p), State::default());
    }
}
