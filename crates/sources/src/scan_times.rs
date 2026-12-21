// SPDX-License-Identifier: GPL-3.0-or-later

//! How long a scan still needs, from how long each source took on this PC
//! before (`cache\scan-times.json` beside the settings file). A PC without
//! history starts from typical times.
//!
//! The Update Catalog never counts: the scan ends without it.

use std::path::{Path, PathBuf};

use detent_core::device::SourceKind;
use serde::{Deserialize, Serialize};

/// Scans remembered per source.
const KEEP: usize = 5;

/// Longest time worth remembering (a PC that slept during a scan).
const MAX_SECS: f64 = 600.0;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Entry {
    source: SourceKind,
    /// Seconds, oldest first.
    secs: Vec<f64>,
}

/// How long each source took in the last few scans.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanTimes {
    sources: Vec<Entry>,
}

impl ScanTimes {
    /// Where the times are kept. `None`: no settings folder.
    #[must_use]
    pub fn default_path() -> Option<PathBuf> {
        crate::scan::page_cache("scan-times.json")
    }

    /// Reads `path`; a missing or damaged file is no history.
    #[must_use]
    pub fn load(path: &Path) -> Self {
        std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// Writes `path`, creating its folder.
    ///
    /// # Errors
    /// The write failed.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(path, serde_json::to_vec(self)?)
    }

    /// `source` answered after `secs`.
    pub fn record(&mut self, source: SourceKind, secs: f64) {
        if !(0.0..=MAX_SECS).contains(&secs) {
            return;
        }
        let i = self
            .sources
            .iter()
            .position(|e| e.source == source)
            .unwrap_or_else(|| {
                self.sources.push(Entry {
                    source,
                    secs: Vec::new(),
                });
                self.sources.len() - 1
            });
        let s = &mut self.sources[i].secs;
        s.push(secs);
        let extra = s.len().saturating_sub(KEEP);
        s.drain(..extra);
    }

    /// Seconds `source` usually takes: the lower median here, so one slow
    /// scan (the first one downloads SDIO's index) doesn't stick.
    #[must_use]
    pub fn expected(&self, source: SourceKind) -> f64 {
        let mut v: Vec<f64> = self
            .sources
            .iter()
            .find(|e| e.source == source)
            .map(|e| e.secs.iter().copied().filter(|s| s.is_finite()).collect())
            .unwrap_or_default();
        v.sort_by(f64::total_cmp);
        match v.len() {
            0 => typical(source),
            n => v[(n - 1) / 2],
        }
    }

    /// Seconds until the last of `pending` answers, `elapsed` seconds after
    /// they were asked. `None` once they have all taken longer than usual:
    /// then nobody knows.
    #[must_use]
    pub fn remaining(&self, pending: &[SourceKind], elapsed: f64) -> Option<f64> {
        pending
            .iter()
            .filter(|&&k| k != SourceKind::Catalog)
            .map(|&k| self.expected(k) - elapsed)
            .max_by(f64::total_cmp)
            .filter(|s| *s > 0.0)
    }
}

/// A first scan's times, measured on a real PC.
fn typical(source: SourceKind) -> f64 {
    match source {
        SourceKind::WindowsUpdate => 25.0,
        SourceKind::Upstream => 60.0,
        SourceKind::Depot => 8.0,
        SourceKind::Pack => 15.0,
        SourceKind::Nvidia | SourceKind::Catalog => 5.0,
    }
}

/// `~40 s left`, in steps of 5 s, then of a minute.
#[must_use]
pub fn left_text(secs: f64) -> String {
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "clamped to a small positive number"
    )]
    let s = secs.clamp(0.0, MAX_SECS).ceil() as u64;
    match s {
        0..=5 => "<5 s left".into(),
        6..=60 => format!("~{} s left", s.div_ceil(5) * 5),
        _ => format!("~{} min left", s.div_ceil(60)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_slowest_source_still_searching_decides() {
        let t = ScanTimes::default();
        let all = [
            SourceKind::WindowsUpdate,
            SourceKind::Catalog,
            SourceKind::Upstream,
        ];
        assert_eq!(t.remaining(&all, 0.0), Some(60.0));
        assert_eq!(t.remaining(&all, 40.0), Some(20.0));
        assert_eq!(t.remaining(&all[..2], 5.0), Some(20.0));
        // The scan ends without the catalog.
        assert_eq!(t.remaining(&[SourceKind::Catalog], 0.0), None);
        // Longer than usual: no guess.
        assert_eq!(t.remaining(&all, 61.0), None);
    }

    #[test]
    fn it_learns_and_one_slow_scan_does_not_stick() {
        let mut t = ScanTimes::default();
        t.record(SourceKind::Upstream, 62.0);
        assert_eq!(t.expected(SourceKind::Upstream), 62.0);
        t.record(SourceKind::Upstream, 16.0);
        assert_eq!(t.expected(SourceKind::Upstream), 16.0);
        for _ in 0..9 {
            t.record(SourceKind::Upstream, 20.0);
        }
        assert_eq!(t.sources[0].secs.len(), KEEP);
        assert_eq!(t.expected(SourceKind::Upstream), 20.0);
        // A night asleep is not a scan time.
        t.record(SourceKind::Upstream, 30_000.0);
        t.record(SourceKind::Upstream, f64::NAN);
        assert_eq!(t.expected(SourceKind::Upstream), 20.0);
    }

    #[test]
    fn it_survives_a_round_trip_and_a_damaged_file() {
        let dir = std::env::temp_dir().join(format!("detent-scan-times-{}", std::process::id()));
        let path = dir.join("cache").join("scan-times.json");
        let mut t = ScanTimes::default();
        t.record(SourceKind::WindowsUpdate, 21.5);
        t.save(&path).unwrap();
        assert_eq!(ScanTimes::load(&path), t);
        std::fs::write(&path, "{ nope").unwrap();
        assert_eq!(ScanTimes::load(&path), ScanTimes::default());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_words() {
        for (s, want) in [
            (0.2, "<5 s left"),
            (5.0, "<5 s left"),
            (5.1, "~10 s left"),
            (37.0, "~40 s left"),
            (60.0, "~60 s left"),
            (61.0, "~2 min left"),
        ] {
            assert_eq!(left_text(s), want, "{s}");
        }
    }
}
