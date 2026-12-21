//! Honest, coarse time estimates (SPEC §7.5).
//!
//! `remaining = pipelined(remaining bytes / measured throughput, typical install
//! seconds per category)`. Downloads overlap installs, so each item's install
//! can start no earlier than its download finishes; installs are sequential.
//!
//! Rules:
//! - Until throughput is measured (and bytes remain), the estimate is
//!   [`Eta::Measuring`] (the UI shows `–`).
//! - The estimate **never rises** unless [`EtaEstimator::work_added`] was called
//!   (more drivers, a retry). If reality is slower, it stalls at `<1 min`
//!   rather than jumping up.
//! - Text: `<1 min` under 55 s; `~N min` (nearest 5 above 20 min); `~N h` from 55 min.
//!
//! Time is passed in by the caller as a monotonic `Duration` since some origin,
//! so this is deterministic and testable. Hiding for the first 650 ms and the
//! 350 ms hold before a new text shows are UI concerns.

use std::{fmt, time::Duration};

use serde::{Deserialize, Serialize};

use crate::category::Category;

/// Typical install seconds per category (from the prototype; refine with real data).
#[must_use]
pub fn install_prior_secs(category: Category) -> f64 {
    match category {
        Category::Display => 150.0,
        Category::Audio | Category::Storage => 30.0,
        Category::Network | Category::Bluetooth | Category::Printers => 20.0,
        Category::Sensors | Category::Usb | Category::Other => 15.0,
        Category::System | Category::Input => 10.0,
    }
}

/// One remaining item, in install order.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Remaining {
    /// Bytes still to download (0 once downloaded).
    pub bytes_left: u64,
    /// Install seconds still to go (prior, minus elapsed if installing).
    pub install_secs: f64,
}

/// An estimate.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "secs")]
pub enum Eta {
    /// Not enough data yet.
    Measuring,
    /// Seconds remaining.
    Remaining(u64),
    /// Nothing left.
    Done,
}

/// The coarse text forms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "unit", content = "n")]
pub enum EtaText {
    /// `–`
    Measuring,
    /// `<1 min`
    UnderAMinute,
    /// `~N min`
    Minutes(u32),
    /// `~N h`
    Hours(u32),
    /// Nothing shown.
    Done,
}

impl Eta {
    /// Rounded for display.
    #[must_use]
    pub fn text(self) -> EtaText {
        match self {
            Self::Measuring => EtaText::Measuring,
            Self::Done => EtaText::Done,
            Self::Remaining(s) if s < 55 => EtaText::UnderAMinute,
            Self::Remaining(s) if s < 55 * 60 => {
                let m = (s.saturating_add(30) / 60).max(1);
                let m = if m > 20 { (m + 2) / 5 * 5 } else { m };
                EtaText::Minutes(u32::try_from(m).unwrap_or(u32::MAX))
            }
            Self::Remaining(s) => EtaText::Hours(
                u32::try_from((s.saturating_add(1800) / 3600).max(1)).unwrap_or(u32::MAX),
            ),
        }
    }
}

impl fmt::Display for EtaText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Measuring => f.write_str("–"),
            Self::UnderAMinute => f.write_str("<1 min"),
            Self::Minutes(n) => write!(f, "~{n} min"),
            Self::Hours(n) => write!(f, "~{n} h"),
            Self::Done => Ok(()),
        }
    }
}

impl fmt::Display for Eta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.text().fmt(f)
    }
}

/// Stateful estimator: measures throughput and enforces "never rises".
#[derive(Debug, Clone, Default)]
pub struct EtaEstimator {
    throughput: Option<f64>,
    sample: Option<(Duration, u64)>,
    shown: Option<(Duration, f64)>,
}

/// Minimum spacing between throughput samples.
const SAMPLE_SPACING: Duration = Duration::from_millis(500);
/// EWMA weight of the newest sample.
const ALPHA: f64 = 0.3;

impl EtaEstimator {
    /// A fresh estimator.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds the total bytes downloaded so far (across all parallel downloads).
    pub fn observe_downloaded(&mut self, now: Duration, total_downloaded: u64) {
        match self.sample {
            None => self.sample = Some((now, total_downloaded)),
            Some((t0, b0)) if total_downloaded < b0 => {
                // A download was dropped/reset: rebase.
                self.sample = Some((now, total_downloaded));
                let _ = t0;
            }
            Some((t0, b0)) => {
                let dt = now.saturating_sub(t0);
                if dt < SAMPLE_SPACING {
                    return;
                }
                #[allow(
                    clippy::cast_precision_loss,
                    reason = "byte counts fit f64 precisely enough"
                )]
                let rate = (total_downloaded - b0) as f64 / dt.as_secs_f64();
                self.throughput = Some(match self.throughput {
                    None => rate,
                    Some(prev) => prev + ALPHA * (rate - prev),
                });
                self.sample = Some((now, total_downloaded));
            }
        }
    }

    /// Sets throughput directly (e.g. from the previous session).
    pub fn seed_throughput(&mut self, bytes_per_sec: f64) {
        if bytes_per_sec.is_finite() && bytes_per_sec > 0.0 {
            self.throughput = Some(bytes_per_sec);
        }
    }

    /// Measured aggregate throughput, bytes/second.
    #[must_use]
    pub fn throughput(&self) -> Option<f64> {
        self.throughput
    }

    /// Work was added (drivers added, a retry): the next estimate may rise.
    pub fn work_added(&mut self) {
        self.shown = None;
    }

    /// The raw pipelined estimate in seconds, or `None` if throughput is needed but unknown.
    #[must_use]
    pub fn raw_secs(&self, items: &[Remaining]) -> Option<f64> {
        let mut dl_done = 0.0_f64;
        let mut finish = 0.0_f64;
        for it in items {
            if it.bytes_left > 0 {
                let bps = self.throughput.filter(|t| *t > 0.0)?;
                #[allow(
                    clippy::cast_precision_loss,
                    reason = "byte counts fit f64 precisely enough"
                )]
                let secs = it.bytes_left as f64 / bps;
                dl_done += secs;
            }
            finish = finish.max(dl_done) + it.install_secs.max(0.0);
        }
        Some(finish)
    }

    /// The estimate to show now.
    pub fn estimate(&mut self, now: Duration, items: &[Remaining]) -> Eta {
        if items.is_empty() {
            self.shown = None;
            return Eta::Done;
        }
        let Some(raw) = self.raw_secs(items).filter(|r| r.is_finite()) else {
            return Eta::Measuring;
        };
        let secs = match self.shown {
            Some((at, prev)) => raw.min((prev - now.saturating_sub(at).as_secs_f64()).max(0.0)),
            None => raw,
        };
        self.shown = Some((now, secs));
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "secs >= 0, rounded"
        )]
        Eta::Remaining(secs.round() as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn text_rounding() {
        let t = |secs| Eta::Remaining(secs).text().to_string();
        assert_eq!(t(0), "<1 min");
        assert_eq!(t(54), "<1 min");
        assert_eq!(t(55), "~1 min");
        assert_eq!(t(170), "~3 min");
        assert_eq!(t(20 * 60), "~20 min");
        assert_eq!(t(23 * 60), "~25 min");
        assert_eq!(t(22 * 60), "~20 min");
        assert_eq!(t(54 * 60), "~55 min");
        assert_eq!(t(55 * 60), "~1 h");
        assert_eq!(t(150 * 60), "~3 h");
        assert_eq!(Eta::Measuring.to_string(), "–");
        assert_eq!(Eta::Done.to_string(), "");
        assert_eq!(Eta::Remaining(u64::MAX).text(), EtaText::Hours(u32::MAX));
    }

    #[test]
    fn measuring_until_throughput_known() {
        let mut e = EtaEstimator::new();
        let items = [Remaining {
            bytes_left: 1000,
            install_secs: 10.0,
        }];
        assert_eq!(e.estimate(s(0), &items), Eta::Measuring);
        e.observe_downloaded(s(0), 0);
        e.observe_downloaded(s(1), 100);
        assert_eq!(e.throughput(), Some(100.0));
        // 900 bytes left at 100 B/s = 9 s, then 10 s install.
        let items = [Remaining {
            bytes_left: 900,
            install_secs: 10.0,
        }];
        assert_eq!(e.estimate(s(1), &items), Eta::Remaining(19));
    }

    #[test]
    fn installs_only_needs_no_throughput() {
        let mut e = EtaEstimator::new();
        let items = [Remaining {
            bytes_left: 0,
            install_secs: 30.0,
        }];
        assert_eq!(e.estimate(s(0), &items), Eta::Remaining(30));
        assert_eq!(e.estimate(s(0), &[]), Eta::Done);
    }

    #[test]
    fn downloads_overlap_installs() {
        let mut e = EtaEstimator::new();
        e.seed_throughput(1_000_000.0); // 1 MB/s
        // Small driver: 2 s download, 10 s install. Big: 60 s download, 150 s install.
        let items = [
            Remaining {
                bytes_left: 2_000_000,
                install_secs: 10.0,
            },
            Remaining {
                bytes_left: 60_000_000,
                install_secs: 150.0,
            },
        ];
        // small installs 2..12 while big downloads until 62; big installs 62..212.
        assert_eq!(e.raw_secs(&items), Some(212.0));
    }

    #[test]
    fn never_rises_unless_work_added() {
        let mut e = EtaEstimator::new();
        e.seed_throughput(100.0);
        let a = [Remaining {
            bytes_left: 6000,
            install_secs: 0.0,
        }];
        assert_eq!(e.estimate(s(0), &a), Eta::Remaining(60));
        // Throughput collapses: raw would be 120 s, but the shown value only falls.
        e.seed_throughput(50.0);
        assert_eq!(e.estimate(s(10), &a), Eta::Remaining(50));
        assert_eq!(e.estimate(s(70), &a), Eta::Remaining(0));
        assert_eq!(e.estimate(s(70), &a).text(), EtaText::UnderAMinute);
        // Adding work allows a rise.
        e.work_added();
        assert_eq!(e.estimate(s(71), &a), Eta::Remaining(120));
    }

    #[test]
    fn throughput_ewma_and_rebase() {
        let mut e = EtaEstimator::new();
        e.observe_downloaded(s(0), 0);
        e.observe_downloaded(Duration::from_millis(100), 999); // too soon: ignored
        e.observe_downloaded(s(1), 1000);
        e.observe_downloaded(s(2), 3000); // 2000 B/s -> 1000 + 0.3*1000
        assert_eq!(e.throughput(), Some(1300.0));
        e.observe_downloaded(s(3), 10); // dropped download: rebase, keep throughput
        assert_eq!(e.throughput(), Some(1300.0));
    }

    #[test]
    fn priors_cover_every_category() {
        for c in Category::ALL {
            assert!(install_prior_secs(c) > 0.0);
        }
    }
}
