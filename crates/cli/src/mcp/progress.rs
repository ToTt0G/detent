//! MCP progress: what a running tool says, and the heartbeat that repeats it.
//!
//! Many clients give up on a call after about a minute without progress, and a
//! slow source, a person who hasn't seen Detent's window or a graphics driver
//! can be silent for longer. So the current message is sent again every
//! [`HEARTBEAT_EVERY`], with a slightly higher progress each time (MCP
//! requires it to rise with every notification).

use std::{
    collections::HashMap,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use crate::{
    ops::SearchProgress,
    views::{InstallEventJson, ItemStateJson, sanitize_untrusted},
};

/// One progress notification: `progress` of `total`, and what is happening.
#[derive(Debug, Clone, PartialEq)]
pub struct ProgressUpdate {
    pub progress: f64,
    pub total: f64,
    pub message: String,
}

/// Where a tool's progress goes (an MCP peer, or a test).
pub type ProgressSink = Box<dyn FnMut(ProgressUpdate) + Send>;

/// How often a silent tool repeats its message.
pub const HEARTBEAT_EVERY: Duration = Duration::from_secs(10);

/// Heartbeats stay below the last real progress plus this. Real steps are at
/// least 0.05 apart ([`InstallProgress`]), so a heartbeat never reaches one.
const CREEP: f64 = 0.04;

#[allow(clippy::cast_precision_loss, reason = "counts of sources and drivers")]
fn count(n: usize) -> f64 {
    n as f64
}

/// What to say as a search goes on: sources done, out of all of them.
#[must_use]
pub fn search_progress(p: &SearchProgress) -> ProgressUpdate {
    let sources = format!("({} of {} sources done)", p.done, p.total);
    ProgressUpdate {
        progress: count(p.done),
        total: count(p.total),
        message: if p.waiting.is_empty() {
            format!("Comparing drivers {sources}")
        } else if let Some(detail) = &p.detail {
            format!("Searching {} — {detail} {sources}", p.waiting.join(", "))
        } else {
            format!("Searching {} {sources}", p.waiting.join(", "))
        },
    }
}

/// Turns install events into progress updates: drivers done, out of the
/// plan's. An automatic retry counts as one more driver.
#[derive(Debug, Default)]
pub struct InstallProgress {
    names: HashMap<String, String>,
    share: HashMap<String, f64>,
    /// Finished before the current tries: a search, failed first tries.
    before: f64,
    total: f64,
    sent: Option<f64>,
    /// Said that a prepared driver waits for the confirmation.
    waiting: bool,
}

const CONFIRM: &str = "Waiting for confirmation in Detent's window";

impl InstallProgress {
    /// Counts on from `before` finished steps (the search's sources).
    #[must_use]
    pub fn after(before: f64) -> Self {
        Self {
            before,
            ..Self::default()
        }
    }

    /// The update to send for `e`, if any. Its progress is higher than the
    /// last one's, or the same when only the message or the total changed
    /// (the plan, a retry; [`Rising`] lifts those).
    pub fn on(&mut self, e: &InstallEventJson) -> Option<ProgressUpdate> {
        let mut same_progress = false;
        let message = match e {
            InstallEventJson::Plan { items, .. } => {
                self.names = items
                    .iter()
                    .map(|i| (i.id.clone(), i.device_name.clone()))
                    .collect();
                self.total = self.before + count(items.len());
                same_progress = true;
                CONFIRM.to_owned()
            }
            // Vendor drivers and driver packs are prepared first; then they
            // queue again while Detent's window asks.
            InstallEventJson::Item {
                id,
                state: ItemStateJson::Queued,
                failures: 0,
                ..
            } if self.share.get(id).is_some_and(|s| *s > 0.0) => {
                same_progress = true;
                self.waiting = true;
                CONFIRM.to_owned()
            }
            InstallEventJson::Retrying { id } => {
                // Without this, a last driver tried again would sit at the
                // total, where no heartbeat can be sent.
                let first_try = self.share.insert(id.clone(), 0.0).unwrap_or(0.0);
                self.before += first_try;
                self.total += first_try;
                same_progress = true;
                format!("Trying again: {}", self.name(id))
            }
            InstallEventJson::Item { id, state, .. } => {
                let (share, verb) = match state {
                    ItemStateJson::Queued => (0.0, "Waiting for"),
                    ItemStateJson::Downloading => (0.05, "Downloading"),
                    ItemStateJson::Verifying => (0.45, "Checking"),
                    ItemStateJson::Ready => (0.5, "Downloaded"),
                    ItemStateJson::Installing => (0.6, "Installing"),
                    ItemStateJson::Done => (1.0, "Installed"),
                    ItemStateJson::Failed => (1.0, "Failed:"),
                    ItemStateJson::Cancelled => (1.0, "Cancelled:"),
                };
                let s = self.share.entry(id.clone()).or_insert(0.0);
                *s = s.max(share);
                if !matches!(state, ItemStateJson::Queued) {
                    same_progress = std::mem::take(&mut self.waiting);
                }
                format!("{verb} {}", self.name(id))
            }
            _ => return None,
        };
        let progress = self.before + self.share.values().sum::<f64>();
        if !same_progress && self.sent.is_some_and(|p| progress <= p) {
            return None;
        }
        self.sent = Some(progress);
        Some(ProgressUpdate {
            progress,
            total: self.total,
            message,
        })
    }

    fn name(&self, id: &str) -> String {
        sanitize_untrusted(self.names.get(id).map_or(id, String::as_str))
    }
}

/// Makes every notification's progress higher than the one before, without
/// ever passing the total or a real step still to come.
#[derive(Debug, Default)]
pub struct Rising {
    /// The last real step (with the current message and total).
    last: Option<ProgressUpdate>,
    /// Progress of the last notification.
    sent: f64,
    beats: f64,
}

impl Rising {
    /// A real step. One that only changes the message or the total is sent as
    /// a heartbeat, or not at all when there is no room below the total.
    pub fn step(&mut self, u: ProgressUpdate) -> Option<ProgressUpdate> {
        match &mut self.last {
            Some(last) if u.progress <= self.sent => {
                last.total = u.total;
                last.message = u.message;
                self.beat()
            }
            _ => {
                self.sent = u.progress;
                self.beats = 0.0;
                self.last = Some(u.clone());
                Some(u)
            }
        }
    }

    /// The current message again. `None` before the first step, and once
    /// progress has reached the total.
    pub fn beat(&mut self) -> Option<ProgressUpdate> {
        let last = self.last.as_ref()?;
        let room = (last.total - last.progress).min(CREEP);
        // 1/2, 2/3, 3/4, ... of the room: rises for months before two
        // neighbours are the same number.
        self.beats += 1.0;
        let progress = last.progress + room * (self.beats / (self.beats + 1.0));
        if progress <= self.sent {
            return None;
        }
        self.sent = progress;
        Some(ProgressUpdate {
            progress,
            ..last.clone()
        })
    }
}

/// A running tool's progress (does nothing when the call asked for none), and
/// whether it can still be cancelled.
pub(super) struct Reporter {
    out: Option<Mutex<(Rising, ProgressSink)>>,
    committed: AtomicBool,
}

impl Reporter {
    pub(super) fn new(sink: Option<ProgressSink>) -> Self {
        Self {
            out: sink.map(|s| Mutex::new((Rising::default(), s))),
            committed: AtomicBool::new(false),
        }
    }

    /// From here on the helper is asked to change something: the tool runs to
    /// its end even if the client cancels it.
    pub(super) fn commit(&self) {
        self.committed.store(true, Ordering::Relaxed);
    }

    fn send(&self, next: impl FnOnce(&mut Rising) -> Option<ProgressUpdate>) {
        if let Some(Ok(mut g)) = self.out.as_ref().map(Mutex::lock) {
            let (rising, sink) = &mut *g;
            if let Some(u) = next(rising) {
                sink(u);
            }
        }
    }

    pub(super) fn step(&self, u: ProgressUpdate) {
        self.send(|r| r.step(u));
    }

    /// Runs `work`, sending a heartbeat whenever one is due. `None` if
    /// `cancelled` came first and the tool had not [committed](Self::commit)
    /// yet: `work` is dropped, which stops a search's sources.
    pub(super) async fn run<T>(
        &self,
        work: impl Future<Output = T>,
        cancelled: impl Future<Output = ()>,
    ) -> Option<T> {
        tokio::pin!(work);
        tokio::select! {
            biased;
            r = self.beating(&mut work) => return Some(r),
            () = cancelled => {}
        }
        if self.committed.load(Ordering::Relaxed) {
            Some(self.beating(work).await)
        } else {
            None
        }
    }

    async fn beating<T>(&self, work: impl Future<Output = T>) -> T {
        if self.out.is_none() {
            return work.await;
        }
        let mut ticks = tokio::time::interval_at(
            tokio::time::Instant::now() + HEARTBEAT_EVERY,
            HEARTBEAT_EVERY,
        );
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tokio::pin!(work);
        loop {
            tokio::select! {
                biased;
                r = &mut work => return r,
                _ = ticks.tick() => self.send(Rising::beat),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::views::{PlanItemJson, RestorePointRuleJson, TierJson};

    fn item(id: &str, state: ItemStateJson) -> InstallEventJson {
        InstallEventJson::Item {
            id: id.into(),
            state,
            failures: 0,
            message: None,
            reboot_required: false,
        }
    }

    fn plan(names: &[(&str, &str)]) -> InstallEventJson {
        InstallEventJson::Plan {
            items: names
                .iter()
                .map(|(id, name)| PlanItemJson {
                    id: (*id).into(),
                    device_name: (*name).into(),
                    title: String::new(),
                    from_version: None,
                    to_version: None,
                    size_bytes: 0,
                    tier: TierJson::Normal,
                    reason: crate::views::OfferReasonJson::Newer,
                })
                .collect(),
            excluded: Vec::new(),
            total_bytes: 0,
            restore_point: RestorePointRuleJson::Recommended,
        }
    }

    fn update(progress: f64, total: f64, message: &str) -> ProgressUpdate {
        ProgressUpdate {
            progress,
            total,
            message: message.into(),
        }
    }

    #[test]
    fn progress_only_rises_and_names_the_device() {
        let mut p = InstallProgress::default();
        let first = p.on(&plan(&[("a", "GPU"), ("b", "Wi-Fi")])).unwrap();
        assert!(first.progress.abs() < f64::EPSILON);
        assert!((first.total - 2.0).abs() < f64::EPSILON);
        let u = p.on(&item("a", ItemStateJson::Downloading)).unwrap();
        assert_eq!(u.message, "Downloading GPU");
        // No rise, no notification.
        assert!(p.on(&item("a", ItemStateJson::Downloading)).is_none());
        // Prepared: now the person is asked, and then it goes on.
        let u = p.on(&item("a", ItemStateJson::Queued)).unwrap();
        assert_eq!(u.message, CONFIRM);
        assert!(p.on(&item("b", ItemStateJson::Queued)).is_none());
        let u = p.on(&item("a", ItemStateJson::Downloading)).unwrap();
        assert_eq!(u.message, "Downloading GPU");
        assert!(p.on(&item("a", ItemStateJson::Downloading)).is_none());
        let u = p.on(&item("a", ItemStateJson::Installing)).unwrap();
        assert_eq!(u.message, "Installing GPU");
        let done = p.on(&item("a", ItemStateJson::Done)).unwrap();
        assert!((done.progress - 1.0).abs() < f64::EPSILON);
        let all = p.on(&item("b", ItemStateJson::Failed)).unwrap();
        assert!((all.progress - 2.0).abs() < f64::EPSILON);
    }

    #[test]
    fn install_counts_on_from_the_search_and_a_retry_makes_room() {
        let mut rising = Rising::default();
        let mut sent = vec![rising.step(update(4.0, 4.0, "searched")).unwrap()];
        let mut p = InstallProgress::after(4.0);
        for e in [
            plan(&[("a", "GPU")]),
            item("a", ItemStateJson::Downloading),
            item("a", ItemStateJson::Installing),
            item("a", ItemStateJson::Failed),
            InstallEventJson::Retrying { id: "a".into() },
            item("a", ItemStateJson::Queued),
            item("a", ItemStateJson::Downloading),
            item("a", ItemStateJson::Installing),
        ] {
            sent.extend(p.on(&e).and_then(|u| rising.step(u)));
            sent.extend(rising.beat());
        }
        assert!(sent.windows(2).all(|w| w[0].progress < w[1].progress));
        assert!(sent.iter().all(|u| u.progress <= u.total), "{sent:#?}");
        assert!(sent[1].message.starts_with("Waiting for confirmation"));
        assert!((sent[1].total - 5.0).abs() < f64::EPSILON);
        assert!(sent.iter().any(|u| u.message == "Trying again: GPU"));
        let last = sent.last().unwrap();
        assert_eq!(last.message, "Installing GPU");
        assert!((last.total - 6.0).abs() < f64::EPSILON);
    }

    #[test]
    fn heartbeats_rise_for_days_and_never_reach_the_next_step_or_the_total() {
        let mut r = Rising::default();
        assert!(r.beat().is_none(), "nothing to repeat yet");
        let mut last = r.step(update(100.0, 100.05, "x")).unwrap().progress;
        // Every 10 s for more than ten days.
        for _ in 0..100_000 {
            let u = r.beat().unwrap();
            assert!(u.progress > last && u.progress < 100.04);
            assert_eq!(u.message, "x");
            last = u.progress;
        }
        assert!(r.step(update(100.05, 100.05, "y")).unwrap().progress > last);
        assert!(r.beat().is_none(), "at the total");
        // Little room left: still below the total.
        let mut r = Rising::default();
        r.step(update(0.99, 1.0, "x"));
        assert!((0..1000).all(|_| r.beat().unwrap().progress < 1.0));
    }

    #[test]
    fn a_new_message_without_progress_is_still_sent() {
        let mut r = Rising::default();
        r.step(update(0.0, 1.0, "a"));
        let beat = r.beat().unwrap();
        let u = r.step(update(0.0, 2.0, "b")).unwrap();
        assert!(u.progress > beat.progress && u.progress < CREEP);
        assert_eq!((u.message.as_str(), u.total), ("b", 2.0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_tool_beats_every_ten_seconds() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let sink = sent.clone();
        let start = tokio::time::Instant::now();
        let r = Reporter::new(Some(Box::new(move |u: ProgressUpdate| {
            sink.lock().unwrap().push((start.elapsed().as_secs(), u));
        })));
        let work = async {
            r.step(update(0.0, 2.0, "first"));
            tokio::time::sleep(Duration::from_secs(35)).await;
            r.step(update(1.0, 2.0, "second"));
            tokio::time::sleep(Duration::from_secs(10)).await;
        };
        r.run(work, std::future::pending()).await;
        // Nothing more once the work is done.
        tokio::time::sleep(Duration::from_secs(60)).await;
        let sent = sent.lock().unwrap();
        let seen: Vec<(u64, &str)> = sent.iter().map(|(t, u)| (*t, u.message.as_str())).collect();
        assert_eq!(
            seen,
            [
                (0, "first"),
                (10, "first"),
                (20, "first"),
                (30, "first"),
                (35, "second"),
                (40, "second"),
            ]
        );
        assert!(sent.windows(2).all(|w| w[0].1.progress < w[1].1.progress));
    }

    #[tokio::test]
    async fn no_sink_no_heartbeat() {
        let r = Reporter::new(None);
        r.step(update(0.0, 1.0, "x"));
        assert_eq!(r.run(async { 7 }, std::future::pending()).await, Some(7));
    }
}
