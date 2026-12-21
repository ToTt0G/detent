//! The batch pipeline scheduler: a pure state machine.
//!
//! Downloads run concurrently (default 4, capped at 6, per SPEC §7.4); installs
//! run strictly **one at a time**. An install starts as soon as an item is
//! verified, while the other items keep downloading. The scheduler does no I/O:
//! feed it [`Event`]s and user actions, run the [`Command`]s it returns.
//! [`crate::runner::LocalRunner`] does that with real `Source`/`Installer`
//! implementations (inside the helper, or with fakes in the app).
//!
//! Install order:
//! - Normal-tier items install in plan order *among those that are ready*: a
//!   2 MB driver does not wait for a 900 MB one still downloading.
//! - An item of a later tier (network, storage, firmware) installs only after
//!   every earlier-tier item has finished **and every download has settled**:
//!   a network driver install can drop the connection.
//! - With `wait_for_restore_point`, no install starts before
//!   [`Event::RestorePointSettled`].
//!
//! Work can change while running (SPEC §6, §7.4): [`Scheduler::enqueue`] adds
//! (the knob's "Add n"), [`Scheduler::dequeue`] takes an item out (skip, or
//! clicking a queued arc) until its install starts.
//!
//! Failures (SPEC §7.8): a failed item stops at [`ItemState::Failed`]; the rest
//! of the run continues. The user may [`Scheduler::retry`] it; after
//! `max_attempts` failures [`ItemView::failure_action`] says `Skip` instead, and
//! skipping is an ordinary dequeue plus the app's skip set. With
//! `auto_retry` (CLI), the first retry happens automatically.

use serde::{Deserialize, Serialize};

use crate::{batch::BatchPlan, category::Category, ids::CandidateId, policy::Tier};

/// Install-order group matching [`crate::batch::plan`]:
/// normal (0) → network (1) → boot-critical storage (2) → graphics (3) → firmware (4).
fn install_rank(tier: Tier, category: Option<Category>) -> u8 {
    match tier {
        Tier::Firmware => 4,
        _ if category == Some(Category::Display) => 3,
        Tier::BootCriticalStorage => 2,
        Tier::Network => 1,
        Tier::Normal => 0,
    }
}

/// Hard cap on concurrent downloads.
pub const MAX_PARALLEL_DOWNLOADS: usize = 6;

/// Scheduler tuning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchedulerConfig {
    /// Concurrent downloads, 1..=6. Default 4.
    pub max_parallel_downloads: usize,
    /// Failures after which the offered action becomes Skip instead of Retry. Default 2.
    pub max_attempts: u8,
    /// Retry automatically (up to `max_attempts`) instead of waiting for the user.
    pub auto_retry: bool,
    /// Hold installs until [`Event::RestorePointSettled`].
    pub wait_for_restore_point: bool,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            max_parallel_downloads: 4,
            max_attempts: 2,
            auto_retry: false,
            wait_for_restore_point: false,
        }
    }
}

/// Pipeline stage, for failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Download,
    Verify,
    Install,
    /// The batch never started (only from the `detent-ipc` client): why,
    /// as a machine-readable reason. The item's message is for the user.
    Start(StartFailure),
}

/// Why a batch run through the elevated helper never started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartFailure {
    /// The user declined the UAC prompt.
    ElevationDeclined,
    /// The user chose Cancel in the helper's confirmation window.
    Declined,
    /// A preflight check blocked the batch (pending restart, battery, ...).
    PreflightBlocked,
    /// Another batch is running (perhaps for another user).
    Busy,
    /// Some requested drivers are no longer offered: scan again.
    NoLongerOffered,
    /// The helper's policy refused a driver.
    Refused,
    /// The helper could not be reached or the connection broke.
    ConnectionLost,
    /// The helper could not be started.
    HelperNotStarted,
    /// The app and the helper are different versions.
    VersionMismatch,
    /// Anything else on the helper's side.
    HelperError,
}

impl StartFailure {
    /// Whether starting again may help without the user changing something
    /// first (Declined: the user said no; ask again only when they ask).
    #[must_use]
    pub fn retryable(self) -> bool {
        !matches!(self, Self::VersionMismatch | Self::NoLongerOffered)
    }
}

/// Where one item is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum ItemState {
    /// Waiting for a download slot.
    Queued,
    /// Downloading.
    Downloading {
        /// Bytes so far.
        done: u64,
        /// Total bytes (0 if unknown).
        total: u64,
    },
    /// Downloaded; being verified.
    Verifying,
    /// Verified; waiting for its install turn.
    Ready,
    /// Installing.
    Installing,
    /// Installed.
    Done {
        /// Windows asked for a restart.
        reboot_required: bool,
    },
    /// Failed; waits for Retry or Skip (the rest of the run continues).
    Failed {
        /// Where it failed.
        stage: Stage,
        /// Whether a retry can help.
        retryable: bool,
        /// Why (for the UI; may contain third-party text).
        message: String,
    },
    /// Cancelled before it was installed.
    Cancelled,
}

impl ItemState {
    /// `Done`, `Failed` or `Cancelled`: nothing is running for it.
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Done { .. } | Self::Failed { .. } | Self::Cancelled
        )
    }

    fn download_unsettled(&self) -> bool {
        matches!(
            self,
            Self::Queued | Self::Downloading { .. } | Self::Verifying
        )
    }
}

/// Results of work, fed back into the scheduler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "event")]
pub enum Event {
    DownloadProgress {
        id: CandidateId,
        done: u64,
        total: u64,
    },
    DownloadDone {
        id: CandidateId,
    },
    Verified {
        id: CandidateId,
    },
    InstallStarted {
        id: CandidateId,
    },
    InstallDone {
        id: CandidateId,
        reboot_required: bool,
    },
    Failed {
        id: CandidateId,
        stage: Stage,
        retryable: bool,
        message: String,
    },
    /// The restore point was created, skipped or failed: installs may proceed.
    RestorePointSettled,
    /// Stop: abort downloads, let a running install finish, cancel the rest.
    Cancel,
}

/// Work the caller must start (or stop).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "command", content = "id")]
pub enum Command {
    StartDownload(CandidateId),
    StartVerify(CandidateId),
    StartInstall(CandidateId),
    /// Stop a running download (or ignore its result) and discard what it fetched.
    AbortDownload(CandidateId),
}

/// What the failure control offers (SPEC §5: knob shows Retry, then Skip).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureAction {
    Retry,
    Skip,
}

/// One item's public view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemView {
    pub id: CandidateId,
    pub tier: Tier,
    pub size_bytes: u64,
    pub state: ItemState,
    /// Failures so far (across retries).
    pub failures: u8,
    /// `Retry` until `max_attempts` failures, then `Skip`. `None` unless failed.
    pub failure_action: Option<FailureAction>,
}

/// A user action the scheduler refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum ActionError {
    #[error("no such item")]
    UnknownItem,
    #[error("already in the batch")]
    AlreadyQueued,
    #[error("its install has started")]
    AlreadyInstalling,
    #[error("it has not failed, or retrying cannot help")]
    NotRetryable,
    #[error("the batch was cancelled")]
    Cancelled,
    /// The elevated helper refused the action (declined in its confirmation
    /// window, refused by policy, busy, or unreachable). Only produced by the
    /// `detent-ipc` client; the text is for the user.
    #[error("{0}")]
    Refused(String),
}

/// Counts at the end (or so far).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub done: usize,
    pub failed: usize,
    pub cancelled: usize,
    pub pending: usize,
    pub reboot_required: bool,
    /// Bytes downloaded (completed downloads count in full).
    pub downloaded_bytes: u64,
    /// Bytes to download for every non-cancelled item.
    pub total_bytes: u64,
}

/// The state machine.
#[derive(Debug, Clone)]
pub struct Scheduler {
    items: Vec<ItemView>,
    /// Parallel to `items`: install-order group (`0` normal, `1` network,
    /// `2` boot-critical storage, `3` display, `4` firmware).
    ranks: Vec<u8>,
    config: SchedulerConfig,
    cancelled: bool,
    installs_open: bool,
}

impl Scheduler {
    /// A scheduler for `plan`'s items, in plan order (normal → network →
    /// boot-critical storage → graphics → firmware).
    #[must_use]
    pub fn new(plan: &BatchPlan, config: SchedulerConfig) -> Self {
        let mut s = Self::empty(config);
        for o in &plan.items {
            s.push(
                o.candidate.id.clone(),
                o.tier,
                install_rank(o.tier, Some(o.category)),
                o.candidate.size_bytes,
            );
        }
        s
    }

    /// A scheduler for `(id, tier, size)` items, in install order.
    #[must_use]
    pub fn from_items(
        items: impl IntoIterator<Item = (CandidateId, Tier, u64)>,
        config: SchedulerConfig,
    ) -> Self {
        let mut s = Self::empty(config);
        for (id, tier, size) in items {
            s.push(id, tier, install_rank(tier, None), size);
        }
        s
    }

    fn empty(config: SchedulerConfig) -> Self {
        let config = SchedulerConfig {
            max_parallel_downloads: config
                .max_parallel_downloads
                .clamp(1, MAX_PARALLEL_DOWNLOADS),
            max_attempts: config.max_attempts.max(1),
            ..config
        };
        Self {
            items: Vec::new(),
            ranks: Vec::new(),
            config,
            cancelled: false,
            installs_open: !config.wait_for_restore_point,
        }
    }

    fn push(&mut self, id: CandidateId, tier: Tier, rank: u8, size_bytes: u64) {
        // Ignore duplicate ids so every item in the queue is uniquely addressable.
        if self.items.iter().any(|i| i.id == id) {
            return;
        }
        let view = ItemView {
            id,
            tier,
            size_bytes,
            state: ItemState::Queued,
            failures: 0,
            failure_action: None,
        };
        // Keep install-rank order: insert after the last item of the same or an earlier rank.
        let at = self
            .ranks
            .iter()
            .rposition(|&r| r <= rank)
            .map_or(0, |p| p + 1);
        self.items.insert(at, view);
        self.ranks.insert(at, rank);
    }

    /// The first commands to run.
    #[must_use]
    pub fn start(&mut self) -> Vec<Command> {
        self.pump()
    }

    /// Adds an item to a running batch (knob "Add n", or including a skipped driver).
    pub fn enqueue(
        &mut self,
        id: CandidateId,
        tier: Tier,
        size_bytes: u64,
    ) -> Result<Vec<Command>, ActionError> {
        self.enqueue_ranked(id, tier, install_rank(tier, None), size_bytes)
    }

    /// Like [`Scheduler::enqueue`], preserving [`Category::Display`]'s
    /// install-last ordering (after network and storage, before firmware).
    pub fn enqueue_for_category(
        &mut self,
        id: CandidateId,
        tier: Tier,
        category: Category,
        size_bytes: u64,
    ) -> Result<Vec<Command>, ActionError> {
        self.enqueue_ranked(id, tier, install_rank(tier, Some(category)), size_bytes)
    }

    fn enqueue_ranked(
        &mut self,
        id: CandidateId,
        tier: Tier,
        rank: u8,
        size_bytes: u64,
    ) -> Result<Vec<Command>, ActionError> {
        if self.cancelled {
            return Err(ActionError::Cancelled);
        }
        if let Some(n) = self.items.iter().position(|i| i.id == id) {
            match self.items[n].state {
                ItemState::Cancelled => {
                    self.items.remove(n);
                    self.ranks.remove(n);
                }
                ItemState::Failed { .. } => return self.retry(&id),
                _ => return Err(ActionError::AlreadyQueued),
            }
        }
        self.push(id, tier, rank, size_bytes);
        Ok(self.pump())
    }

    /// Takes an item out of the batch (skip, or clicking a queued arc). Allowed
    /// until its install starts; a running download is aborted. A failed item
    /// may always be taken out (the failure "Skip").
    pub fn dequeue(&mut self, id: &CandidateId) -> Result<Vec<Command>, ActionError> {
        let n = self
            .items
            .iter()
            .position(|i| &i.id == id)
            .ok_or(ActionError::UnknownItem)?;
        let mut out = Vec::new();
        match self.items[n].state {
            ItemState::Installing | ItemState::Done { .. } => {
                return Err(ActionError::AlreadyInstalling);
            }
            ItemState::Downloading { .. } => out.push(Command::AbortDownload(id.clone())),
            _ => {}
        }
        self.items.remove(n);
        self.ranks.remove(n);
        out.extend(self.pump());
        Ok(out)
    }

    /// Retries a failed item (the knob's Retry).
    pub fn retry(&mut self, id: &CandidateId) -> Result<Vec<Command>, ActionError> {
        if self.cancelled {
            return Err(ActionError::Cancelled);
        }
        let it = self.get(id).ok_or(ActionError::UnknownItem)?;
        let ItemState::Failed {
            stage,
            retryable: true,
            ..
        } = it.state
        else {
            return Err(ActionError::NotRetryable);
        };
        it.state = match stage {
            Stage::Download | Stage::Verify | Stage::Start(_) => ItemState::Queued,
            Stage::Install => ItemState::Ready, // staged files are still verified
        };
        it.failure_action = None;
        Ok(self.pump())
    }

    /// Fails an item that has not started installing, without retry (e.g. a
    /// required restore point could not be created). A running download is aborted.
    pub fn reject(&mut self, id: &CandidateId, message: &str) -> Result<Vec<Command>, ActionError> {
        let it = self.get(id).ok_or(ActionError::UnknownItem)?;
        let mut out = Vec::new();
        match it.state {
            ItemState::Installing | ItemState::Done { .. } => {
                return Err(ActionError::AlreadyInstalling);
            }
            ItemState::Downloading { .. } => out.push(Command::AbortDownload(id.clone())),
            _ => {}
        }
        it.state = ItemState::Failed {
            stage: Stage::Install,
            retryable: false,
            message: message.to_owned(),
        };
        it.failure_action = Some(FailureAction::Skip);
        out.extend(self.pump());
        Ok(out)
    }

    /// Applies one event; returns the commands to run next. Events for unknown
    /// items or in the wrong state (late results after a cancel or dequeue)
    /// are ignored.
    pub fn handle(&mut self, event: Event) -> Vec<Command> {
        let mut out = Vec::new();
        match event {
            Event::DownloadProgress { id, done, total } => {
                if let Some(it) = self.get(&id)
                    && let ItemState::Downloading { .. } = it.state
                {
                    // A source that did not know the size up front (reported
                    // 0) learns it from the download: adopt it.
                    if it.size_bytes == 0 && total > 0 {
                        it.size_bytes = total;
                    }
                    it.state = ItemState::Downloading { done, total };
                }
            }
            Event::DownloadDone { id } => {
                if let Some(it) = self.get(&id)
                    && matches!(it.state, ItemState::Downloading { .. })
                {
                    it.state = ItemState::Verifying;
                    out.push(Command::StartVerify(id));
                }
            }
            Event::Verified { id } => {
                if let Some(it) = self.get(&id)
                    && it.state == ItemState::Verifying
                {
                    it.state = ItemState::Ready;
                }
            }
            Event::InstallStarted { .. } => {} // already Installing since StartInstall
            Event::InstallDone {
                id,
                reboot_required,
            } => {
                if let Some(it) = self.get(&id)
                    && it.state == ItemState::Installing
                {
                    it.state = ItemState::Done { reboot_required };
                }
            }
            Event::Failed {
                id,
                stage,
                retryable,
                message,
            } => {
                let (max, auto, cancelled) = (
                    self.config.max_attempts,
                    self.config.auto_retry,
                    self.cancelled,
                );
                if let Some(it) = self.get(&id) {
                    let active = match stage {
                        Stage::Download => matches!(it.state, ItemState::Downloading { .. }),
                        Stage::Verify => it.state == ItemState::Verifying,
                        Stage::Install => it.state == ItemState::Installing,
                        // Only the ipc client reports start failures.
                        Stage::Start(_) => false,
                    };
                    if active {
                        it.failures = it.failures.saturating_add(1);
                        let can_retry = retryable && it.failures < max;
                        if cancelled {
                            it.state = ItemState::Cancelled;
                        } else if auto && can_retry {
                            it.state = match stage {
                                Stage::Download | Stage::Verify | Stage::Start(_) => {
                                    ItemState::Queued
                                }
                                Stage::Install => ItemState::Ready,
                            };
                        } else {
                            it.state = ItemState::Failed {
                                stage,
                                retryable,
                                message,
                            };
                            it.failure_action = Some(if can_retry {
                                FailureAction::Retry
                            } else {
                                FailureAction::Skip
                            });
                        }
                    }
                }
            }
            Event::RestorePointSettled => self.installs_open = true,
            Event::Cancel => {
                self.cancelled = true;
                for it in &mut self.items {
                    match it.state {
                        ItemState::Downloading { .. } => {
                            out.push(Command::AbortDownload(it.id.clone()));
                            it.state = ItemState::Cancelled;
                        }
                        ItemState::Queued | ItemState::Verifying | ItemState::Ready => {
                            it.state = ItemState::Cancelled;
                        }
                        _ => {}
                    }
                }
            }
        }
        out.extend(self.pump());
        out
    }

    fn get(&mut self, id: &CandidateId) -> Option<&mut ItemView> {
        self.items.iter_mut().find(|i| &i.id == id)
    }

    fn pump(&mut self) -> Vec<Command> {
        let mut out = Vec::new();
        if self.cancelled {
            return out;
        }
        // Downloads.
        let mut active = self
            .items
            .iter()
            .filter(|i| matches!(i.state, ItemState::Downloading { .. }))
            .count();
        for it in &mut self.items {
            if active >= self.config.max_parallel_downloads {
                break;
            }
            if it.state == ItemState::Queued {
                it.state = ItemState::Downloading {
                    done: 0,
                    total: it.size_bytes,
                };
                out.push(Command::StartDownload(it.id.clone()));
                active += 1;
            }
        }
        // One install at a time.
        if self.installs_open && !self.items.iter().any(|i| i.state == ItemState::Installing) {
            let downloads_settled = !self.items.iter().any(|i| i.state.download_unsettled());
            let next = self.items.iter().enumerate().position(|(idx, it)| {
                let rank = self.ranks[idx];
                it.state == ItemState::Ready
                    && (rank == 0
                        || (downloads_settled
                            && self
                                .items
                                .iter()
                                .enumerate()
                                .all(|(j, o)| self.ranks[j] >= rank || o.state.is_terminal())))
            });
            if let Some(n) = next {
                self.items[n].state = ItemState::Installing;
                out.push(Command::StartInstall(self.items[n].id.clone()));
            }
        }
        out
    }

    /// Every item, in install order.
    #[must_use]
    pub fn items(&self) -> &[ItemView] {
        &self.items
    }

    /// One item.
    #[must_use]
    pub fn item(&self, id: &CandidateId) -> Option<&ItemView> {
        self.items.iter().find(|i| &i.id == id)
    }

    /// Whether nothing is running or waiting (items may have failed).
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.items.iter().all(|i| i.state.is_terminal())
    }

    /// Whether [`Event::Cancel`] was received.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled
    }

    /// The configuration in effect (after clamping).
    #[must_use]
    pub fn config(&self) -> SchedulerConfig {
        self.config
    }

    /// Counts and bytes.
    #[must_use]
    pub fn summary(&self) -> Summary {
        summarize(&self.items)
    }
}

/// Counts and bytes for a list of items (what [`Scheduler::summary`] reports).
/// The `detent-ipc` client uses it to report on items it holds locally.
#[must_use]
pub fn summarize(items: &[ItemView]) -> Summary {
    let mut s = Summary::default();
    for it in items {
        if it.state != ItemState::Cancelled {
            s.total_bytes = s.total_bytes.saturating_add(it.size_bytes);
        }
        match &it.state {
            ItemState::Done { reboot_required } => {
                s.done += 1;
                s.reboot_required |= reboot_required;
                s.downloaded_bytes = s.downloaded_bytes.saturating_add(it.size_bytes);
            }
            ItemState::Failed { .. } => s.failed += 1,
            ItemState::Cancelled => s.cancelled += 1,
            ItemState::Downloading { done, .. } => {
                s.pending += 1;
                s.downloaded_bytes = s
                    .downloaded_bytes
                    .saturating_add((*done).min(it.size_bytes));
            }
            ItemState::Verifying | ItemState::Ready | ItemState::Installing => {
                s.pending += 1;
                s.downloaded_bytes = s.downloaded_bytes.saturating_add(it.size_bytes);
            }
            ItemState::Queued => s.pending += 1,
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use Command::{AbortDownload, StartDownload, StartInstall, StartVerify};

    fn id(s: &str) -> CandidateId {
        CandidateId::new(s).unwrap()
    }

    fn cfg3() -> SchedulerConfig {
        SchedulerConfig {
            max_parallel_downloads: 3,
            ..Default::default()
        }
    }

    fn sched(items: &[(&str, Tier, u64)], cfg: SchedulerConfig) -> Scheduler {
        Scheduler::from_items(items.iter().map(|(n, t, s)| (id(n), *t, *s)), cfg)
    }

    fn done(s: &mut Scheduler, n: &str) -> Vec<Command> {
        let mut c = s.handle(Event::DownloadDone { id: id(n) });
        c.extend(s.handle(Event::Verified { id: id(n) }));
        c
    }

    fn state(s: &Scheduler, n: &str) -> ItemState {
        s.item(&id(n)).unwrap().state.clone()
    }

    fn fail(n: &str, stage: Stage) -> Event {
        Event::Failed {
            id: id(n),
            stage,
            retryable: true,
            message: "0x800f0247".into(),
        }
    }

    #[test]
    fn downloads_in_parallel_installs_one_at_a_time() {
        let n = Tier::Normal;
        let mut s = sched(
            &[
                ("gpu", n, 900),
                ("audio", n, 60),
                ("i2c", n, 2),
                ("fp", n, 9),
                ("x", n, 1),
            ],
            cfg3(),
        );
        assert_eq!(
            s.start(),
            [
                StartDownload(id("gpu")),
                StartDownload(id("audio")),
                StartDownload(id("i2c"))
            ]
        );
        // i2c finishes first: verify, then install at once; a 4th download starts.
        let c = s.handle(Event::DownloadDone { id: id("i2c") });
        assert_eq!(c, [StartVerify(id("i2c")), StartDownload(id("fp"))]);
        assert_eq!(
            s.handle(Event::Verified { id: id("i2c") }),
            [StartInstall(id("i2c"))]
        );
        // audio becomes ready while i2c installs: it waits.
        assert_eq!(
            done(&mut s, "audio"),
            [StartVerify(id("audio")), StartDownload(id("x"))]
        );
        assert_eq!(state(&s, "audio"), ItemState::Ready);
        assert!(matches!(state(&s, "gpu"), ItemState::Downloading { .. }));
        // i2c done -> audio installs while gpu still downloads.
        let c = s.handle(Event::InstallDone {
            id: id("i2c"),
            reboot_required: false,
        });
        assert_eq!(c, [StartInstall(id("audio"))]);
        assert_eq!(
            s.items()
                .iter()
                .filter(|i| i.state == ItemState::Installing)
                .count(),
            1
        );
    }

    #[test]
    fn parallelism_is_clamped() {
        let s = sched(
            &[],
            SchedulerConfig {
                max_parallel_downloads: 50,
                ..Default::default()
            },
        );
        assert_eq!(s.config().max_parallel_downloads, MAX_PARALLEL_DOWNLOADS);
        let s = sched(
            &[],
            SchedulerConfig {
                max_parallel_downloads: 0,
                ..Default::default()
            },
        );
        assert_eq!(s.config().max_parallel_downloads, 1);
    }

    #[test]
    fn network_waits_for_all_downloads_and_normal_items() {
        let mut s = sched(
            &[("gpu", Tier::Normal, 900), ("wifi", Tier::Network, 38)],
            cfg3(),
        );
        let _ = s.start();
        assert_eq!(done(&mut s, "wifi"), [StartVerify(id("wifi"))]);
        assert_eq!(state(&s, "wifi"), ItemState::Ready);
        assert_eq!(
            done(&mut s, "gpu"),
            [StartVerify(id("gpu")), StartInstall(id("gpu"))]
        );
        let c = s.handle(Event::InstallDone {
            id: id("gpu"),
            reboot_required: true,
        });
        assert_eq!(c, [StartInstall(id("wifi"))]);
        s.handle(Event::InstallDone {
            id: id("wifi"),
            reboot_required: false,
        });
        assert!(s.is_finished());
        let sum = s.summary();
        assert_eq!((sum.done, sum.failed, sum.reboot_required), (2, 0, true));
        assert_eq!(sum.downloaded_bytes, 938);
    }

    #[test]
    fn storage_after_network() {
        let mut s = sched(
            &[
                ("nvme", Tier::BootCriticalStorage, 1),
                ("wifi", Tier::Network, 1),
            ],
            cfg3(),
        );
        assert_eq!(s.items()[0].id, id("wifi"), "kept in tier order");
        let _ = s.start();
        assert_eq!(done(&mut s, "nvme"), [StartVerify(id("nvme"))]);
        assert_eq!(
            done(&mut s, "wifi"),
            [StartVerify(id("wifi")), StartInstall(id("wifi"))]
        );
        let c = s.handle(Event::InstallDone {
            id: id("wifi"),
            reboot_required: false,
        });
        assert_eq!(c, [StartInstall(id("nvme"))]);
    }

    #[test]
    fn failure_waits_for_user_then_retry_then_skip() {
        let mut s = sched(
            &[("audio", Tier::Normal, 64), ("i2c", Tier::Normal, 2)],
            cfg3(),
        );
        let _ = s.start();
        done(&mut s, "audio");
        // First failure: stops, offers Retry; the rest of the run continues.
        assert_eq!(s.handle(fail("audio", Stage::Install)), []);
        let it = s.item(&id("audio")).unwrap();
        assert_eq!(
            (it.failures, it.failure_action),
            (1, Some(FailureAction::Retry))
        );
        assert_eq!(
            done(&mut s, "i2c"),
            [StartVerify(id("i2c")), StartInstall(id("i2c"))]
        );
        s.handle(Event::InstallDone {
            id: id("i2c"),
            reboot_required: false,
        });
        assert!(
            s.is_finished(),
            "finished with a failure: the app shows error mode"
        );
        // Retry: re-installs from the verified staging copy.
        assert_eq!(s.retry(&id("audio")).unwrap(), [StartInstall(id("audio"))]);
        // Second failure: offers Skip.
        s.handle(fail("audio", Stage::Install));
        assert_eq!(
            s.item(&id("audio")).unwrap().failure_action,
            Some(FailureAction::Skip)
        );
        // Skip = dequeue (the app also adds it to the skip set).
        assert_eq!(s.dequeue(&id("audio")).unwrap(), []);
        assert!(s.item(&id("audio")).is_none());
    }

    #[test]
    fn auto_retry_retries_once() {
        let cfg = SchedulerConfig {
            auto_retry: true,
            ..cfg3()
        };
        let mut s = sched(&[("audio", Tier::Normal, 64)], cfg);
        let _ = s.start();
        done(&mut s, "audio");
        assert_eq!(
            s.handle(fail("audio", Stage::Install)),
            [StartInstall(id("audio"))]
        );
        assert_eq!(s.handle(fail("audio", Stage::Install)), []);
        assert!(matches!(
            state(&s, "audio"),
            ItemState::Failed {
                stage: Stage::Install,
                ..
            }
        ));
    }

    #[test]
    fn download_failure_retry_redownloads() {
        let mut s = sched(&[("a", Tier::Normal, 5)], cfg3());
        let _ = s.start();
        assert_eq!(
            s.handle(fail("a", Stage::Verify)),
            [],
            "not verifying: ignored"
        );
        s.handle(Event::DownloadDone { id: id("a") });
        s.handle(fail("a", Stage::Verify));
        assert_eq!(s.retry(&id("a")).unwrap(), [StartDownload(id("a"))]);
    }

    #[test]
    fn non_retryable_offers_skip_and_refuses_retry() {
        let mut s = sched(&[("a", Tier::Normal, 5)], cfg3());
        let _ = s.start();
        s.handle(Event::Failed {
            id: id("a"),
            stage: Stage::Download,
            retryable: false,
            message: "gone".into(),
        });
        assert_eq!(
            s.item(&id("a")).unwrap().failure_action,
            Some(FailureAction::Skip)
        );
        assert_eq!(s.retry(&id("a")), Err(ActionError::NotRetryable));
    }

    #[test]
    fn dequeue_aborts_download_and_frees_a_slot() {
        let n = Tier::Normal;
        let mut s = sched(
            &[("a", n, 1), ("b", n, 1)],
            SchedulerConfig {
                max_parallel_downloads: 1,
                ..Default::default()
            },
        );
        assert_eq!(s.start(), [StartDownload(id("a"))]);
        assert_eq!(
            s.dequeue(&id("a")).unwrap(),
            [AbortDownload(id("a")), StartDownload(id("b"))]
        );
        // Late result for the dequeued item is ignored.
        assert_eq!(s.handle(Event::DownloadDone { id: id("a") }), []);
        done(&mut s, "b");
        assert_eq!(s.dequeue(&id("b")), Err(ActionError::AlreadyInstalling));
        assert_eq!(s.dequeue(&id("zz")), Err(ActionError::UnknownItem));
    }

    #[test]
    fn enqueue_adds_work_while_running() {
        let mut s = sched(&[("a", Tier::Normal, 1)], cfg3());
        let _ = s.start();
        assert_eq!(
            s.enqueue(id("b"), Tier::Normal, 1).unwrap(),
            [StartDownload(id("b"))]
        );
        assert_eq!(
            s.enqueue(id("b"), Tier::Normal, 1),
            Err(ActionError::AlreadyQueued)
        );
        // Network item lands after normal ones regardless of call order.
        s.enqueue(id("w"), Tier::Network, 1).unwrap();
        s.enqueue(id("c"), Tier::Normal, 1).unwrap();
        let order: Vec<_> = s.items().iter().map(|i| i.id.as_str().to_owned()).collect();
        assert_eq!(order, ["a", "b", "c", "w"]);
    }

    #[test]
    fn cancel_aborts_downloads_and_lets_install_finish() {
        let n = Tier::Normal;
        let mut s = sched(
            &[("a", n, 1), ("b", n, 1), ("c", n, 1), ("d", n, 1)],
            cfg3(),
        );
        let _ = s.start();
        done(&mut s, "a"); // a installing; b, c and (freed slot) d downloading
        let c = s.handle(Event::Cancel);
        assert_eq!(
            c,
            [
                AbortDownload(id("b")),
                AbortDownload(id("c")),
                AbortDownload(id("d"))
            ]
        );
        assert_eq!(state(&s, "a"), ItemState::Installing);
        assert_eq!(state(&s, "d"), ItemState::Cancelled);
        assert!(!s.is_finished());
        assert_eq!(s.handle(Event::DownloadDone { id: id("b") }), []);
        assert_eq!(
            s.handle(Event::InstallDone {
                id: id("a"),
                reboot_required: false
            }),
            []
        );
        assert!(s.is_finished());
        let sum = s.summary();
        assert_eq!((sum.done, sum.cancelled), (1, 3));
        assert_eq!(s.enqueue(id("e"), n, 1), Err(ActionError::Cancelled));
    }

    #[test]
    fn restore_point_gates_installs_not_downloads() {
        let cfg = SchedulerConfig {
            wait_for_restore_point: true,
            ..cfg3()
        };
        let mut s = sched(&[("a", Tier::Normal, 1)], cfg);
        assert_eq!(s.start(), [StartDownload(id("a"))]);
        assert_eq!(done(&mut s, "a"), [StartVerify(id("a"))]);
        assert_eq!(
            s.handle(Event::RestorePointSettled),
            [StartInstall(id("a"))]
        );
    }

    #[test]
    fn progress_counts_bytes() {
        let mut s = sched(&[("a", Tier::Normal, 100), ("b", Tier::Normal, 50)], cfg3());
        let _ = s.start();
        s.handle(Event::DownloadProgress {
            id: id("a"),
            done: 40,
            total: 100,
        });
        s.handle(Event::DownloadProgress {
            id: id("zzz"),
            done: 40,
            total: 100,
        });
        done(&mut s, "b");
        let sum = s.summary();
        assert_eq!((sum.downloaded_bytes, sum.total_bytes), (90, 150));
    }

    #[test]
    fn empty_batch_is_finished() {
        let mut s = sched(&[], cfg3());
        assert!(s.start().is_empty());
        assert!(s.is_finished());
    }

    #[test]
    fn unknown_size_is_learned_from_the_download() {
        let mut s = sched(&[("a", Tier::Normal, 0)], cfg3());
        let _ = s.start();
        s.handle(Event::DownloadProgress {
            id: id("a"),
            done: 10,
            total: 500,
        });
        assert_eq!(s.item(&id("a")).unwrap().size_bytes, 500);
        assert_eq!(s.summary().total_bytes, 500);
    }

    #[test]
    fn start_failures_serialize_and_retry_rules() {
        let st = Stage::Start(StartFailure::Declined);
        let j = serde_json::to_string(&st).unwrap();
        assert_eq!(j, r#"{"start":"declined"}"#);
        assert_eq!(serde_json::from_str::<Stage>(&j).unwrap(), st);
        assert_eq!(
            serde_json::to_string(&Stage::Install).unwrap(),
            r#""install""#
        );
        assert!(StartFailure::ConnectionLost.retryable());
        assert!(!StartFailure::VersionMismatch.retryable());
    }

    #[test]
    fn display_installs_after_network_and_storage_and_before_firmware() {
        let cfg = SchedulerConfig {
            max_parallel_downloads: 6,
            ..Default::default()
        };
        let mut s = sched(&[], cfg);
        s.enqueue_for_category(id("fw"), Tier::Firmware, Category::System, 1)
            .unwrap();
        s.enqueue_for_category(id("gpu"), Tier::Normal, Category::Display, 1)
            .unwrap();
        s.enqueue_for_category(id("nvme"), Tier::BootCriticalStorage, Category::Storage, 1)
            .unwrap();
        s.enqueue_for_category(id("wifi"), Tier::Network, Category::Network, 1)
            .unwrap();
        s.enqueue_for_category(id("audio"), Tier::Normal, Category::Audio, 1)
            .unwrap();
        let order: Vec<_> = s.items().iter().map(|i| i.id.as_str().to_owned()).collect();
        assert_eq!(order, ["audio", "wifi", "nvme", "gpu", "fw"]);

        // Even if GPU finishes downloading/verifying first, it waits until audio,
        // wifi and nvme have finished installing.
        assert_eq!(done(&mut s, "gpu"), [StartVerify(id("gpu"))]);
        assert_eq!(state(&s, "gpu"), ItemState::Ready);
        assert_eq!(
            done(&mut s, "audio"),
            [StartVerify(id("audio")), StartInstall(id("audio"))]
        );
        assert_eq!(
            s.handle(Event::InstallDone {
                id: id("audio"),
                reboot_required: false
            }),
            []
        );
        assert_eq!(done(&mut s, "wifi"), [StartVerify(id("wifi"))]);
        assert_eq!(done(&mut s, "nvme"), [StartVerify(id("nvme"))]);
        assert_eq!(
            done(&mut s, "fw"),
            [StartVerify(id("fw")), StartInstall(id("wifi"))]
        );
        assert_eq!(
            s.handle(Event::InstallDone {
                id: id("wifi"),
                reboot_required: false
            }),
            [StartInstall(id("nvme"))]
        );
        assert_eq!(
            s.handle(Event::InstallDone {
                id: id("nvme"),
                reboot_required: false
            }),
            [StartInstall(id("gpu"))]
        );
        assert_eq!(
            s.handle(Event::InstallDone {
                id: id("gpu"),
                reboot_required: false
            }),
            [StartInstall(id("fw"))]
        );
    }

    #[test]
    fn from_items_deduplicates_ids_and_summarize_saturates() {
        let s = sched(
            &[
                ("a", Tier::Normal, u64::MAX - 10),
                ("a", Tier::Normal, 100),
                ("b", Tier::Normal, 100),
            ],
            cfg3(),
        );
        assert_eq!(s.items().len(), 2);
        assert_eq!(s.summary().total_bytes, u64::MAX);
    }
}
