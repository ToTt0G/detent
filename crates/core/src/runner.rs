//! `LocalRunner`: drives the [`Scheduler`] with real work.
//!
//! Used inside the elevated helper (with the Windows Update / pack sources and
//! the helper's installer) and in the app/CLI with the fakes. The runner is a
//! plain future: the caller spawns it on whatever executor it has.
//!
//! Lifecycle: the batch runs until every item is terminal, then emits
//! [`BatchEvent::Idle`] and waits: the user may still Retry a failed item or
//! add more. It ends with [`BatchEvent::Finished`] when the control sender is
//! dropped (or [`Control::Close`] / [`Control::Cancel`] arrives) and nothing is
//! running.

use std::{
    collections::HashMap,
    sync::Arc,
    task::Poll,
    time::{Duration, Instant},
};

use futures::{
    FutureExt, StreamExt,
    channel::mpsc::{UnboundedReceiver, UnboundedSender, unbounded},
    future::{AbortHandle, Abortable, BoxFuture, poll_fn},
    stream::FuturesUnordered,
};
use serde::{Deserialize, Serialize};

use crate::{
    batch::{BatchPlan, RestorePointRule},
    device::Candidate,
    eta::{Eta, EtaEstimator, Remaining, install_prior_secs},
    ids::CandidateId,
    journal::RestorePointStatus,
    pipeline::{
        ActionError, Command, Event, ItemState, ItemView, Scheduler, SchedulerConfig, Stage,
        Summary,
    },
    policy::{OfferedUpdate, Tier},
    source::{BatchHandle, BatchRunner, Failure, InstallOutcome, Installer, Source, Staged},
};

/// User actions on a running batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "action", content = "arg")]
pub enum Control {
    /// Abort downloads, finish the running install, cancel the rest, then finish.
    Cancel,
    /// Retry a failed item.
    Retry(CandidateId),
    /// Add an offer to the batch (knob "Add n", including a skipped driver).
    Enqueue(Box<OfferedUpdate>),
    /// Take an item out (skip / dequeue) until its install starts.
    Dequeue(CandidateId),
    /// No more actions: finish once idle.
    Close,
}

/// Per-item download progress.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadProgress {
    pub id: CandidateId,
    pub done: u64,
    pub total: u64,
}

/// Final (or idle-time) report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchReport {
    pub summary: Summary,
    pub items: Vec<ItemView>,
    /// Install results (bound driver read back) for items that installed.
    pub installed: Vec<(CandidateId, InstallOutcome)>,
    pub restore_point: Option<RestorePointStatus>,
}

/// What the UI/CLI receives.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum BatchEvent {
    /// The batch started; every item in install order.
    Started { items: Vec<ItemView> },
    /// Restore point created / skipped / failed.
    RestorePoint(RestorePointStatus),
    /// An item changed state (download byte counts come via `Progress`).
    Item(ItemView),
    /// Throttled (~10 Hz) byte progress and ETA.
    Progress {
        downloaded_bytes: u64,
        total_bytes: u64,
        eta: Eta,
        downloads: Vec<DownloadProgress>,
    },
    /// A control action was refused.
    Rejected { action: Control, error: ActionError },
    /// Everything is terminal (some may have failed); actions still accepted.
    Idle(BatchReport),
    /// The batch is over.
    Finished(BatchReport),
}

/// Runner options.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerOptions {
    pub scheduler: SchedulerConfig,
    /// The user's "Restore point" setting (default on). A `Required` plan
    /// creates one regardless.
    pub restore_point: bool,
    /// Restore point description.
    pub restore_point_description: String,
}

impl Default for RunnerOptions {
    fn default() -> Self {
        Self {
            scheduler: SchedulerConfig::default(),
            restore_point: true,
            restore_point_description: "Detent driver update".into(),
        }
    }
}

/// Runs batches against sources and an installer.
#[derive(Clone)]
pub struct LocalRunner {
    sources: Vec<Arc<dyn Source>>,
    installer: Arc<dyn Installer>,
    options: RunnerOptions,
}

impl std::fmt::Debug for LocalRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalRunner")
            .field(
                "sources",
                &self.sources.iter().map(|s| s.kind()).collect::<Vec<_>>(),
            )
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

impl LocalRunner {
    /// A runner over `sources` (one per [`crate::device::SourceKind`]) and `installer`.
    #[must_use]
    pub fn new(
        sources: Vec<Arc<dyn Source>>,
        installer: Arc<dyn Installer>,
        options: RunnerOptions,
    ) -> Self {
        Self {
            sources,
            installer,
            options,
        }
    }
}

impl BatchRunner for LocalRunner {
    fn run(&self, plan: BatchPlan) -> (BoxFuture<'static, ()>, BatchHandle) {
        let (ev_tx, events) = unbounded();
        let (control, ctl_rx) = unbounded();
        let driver = Driver::new(self.clone(), &plan, ev_tx);
        (driver.run(ctl_rx).boxed(), BatchHandle { events, control })
    }
}

enum TaskResult {
    Download(CandidateId, Result<Staged, Failure>),
    Verify(CandidateId, Result<(), Failure>),
    Install(CandidateId, Result<InstallOutcome, Failure>),
    RestorePoint(Result<RestorePointStatus, Failure>),
    Aborted,
}

enum Wake {
    Control(Option<Control>),
    Progress(CandidateId, u64, u64),
    Task(TaskResult),
}

struct Driver {
    runner: LocalRunner,
    sched: Scheduler,
    offers: HashMap<CandidateId, OfferedUpdate>,
    staged: HashMap<CandidateId, Staged>,
    aborts: HashMap<CandidateId, AbortHandle>,
    installed: Vec<(CandidateId, InstallOutcome)>,
    install_started: HashMap<CandidateId, Instant>,
    emitted: HashMap<CandidateId, ItemView>,
    tasks: FuturesUnordered<BoxFuture<'static, TaskResult>>,
    ev: UnboundedSender<BatchEvent>,
    prog_tx: UnboundedSender<(CandidateId, u64, u64)>,
    prog_rx: UnboundedReceiver<(CandidateId, u64, u64)>,
    eta: EtaEstimator,
    t0: Instant,
    last_progress: Option<Instant>,
    restore_point: Option<RestorePointStatus>,
    rp_required: bool,
    rp_pending: bool,
}

fn same_kind(a: &ItemState, b: &ItemState) -> bool {
    match (a, b) {
        (ItemState::Downloading { .. }, ItemState::Downloading { .. }) => true,
        _ => a == b,
    }
}

impl Driver {
    fn new(runner: LocalRunner, plan: &BatchPlan, ev: UnboundedSender<BatchEvent>) -> Self {
        let rp_required = plan.restore_point == RestorePointRule::Required;
        let want_rp = !plan.items.is_empty() && (rp_required || runner.options.restore_point);
        let cfg = SchedulerConfig {
            wait_for_restore_point: want_rp,
            ..runner.options.scheduler
        };
        let (prog_tx, prog_rx) = unbounded();
        Self {
            sched: Scheduler::new(plan, cfg),
            offers: plan
                .items
                .iter()
                .map(|o| (o.candidate.id.clone(), o.clone()))
                .collect(),
            runner,
            staged: HashMap::new(),
            aborts: HashMap::new(),
            installed: Vec::new(),
            install_started: HashMap::new(),
            emitted: HashMap::new(),
            tasks: FuturesUnordered::new(),
            ev,
            prog_tx,
            prog_rx,
            eta: EtaEstimator::new(),
            t0: Instant::now(),
            last_progress: None,
            restore_point: None,
            rp_required,
            rp_pending: want_rp,
        }
    }

    fn emit(&self, e: BatchEvent) {
        let _ = self.ev.unbounded_send(e); // UI gone? Keep going: installs must finish.
    }

    fn report(&self) -> BatchReport {
        BatchReport {
            summary: self.sched.summary(),
            items: self.sched.items().to_vec(),
            installed: self.installed.clone(),
            restore_point: self.restore_point.clone(),
        }
    }

    async fn run(mut self, mut ctl_rx: UnboundedReceiver<Control>) {
        self.emit(BatchEvent::Started {
            items: self.sched.items().to_vec(),
        });
        for it in self.sched.items() {
            self.emitted.insert(it.id.clone(), it.clone());
        }
        if self.rp_pending {
            let installer = self.runner.installer.clone();
            let desc = self.runner.options.restore_point_description.clone();
            self.tasks.push(
                async move { TaskResult::RestorePoint(installer.create_restore_point(&desc).await) }
                    .boxed(),
            );
        }
        let cmds = self.sched.start();
        self.exec(cmds);
        self.after_change();

        let mut ctl_open = true;
        let mut idle_sent = false;
        loop {
            let busy = !self.sched.is_finished() || self.rp_pending || !self.tasks.is_empty();
            if !busy {
                if !ctl_open || self.sched.is_cancelled() {
                    break;
                }
                if !idle_sent {
                    self.emit(BatchEvent::Idle(self.report()));
                    idle_sent = true;
                }
            }
            let wake = poll_fn(|cx| {
                if ctl_open && let Poll::Ready(m) = ctl_rx.poll_next_unpin(cx) {
                    return Poll::Ready(Wake::Control(m));
                }
                if let Poll::Ready(Some((id, d, t))) = self.prog_rx.poll_next_unpin(cx) {
                    return Poll::Ready(Wake::Progress(id, d, t));
                }
                if !self.tasks.is_empty()
                    && let Poll::Ready(Some(r)) = self.tasks.poll_next_unpin(cx)
                {
                    return Poll::Ready(Wake::Task(r));
                }
                Poll::Pending
            })
            .await;
            match wake {
                Wake::Control(None | Some(Control::Close)) => ctl_open = false,
                Wake::Control(Some(c)) => {
                    if self.control(c) {
                        idle_sent = false;
                    }
                }
                Wake::Progress(id, done, total) => {
                    let cmds = self
                        .sched
                        .handle(Event::DownloadProgress { id, done, total });
                    self.exec(cmds);
                    self.progress(false);
                }
                Wake::Task(r) => {
                    self.task_done(r);
                    idle_sent = false;
                }
            }
        }
        self.emit(BatchEvent::Finished(self.report()));
    }

    /// Returns whether the batch may have work again.
    fn control(&mut self, c: Control) -> bool {
        let res = match &c {
            Control::Cancel => Ok(self.sched.handle(Event::Cancel)),
            Control::Retry(id) => {
                self.eta.work_added();
                self.sched.retry(id)
            }
            Control::Dequeue(id) => {
                let r = self.sched.dequeue(id);
                if r.is_ok() {
                    self.emitted.remove(id);
                    self.staged.remove(id);
                }
                r
            }
            Control::Enqueue(o) => {
                if matches!(o.tier, Tier::BootCriticalStorage | Tier::Firmware) {
                    if self.rp_pending {
                        self.rp_required = true;
                    } else if !matches!(
                        self.restore_point,
                        Some(RestorePointStatus::Created { .. })
                    ) {
                        // Say which: none was asked for when this batch
                        // started, or Windows did not create one.
                        let why = if self.restore_point.is_none() {
                            "Storage and firmware updates need a restore point, and this batch \
                             started without one. Install them in a batch of their own."
                        } else {
                            "A restore point is required for storage and firmware updates \
                             and could not be created."
                        };
                        self.emit(BatchEvent::Rejected {
                            action: c,
                            error: ActionError::Refused(why.into()),
                        });
                        return false;
                    }
                }
                self.eta.work_added();
                let r = self.sched.enqueue_for_category(
                    o.candidate.id.clone(),
                    o.tier,
                    o.category,
                    o.candidate.size_bytes,
                );
                if r.is_ok() {
                    self.offers.insert(o.candidate.id.clone(), (**o).clone());
                }
                r
            }
            Control::Close => Ok(Vec::new()),
        };
        match res {
            Ok(cmds) => {
                self.exec(cmds);
                self.after_change();
                true
            }
            Err(error) => {
                self.emit(BatchEvent::Rejected { action: c, error });
                false
            }
        }
    }

    fn task_done(&mut self, r: TaskResult) {
        let ev = match r {
            TaskResult::Aborted => return,
            TaskResult::Download(id, Ok(staged)) => {
                self.aborts.remove(&id);
                self.staged.insert(id.clone(), staged);
                Event::DownloadDone { id }
            }
            TaskResult::Download(id, Err(f)) => {
                self.aborts.remove(&id);
                fail(id, Stage::Download, f)
            }
            TaskResult::Verify(id, Ok(())) => Event::Verified { id },
            TaskResult::Verify(id, Err(f)) => {
                self.staged.remove(&id);
                fail(id, Stage::Verify, f)
            }
            TaskResult::Install(id, Ok(outcome)) => {
                self.install_started.remove(&id);
                let reboot_required = outcome.reboot_required;
                self.installed.push((id.clone(), outcome));
                self.staged.remove(&id);
                Event::InstallDone {
                    id,
                    reboot_required,
                }
            }
            TaskResult::Install(id, Err(f)) => {
                self.install_started.remove(&id);
                fail(id, Stage::Install, f)
            }
            TaskResult::RestorePoint(res) => {
                let status =
                    res.unwrap_or_else(|f| RestorePointStatus::Failed { reason: f.message });
                self.rp_pending = false;
                self.restore_point = Some(status.clone());
                self.emit(BatchEvent::RestorePoint(status.clone()));
                if self.rp_required && !matches!(status, RestorePointStatus::Created { .. }) {
                    let ids: Vec<CandidateId> = self
                        .sched
                        .items()
                        .iter()
                        .filter(|i| matches!(i.tier, Tier::BootCriticalStorage | Tier::Firmware))
                        .map(|i| i.id.clone())
                        .collect();
                    for id in ids {
                        if let Ok(cmds) = self.sched.reject(
                            &id,
                            "A restore point is required for this driver and could not be created.",
                        ) {
                            self.exec(cmds);
                        }
                    }
                }
                Event::RestorePointSettled
            }
        };
        let cmds = self.sched.handle(ev);
        self.exec(cmds);
        self.after_change();
    }

    fn source_for(&self, c: &Candidate) -> Option<Arc<dyn Source>> {
        self.runner
            .sources
            .iter()
            .find(|s| s.kind() == c.source.kind())
            .cloned()
    }

    fn exec(&mut self, cmds: Vec<Command>) {
        for cmd in cmds {
            match cmd {
                Command::StartDownload(id) => {
                    let Some(c) = self.offers.get(&id).map(|o| o.candidate.clone()) else {
                        let f = Failure::new(
                            crate::source::FailureKind::Other,
                            "Missing offer metadata for download",
                            false,
                        );
                        self.tasks
                            .push(futures::future::ready(TaskResult::Download(id, Err(f))).boxed());
                        continue;
                    };
                    let Some(source) = self.source_for(&c) else {
                        let f = Failure::new(
                            crate::source::FailureKind::Other,
                            "No source for this driver",
                            false,
                        );
                        self.tasks
                            .push(futures::future::ready(TaskResult::Download(id, Err(f))).boxed());
                        continue;
                    };
                    let tx = self.prog_tx.clone();
                    let pid = id.clone();
                    let progress: crate::source::ProgressFn =
                        Arc::new(move |d, t| drop(tx.unbounded_send((pid.clone(), d, t))));
                    let (handle, reg) = AbortHandle::new_pair();
                    self.aborts.insert(id.clone(), handle);
                    let fut = async move {
                        let r = source.download(&c, progress).await;
                        TaskResult::Download(c.id.clone(), r)
                    };
                    self.tasks.push(
                        Abortable::new(fut, reg)
                            .map(|r| r.unwrap_or(TaskResult::Aborted))
                            .boxed(),
                    );
                }
                Command::AbortDownload(id) => {
                    if let Some(h) = self.aborts.remove(&id) {
                        h.abort();
                    }
                    self.staged.remove(&id);
                }
                Command::StartVerify(id) => {
                    let (Some(c), Some(staged)) = (
                        self.offers.get(&id).map(|o| o.candidate.clone()),
                        self.staged.get(&id).cloned(),
                    ) else {
                        let f = Failure::new(
                            crate::source::FailureKind::Other,
                            "Nothing staged to verify",
                            true,
                        );
                        self.tasks
                            .push(futures::future::ready(TaskResult::Verify(id, Err(f))).boxed());
                        continue;
                    };
                    let Some(source) = self.source_for(&c) else {
                        let f = Failure::new(
                            crate::source::FailureKind::Other,
                            "No source to verify this driver",
                            false,
                        );
                        self.tasks
                            .push(futures::future::ready(TaskResult::Verify(id, Err(f))).boxed());
                        continue;
                    };
                    self.tasks.push(
                        async move {
                            TaskResult::Verify(c.id.clone(), source.verify(&c, &staged).await)
                        }
                        .boxed(),
                    );
                }
                Command::StartInstall(id) => {
                    let (Some(c), Some(staged)) = (
                        self.offers.get(&id).map(|o| o.candidate.clone()),
                        self.staged.get(&id).cloned(),
                    ) else {
                        let f = Failure::new(
                            crate::source::FailureKind::Other,
                            "Nothing staged to install",
                            true,
                        );
                        self.tasks
                            .push(futures::future::ready(TaskResult::Install(id, Err(f))).boxed());
                        continue;
                    };
                    self.install_started.insert(id, Instant::now());
                    let installer = self.runner.installer.clone();
                    self.tasks.push(
                        async move {
                            TaskResult::Install(c.id.clone(), installer.install(&c, &staged).await)
                        }
                        .boxed(),
                    );
                }
            }
        }
    }

    fn after_change(&mut self) {
        let current: Vec<ItemView> = self.sched.items().to_vec();
        for it in current {
            let changed = self.emitted.get(&it.id).is_none_or(|prev| {
                !same_kind(&prev.state, &it.state) || prev.failures != it.failures
            });
            if changed {
                self.emitted.insert(it.id.clone(), it.clone());
                self.emit(BatchEvent::Item(it));
            }
        }
        self.progress(true);
    }

    fn progress(&mut self, force: bool) {
        let now = Instant::now();
        if !force
            && self
                .last_progress
                .is_some_and(|t| now.duration_since(t) < Duration::from_millis(100))
        {
            return;
        }
        self.last_progress = Some(now);
        let sum = self.sched.summary();
        let since = now.duration_since(self.t0);
        self.eta.observe_downloaded(since, sum.downloaded_bytes);
        let mut remaining = Vec::new();
        let mut downloads = Vec::new();
        for it in self.sched.items() {
            let category = self
                .offers
                .get(&it.id)
                .map(|o| o.category)
                .unwrap_or(crate::category::Category::Other);
            let prior = install_prior_secs(category);
            let r = match &it.state {
                ItemState::Queued => Remaining {
                    bytes_left: it.size_bytes,
                    install_secs: prior,
                },
                ItemState::Downloading { done, total } => {
                    downloads.push(DownloadProgress {
                        id: it.id.clone(),
                        done: *done,
                        total: *total,
                    });
                    Remaining {
                        bytes_left: it.size_bytes.saturating_sub(*done),
                        install_secs: prior,
                    }
                }
                ItemState::Verifying | ItemState::Ready => Remaining {
                    bytes_left: 0,
                    install_secs: prior,
                },
                ItemState::Installing => {
                    let el = self
                        .install_started
                        .get(&it.id)
                        .map_or(0.0, |t| now.duration_since(*t).as_secs_f64());
                    Remaining {
                        bytes_left: 0,
                        install_secs: (prior - el).max(1.0),
                    }
                }
                _ => continue,
            };
            remaining.push(r);
        }
        let eta = self.eta.estimate(since, &remaining);
        self.emit(BatchEvent::Progress {
            downloaded_bytes: sum.downloaded_bytes,
            total_bytes: sum.total_bytes,
            eta,
            downloads,
        });
    }
}

fn fail(id: CandidateId, stage: Stage, f: Failure) -> Event {
    Event::Failed {
        id,
        stage,
        retryable: f.retryable,
        message: f.message,
    }
}
