//! Where the app's data and work come from, chosen once at startup.
//!
//! [`Backend`] bundles the seams the UI uses: an `Inventory`, the `Source`s
//! it scans, a `BatchRunner` for installs, rollback for Undo, and the
//! install journal for History. Only the fake backend exists today
//! (`detent_core::fake`, run in-process through `LocalRunner`), so it is the
//! default. When the Windows Update inventory/source (`detent-wu`) and the
//! helper's ipc `BatchRunner` client (`detent-ipc`) land, add
//! `BackendKind::Real` and a `Backend::real()` that fills the same fields;
//! nothing else in the app changes.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use detent_core::{
    InstalledDriver, UntrustedText,
    batch::BatchPlan,
    device::Device,
    fake::{FakeConfig, FakeInstaller, FakeScenario},
    ids::{CandidateId, DeviceInstanceId, EntryId},
    journal::{
        BatchItem, BatchRecord, EntryKind, ItemOutcome, Journal, RestorePointStatus,
        RollbackMethod, RollbackRecord, Timestamp, UndoTarget,
    },
    policy::{self, Blocklist, OfferedUpdate, PolicyOptions},
    runner::{LocalRunner, RunnerOptions},
    source::{
        BatchHandle, BatchRunner, Failure, FailureKind, Installer, Inventory, RollbackOutcome,
        Source,
    },
};
use futures::{FutureExt, future::BoxFuture};

/// Which fake data set (`--fake=prototype|30|300`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FakeSet {
    /// The prototype's five drivers.
    Prototype,
    /// `n` generated drivers.
    Generated(usize),
}

impl FakeSet {
    /// Parses `prototype` or a number.
    pub(crate) fn parse(s: &str) -> Option<Self> {
        match s {
            "" | "prototype" | "5" => Some(Self::Prototype),
            n => n.parse().ok().filter(|&n| n > 0).map(Self::Generated),
        }
    }

    fn scenario(self) -> FakeScenario {
        match self {
            Self::Prototype => FakeScenario::prototype(),
            Self::Generated(n) => FakeScenario::generated(n),
        }
    }
}

/// The backend chosen at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BackendKind {
    /// In-process fakes (`detent_core::fake`); nothing on the PC changes.
    Fake(FakeSet),
}

/// User settings the backend honours.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RunSettings {
    /// Create a restore point before installing.
    pub restore_point: bool,
    /// Scan driver packs on disk too.
    pub driver_packs: bool,
}

/// A full backup of the PC's drivers (History shows them).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Backup {
    pub at: Timestamp,
}

/// The seams the app runs against.
pub(crate) struct Backend {
    pub kind: BackendKind,
    inventory: Arc<dyn Inventory>,
    sources: Vec<Arc<dyn Source>>,
    installer: Arc<FakeInstaller>,
    cfg: FakeConfig,
    /// The fake data set, for `--state` stills.
    scenario: FakeScenario,
    /// Install journal (the helper writes it in the real app).
    journal: Arc<Mutex<Journal>>,
    backups: Arc<Mutex<Vec<Backup>>>,
}

impl std::fmt::Debug for Backend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Backend")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// Fake timing: downloads and installs ten times faster than real time, and
/// a 2.5 s scan, so every flow can be watched in seconds.
fn fake_config() -> FakeConfig {
    FakeConfig {
        time_scale: 0.1,
        bytes_per_sec: 25e6,
        scan_time: Duration::from_secs(25),
    }
}

const DAY: u64 = 86_400;

impl Backend {
    /// Builds the backend for `kind`.
    pub(crate) fn new(kind: BackendKind) -> Self {
        match kind {
            BackendKind::Fake(set) => Self::fake(set),
        }
    }

    fn fake(set: FakeSet) -> Self {
        let cfg = fake_config();
        let scenario = set.scenario();
        let (inventory, sources, installer) = scenario.clone().into_fakes(cfg);
        let now = Timestamp::now().0;
        Self {
            kind: BackendKind::Fake(set),
            inventory,
            sources,
            installer,
            cfg,
            scenario,
            journal: Arc::new(Mutex::new(past_journal(now))),
            backups: Arc::new(Mutex::new(vec![Backup {
                at: Timestamp(now.saturating_sub(37 * DAY)),
            }])),
        }
    }

    /// Typical install times are scaled by this (fakes run faster).
    pub(crate) fn install_scale(&self) -> f64 {
        self.cfg.time_scale.max(0.01)
    }

    /// Every offer of the fake data set at once, without scanning: `--state`
    /// uses it to show a still of any screen.
    pub(crate) fn preview_offers(&self) -> Vec<OfferedUpdate> {
        policy::evaluate_all(
            &self.scenario.devices,
            self.scenario.candidates.clone(),
            &Blocklist::default(),
            PolicyOptions::default(),
        )
        .offered
    }

    /// The offers among `found` for `devices` (at most one per device).
    pub(crate) fn evaluate(
        &self,
        devices: &[Device],
        found: &[detent_core::device::Candidate],
        driver_packs: bool,
    ) -> Vec<OfferedUpdate> {
        let found = found
            .iter()
            .filter(|c| driver_packs || c.source.kind() != detent_core::device::SourceKind::Pack)
            .cloned();
        policy::evaluate_all(
            devices,
            found,
            &Blocklist::default(),
            PolicyOptions::default(),
        )
        .offered
    }

    /// Device names the user asked never to be offered again. The fake
    /// starts with the prototype's one.
    pub(crate) fn ignored(&self) -> Vec<String> {
        match self.kind {
            BackendKind::Fake(_) => vec!["Logitech USB Receiver".to_owned()],
        }
    }

    /// The PC's devices (fast, no network).
    pub(crate) fn devices(&self) -> BoxFuture<'static, Result<Vec<Device>, Failure>> {
        let inv = self.inventory.clone();
        async move { inv.devices().await }.boxed()
    }

    /// The sources to scan.
    pub(crate) fn sources(&self, s: RunSettings) -> Vec<Arc<dyn Source>> {
        self.sources
            .iter()
            .filter(|src| s.driver_packs || src.kind() != detent_core::device::SourceKind::Pack)
            .cloned()
            .collect()
    }

    /// Starts a batch. The future must be spawned; events arrive on the handle.
    pub(crate) fn run(
        &self,
        plan: BatchPlan,
        s: RunSettings,
    ) -> (BoxFuture<'static, ()>, BatchHandle) {
        let runner = LocalRunner::new(
            self.sources.clone(),
            self.installer.clone(),
            RunnerOptions {
                restore_point: s.restore_point,
                ..RunnerOptions::default()
            },
        );
        runner.run(plan)
    }

    /// The driver bound to `device` now.
    pub(crate) fn bound(&self, device: &DeviceInstanceId) -> Option<InstalledDriver> {
        self.installer.bound(device)
    }

    /// A copy of the journal.
    pub(crate) fn journal(&self) -> Journal {
        self.journal.lock().map(|j| j.clone()).unwrap_or_default()
    }

    /// Opens a journal entry for a batch that is starting (the helper does
    /// this in the real app). Items are added as they install.
    pub(crate) fn begin_batch(&self) -> Option<EntryId> {
        self.journal.lock().ok().map(|mut j| {
            j.record_batch(BatchRecord {
                started_at: Timestamp::now(),
                finished_at: None,
                restore_point: RestorePointStatus::NotRequested,
                items: Vec::new(),
                reboot_pending: false,
            })
        })
    }

    /// Updates an open batch entry.
    pub(crate) fn update_batch(&self, entry: EntryId, f: impl FnOnce(&mut BatchRecord)) {
        if let Ok(mut j) = self.journal.lock()
            && let Some(b) = j.batch_mut(entry)
        {
            f(b);
        }
    }

    /// Rolls one device of a journal entry back to what it had before, and
    /// journals the rollback (Undo, History). Rolling back a rollback entry
    /// undoes that rollback.
    pub(crate) fn roll_back(
        &self,
        target: UndoTarget,
    ) -> BoxFuture<'static, Result<RollbackOutcome, Failure>> {
        let installer = self.installer.clone();
        let journal = self.journal.clone();
        let cfg = self.cfg;
        async move {
            // The fake history's devices were never installed by this
            // installer: they roll back on paper only.
            let outcome = if installer.bound(&target.device).is_some() {
                installer.rollback(&target.device).await?
            } else {
                delay(Duration::from_secs(5), cfg).await;
                RollbackOutcome {
                    method: RollbackMethod::DiRollbackDriver,
                    bound_after: target.restores.clone(),
                    reboot_required: false,
                }
            };
            let mut j = journal
                .lock()
                .map_err(|_| Failure::new(FailureKind::Other, "journal unavailable", false))?;
            let before = bound_after(&j, target.entry, &target.device);
            j.record_rollback(RollbackRecord {
                at: Timestamp::now(),
                undoes: target.entry,
                device: target.device,
                device_name: target.device_name,
                method: outcome.method,
                before,
                after: outcome.bound_after.clone(),
                succeeded: true,
                message: None,
                reboot_required: outcome.reboot_required,
            });
            Ok(outcome)
        }
        .boxed()
    }

    /// Full driver backups, newest first.
    pub(crate) fn backups(&self) -> Vec<Backup> {
        let mut b = self.backups.lock().map(|b| b.clone()).unwrap_or_default();
        b.sort_by_key(|x| std::cmp::Reverse(x.at));
        b
    }

    /// Backs up every third-party driver.
    pub(crate) fn back_up(&self) -> BoxFuture<'static, Result<(), Failure>> {
        let backups = self.backups.clone();
        let cfg = self.cfg;
        async move {
            delay(Duration::from_secs(8), cfg).await;
            backups
                .lock()
                .map_err(|_| Failure::new(FailureKind::Other, "backups unavailable", false))?
                .push(Backup {
                    at: Timestamp::now(),
                });
            Ok(())
        }
        .boxed()
    }

    /// Restores a full backup.
    pub(crate) fn restore_backup(&self, _at: Timestamp) -> BoxFuture<'static, Result<(), Failure>> {
        let cfg = self.cfg;
        async move {
            delay(Duration::from_secs(10), cfg).await;
            Ok(())
        }
        .boxed()
    }

    /// Restarts the PC. The fake only waits: nothing restarts.
    pub(crate) fn restart(&self) -> BoxFuture<'static, Result<(), Failure>> {
        async move {
            futures_timer::Delay::new(Duration::from_millis(1500)).await;
            Ok(())
        }
        .boxed()
    }

    /// The version of a ready app update, if there is one. The fake offers
    /// one a few seconds after the first results so the dot can be seen.
    pub(crate) fn app_update_after(&self) -> Option<(Duration, &'static str)> {
        Some((Duration::from_secs(9), "1.5.0"))
    }

    /// Applies the ready app update. The fake only waits.
    pub(crate) fn apply_app_update(&self) -> BoxFuture<'static, Result<(), Failure>> {
        async move {
            futures_timer::Delay::new(Duration::from_millis(900)).await;
            Ok(())
        }
        .boxed()
    }
}

/// A candidate as the driver it becomes once installed (`--state` stills).
pub(crate) fn as_installed(c: &detent_core::device::Candidate) -> InstalledDriver {
    InstalledDriver {
        inf_name: "oem1.inf".into(),
        provider: c.provider.clone().unwrap_or_default(),
        version: c.version,
        date: c.date,
        signer: detent_core::SignerClass::Whql,
        match_rank: None,
    }
}

/// What `entry` left bound on `device`.
fn bound_after(j: &Journal, entry: EntryId, device: &DeviceInstanceId) -> Option<InstalledDriver> {
    match &j.get(entry)?.kind {
        EntryKind::Batch(b) => b
            .items
            .iter()
            .find(|i| &i.device == device)
            .and_then(|i| i.after.clone()),
        EntryKind::Rollback(r) => r.after.clone(),
    }
}

async fn delay(d: Duration, cfg: FakeConfig) {
    futures_timer::Delay::new(d.mul_f64(cfg.time_scale)).await;
}

/// The prototype's history: Wi-Fi updated 3 days ago, NVIDIA and Realtek 19
/// days ago.
fn past_journal(now: u64) -> Journal {
    let mut j = Journal::default();
    let driver = |v: &str| InstalledDriver {
        inf_name: "oem1.inf".into(),
        provider: String::new(),
        version: v.parse().ok(),
        date: None,
        signer: detent_core::SignerClass::Whql,
        match_rank: None,
    };
    let item = |n: usize, name: &str, from: &str, to: &str| BatchItem {
        device: DeviceInstanceId::new(format!(r"FAKE\PAST\{n:04}"))
            .unwrap_or_else(|_| unreachable!("valid fake id")),
        device_name: UntrustedText::new(name),
        candidate: CandidateId::new(format!("wu:past:{n}"))
            .unwrap_or_else(|_| unreachable!("valid fake id")),
        before: Some(driver(from)),
        after: Some(driver(to)),
        outcome: ItemOutcome::Installed {
            reboot_required: false,
        },
    };
    let at = |days: u64| Timestamp(now.saturating_sub(days * DAY));
    j.record_batch(BatchRecord {
        started_at: at(19),
        finished_at: Some(at(19)),
        restore_point: RestorePointStatus::Created { sequence: 98 },
        items: vec![
            item(1, "NVIDIA GeForce RTX 4070", "561.09", "566.36"),
            item(
                2,
                "Realtek High Definition Audio",
                "6.0.9500.1",
                "6.0.9549.1",
            ),
        ],
        reboot_pending: false,
    });
    j.record_batch(BatchRecord {
        started_at: at(3),
        finished_at: Some(at(3)),
        restore_point: RestorePointStatus::Created { sequence: 100 },
        items: vec![item(3, "Intel Wi-Fi 6E AX211", "23.20.0.4", "23.30.0.6")],
        reboot_pending: false,
    });
    j
}
