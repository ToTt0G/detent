//! Where the app's data and work come from, chosen once at startup.
//!
//! [`Backend`] bundles the seams the UI uses: an `Inventory`, the `Source`s
//! it scans, a `BatchRunner` for installs, rollback for Undo, the install
//! journal for History, the settings file and the app's own updates.
//!
//! - **Real** (the default on Windows): `detent-wu`'s `DeviceInventory`;
//!   every source the settings ask for, built and merged by
//!   `detent-sources` exactly as the CLI does; installs, Undo and rollbacks
//!   through the elevated helper (`detent-ipc`'s `HelperClient`, which
//!   starts it with the session's one UAC prompt and shows its own
//!   confirmation window); History from the journal the helper writes;
//!   settings persisted in `%LOCALAPPDATA%\Detent\settings.json`; app
//!   updates from `detent-update`; the driver server (pairing through
//!   `detent_sources::depot::pairing`, notifications as a scheduled task).
//! - **Fake** (`--fake[=…]`, and always off Windows): `detent_core::fake`,
//!   run in-process through `LocalRunner`. Nothing on the PC changes and
//!   no settings are written.

use std::{
    path::PathBuf,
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
use detent_ipc::{
    ClientKind, DepotLogin, RollbackResult,
    client::{ClientError, Connector, HelperClient},
};
use detent_sources::{
    DepotSettings, Settings,
    depot::{PairLink, desktop, pairing},
    scan_times::ScanTimes,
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
    /// This PC: real devices, sources, helper and journal.
    Real,
    /// In-process fakes (`detent_core::fake`); nothing on the PC changes.
    Fake(FakeSet),
}

impl BackendKind {
    /// Real on Windows; the prototype's fakes elsewhere (development renders).
    pub(crate) fn default_for_platform() -> Self {
        if cfg!(windows) {
            Self::Real
        } else {
            Self::Fake(FakeSet::Prototype)
        }
    }
}

/// A full backup of the PC's drivers (History shows them).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Backup {
    pub at: Timestamp,
}

/// The fake's parts.
struct Fake {
    sources: Vec<Arc<dyn Source>>,
    installer: Arc<FakeInstaller>,
    cfg: FakeConfig,
    /// The fake data set, for `--state` stills.
    scenario: FakeScenario,
    /// Install journal (the helper writes it in the real app).
    journal: Arc<Mutex<Journal>>,
    backups: Arc<Mutex<Vec<Backup>>>,
}

/// The real backend's parts.
struct Real {
    helper: HelperClient,
    target: detent_sdio::matcher::Target,
    /// A downloaded, verified app update, waiting for "Update to …".
    update: Arc<Mutex<Option<detent_update::Ready>>>,
}

enum Imp {
    Fake(Box<Fake>),
    Real(Box<Real>),
}

/// The seams the app runs against.
pub(crate) struct Backend {
    pub kind: BackendKind,
    inventory: Arc<dyn Inventory>,
    imp: Imp,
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

/// Runs blocking `f` on a thread of its own; the future resolves with its result.
/// Which app-update check (SPEC §8.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CheckKind {
    /// The quiet daily one: only when due and the switch is on.
    Daily { enabled: bool },
    /// "Check for updates": now, whatever the schedule and the switch say.
    Manual,
    /// Quietly, now: the update just offered could not be installed.
    Again,
}

impl CheckKind {
    /// Does this check go ahead? `due(enabled)` is the updater's once-a-day
    /// schedule; only the daily check asks it.
    pub(crate) fn goes_ahead(self, due: impl FnOnce(bool) -> bool) -> bool {
        match self {
            Self::Manual | Self::Again => true,
            Self::Daily { enabled } => due(enabled),
        }
    }
}

/// What an app-update check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UpdateFound {
    /// Nothing newer.
    Nothing,
    /// The daily check isn't due (or is off): nobody looked.
    NotDue,
    /// Downloaded and verified: "Update to {version}".
    Ready(String),
    /// Newer, but this copy can't install it itself (not installed in
    /// Program Files, or the release has no package for it): "Get
    /// {version}" opens `page`.
    Get { version: String, page: String },
}

fn on_thread<T: Send + 'static>(
    name: &str,
    f: impl FnOnce() -> T + Send + 'static,
) -> BoxFuture<'static, Option<T>> {
    let (tx, rx) = futures::channel::oneshot::channel();
    let spawned = std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
            let _ = tx.send(f());
        });
    async move {
        spawned.ok()?;
        rx.await.ok()
    }
    .boxed()
}

/// The helper connection, or one that explains why there is none.
fn helper_client() -> HelperClient {
    #[cfg(windows)]
    let connector: Arc<dyn Connector> = match detent_ipc::client::PipeConnector::new() {
        Ok(c) => Arc::new(c),
        Err(e) => Arc::new(NoHelper(format!(
            "Can\u{2019}t reach Detent\u{2019}s helper: {e}"
        ))),
    };
    #[cfg(not(windows))]
    let connector: Arc<dyn Connector> = Arc::new(NoHelper("Installing needs Windows".into()));
    HelperClient::new(connector, ClientKind::App)
}

/// A connector that can't connect (no pipe on this PC).
struct NoHelper(String);

impl Connector for NoHelper {
    fn connect(&self) -> std::io::Result<Box<dyn detent_ipc::pipe::Stream>> {
        Err(std::io::Error::other(self.0.clone()))
    }

    fn launch(&self) -> Result<(), ClientError> {
        Err(ClientError::Launch(self.0.clone()))
    }
}

/// How long a helper request waits out `Busy` (a batch the app just closed
/// is still finishing) before giving up.
const BUSY_PATIENCE: Duration = Duration::from_secs(15);

/// Runs `f` until the helper is not busy (or [`BUSY_PATIENCE`] runs out).
fn patient<T>(mut f: impl FnMut() -> Result<T, ClientError>) -> Result<T, ClientError> {
    let deadline = std::time::Instant::now() + BUSY_PATIENCE;
    loop {
        match f() {
            Err(ClientError::Helper(e))
                if e.code == detent_ipc::ErrorCode::Busy
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(250));
            }
            r => return r,
        }
    }
}

/// One device's rollback result.
pub(crate) type DeviceResult = (DeviceInstanceId, Result<RollbackOutcome, Failure>);

fn helper_failure(e: &ClientError) -> Failure {
    let kind = match e {
        ClientError::ElevationDeclined => FailureKind::Cancelled,
        _ => FailureKind::Other,
    };
    Failure::new(kind, e.to_string(), e.retryable())
}

/// The journal the helper writes: `%ProgramData%\Detent\journal.json`
/// (admin-only writable, readable by users). Missing: empty.
fn helper_journal() -> Journal {
    let Some(dir) = std::env::var_os("ProgramData") else {
        return Journal::default();
    };
    let path = std::path::Path::new(&dir)
        .join("Detent")
        .join("journal.json");
    match std::fs::read_to_string(&path) {
        Ok(s) => Journal::from_json(&s).unwrap_or_else(|e| {
            eprintln!("detent-app: {}: {e}", path.display());
            Journal::default()
        }),
        Err(_) => Journal::default(),
    }
}

impl Backend {
    /// Builds the backend for `kind`.
    pub(crate) fn new(kind: BackendKind) -> Self {
        match kind {
            BackendKind::Fake(set) => Self::fake(set),
            BackendKind::Real => Self::real(),
        }
    }

    fn real() -> Self {
        Self {
            kind: BackendKind::Real,
            inventory: Arc::new(detent_wu::DeviceInventory),
            imp: Imp::Real(Box::new(Real {
                helper: helper_client(),
                target: detent_sources::target::this_pc(),
                update: Arc::new(Mutex::new(None)),
            })),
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
            imp: Imp::Fake(Box::new(Fake {
                sources,
                installer,
                cfg,
                scenario,
                journal: Arc::new(Mutex::new(past_journal(now))),
                backups: Arc::new(Mutex::new(vec![Backup {
                    at: Timestamp(now.saturating_sub(37 * DAY)),
                }])),
            })),
        }
    }

    /// The real PC (not fakes).
    pub(crate) fn is_real(&self) -> bool {
        matches!(self.imp, Imp::Real(_))
    }

    /// Typical install times are scaled by this (fakes run faster).
    pub(crate) fn install_scale(&self) -> f64 {
        match &self.imp {
            Imp::Fake(f) => f.cfg.time_scale.max(0.01),
            Imp::Real(_) => 1.0,
        }
    }

    /// Every offer of the fake data set at once, without scanning: `--state`
    /// uses it to show a still of any screen. Empty for the real PC.
    pub(crate) fn preview_offers(&self) -> Vec<OfferedUpdate> {
        match &self.imp {
            Imp::Fake(f) => {
                policy::evaluate_all(
                    &f.scenario.devices,
                    f.scenario.candidates.clone(),
                    &Blocklist::default(),
                    PolicyOptions::default(),
                )
                .offered
            }
            Imp::Real(_) => Vec::new(),
        }
    }

    /// The settings: the file for the real PC (the defaults if there is
    /// none); for fakes, the defaults plus the prototype's ignored device.
    pub(crate) fn settings(&self) -> Settings {
        match &self.imp {
            Imp::Real(_) => {
                let (s, problem) = Settings::load_default();
                if let Some(p) = problem {
                    eprintln!("detent-app: settings: {p}");
                }
                s
            }
            Imp::Fake(_) => Settings {
                ignored: vec!["Logitech USB Receiver".to_owned()],
                ..Settings::default()
            },
        }
    }

    /// Persists `s` (the real PC only; fakes keep settings in memory).
    pub(crate) fn save_settings(&self, s: &Settings) {
        if self.is_real()
            && let Err(e) = s.save_default()
        {
            eprintln!("detent-app: settings: {e}");
        }
    }

    /// How long each source took here before (none for the fakes).
    pub(crate) fn scan_times(&self) -> ScanTimes {
        if !self.is_real() {
            return ScanTimes::default();
        }
        ScanTimes::default_path()
            .map(|p| ScanTimes::load(&p))
            .unwrap_or_default()
    }

    /// Keeps `t` for the next scan (the real PC only).
    pub(crate) fn save_scan_times(&self, t: &ScanTimes) {
        if self.is_real()
            && let Some(p) = ScanTimes::default_path()
            && let Err(e) = t.save(&p)
        {
            eprintln!("detent-app: scan times: {e}");
        }
    }

    /// The offers among `found` for `devices` (at most one per device),
    /// merged and evaluated as the CLI does; ignored devices left out.
    pub(crate) fn evaluate(
        &self,
        devices: &[Device],
        found: &[detent_core::device::Candidate],
        settings: &Settings,
    ) -> Vec<OfferedUpdate> {
        let fake_packs;
        let settings = if matches!(self.imp, Imp::Fake(_)) && settings.sources.driver_packs {
            // The fake's packs need no folder.
            let mut s = settings.clone();
            s.sources.pack_folders = vec!["fake".into()];
            fake_packs = s;
            &fake_packs
        } else {
            settings
        };
        detent_sources::evaluate(devices, found, settings)
            .evaluation
            .offered
    }

    /// The PC's devices (fast, no network).
    pub(crate) fn devices(&self) -> BoxFuture<'static, Result<Vec<Device>, Failure>> {
        let inv = self.inventory.clone();
        async move { inv.devices().await }.boxed()
    }

    /// The sources to scan.
    pub(crate) fn sources(&self, s: &Settings) -> Vec<Arc<dyn Source>> {
        match &self.imp {
            Imp::Fake(f) => f
                .sources
                .iter()
                .filter(|src| {
                    s.sources.driver_packs || src.kind() != detent_core::device::SourceKind::Pack
                })
                .cloned()
                .collect(),
            Imp::Real(r) => detent_sources::build(s, &r.target),
        }
    }

    /// Starts a batch. The future must be spawned; events arrive on the
    /// handle. The real PC's helper starts first if it isn't running (the
    /// session's one UAC prompt, before any download) and asks the person to
    /// confirm in its own window.
    pub(crate) fn run(
        &self,
        plan: BatchPlan,
        s: &Settings,
    ) -> (BoxFuture<'static, ()>, BatchHandle) {
        match &self.imp {
            Imp::Fake(f) => LocalRunner::new(
                f.sources.clone(),
                f.installer.clone(),
                RunnerOptions {
                    restore_point: s.restore_point,
                    ..RunnerOptions::default()
                },
            )
            .run(plan),
            Imp::Real(r) => {
                let helper = r.helper.clone().with_restore_point(s.restore_point);
                // Drivers Detent found at a vendor or SDIO become bundles in
                // the helper's intake folder first (the helper starts
                // before that, as it makes the folder).
                match detent_sources::scan::upstreams(s, &r.target) {
                    Some(up) => {
                        let starter = r.helper.clone();
                        let before = Arc::new(move || {
                            starter.ensure_running().map_err(|e| {
                                Failure::new(FailureKind::Other, e.to_string(), e.retryable())
                            })
                        });
                        detent_sources::upstreams::prepare::PreparingRunner::new(
                            Arc::new(helper),
                            up,
                            before,
                        )
                        .run(plan)
                    }
                    None => helper.run(plan),
                }
            }
        }
    }

    /// The driver bound to `device` now (fakes: for their own journal).
    pub(crate) fn bound(&self, device: &DeviceInstanceId) -> Option<InstalledDriver> {
        match &self.imp {
            Imp::Fake(f) => f.installer.bound(device),
            Imp::Real(_) => None,
        }
    }

    /// A copy of the journal (the real one is the helper's).
    pub(crate) fn journal(&self) -> Journal {
        match &self.imp {
            Imp::Fake(f) => f.journal.lock().map(|j| j.clone()).unwrap_or_default(),
            Imp::Real(_) => helper_journal(),
        }
    }

    /// Opens a journal entry for a batch that is starting. Only the fakes
    /// journal in the app; the helper journals real installs itself.
    pub(crate) fn begin_batch(&self) -> Option<EntryId> {
        let Imp::Fake(f) = &self.imp else {
            return None;
        };
        f.journal.lock().ok().map(|mut j| {
            j.record_batch(BatchRecord {
                started_at: Timestamp::now(),
                finished_at: None,
                restore_point: RestorePointStatus::NotRequested,
                items: Vec::new(),
                reboot_pending: false,
                boot_time: detent_ipc::boot_time(),
            })
        })
    }

    /// Whether the app writes the journal itself (fakes) rather than the helper.
    pub(crate) fn begin_batch_is_local(&self) -> bool {
        matches!(self.imp, Imp::Fake(_))
    }

    /// Updates an open batch entry (fakes).
    pub(crate) fn update_batch(&self, entry: EntryId, f: impl FnOnce(&mut BatchRecord)) {
        if let Imp::Fake(fake) = &self.imp
            && let Ok(mut j) = fake.journal.lock()
            && let Some(b) = j.batch_mut(entry)
        {
            f(b);
        }
    }

    /// Rolls one device of a journal entry back to what it had before.
    /// The real helper confirms in its own window and journals it; the fake
    /// journals the rollback here. Rolling back a rollback entry undoes it.
    pub(crate) fn roll_back(
        &self,
        target: UndoTarget,
    ) -> BoxFuture<'static, Result<RollbackOutcome, Failure>> {
        let f = match &self.imp {
            Imp::Real(r) => {
                let helper = r.helper.clone();
                let device = target.device;
                let run = on_thread("detent-rollback", move || {
                    patient(|| helper.rollback(device.clone())).map_err(|e| helper_failure(&e))
                });
                return async move {
                    run.await.unwrap_or_else(|| {
                        Err(Failure::new(
                            FailureKind::Other,
                            "the rollback stopped",
                            true,
                        ))
                    })
                }
                .boxed();
            }
            Imp::Fake(f) => f,
        };
        let installer = f.installer.clone();
        let journal = f.journal.clone();
        let cfg = f.cfg;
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

    /// Undoes `targets`, which all belong to journal entry `entry`. The real
    /// helper undoes the whole entry after **one** confirmation in its own
    /// window (`RollbackEntry`), not one window per device; the fake rolls
    /// each target back in turn. One result per device.
    pub(crate) fn roll_back_entry(
        &self,
        entry: EntryId,
        targets: Vec<UndoTarget>,
    ) -> BoxFuture<'static, Vec<DeviceResult>> {
        if let Imp::Real(r) = &self.imp {
            let helper = r.helper.clone();
            let devices: Vec<DeviceInstanceId> = targets.into_iter().map(|t| t.device).collect();
            return on_thread("detent-undo", move || {
                match patient(|| helper.rollback_entry(entry)) {
                    Ok(results) => results
                        .into_iter()
                        .map(|r| {
                            let res = match r.result {
                                RollbackResult::RolledBack(o) => Ok(o),
                                RollbackResult::Failed { message } => {
                                    Err(Failure::new(FailureKind::Other, message, true))
                                }
                            };
                            (r.device_instance_id, res)
                        })
                        .collect(),
                    Err(e) => {
                        let f = helper_failure(&e);
                        devices.into_iter().map(|d| (d, Err(f.clone()))).collect()
                    }
                }
            })
            .map(Option::unwrap_or_default)
            .boxed();
        }
        let steps: Vec<_> = targets
            .into_iter()
            .map(|t| (t.device.clone(), self.roll_back(t)))
            .collect();
        async move {
            let mut out = Vec::new();
            for (device, f) in steps {
                out.push((device, f.await));
            }
            out
        }
        .boxed()
    }

    /// Re-attaches to a batch the helper is already running (the app was
    /// closed or crashed during installs). Never starts the helper, so no
    /// UAC prompt. `None` for fakes, with no helper, or when it is idle.
    pub(crate) fn attach(
        &self,
    ) -> BoxFuture<'static, Option<(BoxFuture<'static, ()>, BatchHandle)>> {
        let Imp::Real(r) = &self.imp else {
            return futures::future::ready(None).boxed();
        };
        let helper = r.helper.clone();
        on_thread("detent-attach", move || {
            helper.attach().unwrap_or_else(|e| {
                eprintln!("detent-app: attach: {e}");
                None
            })
        })
        .map(Option::flatten)
        .boxed()
    }

    /// Full driver backups, newest first (the real app reads the helper's
    /// `%ProgramData%\\Detent\\backups`).
    pub(crate) fn backups(&self) -> Vec<Backup> {
        match &self.imp {
            Imp::Real(_) => real_backups()
                .into_iter()
                .map(|b| Backup { at: b.at })
                .collect(),
            Imp::Fake(f) => {
                let mut b = f.backups.lock().map(|b| b.clone()).unwrap_or_default();
                b.sort_by_key(|x| std::cmp::Reverse(x.at));
                b
            }
        }
    }

    /// Backs up every third-party driver (the helper needs no confirmation:
    /// it changes no driver).
    pub(crate) fn back_up(&self) -> BoxFuture<'static, Result<(), Failure>> {
        let f = match &self.imp {
            Imp::Real(r) => {
                let helper = r.helper.clone();
                return on_thread("detent-backup", move || {
                    helper.backup().map(|_| ()).map_err(|e| helper_failure(&e))
                })
                .map(|r| r.unwrap_or_else(|| Err(stopped("the backup"))))
                .boxed();
            }
            Imp::Fake(f) => f,
        };
        let backups = f.backups.clone();
        let cfg = f.cfg;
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

    /// Restores the full backup made at `at` (the helper confirms in its own
    /// window); resolves with the devices it put back.
    pub(crate) fn restore_backup(
        &self,
        at: Timestamp,
    ) -> BoxFuture<'static, Result<Vec<DeviceInstanceId>, Failure>> {
        let f = match &self.imp {
            Imp::Real(r) => {
                let helper = r.helper.clone();
                return on_thread("detent-restore", move || {
                    let id = real_backups()
                        .into_iter()
                        .find(|b| b.at == at)
                        .map(|b| b.id)
                        .ok_or_else(|| {
                            Failure::new(FailureKind::Other, "that backup is gone", false)
                        })?;
                    let results = patient(|| helper.restore_backup(id.clone()))
                        .map_err(|e| helper_failure(&e))?;
                    Ok(results
                        .into_iter()
                        .filter(|r| matches!(r.result, RollbackResult::RolledBack(_)))
                        .map(|r| r.device_instance_id)
                        .collect())
                })
                .map(|r| r.unwrap_or_else(|| Err(stopped("the restore"))))
                .boxed();
            }
            Imp::Fake(f) => f,
        };
        let cfg = f.cfg;
        async move {
            delay(Duration::from_secs(10), cfg).await;
            Ok(Vec::new())
        }
        .boxed()
    }

    /// The driver-pack folders the helper installs from (its own list, which
    /// only it can write). The fake trusts every folder: `None`.
    pub(crate) fn trusted_pack_folders(&self) -> Option<Vec<PathBuf>> {
        match &self.imp {
            Imp::Real(_) => Some(
                detent_ipc::files::data_dir()
                    .map(|d| detent_ipc::files::read_pack_folders(&d))
                    .unwrap_or_default(),
            ),
            Imp::Fake(_) => None,
        }
    }

    /// Sends the whole picked pack-folder list to the helper, which asks the
    /// person to approve any new folder in its own window; resolves with the
    /// list it kept. The fake keeps them all.
    pub(crate) fn set_pack_folders(
        &self,
        folders: Vec<PathBuf>,
    ) -> BoxFuture<'static, Result<Vec<PathBuf>, Failure>> {
        let Imp::Real(r) = &self.imp else {
            return futures::future::ready(Ok(folders)).boxed();
        };
        let helper = r.helper.clone();
        let list = folders
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        on_thread("detent-packs", move || {
            helper
                .set_pack_folders(list)
                .map(|kept| kept.into_iter().map(PathBuf::from).collect())
                .map_err(|e| helper_failure(&e))
        })
        .map(|r| r.unwrap_or_else(|| Err(stopped("the helper"))))
        .boxed()
    }

    /// Pairs with `link`'s driver server: the server, then the helper (its
    /// own window asks the person to allow it), then the settings file;
    /// then notifications, when the scheduled task can be set up. Resolves
    /// with the settings as saved. The fake pairs `settings` in memory.
    pub(crate) fn pair_depot(
        &self,
        link: PairLink,
        settings: Settings,
    ) -> BoxFuture<'static, Result<Settings, String>> {
        let Imp::Real(r) = &self.imp else {
            let mut s = settings;
            s.pair_depot(DepotSettings {
                url: link.endpoint.base(),
                token: "fake".into(),
                device_id: "fake-pc".into(),
                name: "Home server".into(),
                notify: true,
                sources_before: None,
            });
            return futures::future::ready(Ok(s)).boxed();
        };
        let helper = r.helper.clone();
        on_thread("detent-pair", move || {
            let path = settings_path()?;
            let set = depot_setter(&helper);
            let name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows PC".into());
            pairing::pair(&link, &name, &path, &set).map_err(|e| e.to_string())?;
            if notify_task(true).is_ok() {
                let _ = pairing::set_notify(&path, true);
            }
            Ok(Settings::load(&path).0)
        })
        .map(|r| r.unwrap_or_else(|| Err("Pairing stopped.".into())))
        .boxed()
    }

    /// Unpairs: the token is revoked, the helper forgets the server, the
    /// source switches come back, the notification task goes. Resolves with
    /// the settings as saved.
    pub(crate) fn unpair_depot(
        &self,
        settings: Settings,
    ) -> BoxFuture<'static, Result<Settings, String>> {
        let Imp::Real(r) = &self.imp else {
            let mut s = settings;
            s.unpair_depot();
            return futures::future::ready(Ok(s)).boxed();
        };
        let helper = r.helper.clone();
        on_thread("detent-unpair", move || {
            let path = settings_path()?;
            let set = depot_setter(&helper);
            let u = pairing::unpair(&path, &set)?;
            for n in &u.notes {
                eprintln!("detent-app: unpair: {n}");
            }
            if let Err(e) = notify_task(false) {
                eprintln!("detent-app: unpair: {e}");
            }
            Ok(Settings::load(&path).0)
        })
        .map(|r| r.unwrap_or_else(|| Err("Unpairing stopped.".into())))
        .boxed()
    }

    /// Turns new-driver notifications on (the scheduled task) or off.
    pub(crate) fn set_depot_notify(
        &self,
        on: bool,
        settings: Settings,
    ) -> BoxFuture<'static, Result<Settings, String>> {
        if !self.is_real() {
            let mut s = settings;
            if let Some(d) = s.depot.as_mut() {
                d.notify = on;
            }
            return futures::future::ready(Ok(s)).boxed();
        }
        on_thread("detent-notify-task", move || {
            let path = settings_path()?;
            notify_task(on)?;
            pairing::set_notify(&path, on)?;
            Ok(Settings::load(&path).0)
        })
        .map(|r| r.unwrap_or_else(|| Err("Stopped.".into())))
        .boxed()
    }

    /// Restarts the PC (only ever after the person clicked Restart). The
    /// fake only waits.
    pub(crate) fn restart(&self) -> BoxFuture<'static, Result<(), Failure>> {
        if self.is_real() {
            return on_thread("detent-restart", restart_windows)
                .map(|r| r.unwrap_or_else(|| Err(unsupported())))
                .boxed();
        }
        async move {
            futures_timer::Delay::new(Duration::from_millis(1500)).await;
            Ok(())
        }
        .boxed()
    }

    /// The fake's app update: ready this long after the first results, so
    /// the dot can be seen. `None` for the real PC (see [`Backend::check_app_update`]).
    pub(crate) fn app_update_after(&self) -> Option<(Duration, &'static str)> {
        match self.imp {
            Imp::Fake(_) => Some((Duration::from_secs(9), "0.2.2")),
            Imp::Real(_) => None,
        }
    }

    /// Checks for a newer Detent: the daily check (only when due and
    /// `enabled`, the user's "Auto-update app"), a person's "Check for
    /// updates" click or the check after a failed update (always). A newer release this build can install is
    /// downloaded and verified quietly first. The fake finds nothing (its
    /// update comes from [`Backend::app_update_after`]). Errors are logged;
    /// only the click shows them ("Couldn't check").
    pub(crate) fn check_app_update(
        &self,
        kind: CheckKind,
    ) -> BoxFuture<'static, Result<UpdateFound, String>> {
        let Imp::Real(r) = &self.imp else {
            return async move {
                if kind == CheckKind::Manual {
                    futures_timer::Delay::new(Duration::from_millis(1200)).await;
                }
                Ok(UpdateFound::Nothing)
            }
            .boxed();
        };
        if let Ok(slot) = r.update.lock()
            && let Some(ready) = slot.as_ref()
        {
            let v = ready.release.version.to_string();
            return futures::future::ready(Ok(UpdateFound::Ready(v))).boxed();
        }
        let slot = r.update.clone();
        on_thread("detent-app-update", move || {
            let updater = detent_update::Updater::new(detent_update::Config::installed());
            if !kind.goes_ahead(|enabled| updater.due(enabled)) {
                return Ok(UpdateFound::NotDue);
            }
            let found = match updater.check() {
                Ok(detent_update::Check::UpToDate) => return Ok(UpdateFound::Nothing),
                Ok(detent_update::Check::Manual(latest)) => {
                    return Ok(UpdateFound::Get {
                        version: latest.version.to_string(),
                        page: latest.page_url(),
                    });
                }
                Ok(detent_update::Check::Available(offer)) => updater
                    .download(&offer, &mut |_, _| {})
                    .map_err(|e| format!("update download: {e}")),
                Err(e) => Err(format!("update check: {e}")),
            };
            match found {
                Ok(ready) => {
                    let v = ready.release.version.to_string();
                    if let Ok(mut s) = slot.lock() {
                        *s = Some(ready);
                    }
                    Ok(UpdateFound::Ready(v))
                }
                Err(e) => {
                    eprintln!("detent-app: {e}");
                    Err(e)
                }
            }
        })
        .map(|r| r.unwrap_or_else(|| Err("update check: no thread".into())))
        .boxed()
    }

    /// Applies the ready app update. The real helper swaps the files (one
    /// UAC prompt) after this app exits, then starts the new version:
    /// `Ok(true)` means quit now. A refused update is no longer ready, in
    /// case its download is what's wrong; one the person cancelled is. The
    /// fake only waits.
    pub(crate) fn apply_app_update(&self) -> BoxFuture<'static, Result<bool, Failure>> {
        let Imp::Real(r) = &self.imp else {
            return async move {
                futures_timer::Delay::new(Duration::from_millis(900)).await;
                Ok(false)
            }
            .boxed();
        };
        let slot = r.update.clone();
        let Some(ready) = slot.lock().ok().and_then(|s| s.clone()) else {
            return futures::future::ready(Err(unsupported())).boxed();
        };
        on_thread("detent-app-apply", move || {
            let updater = detent_update::Updater::new(detent_update::Config::installed());
            // Waits for the helper's verdict; a refusal leaves this app open
            // with nothing changed (the helper's sentence is in the log).
            updater.apply(&ready, true).map(|()| true).map_err(|e| {
                eprintln!("detent-app: update apply: {e}");
                let kind = match e {
                    detent_update::UpdateError::ElevationCancelled => FailureKind::Cancelled,
                    _ => FailureKind::Other,
                };
                if kind != FailureKind::Cancelled
                    && let Ok(mut s) = slot.lock()
                {
                    *s = None;
                }
                Failure::new(kind, e.to_string(), true)
            })
        })
        .map(|r| r.unwrap_or_else(|| Err(unsupported())))
        .boxed()
    }
}

fn settings_path() -> Result<PathBuf, String> {
    detent_sources::settings::default_path().ok_or_else(|| "Detent has no settings folder.".into())
}

/// Sets or clears the helper's driver server (waiting out a busy helper).
fn depot_setter(helper: &HelperClient) -> impl Fn(Option<(&str, &str)>) -> Result<(), String> {
    let helper = helper.clone();
    move |l| {
        let login = l.map(|(url, token)| DepotLogin {
            url: url.to_owned(),
            token: token.to_owned(),
        });
        patient(|| helper.set_depot(login.clone()))
            .map(drop)
            .map_err(|e| e.to_string())
    }
}

/// Installs or removes the per-user task that runs `detent-app.exe
/// --notify` at logon and every 4 hours.
fn notify_task(on: bool) -> Result<(), String> {
    if on {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let _ = desktop::register_app_id();
        desktop::install_task(&exe)
    } else {
        desktop::remove_task()
    }
}

fn unsupported() -> Failure {
    Failure::new(FailureKind::Other, "not available", false)
}

fn stopped(what: &str) -> Failure {
    Failure::new(FailureKind::Other, format!("{what} stopped"), true)
}

/// The helper's backups, newest first (none off Windows).
fn real_backups() -> Vec<detent_ipc::files::BackupInfo> {
    detent_ipc::files::data_dir()
        .map(|d| detent_ipc::files::list_backups(&d))
        .unwrap_or_default()
}

/// Restarts Windows now (`shutdown /r /t 0`; no console window).
#[cfg(windows)]
fn restart_windows() -> Result<(), Failure> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    // By full path: a bare name is also looked up next to this app first.
    let windir = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let exe = std::path::Path::new(&windir)
        .join("System32")
        .join("shutdown.exe");
    let status = std::process::Command::new(exe)
        .args(["/r", "/t", "0"])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| Failure::new(FailureKind::Other, e.to_string(), true))?;
    if status.success() {
        Ok(())
    } else {
        Err(Failure::new(
            FailureKind::Other,
            format!("shutdown.exe exited with {status}"),
            true,
        ))
    }
}

#[cfg(not(windows))]
fn restart_windows() -> Result<(), Failure> {
    Err(unsupported())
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
        extension: Some(false),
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
        boot_time: None,
    });
    j.record_batch(BatchRecord {
        started_at: at(3),
        finished_at: Some(at(3)),
        restore_point: RestorePointStatus::Created { sequence: 100 },
        items: vec![item(3, "Intel Wi-Fi 6E AX211", "23.20.0.4", "23.30.0.6")],
        reboot_pending: false,
        boot_time: None,
    });
    j
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// The notification's sender is the Start-menu shortcut's id, which
    /// Velopack sets from `detent-update`'s.
    #[test]
    fn notifications_use_the_shortcuts_app_id() {
        assert_eq!(desktop::APP_USER_MODEL_ID, detent_update::APP_USER_MODEL_ID);
    }

    #[test]
    fn a_click_ignores_the_schedule_and_the_switch() {
        let never_due = |_: bool| false;
        assert!(CheckKind::Manual.goes_ahead(never_due));
        assert!(CheckKind::Again.goes_ahead(never_due));
        assert!(!CheckKind::Daily { enabled: true }.goes_ahead(never_due));
        // The switch reaches the schedule, which says no when it is off.
        assert!(!CheckKind::Daily { enabled: false }.goes_ahead(|on| on));
        assert!(CheckKind::Daily { enabled: true }.goes_ahead(|on| on));
    }

    #[test]
    fn the_fakes_manual_check_finds_nothing() {
        let b = Backend::new(BackendKind::Fake(FakeSet::Prototype));
        let r = futures::executor::block_on(b.check_app_update(CheckKind::Manual));
        assert_eq!(r, Ok(UpdateFound::Nothing));
    }

    #[test]
    fn the_fake_pairs_and_unpairs_in_memory() {
        let b = Backend::new(BackendKind::Fake(FakeSet::Prototype));
        let link = PairLink::parse("detent://pair?url=https://server&code=AB-12").unwrap();
        let s = futures::executor::block_on(b.pair_depot(link, Settings::default())).unwrap();
        let d = s.depot.clone().unwrap();
        assert_eq!(d.url, "https://server:443");
        assert!(d.notify);
        assert!(!s.sources.catalog);
        let s = futures::executor::block_on(b.set_depot_notify(false, s)).unwrap();
        assert!(!s.depot.as_ref().unwrap().notify);
        let s = futures::executor::block_on(b.unpair_depot(s)).unwrap();
        assert!(s.depot.is_none() && s.sources.catalog);
    }
}
