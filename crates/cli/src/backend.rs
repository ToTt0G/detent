//! Where the CLI gets its data and does its work: this PC, or fake data.
//!
//! [`Backend`] is the CLI's single seam. Commands and MCP tools only talk to
//! it, so the same code runs against
//!
//! - [`FakeBackend`]: `detent_core::fake` data (`--fake[=prototype|30|300]`),
//!   an in-memory journal, nothing touches the system; and
//! - [`SystemBackend`]: this Windows PC. Devices come from `detent-wu`'s
//!   `DeviceInventory`; updates from every source the settings file asks for
//!   (Windows Update, the Microsoft Update Catalog, NVIDIA, SDIO driver
//!   packs), built by `detent-sources` exactly as the app builds them;
//!   history from the journal the helper writes; installs/rollbacks go
//!   through the elevated helper via `detent-ipc`'s `HelperClient` (whose
//!   own window asks the person to confirm).
//!
//! The CLI is never elevated and never installs anything itself.

use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

use detent_core::{
    DeviceInstanceId,
    batch::BatchPlan,
    device::{Device, InstalledDriver},
    fake::{FakeConfig, FakeInstaller, FakeScenario},
    ids::EntryId,
    journal::{
        BatchItem, BatchRecord, ItemOutcome, Journal, RestorePointStatus, RollbackMethod,
        RollbackRecord, Timestamp, UndoTarget,
    },
    pipeline::ItemState,
    runner::{BatchEvent, BatchReport, LocalRunner, RunnerOptions},
    source::{BatchHandle, BatchRunner, Inventory, RollbackOutcome, Source},
};
use detent_ipc::{ClientKind, DepotLogin};
use detent_sdio::matcher::Target;
use detent_sources::{Settings, settings::LoadProblem};
use detent_wu::system::SystemFacts;
use futures::{FutureExt, StreamExt, channel::mpsc, future::BoxFuture};

#[cfg(windows)]
use crate::error::Exit;
use crate::{
    args::{FakeSet, FakeTiming},
    error::CliError,
};

/// Everything a command needs from the outside world.
pub trait Backend: Send + Sync {
    /// `windows` or `fake:<set>`; printed in every JSON envelope.
    fn label(&self) -> String;

    /// Lists devices (fast, no network).
    fn inventory(&self) -> Result<Arc<dyn Inventory>, CliError>;

    /// Driver sources to search.
    fn sources(&self) -> Result<Vec<Arc<dyn Source>>, CliError>;

    /// The person's settings: which sources count, ignored devices. The
    /// default (fakes) is the defaults, with the fake driver packs counted.
    fn settings(&self) -> Settings {
        fake_settings()
    }

    /// Runs install batches. For the real PC this is the helper connection,
    /// which shows its own confirmation window before anything happens.
    fn runner(&self, client: ClientKind) -> Result<Arc<dyn BatchRunner>, CliError>;

    /// The install journal, as last written.
    fn journal(&self) -> Result<Journal, CliError>;

    /// Undoes everything still undoable from journal entry `entry`, with
    /// **one** confirmation in the helper's window for the whole entry. One
    /// result per device, newest change first; a failed device does not stop
    /// the others. `Err` when nothing was attempted (declined, helper
    /// unreachable, nothing left to undo).
    fn rollback_entry(
        &self,
        entry: EntryId,
        client: ClientKind,
    ) -> BoxFuture<'_, Result<Vec<DeviceUndo>, CliError>>;

    /// The settings file `detent depot`, `notify`, `sources` and `ignored`
    /// read and change; `None` when there is none to change (fakes without
    /// `DETENT_SETTINGS`).
    fn settings_file(&self) -> Option<PathBuf> {
        None
    }

    /// Sets (after the person allows it in the helper's window) or clears
    /// the driver server Detent's helper installs from. Returns its address
    /// as the helper keeps it. Blocks.
    fn set_depot(&self, _login: Option<DepotLogin>) -> Result<Option<String>, CliError> {
        Err(CliError::unavailable(
            "No helper to keep a driver server here",
        ))
    }

    /// Replaces the driver-pack folders Detent's helper installs from (its
    /// own list) with `folders`, after the person approves the new ones in
    /// its window. Returns the list it kept. Blocks.
    fn set_pack_folders(&self, _folders: Vec<PathBuf>) -> Result<Vec<PathBuf>, CliError> {
        Err(CliError::unavailable(
            "No helper to keep driver-pack folders here",
        ))
    }

    /// The driver-pack folders the helper installs from, read without
    /// starting it.
    fn trusted_pack_folders(&self) -> Vec<PathBuf> {
        Vec::new()
    }

    /// This PC as the driver server sees it: the matching target and the
    /// system facts (SMBIOS). The default is a made-up Windows 11 PC.
    fn this_pc(&self) -> (Target, SystemFacts) {
        (
            Target::for_system(Some(26100), Some(false), None),
            SystemFacts {
                build: Some(26100),
                ..SystemFacts::default()
            },
        )
    }

    /// This PC's name, for the driver server's device list.
    fn device_name(&self) -> String {
        "FAKE-PC".into()
    }

    /// Whether Windows notifications and scheduled tasks are real here
    /// (not with `--fake`).
    fn desktop(&self) -> bool {
        false
    }
}

/// How one device of an undone entry went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceUndo {
    pub device: DeviceInstanceId,
    /// What Windows went back to, or why it couldn't (third-party text).
    pub result: Result<RollbackOutcome, String>,
}

// ------------------------------------------------------------------ fake

/// Fake data, fake installs, an in-memory journal. Never touches the system.
pub struct FakeBackend {
    set: FakeSet,
    devices: Vec<Device>,
    inventory: Arc<dyn Inventory>,
    sources: Vec<Arc<dyn Source>>,
    installer: Arc<FakeInstaller>,
    journal: Arc<Mutex<Journal>>,
    /// Install, undo and read history through the helper's test mode
    /// instead of in-process fakes.
    test_helper: bool,
    /// The settings file for `depot`, `notify`, `sources` and `ignored`
    /// (`DETENT_SETTINGS`).
    settings_file: Option<PathBuf>,
    /// The helper's driver server, when there is no test helper.
    depot: Mutex<Option<String>>,
    /// The helper's driver-pack folders.
    packs: Mutex<Vec<PathBuf>>,
}

impl std::fmt::Debug for FakeBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeBackend")
            .field("set", &self.set)
            .field("test_helper", &self.test_helper)
            .finish_non_exhaustive()
    }
}

/// When the seeded fake history happened: 2026-12-01 09:20 UTC.
const FAKE_HISTORY_AT: u64 = 1_796_116_800;

impl FakeBackend {
    /// A fake PC for `set`, running at `timing`.
    #[must_use]
    pub fn new(set: FakeSet, timing: FakeTiming) -> Self {
        let scenario = match set {
            FakeSet::Prototype => FakeScenario::prototype(),
            FakeSet::Generated(n) => FakeScenario::generated(n),
        };
        let cfg = match timing {
            FakeTiming::Instant => FakeConfig::instant(),
            FakeTiming::Demo => FakeConfig::demo(),
            FakeTiming::Realistic => FakeConfig::realistic(),
        };
        let journal = seed_journal(&scenario);
        let devices = scenario.devices.clone();
        let (inventory, sources, installer) = scenario.into_fakes(cfg);
        Self {
            set,
            devices,
            inventory,
            sources,
            installer,
            journal: Arc::new(Mutex::new(journal)),
            test_helper: false,
            settings_file: None,
            depot: Mutex::new(None),
            // The made-up folder of `fake_settings` counts as approved.
            packs: Mutex::new(fake_settings().sources.pack_folders),
        }
    }

    /// Lets `detent depot`, `notify`, `sources` and `ignored` use the
    /// settings file at `path` (the fakes' other commands never read it).
    /// No driver-pack folder is approved yet.
    #[must_use]
    pub fn with_settings_file(mut self, path: PathBuf) -> Self {
        self.settings_file = Some(path);
        self.packs = Mutex::default();
        self
    }

    /// Sends installs and rollbacks to the helper's `--fake
    /// --test-unelevated` mode (which serves the same prototype data), so
    /// the whole path through the pipe and the helper's window can be
    /// tested on a real PC without admin rights or driver changes.
    #[must_use]
    pub fn with_test_helper(mut self) -> Self {
        self.test_helper = true;
        self
    }

    fn journal_lock(&self) -> Result<std::sync::MutexGuard<'_, Journal>, CliError> {
        self.journal
            .lock()
            .map_err(|_| CliError::error("the fake journal is unusable after a crash"))
    }
}

/// One past batch on a device that is up to date now, so `history` and
/// `undo` have something to show. Empty if every device has an update.
fn seed_journal(s: &FakeScenario) -> Journal {
    let mut j = Journal::default();
    let Some(device) = s
        .devices
        .iter()
        .find(|d| d.installed.is_some() && !s.candidates.iter().any(|c| c.device == d.instance_id))
    else {
        return j;
    };
    let after = device.installed.clone();
    let before = after.as_ref().map(|a| InstalledDriver {
        version: "10.0.22621.1".parse().ok(),
        date: detent_core::version::DriverDate::new(2024, 3, 15).ok(),
        ..a.clone()
    });
    let Ok(candidate) =
        detent_core::CandidateId::new("wu:de7e0000-0000-4000-8000-0000000000ff:200")
    else {
        return j;
    };
    j.record_batch(BatchRecord {
        started_at: Timestamp(FAKE_HISTORY_AT),
        finished_at: Some(Timestamp(FAKE_HISTORY_AT + 95)),
        restore_point: RestorePointStatus::Created { sequence: 100 },
        items: vec![BatchItem {
            device: device.instance_id.clone(),
            device_name: device.name.clone(),
            candidate,
            before,
            after,
            outcome: ItemOutcome::Installed {
                reboot_required: false,
            },
            extension: Some(false),
        }],
        reboot_pending: false,
        boot_time: None,
    });
    j
}

impl Backend for FakeBackend {
    fn label(&self) -> String {
        format!("fake:{}", self.set)
    }

    fn inventory(&self) -> Result<Arc<dyn Inventory>, CliError> {
        Ok(self.inventory.clone())
    }

    fn sources(&self) -> Result<Vec<Arc<dyn Source>>, CliError> {
        Ok(self.sources.clone())
    }

    fn runner(&self, client: ClientKind) -> Result<Arc<dyn BatchRunner>, CliError> {
        if self.test_helper {
            return helper_runner(HelperMode::TestUnelevated, client);
        }
        Ok(Arc::new(RecordingRunner {
            inner: LocalRunner::new(
                self.sources.clone(),
                self.installer.clone(),
                RunnerOptions::default(),
            ),
            devices: self.devices.clone(),
            journal: self.journal.clone(),
        }))
    }

    fn journal(&self) -> Result<Journal, CliError> {
        if self.test_helper {
            return helper_journal(HelperMode::TestUnelevated);
        }
        Ok(self.journal_lock()?.clone())
    }

    fn rollback_entry(
        &self,
        entry: EntryId,
        client: ClientKind,
    ) -> BoxFuture<'_, Result<Vec<DeviceUndo>, CliError>> {
        if self.test_helper {
            return helper_rollback_entry(HelperMode::TestUnelevated, entry, client);
        }
        self.fake_rollback_entry(entry)
    }

    fn settings_file(&self) -> Option<PathBuf> {
        self.settings_file.clone()
    }

    fn set_depot(&self, login: Option<DepotLogin>) -> Result<Option<String>, CliError> {
        if self.test_helper {
            return helper_set_depot(HelperMode::TestUnelevated, login);
        }
        // Like the helper: the address in canonical form.
        let url = match login {
            Some(l) => Some(
                detent_sources::depot::Endpoint::parse(&l.url)
                    .map_err(CliError::usage)?
                    .base(),
            ),
            None => None,
        };
        *self
            .depot
            .lock()
            .map_err(|_| CliError::error("the fake helper is unusable after a crash"))? =
            url.clone();
        Ok(url)
    }

    fn set_pack_folders(&self, folders: Vec<PathBuf>) -> Result<Vec<PathBuf>, CliError> {
        let kept = if self.test_helper {
            helper_set_pack_folders(HelperMode::TestUnelevated, &folders)?
        } else {
            detent_ipc::files::clean_pack_folders(folders)
        };
        *self
            .packs
            .lock()
            .map_err(|_| CliError::error("the fake helper is unusable after a crash"))? =
            kept.clone();
        Ok(kept)
    }

    fn trusted_pack_folders(&self) -> Vec<PathBuf> {
        self.packs.lock().map(|p| p.clone()).unwrap_or_default()
    }
}

impl FakeBackend {
    fn fake_rollback_entry(
        &self,
        entry: EntryId,
    ) -> BoxFuture<'_, Result<Vec<DeviceUndo>, CliError>> {
        async move {
            let mut j = self.journal_lock()?;
            let targets = one_per_device(j.undo_targets(entry));
            if targets.is_empty() {
                return Err(CliError::not_found(format!(
                    "Nothing left to undo in #{}",
                    entry.0
                )));
            }
            let mut out = Vec::new();
            for target in targets {
                let before = bound_after(&j, &target);
                j.record_rollback(RollbackRecord {
                    at: Timestamp::now(),
                    undoes: target.entry,
                    device: target.device.clone(),
                    device_name: target.device_name.clone(),
                    method: RollbackMethod::DiRollbackDriver,
                    before,
                    after: target.restores.clone(),
                    succeeded: true,
                    message: None,
                    reboot_required: false,
                });
                out.push(DeviceUndo {
                    device: target.device,
                    result: Ok(RollbackOutcome {
                        method: RollbackMethod::DiRollbackDriver,
                        bound_after: target.restores,
                        reboot_required: false,
                    }),
                });
            }
            Ok(out)
        }
        .boxed()
    }
}

/// The newest change per device, like the helper: a batch that changed a
/// device's driver and added an extension is undone once per device.
fn one_per_device(mut targets: Vec<UndoTarget>) -> Vec<UndoTarget> {
    let mut seen = Vec::new();
    targets.retain(|t| {
        let new = !seen.contains(&t.device);
        seen.push(t.device.clone());
        new
    });
    targets
}

/// The defaults, with driver packs counted though no folder is picked (the
/// fakes' packs need none). Never read from or written to disk.
#[must_use]
pub fn fake_settings() -> Settings {
    let mut s = Settings::default();
    s.sources.pack_folders = vec!["fake".into()];
    s
}

/// What `target`'s entry left bound on its device.
fn bound_after(j: &Journal, target: &UndoTarget) -> Option<InstalledDriver> {
    match &j.get(target.entry)?.kind {
        detent_core::journal::EntryKind::Batch(b) => b
            .items
            .iter()
            .find(|i| i.device == target.device)
            .and_then(|i| i.after.clone()),
        detent_core::journal::EntryKind::Rollback(r) => r.after.clone(),
    }
}

/// `LocalRunner` over fakes that also writes the journal when a batch
/// finishes, like the helper does for real installs.
struct RecordingRunner {
    inner: LocalRunner,
    devices: Vec<Device>,
    journal: Arc<Mutex<Journal>>,
}

impl BatchRunner for RecordingRunner {
    fn run(&self, plan: BatchPlan) -> (BoxFuture<'static, ()>, BatchHandle) {
        let started_at = Timestamp::now();
        let (inner_fut, inner) = self.inner.run(plan.clone());
        let (tx, events) = mpsc::unbounded();
        let devices = self.devices.clone();
        let journal = self.journal.clone();
        let mut inner_events = inner.events;
        let forward = async move {
            while let Some(ev) = inner_events.next().await {
                if let BatchEvent::Finished(report) = &ev
                    && let Some(record) = batch_record(&plan, &devices, report, started_at)
                    && let Ok(mut j) = journal.lock()
                {
                    j.record_batch(record);
                }
                let _ = tx.unbounded_send(ev);
            }
        };
        let fut = async move {
            futures::join!(inner_fut, forward);
        }
        .boxed();
        (
            fut,
            BatchHandle {
                events,
                control: inner.control,
            },
        )
    }
}

/// The journal record for a finished batch; `None` if nothing was attempted.
fn batch_record(
    plan: &BatchPlan,
    devices: &[Device],
    report: &BatchReport,
    started_at: Timestamp,
) -> Option<BatchRecord> {
    let installed_before = |id: &DeviceInstanceId| {
        devices
            .iter()
            .find(|d| &d.instance_id == id)
            .and_then(|d| d.installed.clone())
    };
    let items: Vec<BatchItem> = report
        .items
        .iter()
        .filter_map(|it| {
            let offer = plan.items.iter().find(|o| o.candidate.id == it.id)?;
            let outcome = match &it.state {
                ItemState::Done { reboot_required } => ItemOutcome::Installed {
                    reboot_required: *reboot_required,
                },
                ItemState::Failed { message, .. } => ItemOutcome::Failed {
                    message: message.clone(),
                },
                _ => ItemOutcome::Cancelled,
            };
            Some(BatchItem {
                device: offer.candidate.device.clone(),
                device_name: offer.device_name.clone(),
                candidate: it.id.clone(),
                before: installed_before(&offer.candidate.device),
                after: report
                    .installed
                    .iter()
                    .find(|(id, _)| id == &it.id)
                    .and_then(|(_, o)| o.bound_after.clone()),
                outcome,
                extension: Some(offer.candidate.is_extension()),
            })
        })
        .collect();
    if items
        .iter()
        .all(|i| matches!(i.outcome, ItemOutcome::Cancelled))
    {
        return None;
    }
    Some(BatchRecord {
        started_at,
        finished_at: Some(Timestamp::now()),
        restore_point: report
            .restore_point
            .clone()
            .unwrap_or(RestorePointStatus::NotRequested),
        items,
        reboot_pending: report.summary.reboot_required,
        boot_time: detent_ipc::boot_time(),
    })
}

// ------------------------------------------------------------------ helper

/// Which helper installs and rollbacks go to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelperMode {
    /// The real, elevated `detent-helper.exe` (UAC once per session).
    Real,
    /// The helper's `--fake --test-unelevated` mode: its own pipe, no UAC,
    /// fake installs, journal in `%TEMP%\detent-helper-fake`. Testing aid,
    /// used with `--fake` data so the ids match.
    TestUnelevated,
}

/// `detent-helper.exe` next to this exe (the only place the client starts
/// it from, and the helper only accepts clients from its own directory).
#[cfg(windows)]
fn helper_client(
    mode: HelperMode,
    client: ClientKind,
) -> Result<detent_ipc::client::HelperClient, CliError> {
    use detent_ipc::client::{HelperClient, PipeConnector};
    let exe = std::env::current_exe()
        .map_err(|e| CliError::unavailable(format!("Can't find detent.exe's folder: {e}")))?
        .with_file_name("detent-helper.exe");
    if !exe.is_file() {
        return Err(CliError::unavailable(format!(
            "Installing and undoing need {}, which is missing. Reinstall Detent",
            exe.display()
        )));
    }
    let connector = match mode {
        HelperMode::Real => PipeConnector::new(),
        HelperMode::TestUnelevated => PipeConnector::test_unelevated(),
    }
    .map_err(|e| CliError::unavailable(format!("Can't reach Detent's helper: {e}")))?;
    Ok(HelperClient::new(Arc::new(connector), client))
}

/// Maps a helper-client error to the CLI's exit codes.
#[cfg(windows)]
fn helper_error(e: &detent_ipc::client::ClientError) -> CliError {
    use detent_ipc::{ErrorCode, IpcError, client::ClientError as E};
    let message = e.to_string();
    let exit = match e {
        E::ElevationDeclined
        | E::Helper(IpcError {
            code: ErrorCode::Declined,
            ..
        }) => Exit::Declined,
        E::NotRunning | E::Launch(_) | E::Connection(_) => Exit::Unavailable,
        E::Helper(IpcError {
            code: ErrorCode::NotFound,
            ..
        }) => Exit::NotFound,
        _ => Exit::Error,
    };
    CliError { exit, message }
}

/// The helper as a `BatchRunner`. Cheap: nothing connects until the batch
/// starts; then the helper starts if needed and shows its confirmation window.
#[cfg(windows)]
fn helper_runner(mode: HelperMode, client: ClientKind) -> Result<Arc<dyn BatchRunner>, CliError> {
    Ok(Arc::new(helper_client(mode, client)?))
}

#[cfg(not(windows))]
fn helper_runner(_mode: HelperMode, _client: ClientKind) -> Result<Arc<dyn BatchRunner>, CliError> {
    Err(not_windows())
}

/// `inner` behind a [`PreparingRunner`] when some vendor or SDIO switch is
/// on: drivers Detent found there become bundles in the helper's intake
/// folder before the batch reaches the helper (which starts first, as it
/// makes that folder).
///
/// [`PreparingRunner`]: detent_sources::upstreams::prepare::PreparingRunner
#[cfg(windows)]
fn with_upstreams(
    inner: Arc<dyn BatchRunner>,
    settings: &Settings,
    mode: HelperMode,
    client: ClientKind,
) -> Result<Arc<dyn BatchRunner>, CliError> {
    use detent_core::source::{Failure, FailureKind};
    use detent_sources::upstreams::prepare::PreparingRunner;
    let Some(up) = detent_sources::scan::upstreams(settings, &detent_sources::target::this_pc())
    else {
        return Ok(inner);
    };
    let helper = helper_client(mode, client)?;
    let before = Arc::new(move || {
        helper
            .ensure_running()
            .map_err(|e| Failure::new(FailureKind::Other, e.to_string(), e.retryable()))
    });
    Ok(Arc::new(PreparingRunner::new(inner, up, before)))
}

/// Asks the helper to undo journal entry `entry` (one confirmation in its
/// own window for every device in it).
#[cfg(windows)]
fn helper_rollback_entry(
    mode: HelperMode,
    entry: EntryId,
    client: ClientKind,
) -> BoxFuture<'static, Result<Vec<DeviceUndo>, CliError>> {
    use detent_ipc::RollbackResult;
    // The client blocks while the helper waits for the person: run it on its
    // own thread and resolve a future when it's done.
    let helper = match helper_client(mode, client) {
        Ok(h) => h,
        Err(e) => return futures::future::ready(Err(e)).boxed(),
    };
    let (tx, rx) = futures::channel::oneshot::channel();
    std::thread::spawn(move || {
        let r = helper
            .rollback_entry(entry)
            .map_err(|e| helper_error(&e))
            .map(|results| {
                results
                    .into_iter()
                    .map(|d| DeviceUndo {
                        device: d.device_instance_id,
                        result: match d.result {
                            RollbackResult::RolledBack(o) => Ok(o),
                            RollbackResult::Failed { message } => Err(message),
                        },
                    })
                    .collect()
            });
        let _ = tx.send(r);
    });
    async move {
        rx.await
            .unwrap_or_else(|_| Err(CliError::error("The rollback stopped unexpectedly")))
    }
    .boxed()
}

#[cfg(not(windows))]
fn helper_rollback_entry(
    _mode: HelperMode,
    _entry: EntryId,
    _client: ClientKind,
) -> BoxFuture<'static, Result<Vec<DeviceUndo>, CliError>> {
    futures::future::ready(Err(not_windows())).boxed()
}

/// Asks the helper to set or clear its driver server (its window asks the
/// person first for a new server).
#[cfg(windows)]
fn helper_set_depot(
    mode: HelperMode,
    login: Option<DepotLogin>,
) -> Result<Option<String>, CliError> {
    helper_client(mode, ClientKind::Cli)?
        .set_depot(login)
        .map_err(|e| helper_error(&e))
}

#[cfg(not(windows))]
fn helper_set_depot(
    _mode: HelperMode,
    _login: Option<DepotLogin>,
) -> Result<Option<String>, CliError> {
    Err(not_windows())
}

/// Sends the helper its whole driver-pack folder list (its window asks the
/// person first about new ones).
#[cfg(windows)]
fn helper_set_pack_folders(
    mode: HelperMode,
    folders: &[PathBuf],
) -> Result<Vec<PathBuf>, CliError> {
    let list = folders
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    helper_client(mode, ClientKind::Cli)?
        .set_pack_folders(list)
        .map(|kept| kept.into_iter().map(PathBuf::from).collect())
        .map_err(|e| helper_error(&e))
}

#[cfg(not(windows))]
fn helper_set_pack_folders(
    _mode: HelperMode,
    _folders: &[PathBuf],
) -> Result<Vec<PathBuf>, CliError> {
    Err(not_windows())
}

/// The journal the helper writes: `%ProgramData%\Detent\journal.json`
/// (admin-only writable, readable by users), or the test helper's copy.
fn helper_journal(mode: HelperMode) -> Result<Journal, CliError> {
    if !cfg!(windows) {
        return Err(CliError::unavailable(
            "Detent keeps its history only on Windows. Add --fake to try it with made-up data",
        ));
    }
    let dir = match mode {
        HelperMode::Real => {
            std::path::Path::new(&std::env::var_os("ProgramData").ok_or_else(|| {
                CliError::error("%ProgramData% is not set, so the history can't be found")
            })?)
            .join("Detent")
        }
        HelperMode::TestUnelevated => std::env::temp_dir().join("detent-helper-fake"),
    };
    let path = dir.join("journal.json");
    let unreadable = |e: &dyn std::fmt::Display| {
        CliError::error(format!("Can't read the history in {}: {e}", path.display()))
    };
    const MAX_JOURNAL_BYTES: u64 = 64 * 1024 * 1024;
    let mut bytes = Vec::new();
    match std::fs::File::open(&path).and_then(|f| {
        use std::io::Read as _;
        f.take(MAX_JOURNAL_BYTES + 1).read_to_end(&mut bytes)
    }) {
        Ok(_) if bytes.len() as u64 > MAX_JOURNAL_BYTES => Err(unreadable(&format!(
            "history file exceeds {MAX_JOURNAL_BYTES} bytes"
        ))),
        Ok(_) => {
            let s = std::str::from_utf8(&bytes).map_err(|e| unreadable(&e))?;
            Journal::from_json(s).map_err(|e| unreadable(&e))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Journal::default()),
        Err(e) => Err(unreadable(&e)),
    }
}

#[cfg(not(windows))]
fn not_windows() -> CliError {
    CliError::unavailable(
        "Detent works with real drivers only on Windows. Add --fake to try it with made-up data",
    )
}

// ------------------------------------------------------------------ system

/// Loaded settings: a broken file is reported on stderr and ignored (the
/// defaults).
pub(crate) fn or_defaults((s, problem): (Settings, Option<LoadProblem>)) -> Settings {
    if let Some(p) = problem {
        eprintln!(
            "detent: ignoring the settings file {}",
            crate::human::clean(&p.to_string())
        );
    }
    s
}

/// This PC: `detent-wu` for devices and updates, the real helper for
/// installs and rollbacks, its journal for history.
#[derive(Debug, Default)]
pub struct SystemBackend;

impl Backend for SystemBackend {
    fn label(&self) -> String {
        "windows".into()
    }

    #[cfg(windows)]
    fn inventory(&self) -> Result<Arc<dyn Inventory>, CliError> {
        Ok(Arc::new(detent_wu::DeviceInventory))
    }

    #[cfg(not(windows))]
    fn inventory(&self) -> Result<Arc<dyn Inventory>, CliError> {
        Err(not_windows())
    }

    #[cfg(windows)]
    fn sources(&self) -> Result<Vec<Arc<dyn Source>>, CliError> {
        // Policy offers driver packs only for devices without a working driver.
        Ok(detent_sources::build(
            &self.settings(),
            &detent_sources::target::this_pc(),
        ))
    }

    #[cfg(not(windows))]
    fn sources(&self) -> Result<Vec<Arc<dyn Source>>, CliError> {
        Err(not_windows())
    }

    /// `%LOCALAPPDATA%\Detent\settings.json`, the app's file (defaults if
    /// there is none; a broken one is reported on stderr and ignored).
    fn settings(&self) -> Settings {
        or_defaults(Settings::load_default())
    }

    #[cfg(windows)]
    fn runner(&self, client: ClientKind) -> Result<Arc<dyn BatchRunner>, CliError> {
        with_upstreams(
            helper_runner(HelperMode::Real, client)?,
            &self.settings(),
            HelperMode::Real,
            client,
        )
    }

    #[cfg(not(windows))]
    fn runner(&self, client: ClientKind) -> Result<Arc<dyn BatchRunner>, CliError> {
        helper_runner(HelperMode::Real, client)
    }

    fn journal(&self) -> Result<Journal, CliError> {
        helper_journal(HelperMode::Real)
    }

    fn rollback_entry(
        &self,
        entry: EntryId,
        client: ClientKind,
    ) -> BoxFuture<'_, Result<Vec<DeviceUndo>, CliError>> {
        helper_rollback_entry(HelperMode::Real, entry, client)
    }

    fn settings_file(&self) -> Option<PathBuf> {
        detent_sources::settings::default_path()
    }

    fn set_depot(&self, login: Option<DepotLogin>) -> Result<Option<String>, CliError> {
        helper_set_depot(HelperMode::Real, login)
    }

    fn set_pack_folders(&self, folders: Vec<PathBuf>) -> Result<Vec<PathBuf>, CliError> {
        helper_set_pack_folders(HelperMode::Real, &folders)
    }

    fn trusted_pack_folders(&self) -> Vec<PathBuf> {
        detent_ipc::files::data_dir()
            .map(|d| detent_ipc::files::read_pack_folders(&d))
            .unwrap_or_default()
    }

    fn this_pc(&self) -> (Target, SystemFacts) {
        (
            detent_sources::target::this_pc(),
            detent_wu::system::system_facts_blocking(),
        )
    }

    fn device_name(&self) -> String {
        std::env::var("COMPUTERNAME")
            .ok()
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| "Windows PC".into())
    }

    fn desktop(&self) -> bool {
        cfg!(windows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_history_is_seeded_on_an_up_to_date_device() {
        let b = FakeBackend::new(FakeSet::Prototype, FakeTiming::Instant);
        let j = b.journal().unwrap();
        assert_eq!(j.entries.len(), 1);
        assert_eq!(j.last_undoable().map(|e| e.0), Some(1));
        // 2026-12-01 09:20 UTC
        assert_eq!(
            crate::time::rfc3339(Timestamp(FAKE_HISTORY_AT)),
            "2026-12-01T09:20:00Z"
        );
        // Generated sets have no up-to-date devices: nothing to seed.
        let g = FakeBackend::new(FakeSet::Generated(30), FakeTiming::Instant);
        assert!(g.journal().unwrap().entries.is_empty());
    }

    #[test]
    fn fake_rollback_is_journaled_and_undoable() {
        let b = FakeBackend::new(FakeSet::Prototype, FakeTiming::Instant);
        let j = b.journal().unwrap();
        let t = j.undo_targets(j.last_undoable().unwrap()).remove(0);
        let out = futures::executor::block_on(b.rollback_entry(t.entry, ClientKind::Cli)).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].device, t.device);
        assert_eq!(out[0].result.as_ref().unwrap().bound_after, t.restores);
        let j = b.journal().unwrap();
        assert_eq!(j.entries.len(), 2);
        assert!(j.is_undone(t.entry, &t.device));
        // The rollback itself is now what undo would undo.
        assert_eq!(j.last_undoable().map(|e| e.0), Some(2));
    }

    #[cfg(not(windows))]
    #[test]
    fn system_backend_says_why_off_windows() {
        let b = SystemBackend;
        assert_eq!(b.label(), "windows");
        for e in [
            b.inventory().err(),
            b.sources().err(),
            b.runner(ClientKind::Cli).err(),
            b.journal().err(),
        ] {
            let e = e.unwrap();
            assert_eq!(e.exit, crate::error::Exit::Unavailable);
            assert!(e.message.contains("--fake"), "{}", e.message);
        }
    }
}
