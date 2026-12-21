//! Where the CLI gets its data and does its work: this PC, or fake data.
//!
//! [`Backend`] is the CLI's single seam. Commands and MCP tools only talk to
//! it, so the same code runs against
//!
//! - [`FakeBackend`]: `detent_core::fake` data (`--fake[=prototype|30|300]`),
//!   an in-memory journal, nothing touches the system; and
//! - [`SystemBackend`]: this Windows PC. Devices come from `detent-wu`'s
//!   `DeviceInventory`, updates from its `WindowsUpdateSource`, history from
//!   the journal the helper writes, and installs/rollbacks go through the
//!   elevated helper via `detent-ipc`'s `HelperClient` (whose own window asks
//!   the person to confirm).
//!
//! The CLI is never elevated and never installs anything itself.

use std::sync::{Arc, Mutex};

use detent_core::{
    DeviceInstanceId,
    batch::BatchPlan,
    device::{Device, InstalledDriver},
    fake::{FakeConfig, FakeInstaller, FakeScenario},
    journal::{
        BatchItem, BatchRecord, ItemOutcome, Journal, RestorePointStatus, RollbackMethod,
        RollbackRecord, Timestamp, UndoTarget,
    },
    pipeline::ItemState,
    runner::{BatchEvent, BatchReport, LocalRunner, RunnerOptions},
    source::{BatchHandle, BatchRunner, Inventory, RollbackOutcome, Source},
};
use detent_ipc::ClientKind;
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

    /// Runs install batches. For the real PC this is the helper connection,
    /// which shows its own confirmation window before anything happens.
    fn runner(&self, client: ClientKind) -> Result<Arc<dyn BatchRunner>, CliError>;

    /// The install journal, as last written.
    fn journal(&self) -> Result<Journal, CliError>;

    /// Rolls back one device of a journal entry (also confirmed by the helper).
    fn rollback<'a>(
        &'a self,
        target: &'a UndoTarget,
        client: ClientKind,
    ) -> BoxFuture<'a, Result<RollbackOutcome, CliError>>;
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
}

impl std::fmt::Debug for FakeBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeBackend")
            .field("set", &self.set)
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
        }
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
        }],
        reboot_pending: false,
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

    fn runner(&self, _client: ClientKind) -> Result<Arc<dyn BatchRunner>, CliError> {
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
        Ok(self.journal_lock()?.clone())
    }

    fn rollback<'a>(
        &'a self,
        target: &'a UndoTarget,
        _client: ClientKind,
    ) -> BoxFuture<'a, Result<RollbackOutcome, CliError>> {
        async move {
            let mut j = self.journal_lock()?;
            let before = bound_after(&j, target);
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
            Ok(RollbackOutcome {
                method: RollbackMethod::DiRollbackDriver,
                bound_after: target.restores.clone(),
                reboot_required: false,
            })
        }
        .boxed()
    }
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
    })
}

// ------------------------------------------------------------------ system

/// This PC.
#[derive(Debug, Default)]
pub struct SystemBackend {
    /// Talk to the helper's `--fake --test-unelevated` mode (its own pipe,
    /// started without UAC, fake installs) instead of the real helper.
    /// Devices and updates still come from this PC. A testing aid.
    pub test_helper: bool,
}

impl SystemBackend {
    /// The real helper, or its test mode.
    #[must_use]
    pub fn new(test_helper: bool) -> Self {
        Self { test_helper }
    }

    /// A connection to the elevated helper (`detent-helper.exe` next to
    /// this exe). Cheap: nothing connects until a batch or rollback starts;
    /// then the helper starts with the session's one UAC prompt if needed.
    #[cfg(windows)]
    fn helper(&self, client: ClientKind) -> Result<detent_ipc::client::HelperClient, CliError> {
        use detent_ipc::client::{HelperClient, PipeConnector};
        let connector = if self.test_helper {
            PipeConnector::test_unelevated()
        } else {
            PipeConnector::new()
        }
        .map_err(|e| CliError::unavailable(format!("Can't reach Detent's helper: {e}")))?;
        Ok(HelperClient::new(Arc::new(connector), client))
    }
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
        E::NotRunning | E::Launch(_) => Exit::Unavailable,
        E::Helper(IpcError {
            code: ErrorCode::NotFound,
            ..
        }) => Exit::NotFound,
        _ => Exit::Error,
    };
    CliError { exit, message }
}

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
        // Driver packs (detent-sdio) join here once they can be configured;
        // policy offers them only for devices without a working driver.
        Ok(vec![Arc::new(detent_wu::WindowsUpdateSource::default())])
    }

    #[cfg(not(windows))]
    fn sources(&self) -> Result<Vec<Arc<dyn Source>>, CliError> {
        Err(not_windows())
    }

    #[cfg(windows)]
    fn runner(&self, client: ClientKind) -> Result<Arc<dyn BatchRunner>, CliError> {
        Ok(Arc::new(self.helper(client)?))
    }

    #[cfg(not(windows))]
    fn runner(&self, _client: ClientKind) -> Result<Arc<dyn BatchRunner>, CliError> {
        Err(not_windows())
    }

    fn journal(&self) -> Result<Journal, CliError> {
        let path = journal_path()?;
        match std::fs::read_to_string(&path) {
            Ok(s) => Journal::from_json(&s).map_err(|e| {
                CliError::error(format!("Can't read the history in {}: {e}", path.display()))
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Journal::default()),
            Err(e) => Err(CliError::error(format!(
                "Can't read the history in {}: {e}",
                path.display()
            ))),
        }
    }

    #[cfg(windows)]
    fn rollback<'a>(
        &'a self,
        target: &'a UndoTarget,
        client: ClientKind,
    ) -> BoxFuture<'a, Result<RollbackOutcome, CliError>> {
        // The client blocks (and the helper waits for its confirmation
        // window): run it on its own thread, resolve a future when done.
        let helper = match self.helper(client) {
            Ok(h) => h,
            Err(e) => return futures::future::ready(Err(e)).boxed(),
        };
        let device = target.device.clone();
        let (tx, rx) = futures::channel::oneshot::channel();
        std::thread::spawn(move || {
            let _ = tx.send(helper.rollback(device).map_err(|e| helper_error(&e)));
        });
        async move {
            rx.await
                .unwrap_or_else(|_| Err(CliError::error("The rollback stopped unexpectedly")))
        }
        .boxed()
    }

    #[cfg(not(windows))]
    fn rollback<'a>(
        &'a self,
        _target: &'a UndoTarget,
        _client: ClientKind,
    ) -> BoxFuture<'a, Result<RollbackOutcome, CliError>> {
        futures::future::ready(Err(not_windows())).boxed()
    }
}

#[cfg(not(windows))]
fn not_windows() -> CliError {
    CliError::unavailable(
        "Detent works with real drivers only on Windows. Add --fake to try it with made-up data",
    )
}

/// `%ProgramData%\Detent\journal.json`, written by the helper (admin-only
/// writable, readable by users).
fn journal_path() -> Result<std::path::PathBuf, CliError> {
    if !cfg!(windows) {
        return Err(CliError::unavailable(
            "Detent keeps its history only on Windows. Add --fake to try it with made-up data",
        ));
    }
    let base = std::env::var_os("ProgramData").ok_or_else(|| {
        CliError::error("%ProgramData% is not set, so the history can't be found")
    })?;
    Ok(std::path::Path::new(&base)
        .join("Detent")
        .join("journal.json"))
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
        let out = futures::executor::block_on(b.rollback(&t, ClientKind::Cli)).unwrap();
        assert_eq!(out.bound_after, t.restores);
        let j = b.journal().unwrap();
        assert_eq!(j.entries.len(), 2);
        assert!(j.is_undone(t.entry, &t.device));
        // The rollback itself is now what undo would undo.
        assert_eq!(j.last_undoable().map(|e| e.0), Some(2));
    }

    #[cfg(not(windows))]
    #[test]
    fn system_backend_says_why_off_windows() {
        let b = SystemBackend::default();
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
