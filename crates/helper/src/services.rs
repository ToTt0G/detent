//! What the helper works with: the real Windows pieces (`detent-wu`) or the
//! `--fake` set, plus the batch lock.
//!
//! | Piece | Real | `--fake` |
//! |---|---|---|
//! | Inventory | `detent_wu::DeviceInventory` | `FakeInventory` (prototype scenario) |
//! | Device read-back | `detent_wu::helper::read_device` | the fake inventory |
//! | Sources | Windows Update, catalog, NVIDIA, driver packs, driver server ([`crate::sources`]) | `FakeSource` × 2 |
//! | Installer | [`SystemInstaller`] → WUA, or [`PackageInstaller`] for packages | `FakeInstaller` |
//!
//! The confirmation window, preflight facts, batch lock and journal are the
//! same in both modes; only their locations differ (see `main.rs`). In
//! real mode the batch lock empties the staging folder when it is released
//! ([`crate::housekeeping`]).

use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use detent_blocklist::Store;
use detent_core::{
    device::{Candidate, CandidateSource, Device, InstalledDriver},
    fake::{FakeConfig, FakeInstaller, FakeScenario},
    ids::DeviceInstanceId,
    journal::{RestorePointStatus, RollbackMethod},
    policy::{Blocklist, PolicyOptions},
    runner::RunnerOptions,
    source::{
        Failure, FailureKind, InstallOutcome, Installer, Inventory, RollbackOutcome, Source, Staged,
    },
};
use futures::{FutureExt, future::BoxFuture};

use crate::{
    backup::{Backups, WindowsDriverStore},
    checked::{DeviceReader, InventoryReader},
    confirm::Confirmer,
    depot::{DepotStore, MemoryDepot},
    housekeeping::ClearingLock,
    journal_store::JournalStore,
    pack_folders::{MemoryPackFolders, PackFolderStore},
    packages::{PackageInstaller, PackageOps, WindowsPackageOps},
    preflight::FactSource,
    resolve::ItemLookup,
    sources::SourceConfig,
};

/// Held while a batch (or rollback) runs; released on drop.
pub type BatchGuard = Box<dyn Send>;

/// One batch at a time, across every user's helper on the PC (Windows: a
/// named kernel object; elsewhere: in-process).
pub trait BatchLock: Send + Sync {
    /// The guard, or `None` if another batch runs.
    fn try_acquire(&self) -> Option<BatchGuard>;
}

/// An in-process [`BatchLock`].
#[derive(Debug, Default)]
pub struct ProcessBatchLock(Arc<AtomicBool>);

struct ProcessGuard(Arc<AtomicBool>);

impl Drop for ProcessGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

impl BatchLock for ProcessBatchLock {
    fn try_acquire(&self) -> Option<BatchGuard> {
        self.0
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| Box::new(ProcessGuard(self.0.clone())) as BatchGuard)
    }
}

/// Everything the server needs.
pub struct Services {
    /// Present devices.
    pub inventory: Arc<dyn Inventory>,
    /// Reads one device (before/after an install, before a rollback).
    pub devices: Arc<dyn DeviceReader>,
    /// One source per kind.
    pub sources: Vec<Arc<dyn Source>>,
    /// Direct lookups by id (a kind with one is not re-scanned).
    pub lookups: Vec<Arc<dyn ItemLookup>>,
    /// Does the privileged work.
    pub installer: Arc<dyn Installer>,
    /// The helper's own confirmation window.
    pub confirmer: Arc<dyn Confirmer>,
    /// Preflight facts.
    pub facts: Arc<dyn FactSource>,
    /// One batch at a time.
    pub batch_lock: Arc<dyn BatchLock>,
    /// The install journal.
    pub journal: Arc<JournalStore>,
    /// Detent's and Microsoft's driver blocklists ([`crate::blocklists`]).
    pub blocklists: Arc<Store>,
    /// Policy options: the helper's own, never the caller's.
    pub policy: PolicyOptions,
    /// Scheduler and restore-point options.
    pub runner: RunnerOptions,
    /// The driver-pack folders the helper may install from.
    pub pack_folders: Arc<dyn PackFolderStore>,
    /// The driver server the helper may install from.
    pub depot: Arc<dyn DepotStore>,
    /// Driver backups (`None` in fake mode).
    pub backups: Option<Arc<Backups>>,
    /// The admin-only staging folder (`None` in fake mode, which stages
    /// nothing on disk).
    pub staging: Option<PathBuf>,
}

impl std::fmt::Debug for Services {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Services")
            .field(
                "sources",
                &self.sources.iter().map(|s| s.kind()).collect::<Vec<_>>(),
            )
            .field("journal", &self.journal.path())
            .finish_non_exhaustive()
    }
}

/// The parts that differ between real and fake mode.
pub struct Platform {
    /// The helper's own confirmation window.
    pub confirmer: Arc<dyn Confirmer>,
    /// Preflight facts.
    pub facts: Arc<dyn FactSource>,
    /// One batch at a time.
    pub batch_lock: Arc<dyn BatchLock>,
    /// The install journal.
    pub journal: Arc<JournalStore>,
}

impl std::fmt::Debug for Platform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Platform").finish_non_exhaustive()
    }
}

impl Services {
    /// The real Windows pieces: `detent-wu`, and the sources of
    /// [`crate::sources::real`].
    #[must_use]
    pub fn real(p: Platform, cfg: &SourceConfig) -> Self {
        let real = crate::sources::real(cfg);
        let devices: Arc<dyn DeviceReader> = Arc::new(WuDeviceReader);
        let ops: Arc<dyn PackageOps> = Arc::new(WindowsPackageOps);
        let blocklists = crate::blocklists::open(&cfg.data_dir);
        let policy = PolicyOptions::default();
        Self {
            inventory: Arc::new(detent_wu::DeviceInventory),
            installer: Arc::new(SystemInstaller {
                packages: PackageInstaller {
                    checks: real.checks,
                    ops: ops.clone(),
                    devices: devices.clone(),
                    blocklists: blocklists.clone(),
                    policy,
                    staging: Some(cfg.staging.clone()),
                },
            }),
            devices,
            sources: real.sources,
            lookups: real.lookups,
            confirmer: p.confirmer,
            facts: p.facts,
            // Staging is emptied whenever the lock is released.
            batch_lock: Arc::new(ClearingLock::new(p.batch_lock, cfg.staging.clone())),
            journal: p.journal,
            blocklists,
            policy,
            runner: RunnerOptions::default(),
            pack_folders: real.packs,
            depot: real.depot,
            backups: Some(Arc::new(Backups {
                data_dir: cfg.data_dir.clone(),
                staging: cfg.staging.clone(),
                store: Arc::new(WindowsDriverStore),
                ops,
            })),
            staging: Some(cfg.staging.clone()),
        }
    }

    /// The design prototype's fake PC: installs, rollbacks and restore points
    /// only change memory.
    #[must_use]
    pub fn fake(p: Platform, cfg: FakeConfig) -> Self {
        let (inventory, sources, installer) = FakeScenario::prototype().into_fakes(cfg);
        // Each `--fake` helper is a new process: carry over what earlier
        // runs installed or rolled back (the journal is on disk).
        p.journal.read(|j| installer.replay(j));
        let inventory: Arc<dyn Inventory> = inventory;
        Self {
            devices: Arc::new(FakeDeviceReader {
                inventory: InventoryReader(inventory.clone()),
                installer: installer.clone(),
            }),
            inventory,
            sources,
            lookups: Vec::new(),
            installer,
            confirmer: p.confirmer,
            facts: p.facts,
            batch_lock: p.batch_lock,
            journal: p.journal,
            blocklists: Arc::new(Store::fixed(Blocklist::default(), None)),
            policy: PolicyOptions::default(),
            runner: RunnerOptions::default(),
            pack_folders: Arc::new(MemoryPackFolders::default()),
            depot: Arc::new(MemoryDepot::default()),
            backups: None,
            staging: None,
        }
    }
}

/// The fake PC's devices with the driver the fake installer has bound now,
/// so read-backs after installs and rollbacks see what changed, as on
/// Windows.
struct FakeDeviceReader {
    inventory: InventoryReader,
    installer: Arc<FakeInstaller>,
}

impl DeviceReader for FakeDeviceReader {
    fn read(&self, id: &DeviceInstanceId) -> BoxFuture<'_, Result<Option<Device>, Failure>> {
        let id = id.clone();
        async move {
            let mut d = self.inventory.read(&id).await?;
            if let Some(d) = &mut d {
                d.installed = self.installer.bound(&id);
            }
            Ok(d)
        }
        .boxed()
    }
}

/// Reads one device through SetupAPI (`detent_wu::helper::read_device`).
#[derive(Debug)]
pub struct WuDeviceReader;

impl DeviceReader for WuDeviceReader {
    fn read(&self, id: &DeviceInstanceId) -> BoxFuture<'_, Result<Option<Device>, Failure>> {
        detent_wu::helper::read_device(id.clone())
    }
}

/// The real installer: Windows Update through WUA, every other source
/// through [`PackageInstaller`], rollback through `DiRollbackDriver`,
/// extension removal through `DiUninstallDriverW`, restore points through
/// System Restore (`detent_wu::helper`).
#[derive(Debug)]
pub struct SystemInstaller {
    /// Installs driver packages.
    pub packages: PackageInstaller,
}

impl Installer for SystemInstaller {
    fn create_restore_point<'a>(
        &'a self,
        description: &'a str,
    ) -> BoxFuture<'a, Result<RestorePointStatus, Failure>> {
        detent_wu::helper::create_restore_point(description.to_owned())
    }

    fn install<'a>(
        &'a self,
        candidate: &'a Candidate,
        staged: &'a Staged,
    ) -> BoxFuture<'a, Result<InstallOutcome, Failure>> {
        if staged.candidate != candidate.id {
            return futures::future::ready(Err(Failure::new(
                FailureKind::Verification,
                "The downloaded payload belongs to another driver.",
                false,
            )))
            .boxed();
        }
        match &candidate.source {
            CandidateSource::WindowsUpdate {
                update_id,
                revision,
            } => detent_wu::helper::install_update(
                update_id.clone(),
                *revision,
                candidate.device.clone(),
            ),
            CandidateSource::Pack { .. }
            | CandidateSource::Depot { .. }
            | CandidateSource::Catalog { .. }
            | CandidateSource::Nvidia { .. }
            | CandidateSource::Upstream { .. } => self.packages.install(candidate, staged).boxed(),
        }
    }

    fn rollback<'a>(
        &'a self,
        device: &'a DeviceInstanceId,
    ) -> BoxFuture<'a, Result<RollbackOutcome, Failure>> {
        detent_wu::helper::rollback_driver(device.clone())
    }

    fn remove_extension<'a>(
        &'a self,
        device: &'a DeviceInstanceId,
        expected: &'a InstalledDriver,
    ) -> BoxFuture<'a, Result<RollbackOutcome, Failure>> {
        let (device, expected) = (device.clone(), expected.clone());
        async move {
            // Right before removing the package: the device's extension of
            // that published name must still be the package the journal
            // names. Windows reuses oemNN.inf numbers once a package is
            // gone, and DiUninstallDriverW removes the package from every
            // device that uses it (REVIEW L18).
            let before = detent_wu::helper::read_device(device.clone()).await?;
            let now = before.as_ref().and_then(|d| {
                d.extensions
                    .iter()
                    .find(|e| e.inf_name.eq_ignore_ascii_case(&expected.inf_name))
            });
            match now {
                Some(e) if crate::checked::same_driver(e, &expected) => {}
                Some(e) => {
                    return Err(Failure::new(
                        FailureKind::Policy,
                        format!(
                            "Windows now uses {} for a different package ({} {}) than the one \
                             Detent installed, so Detent won't remove it.",
                            expected.inf_name,
                            e.provider,
                            e.version.map_or_else(String::new, |v| v.to_string())
                        ),
                        false,
                    ));
                }
                None => {
                    return Err(Failure::new(
                        FailureKind::Policy,
                        "The extension driver Detent installed is no longer on this device.",
                        false,
                    ));
                }
            }
            let provider = expected.provider.clone();
            let reboot_required =
                detent_wu::helper::uninstall_package(expected.inf_name.clone()).await?;
            let after = detent_wu::helper::read_device(device).await?;
            Ok(RollbackOutcome {
                method: RollbackMethod::RemoveAndRescan,
                bound_after: after.and_then(|d| {
                    d.extensions
                        .into_iter()
                        .find(|e| e.provider.eq_ignore_ascii_case(&provider))
                }),
                reboot_required,
            })
        }
        .boxed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_lock_is_exclusive_and_released_on_drop() {
        let l = ProcessBatchLock::default();
        let g = l.try_acquire();
        assert!(g.is_some());
        assert!(l.try_acquire().is_none());
        drop(g);
        assert!(l.try_acquire().is_some());
    }
}
