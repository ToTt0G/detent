//! [`CheckedInstaller`]: the `Installer` the helper hands to `LocalRunner`.
//!
//! It wraps the real (or fake) installer and, for **every** item, right
//! before installing it:
//!
//! 1. reads the device again (an earlier item in the batch may have changed
//!    things, and the request was resolved minutes ago);
//! 2. re-runs [`detent_core::policy::evaluate`]; a refusal fails the item
//!    with [`FailureKind::Policy`] and nothing is installed;
//! 3. records the bound driver **before**, installs, and records the driver
//!    bound **after** (read back by the installer; on failure, read again),
//!    appending a `BatchItem` to the batch's journal entry at once.
//!
//! For an **extension** candidate (`Candidate::is_extension`) before and
//! after are the device's extension INF from the candidate's provider, not
//! its function driver: that is what changes, and what the journal must
//! name so a rollback removes the extension instead of rolling back the
//! function driver (`server.rs`). After is always read again from the
//! device: Windows Update's own read-back names the function driver.
//!
//! It also writes the batch's restore-point status to the journal.

use std::{path::PathBuf, sync::Arc};

use detent_core::{
    device::{Candidate, Device, InstalledDriver},
    ids::{DeviceInstanceId, EntryId},
    journal::{BatchItem, ItemOutcome, RestorePointStatus},
    policy::{self, Blocklist, PolicyOptions},
    source::{Failure, FailureKind, InstallOutcome, Installer, Inventory, RollbackOutcome, Staged},
};
use futures::{FutureExt, future::BoxFuture};

use crate::{journal_store::JournalStore, resolve::reject_text};

/// Reads one device now.
pub trait DeviceReader: Send + Sync {
    /// The device, or `None` if Windows no longer knows it.
    fn read(&self, id: &DeviceInstanceId) -> BoxFuture<'_, Result<Option<Device>, Failure>>;
}

/// A [`DeviceReader`] over a full inventory (fakes; any `Inventory`).
pub struct InventoryReader(pub Arc<dyn Inventory>);

impl std::fmt::Debug for InventoryReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InventoryReader")
    }
}

impl DeviceReader for InventoryReader {
    fn read(&self, id: &DeviceInstanceId) -> BoxFuture<'_, Result<Option<Device>, Failure>> {
        let id = id.clone();
        async move {
            Ok(self
                .0
                .devices()
                .await?
                .into_iter()
                .find(|d| d.instance_id == id))
        }
        .boxed()
    }
}

/// Policy re-check and journal around an installer, for one batch.
pub struct CheckedInstaller {
    /// The installer that does the work.
    pub inner: Arc<dyn Installer>,
    /// Reads devices before and after.
    pub devices: Arc<dyn DeviceReader>,
    /// Blocked driver/device pairs.
    pub blocklist: Blocklist,
    /// Policy options.
    pub policy: PolicyOptions,
    /// The journal.
    pub journal: Arc<JournalStore>,
    /// This batch's journal entry.
    pub entry: EntryId,
    /// The staging folder: an item's staged files are removed after its
    /// install attempt, unless a retry would install them again
    /// ([`crate::housekeeping`]).
    pub staging: Option<PathBuf>,
}

impl std::fmt::Debug for CheckedInstaller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckedInstaller")
            .field("entry", &self.entry)
            .finish_non_exhaustive()
    }
}

impl CheckedInstaller {
    fn journal(&self, what: &str, f: impl FnOnce(&mut detent_core::journal::BatchRecord)) {
        let entry = self.entry;
        let r = self.journal.update(|j| {
            if let Some(b) = j.batch_mut(entry) {
                f(b);
            }
        });
        if let Err(e) = r {
            crate::log::line(format!("journal: could not record {what}: {e}"));
        }
    }

    /// [`Self::install_journaled`], then removes the staged files unless a
    /// retry may install them again (the batch's end removes those).
    async fn checked_install(
        &self,
        c: &Candidate,
        staged: &Staged,
    ) -> Result<InstallOutcome, Failure> {
        let result = self.install_journaled(c, staged).await;
        if let Some(root) = &self.staging
            && !result.as_ref().is_err_and(|f| f.retryable)
        {
            crate::housekeeping::remove_staged(root, &staged.token);
        }
        result
    }

    async fn install_journaled(
        &self,
        c: &Candidate,
        staged: &Staged,
    ) -> Result<InstallOutcome, Failure> {
        let device = self.devices.read(&c.device).await?.ok_or_else(|| {
            Failure::new(
                FailureKind::Policy,
                "This device is no longer present.",
                false,
            )
        })?;
        if let Err(r) = policy::evaluate(&device, c, &self.blocklist, self.policy) {
            return Err(Failure::new(
                FailureKind::Policy,
                format!("Detent's helper refused this driver: {}.", reject_text(&r)),
                false,
            ));
        }
        let extension = c.is_extension();
        let before = if extension {
            policy::installed_extension(&device, c).cloned()
        } else {
            device.installed.clone()
        };
        let mut result = self.inner.install(c, staged).await;
        let after = match &result {
            Ok(o) if !extension => o.bound_after.clone(),
            _ => {
                let now = self.devices.read(&c.device).await.ok().flatten();
                if extension {
                    now.and_then(|d| added_extension(&device.extensions, &d, c))
                } else {
                    now.and_then(|d| d.installed)
                }
            }
        };
        let mut after = after;
        if !extension && let Ok(o) = &result {
            match kept_driver(before.as_ref(), after.as_ref(), c, o.reboot_required) {
                Kept::No => {}
                // Nothing is bound until the restart: say so instead of
                // journaling the old driver as what Detent left behind.
                Kept::UntilRestart => after = None,
                Kept::Yes(message) => {
                    result = Err(Failure::new(FailureKind::Install, message, false));
                }
            }
        }
        if let Ok(o) = &mut result {
            o.bound_after.clone_from(&after);
        }
        let outcome = match &result {
            Ok(o) => ItemOutcome::Installed {
                reboot_required: o.reboot_required,
            },
            Err(f) => ItemOutcome::Failed {
                message: f.message.clone(),
            },
        };
        let reboot = matches!(
            outcome,
            ItemOutcome::Installed {
                reboot_required: true
            }
        );
        let item = BatchItem {
            device: c.device.clone(),
            device_name: device.name.clone(),
            candidate: c.id.clone(),
            before,
            after,
            outcome,
            extension: Some(extension),
        };
        self.journal("an install", |b| {
            b.items.push(item);
            b.reboot_pending |= reboot;
        });
        result
    }
}

/// Whether two read-backs name the same driver package: same published
/// INF, provider, version and date. A published name (`oemNN.inf`) alone is
/// not enough: Windows reuses the number once a package is removed.
pub(crate) fn same_driver(a: &InstalledDriver, b: &InstalledDriver) -> bool {
    a.inf_name.eq_ignore_ascii_case(&b.inf_name)
        && a.provider.eq_ignore_ascii_case(&b.provider)
        && a.version == b.version
        && a.date == b.date
}

/// What Windows did with a function driver it reported installing.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Kept {
    /// The device changed driver (to the candidate, or as Windows chose).
    No,
    /// The device still uses its old driver, and a restart is pending:
    /// the new one is bound at the restart.
    UntilRestart,
    /// The device still uses its old driver: Windows added the package
    /// but ranks the old one higher. The message says so.
    Yes(String),
}

/// Compares the read-back after an install that Windows reported as a
/// success with the driver before it (REVIEW M15). Windows Update's
/// "succeeded" means the package is installed, not that the device uses it.
pub(crate) fn kept_driver(
    before: Option<&InstalledDriver>,
    after: Option<&InstalledDriver>,
    c: &Candidate,
    reboot_required: bool,
) -> Kept {
    let unchanged = match (before, after) {
        (Some(b), Some(a)) => same_driver(a, b) && (c.version.is_none() || a.version != c.version),
        (None, None) => true,
        _ => false,
    };
    if !unchanged {
        Kept::No
    } else if reboot_required {
        Kept::UntilRestart
    } else {
        Kept::Yes(match before {
            Some(b) => format!(
                "Windows added the driver but kept {} {} on this device (Windows ranks it \
                 higher). Nothing on this device changed.",
                detent_core::UntrustedText::new(&b.provider),
                b.version
                    .map_or_else(|| "(version unknown)".to_owned(), |v| v.to_string())
            ),
            None => "Windows added the driver but the device still has no driver.".to_owned(),
        })
    }
}

/// The extension an install added or changed: one of `after`'s extensions
/// that was not there (with that version) before, the candidate's provider
/// first; else the provider's extension as it is now.
pub(crate) fn added_extension(
    before: &[InstalledDriver],
    after: &Device,
    c: &Candidate,
) -> Option<InstalledDriver> {
    let same_provider = |e: &&InstalledDriver| {
        c.provider
            .as_deref()
            .is_some_and(|p| e.provider.eq_ignore_ascii_case(p))
    };
    let new: Vec<&InstalledDriver> = after
        .extensions
        .iter()
        .filter(|e| {
            !before
                .iter()
                .any(|b| b.inf_name.eq_ignore_ascii_case(&e.inf_name) && b.version == e.version)
        })
        .collect();
    new.iter()
        .copied()
        .find(same_provider)
        .or_else(|| new.first().copied())
        .or_else(|| after.extensions.iter().find(same_provider))
        .cloned()
}

impl Installer for CheckedInstaller {
    fn create_restore_point<'a>(
        &'a self,
        description: &'a str,
    ) -> BoxFuture<'a, Result<RestorePointStatus, Failure>> {
        async move {
            let r = self.inner.create_restore_point(description).await;
            let status = match &r {
                Ok(s) => s.clone(),
                Err(f) => RestorePointStatus::Failed {
                    reason: f.message.clone(),
                },
            };
            self.journal("the restore point", |b| b.restore_point = status);
            r
        }
        .boxed()
    }

    fn install<'a>(
        &'a self,
        candidate: &'a Candidate,
        staged: &'a Staged,
    ) -> BoxFuture<'a, Result<InstallOutcome, Failure>> {
        self.checked_install(candidate, staged).boxed()
    }

    fn rollback<'a>(
        &'a self,
        device: &'a DeviceInstanceId,
    ) -> BoxFuture<'a, Result<RollbackOutcome, Failure>> {
        self.inner.rollback(device)
    }

    fn remove_extension<'a>(
        &'a self,
        device: &'a DeviceInstanceId,
        expected: &'a InstalledDriver,
    ) -> BoxFuture<'a, Result<RollbackOutcome, Failure>> {
        self.inner.remove_extension(device, expected)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use detent_core::{
        fake::{FakeConfig, FakeScenario},
        journal::{BatchRecord, Timestamp},
        policy::BlockEntry,
    };

    fn store() -> (Arc<JournalStore>, EntryId, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "detent-helper-checked-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let s = Arc::new(JournalStore::open(dir.join("journal.json")).unwrap());
        let e = s
            .update(|j| {
                j.record_batch(BatchRecord {
                    started_at: Timestamp(1),
                    finished_at: None,
                    restore_point: RestorePointStatus::NotRequested,
                    items: vec![],
                    reboot_pending: false,
                    boot_time: None,
                })
            })
            .unwrap();
        (s, e, dir)
    }

    fn setup(blocklist: Blocklist) -> (CheckedInstaller, Candidate, std::path::PathBuf) {
        let s = FakeScenario::prototype();
        let eval = policy::evaluate_all(
            &s.devices,
            s.candidates.clone(),
            &Blocklist::default(),
            PolicyOptions::default(),
        );
        let c = eval.offered[0].candidate.clone();
        let (inv, _, installer) = s.into_fakes(FakeConfig::instant());
        let (journal, entry, dir) = store();
        (
            CheckedInstaller {
                inner: installer,
                devices: Arc::new(InventoryReader(inv)),
                blocklist,
                policy: PolicyOptions::default(),
                journal,
                entry,
                staging: None,
            },
            c,
            dir,
        )
    }

    fn staged(c: &Candidate) -> Staged {
        Staged {
            candidate: c.id.clone(),
            token: "fake".into(),
        }
    }

    #[test]
    fn journals_before_and_after() {
        let (ci, c, dir) = setup(Blocklist::default());
        let out = futures::executor::block_on(ci.install(&c, &staged(&c))).unwrap();
        let item = ci.journal.read(|j| {
            let detent_core::journal::EntryKind::Batch(b) = &j.get(ci.entry).unwrap().kind else {
                panic!()
            };
            b.items[0].clone()
        });
        assert_eq!(item.candidate, c.id);
        assert_eq!(item.after, out.bound_after);
        assert_ne!(item.before, item.after);
        assert!(matches!(item.outcome, ItemOutcome::Installed { .. }));
        futures::executor::block_on(ci.create_restore_point("x")).unwrap();
        assert!(ci.journal.read(|j| j.undo_targets(ci.entry).len()) == 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn added_extension_prefers_the_new_package_from_the_provider() {
        let s = FakeScenario::prototype();
        let mut d = s.devices[0].clone();
        let drv = |inf: &str, p: &str, v: &str| InstalledDriver {
            inf_name: inf.into(),
            provider: p.into(),
            version: Some(v.parse().unwrap()),
            date: None,
            signer: detent_core::SignerClass::Whql,
            match_rank: None,
        };
        let old = drv("oem124.inf", "SteelSeries ApS", "1.0.18.0");
        let other = drv("oem5.inf", "Realtek", "6.0.0.1");
        let new = drv("oem200.inf", "SteelSeries ApS", "1.0.19.0");
        let mut c = s.candidates[0].clone();
        c.provider = Some("steelseries aps".into());
        let before = vec![old.clone(), other.clone()];
        d.extensions = vec![old.clone(), other.clone(), new.clone()];
        assert_eq!(added_extension(&before, &d, &c), Some(new));
        // Nothing new (Windows kept the old one): the provider's extension.
        d.extensions = before.clone();
        assert_eq!(added_extension(&before, &d, &c), Some(old));
        // An unrelated new package is reported if the provider's is absent.
        let mut e = drv("oem201.inf", "Other", "1.0.0.0");
        d.extensions = vec![other.clone(), e.clone()];
        assert_eq!(added_extension(&before, &d, &c), Some(e.clone()));
        e.inf_name = "oem5.inf".into();
        d.extensions = vec![];
        assert_eq!(added_extension(&before, &d, &c), None);
    }

    /// A device reader that can't read right now.
    struct Offline;

    impl DeviceReader for Offline {
        fn read(&self, _: &DeviceInstanceId) -> BoxFuture<'_, Result<Option<Device>, Failure>> {
            futures::future::ready(Err(Failure::new(FailureKind::Other, "busy", true))).boxed()
        }
    }

    #[test]
    fn staged_files_go_after_the_install_unless_a_retry_needs_them() {
        let (mut ci, c, dir) = setup(Blocklist::default());
        let staging = dir.join("staging");
        let st = staged(&c);
        let stage = || std::fs::create_dir_all(staging.join(&st.token).join("display")).unwrap();
        ci.staging = Some(staging.clone());
        stage();
        futures::executor::block_on(ci.install(&c, &st)).unwrap();
        assert!(!staging.join(&st.token).exists());
        // A failure a retry may fix keeps them (the batch's end removes them).
        let inner = std::mem::replace(&mut ci.devices, Arc::new(Offline));
        stage();
        let e = futures::executor::block_on(ci.install(&c, &st)).unwrap_err();
        assert!(e.retryable);
        assert!(staging.join(&st.token).exists());
        // A failure a retry can't fix doesn't.
        ci.devices = inner;
        ci.blocklist = Blocklist {
            entries: vec![BlockEntry {
                hardware_id_prefix: None,
                provider: None,
                versions: None,
                reason: "test".into(),
            }],
        };
        let e = futures::executor::block_on(ci.install(&c, &st)).unwrap_err();
        assert!(!e.retryable);
        assert!(!staging.join(&st.token).exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn policy_refusal_installs_nothing() {
        // A blocklist entry added after the request was resolved.
        let block = Blocklist {
            entries: vec![BlockEntry {
                hardware_id_prefix: None,
                provider: None,
                versions: None,
                reason: "test".into(),
            }],
        };
        let (ci, c, dir) = setup(block);
        let e = futures::executor::block_on(ci.install(&c, &staged(&c))).unwrap_err();
        assert_eq!(e.kind, FailureKind::Policy);
        assert!(!e.retryable);
        assert!(e.message.contains("blocklist"));
        assert!(ci.journal.read(|j| j.undo_targets(ci.entry).is_empty()));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn windows_keeping_the_old_driver_is_not_a_success() {
        use detent_core::device::SignerClass;
        let d = |inf: &str, v: &str| InstalledDriver {
            inf_name: inf.into(),
            provider: "Contoso".into(),
            version: Some(v.parse().unwrap()),
            date: None,
            signer: SignerClass::Whql,
            match_rank: None,
        };
        let mut c = detent_core::fake::FakeScenario::prototype()
            .candidates
            .into_iter()
            .next()
            .unwrap();
        c.version = Some("2.0.0.0".parse().unwrap());
        let old = d("oem3.inf", "1.0.0.0");
        let new = d("oem9.inf", "2.0.0.0");
        assert_eq!(kept_driver(Some(&old), Some(&new), &c, false), Kept::No);
        assert!(matches!(
            kept_driver(Some(&old), Some(&old), &c, false),
            Kept::Yes(m) if m.contains("kept Contoso 1.0.0.0")
        ));
        assert_eq!(
            kept_driver(Some(&old), Some(&old), &c, true),
            Kept::UntilRestart
        );
        // Same package reinstalled: a change Windows made, not a refusal.
        let same = d("oem3.inf", "2.0.0.0");
        assert_eq!(kept_driver(Some(&same), Some(&same), &c, false), Kept::No);
        assert!(matches!(kept_driver(None, None, &c, false), Kept::Yes(_)));
        // Nothing read back: not claimed either way.
        assert_eq!(kept_driver(Some(&old), None, &c, false), Kept::No);
        // The provider is third-party text: no control or invisible characters.
        let mut evil = d("oem3.inf", "1.0.0.0");
        evil.provider = "Con\u{202e}to\nso\u{2028}\u{e0041}\x1b[2J".into();
        assert!(matches!(
            kept_driver(Some(&evil), Some(&evil), &c, false),
            Kept::Yes(m) if m.contains("kept Contoso [2J 1.0.0.0")
        ));
    }
}
