//! The requests about driver-pack folders, the driver server and backups
//! ([`crate::pack_folders`], [`crate::depot`], [`crate::backup`]).

use std::path::PathBuf;

use detent_core::{
    category::Category,
    device::{Device, InstalledDriver, SignerClass},
    ids::CandidateId,
    journal::{BatchItem, BatchRecord, ItemOutcome, RestorePointStatus, RollbackMethod, Timestamp},
    policy::Tier,
    source::{Failure, FailureKind, RollbackOutcome},
};
use detent_ipc::{
    ClientKind, DepotLogin, DeviceRollback, ErrorCode, IpcError, Response, RollbackResult,
    files::{self, BackedUpDriver, BackupId, MAX_PACK_FOLDERS},
};
use detent_wu::helper::PackageKind;
use futures::executor::block_on;

use super::{Helper, Phase, busy, err};
use crate::{
    backup::{Backups, needs_restore},
    confirm::{Action, Confirmation, Line},
    preflight,
};

/// One device to restore.
struct RestoreStep {
    entry: BackedUpDriver,
    device: Device,
    current: Option<InstalledDriver>,
}

fn version_text(d: Option<&InstalledDriver>) -> Option<String> {
    d.and_then(|d| d.version).map(|v| v.to_string())
}

impl Helper {
    pub(super) fn set_pack_folders(
        &self,
        folders: &[String],
        client: ClientKind,
    ) -> Result<Response, IpcError> {
        if folders.len() > MAX_PACK_FOLDERS {
            return Err(err(
                ErrorCode::Invalid,
                format!("At most {MAX_PACK_FOLDERS} driver-pack folders."),
            ));
        }
        let wanted: Vec<PathBuf> = folders.iter().map(PathBuf::from).collect();
        let clean = files::clean_pack_folders(wanted.clone());
        let refused: Vec<String> = wanted
            .iter()
            .filter(|w| !clean.iter().any(|c| files::same_folder(c, w)))
            .map(|w| w.display().to_string())
            .collect();
        if !refused.is_empty() {
            return Err(err(
                ErrorCode::Invalid,
                format!(
                    "Driver packs must be in a folder on this PC, such as C:\\Drivers \
                     (not a network or relative path): {}",
                    refused.join(", ")
                ),
            ));
        }
        self.claim(Phase::Confirming)?;
        let r = (|| {
            let _guard = self.svc.batch_lock.try_acquire().ok_or_else(busy)?;
            let current = self.svc.pack_folders.folders();
            let added: Vec<&PathBuf> = clean
                .iter()
                .filter(|c| !current.iter().any(|o| files::same_folder(o, c)))
                .collect();
            if !added.is_empty() {
                self.confirm(&Confirmation {
                    action: Action::TrustFolders,
                    lines: added
                        .iter()
                        .map(|p| Line {
                            device: detent_core::device::UntrustedText::new(
                                p.display().to_string(),
                            ),
                            from: None,
                            to: None,
                            source: None,
                            firmware: false,
                            extension: false,
                            display: false,
                        })
                        .collect(),
                    warnings: Vec::new(),
                    requested_by: client,
                    restore_point: false,
                })?;
            }
            self.svc.pack_folders.replace(clean.clone()).map_err(|e| {
                err(
                    ErrorCode::Internal,
                    format!("The folder list could not be saved: {e}"),
                )
            })?;
            crate::log::line(format!(
                "pack folders: {} (added {})",
                clean.len(),
                added.len()
            ));
            Ok(Response::PackFolders {
                folders: clean.iter().map(|p| p.display().to_string()).collect(),
            })
        })();
        self.back_to_idle();
        r
    }

    pub(super) fn set_depot(
        &self,
        login: Option<DepotLogin>,
        client: ClientKind,
    ) -> Result<Response, IpcError> {
        let login = match login {
            Some(l) => Some(
                crate::depot::checked(&l)
                    .map_err(|e| err(ErrorCode::Invalid, e))?
                    .1,
            ),
            None => None,
        };
        self.claim(Phase::Confirming)?;
        let r = (|| {
            let _guard = self.svc.batch_lock.try_acquire().ok_or_else(busy)?;
            let current = self.svc.depot.url();
            // A new server is shown first; a new token for the same server
            // (pairing again) and clearing are not.
            if let Some(l) = &login
                && current.as_deref() != Some(l.url.as_str())
            {
                self.confirm(&Confirmation {
                    action: Action::TrustDepot,
                    lines: vec![Line {
                        device: detent_core::device::UntrustedText::new(&l.url),
                        from: None,
                        to: None,
                        source: None,
                        firmware: false,
                        extension: false,
                        display: false,
                    }],
                    warnings: Vec::new(),
                    requested_by: client,
                    restore_point: false,
                })?;
            }
            let url = login.as_ref().map(|l| l.url.clone());
            self.svc.depot.replace(login).map_err(|e| {
                err(
                    ErrorCode::Internal,
                    format!("The driver server could not be saved: {e}"),
                )
            })?;
            crate::log::line(format!(
                "driver server: {}",
                url.as_deref().unwrap_or("none")
            ));
            Ok(Response::Depot { url })
        })();
        self.back_to_idle();
        r
    }

    fn backups(&self) -> Result<&Backups, IpcError> {
        self.svc.backups.as_deref().ok_or_else(|| {
            err(
                ErrorCode::NotFound,
                "Backups need Detent's real helper (this one runs a made-up PC).",
            )
        })
    }

    pub(super) fn backup(&self) -> Result<Response, IpcError> {
        let backups = self.backups()?;
        self.claim(Phase::Working)?;
        let r = (|| {
            let _guard = self.svc.batch_lock.try_acquire().ok_or_else(busy)?;
            let devices = block_on(self.svc.inventory.devices())
                .map_err(|f| err(ErrorCode::Internal, f.message))?;
            let info = block_on(backups.make(&devices, Timestamp::now())).map_err(|f| {
                let code = if f.kind == FailureKind::ServiceUnavailable {
                    ErrorCode::Busy
                } else {
                    ErrorCode::Internal
                };
                err(code, f.message)
            })?;
            crate::log::line(format!(
                "backup {}: {} drivers, {} bytes",
                info.id, info.drivers, info.bytes
            ));
            Ok(Response::Backup(info))
        })();
        self.back_to_idle();
        r
    }

    pub(super) fn restore_backup(
        &self,
        id: &BackupId,
        client: ClientKind,
    ) -> Result<Response, IpcError> {
        let backups = self.backups()?;
        self.claim(Phase::Confirming)?;
        let r = self.restore_backup_claimed(backups, id, client);
        self.back_to_idle();
        r
    }

    fn restore_backup_claimed(
        &self,
        backups: &Backups,
        id: &BackupId,
        client: ClientKind,
    ) -> Result<Response, IpcError> {
        let _guard = self.svc.batch_lock.try_acquire().ok_or_else(busy)?;
        let manifest = backups
            .manifest(id)
            .map_err(|f| err(ErrorCode::NotFound, f.message))?;
        let mut steps = Vec::new();
        let mut absent = Vec::new();
        for entry in manifest.drivers {
            match block_on(self.svc.devices.read(&entry.device))
                .map_err(|f| err(ErrorCode::Internal, f.message))?
            {
                Some(device) => {
                    if let Some(current) = needs_restore(&entry, &device) {
                        steps.push(RestoreStep {
                            entry,
                            device,
                            current,
                        });
                    }
                }
                None => absent.push(entry),
            }
        }
        if steps.is_empty() {
            return Err(err(
                ErrorCode::NotFound,
                format!(
                    "Every driver in backup {id} is already in place, so there is nothing to restore."
                ),
            ));
        }
        // Restore in safe order: normal -> network -> boot-critical storage ->
        // display -> firmware, matching `batch::plan`.
        steps.sort_by_key(|s| {
            let tier = s.device.tier();
            (
                tier == Tier::Firmware,
                s.device.category() == Category::Display,
                tier,
            )
        });
        let has_tier = |t: Tier| steps.iter().any(|s| s.device.tier() == t);
        let findings = preflight::evaluate_summary(
            &self.svc.facts.gather(),
            has_tier(Tier::Firmware),
            has_tier(Tier::BootCriticalStorage),
            has_tier(Tier::Network),
            false,
            0,
        );
        if let Some(why) = preflight::blocking(&findings) {
            return Err(err(ErrorCode::Preflight, why));
        }
        let warnings: Vec<String> = findings
            .iter()
            .filter(|f| f.severity == preflight::Severity::Warn)
            .map(|f| f.message.clone())
            .collect();
        self.confirm(&Confirmation {
            action: Action::RestoreBackup,
            lines: steps
                .iter()
                .map(|s| Line {
                    device: s.entry.device_name.clone(),
                    from: version_text(s.current.as_ref()),
                    to: version_text(Some(&s.entry.driver)),
                    source: None,
                    firmware: s.device.tier() == Tier::Firmware,
                    extension: s.entry.extension,
                    display: s.device.category() == Category::Display,
                })
                .collect(),
            warnings,
            requested_by: client,
            restore_point: true,
        })?;
        self.lock().phase = Phase::Working;
        let candidate = CandidateId::new(format!("backup:{id}"))
            .map_err(|e| err(ErrorCode::Internal, format!("{e}")))?;
        let journal_entry = self
            .svc
            .journal
            .update(|j| {
                j.record_batch(BatchRecord {
                    started_at: Timestamp::now(),
                    finished_at: None,
                    restore_point: RestorePointStatus::NotRequested,
                    items: Vec::new(),
                    reboot_pending: false,
                    boot_time: detent_ipc::boot_time(),
                })
            })
            .map_err(|e| err(ErrorCode::Internal, format!("{e}; nothing was restored.")))?;
        let restore_point = block_on(
            self.svc
                .installer
                .create_restore_point(&self.svc.runner.restore_point_description),
        )
        .unwrap_or_else(|f| RestorePointStatus::Failed { reason: f.message });
        let rp_created = matches!(restore_point, RestorePointStatus::Created { .. });
        if let Err(e) = self.svc.journal.update(|j| {
            if let Some(b) = j.batch_mut(journal_entry) {
                b.restore_point = restore_point;
            }
        }) {
            crate::log::line(format!("journal: could not record restore point: {e}"));
        }
        let mut results = Vec::new();
        for step in steps {
            let needs_rp = matches!(
                step.device.tier(),
                Tier::BootCriticalStorage | Tier::Firmware
            );
            let r = if needs_rp && !rp_created {
                Err(Failure::new(
                    FailureKind::Policy,
                    "A restore point is required to restore storage or firmware drivers and could not be created.",
                    false,
                ))
            } else {
                block_on(restore_one(backups, id, &step))
            };
            let after = match &r {
                Ok(o) => o.bound_after.clone(),
                Err(_) => block_on(self.svc.devices.read(&step.entry.device))
                    .ok()
                    .flatten()
                    .and_then(|d| {
                        if step.entry.extension {
                            d.extensions.into_iter().find(|e| {
                                e.provider.eq_ignore_ascii_case(&step.entry.driver.provider)
                            })
                        } else {
                            d.installed
                        }
                    }),
            };
            crate::log::line(format!(
                "restore {id} {}: {}",
                step.entry.device,
                r.as_ref()
                    .map_or_else(|f| f.message.clone(), |_| "ok".to_owned())
            ));
            let reboot = matches!(&r, Ok(o) if o.reboot_required);
            let item = BatchItem {
                device: step.entry.device.clone(),
                device_name: step.entry.device_name.clone(),
                candidate: candidate.clone(),
                before: step.current.clone(),
                after,
                outcome: match &r {
                    Ok(o) => ItemOutcome::Installed {
                        reboot_required: o.reboot_required,
                    },
                    Err(f) => ItemOutcome::Failed {
                        message: f.message.clone(),
                    },
                },
                extension: Some(step.entry.extension),
            };
            if let Err(e) = self.svc.journal.update(|j| {
                if let Some(b) = j.batch_mut(journal_entry) {
                    b.items.push(item);
                    b.reboot_pending |= reboot;
                }
            }) {
                crate::log::line(format!("journal: could not record a restore item: {e}"));
            }
            results.push(DeviceRollback {
                device_instance_id: step.entry.device.clone(),
                result: match r {
                    Ok(o) => RollbackResult::RolledBack(o),
                    Err(f) => RollbackResult::Failed { message: f.message },
                },
            });
        }
        for entry in absent {
            results.push(DeviceRollback {
                device_instance_id: entry.device,
                result: RollbackResult::Failed {
                    message: format!("{} is no longer present.", entry.device_name),
                },
            });
        }
        if let Err(e) = self.svc.journal.update(|j| {
            if let Some(b) = j.batch_mut(journal_entry) {
                b.finished_at = Some(Timestamp::now());
            }
        }) {
            crate::log::line(format!("journal: could not finish restore record: {e}"));
        }
        Ok(Response::RestoreBackup { results })
    }
}

/// Removes a staged restore folder on drop so staging never accumulates old packages.
struct StagedCleanup(Option<PathBuf>);

impl Drop for StagedCleanup {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// Stages, checks and installs one backed-up package, then reads back.
async fn restore_one(
    backups: &Backups,
    id: &BackupId,
    step: &RestoreStep,
) -> Result<RollbackOutcome, Failure> {
    let inf = backups.stage(id, &step.entry)?;
    let _cleanup = StagedCleanup(inf.parent().map(PathBuf::from));
    let verification = |m: String| Failure::new(FailureKind::Verification, m, false);
    let members = backups
        .ops
        .members(&inf)
        .map_err(|e| verification(format!("The backed-up package can't be checked: {e}.")))?;
    if !members.missing.is_empty() {
        crate::log::line(format!(
            "restore {id}: {} file(s) the INF names are not in the package: {}",
            members.missing.len(),
            members.missing.join(", ")
        ));
    }
    let (signer, _) =
        crate::packages::verify_members(backups.ops.as_ref(), members, &format!("restore {id}"))
            .await?;
    if !matches!(
        signer,
        SignerClass::Inbox | SignerClass::Whql | SignerClass::Attestation
    ) {
        return Err(verification(
            "The backed-up package is not signed by Microsoft.".to_owned(),
        ));
    }
    let kind = if step.entry.extension {
        PackageKind::Extension
    } else {
        PackageKind::FunctionDriver
    };
    let out = backups
        .ops
        .install(inf, step.entry.device.clone(), kind)
        .await?;
    let provider = &step.entry.driver.provider;
    let bound_after = out.device_after.and_then(|d| {
        if step.entry.extension {
            d.extensions
                .into_iter()
                .find(|e| e.provider.eq_ignore_ascii_case(provider))
        } else {
            d.installed
        }
    });
    let want = step.entry.driver.version;
    let got = bound_after.as_ref().and_then(|b| b.version);
    if want.is_some() && got != want {
        return Err(Failure::new(
            FailureKind::Install,
            format!(
                "Windows installed the backed-up package but the device uses {} instead.",
                match (&bound_after, got) {
                    (Some(b), Some(v)) => format!("{} {v}", b.provider),
                    (Some(b), None) => format!("{} (version unknown)", b.provider),
                    (None, _) => "no driver".to_owned(),
                }
            ),
            false,
        ));
    }
    Ok(RollbackOutcome {
        method: RollbackMethod::FromBackup,
        bound_after,
        reboot_required: out.reboot_required,
    })
}
