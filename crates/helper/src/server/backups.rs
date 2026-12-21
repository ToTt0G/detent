//! The requests about driver-pack folders and backups
//! ([`crate::pack_folders`], [`crate::backup`]).

use std::path::PathBuf;

use detent_core::{
    category::Category,
    device::{Device, InstalledDriver, SignerClass},
    ids::CandidateId,
    journal::{BatchItem, BatchRecord, ItemOutcome, RestorePointStatus, RollbackMethod, Timestamp},
    source::{Failure, FailureKind, RollbackOutcome},
};
use detent_ipc::{
    ClientKind, DeviceRollback, ErrorCode, IpcError, Response, RollbackResult,
    files::{self, BackedUpDriver, BackupId, MAX_PACK_FOLDERS},
};
use detent_wu::helper::PackageKind;
use futures::executor::block_on;

use super::{Helper, Phase, busy, err};
use crate::{
    backup::{Backups, needs_restore},
    confirm::{Action, Confirmation, Line},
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
        self.confirm(&Confirmation {
            action: Action::RestoreBackup,
            lines: steps
                .iter()
                .map(|s| Line {
                    device: s.entry.device_name.clone(),
                    from: version_text(s.current.as_ref()),
                    to: version_text(Some(&s.entry.driver)),
                    source: None,
                    firmware: false,
                    extension: s.entry.extension,
                    display: s.device.category() == Category::Display,
                })
                .collect(),
            warnings: Vec::new(),
            requested_by: client,
            restore_point: true,
        })?;
        self.lock().phase = Phase::Working;
        let candidate = CandidateId::new(format!("backup:{id}"))
            .map_err(|e| err(ErrorCode::Internal, format!("{e}")))?;
        let started_at = Timestamp::now();
        let restore_point = block_on(
            self.svc
                .installer
                .create_restore_point(&self.svc.runner.restore_point_description),
        )
        .unwrap_or_else(|f| RestorePointStatus::Failed { reason: f.message });
        let mut items = Vec::new();
        let mut results = Vec::new();
        for step in steps {
            let r = block_on(restore_one(backups, id, &step));
            let after = match &r {
                Ok(o) => o.bound_after.clone(),
                Err(_) => None,
            };
            crate::log::line(format!(
                "restore {id} {}: {}",
                step.entry.device,
                r.as_ref()
                    .map_or_else(|f| f.message.clone(), |_| "ok".to_owned())
            ));
            items.push(BatchItem {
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
            });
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
        let reboot_pending = items.iter().any(|i| {
            matches!(
                i.outcome,
                ItemOutcome::Installed {
                    reboot_required: true
                }
            )
        });
        let record = BatchRecord {
            started_at,
            finished_at: Some(Timestamp::now()),
            restore_point,
            items,
            reboot_pending,
        };
        if let Err(e) = self.svc.journal.update(|j| j.record_batch(record)) {
            crate::log::line(format!("journal: could not record a restore: {e}"));
        }
        Ok(Response::RestoreBackup { results })
    }
}

/// Stages, checks and installs one backed-up package, then reads back.
async fn restore_one(
    backups: &Backups,
    id: &BackupId,
    step: &RestoreStep,
) -> Result<RollbackOutcome, Failure> {
    let inf = backups.stage(id, &step.entry)?;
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
    let signer = backups
        .ops
        .verify_signature(members.catalog, members.members)
        .await?;
    if matches!(signer, SignerClass::Unsigned | SignerClass::Unknown) {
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
