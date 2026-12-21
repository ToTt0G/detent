//! The install journal: what changed, read back from Windows, and how to undo it.
//!
//! Written by the helper (it performs installs and rollbacks); read by the app
//! and CLI for History and Undo. One JSON document, versioned.
//!
//! - A **batch** records, per device, the bound driver before and after (read
//!   back, never assumed), and whether a restore point exists.
//! - A **rollback** is itself an entry, so it can be undone too (SPEC §7.10).

use serde::{Deserialize, Serialize};

use crate::{
    device::{InstalledDriver, UntrustedText},
    ids::{CandidateId, DeviceInstanceId, EntryId},
};

/// Current schema version. Bump it and add a migration in [`Journal::from_json`]
/// whenever the format changes incompatibly.
pub const JOURNAL_SCHEMA_VERSION: u32 = 1;

/// Seconds since the Unix epoch (UTC).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(transparent)]
pub struct Timestamp(pub u64);

impl Timestamp {
    /// Now, from the system clock.
    #[must_use]
    pub fn now() -> Self {
        Self(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
        )
    }
}

/// Whether the batch had a restore point. The UI says truthfully which.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum RestorePointStatus {
    /// Created; `sequence` is the System Restore sequence number.
    Created { sequence: u32 },
    /// Windows skipped it (one already within 24 h) or System Protection is off.
    Skipped { reason: String },
    /// Creation failed.
    Failed { reason: String },
    /// Turned off in settings.
    NotRequested,
}

/// What happened to one device in a batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "outcome")]
pub enum ItemOutcome {
    Installed { reboot_required: bool },
    Failed { message: String },
    Cancelled,
}

/// One device in a batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchItem {
    pub device: DeviceInstanceId,
    pub device_name: UntrustedText,
    pub candidate: CandidateId,
    /// Bound driver before (read back). `None` = no driver.
    pub before: Option<InstalledDriver>,
    /// Bound driver after (read back). `None` = not installed / not read yet.
    pub after: Option<InstalledDriver>,
    pub outcome: ItemOutcome,
}

/// An install batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchRecord {
    pub started_at: Timestamp,
    pub finished_at: Option<Timestamp>,
    pub restore_point: RestorePointStatus,
    pub items: Vec<BatchItem>,
    /// A restart is still pending for this batch (the next launch opens in restart).
    pub reboot_pending: bool,
}

/// How a rollback was done (PLAN §3 "Undo, done honestly").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RollbackMethod {
    /// `DiRollbackDriver` (Device Manager's Roll Back Driver).
    DiRollbackDriver,
    /// Reinstalled the per-device snapshot of every bound INF.
    Snapshot,
    /// Removed the new package and let Windows pick again (inbox driver).
    RemoveAndRescan,
    /// Reinstalled the driver a previous rollback removed (undo of a rollback).
    Reinstall,
    /// Reinstalled the driver from a Detent backup.
    FromBackup,
}

/// One device rolled back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackRecord {
    pub at: Timestamp,
    /// The entry being undone (a batch or another rollback).
    pub undoes: EntryId,
    pub device: DeviceInstanceId,
    pub device_name: UntrustedText,
    pub method: RollbackMethod,
    pub before: Option<InstalledDriver>,
    pub after: Option<InstalledDriver>,
    pub succeeded: bool,
    pub message: Option<String>,
    pub reboot_required: bool,
}

/// What a journal entry is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum EntryKind {
    Batch(BatchRecord),
    Rollback(RollbackRecord),
}

/// A journal entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub id: EntryId,
    #[serde(flatten)]
    pub kind: EntryKind,
}

/// Something that can be undone now: (entry, device).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoTarget {
    pub entry: EntryId,
    pub device: DeviceInstanceId,
    pub device_name: UntrustedText,
    /// What the device would go back to.
    pub restores: Option<InstalledDriver>,
}

/// Errors reading a journal.
#[derive(Debug, thiserror::Error)]
pub enum JournalError {
    #[error("journal schema {found} is newer than this build supports ({supported})")]
    TooNew { found: u32, supported: u32 },
    #[error("journal is not valid JSON: {0}")]
    Json(#[from] serde_json::Error),
}

/// The journal document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Journal {
    pub schema_version: u32,
    pub entries: Vec<Entry>,
}

impl Default for Journal {
    fn default() -> Self {
        Self {
            schema_version: JOURNAL_SCHEMA_VERSION,
            entries: Vec::new(),
        }
    }
}

impl Journal {
    /// Parses a journal, migrating older schemas.
    pub fn from_json(s: &str) -> Result<Self, JournalError> {
        #[derive(Deserialize)]
        struct Probe {
            schema_version: u32,
        }
        let probe: Probe = serde_json::from_str(s)?;
        if probe.schema_version > JOURNAL_SCHEMA_VERSION {
            return Err(JournalError::TooNew {
                found: probe.schema_version,
                supported: JOURNAL_SCHEMA_VERSION,
            });
        }
        // Only v1 exists; future migrations go here, oldest first.
        Ok(serde_json::from_str(s)?)
    }

    /// Serializes (pretty, for humans reading `%ProgramData%\Detent\journal.json`).
    pub fn to_json(&self) -> Result<String, JournalError> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    fn next_id(&self) -> EntryId {
        EntryId(
            self.entries
                .iter()
                .map(|e| e.id.0)
                .max()
                .map_or(1, |m| m.saturating_add(1)),
        )
    }

    /// Appends a batch; returns its id.
    pub fn record_batch(&mut self, batch: BatchRecord) -> EntryId {
        let id = self.next_id();
        self.entries.push(Entry {
            id,
            kind: EntryKind::Batch(batch),
        });
        id
    }

    /// Appends a rollback; returns its id.
    pub fn record_rollback(&mut self, rollback: RollbackRecord) -> EntryId {
        let id = self.next_id();
        self.entries.push(Entry {
            id,
            kind: EntryKind::Rollback(rollback),
        });
        id
    }

    /// An entry by id.
    #[must_use]
    pub fn get(&self, id: EntryId) -> Option<&Entry> {
        self.entries.iter().find(|e| e.id == id)
    }

    /// A batch by id, mutable (the helper fills `after`/`finished_at` as it goes).
    pub fn batch_mut(&mut self, id: EntryId) -> Option<&mut BatchRecord> {
        self.entries
            .iter_mut()
            .find(|e| e.id == id)
            .and_then(|e| match &mut e.kind {
                EntryKind::Batch(b) => Some(b),
                EntryKind::Rollback(_) => None,
            })
    }

    /// Whether `(entry, device)` was undone by a later successful rollback
    /// that has not itself been undone.
    ///
    /// A rollback can only undo an earlier entry; one that names itself or a
    /// later entry (a corrupt journal) is ignored. That rules out cycles, and
    /// the walk is iterative: a long, corrupt chain can't overflow the stack.
    #[must_use]
    pub fn is_undone(&self, entry: EntryId, device: &DeviceInstanceId) -> bool {
        // (rollback, the entry it undoes), newest rollback first: every
        // rollback that could undo `id` is newer than `id`, so it is settled
        // before `id` is looked at.
        let mut chain: Vec<(EntryId, EntryId)> = self
            .entries
            .iter()
            .filter_map(|e| match &e.kind {
                EntryKind::Rollback(r)
                    if r.succeeded
                        && &r.device == device
                        && r.undoes < e.id
                        && r.undoes >= entry =>
                {
                    Some((e.id, r.undoes))
                }
                _ => None,
            })
            .collect();
        chain.sort_unstable_by_key(|&(id, _)| std::cmp::Reverse(id));
        let mut undone = std::collections::BTreeSet::new();
        for (id, undoes) in chain {
            if !undone.contains(&id) {
                undone.insert(undoes);
            }
        }
        undone.contains(&entry)
    }

    /// What can be undone in `entry`, in reverse install order.
    #[must_use]
    pub fn undo_targets(&self, entry: EntryId) -> Vec<UndoTarget> {
        let Some(e) = self.get(entry) else {
            return Vec::new();
        };
        let mut out: Vec<UndoTarget> = match &e.kind {
            EntryKind::Batch(b) => b
                .items
                .iter()
                .filter(|i| matches!(i.outcome, ItemOutcome::Installed { .. }))
                .map(|i| UndoTarget {
                    entry,
                    device: i.device.clone(),
                    device_name: i.device_name.clone(),
                    restores: i.before.clone(),
                })
                .collect(),
            EntryKind::Rollback(r) if r.succeeded => vec![UndoTarget {
                entry,
                device: r.device.clone(),
                device_name: r.device_name.clone(),
                restores: r.before.clone(),
            }],
            EntryKind::Rollback(_) => Vec::new(),
        };
        out.retain(|t| !self.is_undone(entry, &t.device));
        out.reverse();
        out
    }

    /// The most recent entry with anything left to undo (the Undo bead).
    #[must_use]
    pub fn last_undoable(&self) -> Option<EntryId> {
        self.entries
            .iter()
            .rev()
            .map(|e| e.id)
            .find(|&id| !self.undo_targets(id).is_empty())
    }

    /// A batch still waiting for a restart (the app opens in restart mode).
    #[must_use]
    pub fn pending_reboot(&self) -> Option<EntryId> {
        self.entries.iter().rev().find_map(|e| match &e.kind {
            EntryKind::Batch(b) if b.reboot_pending => Some(e.id),
            _ => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{device::SignerClass, version::DriverDate};

    fn drv(v: &str) -> InstalledDriver {
        InstalledDriver {
            inf_name: "oem3.inf".into(),
            provider: "Realtek".into(),
            version: Some(v.parse().unwrap()),
            date: Some(DriverDate::new(2024, 1, 1).unwrap()),
            signer: SignerClass::Whql,
            match_rank: None,
        }
    }

    fn dev(n: u8) -> DeviceInstanceId {
        DeviceInstanceId::new(format!(r"HDAUDIO\FUNC_01\{n}")).unwrap()
    }

    fn batch() -> BatchRecord {
        let item = |n: u8, outcome| BatchItem {
            device: dev(n),
            device_name: UntrustedText::new(format!("Device {n}")),
            candidate: CandidateId::new(format!("wu:x:{n}")).unwrap(),
            before: Some(drv("6.0.9549.1")),
            after: Some(drv("6.0.9733.1")),
            outcome,
        };
        BatchRecord {
            started_at: Timestamp(1_766_000_000),
            finished_at: Some(Timestamp(1_766_000_300)),
            restore_point: RestorePointStatus::Created { sequence: 42 },
            items: vec![
                item(
                    1,
                    ItemOutcome::Installed {
                        reboot_required: false,
                    },
                ),
                item(
                    2,
                    ItemOutcome::Installed {
                        reboot_required: true,
                    },
                ),
                item(
                    3,
                    ItemOutcome::Failed {
                        message: "0x800f0247".into(),
                    },
                ),
            ],
            reboot_pending: true,
        }
    }

    fn rollback(undoes: EntryId, n: u8, ok: bool) -> RollbackRecord {
        RollbackRecord {
            at: Timestamp(1_766_000_400),
            undoes,
            device: dev(n),
            device_name: UntrustedText::new(format!("Device {n}")),
            method: RollbackMethod::DiRollbackDriver,
            before: Some(drv("6.0.9733.1")),
            after: Some(drv("6.0.9549.1")),
            succeeded: ok,
            message: None,
            reboot_required: false,
        }
    }

    #[test]
    fn undo_targets_are_installed_items_in_reverse() {
        let mut j = Journal::default();
        let b = j.record_batch(batch());
        let t = j.undo_targets(b);
        assert_eq!(
            t.iter().map(|t| t.device.clone()).collect::<Vec<_>>(),
            [dev(2), dev(1)]
        );
        assert_eq!(t[0].restores, Some(drv("6.0.9549.1")));
        assert_eq!(j.last_undoable(), Some(b));
        assert_eq!(j.pending_reboot(), Some(b));
    }

    #[test]
    fn rollback_is_recorded_and_itself_undoable() {
        let mut j = Journal::default();
        let b = j.record_batch(batch());
        let r = j.record_rollback(rollback(b, 2, true));
        assert!(j.is_undone(b, &dev(2)));
        assert_eq!(j.undo_targets(b).len(), 1);
        // The rollback is now the latest undoable entry.
        assert_eq!(j.last_undoable(), Some(r));
        // Undo the rollback: the batch item counts as live again.
        let rr = j.record_rollback(RollbackRecord {
            method: RollbackMethod::Reinstall,
            ..rollback(r, 2, true)
        });
        assert!(!j.is_undone(b, &dev(2)));
        assert_eq!(j.undo_targets(b).len(), 2);
        assert_eq!(j.last_undoable(), Some(rr));
    }

    #[test]
    fn failed_rollback_does_not_count() {
        let mut j = Journal::default();
        let b = j.record_batch(batch());
        let r = j.record_rollback(rollback(b, 1, false));
        assert!(!j.is_undone(b, &dev(1)));
        assert!(j.undo_targets(r).is_empty());
    }

    #[test]
    fn json_round_trip_and_version_gate() {
        let mut j = Journal::default();
        let b = j.record_batch(batch());
        j.record_rollback(rollback(b, 1, true));
        let s = j.to_json().unwrap();
        assert!(s.contains("\"schema_version\": 1"));
        assert!(s.contains("\"kind\": \"rollback\""));
        assert_eq!(Journal::from_json(&s).unwrap(), j);
        let newer = s.replacen("\"schema_version\": 1", "\"schema_version\": 99", 1);
        assert!(matches!(
            Journal::from_json(&newer),
            Err(JournalError::TooNew { found: 99, .. })
        ));
        assert!(Journal::from_json("{").is_err());
    }

    #[test]
    fn batch_mut_updates_in_place() {
        let mut j = Journal::default();
        let b = j.record_batch(batch());
        j.batch_mut(b).unwrap().reboot_pending = false;
        assert_eq!(j.pending_reboot(), None);
    }

    #[test]
    fn cyclic_rollbacks_do_not_overflow_the_stack() {
        let mut j = Journal::default();
        // Self-referencing rollback.
        j.entries.push(Entry {
            id: EntryId(1),
            kind: EntryKind::Rollback(rollback(EntryId(1), 1, true)),
        });
        let _ = j.is_undone(EntryId(1), &dev(1));
        let _ = j.undo_targets(EntryId(1));

        // 2-cycle between rollbacks #2 and #3.
        j.entries.push(Entry {
            id: EntryId(2),
            kind: EntryKind::Rollback(rollback(EntryId(3), 2, true)),
        });
        j.entries.push(Entry {
            id: EntryId(3),
            kind: EntryKind::Rollback(rollback(EntryId(2), 2, true)),
        });
        let _ = j.is_undone(EntryId(2), &dev(2));
        let _ = j.last_undoable();
    }

    #[test]
    fn a_long_rollback_chain_is_walked_without_recursion() {
        let mut j = Journal::default();
        j.record_batch(BatchRecord {
            started_at: Timestamp(1),
            finished_at: None,
            restore_point: RestorePointStatus::NotRequested,
            items: Vec::new(),
            reboot_pending: false,
        });
        // Rollback n undoes entry n-1: 100 000 links.
        for n in 2..=100_001u64 {
            j.entries.push(Entry {
                id: EntryId(n),
                kind: EntryKind::Rollback(rollback(EntryId(n - 1), 1, true)),
            });
        }
        // 100 000 undos in a row: an even number, so the batch stands.
        assert!(!j.is_undone(EntryId(1), &dev(1)));
        assert!(j.is_undone(EntryId(2), &dev(1)));
        assert!(j.is_undone(EntryId(100_000), &dev(1)));
        assert!(!j.is_undone(EntryId(100_001), &dev(1)));
    }
}
