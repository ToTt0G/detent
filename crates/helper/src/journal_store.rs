//! The journal on disk: `%ProgramData%\Detent\journal.json`.
//!
//! The helper is the only writer. Every change is saved at once (a crash or a
//! lost GPU driver must not lose the record of what was installed) and
//! atomically: written to a new, uniquely named file created with
//! `create_new` (so a planted file or link is never opened), then renamed
//! over the journal. The directory's ACL (`sys::paths`) admits only SYSTEM
//! and Administrators to write.
//!
//! A journal that is not valid JSON is moved aside (`journal.corrupt-<time>.json`)
//! and a new one started; a journal from a **newer** Detent is never
//! overwritten: the store refuses to open, and the helper refuses to install.

use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use detent_core::journal::{Journal, JournalError, Timestamp};

/// Maximum journal size we are willing to read (16 MiB).
const MAX_JOURNAL_BYTES: u64 = 16 * 1024 * 1024;
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Journal storage errors.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The file is from a newer Detent.
    #[error("the install journal is from a newer Detent: {0}")]
    TooNew(JournalError),
    /// Reading or writing failed.
    #[error("the install journal could not be saved: {0}")]
    Io(#[from] std::io::Error),
    /// Serializing failed.
    #[error("the install journal could not be written: {0}")]
    Serialize(JournalError),
}

/// The journal, in memory and on disk.
#[derive(Debug)]
pub struct JournalStore {
    path: PathBuf,
    journal: Mutex<Journal>,
}

fn read_capped(path: &Path) -> std::io::Result<String> {
    let f = std::fs::File::open(path)?;
    let mut text = String::new();
    f.take(MAX_JOURNAL_BYTES + 1).read_to_string(&mut text)?;
    if text.len() as u64 > MAX_JOURNAL_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} exceeds {MAX_JOURNAL_BYTES} bytes", path.display()),
        ));
    }
    Ok(text)
}

impl JournalStore {
    /// Opens `path` (a missing file is an empty journal).
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let path = path.into();
        let journal = match read_capped(&path) {
            Ok(text) => match Journal::from_json(&text) {
                Ok(j) => j,
                Err(e @ JournalError::TooNew { .. }) => return Err(StoreError::TooNew(e)),
                Err(e) => {
                    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
                    let aside = path.with_file_name(format!(
                        "journal.corrupt-{}-{}-{seq}.json",
                        Timestamp::now().0,
                        std::process::id()
                    ));
                    std::fs::rename(&path, &aside)?;
                    crate::log::line(format!(
                        "journal was unreadable ({e}); moved to {}",
                        aside.display()
                    ));
                    Journal::default()
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Journal::default(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            path,
            journal: Mutex::new(journal),
        })
    }

    /// Where the journal lives.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads the journal.
    pub fn read<R>(&self, f: impl FnOnce(&Journal) -> R) -> R {
        let g = self
            .journal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&g)
    }

    /// Changes the journal and saves it. On a save error the change stays in
    /// memory (and is retried by the next save) and the error is returned.
    pub fn update<R>(&self, f: impl FnOnce(&mut Journal) -> R) -> Result<R, StoreError> {
        let mut g = self
            .journal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let r = f(&mut g);
        let text = g.to_json().map_err(StoreError::Serialize)?;
        save_atomically(&self.path, text.as_bytes())?;
        Ok(r)
    }
}

fn save_atomically(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_file_name(format!("journal.{}.{nanos}.{seq}.tmp", std::process::id()));
    let write = || -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    };
    let r = write();
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use detent_core::journal::{BatchRecord, RestorePointStatus};

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "detent-helper-test-{tag}-{}-{}",
                std::process::id(),
                Timestamp::now().0
            ));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn batch() -> BatchRecord {
        BatchRecord {
            started_at: Timestamp(1),
            finished_at: None,
            restore_point: RestorePointStatus::NotRequested,
            items: vec![],
            reboot_pending: false,
            boot_time: None,
        }
    }

    #[test]
    fn saves_every_change_and_reopens() {
        let d = TempDir::new("save");
        let path = d.0.join("journal.json");
        let s = JournalStore::open(&path).unwrap();
        let id = s.update(|j| j.record_batch(batch())).unwrap();
        s.update(|j| j.batch_mut(id).unwrap().reboot_pending = true)
            .unwrap();
        let again = JournalStore::open(&path).unwrap();
        assert_eq!(again.read(|j| j.pending_reboot(None)), Some(id));
        // No temp files left behind.
        let names: Vec<_> = std::fs::read_dir(&d.0)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("journal.json")]);
    }

    #[test]
    fn corrupt_journal_is_moved_aside_newer_is_refused() {
        let d = TempDir::new("corrupt");
        let path = d.0.join("journal.json");
        std::fs::write(&path, "{not json").unwrap();
        let s = JournalStore::open(&path).unwrap();
        assert!(s.read(|j| j.entries.is_empty()));
        assert!(std::fs::read_dir(&d.0).unwrap().any(|e| {
            e.unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("journal.corrupt-")
        }));
        std::fs::write(&path, r#"{"schema_version": 99, "entries": []}"#).unwrap();
        assert!(matches!(
            JournalStore::open(&path),
            Err(StoreError::TooNew(_))
        ));
        // ...and the newer file is untouched.
        assert!(std::fs::read_to_string(&path).unwrap().contains("99"));
    }
}
