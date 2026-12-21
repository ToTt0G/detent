//! librqbit storage for the SDIO torrent: only the packs the depot holds.
//!
//! librqbit's own filesystem storage creates every file of a torrent (412
//! here, most of them empty) below paths taken from the torrent. This one
//! knows only the packs the depot asked for, by torrent file index, and
//! keeps each at a flat path the depot chose (`<dir>/<pack file name>`);
//! every other file reads as missing and refuses writes. So nothing from
//! the torrent decides where bytes land, and nothing but held packs is ever
//! written.
//!
//! It also counts, per pack, the bytes read once the pack is complete and
//! **armed**: those reads are uploads to peers. Hash checks read too, so a
//! pack is armed only after the torrent has finished checking it (see
//! `swarm`); librqbit itself only reports upload per torrent, and the
//! seeding policy needs it per pack.

use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use anyhow::{Context, bail};
use librqbit::{
    ManagedTorrentShared, TorrentMetadata,
    storage::{BoxStorageFactory, StorageFactory, StorageFactoryExt, TorrentStorage},
};

/// One held pack.
#[derive(Debug)]
pub(super) struct PackFile {
    path: PathBuf,
    len: u64,
    file: Mutex<Option<File>>,
    armed: AtomicBool,
    uploaded: AtomicU64,
}

impl PackFile {
    /// Bytes uploaded since it was armed.
    pub(super) fn uploaded(&self) -> u64 {
        self.uploaded.load(Ordering::Relaxed)
    }

    /// Starts (or stops) counting reads as uploads.
    pub(super) fn arm(&self, on: bool) {
        self.armed.store(on, Ordering::Relaxed);
    }

    fn with_file<R>(
        &self,
        create: bool,
        f: impl FnOnce(&mut File) -> std::io::Result<R>,
    ) -> anyhow::Result<R> {
        let mut guard = self
            .file
            .lock()
            .map_err(|_| anyhow::anyhow!("pack file lock poisoned"))?;
        if guard.is_none() {
            let file = if create {
                OpenOptions::new()
                    .create(true)
                    .truncate(false)
                    .read(true)
                    .write(true)
                    .open(&self.path)
            } else {
                OpenOptions::new().read(true).write(true).open(&self.path)
            }
            .with_context(|| format!("opening {}", self.path.display()))?;
            *guard = Some(file);
        }
        let file = guard.as_mut().context("pack file not open")?;
        Ok(f(file)?)
    }

    /// Closes the file handle (before the pack is deleted).
    pub(super) fn close(&self) {
        if let Ok(mut g) = self.file.lock() {
            *g = None;
        }
    }
}

/// The packs the storage serves, by torrent file index. Shared between the
/// swarm (which adds and removes packs) and every storage librqbit creates.
#[derive(Debug, Default)]
pub(super) struct PackFiles {
    files: Mutex<HashMap<usize, Arc<PackFile>>>,
}

impl PackFiles {
    /// Serves torrent file `file_index` (of length `len`) from `path`.
    pub(super) fn insert(&self, file_index: usize, path: &Path, len: u64) -> Arc<PackFile> {
        let mut files = self
            .files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        files
            .entry(file_index)
            .or_insert_with(|| {
                Arc::new(PackFile {
                    path: path.to_owned(),
                    len,
                    file: Mutex::new(None),
                    armed: AtomicBool::new(false),
                    uploaded: AtomicU64::new(0),
                })
            })
            .clone()
    }

    /// Stops serving `file_index`.
    pub(super) fn remove(&self, file_index: usize) -> Option<Arc<PackFile>> {
        let mut files = self
            .files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        files.remove(&file_index)
    }

    /// The pack at `file_index`.
    pub(super) fn get(&self, file_index: usize) -> Option<Arc<PackFile>> {
        let files = self
            .files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        files.get(&file_index).cloned()
    }

    /// Disarms every pack (before a re-check).
    pub(super) fn disarm_all(&self) {
        let files = self
            .files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        files.values().for_each(|f| f.arm(false));
    }

    fn checked(&self, file_index: usize, offset: u64, len: usize) -> anyhow::Result<Arc<PackFile>> {
        let Some(f) = self.get(file_index) else {
            bail!("file {file_index} is not held");
        };
        let end = offset.checked_add(len as u64).context("offset overflow")?;
        if end > f.len {
            bail!("access past the end of file {file_index}");
        }
        Ok(f)
    }
}

/// Creates [`PackStorage`]s over one shared [`PackFiles`].
#[derive(Clone)]
pub(super) struct PackStorageFactory {
    files: Arc<PackFiles>,
}

impl PackStorageFactory {
    pub(super) fn boxed(files: Arc<PackFiles>) -> BoxStorageFactory {
        Self { files }.boxed()
    }
}

impl StorageFactory for PackStorageFactory {
    type Storage = PackStorage;

    fn create(
        &self,
        _shared: &ManagedTorrentShared,
        _metadata: &TorrentMetadata,
    ) -> anyhow::Result<PackStorage> {
        Ok(PackStorage {
            files: Some(self.files.clone()),
        })
    }

    fn clone_box(&self) -> BoxStorageFactory {
        self.clone().boxed()
    }
}

/// A torrent's view of the held packs. `None` after [`TorrentStorage::take`].
pub(super) struct PackStorage {
    files: Option<Arc<PackFiles>>,
}

impl PackStorage {
    fn files(&self) -> anyhow::Result<&PackFiles> {
        self.files.as_deref().context("storage was taken")
    }
}

impl TorrentStorage for PackStorage {
    fn init(
        &mut self,
        _shared: &ManagedTorrentShared,
        _metadata: &TorrentMetadata,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    fn pread_exact(&self, file_id: usize, offset: u64, buf: &mut [u8]) -> anyhow::Result<()> {
        let f = self.files()?.checked(file_id, offset, buf.len())?;
        f.with_file(false, |file| {
            file.seek(SeekFrom::Start(offset))?;
            file.read_exact(buf)
        })?;
        if f.armed.load(Ordering::Relaxed) {
            f.uploaded.fetch_add(buf.len() as u64, Ordering::Relaxed);
        }
        Ok(())
    }

    fn pwrite_all(&self, file_id: usize, offset: u64, buf: &[u8]) -> anyhow::Result<()> {
        let f = self.files()?.checked(file_id, offset, buf.len())?;
        f.with_file(true, |file| {
            file.seek(SeekFrom::Start(offset))?;
            file.write_all(buf)
        })
    }

    fn remove_file(&self, _file_id: usize, _filename: &Path) -> anyhow::Result<()> {
        // Packs are deleted by the swarm, never on librqbit's behalf.
        Ok(())
    }

    fn remove_directory_if_empty(&self, _path: &Path) -> anyhow::Result<()> {
        Ok(())
    }

    fn ensure_file_length(&self, file_id: usize, length: u64) -> anyhow::Result<()> {
        let Some(f) = self.files()?.get(file_id) else {
            // Not held: nothing to create.
            return Ok(());
        };
        if length != f.len {
            bail!("unexpected length for file {file_id}");
        }
        f.with_file(true, |file| {
            if file.metadata()?.len() != length {
                file.set_len(length)?;
            }
            Ok(())
        })
    }

    fn take(&self) -> anyhow::Result<Box<dyn TorrentStorage>> {
        Ok(Box::new(Self {
            files: self.files.clone(),
        }))
    }
}

/// Deletes a pack file, ignoring one that is already gone.
pub(super) fn delete_pack(path: &Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn storage(files: &Arc<PackFiles>) -> PackStorage {
        PackStorage {
            files: Some(files.clone()),
        }
    }

    #[test]
    fn serves_only_held_packs_and_counts_armed_reads() {
        let dir = tempfile::tempdir().unwrap();
        let files = Arc::new(PackFiles::default());
        let s = storage(&files);
        // Not held: missing for reads, refused for writes, ignored for length.
        let mut buf = [0u8; 4];
        assert!(s.pread_exact(3, 0, &mut buf).is_err());
        assert!(s.pwrite_all(3, 0, b"abcd").is_err());
        s.ensure_file_length(3, 10).unwrap();
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);

        let path = dir.path().join("DP_A_1.7z");
        let pack = files.insert(3, &path, 8);
        s.ensure_file_length(3, 8).unwrap();
        assert!(s.ensure_file_length(3, 9).is_err());
        s.pwrite_all(3, 4, b"wxyz").unwrap();
        assert!(s.pwrite_all(3, 6, b"wxyz").is_err(), "past the end");
        s.pread_exact(3, 4, &mut buf).unwrap();
        assert_eq!(&buf, b"wxyz");
        assert_eq!(pack.uploaded(), 0, "not armed: a hash check");
        pack.arm(true);
        s.pread_exact(3, 0, &mut buf).unwrap();
        assert_eq!(pack.uploaded(), 4);
        // `take` keeps serving the same packs.
        let t = s.take().unwrap();
        t.pread_exact(3, 0, &mut buf).unwrap();
        assert_eq!(pack.uploaded(), 8);
        files.disarm_all();
        t.pread_exact(3, 0, &mut buf).unwrap();
        assert_eq!(pack.uploaded(), 8);

        pack.close();
        files.remove(3);
        delete_pack(&path).unwrap();
        delete_pack(&path).unwrap();
        assert!(s.pread_exact(3, 0, &mut buf).is_err());
    }
}
