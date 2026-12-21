//! The helper's **own** list of driver-pack folders.
//!
//! Driver packs are folders of third-party files on the PC. Which folders
//! the elevated helper reads is not taken from the person's settings file
//! (anything running as the person can write that): it is
//! `%ProgramData%\Detent\pack-folders.json`, which only administrators can
//! change and everyone can read (`detent_ipc::files`). A folder gets on the
//! list through [`Request::SetPackFolders`], and only after the person
//! approves it in the helper's own window; taking one off needs no
//! approval. Even from a listed folder, a driver is extracted into the
//! admin-only staging folder and checked there (signature, INF, policy)
//! before it is installed (see `crate::packages`).
//!
//! [`TrustedPacks`] is the driver-pack source over that list. It is built
//! once and swaps its inner `PackSource` when the list changes, so a new
//! folder counts from the next request on.
//!
//! [`Request::SetPackFolders`]: detent_ipc::Request::SetPackFolders

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
};

use detent_core::{
    device::{Candidate, Device, SourceKind},
    source::{Failure, FailureKind, ProgressFn, Source, Staged},
};
use detent_ipc::files;
use detent_sdio::{PackSource, matcher::Target, verify::VerifiedPackage};
use futures::{FutureExt, StreamExt, future::BoxFuture, stream::BoxStream};

/// Where the folder list is kept.
pub trait PackFolderStore: Send + Sync {
    /// The folders now.
    fn folders(&self) -> Vec<PathBuf>;

    /// Replaces the list (already cleaned with
    /// [`files::clean_pack_folders`]).
    ///
    /// # Errors
    /// The list could not be saved; the old one stays.
    fn replace(&self, folders: Vec<PathBuf>) -> Result<(), String>;
}

/// A list in memory (fake mode, tests).
#[derive(Debug, Default)]
pub struct MemoryPackFolders(Mutex<Vec<PathBuf>>);

impl PackFolderStore for MemoryPackFolders {
    fn folders(&self) -> Vec<PathBuf> {
        self.0.lock().map(|v| v.clone()).unwrap_or_default()
    }

    fn replace(&self, folders: Vec<PathBuf>) -> Result<(), String> {
        *self
            .0
            .lock()
            .map_err(|_| "the folder list is unavailable")? = folders;
        Ok(())
    }
}

/// Writes `text` to `path` through a uniquely named temporary file created
/// with `create_new` next to it, synced and renamed into place.
///
/// # Errors
/// Writing or renaming failed.
pub fn write_atomically(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_file_name(format!("pack-folders.{}.{seq}.tmp", std::process::id()));
    let write = || -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    };
    write().map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("{}: {e}", path.display())
    })
}

struct State {
    folders: Vec<PathBuf>,
    source: Option<Arc<PackSource>>,
}

/// The driver-pack source over the trusted list (see the module docs), and
/// the list's store.
pub struct TrustedPacks {
    file: PathBuf,
    target: Target,
    staging: PathBuf,
    state: RwLock<State>,
}

impl std::fmt::Debug for TrustedPacks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustedPacks")
            .field("file", &self.file)
            .field("folders", &self.folders())
            .finish_non_exhaustive()
    }
}

impl TrustedPacks {
    /// Reads the list in `data_dir` (none if there is no file).
    #[must_use]
    pub fn open(data_dir: &Path, target: Target, staging: PathBuf) -> Self {
        let folders = files::read_pack_folders(data_dir);
        let source = Self::build(&folders, &target, &staging);
        Self {
            file: data_dir.join(files::PACK_FOLDERS_FILE),
            target,
            staging,
            state: RwLock::new(State { folders, source }),
        }
    }

    fn build(folders: &[PathBuf], target: &Target, staging: &Path) -> Option<Arc<PackSource>> {
        (!folders.is_empty()).then(|| {
            Arc::new(
                PackSource::new(folders.to_vec(), target.clone()).with_staging(staging.to_owned()),
            )
        })
    }

    fn current(&self) -> Option<Arc<PackSource>> {
        self.state.read().ok().and_then(|s| s.source.clone())
    }

    fn none() -> Failure {
        Failure::new(
            FailureKind::Other,
            "No driver-pack folders are set up for Detent's helper.",
            false,
        )
    }

    /// Re-checks a staged pack driver (blocking).
    ///
    /// # Errors
    /// No folders, or the package does not verify.
    pub fn verify_package(
        &self,
        candidate: &Candidate,
        staged: &Staged,
    ) -> Result<VerifiedPackage, Failure> {
        let src = self.current().ok_or_else(Self::none)?;
        src.verify_package(candidate, staged)
            .map_err(|e| e.into_failure(FailureKind::Verification))
    }
}

impl PackFolderStore for TrustedPacks {
    fn folders(&self) -> Vec<PathBuf> {
        self.state
            .read()
            .map(|s| s.folders.clone())
            .unwrap_or_default()
    }

    fn replace(&self, folders: Vec<PathBuf>) -> Result<(), String> {
        write_atomically(&self.file, &files::pack_folders_json(&folders))?;
        let source = Self::build(&folders, &self.target, &self.staging);
        let mut s = self
            .state
            .write()
            .map_err(|_| "the folder list is unavailable")?;
        *s = State { folders, source };
        Ok(())
    }
}

impl Source for TrustedPacks {
    fn kind(&self) -> SourceKind {
        SourceKind::Pack
    }

    fn scan<'a>(&'a self, devices: &'a [Device]) -> BoxStream<'a, Result<Candidate, Failure>> {
        let Some(src) = self.current() else {
            return futures::stream::empty().boxed();
        };
        // The inner source borrows itself; collect inside a future that owns
        // it. (The helper only scans to re-resolve requested items.)
        futures::stream::once(async move {
            let found: Vec<_> = src.scan(devices).collect().await;
            futures::stream::iter(found)
        })
        .flatten()
        .boxed()
    }

    fn download<'a>(
        &'a self,
        candidate: &'a Candidate,
        progress: ProgressFn,
    ) -> BoxFuture<'a, Result<Staged, Failure>> {
        let src = self.current();
        async move {
            let src = src.ok_or_else(Self::none)?;
            src.download(candidate, progress).await
        }
        .boxed()
    }

    fn verify<'a>(
        &'a self,
        candidate: &'a Candidate,
        staged: &'a Staged,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        let src = self.current();
        async move {
            let src = src.ok_or_else(Self::none)?;
            src.verify(candidate, staged).await
        }
        .boxed()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn the_list_is_saved_read_back_and_swapped() {
        let dir = std::env::temp_dir().join(format!("detent-trusted-packs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = Target::for_system(Some(26100), Some(false), None);
        let packs = TrustedPacks::open(&dir, target.clone(), dir.join("staging"));
        assert!(packs.folders().is_empty());
        assert!(packs.current().is_none());
        let devices: Vec<Device> = Vec::new();
        assert!(futures::executor::block_on(packs.scan(&devices).collect::<Vec<_>>()).is_empty());

        packs.replace(vec![PathBuf::from(r"C:\SDIO")]).unwrap();
        assert_eq!(packs.folders(), [PathBuf::from(r"C:\SDIO")]);
        assert!(packs.current().is_some());
        assert!(!dir.join("pack-folders.json.tmp").exists());
        // A new helper reads the same list.
        let again = TrustedPacks::open(&dir, target, dir.join("staging"));
        assert_eq!(again.folders(), [PathBuf::from(r"C:\SDIO")]);

        packs.replace(Vec::new()).unwrap();
        assert!(packs.current().is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
