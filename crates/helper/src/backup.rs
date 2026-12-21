//! Driver backups: a copy of every third-party driver package the PC's
//! devices use, and putting them back.
//!
//! **Backup** ([`Backups::make`]): for each `oemNN.inf` bound to a present
//! device (function drivers and extension INFs), Windows says where the
//! package is in the driver store (`SetupGetInfDriverStoreLocationW`) and
//! the whole package folder is copied to
//! `%ProgramData%\Detent\backups\<id>\oemNN\`, with a `manifest.json` that
//! says which device used which package. Inbox drivers are part of Windows
//! and are not copied. The backup is built under a temporary name and
//! renamed when complete, so a reader never sees half of one. The newest
//! [`MAX_BACKUPS`] are kept; one per minute at most. Nothing about a
//! driver changes, so there is no confirmation window.
//!
//! **Restore** (the server's `RestoreBackup`): every device whose driver
//! differs from the backup's ([`needs_restore`]) is listed in **one**
//! confirmation. Then, per device: the package is copied into the
//! admin-only staging folder ([`Backups::stage`]), its catalog must carry a
//! valid Microsoft driver signature for this build (`WinVerifyTrust`, as for
//! any package), it is installed on that device and the device is read
//! back. The journal records it as a batch, so it can be undone like an
//! install.
//!
//! The backups folder inherits the data folder's ACL: administrators write,
//! everyone reads (`detent_ipc::files` lists them for the app).

use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use detent_core::{
    device::{Device, InstalledDriver},
    journal::Timestamp,
    source::{Failure, FailureKind},
};
use detent_ipc::files::{
    self, BACKUP_MANIFEST, BACKUPS_DIR, BackedUpDriver, BackupId, BackupInfo, BackupManifest,
    MAX_BACKUPS,
};
use detent_wu::inf::is_published_inf;
use futures::future::BoxFuture;

use crate::packages::PackageOps;

/// A copied package: (folder, INF file, bytes).
type Copied = (String, String, u64);

/// Seconds between two backups.
pub const MIN_BACKUP_INTERVAL_SECS: u64 = 60;
/// Most files copied from one package.
const MAX_FILES_PER_PACKAGE: usize = 20_000;
/// Most bytes copied from one package (4 GiB).
const MAX_BYTES_PER_PACKAGE: u64 = 4 * 1024 * 1024 * 1024;
/// Deepest folder level copied.
const MAX_DEPTH: usize = 12;

/// Where Windows keeps a published package.
pub trait DriverStore: Send + Sync {
    /// The driver-store INF of `published` (`oemNN.inf`); its folder is the
    /// whole package.
    fn package_inf(&self, published: &str) -> BoxFuture<'static, Result<PathBuf, Failure>>;
}

/// [`DriverStore`] through `detent_wu` (Windows).
#[derive(Debug, Default)]
pub struct WindowsDriverStore;

impl DriverStore for WindowsDriverStore {
    fn package_inf(&self, published: &str) -> BoxFuture<'static, Result<PathBuf, Failure>> {
        detent_wu::helper::driver_store_inf(published.to_owned())
    }
}

/// Backups in a data folder (see the module docs).
pub struct Backups {
    /// `%ProgramData%\Detent`.
    pub data_dir: PathBuf,
    /// The admin-only staging folder.
    pub staging: PathBuf,
    /// Finds packages in the driver store.
    pub store: Arc<dyn DriverStore>,
    /// Signature check and install (restore).
    pub ops: Arc<dyn PackageOps>,
}

impl std::fmt::Debug for Backups {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Backups")
            .field("data_dir", &self.data_dir)
            .finish_non_exhaustive()
    }
}

fn other(message: impl Into<String>) -> Failure {
    Failure::new(FailureKind::Other, message, false)
}

/// The third-party drivers of `devices`: `(device, driver, extension)`.
#[must_use]
pub fn backed_up_drivers(devices: &[Device]) -> Vec<(&Device, &InstalledDriver, bool)> {
    let mut out = Vec::new();
    for d in devices {
        if let Some(i) = d
            .installed
            .as_ref()
            .filter(|i| is_published_inf(&i.inf_name))
        {
            out.push((d, i, false));
        }
        for e in d
            .extensions
            .iter()
            .filter(|e| is_published_inf(&e.inf_name))
        {
            out.push((d, e, true));
        }
    }
    out
}

/// What the device uses now in the backup entry's place, if that differs
/// from the backup (`Some(now)`); `None` when it is the same driver.
#[must_use]
pub fn needs_restore(b: &BackedUpDriver, device: &Device) -> Option<Option<InstalledDriver>> {
    let same = |i: &InstalledDriver| {
        i.provider.eq_ignore_ascii_case(&b.driver.provider) && i.version == b.driver.version
    };
    let now = if b.extension {
        device
            .extensions
            .iter()
            .find(|e| e.provider.eq_ignore_ascii_case(&b.driver.provider))
            .cloned()
    } else {
        device.installed.clone()
    };
    match &now {
        Some(i) if same(i) => None,
        _ => Some(now),
    }
}

fn is_reparse_point(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Copies `from` (a folder) into `to`, regular files and folders only (no
/// links or reparse points). Returns the bytes copied.
///
/// # Errors
/// Reading or writing failed, or the package is unreasonably large.
pub fn copy_tree(from: &Path, to: &Path) -> Result<u64, String> {
    let mut files = 0usize;
    let mut bytes = 0u64;
    copy_level(from, to, 0, &mut files, &mut bytes)?;
    Ok(bytes)
}

fn copy_level(
    from: &Path,
    to: &Path,
    depth: usize,
    files: &mut usize,
    bytes: &mut u64,
) -> Result<(), String> {
    use std::io::Read as _;
    if depth > MAX_DEPTH {
        return Err(format!("{} is nested too deeply", from.display()));
    }
    let from_meta = fs::symlink_metadata(from).map_err(|e| format!("{}: {e}", from.display()))?;
    if !from_meta.is_dir() || is_reparse_point(&from_meta) {
        return Err(format!("{} is not a regular folder", from.display()));
    }
    fs::create_dir(to).map_err(|e| format!("{}: {e}", to.display()))?;
    for entry in fs::read_dir(from).map_err(|e| format!("{}: {e}", from.display()))? {
        let entry = entry.map_err(|e| format!("{}: {e}", from.display()))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if is_reparse_point(&meta) {
            continue;
        }
        let target = to.join(entry.file_name());
        if meta.is_dir() {
            copy_level(&path, &target, depth + 1, files, bytes)?;
        } else if meta.is_file() {
            *files += 1;
            if *files > MAX_FILES_PER_PACKAGE {
                return Err(format!("{} has too many files", from.display()));
            }
            let remaining = MAX_BYTES_PER_PACKAGE.saturating_sub(*bytes);
            let src = fs::File::open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let mut dst = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&target)
                .map_err(|e| format!("{}: {e}", target.display()))?;
            let copied = std::io::copy(&mut src.take(remaining.saturating_add(1)), &mut dst)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            *bytes = bytes.saturating_add(copied);
            if *bytes > MAX_BYTES_PER_PACKAGE {
                return Err(format!("{} exceeds the size limit", from.display()));
            }
        }
        // Links and anything else are left out.
    }
    Ok(())
}

impl Backups {
    fn root(&self) -> PathBuf {
        self.data_dir.join(BACKUPS_DIR)
    }

    /// Makes a backup of `devices`' third-party drivers at `now`.
    ///
    /// # Errors
    /// Too soon after the last one, nothing to back up, or the backup
    /// could not be written. A package that can't be copied is listed in
    /// the manifest's `skipped` instead.
    pub async fn make(&self, devices: &[Device], now: Timestamp) -> Result<BackupInfo, Failure> {
        if let Some(last) = files::list_backups(&self.data_dir).first()
            && now.0 < last.at.0.saturating_add(MIN_BACKUP_INTERVAL_SECS)
        {
            return Err(Failure::new(
                FailureKind::ServiceUnavailable,
                "A backup was made less than a minute ago.",
                true,
            ));
        }
        let wanted = backed_up_drivers(devices);
        if wanted.is_empty() {
            return Err(other(
                "No device uses a third-party driver, so there is nothing to back up.",
            ));
        }
        let id = BackupId::at(now);
        let root = self.root();
        if let Ok(m) = fs::symlink_metadata(&root)
            && (!m.is_dir() || is_reparse_point(&m))
        {
            return Err(other("The backups folder is not a regular directory."));
        }
        fs::create_dir_all(&root).map_err(|e| other(format!("{}: {e}", root.display())))?;
        let done = root.join(id.as_str());
        if done.exists() {
            return Err(other(format!("A backup named {id} already exists.")));
        }
        let partial = root.join(format!("{id}.partial"));
        let _ = fs::remove_dir_all(&partial);
        fs::create_dir(&partial).map_err(|e| other(format!("{}: {e}", partial.display())))?;

        // One copy per package, however many devices use it.
        let mut copied: Vec<(String, Result<Copied, String>)> = Vec::new();
        for (_, driver, _) in &wanted {
            let name = driver.inf_name.to_ascii_lowercase();
            if copied.iter().any(|(n, _)| *n == name) {
                continue;
            }
            let r = self.copy_package(&name, &partial).await;
            if let Err(e) = &r {
                crate::log::line(format!("backup: {name} not copied: {e}"));
            }
            copied.push((name, r));
        }
        let mut manifest = BackupManifest {
            version: 1,
            id: id.clone(),
            at: now,
            drivers: Vec::new(),
            skipped: copied
                .iter()
                .filter_map(|(n, r)| r.as_ref().err().map(|e| format!("{n}: {e}")))
                .collect(),
        };
        for (device, driver, extension) in wanted {
            let name = driver.inf_name.to_ascii_lowercase();
            if let Some((_, Ok((folder, inf_file, bytes)))) =
                copied.iter().find(|(n, _)| *n == name)
            {
                // A package shared by several devices counts once.
                let first = !manifest.drivers.iter().any(|d| d.folder == *folder);
                manifest.drivers.push(BackedUpDriver {
                    device: device.instance_id.clone(),
                    device_name: device.name.clone(),
                    driver: driver.clone(),
                    extension,
                    folder: folder.clone(),
                    inf_file: inf_file.clone(),
                    bytes: if first { *bytes } else { 0 },
                });
            }
        }
        if manifest.drivers.is_empty() {
            let _ = fs::remove_dir_all(&partial);
            return Err(other(format!(
                "No driver package could be copied ({}).",
                manifest.skipped.join("; ")
            )));
        }
        let text = serde_json::to_string_pretty(&manifest).map_err(|e| other(e.to_string()))?;
        fs::write(partial.join(BACKUP_MANIFEST), text)
            .and_then(|()| fs::rename(&partial, &done))
            .map_err(|e| {
                let _ = fs::remove_dir_all(&partial);
                other(format!("The backup could not be saved: {e}"))
            })?;
        self.prune();
        Ok(manifest.info())
    }

    /// Copies one package into `into\<oemNN>`: (folder, INF file, bytes).
    async fn copy_package(&self, name: &str, into: &Path) -> Result<Copied, String> {
        let inf = self.store.package_inf(name).await.map_err(|f| f.message)?;
        let (Some(dir), Some(inf_file)) = (inf.parent(), inf.file_name()) else {
            return Err(format!("{} is not in a package folder", inf.display()));
        };
        let inf_file = inf_file.to_string_lossy().into_owned();
        let folder = name.trim_end_matches(".inf").to_owned();
        if !files::plain_name(&folder) || !files::plain_name(&inf_file) {
            return Err(format!("unexpected names {folder:?} / {inf_file:?}"));
        }
        let bytes = copy_tree(dir, &into.join(&folder))?;
        if !into.join(&folder).join(&inf_file).is_file() {
            return Err(format!("{inf_file} is not in its package folder"));
        }
        Ok((folder, inf_file, bytes))
    }

    /// Removes all but the newest [`MAX_BACKUPS`], and leftovers of
    /// backups that never finished.
    fn prune(&self) {
        for old in files::list_backups(&self.data_dir).iter().skip(MAX_BACKUPS) {
            if let Err(e) = fs::remove_dir_all(self.root().join(old.id.as_str())) {
                crate::log::line(format!("backup {}: not removed: {e}", old.id));
            }
        }
        if let Ok(rd) = fs::read_dir(self.root()) {
            for e in rd.filter_map(Result::ok) {
                if e.file_name().to_string_lossy().ends_with(".partial") {
                    let _ = fs::remove_dir_all(e.path());
                }
            }
        }
    }

    /// The backup's manifest.
    ///
    /// # Errors
    /// No such backup, or an unreadable one.
    pub fn manifest(&self, id: &BackupId) -> Result<BackupManifest, Failure> {
        files::read_backup(&self.data_dir, id).map_err(|e| {
            Failure::new(
                FailureKind::Other,
                format!("Backup {id} can't be read: {e}"),
                false,
            )
        })
    }

    /// Copies one backed-up package into a fresh staging folder; returns
    /// its INF there. Only that copy is checked and installed.
    ///
    /// # Errors
    /// Copying failed.
    pub fn stage(&self, id: &BackupId, b: &BackedUpDriver) -> Result<PathBuf, Failure> {
        fs::create_dir_all(&self.staging).map_err(|e| {
            Failure::new(
                FailureKind::Other,
                format!("The staging folder could not be prepared: {e}"),
                false,
            )
        })?;
        let from = self.root().join(id.as_str()).join(&b.folder);
        let to = self.staging.join(format!("restore-{id}-{}", b.folder));
        let _ = fs::remove_dir_all(&to);
        copy_tree(&from, &to).map_err(|e| {
            let _ = fs::remove_dir_all(&to);
            Failure::new(
                FailureKind::Other,
                format!("The backed-up driver can't be copied: {e}"),
                false,
            )
        })?;
        Ok(to.join(&b.inf_file))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use std::sync::Mutex;

    use detent_core::{device::SignerClass, ids::DeviceInstanceId, version::DriverVersion};
    use futures::FutureExt;

    use super::*;

    pub(crate) fn driver(inf: &str, provider: &str, v: &str) -> InstalledDriver {
        InstalledDriver {
            inf_name: inf.into(),
            provider: provider.into(),
            version: v.parse::<DriverVersion>().ok(),
            date: None,
            signer: SignerClass::Whql,
            match_rank: None,
        }
    }

    pub(crate) fn device(id: &str, installed: Option<InstalledDriver>) -> Device {
        let mut d = detent_core::fake::FakeScenario::prototype().devices[0].clone();
        d.instance_id = DeviceInstanceId::new(id).unwrap();
        d.installed = installed;
        d.extensions = Vec::new();
        d
    }

    /// A driver store in a temp folder: `<dir>\FileRepository\<name>_x\<orig>.inf`.
    pub(crate) struct TempStore {
        pub dir: PathBuf,
        pub asked: Mutex<Vec<String>>,
    }

    impl DriverStore for TempStore {
        fn package_inf(&self, published: &str) -> BoxFuture<'static, Result<PathBuf, Failure>> {
            self.asked.lock().unwrap().push(published.to_owned());
            let pkg = self
                .dir
                .join("FileRepository")
                .join(format!("{published}_x"));
            let r = if published == "oem99.inf" {
                Err(other("not in the store"))
            } else {
                fs::create_dir_all(pkg.join("sub")).unwrap();
                fs::write(pkg.join("vendor.inf"), "[Version]").unwrap();
                fs::write(pkg.join("vendor.cat"), "cat").unwrap();
                fs::write(pkg.join("sub").join("vendor.sys"), "sys!").unwrap();
                Ok(pkg.join("vendor.inf"))
            };
            async move { r }.boxed()
        }
    }

    pub(crate) fn temp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("detent-backup-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    struct NoOps;
    impl PackageOps for NoOps {
        fn verify_signature(
            &self,
            _: PathBuf,
            _: Vec<PathBuf>,
        ) -> BoxFuture<'static, Result<SignerClass, Failure>> {
            async { Ok(SignerClass::Whql) }.boxed()
        }
        fn install(
            &self,
            _: PathBuf,
            _: DeviceInstanceId,
            _: detent_wu::helper::PackageKind,
        ) -> BoxFuture<'static, Result<detent_wu::helper::PackageInstall, Failure>> {
            async { Err(other("not in this test")) }.boxed()
        }
    }

    fn backups(dir: &Path) -> Backups {
        Backups {
            data_dir: dir.join("data"),
            staging: dir.join("staging"),
            store: Arc::new(TempStore {
                dir: dir.join("store"),
                asked: Mutex::new(Vec::new()),
            }),
            ops: Arc::new(NoOps),
        }
    }

    #[test]
    fn a_backup_copies_each_third_party_package_once() {
        let dir = temp("make");
        let b = backups(&dir);
        let mut gpu = device(
            r"PCI\VEN_10DE&DEV_1C03\1",
            Some(driver("oem147.inf", "NVIDIA", "32.0.15.8266")),
        );
        gpu.extensions = vec![driver("oem3.inf", "NVIDIA", "1.0.0.0")];
        let hda = device(
            r"HDAUDIO\FUNC_01&VEN_10DE\2",
            Some(driver("OEM147.inf", "NVIDIA", "32.0.15.8266")),
        );
        let inbox = device(
            r"USB\ROOT_HUB30\3",
            Some(driver("usbport.inf", "Microsoft", "10.0.1.0")),
        );
        let gone = device(
            r"USB\VID_1&PID_2\4",
            Some(driver("oem99.inf", "Acme", "1.0.0.0")),
        );
        let info =
            futures::executor::block_on(b.make(&[gpu, hda, inbox, gone], Timestamp(1_798_000_000)))
                .unwrap();
        assert_eq!(info.id.as_str(), "20261223-042640");
        assert_eq!(info.drivers, 3, "gpu, its extension, the audio device");
        assert_eq!(
            info.bytes,
            2 * (9 + 3 + 4),
            "two packages, each counted once"
        );
        let m = b.manifest(&info.id).unwrap();
        assert_eq!(m.skipped.len(), 1);
        assert!(m.skipped[0].starts_with("oem99.inf"), "{:?}", m.skipped);
        let pkg = dir.join("data/backups/20261223-042640/oem147");
        assert!(pkg.join("vendor.inf").is_file() && pkg.join("sub/vendor.sys").is_file());
        assert_eq!(
            files::list_backups(&b.data_dir),
            std::slice::from_ref(&info)
        );

        // Within a minute: refused. Later: allowed, and only three are kept.
        let again = futures::executor::block_on(b.make(
            &[device(r"PCI\X\1", Some(driver("oem1.inf", "A", "1.0")))],
            Timestamp(1_798_000_030),
        ));
        assert!(again.unwrap_err().message.contains("less than a minute"));
        for i in 1..=3 {
            futures::executor::block_on(b.make(
                &[device(r"PCI\X\1", Some(driver("oem1.inf", "A", "1.0")))],
                Timestamp(1_798_000_000 + i * 120),
            ))
            .unwrap();
        }
        let left = files::list_backups(&b.data_dir);
        assert_eq!(left.len(), MAX_BACKUPS);
        assert!(!left.iter().any(|l| l.id == info.id), "the oldest went");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn nothing_third_party_means_no_backup() {
        let dir = temp("none");
        let b = backups(&dir);
        let inbox = device(
            r"USB\ROOT_HUB30\3",
            Some(driver("usbport.inf", "Microsoft", "10.0.1.0")),
        );
        let e = futures::executor::block_on(b.make(&[inbox], Timestamp(5))).unwrap_err();
        assert!(e.message.contains("nothing to back up"), "{}", e.message);
        assert!(files::list_backups(&b.data_dir).is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn restore_needs_only_changed_drivers_and_stages_a_copy() {
        let dir = temp("stage");
        let b = backups(&dir);
        let gpu = device(
            r"PCI\VEN_10DE&DEV_1C03\1",
            Some(driver("oem147.inf", "NVIDIA", "32.0.15.8266")),
        );
        let info =
            futures::executor::block_on(b.make(std::slice::from_ref(&gpu), Timestamp(10))).unwrap();
        let m = b.manifest(&info.id).unwrap();
        let entry = &m.drivers[0];
        assert_eq!(needs_restore(entry, &gpu), None, "unchanged");
        let newer = device(
            r"PCI\VEN_10DE&DEV_1C03\1",
            Some(driver("oem150.inf", "NVIDIA", "32.0.15.8278")),
        );
        assert_eq!(
            needs_restore(entry, &newer),
            Some(Some(driver("oem150.inf", "NVIDIA", "32.0.15.8278")))
        );
        assert_eq!(needs_restore(entry, &device(r"PCI\X\1", None)), Some(None));
        let inf = b.stage(&info.id, entry).unwrap();
        assert!(inf.starts_with(dir.join("staging")));
        assert!(inf.is_file() && inf.with_file_name("sub").join("vendor.sys").is_file());
        // An extension compares with the same provider's extension.
        let mut ext = entry.clone();
        ext.extension = true;
        let mut with_ext = gpu.clone();
        with_ext.extensions = vec![driver("oem3.inf", "NVIDIA", "32.0.15.8266")];
        assert_eq!(needs_restore(&ext, &with_ext), None);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn links_are_not_followed() {
        let dir = temp("links");
        let from = dir.join("from");
        fs::create_dir_all(&from).unwrap();
        fs::write(from.join("a.inf"), "x").unwrap();
        std::os::unix::fs::symlink("/etc/hostname", from.join("evil")).unwrap();
        let bytes = copy_tree(&from, &dir.join("to")).unwrap();
        assert_eq!(bytes, 1);
        assert!(!dir.join("to/evil").exists());
        fs::remove_dir_all(&dir).unwrap();
    }
}
