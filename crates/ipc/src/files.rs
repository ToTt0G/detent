//! Files the helper keeps in `%ProgramData%\Detent` that everyone on the PC
//! may **read** and only administrators (the helper) may **write**:
//!
//! - `pack-folders.json`: the driver-pack folders the helper installs
//!   from. The app's own settings (user-writable) only pick among them;
//!   adding a folder goes through [`Request::SetPackFolders`] and the
//!   helper's confirmation window.
//! - `backups\<id>\manifest.json` (+ one folder per driver package): the
//!   driver backups [`Request::Backup`] makes and
//!   [`Request::RestoreBackup`] puts back.
//!
//! - `intake\`: the one folder there users may **add** files to (they can't
//!   list it or read others' files). Detent leaves the bundles it made from
//!   an upstream itself (no depot) there as `<sha256>.zip`, for
//!   [`InstallItem::InstallUpstreamDriver`]; the helper copies one into its
//!   admin-only staging and checks the copy, never the file here.
//!
//! Frontends read them with the functions here (no helper, no UAC). Text
//! in them came from Windows and driver INFs: device names stay
//! [`UntrustedText`].
//!
//! [`Request::SetPackFolders`]: crate::Request::SetPackFolders
//! [`InstallItem::InstallUpstreamDriver`]: crate::InstallItem::InstallUpstreamDriver
//! [`Request::Backup`]: crate::Request::Backup
//! [`Request::RestoreBackup`]: crate::Request::RestoreBackup

use std::path::{Component, Path, PathBuf, Prefix};

use detent_core::{
    device::{InstalledDriver, UntrustedText},
    ids::DeviceInstanceId,
    journal::Timestamp,
};
use serde::{Deserialize, Serialize};

/// The trusted pack-folder list, in the data folder.
pub const PACK_FOLDERS_FILE: &str = "pack-folders.json";
/// The backups folder, in the data folder.
pub const BACKUPS_DIR: &str = "backups";
/// The intake folder, in the data folder (see the module docs).
pub const INTAKE_DIR: &str = "intake";
/// One backup's description, in its folder.
pub const BACKUP_MANIFEST: &str = "manifest.json";
/// Most pack folders on the list.
pub const MAX_PACK_FOLDERS: usize = 16;
/// Most bytes read from any of these files.
pub const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Most backups kept (the oldest is removed when a new one is made).
pub const MAX_BACKUPS: usize = 3;

/// `%ProgramData%\Detent`, where the helper keeps its files.
#[must_use]
pub fn data_dir() -> Option<PathBuf> {
    std::env::var_os("ProgramData").map(|p| PathBuf::from(p).join("Detent"))
}

/// Where a bundle with SHA-256 `sha256` (lowercase hex) goes in the intake
/// folder of `data_dir`.
#[must_use]
pub fn intake_bundle(data_dir: &Path, sha256: &detent_core::ids::Sha256Digest) -> PathBuf {
    data_dir
        .join(INTAKE_DIR)
        .join(format!("{}.zip", sha256.as_str()))
}

/// Reads at most [`MAX_FILE_BYTES`] of `path` as text.
///
/// # Errors
/// The file is missing, too big, or not UTF-8.
pub fn read_capped(path: &Path) -> Result<String, String> {
    use std::io::Read as _;
    let f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut text = String::new();
    f.take(MAX_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if text.len() as u64 > MAX_FILE_BYTES {
        return Err(format!("{} is too large", path.display()));
    }
    Ok(text)
}

// ------------------------------------------------------------ pack folders

fn has_control_or_bidi(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control() || detent_core::is_invisible(c) || matches!(c, '\u{2028}' | '\u{2029}')
    })
}

/// Whether `p` is a plain local folder path: `X:\...`, absolute, with no
/// `..` or `.`, not a UNC, device (`\\.\`) or verbatim (`\\?\`) path, and
/// free of control/bidi characters or alternate data streams. Network
/// folders are refused: their content can change between check and use,
/// and reading them as an administrator is not what anyone expects.
#[must_use]
pub fn local_folder_ok(p: &Path) -> bool {
    let s = p.to_string_lossy();
    let b = s.as_bytes();
    let drive = b.len() >= 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b[2] == b'\\' || b[2] == b'/');
    if !drive || s.len() > 260 || has_control_or_bidi(&s) {
        return false;
    }
    if s[2..].contains([':', '*', '?', '"', '<', '>', '|']) {
        return false;
    }
    // On Windows also check what the path parser sees.
    let parsed_ok = p.components().all(|c| match c {
        Component::Prefix(px) => matches!(px.kind(), Prefix::Disk(_)),
        Component::ParentDir | Component::CurDir => false,
        Component::RootDir | Component::Normal(_) => true,
    });
    parsed_ok && !s.split(['\\', '/']).any(|part| part == ".." || part == ".")
}

fn normalize_folder_key(p: &Path) -> String {
    let s = p.to_string_lossy();
    let parts = s
        .split(['\\', '/'])
        .filter(|seg| !seg.is_empty())
        .map(str::to_lowercase);
    parts.collect::<Vec<_>>().join("\\")
}

/// The folders of `folders` that are [`local_folder_ok`], without
/// duplicates (case-insensitive, trailing separators ignored), at most
/// [`MAX_PACK_FOLDERS`].
#[must_use]
pub fn clean_pack_folders<I: IntoIterator<Item = PathBuf>>(folders: I) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for p in folders {
        if out.len() == MAX_PACK_FOLDERS {
            break;
        }
        let trimmed = p.to_string_lossy().trim_end_matches(['\\', '/']).to_owned();
        // `C:\` alone stays `C:\`.
        let p = if trimmed.len() == 2 {
            PathBuf::from(format!("{trimmed}\\"))
        } else {
            PathBuf::from(trimmed)
        };
        if local_folder_ok(&p) && !out.iter().any(|o| same_folder(o, &p)) {
            out.push(p);
        }
    }
    out
}

/// Whether two folder paths name the same folder (Windows paths ignore case).
#[must_use]
pub fn same_folder(a: &Path, b: &Path) -> bool {
    normalize_folder_key(a) == normalize_folder_key(b)
}

#[derive(Debug, Serialize, Deserialize)]
struct PackFoldersFile {
    version: u32,
    folders: Vec<PathBuf>,
}

/// The list from `pack-folders.json`'s text: empty for anything unreadable
/// or from an unknown schema version.
#[must_use]
pub fn parse_pack_folders(text: &str) -> Vec<PathBuf> {
    serde_json::from_str::<PackFoldersFile>(text)
        .ok()
        .filter(|f| f.version == 1)
        .map(|f| clean_pack_folders(f.folders))
        .unwrap_or_default()
}

/// `pack-folders.json`'s text for `folders`.
#[must_use]
pub fn pack_folders_json(folders: &[PathBuf]) -> String {
    serde_json::to_string_pretty(&PackFoldersFile {
        version: 1,
        folders: folders.to_vec(),
    })
    .unwrap_or_default()
}

/// The trusted pack folders in `data_dir` (none if there is no file).
#[must_use]
pub fn read_pack_folders(data_dir: &Path) -> Vec<PathBuf> {
    read_capped(&data_dir.join(PACK_FOLDERS_FILE))
        .map(|t| parse_pack_folders(&t))
        .unwrap_or_default()
}

// ----------------------------------------------------------------- backups

/// A backup's id: its folder name, `YYYYMMDD-HHMMSS` (UTC).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct BackupId(String);

impl BackupId {
    /// Checks the form (digits and one `-`, so it is always a plain
    /// folder name).
    ///
    /// # Errors
    /// Anything but `YYYYMMDD-HHMMSS`.
    pub fn new(s: impl Into<String>) -> Result<Self, String> {
        let s = s.into();
        let b = s.as_bytes();
        let ok = b.len() == 15
            && b[8] == b'-'
            && b.iter()
                .enumerate()
                .all(|(i, c)| i == 8 || c.is_ascii_digit());
        if ok {
            Ok(Self(s))
        } else {
            Err(format!("not a backup id: {s:?}"))
        }
    }

    /// The id for a backup made at `at`.
    #[must_use]
    pub fn at(at: Timestamp) -> Self {
        let secs = at.0;
        let days = i64::try_from(secs / 86_400).unwrap_or(0);
        let rem = secs % 86_400;
        let (y, m, d) = civil_from_days(days);
        Self(format!(
            "{y:04}{m:02}{d:02}-{:02}{:02}{:02}",
            rem / 3600,
            rem % 3600 / 60,
            rem % 60
        ))
    }

    /// As text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for BackupId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for BackupId {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        Self::new(s)
    }
}

impl From<BackupId> for String {
    fn from(id: BackupId) -> String {
        id.0
    }
}

/// Days since 1970-01-01 → (year, month, day) (Howard Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// One driver package in a backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackedUpDriver {
    /// The device it was bound to.
    pub device: DeviceInstanceId,
    /// The device's name then.
    pub device_name: UntrustedText,
    /// The driver as Windows reported it.
    pub driver: InstalledDriver,
    /// An extension INF (adds to the device's driver).
    pub extension: bool,
    /// The package's folder in the backup (`oem12`): a plain name.
    pub folder: String,
    /// The INF's file name inside that folder (its original name).
    pub inf_file: String,
    /// Bytes copied.
    pub bytes: u64,
}

/// A backup's `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub version: u32,
    pub id: BackupId,
    pub at: Timestamp,
    pub drivers: Vec<BackedUpDriver>,
    /// Packages that could not be copied (named, with why).
    #[serde(default)]
    pub skipped: Vec<String>,
}

impl BackupManifest {
    /// The summary.
    #[must_use]
    pub fn info(&self) -> BackupInfo {
        BackupInfo {
            id: self.id.clone(),
            at: self.at,
            drivers: self.drivers.len(),
            bytes: self
                .drivers
                .iter()
                .fold(0u64, |acc, d| acc.saturating_add(d.bytes)),
        }
    }
}

/// A backup, as lists show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupInfo {
    pub id: BackupId,
    pub at: Timestamp,
    /// Driver packages in it.
    pub drivers: usize,
    /// Their size.
    pub bytes: u64,
}

/// Whether `s` is a plain file or folder name safe on Windows (no separators,
/// no `..`, no control/bidi/invalid chars, no trailing dots/spaces, no
/// reserved device names).
#[must_use]
pub fn plain_name(s: &str) -> bool {
    const RESERVED: [&str; 22] = [
        "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
        "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
    ];
    if s.is_empty()
        || s.len() > 200
        || s == "."
        || s == ".."
        || s.starts_with(' ')
        || s.ends_with(['.', ' '])
        || has_control_or_bidi(s)
        || s.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|'])
    {
        return false;
    }
    let stem = s.split('.').next().unwrap_or(s).to_ascii_lowercase();
    !RESERVED.contains(&stem.as_str())
}

/// Reads one backup's manifest from `data_dir`.
///
/// # Errors
/// Missing, unreadable, unknown schema version, or naming files outside its folder.
pub fn read_backup(data_dir: &Path, id: &BackupId) -> Result<BackupManifest, String> {
    let path = data_dir
        .join(BACKUPS_DIR)
        .join(id.as_str())
        .join(BACKUP_MANIFEST);
    let m: BackupManifest = serde_json::from_str(&read_capped(&path)?)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if m.version != 1 {
        return Err(format!(
            "{} uses unsupported backup schema version {}",
            path.display(),
            m.version
        ));
    }
    if &m.id != id {
        return Err(format!("{} names another backup", path.display()));
    }
    if let Some(d) = m
        .drivers
        .iter()
        .find(|d| !plain_name(&d.folder) || !plain_name(&d.inf_file))
    {
        return Err(format!(
            "{} names a file outside the backup ({:?})",
            path.display(),
            d.folder
        ));
    }
    Ok(m)
}

/// The backups in `data_dir`, newest first (unreadable ones are left out).
#[must_use]
pub fn list_backups(data_dir: &Path) -> Vec<BackupInfo> {
    let Ok(rd) = std::fs::read_dir(data_dir.join(BACKUPS_DIR)) else {
        return Vec::new();
    };
    let mut out: Vec<BackupInfo> = rd
        .filter_map(Result::ok)
        .filter_map(|e| BackupId::new(e.file_name().to_string_lossy()).ok())
        .filter_map(|id| read_backup(data_dir, &id).ok())
        .map(|m| m.info())
        .collect();
    out.sort_by(|a, b| b.id.cmp(&a.id));
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn only_local_absolute_folders() {
        for ok in [r"C:\SDIO", r"D:\drivers\SDIO_1.15", "E:/packs"] {
            assert!(local_folder_ok(Path::new(ok)), "{ok}");
        }
        for bad in [
            r"\\server\share\SDIO",
            r"\\?\C:\SDIO",
            r"\\.\C:\SDIO",
            r"C:\SDIO\..\Windows",
            r"C:\SDIO\.",
            r"C:\SDIO:stream",
            "C:\\SDIO\nfake",
            "C:\\SDIO\u{202e}evil",
            r"SDIO",
            r"C:SDIO",
            "",
            "/home/x",
        ] {
            assert!(!local_folder_ok(Path::new(bad)), "{bad}");
        }
        assert!(same_folder(
            Path::new(r"C:\SDIO\\packs"),
            Path::new("c:/sdio/packs/")
        ));
    }

    #[test]
    fn pack_folder_list_round_trip_and_cleaning() {
        let mut many: Vec<PathBuf> = vec![
            PathBuf::from(r"C:\SDIO\"),
            PathBuf::from(r"c:\sdio"),
            PathBuf::from(r"\\nas\SDIO"),
            PathBuf::from(r"D:\x\..\y"),
        ];
        many.extend((0..30).map(|i| PathBuf::from(format!(r"E:\p{i}"))));
        let clean = clean_pack_folders(many);
        assert_eq!(clean[0], PathBuf::from(r"C:\SDIO"));
        assert_eq!(clean[1], PathBuf::from(r"E:\p0"));
        assert_eq!(clean.len(), MAX_PACK_FOLDERS);
        let text = pack_folders_json(&clean);
        assert_eq!(parse_pack_folders(&text), clean);
        assert!(parse_pack_folders("not json").is_empty());
        assert!(parse_pack_folders(r#"{"version":1,"folders":["\\\\nas\\x"]}"#).is_empty());
        assert_eq!(
            clean_pack_folders([PathBuf::from(r"D:\")]),
            [PathBuf::from(r"D:\")]
        );
    }

    #[test]
    fn backup_ids_are_plain_and_dated() {
        assert_eq!(BackupId::at(Timestamp(0)).as_str(), "19700101-000000");
        assert_eq!(
            BackupId::at(Timestamp(1_798_000_000)).as_str(),
            "20261223-042640"
        );
        assert!(BackupId::new("20261221-045012").is_ok());
        for bad in [
            "..",
            "2026122-045012",
            "20261221/045012",
            "20261221-04501a",
            "",
        ] {
            assert!(BackupId::new(bad).is_err(), "{bad}");
        }
        assert!(serde_json::from_str::<BackupId>(r#""..\\..""#).is_err());
        assert!(plain_name("oem12"));
        for bad in [
            "..", ".", "a\\b", "a/b", "C:x", "con", "NUL.inf", "oem1.", "oem1 ", "a\nb", "",
        ] {
            assert!(!plain_name(bad), "{bad}");
        }
    }

    #[test]
    fn backups_are_listed_newest_first_and_checked() {
        let dir = std::env::temp_dir().join(format!("detent-ipc-backups-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let write = |id: &str, folder: &str| {
            let m = BackupManifest {
                version: 1,
                id: BackupId::new(id).unwrap(),
                at: Timestamp(1),
                drivers: vec![BackedUpDriver {
                    device: DeviceInstanceId::new(r"PCI\VEN_1&DEV_2\3").unwrap(),
                    device_name: UntrustedText::new("GPU"),
                    driver: InstalledDriver {
                        inf_name: "oem1.inf".into(),
                        provider: "Acme".into(),
                        version: None,
                        date: None,
                        signer: detent_core::device::SignerClass::Whql,
                        match_rank: None,
                    },
                    extension: false,
                    folder: folder.into(),
                    inf_file: "acme.inf".into(),
                    bytes: 10,
                }],
                skipped: Vec::new(),
            };
            let d = dir.join(BACKUPS_DIR).join(id);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join(BACKUP_MANIFEST), serde_json::to_string(&m).unwrap()).unwrap();
        };
        write("20261220-000000", "oem1");
        write("20261221-000000", "oem1");
        write("20261222-000000", r"..\..\Windows");
        std::fs::create_dir_all(dir.join(BACKUPS_DIR).join("junk")).unwrap();
        let list = list_backups(&dir);
        let ids: Vec<_> = list.iter().map(|b| b.id.as_str()).collect();
        assert_eq!(ids, ["20261221-000000", "20261220-000000"]);
        assert_eq!(list[0].bytes, 10);
        assert!(
            read_backup(&dir, &BackupId::new("20261222-000000").unwrap())
                .unwrap_err()
                .contains("outside")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
