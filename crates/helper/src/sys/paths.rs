//! `%ProgramData%\Detent` and its staging folder, with locked ACLs
//! (THREAT_MODEL T2).
//!
//! | Path | Owner | DACL (protected, not inherited) |
//! |---|---|---|
//! | `%ProgramData%\Detent` (journal, log, why an update failed) | Administrators | SYSTEM, Administrators: full; Users: read |
//! | `…\Detent\staging` | Administrators | SYSTEM, Administrators: full; nobody else |
//! | `…\Detent\update` (an app update's package and the helper that applies it) | Administrators | SYSTEM, Administrators: full; nobody else |
//! | `…\Detent\depot.json` (the driver server's token) | Administrators | SYSTEM, Administrators: full; nobody else ([`write_private`]) |
//! | `…\Detent\intake` (bundles Detent prepared, unelevated) | Administrators | SYSTEM, Administrators: full; Users: add files only (not list, read or delete others'); each file's creator: full on that file |
//!
//! `%ProgramData%` lets every user create folders, so a user could create
//! `Detent` first and keep control of it as its owner. If one of these folders
//! exists as a link/junction or is owned by anyone but SYSTEM,
//! Administrators or TrustedInstaller, it is renamed aside
//! (`Detent.untrusted-<time>`) and created afresh. The path comes from
//! `SHGetKnownFolderPath`, never from environment variables (which the
//! unelevated caller controls).

use std::{
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::{Path, PathBuf},
};

use windows::{
    Win32::{
        Foundation::{ERROR_ALREADY_EXISTS, HANDLE, HLOCAL, LocalFree},
        Security::{
            ACL,
            Authorization::{GetSecurityInfo, SE_FILE_OBJECT, SetSecurityInfo},
            DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
            OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
            PSID, SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW,
            FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
            FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle, OPEN_EXISTING,
        },
        System::Com::CoTaskMemFree,
        UI::Shell::{FOLDERID_ProgramData, KF_FLAG_DEFAULT, SHGetKnownFolderPath},
    },
    core::{BOOL, HSTRING},
};

use super::security::{SecurityDescriptor, sid_to_string};

const READ_CONTROL: u32 = 0x0002_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;

/// The Detent data folder and its staging folders.
#[derive(Debug, Clone)]
pub struct DataDirs {
    /// `%ProgramData%\Detent`.
    pub root: PathBuf,
    /// `%ProgramData%\Detent\staging`.
    pub staging: PathBuf,
    /// `%ProgramData%\Detent\update`.
    pub update: PathBuf,
}

const ROOT_SDDL: &str = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
const STAGING_SDDL: &str = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
/// The intake folder: users may add files (`FILE_ADD_FILE`), read the
/// folder's attributes and wait on it (`0x100082`), on the folder only;
/// CREATOR OWNER, inherited by files only, gives each file's creator full
/// control of that file. Nobody but SYSTEM and administrators may list the
/// folder, make subfolders or delete others' files.
const INTAKE_SDDL: &str =
    "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x100082;;;BU)(A;OIIO;FA;;;CO)";
/// A file only SYSTEM and administrators can open.
const PRIVATE_FILE_SDDL: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";

/// Owners we accept for existing folders.
const TRUSTED_OWNERS: [&str; 3] = [
    "S-1-5-18",                                                       // SYSTEM
    "S-1-5-32-544",                                                   // Administrators
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", // TrustedInstaller
];

/// `%ProgramData%` from the known-folder database.
pub fn program_data() -> io::Result<PathBuf> {
    // SAFETY: the returned string is CoTaskMem-allocated; we copy and free it.
    unsafe {
        let p = SHGetKnownFolderPath(&FOLDERID_ProgramData, KF_FLAG_DEFAULT, None)
            .map_err(io::Error::other)?;
        let s = p.to_string().map_err(io::Error::other);
        CoTaskMemFree(Some(p.0.cast_const().cast()));
        Ok(PathBuf::from(s?))
    }
}

fn owner_of_handle(handle: HANDLE) -> io::Result<String> {
    let mut owner = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `handle` has READ_CONTROL; `owner` points into `sd`, which we
    // free after copying the SID string.
    unsafe {
        let r = GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&raw mut owner),
            None,
            None,
            None,
            Some(&raw mut sd),
        );
        if r.0 != 0 {
            return Err(io::Error::from_raw_os_error(r.0.cast_signed()));
        }
        let s = if owner.is_invalid() {
            Err(io::Error::other("object has no owner SID"))
        } else {
            sid_to_string(owner).map_err(io::Error::other)
        };
        LocalFree(Some(HLOCAL(sd.0)));
        s
    }
}

fn apply_to_handle(handle: HANDLE, sd: &SecurityDescriptor) -> io::Result<()> {
    let mut owner = PSID::default();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let (mut defaulted, mut present) = (BOOL(0), BOOL(0));
    // SAFETY: `owner` and `dacl` point into `sd`, which outlives the calls.
    unsafe {
        GetSecurityDescriptorOwner(sd.as_ptr(), &raw mut owner, &raw mut defaulted)
            .map_err(io::Error::other)?;
        GetSecurityDescriptorDacl(
            sd.as_ptr(),
            &raw mut present,
            &raw mut dacl,
            &raw mut defaulted,
        )
        .map_err(io::Error::other)?;
        let r = SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            Some(owner),
            None,
            Some(dacl.cast_const()),
            None,
        );
        if r.0 != 0 {
            return Err(io::Error::from_raw_os_error(r.0.cast_signed()));
        }
    }
    Ok(())
}

/// Opens `dir` without traversing a leaf reparse point, returning `(handle, is_trusted_dir)`.
fn inspect_existing(dir: &Path) -> io::Result<Option<OwnedHandle>> {
    let name = HSTRING::from(dir.as_os_str());
    // SAFETY: `name` is NUL-terminated; FILE_FLAG_OPEN_REPARSE_POINT prevents
    // following a junction or symlink on `dir` itself.
    let Ok(h) = (unsafe {
        CreateFileW(
            &name,
            READ_CONTROL | WRITE_DAC | WRITE_OWNER,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }) else {
        return Ok(None);
    };
    // SAFETY: CreateFileW succeeded and handed us ownership of `h`.
    let owned = unsafe { OwnedHandle::from_raw_handle(h.0) };
    let raw = HANDLE(owned.as_raw_handle());
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `raw` is a live handle; `info` is writable.
    if unsafe { GetFileInformationByHandle(raw, &raw mut info) }.is_err() {
        return Ok(None);
    }
    let is_dir = info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0;
    let is_reparse = info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0;
    if !is_dir || is_reparse {
        return Ok(None);
    }
    if owner_of_handle(raw).is_ok_and(|o| TRUSTED_OWNERS.contains(&o.as_str())) {
        Ok(Some(owned))
    } else {
        Ok(None)
    }
}

fn move_aside(dir: &Path, attempt: u32) -> io::Result<()> {
    let base_name = dir
        .file_name()
        .map_or_else(Default::default, |n| n.to_string_lossy());
    let ts = detent_core::journal::Timestamp::now().0;
    let pid = std::process::id();
    let aside = dir.with_file_name(format!("{base_name}.untrusted-{ts}-{pid}-{attempt}"));
    std::fs::rename(dir, &aside)?;
    crate::log::line(format!(
        "moved an untrusted {} aside to {}",
        dir.display(),
        aside.display()
    ));
    Ok(())
}

/// Atomically creates `dir` with `sddl`, or validates an existing directory via
/// its open handle (non-reparse, trusted owner) and re-applies `sddl` on that
/// handle. Untrusted objects are renamed aside and creation is retried.
fn secure_dir(dir: &Path, sddl: &str) -> io::Result<()> {
    let sd = SecurityDescriptor::from_sddl(sddl).map_err(io::Error::other)?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: sd.as_ptr().0,
        bInheritHandle: false.into(),
    };
    let name = HSTRING::from(dir.as_os_str());
    for attempt in 0..3u32 {
        // SAFETY: `name` is NUL-terminated and `sa` + `sd` outlive the call.
        match unsafe { CreateDirectoryW(&name, Some(&raw const sa)) } {
            Ok(()) => return Ok(()),
            Err(e) if e.code() == ERROR_ALREADY_EXISTS.to_hresult() => {}
            Err(e) => return Err(io::Error::other(e)),
        }
        if let Some(handle) = inspect_existing(dir)? {
            return apply_to_handle(HANDLE(handle.as_raw_handle()), &sd);
        }
        move_aside(dir, attempt)?;
    }
    Err(io::Error::other(format!(
        "could not securely create {}",
        dir.display()
    )))
}

/// Writes `bytes` to `path` (in a folder only administrators can write)
/// so that only SYSTEM and administrators can open it: a new temporary
/// file is created next to it with that security descriptor (protected, so
/// nothing is inherited from the folder), written, flushed and renamed into
/// place. A rename on the same volume keeps the descriptor.
///
/// # Errors
/// Creating, writing or renaming failed; the old file stays.
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let stem = path
        .file_name()
        .map_or_else(Default::default, |n| n.to_string_lossy());
    let tmp = path.with_file_name(format!("{stem}.{}.{seq}.tmp", std::process::id()));
    let sd = SecurityDescriptor::from_sddl(PRIVATE_FILE_SDDL).map_err(io::Error::other)?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: sd.as_ptr().0,
        bInheritHandle: false.into(),
    };
    let name = HSTRING::from(tmp.as_os_str());
    // SAFETY: `name` is NUL-terminated and `sa` + `sd` outlive the call;
    // CREATE_NEW never opens an existing file or link.
    let h = unsafe {
        CreateFileW(
            &name,
            GENERIC_WRITE,
            Default::default(),
            Some(&raw const sa),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .map_err(io::Error::other)?;
    // SAFETY: CreateFileW succeeded and handed us ownership of `h`.
    let mut file = std::fs::File::from(unsafe { OwnedHandle::from_raw_handle(h.0) });
    let written = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| {
            drop(file);
            std::fs::rename(&tmp, path)
        });
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// Creates (or checks and re-locks) `%ProgramData%\Detent`, its staging
/// folders and its intake folder.
pub fn prepare() -> io::Result<DataDirs> {
    let root = program_data()?.join("Detent");
    secure_dir(&root, ROOT_SDDL)?;
    let staging = root.join("staging");
    secure_dir(&staging, STAGING_SDDL)?;
    let update = root.join("update");
    secure_dir(&update, STAGING_SDDL)?;
    secure_dir(&root.join(detent_ipc::files::INTAKE_DIR), INTAKE_SDDL)?;
    let backups = root.join(detent_ipc::files::BACKUPS_DIR);
    if std::fs::symlink_metadata(&backups).is_ok() {
        secure_dir(&backups, ROOT_SDDL)?;
    }
    Ok(DataDirs {
        root,
        staging,
        update,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sddl_parses() {
        assert!(SecurityDescriptor::from_sddl(ROOT_SDDL).is_ok());
        assert!(SecurityDescriptor::from_sddl(STAGING_SDDL).is_ok());
        assert!(SecurityDescriptor::from_sddl(PRIVATE_FILE_SDDL).is_ok());
        assert!(!PRIVATE_FILE_SDDL.contains(";BU)"));
        assert!(!STAGING_SDDL.contains(";BU)"));
        assert!(SecurityDescriptor::from_sddl(INTAKE_SDDL).is_ok());
        // Users: add files to the folder itself, nothing inherited.
        assert!(INTAKE_SDDL.contains("(A;;0x100082;;;BU)"));
    }
}
