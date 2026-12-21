//! `%ProgramData%\Detent` and its staging folder, with locked ACLs
//! (THREAT_MODEL T2).
//!
//! | Path | Owner | DACL (protected, not inherited) |
//! |---|---|---|
//! | `%ProgramData%\Detent` (journal, log) | Administrators | SYSTEM, Administrators: full; Users: read |
//! | `…\Detent\staging` | Administrators | SYSTEM, Administrators: full; nobody else |
//!
//! `%ProgramData%` lets every user create folders, so a user could create
//! `Detent` first and keep control of it as its owner. If either folder
//! exists as a link/junction or is owned by anyone but SYSTEM,
//! Administrators or TrustedInstaller, it is renamed aside
//! (`Detent.untrusted-<time>`) and created afresh. The path comes from
//! `SHGetKnownFolderPath`, never from environment variables (which the
//! unelevated caller controls).

use std::{
    io,
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
};

use windows::{
    Win32::{
        Foundation::{HLOCAL, LocalFree},
        Security::{
            ACL,
            Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT, SetNamedSecurityInfoW},
            DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
            OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
            PSID,
        },
        Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT,
        System::Com::CoTaskMemFree,
        UI::Shell::{FOLDERID_ProgramData, KF_FLAG_DEFAULT, SHGetKnownFolderPath},
    },
    core::{BOOL, HSTRING},
};

use super::security::{SecurityDescriptor, sid_to_string};

/// The Detent data folder and its staging folder.
#[derive(Debug, Clone)]
pub struct DataDirs {
    /// `%ProgramData%\Detent`.
    pub root: PathBuf,
    /// `%ProgramData%\Detent\staging`.
    pub staging: PathBuf,
}

const ROOT_SDDL: &str = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
const STAGING_SDDL: &str = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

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

fn owner_of(path: &Path) -> io::Result<String> {
    let mut owner = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `owner` points into `sd`, which we free after copying the SID string.
    unsafe {
        let r = GetNamedSecurityInfoW(
            &HSTRING::from(path.as_os_str()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&raw mut owner),
            None,
            None,
            None,
            &raw mut sd,
        );
        if r.0 != 0 {
            return Err(io::Error::from_raw_os_error(r.0.cast_signed()));
        }
        let s = sid_to_string(owner).map_err(io::Error::other);
        LocalFree(Some(HLOCAL(sd.0)));
        s
    }
}

fn apply(path: &Path, sddl: &str) -> io::Result<()> {
    let sd = SecurityDescriptor::from_sddl(sddl).map_err(io::Error::other)?;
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
        let r = SetNamedSecurityInfoW(
            &HSTRING::from(path.as_os_str()),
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

/// Makes sure `dir` is a real folder with a trusted owner (renaming a
/// suspicious one aside), then applies `sddl`.
fn secure_dir(dir: &Path, sddl: &str) -> io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        let link = meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0;
        let trusted = !link
            && meta.is_dir()
            && owner_of(dir).is_ok_and(|o| TRUSTED_OWNERS.contains(&o.as_str()));
        if !trusted {
            let aside = dir.with_file_name(format!(
                "{}.untrusted-{}",
                dir.file_name()
                    .map_or_else(Default::default, |n| n.to_string_lossy()),
                detent_core::journal::Timestamp::now().0
            ));
            std::fs::rename(dir, &aside)?;
            crate::log::line(format!(
                "moved an untrusted {} aside to {}",
                dir.display(),
                aside.display()
            ));
        }
    }
    match std::fs::create_dir(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    apply(dir, sddl)
}

/// Creates (or checks and re-locks) `%ProgramData%\Detent` and its staging folder.
pub fn prepare() -> io::Result<DataDirs> {
    let root = program_data()?.join("Detent");
    secure_dir(&root, ROOT_SDDL)?;
    let staging = root.join("staging");
    secure_dir(&staging, STAGING_SDDL)?;
    Ok(DataDirs { root, staging })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sddl_parses() {
        assert!(SecurityDescriptor::from_sddl(ROOT_SDDL).is_ok());
        assert!(SecurityDescriptor::from_sddl(STAGING_SDDL).is_ok());
        assert!(!STAGING_SDDL.contains(";BU)"));
    }
}
