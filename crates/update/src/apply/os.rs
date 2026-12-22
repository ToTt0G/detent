//! The Windows calls the elevated update needs, each wrapped small.

use std::{
    ffi::OsStr,
    io,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
};

use windows::{
    Win32::{
        Foundation::{
            CloseHandle, CompareObjectHandles, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS,
            ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION, GetLastError, HANDLE,
            HANDLE_FLAG_INHERIT, HANDLE_FLAGS, HLOCAL, LocalFree, SetHandleInformation,
            WAIT_OBJECT_0,
        },
        Security::{
            ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
            Authorization::{
                ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
                GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
            },
            CreateWellKnownSid, DACL_SECURITY_INFORMATION, GetAce, GetTokenInformation,
            OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_MAX_SID_SIZE,
            SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_ELEVATION, TOKEN_OWNER, TOKEN_QUERY,
            TokenElevation, TokenOwner, WinBuiltinAdministratorsSid,
        },
        Storage::FileSystem::{
            CreateFileW, DELETE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
            FILE_SHARE_WRITE, GetFileVersionInfoSizeW, GetFileVersionInfoW, MOVE_FILE_FLAGS,
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_EXISTING,
            VerQueryValueW,
        },
        System::{
            Com::CoTaskMemFree,
            Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
                TH32CS_SNAPPROCESS,
            },
            LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories},
            Registry::{
                HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_SZ, RegCloseKey,
                RegOpenKeyExW, RegSetValueExW,
            },
            Threading::{
                CreateMutexW, GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32,
                PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
                QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
            },
        },
        UI::Shell::{KNOWN_FOLDER_FLAG, SHGetKnownFolderPath},
    },
    core::{GUID, HSTRING, PCWSTR, PWSTR},
};

use crate::{UpdateError, authenticode::cb};

/// Accounts whose control over an installed file is as good as Windows'
/// own: SYSTEM, Administrators, TrustedInstaller.
const TRUSTED: [&str; 3] = [
    "S-1-5-18",
    "S-1-5-32-544",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
];
/// Users, Authenticated Users, Everyone: any of them covers a standard user.
const EVERYBODY: [&str; 3] = ["S-1-5-32-545", "S-1-5-11", "S-1-1-0"];

#[allow(clippy::needless_pass_by_value, reason = "used as map_err(win)")]
pub(super) fn win(e: windows::core::Error) -> UpdateError {
    UpdateError::Apply(e.to_string())
}

fn wstr(p: &Path) -> HSTRING {
    HSTRING::from(p.as_os_str())
}

/// Copies a string Windows allocated with `LocalAlloc`, and frees it.
///
/// # Safety
/// `s` is NUL-terminated and came from `LocalAlloc`.
unsafe fn take_local(s: PWSTR) -> Result<String, UpdateError> {
    // SAFETY: the caller's promise.
    unsafe {
        let text = s.to_string().map_err(|e| UpdateError::Apply(e.to_string()));
        let _ = LocalFree(Some(HLOCAL(s.0.cast())));
        text
    }
}

/// A folder from the shell, not from the environment, which the unelevated
/// caller controls.
pub(super) fn known_folder(id: &GUID) -> Result<PathBuf, UpdateError> {
    // SAFETY: `id` outlives the call; on success the returned string is
    // NUL-terminated and must be freed with CoTaskMemFree, which we do after
    // copying it.
    unsafe {
        let p = SHGetKnownFolderPath(id, KNOWN_FOLDER_FLAG(0), None).map_err(win)?;
        let s = p.to_string().map_err(|e| UpdateError::Apply(e.to_string()));
        CoTaskMemFree(Some(p.0 as *const _));
        Ok(PathBuf::from(s?))
    }
}

// ---- this process ------------------------------------------------------

/// What an elevated update needs of its own process: DLLs from System32
/// only, administrator rights, and everything it creates owned by the
/// Administrators group. As the owner of an installed file, the person's own
/// account could change it without elevation.
pub(super) fn prepare_process() -> Result<(), UpdateError> {
    // SAFETY: plain Win32 call with a constant flag.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) }.map_err(win)?;
    let mut token = HANDLE::default();
    // SAFETY: the pseudo-handle is always valid; `token` is owned below.
    let token = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_ADJUST_DEFAULT,
            &raw mut token,
        )
        .map_err(win)?;
        OwnedHandle::from_raw_handle(token.0)
    };
    let token = HANDLE(token.as_raw_handle());
    let mut elevation = TOKEN_ELEVATION::default();
    let mut len = 0u32;
    // SAFETY: `elevation` is writable and its size is given.
    unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some((&raw mut elevation).cast()),
            cb::<TOKEN_ELEVATION>(),
            &raw mut len,
        )
    }
    .map_err(win)?;
    if elevation.TokenIsElevated == 0 {
        return Err(UpdateError::Apply(
            "update apply must run elevated as administrator".into(),
        ));
    }
    let mut sid = [0u64; (SECURITY_MAX_SID_SIZE as usize).div_ceil(8)];
    let mut len = SECURITY_MAX_SID_SIZE;
    let owner = TOKEN_OWNER {
        Owner: PSID(sid.as_mut_ptr().cast()),
    };
    // SAFETY: `sid` is SECURITY_MAX_SID_SIZE bytes, aligned, and outlives
    // both calls; `owner` points to it.
    unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            None,
            Some(owner.Owner),
            &raw mut len,
        )
        .map_err(win)?;
        SetTokenInformation(
            token,
            TokenOwner,
            (&raw const owner).cast(),
            cb::<TOKEN_OWNER>(),
        )
        .map_err(win)
    }
}

// ---- one batch at a time -----------------------------------------------

/// Detent's PC-wide batch lock: a named object that exists while anyone
/// holds a handle to it (`detent_helper::sys::NamedBatchLock` is the same).
#[derive(Debug)]
pub(super) struct BatchLock(OwnedHandle);

impl BatchLock {
    /// A handle to the object, and whether it existed already.
    fn open(name: &str) -> Result<(OwnedHandle, bool), UpdateError> {
        let name = HSTRING::from(name);
        // SAFETY: `name` is NUL-terminated and outlives the call; the handle
        // is ours; GetLastError is read before anything can change it.
        unsafe {
            let h = CreateMutexW(None, false, &name).map_err(win)?;
            let existed = GetLastError() == ERROR_ALREADY_EXISTS;
            Ok((OwnedHandle::from_raw_handle(h.0), existed))
        }
    }

    /// Takes the lock, unless a driver install (or an update) has it.
    pub(super) fn take(name: &str) -> Result<Self, UpdateError> {
        match Self::open(name) {
            Ok((h, false)) => Ok(Self(h)),
            _ => Err(UpdateError::Busy),
        }
    }

    /// Lets the next process this one starts inherit the lock, so there is
    /// no moment without it in between. Returns the handle's value for it.
    pub(super) fn share(&self) -> Result<usize, UpdateError> {
        self.inheritable(true)?;
        Ok(self.0.as_raw_handle() as usize)
    }

    fn inheritable(&self, yes: bool) -> Result<(), UpdateError> {
        let flags = if yes {
            HANDLE_FLAG_INHERIT
        } else {
            HANDLE_FLAGS(0)
        };
        // SAFETY: a live handle we own.
        unsafe {
            SetHandleInformation(HANDLE(self.0.as_raw_handle()), HANDLE_FLAG_INHERIT.0, flags)
        }
        .map_err(win)
    }

    /// The lock this process inherited as handle `value`. Anything else
    /// that value might be is refused.
    pub(super) fn inherited(name: &str, value: usize) -> Result<Self, UpdateError> {
        let (real, existed) = Self::open(name)?;
        let raw = HANDLE(value as *mut core::ffi::c_void);
        // SAFETY: CompareObjectHandles accepts any value and says no to an
        // invalid one.
        let same = unsafe { CompareObjectHandles(HANDLE(real.as_raw_handle()), raw) }.as_bool();
        if !existed || !same || raw.0 == real.as_raw_handle() {
            return Err(UpdateError::Busy);
        }
        // SAFETY: just shown to be a live handle, and nothing else in this
        // process knows it.
        let lock = Self(unsafe { OwnedHandle::from_raw_handle(raw.0) });
        lock.inheritable(false)?;
        Ok(lock)
    }
}

// ---- processes ---------------------------------------------------------

/// Waits until process `pid` has exited; `false` if it hasn't in `ms`.
pub(super) fn wait_for_exit(pid: u32, ms: u32) -> bool {
    // SAFETY: SYNCHRONIZE only; the handle is closed below. If the process
    // is already gone, OpenProcess fails.
    unsafe {
        let Ok(h) = OpenProcess(PROCESS_SYNCHRONIZE, false, pid) else {
            return true;
        };
        let r = WaitForSingleObject(h, ms);
        let _ = CloseHandle(h);
        r == WAIT_OBJECT_0
    }
}

fn process_ids() -> Result<Vec<u32>, UpdateError> {
    let mut out = Vec::new();
    // SAFETY: the snapshot handle is closed at the end of the block; `entry`
    // is writable and has its size set.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).map_err(win)?;
        let snapshot = OwnedHandle::from_raw_handle(snapshot.0);
        let h = HANDLE(snapshot.as_raw_handle());
        let mut entry = PROCESSENTRY32W {
            dwSize: cb::<PROCESSENTRY32W>(),
            ..Default::default()
        };
        let mut more = Process32FirstW(h, &raw mut entry);
        while more.is_ok() {
            out.push(entry.th32ProcessID);
            more = Process32NextW(h, &raw mut entry);
        }
    }
    Ok(out)
}

/// Ends every process whose program is below `root` (never this one, which
/// must not be there). Returns the programs it ended.
pub(super) fn stop_programs_below(root: &Path) -> Result<Vec<PathBuf>, UpdateError> {
    let mut stopped = Vec::new();
    for pid in process_ids()? {
        if pid == std::process::id() {
            continue;
        }
        // SAFETY: OpenProcess fails for a process that is gone or that we
        // may not touch; the handle is closed by `h`; the buffer's length is
        // given and updated.
        unsafe {
            let access =
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE;
            let Ok(h) = OpenProcess(access, false, pid) else {
                continue;
            };
            let h = OwnedHandle::from_raw_handle(h.0);
            let h = HANDLE(h.as_raw_handle());
            let mut buf = vec![0u16; 32 * 1024];
            let mut len = u32::try_from(buf.len()).unwrap_or(0);
            let name = PWSTR(buf.as_mut_ptr());
            if QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, name, &raw mut len).is_err() {
                continue;
            }
            let path = PathBuf::from(String::from_utf16_lossy(&buf[..len as usize]));
            if !super::is_under_dir(&path, root) {
                continue;
            }
            if TerminateProcess(h, 1).is_ok() {
                WaitForSingleObject(h, 10_000);
            }
            stopped.push(path);
        }
    }
    Ok(stopped)
}

// ---- files -------------------------------------------------------------

/// Moves `from` over `to` in one step (NTFS), on disk when it returns.
pub(super) fn move_over(from: &Path, to: &Path) -> io::Result<()> {
    move_file(from, to, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)
}

/// Moves `from` to the unused path `to`.
pub(super) fn move_new(from: &Path, to: &Path) -> io::Result<()> {
    move_file(from, to, MOVEFILE_WRITE_THROUGH)
}

fn move_file(from: &Path, to: &Path, flags: MOVE_FILE_FLAGS) -> io::Result<()> {
    // SAFETY: both strings are NUL-terminated and outlive the call.
    unsafe { MoveFileExW(&wstr(from), &wstr(to), flags) }.map_err(io::Error::from)
}

/// Did it fail because someone has the file open (or runs it)?
pub(super) fn is_in_use(e: &io::Error) -> bool {
    [
        ERROR_ACCESS_DENIED,
        ERROR_SHARING_VIOLATION,
        ERROR_LOCK_VIOLATION,
    ]
    .iter()
    .any(|c| {
        e.raw_os_error()
            .is_some_and(|raw| raw == c.to_hresult().0 || raw.cast_unsigned() == c.0)
    })
}

/// Would replacing the file at `path` work now? Asks for the right to delete
/// it, which fails while someone has it open without allowing that.
pub(super) fn check_replaceable(path: &Path) -> io::Result<()> {
    // SAFETY: the name is NUL-terminated and outlives the call; the handle
    // is closed at once.
    unsafe {
        let h = CreateFileW(
            &wstr(path),
            DELETE.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        .map_err(io::Error::from)?;
        let _ = CloseHandle(h);
    }
    Ok(())
}

/// The `ProductVersion` text in a program's version resource, which
/// `detent-winres` fills with the exact version.
pub(super) fn product_version(exe: &Path) -> Option<String> {
    let name = wstr(exe);
    // SAFETY: `name` outlives the calls; `data` has the size Windows asked
    // for; `text`/`len` point into `data`, and VerQueryValueW gives the
    // length in characters.
    unsafe {
        let size = GetFileVersionInfoSizeW(&name, None);
        if size == 0 {
            return None;
        }
        // Aligned for the structures inside.
        let mut data = vec![0u32; (size as usize).div_ceil(4)];
        GetFileVersionInfoW(&name, None, size, data.as_mut_ptr().cast()).ok()?;
        let mut text: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut len = 0u32;
        let block = HSTRING::from(r"\StringFileInfo\040904B0\ProductVersion");
        VerQueryValueW(data.as_ptr().cast(), &block, &raw mut text, &raw mut len)
            .ok()
            .ok()?;
        if text.is_null() {
            return None;
        }
        let text = std::slice::from_raw_parts(text.cast::<u16>(), len as usize);
        let text = String::from_utf16_lossy(text);
        Some(text.trim_end_matches('\0').to_owned())
    }
}

// ---- permissions -------------------------------------------------------

/// The owner and permissions of a file or folder.
pub(super) struct Security {
    owner: String,
    /// The access list as text (SDDL), inherited marks included.
    access: String,
    /// `(who, rights)` granted on the object itself.
    allowed: Vec<(String, u32)>,
}

impl Security {
    pub(super) fn of(path: &Path) -> Result<Self, UpdateError> {
        let what = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let mut owner = PSID::default();
        let mut acl: *mut ACL = std::ptr::null_mut();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: the name outlives the call; `owner` and `acl` point into
        // `sd`, which is freed below.
        let r = unsafe {
            GetNamedSecurityInfoW(
                &wstr(path),
                SE_FILE_OBJECT,
                what,
                Some(&raw mut owner),
                None,
                Some(&raw mut acl),
                None,
                &raw mut sd,
            )
        };
        r.ok().map_err(win)?;
        // SAFETY: `owner`, `acl` and `sd` are what the call above returned.
        let read = unsafe { Self::read(owner, acl, sd) };
        // SAFETY: allocated by GetNamedSecurityInfoW, not used any more.
        let _ = unsafe { LocalFree(Some(HLOCAL(sd.0))) };
        read.map_err(|e| UpdateError::Apply(format!("{}: {e}", path.display())))
    }

    /// # Safety
    /// `owner` and `acl` point into the live security descriptor `sd`.
    unsafe fn read(
        owner: PSID,
        acl: *const ACL,
        sd: PSECURITY_DESCRIPTOR,
    ) -> Result<Self, UpdateError> {
        const ALLOWED: u8 = 0;
        const DENIED: u8 = 1;
        const INHERIT_ONLY: u8 = 8;
        // SAFETY: the caller's promise; every SID read lies in an entry of
        // a list Windows built.
        unsafe {
            if owner.is_invalid() || acl.is_null() {
                return Err(UpdateError::Apply("no owner or no access list".into()));
            }
            let mut access = PWSTR::null();
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &raw mut access,
                None,
            )
            .map_err(win)?;
            let access = take_local(access)?;
            let mut allowed = Vec::new();
            for i in 0..u32::from((*acl).AceCount) {
                let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
                GetAce(acl, i, &raw mut ace).map_err(win)?;
                let header = *ace.cast::<ACE_HEADER>();
                if header.AceFlags & INHERIT_ONLY != 0 || header.AceType == DENIED {
                    continue;
                }
                if header.AceType != ALLOWED {
                    return Err(UpdateError::Apply(format!(
                        "unknown kind of permission ({})",
                        header.AceType
                    )));
                }
                let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
                let sid = PSID((&raw mut (*ace).SidStart).cast());
                allowed.push((sid_text(sid)?, (*ace).Mask));
            }
            Ok(Self {
                owner: sid_text(owner)?,
                access,
                allowed,
            })
        }
    }

    pub(super) fn check_owner(&self, path: &Path) -> Result<(), UpdateError> {
        if TRUSTED.contains(&self.owner.as_str()) {
            Ok(())
        } else {
            Err(UpdateError::Apply(format!(
                "{} is owned by {}, not by an administrator account",
                path.display(),
                self.owner
            )))
        }
    }

    /// Everyone can read and start it, and only administrators can change it.
    fn is_program_like(&self) -> bool {
        /// Read and execute.
        const USE: u32 = 0x0012_00a9;
        /// Write or append data, attributes, delete, permissions, owner.
        const CHANGE: u32 = 0x500d_0156;
        self.allowed
            .iter()
            .any(|(who, rights)| EVERYBODY.contains(&who.as_str()) && rights & USE == USE)
            && self
                .allowed
                .iter()
                .all(|(who, rights)| rights & CHANGE == 0 || TRUSTED.contains(&who.as_str()))
    }

    /// Is it fit to be installed in place of `installed`: owned by an
    /// administrator account, and with the same permissions, or at least
    /// the ones a program needs.
    pub(super) fn check_like(&self, installed: &Self, path: &Path) -> Result<(), UpdateError> {
        self.check_owner(path)?;
        if self.access == installed.access || self.is_program_like() {
            Ok(())
        } else {
            Err(UpdateError::Apply(format!(
                "{} has the wrong permissions: {}",
                path.display(),
                self.access
            )))
        }
    }
}

/// # Safety
/// `sid` is a valid SID.
unsafe fn sid_text(sid: PSID) -> Result<String, UpdateError> {
    let mut text = PWSTR::null();
    // SAFETY: the caller's promise; `text` is LocalAlloc'd on success.
    unsafe {
        ConvertSidToStringSidW(sid, &raw mut text).map_err(win)?;
        take_local(text)
    }
}

// ---- registry ----------------------------------------------------------

/// Sets the version "Installed apps" shows for the copy the MSI installed.
pub(super) fn set_display_version(version: &str) -> Result<(), UpdateError> {
    let key = HSTRING::from(format!(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\MSI:{}",
        crate::PACKAGE_ID
    ));
    let value = HSTRING::from("DisplayVersion");
    let data: Vec<u8> = OsStr::new(version)
        .encode_wide()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut h = HKEY::default();
    // SAFETY: the strings outlive the calls; the key is closed after use.
    unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            &key,
            None,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            &raw mut h,
        )
        .ok()
        .map_err(win)?;
        let r = RegSetValueExW(h, PCWSTR(value.as_ptr()), None, REG_SZ, Some(&data));
        let _ = RegCloseKey(h);
        r.ok().map_err(win)
    }
}
