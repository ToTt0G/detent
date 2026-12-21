//! Tokens, SIDs and security descriptors.

use std::{ffi::OsString, os::windows::ffi::OsStringExt};

use windows::{
    Win32::{
        Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree},
        Security::{
            Authorization::{
                ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
                SDDL_REVISION_1,
            },
            GetTokenInformation, LookupAccountNameW, PSECURITY_DESCRIPTOR, PSID, SID_NAME_USE,
            TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
        },
        System::{
            LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories},
            RemoteDesktop::{
                WTS_CURRENT_SERVER_HANDLE, WTSDomainName, WTSFreeMemory,
                WTSQuerySessionInformationW, WTSUserName,
            },
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
    },
    core::{HSTRING, PWSTR},
};

/// A security descriptor built from SDDL, freed on drop.
#[derive(Debug)]
pub struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

// SAFETY: the descriptor is an immutable heap block owned by this value;
// Windows only reads it.
unsafe impl Send for SecurityDescriptor {}
// SAFETY: as above; shared references only read it.
unsafe impl Sync for SecurityDescriptor {}

impl SecurityDescriptor {
    /// Parses `sddl`.
    pub fn from_sddl(sddl: &str) -> windows::core::Result<Self> {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `sddl` is converted to a NUL-terminated HSTRING that lives
        // for the call; `sd` receives a LocalAlloc'd descriptor we free in Drop.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &HSTRING::from(sddl),
                SDDL_REVISION_1,
                &raw mut sd,
                None,
            )?;
        }
        Ok(Self(sd))
    }

    /// The raw pointer, valid while `self` lives.
    #[must_use]
    pub fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW
        // with LocalAlloc and not freed elsewhere.
        unsafe {
            LocalFree(Some(HLOCAL(self.0.0)));
        }
    }
}

/// `S-1-5-…` for a SID.
pub fn sid_to_string(sid: PSID) -> windows::core::Result<String> {
    let mut s = PWSTR::null();
    // SAFETY: `sid` is a valid SID for the call; `s` receives a LocalAlloc'd
    // string that we copy and free.
    unsafe {
        ConvertSidToStringSidW(sid, &raw mut s)?;
        let out = s.to_string().unwrap_or_default();
        LocalFree(Some(HLOCAL(s.0.cast())));
        Ok(out)
    }
}

/// Restricts DLL loading to System32 (THREAT_MODEL T4). Call first thing.
pub fn restrict_dll_search() -> windows::core::Result<()> {
    // SAFETY: plain call with a constant flag.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) }
}

/// Whether this process runs elevated.
pub fn is_elevated() -> windows::core::Result<bool> {
    let mut token = HANDLE::default();
    // SAFETY: the pseudo-handle from GetCurrentProcess is always valid;
    // `token` receives a handle we close below; `elev` is a correctly sized
    // TOKEN_ELEVATION buffer.
    unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token)?;
        let mut elev = TOKEN_ELEVATION::default();
        let mut len = 0u32;
        let r = GetTokenInformation(
            token,
            TokenElevation,
            Some((&raw mut elev).cast()),
            u32::try_from(size_of::<TOKEN_ELEVATION>()).unwrap_or(0),
            &raw mut len,
        );
        let _ = CloseHandle(token);
        r?;
        Ok(elev.TokenIsElevated != 0)
    }
}

fn session_string(
    session: u32,
    class: windows::Win32::System::RemoteDesktop::WTS_INFO_CLASS,
) -> windows::core::Result<String> {
    let mut buf = PWSTR::null();
    let mut bytes = 0u32;
    // SAFETY: `buf` receives a WTS-allocated string freed with WTSFreeMemory.
    unsafe {
        WTSQuerySessionInformationW(
            Some(WTS_CURRENT_SERVER_HANDLE),
            session,
            class,
            &raw mut buf,
            &raw mut bytes,
        )?;
        let s = buf.to_string().unwrap_or_default();
        WTSFreeMemory(buf.0.cast());
        Ok(s)
    }
}

/// The SID (as a string) of the user logged on to `session`: the only user
/// the pipe admits besides SYSTEM and Administrators. Derived from the
/// session, not from this process's token, so it is right when a standard
/// user elevated with an administrator's credentials (THREAT_MODEL T1).
pub fn session_user_sid(session: u32) -> windows::core::Result<String> {
    let user = session_string(session, WTSUserName)?;
    if user.is_empty() {
        return Err(windows::core::Error::new(
            windows::core::HRESULT(0x8007_0525_u32.cast_signed()), // ERROR_NO_SUCH_USER
            "no user is logged on to this session",
        ));
    }
    let domain = session_string(session, WTSDomainName)?;
    let account = HSTRING::from(if domain.is_empty() {
        user
    } else {
        format!("{domain}\\{user}")
    });
    let mut cb = 0u32;
    let mut cch = 0u32;
    let mut use_ = SID_NAME_USE::default();
    // SAFETY: size query; `account` is NUL-terminated and outlives the call.
    let _ = unsafe {
        LookupAccountNameW(
            None,
            &account,
            None,
            &raw mut cb,
            None,
            &raw mut cch,
            &raw mut use_,
        )
    };
    if cb == 0 || cb > 1024 || cch > 4096 {
        return Err(windows::core::Error::from_thread());
    }
    let mut sid = vec![0u8; cb as usize];
    let mut dom = vec![0u16; (cch as usize).max(1)];
    let mut dom_len = u32::try_from(dom.len()).unwrap_or(0);
    // SAFETY: the buffers are as large as the sizes we pass; `account` is
    // NUL-terminated and outlives the call.
    unsafe {
        LookupAccountNameW(
            None,
            &account,
            Some(PSID(sid.as_mut_ptr().cast())),
            &raw mut cb,
            Some(PWSTR(dom.as_mut_ptr())),
            &raw mut dom_len,
            &raw mut use_,
        )?;
    }
    sid_to_string(PSID(sid.as_mut_ptr().cast()))
}

/// A UTF-16 buffer (without the NUL) to an OS string.
#[must_use]
pub fn os_string(w: &[u16]) -> OsString {
    OsString::from_wide(w)
}
