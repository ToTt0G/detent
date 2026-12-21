//! Named-pipe transport, client side.
//!
//! The helper creates `\\.\pipe\detent-helper-<session>` (see
//! [`crate::pipe_name`]) with a DACL that admits only the interactive user of
//! that session plus SYSTEM and Administrators, and with
//! `PIPE_REJECT_REMOTE_CLIENTS` (docs/THREAT_MODEL.md, T1). This module holds
//! the client's half:
//!
//! - [`Stream`]: what a connection is (blocking `Read + Write`). Connections
//!   are **half-duplex by convention** (see [`crate::client`]): a request
//!   connection alternates write-request / read-response, and an event
//!   connection only reads after `Subscribe`. That matters on Windows, where
//!   I/O on one synchronous handle is serialized: a blocking read would stall a
//!   write from another thread on the same handle.
//! - On Windows: [`connect`] (with an access mask that excludes
//!   `FILE_CREATE_PIPE_INSTANCE` and an identification-only impersonation
//!   level), [`current_session_id`], [`launch_elevated`] (`ShellExecuteExW`
//!   with the `runas` verb: the UAC prompt) and [`allow_server_foreground`].
//!
//! The server half (pipe creation with the ACL, client checks) lives in
//! `detent-helper`, the only elevated code.

use std::io::{Read, Write};

/// A connection to the helper: a blocking byte stream.
pub trait Stream: Read + Write + Send {}

impl<T: Read + Write + Send> Stream for T {}

/// Pipe name for the helper's `--fake --test-unelevated` mode, so a test
/// helper never collides with a real one in the same session.
#[must_use]
pub fn test_pipe_name(session_id: u32) -> String {
    format!(r"\\.\pipe\detent-helper-test-{session_id}")
}

/// Access the client asks for when opening the pipe: read and write data and
/// attributes, `READ_CONTROL` (to read the pipe's owner, see
/// [`ServerIdentity`]), `SYNCHRONIZE`. Deliberately **not** `GENERIC_WRITE`,
/// which includes `FILE_APPEND_DATA` (= `FILE_CREATE_PIPE_INSTANCE` on a
/// pipe) and which the helper's DACL does not grant to users.
pub const CLIENT_PIPE_ACCESS: u32 = FILE_READ_DATA
    | FILE_WRITE_DATA
    | FILE_READ_ATTRIBUTES
    | FILE_WRITE_ATTRIBUTES
    | READ_CONTROL
    | SYNCHRONIZE;

const READ_CONTROL: u32 = 0x0002_0000;

/// `BUILTIN\Administrators`.
pub const SID_ADMINISTRATORS: &str = "S-1-5-32-544";
/// `NT AUTHORITY\SYSTEM`.
pub const SID_SYSTEM: &str = "S-1-5-18";
/// `SECURITY_MANDATORY_HIGH_RID`: the integrity level of elevated processes.
pub const HIGH_INTEGRITY_RID: u32 = 0x3000;

/// Who serves a pipe, as far as an unelevated client can tell.
///
/// Before trusting the helper, the client checks that the pipe's server is
/// elevated: a program running as the user could otherwise create the
/// pipe first ("squat" it) and pose as the helper (THREAT_MODEL T8). Two
/// facts are checked, either suffices:
///
/// - the pipe's **owner**: an elevated administrator's objects are owned by
///   `Administrators` (Windows' default owner policy), SYSTEM's by SYSTEM.
///   An unelevated process cannot make either the owner.
/// - the server process's **integrity level** (its token, read with
///   `PROCESS_QUERY_LIMITED_INFORMATION`): High or System.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerIdentity {
    /// The server's process id.
    pub pid: u32,
    /// The pipe owner's SID string, if it could be read.
    pub owner_sid: Option<String>,
    /// The server's integrity RID, if its token could be read.
    pub integrity_rid: Option<u32>,
}

impl ServerIdentity {
    /// Whether the server is elevated (or SYSTEM).
    #[must_use]
    pub fn is_elevated(&self) -> bool {
        self.owner_sid
            .as_deref()
            .is_some_and(|s| s == SID_ADMINISTRATORS || s == SID_SYSTEM)
            || self.integrity_rid.is_some_and(|r| r >= HIGH_INTEGRITY_RID)
    }
}

const FILE_READ_DATA: u32 = 0x0001;
const FILE_WRITE_DATA: u32 = 0x0002;
const FILE_READ_ATTRIBUTES: u32 = 0x0080;
const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
const SYNCHRONIZE: u32 = 0x0010_0000;

/// `ERROR_FILE_NOT_FOUND`: no helper is listening.
pub const ERROR_FILE_NOT_FOUND: i32 = 2;
/// `ERROR_ACCESS_DENIED`: the pipe's DACL does not admit this user.
pub const ERROR_ACCESS_DENIED: i32 = 5;
/// `ERROR_PIPE_BUSY`: every instance is in use; wait and retry.
pub const ERROR_PIPE_BUSY: i32 = 231;
/// `ERROR_CANCELLED`: the user declined the UAC prompt.
pub const ERROR_CANCELLED: i32 = 1223;

#[cfg(windows)]
pub use win::{
    HelperProcess, allow_server_foreground, connect, current_session_id, launch_elevated,
    server_identity, spawn_test_helper,
};

#[cfg(windows)]
mod win {
    #![allow(
        unsafe_code,
        reason = "ShellExecuteExW, ProcessIdToSessionId and pipe queries have no safe std equivalent; see SAFETY comments"
    )]

    use std::{
        fs::File,
        io,
        os::windows::{
            ffi::OsStrExt,
            fs::OpenOptionsExt,
            io::{AsRawHandle, FromRawHandle, OwnedHandle},
        },
        path::Path,
        time::{Duration, Instant},
    };

    use windows::{
        Win32::{
            Foundation::{HANDLE, HLOCAL, LocalFree, WAIT_OBJECT_0},
            Security::{
                Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_KERNEL_OBJECT},
                GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation,
                OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_MANDATORY_LABEL,
                TOKEN_QUERY, TokenIntegrityLevel,
            },
            System::{
                Pipes::GetNamedPipeServerProcessId,
                RemoteDesktop::ProcessIdToSessionId,
                Threading::{
                    CREATE_UNICODE_ENVIRONMENT, CreateProcessW, GetCurrentProcessId,
                    GetExitCodeProcess, OpenProcess, OpenProcessToken, PROCESS_INFORMATION,
                    PROCESS_QUERY_LIMITED_INFORMATION, STARTUPINFOW, WaitForSingleObject,
                },
            },
            UI::{
                Shell::{
                    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
                },
                WindowsAndMessaging::{AllowSetForegroundWindow, SW_SHOWNORMAL},
            },
        },
        core::{PCWSTR, PWSTR},
    };

    use super::{CLIENT_PIPE_ACCESS, ERROR_PIPE_BUSY, ServerIdentity};

    /// `SECURITY_IDENTIFICATION`: the server may learn who we are but cannot
    /// impersonate us (protects the client against a squatting server).
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

    /// Opens a connection to the pipe `name`. Retries while every instance is
    /// busy, for up to `busy_timeout`. `ErrorKind::NotFound` means no helper
    /// is listening.
    pub fn connect(name: &str, busy_timeout: Duration) -> io::Result<File> {
        let deadline = Instant::now() + busy_timeout;
        loop {
            let r = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .access_mode(CLIENT_PIPE_ACCESS)
                .share_mode(0)
                .security_qos_flags(SECURITY_IDENTIFICATION)
                .open(name);
            match r {
                Err(e)
                    if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(50));
                }
                other => return other,
            }
        }
    }

    /// The Windows session this process runs in.
    pub fn current_session_id() -> io::Result<u32> {
        let mut session = 0u32;
        // SAFETY: `session` is a valid, writable u32 for the duration of the call.
        unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &raw mut session) }
            .map_err(io::Error::other)?;
        Ok(session)
    }

    /// Lets the helper (the server end of `pipe`) bring its confirmation
    /// window to the foreground. Best effort: Windows may still refuse.
    pub fn allow_server_foreground(pipe: &File) {
        let mut pid = 0u32;
        // SAFETY: `pipe` is an open pipe handle owned by `pipe` for the call;
        // `pid` is a valid, writable u32.
        let ok = unsafe {
            GetNamedPipeServerProcessId(HANDLE(pipe.as_raw_handle()), &raw mut pid).is_ok()
        };
        if ok {
            // SAFETY: plain call with a process id; failure is harmless.
            let _ = unsafe { AllowSetForegroundWindow(pid) };
        }
    }

    /// What can be learned about the server of `pipe` (see
    /// [`ServerIdentity`]). Never fails: facts that can't be read are `None`.
    pub fn server_identity(pipe: &File) -> ServerIdentity {
        let handle = HANDLE(pipe.as_raw_handle());
        let mut pid = 0u32;
        // SAFETY: `handle` is the open pipe for the call; `pid` is writable.
        let _ = unsafe { GetNamedPipeServerProcessId(handle, &raw mut pid) };
        ServerIdentity {
            pid,
            owner_sid: pipe_owner(handle),
            integrity_rid: (pid != 0).then(|| integrity_rid(pid)).flatten(),
        }
    }

    fn sid_string(sid: PSID) -> Option<String> {
        let mut text = PWSTR::null();
        // SAFETY: `sid` is a valid SID; `text` receives a LocalAlloc'd string
        // we free below.
        unsafe { ConvertSidToStringSidW(sid, &raw mut text) }.ok()?;
        // SAFETY: `text` is a NUL-terminated string from the call above.
        let s = unsafe { text.to_string() }.ok();
        // SAFETY: allocated by ConvertSidToStringSidW.
        let _ = unsafe { LocalFree(Some(HLOCAL(text.0.cast()))) };
        s
    }

    fn pipe_owner(handle: HANDLE) -> Option<String> {
        let mut owner = PSID::default();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `handle` is open with READ_CONTROL; `owner` points into
        // `sd`, which we free after converting it.
        let r = unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                Some(&raw mut owner),
                None,
                None,
                None,
                Some(&raw mut sd),
            )
        };
        if r.is_err() {
            return None;
        }
        let s = if owner.is_invalid() {
            None
        } else {
            sid_string(owner)
        };
        // SAFETY: allocated by GetSecurityInfo.
        let _ = unsafe { LocalFree(Some(HLOCAL(sd.0))) };
        s
    }

    fn integrity_rid(pid: u32) -> Option<u32> {
        // SAFETY: plain Win32 calls; every handle is closed by OwnedHandle;
        // `buf` is 8-byte aligned for TOKEN_MANDATORY_LABEL and every pointer
        // and length is checked before dereferencing.
        unsafe {
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
            let process = OwnedHandle::from_raw_handle(process.0);
            let mut token = HANDLE::default();
            OpenProcessToken(HANDLE(process.as_raw_handle()), TOKEN_QUERY, &raw mut token).ok()?;
            let token = OwnedHandle::from_raw_handle(token.0);
            let mut buf = [0u64; 32];
            let mut len = 0u32;
            GetTokenInformation(
                HANDLE(token.as_raw_handle()),
                TokenIntegrityLevel,
                Some(buf.as_mut_ptr().cast()),
                u32::try_from(size_of_val(&buf)).ok()?,
                &raw mut len,
            )
            .ok()?;
            if (len as usize) < size_of::<TOKEN_MANDATORY_LABEL>() {
                return None;
            }
            let label = &*buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>();
            let sid = label.Label.Sid;
            if sid.is_invalid() {
                return None;
            }
            let count_ptr = GetSidSubAuthorityCount(sid);
            if count_ptr.is_null() {
                return None;
            }
            let last = u32::from((*count_ptr).checked_sub(1)?);
            let sub_ptr = GetSidSubAuthority(sid, last);
            if sub_ptr.is_null() {
                return None;
            }
            Some(*sub_ptr)
        }
    }

    /// Converts a Win32-facility HRESULT (`0x8007xxxx`) into its raw OS error
    /// code, preserving non-Win32 HRESULTs intact.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "used as map_err(win32_error)"
    )]
    fn win32_error(e: windows::core::Error) -> io::Error {
        let hr = e.code().0.cast_unsigned();
        if (hr >> 16) & 0x1FFF == 7 {
            io::Error::from_raw_os_error((hr & 0xFFFF).cast_signed())
        } else {
            io::Error::other(e)
        }
    }

    /// A helper process started through UAC.
    #[derive(Debug)]
    pub struct HelperProcess {
        handle: OwnedHandle,
    }

    impl HelperProcess {
        /// `Some(exit code)` once the process has exited.
        #[must_use]
        pub fn exit_code(&self) -> Option<u32> {
            let h = HANDLE(self.handle.as_raw_handle());
            // SAFETY: `h` is a live process handle owned by `self`.
            if unsafe { WaitForSingleObject(h, 0) } != WAIT_OBJECT_0 {
                return None;
            }
            let mut code = 0u32;
            // SAFETY: as above; `code` is a valid, writable u32.
            unsafe { GetExitCodeProcess(h, &raw mut code) }.ok()?;
            Some(code)
        }
    }

    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    /// Starts `exe` elevated (`runas`: the UAC prompt) with `args`.
    ///
    /// Never with `SW_HIDE`: Windows applies the show state a process was
    /// started with to its first window, and the helper's first window is
    /// the confirmation. (The helper has no console, so nothing flashes up.)
    ///
    /// Returns once the user has answered the prompt; an `io::Error` with
    /// [`super::ERROR_CANCELLED`] means they declined.
    pub fn launch_elevated(exe: &Path, args: &str) -> io::Result<HelperProcess> {
        let verb = wide("runas".as_ref());
        let file = wide(exe.as_os_str());
        let params = wide(args.as_ref());
        let mut info = SHELLEXECUTEINFOW {
            cbSize: u32::try_from(size_of::<SHELLEXECUTEINFOW>()).unwrap_or(u32::MAX),
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
            lpVerb: PCWSTR(verb.as_ptr()),
            lpFile: PCWSTR(file.as_ptr()),
            lpParameters: PCWSTR(params.as_ptr()),
            nShow: SW_SHOWNORMAL.0,
            ..Default::default()
        };
        // SAFETY: `info` is fully initialized with cbSize set; the strings it
        // points to are NUL-terminated and outlive the call.
        unsafe { ShellExecuteExW(&raw mut info) }.map_err(win32_error)?;
        if info.hProcess.is_invalid() {
            return Err(io::Error::other("Windows started no helper process"));
        }
        // SAFETY: SEE_MASK_NOCLOSEPROCESS hands us ownership of hProcess.
        let handle = unsafe { OwnedHandle::from_raw_handle(info.hProcess.0) };
        Ok(HelperProcess { handle })
    }

    /// Starts the `--test-unelevated` helper as an ordinary child with
    /// `__COMPAT_LAYER=RunAsInvoker` (so its `requireAdministrator` manifest
    /// does not raise a UAC prompt) and **no inherited handles**.
    ///
    /// `std::process::Command` passes every inheritable handle of this
    /// process to the child, not just the stdio it sets. The helper outlives
    /// its client, so a caller reading the client's output through a pipe
    /// (a script running `detent --json`) would wait for the helper to exit.
    pub fn spawn_test_helper(exe: &Path, args: &str) -> io::Result<HelperProcess> {
        let app = wide(exe.as_os_str());
        let mut line = wide(format!("\"{}\" {args}", exe.display()).as_ref());
        let mut env: Vec<u16> = Vec::new();
        for (k, v) in std::env::vars_os() {
            if k.eq_ignore_ascii_case("__COMPAT_LAYER") {
                continue;
            }
            let mut kv = k;
            kv.push("=");
            kv.push(v);
            env.extend(wide(&kv));
        }
        env.extend(wide("__COMPAT_LAYER=RunAsInvoker".as_ref()));
        env.push(0);
        let startup = STARTUPINFOW {
            cb: u32::try_from(size_of::<STARTUPINFOW>()).unwrap_or(u32::MAX),
            ..Default::default()
        };
        let mut info = PROCESS_INFORMATION::default();
        // SAFETY: all strings are NUL-terminated and outlive the call; `line`
        // is writable as CreateProcessW requires; `env` is a UTF-16 block
        // ending in two NULs, flagged with CREATE_UNICODE_ENVIRONMENT.
        unsafe {
            CreateProcessW(
                PCWSTR(app.as_ptr()),
                Some(PWSTR(line.as_mut_ptr())),
                None,
                None,
                false,
                CREATE_UNICODE_ENVIRONMENT,
                Some(env.as_ptr().cast()),
                PCWSTR::null(),
                &raw const startup,
                &raw mut info,
            )
        }
        .map_err(win32_error)?;
        // SAFETY: CreateProcessW succeeded, so both handles are valid and
        // ours; the thread handle is not needed.
        unsafe {
            drop(OwnedHandle::from_raw_handle(info.hThread.0));
            Ok(HelperProcess {
                handle: OwnedHandle::from_raw_handle(info.hProcess.0),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_mask_excludes_pipe_instance_creation() {
        const FILE_CREATE_PIPE_INSTANCE: u32 = 0x0004;
        const GENERIC_WRITE: u32 = 0x4000_0000;
        assert_eq!(CLIENT_PIPE_ACCESS & FILE_CREATE_PIPE_INSTANCE, 0);
        assert_eq!(CLIENT_PIPE_ACCESS & GENERIC_WRITE, 0);
        // Exactly what the helper's pipe DACL grants the session user
        // (0x120183, `helper/src/sys/pipe_server.rs`), READ_CONTROL included.
        assert_eq!(CLIENT_PIPE_ACCESS, 0x0012_0183);
    }

    #[test]
    fn test_pipe_never_collides_with_the_real_one() {
        assert_ne!(test_pipe_name(1), crate::pipe_name(1));
        assert_eq!(test_pipe_name(1), r"\\.\pipe\detent-helper-test-1");
    }
}

#[cfg(test)]
mod identity_tests {
    use super::*;

    #[test]
    fn elevated_means_admin_or_system_owner_or_high_integrity() {
        let id = |owner: Option<&str>, rid: Option<u32>| ServerIdentity {
            pid: 1,
            owner_sid: owner.map(Into::into),
            integrity_rid: rid,
        };
        assert!(id(Some(SID_ADMINISTRATORS), None).is_elevated());
        assert!(id(Some(SID_SYSTEM), None).is_elevated());
        assert!(id(None, Some(0x3000)).is_elevated());
        assert!(id(None, Some(0x4000)).is_elevated());
        assert!(id(Some("S-1-5-21-1-2-3-1001"), Some(0x3000)).is_elevated());
        // A program running as the user: owner is the user, Medium integrity.
        assert!(!id(Some("S-1-5-21-1-2-3-1001"), Some(0x2000)).is_elevated());
        assert!(!id(None, None).is_elevated());
    }
}
