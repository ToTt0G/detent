//! The named-pipe server (THREAT_MODEL T1).
//!
//! - **ACL**: `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x120183;;;<session user>)`
//!   — SYSTEM and Administrators full; the session's interactive user may
//!   read/write data and attributes but **not** create pipe instances
//!   (`FILE_CREATE_PIPE_INSTANCE`), so nobody else can add a server
//!   instance under our name. No other account is admitted. Mandatory label
//!   `S:(ML;;NW;;;ME)`: medium-integrity clients (the app) may connect.
//! - `FILE_FLAG_FIRST_PIPE_INSTANCE` on the first instance: if anyone
//!   (a squatter, or another helper) already owns the name, we refuse to start.
//! - `PIPE_REJECT_REMOTE_CLIENTS`: no SMB clients.
//! - On connect: the client's **session** must be ours, and when Windows lets
//!   us read it, the client's **image path** must be in our own directory
//!   (the per-machine install dir). A client failing either is disconnected
//!   before a single byte is read.
//! - Byte mode, synchronous handles; the protocol keeps each connection
//!   half-duplex (see `detent_ipc::pipe`).

use std::{
    ffi::OsString,
    fs::File,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::{Path, PathBuf},
    sync::Arc,
};

use windows::{
    Win32::{
        Foundation::{
            CloseHandle, ERROR_BROKEN_PIPE, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, HANDLE,
        },
        Security::SECURITY_ATTRIBUTES,
        Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX},
        System::{
            Pipes::{
                ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId,
                GetNamedPipeClientSessionId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_TYPE_BYTE, PIPE_WAIT, PeekNamedPipe,
            },
            Threading::{
                OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
                QueryFullProcessImageNameW,
            },
        },
    },
    core::{HSTRING, PWSTR},
};

use super::security::{SecurityDescriptor, os_string};
use crate::server::{Helper, ServerConn};

/// Access granted to the session user: FILE_READ_DATA | FILE_WRITE_DATA |
/// FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE.
/// Covers `detent_ipc::pipe::CLIENT_PIPE_ACCESS`; excludes FILE_CREATE_PIPE_INSTANCE.
pub const USER_PIPE_ACCESS: u32 = 0x0012_0183;

/// The session user's access in `--test-unelevated` mode only: generic all.
///
/// Each pipe instance after the first is created through an access check
/// against the existing pipe's DACL, for FILE_CREATE_PIPE_INSTANCE plus
/// everything `CreateNamedPipeW` asks for (generic read and write on a
/// duplex pipe, so also the extended-attribute rights). Elevated, the
/// helper gets that through Administrators. Unelevated, Administrators is
/// deny-only in its token, so the user's entry must grant it, or the
/// server fails as soon as its first client connects. Test mode runs at
/// medium integrity, installs nothing and serves its own pipe name, so the
/// same user's full access to that pipe gives nothing away.
pub const TEST_USER_PIPE_ACCESS: &str = "GA";

const MAX_INSTANCES: u32 = 32;
const BUFFER: u32 = 64 * 1024;

/// The pipe DACL for `user_sid` (see [`TEST_USER_PIPE_ACCESS`] for `test`).
#[must_use]
pub fn pipe_sddl(user_sid: &str, test: bool) -> String {
    let user = if test {
        TEST_USER_PIPE_ACCESS.to_owned()
    } else {
        format!("{USER_PIPE_ACCESS:#x}")
    };
    format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;{user};;;{user_sid})S:(ML;;NW;;;ME)")
}

/// One connected pipe instance.
#[derive(Debug)]
pub struct PipeConn(File);

impl io::Read for PipeConn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.0.read(buf) {
            // The client closed: a clean end of stream.
            Err(e) if e.raw_os_error() == Some(ERROR_BROKEN_PIPE.0.cast_signed()) => Ok(0),
            r => r,
        }
    }
}

impl io::Write for PipeConn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        // Pipe writes complete into the pipe's buffer; nothing to flush.
        Ok(())
    }
}

impl ServerConn for PipeConn {
    fn is_alive(&mut self) -> bool {
        let mut avail = 0u32;
        // SAFETY: the handle is a live pipe owned by `self.0`; no buffer is passed.
        unsafe {
            PeekNamedPipe(
                HANDLE(self.0.as_raw_handle()),
                None,
                0,
                None,
                Some(&raw mut avail),
                None,
            )
        }
        .is_ok()
    }
}

/// Who may connect.
#[derive(Debug, Clone)]
pub struct ClientRules {
    /// Our session.
    pub session: u32,
    /// The directory client executables must live in.
    pub client_dir: PathBuf,
}

fn create_instance(
    name: &HSTRING,
    sa: &SECURITY_ATTRIBUTES,
    first: bool,
) -> io::Result<OwnedHandle> {
    let mut open = PIPE_ACCESS_DUPLEX;
    if first {
        open |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    // SAFETY: `name` is NUL-terminated; `sa` and the descriptor it points to
    // outlive the call (the caller keeps them for the server's lifetime).
    let h = unsafe {
        CreateNamedPipeW(
            name,
            open,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            MAX_INSTANCES,
            BUFFER,
            BUFFER,
            0,
            Some(&raw const *sa),
        )
    };
    if h.is_invalid() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh, valid handle we now own.
    Ok(unsafe { OwnedHandle::from_raw_handle(h.0) })
}

fn client_image(pid: u32) -> Option<PathBuf> {
    // SAFETY: OpenProcess returns a handle we close; the buffer is as large
    // as the size we pass.
    unsafe {
        let p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = vec![0u16; 32_768];
        let mut len = u32::try_from(buf.len()).unwrap_or(0);
        let r = QueryFullProcessImageNameW(
            p,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &raw mut len,
        );
        let _ = CloseHandle(p);
        r.ok()?;
        Some(PathBuf::from(os_string(&buf[..len as usize])))
    }
}

/// Case-insensitive "is `image` directly inside `dir`".
#[must_use]
pub fn in_dir(image: &Path, dir: &Path) -> bool {
    let norm = |p: &Path| -> OsString {
        let s = p
            .as_os_str()
            .to_string_lossy()
            .replace('/', "\\")
            .to_lowercase();
        let s = s.strip_prefix(r"\\?\").map(str::to_owned).unwrap_or(s);
        OsString::from(s.trim_end_matches('\\'))
    };
    image.parent().is_some_and(|p| norm(p) == norm(dir))
}

/// Checks a connected client. `Err` = disconnect it, with the reason.
fn vet(pipe: &OwnedHandle, rules: &ClientRules) -> Result<(), String> {
    let h = HANDLE(pipe.as_raw_handle());
    let mut session = u32::MAX;
    // SAFETY: `h` is a connected pipe instance; `session` is writable.
    unsafe { GetNamedPipeClientSessionId(h, &raw mut session) }
        .map_err(|e| format!("could not read the client's session: {e}"))?;
    if session != rules.session {
        return Err(format!(
            "client is in session {session}, not {}",
            rules.session
        ));
    }
    let mut pid = 0u32;
    // SAFETY: as above.
    unsafe { GetNamedPipeClientProcessId(h, &raw mut pid) }
        .map_err(|e| format!("could not read the client's process id: {e}"))?;
    match client_image(pid) {
        Some(image) if in_dir(&image, &rules.client_dir) => Ok(()),
        Some(image) => Err(format!(
            "client {} is not in {}",
            image.display(),
            rules.client_dir.display()
        )),
        // Fail closed: legitimate Detent clients are normal processes whose
        // image path an elevated helper can query. Failing open would let a
        // process pass a pipe handle to a child and exit to bypass the check.
        None => Err(format!("could not verify client {pid}'s image path")),
    }
}

/// Why the pipe server stopped.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    /// The pipe's security descriptor could not be built.
    #[error("building the pipe's security descriptor: {0}")]
    Setup(io::Error),
    /// The first instance could not be created: another helper, or a
    /// squatter, already owns the name.
    #[error("creating the pipe (is another helper running?): {0}")]
    Taken(io::Error),
    /// A later instance could not be created.
    #[error("creating another pipe instance: {0}")]
    Instance(io::Error),
}

/// Serves `pipe_name` forever (until the process exits). Fails at once if
/// the name is already taken.
pub fn serve(
    pipe_name: &str,
    user_sid: &str,
    test: bool,
    rules: &ClientRules,
    helper: &Arc<Helper>,
) -> Result<(), ServeError> {
    if !user_sid.starts_with("S-1-")
        || !user_sid
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
    {
        return Err(ServeError::Setup(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unexpected user SID {user_sid:?}"),
        )));
    }
    let sd = SecurityDescriptor::from_sddl(&pipe_sddl(user_sid, test))
        .map_err(|e| ServeError::Setup(io::Error::other(e)))?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: sd.as_ptr().0,
        bInheritHandle: false.into(),
    };
    let name = HSTRING::from(pipe_name);
    let mut next = Some(create_instance(&name, &sa, true).map_err(ServeError::Taken)?);
    loop {
        let pipe = match next.take() {
            Some(p) => p,
            None => match create_instance(&name, &sa, false) {
                Ok(p) => p,
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY.0.cast_signed()) => {
                    // All instances in use: wait for one to close.
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    continue;
                }
                Err(e) => return Err(ServeError::Instance(e)),
            },
        };
        // SAFETY: `pipe` is a fresh pipe instance; synchronous connect.
        let connected = unsafe { ConnectNamedPipe(HANDLE(pipe.as_raw_handle()), None) };
        if let Err(e) = connected
            && e.code() != ERROR_PIPE_CONNECTED.to_hresult()
        {
            crate::log::line(format!("pipe connect failed: {e}"));
            continue;
        }
        if let Err(why) = vet(&pipe, rules) {
            crate::log::line(format!("refused a client: {why}"));
            continue; // dropping `pipe` disconnects it
        }
        let h = helper.clone();
        let conn = PipeConn(File::from(pipe));
        if let Err(e) = std::thread::Builder::new()
            .name("detent-conn".into())
            .spawn(move || h.serve(Box::new(conn)))
        {
            crate::log::line(format!("could not start a connection thread: {e}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sddl_grants_no_pipe_creation_to_users() {
        const FILE_CREATE_PIPE_INSTANCE: u32 = 0x4;
        assert_eq!(USER_PIPE_ACCESS & FILE_CREATE_PIPE_INSTANCE, 0);
        assert_eq!(
            USER_PIPE_ACCESS & detent_ipc::pipe::CLIENT_PIPE_ACCESS,
            detent_ipc::pipe::CLIENT_PIPE_ACCESS
        );
        let s = pipe_sddl("S-1-5-21-1-2-3-1001", false);
        assert!(s.starts_with("D:P(")); // protected: nothing inherited
        assert!(s.contains("(A;;0x120183;;;S-1-5-21-1-2-3-1001)"));
        assert!(SecurityDescriptor::from_sddl(&s).is_ok());
        // Only the unelevated test helper lets the user add instances.
        let t = pipe_sddl("S-1-5-21-1-2-3-1001", true);
        assert!(t.contains("(A;;GA;;;S-1-5-21-1-2-3-1001)"));
        assert!(SecurityDescriptor::from_sddl(&t).is_ok());
    }

    #[test]
    fn client_dir_check() {
        let dir = Path::new(r"C:\Program Files\Detent");
        assert!(in_dir(
            Path::new(r"C:\Program Files\Detent\detent.exe"),
            dir
        ));
        assert!(in_dir(
            Path::new(r"\\?\c:\program files\detent\DETENT-APP.EXE"),
            dir
        ));
        assert!(!in_dir(
            Path::new(r"C:\Program Files\Detent\sub\detent.exe"),
            dir
        ));
        assert!(!in_dir(Path::new(r"C:\Users\me\Downloads\detent.exe"), dir));
        assert!(!in_dir(
            Path::new(r"C:\Program Files\Detent-evil\detent.exe"),
            dir
        ));
    }
}
