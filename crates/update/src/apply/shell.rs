//! Crossing the administrator prompt: the app starts the helper elevated,
//! and the helper starts the app again as the signed-in user.

use std::{ffi::OsStr, os::windows::ffi::OsStrExt as _, path::Path};

use windows::{
    Win32::{
        Foundation::{CloseHandle, ERROR_CANCELLED, HWND, WAIT_OBJECT_0},
        System::{
            Com::{
                CLSCTX_LOCAL_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
                CoUninitialize, IDispatch, IServiceProvider,
            },
            Threading::{GetExitCodeProcess, WaitForSingleObject},
            Variant::VARIANT,
        },
        UI::{
            Shell::{
                IShellBrowser, IShellDispatch2, IShellFolderViewDual, IShellWindows,
                SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, SID_STopLevelBrowser,
                SVGIO_BACKGROUND, SWC_DESKTOP, SWFO_NEEDDISPATCH, ShellExecuteExW, ShellWindows,
            },
            WindowsAndMessaging::SW_SHOWNORMAL,
        },
    },
    core::{BSTR, Interface, PCWSTR},
};

use super::{ApplyRequest, os::win};
use crate::{UpdateError, authenticode::cb};

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain([0]).collect()
}

/// See [`super::launch_elevated`].
pub(super) fn launch_elevated(req: &ApplyRequest) -> Result<(), UpdateError> {
    let exe = std::env::current_exe().map_err(|e| UpdateError::io("current_exe", e))?;
    let helper = exe.with_file_name("detent-helper.exe");
    let params: Vec<String> = req
        .to_args()
        .iter()
        .map(|a| quote_arg(&a.to_string_lossy()))
        .collect();
    let params = wide(OsStr::new(&params.join(" ")));
    let file = wide(helper.as_os_str());
    let verb = wide(OsStr::new("runas"));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: cb::<SHELLEXECUTEINFOW>(),
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        hwnd: HWND::default(),
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        // The update step has no window of its own (GUI subsystem, no
        // console); a normal show state still, so nothing it ever opens
        // starts hidden (0.1.0/0.2.0's driver-install window did).
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };
    // SAFETY: `info` is initialised with cbSize and points to NUL-terminated
    // buffers that outlive the call.
    let r = unsafe { ShellExecuteExW(&mut info) };
    if let Err(e) = r {
        return Err(if e.code() == ERROR_CANCELLED.to_hresult() {
            UpdateError::ElevationCancelled
        } else {
            win(e)
        });
    }
    if info.hProcess.is_invalid() {
        return Ok(());
    }
    // Wait for step 2's verdict: on a refusal the app must stay open
    // (nothing was changed) instead of quitting into nothing. Once it
    // is verified, the staged copy waits for this app to exit.
    let mut code = 0u32;
    // SAFETY: we own the process handle returned by ShellExecuteExW and
    // close it once; `code` is writable.
    let (waited, got) = unsafe {
        let waited = WaitForSingleObject(info.hProcess, VERIFY_WAIT_MS);
        let got = GetExitCodeProcess(info.hProcess, &raw mut code);
        let _ = CloseHandle(info.hProcess);
        (waited, got)
    };
    if waited != WAIT_OBJECT_0 || got.is_err() || code == 0 {
        // Verified, or still working after minutes: it goes ahead and
        // expects this app to exit.
        return Ok(());
    }
    Err(UpdateError::Apply(
        crate::Updater::last_apply_error()
            .unwrap_or_else(|| format!("the update helper stopped with code {code}")),
    ))
}

/// How long the app waits for the helper to verify an update (small
/// GitHub answers with their timeouts, then hashing ~30 MB).
const VERIFY_WAIT_MS: u32 = 5 * 60 * 1000;

/// Quotes one argument for CommandLineToArgvW.
fn quote_arg(a: &str) -> String {
    if !a.is_empty() && !a.contains([' ', '\t', '"']) {
        return a.to_owned();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0;
    for c in a.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

/// Starts `exe` with `args` as the signed-in user, not elevated, by asking the
/// desktop's Explorer to launch it (IShellDispatch2::ShellExecute).
/// Raymond Chen, "How can I launch an unelevated process from my
/// elevated process and vice versa?" (The Old New Thing, 2013).
pub(super) fn start_unelevated(exe: &Path, args: &str) -> Result<(), UpdateError> {
    // SAFETY: CoInitializeEx is balanced with CoUninitialize below only
    // when it succeeds.
    let com = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
    // A separate function, so an early `?` in it still reaches
    // CoUninitialize below, after every interface it made is dropped.
    let res = shell_execute_through_explorer(exe, args);
    if com.is_ok() {
        // SAFETY: matches the successful CoInitializeEx above, after every
        // COM interface created in the block has been dropped.
        unsafe { CoUninitialize() };
    }
    res
}

fn shell_execute_through_explorer(exe: &Path, args: &str) -> Result<(), UpdateError> {
    // SAFETY: plain COM calls on this (COM-initialised) thread; every
    // interface is a ref-counted windows-rs smart pointer released when
    // this function returns; all VARIANT/BSTR arguments live across the
    // calls that use them.
    unsafe {
        let windows: IShellWindows =
            CoCreateInstance(&ShellWindows, None, CLSCTX_LOCAL_SERVER).map_err(win)?;
        let loc = VARIANT::from(0i32); // CSIDL_DESKTOP
        let empty = VARIANT::default();
        let mut hwnd = 0i32;
        let disp: IDispatch = windows
            .FindWindowSW(&loc, &empty, SWC_DESKTOP, &mut hwnd, SWFO_NEEDDISPATCH)
            .map_err(win)?;
        let sp: IServiceProvider = disp.cast().map_err(win)?;
        let browser: IShellBrowser = sp.QueryService(&SID_STopLevelBrowser).map_err(win)?;
        let view = browser.QueryActiveShellView().map_err(win)?;
        let bg: IDispatch = view.GetItemObject(SVGIO_BACKGROUND).map_err(win)?;
        let folder: IShellFolderViewDual = bg.cast().map_err(win)?;
        let shell: IShellDispatch2 = folder.Application().map_err(win)?.cast().map_err(win)?;
        let file = BSTR::from(exe.as_os_str().to_string_lossy().as_ref());
        let dir = exe
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        shell
            .ShellExecute(
                &file,
                &VARIANT::from(args),
                &VARIANT::from(dir.as_str()),
                &VARIANT::from(""),
                &VARIANT::from(SW_SHOWNORMAL.0),
            )
            .map_err(win)
    }
}

#[cfg(test)]
mod tests {
    use super::quote_arg;

    #[test]
    fn quoting() {
        assert_eq!(quote_arg("abc"), "abc");
        assert_eq!(quote_arg("a b"), "\"a b\"");
        assert_eq!(
            quote_arg("C:\\Program Files\\"),
            "\"C:\\Program Files\\\\\""
        );
        assert_eq!(quote_arg("a\"b"), "\"a\\\"b\"");
    }
}
