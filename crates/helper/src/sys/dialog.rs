//! The confirmation window: a `TaskDialog` drawn by the helper itself.
//!
//! Why this is safe against the caller (THREAT_MODEL T1, T6): the helper
//! runs at high integrity, so UIPI drops input and window messages sent to
//! this dialog from medium-integrity processes — the app, the CLI, an AI
//! agent, or malware running as the user cannot press its buttons. The
//! default button is *Cancel*. The text comes from what the helper resolved
//! ([`crate::confirm`]), never from the request. It brings itself to the
//! foreground when it opens (the client allows this with
//! `AllowSetForegroundWindow`), so it is not hidden behind the app.
//!
//! In `--fake --test-unelevated` mode the helper runs at medium integrity and
//! this protection does not apply; that mode installs nothing.

use windows::{
    Win32::{
        Foundation::{HWND, LPARAM, WPARAM},
        UI::{
            Controls::{
                TASKDIALOG_BUTTON, TASKDIALOGCONFIG, TASKDIALOGCONFIG_0, TD_SHIELD_ICON,
                TDCBF_CANCEL_BUTTON, TDF_ALLOW_DIALOG_CANCELLATION, TDF_SIZE_TO_CONTENT,
                TDN_CREATED, TaskDialogIndirect,
            },
            WindowsAndMessaging::{IDCANCEL, SW_SHOW, SetForegroundWindow, ShowWindow},
        },
    },
    core::{HRESULT, HSTRING, PCWSTR},
};

use crate::confirm::{Confirmation, Confirmer};

const ACCEPT_ID: i32 = 100;

/// Shows [`Confirmation`]s as a `TaskDialog`.
#[derive(Debug, Default)]
pub struct TaskDialogConfirmer;

unsafe extern "system" fn on_notify(
    hwnd: HWND,
    msg: u32,
    _w: WPARAM,
    _l: LPARAM,
    _data: isize,
) -> HRESULT {
    if msg == TDN_CREATED.0.cast_unsigned() {
        // Shown whatever started this process: with `STARTF_USESHOWWINDOW`
        // Windows replaces the argument of a process's first `ShowWindow`
        // with the starter's (perhaps `SW_HIDE`), and an unseen confirmation
        // waits forever. The first call uses that up; the second one counts.
        // SAFETY: `hwnd` is the dialog TaskDialog just created.
        unsafe {
            let _ = ShowWindow(hwnd, SW_SHOW);
            let _ = ShowWindow(hwnd, SW_SHOW);
            let _ = SetForegroundWindow(hwnd);
        }
    }
    HRESULT(0)
}

impl Confirmer for TaskDialogConfirmer {
    fn confirm(&self, c: &Confirmation) -> Result<bool, String> {
        let title = HSTRING::from(c.title());
        let heading = HSTRING::from(c.heading());
        let body = HSTRING::from(c.body());
        let expanded = c.expanded().map(HSTRING::from);
        let accept = HSTRING::from(c.accept_label());
        let buttons = [TASKDIALOG_BUTTON {
            nButtonID: ACCEPT_ID,
            pszButtonText: PCWSTR(accept.as_ptr()),
        }];
        let cfg = TASKDIALOGCONFIG {
            cbSize: u32::try_from(size_of::<TASKDIALOGCONFIG>()).unwrap_or(0),
            dwFlags: TDF_ALLOW_DIALOG_CANCELLATION | TDF_SIZE_TO_CONTENT,
            dwCommonButtons: TDCBF_CANCEL_BUTTON,
            pszWindowTitle: PCWSTR(title.as_ptr()),
            Anonymous1: TASKDIALOGCONFIG_0 {
                pszMainIcon: TD_SHIELD_ICON,
            },
            pszMainInstruction: PCWSTR(heading.as_ptr()),
            pszContent: PCWSTR(body.as_ptr()),
            cButtons: u32::try_from(buttons.len()).unwrap_or(0),
            pButtons: buttons.as_ptr(),
            nDefaultButton: IDCANCEL.0,
            pszExpandedInformation: expanded
                .as_ref()
                .map_or(PCWSTR::null(), |e| PCWSTR(e.as_ptr())),
            pfCallback: Some(on_notify),
            ..Default::default()
        };
        let mut pressed = 0i32;
        // SAFETY: `cfg` is fully initialized with cbSize; every string and the
        // button array it points to live until the call returns.
        unsafe { TaskDialogIndirect(&raw const cfg, Some(&raw mut pressed), None, None) }
            .map_err(|e| e.to_string())?;
        Ok(pressed == ACCEPT_ID)
    }
}
