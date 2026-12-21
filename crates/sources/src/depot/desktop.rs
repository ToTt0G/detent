//! The Windows desktop side of a depot, all per user and without admin
//! rights:
//!
//! - **The toast** ([`show_toast`]): `Windows.UI.Notifications` through
//!   WinRT, under Detent's AppUserModelID [`APP_USER_MODEL_ID`]. Velopack's
//!   installer gives the Start-menu shortcut that id; for a copy run from
//!   elsewhere (tests, a portable folder) [`register_app_id`] also lists it
//!   under `HKCU\Software\Classes\AppUserModelId`, which Windows accepts in
//!   place of a shortcut. Clicking the toast opens `detent://open`.
//! - **The `detent://` scheme** ([`register_url_scheme`]):
//!   `HKCU\Software\Classes\detent` runs `detent-app.exe --url "%1"`, so a
//!   pairing link or the toast opens Detent.
//! - **The scheduled task** ([`install_task`], [`remove_task`]): runs
//!   `detent-app.exe --notify` at logon and every 4 hours, as the person,
//!   with the lowest privileges. `detent-app.exe` is a GUI-subsystem
//!   program, so no console window flashes (the console `detent.exe` would
//!   open one). Created with `schtasks /Create /XML`, which needs no admin
//!   rights for a task that runs as its creator.
//!
//! Elsewhere these say they need Windows; [`task_xml`] and [`toast_xml`]
//! are plain text and tested everywhere.

use std::path::Path;

/// Detent's AppUserModelID: the one Velopack gives the Start-menu shortcut
/// (`velopack.<packId>`, as `detent_update::APP_USER_MODEL_ID`).
pub const APP_USER_MODEL_ID: &str = "velopack.Detent";
/// What clicking the toast opens.
pub const OPEN_LINK: &str = "detent://open";
/// The argument the scheduled task passes to `detent-app.exe`.
pub const NOTIFY_ARG: &str = "--notify";
/// The desktop app's file name (next to `detent.exe`).
pub const APP_EXE: &str = "detent-app.exe";

/// `s` escaped for XML text and attribute values.
#[must_use]
pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// The toast: one line of text; clicking it opens [`OPEN_LINK`].
#[must_use]
pub fn toast_xml(text: &str) -> String {
    format!(
        r#"<toast activationType="protocol" launch="{}"><visual><binding template="ToastGeneric"><text>{}</text></binding></visual></toast>"#,
        xml_escape(OPEN_LINK),
        xml_escape(text)
    )
}

/// The task's name: one per Windows account.
#[must_use]
pub fn task_name(user: &str) -> String {
    let user: String = user
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || " ._-".contains(*c))
        .collect();
    format!("Detent notify ({})", user.trim())
}

/// The task definition: at logon (after a minute) and every 4 hours, run
/// `exe --notify` as `user` (`DOMAIN\name`), unelevated, only with a
/// network, for at most 5 minutes, never twice at once.
#[must_use]
pub fn task_xml(exe: &Path, user: &str) -> String {
    let user = xml_escape(user);
    let exe = xml_escape(&exe.display().to_string());
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Detent: tells you when your driver server has new drivers.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
      <Delay>PT1M</Delay>
    </LogonTrigger>
    <TimeTrigger>
      <Enabled>true</Enabled>
      <StartBoundary>2026-01-01T00:00:00</StartBoundary>
      <Repetition>
        <Interval>PT4H</Interval>
      </Repetition>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>true</RunOnlyIfNetworkAvailable>
    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe}</Command>
      <Arguments>{NOTIFY_ARG}</Arguments>
    </Exec>
  </Actions>
</Task>
"#
    )
}

#[cfg(windows)]
pub use imp::*;

#[cfg(not(windows))]
pub use stub::*;

#[cfg(not(windows))]
mod stub {
    use std::path::Path;

    fn needs_windows() -> String {
        "This needs Windows.".into()
    }

    /// Needs Windows.
    ///
    /// # Errors
    /// Always, off Windows.
    pub fn show_toast(_text: &str) -> Result<(), String> {
        Err(needs_windows())
    }

    /// Needs Windows.
    ///
    /// # Errors
    /// Always, off Windows.
    pub fn register_app_id() -> Result<(), String> {
        Err(needs_windows())
    }

    /// Needs Windows.
    ///
    /// # Errors
    /// Always, off Windows.
    pub fn register_url_scheme(_app_exe: &Path) -> Result<(), String> {
        Err(needs_windows())
    }

    /// Needs Windows.
    ///
    /// # Errors
    /// Always, off Windows.
    pub fn install_task(_app_exe: &Path) -> Result<(), String> {
        Err(needs_windows())
    }

    /// Needs Windows.
    ///
    /// # Errors
    /// Always, off Windows.
    pub fn remove_task() -> Result<(), String> {
        Err(needs_windows())
    }

    /// Never, off Windows.
    #[must_use]
    pub fn task_installed() -> bool {
        false
    }
}

#[cfg(windows)]
#[allow(unsafe_code, reason = "registry and WinRT calls")]
mod imp {
    use std::{
        os::windows::process::CommandExt,
        path::Path,
        process::{Command, Stdio},
    };

    use windows::{
        Data::Xml::Dom::XmlDocument,
        UI::Notifications::{ToastNotification, ToastNotificationManager},
        Win32::{
            Foundation::ERROR_SUCCESS,
            System::{
                Registry::{
                    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ,
                    RRF_RT_REG_SZ, RegCloseKey, RegCreateKeyExW, RegGetValueW, RegSetValueExW,
                },
                WinRT::{RO_INIT_MULTITHREADED, RoInitialize},
            },
        },
        core::{HSTRING, PCWSTR},
    };

    use super::{APP_USER_MODEL_ID, task_name, task_xml, toast_xml};

    /// No console window for child processes (the app is a GUI program).
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    /// Reads a string value under HKCU, if present.
    fn read_value(key: &str, name: Option<&str>) -> Option<String> {
        let key = wide(key);
        let name_w = name.map(wide);
        let mut buf = vec![0u16; 2048];
        let mut len = u32::try_from(buf.len() * 2).unwrap_or(0);
        // SAFETY: the strings are NUL-terminated and outlive the call; the
        // buffer and its byte length are valid.
        let r = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                PCWSTR(key.as_ptr()),
                name_w
                    .as_ref()
                    .map_or(PCWSTR::null(), |n| PCWSTR(n.as_ptr())),
                RRF_RT_REG_SZ,
                None,
                Some(buf.as_mut_ptr().cast()),
                Some(&raw mut len),
            )
        };
        if r != ERROR_SUCCESS {
            return None;
        }
        let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..n]))
    }

    /// Writes string values under `HKCU\<key>` (created if needed).
    fn write_values(key: &str, values: &[(Option<&str>, &str)]) -> Result<(), String> {
        let key_w = wide(key);
        let mut h = HKEY::default();
        // SAFETY: `key_w` is NUL-terminated; `h` receives the opened key.
        let r = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(key_w.as_ptr()),
                None,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_READ | KEY_WRITE,
                None,
                &raw mut h,
                None,
            )
        };
        if r != ERROR_SUCCESS {
            return Err(format!(
                "HKCU\\{key}: {}",
                windows::core::Error::from(r.to_hresult())
            ));
        }
        let mut out = Ok(());
        for (name, value) in values {
            let name_w = name.map(wide);
            let data: Vec<u8> = wide(value).iter().flat_map(|c| c.to_le_bytes()).collect();
            // SAFETY: `h` is open; the name is NUL-terminated or null; the
            // data is a NUL-terminated UTF-16 string as bytes.
            let r = unsafe {
                RegSetValueExW(
                    h,
                    name_w
                        .as_ref()
                        .map_or(PCWSTR::null(), |n| PCWSTR(n.as_ptr())),
                    None,
                    REG_SZ,
                    Some(&data),
                )
            };
            if r != ERROR_SUCCESS {
                out = Err(format!(
                    "HKCU\\{key}: {}",
                    windows::core::Error::from(r.to_hresult())
                ));
                break;
            }
        }
        // SAFETY: `h` was opened above.
        let _ = unsafe { RegCloseKey(h) };
        out
    }

    /// Lists Detent's AppUserModelID for toasts (`DisplayName` "Detent"),
    /// for copies without Velopack's Start-menu shortcut. Idempotent.
    ///
    /// # Errors
    /// The registry write failed.
    pub fn register_app_id() -> Result<(), String> {
        let key = format!(r"Software\Classes\AppUserModelId\{APP_USER_MODEL_ID}");
        if read_value(&key, Some("DisplayName")).as_deref() == Some("Detent") {
            return Ok(());
        }
        write_values(&key, &[(Some("DisplayName"), "Detent")])
    }

    /// Shows one toast with `text`.
    ///
    /// # Errors
    /// WinRT refused (the message says why).
    pub fn show_toast(text: &str) -> Result<(), String> {
        register_app_id()?;
        // SAFETY: initializes WinRT for this thread; an already initialized
        // thread (any mode) is fine for activating these classes.
        let _ = unsafe { RoInitialize(RO_INIT_MULTITHREADED) };
        let show = || -> windows::core::Result<()> {
            let doc = XmlDocument::new()?;
            doc.LoadXml(&HSTRING::from(toast_xml(text)))?;
            let toast = ToastNotification::CreateToastNotification(&doc)?;
            ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(APP_USER_MODEL_ID))?
                .Show(&toast)
        };
        show().map_err(|e| format!("Windows didn't show the notification: {e}"))
    }

    /// Makes `detent://` links open `app_exe --url "<link>"` for this
    /// person. Idempotent: writes only when the command differs.
    ///
    /// # Errors
    /// The registry write failed.
    pub fn register_url_scheme(app_exe: &Path) -> Result<(), String> {
        let command = format!("\"{}\" --url \"%1\"", app_exe.display());
        let cmd_key = r"Software\Classes\detent\shell\open\command";
        if read_value(cmd_key, None).as_deref() == Some(command.as_str()) {
            return Ok(());
        }
        write_values(
            r"Software\Classes\detent",
            &[(None, "URL:Detent"), (Some("URL Protocol"), "")],
        )?;
        write_values(cmd_key, &[(None, &command)])
    }

    fn user() -> String {
        let var = |k: &str| std::env::var(k).unwrap_or_default();
        let (domain, name) = (var("USERDOMAIN"), var("USERNAME"));
        if domain.is_empty() {
            name
        } else {
            format!("{domain}\\{name}")
        }
    }

    fn schtasks(args: &[&std::ffi::OsStr]) -> Result<(), String> {
        let out = Command::new("schtasks.exe")
            .args(args)
            .stdin(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("schtasks.exe: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            let mut msg = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            if msg.is_empty() {
                msg = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            }
            Err(format!("schtasks.exe: {msg}"))
        }
    }

    /// Creates (or replaces) this person's notify task for `app_exe`.
    ///
    /// # Errors
    /// `schtasks` refused, or the definition couldn't be written.
    pub fn install_task(app_exe: &Path) -> Result<(), String> {
        let user = user();
        let xml = task_xml(app_exe, &user);
        let file = std::env::temp_dir().join(format!("detent-task-{}.xml", std::process::id()));
        // schtasks reads UTF-16 (little endian, with a byte-order mark).
        let mut bytes = vec![0xFF, 0xFE];
        bytes.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
        std::fs::write(&file, bytes).map_err(|e| format!("{}: {e}", file.display()))?;
        let name = task_name(&user);
        let r = schtasks(&[
            "/Create".as_ref(),
            "/TN".as_ref(),
            name.as_ref(),
            "/XML".as_ref(),
            file.as_os_str(),
            "/F".as_ref(),
        ]);
        let _ = std::fs::remove_file(&file);
        r
    }

    /// Deletes this person's notify task (none is fine).
    ///
    /// # Errors
    /// `schtasks` refused.
    pub fn remove_task() -> Result<(), String> {
        if !task_installed() {
            return Ok(());
        }
        let name = task_name(&user());
        schtasks(&[
            "/Delete".as_ref(),
            "/TN".as_ref(),
            name.as_ref(),
            "/F".as_ref(),
        ])
    }

    /// Whether this person's notify task exists.
    #[must_use]
    pub fn task_installed() -> bool {
        let name = task_name(&user());
        schtasks(&["/Query".as_ref(), "/TN".as_ref(), name.as_ref()]).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn toast_text_is_escaped_and_opens_detent() {
        let x = toast_xml("A & B <x>: 1.0 is ready");
        assert!(x.contains("<text>A &amp; B &lt;x&gt;: 1.0 is ready</text>"));
        assert!(x.contains(r#"activationType="protocol" launch="detent://open""#));
    }

    #[test]
    fn the_task_runs_the_app_unelevated_at_logon_and_every_4_hours() {
        let x = task_xml(
            &PathBuf::from(r"C:\Program Files\Detent & Co\detent-app.exe"),
            r"PC\Ann",
        );
        assert!(x.contains(r"<Command>C:\Program Files\Detent &amp; Co\detent-app.exe</Command>"));
        assert!(x.contains("<Arguments>--notify</Arguments>"));
        assert!(x.contains("<LogonType>InteractiveToken</LogonType>"));
        assert!(x.contains("<RunLevel>LeastPrivilege</RunLevel>"));
        assert!(x.contains("<Interval>PT4H</Interval>"));
        assert!(x.contains(r"<UserId>PC\Ann</UserId>"));
        assert_eq!(task_name(r"Ann <x>"), "Detent notify (Ann x)");
    }
}
