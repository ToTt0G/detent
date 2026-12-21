//! The session user's driver-pack folders, from their own settings file.
//!
//! The helper runs as an administrator, so `%LOCALAPPDATA%` is not the
//! person's. Their profile folder comes from
//! `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\<SID>`
//! (`ProfileImagePath`), and the settings file is
//! `<profile>\AppData\Local\Detent\settings.json` (a redirected
//! `LOCALAPPDATA` is not followed). The file is user-writable and read as
//! untrusted text; only local folder paths are taken from it
//! ([`crate::sources::pack_folders_from_json`]).

use std::{io::Read as _, path::PathBuf};

use windows::{
    Win32::{
        Foundation::ERROR_SUCCESS,
        System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW},
    },
    core::HSTRING,
};

use crate::sources::{MAX_SETTINGS_BYTES, pack_folders_from_json};

/// Whether `sid` looks like a SID string (`S-1-5-21-…`).
fn sid_ok(sid: &str) -> bool {
    sid.len() < 200
        && sid.starts_with("S-1-")
        && sid
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
}

/// The profile folder of `sid`, if Windows has one.
fn profile_dir(sid: &str) -> Option<PathBuf> {
    if !sid_ok(sid) {
        return None;
    }
    let key = HSTRING::from(format!(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}"
    ));
    let name = HSTRING::from("ProfileImagePath");
    let mut buf = vec![0u16; 1024];
    let mut size = u32::try_from(buf.len() * 2).ok()?;
    // SAFETY: the buffer is `size` bytes; key and value names are
    // NUL-terminated. RRF_RT_REG_SZ also accepts REG_EXPAND_SZ and expands it.
    let r = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &key,
            &name,
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&raw mut size),
        )
    };
    if r != ERROR_SUCCESS {
        return None;
    }
    let len = (size as usize / 2).min(buf.len());
    let s = String::from_utf16_lossy(&buf[..len]);
    let s = s.trim_end_matches('\0');
    (!s.is_empty()).then(|| PathBuf::from(s))
}

/// The pack folders the user of `sid` picked (none if anything is off).
#[must_use]
pub fn user_pack_folders(sid: &str) -> Vec<PathBuf> {
    let Some(profile) = profile_dir(sid) else {
        return Vec::new();
    };
    let path = profile
        .join("AppData")
        .join("Local")
        .join("Detent")
        .join("settings.json");
    let Ok(f) = std::fs::File::open(&path) else {
        return Vec::new();
    };
    let mut text = String::new();
    let limit = u64::try_from(MAX_SETTINGS_BYTES).unwrap_or(u64::MAX) + 1;
    if f.take(limit).read_to_string(&mut text).is_err() {
        return Vec::new();
    }
    pack_folders_from_json(&text)
}
