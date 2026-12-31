//! `detent ignored list | add | remove`: devices whose updates are never
//! offered (the app's Settings → Ignored).
//!
//! The settings file holds device **names**, matched exactly, so `add` looks
//! the device up and stores its name as Windows has it. Devices that share a
//! name are ignored together.

use crate::{
    backend::Backend,
    error::CliError,
    human::clean,
    ops,
    sources::{change, current, load},
    views::IgnoredData,
};

fn same(a: &str, b: &str) -> bool {
    a.trim().to_lowercase() == b.trim().to_lowercase()
}

/// `detent ignored list`.
#[must_use]
pub fn list(b: &dyn Backend) -> IgnoredData {
    IgnoredData {
        devices: current(b).ignored,
    }
}

/// The names of this PC's devices that `device` means: the one with that id
/// or exactly that name, else every spelling that differs only in case.
async fn names(b: &dyn Backend, device: &str) -> Result<Vec<String>, CliError> {
    let devices = ops::devices(b).await?;
    // The settings file can't hold a blank name.
    let named = || devices.iter().filter(|d| !d.name.as_str().is_empty());
    let exact = named()
        .find(|d| same(d.instance_id.as_str(), device))
        .or_else(|| named().find(|d| d.name.as_str() == device.trim()));
    if let Some(d) = exact {
        return Ok(vec![d.name.as_str().to_owned()]);
    }
    let mut out: Vec<String> = Vec::new();
    for d in named().filter(|d| same(d.name.as_str(), device)) {
        if !out.iter().any(|n| n == d.name.as_str()) {
            out.push(d.name.as_str().to_owned());
        }
    }
    Ok(out)
}

/// `detent ignored add <device>`: a device name or id from `detent scan`.
///
/// # Errors
/// No such device, or the settings file can't be read or written.
pub async fn add(b: &dyn Backend, device: &str) -> Result<IgnoredData, CliError> {
    // Say so before listing devices if there is no file to change.
    load(b)?;
    let names = names(b, device).await?;
    if names.is_empty() {
        return Err(CliError::not_found(format!(
            "No device is called {:?}. `detent scan` lists the names",
            clean(device)
        )));
    }
    let s = change(b, |s| {
        for n in names {
            if !s.is_ignored(&n) {
                s.ignored.push(n);
            }
        }
        Ok(())
    })?;
    Ok(IgnoredData { devices: s.ignored })
}

/// `detent ignored remove <device>`: a name on the list (the device may be
/// unplugged), or the id of a device that is here.
///
/// # Errors
/// Not on the list, or the settings file can't be read or written.
pub async fn remove(b: &dyn Backend, device: &str) -> Result<IgnoredData, CliError> {
    let (_, s) = load(b)?;
    let mut gone: Vec<String> = if s.is_ignored(device) {
        vec![device.to_owned()]
    } else {
        s.ignored
            .iter()
            .filter(|n| same(n, device) || same(&clean(n), device))
            .cloned()
            .collect()
    };
    if gone.is_empty() {
        // Without a device list it can only be a name, and it isn't one.
        gone = names(b, device).await.unwrap_or_default();
        gone.retain(|n| s.is_ignored(n));
    }
    if gone.is_empty() {
        return Err(CliError::not_found(format!(
            "{:?} is not ignored. `detent ignored list` shows the devices that are",
            clean(device)
        )));
    }
    let s = change(b, |s| {
        s.ignored.retain(|n| !gone.contains(n));
        Ok(())
    })?;
    Ok(IgnoredData { devices: s.ignored })
}
