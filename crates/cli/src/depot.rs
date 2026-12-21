//! `detent depot pair | status | unpair` and `detent notify`: the person's
//! own driver server (docs/DEPOT.md).
//!
//! Pairing and unpairing are `detent_sources::depot::pairing`, shared with
//! the app: the depot, then the helper (its own window asks the person to
//! allow a new server), then the settings file. Notifications are a
//! per-user scheduled task running `detent-app.exe --notify`; pairing turns
//! them on when it can set that up.
//!
//! With `--fake`, these change the settings file named by
//! `DETENT_SETTINGS` (and nothing else is touched): the helper's part is
//! simulated unless `--test-helper`, notifications are printed instead of
//! shown, and no task is installed.

use std::path::{Path, PathBuf};

use detent_core::device::Device;
use detent_ipc::DepotLogin;
use detent_sources::{
    DepotSettings, Settings,
    depot::{
        DepotError, Endpoint, PairLink,
        client::Client,
        desktop,
        notify::{self, Ran},
        pairing::{self, PairError},
    },
};

use crate::{
    args::NotifyArgs,
    backend::Backend,
    error::{CliError, Exit},
    views::{DepotData, NotifyData},
};

fn settings_path(b: &dyn Backend) -> Result<PathBuf, CliError> {
    b.settings_file().ok_or_else(|| {
        CliError::unavailable(
            "With --fake, depot and notify change the settings file named by DETENT_SETTINGS; \
             set it to try them",
        )
    })
}

fn data(d: &DepotSettings, notes: Vec<String>) -> DepotData {
    DepotData {
        paired: true,
        url: Some(d.url.clone()),
        name: Some(d.name.clone()).filter(|n| !n.is_empty()),
        device_id: Some(d.device_id.clone()),
        notify: d.notify,
        reachable: None,
        version: None,
        notes,
    }
}

fn depot_error(e: &DepotError) -> CliError {
    let exit = match e {
        DepotError::NotFound(_) => Exit::NotFound,
        _ => Exit::Error,
    };
    CliError {
        exit,
        message: e.to_string(),
    }
}

/// The app next to this exe, which the scheduled task runs.
fn app_exe() -> Result<PathBuf, String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("Can't find detent.exe's folder: {e}"))?
        .with_file_name(desktop::APP_EXE);
    if exe.is_file() {
        Ok(exe)
    } else {
        Err(format!(
            "Notifications need {}, which is missing",
            exe.display()
        ))
    }
}

/// Installs the task (desktop only). `Ok(false)`: not here (`--fake`).
fn install_task(b: &dyn Backend) -> Result<bool, String> {
    if !b.desktop() {
        return Ok(false);
    }
    let exe = app_exe()?;
    // So the toast has a name even for a copy run outside the installer.
    let _ = desktop::register_app_id();
    desktop::install_task(&exe)?;
    Ok(true)
}

fn remove_task(b: &dyn Backend) -> Result<(), String> {
    if b.desktop() {
        desktop::remove_task()?;
    }
    Ok(())
}

/// `detent depot pair`.
///
/// # Errors
/// A bad link, or the depot, the helper or the settings file failed (then
/// nothing is paired).
pub fn pair(b: &dyn Backend, words: &[String]) -> Result<DepotData, CliError> {
    let link = PairLink::parse(&words.join(" ")).map_err(CliError::usage)?;
    let path = settings_path(b)?;
    let set = |l: Option<(&str, &str)>| {
        b.set_depot(l.map(|(url, token)| DepotLogin {
            url: url.to_owned(),
            token: token.to_owned(),
        }))
        .map(drop)
    };
    let paired = pairing::pair(&link, &b.device_name(), &path, &set).map_err(|e| match e {
        PairError::Helper(e) => e,
        PairError::Depot(e) => depot_error(&e),
        PairError::Settings(m) => CliError::error(m),
    })?;
    let mut notes = Vec::new();
    let notify = match install_task(b) {
        Ok(_) => true,
        Err(e) => {
            notes.push(format!("New-driver notifications are off: {e}"));
            false
        }
    };
    let paired = if notify {
        pairing::set_notify(&path, true).map_err(CliError::error)?
    } else {
        paired
    };
    Ok(data(&paired, notes))
}

/// `detent depot status`: the settings file, and whether the depot answers.
///
/// # Errors
/// No settings file here (`--fake` without `DETENT_SETTINGS`).
pub fn status(b: &dyn Backend) -> Result<DepotData, CliError> {
    let path = settings_path(b)?;
    let (settings, problem) = Settings::load(&path);
    let mut notes: Vec<String> = problem.map(|p| p.to_string()).into_iter().collect();
    let Some(d) = settings.depot else {
        return Ok(DepotData {
            notes,
            ..DepotData::default()
        });
    };
    let answer = Endpoint::parse(&d.url)
        .map_err(DepotError::Protocol)
        .and_then(|ep| Client::new(ep, Some(d.token.clone())).status());
    let (reachable, version) = match answer {
        Ok(s) => (true, Some(s.version)),
        Err(e) => {
            notes.push(e.to_string());
            (false, None)
        }
    };
    Ok(DepotData {
        reachable: Some(reachable),
        version,
        ..data(&d, notes)
    })
}

/// `detent depot unpair`.
///
/// # Errors
/// The settings file can't be read or written.
pub fn unpair(b: &dyn Backend) -> Result<DepotData, CliError> {
    let path = settings_path(b)?;
    let set = |l: Option<(&str, &str)>| {
        b.set_depot(l.map(|(url, token)| DepotLogin {
            url: url.to_owned(),
            token: token.to_owned(),
        }))
        .map(drop)
    };
    let u = pairing::unpair(&path, &set).map_err(CliError::error)?;
    let mut notes = u.notes;
    if u.was.is_some()
        && let Err(e) = remove_task(b)
    {
        notes.push(format!("The notification task is still there: {e}"));
    }
    Ok(DepotData {
        url: u.was.map(|d| d.url),
        notes,
        ..DepotData::default()
    })
}

/// `detent notify`, `--install-task`, `--remove-task`.
///
/// # Errors
/// No depot (for the task options), or the depot, the notification or a
/// file failed.
pub fn notify(
    b: &dyn Backend,
    args: &NotifyArgs,
    devices: impl FnOnce() -> Result<Vec<Device>, CliError>,
) -> Result<NotifyData, CliError> {
    let path = settings_path(b)?;
    if args.install_task || args.remove_task {
        let on = args.install_task;
        if on {
            if !b.desktop() {
                return Err(CliError::unavailable(
                    "Scheduled tasks are not changed with --fake or off Windows",
                ));
            }
            pairing::set_notify(&path, true).map_err(CliError::error)?;
            if let Err(e) = install_task(b) {
                let _ = pairing::set_notify(&path, false);
                return Err(CliError::error(e));
            }
        } else {
            remove_task(b).map_err(CliError::error)?;
            // Not paired: nothing to switch off.
            let _ = pairing::set_notify(&path, false);
        }
        return Ok(NotifyData {
            task_installed: Some(b.desktop() && desktop::task_installed()),
            ..NotifyData::default()
        });
    }
    check(b, &path, devices)
}

fn check(
    b: &dyn Backend,
    path: &Path,
    devices: impl FnOnce() -> Result<Vec<Device>, CliError>,
) -> Result<NotifyData, CliError> {
    let (settings, problem) = Settings::load(path);
    if let Some(p) = problem {
        return Err(CliError::error(p.to_string()));
    }
    if !settings.depot.as_ref().is_some_and(|d| d.notify) {
        return Ok(NotifyData::default());
    }
    let devices = devices()?;
    let (target, facts) = b.this_pc();
    let state = path.with_file_name(notify::STATE_FILE);
    let desktop = b.desktop();
    let show = |text: &str| {
        if desktop {
            let _ = desktop::register_app_id();
            desktop::show_toast(text)
        } else {
            Ok(())
        }
    };
    match notify::run(&settings, &devices, &target, &facts, &state, &show) {
        Ok(Ran::Off) => Ok(NotifyData::default()),
        Ok(Ran::Checked(message)) => Ok(NotifyData {
            checked: true,
            shown: desktop && message.is_some(),
            message,
            task_installed: None,
        }),
        Err(e) => Err(CliError::error(e)),
    }
}
