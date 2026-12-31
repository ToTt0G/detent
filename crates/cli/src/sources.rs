//! `detent sources list | enable | disable | nvidia | packs`: the source
//! switches and driver-pack folders in the settings file (the app's
//! Settings → Sources).
//!
//! Windows Update is always on; the driver server is on while one is paired
//! (`detent depot`). Pairing turns every other source off and unpairing
//! restores them; `enable` turns one back on while paired.
//!
//! The elevated helper keeps its own list of driver-pack folders and installs
//! only from those; a folder gets on it when the person approves it in the
//! helper's window. So `packs add` asks the helper first and changes the
//! settings file only after that.

use std::path::{Path, PathBuf};

use detent_ipc::files::{MAX_PACK_FOLDERS, clean_pack_folders, local_folder_ok, same_folder};
use detent_sources::{
    NvidiaChannel, Settings, UpstreamSwitches, settings::VERSION, upstream_label,
};

use crate::{
    backend::{Backend, or_defaults},
    error::CliError,
    human::clean,
    views::{PackFolderJson, PackFoldersData, SourceEntry, SourcesData},
};

/// The vendors and SDIO, in dedupe order (vendors first, SDIO last).
const UPSTREAMS: [&str; 7] = ["amd", "intel", "dell", "hp", "lenovo", "asus", "sdio"];

fn entry(name: &str, label: &str, on: bool, note: Option<String>) -> SourceEntry {
    SourceEntry {
        name: name.into(),
        label: label.into(),
        on,
        note,
        channel: None,
    }
}

/// Every source as `s` has them, in dedupe order.
#[must_use]
pub fn entries(s: &Settings) -> Vec<SourceEntry> {
    let src = &s.sources;
    let paired = s.depot.is_some();
    let mut out = vec![
        entry(
            "windows-update",
            "Windows Update",
            true,
            Some("always on".into()),
        ),
        entry(
            "depot",
            "Your driver server",
            paired,
            Some(if paired {
                "paired; `detent depot unpair` to stop".into()
            } else {
                "not paired; `detent depot pair` to use one".into()
            }),
        ),
        entry("catalog", "Microsoft Update Catalog", src.catalog, None),
        SourceEntry {
            channel: match src.nvidia {
                NvidiaChannel::Off => None,
                NvidiaChannel::GameReady => Some("game_ready".into()),
                NvidiaChannel::Studio => Some("studio".into()),
            },
            ..entry(
                "nvidia",
                "NVIDIA",
                src.nvidia != NvidiaChannel::Off,
                (src.nvidia == NvidiaChannel::Studio).then(|| "Studio drivers".into()),
            )
        },
    ];
    for name in UPSTREAMS {
        let only = match name {
            "dell" | "hp" | "lenovo" | "asus" => Some(format!("{} PCs only", upstream_label(name))),
            "sdio" => Some("drivers are downloaded only to install them".into()),
            _ => None,
        };
        out.push(entry(
            name,
            upstream_label(name),
            src.upstreams.on(name),
            only,
        ));
    }
    out.push(entry(
        "packs",
        "Driver packs",
        src.packs_on(),
        (src.driver_packs && src.pack_folders.is_empty())
            .then(|| "on, but no pack folder is picked".into()),
    ));
    out
}

/// `detent sources list`.
#[must_use]
pub fn list(b: &dyn Backend) -> SourcesData {
    SourcesData {
        sources: entries(&current(b)),
    }
}

/// The settings the list commands show: the file the change commands write,
/// or the backend's own when there is none. Like everywhere else, a broken
/// file is reported on stderr and read as the defaults.
pub(crate) fn current(b: &dyn Backend) -> Settings {
    match b.settings_file() {
        Some(p) => or_defaults(Settings::load(&p)),
        None => b.settings(),
    }
}

/// The settings file and what is in it, to change it.
///
/// # Errors
/// There is no file to change, or it is broken or from a newer Detent (then
/// it is left alone).
pub(crate) fn load(b: &dyn Backend) -> Result<(PathBuf, Settings), CliError> {
    let path = b.settings_file().ok_or_else(|| {
        CliError::unavailable(
            "With --fake, only the settings file named by DETENT_SETTINGS is changed; \
             set it to try this",
        )
    })?;
    match Settings::load(&path) {
        (s, None) if s.version > VERSION => Err(CliError::error(format!(
            "The settings file {} was written by a newer Detent. Update Detent to change it",
            path.display()
        ))),
        (s, None) => Ok((path, s)),
        (_, Some(p)) => Err(CliError::error(format!(
            "Can't use the settings file ({}). Fix or delete it, then try again.",
            clean(&p.to_string())
        ))),
    }
}

/// Loads the settings file, lets `f` change it and saves it. Returns the
/// settings as saved.
///
/// # Errors
/// See [`load`]; also when `f` fails (nothing is saved) or saving does.
pub(crate) fn change(
    b: &dyn Backend,
    f: impl FnOnce(&mut Settings) -> Result<(), CliError>,
) -> Result<Settings, CliError> {
    let (path, mut s) = load(b)?;
    f(&mut s)?;
    s.save(&path).map_err(|e| {
        CliError::error(format!(
            "Can't save the settings file {}: {e}",
            path.display()
        ))
    })?;
    Ok(s)
}

/// Switches `name` in `s`.
///
/// # Errors
/// An unknown name, or one that can't be switched here.
pub fn switch(s: &mut Settings, name: &str, on: bool) -> Result<(), CliError> {
    let name = name.trim().to_ascii_lowercase();
    let src = &mut s.sources;
    match name.as_str() {
        "windows-update" | "wu" => {
            return Err(CliError::usage(
                "Windows Update is always asked; it can't be switched off.",
            ));
        }
        "depot" => {
            return Err(CliError::usage(
                "The driver server is on while paired: `detent depot pair` or `detent depot unpair`.",
            ));
        }
        "catalog" => src.catalog = on,
        "nvidia" => {
            src.nvidia = match (on, src.nvidia) {
                (false, _) => NvidiaChannel::Off,
                (true, NvidiaChannel::Off) => NvidiaChannel::GameReady,
                (true, keep) => keep,
            }
        }
        "packs" => src.driver_packs = on,
        "vendors" => src.upstreams = UpstreamSwitches::all(on),
        other => match src.upstreams.get_mut(other) {
            Some(v) => *v = on,
            None => {
                return Err(CliError::usage(format!(
                    "No source is called {:?}. Names: catalog, nvidia, {}, packs, vendors.",
                    crate::human::clean(other),
                    UPSTREAMS.join(", ")
                )));
            }
        },
    }
    Ok(())
}

/// `detent sources enable | disable <name>`: changes the settings file.
///
/// # Errors
/// An unknown name, or the settings file can't be read or written.
pub fn set(b: &dyn Backend, name: &str, on: bool) -> Result<SourcesData, CliError> {
    let s = change(b, |s| switch(s, name, on))?;
    Ok(SourcesData {
        sources: entries(&s),
    })
}

/// `detent sources nvidia <channel>`: changes the settings file.
///
/// # Errors
/// The settings file can't be read or written.
pub fn set_nvidia(b: &dyn Backend, channel: NvidiaChannel) -> Result<SourcesData, CliError> {
    let s = change(b, |s| {
        s.sources.nvidia = channel;
        Ok(())
    })?;
    Ok(SourcesData {
        sources: entries(&s),
    })
}

// ------------------------------------------------------------ pack folders

fn has(folders: &[PathBuf], folder: &Path) -> bool {
    folders.iter().any(|f| same_folder(f, folder))
}

fn packs_data(b: &dyn Backend, s: &Settings, notes: Vec<String>) -> PackFoldersData {
    let trusted = b.trusted_pack_folders();
    PackFoldersData {
        on: s.sources.packs_on(),
        folders: s
            .sources
            .pack_folders
            .iter()
            .map(|p| PackFolderJson {
                path: p.display().to_string(),
                approved: has(&trusted, p),
            })
            .collect(),
        notes,
    }
}

/// `folder` as typed if it is already a full local path, else from the
/// current folder.
fn absolute(folder: &str) -> PathBuf {
    let p = Path::new(folder);
    if local_folder_ok(p) {
        return p.to_owned();
    }
    std::path::absolute(p).unwrap_or_else(|_| p.to_owned())
}

/// `detent sources packs list`.
#[must_use]
pub fn packs(b: &dyn Backend) -> PackFoldersData {
    packs_data(b, &current(b), Vec::new())
}

/// `detent sources packs add <folder>`: the person approves the folder in the
/// helper's window (unless they already did), then it goes in the settings
/// file and driver packs are switched on. Blocks.
///
/// # Errors
/// Not a folder on this PC, not approved, or the helper or the settings file
/// failed. The settings file is unchanged then.
pub fn add_pack(b: &dyn Backend, folder: &str) -> Result<PackFoldersData, CliError> {
    let Some(folder) = clean_pack_folders([absolute(folder)]).pop() else {
        return Err(CliError::usage(format!(
            "Driver packs must be in a folder on this PC, such as C:\\Drivers \
             (not a network path): {}",
            clean(folder)
        )));
    };
    // Only this PC's own folders can be looked at, not made-up ones.
    if b.desktop() && !folder.is_dir() {
        return Err(CliError::not_found(format!(
            "There is no folder {}",
            folder.display()
        )));
    }
    let (_, s) = load(b)?;
    let picked = &s.sources.pack_folders;
    if !has(picked, &folder) && picked.len() >= MAX_PACK_FOLDERS {
        return Err(CliError::usage(format!(
            "At most {MAX_PACK_FOLDERS} driver-pack folders. Remove one first"
        )));
    }
    if !has(&b.trusted_pack_folders(), &folder) {
        // The whole list, like the app. The helper refuses a list with a
        // path it can't use, so one typed into the file is left out.
        let mut wanted = clean_pack_folders(picked.iter().cloned());
        if !has(&wanted, &folder) {
            wanted.push(folder.clone());
        }
        if !has(&b.set_pack_folders(wanted)?, &folder) {
            return Err(CliError::error(format!(
                "Detent's helper did not keep {}",
                folder.display()
            )));
        }
    }
    // Read again: the window may have been open for a while.
    let s = change(b, |s| {
        if !has(&s.sources.pack_folders, &folder) {
            s.sources.pack_folders.push(folder);
        }
        s.sources.driver_packs = true;
        Ok(())
    })?;
    Ok(packs_data(b, &s, Vec::new()))
}

/// `detent sources packs remove <folder>`: takes it off the settings file,
/// then off the helper's own list if it is there. Removing the last folder
/// switches driver packs off. Blocks.
///
/// A helper that can't be told is a note, not an error: the folder is off the
/// list and no longer searched. Running the command again finishes the job.
///
/// # Errors
/// The folder is on neither list, or nothing could be changed.
pub fn remove_pack(b: &dyn Backend, folder: &str) -> Result<PackFoldersData, CliError> {
    let full = absolute(folder);
    let is_it = |p: &PathBuf| same_folder(p, Path::new(folder)) || same_folder(p, &full);
    let (_, mut s) = load(b)?;
    let trusted = b.trusted_pack_folders();
    let picked = s.sources.pack_folders.iter().any(is_it);
    let approved = trusted.iter().any(is_it);
    if !picked && !approved {
        return Err(CliError::not_found(format!(
            "{} is not on the list. `detent sources packs list` shows the folders",
            clean(folder)
        )));
    }
    if picked {
        s = change(b, |s| {
            s.sources.pack_folders.retain(|p| !is_it(p));
            if s.sources.pack_folders.is_empty() {
                s.sources.driver_packs = false;
            }
            Ok(())
        })?;
    }
    let mut notes = Vec::new();
    if approved {
        // Only what it already has: a removal must not ask to approve others.
        let rest = trusted.into_iter().filter(|p| !is_it(p)).collect();
        if let Err(e) = b.set_pack_folders(rest) {
            if !picked {
                return Err(e);
            }
            notes.push(format!(
                "{} is off your list, but Detent's helper still has it approved ({}). \
                 Run this again to take the approval back.",
                clean(folder),
                e.message.trim_end_matches('.')
            ));
        }
    }
    Ok(packs_data(b, &s, notes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switches_and_names() {
        let mut s = Settings::default();
        let names: Vec<String> = entries(&s).into_iter().map(|e| e.name).collect();
        assert_eq!(
            names,
            [
                "windows-update",
                "depot",
                "catalog",
                "nvidia",
                "amd",
                "intel",
                "dell",
                "hp",
                "lenovo",
                "asus",
                "sdio",
                "packs"
            ]
        );
        switch(&mut s, "SDIO", false).unwrap();
        assert!(!s.sources.upstreams.sdio);
        switch(&mut s, "vendors", false).unwrap();
        assert_eq!(s.sources.upstreams, UpstreamSwitches::all(false));
        switch(&mut s, "intel", true).unwrap();
        assert!(s.sources.upstreams.intel && !s.sources.upstreams.amd);
        s.sources.nvidia = NvidiaChannel::Studio;
        switch(&mut s, "nvidia", true).unwrap();
        assert_eq!(s.sources.nvidia, NvidiaChannel::Studio);
        switch(&mut s, "nvidia", false).unwrap();
        switch(&mut s, "nvidia", true).unwrap();
        assert_eq!(s.sources.nvidia, NvidiaChannel::GameReady);
        assert!(switch(&mut s, "windows-update", false).is_err());
        assert!(switch(&mut s, "depot", true).is_err());
        assert!(switch(&mut s, "acme", true).is_err());
    }
}
