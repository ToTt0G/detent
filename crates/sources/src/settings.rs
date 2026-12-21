//! The user's settings file, shared by the app and the CLI:
//! `%LOCALAPPDATA%\Detent\settings.json` (elsewhere, for development,
//! `$XDG_CONFIG_HOME/detent/settings.json`). `DETENT_SETTINGS` names another
//! file (tests, portable use).
//!
//! The file is versioned ([`VERSION`]). Unknown fields are ignored and
//! missing ones take their defaults, so older and newer files both load. A
//! file written by a newer Detent is never overwritten by this one
//! ([`Settings::save`] refuses), so going back a version can't lose settings.
//! A file that can't be read or parsed loads as the defaults, with the reason
//! (the caller may say so; it is never fatal).
//!
//! The elevated helper must not trust this file: it lives in a user-writable
//! folder. It only says what the person asked for (which sources to search,
//! which devices to hide), never what is safe to install.

use std::{
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use serde::{Deserialize, Serialize};

/// The format version this build writes.
pub const VERSION: u32 = 1;

/// Largest settings file we read (real ones are a few hundred bytes).
const MAX_SETTINGS_BYTES: u64 = 1024 * 1024;

/// Every setting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Format version of the file this came from ([`VERSION`] when new).
    pub version: u32,
    /// Ask for a restore point before installing.
    pub restore_point: bool,
    /// Check for (and download) app updates in the background, daily.
    pub auto_update: bool,
    /// Where to look for drivers.
    pub sources: SourceSettings,
    /// Device names never offered again (Settings › Ignored).
    pub ignored: Vec<String>,
    /// The paired driver server (`docs/DEPOT.md`), if any.
    pub depot: Option<DepotSettings>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            version: VERSION,
            restore_point: true,
            auto_update: true,
            sources: SourceSettings::default(),
            ignored: Vec::new(),
            depot: None,
        }
    }
}

/// A paired depot. The token lets anything running as this person ask the
/// depot what it offers; the helper keeps its own copy
/// (`%ProgramData%\Detent\depot.json`) and never reads this one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepotSettings {
    /// `http://host:port` (see [`crate::depot::Endpoint`]).
    pub url: String,
    /// Bearer token from pairing.
    pub token: String,
    /// This PC's id at the depot.
    pub device_id: String,
    /// The depot's display name, as it said at pairing. Untrusted text.
    #[serde(default)]
    pub name: String,
    /// Tell the person about new drivers (the scheduled `detent notify`).
    #[serde(default)]
    pub notify: bool,
    /// The source switches as they were before pairing, put back when the
    /// depot is unpaired.
    #[serde(default)]
    pub sources_before: Option<SourceSwitches>,
}

/// The source switches pairing turns off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceSwitches {
    pub catalog: bool,
    pub nvidia: NvidiaChannel,
    pub driver_packs: bool,
    /// Absent in files from before local upstreams: they were on.
    #[serde(default)]
    pub upstreams: UpstreamSwitches,
}

/// Which of the upstreams a depot indexes Detent searches itself
/// ([`crate::upstreams`]). All on by default; pairing a depot turns them
/// off (it searches them for this PC). The catalog and NVIDIA have their
/// own switches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpstreamSwitches {
    /// AMD's Radeon driver feed.
    pub amd: bool,
    /// Intel's Driver & Support Assistant catalog.
    pub intel: bool,
    /// Dell's catalog for this model (Dell PCs only).
    pub dell: bool,
    /// HP's catalog for this model (HP PCs only).
    pub hp: bool,
    /// Lenovo's catalog for this model (Lenovo PCs only).
    pub lenovo: bool,
    /// ASUS's driver lists for this board or laptop (ASUS PCs only).
    pub asus: bool,
    /// SDIO's driver packs, found through its torrent and fetched one
    /// driver at a time when installing.
    pub sdio: bool,
}

impl Default for UpstreamSwitches {
    fn default() -> Self {
        Self::all(true)
    }
}

impl UpstreamSwitches {
    /// Every switch set to `on`.
    #[must_use]
    pub fn all(on: bool) -> Self {
        Self {
            amd: on,
            intel: on,
            dell: on,
            hp: on,
            lenovo: on,
            asus: on,
            sdio: on,
        }
    }

    /// The switch for `name` (`amd`, `intel`, `dell`, `hp`, `lenovo`,
    /// `asus`, `sdio`), if there is one.
    pub fn get_mut(&mut self, name: &str) -> Option<&mut bool> {
        Some(match name {
            "amd" => &mut self.amd,
            "intel" => &mut self.intel,
            "dell" => &mut self.dell,
            "hp" => &mut self.hp,
            "lenovo" => &mut self.lenovo,
            "asus" => &mut self.asus,
            "sdio" => &mut self.sdio,
            _ => return None,
        })
    }

    /// Whether `name` is switched on (unknown names are off).
    #[must_use]
    pub fn on(&self, name: &str) -> bool {
        let mut me = *self;
        me.get_mut(name).is_some_and(|v| *v)
    }
}

/// Which driver sources a scan asks. Windows Update is always asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SourceSettings {
    /// The Microsoft Update Catalog, searched by hardware id.
    pub catalog: bool,
    /// NVIDIA's own driver lookup for GeForce/RTX/Quadro GPUs.
    pub nvidia: NvidiaChannel,
    /// SDIO driver packs in [`SourceSettings::pack_folders`] (the "Driver
    /// packs" switch). Without folders there is nothing to search.
    pub driver_packs: bool,
    /// SDIO folders the person picked (each holds `drivers\` and `indexes\`).
    pub pack_folders: Vec<PathBuf>,
    /// The vendors' and SDIO's catalogs Detent searches itself.
    pub upstreams: UpstreamSwitches,
}

impl Default for SourceSettings {
    fn default() -> Self {
        Self {
            catalog: true,
            nvidia: NvidiaChannel::GameReady,
            driver_packs: true,
            pack_folders: Vec::new(),
            upstreams: UpstreamSwitches::default(),
        }
    }
}

impl SourceSettings {
    /// Whether driver packs are searched: switched on and some folder picked.
    #[must_use]
    pub fn packs_on(&self) -> bool {
        self.driver_packs && !self.pack_folders.is_empty()
    }

    /// The picked pack folders that are not on `trusted`, the elevated
    /// helper's own list (`detent_ipc::files::read_pack_folders`). Scans
    /// still offer their drivers, but the helper installs only from its
    /// list: send the whole picked list with
    /// `HelperClient::set_pack_folders` (the person approves the new
    /// folders in the helper's window) when one is picked.
    #[must_use]
    pub fn untrusted_pack_folders(&self, trusted: &[PathBuf]) -> Vec<PathBuf> {
        let norm = |p: &PathBuf| {
            p.to_string_lossy()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_lowercase()
        };
        self.pack_folders
            .iter()
            .filter(|p| !trusted.iter().any(|t| norm(t) == norm(p)))
            .cloned()
            .collect()
    }
}

/// Which NVIDIA drivers to look for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NvidiaChannel {
    /// Don't ask NVIDIA (Windows Update and the catalog still may offer one).
    Off,
    /// Game Ready drivers.
    #[default]
    GameReady,
    /// Studio drivers.
    Studio,
}

/// Why the settings file could not be used (the defaults were loaded).
#[derive(Debug)]
pub struct LoadProblem {
    pub path: PathBuf,
    pub message: String,
}

impl std::fmt::Display for LoadProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.path.display(), self.message)
    }
}

/// Where the settings file is.
#[must_use]
pub fn default_path() -> Option<PathBuf> {
    let env = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if let Some(p) = env("DETENT_SETTINGS") {
        return Some(p);
    }
    let dir = if cfg!(windows) {
        env("LOCALAPPDATA").map(|d| d.join("Detent"))
    } else {
        env("XDG_CONFIG_HOME")
            .or_else(|| env("HOME").map(|h| h.join(".config")))
            .map(|d| d.join("detent"))
    };
    dir.map(|d| d.join("settings.json"))
}

impl Settings {
    /// Parses a settings document (see the module docs for versions).
    ///
    /// # Errors
    /// The text is not a JSON object of the expected shape.
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        let mut out: Self = serde_json::from_str(s)?;
        if out.version == 0 {
            out.version = VERSION;
        }
        out.ignored.retain(|n| !n.trim().is_empty());
        out.ignored.dedup();
        Ok(out)
    }

    /// The document [`Settings::save`] writes.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut me = self.clone();
        me.version = me.version.max(VERSION);
        serde_json::to_string_pretty(&me).unwrap_or_default() + "\n"
    }

    /// Loads `path`. A missing file is the defaults; an unreadable or broken
    /// one is the defaults plus the problem.
    #[must_use]
    pub fn load(path: &Path) -> (Self, Option<LoadProblem>) {
        let problem = |message: String| LoadProblem {
            path: path.to_owned(),
            message,
        };
        let mut bytes = Vec::new();
        let read = std::fs::File::open(path)
            .and_then(|f| f.take(MAX_SETTINGS_BYTES + 1).read_to_end(&mut bytes));
        match read {
            Ok(_) if bytes.len() as u64 > MAX_SETTINGS_BYTES => (
                Self::default(),
                Some(problem(format!(
                    "settings file exceeds {MAX_SETTINGS_BYTES} bytes"
                ))),
            ),
            Ok(_) => match std::str::from_utf8(&bytes) {
                Ok(s) => match Self::from_json(s) {
                    Ok(me) => (me, None),
                    Err(e) => (Self::default(), Some(problem(e.to_string()))),
                },
                Err(e) => (Self::default(), Some(problem(e.to_string()))),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => (Self::default(), None),
            Err(e) => (Self::default(), Some(problem(e.to_string()))),
        }
    }

    /// Loads the file at [`default_path`] (the defaults if there is none).
    #[must_use]
    pub fn load_default() -> (Self, Option<LoadProblem>) {
        match default_path() {
            Some(p) => Self::load(&p),
            None => (Self::default(), None),
        }
    }

    /// Writes `path` atomically (a temporary file, then a rename), creating
    /// its folder.
    ///
    /// # Errors
    /// The file was written by a newer Detent (left alone), or the write failed.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        if self.version > VERSION {
            return Err(io::Error::other(format!(
                "{} was written by a newer Detent (format {}); not overwriting it",
                path.display(),
                self.version
            )));
        }
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        let stem = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("settings.json");
        let (tmp, mut file) = loop {
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = dir.join(format!(".{stem}.{}.{n}.tmp", std::process::id()));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(f) => break (candidate, f),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        };
        if let Err(e) = file.write_all(self.to_json().as_bytes()) {
            drop(file);
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        drop(file);
        std::fs::rename(&tmp, path).inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })
    }

    /// Saves to [`default_path`].
    ///
    /// # Errors
    /// See [`Settings::save`]; also when there is no settings folder.
    pub fn save_default(&self) -> io::Result<()> {
        let p = default_path().ok_or_else(|| io::Error::other("no settings folder"))?;
        self.save(&p)
    }

    /// Pairs `depot`: the local catalog, NVIDIA, driver-pack and upstream
    /// sources go off (the depot covers them; Settings and `detent sources
    /// enable` can turn them back on) and are remembered for
    /// [`Settings::unpair_depot`]. Windows Update stays on.
    pub fn pair_depot(&mut self, mut depot: DepotSettings) {
        let before = match &self.depot {
            Some(old) => old.sources_before,
            None => Some(SourceSwitches {
                catalog: self.sources.catalog,
                nvidia: self.sources.nvidia,
                driver_packs: self.sources.driver_packs,
                upstreams: self.sources.upstreams,
            }),
        };
        depot.sources_before = before;
        self.sources.catalog = false;
        self.sources.nvidia = NvidiaChannel::Off;
        self.sources.driver_packs = false;
        self.sources.upstreams = UpstreamSwitches::all(false);
        self.depot = Some(depot);
    }

    /// Forgets the depot and puts the source switches back as they were
    /// before pairing.
    pub fn unpair_depot(&mut self) {
        if let Some(b) = self.depot.take().and_then(|d| d.sources_before) {
            self.sources.catalog = b.catalog;
            self.sources.nvidia = b.nvidia;
            self.sources.driver_packs = b.driver_packs;
            self.sources.upstreams = b.upstreams;
        }
    }

    /// Whether a device is on the ignored list (by its name, as shown).
    #[must_use]
    pub fn is_ignored(&self, device_name: &str) -> bool {
        self.ignored.iter().any(|n| n == device_name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_fields_take_defaults_and_unknown_ones_are_ignored() {
        let s = Settings::from_json(
            r#"{"version":1,"restore_point":false,"future":42,"sources":{"nvidia":"studio"}}"#,
        )
        .unwrap();
        assert!(!s.restore_point);
        assert!(s.auto_update);
        assert!(s.sources.catalog);
        assert_eq!(s.sources.nvidia, NvidiaChannel::Studio);
        assert!(s.ignored.is_empty());
    }

    #[test]
    fn round_trips_through_a_file() {
        let dir = std::env::temp_dir().join(format!("detent-settings-{}", std::process::id()));
        let path = dir.join("nested").join("settings.json");
        let mut s = Settings::default();
        s.ignored.push("Logitech USB Receiver".into());
        s.sources.pack_folders.push(PathBuf::from(r"D:\SDIO"));
        s.sources.nvidia = NvidiaChannel::Off;
        s.save(&path).unwrap();
        let (back, problem) = Settings::load(&path);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(problem.is_none());
        assert_eq!(back, s);
        assert!(back.is_ignored("Logitech USB Receiver"));
    }

    #[test]
    fn broken_and_missing_files_load_defaults() {
        let dir = std::env::temp_dir().join(format!("detent-settings-b-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bad = dir.join("settings.json");
        std::fs::write(&bad, "{ not json").unwrap();
        let (s, problem) = Settings::load(&bad);
        let (m, none) = Settings::load(&dir.join("missing.json"));
        let huge = dir.join("huge.json");
        let huge_len = usize::try_from(MAX_SETTINGS_BYTES + 16).unwrap();
        std::fs::write(&huge, vec![b' '; huge_len]).unwrap();
        let (h, h_problem) = Settings::load(&huge);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(s, Settings::default());
        assert!(problem.is_some());
        assert_eq!(m, Settings::default());
        assert!(none.is_none());
        assert_eq!(h, Settings::default());
        assert!(h_problem.is_some());
    }

    #[test]
    fn a_newer_file_is_never_overwritten() {
        let s = Settings::from_json(r#"{"version":99}"#).unwrap();
        let path = std::env::temp_dir().join("detent-never-written.json");
        assert!(s.save(&path).is_err());
        assert!(!path.exists());
    }

    fn depot() -> DepotSettings {
        DepotSettings {
            url: "https://depot:443".into(),
            token: "tok".into(),
            device_id: "pc-1".into(),
            name: "Home".into(),
            notify: true,
            sources_before: None,
        }
    }

    #[test]
    fn pairing_turns_local_sources_off_and_unpairing_puts_them_back() {
        let mut s = Settings::default();
        s.sources.nvidia = NvidiaChannel::Studio;
        s.sources.upstreams.hp = false;
        s.pair_depot(depot());
        assert!(!s.sources.catalog && !s.sources.driver_packs);
        assert_eq!(s.sources.nvidia, NvidiaChannel::Off);
        assert_eq!(s.sources.upstreams, UpstreamSwitches::all(false));
        // The person turns the catalog back on, then pairs again: the
        // switches from before the first pairing are still the ones kept.
        s.sources.catalog = true;
        s.pair_depot(depot());
        let path = std::env::temp_dir().join(format!("detent-depot-{}.json", std::process::id()));
        s.save(&path).unwrap();
        let (mut back, problem) = Settings::load(&path);
        let _ = std::fs::remove_file(&path);
        assert!(problem.is_none());
        assert_eq!(back, s);
        assert_eq!(back.depot.as_ref().unwrap().token, "tok");
        back.unpair_depot();
        assert!(back.depot.is_none());
        assert!(back.sources.catalog && back.sources.driver_packs);
        assert_eq!(back.sources.nvidia, NvidiaChannel::Studio);
        assert!(back.sources.upstreams.amd && !back.sources.upstreams.hp);
        // Pairings from before local upstreams put them back on.
        let mut older = Settings::from_json(
            r#"{"sources":{"catalog":false,"upstreams":{"amd":false}},
                "depot":{"url":"https://d:443","token":"t","device_id":"x",
                "sources_before":{"catalog":true,"nvidia":"off","driver_packs":true}}}"#,
        )
        .unwrap();
        assert!(!older.sources.upstreams.amd && older.sources.upstreams.intel);
        older.unpair_depot();
        assert_eq!(older.sources.upstreams, UpstreamSwitches::all(true));
        // Files from before depots load with none.
        let old = Settings::from_json(r#"{"version":1,"restore_point":true}"#).unwrap();
        assert!(old.depot.is_none());
    }

    #[test]
    fn upstream_switches_by_name() {
        let mut u = UpstreamSwitches::default();
        assert!(u.on("sdio") && !u.on("catalog") && !u.on("nope"));
        *u.get_mut("sdio").unwrap() = false;
        assert!(!u.on("sdio") && !u.sdio);
        assert!(u.get_mut("nvidia").is_none());
    }

    #[test]
    fn packs_need_a_folder() {
        let mut s = SourceSettings::default();
        assert!(!s.packs_on());
        s.pack_folders.push(PathBuf::from("x"));
        assert!(s.packs_on());
        s.driver_packs = false;
        assert!(!s.packs_on());
    }

    #[test]
    fn untrusted_pack_folders_are_the_picked_ones_off_the_helpers_list() {
        let s = SourceSettings {
            pack_folders: vec![PathBuf::from(r"C:\SDIO"), PathBuf::from(r"D:\Packs")],
            ..SourceSettings::default()
        };
        assert_eq!(
            s.untrusted_pack_folders(&[PathBuf::from(r"c:\sdio\")]),
            [PathBuf::from(r"D:\Packs")]
        );
        assert_eq!(s.untrusted_pack_folders(&[]).len(), 2);
    }
}
