//! `detent notify`: tells the person, with one Windows toast, when their
//! depot has new drivers ready for this PC. The per-user scheduled task
//! ([`super::desktop`]) runs it at logon and every 4 hours as
//! `detent-app.exe --notify` (no console window).
//!
//! 1. Read the inventory (devices, Windows, SMBIOS; no Windows Update
//!    search) and `POST /v1/inventory` if its hash changed since last time.
//! 2. `GET /v1/updates?after=<last generation>&wait=0`.
//! 3. One toast for the offers in `new_since` not mentioned before:
//!    "NVIDIA GeForce GTX 1060: 582.90 is ready", or "3 driver updates are
//!    ready". Clicking it opens Detent (`detent://open`).
//! 4. Remember the generation and what was mentioned in
//!    [`STATE_FILE`] next to the settings file.
//!
//! Nothing is installed: that needs a click in Detent and the helper's
//! confirmation.

use std::path::{Path, PathBuf};

use detent_core::device::Device;
use detent_depot_proto::{Offer, UpstreamKind};
use detent_sdio::matcher::Target;
use detent_wu::system::SystemFacts;
use serde::{Deserialize, Serialize};

use super::{DepotError, Endpoint, client::Client, inventory, source::candidate_for};
use crate::settings::{DepotSettings, Settings};

/// The state file's name (in the settings folder).
pub const STATE_FILE: &str = "notify.json";
/// Most offer ids remembered as mentioned.
const MAX_REMEMBERED: usize = 1000;

/// What the last run saw.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NotifyState {
    /// The depot device id this state is about (pairing again resets it).
    pub device_id: String,
    /// The last generation seen.
    pub generation: u64,
    /// Hash of the last inventory posted.
    pub inventory_hash: Option<String>,
    /// Offer ids already mentioned, oldest first.
    pub notified: Vec<String>,
}

impl NotifyState {
    /// Loads `path`; a missing or broken file is a fresh state.
    #[must_use]
    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .filter(|s| s.len() < 1024 * 1024)
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    /// Writes `path` (a temporary file, then a rename).
    ///
    /// # Errors
    /// The write failed.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
        std::fs::write(&tmp, serde_json::to_vec_pretty(self).unwrap_or_default())?;
        std::fs::rename(&tmp, path).inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })
    }
}

/// Where the state file is: next to the settings file.
#[must_use]
pub fn state_path() -> Option<PathBuf> {
    crate::settings::default_path().map(|p| p.with_file_name(STATE_FILE))
}

/// How a driver's version reads to people: NVIDIA's own numbering
/// (`582.90`) for NVIDIA drivers, else the INF version.
fn version_words(o: &Offer) -> Option<String> {
    let v = o.version?;
    let nvidia = o.upstream == UpstreamKind::Nvidia
        || o.provider
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case("nvidia"));
    Some(
        nvidia
            .then(|| detent_catalog::nvidia::version::NvVersion::from_windows(v))
            .flatten()
            .map_or_else(|| v.to_string(), |n| n.to_string()),
    )
}

/// The toast's one line for `new` offers, or `None` for none.
#[must_use]
pub fn message(new: &[&Offer], devices: &[Device]) -> Option<String> {
    match new {
        [] => None,
        [o] => {
            let name = devices
                .iter()
                .find(|d| d.instance_id == o.device)
                .map_or_else(
                    || detent_core::UntrustedText::new(&o.title),
                    |d| d.name.clone(),
                );
            Some(match version_words(o) {
                Some(v) => format!("{name}: {v} is ready"),
                None => format!("{name}: a new driver is ready"),
            })
        }
        many => Some(format!("{} driver updates are ready", many.len())),
    }
}

/// What one check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// The toast's text, if there is anything new.
    pub message: Option<String>,
    /// The inventory was posted (it changed).
    pub posted_inventory: bool,
    /// The state to save once the toast is shown.
    pub state: NotifyState,
}

/// Steps 1–3 of the module docs (no toast, no file writes).
///
/// # Errors
/// The depot could not be asked.
pub fn check(
    client: &Client,
    depot: &DepotSettings,
    devices: &[Device],
    target: &Target,
    facts: &SystemFacts,
    state: &NotifyState,
) -> Result<Checked, DepotError> {
    let mut state = if state.device_id == depot.device_id {
        state.clone()
    } else {
        NotifyState {
            device_id: depot.device_id.clone(),
            ..NotifyState::default()
        }
    };
    let inv = inventory::build(devices, target, facts);
    let h = inventory::hash(&inv);
    let posted_inventory = state.inventory_hash.as_deref() != Some(h.as_str());
    if posted_inventory {
        client.post_inventory(&inv)?;
        state.inventory_hash = Some(h);
    }
    let r = client.updates(state.generation, 0)?;
    let new: Vec<&Offer> = r
        .ready
        .iter()
        .filter(|o| r.new_since.contains(&o.offer_id))
        .filter(|o| !state.notified.contains(&o.offer_id))
        .filter(|o| candidate_for(o, devices).is_some())
        .collect();
    let message = message(&new, devices);
    state
        .notified
        .extend(new.iter().map(|o| o.offer_id.clone()));
    let excess = state.notified.len().saturating_sub(MAX_REMEMBERED);
    state.notified.drain(..excess);
    state.generation = r.generation;
    Ok(Checked {
        message,
        posted_inventory,
        state,
    })
}

/// What [`run`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ran {
    /// No depot is paired, or notifications are off.
    Off,
    /// Checked; `Some` is what the toast said.
    Checked(Option<String>),
}

/// The whole of `detent notify`: check, show the toast with `show`, save
/// the state at `state_path` (only after the toast was shown, so a failed
/// toast is tried again next time).
///
/// # Errors
/// The depot, the toast or the state file failed (the message says which).
pub fn run(
    settings: &Settings,
    devices: &[Device],
    target: &Target,
    facts: &SystemFacts,
    state_path: &Path,
    show: &dyn Fn(&str) -> Result<(), String>,
) -> Result<Ran, String> {
    let Some(depot) = settings.depot.as_ref().filter(|d| d.notify) else {
        return Ok(Ran::Off);
    };
    let endpoint = Endpoint::parse(&depot.url)?;
    let client = Client::new(endpoint, Some(depot.token.clone()));
    let before = NotifyState::load(state_path);
    let checked =
        check(&client, depot, devices, target, facts, &before).map_err(|e| e.to_string())?;
    if let Some(m) = &checked.message {
        show(m)?;
    }
    checked
        .state
        .save(state_path)
        .map_err(|e| format!("{}: {e}", state_path.display()))?;
    Ok(Ran::Checked(checked.message))
}

#[cfg(test)]
mod tests {
    use detent_core::fake::FakeScenario;
    use detent_depot_proto::Payload;

    use super::*;

    pub(crate) fn offer(devices: &[Device], i: usize, upstream: UpstreamKind, v: &str) -> Offer {
        let d = &devices[i];
        Offer {
            offer_id: format!("{upstream:?}:{i}"),
            upstream,
            device: d.instance_id.clone(),
            hardware_id: d.hardware_ids[0].clone(),
            version: v.parse().ok(),
            date: None,
            provider: Some("NVIDIA".into()),
            class_guid: None,
            title: "Title\u{202e}".into(),
            firmware: false,
            effect: Default::default(),
            payload: Payload::Ready {
                sha256: "ab".repeat(32),
                size_bytes: 10,
            },
        }
    }

    #[test]
    fn messages_name_one_driver_or_count_several() {
        let devices = FakeScenario::prototype().devices;
        let gpu = devices
            .iter()
            .position(|d| d.name.as_str().contains("NVIDIA"))
            .unwrap_or(0);
        let nv = offer(&devices, gpu, UpstreamKind::Nvidia, "32.0.15.8290");
        let name = devices[gpu].name.as_str().to_owned();
        assert_eq!(
            message(&[&nv], &devices).unwrap(),
            format!("{name}: 582.90 is ready")
        );
        let mut other = offer(&devices, 1, UpstreamKind::Sdio, "1.2.3.4");
        other.provider = Some("Intel".into());
        let n1 = devices[1].name.as_str().to_owned();
        assert_eq!(
            message(&[&other], &devices).unwrap(),
            format!("{n1}: 1.2.3.4 is ready")
        );
        other.version = None;
        assert_eq!(
            message(&[&other], &devices).unwrap(),
            format!("{n1}: a new driver is ready")
        );
        assert_eq!(
            message(&[&nv, &other, &nv], &devices).unwrap(),
            "3 driver updates are ready"
        );
        assert_eq!(message(&[], &devices), None);
    }

    #[test]
    fn state_round_trips_and_broken_files_start_fresh() {
        let dir = std::env::temp_dir().join(format!("detent-notify-{}", std::process::id()));
        let p = dir.join(STATE_FILE);
        let s = NotifyState {
            device_id: "pc".into(),
            generation: 7,
            inventory_hash: Some("h".into()),
            notified: vec!["a".into()],
        };
        s.save(&p).unwrap();
        assert_eq!(NotifyState::load(&p), s);
        std::fs::write(&p, "{ nope").unwrap();
        assert_eq!(NotifyState::load(&p), NotifyState::default());
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(NotifyState::load(&p), NotifyState::default());
    }
}
