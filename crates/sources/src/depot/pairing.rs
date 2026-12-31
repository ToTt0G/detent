//! Pairing with a depot and unpairing, shared by the app and the CLI.
//!
//! **Pair** ([`pair`]): `POST /v1/pair` with the one-time code, then the
//! elevated helper is asked to keep the depot (its own window asks the
//! person first), then the settings file gets the depot
//! ([`Settings::pair_depot`]: catalog, NVIDIA and driver packs off). Only
//! when all three worked is the PC paired; otherwise the new token is
//! revoked (`DELETE /v1/device`) and nothing is saved.
//!
//! **Unpair** ([`unpair`]): the token is revoked, the helper forgets the
//! depot and the settings file gets its earlier source switches back. Only
//! the settings file must work: a depot that can't be reached or a helper
//! that can't be asked become notes, since a revoked token is useless.

use std::path::Path;

use detent_core::device::UntrustedText;

use super::{DepotError, Endpoint, PairLink, client::Client};
use crate::settings::{DepotSettings, Settings};

/// Asks the helper to keep a depot, `Some((url, token))`, or to forget
/// it, `None`. `E` is the helper's error.
pub type SetHelper<'a, E> = dyn Fn(Option<(&str, &str)>) -> Result<(), E> + 'a;

/// Why pairing failed. `E` is the helper's error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairError<E> {
    /// The settings file can't be read or written.
    Settings(String),
    /// The depot refused the code or couldn't be reached.
    Depot(DepotError),
    /// The helper didn't keep the depot (declined, unreachable).
    Helper(E),
}

impl<E: std::fmt::Display> std::fmt::Display for PairError<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Settings(m) => f.write_str(m),
            Self::Depot(e) => write!(f, "{e}"),
            Self::Helper(e) => write!(f, "{e}"),
        }
    }
}

fn load(path: &Path) -> Result<Settings, String> {
    match Settings::load(path) {
        (s, None) => Ok(s),
        (_, Some(p)) => Err(format!(
            "Can't use the settings file ({p}). Fix or delete it, then try again."
        )),
    }
}

fn revoke(endpoint: &Endpoint, token: &str) -> Result<(), DepotError> {
    match Client::new(endpoint.clone(), Some(token.to_owned())).unsubscribe() {
        // Already gone: as good as revoked.
        Ok(()) | Err(DepotError::Unauthorized | DepotError::NotFound(_)) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Pairs with `link`'s depot as `device_name` and saves it in the settings
/// file at `settings_path`. `set_helper(Some((url, token)))` asks the helper
/// to keep it, `set_helper(None)` to forget it. Notifications stay off
/// (the caller turns them on once it has set them up). Blocks.
///
/// # Errors
/// See [`PairError`]; nothing is left paired.
pub fn pair<E>(
    link: &PairLink,
    device_name: &str,
    settings_path: &Path,
    set_helper: &SetHelper<'_, E>,
) -> Result<DepotSettings, PairError<E>> {
    let mut settings = load(settings_path).map_err(PairError::Settings)?;
    let answer = Client::new(link.endpoint.clone(), None)
        .pair(&link.code, device_name)
        .map_err(PairError::Depot)?;
    let url = link.endpoint.base();
    if let Err(e) = set_helper(Some((&url, &answer.token))) {
        let _ = revoke(&link.endpoint, &answer.token);
        return Err(PairError::Helper(e));
    }
    let old = settings.depot.clone();
    let new = DepotSettings {
        url,
        token: answer.token.clone(),
        device_id: UntrustedText::new(&answer.device_id).as_str().to_owned(),
        name: UntrustedText::new(&answer.depot_name).as_str().to_owned(),
        notify: false,
        sources_before: None,
    };
    settings.pair_depot(new.clone());
    if let Err(e) = settings.save(settings_path) {
        let _ = revoke(&link.endpoint, &answer.token);
        let _ = match &old {
            Some(o) => set_helper(Some((&o.url, &o.token))),
            None => set_helper(None),
        };
        return Err(PairError::Settings(format!(
            "Couldn't save the settings file {}: {e}",
            settings_path.display()
        )));
    }
    // Paired again: the earlier token is no longer needed.
    if let Some(o) = old.filter(|o| o.token != answer.token)
        && let Ok(ep) = Endpoint::parse(&o.url)
    {
        let _ = revoke(&ep, &o.token);
    }
    Ok(settings.depot.unwrap_or(new))
}

/// What [`unpair`] did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Unpaired {
    /// The depot that was paired, if any.
    pub was: Option<DepotSettings>,
    /// Steps that could not be done, for the person.
    pub notes: Vec<String>,
}

/// Unpairs (see the module docs). Nothing to do if no depot is paired.
/// Blocks.
///
/// # Errors
/// The settings file can't be read or written.
pub fn unpair<E: std::fmt::Display>(
    settings_path: &Path,
    set_helper: &SetHelper<'_, E>,
) -> Result<Unpaired, String> {
    let mut settings = load(settings_path)?;
    let Some(was) = settings.depot.clone() else {
        return Ok(Unpaired::default());
    };
    let mut notes = Vec::new();
    match Endpoint::parse(&was.url) {
        Ok(ep) => {
            if let Err(e) = revoke(&ep, &was.token) {
                notes.push(format!(
                    "The driver server could not be told ({e}); remove this PC there."
                ));
            }
        }
        Err(e) => notes.push(e),
    }
    if let Err(e) = set_helper(None) {
        notes.push(format!(
            "Detent's helper could not forget the driver server ({e}); it can no longer \
             use it once the server has removed this PC."
        ));
    }
    settings.unpair_depot();
    settings.save(settings_path).map_err(|e| {
        format!(
            "Couldn't save the settings file {}: {e}",
            settings_path.display()
        )
    })?;
    Ok(Unpaired {
        was: Some(was),
        notes,
    })
}

/// Turns notifications on or off in the settings file at `settings_path`
/// (the caller installs or removes the scheduled task). Returns the
/// paired depot.
///
/// # Errors
/// No depot is paired, or the settings file can't be read or written.
pub fn set_notify(settings_path: &Path, on: bool) -> Result<DepotSettings, String> {
    let mut settings = load(settings_path)?;
    let depot = settings
        .depot
        .as_mut()
        .ok_or("No driver server is paired.")?;
    depot.notify = on;
    let depot = depot.clone();
    settings.save(settings_path).map_err(|e| {
        format!(
            "Couldn't save the settings file {}: {e}",
            settings_path.display()
        )
    })?;
    Ok(depot)
}
