//! `detent sources list | enable | disable`: the source switches in the
//! settings file (the app's Settings → Sources).
//!
//! Windows Update is always on; the driver server is on while one is paired
//! (`detent depot`). Pairing turns every other source off and unpairing
//! restores them; `enable` turns one back on while paired.

use detent_sources::{NvidiaChannel, Settings, UpstreamSwitches, upstream_label};

use crate::{
    backend::Backend,
    error::CliError,
    views::{SourceEntry, SourcesData},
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
        sources: entries(&b.settings()),
    }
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
    let path = b.settings_file().ok_or_else(|| {
        CliError::unavailable(
            "With --fake, sources changes the settings file named by DETENT_SETTINGS; \
             set it to try it",
        )
    })?;
    let mut s = match Settings::load(&path) {
        (s, None) => s,
        (_, Some(p)) => {
            return Err(CliError::error(format!(
                "Can't use the settings file ({}). Fix or delete it, then try again.",
                crate::human::clean(&p.to_string())
            )));
        }
    };
    switch(&mut s, name, on)?;
    s.save(&path).map_err(|e| {
        CliError::error(format!(
            "Can't save the settings file {}: {e}",
            path.display()
        ))
    })?;
    Ok(SourcesData {
        sources: entries(&s),
    })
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
