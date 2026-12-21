//! The helper's own driver sources (real mode).
//!
//! | Kind | Re-resolve a request | Download, verify |
//! |---|---|---|
//! | Windows Update | fresh WUA search | WUA (`detent_wu`) |
//! | Microsoft Update Catalog | the update's details page ([`CatalogLookup`]) | `CatalogSource` |
//! | NVIDIA | NVIDIA's lookup for the requested channel ([`NvidiaLookup`]) | `NvidiaSource` |
//! | Driver packs | scan of the person's pack folders | `PackSource` |
//!
//! Every web source runs **without a cache** (a cache in a folder the
//! person can write would let them feed the helper answers) and downloads
//! into the admin-only staging folder (`%ProgramData%\Detent\staging`),
//! where [`crate::packages`] checks the package again right before
//! installing it.
//!
//! **Pack folders** come from the person's own settings file
//! (`%LOCALAPPDATA%\Detent\settings.json` of the session's user, found
//! through the profile list, see `sys`). That file is user-writable, so it
//! only says *where to look*: only local, absolute folders are used
//! ([`pack_folders_from_json`]), the packs are read from there as
//! untrusted input, the needed driver is extracted into staging, and only
//! that copy is verified and installed. Nothing in the file says what is
//! safe; policy and the signature checks decide that.

use std::{
    path::{Component, Path, PathBuf, Prefix},
    sync::Arc,
};

use detent_catalog::{
    CatalogConfig, CatalogSource, NvidiaConfig, NvidiaSource, blocking, error::SourceError,
    nvidia::nvidia_gpu,
};
use detent_core::{
    device::{Candidate, Device, SourceKind},
    source::{Failure, FailureKind, Source},
};
use detent_ipc::InstallItem;
use detent_sdio::{PackSource, matcher::Target};
use futures::{FutureExt, future::BoxFuture};
use serde::Deserialize;

use crate::{
    packages::{BlockingCheck, PackageCheck},
    resolve::ItemLookup,
};

/// What the real sources need.
#[derive(Debug, Clone)]
pub struct SourceConfig {
    /// This PC, for matching.
    pub target: Target,
    /// The admin-only staging folder.
    pub staging: PathBuf,
    /// The person's driver-pack folders (already filtered).
    pub pack_folders: Vec<PathBuf>,
}

/// The helper's sources, direct lookups and package checks.
pub struct RealSources {
    /// For scans, downloads and verification.
    pub sources: Vec<Arc<dyn Source>>,
    /// For resolving requests by id.
    pub lookups: Vec<Arc<dyn ItemLookup>>,
    /// For re-verifying staged packages before installing.
    pub checks: Vec<Arc<dyn PackageCheck>>,
}

impl std::fmt::Debug for RealSources {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealSources")
            .field(
                "sources",
                &self.sources.iter().map(|s| s.kind()).collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

/// Builds every real source: Windows Update, the catalog, NVIDIA and (when
/// there are folders) driver packs.
#[must_use]
pub fn real(cfg: &SourceConfig) -> RealSources {
    let mut catalog = CatalogConfig::new(cfg.target.clone());
    catalog.cache = None;
    catalog.staging = Some(cfg.staging.clone());
    let catalog = Arc::new(CatalogSource::new(catalog));

    let mut nvidia = NvidiaConfig::new(cfg.target.clone());
    nvidia.cache = None;
    nvidia.staging = Some(cfg.staging.clone());
    let nvidia = Arc::new(NvidiaSource::new(nvidia));

    let mut sources: Vec<Arc<dyn Source>> = vec![
        Arc::new(detent_wu::WindowsUpdateSource::default()),
        catalog.clone(),
        nvidia.clone(),
    ];
    let c = catalog.clone();
    let n = nvidia.clone();
    let mut checks: Vec<Arc<dyn PackageCheck>> = vec![
        Arc::new(BlockingCheck::new(
            SourceKind::Catalog,
            move |cand, staged| {
                c.verify_package(cand, staged)
                    .map(|v| v.package)
                    .map_err(SourceError::into_failure)
            },
        )),
        Arc::new(BlockingCheck::new(
            SourceKind::Nvidia,
            move |cand, staged| {
                n.verify_package(cand, staged)
                    .map(|v| v.package)
                    .map_err(SourceError::into_failure)
            },
        )),
    ];
    if !cfg.pack_folders.is_empty() {
        let packs = Arc::new(
            PackSource::new(cfg.pack_folders.clone(), cfg.target.clone())
                .with_staging(cfg.staging.clone()),
        );
        sources.push(packs.clone());
        checks.push(Arc::new(BlockingCheck::new(
            SourceKind::Pack,
            move |cand, staged| {
                packs
                    .verify_package(cand, staged)
                    .map_err(|e| e.into_failure(FailureKind::Verification))
            },
        )));
    }
    RealSources {
        sources,
        lookups: vec![
            Arc::new(CatalogLookup(catalog)),
            Arc::new(NvidiaLookup {
                target: cfg.target.clone(),
            }),
        ],
        checks,
    }
}

/// Catalog items by update id ([`CatalogSource::resolve_update`]).
#[derive(Debug)]
pub struct CatalogLookup(pub Arc<CatalogSource>);

impl ItemLookup for CatalogLookup {
    fn kind(&self) -> SourceKind {
        SourceKind::Catalog
    }

    fn lookup<'a>(
        &'a self,
        items: &'a [InstallItem],
        devices: &'a [Device],
    ) -> BoxFuture<'a, Result<Vec<Candidate>, Failure>> {
        let updates: Vec<_> = items
            .iter()
            .filter_map(|i| match i {
                InstallItem::InstallCatalogDriver { update_id } => Some(update_id.clone()),
                _ => None,
            })
            .collect();
        let (src, devices) = (self.0.clone(), devices.to_vec());
        blocking::run("detent-catalog-lookup", move |_| {
            let mut out = Vec::new();
            for u in &updates {
                out.extend(src.resolve_update(u, &devices)?);
            }
            Ok(out)
        })
        .map(|r| r.map_err(SourceError::into_failure))
        .boxed()
    }
}

/// NVIDIA items: NVIDIA's lookup for each NVIDIA GPU, on the channel
/// (Game Ready or Studio) the item names.
#[derive(Debug)]
pub struct NvidiaLookup {
    /// This PC.
    pub target: Target,
}

impl ItemLookup for NvidiaLookup {
    fn kind(&self) -> SourceKind {
        SourceKind::Nvidia
    }

    fn lookup<'a>(
        &'a self,
        items: &'a [InstallItem],
        devices: &'a [Device],
    ) -> BoxFuture<'a, Result<Vec<Candidate>, Failure>> {
        let mut channels: Vec<bool> = items
            .iter()
            .filter_map(|i| match i {
                InstallItem::InstallNvidiaDriver { studio, .. } => Some(*studio),
                _ => None,
            })
            .collect();
        channels.sort_unstable();
        channels.dedup();
        let gpus: Vec<Device> = devices
            .iter()
            .filter(|d| nvidia_gpu(d).is_some())
            .cloned()
            .collect();
        let target = self.target.clone();
        blocking::run("detent-nvidia-lookup", move |_| {
            let mut out = Vec::new();
            for studio in channels {
                let mut cfg = NvidiaConfig::new(target.clone());
                cfg.cache = None;
                cfg.studio = studio;
                let src = NvidiaSource::new(cfg);
                for d in &gpus {
                    out.extend(src.scan_device(d)?);
                }
            }
            Ok(out)
        })
        .map(|r| r.map_err(SourceError::into_failure))
        .boxed()
    }
}

/// Most bytes of a settings file the helper reads.
pub const MAX_SETTINGS_BYTES: usize = 256 * 1024;

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct UserSettings {
    sources: UserSources,
}

#[derive(Debug, Deserialize)]
#[serde(default)]
struct UserSources {
    driver_packs: bool,
    pack_folders: Vec<PathBuf>,
}

impl Default for UserSources {
    fn default() -> Self {
        Self {
            driver_packs: true,
            pack_folders: Vec::new(),
        }
    }
}

/// Whether `p` is a plain local folder path: `X:\...`, absolute, with no
/// `..`, not a UNC, device (`\\.\`) or verbatim (`\\?\`) path. Network
/// folders are refused: their content can change between check and use
/// in ways an admin-only copy does not fix (it is copied first anyway), and
/// reading them as SYSTEM-level admin is not what anyone expects.
#[must_use]
pub fn local_folder_ok(p: &Path) -> bool {
    let s = p.to_string_lossy();
    let b = s.as_bytes();
    let drive = b.len() >= 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b[2] == b'\\' || b[2] == b'/');
    if !drive || s.len() > 260 {
        return false;
    }
    // On Windows also check what the path parser sees.
    let parsed_ok = p.components().all(|c| match c {
        Component::Prefix(px) => matches!(px.kind(), Prefix::Disk(_)),
        Component::ParentDir => false,
        Component::RootDir | Component::CurDir | Component::Normal(_) => true,
    });
    parsed_ok && !s.split(['\\', '/']).any(|part| part == "..")
}

/// The pack folders the person picked, from their settings file's text:
/// none if driver packs are off, the file can't be parsed, or for every
/// folder that is not [`local_folder_ok`]. At most 16.
#[must_use]
pub fn pack_folders_from_json(text: &str) -> Vec<PathBuf> {
    if text.len() > MAX_SETTINGS_BYTES {
        return Vec::new();
    }
    let Ok(s) = serde_json::from_str::<UserSettings>(text) else {
        return Vec::new();
    };
    if !s.sources.driver_packs {
        return Vec::new();
    }
    let mut out: Vec<PathBuf> = Vec::new();
    for p in s.sources.pack_folders {
        if local_folder_ok(&p) && !out.contains(&p) {
            out.push(p);
        }
        if out.len() == 16 {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_local_absolute_folders() {
        for ok in [r"C:\SDIO", r"D:\drivers\SDIO_1.15", "E:/packs"] {
            assert!(local_folder_ok(Path::new(ok)), "{ok}");
        }
        for bad in [
            r"\\server\share\SDIO",
            r"\\?\C:\SDIO",
            r"\\.\C:\SDIO",
            r"C:\SDIO\..\Windows",
            r"SDIO",
            r"C:SDIO",
            "",
            "/home/x",
        ] {
            assert!(!local_folder_ok(Path::new(bad)), "{bad}");
        }
    }

    #[test]
    fn pack_folders_from_settings() {
        let j = r#"{"version":1,"sources":{"driver_packs":true,
            "pack_folders":["C:\\SDIO","\\\\nas\\SDIO","C:\\SDIO","D:\\x\\..\\y"]},"unknown":1}"#;
        assert_eq!(pack_folders_from_json(j), vec![PathBuf::from(r"C:\SDIO")]);
        let off = r#"{"sources":{"driver_packs":false,"pack_folders":["C:\\SDIO"]}}"#;
        assert!(pack_folders_from_json(off).is_empty());
        assert!(pack_folders_from_json("not json").is_empty());
        assert!(pack_folders_from_json("{}").is_empty());
    }
}
