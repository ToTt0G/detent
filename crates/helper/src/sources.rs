//! The helper's own driver sources (real mode).
//!
//! | Kind | Re-resolve a request | Download, verify |
//! |---|---|---|
//! | Windows Update | fresh WUA search | WUA (`detent_wu`) |
//! | Microsoft Update Catalog | the update's details page ([`CatalogLookup`]) | `CatalogSource` |
//! | NVIDIA | NVIDIA's lookup for the requested channel ([`NvidiaLookup`]) | `NvidiaSource` |
//! | Driver packs | scan of the trusted pack folders | `PackSource` ([`TrustedPacks`]) |
//! | Driver server | `GET /v1/offers/{id}`: same hardware id and bundle ([`TrustedDepot`]) | `DepotSource` |
//! | Vendors and SDIO, found by Detent itself | the bundle in the intake folder, by its hash; the candidate from its INF ([`UpstreamIntake`]) | the same, in staging |
//!
//! Every web source runs **without a cache** (a cache in a folder the
//! person can write would let them feed the helper answers) and downloads
//! into the admin-only staging folder (`%ProgramData%\Detent\staging`),
//! where [`crate::packages`] checks the package again right before
//! installing it.
//!
//! **Pack folders** come from the helper's own list
//! (`%ProgramData%\Detent\pack-folders.json`, admin-only to change; see
//! [`crate::pack_folders`]), never from the person's settings file. The
//! packs are still read from there as untrusted input: the needed driver
//! is extracted into staging, and only that copy is verified and
//! installed. Policy and the signature checks decide what is safe.
//!
//! The **driver server** likewise comes from the helper's own, admin-only
//! `%ProgramData%\Detent\depot.json` ([`crate::depot`]).

use std::{path::PathBuf, sync::Arc};

use detent_catalog::{
    CatalogConfig, CatalogSource, NvidiaConfig, NvidiaSource, blocking, error::SourceError,
    nvidia::nvidia_gpu,
};
use detent_core::{
    device::{Candidate, Device, SourceKind},
    source::{Failure, Source},
};
use detent_ipc::InstallItem;
use detent_sdio::matcher::Target;
use futures::{FutureExt, future::BoxFuture};

use crate::{
    depot::TrustedDepot,
    pack_folders::TrustedPacks,
    packages::{BlockingCheck, PackageCheck},
    resolve::ItemLookup,
    upstream_intake::{SharedIntake, UpstreamIntake},
};

/// What the real sources need.
#[derive(Debug, Clone)]
pub struct SourceConfig {
    /// This PC, for matching.
    pub target: Target,
    /// The admin-only staging folder.
    pub staging: PathBuf,
    /// `%ProgramData%\Detent`, where the trusted pack-folder list is.
    pub data_dir: PathBuf,
}

/// The helper's sources, direct lookups and package checks.
pub struct RealSources {
    /// For scans, downloads and verification.
    pub sources: Vec<Arc<dyn Source>>,
    /// For resolving requests by id.
    pub lookups: Vec<Arc<dyn ItemLookup>>,
    /// For re-verifying staged packages before installing.
    pub checks: Vec<Arc<dyn PackageCheck>>,
    /// The driver-pack source, which is also the folder list's store.
    pub packs: Arc<TrustedPacks>,
    /// The driver-server source, which is also the login's store.
    pub depot: Arc<TrustedDepot>,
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

/// Builds every real source: Windows Update, the catalog, NVIDIA, driver
/// packs (from the trusted folders; none until some are added) and the
/// driver server (none until one is set).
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
    let packs = Arc::new(TrustedPacks::open(
        &cfg.data_dir,
        cfg.target.clone(),
        cfg.staging.clone(),
    ));
    sources.push(packs.clone());
    let p = packs.clone();
    checks.push(Arc::new(BlockingCheck::new(
        SourceKind::Pack,
        move |cand, staged| p.verify_package(cand, staged),
    )));
    let depot = Arc::new(TrustedDepot::open(
        &cfg.data_dir,
        cfg.target.clone(),
        cfg.staging.clone(),
    ));
    sources.push(depot.clone());
    let d = depot.clone();
    checks.push(Arc::new(BlockingCheck::new(
        SourceKind::Depot,
        move |cand, staged| d.verify_package(cand, staged),
    )));
    let intake = SharedIntake(Arc::new(UpstreamIntake::new(
        &cfg.data_dir,
        cfg.staging.clone(),
        cfg.target.clone(),
    )));
    sources.push(Arc::new(intake.clone()));
    let i = intake.0.clone();
    checks.push(Arc::new(BlockingCheck::new(
        SourceKind::Upstream,
        move |cand, staged| i.verify_package(cand, staged),
    )));
    RealSources {
        sources,
        lookups: vec![
            Arc::new(CatalogLookup(catalog)),
            Arc::new(NvidiaLookup {
                target: cfg.target.clone(),
            }),
            depot.clone(),
            Arc::new(intake),
        ],
        checks,
        packs,
        depot,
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
