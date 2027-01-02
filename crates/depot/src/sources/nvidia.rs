//! The **NVIDIA** upstream, on top of `detent_catalog::nvidia`: NVIDIA's own
//! driver lookup by PCI device id (`getDispDrvrByDevid`, what NVIDIA's app
//! asks), for both channels, **Game Ready** and **Studio**.
//!
//! **What is asked.** NVIDIA's lookup answers one device id at a time, so
//! there is nothing to index without a GPU to ask about. Each inventory's
//! NVIDIA display adapters ([`nvidia::nvidia_gpu`]) are looked up as they
//! arrive ([`Indexer::for_inventory`]), and remembered with the PC's
//! Windows build and notebook flag in `work_dir/seen.json`;
//! [`Indexer::refresh`] (daily) asks again for every remembered GPU, so a new
//! driver is found without the PC reporting again. GPUs no inventory has
//! named for [`FORGET_AFTER_DAYS`] are forgotten. Lookups are cached for a
//! day and go one at a time (the catalog crate's limiter): at most two
//! requests per GPU and day.
//!
//! NVIDIA's website lookup (`AjaxDriverService … DriverManualLookup`) also
//! lists data-centre, RTX Enterprise and legacy branches, but it is keyed
//! by NVIDIA's product ids (`psid`/`pfid`), not PCI ids; mapping those
//! needs a table this upstream does not have, so those branches are not
//! indexed.
//!
//! **Offers** are `nvidia:<download id>:<grd|studio>`, one per package and
//! channel, listing `PCI\VEN_10DE&DEV_xxxx` for every GPU it was offered for.
//! Only WHQL, DCH, non-beta packages on `us.download.nvidia.com` are offered.
//! The version is the Windows form of NVIDIA's display version where it is
//! known (`NvVersion::to_windows`, exact for 560–599; unknown otherwise),
//! the date NVIDIA's release date. NVIDIA publishes no hash; the size comes
//! from a HEAD request.
//!
//! **Fetching** downloads the installer to scratch (capped, HTTPS, NVIDIA's
//! host only), requires the size the server announced at indexing time if
//! there was one, and, **on Windows only**, the "NVIDIA Corporation"
//! Authenticode publisher (on Linux there is no `WinVerifyTrust`; the
//! installer is never run either way). Only the installer's
//! `Display.Driver` folder is extracted (the bounded, path-checked 7z
//! reader) and the bundle is cut from the INF in it that lists the offer's
//! ids; the installer is deleted with the scratch folder. The PC verifies
//! the INF's catalog against Microsoft's signature as for every bundle:
//! NVIDIA's own signature is not what makes a driver installable.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{OnceLock, atomic::AtomicBool},
};

use detent_catalog::nvidia::{self, NvidiaConfig, NvidiaSource, parse::NvDriver};
use detent_depot_proto::{Inventory, Provenance, UpstreamKind};
use detent_sdio::matcher::{Arch, Target};
use futures::{FutureExt, future::BoxFuture};
use serde::{Deserialize, Serialize};

use super::catalog::shared::{self, JsonState, Scratch, from_catalog, run_blocking};
use crate::{
    bundle::write_bundle,
    source::{
        Bundle, Ctx, Fetcher, IndexBatch, IndexedOffer, Indexer, OsRange, PayloadRef, SourceError,
    },
};

/// GPUs no inventory has named for this long are no longer asked about.
pub const FORGET_AFTER_DAYS: i64 = 60;
/// Most GPUs remembered (device id × build × notebook).
pub const MAX_SEEN: usize = 256;

/// One GPU a subscriber has, as NVIDIA's lookup is asked about it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct Seen {
    /// PCI device id, 4 upper-case hex digits.
    dev: String,
    /// The PC's Windows build.
    build: i32,
    /// Notebook.
    laptop: bool,
    /// Days since 1970 when an inventory last named it.
    last_seen: i64,
}

/// The NVIDIA upstream.
#[derive(Debug, Default)]
pub struct NvidiaUpstream {
    /// Built on first use (cache in `work_dir`, the depot's user agent).
    source: OnceLock<NvidiaSource>,
}

impl NvidiaUpstream {
    /// A new upstream.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn source(&self, ctx: &Ctx) -> NvidiaSource {
        self.source
            .get_or_init(|| {
                let mut config = NvidiaConfig::new(target(0, false));
                config.cache = Some(ctx.work_dir.join("cache"));
                config.staging = None;
                NvidiaSource::with_net(config, shared::net(ctx))
            })
            .clone()
    }
}

/// An x64 Windows 10/11 target at `build`.
fn target(build: i32, laptop: bool) -> Target {
    Target {
        major: 10,
        minor: 0,
        build,
        arch: Arch::Amd64,
        laptop,
        marker: String::new(),
    }
}

fn today() -> i64 {
    let now = time::OffsetDateTime::now_utc();
    now.unix_timestamp() / 86_400
}

/// The GPUs in `inventory` worth asking NVIDIA about.
fn gpus_of(inventory: &Inventory, day: i64) -> Vec<Seen> {
    if !inventory.target.arch.eq_ignore_ascii_case("amd64") {
        return Vec::new();
    }
    let mut out: Vec<Seen> = inventory
        .devices
        .iter()
        .filter_map(nvidia::nvidia_gpu)
        .map(|(_, dev)| Seen {
            dev: dev.to_ascii_uppercase(),
            build: inventory.target.build,
            laptop: inventory.target.laptop,
            last_seen: day,
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// `seen` with `new` merged in (newest `last_seen` wins), old entries
/// dropped and the list capped (most recently seen kept).
fn merge_seen(mut seen: Vec<Seen>, new: &[Seen], day: i64) -> Vec<Seen> {
    for n in new {
        if let Some(s) = seen
            .iter_mut()
            .find(|s| s.dev == n.dev && s.build == n.build && s.laptop == n.laptop)
        {
            s.last_seen = s.last_seen.max(n.last_seen);
        } else {
            seen.push(n.clone());
        }
    }
    seen.retain(|s| {
        day - s.last_seen <= FORGET_AFTER_DAYS
            && s.dev.len() == 4
            && s.dev.bytes().all(|b| b.is_ascii_hexdigit())
    });
    seen.sort_by(|a, b| b.last_seen.cmp(&a.last_seen).then_with(|| a.cmp(b)));
    seen.truncate(MAX_SEEN);
    seen.sort();
    seen
}

/// One lookup's answer: the device id asked about and the driver.
type Answer = (String, NvDriver);

/// Offers from lookup answers, one per download id and channel.
fn offers(answers: &[Answer], size_of: &dyn Fn(&str) -> Option<u64>) -> Vec<IndexedOffer> {
    // Keyed (download id, studio): the driver and the devices offered it.
    let mut by_pkg: BTreeMap<(u32, bool), (&NvDriver, BTreeSet<String>)> = BTreeMap::new();
    for (dev, d) in answers {
        if !d.whql || !d.dch || d.beta || nvidia::DOWNLOAD_HOSTS.check(&d.url).is_none() {
            continue;
        }
        by_pkg
            .entry((d.id, d.studio))
            .or_insert_with(|| (d, BTreeSet::new()))
            .1
            .insert(dev.clone());
    }
    by_pkg
        .into_iter()
        .map(|((id, studio), (d, devs))| {
            let channel = if studio { "studio" } else { "grd" };
            IndexedOffer {
                offer_id: format!("nvidia:{id}:{channel}"),
                upstream: UpstreamKind::Nvidia,
                hardware_ids: devs
                    .iter()
                    .filter_map(|dev| shared::hwid(&format!("PCI\\VEN_10DE&DEV_{dev}")))
                    .collect(),
                // The package is x64 Windows 10/11 (asked for as such); the
                // INF's own decorations bound the builds, and the PC checks
                // them.
                os: vec![OsRange {
                    arch: "amd64".into(),
                    min_build: 0,
                    max_build: 0,
                }],
                version: d.version.to_windows(None),
                date: d.release_date,
                provider: Some("NVIDIA".into()),
                class_guid: shared::class(shared::DISPLAY_CLASS),
                title: format!("{} {}", d.name, d.version),
                model_titles: Default::default(),
                firmware: false,
                effect: Default::default(),
                name_only_ids: Default::default(),
                score_hint: None,
                payload: PayloadRef {
                    locator: serde_json::json!({
                        "download_id": id,
                        "studio": studio,
                        "version": d.version.to_string(),
                        "url": d.url,
                    }),
                    upstream_bytes: size_of(&d.url),
                    storable: true,
                },
            }
        })
        .collect()
}

/// Asks NVIDIA about every GPU in `gpus`, both channels (blocking).
fn lookup_all(
    source: &NvidiaSource,
    gpus: &[Seen],
    cancel: &AtomicBool,
) -> Result<Vec<IndexedOffer>, SourceError> {
    let mut answers: Vec<Answer> = Vec::new();
    for g in gpus {
        for studio in [false, true] {
            if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(SourceError::Other("cancelled".into()));
            }
            if let Some(d) = source
                .lookup_for(&g.dev, &target(g.build, g.laptop), studio, true)
                .map_err(from_catalog)?
                // The Studio lookup answers Game Ready drivers for GPUs
                // without a Studio branch; keep each in its own channel.
                .filter(|d| d.studio == studio)
            {
                answers.push((g.dev.clone(), d));
            }
        }
    }
    Ok(offers(&answers, &|url| source.installer_size(url)))
}

/// What a fetch needs from an NVIDIA offer's locator.
fn locator(offer: &IndexedOffer) -> Result<String, SourceError> {
    let url = offer
        .payload
        .locator
        .get("url")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| SourceError::BadData(format!("{}: no installer URL", offer.offer_id)))?;
    nvidia::DOWNLOAD_HOSTS.check(url).ok_or_else(|| {
        SourceError::BadData(format!("{}: not an NVIDIA download URL", offer.offer_id))
    })
}

/// Checks the installer's Authenticode publisher where Windows can.
#[cfg(windows)]
fn check_publisher(exe: &std::path::Path) -> Result<(), SourceError> {
    let signer = detent_wu::helper::verify_exe_signer(exe).map_err(|e| {
        SourceError::BadData(format!("NVIDIA installer Authenticode check failed: {e}"))
    })?;
    if !nvidia::is_nvidia_signer(&signer) {
        return Err(SourceError::BadData(format!(
            "NVIDIA installer is signed by {:?} ({:?})",
            signer.subject_cn, signer.subject_o
        )));
    }
    Ok(())
}

/// No `WinVerifyTrust` off Windows: the installer is only unpacked, never
/// run, and the PC verifies the driver's own Microsoft signature.
#[cfg(not(windows))]
#[allow(clippy::unnecessary_wraps, reason = "same signature as on Windows")]
fn check_publisher(_exe: &std::path::Path) -> Result<(), SourceError> {
    Ok(())
}

/// Downloads, checks and slices one NVIDIA offer (blocking).
fn fetch_offer(
    ctx: &Ctx,
    offer: &IndexedOffer,
    cancel: &AtomicBool,
) -> Result<Bundle, SourceError> {
    let url = locator(offer)?;
    let scratch = Scratch::new(ctx, "nvidia")?;
    let exe = scratch.path().join("installer.exe");
    let got = shared::net(ctx)
        .download(
            &url,
            &nvidia::DOWNLOAD_HOSTS,
            &exe,
            nvidia::MAX_INSTALLER_BYTES,
            &|done, total| ctx.progress.report(done, total),
            cancel,
        )
        .map_err(from_catalog)?;
    if let Some(want) = offer.payload.upstream_bytes
        && want != got
    {
        return Err(SourceError::Hash(format!(
            "{url}: {got} bytes, but NVIDIA's server announced {want}"
        )));
    }
    check_publisher(&exe)?;
    let dir = scratch.path().join("x");
    detent_catalog::extract::extract_sfx_folder(
        &exe,
        nvidia::DRIVER_FOLDER,
        &dir,
        &|_, _| {},
        cancel,
    )
    .map_err(from_catalog)?;
    std::fs::remove_file(&exe)?;
    let inf = shared::pick_inf(&dir, &offer.hardware_ids)?.ok_or_else(|| {
        SourceError::BadData(format!(
            "no INF in {} lists the offer's GPUs",
            nvidia::DRIVER_FOLDER
        ))
    })?;
    write_bundle(
        &ctx.shelf_dir,
        &inf,
        &offer.offer_id,
        UpstreamKind::Nvidia,
        Provenance {
            source: url,
            // NVIDIA publishes no hash.
            upstream_sha256: None,
            fetched_at: shared::now_rfc3339(),
        },
    )
}

impl Indexer for NvidiaUpstream {
    fn upstream(&self) -> UpstreamKind {
        UpstreamKind::Nvidia
    }

    fn refresh<'a>(&'a self, ctx: &'a Ctx) -> BoxFuture<'a, Result<IndexBatch, SourceError>> {
        let source = self.source(ctx);
        let state = JsonState::new(ctx, "seen.json");
        run_blocking("depot-nvidia-refresh", move |cancel| {
            let day = today();
            let seen = merge_seen(state.load(), &[], day);
            state.save(&seen)?;
            // Every remembered GPU answered: this is the whole index.
            Ok(IndexBatch {
                offers: lookup_all(&source, &seen, cancel)?,
                replace_all: true,
            })
        })
        .boxed()
    }

    fn for_inventory<'a>(
        &'a self,
        ctx: &'a Ctx,
        inventory: &'a Inventory,
    ) -> BoxFuture<'a, Result<IndexBatch, SourceError>> {
        let source = self.source(ctx);
        let state = JsonState::new(ctx, "seen.json");
        let gpus = gpus_of(inventory, today());
        run_blocking("depot-nvidia-index", move |cancel| {
            if gpus.is_empty() {
                return Ok(IndexBatch::default());
            }
            let seen = merge_seen(state.load(), &gpus, today());
            state.save(&seen)?;
            Ok(IndexBatch {
                offers: lookup_all(&source, &gpus, cancel)?,
                replace_all: false,
            })
        })
        .boxed()
    }
}

impl Fetcher for NvidiaUpstream {
    fn upstream(&self) -> UpstreamKind {
        UpstreamKind::Nvidia
    }

    fn fetch<'a>(
        &'a self,
        ctx: &'a Ctx,
        offer: &'a IndexedOffer,
    ) -> BoxFuture<'a, Result<Bundle, SourceError>> {
        let (ctx, offer) = (ctx.clone(), offer.clone());
        run_blocking("depot-nvidia-fetch", move |cancel| {
            fetch_offer(&ctx, &offer, cancel)
        })
        .boxed()
    }
}

#[cfg(test)]
mod tests {
    use detent_catalog::nvidia::parse::parse_lookup;
    use detent_core::{ids::HardwareId, version::DriverDate};

    use super::*;

    fn date(s: &str) -> Option<DriverDate> {
        DriverDate::parse(s).ok()
    }

    const GRD: &str = r#"{"DriverAttributes":{"ID":280034,"Name":"GeForce Game Ready Driver",
        "Version":"582.78","ReleaseDateTime":"2026-09-30T00:00:00+0000","IsWHQL":1,"IsDC":1,
        "IsCRD":0,"IsBeta":0,
        "DownloadURLAdmin":"https://us.download.nvidia.com/Windows/582.78/582.78-desktop-win10-win11-64bit-international-dch-whql.exe"}}"#;

    fn drv(json: &str) -> NvDriver {
        parse_lookup(json).unwrap().unwrap()
    }

    #[test]
    fn one_offer_per_package_and_channel() {
        let grd = drv(GRD);
        let studio = drv(&GRD
            .replace("280034", "280100")
            .replace("\"IsCRD\":0", "\"IsCRD\":1"));
        let beta = drv(&GRD
            .replace("280034", "9")
            .replace("\"IsBeta\":0", "\"IsBeta\":1"));
        let elsewhere = drv(&GRD
            .replace("280034", "8")
            .replace("us.download.nvidia.com", "evil.example"));
        let answers = vec![
            ("1C03".to_owned(), grd.clone()),
            ("1C02".to_owned(), grd),
            ("1C03".to_owned(), studio),
            ("1C03".to_owned(), beta),
            ("1C03".to_owned(), elsewhere),
        ];
        let o = offers(&answers, &|_| Some(42));
        assert_eq!(o.len(), 2);
        assert_eq!(o[0].offer_id, "nvidia:280034:grd");
        assert_eq!(
            o[0].hardware_ids
                .iter()
                .map(HardwareId::as_str)
                .collect::<Vec<_>>(),
            ["PCI\\VEN_10DE&DEV_1C02", "PCI\\VEN_10DE&DEV_1C03"]
        );
        assert_eq!(o[0].version.unwrap().to_string(), "32.0.15.8278");
        assert_eq!(o[0].date, date("2026-09-30"));
        assert_eq!(o[0].payload.upstream_bytes, Some(42));
        assert_eq!(o[1].offer_id, "nvidia:280100:studio");
        assert_eq!(
            locator(&o[0]).unwrap(),
            "https://us.download.nvidia.com/Windows/582.78/582.78-desktop-win10-win11-64bit-international-dch-whql.exe"
        );
        let mut bad = o[0].clone();
        bad.payload.locator["url"] = "https://example.com/x.exe".into();
        assert!(locator(&bad).is_err());
    }

    #[test]
    fn seen_gpus_merge_expire_and_cap() {
        let s = |dev: &str, build, day| Seen {
            dev: dev.into(),
            build,
            laptop: false,
            last_seen: day,
        };
        let merged = merge_seen(
            vec![s("1C03", 26100, 10), s("2484", 22631, 1)],
            &[s("1C03", 26100, 70), s("ZZZZ", 1, 70)],
            70,
        );
        // 2484 was last named 69 days ago; ZZZZ is not a device id.
        assert_eq!(merged, vec![s("1C03", 26100, 70)]);
        let many: Vec<Seen> = (0..300).map(|i| s(&format!("{i:04X}"), 26100, i)).collect();
        let capped = merge_seen(many, &[], 299);
        assert_eq!(capped.len(), MAX_SEEN.min(61));
    }

    #[test]
    #[ignore = "live: asks NVIDIA's driver lookup"]
    fn live_index() {
        use futures::executor::block_on;
        let (_root, ctx) = shared::live_ctx();
        let up = NvidiaUpstream::new();
        let batch = block_on(up.for_inventory(&ctx, &shared::sample_inventory())).unwrap();
        eprintln!("nvidia (inventory): {} offers", batch.offers.len());
        for o in &batch.offers {
            eprintln!(
                "  {} {:?} {:?} bytes {:?}: {}",
                o.offer_id,
                o.version.map(|v| v.to_string()),
                o.payload.upstream_bytes,
                o.hardware_ids,
                o.title
            );
        }
        let refreshed = block_on(up.refresh(&ctx)).unwrap();
        eprintln!(
            "nvidia (refresh of seen GPUs): {} offers",
            refreshed.offers.len()
        );
        assert!(!batch.offers.is_empty());
        assert_eq!(refreshed.offers, batch.offers);
    }
}
