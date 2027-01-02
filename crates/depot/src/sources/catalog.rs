//! The **Microsoft Update Catalog** upstream (catalog.update.microsoft.com),
//! on top of `detent_catalog::mucat`, which the PC's own catalog source uses.
//!
//! **Indexing is on demand** ([`Indexer::for_inventory`]); the catalog has
//! no bulk export, so [`Indexer::refresh`] has nothing to do. For each
//! device, its hardware and compatible ids are searched most specific first
//! (`mucat::queries`, at most three), and the first search that yields a
//! matching driver ends that device, as on the PC. For each search, the
//! newest driver rows for a Windows 10/11 product (at most
//! [`MAX_DETAILS_PER_QUERY`]) have their details page read; every update
//! whose details list one of the device's ids becomes an offer. Searches
//! are cached for 24 h and details pages for a month in `work_dir/cache`
//! (`detent_catalog::cache`), so each hardware id is searched at most once a
//! day however many PCs report it. Requests go one at a time, at most one a
//! second ([`limiter`]).
//!
//! **Offers** are `catalog:<update guid>`. They carry the details page's
//! hardware ids, `DriverVer` version and date, provider and architectures;
//! the lowest first build of its products (`mucat::products`) as the OS
//! range; and the extension class when the catalog's driver class is
//! `Extension` (the same detection as the PC's source). Titles are
//! untrusted text and are stored as such.
//!
//! **Fetching** asks the catalog again (never a cache) for the update's
//! download link, accepts exactly one `.cab` on Microsoft's download hosts
//! (`mucat::DOWNLOAD_HOSTS`), downloads it to scratch, requires the SHA-256
//! the catalog publishes, extracts it with the bounded, path-checked CAB
//! extractor and cuts the bundle from the INF that lists the most of the
//! offer's ids ([`shared::pick_inf`]).

pub(crate) mod shared;

use std::{
    collections::HashSet,
    sync::{OnceLock, atomic::AtomicBool},
    time::Duration,
};

use detent_catalog::{
    error::SourceError as CatalogError,
    mucat::{self, CatalogConfig, CatalogSource, parse::Details, products},
    net::Limiter,
};
use detent_core::{Device, UpdateId, ids::HardwareId};
use detent_depot_proto::{Inventory, Provenance, UpstreamKind};
use detent_sdio::matcher::{Arch, Target};
use futures::{FutureExt, future::BoxFuture};

use self::shared::{Scratch, from_catalog, run_blocking};
use crate::{
    bundle::write_bundle,
    source::{
        Bundle, Ctx, Fetcher, IndexBatch, IndexedOffer, Indexer, OsRange, PayloadRef, SourceError,
    },
};

/// Ids searched per device (most specific first).
pub const MAX_QUERIES_PER_DEVICE: usize = 3;
/// Details pages read per search.
pub const MAX_DETAILS_PER_QUERY: usize = 6;
/// Searches plus details pages per inventory, cached answers included.
pub const MAX_PAGES_PER_INVENTORY: usize = 1500;

/// One request at a time, a second apart: what a server indexing for
/// several PCs asks of the catalog.
#[must_use]
pub fn limiter() -> Limiter {
    Limiter::new(1, Duration::from_secs(1))
}

/// The Microsoft Update Catalog as an upstream.
#[derive(Debug, Default)]
pub struct CatalogUpstream {
    /// Built on first use, from the first context (its cache folder and
    /// user agent); one per depot, so the limiter is shared.
    source: OnceLock<CatalogSource>,
}

impl CatalogUpstream {
    /// A new upstream.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn source(&self, ctx: &Ctx) -> CatalogSource {
        self.source
            .get_or_init(|| {
                // Only search, details and download links are used: the
                // config's target is the PC-side scan's and plays no part.
                let target = Target {
                    major: 10,
                    minor: 0,
                    build: 0,
                    arch: Arch::Amd64,
                    laptop: false,
                    marker: String::new(),
                };
                let mut config = CatalogConfig::new(target);
                config.cache = Some(ctx.work_dir.join("cache"));
                config.staging = None;
                CatalogSource::with_net_and_limiter(config, shared::net(ctx), limiter())
            })
            .clone()
    }
}

/// The `amd64`/`x86`/`arm64` name for a catalog architecture.
fn arch_name(catalog: &str) -> Option<&'static str> {
    match catalog.trim().to_ascii_uppercase().as_str() {
        "AMD64" | "X64" => Some("amd64"),
        "X86" => Some("x86"),
        "ARM64" => Some("arm64"),
        _ => None,
    }
}

/// The offer for update `update`, from its details page and search row
/// facts (title, version, size), or `None` if it is not a Windows 10/11
/// driver for an architecture we know.
fn offer(
    update: &UpdateId,
    row_title: &str,
    row_version: Option<detent_core::version::DriverVersion>,
    row_size: Option<u64>,
    det: &Details,
) -> Option<IndexedOffer> {
    if !det.classification.starts_with("Drivers") || det.hardware_ids.is_empty() {
        return None;
    }
    // Every client product is "… and later": the lowest first build is
    // where the update starts to apply.
    let min_build = det
        .products
        .iter()
        .filter_map(|p| products::first_build(p))
        .min()?;
    let mut archs: Vec<&str> = det
        .architectures
        .iter()
        .filter_map(|a| arch_name(a))
        .collect();
    archs.sort_unstable();
    archs.dedup();
    if archs.is_empty() {
        return None;
    }
    let class = det.driver_class.as_deref().map(str::trim).unwrap_or("");
    let title = if det.title.is_empty() {
        row_title.to_owned()
    } else {
        det.title.clone()
    };
    Some(IndexedOffer {
        offer_id: format!("catalog:{update}"),
        upstream: UpstreamKind::Catalog,
        hardware_ids: det.hardware_ids.clone(),
        os: archs
            .into_iter()
            .map(|arch| OsRange {
                arch: arch.into(),
                min_build: i32::try_from(min_build).unwrap_or(i32::MAX),
                max_build: 0,
            })
            .collect(),
        version: det.version.or(row_version),
        date: det.version_date,
        provider: det.provider.clone(),
        // Policy reads the class GUID: a storage class keeps the driver off
        // a depot (Windows Update only).
        class_guid: if class.eq_ignore_ascii_case("Extension") {
            shared::class(shared::EXTENSION_CLASS)
        } else {
            inf_class(&title).and_then(|row| shared::class(row.guid))
        },
        title,
        model_titles: Default::default(),
        firmware: class.eq_ignore_ascii_case("Firmware") || det.classification.contains("Firmware"),
        effect: Default::default(),
        name_only_ids: Default::default(),
        score_hint: None,
        payload: PayloadRef {
            locator: serde_json::json!({ "update_id": update.as_str() }),
            upstream_bytes: row_size,
            storable: true,
        },
    })
}

/// The INF setup class a catalog title names.
///
/// The details page's "Driver Class" is the catalog's own grouping
/// (`OtherHardware`, `Video`, `Sound`, `Storage`): Intel's VMD driver, a
/// SCSIAdapter driver, is `OtherHardware`. The title carries the INF's
/// class: `Intel Corporation - SCSIAdapter - 20.2.4.1019`,
/// `AMD - HDC - 3/19/2015 12:00:00 AM - 1.3.1.276`, or
/// `Advanced Micro Devices, Inc. SCSIAdapter Driver Update (9.5.0.201)`.
fn inf_class(title: &str) -> Option<&'static detent_core::category::ClassInfo> {
    let name = match title.split_once(" - ") {
        Some((_, rest)) => rest.split(" - ").next()?,
        None => title.split_once(" Driver Update")?.0.rsplit(' ').next()?,
    };
    detent_core::category::class_info(None, Some(name.trim()))
}

/// The update a catalog offer's payload names.
fn update_of(offer: &IndexedOffer) -> Result<UpdateId, SourceError> {
    offer
        .payload
        .locator
        .get("update_id")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| UpdateId::new(s).ok())
        .ok_or_else(|| SourceError::BadData(format!("{}: no update id", offer.offer_id)))
}

/// Indexes one inventory (blocking).
fn index_inventory(
    source: &CatalogSource,
    devices: &[Device],
    cancel: &AtomicBool,
) -> Result<Vec<IndexedOffer>, SourceError> {
    let mut offers = Vec::new();
    let mut searched: HashSet<HardwareId> = HashSet::new();
    let mut detailed: HashSet<UpdateId> = HashSet::new();
    let mut pages = 0usize;
    'devices: for d in devices {
        let ids: HashSet<&HardwareId> = d.hardware_ids.iter().chain(&d.compatible_ids).collect();
        for q in mucat::queries(d, MAX_QUERIES_PER_DEVICE) {
            if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(SourceError::Other("cancelled".into()));
            }
            // Another device with the same id was searched in this run:
            // its offers are in already.
            if !searched.insert(q.clone()) {
                continue 'devices;
            }
            if pages >= MAX_PAGES_PER_INVENTORY {
                break 'devices;
            }
            pages += 1;
            let page = match source.search(q.as_str()) {
                Ok(p) => p,
                // A search the catalog leaves unanswered is skipped.
                Err(CatalogError::Unexpected { message, .. })
                    if message.starts_with(mucat::parse::UNANSWERED) =>
                {
                    continue;
                }
                Err(e) => return Err(from_catalog(e)),
            };
            let mut rows: Vec<_> = page
                .rows
                .iter()
                .filter(|r| r.classification.starts_with("Drivers"))
                .filter(|r| {
                    r.products
                        .iter()
                        .any(|p| products::first_build(p).is_some())
                })
                .collect();
            // Newest version first (unknown last), then the newest upload.
            rows.sort_by(|a, b| {
                (b.version.is_some(), b.version, b.last_updated).cmp(&(
                    a.version.is_some(),
                    a.version,
                    a.last_updated,
                ))
            });
            let mut found = false;
            for row in rows.into_iter().take(MAX_DETAILS_PER_QUERY) {
                if !detailed.insert(row.update_id.clone()) || pages >= MAX_PAGES_PER_INVENTORY {
                    continue;
                }
                pages += 1;
                let det = match source.details(&row.update_id) {
                    Ok(det) => det,
                    // One missing or broken details page is skipped, as on
                    // the PC; the catalog being down is not.
                    Err(CatalogError::Http { status, .. }) if status != 429 && status != 503 => {
                        continue;
                    }
                    Err(e) => return Err(from_catalog(e)),
                };
                if !det.hardware_ids.iter().any(|id| ids.contains(id)) {
                    continue;
                }
                if let Some(o) = offer(
                    &row.update_id,
                    &row.title,
                    row.version,
                    row.size_bytes,
                    &det,
                ) {
                    offers.push(o);
                    found = true;
                }
            }
            if found {
                continue 'devices;
            }
        }
    }
    Ok(offers)
}

/// Downloads, checks, extracts and slices one catalog update (blocking).
fn fetch_update(
    source: &CatalogSource,
    ctx: &Ctx,
    offer: &IndexedOffer,
    cancel: &AtomicBool,
) -> Result<Bundle, SourceError> {
    let update = update_of(offer)?;
    let files = source.download_files(&update).map_err(from_catalog)?;
    let cabs: Vec<_> = files
        .iter()
        .filter(|f| {
            let path = f.url.split(['?', '#']).next().unwrap_or("");
            path.to_ascii_lowercase().ends_with(".cab")
        })
        .collect();
    let [file] = cabs[..] else {
        return Err(SourceError::BadData(format!(
            "update {update} has {} cab files, expected one",
            cabs.len()
        )));
    };
    // No published hash, nothing ties the bytes to the update: refuse.
    let want = file.sha256.ok_or_else(|| {
        SourceError::BadData(format!(
            "the catalog published no SHA-256 for update {update}"
        ))
    })?;
    let url = mucat::DOWNLOAD_HOSTS
        .check(&file.url)
        .ok_or_else(|| from_catalog(CatalogError::NotAllowed(file.url.clone())))?;
    let scratch = Scratch::new(ctx, "catalog")?;
    let cab = scratch.path().join("package.cab");
    shared::net(ctx)
        .download(
            &url,
            &mucat::DOWNLOAD_HOSTS,
            &cab,
            mucat::MAX_PACKAGE_BYTES,
            &|done, total| ctx.progress.report(done, total),
            cancel,
        )
        .map_err(from_catalog)?;
    let (sha256, _) = shared::hash_file(&cab)?;
    if sha256 != hex::encode(want) {
        return Err(SourceError::Hash(url));
    }
    let dir = scratch.path().join("x");
    detent_catalog::extract::extract_cab(&cab, &dir, &|_, _| {}, cancel).map_err(from_catalog)?;
    std::fs::remove_file(&cab)?;
    let inf = shared::pick_inf(&dir, &offer.hardware_ids)?.ok_or_else(|| {
        SourceError::BadData(format!(
            "no INF in update {update} lists any of the offer's hardware ids"
        ))
    })?;
    write_bundle(
        &ctx.shelf_dir,
        &inf,
        &offer.offer_id,
        UpstreamKind::Catalog,
        Provenance {
            source: url,
            upstream_sha256: Some(sha256),
            fetched_at: shared::now_rfc3339(),
        },
    )
}

impl Indexer for CatalogUpstream {
    fn upstream(&self) -> UpstreamKind {
        UpstreamKind::Catalog
    }

    fn refresh<'a>(&'a self, _ctx: &'a Ctx) -> BoxFuture<'a, Result<IndexBatch, SourceError>> {
        // Searchable only by hardware id: everything happens on demand.
        futures::future::ready(Ok(IndexBatch::default())).boxed()
    }

    fn for_inventory<'a>(
        &'a self,
        ctx: &'a Ctx,
        inventory: &'a Inventory,
    ) -> BoxFuture<'a, Result<IndexBatch, SourceError>> {
        let source = self.source(ctx);
        let devices = inventory.devices.clone();
        run_blocking("depot-catalog-index", move |cancel| {
            Ok(IndexBatch {
                offers: index_inventory(&source, &devices, cancel)?,
                replace_all: false,
            })
        })
        .boxed()
    }
}

impl Fetcher for CatalogUpstream {
    fn upstream(&self) -> UpstreamKind {
        UpstreamKind::Catalog
    }

    fn fetch<'a>(
        &'a self,
        ctx: &'a Ctx,
        offer: &'a IndexedOffer,
    ) -> BoxFuture<'a, Result<Bundle, SourceError>> {
        let source = self.source(ctx);
        let (ctx, offer) = (ctx.clone(), offer.clone());
        run_blocking("depot-catalog-fetch", move |cancel| {
            fetch_update(&source, &ctx, &offer, cancel)
        })
        .boxed()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn details(classification: &str, products: &[&str], archs: &[&str]) -> Details {
        Details {
            title: "Realtek Semiconductor Corp. - MEDIA - 6.0.9126.1".into(),
            architectures: archs.iter().map(|s| (*s).to_owned()).collect(),
            products: products.iter().map(|s| (*s).to_owned()).collect(),
            classification: classification.into(),
            provider: Some("Realtek Semiconductor Corp.".into()),
            driver_class: Some("MEDIA".into()),
            version: "6.0.9126.1".parse().ok(),
            version_date: detent_core::version::DriverDate::parse("2026-03-04").ok(),
            hardware_ids: vec![HardwareId::new("HDAUDIO\\FUNC_01&VEN_10EC&DEV_0897").unwrap()],
            ..Details::default()
        }
    }

    fn uid() -> UpdateId {
        UpdateId::new("0b4a5f2e-1c3d-4e5f-8a9b-0c1d2e3f4a5b").unwrap()
    }

    #[test]
    fn maps_details_to_an_offer() {
        let det = details(
            "Drivers (Sound)",
            &[
                "Windows 11 Client, version 24H2 and later, Servicing Drivers",
                "Windows 10, version 1903 and later, Servicing Drivers",
            ],
            &["AMD64", "ARM64"],
        );
        let o = offer(&uid(), "row title", None, Some(1234), &det).unwrap();
        assert_eq!(o.offer_id, format!("catalog:{}", uid()));
        assert_eq!(o.os.len(), 2);
        assert_eq!(o.os[0].arch, "amd64");
        assert_eq!(o.os[1].arch, "arm64");
        assert_eq!(o.os[0].min_build, 18362);
        assert_eq!(o.version.unwrap().to_string(), "6.0.9126.1");
        assert_eq!(o.title, det.title);
        // MEDIA, from the title.
        assert_eq!(
            o.class_guid.as_ref().unwrap().as_str(),
            "{4d36e96c-e325-11ce-bfc1-08002be10318}"
        );
        assert!(!o.firmware);
        assert_eq!(o.payload.upstream_bytes, Some(1234));
        assert!(o.payload.storable);
        assert_eq!(update_of(&o).unwrap(), uid());
    }

    #[test]
    fn extensions_firmware_and_rejects() {
        let mut det = details(
            "Drivers (Other Hardware)",
            &["Windows 10 and later drivers"],
            &["AMD64"],
        );
        det.driver_class = Some("Extension".into());
        let o = offer(&uid(), "", None, None, &det).unwrap();
        assert_eq!(
            o.class_guid.unwrap().as_str(),
            detent_core::device::EXTENSION_CLASS_GUID
        );
        assert_eq!(o.os[0].min_build, 10240);
        // A storage driver carries its INF class, from the title (the
        // catalog files Intel's VMD driver under "OtherHardware"), so
        // policy sees its tier.
        det.driver_class = Some("OtherHardware".into());
        let tier = |title: &str| {
            let mut det = det.clone();
            det.title = title.into();
            let o = offer(&uid(), "", None, None, &det).unwrap();
            detent_core::category::tier_for(o.class_guid.as_ref(), None)
        };
        for title in [
            "Intel Corporation - SCSIAdapter - 20.2.4.1019",
            "AMD - HDC - 3/19/2015 12:00:00 AM - 1.3.1.276",
            "Advanced Micro Devices, Inc. SCSIAdapter Driver Update (9.5.0.201)",
        ] {
            assert_eq!(
                tier(title),
                detent_core::policy::Tier::BootCriticalStorage,
                "{title}"
            );
        }
        assert_eq!(
            tier("Marvell - Net - 3.1.7.0"),
            detent_core::policy::Tier::Network
        );
        let class = |title: &str| inf_class(title).map(|r| r.name);
        assert_eq!(
            class("Realtek Semiconductor Corp. MEDIA Driver Update (6.0.10066.1)"),
            Some("MEDIA")
        );
        assert_eq!(class("Some Vendor driver"), None);
        det.driver_class = Some("Firmware".into());
        assert!(offer(&uid(), "", None, None, &det).unwrap().firmware);
        // Not a driver, no client product, no known architecture.
        assert!(
            offer(
                &uid(),
                "",
                None,
                None,
                &details("Updates", &["Windows 10 and later drivers"], &["AMD64"])
            )
            .is_none()
        );
        assert!(
            offer(
                &uid(),
                "",
                None,
                None,
                &details("Drivers (Sound)", &["Windows Server 2019"], &["AMD64"])
            )
            .is_none()
        );
        assert!(
            offer(
                &uid(),
                "",
                None,
                None,
                &details(
                    "Drivers (Sound)",
                    &["Windows 10 and later drivers"],
                    &["IA64"]
                )
            )
            .is_none()
        );
    }

    #[test]
    fn bad_locators_are_refused() {
        let det = details(
            "Drivers (Sound)",
            &["Windows 10 and later drivers"],
            &["AMD64"],
        );
        let mut o = offer(&uid(), "", None, None, &det).unwrap();
        o.payload.locator = serde_json::json!({ "update_id": "../../etc" });
        assert!(update_of(&o).is_err());
    }

    /// Lists a bundle's entries.
    pub(crate) fn bundle_entries(b: &Bundle) -> Vec<(String, u64)> {
        let mut z = zip::ZipArchive::new(std::fs::File::open(&b.path).unwrap()).unwrap();
        (0..z.len())
            .map(|i| {
                let f = z.by_index(i).unwrap();
                (f.name().unwrap().into_owned(), f.size())
            })
            .collect()
    }

    #[test]
    #[ignore = "live: asks the Microsoft Update Catalog and downloads one package"]
    fn live_index_and_fetch_the_smallest() {
        use futures::executor::block_on;
        let (_root, ctx) = shared::live_ctx();
        let up = CatalogUpstream::new();
        let inv = shared::sample_inventory();
        let t = std::time::Instant::now();
        let batch = block_on(up.for_inventory(&ctx, &inv)).unwrap();
        eprintln!(
            "catalog: {} offers in {:?}",
            batch.offers.len(),
            t.elapsed()
        );
        for o in &batch.offers {
            eprintln!(
                "  {} {:?} {:?} bytes, {} ids: {}",
                o.offer_id,
                o.version.map(|v| v.to_string()),
                o.payload.upstream_bytes,
                o.hardware_ids.len(),
                o.title
            );
        }
        let t = std::time::Instant::now();
        let again = block_on(up.for_inventory(&ctx, &inv)).unwrap();
        eprintln!("again from the cache in {:?}", t.elapsed());
        assert_eq!(again.offers, batch.offers);
        let small = batch
            .offers
            .iter()
            .filter(|o| o.payload.upstream_bytes.is_some())
            .min_by_key(|o| o.payload.upstream_bytes)
            .unwrap();
        let t = std::time::Instant::now();
        let b = block_on(up.fetch(&ctx, small)).unwrap();
        eprintln!(
            "fetched {} ({:?} bytes) in {:?}: bundle {} of {} bytes",
            small.offer_id,
            small.payload.upstream_bytes,
            t.elapsed(),
            b.sha256,
            b.size_bytes
        );
        for (name, size) in bundle_entries(&b) {
            eprintln!("  {name} {size}");
        }
        assert!(b.path.is_file());
        assert_eq!(std::fs::read_dir(&ctx.temp_dir).unwrap().count(), 0);
    }
}
