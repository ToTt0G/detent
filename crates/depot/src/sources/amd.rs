//! The **AMD** upstream: Radeon display drivers from the feed AMD's own
//! updater reads.
//!
//! **Index** ([`Indexer::refresh`], daily, a full index): `version.json` on
//! `drivers.amd.com` maps each channel to a details file; each details file
//! names the full installer (`fullbuild`), its size in MB, the release
//! date, the display version (`26.12.1`) and the supported GPUs as
//! `DEVICE-REVISION` pairs (`"1114-C1"`). The channels indexed are
//! [`CHANNELS`]: WHQL consumer (current, RDNA1/2 maintenance, legacy) and
//! WHQL workstation (PRO). The `_AllAsics`/`_productionASICs` keys name the
//! same packages again; betas, Windows 7 and Boot Camp are left out.
//!
//! A pair becomes `PCI\VEN_1002&DEV_dddd&REV_rr`. Revision `00` appears in
//! the lists next to real revisions and is read as "any revision": it
//! becomes the revision-less `PCI\VEN_1002&DEV_dddd`. The PC requires the
//! INF to list the id it matched either way.
//!
//! **Offers** are `amd:<channel>:<display version>`. The feed has no INF
//! `DriverVer` (its "internal build version" is a different number), so the
//! version is unknown until the package is sliced; the date is AMD's
//! release date. Titles and URLs are untrusted; the installer must be on
//! [`DOWNLOAD_HOSTS`].
//!
//! **Fetching** downloads the full installer (1–2 GB today; one download per
//! release, deleted with the scratch folder after slicing). AMD's download
//! host answers a request without `Referer: https://www.amd.com/` with a
//! redirect to an error page, so the download sends that header; AMD
//! publishes no hash. The installer is a 7-Zip self-extractor; it is never
//! run. Its INFs alone are extracted first, the one listing the most of the
//! offer's ids is picked, then only that INF's folder is extracted and the
//! bundle is cut from it.

use std::sync::atomic::AtomicBool;

use detent_catalog::{
    extract,
    net::{AllowList, Limiter, Net, Request},
};
use detent_core::{ids::HardwareId, version::DriverDate};
use detent_depot_proto::{Inventory, Provenance, UpstreamKind};
use futures::{FutureExt, future::BoxFuture};
use serde::Deserialize;

use super::catalog::shared::{self, Scratch, from_catalog, run_blocking};
use crate::{
    bundle::write_bundle,
    source::{
        Bundle, Ctx, Fetcher, IndexBatch, IndexedOffer, Indexer, OsRange, PayloadRef, SourceError,
    },
};

/// The channel list.
pub const VERSION_URL: &str = "https://drivers.amd.com/drivers/installer/json/version.json";

/// The `Referer` AMD's download host wants.
pub const REFERER: &str = "https://www.amd.com/";

/// Where the feed and the installers may come from (each redirect hop
/// included): `www2.ati.com` redirects to `drivers.amd.com`.
pub const DOWNLOAD_HOSTS: AllowList = AllowList {
    service: "AMD's driver server",
    hosts: &["drivers.amd.com", "www2.ati.com"],
    suffixes: &[],
    upgrade_http: false,
};

/// Largest installer accepted (the full Adrenalin package is ~1.7 GB).
pub const MAX_INSTALLER_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Channels indexed: `version.json` key → the offer id's channel name.
pub const CHANNELS: [(&str, &str); 5] = [
    ("Consumer_Whql_Win10", "consumer"),
    ("Consumer_Maintenance_Win10", "consumer_rdna12"),
    ("Consumer_Legacy_Win10", "consumer_legacy"),
    ("Workstation_Whql_Win10", "workstation"),
    ("Workstation_Maintenance_Win10", "workstation_maintenance"),
];

/// Most `DEV-REV` pairs taken from one details file.
const MAX_SKUS: usize = 5000;

/// One package in a details file.
#[derive(Debug, Clone, Deserialize)]
struct Details {
    #[serde(default)]
    edition: String,
    #[serde(default)]
    externalbuildversion: String,
    #[serde(default)]
    fullbuild: String,
    #[serde(default)]
    fullbuildfilesize: String,
    #[serde(default)]
    releasedate: String,
    #[serde(default)]
    skus: Vec<String>,
}

/// One channel in `version.json`.
#[derive(Debug, Clone, Deserialize)]
struct Channel {
    url: String,
}

/// The AMD upstream.
#[derive(Debug, Default)]
pub struct AmdUpstream;

impl AmdUpstream {
    /// A new upstream.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

/// The details-file URL of each indexed channel, from `version.json`.
fn channel_urls(json: &str) -> Result<Vec<(&'static str, String)>, SourceError> {
    let root: serde_json::Value = serde_json::from_str(json)
        .map_err(|e| SourceError::BadData(format!("AMD version.json: {e}")))?;
    let mut out = Vec::new();
    for (key, name) in CHANNELS {
        let Some(v) = root.get(key) else { continue };
        let ch: Channel = serde_json::from_value(v.clone())
            .map_err(|e| SourceError::BadData(format!("AMD version.json {key}: {e}")))?;
        let url = DOWNLOAD_HOSTS
            .check(&ch.url)
            .ok_or_else(|| SourceError::BadData(format!("AMD {key}: not an AMD URL")))?;
        out.push((name, url));
    }
    if out.is_empty() {
        return Err(SourceError::BadData(
            "AMD version.json lists none of the known channels".into(),
        ));
    }
    Ok(out)
}

/// The hardware ids of `DEV-REV` pairs (see the module docs).
fn sku_ids(skus: &[String]) -> Vec<HardwareId> {
    let hex = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit());
    let mut out: Vec<HardwareId> = skus
        .iter()
        .take(MAX_SKUS)
        .filter_map(|s| {
            let (dev, rev) = s.trim().split_once('-')?;
            if !hex(dev, 4) || !hex(rev, 2) {
                return None;
            }
            let (dev, rev) = (dev.to_ascii_uppercase(), rev.to_ascii_uppercase());
            shared::hwid(&if rev == "00" {
                format!("PCI\\VEN_1002&DEV_{dev}")
            } else {
                format!("PCI\\VEN_1002&DEV_{dev}&REV_{rev}")
            })
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// A display version safe for an offer id (`26.12.1`, `26.Q3.1`).
fn safe_version(v: &str) -> Option<String> {
    let v = v.trim();
    (!v.is_empty()
        && v.len() <= 32
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
    .then(|| v.to_ascii_lowercase())
}

/// The offers of one channel's details file.
fn channel_offers(channel: &str, json: &str) -> Result<Vec<IndexedOffer>, SourceError> {
    let list: Vec<Details> = serde_json::from_str(json)
        .map_err(|e| SourceError::BadData(format!("AMD {channel} details: {e}")))?;
    let mut out = Vec::new();
    for d in list {
        let Some(version) = safe_version(&d.externalbuildversion) else {
            continue;
        };
        let Some(url) = DOWNLOAD_HOSTS.check(&d.fullbuild) else {
            continue;
        };
        let ids = sku_ids(&d.skus);
        if ids.is_empty() {
            continue;
        }
        // Megabytes, as a decimal.
        let bytes = d
            .fullbuildfilesize
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|mb| mb.is_finite() && *mb > 0.0 && *mb < 1e6)
            .map(|mb| {
                #[allow(
                    clippy::cast_possible_truncation,
                    clippy::cast_sign_loss,
                    reason = "bounded above"
                )]
                let b = (mb * 1024.0 * 1024.0) as u64;
                b
            });
        let date: Option<DriverDate> = shared::us_date(&d.releasedate);
        out.push(IndexedOffer {
            offer_id: format!("amd:{channel}:{version}"),
            upstream: UpstreamKind::Amd,
            hardware_ids: ids,
            os: vec![OsRange {
                arch: "amd64".into(),
                min_build: 0,
                max_build: 0,
            }],
            version: None,
            date,
            provider: None,
            class_guid: shared::class(shared::DISPLAY_CLASS),
            title: format!("{} {}", d.edition.trim(), d.externalbuildversion.trim())
                .trim()
                .to_owned(),
            model_titles: Default::default(),
            firmware: false,
            effect: Default::default(),
            name_only_ids: Default::default(),
            score_hint: None,
            payload: PayloadRef {
                locator: serde_json::json!({ "url": url }),
                upstream_bytes: bytes,
                storable: true,
            },
        });
    }
    Ok(out)
}

/// Reads the whole feed (blocking).
fn index(net: &Net) -> Result<Vec<IndexedOffer>, SourceError> {
    let limiter = Limiter::new(1, std::time::Duration::from_secs(1));
    let get = |url: &str| {
        net.text(Request::get(url), &DOWNLOAD_HOSTS, &limiter)
            .map_err(from_catalog)
    };
    let mut offers = Vec::new();
    for (name, url) in channel_urls(&get(VERSION_URL)?)? {
        offers.extend(channel_offers(name, &get(&url)?)?);
    }
    // Two channels may name one package: keep each offer id once.
    offers.sort_by(|a, b| a.offer_id.cmp(&b.offer_id));
    offers.dedup_by(|a, b| a.offer_id == b.offer_id);
    Ok(offers)
}

/// Downloads and slices one AMD offer (blocking).
fn fetch_offer(
    ctx: &Ctx,
    offer: &IndexedOffer,
    cancel: &AtomicBool,
) -> Result<Bundle, SourceError> {
    let url = offer
        .payload
        .locator
        .get("url")
        .and_then(serde_json::Value::as_str)
        .and_then(|u| DOWNLOAD_HOSTS.check(u))
        .ok_or_else(|| SourceError::BadData(format!("{}: no AMD installer URL", offer.offer_id)))?;
    let scratch = Scratch::new(ctx, "amd")?;
    let exe = scratch.path().join("installer.exe");
    shared::net(ctx)
        .download_with_referer(
            &url,
            Some(REFERER),
            &DOWNLOAD_HOSTS,
            &exe,
            MAX_INSTALLER_BYTES,
            &|done, total| ctx.progress.report(done, total),
            cancel,
        )
        .map_err(from_catalog)?;
    // Pass one: the INFs alone, to find the display driver's folder.
    let infs = scratch.path().join("infs");
    extract::extract_sfx_matching(
        &exe,
        &|n| n.ends_with(".inf"),
        "INF file",
        &infs,
        &|_, _| {},
        cancel,
    )
    .map_err(from_catalog)?;
    let inf = shared::pick_inf(&infs, &offer.hardware_ids)?.ok_or_else(|| {
        SourceError::BadData("no INF in the AMD installer lists the offer's GPUs".into())
    })?;
    let rel = inf
        .strip_prefix(&infs)
        .map_err(|_| SourceError::Other("INF outside its folder".into()))?;
    let folder = rel
        .parent()
        .map(|p| {
            p.components()
                .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
                .collect::<Vec<_>>()
                .join("/")
        })
        .unwrap_or_default();
    let inf_name = rel.to_string_lossy().replace('\\', "/");
    // Pass two: that INF's folder. A root-level INF would mean the whole
    // archive; AMD's drivers sit in their own folders.
    if folder.is_empty() {
        return Err(SourceError::BadData(format!(
            "the AMD display INF {inf_name} is not in a folder of its own"
        )));
    }
    let prefix = format!("{folder}/");
    let dir = scratch.path().join("x");
    extract::extract_sfx_matching(
        &exe,
        &|n| n.starts_with(&prefix),
        &format!("{folder} folder"),
        &dir,
        &|_, _| {},
        cancel,
    )
    .map_err(from_catalog)?;
    std::fs::remove_file(&exe)?;
    let inf = dir.join(rel);
    write_bundle(
        &ctx.shelf_dir,
        &inf,
        &offer.offer_id,
        UpstreamKind::Amd,
        Provenance {
            source: url,
            // AMD publishes no hash.
            upstream_sha256: None,
            fetched_at: shared::now_rfc3339(),
        },
    )
}

impl Indexer for AmdUpstream {
    fn upstream(&self) -> UpstreamKind {
        UpstreamKind::Amd
    }

    fn refresh<'a>(&'a self, ctx: &'a Ctx) -> BoxFuture<'a, Result<IndexBatch, SourceError>> {
        let net = shared::net(ctx);
        run_blocking("depot-amd-refresh", move |_| {
            Ok(IndexBatch {
                offers: index(&net)?,
                replace_all: true,
            })
        })
        .boxed()
    }

    fn for_inventory<'a>(
        &'a self,
        _ctx: &'a Ctx,
        _inventory: &'a Inventory,
    ) -> BoxFuture<'a, Result<IndexBatch, SourceError>> {
        // The daily feed covers every GPU: nothing to ask per PC.
        futures::future::ready(Ok(IndexBatch::default())).boxed()
    }
}

impl Fetcher for AmdUpstream {
    fn upstream(&self) -> UpstreamKind {
        UpstreamKind::Amd
    }

    fn fetch<'a>(
        &'a self,
        ctx: &'a Ctx,
        offer: &'a IndexedOffer,
    ) -> BoxFuture<'a, Result<Bundle, SourceError>> {
        let (ctx, offer) = (ctx.clone(), offer.clone());
        run_blocking("depot-amd-fetch", move |cancel| {
            fetch_offer(&ctx, &offer, cancel)
        })
        .boxed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VERSION: &str = include_str!("../../tests/fixtures/amd/version.json");
    const DETAILS: &str = include_str!("../../tests/fixtures/amd/details.json");

    #[test]
    fn channels_from_version_json() {
        let ch = channel_urls(VERSION).unwrap();
        let names: Vec<_> = ch.iter().map(|(n, _)| *n).collect();
        assert_eq!(names, ["consumer", "consumer_rdna12", "workstation"]);
        assert_eq!(
            ch[0].1,
            "https://www2.ati.com/drivers/installer/json/DrvDldDetails_Consumer_WHQL_Win11.json"
        );
        assert!(channel_urls("{}").is_err());
        assert!(
            channel_urls(r#"{"Consumer_Whql_Win10":{"url":"https://evil.example/x.json"}}"#)
                .is_err()
        );
    }

    #[test]
    fn details_to_offers() {
        let o = channel_offers("consumer", DETAILS).unwrap();
        assert_eq!(o.len(), 1);
        let o = &o[0];
        assert_eq!(o.offer_id, "amd:consumer:26.12.1");
        assert_eq!(o.title, "AMD Software: Adrenalin Edition 26.12.1");
        assert_eq!(o.date.unwrap().to_string(), "2026-12-16");
        assert_eq!(o.payload.upstream_bytes, Some(1_786_344_095));
        let ids: Vec<_> = o.hardware_ids.iter().map(HardwareId::as_str).collect();
        assert_eq!(
            ids,
            [
                "PCI\\VEN_1002&DEV_1114",
                "PCI\\VEN_1002&DEV_1114&REV_C1",
                "PCI\\VEN_1002&DEV_73BF&REV_C1",
            ]
        );
        assert!(o.version.is_none());
    }

    #[test]
    fn bad_entries_are_skipped() {
        let j = r#"[
          {"externalbuildversion":"../x","fullbuild":"https://drivers.amd.com/a.exe","skus":["1114-C1"]},
          {"externalbuildversion":"1.0","fullbuild":"https://evil.example/a.exe","skus":["1114-C1"]},
          {"externalbuildversion":"1.0","fullbuild":"https://drivers.amd.com/a.exe","skus":["11-C1","XYZW-C1","1114C1"]}
        ]"#;
        assert!(channel_offers("consumer", j).unwrap().is_empty());
        assert!(channel_offers("consumer", "{").is_err());
    }

    #[test]
    #[ignore = "live: reads AMD's driver feed"]
    fn live_refresh() {
        use futures::executor::block_on;
        let (_root, ctx) = super::super::catalog::shared::live_ctx();
        let batch = block_on(AmdUpstream::new().refresh(&ctx)).unwrap();
        eprintln!("amd: {} offers", batch.offers.len());
        for o in &batch.offers {
            eprintln!(
                "  {} {:?} {:?} bytes, {} ids: {}",
                o.offer_id,
                o.date.map(|d| d.to_string()),
                o.payload.upstream_bytes,
                o.hardware_ids.len(),
                o.title
            );
        }
        let inv = super::super::catalog::shared::sample_inventory();
        let rx = &inv.devices[3];
        let hits: Vec<_> = batch
            .offers
            .iter()
            .filter(|o| {
                rx.compatible_ids
                    .iter()
                    .any(|id| o.hardware_ids.contains(id))
            })
            .map(|o| o.offer_id.as_str())
            .collect();
        eprintln!("  for the sample RX 6800: {hits:?}");
        assert!(!hits.is_empty());
    }
}
