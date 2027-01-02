//! ASUS motherboards and laptops, from the driver lists of ASUS's support
//! site.
//!
//! - **Model.** A laptop is named by the model code at the end of its SMBIOS
//!   model (`ROG Zephyrus G14 GA402RJ_GA402RJ` → `GA402RJ`); a motherboard
//!   by its baseboard product (`TUF GAMING B650-PLUS WIFI` →
//!   `TUF-GAMING-B650-PLUS-WIFI`), with the baseboard maker ASUSTeK.
//! - **List.** `GetPDDrivers` on `rog.asus.com` gives the model's packages
//!   for Windows 11 x64 (`osid=52`) or Windows 10 x64 (`osid=45`): by
//!   category, newest first, each with a URL on `dlcdnets.asus.com` and a
//!   SHA-256. Software, utility, BIOS and manual categories are skipped.
//! - **Laptops** list the hardware ids each package is for: such a package
//!   is one offer (`asus:<model>:<sha256 prefix>`), kept only if it adds an
//!   id a newer package of its category does not list. The fetch unpacks
//!   it and bundles the INF that lists the most of the offer's ids.
//! - **Motherboards** list no ids, so the newest package of each category
//!   is indexed by content ([`super::content`]): downloaded once per
//!   SHA-256, unpacked without running it and read; each driver INF becomes
//!   an offer (`asus:<model>:<sha256 prefix>:<INF path>`). The fetch
//!   downloads the package again (same SHA-256) and bundles that INF. A
//!   package that cannot be unpacked gives no offers (it names no ids).
//!
//! Model lists are cached for a day per model and OS ([`oem::Models`]);
//! `refresh` re-reads the models PCs have named. Only x64 is listed.
//! One list request per model and day; packages are downloaded one at a
//! time.

use std::sync::atomic::AtomicBool;

use detent_catalog::net::AllowList;
use detent_core::{ids::HardwareId, version::DriverDate};
use detent_depot_proto::{Inventory, SystemInfo, UpstreamKind};
use futures::{FutureExt, future::BoxFuture};
use serde::Deserialize;

use super::{
    catalog::shared::{self, Scratch, from_catalog, run_blocking},
    content::{self, Content, InfRecord, Package},
    oem::{self, Models},
};
use crate::source::{
    Bundle, Ctx, Fetcher, IndexBatch, IndexedOffer, Indexer, OsRange, PayloadRef, SourceError,
};

/// Hosts the ASUS upstream may download from.
const HOSTS: AllowList = AllowList {
    service: "ASUS",
    hosts: &["rog.asus.com", "dlcdnets.asus.com"],
    suffixes: &[],
    upgrade_http: true,
};
/// Where packages are.
const PACKAGE_PREFIX: &str = "https://dlcdnets.asus.com/pub/ASUS/";
/// Largest driver list read.
const MAX_LIST_BYTES: u64 = 16 * 1024 * 1024;
/// Largest package downloaded.
const MAX_PACKAGE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Largest package indexed by content (a download per new version).
const MAX_CONTENT_BYTES: u64 = 512 * 1024 * 1024;
/// Most packages indexed by content per model list.
const MAX_CONTENT_PACKAGES: usize = 24;
/// Most hardware ids kept from one package's list.
const MAX_IDS: usize = 4096;
/// Categories that hold no drivers (lower case, matched as substrings).
const SKIP_CATEGORIES: [&str; 7] = [
    "software", "utilit", "bios", "manual", "armoury", "document", "firmware",
];
/// SMBIOS placeholders that name no product.
const PLACEHOLDERS: [&str; 5] = [
    "system product name",
    "to be filled by o.e.m.",
    "default string",
    "not applicable",
    "base board product name",
];

/// The ASUS lists a PC's SMBIOS names.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Query {
    /// Model slugs to try, best first.
    slugs: Vec<String>,
    /// `52` (Windows 11 x64) or `45` (Windows 10 x64).
    osid: u32,
}

/// Lowest build list `osid`'s OS covers.
fn min_build(osid: u32) -> i32 {
    if osid == 52 { 22000 } else { 10240 }
}

/// The site's model slug for a product name: words joined by `-`; `None`
/// for one with other characters than `A-Z a-z 0-9 - _ . + ( )`.
fn slug(name: &str) -> Option<String> {
    let s = name.split_whitespace().collect::<Vec<_>>().join("-");
    (!s.is_empty()
        && s.len() <= 56
        && !PLACEHOLDERS.contains(&name.trim().to_ascii_lowercase().as_str())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.+()".contains(&b)))
    .then_some(s)
}

/// A laptop's model code: the last word of its SMBIOS model, up to `_`
/// (`ASUS TUF Gaming A15 FA507NV_FA507NV` → `FA507NV`); it has letters and
/// digits.
fn laptop_code(model: &str) -> Option<String> {
    let last = model.split_whitespace().last()?;
    let code = last.split('_').next()?;
    (code.len() >= 4
        && code.bytes().any(|b| b.is_ascii_digit())
        && code.bytes().any(|b| b.is_ascii_alphabetic()))
    .then(|| slug(code))
    .flatten()
}

/// What to ask ASUS for this PC, if it is an ASUS laptop or has an ASUS
/// motherboard.
fn query(sys: &SystemInfo, build: i32, arch: &str) -> Option<Query> {
    const ASUS: [&str; 2] = ["asustek", "asus"];
    if !arch.eq_ignore_ascii_case("amd64") {
        return None;
    }
    let mut slugs: Vec<String> = Vec::new();
    if oem::made_by(sys.manufacturer.as_deref(), &ASUS)
        && let Some(code) = sys.model.as_deref().and_then(laptop_code)
    {
        slugs.push(code);
    }
    if oem::made_by(sys.baseboard_manufacturer.as_deref(), &ASUS)
        && let Some(s) = sys.baseboard_product.as_deref().and_then(slug)
        && !slugs.iter().any(|x| x.eq_ignore_ascii_case(&s))
    {
        slugs.push(s);
    }
    (!slugs.is_empty()).then_some(Query {
        slugs,
        osid: if build >= 22000 { 52 } else { 45 },
    })
}

/// The cache key of `slug`'s list for `osid` (see [`oem::safe_key`]).
fn model_key(slug: &str, osid: u32) -> String {
    let s: String = slug
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{s}_{osid}")
}

/// `slug` and `osid` back from a [`model_key`] (the slug with `_` for the
/// characters the key could not hold, which the site does not use).
fn parse_key(key: &str) -> Option<(String, u32)> {
    let (s, os) = key.rsplit_once('_')?;
    let osid = os.parse().ok().filter(|o| [45, 52].contains(o))?;
    slug(s).map(|s| (s, osid))
}

/// The list URL for `slug`.
fn list_url(slug: &str, osid: u32) -> String {
    let enc: String = slug
        .bytes()
        .map(|b| match b {
            b'+' => "%2B".to_owned(),
            b'(' => "%28".to_owned(),
            b')' => "%29".to_owned(),
            _ => char::from(b).to_string(),
        })
        .collect();
    format!(
        "https://rog.asus.com/support/webapi/product/GetPDDrivers?website=global\
         &model={enc}&cpu={enc}&osid={osid}&systemCode=asus"
    )
}

/// A package URL from the list, without its query; `None` if it is not
/// on the download host.
fn package_url(s: &str) -> Option<String> {
    let s = s.trim();
    let s = s.split(['?', '#']).next()?;
    let s = match s.strip_prefix("http://") {
        Some(rest) => format!("https://{rest}"),
        None => s.to_owned(),
    };
    let rest = s.strip_prefix(PACKAGE_PREFIX)?;
    (!rest.is_empty()
        && !rest
            .split('/')
            .any(|p| p.is_empty() || p == "." || p == "..")
        && s.bytes().all(|b| b.is_ascii_graphic()))
    .then_some(s)
}

/// `"7.59 MB"` → bytes (approximately).
fn approx_size(s: &str) -> Option<u64> {
    let (n, unit) = s.trim().split_once(' ')?;
    let n: f64 = n.parse().ok()?;
    let m = match unit.trim().to_ascii_uppercase().as_str() {
        "B" | "BYTES" => 1.0,
        "KB" => 1024.0,
        "MB" => 1024.0 * 1024.0,
        "GB" => 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "an estimate, checked finite and non-negative"
    )]
    (n.is_finite() && n >= 0.0).then_some((n * m) as u64)
}

#[derive(Debug, Deserialize)]
struct Response {
    #[serde(rename = "Status")]
    status: Option<String>,
    #[serde(rename = "Result")]
    result: Option<ResultObj>,
}

#[derive(Debug, Deserialize)]
struct ResultObj {
    #[serde(rename = "Obj", default)]
    obj: Vec<Category>,
}

#[derive(Debug, Deserialize)]
struct Category {
    #[serde(rename = "Name", default)]
    name: String,
    #[serde(rename = "Files", default)]
    files: Vec<File>,
}

#[derive(Debug, Deserialize)]
struct File {
    #[serde(rename = "Version", default)]
    version: Option<String>,
    #[serde(rename = "Title", default)]
    title: Option<String>,
    #[serde(rename = "FileSize", default)]
    file_size: Option<String>,
    #[serde(rename = "ReleaseDate", default)]
    release_date: Option<String>,
    #[serde(rename = "IsRelease", default)]
    is_release: Option<String>,
    #[serde(rename = "DownloadUrl")]
    download_url: Option<Urls>,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(rename = "HardwareInfoList", default)]
    hardware: Option<Vec<HardwareInfo>>,
}

#[derive(Debug, Deserialize)]
struct Urls {
    #[serde(rename = "Global")]
    global: Option<String>,
}

#[derive(Debug, Deserialize)]
struct HardwareInfo {
    hardwareid: Option<String>,
}

/// A package of the list to index by content.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ContentPackage {
    package: Package,
    /// The size the list states (approximate).
    approx: Option<u64>,
}

/// What a model's list gives.
#[derive(Debug, Default, PartialEq)]
struct Listing {
    /// Offers for packages that name their ids.
    direct: Vec<IndexedOffer>,
    /// Packages to index by content.
    packages: Vec<ContentPackage>,
}

/// The first 16 hex digits of a SHA-256, for offer ids.
fn short(sha256: &str) -> &str {
    &sha256[..16]
}

/// Reads a `GetPDDrivers` answer. An unknown model is an empty listing.
fn listing(json: &str, slug: &str, osid: u32) -> Result<Listing, SourceError> {
    let r: Response = serde_json::from_str(json)
        .map_err(|e| SourceError::BadData(format!("ASUS's driver list: {e}")))?;
    let mut out = Listing::default();
    let Some(result) = r.result.filter(|_| r.status.as_deref() == Some("SUCCESS")) else {
        return Ok(out);
    };
    let min_build = min_build(osid);
    for cat in result.obj {
        let name = cat.name.to_ascii_lowercase();
        if SKIP_CATEGORIES.iter().any(|s| name.contains(s)) {
            continue;
        }
        let mut files: Vec<(Option<DriverDate>, File)> = cat
            .files
            .into_iter()
            .map(|f| {
                let d = f
                    .release_date
                    .as_deref()
                    .and_then(|d| DriverDate::parse(&d.trim().replace('/', "-")).ok());
                (d, f)
            })
            .collect();
        // Newest first; the list's order among equal dates.
        files.sort_by_key(|f| std::cmp::Reverse(f.0));
        let mut covered: Vec<HardwareId> = Vec::new();
        let mut content_taken = false;
        for (date, f) in files {
            if f.is_release.as_deref().is_some_and(|r| r != "1") {
                continue;
            }
            let (Some(url), Some(sha256)) = (
                f.download_url
                    .as_ref()
                    .and_then(|u| u.global.as_deref())
                    .and_then(package_url),
                f.sha256.as_deref().and_then(oem::sha256_hex),
            ) else {
                continue;
            };
            let approx = f.file_size.as_deref().and_then(approx_size);
            let mut ids: Vec<HardwareId> = Vec::new();
            for h in f.hardware.iter().flatten() {
                if let Some(id) = h.hardwareid.as_deref().and_then(oem::vendor_hwid)
                    && !ids.contains(&id)
                    && ids.len() < MAX_IDS
                {
                    ids.push(id);
                }
            }
            if ids.is_empty() {
                if !content_taken && approx.is_none_or(|a| a <= MAX_CONTENT_BYTES) {
                    content_taken = true;
                    out.packages.push(ContentPackage {
                        package: Package {
                            url,
                            sha256,
                            size: None,
                        },
                        approx,
                    });
                }
                continue;
            }
            if ids.iter().all(|i| covered.contains(i)) {
                continue;
            }
            covered.extend(ids.iter().cloned());
            let version = f.version.unwrap_or_default();
            let title = f.title.unwrap_or_default();
            out.direct.push(IndexedOffer {
                offer_id: format!("asus:{slug}:{}", short(&sha256)),
                upstream: UpstreamKind::Asus,
                hardware_ids: ids,
                os: vec![OsRange {
                    arch: "amd64".into(),
                    min_build,
                    max_build: 0,
                }],
                version: oem::loose_version(version.trim_start_matches(['V', 'v'])),
                date,
                provider: None,
                class_guid: None,
                title: format!("{} {}", title.trim(), version.trim())
                    .trim()
                    .chars()
                    .take(200)
                    .collect(),
                model_titles: Default::default(),
                firmware: false,
                effect: Default::default(),
                name_only_ids: Default::default(),
                score_hint: None,
                payload: PayloadRef {
                    locator: serde_json::json!({
                        "kind": "ids",
                        "url": url,
                        "sha256": sha256,
                    }),
                    upstream_bytes: approx,
                    storable: true,
                },
            });
        }
    }
    Ok(out)
}

/// The offer id for the INF at `path` in a package.
fn inf_offer_id(slug: &str, sha256: &str, path: &str) -> String {
    let id = format!("asus:{slug}:{}:{path}", short(sha256));
    if id.len() <= 200 && id.bytes().all(|b| (0x21..0x7f).contains(&b)) {
        return id;
    }
    let h = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(path.as_bytes()));
    format!("asus:{slug}:{}:#{}", short(sha256), &h[..16])
}

/// The offers for a package's INFs (x64 ones only).
fn content_offers(slug: &str, pkg: &ContentPackage, infs: &[InfRecord]) -> Vec<IndexedOffer> {
    infs.iter()
        .filter_map(|r| {
            let os: Vec<OsRange> = r.os.iter().filter(|o| o.arch == "amd64").cloned().collect();
            (!os.is_empty()).then(|| IndexedOffer {
                offer_id: inf_offer_id(slug, &pkg.package.sha256, &r.path),
                upstream: UpstreamKind::Asus,
                hardware_ids: r.hardware_ids.clone(),
                os,
                version: r.version,
                date: r.date,
                provider: r.provider.clone(),
                class_guid: r.class_guid.clone(),
                title: r.title.clone(),
                model_titles: Default::default(),
                firmware: r.firmware,
                effect: Default::default(),
                name_only_ids: Default::default(),
                score_hint: None,
                payload: PayloadRef {
                    locator: serde_json::json!({
                        "kind": "inf",
                        "url": pkg.package.url,
                        "sha256": pkg.package.sha256,
                        "inf": r.path,
                    }),
                    upstream_bytes: pkg.approx,
                    storable: true,
                },
            })
        })
        .collect()
}

/// `slug`'s offers for `osid` (blocking): the list, then its packages
/// without ids by content, at most `max_content` bytes each. A package that
/// fails is logged and skipped.
fn read_model(
    ctx: &Ctx,
    slug: &str,
    osid: u32,
    max_content: u64,
    cancel: &AtomicBool,
) -> Result<Vec<IndexedOffer>, SourceError> {
    let scratch = Scratch::new(ctx, "asus-list")?;
    let file = scratch.path().join("list.json");
    shared::net(ctx)
        .download(
            &list_url(slug, osid),
            &HOSTS,
            &file,
            MAX_LIST_BYTES,
            &|_, _| {},
            cancel,
        )
        .map_err(from_catalog)?;
    let bytes = oem::read_capped(&file, MAX_LIST_BYTES)?;
    let text = String::from_utf8_lossy(bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes));
    let list = listing(&text, slug, osid)?;
    drop(scratch);
    let mut offers = list.direct;
    for pkg in list
        .packages
        .iter()
        .filter(|p| p.approx.is_none_or(|a| a <= max_content))
        .take(MAX_CONTENT_PACKAGES)
    {
        match content::contents(ctx, &pkg.package, &HOSTS, max_content, cancel) {
            Ok(Content::Infs(infs)) => offers.extend(content_offers(slug, pkg, &infs)),
            Ok(Content::Unsliceable(why)) => {
                tracing::info!("asus: {} gives no offers: {why}", pkg.package.url);
            }
            Err(e) => {
                if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                    return Err(e);
                }
                tracing::warn!("asus: {}: {e}", pkg.package.url);
            }
        }
    }
    let mut seen = std::collections::HashSet::new();
    offers.retain(|o| seen.insert(o.offer_id.clone()));
    Ok(offers)
}

/// The offers of the first of `q`'s models ASUS lists (blocking), and its
/// cache key.
fn pick_model(
    ctx: &Ctx,
    q: &Query,
    max_content: u64,
    cancel: &AtomicBool,
) -> Result<Option<(String, Vec<IndexedOffer>)>, SourceError> {
    let models = Models::new(ctx);
    let mut first_err = None;
    for s in &q.slugs {
        let key = model_key(s, q.osid);
        match models.offers(&key, || read_model(ctx, s, q.osid, max_content, cancel)) {
            Ok(o) if !o.is_empty() => return Ok(Some((key, o))),
            Ok(_) => {}
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }
    first_err.map_or(Ok(None), Err)
}

/// The ASUS upstream.
#[derive(Debug, Default)]
pub struct AsusUpstream;

impl AsusUpstream {
    /// A new upstream.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Indexer for AsusUpstream {
    fn upstream(&self) -> UpstreamKind {
        UpstreamKind::Asus
    }

    fn refresh<'a>(&'a self, ctx: &'a Ctx) -> BoxFuture<'a, Result<IndexBatch, SourceError>> {
        let ctx = ctx.clone();
        run_blocking("depot-asus-refresh", move |cancel| {
            let models = Models::new(&ctx);
            let mut offers: Vec<IndexedOffer> = Vec::new();
            for key in models.keys()? {
                let Some((slug, osid)) = parse_key(&key) else {
                    continue;
                };
                let read = || read_model(&ctx, &slug, osid, MAX_CONTENT_BYTES, cancel);
                for o in models.offers(&key, read)? {
                    merge(&mut offers, o);
                }
            }
            Ok(IndexBatch {
                offers,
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
        let ctx = ctx.clone();
        let q = query(
            &inventory.system,
            inventory.target.build,
            &inventory.target.arch,
        );
        run_blocking("depot-asus-index", move |cancel| {
            let Some(q) = q else {
                return Ok(IndexBatch::default());
            };
            let Some((key, offers)) = pick_model(&ctx, &q, MAX_CONTENT_BYTES, cancel)? else {
                return Ok(IndexBatch::default());
            };
            Models::new(&ctx).remember(&key)?;
            Ok(IndexBatch {
                offers,
                replace_all: false,
            })
        })
        .boxed()
    }
}

/// Adds `o` to `offers`; the same package listed for Windows 10 and 11
/// keeps one offer, from the lower build.
fn merge(offers: &mut Vec<IndexedOffer>, o: IndexedOffer) {
    match offers.iter_mut().find(|p| p.offer_id == o.offer_id) {
        Some(p) => {
            for (a, b) in p.os.iter_mut().zip(&o.os) {
                if a.arch == b.arch {
                    a.min_build = a.min_build.min(b.min_build);
                }
            }
        }
        None => offers.push(o),
    }
}

/// Downloads, checks and slices one ASUS offer (blocking).
fn fetch_offer(
    ctx: &Ctx,
    offer: &IndexedOffer,
    cancel: &AtomicBool,
) -> Result<Bundle, SourceError> {
    let l = &offer.payload.locator;
    let s = |k: &str| l.get(k).and_then(serde_json::Value::as_str);
    let bad = |what: &str| SourceError::BadData(format!("{}: no {what}", offer.offer_id));
    let pkg = Package {
        url: s("url")
            .and_then(package_url)
            .ok_or_else(|| bad("ASUS URL"))?,
        sha256: s("sha256")
            .and_then(oem::sha256_hex)
            .ok_or_else(|| bad("SHA-256"))?,
        size: None,
    };
    match (s("kind"), s("inf")) {
        (Some("inf"), Some(inf)) => content::slice(
            ctx,
            &pkg,
            &HOSTS,
            MAX_PACKAGE_BYTES,
            inf,
            &offer.offer_id,
            UpstreamKind::Asus,
            cancel,
        ),
        (Some("ids"), _) => content::slice_for_ids(
            ctx,
            &pkg,
            &HOSTS,
            MAX_PACKAGE_BYTES,
            &offer.hardware_ids,
            oem::offer_arch(offer),
            &offer.offer_id,
            UpstreamKind::Asus,
            cancel,
        ),
        _ => Err(bad("locator kind")),
    }
}

impl Fetcher for AsusUpstream {
    fn upstream(&self) -> UpstreamKind {
        UpstreamKind::Asus
    }

    fn fetch<'a>(
        &'a self,
        ctx: &'a Ctx,
        offer: &'a IndexedOffer,
    ) -> BoxFuture<'a, Result<Bundle, SourceError>> {
        let (ctx, offer) = (ctx.clone(), offer.clone());
        run_blocking("depot-asus-fetch", move |cancel| {
            fetch_offer(&ctx, &offer, cancel)
        })
        .boxed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA_A: &str = "E10D2CEA0405574299E80CB5E11E9FE6F7170C047688AF19637C7D2802CDC480";
    const SHA_B: &str = "DAA4618264E0A31569329EDC4624D365B9254C1118FDB5C1A507956653649AAA";

    /// A trimmed `GetPDDrivers` answer: a board's LAN (two versions, no
    /// ids), a laptop's WLAN (two versions, the older one listing nothing
    /// new), an MS Store entry and a utility.
    const LIST: &str = r#"{"Result":{"Count":6,"Obj":[
      {"Name":"LAN","Count":2,"Files":[
        {"Id":"1","Version":"1125.27.50.919","Title":"RTL 8125 LAN driver","FileSize":"14.67 MB","ReleaseDate":"2025/01/02","IsRelease":"1",
         "DownloadUrl":{"Global":"https://dlcdnets.asus.com/pub/ASUS/mb/04LAN/old.zip?model=TUF GAMING B650-PLUS WIFI","China":""},
         "sha256":"2222222222222222222222222222222222222222222222222222222222222222","HardwareInfoList":null},
        {"Id":"2","Version":"1125.31.50.603","Title":"RTL 8125 LAN driver","FileSize":"7.59 MB","ReleaseDate":"2026/12/18","IsRelease":"1",
         "DownloadUrl":{"Global":"https://dlcdnets.asus.com/pub/ASUS/mb/04LAN/new.zip?model=TUF GAMING B650-PLUS WIFI","China":""},
         "sha256":"E10D2CEA0405574299E80CB5E11E9FE6F7170C047688AF19637C7D2802CDC480"}]},
      {"Name":"Networking","Count":2,"Files":[
        {"Version":"V3.4.2.1046","Title":"MediaTek WLAN Driver","FileSize":"11.25 MB","ReleaseDate":"2024/08/02","IsRelease":"1",
         "DownloadUrl":{"Global":"https://dlcdnets.asus.com/pub/ASUS/GamingNB/Image/Driver/Networking/38520/Wlan.exe?model=GA402RJ"},
         "sha256":"DAA4618264E0A31569329EDC4624D365B9254C1118FDB5C1A507956653649AAA",
         "HardwareInfoList":[{"hardwareid":"PCI\\VEN_14C3&DEV_0616&SUBSYS_061614C3","date":null,"version":null},{"hardwareid":"PCI\\VEN_14C3&DEV_*","date":null,"version":null}]},
        {"Version":"V3.3.2.971","Title":"MediaTek WLAN Driver","FileSize":"19.26 MB","ReleaseDate":"2023/11/02","IsRelease":"1",
         "DownloadUrl":{"Global":"https://dlcdnets.asus.com/pub/ASUS/GamingNB/Image/Driver/Networking/1/Wlan.exe"},
         "sha256":"3333333333333333333333333333333333333333333333333333333333333333",
         "HardwareInfoList":[{"hardwareid":"PCI\\VEN_14C3&DEV_0616&SUBSYS_061614C3"}]}]},
      {"Name":"Audio","Count":1,"Files":[
        {"Version":"latest version at the MS store","Title":"Audio","FileSize":"9.25 MB","ReleaseDate":"2024/01/01","IsRelease":"1",
         "DownloadUrl":{"Global":"https://www.microsoft.com/store/apps/9p2b8mcsvpln"},"sha256":"","HardwareInfoList":[]}]},
      {"Name":"Software and Utility","Count":1,"Files":[
        {"Version":"3.03.43","Title":"Armoury","FileSize":"162.66 MB","ReleaseDate":"2026/01/01","IsRelease":"1",
         "DownloadUrl":{"Global":"https://dlcdnets.asus.com/pub/ASUS/mb/x.zip"},
         "sha256":"1111111111111111111111111111111111111111111111111111111111111111"}]}
    ]},"Status":"SUCCESS","Message":"SUCCESS"}"#;

    fn sys(m: &str, model: &str, bm: &str, bp: &str) -> SystemInfo {
        SystemInfo {
            manufacturer: Some(m.into()),
            model: Some(model.into()),
            baseboard_manufacturer: Some(bm.into()),
            baseboard_product: Some(bp.into()),
            ..SystemInfo::default()
        }
    }

    #[test]
    fn models_from_smbios() {
        let board = sys(
            "System manufacturer",
            "System Product Name",
            "ASUSTeK COMPUTER INC.",
            "TUF GAMING B650-PLUS WIFI",
        );
        assert_eq!(
            query(&board, 26100, "amd64"),
            Some(Query {
                slugs: vec!["TUF-GAMING-B650-PLUS-WIFI".into()],
                osid: 52
            })
        );
        assert_eq!(query(&board, 19045, "amd64").unwrap().osid, 45);
        assert_eq!(query(&board, 26100, "arm64"), None);
        let laptop = sys(
            "ASUSTeK COMPUTER INC.",
            "ROG Zephyrus G14 GA402RJ_GA402RJ",
            "ASUSTeK COMPUTER INC.",
            "GA402RJ",
        );
        assert_eq!(query(&laptop, 26100, "amd64").unwrap().slugs, ["GA402RJ"]);
        let other = sys(
            "Micro-Star International",
            "MS-7D75",
            "Micro-Star International Co., Ltd.",
            "MAG B650 TOMAHAWK WIFI (MS-7D75)",
        );
        assert_eq!(query(&other, 26100, "amd64"), None);
        let placeholder = sys(
            "ASUS",
            "To be filled by O.E.M.",
            "ASUSTeK",
            "Default string",
        );
        assert_eq!(query(&placeholder, 26100, "amd64"), None);
        assert_eq!(
            slug("PRIME B650M-A WIFI II").as_deref(),
            Some("PRIME-B650M-A-WIFI-II")
        );
        assert_eq!(slug("A/B"), None);
    }

    #[test]
    fn keys_and_urls() {
        let k = model_key("PRIME-X670E-PRO+", 52);
        assert!(oem::safe_key(&k));
        assert_eq!(
            parse_key(&model_key("GA402RJ", 45)),
            Some(("GA402RJ".into(), 45))
        );
        assert_eq!(parse_key("GA402RJ_8"), None);
        assert!(list_url("X+Y", 52).contains("model=X%2BY&cpu=X%2BY&osid=52"));
        assert_eq!(
            package_url("https://dlcdnets.asus.com/pub/ASUS/mb/a.zip?model=A B").as_deref(),
            Some("https://dlcdnets.asus.com/pub/ASUS/mb/a.zip")
        );
        assert_eq!(
            package_url("https://dlcdnets.asus.com/pub/ASUS/../x.zip"),
            None
        );
        assert_eq!(package_url("https://www.microsoft.com/store/apps/x"), None);
        assert_eq!(approx_size("7.59 MB"), Some(7_958_691));
        assert_eq!(approx_size("1.26 GB"), Some(1_352_914_698));
        assert_eq!(approx_size("0 KB"), Some(0));
        assert_eq!(approx_size("big"), None);
    }

    #[test]
    fn the_list_gives_direct_offers_and_packages() {
        let l = listing(LIST, "GA402RJ", 52).unwrap();
        // The newest LAN package (no ids) is indexed by content; the older
        // one and the utility are not.
        assert_eq!(l.packages.len(), 1);
        assert_eq!(
            l.packages[0].package,
            Package {
                url: "https://dlcdnets.asus.com/pub/ASUS/mb/04LAN/new.zip".into(),
                sha256: SHA_A.to_ascii_lowercase(),
                size: None,
            }
        );
        // The older WLAN package lists nothing new.
        assert_eq!(l.direct.len(), 1);
        let o = &l.direct[0];
        assert_eq!(o.offer_id, "asus:GA402RJ:daa4618264e0a315");
        assert_eq!(
            o.hardware_ids
                .iter()
                .map(HardwareId::as_str)
                .collect::<Vec<_>>(),
            ["PCI\\VEN_14C3&DEV_0616&SUBSYS_061614C3"]
        );
        assert_eq!(o.os[0].min_build, 22000);
        assert_eq!(o.version.unwrap().to_string(), "3.4.2.1046");
        assert_eq!(o.date.unwrap().to_string(), "2024-08-02");
        assert_eq!(o.payload.locator["kind"], "ids");
        assert_eq!(o.payload.locator["sha256"], SHA_B.to_ascii_lowercase());
        assert!(crate::plan::valid_offer_id(UpstreamKind::Asus, &o.offer_id));
        // An unknown model is no error.
        let none = listing(r#"{"Result":null,"Status":"FAIL"}"#, "X", 52).unwrap();
        assert_eq!(none, Listing::default());
        assert!(listing("<html>", "X", 52).is_err());
    }

    #[test]
    fn inf_records_become_offers() {
        let pkg = ContentPackage {
            package: Package {
                url: "https://dlcdnets.asus.com/pub/ASUS/mb/04LAN/new.zip".into(),
                sha256: SHA_A.to_ascii_lowercase(),
                size: None,
            },
            approx: Some(7_958_691),
        };
        let inf = "[Version]\nClass=Net\nProvider=Realtek\nDriverVer=12/18/2026,1125.31.50.603\n\
                   [Manufacturer]\nRealtek=R,NTamd64.10.0,NTx86\n\
                   [R.NTamd64.10.0]\nNIC=I,PCI\\VEN_10EC&DEV_8125\n[R.NTx86]\nNIC=I,PCI\\VEN_10EC&DEV_8125\n";
        let x64 = content::inf_record("WIN11/64/rt25cx21x64.inf", inf).unwrap();
        let x86only = content::inf_record(
            "WIN10/32/rt.inf",
            &inf.replace("NTamd64.10.0,", "")
                .replace("[R.NTamd64.10.0]\nNIC=I,PCI\\VEN_10EC&DEV_8125\n", ""),
        )
        .unwrap();
        let offers = content_offers("TUF-GAMING-B650-PLUS-WIFI", &pkg, &[x64, x86only]);
        assert_eq!(offers.len(), 1);
        let o = &offers[0];
        assert_eq!(
            o.offer_id,
            "asus:TUF-GAMING-B650-PLUS-WIFI:e10d2cea04055742:WIN11/64/rt25cx21x64.inf"
        );
        assert!(crate::plan::valid_offer_id(UpstreamKind::Asus, &o.offer_id));
        assert_eq!(o.os[0].min_build, 10240);
        assert_eq!(o.payload.locator["inf"], "WIN11/64/rt25cx21x64.inf");
        assert_eq!(o.provider.as_deref(), Some("Realtek"));
        // A path the id can't hold is hashed.
        let long = inf_offer_id("M", &pkg.package.sha256, &"d/".repeat(150));
        assert!(long.starts_with("asus:M:e10d2cea04055742:#"));
        assert!(crate::plan::valid_offer_id(UpstreamKind::Asus, &long));
        assert!(inf_offer_id("M", &pkg.package.sha256, "a b/x.inf").contains(":#"));
    }

    #[test]
    fn the_same_package_for_two_systems_is_one_offer() {
        let l = listing(LIST, "GA402RJ", 52).unwrap();
        let w10 = listing(LIST, "GA402RJ", 45).unwrap();
        let mut all = Vec::new();
        for o in l.direct.into_iter().chain(w10.direct) {
            merge(&mut all, o);
        }
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].os[0].min_build, 10240);
    }

    /// A board and a laptop, live: the offer counts (downloads the
    /// board's driver packages up to 200 MB each, into a temp folder).
    #[test]
    #[ignore = "network"]
    fn live_index() {
        let (_dir, ctx) = shared::live_ctx();
        let cancel = AtomicBool::new(false);
        for (m, mf, model, bm, bp) in [
            (
                "board",
                "System manufacturer",
                "System Product Name",
                "ASUSTeK COMPUTER INC.",
                "TUF GAMING B650-PLUS WIFI",
            ),
            (
                "laptop",
                "ASUSTeK COMPUTER INC.",
                "ROG Zephyrus G14 GA402RJ_GA402RJ",
                "ASUSTeK COMPUTER INC.",
                "GA402RJ",
            ),
        ] {
            let q = query(&sys(mf, model, bm, bp), 26100, "amd64").unwrap();
            let (key, offers) = pick_model(&ctx, &q, 200 * 1024 * 1024, &cancel)
                .unwrap()
                .unwrap();
            let by_content = offers
                .iter()
                .filter(|o| o.payload.locator["kind"] == "inf")
                .count();
            let ids: std::collections::HashSet<_> =
                offers.iter().flat_map(|o| o.hardware_ids.iter()).collect();
            eprintln!(
                "asus {m} {key}: {} offers ({by_content} by content), {} distinct ids",
                offers.len(),
                ids.len()
            );
            for o in offers.iter().take(40) {
                eprintln!("  {} [{}] {}", o.offer_id, o.hardware_ids.len(), o.title);
            }
            assert!(!offers.is_empty());
            for o in &offers {
                assert!(
                    crate::plan::valid_offer_id(UpstreamKind::Asus, &o.offer_id),
                    "{}",
                    o.offer_id
                );
            }
        }
    }

    /// The smallest content-indexed board offer, fetched and sliced live.
    #[test]
    #[ignore = "network"]
    fn live_fetch() {
        let (_dir, ctx) = shared::live_ctx();
        let cancel = AtomicBool::new(false);
        let q = query(
            &sys(
                "System manufacturer",
                "System Product Name",
                "ASUSTeK COMPUTER INC.",
                "TUF GAMING B650-PLUS WIFI",
            ),
            26100,
            "amd64",
        )
        .unwrap();
        let (_, offers) = pick_model(&ctx, &q, 20 * 1024 * 1024, &cancel)
            .unwrap()
            .unwrap();
        let o = offers
            .iter()
            .filter(|o| o.payload.locator["kind"] == "inf")
            .min_by_key(|o| o.payload.upstream_bytes)
            .expect("a content-indexed offer");
        let b = fetch_offer(&ctx, o, &cancel).unwrap();
        eprintln!("{} → {b:?}", o.offer_id);
        // A laptop package that names its ids: the smallest that slices.
        let laptop = sys(
            "ASUSTeK COMPUTER INC.",
            "ROG Zephyrus G14 GA402RJ_GA402RJ",
            "ASUSTeK COMPUTER INC.",
            "GA402RJ",
        );
        let q = query(&laptop, 26100, "amd64").unwrap();
        let (_, mut offers) = pick_model(&ctx, &q, 0, &cancel).unwrap().unwrap();
        offers.sort_by_key(|o| o.payload.upstream_bytes);
        let mut sliced = false;
        for o in offers.iter().take(4) {
            match fetch_offer(&ctx, o, &cancel) {
                Ok(b) => {
                    eprintln!("{} → {b:?}", o.offer_id);
                    sliced = true;
                    break;
                }
                Err(e) => eprintln!("{}: {e}", o.offer_id),
            }
        }
        assert!(sliced);
    }
}
