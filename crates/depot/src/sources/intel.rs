//! The **Intel** upstream: the catalog Intel Driver & Support Assistant
//! reads (graphics, Wi-Fi, Bluetooth, LAN, Killer, NPU).
//!
//! **Index** ([`Indexer::refresh`], daily, a full index):
//! `dsadata.intel.com/data/en/data.json` is, despite its name, a ZIP whose
//! `software-configurations.json` lists every package: its files on
//! `downloadmirror.intel.com` with SHA-1, size and the Windows releases
//! each covers (`windows-11-24h2-64`), and its components with a category,
//! the driver version and PCI/USB detection values
//! (`VEN_8086&DEV_2723&SUBSYS_*8086`, `VID_8087&PID_0029`). Beta packages,
//! apps (`OtherDownloads`) and components detected by anything but device
//! ids are left out.
//!
//! **Offers** are `intel:<package id>:<driver version>:<arch>`, one per
//! package, component version and architecture, listing the components'
//! detection values as hardware ids (`PCI\` or `USB\` in front). Intel's
//! wildcards (`SUBSYS_*8086`) have no hardware-id spelling; the id is cut
//! before the wildcard part (`PCI\VEN_8086&DEV_2723`), which is broader than
//! Intel's rule, and the PC still requires the INF to list the device's own
//! id. The OS range is the lowest and highest Windows build the component's
//! (or else the file's) release list names, open-ended when it names a
//! Windows 11 release. The date is unknown: Intel's release date is not the
//! INF's `DriverVer` date. Offers name Intel as their provider, so policy
//! compares them by version with an installed Intel driver.
//!
//! **Stored by default**, like every upstream. Intel's terms (§9.3) forbid
//! copying its software to another server; a depot is for its operator's
//! private use, and `store = false` for Intel in `depot.toml` makes its offers
//! informational only ([`IntelUpstream::new`]). Fetching downloads the file, requires
//! Intel's SHA-1 and size, and slices it by format:
//!
//! - **ZIP** (LAN): extracted with path and size checks.
//! - **EXE with cabinets** (Wi-Fi, Bluetooth: WiX Burn bundles): every
//!   embedded cabinet whose header and length fit the file is extracted; a
//!   Burn manifest (`BurnManifest` XML in the first cabinet) gives the
//!   payloads back their file names.
//! - **RAR5 self-extractors** (the graphics `gfx_win_*.exe`): no mature,
//!   GPL-compatible pure-Rust RAR5 decoder exists (`unrar`'s licence is not
//!   GPL-compatible), so these packages are **unsliceable**: their offers stay
//!   informational even with `store = true`, with the reason in the payload
//!   locator (`"unsliceable"`).

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use detent_catalog::{
    extract::{MAX_EXTRACT_BYTES, MAX_EXTRACT_FILES, extract_cab, safe_relative},
    net::AllowList,
};
use detent_core::{ids::HardwareId, version::DriverVersion};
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

/// The DSA catalog (a ZIP).
pub const DATA_URL: &str = "https://dsadata.intel.com/data/en/data.json";

/// Where the catalog may come from.
pub const DATA_HOSTS: AllowList = AllowList {
    service: "Intel's DSA catalog",
    hosts: &["dsadata.intel.com"],
    suffixes: &[],
    upgrade_http: false,
};

/// Where packages may come from.
pub const DOWNLOAD_HOSTS: AllowList = AllowList {
    service: "Intel's download mirror",
    hosts: &["downloadmirror.intel.com"],
    suffixes: &[],
    upgrade_http: false,
};

/// Largest catalog ZIP accepted (150 KB today).
pub const MAX_DATA_BYTES: u64 = 16 * 1024 * 1024;
/// Largest `software-configurations.json` read from it (450 KB today).
pub const MAX_CONFIG_BYTES: u64 = 32 * 1024 * 1024;
/// Largest package accepted (graphics packages are ~0.9 GB).
pub const MAX_PACKAGE_BYTES: u64 = 3 * 1024 * 1024 * 1024;
/// Most cabinets read from one EXE.
const MAX_CABINETS: usize = 16;
/// Largest Burn manifest read.
const MAX_MANIFEST_BYTES: u64 = 8 * 1024 * 1024;

/// Why an RAR self-extractor is informational only.
pub const RAR_REASON: &str = "a RAR5 self-extractor, which the depot cannot unpack";

/// Component categories that are drivers.
const DRIVER_CATEGORIES: [&str; 5] = ["Graphics", "Wireless", "Bluetooth", "LAN", "OtherDrivers"];

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Package {
    id: u64,
    #[serde(default)]
    name: String,
    #[serde(default)]
    is_beta: bool,
    #[serde(default)]
    files: Vec<File>,
    #[serde(default)]
    components: Vec<Component>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct File {
    #[serde(default)]
    url: String,
    #[serde(default)]
    hash: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    operating_systems: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Component {
    #[serde(default)]
    category: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    detection_type: String,
    #[serde(default)]
    detection_values: Vec<String>,
    #[serde(default)]
    operating_system_overrides: Vec<String>,
}

/// The Intel upstream.
#[derive(Debug, Default)]
pub struct IntelUpstream {
    store: bool,
}

impl IntelUpstream {
    /// A new upstream. `store`: whether the depot may download and keep
    /// Intel's packages (`depot.toml`; off by default, see the module docs).
    #[must_use]
    pub fn new(store: bool) -> Self {
        Self { store }
    }
}

/// `windows-11-24h2-64` → (arch, first build, Windows 11).
fn os_entry(name: &str) -> Option<(&'static str, i32, bool)> {
    let n = name.trim().to_ascii_lowercase();
    let rest = n.strip_prefix("windows-")?;
    let (os, rest) = rest.split_once('-')?;
    let (release, bits) = rest.rsplit_once('-')?;
    let arch = match bits {
        "64" => "amd64",
        "32" => "x86",
        "arm64" => "arm64",
        _ => return None,
    };
    let build = match (os, release) {
        ("10", "th1") => 10240,
        ("10", "th2") => 10586,
        ("10", "rs1") => 14393,
        ("10", "rs2") => 15063,
        ("10", "rs3") => 16299,
        ("10", "rs4") => 17134,
        ("10", "rs5" | "1809") => 17763,
        ("10", "19h1") => 18362,
        ("10", "19h2") => 18363,
        ("10", "20h1") => 19041,
        ("10", "20h2") => 19042,
        ("10", "21h1") => 19043,
        ("10", "21h2") => 19044,
        ("10", "22h2") => 19045,
        ("11", "21h2") => 22000,
        ("11", "22h2") => 22621,
        ("11", "23h2") => 22631,
        ("11", "24h2") => 26100,
        ("11", "25h2") => 26200,
        _ => return None,
    };
    Some((arch, build, os == "11"))
}

/// The OS range per architecture that a release list covers.
fn os_ranges(names: &[String]) -> BTreeMap<&'static str, OsRange> {
    let mut by_arch: BTreeMap<&'static str, (i32, i32, bool)> = BTreeMap::new();
    for (arch, build, w11) in names.iter().filter_map(|n| os_entry(n)) {
        let e = by_arch.entry(arch).or_insert((build, build, w11));
        e.0 = e.0.min(build);
        e.1 = e.1.max(build);
        e.2 |= w11;
    }
    by_arch
        .into_iter()
        .map(|(arch, (min, max, w11))| {
            (
                arch,
                OsRange {
                    arch: arch.into(),
                    min_build: min,
                    max_build: if w11 { 0 } else { max },
                },
            )
        })
        .collect()
}

/// A detection value as a hardware id (see the module docs), or `None`.
fn detection_id(value: &str) -> Option<HardwareId> {
    let v = value.trim().to_ascii_uppercase();
    let bus = if v.starts_with("VEN_") {
        "PCI"
    } else if v.starts_with("VID_") {
        "USB"
    } else {
        return None;
    };
    let kept: Vec<&str> = v.split('&').take_while(|p| !p.contains('*')).collect();
    if kept.len() < 2 {
        return None;
    }
    shared::hwid(&format!("{bus}\\{}", kept.join("&")))
}

/// What a package file is, from its name and the component's category.
fn format_of(url: &str, category: &str) -> &'static str {
    let path = url
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if path.ends_with(".zip") {
        "zip"
    } else if path.ends_with(".exe") && category == "Graphics" {
        "rar-exe"
    } else if path.ends_with(".exe") {
        "exe"
    } else {
        "other"
    }
}

/// The offers of `software-configurations.json`.
fn offers(json: &str, store: bool) -> Result<Vec<IndexedOffer>, SourceError> {
    let packages: Vec<Package> = serde_json::from_str(json.trim_start_matches('\u{feff}'))
        .map_err(|e| SourceError::BadData(format!("Intel software-configurations.json: {e}")))?;
    // (package id, version, arch) → offer under construction.
    let mut out: BTreeMap<(u64, String, &'static str), IndexedOffer> = BTreeMap::new();
    for p in packages.iter().filter(|p| !p.is_beta) {
        for c in &p.components {
            if !DRIVER_CATEGORIES.contains(&c.category.as_str()) || c.detection_type != "Default" {
                continue;
            }
            let ids: BTreeSet<HardwareId> = c
                .detection_values
                .iter()
                .filter_map(|v| detection_id(v))
                .collect();
            if ids.is_empty() {
                continue;
            }
            let version: Option<DriverVersion> =
                c.version.as_deref().and_then(|v| v.trim().parse().ok());
            let vkey = version.map_or_else(|| "unknown".to_owned(), |v| v.to_string());
            // The component's own release list if it has one, else each file's.
            for f in &p.files {
                let Some(url) = DOWNLOAD_HOSTS.check(&f.url) else {
                    continue;
                };
                let sha1 = f.hash.trim().to_ascii_lowercase();
                if sha1.len() != 40 || !sha1.bytes().all(|b| b.is_ascii_hexdigit()) {
                    continue;
                }
                let releases: Vec<String> = if c.operating_system_overrides.is_empty() {
                    f.operating_systems.clone()
                } else {
                    c.operating_system_overrides
                        .iter()
                        .filter(|o| f.operating_systems.contains(o))
                        .cloned()
                        .collect()
                };
                let format = format_of(&url, &c.category);
                if format == "other" {
                    continue;
                }
                for (arch, range) in os_ranges(&releases) {
                    let key = (p.id, vkey.clone(), arch);
                    let mut hardware_ids: Vec<HardwareId> = ids.iter().cloned().collect();
                    // A ZIP beats an EXE for the same thing.
                    if let Some(o) = out.get_mut(&key) {
                        let have = o.payload.locator["format"].as_str().unwrap_or("");
                        if have == "zip" || format != "zip" {
                            if o.payload.locator["url"].as_str() == Some(url.as_str()) {
                                o.hardware_ids.extend(ids.iter().cloned());
                            }
                            continue;
                        }
                        hardware_ids.append(&mut o.hardware_ids);
                    }
                    let unsliceable = (format == "rar-exe").then_some(RAR_REASON);
                    let mut locator = serde_json::json!({
                        "url": url,
                        "sha1": sha1,
                        "size": f.size,
                        "format": format,
                    });
                    if let Some(r) = unsliceable {
                        locator["unsliceable"] = r.into();
                    }
                    out.insert(
                        key,
                        IndexedOffer {
                            offer_id: format!("intel:{}:{vkey}:{arch}", p.id),
                            upstream: UpstreamKind::Intel,
                            hardware_ids,
                            os: vec![range],
                            version,
                            date: None,
                            // Intel's own packages; policy compares an
                            // undated offer by version only with a driver
                            // from the same vendor.
                            provider: Some("Intel".into()),
                            class_guid: (c.category == "Graphics")
                                .then(|| shared::class(shared::DISPLAY_CLASS))
                                .flatten(),
                            title: p.name.clone(),
                            model_titles: Default::default(),
                            firmware: false,
                            effect: Default::default(),
                            name_only_ids: Default::default(),
                            score_hint: None,
                            payload: PayloadRef {
                                locator,
                                upstream_bytes: Some(f.size),
                                storable: store && unsliceable.is_none(),
                            },
                        },
                    );
                }
            }
        }
    }
    Ok(out
        .into_values()
        .map(|mut o| {
            o.hardware_ids.sort();
            o.hardware_ids.dedup();
            o
        })
        .collect())
}

/// Reads one member of a ZIP, at most `max` bytes.
fn zip_member(zip: &Path, name: &str, max: u64) -> Result<Vec<u8>, SourceError> {
    let mut a = zip::ZipArchive::new(fs::File::open(zip)?)
        .map_err(|e| SourceError::BadData(format!("Intel catalog ZIP: {e}")))?;
    let f = a
        .by_name(name)
        .map_err(|e| SourceError::BadData(format!("Intel catalog ZIP has no {name}: {e}")))?;
    let mut out = Vec::new();
    f.take(max + 1).read_to_end(&mut out)?;
    if out.len() as u64 > max {
        return Err(SourceError::BadData(format!("{name} is over {max} bytes")));
    }
    Ok(out)
}

/// Extracts a ZIP into `dest` (which must not exist yet), with the same
/// path rules and caps as the catalog crate's extractors.
fn extract_zip(zip: &Path, dest: &Path, cancel: &AtomicBool) -> Result<usize, SourceError> {
    let bad = |m: String| SourceError::BadData(format!("ZIP: {m}"));
    let mut a = zip::ZipArchive::new(fs::File::open(zip)?).map_err(|e| bad(e.to_string()))?;
    if a.len() > MAX_EXTRACT_FILES {
        return Err(bad("too many files".into()));
    }
    fs::create_dir(dest)?;
    let mut total = 0u64;
    let mut files = 0usize;
    for i in 0..a.len() {
        if cancel.load(Ordering::Relaxed) {
            return Err(SourceError::Other("cancelled".into()));
        }
        let mut f = a.by_index(i).map_err(|e| bad(e.to_string()))?;
        if f.is_dir() {
            continue;
        }
        let name = f.name().map_err(|e| bad(e.to_string()))?.into_owned();
        if f.is_symlink() || f.encrypted() {
            return Err(bad(format!("{name:?} is a link or encrypted")));
        }
        let rel = safe_relative(&name).ok_or_else(|| bad(format!("unsafe file name {name:?}")))?;
        let path = dest.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let size = f.size();
        total = total.saturating_add(size);
        if total > MAX_EXTRACT_BYTES {
            return Err(bad("more data than the caps allow".into()));
        }
        let mut out = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        // At most the declared size plus one byte: a longer entry is caught.
        let n = io::copy(&mut (&mut f).take(size.saturating_add(1)), &mut out)?;
        if n != size {
            return Err(bad(format!("{name:?}: size differs from its header")));
        }
        files += 1;
    }
    Ok(files)
}

/// `(offset, length)` of each cabinet embedded in `exe` whose header is
/// plausible and whose declared length fits the file.
fn find_cabinets(exe: &Path) -> Result<Vec<(u64, u64)>, SourceError> {
    let mut f = io::BufReader::new(fs::File::open(exe)?);
    let len = f.get_ref().metadata()?.len();
    let mut out = Vec::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut carry: Vec<u8> = Vec::new();
    let mut base = 0u64; // file offset of carry[0]
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        carry.extend_from_slice(&buf[..n]);
        let mut i = 0;
        while i + 36 <= carry.len() {
            if &carry[i..i + 4] == b"MSCF" {
                let h = &carry[i..i + 36];
                let u32_at = |o: usize| u32::from_le_bytes([h[o], h[o + 1], h[o + 2], h[o + 3]]);
                let size = u64::from(u32_at(8));
                let (minor, major) = (h[24], h[25]);
                let at = base + i as u64;
                if u32_at(4) == 0 && (minor, major) == (3, 1) && size >= 36 && at + size <= len {
                    out.push((at, size));
                    if out.len() > MAX_CABINETS {
                        return Err(SourceError::BadData("too many embedded cabinets".into()));
                    }
                    // Skip the cabinet itself (it may hold more "MSCF"s).
                    f.seek(SeekFrom::Start(at + size))?;
                    base = at + size;
                    carry.clear();
                    i = 0;
                    continue;
                }
            }
            i += 1;
        }
        let keep = carry.len().min(35);
        base += (carry.len() - keep) as u64;
        carry.drain(..carry.len() - keep);
    }
    Ok(out)
}

/// Copies `len` bytes at `at` of `src` to a new file `dest`.
fn carve(src: &Path, at: u64, len: u64, dest: &Path) -> Result<(), SourceError> {
    let mut f = fs::File::open(src)?;
    f.seek(SeekFrom::Start(at))?;
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)?;
    if io::copy(&mut f.take(len), &mut out)? != len {
        return Err(SourceError::BadData("embedded cabinet is truncated".into()));
    }
    out.flush()?;
    Ok(())
}

/// Burn payload id → file path, from a `BurnManifest` (only payloads in a
/// container, with safe relative paths).
fn burn_payloads(xml: &str) -> Result<BTreeMap<String, String>, SourceError> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| SourceError::BadData(format!("Burn manifest: {e}")))?;
    if doc.root_element().tag_name().name() != "BurnManifest" {
        return Err(SourceError::BadData("not a Burn manifest".into()));
    }
    let mut out = BTreeMap::new();
    for p in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Payload")
    {
        let (Some(id), Some(path)) = (p.attribute("SourcePath"), p.attribute("FilePath")) else {
            continue;
        };
        if p.attribute("Container").is_none() || safe_relative(path).is_none() {
            continue;
        }
        out.insert(id.to_owned(), path.to_owned());
    }
    Ok(out)
}

/// Whether two files hold the same bytes.
fn same_file(a: &Path, b: &Path) -> Result<bool, SourceError> {
    if fs::metadata(a)?.len() != fs::metadata(b)?.len() {
        return Ok(false);
    }
    Ok(shared::hash_file(a)?.0 == shared::hash_file(b)?.0)
}

/// Unpacks an EXE that carries cabinets (see the module docs) into `dest`.
fn extract_exe_cabinets(
    exe: &Path,
    work: &Path,
    dest: &Path,
    cancel: &AtomicBool,
) -> Result<(), SourceError> {
    let found = find_cabinets(exe)?;
    if found.is_empty() {
        return Err(SourceError::BadData(
            "the package is neither a ZIP nor an EXE with cabinets".into(),
        ));
    }
    let mut cabs = Vec::new();
    for (i, (at, len)) in found.into_iter().enumerate() {
        let cab = work.join(format!("c{i}.cab"));
        carve(exe, at, len, &cab)?;
        cabs.push(cab);
    }
    // A Burn bundle: its first cabinet (the UX container) holds the
    // manifest as payload "0"; the others hold the payloads by id. Only the
    // manifest is read from the UX container (it stores identical resources
    // as overlapping entries, which the extractor otherwise refuses).
    let ux = work.join("ux");
    let names = detent_catalog::extract::extract_cab_matching(
        &cabs[0],
        &|n| n == "0",
        &ux,
        &|_, _| {},
        cancel,
    )
    .ok()
    .and_then(|_| {
        let manifest = ux.join("0");
        let small = fs::metadata(&manifest).ok()?.len() <= MAX_MANIFEST_BYTES;
        let raw = small.then(|| fs::read(&manifest).ok()).flatten()?;
        burn_payloads(String::from_utf8_lossy(&raw).trim_start_matches('\u{feff}')).ok()
    });
    fs::create_dir(dest)?;
    match names {
        Some(names) => {
            for (i, cab) in cabs.iter().enumerate().skip(1) {
                let dir = work.join(format!("c{i}"));
                extract_cab(cab, &dir, &|_, _| {}, cancel).map_err(from_catalog)?;
                fs::remove_file(cab)?;
                for e in fs::read_dir(&dir)? {
                    let e = e?;
                    let id = e.file_name().to_string_lossy().into_owned();
                    let Some(rel) = names.get(&id).and_then(|p| safe_relative(p)) else {
                        continue;
                    };
                    // A FilePath is relative to its own package, so two
                    // packages may each carry a file of the same name: keep
                    // one copy of identical files, else file the second
                    // under its payload id.
                    let mut to = dest.join(&rel);
                    if to.exists() {
                        if same_file(&to, &e.path())? {
                            fs::remove_file(e.path())?;
                            continue;
                        }
                        to = dest.join(&id).join(&rel);
                        if to.exists() {
                            return Err(SourceError::BadData(format!(
                                "Burn payload {id} names a file twice"
                            )));
                        }
                    }
                    if let Some(parent) = to.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::rename(e.path(), to)?;
                }
            }
        }
        None => {
            for (i, cab) in cabs.iter().enumerate() {
                extract_cab(cab, &dest.join(format!("c{i}")), &|_, _| {}, cancel)
                    .map_err(from_catalog)?;
                fs::remove_file(cab)?;
            }
        }
    }
    Ok(())
}

/// What a fetch needs from an Intel offer.
#[derive(Debug, PartialEq, Eq)]
struct Locator {
    url: String,
    sha1: String,
    size: u64,
}

fn locator(offer: &IndexedOffer) -> Result<Locator, SourceError> {
    let l = &offer.payload.locator;
    if let Some(r) = l.get("unsliceable").and_then(serde_json::Value::as_str) {
        return Err(SourceError::Other(format!("{}: {r}", offer.offer_id)));
    }
    let s = |k: &str| l.get(k).and_then(serde_json::Value::as_str);
    let url = s("url")
        .and_then(|u| DOWNLOAD_HOSTS.check(u))
        .ok_or_else(|| SourceError::BadData(format!("{}: no Intel URL", offer.offer_id)))?;
    let sha1 = s("sha1")
        .filter(|h| h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| SourceError::BadData(format!("{}: no SHA-1", offer.offer_id)))?
        .to_ascii_lowercase();
    let size = l
        .get("size")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| SourceError::BadData(format!("{}: no size", offer.offer_id)))?;
    Ok(Locator { url, sha1, size })
}

/// Downloads, checks and slices one Intel offer (blocking).
fn fetch_offer(
    ctx: &Ctx,
    offer: &IndexedOffer,
    cancel: &AtomicBool,
) -> Result<Bundle, SourceError> {
    let loc = locator(offer)?;
    if loc.size > MAX_PACKAGE_BYTES {
        return Err(SourceError::BadData(format!(
            "{}: too large",
            offer.offer_id
        )));
    }
    let scratch = Scratch::new(ctx, "intel")?;
    let pkg = scratch.path().join("package.bin");
    let got = shared::net(ctx)
        .download(
            &loc.url,
            &DOWNLOAD_HOSTS,
            &pkg,
            loc.size,
            &|done, total| ctx.progress.report(done, total),
            cancel,
        )
        .map_err(from_catalog)?;
    let (_, sha1) = shared::hash_file(&pkg)?;
    if got != loc.size || sha1 != loc.sha1 {
        return Err(SourceError::Hash(loc.url));
    }
    let dir = unpack(&pkg, scratch.path(), cancel)?;
    fs::remove_file(&pkg)?;
    bundle_from(ctx, offer, &dir, loc.url)
}

/// Unpacks a downloaded package (a ZIP, or an EXE with cabinets) into a new
/// folder below `work`, which it returns.
fn unpack(pkg: &Path, work: &Path, cancel: &AtomicBool) -> Result<PathBuf, SourceError> {
    let mut magic = [0u8; 4];
    fs::File::open(pkg)?.read_exact(&mut magic)?;
    let dir = work.join("x");
    if &magic == b"PK\x03\x04" {
        extract_zip(pkg, &dir, cancel)?;
    } else if &magic[..2] == b"MZ" {
        extract_exe_cabinets(pkg, work, &dir, cancel)?;
    } else {
        return Err(SourceError::BadData(
            "Intel's package is not a ZIP or an EXE".into(),
        ));
    }
    Ok(dir)
}

/// The bundle for `offer` from its package unpacked in `dir`.
fn bundle_from(
    ctx: &Ctx,
    offer: &IndexedOffer,
    dir: &Path,
    url: String,
) -> Result<Bundle, SourceError> {
    let inf = shared::pick_inf_by_prefix(dir, &offer.hardware_ids)?.ok_or_else(|| {
        SourceError::BadData(
            "no INF in Intel's package lists any of the offer's hardware ids".into(),
        )
    })?;
    write_bundle(
        &ctx.shelf_dir,
        &inf,
        &offer.offer_id,
        UpstreamKind::Intel,
        Provenance {
            source: url,
            // Intel publishes SHA-1 (checked above), not SHA-256.
            upstream_sha256: None,
            fetched_at: shared::now_rfc3339(),
        },
    )
}

/// Downloads and reads the catalog (blocking).
fn index(ctx: &Ctx, store: bool, cancel: &AtomicBool) -> Result<Vec<IndexedOffer>, SourceError> {
    let scratch = Scratch::new(ctx, "intel-data")?;
    let zip = scratch.path().join("data.zip");
    shared::net(ctx)
        .download(
            DATA_URL,
            &DATA_HOSTS,
            &zip,
            MAX_DATA_BYTES,
            &|_, _| {},
            cancel,
        )
        .map_err(from_catalog)?;
    let raw = zip_member(&zip, "software-configurations.json", MAX_CONFIG_BYTES)?;
    offers(&String::from_utf8_lossy(&raw), store)
}

impl Indexer for IntelUpstream {
    fn upstream(&self) -> UpstreamKind {
        UpstreamKind::Intel
    }

    fn refresh<'a>(&'a self, ctx: &'a Ctx) -> BoxFuture<'a, Result<IndexBatch, SourceError>> {
        let (ctx, store) = (ctx.clone(), self.store);
        run_blocking("depot-intel-refresh", move |cancel| {
            Ok(IndexBatch {
                offers: index(&ctx, store, cancel)?,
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
        // The daily catalog covers every device: nothing to ask per PC.
        futures::future::ready(Ok(IndexBatch::default())).boxed()
    }
}

impl Fetcher for IntelUpstream {
    fn upstream(&self) -> UpstreamKind {
        UpstreamKind::Intel
    }

    fn fetch<'a>(
        &'a self,
        ctx: &'a Ctx,
        offer: &'a IndexedOffer,
    ) -> BoxFuture<'a, Result<Bundle, SourceError>> {
        let (ctx, offer, store) = (ctx.clone(), offer.clone(), self.store);
        run_blocking("depot-intel-fetch", move |cancel| {
            if !store || !offer.payload.storable {
                return Err(SourceError::Other(
                    "Intel packages are not stored by this depot (store = false in depot.toml)"
                        .into(),
                ));
            }
            fetch_offer(&ctx, &offer, cancel)
        })
        .boxed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = include_str!("../../tests/fixtures/intel/software-configurations.json");

    #[test]
    fn os_names() {
        assert_eq!(os_entry("windows-11-24h2-64"), Some(("amd64", 26100, true)));
        assert_eq!(os_entry("windows-10-22h2-32"), Some(("x86", 19045, false)));
        assert_eq!(os_entry("windows-8.1-64"), None);
        assert_eq!(os_entry("windows-11-99h9-64"), None);
        let r = os_ranges(&["windows-10-19h1-64".into(), "windows-10-22h2-64".into()]);
        assert_eq!((r["amd64"].min_build, r["amd64"].max_build), (18362, 19045));
        let r = os_ranges(&["windows-10-19h1-64".into(), "windows-11-24h2-64".into()]);
        assert_eq!((r["amd64"].min_build, r["amd64"].max_build), (18362, 0));
    }

    #[test]
    fn detection_values() {
        let id = |s: &str| detection_id(s).map(|h| h.as_str().to_owned());
        assert_eq!(
            id("VEN_8086&DEV_2723&SUBSYS_*8086").as_deref(),
            Some("PCI\\VEN_8086&DEV_2723")
        );
        assert_eq!(
            id("VEN_8086&DEV_095A&SUBSYS_10108086&REV_59").as_deref(),
            Some("PCI\\VEN_8086&DEV_095A&SUBSYS_10108086&REV_59")
        );
        assert_eq!(
            id("vid_8087&pid_0029").as_deref(),
            Some("USB\\VID_8087&PID_0029")
        );
        assert_eq!(
            id("{1392777D-8FD5-4F17-B1BD-A03F96DBFF19}\\INTEL_ICPS"),
            None
        );
        assert_eq!(id("VEN_8086&*"), None);
    }

    #[test]
    fn catalog_to_offers() {
        let o = offers(CONFIG, false).unwrap();
        let ids: Vec<&str> = o.iter().map(|o| o.offer_id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "intel:915476:24.20.2.1:amd64",
                "intel:931390:12.19.2.68:amd64",
                "intel:931391:12.18.9.10:amd64",
                "intel:934965:32.0.101.9261:amd64",
                "intel:934965:32.0.101.9261:x86",
            ]
        );
        let wifi = &o[0];
        assert_eq!(wifi.hardware_ids[0].as_str(), "PCI\\VEN_8086&DEV_2723");
        assert_eq!(wifi.os[0].min_build, 10240);
        assert_eq!(wifi.os[0].max_build, 0);
        assert!(!wifi.payload.storable);
        assert_eq!(wifi.payload.locator["format"], "exe");
        assert_eq!(
            locator(wifi).unwrap(),
            Locator {
                url:
                    "https://downloadmirror.intel.com/915476/WiFi-24.20.2-Driver64-Win10-Win11.exe"
                        .into(),
                sha1: "f73311f8c3267a866b115f2c560fe69c77ff90d1".into(),
                size: 46_305_016,
            }
        );
        // LAN: a ZIP. The Windows 11 package's component is bounded by the
        // file's releases, the Windows 10 package's by Windows 10.
        assert_eq!(o[1].payload.locator["format"], "zip");
        assert_eq!((o[1].os[0].min_build, o[1].os[0].max_build), (22000, 0));
        assert_eq!(o[1].hardware_ids.len(), 3);
        assert_eq!(o[2].os[0].max_build, 19045);
        assert_eq!((o[4].os[0].min_build, o[4].os[0].max_build), (19045, 19045));
        // Graphics: a RAR self-extractor, informational even when storing.
        let o = offers(CONFIG, true).unwrap();
        assert!(o[0].payload.storable && o[1].payload.storable);
        assert!(!o[3].payload.storable);
        assert!(locator(&o[3]).is_err());
        assert_eq!(
            o[3].class_guid.as_ref().unwrap().as_str(),
            shared::DISPLAY_CLASS
        );
        assert!(offers("[{", false).is_err());
    }

    #[test]
    fn burn_manifest_names_payloads() {
        let xml = r#"<?xml version="1.0"?><BurnManifest xmlns="http://schemas.microsoft.com/wix/2008/Burn">
          <Payload Id="drv" FilePath="Drivers\Win10\Netwtw10.inf" SourcePath="a1" Container="WixAttachedContainer"/>
          <Payload Id="evil" FilePath="..\..\x.inf" SourcePath="a2" Container="WixAttachedContainer"/>
          <Payload Id="ux" FilePath="thm.xml" SourcePath="u0"/>
        </BurnManifest>"#;
        let m = burn_payloads(xml).unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m["a1"], "Drivers\\Win10\\Netwtw10.inf");
        assert!(burn_payloads("<Other/>").is_err());
    }

    #[test]
    fn zip_paths_are_checked() {
        let root = tempfile::tempdir().unwrap();
        let mk = |name: &str| {
            let p = root.path().join(format!("{}.zip", name.len()));
            let mut w = zip::ZipWriter::new(fs::File::create(&p).unwrap());
            w.start_file(name, zip::write::SimpleFileOptions::default())
                .unwrap();
            w.write_all(b"data").unwrap();
            w.finish().unwrap();
            p
        };
        let never = AtomicBool::new(false);
        let good = mk("PRO1000/Winx64/e1d.inf");
        assert_eq!(
            extract_zip(&good, &root.path().join("g"), &never).unwrap(),
            1
        );
        assert!(root.path().join("g/PRO1000/Winx64/e1d.inf").is_file());
        for (i, bad) in ["../evil.inf", "C:/evil.inf", "a/con.inf"]
            .iter()
            .enumerate()
        {
            let z = mk(bad);
            let dest = root.path().join(format!("b{i}"));
            assert!(extract_zip(&z, &dest, &never).is_err(), "{bad}");
        }
        assert!(!root.path().join("evil.inf").exists());
    }

    #[test]
    fn cabinets_are_found_by_header_and_length() {
        let root = tempfile::tempdir().unwrap();
        let cab = |body: &[u8]| {
            let size = u32::try_from(36 + body.len()).unwrap();
            let mut h = b"MSCF".to_vec();
            h.extend_from_slice(&0u32.to_le_bytes());
            h.extend_from_slice(&size.to_le_bytes());
            h.extend_from_slice(&[0; 12]);
            h.extend_from_slice(&[3, 1]);
            h.extend_from_slice(&[0; 10]);
            h.extend_from_slice(body);
            h
        };
        let mut exe = b"MZ stub MSCF not a header".to_vec();
        let first = exe.len() as u64;
        exe.extend(cab(b"first MSCF inside"));
        let second = exe.len() as u64;
        exe.extend(cab(&[7u8; 3000]));
        // Claims more bytes than the file has.
        exe.extend(b"MSCF\0\0\0\0\xff\xff\xff\x7f");
        exe.extend([0u8; 40]);
        let p = root.path().join("x.exe");
        fs::write(&p, &exe).unwrap();
        assert_eq!(
            find_cabinets(&p).unwrap(),
            vec![(first, 36 + 17), (second, 36 + 3000)]
        );
    }

    #[test]
    #[ignore = "live: reads Intel's DSA catalog"]
    fn live_refresh() {
        use futures::executor::block_on;
        let (_root, ctx) = shared::live_ctx();
        let batch = block_on(IntelUpstream::new(false).refresh(&ctx)).unwrap();
        let ids: BTreeSet<&HardwareId> =
            batch.offers.iter().flat_map(|o| &o.hardware_ids).collect();
        let unsliceable = batch
            .offers
            .iter()
            .filter(|o| o.payload.locator.get("unsliceable").is_some())
            .count();
        eprintln!(
            "intel: {} offers, {} distinct hardware ids, {unsliceable} unsliceable",
            batch.offers.len(),
            ids.len()
        );
        let inv = shared::sample_inventory();
        let ax200 = &inv.devices[1];
        let hits: Vec<_> = batch
            .offers
            .iter()
            .filter(|o| {
                ax200
                    .compatible_ids
                    .iter()
                    .any(|id| o.hardware_ids.contains(id))
            })
            .map(|o| (o.offer_id.as_str(), o.payload.locator["url"].as_str()))
            .collect();
        eprintln!("  for the sample AX200: {hits:?}");
        assert!(!hits.is_empty());
        assert!(batch.offers.iter().all(|o| !o.payload.storable));
    }

    #[test]
    #[ignore = "live: downloads Intel's AX200 Wi-Fi package (~46 MB) and slices it"]
    fn live_fetch_wifi() {
        use futures::executor::block_on;
        let (_root, ctx) = shared::live_ctx();
        let up = IntelUpstream::new(true);
        let batch = block_on(up.refresh(&ctx)).unwrap();
        let ax200 = shared::hwid("PCI\\VEN_8086&DEV_2723").unwrap();
        let offer = batch
            .offers
            .iter()
            .filter(|o| o.hardware_ids.contains(&ax200) && o.payload.storable)
            .filter(|o| o.os.iter().any(|r| r.arch == "amd64"))
            .min_by_key(|o| o.payload.upstream_bytes)
            .unwrap();
        let b = block_on(up.fetch(&ctx, offer)).unwrap();
        eprintln!(
            "{} -> bundle {} of {} bytes",
            offer.offer_id, b.sha256, b.size_bytes
        );
        for (name, size) in super::super::catalog::tests::bundle_entries(&b) {
            eprintln!("  {name} {size}");
        }
        assert_eq!(std::fs::read_dir(&ctx.temp_dir).unwrap().count(), 0);
    }

    /// Slices a Wi-Fi package downloaded beforehand (for hosts whose route to
    /// Intel's mirror fails): `DETENT_LIVE_INTEL_EXE=<path to
    /// WiFi-24.20.2-Driver64-Win10-Win11.exe>`.
    #[test]
    #[ignore = "live: needs DETENT_LIVE_INTEL_EXE and Intel's catalog"]
    fn live_slice_downloaded_wifi() {
        use futures::executor::block_on;
        let exe = std::path::PathBuf::from(std::env::var_os("DETENT_LIVE_INTEL_EXE").unwrap());
        let (_root, ctx) = shared::live_ctx();
        let batch = block_on(IntelUpstream::new(true).refresh(&ctx)).unwrap();
        let name = exe.file_name().unwrap().to_str().unwrap().to_owned();
        let offer = batch
            .offers
            .iter()
            .find(|o| {
                o.payload.locator["url"]
                    .as_str()
                    .is_some_and(|u| u.ends_with(&name))
            })
            .unwrap();
        let (_, sha1) = shared::hash_file(&exe).unwrap();
        assert_eq!(offer.payload.locator["sha1"].as_str(), Some(sha1.as_str()));
        let work = tempfile::tempdir().unwrap();
        let dir = unpack(&exe, work.path(), &AtomicBool::new(false)).unwrap();
        let b = bundle_from(&ctx, offer, &dir, "local".into()).unwrap();
        eprintln!(
            "{} -> bundle {} of {} bytes",
            offer.offer_id, b.sha256, b.size_bytes
        );
        for (name, size) in super::super::catalog::tests::bundle_entries(&b) {
            eprintln!("  {name} {size}");
        }
    }
}
