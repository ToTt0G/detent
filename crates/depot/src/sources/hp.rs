//! The **HP** upstream: HP Image Assistant's reference files.
//!
//! **Which model.** HP business PCs carry a 4-hex-digit **platform id** as
//! their SMBIOS baseboard product (e.g. `896D` for the EliteBook 840 G9
//! family). `platformList.cab` on `hpia.hpcloud.hp.com` lists every
//! platform HP Image Assistant knows, with the Windows releases it has a
//! reference file for; a subscriber whose platform is not listed is not
//! looked up. The reference file is
//! `ref/<id>/<id>_<arch>_<10.0|11.0>.<release>.cab`, and the release is
//! chosen for the PC's build: the newest one at or below it, else the
//! oldest above it (names are lower case; a file that is missing is
//! skipped for the next candidate). Each (platform, file) is a model for
//! `sources::oem`: read at most daily, read again by
//! [`Indexer::refresh`] while subscribers name it.
//!
//! **Offers.** A reference file (a LZX cabinet holding XML) lists the
//! devices HP knows on the platform (`Devices/Device`: `DeviceId`,
//! `ClassGuid` and the SoftPaqs for it) and the SoftPaqs
//! (`Solutions/UpdateInfo`: id, name, category, version, URL, size,
//! SHA-256, date). Every SoftPaq in a `Driver -` category, or a firmware
//! one (`Firmware`, `BIOS`, `Dock`, offered with `firmware` set), that some
//! device points at is an offer, `hp:<softpaq>:<platform>`, listing those
//! devices' ids (the device list is the platform's, so the platform is part
//! of the id). The version is the SoftPaq's where it reads as a driver
//! version (HP's own versions sometimes do not, and then it is unknown).
//! Applications, utilities and driver packs are not offered.
//!
//! **Fetching** downloads the SoftPaq EXE (HTTPS on `ftp.hp.com`), requires
//! the reference file's size and SHA-256, extracts the archive inside it (a
//! cabinet in older SoftPaqs, a 7z archive at the end of newer 7-Zip
//! self-extractors; `detent_catalog::embedded`, the EXE is never run) and
//! cuts the bundle
//! from the INF that lists the offer's ids. A SoftPaq with several INFs
//! gives one bundle, the INF listing the most of the offer's devices; a PC
//! whose device another INF covers rejects the bundle when it checks it.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::atomic::AtomicBool,
};

use detent_catalog::{
    embedded::{extract_appended_7z, extract_embedded_cab, find_embedded_cab},
    extract::{extract_cab, safe_relative},
    net::AllowList,
};
use detent_core::{ids::HardwareId, version::DriverDate};
use detent_depot_proto::{Inventory, Provenance, SystemInfo, UpstreamKind};
use futures::{FutureExt, future::BoxFuture};

use super::{
    catalog::shared::{self, Scratch, from_catalog, run_blocking},
    oem::{self, Models, child_text, children},
};
use crate::{
    bundle::write_bundle_infs,
    source::{
        Bundle, Ctx, Fetcher, IndexBatch, IndexedOffer, Indexer, OsRange, PayloadRef, SourceError,
    },
};

/// HP's reference and download hosts.
pub const HOSTS: AllowList = AllowList {
    service: "HP",
    hosts: &["hpia.hpcloud.hp.com", "ftp.hp.com", "ftp.ext.hp.com"],
    suffixes: &[],
    upgrade_http: true,
};
/// The platform list.
pub const PLATFORMS_URL: &str = "https://hpia.hpcloud.hp.com/ref/platformList.cab";
/// Largest reference cabinet downloaded (they are ~50–200 KB).
pub const MAX_CATALOG_BYTES: u64 = 32 * 1024 * 1024;
/// Largest SoftPaq downloaded.
pub const MAX_PACKAGE_BYTES: u64 = 3 * 1024 * 1024 * 1024;
/// Most reference file names tried for one PC.
const MAX_TRIES: usize = 3;

/// An HP platform id (4 hex digits), lower case as HP's URLs spell it.
fn platform_id(s: &str) -> Option<String> {
    let s = s.trim();
    (s.len() == 4 && s.bytes().all(|b| b.is_ascii_hexdigit())).then(|| s.to_ascii_lowercase())
}

/// What a subscriber is looked up by.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Query {
    platform: String,
    /// `"amd64"` or `"arm64"`.
    arch: String,
    build: i32,
}

fn query(sys: &SystemInfo, arch: &str, build: i32) -> Option<Query> {
    if !oem::made_by(sys.manufacturer.as_deref(), &["hp", "hewlett-packard"]) {
        return None;
    }
    let platform = sys.baseboard_product.as_deref().and_then(platform_id)?;
    let arch = oem::arch_name(arch).filter(|a| *a != "x86")?;
    Some(Query {
        platform,
        arch: arch.into(),
        build,
    })
}

/// One Windows release a platform has a reference file for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Release {
    /// `64` or `ARM64`, as HP writes it.
    arch: String,
    /// `24h2`, `2009`, … (lower case).
    release: String,
    build: i32,
    windows11: bool,
}

impl Release {
    /// The reference file's key, e.g. `896d_64_11.0.24h2`.
    fn key(&self, platform: &str) -> String {
        let os = if self.windows11 { "11.0" } else { "10.0" };
        format!(
            "{platform}_{}_{os}.{}",
            self.arch.to_ascii_lowercase(),
            self.release
        )
    }
}

/// The releases `platform` has reference files for, from the platform list
/// XML.
fn releases(list: &str, platform: &str) -> Result<Vec<Release>, SourceError> {
    let doc = oem::parse_xml(list)?;
    let mut out = Vec::new();
    for p in children(doc.root_element(), "Platform") {
        if child_text(p, "SystemID")
            .and_then(|s| platform_id(&s))
            .as_deref()
            != Some(platform)
        {
            continue;
        }
        for os in children(p, "OS") {
            let (Some(arch), Some(release), Some(build)) = (
                child_text(os, "OSArchitecture"),
                child_text(os, "OSReleaseIdFilename").map(|r| r.to_ascii_lowercase()),
                child_text(os, "OSBuildId").and_then(|b| b.parse::<i32>().ok()),
            ) else {
                continue;
            };
            if !oem::safe_key(&arch) || !oem::safe_key(&release) {
                continue;
            }
            let windows11 = child_text(os, "IsWindows11").is_some_and(|v| v == "true");
            let r = Release {
                arch,
                release,
                build,
                windows11,
            };
            if !out.contains(&r) {
                out.push(r);
            }
        }
    }
    Ok(out)
}

/// The releases to try for `q`, best first: same architecture; the newest
/// at or below the PC's build, then older ones, then newer ones.
fn candidates(all: &[Release], q: &Query) -> Vec<Release> {
    let mut mine: Vec<Release> = all
        .iter()
        .filter(|r| oem::arch_name(&r.arch) == Some(q.arch.as_str()))
        .cloned()
        .collect();
    mine.sort_by_key(|r| {
        if r.build <= q.build {
            (0, -r.build)
        } else {
            (1, r.build)
        }
    });
    mine.truncate(MAX_TRIES);
    mine
}

/// The offers of one platform's reference XML.
fn reference_offers(
    xml: &str,
    platform: &str,
    arch: &str,
) -> Result<Vec<IndexedOffer>, SourceError> {
    let doc = oem::parse_xml(xml)?;
    let root = doc.root_element();
    // SoftPaq → (device ids, class GUIDs).
    let mut devices: BTreeMap<String, (BTreeSet<HardwareId>, BTreeSet<String>)> = BTreeMap::new();
    for dev in children(root, "Devices").flat_map(|d| children(d, "Device")) {
        let Some(id) = child_text(dev, "DeviceId").and_then(|i| oem::vendor_hwid(&i)) else {
            continue;
        };
        let class = child_text(dev, "ClassGuid").map(|g| g.to_ascii_lowercase());
        let refs = children(dev, "Solutions")
            .flat_map(|s| children(s, "UpdateInfo"))
            .filter_map(|u| u.attribute("IdRef"));
        for sp in refs {
            let e = devices.entry(sp.to_ascii_lowercase()).or_default();
            e.0.insert(id.clone());
            e.1.extend(class.clone());
        }
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for u in children(root, "Solutions").flat_map(|s| children(s, "UpdateInfo")) {
        let Some(sp) = child_text(u, "Id").map(|i| i.to_ascii_lowercase()) else {
            continue;
        };
        if !sp.starts_with("sp") || !oem::safe_key(&sp) || !seen.insert(sp.clone()) {
            continue;
        }
        let category = child_text(u, "Category").unwrap_or_default();
        let firmware = if category.starts_with("Driver") {
            false
        } else if ["Firmware", "BIOS", "Dock"]
            .iter()
            .any(|c| category.starts_with(c))
        {
            true
        } else {
            continue;
        };
        let Some((ids, classes)) = devices.get(&sp) else {
            continue;
        };
        let (Some(url), Some(sha256)) = (
            child_text(u, "Url").and_then(|x| softpaq_url(&x)),
            child_text(u, "SHA256").and_then(|h| oem::sha256_hex(&h)),
        ) else {
            continue;
        };
        let version_text = child_text(u, "Version").unwrap_or_default();
        let name = child_text(u, "Name").unwrap_or_else(|| sp.clone());
        let size = child_text(u, "Size").and_then(|s| s.parse::<u64>().ok());
        let class_guid = match classes.iter().collect::<Vec<_>>()[..] {
            [one] => shared::class(&format!("{{{}}}", one.trim_matches(['{', '}']))),
            _ => None,
        };
        out.push(IndexedOffer {
            offer_id: format!("hp:{sp}:{platform}"),
            upstream: UpstreamKind::Hp,
            hardware_ids: ids.iter().cloned().collect(),
            os: vec![OsRange {
                arch: arch.into(),
                min_build: 0,
                max_build: 0,
            }],
            version: oem::loose_version(&version_text),
            date: child_text(u, "DateReleased").and_then(|d| DriverDate::parse(&d).ok()),
            provider: Some("HP".into()),
            class_guid,
            title: format!("{name} {version_text}"),
            model_titles: Default::default(),
            firmware,
            effect: Default::default(),
            name_only_ids: Default::default(),
            score_hint: None,
            payload: PayloadRef {
                locator: serde_json::json!({
                    "url": url,
                    "sha256": sha256,
                    "size": size,
                    "softpaq": sp,
                    "category": category,
                }),
                upstream_bytes: size,
                storable: true,
            },
        });
    }
    Ok(out)
}

/// HP writes SoftPaq URLs without a scheme (`ftp.hp.com/pub/softpaq/…`);
/// they are fetched over HTTPS.
fn softpaq_url(s: &str) -> Option<String> {
    let s = s.trim();
    let full = if s.contains("://") {
        s.to_owned()
    } else {
        format!("https://{s}")
    };
    let url = HOSTS.check(&full)?;
    let path = url.splitn(4, '/').nth(3)?;
    safe_relative(path)?;
    Some(url)
}

/// Downloads a reference cabinet and returns the XML inside (blocking).
fn read_cab_xml(ctx: &Ctx, url: &str, cancel: &AtomicBool) -> Result<String, SourceError> {
    let scratch = Scratch::new(ctx, "hp-ref")?;
    let cab = scratch.path().join("ref.cab");
    shared::net(ctx)
        .download(url, &HOSTS, &cab, MAX_CATALOG_BYTES, &|_, _| {}, cancel)
        .map_err(from_catalog)?;
    let dir = scratch.path().join("x");
    extract_cab(&cab, &dir, &|_, _| {}, cancel).map_err(from_catalog)?;
    let xml = std::fs::read_dir(&dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("xml")))
        .ok_or_else(|| SourceError::BadData(format!("{url}: no XML inside")))?;
    oem::xml_text(&oem::read_capped(&xml, oem::MAX_XML_BYTES)?)
}

/// A model key: `<platform>_<arch>_<os>.<release>` plus the depot's
/// architecture name.
fn split_key(key: &str) -> Option<(&str, &str)> {
    let platform = key.get(..4)?;
    platform_id(platform)?;
    Some((platform, key))
}

/// The offers of the reference file `key` (blocking).
fn read_model(ctx: &Ctx, key: &str, cancel: &AtomicBool) -> Result<Vec<IndexedOffer>, SourceError> {
    let (platform, _) = split_key(key)
        .ok_or_else(|| SourceError::BadData(format!("unusable HP model key {key:?}")))?;
    let arch = if key.contains("_arm64_") {
        "arm64"
    } else {
        "amd64"
    };
    let url = format!("https://hpia.hpcloud.hp.com/ref/{platform}/{key}.cab");
    reference_offers(&read_cab_xml(ctx, &url, cancel)?, platform, arch)
}

/// The reference file to read for `q`: the first candidate that exists
/// (blocking). `None` if HP lists none for the platform.
fn pick_reference(
    ctx: &Ctx,
    q: &Query,
    cancel: &AtomicBool,
) -> Result<Option<(String, Vec<IndexedOffer>)>, SourceError> {
    let list = read_cab_xml(ctx, PLATFORMS_URL, cancel)?;
    let models = Models::new(ctx);
    let mut last_err = None;
    for r in candidates(&releases(&list, &q.platform)?, q) {
        let key = r.key(&q.platform);
        match models.offers(&key, || read_model(ctx, &key, cancel)) {
            Ok(offers) => return Ok(Some((key, offers))),
            Err(e) => last_err = Some(e),
        }
    }
    last_err.map_or(Ok(None), Err)
}

/// The HP upstream.
#[derive(Debug, Default)]
pub struct HpUpstream;

impl HpUpstream {
    /// A new upstream.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Indexer for HpUpstream {
    fn upstream(&self) -> UpstreamKind {
        UpstreamKind::Hp
    }

    fn refresh<'a>(&'a self, ctx: &'a Ctx) -> BoxFuture<'a, Result<IndexBatch, SourceError>> {
        let ctx = ctx.clone();
        run_blocking("depot-hp-refresh", move |cancel| {
            let models = Models::new(&ctx);
            let mut offers = Vec::new();
            for key in models.keys()? {
                offers.extend(models.offers(&key, || read_model(&ctx, &key, cancel))?);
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
            &inventory.target.arch,
            inventory.target.build,
        );
        run_blocking("depot-hp-index", move |cancel| {
            let Some(q) = q else {
                return Ok(IndexBatch::default());
            };
            let Some((key, offers)) = pick_reference(&ctx, &q, cancel)? else {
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

/// What a fetch needs from an HP offer.
#[derive(Debug, PartialEq, Eq)]
struct Locator {
    url: String,
    sha256: String,
    size: Option<u64>,
}

fn locator(offer: &IndexedOffer) -> Result<Locator, SourceError> {
    let l = &offer.payload.locator;
    let s = |k: &str| l.get(k).and_then(serde_json::Value::as_str);
    let url = s("url")
        .and_then(softpaq_url)
        .ok_or_else(|| SourceError::BadData(format!("{}: no HP URL", offer.offer_id)))?;
    let sha256 = s("sha256")
        .and_then(oem::sha256_hex)
        .ok_or_else(|| SourceError::BadData(format!("{}: no SHA-256", offer.offer_id)))?;
    let size = l.get("size").and_then(serde_json::Value::as_u64);
    Ok(Locator { url, sha256, size })
}

/// Downloads, checks and slices one HP offer (blocking).
fn fetch_offer(
    ctx: &Ctx,
    offer: &IndexedOffer,
    cancel: &AtomicBool,
) -> Result<Bundle, SourceError> {
    let loc = locator(offer)?;
    let scratch = Scratch::new(ctx, "hp")?;
    let exe = scratch.path().join("softpaq.exe");
    oem::download_checked(
        ctx,
        &loc.url,
        &HOSTS,
        &exe,
        loc.size,
        &loc.sha256,
        MAX_PACKAGE_BYTES,
        cancel,
    )?;
    let dir = scratch.path().join("x");
    unpack(&exe, &dir, cancel)?;
    std::fs::remove_file(&exe)?;
    bundle_from(ctx, offer, &dir, loc)
}

/// Extracts a SoftPaq: older ones hold a cabinet, newer ones are 7-Zip
/// self-extractors with the archive at the end. A cabinet header that does
/// not extract (bytes in a 7-Zip stub that look like one) falls back to the
/// 7z archive.
fn unpack(exe: &Path, dir: &Path, cancel: &AtomicBool) -> Result<(), SourceError> {
    let mut f = std::io::BufReader::new(std::fs::File::open(exe)?);
    let len = std::fs::metadata(exe)?.len();
    let has_cab = find_embedded_cab(&mut f, len)?.is_some();
    drop(f);
    let sevenz = || extract_appended_7z(exe, dir, &|_, _| {}, cancel).map_err(from_catalog);
    if has_cab {
        if let Err(e) = extract_embedded_cab(exe, dir, &|_, _| {}, cancel) {
            return sevenz().map_err(|_| from_catalog(e)).map(drop);
        }
    } else {
        sevenz()?;
    }
    Ok(())
}

/// The bundle for `offer` from its SoftPaq extracted into `dir`.
fn bundle_from(
    ctx: &Ctx,
    offer: &IndexedOffer,
    dir: &Path,
    loc: Locator,
) -> Result<Bundle, SourceError> {
    let arch = oem::offer_arch(offer);
    let infs = oem::pick_infs_for_arch(dir, &offer.hardware_ids, arch)?.ok_or_else(|| {
        SourceError::BadData(format!(
            "no INF in HP's SoftPaq lists the offer's devices for {arch}"
        ))
    })?;
    write_bundle_infs(
        &ctx.shelf_dir,
        &infs,
        &offer.offer_id,
        UpstreamKind::Hp,
        Provenance {
            source: loc.url,
            upstream_sha256: Some(loc.sha256),
            fetched_at: shared::now_rfc3339(),
        },
    )
}

impl Fetcher for HpUpstream {
    fn upstream(&self) -> UpstreamKind {
        UpstreamKind::Hp
    }

    fn fetch<'a>(
        &'a self,
        ctx: &'a Ctx,
        offer: &'a IndexedOffer,
    ) -> BoxFuture<'a, Result<Bundle, SourceError>> {
        let (ctx, offer) = (ctx.clone(), offer.clone());
        run_blocking("depot-hp-fetch", move |cancel| {
            fetch_offer(&ctx, &offer, cancel)
        })
        .boxed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A trimmed `platformList.xml`.
    const PLATFORMS: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<ImagePal>
  <Platform>
    <ProductName Id="2101000813">HP EliteBook 840 14 inch G9 Notebook PC</ProductName>
    <OS><OSArchitecture>64</OSArchitecture><OSReleaseIdFilename>2009</OSReleaseIdFilename><OSBuildId>19042</OSBuildId><IsWindows11>false</IsWindows11></OS>
    <OS><OSArchitecture>64</OSArchitecture><OSReleaseIdFilename>22H2</OSReleaseIdFilename><OSBuildId>19045</OSBuildId><IsWindows11>false</IsWindows11></OS>
    <OS><OSArchitecture>64</OSArchitecture><OSReleaseIdFilename>22H2</OSReleaseIdFilename><OSBuildId>22621</OSBuildId><IsWindows11>true</IsWindows11></OS>
    <OS><OSArchitecture>64</OSArchitecture><OSReleaseIdFilename>24H2</OSReleaseIdFilename><OSBuildId>26100</OSBuildId><IsWindows11>true</IsWindows11></OS>
    <OS><OSArchitecture>64</OSArchitecture><OSReleaseIdFilename>26H2</OSReleaseIdFilename><OSBuildId>26300</OSBuildId><IsWindows11>true</IsWindows11></OS>
    <OS><OSArchitecture>ARM64</OSArchitecture><OSReleaseIdFilename>24H2</OSReleaseIdFilename><OSBuildId>26100</OSBuildId><IsWindows11>true</IsWindows11></OS>
    <SystemFamily>103C_5336AN</SystemFamily>
    <SystemID>896d</SystemID>
  </Platform>
  <Platform>
    <OS><OSArchitecture>64</OSArchitecture><OSReleaseIdFilename>../x</OSReleaseIdFilename><OSBuildId>1</OSBuildId></OS>
    <SystemID>0266</SystemID>
  </Platform>
</ImagePal>"#;

    /// A trimmed reference file.
    const REFERENCE: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<ImagePal>
  <SystemInfo><System><SystemID>896D</SystemID>
    <Solutions><UpdateInfo IdRef="sp175999" /></Solutions>
  </System></SystemInfo>
  <Devices>
    <Device>
      <ClassGuid>4D36E97D-E325-11CE-BFC1-08002BE10318</ClassGuid>
      <DeviceId>PCI\VEN_8086&amp;DEV_51E8&amp;SUBSYS_896D103C</DeviceId>
      <DriverVersion>30.100.2148.1</DriverVersion>
      <Solutions><UpdateInfo IdRef="sp143546" /></Solutions>
    </Device>
    <Device>
      <ClassGuid>4D36E97D-E325-11CE-BFC1-08002BE10318</ClassGuid>
      <DeviceId>ACPI\INTC1055</DeviceId>
      <Solutions><UpdateInfo IdRef="sp143546" /></Solutions>
    </Device>
    <Device>
      <ClassGuid>4d36e96c-e325-11ce-bfc1-08002be10318</ClassGuid>
      <DeviceId>HDAUDIO\FUNC_01&amp;VEN_10EC&amp;DEV_0236&amp;SUBSYS_103C896D</DeviceId>
      <Solutions><UpdateInfo IdRef="sp174853" /><UpdateInfo IdRef="sp165987" /></Solutions>
    </Device>
    <Device><DeviceId>USB\VID_0BDA&amp;PID_5634</DeviceId><Solutions><UpdateInfo IdRef="spEVIL" /></Solutions></Device>
    <Device><DeviceId>USB\VID_*</DeviceId><Solutions><UpdateInfo IdRef="sp143546" /></Solutions></Device>
  </Devices>
  <Solutions>
    <UpdateInfo Supersedes="sp173990">
      <Id>sp175999</Id><Name>HP BIOS and System Firmware (U70/U71/U76)</Name><Category>BIOS - System Firmware</Category>
      <Version>01.20.02</Version><Url>ftp.hp.com/pub/softpaq/sp175501-176000/sp175999.exe</Url>
      <SHA256>83CAE9D197D2FEA8336269EE1656F3C9D2AD2F9F8AF0938B0A38D78F914334D2</SHA256><Size>75683896</Size>
    </UpdateInfo>
    <UpdateInfo>
      <Id>sp143546</Id><Name>Intel Serial IO Driver</Name><Category>Driver - Chipset</Category>
      <Version>30.100.2237.26</Version><Url>ftp.hp.com/pub/softpaq/sp143501-144000/sp143546.exe</Url>
      <SHA256>0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF</SHA256><Size>1320648</Size>
      <DateReleased>2023-01-23</DateReleased>
    </UpdateInfo>
    <UpdateInfo>
      <Id>sp174853</Id><Name>Realtek High-Definition (HD) Audio Driver</Name><Category>Driver - Audio</Category>
      <Version>6.0.10016.1 A 1</Version><Url>https://ftp.hp.com/pub/softpaq/sp174501-175000/sp174853.exe</Url>
      <SHA256>1111111111111111111111111111111111111111111111111111111111111111</SHA256><Size>369330624</Size>
    </UpdateInfo>
    <UpdateInfo>
      <Id>sp165987</Id><Name>HP Services Scan</Name><Category>Software - Solutions</Category>
      <Url>ftp.hp.com/pub/softpaq/sp165501-166000/sp165987.exe</Url>
      <SHA256>2222222222222222222222222222222222222222222222222222222222222222</SHA256>
    </UpdateInfo>
    <UpdateInfo>
      <Id>spEVIL</Id><Name>Elsewhere</Name><Category>Driver - Network</Category>
      <Url>evil.example/sp1.exe</Url>
      <SHA256>3333333333333333333333333333333333333333333333333333333333333333</SHA256>
    </UpdateInfo>
  </Solutions>
</ImagePal>"#;

    fn sys(m: &str, board: &str) -> SystemInfo {
        SystemInfo {
            manufacturer: Some(m.into()),
            baseboard_product: Some(board.into()),
            ..SystemInfo::default()
        }
    }

    #[test]
    fn the_reference_file_follows_the_pc_build() {
        let q = query(&sys("HP", "896D"), "amd64", 26100).unwrap();
        assert_eq!(q.platform, "896d");
        assert!(query(&sys("Dell Inc.", "896D"), "amd64", 26100).is_none());
        assert!(query(&sys("HP", "Z420"), "amd64", 26100).is_none());
        let all = releases(PLATFORMS, "896d").unwrap();
        let keys = |q: &Query| -> Vec<String> {
            candidates(&all, q).iter().map(|r| r.key("896d")).collect()
        };
        assert_eq!(
            keys(&q),
            [
                "896d_64_11.0.24h2",
                "896d_64_11.0.22h2",
                "896d_64_10.0.22h2"
            ]
        );
        // Newer than every release: the newest. Older: the oldest first.
        assert_eq!(
            keys(&Query {
                build: 27000,
                ..q.clone()
            })[0],
            "896d_64_11.0.26h2"
        );
        assert_eq!(
            keys(&Query {
                build: 17763,
                ..q.clone()
            })[0],
            "896d_64_10.0.2009"
        );
        assert_eq!(
            keys(&Query {
                arch: "arm64".into(),
                ..q.clone()
            }),
            ["896d_arm64_11.0.24h2"]
        );
        // Unsafe release names are dropped.
        assert!(releases(PLATFORMS, "0266").unwrap().is_empty());
        assert_eq!(split_key("896d_64_11.0.24h2").unwrap().0, "896d");
        assert!(split_key("zz").is_none());
    }

    #[test]
    fn reference_maps_to_offers() {
        let o = reference_offers(REFERENCE, "896d", "amd64").unwrap();
        let names: Vec<&str> = o.iter().map(|o| o.offer_id.as_str()).collect();
        // The BIOS has no devices; software is not offered; the foreign
        // URL is refused.
        assert_eq!(names, ["hp:sp143546:896d", "hp:sp174853:896d"]);
        let sio = &o[0];
        assert_eq!(
            sio.hardware_ids
                .iter()
                .map(HardwareId::as_str)
                .collect::<Vec<_>>(),
            ["ACPI\\INTC1055", "PCI\\VEN_8086&DEV_51E8&SUBSYS_896D103C"]
        );
        assert_eq!(sio.version.unwrap().to_string(), "30.100.2237.26");
        assert_eq!(sio.date.unwrap().to_string(), "2023-01-23");
        assert_eq!(
            sio.class_guid.as_ref().unwrap().as_str(),
            "{4d36e97d-e325-11ce-bfc1-08002be10318}"
        );
        assert!(!sio.firmware);
        let loc = locator(sio).unwrap();
        assert_eq!(
            loc.url,
            "https://ftp.hp.com/pub/softpaq/sp143501-144000/sp143546.exe"
        );
        assert_eq!(
            loc.sha256,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
        assert_eq!(loc.size, Some(1_320_648));
        assert_eq!(o[1].version.unwrap().to_string(), "6.0.10016.1");
        assert_eq!(softpaq_url("ftp.hp.com/pub/../../x.exe"), None);
        assert_eq!(
            softpaq_url("http://ftp.hp.com/a.exe").unwrap(),
            "https://ftp.hp.com/a.exe"
        );
    }

    #[test]
    #[ignore = "live: reads HP's reference file for an EliteBook 840 G9"]
    fn live_index() {
        use futures::executor::block_on;
        let (_root, ctx) = shared::live_ctx();
        let mut inv = shared::sample_inventory();
        inv.system = sys("HP", "896D");
        let up = HpUpstream::new();
        let batch = block_on(up.for_inventory(&ctx, &inv)).unwrap();
        let fw = batch.offers.iter().filter(|o| o.firmware).count();
        eprintln!("hp 896d: {} offers ({fw} firmware)", batch.offers.len());
        assert!(!batch.offers.is_empty());
        let again = block_on(up.refresh(&ctx)).unwrap();
        assert_eq!(again.offers, batch.offers);
    }

    #[test]
    #[ignore = "live: downloads and slices one small HP SoftPaq"]
    fn live_fetch() {
        use futures::executor::block_on;
        let (_root, ctx) = shared::live_ctx();
        let mut inv = shared::sample_inventory();
        inv.system = sys("HP", "896D");
        let up = HpUpstream::new();
        let batch = block_on(up.for_inventory(&ctx, &inv)).unwrap();
        let mut offers: Vec<&IndexedOffer> = batch.offers.iter().filter(|o| !o.firmware).collect();
        offers.sort_by_key(|o| o.payload.upstream_bytes.unwrap_or(u64::MAX));
        // The smallest SoftPaqs are sometimes installers without an INF;
        // take the first of the small ones that slices.
        for offer in offers.iter().take(4) {
            eprintln!(
                "fetching {} ({:?} bytes): {}",
                offer.offer_id, offer.payload.upstream_bytes, offer.title
            );
            match block_on(up.fetch(&ctx, offer)) {
                Ok(bundle) => {
                    let f = std::fs::File::open(&bundle.path).unwrap();
                    let z = zip::ZipArchive::new(f).unwrap();
                    let names: Vec<String> =
                        z.file_names().map(|n| n.unwrap().into_owned()).collect();
                    eprintln!(
                        "bundle {} ({} bytes) {names:?}",
                        bundle.sha256, bundle.size_bytes
                    );
                    assert!(std::fs::read_dir(&ctx.temp_dir).unwrap().next().is_none());
                    return;
                }
                Err(e) => eprintln!("  {e}"),
            }
        }
        panic!("no small SoftPaq sliced");
    }
}
