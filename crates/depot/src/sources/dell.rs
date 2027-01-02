//! The **Dell** upstream: Dell Command | Update's catalogs.
//!
//! **Which model.** `CatalogIndexPC.cab` on `downloads.dell.com` lists every
//! client model by **system id** (4 hex digits, the SMBIOS SKU on Dell
//! PCs) with the path and SHA-256 of its own catalog. A subscriber whose
//! SMBIOS manufacturer is Dell (or Alienware) is looked up by its SKU, or,
//! without one, by its model name when exactly one model has that name.
//! Each model's offers are kept for a day; [`Indexer::refresh`] reads every
//! model a subscriber named in the last 60 days again (`sources::oem`).
//!
//! **Offers.** The per-model catalog (a LZX cabinet holding UTF-16 XML)
//! lists every Dell Update Package for the model. Drivers (`DRVR`) and
//! firmware (`FRMW`, `BIOS`, offered with `firmware` set) that name devices
//! become offers; applications do not. A package's `SupportedDCHDevices`
//! entries are one INF each (with its own version), so each is its own
//! offer, `dell:<release id>:<Dell version>:<device guid>:<arch>`; older
//! packages list `SupportedDevices` for the whole package,
//! `dell:<release id>:<Dell version>:pkg:<arch>`. Hardware ids are
//! `PCI\VEN_v&DEV_d` (with `&SUBSYS_` when Dell names the subsystem) from
//! `PCIInfo`, and the literal ids of `Generic` entries; `PnPInfo` pairs are
//! not hardware ids and are skipped. One offer per architecture the package
//! supports, from the earliest Windows build it names (Windows 11 only:
//! 22000).
//!
//! **Fetching** downloads the package from `downloads.dell.com`, requires
//! the catalog's size and SHA-256, extracts the 7z archive appended to the
//! EXE (`detent_catalog::embedded`, the package is never run) and cuts the
//! bundle from the INF that lists the offer's ids for its architecture.

use std::{collections::BTreeMap, path::Path, sync::atomic::AtomicBool};

use detent_catalog::{
    embedded::extract_appended_7z,
    extract::{extract_cab, safe_relative},
    net::AllowList,
};
use detent_core::version::{DriverDate, DriverVersion};
use detent_depot_proto::{Inventory, Provenance, SystemInfo, UpstreamKind};
use futures::{FutureExt, future::BoxFuture};
use roxmltree::Node;

use super::{
    catalog::shared::{self, Scratch, from_catalog, run_blocking},
    oem::{self, Models, child, child_text, children},
};
use crate::{
    bundle::write_bundle_infs,
    source::{
        Bundle, Ctx, Fetcher, IndexBatch, IndexedOffer, Indexer, OsRange, PayloadRef, SourceError,
    },
};

/// Dell's catalog and download host.
pub const HOSTS: AllowList = AllowList {
    service: "Dell",
    hosts: &["downloads.dell.com", "dl.dell.com"],
    suffixes: &[],
    upgrade_http: true,
};
/// The model index.
pub const INDEX_URL: &str = "https://downloads.dell.com/catalog/CatalogIndexPC.cab";
/// Largest catalog cabinet downloaded (the index is ~0.5 MB, a model's
/// catalog under 1 MB).
pub const MAX_CATALOG_BYTES: u64 = 32 * 1024 * 1024;
/// Largest Dell Update Package downloaded.
pub const MAX_PACKAGE_BYTES: u64 = 3 * 1024 * 1024 * 1024;

/// One model in the index.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ModelRef {
    system_id: String,
    path: String,
    sha256: String,
}

/// A Dell system id (4 hex digits, upper case), if `s` is one.
fn system_id(s: &str) -> Option<String> {
    let s = s.trim();
    (s.len() == 4 && s.bytes().all(|b| b.is_ascii_hexdigit())).then(|| s.to_ascii_uppercase())
}

/// What to look the subscriber up by: its system id, or its model name.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Query {
    SystemId(String),
    Model(String),
}

fn query(sys: &SystemInfo) -> Option<Query> {
    if !oem::made_by(sys.manufacturer.as_deref(), &["dell", "alienware"]) {
        return None;
    }
    if let Some(id) = sys.sku.as_deref().and_then(system_id) {
        return Some(Query::SystemId(id));
    }
    let model = sys.model.as_deref()?.trim();
    let model = model
        .strip_prefix("Dell ")
        .or_else(|| model.strip_prefix("DELL "))
        .unwrap_or(model)
        .trim();
    (!model.is_empty()).then(|| Query::Model(model.to_ascii_lowercase()))
}

/// The model `q` names in the index XML, if exactly one matches.
fn find_model(index: &str, q: &Query) -> Result<Option<ModelRef>, SourceError> {
    let doc = oem::parse_xml(index)?;
    let mut found: Vec<ModelRef> = Vec::new();
    for group in children(doc.root_element(), "GroupManifest") {
        let Some(info) = child(group, "ManifestInformation") else {
            continue;
        };
        let (Some(path), Some(sha256)) = (info.attribute("path"), sha256_of(info)) else {
            continue;
        };
        let models = children(group, "SupportedSystems")
            .flat_map(|s| children(s, "Brand"))
            .flat_map(|b| children(b, "Model"));
        for m in models {
            let Some(id) = m.attribute("systemID").and_then(system_id) else {
                continue;
            };
            let hit = match q {
                Query::SystemId(want) => *want == id,
                Query::Model(name) => {
                    child_text(m, "Display").is_some_and(|d| d.to_ascii_lowercase() == *name)
                }
            };
            if hit && !found.iter().any(|f| f.system_id == id) {
                found.push(ModelRef {
                    system_id: id,
                    path: path.to_owned(),
                    sha256: sha256.clone(),
                });
            }
        }
    }
    Ok((found.len() == 1).then(|| found.remove(0)))
}

/// The SHA-256 in a node's `Cryptography` (or its own `Hash`es).
fn sha256_of(node: Node<'_, '_>) -> Option<String> {
    child(node, "Cryptography")
        .into_iter()
        .flat_map(|c| children(c, "Hash"))
        .find(|h| {
            h.attribute("algorithm")
                .is_some_and(|a| a.eq_ignore_ascii_case("SHA256"))
        })
        .and_then(|h| h.text())
        .and_then(oem::sha256_hex)
}

/// `October 29, 2026` (Dell's `releaseDate`).
fn long_date(s: &str) -> Option<DriverDate> {
    const MONTHS: [&str; 12] = [
        "january",
        "february",
        "march",
        "april",
        "may",
        "june",
        "july",
        "august",
        "september",
        "october",
        "november",
        "december",
    ];
    let mut it = s.split([' ', ',']).filter(|p| !p.is_empty());
    let month = it.next()?.to_ascii_lowercase();
    let m = MONTHS.iter().position(|n| *n == month)?;
    let day: u8 = it.next()?.parse().ok()?;
    let year: u16 = it.next()?.parse().ok()?;
    DriverDate::new(year, u8::try_from(m + 1).ok()?, day).ok()
}

/// A path relative to `downloads.dell.com`, if it is a plain one.
fn dell_url(path: &str) -> Option<String> {
    safe_relative(path)?;
    let url = format!("https://downloads.dell.com/{}", path.replace('\\', "/"));
    HOSTS.check(&url)
}

/// The OS ranges of a package: per architecture, from the earliest build
/// it names (22000 when it names only Windows 11).
fn os_ranges(comp: Node<'_, '_>) -> Vec<OsRange> {
    let base: i32 = comp
        .attribute("baseBuildNumber")
        .and_then(|b| b.parse().ok())
        .unwrap_or(0);
    // arch → (any OS, any OS that is not Windows 11)
    let mut by_arch: BTreeMap<&'static str, bool> = BTreeMap::new();
    let oses =
        children(comp, "SupportedOperatingSystems").flat_map(|s| children(s, "OperatingSystem"));
    for os in oses {
        let Some(arch) = os.attribute("osArch").and_then(oem::arch_name) else {
            continue;
        };
        let w11 = child_text(os, "Display").is_some_and(|d| d.contains("Windows 11"));
        *by_arch.entry(arch).or_insert(false) |= !w11;
    }
    by_arch
        .into_iter()
        .map(|(arch, older)| OsRange {
            arch: arch.into(),
            min_build: if older { base.max(0) } else { base.max(22000) },
            max_build: 0,
        })
        .collect()
}

/// The hardware ids a `Device` element names.
fn device_ids(dev: Node<'_, '_>) -> Vec<detent_core::ids::HardwareId> {
    let hex4 = |s: Option<&str>| {
        s.map(str::trim)
            .filter(|v| v.len() == 4 && v.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(str::to_ascii_uppercase)
    };
    let mut out = Vec::new();
    for pci in children(dev, "PCIInfo") {
        let (Some(ven), Some(id)) = (
            hex4(pci.attribute("vendorID")),
            hex4(pci.attribute("deviceID")),
        ) else {
            continue;
        };
        let mut s = format!("PCI\\VEN_{ven}&DEV_{id}");
        if let (Some(sv), Some(sd)) = (
            hex4(pci.attribute("subVendorID")),
            hex4(pci.attribute("subDeviceID")),
        ) {
            s.push_str(&format!("&SUBSYS_{sd}{sv}"));
        }
        out.extend(shared::hwid(&s));
    }
    for g in children(dev, "Generic") {
        out.extend(g.text().and_then(oem::vendor_hwid));
    }
    out.sort();
    out.dedup();
    out
}

/// The offers of one model's catalog XML.
fn model_offers(xml: &str) -> Result<Vec<IndexedOffer>, SourceError> {
    let doc = oem::parse_xml(xml)?;
    let mut out = Vec::new();
    for comp in children(doc.root_element(), "SoftwareComponent") {
        out.extend(component_offers(comp));
    }
    Ok(out)
}

fn component_offers(comp: Node<'_, '_>) -> Vec<IndexedOffer> {
    let kind = child(comp, "ComponentType")
        .and_then(|c| c.attribute("value"))
        .unwrap_or("");
    let firmware = match kind {
        "DRVR" => false,
        "FRMW" | "BIOS" => true,
        _ => return Vec::new(),
    };
    let (Some(release), Some(path), Some(sha256)) = (
        comp.attribute("releaseID").filter(|r| oem::safe_key(r)),
        comp.attribute("path"),
        sha256_of(comp),
    ) else {
        return Vec::new();
    };
    let Some(url) = dell_url(path) else {
        return Vec::new();
    };
    let dell_version = comp
        .attribute("dellVersion")
        .filter(|v| oem::safe_key(v))
        .unwrap_or("A00");
    let vendor_version = comp.attribute("vendorVersion").unwrap_or("");
    let name = child(comp, "Name")
        .and_then(|n| child_text(n, "Display"))
        .unwrap_or_else(|| format!("Dell package {release}"));
    let date = comp
        .attribute("releaseDate")
        .and_then(long_date)
        .or_else(|| {
            comp.attribute("dateTime")
                .and_then(|d| d.get(..10))
                .and_then(|d| DriverDate::parse(d).ok())
        });
    let size = comp.attribute("size").and_then(|s| s.parse::<u64>().ok());
    let category = child(comp, "Category")
        .and_then(|c| c.attribute("value"))
        .unwrap_or("");
    let os = os_ranges(comp);

    // (part, version, ids): one per DCH INF, or one for the package.
    let mut parts: Vec<(String, Option<DriverVersion>, Vec<_>)> = Vec::new();
    for dev in children(comp, "SupportedDCHDevices").flat_map(|d| children(d, "Device")) {
        let Some(guid) = dev.attribute("guid").filter(|g| oem::safe_key(g)) else {
            continue;
        };
        let version = dev
            .attribute("version")
            .and_then(oem::loose_version)
            .or_else(|| oem::loose_version(vendor_version));
        let ids = device_ids(dev);
        if !ids.is_empty() {
            parts.push((guid.to_ascii_lowercase(), version, ids));
        }
    }
    let mut pkg_ids: Vec<_> = children(comp, "SupportedDevices")
        .flat_map(|d| children(d, "Device"))
        .flat_map(device_ids)
        .collect();
    pkg_ids.sort();
    pkg_ids.dedup();
    if !pkg_ids.is_empty() {
        parts.push(("pkg".into(), oem::loose_version(vendor_version), pkg_ids));
    }

    let mut out = Vec::new();
    for (part, version, ids) in parts {
        for range in &os {
            out.push(IndexedOffer {
                offer_id: format!("dell:{release}:{dell_version}:{part}:{}", range.arch),
                upstream: UpstreamKind::Dell,
                hardware_ids: ids.clone(),
                os: vec![range.clone()],
                version,
                date,
                provider: Some("Dell".into()),
                class_guid: None,
                title: format!("{name} {vendor_version} ({dell_version})"),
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
                        "release_id": release,
                        "category": category,
                    }),
                    upstream_bytes: size,
                    storable: true,
                },
            });
        }
    }
    out
}

/// Downloads a catalog cabinet, checks its SHA-256 if known, and returns
/// the one XML file inside as text (blocking).
fn read_catalog(
    ctx: &Ctx,
    url: &str,
    sha256: Option<&str>,
    cancel: &AtomicBool,
) -> Result<String, SourceError> {
    let scratch = Scratch::new(ctx, "dell-catalog")?;
    let cab = scratch.path().join("catalog.cab");
    match sha256 {
        Some(h) => {
            oem::download_checked(ctx, url, &HOSTS, &cab, None, h, MAX_CATALOG_BYTES, cancel)?;
        }
        None => {
            shared::net(ctx)
                .download(url, &HOSTS, &cab, MAX_CATALOG_BYTES, &|_, _| {}, cancel)
                .map_err(from_catalog)?;
        }
    }
    let dir = scratch.path().join("x");
    extract_cab(&cab, &dir, &|_, _| {}, cancel).map_err(from_catalog)?;
    let xml = std::fs::read_dir(&dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("xml")))
        .ok_or_else(|| SourceError::BadData(format!("{url}: no XML inside")))?;
    oem::xml_text(&oem::read_capped(&xml, oem::MAX_XML_BYTES)?)
}

/// The model `q` names, from the index (blocking).
fn lookup(ctx: &Ctx, q: &Query, cancel: &AtomicBool) -> Result<Option<ModelRef>, SourceError> {
    find_model(&read_catalog(ctx, INDEX_URL, None, cancel)?, q)
}

/// The offers of the model with system id `id` (blocking).
fn read_model(ctx: &Ctx, id: &str, cancel: &AtomicBool) -> Result<Vec<IndexedOffer>, SourceError> {
    let Some(m) = lookup(ctx, &Query::SystemId(id.to_owned()), cancel)? else {
        return Ok(Vec::new());
    };
    let url = dell_url(&m.path)
        .ok_or_else(|| SourceError::BadData(format!("unusable catalog path {:?}", m.path)))?;
    model_offers(&read_catalog(ctx, &url, Some(&m.sha256), cancel)?)
}

/// The Dell upstream.
#[derive(Debug, Default)]
pub struct DellUpstream;

impl DellUpstream {
    /// A new upstream.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Indexer for DellUpstream {
    fn upstream(&self) -> UpstreamKind {
        UpstreamKind::Dell
    }

    fn refresh<'a>(&'a self, ctx: &'a Ctx) -> BoxFuture<'a, Result<IndexBatch, SourceError>> {
        let ctx = ctx.clone();
        run_blocking("depot-dell-refresh", move |cancel| {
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
        let q = query(&inventory.system);
        run_blocking("depot-dell-index", move |cancel| {
            let key = match q {
                None => return Ok(IndexBatch::default()),
                Some(Query::SystemId(id)) => id,
                Some(q @ Query::Model(_)) => match lookup(&ctx, &q, cancel)? {
                    Some(m) => m.system_id,
                    None => return Ok(IndexBatch::default()),
                },
            };
            let models = Models::new(&ctx);
            models.remember(&key)?;
            Ok(IndexBatch {
                offers: models.offers(&key, || read_model(&ctx, &key, cancel))?,
                replace_all: false,
            })
        })
        .boxed()
    }
}

/// What a fetch needs from a Dell offer.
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
        .and_then(|u| HOSTS.check(u))
        .ok_or_else(|| SourceError::BadData(format!("{}: no Dell URL", offer.offer_id)))?;
    let sha256 = s("sha256")
        .and_then(oem::sha256_hex)
        .ok_or_else(|| SourceError::BadData(format!("{}: no SHA-256", offer.offer_id)))?;
    let size = l.get("size").and_then(serde_json::Value::as_u64);
    Ok(Locator { url, sha256, size })
}

/// Downloads, checks and slices one Dell offer (blocking).
fn fetch_offer(
    ctx: &Ctx,
    offer: &IndexedOffer,
    cancel: &AtomicBool,
) -> Result<Bundle, SourceError> {
    let loc = locator(offer)?;
    let scratch = Scratch::new(ctx, "dell")?;
    let exe = scratch.path().join("package.exe");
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
    extract_appended_7z(&exe, &dir, &|_, _| {}, cancel).map_err(from_catalog)?;
    std::fs::remove_file(&exe)?;
    bundle_from(ctx, offer, &dir, loc)
}

/// The bundle for `offer` from its package extracted into `dir`.
fn bundle_from(
    ctx: &Ctx,
    offer: &IndexedOffer,
    dir: &Path,
    loc: Locator,
) -> Result<Bundle, SourceError> {
    let arch = oem::offer_arch(offer);
    let infs = oem::pick_infs_for_arch(dir, &offer.hardware_ids, arch)?.ok_or_else(|| {
        SourceError::BadData(format!(
            "no INF in Dell's package lists the offer's devices for {arch}"
        ))
    })?;
    write_bundle_infs(
        &ctx.shelf_dir,
        &infs,
        &offer.offer_id,
        UpstreamKind::Dell,
        Provenance {
            source: loc.url,
            upstream_sha256: Some(loc.sha256),
            fetched_at: shared::now_rfc3339(),
        },
    )
}

impl Fetcher for DellUpstream {
    fn upstream(&self) -> UpstreamKind {
        UpstreamKind::Dell
    }

    fn fetch<'a>(
        &'a self,
        ctx: &'a Ctx,
        offer: &'a IndexedOffer,
    ) -> BoxFuture<'a, Result<Bundle, SourceError>> {
        let (ctx, offer) = (ctx.clone(), offer.clone());
        run_blocking("depot-dell-fetch", move |cancel| {
            fetch_offer(&ctx, &offer, cancel)
        })
        .boxed()
    }
}

#[cfg(test)]
mod tests {
    use detent_core::ids::HardwareId;

    use super::*;

    /// A trimmed `CatalogIndexPC.xml`.
    const INDEX: &str = r#"<?xml version="1.0" encoding="utf-16"?>
<ManifestIndex baseLocation="downloads.dell.com" xmlns="openmanage/cm/dm">
  <GroupManifest type="MTPDK">
    <SupportedSystems><Brand key="28" prefix="LAT"><Display lang="en"><![CDATA[Latitude]]></Display>
      <Model systemID="0C00" systemIDType="BIOS"><Display lang="en"><![CDATA[Latitude 5440]]></Display></Model>
    </Brand></SupportedSystems>
    <ManifestInformation path="FOLDER15361626M/1/Latitude_0C00.cab" size="473394">
      <Cryptography>
        <Hash algorithm="MD5">15567dc8f8e0b9672bd315663a88e182</Hash>
        <Hash algorithm="SHA256">50c916a1a54552b114934edf185ed7305fa6db3c8d2ecdb23c5a6a3a1bd871f0</Hash>
      </Cryptography>
    </ManifestInformation>
  </GroupManifest>
  <GroupManifest type="MTPDK">
    <SupportedSystems><Brand><Model systemID="0577"><Display><![CDATA[Optiplex 7010]]></Display></Model></Brand></SupportedSystems>
    <ManifestInformation path="a/OptiPlex_0577.cab"><Cryptography><Hash algorithm="SHA256">aa00000000000000000000000000000000000000000000000000000000000000</Hash></Cryptography></ManifestInformation>
  </GroupManifest>
  <GroupManifest type="MTPDK">
    <SupportedSystems><Brand><Model systemID="0C67"><Display><![CDATA[Optiplex 7010]]></Display></Model></Brand></SupportedSystems>
    <ManifestInformation path="b/OptiPlex_0C67.cab"><Cryptography><Hash algorithm="SHA256">bb00000000000000000000000000000000000000000000000000000000000000</Hash></Cryptography></ManifestInformation>
  </GroupManifest>
</ManifestIndex>"#;

    /// A trimmed per-model catalog: a DCH driver with two INFs, an old-style
    /// driver, firmware, an application and a BIOS without devices.
    const MODEL: &str = r#"<?xml version="1.0" encoding="utf-16"?>
<Manifest baseLocation="downloads.dell.com" xmlns="openmanage/cm/dm">
  <SoftwareComponent releaseID="140X5" releaseDate="October 29, 2026" vendorVersion="20.0.3.35" dellVersion="A08" path="FOLDER15098230M/4/Intel-PCIe-Ethernet-Controller-Driver_140X5_WIN64_20.0.3.35_A08.EXE" dateTime="2026-08-31T05:54:14-05:00" size="5605352" baseBuildNumber="17763">
    <Name><Display lang="en"><![CDATA[Intel PCIe Ethernet Controller Driver]]></Display></Name>
    <ComponentType value="DRVR"><Display lang="en"><![CDATA[Driver]]></Display></ComponentType>
    <Category value="NI"><Display lang="en"><![CDATA[Network]]></Display></Category>
    <SupportedDCHDevices>
      <Device componentID="11814" guid="2d986059-ccb5-4e0a-8943-98aef627646f" infType="base" version="20.0.3.35">
        <PCIInfo deviceID="550A" vendorID="8086" subDeviceID="" subVendorID="" />
        <PCIInfo deviceID="550A" vendorID="8086" subDeviceID="0B23" subVendorID="1028" />
      </Device>
      <Device componentID="11814" guid="445bab3b-46fd-423e-893c-1bf3cc9c69a8" infType="base" version="12.19.2.69">
        <PCIInfo deviceID="15BB" vendorID="8086" subDeviceID="091A" subVendorID="1028" />
      </Device>
    </SupportedDCHDevices>
    <SupportedOperatingSystems>
      <OperatingSystem osCode="W21P4" osArch="x64"><Display lang="en"><![CDATA[Windows 11]]></Display></OperatingSystem>
      <OperatingSystem osCode="W10P4" osArch="x64"><Display lang="en"><![CDATA[Windows 10 64-Bit]]></Display></OperatingSystem>
    </SupportedOperatingSystems>
    <Cryptography>
      <Hash algorithm="MD5">5af69be561b86a535e91fcda65bff95d</Hash>
      <Hash algorithm="SHA256">0b32dc5d0315962731fcb1c3c84c850d4c2f116b0f505224660ed7cbb04b67a0</Hash>
    </Cryptography>
  </SoftwareComponent>
  <SoftwareComponent releaseID="7366F" releaseDate="October 17, 2022" vendorVersion="6.3.9600.2330" dellVersion="A21" path="FOLDER08974766M/6/Realtek-USB-Audio.EXE" size="27678456" baseBuildNumber="0">
    <Name><Display lang="en"><![CDATA[Realtek USB Audio Driver]]></Display></Name>
    <ComponentType value="DRVR" />
    <SupportedDevices>
      <Device componentID="1"><Generic>USB\VID_0BDA&amp;PID_4001&amp;MI_00</Generic><Generic>USB\VID_*</Generic></Device>
    </SupportedDevices>
    <SupportedOperatingSystems>
      <OperatingSystem osArch="x64"><Display><![CDATA[Windows 11]]></Display></OperatingSystem>
      <OperatingSystem osArch="ARM64"><Display><![CDATA[Windows 11 ARM]]></Display></OperatingSystem>
    </SupportedOperatingSystems>
    <Cryptography><Hash algorithm="SHA256">1111111111111111111111111111111111111111111111111111111111111111</Hash></Cryptography>
  </SoftwareComponent>
  <SoftwareComponent releaseID="TPFW1" vendorVersion="1.2" dellVersion="A00" path="F/1/Touchpad-Firmware.EXE">
    <ComponentType value="FRMW" />
    <SupportedDevices><Device><PCIInfo deviceID="104B" vendorID="0488" subDeviceID="" subVendorID="" /><PnPInfo><ACPIID>0488</ACPIID><PnPProductID>104B</PnPProductID></PnPInfo></Device></SupportedDevices>
    <SupportedOperatingSystems><OperatingSystem osArch="x64"><Display>Windows 10</Display></OperatingSystem></SupportedOperatingSystems>
    <Cryptography><Hash algorithm="SHA256">2222222222222222222222222222222222222222222222222222222222222222</Hash></Cryptography>
  </SoftwareComponent>
  <SoftwareComponent releaseID="W1RMW" path="F/3/Dell-Command-Update.EXE">
    <ComponentType value="APAC" />
    <SupportedDevices><Device><PCIInfo deviceID="1" vendorID="2" /></Device></SupportedDevices>
    <Cryptography><Hash algorithm="SHA256">3333333333333333333333333333333333333333333333333333333333333333</Hash></Cryptography>
  </SoftwareComponent>
  <SoftwareComponent releaseID="BIOS1" path="F/4/BIOS.EXE">
    <ComponentType value="BIOS" />
    <Cryptography><Hash algorithm="SHA256">4444444444444444444444444444444444444444444444444444444444444444</Hash></Cryptography>
  </SoftwareComponent>
  <SoftwareComponent releaseID="EVIL1" path="../../etc/passwd">
    <ComponentType value="DRVR" />
    <SupportedDevices><Device><PCIInfo deviceID="1234" vendorID="8086" /></Device></SupportedDevices>
    <Cryptography><Hash algorithm="SHA256">5555555555555555555555555555555555555555555555555555555555555555</Hash></Cryptography>
  </SoftwareComponent>
</Manifest>"#;

    fn sys(m: &str, model: &str, sku: Option<&str>) -> SystemInfo {
        SystemInfo {
            manufacturer: Some(m.into()),
            model: Some(model.into()),
            sku: sku.map(Into::into),
            ..SystemInfo::default()
        }
    }

    #[test]
    fn subscribers_are_looked_up_by_sku_or_unique_model_name() {
        assert_eq!(
            query(&sys("Dell Inc.", "Latitude 5440", Some("0C00"))),
            Some(Query::SystemId("0C00".into()))
        );
        assert_eq!(query(&sys("HP", "Latitude 5440", Some("0C00"))), None);
        let by_name = query(&sys("Dell Inc.", "Latitude 5440", None)).unwrap();
        assert_eq!(by_name, Query::Model("latitude 5440".into()));
        let m = find_model(INDEX, &by_name).unwrap().unwrap();
        assert_eq!(m.system_id, "0C00");
        assert_eq!(m.path, "FOLDER15361626M/1/Latitude_0C00.cab");
        assert_eq!(
            m.sha256,
            "50c916a1a54552b114934edf185ed7305fa6db3c8d2ecdb23c5a6a3a1bd871f0"
        );
        assert_eq!(
            find_model(INDEX, &Query::SystemId("0C67".into()))
                .unwrap()
                .unwrap()
                .path,
            "b/OptiPlex_0C67.cab"
        );
        // Two models are called "Optiplex 7010": the name alone is not enough.
        let ambiguous = query(&sys("Dell Inc.", "OptiPlex 7010", Some("To Be Filled"))).unwrap();
        assert_eq!(find_model(INDEX, &ambiguous).unwrap(), None);
        assert_eq!(
            find_model(INDEX, &Query::SystemId("FFFF".into())).unwrap(),
            None
        );
    }

    fn ids(o: &IndexedOffer) -> Vec<&str> {
        o.hardware_ids.iter().map(HardwareId::as_str).collect()
    }

    #[test]
    fn model_catalog_maps_to_offers() {
        let o = model_offers(MODEL).unwrap();
        let names: Vec<&str> = o.iter().map(|o| o.offer_id.as_str()).collect();
        assert_eq!(
            names,
            [
                "dell:140X5:A08:2d986059-ccb5-4e0a-8943-98aef627646f:amd64",
                "dell:140X5:A08:445bab3b-46fd-423e-893c-1bf3cc9c69a8:amd64",
                "dell:7366F:A21:pkg:amd64",
                "dell:7366F:A21:pkg:arm64",
                "dell:TPFW1:A00:pkg:amd64",
            ]
        );
        let lan = &o[0];
        assert_eq!(
            ids(lan),
            [
                "PCI\\VEN_8086&DEV_550A",
                "PCI\\VEN_8086&DEV_550A&SUBSYS_0B231028"
            ]
        );
        assert_eq!(lan.version.unwrap().to_string(), "20.0.3.35");
        assert_eq!(o[1].version.unwrap().to_string(), "12.19.2.69");
        assert_eq!(lan.date.unwrap().to_string(), "2026-10-29");
        assert_eq!(
            lan.os,
            [OsRange {
                arch: "amd64".into(),
                min_build: 17763,
                max_build: 0
            }]
        );
        assert!(!lan.firmware && lan.payload.storable);
        assert_eq!(lan.payload.upstream_bytes, Some(5_605_352));
        let loc = locator(lan).unwrap();
        assert_eq!(
            loc.url,
            "https://downloads.dell.com/FOLDER15098230M/4/Intel-PCIe-Ethernet-Controller-Driver_140X5_WIN64_20.0.3.35_A08.EXE"
        );
        assert_eq!(loc.size, Some(5_605_352));
        // Windows 11 only: from 22000; the wildcard id is dropped.
        let usb = &o[2];
        assert_eq!(ids(usb), ["USB\\VID_0BDA&PID_4001&MI_00"]);
        assert_eq!(usb.os[0].min_build, 22000);
        assert_eq!(usb.version.unwrap().to_string(), "6.3.9600.2330");
        assert_eq!(o[3].os[0].arch, "arm64");
        // Firmware is offered as firmware; PnPInfo is not a hardware id.
        assert!(o[4].firmware);
        assert_eq!(ids(&o[4]), ["PCI\\VEN_0488&DEV_104B"]);
    }

    #[test]
    fn locators_are_checked() {
        let mut o = model_offers(MODEL).unwrap().remove(0);
        o.payload.locator["url"] = "https://evil.example/x.exe".into();
        assert!(locator(&o).is_err());
        let mut o = model_offers(MODEL).unwrap().remove(0);
        o.payload.locator["sha256"] = "abc".into();
        assert!(locator(&o).is_err());
        assert_eq!(dell_url("a/../b"), None);
        assert_eq!(dell_url("/abs"), None);
    }

    #[test]
    fn dates_parse() {
        assert_eq!(
            long_date("June 04, 2021").unwrap().to_string(),
            "2021-06-04"
        );
        assert_eq!(long_date("Smarch 1, 2021"), None);
    }

    #[test]
    #[ignore = "live: reads Dell's catalogs for a Latitude 5440"]
    fn live_index() {
        use futures::executor::block_on;
        let (_root, ctx) = shared::live_ctx();
        let mut inv = shared::sample_inventory();
        inv.system = sys("Dell Inc.", "Latitude 5440", Some("0C00"));
        let up = DellUpstream::new();
        let batch = block_on(up.for_inventory(&ctx, &inv)).unwrap();
        let fw = batch.offers.iter().filter(|o| o.firmware).count();
        eprintln!("dell 0C00: {} offers ({fw} firmware)", batch.offers.len());
        assert!(!batch.offers.is_empty());
        let again = block_on(up.refresh(&ctx)).unwrap();
        assert_eq!(again.offers, batch.offers);
    }

    #[test]
    #[ignore = "live: downloads and slices one small Dell package"]
    fn live_fetch() {
        use futures::executor::block_on;
        let (_root, ctx) = shared::live_ctx();
        let mut inv = shared::sample_inventory();
        inv.system = sys("Dell Inc.", "Latitude 5440", Some("0C00"));
        let up = DellUpstream::new();
        let batch = block_on(up.for_inventory(&ctx, &inv)).unwrap();
        let offer = batch
            .offers
            .iter()
            .filter(|o| !o.firmware && o.os.iter().any(|r| r.arch == "amd64"))
            .min_by_key(|o| o.payload.upstream_bytes.unwrap_or(u64::MAX))
            .unwrap();
        eprintln!(
            "fetching {} ({:?} bytes): {}",
            offer.offer_id, offer.payload.upstream_bytes, offer.title
        );
        let bundle = block_on(up.fetch(&ctx, offer)).unwrap();
        eprintln!("bundle {} ({} bytes)", bundle.sha256, bundle.size_bytes);
        let names: Vec<String> = {
            let f = std::fs::File::open(&bundle.path).unwrap();
            let z = zip::ZipArchive::new(f).unwrap();
            z.file_names().map(|n| n.unwrap().into_owned()).collect()
        };
        eprintln!("  {names:?}");
        assert!(
            names
                .iter()
                .any(|n| n.to_ascii_lowercase().ends_with(".inf"))
        );
        assert!(std::fs::read_dir(&ctx.temp_dir).unwrap().next().is_none());
    }
}
