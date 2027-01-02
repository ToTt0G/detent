//! The **Lenovo** upstream: the catalogs Lenovo System Update and Thin
//! Installer read.
//!
//! **Which model.** Think-branded PCs are identified by their 4-character
//! **machine type** (the start of the SMBIOS product name, e.g. `21AH`).
//! `download.lenovo.com/catalog/<MT>_Win11.xml` (or `_Win10.xml`, chosen by
//! the PC's build) lists the model's packages: each package descriptor's
//! URL, category and SHA-256. Each (machine type, Windows) catalog is a
//! model for `sources::oem`: read at most daily, read again by
//! [`Indexer::refresh`] while subscribers name it. Descriptors are kept in
//! `work_dir/descriptors/<sha256>.xml` and only downloaded when the catalog
//! names a new one.
//!
//! **Offers.** A descriptor (checked against the catalog's SHA-256) names
//! the package's version, release date, type (application, driver, BIOS,
//! firmware), the hardware ids it detects and depends on (`_PnPID`,
//! `_Driver/HardwareID`), the Windows versions it needs (`_OS`), and its
//! installer's file name, size and SHA-256. Every driver, BIOS or firmware
//! package (the last two offered with `firmware` set) naming hardware ids
//! is an offer, `lenovo:<package id>`, for x64 Windows (from 22000 when it
//! needs Windows 11, below 22000 when it needs Windows 10). Ids with
//! wildcards are skipped; Lenovo's other rules (BIOS level, installed
//! driver versions) are left to the PC's own checks.
//!
//! **Fetching** downloads the installer from `download.lenovo.com`,
//! requires the descriptor's size and SHA-256, and unpacks it with
//! `detent_catalog::embedded::extract_inno` (an Inno Setup parser; the
//! installer is never run). The bundle is cut from the INF that lists the
//! offer's ids for x64. A package whose driver files the installer would
//! choose between at run time (different data at one destination) is
//! refused rather than guessed.

use std::{path::Path, sync::atomic::AtomicBool};

use detent_catalog::{embedded::extract_inno, net::AllowList};
use detent_core::{ids::HardwareId, version::DriverDate};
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

/// Lenovo's catalog and download host.
pub const HOSTS: AllowList = AllowList {
    service: "Lenovo",
    hosts: &["download.lenovo.com"],
    suffixes: &[],
    upgrade_http: true,
};
/// Largest catalog or descriptor read (they are ~5–20 KB).
pub const MAX_XML_BYTES: u64 = 4 * 1024 * 1024;
/// Largest installer downloaded.
pub const MAX_PACKAGE_BYTES: u64 = 3 * 1024 * 1024 * 1024;
/// Most packages read from one model's catalog.
const MAX_PACKAGES: usize = 500;
/// Extensions of files a driver package cannot do without.
const DRIVER_FILES: [&str; 4] = ["inf", "cat", "sys", "dll"];

/// A Lenovo machine type (4 letters or digits, upper case), if `s` starts
/// with one.
fn machine_type(s: &str) -> Option<String> {
    let mt = s.trim().get(..4)?;
    mt.bytes()
        .all(|b| b.is_ascii_alphanumeric())
        .then(|| mt.to_ascii_uppercase())
}

/// The catalog to read for a subscriber: `<MT>_Win11` or `<MT>_Win10`.
fn catalog_key(sys: &SystemInfo, build: i32) -> Option<String> {
    if !oem::made_by(sys.manufacturer.as_deref(), &["lenovo"]) {
        return None;
    }
    let mt = sys
        .lenovo_machine_type
        .as_deref()
        .and_then(machine_type)
        .or_else(|| sys.model.as_deref().and_then(machine_type))?;
    let os = if build >= 22000 { "Win11" } else { "Win10" };
    Some(format!("{mt}_{os}"))
}

/// One package a model catalog lists.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    url: String,
    sha256: String,
}

/// The packages of a model catalog XML.
fn catalog_entries(xml: &str) -> Result<Vec<Entry>, SourceError> {
    let doc = oem::parse_xml(xml)?;
    let mut out = Vec::new();
    for p in children(doc.root_element(), "package") {
        let url = child_text(p, "location").and_then(|u| package_url(&u));
        let sha = child(p, "checksum")
            .filter(|c| {
                c.attribute("type")
                    .is_some_and(|t| t.eq_ignore_ascii_case("sha256"))
            })
            .and_then(|c| c.text())
            .and_then(oem::sha256_hex);
        if let (Some(url), Some(sha256)) = (url, sha) {
            out.push(Entry { url, sha256 });
        }
        if out.len() >= MAX_PACKAGES {
            break;
        }
    }
    Ok(out)
}

/// An allowed `download.lenovo.com` URL with a plain path.
fn package_url(s: &str) -> Option<String> {
    let url = HOSTS.check(s.trim())?;
    let path = url.splitn(4, '/').nth(3)?;
    detent_catalog::extract::safe_relative(path)?;
    Some(url)
}

/// Every element below `node` named `name`.
fn descendants<'a, 'i>(
    node: Node<'a, 'i>,
    name: &'static str,
) -> impl Iterator<Item = Node<'a, 'i>> {
    node.descendants()
        .filter(move |n| n.is_element() && n.tag_name().name() == name)
}

/// The offer a package descriptor makes, if it makes one. `url` is the
/// descriptor's own URL (the installer sits next to it).
fn descriptor_offer(xml: &str, url: &str) -> Result<Option<IndexedOffer>, SourceError> {
    let doc = oem::parse_xml(xml)?;
    let pkg = doc.root_element();
    if pkg.tag_name().name() != "Package" {
        return Err(SourceError::BadData(format!(
            "{url}: not a package descriptor"
        )));
    }
    let Some(id) = pkg.attribute("id").filter(|i| oem::safe_key(i)) else {
        return Ok(None);
    };
    let kind = child(pkg, "PackageType").and_then(|t| t.attribute("type"));
    let firmware = match kind {
        Some("2") => false,
        Some("3" | "4") => true,
        _ => return Ok(None),
    };
    let mut ids: Vec<HardwareId> = descendants(pkg, "_PnPID")
        .chain(descendants(pkg, "HardwareID"))
        .filter_map(|n| n.text())
        .filter_map(oem::vendor_hwid)
        .collect();
    ids.sort();
    ids.dedup();
    if ids.is_empty() {
        return Ok(None);
    }
    let Some(file) = child(pkg, "Files")
        .and_then(|f| child(f, "Installer"))
        .and_then(|i| child(i, "File"))
    else {
        return Ok(None);
    };
    let (Some(name), Some(sha256)) = (
        child_text(file, "Name").filter(|n| oem::safe_key(n)),
        child_text(file, "CRC").and_then(|c| oem::sha256_hex(&c)),
    ) else {
        return Ok(None);
    };
    let size = child_text(file, "Size").and_then(|s| s.parse::<u64>().ok());
    let Some(installer) = url
        .rsplit_once('/')
        .and_then(|(dir, _)| package_url(&format!("{dir}/{name}")))
    else {
        return Ok(None);
    };
    let oses: Vec<String> = descendants(pkg, "_OS")
        .flat_map(|o| children(o, "OS"))
        .filter_map(|o| o.text())
        .map(|t| t.trim().to_ascii_uppercase())
        .collect();
    let w10 = oses.iter().any(|o| o.starts_with("WIN10"));
    let w11 = oses.iter().any(|o| o.starts_with("WIN11"));
    let (min_build, max_build) = match (w10, w11) {
        (false, true) => (22000, 0),
        (true, false) => (0, 21999),
        _ => (0, 0),
    };
    let version_text = pkg.attribute("version").unwrap_or("");
    let title = child(pkg, "Title")
        .and_then(|t| {
            children(t, "Desc")
                .find(|d| d.attribute("id") == Some("EN"))
                .or_else(|| child(t, "Desc"))
        })
        .and_then(|d| d.text())
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .unwrap_or(id);
    Ok(Some(IndexedOffer {
        offer_id: format!("lenovo:{}", id.to_ascii_lowercase()),
        upstream: UpstreamKind::Lenovo,
        hardware_ids: ids,
        os: vec![OsRange {
            arch: "amd64".into(),
            min_build,
            max_build,
        }],
        version: oem::loose_version(version_text),
        date: child_text(pkg, "ReleaseDate").and_then(|d| DriverDate::parse(&d).ok()),
        provider: Some("Lenovo".into()),
        class_guid: None,
        title: format!("{title} {version_text}"),
        model_titles: Default::default(),
        firmware,
        effect: Default::default(),
        name_only_ids: Default::default(),
        score_hint: None,
        payload: PayloadRef {
            locator: serde_json::json!({
                "url": installer,
                "sha256": sha256,
                "size": size,
                "descriptor": url,
            }),
            upstream_bytes: size,
            storable: true,
        },
    }))
}

/// A descriptor's text: from `work_dir/descriptors/<sha256>.xml` if it is
/// there and intact, else downloaded, checked and kept (blocking).
fn descriptor(ctx: &Ctx, e: &Entry, cancel: &AtomicBool) -> Result<String, SourceError> {
    let dir = ctx.work_dir.join("descriptors");
    let path = dir.join(format!("{}.xml", e.sha256));
    if let Ok(bytes) = oem::read_capped(&path, MAX_XML_BYTES)
        && hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&bytes)) == e.sha256
    {
        return oem::xml_text(&bytes);
    }
    std::fs::create_dir_all(&dir)?;
    let scratch = Scratch::new(ctx, "lenovo-desc")?;
    let tmp = scratch.path().join("d.xml");
    oem::download_checked(
        ctx,
        &e.url,
        &HOSTS,
        &tmp,
        None,
        &e.sha256,
        MAX_XML_BYTES,
        cancel,
    )?;
    let bytes = oem::read_capped(&tmp, MAX_XML_BYTES)?;
    std::fs::rename(&tmp, &path)?;
    oem::xml_text(&bytes)
}

/// The offers of one model catalog (blocking). A descriptor that cannot be
/// read is skipped, not the model.
fn read_model(ctx: &Ctx, key: &str, cancel: &AtomicBool) -> Result<Vec<IndexedOffer>, SourceError> {
    let url = format!("https://download.lenovo.com/catalog/{key}.xml");
    let catalog = {
        let scratch = Scratch::new(ctx, "lenovo-catalog")?;
        let path = scratch.path().join("catalog.xml");
        shared::net(ctx)
            .download(&url, &HOSTS, &path, MAX_XML_BYTES, &|_, _| {}, cancel)
            .map_err(from_catalog)?;
        oem::xml_text(&oem::read_capped(&path, MAX_XML_BYTES)?)?
    };
    let mut offers = Vec::new();
    for e in catalog_entries(&catalog)? {
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(SourceError::Other("cancelled".into()));
        }
        match descriptor(ctx, &e, cancel).and_then(|x| descriptor_offer(&x, &e.url)) {
            Ok(Some(o)) => {
                if !offers
                    .iter()
                    .any(|p: &IndexedOffer| p.offer_id == o.offer_id)
                {
                    offers.push(o);
                }
            }
            Ok(None) => {}
            Err(err) => tracing::warn!("lenovo: {}: {err}", e.url),
        }
    }
    Ok(offers)
}

/// The Lenovo upstream.
#[derive(Debug, Default)]
pub struct LenovoUpstream;

impl LenovoUpstream {
    /// A new upstream.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Indexer for LenovoUpstream {
    fn upstream(&self) -> UpstreamKind {
        UpstreamKind::Lenovo
    }

    fn refresh<'a>(&'a self, ctx: &'a Ctx) -> BoxFuture<'a, Result<IndexBatch, SourceError>> {
        let ctx = ctx.clone();
        run_blocking("depot-lenovo-refresh", move |cancel| {
            let models = Models::new(&ctx);
            let mut offers: Vec<IndexedOffer> = Vec::new();
            for key in models.keys()? {
                for o in models.offers(&key, || read_model(&ctx, &key, cancel))? {
                    if !offers.iter().any(|p| p.offer_id == o.offer_id) {
                        offers.push(o);
                    }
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
        let key = catalog_key(&inventory.system, inventory.target.build)
            .filter(|_| inventory.target.arch.eq_ignore_ascii_case("amd64"));
        run_blocking("depot-lenovo-index", move |cancel| {
            let Some(key) = key else {
                return Ok(IndexBatch::default());
            };
            let models = Models::new(&ctx);
            let offers = models.offers(&key, || read_model(&ctx, &key, cancel))?;
            models.remember(&key)?;
            Ok(IndexBatch {
                offers,
                replace_all: false,
            })
        })
        .boxed()
    }
}

/// What a fetch needs from a Lenovo offer.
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
        .and_then(package_url)
        .ok_or_else(|| SourceError::BadData(format!("{}: no Lenovo URL", offer.offer_id)))?;
    let sha256 = s("sha256")
        .and_then(oem::sha256_hex)
        .ok_or_else(|| SourceError::BadData(format!("{}: no SHA-256", offer.offer_id)))?;
    let size = l.get("size").and_then(serde_json::Value::as_u64);
    Ok(Locator { url, sha256, size })
}

/// Whether any of `names` is a file a driver package needs.
fn driver_file_among(names: &[String]) -> Option<&String> {
    names.iter().find(|n| {
        n.rsplit_once('.')
            .is_some_and(|(_, ext)| DRIVER_FILES.iter().any(|d| ext.eq_ignore_ascii_case(d)))
    })
}

/// Downloads, checks and slices one Lenovo offer (blocking).
fn fetch_offer(
    ctx: &Ctx,
    offer: &IndexedOffer,
    cancel: &AtomicBool,
) -> Result<Bundle, SourceError> {
    let loc = locator(offer)?;
    let scratch = Scratch::new(ctx, "lenovo")?;
    let exe = scratch.path().join("installer.exe");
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
    let files = extract_inno(&exe, &dir, &|_, _| {}, cancel).map_err(from_catalog)?;
    if let Some(name) = driver_file_among(&files.ambiguous) {
        return Err(SourceError::BadData(format!(
            "Lenovo's installer chooses {name} when run; it cannot be unpacked without guessing"
        )));
    }
    std::fs::remove_file(&exe)?;
    bundle_from(ctx, offer, &dir, loc)
}

/// The bundle for `offer` from its installer unpacked into `dir`.
fn bundle_from(
    ctx: &Ctx,
    offer: &IndexedOffer,
    dir: &Path,
    loc: Locator,
) -> Result<Bundle, SourceError> {
    let arch = oem::offer_arch(offer);
    let infs = oem::pick_infs_for_arch(dir, &offer.hardware_ids, arch)?.ok_or_else(|| {
        SourceError::BadData(format!(
            "no INF in Lenovo's package lists the offer's devices for {arch}"
        ))
    })?;
    write_bundle_infs(
        &ctx.shelf_dir,
        &infs,
        &offer.offer_id,
        UpstreamKind::Lenovo,
        Provenance {
            source: loc.url,
            upstream_sha256: Some(loc.sha256),
            fetched_at: shared::now_rfc3339(),
        },
    )
}

impl Fetcher for LenovoUpstream {
    fn upstream(&self) -> UpstreamKind {
        UpstreamKind::Lenovo
    }

    fn fetch<'a>(
        &'a self,
        ctx: &'a Ctx,
        offer: &'a IndexedOffer,
    ) -> BoxFuture<'a, Result<Bundle, SourceError>> {
        let (ctx, offer) = (ctx.clone(), offer.clone());
        run_blocking("depot-lenovo-fetch", move |cancel| {
            fetch_offer(&ctx, &offer, cancel)
        })
        .boxed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A trimmed `21AH_Win11.xml`.
    const CATALOG: &str = r#"<?xml version="1.0" encoding="utf-8"?><packages count="3">
  <package>
    <location>https://download.lenovo.com/pccbbs/mobiles/n3bl504w_2_.xml</location>
    <category>Motherboard Devices Backplanes core chipset onboard video PCIe switches</category>
    <checksum type="sha256">88a638f3ad95b0a9054f94f2a500daaf05c3ee9561d13eaaa5d713d2b676e185</checksum>
  </package>
  <package>
    <location>https://evil.example/x.xml</location>
    <checksum type="sha256">88a638f3ad95b0a9054f94f2a500daaf05c3ee9561d13eaaa5d713d2b676e185</checksum>
  </package>
  <package>
    <location>https://download.lenovo.com/pccbbs/mobiles/nomd5.xml</location>
    <checksum type="md5">0123</checksum>
  </package>
</packages>"#;

    /// A trimmed package descriptor (the XML signature dropped).
    const DESCRIPTOR: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<?pcdDescriptor version="0230"?>
<Package name="SIO_N3BL5" id="n3bl504w" version="30.100.2148.1" hide="False">
  <Title default="EN"><Desc id="EN">Intel(R) Serial IO Driver - 11 (21H2 or Later)</Desc></Title>
  <DetectVersion type="Inf" show="False">
    <_PnPID><![CDATA[ACPI\INTC1055]]></_PnPID>
    <_PnPID><![CDATA[PCI\VEN_8086&DEV_51E8]]></_PnPID>
  </DetectVersion>
  <ReleaseDate>2022-04-12</ReleaseDate>
  <PackageType type="2" />
  <DetectInstall><And><_Driver><HardwareID><![CDATA[ACPI\INTC1055]]></HardwareID><Version>30.100.2148.1^</Version></_Driver></And></DetectInstall>
  <Dependencies>
    <And>
      <_OS><OS>WIN11</OS></_OS>
      <Or><_PnPID><![CDATA[USB\VID_*]]></_PnPID></Or>
    </And>
  </Dependencies>
  <Files>
    <Installer><File><Name>n3bl504w.exe</Name><CRC>320765F4A5E404A4692D49E6211F55FA49E0E3AD538C7DC7C1FD2EB24CC9A327</CRC><Size>1166984</Size></File></Installer>
    <Readme default="EN"><File id="EN"><Name>n3bl504w.txt</Name><CRC>706AA0ACC5287519206DD15250A2E78EF102B39AB2D01B33BC908E9D24DFC4B6</CRC><Size>9624</Size></File></Readme>
  </Files>
</Package>"#;

    const DESC_URL: &str = "https://download.lenovo.com/pccbbs/mobiles/n3bl504w_2_.xml";

    fn sys(m: &str, model: &str, mt: Option<&str>) -> SystemInfo {
        SystemInfo {
            manufacturer: Some(m.into()),
            model: Some(model.into()),
            lenovo_machine_type: mt.map(Into::into),
            ..SystemInfo::default()
        }
    }

    #[test]
    fn the_catalog_follows_machine_type_and_windows() {
        assert_eq!(
            catalog_key(&sys("LENOVO", "21AHCTO1WW", Some("21ah")), 26100).as_deref(),
            Some("21AH_Win11")
        );
        assert_eq!(
            catalog_key(&sys("LENOVO", "21CFS0D400", None), 19045).as_deref(),
            Some("21CF_Win10")
        );
        assert_eq!(catalog_key(&sys("Dell Inc.", "21AH", None), 26100), None);
        assert_eq!(catalog_key(&sys("LENOVO", "../", None), 26100), None);
    }

    #[test]
    fn catalog_lists_checked_packages() {
        assert_eq!(
            catalog_entries(CATALOG).unwrap(),
            [Entry {
                url: DESC_URL.into(),
                sha256: "88a638f3ad95b0a9054f94f2a500daaf05c3ee9561d13eaaa5d713d2b676e185".into(),
            }]
        );
    }

    #[test]
    fn descriptor_maps_to_an_offer() {
        let o = descriptor_offer(DESCRIPTOR, DESC_URL).unwrap().unwrap();
        assert_eq!(o.offer_id, "lenovo:n3bl504w");
        assert_eq!(
            o.hardware_ids
                .iter()
                .map(HardwareId::as_str)
                .collect::<Vec<_>>(),
            ["ACPI\\INTC1055", "PCI\\VEN_8086&DEV_51E8"]
        );
        assert_eq!(o.version.unwrap().to_string(), "30.100.2148.1");
        assert_eq!(o.date.unwrap().to_string(), "2022-04-12");
        assert_eq!(
            o.os,
            [OsRange {
                arch: "amd64".into(),
                min_build: 22000,
                max_build: 0
            }]
        );
        assert!(!o.firmware && o.payload.storable);
        let loc = locator(&o).unwrap();
        assert_eq!(
            loc.url,
            "https://download.lenovo.com/pccbbs/mobiles/n3bl504w.exe"
        );
        assert_eq!(
            loc.sha256,
            "320765f4a5e404a4692d49e6211f55fa49e0e3ad538c7dc7c1fd2eb24cc9a327"
        );
        assert_eq!(loc.size, Some(1_166_984));
        // Applications are not offered; firmware is offered as firmware.
        let app = DESCRIPTOR.replace("<PackageType type=\"2\" />", "<PackageType type=\"1\" />");
        assert_eq!(descriptor_offer(&app, DESC_URL).unwrap(), None);
        let fw = DESCRIPTOR.replace("<PackageType type=\"2\" />", "<PackageType type=\"4\" />");
        assert!(descriptor_offer(&fw, DESC_URL).unwrap().unwrap().firmware);
        // An installer name that is a path is refused.
        let evil = DESCRIPTOR.replace("<Name>n3bl504w.exe</Name>", "<Name>../x.exe</Name>");
        assert_eq!(descriptor_offer(&evil, DESC_URL).unwrap(), None);
        assert!(descriptor_offer("<packages/>", DESC_URL).is_err());
    }

    #[test]
    fn ambiguous_driver_files_are_noticed() {
        assert_eq!(
            driver_file_among(&["install.bat".into(), "x64/Drv.SYS".into()]),
            Some(&"x64/Drv.SYS".to_owned())
        );
        assert_eq!(driver_file_among(&["install.bat".into()]), None);
    }

    #[test]
    #[ignore = "live: reads Lenovo's catalogs for a ThinkPad T14 Gen 3 (21AH)"]
    fn live_index() {
        use futures::executor::block_on;
        let (_root, ctx) = shared::live_ctx();
        let mut inv = shared::sample_inventory();
        inv.system = sys("LENOVO", "21AHCTO1WW", Some("21AH"));
        let up = LenovoUpstream::new();
        let batch = block_on(up.for_inventory(&ctx, &inv)).unwrap();
        let fw = batch.offers.iter().filter(|o| o.firmware).count();
        eprintln!(
            "lenovo 21AH_Win11: {} offers ({fw} firmware)",
            batch.offers.len()
        );
        assert!(!batch.offers.is_empty());
        let again = block_on(up.refresh(&ctx)).unwrap();
        assert_eq!(again.offers, batch.offers);
    }

    #[test]
    #[ignore = "live: downloads and slices one small Lenovo package"]
    fn live_fetch() {
        use futures::executor::block_on;
        let (_root, ctx) = shared::live_ctx();
        let mut inv = shared::sample_inventory();
        inv.system = sys("LENOVO", "21AHCTO1WW", Some("21AH"));
        let up = LenovoUpstream::new();
        let batch = block_on(up.for_inventory(&ctx, &inv)).unwrap();
        let offer = batch
            .offers
            .iter()
            .find(|o| o.offer_id == "lenovo:n3bl504w")
            .unwrap();
        let bundle = block_on(up.fetch(&ctx, offer)).unwrap();
        let f = std::fs::File::open(&bundle.path).unwrap();
        let z = zip::ZipArchive::new(f).unwrap();
        let names: Vec<String> = z.file_names().map(|n| n.unwrap().into_owned()).collect();
        eprintln!(
            "bundle {} ({} bytes) {names:?}",
            bundle.sha256, bundle.size_bytes
        );
        assert!(std::fs::read_dir(&ctx.temp_dir).unwrap().next().is_none());
    }
}
