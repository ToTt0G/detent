//! SDIO index records → depot offers: one [`IndexedOffer`] per INF in a
//! pack.
//!
//! - **Id:** `sdio:<pack file name>/<INF path>`, the INF path with `/`
//!   separators (`sdio:DP_LAN_Realtek_26111.7z/realtek/x64/rt640x64.inf`).
//!   A new pack version has a new file name, so its offers have new ids.
//! - **OS ranges:** from the models-section decorations the INF's hardware
//!   ids appear under (`NTamd64.10.0...19041` → amd64 from build 19041),
//!   one range per architecture, from the lowest build any section allows.
//!   An architecture counts only if the INF names a catalog Windows would
//!   use for it (`CatalogFile.NT<arch>`, `.NT` or the plain key) **and**
//!   SDIO found that catalog in the pack (the index then holds its
//!   `OSAttr`): without one the package can never verify there. Server-only sections
//!   (a product type other than workstation) and IA64/ARM32 are left out.
//!   Hardware ids that end up with no range are dropped, and so is an INF
//!   with no hardware ids left.
//! - **Firmware:** the Firmware class (by GUID or name), or a `UEFI\`
//!   hardware id. Firmware offers are kept, flagged, so plans can leave them
//!   out.
//! - **Paths:** an INF path from the index must be a plain relative path
//!   (no `..`, no root, no drive, no characters Windows refuses); others are
//!   skipped, and so is an INF at the pack's root (SDIO extracts the INF's
//!   folder, so it needs one). Extraction checks every entry again.

use std::collections::BTreeMap;

use detent_core::{
    ids::{ClassGuid, HardwareId},
    policy::Tier,
};
use detent_depot_proto::UpstreamKind;
use detent_sdio::{index::field, listing::ListedInf};
use serde::{Deserialize, Serialize};

use super::catalog::CatalogPack;
use crate::source::{IndexedOffer, OsRange, PayloadRef};

/// The Firmware device class.
pub const FIRMWARE_CLASS_GUID: &str = "{f2e7dd72-6468-4e36-b6f1-6488f42c1b52}";

/// What the SDIO fetcher needs to get an offer's files ([`PayloadRef`]'s
/// locator).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdioLocator {
    /// Pack file name.
    pub pack: String,
    /// The pack's index in the torrent's file list.
    pub file_index: usize,
    /// The INF's folder in the pack, as SDIO writes it (`\`-separated,
    /// trailing `\`).
    pub folder: String,
    /// The INF's file name.
    pub inf: String,
    /// Pack size.
    pub pack_bytes: u64,
    /// Lowercase hex v1 info hash of the torrent the pack is in.
    pub info_hash: String,
}

/// Whether `c` is a path component we accept from an index.
fn safe_component(c: &str) -> bool {
    !c.is_empty()
        && c != "."
        && c != ".."
        && c.len() <= 255
        && !c.ends_with([' ', '.'])
        && !c
            .chars()
            .any(|ch| ch.is_control() || "<>:\"/|?*".contains(ch))
        && !detent_sdio::extract::is_dos_device(c.split('.').next().unwrap_or(c))
}

/// The INF's path with `/` separators, if every component is safe.
#[must_use]
pub fn safe_inf_path(inf: &ListedInf) -> Option<String> {
    let folder = inf.folder.strip_suffix('\\').unwrap_or(&inf.folder);
    let mut parts: Vec<&str> = if folder.is_empty() {
        Vec::new()
    } else {
        folder.split('\\').collect()
    };
    parts.push(&inf.file_name);
    let path = parts.join("/");
    (parts.iter().all(|c| safe_component(c))
        && inf.file_name.to_ascii_lowercase().ends_with(".inf")
        && path.len() <= 400)
        .then_some(path)
}

/// Lowest Windows build for an INF TargetOSVersion `major.minor`.
fn build_for(major: u32, minor: u32) -> i32 {
    match (major, minor) {
        (10.., _) => 10240,
        (6, 3) => 9600,
        (6, 2) => 9200,
        (6, 1) => 7600,
        (6, 0) => 6000,
        (5, 2) => 3790,
        (5, 1) => 2600,
        _ => 0,
    }
}

fn num(s: Option<&str>) -> Option<Option<u32>> {
    match s.map(str::trim) {
        None | Some("") => Some(None),
        Some(s) => match s.strip_prefix("0x") {
            Some(h) => u32::from_str_radix(h, 16).ok().map(Some),
            None => s.parse().ok().map(Some),
        },
    }
}

/// `(arch, min_build)` a decoration (lower case, as the listing gives it)
/// allows, or `None` for an architecture or product type Detent can't use.
/// `arch` is `None` for an undecorated or plain `NT` section (any).
fn decoration_range(decoration: &str) -> Option<(Option<&'static str>, i32)> {
    if decoration.is_empty() {
        return Some((None, 0));
    }
    let rest = decoration.strip_prefix("nt")?;
    let mut parts = rest.split('.');
    let arch = match parts.next().unwrap_or("") {
        "" => None,
        "amd64" => Some("amd64"),
        "x86" => Some("x86"),
        "arm64" => Some("arm64"),
        _ => return None,
    };
    let major = num(parts.next())?;
    let minor = num(parts.next())?;
    let product = num(parts.next())?;
    let _suite = num(parts.next())?;
    let build = num(parts.next())?;
    if parts.next().is_some() || product.is_some_and(|p| p != 1) {
        return None;
    }
    let build = match build {
        Some(b) => i32::try_from(b).ok()?,
        None => major.map_or(0, |m| build_for(m, minor.unwrap_or(0))),
    };
    Some((arch, build))
}

/// Architectures the INF names a usable catalog for.
fn catalog_arches(inf: &ListedInf) -> Vec<&'static str> {
    // SDIO records a catalog's OSAttr only when the catalog is in the pack.
    let has = |f: usize| {
        inf.catalogs
            .iter()
            .any(|c| c.field == f && !c.os_attr.trim().is_empty())
    };
    let generic = has(field::CATALOG_FILE) || has(field::CATALOG_FILE_NT);
    let mut out = Vec::new();
    if generic || has(field::CATALOG_FILE_NTAMD64) {
        out.push("amd64");
    }
    if generic || has(field::CATALOG_FILE_NTX86) {
        out.push("x86");
    }
    if generic {
        out.push("arm64");
    }
    out
}

/// Whether the INF is a firmware package.
#[must_use]
pub fn is_firmware(inf: &ListedInf) -> bool {
    let guid = ClassGuid::new(inf.class_guid.trim()).ok();
    guid.as_ref()
        .is_some_and(|g| g.as_str() == FIRMWARE_CLASS_GUID)
        || inf.class.trim().eq_ignore_ascii_case("firmware")
        || detent_core::category::tier_for(guid.as_ref(), Some(inf.class.trim())) == Tier::Firmware
        || inf
            .hwids
            .iter()
            .any(|h| h.hwid.to_ascii_uppercase().starts_with("UEFI\\"))
}

/// `s` as display text: no control characters, at most 200 characters,
/// trimmed.
fn display_text(s: &str) -> String {
    s.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect()
}

/// The offer for one INF of `pack`, or `None` if nothing in it is usable.
#[must_use]
pub fn offer_for(pack: &CatalogPack, info_hash: &str, inf: &ListedInf) -> Option<IndexedOffer> {
    // SDIO extracts an INF's folder; an INF at the pack's root has none.
    if inf.folder.is_empty() {
        return None;
    }
    let path = safe_inf_path(inf)?;
    let arches = catalog_arches(inf);
    let mut ranges: BTreeMap<&'static str, i32> = BTreeMap::new();
    let mut hardware_ids: Vec<HardwareId> = Vec::new();
    let mut score: Option<u32> = None;
    // Each id's model title, in INF order (an id's first model wins).
    let mut first_models: Vec<(HardwareId, String)> = Vec::new();
    // Track per-id whether every usable model line uses a null install section.
    let mut all_null_by_id: BTreeMap<HardwareId, bool> = BTreeMap::new();
    for h in &inf.hwids {
        let Some((arch, build)) = decoration_range(&h.decoration) else {
            continue;
        };
        let usable: Vec<&'static str> = arches
            .iter()
            .copied()
            .filter(|a| arch.is_none_or(|x| x == *a))
            .collect();
        if usable.is_empty() {
            continue;
        }
        let Ok(id) = HardwareId::new(h.hwid.trim()) else {
            continue;
        };
        for a in usable {
            let min = ranges.entry(a).or_insert(build);
            *min = (*min).min(build);
        }
        let is_null = detent_core::effect::is_null_install_section(&h.install);
        all_null_by_id
            .entry(id.clone())
            .and_modify(|v| *v &= is_null)
            .or_insert(is_null);
        let desc = display_text(&h.description);
        if !hardware_ids.contains(&id) {
            if !desc.is_empty() {
                first_models.push((id.clone(), desc));
            }
            hardware_ids.push(id);
        }
        if h.feature != 0xFF {
            score = Some(score.map_or(h.feature, |s| s.min(h.feature)));
        }
    }
    if hardware_ids.is_empty() {
        return None;
    }
    let name_only_ids: Vec<HardwareId> = hardware_ids
        .iter()
        .filter(|id| all_null_by_id.get(*id).copied().unwrap_or(false))
        .cloned()
        .collect();
    let provider = Some(inf.provider.trim().to_owned()).filter(|p| !p.is_empty());
    let effect = detent_core::effect::known_effect(&inf.file_name, provider.as_deref());
    let title = first_models
        .first()
        .map_or_else(|| display_text(&inf.file_name), |(_, t)| t.clone());
    // `title` is the first model's; every other model keeps its own, so a
    // device is shown the model it matched.
    let model_titles: BTreeMap<HardwareId, String> = first_models
        .into_iter()
        .filter(|(_, t)| *t != title)
        .collect();
    let locator = SdioLocator {
        pack: pack.name.clone(),
        file_index: pack.file.file_index,
        folder: inf.folder.clone(),
        inf: inf.file_name.clone(),
        pack_bytes: pack.file.len,
        info_hash: info_hash.to_owned(),
    };
    Some(IndexedOffer {
        offer_id: format!("sdio:{}/{path}", pack.name),
        upstream: UpstreamKind::Sdio,
        hardware_ids,
        os: ranges
            .into_iter()
            .map(|(arch, min_build)| OsRange {
                arch: arch.to_owned(),
                min_build,
                max_build: 0,
            })
            .collect(),
        version: inf.version,
        date: inf.date,
        provider,
        class_guid: ClassGuid::new(inf.class_guid.trim()).ok(),
        title,
        model_titles,
        firmware: is_firmware(inf),
        effect,
        name_only_ids,
        score_hint: score,
        payload: PayloadRef {
            locator: serde_json::to_value(&locator).ok()?,
            upstream_bytes: Some(pack.file.len),
            storable: true,
        },
    })
}

#[cfg(test)]
mod tests {
    use detent_core::version::DriverVersion;
    use detent_sdio::listing::{ListedCatalog, ListedHwid};

    use super::*;
    use crate::sources::sdio::catalog::TorrentFile;

    fn pack() -> CatalogPack {
        CatalogPack {
            name: "DP_Net_SDIO01_26123.7z".into(),
            family: "DP_Net_SDIO01".into(),
            version: 26123,
            file: TorrentFile {
                file_index: 42,
                offset: 0,
                len: 1234,
                first_piece: 0,
                end_piece: 1,
            },
            index: None,
        }
    }

    fn hwid(id: &str, decoration: &str) -> ListedHwid {
        ListedHwid {
            hwid: id.into(),
            inf_pos: 0,
            decoration: decoration.into(),
            description: "Realtek NIC".into(),
            install: "Install".into(),
            feature: 0xFF,
        }
    }

    fn inf(catalogs: &[usize], hwids: Vec<ListedHwid>) -> ListedInf {
        ListedInf {
            folder: "realtek\\x64\\".into(),
            file_name: "rt64.inf".into(),
            version: Some(DriverVersion([10, 1, 2, 3])),
            date: None,
            provider: " Realtek ".into(),
            class: "Net".into(),
            class_guid: "{4d36e972-e325-11ce-bfc1-08002be10318}".into(),
            catalogs: catalogs
                .iter()
                .map(|&field| ListedCatalog {
                    field,
                    name: "x.cat".into(),
                    os_attr: "2:10.0".into(),
                })
                .collect(),
            hwids,
        }
    }

    #[test]
    fn maps_one_inf_to_one_offer() {
        let mut h2 = hwid("PCI\\VEN_10EC&DEV_8125", "ntamd64.10.0...22000");
        h2.feature = 0xFE;
        let i = inf(
            &[field::CATALOG_FILE_NTAMD64],
            vec![
                hwid("pci\\ven_10ec&dev_8168", "ntamd64.10.0...19041"),
                h2,
                // x86 section, but no x86 catalog: unusable.
                hwid("PCI\\VEN_10EC&DEV_8136", "ntx86"),
                // Server-only and IA64 sections: unusable.
                hwid("PCI\\VEN_10EC&DEV_9999", "ntamd64.10.0.3"),
                hwid("PCI\\VEN_10EC&DEV_9998", "ntia64"),
                hwid("PCI\\VEN_10EC&DEV_8168", "ntamd64.6.1"),
            ],
        );
        let o = offer_for(&pack(), "ab".repeat(20).as_str(), &i).unwrap();
        assert_eq!(
            o.offer_id,
            "sdio:DP_Net_SDIO01_26123.7z/realtek/x64/rt64.inf"
        );
        assert_eq!(o.upstream, UpstreamKind::Sdio);
        let ids: Vec<_> = o.hardware_ids.iter().map(HardwareId::as_str).collect();
        assert_eq!(ids, ["PCI\\VEN_10EC&DEV_8168", "PCI\\VEN_10EC&DEV_8125"]);
        assert_eq!(
            o.os,
            [OsRange {
                arch: "amd64".into(),
                min_build: 7600,
                max_build: 0
            }]
        );
        assert_eq!(o.provider.as_deref(), Some("Realtek"));
        assert_eq!(o.title, "Realtek NIC");
        assert_eq!(o.score_hint, Some(0xFE));
        assert!(!o.firmware);
        assert!(o.payload.storable);
        assert_eq!(o.payload.upstream_bytes, Some(1234));
        let loc: SdioLocator = serde_json::from_value(o.payload.locator).unwrap();
        assert_eq!(
            loc,
            SdioLocator {
                pack: "DP_Net_SDIO01_26123.7z".into(),
                file_index: 42,
                folder: "realtek\\x64\\".into(),
                inf: "rt64.inf".into(),
                pack_bytes: 1234,
                info_hash: "ab".repeat(20),
            }
        );
    }

    #[test]
    fn each_model_keeps_its_own_title() {
        // One INF for many GPUs: the first model must not name the others.
        let model = |id: &str, desc: &str| {
            let mut h = hwid(id, "ntamd64");
            h.description = desc.into();
            h
        };
        let i = inf(
            &[field::CATALOG_FILE_NTAMD64],
            vec![
                model("PCI\\VEN_10DE&DEV_1380", " NVIDIA GeForce GTX 750 Ti "),
                model("PCI\\VEN_10DE&DEV_1C03", "NVIDIA GeForce GTX 1060 6GB"),
                model("PCI\\VEN_10DE&DEV_1381", "NVIDIA GeForce GTX 750 Ti"),
                model("PCI\\VEN_10DE&DEV_1C02", ""),
                // An id's first model wins.
                model("PCI\\VEN_10DE&DEV_1C03", "Something else"),
            ],
        );
        let o = offer_for(&pack(), "00", &i).unwrap();
        let id = |s: &str| HardwareId::new(s).unwrap();
        assert_eq!(o.title, "NVIDIA GeForce GTX 750 Ti");
        assert_eq!(
            o.title_for(&id("PCI\\VEN_10DE&DEV_1C03")),
            "NVIDIA GeForce GTX 1060 6GB"
        );
        assert_eq!(
            o.title_for(&id("PCI\\VEN_10DE&DEV_1381")),
            "NVIDIA GeForce GTX 750 Ti"
        );
        // No model title: the INF's.
        assert_eq!(
            o.title_for(&id("PCI\\VEN_10DE&DEV_1C02")),
            "NVIDIA GeForce GTX 750 Ti"
        );
        // Only titles that differ from `title` are kept.
        assert_eq!(o.model_titles.len(), 1);
        // No description anywhere: the INF's file name.
        let i = inf(
            &[field::CATALOG_FILE_NTAMD64],
            vec![model("PCI\\VEN_10DE&DEV_1C02", " ")],
        );
        assert_eq!(offer_for(&pack(), "00", &i).unwrap().title, "rt64.inf");
    }

    #[test]
    fn undecorated_sections_follow_the_catalogs() {
        let i = inf(&[field::CATALOG_FILE], vec![hwid("USB\\VID_1&PID_2", "")]);
        let o = offer_for(&pack(), "00", &i).unwrap();
        let arches: Vec<_> =
            o.os.iter()
                .map(|r| (r.arch.as_str(), r.min_build))
                .collect();
        assert_eq!(arches, [("amd64", 0), ("arm64", 0), ("x86", 0)]);
        // A catalog the INF names but the pack lacks (no OSAttr in the index).
        let mut i = inf(&[field::CATALOG_FILE], vec![hwid("USB\\VID_1", "")]);
        i.catalogs[0].os_attr.clear();
        assert!(offer_for(&pack(), "00", &i).is_none());
        // No catalog at all: it could never verify.
        assert!(offer_for(&pack(), "00", &inf(&[], vec![hwid("USB\\VID_1", "")])).is_none());
        let i = inf(&[field::CATALOG_FILE_NTX86], vec![hwid("USB\\VID_1", "nt")]);
        let o = offer_for(&pack(), "00", &i).unwrap();
        assert_eq!(o.os.len(), 1);
        assert_eq!(o.os[0].arch, "x86");
    }

    #[test]
    fn firmware_is_flagged() {
        let mut i = inf(&[field::CATALOG_FILE], vec![hwid("ACPI\\X", "")]);
        i.class_guid = FIRMWARE_CLASS_GUID.to_ascii_uppercase();
        i.class = "Whatever".into();
        assert!(offer_for(&pack(), "00", &i).unwrap().firmware);
        let mut i = inf(&[field::CATALOG_FILE], vec![hwid("ACPI\\X", "")]);
        i.class = "firmware".into();
        i.class_guid = String::new();
        assert!(is_firmware(&i));
        let i = inf(&[field::CATALOG_FILE], vec![hwid("UEFI\\RES_{1}", "")]);
        assert!(is_firmware(&i));
        let i = inf(&[field::CATALOG_FILE], vec![hwid("ACPI\\X", "")]);
        assert!(!is_firmware(&i));
    }

    #[test]
    fn unsafe_paths_are_skipped() {
        for (folder, name) in [
            ("..\\", "a.inf"),
            ("a\\..\\b\\", "a.inf"),
            ("C:\\x\\", "a.inf"),
            ("\\abs\\", "a.inf"),
            ("a/b\\", "a.inf"),
            ("con\\", "a.inf"),
            ("a\\", "a.sys"),
            ("a\\", "a .inf "),
            ("a\u{1}\\", "a.inf"),
        ] {
            let mut i = inf(&[field::CATALOG_FILE], vec![hwid("ACPI\\X", "")]);
            i.folder = folder.into();
            i.file_name = name.into();
            assert!(safe_inf_path(&i).is_none(), "{folder:?} {name:?}");
            assert!(offer_for(&pack(), "00", &i).is_none());
        }
        let mut i = inf(&[field::CATALOG_FILE], vec![hwid("ACPI\\X", "")]);
        i.folder = String::new();
        assert_eq!(safe_inf_path(&i).as_deref(), Some("rt64.inf"));
        assert!(
            offer_for(&pack(), "00", &i).is_none(),
            "no folder to extract"
        );
        i.folder = "Intel Wi-Fi\\Win 11 (x64)\\".into();
        assert_eq!(
            safe_inf_path(&i).as_deref(),
            Some("Intel Wi-Fi/Win 11 (x64)/rt64.inf")
        );
    }

    #[test]
    fn decorations() {
        assert_eq!(decoration_range(""), Some((None, 0)));
        assert_eq!(decoration_range("nt"), Some((None, 0)));
        assert_eq!(decoration_range("ntamd64"), Some((Some("amd64"), 0)));
        assert_eq!(
            decoration_range("ntamd64.10.0"),
            Some((Some("amd64"), 10240))
        );
        assert_eq!(
            decoration_range("ntamd64.10.0.1"),
            Some((Some("amd64"), 10240))
        );
        assert_eq!(
            decoration_range("ntamd64.10.0...26100"),
            Some((Some("amd64"), 26100))
        );
        assert_eq!(decoration_range("ntx86.6.1"), Some((Some("x86"), 7600)));
        assert_eq!(
            decoration_range("ntarm64.10.0..."),
            Some((Some("arm64"), 10240))
        );
        for bad in [
            "ntia64",
            "ntarm",
            "ntamd64.10.0.3",
            "ntamd64.x",
            "ntamd64.10.0...1.2",
            "amd64",
        ] {
            assert_eq!(decoration_range(bad), None, "{bad}");
        }
    }

    #[test]
    fn mixed_null_and_real_install_sections_track_name_only_per_hwid() {
        use detent_core::effect::PackageEffect;

        let mut null_h = hwid("PCI\\VEN_8086&DEV_0001", "ntamd64");
        null_h.install = "NO_DRV".into();
        let mut real_h = hwid("PCI\\VEN_8086&DEV_0002", "ntamd64");
        real_h.install = "RealInstall".into();
        // Same HWID listed once with NO_DRV and once with a real section: NOT name-only.
        let mut mixed_a = hwid("PCI\\VEN_8086&DEV_0003", "ntamd64");
        mixed_a.install = "NO_DRV".into();
        let mut mixed_b = hwid("PCI\\VEN_8086&DEV_0003", "ntamd64.10.0");
        mixed_b.install = "RealInstall".into();

        let i = inf(
            &[field::CATALOG_FILE_NTAMD64],
            vec![null_h, real_h, mixed_a, mixed_b],
        );
        let o = offer_for(&pack(), "00", &i).unwrap();
        assert_eq!(o.effect, PackageEffect::Unknown);
        assert_eq!(
            o.effect_for(&HardwareId::new("PCI\\VEN_8086&DEV_0001").unwrap()),
            PackageEffect::NameOnly
        );
        assert_eq!(
            o.effect_for(&HardwareId::new("PCI\\VEN_8086&DEV_0002").unwrap()),
            PackageEffect::Unknown
        );
        assert_eq!(
            o.effect_for(&HardwareId::new("PCI\\VEN_8086&DEV_0003").unwrap()),
            PackageEffect::Unknown
        );
    }

    #[test]
    fn known_effect_marks_amd_interface_and_corsair_wrapper() {
        use detent_core::effect::PackageEffect;

        let mut amd = inf(
            &[field::CATALOG_FILE_NTAMD64],
            vec![hwid("PCI\\VEN_1022&DEV_1452", "ntamd64")],
        );
        amd.file_name = "AMDInterface.inf".into();
        amd.provider = "Advanced Micro Devices, Inc.".into();
        let o = offer_for(&pack(), "00", &amd).unwrap();
        assert_eq!(o.effect, PackageEffect::NameOnly);

        let mut corsair = inf(
            &[field::CATALOG_FILE_NTAMD64],
            vec![hwid("USB\\VID_1B1C&PID_0C0B", "ntamd64")],
        );
        corsair.file_name = "CorsairHIDCoInstaller.inf".into();
        corsair.provider = "Corsair".into();
        let o = offer_for(&pack(), "00", &corsair).unwrap();
        assert_eq!(o.effect, PackageEffect::InboxWrapper);
    }
}
