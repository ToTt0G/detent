//! Matching a PC's inventory against the index, and the **plan**: the
//! offers the depot keeps for that PC.
//!
//! For each device, an offer is a candidate when:
//!
//! - it lists one of the device's hardware or compatible ids (the most
//!   specific one it lists becomes the offer's `hardware_id` and match
//!   rank);
//! - one of its OS ranges fits the PC (same architecture, build within
//!   `min_build..=max_build`; 0 means unbounded). An offer with no OS ranges
//!   is not restricted: the PC checks the INF's decorations itself;
//! - it is not firmware, unless the PC asked for firmware
//!   (`include_firmware`); core policy still refuses firmware-class
//!   drivers from a depot;
//! - its upstream is enabled.
//!
//! Candidates are ranked with `detent_core::policy::evaluate_all`, the code
//! the PC runs, so both agree on "best": at most one function driver and
//! one extension per device, and only ones that beat the installed driver.
//! The depot cannot check signatures (the PC does, from the certificate),
//! so every candidate is ranked as Microsoft attestation-signed, the
//! weakest signature the PC accepts; against the installed driver that
//! ties with WHQL, as Windows ranks them.
//!
//! **Ties.** When policy finds two candidates equal (same signature class,
//! match rank, date and version), the first one wins. Candidates are
//! ordered so that the first is the one the PC would prefer: Microsoft
//! Update Catalog, then the device vendor's own upstreams (NVIDIA, AMD,
//! Intel, Dell, HP, Lenovo, ASUS), then SDIO packs; among SDIO offers, the lower
//! `score_hint` (SDIO's own score, lower is better) first; then by offer id,
//! so the result is stable.
//!
//! **Fetchable and unavailable.** The plan prefers what the depot can
//! deliver: the best offer is chosen among *fetchable* offers (the upstream
//! may store payloads and the offer's payload is storable). Only when a
//! device has no fetchable offer of a kind is the best unavailable one
//! shown, as `Payload::Unavailable`, for information.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use detent_core::{
    device::{Candidate, CandidateSource, Device, SignerClass, UntrustedText},
    ids::{CandidateId, DepotOfferId, DeviceInstanceId, HardwareId},
    policy::{Blocklist, PolicyOptions, evaluate_all},
};
use detent_depot_proto::{Inventory, MatchTarget, UpstreamKind};

use crate::source::{IndexedOffer, upstream_name};

/// Most devices in one inventory.
pub const MAX_DEVICES: usize = 2_000;
/// Most hardware or compatible ids per device (each list).
pub const MAX_IDS_PER_DEVICE: usize = 64;
/// Most installed extensions per device.
pub const MAX_EXTENSIONS: usize = 32;
/// Longest free-text field (characters).
pub const MAX_TEXT: usize = 256;
/// Longest offer id (bytes); also what the PC accepts.
pub const MAX_OFFER_ID: usize = 256;

/// Checks an inventory a PC sent: counts and string lengths. Ids are
/// already validated by their types.
pub fn validate_inventory(inv: &Inventory) -> Result<(), String> {
    if inv.devices.len() > MAX_DEVICES {
        return Err(format!("more than {MAX_DEVICES} devices"));
    }
    let long = |s: &str| s.chars().count() > MAX_TEXT;
    let t = &inv.target;
    if !matches!(t.arch.as_str(), "amd64" | "x86" | "arm64") {
        return Err(format!(
            "unknown architecture {:?}",
            t.arch.chars().take(16).collect::<String>()
        ));
    }
    if long(&t.marker) {
        return Err("target marker too long".into());
    }
    let s = &inv.system;
    for v in [
        &s.manufacturer,
        &s.model,
        &s.sku,
        &s.lenovo_machine_type,
        &s.baseboard_manufacturer,
        &s.baseboard_product,
    ]
    .into_iter()
    .flatten()
    {
        if long(v) {
            return Err("a system field is too long".into());
        }
    }
    let mut seen = BTreeSet::new();
    for d in &inv.devices {
        if !seen.insert(&d.instance_id) {
            return Err(format!("device {} listed twice", d.instance_id));
        }
        if d.hardware_ids.len() > MAX_IDS_PER_DEVICE || d.compatible_ids.len() > MAX_IDS_PER_DEVICE
        {
            return Err(format!("device {} has too many ids", d.instance_id));
        }
        if d.extensions.len() > MAX_EXTENSIONS {
            return Err(format!("device {} has too many extensions", d.instance_id));
        }
        let drivers = d.installed.iter().chain(&d.extensions);
        if d.class_name.as_deref().is_some_and(long)
            || drivers
                .clone()
                .any(|i| long(&i.inf_name) || long(&i.provider))
        {
            return Err(format!(
                "device {} has a field that is too long",
                d.instance_id
            ));
        }
    }
    Ok(())
}

/// Whether an offer id is acceptable: `<upstream>:<rest>`, printable ASCII,
/// at most [`MAX_OFFER_ID`] bytes.
#[must_use]
pub fn valid_offer_id(upstream: UpstreamKind, id: &str) -> bool {
    id.len() <= MAX_OFFER_ID
        && id.bytes().all(|b| (0x20..0x7f).contains(&b))
        && id
            .strip_prefix(upstream_name(upstream))
            .and_then(|r| r.strip_prefix(':'))
            .is_some_and(|r| !r.is_empty())
}

/// Whether one of `offer`'s OS ranges fits `target`.
#[must_use]
pub fn os_fits(offer: &IndexedOffer, target: &MatchTarget) -> bool {
    offer.os.is_empty()
        || offer.os.iter().any(|r| {
            r.arch.eq_ignore_ascii_case(&target.arch)
                && (r.min_build == 0 || r.min_build <= target.build)
                && (r.max_build == 0 || target.build <= r.max_build)
        })
}

/// One offer the plan keeps for one device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    /// The offer.
    pub offer: IndexedOffer,
    /// The device.
    pub device: DeviceInstanceId,
    /// The device id it matched.
    pub hardware_id: HardwareId,
    /// The depot can fetch it (else it is shown as unavailable).
    pub fetchable: bool,
}

/// Tie-break order of upstreams (see the module docs).
fn upstream_order(u: UpstreamKind) -> u8 {
    match u {
        UpstreamKind::Catalog => 0,
        UpstreamKind::Nvidia => 1,
        UpstreamKind::Amd => 2,
        UpstreamKind::Intel => 3,
        UpstreamKind::Dell => 4,
        UpstreamKind::Hp => 5,
        UpstreamKind::Lenovo => 6,
        UpstreamKind::Asus => 7,
        UpstreamKind::Sdio => 8,
    }
}

/// The device id `offer` matches on `device`: the device's most specific
/// id (hardware ids first, then compatible ids) that the offer lists.
pub fn matched_id(device: &Device, offer: &IndexedOffer) -> Option<HardwareId> {
    device
        .hardware_ids
        .iter()
        .chain(&device.compatible_ids)
        .find(|id| offer.hardware_ids.contains(id))
        .cloned()
}

/// Every device id in an inventory (for the index lookup).
#[must_use]
pub fn inventory_ids(inv: &Inventory) -> BTreeSet<String> {
    inv.devices
        .iter()
        .flat_map(|d| d.hardware_ids.iter().chain(&d.compatible_ids))
        .map(|h| h.as_str().to_owned())
        .collect()
}

/// The plan for `inv` from `offers` (every offer listing one of its ids).
/// `enabled`: the upstream is on. `fetchable`: the depot may fetch it.
pub fn plan(
    inv: &Inventory,
    offers: &[IndexedOffer],
    enabled: impl Fn(UpstreamKind) -> bool,
    fetchable: impl Fn(&IndexedOffer) -> bool,
) -> Vec<Planned> {
    // (device, offer id) → (offer, matched id), and the candidates, split
    // by whether the depot can fetch them.
    let mut by_key: BTreeMap<(DeviceInstanceId, String), (&IndexedOffer, HardwareId)> =
        BTreeMap::new();
    let mut fetch: Vec<(&IndexedOffer, Candidate)> = Vec::new();
    let mut info: Vec<(&IndexedOffer, Candidate)> = Vec::new();
    // Which usable offers list each of the inventory's ids, so each device
    // looks at the offers for its own ids only (SDIO alone can match
    // thousands of offers through generic compatible ids).
    let wanted: HashSet<&str> = inv
        .devices
        .iter()
        .flat_map(|d| d.hardware_ids.iter().chain(&d.compatible_ids))
        .map(HardwareId::as_str)
        .collect();
    let mut listing: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, offer) in offers.iter().enumerate() {
        if !enabled(offer.upstream)
            || (offer.firmware && !inv.include_firmware)
            || !os_fits(offer, &inv.target)
            || !valid_offer_id(offer.upstream, &offer.offer_id)
        {
            continue;
        }
        for h in &offer.hardware_ids {
            if let Some(&id) = wanted.get(h.as_str()) {
                listing.entry(id).or_default().push(i);
            }
        }
    }
    for device in &inv.devices {
        // In `offers` order, each once.
        let mine: BTreeSet<usize> = device
            .hardware_ids
            .iter()
            .chain(&device.compatible_ids)
            .filter_map(|h| listing.get(h.as_str()))
            .flatten()
            .copied()
            .collect();
        for offer in mine.into_iter().map(|i| &offers[i]) {
            let Some(hwid) = matched_id(device, offer) else {
                continue;
            };
            let Some(c) = candidate(device, offer, &hwid) else {
                continue;
            };
            by_key.insert(
                (device.instance_id.clone(), offer.offer_id.clone()),
                (offer, hwid),
            );
            if fetchable(offer) {
                fetch.push((offer, c));
            } else {
                info.push((offer, c));
            }
        }
    }
    let order = |list: &mut Vec<(&IndexedOffer, Candidate)>| {
        list.sort_by(|(a, _), (b, _)| {
            (
                upstream_order(a.upstream),
                a.score_hint.unwrap_or(u32::MAX),
                &a.offer_id,
            )
                .cmp(&(
                    upstream_order(b.upstream),
                    b.score_hint.unwrap_or(u32::MAX),
                    &b.offer_id,
                ))
        });
    };
    order(&mut fetch);
    order(&mut info);

    let best = |list: Vec<(&IndexedOffer, Candidate)>| -> Vec<(DeviceInstanceId, String, bool)> {
        let candidates = list.into_iter().map(|(_, c)| c);
        evaluate_all(
            &inv.devices,
            candidates,
            &Blocklist::default(),
            PolicyOptions::default(),
        )
        .offered
        .into_iter()
        .filter_map(|o| match o.candidate.source {
            CandidateSource::Depot { offer_id, .. } => Some((
                o.candidate.device,
                offer_id.as_str().to_owned(),
                o.candidate
                    .class_guid
                    .as_ref()
                    .is_some_and(|g| g.as_str() == detent_core::device::EXTENSION_CLASS_GUID),
            )),
            _ => None,
        })
        .collect()
    };
    let chosen = best(fetch);
    let covered: BTreeSet<(DeviceInstanceId, bool)> =
        chosen.iter().map(|(d, _, ext)| (d.clone(), *ext)).collect();
    let fallback: Vec<_> = best(info)
        .into_iter()
        .filter(|(d, _, ext)| !covered.contains(&(d.clone(), *ext)))
        .collect();

    let mut out = Vec::new();
    for (list, can_fetch) in [(chosen, true), (fallback, false)] {
        for (device, offer_id, _) in list {
            if let Some((offer, hwid)) = by_key.get(&(device.clone(), offer_id)) {
                out.push(Planned {
                    offer: (*offer).clone(),
                    device,
                    hardware_id: hwid.clone(),
                    fetchable: can_fetch,
                });
            }
        }
    }
    out.sort_by(|a, b| (&a.device, &a.offer.offer_id).cmp(&(&b.device, &b.offer.offer_id)));
    out
}

/// `offer` as a policy candidate for `device`.
fn candidate(device: &Device, offer: &IndexedOffer, hwid: &HardwareId) -> Option<Candidate> {
    let offer_id = DepotOfferId::new(offer.offer_id.clone()).ok()?;
    let source = CandidateSource::Depot {
        offer_id: offer_id.clone(),
        bundle_sha256: None,
        hardware_id: hwid.clone(),
        upstream: upstream_name(offer.upstream).to_owned(),
    };
    Some(Candidate {
        id: CandidateId::depot(&offer_id),
        device: device.instance_id.clone(),
        source,
        version: offer.version,
        date: offer.date,
        provider: offer.provider.clone(),
        size_bytes: offer.payload.upstream_bytes.unwrap_or(0),
        signer: SignerClass::Attestation,
        match_rank: device.match_rank_of(hwid),
        class_guid: offer.class_guid.clone(),
        title: UntrustedText::new(offer.title_for(hwid)),
        reboot_likely: false,
        effect: offer.effect_for(hwid),
    })
}

// The tests build offers with the store's helpers (the `server` half).
#[cfg(all(test, feature = "server"))]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::source::OsRange;
    use crate::store::tests::offer;
    use detent_core::{
        device::{InstalledDriver, MatchRank},
        ids::ClassGuid,
        version::DriverDate,
    };
    use detent_depot_proto::SystemInfo;

    const HW: &str = "PCI\\VEN_8086&DEV_51F0&SUBSYS_00000000";
    const HW_SHORT: &str = "PCI\\VEN_8086&DEV_51F0";
    const COMPAT: &str = "PCI\\CC_0280";

    fn device(id: &str, installed: Option<(&str, &str)>) -> Device {
        Device {
            instance_id: DeviceInstanceId::new(id).unwrap(),
            hardware_ids: vec![
                HardwareId::new(HW).unwrap(),
                HardwareId::new(HW_SHORT).unwrap(),
            ],
            compatible_ids: vec![HardwareId::new(COMPAT).unwrap()],
            class_guid: None,
            class_name: Some("Net".into()),
            name: UntrustedText::new("Wi-Fi"),
            manufacturer: None,
            installed: installed.map(|(date, v)| InstalledDriver {
                inf_name: "oem1.inf".into(),
                provider: "Acme".into(),
                version: Some(v.parse().unwrap()),
                date: Some(DriverDate::parse(date).unwrap()),
                signer: SignerClass::Whql,
                match_rank: Some(MatchRank::HardwareId(1)),
            }),
            problem_code: None,
            extensions: vec![],
        }
    }

    fn inv(devices: Vec<Device>) -> Inventory {
        Inventory {
            devices,
            target: MatchTarget {
                major: 10,
                minor: 0,
                build: 22631,
                arch: "amd64".into(),
                laptop: false,
                marker: String::new(),
            },
            system: SystemInfo::default(),
            include_firmware: false,
        }
    }

    fn dated(mut o: IndexedOffer, date: &str) -> IndexedOffer {
        o.date = Some(DriverDate::parse(date).unwrap());
        o
    }

    fn ids(p: &[Planned]) -> Vec<(&str, &str, bool)> {
        p.iter()
            .map(|p| (p.device.as_str(), p.offer.offer_id.as_str(), p.fetchable))
            .collect()
    }

    fn plan_all(inv: &Inventory, offers: &[IndexedOffer]) -> Vec<Planned> {
        plan(inv, offers, |_| true, |o| o.payload.storable)
    }

    #[test]
    fn best_newer_offer_per_device() {
        let i = inv(vec![device("PCI\\A\\1", Some(("2025-01-01", "1.0.0.0")))]);
        let offers = vec![
            dated(
                offer("sdio:old", UpstreamKind::Sdio, &[HW_SHORT], "0.9.0.0"),
                "2024-01-01",
            ),
            dated(
                offer("sdio:new", UpstreamKind::Sdio, &[HW_SHORT], "2.0.0.0"),
                "2026-01-01",
            ),
            dated(
                offer("sdio:mid", UpstreamKind::Sdio, &[HW], "1.5.0.0"),
                "2025-06-01",
            ),
            dated(
                offer(
                    "sdio:other",
                    UpstreamKind::Sdio,
                    &["PCI\\VEN_1&DEV_2"],
                    "9.0.0.0",
                ),
                "2026-06-01",
            ),
        ];
        let p = plan_all(&i, &offers);
        // Better match beats newer date (Windows' rank order).
        assert_eq!(ids(&p), [("PCI\\A\\1", "sdio:mid", true)]);
        assert_eq!(p[0].hardware_id.as_str(), HW);
    }

    #[test]
    fn nothing_newer_means_no_plan() {
        let i = inv(vec![device("PCI\\A\\1", Some(("2026-06-01", "3.0.0.0")))]);
        let offers = vec![dated(
            offer("sdio:a", UpstreamKind::Sdio, &[HW], "2.0.0.0"),
            "2026-01-01",
        )];
        assert!(plan_all(&i, &offers).is_empty());
    }

    #[test]
    fn compatible_id_match_for_a_driverless_device() {
        let i = inv(vec![device("PCI\\A\\1", None)]);
        let offers = vec![offer(
            "sdio:generic",
            UpstreamKind::Sdio,
            &[COMPAT],
            "1.0.0.0",
        )];
        let p = plan_all(&i, &offers);
        assert_eq!(ids(&p), [("PCI\\A\\1", "sdio:generic", true)]);
        assert_eq!(p[0].hardware_id.as_str(), COMPAT);
    }

    #[test]
    fn os_range_and_arch_must_fit() {
        let i = inv(vec![device("PCI\\A\\1", None)]);
        let mut arm = offer("sdio:arm", UpstreamKind::Sdio, &[HW], "1.0.0.0");
        arm.os = vec![OsRange {
            arch: "arm64".into(),
            min_build: 0,
            max_build: 0,
        }];
        let mut future = offer("sdio:future", UpstreamKind::Sdio, &[HW], "1.0.0.0");
        future.os = vec![OsRange {
            arch: "amd64".into(),
            min_build: 26100,
            max_build: 0,
        }];
        let mut old = offer("sdio:old", UpstreamKind::Sdio, &[HW], "1.0.0.0");
        old.os = vec![OsRange {
            arch: "AMD64".into(),
            min_build: 0,
            max_build: 19045,
        }];
        assert!(plan_all(&i, &[arm, future, old]).is_empty());
        let mut fits = offer("sdio:fits", UpstreamKind::Sdio, &[HW], "1.0.0.0");
        fits.os = vec![OsRange {
            arch: "amd64".into(),
            min_build: 22000,
            max_build: 22631,
        }];
        assert_eq!(plan_all(&i, &[fits]).len(), 1);
    }

    #[test]
    fn firmware_only_when_asked() {
        let mut i = inv(vec![device("PCI\\A\\1", None)]);
        let mut fw = offer("sdio:fw", UpstreamKind::Sdio, &[HW], "1.0.0.0");
        fw.firmware = true;
        assert!(plan_all(&i, std::slice::from_ref(&fw)).is_empty());
        i.include_firmware = true;
        assert_eq!(plan_all(&i, &[fw]).len(), 1);
    }

    #[test]
    fn extension_is_planned_beside_the_function_driver() {
        let i = inv(vec![device("PCI\\A\\1", Some(("2025-01-01", "1.0.0.0")))]);
        let func = dated(
            offer("sdio:func", UpstreamKind::Sdio, &[HW], "2.0.0.0"),
            "2026-01-01",
        );
        let mut ext = offer("sdio:ext", UpstreamKind::Sdio, &[HW], "1.0.0.0");
        ext.class_guid = Some(ClassGuid::new(detent_core::device::EXTENSION_CLASS_GUID).unwrap());
        let p = plan_all(&i, &[func, ext]);
        assert_eq!(
            ids(&p),
            [
                ("PCI\\A\\1", "sdio:ext", true),
                ("PCI\\A\\1", "sdio:func", true)
            ]
        );
    }

    #[test]
    fn ties_prefer_catalog_then_lower_sdio_score() {
        let i = inv(vec![device("PCI\\A\\1", None)]);
        let mut s1 = offer("sdio:s1", UpstreamKind::Sdio, &[HW], "1.0.0.0");
        s1.score_hint = Some(5);
        let mut s2 = offer("sdio:s2", UpstreamKind::Sdio, &[HW], "1.0.0.0");
        s2.score_hint = Some(2);
        assert_eq!(
            ids(&plan_all(&i, &[s1.clone(), s2.clone()])),
            [("PCI\\A\\1", "sdio:s2", true)]
        );
        let cat = offer("catalog:c", UpstreamKind::Catalog, &[HW], "1.0.0.0");
        assert_eq!(
            ids(&plan_all(&i, &[s1, s2, cat])),
            [("PCI\\A\\1", "catalog:c", true)]
        );
    }

    #[test]
    fn unavailable_offers_only_fill_gaps() {
        let i = inv(vec![device("PCI\\A\\1", None), device("PCI\\B\\1", None)]);
        let mut intel = offer("intel:new", UpstreamKind::Intel, &[HW], "9.0.0.0");
        intel.payload.storable = false;
        let sdio = offer("sdio:a", UpstreamKind::Sdio, &[HW], "1.0.0.0");
        // With a fetchable offer, the newer unavailable one is not shown.
        let p = plan_all(
            &inv(vec![device("PCI\\A\\1", None)]),
            &[intel.clone(), sdio],
        );
        assert_eq!(ids(&p), [("PCI\\A\\1", "sdio:a", true)]);
        // Without one, it is, marked unavailable.
        let p = plan_all(&i, &[intel]);
        assert_eq!(
            ids(&p),
            [
                ("PCI\\A\\1", "intel:new", false),
                ("PCI\\B\\1", "intel:new", false)
            ]
        );
    }

    #[test]
    fn disabled_upstreams_and_bad_ids_are_ignored() {
        let i = inv(vec![device("PCI\\A\\1", None)]);
        let a = offer("amd:a", UpstreamKind::Amd, &[HW], "1.0.0.0");
        assert!(
            plan(
                &i,
                std::slice::from_ref(&a),
                |u| u != UpstreamKind::Amd,
                |_| true
            )
            .is_empty()
        );
        let bad = offer("sdio:bad\u{7f}", UpstreamKind::Sdio, &[HW], "1.0.0.0");
        let wrong = offer("catalog:x", UpstreamKind::Sdio, &[HW], "1.0.0.0");
        assert!(plan_all(&i, &[bad, wrong]).is_empty());
    }

    #[test]
    fn inventory_validation() {
        let mut i = inv(vec![device("PCI\\A\\1", None)]);
        assert!(validate_inventory(&i).is_ok());
        i.devices.push(device("PCI\\A\\1", None));
        assert!(validate_inventory(&i).is_err(), "duplicate device");
        let mut i = inv(vec![]);
        i.target.arch = "mips".into();
        assert!(validate_inventory(&i).is_err());
        let mut i = inv(vec![]);
        i.system.model = Some("x".repeat(300));
        assert!(validate_inventory(&i).is_err());
        let mut d = device("PCI\\A\\1", None);
        d.compatible_ids = vec![HardwareId::new(COMPAT).unwrap(); MAX_IDS_PER_DEVICE + 1];
        assert!(validate_inventory(&inv(vec![d])).is_err());
        let i = inv((0..=MAX_DEVICES)
            .map(|n| device(&format!("PCI\\D\\{n}"), None))
            .collect());
        assert!(validate_inventory(&i).is_err());
    }
}
