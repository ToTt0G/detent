// SPDX-License-Identifier: GPL-3.0-or-later

//! The same driver is often offered by more than one source: Windows Update
//! and the catalog serve the very same packages, NVIDIA's driver is
//! usually in the catalog too, and driver packs repackage vendor drivers.
//! Windows trusts its own channel most, so for the same device and the same
//! driver we keep **Windows Update, then the person's depot, then the
//! catalog, then the device's vendor (NVIDIA, AMD, Intel, the PC maker,
//! ASUS), then SDIO's packs, then driver packs already on the PC**, and
//! drop the others before policy sees them. The depot comes second because
//! it already did this work (sliced, smaller downloads) and its packages
//! are checked like any other. Vendors tie with each other: policy decides
//! between them.
//!
//! Callers (app, cli) run [`prefer_trusted`] on the merged scan results,
//! before `policy::evaluate_all`.

use detent_core::{Candidate, CandidateId, CandidateSource};

use crate::nvidia::version::NvVersion;

/// Lower is preferred.
fn preference(c: &Candidate) -> u8 {
    match &c.source {
        CandidateSource::WindowsUpdate { .. } => 0,
        CandidateSource::Depot { .. } => 1,
        CandidateSource::Catalog { .. } => 2,
        CandidateSource::Nvidia { .. } => 3,
        CandidateSource::Upstream { upstream, .. } if upstream != "sdio" => 3,
        CandidateSource::Upstream { .. } => 4,
        CandidateSource::Pack { .. } => 5,
    }
}

/// From NVIDIA's lookup, or a depot offer the depot took from NVIDIA.
fn is_nvidia(c: &Candidate) -> bool {
    match &c.source {
        CandidateSource::Nvidia { .. } => true,
        CandidateSource::Depot { upstream, .. } | CandidateSource::Upstream { upstream, .. } => {
            upstream == "nvidia"
        }
        _ => false,
    }
}

/// Whether `a` and `b` are the same driver for the same device.
fn same_driver(a: &Candidate, b: &Candidate) -> bool {
    if a.device != b.device || a.is_extension() != b.is_extension() {
        return false;
    }
    match (a.version, b.version) {
        (Some(x), Some(y)) if x == y => return true,
        (Some(x), Some(y)) => {
            // NVIDIA versions derived from display versions: compare those.
            let nvidia = is_nvidia(a) || is_nvidia(b);
            return nvidia
                && NvVersion::from_windows(x).is_some()
                && NvVersion::from_windows(x) == NvVersion::from_windows(y);
        }
        _ => {}
    }
    // Windows Update often has no version (unparseable title): the same
    // DriverVer date from the same provider is the same driver.
    a.date.is_some()
        && a.date == b.date
        && matches!((&a.provider, &b.provider), (Some(p), Some(q)) if p.eq_ignore_ascii_case(q))
}

/// Drops candidates a more trusted source offers too (same device, same
/// driver). Returns the kept candidates (in input order) and the ids dropped.
#[must_use]
pub fn prefer_trusted(candidates: Vec<Candidate>) -> (Vec<Candidate>, Vec<CandidateId>) {
    let drop: Vec<bool> = candidates
        .iter()
        .map(|c| {
            let mine = preference(c);
            candidates
                .iter()
                .any(|o| preference(o) < mine && same_driver(c, o))
        })
        .collect();
    let mut kept = Vec::new();
    let mut dropped = Vec::new();
    for (c, d) in candidates.into_iter().zip(drop) {
        if d {
            dropped.push(c.id);
        } else {
            kept.push(c);
        }
    }
    (kept, dropped)
}

#[cfg(test)]
mod tests {
    use detent_core::{
        DeviceInstanceId, HardwareId, SignerClass, UntrustedText, UpdateId, device::SourceKind,
        version::DriverDate,
    };

    use super::*;

    fn cand(
        source: CandidateSource,
        version: Option<&str>,
        date: Option<(u16, u8, u8)>,
    ) -> Candidate {
        Candidate {
            id: source.candidate_id(),
            device: DeviceInstanceId::new(r"PCI\VEN_10DE&DEV_1C03\1").unwrap(),
            source,
            version: version.map(|v| v.parse().unwrap()),
            date: date.map(|(y, m, d)| DriverDate::new(y, m, d).unwrap()),
            provider: Some("NVIDIA".into()),
            size_bytes: 0,
            signer: SignerClass::Whql,
            match_rank: None,
            class_guid: None,
            title: UntrustedText::new("t"),
            reboot_likely: false,
            effect: detent_core::PackageEffect::Unknown,
        }
    }

    fn wu() -> CandidateSource {
        CandidateSource::WindowsUpdate {
            update_id: UpdateId::new("11111111-1111-1111-1111-111111111111").unwrap(),
            revision: 1,
        }
    }

    fn cat() -> CandidateSource {
        CandidateSource::Catalog {
            update_id: UpdateId::new("22222222-2222-2222-2222-222222222222").unwrap(),
            hardware_id: HardwareId::new(r"PCI\VEN_10DE&DEV_1C03").unwrap(),
        }
    }

    fn nv() -> CandidateSource {
        CandidateSource::Nvidia {
            download_id: 1,
            studio: false,
            hardware_id: HardwareId::new(r"PCI\VEN_10DE&DEV_1C03").unwrap(),
        }
    }

    #[test]
    fn windows_update_wins_then_catalog() {
        let (kept, dropped) = prefer_trusted(vec![
            cand(nv(), Some("32.0.15.8278"), Some((2026, 9, 30))),
            cand(cat(), Some("32.0.15.8278"), Some((2026, 9, 18))),
            cand(wu(), None, Some((2026, 9, 18))),
        ]);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].source.kind(), SourceKind::WindowsUpdate);
        assert_eq!(dropped.len(), 2);
    }

    #[test]
    fn nvidia_prefix_mismatch_still_same_driver() {
        let (kept, _) = prefer_trusted(vec![
            cand(nv(), Some("32.0.16.2147"), None),
            cand(cat(), Some("33.0.16.2147"), None),
        ]);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].source.kind(), SourceKind::Catalog);
    }

    fn pack() -> CandidateSource {
        CandidateSource::Pack {
            pack: "DP_Video_nVIDIA.7z".into(),
            inf_path: "nv/nv_dispig.inf".into(),
            manifest_id: detent_core::ManifestId::new("DP_Video_nVIDIA.7z-12").unwrap(),
        }
    }

    #[test]
    fn packs_lose_to_every_other_source() {
        for other in [wu(), cat(), nv()] {
            let (kept, dropped) = prefer_trusted(vec![
                cand(pack(), Some("32.0.15.8278"), Some((2026, 9, 18))),
                cand(other.clone(), Some("32.0.15.8278"), Some((2026, 9, 18))),
            ]);
            assert_eq!(kept.len(), 1);
            assert_eq!(kept[0].source.kind(), other.kind());
            assert_eq!(dropped, vec![cand(pack(), None, None).id]);
        }
        // A different pack driver stays.
        let (kept, _) = prefer_trusted(vec![
            cand(pack(), Some("31.0.15.1000"), Some((2024, 1, 1))),
            cand(wu(), Some("32.0.15.8278"), Some((2026, 9, 18))),
        ]);
        assert_eq!(kept.len(), 2);
    }

    #[test]
    fn full_order_wu_catalog_nvidia_pack() {
        let (kept, dropped) = prefer_trusted(vec![
            cand(pack(), Some("32.0.15.8278"), None),
            cand(nv(), Some("32.0.15.8278"), None),
            cand(cat(), Some("32.0.15.8278"), None),
            cand(wu(), Some("32.0.15.8278"), None),
        ]);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].source.kind(), SourceKind::WindowsUpdate);
        assert_eq!(dropped.len(), 3);
    }

    fn depot(upstream: &str) -> CandidateSource {
        CandidateSource::Depot {
            offer_id: detent_core::ids::DepotOfferId::new("x:1").unwrap(),
            bundle_sha256: None,
            hardware_id: HardwareId::new(r"PCI\VEN_10DE&DEV_1C03").unwrap(),
            upstream: upstream.into(),
        }
    }

    #[test]
    fn depot_ranks_after_windows_update_and_before_the_rest() {
        let (kept, dropped) = prefer_trusted(vec![
            cand(pack(), Some("32.0.15.8278"), None),
            cand(nv(), Some("32.0.15.8278"), None),
            cand(cat(), Some("32.0.15.8278"), None),
            cand(depot("catalog"), Some("32.0.15.8278"), None),
        ]);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].source.kind(), SourceKind::Depot);
        assert_eq!(dropped.len(), 3);
        let (kept, _) = prefer_trusted(vec![
            cand(depot("sdio"), Some("32.0.15.8278"), None),
            cand(wu(), Some("32.0.15.8278"), None),
        ]);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].source.kind(), SourceKind::WindowsUpdate);
        // A depot NVIDIA driver is the catalog's, despite the version prefix.
        let (kept, _) = prefer_trusted(vec![
            cand(depot("nvidia"), Some("32.0.16.2147"), None),
            cand(cat(), Some("33.0.16.2147"), None),
        ]);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].source.kind(), SourceKind::Depot);
    }

    fn upstream(name: &str) -> CandidateSource {
        CandidateSource::Upstream {
            upstream: name.into(),
            offer_id: detent_core::ids::DepotOfferId::new(format!("{name}:1")).unwrap(),
            bundle_sha256: None,
            hardware_id: HardwareId::new(r"PCI\VEN_10DE&DEV_1C03").unwrap(),
        }
    }

    #[test]
    fn local_upstreams_rank_vendor_then_sdio_then_packs() {
        let v = Some("32.0.15.8278");
        let kept_of = |sources: Vec<CandidateSource>| -> Vec<CandidateSource> {
            let (kept, _) = prefer_trusted(sources.into_iter().map(|s| cand(s, v, None)).collect());
            kept.into_iter().map(|c| c.source).collect()
        };
        // Windows Update, the depot and the catalog beat a vendor.
        for better in [wu(), depot("intel"), cat()] {
            assert_eq!(
                kept_of(vec![upstream("intel"), better.clone()]),
                vec![better]
            );
        }
        // A vendor beats SDIO's packs, which beat packs on the PC.
        assert_eq!(
            kept_of(vec![pack(), upstream("sdio"), upstream("amd")]),
            vec![upstream("amd")]
        );
        assert_eq!(
            kept_of(vec![pack(), upstream("sdio")]),
            vec![upstream("sdio")]
        );
        // Vendors tie: both stay for policy, NVIDIA's lookup included.
        assert_eq!(kept_of(vec![upstream("dell"), upstream("intel")]).len(), 2);
        assert_eq!(kept_of(vec![nv(), upstream("asus")]).len(), 2);
    }

    #[test]
    fn different_drivers_are_kept() {
        let (kept, dropped) = prefer_trusted(vec![
            cand(cat(), Some("32.0.15.8278"), None),
            cand(wu(), Some("32.0.15.8163"), Some((2025, 10, 14))),
        ]);
        assert_eq!(kept.len(), 2);
        assert!(dropped.is_empty());
    }

    #[test]
    fn extension_and_function_drivers_do_not_dedupe_each_other() {
        let mut ext = cand(cat(), Some("1.2.3.4"), Some((2026, 9, 18)));
        ext.class_guid =
            detent_core::ids::ClassGuid::new(detent_core::device::EXTENSION_CLASS_GUID).ok();
        let func = cand(wu(), Some("1.2.3.4"), Some((2026, 9, 18)));
        let (kept, dropped) = prefer_trusted(vec![ext, func]);
        assert_eq!(kept.len(), 2);
        assert!(dropped.is_empty());
    }
}
