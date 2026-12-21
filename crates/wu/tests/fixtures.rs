//! Replays raw SetupAPI/WUA records (`wu-probe --raw` output) through the
//! pure parsing and matching code, and into core policy.
//!
//! Every `tests/fixtures/*.json` is checked for invariants; the synthetic
//! fixture also has exact expectations.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use detent_core::{
    device::{MatchRank, SignerClass},
    policy::{self, Blocklist, OfferReason, PolicyOptions},
    version::SentinelDate,
};
use detent_wu::parse::{
    RawDevice, UnmatchedUpdate, WuDriverUpdate, candidates_for, check_candidate_against,
    device_from_raw,
};
use serde_json::Value;

struct Fixture {
    name: String,
    raw_devices: Vec<RawDevice>,
    raw_updates: Vec<WuDriverUpdate>,
}

fn fixtures() -> Vec<Fixture> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut out: Vec<Fixture> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .map(|p| {
            let v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
            Fixture {
                name: p.file_name().unwrap().to_string_lossy().into_owned(),
                raw_devices: serde_json::from_value(v["raw_devices"].clone()).expect("raw_devices"),
                raw_updates: serde_json::from_value(
                    v.get("raw_driver_updates")
                        .cloned()
                        .unwrap_or(Value::Array(vec![])),
                )
                .expect("raw_driver_updates"),
            }
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    assert!(!out.is_empty());
    out
}

fn synthetic() -> Fixture {
    fixtures()
        .into_iter()
        .find(|f| f.name == "synthetic-gtx1060.json")
        .unwrap()
}

#[test]
fn every_fixture_holds_the_invariants() {
    for f in fixtures() {
        let devices: Vec<_> = f
            .raw_devices
            .iter()
            .filter_map(|r| device_from_raw(r).ok())
            .collect();
        assert!(!devices.is_empty(), "{}", f.name);
        for d in &devices {
            // The bound driver's match rank, when known, points into the device's own ids.
            if let Some(MatchRank::HardwareId(i)) = d.installed.as_ref().and_then(|i| i.match_rank)
            {
                assert!(
                    usize::from(i) < d.hardware_ids.len(),
                    "{}: {}",
                    f.name,
                    d.instance_id
                );
            }
            // Round-trips through JSON as the CLI and ipc will send it.
            let back: detent_core::Device =
                serde_json::from_str(&serde_json::to_string(d).unwrap()).unwrap();
            assert_eq!(&back, d);
        }
        for u in &f.raw_updates {
            match candidates_for(u, &devices) {
                Ok(cands) => {
                    for c in cands {
                        assert!(devices.iter().any(|d| d.instance_id == c.device));
                        assert!(c.match_rank.is_some());
                        assert_eq!(c.signer, SignerClass::Whql);
                        check_candidate_against(&c, u).unwrap();
                    }
                }
                Err(UnmatchedUpdate::NoDevice | UnmatchedUpdate::InvalidId(_)) => {}
            }
        }
    }
}

#[test]
fn synthetic_devices_parse() {
    let f = synthetic();
    let results: Vec<_> = f.raw_devices.iter().map(device_from_raw).collect();
    assert_eq!(
        results.iter().filter(|r| r.is_err()).count(),
        1,
        "control-char id skipped"
    );
    let devices: Vec<_> = results.into_iter().filter_map(Result::ok).collect();

    let gpu = &devices[0];
    assert_eq!(gpu.name.as_str(), "NVIDIA GeForce GTX 1060 6GB");
    assert_eq!(gpu.category(), detent_core::Category::Display);
    let d = gpu.installed.as_ref().unwrap();
    assert_eq!(d.inf_name, "oem37.inf");
    assert_eq!(d.version.unwrap().to_string(), "31.0.15.3623");
    assert_eq!(d.date.unwrap().to_string(), "2023-06-01");
    assert_eq!(d.signer, SignerClass::Whql);
    // MatchingDeviceId is lower case; ids compare case-insensitively.
    assert_eq!(d.match_rank, Some(MatchRank::HardwareId(1)));

    let hub = devices[1].installed.as_ref().unwrap();
    assert_eq!(
        hub.signer,
        SignerClass::Inbox,
        "non-oem INF without a score"
    );
    assert_eq!(
        hub.date.unwrap().sentinel(),
        Some(SentinelDate::MicrosoftInbox)
    );

    let smbus = devices[2].installed.as_ref().unwrap();
    assert_eq!(
        smbus.date.unwrap().sentinel(),
        Some(SentinelDate::Placeholder)
    );

    let nic = &devices[3];
    assert!(nic.installed.is_none());
    assert_eq!(nic.problem_code, Some(28));
    assert!(nic.needs_driver());
}

#[test]
fn synthetic_updates_match_and_pass_policy() {
    let f = synthetic();
    let devices: Vec<_> = f
        .raw_devices
        .iter()
        .filter_map(|r| device_from_raw(r).ok())
        .collect();

    let gpu_cands = candidates_for(&f.raw_updates[0], &devices).unwrap();
    assert_eq!(gpu_cands.len(), 1);
    let c = &gpu_cands[0];
    assert_eq!(c.device, devices[0].instance_id);
    assert_eq!(c.version.unwrap().to_string(), "32.0.15.6094");
    assert_eq!(c.date.unwrap().to_string(), "2024-11-28");
    assert_eq!(c.match_rank, Some(MatchRank::CompatibleId(1)));
    assert_eq!(c.size_bytes, 912_345_678);
    assert!(!c.reboot_likely);
    assert_eq!(c.id.as_str(), "wu:6a7b2c1d-0e9f-4a3b-8c5d-1e2f3a4b5c6d:1");
    // A compatible-id match loses to the bound hardware-id match: Windows
    // would not pick it, so Detent doesn't offer it.
    let v = policy::evaluate(
        &devices[0],
        c,
        &Blocklist::default(),
        PolicyOptions::default(),
    );
    assert!(v.is_err(), "{v:?}");

    let nic = candidates_for(&f.raw_updates[1], &devices).unwrap();
    assert_eq!(nic[0].match_rank, Some(MatchRank::HardwareId(1)));
    assert_eq!(nic[0].size_bytes, 0, "already downloaded");
    assert!(nic[0].reboot_likely);
    assert_eq!(
        policy::evaluate(
            &devices[3],
            &nic[0],
            &Blocklist::default(),
            PolicyOptions::default()
        ),
        Ok(OfferReason::MissingDriver)
    );

    assert_eq!(
        candidates_for(&f.raw_updates[2], &devices),
        Err(UnmatchedUpdate::NoDevice)
    );
    assert_eq!(f.raw_updates[2].title, "Synaptics - Mouse - SMBus touchpad");
}

#[test]
fn verify_rejects_tampered_candidates() {
    let f = synthetic();
    let devices: Vec<_> = f
        .raw_devices
        .iter()
        .filter_map(|r| device_from_raw(r).ok())
        .collect();
    let u = &f.raw_updates[0];
    let good = candidates_for(u, &devices).unwrap().remove(0);
    check_candidate_against(&good, u).unwrap();

    let mut c = good.clone();
    c.version = Some("99.0.0.0".parse().unwrap());
    assert!(check_candidate_against(&c, u).is_err());
    let mut c = good.clone();
    c.provider = Some("Evil Corp".into());
    assert!(check_candidate_against(&c, u).is_err());
    let mut c = good;
    c.date = detent_core::version::DriverDate::new(2030, 1, 1).ok();
    assert!(check_candidate_against(&c, u).is_err());
    let other = &f.raw_updates[1];
    let c = candidates_for(u, &devices).unwrap().remove(0);
    assert!(check_candidate_against(&c, other).is_err());
}

#[test]
fn extension_driver_class_marks_the_candidate_as_an_extension() {
    let f = synthetic();
    let devices: Vec<_> = f
        .raw_devices
        .iter()
        .filter_map(|r| device_from_raw(r).ok())
        .collect();
    let mut u = f.raw_updates[1].clone();
    assert!(!candidates_for(&u, &devices).unwrap()[0].is_extension());
    u.driver_class = Some("Extension".into());
    u.title = "SteelSeries ApS Extension Driver Update (1.0.19.0)".into();
    let c = candidates_for(&u, &devices).unwrap().remove(0);
    assert!(c.is_extension());
    assert_eq!(c.version.unwrap().to_string(), "1.0.19.0");
}
