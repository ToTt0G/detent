// SPDX-License-Identifier: GPL-3.0-or-later

//! Parity cases for the matcher (`tests/fixtures/parity/cases.json`): each
//! case indexes small INFs (`tests/fixtures/parity/infs/`) with our port of
//! `Driverpack::indexinf`, the way SDIO builds a pack's index, runs
//! [`find_matches`] + [`pick`] for a recorded device and asserts the driver
//! SDIO's `MatcherImp`/`Manager::filter` would pick. Every case names the
//! C++ functions that decide it; the expectations were worked out from the
//! C++ by hand, not from this port's output.
//!
//! The INF parser itself is checked against SDIO-built indexes of real
//! packs in `tests/real_packs.rs`.

use std::{collections::BTreeMap, path::Path};

use serde::Deserialize;

use super::{DeviceIds, Target, find_matches, notebook_marker, pick};
use crate::{
    index::{Index, builder::Builder, field},
    inf,
};

#[derive(Deserialize)]
struct Fixture {
    devices: BTreeMap<String, Device>,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Device {
    hardware_ids: Vec<String>,
    compatible_ids: Vec<String>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    cites: String,
    device: String,
    working: bool,
    target: TargetSpec,
    packs: Vec<PackSpec>,
    expect: Option<Expect>,
}

#[derive(Deserialize)]
struct TargetSpec {
    build: i32,
    laptop: bool,
    manufacturer: Option<String>,
}

#[derive(Deserialize)]
struct PackSpec {
    name: String,
    infs: Vec<InfSpec>,
}

#[derive(Deserialize)]
struct InfSpec {
    path: String,
    inf: String,
    os_attr: String,
}

#[derive(Deserialize, Debug, PartialEq, Eq)]
struct Expect {
    pack: String,
    inf: String,
    hwid: String,
    section: String,
}

fn fixtures() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/parity")
}

/// A pack index holding `infs`, as `Driverpack::genindex` would build it.
fn index(infs: &[InfSpec]) -> Index {
    let mut b = Builder::new();
    for spec in infs {
        let raw = std::fs::read(fixtures().join("infs").join(&spec.inf)).unwrap();
        let parsed = inf::parse(&raw);
        // `genhashes`: each catalog the INF names gets that catalog's OSAttr.
        let mut cats: [Option<Vec<u8>>; field::COUNT] = Default::default();
        if !spec.os_attr.is_empty() {
            for n in field::CATALOG_FILE..=field::CATALOG_FILE_NTAMD64 {
                if parsed.fields[n].is_some() {
                    cats[n] = Some(spec.os_attr.as_bytes().to_vec());
                }
            }
        }
        b.add_inf(spec.path.as_bytes(), spec.inf.as_bytes(), &parsed, &cats);
    }
    Index::from_payload(&b.payload()).unwrap()
}

fn text(b: &[u8]) -> String {
    b.iter().map(|&c| char::from(c)).collect()
}

#[test]
fn sdio_parity_cases() {
    let raw = std::fs::read(fixtures().join("cases.json")).unwrap();
    let fixture: Fixture = serde_json::from_slice(&raw).unwrap();
    assert!(fixture.cases.len() >= 10);
    for case in &fixture.cases {
        let dev = &fixture.devices[&case.device];
        let hw: Vec<&[u8]> = dev.hardware_ids.iter().map(String::as_bytes).collect();
        let compat: Vec<&[u8]> = dev.compatible_ids.iter().map(String::as_bytes).collect();
        let ids = DeviceIds {
            hardware: &hw,
            compatible: &compat,
        };
        let mut target = Target::windows_x64(case.target.build);
        target.laptop = case.target.laptop;
        target.marker = notebook_marker(case.target.manufacturer.as_deref());
        let indexes: Vec<Index> = case.packs.iter().map(|p| index(&p.infs)).collect();
        let packs: Vec<(&str, &Index)> = case
            .packs
            .iter()
            .zip(&indexes)
            .map(|(p, i)| (p.name.as_str(), i))
            .collect();
        let matches = find_matches(&packs, &ids, &target);
        let got = pick(&matches, case.working).map(|m| Expect {
            pack: m.pack_name.to_owned(),
            inf: format!("{}{}", text(m.entry.inf_path()), text(m.entry.inf_name())),
            hwid: text(m.entry.hwid()),
            section: text(&m.entry.section()),
        });
        assert_eq!(
            got, case.expect,
            "case {} ({})\nmatches: {:#?}",
            case.name, case.cites, matches
        );
    }
}
