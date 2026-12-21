// SPDX-License-Identifier: GPL-3.0-or-later

//! Checks against real SDIO packs and the indexes SDIO itself built for
//! them. Skipped (with a note) unless the test data is present: an SDIO
//! folder (`drivers\` + `indexes\SDIO\`) at `$DETENT_TEST_PACKS`, default
//! `~/.cache/detent-test-packs/SDIO`. See `docs/spikes/S3-sdio-packs.md` for
//! how to fetch the small pack these were written against
//! (`DP_CardReader_SDIO01_26122.7z`); never commit packs.
//!
//! 1. INF parity: every INF the index lists is extracted from its pack and
//!    indexed by our port of `Driverpack::indexinf`; the result must equal
//!    SDIO's records field for field (checksum, `[Version]` fields, catalog
//!    `OSAttr`s via our `findosattr`, manufacturers, sections, models,
//!    install sections, feature scores, hardware ids and their order).
//! 2. End to end: for each hardware id in the packs, `PackSource` scans a
//!    device with that id, extracts SDIO's pick and verifies it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
};

use detent_core::{CandidateSource, Device, DeviceInstanceId, HardwareId, Source, UntrustedText};
use detent_sdio::{
    PackSource,
    catalog::os_attr,
    collection::Collection,
    extract::extract_folder,
    index::{Entry, field},
    inf,
    matcher::Target,
};
use futures::{StreamExt, executor::block_on};

fn sdio_root() -> Option<PathBuf> {
    let root = std::env::var_os("DETENT_TEST_PACKS").map_or_else(
        || {
            Path::new(&std::env::var_os("HOME")?)
                .join(".cache/detent-test-packs/SDIO")
                .into()
        },
        |p| Some(PathBuf::from(p)),
    )?;
    if root.join("drivers").is_dir() {
        Some(root)
    } else {
        eprintln!("skipped: no SDIO test packs at {}", root.display());
        None
    }
}

/// A scratch folder, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("detent-sdio-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| char::from(c)).collect()
}

/// `dir` + an index path (`a\b\`), matching each component case-insensitively
/// like Windows would.
fn find(dir: &Path, rel: &str) -> Option<PathBuf> {
    let mut p = dir.to_owned();
    for c in rel.split('\\').filter(|c| !c.is_empty()) {
        let hit = fs::read_dir(&p)
            .ok()?
            .filter_map(Result::ok)
            .find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(c))?;
        p = hit.path();
    }
    Some(p)
}

/// One hardware-id record, as both sides describe it.
#[derive(Debug, PartialEq, Eq)]
struct Row {
    manufacturer: String,
    sections: Vec<String>,
    section: String,
    desc: String,
    install: String,
    install_picked: String,
    feature: u32,
    inf_pos: i32,
    hwid: String,
}

fn row_of(e: &Entry<'_>) -> Row {
    Row {
        manufacturer: latin1(e.manufacturer()),
        sections: (0..e.section_count())
            .map(|i| latin1(&e.section_at(i)))
            .collect(),
        section: latin1(&e.section()),
        desc: latin1(e.desc()),
        install: latin1(e.install()),
        install_picked: latin1(e.install_picked()),
        feature: e.raw_feature(),
        inf_pos: e.inf_pos(),
        hwid: latin1(e.hwid()),
    }
}

fn rows_of(parsed: &inf::InfIndex) -> Vec<Row> {
    let mut out = Vec::new();
    for m in &parsed.manufacturers {
        let sections: Vec<String> = (0..m.sections.len())
            .map(|i| latin1(&m.section_name(i)))
            .collect();
        for model in &m.models {
            for (pos, h) in model.hwids.iter().enumerate() {
                out.push(Row {
                    manufacturer: latin1(&m.name),
                    sections: sections.clone(),
                    section: latin1(&m.section_name(model.sect_pos)),
                    desc: latin1(&model.desc),
                    install: latin1(&model.install),
                    install_picked: latin1(&model.install_picked),
                    feature: model.feature,
                    inf_pos: i32::try_from(pos).unwrap(),
                    hwid: latin1(h),
                });
            }
        }
    }
    out
}

#[test]
fn inf_parser_matches_sdio_indexes() {
    let Some(root) = sdio_root() else { return };
    let scratch = Scratch::new("parity");
    let c = Collection::load(std::slice::from_ref(&root));
    assert!(!c.packs.is_empty(), "no usable packs: {:?}", c.problems);
    let (mut infs, mut rows) = (0, 0);
    for pack in &c.packs {
        // Index rows grouped by INF, in index order.
        let mut by_inf: BTreeMap<(String, String), Vec<Entry<'_>>> = BTreeMap::new();
        for i in 0..u32::try_from(pack.index.len()).unwrap() {
            let e = pack.index.entry(i).unwrap();
            by_inf
                .entry((latin1(e.inf_path()), latin1(e.inf_name())))
                .or_default()
                .push(e);
        }
        let mut extracted: BTreeMap<String, PathBuf> = BTreeMap::new();
        for ((path, name), entries) in &by_inf {
            let dir = extracted
                .entry(path.to_ascii_lowercase())
                .or_insert_with(|| {
                    let dest = scratch.0.join(format!("f{}", extracted_len(&scratch.0)));
                    extract_folder(&pack.path, path, &dest, &|_, _| {}, &AtomicBool::new(false))
                        .unwrap();
                    dest
                });
            let folder = find(dir, path).unwrap_or_else(|| panic!("{path} not extracted"));
            let inf_file = find(&folder, name).unwrap_or_else(|| panic!("{path}{name} missing"));
            let parsed = inf::parse(&fs::read(&inf_file).unwrap());
            let e0 = &entries[0];
            let what = format!("{}: {path}{name}", pack.name);
            assert_eq!(parsed.crc, e0.inf_crc(), "infcrc of {what}");
            assert_eq!(&parsed.version, e0.version(), "DriverVer of {what}");
            for (n, value) in parsed.fields.iter().enumerate() {
                let value = value.as_deref().unwrap_or_default();
                assert_eq!(latin1(value), latin1(e0.field(n)), "field {n} of {what}");
                // `Driverpack::genhashes` stores the OSAttr of each catalog
                // the INF names (empty if missing).
                let osattr = if (field::CATALOG_FILE..=field::CATALOG_FILE_NTAMD64).contains(&n)
                    && !value.is_empty()
                {
                    find(&folder, &latin1(value))
                        .and_then(|cat| os_attr(&fs::read(cat).unwrap()))
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                assert_eq!(latin1(&osattr), latin1(e0.cat(n)), "catalog {n} of {what}");
            }
            let ours = rows_of(&parsed);
            let theirs: Vec<Row> = entries.iter().map(row_of).collect();
            assert_eq!(ours.len(), theirs.len(), "rows of {what}");
            for (a, b) in ours.iter().zip(&theirs) {
                assert_eq!(a, b, "row of {what}");
            }
            infs += 1;
            rows += ours.len();
        }
    }
    eprintln!("INF parity: {infs} INFs, {rows} hardware-id rows");
    assert!(infs > 0);
}

fn extracted_len(dir: &Path) -> usize {
    fs::read_dir(dir).map_or(0, Iterator::count)
}

fn device(hwid: &str) -> Option<Device> {
    Some(Device {
        instance_id: DeviceInstanceId::new(format!("{hwid}\\0")).ok()?,
        hardware_ids: vec![HardwareId::new(hwid).ok()?],
        compatible_ids: Vec::new(),
        class_guid: None,
        class_name: None,
        name: UntrustedText::new("test device"),
        manufacturer: None,
        installed: None,
        problem_code: Some(28),
        extensions: Vec::new(),
    })
}

#[test]
fn scan_extract_verify_real_packs() {
    let Some(root) = sdio_root() else { return };
    let scratch = Scratch::new("e2e");
    let src =
        PackSource::new(vec![root], Target::windows_x64(22631)).with_staging(scratch.0.clone());
    let c = src.collection();
    let mut hwids: Vec<String> = c
        .packs
        .iter()
        .flat_map(|p| {
            (0..u32::try_from(p.index.len()).unwrap())
                .map(|i| latin1(p.index.entry(i).unwrap().hwid()))
        })
        .collect();
    hwids.sort();
    hwids.dedup();
    let devices: Vec<Device> = hwids.iter().filter_map(|h| device(h)).collect();
    let found: Vec<_> = block_on(src.scan(&devices).collect());
    let mut verified = 0;
    // Every id comes from these packs, so SDIO picks something for each.
    assert_eq!(found.len(), devices.len());
    let mut staged_folders = std::collections::BTreeSet::new();
    for cand in found {
        let cand = cand.unwrap();
        let CandidateSource::Pack { inf_path, .. } = &cand.source else {
            unreachable!()
        };
        // One extraction per driver folder is enough to cover them all.
        let folder = inf_path
            .rsplit_once('\\')
            .map_or("", |(d, _)| d)
            .to_ascii_lowercase();
        if !staged_folders.insert(folder) {
            continue;
        }
        let staged = block_on(src.download(&cand, Arc::new(|_, _| {}))).unwrap();
        match block_on(src.verify(&cand, &staged)) {
            Ok(()) => verified += 1,
            // SDIO also offers drivers whose catalog doesn't cover this
            // OS (for missing drivers); verification must refuse those.
            Err(e) => {
                eprintln!("refused {inf_path}: {}", e.message);
                assert_eq!(
                    cand.signer,
                    detent_core::SignerClass::Unknown,
                    "{inf_path}: {e:?}"
                );
            }
        }
    }
    eprintln!(
        "end to end: {} devices, {verified} driver folders verified",
        devices.len()
    );
    assert!(verified > 0);
}
