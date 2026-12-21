//! Driver coverage: which upstreams of a depot offer a driver for the
//! common devices in `tests/coverage/devices.toml` (see `docs/COVERAGE.md`).
//!
//! The normal tests check the device list and how ids are expanded. The two
//! ignored tests are tools, run by hand:
//!
//! ```sh
//! # An inventory of every listed device (driverless, Windows 11 24H2 x64),
//! # to POST to a depot so its on-demand upstreams (catalog, NVIDIA) look
//! # them up:
//! DETENT_COVERAGE_INVENTORY=inventory.json \
//!   cargo test -p detent-depot --test coverage -- --ignored inventory
//!
//! # The report, from a depot data folder's index files (opened read-only,
//! # so a running depot's folder is safe to read):
//! DETENT_COVERAGE_DATA=<data dir> DETENT_COVERAGE_OUT=report.md \
//!   DETENT_COVERAGE_DETAIL=detail.tsv \
//!   cargo test -p detent-depot --test coverage -- --ignored report
//! ```
//!
//! **What counts.** A device is *covered* when the depot's plan for a PC
//! holding it, driverless, picks an offer that matched one of its own ids:
//! not only a class (`PCI\CC_0C0330`) or bare vendor (`PCI\VEN_8086`)
//! compatible id. The per-upstream columns count the devices for which that
//! upstream has such an offer for Windows 11 x64, whatever the plan chose.

#![cfg(feature = "server")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    path::{Path, PathBuf},
};

use detent_core::{
    device::{Device, UntrustedText},
    ids::{ClassGuid, DeviceInstanceId, HardwareId},
    version::DriverDate,
};
use detent_depot::{
    plan::{matched_id, os_fits, plan},
    source::{IndexedOffer, upstream_name},
    store::IndexReader,
};
use detent_depot_proto::{Inventory, MatchTarget, SystemInfo};
use serde::Deserialize;

const CATEGORIES: &[&str] = &[
    "chipset-amd",
    "chipset-intel",
    "lan",
    "wifi",
    "bluetooth",
    "audio-codec",
    "audio-controller",
    "audio-usb",
    "gpu-nvidia",
    "gpu-amd",
    "gpu-intel",
    "storage",
    "input",
    "card-reader",
    "camera",
    "fingerprint",
];

/// The newest offer older than this is listed as old (dates before 1990
/// are placeholders, such as Intel's chipset INFs' 1968, and are not).
const OLD_BEFORE: &str = "2022-01-01";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Matrix {
    device: Vec<Spec>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    category: String,
    name: String,
    vendor: String,
    id: String,
    #[serde(default)]
    class: Option<String>,
    #[serde(default)]
    also: Vec<String>,
    #[serde(default)]
    inbox: bool,
}

fn matrix_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/coverage/devices.toml")
}

fn load() -> Vec<Spec> {
    let text = std::fs::read_to_string(matrix_path()).unwrap();
    toml::from_str::<Matrix>(&text).unwrap().device
}

/// `KEY_value` parts of an id after its bus (`VEN_8086&DEV_2723&...`).
fn parts(rest: &str) -> BTreeMap<String, String> {
    rest.split('&')
        .filter_map(|p| p.split_once('_'))
        .map(|(k, v)| (k.to_ascii_uppercase(), v.to_ascii_uppercase()))
        .collect()
}

/// The hardware and compatible ids Windows derives for a device whose most
/// specific id is `id` (see the header of `devices.toml`).
fn expand(id: &str, class: Option<&str>, also: &[String]) -> (Vec<String>, Vec<String>) {
    let id = id.to_ascii_uppercase();
    let class = class.map(str::to_ascii_uppercase);
    let (bus, rest) = id.split_once('\\').unwrap_or((&id, ""));
    let p = parts(rest);
    let get = |k: &str| p.get(k).cloned();
    let mut hw = Vec::new();
    let mut compat = Vec::new();
    match bus {
        "PCI" => {
            let (ven, dev) = (get("VEN").unwrap(), get("DEV").unwrap());
            let vd = format!("PCI\\VEN_{ven}&DEV_{dev}");
            if let Some(s) = get("SUBSYS") {
                if let Some(r) = get("REV") {
                    hw.push(format!("{vd}&SUBSYS_{s}&REV_{r}"));
                }
                hw.push(format!("{vd}&SUBSYS_{s}"));
            }
            if let Some(c) = &class {
                hw.push(format!("{vd}&CC_{c}"));
                hw.push(format!("{vd}&CC_{}", &c[..4]));
            }
            if let Some(r) = get("REV") {
                compat.push(format!("{vd}&REV_{r}"));
            }
            compat.push(vd);
            if let Some(c) = &class {
                compat.push(format!("PCI\\VEN_{ven}&CC_{c}"));
                compat.push(format!("PCI\\VEN_{ven}&CC_{}", &c[..4]));
            }
            compat.push(format!("PCI\\VEN_{ven}"));
            if let Some(c) = &class {
                compat.push(format!("PCI\\CC_{c}"));
                compat.push(format!("PCI\\CC_{}", &c[..4]));
            }
        }
        "USB" => {
            let vp = format!(
                "USB\\VID_{}&PID_{}",
                get("VID").unwrap(),
                get("PID").unwrap()
            );
            let mi = get("MI").map(|m| format!("&MI_{m}")).unwrap_or_default();
            if let Some(r) = get("REV") {
                hw.push(format!("{vp}&REV_{r}{mi}"));
            }
            hw.push(format!("{vp}{mi}"));
            if let Some(c) = &class {
                let (cc, ss, pp) = (&c[..2], &c[2..4], &c[4..6]);
                compat.push(format!("USB\\CLASS_{cc}&SUBCLASS_{ss}&PROT_{pp}"));
                compat.push(format!("USB\\CLASS_{cc}&SUBCLASS_{ss}"));
                compat.push(format!("USB\\CLASS_{cc}"));
            }
        }
        "HDAUDIO" | "INTELAUDIO" if get("FUNC").is_some() => {
            let fvd = format!(
                "{bus}\\FUNC_{}&VEN_{}&DEV_{}",
                get("FUNC").unwrap(),
                get("VEN").unwrap(),
                get("DEV").unwrap()
            );
            if let Some(s) = get("SUBSYS") {
                if let Some(r) = get("REV") {
                    hw.push(format!("{fvd}&SUBSYS_{s}&REV_{r}"));
                }
                hw.push(format!("{fvd}&SUBSYS_{s}"));
            }
            if let Some(r) = get("REV") {
                compat.push(format!("{fvd}&REV_{r}"));
            }
            compat.push(fvd);
        }
        "ACPI" if get("VEN").is_some() => {
            let (v, d) = (get("VEN").unwrap(), get("DEV").unwrap());
            hw.push(format!("ACPI\\VEN_{v}&DEV_{d}"));
            hw.push(format!("ACPI\\{v}{d}"));
            hw.push(format!("*{v}{d}"));
        }
        _ => hw.push(id.clone()),
    }
    hw.extend(also.iter().map(|a| a.to_ascii_uppercase()));
    (hw, compat)
}

/// A match on a class or bare-vendor compatible id: not a driver for this
/// device in particular.
fn generic(id: &str) -> bool {
    let (bus, rest) = id.split_once('\\').unwrap_or(("", id));
    let p = parts(rest);
    match bus {
        "PCI" => !p.contains_key("DEV"),
        "USB" => !p.contains_key("VID"),
        _ => false,
    }
}

/// The Display class: a GPU without its vendor's driver runs on Windows'
/// Microsoft Basic Display Adapter, and NVIDIA's lookup reads only
/// Display-class devices.
const DISPLAY_CLASS: &str = "{4d36e968-e325-11ce-bfc1-08002be10318}";

fn device(n: usize, spec: &Spec) -> Device {
    let (hw, compat) = expand(&spec.id, spec.class.as_deref(), &spec.also);
    let ids = |v: Vec<String>| v.into_iter().map(|h| HardwareId::new(h).unwrap()).collect();
    let gpu = spec.category.starts_with("gpu-");
    Device {
        instance_id: DeviceInstanceId::new(format!("COVERAGE\\{n:04}")).unwrap(),
        hardware_ids: ids(hw),
        compatible_ids: ids(compat),
        class_guid: gpu.then(|| ClassGuid::new(DISPLAY_CLASS).unwrap()),
        class_name: gpu.then(|| "Display".to_owned()),
        name: UntrustedText::new(&spec.name),
        manufacturer: Some(UntrustedText::new(&spec.vendor)),
        installed: None,
        problem_code: None,
        extensions: vec![],
    }
}

/// Windows 11 24H2, x64, a desktop.
fn inventory(specs: &[Spec]) -> Inventory {
    Inventory {
        devices: specs
            .iter()
            .enumerate()
            .map(|(n, s)| device(n, s))
            .collect(),
        target: MatchTarget {
            major: 10,
            minor: 0,
            build: 26100,
            arch: "amd64".into(),
            laptop: false,
            marker: String::new(),
        },
        system: SystemInfo::default(),
        include_firmware: false,
    }
}

#[test]
fn matrix_is_valid() {
    let specs = load();
    assert!(specs.len() >= 150, "{} devices", specs.len());
    let mut seen = BTreeSet::new();
    for s in &specs {
        assert!(
            CATEGORIES.contains(&s.category.as_str()),
            "{}: unknown category {}",
            s.id,
            s.category
        );
        assert!(!s.name.is_empty() && !s.vendor.is_empty(), "{}", s.id);
        assert!(seen.insert(s.id.to_ascii_uppercase()), "{} twice", s.id);
        if let Some(c) = &s.class {
            assert!(
                c.len() == 6 && c.bytes().all(|b| b.is_ascii_hexdigit()),
                "{}: class {c}",
                s.id
            );
        }
        let (hw, compat) = expand(&s.id, s.class.as_deref(), &s.also);
        assert!(!hw.is_empty() || !compat.is_empty(), "{}", s.id);
        for h in hw.iter().chain(&compat) {
            HardwareId::new(h.as_str()).unwrap();
        }
    }
    // Every category is represented.
    for c in CATEGORIES {
        assert!(specs.iter().any(|s| s.category == *c), "no {c} device");
    }
}

#[test]
fn ids_expand_as_windows_lists_them() {
    let (hw, compat) = expand(
        "PCI\\VEN_8086&DEV_2723&SUBSYS_00848086&REV_1A",
        Some("028000"),
        &[],
    );
    assert_eq!(
        hw,
        [
            "PCI\\VEN_8086&DEV_2723&SUBSYS_00848086&REV_1A",
            "PCI\\VEN_8086&DEV_2723&SUBSYS_00848086",
            "PCI\\VEN_8086&DEV_2723&CC_028000",
            "PCI\\VEN_8086&DEV_2723&CC_0280",
        ]
    );
    assert_eq!(
        compat,
        [
            "PCI\\VEN_8086&DEV_2723&REV_1A",
            "PCI\\VEN_8086&DEV_2723",
            "PCI\\VEN_8086&CC_028000",
            "PCI\\VEN_8086&CC_0280",
            "PCI\\VEN_8086",
            "PCI\\CC_028000",
            "PCI\\CC_0280",
        ]
    );
    let (hw, compat) = expand("USB\\VID_0E8D&PID_0616&REV_0100&MI_00", None, &[]);
    assert_eq!(
        hw,
        [
            "USB\\VID_0E8D&PID_0616&REV_0100&MI_00",
            "USB\\VID_0E8D&PID_0616&MI_00"
        ]
    );
    assert!(compat.is_empty());
    let (hw, compat) = expand(
        "HDAUDIO\\FUNC_01&VEN_10EC&DEV_0897&SUBSYS_10431603&REV_1004",
        None,
        &[],
    );
    assert_eq!(
        hw,
        [
            "HDAUDIO\\FUNC_01&VEN_10EC&DEV_0897&SUBSYS_10431603&REV_1004",
            "HDAUDIO\\FUNC_01&VEN_10EC&DEV_0897&SUBSYS_10431603",
        ]
    );
    assert_eq!(
        compat,
        [
            "HDAUDIO\\FUNC_01&VEN_10EC&DEV_0897&REV_1004",
            "HDAUDIO\\FUNC_01&VEN_10EC&DEV_0897",
        ]
    );
    let (hw, _) = expand("ACPI\\VEN_AMDI&DEV_0030", None, &[]);
    assert_eq!(
        hw,
        ["ACPI\\VEN_AMDI&DEV_0030", "ACPI\\AMDI0030", "*AMDI0030"]
    );
    let (hw, _) = expand("HID\\VEN_SYNA&DEV_3281&COL02", None, &[]);
    assert_eq!(hw, ["HID\\VEN_SYNA&DEV_3281&COL02"]);
    assert!(generic("PCI\\VEN_8086") && generic("PCI\\CC_0280") && generic("USB\\CLASS_E0"));
    assert!(!generic("PCI\\VEN_8086&DEV_2723") && !generic("ACPI\\AMDI0030"));
}

#[test]
#[ignore = "a tool: writes an inventory to $DETENT_COVERAGE_INVENTORY"]
fn inventory_json() {
    let out = std::env::var_os("DETENT_COVERAGE_INVENTORY").expect("DETENT_COVERAGE_INVENTORY");
    let inv = inventory(&load());
    std::fs::write(&out, serde_json::to_vec_pretty(&inv).unwrap()).unwrap();
    println!(
        "{} devices -> {}",
        inv.devices.len(),
        Path::new(&out).display()
    );
}

/// One upstream's newest offer for one device.
struct Best<'a> {
    offer: &'a IndexedOffer,
}

impl Best<'_> {
    fn key(
        &self,
    ) -> (
        Option<DriverDate>,
        Option<detent_core::version::DriverVersion>,
    ) {
        (self.offer.date, self.offer.version)
    }
    fn show(&self) -> String {
        let v = self
            .offer
            .version
            .map_or_else(|| "?".to_owned(), |v| v.to_string());
        let d = self
            .offer
            .date
            .map_or_else(|| "?".to_owned(), |d| d.to_string());
        format!("{v} ({d})")
    }
}

struct Row<'a> {
    spec: &'a Spec,
    /// Per upstream: the newest offer matching one of the device's own ids.
    best: BTreeMap<&'static str, Best<'a>>,
    /// The plan's pick: (upstream, offer, fetchable).
    planned: Option<(&'static str, &'a IndexedOffer, bool)>,
    /// Offers matched only through class or vendor ids.
    generic_only: bool,
}

impl Row<'_> {
    fn covered(&self) -> bool {
        self.planned.is_some()
    }
    fn newest(&self) -> Option<&Best<'_>> {
        self.best.values().max_by_key(|b| b.key())
    }
    fn old(&self) -> Option<String> {
        let b = self.newest()?;
        let d = b.offer.date?;
        let s = d.to_string();
        (s.as_str() < OLD_BEFORE && s.as_str() >= "1990").then_some(s)
    }
}

#[test]
#[ignore = "a tool: reports coverage of the depot index in $DETENT_COVERAGE_DATA"]
fn report() {
    let data =
        PathBuf::from(std::env::var_os("DETENT_COVERAGE_DATA").expect("DETENT_COVERAGE_DATA"));
    let label =
        std::env::var("DETENT_COVERAGE_LABEL").unwrap_or_else(|_| data.display().to_string());
    let specs = load();
    let inv = inventory(&specs);
    let reader = IndexReader::open(&data).unwrap();
    let wanted: BTreeSet<String> = inv
        .devices
        .iter()
        .flat_map(|d| d.hardware_ids.iter().chain(&d.compatible_ids))
        .map(|h| h.as_str().to_owned())
        .collect();
    let offers = reader.offers_for_hwids(&wanted).unwrap();
    let planned = plan(&inv, &offers, |_| true, |o| o.payload.storable);

    let mut rows: Vec<Row<'_>> = Vec::new();
    for (spec, dev) in specs.iter().zip(&inv.devices) {
        let mut best: BTreeMap<&'static str, Best<'_>> = BTreeMap::new();
        let mut any_generic = false;
        for o in &offers {
            if o.firmware || !os_fits(o, &inv.target) {
                continue;
            }
            let Some(m) = matched_id(dev, o) else {
                continue;
            };
            // The most specific id the offer lists may be generic while a
            // less specific one is not: any specific id counts.
            let specific = dev
                .hardware_ids
                .iter()
                .chain(&dev.compatible_ids)
                .any(|h| !generic(h.as_str()) && o.hardware_ids.contains(h));
            if !specific {
                any_generic |= generic(m.as_str());
                continue;
            }
            let b = Best { offer: o };
            let e = best.entry(upstream_name(o.upstream));
            match e {
                std::collections::btree_map::Entry::Vacant(v) => {
                    v.insert(b);
                }
                std::collections::btree_map::Entry::Occupied(mut x) => {
                    if b.key() > x.get().key() {
                        x.insert(b);
                    }
                }
            }
        }
        let pick = planned
            .iter()
            .filter(|p| p.device == dev.instance_id && !generic(p.hardware_id.as_str()))
            // The function driver, not an extension, when there are both.
            .min_by_key(|p| {
                p.offer
                    .class_guid
                    .as_ref()
                    .is_some_and(|g| g.as_str() == detent_core::device::EXTENSION_CLASS_GUID)
            })
            .and_then(|p| {
                offers
                    .iter()
                    .find(|o| o.offer_id == p.offer.offer_id)
                    .map(|o| (upstream_name(o.upstream), o, p.fetchable))
            });
        rows.push(Row {
            spec,
            generic_only: best.is_empty() && any_generic,
            best,
            planned: pick,
        });
    }

    let upstreams: Vec<&'static str> = reader
        .upstreams()
        .iter()
        .map(|u| upstream_name(*u))
        .collect();
    let md = markdown(&label, &rows, &upstreams);
    match std::env::var_os("DETENT_COVERAGE_OUT") {
        Some(p) => std::fs::write(p, &md).unwrap(),
        None => println!("{md}"),
    }
    if let Some(p) = std::env::var_os("DETENT_COVERAGE_DETAIL") {
        std::fs::write(p, detail(&rows, &upstreams)).unwrap();
    }
}

fn markdown(label: &str, rows: &[Row<'_>], upstreams: &[&str]) -> String {
    let mut s = String::new();
    let total = rows.len();
    let covered = rows.iter().filter(|r| r.covered()).count();
    let non_inbox: Vec<&Row<'_>> = rows.iter().filter(|r| !r.spec.inbox).collect();
    let covered_ni = non_inbox.iter().filter(|r| r.covered()).count();
    writeln!(s, "### {label}\n").unwrap();
    writeln!(
        s,
        "{covered} of {total} devices covered; {covered_ni} of {} that need a vendor driver.\n",
        non_inbox.len()
    )
    .unwrap();
    write!(s, "| Category | Covered | Inbox gaps |").unwrap();
    for u in upstreams {
        write!(s, " {u} |").unwrap();
    }
    write!(s, "\n|---|---|---|").unwrap();
    for _ in upstreams {
        s.push_str("---|");
    }
    s.push('\n');
    for c in CATEGORIES {
        let rs: Vec<&Row<'_>> = rows.iter().filter(|r| r.spec.category == *c).collect();
        let cov = rs.iter().filter(|r| r.covered()).count();
        let inbox_gaps = rs.iter().filter(|r| !r.covered() && r.spec.inbox).count();
        write!(s, "| {c} | {cov}/{} | {inbox_gaps} |", rs.len()).unwrap();
        for u in upstreams {
            let n = rs.iter().filter(|r| r.best.contains_key(u)).count();
            if n == 0 {
                s.push_str(" · |");
            } else {
                write!(s, " {n} |").unwrap();
            }
        }
        s.push('\n');
    }
    writeln!(
        s,
        "\n**Gaps** (no offer for the device's own ids; inbox devices left out):\n"
    )
    .unwrap();
    s.push_str("| Category | Device | Id | Note |\n|---|---|---|---|\n");
    for r in rows.iter().filter(|r| !r.covered() && !r.spec.inbox) {
        let note = if r.generic_only {
            "class or vendor id only"
        } else if !r.best.is_empty() {
            "offers exist, none planned"
        } else {
            "no offer"
        };
        writeln!(
            s,
            "| {} | {} | `{}` | {note} |",
            r.spec.category, r.spec.name, r.spec.id
        )
        .unwrap();
    }
    let old: Vec<(&Row<'_>, String)> = rows
        .iter()
        .filter(|r| !r.spec.inbox)
        .filter_map(|r| r.old().map(|d| (r, d)))
        .collect();
    if !old.is_empty() {
        writeln!(s, "\n**Old** (newest offer from before {OLD_BEFORE}):\n").unwrap();
        s.push_str("| Category | Device | Newest |\n|---|---|---|\n");
        for (r, _) in old {
            let b = r.newest().unwrap();
            writeln!(
                s,
                "| {} | {} | {} {} |",
                r.spec.category,
                r.spec.name,
                upstream_name(b.offer.upstream),
                b.show()
            )
            .unwrap();
        }
    }
    let unavailable: Vec<&Row<'_>> = rows
        .iter()
        .filter(|r| matches!(r.planned, Some((_, _, false))))
        .collect();
    if !unavailable.is_empty() {
        writeln!(
            s,
            "\n**Listed but not deliverable** (the depot cannot store the payload; the PC gets it from the vendor): {}.",
            unavailable
                .iter()
                .map(|r| r.spec.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )
        .unwrap();
    }
    s
}

fn detail(rows: &[Row<'_>], upstreams: &[&str]) -> String {
    let mut s = String::from("category\tdevice\tid\tinbox\tplanned");
    for u in upstreams {
        write!(s, "\t{u}").unwrap();
    }
    s.push('\n');
    for r in rows {
        let planned = r.planned.map_or_else(
            || "-".to_owned(),
            |(u, o, f)| {
                format!(
                    "{u} {}{}",
                    Best { offer: o }.show(),
                    if f { "" } else { " [unavailable]" }
                )
            },
        );
        write!(
            s,
            "{}\t{}\t{}\t{}\t{planned}",
            r.spec.category, r.spec.name, r.spec.id, r.spec.inbox
        )
        .unwrap();
        for u in upstreams {
            let v = r.best.get(u).map_or_else(|| "-".to_owned(), Best::show);
            write!(s, "\t{v}").unwrap();
        }
        s.push('\n');
    }
    s
}
