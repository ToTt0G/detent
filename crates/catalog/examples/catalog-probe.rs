// SPDX-License-Identifier: GPL-3.0-or-later

//! Asks the Microsoft Update Catalog and NVIDIA's lookup for drivers, from
//! any OS, and prints the candidates as JSON (plus what core policy would do
//! with them). Read-only: nothing is downloaded.
//!
//! ```text
//! cargo run -p detent-catalog --example catalog-probe -- [options] <HWID>...
//!
//!   <HWID>               a device's most specific hardware id, e.g.
//!                        'PCI\VEN_10DE&DEV_1C03&SUBSYS_85AE1043&REV_A1'
//!   --inventory FILE     take the devices (and their installed drivers)
//!                        from a Detent inventory JSON; each HWID then
//!                        selects the devices whose first id starts with it
//!   --build N            Windows build (default 26100)
//!   --studio             NVIDIA Studio instead of Game Ready
//!   --source S           catalog | nvidia | both (default both)
//!   --no-cache           don't read or write the cache
//! ```
//!
//! Without `--inventory`, a PCI id is expanded the way Windows lists a PCI
//! device's ids (with and without SUBSYS/REV); other ids are used as given.

#![allow(clippy::print_stdout, clippy::unwrap_used, reason = "example")]

use detent_catalog::{CatalogConfig, CatalogSource, NvidiaConfig, NvidiaSource, dedupe};
use detent_core::{
    Device, DeviceInstanceId, HardwareId, Source, UntrustedText,
    ids::ClassGuid,
    policy::{Blocklist, PolicyOptions, evaluate_all},
};
use detent_sdio::matcher::Target;
use futures::{StreamExt, executor::block_on};
use serde_json::{Value, json};

fn usage() -> ! {
    eprintln!(
        "usage: catalog-probe [--inventory FILE] [--build N] [--studio] [--source catalog|nvidia|both] [--no-cache] <HWID>..."
    );
    std::process::exit(2)
}

/// A PCI id's hardware and compatible ids, as Windows lists them.
fn expand(id: &str) -> (Vec<String>, Vec<String>) {
    let up = id.to_ascii_uppercase();
    let Some(rest) = up.strip_prefix("PCI\\") else {
        return (vec![up], vec![]);
    };
    let parts: Vec<&str> = rest.split('&').collect();
    let get = |p: &str| parts.iter().find(|x| x.starts_with(p)).copied();
    let (Some(ven), Some(dev)) = (get("VEN_"), get("DEV_")) else {
        return (vec![up], vec![]);
    };
    let vd = format!("PCI\\{ven}&{dev}");
    let mut hw = Vec::new();
    let mut compat = Vec::new();
    match (get("SUBSYS_"), get("REV_")) {
        (Some(s), Some(r)) => {
            hw.push(format!("{vd}&{s}&{r}"));
            hw.push(format!("{vd}&{s}"));
            compat.push(format!("{vd}&{r}"));
        }
        (Some(s), None) => hw.push(format!("{vd}&{s}")),
        (None, Some(r)) => compat.push(format!("{vd}&{r}")),
        (None, None) => {}
    }
    if hw.is_empty() {
        hw.push(vd);
    } else {
        compat.push(vd);
    }
    (hw, compat)
}

fn synthetic(id: &str) -> Device {
    let (hw, compat) = expand(id);
    let nvidia = hw[0].starts_with("PCI\\VEN_10DE&");
    Device {
        instance_id: DeviceInstanceId::new(format!("{}\\PROBE", hw[0])).unwrap(),
        hardware_ids: hw.iter().map(|h| HardwareId::new(h).unwrap()).collect(),
        compatible_ids: compat.iter().map(|h| HardwareId::new(h).unwrap()).collect(),
        // NVIDIA ids are probed as display adapters.
        class_guid: nvidia.then(|| ClassGuid::new("4d36e968-e325-11ce-bfc1-08002be10318").unwrap()),
        class_name: nvidia.then(|| "Display".to_owned()),
        name: UntrustedText::new(id),
        manufacturer: None,
        installed: None,
        problem_code: Some(28),
        extensions: Vec::new(),
    }
}

fn load_inventory(path: &str) -> Vec<Device> {
    let text = std::fs::read_to_string(path).unwrap();
    let v: Value = serde_json::from_str(text.trim_start_matches('\u{feff}')).unwrap();
    let items = v
        .pointer("/inventory/items")
        .or_else(|| v.get("devices"))
        .unwrap_or(&v)
        .clone();
    serde_json::from_value(items).unwrap()
}

fn main() {
    let mut args = std::env::args().skip(1);
    let (mut inventory, mut build, mut studio, mut which, mut cache) =
        (None, 26100, false, "both".to_owned(), true);
    let mut ids = Vec::new();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--inventory" => inventory = Some(args.next().unwrap_or_else(|| usage())),
            "--build" => {
                build = args
                    .next()
                    .and_then(|b| b.parse().ok())
                    .unwrap_or_else(|| usage());
            }
            "--studio" => studio = true,
            "--source" => which = args.next().unwrap_or_else(|| usage()),
            "--no-cache" => cache = false,
            s if s.starts_with("--") => usage(),
            _ => ids.push(a),
        }
    }
    if ids.is_empty() {
        usage();
    }
    let devices: Vec<Device> = match &inventory {
        Some(path) => {
            let all = load_inventory(path);
            let mut picked: Vec<Device> = Vec::new();
            for id in &ids {
                let id = id.to_ascii_uppercase();
                for d in all.iter().filter(|d| {
                    d.hardware_ids
                        .first()
                        .is_some_and(|h| h.as_str().starts_with(&id))
                }) {
                    if !picked.iter().any(|p| p.instance_id == d.instance_id) {
                        picked.push(d.clone());
                    }
                }
            }
            picked
        }
        None => ids.iter().map(|i| synthetic(i)).collect(),
    };
    let target = Target::windows_x64(build);
    let mut sources: Vec<Box<dyn Source>> = Vec::new();
    if which == "catalog" || which == "both" {
        let mut cfg = CatalogConfig::new(target.clone());
        if !cache {
            cfg.cache = None;
        }
        sources.push(Box::new(CatalogSource::new(cfg)));
    }
    if which == "nvidia" || which == "both" {
        let mut cfg = NvidiaConfig::new(target);
        cfg.studio = studio;
        if !cache {
            cfg.cache = None;
        }
        sources.push(Box::new(NvidiaSource::new(cfg)));
    }
    let started = std::time::Instant::now();
    let mut candidates = Vec::new();
    let mut failures = Vec::new();
    for s in &sources {
        for r in block_on(s.scan(&devices).collect::<Vec<_>>()) {
            match r {
                Ok(c) => candidates.push(c),
                Err(f) => failures.push(json!({ "source": s.kind(), "failure": f })),
            }
        }
    }
    let (candidates, duplicates) = dedupe::prefer_trusted(candidates);
    let eval = evaluate_all(
        &devices,
        candidates.clone(),
        &Blocklist::default(),
        PolicyOptions::default(),
    );
    let out = json!({
        "elapsed_ms": started.elapsed().as_millis(),
        "devices": devices.iter().map(|d| json!({
            "instance_id": d.instance_id,
            "name": d.name,
            "installed_version": d.installed.as_ref().and_then(|i| i.version),
        })).collect::<Vec<_>>(),
        "candidates": candidates,
        "dropped_as_duplicates": duplicates,
        "failures": failures,
        "policy": {
            "offered": eval.offered.iter().map(|o| json!({"id": o.candidate.id, "reason": o.reason})).collect::<Vec<_>>(),
            "rejected": eval.rejected,
        },
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
