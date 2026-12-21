//! Asks the real upstreams (AMD, Intel, Dell, HP, Lenovo, ASUS, SDIO) about
//! a sample PC, the way Detent does without a driver server, and prints
//! what each one offered and when.
//!
//! ```text
//! cargo run -p detent-sources --example upstreams_live -- <cache-dir> [board-maker board-product]
//! ```
//!
//! Uses the network. Run it twice to see the caches at work. Delete
//! `<cache-dir>` afterwards (SDIO's indexes are about 28 MB).

#![allow(clippy::print_stdout, clippy::unwrap_used, reason = "a tool")]

use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use detent_core::{
    device::{Device, InstalledDriver, MatchRank, SignerClass, UntrustedText},
    fake::FakeScenario,
    ids::{ClassGuid, DeviceInstanceId, HardwareId},
    version::DriverDate,
};
use detent_depot::source::upstream_name;
use detent_sdio::matcher::Target;
use detent_sources::{
    UpstreamSwitches,
    upstreams::{LocalUpstreams, upstream_label},
};
use detent_wu::system::SystemFacts;
use futures::{StreamExt, executor::block_on};

/// A device with `ids` (most specific first) and an old driver.
fn device(
    instance: &str,
    name: &str,
    class: &str,
    ids: &[&str],
    provider: &str,
    version: &str,
    date: (u16, u8, u8),
) -> Device {
    let mut d = FakeScenario::prototype().devices[0].clone();
    d.instance_id = DeviceInstanceId::new(instance).unwrap();
    d.name = UntrustedText::new(name);
    d.class_guid = ClassGuid::new(class).ok();
    d.hardware_ids = ids.iter().map(|i| HardwareId::new(*i).unwrap()).collect();
    d.compatible_ids.clear();
    d.problem_code = None;
    d.extensions.clear();
    d.installed = Some(InstalledDriver {
        inf_name: "oem1.inf".into(),
        provider: provider.into(),
        version: version.parse().ok(),
        date: DriverDate::new(date.0, date.1, date.2).ok(),
        signer: SignerClass::Whql,
        // Installed on the least specific id, as an inbox or generic
        // driver often is, so any offer for the device may replace it.
        match_rank: Some(MatchRank::HardwareId(
            u8::try_from(ids.len().saturating_sub(1)).unwrap(),
        )),
    });
    d
}

fn sample() -> Vec<Device> {
    const DISPLAY: &str = "{4d36e968-e325-11ce-bfc1-08002be10318}";
    const NET: &str = "{4d36e972-e325-11ce-bfc1-08002be10318}";
    const MEDIA: &str = "{4d36e96c-e325-11ce-bfc1-08002be10318}";
    const HID: &str = "{745a17a0-74d3-11d0-b6fe-00a0c90f57da}";
    const BT: &str = "{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}";
    vec![
        device(
            r"PCI\VEN_10DE&DEV_1C03&SUBSYS_85AE1043&REV_A1\4&1&0&0008",
            "NVIDIA GeForce GTX 1060 6GB",
            DISPLAY,
            &[
                r"PCI\VEN_10DE&DEV_1C03&SUBSYS_85AE1043&REV_A1",
                r"PCI\VEN_10DE&DEV_1C03&SUBSYS_85AE1043",
                r"PCI\VEN_10DE&DEV_1C03&CC_030000",
                r"PCI\VEN_10DE&DEV_1C03",
            ],
            "NVIDIA",
            "31.0.15.3623",
            (2023, 6, 2),
        ),
        device(
            r"PCI\VEN_8086&DEV_2723&SUBSYS_00848086&REV_1A\4&2&0&00E0",
            "Intel(R) Wi-Fi 6 AX200 160MHz",
            NET,
            &[
                r"PCI\VEN_8086&DEV_2723&SUBSYS_00848086&REV_1A",
                r"PCI\VEN_8086&DEV_2723&SUBSYS_00848086",
                r"PCI\VEN_8086&DEV_2723&CC_028000",
                r"PCI\VEN_8086&DEV_2723",
            ],
            "Intel",
            "22.150.0.3",
            (2022, 6, 20),
        ),
        device(
            r"USB\VID_8087&PID_0029\5&3&0&10",
            "Intel(R) Wireless Bluetooth(R)",
            BT,
            &[r"USB\VID_8087&PID_0029&REV_0001", r"USB\VID_8087&PID_0029"],
            "Intel Corporation",
            "22.150.0.6",
            (2022, 7, 1),
        ),
        device(
            r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0897&SUBSYS_10438882&REV_1003\5&4&0&0001",
            "Realtek High Definition Audio",
            MEDIA,
            &[
                r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0897&SUBSYS_10438882&REV_1003",
                r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0897&SUBSYS_10438882",
                r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0897",
            ],
            "Realtek Semiconductor Corp.",
            "6.0.9000.1",
            (2020, 9, 1),
        ),
        device(
            r"USB\VID_1038&PID_12AD&MI_03\7&5&0&0003",
            "SteelSeries Arctis 7",
            HID,
            &[
                r"USB\VID_1038&PID_12AD&REV_0107&MI_03",
                r"USB\VID_1038&PID_12AD&MI_03",
            ],
            "Microsoft",
            "10.0.26100.1",
            (2006, 6, 21),
        ),
    ]
}

fn dir_size(p: &std::path::Path) -> u64 {
    let Ok(rd) = std::fs::read_dir(p) else {
        return 0;
    };
    rd.filter_map(Result::ok)
        .map(|e| match e.metadata() {
            Ok(m) if m.is_dir() => dir_size(&e.path()),
            Ok(m) => m.len(),
            Err(_) => 0,
        })
        .sum()
}

fn main() {
    let mut args = std::env::args().skip(1);
    let cache = PathBuf::from(
        args.next()
            .expect("usage: upstreams_live <cache-dir> [board-maker board-product]"),
    );
    let facts = SystemFacts {
        build: Some(26100),
        baseboard_manufacturer: args.next(),
        baseboard_product: args.next(),
        ..SystemFacts::default()
    };
    let up = Arc::new(
        LocalUpstreams::real(
            &UpstreamSwitches::default(),
            Target::windows_x64(26100),
            cache.clone(),
            cache.join("intake"),
        )
        .with_system(facts),
    );
    let devices = sample();
    let start = Instant::now();
    let mut first: Option<Duration> = None;
    let mut last: Option<Duration> = None;
    let mut stream = up.scan_by_upstream(&devices);
    while let Some((kind, r)) = block_on(stream.next()) {
        let t = start.elapsed();
        let label = upstream_label(upstream_name(kind));
        match r {
            Ok(cs) => {
                if !cs.is_empty() {
                    first.get_or_insert(t);
                    last = Some(t);
                }
                println!(
                    "{label:<12} {:>6.1}s  {} candidate(s)",
                    t.as_secs_f64(),
                    cs.len()
                );
                for c in &cs {
                    let dev = devices
                        .iter()
                        .find(|d| d.instance_id == c.device)
                        .map_or("?", |d| d.name.as_str());
                    println!(
                        "    {dev}: {} {} ({})  {}",
                        c.version.map(|v| v.to_string()).unwrap_or_default(),
                        c.date.map(|d| d.to_string()).unwrap_or_default(),
                        c.provider.as_deref().unwrap_or("-"),
                        c.title.as_str()
                    );
                }
            }
            Err(f) => println!(
                "{label:<12} {:>6.1}s  failed: {}",
                t.as_secs_f64(),
                f.message
            ),
        }
    }
    println!(
        "first candidate {:?}, last {:?}, all answered {:.1}s",
        first.map(|d| format!("{:.1}s", d.as_secs_f64())),
        last.map(|d| format!("{:.1}s", d.as_secs_f64())),
        start.elapsed().as_secs_f64()
    );
    println!("cache: {:.1} MB", dir_size(&cache) as f64 / 1e6);
}
