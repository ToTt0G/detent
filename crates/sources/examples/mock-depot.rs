//! A mock depot for trying pairing and `detent notify` on a PC without a
//! real depot. It offers a made-up newer version for the first `--offers`
//! devices that have a driver (display adapters first); its bundles are
//! not drivers, so nothing it offers can be installed.
//!
//! ```text
//! cargo run -p detent-sources --features mock-depot --example mock-depot -- [--port 8740] [--offers 1]
//! ```
//!
//! Prints the pairing link, then serves until killed.

#![allow(clippy::print_stdout, reason = "prints the pairing link")]

use detent_core::device::Device;
#[cfg(windows)]
use detent_core::source::Inventory as _;
use detent_depot_proto::{Offer, Payload, UpstreamKind};
use detent_sources::depot::mock::{MockDepot, MockState};

fn devices() -> Vec<Device> {
    #[cfg(windows)]
    {
        futures::executor::block_on(detent_wu::DeviceInventory.devices()).unwrap_or_default()
    }
    #[cfg(not(windows))]
    {
        detent_core::fake::FakeScenario::prototype().devices
    }
}

fn arg(name: &str, default: u32) -> u32 {
    let args: Vec<String> = std::env::args().collect();
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn main() {
    let port = arg("--port", u32::from(detent_depot_proto::DEFAULT_PORT));
    let n = arg("--offers", 1) as usize;
    let mut devs: Vec<Device> = devices()
        .into_iter()
        .filter(|d| d.installed.as_ref().is_some_and(|i| i.version.is_some()))
        .filter(|d| !d.hardware_ids.is_empty())
        .collect();
    devs.sort_by_key(|d| d.class_name.as_deref() != Some("Display"));
    let offers: Vec<Offer> = devs
        .iter()
        .take(n)
        .enumerate()
        .filter_map(|(i, d)| {
            let inst = d.installed.as_ref()?;
            let mut v = inst.version?;
            v.0[3] = v.0[3].saturating_add(12);
            let nvidia = inst.provider.eq_ignore_ascii_case("nvidia");
            Some(Offer {
                offer_id: format!("mock:{i}/{}", d.hardware_ids[0]),
                upstream: if nvidia {
                    UpstreamKind::Nvidia
                } else {
                    UpstreamKind::Sdio
                },
                device: d.instance_id.clone(),
                hardware_id: d.hardware_ids[0].clone(),
                version: Some(v),
                date: inst.date,
                provider: Some(inst.provider.clone()),
                class_guid: d.class_guid.clone(),
                title: format!("{} (mock)", d.name),
                firmware: false,
                effect: Default::default(),
                payload: Payload::Ready {
                    sha256: "0".repeat(64),
                    size_bytes: 1,
                },
            })
        })
        .collect();
    let ids: Vec<String> = offers.iter().map(|o| o.offer_id.clone()).collect();
    let state = MockState {
        code: Some("MOCK-0001".into()),
        token: "mock-token".into(),
        offers,
        generation: 1,
        new_since: ids,
        ..MockState::default()
    };
    let depot = match MockDepot::start_on(&format!("127.0.0.1:{port}"), state) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("mock-depot: {e}");
            std::process::exit(1);
        }
    };
    let url = depot.url();
    let enc: String = url
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    println!("detent://pair?url={enc}&code=MOCK-0001");
    for d in devs.iter().take(n) {
        println!("offering: {}", d.name);
    }
    loop {
        std::thread::park();
    }
}
