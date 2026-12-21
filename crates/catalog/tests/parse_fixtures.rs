// SPDX-License-Identifier: GPL-3.0-or-later

//! The parsers against real answers recorded on 2026-12-21 (trimmed: scripts,
//! styles and ASP.NET view state removed; NVIDIA release notes elided).

#![allow(clippy::unwrap_used)]

use detent_catalog::{
    mucat::{parse, products},
    nvidia::{parse::parse_lookup, version::NvVersion},
};

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

#[test]
fn catalog_search_nvidia() {
    let page = parse::parse_search(&fixture("mucat/search-nvidia-1c03.html")).unwrap();
    assert_eq!(page.total, Some(1000));
    assert_eq!(page.rows.len(), 25);
    let r = &page.rows[0];
    assert_eq!(r.update_id.as_str(), "764a9445-cb87-4b73-9d7d-c23b4654d2e9");
    assert_eq!(r.title, "NVIDIA Driver Update (32.0.15.8163)");
    assert_eq!(r.classification, "Drivers (Video)");
    assert_eq!(r.version.unwrap().to_string(), "32.0.15.8163");
    assert_eq!(r.last_updated.unwrap().to_string(), "2025-10-13");
    assert_eq!(r.size_bytes, Some(1_163_410_417));
    assert_eq!(
        r.products,
        [
            "Windows - Client, version 21H2 and later, Servicing Drivers",
            "Windows - Client, version 21H2 and later, Upgrade & Servicing Drivers"
        ]
    );
    // Rows with "n/a" in the Version column take it from the title.
    let na = page
        .rows
        .iter()
        .find(|r| r.title == "NVIDIA - Display - 32.0.15.6094")
        .unwrap();
    assert_eq!(na.version.unwrap().to_string(), "32.0.15.6094");
    // Every row's products are known Windows 10/11 client products.
    for r in &page.rows {
        assert!(
            products::best_for_build(&r.products, 26100).is_some(),
            "{:?}",
            r.products
        );
    }
}

#[test]
fn catalog_search_realtek_and_none() {
    let page = parse::parse_search(&fixture("mucat/search-realtek-alc1220-gigabyte.html")).unwrap();
    assert_eq!(page.total, Some(382));
    assert!(
        page.rows
            .iter()
            .all(|r| r.classification == "Drivers (Sound)")
    );
    let empty = parse::parse_search(&fixture("mucat/search-no-results.html")).unwrap();
    assert!(empty.rows.is_empty());
}

#[test]
fn catalog_search_unanswered_is_told_apart_from_a_changed_layout() {
    // Recorded 2026-12-21 for a query with braces: the page frame and the
    // echoed query, no table and no "no results" line.
    let e = parse::parse_search(&fixture("mucat/search-unanswered-braces.html")).unwrap_err();
    assert!(e.is_unanswered(), "{e}");
    // Not the catalog at all: an honest layout error naming the page.
    let e = parse::parse_search("<html><title>Sign in</title><body>hi</body></html>").unwrap_err();
    assert!(!e.is_unanswered());
    assert!(e.0.contains("Sign in"), "{e}");
}

#[test]
fn catalog_details() {
    let d = parse::parse_details(&fixture("mucat/details-nvidia-hp.html")).unwrap();
    assert_eq!(d.title, "NVIDIA Driver Update (32.0.15.8163)");
    assert_eq!(d.architectures, ["AMD64"]);
    assert_eq!(d.provider.as_deref(), Some("NVIDIA"));
    assert_eq!(d.driver_class.as_deref(), Some("Video"));
    assert_eq!(d.version.unwrap().to_string(), "32.0.15.8163");
    assert_eq!(d.version_date.unwrap().to_string(), "2025-10-14");
    assert_eq!(d.restart.as_deref(), Some("Can request restart"));
    assert_eq!(d.hardware_ids.len(), 14);
    assert!(
        d.hardware_ids
            .iter()
            .any(|h| h.as_str() == r"PCI\VEN_10DE&DEV_1C03&SUBSYS_8439103C")
    );
    // OEM-specific: the retail GTX 1060's generic id is not listed.
    assert!(
        !d.hardware_ids
            .iter()
            .any(|h| h.as_str() == r"PCI\VEN_10DE&DEV_1C03")
    );
    assert_eq!(d.products.len(), 2);

    let r = parse::parse_details(&fixture("mucat/details-realtek.html")).unwrap();
    assert_eq!(r.provider.as_deref(), Some("Realtek Semiconductor Corp."));
    assert_eq!(r.version.unwrap().to_string(), "6.0.9126.1");
    assert_eq!(r.version_date.unwrap().to_string(), "2021-03-02");
    assert!(r.hardware_ids.len() > 100);
    assert!(
        r.hardware_ids
            .iter()
            .all(|h| h.as_str().starts_with("HDAUDIO\\") || h.as_str().starts_with("INTELAUDIO\\"))
    );
    assert!(
        r.hardware_ids
            .iter()
            .any(|h| h.as_str() == r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0900&SUBSYS_1458A0B4")
    );
}

#[test]
fn catalog_download_dialog() {
    let files =
        parse::parse_download_dialog(&fixture("mucat/download-dialog-realtek.html")).unwrap();
    assert_eq!(files.len(), 1);
    let f = &files[0];
    assert!(f.url.starts_with(
        "https://catalog.s.download.windowsupdate.com/d/msdownload/update/driver/drvs/2021/10/"
    ));
    assert!(f.url.ends_with(".cab"));
    assert!(
        detent_catalog::mucat::DOWNLOAD_HOSTS
            .check(&f.url)
            .is_some()
    );
    let want = [
        0x45, 0x19, 0x87, 0x77, 0xdf, 0x0a, 0xe1, 0x90, 0x4a, 0x11, 0xb5, 0x52, 0xf1, 0x51, 0x56,
        0x3c, 0x30, 0x4c, 0x43, 0x0e, 0x51, 0x9a, 0x7e, 0xf7, 0x35, 0x7e, 0x61, 0x05, 0xda, 0xf1,
        0x2d, 0x06,
    ];
    assert_eq!(f.sha256, Some(want));
}

#[test]
fn nvidia_lookups() {
    let d = parse_lookup(&fixture("nvidia/gtx1060-game-ready.json"))
        .unwrap()
        .unwrap();
    assert_eq!(d.id, 280_034);
    assert_eq!(d.version.to_string(), "582.78");
    assert!(d.whql && d.dch && !d.studio && !d.beta);
    assert_eq!(d.release_date.unwrap().to_string(), "2026-09-30");
    assert_eq!(
        d.url,
        "https://us.download.nvidia.com/Windows/582.78/582.78-desktop-win10-win11-64bit-international-dch-whql.exe"
    );
    assert!(
        detent_catalog::nvidia::DOWNLOAD_HOSTS
            .check(&d.url)
            .is_some()
    );
    // Installed 582.66 (32.0.15.8266) → 582.78 is 32.0.15.8278.
    assert_eq!(
        d.version
            .to_windows(Some("32.0.15.8266".parse().unwrap()))
            .unwrap()
            .to_string(),
        "32.0.15.8278"
    );

    let s = parse_lookup(&fixture("nvidia/rtx4090-studio.json"))
        .unwrap()
        .unwrap();
    assert!(s.studio);
    assert!(s.url.contains("-nsd-"));
    let g = parse_lookup(&fixture("nvidia/rtx4090-game-ready.json"))
        .unwrap()
        .unwrap();
    assert!(!g.studio);
    assert_eq!(g.version, "621.47".parse::<NvVersion>().unwrap());
    assert_ne!(g.id, 0);

    assert_eq!(
        parse_lookup(&fixture("nvidia/unknown-device.json")).unwrap(),
        None
    );
}
