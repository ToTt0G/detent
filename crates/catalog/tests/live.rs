// SPDX-License-Identifier: GPL-3.0-or-later

//! Live checks against the real services. Ignored by default; run them by
//! hand when the services may have changed:
//!
//! ```sh
//! cargo test -p detent-catalog --test live -- --ignored --test-threads 1
//! ```
//!
//! They are light: a few page requests, one ~11 MB catalog cab, and a few
//! MB of range requests into NVIDIA's installer (not the whole ~900 MB).

#![allow(clippy::unwrap_used, clippy::print_stdout, reason = "tests")]

use std::{
    io::{self, Read, Seek, SeekFrom},
    sync::Arc,
};

use detent_catalog::{
    CatalogConfig, CatalogSource, NvidiaConfig, NvidiaSource,
    extract::find_7z,
    net::{Method, Request, Transport, UreqTransport},
    nvidia::{DOWNLOAD_HOSTS, lookup_url},
};
use detent_core::{
    CandidateSource, Device, DeviceInstanceId, HardwareId, Source, UntrustedText, UpdateId,
};
use detent_sdio::matcher::Target;
use futures::executor::block_on;

fn temp(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("detent-catalog-live-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn device(hw: &[&str], class: &str) -> Device {
    Device {
        instance_id: DeviceInstanceId::new(format!("{}\\LIVE", hw[0])).unwrap(),
        hardware_ids: hw.iter().map(|h| HardwareId::new(*h).unwrap()).collect(),
        compatible_ids: vec![],
        class_guid: None,
        class_name: Some(class.into()),
        name: UntrustedText::new("live test"),
        manufacturer: None,
        installed: None,
        problem_code: Some(28),
        extensions: Vec::new(),
    }
}

#[test]
#[ignore = "network"]
fn catalog_pages_parse_today() {
    let mut cfg = CatalogConfig::new(Target::windows_x64(26100));
    cfg.cache = None;
    let src = CatalogSource::new(cfg);
    let page = src.search(r"PCI\VEN_8086&DEV_2723").unwrap();
    assert!(page.rows.len() >= 10, "{page:?}");
    let row = &page.rows[0];
    assert!(row.version.is_some() && row.size_bytes.is_some());
    let det = src.details(&row.update_id).unwrap();
    assert!(!det.hardware_ids.is_empty());
    assert!(det.version.is_some() && det.version_date.is_some());
    let files = src.download_files(&row.update_id).unwrap();
    assert!(files.iter().all(|f| {
        detent_catalog::mucat::DOWNLOAD_HOSTS
            .check(&f.url)
            .is_some()
    }));
    assert!(files.iter().all(|f| f.sha256.is_some()));
    assert!(src.search("zzqqxxnotathing123").unwrap().rows.is_empty());
}

#[test]
#[ignore = "network, downloads ~11 MB"]
fn catalog_download_extract_verify_realtek() {
    let staging = temp("realtek");
    let mut cfg = CatalogConfig::new(Target::windows_x64(26100));
    cfg.cache = None;
    cfg.staging = Some(staging.clone());
    let src = CatalogSource::new(cfg);
    // A Gigabyte board's Realtek codec, listed by Realtek 6.0.9126.1
    // (update 33c416fa-…, 10.5 MB).
    let d = device(
        &[r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0900&SUBSYS_1458A0B4"],
        "MEDIA",
    );
    let c = src.scan_device(&d).unwrap().expect("a catalog driver");
    println!("{}", serde_json::to_string_pretty(&c).unwrap());
    assert!(c.size_bytes < 200 * 1024 * 1024, "too big for a light test");
    let staged = block_on(src.download(&c, Arc::new(|_, _| {}))).unwrap();
    let v = src.verify_package(&c, &staged).unwrap();
    println!("{v:#?}");
    assert_eq!(v.package.version, c.version);
    assert!(v.package.catalog.is_file());
    assert!(
        v.package
            .hardware_ids
            .iter()
            .any(|h| d.hardware_ids.contains(h)),
        "the INF lists the device"
    );
    let _ = std::fs::remove_dir_all(staging);
}

#[test]
#[ignore = "network"]
fn nvidia_lookup_gtx1060_today() {
    let mut cfg = NvidiaConfig::new(Target::windows_x64(26100));
    cfg.cache = None;
    let src = NvidiaSource::new(cfg);
    let d = device(
        &[
            r"PCI\VEN_10DE&DEV_1C03&SUBSYS_85AE1043&REV_A1",
            r"PCI\VEN_10DE&DEV_1C03&SUBSYS_85AE1043",
        ],
        "Display",
    );
    let found: Vec<_> = block_on(futures::StreamExt::collect::<Vec<_>>(
        src.scan(std::slice::from_ref(&d)),
    ));
    let c = found[0].as_ref().unwrap();
    println!("{}", serde_json::to_string_pretty(c).unwrap());
    let CandidateSource::Nvidia { studio, .. } = c.source else {
        panic!()
    };
    assert!(!studio);
    assert!(c.version.is_some() && c.date.is_some() && c.size_bytes > 100_000_000);
    // An unknown device id is "no driver", not an error.
    assert_eq!(src.lookup("FFFF", false).unwrap(), None);
    let _ = UpdateId::new("00000000-0000-0000-0000-000000000000");
}

/// Read+Seek over HTTP range requests, 1 MiB at a time.
struct RangeReader {
    net: UreqTransport,
    url: String,
    len: u64,
    pos: u64,
    chunk: Option<(u64, Vec<u8>)>,
}

impl RangeReader {
    fn fill(&mut self) -> io::Result<()> {
        let start = self.pos / (1 << 20) * (1 << 20);
        if self.chunk.as_ref().is_some_and(|(s, _)| *s == start) {
            return Ok(());
        }
        let req = Request {
            range_from: Some(start),
            if_range: None,
            ..Request::get(&self.url)
        };
        let resp = self.net.send(&req).map_err(io::Error::other)?;
        assert_eq!(resp.status, 206);
        let mut buf = Vec::new();
        resp.body.take(1 << 20).read_to_end(&mut buf)?;
        self.chunk = Some((start, buf));
        Ok(())
    }
}

impl Read for RangeReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len {
            return Ok(0);
        }
        self.fill()?;
        let (start, data) = self.chunk.as_ref().unwrap();
        let off = usize::try_from(self.pos - start).unwrap();
        let n = out.len().min(data.len() - off);
        out[..n].copy_from_slice(&data[off..off + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for RangeReader {
    fn seek(&mut self, p: SeekFrom) -> io::Result<u64> {
        self.pos = match p {
            SeekFrom::Start(n) => n,
            SeekFrom::End(n) => self.len.checked_add_signed(n).unwrap(),
            SeekFrom::Current(n) => self.pos.checked_add_signed(n).unwrap(),
        };
        Ok(self.pos)
    }
}

#[test]
#[ignore = "network, a few MB of range requests"]
fn nvidia_installer_is_a_7z_with_display_driver() {
    let mut cfg = NvidiaConfig::new(Target::windows_x64(26100));
    cfg.cache = None;
    let src = NvidiaSource::new(cfg);
    let drv = src.lookup("1C03", false).unwrap().unwrap();
    let url = DOWNLOAD_HOSTS.check(&drv.url).unwrap();
    let net = UreqTransport::default();
    let len = net
        .send(&Request {
            method: Method::Head,
            ..Request::get(&url)
        })
        .unwrap()
        .content_length
        .unwrap();
    let mut r = RangeReader {
        net,
        url,
        len,
        pos: 0,
        chunk: None,
    };
    let base = find_7z(&mut r, len).unwrap().expect("a 7z archive inside");
    let reader = detent_catalog::extract::OffsetReader::new(r, base).unwrap();
    let archive =
        sevenz_rust2::ArchiveReader::new(reader, sevenz_rust2::Password::empty()).unwrap();
    let names: Vec<&str> = archive
        .archive()
        .files
        .iter()
        .map(sevenz_rust2::ArchiveEntry::name)
        .collect();
    let infs: Vec<&&str> = names
        .iter()
        .filter(|n| {
            let n = n.to_ascii_lowercase().replace('\\', "/");
            n.starts_with("display.driver/") && n.ends_with(".inf")
        })
        .collect();
    println!(
        "{} entries, 7z at {base}, Display.Driver INFs: {infs:?}, lookup URL {}",
        names.len(),
        lookup_url("1C03", &Target::windows_x64(26100), false)
    );
    assert!(!infs.is_empty());
}
