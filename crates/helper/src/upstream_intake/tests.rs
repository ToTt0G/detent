use std::io::Cursor;

use detent_core::{
    fake::FakeScenario,
    ids::{ClassGuid, DeviceInstanceId},
    version::DriverDate,
};
use detent_depot_proto::{BUNDLE_MANIFEST, BundleManifest, Provenance, UpstreamKind};
use zip::write::SimpleFileOptions;

use super::*;

const HWID: &str = r"PCI\VEN_1&DEV_2";

/// Acme, `PCI\VEN_1&DEV_2`, 1.2.3.4 of 2024-01-02, with an x64 catalog.
const INF: &str = "[Version]\r\nClass=Net\r\nClassGuid={4D36E972-E325-11CE-BFC1-08002BE10318}\r\n\
    Provider=%P%\r\nCatalogFile.NTamd64=x.cat\r\nDriverVer=01/02/2024,1.2.3.4\r\n\
    [Manufacturer]\r\n%P%=M,NTamd64.10.0\r\n\
    [M.NTamd64.10.0]\r\nD=I,PCI\\VEN_1&DEV_2\r\n[I.NT]\r\n[Strings]\r\nP=\"Acme\"\r\n";

/// A catalog whose only attribute is `OSAttr` = `os_attr`.
fn cat(os_attr: &str) -> Vec<u8> {
    let mut c = vec![0x30, 0x82, 0x01, 0x00];
    c.extend_from_slice(b"O\0S\0A\0t\0t\0r\x02\x04\x10\x01\x00\x01\x04\x0e");
    c.extend(os_attr.encode_utf16().flat_map(u16::to_le_bytes));
    c.extend_from_slice(&[0, 0, 0x30, 0x3c]);
    c
}

fn zip_of(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    for (name, bytes) in files {
        w.start_file(*name, opts).unwrap();
        w.write_all(bytes).unwrap();
    }
    w.finish().unwrap().into_inner()
}

fn manifest(offer: &str) -> Vec<u8> {
    serde_json::to_vec(&BundleManifest {
        offer_id: offer.into(),
        upstream: UpstreamKind::Intel,
        inf: "acme/x64/net.inf".into(),
        infs: Vec::new(),
        provenance: Provenance {
            source: "test".into(),
            upstream_sha256: None,
            fetched_at: String::new(),
        },
    })
    .unwrap()
}

fn bundle(offer: &str, inf: &str) -> Vec<u8> {
    zip_of(&[
        (BUNDLE_MANIFEST, &manifest(offer)),
        ("acme/x64/net.inf", inf.as_bytes()),
        ("acme/x64/x.cat", &cat("2:10.0")),
    ])
}

fn sha_of(bytes: &[u8]) -> Sha256Digest {
    let hex: String = Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Sha256Digest::new(&hex).unwrap()
}

struct Env {
    dir: PathBuf,
    intake: UpstreamIntake,
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn env(tag: &str) -> Env {
    let dir = std::env::temp_dir().join(format!(
        "detent-helper-intake-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(dir.join(INTAKE_DIR)).unwrap();
    let intake = UpstreamIntake::new(&dir, dir.join("staging"), Target::windows_x64(26100));
    Env { dir, intake }
}

impl Env {
    /// Puts `bytes` in the intake folder as `<sha>.zip`.
    fn put(&self, sha: &Sha256Digest, bytes: &[u8]) -> PathBuf {
        let p = self
            .dir
            .join(INTAKE_DIR)
            .join(format!("{}.zip", sha.as_str()));
        fs::write(&p, bytes).unwrap();
        p
    }

    fn lookup(&self, item: &InstallItem, devices: &[Device]) -> Result<Vec<Candidate>, Failure> {
        self.intake
            .lookup_blocking(std::slice::from_ref(item), devices, &AtomicBool::new(false))
    }

    fn staging_files(&self) -> Vec<String> {
        fs::read_dir(self.dir.join("staging"))
            .map(|r| {
                r.filter_map(Result::ok)
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default()
    }
}

fn device() -> Device {
    let mut d = FakeScenario::prototype().devices[0].clone();
    d.hardware_ids = vec![HardwareId::new(HWID).unwrap()];
    d.compatible_ids.clear();
    d
}

fn item(offer: &str, sha: &Sha256Digest, hwid: &str) -> InstallItem {
    InstallItem::InstallUpstreamDriver {
        offer_id: DepotOfferId::new(offer).unwrap(),
        bundle_sha256: Some(sha.clone()),
        hardware_id: HardwareId::new(hwid).unwrap(),
    }
}

#[test]
fn a_bundle_becomes_a_candidate_from_its_inf_only() {
    let e = env("ok");
    let bytes = bundle("intel:wifi", INF);
    let sha = sha_of(&bytes);
    e.put(&sha, &bytes);
    let d = device();
    let mut other = device();
    other.instance_id = DeviceInstanceId::new(r"PCI\VEN_9&DEV_9\0").unwrap();
    other.hardware_ids = vec![HardwareId::new(r"PCI\VEN_9&DEV_9").unwrap()];
    let cs = e
        .lookup(&item("intel:wifi", &sha, HWID), &[d.clone(), other])
        .unwrap();
    // Only for the device with that id.
    assert_eq!(cs.len(), 1);
    let c = &cs[0];
    assert_eq!(c.device, d.instance_id);
    // What the INF says, nothing else.
    assert_eq!(c.version, "1.2.3.4".parse().ok());
    assert_eq!(c.date, DriverDate::new(2024, 1, 2).ok());
    assert_eq!(c.provider.as_deref(), Some("Acme"));
    assert_eq!(
        c.class_guid,
        ClassGuid::new("{4d36e972-e325-11ce-bfc1-08002be10318}").ok()
    );
    assert_eq!(c.signer, SignerClass::Attestation);
    assert_eq!(c.size_bytes, bytes.len() as u64);
    assert_eq!(c.title.as_str(), "Acme driver 1.2.3.4");
    assert!(
        matches!(&c.source, CandidateSource::Upstream { upstream, bundle_sha256: Some(s), .. }
        if upstream == "intel" && *s == sha)
    );
    assert!(crate::resolve::matches(&item("intel:wifi", &sha, HWID), c));

    // Staged once (the lookup's copy is reused), verified, and the
    // bundle's copy in staging is gone.
    let staged = e
        .intake
        .download_blocking(c, &AtomicBool::new(false))
        .unwrap();
    assert_eq!(staged.token, format!("upstream-{}", &sha.as_str()[..16]));
    assert_eq!(e.staging_files(), std::slice::from_ref(&staged.token));
    let v = e.intake.verify_package(c, &staged).unwrap();
    assert!(v.inf.starts_with(e.dir.join("staging")));
    // A candidate that claims something else about the package fails.
    let mut lie = c.clone();
    lie.version = "9.9.9.9".parse().ok();
    assert!(e.intake.verify_package(&lie, &staged).is_err());
    // Another candidate's staged folder is refused.
    let wrong = Staged {
        candidate: c.id.clone(),
        token: "upstream-0000000000000000".into(),
    };
    assert!(e.intake.verify_package(c, &wrong).is_err());
}

#[test]
fn a_changed_or_missing_bundle_is_refused() {
    let e = env("changed");
    let bytes = bundle("intel:wifi", INF);
    let sha = sha_of(&bytes);
    // Missing.
    let err = e
        .lookup(&item("intel:wifi", &sha, HWID), &[device()])
        .unwrap_err();
    assert!(err.message.contains("gone"), "{err:?}");
    // Changed after it was prepared: another bundle under this hash.
    e.put(
        &sha,
        &bundle("intel:wifi", &INF.replace("1.2.3.4", "1.2.3.5")),
    );
    let err = e
        .lookup(&item("intel:wifi", &sha, HWID), &[device()])
        .unwrap_err();
    assert_eq!(err.kind, FailureKind::Verification);
    assert!(err.message.contains("hash differs"), "{err:?}");
    // Nothing is left in staging.
    assert!(e.staging_files().is_empty(), "{:?}", e.staging_files());
}

#[test]
fn a_bundle_for_another_offer_or_device_is_refused() {
    let e = env("other");
    let bytes = bundle("intel:other", INF);
    let sha = sha_of(&bytes);
    e.put(&sha, &bytes);
    let err = e
        .lookup(&item("intel:wifi", &sha, HWID), &[device()])
        .unwrap_err();
    assert!(err.message.contains("another driver"), "{err:?}");

    let e = env("hwid");
    let bytes = bundle("intel:wifi", INF);
    let sha = sha_of(&bytes);
    e.put(&sha, &bytes);
    // The INF does not list this id for this system.
    let mut d = device();
    d.hardware_ids = vec![HardwareId::new(r"PCI\VEN_1&DEV_3").unwrap()];
    let err = e
        .lookup(&item("intel:wifi", &sha, r"PCI\VEN_1&DEV_3"), &[d])
        .unwrap_err();
    assert_eq!(err.kind, FailureKind::Verification);
    // A catalog not signed for this Windows.
    let e = env("osattr");
    let bytes = zip_of(&[
        (BUNDLE_MANIFEST, &manifest("intel:wifi")),
        ("acme/x64/net.inf", INF.as_bytes()),
        ("acme/x64/x.cat", &cat("2:6.1")),
    ]);
    let sha = sha_of(&bytes);
    e.put(&sha, &bytes);
    assert!(
        e.lookup(&item("intel:wifi", &sha, HWID), &[device()])
            .is_err()
    );
}

#[test]
fn unsafe_bundles_are_refused() {
    // A path out of the folder.
    let e = env("path");
    let bytes = zip_of(&[
        (BUNDLE_MANIFEST, &manifest("intel:wifi")),
        ("../evil.inf", INF.as_bytes()),
    ]);
    let sha = sha_of(&bytes);
    e.put(&sha, &bytes);
    assert!(
        e.lookup(&item("intel:wifi", &sha, HWID), &[device()])
            .is_err()
    );
    assert!(!e.dir.join("evil.inf").exists());
    assert!(e.staging_files().is_empty(), "{:?}", e.staging_files());

    // Too large (sparse: nothing is read).
    let e = env("big");
    let sha = sha_of(b"big");
    let p = e.put(&sha, b"");
    fs::File::options()
        .write(true)
        .open(&p)
        .unwrap()
        .set_len(MAX_BUNDLE_BYTES + 1)
        .unwrap();
    let err = e
        .lookup(&item("intel:wifi", &sha, HWID), &[device()])
        .unwrap_err();
    assert!(err.message.contains("large"), "{err:?}");

    // Not a plain file.
    let e = env("dir");
    let sha = sha_of(b"dir");
    fs::create_dir(e.dir.join(INTAKE_DIR).join(format!("{}.zip", sha.as_str()))).unwrap();
    assert!(
        e.lookup(&item("intel:wifi", &sha, HWID), &[device()])
            .is_err()
    );

    // An item that was never prepared names no bundle: nothing found, so
    // the request fails as no longer offered.
    let e = env("none");
    let none = InstallItem::InstallUpstreamDriver {
        offer_id: DepotOfferId::new("intel:wifi").unwrap(),
        bundle_sha256: None,
        hardware_id: HardwareId::new(HWID).unwrap(),
    };
    assert!(e.lookup(&none, &[device()]).unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn a_link_in_the_intake_folder_is_refused() {
    let e = env("link");
    let bytes = bundle("intel:wifi", INF);
    let sha = sha_of(&bytes);
    let elsewhere = e.dir.join("elsewhere.zip");
    fs::write(&elsewhere, &bytes).unwrap();
    std::os::unix::fs::symlink(
        &elsewhere,
        e.dir.join(INTAKE_DIR).join(format!("{}.zip", sha.as_str())),
    )
    .unwrap();
    assert!(
        e.lookup(&item("intel:wifi", &sha, HWID), &[device()])
            .is_err()
    );
}
