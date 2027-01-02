//! The depot client, source and notify against the mock depot over real
//! HTTP on a local port.

use std::{
    path::PathBuf,
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};

use detent_core::{
    device::{Candidate, CandidateSource, Device, SignerClass, SourceKind},
    fake::FakeScenario,
    ids::{ClassGuid, DepotOfferId, HardwareId},
    source::{FailureKind, Source},
    version::DriverDate,
};
use detent_depot_proto::{Offer, Payload, UpstreamKind};
use detent_sdio::matcher::Target;
use detent_wu::system::SystemFacts;
use futures::{StreamExt, executor::block_on};
use sha2::{Digest, Sha256};

use super::{
    DepotError, Endpoint, PairLink,
    bundle::tests::{manifest_json, manifest_json_infs, zip_of},
    client::{Client, hex},
    mock::{MockDepot, MockState},
    notify,
    source::{DepotSource, SharedDepot, candidate_for},
};
use crate::settings::{DepotSettings, Settings};

const TOKEN: &str = "tok-123";

/// The INF of the test package: Acme, `PCI\VEN_1&DEV_2`, 1.2.3.4 of
/// 2024-01-02, with an x64 catalog.
const INF: &str = "[Version]\r\nClass=Net\r\nClassGuid={4D36E972-E325-11CE-BFC1-08002BE10318}\r\n\
    Provider=%P%\r\nCatalogFile.NTamd64=x.cat\r\nDriverVer=01/02/2024,1.2.3.4\r\n\
    [Manufacturer]\r\n%P%=M,NTamd64.10.0\r\n\
    [M.NTamd64.10.0]\r\nD=I,PCI\\VEN_1&DEV_2\r\n[I.NT]\r\n[Strings]\r\nP=\"Acme\"\r\n";

/// A catalog whose only attribute is `OSAttr` = `os_attr` (the layout
/// `detent_sdio::catalog::os_attr` reads).
fn cat(os_attr: &str) -> Vec<u8> {
    let mut c = vec![0x30, 0x82, 0x01, 0x00];
    c.extend_from_slice(b"O\0S\0A\0t\0t\0r\x02\x04\x10\x01\x00\x01\x04\x0e");
    c.extend(os_attr.encode_utf16().flat_map(u16::to_le_bytes));
    c.extend_from_slice(&[0, 0, 0x30, 0x3c]);
    c
}

fn device() -> Device {
    let mut d = FakeScenario::prototype().devices[0].clone();
    d.hardware_ids = vec![HardwareId::new(r"PCI\VEN_1&DEV_2").unwrap()];
    d.compatible_ids.clear();
    d
}

fn bundle(offer_id: &str) -> Vec<u8> {
    zip_of(&[
        (
            "detent-bundle.json",
            &manifest_json(offer_id, "acme/x64/net.inf"),
        ),
        ("acme/x64/net.inf", INF.as_bytes()),
        ("acme/x64/x.cat", &cat("2:10.0")),
    ])
}

fn offer(d: &Device, id: &str, payload: Payload) -> Offer {
    Offer {
        offer_id: id.into(),
        upstream: UpstreamKind::Sdio,
        device: d.instance_id.clone(),
        hardware_id: HardwareId::new(r"PCI\VEN_1&DEV_2").unwrap(),
        version: "1.2.3.4".parse().ok(),
        date: DriverDate::new(2024, 1, 2).ok(),
        provider: Some("Acme".into()),
        class_guid: ClassGuid::new("{4d36e972-e325-11ce-bfc1-08002be10318}").ok(),
        title: "Acme Net\u{202e} 1.2.3.4".into(),
        firmware: false,
        effect: Default::default(),
        payload,
    }
}

fn ready(bytes: &[u8]) -> Payload {
    Payload::Ready {
        sha256: hex(&Sha256::digest(bytes)),
        size_bytes: bytes.len() as u64,
    }
}

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("detent-depot-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn depot_with(offers: Vec<Offer>, bundles: Vec<Vec<u8>>) -> MockDepot {
    let mut s = MockState {
        code: Some("CODE-1".into()),
        token: TOKEN.into(),
        offers,
        ..MockState::default()
    };
    for b in bundles {
        s.bundles.insert(hex(&Sha256::digest(&b)), b);
    }
    MockDepot::start(s).unwrap()
}

fn client(m: &MockDepot, token: Option<&str>) -> Client {
    Client::new(Endpoint::parse(&m.url()).unwrap(), token.map(str::to_owned))
}

fn source(m: &MockDepot, staging: PathBuf) -> DepotSource {
    DepotSource::new(client(m, Some(TOKEN)), Target::windows_x64(26100), staging)
}

#[test]
fn pairing_status_auth_and_unsubscribe() {
    let m = depot_with(Vec::new(), Vec::new());
    let link = PairLink::parse(&format!(
        "detent://pair?url={}&code=CODE-1",
        super::path_segment(&m.url())
    ))
    .unwrap();
    let anon = Client::new(link.endpoint.clone(), None);
    let r = anon.pair(&link.code, "PC").unwrap();
    assert_eq!(r.token, TOKEN);
    assert_eq!(m.state().paired[0].device_name, "PC");
    // A code works once.
    assert!(matches!(
        anon.pair(&link.code, "PC"),
        Err(DepotError::NotFound(_))
    ));
    assert_eq!(client(&m, Some(TOKEN)).status().unwrap().name, "Mock depot");
    assert_eq!(
        client(&m, Some("wrong")).status().unwrap_err(),
        DepotError::Unauthorized
    );
    assert_eq!(anon.status().unwrap_err(), DepotError::Unauthorized);
    client(&m, Some(TOKEN)).unsubscribe().unwrap();
    assert_eq!(
        client(&m, Some(TOKEN)).status().unwrap_err(),
        DepotError::Unauthorized
    );
}

#[test]
fn offers_map_to_candidates_and_the_rest_is_dropped() {
    let d = device();
    let b = bundle("sdio:a/x.inf");
    let mut other_dev = offer(&d, "sdio:other", ready(&b));
    other_dev.device = detent_core::DeviceInstanceId::new(r"PCI\NOT\HERE").unwrap();
    let mut other_id = offer(&d, "sdio:other-id", ready(&b));
    other_id.hardware_id = HardwareId::new(r"PCI\VEN_9&DEV_9").unwrap();
    let mut fw = offer(&d, "sdio:fw", ready(&b));
    fw.firmware = true;
    let m = depot_with(
        vec![
            offer(&d, "sdio:a/x.inf", ready(&b)),
            offer(&d, "sdio:pending", Payload::Pending { upstream_bytes: 9 }),
            offer(
                &d,
                "intel:1",
                Payload::Unavailable {
                    reason: "terms".into(),
                },
            ),
            other_dev,
            other_id,
            fw,
        ],
        vec![b.clone()],
    );
    let src = SharedDepot(Arc::new(source(&m, scratch("map"))));
    assert_eq!(src.kind(), SourceKind::Depot);
    let found: Vec<Candidate> = block_on(src.scan(std::slice::from_ref(&d)).collect::<Vec<_>>())
        .into_iter()
        .map(Result::unwrap)
        .collect();
    assert_eq!(found.len(), 2, "{found:?}");
    let c = &found[0];
    assert_eq!(c.title.as_str(), "Acme Net 1.2.3.4");
    assert_eq!(c.signer, SignerClass::Attestation);
    assert_eq!(c.size_bytes, b.len() as u64);
    let CandidateSource::Depot {
        offer_id,
        bundle_sha256,
        upstream,
        ..
    } = &c.source
    else {
        panic!("not a depot candidate")
    };
    assert_eq!(offer_id.as_str(), "sdio:a/x.inf");
    assert!(bundle_sha256.is_some());
    assert_eq!(upstream, "sdio");
    assert!(matches!(
        &found[1].source,
        CandidateSource::Depot {
            bundle_sha256: None,
            ..
        }
    ));
    assert_eq!(found[1].size_bytes, 0);
    // The inventory was left with the depot, then matched.
    assert_eq!(m.state().inventories.len(), 1);
    assert!(m.state().requests.contains(&"POST /v1/match".into()));
}

#[test]
fn a_ready_bundle_downloads_unpacks_and_verifies() {
    let d = device();
    let b = bundle("sdio:a/x.inf");
    let m = depot_with(vec![offer(&d, "sdio:a/x.inf", ready(&b))], vec![b]);
    let staging = scratch("dl");
    let src = source(&m, staging.clone());
    let c = candidate_for(&m.state().offers[0], std::slice::from_ref(&d)).unwrap();
    let seen = std::sync::Mutex::new(0u64);
    let staged = src
        .download_blocking(
            &c,
            &|done, _| *seen.lock().unwrap() = done,
            &AtomicBool::new(false),
        )
        .unwrap();
    assert_eq!(*seen.lock().unwrap(), c.size_bytes);
    assert!(
        staging
            .join(&staged.token)
            .join("acme/x64/net.inf")
            .is_file()
    );
    assert!(!staging.join(format!("{}.zip", staged.token)).exists());
    let pkg = src.verify_package(&c, &staged).unwrap();
    assert_eq!(pkg.provider.as_deref(), Some("Acme"));
    assert!(
        pkg.hardware_ids
            .iter()
            .any(|h| h.as_str() == r"PCI\VEN_1&DEV_2")
    );
    // A candidate claiming another version fails the package check.
    let mut wrong = c.clone();
    wrong.version = "9.9.9.9".parse().ok();
    assert_eq!(
        src.verify_package(&wrong, &staged).unwrap_err().kind,
        FailureKind::Verification
    );
    // A staged token from another candidate is refused.
    let mut other = staged.clone();
    other.token = "depot-0000000000000000".into();
    assert!(src.verify_package(&c, &other).is_err());
    std::fs::remove_dir_all(&staging).unwrap();
}

#[test]
fn a_bundle_with_several_infs_installs_the_one_for_the_device() {
    let d = device();
    // `inf` (another device family) comes first; this device's INF second.
    let other = INF.replace(r"PCI\VEN_1&DEV_2", r"PCI\VEN_9&DEV_9");
    let several = |infs: &[&str]| {
        zip_of(&[
            (
                "detent-bundle.json",
                &manifest_json_infs("sdio:a/x.inf", "acme/other/o.inf", infs),
            ),
            ("acme/other/o.inf", other.as_bytes()),
            ("acme/other/x.cat", &cat("2:10.0")),
            ("acme/x64/net.inf", INF.as_bytes()),
            ("acme/x64/x.cat", &cat("2:10.0")),
        ])
    };
    let good = several(&["acme/other/o.inf", "acme/x64/net.inf"]);
    let none = several(&["acme/other/o.inf", "acme/other/o.inf"]);
    for (bytes, picks) in [(good, true), (none, false)] {
        let m = depot_with(vec![offer(&d, "sdio:a/x.inf", ready(&bytes))], vec![bytes]);
        let staging = scratch(if picks { "infs-good" } else { "infs-none" });
        let src = source(&m, staging.clone());
        let c = candidate_for(&m.state().offers[0], std::slice::from_ref(&d)).unwrap();
        let staged = src
            .download_blocking(&c, &|_, _| {}, &AtomicBool::new(false))
            .unwrap();
        let got = src.verify_package(&c, &staged);
        if picks {
            assert!(got.unwrap().inf.ends_with("acme/x64/net.inf"));
            let mut wrong = c.clone();
            wrong.version = "9.9.9.9".parse().ok();
            let e = src.verify_package(&wrong, &staged).unwrap_err();
            assert!(
                e.message
                    .starts_with("None of the driver bundle's 2 INF files")
            );
        } else {
            let e = got.unwrap_err();
            assert_eq!(e.kind, FailureKind::Verification);
            assert!(e.message.contains("not on a model line"), "{}", e.message);
        }
        std::fs::remove_dir_all(&staging).unwrap();
    }
}

#[test]
fn a_bundle_with_the_wrong_hash_leaves_nothing_behind() {
    let d = device();
    let b = bundle("sdio:a/x.inf");
    let mut o = offer(&d, "sdio:a/x.inf", ready(&b));
    let fake_sha = hex(&Sha256::digest(b"something else"));
    o.payload = Payload::Ready {
        sha256: fake_sha.clone(),
        size_bytes: b.len() as u64,
    };
    let m = depot_with(vec![o], Vec::new());
    m.state().bundles.insert(fake_sha, b);
    let staging = scratch("hash");
    let src = source(&m, staging.clone());
    let c = candidate_for(&m.state().offers[0], std::slice::from_ref(&d)).unwrap();
    let e = src
        .download_blocking(&c, &|_, _| {}, &AtomicBool::new(false))
        .unwrap_err();
    assert_eq!(e.kind, FailureKind::Verification, "{e:?}");
    assert_eq!(std::fs::read_dir(&staging).unwrap().count(), 0);
    std::fs::remove_dir_all(&staging).unwrap();
}

#[test]
fn a_pending_offer_waits_until_ready_and_must_stay_the_same() {
    let d = device();
    let b = bundle("sdio:p/x.inf");
    let m = depot_with(
        vec![offer(
            &d,
            "sdio:p/x.inf",
            Payload::Pending { upstream_bytes: 1 },
        )],
        Vec::new(),
    );
    let staging = scratch("pending");
    let src = source(&m, staging.clone()).with_patience(Duration::from_secs(30));
    let c = candidate_for(&m.state().offers[0], std::slice::from_ref(&d)).unwrap();
    std::thread::scope(|s| {
        s.spawn(|| {
            std::thread::sleep(Duration::from_millis(300));
            let mut st = m.state();
            st.offers[0].payload = ready(&b);
            st.bundles.insert(hex(&Sha256::digest(&b)), b.clone());
        });
        let staged = src
            .download_blocking(&c, &|_, _| {}, &AtomicBool::new(false))
            .unwrap();
        assert!(src.verify_package(&c, &staged).is_ok());
    });
    // Now the depot changes what the offer is: the download refuses.
    m.state().offers[0].version = "2.0.0.0".parse().ok();
    let e = src
        .download_blocking(&c, &|_, _| {}, &AtomicBool::new(false))
        .unwrap_err();
    assert_eq!(e.kind, FailureKind::Verification);
    // Withdrawn: not found.
    m.state().offers.clear();
    let e = src
        .download_blocking(&c, &|_, _| {}, &AtomicBool::new(false))
        .unwrap_err();
    assert!(e.message.contains("no longer has"), "{e:?}");
    std::fs::remove_dir_all(&staging).unwrap();
}

#[test]
fn redirects_are_never_followed() {
    let d = device();
    let m = depot_with(
        vec![offer(&d, "sdio:r", Payload::Pending { upstream_bytes: 1 })],
        Vec::new(),
    );
    m.state().redirect = true;
    let e = client(&m, Some(TOKEN))
        .offer(&DepotOfferId::new("sdio:r").unwrap())
        .unwrap_err();
    assert!(
        matches!(e, DepotError::Protocol(ref s) if s.contains("redirect")),
        "{e:?}"
    );
}

#[test]
fn notify_posts_changed_inventories_and_mentions_each_offer_once() {
    let d = device();
    let b = bundle("sdio:a/x.inf");
    let m = depot_with(vec![offer(&d, "sdio:a/x.inf", ready(&b))], vec![b]);
    {
        let mut s = m.state();
        s.generation = 3;
        s.new_since = vec!["sdio:a/x.inf".into()];
    }
    let mut settings = Settings::default();
    settings.pair_depot(DepotSettings {
        url: m.url(),
        token: TOKEN.into(),
        device_id: "pc-1".into(),
        name: "Mock depot".into(),
        notify: true,
        sources_before: None,
    });
    let dir = scratch("notify");
    let state = dir.join(notify::STATE_FILE);
    let target = Target::windows_x64(26100);
    let facts = SystemFacts::default();
    let shown = std::sync::Mutex::new(Vec::<String>::new());
    let show = |t: &str| {
        shown.lock().unwrap().push(t.to_owned());
        Ok(())
    };
    let devices = vec![d.clone()];
    let r = notify::run(&settings, &devices, &target, &facts, &state, &show).unwrap();
    let want = format!("{}: 1.2.3.4 is ready", d.name);
    assert_eq!(r, notify::Ran::Checked(Some(want.clone())));
    assert_eq!(m.state().inventories.len(), 1);
    // Same inventory, nothing new: no post, no toast.
    let r = notify::run(&settings, &devices, &target, &facts, &state, &show).unwrap();
    assert_eq!(r, notify::Ran::Checked(None));
    assert_eq!(m.state().inventories.len(), 1);
    assert_eq!(*shown.lock().unwrap(), vec![want]);
    let saved = notify::NotifyState::load(&state);
    assert_eq!(saved.generation, 3);
    assert_eq!(saved.notified, ["sdio:a/x.inf"]);
    // A failed toast is tried again next time (the state isn't saved).
    std::fs::remove_file(&state).unwrap();
    let fail = |_: &str| Err("no".to_owned());
    assert!(notify::run(&settings, &devices, &target, &facts, &state, &fail).is_err());
    assert!(!state.exists());
    // Notifications off: nothing is asked.
    settings.depot.as_mut().unwrap().notify = false;
    let before = m.state().requests.len();
    let r = notify::run(&settings, &devices, &target, &facts, &state, &show).unwrap();
    assert_eq!(r, notify::Ran::Off);
    assert_eq!(m.state().requests.len(), before);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pairing_needs_the_depot_the_helper_and_the_settings_file() {
    use super::pairing::{self, PairError};
    use crate::settings::NvidiaChannel;
    use std::sync::Mutex;

    let m = depot_with(Vec::new(), Vec::new());
    let dir = scratch("pairing");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("settings.json");
    let link = PairLink::new(&m.url(), "CODE-1").unwrap();
    let helper: Mutex<Option<(String, String)>> = Mutex::new(None);
    let ok = |l: Option<(&str, &str)>| -> Result<(), String> {
        *helper.lock().unwrap() = l.map(|(u, t)| (u.to_owned(), t.to_owned()));
        Ok(())
    };
    let declined = |l: Option<(&str, &str)>| -> Result<(), String> {
        if l.is_some() {
            Err("declined".into())
        } else {
            Ok(())
        }
    };

    // The helper declines: the token is revoked, nothing saved.
    let r = pairing::pair(&link, "PC", &path, &declined);
    assert_eq!(r, Err(PairError::Helper("declined".into())));
    assert!(!path.exists());
    assert!(m.state().requests.iter().any(|r| r == "DELETE /v1/device"));

    // All three work.
    {
        let mut st = m.state();
        st.code = Some("CODE-2".into());
        st.token = TOKEN.into();
    }
    let link = PairLink::new(&m.url(), "CODE-2").unwrap();
    let d = pairing::pair(&link, "PC", &path, &ok).unwrap();
    assert_eq!(d.url, link.endpoint.base());
    assert_eq!(d.token, TOKEN);
    assert!(!d.notify);
    assert_eq!(
        *helper.lock().unwrap(),
        Some((link.endpoint.base(), TOKEN.to_owned()))
    );
    let (s, problem) = Settings::load(&path);
    assert!(problem.is_none());
    assert_eq!(s.depot.as_ref().unwrap().device_id, d.device_id);
    assert!(!s.sources.catalog && s.sources.nvidia == NvidiaChannel::Off);

    // A used code: nothing changes.
    assert!(matches!(
        pairing::pair(&link, "PC", &path, &ok),
        Err(PairError::Depot(DepotError::NotFound(_)))
    ));

    // Notifications on and off.
    assert!(pairing::set_notify(&path, true).unwrap().notify);
    assert!(Settings::load(&path).0.depot.unwrap().notify);

    // Unpair: revoked, the helper forgets, switches come back.
    let before = m.state().requests.len();
    let u = pairing::unpair(&path, &ok).unwrap();
    assert_eq!(u.was.unwrap().url, link.endpoint.base());
    assert!(u.notes.is_empty(), "{:?}", u.notes);
    assert_eq!(m.state().requests[before], "DELETE /v1/device");
    assert_eq!(*helper.lock().unwrap(), None);
    let s = Settings::load(&path).0;
    assert!(s.depot.is_none() && s.sources.catalog);
    // Again: nothing to do.
    assert_eq!(
        pairing::unpair(&path, &ok).unwrap(),
        pairing::Unpaired::default()
    );
    assert!(pairing::set_notify(&path, true).is_err());

    // A broken settings file is never overwritten.
    std::fs::write(&path, "{ broken").unwrap();
    m.state().code = Some("CODE-3".into());
    let link = PairLink::new(&m.url(), "CODE-3").unwrap();
    assert!(matches!(
        pairing::pair(&link, "PC", &path, &ok),
        Err(PairError::Settings(_))
    ));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "{ broken");
    let _ = std::fs::remove_dir_all(&dir);
}
