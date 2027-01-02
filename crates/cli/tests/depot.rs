//! `detent depot` and `detent notify` end to end against the mock driver
//! server (real HTTP on a local port), with fake devices and a settings
//! file of their own.

#![allow(clippy::unwrap_used, reason = "tests")]

use std::path::{Path, PathBuf};

use clap::Parser;
use detent_cli::{
    Io,
    args::{Cli, FakeSet, FakeTiming},
    backend::FakeBackend,
    error::Exit,
    run,
};
use detent_core::fake::FakeScenario;
use detent_depot_proto::{Offer, Payload, UpstreamKind};
use detent_sources::{
    Settings,
    depot::mock::{MockDepot, MockState},
};
use serde_json::Value;

fn detent(settings: Option<&Path>, args: &[&str]) -> (Exit, String, String) {
    let argv = ["detent", "--fake-timing", "instant", "--fake"]
        .into_iter()
        .chain(args.iter().copied());
    let cli = Cli::try_parse_from(argv).unwrap();
    let mut backend = FakeBackend::new(FakeSet::Prototype, FakeTiming::Instant);
    if let Some(p) = settings {
        backend = backend.with_settings_file(p.to_owned());
    }
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let exit = run(
        &cli,
        &backend,
        &mut Io {
            out: &mut out,
            err: &mut err,
            err_is_tty: false,
        },
    );
    (
        exit,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

fn schema_valid(stem: &str, doc: &Value) {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("schema/v1")
        .join(format!("{stem}.schema.json"));
    let schema: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let v = jsonschema::validator_for(&schema).unwrap();
    let errors: Vec<String> = v.iter_errors(doc).map(|e| e.to_string()).collect();
    assert!(errors.is_empty(), "{stem}: {errors:#?}\n{doc:#}");
}

fn scratch() -> PathBuf {
    let d = std::env::temp_dir().join(format!("detent-cli-depot-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn pair_status_notify_unpair() {
    let devices = FakeScenario::prototype().devices;
    let d = &devices[0];
    let offer = Offer {
        offer_id: "sdio:mock/net.inf".into(),
        upstream: UpstreamKind::Sdio,
        device: d.instance_id.clone(),
        hardware_id: d.hardware_ids[0].clone(),
        version: "99.1.2.3".parse().ok(),
        date: None,
        provider: Some("Acme".into()),
        class_guid: d.class_guid.clone(),
        title: "Acme driver".into(),
        firmware: false,
        effect: Default::default(),
        payload: Payload::Ready {
            sha256: "ab".repeat(32),
            size_bytes: 10,
        },
    };
    let m = MockDepot::start(MockState {
        code: Some("MOCK-0001".into()),
        token: "mock-token".into(),
        offers: vec![offer.clone()],
        generation: 5,
        new_since: vec![offer.offer_id.clone()],
        ..MockState::default()
    })
    .unwrap();
    let dir = scratch();
    let settings = dir.join("settings.json");
    let s = Some(settings.as_path());

    // Not set up for --fake without a settings file.
    let (exit, _, err) = detent(None, &["depot", "status"]);
    assert_eq!(exit, Exit::Unavailable, "{err}");

    // A bad link is a usage error.
    let (exit, _, _) = detent(s, &["depot", "pair", "http://x/y", "CODE"]);
    assert_eq!(exit, Exit::Usage);

    // Pair with the link (the fake helper keeps it).
    let link = format!("detent://pair?url={}&code=MOCK-0001", m.url());
    let (exit, out, err) = detent(s, &["depot", "pair", &link]);
    assert_eq!(exit, Exit::Ok, "{err}");
    assert!(
        out.starts_with("Paired with Mock depot (http://127.0.0.1:"),
        "{out}"
    );
    assert!(out.contains("tell you when new drivers are ready"), "{out}");
    let saved = Settings::load(&settings).0;
    let depot = saved.depot.clone().unwrap();
    assert_eq!(depot.token, "mock-token");
    assert!(depot.notify);
    assert!(!saved.sources.catalog && !saved.sources.driver_packs);
    assert_eq!(m.state().paired[0].device_name, "FAKE-PC");

    // The code worked once.
    let (exit, _, err) = detent(s, &["depot", "pair", &m.url(), "MOCK-0001"]);
    assert_eq!(exit, Exit::NotFound, "{err}");

    // Status, as JSON.
    let (exit, out, err) = detent(s, &["--json", "depot", "status"]);
    assert_eq!(exit, Exit::Ok, "{err}");
    let doc: Value = serde_json::from_str(&out).unwrap();
    schema_valid("depot", &doc);
    assert_eq!(doc["kind"], "depot");
    assert_eq!(doc["data"]["paired"], true);
    assert_eq!(doc["data"]["reachable"], true);
    assert_eq!(doc["data"]["notify"], true);

    // Notify: one new driver, then nothing new (state file kept).
    let (exit, out, err) = detent(s, &["notify"]);
    assert_eq!(exit, Exit::Ok, "{err}");
    assert_eq!(out, format!("{}: 99.1.2.3 is ready\n", d.name));
    assert_eq!(m.state().inventories.len(), 1);
    assert!(dir.join("notify.json").is_file());
    let (exit, out, err) = detent(s, &["--json", "notify"]);
    assert_eq!(exit, Exit::Ok, "{err}");
    let doc: Value = serde_json::from_str(&out).unwrap();
    schema_valid("notify", &doc);
    assert_eq!(doc["data"]["checked"], true);
    assert_eq!(doc["data"]["message"], Value::Null);
    assert_eq!(doc["data"]["shown"], false);
    // The same inventory is not posted again.
    assert_eq!(m.state().inventories.len(), 1);

    // Scheduled tasks are never changed with --fake.
    let (exit, _, _) = detent(s, &["notify", "--install-task"]);
    assert_eq!(exit, Exit::Unavailable);

    // Unpair: the token is revoked, the switches come back.
    let (exit, out, err) = detent(s, &["depot", "unpair"]);
    assert_eq!(exit, Exit::Ok, "{err}");
    assert!(out.starts_with("Unpaired from http://127.0.0.1:"), "{out}");
    assert!(m.state().requests.iter().any(|r| r == "DELETE /v1/device"));
    let saved = Settings::load(&settings).0;
    assert!(saved.depot.is_none() && saved.sources.catalog);
    let (_, out, _) = detent(s, &["depot", "status"]);
    assert_eq!(out, "No driver server is paired.\n");
    let (_, out, _) = detent(s, &["notify"]);
    assert_eq!(
        out,
        "No driver server is paired, or notifications are off.\n"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
