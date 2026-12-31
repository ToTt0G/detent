//! `detent sources nvidia`, `detent sources packs` and `detent ignored` end
//! to end, with fake devices, a fake helper and a settings file of their own.

#![allow(clippy::unwrap_used, reason = "tests")]

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
};

use clap::Parser;
use detent_cli::{
    Io,
    args::{Cli, FakeSet, FakeTiming},
    backend::{Backend, DeviceUndo, FakeBackend},
    error::{CliError, Exit},
    run,
};
use detent_core::{
    ids::EntryId,
    journal::Journal,
    source::{BatchRunner, Inventory, Source},
};
use detent_ipc::ClientKind;
use detent_sources::{DepotSettings, NvidiaChannel, Settings};
use futures::future::BoxFuture;
use serde_json::Value;

const REALTEK: &str = "Realtek High Definition Audio";

/// A settings file in a folder of its own, removed when the test ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let d = std::env::temp_dir().join(format!(
            "detent-cli-settings-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Self(d)
    }

    fn file(&self) -> PathBuf {
        self.0.join("settings.json")
    }

    fn backend(&self) -> Helper {
        Helper {
            fake: fake().with_settings_file(self.file()),
            answer: Mutex::new(None),
            asked: Mutex::default(),
        }
    }

    fn settings(&self) -> Settings {
        let (s, problem) = Settings::load(&self.file());
        assert!(problem.is_none(), "{problem:?}");
        s
    }

    fn edit(&self, f: impl FnOnce(&mut Settings)) {
        let mut s = self.settings();
        f(&mut s);
        s.save(&self.file()).unwrap();
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fake() -> FakeBackend {
    FakeBackend::new(FakeSet::Prototype, FakeTiming::Instant)
}

/// The fake PC, noting each folder list its helper gets; `answer` makes the
/// helper fail.
struct Helper {
    fake: FakeBackend,
    answer: Mutex<Option<CliError>>,
    asked: Mutex<Vec<Vec<PathBuf>>>,
}

impl Helper {
    fn fail(&self, exit: Exit, message: &str) {
        *self.answer.lock().unwrap() = Some(CliError {
            exit,
            message: message.into(),
        });
    }

    fn work(&self) {
        *self.answer.lock().unwrap() = None;
    }

    /// The lists sent since the last call.
    fn asked(&self) -> Vec<Vec<PathBuf>> {
        std::mem::take(&mut self.asked.lock().unwrap())
    }
}

impl Backend for Helper {
    fn label(&self) -> String {
        self.fake.label()
    }
    fn inventory(&self) -> Result<Arc<dyn Inventory>, CliError> {
        self.fake.inventory()
    }
    fn sources(&self) -> Result<Vec<Arc<dyn Source>>, CliError> {
        self.fake.sources()
    }
    fn runner(&self, client: ClientKind) -> Result<Arc<dyn BatchRunner>, CliError> {
        self.fake.runner(client)
    }
    fn journal(&self) -> Result<Journal, CliError> {
        self.fake.journal()
    }
    fn rollback_entry(
        &self,
        entry: EntryId,
        client: ClientKind,
    ) -> BoxFuture<'_, Result<Vec<DeviceUndo>, CliError>> {
        self.fake.rollback_entry(entry, client)
    }
    fn settings_file(&self) -> Option<PathBuf> {
        self.fake.settings_file()
    }
    fn set_pack_folders(&self, folders: Vec<PathBuf>) -> Result<Vec<PathBuf>, CliError> {
        self.asked.lock().unwrap().push(folders.clone());
        match &*self.answer.lock().unwrap() {
            Some(e) => Err(e.clone()),
            None => self.fake.set_pack_folders(folders),
        }
    }
    fn trusted_pack_folders(&self) -> Vec<PathBuf> {
        self.fake.trusted_pack_folders()
    }
}

fn detent(b: &dyn Backend, args: &[&str]) -> (Exit, String, String) {
    let argv = ["detent", "--fake"].into_iter().chain(args.iter().copied());
    let cli = Cli::try_parse_from(argv).unwrap();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let exit = run(
        &cli,
        b,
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

/// What a command prints for people.
fn text(b: &dyn Backend, args: &[&str]) -> String {
    let (exit, out, err) = detent(b, args);
    assert_eq!(exit, Exit::Ok, "{args:?}: {err}");
    out
}

/// A command's `--json` data, checked against the schema in `stem`.
fn json(b: &dyn Backend, stem: &str, args: &[&str], want: Exit) -> Value {
    let (exit, out, err) = detent(b, &[args, &["--json"]].concat());
    assert_eq!(exit, want, "{args:?}: {out}{err}");
    assert!(err.is_empty(), "{err}");
    let doc: Value = serde_json::from_str(&out).unwrap();
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("schema/v1")
        .join(format!("{stem}.schema.json"));
    let schema: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let v = jsonschema::validator_for(&schema).unwrap();
    let errors: Vec<String> = v.iter_errors(&doc).map(|e| e.to_string()).collect();
    assert!(errors.is_empty(), "{stem}: {errors:#?}\n{doc:#}");
    assert_eq!(doc["kind"], stem.replace('-', "_"));
    doc["data"].clone()
}

fn paths(p: &[&str]) -> Vec<PathBuf> {
    p.iter().map(PathBuf::from).collect()
}

/// Every command that changes settings.
const CHANGES: [&[&str]; 7] = [
    &["sources", "enable", "amd"],
    &["sources", "disable", "amd"],
    &["sources", "nvidia", "studio"],
    &["sources", "packs", "add", r"C:\SDIO"],
    &["sources", "packs", "remove", r"C:\SDIO"],
    &["ignored", "add", REALTEK],
    &["ignored", "remove", REALTEK],
];

#[test]
fn nvidia_channel() {
    let dir = Scratch::new();
    let b = dir.backend();
    let nvidia = |d: &Value| {
        d["sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == "nvidia")
            .unwrap()
            .clone()
    };
    let line = |out: String| {
        out.lines()
            .find(|l| l.contains("NVIDIA"))
            .unwrap()
            .to_owned()
    };

    let out = line(text(&b, &["sources", "nvidia", "studio"]));
    assert!(
        out.starts_with("on ") && out.ends_with("(Studio drivers)"),
        "{out}"
    );
    assert_eq!(dir.settings().sources.nvidia, NvidiaChannel::Studio);
    // The list reads the file, and `enable` keeps the choice.
    assert_eq!(line(text(&b, &["sources", "list"])), out);
    assert_eq!(line(text(&b, &["sources", "enable", "nvidia"])), out);

    let d = json(
        &b,
        "sources",
        &["sources", "nvidia", "game_ready"],
        Exit::Ok,
    );
    assert_eq!(nvidia(&d)["channel"], "game_ready");
    assert_eq!(dir.settings().sources.nvidia, NvidiaChannel::GameReady);
    let out = line(text(&b, &["sources", "list"]));
    assert!(out.ends_with("(Game Ready drivers)"), "{out}");

    let d = json(&b, "sources", &["sources", "nvidia", "off"], Exit::Ok);
    assert_eq!(nvidia(&d)["on"], false);
    assert_eq!(nvidia(&d)["channel"], Value::Null);
    assert_eq!(dir.settings().sources.nvidia, NvidiaChannel::Off);
}

#[test]
fn ignored_devices() {
    let dir = Scratch::new();
    let b = dir.backend();
    assert_eq!(text(&b, &["ignored", "list"]), "No devices are ignored.\n");

    // Any case; stored as Windows has it; once.
    let add = ["ignored", "add", "realtek HIGH definition audio"];
    assert_eq!(text(&b, &add), format!("{REALTEK}\n"));
    let d = json(&b, "ignored", &["ignored", "add", REALTEK], Exit::Ok);
    assert_eq!(d["devices"], serde_json::json!([REALTEK]));
    assert_eq!(dir.settings().ignored, [REALTEK]);

    // By id: the name is what is stored.
    let scan = json(&b, "scan", &["scan"], Exit::Ok);
    let other = scan["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] != REALTEK)
        .unwrap();
    let (id, name) = (
        other["id"].as_str().unwrap(),
        other["name"].as_str().unwrap(),
    );
    text(&b, &["ignored", "add", &id.to_lowercase()]);
    assert_eq!(dir.settings().ignored, [REALTEK, name]);
    assert_eq!(
        text(&b, &["ignored", "list"]),
        format!("{REALTEK}\n{name}\n")
    );

    // A typo changes nothing.
    let (exit, _, err) = detent(&b, &["ignored", "add", "Realtek Audoi"]);
    assert_eq!(exit, Exit::NotFound);
    assert!(err.contains("detent scan"), "{err}");
    let e = json(
        &b,
        "error",
        &["ignored", "remove", "Realtek Audoi"],
        Exit::NotFound,
    );
    assert_eq!(e["exit_code"], 5);
    assert_eq!(dir.settings().ignored, [REALTEK, name]);

    // Remove by the id of a device that is here, and by name in any case.
    assert_eq!(text(&b, &["ignored", "remove", id]), format!("{REALTEK}\n"));
    let d = json(
        &b,
        "ignored",
        &["ignored", "remove", "REALTEK high definition audio"],
        Exit::Ok,
    );
    assert_eq!(d["devices"], serde_json::json!([]));

    // An unplugged device; the exact spelling wins over another case.
    dir.edit(|s| s.ignored = vec!["Old Mouse".into(), "OLD MOUSE".into(), "Pen".into()]);
    let d = json(&b, "ignored", &["ignored", "list"], Exit::Ok);
    assert_eq!(d["devices"].as_array().unwrap().len(), 3);
    assert_eq!(
        text(&b, &["ignored", "remove", "OLD MOUSE"]),
        "Old Mouse\nPen\n"
    );
    assert_eq!(text(&b, &["ignored", "remove", "old mouse"]), "Pen\n");
}

#[test]
fn pack_folders_added_listed_removed() {
    let dir = Scratch::new();
    let b = dir.backend();
    assert_eq!(
        text(&b, &["sources", "packs", "list"]),
        "No driver-pack folders.\n"
    );

    assert_eq!(
        text(&b, &["sources", "packs", "add", r"C:\SDIO\"]),
        "approved     C:\\SDIO\n"
    );
    assert_eq!(b.asked(), [paths(&[r"C:\SDIO"])]);
    let s = dir.settings().sources;
    assert_eq!(s.pack_folders, paths(&[r"C:\SDIO"]));
    assert!(s.driver_packs);

    // There already: the helper isn't asked, but packs go back on.
    text(&b, &["sources", "disable", "packs"]);
    let out = text(&b, &["sources", "packs", "list"]);
    assert!(out.contains("detent sources enable packs"), "{out}");
    let d = json(
        &b,
        "pack-folders",
        &["sources", "packs", "add", "c:/sdio"],
        Exit::Ok,
    );
    assert_eq!(d["on"], true);
    assert_eq!(b.asked(), Vec::<Vec<PathBuf>>::new());
    assert_eq!(dir.settings().sources.pack_folders, paths(&[r"C:\SDIO"]));

    // The whole list goes to the helper.
    let d = json(
        &b,
        "pack-folders",
        &["sources", "packs", "add", r"D:\Packs"],
        Exit::Ok,
    );
    assert_eq!(
        d["folders"],
        serde_json::json!([
            {"path": r"C:\SDIO", "approved": true},
            {"path": r"D:\Packs", "approved": true},
        ])
    );
    assert_eq!(d["notes"], serde_json::json!([]));
    assert_eq!(b.asked(), [paths(&[r"C:\SDIO", r"D:\Packs"])]);

    let e = json(
        &b,
        "error",
        &["sources", "packs", "remove", r"E:\None"],
        Exit::NotFound,
    );
    assert_eq!(e["error"], "not_found");

    assert_eq!(
        text(&b, &["sources", "packs", "remove", r"c:\sdio\"]),
        "approved     D:\\Packs\n"
    );
    assert_eq!(b.asked(), [paths(&[r"D:\Packs"])]);
    assert!(dir.settings().sources.driver_packs);
    let d = json(
        &b,
        "pack-folders",
        &["sources", "packs", "remove", r"D:\Packs"],
        Exit::Ok,
    );
    assert_eq!(d["on"], false);
    assert_eq!(b.asked(), [paths(&[])]);
    let s = dir.settings().sources;
    assert!(s.pack_folders.is_empty() && !s.driver_packs);
}

#[test]
fn pack_folders_must_be_local_and_few() {
    let dir = Scratch::new();
    let b = dir.backend();
    for bad in [r"\\nas\SDIO", r"\\?\C:\SDIO", "", "C:\\SDIO\u{202e}x"] {
        let (exit, _, err) = detent(&b, &["sources", "packs", "add", bad]);
        assert_eq!(exit, Exit::Usage, "{bad:?}: {err}");
        assert!(!err.contains('\u{202e}'), "{err:?}");
    }
    let full: Vec<PathBuf> = (0..16).map(|i| format!(r"E:\p{i}").into()).collect();
    dir.edit(|s| s.sources.pack_folders = full.clone());
    let (exit, _, err) = detent(&b, &["sources", "packs", "add", r"C:\SDIO"]);
    assert_eq!(exit, Exit::Usage, "{err}");
    assert!(b.asked().is_empty());
    assert_eq!(dir.settings().sources.pack_folders, full);
}

#[test]
fn declined_folder_leaves_the_file_alone() {
    let dir = Scratch::new();
    let b = dir.backend();
    b.fail(Exit::Declined, "You chose Cancel.");
    let e = json(
        &b,
        "error",
        &["sources", "packs", "add", r"C:\SDIO"],
        Exit::Declined,
    );
    assert_eq!(e["exit_code"], 4);
    assert!(!dir.file().exists());

    dir.edit(|s| s.sources.driver_packs = false);
    let before = std::fs::read(dir.file()).unwrap();
    let (exit, _, err) = detent(&b, &["sources", "packs", "add", r"C:\SDIO"]);
    assert_eq!(exit, Exit::Declined);
    assert_eq!(err, "detent: You chose Cancel.\n");
    assert_eq!(std::fs::read(dir.file()).unwrap(), before);
}

/// A folder only in the settings file is shown as such, can be approved with
/// `add`, and is never sent to the helper by removing another one.
#[test]
fn unapproved_folders() {
    let dir = Scratch::new();
    let b = dir.backend();
    text(&b, &["sources", "packs", "add", r"C:\SDIO"]);
    // The last one is a path the helper never takes.
    dir.edit(|s| {
        s.sources
            .pack_folders
            .extend(paths(&[r"E:\Hand", r"F:\Old", r"\\nas\packs"]));
    });
    b.asked();
    let out = text(&b, &["sources", "packs", "list"]);
    assert!(out.contains("not approved E:\\Hand\n"), "{out}");
    assert!(out.contains("detent sources packs add"), "{out}");

    // Not on the helper's list: it isn't started.
    text(&b, &["sources", "packs", "remove", r"F:\Old"]);
    assert!(b.asked().is_empty());
    text(&b, &["sources", "packs", "remove", r"C:\SDIO"]);
    assert_eq!(b.asked(), [paths(&[])]);

    let d = json(
        &b,
        "pack-folders",
        &["sources", "packs", "add", r"E:\Hand"],
        Exit::Ok,
    );
    assert_eq!(b.asked(), [paths(&[r"E:\Hand"])]);
    assert_eq!(
        d["folders"],
        serde_json::json!([
            {"path": r"E:\Hand", "approved": true},
            {"path": r"\\nas\packs", "approved": false},
        ])
    );
    text(&b, &["sources", "packs", "remove", r"\\nas\packs"]);
    assert_eq!(dir.settings().sources.pack_folders, paths(&[r"E:\Hand"]));
}

#[test]
fn removal_the_helper_missed_is_a_note_and_can_be_finished() {
    let dir = Scratch::new();
    let b = dir.backend();
    text(&b, &["sources", "packs", "add", r"C:\SDIO"]);
    b.asked();
    b.fail(Exit::Declined, "Administrator permission was not granted.");
    let remove = ["sources", "packs", "remove", r"C:\SDIO"];
    let d = json(&b, "pack-folders", &remove, Exit::Ok);
    assert_eq!(d["folders"], serde_json::json!([]));
    let note = d["notes"][0].as_str().unwrap();
    assert!(note.contains("still has it approved"), "{note}");
    assert!(dir.settings().sources.pack_folders.is_empty());

    // Again: only the helper's part is left, so its failure counts.
    json(&b, "error", &remove, Exit::Declined);
    b.work();
    assert_eq!(text(&b, &remove), "No driver-pack folders.\n");
    assert!(b.trusted_pack_folders().is_empty());
    json(&b, "error", &remove, Exit::NotFound);

    // The note in words.
    text(&b, &["sources", "packs", "add", r"C:\SDIO"]);
    b.fail(Exit::Unavailable, "No helper");
    let out = text(&b, &remove);
    assert!(out.contains("\nNote: C:\\SDIO is off your list"), "{out}");
}

/// Like `enable packs`: on while paired, and unpairing puts back the switch
/// as it was before.
#[test]
fn adding_a_folder_while_paired() {
    let dir = Scratch::new();
    let b = dir.backend();
    dir.edit(|s| {
        s.sources.driver_packs = false;
        s.pair_depot(DepotSettings {
            url: "http://127.0.0.1:8740".into(),
            token: "t".into(),
            device_id: "d".into(),
            name: String::new(),
            notify: false,
            sources_before: None,
        });
    });
    let before = dir.settings().depot;
    text(&b, &["sources", "packs", "add", r"C:\SDIO"]);
    let mut s = dir.settings();
    assert!(s.sources.packs_on());
    assert_eq!(s.depot, before);
    s.unpair_depot();
    assert!(!s.sources.driver_packs);
    assert_eq!(s.sources.pack_folders, paths(&[r"C:\SDIO"]));
}

#[test]
fn broken_or_newer_files_are_never_overwritten() {
    for bad in ["{ not json", r#"{"version":99,"ignored":["Pen"]}"#] {
        let dir = Scratch::new();
        let b = dir.backend();
        std::fs::write(dir.file(), bad).unwrap();
        for args in CHANGES {
            let (exit, _, err) = detent(&b, args);
            assert_eq!(exit, Exit::Error, "{args:?}: {err}");
            assert!(err.contains("settings file"), "{err}");
            assert_eq!(std::fs::read_to_string(dir.file()).unwrap(), bad);
        }
        // Nobody was asked to approve a folder that can't be saved.
        assert!(b.asked().is_empty());
    }
}

/// Unknown fields don't stop a change, and the other settings are kept.
#[test]
fn other_settings_are_kept() {
    let dir = Scratch::new();
    let b = dir.backend();
    std::fs::write(
        dir.file(),
        r#"{"version":1,"restore_point":false,"future":1,"sources":{"catalog":false}}"#,
    )
    .unwrap();
    text(&b, &["ignored", "add", REALTEK]);
    text(&b, &["sources", "nvidia", "studio"]);
    let s = dir.settings();
    assert!(!s.restore_point && !s.sources.catalog);
    assert_eq!(s.ignored, [REALTEK]);
    assert_eq!(s.sources.nvidia, NvidiaChannel::Studio);
}

/// `--fake` without a settings file: lists work, changes are refused.
#[test]
fn no_settings_file_to_change() {
    let b = fake();
    for args in CHANGES {
        let (exit, _, err) = detent(&b, args);
        assert_eq!(exit, Exit::Unavailable, "{args:?}: {err}");
        assert!(err.contains("DETENT_SETTINGS"), "{err}");
    }
    assert_eq!(text(&b, &["ignored", "list"]), "No devices are ignored.\n");
    json(&b, "pack-folders", &["sources", "packs", "list"], Exit::Ok);
}
