//! Golden tests for the public `--json` contract and the human output.
//!
//! - `schema/v1/*.schema.json` must equal what the code generates;
//! - every command's output (fake data, instant timing) must equal its file
//!   in `tests/golden/`, and every JSON document must validate against its
//!   schema.
//!
//! After an intended change, regenerate with
//! `UPDATE_GOLDEN=1 cargo test -p detent-cli --test golden` and review the diff.
//! A change that removes, renames or retypes a field needs `SCHEMA_VERSION`
//! bumped (see docs/CLI.md).

#![allow(clippy::unwrap_used, reason = "tests")]

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use clap::Parser;
use detent_cli::{
    Io,
    args::Cli,
    backend::{Backend, DeviceUndo},
    backend_for,
    error::{CliError, Exit},
    run, views,
};
use detent_core::{
    ids::EntryId,
    journal::Journal,
    source::{BatchRunner, Inventory, Source},
};
use detent_ipc::ClientKind;
use serde_json::Value;

fn dir(sub: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(sub)
}

fn updating() -> bool {
    std::env::var_os("UPDATE_GOLDEN").is_some()
}

/// Compares `actual` with the golden file, or rewrites it with UPDATE_GOLDEN.
fn golden(path: &Path, actual: &str) {
    if updating() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, actual).unwrap();
        return;
    }
    let expected = std::fs::read_to_string(path)
        .unwrap_or_else(|_| panic!("missing {}; run with UPDATE_GOLDEN=1", path.display()));
    assert!(
        expected == actual,
        "{} differs; run with UPDATE_GOLDEN=1 and review.\n--- expected\n{expected}\n--- actual\n{actual}",
        path.display()
    );
}

/// Runs `detent <args>` against fake data with no delays.
fn detent(args: &[&str]) -> (Exit, String, String) {
    detent_on(args, false, |b| b)
}

/// [`detent`], with stderr a terminal or not, on `wrap`'s version of the fake
/// PC.
fn detent_on(
    args: &[&str],
    err_is_tty: bool,
    wrap: impl FnOnce(Arc<dyn Backend>) -> Arc<dyn Backend>,
) -> (Exit, String, String) {
    let argv = ["detent", "--fake-timing", "instant"]
        .into_iter()
        .chain(args.iter().copied());
    let cli = Cli::try_parse_from(argv).unwrap();
    let backend = wrap(backend_for(&cli));
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let exit = run(
        &cli,
        backend.as_ref(),
        &mut Io {
            out: &mut out,
            err: &mut err,
            err_is_tty,
        },
    );
    (
        exit,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

fn schema(stem: &str) -> Value {
    let p = dir("schema/v1").join(format!("{stem}.schema.json"));
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn assert_valid(stem: &str, doc: &Value) {
    let v = jsonschema::validator_for(&schema(stem)).unwrap();
    let errors: Vec<String> = v.iter_errors(doc).map(|e| e.to_string()).collect();
    assert!(errors.is_empty(), "{stem}: {errors:#?}\n{doc:#}");
}

#[test]
fn schema_files_are_current() {
    for (stem, s) in views::schemas() {
        let text = serde_json::to_string_pretty(&s).unwrap() + "\n";
        golden(&dir("schema/v1").join(format!("{stem}.schema.json")), &text);
    }
}

fn json_doc(name: &str, stem: &str, args: &[&str], want: Exit) {
    let (exit, out, err) = detent(args);
    assert_eq!(exit, want, "{args:?}: stderr {err}");
    let doc: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(doc["schema_version"], 1);
    assert_eq!(doc["backend"], "fake:prototype");
    assert_valid(stem, &doc);
    golden(&dir("tests/golden").join(name), &out);
}

#[test]
fn scan_json() {
    json_doc("scan.json", "scan", &["scan", "--json", "--fake"], Exit::Ok);
}

#[test]
fn updates_json() {
    json_doc(
        "updates.json",
        "updates",
        &["updates", "--json", "--fake"],
        Exit::Ok,
    );
}

#[test]
fn history_json() {
    json_doc(
        "history.json",
        "history",
        &["history", "--json", "--fake"],
        Exit::Ok,
    );
}

#[test]
fn sources_json() {
    json_doc(
        "sources.json",
        "sources",
        &["sources", "list", "--json", "--fake"],
        Exit::Ok,
    );
}

#[test]
fn undo_json() {
    json_doc("undo.json", "undo", &["undo", "--json", "--fake"], Exit::Ok);
}

#[test]
fn error_json_unknown_id() {
    json_doc(
        "error-unknown-id.json",
        "error",
        &["install", "wu:0000:1", "--json", "--fake"],
        Exit::NotFound,
    );
    // install --json is JSON lines, errors included.
    let (_, out, _) = detent(&["install", "wu:0000:1", "--json", "--fake"]);
    assert_eq!(out.lines().count(), 1, "{out}");
}

#[test]
fn error_json_not_windows() {
    if cfg!(windows) {
        return;
    }
    let (exit, out, _) = detent(&["scan", "--json"]);
    assert_eq!(exit, Exit::Unavailable);
    let doc: Value = serde_json::from_str(&out).unwrap();
    assert_valid("error", &doc);
    assert_eq!(doc["data"]["error"], "unavailable");
    assert_eq!(doc["data"]["exit_code"], 6);
    assert_eq!(doc["backend"], "windows");
}

#[test]
fn updates_30_json_validates() {
    let (exit, out, _) = detent(&["updates", "--json", "--fake=30"]);
    assert_eq!(exit, Exit::Ok);
    let doc: Value = serde_json::from_str(&out).unwrap();
    assert_valid("updates", &doc);
    assert_eq!(doc["data"]["updates"].as_array().unwrap().len(), 30);
    assert_eq!(doc["backend"], "fake:30");
}

/// The install event stream: one compact JSON document per line, the final
/// line `kind: install`. Progress lines depend on timing, so they're checked
/// against the schema but left out of the golden file.
#[test]
fn install_json_lines() {
    let (exit, out, err) = detent(&["install", "--all", "--json", "--fake"]);
    assert_eq!(exit, Exit::Ok, "stderr {err}");
    assert!(err.is_empty(), "JSON mode writes nothing to stderr: {err}");
    let lines: Vec<&str> = out.lines().collect();
    let (last, events) = lines.split_last().unwrap();
    let mut kept = String::new();
    for l in events {
        let doc: Value = serde_json::from_str(l).unwrap();
        assert_eq!(doc["kind"], "install_event");
        assert_valid("install-event", &doc);
        if doc["data"]["event"] != "progress" {
            kept.push_str(l);
            kept.push('\n');
        }
    }
    let result: Value = serde_json::from_str(last).unwrap();
    assert_eq!(result["kind"], "install");
    assert_valid("install", &result);
    assert_eq!(result["data"]["summary"]["installed"], 5);
    assert_eq!(result["data"]["batch"], 2);
    kept.push_str(last);
    kept.push('\n');
    golden(&dir("tests/golden/install-all.jsonl"), &kept);
}

#[test]
fn install_nothing_left_is_ok() {
    let (exit, out, _) = detent(&[
        "install",
        "--fake",
        "--category",
        "audio",
        "--skip",
        "audio",
    ]);
    assert_eq!(exit, Exit::Ok);
    assert_eq!(out, "Nothing to install.\n");
}

#[test]
fn install_failure_without_retry_exits_3() {
    let (_, out, _) = detent(&["updates", "--json", "--fake"]);
    let doc: Value = serde_json::from_str(&out).unwrap();
    let realtek = doc["data"]["updates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["device_name"].as_str().unwrap().starts_with("Realtek"))
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (exit, out, err) = detent(&["install", &realtek, "--no-retry", "--fake"]);
    assert_eq!(exit, Exit::PartialFailure);
    assert!(
        err.contains("Realtek High Definition Audio failed"),
        "{err}"
    );
    assert!(out.contains("1 failed"), "{out}");
    assert!(out.contains("still on 6.0.9549.1"), "{out}");
}

fn human(name: &str, args: &[&str]) {
    let (exit, out, err) = detent(args);
    assert_eq!(exit, Exit::Ok, "{args:?}: {err}");
    golden(&dir("tests/golden").join(name), &out);
}

#[test]
fn human_scan() {
    human("scan.txt", &["scan", "--fake"]);
}

#[test]
fn human_updates() {
    human("updates.txt", &["updates", "--fake"]);
}

#[test]
fn human_history() {
    human("history.txt", &["history", "--fake"]);
}

#[test]
fn sources_text() {
    human("sources.txt", &["sources", "list", "--fake"]);
}

#[test]
fn human_install() {
    let (exit, out, err) = detent(&["install", "--all", "--fake"]);
    assert_eq!(exit, Exit::Ok);
    golden(
        &dir("tests/golden/install-all.txt"),
        &format!("{err}---\n{out}"),
    );
}

#[test]
fn human_filters() {
    human("scan-problems.txt", &["scan", "--fake", "--problems-only"]);
    human(
        "updates-filtered.txt",
        &[
            "updates",
            "--fake",
            "--category",
            "audio",
            "--category",
            "network",
        ],
    );
}

#[test]
fn json_filters() {
    json_doc(
        "scan-filtered.json",
        "scan",
        &[
            "scan",
            "--json",
            "--fake",
            "--category",
            "display",
            "--query",
            "nvidia",
        ],
        Exit::Ok,
    );
    json_doc(
        "updates-filtered.json",
        "updates",
        &["updates", "--json", "--fake", "--query", "realtek"],
        Exit::Ok,
    );
}

#[test]
fn filters_that_hide_everything_say_so() {
    let (exit, out, _) = detent(&["updates", "--fake", "--query", "nonesuch"]);
    assert_eq!(exit, Exit::Ok);
    assert_eq!(out, "No matching updates (5 in all).\n");
    let (exit, out, _) = detent(&["scan", "--fake", "--problems-only", "--category", "usb"]);
    assert_eq!(exit, Exit::Ok);
    assert_eq!(out, "No matching devices (19 in all).\n");
}

/// The fake PC without a helper, and optionally with no way to search.
struct Broken {
    pc: Arc<dyn Backend>,
    sources: bool,
}

impl Backend for Broken {
    fn label(&self) -> String {
        self.pc.label()
    }
    fn inventory(&self) -> Result<Arc<dyn Inventory>, CliError> {
        self.pc.inventory()
    }
    fn sources(&self) -> Result<Vec<Arc<dyn Source>>, CliError> {
        if self.sources {
            self.pc.sources()
        } else {
            Err(CliError::error("no search"))
        }
    }
    fn runner(&self, _: ClientKind) -> Result<Arc<dyn BatchRunner>, CliError> {
        Err(CliError::unavailable("no helper"))
    }
    fn journal(&self) -> Result<Journal, CliError> {
        self.pc.journal()
    }
    fn rollback_entry(
        &self,
        entry: EntryId,
        client: ClientKind,
    ) -> futures::future::BoxFuture<'_, Result<Vec<DeviceUndo>, CliError>> {
        self.pc.rollback_entry(entry, client)
    }
}

fn no_helper(pc: Arc<dyn Backend>) -> Arc<dyn Backend> {
    Arc::new(Broken { pc, sources: true })
}

fn no_search(pc: Arc<dyn Backend>) -> Arc<dyn Backend> {
    Arc::new(Broken { pc, sources: false })
}

#[test]
fn dry_run_needs_no_helper() {
    let args = ["install", "--all", "--skip", "display", "--fake"];
    let (exit, _, err) = detent_on(&args, false, no_helper);
    assert_eq!(exit, Exit::Unavailable, "{err}");

    let mut args = args.to_vec();
    args.push("--dry-run");
    let (exit, out, err) = detent_on(&args, false, no_helper);
    assert_eq!((exit, err.as_str()), (Exit::Ok, ""));
    golden(&dir("tests/golden/plan.txt"), &out);

    args.push("--json");
    let (exit, out, err) = detent_on(&args, true, no_helper);
    assert_eq!((exit, err.as_str()), (Exit::Ok, ""));
    assert_eq!(out.lines().count(), 1, "{out}");
    let doc: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(doc["kind"], "plan");
    assert_valid("plan", &doc);
    golden(&dir("tests/golden/plan.json"), &out);
}

#[test]
fn dry_run_with_nothing_left_and_bad_requests() {
    let (exit, out, _) = detent(&[
        "install",
        "--fake",
        "--dry-run",
        "--category",
        "audio",
        "--skip",
        "audio",
    ]);
    assert_eq!(exit, Exit::Ok);
    assert!(
        out.starts_with("Nothing to install.\n\nLeft out\n"),
        "{out}"
    );
    let (exit, _, _) = detent(&["install", "--fake", "--dry-run", "wu:0000:1"]);
    assert_eq!(exit, Exit::NotFound);
    let (exit, _, _) = detent(&["install", "--fake", "--dry-run", "--category", "gpu"]);
    assert_eq!(exit, Exit::Usage);
}

#[test]
fn an_unknown_category_fails_before_the_search() {
    for args in [
        ["updates", "--fake", "--category", "gpu"],
        ["scan", "--fake", "--category", "gpu"],
    ] {
        let (exit, out, err) = detent_on(&args, true, no_search);
        assert_eq!((exit, out.as_str()), (Exit::Usage, ""));
        assert!(err.starts_with("detent: Unknown category \"gpu\""), "{err}");
    }
}

/// A search draws one status line on a terminal and removes it before
/// anything else is printed.
#[test]
fn search_progress_on_a_terminal() {
    const CLEAR: &str = "\r\x1b[2K";
    for args in [
        &["updates", "--fake"][..],
        &["install", "--all", "--dry-run", "--fake"],
        &["install", "--all", "--fake"],
    ] {
        let (exit, _, err) = detent_on(args, true, |b| b);
        assert_eq!(exit, Exit::Ok);
        assert!(
            err.starts_with(&format!("{CLEAR}Searching (0 of ")),
            "{err:?}"
        );
        // Everything after the last status line, which must start by clearing it.
        let rest = err.rsplit_once("Searching (").unwrap().1;
        let (last, after) = rest.split_once('…').unwrap();
        assert!(!last.contains('\n') && after.starts_with(CLEAR), "{err:?}");
        for line in err.split(CLEAR).filter(|l| l.starts_with("Searching")) {
            assert!(
                line.chars().count() < 80 && !line.contains('\n'),
                "{line:?}"
            );
        }
    }
    let (exit, _, err) = detent_on(&["updates", "--fake"], true, no_search);
    assert_eq!(exit, Exit::Error);
    assert!(
        err.ends_with(&format!("{CLEAR}detent: no search\n")),
        "{err:?}"
    );
    // Neither without a terminal nor with --json.
    assert_eq!(detent(&["updates", "--fake"]).2, "");
    assert_eq!(
        detent_on(&["updates", "--fake", "--json"], true, |b| b).2,
        ""
    );
}

#[test]
fn history_limit_keeps_the_newest_and_the_total() {
    /// The fake PC after its one batch was also undone.
    fn undone(pc: Arc<dyn Backend>) -> Arc<dyn Backend> {
        futures::executor::block_on(pc.rollback_entry(EntryId(1), ClientKind::Cli)).unwrap();
        pc
    }
    let args = ["history", "--fake", "--limit", "1"];
    let (exit, out, _) = detent_on(&args, false, undone);
    assert_eq!(exit, Exit::Ok);
    assert!(out.starts_with("#2 "), "{out}");
    assert!(out.contains("\n1 older entry not shown.\n"), "{out}");

    let (_, out, _) = detent_on(
        &["history", "--fake", "--json", "--limit", "1"],
        false,
        undone,
    );
    let doc: Value = serde_json::from_str(&out).unwrap();
    assert_valid("history", &doc);
    assert_eq!(doc["data"]["entries"].as_array().unwrap().len(), 1);
    assert_eq!(doc["data"]["entries"][0]["id"], 2);
    assert_eq!(doc["data"]["total_entries"], 2);
}

#[test]
fn completions_print_a_script_without_a_pc() {
    // No --fake: on this PC's backend, which can do nothing outside Windows.
    let (exit, out, err) = detent(&["completions", "powershell"]);
    assert_eq!((exit, err.as_str()), (Exit::Ok, ""));
    assert!(out.contains("Register-ArgumentCompleter"), "{out}");
    assert_eq!(detent(&["completions", "powershell", "--json"]).1, out);
}
