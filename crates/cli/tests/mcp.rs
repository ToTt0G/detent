//! `detent mcp` end to end: an `rmcp` client talks to the server over an
//! in-memory pipe, against fake data.

#![allow(clippy::unwrap_used, reason = "tests")]

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use detent_cli::{
    args::{FakeSet, FakeTiming},
    backend::{Backend, DeviceUndo, FakeBackend, fake_settings},
    error::CliError,
    mcp::{DetentMcp, names},
};
use detent_core::{
    CandidateId,
    batch::BatchPlan,
    device::{Candidate, Device, SourceKind},
    fake::FakeScenario,
    ids::EntryId,
    journal::Journal,
    pipeline::{FailureAction, ItemState, ItemView, Stage, StartFailure, summarize},
    runner::{BatchEvent, BatchReport, Control},
    source::{BatchHandle, BatchRunner, Failure, Inventory, ProgressFn, Source, Staged},
    version::DriverDate,
};
use detent_ipc::ClientKind;
use detent_sources::{
    DepotSettings, Settings,
    depot::mock::{MockDepot, MockState},
};
use futures::{FutureExt, StreamExt, future::BoxFuture, stream::BoxStream};
use rmcp::{
    ClientHandler, RoleClient, ServiceError, ServiceExt,
    model::{
        CallToolRequest, CallToolRequestParams, CallToolResult, ClientRequest, ErrorCode,
        ProgressNotificationParam, Tool,
    },
    service::{NotificationContext, PeerRequestOptions, RunningService},
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn fake() -> FakeBackend {
    FakeBackend::new(FakeSet::Prototype, FakeTiming::Instant)
}

async fn connect(allow_install: bool) -> RunningService<RoleClient, ()> {
    connect_to(Arc::new(fake()), allow_install, ()).await
}

async fn connect_to<H: ClientHandler>(
    backend: Arc<dyn Backend>,
    allow_install: bool,
    client: H,
) -> RunningService<RoleClient, H> {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    tokio::spawn(async move {
        let server = DetentMcp::new(backend, allow_install)
            .serve(server_io)
            .await
            .unwrap();
        let _ = server.waiting().await;
    });
    client.serve(client_io).await.unwrap()
}

async fn tools<H: ClientHandler>(c: &RunningService<RoleClient, H>) -> Vec<Tool> {
    c.list_tools(None).await.unwrap().tools
}

async fn call<H: ClientHandler>(
    c: &RunningService<RoleClient, H>,
    name: &'static str,
    args: Value,
) -> Result<CallToolResult, ServiceError> {
    let Value::Object(map) = args else {
        panic!("arguments must be an object")
    };
    c.call_tool(CallToolRequestParams::new(name).with_arguments(map))
        .await
}

fn structured(r: &CallToolResult) -> &Value {
    r.structured_content.as_ref().unwrap()
}

fn assert_valid(stem: &str, doc: &Value) {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("schema/v1/{stem}.schema.json"));
    let schema: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let v = jsonschema::validator_for(&schema).unwrap();
    let errors: Vec<String> = v.iter_errors(doc).map(|e| e.to_string()).collect();
    assert!(errors.is_empty(), "{stem}: {errors:#?}");
}

#[tokio::test]
async fn read_only_server_lists_only_read_only_tools() {
    let c = connect(false).await;
    let info = c.peer_info().unwrap();
    assert_eq!(info.server_info.as_ref().unwrap().name, "detent");
    assert!(
        info.instructions
            .as_deref()
            .unwrap()
            .contains("third-party text")
    );

    let t = tools(&c).await;
    let names: Vec<&str> = t.iter().map(|t| t.name.as_ref()).collect();
    assert_eq!(
        names,
        [
            "scan",
            "list_updates",
            "get_device",
            "list_history",
            "plan_install",
            "list_sources",
            "depot_status"
        ]
    );
    for tool in &t {
        let a = tool.annotations.as_ref().unwrap();
        assert_eq!(a.read_only_hint, Some(true), "{}", tool.name);
        assert_eq!(a.destructive_hint, Some(false), "{}", tool.name);
        assert!(tool.output_schema.is_some(), "{}", tool.name);
        assert!(
            tool.description
                .as_deref()
                .unwrap()
                .contains("untrusted_fields"),
            "{}",
            tool.name
        );
    }
    c.cancel().await.unwrap();
}

#[tokio::test]
async fn install_tools_are_refused_without_the_flag() {
    let c = connect(false).await;
    for name in [names::INSTALL_UPDATES, names::UNDO_LAST] {
        let e = call(&c, name, json!({"all": true})).await.unwrap_err();
        let ServiceError::McpError(e) = e else {
            panic!("expected an MCP error, got {e:?}")
        };
        assert_eq!(e.code, ErrorCode::INVALID_PARAMS);
        assert!(e.message.contains("--allow-install"), "{}", e.message);
    }
    // And nothing happened: the history still has only the seeded entry.
    let h = call(&c, names::LIST_HISTORY, json!({})).await.unwrap();
    assert_eq!(
        structured(&h)["data"]["entries"].as_array().unwrap().len(),
        1
    );
    c.cancel().await.unwrap();
}

#[tokio::test]
async fn allow_install_adds_two_destructive_tools_that_mention_confirmation() {
    let c = connect(true).await;
    let t = tools(&c).await;
    assert_eq!(t.len(), 9);
    for name in [names::INSTALL_UPDATES, names::UNDO_LAST] {
        let tool = t.iter().find(|t| t.name == name).unwrap();
        let a = tool.annotations.as_ref().unwrap();
        assert_eq!(a.read_only_hint, Some(false));
        assert_eq!(a.destructive_hint, Some(true));
        let d = tool.description.as_deref().unwrap();
        assert!(d.contains("you cannot confirm it"), "{d}");
    }
    c.cancel().await.unwrap();
}

#[tokio::test]
async fn read_only_tools_return_the_cli_documents() {
    let c = connect(false).await;

    let scan = call(&c, names::SCAN, json!({})).await.unwrap();
    assert_eq!(scan.is_error, Some(false));
    let doc = structured(&scan);
    assert_valid("scan", doc);
    assert!(
        doc["untrusted_fields"]
            .as_array()
            .unwrap()
            .contains(&json!("data.devices[].name"))
    );
    // The text content carries the same JSON.
    let text = scan.content[0].as_text().unwrap().text.clone();
    assert_eq!(&serde_json::from_str::<Value>(&text).unwrap(), doc);

    // get_device before list_updates: no update known yet.
    let gpu_id = doc["data"]["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == "NVIDIA GeForce RTX 4070")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let d = call(&c, names::GET_DEVICE, json!({"id": gpu_id}))
        .await
        .unwrap();
    assert_valid("device", structured(&d));
    assert_eq!(structured(&d)["data"]["updates_checked"], false);
    assert!(structured(&d)["data"]["update"].is_null());

    let u = call(&c, names::LIST_UPDATES, json!({})).await.unwrap();
    assert_valid("updates", structured(&u));
    assert_eq!(
        structured(&u)["data"]["updates"].as_array().unwrap().len(),
        5
    );

    let d = call(&c, names::GET_DEVICE, json!({"id": gpu_id.to_lowercase()}))
        .await
        .unwrap();
    assert_eq!(structured(&d)["data"]["updates_checked"], true);
    assert_eq!(structured(&d)["data"]["update"]["version"], "581.42.0.0");

    let h = call(&c, names::LIST_HISTORY, json!({})).await.unwrap();
    assert_valid("history", structured(&h));
    c.cancel().await.unwrap();
}

#[tokio::test]
async fn tool_failures_are_error_results_with_the_error_document() {
    let c = connect(false).await;
    let r = call(&c, names::GET_DEVICE, json!({"id": "NOPE\\1"}))
        .await
        .unwrap();
    assert_eq!(r.is_error, Some(true));
    let doc = structured(&r);
    assert_valid("error", doc);
    assert_eq!(doc["data"]["error"], "not_found");
    c.cancel().await.unwrap();
}

#[tokio::test]
async fn bad_arguments_and_unknown_tools_are_protocol_errors() {
    let c = connect(false).await;
    for (name, args) in [
        (names::GET_DEVICE, json!({})),
        (names::SCAN, json!({"surprise": 1})),
        (names::SCAN, json!({"status": ["broken"]})),
        (names::LIST_UPDATES, json!({"surprise": 1})),
        (names::LIST_HISTORY, json!({"limit": 0})),
        (names::PLAN_INSTALL, json!({"surprise": 1})),
        (names::LIST_SOURCES, json!({"surprise": 1})),
        (names::DEPOT_STATUS, json!({"surprise": 1})),
        ("format_disk", json!({})),
    ] {
        let e = call(&c, name, args).await.unwrap_err();
        let ServiceError::McpError(e) = e else {
            panic!("expected an MCP error, got {e:?}")
        };
        assert_eq!(e.code, ErrorCode::INVALID_PARAMS, "{name}");
    }
    c.cancel().await.unwrap();
}

#[tokio::test]
async fn install_then_undo_with_allow_install() {
    let c = connect(true).await;
    let u = call(&c, names::LIST_UPDATES, json!({})).await.unwrap();
    let audio = structured(&u)["data"]["updates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["category"] == "audio")
        .unwrap()["id"]
        .clone();

    let r = call(&c, names::INSTALL_UPDATES, json!({"ids": [audio]}))
        .await
        .unwrap();
    assert_eq!(r.is_error, Some(false), "{r:?}");
    let doc = structured(&r);
    assert_valid("install", doc);
    // The flaky fake driver fails once, then the automatic retry succeeds.
    assert_eq!(doc["data"]["summary"]["installed"], 1);
    assert_eq!(doc["data"]["batch"], 2);

    let r = call(&c, names::UNDO_LAST, json!({})).await.unwrap();
    let doc = structured(&r);
    assert_valid("undo", doc);
    assert_eq!(doc["data"]["entry"], 2);
    assert_eq!(doc["data"]["items"][0]["succeeded"], true);

    let r = call(&c, names::INSTALL_UPDATES, json!({"ids": ["wu:nope:1"]}))
        .await
        .unwrap();
    assert_eq!(r.is_error, Some(true));
    assert_eq!(structured(&r)["data"]["error"], "not_found");

    // Mixing explicit ids with skip/all/categories is rejected rather than
    // silently ignoring skip.
    let r = call(
        &c,
        names::INSTALL_UPDATES,
        json!({"ids": ["wu:nope:1"], "skip": ["display"]}),
    )
    .await
    .unwrap();
    assert_eq!(r.is_error, Some(true));
    assert_eq!(structured(&r)["data"]["error"], "usage");
    c.cancel().await.unwrap();
}

/// What a [`TestPc`] does when asked to install.
#[derive(Clone)]
enum Runner {
    /// Installing or undoing is a bug.
    Panics,
    Fake,
    /// No runner at all.
    Missing,
    /// The batch never starts, for this reason.
    NeverStarts(StartFailure),
    /// The person chooses Cancel, after every driver was prepared.
    DeclinedPrepared,
    /// Waits for the person, until the lock is free.
    Waits(Arc<tokio::sync::Mutex<()>>),
}

/// The fake PC, with its settings, sources and helper scripted.
struct TestPc {
    fake: FakeBackend,
    settings: Mutex<Settings>,
    settings_file: Option<PathBuf>,
    runner: Mutex<Runner>,
    source: Option<Arc<dyn Source>>,
    searches: AtomicUsize,
}

impl TestPc {
    fn new(runner: Runner) -> Self {
        Self {
            fake: fake(),
            settings: Mutex::new(fake_settings()),
            settings_file: None,
            runner: Mutex::new(runner),
            source: None,
            searches: AtomicUsize::new(0),
        }
    }

    fn searches(&self) -> usize {
        self.searches.load(Ordering::Relaxed)
    }
}

impl Backend for TestPc {
    fn label(&self) -> String {
        self.fake.label()
    }
    fn inventory(&self) -> Result<Arc<dyn Inventory>, CliError> {
        self.fake.inventory()
    }
    fn sources(&self) -> Result<Vec<Arc<dyn Source>>, CliError> {
        self.searches.fetch_add(1, Ordering::Relaxed);
        let mut all = self.fake.sources()?;
        all.extend(self.source.clone());
        Ok(all)
    }
    fn settings(&self) -> Settings {
        self.settings.lock().unwrap().clone()
    }
    fn settings_file(&self) -> Option<PathBuf> {
        self.settings_file.clone()
    }
    fn runner(&self, client: ClientKind) -> Result<Arc<dyn BatchRunner>, CliError> {
        assert_eq!(client, ClientKind::Mcp);
        let runner = self.runner.lock().unwrap().clone();
        match runner {
            Runner::Panics => panic!("asked for a runner"),
            Runner::Fake => self.fake.runner(client),
            Runner::Missing => Err(CliError::unavailable("no helper")),
            Runner::NeverStarts(why) => Ok(Arc::new(NeverStarts(why))),
            Runner::DeclinedPrepared => Ok(Arc::new(DeclinedPrepared)),
            Runner::Waits(gate) => Ok(Arc::new(Waits(self.fake.runner(client)?, gate))),
        }
    }
    fn journal(&self) -> Result<Journal, CliError> {
        self.fake.journal()
    }
    fn rollback_entry(
        &self,
        entry: EntryId,
        client: ClientKind,
    ) -> BoxFuture<'_, Result<Vec<DeviceUndo>, CliError>> {
        assert!(!matches!(*self.runner.lock().unwrap(), Runner::Panics));
        self.fake.rollback_entry(entry, client)
    }
}

struct NeverStarts(StartFailure);

impl BatchRunner for NeverStarts {
    fn run(&self, plan: BatchPlan) -> (BoxFuture<'static, ()>, BatchHandle) {
        let (tx, events) = futures::channel::mpsc::unbounded();
        let (control, _) = futures::channel::mpsc::unbounded();
        let items: Vec<ItemView> = plan
            .items
            .iter()
            .map(|o| ItemView {
                id: o.candidate.id.clone(),
                tier: o.tier,
                size_bytes: o.candidate.size_bytes,
                state: ItemState::Failed {
                    stage: Stage::Start(self.0),
                    retryable: false,
                    message: "not started".into(),
                },
                failures: 1,
                failure_action: None,
            })
            .collect();
        let _ = tx.unbounded_send(BatchEvent::Finished(BatchReport {
            summary: summarize(&items),
            items,
            installed: vec![],
            restore_point: None,
        }));
        (async {}.boxed(), BatchHandle { events, control })
    }
}

/// As the app's runner does with vendor drivers and driver packs: downloads
/// first, then asks. Asking twice is a bug.
struct DeclinedPrepared;

impl BatchRunner for DeclinedPrepared {
    fn run(&self, plan: BatchPlan) -> (BoxFuture<'static, ()>, BatchHandle) {
        let (tx, events) = futures::channel::mpsc::unbounded();
        let (control, mut controls) = futures::channel::mpsc::unbounded();
        let work = async move {
            let mut items = vec![];
            for o in &plan.items {
                let mut v = ItemView {
                    id: o.candidate.id.clone(),
                    tier: o.tier,
                    size_bytes: o.candidate.size_bytes,
                    state: ItemState::Downloading { done: 0, total: 0 },
                    failures: 0,
                    failure_action: None,
                };
                tx.unbounded_send(BatchEvent::Item(v.clone())).unwrap();
                v.state = ItemState::Queued;
                tx.unbounded_send(BatchEvent::Item(v.clone())).unwrap();
                v.state = ItemState::Failed {
                    stage: Stage::Start(StartFailure::Declined),
                    retryable: true,
                    message: "declined".into(),
                };
                v.failures = 1;
                v.failure_action = Some(FailureAction::Retry);
                items.push(v);
            }
            for v in &items {
                tx.unbounded_send(BatchEvent::Item(v.clone())).unwrap();
            }
            let report = BatchReport {
                summary: summarize(&items),
                items,
                installed: vec![],
                restore_point: None,
            };
            tx.unbounded_send(BatchEvent::Idle(report.clone())).unwrap();
            let next = controls.next().await;
            assert!(matches!(next, Some(Control::Close)), "asked again");
            tx.unbounded_send(BatchEvent::Finished(report)).unwrap();
        };
        (work.boxed(), BatchHandle { events, control })
    }
}

struct Waits(Arc<dyn BatchRunner>, Arc<tokio::sync::Mutex<()>>);

impl BatchRunner for Waits {
    fn run(&self, plan: BatchPlan) -> (BoxFuture<'static, ()>, BatchHandle) {
        let (work, handle) = self.0.run(plan);
        let gate = self.1.clone();
        let work = async move {
            let _open = gate.lock().await;
            work.await;
        };
        (work.boxed(), handle)
    }
}

/// A source that finds `finds`, once `gate` opens; says when it starts, and
/// when it is stopped early.
struct SlowSource {
    finds: Vec<Candidate>,
    gate: Arc<tokio::sync::Notify>,
    says: tokio::sync::mpsc::UnboundedSender<&'static str>,
}

struct SaysStopped(tokio::sync::mpsc::UnboundedSender<&'static str>);

impl Drop for SaysStopped {
    fn drop(&mut self) {
        let _ = self.0.send("stopped");
    }
}

impl Source for SlowSource {
    fn kind(&self) -> SourceKind {
        SourceKind::Nvidia
    }
    fn scan<'a>(&'a self, _: &'a [Device]) -> BoxStream<'a, Result<Candidate, Failure>> {
        let _ = self.says.send("started");
        let stopped = SaysStopped(self.says.clone());
        async move {
            let _stopped = stopped;
            self.gate.notified().await;
            futures::stream::iter(self.finds.iter().cloned().map(Ok))
        }
        .flatten_stream()
        .boxed()
    }
    fn download<'a>(
        &'a self,
        _: &'a Candidate,
        _: ProgressFn,
    ) -> BoxFuture<'a, Result<Staged, Failure>> {
        unreachable!("only searched")
    }
    fn verify<'a>(&'a self, _: &'a Candidate, _: &'a Staged) -> BoxFuture<'a, Result<(), Failure>> {
        unreachable!("only searched")
    }
}

type SlowParts = (
    Arc<dyn Source>,
    Arc<tokio::sync::Notify>,
    tokio::sync::mpsc::UnboundedReceiver<&'static str>,
);

fn slow_source(finds: Vec<Candidate>) -> SlowParts {
    let gate = Arc::new(tokio::sync::Notify::new());
    let (says, said) = tokio::sync::mpsc::unbounded_channel();
    let source = SlowSource {
        finds,
        gate: gate.clone(),
        says,
    };
    (Arc::new(source), gate, said)
}

/// A client that keeps every progress notification, and can open a gate once
/// it has seen `n` notifications whose message starts with `prefix`.
#[derive(Clone, Default)]
struct Watcher {
    seen: Arc<Mutex<Vec<ProgressNotificationParam>>>,
    open_after: Option<(usize, &'static str, Arc<tokio::sync::Notify>)>,
}

impl ClientHandler for Watcher {
    async fn on_progress(&self, p: ProgressNotificationParam, _: NotificationContext<RoleClient>) {
        let wait_for_prefix = {
            let mut seen = self.seen.lock().unwrap();
            let hit = self
                .open_after
                .as_ref()
                .map(|(_, prefix, _)| p.message.as_deref().is_some_and(|m| m.starts_with(prefix)));
            seen.push(p);
            if let Some((n, prefix, gate)) = &self.open_after
                && hit == Some(true)
                && seen
                    .iter()
                    .filter(|q| q.message.as_deref().is_some_and(|m| m.starts_with(prefix)))
                    .count()
                    == *n
            {
                gate.notify_one();
            }
            hit == Some(false)
        };
        // Under `start_paused = true`, virtual ticks otherwise spin in a tight
        // loop before the real OS scan threads finish the instant sources.
        if wait_for_prefix {
            std::thread::yield_now();
        }
    }
}

impl Watcher {
    /// What was seen since the last call: rising, within the total.
    fn take(&self) -> Vec<String> {
        let seen = std::mem::take(&mut *self.seen.lock().unwrap());
        assert!(
            seen.windows(2).all(|w| w[0].progress < w[1].progress),
            "{seen:#?}"
        );
        assert!(
            seen.iter().all(|p| p.progress <= p.total.unwrap()),
            "{seen:#?}"
        );
        seen.into_iter().map(|p| p.message.unwrap()).collect()
    }
}

async fn ok<H: ClientHandler>(
    c: &RunningService<RoleClient, H>,
    name: &'static str,
    args: Value,
    schema: &str,
) -> Value {
    let r = call(c, name, args).await.unwrap();
    let doc = structured(&r).clone();
    assert_eq!(r.is_error, Some(false), "{doc:#}");
    assert_valid(schema, &doc);
    doc["data"].clone()
}

async fn fails<H: ClientHandler>(
    c: &RunningService<RoleClient, H>,
    name: &'static str,
    args: Value,
    error: &str,
) -> String {
    let r = call(c, name, args).await.unwrap();
    let doc = structured(&r);
    assert_eq!(r.is_error, Some(true), "{doc:#}");
    assert_valid("error", doc);
    assert_eq!(doc["data"]["error"], error, "{doc:#}");
    doc["data"]["message"].as_str().unwrap().to_owned()
}

fn len(v: &Value) -> usize {
    v.as_array().unwrap().len()
}

fn id_of(updates: &Value, category: &str) -> String {
    let all = updates["updates"].as_array().unwrap();
    let u = all.iter().find(|u| u["category"] == category).unwrap();
    u["id"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn scan_filters() {
    let c = connect(false).await;
    let all = ok(&c, names::SCAN, json!({}), "scan").await;
    let total = all["total_devices"].as_u64().unwrap();
    assert_eq!(len(&all["devices"]) as u64, total);

    let d = ok(&c, names::SCAN, json!({"status": ["needs_driver"]}), "scan").await;
    assert_eq!(len(&d["devices"]), 1);
    assert_eq!(d["total_devices"], total);
    let args = json!({"categories": ["Display"], "status": ["ok"], "query": "geforce"});
    let d = ok(&c, names::SCAN, args, "scan").await;
    assert_eq!(len(&d["devices"]), 1);
    let m = fails(&c, names::SCAN, json!({"categories": ["gpu"]}), "usage").await;
    assert!(m.contains("display"), "{m}");

    // The states are listed in the schema.
    let t = tools(&c).await;
    let schema = serde_json::to_string(&t[0].input_schema).unwrap();
    assert!(
        schema.contains(r#"["ok","needs_driver","problem"]"#),
        "{schema}"
    );
    c.cancel().await.unwrap();
}

#[tokio::test]
async fn list_updates_filters_and_reuses_a_fresh_search() {
    // One more driver, too old to be offered.
    let mut old = FakeScenario::prototype().candidates.remove(0);
    old.id = CandidateId::new("wu:de7e0000-0000-4000-8000-0000000000aa:200").unwrap();
    old.version = "1.0.0.0".parse().ok();
    old.date = DriverDate::new(2010, 1, 1).ok();
    let (source, gate, _said) = slow_source(vec![old]);
    gate.notify_one();
    let mut pc = TestPc::new(Runner::Panics);
    pc.source = Some(source);
    let pc = Arc::new(pc);
    let c = connect_to(pc.clone(), false, ()).await;
    // A bad category fails before searching.
    let bad = json!({"categories": ["gpu"]});
    fails(&c, names::LIST_UPDATES, bad, "usage").await;
    assert_eq!(pc.searches(), 0);

    // Nothing to reuse yet: searches.
    let all = ok(&c, names::LIST_UPDATES, json!({"cached": true}), "updates").await;
    assert_eq!((len(&all["updates"]), pc.searches()), (5, 1));
    assert!(len(&all["not_offered"]) > 0);
    let args = json!({
        "cached": true, "categories": ["audio"], "query": "realtek", "omit_not_offered": true
    });
    let u = ok(&c, names::LIST_UPDATES, args, "updates").await;
    assert_eq!((len(&u["updates"]), pc.searches()), (1, 1));
    assert_eq!(u["total_updates"], 5);
    assert_eq!(len(&u["not_offered"]), 0);
    assert!(u["age_seconds"].is_u64());
    // By default it searches again.
    gate.notify_one();
    ok(&c, names::LIST_UPDATES, json!({}), "updates").await;
    assert_eq!(pc.searches(), 2);
    c.cancel().await.unwrap();
}

#[tokio::test]
async fn a_search_from_before_a_settings_change_is_not_used() {
    let pc = Arc::new(TestPc::new(Runner::Panics));
    let c = connect_to(pc.clone(), true, ()).await;
    let u = ok(&c, names::LIST_UPDATES, json!({}), "updates").await;
    let audio = id_of(&u, "audio");
    let update = |u: &Value| {
        let all = u["updates"].as_array().unwrap().clone();
        all.into_iter().find(|u| u["category"] == "audio").unwrap()
    };
    let device = json!({"id": update(&u)["device_id"]});
    let d = ok(&c, names::GET_DEVICE, device.clone(), "device").await;
    assert_eq!(d["updates_checked"], true);
    assert_eq!(d["update"]["id"], audio.as_str());

    let name = update(&u)["device_name"].as_str().unwrap().to_owned();
    pc.settings.lock().unwrap().ignored.push(name);
    let d = ok(&c, names::GET_DEVICE, device, "device").await;
    assert_eq!(d["updates_checked"], false);
    assert_eq!(d["ignored"], true);
    assert!(d["update"].is_null());

    // Both search again, and the id is gone (so the runner isn't asked for).
    for (name, searches) in [(names::PLAN_INSTALL, 2), (names::INSTALL_UPDATES, 2)] {
        let m = fails(&c, name, json!({"ids": [audio]}), "not_found").await;
        assert!(m.contains("list_updates") && m.contains(&audio), "{m}");
        assert_eq!(pc.searches(), searches);
    }
    let skip = json!({"all": true, "skip": ["wu:nope:1"]});
    let m = fails(&c, names::PLAN_INSTALL, skip, "not_found").await;
    assert!(m.contains("list_updates") && m.contains("wu:nope:1"), "{m}");
    c.cancel().await.unwrap();
}

#[tokio::test]
async fn plan_install_previews_without_the_helper() {
    let pc = Arc::new(TestPc::new(Runner::Panics));
    let c = connect_to(pc.clone(), false, ()).await;
    // Wrong requests fail before searching.
    for args in [
        json!({}),
        json!({"categories": ["gpu"]}),
        json!({"ids": ["x"], "all": true}),
    ] {
        fails(&c, names::PLAN_INSTALL, args, "usage").await;
    }
    assert_eq!(pc.searches(), 0);

    let args = json!({"all": true, "skip": ["display"]});
    let p = ok(&c, names::PLAN_INSTALL, args, "plan").await;
    assert_eq!((len(&p["items"]), len(&p["excluded"])), (4, 1));
    assert_eq!(p["excluded"][0]["reason"], "skipped");
    // Nothing to install is a plan too; the search is reused.
    let args = json!({"categories": ["printers"]});
    let p = ok(&c, names::PLAN_INSTALL, args, "plan").await;
    assert_eq!(len(&p["items"]), 0);
    assert_eq!(pc.searches(), 1);
    let h = ok(&c, names::LIST_HISTORY, json!({}), "history").await;
    assert_eq!(h["total_entries"], 1);
    c.cancel().await.unwrap();
}

#[tokio::test]
async fn an_install_drops_the_search_only_if_it_can_have_changed_the_offers() {
    let pc = Arc::new(TestPc::new(Runner::NeverStarts(StartFailure::Declined)));
    let c = connect_to(pc.clone(), true, ()).await;
    let all = || json!({"all": true});
    for (runner, not_started, searches) in [
        (Runner::NeverStarts(StartFailure::Declined), "declined", 1),
        (
            Runner::NeverStarts(StartFailure::ElevationDeclined),
            "elevation_declined",
            1,
        ),
        (
            Runner::NeverStarts(StartFailure::NoLongerOffered),
            "no_longer_offered",
            1,
        ),
        // The one before dropped it.
        (Runner::NeverStarts(StartFailure::Declined), "declined", 2),
    ] {
        *pc.runner.lock().unwrap() = runner;
        let r = ok(&c, names::INSTALL_UPDATES, all(), "install").await;
        assert_eq!(r["not_started"], not_started);
        assert_eq!(pc.searches(), searches, "{not_started}");
    }
    *pc.runner.lock().unwrap() = Runner::Missing;
    fails(&c, names::INSTALL_UPDATES, all(), "unavailable").await;
    assert_eq!(pc.searches(), 2);
    *pc.runner.lock().unwrap() = Runner::Fake;
    let r = ok(&c, names::INSTALL_UPDATES, all(), "install").await;
    assert_eq!((&r["summary"]["installed"], pc.searches()), (&json!(5), 3));
    ok(&c, names::PLAN_INSTALL, all(), "plan").await;
    assert_eq!(pc.searches(), 4);
    c.cancel().await.unwrap();
}

#[tokio::test]
async fn declining_prepared_drivers_is_final() {
    let watcher = Watcher::default();
    let pc = Arc::new(TestPc::new(Runner::DeclinedPrepared));
    let c = connect_to(pc.clone(), true, watcher.clone()).await;
    let r = ok(
        &c,
        names::INSTALL_UPDATES,
        json!({"categories": ["audio"]}),
        "install",
    )
    .await;
    assert_eq!(r["not_started"], "declined");
    let m = watcher.take();
    let at = |what: &str| m.iter().rposition(|m| m.starts_with(what)).unwrap();
    assert!(at("Downloading") < at("Waiting for confirmation"), "{m:#?}");
    // Nothing changed: the search is still good.
    ok(&c, names::PLAN_INSTALL, json!({"all": true}), "plan").await;
    assert_eq!(pc.searches(), 1);
    c.cancel().await.unwrap();
}

#[tokio::test]
async fn a_search_that_overlaps_an_undo_is_not_kept() {
    let (source, gate, mut said) = slow_source(vec![]);
    let mut pc = TestPc::new(Runner::Fake);
    pc.source = Some(source);
    let pc = Arc::new(pc);
    let c = connect_to(pc.clone(), true, ()).await;
    let search = c
        .send_cancellable_request(
            request(names::LIST_UPDATES, json!({})),
            PeerRequestOptions::no_options(),
        )
        .await
        .unwrap();
    assert_eq!(said.recv().await, Some("started"));
    ok(&c, names::UNDO_LAST, json!({}), "undo").await;
    gate.notify_one();
    search.await_response().await.unwrap();
    assert_eq!(pc.searches(), 1);
    gate.notify_one();
    ok(&c, names::PLAN_INSTALL, json!({"all": true}), "plan").await;
    assert_eq!(pc.searches(), 2);
    // Nothing changed since: this one is kept.
    ok(&c, names::PLAN_INSTALL, json!({"all": true}), "plan").await;
    assert_eq!(pc.searches(), 2);
    c.cancel().await.unwrap();
}

#[tokio::test]
async fn history_limit_and_undo_by_entry() {
    let c = connect(true).await;
    let m = fails(&c, names::UNDO_LAST, json!({"entry": 99}), "not_found").await;
    assert!(m.contains("list_history"), "{m}");
    let args = json!({"categories": ["audio"]});
    ok(&c, names::INSTALL_UPDATES, args, "install").await;
    let h = ok(&c, names::LIST_HISTORY, json!({"limit": 1}), "history").await;
    assert_eq!((len(&h["entries"]), &h["total_entries"]), (1, &json!(2)));
    assert_eq!(h["entries"][0]["id"], 2);
    // Not the most recent one.
    let u = ok(&c, names::UNDO_LAST, json!({"entry": 1}), "undo").await;
    assert_eq!(u["entry"], 1);
    let h = ok(&c, names::LIST_HISTORY, json!({"limit": 9}), "history").await;
    assert_eq!(len(&h["entries"]), 3);
    assert_eq!(h["entries"][0]["undoes"], 1);
    c.cancel().await.unwrap();
}

#[tokio::test]
async fn sources_and_the_driver_server() {
    let dir = std::env::temp_dir().join(format!("detent-cli-mcp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("settings.json");
    let depot = MockDepot::start(MockState {
        token: "s3cret-token".into(),
        ..MockState::default()
    })
    .unwrap();
    let mut pc = TestPc::new(Runner::Panics);
    pc.settings_file = Some(file.clone());
    let c = connect_to(Arc::new(pc), false, ()).await;

    let s = ok(&c, names::LIST_SOURCES, json!({}), "sources").await;
    assert_eq!(s["sources"][0]["name"], "windows-update");
    let d = ok(&c, names::DEPOT_STATUS, json!({}), "depot").await;
    assert_eq!(d["paired"], false);

    let paired = |url: String| Settings {
        depot: Some(DepotSettings {
            url,
            token: "s3cret-token".into(),
            device_id: "pc-1".into(),
            // Split by a zero-width space, which the output drops.
            name: "Mock s3cret-\u{200b}token".into(),
            notify: false,
            sources_before: None,
        }),
        ..Settings::default()
    };
    paired(depot.url()).save(&file).unwrap();
    let d = ok(&c, names::DEPOT_STATUS, json!({}), "depot").await;
    assert_eq!(
        (&d["paired"], &d["reachable"]),
        (&json!(true), &json!(true))
    );
    assert_eq!(d["name"], "Mock [token]");
    assert!(!d.to_string().contains("s3cret"), "{d:#}");

    // Where the name is cut off, no part of the token is left.
    let mut long = paired(depot.url());
    let d = long.depot.as_mut().unwrap();
    d.name = format!("{}s3cret-token", "x".repeat(250));
    d.device_id = "pc\u{202e}-1\n".into();
    long.save(&file).unwrap();
    let r = call(&c, names::DEPOT_STATUS, json!({})).await.unwrap();
    let doc = structured(&r);
    assert_eq!(doc["data"]["device_id"], "pc-1");
    let untrusted = doc["untrusted_fields"].as_array().unwrap();
    assert!(untrusted.contains(&json!("data.device_id")));
    assert!(!doc.to_string().contains("s3cre"), "{doc:#}");

    // Hand edits: the token in the address, or where parsing fails.
    paired("https://s3cret-token@host".into())
        .save(&file)
        .unwrap();
    let d = ok(&c, names::DEPOT_STATUS, json!({}), "depot").await;
    assert_eq!(d["reachable"], false);
    assert!(!d.to_string().contains("s3cret"), "{d:#}");
    std::fs::write(&file, r#"{"version": 1, "depot": "s3cret-token"}"#).unwrap();
    let d = ok(&c, names::DEPOT_STATUS, json!({}), "depot").await;
    assert_eq!(len(&d["notes"]), 1);
    assert!(!d.to_string().contains("s3cret"), "{d:#}");

    c.cancel().await.unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn progress_rises_across_the_search_and_the_install() {
    let watcher = Watcher::default();
    let c = connect_to(Arc::new(fake()), true, watcher.clone()).await;
    ok(&c, names::LIST_UPDATES, json!({}), "updates").await;
    let m = watcher.take();
    assert!(m[0].starts_with("Searching Windows Update"), "{m:?}");
    assert!(m[0].contains("(0 of "), "{m:?}");
    assert!(m.last().unwrap().starts_with("Comparing drivers"), "{m:?}");

    ok(&c, names::PLAN_INSTALL, json!({"all": true}), "plan").await;
    assert!(watcher.take().is_empty(), "the search was reused");
    // Installing drops the search; undoing asks once.
    let audio = || json!({"categories": ["audio"]});
    ok(&c, names::INSTALL_UPDATES, audio(), "install").await;
    let m = watcher.take();
    assert_eq!(m[0], "Waiting for confirmation in Detent's window");
    ok(&c, names::UNDO_LAST, json!({}), "undo").await;
    assert_eq!(
        watcher.take(),
        ["Waiting for confirmation in Detent's window"]
    );

    // Search and install in one call; the flaky driver is tried twice.
    let c = connect_to(Arc::new(fake()), true, watcher.clone()).await;
    ok(&c, names::INSTALL_UPDATES, audio(), "install").await;
    let m = watcher.take();
    let at = |what: &str| {
        let i = m.iter().position(|m| m.starts_with(what));
        i.unwrap_or_else(|| panic!("no {what:?} in {m:#?}"))
    };
    assert_eq!(at("Searching"), 0);
    assert!(at("Comparing") < at("Waiting for confirmation"));
    assert!(at("Waiting for confirmation") < at("Failed:"));
    assert!(at("Failed:") < at("Trying again:"));
    assert!(at("Trying again:") < at("Installed"));
}

#[tokio::test(start_paused = true)]
async fn a_silent_source_gets_heartbeats() {
    let (source, gate, _said) = slow_source(vec![]);
    let mut pc = TestPc::new(Runner::Panics);
    pc.source = Some(source);
    let watcher = Watcher {
        open_after: Some((40, "Searching NVIDIA (", gate)),
        ..Watcher::default()
    };
    let c = connect_to(Arc::new(pc), false, watcher.clone()).await;
    ok(&c, names::LIST_UPDATES, json!({}), "updates").await;
    let m = watcher.take();
    assert!(m.len() >= 40);
    let waiting = m.iter().filter(|m| m.starts_with("Searching NVIDIA ("));
    assert!(waiting.count() > 20, "{m:?}");
}

#[tokio::test]
async fn progress_goes_out_before_the_result() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    tokio::spawn(async move {
        let server = DetentMcp::new(Arc::new(fake()), false);
        let _ = server.serve(server_io).await.unwrap().waiting().await;
    });
    let (r, mut w) = tokio::io::split(client_io);
    let mut lines = BufReader::new(r).lines();
    for m in [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "test", "version": "1"}}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "list_updates", "arguments": {}, "_meta": {"progressToken": "p"}}}),
        // No token, no progress.
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
            "name": "list_updates", "arguments": {}}}),
    ] {
        // One call at a time.
        if m["id"] == 3 {
            let mut progress = 0;
            loop {
                let line = lines.next_line().await.unwrap().unwrap();
                let got: Value = serde_json::from_str(&line).unwrap();
                if got["method"] == "notifications/progress" {
                    assert_eq!(got["params"]["progressToken"], "p");
                    progress += 1;
                } else if got["id"] == 2 {
                    break;
                }
            }
            assert!(progress >= 2, "{progress}");
        }
        w.write_all(format!("{m}\n").as_bytes()).await.unwrap();
    }
    let line = lines.next_line().await.unwrap().unwrap();
    let got: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(got["id"], 3, "nothing between the two results");
}

fn request(name: &'static str, args: Value) -> ClientRequest {
    let Value::Object(map) = args else {
        panic!("arguments must be an object")
    };
    ClientRequest::CallToolRequest(CallToolRequest::new(
        CallToolRequestParams::new(name).with_arguments(map),
    ))
}

#[tokio::test]
async fn cancelling_a_search_stops_its_sources() {
    let (source, _gate, mut said) = slow_source(vec![]);
    let mut pc = TestPc::new(Runner::Panics);
    pc.source = Some(source);
    // Its runner panics: a cancelled install never gets as far as the helper.
    let c = connect_to(Arc::new(pc), true, ()).await;
    for (name, args) in [
        (names::LIST_UPDATES, json!({})),
        (names::PLAN_INSTALL, json!({"all": true})),
        (names::INSTALL_UPDATES, json!({"all": true})),
    ] {
        let h = c
            .send_cancellable_request(request(name, args), PeerRequestOptions::no_options())
            .await
            .unwrap();
        assert_eq!(said.recv().await, Some("started"), "{name}");
        h.cancel(None).await.unwrap();
        assert_eq!(said.recv().await, Some("stopped"), "{name}");
    }
    ok(&c, names::SCAN, json!({}), "scan").await;
    c.cancel().await.unwrap();
}

#[tokio::test]
async fn cancelling_an_install_does_not_abandon_it() {
    let gate = Arc::new(tokio::sync::Mutex::new(()));
    let closed = gate.clone().lock_owned().await;
    let watcher = Watcher::default();
    let pc = Arc::new(TestPc::new(Runner::Waits(gate)));
    let c = connect_to(pc.clone(), true, watcher.clone()).await;
    // Searched already, so the call goes straight to the confirmation.
    ok(&c, names::LIST_UPDATES, json!({}), "updates").await;
    let args = json!({"all": true});
    let h = c
        .send_cancellable_request(
            request(names::INSTALL_UPDATES, args.clone()),
            PeerRequestOptions::no_options(),
        )
        .await
        .unwrap();
    // A round trip, so the install is under way.
    ok(&c, names::SCAN, json!({}), "scan").await;
    h.cancel(None).await.unwrap();
    // It still runs. A preview doesn't have to wait for it.
    ok(&c, names::PLAN_INSTALL, args.clone(), "plan").await;
    let m = fails(&c, names::UNDO_LAST, json!({}), "error").await;
    assert!(m.contains("is running"), "{m}");
    drop(closed);
    while pc.journal().unwrap().entries.len() < 2 {
        ok(&c, names::SCAN, json!({}), "scan").await;
    }
    c.cancel().await.unwrap();
}
