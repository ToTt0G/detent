//! End-to-end tests on Linux: the real server and the real `detent-ipc`
//! client over Unix socket pairs, with `--fake` services and a scripted
//! confirmation window.

#![allow(clippy::unwrap_used)]

use std::{
    collections::VecDeque,
    io,
    os::unix::net::UnixStream,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use detent_core::{
    batch::{Selection, SkipSet, plan},
    fake::{FakeConfig, FakeScenario},
    journal::{EntryKind, ItemOutcome},
    pipeline::ItemState,
    policy::{self, Blocklist, OfferedUpdate, PolicyOptions},
    runner::{BatchEvent, Control},
    source::BatchRunner,
};
use detent_ipc::{
    ClientKind, ClientMessage, ErrorCode, Hello, HelperMessage, HelperStatus, Request, Response,
    client::{ClientError, Connector, HelperClient, install_item},
    pipe::Stream,
    read_frame, write_frame,
};
use futures::StreamExt;

use super::{Helper, ServerConn};
use crate::{
    confirm::{Action, Confirmation, Confirmer},
    journal_store::JournalStore,
    preflight::{FactSource, Facts},
    services::{Platform, ProcessBatchLock, Services},
};

impl ServerConn for UnixStream {
    // Subscribers never send anything after `Subscribe`, so reading (and
    // discarding) a byte is a fine probe here.
    fn is_alive(&mut self) -> bool {
        use std::io::Read as _;
        let mut b = [0u8; 1];
        if self.set_nonblocking(true).is_err() {
            return false;
        }
        let r = self.read(&mut b);
        let _ = self.set_nonblocking(false);
        match r {
            Ok(0) => false,
            Ok(_) => true,
            Err(e) => e.kind() == io::ErrorKind::WouldBlock,
        }
    }
}

/// Answers confirmations from a script and records what was shown.
#[derive(Default)]
struct Script {
    answers: Mutex<VecDeque<bool>>,
    shown: Mutex<Vec<Confirmation>>,
}

impl Script {
    fn answers(a: &[bool]) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(a.iter().copied().collect()),
            shown: Mutex::default(),
        })
    }
    fn shown(&self) -> Vec<Confirmation> {
        self.shown.lock().unwrap().clone()
    }
}

impl Confirmer for Script {
    fn confirm(&self, c: &Confirmation) -> Result<bool, String> {
        self.shown.lock().unwrap().push(c.clone());
        self.answers
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| "no scripted answer".to_owned())
    }
}

struct FixedFacts(Facts);
impl FactSource for FixedFacts {
    fn gather(&self) -> Facts {
        self.0.clone()
    }
}

struct Env {
    helper: Arc<Helper>,
    script: Arc<Script>,
    dir: PathBuf,
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn env(answers: &[bool], facts: Facts) -> Env {
    let dir = std::env::temp_dir().join(format!(
        "detent-helper-e2e-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let script = Script::answers(answers);
    let svc = Services::fake(
        Platform {
            confirmer: script.clone(),
            facts: Arc::new(FixedFacts(facts)),
            batch_lock: Arc::new(ProcessBatchLock::default()),
            journal: Arc::new(JournalStore::open(dir.join("journal.json")).unwrap()),
        },
        FakeConfig::instant(),
    );
    Env {
        helper: Helper::new(svc, "test"),
        script,
        dir,
    }
}

/// Connects the ipc client to the in-process helper.
struct TestConnector(Arc<Helper>);

impl Connector for TestConnector {
    fn connect(&self) -> io::Result<Box<dyn Stream>> {
        let (a, b) = UnixStream::pair()?;
        let h = self.0.clone();
        std::thread::spawn(move || h.serve(Box::new(b)));
        Ok(Box::new(a))
    }
    fn launch(&self) -> Result<(), ClientError> {
        Err(ClientError::Launch("tests never launch".into()))
    }
}

fn client(e: &Env, kind: ClientKind) -> HelperClient {
    HelperClient::new(Arc::new(TestConnector(e.helper.clone())), kind)
}

fn offers() -> Vec<OfferedUpdate> {
    let s = FakeScenario::prototype();
    policy::evaluate_all(
        &s.devices,
        s.candidates,
        &Blocklist::default(),
        PolicyOptions::default(),
    )
    .offered
}

fn collect(
    mut handle: detent_core::source::BatchHandle,
    fut: futures::future::BoxFuture<'static, ()>,
) -> Vec<BatchEvent> {
    futures::executor::block_on(async move {
        let mut out = Vec::new();
        let ctl = handle.control.clone();
        let drive = async {
            while let Some(e) = handle.events.next().await {
                if matches!(e, BatchEvent::Idle(_)) {
                    let _ = ctl.unbounded_send(Control::Close);
                }
                let end = matches!(e, BatchEvent::Finished(_));
                out.push(e);
                if end {
                    break;
                }
            }
        };
        futures::join!(fut, drive);
        out
    })
}

fn finished_items(events: &[BatchEvent]) -> Vec<ItemState> {
    match events.last() {
        Some(BatchEvent::Finished(r)) => r.items.iter().map(|i| i.state.clone()).collect(),
        other => panic!("no Finished: {other:?}"),
    }
}

#[test]
fn full_batch_through_the_pipe_is_confirmed_journaled_and_finished() {
    let e = env(&[true], Facts::default());
    let offers = offers();
    let p = plan(&offers, &Selection::All, &SkipSet::default());
    let (fut, handle) = client(&e, ClientKind::App).run(p.clone());
    let events = collect(handle, fut);

    assert!(
        matches!(events.first(), Some(BatchEvent::Started { .. })),
        "{events:?}"
    );
    let states = finished_items(&events);
    assert_eq!(states.len(), p.items.len());
    // The prototype has one driver that fails once; everything else installs.
    let done = states
        .iter()
        .filter(|s| matches!(s, ItemState::Done { .. }))
        .count();
    assert!(done >= p.items.len() - 1, "{states:?}");
    assert!(
        events
            .iter()
            .any(|e| matches!(e, BatchEvent::RestorePoint(_)))
    );

    // The helper showed its own window listing exactly the plan.
    let shown = e.script.shown();
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].action, Action::Install);
    assert_eq!(shown[0].lines.len(), p.items.len());

    // The journal has before/after for every installed item and a restore point.
    let (items, rp, finished) = e.helper.svc.journal.read(|j| match &j.entries[0].kind {
        EntryKind::Batch(b) => (b.items.clone(), b.restore_point.clone(), b.finished_at),
        EntryKind::Rollback(_) => panic!(),
    });
    assert!(finished.is_some());
    assert!(matches!(
        rp,
        detent_core::journal::RestorePointStatus::Created { .. }
    ));
    let installed: Vec<_> = items
        .iter()
        .filter(|i| matches!(i.outcome, ItemOutcome::Installed { .. }))
        .collect();
    assert_eq!(installed.len(), done);
    assert!(
        installed
            .iter()
            .all(|i| i.after.is_some() && i.before != i.after)
    );
    assert!(matches!(e.helper.status(), HelperStatus::Idle));
}

#[test]
fn declined_confirmation_fails_items_and_retry_starts_again() {
    let e = env(&[false, true], Facts::default());
    let offers: Vec<_> = offers().into_iter().take(2).collect();
    let p = plan(&offers, &Selection::All, &SkipSet::default());
    let (fut, mut handle) = client(&e, ClientKind::Cli).run(p.clone());
    let events = futures::executor::block_on(async {
        let mut out = Vec::new();
        let ctl = handle.control.clone();
        let mut retried = false;
        let drive = async {
            while let Some(ev) = handle.events.next().await {
                match &ev {
                    BatchEvent::Idle(r) if !retried => {
                        // Everything failed with the "you chose Cancel" message.
                        assert!(r.items.iter().all(|i| matches!(&i.state,
                            ItemState::Failed { message, retryable: true, .. } if message.contains("Cancel"))));
                        retried = true;
                        let _ = ctl.unbounded_send(Control::Retry(r.items[0].id.clone()));
                    }
                    BatchEvent::Idle(_) => {
                        let _ = ctl.unbounded_send(Control::Close);
                    }
                    _ => {}
                }
                let end = matches!(ev, BatchEvent::Finished(_));
                out.push(ev);
                if end {
                    break;
                }
            }
        };
        futures::join!(fut, drive);
        out
    });
    let states = finished_items(&events);
    assert!(
        states.iter().all(|s| matches!(s, ItemState::Done { .. })),
        "{states:?}"
    );
    // Two windows: declined, then approved, both listing both drivers.
    let shown = e.script.shown();
    assert_eq!(shown.len(), 2);
    assert!(
        shown
            .iter()
            .all(|c| c.lines.len() == 2 && c.requested_by == ClientKind::Cli)
    );
    // The declined attempt left no journal entry.
    assert_eq!(e.helper.svc.journal.read(|j| j.entries.len()), 1);
}

#[test]
fn preflight_blockers_refuse_before_the_window() {
    let e = env(
        &[true],
        Facts {
            wu_service_disabled: Some(true),
            ..Facts::default()
        },
    );
    let c = client(&e, ClientKind::App);
    let offer = offers()
        .into_iter()
        .find(|o| o.candidate.source.kind() == detent_core::device::SourceKind::WindowsUpdate)
        .unwrap();
    let mut conn = raw(&e);
    let r = request(
        &mut conn,
        Request::Install {
            items: vec![install_item(&offer.candidate)],
            restore_point: true,
        },
    );
    let err = r.unwrap_err();
    assert_eq!(err.code, ErrorCode::Preflight);
    assert!(err.message.contains("Windows Update service"));
    assert!(e.script.shown().is_empty());
    assert!(matches!(c.status().unwrap(), HelperStatus::Idle));
}

fn raw(e: &Env) -> UnixStream {
    let (mut a, b) = UnixStream::pair().unwrap();
    let h = e.helper.clone();
    std::thread::spawn(move || h.serve(Box::new(b)));
    write_frame(&mut a, &ClientMessage::Hello(Hello::new(ClientKind::Cli))).unwrap();
    assert!(matches!(
        read_frame::<HelperMessage>(&mut a).unwrap(),
        Some(HelperMessage::HelloAck(_))
    ));
    a
}

fn request(conn: &mut UnixStream, body: Request) -> Result<Response, detent_ipc::IpcError> {
    write_frame(conn, &ClientMessage::Request { id: 42, body }).unwrap();
    match read_frame::<HelperMessage>(conn).unwrap() {
        Some(HelperMessage::Response { id: 42, result }) => result,
        other => panic!("{other:?}"),
    }
}

#[test]
fn handshake_is_enforced_and_bad_frames_close_the_connection() {
    let e = env(&[], Facts::default());
    // Request before Hello.
    let (mut a, b) = UnixStream::pair().unwrap();
    let h = e.helper.clone();
    std::thread::spawn(move || h.serve(Box::new(b)));
    write_frame(
        &mut a,
        &ClientMessage::Request {
            id: 1,
            body: Request::Status,
        },
    )
    .unwrap();
    match read_frame::<HelperMessage>(&mut a).unwrap() {
        Some(HelperMessage::Error(e)) => assert_eq!(e.code, ErrorCode::BadHandshake),
        other => panic!("{other:?}"),
    }
    assert!(read_frame::<HelperMessage>(&mut a).unwrap().is_none());

    // Wrong protocol version.
    let (mut a, b) = UnixStream::pair().unwrap();
    let h = e.helper.clone();
    std::thread::spawn(move || h.serve(Box::new(b)));
    let old = Hello {
        protocol: 0,
        ..Hello::new(ClientKind::App)
    };
    write_frame(&mut a, &ClientMessage::Hello(old)).unwrap();
    match read_frame::<HelperMessage>(&mut a).unwrap() {
        Some(HelperMessage::Error(e)) => assert_eq!(e.code, ErrorCode::VersionMismatch),
        other => panic!("{other:?}"),
    }

    // A request smuggling a path is malformed: error, then closed.
    let mut c = raw(&e);
    let evil = br#"{"type":"request","id":1,"body":{"request":"install","items":[{"kind":"install_pack_driver","manifest_id":"..\\evil.inf"}],"restore_point":true}}"#;
    use std::io::Write as _;
    c.write_all(&u32::try_from(evil.len()).unwrap().to_le_bytes())
        .unwrap();
    c.write_all(evil).unwrap();
    match read_frame::<HelperMessage>(&mut c).unwrap() {
        Some(HelperMessage::Error(e)) => assert_eq!(e.code, ErrorCode::Invalid),
        other => panic!("{other:?}"),
    }
    assert!(read_frame::<HelperMessage>(&mut c).unwrap().is_none());

    // Oversized header: rejected before allocating.
    let mut c = raw(&e);
    c.write_all(&u32::MAX.to_le_bytes()).unwrap();
    assert!(matches!(
        read_frame::<HelperMessage>(&mut c).unwrap(),
        Some(HelperMessage::Error(_))
    ));
    assert!(e.script.shown().is_empty());
}

#[test]
fn unknown_ids_and_empty_requests_are_refused_without_a_window() {
    let e = env(&[true], Facts::default());
    let mut c = raw(&e);
    let r = request(
        &mut c,
        Request::Install {
            items: vec![],
            restore_point: true,
        },
    );
    assert_eq!(r.unwrap_err().code, ErrorCode::Invalid);
    let r = request(
        &mut c,
        Request::Install {
            items: vec![detent_ipc::InstallItem::InstallWindowsUpdate {
                update_id: detent_core::ids::UpdateId::new("00000000-0000-4000-8000-00000000abcd")
                    .unwrap(),
            }],
            restore_point: true,
        },
    );
    assert_eq!(r.unwrap_err().code, ErrorCode::NotFound);
    assert_eq!(
        request(&mut c, Request::Cancel { item: None })
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
    assert!(e.script.shown().is_empty());
}

#[test]
fn rollback_only_for_devices_detent_changed_and_confirmed() {
    let e = env(&[true, false, true], Facts::default());
    let o = offers().into_iter().next().unwrap();
    let p = plan(
        std::slice::from_ref(&o),
        &Selection::All,
        &SkipSet::default(),
    );
    let c = client(&e, ClientKind::App);
    let (fut, handle) = c.run(p);
    let events = collect(handle, fut);
    assert!(matches!(
        finished_items(&events)[..],
        [ItemState::Done { .. }]
    ));

    // A device Detent never touched: refused, no window.
    let other = offers().into_iter().nth(1).unwrap().candidate.device;
    match c.rollback(other) {
        Err(ClientError::Helper(err)) => assert_eq!(err.code, ErrorCode::NotFound),
        r => panic!("{r:?}"),
    }
    // Declined in the window: nothing happens.
    match c.rollback(o.candidate.device.clone()) {
        Err(ClientError::Helper(err)) => assert_eq!(err.code, ErrorCode::Declined),
        r => panic!("{r:?}"),
    }
    // Approved: rolled back and journaled.
    let out = c.rollback(o.candidate.device.clone()).unwrap();
    assert_eq!(out.bound_after.and_then(|d| d.version), o.installed_version);
    let shown = e.script.shown();
    assert_eq!(shown.len(), 3);
    assert_eq!(shown[1].action, Action::Rollback);
    let undone = e
        .helper
        .svc
        .journal
        .read(|j| j.is_undone(j.entries[0].id, &o.candidate.device));
    assert!(undone);
}

#[test]
fn add_to_running_batch_is_confirmed_and_reattach_works() {
    let e = env(&[true, true], Facts::default());
    // Slow the fake down so the batch is still running when we add.
    let all = offers();
    let first = plan(&all[..1], &Selection::All, &SkipSet::default());
    let c = client(&e, ClientKind::App);
    let (fut, mut handle) = c.run(first);
    let add = all[1].clone();
    let events = futures::executor::block_on(async {
        let mut out = Vec::new();
        let ctl = handle.control.clone();
        let mut added = false;
        let drive = async {
            while let Some(ev) = handle.events.next().await {
                if let BatchEvent::Idle(r) = &ev {
                    if !added {
                        added = true;
                        // The batch is idle but open: "Add 1" enqueues through the helper.
                        let _ = ctl.unbounded_send(Control::Enqueue(Box::new(add.clone())));
                    } else if r.items.iter().all(|i| i.state.is_terminal()) && r.items.len() == 2 {
                        let _ = ctl.unbounded_send(Control::Close);
                    }
                }
                let end = matches!(ev, BatchEvent::Finished(_));
                out.push(ev);
                if end {
                    break;
                }
            }
        };
        futures::join!(fut, drive);
        out
    });
    let states = finished_items(&events);
    assert_eq!(states.len(), 2, "{events:?}");
    let shown = e.script.shown();
    assert_eq!(shown.len(), 2);
    assert_eq!(shown[1].action, Action::Add);
    assert_eq!(shown[1].lines.len(), 1);
    // Nothing to re-attach to now.
    assert!(c.attach().unwrap().is_none());
}

#[test]
fn reattach_to_a_running_batch() {
    let e = env(&[true], Facts::default());
    let all = offers();
    // An app started the batch and then died: its connections are gone.
    let mut conn = raw(&e);
    let items = all.iter().map(|o| install_item(&o.candidate)).collect();
    let r = request(
        &mut conn,
        Request::Install {
            items,
            restore_point: true,
        },
    );
    assert_eq!(r.unwrap(), Response::Accepted);
    drop(conn);
    // The restarted app re-attaches, sees Started with every item, and
    // follows the batch to the end.
    let c = client(&e, ClientKind::App);
    let deadline = Instant::now() + Duration::from_secs(5);
    let (fut, handle) = loop {
        if let Some(a) = c.attach().unwrap() {
            break a;
        }
        assert!(Instant::now() < deadline, "never running");
        std::thread::sleep(Duration::from_millis(5));
    };
    let events = collect(handle, fut);
    match &events[0] {
        BatchEvent::Started { items } => assert_eq!(items.len(), all.len()),
        other => panic!("{other:?}"),
    }
    assert_eq!(finished_items(&events).len(), all.len());
    assert!(matches!(e.helper.status(), HelperStatus::Idle));
}

#[test]
fn idle_exit_and_unwatched_batch_closing() {
    let e = env(&[true], Facts::default());
    let now = Instant::now();
    assert!(!e.helper.tick(now, Duration::from_secs(60)));
    assert!(
        e.helper
            .tick(now + Duration::from_secs(61), Duration::from_secs(60))
    );

    // A batch nobody watches is closed after the grace period.
    let mut conn = raw(&e);
    let o = offers().into_iter().next().unwrap();
    let r = request(
        &mut conn,
        Request::Install {
            items: vec![install_item(&o.candidate)],
            restore_point: false,
        },
    );
    assert_eq!(r.unwrap(), Response::Accepted);
    drop(conn);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !matches!(&e.helper.lock().phase, super::Phase::Running(r) if r.idle) {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
    let t = Instant::now();
    assert!(!e.helper.tick(t, Duration::from_secs(60)));
    assert!(
        !e.helper
            .tick(t + super::UNWATCHED_BATCH_GRACE, Duration::from_secs(60))
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while !matches!(e.helper.status(), HelperStatus::Idle) {
        assert!(Instant::now() < deadline, "batch not closed");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn second_batch_is_busy_while_one_runs() {
    let e = env(&[true], Facts::default());
    let lock = e.helper.svc.batch_lock.try_acquire();
    assert!(lock.is_some(), "the lock is free at first");
    let mut conn = raw(&e);
    let o = offers().into_iter().next().unwrap();
    let r = request(
        &mut conn,
        Request::Install {
            items: vec![install_item(&o.candidate)],
            restore_point: false,
        },
    );
    assert_eq!(r.unwrap_err().code, ErrorCode::Busy);
    drop(lock);
    assert!(e.script.shown().is_empty());
}

#[test]
fn a_whole_batch_is_undone_after_one_confirmation() {
    let e = env(&[true, true], Facts::default());
    let offers: Vec<_> = offers().into_iter().take(3).collect();
    let p = plan(&offers, &Selection::All, &SkipSet::default());
    let c = client(&e, ClientKind::Cli);
    let (fut, handle) = c.run(p);
    let states = finished_items(&collect(handle, fut));
    let done = states
        .iter()
        .filter(|s| matches!(s, ItemState::Done { .. }))
        .count();
    assert!(done >= 2, "{states:?}");
    let entry = e.helper.svc.journal.read(|j| j.entries[0].id);

    let results = c.rollback_entry(entry).unwrap();
    assert_eq!(results.len(), done);
    assert!(
        results
            .iter()
            .all(|r| matches!(r.result, detent_ipc::RollbackResult::RolledBack(_))),
        "{results:?}"
    );
    // Two windows in all: the install and ONE for the whole undo.
    let shown = e.script.shown();
    assert_eq!(shown.len(), 2);
    assert_eq!(shown[1].action, Action::Rollback);
    assert_eq!(shown[1].lines.len(), done);
    assert_eq!(shown[1].heading(), format!("Roll back {done} drivers?"));
    // Each device has its own rollback record; nothing is left to undo.
    e.helper.svc.journal.read(|j| {
        assert!(j.undo_targets(entry).is_empty());
        assert_eq!(j.entries.len(), 1 + done);
    });
    // Asking again: nothing left.
    let again = c.rollback_entry(entry).unwrap_err();
    assert!(matches!(
        again,
        ClientError::Helper(detent_ipc::IpcError {
            code: ErrorCode::NotFound,
            ..
        })
    ));
    assert_eq!(e.script.shown().len(), 2);
}

#[test]
fn a_device_that_had_no_driver_is_not_offered_for_undo() {
    let e = env(&[true, true], Facts::default());
    let offers: Vec<_> = offers().into_iter().take(3).collect();
    let p = plan(&offers, &Selection::All, &SkipSet::default());
    let c = client(&e, ClientKind::Cli);
    let (fut, handle) = c.run(p);
    let _ = collect(handle, fut);
    let entry = e.helper.svc.journal.read(|j| j.entries[0].id);
    let undoable = e.helper.svc.journal.read(|j| j.undo_targets(entry).len());
    assert!(undoable >= 2);
    // The first installed item's device had no driver before.
    let driverless = e
        .helper
        .svc
        .journal
        .update(|j| {
            let EntryKind::Batch(b) = &mut j.entries[0].kind else {
                unreachable!()
            };
            let item = b
                .items
                .iter_mut()
                .find(|i| matches!(i.outcome, ItemOutcome::Installed { .. }))
                .unwrap();
            item.before = None;
            item.device.clone()
        })
        .unwrap();

    let results = c.rollback_entry(entry).unwrap();
    assert_eq!(results.len(), undoable);
    let (no_prev, rolled): (Vec<_>, Vec<_>) = results
        .iter()
        .partition(|r| r.device_instance_id == driverless);
    assert!(matches!(
        &no_prev[0].result,
        detent_ipc::RollbackResult::Failed { message } if message.contains("had no driver before")
    ));
    assert!(
        rolled
            .iter()
            .all(|r| matches!(r.result, detent_ipc::RollbackResult::RolledBack(_)))
    );
    // The window listed only what can be undone.
    let shown = e.script.shown();
    assert_eq!(shown[1].lines.len(), undoable - 1);

    // Asking again: only the driverless device is left; no window, a
    // plain explanation (for the entry and for the device alone).
    let one = c.rollback(driverless.clone()).unwrap_err();
    assert!(
        matches!(
            &one,
            ClientError::Helper(detent_ipc::IpcError {
                code: ErrorCode::Policy,
                ..
            })
        ),
        "{one:?}"
    );
    let again = c.rollback_entry(entry).unwrap_err();
    assert!(
        matches!(&again, ClientError::Helper(detent_ipc::IpcError { code: ErrorCode::Policy, message })
            if message.contains("Device Manager")),
        "{again:?}"
    );
    assert_eq!(e.script.shown().len(), 2);
}

// ------------------------------------------------- pack folders and backups

#[test]
fn a_new_driver_server_is_confirmed_a_new_token_and_clearing_are_not() {
    use detent_ipc::DepotLogin;
    let e = env(&[false, true], Facts::default());
    let c = client(&e, ClientKind::Cli);
    let login = |url: &str, token: &str| {
        Some(DepotLogin {
            url: url.into(),
            token: token.into(),
        })
    };
    // Declined: nothing stored.
    let r = c.set_depot(login("https://Depot/", "t1"));
    assert!(
        matches!(r, Err(ClientError::Helper(ref x)) if x.code == ErrorCode::Declined),
        "{r:?}"
    );
    assert_eq!(e.helper.svc.depot.url(), None);
    // Approved: stored in canonical form; the window named the server.
    assert_eq!(
        c.set_depot(login("https://Depot/", "t1"))
            .unwrap()
            .as_deref(),
        Some("https://depot:443")
    );
    let shown = e.script.shown();
    assert_eq!(shown[1].action, Action::TrustDepot);
    assert_eq!(shown[1].lines[0].device.as_str(), "https://depot:443");
    assert!(shown[1].body().contains("command line"));
    // Pairing again with the same server: no window.
    c.set_depot(login("https://depot", "t2")).unwrap();
    assert_eq!(e.script.shown().len(), 2);
    // Bad addresses and tokens are refused before any window.
    for (url, token) in [
        ("https://depot/v1", "t"),
        ("http://depot", "t"),
        ("ftp://depot", "t"),
        ("https://user@depot", "t"),
        ("https://other", "bad token"),
    ] {
        let r = c.set_depot(login(url, token));
        assert!(
            matches!(r, Err(ClientError::Helper(ref x)) if x.code == ErrorCode::Invalid),
            "{url}: {r:?}"
        );
    }
    assert_eq!(e.script.shown().len(), 2);
    // Clearing: no window.
    assert_eq!(c.set_depot(None).unwrap(), None);
    assert_eq!(e.helper.svc.depot.url(), None);
    assert_eq!(e.script.shown().len(), 2);
}

#[test]
fn adding_pack_folders_is_confirmed_removing_is_not() {
    let e = env(&[false, true], Facts::default());
    let c = client(&e, ClientKind::App);
    // Declined: the list stays empty.
    let r = c.set_pack_folders(vec![r"C:\SDIO".into()]);
    assert!(
        matches!(r, Err(ClientError::Helper(ref x)) if x.code == ErrorCode::Declined),
        "{r:?}"
    );
    assert!(e.helper.svc.pack_folders.folders().is_empty());
    // Approved: kept (cleaned), the window listed the folder.
    let kept = c
        .set_pack_folders(vec![r"C:\SDIO\".into(), r"d:\packs".into()])
        .unwrap();
    assert_eq!(kept, [r"C:\SDIO", r"d:\packs"]);
    let shown = e.script.shown();
    assert_eq!(shown[1].action, Action::TrustFolders);
    assert_eq!(shown[1].lines.len(), 2);
    // Taking one off (same folder, other case): no window.
    assert_eq!(
        c.set_pack_folders(vec![r"c:\sdio".into()]).unwrap(),
        [r"c:\sdio"]
    );
    assert_eq!(e.script.shown().len(), 2);
    // Network and relative paths are refused before any window.
    let r = c.set_pack_folders(vec![r"\\nas\SDIO".into()]);
    assert!(
        matches!(r, Err(ClientError::Helper(ref x)) if x.code == ErrorCode::Invalid),
        "{r:?}"
    );
    assert_eq!(e.script.shown().len(), 2);
}

#[test]
fn subscriber_count_is_bounded() {
    let e = env(&[], Facts::default());
    let mut conns = Vec::new();
    for _ in 0..super::MAX_SUBSCRIBERS {
        let mut c = raw(&e);
        assert_eq!(
            request(&mut c, Request::Subscribe),
            Ok(Response::Subscribed)
        );
        conns.push(c);
    }
    let mut extra = raw(&e);
    assert_eq!(
        request(&mut extra, Request::Subscribe).unwrap_err().code,
        ErrorCode::Busy
    );
    drop(conns);
}

#[test]
fn the_fake_helper_has_no_backups() {
    let e = env(&[], Facts::default());
    let r = client(&e, ClientKind::App).backup();
    assert!(
        matches!(r, Err(ClientError::Helper(ref x)) if x.code == ErrorCode::NotFound),
        "{r:?}"
    );
}

mod restore {
    use std::sync::Arc;

    use detent_core::{
        device::{Device, InstalledDriver, SignerClass},
        ids::DeviceInstanceId,
        journal::{EntryKind, ItemOutcome, RollbackMethod, Timestamp},
        source::Failure,
    };
    use detent_ipc::{
        ClientKind, ErrorCode, RollbackResult,
        client::ClientError,
        files::{BACKUP_MANIFEST, BACKUPS_DIR, BackedUpDriver, BackupId, BackupManifest},
    };
    use detent_wu::{
        helper::{PackageInstall, PackageKind},
        inf::PackageMembers,
    };
    use futures::{FutureExt, future::BoxFuture};

    use super::{client, env};
    use crate::{
        backup::{Backups, DriverStore},
        confirm::Action,
        packages::PackageOps,
        preflight::Facts,
    };

    struct NoStore;
    impl DriverStore for NoStore {
        fn package_inf(&self, _: &str) -> BoxFuture<'static, Result<std::path::PathBuf, Failure>> {
            async {
                Err(Failure::new(
                    detent_core::source::FailureKind::Other,
                    "x",
                    false,
                ))
            }
            .boxed()
        }
    }

    /// Installs by making the device report the backed-up driver.
    struct FakeOps {
        device: Device,
        installed: InstalledDriver,
        signer: SignerClass,
        calls: std::sync::Mutex<Vec<(std::path::PathBuf, PackageKind)>>,
    }
    impl PackageOps for FakeOps {
        fn members(&self, inf: &std::path::Path) -> Result<PackageMembers, String> {
            assert!(
                inf.is_file(),
                "the staged copy is checked: {}",
                inf.display()
            );
            Ok(PackageMembers {
                catalog: inf.with_file_name("vendor.cat"),
                members: vec![inf.to_owned()],
                unused: Vec::new(),
                missing: Vec::new(),
            })
        }
        fn verify_signature(
            &self,
            _: std::path::PathBuf,
            _: Vec<std::path::PathBuf>,
        ) -> BoxFuture<'static, Result<SignerClass, Failure>> {
            let s = self.signer;
            async move { Ok(s) }.boxed()
        }
        fn install(
            &self,
            inf: std::path::PathBuf,
            _: DeviceInstanceId,
            kind: PackageKind,
        ) -> BoxFuture<'static, Result<PackageInstall, Failure>> {
            self.calls.lock().unwrap().push((inf, kind));
            let mut d = self.device.clone();
            d.installed = Some(self.installed.clone());
            async move {
                Ok(PackageInstall {
                    reboot_required: false,
                    device_after: Some(d),
                })
            }
            .boxed()
        }
    }

    fn setup(
        e: &mut super::Env,
        signer: SignerClass,
    ) -> (BackupId, Arc<FakeOps>, InstalledDriver, Device) {
        let device = detent_core::fake::FakeScenario::prototype()
            .devices
            .into_iter()
            .find(|d| d.installed.is_some())
            .unwrap();
        let mut old = device.installed.clone().unwrap();
        old.inf_name = "oem5.inf".into();
        old.version = "0.0.0.1".parse().ok();
        let id = BackupId::at(Timestamp(1_798_000_000));
        let data = e.dir.join("data");
        let pkg = data.join(BACKUPS_DIR).join(id.as_str()).join("oem5");
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::write(pkg.join("vendor.inf"), "[Version]").unwrap();
        let m = BackupManifest {
            version: 1,
            id: id.clone(),
            at: Timestamp(1_798_000_000),
            drivers: vec![BackedUpDriver {
                device: device.instance_id.clone(),
                device_name: device.name.clone(),
                driver: old.clone(),
                extension: false,
                folder: "oem5".into(),
                inf_file: "vendor.inf".into(),
                bytes: 9,
            }],
            skipped: Vec::new(),
        };
        std::fs::write(
            data.join(BACKUPS_DIR)
                .join(id.as_str())
                .join(BACKUP_MANIFEST),
            serde_json::to_string(&m).unwrap(),
        )
        .unwrap();
        let ops = Arc::new(FakeOps {
            device: device.clone(),
            installed: old.clone(),
            signer,
            calls: std::sync::Mutex::default(),
        });
        let helper = Arc::get_mut(&mut e.helper).unwrap();
        helper.svc.backups = Some(Arc::new(Backups {
            data_dir: data,
            staging: e.dir.join("staging"),
            store: Arc::new(NoStore),
            ops: ops.clone(),
        }));
        (id, ops, old, device)
    }

    #[test]
    fn a_restore_is_confirmed_checked_installed_and_journaled() {
        let mut e = env(&[true], Facts::default());
        let (id, ops, old, device) = setup(&mut e, SignerClass::Whql);
        let results = client(&e, ClientKind::App).restore_backup(id).unwrap();
        assert_eq!(results.len(), 1);
        let RollbackResult::RolledBack(o) = &results[0].result else {
            panic!("{results:?}")
        };
        assert_eq!(o.method, RollbackMethod::FromBackup);
        assert_eq!(o.bound_after.as_ref(), Some(&old));
        let shown = e.script.shown();
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0].action, Action::RestoreBackup);
        assert!(shown[0].restore_point);
        // Installed from the staging copy, as a function driver.
        let calls = ops.calls.lock().unwrap();
        assert!(calls[0].0.starts_with(e.dir.join("staging")), "{calls:?}");
        assert_eq!(calls[0].1, PackageKind::FunctionDriver);
        // Journaled as a batch, so History can undo it.
        let last = e
            .helper
            .svc
            .journal
            .read(|j| j.entries.last().cloned())
            .unwrap();
        let EntryKind::Batch(b) = last.kind else {
            panic!("{last:?}")
        };
        assert_eq!(b.items[0].device, device.instance_id);
        assert_eq!(b.items[0].before, device.installed);
        assert!(matches!(b.items[0].outcome, ItemOutcome::Installed { .. }));
    }

    #[test]
    fn an_unsigned_or_non_microsoft_backup_is_not_installed_and_staging_cleaned() {
        for signer in [SignerClass::Unsigned, SignerClass::Authenticode] {
            let mut e = env(&[true], Facts::default());
            let (id, ops, _, _) = setup(&mut e, signer);
            let results = client(&e, ClientKind::App).restore_backup(id).unwrap();
            assert!(
                matches!(&results[0].result, RollbackResult::Failed { message } if message.contains("not signed")),
                "{signer:?}: {results:?}"
            );
            assert!(ops.calls.lock().unwrap().is_empty());
            // Staged restore folder must be removed on failure too.
            let leftover = std::fs::read_dir(e.dir.join("staging"))
                .map(Iterator::count)
                .unwrap_or(0);
            assert_eq!(leftover, 0, "staging leaked after failed restore");
        }
    }

    #[test]
    fn restore_runs_preflight_and_cleans_staging() {
        // Low battery blocks restore before any confirmation window.
        let mut e = env(
            &[true],
            Facts {
                power: Some(crate::preflight::Power {
                    on_ac: false,
                    battery_percent: Some(5),
                }),
                ..Facts::default()
            },
        );
        let (id, ops, _, _) = setup(&mut e, SignerClass::Whql);
        let r = client(&e, ClientKind::App).restore_backup(id);
        assert!(
            matches!(r, Err(ClientError::Helper(ref x)) if x.code == ErrorCode::Preflight),
            "{r:?}"
        );
        assert!(e.script.shown().is_empty());
        assert!(ops.calls.lock().unwrap().is_empty());

        // Successful restore also removes its staged folder afterwards.
        let mut e = env(&[true], Facts::default());
        let (id, _, _, _) = setup(&mut e, SignerClass::Whql);
        let results = client(&e, ClientKind::App).restore_backup(id).unwrap();
        assert!(matches!(results[0].result, RollbackResult::RolledBack(_)));
        let leftover = std::fs::read_dir(e.dir.join("staging"))
            .map(Iterator::count)
            .unwrap_or(0);
        assert_eq!(leftover, 0, "staging leaked after successful restore");
    }

    #[test]
    fn a_declined_restore_changes_nothing() {
        let mut e = env(&[false], Facts::default());
        let (id, ops, _, _) = setup(&mut e, SignerClass::Whql);
        let r = client(&e, ClientKind::App).restore_backup(id);
        assert!(
            matches!(r, Err(ClientError::Helper(ref x)) if x.code == ErrorCode::Declined),
            "{r:?}"
        );
        assert!(ops.calls.lock().unwrap().is_empty());
        assert!(!e.dir.join("staging").exists());
    }
}

/// Reads `h`'s events until `stop` matches one (inclusive).
fn events_until(
    h: &mut detent_core::source::BatchHandle,
    mut stop: impl FnMut(&BatchEvent) -> bool,
) -> Vec<BatchEvent> {
    let mut out = Vec::new();
    loop {
        let ev = futures::executor::block_on(h.events.next()).expect("events ended early");
        let end = stop(&ev);
        out.push(ev);
        if end {
            return out;
        }
    }
}

/// REVIEW round 2 (ipc `Session`): the app closes a finished batch and at
/// once installs a skipped driver. The new session's `Install` may join the
/// old batch before the old session's close reaches the helper; closing
/// must not cancel the item just added.
#[test]
fn closing_an_old_session_never_cancels_a_new_one() {
    let e = env(&[true, true], Facts::default());
    let all = offers();
    let c = client(&e, ClientKind::App);
    let (fut_a, mut a) = c.run(plan(&all[..1], &Selection::All, &SkipSet::default()));
    let ta = std::thread::spawn(move || futures::executor::block_on(fut_a));
    events_until(&mut a, |ev| matches!(ev, BatchEvent::Idle(_)));

    // The new session starts while the old batch is still open (idle).
    let (fut_b, mut b) = c.run(plan(&all[1..2], &Selection::All, &SkipSet::default()));
    let tb = std::thread::spawn(move || futures::executor::block_on(fut_b));
    events_until(&mut b, |ev| matches!(ev, BatchEvent::Started { .. }));
    // Now the old session closes.
    let _ = a.control.unbounded_send(Control::Close);

    let want = all[1].candidate.id.clone();
    let ctl_b = b.control.clone();
    let b_events = events_until(&mut b, |ev| {
        if let BatchEvent::Idle(r) = ev
            && r.items.iter().all(|i| i.state.is_terminal())
        {
            let _ = ctl_b.unbounded_send(Control::Close);
        }
        matches!(ev, BatchEvent::Finished(_))
    });
    let Some(BatchEvent::Finished(r)) = b_events.last() else {
        panic!("{b_events:?}");
    };
    let mine = r.items.iter().find(|i| i.id == want).expect("B's item");
    assert!(
        matches!(mine.state, ItemState::Done { .. }),
        "the new session's item was {:?}",
        mine.state
    );
    events_until(&mut a, |ev| matches!(ev, BatchEvent::Finished(_)));
    ta.join().unwrap();
    tb.join().unwrap();
    assert!(matches!(e.helper.status(), HelperStatus::Idle));
}

#[test]
fn an_install_while_a_batch_closes_waits_for_the_next_batch() {
    let e = env(&[true, true], Facts::default());
    let all = offers();
    let mut conn = raw(&e);
    let r = request(
        &mut conn,
        Request::Install {
            items: vec![install_item(&all[0].candidate)],
            restore_point: false,
        },
    );
    assert_eq!(r.unwrap(), Response::Accepted);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !matches!(&e.helper.lock().phase, super::Phase::Running(r) if r.idle) {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
    // Closing (as if `Close` had just arrived): no item joins it, and no
    // window is shown for one.
    if let super::Phase::Running(r) = &mut e.helper.lock().phase {
        r.closing = true;
    }
    let add = Request::Install {
        items: vec![install_item(&all[1].candidate)],
        restore_point: false,
    };
    assert_eq!(
        request(&mut conn, add.clone()).unwrap_err().code,
        ErrorCode::Busy
    );
    assert_eq!(e.script.shown().len(), 1);
    // Close ends it; then the install starts a batch of its own.
    assert_eq!(
        request(&mut conn, Request::Close).unwrap(),
        Response::Cancelled
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while !matches!(e.helper.status(), HelperStatus::Idle) {
        assert!(Instant::now() < deadline, "batch not closed");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(request(&mut conn, add).unwrap(), Response::Accepted);
    assert_eq!(e.script.shown()[1].action, Action::Install);
    // Close on no batch: NotFound.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match request(&mut conn, Request::Close) {
            Err(err) if err.code == ErrorCode::NotFound => break,
            _ => {}
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
}
