//! The helper's server: connections, dispatch, the running batch, events.
//!
//! Transport-agnostic: [`Helper::serve`] takes any [`ServerConn`] (a named
//! pipe instance on Windows, a socket pair in tests) after the transport has
//! checked who the client is (`sys::pipe_server`).
//!
//! # Connections (THREAT_MODEL T1, T8)
//!
//! - The first frame must be `Hello` with our protocol version; anything else
//!   gets an `Error` frame and the connection closes.
//! - A malformed or oversized frame closes that connection only.
//! - `Subscribe` turns the connection into a one-way event stream; the
//!   helper stops reading it. Each subscriber has its own writer thread and a
//!   bounded queue: a client that stops reading is dropped, never the batch.
//!   Subscriptions end after the batch's `Finished` event, when a pending
//!   install is declined or refused, or after [`IDLE_SUBSCRIPTION_TTL`] with
//!   nothing to report.
//!
//! # Requests
//!
//! | Request | Idle | Confirming | Running |
//! |---|---|---|---|
//! | `Install` | resolve → preflight → **confirm** → start batch | `Busy` | items in the batch: retry; new ones: resolve → **confirm** → add |
//! | `Rollback` | journal target → **confirm** → `DiRollbackDriver` → journal | `Busy` | `Busy` |
//! | `CreateRestorePoint` | create | `Busy` | `Busy` |
//! | `Cancel` | `NotFound` | `Busy` | cancel batch / take one item out |
//! | `Status`, `Subscribe` | always | always | always |
//!
//! Every confirmation is the helper's own window ([`crate::confirm`]).
//! The caller's ids are resolved and policy-checked by [`crate::resolve`] and
//! re-checked before every install by [`crate::checked::CheckedInstaller`].
//!
//! # Lifetime
//!
//! A batch that is idle (everything finished or failed) with nobody
//! subscribed for [`UNWATCHED_BATCH_GRACE`] is closed, giving an app that
//! restarted time to re-attach. [`Helper::tick`] reports when the helper has
//! had nothing to do for the idle timeout, and `main` exits.

use std::{
    io::{Read, Write},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, SyncSender, TrySendError},
    },
    thread,
    time::{Duration, Instant},
};

use detent_core::{
    batch::{self, Selection, SkipSet},
    ids::{CandidateId, DeviceInstanceId},
    journal::{BatchRecord, RestorePointStatus, RollbackMethod, RollbackRecord, Timestamp},
    pipeline::{ItemState, ItemView},
    policy::OfferedUpdate,
    runner::{BatchEvent, Control, LocalRunner, RunnerOptions},
    source::BatchRunner,
};
use detent_ipc::{
    ClientKind, ClientMessage, ErrorCode, HelperEvent, HelperMessage, HelperStatus, InstallItem,
    IpcError, Request, Response, accept_hello, read_frame, write_frame,
};
use futures::{StreamExt, channel::mpsc::UnboundedSender};

use crate::{
    checked::CheckedInstaller,
    confirm::{Action, Confirmation, Line},
    preflight,
    resolve::{self, Resolver},
    services::{BatchGuard, Services},
};

/// A connection the transport has accepted and vetted.
pub trait ServerConn: Read + Write + Send {
    /// Whether the client is still connected (checked between events).
    fn is_alive(&mut self) -> bool;
}

/// Events queued per subscriber before it is considered stuck and dropped.
pub const SUBSCRIBER_QUEUE: usize = 4096;
/// How long a subscription made while idle waits for a batch.
pub const IDLE_SUBSCRIPTION_TTL: Duration = Duration::from_secs(30);
/// How long an idle batch waits for someone to re-attach before closing.
pub const UNWATCHED_BATCH_GRACE: Duration = Duration::from_secs(120);
/// Most items one request may name.
pub const MAX_ITEMS: usize = 1000;
const LIVENESS_INTERVAL: Duration = Duration::from_secs(2);

fn err(code: ErrorCode, message: impl Into<String>) -> IpcError {
    IpcError {
        code,
        message: message.into(),
    }
}

fn busy() -> IpcError {
    err(
        ErrorCode::Busy,
        "Detent's helper is busy with another request; try again when it finishes.",
    )
}

struct Sub {
    tx: SyncSender<HelperMessage>,
    alive: Arc<AtomicBool>,
    since: Instant,
}

struct Running {
    control: UnboundedSender<Control>,
    items: Vec<ItemView>,
    offers: Vec<OfferedUpdate>,
    /// Everything is terminal (`BatchEvent::Idle` seen).
    idle: bool,
    /// An `Install` that adds items is showing its window.
    adding: bool,
    _guard: BatchGuard,
}

enum Phase {
    Idle,
    /// The confirmation window for a new batch or a rollback is open.
    Confirming,
    Running(Running),
    /// A rollback or a standalone restore point is in progress.
    Working,
}

struct State {
    phase: Phase,
    subs: Vec<Sub>,
    connections: usize,
    last_activity: Instant,
    unwatched_since: Option<Instant>,
}

/// The helper.
pub struct Helper {
    svc: Services,
    version: String,
    state: Mutex<State>,
}

impl std::fmt::Debug for Helper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Helper")
            .field("svc", &self.svc)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

struct ConnCount(Arc<Helper>);

impl Drop for ConnCount {
    fn drop(&mut self) {
        let mut s = self.0.lock();
        s.connections = s.connections.saturating_sub(1);
        s.last_activity = Instant::now();
    }
}

impl Helper {
    /// A helper over `svc`, reporting `version` in the handshake.
    #[must_use]
    pub fn new(svc: Services, version: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            svc,
            version: version.into(),
            state: Mutex::new(State {
                phase: Phase::Idle,
                subs: Vec::new(),
                connections: 0,
                last_activity: Instant::now(),
                unwatched_since: None,
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Serves one connection until it closes. Blocks; run it on its own thread.
    pub fn serve(self: &Arc<Self>, mut conn: Box<dyn ServerConn>) {
        {
            let mut s = self.lock();
            s.connections += 1;
            s.last_activity = Instant::now();
        }
        let _count = ConnCount(self.clone());

        let client = match read_frame::<ClientMessage>(&mut conn) {
            Ok(Some(ClientMessage::Hello(h))) => match accept_hello(&h, &self.version) {
                Ok(ack) => {
                    if write_frame(&mut conn, &HelperMessage::HelloAck(ack)).is_err() {
                        return;
                    }
                    h.client
                }
                Err(e) => {
                    let _ = write_frame(&mut conn, &HelperMessage::Error(e));
                    return;
                }
            },
            Ok(Some(ClientMessage::Request { .. })) => {
                let e = err(ErrorCode::BadHandshake, "Hello must come first");
                let _ = write_frame(&mut conn, &HelperMessage::Error(e));
                return;
            }
            Ok(None) => return,
            Err(e) => {
                let _ = write_frame(
                    &mut conn,
                    &HelperMessage::Error(err(ErrorCode::Invalid, e.to_string())),
                );
                return;
            }
        };

        loop {
            let msg = match read_frame::<ClientMessage>(&mut conn) {
                Ok(Some(m)) => m,
                Ok(None) => return,
                Err(e) => {
                    let e = err(ErrorCode::Invalid, e.to_string());
                    let _ = write_frame(&mut conn, &HelperMessage::Error(e));
                    return;
                }
            };
            self.lock().last_activity = Instant::now();
            match msg {
                ClientMessage::Hello(_) => {
                    let e = err(ErrorCode::BadHandshake, "Hello came twice");
                    let _ = write_frame(&mut conn, &HelperMessage::Error(e));
                    return;
                }
                ClientMessage::Request {
                    id,
                    body: Request::Subscribe,
                } => {
                    let ok = HelperMessage::Response {
                        id,
                        result: Ok(Response::Subscribed),
                    };
                    if write_frame(&mut conn, &ok).is_ok() {
                        self.subscribe(conn);
                    }
                    return;
                }
                ClientMessage::Request { id, body } => {
                    let result = self.handle(body, client);
                    if let Err(e) = &result {
                        crate::log::line(format!("request {id} from {client:?}: {e}"));
                    }
                    let reply = HelperMessage::Response { id, result };
                    if write_frame(&mut conn, &reply).is_err() {
                        return;
                    }
                }
            }
        }
    }

    fn subscribe(self: &Arc<Self>, mut conn: Box<dyn ServerConn>) {
        let (tx, rx) = mpsc::sync_channel::<HelperMessage>(SUBSCRIBER_QUEUE);
        let alive = Arc::new(AtomicBool::new(true));
        let flag = alive.clone();
        let spawned = thread::Builder::new()
            .name("detent-subscriber".into())
            .spawn(move || {
                loop {
                    match rx.recv_timeout(LIVENESS_INTERVAL) {
                        Ok(m) => {
                            if write_frame(&mut conn, &m).is_err() {
                                break;
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            if !conn.is_alive() {
                                break;
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
                flag.store(false, Ordering::SeqCst);
            });
        if spawned.is_err() {
            return;
        }
        self.lock().subs.push(Sub {
            tx,
            alive,
            since: Instant::now(),
        });
    }

    fn broadcast(s: &mut State, msg: &HelperMessage) {
        s.subs.retain(|sub| {
            if !sub.alive.load(Ordering::SeqCst) {
                return false;
            }
            match sub.tx.try_send(msg.clone()) {
                Ok(()) => true,
                Err(TrySendError::Full(_)) => {
                    crate::log::line("a subscriber stopped reading; dropping it");
                    false
                }
                Err(TrySendError::Disconnected(_)) => false,
            }
        });
    }

    /// Back to idle after a refused or declined request: end subscriptions
    /// that were waiting for a batch that will not come.
    fn back_to_idle(&self) {
        let mut s = self.lock();
        s.phase = Phase::Idle;
        s.subs.clear();
        s.last_activity = Instant::now();
    }

    /// One request.
    pub fn handle(
        self: &Arc<Self>,
        req: Request,
        client: ClientKind,
    ) -> Result<Response, IpcError> {
        match req {
            Request::Status => Ok(Response::Status(self.status())),
            Request::Subscribe => Err(err(
                ErrorCode::Invalid,
                "Subscribe is handled by the connection",
            )),
            Request::Cancel { item } => self.cancel(item),
            Request::CreateRestorePoint => self.restore_point(),
            Request::Rollback { device_instance_id } => self.rollback(&device_instance_id, client),
            Request::Install {
                items,
                restore_point,
            } => self.install(items, restore_point, client),
        }
    }

    /// What the helper is doing.
    #[must_use]
    pub fn status(&self) -> HelperStatus {
        match &self.lock().phase {
            Phase::Idle => HelperStatus::Idle,
            Phase::Confirming => HelperStatus::AwaitingConfirmation,
            Phase::Running(r) => HelperStatus::Running {
                items: r.items.clone(),
            },
            Phase::Working => HelperStatus::Running { items: Vec::new() },
        }
    }

    fn cancel(&self, item: Option<CandidateId>) -> Result<Response, IpcError> {
        let s = self.lock();
        match &s.phase {
            Phase::Running(r) => {
                let c = item.map_or(Control::Cancel, Control::Dequeue);
                r.control
                    .unbounded_send(c)
                    .map_err(|_| err(ErrorCode::NotFound, "The batch has already finished."))?;
                Ok(Response::Cancelled)
            }
            Phase::Idle => Err(err(ErrorCode::NotFound, "No batch is running.")),
            Phase::Confirming | Phase::Working => Err(busy()),
        }
    }

    /// Moves Idle → `to`, or fails with `Busy`.
    fn claim(&self, to: Phase) -> Result<(), IpcError> {
        let mut s = self.lock();
        if !matches!(s.phase, Phase::Idle) {
            return Err(busy());
        }
        s.phase = to;
        Ok(())
    }

    fn restore_point(&self) -> Result<Response, IpcError> {
        self.claim(Phase::Working)?;
        let r = futures::executor::block_on(
            self.svc
                .installer
                .create_restore_point(&self.svc.runner.restore_point_description),
        );
        self.back_to_idle();
        r.map(Response::RestorePoint)
            .map_err(|f| err(ErrorCode::Internal, f.message))
    }

    fn install(
        self: &Arc<Self>,
        items: Vec<InstallItem>,
        restore_point: bool,
        client: ClientKind,
    ) -> Result<Response, IpcError> {
        if items.is_empty() {
            return Err(err(ErrorCode::Invalid, "Nothing to install."));
        }
        if items.len() > MAX_ITEMS {
            return Err(err(
                ErrorCode::Invalid,
                format!("At most {MAX_ITEMS} drivers per request."),
            ));
        }
        let adding = {
            let mut guard = self.lock();
            let s = &mut *guard;
            match &mut s.phase {
                Phase::Idle => {
                    s.phase = Phase::Confirming;
                    false
                }
                Phase::Running(r) if !r.adding => {
                    r.adding = true;
                    true
                }
                _ => return Err(busy()),
            }
        };
        if adding {
            let r = self.add_to_batch(items, client);
            if let Phase::Running(run) = &mut self.lock().phase {
                run.adding = false;
            }
            r
        } else {
            let r = self.start_batch(&items, restore_point, client);
            if r.is_err() {
                self.back_to_idle();
            }
            r
        }
    }

    fn resolver(&self) -> Resolver<'_> {
        Resolver {
            inventory: self.svc.inventory.as_ref(),
            sources: &self.svc.sources,
            blocklist: &self.svc.blocklist,
            policy: self.svc.policy,
        }
    }

    fn confirm(&self, c: &Confirmation) -> Result<(), IpcError> {
        match self.svc.confirmer.confirm(c) {
            Ok(true) => Ok(()),
            Ok(false) => Err(err(
                ErrorCode::Declined,
                "You chose Cancel, so nothing was changed.",
            )),
            Err(e) => Err(err(
                ErrorCode::Internal,
                format!(
                    "Detent's confirmation window could not be shown ({e}), so nothing was changed."
                ),
            )),
        }
    }

    fn start_batch(
        self: &Arc<Self>,
        items: &[InstallItem],
        restore_point: bool,
        client: ClientKind,
    ) -> Result<Response, IpcError> {
        let guard = self.svc.batch_lock.try_acquire().ok_or_else(|| {
            err(
                ErrorCode::Busy,
                "Detent is already installing drivers on this PC (perhaps for another user).",
            )
        })?;
        let resolved =
            futures::executor::block_on(self.resolver().resolve(items)).map_err(|e| e.to_ipc())?;
        let ids = resolved
            .offers
            .iter()
            .map(|o| o.candidate.id.clone())
            .collect();
        let plan = batch::plan(&resolved.offers, &Selection::Only(ids), &SkipSet::default());
        let findings = preflight::evaluate(&self.svc.facts.gather(), &plan.items);
        if let Some(why) = preflight::blocking(&findings) {
            return Err(err(ErrorCode::Policy, why));
        }
        let rp = restore_point || plan.restore_point == batch::RestorePointRule::Required;
        self.confirm(&Confirmation::install(
            Action::Install,
            &plan.items,
            &findings,
            client,
            rp,
        ))?;

        let entry = self
            .svc
            .journal
            .update(|j| {
                j.record_batch(BatchRecord {
                    started_at: Timestamp::now(),
                    finished_at: None,
                    restore_point: RestorePointStatus::NotRequested,
                    items: Vec::new(),
                    reboot_pending: false,
                })
            })
            .map_err(|e| err(ErrorCode::Internal, format!("{e}; nothing was installed.")))?;
        let installer = Arc::new(CheckedInstaller {
            inner: self.svc.installer.clone(),
            devices: self.svc.devices.clone(),
            blocklist: self.svc.blocklist.clone(),
            policy: self.svc.policy,
            journal: self.svc.journal.clone(),
            entry,
        });
        let runner = LocalRunner::new(
            self.svc.sources.clone(),
            installer,
            RunnerOptions {
                restore_point,
                ..self.svc.runner.clone()
            },
        );
        let (fut, handle) = runner.run(plan.clone());
        {
            let mut s = self.lock();
            s.phase = Phase::Running(Running {
                control: handle.control,
                items: plan
                    .items
                    .iter()
                    .map(|o| ItemView {
                        id: o.candidate.id.clone(),
                        tier: o.tier,
                        size_bytes: o.candidate.size_bytes,
                        state: ItemState::Queued,
                        failures: 0,
                        failure_action: None,
                    })
                    .collect(),
                offers: plan.items.clone(),
                idle: false,
                adding: false,
                _guard: guard,
            });
            s.unwatched_since = None;
        }
        let me = self.clone();
        let mut events = handle.events;
        let spawned = thread::Builder::new()
            .name("detent-batch".into())
            .spawn(move || futures::executor::block_on(fut))
            .and_then(|_| {
                thread::Builder::new()
                    .name("detent-batch-events".into())
                    .spawn(move || {
                        while let Some(ev) = futures::executor::block_on(events.next()) {
                            me.on_event(entry, ev);
                        }
                    })
            });
        if let Err(e) = spawned {
            crate::log::line(format!("could not start the batch threads: {e}"));
            return Err(err(
                ErrorCode::Internal,
                "Detent's helper could not start the batch.",
            ));
        }
        crate::log::line(format!(
            "batch {entry} started for {client:?}: {} drivers",
            plan.items.len()
        ));
        Ok(Response::Accepted)
    }

    fn add_to_batch(
        &self,
        items: Vec<InstallItem>,
        client: ClientKind,
    ) -> Result<Response, IpcError> {
        let (control, existing) = match &self.lock().phase {
            Phase::Running(r) => (r.control.clone(), r.offers.clone()),
            _ => return Err(busy()),
        };
        let (retry, new): (Vec<InstallItem>, Vec<InstallItem>) = items
            .into_iter()
            .partition(|i| existing.iter().any(|o| resolve::matches(i, &o.candidate)));
        for i in &retry {
            if let Some(o) = existing.iter().find(|o| resolve::matches(i, &o.candidate)) {
                let _ = control.unbounded_send(Control::Retry(o.candidate.id.clone()));
            }
        }
        if new.is_empty() {
            return Ok(Response::Accepted);
        }
        let resolved =
            futures::executor::block_on(self.resolver().resolve(&new)).map_err(|e| e.to_ipc())?;
        if let Some(o) = resolved.offers.iter().find(|o| {
            existing.iter().any(|e| {
                e.candidate.device == o.candidate.device
                    && e.candidate.is_extension() == o.candidate.is_extension()
            })
        }) {
            return Err(err(
                ErrorCode::Policy,
                format!("{} already has a driver in this batch.", o.device_name),
            ));
        }
        let findings = preflight::evaluate(&self.svc.facts.gather(), &resolved.offers);
        if let Some(why) = preflight::blocking(&findings) {
            return Err(err(ErrorCode::Policy, why));
        }
        self.confirm(&Confirmation::install(
            Action::Add,
            &resolved.offers,
            &findings,
            client,
            false,
        ))?;
        let mut s = self.lock();
        let Phase::Running(r) = &mut s.phase else {
            return Err(err(
                ErrorCode::NotFound,
                "The batch finished before the drivers could be added.",
            ));
        };
        for o in resolved.offers {
            if r.control
                .unbounded_send(Control::Enqueue(Box::new(o.clone())))
                .is_ok()
            {
                r.offers.push(o);
            }
        }
        Ok(Response::Accepted)
    }

    fn rollback(
        &self,
        device: &DeviceInstanceId,
        client: ClientKind,
    ) -> Result<Response, IpcError> {
        self.claim(Phase::Confirming)?;
        let r = self.rollback_claimed(device, client);
        self.back_to_idle();
        r
    }

    fn rollback_claimed(
        &self,
        device: &DeviceInstanceId,
        client: ClientKind,
    ) -> Result<Response, IpcError> {
        let _guard = self.svc.batch_lock.try_acquire().ok_or_else(busy)?;
        let target = self.svc.journal.read(|j| {
            j.entries.iter().rev().find_map(|e| {
                j.undo_targets(e.id)
                    .into_iter()
                    .find(|t| &t.device == device)
            })
        });
        let Some(target) = target else {
            return Err(err(
                ErrorCode::NotFound,
                "Detent has no record of changing this device's driver, so it won't roll it back.",
            ));
        };
        let current = futures::executor::block_on(self.svc.devices.read(device))
            .map_err(|f| err(ErrorCode::Internal, f.message))?
            .ok_or_else(|| err(ErrorCode::NotFound, "This device is no longer present."))?;
        self.confirm(&Confirmation {
            action: Action::Rollback,
            lines: vec![Line {
                device: target.device_name.clone(),
                from: current
                    .installed
                    .as_ref()
                    .and_then(|d| d.version)
                    .map(|v| v.to_string()),
                to: target
                    .restores
                    .as_ref()
                    .and_then(|d| d.version)
                    .map(|v| v.to_string()),
                source: None,
                firmware: false,
            }],
            warnings: Vec::new(),
            requested_by: client,
            restore_point: false,
        })?;
        self.lock().phase = Phase::Working;
        let result = futures::executor::block_on(self.svc.installer.rollback(device));
        let after = match &result {
            Ok(o) => o.bound_after.clone(),
            Err(_) => futures::executor::block_on(self.svc.devices.read(device))
                .ok()
                .flatten()
                .and_then(|d| d.installed),
        };
        let record = RollbackRecord {
            at: Timestamp::now(),
            undoes: target.entry,
            device: device.clone(),
            device_name: target.device_name,
            method: result
                .as_ref()
                .map_or(RollbackMethod::DiRollbackDriver, |o| o.method),
            before: current.installed,
            after,
            succeeded: result.is_ok(),
            message: result.as_ref().err().map(|f| f.message.clone()),
            reboot_required: result.as_ref().is_ok_and(|o| o.reboot_required),
        };
        if let Err(e) = self.svc.journal.update(|j| j.record_rollback(record)) {
            crate::log::line(format!("journal: could not record a rollback: {e}"));
        }
        result
            .map(Response::Rollback)
            .map_err(|f| err(ErrorCode::Internal, f.message))
    }

    fn on_event(&self, entry: detent_core::ids::EntryId, ev: BatchEvent) {
        let finished = matches!(ev, BatchEvent::Finished(_));
        // The journal is final before anyone hears `Finished`.
        if finished {
            let r = self.svc.journal.update(|j| {
                if let Some(b) = j.batch_mut(entry) {
                    b.finished_at = Some(Timestamp::now());
                }
            });
            if let Err(e) = r {
                crate::log::line(format!(
                    "journal: could not record the end of batch {entry}: {e}"
                ));
            }
            crate::log::line(format!("batch {entry} finished"));
        }
        {
            let mut s = self.lock();
            if let Phase::Running(r) = &mut s.phase {
                match &ev {
                    BatchEvent::Started { items } => r.items.clone_from(items),
                    BatchEvent::Item(v) => {
                        r.idle = false;
                        match r.items.iter_mut().find(|i| i.id == v.id) {
                            Some(i) => *i = v.clone(),
                            None => r.items.push(v.clone()),
                        }
                    }
                    BatchEvent::Idle(rep) => {
                        r.items.clone_from(&rep.items);
                        r.idle = true;
                    }
                    BatchEvent::Finished(rep) => r.items.clone_from(&rep.items),
                    BatchEvent::RestorePoint(_)
                    | BatchEvent::Progress { .. }
                    | BatchEvent::Rejected { .. } => {}
                }
            }
            Self::broadcast(&mut s, &HelperMessage::Event(HelperEvent::Batch(ev)));
            if finished {
                s.phase = Phase::Idle;
                s.subs.clear();
                s.last_activity = Instant::now();
                s.unwatched_since = None;
            }
        }
    }

    /// Housekeeping, about once a second: ends stale subscriptions, closes an
    /// idle batch nobody watches, and returns `true` when the helper has had
    /// nothing to do for `idle_timeout` and should exit.
    pub fn tick(&self, now: Instant, idle_timeout: Duration) -> bool {
        let mut guard = self.lock();
        let s = &mut *guard;
        s.subs.retain(|sub| sub.alive.load(Ordering::SeqCst));
        let watched = !s.subs.is_empty();
        match &s.phase {
            Phase::Idle => {
                s.subs
                    .retain(|sub| now.duration_since(sub.since) < IDLE_SUBSCRIPTION_TTL);
                s.unwatched_since = None;
            }
            Phase::Running(r) if r.idle && !watched && !r.adding => {
                let since = *s.unwatched_since.get_or_insert(now);
                if now.duration_since(since) >= UNWATCHED_BATCH_GRACE {
                    let _ = r.control.unbounded_send(Control::Close);
                }
            }
            _ => s.unwatched_since = None,
        }
        matches!(s.phase, Phase::Idle)
            && s.subs.is_empty()
            && s.connections == 0
            && now.duration_since(s.last_activity) >= idle_timeout
    }
}

#[cfg(all(test, unix))]
mod tests;
