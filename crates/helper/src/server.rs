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
//! | `Rollback` | journal target → **confirm** → `DiRollbackDriver` (an extension: remove its package) → journal | `Busy` | `Busy` |
//! | `RollbackEntry` | every device of a journal entry → **one confirm** → each as above | `Busy` | `Busy` |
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
    time::{Duration, Instant, SystemTime},
};

use detent_blocklist::Snapshot;
use detent_core::{
    batch::{self, Selection, SkipSet},
    device::{Device, InstalledDriver, UntrustedText},
    ids::{CandidateId, DeviceInstanceId, EntryId},
    journal::{
        BatchRecord, EntryKind, ItemOutcome, Journal, RestorePointStatus, RollbackMethod,
        RollbackRecord, Timestamp, UndoTarget,
    },
    pipeline::{ItemState, ItemView},
    policy::{OfferedUpdate, Tier},
    runner::{BatchEvent, Control, LocalRunner, RunnerOptions},
    source::{BatchRunner, Failure, FailureKind, RollbackOutcome},
};
use detent_ipc::{
    ClientKind, ClientMessage, DeviceRollback, ErrorCode, HelperEvent, HelperMessage, HelperStatus,
    InstallItem, IpcError, Request, Response, RollbackResult, accept_hello, read_frame,
    write_frame,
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
/// Maximum concurrent event subscribers (caps spawned subscriber threads).
pub const MAX_SUBSCRIBERS: usize = 16;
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
    /// Told to finish (`Close`, `Cancel`, or nobody watching): it takes no
    /// more items, and an `Install` waits (`Busy`) until it has finished.
    closing: bool,
    /// A restore point was successfully created for this batch.
    restore_point_created: bool,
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
                } => match self.reserve_subscriber() {
                    Ok((rx, alive)) => {
                        let ok = HelperMessage::Response {
                            id,
                            result: Ok(Response::Subscribed),
                        };
                        if write_frame(&mut conn, &ok).is_ok() {
                            Self::spawn_subscriber(conn, rx, &alive);
                        } else {
                            alive.store(false, Ordering::SeqCst);
                        }
                        return;
                    }
                    Err(e) => {
                        let reply = HelperMessage::Response { id, result: Err(e) };
                        if write_frame(&mut conn, &reply).is_err() {
                            return;
                        }
                    }
                },
                ClientMessage::Request { id, body } => {
                    let result = self.handle(body, client);
                    if let Err(e) = &result {
                        crate::log::line(format!("request {id} from {client:?}: {e}"));
                    }
                    let reply = HelperMessage::Response { id, result };
                    if let Err(e) = write_frame(&mut conn, &reply) {
                        crate::log::line(format!("could not send the reply to request {id}: {e}"));
                        return;
                    }
                }
            }
        }
    }

    fn reserve_subscriber(
        &self,
    ) -> Result<(mpsc::Receiver<HelperMessage>, Arc<AtomicBool>), IpcError> {
        let mut s = self.lock();
        s.subs.retain(|sub| sub.alive.load(Ordering::SeqCst));
        if s.subs.len() >= MAX_SUBSCRIBERS {
            return Err(busy());
        }
        let (tx, rx) = mpsc::sync_channel::<HelperMessage>(SUBSCRIBER_QUEUE);
        let alive = Arc::new(AtomicBool::new(true));
        s.subs.push(Sub {
            tx,
            alive: alive.clone(),
            since: Instant::now(),
        });
        Ok((rx, alive))
    }

    fn spawn_subscriber(
        mut conn: Box<dyn ServerConn>,
        rx: mpsc::Receiver<HelperMessage>,
        alive: &Arc<AtomicBool>,
    ) {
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
            alive.store(false, Ordering::SeqCst);
        }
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
            Request::Close => self.close(),
            Request::CreateRestorePoint => self.restore_point(),
            Request::Rollback { device_instance_id } => self.rollback(&device_instance_id, client),
            Request::RollbackEntry { entry } => self.rollback_entry(entry, client),
            Request::Install {
                items,
                restore_point,
            } => self.install(items, restore_point, client),
            Request::SetPackFolders { folders } => self.set_pack_folders(&folders, client),
            Request::SetDepot { depot } => self.set_depot(depot, client),
            Request::Backup => self.backup(),
            Request::RestoreBackup { backup } => self.restore_backup(&backup, client),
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
        let mut s = self.lock();
        match &mut s.phase {
            Phase::Running(r) => {
                let ends = item.is_none();
                let c = item.map_or(Control::Cancel, Control::Dequeue);
                r.control
                    .unbounded_send(c)
                    .map_err(|_| err(ErrorCode::NotFound, "The batch has already finished."))?;
                r.closing |= ends;
                Ok(Response::Cancelled)
            }
            Phase::Idle => Err(err(ErrorCode::NotFound, "No batch is running.")),
            Phase::Confirming | Phase::Working => Err(busy()),
        }
    }

    /// `Close`: the batch finishes once nothing is left to do. Unlike
    /// `Cancel`, nothing queued is cancelled, including items another
    /// client added a moment ago; later `Install`s wait for the next batch.
    fn close(&self) -> Result<Response, IpcError> {
        let mut s = self.lock();
        match &mut s.phase {
            Phase::Running(r) => {
                r.closing = true;
                // A second `Close` is harmless: the batch stops reading after the first.
                let _ = r.control.unbounded_send(Control::Close);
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
                Phase::Running(r) if !r.adding && !r.closing => {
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

    /// A resolver with `lists`: the helper's own blocklists, refreshed
    /// first if stale.
    fn resolver<'a>(&'a self, lists: &'a Snapshot) -> Resolver<'a> {
        Resolver {
            inventory: self.svc.inventory.as_ref(),
            sources: &self.svc.sources,
            lookups: &self.svc.lookups,
            blocklist: &lists.detent,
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
        let lists = self.svc.blocklists.current(SystemTime::now());
        let resolved = futures::executor::block_on(self.resolver(&lists).resolve(items))
            .map_err(|e| e.to_ipc())?;
        let ids = resolved
            .offers
            .iter()
            .map(|o| o.candidate.id.clone())
            .collect();
        let plan = batch::plan(&resolved.offers, &Selection::Only(ids), &SkipSet::default());
        let findings = preflight::evaluate(&self.svc.facts.gather(), &plan.items);
        if let Some(why) = preflight::blocking(&findings) {
            return Err(err(ErrorCode::Preflight, why));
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
                    boot_time: detent_ipc::boot_time(),
                })
            })
            .map_err(|e| err(ErrorCode::Internal, format!("{e}; nothing was installed.")))?;
        let installer = Arc::new(CheckedInstaller {
            inner: self.svc.installer.clone(),
            devices: self.svc.devices.clone(),
            blocklist: lists.detent.clone(),
            policy: self.svc.policy,
            journal: self.svc.journal.clone(),
            entry,
            staging: self.svc.staging.clone(),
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
        let cancel_on_err = handle.control.clone();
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
                closing: false,
                restore_point_created: false,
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
            let _ = cancel_on_err.unbounded_send(Control::Cancel);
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
        let (existing, current_items, rp_created) = match &self.lock().phase {
            Phase::Running(r) => (r.offers.clone(), r.items.clone(), r.restore_point_created),
            _ => return Err(busy()),
        };
        let (retry, new): (Vec<InstallItem>, Vec<InstallItem>) = items
            .into_iter()
            .partition(|i| existing.iter().any(|o| resolve::matches(i, &o.candidate)));

        // Validate and confirm every new item before causing any retry side
        // effects on the running batch.
        let to_enqueue = if new.is_empty() {
            Vec::new()
        } else {
            let lists = self.svc.blocklists.current(SystemTime::now());
            let resolved = futures::executor::block_on(self.resolver(&lists).resolve(&new))
                .map_err(|e| e.to_ipc())?;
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
            if !rp_created
                && resolved
                    .offers
                    .iter()
                    .any(|o| matches!(o.tier, Tier::BootCriticalStorage | Tier::Firmware))
            {
                return Err(err(
                    ErrorCode::Policy,
                    "Storage and firmware updates require a restore point; wait for the \
                     current batch to finish and install them in their own batch.",
                ));
            }
            let findings = preflight::evaluate(&self.svc.facts.gather(), &resolved.offers);
            if let Some(why) = preflight::blocking(&findings) {
                return Err(err(ErrorCode::Preflight, why));
            }
            self.confirm(&Confirmation::install(
                Action::Add,
                &resolved.offers,
                &findings,
                client,
                false,
            ))?;
            resolved.offers
        };

        let mut s = self.lock();
        let Phase::Running(r) = &mut s.phase else {
            return Err(err(
                ErrorCode::NotFound,
                "The batch finished before the drivers could be added.",
            ));
        };
        for i in &retry {
            let matching: Vec<&OfferedUpdate> = existing
                .iter()
                .filter(|o| resolve::matches(i, &o.candidate))
                .collect();
            let failed: Vec<&OfferedUpdate> = matching
                .iter()
                .copied()
                .filter(|o| {
                    current_items.iter().any(|it| {
                        it.id == o.candidate.id
                            && matches!(
                                it.state,
                                ItemState::Failed {
                                    retryable: true,
                                    ..
                                }
                            )
                    })
                })
                .collect();
            let targets = if failed.is_empty() { matching } else { failed };
            for o in targets {
                let _ = r
                    .control
                    .unbounded_send(Control::Retry(o.candidate.id.clone()));
            }
        }
        for o in to_enqueue {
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
            // Installed on a device that had no driver: say so plainly.
            if let Some(name) = self.svc.journal.read(|j| {
                j.entries.iter().rev().find_map(|e| {
                    cannot_undo(j, e.id)
                        .into_iter()
                        .find(|(d, _)| d == device)
                        .map(|(_, n)| n)
                })
            }) {
                return Err(err(ErrorCode::Policy, no_previous_text(name.as_str())));
            }
            return Err(err(
                ErrorCode::NotFound,
                "Detent has no record of changing this device's driver, so it won't roll it back.",
            ));
        };
        let step = self.plan_undo(target)?;
        if !step.has_previous() {
            return Err(err(
                ErrorCode::Policy,
                no_previous_text(step.target.device_name.as_str()),
            ));
        }
        self.confirm(&Confirmation {
            action: Action::Rollback,
            lines: vec![step.line()],
            warnings: Vec::new(),
            requested_by: client,
            restore_point: false,
        })?;
        self.lock().phase = Phase::Working;
        self.run_undo(step)
            .map(Response::Rollback)
            .map_err(|f| err(ErrorCode::Internal, f.message))
    }

    fn rollback_entry(&self, entry: EntryId, client: ClientKind) -> Result<Response, IpcError> {
        self.claim(Phase::Confirming)?;
        let r = self.rollback_entry_claimed(entry, client);
        self.back_to_idle();
        r
    }

    /// Every device still undoable from `entry`, newest change first, after
    /// one confirmation. A device that fails does not stop the others.
    fn rollback_entry_claimed(
        &self,
        entry: EntryId,
        client: ClientKind,
    ) -> Result<Response, IpcError> {
        let _guard = self.svc.batch_lock.try_acquire().ok_or_else(busy)?;
        let (mut targets, mut cant) = self
            .svc
            .journal
            .read(|j| (j.undo_targets(entry), cannot_undo(j, entry)));
        // One undo per device (a batch may have changed a device's driver
        // and added an extension; the newest change is undone).
        let mut seen = Vec::new();
        targets.retain(|t| {
            let new = !seen.contains(&t.device);
            seen.push(t.device.clone());
            new
        });
        cant.retain(|(d, _)| {
            let new = !seen.contains(d);
            seen.push(d.clone());
            new
        });
        if targets.is_empty() && cant.is_empty() {
            return Err(err(
                ErrorCode::NotFound,
                format!("Detent's history has nothing left to undo in entry {entry}."),
            ));
        }
        let planned = targets
            .into_iter()
            .map(|t| self.plan_undo(t))
            .collect::<Result<Vec<_>, _>>()?;
        // A function driver installed on a device that had none: Windows'
        // Roll Back has nothing to go back to, so it is not offered (and
        // not shown in the window as if it could be undone).
        let (steps, no_previous): (Vec<_>, Vec<_>) =
            planned.into_iter().partition(UndoStep::has_previous);
        let not_undone = no_previous
            .into_iter()
            .map(|step| (step.target.device, step.target.device_name))
            .chain(cant)
            .map(|(device, name)| DeviceRollback {
                result: RollbackResult::Failed {
                    message: no_previous_text(name.as_str()),
                },
                device_instance_id: device,
            });
        if steps.is_empty() {
            let names: Vec<_> = not_undone
                .filter_map(|d| match d.result {
                    RollbackResult::Failed { message } => Some(message),
                    RollbackResult::RolledBack(_) => None,
                })
                .collect();
            return Err(err(ErrorCode::Policy, names.join(" ")));
        }
        let not_undone: Vec<_> = not_undone.collect();
        self.confirm(&Confirmation {
            action: Action::Rollback,
            lines: steps.iter().map(UndoStep::line).collect(),
            warnings: Vec::new(),
            requested_by: client,
            restore_point: false,
        })?;
        self.lock().phase = Phase::Working;
        let results = steps
            .into_iter()
            .map(|step| {
                let device_instance_id = step.target.device.clone();
                let result = match self.run_undo(step) {
                    Ok(o) => RollbackResult::RolledBack(o),
                    Err(f) => RollbackResult::Failed { message: f.message },
                };
                DeviceRollback {
                    device_instance_id,
                    result,
                }
            })
            .chain(not_undone)
            .collect();
        Ok(Response::RollbackEntry { results })
    }

    /// Reads the device and decides how its change is undone.
    fn plan_undo(&self, target: UndoTarget) -> Result<UndoStep, IpcError> {
        let current = futures::executor::block_on(self.svc.devices.read(&target.device))
            .map_err(|f| err(ErrorCode::Internal, f.message))?
            .ok_or_else(|| {
                err(
                    ErrorCode::NotFound,
                    format!("{} is no longer present.", target.device_name),
                )
            })?;
        let undo = self
            .svc
            .journal
            .read(|j| undo_kind(j, target.entry, &target.device, &current))
            .map_err(|why| err(ErrorCode::Policy, why))?;
        Ok(UndoStep {
            target,
            current,
            undo,
        })
    }

    /// Undoes one device and journals what happened.
    fn run_undo(&self, step: UndoStep) -> Result<RollbackOutcome, Failure> {
        let UndoStep {
            target,
            current: _,
            undo,
        } = step;
        let device = &target.device;
        // The confirmation window may have been open for minutes: read the
        // device again and undo only if the plan still holds (REVIEW M16).
        let current =
            futures::executor::block_on(self.svc.devices.read(device))?.ok_or_else(|| {
                Failure::new(
                    FailureKind::Policy,
                    format!("{} is no longer present.", target.device_name),
                    false,
                )
            })?;
        match self
            .svc
            .journal
            .read(|j| undo_kind(j, target.entry, device, &current))
        {
            Ok(u) if u == undo => {}
            Ok(_) => {
                return Err(Failure::new(
                    FailureKind::Policy,
                    "This device's drivers changed while the confirmation window was open; \
                     nothing was rolled back. Try again.",
                    false,
                ));
            }
            Err(why) => return Err(Failure::new(FailureKind::Policy, why, false)),
        }
        let (result, before) = match &undo {
            Undo::Rollback => (
                futures::executor::block_on(self.svc.installer.rollback(device)),
                current.installed.clone(),
            ),
            Undo::RemoveExtension(e) => (
                futures::executor::block_on(self.svc.installer.remove_extension(device, e)),
                Some(e.clone()),
            ),
        };
        let after = match &result {
            Ok(o) => o.bound_after.clone(),
            Err(_) => {
                let now = futures::executor::block_on(self.svc.devices.read(device))
                    .ok()
                    .flatten();
                match &undo {
                    Undo::Rollback => now.and_then(|d| d.installed),
                    Undo::RemoveExtension(e) => now.and_then(|d| {
                        d.extensions
                            .into_iter()
                            .find(|x| x.provider.eq_ignore_ascii_case(&e.provider))
                    }),
                }
            }
        };
        let fallback_method = match &undo {
            Undo::Rollback => RollbackMethod::DiRollbackDriver,
            Undo::RemoveExtension(_) => RollbackMethod::RemoveAndRescan,
        };
        let record = RollbackRecord {
            at: Timestamp::now(),
            undoes: target.entry,
            device: device.clone(),
            device_name: target.device_name,
            method: result.as_ref().map_or(fallback_method, |o| o.method),
            before,
            after,
            succeeded: result.is_ok(),
            message: result.as_ref().err().map(|f| f.message.clone()),
            reboot_required: result.as_ref().is_ok_and(|o| o.reboot_required),
        };
        if let Err(e) = self.svc.journal.update(|j| j.record_rollback(record)) {
            crate::log::line(format!("journal: could not record a rollback: {e}"));
        }
        result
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
                    BatchEvent::RestorePoint(RestorePointStatus::Created { .. }) => {
                        r.restore_point_created = true;
                    }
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
        match &mut s.phase {
            Phase::Idle => {
                s.subs
                    .retain(|sub| now.duration_since(sub.since) < IDLE_SUBSCRIPTION_TTL);
                s.unwatched_since = None;
            }
            Phase::Running(r) if r.idle && !watched && !r.adding => {
                let since = *s.unwatched_since.get_or_insert(now);
                if now.duration_since(since) >= UNWATCHED_BATCH_GRACE && !r.closing {
                    r.closing = true;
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

/// One device to undo: the journal's target, the device now, and how.
#[derive(Debug)]
struct UndoStep {
    target: UndoTarget,
    current: Device,
    undo: Undo,
}

/// Devices in batch `entry` that got a function driver while they had none
/// (`BatchItem::can_undo` is false) and were not changed again since:
/// Detent can't undo those, but says why when asked.
fn cannot_undo(j: &Journal, entry: EntryId) -> Vec<(DeviceInstanceId, UntrustedText)> {
    let Some(EntryKind::Batch(b)) = j.get(entry).map(|e| &e.kind) else {
        return Vec::new();
    };
    let mut out: Vec<(DeviceInstanceId, UntrustedText)> = Vec::new();
    for i in b.items.iter().rev() {
        if matches!(i.outcome, ItemOutcome::Installed { .. })
            && !i.can_undo()
            && !j.is_undone(entry, &i.device)
            && !out.iter().any(|(d, _)| d == &i.device)
        {
            out.push((i.device.clone(), i.device_name.clone()));
        }
    }
    out
}

/// Why a device that had no driver before cannot be undone by Detent.
fn no_previous_text(device: &str) -> String {
    format!(
        "{device} had no driver before Detent installed one, so there is no earlier \
         driver to go back to. To remove it, use Device Manager: Uninstall device, \
         with \"Attempt to remove the driver for this device\" ticked."
    )
}

impl UndoStep {
    /// Windows can take this device back to something: an extension can be
    /// removed, a function driver rolled back to the one it replaced.
    fn has_previous(&self) -> bool {
        matches!(self.undo, Undo::RemoveExtension(_)) || self.target.restores.is_some()
    }

    /// The confirmation window's row.
    fn line(&self) -> Line {
        let from = match &self.undo {
            Undo::RemoveExtension(e) => e.version,
            Undo::Rollback => self.current.installed.as_ref().and_then(|d| d.version),
        };
        Line {
            device: self.target.device_name.clone(),
            from: from.map(|v| v.to_string()),
            to: self
                .target
                .restores
                .as_ref()
                .and_then(|d| d.version)
                .map(|v| v.to_string()),
            source: None,
            firmware: false,
            extension: matches!(self.undo, Undo::RemoveExtension(_)),
            display: false,
        }
    }
}

/// How a device's change from a journal entry is undone.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Undo {
    /// `DiRollbackDriver` (and its fallbacks): a function driver.
    Rollback,
    /// The extension driver Detent installed is still on the device:
    /// remove its package. Rolling back would change the function driver.
    RemoveExtension(InstalledDriver),
}

/// Decides how to undo `device`'s change in journal `entry`: the newest
/// installed item for the device in that batch names the driver it left
/// bound (`after`); if that is one of the device's extension INFs now, it
/// was an extension install. A rollback that removed an extension cannot
/// itself be undone by Detent (it would have to reinstall the package):
/// refused with a reason.
///
/// The device must still use what the entry left behind (REVIEW M16, L18):
/// `DiRollbackDriver` goes back from whatever is bound *now*, and
/// `DiUninstallDriverW` removes whatever package has that `oemNN.inf` name
/// *now*. If Windows (or the user) changed the driver since, Detent refuses
/// instead of undoing a change it didn't make.
fn undo_kind(
    j: &Journal,
    entry: EntryId,
    device: &DeviceInstanceId,
    current: &Device,
) -> Result<Undo, String> {
    use crate::checked::same_driver;
    let (after, before) = match j.get(entry).map(|e| &e.kind) {
        Some(EntryKind::Batch(b)) => {
            let item = b.items.iter().rev().find(|i| {
                &i.device == device && matches!(i.outcome, ItemOutcome::Installed { .. })
            });
            (
                item.and_then(|i| i.after.as_ref()),
                item.and_then(|i| i.before.as_ref()),
            )
        }
        Some(EntryKind::Rollback(r)) if r.method == RollbackMethod::RemoveAndRescan => {
            return Err(
                "Detent removed this extension driver and can't put it back itself. \
                 Windows Update or the vendor will offer it again."
                    .to_owned(),
            );
        }
        Some(EntryKind::Rollback(r)) => (r.after.as_ref(), r.before.as_ref()),
        None => return Err("Detent's history has no such entry.".to_owned()),
    };
    // An extension: the entry left an extension INF of that name.
    if let Some(a) = after
        && let Some(ext) = current
            .extensions
            .iter()
            .find(|e| e.inf_name.eq_ignore_ascii_case(&a.inf_name))
    {
        if !same_driver(ext, a) {
            return Err(format!(
                "Windows now uses {} for a different package than the one Detent installed, \
                 so Detent won't remove it.",
                a.inf_name
            ));
        }
        return Ok(Undo::RemoveExtension(ext.clone()));
    }
    let now = current.installed.as_ref();
    let describe = |d: &InstalledDriver| {
        format!(
            "{} {}",
            d.provider,
            d.version
                .map_or_else(|| "(version unknown)".to_owned(), |v| v.to_string())
        )
    };
    match (after, now) {
        (Some(a), Some(n)) if same_driver(n, a) => Ok(Undo::Rollback),
        (Some(_), Some(n)) if before.is_some_and(|b| same_driver(n, b)) => Err(format!(
            "This device already uses the driver it had before ({}), so there is nothing \
             to roll back.",
            describe(n)
        )),
        (Some(_), Some(n)) => Err(format!(
            "Windows has changed this device's driver since (it now uses {}), so Detent \
             won't roll back a driver it didn't install.",
            describe(n)
        )),
        (Some(_), None) => Err(
            "This device no longer has the driver Detent installed, so there is nothing \
             to roll back."
                .to_owned(),
        ),
        // Not read back (the change waited for a restart): refuse only when
        // the device plainly still uses what it had before.
        (None, Some(n)) if before.is_some_and(|b| same_driver(n, b)) => Err(format!(
            "This device still uses the driver it had before ({}): Windows did not switch \
             to the new one, so there is nothing to roll back.",
            describe(n)
        )),
        (None, _) => Ok(Undo::Rollback),
    }
}

mod backups;
#[cfg(all(test, unix))]
mod tests;

#[cfg(test)]
mod undo_tests {
    #![allow(clippy::unwrap_used)]
    use detent_core::{
        device::{SignerClass, UntrustedText},
        journal::{BatchItem, Journal, RollbackRecord},
    };

    use super::*;

    fn drv(inf: &str, provider: &str, v: &str) -> InstalledDriver {
        InstalledDriver {
            inf_name: inf.into(),
            provider: provider.into(),
            version: Some(v.parse().unwrap()),
            date: None,
            signer: SignerClass::Whql,
            match_rank: None,
        }
    }

    fn dev(function: InstalledDriver, extensions: Vec<InstalledDriver>) -> Device {
        Device {
            instance_id: DeviceInstanceId::new(r"USB\VID_1038&PID_12AA\1").unwrap(),
            hardware_ids: vec![],
            compatible_ids: vec![],
            class_guid: None,
            class_name: Some("USB".into()),
            name: UntrustedText::new("USB Composite Device"),
            manufacturer: None,
            installed: Some(function),
            problem_code: None,
            extensions,
        }
    }

    fn journal(after: InstalledDriver) -> (Journal, EntryId) {
        let mut j = Journal::default();
        let id = j.record_batch(BatchRecord {
            started_at: Timestamp(1),
            finished_at: Some(Timestamp(2)),
            restore_point: RestorePointStatus::NotRequested,
            items: vec![BatchItem {
                device: DeviceInstanceId::new(r"USB\VID_1038&PID_12AA\1").unwrap(),
                device_name: UntrustedText::new("USB Composite Device"),
                candidate: CandidateId::new("wu:x:1").unwrap(),
                before: Some(drv("oem124.inf", "SteelSeries ApS", "1.0.18.0")),
                after: Some(after),
                outcome: ItemOutcome::Installed {
                    reboot_required: false,
                },
                extension: None,
            }],
            reboot_pending: false,
            boot_time: None,
        });
        (j, id)
    }

    #[test]
    fn an_installed_extension_is_removed_not_rolled_back() {
        let ext = drv("oem200.inf", "SteelSeries ApS", "1.0.19.0");
        let (j, id) = journal(ext.clone());
        let d = dev(drv("usb.inf", "Microsoft", "10.0.1.0"), vec![ext.clone()]);
        assert_eq!(
            undo_kind(&j, id, &d.instance_id, &d),
            Ok(Undo::RemoveExtension(ext))
        );
    }

    #[test]
    fn a_function_driver_is_rolled_back() {
        let f = drv("oem7.inf", "Contoso", "2.0.0.0");
        let (j, id) = journal(f.clone());
        let d = dev(f, vec![drv("oem124.inf", "SteelSeries ApS", "1.0.18.0")]);
        assert_eq!(undo_kind(&j, id, &d.instance_id, &d), Ok(Undo::Rollback));
    }

    #[test]
    fn a_manually_removed_extension_does_not_roll_back_the_function_driver() {
        let ext = drv("oem200.inf", "SteelSeries ApS", "1.0.19.0");
        let (j, id) = journal(ext);
        // The extension is no longer present; only the USB function driver remains.
        let d = dev(drv("usb.inf", "Microsoft", "10.0.1.0"), vec![]);
        assert!(undo_kind(&j, id, &d.instance_id, &d).is_err());
    }

    #[test]
    fn a_removed_extension_cannot_be_put_back() {
        let (mut j, _) = journal(drv("oem200.inf", "SteelSeries ApS", "1.0.19.0"));
        let d = dev(drv("usb.inf", "Microsoft", "10.0.1.0"), vec![]);
        let r = j.record_rollback(RollbackRecord {
            at: Timestamp(3),
            undoes: EntryId(1),
            device: d.instance_id.clone(),
            device_name: d.name.clone(),
            method: RollbackMethod::RemoveAndRescan,
            before: None,
            after: None,
            succeeded: true,
            message: None,
            reboot_required: false,
        });
        assert!(undo_kind(&j, r, &d.instance_id, &d).is_err());
    }

    #[test]
    fn a_driver_windows_changed_since_is_not_rolled_back() {
        let f = drv("oem7.inf", "Contoso", "2.0.0.0");
        let (j, id) = journal(f);
        // Windows Update has since put Contoso 3.0 on the device.
        let d = dev(drv("oem9.inf", "Contoso", "3.0.0.0"), vec![]);
        let e = undo_kind(&j, id, &d.instance_id, &d).unwrap_err();
        assert!(e.contains("Contoso 3.0.0.0"), "{e}");
        // Same published name, other version: still not Detent's driver.
        let d = dev(drv("oem7.inf", "Contoso", "2.5.0.0"), vec![]);
        assert!(undo_kind(&j, id, &d.instance_id, &d).is_err());
    }

    #[test]
    fn a_device_already_back_on_its_old_driver_is_not_rolled_back_again() {
        let (j, id) = journal(drv("oem7.inf", "Contoso", "2.0.0.0"));
        // `before` of the journal's item.
        let d = dev(drv("oem124.inf", "SteelSeries ApS", "1.0.18.0"), vec![]);
        let e = undo_kind(&j, id, &d.instance_id, &d).unwrap_err();
        assert!(e.contains("already uses the driver it had before"), "{e}");
    }

    #[test]
    fn a_change_never_read_back_is_rolled_back_only_if_the_driver_moved() {
        let (mut j, id) = journal(drv("oem7.inf", "Contoso", "2.0.0.0"));
        if let Some(b) = j.batch_mut(id) {
            b.items[0].after = None; // waited for a restart
        }
        let old = dev(drv("oem124.inf", "SteelSeries ApS", "1.0.18.0"), vec![]);
        assert!(undo_kind(&j, id, &old.instance_id, &old).is_err());
        let new = dev(drv("oem7.inf", "Contoso", "2.0.0.0"), vec![]);
        assert_eq!(
            undo_kind(&j, id, &new.instance_id, &new),
            Ok(Undo::Rollback)
        );
    }

    #[test]
    fn a_reused_published_name_is_not_removed() {
        let ext = drv("oem200.inf", "SteelSeries ApS", "1.0.19.0");
        let (j, id) = journal(ext);
        // Detent's package is gone; Windows gave oem200.inf to another package.
        let other = drv("oem200.inf", "Realtek", "6.0.1.0");
        let d = dev(drv("usb.inf", "Microsoft", "10.0.1.0"), vec![other]);
        let e = undo_kind(&j, id, &d.instance_id, &d).unwrap_err();
        assert!(e.contains("different package"), "{e}");
    }

    #[test]
    fn undoing_a_rollback_needs_the_driver_the_rollback_left() {
        let f = drv("oem7.inf", "Contoso", "2.0.0.0");
        let old = drv("oem124.inf", "SteelSeries ApS", "1.0.18.0");
        let (mut j, _) = journal(f.clone());
        let d = dev(old.clone(), vec![]);
        let r = j.record_rollback(RollbackRecord {
            at: Timestamp(3),
            undoes: EntryId(1),
            device: d.instance_id.clone(),
            device_name: d.name.clone(),
            method: RollbackMethod::DiRollbackDriver,
            before: Some(f.clone()),
            after: Some(old),
            succeeded: true,
            message: None,
            reboot_required: false,
        });
        assert_eq!(undo_kind(&j, r, &d.instance_id, &d), Ok(Undo::Rollback));
        let moved = dev(drv("oem9.inf", "Contoso", "3.0.0.0"), vec![]);
        assert!(undo_kind(&j, r, &moved.instance_id, &moved).is_err());
    }
}
