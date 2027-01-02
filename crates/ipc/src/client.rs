//! The unelevated side: [`HelperClient`] talks to `detent-helper.exe` and
//! implements [`BatchRunner`] for the app and the CLI.
//!
//! # Connections
//!
//! Every connection starts with the [`Hello`] handshake. Connections are
//! half-duplex (see [`crate::pipe`]):
//!
//! - a **request** connection alternates request → response;
//! - an **event** connection sends `Subscribe`, then only reads
//!   [`HelperEvent`]s. The helper closes it after the batch's `Finished`
//!   event, or when the batch it was waiting for never starts (declined).
//!
//! # Batches
//!
//! [`BatchRunner::run`] starts the helper if needed (one UAC prompt per
//! session; call [`HelperClient::ensure_running`] earlier to prompt before
//! downloads), subscribes, then sends `Install` with the plan's ids; the
//! helper shows its own confirmation window and answers `Accepted` or
//! `Declined`. [`Control`]s map to requests: `Enqueue`/`Retry` → `Install`
//! (the helper adds the items or retries them), `Dequeue` → `Cancel{item}`,
//! `Cancel` → `Cancel{None}`. `Close` (or dropping the control sender) →
//! `Close`: the helper finishes the batch once nothing is left to do,
//! without cancelling anything (another client may have just added items).
//! A batch that starts while an earlier one is closing waits for it: the
//! helper answers `Busy` until then, and `run` retries for
//! [`START_BUSY_PATIENCE`].
//!
//! If the batch cannot start (UAC declined, the user chose Cancel in the
//! helper's window, a preflight check failed), every item is reported
//! `Failed` with the reason and the batch waits locally: `Retry` tries to
//! start it again, with every item still wanted.
//!
//! [`HelperClient::attach`] re-attaches to a batch the helper is already
//! running (after an app restart, e.g. when a GPU driver replaced the
//! renderer under the app).
//!
//! All methods block; call them off the UI thread. `run` and `attach` do their
//! I/O on their own threads and return a future that resolves when the batch
//! is over.

use std::{
    io,
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};

use detent_core::{
    BatchPlan,
    device::{Candidate, CandidateSource},
    ids::{CandidateId, DeviceInstanceId, EntryId, ManifestId, UpdateId},
    journal::RestorePointStatus,
    pipeline::{ActionError, ItemState, ItemView, Stage, StartFailure, summarize},
    policy::OfferedUpdate,
    runner::{BatchEvent, BatchReport, Control},
    source::{BatchHandle, BatchRunner, RollbackOutcome},
};
use futures::{FutureExt, StreamExt, channel::mpsc::UnboundedSender, future::BoxFuture};

use crate::{
    ClientKind, ClientMessage, DepotLogin, DeviceRollback, ErrorCode, FrameError, Hello,
    HelperEvent, HelperMessage, HelperStatus, InstallItem, IpcError, PROTOCOL_VERSION, Request,
    RequestId, Response, pipe::Stream, read_frame, write_frame,
};

/// How the client reaches the helper.
pub trait Connector: Send + Sync {
    /// Opens a new connection to a running helper. An error of kind
    /// [`io::ErrorKind::NotFound`] means no helper is running.
    fn connect(&self) -> io::Result<Box<dyn Stream>>;

    /// Starts the helper (the UAC prompt) and returns once it accepts
    /// connections.
    fn launch(&self) -> Result<(), ClientError>;
}

/// What can go wrong talking to the helper.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// No helper is running (and this call does not start one).
    #[error("Detent's helper is not running")]
    NotRunning,
    /// The user declined the UAC prompt.
    #[error("Administrator permission was not granted, so nothing was installed.")]
    ElevationDeclined,
    /// The helper could not be started.
    #[error("Detent's helper could not be started: {0}")]
    Launch(String),
    /// The connection failed or closed.
    #[error("Lost the connection to Detent's helper: {0}")]
    Connection(String),
    /// The helper answered with an error.
    #[error("{}", .0.message)]
    Helper(IpcError),
    /// The helper sent something this client does not expect.
    #[error("Detent's helper sent an unexpected reply ({0}); update Detent")]
    Protocol(String),
}

impl ClientError {
    /// Why a batch did not start, for [`Stage::Start`].
    #[must_use]
    pub fn start_failure(&self) -> StartFailure {
        match self {
            Self::NotRunning | Self::Launch(_) => StartFailure::HelperNotStarted,
            Self::ElevationDeclined => StartFailure::ElevationDeclined,
            Self::Connection(_) => StartFailure::ConnectionLost,
            Self::Protocol(_) => StartFailure::VersionMismatch,
            Self::Helper(e) => match e.code {
                ErrorCode::Declined => StartFailure::Declined,
                ErrorCode::Busy => StartFailure::Busy,
                ErrorCode::NotFound => StartFailure::NoLongerOffered,
                ErrorCode::Policy => StartFailure::Refused,
                ErrorCode::Preflight => StartFailure::PreflightBlocked,
                ErrorCode::VersionMismatch => StartFailure::VersionMismatch,
                ErrorCode::BadHandshake | ErrorCode::Invalid | ErrorCode::Internal => {
                    StartFailure::HelperError
                }
            },
        }
    }

    /// Whether trying again can help.
    #[must_use]
    pub fn retryable(&self) -> bool {
        !matches!(
            self,
            Self::Protocol(_)
                | Self::Helper(IpcError {
                    code: ErrorCode::VersionMismatch | ErrorCode::Invalid,
                    ..
                })
        )
    }
}

impl From<FrameError> for ClientError {
    fn from(e: FrameError) -> Self {
        Self::Connection(e.to_string())
    }
}

impl From<io::Error> for ClientError {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::NotFound => Self::NotRunning,
            // The pipe's server is not elevated (see `pipe::ServerIdentity`):
            // not ours, and trying again won't change that.
            io::ErrorKind::PermissionDenied => Self::Launch(e.to_string()),
            _ => Self::Connection(e.to_string()),
        }
    }
}

/// One handshaken connection.
struct Conn {
    stream: Box<dyn Stream>,
    next_id: RequestId,
}

impl Conn {
    fn handshake(mut stream: Box<dyn Stream>, kind: ClientKind) -> Result<Self, ClientError> {
        write_frame(&mut stream, &ClientMessage::Hello(Hello::new(kind)))?;
        match read_frame::<HelperMessage>(&mut stream)? {
            Some(HelperMessage::HelloAck(ack)) if ack.protocol == PROTOCOL_VERSION => {
                Ok(Self { stream, next_id: 1 })
            }
            Some(HelperMessage::HelloAck(ack)) => Err(ClientError::Protocol(format!(
                "helper speaks protocol {}, this build {PROTOCOL_VERSION}",
                ack.protocol
            ))),
            Some(HelperMessage::Error(e)) => Err(ClientError::Helper(e)),
            Some(_) => Err(ClientError::Protocol("no handshake reply".into())),
            None => Err(ClientError::Connection(
                "the helper closed the connection".into(),
            )),
        }
    }

    fn request(&mut self, body: Request) -> Result<Response, ClientError> {
        let id = self.next_id;
        self.next_id += 1;
        write_frame(&mut self.stream, &ClientMessage::Request { id, body })?;
        loop {
            match read_frame::<HelperMessage>(&mut self.stream)? {
                Some(HelperMessage::Response { id: got, result }) if got == id => {
                    return result.map_err(ClientError::Helper);
                }
                Some(HelperMessage::Error(e)) => return Err(ClientError::Helper(e)),
                // Events only flow on subscribed connections; ignore strays.
                Some(HelperMessage::Event(_)) => {}
                Some(_) => return Err(ClientError::Protocol("reply to another request".into())),
                None => {
                    return Err(ClientError::Connection(
                        "the helper closed the connection".into(),
                    ));
                }
            }
        }
    }

    /// Subscribes; afterwards use only [`Conn::next_event`].
    fn subscribe(&mut self) -> Result<(), ClientError> {
        match self.request(Request::Subscribe)? {
            Response::Subscribed => Ok(()),
            other => Err(unexpected(&other)),
        }
    }

    /// The next event; `Ok(None)` when the helper closed the stream.
    fn next_event(&mut self) -> Result<Option<BatchEvent>, ClientError> {
        loop {
            match read_frame::<HelperMessage>(&mut self.stream)? {
                Some(HelperMessage::Event(HelperEvent::Batch(e))) => return Ok(Some(e)),
                Some(HelperMessage::Error(e)) => return Err(ClientError::Helper(e)),
                Some(_) => {}
                None => return Ok(None),
            }
        }
    }
}

fn unexpected(r: &Response) -> ClientError {
    ClientError::Protocol(format!("{r:?}"))
}

/// The id-only install request for a candidate.
#[must_use]
pub fn install_item(candidate: &Candidate) -> InstallItem {
    match &candidate.source {
        CandidateSource::WindowsUpdate { update_id, .. } => InstallItem::InstallWindowsUpdate {
            update_id: update_id.clone(),
        },
        CandidateSource::Pack { manifest_id, .. } => InstallItem::InstallPackDriver {
            manifest_id: manifest_id.clone(),
        },
        CandidateSource::Catalog { update_id, .. } => InstallItem::InstallCatalogDriver {
            update_id: update_id.clone(),
        },
        CandidateSource::Nvidia {
            download_id,
            studio,
            ..
        } => InstallItem::InstallNvidiaDriver {
            download_id: *download_id,
            studio: *studio,
        },
        CandidateSource::Depot {
            offer_id,
            bundle_sha256,
            hardware_id,
            ..
        } => InstallItem::InstallDepotDriver {
            offer_id: offer_id.clone(),
            bundle_sha256: bundle_sha256.clone(),
            hardware_id: hardware_id.clone(),
        },
        CandidateSource::Upstream {
            offer_id,
            bundle_sha256,
            hardware_id,
            ..
        } => InstallItem::InstallUpstreamDriver {
            offer_id: offer_id.clone(),
            bundle_sha256: bundle_sha256.clone(),
            hardware_id: hardware_id.clone(),
        },
    }
}

/// The install request for a candidate id (`wu:<update>:<rev>`,
/// `pack:<manifest>`, `catalog:<update>`, `nvidia:<download>` or
/// `nvidia-studio:<download>`), for items known only by id after re-attaching.
/// Depot and upstream ids are a hash of the offer id, so they map back to
/// nothing: a batch session remembers those items it was given instead.
#[must_use]
pub fn install_item_for_id(id: &CandidateId) -> Option<InstallItem> {
    // Device-qualified ids (`<id>::<hash>`, see `CandidateId::for_device`)
    // install the same source item.
    let s = id.base();
    if let Some(rest) = s.strip_prefix("wu:") {
        let (update, _rev) = rest.rsplit_once(':')?;
        return Some(InstallItem::InstallWindowsUpdate {
            update_id: UpdateId::new(update).ok()?,
        });
    }
    if let Some(update) = s.strip_prefix("catalog:") {
        return Some(InstallItem::InstallCatalogDriver {
            update_id: UpdateId::new(update).ok()?,
        });
    }
    for (prefix, studio) in [("nvidia-studio:", true), ("nvidia:", false)] {
        if let Some(n) = s.strip_prefix(prefix) {
            return Some(InstallItem::InstallNvidiaDriver {
                download_id: n.parse().ok()?,
                studio,
            });
        }
    }
    let manifest = s.strip_prefix("pack:")?;
    Some(InstallItem::InstallPackDriver {
        manifest_id: ManifestId::new(manifest).ok()?,
    })
}

/// Talks to the helper. Cheap to clone.
#[derive(Clone)]
pub struct HelperClient {
    inner: Arc<Inner>,
}

struct Inner {
    connector: Arc<dyn Connector>,
    kind: ClientKind,
    restore_point: bool,
}

impl std::fmt::Debug for HelperClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HelperClient")
            .field("kind", &self.inner.kind)
            .field("restore_point", &self.inner.restore_point)
            .finish_non_exhaustive()
    }
}

/// How long a batch session keeps trying to reach a helper it has already
/// talked to. Between connections the helper re-creates its pipe instance,
/// and it closes subscriptions when an install is declined, so for a moment
/// the pipe can look absent or a fresh connection can close at once. A
/// session must not take that for "the helper is gone": it would start a
/// second helper (another UAC prompt) or give up on a running batch.
pub const RECONNECT_PATIENCE: Duration = Duration::from_millis(5000);

/// How long starting a batch waits while the helper is `Busy` finishing an
/// earlier one (closed a moment ago, e.g. by Done and then Install again).
pub const START_BUSY_PATIENCE: Duration = Duration::from_secs(15);

/// Pause between attempts within [`RECONNECT_PATIENCE`].
const RECONNECT_STEP: Duration = Duration::from_millis(100);

impl Inner {
    fn open(&self, launch: bool) -> Result<Conn, ClientError> {
        self.open_patient(launch, Duration::ZERO)
    }

    /// Like [`Inner::open`], but while `patience` lasts a missing pipe or a
    /// connection that drops during the handshake is tried again before it
    /// counts (and before a helper is launched).
    fn open_patient(&self, launch: bool, patience: Duration) -> Result<Conn, ClientError> {
        let deadline = Instant::now() + patience;
        loop {
            let attempt = match self.connector.connect() {
                Ok(s) => Conn::handshake(s, self.kind),
                Err(e) => Err(e.into()),
            };
            match attempt {
                Err(ClientError::NotRunning | ClientError::Connection(_))
                    if Instant::now() < deadline =>
                {
                    thread::sleep(RECONNECT_STEP);
                }
                Err(ClientError::NotRunning) if launch => {
                    self.connector.launch()?;
                    return Conn::handshake(self.connector.connect()?, self.kind);
                }
                other => return other,
            }
        }
    }
}

impl HelperClient {
    /// A client that reaches the helper through `connector`, identifying
    /// itself as `kind`. Batches ask for a restore point unless
    /// [`HelperClient::with_restore_point`] turns that off.
    #[must_use]
    pub fn new(connector: Arc<dyn Connector>, kind: ClientKind) -> Self {
        Self {
            inner: Arc::new(Inner {
                connector,
                kind,
                restore_point: true,
            }),
        }
    }

    /// The user's "Restore point" setting (a `Required` plan gets one anyway).
    #[must_use]
    pub fn with_restore_point(self, on: bool) -> Self {
        Self {
            inner: Arc::new(Inner {
                connector: self.inner.connector.clone(),
                kind: self.inner.kind,
                restore_point: on,
            }),
        }
    }

    /// Starts the helper if it is not running: the session's one UAC
    /// prompt. Call it before downloads start.
    pub fn ensure_running(&self) -> Result<(), ClientError> {
        self.inner.open(true).map(drop)
    }

    /// What the helper is doing. [`ClientError::NotRunning`] if it isn't running.
    pub fn status(&self) -> Result<HelperStatus, ClientError> {
        match self.inner.open(false)?.request(Request::Status)? {
            Response::Status(s) => Ok(s),
            other => Err(unexpected(&other)),
        }
    }

    /// Asks for a restore point now (starts the helper if needed).
    pub fn create_restore_point(&self) -> Result<RestorePointStatus, ClientError> {
        match self
            .inner
            .open(true)?
            .request(Request::CreateRestorePoint)?
        {
            Response::RestorePoint(s) => Ok(s),
            other => Err(unexpected(&other)),
        }
    }

    /// Undoes everything still undoable from journal entry `entry` (what
    /// `detent undo <n>` and the app's Undo do), after one confirmation
    /// window listing every device. Per-device results, newest change
    /// first; a failed device does not stop the others.
    pub fn rollback_entry(&self, entry: EntryId) -> Result<Vec<DeviceRollback>, ClientError> {
        match self
            .inner
            .open(true)?
            .request(Request::RollbackEntry { entry })?
        {
            Response::RollbackEntry { results } => Ok(results),
            other => Err(unexpected(&other)),
        }
    }

    /// Replaces the helper's driver-pack folder list (see
    /// [`Request::SetPackFolders`]); returns the list the helper kept. Read
    /// the list without the helper with [`crate::files::read_pack_folders`].
    pub fn set_pack_folders(&self, folders: Vec<String>) -> Result<Vec<String>, ClientError> {
        match self
            .inner
            .open(true)?
            .request(Request::SetPackFolders { folders })?
        {
            Response::PackFolders { folders } => Ok(folders),
            other => Err(unexpected(&other)),
        }
    }

    /// Sets or clears the helper's depot ([`Request::SetDepot`]; setting one
    /// waits for the person to approve it in the helper's window). Returns
    /// the depot URL the helper keeps.
    pub fn set_depot(&self, depot: Option<DepotLogin>) -> Result<Option<String>, ClientError> {
        match self
            .inner
            .open(true)?
            .request(Request::SetDepot { depot })?
        {
            Response::Depot { url } => Ok(url),
            other => Err(unexpected(&other)),
        }
    }

    /// Backs up every third-party driver in use (no confirmation window:
    /// it changes no driver). List backups with
    /// [`crate::files::list_backups`].
    pub fn backup(&self) -> Result<crate::files::BackupInfo, ClientError> {
        match self.inner.open(true)?.request(Request::Backup)? {
            Response::Backup(b) => Ok(b),
            other => Err(unexpected(&other)),
        }
    }

    /// Puts back the drivers from `backup` that changed since, after one
    /// confirmation in the helper's window. One result per device.
    pub fn restore_backup(
        &self,
        backup: crate::files::BackupId,
    ) -> Result<Vec<DeviceRollback>, ClientError> {
        match self
            .inner
            .open(true)?
            .request(Request::RestoreBackup { backup })?
        {
            Response::RestoreBackup { results } => Ok(results),
            other => Err(unexpected(&other)),
        }
    }

    /// Rolls back `device`'s driver. The helper confirms in its own window
    /// and only rolls back devices its journal shows Detent changed.
    pub fn rollback(&self, device: DeviceInstanceId) -> Result<RollbackOutcome, ClientError> {
        let req = Request::Rollback {
            device_instance_id: device,
        };
        match self.inner.open(true)?.request(req)? {
            Response::Rollback(o) => Ok(o),
            other => Err(unexpected(&other)),
        }
    }

    /// Re-attaches to the batch a running helper is working on. `Ok(None)`
    /// if no helper runs or it is idle. Never starts the helper. The events
    /// begin with a `Started` built from the helper's current item list.
    pub fn attach(&self) -> Result<Option<(BoxFuture<'static, ()>, BatchHandle)>, ClientError> {
        let mut sub = match self.inner.open(false) {
            Ok(c) => c,
            Err(ClientError::NotRunning) => return Ok(None),
            Err(e) => return Err(e),
        };
        sub.subscribe()?;
        let mut req = self.inner.open(false)?;
        let items = match req.request(Request::Status)? {
            Response::Status(HelperStatus::Running { items }) => items,
            Response::Status(_) => return Ok(None),
            other => return Err(unexpected(&other)),
        };
        let (session, fut, handle) = Session::new(self.inner.clone(), items.clone());
        session.emit(BatchEvent::Started { items });
        thread::spawn(move || session.run_attached(sub, req));
        Ok(Some((fut, handle)))
    }
}

impl BatchRunner for HelperClient {
    fn run(&self, plan: BatchPlan) -> (BoxFuture<'static, ()>, BatchHandle) {
        let items: Vec<ItemView> = plan.items.iter().map(queued).collect();
        let (mut session, fut, handle) = Session::new(self.inner.clone(), items);
        let wanted: Vec<InstallItem> = plan.items.iter().map(|o| session.remember(o)).collect();
        thread::spawn(move || session.run_new(wanted));
        (fut, handle)
    }
}

fn queued(o: &OfferedUpdate) -> ItemView {
    ItemView {
        id: o.candidate.id.clone(),
        tier: o.tier,
        size_bytes: o.candidate.size_bytes,
        state: ItemState::Queued,
        failures: 0,
        failure_action: None,
    }
}

/// Messages to a batch session's thread.
enum Msg {
    Control(Option<Control>),
    /// An event from the event connection of generation `gen`.
    Event(u64, BatchEvent),
    /// The event connection of generation `gen` ended (cleanly or not).
    Ended(u64),
}

/// One batch, driven from its own thread.
struct Session {
    inner: Arc<Inner>,
    ev: UnboundedSender<BatchEvent>,
    msgs: mpsc::Receiver<Msg>,
    msg_tx: mpsc::Sender<Msg>,
    done: Option<futures::channel::oneshot::Sender<()>>,
    /// Last known state of every item.
    items: Vec<ItemView>,
    /// Event-connection generation; messages from older ones are ignored.
    generation: u64,
    started_sent: bool,
    /// `Close` was sent to the helper.
    closing: bool,
    /// This session has talked to the helper (reconnects are patient).
    reached: bool,
    /// The install request of every item this session was given by
    /// candidate (depot ids can't be turned back into one).
    known: Vec<(CandidateId, InstallItem)>,
}

enum Outcome {
    /// The batch is over: `Finished` was forwarded (or synthesized).
    Finished,
    /// The user gave up (Cancel/Close while the batch could not start).
    Abandoned,
    /// The user asked to try starting the batch again.
    Retry,
}

impl Session {
    fn new(inner: Arc<Inner>, items: Vec<ItemView>) -> (Self, BoxFuture<'static, ()>, BatchHandle) {
        let (ev, events) = futures::channel::mpsc::unbounded();
        let (control, mut ctl_rx) = futures::channel::mpsc::unbounded::<Control>();
        let (msg_tx, msgs) = mpsc::channel();
        let (done, done_rx) = futures::channel::oneshot::channel();
        // Bridge the async control channel to this session's std channel.
        let fwd = msg_tx.clone();
        thread::spawn(move || {
            loop {
                let c = futures::executor::block_on(ctl_rx.next());
                let end = c.is_none();
                if fwd.send(Msg::Control(c)).is_err() || end {
                    break;
                }
            }
        });
        let fut = async move {
            let _ = done_rx.await;
        }
        .boxed();
        let session = Self {
            inner,
            ev,
            msgs,
            msg_tx,
            done: Some(done),
            items,
            generation: 0,
            started_sent: false,
            closing: false,
            reached: false,
            known: Vec::new(),
        };
        (session, fut, BatchHandle { events, control })
    }

    fn emit(&self, e: BatchEvent) {
        let _ = self.ev.unbounded_send(e);
    }

    /// Remembers `o`'s install request and returns it.
    fn remember(&mut self, o: &OfferedUpdate) -> InstallItem {
        let item = install_item(&o.candidate);
        if !self.known.iter().any(|(id, _)| *id == o.candidate.id) {
            self.known.push((o.candidate.id.clone(), item.clone()));
        }
        item
    }

    /// The install request for item `id`.
    fn item_for(&self, id: &CandidateId) -> Option<InstallItem> {
        self.known
            .iter()
            .find(|(k, _)| k == id)
            .map(|(_, i)| i.clone())
            .or_else(|| install_item_for_id(id))
    }

    fn report(&self) -> BatchReport {
        BatchReport {
            summary: summarize(&self.items),
            items: self.items.clone(),
            installed: Vec::new(),
            restore_point: None,
        }
    }

    fn update(&mut self, view: &ItemView) {
        match self.items.iter_mut().find(|i| i.id == view.id) {
            Some(i) => *i = view.clone(),
            None => self.items.push(view.clone()),
        }
    }

    fn finish(mut self) {
        if let Some(d) = self.done.take() {
            let _ = d.send(());
        }
    }

    /// Reads events from `conn` on a thread, tagged with a new generation.
    fn spawn_reader(&mut self, mut conn: Conn) {
        self.generation += 1;
        let generation = self.generation;
        let tx = self.msg_tx.clone();
        thread::spawn(move || {
            while let Ok(Some(e)) = conn.next_event() {
                if tx.send(Msg::Event(generation, e)).is_err() {
                    return;
                }
            }
            let _ = tx.send(Msg::Ended(generation));
        });
    }

    /// `run`: start a new batch with `wanted`, retrying locally on failure.
    fn run_new(mut self, mut wanted: Vec<InstallItem>) {
        loop {
            match self.start(&wanted) {
                Ok(req) => {
                    self.remote(req);
                    break;
                }
                Err(e) => match self.wait_locally(&e, &mut wanted) {
                    Outcome::Retry => {}
                    Outcome::Abandoned | Outcome::Finished => break,
                },
            }
        }
        self.finish();
    }

    /// `attach`: follow a batch the helper is already running.
    fn run_attached(mut self, sub: Conn, req: Conn) {
        self.started_sent = true;
        self.reached = true;
        self.spawn_reader(sub);
        self.remote(req);
        self.finish();
    }

    /// Subscribes, then asks the helper to install `wanted` (the helper
    /// shows its confirmation window; this blocks until the user answers).
    /// An earlier batch that is closing makes the helper answer `Busy`:
    /// tries again (with a fresh subscription, so that batch's events are
    /// not taken for this one's) for up to [`START_BUSY_PATIENCE`].
    fn start(&mut self, wanted: &[InstallItem]) -> Result<Conn, ClientError> {
        let deadline = std::time::Instant::now() + START_BUSY_PATIENCE;
        loop {
            match self.try_start(wanted) {
                Err(ClientError::Helper(IpcError {
                    code: ErrorCode::Busy,
                    ..
                })) if std::time::Instant::now() < deadline => {
                    // Drop the reader just started: its events are stale.
                    self.generation += 1;
                    thread::sleep(Duration::from_millis(100));
                }
                other => return other,
            }
        }
    }

    fn try_start(&mut self, wanted: &[InstallItem]) -> Result<Conn, ClientError> {
        let patience = if self.reached {
            RECONNECT_PATIENCE
        } else {
            Duration::ZERO
        };
        let mut sub = self.inner.open_patient(true, patience)?;
        self.reached = true;
        sub.subscribe()?;
        self.spawn_reader(sub);
        let mut req = self.inner.open_patient(false, RECONNECT_PATIENCE)?;
        let body = Request::Install {
            items: wanted.to_vec(),
            restore_point: self.inner.restore_point,
        };
        match req.request(body)? {
            Response::Accepted => Ok(req),
            other => Err(unexpected(&other)),
        }
    }

    /// The batch could not start: report every wanted item as failed and wait
    /// for the user. `Retry`/`Enqueue` return [`Outcome::Retry`] (try to start
    /// again with every item still wanted); `Dequeue` drops an item;
    /// `Cancel`/`Close` give up.
    fn wait_locally(&mut self, err: &ClientError, wanted: &mut Vec<InstallItem>) -> Outcome {
        if !self.started_sent {
            self.started_sent = true;
            self.emit(BatchEvent::Started {
                items: self.items.clone(),
            });
        }
        let declined = matches!(
            err,
            ClientError::Helper(IpcError {
                code: ErrorCode::Declined,
                ..
            })
        );
        let message = if declined {
            "You chose Cancel in Detent's confirmation window, so nothing was installed.".to_owned()
        } else {
            err.to_string()
        };
        let retryable = err.retryable() && err.start_failure().retryable();
        let live: Vec<CandidateId> = self
            .items
            .iter()
            .filter(|i| !matches!(i.state, ItemState::Cancelled))
            .map(|i| i.id.clone())
            .collect();
        for id in live {
            if let Some(i) = self.items.iter_mut().find(|i| i.id == id) {
                i.failures = i.failures.saturating_add(1);
                i.state = ItemState::Failed {
                    stage: Stage::Start(err.start_failure()),
                    retryable,
                    message: message.clone(),
                };
                i.failure_action = retryable.then_some(detent_core::pipeline::FailureAction::Retry);
                let view = i.clone();
                self.emit(BatchEvent::Item(view));
            }
        }
        self.emit(BatchEvent::Idle(self.report()));
        loop {
            let Ok(msg) = self.msgs.recv() else {
                return Outcome::Abandoned;
            };
            match msg {
                // Stale event connections from the failed attempt.
                Msg::Event(..) | Msg::Ended(_) => {}
                Msg::Control(None | Some(Control::Close | Control::Cancel)) => {
                    self.emit(BatchEvent::Finished(self.report()));
                    return Outcome::Abandoned;
                }
                Msg::Control(Some(Control::Retry(id))) => {
                    if self.items.iter().any(|i| i.id == id) && retryable {
                        self.requeue_all();
                        return Outcome::Retry;
                    }
                    self.reject(Control::Retry(id), ActionError::NotRetryable);
                }
                Msg::Control(Some(Control::Enqueue(o))) => {
                    if self.items.iter().any(|i| i.id == o.candidate.id) {
                        self.reject(Control::Enqueue(o), ActionError::AlreadyQueued);
                        continue;
                    }
                    wanted.push(self.remember(&o));
                    self.items.push(queued(&o));
                    self.emit(BatchEvent::Item(queued(&o)));
                    self.requeue_all();
                    return Outcome::Retry;
                }
                Msg::Control(Some(Control::Dequeue(id))) => {
                    let Some(pos) = self.items.iter().position(|i| i.id == id) else {
                        self.reject(Control::Dequeue(id), ActionError::UnknownItem);
                        continue;
                    };
                    self.items[pos].state = ItemState::Cancelled;
                    self.items[pos].failure_action = None;
                    if let Some(item) = self.item_for(&id) {
                        let still_needed = self.items.iter().any(|i| {
                            !matches!(i.state, ItemState::Cancelled)
                                && self.item_for(&i.id).as_ref() == Some(&item)
                        });
                        if !still_needed {
                            wanted.retain(|w| *w != item);
                        }
                    }
                    let view = self.items[pos].clone();
                    self.emit(BatchEvent::Item(view));
                    if wanted.is_empty() {
                        self.emit(BatchEvent::Finished(self.report()));
                        return Outcome::Abandoned;
                    }
                    self.emit(BatchEvent::Idle(self.report()));
                }
            }
        }
    }

    /// Every failed item goes back to `Queued` for another start attempt.
    fn requeue_all(&mut self) {
        let mut changed = Vec::new();
        for i in &mut self.items {
            if matches!(i.state, ItemState::Failed { .. }) {
                i.state = ItemState::Queued;
                i.failure_action = None;
                changed.push(i.clone());
            }
        }
        for v in changed {
            self.emit(BatchEvent::Item(v));
        }
    }

    fn reject(&self, action: Control, error: ActionError) {
        self.emit(BatchEvent::Rejected { action, error });
    }

    /// The helper runs the batch: forward its events, translate controls,
    /// and re-attach if the event connection drops before `Finished`.
    fn remote(&mut self, mut req: Conn) -> Outcome {
        loop {
            let Ok(msg) = self.msgs.recv() else {
                return Outcome::Finished;
            };
            match msg {
                Msg::Event(g, _) | Msg::Ended(g) if g != self.generation => {}
                Msg::Event(_, e) => {
                    let finished = matches!(e, BatchEvent::Finished(_));
                    self.observe(&e);
                    if !self.started_sent {
                        self.started_sent = true;
                        if !matches!(e, BatchEvent::Started { .. }) {
                            self.emit(BatchEvent::Started {
                                items: self.items.clone(),
                            });
                        }
                    }
                    self.emit(e);
                    if finished {
                        return Outcome::Finished;
                    }
                }
                Msg::Ended(_) => match self.reattach() {
                    Ok(Some(new_req)) => req = new_req,
                    Ok(None) => {
                        // The batch ended while we were not listening.
                        self.emit(BatchEvent::Finished(self.report()));
                        return Outcome::Finished;
                    }
                    Err(_) => {
                        let mut report = self.report();
                        for i in &mut report.items {
                            if !i.state.is_terminal() {
                                i.state = ItemState::Failed {
                                    stage: Stage::Install,
                                    retryable: false,
                                    message: "Lost contact with Detent's helper; reopen Detent to see what was installed.".into(),
                                };
                            }
                        }
                        report.summary = summarize(&report.items);
                        self.emit(BatchEvent::Finished(report));
                        return Outcome::Finished;
                    }
                },
                Msg::Control(None | Some(Control::Close)) => {
                    if !self.closing {
                        self.closing = true;
                        self.close(&mut req);
                    }
                }
                Msg::Control(Some(c)) => self.forward(&mut req, c),
            }
        }
    }

    fn observe(&mut self, e: &BatchEvent) {
        match e {
            BatchEvent::Started { items } => self.items.clone_from(items),
            BatchEvent::Item(v) => self.update(v),
            BatchEvent::Idle(r) | BatchEvent::Finished(r) => self.items.clone_from(&r.items),
            BatchEvent::RestorePoint(_)
            | BatchEvent::Progress { .. }
            | BatchEvent::Rejected { .. } => {}
        }
    }

    /// Done with the batch: the helper finishes it once nothing is left to
    /// do. Not `Cancel`: by the time it arrives, another client may have
    /// added items to the same batch (REVIEW round 2, ipc `Session`).
    fn close(&mut self, req: &mut Conn) {
        match req.request(Request::Close) {
            // Already finished on its own: its Finished event is on the way.
            Ok(_)
            | Err(ClientError::Helper(IpcError {
                code: ErrorCode::NotFound,
                ..
            })) => {}
            Err(e) => self.reject(Control::Close, ActionError::Refused(e.to_string())),
        }
    }

    fn forward(&mut self, req: &mut Conn, c: Control) {
        let body = match &c {
            Control::Cancel => Request::Cancel { item: None },
            Control::Dequeue(id) => Request::Cancel {
                item: Some(id.clone()),
            },
            Control::Retry(id) => {
                let Some(item) = self.item_for(id) else {
                    self.reject(c, ActionError::UnknownItem);
                    return;
                };
                Request::Install {
                    items: vec![item],
                    restore_point: self.inner.restore_point,
                }
            }
            Control::Enqueue(o) => Request::Install {
                items: vec![self.remember(o)],
                restore_point: self.inner.restore_point,
            },
            Control::Close => return,
        };
        let res = match req.request(body.clone()) {
            // The request connection broke: open another and try once more.
            Err(ClientError::Connection(_)) => self
                .inner
                .open_patient(false, RECONNECT_PATIENCE)
                .and_then(|mut fresh| {
                    let r = fresh.request(body);
                    *req = fresh;
                    r
                }),
            other => other,
        };
        match res {
            Ok(Response::Accepted | Response::Cancelled) => {}
            Ok(other) => self.reject(c, ActionError::Refused(unexpected(&other).to_string())),
            Err(ClientError::Helper(IpcError {
                code: ErrorCode::Declined,
                ..
            })) => self.reject(
                c,
                ActionError::Refused("You chose Cancel in Detent's confirmation window.".into()),
            ),
            Err(e) => self.reject(c, ActionError::Refused(e.to_string())),
        }
    }

    /// Re-subscribes after the event connection dropped. `Ok(None)` if the
    /// helper is idle (the batch is over).
    fn reattach(&mut self) -> Result<Option<Conn>, ClientError> {
        let mut sub = self.inner.open_patient(false, RECONNECT_PATIENCE)?;
        sub.subscribe()?;
        let mut req = self.inner.open_patient(false, RECONNECT_PATIENCE)?;
        match req.request(Request::Status)? {
            Response::Status(HelperStatus::Running { items }) => {
                for v in &items {
                    self.update(v);
                    self.emit(BatchEvent::Item(v.clone()));
                }
                self.spawn_reader(sub);
                Ok(Some(req))
            }
            Response::Status(_) => Ok(None),
            other => Err(unexpected(&other)),
        }
    }
}

/// The connector for the real helper on this PC.
#[cfg(windows)]
#[derive(Debug, Clone)]
pub struct PipeConnector {
    pipe: String,
    helper_exe: std::path::PathBuf,
    args: String,
    /// The `--fake --test-unelevated` helper (not checked for elevation).
    test: bool,
}

#[cfg(windows)]
impl PipeConnector {
    /// Connects to `detent-helper.exe` next to the current executable, on
    /// this session's pipe.
    pub fn new() -> io::Result<Self> {
        let session = crate::pipe::current_session_id()?;
        Ok(Self {
            pipe: crate::pipe_name(session),
            helper_exe: std::env::current_exe()?.with_file_name("detent-helper.exe"),
            args: String::new(),
            test: false,
        })
    }

    /// A connector for the helper's `--fake --test-unelevated` mode: a
    /// separate pipe, started without UAC. For tests only.
    pub fn test_unelevated() -> io::Result<Self> {
        let session = crate::pipe::current_session_id()?;
        Ok(Self {
            pipe: crate::pipe::test_pipe_name(session),
            helper_exe: std::env::current_exe()?.with_file_name("detent-helper.exe"),
            args: "--fake --test-unelevated".into(),
            test: true,
        })
    }
}

#[cfg(windows)]
impl Connector for PipeConnector {
    fn connect(&self) -> io::Result<Box<dyn Stream>> {
        let file = crate::pipe::connect(&self.pipe, std::time::Duration::from_secs(5))?;
        // The test helper runs unelevated on its own pipe; the real one must
        // be elevated, or someone else is posing as it.
        if !self.test {
            let id = crate::pipe::server_identity(&file);
            if !id.is_elevated() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "the program serving Detent's helper pipe (process {}) is not running \
                         as administrator, so it is not Detent's helper; nothing was sent to it",
                        id.pid
                    ),
                ));
            }
        }
        crate::pipe::allow_server_foreground(&file);
        Ok(Box::new(file))
    }

    fn launch(&self) -> Result<(), ClientError> {
        use std::time::{Duration, Instant};
        let test = self.test;
        let process = if test {
            crate::pipe::spawn_test_helper(&self.helper_exe, &self.args)
                .map_err(|e| ClientError::Launch(e.to_string()))?
        } else {
            crate::pipe::launch_elevated(&self.helper_exe, &self.args).map_err(|e| {
                if e.raw_os_error() == Some(crate::pipe::ERROR_CANCELLED) {
                    ClientError::ElevationDeclined
                } else {
                    ClientError::Launch(e.to_string())
                }
            })?
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match crate::pipe::connect(&self.pipe, Duration::from_secs(1)) {
                Ok(file) => {
                    if !test {
                        let id = crate::pipe::server_identity(&file);
                        if !id.is_elevated() {
                            return Err(ClientError::Launch(format!(
                                "the program serving Detent's helper pipe (process {}) is not \
                                 running as administrator, so it is not Detent's helper",
                                id.pid
                            )));
                        }
                    }
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(ClientError::Launch(e.to_string())),
            }
            if let Some(code) = process.exit_code() {
                let log = if test {
                    "%TEMP%\\detent-helper-fake\\helper.log"
                } else {
                    "%ProgramData%\\Detent\\helper.log"
                };
                return Err(ClientError::Launch(format!(
                    "it exited with code {code} (details in {log})"
                )));
            }
            if Instant::now() > deadline {
                return Err(ClientError::Launch(
                    "it did not start listening in 30 s".into(),
                ));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn candidate_ids_map_back_to_install_items() {
        let u = UpdateId::new("0b4a5f2e-1c3d-4e5f-8a9b-0c1d2e3f4a5b").unwrap();
        let id = CandidateId::windows_update(&u, 201);
        assert_eq!(
            install_item_for_id(&id),
            Some(InstallItem::InstallWindowsUpdate {
                update_id: u.clone()
            })
        );
        let m = ManifestId::new("dp-wlan-1").unwrap();
        assert_eq!(
            install_item_for_id(&CandidateId::pack(&m)),
            Some(InstallItem::InstallPackDriver { manifest_id: m })
        );
        assert_eq!(
            install_item_for_id(&CandidateId::catalog(&u)),
            Some(InstallItem::InstallCatalogDriver {
                update_id: u.clone()
            })
        );
        assert_eq!(
            install_item_for_id(&CandidateId::nvidia(280_034, true)),
            Some(InstallItem::InstallNvidiaDriver {
                download_id: 280_034,
                studio: true
            })
        );
        assert_eq!(
            install_item_for_id(&CandidateId::nvidia(280_034, false)),
            Some(InstallItem::InstallNvidiaDriver {
                download_id: 280_034,
                studio: false
            })
        );
        assert_eq!(
            install_item_for_id(&CandidateId::new("nvidia:x").unwrap()),
            None
        );
        let depot = CandidateSource::Depot {
            offer_id: detent_core::ids::DepotOfferId::new("sdio:a/b.inf").unwrap(),
            bundle_sha256: None,
            hardware_id: detent_core::HardwareId::new(r"PCI\VEN_1&DEV_2").unwrap(),
            upstream: "sdio".into(),
        };
        // A depot id is a hash: only the candidate itself says what to install.
        assert_eq!(install_item_for_id(&depot.candidate_id()), None);
        let dev = DeviceInstanceId::new(r"USB\VID_1038&PID_1702\5").unwrap();
        assert_eq!(
            install_item_for_id(&CandidateId::windows_update(&u, 201).for_device(&dev)),
            Some(InstallItem::InstallWindowsUpdate {
                update_id: u.clone()
            })
        );
    }

    /// A connector whose pipe is missing `misses` times, then answers the
    /// handshake.
    struct Flaky {
        misses: std::sync::Mutex<u32>,
        launches: std::sync::atomic::AtomicU32,
    }

    impl Flaky {
        fn new(misses: u32) -> Arc<Self> {
            Arc::new(Self {
                misses: std::sync::Mutex::new(misses),
                launches: std::sync::atomic::AtomicU32::new(0),
            })
        }
    }

    impl Connector for Flaky {
        fn connect(&self) -> io::Result<Box<dyn Stream>> {
            let mut m = self.misses.lock().unwrap();
            if *m > 0 {
                *m -= 1;
                return Err(io::ErrorKind::NotFound.into());
            }
            let mut reply = Vec::new();
            let ack = crate::accept_hello(&Hello::new(ClientKind::App), "test").unwrap();
            write_frame(&mut reply, &HelperMessage::HelloAck(ack)).unwrap();
            Ok(Box::new(Duplex(io::Cursor::new(reply))))
        }

        fn launch(&self) -> Result<(), ClientError> {
            self.launches
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            *self.misses.lock().unwrap() = 0;
            Ok(())
        }
    }

    /// Reads canned bytes; swallows writes.
    struct Duplex(io::Cursor<Vec<u8>>);

    impl io::Read for Duplex {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl io::Write for Duplex {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn inner(c: Arc<Flaky>) -> Inner {
        Inner {
            connector: c,
            kind: ClientKind::App,
            restore_point: true,
        }
    }

    #[test]
    fn a_patient_reconnect_waits_instead_of_launching_a_second_helper() {
        let c = Flaky::new(3);
        assert!(
            inner(c.clone())
                .open_patient(true, RECONNECT_PATIENCE)
                .is_ok()
        );
        assert_eq!(c.launches.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[test]
    fn an_impatient_open_launches_the_helper() {
        let c = Flaky::new(1);
        assert!(inner(c.clone()).open(true).is_ok());
        assert_eq!(c.launches.load(std::sync::atomic::Ordering::SeqCst), 1);
        // Without launching, a missing helper is NotRunning at once.
        let c = Flaky::new(1);
        assert!(matches!(inner(c).open(false), Err(ClientError::NotRunning)));
    }

    #[test]
    fn start_failures_are_structured() {
        let h = |code| {
            ClientError::Helper(IpcError {
                code,
                message: String::new(),
            })
        };
        assert_eq!(
            h(ErrorCode::Declined).start_failure(),
            StartFailure::Declined
        );
        assert_eq!(
            h(ErrorCode::Preflight).start_failure(),
            StartFailure::PreflightBlocked
        );
        assert_eq!(h(ErrorCode::Busy).start_failure(), StartFailure::Busy);
        assert_eq!(
            h(ErrorCode::NotFound).start_failure(),
            StartFailure::NoLongerOffered
        );
        assert_eq!(h(ErrorCode::Policy).start_failure(), StartFailure::Refused);
        assert_eq!(
            ClientError::ElevationDeclined.start_failure(),
            StartFailure::ElevationDeclined
        );
        assert_eq!(
            ClientError::Connection(String::new()).start_failure(),
            StartFailure::ConnectionLost
        );
        assert_eq!(
            ClientError::NotRunning.start_failure(),
            StartFailure::HelperNotStarted
        );
        assert!(!StartFailure::NoLongerOffered.retryable());
    }

    #[test]
    fn retryable_errors() {
        assert!(ClientError::ElevationDeclined.retryable());
        assert!(ClientError::Connection("x".into()).retryable());
        assert!(!ClientError::Protocol("x".into()).retryable());
        let declined = ClientError::Helper(IpcError {
            code: ErrorCode::Declined,
            message: "no".into(),
        });
        assert!(declined.retryable());
        assert_eq!(declined.to_string(), "no");
        let old = ClientError::Helper(IpcError {
            code: ErrorCode::VersionMismatch,
            message: "update".into(),
        });
        assert!(!old.retryable());
    }

    #[test]
    fn an_impostor_pipe_is_not_retried() {
        let e: ClientError = io::Error::new(io::ErrorKind::PermissionDenied, "not elevated").into();
        assert!(matches!(e, ClientError::Launch(_)));
        assert_eq!(e.start_failure(), StartFailure::HelperNotStarted);
    }

    #[test]
    fn not_found_io_errors_mean_not_running() {
        let e: ClientError = io::Error::from(io::ErrorKind::NotFound).into();
        assert!(matches!(e, ClientError::NotRunning));
    }
}
