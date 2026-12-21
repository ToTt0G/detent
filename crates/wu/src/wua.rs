//! Windows Update Agent (WUA) over COM (Windows only).
//!
//! - [`search_driver_updates`]: `IUpdateSearcher::BeginSearch` with
//!   [`SCAN_CRITERIA`], abortable.
//! - [`lookup`]: re-finds updates *by id* in WUA itself (offline datastore
//!   first, then online), so nothing a caller says about an update is trusted.
//! - [`Downloader`]: one worker thread that batches concurrent download
//!   requests into a single `IUpdateDownloader` job, so Windows fetches them
//!   together, while each request still resolves as soon as its own update is
//!   done.
//!
//! WUA's asynchronous jobs signal completion through COM callbacks; here a
//! callback only wakes the worker thread, which polls the job (every 250 ms)
//! for progress and checks for cancellation. All COM objects stay on the
//! thread that created them.

use std::{
    collections::HashMap,
    sync::mpsc,
    time::{Duration, Instant},
};

use detent_core::{
    ids::UpdateId,
    source::{Failure, FailureKind, ProgressFn},
};
use futures::channel::oneshot;
use windows::{
    Win32::{
        Foundation::{DECIMAL, VARIANT_BOOL, VARIANT_FALSE, VARIANT_TRUE},
        System::{
            Com::{CLSCTX_ALL, CoCreateInstance},
            UpdateAgent::{
                IDownloadCompletedCallback, IDownloadCompletedCallback_Impl,
                IDownloadCompletedCallbackArgs, IDownloadJob, IDownloadProgressChangedCallback,
                IDownloadProgressChangedCallback_Impl, IDownloadProgressChangedCallbackArgs,
                ISearchCompletedCallback, ISearchCompletedCallback_Impl,
                ISearchCompletedCallbackArgs, ISearchJob, IUpdate, IUpdateCollection,
                IUpdateSession, IWindowsDriverUpdate, OperationResultCode, UpdateCollection,
                UpdateSession, orcAborted, orcFailed, orcSucceeded, orcSucceededWithErrors,
                utDriver,
            },
            Variant::VARIANT,
        },
    },
    core::{BSTR, Interface, Ref, implement},
};

use crate::{
    com::{failure, hresult_failure, with_mta},
    parse::{SCAN_CRITERIA, WuDriverUpdate, criteria_for_ids, u64_from_decimal},
};

/// How often a running WUA job is polled for progress and cancellation.
const POLL: Duration = Duration::from_millis(250);

/// How long a search may take before it is aborted (a stuck online search
/// would otherwise hold the helper forever). Online driver searches take
/// seconds to a few minutes.
const SEARCH_DEADLINE: Duration = Duration::from_secs(20 * 60);

/// How long a job may take to finish after `RequestAbort` before it is
/// abandoned (cleaned up without waiting).
const ABORT_GRACE: Duration = Duration::from_secs(60);

/// Runs its closure when dropped unless disarmed: aborts and cleans up a
/// WUA job when an early `?` return leaves it, so no download or search
/// keeps running inside WUA after Detent reported a failure.
struct OnDrop<F: FnMut()>(Option<F>);

impl<F: FnMut()> OnDrop<F> {
    fn disarm(mut self) {
        self.0 = None;
    }
}

impl<F: FnMut()> Drop for OnDrop<F> {
    fn drop(&mut self) {
        if let Some(f) = self.0.as_mut() {
            f();
        }
    }
}

/// The identity of one update revision.
pub(crate) type Key = (UpdateId, u32);

pub(crate) fn is_true(b: VARIANT_BOOL) -> bool {
    b != VARIANT_FALSE
}

/// A new WUA session that identifies itself as Detent in WU logs.
pub(crate) fn session() -> Result<IUpdateSession, Failure> {
    // SAFETY: COM is initialized on this thread (callers run inside `with_mta`).
    let s: IUpdateSession = unsafe { CoCreateInstance(&UpdateSession, None, CLSCTX_ALL) }
        .map_err(failure("starting Windows Update"))?;
    // SAFETY: valid session; BSTR lives for the call.
    unsafe { s.SetClientApplicationID(&BSTR::from("Detent")) }
        .map_err(failure("starting Windows Update"))?;
    Ok(s)
}

/// Wakes a worker thread when WUA calls back. Holds no COM state.
#[implement(
    ISearchCompletedCallback,
    IDownloadCompletedCallback,
    IDownloadProgressChangedCallback
)]
struct Wake(mpsc::Sender<()>);

impl ISearchCompletedCallback_Impl for Wake_Impl {
    fn Invoke(
        &self,
        _job: Ref<'_, ISearchJob>,
        _args: Ref<'_, ISearchCompletedCallbackArgs>,
    ) -> windows::core::Result<()> {
        let _ = self.0.send(());
        Ok(())
    }
}

impl IDownloadCompletedCallback_Impl for Wake_Impl {
    fn Invoke(
        &self,
        _job: Ref<'_, IDownloadJob>,
        _args: Ref<'_, IDownloadCompletedCallbackArgs>,
    ) -> windows::core::Result<()> {
        let _ = self.0.send(());
        Ok(())
    }
}

impl IDownloadProgressChangedCallback_Impl for Wake_Impl {
    fn Invoke(
        &self,
        _job: Ref<'_, IDownloadJob>,
        _args: Ref<'_, IDownloadProgressChangedCallbackArgs>,
    ) -> windows::core::Result<()> {
        let _ = self.0.send(());
        Ok(())
    }
}

fn wake() -> (mpsc::Receiver<()>, ISearchCompletedCallback) {
    let (tx, rx) = mpsc::channel();
    (rx, Wake(tx).into())
}

fn cancelled() -> Failure {
    Failure::new(FailureKind::Cancelled, "cancelled", true)
}

fn search_timed_out(what: &str) -> Failure {
    Failure::new(
        FailureKind::ServiceUnavailable,
        format!(
            "{what}: Windows Update did not answer within {} minutes",
            SEARCH_DEADLINE.as_secs() / 60
        ),
        true,
    )
}

/// Runs a WUA search for `criteria` and returns the updates found.
/// `is_cancelled` is polled; when it turns true the search is aborted.
pub(crate) fn search(
    session: &IUpdateSession,
    criteria: &str,
    online: bool,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<Vec<IUpdate>, Failure> {
    let what = "searching Windows Update";
    // SAFETY: (whole block) every call is on a valid interface created on this
    // MTA thread; BSTR/VARIANT arguments outlive the calls.
    unsafe {
        let searcher = session.CreateUpdateSearcher().map_err(failure(what))?;
        searcher
            .SetOnline(if online { VARIANT_TRUE } else { VARIANT_FALSE })
            .map_err(failure(what))?;
        let (woken, callback) = wake();
        let job = searcher
            .BeginSearch(&BSTR::from(criteria), &callback, &VARIANT::default())
            .map_err(failure(what))?;
        let guard = OnDrop(Some(|| {
            let _ = job.RequestAbort();
            let _ = job.CleanUp();
        }));
        let started = std::time::Instant::now();
        let mut aborted: Option<(std::time::Instant, bool)> = None; // (when, by deadline)
        while !is_true(job.IsCompleted().map_err(failure(what))?) {
            let _ = woken.recv_timeout(POLL);
            match aborted {
                None if is_cancelled() => {
                    // Best-effort abort: the job may have finished just before
                    // this call; record aborted so we still return Cancelled.
                    let _ = job.RequestAbort();
                    aborted = Some((std::time::Instant::now(), false));
                }
                None if started.elapsed() > SEARCH_DEADLINE => {
                    let _ = job.RequestAbort();
                    aborted = Some((std::time::Instant::now(), true));
                }
                // WUA ignored the abort: give up on the job (the guard
                // cleans it up) rather than wait forever.
                Some((at, by_deadline)) if at.elapsed() > ABORT_GRACE => {
                    drop(guard);
                    return Err(if by_deadline {
                        search_timed_out(what)
                    } else {
                        cancelled()
                    });
                }
                _ => {}
            }
        }
        guard.disarm();
        let result = searcher.EndSearch(&job);
        let _ = job.CleanUp();
        match aborted {
            Some((_, false)) => return Err(cancelled()),
            Some((_, true)) => return Err(search_timed_out(what)),
            None => {}
        }
        let result = result.map_err(failure(what))?;
        let code = result.ResultCode().map_err(failure(what))?;
        if code == orcAborted {
            return Err(cancelled());
        }
        if code == orcFailed {
            return Err(Failure::new(
                FailureKind::ServiceUnavailable,
                format!("{what}: Windows Update reported the search as failed"),
                true,
            ));
        }
        let updates = result.Updates().map_err(failure(what))?;
        let n = updates.Count().map_err(failure(what))?;
        (0..n)
            .map(|i| updates.get_Item(i).map_err(failure(what)))
            .collect()
    }
}

/// Reads an update into a plain record. `Ok(None)` if it is not a driver update.
pub(crate) fn record(update: &IUpdate) -> Result<Option<WuDriverUpdate>, Failure> {
    let what = "reading a Windows Update entry";
    let f = failure(what);
    // SAFETY: (whole block) valid interfaces on this thread; out-values are
    // owned BSTRs/plain values returned by the wrappers.
    unsafe {
        if update.Type().map_err(&f)? != utDriver {
            return Ok(None);
        }
        let Ok(driver) = update.cast::<IWindowsDriverUpdate>() else {
            return Ok(None);
        };
        let identity = update.Identity().map_err(&f)?;
        let text =
            |b: windows::core::Result<BSTR>| b.ok().map(|b| bstr(&b)).filter(|s| !s.is_empty());
        Ok(Some(WuDriverUpdate {
            update_id: bstr(&identity.UpdateID().map_err(&f)?),
            revision: identity.RevisionNumber().map_err(&f)?,
            title: bstr(&update.Title().map_err(&f)?),
            hardware_id: bstr(&driver.DriverHardwareID().map_err(&f)?),
            provider: text(driver.DriverProvider()),
            manufacturer: text(driver.DriverManufacturer()),
            driver_class: text(driver.DriverClass()),
            ver_date: driver.DriverVerDate().map_err(&f)?,
            max_download_size: update
                .MaxDownloadSize()
                .ok()
                .and_then(|d| decimal(&d))
                .unwrap_or(0),
            reboot_behavior: update
                .InstallationBehavior()
                .and_then(|b| b.RebootBehavior())
                .map_or(crate::parse::reboot_behavior::CAN_REQUEST, |r| r.0),
            is_downloaded: is_true(update.IsDownloaded().map_err(&f)?),
            is_hidden: is_true(update.IsHidden().map_err(&f)?),
            eula_accepted: is_true(update.EulaAccepted().map_err(&f)?),
        }))
    }
}

/// A BSTR as a Rust string (invalid UTF-16 replaced; it's untrusted text anyway).
pub(crate) fn bstr(b: &BSTR) -> String {
    String::from_utf16_lossy(b)
}

pub(crate) fn decimal(d: &DECIMAL) -> Option<u64> {
    // SAFETY: both union views are plain integers over the same bytes; any
    // bit pattern is valid for them.
    let (scale, sign, lo64) = unsafe {
        (
            d.Anonymous1.Anonymous.scale,
            d.Anonymous1.Anonymous.sign,
            d.Anonymous2.Lo64,
        )
    };
    u64_from_decimal(scale, sign & 0x80 != 0, d.Hi32, lo64)
}

/// Every not-installed, not-hidden driver update WUA offers this PC.
pub(crate) fn search_driver_updates(
    is_cancelled: &dyn Fn() -> bool,
) -> Result<Vec<WuDriverUpdate>, Failure> {
    let session = session()?;
    let updates = search(&session, SCAN_CRITERIA, true, is_cancelled)?;
    let mut out = Vec::with_capacity(updates.len());
    // One entry WUA can't describe must not hide every other update.
    let mut first_error = None;
    for u in &updates {
        match record(u) {
            Ok(Some(r)) => out.push(r),
            Ok(None) => {}
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }
    match first_error {
        Some(e) if out.is_empty() => Err(e),
        _ => Ok(out),
    }
}

/// Finds updates by id in WUA: the local datastore first (fast, filled by
/// the last scan), then online for any still missing. Updates WUA doesn't
/// know are absent from the map.
pub(crate) fn lookup(
    session: &IUpdateSession,
    keys: &[Key],
    is_cancelled: &dyn Fn() -> bool,
) -> Result<HashMap<Key, IUpdate>, Failure> {
    let mut found = HashMap::new();
    for online in [false, true] {
        let missing: Vec<Key> = keys
            .iter()
            .filter(|k| !found.contains_key(*k))
            .cloned()
            .collect();
        if missing.is_empty() {
            break;
        }
        // An offline search fails when the datastore is empty; online decides.
        let updates = match search(session, &criteria_for_ids(&missing), online, is_cancelled) {
            Ok(u) => u,
            Err(e) if !online && e.kind != FailureKind::Cancelled => continue,
            Err(e) => return Err(e),
        };
        for u in updates {
            // SAFETY: valid interface on this thread.
            let identity = unsafe { u.Identity() }.map_err(failure("reading an update id"))?;
            // SAFETY: as above.
            let (id, rev) = unsafe { (identity.UpdateID(), identity.RevisionNumber()) };
            let (Ok(id), Ok(rev)) = (id, rev) else {
                continue;
            };
            let (Ok(id), Ok(rev)) = (UpdateId::new(bstr(&id)), u32::try_from(rev)) else {
                continue;
            };
            if missing.contains(&(id.clone(), rev)) {
                found.insert((id, rev), u);
            }
        }
    }
    Ok(found)
}

/// Looks up exactly one update; a [`FailureKind::Other`] failure if WUA no
/// longer offers it.
pub(crate) fn lookup_one(session: &IUpdateSession, key: &Key) -> Result<IUpdate, Failure> {
    lookup(session, std::slice::from_ref(key), &|| false)?
        .remove(key)
        .ok_or_else(no_longer_offered)
}

pub(crate) fn no_longer_offered() -> Failure {
    Failure::new(
        FailureKind::Other,
        "Windows Update no longer offers this update; scan again",
        false,
    )
}

pub(crate) fn collection(updates: &[&IUpdate]) -> Result<IUpdateCollection, Failure> {
    let what = "preparing the update list";
    // SAFETY: COM is initialized on this thread.
    let coll: IUpdateCollection =
        unsafe { CoCreateInstance(&UpdateCollection, None, CLSCTX_ALL) }.map_err(failure(what))?;
    for u in updates {
        // SAFETY: valid interfaces on this thread.
        unsafe { coll.Add(*u) }.map_err(failure(what))?;
    }
    Ok(coll)
}

/// Turns a per-update WUA result into `Ok`, or the failure it stands for.
pub(crate) fn result_code(
    what: &str,
    code: OperationResultCode,
    hresult: Option<i32>,
) -> Result<(), Failure> {
    if code == orcSucceeded || code == orcSucceededWithErrors {
        Ok(())
    } else if code == orcAborted {
        Err(cancelled())
    } else {
        Err(match hresult.filter(|&h| h != 0) {
            Some(h) => hresult_failure(what, h),
            None => Failure::new(FailureKind::Other, format!("{what}: failed"), true),
        })
    }
}

// ---------------------------------------------------------------------------
// Downloads
// ---------------------------------------------------------------------------

/// One caller waiting for one update to be downloaded.
pub(crate) struct DownloadRequest {
    pub(crate) key: Key,
    pub(crate) progress: ProgressFn,
    pub(crate) reply: oneshot::Sender<Result<(), Failure>>,
}

/// How long the worker waits for more requests before starting a job, and
/// the longest it keeps gathering.
const GATHER_QUIET: Duration = Duration::from_millis(300);
const GATHER_MAX: Duration = Duration::from_secs(2);

/// Handle to the download worker thread. Dropping it lets the thread finish
/// its current job's bookkeeping and exit.
#[derive(Debug)]
pub(crate) struct Downloader {
    tx: mpsc::Sender<DownloadRequest>,
}

impl Downloader {
    pub(crate) fn spawn() -> Result<Self, Failure> {
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("detent-wu-download".into())
            .spawn(move || download_worker(&rx))
            .map_err(|e| {
                Failure::new(
                    FailureKind::Other,
                    format!("could not start the download thread: {e}"),
                    true,
                )
            })?;
        Ok(Self { tx })
    }

    /// Queues a request; `Err` gives it back if the worker is gone.
    pub(crate) fn send(&self, r: DownloadRequest) -> Result<(), DownloadRequest> {
        self.tx.send(r).map_err(|e| e.0)
    }
}

fn download_worker(rx: &mpsc::Receiver<DownloadRequest>) {
    let mut queued: Vec<DownloadRequest> = Vec::new();
    loop {
        if queued.is_empty() {
            match rx.recv() {
                Ok(r) => queued.push(r),
                Err(_) => return, // the source was dropped
            }
        }
        // Gather requests that arrive together (the scheduler starts up to 6).
        let start = Instant::now();
        while start.elapsed() < GATHER_MAX {
            match rx.recv_timeout(GATHER_QUIET) {
                Ok(r) => queued.push(r),
                Err(_) => break,
            }
        }
        let batch = std::mem::take(&mut queued);
        // If COM itself can't start, the batch is dropped with the closure and
        // each caller's future reports that the worker stopped.
        let _ = with_mta(|| {
            match session() {
                Ok(session) => run_job(&session, batch, rx, &mut queued),
                Err(f) => {
                    for r in batch {
                        let _ = r.reply.send(Err(f.clone()));
                    }
                }
            }
            Ok(())
        });
    }
}

struct Waiters {
    by_key: HashMap<Key, Vec<DownloadRequest>>,
}

impl Waiters {
    fn add(&mut self, r: DownloadRequest) {
        self.by_key.entry(r.key.clone()).or_default().push(r);
    }

    fn resolve(&mut self, key: &Key, result: &Result<(), Failure>, size: Option<u64>) {
        for r in self.by_key.remove(key).unwrap_or_default() {
            if let (Ok(()), Some(s)) = (result, size) {
                (r.progress)(s, s);
            }
            let _ = r.reply.send(result.clone());
        }
    }

    fn progress(&self, key: &Key, done: u64, total: u64) {
        for r in self.by_key.get(key).into_iter().flatten() {
            (r.progress)(done, total);
        }
    }

    /// Every caller of every key in `keys` has gone away.
    fn all_gone<'a>(&self, mut keys: impl Iterator<Item = &'a Key>) -> bool {
        keys.all(|k| {
            self.by_key
                .get(k)
                .is_none_or(|v| v.iter().all(|r| r.reply.is_canceled()))
        })
    }
}

/// Downloads one batch: look the updates up, then one `IUpdateDownloader`
/// job for those not yet downloaded. Requests that arrive meanwhile join if
/// their update is in this job, or wait in `later` for the next one.
fn run_job(
    session: &IUpdateSession,
    batch: Vec<DownloadRequest>,
    rx: &mpsc::Receiver<DownloadRequest>,
    later: &mut Vec<DownloadRequest>,
) {
    let mut waiters = Waiters {
        by_key: HashMap::new(),
    };
    for r in batch.into_iter().filter(|r| !r.reply.is_canceled()) {
        waiters.add(r);
    }
    let keys: Vec<Key> = waiters.by_key.keys().cloned().collect();
    if keys.is_empty() {
        return;
    }
    let found = match lookup(session, &keys, &|| waiters.all_gone(keys.iter())) {
        Ok(f) => f,
        Err(e) => {
            for k in &keys {
                waiters.resolve(k, &Err(e.clone()), None);
            }
            return;
        }
    };
    let mut job_keys: Vec<Key> = Vec::new();
    let mut job_updates: Vec<&IUpdate> = Vec::new();
    for k in &keys {
        let Some(u) = found.get(k) else {
            waiters.resolve(k, &Err(no_longer_offered()), None);
            continue;
        };
        match record(u) {
            Ok(Some(r)) if r.is_downloaded => {
                waiters.resolve(k, &Ok(()), Some(r.max_download_size));
            }
            Ok(Some(_)) => {
                job_keys.push(k.clone());
                job_updates.push(u);
            }
            Ok(None) => waiters.resolve(
                k,
                &Err(Failure::new(
                    FailureKind::Policy,
                    "this Windows Update entry is not a driver",
                    false,
                )),
                None,
            ),
            Err(e) => waiters.resolve(k, &Err(e), None),
        }
    }
    if job_keys.is_empty() {
        return;
    }
    if let Err(e) = download(session, &job_keys, &job_updates, &mut waiters, rx, later) {
        for k in &job_keys {
            waiters.resolve(k, &Err(e.clone()), None);
        }
    }
}

fn download(
    session: &IUpdateSession,
    keys: &[Key],
    updates: &[&IUpdate],
    waiters: &mut Waiters,
    rx: &mpsc::Receiver<DownloadRequest>,
    later: &mut Vec<DownloadRequest>,
) -> Result<(), Failure> {
    let what = "downloading from Windows Update";
    let f = failure(what);
    let coll = collection(updates)?;
    let (tx, woken) = mpsc::channel();
    let callback: IDownloadCompletedCallback = Wake(tx).into();
    let progress_cb: IDownloadProgressChangedCallback = callback.cast().map_err(&f)?;
    // SAFETY: (whole block) valid interfaces on this MTA thread; the
    // callbacks are COM objects kept alive by WUA's references and ours.
    unsafe {
        let downloader = session.CreateUpdateDownloader().map_err(&f)?;
        downloader.SetUpdates(&coll).map_err(&f)?;
        let job = downloader
            .BeginDownload(&progress_cb, &callback, &VARIANT::default())
            .map_err(&f)?;
        let guard = OnDrop(Some(|| {
            let _ = job.RequestAbort();
            let _ = job.CleanUp();
        }));
        let mut pending: Vec<usize> = (0..keys.len()).collect();
        let mut aborted: Option<Instant> = None;
        loop {
            let _ = woken.recv_timeout(POLL);
            while let Ok(r) = rx.try_recv() {
                // Never attach a fresh waiter to a job already being aborted:
                // queue it for the next job instead.
                if aborted.is_none() && keys.contains(&r.key) && waiters.by_key.contains_key(&r.key)
                {
                    waiters.add(r);
                } else {
                    later.push(r);
                }
            }
            let done = is_true(job.IsCompleted().map_err(&f)?);
            let progress = job.GetProgress().map_err(&f)?;
            // Resolve every update WUA has finished with, in or out of order.
            pending.retain(|&i| {
                let idx = i32::try_from(i).unwrap_or(i32::MAX);
                let Ok(r) = progress.GetUpdateResult(idx) else {
                    return true;
                };
                let code = r.ResultCode().unwrap_or_default();
                if code == orcSucceeded
                    || code == orcSucceededWithErrors
                    || code == orcFailed
                    || code == orcAborted
                {
                    let res = result_code(what, code, r.HResult().ok());
                    let size = updates[i].MaxDownloadSize().ok().and_then(|d| decimal(&d));
                    waiters.resolve(&keys[i], &res, size);
                    false
                } else {
                    true
                }
            });
            // Byte progress for the update WUA is on.
            if let Ok(cur) = progress.CurrentUpdateIndex()
                && let Some(key) = usize::try_from(cur).ok().and_then(|i| keys.get(i))
                && let (Ok(d), Ok(t)) = (
                    progress.CurrentUpdateBytesDownloaded(),
                    progress.CurrentUpdateBytesToDownload(),
                )
                && let (Some(d), Some(t)) = (decimal(&d), decimal(&t))
            {
                waiters.progress(key, d, t);
            }
            if done {
                break;
            }
            // Abort only when nobody is waiting for anything left in the job;
            // otherwise a dropped caller just stops being told. Give WUA at
            // most ABORT_GRACE to stop so a stuck abort can never deadlock
            // the download worker thread.
            match aborted {
                None if waiters.all_gone(pending.iter().map(|&i| &keys[i])) => {
                    let _ = job.RequestAbort();
                    aborted = Some(Instant::now());
                }
                Some(at) if at.elapsed() > ABORT_GRACE => {
                    drop(guard);
                    return Err(cancelled());
                }
                _ => {}
            }
        }
        guard.disarm();
        let result = downloader.EndDownload(&job);
        let _ = job.CleanUp();
        let result = result.map_err(&f)?;
        for &i in &pending {
            let idx = i32::try_from(i).unwrap_or(i32::MAX);
            let res = match result.GetUpdateResult(idx) {
                Ok(r) => result_code(what, r.ResultCode().map_err(&f)?, r.HResult().ok()),
                Err(e) => Err(f(e)),
            };
            waiters.resolve(&keys[i], &res, None);
        }
    }
    Ok(())
}
