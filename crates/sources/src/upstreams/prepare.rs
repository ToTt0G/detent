//! [`PreparingRunner`]: turns drivers Detent found in an upstream itself
//! into bundles **before** the install request, so the helper gets them as
//! files it can copy and check (THREAT_MODEL, "Local upstreams").
//!
//! It wraps the helper's runner. For a batch with such drivers it first
//! downloads and slices each one, one at a time
//! ([`LocalUpstreams::prepare`]), reporting them as downloading with no
//! known progress (`total` 0: fetchers report none);
//! then it hands the batch on with each candidate's bundle hash filled in,
//! so the helper's one confirmation window lists everything. A driver that
//! could not be prepared fails (download stage) and the rest go on; the
//! batch's reports include it. Drivers added to a running batch are
//! prepared before they are passed on. When the batch is over, the bundles
//! are removed from the intake folder.

use std::sync::Arc;

use detent_core::{
    BatchPlan, CandidateId,
    device::CandidateSource,
    ids::Sha256Digest,
    pipeline::{ActionError, FailureAction, ItemState, ItemView, Stage, Summary},
    policy::OfferedUpdate,
    runner::{BatchEvent, BatchReport, Control},
    source::{BatchHandle, BatchRunner, Failure},
};
use futures::{
    FutureExt, StreamExt,
    channel::mpsc,
    future::{BoxFuture, Either},
};

use super::LocalUpstreams;

/// Runs before the first download (e.g. starting the helper, which makes
/// the intake folder).
pub type Before = Arc<dyn Fn() -> Result<(), Failure> + Send + Sync>;

/// A runner that prepares local-upstream drivers, then runs the batch on
/// `inner` (see the module docs).
pub struct PreparingRunner {
    inner: Arc<dyn BatchRunner>,
    upstreams: Arc<LocalUpstreams>,
    before: Before,
}

impl std::fmt::Debug for PreparingRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparingRunner")
            .field("upstreams", &self.upstreams)
            .finish_non_exhaustive()
    }
}

/// Whether `o` is a local-upstream driver without a bundle yet.
fn needs_bundle(o: &OfferedUpdate) -> bool {
    matches!(
        o.candidate.source,
        CandidateSource::Upstream {
            bundle_sha256: None,
            ..
        }
    )
}

/// `o` with its bundle hash.
fn with_bundle(mut o: OfferedUpdate, sha: Sha256Digest) -> OfferedUpdate {
    if let CandidateSource::Upstream { bundle_sha256, .. } = &mut o.candidate.source {
        *bundle_sha256 = Some(sha);
    }
    o
}

fn view(o: &OfferedUpdate, state: ItemState) -> ItemView {
    let failed = matches!(state, ItemState::Failed { .. });
    ItemView {
        id: o.candidate.id.clone(),
        tier: o.tier,
        size_bytes: o.candidate.size_bytes,
        state,
        failures: u8::from(failed),
        failure_action: failed.then_some(FailureAction::Skip),
    }
}

fn failed_view(o: &OfferedUpdate, f: &Failure) -> ItemView {
    view(
        o,
        ItemState::Failed {
            stage: Stage::Download,
            retryable: false,
            message: f.message.clone(),
        },
    )
}

/// `report` with `extra` (items this runner finished itself) added.
fn merged(mut report: BatchReport, extra: &[ItemView]) -> BatchReport {
    for v in extra {
        if !report.items.iter().any(|i| i.id == v.id) {
            report.items.push(v.clone());
            match v.state {
                ItemState::Cancelled => report.summary.cancelled += 1,
                _ => report.summary.failed += 1,
            }
        }
    }
    report
}

pub(super) fn report_of(items: &[ItemView]) -> BatchReport {
    merged(
        BatchReport {
            summary: Summary {
                done: 0,
                failed: 0,
                cancelled: 0,
                pending: 0,
                reboot_required: false,
                downloaded_bytes: 0,
                total_bytes: 0,
            },
            items: Vec::new(),
            installed: Vec::new(),
            restore_point: None,
        },
        items,
    )
}

impl PreparingRunner {
    /// Prepares with `upstreams`, then runs on `inner`; `before` runs once
    /// before the first download.
    #[must_use]
    pub fn new(
        inner: Arc<dyn BatchRunner>,
        upstreams: Arc<LocalUpstreams>,
        before: Before,
    ) -> Self {
        Self {
            inner,
            upstreams,
            before,
        }
    }
}

/// Prepares `o` ([`LocalUpstreams::prepare`]).
fn prepare_one(
    upstreams: &LocalUpstreams,
    o: &OfferedUpdate,
) -> BoxFuture<'static, Result<Sha256Digest, Failure>> {
    upstreams.prepare(&o.candidate)
}

impl BatchRunner for PreparingRunner {
    fn run(&self, plan: BatchPlan) -> (BoxFuture<'static, ()>, BatchHandle) {
        if !plan.items.iter().any(needs_bundle) {
            return self.inner.run(plan);
        }
        let (ev_tx, events) = mpsc::unbounded::<BatchEvent>();
        let (control, mut ctl_rx) = mpsc::unbounded::<Control>();
        let (inner, upstreams, before) = (
            self.inner.clone(),
            self.upstreams.clone(),
            self.before.clone(),
        );
        let fut = async move {
            let send = |e: BatchEvent| {
                let _ = ev_tx.unbounded_send(e);
            };
            // Phase 1: bundles, one at a time; Cancel stops here.
            let mut ready: Vec<OfferedUpdate> = Vec::new();
            let mut done_here: Vec<ItemView> = Vec::new();
            let mut sha_made: Vec<Sha256Digest> = Vec::new();
            let mut cancelled = false;
            let mut started = false;
            let mut dequeued: Vec<CandidateId> = Vec::new();
            for o in plan.items.iter().cloned() {
                if cancelled || dequeued.contains(&o.candidate.id) {
                    let v = view(&o, ItemState::Cancelled);
                    send(BatchEvent::Item(v.clone()));
                    done_here.push(v);
                    continue;
                }
                if !needs_bundle(&o) {
                    ready.push(o);
                    continue;
                }
                if !started {
                    started = true;
                    if let Err(f) = before() {
                        done_here.push(failed_view(&o, &f));
                        for rest in plan
                            .items
                            .iter()
                            .filter(|i| needs_bundle(i) && i.candidate.id != o.candidate.id)
                        {
                            done_here.push(failed_view(rest, &f));
                        }
                        for v in &done_here {
                            send(BatchEvent::Item(v.clone()));
                        }
                        ready.extend(plan.items.iter().filter(|i| !needs_bundle(i)).cloned());
                        break;
                    }
                }
                // No progress comes back from an upstream's fetch: a total
                // of 0 says so (the app shows it as indeterminate, not 0%).
                send(BatchEvent::Item(view(
                    &o,
                    ItemState::Downloading { done: 0, total: 0 },
                )));
                let work = prepare_one(&upstreams, &o);
                let outcome = wait_or_cancel(work, &mut ctl_rx, &mut dequeued).await;
                match outcome {
                    Some(Ok(sha)) => {
                        sha_made.push(sha.clone());
                        send(BatchEvent::Item(view(&o, ItemState::Queued)));
                        ready.push(with_bundle(o, sha));
                    }
                    Some(Err(f)) => {
                        let v = failed_view(&o, &f);
                        send(BatchEvent::Item(v.clone()));
                        done_here.push(v);
                    }
                    None => {
                        cancelled = true;
                        let v = view(&o, ItemState::Cancelled);
                        send(BatchEvent::Item(v.clone()));
                        done_here.push(v);
                    }
                }
            }
            if cancelled {
                for o in &ready {
                    done_here.push(view(o, ItemState::Cancelled));
                }
                ready.clear();
            }
            ready.retain(|o| {
                let out = dequeued.contains(&o.candidate.id);
                if out {
                    done_here.push(view(o, ItemState::Cancelled));
                }
                !out
            });
            if ready.is_empty() {
                send(BatchEvent::Finished(report_of(&done_here)));
                for sha in &sha_made {
                    upstreams.discard(sha);
                }
                return;
            }

            // Phase 2: the batch itself.
            let plan = BatchPlan {
                items: ready,
                ..plan
            };
            let (inner_fut, handle) = inner.run(plan);
            let inner_ctl = handle.control;
            let mut inner_events = handle.events;
            let extra = done_here.clone();
            let ev_tx2 = ev_tx.clone();
            let forward_events = async move {
                while let Some(ev) = inner_events.next().await {
                    let ev = match ev {
                        BatchEvent::Idle(r) => BatchEvent::Idle(merged(r, &extra)),
                        BatchEvent::Finished(r) => BatchEvent::Finished(merged(r, &extra)),
                        other => other,
                    };
                    let _ = ev_tx2.unbounded_send(ev);
                }
            };
            let ups = upstreams.clone();
            let failed_ids: Vec<CandidateId> = done_here.iter().map(|v| v.id.clone()).collect();
            let ev_tx3 = ev_tx.clone();
            let made = Arc::new(std::sync::Mutex::new(Vec::<Sha256Digest>::new()));
            let made2 = made.clone();
            let forward_controls = async move {
                while let Some(c) = ctl_rx.next().await {
                    let c = match c {
                        Control::Enqueue(o) if needs_bundle(&o) => {
                            match prepare_one(&ups, &o).await {
                                Ok(sha) => {
                                    if let Ok(mut m) = made2.lock() {
                                        m.push(sha.clone());
                                    }
                                    Control::Enqueue(Box::new(with_bundle(*o, sha)))
                                }
                                Err(f) => {
                                    let _ = ev_tx3
                                        .unbounded_send(BatchEvent::Item(failed_view(&o, &f)));
                                    continue;
                                }
                            }
                        }
                        Control::Retry(id) if failed_ids.contains(&id) => {
                            let _ = ev_tx3.unbounded_send(BatchEvent::Rejected {
                                action: Control::Retry(id),
                                error: ActionError::NotRetryable,
                            });
                            continue;
                        }
                        other => other,
                    };
                    if inner_ctl.unbounded_send(c).is_err() {
                        break;
                    }
                }
            };
            let main = futures::future::join(inner_fut, forward_events);
            futures::pin_mut!(main);
            if let Either::Right(((), main)) =
                futures::future::select(main, forward_controls.boxed()).await
            {
                main.await;
            }
            for sha in sha_made
                .iter()
                .chain(made.lock().map(|m| m.clone()).unwrap_or_default().iter())
            {
                upstreams.discard(sha);
            }
        }
        .boxed();
        (fut, BatchHandle { events, control })
    }
}

/// Waits for `work`, or `None` when a `Cancel` arrives first (dropping
/// `work` stops the download). Items taken out meanwhile are added to
/// `dequeued`; other actions have nothing to act on yet.
async fn wait_or_cancel(
    work: BoxFuture<'static, Result<Sha256Digest, Failure>>,
    ctl: &mut mpsc::UnboundedReceiver<Control>,
    dequeued: &mut Vec<CandidateId>,
) -> Option<Result<Sha256Digest, Failure>> {
    let mut work = work.fuse();
    loop {
        let next = ctl.next().fuse();
        futures::pin_mut!(next);
        futures::select! {
            r = work => return Some(r),
            c = next => match c {
                Some(Control::Cancel) => return None,
                Some(Control::Dequeue(id)) => dequeued.push(id),
                Some(_) => {}
                // The caller dropped its controls: finish the download.
                None => return Some(work.await),
            },
        }
    }
}
