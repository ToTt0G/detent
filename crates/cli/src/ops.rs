//! The operations behind every command and MCP tool, independent of how the
//! result is printed: list devices, search for updates, plan and run an
//! install, read history, undo.

use std::{
    collections::{BTreeSet, HashSet},
    time::{Duration, Instant},
};

use detent_core::{
    CandidateId, Category,
    batch::{self, BatchPlan, Selection, SkipSet},
    device::{Device, SourceKind},
    eta::Eta,
    ids::EntryId,
    pipeline::{FailureAction, ItemState, Stage, StartFailure},
    policy::{Evaluation, OfferedUpdate},
    runner::{BatchEvent, BatchReport, Control},
};
use detent_ipc::ClientKind;
use detent_sources::{ScanEvent, Settings};
use futures::StreamExt;

use crate::{
    backend::Backend,
    error::{CliError, Exit},
    views::{
        DeviceJson, DeviceStatus, HistoryData, InstallData, InstallEventJson, InstallSummaryJson,
        NotOfferedJson, PlanData, RestorePointJson, ResultItemJson, ResultOutcomeJson, ScanData,
        SourceJson, UndoData, UndoItemJson, UpdateJson, UpdatesData, WarningJson,
    },
};

/// Every present device.
pub async fn devices(backend: &dyn Backend) -> Result<Vec<Device>, CliError> {
    let inv = backend.inventory()?;
    let mut devices = inv
        .devices()
        .await
        .map_err(|f| CliError::error(format!("Couldn't list devices: {}", f.message)))?;
    devices.sort_by(|a, b| (a.category(), a.name.as_str()).cmp(&(b.category(), b.name.as_str())));
    Ok(devices)
}

/// Which devices `scan` shows. The default shows all of them; every part that
/// is set must match.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceFilter {
    /// Any of these categories (empty: all).
    pub categories: BTreeSet<Category>,
    /// Any of these states (empty: all).
    pub statuses: Vec<DeviceStatus>,
    /// Text in the name, manufacturer, driver provider, INF name, instance id
    /// or a hardware id; case doesn't matter.
    pub query: Option<String>,
}

impl DeviceFilter {
    /// Whether `d` is shown.
    #[must_use]
    pub fn matches(&self, d: &DeviceJson) -> bool {
        (self.categories.is_empty()
            || self
                .categories
                .iter()
                .any(|c| crate::views::CategoryJson::from(*c) == d.category))
            && (self.statuses.is_empty() || self.statuses.contains(&d.status))
            && query_matches(
                self.query.as_deref(),
                [Some(d.name.as_str()), d.manufacturer.as_deref()]
                    .into_iter()
                    .chain(
                        d.driver
                            .iter()
                            .flat_map(|x| [Some(x.provider.as_str()), Some(x.inf_name.as_str())]),
                    )
                    .chain([Some(d.id.as_str())])
                    .chain(d.hardware_ids.iter().map(|h| Some(h.as_str())))
                    .flatten(),
            )
    }
}

/// Which updates `updates` shows, like [`DeviceFilter`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpdateFilter {
    /// Any of these categories (empty: all).
    pub categories: BTreeSet<Category>,
    /// Text in the device name, title, provider, update id or device id; case
    /// doesn't matter.
    pub query: Option<String>,
}

impl UpdateFilter {
    /// Whether `o` is shown.
    #[must_use]
    pub fn matches(&self, o: &OfferedUpdate) -> bool {
        let c = &o.candidate;
        (self.categories.is_empty() || self.categories.contains(&o.category))
            && query_matches(
                self.query.as_deref(),
                [
                    Some(o.device_name.as_str()),
                    Some(c.title.as_str()),
                    c.provider.as_deref(),
                    Some(c.id.as_str()),
                    Some(c.device.as_str()),
                ]
                .into_iter()
                .flatten(),
            )
    }
}

fn query_matches<'a>(query: Option<&str>, texts: impl IntoIterator<Item = &'a str>) -> bool {
    let Some(q) = query
        .map(|q| q.trim().to_lowercase())
        .filter(|q| !q.is_empty())
    else {
        return true;
    };
    texts.into_iter().any(|t| t.to_lowercase().contains(&q))
}

/// Every present device that `filter` lets through, and how many there are.
pub async fn scan(backend: &dyn Backend, filter: &DeviceFilter) -> Result<ScanData, CliError> {
    let all = devices(backend).await?;
    Ok(ScanData {
        total_devices: all.len(),
        devices: all
            .iter()
            .map(DeviceJson::from)
            .filter(|d| filter.matches(d))
            .collect(),
    })
}

/// How far a search is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchProgress {
    /// Sources that have finished.
    pub done: usize,
    /// Sources asked.
    pub total: usize,
    /// The sources still searching, in words (Detent's own text).
    pub waiting: Vec<&'static str>,
    /// Optional detail for long-running local indexing (e.g. driver packs).
    pub detail: Option<String>,
}

/// How long an earlier search still says what is offered.
pub const SEARCH_TTL: Duration = Duration::from_secs(15 * 60);

/// Result of a full search.
#[derive(Debug, Clone)]
pub struct Search {
    pub devices: Vec<Device>,
    /// Offers sorted by category, then device name. Ignored devices are not
    /// among them.
    pub evaluation: Evaluation,
    /// Offers for devices on the settings' ignored list.
    pub ignored: Vec<OfferedUpdate>,
    pub warnings: Vec<WarningJson>,
    /// When the search finished.
    pub finished: Instant,
    /// The settings it was made with.
    pub settings: Settings,
}

impl Search {
    /// Whether it still says what is offered: younger than [`SEARCH_TTL`], and
    /// the person has not changed the sources, the ignored devices or the
    /// driver server since (`now`).
    #[must_use]
    pub fn is_fresh(&self, now: &Settings) -> bool {
        self.finished.elapsed() < SEARCH_TTL
            && self.settings.sources == now.sources
            && self.settings.ignored == now.ignored
            && self.settings.depot == now.depot
    }

    /// The `updates` document.
    #[must_use]
    pub fn updates_data(&self, filter: &UpdateFilter) -> UpdatesData {
        let shown = |offers: &[OfferedUpdate]| -> Vec<UpdateJson> {
            offers
                .iter()
                .filter(|o| filter.matches(o))
                .map(UpdateJson::from)
                .collect()
        };
        let updates = shown(&self.evaluation.offered);
        UpdatesData {
            total_bytes: updates.iter().map(|u| u.size_bytes).sum(),
            updates,
            not_offered: self
                .evaluation
                .rejected
                .iter()
                .map(|(id, r)| NotOfferedJson::new(id, r))
                .collect(),
            warnings: self.warnings.clone(),
            total_updates: self.evaluation.offered.len(),
            ignored: shown(&self.ignored),
            age_seconds: self.finished.elapsed().as_secs(),
        }
    }
}

fn source_json(k: SourceKind) -> SourceJson {
    match k {
        SourceKind::WindowsUpdate => SourceJson::WindowsUpdate,
        SourceKind::Pack => SourceJson::Pack,
        SourceKind::Catalog => SourceJson::Catalog,
        SourceKind::Nvidia => SourceJson::Nvidia,
        SourceKind::Depot => SourceJson::Depot,
        SourceKind::Upstream => SourceJson::Upstream,
    }
}

/// One `DETENT_TIMINGS` line: `+1.234s <source>[/<upstream>] <what>`.
fn timing_line(t: std::time::Duration, ev: &ScanEvent) -> String {
    let at = format!("+{:.3}s", t.as_secs_f64());
    match ev {
        ScanEvent::Found(c) => {
            let from = match &c.source {
                detent_core::device::CandidateSource::Upstream { upstream, .. }
                | detent_core::device::CandidateSource::Depot { upstream, .. } => {
                    format!(
                        "{}/{}",
                        detent_sources::source_name(c.source.kind()),
                        upstream
                    )
                }
                _ => detent_sources::source_name(c.source.kind()).to_owned(),
            };
            format!(
                "{at} {} found {}",
                crate::human::clean(&from),
                crate::human::clean(c.id.as_str())
            )
        }
        ScanEvent::Progress {
            source,
            step: detent_core::source::ScanStep::IndexingPacks { done, total, .. },
            background,
        } => format!(
            "{at} {} indexing driver packs ({done}/{total}){}",
            detent_sources::source_name(*source),
            if *background { " [background]" } else { "" }
        ),
        ScanEvent::Failed { source, failure } => format!(
            "{at} {} failed: {}",
            detent_sources::source_name(*source),
            crate::human::clean(&failure.message)
        ),
        ScanEvent::SourceDone(s) => format!("{at} {} done", detent_sources::source_name(*s)),
    }
}

/// Lists devices, asks every source the settings ask for (each on its own
/// thread, as the app does), merges what they find (the same driver from
/// several sources counts once) and applies policy.
///
/// A failing source becomes a warning; if every source fails and nothing was
/// found, the search fails.
pub async fn search(backend: &dyn Backend) -> Result<Search, CliError> {
    search_with(backend, |_| {}).await
}

/// [`search`], calling `on_progress` when it starts and as each source
/// finishes.
pub async fn search_with(
    backend: &dyn Backend,
    mut on_progress: impl FnMut(SearchProgress),
) -> Result<Search, CliError> {
    let devices = devices(backend).await?;
    let sources = backend.sources()?;
    let settings = backend.settings();
    let total = sources.len();
    let mut waiting: Vec<SourceKind> = sources.iter().map(|s| s.kind()).collect();
    let progress = |waiting: &[SourceKind], detail: Option<String>| SearchProgress {
        done: total - waiting.len(),
        total,
        waiting: waiting
            .iter()
            .map(|k| detent_sources::source_name(*k))
            .collect(),
        detail,
    };
    on_progress(progress(&waiting, None));
    let mut candidates = Vec::new();
    let mut warnings = Vec::new();
    let mut failed = HashSet::new();
    let mut last_pack_reported: Option<usize> = None;
    let mut detail: Option<String> = None;
    let mut events = detent_sources::scan_all(sources, devices.clone());
    // DETENT_TIMINGS=1: each source's answers with the time, on stderr
    // (docs/CLI.md, "For contributors").
    let timings = std::env::var_os("DETENT_TIMINGS").is_some_and(|v| v == "1");
    let start = std::time::Instant::now();
    while let Some(ev) = events.next().await {
        if timings {
            eprintln!("{}", timing_line(start.elapsed(), &ev));
        }
        match ev {
            ScanEvent::Found(c) => candidates.push(*c),
            ScanEvent::Progress {
                step: detent_core::source::ScanStep::IndexingPacks { done, total, .. },
                ..
            } => {
                let emit = last_pack_reported
                    .is_none_or(|prev| done >= total || done.saturating_sub(prev) >= 5);
                if emit && total > 0 {
                    last_pack_reported = Some(done);
                    detail = Some(format!("indexing driver packs ({done}/{total})"));
                    on_progress(progress(&waiting, detail.clone()));
                }
            }
            ScanEvent::Failed { source, failure } => {
                failed.insert(source);
                warnings.push(WarningJson {
                    source: source_json(source),
                    message: crate::views::sanitize_untrusted(&failure.message),
                });
            }
            ScanEvent::SourceDone(kind) => {
                if kind == SourceKind::Upstream {
                    detail = None;
                }
                if let Some(i) = waiting.iter().position(|k| *k == kind) {
                    waiting.remove(i);
                }
                on_progress(progress(&waiting, detail.clone()));
            }
        }
    }
    if candidates.is_empty() && total > 0 && failed.len() == total {
        let why: Vec<&str> = warnings.iter().map(|w| w.message.as_str()).collect();
        return Err(CliError::error(format!(
            "Couldn't search for updates: {}",
            why.join("; ")
        )));
    }
    let detent_sources::Offers {
        mut evaluation,
        ignored,
        ..
    } = detent_sources::evaluate(&devices, &candidates, &settings);
    evaluation.offered.sort_by(|a, b| {
        (a.category, a.device_name.as_str()).cmp(&(b.category, b.device_name.as_str()))
    });
    Ok(Search {
        devices,
        evaluation,
        ignored,
        warnings,
        finished: Instant::now(),
        settings,
    })
}

/// What to install, as the command line or an MCP call said it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Request {
    /// Explicit update ids (firmware allowed, skips ignored).
    pub ids: Vec<String>,
    /// Every offer except firmware and skips.
    pub all: bool,
    /// Restrict to these categories.
    pub categories: Vec<String>,
    /// Update ids or category names to leave out.
    pub skip: Vec<String>,
}

/// Parses a category name as people type it (`display`, `USB`, `printers`).
pub fn parse_category(s: &str) -> Option<Category> {
    Category::ALL
        .into_iter()
        .find(|c| c.label().eq_ignore_ascii_case(s.trim()))
}

/// Category names as people type them.
///
/// # Errors
/// An unknown category (exit 2), naming the ones there are.
pub fn parse_categories<S: AsRef<str>>(names: &[S]) -> Result<BTreeSet<Category>, CliError> {
    names
        .iter()
        .map(|n| {
            let n = n.as_ref();
            parse_category(n).ok_or_else(|| {
                CliError::usage(format!(
                    "Unknown category {n:?}. Categories: {}",
                    category_names()
                ))
            })
        })
        .collect()
}

fn category_names() -> String {
    Category::ALL
        .iter()
        .map(|c| c.label().to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Turns a request into a plan over `offers`. Unknown ids or categories are
/// errors (exit 5 / 2), never silently dropped.
pub fn plan(offers: &[OfferedUpdate], req: &Request) -> Result<BatchPlan, CliError> {
    let known = |id: &str| offers.iter().any(|o| o.candidate.id.as_str() == id);
    if !req.ids.is_empty() {
        if req.all || !req.categories.is_empty() || !req.skip.is_empty() {
            return Err(CliError::usage(
                "Cannot combine explicit update ids with --all, --category or --skip",
            ));
        }
        let unknown: Vec<&str> = req
            .ids
            .iter()
            .map(String::as_str)
            .filter(|id| !known(id))
            .collect();
        if !unknown.is_empty() {
            return Err(CliError::not_found(format!(
                "No update with id {}. Run `detent updates` to see what's offered",
                unknown.join(", ")
            )));
        }
        let ids: BTreeSet<CandidateId> = offers
            .iter()
            .filter(|o| req.ids.iter().any(|id| id == o.candidate.id.as_str()))
            .map(|o| o.candidate.id.clone())
            .collect();
        return Ok(batch::plan(
            offers,
            &Selection::Only(ids),
            &SkipSet::default(),
        ));
    }
    if !req.all && req.categories.is_empty() {
        return Err(CliError::usage(
            "Say what to install: update ids, --all, or --category",
        ));
    }
    let mut skip = SkipSet::default();
    if !req.categories.is_empty() {
        let wanted = parse_categories(&req.categories)?;
        skip.categories = Category::ALL
            .into_iter()
            .filter(|c| !wanted.contains(c))
            .collect();
    }
    for s in &req.skip {
        if let Some(c) = parse_category(s) {
            skip.categories.insert(c);
        } else if known(s) {
            if let Ok(id) = CandidateId::new(s.as_str()) {
                skip.candidates.insert(id);
            }
        } else {
            return Err(CliError::not_found(format!(
                "--skip {s}: no such update id or category. Categories: {}",
                category_names()
            )));
        }
    }
    Ok(batch::plan(offers, &Selection::All, &skip))
}

/// The `plan` document for `req` over what `search` found: what an install
/// would do. Starts nothing and needs no helper.
pub fn plan_data(search: &Search, req: &Request) -> Result<PlanData, CliError> {
    let offers = &search.evaluation.offered;
    let plan = plan(offers, req)?;
    Ok(PlanData::new(&plan, offers, &search.warnings))
}

/// Install options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstallOptions {
    /// Retry each failed driver once automatically.
    pub retry_once: bool,
    /// Who is asking (shown by the helper; MCP installs are always confirmed).
    pub client: ClientKind,
}

/// The outcome of [`install`].
#[derive(Debug, Clone)]
pub struct Installed {
    pub data: InstallData,
    pub exit: Exit,
}

const PROGRESS_EVERY: Duration = Duration::from_millis(500);

/// Runs `plan` through the backend's runner, reporting events as they come.
///
/// The batch finishes on its own: once everything has settled the CLI retries
/// each retryable failure once (unless disabled), then closes the batch.
pub async fn install(
    backend: &dyn Backend,
    plan: &BatchPlan,
    opts: InstallOptions,
    mut on_event: impl FnMut(InstallEventJson),
) -> Result<Installed, CliError> {
    let runner = backend.runner(opts.client)?;
    let journal_before = backend
        .journal()
        .ok()
        .and_then(|j| j.entries.last().map(|e| e.id));
    on_event(InstallEventJson::plan(plan));

    let (driver, mut handle) = runner.run(plan.clone());
    let mut retried: HashSet<CandidateId> = HashSet::new();
    // Items that really started (downloading or later); only those are tried
    // again.
    let mut started: HashSet<CandidateId> = HashSet::new();
    let mut last_progress: Option<Instant> = None;
    let mut report: Option<BatchReport> = None;
    let consume = async {
        while let Some(ev) = handle.events.next().await {
            match ev {
                BatchEvent::Started { .. } => {}
                BatchEvent::RestorePoint(s) => {
                    on_event(InstallEventJson::RestorePoint(RestorePointJson::from(&s)));
                }
                BatchEvent::Item(v) => {
                    if matches!(
                        v.state,
                        ItemState::Downloading { .. }
                            | ItemState::Verifying
                            | ItemState::Ready
                            | ItemState::Installing
                            | ItemState::Done { .. }
                    ) {
                        started.insert(v.id.clone());
                    }
                    on_event(InstallEventJson::item(&v));
                }
                BatchEvent::Progress {
                    downloaded_bytes,
                    total_bytes,
                    eta,
                    ..
                } => {
                    let now = Instant::now();
                    if last_progress.is_none_or(|t| now.duration_since(t) >= PROGRESS_EVERY) {
                        last_progress = Some(now);
                        on_event(InstallEventJson::Progress {
                            downloaded_bytes,
                            total_bytes,
                            eta_seconds: match eta {
                                Eta::Remaining(s) => Some(s),
                                Eta::Done => Some(0),
                                Eta::Measuring => None,
                            },
                            eta_text: eta.text().to_string(),
                        });
                    }
                }
                BatchEvent::Rejected { action, error } => {
                    let id = match &action {
                        Control::Retry(id) | Control::Dequeue(id) => Some(id.to_string()),
                        Control::Enqueue(o) => Some(o.candidate.id.to_string()),
                        Control::Cancel | Control::Close => None,
                    };
                    on_event(InstallEventJson::Refused {
                        id,
                        reason: crate::views::sanitize_untrusted(&error.to_string()),
                    });
                }
                BatchEvent::Idle(r) => {
                    let mut sent = false;
                    // The batch itself didn't start: the person chose Cancel in
                    // Detent's window, refused UAC, or a check failed. Trying
                    // again would ask the person again. This holds even for
                    // items seen downloading: vendor drivers and driver packs
                    // are prepared before the helper asks.
                    if opts.retry_once && start_failure(&r).is_none() {
                        for it in &r.items {
                            let retryable = matches!(
                                it.state,
                                ItemState::Failed {
                                    retryable: true,
                                    ..
                                }
                            ) && it.failure_action == Some(FailureAction::Retry);
                            if retryable
                                && started.contains(&it.id)
                                && retried.insert(it.id.clone())
                            {
                                on_event(InstallEventJson::Retrying {
                                    id: it.id.to_string(),
                                });
                                let _ =
                                    handle.control.unbounded_send(Control::Retry(it.id.clone()));
                                sent = true;
                            }
                        }
                    }
                    if !sent {
                        let _ = handle.control.unbounded_send(Control::Close);
                    }
                }
                BatchEvent::Finished(r) => report = Some(r),
            }
        }
    };
    futures::join!(driver, consume);

    let report = report
        .ok_or_else(|| CliError::error("The install stopped without reporting how it ended"))?;
    let batch = backend.journal().ok().and_then(|j| {
        j.entries
            .iter()
            .rev()
            .find(|e| {
                Some(e.id) > journal_before
                    && matches!(e.kind, detent_core::journal::EntryKind::Batch(_))
            })
            .map(|e| e.id.0)
    });
    let mut data = install_data(plan, &report, batch);
    let nothing_installed = data.summary.installed == 0;
    // The helper client says why a batch never started; older runners don't.
    let reason = nothing_installed.then(|| start_failure(&report)).flatten();
    let never_started = nothing_installed && started.is_empty();
    data.not_started = reason.map(Into::into);
    let exit = if let Some(r) = reason {
        start_failure_exit(r)
    } else if never_started && !data.items.is_empty() {
        Exit::Declined
    } else if data.summary.failed > 0 {
        Exit::PartialFailure
    } else if data.summary.installed == 0 && data.summary.cancelled > 0 {
        Exit::Declined
    } else {
        Exit::Ok
    };
    Ok(Installed { data, exit })
}

/// Why the batch never started, if an item says (`Stage::Start`).
fn start_failure(report: &BatchReport) -> Option<StartFailure> {
    report.items.iter().find_map(|it| match &it.state {
        ItemState::Failed {
            stage: Stage::Start(r),
            ..
        } => Some(*r),
        _ => None,
    })
}

/// The exit code for a batch that never started.
fn start_failure_exit(r: StartFailure) -> Exit {
    match r {
        StartFailure::ElevationDeclined | StartFailure::Declined => Exit::Declined,
        StartFailure::NoLongerOffered => Exit::NotFound,
        StartFailure::HelperNotStarted | StartFailure::ConnectionLost => Exit::Unavailable,
        StartFailure::PreflightBlocked
        | StartFailure::Busy
        | StartFailure::Refused
        | StartFailure::VersionMismatch
        | StartFailure::HelperError => Exit::Error,
    }
}

fn install_data(plan: &BatchPlan, report: &BatchReport, batch: Option<u64>) -> InstallData {
    let items: Vec<ResultItemJson> = report
        .items
        .iter()
        .filter_map(|it| {
            let o = plan.items.iter().find(|o| o.candidate.id == it.id)?;
            let (outcome, reboot_required, message) = match &it.state {
                ItemState::Done { reboot_required } => {
                    (ResultOutcomeJson::Installed, *reboot_required, None)
                }
                ItemState::Failed { message, .. } => (
                    ResultOutcomeJson::Failed,
                    false,
                    Some(crate::views::sanitize_untrusted(message)),
                ),
                _ => (ResultOutcomeJson::Cancelled, false, None),
            };
            let bound = report
                .installed
                .iter()
                .find(|(id, _)| id == &it.id)
                .and_then(|(_, out)| out.bound_after.as_ref())
                .and_then(|d| d.version);
            let to = if outcome == ResultOutcomeJson::Installed {
                bound.or(o.candidate.version)
            } else {
                o.candidate.version
            };
            Some(ResultItemJson {
                id: it.id.to_string(),
                device_id: o.candidate.device.to_string(),
                device_name: crate::views::sanitize_untrusted(o.device_name.as_str()),
                outcome,
                from_version: o.installed_version.map(|v| v.to_string()),
                to_version: to.map(|v| v.to_string()),
                reboot_required,
                message,
            })
        })
        .collect();
    let count = |k: ResultOutcomeJson| items.iter().filter(|i| i.outcome == k).count();
    InstallData {
        batch,
        summary: InstallSummaryJson {
            installed: count(ResultOutcomeJson::Installed),
            failed: count(ResultOutcomeJson::Failed),
            cancelled: count(ResultOutcomeJson::Cancelled),
        },
        reboot_required: items.iter().any(|i| i.reboot_required),
        restore_point: report.restore_point.as_ref().map(RestorePointJson::from),
        items,
        not_started: None,
    }
}

/// The history document.
pub fn history(backend: &dyn Backend) -> Result<HistoryData, CliError> {
    Ok(HistoryData::new(
        &backend.journal()?,
        detent_ipc::boot_time(),
    ))
}

/// Rolls back what history entry `entry` changed (default: the most recent
/// entry with anything left to undo), newest device first.
pub async fn undo(
    backend: &dyn Backend,
    entry: Option<u64>,
    client: ClientKind,
) -> Result<(UndoData, Exit), CliError> {
    let journal = backend.journal()?;
    let entry = match entry {
        Some(n) => {
            let id = EntryId(n);
            if journal.get(id).is_none() {
                return Err(CliError::not_found(format!(
                    "There's no history entry #{n}. Run `detent history`"
                )));
            }
            id
        }
        None => journal
            .last_undoable()
            .ok_or_else(|| CliError::not_found("Nothing to undo"))?,
    };
    let targets = journal.undo_targets(entry);
    if targets.is_empty() {
        return Err(CliError::not_found(format!(
            "Nothing left to undo in #{}",
            entry.0
        )));
    }
    // One request for the whole entry: the helper shows one confirmation
    // window listing every device (declined or unreachable: nothing was
    // attempted, and that is the error).
    let results = backend.rollback_entry(entry, client).await?;
    let name_of = |device: &detent_core::DeviceInstanceId| {
        targets
            .iter()
            .find(|t| &t.device == device)
            .map_or_else(|| device.to_string(), |t| t.device_name.to_string())
    };
    let items: Vec<UndoItemJson> = results
        .into_iter()
        .map(|d| match d.result {
            Ok(out) => UndoItemJson {
                device_name: name_of(&d.device),
                device_id: d.device.to_string(),
                succeeded: true,
                method: Some(out.method.into()),
                driver: out.bound_after.as_ref().map(Into::into),
                message: None,
                reboot_required: out.reboot_required,
            },
            Err(message) => UndoItemJson {
                device_name: crate::views::sanitize_untrusted(&name_of(&d.device)),
                device_id: d.device.to_string(),
                succeeded: false,
                method: None,
                driver: None,
                message: Some(crate::views::sanitize_untrusted(&message)),
                reboot_required: false,
            },
        })
        .collect();
    if items.is_empty() {
        return Err(CliError::error(format!(
            "Detent's helper undid nothing in #{}",
            entry.0
        )));
    }
    let exit = if items.iter().all(|i| i.succeeded) {
        Exit::Ok
    } else {
        Exit::PartialFailure
    };
    let data = UndoData {
        entry: entry.0,
        reboot_required: items.iter().any(|i| i.reboot_required),
        items,
    };
    Ok((data, exit))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        args::{FakeSet, FakeTiming},
        backend::FakeBackend,
    };
    use futures::{FutureExt, executor::block_on};

    fn fake() -> FakeBackend {
        FakeBackend::new(FakeSet::Prototype, FakeTiming::Instant)
    }

    fn offers() -> Vec<OfferedUpdate> {
        block_on(search(&fake())).unwrap().evaluation.offered
    }

    #[test]
    fn search_offers_the_prototype_five_sorted() {
        let s = block_on(search(&fake())).unwrap();
        let names: Vec<&str> = s
            .evaluation
            .offered
            .iter()
            .map(|o| o.device_name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "NVIDIA GeForce RTX 4070",
                "Intel Wi-Fi 6E AX211",
                "Realtek High Definition Audio",
                "Intel Serial IO I2C Host Controller",
                "Fingerprint reader (Goodix)",
            ]
        );
        assert!(s.warnings.is_empty());
    }

    #[test]
    fn filters_narrow_and_say_the_total() {
        let b = fake();
        let all = block_on(scan(&b, &DeviceFilter::default())).unwrap();
        assert_eq!(all.devices.len(), all.total_devices);
        let f = DeviceFilter {
            statuses: vec![DeviceStatus::NeedsDriver],
            ..DeviceFilter::default()
        };
        let d = block_on(scan(&b, &f)).unwrap();
        assert_eq!(d.devices.len(), 1);
        assert_eq!(d.total_devices, all.total_devices);
        let q = |s: &str| DeviceFilter {
            query: Some(s.into()),
            ..DeviceFilter::default()
        };
        assert_eq!(
            block_on(scan(&b, &q(" GEFORCE "))).unwrap().devices.len(),
            1
        );
        assert_eq!(
            block_on(scan(&b, &q("ven_de7e&dev_0000")))
                .unwrap()
                .devices
                .len(),
            1
        );
        assert!(
            block_on(scan(&b, &q("nonesuch")))
                .unwrap()
                .devices
                .is_empty()
        );

        let s = block_on(search(&b)).unwrap();
        let u = s.updates_data(&UpdateFilter {
            categories: parse_categories(&["audio"]).unwrap(),
            query: Some("realtek".into()),
        });
        assert_eq!((u.updates.len(), u.total_updates), (1, 5));
        assert_eq!(u.total_bytes, u.updates[0].size_bytes);
        assert_eq!(parse_categories(&["gpu"]).unwrap_err().exit, Exit::Usage);
    }

    #[test]
    fn a_search_reports_each_source_and_ages_with_the_settings() {
        let mut seen = Vec::new();
        let s = block_on(search_with(&fake(), |p| seen.push(p))).unwrap();
        assert_eq!(seen[0].done, 0);
        assert_eq!(seen.len(), seen[0].total + 1);
        let last = seen.last().unwrap();
        assert_eq!(last.done, last.total);
        assert!(last.waiting.is_empty());

        let mut now = s.settings.clone();
        now.restore_point = !now.restore_point;
        assert!(s.is_fresh(&now), "an unrelated setting");
        now.ignored.push("x".into());
        assert!(!s.is_fresh(&now));
        let mut old = s.clone();
        if let Some(t) = Instant::now().checked_sub(SEARCH_TTL) {
            old.finished = t;
            assert!(!old.is_fresh(&s.settings));
        }
    }

    #[test]
    fn plan_by_ids_and_unknown_ids() {
        let o = offers();
        let id = o[2].candidate.id.to_string();
        let p = plan(
            &o,
            &Request {
                ids: vec![id.clone()],
                ..Request::default()
            },
        )
        .unwrap();
        assert_eq!(p.items.len(), 1);
        assert_eq!(p.items[0].candidate.id.as_str(), id);
        let e = plan(
            &o,
            &Request {
                ids: vec![id, "wu:nope:1".into()],
                ..Request::default()
            },
        )
        .unwrap_err();
        assert_eq!(e.exit, Exit::NotFound);
        assert!(e.message.contains("wu:nope:1"));
    }

    #[test]
    fn plan_all_with_category_and_id_skips() {
        let o = offers();
        let p = plan(
            &o,
            &Request {
                all: true,
                skip: vec!["Display".into(), o[1].candidate.id.to_string()],
                ..Request::default()
            },
        )
        .unwrap();
        let names: Vec<&str> = p.items.iter().map(|i| i.device_name.as_str()).collect();
        assert_eq!(
            names,
            [
                "Realtek High Definition Audio",
                "Intel Serial IO I2C Host Controller",
                "Fingerprint reader (Goodix)",
            ]
        );
        assert_eq!(p.excluded.len(), 2);
    }

    #[test]
    fn plan_by_category() {
        let o = offers();
        let p = plan(
            &o,
            &Request {
                categories: vec!["audio".into(), "NETWORK".into()],
                ..Request::default()
            },
        )
        .unwrap();
        let names: Vec<&str> = p.items.iter().map(|i| i.device_name.as_str()).collect();
        // Network installs after normal drivers.
        assert_eq!(
            names,
            ["Realtek High Definition Audio", "Intel Wi-Fi 6E AX211"]
        );
        let e = plan(
            &o,
            &Request {
                categories: vec!["gpu".into()],
                ..Request::default()
            },
        )
        .unwrap_err();
        assert_eq!(e.exit, Exit::Usage);
        let e = plan(
            &o,
            &Request {
                all: true,
                skip: vec!["nonsense".into()],
                ..Request::default()
            },
        )
        .unwrap_err();
        assert_eq!(e.exit, Exit::NotFound);
        assert_eq!(plan(&o, &Request::default()).unwrap_err().exit, Exit::Usage);
    }

    #[test]
    fn install_all_retries_the_flaky_driver_once_and_journals() {
        let b = fake();
        let o = block_on(search(&b)).unwrap().evaluation.offered;
        let p = plan(
            &o,
            &Request {
                all: true,
                ..Request::default()
            },
        )
        .unwrap();
        let mut events = Vec::new();
        let r = block_on(install(
            &b,
            &p,
            InstallOptions {
                retry_once: true,
                client: ClientKind::Cli,
            },
            |e| events.push(e),
        ))
        .unwrap();
        assert_eq!(r.exit, Exit::Ok);
        assert_eq!(r.data.summary.installed, 5);
        assert!(r.data.reboot_required); // the GPU
        assert_eq!(r.data.batch, Some(2));
        assert!(matches!(events[0], InstallEventJson::Plan { .. }));
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e, InstallEventJson::Retrying { .. }))
                .count(),
            1
        );
        let h = history(&b).unwrap();
        assert_eq!(h.entries[0].id, 2);
        assert_eq!(h.last_undoable, Some(2));
    }

    #[test]
    fn install_without_retry_reports_partial_failure() {
        let b = fake();
        let o = block_on(search(&b)).unwrap().evaluation.offered;
        let realtek = o
            .iter()
            .find(|o| o.device_name.as_str().starts_with("Realtek"))
            .unwrap();
        let p = plan(
            &o,
            &Request {
                ids: vec![realtek.candidate.id.to_string()],
                ..Request::default()
            },
        )
        .unwrap();
        let r = block_on(install(
            &b,
            &p,
            InstallOptions {
                retry_once: false,
                client: ClientKind::Cli,
            },
            |_| {},
        ))
        .unwrap();
        assert_eq!(r.exit, Exit::PartialFailure);
        assert_eq!(r.data.summary.failed, 1);
        assert!(
            r.data.items[0]
                .message
                .as_deref()
                .unwrap()
                .contains("0x800f0247")
        );
    }

    /// A runner whose batch never starts, like the helper client when the
    /// person chooses Cancel in Detent's window: every item fails (retryable,
    /// so the app can offer Retry) without any work, then it waits.
    struct NeverStarts(Stage);

    impl detent_core::source::BatchRunner for NeverStarts {
        fn run(
            &self,
            plan: BatchPlan,
        ) -> (
            futures::future::BoxFuture<'static, ()>,
            detent_core::source::BatchHandle,
        ) {
            use detent_core::pipeline::{ItemView, summarize};
            use futures::FutureExt;
            let (tx, events) = futures::channel::mpsc::unbounded();
            let (control, mut rx) = futures::channel::mpsc::unbounded();
            let items: Vec<ItemView> = plan
                .items
                .iter()
                .map(|o| ItemView {
                    id: o.candidate.id.clone(),
                    tier: o.tier,
                    size_bytes: o.candidate.size_bytes,
                    state: ItemState::Failed {
                        stage: self.0,
                        retryable: true,
                        message: "You chose Cancel in Detent's confirmation window.".into(),
                    },
                    failures: 1,
                    failure_action: Some(FailureAction::Retry),
                })
                .collect();
            let fut = async move {
                let report = BatchReport {
                    summary: summarize(&items),
                    items: items.clone(),
                    installed: vec![],
                    restore_point: None,
                };
                let _ = tx.unbounded_send(BatchEvent::Started {
                    items: items.clone(),
                });
                for i in &items {
                    let _ = tx.unbounded_send(BatchEvent::Item(i.clone()));
                }
                let _ = tx.unbounded_send(BatchEvent::Idle(report.clone()));
                // Any retry here would mean asking the person again.
                if let Some(c) = rx.next().await {
                    assert!(matches!(c, Control::Close), "unexpected {c:?}");
                }
                let _ = tx.unbounded_send(BatchEvent::Finished(report));
            }
            .boxed();
            (fut, detent_core::source::BatchHandle { events, control })
        }
    }

    struct DeclineBackend(FakeBackend, Stage);

    impl Backend for DeclineBackend {
        fn label(&self) -> String {
            self.0.label()
        }
        fn inventory(
            &self,
        ) -> Result<std::sync::Arc<dyn detent_core::source::Inventory>, CliError> {
            self.0.inventory()
        }
        fn sources(
            &self,
        ) -> Result<Vec<std::sync::Arc<dyn detent_core::source::Source>>, CliError> {
            self.0.sources()
        }
        fn runner(
            &self,
            _: ClientKind,
        ) -> Result<std::sync::Arc<dyn detent_core::source::BatchRunner>, CliError> {
            Ok(std::sync::Arc::new(NeverStarts(self.1)))
        }
        fn journal(&self) -> Result<detent_core::journal::Journal, CliError> {
            self.0.journal()
        }
        fn rollback_entry(
            &self,
            entry: detent_core::ids::EntryId,
            c: ClientKind,
        ) -> futures::future::BoxFuture<'_, Result<Vec<crate::backend::DeviceUndo>, CliError>>
        {
            self.0.rollback_entry(entry, c)
        }
    }

    /// The fake PC, with the helper's undo answer scripted.
    struct ScriptedUndo(
        FakeBackend,
        Result<Vec<Result<(), String>>, CliError>,
        std::sync::Mutex<Vec<detent_core::ids::EntryId>>,
    );

    impl Backend for ScriptedUndo {
        fn label(&self) -> String {
            self.0.label()
        }
        fn inventory(
            &self,
        ) -> Result<std::sync::Arc<dyn detent_core::source::Inventory>, CliError> {
            self.0.inventory()
        }
        fn sources(
            &self,
        ) -> Result<Vec<std::sync::Arc<dyn detent_core::source::Source>>, CliError> {
            self.0.sources()
        }
        fn runner(
            &self,
            c: ClientKind,
        ) -> Result<std::sync::Arc<dyn detent_core::source::BatchRunner>, CliError> {
            self.0.runner(c)
        }
        fn journal(&self) -> Result<detent_core::journal::Journal, CliError> {
            self.0.journal()
        }
        fn rollback_entry(
            &self,
            entry: detent_core::ids::EntryId,
            _: ClientKind,
        ) -> futures::future::BoxFuture<'_, Result<Vec<crate::backend::DeviceUndo>, CliError>>
        {
            self.2.lock().unwrap().push(entry);
            let j = self.0.journal().unwrap();
            let targets = j.undo_targets(entry);
            let r = self.1.clone().map(|results| {
                results
                    .into_iter()
                    .zip(targets)
                    .map(|(r, t)| crate::backend::DeviceUndo {
                        device: t.device,
                        result: r.map(|()| detent_core::source::RollbackOutcome {
                            method: detent_core::journal::RollbackMethod::DiRollbackDriver,
                            bound_after: t.restores,
                            reboot_required: true,
                        }),
                    })
                    .collect()
            });
            futures::future::ready(r).boxed()
        }
    }

    #[test]
    fn undo_is_one_request_for_the_whole_entry() {
        // Declined in the helper's window: nothing attempted, exit 4.
        let b = ScriptedUndo(
            fake(),
            Err(CliError {
                exit: Exit::Declined,
                message: "declined".into(),
            }),
            std::sync::Mutex::default(),
        );
        let e = block_on(undo(&b, None, ClientKind::Cli)).unwrap_err();
        assert_eq!(e.exit, Exit::Declined);
        assert_eq!(b.2.lock().unwrap().len(), 1);
        // A device that could not be rolled back: partial failure, with the
        // helper's message and the journal's device name.
        let b = ScriptedUndo(
            fake(),
            Ok(vec![Err("no earlier driver".into())]),
            std::sync::Mutex::default(),
        );
        let (d, exit) = block_on(undo(&b, Some(1), ClientKind::Cli)).unwrap();
        assert_eq!(exit, Exit::PartialFailure);
        assert_eq!(*b.2.lock().unwrap(), [detent_core::ids::EntryId(1)]);
        assert!(!d.items[0].succeeded);
        assert_eq!(d.items[0].message.as_deref(), Some("no earlier driver"));
        let j = b.0.journal().unwrap();
        let t = &j.undo_targets(detent_core::ids::EntryId(1))[0];
        assert_eq!(d.items[0].device_name, t.device_name.to_string());
        // Rolled back, restart needed.
        let b = ScriptedUndo(fake(), Ok(vec![Ok(())]), std::sync::Mutex::default());
        let (d, exit) = block_on(undo(&b, Some(1), ClientKind::Cli)).unwrap();
        assert_eq!(exit, Exit::Ok);
        assert!(d.items[0].succeeded && d.reboot_required);
        // The helper answered with nothing: an error, not success.
        let b = ScriptedUndo(fake(), Ok(vec![]), std::sync::Mutex::default());
        let e = block_on(undo(&b, Some(1), ClientKind::Cli)).unwrap_err();
        assert_eq!(e.exit, Exit::Error);
    }

    fn never_started(stage: Stage) -> (Installed, Vec<InstallEventJson>) {
        let b = DeclineBackend(fake(), stage);
        let o = block_on(search(&b)).unwrap().evaluation.offered;
        let p = plan(
            &o,
            &Request {
                all: true,
                ..Request::default()
            },
        )
        .unwrap();
        let mut events = Vec::new();
        let r = block_on(install(
            &b,
            &p,
            InstallOptions {
                retry_once: true,
                client: ClientKind::Cli,
            },
            |e| events.push(e),
        ))
        .unwrap();
        (r, events)
    }

    #[test]
    fn structured_start_failures_pick_the_exit_code() {
        use crate::views::StartFailureJson as J;
        for (why, exit, json) in [
            (StartFailure::Declined, Exit::Declined, J::Declined),
            (
                StartFailure::ElevationDeclined,
                Exit::Declined,
                J::ElevationDeclined,
            ),
            (
                StartFailure::HelperNotStarted,
                Exit::Unavailable,
                J::HelperNotStarted,
            ),
            (
                StartFailure::NoLongerOffered,
                Exit::NotFound,
                J::NoLongerOffered,
            ),
            (StartFailure::Busy, Exit::Error, J::Busy),
        ] {
            let (r, events) = never_started(Stage::Start(why));
            assert_eq!(r.exit, exit, "{why:?}");
            assert_eq!(r.data.not_started, Some(json));
            assert!(
                !events
                    .iter()
                    .any(|e| matches!(e, InstallEventJson::Retrying { .. }))
            );
        }
    }

    #[test]
    fn a_batch_that_never_started_is_not_retried_and_exits_declined() {
        let b = DeclineBackend(fake(), Stage::Install);
        let o = block_on(search(&b)).unwrap().evaluation.offered;
        let p = plan(
            &o,
            &Request {
                all: true,
                ..Request::default()
            },
        )
        .unwrap();
        let mut events = Vec::new();
        let r = block_on(install(
            &b,
            &p,
            InstallOptions {
                retry_once: true,
                client: ClientKind::Cli,
            },
            |e| events.push(e),
        ))
        .unwrap();
        assert_eq!(r.exit, Exit::Declined);
        assert_eq!(r.data.summary.failed, 5);
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, InstallEventJson::Retrying { .. }))
        );
    }

    #[test]
    fn undo_last_then_nothing_left() {
        let b = fake();
        let (d, exit) = block_on(undo(&b, Some(1), ClientKind::Cli)).unwrap();
        assert_eq!(exit, Exit::Ok);
        assert_eq!(d.entry, 1);
        assert!(d.items[0].succeeded);
        let e = block_on(undo(&b, Some(1), ClientKind::Cli)).unwrap_err();
        assert_eq!(e.exit, Exit::NotFound);
        let e = block_on(undo(&b, Some(99), ClientKind::Cli)).unwrap_err();
        assert_eq!(e.exit, Exit::NotFound);
        // Undo with no number now undoes the rollback (it's the latest).
        let (d, _) = block_on(undo(&b, None, ClientKind::Cli)).unwrap();
        assert_eq!(d.entry, 2);
    }

    #[test]
    fn categories_parse_like_people_type_them() {
        assert_eq!(parse_category("usb"), Some(Category::Usb));
        assert_eq!(parse_category(" Printers "), Some(Category::Printers));
        assert_eq!(parse_category("gpu"), None);
    }
}
