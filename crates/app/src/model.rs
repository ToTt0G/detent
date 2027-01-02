//! What the app shows and what a click does: modes, the drivers on the ring,
//! the shared skip set, the install queue as the batch runner reports it, and
//! the words for the knob, the slot and screen readers (SPEC §5.5, §5.6, §6,
//! §8, §12). No GPUI types: the view renders this and runs the [`Effect`]s it
//! returns against the backend.
//!
//! Driver indices are stable for the whole scan (the order drivers were found
//! in); the ring shows them grouped by device class ([`Category::ALL`]).

use std::collections::{HashMap, HashSet};

use detent_core::{
    Category, LeftOut, SkipSet,
    batch::{self, BatchPlan, Selection},
    device::CandidateSource,
    eta::Eta,
    ids::CandidateId,
    pipeline::{ActionError, FailureAction, ItemState, ItemView, Stage, StartFailure},
    policy::{OfferedUpdate, Tier},
    runner::{BatchEvent, Control},
};

use crate::geom::{Key, Ring};

/// What the whole window is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Idle,
    Scanning,
    Results,
    Working,
    Done,
    UpToDate,
    Restart,
    Error,
    Undoing,
}

/// A driver's install state as the ring shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum St {
    /// Not installed (waiting, queued, downloading or installing).
    Pend,
    /// Installed this session.
    Done,
    /// The last attempt failed.
    Failed,
}

/// One underlying device/offer inside a ring wedge (`Driver`). Most wedges
/// hold one member; identical devices sharing the same package and display
/// name collapse into one wedge (`AMD PCI ×2`).
#[derive(Debug, Clone)]
pub(crate) struct Member {
    pub offer: OfferedUpdate,
    pub st: St,
    pub dl: f32,
    pub dl_unknown: bool,
    pub loading: bool,
    pub fill: f32,
    pub installing_since: Option<f64>,
    pub failures: u8,
    pub failure_action: Option<FailureAction>,
    pub fail_stage: Option<Stage>,
    pub fail_retryable: bool,
    pub fail_note: Option<String>,
    pub reboot_required: bool,
}

impl Member {
    fn new(offer: OfferedUpdate) -> Self {
        Self {
            offer,
            st: St::Pend,
            dl: 0.0,
            dl_unknown: false,
            loading: false,
            fill: 0.0,
            installing_since: None,
            failures: 0,
            failure_action: None,
            fail_stage: None,
            fail_retryable: false,
            fail_note: None,
            reboot_required: false,
        }
    }
}

/// One offered driver (or a collapsed group of identical devices sharing one
/// package, shown as `Name ×N`).
#[derive(Debug, Clone)]
pub(crate) struct Driver {
    /// Representative offer (`members[0].offer`).
    pub offer: OfferedUpdate,
    /// Underlying devices/offers represented by this wedge (always non-empty).
    pub members: Vec<Member>,
    /// Label shown on the dial and list (sanitized third-party text; includes
    /// `×N` when `members.len() > 1`).
    pub name: String,
    /// Base display name without any `×N` count suffix.
    pub base_name: String,
    /// Windows' own device name (sanitized), preserved when `base_name` used
    /// the package's per-model title instead of a generic inbox name.
    pub raw_device_name: String,
    /// Installed version, `None` for a missing driver.
    pub from: Option<String>,
    /// Offered version (or its date when the source gives no version).
    pub to: String,
    /// `Windows Update`, `Update Catalog`, `NVIDIA`, `Driver pack`, etc.
    pub source: &'static str,
    /// Why this offer is left out of "Install all" by default, if it is.
    pub left_out: Option<LeftOut>,
    pub st: St,
    /// Download fraction, 0..1.
    pub dl: f32,
    /// Downloading without a known size or progress: a driver Detent
    /// prepares itself from a vendor's or SDIO's package
    /// ([`Model::preparing`]).
    pub dl_unknown: bool,
    /// Being downloaded now.
    pub loading: bool,
    /// Install fraction, 0..1 (1 once installed).
    pub fill: f32,
    /// When its install started (model clock, seconds).
    pub installing_since: Option<f64>,
    /// Typical install time on this backend, seconds.
    pub install_secs: f64,
    /// Failed attempts so far.
    pub failures: u8,
    /// Retry, or Skip after the second failure.
    pub failure_action: Option<FailureAction>,
    /// Stage of the last failure, for concise human-readable error text.
    pub fail_stage: Option<Stage>,
    /// Whether the runner considers the last failure retryable.
    pub fail_retryable: bool,
    /// Why the last attempt failed: the runner's message as one short plain
    /// line (it can quote a driver's provider, third-party text).
    pub fail_note: Option<String>,
    /// Windows asked for a restart after installing it.
    pub reboot_required: bool,
    /// When to play the "just queued" pop (model clock).
    pub pop_at: Option<f64>,
}

fn format_from(offer: &OfferedUpdate) -> Option<String> {
    offer
        .installed_version
        .filter(|_| offer.reason != detent_core::policy::OfferReason::AddsExtension)
        .map(|v| crate::geom::short_ver(&v.to_string()))
}

fn format_to(offer: &OfferedUpdate) -> String {
    let c = &offer.candidate;
    c.version
        .map(|v| crate::geom::short_ver(&v.to_string()))
        .or_else(|| c.date.map(|d| d.to_string()))
        .unwrap_or_else(|| "\u{2013}".to_owned())
}

fn source_label(c: &detent_core::device::Candidate) -> &'static str {
    match &c.source {
        CandidateSource::Upstream { upstream, .. } => detent_sources::upstream_label(upstream),
        other => match other.kind() {
            detent_core::device::SourceKind::WindowsUpdate => "Windows Update",
            detent_core::device::SourceKind::Pack => "Driver pack",
            detent_core::device::SourceKind::Catalog => "Update Catalog",
            detent_core::device::SourceKind::Nvidia => "NVIDIA",
            detent_core::device::SourceKind::Depot => "Driver server",
            detent_core::device::SourceKind::Upstream => "Vendor",
        },
    }
}

/// Package identity used to collapse identical devices sharing one package
/// into a single wedge (`AMD PCI ×2`).
fn package_key(src: &CandidateSource) -> String {
    match src {
        CandidateSource::Depot { offer_id, .. } | CandidateSource::Upstream { offer_id, .. } => {
            format!("offer:{}", offer_id.as_str())
        }
        CandidateSource::WindowsUpdate {
            update_id,
            revision,
        } => format!("wu:{}:{revision}", update_id.as_str()),
        CandidateSource::Catalog { update_id, .. } => format!("cat:{}", update_id.as_str()),
        CandidateSource::Pack { pack, inf_path, .. } => {
            format!(
                "pack:{}:{}",
                pack.to_ascii_lowercase(),
                inf_path.to_ascii_lowercase()
            )
        }
        CandidateSource::Nvidia {
            download_id,
            studio,
            ..
        } => format!("nv:{download_id}:{studio}"),
    }
}

impl Driver {
    fn new(offer: OfferedUpdate, install_scale: f64) -> Self {
        let base_name = plain_text(offer.display_name());
        let raw_device_name = plain_text(offer.device_name.as_str());
        let from = format_from(&offer);
        let to = format_to(&offer);
        let source = source_label(&offer.candidate);
        let left_out = offer.left_out();
        let install_secs = detent_core::eta::install_prior_secs(offer.category) * install_scale;
        let member = Member::new(offer.clone());
        Self {
            name: base_name.clone(),
            base_name,
            raw_device_name,
            from,
            to,
            source,
            left_out,
            st: St::Pend,
            dl: 0.0,
            dl_unknown: false,
            loading: false,
            fill: 0.0,
            installing_since: None,
            install_secs,
            failures: 0,
            failure_action: None,
            fail_stage: None,
            fail_retryable: false,
            fail_note: None,
            reboot_required: false,
            pop_at: None,
            members: vec![member],
            offer,
        }
    }

    pub(crate) fn id(&self) -> &CandidateId {
        &self.offer.candidate.id
    }

    pub(crate) fn category(&self) -> Category {
        self.offer.category
    }

    /// Download size for this wedge: shared-package groups download once.
    pub(crate) fn size_bytes(&self) -> u64 {
        self.offer.candidate.size_bytes
    }

    /// Recomputes display name (`Name ×N`) after `members` changes.
    fn sync_name(&mut self) {
        self.name = if self.members.len() > 1 {
            format!("{} \u{00d7}{}", self.base_name, self.members.len())
        } else {
            self.base_name.clone()
        };
    }

    /// Recomputes aggregate wedge state from `self.members`.
    fn sync_aggregate(&mut self) {
        let len = self.members.len().max(1);
        #[allow(clippy::cast_precision_loss, reason = "small group size")]
        let len_f = len as f32;
        let any_failed = self.members.iter().any(|m| m.st == St::Failed);
        let all_done = self.members.iter().all(|m| m.st == St::Done);
        self.st = if any_failed {
            St::Failed
        } else if all_done {
            St::Done
        } else {
            St::Pend
        };
        self.dl = (self.members.iter().map(|m| m.dl).sum::<f32>() / len_f).clamp(0.0, 1.0);
        self.dl_unknown = self.members.iter().any(|m| m.dl_unknown);
        self.loading = self.members.iter().any(|m| m.loading);
        self.fill = (self.members.iter().map(|m| m.fill).sum::<f32>() / len_f).clamp(0.0, 1.0);
        self.installing_since = self.members.iter().find_map(|m| m.installing_since);
        self.reboot_required = self.members.iter().any(|m| m.reboot_required);
        let failed: Vec<&Member> = self.members.iter().filter(|m| m.st == St::Failed).collect();
        if failed.is_empty() {
            self.failures = 0;
            self.failure_action = None;
            self.fail_stage = None;
            self.fail_retryable = false;
            self.fail_note = None;
        } else {
            self.failures = failed.iter().map(|m| m.failures).max().unwrap_or(1);
            self.fail_retryable = failed.iter().any(|m| m.fail_retryable);
            self.failure_action = if failed
                .iter()
                .any(|m| m.failure_action == Some(FailureAction::Retry))
            {
                Some(FailureAction::Retry)
            } else if failed
                .iter()
                .all(|m| m.failure_action == Some(FailureAction::Skip))
            {
                Some(FailureAction::Skip)
            } else {
                None
            };
            self.fail_stage = failed.iter().find_map(|m| m.fail_stage);
            self.fail_note = failed.iter().find_map(|m| m.fail_note.clone());
        }
    }

    /// Number of failed members in this wedge.
    pub(crate) fn failed_count(&self) -> usize {
        self.members.iter().filter(|m| m.st == St::Failed).count()
    }
}

/// Third-party text (device names) as the app shows it: one plain line.
/// [`detent_core::UntrustedText`] already drops control and invisible
/// format characters (the same [`detent_core::is_invisible`] used here, for
/// text that did not come through it); this also turns every run of
/// whitespace into a single space, so a name can neither hide text, break
/// onto a second line nor look like something it isn't.
pub(crate) fn plain_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut space = false;
    for c in s.chars() {
        if detent_core::is_invisible(c) {
            continue;
        }
        if c.is_whitespace() || c.is_control() {
            space = !out.is_empty();
            continue;
        }
        if space {
            out.push(' ');
            space = false;
        }
        out.push(c);
    }
    out
}

/// The start of the helper's message when Windows installed the package
/// but kept the old driver on the device (it ranks the old one higher).
const KEPT: &str = "Windows added the driver but kept";

/// A failure message (or any third-party sentence) as a short note: one
/// plain line of at most [`NOTE_CHARS`] characters.
pub(crate) fn short_note(s: &str) -> String {
    let t = plain_text(s);
    if t.chars().count() <= NOTE_CHARS {
        return t;
    }
    let mut out: String = t.chars().take(NOTE_CHARS - 1).collect();
    out.truncate(out.trim_end().len());
    out.push('\u{2026}');
    out
}

/// Longest note shown or spoken.
const NOTE_CHARS: usize = 200;

/// Whether `m` holds the device slot `o` belongs to: the same device, and
/// both the function driver or both an extension (policy may offer one of
/// each for a device).
fn same_member_slot(m: &Member, o: &OfferedUpdate) -> bool {
    m.offer.candidate.device == o.candidate.device
        && m.offer.candidate.is_extension() == o.candidate.is_extension()
}

/// Whether `o` can collapse into existing wedge `d` (`AMD PCI ×2`): same
/// package, same display name, same version/source/category/tier/left-out,
/// and for a different device not yet started.
fn can_group_with(d: &Driver, o: &OfferedUpdate) -> bool {
    d.st == St::Pend
        && d.failures == 0
        && d.offer.category == o.category
        && d.offer.tier == o.tier
        && d.left_out == o.left_out()
        && d.source == source_label(&o.candidate)
        && d.from == format_from(o)
        && d.to == format_to(o)
        && plain_text(o.display_name()).eq_ignore_ascii_case(&d.base_name)
        && package_key(&d.offer.candidate.source) == package_key(&o.candidate.source)
        && !d.members.iter().any(|m| same_member_slot(m, o))
}

/// Work for the view to run against the backend.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Effect {
    /// No batch is open: start one with this plan.
    Start(BatchPlan),
    /// Send to the open batch.
    Control(Control),
    /// Say this to screen readers.
    Announce(String),
}

/// What the knob shows (SPEC §5.5).
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Face {
    /// Nothing.
    Blank,
    /// Magnifier.
    Scan,
    /// A count; `down` adds the ↓ under it; `zero` greys it.
    Count {
        text: String,
        down: bool,
        zero: bool,
    },
    /// Jade check.
    Check,
    /// ETA: prefix (`~`, `<`, `–`), number, unit.
    Eta {
        prefix: String,
        num: String,
        unit: String,
    },
    /// Power icon + `Restart`.
    Restart,
    /// Retry icon + `Retry`.
    Retry,
    /// Skip icon + `Skip`.
    Skip,
}

/// How the knob looks and behaves.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Knob {
    pub face: Face,
    /// Shown on hover/focus instead of `face` (working: `+n ↓`; done: magnifier).
    pub alt: Option<Face>,
    /// Filled with ink ("go").
    pub go: bool,
    /// Fills with ink on hover (working: adds more).
    pub add: bool,
    /// Outline darkens on hover (done / up to date: scan again).
    pub res: bool,
    /// Does nothing when clicked.
    pub disabled: bool,
    /// Accessible name.
    pub label: String,
    /// Changes when the content changes (drives the swap animation).
    pub key: String,
}

/// What a knob click asks the view to do (the rest the model does itself).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KnobAction {
    None,
    Scan,
    Restart,
}

/// Result of activating a key on the ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Activate {
    Nothing,
    /// Open this group (zoom).
    Zoom(usize),
    /// The group is too big to zoom: open the list at its category.
    OpenList(Category),
    /// Back out of the zoom.
    Unzoom,
}

/// The app's state.
#[derive(Debug, Clone)]
pub(crate) struct Model {
    pub mode: Mode,
    pub drivers: Vec<Driver>,
    /// Drivers by device class, in ring order.
    pub ring: Ring,
    /// Category of each ring group.
    pub group_cats: Vec<Category>,
    /// The one skip set, shared by dial and list. Only `candidates` is used.
    pub skipped: SkipSet,
    /// Drivers in the batch that have not finished, in install order.
    pub queue: Vec<usize>,
    /// The driver installing now.
    pub active: Option<usize>,
    /// Drivers installed this session, in install order (the undo bead).
    pub session: Vec<usize>,
    pub needs_restart: bool,
    /// The pending restart comes from an undo (after it, back to results).
    pub undo_restart: bool,
    /// The batch was "install all" (no queue numbers).
    pub all_mode: bool,
    /// The open group (group level).
    pub zoom: Option<usize>,
    /// Drivers sent to the open batch and not taken out.
    sent: Vec<usize>,
    /// A batch is open.
    pub batch_open: bool,
    /// The open batch has started: Windows' prompt and the helper's window
    /// were answered.
    pub batch_started: bool,
    /// Latest estimate from the runner.
    pub eta: Eta,
    /// The device being checked during a scan, or the source searched.
    pub scan_name: String,
    /// The last scan could not check for updates at all (idle shows Retry).
    pub scan_failed: bool,
    /// Typical-install-time scale of the backend (fakes run faster).
    install_scale: f64,
    /// Maps each candidate id to `(driver_wedge_idx, member_idx)`.
    by_id: HashMap<CandidateId, (usize, usize)>,
    /// Candidate ids the user explicitly clicked Skip or Include on (so late
    /// offers never clobber an explicit choice, while untouched auto-skips can
    /// still be upgraded).
    user_touched: HashSet<CandidateId>,
    /// Ring order cache is stale.
    pub ring_dirty: bool,
}

impl Model {
    /// An idle model.
    pub(crate) fn new(install_scale: f64) -> Self {
        Self {
            mode: Mode::Idle,
            drivers: Vec::new(),
            ring: Ring::default(),
            group_cats: Vec::new(),
            skipped: SkipSet::default(),
            queue: Vec::new(),
            active: None,
            session: Vec::new(),
            needs_restart: false,
            undo_restart: false,
            all_mode: false,
            zoom: None,
            sent: Vec::new(),
            batch_open: false,
            batch_started: false,
            eta: Eta::Measuring,
            scan_name: String::new(),
            scan_failed: false,
            install_scale,
            by_id: HashMap::new(),
            user_touched: HashSet::new(),
            ring_dirty: false,
        }
    }

    /// Looks up `(wedge_idx, member_idx)` for a candidate id.
    pub(crate) fn find_member(&self, id: &CandidateId) -> Option<(usize, usize)> {
        self.by_id.get(id).copied()
    }

    /// Marks `i` as sent to the open batch (`--state` stills only).
    pub(crate) fn stage_sent(&mut self, i: usize) {
        if !self.sent.contains(&i) {
            self.sent.push(i);
        }
    }

    // ---------- queries ----------

    /// Number of drivers.
    pub(crate) fn n(&self) -> usize {
        self.drivers.len()
    }

    /// Whether driver `i` is skipped (and still pending).
    pub(crate) fn is_skip(&self, i: usize) -> bool {
        self.drivers.get(i).is_some_and(|d| {
            d.st == St::Pend
                && d.members
                    .iter()
                    .any(|m| self.skipped.candidates.contains(&m.offer.candidate.id))
        })
    }

    /// Whether there is at least one driver ready to install (not left out /
    /// skipped).
    pub(crate) fn has_installable(&self) -> bool {
        (0..self.drivers.len()).any(|i| self.bulk_ok(i))
    }

    /// Whether every skipped driver in `ids` was left out by default (and not
    /// manually skipped by the user).
    pub(crate) fn only_left_out(&self, ids: &[usize]) -> bool {
        let skipped: Vec<usize> = ids.iter().copied().filter(|&i| self.is_skip(i)).collect();
        !skipped.is_empty()
            && skipped.iter().all(|&i| {
                let d = &self.drivers[i];
                d.left_out.is_some()
                    && d.members
                        .iter()
                        .all(|m| !self.user_touched.contains(&m.offer.candidate.id))
            })
    }

    /// Whether the current error state can only be resolved by scanning again
    /// (every failed driver was rejected as no longer offered).
    pub(crate) fn error_needs_rescan(&self) -> bool {
        let f = self.failed();
        !f.is_empty()
            && f.iter().all(|&i| {
                self.drivers[i].fail_stage == Some(Stage::Start(StartFailure::NoLongerOffered))
            })
    }

    /// If every failed driver shares one batch-start failure (nothing started),
    /// returns that failure.
    pub(crate) fn shared_start_failure(&self) -> Option<StartFailure> {
        let f = self.failed();
        let first = f.first().and_then(|&i| match self.drivers[i].fail_stage {
            Some(Stage::Start(sf)) => Some(sf),
            _ => None,
        })?;
        f.iter()
            .all(|&i| self.drivers[i].fail_stage == Some(Stage::Start(first)))
            .then_some(first)
    }

    /// Whether `i` waits in the queue (queued, not installing).
    pub(crate) fn is_waiting(&self, i: usize) -> bool {
        self.active != Some(i) && self.queue.contains(&i)
    }

    /// Drivers that failed.
    pub(crate) fn failed(&self) -> Vec<usize> {
        self.ring
            .order()
            .filter(|&i| self.drivers[i].st == St::Failed)
            .collect()
    }

    /// The drivers in scope: the open group, or all.
    pub(crate) fn scope(&self) -> Vec<usize> {
        match self.zoom.and_then(|z| self.ring.groups.get(z)) {
            Some(g) => g.clone(),
            None => self.ring.order().collect(),
        }
    }

    /// How many of `ids` a bulk install would add.
    pub(crate) fn pend_in(&self, ids: &[usize]) -> usize {
        ids.iter().filter(|&&i| self.bulk_ok(i)).count()
    }

    fn bulk_ok(&self, i: usize) -> bool {
        let d = &self.drivers[i];
        d.st == St::Pend
            && !self.queue.contains(&i)
            && !self.is_skip(i)
            && d.offer.tier != Tier::Firmware
    }

    /// How many of `ids` are skipped.
    pub(crate) fn skip_in(&self, ids: &[usize]) -> usize {
        ids.iter().filter(|&&i| self.is_skip(i)).count()
    }

    /// Whether `i` can be skipped or included now (SPEC §6).
    pub(crate) fn skippable(&self, i: usize) -> bool {
        self.drivers.get(i).is_some_and(|d| d.st == St::Pend)
            && self.active != Some(i)
            && matches!(
                self.mode,
                Mode::Results | Mode::Working | Mode::Error | Mode::Done
            )
    }

    /// Whether a driver of this batch is being prepared: downloading with
    /// no size or progress to show (a vendor's or SDIO's package Detent
    /// downloads and slices before the helper installs it). The knob's edge
    /// then shows the indeterminate spinner (SPEC §8.4).
    pub(crate) fn preparing(&self) -> bool {
        self.mode == Mode::Working
            && self
                .sent
                .iter()
                .any(|&i| self.drivers[i].dl_unknown && self.drivers[i].st == St::Pend)
    }

    /// Whether the batch waits for the person: Windows' prompt or the
    /// helper's own window is open and nothing is downloading meanwhile.
    pub(crate) fn asking(&self) -> bool {
        self.mode == Mode::Working
            && self.batch_open
            && !self.batch_started
            && !self.sent.iter().any(|&i| self.drivers[i].loading)
    }

    /// Whether clicking `i` does something.
    pub(crate) fn actionable(&self, i: usize) -> bool {
        let Some(d) = self.drivers.get(i) else {
            return false;
        };
        if self.is_skip(i) {
            return matches!(
                self.mode,
                Mode::Results | Mode::Working | Mode::Error | Mode::Done
            );
        }
        matches!(self.mode, Mode::Results | Mode::Working | Mode::Error)
            && self.active != Some(i)
            && d.st != St::Done
    }

    /// Driver ids under a ring key.
    pub(crate) fn ids_of(&self, k: Key) -> Vec<usize> {
        match k {
            Key::Driver(i) => vec![i],
            Key::Group(g) => self.ring.groups.get(g).cloned().unwrap_or_default(),
            Key::Back | Key::More(_) => Vec::new(),
        }
    }

    /// Position of `i` among the waiting drivers (0-based), for queue numbers.
    pub(crate) fn wait_pos(&self, i: usize) -> Option<usize> {
        self.queue
            .iter()
            .filter(|&&q| Some(q) != self.active)
            .position(|&q| q == i)
    }

    /// Ring group of category `c`.
    pub(crate) fn group_of_cat(&self, c: Category) -> Option<usize> {
        self.group_cats.iter().position(|&g| g == c)
    }

    /// Display name of group `g`.
    pub(crate) fn group_name(&self, g: usize) -> &'static str {
        self.group_cats.get(g).map_or("", |c| c.label())
    }

    /// Whether every driver is installed and nothing is skipped (the ring seals).
    pub(crate) fn sealable(&self) -> bool {
        !self.drivers.is_empty()
            && self.drivers.iter().all(|d| d.st == St::Done)
            && self.skip_in(&self.ring.order().collect::<Vec<_>>()) == 0
    }

    /// Whether a restart mark shows on driver `i`.
    pub(crate) fn restart_mark(&self, i: usize) -> bool {
        self.needs_restart
            && self.drivers[i].reboot_required
            && matches!(self.mode, Mode::Restart | Mode::Error)
    }

    // ---------- words ----------

    /// The knob (SPEC §5.5). `eta` is the text the view decided to show.
    pub(crate) fn knob(&self, eta: &str, found: usize) -> Knob {
        let scope = self.scope();
        let n = self.pend_in(&scope);
        let sk = self.skip_in(&scope);
        let sks = if sk > 0 {
            format!(", {sk} skipped")
        } else {
            String::new()
        };
        let drivers = |n: usize| if n == 1 { "driver" } else { "drivers" };
        let count = |n: usize| Face::Count {
            text: n.to_string(),
            down: true,
            zero: false,
        };
        let plain = |face: Face, label: String, key: String| Knob {
            face,
            alt: None,
            go: false,
            add: false,
            res: false,
            disabled: true,
            label,
            key,
        };
        match self.mode {
            Mode::Idle if self.scan_failed => Knob {
                go: true,
                disabled: false,
                ..plain(Face::Retry, "Retry".into(), "retry-scan".into())
            },
            Mode::Idle => Knob {
                go: true,
                disabled: false,
                ..plain(Face::Scan, "Scan".into(), "scan".into())
            },
            Mode::Scanning => plain(
                if found > 0 {
                    Face::Count {
                        text: found.to_string(),
                        down: false,
                        zero: false,
                    }
                } else {
                    Face::Blank
                },
                "Scanning".into(),
                format!("f{found}"),
            ),
            Mode::Results => {
                let key = format!("r{n}.{sk}.{:?}", self.zoom);
                if n == 0 {
                    if self.zoom.is_none() && self.only_left_out(&scope) {
                        return Knob {
                            alt: Some(Face::Scan),
                            res: true,
                            disabled: false,
                            ..plain(
                                Face::Check,
                                format!("Up to date, {sk} left out. Scan again"),
                                format!("lo{sk}"),
                            )
                        };
                    }
                    return if sk > 0 {
                        plain(
                            Face::Count {
                                text: "0".into(),
                                down: false,
                                zero: true,
                            },
                            format!("Nothing to install{sks}"),
                            key,
                        )
                    } else {
                        plain(Face::Check, "Nothing left here".into(), key)
                    };
                }
                let label = if let Some(z) = self.zoom {
                    format!("Install {}, {n} {}{sks}", self.group_name(z), drivers(n))
                } else if self.n() == 1 {
                    format!("Install {}", self.drivers[0].name)
                } else {
                    let what = if sk > 0 { n.to_string() } else { "all".into() };
                    format!("Install {what}, {n} {}{sks}", drivers(n))
                };
                Knob {
                    go: true,
                    disabled: false,
                    ..plain(count(n), label, key)
                }
            }
            Mode::Working => {
                let (face, spoken) = eta_face(eta);
                let key = format!("w{eta}{n}.{:?}", self.zoom);
                if n > 0 {
                    Knob {
                        alt: Some(Face::Count {
                            text: format!("+{n}"),
                            down: true,
                            zero: false,
                        }),
                        add: true,
                        disabled: false,
                        ..plain(face, format!("{spoken}. Add {n} more"), key)
                    }
                } else {
                    plain(face, spoken, key)
                }
            }
            Mode::Undoing => plain(Face::Blank, "Undoing".into(), "u".into()),
            Mode::Done | Mode::UpToDate => Knob {
                alt: Some(Face::Scan),
                res: true,
                disabled: false,
                ..plain(
                    Face::Check,
                    if self.mode == Mode::Done {
                        "Done. Scan again".into()
                    } else {
                        "Up to date. Scan again".into()
                    },
                    "ok".into(),
                )
            },
            Mode::Restart => Knob {
                go: true,
                disabled: false,
                ..plain(Face::Restart, "Restart now".into(), "rs".into())
            },
            Mode::Error => {
                let f = self.failed();
                if self.error_needs_rescan() {
                    return Knob {
                        go: true,
                        disabled: false,
                        ..plain(Face::Scan, "Scan again".into(), "err-scan".into())
                    };
                }
                let skip = !f.is_empty()
                    && f.iter().all(|&i| {
                        self.drivers[i].failure_action == Some(FailureAction::Skip)
                            || self.drivers[i].failure_action.is_none()
                    });
                let who = if f.len() == 1 {
                    self.drivers[f[0]].name.clone()
                } else {
                    format!("{} drivers", f.len())
                };
                Knob {
                    go: true,
                    disabled: false,
                    ..plain(
                        if skip { Face::Skip } else { Face::Retry },
                        format!("{} {who}", if skip { "Skip" } else { "Retry" }),
                        format!("err{skip}"),
                    )
                }
            }
        }
    }

    /// The knob's caption: what one click on it does (SPEC §5.6).
    pub(crate) fn caption(&self) -> String {
        let scope = self.scope();
        let n = self.pend_in(&scope);
        let sk = self.skip_in(&scope) > 0;
        match self.mode {
            Mode::Idle | Mode::Done | Mode::UpToDate => "Scan".into(),
            Mode::Error if self.error_needs_rescan() => "Scan again".into(),
            Mode::Results if n == 0 && self.zoom.is_none() && self.only_left_out(&scope) => {
                "Scan".into()
            }
            Mode::Results if n > 0 => match self.zoom {
                _ if sk => format!("Install {n}"),
                Some(z) => format!("Install {}", self.group_name(z)),
                None if self.n() == 1 => "Install".into(),
                None => "Install all".into(),
            },
            Mode::Working if n > 0 && sk => format!("Add {n}"),
            Mode::Working if n > 0 => "Add all".into(),
            _ => String::new(),
        }
    }

    /// Words for a driver's state (screen readers).
    pub(crate) fn state_words(&self, i: usize) -> String {
        let d = &self.drivers[i];
        if d.st == St::Failed {
            let still = self.still_words(i).replacen("Still on", "still on", 1);
            let mut t = format!("failed, {still}");
            if let Some(n) = &d.fail_note {
                t += ". ";
                t += n;
            }
            return t;
        }
        if self.is_skip(i) {
            return "skipped".into();
        }
        if d.st == St::Done {
            return if self.needs_restart && d.reboot_required {
                "installed, needs a restart".into()
            } else {
                "installed".into()
            };
        }
        if self.active == Some(i) {
            return "installing".into();
        }
        if let Some(w) = self.wait_pos(i) {
            return format!(
                "queued {}. Delete takes it out of the queue",
                ordinal(w + 1)
            );
        }
        String::new()
    }

    /// What a failed driver's device has now (labels, list rows, the slot):
    /// `Windows kept {old}` when Windows installed the package but kept the
    /// old driver, otherwise `Still on {old}`.
    pub(crate) fn still_words(&self, i: usize) -> String {
        let d = &self.drivers[i];
        let old = d.from.as_deref().unwrap_or("\u{2013}");
        if d.fail_note.as_deref().is_some_and(|n| n.starts_with(KEPT)) {
            format!("Windows kept {old}")
        } else {
            format!("Still on {old}")
        }
    }

    /// Concise, human-friendly explanation of why driver `i` failed (max ~55
    /// chars, uncluttered). Full detail remains in `fail_note` for tooltips
    /// and screen readers.
    pub(crate) fn fail_summary(&self, i: usize) -> String {
        let d = &self.drivers[i];
        if d.fail_note.as_deref().is_some_and(|n| n.starts_with(KEPT)) {
            return self.still_words(i);
        }
        let note = d.fail_note.as_deref();
        let low = note.map(str::to_ascii_lowercase).unwrap_or_default();
        let base = match d.fail_stage {
            Some(Stage::Start(StartFailure::NoLongerOffered)) => {
                "Offer changed \u{2014} scan again".to_owned()
            }
            Some(Stage::Start(StartFailure::Declined)) => {
                "Cancelled in confirmation window".to_owned()
            }
            Some(Stage::Start(StartFailure::ElevationDeclined)) => {
                "Administrator prompt declined".to_owned()
            }
            Some(Stage::Start(StartFailure::PreflightBlocked)) => {
                if low.contains("restart") || low.contains("reboot") {
                    "Restart required first".to_owned()
                } else if low.contains("battery") || low.contains("power") {
                    "Plug in power first".to_owned()
                } else {
                    brief_reason(note, "Blocked before install")
                }
            }
            Some(Stage::Start(StartFailure::Busy)) => "Another install is running".to_owned(),
            Some(Stage::Start(StartFailure::Refused)) => {
                brief_reason(note, "Blocked by safety policy")
            }
            Some(Stage::Start(StartFailure::VersionMismatch)) => {
                "Update Detent \u{2014} helper mismatch".to_owned()
            }
            Some(Stage::Start(StartFailure::HelperNotStarted)) => {
                "Helper couldn\u{2019}t start".to_owned()
            }
            Some(Stage::Start(StartFailure::ConnectionLost)) => {
                "Lost connection to helper".to_owned()
            }
            Some(Stage::Start(StartFailure::HelperError)) => {
                brief_reason(note, "Helper couldn\u{2019}t start")
            }
            Some(Stage::Download) => {
                if low.contains("404") || low.contains("not found") {
                    "Download not found on server".to_owned()
                } else if low.contains("timed out") || low.contains("timeout") {
                    "Download timed out".to_owned()
                } else if low.contains("no longer") || low.contains("search again") {
                    "Offer changed \u{2014} scan again".to_owned()
                } else if low.contains("disconnected")
                    || low.contains("connection")
                    || low.contains("network")
                    || low.contains("dns")
                {
                    "Download interrupted".to_owned()
                } else {
                    brief_reason(note, "Download failed")
                }
            }
            Some(Stage::Verify) => {
                if low.contains("signature")
                    || low.contains("signed")
                    || low.contains("certificate")
                {
                    "Signature check failed".to_owned()
                } else if low.contains("hash")
                    || low.contains("corrupt")
                    || low.contains("mismatch")
                {
                    "Package check failed".to_owned()
                } else if low.contains("not for this device") {
                    "Package doesn\u{2019}t match device".to_owned()
                } else if low.contains("refused") || low.contains("blocklist") {
                    "Blocked by safety policy".to_owned()
                } else {
                    brief_reason(note, "Verification failed")
                }
            }
            Some(Stage::Install) => {
                if low.contains("0x80070002") || low.contains("cannot find the file") {
                    "Missing file in package".to_owned()
                } else if low.contains("0x80070005") || low.contains("access is denied") {
                    "Access denied by Windows".to_owned()
                } else if low.contains("0x800f0247") || low.contains("policy") {
                    "Blocked by Windows policy".to_owned()
                } else if low.contains("restart") || low.contains("reboot") {
                    "Restart required first".to_owned()
                } else if low.contains("in use") || low.contains("busy") {
                    "Device busy \u{2014} close apps or restart".to_owned()
                } else {
                    brief_reason(note, "Windows couldn\u{2019}t install")
                }
            }
            None => brief_reason(note, "Install failed"),
        };
        let total = d.members.len();
        let failed = d.failed_count();
        if total > 1 && failed > 0 && failed < total {
            format!("{failed} of {total} failed \u{00b7} {base}")
        } else {
            base
        }
    }

    /// Single-line failure text for list rows and the slot: concise reason,
    /// followed by `Still on <ver>` when there is an existing driver and the
    /// reason didn't already say `Windows kept <ver>`.
    pub(crate) fn fail_line(&self, i: usize) -> String {
        let d = &self.drivers[i];
        let summary = self.fail_summary(i);
        if summary.starts_with("Windows kept ") || d.from.is_none() {
            summary
        } else {
            format!("{summary} \u{00b7} {}", self.still_words(i))
        }
    }

    /// Accessible name of a ring key (SPEC §12).
    pub(crate) fn key_label(&self, k: Key) -> String {
        match k {
            Key::Back => format!("All {} drivers", self.n()),
            Key::More(_) => String::new(),
            Key::Group(g) => {
                let ids = self.ids_of(k);
                let done = ids
                    .iter()
                    .filter(|&&i| self.drivers[i].st == St::Done)
                    .count();
                let sk = self.skip_in(&ids);
                let mut t = format!("{}, {} drivers", self.group_name(g), ids.len());
                if done > 0 {
                    t += &format!(", {done} installed");
                }
                if sk > 0 {
                    t += &format!(", {sk} skipped");
                }
                t + ". Open"
            }
            Key::Driver(i) => {
                let d = &self.drivers[i];
                let ver = match &d.from {
                    Some(f) => format!("{f} to {}", d.to),
                    None => format!("missing, {}", d.to),
                };
                let sw = self.state_words(i);
                let who = if d.members.len() > 1 {
                    format!("{}, {} devices", d.base_name, d.members.len())
                } else if d.base_name != d.raw_device_name {
                    format!("{} ({})", d.base_name, d.raw_device_name)
                } else {
                    d.base_name.clone()
                };
                let mut t = format!("{who}, {ver}, {}", d.source);
                if self.is_skip(i)
                    && let Some(lo) = d.left_out
                {
                    t += ", ";
                    t += lo.short_reason();
                }
                if !sw.is_empty() {
                    t += ", ";
                    t += &sw;
                }
                t
            }
        }
    }

    // ---------- scanning ----------

    /// Starts a scan: the skip set and everything else is cleared.
    pub(crate) fn scan_start(&mut self) {
        *self = Self::new(self.install_scale);
        self.mode = Mode::Scanning;
    }

    fn find_slot(&self, o: &OfferedUpdate) -> Option<(usize, usize)> {
        for (i, d) in self.drivers.iter().enumerate() {
            if let Some(mi) = d.members.iter().position(|m| same_member_slot(m, o)) {
                return Some((i, mi));
            }
        }
        None
    }

    fn insert_or_group_offer(&mut self, o: &OfferedUpdate) {
        if o.left_out().is_some() && !self.user_touched.contains(&o.candidate.id) {
            self.skipped.candidates.insert(o.candidate.id.clone());
        }
        if let Some(i) = self.drivers.iter().enumerate().position(|(idx, d)| {
            can_group_with(d, o)
                && !self.sent.contains(&idx)
                && !self.queue.contains(&idx)
                && self.active != Some(idx)
        }) {
            let d = &mut self.drivers[i];
            let mi = d.members.len();
            d.members.push(Member::new(o.clone()));
            d.sync_name();
            self.by_id.insert(o.candidate.id.clone(), (i, mi));
            // Keep wedge skip state consistent across grouped members.
            if self.is_skip(i) {
                self.skipped.candidates.insert(o.candidate.id.clone());
            }
            return;
        }
        let i = self.drivers.len();
        self.by_id.insert(o.candidate.id.clone(), (i, 0));
        self.drivers
            .push(Driver::new(o.clone(), self.install_scale));
    }

    /// Replaces one member inside wedge `i`, splitting it out into its own
    /// wedge if the replacement no longer matches its group.
    fn replace_member(&mut self, i: usize, mi: usize, o: &OfferedUpdate) {
        let old_id = self.drivers[i].members[mi].offer.candidate.id.clone();
        self.by_id.remove(&old_id);
        self.skipped.candidates.remove(&old_id);
        if self.drivers[i].members.len() == 1 {
            self.drivers[i] = Driver::new(o.clone(), self.install_scale);
            self.by_id.insert(o.candidate.id.clone(), (i, 0));
            if o.left_out().is_some() && !self.user_touched.contains(&o.candidate.id) {
                self.skipped.candidates.insert(o.candidate.id.clone());
            }
        } else {
            self.drivers[i].members.remove(mi);
            self.drivers[i].offer = self.drivers[i].members[0].offer.clone();
            self.drivers[i].sync_name();
            self.drivers[i].sync_aggregate();
            for (idx, m) in self.drivers[i].members.iter().enumerate() {
                self.by_id.insert(m.offer.candidate.id.clone(), (i, idx));
            }
            self.insert_or_group_offer(o);
        }
    }

    /// The evaluation so far (one offer per device). Adds new drivers and
    /// replaces a device's offer when a better one arrived.
    pub(crate) fn scan_offers(&mut self, offers: &[OfferedUpdate]) {
        for o in offers {
            if self.by_id.contains_key(&o.candidate.id) {
                continue;
            }
            if let Some((i, mi)) = self.find_slot(o) {
                self.replace_member(i, mi, o);
            } else {
                self.insert_or_group_offer(o);
            }
        }
        self.rebuild_ring();
    }

    /// The scan finished.
    pub(crate) fn scan_end(&mut self) -> Vec<Effect> {
        self.scan_name.clear();
        let n = self.n();
        if n > 0 {
            self.mode = Mode::Results;
            let scope = self.scope();
            let pend = self.pend_in(&scope);
            let sk = self.skip_in(&scope);
            if pend == 0 && self.only_left_out(&scope) {
                vec![Effect::Announce(format!("Up to date, {sk} left out"))]
            } else {
                vec![Effect::Announce(format!(
                    "{n} update{}",
                    if n == 1 { "" } else { "s" }
                ))]
            }
        } else {
            self.mode = Mode::UpToDate;
            vec![Effect::Announce("Up to date".into())]
        }
    }

    /// Offers that arrived after the scan ended (a slow source such as the
    /// Update Catalog or background driver-pack indexing). Adds drivers for
    /// new devices and replaces a device's offer only while that driver is
    /// untouched (pending, not queued, not explicitly skipped/included). Done
    /// or up to date goes back to results when something was added. Returns
    /// whether anything changed.
    pub(crate) fn late_offers(&mut self, offers: &[OfferedUpdate]) -> bool {
        if !matches!(
            self.mode,
            Mode::Results | Mode::Done | Mode::UpToDate | Mode::Idle
        ) {
            return false;
        }
        let mut changed = false;
        let mut added = false;
        for o in offers {
            if self.by_id.contains_key(&o.candidate.id) {
                continue;
            }
            match self.find_slot(o) {
                Some((i, mi)) => {
                    let d = &self.drivers[i];
                    let untouched = d.st == St::Pend
                        && d.failures == 0
                        && !self.sent.contains(&i)
                        && !self.queue.contains(&i)
                        && self.active != Some(i)
                        && d.members
                            .iter()
                            .all(|m| !self.user_touched.contains(&m.offer.candidate.id));
                    if untouched {
                        self.replace_member(i, mi, o);
                        changed = true;
                    }
                }
                None => {
                    self.insert_or_group_offer(o);
                    changed = true;
                    added = true;
                }
            }
        }
        if changed {
            self.rebuild_ring();
        }
        if added && self.mode != Mode::Results {
            self.mode = Mode::Results;
            self.scan_failed = false;
        }
        changed
    }

    /// A device was rolled back outside Undo (History): its driver, if it
    /// was installed this session, is pending again. Returns whether the
    /// ring changed.
    pub(crate) fn rolled_back(&mut self, device: &detent_core::ids::DeviceInstanceId) -> bool {
        let mut found = None;
        for (i, d) in self.drivers.iter().enumerate() {
            if let Some(mi) = d
                .members
                .iter()
                .position(|m| &m.offer.candidate.device == device && m.st == St::Done)
            {
                found = Some((i, mi));
                break;
            }
        }
        let Some((i, mi)) = found else {
            return false;
        };
        let d = &mut self.drivers[i];
        let m = &mut d.members[mi];
        m.st = St::Pend;
        m.dl = 0.0;
        m.fill = 0.0;
        m.reboot_required = false;
        d.sync_aggregate();
        if d.members.iter().all(|m| m.st != St::Done) {
            self.session.retain(|&s| s != i);
        }
        if matches!(self.mode, Mode::Done | Mode::UpToDate) {
            self.mode = Mode::Results;
        }
        self.needs_restart = self.drivers.iter().any(|d| d.reboot_required);
        if self.mode == Mode::Restart && !self.needs_restart && !self.undo_restart {
            self.mode = Mode::Results;
        }
        true
    }

    fn rebuild_ring(&mut self) {
        let mut groups = Vec::new();
        let mut cats = Vec::new();
        for c in Category::ALL {
            let ids: Vec<usize> = (0..self.drivers.len())
                .filter(|&i| self.drivers[i].category() == c)
                .collect();
            if !ids.is_empty() {
                groups.push(ids);
                cats.push(c);
            }
        }
        let zoom_cat = self.zoom.and_then(|z| self.group_cats.get(z).copied());
        self.ring = Ring {
            groups,
            slots: self.drivers.len(),
        };
        self.group_cats = cats;
        self.zoom = zoom_cat.and_then(|c| self.group_of_cat(c));
        self.ring_dirty = true;
    }

    // ---------- installing ----------

    /// Adds `ids` (those a bulk install takes) to the batch: the knob,
    /// `Install all`, a category's `Install n`.
    pub(crate) fn update_all(&mut self, ids: &[usize], now: f64) -> Vec<Effect> {
        let add: Vec<usize> = ids.iter().copied().filter(|&i| self.bulk_ok(i)).collect();
        if add.is_empty() {
            return Vec::new();
        }
        let whole = ids.len() == self.n();
        if add.len() <= 60 {
            for (k, &i) in add.iter().enumerate() {
                #[allow(clippy::cast_precision_loss, reason = "small counts")]
                let delay = (k as f64 * 0.03).min(0.3);
                self.drivers[i].pop_at = Some(now + delay);
            }
        }
        let fx = self.send(&add, now);
        let pend_total = self.pend_in(&self.ring.order().collect::<Vec<_>>());
        self.begin_work(whole && pend_total == 0);
        fx
    }

    /// Queues one driver explicitly (an arc or row click). Includes it first
    /// if it was skipped; retries it if it failed.
    pub(crate) fn enqueue(&mut self, i: usize, now: f64) -> Vec<Effect> {
        for m in &self.drivers[i].members {
            self.skipped.candidates.remove(&m.offer.candidate.id);
            self.user_touched.insert(m.offer.candidate.id.clone());
        }
        self.drivers[i].pop_at = Some(now);
        let fx = if self.drivers[i].st == St::Failed && self.sent.contains(&i) {
            let mut controls = Vec::new();
            let d = &mut self.drivers[i];
            for m in &mut d.members {
                if m.st == St::Failed {
                    m.st = St::Pend;
                    m.dl = 0.0;
                    m.fill = 0.0;
                    controls.push(Effect::Control(Control::Retry(
                        m.offer.candidate.id.clone(),
                    )));
                }
            }
            d.sync_aggregate();
            self.queue_insert(i);
            controls
        } else {
            self.send(&[i], now)
        };
        self.begin_work(false);
        fx
    }

    fn send(&mut self, add: &[usize], _now: f64) -> Vec<Effect> {
        let mut offers: Vec<OfferedUpdate> = Vec::new();
        for &i in add {
            let d = &mut self.drivers[i];
            for m in &mut d.members {
                if m.st != St::Done {
                    m.st = St::Pend;
                    m.dl = 0.0;
                    m.fill = 0.0;
                    offers.push(m.offer.clone());
                }
            }
            d.sync_aggregate();
            if !self.sent.contains(&i) {
                self.sent.push(i);
            }
            self.queue_insert(i);
        }
        if self.batch_open {
            offers
                .into_iter()
                .map(|o| Effect::Control(Control::Enqueue(Box::new(o))))
                .collect()
        } else {
            self.batch_open = true;
            self.batch_started = false;
            let ids = offers.iter().map(|o| o.candidate.id.clone()).collect();
            vec![Effect::Start(batch::plan(
                &offers,
                &Selection::Only(ids),
                &self.skipped,
            ))]
        }
    }

    /// Inserts `i` into the queue after the last item of the same or an
    /// earlier tier (the scheduler's order).
    fn queue_insert(&mut self, i: usize) {
        if self.queue.contains(&i) {
            return;
        }
        let tier = self.drivers[i].offer.tier;
        let at = self
            .queue
            .iter()
            .rposition(|&q| self.drivers[q].offer.tier <= tier)
            .map_or(0, |p| p + 1);
        self.queue.insert(at, i);
    }

    fn begin_work(&mut self, all: bool) {
        if self.mode == Mode::Working {
            if !all {
                self.all_mode = false;
            }
        } else {
            self.all_mode = all;
            self.mode = Mode::Working;
            self.eta = Eta::Measuring;
        }
    }

    /// Closes an idle open batch (History needs the helper). Later events
    /// from it no longer touch the ring; installing again starts a new batch.
    pub(crate) fn close_batch(&mut self) -> Vec<Effect> {
        if !self.batch_open || !self.queue.is_empty() || self.active.is_some() {
            return Vec::new();
        }
        self.batch_open = false;
        self.sent.clear();
        vec![Effect::Control(Control::Close)]
    }

    /// Takes a waiting driver out of the queue.
    pub(crate) fn dequeue(&mut self, i: usize) -> Vec<Effect> {
        if !self.is_waiting(i) {
            return Vec::new();
        }
        self.queue.retain(|&q| q != i);
        self.sent.retain(|&q| q != i);
        let mut fx = Vec::new();
        let d = &mut self.drivers[i];
        for m in &mut d.members {
            if m.st != St::Done {
                m.dl = 0.0;
                fx.push(Effect::Control(Control::Dequeue(
                    m.offer.candidate.id.clone(),
                )));
            }
        }
        d.sync_aggregate();
        if self.queue.is_empty() && self.active.is_none() {
            fx.extend(self.finish_work());
        }
        fx
    }

    /// Skips (`on`) or includes `ids` (SPEC §6).
    pub(crate) fn set_skip(&mut self, ids: &[usize], on: bool) -> Vec<Effect> {
        let can: Vec<usize> = ids.iter().copied().filter(|&i| self.skippable(i)).collect();
        if can.is_empty() {
            return Vec::new();
        }
        let mut fx = Vec::new();
        for &i in &can {
            let member_ids: Vec<CandidateId> = self.drivers[i]
                .members
                .iter()
                .map(|m| m.offer.candidate.id.clone())
                .collect();
            for id in &member_ids {
                self.user_touched.insert(id.clone());
            }
            if on {
                for id in &member_ids {
                    self.skipped.candidates.insert(id.clone());
                }
                if self.queue.contains(&i) {
                    self.queue.retain(|&q| q != i);
                    self.sent.retain(|&q| q != i);
                    let d = &mut self.drivers[i];
                    for m in &mut d.members {
                        if m.st != St::Done {
                            m.dl = 0.0;
                            fx.push(Effect::Control(Control::Dequeue(
                                m.offer.candidate.id.clone(),
                            )));
                        }
                    }
                    d.sync_aggregate();
                }
            } else {
                for id in &member_ids {
                    self.skipped.candidates.remove(id);
                }
            }
        }
        let who = if can.len() == 1 {
            self.drivers[can[0]].name.clone()
        } else {
            format!("{} drivers", can.len())
        };
        fx.push(Effect::Announce(format!(
            "{who} {}",
            if on { "skipped" } else { "included" }
        )));
        if self.mode == Mode::Done && !on {
            self.mode = Mode::Results;
        }
        if self.mode == Mode::Working && self.queue.is_empty() && self.active.is_none() {
            fx.extend(self.finish_work());
        }
        fx
    }

    /// Skips them all unless every skippable one is skipped; then includes them.
    pub(crate) fn toggle_skip(&mut self, ids: &[usize]) -> Vec<Effect> {
        let can: Vec<usize> = ids.iter().copied().filter(|&i| self.skippable(i)).collect();
        if can.is_empty() {
            return Vec::new();
        }
        let all = can.iter().all(|&i| self.is_skip(i));
        self.set_skip(&can, !all)
    }

    /// A click (or Enter) on a ring key (SPEC §9).
    pub(crate) fn activate(
        &mut self,
        k: Key,
        max_zoom: usize,
        now: f64,
    ) -> (Activate, Vec<Effect>) {
        if !matches!(
            self.mode,
            Mode::Results | Mode::Working | Mode::Error | Mode::Done
        ) {
            return (Activate::Nothing, Vec::new());
        }
        match k {
            Key::Back => (Activate::Unzoom, Vec::new()),
            Key::More(_) => (Activate::Nothing, Vec::new()),
            Key::Group(g) => {
                let len = self.ring.groups.get(g).map_or(0, Vec::len);
                if len > max_zoom {
                    let cat = self.group_cats.get(g).copied().unwrap_or(Category::Other);
                    (Activate::OpenList(cat), Vec::new())
                } else {
                    (Activate::Zoom(g), Vec::new())
                }
            }
            Key::Driver(i) => (Activate::Nothing, self.act_on(i, now)),
        }
    }

    /// A driver's one action: include if skipped, take out if waiting, else queue.
    pub(crate) fn act_on(&mut self, i: usize, now: f64) -> Vec<Effect> {
        if !self.actionable(i) {
            return Vec::new();
        }
        if self.is_skip(i) {
            return self.set_skip(&[i], false);
        }
        if self.is_waiting(i) {
            return self.dequeue(i);
        }
        self.enqueue(i, now)
    }

    /// A knob click.
    pub(crate) fn knob_click(&mut self, now: f64) -> (KnobAction, Vec<Effect>) {
        match self.mode {
            Mode::Idle | Mode::Done | Mode::UpToDate => (KnobAction::Scan, Vec::new()),
            Mode::Results => {
                let scope = self.scope();
                if self.pend_in(&scope) == 0 && self.zoom.is_none() && self.only_left_out(&scope) {
                    (KnobAction::Scan, Vec::new())
                } else {
                    (KnobAction::None, self.update_all(&scope, now))
                }
            }
            Mode::Working => {
                let scope = self.scope();
                (KnobAction::None, self.update_all(&scope, now))
            }
            Mode::Error => {
                if self.error_needs_rescan() {
                    return (KnobAction::Scan, Vec::new());
                }
                let f = self.failed();
                if f.is_empty() {
                    return (KnobAction::None, Vec::new());
                }
                let skip = f.iter().all(|&i| {
                    self.drivers[i].failure_action == Some(FailureAction::Skip)
                        || self.drivers[i].failure_action.is_none()
                });
                if skip {
                    (KnobAction::None, self.skip_failed())
                } else {
                    let mut fx = Vec::new();
                    for i in f {
                        if self.drivers[i].failure_action == Some(FailureAction::Retry) {
                            fx.extend(self.enqueue(i, now));
                        }
                    }
                    (KnobAction::None, fx)
                }
            }
            Mode::Restart => (KnobAction::Restart, Vec::new()),
            Mode::Scanning | Mode::Undoing => (KnobAction::None, Vec::new()),
        }
    }

    /// After a second failure (or non-retryable failure): the failed drivers
    /// become ordinary skips and the batch carries on (SPEC §6 "Failure Skip").
    fn skip_failed(&mut self) -> Vec<Effect> {
        let f = self.failed();
        let mut fx = Vec::new();
        for &i in &f {
            let d = &mut self.drivers[i];
            for m in &mut d.members {
                if m.st == St::Failed {
                    let id = m.offer.candidate.id.clone();
                    m.st = St::Pend;
                    m.dl = 0.0;
                    m.fill = 0.0;
                    self.skipped.candidates.insert(id.clone());
                    self.user_touched.insert(id.clone());
                    fx.push(Effect::Control(Control::Dequeue(id)));
                }
            }
            d.sync_aggregate();
            self.sent.retain(|&q| q != i);
        }
        let who = if f.len() == 1 {
            self.drivers[f[0]].name.clone()
        } else {
            format!("{} drivers", f.len())
        };
        fx.push(Effect::Announce(format!("{who} skipped")));
        fx.extend(self.finish_work());
        fx
    }

    /// Work has run out: decide where to land (SPEC §8).
    pub(crate) fn finish_work(&mut self) -> Vec<Effect> {
        self.active = None;
        self.zoom = None;
        let mut fx = Vec::new();
        if !self.failed().is_empty() {
            self.mode = Mode::Error;
            return fx;
        }
        if self.pend_in(&self.ring.order().collect::<Vec<_>>()) > 0 {
            self.mode = Mode::Results;
            return fx;
        }
        if self.drivers.is_empty() {
            self.mode = Mode::Idle;
            return fx;
        }
        if self.batch_open {
            // Closed for the model at once: anything installed from here on
            // starts a new batch instead of joining one that is ending (its
            // late events no longer touch the ring).
            fx.push(Effect::Control(Control::Close));
            self.batch_open = false;
            self.sent.clear();
        }
        if self.needs_restart {
            self.mode = Mode::Restart;
            fx.push(Effect::Announce("Restart needed".into()));
        } else {
            self.mode = Mode::Done;
            fx.push(Effect::Announce("Done".into()));
        }
        fx
    }

    /// Takes over a batch the helper was already running when the app
    /// started (re-attached after a restart of the app). Its items that this
    /// scan offers join the ring as sent; the rest (already installed, so
    /// no longer offered) are not shown. Returns `None` when none of them
    /// is on the ring: the caller lets that batch go.
    pub(crate) fn adopt(&mut self, items: &[ItemView], now: f64) -> Option<Vec<Effect>> {
        if self.batch_open
            || !matches!(
                self.mode,
                Mode::Results | Mode::Done | Mode::UpToDate | Mode::Idle
            )
        {
            return None;
        }
        let mine: Vec<usize> = items
            .iter()
            .filter_map(|it| self.by_id.get(&it.id).map(|&(i, _)| i))
            .collect();
        if mine.is_empty() {
            return None;
        }
        self.zoom = None;
        self.batch_open = true;
        self.batch_started = true;
        for &i in &mine {
            for m in &self.drivers[i].members {
                self.skipped.candidates.remove(&m.offer.candidate.id);
            }
            if !self.sent.contains(&i) {
                self.sent.push(i);
            }
        }
        let mut fx = Vec::new();
        for it in items {
            fx.extend(self.apply_item(it, now));
        }
        self.begin_work(false);
        if self.queue.is_empty() && self.active.is_none() {
            fx.extend(self.finish_work());
        }
        Some(fx)
    }

    /// Applies one batch event.
    pub(crate) fn on_batch(&mut self, ev: &BatchEvent, now: f64) -> Vec<Effect> {
        match ev {
            BatchEvent::Started { items } => {
                self.batch_started = true;
                for it in items {
                    self.apply_item(it, now);
                }
                Vec::new()
            }
            BatchEvent::Item(it) => self.apply_item(it, now),
            BatchEvent::Progress { eta, downloads, .. } => {
                self.eta = *eta;
                for p in downloads {
                    if let Some(&(i, mi)) = self.by_id.get(&p.id)
                        && self.sent.contains(&i)
                        && p.total > 0
                    {
                        #[allow(
                            clippy::cast_precision_loss,
                            clippy::cast_possible_truncation,
                            reason = "a 0..=1 fraction"
                        )]
                        let f = (p.done as f64 / p.total as f64) as f32;
                        let d = &mut self.drivers[i];
                        d.members[mi].dl = f.clamp(0.0, 1.0);
                        d.members[mi].dl_unknown = false;
                        d.sync_aggregate();
                    }
                }
                Vec::new()
            }
            BatchEvent::Idle(report) => {
                for it in &report.items {
                    self.apply_item(it, now);
                }
                if self.mode == Mode::Working && self.queue.is_empty() && self.active.is_none() {
                    self.finish_work()
                } else {
                    Vec::new()
                }
            }
            BatchEvent::Finished(report) => {
                for it in &report.items {
                    self.apply_item(it, now);
                }
                // Nothing still queued can progress once the batch is over
                // (the helper went away, or the batch ended under us).
                for i in std::mem::take(&mut self.queue) {
                    let d = &mut self.drivers[i];
                    for m in &mut d.members {
                        if m.st == St::Pend {
                            m.dl = 0.0;
                            m.installing_since = None;
                        }
                    }
                    d.sync_aggregate();
                }
                self.active = None;
                self.batch_open = false;
                self.sent.clear();
                if self.mode == Mode::Working {
                    self.finish_work()
                } else {
                    Vec::new()
                }
            }
            BatchEvent::Rejected { action, error } => self.rejected(action, error),
            BatchEvent::RestorePoint(_) => Vec::new(),
        }
    }

    /// The runner refused an action. A dequeue that raced its install start
    /// puts the driver back; an add or retry the helper refused (declined
    /// in its window, policy, busy) takes the driver out of the queue again,
    /// so the batch can still end.
    fn rejected(&mut self, action: &Control, error: &ActionError) -> Vec<Effect> {
        let (id, retry) = match action {
            Control::Dequeue(id) => {
                if let Some(&(i, _)) = self.by_id.get(id)
                    && matches!(error, ActionError::AlreadyInstalling)
                {
                    self.skipped.candidates.remove(id);
                    if !self.sent.contains(&i) {
                        self.sent.push(i);
                    }
                    self.queue_insert(i);
                }
                return Vec::new();
            }
            // Already in the batch: its item events carry on.
            Control::Enqueue(_) if matches!(error, ActionError::AlreadyQueued) => {
                return Vec::new();
            }
            Control::Enqueue(o) => (&o.candidate.id, false),
            Control::Retry(id) => (id, true),
            Control::Cancel | Control::Close => return Vec::new(),
        };
        let Some(&(i, mi)) = self.by_id.get(id) else {
            return Vec::new();
        };
        if self.active == Some(i) || !self.queue.contains(&i) {
            return Vec::new();
        }
        let d = &mut self.drivers[i];
        d.members[mi].dl = 0.0;
        d.pop_at = None;
        if retry && d.members[mi].failures > 0 {
            // Still failed: Retry (or Skip) stays on the knob.
            d.members[mi].st = St::Failed;
        }
        d.sync_aggregate();
        let any_pend = d.members.iter().any(|m| m.st == St::Pend);
        if !any_pend || !retry {
            self.queue.retain(|&q| q != i);
            if !retry {
                self.sent.retain(|&q| q != i);
            }
        }
        if self.mode == Mode::Working && self.queue.is_empty() && self.active.is_none() {
            self.finish_work()
        } else {
            Vec::new()
        }
    }

    fn apply_item(&mut self, it: &ItemView, now: f64) -> Vec<Effect> {
        let Some(&(i, mi)) = self.by_id.get(&it.id) else {
            return Vec::new();
        };
        if !self.sent.contains(&i) {
            return Vec::new();
        }
        let mut fx = Vec::new();
        let was_wedge_st = self.drivers[i].st;
        let wedge_name = self.drivers[i].name.clone();
        let m = &mut self.drivers[i].members[mi];
        m.dl_unknown = matches!(it.state, ItemState::Downloading { total: 0, .. });
        m.loading = matches!(it.state, ItemState::Downloading { .. });
        match &it.state {
            ItemState::Queued => {}
            ItemState::Downloading { done, total } => {
                if *total > 0 {
                    #[allow(
                        clippy::cast_precision_loss,
                        clippy::cast_possible_truncation,
                        reason = "a 0..=1 fraction"
                    )]
                    let f = (*done as f64 / *total as f64) as f32;
                    m.dl = f.clamp(0.0, 1.0);
                }
            }
            ItemState::Verifying | ItemState::Ready => m.dl = 1.0,
            ItemState::Installing => {
                m.dl = 1.0;
                m.installing_since = Some(now);
                if self.active != Some(i) {
                    fx.push(Effect::Announce(format!("Installing {wedge_name}")));
                }
                self.active = Some(i);
            }
            ItemState::Done { reboot_required } => {
                m.st = St::Done;
                m.dl = 1.0;
                m.fill = 1.0;
                m.installing_since = None;
                m.reboot_required = *reboot_required;
                if *reboot_required {
                    self.needs_restart = true;
                }
                if !self.session.contains(&i) {
                    self.session.push(i);
                }
            }
            ItemState::Failed {
                stage,
                retryable,
                message,
            } => {
                m.st = St::Failed;
                m.fail_stage = Some(*stage);
                m.fail_retryable = *retryable;
                m.fail_note = Some(short_note(message)).filter(|n| !n.is_empty());
                m.dl = 0.0;
                m.fill = 0.0;
                m.installing_since = None;
                m.failures = it.failures;
                m.failure_action = it.failure_action;
                if was_wedge_st != St::Failed {
                    fx.push(Effect::Announce(format!("{wedge_name} failed")));
                }
            }
            ItemState::Cancelled => {
                m.st = St::Pend;
                m.dl = 0.0;
                m.fill = 0.0;
                m.installing_since = None;
            }
        }
        let d = &mut self.drivers[i];
        d.sync_aggregate();
        let any_installing = d.members.iter().any(|m| m.installing_since.is_some());
        if self.active == Some(i) && !any_installing {
            self.active = None;
        }
        let all_terminal = d.members.iter().all(|m| m.st != St::Pend);
        if matches!(it.state, ItemState::Cancelled) && d.members.iter().all(|m| m.st == St::Pend) {
            self.queue.retain(|&q| q != i);
            self.sent.retain(|&q| q != i);
        } else if all_terminal {
            self.queue.retain(|&q| q != i);
        } else if !it.state.is_terminal() && !matches!(it.state, ItemState::Cancelled) {
            self.queue_insert(i);
        }
        fx
    }

    /// Install fill of the active driver, from elapsed time over its typical
    /// install time (never reaching the end before Windows says it is done).
    pub(crate) fn tick_install(&mut self, now: f64) {
        if let Some(i) = self.active {
            let d = &mut self.drivers[i];
            let secs = d.install_secs.max(0.1);
            let mut changed = false;
            for m in &mut d.members {
                if let Some(t0) = m.installing_since {
                    #[allow(clippy::cast_possible_truncation, reason = "fraction")]
                    let f = ((now - t0) / secs) as f32;
                    m.fill = f.clamp(0.0, 0.92);
                    changed = true;
                }
            }
            if changed {
                d.sync_aggregate();
            }
        }
    }

    // ---------- undo ----------

    /// Starts undoing the session: returns the drivers to roll back, in
    /// reverse install order.
    pub(crate) fn undo_start(&mut self) -> Vec<usize> {
        let items: Vec<usize> = self.session.iter().rev().copied().collect();
        if items.is_empty() {
            return items;
        }
        self.mode = Mode::Undoing;
        self.zoom = None;
        self.queue.clear();
        self.active = None;
        // The view closes any open batch: its late events must not mark a
        // rolled-back driver installed again.
        self.batch_open = false;
        self.sent.clear();
        items
    }

    /// One driver wedge was rolled back (or the rollback failed).
    #[cfg(test)]
    pub(crate) fn undo_one(&mut self, i: usize, ok: bool) {
        if ok {
            let d = &mut self.drivers[i];
            for m in &mut d.members {
                m.st = St::Pend;
                m.dl = 0.0;
                m.fill = 0.0;
                m.reboot_required = false;
            }
            d.sync_aggregate();
            self.session.retain(|&s| s != i);
        }
    }

    /// One member of a grouped wedge was rolled back.
    pub(crate) fn undo_member(&mut self, i: usize, mi: usize, ok: bool) {
        if ok {
            let d = &mut self.drivers[i];
            if let Some(m) = d.members.get_mut(mi) {
                m.st = St::Pend;
                m.dl = 0.0;
                m.fill = 0.0;
                m.reboot_required = false;
            }
            d.sync_aggregate();
            if d.members.iter().all(|m| m.st != St::Done) {
                self.session.retain(|&s| s != i);
            }
        }
    }

    /// Undo finished; `restart` if Windows asked for one (a display driver).
    pub(crate) fn undo_end(&mut self, restart: bool) -> Vec<Effect> {
        for d in &mut self.drivers {
            for m in &mut d.members {
                if m.st == St::Failed {
                    m.st = St::Pend;
                }
                m.failures = 0;
                m.failure_action = None;
                m.fail_stage = None;
                m.fail_retryable = false;
                m.fail_note = None;
            }
            d.sync_aggregate();
        }
        self.needs_restart = restart;
        self.undo_restart = restart;
        self.mode = if restart {
            Mode::Restart
        } else {
            Mode::Results
        };
        vec![Effect::Announce("Undone".into())]
    }

    /// The app was closed while an earlier batch waited for a restart and
    /// Windows has not restarted since (the journal says so): open in
    /// restart (SPEC §8.7) instead of scanning. Only from a fresh launch.
    pub(crate) fn resume_restart(&mut self) {
        if self.mode != Mode::Idle || !self.drivers.is_empty() {
            return;
        }
        self.needs_restart = true;
        // Not this session's installs: no undo bead, and no seal after.
        self.undo_restart = true;
        self.mode = Mode::Restart;
    }

    /// The PC restarted (simulated in fake mode) or the restart was handled.
    pub(crate) fn restarted(&mut self) {
        self.needs_restart = false;
        if self.undo_restart {
            self.undo_restart = false;
            self.mode = if self.drivers.is_empty() {
                Mode::Idle
            } else {
                Mode::Results
            };
        } else {
            self.mode = Mode::Done;
        }
    }
}

/// Extracts a short, calm clause from `note` if it fits cleanly (~52 chars),
/// otherwise returns `fallback`.
fn brief_reason(note: Option<&str>, fallback: &str) -> String {
    let Some(raw) = note.map(str::trim).filter(|s| !s.is_empty()) else {
        return fallback.to_owned();
    };
    let trimmed = raw
        .strip_prefix("Detent's helper refused this driver after checking the package: ")
        .or_else(|| {
            raw.strip_prefix(
                "Detent\u{2019}s helper refused this driver after checking the package: ",
            )
        })
        .unwrap_or(raw);
    let first = trimmed
        .split(['.', ';', '\n'])
        .next()
        .map(str::trim)
        .unwrap_or("");
    if !first.is_empty() && first.chars().count() <= 52 {
        let mut chars = first.chars();
        if let Some(c) = chars.next() {
            return format!("{}{}", c.to_uppercase(), chars.as_str());
        }
    }
    fallback.to_owned()
}

/// The ETA face and its spoken form.
fn eta_face(eta: &str) -> (Face, String) {
    let parsed = eta
        .strip_prefix('~')
        .map(|r| ("~", r))
        .or_else(|| eta.strip_prefix('<').map(|r| ("<", r)))
        .and_then(|(p, rest)| {
            let (num, unit) = rest.split_once(' ')?;
            Some((p, num.to_owned(), unit.to_owned()))
        });
    match parsed {
        Some((p, num, unit)) => {
            let spoken = format!(
                "{} {num} {}{} left",
                if p == "<" { "Under" } else { "About" },
                if unit == "h" { "hour" } else { "minute" },
                if num == "1" { "" } else { "s" }
            );
            (
                Face::Eta {
                    prefix: p.into(),
                    num,
                    unit,
                },
                spoken,
            )
        }
        None => (
            Face::Eta {
                prefix: "\u{2013}".into(),
                num: String::new(),
                unit: "min".into(),
            },
            "Estimating".into(),
        ),
    }
}

/// 1st, 2nd, 3rd, 4th…
pub(crate) fn ordinal(n: usize) -> String {
    let suffix = match (n % 10, n % 100) {
        (1, r) if r != 11 => "st",
        (2, r) if r != 12 => "nd",
        (3, r) if r != 13 => "rd",
        _ => "th",
    };
    format!("{n}{suffix}")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use detent_core::{
        fake::FakeScenario,
        policy::{Blocklist, PolicyOptions, evaluate_all},
        runner::BatchReport,
    };

    use super::*;

    fn model() -> Model {
        let s = FakeScenario::prototype();
        let ev = evaluate_all(
            &s.devices,
            s.candidates.clone(),
            &Blocklist::default(),
            PolicyOptions::default(),
        );
        let mut m = Model::new(1.0);
        m.scan_start();
        m.scan_offers(&ev.offered);
        m.scan_end();
        m
    }

    #[test]
    fn extension_from_follows_policy() {
        let m = model();
        let mut o = m.drivers[0].offer.clone();
        let v = detent_core::version::DriverVersion([1, 0, 18, 0]);
        // An update of an installed extension: old → new, like any driver.
        o.reason = detent_core::policy::OfferReason::Newer;
        o.installed_version = Some(v);
        assert_eq!(Driver::new(o.clone(), 1.0).from.as_deref(), Some("1.0.18"));
        // A new extension comes from nothing, whatever else is installed.
        o.reason = detent_core::policy::OfferReason::AddsExtension;
        assert_eq!(Driver::new(o, 1.0).from, None);
    }

    fn view(m: &Model, i: usize, state: ItemState) -> ItemView {
        ItemView {
            id: m.drivers[i].id().clone(),
            tier: m.drivers[i].offer.tier,
            size_bytes: 0,
            state,
            failures: 0,
            failure_action: None,
        }
    }

    #[test]
    fn scan_groups_drivers_by_class() {
        let m = model();
        assert_eq!(m.mode, Mode::Results);
        assert_eq!(m.n(), 5);
        assert_eq!(m.group_cats.first(), Some(&Category::Display));
        assert_eq!(m.ring.len(), 5);
        assert_eq!(m.caption(), "Install all");
        let k = m.knob("", 0);
        assert!(k.go);
        assert_eq!(k.label, "Install all, 5 drivers");
    }

    #[test]
    fn skipping_changes_the_count_and_caption() {
        let mut m = model();
        let fx = m.set_skip(&[2], true);
        assert!(fx.contains(&Effect::Announce(format!("{} skipped", m.drivers[2].name))));
        assert!(m.is_skip(2));
        assert_eq!(m.caption(), "Install 4");
        assert_eq!(m.knob("", 0).label, "Install 4, 4 drivers, 1 skipped");
        // Toggling all skips them all; toggling again includes them.
        let all: Vec<usize> = (0..5).collect();
        m.toggle_skip(&all);
        assert_eq!(m.skip_in(&all), 5);
        let k = m.knob("", 0);
        assert!(!k.go && k.disabled);
        assert_eq!(k.label, "Nothing to install, 5 skipped");
        m.toggle_skip(&all);
        assert_eq!(m.skip_in(&all), 0);
    }

    #[test]
    fn install_all_starts_a_batch_without_skipped_drivers() {
        let mut m = model();
        m.set_skip(&[4], true);
        let (a, fx) = m.knob_click(0.0);
        assert_eq!(a, KnobAction::None);
        let Some(Effect::Start(plan)) = fx.first() else {
            panic!("expected a new batch: {fx:?}");
        };
        assert_eq!(plan.items.len(), 4);
        assert!(
            !plan
                .items
                .iter()
                .any(|o| &o.candidate.id == m.drivers[4].id())
        );
        assert_eq!(m.mode, Mode::Working);
        assert!(m.batch_open);
        // More work goes to the open batch.
        m.set_skip(&[4], false);
        let fx = m.act_on(4, 0.0);
        assert!(matches!(
            fx.first(),
            Some(Effect::Control(Control::Enqueue(_)))
        ));
    }

    #[test]
    fn skipping_a_queued_driver_dequeues_it() {
        let mut m = model();
        m.knob_click(0.0);
        let fx = m.set_skip(&[1], true);
        assert!(fx.contains(&Effect::Control(Control::Dequeue(
            m.drivers[1].id().clone()
        ))));
        assert!(!m.queue.contains(&1));
    }

    #[test]
    fn a_download_without_progress_is_preparing_not_zero() {
        let mut m = model();
        m.knob_click(0.0);
        assert!(!m.preparing());
        let ev = |m: &Model, state| BatchEvent::Item(view(m, 0, state));
        // A driver Detent prepares itself reports no size: indeterminate.
        m.on_batch(&ev(&m, ItemState::Downloading { done: 0, total: 0 }), 0.0);
        assert!(m.preparing());
        assert!(m.drivers[0].dl.abs() < 1e-6);
        // Prepared: queued for the helper, nothing indeterminate left.
        m.on_batch(&ev(&m, ItemState::Queued), 1.0);
        assert!(!m.preparing());
        // A download with a size shows real progress.
        m.on_batch(
            &ev(
                &m,
                ItemState::Downloading {
                    done: 25,
                    total: 100,
                },
            ),
            2.0,
        );
        assert!(!m.preparing());
        assert!((m.drivers[0].dl - 0.25).abs() < 1e-6);
        // A failure ends it too.
        m.on_batch(&ev(&m, ItemState::Downloading { done: 0, total: 0 }), 3.0);
        assert!(m.preparing());
        m.on_batch(
            &ev(
                &m,
                ItemState::Failed {
                    stage: detent_core::pipeline::Stage::Download,
                    retryable: false,
                    message: "x".into(),
                },
            ),
            4.0,
        );
        assert!(!m.preparing());
    }

    #[test]
    fn asks_for_the_ok_until_the_helper_starts() {
        let mut m = model();
        assert!(!m.asking());
        m.knob_click(0.0);
        // Windows' prompt is open.
        assert!(m.asking());
        // Detent downloads a driver itself first: nothing to answer.
        let dl = ItemState::Downloading { done: 0, total: 0 };
        m.on_batch(&BatchEvent::Item(view(&m, 0, dl)), 1.0);
        assert!(!m.asking());
        // Bytes make it a real download.
        m.on_batch(
            &BatchEvent::Progress {
                downloaded_bytes: 25,
                total_bytes: 100,
                eta: Eta::Remaining(30),
                downloads: vec![detent_core::runner::DownloadProgress {
                    id: m.drivers[0].id().clone(),
                    done: 25,
                    total: 100,
                }],
            },
            2.0,
        );
        assert!(!m.preparing() && !m.asking());
        assert!((m.drivers[0].dl - 0.25).abs() < 1e-6);
        // Prepared: the helper's own window is open.
        m.on_batch(&BatchEvent::Item(view(&m, 0, ItemState::Queued)), 3.0);
        assert!(m.asking());
        m.on_batch(&BatchEvent::Started { items: Vec::new() }, 4.0);
        assert!(!m.asking());
    }

    #[test]
    fn events_drive_progress_install_and_done() {
        let mut m = model();
        m.knob_click(0.0);
        m.on_batch(
            &BatchEvent::Item(view(
                &m,
                0,
                ItemState::Downloading {
                    done: 50,
                    total: 100,
                },
            )),
            0.0,
        );
        assert!((m.drivers[0].dl - 0.5).abs() < 1e-6);
        m.on_batch(&BatchEvent::Item(view(&m, 0, ItemState::Installing)), 1.0);
        assert_eq!(m.active, Some(0));
        m.tick_install(1.0 + m.drivers[0].install_secs * 10.0);
        assert!(m.drivers[0].fill <= 0.92);
        for i in 0..5 {
            m.on_batch(
                &BatchEvent::Item(view(
                    &m,
                    i,
                    ItemState::Done {
                        reboot_required: i == 0,
                    },
                )),
                2.0,
            );
        }
        let fx = m.on_batch(
            &BatchEvent::Idle(BatchReport {
                summary: Default::default(),
                items: vec![],
                installed: vec![],
                restore_point: None,
            }),
            3.0,
        );
        assert_eq!(m.mode, Mode::Restart);
        assert!(fx.contains(&Effect::Control(Control::Close)));
        assert_eq!(m.session.len(), 5);
        assert!(m.restart_mark(0));
        m.restarted();
        assert_eq!(m.mode, Mode::Done);
    }

    #[test]
    fn failure_offers_retry_then_skip() {
        let mut m = model();
        m.knob_click(0.0);
        for i in [0, 1, 3, 4] {
            m.on_batch(
                &BatchEvent::Item(view(
                    &m,
                    i,
                    ItemState::Done {
                        reboot_required: false,
                    },
                )),
                1.0,
            );
        }
        let mut fail = view(
            &m,
            2,
            ItemState::Failed {
                stage: detent_core::pipeline::Stage::Install,
                retryable: true,
                message: "x".into(),
            },
        );
        fail.failures = 1;
        fail.failure_action = Some(FailureAction::Retry);
        m.on_batch(&BatchEvent::Item(fail.clone()), 1.0);
        m.finish_work();
        assert_eq!(m.mode, Mode::Error);
        assert_eq!(m.knob("", 0).face, Face::Retry);
        let (_, fx) = m.knob_click(2.0);
        assert!(fx.contains(&Effect::Control(Control::Retry(m.drivers[2].id().clone()))));
        fail.failures = 2;
        fail.failure_action = Some(FailureAction::Skip);
        m.on_batch(&BatchEvent::Item(fail), 3.0);
        m.finish_work();
        assert_eq!(m.knob("", 0).face, Face::Skip);
        m.knob_click(4.0);
        assert!(m.is_skip(2));
        assert_eq!(m.mode, Mode::Done);
        assert!(!m.sealable());
    }

    #[test]
    fn including_in_done_returns_to_results() {
        let mut m = model();
        m.set_skip(&[3], true);
        m.knob_click(0.0);
        for i in [0, 1, 2, 4] {
            m.on_batch(
                &BatchEvent::Item(view(
                    &m,
                    i,
                    ItemState::Done {
                        reboot_required: false,
                    },
                )),
                1.0,
            );
        }
        m.finish_work();
        assert_eq!(m.mode, Mode::Done);
        m.set_skip(&[3], false);
        assert_eq!(m.mode, Mode::Results);
    }

    #[test]
    fn undo_reverses_the_session() {
        let mut m = model();
        m.knob_click(0.0);
        for i in 0..5 {
            m.on_batch(
                &BatchEvent::Item(view(
                    &m,
                    i,
                    ItemState::Done {
                        reboot_required: false,
                    },
                )),
                1.0,
            );
        }
        m.finish_work();
        let order = m.undo_start();
        assert_eq!(order, vec![4, 3, 2, 1, 0]);
        for i in order {
            m.undo_one(i, true);
        }
        m.undo_end(false);
        assert_eq!(m.mode, Mode::Results);
        assert!(m.session.is_empty());
        assert_eq!(m.pend_in(&(0..5).collect::<Vec<_>>()), 5);
    }

    fn report(items: Vec<ItemView>) -> BatchReport {
        BatchReport {
            summary: Default::default(),
            items,
            installed: vec![],
            restore_point: None,
        }
    }

    fn done(m: &Model, i: usize) -> BatchEvent {
        BatchEvent::Item(view(
            m,
            i,
            ItemState::Done {
                reboot_required: false,
            },
        ))
    }

    #[test]
    fn a_refused_add_leaves_the_queue_and_work_can_end() {
        let mut m = model();
        // One driver starts the batch; the knob adds the other four.
        let fx = m.act_on(0, 0.0);
        assert!(matches!(fx.first(), Some(Effect::Start(_))));
        let (_, fx) = m.knob_click(0.1);
        let adds: Vec<Control> = fx
            .into_iter()
            .filter_map(|f| match f {
                Effect::Control(c @ Control::Enqueue(_)) => Some(c),
                _ => None,
            })
            .collect();
        assert_eq!(adds.len(), 4);
        // The person declines them in the helper's window.
        for a in adds {
            m.on_batch(
                &BatchEvent::Rejected {
                    action: a,
                    error: ActionError::Refused("declined".into()),
                },
                0.2,
            );
        }
        assert_eq!(m.queue, vec![0]);
        m.on_batch(&done(&m, 0), 1.0);
        m.on_batch(&BatchEvent::Idle(report(vec![])), 1.0);
        assert_eq!(m.mode, Mode::Results);
        assert_eq!(m.pend_in(&(0..5).collect::<Vec<_>>()), 4);
        // Already queued is not a refusal.
        let o = Box::new(m.drivers[0].offer.clone());
        assert!(
            m.rejected(&Control::Enqueue(o), &ActionError::AlreadyQueued)
                .is_empty()
        );
    }

    #[test]
    fn a_refused_retry_stays_failed() {
        let mut m = model();
        m.knob_click(0.0);
        for i in [0, 1, 3, 4] {
            m.on_batch(&done(&m, i), 1.0);
        }
        let mut fail = view(
            &m,
            2,
            ItemState::Failed {
                stage: detent_core::pipeline::Stage::Install,
                retryable: true,
                message: "x".into(),
            },
        );
        fail.failures = 1;
        fail.failure_action = Some(FailureAction::Retry);
        m.on_batch(&BatchEvent::Item(fail), 1.0);
        m.finish_work();
        let (_, fx) = m.knob_click(2.0);
        let Some(Effect::Control(retry)) = fx.into_iter().next() else {
            panic!("expected a retry");
        };
        assert_eq!(m.mode, Mode::Working);
        m.on_batch(
            &BatchEvent::Rejected {
                action: retry,
                error: ActionError::NotRetryable,
            },
            2.1,
        );
        assert_eq!(m.mode, Mode::Error);
        assert_eq!(m.drivers[2].st, St::Failed);
        assert_eq!(m.knob("", 0).face, Face::Retry);
    }

    #[test]
    fn a_batch_that_ends_under_us_ends_work() {
        let mut m = model();
        m.knob_click(0.0);
        m.on_batch(&done(&m, 0), 1.0);
        // The helper went away: Finished without the rest.
        m.on_batch(&BatchEvent::Finished(report(vec![])), 2.0);
        assert_eq!(m.mode, Mode::Results);
        assert!(m.queue.is_empty() && m.active.is_none() && !m.batch_open);
        assert_eq!(m.pend_in(&(0..5).collect::<Vec<_>>()), 4);
    }

    #[test]
    fn installing_after_done_starts_a_new_batch() {
        let mut m = model();
        m.set_skip(&[3], true);
        m.knob_click(0.0);
        for i in [0, 1, 2, 4] {
            m.on_batch(&done(&m, i), 1.0);
        }
        let fx = m.on_batch(&BatchEvent::Idle(report(vec![])), 1.0);
        assert_eq!(m.mode, Mode::Done);
        assert!(fx.contains(&Effect::Control(Control::Close)));
        // Before the closing batch's Finished arrives, the skipped driver is
        // included and installed: a new batch, not an add to the old one.
        m.set_skip(&[3], false);
        let fx = m.act_on(3, 2.0);
        assert!(matches!(fx.first(), Some(Effect::Start(_))), "{fx:?}");
        // (The view stops following the old batch when it starts the new
        // one, so the old one's Finished never reaches the model.)
        assert!(m.batch_open);
        assert_eq!(m.mode, Mode::Working);
    }

    #[test]
    fn late_events_do_not_undo_an_undo() {
        let mut m = model();
        m.knob_click(0.0);
        for i in 0..5 {
            m.on_batch(&done(&m, i), 1.0);
        }
        m.on_batch(&BatchEvent::Idle(report(vec![])), 1.0);
        let order = m.undo_start();
        for &i in &order {
            m.undo_one(i, true);
        }
        // The closing batch's report arrives late.
        let items = (0..5)
            .map(|i| {
                view(
                    &m,
                    i,
                    ItemState::Done {
                        reboot_required: false,
                    },
                )
            })
            .collect();
        m.on_batch(&BatchEvent::Finished(report(items)), 2.0);
        m.undo_end(false);
        assert!(m.session.is_empty());
        assert!(m.drivers.iter().all(|d| d.st == St::Pend));
        assert_eq!(m.mode, Mode::Results);
    }

    #[test]
    fn closing_an_idle_batch_for_history() {
        let mut m = model();
        m.act_on(0, 0.0);
        assert!(m.close_batch().is_empty(), "not while it works");
        m.on_batch(&done(&m, 0), 1.0);
        m.on_batch(&BatchEvent::Idle(report(vec![])), 1.0);
        assert_eq!(m.mode, Mode::Results);
        assert_eq!(m.close_batch(), vec![Effect::Control(Control::Close)]);
        assert!(!m.batch_open);
        assert!(matches!(m.act_on(1, 2.0).first(), Some(Effect::Start(_))));
    }

    #[test]
    fn adopting_a_running_batch() {
        let mut m = model();
        let unknown = ItemView {
            id: CandidateId::new("wu:gone").unwrap(),
            ..view(&m, 0, ItemState::Queued)
        };
        // Nothing of it on the ring: let it go.
        assert!(m.adopt(std::slice::from_ref(&unknown), 0.0).is_none());
        assert_eq!(m.mode, Mode::Results);
        m.set_skip(&[2], true);
        let items = vec![
            unknown,
            view(&m, 1, ItemState::Installing),
            view(&m, 2, ItemState::Queued),
        ];
        let fx = m.adopt(&items, 0.0).unwrap();
        assert!(fx.contains(&Effect::Announce(format!(
            "Installing {}",
            m.drivers[1].name
        ))));
        assert_eq!(m.mode, Mode::Working);
        assert!(m.batch_open);
        assert_eq!(m.active, Some(1));
        assert!(m.is_waiting(2) && !m.is_skip(2));
        // Its events now drive the ring.
        m.on_batch(&done(&m, 1), 1.0);
        m.on_batch(&done(&m, 2), 1.0);
        m.on_batch(&BatchEvent::Idle(report(vec![])), 1.0);
        assert_eq!(m.mode, Mode::Results);
        assert_eq!(m.session, vec![1, 2]);
        // Not twice, and not while a batch is open.
        assert!(m.adopt(&items, 2.0).is_none());
    }

    fn fail_with(m: &Model, i: usize, message: &str) -> BatchEvent {
        let mut v = view(
            m,
            i,
            ItemState::Failed {
                stage: detent_core::pipeline::Stage::Install,
                retryable: false,
                message: message.into(),
            },
        );
        v.failures = 1;
        v.failure_action = Some(FailureAction::Skip);
        BatchEvent::Item(v)
    }

    #[test]
    fn windows_keeping_the_old_driver_is_said_plainly() {
        let mut m = model();
        m.knob_click(0.0);
        let old = m.drivers[1].from.clone().unwrap();
        m.on_batch(
            &fail_with(
                &m,
                1,
                "Windows added the driver but kept Con\u{2028}toso\u{2060} 1.0.0.0 on this \
                 device (Windows ranks it higher). Nothing on this device changed.",
            ),
            1.0,
        );
        assert_eq!(m.still_words(1), format!("Windows kept {old}"));
        let note = m.drivers[1].fail_note.clone().unwrap();
        assert!(
            note.starts_with("Windows added the driver but kept Con toso 1.0.0.0"),
            "{note}"
        );
        let words = m.state_words(1);
        assert!(
            words.starts_with(&format!("failed, Windows kept {old}. Windows added")),
            "{words}"
        );
        // Any other failure: "Still on {old}", the reason spoken after it.
        m.on_batch(&fail_with(&m, 2, "The download was corrupt."), 1.0);
        let old2 = m.drivers[2]
            .from
            .clone()
            .unwrap_or_else(|| "\u{2013}".into());
        assert_eq!(m.still_words(2), format!("Still on {old2}"));
        assert_eq!(
            m.state_words(2),
            format!("failed, still on {old2}. The download was corrupt.")
        );
    }

    #[test]
    fn notes_are_short() {
        let long = "x".repeat(500);
        let n = short_note(&long);
        assert_eq!(n.chars().count(), NOTE_CHARS);
        assert!(n.ends_with('\u{2026}'));
        assert_eq!(short_note(" a\nb "), "a b");
    }

    #[test]
    fn third_party_names_are_one_plain_line() {
        assert_eq!(plain_text("Intel\u{2028}Wi-Fi"), "Intel Wi-Fi");
        assert_eq!(
            plain_text("  NV\u{2060}IDIA \u{61c}GPU\u{e0041}  "),
            "NVIDIA GPU"
        );
        assert_eq!(plain_text("a\u{3000}\u{a0}\tb"), "a b");
        assert_eq!(plain_text("Caf\u{e9} \u{1f600}"), "Caf\u{e9} \u{1f600}");
        assert_eq!(plain_text("\u{2029}"), "");
    }

    #[test]
    fn eta_faces() {
        assert_eq!(
            eta_face("~3 min"),
            (
                Face::Eta {
                    prefix: "~".into(),
                    num: "3".into(),
                    unit: "min".into()
                },
                "About 3 minutes left".into()
            )
        );
        assert_eq!(eta_face("<1 min").1, "Under 1 minute left");
        assert_eq!(eta_face("~2 h").1, "About 2 hours left");
        assert_eq!(eta_face("").1, "Estimating");
    }

    #[test]
    fn ordinals() {
        assert_eq!(ordinal(1), "1st");
        assert_eq!(ordinal(2), "2nd");
        assert_eq!(ordinal(3), "3rd");
        assert_eq!(ordinal(11), "11th");
        assert_eq!(ordinal(22), "22nd");
    }

    #[test]
    fn a_launch_with_a_restart_pending_opens_in_restart() {
        let mut m = Model::new(1.0);
        m.resume_restart();
        assert_eq!(m.mode, Mode::Restart);
        assert!(m.needs_restart);
        assert_eq!(m.knob("", 0).label, "Restart now");
        assert_eq!(m.knob_click(0.0).0, KnobAction::Restart);
        m.restarted();
        assert_eq!(m.mode, Mode::Idle);
        assert!(!m.needs_restart);
        // Never over a session already under way.
        let mut busy = Model::new(1.0);
        busy.mode = Mode::Scanning;
        busy.resume_restart();
        assert_eq!(busy.mode, Mode::Scanning);
    }

    #[test]
    fn inbox_wrapper_auto_skips_and_only_left_out_offers_rescan() {
        use detent_core::{
            device::{Candidate, SignerClass, UntrustedText},
            effect::PackageEffect,
            ids::{DepotOfferId, DeviceInstanceId, HardwareId},
            policy::OfferReason,
        };

        let make_wrapper = |id: &str| OfferedUpdate {
            candidate: Candidate {
                id: CandidateId::new(id).unwrap(),
                device: DeviceInstanceId::new(r"USB\VID_1B1C&PID_0C0B\1").unwrap(),
                source: CandidateSource::Depot {
                    upstream: "sdio".into(),
                    offer_id: DepotOfferId::new("sdio:DP_Misc.7z/Corsair/CorsairHID.inf").unwrap(),
                    bundle_sha256: None,
                    hardware_id: HardwareId::new(r"USB\VID_1B1C&PID_0C0B").unwrap(),
                },
                version: Some("1.0.29.0".parse().unwrap()),
                date: None,
                provider: Some("Corsair".into()),
                size_bytes: 847_000,
                signer: SignerClass::Whql,
                match_rank: None,
                class_guid: None,
                title: UntrustedText::new("Corsair Lighting Node PRO"),
                reboot_likely: false,
                effect: PackageEffect::InboxWrapper,
            },
            device_name: UntrustedText::new("USB Input Device"),
            installed_version: Some("10.0.26100.1".parse().unwrap()),
            category: Category::Input,
            tier: Tier::Normal,
            reason: OfferReason::ReplacesGeneric,
        };

        let mut m = Model::new(1.0);
        m.scan_start();
        m.scan_offers(&[make_wrapper("depot:corsair:1")]);
        let fx = m.scan_end();
        assert_eq!(m.mode, Mode::Results);
        assert_eq!(m.n(), 1);
        assert_eq!(m.drivers[0].name, "Corsair Lighting Node PRO");
        assert_eq!(m.drivers[0].raw_device_name, "USB Input Device");
        assert!(m.is_skip(0));
        assert!(!m.has_installable());
        assert!(fx.contains(&Effect::Announce("Up to date, 1 left out".into())));
        let knob = m.knob("", 1);
        assert_eq!(knob.face, Face::Check);
        assert_eq!(knob.alt, Some(Face::Scan));
        assert_eq!(m.knob_click(0.0).0, KnobAction::Scan);

        // Including it moves it into the installable count.
        m.set_skip(&[0], false);
        assert!(!m.is_skip(0));
        assert!(m.has_installable());
        assert_eq!(
            m.knob("", 1).face,
            Face::Count {
                text: "1".into(),
                down: true,
                zero: false
            }
        );
    }

    #[test]
    fn identical_devices_collapse_into_one_grouped_wedge() {
        use detent_core::{
            device::{Candidate, SignerClass, UntrustedText},
            effect::PackageEffect,
            ids::{DepotOfferId, DeviceInstanceId, HardwareId},
            policy::OfferReason,
        };

        let make = |dev: &str, id: &str| OfferedUpdate {
            candidate: Candidate {
                id: CandidateId::new(id).unwrap(),
                device: DeviceInstanceId::new(dev).unwrap(),
                source: CandidateSource::Depot {
                    upstream: "catalog".into(),
                    offer_id: DepotOfferId::new("catalog:amd-pci-123").unwrap(),
                    bundle_sha256: None,
                    hardware_id: HardwareId::new(r"PCI\VEN_1022&DEV_145A").unwrap(),
                },
                version: Some("1.0.0.90".parse().unwrap()),
                date: None,
                provider: Some("AMD".into()),
                size_bytes: 34_000,
                signer: SignerClass::Whql,
                match_rank: None,
                class_guid: None,
                title: UntrustedText::new("AMD PCI"),
                reboot_likely: false,
                effect: PackageEffect::Driver,
            },
            device_name: UntrustedText::new("AMD PCI"),
            installed_version: None,
            category: Category::System,
            tier: Tier::Normal,
            reason: OfferReason::MissingDriver,
        };

        let o1 = make(r"PCI\VEN_1022&DEV_145A\1", "depot:catalog:amd-pci-123:dev1");
        let o2 = make(r"PCI\VEN_1022&DEV_1455\2", "depot:catalog:amd-pci-123:dev2");
        let mut m = Model::new(1.0);
        m.scan_start();
        m.scan_offers(&[o1.clone(), o2.clone()]);
        m.scan_end();

        assert_eq!(m.n(), 1);
        assert_eq!(m.drivers[0].name, "AMD PCI \u{00d7}2");
        assert_eq!(m.drivers[0].members.len(), 2);
        assert!(
            m.key_label(Key::Driver(0))
                .starts_with("AMD PCI, 2 devices")
        );

        // Installing the wedge starts a batch with both underlying devices.
        let (_, fx) = m.knob_click(0.0);
        let Some(Effect::Start(plan)) = fx.first() else {
            panic!("expected Start: {fx:?}");
        };
        assert_eq!(plan.items.len(), 2);

        // One installs, one fails -> wedge shows partial failure.
        m.on_batch(
            &BatchEvent::Item(ItemView {
                id: o1.candidate.id.clone(),
                tier: Tier::Normal,
                size_bytes: 34_000,
                state: ItemState::Done {
                    reboot_required: false,
                },
                failures: 0,
                failure_action: None,
            }),
            1.0,
        );
        m.on_batch(
            &BatchEvent::Item(ItemView {
                id: o2.candidate.id.clone(),
                tier: Tier::Normal,
                size_bytes: 34_000,
                state: ItemState::Failed {
                    stage: Stage::Install,
                    retryable: true,
                    message: "Windows returned 0x80070002 (cannot find the file).".into(),
                },
                failures: 1,
                failure_action: Some(FailureAction::Retry),
            }),
            2.0,
        );
        m.on_batch(
            &BatchEvent::Idle(BatchReport {
                summary: detent_core::pipeline::Summary {
                    done: 1,
                    failed: 1,
                    cancelled: 0,
                    pending: 0,
                    reboot_required: false,
                    downloaded_bytes: 0,
                    total_bytes: 0,
                },
                items: vec![],
                installed: vec![],
                restore_point: None,
            }),
            2.0,
        );
        assert_eq!(m.mode, Mode::Error);
        assert_eq!(m.drivers[0].st, St::Failed);
        assert_eq!(
            m.fail_summary(0),
            "1 of 2 failed \u{00b7} Missing file in package"
        );

        // Retry only retries the failed member (o2).
        let (_, rfx) = m.knob_click(3.0);
        assert_eq!(rfx, vec![Effect::Control(Control::Retry(o2.candidate.id))]);
    }

    #[test]
    fn no_longer_offered_error_switches_knob_to_scan_again() {
        let mut m = model();
        m.knob_click(0.0);
        for i in 0..m.n() {
            let v = ItemView {
                id: m.drivers[i].id().clone(),
                tier: m.drivers[i].offer.tier,
                size_bytes: 0,
                state: ItemState::Failed {
                    stage: Stage::Start(StartFailure::NoLongerOffered),
                    retryable: false,
                    message: "1 of the requested drivers are no longer offered; scan again".into(),
                },
                failures: 1,
                failure_action: None,
            };
            m.on_batch(&BatchEvent::Item(v), 1.0);
        }
        m.on_batch(
            &BatchEvent::Idle(BatchReport {
                summary: detent_core::pipeline::Summary {
                    done: 0,
                    failed: 5,
                    cancelled: 0,
                    pending: 0,
                    reboot_required: false,
                    downloaded_bytes: 0,
                    total_bytes: 0,
                },
                items: vec![],
                installed: vec![],
                restore_point: None,
            }),
            1.0,
        );
        assert_eq!(m.mode, Mode::Error);
        assert!(m.error_needs_rescan());
        assert_eq!(
            m.shared_start_failure(),
            Some(StartFailure::NoLongerOffered)
        );
        assert_eq!(m.fail_summary(0), "Offer changed \u{2014} scan again");
        assert_eq!(m.knob("", 0).face, Face::Scan);
        assert_eq!(m.caption(), "Scan again");
        assert_eq!(m.knob_click(2.0).0, KnobAction::Scan);
    }
}
