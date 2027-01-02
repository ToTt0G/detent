//! The window's root view: state the screen needs beyond the [`Model`]
//! (animation, hover, focus, panels, timers), the flows that talk to the
//! [`Backend`] (scan, batches, undo, restart, app update), and input.
//!
//! Rendering lives in [`crate::dial`], [`crate::chrome`] and
//! [`crate::panels`]; they are `impl DetentApp` blocks over this state.
//!
//! The frame loop asks GPUI for another frame only while something moves;
//! otherwise it sleeps until the next timer (idle CPU ≈ 0).

use std::{
    collections::{BTreeSet, HashMap},
    rc::Rc,
    time::{Duration, Instant},
};

use detent_core::{
    Category, InstalledDriver,
    batch::BatchPlan,
    device::{Candidate, Device, SourceKind},
    ids::{CandidateId, EntryId},
    journal::{BatchItem, ItemOutcome, Timestamp, UndoTarget},
    pipeline::ItemState,
    runner::{BatchEvent, Control},
    source::{FailureKind, ScanStep},
};
use detent_sources::{
    ScanEvent, Settings,
    scan_times::{self, ScanTimes},
};
use futures::{StreamExt, channel::mpsc};
use gpui::{App, Context, FocusHandle, Focusable, KeyDownEvent, ScrollHandle, Task, Window};

use crate::{
    anim::{ArcAnim, LabelAnim, Seeker, Settle, Tween},
    backend::{Backend, CheckKind, UpdateFound},
    geom::{self, Columns, Dims, Key, LabelPos, Layout, LayoutParams, Level, Side},
    model::{Activate, Effect, KnobAction, Mode, Model, St},
    pair::PairCard,
    states::DevState,
    theme::{Scheme, Theme},
};

/// Startup options (from the command line).
#[derive(Debug, Clone)]
pub(crate) struct Options {
    /// Show a still of this state instead of scanning (screenshots).
    pub state: Option<DevState>,
    /// Behave as if Windows asked for reduced motion.
    pub reduced_motion: bool,
    /// Use this scheme instead of following the OS (screenshots).
    pub scheme: Option<Scheme>,
    /// A `detent://pair` link Windows opened the app with: Settings opens
    /// with the pairing card filled in from it.
    pub pair_link: Option<String>,
    /// Detent quit for an update that then failed: say so.
    pub update_failed: bool,
}

/// The panels the plate morphs into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Panel {
    Settings,
    History,
    List,
}

/// A row of the list view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ListKey {
    Cat(Category),
    Drv(usize),
}

/// What a history entry stands for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum HistKey {
    /// A batch entry.
    Batch(EntryId),
    /// Consecutive rollback entries of one entry (one "Back to" line).
    Roll(Vec<EntryId>),
    /// A full backup (taken at this time).
    Backup(u64),
}

/// Something to do at a time (seconds on the app clock).
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Timer {
    /// Launch: scan after a short beat.
    AutoScan,
    /// Knob hovered for 300 ms: reveal every name.
    RevealOn,
    /// Pointer left the names' band 300 ms ago.
    RevealOff,
    /// A hovered arc's label lingers 450 ms so the pointer can reach Skip.
    HoverGrace(Key),
    /// The done / up-to-date echo starts.
    Echo,
    /// The fake backend's app update becomes ready.
    AppUpdate,
    /// The real app's background update check (at start, then hourly; the
    /// updater itself limits real checks to one a day).
    UpdateCheck,
    /// "Up to date", "Couldn't check" or "Couldn't update" on the update
    /// button has been seen.
    UpdateEcho,
    /// A history "Roll back n drivers?" ask times out.
    AskExpire,
    /// Next device name in the slot while scanning.
    ScanName,
    /// The scan's time left changes (reduced motion draws no frames between).
    ScanEta,
    /// Only repaint (a delayed tooltip, the end of a flash).
    Redraw,
}

/// The app-update state (SPEC §8.11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AppUpdate {
    None,
    /// Downloaded and verified: "Update to {0}".
    Ready(String),
    /// Newer, but this copy can't install it itself (a portable or
    /// development run, or a release without a package for it): "Get
    /// {version}" opens `page`.
    Get {
        version: String,
        page: String,
    },
    Applied(String),
}

impl AppUpdate {
    /// Is there something for the Settings dot to point at?
    pub(crate) fn waiting(&self) -> bool {
        matches!(self, Self::Ready(_) | Self::Get { .. })
    }
}

/// A "Check for updates" click's progress, or a failed update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UpdateCheck {
    Idle,
    Checking,
    /// Shown for [`UPDATE_ECHO_S`], then back to idle.
    UpToDate,
    /// Shown for [`UPDATE_ECHO_S`], then back to idle.
    Failed,
    /// The update was refused or failed; the old version is still there.
    /// Shown for [`UPDATE_ECHO_S`], then Detent looks for it again.
    NotUpdated,
}

/// How long "Up to date", "Couldn't check" and "Couldn't update" stay on the
/// button.
pub(crate) const UPDATE_ECHO_S: f64 = 4.0;
/// The same for an update that failed after Detent had quit for it: it is
/// the first thing the new window says.
const UPDATE_FAILED_ECHO_S: f64 = 8.0;

/// What the update button in Settings shows and does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UpdateButton {
    Check,
    Checking,
    UpToDate,
    Failed,
    NotUpdated,
    /// Open the release page.
    Get(String),
    /// Apply the downloaded update.
    Update(String),
}

impl UpdateButton {
    /// The button for this state: a waiting update wins over a check's echo.
    pub(crate) fn of(update: &AppUpdate, check: UpdateCheck) -> Self {
        match (update, check) {
            (AppUpdate::Ready(v), _) => Self::Update(v.clone()),
            (AppUpdate::Get { version, .. }, _) => Self::Get(version.clone()),
            (_, UpdateCheck::Idle) => Self::Check,
            (_, UpdateCheck::Checking) => Self::Checking,
            (_, UpdateCheck::UpToDate) => Self::UpToDate,
            (_, UpdateCheck::Failed) => Self::Failed,
            (_, UpdateCheck::NotUpdated) => Self::NotUpdated,
        }
    }

    pub(crate) fn label(&self) -> String {
        match self {
            Self::Check => "Check for updates".into(),
            Self::Checking => "Checking\u{2026}".into(),
            Self::UpToDate => "Up to date".into(),
            Self::Failed => "Couldn't check".into(),
            Self::NotUpdated => "Couldn't update".into(),
            Self::Get(v) => format!("Get {v}"),
            Self::Update(v) => format!("Update to {v}"),
        }
    }

    /// Filled (ink) for an action that leads somewhere new; quiet otherwise.
    pub(crate) fn strong(&self) -> bool {
        matches!(self, Self::Get(_) | Self::Update(_))
    }
}

/// Where a check's result leaves the update state: (button progress, new
/// update if any). A manual check echoes its outcome; the others are quiet
/// and only ever add an update.
pub(crate) fn after_check(
    kind: CheckKind,
    found: Result<UpdateFound, String>,
) -> (UpdateCheck, Option<AppUpdate>) {
    let manual = kind == CheckKind::Manual;
    match found {
        Ok(UpdateFound::Ready(v)) => (UpdateCheck::Idle, Some(AppUpdate::Ready(v))),
        Ok(UpdateFound::Get { version, page }) => {
            (UpdateCheck::Idle, Some(AppUpdate::Get { version, page }))
        }
        Ok(UpdateFound::Nothing) if manual => (UpdateCheck::UpToDate, None),
        Err(_) if manual => (UpdateCheck::Failed, None),
        // Not due: nobody looked, so nothing is up to date.
        Ok(UpdateFound::Nothing | UpdateFound::NotDue) | Err(_) => (UpdateCheck::Idle, None),
    }
}

/// Progress of local SDIO driver-pack indexing during (or right after) a scan.
#[derive(Debug, Clone, Copy)]
struct PackIndexProgress {
    done: usize,
    total: usize,
    bytes_done: u64,
    bytes_total: u64,
    background: bool,
    started_at: f64,
    eta_low: f64,
}

/// Focus handles of the fixed controls.
pub(crate) struct Focus {
    pub root: FocusHandle,
    pub knob: FocusHandle,
    pub ring: FocusHandle,
    pub bead: FocusHandle,
    pub toolbar: [FocusHandle; 3],
    pub min: FocusHandle,
    pub close: FocusHandle,
    pub list_all: FocusHandle,
    pub list_tree: FocusHandle,
    /// Panel controls, by a stable name.
    pub panel: HashMap<String, FocusHandle>,
}

/// The root view.
pub(crate) struct DetentApp {
    pub backend: Rc<Backend>,
    pub m: Model,
    pub settings: Settings,
    pub theme: Theme,
    pub reduce: bool,
    reduce_flag: bool,
    /// `--theme=` override; the OS appearance is ignored while set.
    scheme_flag: Option<Scheme>,
    /// The next frame snaps every animated value (a `--state` still).
    pub snap_next: bool,

    // ---- clock ----
    t0: Instant,
    pub now: f64,
    last_frame: f64,
    /// Time-based animations run until this time.
    busy_until: f64,
    timers: Vec<(f64, Timer)>,
    wake_at: Option<f64>,
    wake_task: Option<Task<()>>,

    // ---- dial animation ----
    pub dims: Dims,
    pub arcs: Vec<ArcAnim>,
    pub seal: f32,
    pub seek_v: f32,
    pub seeker: Option<Seeker>,
    pub scan_p: f32,
    pub scan_t: f32,
    pub scan_a: f32,
    /// Nothing measurable for 10 s: the scan ring spins instead.
    pub scan_indet: bool,
    scan_last: f64,
    pub ring_full: f32,
    pub ring_full_t: f32,
    pub ring_alpha: f32,
    pub echo_at: Option<f64>,
    /// After a restart the ring shows its gaps for 420 ms before it seals
    /// (and the echo follows 520 ms later), as the veil lifts.
    pub seal_after: f64,
    pub restart_at: f64,
    pub rest: Layout,
    pub level: Level,

    // ---- labels ----
    pub cols: Columns,
    pub lab_pos: Vec<LabelPos>,
    pub lab_band: (f32, f32),
    pub labels: HashMap<Key, LabelAnim>,
    /// The label that also shows versions (and Skip).
    pub xk: Option<Key>,
    show_all_was: bool,
    reveal_t0: f64,
    pub reveal: bool,
    reveal_dismissed: bool,
    /// Label rectangles from the last frame (stage coordinates), for hit-testing.
    pub lab_rects: Vec<(Key, (f32, f32, f32, f32))>,

    // ---- pointer and focus ----
    pub hover: Option<Key>,
    grace: Option<Key>,
    lens_until: f64,
    pub focus_key: Option<Key>,
    pub rove: Option<Key>,
    pub knob_hot: bool,
    pub knob_focus_visible: bool,
    /// The title-bar button with keyboard focus (0–2 toolbar, 3 Minimize,
    /// 4 Close), for its focus ring.
    pub bar_focus: Option<usize>,
    /// Toolbar tooltip shown by keyboard focus: (button, since).
    pub tip_focus: Option<(usize, f64)>,
    knob_focused: bool,
    /// A key has been pressed in this window. GPUI reports "last input was
    /// keyboard" before any input at all, which would light focus rings and
    /// the reveal at startup.
    pub key_seen: bool,
    ring_focused: bool,
    bead_focused: bool,
    pub knob_down: bool,
    pub bead_hot: bool,
    type_buf: (String, f64),
    pub focus: Focus,

    // ---- knob, slot, bead ----
    pub knob_key: String,
    pub knob_swap_at: f64,
    pub knob_fill: f32,
    pub knob_alt: f32,
    pub knob_scale: f32,
    knob_fill_tw: Tween,
    knob_alt_tw: Tween,
    knob_scale_tw: Tween,
    pub slot_text: String,
    pub slot_at: f64,
    pub bead_since: Option<f64>,
    /// A scan that failed outright, said in the slot.
    pub scan_error: Option<String>,

    // ---- work ----
    work_t0: f64,
    pub eta_shown: String,
    eta_cand: String,
    eta_since: f64,
    control: Option<mpsc::UnboundedSender<Control>>,
    batch_task: Option<Task<()>>,
    batch_entry: Option<EntryId>,
    /// Journal entry each installed candidate was recorded in.
    entry_of: HashMap<CandidateId, EntryId>,
    /// The driver bound before each driver was sent.
    before: HashMap<CandidateId, Option<InstalledDriver>>,
    /// Batch entries written by this app run (History undoes them in one click).
    pub session_entries: Vec<EntryId>,
    /// A batch the helper was already running at launch, waiting for the
    /// first scan to end so its items can be found on the ring.
    attach: Option<detent_core::source::BatchHandle>,
    /// The followed batch is a re-attached one: its `Started` is adopted.
    adopting: bool,
    /// History's journal and backups, read when History opens and after
    /// anything that changes them (never per frame: the real journal is a
    /// file).
    pub hist_cache: Option<Rc<(detent_core::journal::Journal, Vec<crate::backend::Backup>)>>,
    scan_task: Option<Task<()>>,
    scan_names: Vec<String>,
    scan_name_k: usize,
    scan_wu_at: f64,
    /// When the sources were asked; `None` until the devices are known.
    scan_asked: Option<f64>,
    /// How long each source took before (the real PC keeps them).
    scan_times: ScanTimes,
    /// The scan's time left under the slot (`~40 s left`), or empty.
    pub scan_eta: String,
    /// Lowest time left shown in this scan, seconds (it never rises).
    scan_eta_low: f64,
    scan_devices: Vec<Device>,
    scan_found: Vec<Candidate>,
    scan_failures: Vec<(SourceKind, String)>,
    /// Sources still searching.
    scan_pending: Vec<SourceKind>,
    /// Sources this scan asked.
    scan_total: usize,
    /// Sources that reported a failure.
    scan_failed_src: Vec<SourceKind>,
    /// Listing the devices failed.
    scan_inventory_failed: bool,
    /// The scan ended while a slow source (the Update Catalog) still searches;
    /// its offers join the results as they come ([`Model::late_offers`]).
    scan_late: bool,
    /// Late offers arrived while they could not be shown (installing).
    scan_late_dirty: bool,
    /// Offers arrived since the last evaluation.
    scan_eval_dirty: bool,
    scan_done: bool,
    /// Active local SDIO driver-pack indexing progress (first run / refresh).
    pack_indexing: Option<PackIndexProgress>,
    /// True when this scan downloaded SDIO pack indexes (skip recording the
    /// one-time first-run time into `scan-times.json`).
    scan_did_pack_index: bool,
    /// True when SDIO driver-pack indexing failed or only partially finished.
    pack_index_partial_err: bool,
    pub found: usize,
    last_mode: Mode,
    app_update_armed: bool,

    // ---- panels ----
    pub panel: Option<Panel>,
    pub panel_was: Option<Panel>,
    pub morph_at: f64,
    pub list_open: BTreeSet<Category>,
    list_cats_was: Option<bool>,
    pub list_focus: Option<ListKey>,
    pub list_scroll: ScrollHandle,
    pub panel_scroll: ScrollHandle,
    pub hist_open: Option<HistKey>,
    pub hist_ask: Option<HistKey>,
    pub hist_busy: bool,
    /// Why the last History rollback of an entry did not happen.
    pub hist_note: Option<(HistKey, String)>,
    pub backup_flash: Option<f64>,
    pub backup_busy: bool,
    /// The settings switch last flipped, and when (its knob slides 160 ms).
    pub sw_flip: Option<(&'static str, f64)>,
    /// The helper's own pack-folder list (`None`: the fake trusts all).
    pub trusted_packs: Option<Vec<std::path::PathBuf>>,
    /// The pairing card under "Driver server", while open.
    pub pair_card: Option<PairCard>,
    /// Pairing, unpairing or switching notifications is under way.
    pub server_busy: bool,
    /// Why the last driver-server action did not happen.
    pub server_note: Option<String>,
    pub app_update: AppUpdate,
    pub update_check: UpdateCheck,
    /// A check (daily or clicked) is running; never two at once.
    update_busy: bool,
    pub update_dot_at: f64,
    pub version: String,
    pub tip: Option<(usize, f64)>,
    /// Veil: (since, covering).
    pub veil: Option<(f64, bool)>,
    pub announce: String,
    announce_n: u64,
}

impl DetentApp {
    /// Builds the view; scans after 250 ms unless `opts.state` asks for a still.
    pub(crate) fn new(
        backend: Backend,
        opts: &Options,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) -> Self {
        let size = window.viewport_size();
        let dims = Dims::new(f32::from(size.width), f32::from(size.height));
        let reduce = opts.reduced_motion || crate::os::reduced_motion();
        let scale = backend.install_scale();
        let settings = backend.settings();
        let real = backend.is_real();
        let trusted_packs = backend.trusted_pack_folders();
        let focus = Focus {
            root: cx.focus_handle(),
            knob: cx.focus_handle().tab_index(10).tab_stop(true),
            ring: cx.focus_handle().tab_index(11).tab_stop(true),
            bead: cx.focus_handle().tab_index(12).tab_stop(true),
            toolbar: [
                cx.focus_handle().tab_index(1).tab_stop(true),
                cx.focus_handle().tab_index(2).tab_stop(true),
                cx.focus_handle().tab_index(3).tab_stop(true),
            ],
            min: cx.focus_handle().tab_index(4).tab_stop(true),
            close: cx.focus_handle().tab_index(5).tab_stop(true),
            list_all: cx.focus_handle().tab_index(20).tab_stop(true),
            list_tree: cx.focus_handle().tab_index(21).tab_stop(true),
            panel: HashMap::new(),
        };
        cx.observe_window_appearance(window, |this: &mut Self, window, cx| {
            if this.scheme_flag.is_none() {
                this.theme = Theme::new(Scheme::from_appearance(window.appearance()));
                cx.notify();
            }
        })
        .detach();
        cx.observe_window_activation(window, |this: &mut Self, window, cx| {
            if window.is_window_active() {
                this.reduce = this.reduce_flag || crate::os::reduced_motion();
                cx.notify();
            }
        })
        .detach();
        let mut app = Self {
            backend: Rc::new(backend),
            m: Model::new(scale),
            settings,
            theme: Theme::new(
                opts.scheme
                    .unwrap_or_else(|| Scheme::from_appearance(window.appearance())),
            ),
            scheme_flag: opts.scheme,
            reduce,
            reduce_flag: opts.reduced_motion,
            snap_next: false,
            t0: Instant::now(),
            now: 0.0,
            last_frame: 0.0,
            busy_until: 0.0,
            timers: Vec::new(),
            wake_at: None,
            wake_task: None,
            dims,
            arcs: Vec::new(),
            seal: 0.0,
            seek_v: 0.0,
            seeker: None,
            scan_p: 0.0,
            scan_t: 0.0,
            scan_a: 0.0,
            scan_indet: false,
            scan_last: 0.0,
            ring_full: 0.0,
            ring_full_t: 0.0,
            ring_alpha: 1.0,
            echo_at: None,
            seal_after: f64::NEG_INFINITY,
            restart_at: -10.0,
            rest: Layout::default(),
            level: Level::Drivers,
            cols: Columns::default(),
            lab_pos: Vec::new(),
            lab_band: (0.0, 0.0),
            labels: HashMap::new(),
            xk: None,
            show_all_was: false,
            reveal_t0: 0.0,
            reveal: false,
            reveal_dismissed: false,
            lab_rects: Vec::new(),
            hover: None,
            grace: None,
            lens_until: 0.0,
            focus_key: None,
            rove: None,
            knob_hot: false,
            knob_focus_visible: false,
            bar_focus: None,
            tip_focus: None,
            knob_focused: false,
            key_seen: false,
            ring_focused: false,
            bead_focused: false,
            knob_down: false,
            bead_hot: false,
            type_buf: (String::new(), -10.0),
            focus,
            knob_key: String::new(),
            knob_swap_at: -10.0,
            knob_fill: 0.0,
            knob_alt: 0.0,
            knob_scale: 1.0,
            knob_fill_tw: Tween::new(0.0, 0.24, geom::ease),
            knob_alt_tw: Tween::new(0.0, 0.14, geom::css_ease),
            knob_scale_tw: Tween::new(1.0, 0.14, geom::ease),
            slot_text: String::new(),
            slot_at: -10.0,
            bead_since: None,
            scan_error: None,
            work_t0: 0.0,
            eta_shown: String::new(),
            eta_cand: String::new(),
            eta_since: 0.0,
            control: None,
            batch_task: None,
            batch_entry: None,
            entry_of: HashMap::new(),
            before: HashMap::new(),
            session_entries: Vec::new(),
            attach: None,
            adopting: false,
            hist_cache: None,
            scan_task: None,
            scan_names: Vec::new(),
            scan_name_k: 0,
            scan_wu_at: 0.0,
            scan_asked: None,
            scan_times: ScanTimes::default(),
            scan_eta: String::new(),
            scan_eta_low: f64::INFINITY,
            scan_devices: Vec::new(),
            scan_found: Vec::new(),
            scan_failures: Vec::new(),
            scan_pending: Vec::new(),
            scan_total: 0,
            scan_failed_src: Vec::new(),
            scan_inventory_failed: false,
            scan_late: false,
            scan_late_dirty: false,
            scan_eval_dirty: false,
            scan_done: false,
            pack_indexing: None,
            scan_did_pack_index: false,
            pack_index_partial_err: false,
            found: 0,
            last_mode: Mode::Idle,
            app_update_armed: false,
            panel: None,
            panel_was: None,
            morph_at: -10.0,
            list_open: BTreeSet::new(),
            list_cats_was: None,
            list_focus: None,
            list_scroll: ScrollHandle::new(),
            panel_scroll: ScrollHandle::new(),
            hist_open: None,
            hist_ask: None,
            hist_busy: false,
            hist_note: None,
            backup_flash: None,
            backup_busy: false,
            sw_flip: None,
            trusted_packs,
            pair_card: None,
            server_busy: false,
            server_note: None,
            app_update: AppUpdate::None,
            update_check: UpdateCheck::Idle,
            update_busy: false,
            update_dot_at: -10.0,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            tip: None,
            veil: None,
            announce: String::new(),
            announce_n: 0,
        };
        // SPEC §8.7: closed while a restart was pending, and Windows has
        // not restarted since: open in restart instead of scanning.
        let restart_pending = real
            && opts.state.is_none()
            && app
                .backend
                .journal()
                .pending_reboot(detent_ipc::boot_time())
                .is_some();
        match opts.state {
            Some(s) => app.apply_state(s),
            None if restart_pending => {
                app.m.resume_restart();
                app.restart_at = -10.0;
                app.say("Restart needed".into());
            }
            None => app.at(0.25, Timer::AutoScan),
        }
        if let Some(link) = &opts.pair_link
            && opts.state.is_none()
        {
            // A pairing link: Settings, filled in and ready for Pair.
            app.open_panel(Some(Panel::Settings), None);
            if app.settings.depot.is_none() {
                app.pair_card = Some(PairCard::from_link(link).unwrap_or_default());
            }
        }
        if opts.update_failed && opts.state.is_none() {
            // Detent quit to update and came back as the old version.
            app.open_panel(Some(Panel::Settings), None);
            app.not_updated(UPDATE_FAILED_ECHO_S);
        }
        if real && opts.state.is_none() {
            // Out of the first scan's way.
            app.at(20.0, Timer::UpdateCheck);
            // The helper may still be running a batch this app started
            // before it was closed: follow it once the scan has found its
            // drivers.
            let f = app.backend.attach();
            cx.spawn(async move |this, cx| {
                if let Some((fut, handle)) = f.await {
                    cx.background_executor().spawn(fut).detach();
                    let _ = this.update(cx, |app, cx| {
                        app.attach = Some(handle);
                        cx.notify();
                    });
                }
            })
            .detach();
        }
        // Like the prototype, nothing has focus at launch: the first Tab
        // lands on Settings (the title bar comes first), and keys still
        // reach the root.
        app.focus.root.focus(window, cx);
        app
    }

    // ---------- clock and timers ----------

    fn clock(&self) -> f64 {
        self.t0.elapsed().as_secs_f64()
    }

    /// Syncs `now` with the wall clock (call at the top of every handler).
    pub(crate) fn sync(&mut self) {
        self.now = self.clock();
    }

    /// Shortens a delay under reduced motion (the prototype's `ms`).
    pub(crate) fn ms(&self, secs: f64) -> f64 {
        if self.reduce { secs.min(0.06) } else { secs }
    }

    /// Schedules `t` in `secs` (replacing an earlier one of the same kind).
    pub(crate) fn at(&mut self, secs: f64, t: Timer) {
        self.timers.retain(|(_, x)| *x != t);
        self.timers.push((self.now + secs, t));
    }

    fn cancel(&mut self, t: Timer) {
        self.timers.retain(|(_, x)| *x != t);
    }

    fn cancel_where(&mut self, f: impl Fn(&Timer) -> bool) {
        self.timers.retain(|(_, x)| !f(x));
    }

    /// Keeps frames coming for `secs` (a time-based animation started).
    pub(crate) fn hold(&mut self, secs: f64) {
        self.busy_until = self.busy_until.max(self.now + secs);
    }

    fn fire_due(&mut self, cx: &mut Context<'_, Self>) {
        while let Some(pos) = self.timers.iter().position(|(t, _)| *t <= self.now) {
            let (_, t) = self.timers.remove(pos);
            self.fire(t, cx);
        }
    }

    fn fire(&mut self, t: Timer, cx: &mut Context<'_, Self>) {
        match t {
            Timer::AutoScan => self.start_scan(cx),
            Timer::RevealOn => {
                if self.knob_hot && self.panel.is_none() {
                    self.set_reveal(true);
                }
            }
            Timer::RevealOff => self.set_reveal(false),
            Timer::HoverGrace(k) => {
                self.grace = None;
                if self.hover == Some(k) {
                    self.hover = None;
                }
            }
            Timer::Echo => {
                if !self.reduce {
                    self.echo_at = Some(self.now);
                    self.hold(0.9);
                }
            }
            Timer::AppUpdate => {
                if self.app_update == AppUpdate::None
                    && let Some((_, v)) = self.backend.app_update_after()
                {
                    self.app_update_ready(v.to_owned());
                }
            }
            Timer::UpdateCheck => {
                self.at(3600.0, Timer::UpdateCheck);
                self.check_app_update(
                    CheckKind::Daily {
                        enabled: self.settings.auto_update,
                    },
                    cx,
                );
            }
            Timer::UpdateEcho => {
                if matches!(
                    self.update_check,
                    UpdateCheck::UpToDate | UpdateCheck::Failed
                ) {
                    self.update_check = UpdateCheck::Idle;
                } else if self.update_check == UpdateCheck::NotUpdated {
                    self.update_check = UpdateCheck::Idle;
                    self.check_app_update(CheckKind::Again, cx);
                }
            }
            Timer::AskExpire => self.hist_ask = None,
            Timer::ScanName => self.next_scan_name(),
            Timer::ScanEta => {
                if self.m.mode == Mode::Scanning
                    || (self.scan_late && self.pack_indexing.is_some())
                {
                    self.at(1.0, Timer::ScanEta);
                }
            }
            Timer::Redraw => {}
        }
    }

    /// Asks for the next frame, or sleeps until the next timer.
    fn schedule(&mut self, moving: bool, window: &mut Window, cx: &mut Context<'_, Self>) {
        if moving || self.now < self.busy_until {
            window.request_animation_frame();
            return;
        }
        let next = self
            .timers
            .iter()
            .map(|(t, _)| *t)
            .fold(f64::INFINITY, f64::min);
        if !next.is_finite() {
            self.wake_at = None;
            self.wake_task = None;
            return;
        }
        if self.wake_at == Some(next) && self.wake_task.is_some() {
            return;
        }
        self.wake_at = Some(next);
        let wait = Duration::from_secs_f64((next - self.now).max(0.0) + 0.001);
        self.wake_task = Some(cx.spawn(async move |this, cx| {
            cx.background_executor().timer(wait).await;
            let _ = this.update(cx, |this, cx| {
                this.wake_task = None;
                this.wake_at = None;
                cx.notify();
            });
        }));
    }

    /// Focus came from the keyboard (focus rings and keyboard-only reveals).
    pub(crate) fn keyboard(&self, window: &Window) -> bool {
        self.key_seen && window.last_input_was_keyboard()
    }

    /// Follows keyboard focus (GPUI has no focus events on plain elements):
    /// what is focused, and whether it got there by keyboard.
    fn sync_focus(&mut self, window: &Window) {
        let kb = self.keyboard(window);
        // Keyboard-visible focus: a key pressed while the knob already holds
        // focus lights it too.
        let knob = self.focus.knob.is_focused(window) && kb;
        if knob != self.knob_focused {
            self.knob_focused = knob;
            self.knob_focus(knob);
        }
        let ring = self.focus.ring.is_focused(window);
        if ring != self.ring_focused {
            self.ring_focused = ring;
            self.ring_focus(ring, window);
        }
        let bead = self.focus.bead.is_focused(window) && kb;
        if bead != self.bead_focused {
            self.bead_focused = bead;
            self.bead_hot = bead;
        }
    }

    /// Runs one frame: due timers, mode changes, animation. Called from render.
    pub(crate) fn frame(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        self.sync();
        self.sync_focus(window);
        let size = window.viewport_size();
        self.dims = Dims::new(f32::from(size.width), f32::from(size.height));
        self.fire_due(cx);
        self.on_mode_change();
        self.try_adopt(cx);
        #[allow(clippy::cast_possible_truncation, reason = "a frame's dt")]
        let dt = (self.now - self.last_frame).clamp(0.0, 0.05) as f32;
        self.last_frame = self.now;
        let moving = self.step(dt);
        self.schedule(moving, window, cx);
    }

    // ---------- mode changes ----------

    /// Shows the model's estimate at once (stills).
    pub(crate) fn eta_from_model(&mut self) {
        self.eta_shown = self.m.eta.text().to_string();
        self.eta_cand.clone_from(&self.eta_shown);
        self.last_mode = self.m.mode;
    }

    fn on_mode_change(&mut self) {
        let mode = self.m.mode;
        if mode == self.last_mode {
            return;
        }
        let was = self.last_mode;
        self.last_mode = mode;
        self.set_reveal(false);
        self.reveal_dismissed = self.knob_hot && !self.knob_focus_visible;
        self.restart_at = self.now;
        if self.m.needs_restart {
            // The amber arcs pulse for 2.1 s in any mode (restart, error).
            self.hold(2.2);
        }
        match mode {
            Mode::Working => {
                self.work_t0 = self.now;
                self.eta_shown.clear();
                self.eta_cand.clear();
            }
            Mode::Done | Mode::UpToDate => {
                if mode == Mode::UpToDate {
                    self.ring_full_t = 1.0;
                }
                let wait = (self.seal_after - self.now).max(0.0);
                if wait > 0.0 {
                    self.at(wait, Timer::Redraw);
                }
                let d = self.ms(wait + 0.52);
                self.at(d, Timer::Echo);
            }
            Mode::Results if was == Mode::Scanning => self.arm_app_update(),
            Mode::Restart => self.hold(2.2),
            _ => {}
        }
        if self.scan_late_dirty && matches!(mode, Mode::Results | Mode::Done | Mode::UpToDate) {
            self.scan_late_dirty = false;
            self.evaluate_late();
        }
    }

    /// An app update is ready: the dot on Settings scales in.
    fn app_update_ready(&mut self, v: String) {
        self.app_update_found(AppUpdate::Ready(v));
    }

    /// An update is ready, or one this build can only link to: the dot on
    /// Settings scales in.
    fn app_update_found(&mut self, u: AppUpdate) {
        self.app_update = u;
        self.update_dot_at = self.now;
        self.hold(0.3);
    }

    /// The update was refused or failed. The button says so for `echo`
    /// seconds; what was downloaded is no longer offered.
    fn not_updated(&mut self, echo: f64) {
        self.app_update = AppUpdate::None;
        self.update_check = UpdateCheck::NotUpdated;
        self.say("Couldn't update Detent".into());
        self.at(echo, Timer::UpdateEcho);
    }

    /// Checks for an app update: a quiet check (SPEC §8.11: never
    /// interrupts) or a "Check for updates" click, which ignores the
    /// schedule and the switch and says how it went.
    pub(crate) fn check_app_update(&mut self, kind: CheckKind, cx: &mut Context<'_, Self>) {
        if self.app_update.waiting() {
            return;
        }
        if kind == CheckKind::Manual {
            self.update_check = UpdateCheck::Checking;
        }
        if self.update_busy {
            // The check already running answers the click too.
            return;
        }
        self.update_busy = true;
        let f = self.backend.check_app_update(kind);
        cx.spawn(async move |this, cx| {
            let found = f.await;
            let _ = this.update(cx, |app, cx| {
                app.sync();
                app.update_busy = false;
                // A click while a quiet check ran waits for its result.
                let kind = if app.update_check == UpdateCheck::Checking {
                    CheckKind::Manual
                } else {
                    kind
                };
                if kind == CheckKind::Manual && found == Ok(UpdateFound::NotDue) {
                    // That one never looked: look now, for the click.
                    app.check_app_update(kind, cx);
                    return;
                }
                let (check, update) = after_check(kind, found);
                if kind == CheckKind::Manual {
                    app.update_check = check;
                    let said = match &update {
                        Some(u) => UpdateButton::of(u, check).label(),
                        None if check == UpdateCheck::UpToDate => "Detent is up to date".into(),
                        None => "Couldn't check for updates".into(),
                    };
                    app.say(said);
                    if update.is_none() {
                        app.at(UPDATE_ECHO_S, Timer::UpdateEcho);
                    }
                }
                if let Some(u) = update
                    && !app.app_update.waiting()
                {
                    app.app_update_found(u);
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// "Get {version}": this copy can't install it itself, so open its page.
    pub(crate) fn get_update(&self, cx: &App) {
        if let AppUpdate::Get { page, .. } = &self.app_update {
            cx.open_url(page);
        }
    }

    /// The settings changed in the panel: keep them (the real app writes
    /// the settings file).
    pub(crate) fn settings_changed(&mut self) {
        self.backend.save_settings(&self.settings);
    }

    fn arm_app_update(&mut self) {
        if self.app_update_armed {
            return;
        }
        self.app_update_armed = true;
        if let Some((after, _)) = self.backend.app_update_after() {
            self.at(after.as_secs_f64(), Timer::AppUpdate);
        }
    }

    // ---------- the frame step (SPEC §5, §10) ----------

    /// The keys pointed at now: hover, else keyboard focus.
    pub(crate) fn hot(&self) -> Option<Key> {
        if self.panel.is_some() {
            return None;
        }
        self.hover.or(self.focus_key)
    }

    pub(crate) fn params(&self) -> LayoutParams {
        let n = self.m.n();
        LayoutParams {
            level: self.level,
            zoom: self.m.zoom,
            single: n == 1 && self.m.mode != Mode::Scanning,
            single_done: n == 1 && self.m.drivers[0].st == St::Done,
            seek: self.seek_v,
            seal: self.seal,
        }
    }

    pub(crate) fn ring_keys(&self) -> Vec<Key> {
        geom::ring_keys(&self.m.ring, self.level, self.m.zoom)
    }

    /// The animated midpoint of `k` (leader lines, marks, stand-ins).
    pub(crate) fn shown_mid(&self, k: Key) -> Option<f32> {
        match k {
            Key::Driver(i) => self.arcs.get(i).map(|a| (a.s + a.e) / 2.0),
            Key::Group(g) => {
                let ids = self.m.ring.groups.get(g)?;
                let s = self.arcs.get(*ids.first()?)?.s;
                let e = self.arcs.get(*ids.last()?)?.e;
                Some((s + e) / 2.0)
            }
            Key::Back => self.rest.mid(Key::Back),
            Key::More(side) => {
                let f = self.cols.more(side);
                Some((self.shown_mid(*f.first()?)? + self.shown_mid(*f.last()?)?) / 2.0)
            }
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "one pass over everything that moves, as in the spec"
    )]
    fn step(&mut self, dt: f32) -> bool {
        let snap = self.reduce || std::mem::take(&mut self.snap_next);
        let mut st = Settle::default();
        let now = self.now;
        let n = self.m.n();
        self.level = geom::level(n, &self.dims);
        if self
            .m
            .zoom
            .is_some_and(|z| self.level != Level::Groups || z >= self.m.ring.groups.len())
        {
            self.m.zoom = None;
        }
        self.m.tick_install(now);

        let seal_t = if self.m.mode == Mode::Done && self.m.sealable() && now >= self.seal_after {
            1.0
        } else {
            0.0
        };
        st.go(&mut self.seal, seal_t, dt, 6.0, snap);
        if !self.reduce && self.sw_flip.is_some_and(|(_, t0)| now - t0 < 0.16) {
            st.moving = true;
        }
        let seek_t = if self.m.mode == Mode::Scanning && self.seeker.is_some_and(|s| s.on) {
            #[allow(clippy::cast_precision_loss, reason = "small counts")]
            let v = (360.0 / (self.found as f32 + 1.0)).clamp(16.0, 360.0);
            v
        } else {
            0.0
        };
        st.go_eps(&mut self.seek_v, seek_t, dt, 9.0, snap, 0.05);

        // Layout at rest, and with the lens.
        if self.arcs.len() < self.m.drivers.len() {
            let a = self.seeker.map_or(-90.0, |s| s.a);
            self.arcs.resize(self.m.drivers.len(), ArcAnim::at(a));
        }
        self.arcs.truncate(self.m.drivers.len());
        let params = self.params();
        self.rest = geom::layout(&self.m.ring, &self.dims, &params, None);
        let keys = self.ring_keys();
        self.sync_keys(&keys);
        let hot = self.hot();
        let lens = hot.and_then(|h| {
            geom::lens_for(
                h,
                &self.rest,
                &self.m.ring,
                self.level,
                self.m.zoom,
                &self.dims,
            )
        });
        let tgt = match &lens {
            Some(l) => geom::layout(&self.m.ring, &self.dims, &params, Some(l)),
            None => self.rest.clone(),
        };
        let rate = if now < self.lens_until { 20.0 } else { 9.0 };
        for i in 0..self.arcs.len() {
            let Some((ts, te)) = tgt.slot.get(i).copied().flatten() else {
                continue;
            };
            let d = &mut self.m.drivers[i];
            if let Some(t) = d.pop_at
                && now >= t
            {
                d.pop_at = None;
                self.arcs[i].pop = 1.0;
            }
            let (dl, fill) = (d.dl, d.fill);
            let is_hot = hot == Some(Key::Driver(i)) && self.m.actionable(i);
            let active = self.m.active == Some(i);
            let a = &mut self.arcs[i];
            st.go_eps(&mut a.s, ts, dt, rate, snap, 0.01);
            st.go_eps(&mut a.e, te, dt, rate, snap, 0.01);
            st.go(&mut a.dlv, dl, dt, 7.0, snap);
            st.go(
                &mut a.fv,
                fill,
                dt,
                if fill >= 1.0 { 14.0 } else { 7.0 },
                snap,
            );
            st.go(&mut a.hv, if is_hot { 1.0 } else { 0.0 }, dt, 20.0, snap);
            st.go(&mut a.act, if active { 1.0 } else { 0.0 }, dt, rate, snap);
            st.go(&mut a.pop, 0.0, dt, 7.0, snap);
        }

        // Seeker, scan progress, rings.
        if let Some(mut s) = self.seeker {
            let last = self.m.ring.order().last();
            let end = last
                .and_then(|i| tgt.slot.get(i).copied().flatten())
                .map_or(-90.0, |x| x.1);
            let ta = end + (self.seek_v / 2.0).min(12.0 / self.dims.px_deg + 2.0);
            st.go_eps(&mut s.a, ta, dt, 8.0, snap, 0.02);
            let on = if s.on { 1.0 } else { 0.0 };
            st.go(&mut s.size, on, dt, if s.on { 5.0 } else { 9.0 }, snap);
            self.seeker = if !s.on && s.size < 0.01 {
                None
            } else {
                Some(s)
            };
            if self.seeker.is_some() && !self.reduce {
                st.moving = true; // it pulses
            }
        }
        // A driver being prepared has no progress to show: the knob's edge
        // spins as an indeterminate scan does, and stays indeterminate while
        // it fades (SPEC §8.4).
        let preparing = self.m.preparing();
        if self.m.mode == Mode::Scanning {
            self.scan_indet = now - self.scan_last > 10.0;
        } else if preparing {
            self.scan_indet = true;
        }
        if self.scan_indet && self.scan_a > 0.01 && !self.reduce {
            st.moving = true;
        }
        st.go(&mut self.scan_p, self.scan_t, dt, 5.0, snap);
        let sa = if self.m.mode == Mode::Scanning || preparing {
            1.0
        } else {
            0.0
        };
        st.go(&mut self.scan_a, sa, dt, 10.0, snap);
        st.go(&mut self.ring_full, self.ring_full_t, dt, 4.5, snap);
        let ra = if self.panel.is_some() { 0.0 } else { 1.0 };
        st.go(&mut self.ring_alpha, ra, dt, 14.0, snap);
        if let Some(e) = self.echo_at
            && now - e >= 0.9
        {
            self.echo_at = None;
        }
        if self.m.mode == Mode::Restart && now - self.restart_at < 2.1 && !self.reduce {
            st.moving = true;
        }

        // Knob.
        let knob = self.knob();
        if knob.key != self.knob_key {
            self.knob_key.clone_from(&knob.key);
            self.knob_swap_at = now;
            self.hold(0.22);
        }
        let engaged = self.knob_hot || self.knob_focus_visible;
        let fill = if knob.go || (knob.add && engaged) {
            1.0
        } else {
            0.0
        };
        // CSS: background .24s var(--ease).
        self.knob_fill = self.knob_fill_tw.go(fill, now, snap, &mut st);
        let alt = if knob.alt.is_some() && engaged {
            1.0
        } else {
            0.0
        };
        // CSS: opacity .14s (ease), transform .14s var(--ease).
        self.knob_alt = self.knob_alt_tw.go(alt, now, snap, &mut st);
        let scale = if self.knob_down && !knob.disabled {
            0.97
        } else if self.knob_hot && knob.go {
            1.035
        } else {
            1.0
        };
        // CSS: transform .14s var(--ease).
        self.knob_scale = self.knob_scale_tw.go(scale, now, snap, &mut st);

        // Slot and bead.
        self.scan_eta = self.scan_eta_words();
        let slot = self.slot_words();
        if slot != self.slot_text {
            self.slot_text = slot;
            self.slot_at = now;
            self.hold(0.12);
        }
        let bead = self.bead_on();
        match (bead, self.bead_since) {
            (true, None) => {
                self.bead_since = Some(now);
                self.hold(0.6);
            }
            (false, Some(_)) => {
                self.bead_since = None;
                self.bead_hot = false;
            }
            _ => {}
        }

        // ETA (SPEC §8.5).
        if self.m.mode == Mode::Working
            && now - self.work_t0 >= if self.reduce { 0.0 } else { 0.65 }
        {
            let s = self.m.eta.text().to_string();
            if s != self.eta_cand {
                self.eta_cand.clone_from(&s);
                self.eta_since = now;
            }
            if s != self.eta_shown {
                if now - self.eta_since > 0.35 || self.eta_shown.is_empty() {
                    self.eta_shown = s;
                } else {
                    self.at(0.36, Timer::Redraw);
                }
            }
        }

        self.step_labels(dt, &mut st, &keys);
        st.moving
    }

    /// Keeps hover, focus and roving keys valid when the keys change.
    fn sync_keys(&mut self, keys: &[Key]) {
        let valid = |k: Option<Key>| k.filter(|k| keys.contains(k));
        self.hover = valid(self.hover);
        self.focus_key = valid(self.focus_key);
        if self.rove.is_none_or(|r| !keys.contains(&r)) {
            self.rove = keys.first().copied();
        }
    }

    /// Label columns, placement and visibility (SPEC §5.4).
    fn step_labels(&mut self, dt: f32, st: &mut Settle, keys: &[Key]) {
        let now = self.now;
        self.cols = geom::columns(keys, &self.rest, self.dims.cap);
        let rest = &self.rest;
        let cols = &self.cols;
        let mid = |k: Key| match k {
            Key::More(_) => None,
            _ => rest.mid(k),
        };
        let (mut pos, band) = geom::place_labels(&self.dims, cols, mid);
        self.lab_band = band;
        let h = self.hot();
        if let Some(h) = h
            && self.cols.folded(h)
            && let Some(m) = self.rest.mid(h)
        {
            pos.push(geom::lone_label(&self.dims, h, m));
        }
        self.lab_pos = pos;
        let mode = self.m.mode;
        let quiet = self.panel.is_some() || matches!(mode, Mode::Scanning | Mode::Undoing);
        let single = self.m.n() == 1 && matches!(mode, Mode::Results | Mode::Working | Mode::Error);
        let show_all = !quiet && (self.reveal || single);
        let laid: Vec<Key> = self.cols.keys.clone();
        if show_all && !self.show_all_was {
            self.reveal_t0 = now;
            let n = laid.len();
            for (j, k) in laid.iter().enumerate() {
                let delay = if self.reduce {
                    0
                } else {
                    geom::reveal_delay_ms(j, n)
                };
                self.labels.entry(*k).or_default().delay_ms = delay;
            }
            self.hold(0.45);
        }
        self.show_all_was = show_all;
        let xk = if quiet {
            None
        } else if let Some(h) = h.filter(|h| matches!(h, Key::Driver(_) | Key::Group(_))) {
            Some(h)
        } else if single {
            laid.first().copied()
        } else {
            None
        };
        self.xk = xk;
        let xpos = xk.and_then(|x| self.lab_pos.iter().find(|p| p.key == x).copied());
        let xh = match xk {
            Some(Key::Driver(i)) => {
                let dr = &self.m.drivers[i];
                let extra_line = (dr.st == St::Failed
                    && dr.from.is_some()
                    && !self.m.fail_summary(i).starts_with("Windows kept "))
                    || (dr.st != St::Failed && self.m.is_skip(i) && dr.left_out.is_some());
                if extra_line { 64.0 } else { 46.0 }
            }
            _ => 46.0,
        };
        let mut want_keys: Vec<Key> = self.lab_pos.iter().map(|p| p.key).collect();
        want_keys.extend(h);
        self.labels
            .retain(|k, _| want_keys.contains(k) || laid.contains(k));
        for p in self.lab_pos.clone() {
            let k = p.key;
            let l = self.labels.entry(k).or_default();
            #[allow(clippy::cast_precision_loss, reason = "ms")]
            let after = (now - self.reveal_t0) * 1000.0 >= l.delay_ms as f64;
            let mut want = !quiet && ((laid.contains(&k) && show_all && after) || Some(k) == h);
            if want
                && let Some(x) = xpos
                && k != x.key
                && p.side == x.side
                && p.y > x.y - (geom::LABEL_PITCH - 3.0)
                && p.y < x.y + xh
            {
                want = false;
            }
            let target = if want { 1.0 } else { 0.0 };
            let rate = if want { 16.0 } else { 22.0 };
            let before = l.vis;
            geom::approach(&mut l.vis, target, dt, rate, self.reduce);
            if l.vis < 0.004 {
                l.vis = 0.0;
            } else if l.vis > 0.996 {
                l.vis = 1.0;
            }
            if (l.vis - before).abs() > 1e-4 || (l.vis - target).abs() > 1e-4 {
                st.moving = true;
            }
            if want && !after {
                st.moving = true;
            }
        }
    }

    // ---------- words ----------

    pub(crate) fn knob(&self) -> crate::model::Knob {
        self.m.knob(&self.eta_shown, self.found)
    }

    /// The slot under the dial (SPEC §5.6).
    pub(crate) fn slot_words(&self) -> String {
        if self.panel.is_some() {
            return String::new();
        }
        if self.bead_hot {
            return "Undo".into();
        }
        if self.knob_hot || self.knob_focus_visible {
            let c = self.m.caption();
            if !c.is_empty() {
                return c;
            }
        }
        let m = &self.m;
        let n = m.n();
        match m.mode {
            Mode::Idle => self.scan_error.clone().unwrap_or_default(),
            Mode::Scanning => m.scan_name.clone(),
            Mode::Working if m.asking() => "Waiting for your OK".into(),
            Mode::Working if n > 1 => m
                .active
                .map(|i| m.drivers[i].name.clone())
                .unwrap_or_default(),
            Mode::Error => {
                let f = m.failed();
                if m.error_needs_rescan() {
                    "Drivers changed since last scan\nScan again to refresh the list".into()
                } else if let Some(_sf) = m.shared_start_failure() {
                    f.first()
                        .map(|&i| format!("Nothing installed\n{}", m.fail_summary(i)))
                        .unwrap_or_default()
                } else if n > 1 {
                    f.first()
                        .map(|&i| {
                            let more = if f.len() > 1 {
                                format!("\u{1}+{}", f.len() - 1)
                            } else {
                                String::new()
                            };
                            format!("{}{more}\n{}", m.drivers[i].name, m.fail_line(i))
                        })
                        .unwrap_or_default()
                } else {
                    String::new()
                }
            }
            Mode::Restart => {
                let r: Vec<usize> = (0..n).filter(|&i| m.drivers[i].reboot_required).collect();
                if r.len() == 1 && !(n == 1 && self.hot().is_some()) {
                    m.drivers[r[0]].name.clone()
                } else if n == 0 {
                    // Opened in restart for an earlier session (§8.7).
                    "Restart to finish installing".into()
                } else {
                    String::new()
                }
            }
            Mode::Results if m.zoom.is_some() => m
                .zoom
                .map(|z| m.group_name(z).to_owned())
                .unwrap_or_default(),
            // Background driver-pack indexing or slow Update Catalog still
            // searching after the scan ended.
            Mode::Results | Mode::UpToDate | Mode::Done if self.scan_late => {
                if self.pack_indexing.is_some() {
                    "Indexing driver packs".into()
                } else {
                    self.scan_pending
                        .first()
                        .map(|&k| detent_sources::source_name(k).to_owned())
                        .unwrap_or_default()
                }
            }
            Mode::Results if m.pend_in(&m.scope()) == 0 && m.only_left_out(&m.scope()) => {
                let sk = m.skip_in(&m.scope());
                format!("Up to date, {sk} left out")
            }
            Mode::Results | Mode::UpToDate | Mode::Done if self.pack_index_partial_err => {
                "Couldn\u{2019}t read some driver packs".into()
            }
            _ => String::new(),
        }
    }

    pub(crate) fn bead_on(&self) -> bool {
        matches!(
            self.m.mode,
            Mode::Results | Mode::Done | Mode::Restart | Mode::Error
        ) && !self.m.session.is_empty()
            && self.panel.is_none()
            && !self.m.undo_restart
    }

    fn say(&mut self, text: String) {
        self.announce_n += 1;
        self.announce = text;
    }

    /// The live-region id changes with every announcement so repeats are read.
    pub(crate) fn announce_id(&self) -> u64 {
        self.announce_n
    }

    // ---------- effects ----------

    pub(crate) fn run(&mut self, fx: Vec<Effect>, cx: &mut Context<'_, Self>) {
        for f in fx {
            match f {
                Effect::Announce(s) => self.say(s),
                Effect::Start(plan) => self.start_batch(plan, cx),
                Effect::Control(c) => {
                    if let Control::Enqueue(o) = &c {
                        self.note_before(&o.candidate.id, &o.candidate.device);
                    }
                    if let Some(tx) = &self.control {
                        let _ = tx.unbounded_send(c);
                    }
                }
            }
        }
        cx.notify();
    }

    fn note_before(&mut self, id: &CandidateId, device: &detent_core::ids::DeviceInstanceId) {
        if !self.before.contains_key(id) {
            self.before.insert(id.clone(), self.backend.bound(device));
        }
    }

    fn start_batch(&mut self, plan: BatchPlan, cx: &mut Context<'_, Self>) {
        for o in &plan.items {
            self.note_before(&o.candidate.id, &o.candidate.device);
        }
        let (fut, handle) = self.backend.run(plan, &self.settings);
        cx.background_executor().spawn(fut).detach();
        self.batch_entry = self.backend.begin_batch();
        if let Some(e) = self.batch_entry {
            self.session_entries.push(e);
        }
        self.adopting = false;
        self.follow(handle, cx);
    }

    /// Follows a batch's events (replacing any batch followed before).
    fn follow(&mut self, handle: detent_core::source::BatchHandle, cx: &mut Context<'_, Self>) {
        self.control = Some(handle.control);
        let mut events = handle.events;
        self.batch_task = Some(cx.spawn(async move |this, cx| {
            while let Some(ev) = events.next().await {
                if !matches!(this.update(cx, |app, cx| app.on_batch(&ev, cx)), Ok(true)) {
                    break;
                }
            }
        }));
    }

    /// Follows the batch the helper was running at launch once a scan has
    /// put drivers on the ring and nothing else is running.
    fn try_adopt(&mut self, cx: &mut Context<'_, Self>) {
        if self.attach.is_none()
            || self.control.is_some()
            || self.m.batch_open
            || !matches!(self.m.mode, Mode::Results | Mode::Done | Mode::UpToDate)
        {
            return;
        }
        if let Some(handle) = self.attach.take() {
            self.batch_entry = None;
            self.adopting = true;
            self.follow(handle, cx);
        }
    }

    /// One batch event; `false` stops following the batch.
    fn on_batch(&mut self, ev: &BatchEvent, cx: &mut Context<'_, Self>) -> bool {
        self.sync();
        if std::mem::take(&mut self.adopting)
            && let BatchEvent::Started { items } = ev
        {
            let Some(fx) = self.m.adopt(items, self.now) else {
                // None of its drivers is on the ring: let it finish alone.
                if let Some(tx) = self.control.take() {
                    let _ = tx.unbounded_send(Control::Close);
                }
                return false;
            };
            self.run(fx, cx);
            return true;
        }
        self.journal_event(ev);
        if matches!(ev, BatchEvent::Finished(_)) {
            self.control = None;
            self.batch_entry = None;
            self.refresh_history();
        }
        let fx = self.m.on_batch(ev, self.now);
        self.run(fx, cx);
        true
    }

    /// Writes the journal as the batch runs (the helper does this in the
    /// real app).
    fn journal_event(&mut self, ev: &BatchEvent) {
        let Some(entry) = self.batch_entry else {
            return;
        };
        let items: Vec<&detent_core::pipeline::ItemView> = match ev {
            BatchEvent::Item(it) => vec![it],
            BatchEvent::Idle(r) | BatchEvent::Finished(r) => r.items.iter().collect(),
            _ => Vec::new(),
        };
        for it in items {
            let ItemState::Done { reboot_required } = it.state else {
                continue;
            };
            let Some((i, mi)) = self.m.find_member(&it.id) else {
                continue;
            };
            if self.entry_of.get(&it.id) == Some(&entry) {
                continue;
            }
            self.entry_of.insert(it.id.clone(), entry);
            let offer = &self.m.drivers[i].members[mi].offer;
            let item = BatchItem {
                device: offer.candidate.device.clone(),
                device_name: offer.device_name.clone(),
                candidate: it.id.clone(),
                before: self.before.get(&it.id).cloned().flatten(),
                after: self.backend.bound(&offer.candidate.device),
                outcome: ItemOutcome::Installed { reboot_required },
                extension: Some(offer.candidate.is_extension()),
            };
            self.backend.update_batch(entry, |b| {
                b.items.push(item);
                b.reboot_pending |= reboot_required;
            });
        }
        if let BatchEvent::RestorePoint(s) = ev {
            let s = s.clone();
            self.backend.update_batch(entry, |b| b.restore_point = s);
        }
        if matches!(ev, BatchEvent::Finished(_)) {
            self.backend
                .update_batch(entry, |b| b.finished_at = Some(Timestamp::now()));
        }
    }

    // ---------- scan (SPEC §8.2) ----------

    pub(crate) fn start_scan(&mut self, cx: &mut Context<'_, Self>) {
        self.sync();
        if let Some(tx) = self.control.take() {
            let _ = tx.unbounded_send(Control::Close);
        }
        self.batch_task = None;
        self.batch_entry = None;
        self.entry_of.clear();
        self.before.clear();
        self.m.scan_start();
        self.arcs.clear();
        self.labels.clear();
        self.hover = None;
        self.focus_key = None;
        self.grace = None;
        self.set_reveal(false);
        self.seal = 0.0;
        self.ring_full = 0.0;
        self.ring_full_t = 0.0;
        self.seek_v = 360.0;
        // The prototype rebuilds the ring here and snaps that frame: the
        // seeker appears at full size (then pulses) and the knob's scan
        // track is there at once.
        self.seeker = Some(Seeker {
            a: -86.0,
            size: 1.0,
            on: true,
        });
        self.scan_a = 1.0;
        self.found = 0;
        self.scan_p = 0.0;
        self.scan_t = 0.0;
        self.scan_indet = false;
        self.scan_last = self.now;
        self.scan_error = None;
        self.scan_found.clear();
        self.scan_failures.clear();
        self.scan_failed_src.clear();
        self.scan_inventory_failed = false;
        self.scan_late = false;
        self.scan_late_dirty = false;
        self.scan_eval_dirty = false;
        self.scan_devices.clear();
        self.scan_names.clear();
        self.scan_done = false;
        self.pack_indexing = None;
        self.scan_did_pack_index = false;
        self.pack_index_partial_err = false;
        self.scan_asked = None;
        self.scan_eta.clear();
        self.scan_eta_low = f64::INFINITY;
        self.scan_times = self.backend.scan_times();
        self.list_cats_was = None;
        self.list_focus = None;
        self.list_open.clear();
        self.say("Scanning".into());

        let devices = self.backend.devices();
        let sources = self.backend.sources(&self.settings);
        self.scan_pending = sources.iter().map(|s| s.kind()).collect();
        self.scan_total = sources.len();
        let (tx, mut rx) = mpsc::unbounded::<ScanMsg>();
        cx.background_executor()
            .spawn(async move {
                let devs = match devices.await {
                    Ok(d) => d,
                    Err(e) => {
                        let _ = tx.unbounded_send(ScanMsg::InventoryFailed(e.message.clone()));
                        let _ = tx.unbounded_send(ScanMsg::Done);
                        return;
                    }
                };
                let _ = tx.unbounded_send(ScanMsg::Devices(devs.clone()));
                // Every source on its own thread; dropping `all` (the
                // receiver went away: a new scan) stops them.
                let mut all = detent_sources::scan_all(sources, devs);
                while let Some(ev) = all.next().await {
                    if tx.unbounded_send(ScanMsg::Source(ev)).is_err() {
                        return;
                    }
                }
                let _ = tx.unbounded_send(ScanMsg::Done);
            })
            .detach();
        self.scan_task = Some(cx.spawn(async move |this, cx| {
            while let Some(first) = rx.next().await {
                // Everything already waiting is handled in one go, so a
                // burst of offers (a driver pack) is evaluated once, not
                // once per candidate.
                let mut msgs = vec![first];
                while let Ok(m) = rx.try_recv() {
                    msgs.push(m);
                }
                if this.update(cx, |app, cx| app.on_scan(msgs, cx)).is_err() {
                    break;
                }
            }
        }));
        cx.notify();
    }

    fn on_scan(&mut self, msgs: Vec<ScanMsg>, cx: &mut Context<'_, Self>) {
        self.sync();
        for msg in msgs {
            self.on_scan_msg(msg, cx);
        }
        if self.scan_eval_dirty {
            if self.m.mode == Mode::Scanning {
                self.evaluate();
            } else {
                self.evaluate_late();
            }
        }
        cx.notify();
    }

    fn on_scan_msg(&mut self, msg: ScanMsg, cx: &mut Context<'_, Self>) {
        if self.m.mode != Mode::Scanning {
            if self.scan_late {
                self.on_late_scan(msg);
            }
            return;
        }
        self.scan_last = self.now;
        match msg {
            ScanMsg::Devices(devs) => {
                self.scan_names = devs
                    .iter()
                    .map(|d| crate::model::plain_text(d.name.as_str()))
                    .collect();
                // Stage 1: every device is named while it is checked
                // against the offers (0 → 0.7).
                #[allow(clippy::cast_precision_loss, reason = "small counts")]
                let stage = (devs.len() as f64 * 0.06).clamp(0.6, 1.5);
                self.scan_wu_at = self.now + self.ms(stage);
                self.scan_asked = Some(self.now);
                self.at(1.0, Timer::ScanEta);
                self.scan_devices = devs;
                self.next_scan_name();
            }
            ScanMsg::Source(ScanEvent::Found(c)) => {
                self.scan_found.push(*c);
                self.scan_eval_dirty = true;
                if self.now >= self.scan_wu_at {
                    self.scan_t += (self.scan_ceiling() - self.scan_t) * 0.12;
                }
                if self.now >= self.scan_wu_at && self.pack_indexing.is_some_and(|p| p.background) {
                    self.evaluate();
                    if self.scan_can_end() {
                        self.finish_scan(cx);
                    }
                }
            }
            ScanMsg::Source(ScanEvent::Progress {
                source: SourceKind::Upstream,
                step:
                    ScanStep::IndexingPacks {
                        done,
                        total,
                        bytes_done,
                        bytes_total,
                    },
                background,
            }) => {
                self.update_pack_indexing(done, total, bytes_done, bytes_total, background);
                self.scan_slot_name();
                if self.now >= self.scan_wu_at && bytes_total > 0 {
                    #[allow(
                        clippy::cast_precision_loss,
                        clippy::cast_possible_truncation,
                        reason = "a 0..=1 fraction"
                    )]
                    let frac = (bytes_done as f64 / bytes_total as f64) as f32;
                    self.scan_t = self.scan_t.max((0.7 + 0.27 * frac).min(0.97));
                }
                if self.scan_can_end() && self.now >= self.scan_wu_at {
                    self.evaluate();
                    self.finish_scan(cx);
                }
            }
            ScanMsg::Source(ScanEvent::Progress { .. }) => {}
            ScanMsg::Source(ScanEvent::Failed { source, failure }) => {
                eprintln!(
                    "detent-app: {}: {}",
                    detent_sources::source_name(source),
                    failure.message
                );
                if source == SourceKind::Upstream && failure.message.starts_with("SDIO packs:") {
                    self.pack_index_partial_err = true;
                }
                self.scan_failed_src.push(source);
                self.scan_failures.push((source, failure.message));
            }
            ScanMsg::Source(ScanEvent::SourceDone(k)) => {
                self.scan_pending.retain(|&p| p != k);
                if k == SourceKind::Upstream {
                    self.pack_indexing = None;
                }
                if let Some(t0) = self.scan_asked
                    && !self.scan_failed_src.contains(&k)
                    && !(k == SourceKind::Upstream && self.scan_did_pack_index)
                {
                    self.scan_times.record(k, self.now - t0);
                }
                // Stage 2 moves on as each source answers (0.7 → 1).
                self.scan_t = self.scan_t.max(self.scan_ceiling() - 0.03);
                self.scan_slot_name();
                if self.scan_can_end() && self.now >= self.scan_wu_at {
                    self.evaluate();
                    self.finish_scan(cx);
                }
            }
            ScanMsg::InventoryFailed(e) => {
                eprintln!("detent-app: devices: {e}");
                self.scan_inventory_failed = true;
                self.scan_failures.push((SourceKind::WindowsUpdate, e));
            }
            ScanMsg::Done => {
                self.scan_done = true;
                self.scan_pending.clear();
                self.pack_indexing = None;
                if self.now >= self.scan_wu_at {
                    self.evaluate();
                    self.finish_scan(cx);
                }
            }
        }
    }

    fn update_pack_indexing(
        &mut self,
        done: usize,
        total: usize,
        bytes_done: u64,
        bytes_total: u64,
        background: bool,
    ) {
        self.scan_did_pack_index = true;
        let started_at = self.pack_indexing.map_or(self.now, |p| p.started_at);
        let mut eta_low = self.pack_indexing.map_or(f64::INFINITY, |p| p.eta_low);
        let elapsed = (self.now - started_at).max(0.0);
        if elapsed >= 2.0 && bytes_done > 0 && bytes_total > bytes_done {
            #[allow(clippy::cast_precision_loss, reason = "byte progress estimate")]
            let rate = bytes_done as f64 / elapsed;
            if rate > 1.0 {
                #[allow(clippy::cast_precision_loss, reason = "byte progress estimate")]
                let rem = (bytes_total - bytes_done) as f64 / rate;
                eta_low = eta_low.min(rem);
            }
        }
        self.pack_indexing = Some(PackIndexProgress {
            done,
            total,
            bytes_done,
            bytes_total,
            background,
            started_at,
            eta_low,
        });
    }

    /// Where stage 2's progress may rise to now: 0.7 plus a share of 0.3 for
    /// every source that has answered.
    fn scan_ceiling(&self) -> f32 {
        let total = self.scan_total.max(1);
        let done = total.saturating_sub(self.scan_pending.len());
        #[allow(clippy::cast_precision_loss, reason = "a handful of sources")]
        let share = (done + 1) as f32 / (total + 1) as f32;
        0.7 + 0.27 * share
    }

    /// The scan may end once every fast source has answered: Update Catalog
    /// always continues in the background, and SDIO pack indexing continues
    /// in the background once it is the only remaining upstream AND at least
    /// one installable driver has already been found (so a PC with 0 other
    /// updates stays in Scanning rather than flashing "Up to date").
    fn scan_can_end(&self) -> bool {
        let sdio_bg = self.pack_indexing.is_some_and(|p| p.background);
        let only_slow = self.scan_pending.iter().all(|&k| {
            k == SourceKind::Catalog || (k == SourceKind::Upstream && sdio_bg)
        });
        if !only_slow {
            return false;
        }
        if self.scan_pending.contains(&SourceKind::Upstream) {
            self.m.has_installable()
        } else {
            true
        }
    }

    /// Stage 2's slot: the source still searching (Windows Update first, or
    /// `"Indexing driver packs"` when SDIO pack indexing is the work left).
    fn scan_slot_name(&mut self) {
        if self.m.mode != Mode::Scanning || self.now < self.scan_wu_at {
            return;
        }
        let sdio_only = self.pack_indexing.is_some()
            && self
                .scan_pending
                .iter()
                .all(|&k| matches!(k, SourceKind::Upstream | SourceKind::Catalog));
        if sdio_only {
            "Indexing driver packs".clone_into(&mut self.m.scan_name);
        } else if let Some(&k) = self.scan_pending.first() {
            detent_sources::source_name(k).clone_into(&mut self.m.scan_name);
        }
    }

    /// How long the scan (or background pack indexing) still needs, for the
    /// line under the slot. Never rises, and stays empty when the slot shows
    /// a hover caption or two-line error.
    fn scan_eta_words(&mut self) -> String {
        if self.panel.is_some()
            || self.bead_hot
            || self.knob_hot
            || self.knob_focus_visible
            || matches!(self.m.mode, Mode::Working | Mode::Error | Mode::Restart)
        {
            return String::new();
        }
        let show_pack_eta = self.pack_indexing.is_some()
            && ((self.m.mode == Mode::Scanning
                && self.now >= self.scan_wu_at
                && self
                    .scan_pending
                    .iter()
                    .all(|&k| matches!(k, SourceKind::Upstream | SourceKind::Catalog)))
                || (self.scan_late
                    && matches!(self.m.mode, Mode::Results | Mode::UpToDate | Mode::Done)));
        if show_pack_eta
            && let Some(p) = self.pack_indexing
        {
            if p.eta_low.is_finite() {
                return scan_times::left_text(p.eta_low);
            }
            if p.total > 0 {
                return format!("{} of {} packs", p.done, p.total);
            }
            return String::new();
        }
        if self.m.mode != Mode::Scanning {
            return String::new();
        }
        let Some(secs) = self
            .scan_asked
            .and_then(|t0| self.scan_times.remaining(&self.scan_pending, self.now - t0))
        else {
            return String::new();
        };
        self.scan_eta_low = self.scan_eta_low.min(secs);
        scan_times::left_text(self.scan_eta_low)
    }

    fn evaluate(&mut self) {
        if !std::mem::take(&mut self.scan_eval_dirty) {
            return;
        }
        let offers = self
            .backend
            .evaluate(&self.scan_devices, &self.scan_found, &self.settings);
        self.m.scan_offers(&offers);
        self.found = self.m.n();
    }

    /// A message after the scan ended (the Update Catalog or background
    /// driver-pack indexing still running).
    fn on_late_scan(&mut self, msg: ScanMsg) {
        match msg {
            ScanMsg::Source(ScanEvent::Found(c)) => {
                self.scan_found.push(*c);
                self.scan_eval_dirty = true;
            }
            ScanMsg::Source(ScanEvent::Progress {
                source: SourceKind::Upstream,
                step:
                    ScanStep::IndexingPacks {
                        done,
                        total,
                        bytes_done,
                        bytes_total,
                    },
                background,
            }) => {
                self.update_pack_indexing(done, total, bytes_done, bytes_total, background);
            }
            ScanMsg::Source(ScanEvent::Progress { .. }) => {}
            ScanMsg::Source(ScanEvent::Failed { source, failure }) => {
                eprintln!(
                    "detent-app: {}: {}",
                    detent_sources::source_name(source),
                    failure.message
                );
                if source == SourceKind::Upstream && failure.message.starts_with("SDIO packs:") {
                    self.pack_index_partial_err = true;
                }
            }
            ScanMsg::Source(ScanEvent::SourceDone(k)) => {
                self.scan_pending.retain(|&p| p != k);
                if k == SourceKind::Upstream {
                    self.pack_indexing = None;
                }
                if self.scan_pending.is_empty() {
                    self.scan_late = false;
                }
            }
            ScanMsg::Done => {
                self.scan_pending.clear();
                self.pack_indexing = None;
                self.scan_late = false;
            }
            ScanMsg::Devices(_) | ScanMsg::InventoryFailed(_) => {}
        }
    }

    /// Late offers join the ring when the app is calm; otherwise they wait
    /// for the next calm mode.
    fn evaluate_late(&mut self) {
        self.scan_eval_dirty = false;
        let offers = self
            .backend
            .evaluate(&self.scan_devices, &self.scan_found, &self.settings);
        let was = self.m.mode;
        if !matches!(
            was,
            Mode::Results | Mode::Done | Mode::UpToDate | Mode::Idle
        ) {
            self.scan_late_dirty = true;
            return;
        }
        if self.m.late_offers(&offers) {
            self.found = self.m.n();
            if was != self.m.mode {
                self.scan_error = None;
                self.ring_full = 0.0;
                self.ring_full_t = 0.0;
                self.seal = 0.0;
            }
            let n = self.m.n();
            self.say(format!("{n} update{}", if n == 1 { "" } else { "s" }));
        }
    }

    fn next_scan_name(&mut self) {
        if self.m.mode != Mode::Scanning {
            return;
        }
        if self.now < self.scan_wu_at && !self.scan_names.is_empty() {
            let k = self.scan_name_k % self.scan_names.len();
            self.m.scan_name.clone_from(&self.scan_names[k]);
            self.scan_name_k += 1;
            let left = (self.scan_wu_at - self.now).max(0.0);
            #[allow(clippy::cast_possible_truncation, reason = "progress")]
            let p = (1.0 - left / (self.scan_wu_at - self.scan_last + 1e-6).max(1e-3))
                .clamp(0.0, 1.0) as f32;
            // Steps of eighths, as in the prototype.
            self.scan_t = self.scan_t.max((p * 8.0).floor() / 8.0 * 0.7);
            let step = if self.reduce { 0.4 } else { 0.105 };
            self.at(step, Timer::ScanName);
        } else {
            // Stage 2: the sources answer in their own time (0.7 → 1); the
            // slot names the one still searching (Windows Update first).
            self.m.scan_name = "Windows Update".into();
            self.scan_slot_name();
            self.scan_t = self.scan_t.max(0.7);
            if self.scan_done || self.scan_can_end() {
                self.evaluate();
                self.finish_scan_now();
            }
        }
    }

    fn finish_scan(&mut self, cx: &mut Context<'_, Self>) {
        self.finish_scan_now();
        cx.notify();
    }

    fn finish_scan_now(&mut self) {
        if self.m.mode != Mode::Scanning {
            return;
        }
        self.cancel(Timer::ScanName);
        self.cancel(Timer::ScanEta);
        self.scan_t = 1.0;
        self.backend.save_scan_times(&self.scan_times);
        if let Some(s) = &mut self.seeker {
            s.on = false;
        }
        // Whatever is still searching (the Update Catalog or background pack
        // indexing) goes on.
        self.scan_late = !self.scan_done && !self.scan_pending.is_empty();
        if self.scan_late && self.pack_indexing.is_some() {
            self.at(1.0, Timer::ScanEta);
        }
        if self.m.n() == 0 && (self.scan_failed_entirely() || self.pack_index_partial_err) {
            // Nothing found and the scan couldn't really check: not "up to
            // date". One short line, Retry on the knob (SPEC Decisions).
            self.m.mode = Mode::Idle;
            self.m.scan_failed = true;
            self.m.scan_name.clear();
            let why = self
                .scan_failures
                .first()
                .map(|(_, m)| m.clone())
                .unwrap_or_default();
            let short = if self.pack_index_partial_err && !self.scan_failed_entirely() {
                "Couldn\u{2019}t read driver packs"
            } else {
                "Couldn\u{2019}t check for updates"
            };
            self.say(format!("{short}. {why}"));
            self.scan_error = Some(short.into());
            return;
        }
        let fx = self.m.scan_end();
        for f in fx {
            if let Effect::Announce(s) = f {
                self.say(s);
            }
        }
    }

    /// The scan could not check for updates: the device list failed,
    /// Windows Update failed, or every source failed.
    fn scan_failed_entirely(&self) -> bool {
        let wu = self.scan_failed_src.contains(&SourceKind::WindowsUpdate);
        let total = self.scan_total;
        let mut failed: Vec<SourceKind> = Vec::new();
        for k in &self.scan_failed_src {
            if !failed.contains(k) {
                failed.push(*k);
            }
        }
        self.scan_inventory_failed || wu || (total > 0 && failed.len() >= total)
    }

    // ---------- reveal and hover (SPEC §5.4) ----------

    pub(crate) fn set_reveal(&mut self, on: bool) {
        self.cancel(Timer::RevealOn);
        self.cancel(Timer::RevealOff);
        self.reveal = on;
    }

    pub(crate) fn knob_hover(&mut self, on: bool) {
        self.sync();
        self.knob_hot = on;
        if on {
            self.hover = None;
            if !self.reveal && !self.reveal_dismissed {
                self.at(0.3, Timer::RevealOn);
            }
        } else {
            self.reveal_dismissed = false;
            self.knob_down = false;
            self.cancel(Timer::RevealOn);
        }
    }

    pub(crate) fn knob_focus(&mut self, visible: bool) {
        self.knob_focus_visible = visible;
        if visible {
            self.set_reveal(true);
        } else if !self.knob_hot {
            self.set_reveal(false);
        }
    }

    /// Pointer moved over the stage (stage coordinates).
    pub(crate) fn stage_move(&mut self, x: f32, y: f32) {
        self.sync();
        if self.panel.is_some() {
            return;
        }
        let d = self.dims;
        if self.reveal && !self.knob_hot {
            let inside = y >= self.lab_band.0 - 12.0 && y <= self.lab_band.1 + 12.0;
            if inside {
                self.cancel(Timer::RevealOff);
            } else if !self.timers.iter().any(|(_, t)| *t == Timer::RevealOff) {
                self.at(0.3, Timer::RevealOff);
            }
        }
        let rk = (x - d.cx).hypot(y - d.cy);
        if rk < d.d / 4.0 || self.over_bead(x, y) {
            if self.hover.is_some() {
                self.hover = None;
            }
            return;
        }
        if let Some(k) = self.label_at(x, y) {
            if matches!(k, Key::More(_)) {
                return;
            }
            self.end_grace();
            if self.hover != Some(k) {
                self.hover = Some(k);
                self.lens_until = self.now + 0.26;
            }
            return;
        }
        let k = if matches!(self.m.mode, Mode::Scanning | Mode::Undoing) {
            None
        } else {
            self.hit(x, y)
        };
        if k.is_none()
            && let Some(h) = self.hover
            && h != Key::Back
            && self.labels.get(&h).is_some_and(|l| l.vis > 0.5)
        {
            self.start_grace(h);
            return;
        }
        if k != self.hover {
            self.end_grace();
            self.hover = k;
            self.lens_until = self.now + 0.26;
        } else if k.is_some() {
            self.end_grace();
        }
    }

    pub(crate) fn stage_leave(&mut self) {
        self.sync();
        self.end_grace();
        self.hover = None;
        if self.reveal && !self.knob_focus_visible {
            self.at(0.3, Timer::RevealOff);
        }
    }

    fn start_grace(&mut self, k: Key) {
        if self.grace.is_some() {
            return;
        }
        self.grace = Some(k);
        self.at(0.45, Timer::HoverGrace(k));
    }

    fn end_grace(&mut self) {
        self.grace = None;
        self.cancel_where(|t| matches!(t, Timer::HoverGrace(_)));
    }

    /// Whether the pointer is lingering on a label after leaving its arc.
    pub(crate) fn in_grace(&self) -> bool {
        self.grace.is_some()
    }

    pub(crate) fn hit(&self, x: f32, y: f32) -> Option<Key> {
        if self.panel.is_some() || self.m.n() == 0 {
            return None;
        }
        geom::hit(&self.dims, x, y, &self.ring_keys(), &self.rest, self.hover)
    }

    pub(crate) fn label_at(&self, x: f32, y: f32) -> Option<Key> {
        self.lab_rects
            .iter()
            .find(|(_, (lx, ly, w, h))| x >= *lx && x <= lx + w && y >= *ly && y <= ly + h)
            .map(|(k, _)| *k)
    }

    pub(crate) fn bead_center(&self) -> (f32, f32) {
        let d = &self.dims;
        // Below-left, as the prototype's CSS places it (SPEC §2 says
        // below-right; the prototype wins).
        let r = (d.d / 2.0 + 18.0) * std::f32::consts::FRAC_1_SQRT_2;
        (d.cx - r, d.cy + r)
    }

    fn over_bead(&self, x: f32, y: f32) -> bool {
        let (bx, by) = self.bead_center();
        self.bead_since.is_some() && (x - bx).hypot(y - by) < 23.0
    }

    // ---------- actions ----------

    /// A click on the stage (not on a control).
    pub(crate) fn stage_click(&mut self, x: f32, y: f32, cx: &mut Context<'_, Self>) {
        self.sync();
        if self.panel.is_some() {
            return;
        }
        let d = self.dims;
        if (x - d.cx).hypot(y - d.cy) < d.d / 4.0 || self.label_at(x, y).is_some() {
            return;
        }
        if let Some(k) = self.hit(x, y) {
            self.activate(k, false, cx);
        } else if self.m.zoom.is_some() && (x - d.cx).hypot(y - d.cy) > d.d / 2.0 + 6.0 {
            self.set_zoom(None, false);
        }
        cx.notify();
    }

    /// Right-click on the stage: skip or include what is under the pointer.
    pub(crate) fn stage_context(&mut self, x: f32, y: f32, cx: &mut Context<'_, Self>) {
        self.sync();
        if self.panel.is_some() || matches!(self.m.mode, Mode::Scanning | Mode::Undoing) {
            return;
        }
        let k = self.label_at(x, y).or_else(|| self.hit(x, y));
        if let Some(k) = k {
            self.toggle_skip(k, cx);
        }
    }

    pub(crate) fn toggle_skip(&mut self, k: Key, cx: &mut Context<'_, Self>) {
        if matches!(k, Key::Back | Key::More(_)) {
            return;
        }
        let ids = self.m.ids_of(k);
        let fx = self.m.toggle_skip(&ids);
        self.run(fx, cx);
    }

    /// Click or Enter on a ring key.
    pub(crate) fn activate(&mut self, k: Key, via_key: bool, cx: &mut Context<'_, Self>) {
        if self.panel.is_some() {
            return;
        }
        let (a, fx) = self.m.activate(k, self.dims.max_zoom, self.now);
        match a {
            Activate::Nothing => {}
            Activate::Zoom(g) => self.set_zoom(Some(g), via_key),
            Activate::Unzoom => self.set_zoom(None, via_key),
            Activate::OpenList(cat) => self.open_panel(Some(Panel::List), Some(cat)),
        }
        self.run(fx, cx);
    }

    pub(crate) fn set_zoom(&mut self, z: Option<usize>, refocus: bool) {
        self.m.zoom = z;
        self.hover = None;
        self.set_reveal(false);
        self.lens_until = 0.0;
        if refocus {
            let keys = geom::ring_keys(&self.m.ring, self.level, z);
            self.rove = keys.first().copied();
            self.focus_key = self.rove;
        }
    }

    pub(crate) fn knob_click(&mut self, cx: &mut Context<'_, Self>) {
        self.sync();
        let (a, fx) = self.m.knob_click(self.now);
        match a {
            KnobAction::None => {}
            KnobAction::Scan => self.start_scan(cx),
            KnobAction::Restart => self.restart(cx),
        }
        self.run(fx, cx);
    }

    fn restart(&mut self, cx: &mut Context<'_, Self>) {
        self.veil = Some((self.now, true));
        self.hold(0.4);
        self.say("Restarting".into());
        let f = self.backend.restart();
        cx.spawn(async move |this, cx| {
            let ok = f.await.is_ok();
            let _ = this.update(cx, |app, cx| {
                app.sync();
                app.veil = Some((app.now, false));
                app.hold(0.4);
                if ok {
                    app.seal_after = app.now + app.ms(0.42);
                    app.m.restarted();
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Undo the session's installs (the bead, or Today in History).
    pub(crate) fn undo(&mut self, cx: &mut Context<'_, Self>) {
        self.sync();
        if self.m.session.is_empty() || self.m.mode == Mode::Undoing {
            return;
        }
        if let Some(tx) = self.control.take() {
            let _ = tx.unbounded_send(Control::Close);
        }
        let items = self.m.undo_start();
        self.bead_hot = false;
        self.hover = None;
        self.say("Undoing".into());
        // The real helper journals installs itself: find each driver's entry
        // (the newest batch that installed it) there.
        let journal = (!self.backend.begin_batch_is_local()).then(|| self.backend.journal());
        let targets: Vec<((usize, usize), Option<UndoTarget>)> = items
            .iter()
            .flat_map(|&i| {
                let d = &self.m.drivers[i];
                let journal_ref = &journal;
                let entry_of = &self.entry_of;
                let before = &self.before;
                d.members
                    .iter()
                    .enumerate()
                    .filter(|(_, m)| m.st == St::Done)
                    .map(move |(mi, m)| {
                        let id = &m.offer.candidate.id;
                        let t = match journal_ref {
                            Some(j) => journal_target(j, id),
                            None => entry_of.get(id).map(|&entry| UndoTarget {
                                entry,
                                device: m.offer.candidate.device.clone(),
                                device_name: m.offer.device_name.clone(),
                                restores: before.get(id).cloned().flatten(),
                            }),
                        };
                        ((i, mi), t)
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        let backend = self.backend.clone();
        #[allow(clippy::cast_precision_loss, reason = "small counts")]
        let step = (0.16_f64).min(0.7 / targets.len().max(1) as f64);
        let step = self.ms(step);
        let lead = self.ms(0.3);
        let tail = self.ms(0.42);
        let groups = undo_groups(targets);
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_secs_f64(lead))
                .await;
            let mut restart = false;
            let mut why: Option<String> = None;
            for (entry, drivers) in groups {
                // One request per journal entry: the real helper asks once
                // for all of its devices, not once per device.
                let results = match entry {
                    Some(entry) => {
                        let targets = drivers.iter().filter_map(|(_, t)| t.clone()).collect();
                        backend.roll_back_entry(entry, targets).await
                    }
                    None => Vec::new(),
                };
                // Then the arcs empty one by one.
                for ((i, mi), t) in drivers {
                    let r = t.and_then(|t| results.iter().find(|(d, _)| *d == t.device));
                    let ok = match r {
                        Some((_, Ok(o))) => {
                            restart |= o.reboot_required;
                            true
                        }
                        Some((_, Err(f))) => {
                            why.get_or_insert_with(|| f.message.clone());
                            false
                        }
                        None => false,
                    };
                    cx.background_executor()
                        .timer(Duration::from_secs_f64(step))
                        .await;
                    if this
                        .update(cx, |app, cx| {
                            app.m.undo_member(i, mi, ok);
                            cx.notify();
                        })
                        .is_err()
                    {
                        return;
                    }
                }
            }
            cx.background_executor()
                .timer(Duration::from_secs_f64(tail))
                .await;
            let _ = this.update(cx, |app, cx| {
                app.sync();
                let fx = app.m.undo_end(restart);
                app.refresh_history();
                app.run(fx, cx);
                // A refusal (what Windows has now) is said, not "Undone" alone.
                if let Some(n) = why
                    .map(|w| crate::model::short_note(&w))
                    .filter(|n| !n.is_empty())
                {
                    app.say(n);
                }
            });
        })
        .detach();
        cx.notify();
    }

    // ---------- panels ----------

    /// Re-reads History's journal and backups (once, not per frame).
    pub(crate) fn refresh_history(&mut self) {
        self.hist_cache = Some(Rc::new((self.backend.journal(), self.backend.backups())));
    }

    pub(crate) fn open_panel(&mut self, p: Option<Panel>, at: Option<Category>) {
        self.sync();
        if self.panel == p {
            return;
        }
        self.panel_was = self.panel.or(p);
        self.panel = p;
        self.morph_at = self.now;
        self.hold(if self.reduce { 0.05 } else { 0.5 });
        self.hover = None;
        self.set_reveal(false);
        self.knob_hot = false;
        self.bead_hot = false;
        self.tip = None;
        self.hist_ask = None;
        self.panel_scroll = ScrollHandle::new();
        self.pair_card = None;
        match p {
            Some(Panel::List) => {
                self.list_scroll = ScrollHandle::new();
                self.sync_list_cats();
                if let Some(c) = at {
                    self.list_open.insert(c);
                    self.list_focus = Some(ListKey::Cat(c));
                }
            }
            Some(Panel::History) => {
                self.hist_open = None;
                self.hist_note = None;
                self.refresh_history();
            }
            _ => {}
        }
    }

    /// Whether the list shows categories (SPEC §7).
    pub(crate) fn list_cats(&self) -> bool {
        self.m.ring.groups.len() > 1 && self.m.n() > 8
    }

    pub(crate) fn sync_list_cats(&mut self) {
        let cats = self.list_cats();
        if self.list_cats_was != Some(cats) {
            self.list_cats_was = Some(cats);
            self.list_open.clear();
            if cats && self.m.n() <= 12 {
                self.list_open.extend(self.m.group_cats.iter().copied());
            }
        }
    }

    pub(crate) fn toolbar_click(
        &mut self,
        p: Panel,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        let next = if self.panel == Some(p) { None } else { Some(p) };
        self.open_panel(next, None);
        if next.is_none() {
            self.focus.knob.focus(window, cx);
        }
        cx.notify();
    }

    pub(crate) fn panel_focus(&mut self, name: &str, cx: &mut App) -> FocusHandle {
        self.focus
            .panel
            .entry(name.to_owned())
            .or_insert_with(|| cx.focus_handle().tab_index(30).tab_stop(true))
            .clone()
    }

    pub(crate) fn apply_update(&mut self, cx: &mut Context<'_, Self>) {
        let AppUpdate::Ready(v) = self.app_update.clone() else {
            return;
        };
        // Not in the middle of installs or an undo: the app quits to update.
        if !self.helper_free() || self.veil.is_some_and(|(_, on)| on) {
            return;
        }
        self.sync();
        self.veil = Some((self.now, true));
        self.hold(0.4);
        let f = self.backend.apply_app_update();
        cx.spawn(async move |this, cx| {
            let r = f.await;
            let _ = this.update(cx, |app, cx| {
                if matches!(r, Ok(true)) {
                    // The helper swaps the files once we are gone, then
                    // starts the new version.
                    cx.quit();
                    return;
                }
                app.sync();
                app.veil = Some((app.now, false));
                app.hold(0.4);
                match r {
                    Ok(_) => {
                        app.version.clone_from(&v);
                        app.app_update = AppUpdate::Applied(v);
                    }
                    // The person said no: the update stays on offer.
                    Err(e) if e.kind == FailureKind::Cancelled => {}
                    Err(_) => app.not_updated(UPDATE_ECHO_S),
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn back_up(&mut self, cx: &mut Context<'_, Self>) {
        if self.backup_busy {
            return;
        }
        self.backup_busy = true;
        let f = self.backend.back_up();
        cx.spawn(async move |this, cx| {
            let ok = f.await.is_ok();
            let _ = this.update(cx, |app, cx| {
                app.sync();
                app.backup_busy = false;
                app.refresh_history();
                if ok {
                    app.backup_flash = Some(app.now);
                    app.at(1.8, Timer::Redraw);
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Rolls back every target of `key` (History), then announces it.
    pub(crate) fn roll_back(&mut self, key: &HistKey, said: String, cx: &mut Context<'_, Self>) {
        let entries: Vec<EntryId> = match key {
            HistKey::Batch(e) => vec![*e],
            HistKey::Roll(es) => es.clone(),
            HistKey::Backup(_) => Vec::new(),
        };
        if self.hist_busy || !self.helper_free() {
            return;
        }
        self.hist_ask = None;
        self.hist_note = None;
        self.hist_busy = true;
        let key = key.clone();
        // An idle batch still open (a failure waiting for Retry, or one
        // driver installed from results) holds the helper: close it first.
        let fx = self.m.close_batch();
        self.run(fx, cx);
        let backend = self.backend.clone();
        let journal = backend.journal();
        // One request (and one confirmation window) per journal entry.
        let steps: Vec<_> = entries
            .iter()
            .map(|&e| (e, journal.undo_targets(e)))
            .filter(|(_, t)| !t.is_empty())
            .collect();
        let backup = match key {
            HistKey::Backup(at) => Some(at),
            _ => None,
        };
        cx.spawn(async move |this, cx| {
            let mut back = Vec::new();
            // The first reason something was not rolled back.
            let mut why: Option<String> = None;
            if let Some(at) = backup {
                match backend.restore_backup(Timestamp(at)).await {
                    Ok(devices) => back.extend(devices),
                    Err(f) => why = why.or(Some(f.message)),
                }
            }
            for (entry, targets) in steps {
                for (device, r) in backend.roll_back_entry(entry, targets).await {
                    match r {
                        Ok(_) => back.push(device),
                        Err(f) => why = why.or(Some(f.message)),
                    }
                }
            }
            let _ = this.update(cx, |app, cx| {
                // Drivers installed this session that History rolled back
                // are pending again on the dial.
                for d in &back {
                    app.m.rolled_back(d);
                }
                app.hist_busy = false;
                app.refresh_history();
                // Only what happened is said: a declined or refused rollback
                // is not "Rolled back". Its reason stays on the entry, which
                // stays open with its button back at the first step.
                let note = why
                    .map(|w| crate::model::short_note(&w))
                    .filter(|n| !n.is_empty());
                if !back.is_empty() {
                    app.say(said);
                }
                match note {
                    Some(n) => {
                        if back.is_empty() {
                            app.say(n.clone());
                        }
                        app.hist_open = Some(key.clone());
                        app.hist_note = Some((key, n));
                    }
                    None => app.hist_open = None,
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Whether the helper can take a rollback or restore now: not while
    /// this app installs or undoes (the helper would answer Busy).
    pub(crate) fn helper_free(&self) -> bool {
        !matches!(self.m.mode, Mode::Working | Mode::Undoing)
    }

    // ---------- keyboard ----------

    /// Keys anywhere: Tab moves focus; Esc backs out (SPEC §9).
    pub(crate) fn key_root(
        &mut self,
        ev: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.sync();
        match ev.keystroke.key.as_str() {
            "tab" => {
                if ev.keystroke.modifiers.shift {
                    window.focus_prev(cx);
                } else {
                    window.focus_next(cx);
                }
                cx.stop_propagation();
            }
            "escape" => {
                if self.reveal {
                    self.set_reveal(false);
                    self.reveal_dismissed = self.knob_hot;
                } else if self.pair_card.is_some() && !self.server_busy {
                    self.close_pair_card(window, cx);
                } else if self.panel.is_some() {
                    self.open_panel(None, None);
                    self.focus.knob.focus(window, cx);
                } else if self.m.zoom.is_some() {
                    let refocus = self.focus_key.is_some();
                    self.set_zoom(None, refocus);
                }
            }
            _ => return,
        }
        cx.notify();
    }

    /// Keys on the ring (one Tab stop; arrows rove; SPEC §9).
    pub(crate) fn key_ring(&mut self, ev: &KeyDownEvent, cx: &mut Context<'_, Self>) {
        self.sync();
        let keys = self.ring_keys();
        let Some(k) = self.rove.filter(|r| keys.contains(r)) else {
            return;
        };
        let Some(at) = keys.iter().position(|&q| q == k) else {
            return;
        };
        let len = keys.len();
        let go = |this: &mut Self, j: usize| {
            this.rove = Some(keys[j % len]);
            this.focus_key = this.rove;
            this.lens_until = this.now + 0.26;
        };
        let ks = &ev.keystroke;
        match ks.key.as_str() {
            "right" | "down" => go(self, at + 1),
            "left" | "up" => go(self, at + len - 1),
            "home" => go(self, 0),
            "end" => go(self, len - 1),
            "enter" => self.activate(k, true, cx),
            "space" => self.toggle_skip(k, cx),
            "delete" | "backspace" => {
                if let Key::Driver(i) = k
                    && self.m.is_waiting(i)
                {
                    let fx = self.m.dequeue(i);
                    self.run(fx, cx);
                }
            }
            _ => {
                let Some(ch) = ks
                    .key_char
                    .as_deref()
                    .filter(|c| c.chars().count() == 1 && !c.trim().is_empty())
                else {
                    return;
                };
                if ks.modifiers.control || ks.modifiers.alt || ks.modifiers.platform {
                    return;
                }
                let ch = ch.to_lowercase();
                if self.now - self.type_buf.1 < 0.6 {
                    self.type_buf.0.push_str(&ch);
                } else {
                    self.type_buf.0 = ch;
                }
                self.type_buf.1 = self.now;
                let buf = self.type_buf.0.clone();
                let off = usize::from(buf.chars().count() <= 1);
                for j in 0..len {
                    let q = keys[(at + off + j) % len];
                    if self.key_name(q).to_lowercase().starts_with(&buf) {
                        go(self, (at + off + j) % len);
                        break;
                    }
                }
            }
        }
        cx.stop_propagation();
        cx.notify();
    }

    fn key_name(&self, k: Key) -> String {
        match k {
            Key::Back => "all".into(),
            Key::Group(g) => self.m.group_name(g).into(),
            Key::Driver(i) => self.m.drivers[i].name.clone(),
            Key::More(_) => String::new(),
        }
    }

    pub(crate) fn ring_focus(&mut self, on: bool, window: &Window) {
        self.focus_key = if on && self.keyboard(window) {
            self.rove
        } else {
            None
        };
        self.lens_until = self.now + 0.26;
    }

    /// The list's visible rows, top to bottom.
    pub(crate) fn list_rows(&self) -> Vec<ListKey> {
        let mut out = Vec::new();
        if self.list_cats() {
            for &c in &self.m.group_cats {
                out.push(ListKey::Cat(c));
                if self.list_open.contains(&c)
                    && let Some(g) = self.m.group_of_cat(c)
                {
                    out.extend(self.m.ring.groups[g].iter().map(|&i| ListKey::Drv(i)));
                }
            }
        } else {
            out.extend(self.m.ring.order().map(ListKey::Drv));
        }
        out
    }

    pub(crate) fn list_ids(&self, k: ListKey) -> Vec<usize> {
        match k {
            ListKey::Drv(i) => vec![i],
            ListKey::Cat(c) => self
                .m
                .group_of_cat(c)
                .map(|g| self.m.ring.groups[g].clone())
                .unwrap_or_default(),
        }
    }

    /// Install (or add) `ids` from the list.
    pub(crate) fn list_install(&mut self, ids: &[usize], cx: &mut Context<'_, Self>) {
        self.sync();
        if matches!(self.m.mode, Mode::Results | Mode::Working) {
            let fx = self.m.update_all(ids, self.now);
            self.run(fx, cx);
        }
    }

    /// A row's one action: include, take out, retry or queue.
    pub(crate) fn row_action(&mut self, i: usize, cx: &mut Context<'_, Self>) {
        self.sync();
        let fx = self.m.act_on(i, self.now);
        self.run(fx, cx);
    }

    pub(crate) fn list_toggle(&mut self, k: ListKey, cx: &mut Context<'_, Self>) {
        self.list_focus = Some(k);
        let ids = self.list_ids(k);
        let fx = self.m.toggle_skip(&ids);
        self.run(fx, cx);
    }

    pub(crate) fn set_open(&mut self, c: Category, on: bool) {
        if on {
            self.list_open.insert(c);
        } else {
            self.list_open.remove(&c);
        }
    }

    /// Keys in the list tree (SPEC §7).
    pub(crate) fn key_list(&mut self, ev: &KeyDownEvent, cx: &mut Context<'_, Self>) {
        self.sync();
        let rows = self.list_rows();
        if rows.is_empty() {
            return;
        }
        let cur = self
            .list_focus
            .filter(|k| rows.contains(k))
            .unwrap_or(rows[0]);
        let at = rows.iter().position(|&r| r == cur).unwrap_or(0);
        let go = |this: &mut Self, j: usize| {
            let j = j.min(rows.len() - 1);
            this.list_focus = Some(rows[j]);
            this.list_scroll.scroll_to_item(j);
        };
        match ev.keystroke.key.as_str() {
            "down" => go(self, at + 1),
            "up" => go(self, at.saturating_sub(1)),
            "home" => go(self, 0),
            "end" => go(self, rows.len() - 1),
            "right" => {
                if let ListKey::Cat(c) = cur {
                    if self.list_open.contains(&c) {
                        go(self, at + 1);
                    } else {
                        self.set_open(c, true);
                    }
                }
            }
            "left" => match cur {
                ListKey::Cat(c) => self.set_open(c, false),
                ListKey::Drv(i) if self.list_cats() => {
                    if let Some(g) = self.m.ring.group_of(i) {
                        self.list_focus = Some(ListKey::Cat(self.m.group_cats[g]));
                    }
                }
                ListKey::Drv(_) => {}
            },
            "enter" => match cur {
                ListKey::Cat(_) => {
                    let ids = self.list_ids(cur);
                    self.list_install(&ids, cx);
                }
                ListKey::Drv(i) => self.row_action(i, cx),
            },
            "space" => self.list_toggle(cur, cx),
            "delete" | "backspace" => {
                if let ListKey::Drv(i) = cur
                    && self.m.is_waiting(i)
                {
                    let fx = self.m.dequeue(i);
                    self.run(fx, cx);
                }
            }
            _ => return,
        }
        cx.stop_propagation();
        cx.notify();
    }

    /// Side of a label as a sign (+1 right, −1 left).
    pub(crate) fn side_sign(s: Side) -> f32 {
        s.sign()
    }
}

impl Focusable for DetentApp {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.root.clone()
    }
}

/// Undo's drivers grouped by journal entry, keeping their order (newest
/// install first): consecutive drivers of one entry form one group, so each
/// entry is one rollback request. Drivers with no target form groups of
/// their own (`None`).
type UndoGroup<K> = (Option<EntryId>, Vec<(K, Option<UndoTarget>)>);

fn undo_groups<K>(targets: Vec<(K, Option<UndoTarget>)>) -> Vec<UndoGroup<K>> {
    let mut out: Vec<UndoGroup<K>> = Vec::new();
    for (i, t) in targets {
        let entry = t.as_ref().map(|t| t.entry);
        match out.last_mut() {
            Some((e, v)) if entry.is_some() && *e == entry => v.push((i, t)),
            _ => out.push((entry, vec![(i, t)])),
        }
    }
    out
}

/// The undo target for the newest journal batch that installed `id`.
fn journal_target(j: &detent_core::journal::Journal, id: &CandidateId) -> Option<UndoTarget> {
    j.entries.iter().rev().find_map(|e| {
        let detent_core::journal::EntryKind::Batch(b) = &e.kind else {
            return None;
        };
        let item = b.items.iter().find(|i| &i.candidate == id)?;
        j.undo_targets(e.id)
            .into_iter()
            .find(|t| t.device == item.device)
    })
}

/// What the scan task reports.
#[derive(Debug)]
enum ScanMsg {
    Devices(Vec<Device>),
    InventoryFailed(String),
    Source(ScanEvent),
    Done,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use detent_core::{UntrustedText, ids::DeviceInstanceId};

    use super::*;

    fn target(entry: u64, dev: &str) -> Option<UndoTarget> {
        Some(UndoTarget {
            entry: EntryId(entry),
            device: DeviceInstanceId::new(dev).unwrap(),
            device_name: UntrustedText::new(dev),
            restores: None,
        })
    }

    #[test]
    fn undo_asks_once_per_journal_entry() {
        // Newest install first: two from entry 9, one with no journal
        // entry, then two from entry 4.
        let groups = undo_groups(vec![
            (4, target(9, r"PCI\A")),
            (3, target(9, r"PCI\B")),
            (2, None),
            (1, target(4, r"PCI\C")),
            (0, target(4, r"PCI\D")),
        ]);
        let shape: Vec<(Option<EntryId>, Vec<usize>)> = groups
            .iter()
            .map(|(e, v)| (*e, v.iter().map(|(i, _)| *i).collect()))
            .collect();
        assert_eq!(
            shape,
            vec![
                (Some(EntryId(9)), vec![4, 3]),
                (None, vec![2]),
                (Some(EntryId(4)), vec![1, 0]),
            ]
        );
        // Drivers without a target never merge with each other.
        assert_eq!(undo_groups(vec![(1, None), (0, None)]).len(), 2);
    }

    #[test]
    fn update_button_states() {
        use UpdateCheck as C;
        let none = AppUpdate::None;
        assert_eq!(
            UpdateButton::of(&none, C::Idle).label(),
            "Check for updates"
        );
        assert_eq!(
            UpdateButton::of(&none, C::Checking).label(),
            "Checking\u{2026}"
        );
        assert_eq!(UpdateButton::of(&none, C::UpToDate).label(), "Up to date");
        assert_eq!(UpdateButton::of(&none, C::Failed).label(), "Couldn't check");
        let not_updated = UpdateButton::of(&none, C::NotUpdated);
        assert_eq!(not_updated.label(), "Couldn't update");
        assert!(!not_updated.strong());
        let ready = AppUpdate::Ready("0.2.2".into());
        let get = AppUpdate::Get {
            version: "0.2.2".into(),
            page: "https://github.com/ToTt0G/detent/releases/tag/v0.2.2".into(),
        };
        for c in [C::Idle, C::Checking, C::UpToDate, C::Failed] {
            assert_eq!(UpdateButton::of(&ready, c).label(), "Update to 0.2.2");
            assert_eq!(UpdateButton::of(&get, c).label(), "Get 0.2.2");
        }
        assert!(UpdateButton::of(&get, C::Idle).strong());
        assert!(!UpdateButton::of(&none, C::Idle).strong());
        // After applying (the fake), the button checks again.
        let applied = AppUpdate::Applied("0.2.2".into());
        assert_eq!(UpdateButton::of(&applied, C::Idle), UpdateButton::Check);
        assert!(ready.waiting() && get.waiting() && !none.waiting() && !applied.waiting());
    }

    #[test]
    fn a_manual_check_echoes_and_the_daily_one_stays_quiet() {
        let manual = CheckKind::Manual;
        let daily = CheckKind::Daily { enabled: true };
        assert_eq!(
            after_check(manual, Ok(UpdateFound::Nothing)),
            (UpdateCheck::UpToDate, None)
        );
        assert_eq!(
            after_check(manual, Err("offline".into())),
            (UpdateCheck::Failed, None)
        );
        assert_eq!(
            after_check(daily, Ok(UpdateFound::Nothing)),
            (UpdateCheck::Idle, None)
        );
        assert_eq!(
            after_check(daily, Err("offline".into())),
            (UpdateCheck::Idle, None)
        );
        for kind in [manual, daily, CheckKind::Again] {
            // Only a check that looked may say "Up to date".
            assert_eq!(
                after_check(kind, Ok(UpdateFound::NotDue)),
                (UpdateCheck::Idle, None)
            );
            assert_eq!(
                after_check(kind, Ok(UpdateFound::Ready("0.2.2".into()))),
                (UpdateCheck::Idle, Some(AppUpdate::Ready("0.2.2".into())))
            );
            let get = UpdateFound::Get {
                version: "0.2.2".into(),
                page: "p".into(),
            };
            assert_eq!(
                after_check(kind, Ok(get)),
                (
                    UpdateCheck::Idle,
                    Some(AppUpdate::Get {
                        version: "0.2.2".into(),
                        page: "p".into()
                    })
                )
            );
        }
    }
}
