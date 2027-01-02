//! `--state <name>`: open on a still of one screen, for screenshots and the
//! Windows test script. The names are the prototype's hash states (SPEC §8);
//! the data is the fake backend's, arranged the way the prototype arranges
//! it. Installing and queue stills have no batch running behind them: they
//! are pictures of those screens, not the flows (use plain `--fake` for those).

use detent_core::{
    Category,
    eta::Eta,
    journal::{BatchItem, ItemOutcome, Timestamp},
    pipeline::FailureAction,
};

use crate::{
    app::{AppUpdate, DetentApp, Panel, UpdateCheck},
    geom::{self, Key, Level},
    model::{Mode, St},
    pair::PairCard,
};

/// One still.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DevState {
    Idle,
    Scanning,
    Results,
    Detail,
    Installing,
    Queue,
    Done,
    Restart,
    Error,
    UpToDate,
    Settings,
    History,
    AppUpdate,
    List,
    Group,
    Skip,
    /// Settings with the pairing card open and filled in.
    Pair,
    /// Settings after "Check for updates" found nothing.
    SettingsUpToDate,
    /// Settings with a newer release this build can only link to.
    SettingsGet,
    /// Settings with an update ready to apply.
    SettingsUpdate,
    /// Settings after an update that failed.
    SettingsNotUpdated,
}

impl DevState {
    /// Every state, in the prototype's order.
    pub(crate) const ALL: [Self; 21] = [
        Self::Idle,
        Self::Scanning,
        Self::Results,
        Self::Detail,
        Self::Installing,
        Self::Queue,
        Self::Done,
        Self::Restart,
        Self::Error,
        Self::UpToDate,
        Self::Settings,
        Self::History,
        Self::AppUpdate,
        Self::List,
        Self::Group,
        Self::Skip,
        Self::Pair,
        Self::SettingsUpToDate,
        Self::SettingsGet,
        Self::SettingsUpdate,
        Self::SettingsNotUpdated,
    ];

    /// The prototype's hash name.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Scanning => "scanning",
            Self::Results => "results",
            Self::Detail => "detail",
            Self::Installing => "installing",
            Self::Queue => "queue",
            Self::Done => "done",
            Self::Restart => "restart",
            Self::Error => "error",
            Self::UpToDate => "uptodate",
            Self::Settings => "settings",
            Self::History => "history",
            Self::AppUpdate => "appupdate",
            Self::List => "list",
            Self::Group => "group",
            Self::Skip => "skip",
            Self::Pair => "pair",
            Self::SettingsUpToDate => "settings-uptodate",
            Self::SettingsGet => "settings-get",
            Self::SettingsUpdate => "settings-update",
            Self::SettingsNotUpdated => "settings-not-updated",
        }
    }

    pub(crate) fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.name() == s)
    }
}

impl DetentApp {
    /// Arranges the model and view as the prototype's `goto(state)` does.
    #[allow(
        clippy::too_many_lines,
        reason = "one arm per state, mirroring the prototype"
    )]
    pub(crate) fn apply_state(&mut self, s: DevState) {
        if s == DevState::Scanning {
            self.at(0.0, crate::app::Timer::AutoScan);
            return;
        }
        self.snap_next = true;
        let offers = self.backend.preview_offers();
        if matches!(s, DevState::Idle) {
            return;
        }
        if matches!(s, DevState::UpToDate | DevState::AppUpdate) {
            self.m.mode = Mode::UpToDate;
            self.ring_full = 1.0;
            self.ring_full_t = 1.0;
            if s == DevState::AppUpdate
                && let Some((_, v)) = self.backend.app_update_after()
            {
                self.app_update = AppUpdate::Ready(v.to_owned());
                self.update_dot_at = -10.0;
            }
            return;
        }
        self.m.scan_offers(&offers);
        self.found = self.m.n();
        self.m.mode = Mode::Results;
        let n = self.m.n();
        let first = |c: Category| (0..n).find(|&i| self.m.drivers[i].category() == c);
        let gpu = first(Category::Display).unwrap_or(0);
        let flaky = first(Category::Audio).unwrap_or(0);
        // Install order: network last.
        let order: Vec<usize> = {
            let net = |i: &usize| self.m.drivers[*i].category() == Category::Network;
            let mut o: Vec<usize> = self.m.ring.order().filter(|i| !net(i)).collect();
            o.extend(self.m.ring.order().filter(net));
            o
        };
        let level = geom::level(n, &self.dims);
        match s {
            DevState::Detail => {
                if level == Level::Groups {
                    self.m.zoom = self.m.ring.group_of(gpu);
                }
                self.hover = Some(Key::Driver(gpu));
            }
            DevState::Group => {
                if level == Level::Groups {
                    self.m.zoom = Some(1.min(self.m.ring.groups.len().saturating_sub(1)));
                }
            }
            DevState::Skip => {
                let pick: Vec<usize> = if n == 1 {
                    vec![0]
                } else if n == 5 {
                    vec![flaky, first(Category::Sensors).unwrap_or(1)]
                } else {
                    [first(Category::Audio), first(Category::Usb)]
                        .into_iter()
                        .flatten()
                        .collect()
                };
                for i in pick {
                    let id = self.m.drivers[i].id().clone();
                    self.m.skipped.candidates.insert(id);
                }
            }
            DevState::Settings => self.open_panel(Some(Panel::Settings), None),
            DevState::Pair => {
                self.open_panel(Some(Panel::Settings), None);
                self.pair_card = Some(PairCard::filled("drivers.example.org", "K7Q29XPM"));
            }
            DevState::SettingsUpToDate
            | DevState::SettingsGet
            | DevState::SettingsUpdate
            | DevState::SettingsNotUpdated => {
                self.set_update_still(s);
                self.open_panel(Some(Panel::Settings), None);
            }
            DevState::List => self.open_panel(Some(Panel::List), None),
            DevState::Installing => {
                self.m.mode = Mode::Working;
                self.m.all_mode = true;
                self.m.eta = Eta::Remaining(4 * 60);
                if n == 5 {
                    let wifi = first(Category::Network).unwrap_or(1);
                    let i2c = first(Category::System).unwrap_or(3);
                    let goodix = first(Category::Sensors).unwrap_or(4);
                    self.fill(flaky, 1.0, 1.0, St::Done);
                    self.fill(i2c, 1.0, 1.0, St::Done);
                    self.m.session = vec![flaky, i2c];
                    self.fill(goodix, 1.0, 0.35, St::Pend);
                    self.fill(gpu, 0.55, 0.0, St::Pend);
                    self.fill(wifi, 1.0, 0.0, St::Pend);
                    self.m.queue = vec![goodix, gpu, wifi];
                    self.m.active = Some(goodix);
                } else {
                    let nd = order.len() * 2 / 5;
                    for &i in &order[..nd] {
                        self.fill(i, 1.0, 1.0, St::Done);
                    }
                    self.m.session = order[..nd].to_vec();
                    let rest = &order[nd..];
                    for (k, &i) in rest.iter().enumerate() {
                        #[allow(clippy::cast_precision_loss, reason = "small counts")]
                        let dl = match k {
                            0..3 => 1.0,
                            3..7 => 0.9 - (k - 3) as f32 * 0.2,
                            _ => 0.0,
                        };
                        self.fill(i, dl, if k == 0 { 0.35 } else { 0.0 }, St::Pend);
                    }
                    self.m.queue = rest.to_vec();
                    self.m.active = rest.first().copied();
                }
                for i in self.m.queue.clone() {
                    self.m.stage_sent(i);
                }
                self.eta_from_model();
            }
            DevState::Queue => {
                self.m.mode = Mode::Working;
                self.m.all_mode = false;
                self.m.eta = Eta::Remaining(3 * 60);
                let others: Vec<usize> = (0..n).filter(|&i| i != gpu).collect();
                let w: Vec<usize> = if n == 5 {
                    vec![flaky, first(Category::Sensors).unwrap_or(4)]
                } else {
                    [others.get(others.len() * 45 / 100), others.last()]
                        .into_iter()
                        .flatten()
                        .copied()
                        .collect()
                };
                self.fill(gpu, 1.0, 0.22, St::Pend);
                if let Some(&a) = w.first() {
                    self.fill(a, 1.0, 0.0, St::Pend);
                }
                if let Some(&b) = w.get(1) {
                    self.fill(b, 0.5, 0.0, St::Pend);
                }
                let mut q = vec![gpu];
                q.extend(w.iter().copied().filter(|&i| i != gpu));
                q.dedup();
                self.m.queue = q;
                self.m.active = Some(gpu);
                for i in self.m.queue.clone() {
                    self.m.stage_sent(i);
                }
                self.eta_from_model();
            }
            DevState::Done | DevState::History => {
                self.all_done(None);
                self.m.mode = Mode::Done;
                self.seal = 1.0;
                if s == DevState::History {
                    self.open_panel(Some(Panel::History), None);
                }
            }
            DevState::Restart => {
                self.all_done(None);
                self.m.drivers[gpu].reboot_required = true;
                self.m.needs_restart = true;
                self.m.mode = Mode::Restart;
                self.restart_at = -10.0;
            }
            DevState::Error => {
                self.all_done(Some(flaky));
                let d = &mut self.m.drivers[flaky];
                d.st = St::Failed;
                d.failures = 1;
                d.failure_action = Some(FailureAction::Retry);
                d.fail_stage = Some(detent_core::pipeline::Stage::Install);
                if let Some(m) = d.members.first_mut() {
                    m.st = St::Failed;
                    m.failures = 1;
                    m.failure_action = Some(FailureAction::Retry);
                    m.fail_stage = Some(detent_core::pipeline::Stage::Install);
                }
                if flaky != gpu {
                    self.m.drivers[gpu].reboot_required = true;
                    if let Some(m) = self.m.drivers[gpu].members.first_mut() {
                        m.reboot_required = true;
                    }
                    self.m.needs_restart = true;
                }
                self.m.stage_sent(flaky);
                self.m.mode = Mode::Error;
            }
            DevState::Results
            | DevState::Idle
            | DevState::Scanning
            | DevState::UpToDate
            | DevState::AppUpdate => {}
        }
    }

    /// Settings' update button as one of the `settings-*` stills shows it.
    fn set_update_still(&mut self, s: DevState) {
        let v = self
            .backend
            .app_update_after()
            .map_or("0.2.2", |(_, v)| v)
            .to_owned();
        match s {
            DevState::SettingsGet => {
                let page = format!("{}/v{v}", detent_update::latest::RELEASE_PAGE_BASE);
                self.app_update = AppUpdate::Get { version: v, page };
            }
            DevState::SettingsUpdate => self.app_update = AppUpdate::Ready(v),
            DevState::SettingsNotUpdated => self.update_check = UpdateCheck::NotUpdated,
            _ => self.update_check = UpdateCheck::UpToDate,
        }
        self.update_dot_at = -10.0;
    }

    fn fill(&mut self, i: usize, dl: f32, fill: f32, st: St) {
        let d = &mut self.m.drivers[i];
        d.dl = dl;
        d.fill = fill;
        d.st = st;
        let installing_since = (st == St::Pend && fill > 0.0)
            .then_some(self.now - f64::from(fill) * d.install_secs);
        if installing_since.is_some() {
            // An install in progress: keep its fill where the still puts it.
            d.installing_since = installing_since;
        }
        for m in &mut d.members {
            m.dl = dl;
            m.fill = fill;
            m.st = st;
            if installing_since.is_some() {
                m.installing_since = installing_since;
            }
        }
    }

    /// Every driver installed (but `except`), journaled as this session's batch.
    fn all_done(&mut self, except: Option<usize>) {
        let n = self.m.n();
        let entry = self.backend.begin_batch();
        for i in 0..n {
            if Some(i) == except {
                continue;
            }
            self.fill(i, 1.0, 1.0, St::Done);
            self.m.session.push(i);
            if let Some(e) = entry {
                let d = &self.m.drivers[i];
                let item = BatchItem {
                    device: d.offer.candidate.device.clone(),
                    device_name: d.offer.device_name.clone(),
                    candidate: d.id().clone(),
                    before: self.backend.bound(&d.offer.candidate.device),
                    after: Some(crate::backend::as_installed(&d.offer.candidate)),
                    outcome: ItemOutcome::Installed {
                        reboot_required: false,
                    },
                    extension: Some(d.offer.candidate.is_extension()),
                };
                self.backend.update_batch(e, |b| {
                    b.items.push(item);
                    b.finished_at = Some(Timestamp::now());
                });
            }
        }
        if let Some(e) = entry {
            self.session_entries.push(e);
        }
    }
}
