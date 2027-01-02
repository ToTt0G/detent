//! The panels the plate morphs into (SPEC §7, §8.10, §8.11): Settings,
//! History and the List view.

use detent_core::{
    InstalledDriver,
    journal::{EntryKind, ItemOutcome, Timestamp},
};
use gpui::{
    AnyElement, AppContext, Context, Div, FontWeight, Hsla, InteractiveElement, IntoElement,
    ParentElement, Role, SharedString, Stateful, StatefulInteractiveElement, Styled, Toggled,
    Window, div, prelude::FluentBuilder, px,
};

use crate::{
    app::{DetentApp, HistKey, ListKey, Panel, Timer, UpdateButton},
    backend::CheckKind,
    fonts, geom,
    icons::{Icon, chevron, icon},
    model::{Mode, St},
    theme::{Theme, alpha, ring, shadow},
};

/// A history line.
#[derive(Debug, Clone)]
pub(crate) struct HistEntry {
    pub key: HistKey,
    at: u64,
    dot: Dot,
    date: String,
    summary: String,
    /// Name, from, to.
    items: Vec<(String, String, String)>,
    button: Option<HistButton>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dot {
    Plain,
    Today,
    Backup,
    Rolled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HistButton {
    /// Roll back `n` drivers; `today` undoes this session in one click.
    Roll {
        n: usize,
        today: bool,
    },
    Restore,
    Undo,
}

const DAY: u64 = 86_400;

/// `Today`, or `d Mon` (UTC).
fn date_words(at: u64, now: u64) -> String {
    if at / DAY == now / DAY {
        return "Today".into();
    }
    // Civil date from days since 1970 (H. Hinnant's algorithm).
    let z = i64::try_from(at / DAY).unwrap_or(0) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    const MON: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mi = usize::try_from(m - 1).unwrap_or(0).min(11);
    format!("{d} {}", MON[mi])
}

fn ver(d: Option<&InstalledDriver>) -> String {
    d.and_then(|d| {
        d.version
            .map(|v| crate::geom::short_ver(&v.to_string()))
            .or_else(|| d.date.map(|x| x.to_string()))
    })
    .unwrap_or_else(|| "\u{2013}".into())
}

/// What an install left on its device: its version, or `after restart`
/// when Windows binds it at the next restart (the helper records no driver
/// until then; never shown as "no driver").
fn installed_words(i: &detent_core::journal::BatchItem) -> String {
    match (&i.after, &i.outcome) {
        (
            None,
            ItemOutcome::Installed {
                reboot_required: true,
            },
        ) => "after restart".into(),
        (after, _) => ver(after.as_ref()),
    }
}

impl DetentApp {
    /// History, newest first.
    pub(crate) fn hist_entries(&self) -> Vec<HistEntry> {
        // Cached: this runs every frame while History shows (and its size
        // every frame after), and the real journal is a file.
        let Some(cache) = self.hist_cache.clone() else {
            return Vec::new();
        };
        let (j, backups) = &*cache;
        let now = Timestamp::now().0;
        let mut out: Vec<HistEntry> = Vec::new();
        let mut k = 0;
        while k < j.entries.len() {
            let e = &j.entries[k];
            match &e.kind {
                EntryKind::Batch(b) => {
                    let items: Vec<(String, String, String)> = b
                        .items
                        .iter()
                        .filter(|i| matches!(i.outcome, ItemOutcome::Installed { .. }))
                        .map(|i| {
                            (
                                crate::model::plain_text(i.device_name.as_str()),
                                ver(i.before.as_ref()),
                                installed_words(i),
                            )
                        })
                        .collect();
                    k += 1;
                    if items.is_empty() {
                        continue;
                    }
                    let n = j.undo_targets(e.id).len();
                    let today = self.session_entries.contains(&e.id) && !self.m.session.is_empty();
                    let at = b.finished_at.unwrap_or(b.started_at).0;
                    out.push(HistEntry {
                        key: HistKey::Batch(e.id),
                        at,
                        dot: if today { Dot::Today } else { Dot::Plain },
                        date: date_words(at, now),
                        summary: if items.len() == 1 {
                            items[0].0.clone()
                        } else {
                            format!("{} drivers", items.len())
                        },
                        items,
                        button: (n > 0).then_some(HistButton::Roll { n, today }),
                    });
                }
                EntryKind::Rollback(r) => {
                    let of = r.undoes;
                    let mut ids = Vec::new();
                    let mut items = Vec::new();
                    let at = r.at.0;
                    while k < j.entries.len() {
                        let EntryKind::Rollback(q) = &j.entries[k].kind else {
                            break;
                        };
                        if q.undoes != of {
                            break;
                        }
                        ids.push(j.entries[k].id);
                        items.push((
                            crate::model::plain_text(q.device_name.as_str()),
                            ver(q.before.as_ref()),
                            ver(q.after.as_ref()),
                        ));
                        k += 1;
                    }
                    let to = j.get(of).map_or(at, |x| match &x.kind {
                        EntryKind::Batch(b) => b.started_at.0,
                        EntryKind::Rollback(r) => r.at.0,
                    });
                    let live = ids.iter().any(|&id| !j.undo_targets(id).is_empty());
                    out.push(HistEntry {
                        key: HistKey::Roll(ids),
                        at,
                        dot: Dot::Rolled,
                        date: date_words(at, now),
                        summary: format!("Back to {}", date_words(to, now)),
                        items,
                        button: live.then_some(HistButton::Undo),
                    });
                }
            }
        }
        for b in backups {
            out.push(HistEntry {
                key: HistKey::Backup(b.at.0),
                at: b.at.0,
                dot: Dot::Backup,
                date: date_words(b.at.0, now),
                summary: "Full backup".into(),
                items: Vec::new(),
                button: Some(HistButton::Restore),
            });
        }
        out.sort_by_key(|x| std::cmp::Reverse(x.at));
        out
    }

    /// Panel width and height (SPEC §4): height follows the content, capped.
    pub(crate) fn panel_size(&self) -> (f32, f32) {
        let d = self.dims;
        let p = self.panel.or(self.panel_was);
        let (w, content) = match p {
            Some(Panel::Settings) => {
                let ign = self.settings.ignored.len();
                #[allow(clippy::cast_precision_loss, reason = "small counts")]
                let g = if ign > 0 {
                    6.0 + 28.0 + 32.0 * ign as f32 + 8.0
                } else {
                    0.0
                };
                #[allow(clippy::cast_precision_loss, reason = "small counts")]
                let packs = if self.show_pack_folders() {
                    4.0 + 32.0 * (self.settings.sources.pack_folders.len() + 1) as f32 + 4.0
                } else {
                    0.0
                };
                // The driver server: its row, the pairing card while open,
                // the notification switch while paired, a line for a note.
                let server =
                    46.0 + if self.settings.depot.is_some() {
                        46.0
                    } else {
                        0.0
                    } + if self.pair_card.is_some() {
                        crate::pair::CARD_H
                    } else {
                        0.0
                    } + if self.server_note.is_some() {
                        24.0
                    } else {
                        0.0
                    };
                (380.0, 24.0 + 46.0 * 3.0 + g + packs + server + 54.0 + 44.0)
            }
            Some(Panel::History) => {
                // The prototype's plate takes the panel's scrollHeight, which
                // comes out 12 px short of the bottom padding: match it.
                (380.0, 12.0 + self.timeline_h(&self.hist_entries()))
            }
            Some(Panel::List) => {
                #[allow(clippy::cast_precision_loss, reason = "small counts")]
                let h = 54.0 + 6.0 + 46.0 * self.list_rows().len() as f32 + 10.0;
                (420.0, h)
            }
            None => (d.d, d.d),
        };
        (w, content.min(d.sh - 40.0))
    }

    pub(crate) fn render_panel(
        &mut self,
        p: Panel,
        opacity: f32,
        w: f32,
        h: f32,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) -> AnyElement {
        let body = match p {
            Panel::Settings => self.render_settings(window, cx).into_any_element(),
            Panel::History => self.render_history(cx).into_any_element(),
            Panel::List => self.render_list(window, cx).into_any_element(),
        };
        div()
            .absolute()
            .top_0()
            .left(px(0.0))
            .w(px(w))
            .h(px(h))
            .opacity(opacity)
            .text_color(self.theme.p_ink)
            .child(body)
            .into_any_element()
    }

    fn focusable(&mut self, name: &str, cx: &mut Context<'_, Self>) -> gpui::FocusHandle {
        self.panel_focus(name, cx)
    }

    // ---------- settings ----------

    /// How far switch `name`'s last flip has got: the knob slides over
    /// 160 ms (`--ease`), the track's colour over 150 ms (CSS `ease`).
    fn switch_flip(&self, name: &str) -> (f32, f32) {
        match self.sw_flip {
            Some((n, t0)) if n == name && !self.reduce => {
                #[allow(clippy::cast_possible_truncation, reason = "seconds")]
                let dt = (self.now - t0) as f32;
                (
                    crate::geom::ease((dt / 0.16).clamp(0.0, 1.0)),
                    crate::geom::css_ease(dt / 0.15),
                )
            }
            _ => (1.0, 1.0),
        }
    }

    fn render_settings(
        &mut self,
        window: &Window,
        cx: &mut Context<'_, Self>,
    ) -> impl IntoElement + use<> {
        let t = self.theme;
        let mut col = div()
            .id("settings")
            .size_full()
            .overflow_y_scroll()
            .track_scroll(&self.panel_scroll)
            .px(px(10.0))
            .py(px(12.0))
            .flex()
            .flex_col();
        let sw = |this: &mut Self, name: &'static str, on: bool, cx: &mut Context<'_, Self>| {
            let f = this.focusable(name, cx);
            row(name, &t)
                .role(Role::Switch)
                .aria_label(name)
                .aria_toggled(if on { Toggled::True } else { Toggled::False })
                .track_focus(&f)
                .map(|e| explain(e, name, &t))
                .child(name)
                .child(switch(on, this.switch_flip(name), &t))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.sync();
                    match name {
                        "Restore point" => this.settings.restore_point ^= true,
                        "Driver packs" => {
                            let on = this.packs_switch();
                            let s = &mut this.settings.sources;
                            if !on && s.pack_folders.is_empty() && this.backend.is_real() {
                                // Nothing to search yet: pick a folder first.
                                this.pick_pack_folders(cx);
                                return;
                            }
                            s.driver_packs = !on;
                        }
                        NOTIFY_SWITCH => {
                            this.sw_flip = Some((name, this.now));
                            this.toggle_server_notify(cx);
                            cx.notify();
                            return;
                        }
                        _ => this.settings.auto_update ^= true,
                    }
                    this.sw_flip = Some((name, this.now));
                    this.settings_changed();
                    cx.notify();
                }))
        };
        col = col
            .child(sw(self, "Restore point", self.settings.restore_point, cx))
            .child(sw(self, "Driver packs", self.packs_switch(), cx));
        if self.show_pack_folders() {
            col = col.child(self.render_pack_folders(cx));
        }
        col = col
            .child(self.render_server(cx))
            .children(self.render_pair_card(window, cx));
        if let Some(d) = &self.settings.depot {
            col = col.child(sw(self, NOTIFY_SWITCH, d.notify, cx));
        }
        if let Some(n) = self.server_note.clone() {
            col = col.child(
                div()
                    .px(px(14.0))
                    .min_h(px(24.0))
                    .flex()
                    .items_center()
                    .text_size(px(12.0))
                    .text_color(t.p_mute)
                    .child(n),
            );
        }
        if !self.settings.ignored.is_empty() {
            let mut g = div().px(px(14.0)).pt(px(6.0)).pb(px(8.0)).child(
                div()
                    .text_size(px(14.0))
                    .line_height(px(28.0))
                    .child("Ignored"),
            );
            for (k, name) in self.settings.ignored.clone().into_iter().enumerate() {
                let f = self.focusable(&format!("ign{k}"), cx);
                let label: SharedString = format!("Stop ignoring {name}").into();
                let mute = t.p_mute;
                let ink = t.p_ink;
                g = g.child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .text_size(px(13.0))
                        .text_color(t.p_mute)
                        .min_h(px(32.0))
                        .child(name.clone())
                        .child(
                            div()
                                .id(("unignore", k))
                                .role(Role::Button)
                                .aria_label(label)
                                .track_focus(&f)
                                .size(px(28.0))
                                .rounded_full()
                                .flex()
                                .items_center()
                                .justify_center()
                                .cursor_pointer()
                                .group("x")
                                .hover(|s| s.bg(t.p_wash))
                                .child(div().group_hover("x", gpui::Styled::invisible).child(icon(
                                    Icon::Remove,
                                    10.0,
                                    1.6,
                                    mute,
                                )))
                                .child(
                                    div()
                                        .absolute()
                                        .invisible()
                                        .group_hover("x", gpui::Styled::visible)
                                        .child(icon(Icon::Remove, 10.0, 1.6, ink)),
                                )
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.settings.ignored.retain(|n| n != &name);
                                    this.settings_changed();
                                    cx.notify();
                                })),
                        ),
                );
            }
            col = col.child(g);
        }
        let flash = self.backup_flash.is_some_and(|t0| self.now - t0 < 1.8);
        let fb = self.focusable("backup", cx);
        let fr = self.focusable("restore", cx);
        col = col.child(
            div()
                .flex()
                .gap(px(8.0))
                .px(px(14.0))
                .py(px(8.0))
                .child(
                    pill_btn("backup", &t)
                        .track_focus(&fb)
                        .role(Role::Button)
                        .aria_label("Back up drivers")
                        .map(|e| explain(e, "Back up drivers", &t))
                        .child("Back up drivers")
                        .when(flash, |e| {
                            e.child(icon(Icon::Check, 14.0, 2.2 * 24.0 / 24.0, t.ok))
                        })
                        .on_click(cx.listener(|this, _, _, cx| this.back_up(cx))),
                )
                .child(
                    pill_btn("restorebk", &t)
                        .track_focus(&fr)
                        .role(Role::Button)
                        .aria_label("Restore backup")
                        .map(|e| explain(e, "Restore backup", &t))
                        .child("Restore backup")
                        .on_click(cx.listener(|this, _, _, cx| {
                            let newest = this
                                .backend
                                .backups()
                                .first()
                                .map(|b| HistKey::Backup(b.at.0));
                            this.open_panel(Some(Panel::History), None);
                            this.hist_open = newest;
                            cx.notify();
                        })),
                ),
        );
        col = col.child(sw(self, "Auto-update app", self.settings.auto_update, cx));
        let ver = format!("Detent {}", self.version);
        let button = UpdateButton::of(&self.app_update, self.update_check);
        let label: SharedString = button.label().into();
        // Applying waits for the helper; checking waits for the check.
        let waiting = match button {
            UpdateButton::Update(_) => !self.helper_free(),
            UpdateButton::Checking => true,
            _ => false,
        };
        let strong = button.strong();
        let fu = self.focusable("update", cx);
        col.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(10.0))
                .px(px(14.0))
                .pt(px(10.0))
                .pb(px(4.0))
                .min_h(px(44.0))
                .text_size(px(12.0))
                .text_color(t.p_mute)
                .child(ver)
                .child(
                    div()
                        .id("appupdate")
                        .role(Role::Button)
                        .aria_label(label.clone())
                        .track_focus(&fu)
                        .flex_none()
                        // Wide enough for every label, so the row never jumps.
                        .min_w(px(136.0))
                        .h(px(32.0))
                        .px(px(14.0))
                        .rounded(px(16.0))
                        .flex()
                        .items_center()
                        .justify_center()
                        .font_weight(FontWeight::SEMIBOLD)
                        .map(|e| {
                            if strong {
                                e.bg(t.p_ink).text_color(t.p_onink)
                            } else {
                                e.bg(t.p_wash)
                                    .text_color(t.p_ink)
                                    .hover(|s| s.bg(gpui::hsla(0.0, 0.0, 0.5, 0.2)))
                            }
                        })
                        .when(!waiting, gpui::Styled::cursor_pointer)
                        .opacity(if waiting { 0.5 } else { 1.0 })
                        .child(label)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            match &button {
                                UpdateButton::Update(_) => this.apply_update(cx),
                                UpdateButton::Get(_) => this.get_update(cx),
                                UpdateButton::Checking => {}
                                UpdateButton::Check
                                | UpdateButton::UpToDate
                                | UpdateButton::Failed
                                | UpdateButton::NotUpdated => {
                                    this.check_app_update(CheckKind::Manual, cx);
                                }
                            }
                            cx.notify();
                        })),
                ),
        )
    }

    /// The "Driver server" row: Pair when none is paired (it opens the
    /// pairing card); its host and Unpair when one is.
    fn render_server(&mut self, cx: &mut Context<'_, Self>) -> impl IntoElement + use<> {
        let t = self.theme;
        let busy = self.server_busy;
        let open = self.pair_card.is_some();
        let pill = |id: &'static str, label: &'static str, f: &gpui::FocusHandle| {
            div()
                .id(id)
                .role(Role::Button)
                .aria_label(label)
                .track_focus(f)
                .flex_none()
                .h(px(24.0))
                .px(px(10.0))
                .rounded(px(12.0))
                .flex()
                .items_center()
                .text_size(px(12.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.p_ink)
                .bg(t.p_wash)
                .cursor_pointer()
                .opacity(if busy { 0.5 } else { 1.0 })
                .hover(|s| s.bg(t.p_ink).text_color(t.p_onink))
                .child(label)
        };
        let f = self.focusable("server", cx);
        match self.settings.depot.as_ref().map(|d| d.url.clone()) {
            // The whole row is the Pair button.
            None => row("server", &t)
                .role(Role::Button)
                .aria_label("Pair with a driver server")
                .aria_expanded(open)
                .track_focus(&f)
                .map(|e| explain(e, SERVER_ROW, &t))
                .child(SERVER_ROW)
                .child(
                    div()
                        .flex_none()
                        .h(px(24.0))
                        .px(px(10.0))
                        .rounded(px(12.0))
                        .flex()
                        .items_center()
                        .text_size(px(12.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .bg(t.p_wash)
                        .opacity(if busy { 0.5 } else { 1.0 })
                        .child(if open { "Cancel" } else { "Pair" }),
                )
                .on_click(cx.listener(|this, _, window, cx| this.toggle_pair_card(window, cx)))
                .into_any_element(),
            Some(url) => {
                let host = detent_sources::depot::Endpoint::parse(&url)
                    .map_or(url, |e| e.host().to_owned());
                row("server", &t)
                    .cursor_default()
                    .map(|e| explain(e, SERVER_ROW, &t))
                    .child(SERVER_ROW)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .min_w_0()
                            .child(
                                div()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .text_size(px(13.0))
                                    .text_color(t.p_mute)
                                    .child(host),
                            )
                            .child(
                                pill("unpair", "Unpair", &f)
                                    .on_click(cx.listener(|this, _, _, cx| this.unpair_server(cx))),
                            ),
                    )
                    .into_any_element()
            }
        }
    }

    /// Unpairs the driver server.
    pub(crate) fn unpair_server(&mut self, cx: &mut Context<'_, Self>) {
        if self.server_busy {
            return;
        }
        self.server_busy = true;
        self.server_note = None;
        let f = self.backend.unpair_depot(self.settings.clone());
        cx.spawn(async move |this, cx| {
            let r = f.await;
            let _ = this.update(cx, |this, cx| {
                this.server_busy = false;
                match r {
                    Ok(s) => this.settings = s,
                    Err(e) => this.server_note = Some(note(&e)),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    /// Flips "Notify me about new drivers" (the scheduled task).
    fn toggle_server_notify(&mut self, cx: &mut Context<'_, Self>) {
        let Some(d) = self.settings.depot.as_mut() else {
            return;
        };
        if self.server_busy {
            return;
        }
        // Shown at once; put back if it can't be done.
        d.notify ^= true;
        let on = d.notify;
        self.server_busy = true;
        self.server_note = None;
        let f = self.backend.set_depot_notify(on, self.settings.clone());
        cx.spawn(async move |this, cx| {
            let r = f.await;
            let _ = this.update(cx, |this, cx| {
                this.server_busy = false;
                match r {
                    Ok(s) => this.settings = s,
                    Err(e) => {
                        if let Some(d) = this.settings.depot.as_mut() {
                            d.notify = !on;
                        }
                        this.server_note = Some(note(&e));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// The Driver packs switch: on only with a folder to search in the real
    /// app (the default file has packs on but no folders).
    pub(crate) fn packs_switch(&self) -> bool {
        if self.backend.is_real() {
            self.settings.sources.packs_on()
        } else {
            self.settings.sources.driver_packs
        }
    }

    /// The driver pack folders show under the switch while it is on (the
    /// real app only).
    pub(crate) fn show_pack_folders(&self) -> bool {
        self.packs_switch() && self.backend.is_real()
    }

    /// Opens the folder picker; picked folders are added and packs switched on.
    pub(crate) fn pick_pack_folders(&mut self, cx: &mut Context<'_, Self>) {
        let rx = cx.prompt_for_paths(gpui::PathPromptOptions {
            files: false,
            directories: true,
            multiple: true,
            prompt: None,
        });
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(paths))) = rx.await else {
                return;
            };
            let _ = this.update(cx, |this, cx| {
                let s = &mut this.settings.sources;
                for p in paths {
                    if !s.pack_folders.contains(&p) {
                        s.pack_folders.push(p);
                    }
                }
                s.driver_packs = !s.pack_folders.is_empty();
                this.settings_changed();
                this.send_pack_folders(cx);
                cx.notify();
            });
        })
        .detach();
    }

    /// Sends the whole pack-folder list to the helper, which asks the person
    /// to approve new folders in its own window and installs only from the
    /// ones it keeps (protocol 4, `SetPackFolders`).
    pub(crate) fn send_pack_folders(&mut self, cx: &mut Context<'_, Self>) {
        let f = self
            .backend
            .set_pack_folders(self.settings.sources.pack_folders.clone());
        cx.spawn(async move |this, cx| {
            let kept = f.await;
            let _ = this.update(cx, |this, cx| {
                this.trusted_packs = match kept {
                    Ok(kept) if this.trusted_packs.is_some() => Some(kept),
                    _ => this.backend.trusted_pack_folders(),
                };
                cx.notify();
            });
        })
        .detach();
    }

    /// The picked pack folders the helper has not approved (it won't install
    /// from them until the person approves them in its window).
    fn untrusted_pack_folders(&self) -> Vec<std::path::PathBuf> {
        self.trusted_packs
            .as_ref()
            .map(|t| self.settings.sources.untrusted_pack_folders(t))
            .unwrap_or_default()
    }

    /// The picked SDIO folders, each with ×, and + to add more.
    fn render_pack_folders(&mut self, cx: &mut Context<'_, Self>) -> impl IntoElement + use<> {
        let t = self.theme;
        let mute = t.p_mute;
        let ink = t.p_ink;
        let x_button =
            |id: (&'static str, usize), glyph: Icon, label: SharedString, f: gpui::FocusHandle| {
                div()
                    .id(id)
                    .role(Role::Button)
                    .aria_label(label)
                    .track_focus(&f)
                    .size(px(28.0))
                    .flex_none()
                    .rounded_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .group("x")
                    .hover(|s| s.bg(t.p_wash))
                    .child(
                        div()
                            .group_hover("x", gpui::Styled::invisible)
                            .child(icon(glyph, 10.0, 1.6, mute)),
                    )
                    .child(
                        div()
                            .absolute()
                            .invisible()
                            .group_hover("x", gpui::Styled::visible)
                            .child(icon(glyph, 10.0, 1.6, ink)),
                    )
            };
        let untrusted = self.untrusted_pack_folders();
        let mut g = div().px(px(14.0)).pt(px(4.0)).pb(px(4.0));
        for (k, path) in self
            .settings
            .sources
            .pack_folders
            .clone()
            .into_iter()
            .enumerate()
        {
            let f = self.focusable(&format!("pack{k}"), cx);
            let shown = path.display().to_string();
            let label: SharedString = format!("Remove {shown}").into();
            // A folder the helper hasn't approved: its drivers are offered
            // but not installed until the person approves it.
            let approve = untrusted.contains(&path).then(|| {
                let fa = self.focusable(&format!("approve{k}"), cx);
                div()
                    .id(("approve", k))
                    .role(Role::Button)
                    .aria_label(SharedString::from(format!("Approve {shown}")))
                    .track_focus(&fa)
                    .flex_none()
                    .h(px(24.0))
                    .px(px(10.0))
                    .rounded(px(12.0))
                    .flex()
                    .items_center()
                    .text_size(px(12.0))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(ink)
                    .bg(t.p_wash)
                    .cursor_pointer()
                    .hover(|s| s.bg(ink).text_color(t.p_onink))
                    .child("Approve")
                    .on_click(cx.listener(|this, _, _, cx| this.send_pack_folders(cx)))
            });
            g =
                g.child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .text_size(px(13.0))
                        .text_color(mute)
                        .min_h(px(32.0))
                        .child(
                            div()
                                .min_w_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .child(shown),
                        )
                        .children(approve)
                        .child(x_button(("unpack", k), Icon::Remove, label, f).on_click(
                            cx.listener(move |this, _, _, cx| {
                                let s = &mut this.settings.sources;
                                s.pack_folders.retain(|p| p != &path);
                                if s.pack_folders.is_empty() {
                                    s.driver_packs = false;
                                }
                                this.settings_changed();
                                this.send_pack_folders(cx);
                                cx.notify();
                            }),
                        )),
                );
        }
        let f = self.focusable("packadd", cx);
        g.child(
            div().flex().justify_end().min_h(px(32.0)).child(
                x_button(("packadd", 0), Icon::Add, "Add a folder".into(), f)
                    .on_click(cx.listener(|this, _, _, cx| this.pick_pack_folders(cx))),
            ),
        )
    }

    // ---------- history ----------

    fn render_history(&mut self, cx: &mut Context<'_, Self>) -> impl IntoElement + use<> {
        let t = self.theme;
        let entries = self.hist_entries();
        if self.hist_open.is_none()
            && let Some(first) = entries.first()
            && matches!(first.dot, Dot::Today | Dot::Rolled)
        {
            self.hist_open = Some(first.key.clone());
        }
        let mut tl = div().relative().py(px(4.0)).flex().flex_col();
        if entries.len() > 1 {
            // An explicit height: GPUI leaves an absolute box sized only by
            // top and bottom insets empty here.
            tl = tl.child(
                div()
                    .absolute()
                    .left(px(27.0))
                    .top(px(26.0))
                    .h(px(self.timeline_h(&entries) - 52.0))
                    .w(px(1.5))
                    .bg(t.p_line),
            );
        }
        for (n, e) in entries.into_iter().enumerate() {
            let open = self.hist_open.as_ref() == Some(&e.key);
            let ask = self.hist_ask.as_ref() == Some(&e.key);
            let f = self.focusable(&format!("ev{n}"), cx);
            let key = e.key.clone();
            let head = div()
                .id(("evh", n))
                .role(Role::Button)
                .aria_label(format!("{}, {}", e.date, e.summary))
                .aria_expanded(open)
                .track_focus(&f)
                .flex()
                .items_center()
                .w_full()
                .min_h(px(48.0))
                .pl(px(8.0))
                .pr(px(14.0))
                .rounded(px(14.0))
                .cursor_pointer()
                .hover(|s| s.bg(t.p_wash))
                .child(
                    div()
                        .w(px(30.0))
                        .flex()
                        .justify_center()
                        .child(dot(e.dot, &t)),
                )
                .child(
                    div()
                        .w(px(64.0))
                        .text_size(px(12.0))
                        .text_color(t.p_mute)
                        .child(e.date.clone()),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_size(px(14.0))
                        .font_weight(FontWeight::MEDIUM)
                        .truncate()
                        .child(e.summary.clone()),
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.hist_open = if this.hist_open.as_ref() == Some(&key) {
                        None
                    } else {
                        Some(key.clone())
                    };
                    this.hist_ask = None;
                    cx.notify();
                }));
            let mut li = div().flex().flex_col().child(head);
            if open {
                let mut body = div()
                    .flex()
                    .flex_col()
                    .pt(px(2.0))
                    .pr(px(14.0))
                    .pb(px(12.0))
                    .pl(px(102.0));
                if !e.items.is_empty() {
                    let mut chgs = div()
                        .id(("chgs", n))
                        .max_h(px(226.0))
                        .overflow_y_scroll()
                        .flex()
                        .flex_col();
                    for (name, from, to) in &e.items {
                        chgs = chgs.child(
                            div()
                                .py(px(4.0))
                                .child(
                                    div()
                                        .text_size(px(13.0))
                                        .line_height(px(16.0))
                                        .child(name.clone()),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(6.0))
                                        .text_size(px(12.0))
                                        .line_height(px(15.0))
                                        .text_color(t.p_mute)
                                        .child(from.clone())
                                        .child(icon(Icon::Arrow, 11.0, 1.6, t.p_mute))
                                        .child(to.clone()),
                                ),
                        );
                    }
                    body = body.child(chgs);
                }
                if let Some((_, note)) = self.hist_note.as_ref().filter(|(k, _)| *k == e.key) {
                    // Why a rollback did not happen (the helper's words, e.g.
                    // what Windows has now); the button stays as it was.
                    body = body.child(
                        div()
                            .pt(px(6.0))
                            .text_size(px(12.0))
                            .line_height(px(16.0))
                            .text_color(t.red)
                            .child(note.clone()),
                    );
                }
                if let Some(b) = e.button {
                    body = body.child(self.hist_button(n, &e, b, ask, cx));
                }
                li = li.child(body);
            }
            tl = tl.child(li);
        }
        div()
            .id("history")
            .size_full()
            .overflow_y_scroll()
            .track_scroll(&self.panel_scroll)
            .px(px(10.0))
            .py(px(12.0))
            .child(tl)
    }

    /// The timeline's height: 4 px padding, 48 px per entry head, and the
    /// open entry's body (39 px per change, capped at 226, the button, and
    /// 2 + 12 px padding).
    fn timeline_h(&self, entries: &[HistEntry]) -> f32 {
        #[allow(clippy::cast_precision_loss, reason = "small counts")]
        let body: f32 = entries
            .iter()
            .filter(|x| self.hist_open.as_ref() == Some(&x.key))
            .map(|x| {
                // A note wraps at about 40 characters a line.
                let note = self
                    .hist_note
                    .as_ref()
                    .filter(|(k, _)| *k == x.key)
                    .map_or(0.0, |(_, n)| {
                        6.0 + 16.0 * n.chars().count().div_ceil(40) as f32
                    });
                2.0 + (x.items.len() as f32 * 39.0).min(226.0)
                    + note
                    + if x.button.is_some() { 42.0 } else { 0.0 }
                    + 12.0
            })
            .sum();
        #[allow(clippy::cast_precision_loss, reason = "small counts")]
        let heads = 48.0 * entries.len() as f32;
        8.0 + heads + body
    }

    fn hist_button(
        &mut self,
        n: usize,
        e: &HistEntry,
        b: HistButton,
        ask: bool,
        cx: &mut Context<'_, Self>,
    ) -> impl IntoElement + use<> {
        let t = self.theme;
        let word = match b {
            HistButton::Undo => "Undo".to_owned(),
            HistButton::Restore if ask => "Restore every driver?".to_owned(),
            HistButton::Restore => "Restore".to_owned(),
            HistButton::Roll { n, .. } if ask => {
                format!("Roll back {n} driver{}?", if n == 1 { "" } else { "s" })
            }
            HistButton::Roll { .. } => "Roll back".to_owned(),
        };
        let quiet = b == HistButton::Undo;
        let (bg, fg) = if ask {
            (t.amber, t.onamber)
        } else if quiet {
            (alpha(t.plate, 0.0), t.p_ink)
        } else {
            (t.p_ink, t.p_onink)
        };
        let f = self.focusable(&format!("pill{n}"), cx);
        let key = e.key.clone();
        let date = e.date.clone();
        let busy = self.hist_busy || !self.helper_free();
        div()
            .id(("pill", n))
            .role(Role::Button)
            .aria_label(word.clone())
            .track_focus(&f)
            .self_start()
            .mt(px(10.0))
            .h(px(32.0))
            .px(px(16.0))
            .rounded(px(16.0))
            .bg(bg)
            .text_color(fg)
            .when(quiet, |e| e.shadow(vec![ring(t.pend, 1.5)]))
            .text_size(px(12.0))
            .font_weight(FontWeight::SEMIBOLD)
            .flex()
            .items_center()
            .w_auto()
            .max_w_full()
            .flex_none()
            .self_start()
            .cursor_pointer()
            .opacity(if busy { 0.5 } else { 1.0 })
            .child(word)
            .on_click(cx.listener(move |this, _, _, cx| {
                if this.hist_busy || !this.helper_free() {
                    return;
                }
                this.sync();
                match b {
                    HistButton::Roll { today: true, .. } => {
                        this.open_panel(None, None);
                        this.undo(cx);
                    }
                    HistButton::Undo => this.roll_back(&key, "Rollback undone".into(), cx),
                    _ if this.hist_ask.as_ref() != Some(&key) => {
                        this.hist_ask = Some(key.clone());
                        this.at(5.0, Timer::AskExpire);
                    }
                    _ => {
                        let said = format!("Rolled back to {date}");
                        this.roll_back(&key, said, cx);
                    }
                }
                cx.notify();
            }))
    }

    // ---------- list ----------

    #[allow(clippy::too_many_lines, reason = "one tree, as specified")]
    fn render_list(
        &mut self,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) -> impl IntoElement + use<> {
        let _ = window;
        self.sync_list_cats();
        let t = self.theme;
        let m = &self.m;
        let can_add = matches!(m.mode, Mode::Results | Mode::Working);
        let verb = if m.mode == Mode::Working {
            "Add"
        } else {
            "Install"
        };
        let all: Vec<usize> = m.ring.order().collect();
        let left = all.iter().filter(|&&i| m.drivers[i].st != St::Done).count();
        let pend = m.pend_in(&all);
        let sk = m.skip_in(&all);
        let head_text = if m.mode == Mode::Working {
            if self.eta_shown.is_empty() {
                "\u{2013}".to_owned()
            } else {
                self.eta_shown.clone()
            }
        } else {
            left.to_string()
        };
        let all_label = format!(
            "{verb} {pend} driver{}{}",
            if pend == 1 { "" } else { "s" },
            if sk > 0 {
                format!(", {sk} skipped")
            } else {
                String::new()
            }
        );
        let all_word = format!(
            "{verb} {}",
            if sk > 0 {
                pend.to_string()
            } else {
                "all".into()
            }
        );
        let head = div()
            .flex()
            .flex_none()
            .items_center()
            .justify_between()
            .gap(px(12.0))
            .h(px(54.0))
            .pl(px(14.0))
            .pr(px(4.0))
            // GPUI clips to rectangles only, so the header can't be cut by the
            // plate's 26 px corner as in CSS: round its own top corners to
            // follow the curve (inset 10 px: 26 - 10).
            .rounded_t(px(16.0))
            .bg(t.plate)
            .shadow(vec![shadow(t.p_line, 0.0, 1.0, 0.0)])
            .child(
                crate::dial::tracked(&head_text, 22.0, -0.02)
                    .font_family(fonts::NUM_TEXT)
                    .font_weight(FontWeight::MEDIUM)
                    .text_size(px(22.0)),
            )
            .when(pend > 0 && can_add, |e| {
                e.child(
                    div()
                        .id("lall")
                        .role(Role::Button)
                        .aria_label(all_label)
                        .track_focus(&self.focus.list_all)
                        .h(px(34.0))
                        .px(px(16.0))
                        .rounded(px(17.0))
                        .bg(t.p_ink)
                        .text_color(t.p_onink)
                        .text_size(px(13.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .flex()
                        .items_center()
                        .whitespace_nowrap()
                        .cursor_pointer()
                        .child(all_word)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let ids: Vec<usize> = this.m.ring.order().collect();
                            this.list_install(&ids, cx);
                        })),
                )
            });
        let rows = self.list_rows();
        let focus_row = self
            .list_focus
            .filter(|k| rows.contains(k))
            .or(rows.first().copied());
        let tree_focused = self.focus.list_tree.is_focused(window) && self.keyboard(window);
        let mut tree = div()
            .id("tree")
            .role(Role::Tree)
            .aria_label("Drivers. Space skips or includes, Enter installs")
            .track_focus(&self.focus.list_tree)
            .on_key_down(cx.listener(|this, ev, _, cx| this.key_list(ev, cx)))
            .pt(px(6.0))
            .flex()
            .flex_col();
        let cats = self.list_cats();
        for (j, k) in rows.iter().enumerate() {
            let focused = Some(*k) == focus_row;
            let el = match *k {
                ListKey::Cat(c) => self
                    .cat_row(j, c, can_add, verb, focused, tree_focused, cx)
                    .into_any_element(),
                ListKey::Drv(i) => self
                    .driver_row(j, i, cats, focused, tree_focused, cx)
                    .into_any_element(),
            };
            tree = tree.child(el);
        }
        div()
            .size_full()
            .flex()
            .flex_col()
            .px(px(10.0))
            .pb(px(10.0))
            .child(head)
            .child(
                div()
                    .id("listscroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .track_scroll(&self.list_scroll)
                    .child(tree),
            )
    }

    #[allow(clippy::too_many_arguments, reason = "row state")]
    fn cat_row(
        &self,
        j: usize,
        c: detent_core::Category,
        can_add: bool,
        verb: &'static str,
        focused: bool,
        tree_focused: bool,
        cx: &mut Context<'_, Self>,
    ) -> impl IntoElement + use<> {
        let t = self.theme;
        let m = &self.m;
        let ids = self.list_ids(ListKey::Cat(c));
        let open = self.list_open.contains(&c);
        let p = m.pend_in(&ids);
        let sk = m.skip_in(&ids);
        let can: Vec<usize> = ids.iter().copied().filter(|&i| m.skippable(i)).collect();
        let all_sk = !can.is_empty() && can.iter().all(|&i| m.is_skip(i));
        let mix = sk > 0 && !all_sk;
        let bad = ids
            .iter()
            .filter(|&&i| m.drivers[i].st == St::Failed)
            .count();
        let rs = m.needs_restart
            && matches!(m.mode, Mode::Restart | Mode::Error)
            && ids
                .iter()
                .any(|&i| m.drivers[i].reboot_required && m.drivers[i].st == St::Done);
        let waiting: Vec<usize> = m
            .queue
            .iter()
            .copied()
            .filter(|&q| Some(q) != m.active)
            .collect();
        let right: AnyElement = if p > 0 && can_add {
            let ids2 = ids.clone();
            div()
                .id(("lin", j))
                .flex_none()
                .h(px(28.0))
                .px(px(12.0))
                .mr(px(2.0))
                .rounded(px(14.0))
                .shadow(vec![ring(t.pend, 1.5)])
                .text_size(px(12.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.p_ink)
                .flex()
                .items_center()
                .whitespace_nowrap()
                .cursor_pointer()
                .hover(move |s| s.bg(t.p_ink).text_color(t.p_onink).shadow(Vec::new()))
                .child(format!("{verb} {p}"))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.list_install(&ids2, cx);
                    cx.stop_propagation();
                }))
                .into_any_element()
        } else if m.active.is_some_and(|a| ids.contains(&a)) {
            status_disc(26.0, Status::Active, &t).into_any_element()
        } else if ids.iter().any(|i| waiting.contains(i)) {
            status_disc(26.0, Status::Wait, &t).into_any_element()
        } else if bad == 0
            && ids.iter().any(|&i| m.drivers[i].st == St::Done)
            && ids
                .iter()
                .all(|&i| m.drivers[i].st == St::Done || m.is_skip(i))
        {
            status_disc(26.0, Status::Done, &t).into_any_element()
        } else {
            div().into_any_element()
        };
        let count_shown = !(p > 0 && can_add && p == ids.len());
        let checked = if can.is_empty() {
            None
        } else if all_sk {
            Some(Toggled::False)
        } else if mix {
            Some(Toggled::Mixed)
        } else {
            Some(Toggled::True)
        };
        let name = c.label();
        let al = format!(
            "{name}, {} driver{}{}{}{}{}",
            ids.len(),
            if ids.len() == 1 { "" } else { "s" },
            if sk > 0 {
                format!(", {sk} skipped")
            } else {
                String::new()
            },
            if bad > 0 {
                format!(", {bad} failed")
            } else {
                String::new()
            },
            if rs { ", needs a restart" } else { "" },
            if p > 0 && can_add {
                format!(". Enter: {} {p}", verb.to_lowercase())
            } else {
                String::new()
            }
        );
        let mark_state = if all_sk {
            MarkState::Off
        } else if mix {
            MarkState::Mixed
        } else {
            MarkState::On
        };
        #[allow(clippy::cast_possible_truncation, reason = "a fraction")]
        let chev = if open { 1.0 } else { 0.0 };
        let key = ListKey::Cat(c);
        div()
            .id(("lcat", j))
            .role(Role::TreeItem)
            .aria_level(1)
            .aria_expanded(open)
            .aria_label(al)
            .when_some(checked, gpui::StatefulInteractiveElement::aria_toggled)
            .when(
                focused,
                gpui::StatefulInteractiveElement::aria_active_descendant,
            )
            .flex()
            .items_center()
            .gap(px(6.0))
            .min_h(px(46.0))
            .pl(px(6.0))
            .pr(px(4.0))
            .rounded(px(12.0))
            .text_size(px(14.0))
            .cursor_pointer()
            .hover(|s| s.bg(t.p_wash))
            .when(focused && tree_focused, |e| {
                e.border_2().border_color(t.p_ink)
            })
            .child(chevron(chev, 16.0, 1.8, t.p_mute))
            .child(self.mark(("mkc", j), key, mark_state, !can.is_empty(), cx))
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .whitespace_nowrap()
                    .when(all_sk, |e| e.line_through().text_color(t.p_mute))
                    .child(name),
            )
            .when(count_shown, |e| {
                e.child(
                    div()
                        .ml(px(2.0))
                        .text_size(px(12.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(t.p_mute)
                        .child(ids.len().to_string()),
                )
            })
            .when(bad > 0, |e| e.child(flag(true, &t)))
            .when(bad == 0 && rs, |e| e.child(flag(false, &t)))
            .child(div().flex_1())
            .child(right)
            .on_click(cx.listener(move |this, _, _, cx| {
                let on = !this.list_open.contains(&c);
                this.set_open(c, on);
                this.list_focus = Some(ListKey::Cat(c));
                cx.notify();
            }))
    }

    #[allow(clippy::too_many_arguments, reason = "row state")]
    fn driver_row(
        &self,
        j: usize,
        i: usize,
        kid: bool,
        focused: bool,
        tree_focused: bool,
        cx: &mut Context<'_, Self>,
    ) -> impl IntoElement + use<> {
        let t = self.theme;
        let m = &self.m;
        let d = &m.drivers[i];
        let waiting: Vec<usize> = m
            .queue
            .iter()
            .copied()
            .filter(|&q| Some(q) != m.active)
            .collect();
        let w = waiting.iter().position(|&q| q == i);
        let sk = m.is_skip(i);
        let can = m.skippable(i);
        let status = if d.st == St::Done {
            Status::Done
        } else if d.st == St::Failed {
            Status::Failed
        } else if sk {
            Status::Hidden
        } else if m.active == Some(i) {
            Status::Active
        } else if let Some(n) = w.filter(|&n| n < 3 && !m.all_mode) {
            Status::Num(n + 1)
        } else if w.is_some() {
            Status::Wait
        } else {
            Status::Install
        };
        let size = geom::fmt_size(d.size_bytes());
        let line2: AnyElement = if d.st == St::Failed {
            div()
                .text_color(t.red)
                .truncate()
                .child(self.m.fail_line(i))
                .into_any_element()
        } else {
            div()
                .flex()
                .items_center()
                .gap(px(5.0))
                .when(sk, |e| e.opacity(0.75))
                .child(match &d.from {
                    Some(f) => div().child(f.clone()).into_any_element(),
                    None => icon(Icon::Nil, 11.0, 1.6, t.p_mute).into_any_element(),
                })
                .child(icon(Icon::Arrow, 11.0, 1.6, t.p_mute))
                .child(d.to.clone())
                .when(!size.is_empty(), |e| {
                    e.child(div().ml(px(8.0)).child(size.clone()))
                })
                .when(sk && d.left_out.is_some(), |e| {
                    e.child(div().ml(px(8.0)).child("skipped by default"))
                })
                .into_any_element()
        };
        let sw = m.state_words(i);
        let who = if d.members.len() > 1 {
            format!("{}, {} devices", d.base_name, d.members.len())
        } else if d.base_name != d.raw_device_name {
            format!("{} ({})", d.base_name, d.raw_device_name)
        } else {
            d.base_name.clone()
        };
        let al = format!(
            "{who}, {}{}{}{}",
            match &d.from {
                Some(f) => format!("{f} to {}", d.to),
                None => format!("missing, {}", d.to),
            },
            if size.is_empty() {
                String::new()
            } else {
                format!(", {size}")
            },
            if sk {
                d.left_out
                    .map(|lo| format!(", {}", lo.short_reason()))
                    .unwrap_or_default()
            } else {
                String::new()
            },
            if sw.is_empty() {
                String::new()
            } else {
                format!(", {sw}")
            }
        );
        let tip_text: Option<String> = if d.st == St::Failed {
            d.fail_note.clone()
        } else if sk && let Some(lo) = d.left_out {
            let mut msg = lo.detail_reason().to_owned();
            if d.base_name != d.raw_device_name {
                msg.push_str(&format!(" (Windows name: {})", d.raw_device_name));
            }
            Some(msg)
        } else if d.base_name != d.raw_device_name {
            Some(format!("Shown in Windows as {}", d.raw_device_name))
        } else {
            None
        };
        let enabled = m.actionable(i);
        let row_el = div()
            .id(("lrow", j))
            .role(Role::TreeItem)
            .aria_level(if kid { 2 } else { 1 })
            .aria_label(al)
            .when(can, |e| {
                e.aria_toggled(if sk { Toggled::False } else { Toggled::True })
            })
            .when(
                focused,
                gpui::StatefulInteractiveElement::aria_active_descendant,
            )
            .flex()
            .items_center()
            .gap(px(6.0))
            .min_h(px(46.0))
            .pt(px(5.0))
            .pb(px(5.0))
            .pr(px(4.0))
            .pl(px(if kid { 28.0 } else { 6.0 }))
            .rounded(px(12.0))
            .hover(|s| s.bg(t.p_wash))
            .when(focused && tree_focused, |e| {
                e.border_2().border_color(t.p_ink)
            })
            .child(self.mark(
                ("mkd", j),
                ListKey::Drv(i),
                if sk { MarkState::Off } else { MarkState::On },
                can,
                cx,
            ))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(
                        div()
                            .text_size(px(13.5))
                            .line_height(px(18.0))
                            .font_weight(FontWeight::MEDIUM)
                            .truncate()
                            .when(sk, |e| e.line_through().text_color(t.p_mute))
                            .child(d.name.clone()),
                    )
                    .child(
                        div()
                            .text_size(px(12.0))
                            .line_height(px(16.0))
                            .text_color(t.p_mute)
                            .whitespace_nowrap()
                            .child(line2),
                    ),
            )
            .child(
                status_disc(32.0, status, &t)
                    .id(("lact", j))
                    .when(
                        enabled
                            && !matches!(status, Status::Active | Status::Done | Status::Hidden),
                        gpui::Styled::cursor_pointer,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.list_focus = Some(ListKey::Drv(i));
                        this.row_action(i, cx);
                        cx.stop_propagation();
                    })),
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.list_focus = Some(ListKey::Drv(i));
                cx.notify();
            }));
        if let Some(tip) = tip_text {
            explain_text(row_el, SharedString::from(tip), &t)
        } else {
            row_el
        }
    }

    fn mark(
        &self,
        id: (&'static str, usize),
        key: ListKey,
        state: MarkState,
        visible: bool,
        cx: &mut Context<'_, Self>,
    ) -> impl IntoElement + use<> {
        let t = self.theme;
        let box_c = if state == MarkState::Off {
            t.pend
        } else {
            t.p_line
        };
        let gid: SharedString = format!("{}{}", id.0, id.1).into();
        let g2 = gid.clone();
        let glyph = |c: Hsla| match state {
            MarkState::On => icon(Icon::MarkTick, 12.0, 2.2, c).into_any_element(),
            MarkState::Mixed => icon(Icon::MarkDash, 12.0, 2.2, c).into_any_element(),
            MarkState::Off => div().into_any_element(),
        };
        div()
            .id(id)
            .flex_none()
            .size(px(28.0))
            .rounded(px(8.0))
            .flex()
            .items_center()
            .justify_center()
            .when(!visible, gpui::Styled::invisible)
            .when(visible, gpui::Styled::cursor_pointer)
            .group(gid)
            .child(
                div()
                    .relative()
                    .size(px(16.0))
                    .rounded(px(5.0))
                    .shadow(vec![ring(box_c, 1.5)])
                    .group_hover(g2.clone(), move |s| s.shadow(vec![ring(t.p_ink, 1.5)]))
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(
                        div()
                            .group_hover(g2.clone(), gpui::Styled::invisible)
                            .child(glyph(t.p_mute)),
                    )
                    .child(
                        div()
                            .absolute()
                            .invisible()
                            .group_hover(g2, gpui::Styled::visible)
                            .child(glyph(t.p_ink)),
                    ),
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                if visible {
                    this.list_toggle(key, cx);
                }
                cx.stop_propagation();
            }))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MarkState {
    On,
    Off,
    Mixed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Install,
    Num(usize),
    Wait,
    Active,
    Done,
    Failed,
    Hidden,
}

fn status_disc(size: f32, s: Status, t: &Theme) -> Div {
    let base = div()
        .flex_none()
        .size(px(size))
        .rounded_full()
        .flex()
        .items_center()
        .justify_center();
    let g = 14.0;
    match s {
        Status::Install => {
            base.shadow(vec![ring(t.pend, 1.5)])
                .child(icon(Icon::DownS, g, 2.0, t.p_ink))
        }
        Status::Num(n) => base
            .bg(t.amber)
            .text_color(t.onamber)
            .font_family(fonts::NUM)
            .font_weight(FontWeight::SEMIBOLD)
            .text_size(px(if size < 30.0 { 12.0 } else { 13.0 }))
            .child(n.to_string()),
        Status::Wait => base.bg(t.p_ink).child(icon(Icon::DownS, g, 2.0, t.p_onink)),
        Status::Active => base
            .shadow(vec![ring(t.ok, 2.0)])
            .child(div().size(px(10.0)).rounded_full().bg(t.ok)),
        Status::Done => base.child(icon(Icon::MarkTick, g, 2.0 * 12.0 / 14.0, t.ok)),
        Status::Failed => {
            base.shadow(vec![ring(t.red, 1.5)])
                .child(icon(Icon::Bang, g, 2.0, t.red))
        }
        Status::Hidden => base.invisible(),
    }
}

fn flag(bad: bool, t: &Theme) -> impl IntoElement + use<> {
    div()
        .flex_none()
        .size(px(16.0))
        .ml(px(4.0))
        .rounded_full()
        .bg(if bad { t.red } else { t.amber })
        .flex()
        .items_center()
        .justify_center()
        .child(icon(
            if bad { Icon::Bang } else { Icon::PowerS },
            11.0,
            2.4,
            if bad { t.onbad } else { t.onamber },
        ))
}

fn dot(kind: Dot, t: &Theme) -> impl IntoElement + use<> {
    let base = div().size(px(11.0)).relative();
    match kind {
        Dot::Plain => base
            .rounded_full()
            .bg(t.plate)
            .shadow(vec![ring(t.p_mute, 2.0)]),
        Dot::Today => base
            .rounded_full()
            .bg(t.ok)
            .shadow(vec![shadow(t.plate, 0.0, 0.0, 3.0)]),
        Dot::Rolled => base
            .rounded_full()
            .bg(t.amber)
            .shadow(vec![shadow(t.plate, 0.0, 0.0, 3.0)]),
        Dot::Backup => base
            .rounded(px(3.0))
            .bg(t.plate)
            .shadow(vec![ring(t.p_mute, 2.0), shadow(t.plate, 0.0, 0.0, 3.0)]),
    }
}

/// The driver server's Settings row and switch (SPEC §7).
const SERVER_ROW: &str = "Driver server";
const NOTIFY_SWITCH: &str = "Notify me about new drivers";

/// A driver-server error as one short line (it may quote the server).
pub(crate) fn note(e: &str) -> String {
    detent_core::UntrustedText::new(e).as_str().to_owned()
}

/// What a setting does, in a sentence or two; `None` where the name says it.
fn explanation(name: &str) -> Option<&'static str> {
    Some(match name {
        "Restore point" => "Makes a Windows restore point before installing, so you can go back.",
        "Driver packs" => {
            "Also searches driver packs you downloaded yourself, for a PC without \
             internet. Detent already searches the same packs online."
        }
        SERVER_ROW => {
            "Gets drivers from a server you run, for several PCs. Optional: Detent \
             works without one."
        }
        NOTIFY_SWITCH => {
            "Checks your driver server at sign-in and every 4 hours, and tells you \
             when something is new. Never installs by itself."
        }
        "Auto-update app" => "Updates Detent itself, never your drivers.",
        "Back up drivers" => "Saves a copy of the drivers installed now.",
        "Restore backup" => "Opens the newest backup in History.",
        _ => return None,
    })
}

/// Shows [`explanation`] on hover, and gives it to screen readers.
fn explain(e: Stateful<Div>, name: &str, t: &Theme) -> Stateful<Div> {
    let Some(text) = explanation(name) else {
        return e;
    };
    explain_text(e, SharedString::from(text), t)
}

/// Shows `text` in a Bone tooltip card on hover, and gives it to screen readers.
pub(crate) fn explain_text(e: Stateful<Div>, text: SharedString, t: &Theme) -> Stateful<Div> {
    let (bg, ink, shadow) = (t.plate, t.p_ink, t.tip_shadow());
    let tip = text.clone();
    e.aria_description(text).tooltip(move |_, cx| {
        let shadow = shadow.clone();
        let text = tip.clone();
        cx.new(|_| Explain {
            text,
            bg,
            ink,
            shadow,
        })
        .into()
    })
}

/// The card [`explain`] shows.
struct Explain {
    text: SharedString,
    bg: Hsla,
    ink: Hsla,
    shadow: Vec<gpui::BoxShadow>,
}

impl gpui::Render for Explain {
    fn render(&mut self, _: &mut Window, _: &mut Context<'_, Self>) -> impl IntoElement {
        div()
            .font_family(fonts::TEXT)
            .max_w(px(280.0))
            .px(px(12.0))
            .py(px(8.0))
            .rounded(px(9.0))
            .bg(self.bg)
            .shadow(self.shadow.clone())
            .text_size(px(12.0))
            .line_height(px(17.0))
            .text_color(self.ink)
            .child(self.text.clone())
    }
}

fn row(id: &'static str, t: &Theme) -> Stateful<Div> {
    div()
        .id(id)
        .flex()
        .items_center()
        .justify_between()
        .gap(px(16.0))
        .w_full()
        .min_h(px(46.0))
        .px(px(14.0))
        .rounded(px(14.0))
        .text_size(px(14.0))
        .cursor_pointer()
        .hover(|s| s.bg(t.p_wash))
}

fn pill_btn(id: &'static str, t: &Theme) -> Stateful<Div> {
    div()
        .id(id)
        .flex_1()
        .h(px(38.0))
        .rounded(px(19.0))
        .bg(t.p_wash)
        .text_size(px(13.0))
        .flex()
        .items_center()
        .justify_center()
        .gap(px(6.0))
        .cursor_pointer()
        .hover(|s| s.bg(gpui::hsla(0.0, 0.0, 0.5, 0.2)))
}

/// A switch; `flip` is how far its last flip has got (slide, colour), 1 at
/// rest.
fn switch(on: bool, flip: (f32, f32), t: &Theme) -> impl IntoElement + use<> {
    let (slide, tint) = flip;
    let (from, to) = if on { (t.pend, t.ok) } else { (t.ok, t.pend) };
    div()
        .flex_none()
        .relative()
        .w(px(36.0))
        .h(px(20.0))
        .rounded(px(10.0))
        .bg(crate::theme::mix(from, to, tint))
        .child(
            div()
                .absolute()
                .top(px(3.0))
                .left(px(if on {
                    3.0 + 16.0 * slide
                } else {
                    19.0 - 16.0 * slide
                }))
                .size(px(14.0))
                .rounded_full()
                .bg(t.plate)
                // CSS `0 1px 2px` (GPUI's blur radius is a sigma: half).
                .shadow(vec![gpui::BoxShadow {
                    blur_radius: px(1.0),
                    ..shadow(gpui::hsla(0.0, 0.0, 0.0, 0.25), 0.0, 1.0, 0.0)
                }]),
        )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use detent_core::{
        InstalledDriver, SignerClass, UntrustedText,
        ids::{CandidateId, DeviceInstanceId},
        journal::BatchItem,
    };

    use super::*;

    fn item(after: Option<&str>, outcome: ItemOutcome) -> BatchItem {
        let drv = |v: &str| InstalledDriver {
            inf_name: "oem1.inf".into(),
            provider: String::new(),
            version: v.parse().ok(),
            date: None,
            signer: SignerClass::Whql,
            match_rank: None,
        };
        BatchItem {
            device: DeviceInstanceId::new(r"PCI\X").unwrap(),
            device_name: UntrustedText::new("X"),
            candidate: CandidateId::new("wu:x").unwrap(),
            before: Some(drv("1.0.0.0")),
            after: after.map(drv),
            outcome,
            extension: None,
        }
    }

    #[test]
    fn a_pending_restart_install_is_not_no_driver() {
        let pending = ItemOutcome::Installed {
            reboot_required: true,
        };
        assert_eq!(
            installed_words(&item(None, pending.clone())),
            "after restart"
        );
        assert_eq!(installed_words(&item(Some("2.0.0.0"), pending)), "2.0");
        let done = ItemOutcome::Installed {
            reboot_required: false,
        };
        assert_eq!(installed_words(&item(None, done)), "\u{2013}");
    }
}
