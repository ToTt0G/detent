//! The stage: the plate, everything painted on the dial (SPEC §5.3: arcs,
//! ticks, marks, leaders, scan progress, seal and echo), the knob, the name
//! labels, the slot and the undo bead, plus the invisible keyboard stand-ins
//! of the ring.
//!
//! Painting is a straight port of the prototype's `draw()` / `drawDriver()`:
//! a [`Scene`] snapshot is taken in render and painted by one canvas.

use std::f32::consts::TAU;

use gpui::{
    AnyElement, Context, Div, FontWeight, Hsla, InteractiveElement, IntoElement, MouseButton,
    ParentElement, Role, SharedString, StatefulInteractiveElement, Styled, Window, canvas, div,
    point, prelude::FluentBuilder, px,
};

use crate::{
    anim::ArcAnim,
    app::DetentApp,
    fonts,
    geom::{self, D2R, Dims, Glyph, Key, Level, Side},
    icons::{Icon, icon},
    model::{Face, Mode, St},
    paint::{Painter, measure},
    theme::{Theme, alpha, mix, ring},
};

/// The waiting line's share of the rim thickness.
const THIN: f32 = 0.44;

/// How one driver's arc is drawn.
#[derive(Debug, Clone, Copy)]
struct ArcDraw {
    a: ArcAnim,
    skip: bool,
    failed: bool,
    done: bool,
    missing: bool,
    queued: bool,
    restart: bool,
}

/// A mark at `rq`.
#[derive(Debug, Clone, Copy)]
enum Mark {
    Bang(f32, f32),
    Power(f32, f32),
    Num(f32, f32, usize),
}

/// A leader line.
#[derive(Debug, Clone, Copy)]
struct Leader {
    m: f32,
    hot: bool,
    end: (f32, f32),
    vis: f32,
}

/// Everything the canvas paints, captured in render.
#[derive(Debug, Clone)]
struct Scene {
    dims: Dims,
    t: Theme,
    ra: f32,
    reduce: bool,
    now: f64,
    pulse: f32,
    arcs: Vec<Option<ArcDraw>>,
    groups: Vec<Vec<usize>>,
    whole_skip: Vec<Option<f32>>,
    tick_groups: bool,
    seal: f32,
    sealed: bool,
    scan: Option<(f32, f32, bool)>,
    leaders: Vec<Leader>,
    seeker: Option<(f32, f32)>,
    ring_full: f32,
    echo: Option<f32>,
    focus: Option<(f32, f32)>,
    marks: Vec<(Mark, f32)>,
    disc: Option<(f32, f32, Glyph)>,
}

impl DetentApp {
    fn scene(&self) -> Scene {
        let m = &self.m;
        let d = self.dims;
        let h = self.hot();
        let qset: Vec<usize> = m.queue.clone();
        let arcs = (0..m.n())
            .map(|i| {
                let a = *self.arcs.get(i)?;
                let dr = &m.drivers[i];
                Some(ArcDraw {
                    a,
                    skip: m.is_skip(i),
                    failed: dr.st == St::Failed,
                    done: dr.st == St::Done,
                    missing: dr.from.is_none(),
                    queued: qset.contains(&i) || m.active == Some(i),
                    restart: m.restart_mark(i),
                })
            })
            .collect::<Vec<_>>();
        let groups = m.ring.groups.clone();
        let grouped = self.level == Level::Groups && m.zoom.is_none();
        let whole_skip = groups
            .iter()
            .enumerate()
            .map(|(gi, g)| {
                (grouped && !g.is_empty() && g.iter().all(|&i| m.is_skip(i)))
                    .then(|| if h == Some(Key::Group(gi)) { 1.0 } else { 0.0 })
            })
            .collect();
        let live = m.n() > 0;
        let sealed = live
            && self.seal > 0.985
            && (0..m.n()).all(|i| {
                m.drivers[i].st == St::Done
                    && self
                        .arcs
                        .get(i)
                        .is_some_and(|a| a.fv > 0.995 && a.e - a.s > 0.0)
            })
            && {
                let order: Vec<usize> = m.ring.order().collect();
                match (order.first(), order.last()) {
                    (Some(&f), Some(&l)) => (self.arcs[l].e - self.arcs[f].s - 360.0).abs() < 1.5,
                    _ => false,
                }
            };
        let scan = (self.scan_a > 0.01).then_some((self.scan_p, self.scan_a, self.scan_indet));
        let leaders = self
            .lab_pos
            .iter()
            .filter_map(|p| {
                let vis = self.labels.get(&p.key).map_or(0.0, |l| l.vis);
                if vis < 0.01 {
                    return None;
                }
                let m = self.shown_mid(p.key)?;
                Some(Leader {
                    m,
                    hot: Some(p.key) == h,
                    end: (p.x - DetentApp::side_sign(p.side) * 8.0, p.y),
                    vis,
                })
            })
            .collect();
        #[allow(clippy::cast_possible_truncation, reason = "a fraction")]
        let echo = self.echo_at.map(|e| ((self.now - e) / 0.9) as f32);
        let focus = self
            .focus_key
            .filter(|_| self.panel.is_none())
            .and_then(|k| match k {
                Key::Back => self.rest.stub,
                Key::Group(g) => {
                    let ids = m.ring.groups.get(g)?;
                    Some((
                        self.arcs.get(*ids.first()?)?.s,
                        self.arcs.get(*ids.last()?)?.e,
                    ))
                }
                Key::Driver(i) => self.arcs.get(i).map(|a| (a.s, a.e)),
                Key::More(_) => None,
            });
        let (marks, disc) = self.marks(h);
        #[allow(clippy::cast_possible_truncation, reason = "seconds")]
        let t = (self.now - self.restart_at) as f32;
        let pulse = if !self.reduce && t < 2.1 {
            0.62 + 0.38 * (t * TAU / 1.05).cos()
        } else {
            1.0
        };
        Scene {
            dims: d,
            t: self.theme,
            ra: self.ring_alpha,
            reduce: self.reduce,
            now: self.now,
            pulse,
            arcs,
            groups,
            whole_skip,
            tick_groups: true,
            seal: self.seal,
            sealed,
            scan,
            leaders,
            seeker: self.seeker.map(|s| (s.a, s.size)),
            ring_full: self.ring_full,
            echo,
            focus,
            marks,
            disc,
        }
    }

    /// Queue numbers, failure and restart flags, and the hover disc.
    #[allow(clippy::type_complexity, reason = "local")]
    fn marks(&self, h: Option<Key>) -> (Vec<(Mark, f32)>, Option<(f32, f32, Glyph)>) {
        let m = &self.m;
        let d = &self.dims;
        let rq = d.rq();
        let keys = self.ring_keys();
        let mut out = Vec::new();
        let restart_mode = m.needs_restart && matches!(m.mode, Mode::Restart | Mode::Error);
        if self.level == Level::Drivers || m.zoom.is_some() {
            let waiting: Vec<usize> = if m.all_mode {
                Vec::new()
            } else {
                m.queue
                    .iter()
                    .copied()
                    .filter(|&q| Some(q) != m.active)
                    .take(3)
                    .collect()
            };
            for &k in &keys {
                let Key::Driver(i) = k else { continue };
                let Some(a) = self.arcs.get(i) else { continue };
                let mid = (a.s + a.e) / 2.0;
                let pitch = (a.e - a.s) * D2R * rq;
                let rd = (pitch * 0.47).min(9.5);
                if Some(k) == h && m.actionable(i) && a.hv > 0.05 {
                    continue;
                }
                let dr = &m.drivers[i];
                if dr.st == St::Failed && rd > 5.0 {
                    out.push((Mark::Bang(mid, rd), rd));
                } else if restart_mode && dr.reboot_required && rd > 5.0 {
                    out.push((Mark::Power(mid, rd), rd));
                } else if let Some(n) = waiting.iter().position(|&q| q == i)
                    && rd > 6.5
                {
                    out.push((Mark::Num(mid, rd, n + 1), rd));
                }
            }
        } else {
            for &k in &keys {
                let Key::Group(g) = k else { continue };
                if Some(k) == h {
                    continue;
                }
                let ids = &m.ring.groups[g];
                let bad = ids.iter().any(|&i| m.drivers[i].st == St::Failed);
                let rs = restart_mode && ids.iter().any(|&i| m.drivers[i].reboot_required);
                if !bad && !rs {
                    continue;
                }
                let Some(mid) = self.shown_mid(k) else {
                    continue;
                };
                out.push((
                    if bad {
                        Mark::Bang(mid, 9.5)
                    } else {
                        Mark::Power(mid, 9.5)
                    },
                    9.5,
                ));
            }
        }
        let disc = h
            .filter(|k| keys.contains(k) && self.panel.is_none())
            .and_then(|k| {
                let mid = self.shown_mid(k)?;
                match k {
                    Key::Driver(i) => {
                        if !m.actionable(i) {
                            return None;
                        }
                        let g = if m.is_skip(i) {
                            Glyph::Plus
                        } else if m.is_waiting(i) {
                            Glyph::X
                        } else {
                            Glyph::Down
                        };
                        Some((mid, self.arcs[i].hv, g))
                    }
                    Key::Back => Some((mid, 1.0, Glyph::Close)),
                    Key::Group(_) => Some((mid, 1.0, Glyph::Open)),
                    Key::More(_) => None,
                }
            });
        (out, disc)
    }

    /// The whole stage below the title bar.
    pub(crate) fn render_stage(
        &mut self,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) -> impl IntoElement + use<> {
        let d = self.dims;
        let t = self.theme;
        let scene = self.scene();
        let front = self.front_opacity();
        let mut stage = div()
            .relative()
            .flex_1()
            .w_full()
            .overflow_hidden()
            .child(self.render_plate(window, cx))
            .child(
                canvas(
                    |_, _, _| {},
                    move |b, (), window, cx| paint_scene(&scene, b.origin, window, cx),
                )
                .absolute()
                .top_0()
                .left_0()
                .size_full(),
            );
        if front > 0.001 {
            stage = stage
                .child(self.render_ring_a11y(cx))
                .child(self.render_knob(front, cx))
                .child(self.render_bead(front, cx));
        }
        // The names hide at once when a panel opens (CSS visibility).
        if self.panel.is_none() {
            stage = stage.children(self.render_labels(window, cx));
        } else {
            self.lab_rects.clear();
        }
        let slot = self.slot_opacity();
        if slot > 0.001 {
            stage = stage.child(self.render_slot(slot));
            if !self.scan_eta.is_empty() {
                stage = stage.child(self.render_scan_eta(slot));
            }
        }
        stage
            .child(self.render_live())
            .id("stage")
            .on_mouse_move(cx.listener(|this, ev: &gpui::MouseMoveEvent, _, cx| {
                let (x, y) = (
                    f32::from(ev.position.x),
                    f32::from(ev.position.y) - geom::TITLEBAR_H,
                );
                let before = (this.hover, this.reveal);
                this.stage_move(x, y);
                if (this.hover, this.reveal) != before || this.hover.is_some() {
                    cx.notify();
                }
            }))
            .on_hover(cx.listener(|this, on: &bool, _, cx| {
                if !*on {
                    this.stage_leave();
                    cx.notify();
                }
            }))
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|this, ev: &gpui::MouseDownEvent, _, cx| {
                    let (x, y) = (
                        f32::from(ev.position.x),
                        f32::from(ev.position.y) - geom::TITLEBAR_H,
                    );
                    this.stage_context(x, y, cx);
                }),
            )
            .on_click(cx.listener(|this, ev: &gpui::ClickEvent, _, cx| {
                let p = ev.position();
                this.stage_click(f32::from(p.x), f32::from(p.y) - geom::TITLEBAR_H, cx);
            }))
            .cursor(if self.pointer_hand() {
                gpui::CursorStyle::PointingHand
            } else {
                gpui::CursorStyle::Arrow
            })
            .bg(t.bg)
            .when(d.sw < 1.0, |s| s)
    }

    fn pointer_hand(&self) -> bool {
        self.hover.is_some_and(|k| match k {
            Key::Driver(i) => self.m.actionable(i),
            _ => true,
        }) && !self.in_grace()
    }

    /// The live region screen readers announce from.
    fn render_live(&self) -> impl IntoElement + use<> {
        let text = self.announce.clone();
        div()
            .id(("live", self.announce_id()))
            .role(Role::Status)
            .aria_label(text)
            .a11y_synthetic_children(|b| {
                b.parent_node().set_live(accesskit::Live::Polite);
            })
            .absolute()
            .size(px(1.0))
            .overflow_hidden()
    }

    /// One focusable group for the ring; arrows move between invisible
    /// stand-ins, one per key, which carry the accessible names.
    fn render_ring_a11y(&self, cx: &mut Context<'_, Self>) -> impl IntoElement + use<> {
        let keys = self.ring_keys();
        let rove = self.rove;
        let rq = self.dims.rq();
        let mut stand = Vec::new();
        for (j, k) in keys.iter().enumerate() {
            let Some(mid) = self.shown_mid(*k) else {
                continue;
            };
            let (x, y) = self.dims.polar(rq, mid);
            let label: SharedString = self.m.key_label(*k).into();
            stand.push(
                div()
                    .id(("px", j))
                    .role(Role::Button)
                    .aria_label(label)
                    .when(
                        Some(*k) == rove,
                        gpui::StatefulInteractiveElement::aria_active_descendant,
                    )
                    .absolute()
                    .left(px(x - 12.0))
                    .top(px(y - 12.0))
                    .size(px(24.0)),
            );
        }
        let has = !keys.is_empty() && self.m.n() > 0;
        div()
            .id("ring")
            .role(Role::Group)
            .aria_label("Drivers. Enter installs, Space skips or includes")
            .absolute()
            .top_0()
            .left_0()
            .size_full()
            .when(has, |d| d.track_focus(&self.focus.ring))
            .on_key_down(cx.listener(|this, ev, _, cx| this.key_ring(ev, cx)))
            .children(stand)
    }

    fn render_plate(
        &mut self,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) -> impl IntoElement + use<> {
        let d = self.dims;
        let t = self.theme;
        let k = self.panel_amount();
        let (pw, ph) = self.panel_size();
        let w = d.d + (pw - d.d) * k;
        let h = d.d + (ph - d.d) * k;
        let r = d.d / 2.0 + (26.0 - d.d / 2.0) * k;
        // With a panel open the slot folds away and the plate centres in the stage.
        let cy = d.cy + ((d.sh - 30.0) / 2.0 - d.cy) * k;
        let mut plate = div()
            .absolute()
            .left(px(d.cx - w / 2.0))
            .top(px(cy - h / 2.0))
            .w(px(w))
            .h(px(h))
            .rounded(px(r))
            .bg(t.plate)
            .shadow(t.plate_shadow())
            .overflow_hidden();
        if let Some(p) = self.panel.or(self.panel_was) {
            let o = self.panel_opacity();
            if o > 0.0 {
                plate = plate.child(self.render_panel(p, o, pw, ph, window, cx));
            }
        }
        plate
    }

    fn render_knob(&self, front: f32, cx: &mut Context<'_, Self>) -> impl IntoElement + use<> {
        let d = self.dims;
        let t = self.theme;
        let knob = self.knob();
        let kd = d.d * 0.5 * self.knob_scale;
        #[allow(clippy::cast_possible_truncation, reason = "a fraction")]
        let swap = ((self.now - self.knob_swap_at) / 0.22).clamp(0.0, 1.0) as f32;
        let sw = if self.reduce { 1.0 } else { geom::ease(swap) };
        let cs = (0.86 + 0.14 * sw) * self.knob_scale;
        let fill = self.knob_fill;
        let fg = mix(t.p_ink, t.p_onink, fill);
        let engaged = self.knob_hot || self.knob_focus_visible;
        let ring_c = if self.m.mode == Mode::Scanning {
            alpha(t.p_line, 0.0)
        } else if knob.res && self.knob_hot {
            t.p_ink
        } else {
            t.p_line
        };
        let alt_v = self.knob_alt;
        let main = knob_face(&knob.face, d.d, cs, fg, &t, knob.go && engaged)
            .opacity(sw * (1.0 - alt_v))
            .absolute()
            .size_full()
            .flex()
            .flex_col()
            .items_center()
            .justify_center();
        let alt = knob.alt.as_ref().map(|a| {
            knob_face(a, d.d, cs * (0.85 + 0.15 * alt_v), fg, &t, true)
                .opacity(alt_v)
                .absolute()
                .size_full()
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
        });
        let label: SharedString = knob.label.clone().into();
        let disabled = knob.disabled;
        let focus_ring = self.knob_focus_visible;
        div()
            .absolute()
            .left(px(d.cx - kd / 2.0 - 7.0))
            .top(px(d.cy - kd / 2.0 - 7.0))
            .size(px(kd + 14.0))
            .rounded_full()
            .opacity(front)
            .when(focus_ring, |e| e.border_2().border_color(t.p_ink))
            .when(!focus_ring, |e| {
                e.border_2().border_color(alpha(t.p_ink, 0.0))
            })
            .flex()
            .items_center()
            .justify_center()
            .child(
                div()
                    .id("knob")
                    .role(Role::Button)
                    .aria_label(label)
                    .track_focus(&self.focus.knob)
                    .size(px(kd))
                    .rounded_full()
                    .relative()
                    .bg(alpha(t.p_ink, fill * t.p_ink.a))
                    .when(fill < 0.99, |e| {
                        e.shadow(vec![ring(alpha(ring_c, ring_c.a * (1.0 - fill)), 1.5)])
                    })
                    .text_color(fg)
                    .when(!disabled, gpui::Styled::cursor_pointer)
                    .child(main)
                    .children(alt)
                    .on_hover(cx.listener(|this, on: &bool, _, cx| {
                        this.knob_hover(*on);
                        cx.notify();
                    }))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.knob_down = true;
                            cx.notify();
                        }),
                    )
                    .on_mouse_up(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.knob_down = false;
                            cx.notify();
                        }),
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if !disabled {
                            this.knob_click(cx);
                        }
                    })),
            )
    }

    fn render_bead(&self, front: f32, cx: &mut Context<'_, Self>) -> impl IntoElement + use<> {
        let t = self.theme;
        let (bx, by) = self.bead_center();
        let s = match self.bead_since {
            Some(t0) if !self.reduce => {
                #[allow(clippy::cast_possible_truncation, reason = "a fraction")]
                let k = ((self.now - t0 - 0.3) / 0.25).clamp(0.0, 1.0) as f32;
                geom::spring(k)
            }
            Some(_) => 1.0,
            None => 0.0,
        };
        let size = 46.0 * s;
        let hot = self.bead_hot;
        let on = self.bead_since.is_some();
        div()
            .id("bead")
            .role(Role::Button)
            .aria_label("Undo")
            .when(on, |e| e.track_focus(&self.focus.bead))
            .absolute()
            .left(px(bx - size / 2.0))
            .top(px(by - size / 2.0))
            .size(px(size.max(0.0)))
            .rounded_full()
            .bg(t.plate)
            .shadow(if s > 0.01 {
                t.bead_shadow()
            } else {
                Vec::new()
            })
            .opacity(front * s.clamp(0.0, 1.0))
            .flex()
            .items_center()
            .justify_center()
            .cursor_pointer()
            .when(s > 0.3, |e| {
                e.child(div().pr(px(if hot { 4.0 } else { 0.0 })).child(icon(
                    Icon::Undo,
                    18.0 * s.min(1.2),
                    1.8,
                    t.p_ink,
                )))
            })
            .on_hover(cx.listener(|this, on: &bool, _, cx| {
                this.bead_hot = *on && this.bead_since.is_some();
                cx.notify();
            }))
            .on_click(cx.listener(|this, _, _, cx| {
                if this.bead_since.is_some() {
                    this.undo(cx);
                }
            }))
    }

    fn render_slot(&self, front: f32) -> impl IntoElement + use<> {
        let d = self.dims;
        let t = self.theme;
        let w = (0.6 * d.sw).min(520.0);
        #[allow(clippy::cast_possible_truncation, reason = "a fraction")]
        let k = ((self.now - self.slot_at) / 0.12).clamp(0.0, 1.0) as f32;
        let e = if self.reduce { 1.0 } else { geom::ease(k) };
        let text = self.slot_text.clone();
        let is_cap = (self.bead_hot || self.knob_hot || self.knob_focus_visible)
            && !self.m.caption().is_empty()
            || self.bead_hot;
        let body: AnyElement = if is_cap {
            div()
                .text_size(px(15.0))
                .line_height(px(20.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.p_ink)
                .child(text)
                .into_any_element()
        } else if let Some((first, still)) = text.split_once('\n') {
            // Error: the failed name (+N), and "Still on {old}" (or
            // "Windows kept {old}").
            let (name, more) = first.split_once('\u{1}').unwrap_or((first, ""));
            div()
                .flex()
                .flex_col()
                .items_center()
                .text_size(px(14.0))
                .line_height(px(20.0))
                .max_w_full()
                .child(
                    div()
                        .flex()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(t.ink)
                        .child(div().truncate().child(name.to_owned()))
                        .when(!more.is_empty(), |e| {
                            e.child(div().ml(px(8.0)).child(more.to_owned()))
                        }),
                )
                .child(div().text_color(t.red).child(still.to_owned()))
                .into_any_element()
        } else {
            div()
                .text_size(px(14.0))
                .line_height(px(20.0))
                .text_color(t.mute)
                .max_w_full()
                .truncate()
                .child(text)
                .into_any_element()
        };
        div()
            .absolute()
            .left(px(d.cx - w / 2.0))
            .top(px(d.slot_top() + 3.0 * (1.0 - e)))
            .w(px(w))
            .h(px(46.0))
            .flex()
            .justify_center()
            .items_start()
            .opacity(front * e)
            .child(body)
    }

    /// The scan's time left, on the slot's second line. Its own element:
    /// the slot fades with every name, this stays put.
    fn render_scan_eta(&self, front: f32) -> impl IntoElement + use<> {
        let d = self.dims;
        div()
            .absolute()
            .left(px(0.0))
            .top(px(d.slot_top() + 20.0))
            .w(px(2.0 * d.cx))
            .flex()
            .justify_center()
            .text_size(px(14.0))
            .line_height(px(20.0))
            .text_color(self.theme.mute)
            .opacity(front)
            .child(self.scan_eta.clone())
    }

    /// Name labels on leader lines (SPEC §5.4).
    fn render_labels(
        &mut self,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) -> Vec<AnyElement> {
        let d = self.dims;
        let t = self.theme;
        let h = self.hot();
        let mut out = Vec::new();
        let mut rects = Vec::new();
        let will_act = matches!(self.m.mode, Mode::Results | Mode::Working | Mode::Error);
        for p in self.lab_pos.clone() {
            let k = p.key;
            let vis = self.labels.get(&k).map_or(0.0, |l| l.vis);
            if vis <= 0.0 {
                continue;
            }
            let side = DetentApp::side_sign(p.side);
            let slide = (1.0 - vis) * -6.0 * side;
            let max_w = (if p.side == Side::Right {
                d.sw - p.x
            } else {
                p.x
            } - 10.0)
                .max(120.0);
            let ex = self.xk == Some(k);
            let hot = h == Some(k);
            let m = &self.m;
            let (skip, failed, will, can) = match k {
                Key::Driver(i) => (
                    m.is_skip(i),
                    m.drivers[i].st == St::Failed,
                    will_act && m.drivers[i].st != St::Done && !m.is_skip(i),
                    m.actionable(i),
                ),
                Key::Group(g) => {
                    let ids = &m.ring.groups[g];
                    (
                        ids.iter().all(|&i| m.is_skip(i)),
                        false,
                        will_act
                            && ids
                                .iter()
                                .any(|&i| m.drivers[i].st != St::Done && !m.is_skip(i)),
                        true,
                    )
                }
                _ => (false, false, will_act, k == Key::Back),
            };
            let weight = if hot || ex {
                FontWeight::SEMIBOLD
            } else {
                FontWeight::MEDIUM
            };
            let color = if failed {
                t.red
            } else if skip {
                t.mute
            } else if hot || ex || will {
                t.ink
            } else {
                t.mute
            };
            let (name, extra): (String, String) = match k {
                Key::More(s) => (format!("+{}", self.cols.more(s).len()), String::new()),
                Key::Back => ("All".into(), m.n().to_string()),
                Key::Group(g) => {
                    let ids = &m.ring.groups[g];
                    let n = ids
                        .iter()
                        .filter(|&&i| m.drivers[i].st != St::Done && !m.is_skip(i))
                        .count();
                    (
                        m.group_name(g).to_owned(),
                        if n > 0 { n.to_string() } else { String::new() },
                    )
                }
                Key::Driver(i) => {
                    let w = max_w.max(60.0);
                    let name = &m.drivers[i].name;
                    let f = geom::fit(name, w, |s| measure(window, s, 13.0, weight));
                    (f, String::new())
                }
            };
            let name_w = measure(window, &name, 13.0, weight)
                + if extra.is_empty() {
                    0.0
                } else {
                    7.0 + measure(window, &extra, 13.0, FontWeight::NORMAL)
                };
            let mut lines = div()
                .flex()
                .flex_col()
                .map(|e| {
                    if p.side == Side::Left {
                        e.items_end()
                    } else {
                        e.items_start()
                    }
                })
                .text_size(px(13.0))
                .line_height(px(16.0))
                .py(px(3.0))
                .whitespace_nowrap()
                .child(
                    div()
                        .flex()
                        .font_weight(weight)
                        .text_color(color)
                        .child(div().when(skip, gpui::Styled::line_through).child(name))
                        .when(!extra.is_empty(), |e| {
                            e.child(
                                div()
                                    .ml(px(7.0))
                                    .font_weight(FontWeight::NORMAL)
                                    .opacity(0.75)
                                    .child(extra),
                            )
                        }),
                );
            let mut height = 22.0;
            let mut width = name_w;
            let mut hover_tip: Option<String> = None;
            if ex {
                let skippable = m.ids_of(k).iter().any(|&i| m.skippable(i));
                if let Key::Driver(i) = k {
                    let dr = &m.drivers[i];
                    if failed {
                        let summary = m.fail_summary(i);
                        let fitted = geom::fit(&summary, max_w, |s| {
                            measure(window, s, 12.0, FontWeight::NORMAL)
                        });
                        let sum_w = measure(window, &fitted, 12.0, FontWeight::NORMAL);
                        width = width.max(sum_w);
                        lines = lines.child(
                            div()
                                .mt(px(1.0))
                                .text_size(px(12.0))
                                .line_height(px(16.0))
                                .font_weight(FontWeight::NORMAL)
                                .text_color(t.red)
                                .child(fitted),
                        );
                        height += 17.0;
                        if dr.from.is_some() && !summary.starts_with("Windows kept ") {
                            let still = m.still_words(i);
                            let still_w = measure(window, &still, 12.0, FontWeight::NORMAL);
                            width = width.max(still_w);
                            lines = lines.child(
                                div()
                                    .mt(px(1.0))
                                    .text_size(px(12.0))
                                    .line_height(px(16.0))
                                    .font_weight(FontWeight::NORMAL)
                                    .text_color(t.mute)
                                    .child(still),
                            );
                            height += 17.0;
                        }
                        if let Some(note) = &dr.fail_note
                            && note != &summary
                        {
                            hover_tip = Some(note.clone());
                        }
                    } else {
                        let vr_w = measure(
                            window,
                            dr.from.as_deref().unwrap_or("\u{2013}"),
                            12.0,
                            FontWeight::NORMAL,
                        ) + 21.0
                            + measure(window, &dr.to, 12.0, FontWeight::MEDIUM);
                        let src_w = measure(window, dr.source, 12.0, FontWeight::NORMAL);
                        // The prototype puts a space and an 8 px margin between
                        // them (on the source; on the version on the left side).
                        let gap = 8.0 + measure(window, "x x", 12.0, FontWeight::NORMAL)
                            - measure(window, "xx", 12.0, FontWeight::NORMAL);
                        let dv_wraps = vr_w + gap + src_w > max_w;
                        let o = if skip { 0.7 } else { 1.0 };
                        let vr = div()
                            .flex()
                            .items_center()
                            .opacity(o)
                            .child(match &dr.from {
                                Some(f) => div().child(f.clone()).into_any_element(),
                                None => icon(Icon::Nil, 11.0, 1.6, t.mute).into_any_element(),
                            })
                            .child(
                                div()
                                    .mx(px(5.0))
                                    .child(icon(Icon::Arrow, 11.0, 1.6, t.mute)),
                            )
                            .child(
                                div()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(t.ink)
                                    .child(dr.to.clone()),
                            );
                        let src = div().opacity(o).child(dr.source);
                        let row = div().flex().items_center();
                        let line2: AnyElement = if dv_wraps {
                            row.flex_col()
                                .map(|e| {
                                    if p.side == Side::Left {
                                        e.items_end()
                                    } else {
                                        e.items_start()
                                    }
                                })
                                .child(vr.when(p.side == Side::Left, |e| e.ml(px(8.0))))
                                .child(src.when(p.side == Side::Right, |e| e.ml(px(8.0))))
                                .into_any_element()
                        } else {
                            row.gap(px(gap)).child(vr).child(src).into_any_element()
                        };
                        width = width.max(if dv_wraps {
                            vr_w.max(src_w) + 8.0
                        } else {
                            vr_w + gap + src_w
                        });
                        lines = lines.child(
                            div()
                                .mt(px(1.0))
                                .text_size(px(12.0))
                                .line_height(px(16.0))
                                .font_weight(FontWeight::NORMAL)
                                .text_color(t.mute)
                                .child(line2),
                        );
                        height += if dv_wraps { 33.0 } else { 17.0 };

                        // Quiet one-line explanation for drivers left out by default.
                        if skip && let Some(lo) = dr.left_out {
                            let why = geom::fit(lo.short_reason(), max_w, |s| {
                                measure(window, s, 12.0, FontWeight::NORMAL)
                            });
                            let why_w = measure(window, &why, 12.0, FontWeight::NORMAL);
                            width = width.max(why_w);
                            lines = lines.child(
                                div()
                                    .mt(px(1.0))
                                    .text_size(px(12.0))
                                    .line_height(px(16.0))
                                    .font_weight(FontWeight::NORMAL)
                                    .text_color(t.mute)
                                    .child(why),
                            );
                            height += 17.0;
                            hover_tip = Some(lo.detail_reason().to_owned());
                        } else if dr.base_name != dr.raw_device_name {
                            hover_tip = Some(format!("Shown in Windows as {}", dr.raw_device_name));
                        }
                    }
                }
                if hot && skippable && self.panel.is_none() {
                    let all = m
                        .ids_of(k)
                        .iter()
                        .filter(|&&i| m.skippable(i))
                        .all(|&i| m.is_skip(i));
                    let word = if all { "Include" } else { "Skip" };
                    lines = lines.child(skip_button(word, k, &t, cx));
                    height += 32.0;
                    width = width.max(measure(window, word, 12.0, FontWeight::SEMIBOLD) + 20.0);
                }
            }
            let x0 = if p.side == Side::Right {
                p.x
            } else {
                p.x - width
            };
            rects.push((k, (x0, p.y - 11.0, width, height)));
            let mut el = div()
                .id(("lab", label_id(k)))
                .absolute()
                .top(px(p.y - 11.0))
                .max_w(px(max_w))
                .opacity(vis)
                .when(can && vis > 0.5, gpui::Styled::cursor_pointer);
            el = if p.side == Side::Right {
                el.left(px(p.x + slide))
            } else {
                el.right(px(d.sw - p.x - slide))
            };
            if vis > 0.5 && !matches!(k, Key::More(_)) {
                el = el.on_click(cx.listener(move |this, _, _, cx| {
                    this.sync();
                    this.activate(k, false, cx);
                    cx.stop_propagation();
                }));
            }
            if let Some(tip) = hover_tip {
                el = crate::panels::explain_text(el, SharedString::from(tip), &t);
            }
            out.push(el.child(lines).into_any_element());
        }
        self.lab_rects = rects;
        out
    }

    /// 0 = the dial, 1 = a panel fully open.
    pub(crate) fn panel_amount(&self) -> f32 {
        #[allow(clippy::cast_possible_truncation, reason = "a fraction")]
        let k = if self.reduce {
            1.0
        } else {
            ((self.now - self.morph_at) / 0.44).clamp(0.0, 1.0) as f32
        };
        let e = geom::ease(k);
        if self.panel.is_some() { e } else { 1.0 - e }
    }

    /// Panel content opacity (CSS `ease`): in over 200 ms after 200 ms; out
    /// over 150 ms.
    pub(crate) fn panel_opacity(&self) -> f32 {
        if self.reduce {
            return if self.panel.is_some() { 1.0 } else { 0.0 };
        }
        #[allow(clippy::cast_possible_truncation, reason = "seconds")]
        let dt = (self.now - self.morph_at) as f32;
        if self.panel.is_some() {
            geom::css_ease((dt - 0.2) / 0.2)
        } else {
            1.0 - geom::css_ease(dt / 0.15)
        }
    }

    /// The dial's face (knob, bead) while a panel opens or closes (CSS
    /// `ease`): it fades out over the first 120 ms of the morph and back in
    /// over 200 ms, both starting at once; the plate keeps morphing.
    pub(crate) fn front_opacity(&self) -> f32 {
        self.morph_fade(0.12, 0.2)
    }

    /// The slot under the dial: out and in over 200 ms (CSS `ease`).
    pub(crate) fn slot_opacity(&self) -> f32 {
        self.morph_fade(0.2, 0.2)
    }

    fn morph_fade(&self, out_s: f32, in_s: f32) -> f32 {
        if self.reduce {
            return if self.panel.is_some() { 0.0 } else { 1.0 };
        }
        #[allow(clippy::cast_possible_truncation, reason = "seconds")]
        let dt = (self.now - self.morph_at) as f32;
        if self.panel.is_some() {
            1.0 - geom::css_ease(dt / out_s)
        } else {
            geom::css_ease(dt / in_s)
        }
    }
}

fn label_id(k: Key) -> usize {
    match k {
        Key::Driver(i) => i * 4,
        Key::Group(g) => g * 4 + 1,
        Key::Back => 2,
        Key::More(Side::Right) => 3,
        Key::More(Side::Left) => 7,
    }
}

fn skip_button(
    word: &'static str,
    k: Key,
    t: &Theme,
    cx: &mut Context<'_, DetentApp>,
) -> impl IntoElement + use<> {
    let ink = t.p_ink;
    let onink = t.p_onink;
    let pend = t.pend;
    div()
        .id(("lsk", label_id(k)))
        .mt(px(6.0))
        .mb(px(2.0))
        .h(px(24.0))
        .px(px(10.0))
        .rounded(px(12.0))
        .bg(t.plate)
        .shadow(vec![ring(pend, 1.5)])
        .flex()
        .items_center()
        .text_size(px(12.0))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(ink)
        .cursor_pointer()
        .hover(move |s| s.bg(ink).text_color(onink).shadow(Vec::new()))
        .child(word)
        .on_click(cx.listener(move |this, _, _, cx| {
            this.sync();
            this.toggle_skip(k, cx);
            cx.stop_propagation();
        }))
}

/// `text` as a row of one-glyph boxes, each followed by `em`·size of extra
/// space: CSS `letter-spacing` (GPUI has no tracking). Like CSS, the space
/// also follows the last glyph. Kerning between the glyphs is lost, which
/// tabular numerals don't use anyway.
pub(crate) fn tracked(text: &str, size: f32, em: f32) -> Div {
    let mut row = div().flex().flex_row();
    for ch in text.chars() {
        row = row.child(div().mr(px(em * size)).child(ch.to_string()));
    }
    row
}

/// The knob's content for one face.
fn knob_face(face: &Face, d: f32, cs: f32, fg: Hsla, t: &Theme, lift: bool) -> Div {
    let num = |text: &str, size: f32, color: Hsla| {
        tracked(text, size, -0.04)
            .font_family(fonts::NUM)
            .font_weight(FontWeight::MEDIUM)
            .text_size(px(size))
            .line_height(px(size))
            .text_color(color)
    };
    let size_for = |text: &str| {
        let n = text.chars().count();
        cs * d
            * if n > 3 {
                0.145
            } else if n > 2 {
                0.185
            } else {
                0.22
            }
    };
    let big = d * 0.13 * cs;
    let word = |w: &'static str| {
        // The knob's content has CSS `line-height: 1`.
        div()
            .mt(px(8.0 * cs))
            .text_size(px(13.0 * cs))
            .line_height(px(13.0 * cs))
            .font_weight(FontWeight::SEMIBOLD)
            .child(w)
    };
    match face {
        Face::Blank => div(),
        Face::Scan => div().child(icon(Icon::Scan, big, 1.6, fg)),
        Face::Check => div().child(icon(Icon::Check, big, 1.6, t.ok)),
        Face::Count { text, down, zero } => {
            let c = if *zero { t.p_mute } else { fg };
            div().child(num(text, size_for(text), c)).when(*down, |e| {
                e.child(
                    div()
                        .mt(px(6.0 * cs + if lift { 3.0 } else { 0.0 }))
                        .opacity(0.85)
                        .child(icon(Icon::Down, 16.0 * cs, 2.0 * 24.0 / 24.0, fg)),
                )
            })
        }
        Face::Eta {
            prefix,
            num: n,
            unit,
        } => {
            let size = size_for(if n.is_empty() { "0" } else { n });
            let p = if prefix == "<" { "<" } else { prefix.as_str() };
            div()
                .child(
                    div()
                        .flex()
                        .items_start()
                        .min_h(px(size))
                        .child(
                            // CSS aligns the half-size prefix (its own
                            // line box: line-height 1) on the numeral's
                            // baseline. GPUI's flex has no baseline
                            // alignment, so place it by the metrics: a
                            // Bricolage line box of height h has its baseline
                            // h·(1 + ascent − descent)/2 from the top
                            // (0.93, 0.27), so the prefix's top sits
                            // size·(1 + 0.93 − 0.27)/4 below the numeral's.
                            div()
                                .mt(px(size * 0.415))
                                .mr(px(size * 0.03))
                                .opacity(0.7)
                                .font_family(fonts::NUM)
                                .font_weight(FontWeight::NORMAL)
                                .text_size(px(size * 0.5))
                                .line_height(px(size * 0.5))
                                .child(p.to_owned()),
                        )
                        .when(!n.is_empty(), |e| e.child(num(n, size, fg))),
                )
                .child(
                    div()
                        .mt(px(4.0 * cs))
                        .text_size(px(13.0 * cs))
                        .line_height(px(13.0 * cs))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(if lift { fg } else { mix(t.p_mute, fg, 0.0) })
                        .child(unit.clone()),
                )
        }
        Face::Restart => div()
            .child(icon(Icon::Power, big, 1.6, fg))
            .child(word("Restart")),
        Face::Retry => div()
            .child(icon(Icon::Retry, big, 1.6, fg))
            .child(word("Retry")),
        Face::Skip => div()
            .child(icon(Icon::Skip, big, 1.6, fg))
            .child(word("Skip")),
    }
}

// ---------- painting ----------

#[allow(
    clippy::too_many_lines,
    reason = "a straight port of the prototype's draw()"
)]
fn paint_scene(
    s: &Scene,
    origin: gpui::Point<gpui::Pixels>,
    window: &mut Window,
    cx: &mut gpui::App,
) {
    let p = Painter { origin };
    let d = &s.dims;
    let c = (d.cx, d.cy);
    let t = &s.t;
    let ra = s.ra;
    if ra < 0.01 {
        return;
    }
    let al = |col: Hsla, a: f32| alpha(col, col.a * a);
    let (r, w) = (d.r, d.w);

    // Track.
    p.stroke(window, &geom::circle(c, r), true, 1.2, al(t.p_line, ra));

    // Scan progress on the knob's own edge.
    if let Some((sp, sa, indet)) = s.scan {
        let rk = d.d * 0.25 - 0.75;
        p.stroke(
            window,
            &geom::circle(c, rk),
            true,
            1.5,
            al(t.p_line, ra * sa),
        );
        if indet {
            #[allow(clippy::cast_possible_truncation, reason = "angle")]
            let a0 = if s.reduce {
                -90.0
            } else {
                ((s.now * 240.0) % 360.0) as f32 - 90.0
            };
            p.stroke(
                window,
                &geom::arc(c, rk, a0, a0 + 70.0),
                false,
                2.5,
                al(t.p_ink, ra * sa),
            );
        } else {
            let pv = if s.reduce {
                (sp * 8.0).round() / 8.0
            } else {
                sp
            };
            if pv > 0.004 {
                p.stroke(
                    window,
                    &geom::arc(c, rk, -90.0, -90.0 + 360.0 * pv.min(1.0)),
                    false,
                    2.5,
                    al(t.p_ink, ra * sa),
                );
            }
        }
    }

    // Leader lines.
    for l in &s.leaders {
        let lift = if l.hot { 3.0 } else { 0.0 };
        let r0 = r + w / 2.0 + 5.0 + lift;
        let pts = geom::leader(c, l.m, r0, d.d / 2.0 + 14.0, l.end, l.vis * (2.0 - l.vis));
        let a = ra * l.vis * if l.hot { 0.8 } else { 0.36 };
        p.stroke_cap(window, &pts, false, 1.0, al(t.ink, a), gpui::LineCap::Butt);
        // The prototype fills the dot under the line's own alpha.
        p.disc(window, pts[0], 1.6, al(t.ink, a));
    }

    // Arcs; a finished ring is one seamless circle.
    if s.sealed {
        p.stroke(window, &geom::circle(c, r), true, w, al(t.ok, ra));
    } else {
        for (gi, ids) in s.groups.iter().enumerate() {
            let (Some(&f), Some(&l)) = (ids.first(), ids.last()) else {
                continue;
            };
            let (Some(af), Some(alast)) = (s.arcs[f], s.arcs[l]) else {
                continue;
            };
            let (s0, e1) = (af.a.s, alast.a.e);
            if let Some(hv) = s.whole_skip.get(gi).copied().flatten() {
                let col = if hv > 0.5 { t.p_ink } else { t.pend };
                let gp = 3.0 / d.px_deg;
                let th = w * THIN * (1.0 + 0.3 * hv);
                p.outline(
                    window,
                    c,
                    r,
                    s0 + gp,
                    e1 - gp,
                    th,
                    al(col, ra),
                    1.4 + 0.4 * hv,
                    th / 2.0,
                );
                let (a, b) = geom::slash(c, r, (s0 + e1) / 2.0, w * 1.5);
                p.stroke(window, &[a, b], false, 1.8, al(col, ra));
                continue;
            }
            let span_px = (e1 - s0) * d.px_deg;
            match geom::tick_count(span_px, ids.len()).filter(|_| s.tick_groups) {
                None => {
                    for &i in ids {
                        if let Some(a) = s.arcs[i] {
                            draw_driver(&p, window, s, a, a.a.s, a.a.e);
                        }
                    }
                }
                Some(tn) => {
                    #[allow(clippy::cast_precision_loss, reason = "small counts")]
                    let per = (e1 - s0) / tn as f32;
                    for j in 0..tn {
                        let i = ids[geom::tick_driver(j, ids.len(), tn)];
                        if let Some(a) = s.arcs[i] {
                            #[allow(clippy::cast_precision_loss, reason = "small counts")]
                            let (a0, a1) = (s0 + j as f32 * per, s0 + (j + 1) as f32 * per);
                            draw_driver(&p, window, s, a, a0, a1);
                        }
                    }
                }
            }
        }
    }

    // Seeker dot.
    if let Some((a, size)) = s.seeker
        && size > 0.01
    {
        #[allow(clippy::cast_possible_truncation, reason = "a pulse")]
        let pulse = if s.reduce {
            1.0
        } else {
            0.8 + 0.28 * ((s.now * f64::from(TAU) * 1.5).sin() as f32)
        };
        let rr = (w * 0.3) * size * pulse;
        p.disc(window, geom::polar(c, r, a), rr.max(0.5), al(t.p_ink, ra));
    }

    // Full ring (up to date).
    if s.ring_full > 0.003 {
        if s.ring_full > 0.998 {
            p.stroke(window, &geom::circle(c, r), true, w, al(t.ok, ra));
        } else {
            p.band(
                window,
                c,
                r,
                -90.0,
                -90.0 + 360.0 * s.ring_full,
                w,
                al(t.ok, ra),
                w / 2.0,
            );
        }
    }

    // Echo.
    if let Some(k) = s.echo
        && k < 1.0
        && !s.reduce
    {
        p.stroke(
            window,
            &geom::circle(c, r + w / 2.0 + k * d.d * 0.12),
            true,
            3.0 * (1.0 - k) + 0.5,
            al(t.ok, ra * 0.4 * (1.0 - k)),
        );
    }

    // Keyboard focus ring.
    if let Some((a0, a1)) = s.focus {
        let rc = (w * 0.55 + 4.5).min(((a1 - a0) * d.px_deg * 0.3).max(3.0));
        p.outline(
            window,
            c,
            r,
            a0,
            a1,
            w * 1.1 + 9.0,
            al(t.p_ink, ra),
            2.0,
            rc,
        );
    }

    // Marks.
    let rq = d.rq();
    for (mk, _) in &s.marks {
        match *mk {
            Mark::Bang(m, rd) => {
                let (x, y) = geom::polar(c, rq, m);
                p.disc(window, (x, y), rd, al(t.red, ra));
                p.glyph(window, Glyph::Bang, x, y, rd / 10.5, al(t.onbad, ra));
            }
            Mark::Power(m, rd) => {
                let (x, y) = geom::polar(c, rq, m);
                p.disc(window, (x, y), rd, al(t.amber, ra));
                p.glyph(window, Glyph::Power, x, y, rd / 10.5, al(t.onamber, ra));
            }
            Mark::Num(m, rd, n) => {
                let (x, y) = geom::polar(c, rq, m);
                p.disc(window, (x, y), rd, al(t.amber, ra));
                p.number(
                    window,
                    cx,
                    &n.to_string(),
                    (x, y + 0.5),
                    (rd * 1.26).round(),
                    al(t.onamber, ra),
                );
            }
        }
    }
    if let Some((m, hv, g)) = s.disc {
        let (x, y) = geom::polar(c, rq, m);
        let rr = 11.0 * (0.6 + 0.4 * hv);
        let a = ra * (hv * 1.6).min(1.0);
        p.disc(window, (x, y), rr, al(t.p_ink, a));
        p.glyph(window, g, x, y, 1.0, al(t.p_onink, a));
    }
    let _ = point(px(0.0), px(0.0));
}

/// One driver at whatever size its slot has: a fat arc, a block or a tick.
fn draw_driver(p: &Painter, window: &mut Window, s: &Scene, ad: ArcDraw, s0: f32, e0: f32) {
    let d = &s.dims;
    let t = &s.t;
    let c = (d.cx, d.cy);
    let ra = s.ra;
    let al = |col: Hsla, a: f32| alpha(col, col.a * a);
    let a = ad.a;
    let slot_px = (e0 - s0) * d.px_deg;
    if slot_px < 0.25 {
        return;
    }
    let open = 1.0 - s.seal;
    let gap = (slot_px * 0.2).clamp(1.1, 12.5) * open;
    let g2 = gap / 2.0 / d.px_deg;
    let (a0, a1) = (s0 + g2, e0 - g2);
    let len = a1 - a0;
    if len <= 0.0 {
        return;
    }
    let len_px = len * d.px_deg;
    let tiny = slot_px < 6.0;
    let r = d.r + 2.5 * a.hv;
    let w = d.w;
    let thin = w * (THIN + 0.26 * a.hv + 0.34 * a.pop);
    let thick = w * (1.0 + 0.16 * a.act + 0.06 * a.hv);
    let rc_t = (thin / 2.0).min(len_px / 2.0) * open;
    let rc_b = (thick / 2.0).min((len_px * 0.3).max(1.0)) * open;
    let step6 = |v: f32| if s.reduce { (v * 6.0).round() / 6.0 } else { v };
    let (fv, dlv) = (step6(a.fv), step6(a.dlv));
    if ad.skip {
        let col = if a.hv > 0.05 { t.p_ink } else { t.pend };
        let lw = 1.4 + 0.4 * a.hv;
        if tiny {
            p.band(window, c, r, a0, a1, (w * 0.11).max(1.6), al(col, ra), 0.0);
            return;
        }
        p.outline(window, c, r, a0, a1, thin, al(col, ra), lw, rc_t);
        if len_px > 10.0 {
            let (x, y) = geom::slash(c, r, (a0 + a1) / 2.0, (w * 1.5).min(len_px * 0.8));
            p.stroke(window, &[x, y], false, lw + 0.2, al(col, ra));
        }
        return;
    }
    if ad.failed {
        if tiny {
            p.band(
                window,
                c,
                r + thick * 0.16,
                a0,
                a1,
                thick * 0.68,
                al(t.red, ra),
                1.0,
            );
            p.band(
                window,
                c,
                r - thick * 0.39,
                a0,
                a1,
                len_px.max(1.6),
                al(t.red, ra),
                1.0,
            );
        } else {
            let k = 0.9 / d.px_deg;
            p.outline(
                window,
                c,
                r,
                a0 + k,
                a1 - k,
                thick - 1.8,
                al(t.red, ra),
                1.8,
                (rc_b - 0.9).max(0.0),
            );
        }
        return;
    }
    let restart_hot = ad.restart;
    if fv < 0.999 {
        let col = if restart_hot {
            t.amber
        } else if ad.queued {
            t.p_ink
        } else {
            t.pend
        };
        let b0 = if tiny || dlv < 0.004 {
            a0
        } else {
            a1.min(a0 + len * dlv - thin / d.px_deg)
        };
        if dlv > 0.995 && !tiny {
            // Fully sleeved.
        } else if ad.missing && !tiny {
            for q in geom::dots(c, r, a0.max(b0), a1, (thin * 0.62).max(2.4)) {
                p.disc(window, q, (thin * 0.62).max(2.4) / 2.0, al(col, ra));
            }
        } else if ad.missing {
            p.band(window, c, r, a0, a1, thin * 0.42, al(col, ra), rc_t);
        } else {
            p.band(window, c, r, a0.max(b0), a1, thin, al(col, ra), rc_t);
        }
    }
    if tiny {
        if dlv > 0.02 && fv < 0.999 {
            p.band(
                window,
                c,
                r,
                a0,
                a1,
                thin + (thick - thin) * dlv,
                al(t.dl, ra),
                rc_t,
            );
        }
        if fv > 0.02 {
            let col = if restart_hot { t.amber } else { t.ok };
            p.band(
                window,
                c,
                r,
                a0,
                a1,
                thin + (thick - thin) * fv,
                al(col, ra),
                rc_t,
            );
        }
        return;
    }
    let part = |f: f32| a0 + len.min((len * f).max(len.min(thick * 0.9 / d.px_deg)));
    if dlv > 0.004 && fv < 0.999 {
        let k = (dlv * 12.0).min(1.0);
        p.band(window, c, r, a0, part(dlv), thick, al(t.dl, ra * k), rc_b);
        if !ad.missing {
            let e = (a0 + thin / d.px_deg).max(part(dlv) - (thick - thin) / 2.0 / d.px_deg);
            p.band(
                window,
                c,
                r,
                a0 + thin * 0.2 / d.px_deg,
                e,
                thin,
                al(t.ok, ra * k * 0.55),
                rc_t,
            );
        }
    }
    if fv > 0.004 {
        let mut a_ = ra * (fv * 12.0).min(1.0);
        let mut col = t.ok;
        if restart_hot && ad.done {
            col = t.amber;
            a_ *= s.pulse;
        }
        let end = if fv > 0.996 { a1 } else { part(fv) };
        p.band(window, c, r, a0, end, thick, al(col, a_), rc_b);
    }
}
