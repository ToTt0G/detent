//! The custom title bar (SPEC §1): Settings, History and List on the left,
//! a drag region, Minimize and Close on the right; plus the veil that
//! covers the window while the PC restarts or the app updates.

use gpui::{
    AnyElement, Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement,
    Role, StatefulInteractiveElement, Styled, Window, WindowControlArea, deferred, div,
    prelude::FluentBuilder, px,
};

use crate::{
    app::{AppUpdate, DetentApp, Panel, Timer},
    geom,
    icons::{Icon, icon},
    model::Mode,
    theme::alpha,
};

/// CSS `.wc:focus-visible{outline: 2px solid ink; outline-offset: -3px}`:
/// a square 2 px ring from 1 to 3 px inside the button.
fn bar_ring(on: bool, ink: gpui::Hsla) -> Option<gpui::Div> {
    on.then(|| {
        div()
            .absolute()
            .top(px(1.0))
            .left(px(1.0))
            .right(px(1.0))
            .bottom(px(1.0))
            .border_2()
            .border_color(ink)
    })
}

const PANELS: [(Panel, Icon, &str); 3] = [
    (Panel::Settings, Icon::Settings, "Settings"),
    (Panel::History, Icon::History, "History"),
    (Panel::List, Icon::List, "List"),
];

impl DetentApp {
    /// Whether the List button shows (SPEC §1).
    fn list_button(&self) -> bool {
        (self.m.n() > 0
            && matches!(
                self.m.mode,
                Mode::Results | Mode::Working | Mode::Error | Mode::Restart | Mode::Done
            ))
            || self.panel == Some(Panel::List)
    }

    pub(crate) fn render_titlebar(
        &mut self,
        cx: &mut Context<'_, Self>,
    ) -> impl IntoElement + use<> {
        let t = self.theme;
        let mut bar = div()
            .h(px(geom::TITLEBAR_H))
            .w_full()
            .flex()
            .flex_row()
            .flex_none();
        for (j, (p, ic, name)) in PANELS.into_iter().enumerate() {
            if p == Panel::List && !self.list_button() {
                continue;
            }
            bar = bar.child(self.toolbar_button(j, p, ic, name, cx));
        }
        let bf = self.bar_focus;
        let wc = |id: &'static str, label: &'static str, ic: Icon, close: bool| {
            let (hover_bg, hover_fg) = if close {
                (t.close_bg, t.close_fg)
            } else {
                (t.wash, t.ink)
            };
            div()
                .id(id)
                .role(Role::Button)
                .aria_label(label)
                .w(px(46.0))
                .h_full()
                .flex()
                .items_center()
                .justify_center()
                .group(id)
                .hover(move |s| s.bg(hover_bg))
                .child(
                    div()
                        .group_hover(id, gpui::Styled::invisible)
                        .child(icon(ic, 10.0, 1.1, t.mute)),
                )
                .child(
                    div()
                        .absolute()
                        .invisible()
                        .group_hover(id, gpui::Styled::visible)
                        .child(icon(ic, 10.0, 1.1, hover_fg)),
                )
                .children(bar_ring(bf == Some(if close { 4 } else { 3 }), t.ink))
        };
        bar.child(
            div()
                .id("drag")
                .flex_1()
                .h_full()
                .window_control_area(WindowControlArea::Drag)
                .on_mouse_down(MouseButton::Left, |_, window, _| window.start_window_move()),
        )
        .child(
            wc("min", "Minimize", Icon::Minimize, false)
                .relative()
                .track_focus(&self.focus.min)
                .window_control_area(WindowControlArea::Min)
                .on_click(|_, window, _| window.minimize_window()),
        )
        .child(
            wc("close", "Close", Icon::Close, true)
                .relative()
                .track_focus(&self.focus.close)
                .window_control_area(WindowControlArea::Close)
                .on_click(|_, window, _| window.remove_window()),
        )
    }

    fn toolbar_button(
        &self,
        j: usize,
        p: Panel,
        ic: Icon,
        name: &'static str,
        cx: &mut Context<'_, Self>,
    ) -> impl IntoElement + use<> {
        let t = self.theme;
        let open = self.panel == Some(p);
        let ready = p == Panel::Settings && matches!(self.app_update, AppUpdate::Ready(_));
        let label = if open {
            "Back".to_owned()
        } else if ready {
            "Settings, app update ready".to_owned()
        } else {
            name.to_owned()
        };
        let gid = ["tb0", "tb1", "tb2"][j];
        let tip_v = self.tip_visibility(j, open);
        #[allow(clippy::cast_possible_truncation, reason = "a fraction")]
        let dot = if ready {
            if self.reduce {
                1.0
            } else {
                geom::ease(((self.now - self.update_dot_at) / 0.3).clamp(0.0, 1.0) as f32)
            }
        } else {
            0.0
        };
        let glyph = if open { Icon::Back } else { ic };
        div()
            .id(gid)
            .role(Role::Button)
            .aria_label(label)
            .aria_expanded(open)
            .track_focus(&self.focus.toolbar[j])
            .relative()
            .w(px(42.0))
            .h_full()
            .flex()
            .items_center()
            .justify_center()
            .group(gid)
            .hover(|s| s.bg(t.wash))
            .child(
                div()
                    .group_hover(gid, gpui::Styled::invisible)
                    .child(icon(glyph, 16.0, 1.6, t.mute)),
            )
            .child(
                div()
                    .absolute()
                    .invisible()
                    .group_hover(gid, gpui::Styled::visible)
                    .child(icon(glyph, 16.0, 1.6, t.ink)),
            )
            .when(dot > 0.0, |e| {
                let s = 7.0 * dot;
                e.child(
                    div()
                        .absolute()
                        .top(px(8.0 + (7.0 - s) / 2.0))
                        .right(px(8.0 + (7.0 - s) / 2.0))
                        .size(px(s))
                        .rounded_full()
                        .bg(t.amber)
                        .shadow(vec![crate::theme::shadow(t.bg, 0.0, 0.0, 2.0 * dot)]),
                )
            })
            .children(bar_ring(self.bar_focus == Some(j), t.ink))
            .when(tip_v > 0.0, |e| e.child(tooltip(name, tip_v, &self.theme)))
            .on_hover(cx.listener(move |this, on: &bool, _, cx| {
                this.sync();
                if *on {
                    this.tip = Some((j, this.now));
                    this.at(0.45, Timer::Redraw);
                    this.hold(0.0);
                } else if this.tip.is_some_and(|(k, _)| k == j) {
                    this.tip = None;
                }
                cx.notify();
            }))
            .on_click(cx.listener(move |this, _, window, cx| this.toolbar_click(p, window, cx)))
    }

    /// Tooltip opacity: after 450 ms of hover, or at once on keyboard focus.
    fn tip_visibility(&self, j: usize, open: bool) -> f32 {
        if open {
            return 0.0;
        }
        let hover = match self.tip {
            Some((k, t0)) if k == j => Some(t0 + 0.45),
            _ => None,
        };
        let focus = match self.tip_focus {
            Some((k, t0)) if k == j => Some(t0),
            _ => None,
        };
        let since = match (hover, focus) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) | (None, Some(a)) => a,
            (None, None) => return 0.0,
        };
        if self.reduce {
            return if self.now >= since { 1.0 } else { 0.0 };
        }
        // CSS `transition: opacity .1s, transform .1s` (the `ease` keyword).
        #[allow(clippy::cast_possible_truncation, reason = "a fraction")]
        let v = geom::css_ease(((self.now - since) / 0.1) as f32);
        v
    }

    /// Keyboard focus shows a toolbar button's tooltip at once.
    pub(crate) fn toolbar_focus(&mut self, window: &Window) {
        // Keyboard focus on a title-bar button: which one shows its ring.
        let kb = self.keyboard(window);
        let handles = [
            &self.focus.toolbar[0],
            &self.focus.toolbar[1],
            &self.focus.toolbar[2],
            &self.focus.min,
            &self.focus.close,
        ];
        self.bar_focus = handles.iter().position(|h| kb && h.is_focused(window));
        // Its tooltip shows at once (a 100 ms fade from when focus arrived).
        let j = self.bar_focus.filter(|&j| j < 3);
        match (j, self.tip_focus) {
            (Some(j), Some((k, _))) if j == k => {}
            (Some(j), _) => {
                self.tip_focus = Some((j, self.now));
                self.hold(0.12);
            }
            (None, _) => self.tip_focus = None,
        }
    }

    pub(crate) fn render_veil(&self) -> Option<AnyElement> {
        let (t0, on) = self.veil?;
        #[allow(clippy::cast_possible_truncation, reason = "a fraction")]
        let k = if self.reduce {
            1.0
        } else {
            ((self.now - t0) / 0.35).clamp(0.0, 1.0) as f32
        };
        // CSS `transition: opacity .35s`: the default `ease` timing.
        let k = crate::geom::css_ease(k);
        let a = if on { k } else { 1.0 - k };
        if a <= 0.0 {
            return None;
        }
        Some(
            div()
                .id("veil")
                .absolute()
                .top_0()
                .left_0()
                .size_full()
                .bg(alpha(self.theme.veil, a))
                .when(on, gpui::InteractiveElement::occlude)
                .into_any_element(),
        )
    }
}

fn tooltip(name: &'static str, v: f32, t: &crate::theme::Theme) -> impl IntoElement + use<> {
    deferred(
        div()
            .absolute()
            .top(px(36.0 - 3.0 * (1.0 - v)))
            .left(px(6.0))
            .px(px(9.0))
            .py(px(4.0))
            .rounded(px(7.0))
            .bg(t.plate)
            .shadow(t.tip_shadow())
            .text_size(px(12.0))
            .line_height(px(16.0))
            .font_weight(FontWeight::MEDIUM)
            .text_color(t.p_ink)
            .whitespace_nowrap()
            .opacity(v)
            .child(name),
    )
    .with_priority(1)
}
