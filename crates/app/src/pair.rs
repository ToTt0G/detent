//! Settings' pairing card (SPEC §14, Driver server): what a driver server
//! is, a link to the guide, and the address and code its status page shows.

use detent_sources::depot::PairLink;
use gpui::{
    ClipboardItem, Context, FontWeight, InteractiveElement, IntoElement, KeyDownEvent,
    ParentElement, Role, Stateful, StatefulInteractiveElement, Styled, Window, div,
    prelude::FluentBuilder, px,
};

use crate::{
    app::DetentApp,
    field::{Asked, Field, Press},
    fonts,
    panels::note,
    theme::ring,
};

/// How to set up a driver server.
const GUIDE_URL: &str = "https://github.com/ToTt0G/detent/blob/main/crates/depot/README.md";
/// What it is and why, as short as it goes.
const ABOUT: &str = "A small server you run yourself. It downloads each driver once for all your \
                     PCs and tells you when there's a new one.";
const GUIDE: &str = "How to set one up";
const WHERE: &str = "Its web page shows both under \u{201c}Pair a PC\u{201d}.";
/// The card's height (its texts wrap to two lines and one).
pub(crate) const CARD_H: f32 = 188.0;

/// Longest address (a host name is at most 253).
const ADDRESS_MAX: usize = 270;
/// Longest code: the server's have 8, a link's may be longer.
const CODE_MAX: usize = 64;

fn in_address(c: char) -> bool {
    !matches!(c, '"' | '<' | '>' | '\\')
}

fn in_code(c: char) -> bool {
    c.is_ascii_alphanumeric()
}

/// Which field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Which {
    Address,
    Code,
}

/// What has been typed.
#[derive(Debug, Clone, Default)]
pub(crate) struct PairCard {
    address: Field,
    code: Field,
}

impl PairCard {
    pub(crate) fn filled(address: &str, code: &str) -> Self {
        Self {
            address: Field::new(address, in_address, ADDRESS_MAX),
            code: Field::new(&code.to_ascii_uppercase(), in_code, CODE_MAX),
        }
    }

    /// From a pairing link (or an address and a code).
    pub(crate) fn from_link(link: &str) -> Option<Self> {
        let l = PairLink::parse(link).ok()?;
        Some(Self::filled(&l.endpoint.short(), &l.code))
    }

    /// Whether `s` is a `detent://` link, which fills in both fields
    /// wherever it is pasted.
    fn is_link(s: &str) -> bool {
        s.trim_start()
            .get(..PairLink::SCHEME.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(PairLink::SCHEME))
    }

    fn paste(&mut self, which: Which, s: &str) {
        let both = Self::is_link(s) || which == Which::Address;
        if both && let Some(filled) = Self::from_link(s) {
            *self = filled;
            return;
        }
        self.insert(which, s);
    }

    fn insert(&mut self, which: Which, s: &str) {
        match which {
            Which::Address => self.address.insert(s, in_address, ADDRESS_MAX),
            Which::Code => self.code.insert(&s.to_ascii_uppercase(), in_code, CODE_MAX),
        }
    }

    fn press(&mut self, which: Which, p: Press<'_>) -> Asked {
        match which {
            Which::Address => self.address.press(p, in_address, ADDRESS_MAX),
            Which::Code => {
                let upper = p.types.map(str::to_ascii_uppercase);
                let p = Press {
                    types: upper.as_deref(),
                    ..p
                };
                self.code.press(p, in_code, CODE_MAX)
            }
        }
    }

    fn field(&self, which: Which) -> &Field {
        match which {
            Which::Address => &self.address,
            Which::Code => &self.code,
        }
    }

    /// The text before and after the caret, as shown: a code of the
    /// server's length reads `ABCD-EFGH`, as on its page.
    fn shown(&self, which: Which) -> (String, String) {
        let f = self.field(which);
        let (a, b) = f.text().split_at(f.caret());
        let (mut a, mut b) = (a.to_owned(), b.to_owned());
        if which == Which::Code && (5..=8).contains(&f.text().len()) {
            if a.len() > 4 {
                a.insert(4, '-');
            } else {
                b.insert(4 - a.len(), '-');
            }
        }
        (a, b)
    }
}

impl DetentApp {
    /// Opens the pairing card, filled in from a pairing link on the
    /// clipboard if there is one; closes it when open.
    pub(crate) fn toggle_pair_card(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        if self.server_busy {
            return;
        }
        if self.pair_card.is_some() {
            self.close_pair_card(window, cx);
            return;
        }
        let card = cx
            .read_from_clipboard()
            .and_then(|c| c.text())
            .filter(|s| PairCard::is_link(s))
            .and_then(|s| PairCard::from_link(&s));
        let next = if card.is_some() { "dopair" } else { "address" };
        self.pair_card = Some(card.unwrap_or_default());
        self.server_note = None;
        self.panel_focus(next, cx).focus(window, cx);
        cx.notify();
    }

    pub(crate) fn close_pair_card(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        self.pair_card = None;
        self.server_note = None;
        self.panel_focus("server", cx).focus(window, cx);
        cx.notify();
    }

    /// Pairs with the server typed in the card. The helper's own window
    /// asks the person to allow it.
    pub(crate) fn pair_server(&mut self, cx: &mut Context<'_, Self>) {
        let Some(card) = &self.pair_card else {
            return;
        };
        if self.server_busy {
            return;
        }
        cx.notify();
        let link = match PairLink::typed(card.address.text(), card.code.text()) {
            Ok(l) => l,
            Err(e) => {
                self.server_note = Some(note(&e));
                return;
            }
        };
        self.server_busy = true;
        self.server_note = None;
        let f = self.backend.pair_depot(link, self.settings.clone());
        cx.spawn(async move |this, cx| {
            let r = f.await;
            let _ = this.update(cx, |this, cx| {
                this.server_busy = false;
                match r {
                    Ok(s) => {
                        this.settings = s;
                        this.pair_card = None;
                    }
                    Err(e) => this.server_note = Some(note(&e)),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn key_pair(
        &mut self,
        which: Which,
        ev: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        let ks = &ev.keystroke;
        if matches!(ks.key.as_str(), "tab" | "escape") {
            return;
        }
        let Some(card) = self.pair_card.as_mut().filter(|_| !self.server_busy) else {
            return;
        };
        let asked = card.press(
            which,
            Press {
                key: &ks.key,
                types: ks.key_char.as_deref(),
                control: ks.modifiers.control || ks.modifiers.platform,
                alt: ks.modifiers.alt,
                shift: ks.modifiers.shift,
            },
        );
        match asked {
            Asked::Nothing => return,
            Asked::Done => {}
            Asked::Paste => {
                if let Some(s) = cx.read_from_clipboard().and_then(|c| c.text()) {
                    card.paste(which, &s);
                }
            }
            Asked::Copy => {
                let s = card.field(which).text().to_owned();
                cx.write_to_clipboard(ClipboardItem::new_string(s));
            }
            Asked::Submit => {
                if which == Which::Address && card.code.text().is_empty() {
                    self.panel_focus("code", cx).focus(window, cx);
                } else {
                    self.pair_server(cx);
                }
            }
        }
        cx.stop_propagation();
        cx.notify();
    }

    fn render_field(
        &mut self,
        card: &PairCard,
        which: Which,
        window: &Window,
        cx: &mut Context<'_, Self>,
    ) -> Stateful<gpui::Div> {
        let t = self.theme;
        let (id, label, hint) = match which {
            Which::Address => ("address", "Server address", "drivers.example.com"),
            Which::Code => ("code", "Code", "ABCD-EFGH"),
        };
        let focus = self.panel_focus(id, cx);
        let on = focus.is_focused(window) && !self.server_busy;
        let (before, after) = card.shown(which);
        let empty = before.is_empty() && after.is_empty();
        let all = on && card.field(which).all();
        let caret = || {
            div().flex_none().w(px(1.0)).h(px(17.0)).bg(if on && !all {
                t.p_ink
            } else {
                gpui::transparent_black()
            })
        };
        let mut line = div()
            .flex()
            .items_center()
            .min_w_0()
            .overflow_hidden()
            .whitespace_nowrap()
            .text_size(px(14.0))
            .when(all, |e| e.bg(gpui::hsla(0.0, 0.0, 0.5, 0.35)));
        if which == Which::Code {
            line = line.font_family(fonts::NUM_TEXT);
        }
        let line = if empty {
            line.child(caret())
                .child(div().text_color(t.p_mute).opacity(0.7).child(hint))
        } else {
            line.child(before.clone())
                .child(caret())
                .child(after.clone())
        };
        div()
            .id(id)
            .role(Role::TextInput)
            .aria_label(label)
            .aria_placeholder(hint)
            .aria_value(format!("{before}{after}"))
            .track_focus(&focus)
            .on_key_down(cx.listener(move |this, ev, window, cx| {
                this.key_pair(which, ev, window, cx);
            }))
            .h(px(38.0))
            .px(px(12.0))
            .min_w_0()
            .rounded(px(10.0))
            .bg(t.p_wash)
            .when(on, |e| e.shadow(vec![ring(t.p_ink, 1.5)]))
            .cursor_text()
            .flex()
            .items_center()
            .child(line)
    }

    /// The card, while open.
    pub(crate) fn render_pair_card(
        &mut self,
        window: &Window,
        cx: &mut Context<'_, Self>,
    ) -> Option<impl IntoElement + use<>> {
        let card = self.pair_card.clone()?;
        let t = self.theme;
        let busy = self.server_busy;
        let address = self.render_field(&card, Which::Address, window, cx);
        let code = self.render_field(&card, Which::Code, window, cx);
        let guide = self.panel_focus("guide", cx);
        let go = self.panel_focus("dopair", cx);
        Some(
            div()
                .flex_none()
                .h(px(CARD_H))
                .px(px(14.0))
                .flex()
                .flex_col()
                .text_size(px(12.0))
                .line_height(px(17.0))
                .text_color(t.p_mute)
                .child(ABOUT)
                .child(
                    div().flex().pt(px(4.0)).child(
                        div()
                            .id("guide")
                            .role(Role::Link)
                            .aria_label("How to set one up, on GitHub")
                            .track_focus(&guide)
                            .text_color(t.p_ink)
                            .underline()
                            .cursor_pointer()
                            .child(GUIDE)
                            .on_click(cx.listener(|_, _, _, cx| cx.open_url(GUIDE_URL))),
                    ),
                )
                .child(div().pt(px(12.0)).child(address.text_color(t.p_ink)))
                .child(
                    div()
                        .flex()
                        .gap(px(8.0))
                        .pt(px(8.0))
                        .child(code.flex_1().text_color(t.p_ink))
                        .child(
                            div()
                                .id("dopair")
                                .role(Role::Button)
                                .aria_label("Pair")
                                .track_focus(&go)
                                .flex_none()
                                // Wide enough for both labels.
                                .min_w(px(92.0))
                                .h(px(38.0))
                                .px(px(16.0))
                                .rounded(px(19.0))
                                .flex()
                                .items_center()
                                .justify_center()
                                .text_size(px(13.0))
                                .font_weight(FontWeight::SEMIBOLD)
                                .bg(t.p_ink)
                                .text_color(t.p_onink)
                                .opacity(if busy { 0.5 } else { 1.0 })
                                .when(!busy, Styled::cursor_pointer)
                                .child(if busy { "Pairing\u{2026}" } else { "Pair" })
                                .on_click(cx.listener(|this, _, _, cx| this.pair_server(cx))),
                        ),
                )
                .child(div().pt(px(8.0)).child(WHERE)),
        )
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_link_fills_in_both_fields() {
        let c = PairCard::from_link(
            "detent://pair?url=https%3A%2F%2Fdrivers.example.org&code=K7Q2-9XPM",
        )
        .unwrap();
        assert_eq!(c.address.text(), "drivers.example.org");
        assert_eq!(c.code.text(), "K7Q29XPM");
        // Pasted over the code, too; anything else goes into that field.
        let mut p = PairCard::default();
        p.paste(Which::Code, " abcd-efgh\n");
        assert_eq!((p.address.text(), p.code.text()), ("", "ABCDEFGH"));
        p.paste(
            Which::Code,
            "detent://pair?url=http://10.0.0.5:8740&code=ZZZZ-YYYY",
        );
        assert_eq!((p.address.text(), p.code.text()), ("10.0.0.5", "ZZZZYYYY"));
    }

    #[test]
    fn a_code_is_shown_as_on_the_page() {
        let mut c = PairCard::filled("", "abcdefgh");
        assert_eq!(c.shown(Which::Code), ("ABCD-EFGH".into(), String::new()));
        let left = Press {
            key: "left",
            ..Press::default()
        };
        for _ in 0..5 {
            c.press(Which::Code, left);
        }
        assert_eq!(c.shown(Which::Code), ("ABC".into(), "D-EFGH".into()));
        assert_eq!(PairCard::filled("", "abcd").shown(Which::Code).0, "ABCD");
    }
}
