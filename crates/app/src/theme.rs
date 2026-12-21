//! The bone colour tokens (SPEC §2), light and dark. The scheme follows the OS
//! setting live; there is no in-app switch.

use gpui::{BoxShadow, Hsla, Rgba, WindowAppearance, point, px};

/// Light or dark side of bone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scheme {
    Light,
    Dark,
}

impl Scheme {
    /// The scheme for the window's current OS appearance.
    pub(crate) fn from_appearance(a: WindowAppearance) -> Self {
        match a {
            WindowAppearance::Dark | WindowAppearance::VibrantDark => Self::Dark,
            WindowAppearance::Light | WindowAppearance::VibrantLight => Self::Light,
        }
    }
}

/// Every colour the app draws with. Inside the plate `ink`, `mute`, `line`,
/// `onink` and `wash` mean their `p-` values (SPEC §2), so they are kept apart.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Theme {
    /// Desk (window background).
    pub bg: Hsla,
    /// Desk text and leader lines.
    pub ink: Hsla,
    /// Desk secondary text.
    pub mute: Hsla,
    /// Desk hover fill.
    pub wash: Hsla,
    /// Dial plate, panels, tooltips.
    pub plate: Hsla,
    pub p_ink: Hsla,
    pub p_mute: Hsla,
    pub p_line: Hsla,
    pub p_onink: Hsla,
    pub p_wash: Hsla,
    /// Waiting arc, skipped outline, quiet button outline.
    pub pend: Hsla,
    /// Installed (jade).
    pub ok: Hsla,
    /// Downloaded sleeve.
    pub dl: Hsla,
    pub amber: Hsla,
    pub onamber: Hsla,
    pub red: Hsla,
    pub onbad: Hsla,
    /// 1 px plate outline.
    pub edge: Hsla,
    /// Plate drop shadow.
    pub shadow: Hsla,
    /// Window Close hover.
    pub close_bg: Hsla,
    pub close_fg: Hsla,
    /// Restart / app-update cover.
    pub veil: Hsla,
}

fn hex(v: u32) -> Hsla {
    rgba(v, 1.0)
}

fn rgba(v: u32, a: f32) -> Hsla {
    Rgba {
        r: f32::from(u8::try_from((v >> 16) & 0xff).unwrap_or(0)) / 255.0,
        g: f32::from(u8::try_from((v >> 8) & 0xff).unwrap_or(0)) / 255.0,
        b: f32::from(u8::try_from(v & 0xff).unwrap_or(0)) / 255.0,
        a,
    }
    .into()
}

impl Theme {
    /// The tokens for `scheme`.
    pub(crate) fn new(scheme: Scheme) -> Self {
        match scheme {
            Scheme::Light => Self {
                bg: hex(0xDCDFD8),
                ink: hex(0x1E2320),
                mute: hex(0x58615B),
                wash: rgba(0x5A645C, 0.10),
                plate: hex(0xF7F7F2),
                p_ink: hex(0x1E2320),
                p_mute: hex(0x58615B),
                p_line: hex(0xC9CFC6),
                p_onink: hex(0xF7F7F2),
                p_wash: rgba(0x5A645C, 0.10),
                pend: hex(0x838C84),
                ok: hex(0x1E7A57),
                dl: hex(0xA9CDBB),
                amber: hex(0xC27C12),
                onamber: hex(0x1E2320),
                red: hex(0xC93A26),
                onbad: hex(0xFFFFFF),
                edge: rgba(0x1E2320, 0.08),
                shadow: rgba(0x28342C, 0.32),
                close_bg: hex(0xC42B1C),
                close_fg: hex(0xFFFFFF),
                veil: hex(0x0B0D0C),
            },
            Scheme::Dark => Self {
                bg: hex(0x1D201E),
                ink: hex(0xE8EBE5),
                mute: hex(0x9BA49D),
                wash: rgba(0xFFFFFF, 0.07),
                plate: hex(0x272B28),
                p_ink: hex(0xE8EBE5),
                p_mute: hex(0x9BA49D),
                p_line: hex(0x363B37),
                p_onink: hex(0x1D201E),
                p_wash: rgba(0xFFFFFF, 0.07),
                pend: hex(0x778078),
                ok: hex(0x52C394),
                dl: hex(0x35634F),
                amber: hex(0xF0B44E),
                onamber: hex(0x1D201E),
                red: hex(0xFF6A52),
                onbad: hex(0x1D201E),
                edge: rgba(0xFFFFFF, 0.06),
                shadow: rgba(0x000000, 0.55),
                close_bg: hex(0xC42B1C),
                close_fg: hex(0xFFFFFF),
                veil: hex(0x0B0D0C),
            },
        }
    }

    /// The plate's shadow: a 1 px `edge` outline plus a soft drop (SPEC §2).
    /// GPUI's `blur_radius` is the Gaussian sigma; a CSS blur radius B has
    /// sigma B / 2, so the CSS numbers are halved here.
    pub(crate) fn plate_shadow(&self) -> Vec<BoxShadow> {
        vec![
            shadow(self.edge, 0.0, 0.0, 1.0),
            BoxShadow {
                color: self.shadow,
                offset: point(px(0.), px(34.)),
                blur_radius: px(30.), // CSS blur 60
                spread_radius: px(-34.),
                inset: false,
            },
        ]
    }

    /// A toolbar tooltip's shadow, as the prototype draws it:
    /// `0 0 0 1px edge, 0 8px 16px -10px shadow`.
    pub(crate) fn tip_shadow(&self) -> Vec<BoxShadow> {
        vec![
            shadow(self.edge, 0.0, 0.0, 1.0),
            BoxShadow {
                color: self.shadow,
                offset: point(px(0.), px(8.)),
                blur_radius: px(8.), // CSS blur 16
                spread_radius: px(-10.),
                inset: false,
            },
        ]
    }

    /// The smaller shadow of the undo bead.
    pub(crate) fn bead_shadow(&self) -> Vec<BoxShadow> {
        vec![
            shadow(self.edge, 0.0, 0.0, 1.0),
            BoxShadow {
                color: self.shadow,
                offset: point(px(0.), px(14.)),
                blur_radius: px(13.), // CSS blur 26
                spread_radius: px(-16.),
                inset: false,
            },
        ]
    }
}

/// A hard outline shadow (no blur): `spread` px around the element.
pub(crate) fn shadow(color: Hsla, x: f32, y: f32, spread: f32) -> BoxShadow {
    BoxShadow {
        color,
        offset: point(px(x), px(y)),
        blur_radius: px(0.),
        spread_radius: px(spread),
        inset: false,
    }
}

/// An inset ring of `width` px (CSS `box-shadow: inset 0 0 0 w`).
pub(crate) fn ring(color: Hsla, width: f32) -> BoxShadow {
    BoxShadow {
        color,
        offset: point(px(0.), px(0.)),
        blur_radius: px(0.),
        spread_radius: px(width),
        inset: true,
    }
}

/// `color` at `alpha` × its own alpha.
pub(crate) fn alpha(color: Hsla, a: f32) -> Hsla {
    Hsla {
        a: color.a * a.clamp(0.0, 1.0),
        ..color
    }
}

/// Linear mix of two colours in RGB (CSS colour transitions), `k` from `a` to `b`.
pub(crate) fn mix(a: Hsla, b: Hsla, k: f32) -> Hsla {
    let k = k.clamp(0.0, 1.0);
    if k <= 0.0 {
        return a;
    }
    if k >= 1.0 {
        return b;
    }
    let (ra, rb) = (a.to_rgb(), b.to_rgb());
    gpui::Rgba {
        r: ra.r + (rb.r - ra.r) * k,
        g: ra.g + (rb.g - ra.g) * k,
        b: ra.b + (rb.b - ra.b) * k,
        a: ra.a + (rb.a - ra.a) * k,
    }
    .into()
}
