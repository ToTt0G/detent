//! Turns the dial's shapes (from [`crate::geom`]) into GPUI paths and quads.
//!
//! Everything on the dial is plain 2D: filled annular sectors, stroked
//! outlines and polylines, discs and a few numerals (SPEC §2: no blur,
//! filters, blend modes or masks).

use gpui::{
    App, Bounds, FontWeight, Hsla, LineCap, LineJoin, PathBuilder, PathStyle, Pixels, Point,
    SharedString, StrokeOptions, TextAlign, TextRun, Window, fill, point, px, size,
};

use crate::{
    fonts,
    geom::{self, Glyph, Pt},
};

/// Paints in stage coordinates, offset by the canvas origin.
pub(crate) struct Painter {
    pub origin: Point<Pixels>,
}

impl Painter {
    fn pt(&self, p: Pt) -> Point<Pixels> {
        point(self.origin.x + px(p.0), self.origin.y + px(p.1))
    }

    /// Fills a closed outline.
    pub(crate) fn fill(&self, window: &mut Window, pts: &[Pt], color: Hsla) {
        if pts.len() < 3 || color.a <= 0.003 {
            return;
        }
        let mut b = PathBuilder::fill();
        let pp: Vec<Point<Pixels>> = pts.iter().map(|&p| self.pt(p)).collect();
        b.add_polygon(&pp, true);
        if let Ok(path) = b.build() {
            window.paint_path(path, color);
        }
    }

    /// Strokes a polyline (`closed` joins the ends) with round caps and joins.
    pub(crate) fn stroke(
        &self,
        window: &mut Window,
        pts: &[Pt],
        closed: bool,
        width: f32,
        color: Hsla,
    ) {
        self.stroke_cap(window, pts, closed, width, color, LineCap::Round);
    }

    /// Strokes with a chosen cap.
    pub(crate) fn stroke_cap(
        &self,
        window: &mut Window,
        pts: &[Pt],
        closed: bool,
        width: f32,
        color: Hsla,
        cap: LineCap,
    ) {
        if pts.len() < 2 || color.a <= 0.003 || width <= 0.0 {
            return;
        }
        let mut b = PathBuilder::stroke(px(width)).with_style(PathStyle::Stroke(StrokeOptions {
            line_width: width,
            line_cap: cap,
            line_join: LineJoin::Round,
            miter_limit: 4.0,
        }));
        let pp: Vec<Point<Pixels>> = pts.iter().map(|&p| self.pt(p)).collect();
        b.add_polygon(&pp, closed);
        if let Ok(path) = b.build() {
            window.paint_path(path, color);
        }
    }

    /// A filled disc.
    pub(crate) fn disc(&self, window: &mut Window, c: Pt, r: f32, color: Hsla) {
        if r <= 0.05 || color.a <= 0.003 {
            return;
        }
        let o = self.pt((c.0 - r, c.1 - r));
        window.paint_quad(
            fill(Bounds::new(o, size(px(2.0 * r), px(2.0 * r))), color).corner_radii(px(r)),
        );
    }

    /// A filled annular sector (see [`geom::sector`]).
    #[allow(
        clippy::too_many_arguments,
        reason = "mirrors the spec's band(r, a0, a1, h, colour, rc)"
    )]
    pub(crate) fn band(
        &self,
        window: &mut Window,
        c: Pt,
        r: f32,
        a0: f32,
        a1: f32,
        h: f32,
        color: Hsla,
        rc: f32,
    ) {
        if let Some(p) = geom::sector(c, r, a0, a1, h, rc) {
            self.fill(window, &p, color);
        }
    }

    /// The outline of an annular sector.
    #[allow(
        clippy::too_many_arguments,
        reason = "mirrors band() plus a line width"
    )]
    pub(crate) fn outline(
        &self,
        window: &mut Window,
        c: Pt,
        r: f32,
        a0: f32,
        a1: f32,
        h: f32,
        color: Hsla,
        lw: f32,
        rc: f32,
    ) {
        if let Some(p) = geom::sector(c, r, a0, a1, h, rc) {
            self.stroke(window, &p, true, lw, color);
        }
    }

    /// A glyph on a disc.
    pub(crate) fn glyph(&self, window: &mut Window, g: Glyph, x: f32, y: f32, s: f32, color: Hsla) {
        let (lines, dots) = geom::glyph(g, x, y, s);
        for l in &lines {
            self.stroke(window, l, false, 1.7 * s, color);
        }
        for (c, r) in dots {
            self.disc(window, c, r, color);
        }
    }

    /// A numeral centred at `c`.
    pub(crate) fn number(
        &self,
        window: &mut Window,
        cx: &mut App,
        text: &str,
        c: Pt,
        font_size: f32,
        color: Hsla,
    ) {
        let text: SharedString = text.to_owned().into();
        let run = TextRun {
            len: text.len(),
            font: fonts::font(fonts::NUM, FontWeight::SEMIBOLD),
            color,
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        let line = window
            .text_system()
            .shape_line(text, px(font_size), &[run], None);
        let w = f32::from(line.width);
        let lh = font_size * 1.2;
        let o = self.pt((c.0 - w / 2.0, c.1 - lh / 2.0 + 0.5));
        let _ = line.paint(o, px(lh), TextAlign::Left, None, window, cx);
    }
}

/// Width of `text` in Instrument Sans at `size` and `weight` (label fitting).
pub(crate) fn measure(window: &mut Window, text: &str, size: f32, weight: FontWeight) -> f32 {
    if text.is_empty() {
        return 0.0;
    }
    let text: SharedString = text.to_owned().into();
    let run = TextRun {
        len: text.len(),
        font: fonts::font(fonts::TEXT, weight),
        color: gpui::black(),
        background_color: None,
        underline: None,
        strikethrough: None,
    };
    f32::from(
        window
            .text_system()
            .shape_line(text, px(size), &[run], None)
            .width,
    )
}
