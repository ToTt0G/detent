//! The dial: a track ring plus a filled arc, custom-drawn with `PathBuilder`.

use std::f32::consts::{PI, TAU};

use gpui::{IntoElement, PathBuilder, Pixels, Point, Styled, canvas, point, px, rgb};

/// A ring of outer diameter `diameter` and thickness `thickness`, filled
/// clockwise from 12 o'clock to `progress` (0.0..=1.0).
pub(crate) fn ring(progress: f32, diameter: f32, thickness: f32) -> impl IntoElement {
    let progress = progress.clamp(0.0, 1.0);
    canvas(
        |_, _, _| {},
        move |bounds, (), window, _| {
            let center = bounds.center();
            let outer = diameter / 2.0;
            let inner = outer - thickness;
            if let Some(track) = annulus_sector(center, outer, inner, 0.0, 0.9999) {
                window.paint_path(track, rgb(0x0026_2a30));
            }
            if progress > 0.0
                && let Some(arc) = annulus_sector(center, outer, inner, 0.0, progress)
            {
                window.paint_path(arc, rgb(0x004c_c38a));
            }
        },
    )
    .size(px(diameter))
}

/// Point on a circle; angle 0 is 12 o'clock, increasing clockwise.
fn polar(center: Point<Pixels>, radius: f32, turns: f32) -> Point<Pixels> {
    let a = turns * TAU - PI / 2.0;
    point(
        center.x + px(radius * a.cos()),
        center.y + px(radius * a.sin()),
    )
}

/// Closed shape between two concentric arcs from `start` to `end` (in turns).
fn annulus_sector(
    center: Point<Pixels>,
    outer: f32,
    inner: f32,
    start: f32,
    end: f32,
) -> Option<gpui::Path> {
    let large = end - start > 0.5;
    let mut b = PathBuilder::fill();
    b.move_to(polar(center, outer, start));
    b.arc_to(
        point(px(outer), px(outer)),
        px(0.),
        large,
        true,
        polar(center, outer, end),
    );
    b.line_to(polar(center, inner, end));
    b.arc_to(
        point(px(inner), px(inner)),
        px(0.),
        large,
        false,
        polar(center, inner, start),
    );
    b.close();
    b.build().ok()
}
