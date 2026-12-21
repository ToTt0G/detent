//! The prototype's line icons, drawn as stroked paths (no SVG assets).
//!
//! Each icon is described in its SVG viewBox units (24, 16, 12 or 10) and
//! scaled to the element's size; stroke widths are in the same units, as in
//! the prototype's CSS.

use std::f32::consts::PI;

use gpui::{Hsla, IntoElement, Styled, canvas, px};

use crate::{
    geom::{D2R, Pt},
    paint::Painter,
};

/// Every icon the app draws outside the dial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Icon {
    Scan,
    Check,
    Retry,
    Skip,
    Power,
    /// The knob's ↓ under a count.
    Down,
    /// The list's smaller ↓.
    DownS,
    Arrow,
    /// A missing driver's dotted circle (12 units).
    Nil,
    Bang,
    PowerS,
    /// Include mark tick (12 units).
    MarkTick,
    /// Include mark dash (12 units).
    MarkDash,
    Settings,
    History,
    List,
    Back,
    /// Window controls (10 units).
    Minimize,
    Close,
    /// Undo bead.
    Undo,
    /// Remove from the ignored list (10 units).
    Remove,
    /// Add a driver pack folder (10 units).
    Add,
}

/// One part of an icon.
enum Part {
    Line(Vec<Pt>),
    /// Arc: centre, radius, start and end angle in degrees (clockwise).
    Arc(Pt, f32, f32, f32),
    /// A round dot (a zero-length line with round caps): centre, width.
    Dot(Pt, f32),
    Circle(Pt, f32),
}

impl Icon {
    fn units(self) -> f32 {
        match self {
            Self::Nil | Self::MarkTick | Self::MarkDash => 12.0,
            Self::Minimize | Self::Close | Self::Remove | Self::Add => 10.0,
            _ => 24.0,
        }
    }

    fn parts(self) -> Vec<Part> {
        use Part::{Arc, Circle, Dot, Line};
        match self {
            Self::Scan => vec![
                Circle((10.5, 10.5), 6.0),
                Line(vec![(15.0, 15.0), (20.0, 20.0)]),
            ],
            Self::Check => vec![Line(vec![(5.0, 12.5), (9.5, 17.0), (19.0, 7.5)])],
            Self::Retry => vec![
                Arc((12.0, 12.0), 8.0, 0.0, 312.5),
                Line(vec![(17.4, 6.1), (20.0, 8.5)]),
                Line(vec![(20.0, 3.5), (20.0, 8.5), (15.0, 8.5)]),
            ],
            Self::Skip => vec![
                Arc((12.0, 14.46), 7.5, 179.7, 324.4),
                Line(vec![(19.5, 5.0), (19.5, 10.5), (14.0, 10.5)]),
                Dot((12.0, 18.5), 2.4),
            ],
            Self::Power => vec![
                Line(vec![(12.0, 3.5), (12.0, 11.5)]),
                Arc((12.0, 12.107), 7.5, -45.04, 225.04 - 360.0 + 360.0),
            ],
            Self::Down => vec![
                Line(vec![(12.0, 4.0), (12.0, 18.0)]),
                Line(vec![(6.0, 12.5), (12.0, 18.5), (18.0, 12.5)]),
            ],
            Self::DownS => vec![
                Line(vec![(12.0, 5.0), (12.0, 18.0)]),
                Line(vec![(6.5, 12.5), (12.0, 18.0), (17.5, 12.5)]),
            ],
            Self::Arrow => vec![
                Line(vec![(4.0, 12.0), (19.0, 12.0)]),
                Line(vec![(14.0, 6.5), (19.5, 12.0), (14.0, 17.5)]),
            ],
            Self::Nil => (0..9)
                .map(|k| {
                    // stroke-dasharray 1.4 2.2 around r 4.5: nine short dashes.
                    let a0 = k as f32 * 40.0 - 90.0;
                    Arc((6.0, 6.0), 4.5, a0, a0 + 1.4 / (4.5 * D2R))
                })
                .collect(),
            Self::Bang => vec![
                Line(vec![(12.0, 5.5), (12.0, 13.5)]),
                Dot((12.0, 18.0), 2.6),
            ],
            Self::PowerS => vec![
                Line(vec![(12.0, 4.0), (12.0, 11.0)]),
                Arc((12.0, 12.495), 7.0, -46.7, 226.7),
            ],
            Self::MarkTick => vec![Line(vec![(2.5, 6.4), (4.8, 8.7), (9.5, 3.7)])],
            Self::MarkDash => vec![Line(vec![(3.0, 6.0), (9.0, 6.0)])],
            Self::Settings => vec![
                Line(vec![(4.0, 8.0), (13.0, 8.0)]),
                Line(vec![(18.5, 8.0), (20.0, 8.0)]),
                Line(vec![(4.0, 16.0), (5.5, 16.0)]),
                Line(vec![(11.0, 16.0), (20.0, 16.0)]),
                Circle((15.75, 8.0), 2.25),
                Circle((8.25, 16.0), 2.25),
            ],
            Self::History => vec![
                Arc((12.0, 12.0), 7.5, -135.0, 180.0),
                Line(vec![(6.7, 6.7), (4.5, 9.0)]),
                Line(vec![(4.5, 4.5), (4.5, 9.0), (9.0, 9.0)]),
                Line(vec![(12.0, 8.0), (12.0, 12.2), (14.8, 14.0)]),
            ],
            Self::List => vec![
                Line(vec![(9.0, 7.0), (20.0, 7.0)]),
                Line(vec![(9.0, 12.0), (20.0, 12.0)]),
                Line(vec![(9.0, 17.0), (20.0, 17.0)]),
                Dot((4.5, 7.0), 2.2),
                Dot((4.5, 12.0), 2.2),
                Dot((4.5, 17.0), 2.2),
            ],
            Self::Back => vec![Line(vec![(14.5, 6.0), (8.5, 12.0), (14.5, 18.0)])],
            Self::Minimize => vec![Line(vec![(0.0, 5.5), (10.0, 5.5)])],
            Self::Close => vec![
                Line(vec![(0.5, 0.5), (9.5, 9.5)]),
                Line(vec![(9.5, 0.5), (0.5, 9.5)]),
            ],
            Self::Undo => vec![
                Line(vec![(9.0, 14.0), (4.0, 9.0), (9.0, 4.0)]),
                Line(vec![(4.0, 9.0), (14.5, 9.0)]),
                Arc((14.5, 14.5), 5.5, -90.0, 90.0),
                Line(vec![(14.5, 20.0), (11.0, 20.0)]),
            ],
            Self::Remove => vec![
                Line(vec![(1.0, 1.0), (9.0, 9.0)]),
                Line(vec![(9.0, 1.0), (1.0, 9.0)]),
            ],
            Self::Add => vec![
                Line(vec![(5.0, 0.5), (5.0, 9.5)]),
                Line(vec![(0.5, 5.0), (9.5, 5.0)]),
            ],
        }
    }
}

/// An icon element `size` px square, stroked `stroke` viewBox units wide.
pub(crate) fn icon(kind: Icon, size: f32, stroke: f32, color: Hsla) -> impl IntoElement {
    canvas(
        |_, _, _| {},
        move |bounds, (), window, _| {
            let k = size / kind.units();
            let p = Painter {
                origin: bounds.origin,
            };
            let sc = |q: Pt| (q.0 * k, q.1 * k);
            // Window controls are square-capped; everything else is round.
            let cap = if matches!(kind, Icon::Minimize | Icon::Close) {
                gpui::LineCap::Butt
            } else {
                gpui::LineCap::Round
            };
            for part in kind.parts() {
                match part {
                    Part::Line(pts) => {
                        let pts: Vec<Pt> = pts.into_iter().map(sc).collect();
                        p.stroke_cap(window, &pts, false, stroke * k, color, cap);
                    }
                    Part::Arc(c, r, a0, a1) => {
                        let pts = crate::geom::arc(sc(c), r * k, a0, a1);
                        p.stroke(window, &pts, false, stroke * k, color);
                    }
                    Part::Dot(c, w) => p.disc(window, sc(c), w * k / 2.0, color),
                    Part::Circle(c, r) => {
                        let pts = crate::geom::circle(sc(c), r * k);
                        p.stroke(window, &pts, true, stroke * k, color);
                    }
                }
            }
        },
    )
    .size(px(size))
    .flex_none()
}

/// Rotation helper for the chevron (0 = pointing right, 1 = pointing down).
pub(crate) fn chevron(open: f32, size: f32, stroke: f32, color: Hsla) -> impl IntoElement {
    canvas(
        |_, _, _| {},
        move |bounds, (), window, _| {
            let k = size / 16.0;
            let a = open.clamp(0.0, 1.0) * PI / 2.0;
            let (sn, cs) = a.sin_cos();
            let rot = |q: Pt| {
                let (x, y) = (q.0 - 8.0, q.1 - 8.0);
                ((x * cs - y * sn + 8.0) * k, (x * sn + y * cs + 8.0) * k)
            };
            let pts: Vec<Pt> = [(6.0, 3.5), (10.5, 8.0), (6.0, 12.5)]
                .into_iter()
                .map(rot)
                .collect();
            Painter {
                origin: bounds.origin,
            }
            .stroke(window, &pts, false, stroke * k, color);
        },
    )
    .size(px(size))
    .flex_none()
}
