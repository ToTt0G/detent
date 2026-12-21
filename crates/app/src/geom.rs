//! Pure layout math for the dial (SPEC §4, §5): sizes, how the rim is divided,
//! the hover lens, hit-testing, label columns and placement, middle truncation
//! and the shapes the painter fills or strokes. No GPUI types, so all of it is
//! unit-tested on any OS.
//!
//! Angles are in degrees, clockwise, 0° at 3 o'clock (so −90° is 12 o'clock),
//! matching the spec. Positions are in stage coordinates (the stage is the
//! window below the 38 px title bar).

use std::f32::consts::{PI, TAU};

/// Label pitch: the minimum vertical distance between two names.
pub(crate) const LABEL_PITCH: f32 = 22.0;
/// Degrees → radians.
pub(crate) const D2R: f32 = PI / 180.0;

/// A point.
pub(crate) type Pt = (f32, f32);

/// Sizes derived from the window (SPEC §4, §5.1).
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Dims {
    /// Stage width and height.
    pub sw: f32,
    pub sh: f32,
    /// Plate centre.
    pub cx: f32,
    pub cy: f32,
    /// Dial diameter.
    pub d: f32,
    /// Rim centre radius.
    pub r: f32,
    /// Rim thickness.
    pub w: f32,
    /// Pixels per degree along the rim.
    pub px_deg: f32,
    /// How many name labels fit in two columns.
    pub cap: usize,
    /// Group threshold: more drivers than this are shown as groups.
    pub max_drivers: usize,
    /// A group with more drivers than this opens the list instead of zooming.
    pub max_zoom: usize,
}

/// Title bar height.
pub(crate) const TITLEBAR_H: f32 = 38.0;
/// Gap between the plate and the slot, plus the slot's height.
const SLOT_BLOCK: f32 = 30.0 + 46.0;
/// The stage column's bottom padding.
const STAGE_PAD_BOTTOM: f32 = 30.0;

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "small, non-negative counts"
)]
fn floor_usize(v: f32) -> usize {
    v.max(0.0).floor() as usize
}

impl Dims {
    /// Dimensions for a window of `win_w` × `win_h` logical px.
    pub(crate) fn new(win_w: f32, win_h: f32) -> Self {
        let sw = win_w;
        let sh = (win_h - TITLEBAR_H).max(0.0);
        let d = (0.52 * win_h).min(0.36 * win_w).clamp(220.0, 320.0);
        let r = 0.44 * d;
        let w = 0.052 * d;
        let px_deg = r * D2R;
        let rows = floor_usize((sh - 18.0 - 66.0) / LABEL_PITCH) + 1;
        let cap = 2 * rows.max(1);
        let max_drivers = floor_usize(TAU * r / 14.0).min(cap);
        let max_zoom = floor_usize(TAU * r / 7.0);
        // The column (plate, 30 px gap, 46 px slot) is centred above 30 px of padding.
        let top = (sh - STAGE_PAD_BOTTOM - (d + SLOT_BLOCK)) / 2.0;
        Self {
            sw,
            sh,
            cx: sw / 2.0,
            cy: top + d / 2.0,
            d,
            r,
            w,
            px_deg,
            cap,
            max_drivers,
            max_zoom,
        }
    }

    /// Radius of the inner marks (queue numbers, flags, hover disc).
    pub(crate) fn rq(&self) -> f32 {
        self.r - 1.95 * self.w
    }

    /// Top of the slot under the plate.
    pub(crate) fn slot_top(&self) -> f32 {
        self.cy + self.d / 2.0 + 30.0
    }

    /// Point at `radius` and `deg`.
    pub(crate) fn polar(&self, radius: f32, deg: f32) -> Pt {
        polar((self.cx, self.cy), radius, deg)
    }
}

/// Point on a circle around `c`.
pub(crate) fn polar(c: Pt, radius: f32, deg: f32) -> Pt {
    let a = deg * D2R;
    (c.0 + radius * a.cos(), c.1 + radius * a.sin())
}

/// Something on the rim that can be pointed at, focused or labelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Key {
    /// A driver (index into the model's drivers).
    Driver(usize),
    /// A group (index into the groups, in ring order).
    Group(usize),
    /// The folded stub of a zoomed ring: the way back.
    Back,
    /// The "+N" label at the end of a full column.
    More(Side),
}

/// Label column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Side {
    Right,
    Left,
}

impl Side {
    /// +1 for the right column, −1 for the left.
    pub(crate) fn sign(self) -> f32 {
        match self {
            Self::Right => 1.0,
            Self::Left => -1.0,
        }
    }

    fn of(mid: Option<f32>) -> Self {
        match mid {
            Some(m) if (m * D2R).cos() < -1e-6 => Self::Left,
            _ => Self::Right,
        }
    }
}

/// Drivers or groups on the rim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Level {
    Drivers,
    Groups,
}

/// The level for `n` drivers.
pub(crate) fn level(n: usize, dims: &Dims) -> Level {
    if n > dims.max_drivers {
        Level::Groups
    } else {
        Level::Drivers
    }
}

/// The rim in ring order: groups of driver indices (device-class order).
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Ring {
    /// Driver indices per group.
    pub groups: Vec<Vec<usize>>,
    /// One past the largest driver index (sizes the per-driver vectors).
    pub slots: usize,
}

impl Ring {
    /// Number of drivers.
    pub(crate) fn len(&self) -> usize {
        self.groups.iter().map(Vec::len).sum()
    }

    /// Every driver, in ring order.
    pub(crate) fn order(&self) -> impl Iterator<Item = usize> + '_ {
        self.groups.iter().flatten().copied()
    }

    /// The group holding driver `i`.
    pub(crate) fn group_of(&self, i: usize) -> Option<usize> {
        self.groups.iter().position(|g| g.contains(&i))
    }
}

/// Inputs of [`layout`] besides the ring.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct LayoutParams {
    pub level: Level,
    /// The open group (group level only).
    pub zoom: Option<usize>,
    /// One driver and not scanning: it spans 120° until installed.
    pub single: bool,
    /// The single driver is installed (it then spans 360°).
    pub single_done: bool,
    /// Degrees held back for the scan's seeker.
    pub seek: f32,
    /// Seal target, 0..1: gaps close on a finished ring.
    pub seal: f32,
}

/// The hover lens: the arc under the pointer widens around a fixed centre.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Lens {
    /// Extra weight per driver; `hot` keeps its midpoint at `mid`.
    Driver {
        weights: Vec<(usize, f32)>,
        hot: usize,
        mid: f32,
    },
    /// A whole group widened by `amp`.
    Group { group: usize, amp: f32, mid: f32 },
}

/// Where everything sits on the rim.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Layout {
    /// Per driver index: its slot `[s, e]`.
    pub slot: Vec<Option<(f32, f32)>>,
    /// Per group: start and end.
    pub groups: Vec<(f32, f32)>,
    /// The folded stub of a zoomed ring.
    pub stub: Option<(f32, f32)>,
}

impl Layout {
    /// Midpoint of `key`, if it is on the rim.
    pub(crate) fn mid(&self, key: Key) -> Option<f32> {
        self.span(key).map(|(s, e)| (s + e) / 2.0)
    }

    /// Span of `key`.
    pub(crate) fn span(&self, key: Key) -> Option<(f32, f32)> {
        match key {
            Key::Back => self.stub,
            Key::Group(g) => self.groups.get(g).copied(),
            Key::Driver(i) => self.slot.get(i).copied().flatten(),
            Key::More(_) => None,
        }
    }
}

/// Divides the rim (SPEC §5.2). Each driver owns an equal slot; gaps are drawn
/// inside the slot by the painter.
pub(crate) fn layout(ring: &Ring, dims: &Dims, p: &LayoutParams, lens: Option<&Lens>) -> Layout {
    let n = ring.len();
    let mut out = Layout {
        slot: vec![None; ring.slots],
        groups: Vec::with_capacity(ring.groups.len()),
        stub: None,
    };
    if n == 0 {
        return out;
    }
    let weight = |i: usize| -> f32 {
        1.0 + match lens {
            Some(Lens::Driver { weights, .. }) => weights
                .iter()
                .find(|(j, _)| *j == i)
                .map_or(0.0, |(_, w)| *w),
            _ => 0.0,
        }
    };
    let ngroups = ring.groups.len();
    let zoomed = p.zoom.filter(|&z| p.level == Level::Groups && z < ngroups);
    #[allow(clippy::cast_precision_loss, reason = "small counts")]
    if let Some(z) = zoomed {
        let zg = &ring.groups[z];
        let rest = n - zg.len();
        let stub = if rest > 0 {
            20.0_f32.max(32.0 / dims.px_deg)
        } else {
            0.0
        };
        let gz = if rest > 0 { 3.0 } else { 0.0 };
        let (a0, a1) = (-90.0 + gz, 270.0 - stub - gz);
        let ws: f32 = zg.iter().map(|&i| weight(i)).sum();
        let mut a = a0;
        for &i in zg {
            let sp = (a1 - a0) * weight(i) / if ws > 0.0 { ws } else { 1.0 };
            out.slot[i] = Some((a, a + sp));
            a += sp;
        }
        let per = if rest > 0 { stub / rest as f32 } else { 0.0 };
        let mut a = 270.0 - stub;
        for k in 1..ngroups {
            let gi = (z + k) % ngroups;
            // Groups before the open one fold back anticlockwise.
            let off = if gi < z { -360.0 } else { 0.0 };
            for &i in &ring.groups[gi] {
                out.slot[i] = Some((a + off, a + per + off));
                a += per;
            }
        }
        out.stub = Some((270.0 - stub, 270.0));
    } else {
        let total = if p.single && !p.single_done {
            120.0
        } else {
            360.0
        } - p.seek;
        let ggap = if p.single {
            0.0
        } else if p.level == Level::Groups {
            (7.0 / dims.px_deg).clamp(1.5, 6.0)
        } else if n > 12 {
            4.0 / dims.px_deg
        } else {
            0.0
        } * (1.0 - p.seal);
        let avail = total - ngroups as f32 * ggap;
        // At group level a group is never narrower than 28 px.
        let min_c = if p.level == Level::Groups {
            (28.0 / dims.px_deg) / (avail / n as f32)
        } else {
            0.0
        };
        let gw: Vec<f32> = ring
            .groups
            .iter()
            .enumerate()
            .map(|(gi, g)| {
                if p.level == Level::Groups {
                    let amp = match lens {
                        Some(Lens::Group { group, amp, .. }) if *group == gi => *amp,
                        _ => 0.0,
                    };
                    (g.len() as f32).max(min_c) * (1.0 + amp)
                } else {
                    g.iter().map(|&i| weight(i)).sum()
                }
            })
            .collect();
        let sum: f32 = gw.iter().sum();
        let ws = if sum > 0.0 { sum } else { 1.0 };
        let mut a = -90.0 + ggap / 2.0;
        for (gi, g) in ring.groups.iter().enumerate() {
            let span = avail * gw[gi] / ws;
            if p.level == Level::Groups {
                let per = span / g.len().max(1) as f32;
                for (k, &i) in g.iter().enumerate() {
                    out.slot[i] = Some((a + k as f32 * per, a + (k + 1) as f32 * per));
                }
            } else {
                let mut b = a;
                for &i in g {
                    let sp = if gw[gi] > 0.0 {
                        span * weight(i) / gw[gi]
                    } else {
                        0.0
                    };
                    out.slot[i] = Some((b, b + sp));
                    b += sp;
                }
            }
            a += span + ggap;
        }
    }
    // Keep the widened arc's centre exactly where it was, so the target never
    // slides from under the pointer.
    if let Some(lens) = lens {
        let (target, now) = match lens {
            Lens::Driver { hot, mid, .. } => (*mid, out.slot[*hot].map(|(s, e)| (s + e) / 2.0)),
            Lens::Group { group, mid, .. } => (
                *mid,
                group_span(ring, &out, *group).map(|(s, e)| (s + e) / 2.0),
            ),
        };
        if let Some(now) = now {
            let d = target - now;
            for (s, e) in out.slot.iter_mut().flatten() {
                *s += d;
                *e += d;
            }
        }
    }
    for gi in 0..ngroups {
        out.groups
            .push(group_span(ring, &out, gi).unwrap_or((-90.0, -90.0)));
    }
    out
}

fn group_span(ring: &Ring, l: &Layout, gi: usize) -> Option<(f32, f32)> {
    let g = ring.groups.get(gi)?;
    let s = l.slot.get(*g.first()?).copied().flatten()?.0;
    let e = l.slot.get(*g.last()?).copied().flatten()?.1;
    Some((s, e))
}

/// The lens for the hot key, from the rest layout (SPEC §5.2 "Hover lens").
pub(crate) fn lens_for(
    hot: Key,
    rest: &Layout,
    ring: &Ring,
    level: Level,
    zoom: Option<usize>,
    dims: &Dims,
) -> Option<Lens> {
    match hot {
        Key::Group(g) => {
            if zoom.is_some() {
                return None;
            }
            let (s, e) = *rest.groups.get(g)?;
            let px = ((e - s) * dims.px_deg).max(0.01);
            let amp = ((px + 10.0).max(34.0) / px - 1.0).clamp(0.0, 1.5);
            Some(Lens::Group {
                group: g,
                amp,
                mid: (s + e) / 2.0,
            })
        }
        Key::Driver(i) => {
            let (s, e) = rest.slot.get(i).copied().flatten()?;
            if level == Level::Groups && zoom.is_none() {
                return None;
            }
            let seq: Vec<usize> = match zoom {
                Some(z) if level == Level::Groups => ring.groups.get(z)?.clone(),
                _ => ring.order().collect(),
            };
            let pos = seq.iter().position(|&j| j == i)?;
            let n = seq.len();
            let px = ((e - s) * dims.px_deg).max(0.01);
            let amp = ((px + 8.0).max(26.0) / px - 1.0).clamp(0.0, 3.0);
            let mut weights = Vec::new();
            for (o, f) in [(0_isize, 1.0), (1, 0.45), (-1, 0.45), (2, 0.15), (-2, 0.15)] {
                if o != 0 && n <= 5 {
                    continue;
                }
                let Ok(pos_i) = isize::try_from(pos) else {
                    continue;
                };
                let Ok(n_i) = isize::try_from(n) else {
                    continue;
                };
                let mut q = pos_i + o;
                if zoom.is_none() && n > 5 {
                    q = q.rem_euclid(n_i);
                }
                if let Ok(q) = usize::try_from(q)
                    && q < n
                {
                    weights.push((seq[q], amp * f));
                }
            }
            Some(Lens::Driver {
                weights,
                hot: i,
                mid: (s + e) / 2.0,
            })
        }
        Key::Back | Key::More(_) => None,
    }
}

/// What can be pointed at on the rim right now, in ring order.
pub(crate) fn ring_keys(ring: &Ring, level: Level, zoom: Option<usize>) -> Vec<Key> {
    match (level, zoom) {
        (Level::Drivers, _) => ring.order().map(Key::Driver).collect(),
        (Level::Groups, None) => (0..ring.groups.len()).map(Key::Group).collect(),
        (Level::Groups, Some(z)) => {
            let Some(g) = ring.groups.get(z) else {
                return (0..ring.groups.len()).map(Key::Group).collect();
            };
            let mut keys: Vec<Key> = g.iter().copied().map(Key::Driver).collect();
            if ring.len() > g.len() {
                keys.push(Key::Back);
            }
            keys
        }
    }
}

/// The key under a pointer at stage position `(x, y)` (SPEC §5.2 "Hit-testing").
/// `hover` is the currently hovered key (it keeps the hit within ±12 %).
pub(crate) fn hit(
    dims: &Dims,
    x: f32,
    y: f32,
    keys: &[Key],
    rest: &Layout,
    hover: Option<Key>,
) -> Option<Key> {
    let (dx, dy) = (x - dims.cx, y - dims.cy);
    let r = dx.hypot(dy);
    let band = (1.5 * dims.w).max(14.0);
    if r < dims.r - band || r > dims.r + band || keys.is_empty() {
        return None;
    }
    let mut a = dy.atan2(dx) / D2R;
    if a < -90.0 {
        a += 360.0;
    }
    let inside = |k: Key, slack: f32| -> bool {
        let Some((s, e)) = rest.span(k) else {
            return false;
        };
        let pad = (e - s) * slack;
        (a >= s - pad && a <= e + pad) || (a - 360.0 >= s - pad && a - 360.0 <= e + pad)
    };
    if let Some(h) = hover
        && keys.contains(&h)
        && inside(h, 0.12)
    {
        return Some(h);
    }
    let mut best = None;
    let mut bd = f32::INFINITY;
    for &k in keys {
        let Some((s, e)) = rest.span(k) else {
            continue;
        };
        if inside(k, 0.0) {
            return Some(k);
        }
        let m = (s + e) / 2.0;
        let dd = (a - m)
            .abs()
            .min((a - 360.0 - m).abs())
            .min((a + 360.0 - m).abs())
            - (e - s) / 2.0;
        if dd < bd {
            bd = dd;
            best = Some(k);
        }
    }
    if bd * dims.px_deg < 14.0 { best } else { None }
}

/// Which keys get their own label, and which fold into "+N" per column.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Columns {
    /// Keys with a label, including `More(side)` when a column overflows.
    pub keys: Vec<Key>,
    /// Keys folded into the right column's "+N".
    pub more_right: Vec<Key>,
    /// Keys folded into the left column's "+N".
    pub more_left: Vec<Key>,
}

impl Columns {
    /// The keys folded into `side`'s "+N".
    pub(crate) fn more(&self, side: Side) -> &[Key] {
        match side {
            Side::Right => &self.more_right,
            Side::Left => &self.more_left,
        }
    }

    /// Whether `k` is folded into a "+N".
    pub(crate) fn folded(&self, k: Key) -> bool {
        self.more_right.contains(&k) || self.more_left.contains(&k)
    }
}

/// Splits `keys` into two columns of at most `cap / 2` names (SPEC §5.4).
pub(crate) fn columns(keys: &[Key], rest: &Layout, cap: usize) -> Columns {
    let per = (cap / 2).max(1);
    let mut out = Columns::default();
    for side in [Side::Right, Side::Left] {
        let arr: Vec<Key> = keys
            .iter()
            .copied()
            .filter(|&k| Side::of(rest.mid(k)) == side)
            .collect();
        if arr.len() <= per {
            out.keys.extend(arr);
            continue;
        }
        let back = arr.contains(&Key::Back);
        let ds: Vec<Key> = arr.into_iter().filter(|&k| k != Key::Back).collect();
        let room = per
            .saturating_sub(1 + usize::from(back))
            .max(1)
            .min(ds.len());
        out.keys.extend_from_slice(&ds[..room]);
        out.keys.push(Key::More(side));
        let folded = ds[room..].to_vec();
        match side {
            Side::Right => out.more_right = folded,
            Side::Left => out.more_left = folded,
        }
        if back {
            out.keys.push(Key::Back);
        }
    }
    out
}

/// Where one label sits.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct LabelPos {
    pub key: Key,
    pub side: Side,
    /// x of the label's inner edge (left edge on the right, right edge on the left).
    pub x: f32,
    /// y of the label's first line centre.
    pub y: f32,
}

/// Places the labels in two columns, pushed apart to [`LABEL_PITCH`] and kept
/// inside the stage. Returns the positions and the band `(y0, y1)` they cover.
pub(crate) fn place_labels(
    dims: &Dims,
    cols: &Columns,
    mid: impl Fn(Key) -> Option<f32>,
) -> (Vec<LabelPos>, (f32, f32)) {
    struct Item {
        key: Key,
        side: Side,
        y: f32,
        ly: f32,
    }
    let mut items = Vec::new();
    for &k in &cols.keys {
        let m = match k {
            Key::More(s) => {
                let folded = cols.more(s);
                match (folded.first(), folded.last()) {
                    (Some(&a), Some(&b)) => mid(a).zip(mid(b)).map(|(x, y)| (x + y) / 2.0),
                    _ => None,
                }
            }
            _ => mid(k),
        };
        let Some(m) = m else { continue };
        let side = Side::of(Some(m));
        items.push(Item {
            key: k,
            side,
            y: dims.cy + (m * D2R).sin() * (dims.d / 2.0 + 14.0),
            ly: 0.0,
        });
    }
    let (mut y0, mut y1) = (dims.cy - dims.d / 2.0, dims.cy + dims.d / 2.0);
    let (top, bot) = (18.0, dims.sh - 66.0);
    let mut out = Vec::with_capacity(items.len());
    for side in [Side::Right, Side::Left] {
        let mut arr: Vec<&mut Item> = items.iter_mut().filter(|o| o.side == side).collect();
        arr.sort_by(|a, b| a.y.total_cmp(&b.y));
        for j in 0..arr.len() {
            let floor = if j > 0 {
                arr[j - 1].ly + LABEL_PITCH
            } else {
                top
            };
            arr[j].ly = arr[j].y.max(floor);
        }
        for j in (0..arr.len()).rev() {
            let ceil = if j + 1 < arr.len() {
                arr[j + 1].ly - LABEL_PITCH
            } else {
                bot
            };
            arr[j].ly = arr[j].ly.min(ceil);
        }
        for o in arr {
            out.push(LabelPos {
                key: o.key,
                side,
                x: dims.cx + side.sign() * (dims.d / 2.0 + 40.0),
                y: o.ly,
            });
            y0 = y0.min(o.ly - 14.0);
            y1 = y1.max(o.ly + 30.0);
        }
    }
    (out, (y0, y1))
}

/// A label for a key folded into "+N" that is pointed at directly.
pub(crate) fn lone_label(dims: &Dims, key: Key, mid: f32) -> LabelPos {
    let side = Side::of(Some(mid));
    LabelPos {
        key,
        side,
        x: dims.cx + side.sign() * (dims.d / 2.0 + 40.0),
        // Not `clamp`: it panics when the stage is shorter than 84 px (a
        // window GPUI reports as 0 × 0 while minimized).
        y: (dims.cy + (mid * D2R).sin() * (dims.d / 2.0 + 14.0))
            .min(dims.sh - 66.0)
            .max(18.0),
    }
}

/// Reveal stagger for the `j`-th of `n` labels, in ms (SPEC §5.4).
pub(crate) fn reveal_delay_ms(j: usize, n: usize) -> u64 {
    let step = if n > 10 { n.div_ceil(10) } else { 1 };
    u64::try_from((j / step) * 38).unwrap_or(u64::MAX).min(400)
}

/// Truncates `text` in the middle to fit `max_w`: about 58 % head and 42 %
/// tail, the tail starting on a word boundary when one is within 4
/// characters, joined by `…` (SPEC §5.4). `measure` gives a string's width.
pub(crate) fn fit(text: &str, max_w: f32, mut measure: impl FnMut(&str) -> f32) -> String {
    if measure(text) <= max_w {
        return text.to_owned();
    }
    let chars: Vec<char> = text.chars().collect();
    let len = chars.len();
    if len < 4 {
        return text.to_owned();
    }
    let cut = |n: usize| -> String {
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss,
            reason = "small counts"
        )]
        let mut tail = ((n as f32 * 0.42).round() as usize).max(1);
        let mut head = n.saturating_sub(tail);
        // Start the tail on a whole word when one begins nearby.
        let from = len.saturating_sub(tail + 4);
        if let Some(sp) = chars[from..]
            .iter()
            .position(|&c| c == ' ')
            .map(|p| p + from)
            && sp > 0
            && sp + tail < len + 3
            && len - sp > 3
        {
            let new_tail = len - sp - 1;
            head = (head + tail).saturating_sub(new_tail);
            tail = new_tail;
        }
        let h: String = chars[..head.max(2).min(len)].iter().collect();
        let t: String = chars[len - tail.min(len)..].iter().collect();
        format!("{}\u{2026}{}", h.trim_end(), t.trim_start())
    };
    let (mut lo, mut hi) = (2, len - 1);
    while lo < hi {
        let m = (lo + hi).div_ceil(2);
        if measure(&cut(m)) <= max_w {
            lo = m;
        } else {
            hi = m - 1;
        }
    }
    cut(lo)
}

/// Ticks: when a group's drivers are narrower than 2.7 px each, draw
/// `max(1, floor(span_px / 3))` ticks instead (SPEC §5.2).
pub(crate) fn tick_count(span_px: f32, n: usize) -> Option<usize> {
    #[allow(clippy::cast_precision_loss, reason = "small counts")]
    if n == 0 || span_px / n as f32 >= 2.7 {
        None
    } else {
        Some(floor_usize(span_px / 3.0).max(1))
    }
}

/// The driver (position within its group) tick `j` of `t` stands for.
pub(crate) fn tick_driver(j: usize, n: usize, t: usize) -> usize {
    #[allow(clippy::cast_precision_loss, reason = "small counts")]
    let k = floor_usize((j as f32 + 0.5) * n as f32 / t.max(1) as f32);
    k.min(n.saturating_sub(1))
}

/// Frame-rate independent approach: `v += (target − v)·(1 − e^(−dt·rate))`.
/// Snaps under reduced motion.
pub(crate) fn approach(v: &mut f32, target: f32, dt: f32, rate: f32, snap: bool) {
    if snap {
        *v = target;
    } else {
        *v += (target - *v) * (1.0 - (-dt * rate).exp());
    }
}

/// `ease` = cubic-bezier(.2, .7, .2, 1), evaluated at `t` in 0..1.
pub(crate) fn ease(t: f32) -> f32 {
    cubic_bezier(0.2, 0.7, 0.2, 1.0, t)
}

/// CSS's `ease` keyword: cubic-bezier(.25, .1, .25, 1), the default timing of
/// a transition with none given.
pub(crate) fn css_ease(t: f32) -> f32 {
    cubic_bezier(0.25, 0.1, 0.25, 1.0, t)
}

/// The undo bead's spring: cubic-bezier(.3, 1.4, .5, 1).
pub(crate) fn spring(t: f32) -> f32 {
    cubic_bezier(0.3, 1.4, 0.5, 1.0, t)
}

fn cubic_bezier(x1: f32, y1: f32, x2: f32, y2: f32, t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    let bez = |a: f32, b: f32, s: f32| {
        let u = 1.0 - s;
        3.0 * u * u * s * a + 3.0 * u * s * s * b + s * s * s
    };
    // Solve x(s) = t by bisection; the curves here are monotonic in x.
    let (mut lo, mut hi) = (0.0_f32, 1.0_f32);
    for _ in 0..24 {
        let mid = (lo + hi) / 2.0;
        if bez(x1, x2, mid) < t {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    bez(y1, y2, (lo + hi) / 2.0)
}

/// A driver version as people write it: trailing `.0` parts dropped, but at
/// least two parts kept (`566.36.0.0` → `566.36`, `6.0.9549.1` unchanged).
pub(crate) fn short_ver(v: &str) -> String {
    let mut parts: Vec<&str> = v.split('.').collect();
    while parts.len() > 2 && parts.last() == Some(&"0") {
        parts.pop();
    }
    parts.join(".")
}

/// Download size for the list: `<1 MB`, `N MB`, then `N.N GB` (MB / 1024, as
/// the prototype does) from 1000 MB. Empty when the source doesn't say (0:
/// unknown, or already downloaded): never "0 B" or "<1 MB".
pub(crate) fn fmt_size(bytes: u64) -> String {
    #[allow(clippy::cast_precision_loss, reason = "display only")]
    let mb = bytes as f64 / 1e6;
    if bytes == 0 {
        String::new()
    } else if mb >= 1000.0 {
        format!("{:.1} GB", mb / 1024.0)
    } else if mb < 1.0 {
        "<1 MB".to_owned()
    } else {
        format!("{mb:.0} MB")
    }
}

// ---------- shapes ----------

/// Appends points along an arc around `c` from `a0` to `a1` (radians; either
/// direction), both ends included.
fn arc_pts(out: &mut Vec<Pt>, c: Pt, rad: f32, a0: f32, a1: f32) {
    let sweep = a1 - a0;
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss,
        reason = "bounded segment count"
    )]
    let n = ((sweep.abs() * rad.abs() / 1.5).ceil() as usize).clamp(1, 720);
    for k in 0..=n {
        #[allow(clippy::cast_precision_loss, reason = "bounded")]
        let a = a0 + sweep * (k as f32 / n as f32);
        out.push((c.0 + rad * a.cos(), c.1 + rad * a.sin()));
    }
}

/// An annular sector around `c` at centre radius `r`, height `h`, from `a0` to
/// `a1` degrees, with corner radius `rc` (a pill when `rc = h / 2`). Returns
/// the closed outline, or `None` if it is too small to draw.
pub(crate) fn sector(c: Pt, r: f32, a0: f32, a1: f32, h: f32, rc: f32) -> Option<Vec<Pt>> {
    if a1 - a0 <= 0.01 || h <= 0.05 {
        return None;
    }
    let (ro, ri) = (r + h / 2.0, (r - h / 2.0).max(0.0));
    let (a0r, a1r) = (a0 * D2R, a1 * D2R);
    let half = (a1r - a0r) / 2.0;
    let rc = rc.min(h / 2.0).min(half * r).max(0.0);
    let mut p = Vec::new();
    if rc < 0.2 {
        arc_pts(&mut p, c, ro, a0r, a1r);
        arc_pts(&mut p, c, ri, a1r, a0r);
        return Some(p);
    }
    let co = (rc / (ro - rc)).min(half);
    let ci = (rc / (ri + rc)).min(half);
    let q = PI / 2.0;
    let corner = |p: &mut Vec<Pt>, rad: f32, ang: f32, k: f32| {
        let cc = (c.0 + ang.cos() * rad, c.1 + ang.sin() * rad);
        arc_pts(p, cc, rc, ang + k * q, ang + (k + 1.0) * q);
    };
    arc_pts(&mut p, c, ro, a0r + co, a1r - co);
    corner(&mut p, ro - rc, a1r - co, 0.0);
    corner(&mut p, ri + rc, a1r - ci, 1.0);
    arc_pts(&mut p, c, ri, a1r - ci, a0r + ci);
    corner(&mut p, ri + rc, a0r + ci, 2.0);
    corner(&mut p, ro - rc, a0r + co, 3.0);
    Some(p)
}

/// A circle (closed) for stroking.
pub(crate) fn circle(c: Pt, r: f32) -> Vec<Pt> {
    let mut p = Vec::new();
    arc_pts(&mut p, c, r, 0.0, TAU);
    p.pop();
    p
}

/// An open arc from `a0` to `a1` degrees (for a round-capped stroke).
pub(crate) fn arc(c: Pt, r: f32, a0: f32, a1: f32) -> Vec<Pt> {
    let mut p = Vec::new();
    arc_pts(&mut p, c, r, a0 * D2R, a1 * D2R);
    p
}

/// Centres of the dots of a missing driver's dotted line.
pub(crate) fn dots(c: Pt, r: f32, a0: f32, a1: f32, dia: f32) -> Vec<Pt> {
    let len = (a1 - a0) * D2R * r;
    let n = floor_usize(len / (dia * 2.15)).max(1);
    (0..n)
        .map(|k| {
            #[allow(clippy::cast_precision_loss, reason = "small counts")]
            let a = a0 + (k as f32 + 0.5) / n as f32 * (a1 - a0);
            polar(c, r, a)
        })
        .collect()
}

/// The slash through a skipped arc at angle `m`: `len` long, `atan(0.62)` off
/// the radial direction.
pub(crate) fn slash(c: Pt, r: f32, m: f32, len: f32) -> (Pt, Pt) {
    let mr = m * D2R;
    let (ux, uy) = (mr.cos(), mr.sin());
    let (tx, ty) = (-uy, ux);
    let k = 0.62_f32;
    let n = 1.0_f32.hypot(k);
    let (dx, dy) = ((ux + tx * k) / n * len / 2.0, (uy + ty * k) / n * len / 2.0);
    let (x, y) = (c.0 + ux * r, c.1 + uy * r);
    ((x - dx, y - dy), (x + dx, y + dy))
}

/// A leader line: from the rim out to `r1`, then across to the label at
/// `end`, drawn out to fraction `f` (0..1) of its length.
pub(crate) fn leader(c: Pt, m: f32, r0: f32, r1: f32, end: Pt, f: f32) -> Vec<Pt> {
    let p0 = polar(c, r0, m);
    let p1 = polar(c, r1.max(r0), m);
    let l1 = (p1.0 - p0.0).hypot(p1.1 - p0.1);
    let l2 = (end.0 - p1.0).hypot(end.1 - p1.1);
    let len = f.clamp(0.0, 1.0) * (l1 + l2);
    let lerp = |a: Pt, b: Pt, t: f32| (a.0 + (b.0 - a.0) * t, a.1 + (b.1 - a.1) * t);
    if len <= l1 {
        vec![p0, lerp(p0, p1, len / l1.max(1e-3))]
    } else {
        vec![p0, p1, lerp(p1, end, (len - l1) / l2.max(1e-3))]
    }
}

/// The small glyphs drawn on discs (SPEC §5.3): open polylines to stroke at
/// `1.7·s` with round caps, plus filled dots `(centre, radius)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Glyph {
    Down,
    X,
    Bang,
    Power,
    Open,
    Plus,
    Close,
}

/// Strokes and dots of `g` centred at `(x, y)`, scale `s`.
pub(crate) fn glyph(g: Glyph, x: f32, y: f32, s: f32) -> (Vec<Vec<Pt>>, Vec<(Pt, f32)>) {
    let p = |dx: f32, dy: f32| (x + dx * s, y + dy * s);
    match g {
        Glyph::Down => (
            vec![
                vec![p(0.0, -5.0), p(0.0, 4.5)],
                vec![p(-4.0, 0.8), p(0.0, 4.8), p(4.0, 0.8)],
            ],
            vec![],
        ),
        Glyph::X => (
            vec![
                vec![p(-3.5, -3.5), p(3.5, 3.5)],
                vec![p(3.5, -3.5), p(-3.5, 3.5)],
            ],
            vec![],
        ),
        Glyph::Bang => (
            vec![vec![p(0.0, -4.6), p(0.0, 0.8)]],
            vec![(p(0.0, 4.4), 1.15 * s)],
        ),
        Glyph::Power => {
            let mut ring = Vec::new();
            arc_pts(
                &mut ring,
                p(0.0, 0.4),
                4.3 * s,
                -PI / 2.0 + 0.8,
                -PI / 2.0 - 0.8 + TAU,
            );
            (vec![vec![p(0.0, -5.0), p(0.0, -0.6)], ring], vec![])
        }
        Glyph::Open => (
            vec![
                vec![p(-1.6, -3.6), p(-5.0, 0.0), p(-1.6, 3.6)],
                vec![p(1.6, -3.6), p(5.0, 0.0), p(1.6, 3.6)],
            ],
            vec![],
        ),
        Glyph::Plus => (
            vec![
                vec![p(-4.2, 0.0), p(4.2, 0.0)],
                vec![p(0.0, -4.2), p(0.0, 4.2)],
            ],
            vec![],
        ),
        Glyph::Close => (
            vec![
                vec![p(-5.0, -3.6), p(-1.6, 0.0), p(-5.0, 3.6)],
                vec![p(5.0, -3.6), p(1.6, 0.0), p(5.0, 3.6)],
            ],
            vec![],
        ),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::float_cmp)]
    use super::*;

    fn dims() -> Dims {
        Dims::new(960.0, 640.0)
    }

    fn ring_of(sizes: &[usize]) -> Ring {
        let mut groups = Vec::new();
        let mut k = 0;
        for &n in sizes {
            groups.push((k..k + n).collect());
            k += n;
        }
        Ring { groups, slots: k }
    }

    fn params(level: Level) -> LayoutParams {
        LayoutParams {
            level,
            zoom: None,
            single: false,
            single_done: false,
            seek: 0.0,
            seal: 0.0,
        }
    }

    #[test]
    fn dial_size_follows_the_window() {
        let d = dims();
        // min(0.52·640, 0.36·960) = 332.8 → clamped to 320.
        assert_eq!(d.d, 320.0);
        assert!((d.r - 140.8).abs() < 1e-3);
        assert!((Dims::new(760.0, 520.0).d - 270.4).abs() < 1e-3);
        assert_eq!(Dims::new(400.0, 300.0).d, 220.0);
        // cap: two columns of floor((602 - 84) / 22) + 1 = 24 names.
        assert_eq!(d.cap, 48);
        // D = min(floor(2πR / 14), cap) = min(63, 48).
        assert_eq!(d.max_drivers, 48);
        assert_eq!(d.max_zoom, 126);
    }

    #[test]
    fn plate_sits_above_the_slot() {
        let d = dims();
        assert_eq!(d.cx, 480.0);
        assert!((d.cy - (602.0 - 106.0) / 2.0).abs() < 1e-3);
        assert!((d.slot_top() - (d.cy + 160.0 + 30.0)).abs() < 1e-3);
    }

    #[test]
    fn group_threshold() {
        let d = dims();
        assert_eq!(level(30, &d), Level::Drivers);
        assert_eq!(level(48, &d), Level::Drivers);
        assert_eq!(level(49, &d), Level::Groups);
        assert_eq!(level(300, &d), Level::Groups);
    }

    #[test]
    fn five_drivers_fill_the_ring_equally() {
        let d = dims();
        let ring = ring_of(&[1, 1, 1, 1, 1]);
        let l = layout(&ring, &d, &params(Level::Drivers), None);
        let (s0, _) = l.slot[0].unwrap();
        let (_, e4) = l.slot[4].unwrap();
        assert!((s0 + 90.0).abs() < 1e-4);
        assert!((e4 - 270.0).abs() < 1e-3);
        for s in l.slot.iter().flatten() {
            assert!((s.1 - s.0 - 72.0).abs() < 1e-3);
        }
    }

    #[test]
    fn a_single_driver_spans_120_degrees_until_installed() {
        let d = dims();
        let ring = ring_of(&[1]);
        let mut p = params(Level::Drivers);
        p.single = true;
        let l = layout(&ring, &d, &p, None);
        let (s, e) = l.slot[0].unwrap();
        assert!((e - s - 120.0).abs() < 1e-3);
        p.single_done = true;
        let l = layout(&ring, &d, &p, None);
        let (s, e) = l.slot[0].unwrap();
        assert!((e - s - 360.0).abs() < 1e-3);
    }

    #[test]
    fn class_gaps_appear_above_twelve_drivers() {
        let d = dims();
        let ring = ring_of(&[7, 6]);
        let l = layout(&ring, &d, &params(Level::Drivers), None);
        let gap = l.groups[1].0 - l.groups[0].1;
        assert!((gap - 4.0 / d.px_deg).abs() < 1e-3, "gap {gap}");
        let ring = ring_of(&[6, 6]);
        let l = layout(&ring, &d, &params(Level::Drivers), None);
        assert!((l.groups[1].0 - l.groups[0].1).abs() < 1e-4);
    }

    #[test]
    fn seal_closes_the_gaps() {
        let d = dims();
        let ring = ring_of(&[7, 6]);
        let mut p = params(Level::Drivers);
        p.seal = 1.0;
        let l = layout(&ring, &d, &p, None);
        assert!((l.groups[1].0 - l.groups[0].1).abs() < 1e-4);
    }

    #[test]
    fn small_groups_keep_28_px() {
        let d = dims();
        let ring = ring_of(&[290, 1, 9]);
        let l = layout(&ring, &d, &params(Level::Groups), None);
        let (s, e) = l.groups[1];
        // The 28 px floor is applied before the widths are normalised (as in
        // the prototype), so a tiny group ends up a little under it.
        assert!((e - s) * d.px_deg >= 27.0, "{}", (e - s) * d.px_deg);
        // Group gaps: clamp(7 / pxDeg, 1.5, 6) degrees.
        let gap = l.groups[1].0 - l.groups[0].1;
        assert!((gap - (7.0 / d.px_deg).clamp(1.5, 6.0)).abs() < 1e-3);
    }

    #[test]
    fn zoom_opens_one_group_and_folds_the_rest_into_a_stub() {
        let d = dims();
        let ring = ring_of(&[100, 100, 100]);
        let mut p = params(Level::Groups);
        p.zoom = Some(1);
        let l = layout(&ring, &d, &p, None);
        let stub = 20.0_f32.max(32.0 / d.px_deg);
        assert_eq!(l.stub, Some((270.0 - stub, 270.0)));
        let (s, e) = l.groups[1];
        assert!((s + 87.0).abs() < 1e-3);
        assert!((e - (267.0 - stub)).abs() < 1e-2);
        // The group before the open one folds back anticlockwise.
        assert!(l.slot[0].unwrap().0 < -90.0);
    }

    #[test]
    fn the_lens_widens_without_moving_the_centre() {
        let d = dims();
        let ring = ring_of(&[30]);
        let p = params(Level::Drivers);
        let rest = layout(&ring, &d, &p, None);
        let lens = lens_for(Key::Driver(7), &rest, &ring, Level::Drivers, None, &d).unwrap();
        let wide = layout(&ring, &d, &p, Some(&lens));
        let (rs, re) = rest.slot[7].unwrap();
        let (ws, we) = wide.slot[7].unwrap();
        assert!(we - ws > re - rs);
        assert!(((ws + we) / 2.0 - (rs + re) / 2.0).abs() < 1e-3);
        // Neighbours widen too, less.
        let n = |l: &Layout, i: usize| l.slot[i].map(|(s, e)| e - s).unwrap();
        assert!(n(&wide, 8) > n(&rest, 8));
        assert!(n(&wide, 8) < we - ws);
    }

    #[test]
    fn five_or_fewer_widen_only_the_hot_arc() {
        let d = dims();
        let ring = ring_of(&[1, 1, 1, 1, 1]);
        let rest = layout(&ring, &d, &params(Level::Drivers), None);
        let Some(Lens::Driver { weights, .. }) =
            lens_for(Key::Driver(2), &rest, &ring, Level::Drivers, None, &d)
        else {
            panic!("driver lens");
        };
        assert_eq!(weights.len(), 1);
        // Only the hot arc; a 72° arc is already wide, so barely amplified.
        assert_eq!(weights[0].0, 2);
        assert!(weights[0].1 < 0.1, "{}", weights[0].1);
    }

    #[test]
    fn hit_testing() {
        let d = dims();
        let ring = ring_of(&[1, 1, 1, 1]);
        let rest = layout(&ring, &d, &params(Level::Drivers), None);
        let keys = ring_keys(&ring, Level::Drivers, None);
        // 12 o'clock on the rim is the first driver; 3 o'clock is the second.
        let (x, y) = d.polar(d.r, -60.0);
        assert_eq!(hit(&d, x, y, &keys, &rest, None), Some(Key::Driver(0)));
        let (x, y) = d.polar(d.r + 10.0, 10.0);
        assert_eq!(hit(&d, x, y, &keys, &rest, None), Some(Key::Driver(1)));
        // The centre and far away miss.
        assert_eq!(hit(&d, d.cx, d.cy, &keys, &rest, None), None);
        let (x, y) = d.polar(d.r + 40.0, 10.0);
        assert_eq!(hit(&d, x, y, &keys, &rest, None), None);
        // Stickiness: within 12 % past the edge the hovered arc keeps the hit.
        let (x, y) = d.polar(d.r, 2.0);
        assert_eq!(
            hit(&d, x, y, &keys, &rest, Some(Key::Driver(0))),
            Some(Key::Driver(0))
        );
        assert_eq!(hit(&d, x, y, &keys, &rest, None), Some(Key::Driver(1)));
    }

    #[test]
    fn hit_snaps_to_a_lone_arc_within_14_px() {
        let d = dims();
        let ring = ring_of(&[1]);
        let mut p = params(Level::Drivers);
        p.single = true;
        let rest = layout(&ring, &d, &p, None);
        let keys = ring_keys(&ring, Level::Drivers, None);
        let near = 30.0 + 10.0 / d.px_deg;
        let (x, y) = d.polar(d.r, near);
        assert_eq!(hit(&d, x, y, &keys, &rest, None), Some(Key::Driver(0)));
        let (x, y) = d.polar(d.r, 90.0);
        assert_eq!(hit(&d, x, y, &keys, &rest, None), None);
    }

    #[test]
    fn columns_fold_overflow_into_plus_n() {
        let d = Dims::new(960.0, 300.0);
        let ring = ring_of(&[d.max_drivers]);
        let rest = layout(&ring, &d, &params(Level::Drivers), None);
        let keys = ring_keys(&ring, Level::Drivers, None);
        let cols = columns(&keys, &rest, 8);
        assert!(cols.keys.contains(&Key::More(Side::Right)));
        assert!(cols.keys.contains(&Key::More(Side::Left)));
        let right = cols
            .keys
            .iter()
            .filter(|k| matches!(k, Key::Driver(_)))
            .count();
        assert_eq!(right, 6);
        assert_eq!(
            cols.more_right.len() + cols.more_left.len() + right,
            keys.len()
        );
    }

    #[test]
    fn labels_keep_their_pitch_and_stay_on_stage() {
        let d = dims();
        let ring = ring_of(&[1; 30]);
        let rest = layout(&ring, &d, &params(Level::Drivers), None);
        let keys = ring_keys(&ring, Level::Drivers, None);
        let cols = columns(&keys, &rest, d.cap);
        let (pos, (y0, y1)) = place_labels(&d, &cols, |k| rest.mid(k));
        for side in [Side::Right, Side::Left] {
            let mut ys: Vec<f32> = pos.iter().filter(|p| p.side == side).map(|p| p.y).collect();
            ys.sort_by(f32::total_cmp);
            for w in ys.windows(2) {
                assert!(w[1] - w[0] >= LABEL_PITCH - 1e-3);
            }
            assert!(ys.iter().all(|&y| (18.0..=d.sh - 66.0).contains(&y)));
        }
        assert!(y0 < y1);
        let right = pos.iter().find(|p| p.side == Side::Right).unwrap();
        assert!((right.x - (d.cx + d.d / 2.0 + 40.0)).abs() < 1e-3);
    }

    #[test]
    fn reveal_stagger() {
        assert_eq!(reveal_delay_ms(0, 5), 0);
        assert_eq!(reveal_delay_ms(3, 5), 114);
        assert_eq!(reveal_delay_ms(20, 30), 228);
        // floor(j / step) never passes 9, so the 400 ms cap is a backstop.
        assert_eq!(reveal_delay_ms(47, 48), 342);
    }

    #[test]
    fn a_tiny_stage_never_panics() {
        for (w, h) in [(0.0, 0.0), (1.0, 1.0), (760.0, 60.0)] {
            let d = Dims::new(w, h);
            for mid in [-90.0, 0.0, 90.0, 180.0] {
                let p = lone_label(&d, Key::Driver(0), mid);
                assert!(p.y.is_finite() && p.y >= 18.0);
            }
        }
    }

    #[test]
    fn middle_truncation_keeps_the_end() {
        let m = |s: &str| s.chars().count() as f32 * 7.0;
        let name = "Intel Serial IO I2C Host Controller";
        assert_eq!(fit(name, 1000.0, m), name);
        let short = fit(name, 160.0, m);
        assert!(short.contains('\u{2026}'));
        assert!(m(&short) <= 160.0);
        assert!(short.ends_with("Controller"), "{short}");
        assert!(short.starts_with("Intel"));
    }

    #[test]
    fn ticks_sample_drivers() {
        assert_eq!(tick_count(100.0, 30), None);
        assert_eq!(tick_count(60.0, 30), Some(20));
        assert_eq!(tick_driver(0, 30, 20), 0);
        assert_eq!(tick_driver(19, 30, 20), 29);
        assert_eq!(tick_driver(10, 30, 20), 15);
    }

    #[test]
    fn approach_is_frame_rate_independent() {
        let (mut a, mut b) = (0.0, 0.0);
        approach(&mut a, 1.0, 0.1, 9.0, false);
        for _ in 0..10 {
            approach(&mut b, 1.0, 0.01, 9.0, false);
        }
        assert!((a - b).abs() < 1e-4);
        approach(&mut b, 0.25, 0.01, 9.0, true);
        assert_eq!(b, 0.25);
    }

    #[test]
    fn easing_curves() {
        assert!(ease(0.0).abs() < 1e-3);
        assert!((ease(1.0) - 1.0).abs() < 1e-3);
        assert!(ease(0.5) > 0.5);
        // The spring overshoots.
        assert!((0..100).any(|k| spring(k as f32 / 100.0) > 1.0));
    }

    #[test]
    fn short_versions() {
        assert_eq!(short_ver("566.36.0.0"), "566.36");
        assert_eq!(short_ver("6.0.9549.1"), "6.0.9549.1");
        assert_eq!(short_ver("10.0.0.0"), "10.0");
        assert_eq!(short_ver("2024-12-05"), "2024-12-05");
    }

    #[test]
    fn sizes() {
        assert_eq!(fmt_size(500_000), "<1 MB");
        assert_eq!(fmt_size(0), "");
        assert_eq!(fmt_size(38_000_000), "38 MB");
        assert_eq!(fmt_size(912_000_000), "912 MB");
        // GB is MB / 1024, as in the prototype.
        assert_eq!(fmt_size(1_250_000_000), "1.2 GB");
        assert_eq!(fmt_size(1_100_000_000), "1.1 GB");
    }

    #[test]
    fn sectors_are_closed_and_inside_their_band() {
        let c = (100.0, 100.0);
        let p = sector(c, 50.0, -90.0, 0.0, 10.0, 5.0).unwrap();
        for (x, y) in &p {
            let r = (x - c.0).hypot(y - c.1);
            assert!((44.9..=55.1).contains(&r), "{r}");
        }
        assert!(sector(c, 50.0, 10.0, 10.0, 10.0, 5.0).is_none());
        let sq = sector(c, 50.0, 0.0, 90.0, 10.0, 0.0).unwrap();
        assert!(sq.len() > 10);
    }

    #[test]
    fn slash_crosses_the_rim_at_an_angle() {
        let c = (0.0, 0.0);
        let (a, b) = slash(c, 100.0, 0.0, 20.0);
        let mid = ((a.0 + b.0) / 2.0, (a.1 + b.1) / 2.0);
        assert!((mid.0 - 100.0).abs() < 1e-3 && mid.1.abs() < 1e-3);
        assert!(((b.0 - a.0).hypot(b.1 - a.1) - 20.0).abs() < 1e-3);
        let ang = (b.1 - a.1).atan2(b.0 - a.0);
        assert!((ang - 0.62_f32.atan()).abs() < 1e-3);
    }

    #[test]
    fn leader_draws_out() {
        let c = (0.0, 0.0);
        let full = leader(c, 0.0, 100.0, 120.0, (200.0, 0.0), 1.0);
        assert_eq!(full.len(), 3);
        let half = leader(c, 0.0, 100.0, 120.0, (200.0, 0.0), 0.1);
        assert_eq!(half.len(), 2);
    }
}
