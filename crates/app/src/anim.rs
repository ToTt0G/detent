//! Animated values of the dial (SPEC §5.1, §10). Every value approaches its
//! target at a fixed rate each frame; under reduced motion they snap.

/// One driver's arc.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub(crate) struct ArcAnim {
    /// Start and end angle (degrees).
    pub s: f32,
    pub e: f32,
    /// Download fill shown.
    pub dlv: f32,
    /// Install fill shown.
    pub fv: f32,
    /// Hover, 0..1.
    pub hv: f32,
    /// Is the active install, 0..1.
    pub act: f32,
    /// Just queued, decays to 0.
    pub pop: f32,
}

impl ArcAnim {
    /// A new arc, collapsed at angle `a` (it grows from there).
    pub(crate) fn at(a: f32) -> Self {
        Self {
            s: a,
            e: a,
            ..Self::default()
        }
    }
}

/// One name label.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub(crate) struct LabelAnim {
    /// Visibility, 0..1.
    pub vis: f32,
    /// Reveal stagger, ms.
    pub delay_ms: u64,
}

/// The scan's seeker dot.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Seeker {
    /// Angle.
    pub a: f32,
    /// Size, 0..1.
    pub size: f32,
    /// Still seeking (fades out once off).
    pub on: bool,
}

/// Tracks whether anything moved this frame, so the app can stop asking for
/// frames when everything has settled (idle CPU ≈ 0).
#[derive(Debug, Default)]
pub(crate) struct Settle {
    pub moving: bool,
}

impl Settle {
    /// Approaches `target` and notes whether `v` is still moving. Snaps when
    /// within `eps`.
    pub(crate) fn go(&mut self, v: &mut f32, target: f32, dt: f32, rate: f32, snap: bool) {
        crate::geom::approach(v, target, dt, rate, snap);
        if (target - *v).abs() < 0.0015 {
            *v = target;
        } else {
            self.moving = true;
        }
    }

    /// Like [`Self::go`] with a custom snap threshold (angles, in degrees).
    pub(crate) fn go_eps(
        &mut self,
        v: &mut f32,
        target: f32,
        dt: f32,
        rate: f32,
        snap: bool,
        eps: f32,
    ) {
        crate::geom::approach(v, target, dt, rate, snap);
        if (target - *v).abs() < eps {
            *v = target;
        } else {
            self.moving = true;
        }
    }
}
