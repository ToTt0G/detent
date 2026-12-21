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

/// A CSS-style transition: when the target changes, the value runs from
/// where it is to the new target over a fixed time along an easing curve
/// (the prototype animates the knob with CSS transitions, not approaches).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Tween {
    from: f32,
    to: f32,
    at: f64,
    secs: f32,
    curve: fn(f32) -> f32,
}

impl Tween {
    /// At rest at `v`; later changes take `secs` along `curve`.
    pub(crate) fn new(v: f32, secs: f32, curve: fn(f32) -> f32) -> Self {
        Self {
            from: v,
            to: v,
            at: f64::NEG_INFINITY,
            secs,
            curve,
        }
    }

    /// The value at `now`.
    pub(crate) fn value(&self, now: f64) -> f32 {
        #[allow(clippy::cast_possible_truncation, reason = "seconds")]
        let k = ((now - self.at) as f32 / self.secs).clamp(0.0, 1.0);
        self.from + (self.to - self.from) * (self.curve)(k)
    }

    /// Retargets (from the current value), or jumps when `snap`. Returns the
    /// value at `now` and notes in `st` whether it is still moving.
    pub(crate) fn go(&mut self, target: f32, now: f64, snap: bool, st: &mut Settle) -> f32 {
        if snap {
            *self = Self::new(target, self.secs, self.curve);
        } else if (target - self.to).abs() > f32::EPSILON {
            self.from = self.value(now);
            self.to = target;
            self.at = now;
        }
        #[allow(clippy::cast_possible_truncation, reason = "seconds")]
        if ((now - self.at) as f32) < self.secs {
            st.moving = true;
        }
        self.value(now)
    }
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
