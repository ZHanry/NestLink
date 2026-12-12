//! A controller viewport is an upper bound, never an instruction to change the
//! host's OS display, the approved source or its logical input coordinates.
use serde::{Deserialize, Serialize};

pub const CAPABILITY: &str = "video-viewport-v1";
const MAX_EDGE: u32 = 16_384;

pub fn server_supports(version: &str) -> bool {
    version
        .split('.')
        .next()
        .and_then(|v| v.parse::<u32>().ok())
        .is_some_and(|v| v >= 3)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum Resolution {
    #[default]
    Host,
    Controller {
        width: u32,
        height: u32,
    },
}

impl Resolution {
    pub fn valid(self) -> bool {
        match self {
            Self::Host => true,
            Self::Controller { width, height } => {
                (1..=MAX_EDGE).contains(&width) && (1..=MAX_EDGE).contains(&height)
            }
        }
    }

    pub fn viewport(width: f64, height: f64, density: f64) -> Option<Self> {
        let pixels = |edge: f64| {
            let value = (edge * density).round();
            (value.is_finite() && value >= 1.).then(|| (value as u32).min(MAX_EDGE))
        };
        if density <= 0. {
            return None;
        }
        Some(Self::Controller {
            width: pixels(width)?,
            height: pixels(height)?,
        })
    }

    pub fn fits(self, w: u32, h: u32) -> bool {
        match self {
            Self::Host => true,
            Self::Controller { width, height } => w <= width && h <= height,
        }
    }

    /// Largest exact, even, uncropped size inside the viewport. Keep a usable
    /// minimum on tiny windows and never enlarge an already small source.
    pub fn even_size(self, source: (u32, u32)) -> (u32, u32) {
        let Self::Controller { width, height } = self else {
            return source;
        };
        let (w, h) = source;
        if w == 0 || h == 0 || self.fits(w, h) {
            return source;
        }
        let (mut a, mut b) = (w, h);
        while b != 0 {
            (a, b) = (b, a % b);
        }
        if a < 2 {
            return source;
        }
        let (dw, dh) = (w / a * 2, h / a * 2);
        let steps = (width / dw)
            .min(height / dh)
            .max(96_u32.div_ceil(dw.min(dh)))
            .min(a / 2);
        (steps * dw, steps * dh)
    }
}

/// Only submit a settled resize once. A new display/session owns a fresh tracker.
#[derive(Debug, Default)]
pub struct ViewportTracker {
    candidate: Option<(Resolution, u64)>,
    submitted: Option<Resolution>,
}
impl ViewportTracker {
    pub fn due(&mut self, target: Resolution, current: Resolution, now_ms: u64) -> bool {
        if current == target {
            *self = Self::default();
            return false;
        }
        if self.submitted == Some(target) {
            return false;
        }
        if matches!(target, Resolution::Host) || matches!(current, Resolution::Host) {
            return true;
        }
        match self.candidate {
            Some((pending, since)) if pending == target => now_ms.saturating_sub(since) >= 350,
            _ => {
                self.candidate = Some((target, now_ms));
                false
            }
        }
    }
    pub fn submitted(&mut self, target: Resolution) {
        self.submitted = Some(target);
        self.candidate = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rotate_preserves_aspect_and_density_without_crop_or_upscale() {
        let source = (1280, 720);
        assert_eq!(Resolution::Host.even_size(source), source);
        for (w, h, d, expected) in [
            (390., 800., 1., (384, 216)),
            (844., 346., 1., (608, 342)),
            (844., 346., 2., (1216, 684)),
            (1440., 900., 1., source),
        ] {
            let view = Resolution::viewport(w, h, d).unwrap_or_default();
            assert_eq!(view.even_size(source), expected);
        }
        assert_eq!(Resolution::viewport(0., 720., 2.), None);
        assert_eq!(Resolution::viewport(1920., 720., f64::NAN), None);
        for source in [(1366, 768), (1920, 1080), (2160, 3840), (320, 180), (2, 2)] {
            let (w, h) = Resolution::Controller {
                width: 335,
                height: 556,
            }
            .even_size(source);
            assert!(w > 0 && h > 0 && w <= source.0 && h <= source.1 && (w | h) % 2 == 0);
            assert_eq!(w * source.1, h * source.0);
        }
    }
    #[test]
    fn debounces_drag_without_repeating_a_failed_command() {
        let mut tracker = ViewportTracker::default();
        let a = Resolution::Controller {
            width: 390,
            height: 800,
        };
        let b = Resolution::Controller {
            width: 844,
            height: 346,
        };
        assert!(tracker.due(a, Resolution::Host, 0));
        tracker.submitted(a);
        assert!(!tracker.due(a, Resolution::Host, 900));
        assert!(!tracker.due(a, a, 1000));
        assert!(!tracker.due(b, a, 1010));
        assert!(!tracker.due(b, a, 1310));
        assert!(tracker.due(b, a, 1410));
        assert!(tracker.due(Resolution::Host, a, 1420));
    }
}
