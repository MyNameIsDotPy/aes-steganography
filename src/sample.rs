//! A generated cover image, like the one in the design document: an almost
//! flat sky, a sun, mountains and a heavily textured meadow.
//!
//! The flat sky gives the LSB plane natural horizontal bands; the meadow
//! is close to noise. That contrast is what makes sequential embedding
//! visible and dispersed embedding not. The same seed always gives the
//! same image.

use rand::{RngExt, SeedableRng, rngs::StdRng};

use crate::image_io::Cover;

/// Largest side [`scene`] draws.
pub const MAX_SIDE: u32 = 2048;

/// Draws the scene at `width` x `height` (each clamped to 16..=[`MAX_SIDE`]).
pub fn scene(width: u32, height: u32, seed: u64) -> Cover {
    let width = width.clamp(16, MAX_SIDE);
    let height = height.clamp(16, MAX_SIDE);
    let mut rng = StdRng::seed_from_u64(seed);
    let (w, h) = (f64::from(width), f64::from(height));

    // Ridge: a few sines with random phases.
    let phases: [f64; 4] = std::array::from_fn(|_| rng.random_range(0.0..std::f64::consts::TAU));
    let ridge = |x: f64| {
        let t = x / w;
        h * (0.42
            + 0.07 * (t * 5.0 + phases[0]).sin()
            + 0.04 * (t * 11.0 + phases[1]).sin()
            + 0.02 * (t * 23.0 + phases[2]).sin())
    };
    let ground = |x: f64| h * (0.72 + 0.02 * (x / w * 3.0 + phases[3]).sin());
    let (sun_x, sun_y, sun_r) = (w * 0.78, h * 0.18, h * 0.07);

    let mut rgb = Vec::with_capacity((width * height * 3) as usize);
    for y in 0..height {
        for x in 0..width {
            let (fx, fy) = (f64::from(x), f64::from(y));
            let px = if fy >= ground(fx) {
                // Meadow: strong texture.
                let shade = rng.random_range(-28i16..=28);
                [62 + shade / 2, 118 + shade, 48 + shade / 3]
            } else if fy >= ridge(fx) {
                // Mountains: darker towards the base, some grain.
                let depth = ((fy - ridge(fx)) / (h * 0.3)).min(1.0);
                let grain = rng.random_range(-7i16..=7);
                let base = (104.0 - 26.0 * depth) as i16;
                [base - 8 + grain, base + grain, base + 22 + grain]
            } else {
                // Sky: a smooth gradient, nearly flat, rare ±1 noise.
                let t = fy / h;
                let mut sky = [
                    (128.0 + 70.0 * t) as i16,
                    (172.0 + 44.0 * t) as i16,
                    (226.0 + 14.0 * t) as i16,
                ];
                if rng.random_bool(0.08) {
                    let d = if rng.random_bool(0.5) { 1 } else { -1 };
                    sky.iter_mut().for_each(|v| *v += d);
                }
                let dist = ((fx - sun_x).powi(2) + (fy - sun_y).powi(2)).sqrt();
                let glow = (1.0 - (dist - sun_r) / (sun_r * 0.35)).clamp(0.0, 1.0);
                let sun = [255.0, 238.0, 196.0];
                std::array::from_fn(|c| {
                    (f64::from(sky[c]) * (1.0 - glow) + sun[c] * glow).round() as i16
                })
            };
            rgb.extend(px.map(|v| v.clamp(0, 255) as u8));
        }
    }
    Cover {
        width,
        height,
        rgb,
        alpha: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_seed_same_image() {
        assert_eq!(scene(64, 40, 1), scene(64, 40, 1));
        assert_ne!(scene(64, 40, 1), scene(64, 40, 2));
    }

    #[test]
    fn size_is_clamped() {
        let c = scene(1, 99_999, 0);
        assert_eq!((c.width, c.height), (16, MAX_SIDE));
        assert_eq!(c.rgb.len(), 16 * MAX_SIDE as usize * 3);
    }

    #[test]
    fn sky_is_smooth_and_meadow_is_rough() {
        let c = scene(200, 200, 3);
        let row = |y: usize| &c.rgb[y * 600..(y + 1) * 600];
        let roughness = |r: &[u8]| {
            r.windows(4)
                .step_by(3)
                .map(|w| u32::from(w[0].abs_diff(w[3])))
                .sum::<u32>()
        };
        assert!(roughness(row(5)) * 5 < roughness(row(195)));
    }
}
