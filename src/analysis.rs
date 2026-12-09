//! Measurements from the design document: how visible and how detectable
//! the hidden data is.
//!
//! - [`psnr`]: peak signal-to-noise ratio between cover and stego image.
//!   Above 40 dB the change is considered imperceptible.
//! - [`chi_square`]: the chi-square attack of Westfeld and Pfitzmann. LSB
//!   replacement with random bits evens out each pair of values (2k, 2k+1),
//!   because it only moves values inside their pair. The attack measures
//!   how even the pairs are and returns the probability that a message is
//!   there. A naive detector runs it on the first part of the image, where
//!   sequential embedding starts.

use crate::error::{Error, Result};
use crate::image_io::Cover;

/// PSNR in decibels over all RGB values. Infinite when nothing changed.
pub fn psnr(original: &Cover, stego: &Cover) -> Result<f64> {
    if (original.width, original.height) != (stego.width, stego.height) {
        return Err(Error::SizeMismatch {
            original: (original.width, original.height),
            stego: (stego.width, stego.height),
        });
    }
    let n = original.rgb.len().max(1) as f64;
    let squared: u64 = original
        .rgb
        .iter()
        .zip(&stego.rgb)
        .map(|(&a, &b)| u64::from(a.abs_diff(b)).pow(2))
        .sum();
    let mse = squared as f64 / n;
    Ok(if mse == 0.0 {
        f64::INFINITY
    } else {
        10.0 * (255.0 * 255.0 / mse).log10()
    })
}

/// Result of [`chi_square`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ChiSquare {
    pub statistic: f64,
    pub degrees_of_freedom: usize,
    /// Probability that the values carry LSB-replaced data, from 0 to 1.
    pub probability: f64,
}

/// Pairs with fewer values than this between them are left out: their
/// expected count is too small for the chi-square approximation.
const MIN_PAIR_COUNT: u64 = 10;

/// Runs the chi-square attack over `values`.
pub fn chi_square<I: IntoIterator<Item = u8>>(values: I) -> ChiSquare {
    let mut histogram = [0u64; 256];
    for v in values {
        histogram[usize::from(v)] += 1;
    }
    chi_square_of(&histogram)
}

/// The attack run on growing prefixes of `values`: entry `k` covers the
/// first `(k + 1) / steps` of them. Westfeld and Pfitzmann plot this to
/// show where an embedded message ends.
pub fn chi_square_curve(values: &[u8], steps: usize) -> Vec<f64> {
    let steps = steps.max(1);
    let mut histogram = [0u64; 256];
    let mut done = 0;
    (1..=steps)
        .map(|k| {
            let end = values.len() * k / steps;
            for &v in &values[done..end] {
                histogram[usize::from(v)] += 1;
            }
            done = end;
            chi_square_of(&histogram).probability
        })
        .collect()
}

fn chi_square_of(histogram: &[u64; 256]) -> ChiSquare {
    let mut statistic = 0.0;
    let mut categories = 0usize;
    for pair in histogram.as_chunks::<2>().0 {
        let total = pair[0] + pair[1];
        if total < MIN_PAIR_COUNT {
            continue;
        }
        let expected = total as f64 / 2.0;
        statistic += (pair[0] as f64 - expected).powi(2) / expected;
        categories += 1;
    }
    let degrees_of_freedom = categories.saturating_sub(1);
    let probability = if degrees_of_freedom == 0 {
        0.0
    } else {
        upper_gamma_regularized(degrees_of_freedom as f64 / 2.0, statistic / 2.0)
    };
    ChiSquare {
        statistic,
        degrees_of_freedom,
        probability,
    }
}

/// The simplest attack: read the LSBs of the first values in order, pack
/// them into bytes and measure the share that is printable ASCII (space to
/// `~`, tab, newline). Text hidden in order reads back almost all printable;
/// random bits give about 38 %. The chi-square attack misses plain text
/// (its bits are not random), this does not.
pub fn printable_share(values: &[u8], bytes: usize) -> f64 {
    let n = bytes.min(values.len() / 8);
    if n == 0 {
        return 0.0;
    }
    let printable = values[..n * 8]
        .as_chunks::<8>()
        .0
        .iter()
        .map(|chunk| chunk.iter().fold(0u8, |byte, v| (byte << 1) | (v & 1)))
        .filter(|&b| matches!(b, b' '..=b'~' | b'\n' | b'\t'))
        .count();
    printable as f64 / n as f64
}

/// RS steganalysis (Fridrich, Goljan and Du, 2001): estimates how much of
/// the image carries LSB-replaced bits, from 0 to 1, wherever they are.
///
/// Pixels are taken in groups of four along each row, per channel. A
/// group is regular when flipping LSBs with the mask `[0, 1, 1, 0]` makes
/// it rougher, singular when smoother. In a clean image, flipping
/// (2k <-> 2k+1) and shifted flipping (2k-1 <-> 2k) change roughness about
/// equally; LSB replacement breaks that symmetry in a way that grows with
/// the message length, which the estimate solves for. LSB matching does
/// not fit the model, so it is estimated much lower than its real rate.
pub fn rs_estimate(cover: &Cover) -> f64 {
    const MASK: [bool; 4] = [false, true, true, false];
    let width = cover.width as usize;
    let flipped: Vec<u8> = cover.rgb.iter().map(|v| v ^ 1).collect();
    let counts = |values: &[u8]| {
        // (R_M, S_M, R_-M, S_-M) as fractions of the groups.
        let mut c = [0usize; 4];
        let mut groups = 0usize;
        for row in values.chunks_exact(width * 3) {
            for channel in 0..3 {
                let line: Vec<i16> = row
                    .iter()
                    .skip(channel)
                    .step_by(3)
                    .map(|&v| i16::from(v))
                    .collect();
                for g in line.as_chunks::<4>().0 {
                    let f0 = roughness(g);
                    let pos =
                        roughness(&std::array::from_fn(
                            |i| if MASK[i] { g[i] ^ 1 } else { g[i] },
                        ));
                    let neg = roughness(&std::array::from_fn(|i| {
                        if MASK[i] { ((g[i] + 1) ^ 1) - 1 } else { g[i] }
                    }));
                    c[0] += usize::from(pos > f0);
                    c[1] += usize::from(pos < f0);
                    c[2] += usize::from(neg > f0);
                    c[3] += usize::from(neg < f0);
                    groups += 1;
                }
            }
        }
        c.map(|x| x as f64 / groups.max(1) as f64)
    };
    let [rm0, sm0, rn0, sn0] = counts(&cover.rgb);
    let [rm1, sm1, rn1, sn1] = counts(&flipped);
    let (d0, d1) = (rm0 - sm0, rm1 - sm1);
    let (dn0, dn1) = (rn0 - sn0, rn1 - sn1);
    let a = 2.0 * (d1 + d0);
    let b = dn0 - dn1 - d1 - 3.0 * d0;
    let c = d0 - dn0;
    let z = if a.abs() < 1e-12 {
        if b.abs() < 1e-12 { return 0.0 } else { -c / b }
    } else {
        let disc = (b * b - 4.0 * a * c).max(0.0).sqrt();
        let (z1, z2) = ((-b + disc) / (2.0 * a), (-b - disc) / (2.0 * a));
        if z1.abs() < z2.abs() { z1 } else { z2 }
    };
    (z / (z - 0.5)).clamp(0.0, 1.0)
}

fn roughness(g: &[i16; 4]) -> i16 {
    (g[1] - g[0]).abs() + (g[2] - g[1]).abs() + (g[3] - g[2]).abs()
}

/// How random a byte string looks, bit by bit.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BitStats {
    /// Share of 1 bits. Random data: about 0.5.
    pub ones: f64,
    /// Share of bytes whose top bit is 0. ASCII text: 1.0; random: 0.5.
    pub top_bit_zero: f64,
    /// Shannon entropy of the bytes, in bits per byte (0 to 8).
    pub entropy: f64,
}

pub fn bit_stats(bytes: &[u8]) -> BitStats {
    if bytes.is_empty() {
        return BitStats {
            ones: 0.0,
            top_bit_zero: 0.0,
            entropy: 0.0,
        };
    }
    let n = bytes.len() as f64;
    let ones: u32 = bytes.iter().map(|b| b.count_ones()).sum();
    let top_zero = bytes.iter().filter(|&&b| b < 0x80).count();
    let mut histogram = [0u64; 256];
    for &b in bytes {
        histogram[usize::from(b)] += 1;
    }
    let entropy = histogram
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum();
    BitStats {
        ones: f64::from(ones) / (n * 8.0),
        top_bit_zero: top_zero as f64 / n,
        entropy,
    }
}

/// Q(a, x) = Γ(a, x) / Γ(a): the chi-square survival function at 2x with
/// 2a degrees of freedom. Series below a + 1, continued fraction above
/// (Numerical Recipes, 6.2).
fn upper_gamma_regularized(a: f64, x: f64) -> f64 {
    const EPS: f64 = 1e-14;
    const MAX_ITER: usize = 10_000;
    if x <= 0.0 {
        return 1.0;
    }
    let log_prefix = a * x.ln() - x - ln_gamma(a);
    if x < a + 1.0 {
        let (mut term, mut sum, mut ap) = (1.0 / a, 1.0 / a, a);
        for _ in 0..MAX_ITER {
            ap += 1.0;
            term *= x / ap;
            sum += term;
            if term.abs() < sum.abs() * EPS {
                break;
            }
        }
        (1.0 - sum * log_prefix.exp()).clamp(0.0, 1.0)
    } else {
        let tiny = 1e-300;
        let mut b = x + 1.0 - a;
        let mut c = 1.0 / tiny;
        let mut d = 1.0 / b;
        let mut h = d;
        for i in 1..MAX_ITER {
            let an = -(i as f64) * (i as f64 - a);
            b += 2.0;
            d = an * d + b;
            if d.abs() < tiny {
                d = tiny;
            }
            c = b + an / c;
            if c.abs() < tiny {
                c = tiny;
            }
            d = 1.0 / d;
            let delta = d * c;
            h *= delta;
            if (delta - 1.0).abs() < EPS {
                break;
            }
        }
        (h * log_prefix.exp()).clamp(0.0, 1.0)
    }
}

/// ln Γ(x) for x > 0, Lanczos approximation (g = 7, n = 9).
fn ln_gamma(x: f64) -> f64 {
    const G: f64 = 7.0;
    const COEF: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    if x < 0.5 {
        // Reflection: Γ(x) Γ(1 - x) = π / sin(πx).
        return (std::f64::consts::PI / (std::f64::consts::PI * x).sin()).ln() - ln_gamma(1.0 - x);
    }
    let x = x - 1.0;
    let t = x + G + 0.5;
    let series = COEF[1..]
        .iter()
        .enumerate()
        .fold(COEF[0], |acc, (i, &c)| acc + c / (x + i as f64 + 1.0));
    0.5 * (2.0 * std::f64::consts::PI).ln() + (x + 0.5) * t.ln() - t + series.ln()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lsb;
    use crate::perm::{KeyStream, Permutation};
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    fn close(a: f64, b: f64, tol: f64) -> bool {
        (a - b).abs() < tol
    }

    #[test]
    fn ln_gamma_known_values() {
        assert!(close(ln_gamma(1.0), 0.0, 1e-12));
        assert!(close(ln_gamma(5.0), 24f64.ln(), 1e-12));
        assert!(close(
            ln_gamma(0.5),
            std::f64::consts::PI.sqrt().ln(),
            1e-12
        ));
        assert!(close(ln_gamma(100.0), 359.134_205_369_575_4, 1e-9));
    }

    #[test]
    fn survival_function_known_values() {
        // Chi-square with 2 dof: Q = exp(-x/2).
        assert!(close(
            upper_gamma_regularized(1.0, 1.5),
            (-1.5f64).exp(),
            1e-12
        ));
        // Chi-square critical values: P(X > 3.841 | 1 dof) = 0.05,
        // P(X > 18.307 | 10 dof) = 0.05.
        assert!(close(
            upper_gamma_regularized(0.5, 3.841_459 / 2.0),
            0.05,
            1e-6
        ));
        assert!(close(
            upper_gamma_regularized(5.0, 18.307_04 / 2.0),
            0.05,
            1e-6
        ));
    }

    #[test]
    fn psnr_of_one_step_everywhere() {
        let a = Cover {
            width: 2,
            height: 1,
            rgb: vec![10; 6],
            alpha: None,
        };
        let mut b = a.clone();
        assert_eq!(psnr(&a, &b).unwrap(), f64::INFINITY);
        b.rgb.iter_mut().for_each(|v| *v += 1);
        assert!(close(psnr(&a, &b).unwrap(), 20.0 * 255f64.log10(), 1e-9));
    }

    /// A cover with uneven pairs, like a real photo: values lean even.
    fn natural_cover(n: usize, rng: &mut StdRng) -> Vec<u8> {
        (0..n)
            .map(|_| {
                let base = 2 * rng.random_range(20u8..110);
                base + u8::from(rng.random_bool(0.3))
            })
            .collect()
    }

    /// LSB replacement: overwrite the last bit.
    fn replace(values: &mut [u8], positions: &[usize], bits: &[bool]) {
        for (&p, &b) in positions.iter().zip(bits) {
            values[p] = (values[p] & !1) | u8::from(b);
        }
    }

    /// The table in the design document: only sequential replacement is
    /// caught in the first 10 % of the image.
    #[test]
    fn reproduces_the_detection_table() {
        let mut rng = StdRng::seed_from_u64(42);
        let n = 300_000;
        let cover = natural_cover(n, &mut rng);
        let n_bits = n * 15 / 100;
        let bits: Vec<bool> = (0..n_bits).map(|_| rng.random()).collect();
        let first = |v: &[u8]| chi_square(v[..n / 10].iter().copied()).probability;

        let sequential: Vec<usize> = (0..n_bits).collect();
        let dispersed = Permutation::new(n)
            .take(n_bits, &mut KeyStream::new(&[1; 32]))
            .unwrap();

        let mut seq_replace = cover.clone();
        replace(&mut seq_replace, &sequential, &bits);
        let mut disp_replace = cover.clone();
        replace(&mut disp_replace, &dispersed, &bits);
        let mut disp_matching = cover.clone();
        lsb::embed(&mut disp_matching, &dispersed, &bits, &mut rng).unwrap();

        assert!(first(&cover) < 0.01, "original {}", first(&cover));
        assert!(
            first(&seq_replace) > 0.9,
            "sequential {}",
            first(&seq_replace)
        );
        assert!(
            first(&disp_replace) < 0.01,
            "dispersed {}",
            first(&disp_replace)
        );
        assert!(
            first(&disp_matching) < 0.01,
            "matching {}",
            first(&disp_matching)
        );
    }

    #[test]
    fn curve_ends_at_the_full_attack() {
        let mut rng = StdRng::seed_from_u64(1);
        let values = natural_cover(10_000, &mut rng);
        let curve = chi_square_curve(&values, 20);
        assert_eq!(curve.len(), 20);
        assert_eq!(
            *curve.last().unwrap(),
            chi_square(values.iter().copied()).probability
        );
    }

    #[test]
    fn text_and_ciphertext_differ_in_bits() {
        let text = bit_stats("hola mundo, esto es texto en claro".as_bytes());
        assert_eq!(text.top_bit_zero, 1.0);
        let mut rng = StdRng::seed_from_u64(3);
        let random: Vec<u8> = (0..4096).map(|_| rng.random()).collect();
        let random = bit_stats(&random);
        assert!((random.ones - 0.5).abs() < 0.02);
        assert!(random.entropy > 7.9);
        assert!(text.entropy < 5.0);
    }

    #[test]
    fn direct_read_finds_plain_text() {
        let mut rng = StdRng::seed_from_u64(8);
        let mut values = natural_cover(80_000, &mut rng);
        let clean = printable_share(&values, 4096);
        assert!(clean < 0.6, "{clean}");
        let text = "texto en claro escondido en orden. ".repeat(200);
        let bits = crate::bits::to_bits(text.as_bytes());
        let positions: Vec<usize> = (0..bits.len()).collect();
        lsb::replace(&mut values, &positions, &bits).unwrap();
        assert!(printable_share(&values, 4096) > 0.99);
    }

    #[test]
    fn rs_sees_replacement_wherever_it_is() {
        use crate::perm::{KeyStream, Permutation};
        use crate::sample;
        let cover = sample::scene(320, 200, 4);
        let n = cover.rgb.len();
        let mut rng = StdRng::seed_from_u64(6);
        let estimate = |rate: f64, matching: bool, rng: &mut StdRng| {
            let k = (n as f64 * rate) as usize;
            let bits: Vec<bool> = (0..k).map(|_| rng.random()).collect();
            let positions = Permutation::new(n)
                .take(k, &mut KeyStream::new(&[2; 32]))
                .unwrap();
            let mut c = cover.clone();
            if matching {
                lsb::embed(&mut c.rgb, &positions, &bits, rng).unwrap();
            } else {
                lsb::replace(&mut c.rgb, &positions, &bits).unwrap();
            }
            rs_estimate(&c)
        };
        let clean = rs_estimate(&cover);
        let replaced = estimate(0.3, false, &mut rng);
        let matched = estimate(0.3, true, &mut rng);
        assert!(clean < 0.05, "clean {clean}");
        assert!((replaced - 0.3).abs() < 0.08, "replaced {replaced}");
        assert!(matched < replaced, "matched {matched}");
    }

    #[test]
    fn too_few_values_is_no_evidence() {
        let result = chi_square([1u8, 2, 3]);
        assert_eq!(result.degrees_of_freedom, 0);
        assert_eq!(result.probability, 0.0);
    }
}
