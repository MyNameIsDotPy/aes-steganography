//! LSB matching (±1 embedding).
//!
//! Works on a flat buffer of color values and a list of positions into it.
//! It knows nothing about images, keys or permutations: the caller decides
//! which positions to use ([`crate::stego`] takes them from
//! [`crate::perm::Permutation`]).

use rand::{Rng, RngExt};

use crate::error::{Error, Result};

/// Writes `bits[i]` into the least significant bit of `values[positions[i]]`.
///
/// When the LSB already matches, the value is left alone. When it doesn't,
/// the value moves by +1 or -1 at random (only +1 at 0, only -1 at 255), so
/// even and odd values change in both directions and plain LSB replacement's
/// statistical asymmetry disappears.
///
/// The ±1 choice does not affect extraction, so `rng` need not be
/// reproducible. Returns how many values changed.
pub fn embed<R: Rng + ?Sized>(
    values: &mut [u8],
    positions: &[usize],
    bits: &[bool],
    rng: &mut R,
) -> Result<usize> {
    check_positions(values.len(), positions, bits.len())?;

    let mut changed = 0;
    for (&pos, &bit) in positions.iter().zip(bits) {
        let value = &mut values[pos];
        if (*value & 1 == 1) == bit {
            continue;
        }
        *value = match *value {
            0 => 1,
            255 => 254,
            v if rng.random_bool(0.5) => v + 1,
            v => v - 1,
        };
        changed += 1;
    }
    Ok(changed)
}

/// Plain LSB replacement: overwrites the last bit of `values[positions[i]]`
/// with `bits[i]`. Returns how many values changed.
///
/// Not used to hide data: even values can only go up and odd values only
/// down, which the chi-square attack detects. It is here to compare
/// against [`embed`].
pub fn replace(values: &mut [u8], positions: &[usize], bits: &[bool]) -> Result<usize> {
    check_positions(values.len(), positions, bits.len())?;
    let mut changed = 0;
    for (&pos, &bit) in positions.iter().zip(bits) {
        let new = (values[pos] & !1) | u8::from(bit);
        changed += usize::from(new != values[pos]);
        values[pos] = new;
    }
    Ok(changed)
}

/// Reads the least significant bit of `values[positions[i]]` for the first
/// `n_bits` positions.
pub fn extract(values: &[u8], positions: &[usize], n_bits: usize) -> Result<Vec<bool>> {
    check_positions(values.len(), positions, n_bits)?;
    Ok(positions[..n_bits]
        .iter()
        .map(|&pos| values[pos] & 1 == 1)
        .collect())
}

fn check_positions(len: usize, positions: &[usize], n_bits: usize) -> Result<()> {
    if positions.len() < n_bits {
        return Err(Error::NotEnoughPositions {
            positions: positions.len(),
            bits: n_bits,
        });
    }
    if let Some(&position) = positions[..n_bits].iter().find(|&&p| p >= len) {
        return Err(Error::PositionOutOfRange { position, len });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use rand::{SeedableRng, rngs::StdRng};

    fn sequential(n: usize) -> Vec<usize> {
        (0..n).collect()
    }

    #[test]
    fn edges_never_wrap() {
        let mut rng = StdRng::seed_from_u64(1);
        for _ in 0..100 {
            let mut values = [0u8, 255];
            embed(&mut values, &[0, 1], &[true, false], &mut rng).unwrap();
            assert_eq!(values, [1, 254]);
        }
    }

    #[test]
    fn mismatches_go_both_ways() {
        let mut rng = StdRng::seed_from_u64(2);
        let mut values = vec![100u8; 1000];
        embed(&mut values, &sequential(1000), &[true; 1000], &mut rng).unwrap();
        assert!(values.contains(&99));
        assert!(values.contains(&101));
    }

    #[test]
    fn too_few_positions() {
        let mut values = [0u8; 4];
        let err = embed(&mut values, &[0, 1], &[true; 3], &mut rand::rng()).unwrap_err();
        assert!(matches!(err, Error::NotEnoughPositions { .. }));
    }

    #[test]
    fn position_out_of_range() {
        let mut values = [0u8; 4];
        let err = embed(&mut values, &[0, 4], &[true; 2], &mut rand::rng()).unwrap_err();
        assert!(matches!(err, Error::PositionOutOfRange { position: 4, .. }));
    }

    #[test]
    fn random_bits_change_about_half() {
        let mut rng = StdRng::seed_from_u64(3);
        let n = 100_000;
        let mut values: Vec<u8> = (0..n).map(|_| rng.random()).collect();
        let bits: Vec<bool> = (0..n).map(|_| rng.random()).collect();
        let changed = embed(&mut values, &sequential(n), &bits, &mut rng).unwrap();
        let ratio = changed as f64 / n as f64;
        assert!((0.48..0.52).contains(&ratio), "ratio {ratio}");
    }

    #[test]
    fn replacement_moves_pairs_one_way() {
        let mut values = [100u8, 101, 100, 101];
        let changed = replace(&mut values, &[0, 1, 2, 3], &[true, false, false, true]).unwrap();
        assert_eq!(values, [101, 100, 100, 101]);
        assert_eq!(changed, 2);
    }

    proptest! {
        #[test]
        fn roundtrip_and_at_most_one_step(
            (original, bits) in (1usize..512).prop_flat_map(|n| (
                proptest::collection::vec(any::<u8>(), n),
                proptest::collection::vec(any::<bool>(), 0..=n),
            )),
            seed in any::<u64>(),
        ) {
            let mut rng = StdRng::seed_from_u64(seed);
            let positions = sequential(original.len());
            let mut values = original.clone();

            let changed = embed(&mut values, &positions, &bits, &mut rng).unwrap();

            prop_assert_eq!(extract(&values, &positions, bits.len()).unwrap(), bits.clone());
            let mut diffs = 0;
            for (i, (&before, &after)) in original.iter().zip(&values).enumerate() {
                prop_assert!(before.abs_diff(after) <= 1);
                if before != after {
                    diffs += 1;
                    // Only positions that carried a mismatching bit may change.
                    prop_assert!(i < bits.len());
                    prop_assert_ne!(before & 1 == 1, bits[i]);
                }
            }
            prop_assert_eq!(diffs, changed);
        }
    }
}
