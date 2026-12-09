//! Other ways of hiding the same data, to compare against format v1.
//!
//! Each [`Method`] combines three choices: whether the data is encrypted,
//! whether the bits go in order or through the key-driven permutation, and
//! whether each bit is written by replacement or by matching. [`run`]
//! applies one to a copy of the cover with the same code the real format
//! uses ([`crypto`], [`crate::perm`], [`lsb`]); [`Method::Ours`] is
//! [`stego::hide`] itself.
//!
//! These methods are for measurement only: only [`stego`] can reveal.

use rand::CryptoRng;

use crate::crypto::{self, NONCE_LEN, SALT_LEN};
use crate::error::Result;
use crate::image_io::Cover;
use crate::perm::{KeyStream, Permutation};
use crate::{bits, lsb, stego};

/// A way of hiding data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// Classic LSB: plaintext, in order, replacement.
    Classic,
    /// AES-256-GCM, but in order with replacement (the old layout).
    SequentialAes,
    /// AES-256-GCM, dispersed by the key, but replacement.
    DispersedReplace,
    /// Dispersed matching, but the data is not encrypted.
    DispersedPlain,
    /// Format v1: encrypted, dispersed, matching, masked header.
    Ours,
}

impl Method {
    pub const ALL: [Method; 5] = [
        Method::Classic,
        Method::SequentialAes,
        Method::DispersedReplace,
        Method::DispersedPlain,
        Method::Ours,
    ];

    pub fn encrypted(self) -> bool {
        !matches!(self, Method::Classic | Method::DispersedPlain)
    }

    pub fn dispersed(self) -> bool {
        !matches!(self, Method::Classic | Method::SequentialAes)
    }

    pub fn matching(self) -> bool {
        matches!(self, Method::DispersedPlain | Method::Ours)
    }
}

/// What [`run`] did.
pub struct Outcome {
    pub stego: Cover,
    /// The bytes written into the image, in order.
    pub written: Vec<u8>,
    /// Color values that changed.
    pub changed: usize,
}

/// Hides `data` in a copy of `cover` with `method`.
pub fn run<R: CryptoRng + ?Sized>(
    method: Method,
    cover: &Cover,
    password: &[u8],
    data: &[u8],
    rng: &mut R,
) -> Result<Outcome> {
    let mut stego = cover.clone();
    if method == Method::Ours {
        let trace = stego::hide_traced(&mut stego, password, data, rng)?;
        let mut written = trace.salt.to_vec();
        written.extend_from_slice(&trace.masked_header);
        written.extend_from_slice(&trace.nonce);
        written.extend_from_slice(&trace.sealed);
        return Ok(Outcome {
            stego,
            written,
            changed: trace.changed,
        });
    }

    let mut salt = [0u8; SALT_LEN];
    rng.fill_bytes(&mut salt);
    let keys = crypto::derive_keys(password, &salt)?;
    let written = if method.encrypted() {
        // salt | nonce | ciphertext | tag, all in the clear order.
        let mut nonce = [0u8; NONCE_LEN];
        rng.fill_bytes(&mut nonce);
        let sealed = crypto::encrypt(&keys.aes, &nonce, &[stego::VERSION], data)?;
        [&salt[..], &nonce, &sealed].concat()
    } else {
        // A plain 32-bit length, then the data.
        let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
        [&len.to_be_bytes()[..], data].concat()
    };

    let bits = bits::to_bits(&written);
    let positions: Vec<usize> = if method.dispersed() {
        Permutation::new(stego.capacity_bits()).take(bits.len(), &mut KeyStream::new(&keys.perm))?
    } else {
        (0..bits.len()).collect()
    };
    let changed = if method.matching() {
        lsb::embed(&mut stego.rgb, &positions, &bits, rng)?
    } else {
        lsb::replace(&mut stego.rgb, &positions, &bits)?
    };
    Ok(Outcome {
        stego,
        written,
        changed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::{bit_stats, chi_square};
    use crate::sample;

    #[test]
    fn every_method_changes_only_used_values_by_one() {
        let cover = sample::scene(120, 80, 1);
        for method in Method::ALL {
            let out = run(method, &cover, b"pw", b"hola mundo", &mut rand::rng()).unwrap();
            let diffs = cover.rgb.iter().zip(&out.stego.rgb);
            assert!(
                diffs.clone().all(|(a, b)| a.abs_diff(*b) <= 1),
                "{method:?}"
            );
            assert_eq!(diffs.filter(|(a, b)| a != b).count(), out.changed);
        }
    }

    #[test]
    fn ours_is_the_real_format() {
        let cover = sample::scene(120, 80, 1);
        let out = run(Method::Ours, &cover, b"pw", b"hola", &mut rand::rng()).unwrap();
        assert_eq!(&stego::reveal(&out.stego, b"pw").unwrap()[..], b"hola");
        assert_eq!(out.written.len(), stego::OVERHEAD + 4);
    }

    #[test]
    fn plaintext_shows_through() {
        let cover = sample::scene(120, 80, 1);
        let text = "texto en claro ".repeat(20);
        let plain = run(
            Method::Classic,
            &cover,
            b"pw",
            text.as_bytes(),
            &mut rand::rng(),
        )
        .unwrap();
        let ours = run(
            Method::Ours,
            &cover,
            b"pw",
            text.as_bytes(),
            &mut rand::rng(),
        )
        .unwrap();
        assert!(bit_stats(&plain.written).top_bit_zero > 0.95);
        assert!(bit_stats(&ours.written).top_bit_zero < 0.7);
    }

    #[test]
    fn classic_is_caught_where_ours_is_not() {
        use rand::{SeedableRng, rngs::StdRng};
        let cover = sample::scene(320, 200, 2);
        let n = cover.capacity_bits() / 8 / 7;
        let data: Vec<u8> = (0..n).map(|i| (i * 31 % 251) as u8).collect();
        let first = |c: &Cover| chi_square(c.rgb[..c.rgb.len() / 10].iter().copied()).probability;
        for seed in 0..5 {
            let mut rng = StdRng::seed_from_u64(seed);
            let classic = run(Method::SequentialAes, &cover, b"pw", &data, &mut rng).unwrap();
            let ours = run(Method::Ours, &cover, b"pw", &data, &mut rng).unwrap();
            // 0.5 is the threshold the server reports as detected.
            assert!(first(&classic.stego) > 0.5, "{}", first(&classic.stego));
            assert!(first(&ours.stego) < 0.1, "{}", first(&ours.stego));
        }
    }
}
