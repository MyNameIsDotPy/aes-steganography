//! Hiding and revealing data in a cover image.
//!
//! The payload is a plain 32-bit big-endian length followed by the data,
//! written to the first positions in order. Both are temporary: a later
//! stage replaces the length with the masked header and the sequential
//! positions with the key-driven permutation.
//!
//! [`hide_encrypted`] and [`reveal_encrypted`] seal the data with
//! [`crypto`] first; [`hide`] and [`reveal`] store it as given.

use rand::{CryptoRng, Rng};
use zeroize::Zeroizing;

use crate::bits::{from_bits, to_bits};
use crate::crypto;
use crate::error::{Error, Result};
use crate::image_io::Cover;
use crate::lsb;

const LEN_BITS: usize = 32;

/// Bytes of plaintext `cover` can hold once encrypted.
pub fn encrypted_capacity(cover: &Cover) -> usize {
    (cover.capacity_bits() / 8).saturating_sub(LEN_BITS / 8 + crypto::OVERHEAD)
}

/// Encrypts `data` under `password` and hides it in `cover`. Returns how
/// many color values changed.
pub fn hide_encrypted<R: CryptoRng + ?Sized>(
    cover: &mut Cover,
    password: &[u8],
    data: &[u8],
    rng: &mut R,
) -> Result<usize> {
    let blob = crypto::seal(password, data, rng)?;
    hide(cover, &blob, rng)
}

/// Reads back and decrypts the data hidden by [`hide_encrypted`].
pub fn reveal_encrypted(cover: &Cover, password: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    crypto::open(password, &reveal(cover)?)
}

/// Hides `data` in `cover` without encrypting it. Returns how many color values changed.
pub fn hide<R: Rng + ?Sized>(cover: &mut Cover, data: &[u8], rng: &mut R) -> Result<usize> {
    let capacity_bits = cover.capacity_bits();
    let needed_bits = LEN_BITS + data.len() * 8;
    let len = u32::try_from(data.len())
        .ok()
        .filter(|_| needed_bits <= capacity_bits);
    let Some(len) = len else {
        return Err(Error::MessageTooLarge {
            needed_bits,
            capacity_bits,
        });
    };

    let mut payload = Vec::with_capacity(4 + data.len());
    payload.extend_from_slice(&len.to_be_bytes());
    payload.extend_from_slice(data);

    let positions: Vec<usize> = (0..needed_bits).collect();
    lsb::embed(&mut cover.rgb, &positions, &to_bits(&payload), rng)
}

/// Reads back the data hidden by [`hide`], as stored.
pub fn reveal(cover: &Cover) -> Result<Vec<u8>> {
    let capacity_bits = cover.capacity_bits();
    if capacity_bits < LEN_BITS {
        return Err(Error::NoMessage);
    }
    let positions: Vec<usize> = (0..capacity_bits).collect();

    let len_bytes = from_bits(&lsb::extract(&cover.rgb, &positions, LEN_BITS)?);
    let len = u32::from_be_bytes(len_bytes.try_into().expect("32 bits")) as usize;

    // A length that can't fit means there is no message (or it was damaged).
    let total_bits = len
        .checked_mul(8)
        .and_then(|b| b.checked_add(LEN_BITS))
        .filter(|&b| b <= capacity_bits)
        .ok_or(Error::NoMessage)?;

    let bits = lsb::extract(&cover.rgb, &positions, total_bits)?;
    Ok(from_bits(&bits[LEN_BITS..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use rand::{SeedableRng, rngs::StdRng};

    fn cover(n_pixels: usize, seed: u64) -> Cover {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut rgb = vec![0u8; n_pixels * 3];
        rng.fill_bytes(&mut rgb);
        Cover {
            width: n_pixels as u32,
            height: 1,
            rgb,
            alpha: None,
        }
    }

    #[test]
    fn exactly_full_image_fits() {
        // 20 pixels = 60 bits = 32 length bits + 28, so 3 bytes fit, 4 don't.
        let mut c = cover(20, 1);
        hide(&mut c, &[1, 2, 3], &mut rand::rng()).unwrap();
        assert_eq!(reveal(&c).unwrap(), [1, 2, 3]);

        let err = hide(&mut cover(20, 1), &[0; 4], &mut rand::rng()).unwrap_err();
        assert!(matches!(
            err,
            Error::MessageTooLarge {
                needed_bits: 64,
                capacity_bits: 60
            }
        ));
    }

    #[test]
    fn too_small_to_hold_a_length() {
        assert!(matches!(reveal(&cover(10, 1)), Err(Error::NoMessage)));
    }

    #[test]
    fn impossible_length_is_no_message() {
        let mut c = cover(100, 1);
        // Length field of all ones.
        for v in &mut c.rgb[..LEN_BITS] {
            *v |= 1;
        }
        assert!(matches!(reveal(&c), Err(Error::NoMessage)));
    }

    #[test]
    fn encrypted_roundtrip_and_wrong_password() {
        let mut c = cover(1000, 7);
        hide_encrypted(&mut c, b"pw", b"hello", &mut rand::rng()).unwrap();
        assert_eq!(&reveal_encrypted(&c, b"pw").unwrap()[..], b"hello");
        assert!(matches!(
            reveal_encrypted(&c, b"other"),
            Err(Error::Decryption)
        ));
    }

    #[test]
    fn encrypted_capacity_is_exact() {
        let c = cover(1000, 7);
        let max = encrypted_capacity(&c);
        hide_encrypted(&mut c.clone(), b"pw", &vec![0; max], &mut rand::rng()).unwrap();
        let err = hide_encrypted(&mut c.clone(), b"pw", &vec![0; max + 1], &mut rand::rng());
        assert!(matches!(err, Err(Error::MessageTooLarge { .. })));
    }

    #[test]
    fn altered_image_is_detected() {
        let mut c = cover(1000, 7);
        hide_encrypted(&mut c, b"pw", b"hello", &mut rand::rng()).unwrap();
        // Flip the LSB of a value inside the ciphertext, past length, salt and nonce.
        c.rgb[LEN_BITS + 8 * (crypto::SALT_LEN + crypto::NONCE_LEN) + 3] ^= 1;
        assert!(matches!(
            reveal_encrypted(&c, b"pw"),
            Err(Error::Decryption)
        ));
    }

    proptest! {
        #[test]
        fn roundtrip(data in proptest::collection::vec(any::<u8>(), 0..300), seed in any::<u64>()) {
            let mut c = cover(1000, seed);
            hide(&mut c, &data, &mut StdRng::seed_from_u64(seed)).unwrap();
            prop_assert_eq!(reveal(&c).unwrap(), data);
        }
    }
}
