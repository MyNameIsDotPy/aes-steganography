//! Password-based encryption of the hidden data.
//!
//! The password goes through Argon2id with a random salt to give a 256-bit
//! key, and the data is sealed with AES-256-GCM under a random nonce. The
//! sealed blob is laid out as
//!
//! ```text
//! salt (16) | nonce (12) | ciphertext | tag (16)
//! ```
//!
//! Salt and nonce are not secret, so they travel in the clear. The GCM tag
//! makes a wrong password and a damaged image fail the same way, without
//! revealing which.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::CryptoRng;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
const KEY_LEN: usize = 32;

/// Bytes [`seal`] adds on top of the plaintext.
pub const OVERHEAD: usize = SALT_LEN + NONCE_LEN + TAG_LEN;

/// Encrypts `plaintext` under `password`.
pub fn seal<R: CryptoRng + ?Sized>(
    password: &[u8],
    plaintext: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce);

    let key = derive_key(password, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key[..]).expect("32-byte key");
    let ciphertext = cipher
        .encrypt(&Nonce::from(nonce), plaintext)
        .map_err(|_| Error::Encryption)?;

    let mut blob = Vec::with_capacity(OVERHEAD + plaintext.len());
    blob.extend_from_slice(&salt);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

/// Decrypts a blob made by [`seal`].
pub fn open(password: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if blob.len() < OVERHEAD {
        return Err(Error::Decryption);
    }
    let (salt, rest) = blob.split_at(SALT_LEN);
    let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().expect("split at NONCE_LEN");

    let key = derive_key(password, salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key[..]).expect("32-byte key");
    cipher
        .decrypt(&Nonce::from(nonce), ciphertext)
        .map(Zeroizing::new)
        .map_err(|_| Error::Decryption)
}

fn derive_key(password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, kdf_params())
        .hash_password_into(password, salt, &mut key[..])
        .map_err(|_| Error::Encryption)?;
    Ok(key)
}

/// Argon2's defaults (19 MiB, 2 passes, 1 lane), the OWASP minimum for
/// Argon2id. Tests use the cheapest valid settings so proptest stays fast.
fn kdf_params() -> Params {
    if cfg!(test) {
        Params::new(Params::MIN_M_COST, 1, 1, Some(KEY_LEN)).expect("valid params")
    } else {
        Params::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use rand::{SeedableRng, rngs::StdRng};

    #[test]
    fn wrong_password_fails() {
        let blob = seal(b"right", b"secret", &mut rand::rng()).unwrap();
        assert!(matches!(open(b"wrong", &blob), Err(Error::Decryption)));
    }

    #[test]
    fn any_flipped_bit_fails() {
        let blob = seal(b"pw", b"secret", &mut rand::rng()).unwrap();
        for i in 0..blob.len() * 8 {
            let mut bad = blob.clone();
            bad[i / 8] ^= 0x80 >> (i % 8);
            assert!(open(b"pw", &bad).is_err(), "bit {i} not detected");
        }
    }

    #[test]
    fn short_blob_fails() {
        assert!(matches!(
            open(b"pw", &[0; OVERHEAD - 1]),
            Err(Error::Decryption)
        ));
    }

    #[test]
    fn same_input_seals_differently() {
        let a = seal(b"pw", b"secret", &mut rand::rng()).unwrap();
        let b = seal(b"pw", b"secret", &mut rand::rng()).unwrap();
        assert_ne!(a, b);
    }

    proptest! {
        #[test]
        fn roundtrip(
            password in proptest::collection::vec(any::<u8>(), 0..32),
            data in proptest::collection::vec(any::<u8>(), 0..300),
            seed in any::<u64>(),
        ) {
            let blob = seal(&password, &data, &mut StdRng::seed_from_u64(seed)).unwrap();
            prop_assert_eq!(blob.len(), data.len() + OVERHEAD);
            prop_assert_eq!(&open(&password, &blob).unwrap()[..], &data[..]);
        }
    }
}
