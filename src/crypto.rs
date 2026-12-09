//! Password-based encryption of the hidden data.
//!
//! Format v1 (see [`crate::stego`]) uses [`stage1_key`], [`derive_keys`],
//! [`encrypt`] and [`decrypt`]:
//!
//! - Argon2id with a fixed application salt gives the key that places the
//!   random salt in the image, so the salt itself can be found again.
//! - Argon2id with the random salt gives a master key, and HKDF-SHA256
//!   splits it into `k_aes`, `k_perm` and `k_hdr`. Knowing one of them
//!   reveals nothing about the others.
//! - AES-256-GCM seals the data with the format version as associated
//!   data, so a ciphertext can't be replayed under another version.
//!
//! The older single-key API below ([`seal`], [`open`]) is kept until the
//! stego layer moves to format v1.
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

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use rand::CryptoRng;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub const KEY_LEN: usize = 32;
/// Bytes of the masked header (version + length).
pub const HDR_LEN: usize = 5;

/// Argon2 salt for the stage-1 key. It must be fixed: the random salt is
/// hidden in the image, so the positions that hold it can only depend on
/// the password. Exactly 16 bytes; changing it is a format break.
const APP_SALT: &[u8; SALT_LEN] = b"aes-stego/stage1";

const INFO_AES: &[u8] = b"aes-stego/v1/aes";
const INFO_PERM: &[u8] = b"aes-stego/v1/perm";
const INFO_HDR: &[u8] = b"aes-stego/v1/hdr";

/// The three independent keys derived from one password and salt.
pub struct Keys {
    /// AES-256-GCM key for the data.
    pub aes: Zeroizing<[u8; KEY_LEN]>,
    /// Keystream key that places the stage-2 bits.
    pub perm: Zeroizing<[u8; KEY_LEN]>,
    /// XOR mask for the header.
    pub hdr: Zeroizing<[u8; HDR_LEN]>,
}

/// Key that places the salt (stage 1). Depends only on the password.
pub fn stage1_key(password: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    derive_key(password, APP_SALT)
}

/// Argon2id(password, salt), then HKDF-SHA256 split into three keys.
pub fn derive_keys(password: &[u8], salt: &[u8; SALT_LEN]) -> Result<Keys> {
    let master = derive_key(password, salt)?;
    // Argon2 already mixed in the salt, so HKDF's own salt is left empty.
    let hkdf = Hkdf::<Sha256>::new(None, &master[..]);
    let mut keys = Keys {
        aes: Zeroizing::new([0; KEY_LEN]),
        perm: Zeroizing::new([0; KEY_LEN]),
        hdr: Zeroizing::new([0; HDR_LEN]),
    };
    hkdf.expand(INFO_AES, &mut keys.aes[..])
        .and_then(|()| hkdf.expand(INFO_PERM, &mut keys.perm[..]))
        .and_then(|()| hkdf.expand(INFO_HDR, &mut keys.hdr[..]))
        .map_err(|_| Error::Encryption)?;
    Ok(keys)
}

/// AES-256-GCM: returns `ciphertext | tag`, with `aad` authenticated too.
pub fn encrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    Aes256Gcm::new(key.into())
        .encrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::Encryption)
}

/// Opens what [`encrypt`] made. A wrong key, nonce, `aad` or any changed
/// bit fails the tag check with [`Error::Decryption`].
pub fn decrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    Aes256Gcm::new(key.into())
        .decrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: ciphertext_and_tag,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::Decryption)
}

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

    #[test]
    fn keys_are_independent_and_reproducible() {
        let a = derive_keys(b"pw", &[1; SALT_LEN]).unwrap();
        let b = derive_keys(b"pw", &[1; SALT_LEN]).unwrap();
        assert_eq!((*a.aes, *a.perm, *a.hdr), (*b.aes, *b.perm, *b.hdr));
        assert_ne!(*a.aes, *a.perm);
        assert_ne!(a.aes[..HDR_LEN], *a.hdr);

        let other_salt = derive_keys(b"pw", &[2; SALT_LEN]).unwrap();
        assert_ne!(*a.aes, *other_salt.aes);
        assert_ne!(*a.perm, *other_salt.perm);
    }

    #[test]
    fn stage1_key_depends_on_password_only() {
        assert_eq!(*stage1_key(b"pw").unwrap(), *stage1_key(b"pw").unwrap());
        assert_ne!(*stage1_key(b"pw").unwrap(), *stage1_key(b"pw2").unwrap());
        let keys = derive_keys(b"pw", APP_SALT).unwrap();
        // Same Argon2 output, but HKDF keeps it from being reused directly.
        assert_ne!(*stage1_key(b"pw").unwrap(), *keys.perm);
    }

    #[test]
    fn aad_is_authenticated() {
        let key = [5; KEY_LEN];
        let nonce = [6; NONCE_LEN];
        let sealed = encrypt(&key, &nonce, &[1], b"secret").unwrap();
        assert_eq!(sealed.len(), 6 + TAG_LEN);
        assert_eq!(
            &decrypt(&key, &nonce, &[1], &sealed).unwrap()[..],
            b"secret"
        );
        assert!(matches!(
            decrypt(&key, &nonce, &[2], &sealed),
            Err(Error::Decryption)
        ));
        for i in 0..sealed.len() * 8 {
            let mut bad = sealed.clone();
            bad[i / 8] ^= 0x80 >> (i % 8);
            assert!(decrypt(&key, &nonce, &[1], &bad).is_err(), "bit {i}");
        }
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
