//! Hiding and revealing encrypted data in a cover image (format v1).
//!
//! Nothing sits in a fixed place. The payload is written in two stages,
//! each to positions chosen by a key-driven [`Permutation`]:
//!
//! ```text
//! stage 1:  salt (16)                                  key: stage1_key(password)
//! stage 2:  header (5) ^ k_hdr | nonce (12) | ciphertext (n) | tag (16)
//!                                                      key: k_perm
//! header = version (1) | n as u32 big-endian
//! ```
//!
//! Both stages draw from the same shuffle, so stage 2 never reuses a stage-1
//! position. Every bit is written with LSB matching. The fixed overhead is
//! [`OVERHEAD`] = 49 bytes.
//!
//! Revealing repeats the same steps. A wrong password gives a wrong salt,
//! so wrong keys and positions: the header almost always decodes to a bad
//! version or a length that can't fit and the process stops early; if not,
//! the GCM tag stops it. Both cases, and a damaged image, return the same
//! [`Error::Decryption`] so an attacker can't tell them apart.

use rand::CryptoRng;
use zeroize::Zeroizing;

use crate::bits::{from_bits, to_bits};
use crate::crypto::{self, HDR_LEN, NONCE_LEN, SALT_LEN, TAG_LEN};
use crate::error::{Error, Result};
use crate::image_io::Cover;
use crate::lsb;
use crate::perm::{KeyStream, Permutation};

/// Format version, stored in the header and authenticated as GCM's AAD.
pub const VERSION: u8 = 1;

/// Bytes hidden on top of the data.
pub const OVERHEAD: usize = SALT_LEN + HDR_LEN + NONCE_LEN + TAG_LEN;

/// Bytes of data `cover` can hold.
pub fn capacity(cover: &Cover) -> usize {
    (cover.capacity_bits() / 8)
        .saturating_sub(OVERHEAD)
        .min(u32::MAX as usize)
}

/// Encrypts `data` under `password` and hides it in `cover`. Returns how
/// many color values changed.
pub fn hide<R: CryptoRng + ?Sized>(
    cover: &mut Cover,
    password: &[u8],
    data: &[u8],
    rng: &mut R,
) -> Result<usize> {
    hide_traced(cover, password, data, rng).map(|trace| trace.changed)
}

/// Everything [`hide_traced`] computed along the way, to show and teach
/// the algorithm. It holds the keys: never log it or send it anywhere for
/// a real secret.
pub struct Trace {
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
    /// Key that placed the salt (from the password alone).
    pub stage1_key: Zeroizing<[u8; crypto::KEY_LEN]>,
    pub keys: crypto::Keys,
    /// Version and length before masking.
    pub header: [u8; HDR_LEN],
    /// What was written: header XOR k_hdr.
    pub masked_header: [u8; HDR_LEN],
    /// Ciphertext followed by the 16-byte tag.
    pub sealed: Vec<u8>,
    /// Positions of the salt bits, in order.
    pub stage1: Vec<usize>,
    /// Positions of header, nonce, ciphertext and tag bits, in order.
    pub stage2: Vec<usize>,
    /// Color values that changed.
    pub changed: usize,
}

impl Trace {
    /// Bits written in total (both stages).
    pub fn used_bits(&self) -> usize {
        self.stage1.len() + self.stage2.len()
    }
}

/// [`hide`], returning every intermediate value.
pub fn hide_traced<R: CryptoRng + ?Sized>(
    cover: &mut Cover,
    password: &[u8],
    data: &[u8],
    rng: &mut R,
) -> Result<Trace> {
    let capacity_bits = cover.capacity_bits();
    let needed_bits = (OVERHEAD + data.len()) * 8;
    let Some(len) = u32::try_from(data.len())
        .ok()
        .filter(|_| needed_bits <= capacity_bits)
    else {
        return Err(Error::MessageTooLarge {
            needed_bits,
            capacity_bits,
        });
    };

    // 1. Random salt; 2. stage-1 positions from the password alone.
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce);

    let stage1_key = crypto::stage1_key(password)?;
    let mut perm = Permutation::new(capacity_bits);
    let stage1 = perm.take(SALT_LEN * 8, &mut KeyStream::new(&stage1_key))?;

    // 3. Keys; 4. encrypt with the version as AAD; 5. masked header.
    let keys = crypto::derive_keys(password, &salt)?;
    let sealed = crypto::encrypt(&keys.aes, &nonce, &[VERSION], data)?;
    let mut header = [0u8; HDR_LEN];
    header[0] = VERSION;
    header[1..].copy_from_slice(&len.to_be_bytes());
    let mut masked_header = header;
    mask(&mut masked_header, &keys.hdr);

    let mut payload = Vec::with_capacity(HDR_LEN + NONCE_LEN + sealed.len());
    payload.extend_from_slice(&masked_header);
    payload.extend_from_slice(&nonce);
    payload.extend_from_slice(&sealed);

    // 6. Stage-2 positions from k_perm; 7. LSB matching.
    let stage2 = perm.take(payload.len() * 8, &mut KeyStream::new(&keys.perm))?;
    let changed = lsb::embed(&mut cover.rgb, &stage1, &to_bits(&salt), rng)?
        + lsb::embed(&mut cover.rgb, &stage2, &to_bits(&payload), rng)?;
    Ok(Trace {
        salt,
        nonce,
        stage1_key,
        keys,
        header,
        masked_header,
        sealed,
        stage1,
        stage2,
        changed,
    })
}

/// Reads back and decrypts the data hidden by [`hide`].
pub fn reveal(cover: &Cover, password: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let capacity_bits = cover.capacity_bits();
    if capacity_bits < OVERHEAD * 8 {
        return Err(Error::Decryption);
    }

    // 1. Salt from the stage-1 positions; 2. the same three keys.
    let mut perm = Permutation::new(capacity_bits);
    let stage1 = perm.take(
        SALT_LEN * 8,
        &mut KeyStream::new(&*crypto::stage1_key(password)?),
    )?;
    let salt: [u8; SALT_LEN] = read(cover, &stage1)?.try_into().expect("16 bytes");
    let keys = crypto::derive_keys(password, &salt)?;

    // 3. Header from the first stage-2 positions.
    let mut stream = KeyStream::new(&keys.perm);
    let mut header: [u8; HDR_LEN] = read(cover, &perm.take(HDR_LEN * 8, &mut stream)?)?
        .try_into()
        .expect("5 bytes");
    mask(&mut header, &keys.hdr);

    // 4. Early validation: a wrong version or a length that can't fit.
    let len = u32::from_be_bytes(header[1..].try_into().expect("4 bytes")) as usize;
    let fits = len
        .checked_add(OVERHEAD)
        .and_then(|b| b.checked_mul(8))
        .is_some_and(|bits| bits <= capacity_bits);
    if header[0] != VERSION || !fits {
        return Err(Error::Decryption);
    }

    // 5. Nonce, ciphertext and tag; 6. the tag decides.
    let rest = read(
        cover,
        &perm.take((NONCE_LEN + len + TAG_LEN) * 8, &mut stream)?,
    )?;
    let (nonce, sealed) = rest.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().expect("12 bytes");
    crypto::decrypt(&keys.aes, &nonce, &[VERSION], sealed)
}

fn read(cover: &Cover, positions: &[usize]) -> Result<Vec<u8>> {
    Ok(from_bits(&lsb::extract(
        &cover.rgb,
        positions,
        positions.len(),
    )?))
}

fn mask(header: &mut [u8; HDR_LEN], key: &[u8; HDR_LEN]) {
    for (h, k) in header.iter_mut().zip(key) {
        *h ^= k;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use rand::{Rng, SeedableRng, rngs::StdRng};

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
    fn overhead_matches_the_design() {
        assert_eq!(OVERHEAD, 49);
    }

    #[test]
    fn roundtrip_and_wrong_password() {
        let mut c = cover(1000, 7);
        hide(&mut c, b"pw", b"hello", &mut rand::rng()).unwrap();
        assert_eq!(&reveal(&c, b"pw").unwrap()[..], b"hello");
        assert!(matches!(reveal(&c, b"other"), Err(Error::Decryption)));
    }

    #[test]
    fn empty_message() {
        let mut c = cover(1000, 7);
        hide(&mut c, b"pw", b"", &mut rand::rng()).unwrap();
        assert!(reveal(&c, b"pw").unwrap().is_empty());
    }

    #[test]
    fn capacity_is_exact() {
        let c = cover(1000, 7);
        let max = capacity(&c);
        assert_eq!(max, 3000 / 8 - OVERHEAD);
        let mut full = c.clone();
        hide(&mut full, b"pw", &vec![9; max], &mut rand::rng()).unwrap();
        assert_eq!(&reveal(&full, b"pw").unwrap()[..], &vec![9; max][..]);
        let err = hide(&mut c.clone(), b"pw", &vec![0; max + 1], &mut rand::rng());
        assert!(matches!(err, Err(Error::MessageTooLarge { .. })));
    }

    #[test]
    fn image_without_a_message() {
        assert!(matches!(
            reveal(&cover(1000, 3), b"pw"),
            Err(Error::Decryption)
        ));
        assert!(matches!(
            reveal(&cover(10, 3), b"pw"),
            Err(Error::Decryption)
        ));
    }

    #[test]
    fn altered_image_is_detected() {
        let original = cover(2000, 7);
        let mut stego = original.clone();
        hide(&mut stego, b"pw", b"hello world", &mut rand::rng()).unwrap();
        // Flip the LSB of every value that hiding touched, one at a time;
        // some of them carry payload bits, and any of those must break it.
        let mut detected = 0;
        for i in 0..stego.rgb.len() {
            if stego.rgb[i] == original.rgb[i] {
                continue;
            }
            let mut bad = stego.clone();
            bad.rgb[i] ^= 1;
            assert!(matches!(reveal(&bad, b"pw"), Err(Error::Decryption)));
            detected += 1;
        }
        assert!(detected > 0);
    }

    /// The old layout put the salt in the first 128 values in the clear.
    #[test]
    fn salt_is_not_at_the_start() {
        let mut rng = StdRng::seed_from_u64(11);
        let mut c = cover(10_000, 1);
        // Make every LSB 0 so the salt's bits would show if written in order.
        c.rgb.iter_mut().for_each(|v| *v &= !1);
        hide(&mut c, b"pw", b"x", &mut rng).unwrap();
        let ones = c.rgb[..SALT_LEN * 8].iter().filter(|v| *v & 1 == 1).count();
        assert!(ones < 4, "{ones} ones in the first 128 values");
    }

    /// Even a small message reaches the far end of the image.
    #[test]
    fn changes_are_spread_out() {
        let original = cover(100_000, 2);
        let mut c = original.clone();
        hide(&mut c, b"pw", &[0xAA; 200], &mut rand::rng()).unwrap();
        let changed: Vec<usize> = (0..c.rgb.len())
            .filter(|&i| c.rgb[i] != original.rgb[i])
            .collect();
        let n = c.rgb.len();
        assert!(changed.iter().any(|&i| i < n / 10));
        assert!(changed.iter().any(|&i| i > n * 9 / 10));
    }

    #[test]
    fn trace_matches_what_reveal_reads() {
        let original = cover(2000, 4);
        let mut c = original.clone();
        let t = hide_traced(&mut c, b"pw", b"traza", &mut rand::rng()).unwrap();
        assert_eq!(t.used_bits(), (OVERHEAD + 5) * 8);
        assert_eq!(t.header, [VERSION, 0, 0, 0, 5]);
        assert_eq!(t.sealed.len(), 5 + TAG_LEN);
        // The salt is where the trace says it is.
        assert_eq!(read(&c, &t.stage1).unwrap(), t.salt);
        // Every changed value is one the trace used.
        let used: std::collections::HashSet<_> = t.stage1.iter().chain(&t.stage2).collect();
        let changed = (0..c.rgb.len()).filter(|&i| c.rgb[i] != original.rgb[i]);
        assert!(changed.clone().all(|i| used.contains(&i)));
        assert_eq!(changed.count(), t.changed);
    }

    #[test]
    fn same_message_hides_differently() {
        let mut rng = rand::rng();
        let mut a = cover(1000, 1);
        let mut b = a.clone();
        hide(&mut a, b"pw", b"same", &mut rng).unwrap();
        hide(&mut b, b"pw", b"same", &mut rng).unwrap();
        assert_ne!(a, b);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]
        #[test]
        fn roundtrip(data in proptest::collection::vec(any::<u8>(), 0..300), seed in any::<u64>()) {
            let mut rng = StdRng::seed_from_u64(seed);
            let mut c = cover(1000, rng.random());
            hide(&mut c, b"pw", &data, &mut rng).unwrap();
            prop_assert_eq!(&reveal(&c, b"pw").unwrap()[..], &data[..]);
        }
    }
}
