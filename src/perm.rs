//! Key-driven permutation of the color values.
//!
//! The order in which hidden bits are written comes from a partial
//! Fisher-Yates shuffle of every position in the image. Its random numbers
//! come from [`KeyStream`], AES-256 in counter mode under a 32-byte key: the
//! key is expanded into AES's 15 round keys, which encrypt the counter
//! blocks 0, 1, 2, ... The keystream is only as predictable as the key.
//!
//! Everything here is part of the stego format. The keystream, the way it
//! is cut into numbers, the rejection rule and the shuffle are written out
//! by hand so that a dependency update can never change them: an image
//! made today has to decode years from now. The tests pin all of it.

use aes::Aes256;
use aes::cipher::{KeyIvInit, StreamCipher};
use std::collections::HashMap;

use zeroize::Zeroize;

use crate::error::{Error, Result};

type Aes256Ctr = ctr::Ctr128BE<Aes256>;

/// Bytes of keystream generated at a time.
const BUF_LEN: usize = 64;

/// Random numbers from AES-256-CTR: the key encrypts a 128-bit big-endian
/// counter starting at zero.
pub struct KeyStream {
    cipher: Aes256Ctr,
    buf: [u8; BUF_LEN],
    used: usize,
}

impl KeyStream {
    pub fn new(key: &[u8; 32]) -> Self {
        Self::with_counter(key, &[0; 16])
    }

    fn with_counter(key: &[u8; 32], counter: &[u8; 16]) -> Self {
        Self {
            cipher: Aes256Ctr::new(key.into(), counter.into()),
            buf: [0; BUF_LEN],
            used: BUF_LEN,
        }
    }

    /// The next 8 keystream bytes, read big-endian.
    pub fn next_u64(&mut self) -> u64 {
        if self.used + 8 > BUF_LEN {
            self.buf = [0; BUF_LEN];
            self.cipher.apply_keystream(&mut self.buf);
            self.used = 0;
        }
        let bytes = self.buf[self.used..self.used + 8]
            .try_into()
            .expect("8 bytes");
        self.used += 8;
        u64::from_be_bytes(bytes)
    }

    /// A uniform number in `0..bound`.
    ///
    /// Rejection sampling: draws that fall in the last, incomplete copy of
    /// `0..bound` inside the u64 range are thrown away, so `x % bound` has
    /// no bias towards small values.
    pub fn below(&mut self, bound: u64) -> u64 {
        assert!(bound > 0, "empty range");
        // 2^64 mod bound: how many values at the top of the range to reject.
        let excess = (u64::MAX % bound + 1) % bound;
        loop {
            let x = self.next_u64();
            if x <= u64::MAX - excess {
                return x % bound;
            }
        }
    }
}

impl Drop for KeyStream {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

/// One Fisher-Yates step: cell `i` swapped with cell `j >= i`.
pub type Swap = (usize, usize);

/// A partial Fisher-Yates shuffle of `0..len`, advanced on demand.
///
/// Positions handed out by [`take`](Self::take) are never handed out again,
/// even when later calls use a different keystream. That is how the second
/// stage of the payload skips the positions of the first.
///
/// The shuffled array is not stored: only the cells a swap has touched are
/// kept in a map, so memory grows with the positions taken, not with the
/// image. The result is the same as shuffling a full `0..len` array.
pub struct Permutation {
    len: usize,
    fixed: usize,
    /// Cells whose value is no longer their own index.
    moved: HashMap<usize, usize>,
}

impl Permutation {
    pub fn new(len: usize) -> Self {
        Self {
            len,
            fixed: 0,
            moved: HashMap::new(),
        }
    }

    /// Positions not handed out yet.
    pub fn remaining(&self) -> usize {
        self.len - self.fixed
    }

    /// Fixes the next `n` positions with random numbers from `stream` and
    /// returns them, in the order the bits go.
    pub fn take(&mut self, n: usize, stream: &mut KeyStream) -> Result<Vec<usize>> {
        self.advance(n, stream, None)
    }

    /// Like [`take`](Self::take), and also returns every swap `(i, j)` the
    /// shuffle made, to show the algorithm step by step.
    pub fn take_traced(
        &mut self,
        n: usize,
        stream: &mut KeyStream,
    ) -> Result<(Vec<usize>, Vec<Swap>)> {
        let mut swaps = Vec::with_capacity(n);
        let positions = self.advance(n, stream, Some(&mut swaps))?;
        Ok((positions, swaps))
    }

    fn advance(
        &mut self,
        n: usize,
        stream: &mut KeyStream,
        mut swaps: Option<&mut Vec<Swap>>,
    ) -> Result<Vec<usize>> {
        if n > self.remaining() {
            return Err(Error::NotEnoughPositions {
                positions: self.remaining(),
                bits: n,
            });
        }
        let start = self.fixed;
        let mut out = Vec::with_capacity(n);
        for i in start..start + n {
            let j = i + stream.below((self.len - i) as u64) as usize;
            if let Some(swaps) = swaps.as_deref_mut() {
                swaps.push((i, j));
            }
            // Swap cells i and j. Cell i is fixed from now on, so only
            // cell j needs to remember what it holds.
            let at_i = self.moved.remove(&i).unwrap_or(i);
            let at_j = if j == i {
                at_i
            } else {
                self.moved.insert(j, at_i).unwrap_or(j)
            };
            out.push(at_j);
        }
        self.fixed += n;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// NIST SP 800-38A, F.5.5 CTR-AES256.Encrypt: the first two output
    /// blocks. Pins the cipher, the key schedule and the counter layout.
    #[test]
    fn aes256_ctr_known_answer() {
        let key: [u8; 32] = hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
            .try_into()
            .unwrap();
        let counter: [u8; 16] = hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff").try_into().unwrap();
        let mut ks = KeyStream::with_counter(&key, &counter);
        let mut out = Vec::new();
        for _ in 0..4 {
            out.extend_from_slice(&ks.next_u64().to_be_bytes());
        }
        assert_eq!(
            out,
            hex("0bdf7df1591716335e9a8b15c860c5025a6e699d536119065433863c8f657b94")
        );
    }

    /// The first positions for a fixed key. If this test breaks, every
    /// image made so far no longer decodes: bump the format version.
    #[test]
    fn golden_positions() {
        let mut perm = Permutation::new(1_000_000);
        let positions = perm.take(8, &mut KeyStream::new(&[7; 32])).unwrap();
        assert_eq!(positions, GOLDEN);
    }
    const GOLDEN: [usize; 8] = [
        667860, 960458, 575582, 73195, 328596, 287228, 819277, 292994,
    ];

    /// The sparse shuffle against a plain one over a full array.
    #[test]
    fn matches_a_full_fisher_yates() {
        let len = 300;
        let mut full: Vec<usize> = (0..len).collect();
        let mut ks = KeyStream::new(&[5; 32]);
        for i in 0..len {
            let j = i + ks.below((len - i) as u64) as usize;
            full.swap(i, j);
        }
        let mut perm = Permutation::new(len);
        let mut a = perm.take(100, &mut KeyStream::new(&[5; 32])).unwrap();
        // Continuing with the same stream must give the same as one call.
        let mut ks = KeyStream::new(&[5; 32]);
        let mut sparse = Permutation::new(len);
        let first = sparse.take(100, &mut ks).unwrap();
        let rest = sparse.take(200, &mut ks).unwrap();
        assert_eq!(first, a);
        a.extend(rest);
        assert_eq!(a, full);
    }

    #[test]
    fn traced_swaps_replay_the_shuffle() {
        let (positions, swaps) = Permutation::new(6)
            .take_traced(3, &mut KeyStream::new(&[7; 32]))
            .unwrap();
        let mut cells: Vec<usize> = (0..6).collect();
        for &(i, j) in &swaps {
            assert!(j >= i);
            cells.swap(i, j);
        }
        assert_eq!(&cells[..3], &positions[..]);
    }

    #[test]
    fn same_key_same_order() {
        let a = Permutation::new(10_000)
            .take(500, &mut KeyStream::new(&[1; 32]))
            .unwrap();
        let b = Permutation::new(10_000)
            .take(500, &mut KeyStream::new(&[1; 32]))
            .unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn other_key_other_order() {
        let a = Permutation::new(10_000)
            .take(500, &mut KeyStream::new(&[1; 32]))
            .unwrap();
        let b = Permutation::new(10_000)
            .take(500, &mut KeyStream::new(&[2; 32]))
            .unwrap();
        let same = a.iter().zip(&b).filter(|(x, y)| x == y).count();
        assert!(same < 5, "{same} positions in common");
    }

    #[test]
    fn stages_never_repeat_a_position() {
        let mut perm = Permutation::new(1000);
        let mut seen = HashSet::new();
        for p in perm.take(128, &mut KeyStream::new(&[3; 32])).unwrap() {
            assert!(seen.insert(p));
        }
        for p in perm.take(872, &mut KeyStream::new(&[4; 32])).unwrap() {
            assert!(seen.insert(p));
        }
        assert_eq!(seen.len(), 1000);
        assert_eq!(perm.remaining(), 0);
    }

    #[test]
    fn asking_for_too_many_fails() {
        let mut perm = Permutation::new(10);
        let mut ks = KeyStream::new(&[0; 32]);
        perm.take(6, &mut ks).unwrap();
        assert!(matches!(
            perm.take(5, &mut ks),
            Err(Error::NotEnoughPositions {
                positions: 4,
                bits: 5
            })
        ));
    }

    #[test]
    fn first_position_is_uniform() {
        let mut counts = [0usize; 4];
        for k in 0..4000u32 {
            let mut key = [0u8; 32];
            key[..4].copy_from_slice(&k.to_be_bytes());
            let p = Permutation::new(4)
                .take(1, &mut KeyStream::new(&key))
                .unwrap()[0];
            counts[p] += 1;
        }
        for c in counts {
            assert!((880..1120).contains(&c), "{counts:?}");
        }
    }

    #[test]
    fn below_stays_in_range() {
        let mut ks = KeyStream::new(&[9; 32]);
        for bound in [1, 2, 3, 7, 1000, u64::MAX / 2 + 1, u64::MAX] {
            for _ in 0..100 {
                assert!(ks.below(bound) < bound);
            }
        }
    }
}
