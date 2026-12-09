//! AES-256 written out round by round, to show what the permutation's
//! keystream is made of.
//!
//! **Teaching only.** Real encryption and the real keystream use the
//! constant-time `aes` crate; this module is a plain table-based
//! implementation (not constant-time) that the tests check against FIPS-197
//! and against [`crate::perm::KeyStream`], so what it shows is exactly what
//! the program computes.
//!
//! The 32-byte key is expanded into 60 words, the 15 round keys. Each
//! round of the 14 mixes the state with SubBytes, ShiftRows, MixColumns
//! (not in the last round) and XOR with the round key.

/// Number of rounds for a 256-bit key.
pub const ROUNDS: usize = 14;

/// A 16-byte block or round key, in FIPS-197 byte order (column by column).
pub type Block = [u8; 16];

const SBOX: [u8; 256] = build_sbox();

/// Multiplication in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1.
const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    while b != 0 {
        if b & 1 != 0 {
            product ^= a;
        }
        let carry = a & 0x80;
        a <<= 1;
        if carry != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    product
}

/// The S-box from its definition: multiplicative inverse in GF(2^8), then
/// the affine transform. No hand-copied table to mistype.
const fn build_sbox() -> [u8; 256] {
    let mut sbox = [0u8; 256];
    let mut x = 0usize;
    while x < 256 {
        // x^254 is the inverse of x (and 0 maps to 0).
        let mut inv = 1u8;
        let mut k = 0;
        while k < 254 {
            inv = gf_mul(inv, x as u8);
            k += 1;
        }
        if x == 0 {
            inv = 0;
        }
        sbox[x] = inv
            ^ inv.rotate_left(1)
            ^ inv.rotate_left(2)
            ^ inv.rotate_left(3)
            ^ inv.rotate_left(4)
            ^ 0x63;
        x += 1;
    }
    sbox
}

fn sub_word(word: [u8; 4]) -> [u8; 4] {
    word.map(|b| SBOX[usize::from(b)])
}

/// AES-256 key expansion: the 15 round keys.
pub fn expand_key(key: &[u8; 32]) -> [Block; ROUNDS + 1] {
    let mut words = [[0u8; 4]; 4 * (ROUNDS + 1)];
    for (i, word) in key.as_chunks::<4>().0.iter().enumerate() {
        words[i] = *word;
    }
    let mut rcon = 1u8;
    for i in 8..words.len() {
        let mut temp = words[i - 1];
        if i % 8 == 0 {
            temp.rotate_left(1);
            temp = sub_word(temp);
            temp[0] ^= rcon;
            rcon = gf_mul(rcon, 2);
        } else if i % 8 == 4 {
            temp = sub_word(temp);
        }
        for b in 0..4 {
            words[i][b] = words[i - 8][b] ^ temp[b];
        }
    }
    let mut round_keys = [[0u8; 16]; ROUNDS + 1];
    for (r, round_key) in round_keys.iter_mut().enumerate() {
        for w in 0..4 {
            round_key[4 * w..4 * w + 4].copy_from_slice(&words[4 * r + w]);
        }
    }
    round_keys
}

/// The state after each step of one round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Round {
    /// 0 is the initial AddRoundKey; 1..=14 are full rounds.
    pub round: usize,
    pub after_sub_bytes: Option<Block>,
    pub after_shift_rows: Option<Block>,
    /// `None` in the initial step and in the last round.
    pub after_mix_columns: Option<Block>,
    pub round_key: Block,
    /// State at the end of the round.
    pub output: Block,
}

/// Encrypts one block and records every round.
pub fn encrypt_block_traced(round_keys: &[Block; ROUNDS + 1], input: &Block) -> Vec<Round> {
    let mut state = xor(input, &round_keys[0]);
    let mut rounds = vec![Round {
        round: 0,
        after_sub_bytes: None,
        after_shift_rows: None,
        after_mix_columns: None,
        round_key: round_keys[0],
        output: state,
    }];
    for (round, round_key) in round_keys.iter().enumerate().skip(1) {
        let sub = state.map(|b| SBOX[usize::from(b)]);
        let shifted = shift_rows(&sub);
        let mixed = (round < ROUNDS).then(|| mix_columns(&shifted));
        state = xor(mixed.as_ref().unwrap_or(&shifted), round_key);
        rounds.push(Round {
            round,
            after_sub_bytes: Some(sub),
            after_shift_rows: Some(shifted),
            after_mix_columns: mixed,
            round_key: *round_key,
            output: state,
        });
    }
    rounds
}

fn xor(a: &Block, b: &Block) -> Block {
    std::array::from_fn(|i| a[i] ^ b[i])
}

/// Row r moves r places to the left. Byte (row r, column c) is at r + 4c.
fn shift_rows(state: &Block) -> Block {
    std::array::from_fn(|i| {
        let (r, c) = (i % 4, i / 4);
        state[r + 4 * ((c + r) % 4)]
    })
}

fn mix_columns(state: &Block) -> Block {
    let mut out = [0u8; 16];
    for c in 0..4 {
        let a = &state[4 * c..4 * c + 4];
        for r in 0..4 {
            out[4 * c + r] =
                gf_mul(a[r], 2) ^ gf_mul(a[(r + 1) % 4], 3) ^ a[(r + 2) % 4] ^ a[(r + 3) % 4];
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::perm::KeyStream;

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        let bytes: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        bytes.try_into().unwrap()
    }

    #[test]
    fn sbox_spot_checks() {
        assert_eq!(SBOX[0x00], 0x63);
        assert_eq!(SBOX[0x53], 0xed);
        assert_eq!(SBOX[0xff], 0x16);
    }

    /// FIPS-197 Appendix A.3: words w8 and w59 of the expansion.
    #[test]
    fn key_expansion_known_answer() {
        let key = hex::<32>("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        let round_keys = expand_key(&key);
        assert_eq!(round_keys[0][..], key[..16]);
        assert_eq!(round_keys[1][..], key[16..]);
        assert_eq!(round_keys[2][..4], hex::<4>("9ba35411"));
        assert_eq!(round_keys[14][12..], hex::<4>("706c631e"));
    }

    /// FIPS-197 Appendix C.3: AES-256 example vector.
    #[test]
    fn block_known_answer() {
        let key = hex::<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let input = hex::<16>("00112233445566778899aabbccddeeff");
        let rounds = encrypt_block_traced(&expand_key(&key), &input);
        assert_eq!(rounds.len(), ROUNDS + 1);
        // Round 1 start in C.3 is the input XOR the key's first half.
        assert_eq!(
            rounds[0].output,
            hex::<16>("00102030405060708090a0b0c0d0e0f0")
        );
        assert_eq!(
            rounds[1].after_sub_bytes,
            Some(hex::<16>("63cab7040953d051cd60e0e7ba70e18c"))
        );
        assert_eq!(rounds[14].after_mix_columns, None);
        assert_eq!(
            rounds[14].output,
            hex::<16>("8ea2b7ca516745bfeafc49904b496089")
        );
    }

    /// The first keystream block of the permutation is exactly AES of
    /// counter 0 under the same key, as computed here.
    #[test]
    fn matches_the_real_keystream() {
        let key = [42u8; 32];
        let mut stream = KeyStream::new(&key);
        let mut expected = [0u8; 16];
        expected[..8].copy_from_slice(&stream.next_u64().to_be_bytes());
        expected[8..].copy_from_slice(&stream.next_u64().to_be_bytes());
        let rounds = encrypt_block_traced(&expand_key(&key), &[0; 16]);
        assert_eq!(rounds.last().unwrap().output, expected);
    }
}
