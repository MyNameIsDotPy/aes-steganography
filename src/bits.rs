//! Byte <-> bit conversion.
//!
//! Bits are ordered most significant first. This order is part of the
//! stego format: changing it breaks every existing image.

/// Splits bytes into bits, most significant bit first.
pub fn to_bits(bytes: &[u8]) -> Vec<bool> {
    bytes
        .iter()
        .flat_map(|&byte| (0..8).rev().map(move |i| (byte >> i) & 1 == 1))
        .collect()
}

/// Packs bits back into bytes, most significant bit first.
///
/// A trailing group of fewer than 8 bits is padded with zeros on the right.
pub fn from_bits(bits: &[bool]) -> Vec<u8> {
    bits.chunks(8)
        .map(|chunk| {
            chunk
                .iter()
                .enumerate()
                .fold(0u8, |byte, (i, &bit)| byte | (u8::from(bit) << (7 - i)))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn msb_first() {
        assert_eq!(
            to_bits(&[0b1000_0001]),
            [true, false, false, false, false, false, false, true]
        );
    }

    #[test]
    fn partial_byte_is_padded() {
        assert_eq!(from_bits(&[true, true]), [0b1100_0000]);
    }

    proptest! {
        #[test]
        fn roundtrip(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            let bits = to_bits(&bytes);
            prop_assert_eq!(bits.len(), bytes.len() * 8);
            prop_assert_eq!(from_bits(&bits), bytes);
        }
    }
}
