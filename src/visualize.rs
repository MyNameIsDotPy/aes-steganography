//! Pictures of what embedding changed, for teaching and inspection.
//!
//! [`diff_map`] compares a cover with its stego image and draws every
//! changed color value on top of a dimmed grayscale copy of the cover, so
//! the image is still recognizable underneath.
//!
//! - [`Channel::All`]: a pixel lights up in the color of each channel that
//!   changed (red, green, blue, or their mixes when several changed).
//! - A single channel: only that channel is shown, with +1 changes in amber
//!   and -1 changes in sky blue, so LSB matching's random ±1 is visible.
//!
//! Values that differ by more than 1 (the stego image did not come from
//! this cover) are drawn in pink.
//!
//! [`lsb_plane`] draws the least significant bits themselves: natural
//! structure shows as bands, sequentially written data as a block of noise.

use crate::error::{Error, Result};
use crate::image_io::Cover;

/// Which channel of the changes to draw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    All,
    Red,
    Green,
    Blue,
}

impl Channel {
    fn index(self) -> Option<usize> {
        match self {
            Channel::All => None,
            Channel::Red => Some(0),
            Channel::Green => Some(1),
            Channel::Blue => Some(2),
        }
    }
}

pub const PLUS_ONE: [u8; 3] = [255, 176, 0];
pub const MINUS_ONE: [u8; 3] = [0, 170, 255];
/// Not one of the 0/255 mixes `Channel::All` draws, so it can't be confused
/// with a pixel whose three channels all changed (white).
pub const OTHER: [u8; 3] = [255, 105, 180];

/// Colors for single-channel change maps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiffColors {
    pub plus_one: [u8; 3],
    pub minus_one: [u8; 3],
    pub other: [u8; 3],
}

impl Default for DiffColors {
    fn default() -> Self {
        Self {
            plus_one: PLUS_ONE,
            minus_one: MINUS_ONE,
            other: OTHER,
        }
    }
}

/// Counts of what changed, over all three channels.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiffStats {
    /// Changed values per channel (R, G, B).
    pub changed: [usize; 3],
    /// Values that went up by exactly 1.
    pub plus_one: usize,
    /// Values that went down by exactly 1.
    pub minus_one: usize,
    /// Values that differ by more than 1.
    pub other: usize,
    /// Index of the last changed color value, if any.
    pub last_changed: Option<usize>,
}

impl DiffStats {
    pub fn total(&self) -> usize {
        self.changed.iter().sum()
    }
}

/// Draws the changes from `original` to `stego`, each pixel blown up to a
/// `scale` x `scale` block.
pub fn diff_map(
    original: &Cover,
    stego: &Cover,
    channel: Channel,
    scale: u32,
) -> Result<(Cover, DiffStats)> {
    diff_map_with(original, stego, channel, scale, DiffColors::default())
}

/// [`diff_map`] with custom colors for +1, -1 and larger changes.
pub fn diff_map_with(
    original: &Cover,
    stego: &Cover,
    channel: Channel,
    scale: u32,
    colors: DiffColors,
) -> Result<(Cover, DiffStats)> {
    if (original.width, original.height) != (stego.width, stego.height) {
        return Err(Error::SizeMismatch {
            original: (original.width, original.height),
            stego: (stego.width, stego.height),
        });
    }

    let mut stats = DiffStats::default();
    let mut small = Vec::with_capacity(original.rgb.len());
    let pixels = original.rgb.as_chunks::<3>().0;
    let stego_pixels = stego.rgb.as_chunks::<3>().0;

    for (i, (before, after)) in pixels.iter().zip(stego_pixels).enumerate() {
        let mut out = dimmed_gray(before);
        let mut lit = false;
        let mut is_other = false;
        for c in 0..3 {
            let delta = i16::from(after[c]) - i16::from(before[c]);
            if delta == 0 {
                continue;
            }
            stats.changed[c] += 1;
            stats.last_changed = Some(i * 3 + c);
            match delta {
                1 => stats.plus_one += 1,
                -1 => stats.minus_one += 1,
                _ => stats.other += 1,
            }

            if delta.abs() > 1 {
                is_other = true;
                continue;
            }
            match channel.index() {
                None => {
                    // Light up this channel; the first lit one clears the gray.
                    if !lit {
                        out = [0; 3];
                        lit = true;
                    }
                    out[c] = 255;
                }
                Some(shown) if shown == c => {
                    out = if delta > 0 {
                        colors.plus_one
                    } else {
                        colors.minus_one
                    };
                }
                Some(_) => {}
            }
        }
        small.extend_from_slice(if is_other { &colors.other } else { &out });
    }

    let image = Cover {
        width: original.width,
        height: original.height,
        rgb: small,
        alpha: None,
    };
    Ok((upscale(&image, scale.max(1))?, stats))
}

/// Draws the LSB plane of `cover`, each pixel blown up to a `scale` x
/// `scale` block.
///
/// With a single channel, a pixel is white when that channel's LSB is 1
/// and black when it is 0. With [`Channel::All`], each channel shows its own
/// LSB (red, green and blue at 0 or 255).
pub fn lsb_plane(cover: &Cover, channel: Channel, scale: u32) -> Result<Cover> {
    lsb_plane_with(cover, channel, scale, [0; 3], [255; 3])
}

/// [`lsb_plane`] drawing a single channel's 0 bits in `zero` and 1 bits in
/// `one`. [`Channel::All`] ignores the colors.
pub fn lsb_plane_with(
    cover: &Cover,
    channel: Channel,
    scale: u32,
    zero: [u8; 3],
    one: [u8; 3],
) -> Result<Cover> {
    let bit = |v: u8| if v & 1 == 1 { 255 } else { 0 };
    let rgb = cover
        .rgb
        .as_chunks::<3>()
        .0
        .iter()
        .flat_map(|px| match channel.index() {
            None => px.map(bit),
            Some(c) if px[c] & 1 == 1 => one,
            Some(_) => zero,
        })
        .collect();
    let image = Cover {
        width: cover.width,
        height: cover.height,
        rgb,
        alpha: None,
    };
    upscale(&image, scale.max(1))
}

/// The pixel's luminance at 40% of its brightness, as gray.
fn dimmed_gray(px: &[u8; 3]) -> [u8; 3] {
    let luma = (299 * u32::from(px[0]) + 587 * u32::from(px[1]) + 114 * u32::from(px[2])) / 1000;
    let v = (luma * 2 / 5) as u8;
    [v; 3]
}

/// Nearest-neighbor upscaling, so single changed pixels stay crisp.
fn upscale(image: &Cover, scale: u32) -> Result<Cover> {
    if scale == 1 {
        return Ok(image.clone());
    }
    let too_large = || Error::ScaleTooLarge { scale };
    let width = image.width.checked_mul(scale).ok_or_else(too_large)?;
    let height = image.height.checked_mul(scale).ok_or_else(too_large)?;
    let len = (width as usize)
        .checked_mul(height as usize)
        .and_then(|n| n.checked_mul(3))
        .ok_or_else(too_large)?;

    let mut rgb = Vec::with_capacity(len);
    for row in image.rgb.chunks_exact(image.width as usize * 3) {
        let start = rgb.len();
        for px in row.as_chunks::<3>().0 {
            for _ in 0..scale {
                rgb.extend_from_slice(px);
            }
        }
        let end = rgb.len();
        for _ in 1..scale {
            rgb.extend_from_within(start..end);
        }
    }
    Ok(Cover {
        width,
        height,
        rgb,
        alpha: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cover(rgb: Vec<u8>) -> Cover {
        Cover {
            width: (rgb.len() / 3) as u32,
            height: 1,
            rgb,
            alpha: None,
        }
    }

    #[test]
    fn all_channels_light_up_in_their_color() {
        let before = cover(vec![100, 100, 100, 100, 100, 100, 100, 100, 100]);
        // Pixel 0: R +1. Pixel 1: unchanged. Pixel 2: G -1 and B +1.
        let after = cover(vec![101, 100, 100, 100, 100, 100, 100, 99, 101]);
        let (img, stats) = diff_map(&before, &after, Channel::All, 1).unwrap();
        assert_eq!(&img.rgb[0..3], [255, 0, 0]);
        assert_eq!(&img.rgb[3..6], [40, 40, 40]);
        assert_eq!(&img.rgb[6..9], [0, 255, 255]);
        assert_eq!(stats.changed, [1, 1, 1]);
        assert_eq!((stats.plus_one, stats.minus_one, stats.other), (2, 1, 0));
        assert_eq!(stats.last_changed, Some(8));
    }

    #[test]
    fn single_channel_shows_direction() {
        let before = cover(vec![10, 10, 10, 10, 10, 10]);
        let after = cover(vec![10, 11, 10, 10, 9, 10]);
        let (img, _) = diff_map(&before, &after, Channel::Green, 1).unwrap();
        assert_eq!(&img.rgb[0..3], PLUS_ONE);
        assert_eq!(&img.rgb[3..6], MINUS_ONE);

        // Changes in other channels are not drawn.
        let (img, _) = diff_map(&before, &after, Channel::Red, 1).unwrap();
        assert_eq!(&img.rgb[0..3], [4, 4, 4]);
    }

    #[test]
    fn big_differences_are_pink() {
        let (img, stats) = diff_map(
            &cover(vec![0, 0, 0]),
            &cover(vec![0, 50, 0]),
            Channel::All,
            1,
        )
        .unwrap();
        assert_eq!(&img.rgb[..], OTHER);
        assert_eq!(stats.other, 1);
    }

    #[test]
    fn size_mismatch_is_an_error() {
        let err = diff_map(&cover(vec![0; 3]), &cover(vec![0; 6]), Channel::All, 1).unwrap_err();
        assert!(matches!(err, Error::SizeMismatch { .. }));
    }

    #[test]
    fn lsb_plane_shows_last_bits() {
        let c = cover(vec![1, 2, 3, 4, 5, 6]);
        let plane = lsb_plane(&c, Channel::All, 1).unwrap();
        assert_eq!(plane.rgb, [255, 0, 255, 0, 255, 0]);
        let green = lsb_plane(&c, Channel::Green, 1).unwrap();
        assert_eq!(green.rgb, [0, 0, 0, 255, 255, 255]);
        assert_eq!(lsb_plane(&c, Channel::Red, 3).unwrap().width, 6);
    }

    #[test]
    fn upscale_repeats_pixels() {
        let image = Cover {
            width: 2,
            height: 1,
            rgb: vec![1, 1, 1, 2, 2, 2],
            alpha: None,
        };
        let big = upscale(&image, 2).unwrap();
        assert_eq!((big.width, big.height), (4, 2));
        let row = [1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2];
        assert_eq!(&big.rgb[..12], row);
        assert_eq!(&big.rgb[12..], row);
    }
}
