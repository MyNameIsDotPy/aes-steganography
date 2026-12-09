//! Loading and saving cover images.
//!
//! The RGB values are kept in one flat buffer, so color value `index` is
//! `(y * width + x) * 3 + channel`. Alpha, when present, is kept apart and
//! never carries data.

use std::io::Cursor;
use std::path::Path;

use image::{DynamicImage, ImageFormat, ImageReader, Limits, RgbImage, RgbaImage};

use crate::error::{Error, Result};

/// A decoded image, split into RGB values (where data goes) and alpha.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cover {
    pub width: u32,
    pub height: u32,
    /// `width * height * 3` values: R, G, B for each pixel, row by row.
    pub rgb: Vec<u8>,
    /// `width * height` alpha values, if the source image had alpha.
    pub alpha: Option<Vec<u8>>,
}

impl Cover {
    /// Loads a PNG and converts it to 8 bits per channel.
    ///
    /// Grayscale, palette and 16-bit images are converted to 8-bit RGB(A),
    /// so the saved stego image may differ from the source in format.
    pub fn load(path: &Path) -> Result<Self> {
        let image = ImageReader::open(path)?.with_guessed_format()?.decode()?;
        Ok(Self::from_image(image))
    }

    /// Decodes an image from memory, refusing anything wider or taller
    /// than `max_side` before allocating it (so a small file can't claim a
    /// huge image).
    pub fn decode(bytes: &[u8], max_side: u32) -> Result<Self> {
        let mut reader = ImageReader::new(Cursor::new(bytes)).with_guessed_format()?;
        let mut limits = Limits::default();
        limits.max_image_width = Some(max_side);
        limits.max_image_height = Some(max_side);
        reader.limits(limits);
        Ok(Self::from_image(reader.decode()?))
    }

    fn from_image(image: DynamicImage) -> Self {
        let (width, height) = (image.width(), image.height());
        if image.color().has_alpha() {
            let rgba = image.into_rgba8().into_raw();
            let mut rgb = Vec::with_capacity(rgba.len() / 4 * 3);
            let mut alpha = Vec::with_capacity(rgba.len() / 4);
            for px in rgba.as_chunks::<4>().0 {
                rgb.extend_from_slice(&px[..3]);
                alpha.push(px[3]);
            }
            Self {
                width,
                height,
                rgb,
                alpha: Some(alpha),
            }
        } else {
            Self {
                width,
                height,
                rgb: image.into_rgb8().into_raw(),
                alpha: None,
            }
        }
    }

    /// Encodes as PNG in memory.
    pub fn to_png(&self) -> Result<Vec<u8>> {
        let mut out = Cursor::new(Vec::new());
        match &self.alpha {
            None => RgbImage::from_raw(self.width, self.height, self.rgb.clone())
                .expect("rgb buffer matches dimensions")
                .write_to(&mut out, ImageFormat::Png)?,
            Some(_) => RgbaImage::from_raw(self.width, self.height, self.rgba())
                .expect("rgba buffer matches dimensions")
                .write_to(&mut out, ImageFormat::Png)?,
        }
        Ok(out.into_inner())
    }

    fn rgba(&self) -> Vec<u8> {
        let alpha = self.alpha.as_deref().unwrap_or(&[]);
        self.rgb
            .as_chunks::<3>()
            .0
            .iter()
            .zip(alpha)
            .flat_map(|(px, &a)| [px[0], px[1], px[2], a])
            .collect()
    }

    /// Saves as PNG. Any lossy format would destroy the hidden bits, so the
    /// path must end in `.png`.
    pub fn save(&self, path: &Path) -> Result<()> {
        let is_png = path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("png"));
        if !is_png {
            return Err(Error::OutputNotPng(path.to_path_buf()));
        }

        match &self.alpha {
            None => RgbImage::from_raw(self.width, self.height, self.rgb.clone())
                .expect("rgb buffer matches dimensions")
                .save_with_format(path, ImageFormat::Png)?,
            Some(_) => RgbaImage::from_raw(self.width, self.height, self.rgba())
                .expect("rgba buffer matches dimensions")
                .save_with_format(path, ImageFormat::Png)?,
        }
        Ok(())
    }

    /// How many bits fit: one per RGB value.
    pub fn capacity_bits(&self) -> usize {
        self.rgb.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("aes-stego-{}-{name}", std::process::id()))
    }

    #[test]
    fn rgb_roundtrip() {
        let cover = Cover {
            width: 3,
            height: 2,
            rgb: (0..18).collect(),
            alpha: None,
        };
        let path = temp_path("rgb.png");
        cover.save(&path).unwrap();
        let loaded = Cover::load(&path).unwrap();
        std::fs::remove_file(&path).ok();
        assert_eq!(loaded, cover);
    }

    #[test]
    fn alpha_is_kept_apart() {
        let cover = Cover {
            width: 2,
            height: 1,
            rgb: vec![1, 2, 3, 4, 5, 6],
            alpha: Some(vec![255, 7]),
        };
        let path = temp_path("rgba.png");
        cover.save(&path).unwrap();
        let loaded = Cover::load(&path).unwrap();
        std::fs::remove_file(&path).ok();
        assert_eq!(loaded, cover);
        assert_eq!(loaded.capacity_bits(), 6);
    }

    #[test]
    fn png_in_memory_roundtrip() {
        for alpha in [None, Some(vec![9, 200])] {
            let cover = Cover {
                width: 2,
                height: 1,
                rgb: vec![1, 2, 3, 4, 5, 6],
                alpha,
            };
            let png = cover.to_png().unwrap();
            assert_eq!(Cover::decode(&png, 16).unwrap(), cover);
        }
    }

    #[test]
    fn decode_refuses_oversized_images() {
        let cover = Cover {
            width: 20,
            height: 1,
            rgb: vec![0; 60],
            alpha: None,
        };
        let png = cover.to_png().unwrap();
        assert!(Cover::decode(&png, 19).is_err());
        assert!(Cover::decode(&png, 20).is_ok());
        assert!(Cover::decode(b"not an image", 20).is_err());
    }

    #[test]
    fn refuses_non_png_output() {
        let cover = Cover {
            width: 1,
            height: 1,
            rgb: vec![0; 3],
            alpha: None,
        };
        let err = cover.save(Path::new("out.jpg")).unwrap_err();
        assert!(matches!(err, Error::OutputNotPng(_)));
    }
}
