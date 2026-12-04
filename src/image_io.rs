//! Loading and saving cover images.
//!
//! The RGB values are kept in one flat buffer, so color value `index` is
//! `(y * width + x) * 3 + channel`. Alpha, when present, is kept apart and
//! never carries data.

use std::path::Path;

use image::{ImageFormat, ImageReader, RgbImage, RgbaImage};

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
        let (width, height) = (image.width(), image.height());

        if image.color().has_alpha() {
            let rgba = image.into_rgba8().into_raw();
            let mut rgb = Vec::with_capacity(rgba.len() / 4 * 3);
            let mut alpha = Vec::with_capacity(rgba.len() / 4);
            for px in rgba.as_chunks::<4>().0 {
                rgb.extend_from_slice(&px[..3]);
                alpha.push(px[3]);
            }
            Ok(Self {
                width,
                height,
                rgb,
                alpha: Some(alpha),
            })
        } else {
            Ok(Self {
                width,
                height,
                rgb: image.into_rgb8().into_raw(),
                alpha: None,
            })
        }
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
            Some(alpha) => {
                let rgba = self
                    .rgb
                    .as_chunks::<3>()
                    .0
                    .iter()
                    .zip(alpha)
                    .flat_map(|(px, &a)| [px[0], px[1], px[2], a])
                    .collect();
                RgbaImage::from_raw(self.width, self.height, rgba)
                    .expect("rgba buffer matches dimensions")
                    .save_with_format(path, ImageFormat::Png)?
            }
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
