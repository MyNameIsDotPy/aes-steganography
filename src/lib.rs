//! Hides password-encrypted data in PNG images with LSB matching.
//!
//! The key-driven permutation and the masked header are not implemented
//! yet; see `docs/` for the full design.

pub mod analysis;
pub mod bits;
pub mod crypto;
pub mod error;
pub mod image_io;
pub mod lsb;
pub mod perm;
pub mod stego;
pub mod visualize;

pub use error::{Error, Result};
pub use image_io::Cover;
