//! Hides data in PNG images with LSB matching.
//!
//! Encryption and the key-driven permutation are not implemented yet; see
//! `docs/` for the full design.

pub mod bits;
pub mod error;
pub mod image_io;
pub mod lsb;
pub mod stego;

pub use error::{Error, Result};
pub use image_io::Cover;
