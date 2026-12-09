use std::path::PathBuf;

/// Every error the library can return.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("message needs {needed_bits} bits but the image only holds {capacity_bits}")]
    MessageTooLarge {
        needed_bits: usize,
        capacity_bits: usize,
    },

    #[error("{positions} positions given for {bits} bits")]
    NotEnoughPositions { positions: usize, bits: usize },

    #[error("position {position} is outside the image ({len} values)")]
    PositionOutOfRange { position: usize, len: usize },

    /// Wrong password, no message, or a damaged image: deliberately one
    /// error, so a failed reveal tells an attacker nothing.
    #[error("wrong password, or the image was altered")]
    Decryption,

    #[error("encryption failed")]
    Encryption,

    #[error("images differ in size: original is {original:?}, stego is {stego:?}")]
    SizeMismatch {
        original: (u32, u32),
        stego: (u32, u32),
    },

    #[error("scale {scale} makes the image too large")]
    ScaleTooLarge { scale: u32 },

    #[error("output must be a .png file: {0}")]
    OutputNotPng(PathBuf),

    #[error(transparent)]
    Image(#[from] image::ImageError),

    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
