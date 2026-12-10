//! Hides password-encrypted data in PNG images with LSB matching.
//!
//! Three pieces, as in the design document in `docs/`:
//!
//! - **What** is written: the data sealed with AES-256-GCM ([`crypto`]),
//!   which looks like random bits.
//! - **Where** it goes: a partial Fisher-Yates shuffle of the color values
//!   driven by the password ([`perm`]).
//! - **How** each bit is written: LSB matching, ±1 at most ([`lsb`]).
//!
//! The password goes through Argon2id and HKDF-SHA256 into `k_aes`,
//! `k_perm` and `k_hdr`. [`stego`] puts it together into format v1.
//!
//! One deviation from the document: the shuffle's random numbers come from
//! AES-256-CTR keyed with `k_perm` (its 15 round keys), not from ChaCha20.
//! Both are keyed stream generators; this way every random bit in the
//! system comes from AES.
//!
//! [`analysis`] and [`visualize`] measure the result: chi-square attack,
//! PSNR, LSB plane and change maps. For teaching, [`lab`] runs other
//! hiding methods to compare against, [`sample`] draws a cover image and
//! [`aes_rounds`] shows the AES round keys behind the permutation, and
//! [`demo`] simulates an intercepted channel for the class demo.

pub mod aes_rounds;
pub mod analysis;
pub mod bits;
pub mod crypto;
pub mod demo;
pub mod error;
pub mod image_io;
pub mod lab;
pub mod lsb;
pub mod perm;
pub mod sample;
pub mod stego;
pub mod visualize;

pub use error::{Error, Result};
pub use image_io::Cover;
