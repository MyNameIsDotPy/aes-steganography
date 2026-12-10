//! Classroom simulation of an intercepted channel.
//!
//! Three PCs: a sender, a receiver and a *relay* in the middle that keeps a
//! copy of every image it forwards. The relay plays the compromised link of
//! a man-in-the-middle scenario; the sender is simply configured to send
//! through it, so nothing on the network is spoofed. What the demo shows is
//! what an eavesdropper can learn from the image itself, depending on how
//! the message was hidden:
//!
//! - [`Mode::Plain`]: no encryption, no permutation, LSB replacement. The
//!   eavesdropper reads the message straight out of the first LSBs.
//! - [`Mode::Sequential`]: AES-256-GCM, but written in order with LSB
//!   replacement (no permutation). The message stays secret, but the
//!   chi-square and RS attacks see that something is hidden.
//! - [`Mode::Ours`]: format v1 ([`stego`]): encrypted, dispersed by the
//!   password-driven permutation, LSB matching. Neither readable nor
//!   detected by those attacks.
//!
//! Images travel over plain TCP in a [`frame`](write_frame):
//! `"STEG" | mode (1) | length (u64 BE) | PNG bytes`.

use std::io::{Read, Write};

use rand::CryptoRng;
use zeroize::Zeroizing;

use crate::analysis;
use crate::bits::{from_bits, to_bits};
use crate::crypto::{self, NONCE_LEN, SALT_LEN, TAG_LEN};
use crate::error::{Error, Result};
use crate::image_io::Cover;
use crate::{lsb, stego};

/// How the sender hides the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Plaintext, in order, LSB replacement. Layout: `len (u32 BE) | data`.
    Plain,
    /// AES-256-GCM, in order, LSB replacement.
    /// Layout: `salt (16) | nonce (12) | len (u32 BE) | ciphertext | tag (16)`.
    Sequential,
    /// Format v1: encrypted, permuted, LSB matching.
    Ours,
}

impl Mode {
    pub const ALL: [Mode; 3] = [Mode::Plain, Mode::Sequential, Mode::Ours];

    pub fn name(self) -> &'static str {
        match self {
            Mode::Plain => "plain",
            Mode::Sequential => "sequential",
            Mode::Ours => "ours",
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Mode::Plain => "sin cifrado y sin permutación (LSB clásico)",
            Mode::Sequential => "AES-256-GCM pero sin permutación (en orden)",
            Mode::Ours => "AES-256-GCM + permutación + LSB matching (formato v1)",
        }
    }

    pub fn needs_password(self) -> bool {
        self != Mode::Plain
    }

    fn tag(self) -> u8 {
        match self {
            Mode::Plain => 0,
            Mode::Sequential => 1,
            Mode::Ours => 2,
        }
    }

    fn from_tag(tag: u8) -> Option<Self> {
        Mode::ALL.into_iter().find(|m| m.tag() == tag)
    }
}

const LEN_BYTES: usize = 4;
const SEQ_PREFIX: usize = SALT_LEN + NONCE_LEN + LEN_BYTES;

/// Largest image a frame may carry.
pub const MAX_FRAME: u64 = 64 * 1024 * 1024;
const MAGIC: &[u8; 4] = b"STEG";

/// Bytes of data `cover` can hold in `mode`.
pub fn capacity(cover: &Cover, mode: Mode) -> usize {
    let bytes = cover.capacity_bits() / 8;
    match mode {
        Mode::Plain => bytes.saturating_sub(LEN_BYTES),
        Mode::Sequential => bytes.saturating_sub(SEQ_PREFIX + TAG_LEN),
        Mode::Ours => stego::capacity(cover),
    }
}

/// Hides `data` in `cover` with `mode`. `password` is ignored by
/// [`Mode::Plain`]. Returns how many color values changed.
pub fn hide<R: CryptoRng + ?Sized>(
    mode: Mode,
    cover: &mut Cover,
    password: &[u8],
    data: &[u8],
    rng: &mut R,
) -> Result<usize> {
    let capacity_bits = cover.capacity_bits();
    if data.len() > capacity(cover, mode) {
        return Err(Error::MessageTooLarge {
            needed_bits: data.len() * 8,
            capacity_bits,
        });
    }
    let len = (data.len() as u32).to_be_bytes();
    let written = match mode {
        Mode::Ours => return stego::hide(cover, password, data, rng),
        Mode::Plain => [&len[..], data].concat(),
        Mode::Sequential => {
            let mut salt = [0u8; SALT_LEN];
            let mut nonce = [0u8; NONCE_LEN];
            rng.fill_bytes(&mut salt);
            rng.fill_bytes(&mut nonce);
            let keys = crypto::derive_keys(password, &salt)?;
            let sealed = crypto::encrypt(&keys.aes, &nonce, &len, data)?;
            [&salt[..], &nonce, &len, &sealed].concat()
        }
    };
    let positions: Vec<usize> = (0..written.len() * 8).collect();
    lsb::replace(&mut cover.rgb, &positions, &to_bits(&written))
}

/// Reads back what [`hide`] wrote with `mode`.
pub fn reveal(mode: Mode, cover: &Cover, password: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    match mode {
        Mode::Ours => stego::reveal(cover, password),
        Mode::Plain => read_plain(cover).map(Zeroizing::new),
        Mode::Sequential => {
            let prefix = read_in_order(cover, 0, SEQ_PREFIX).ok_or(Error::Decryption)?;
            let salt: [u8; SALT_LEN] = prefix[..SALT_LEN].try_into().expect("16 bytes");
            let nonce: [u8; NONCE_LEN] = prefix[SALT_LEN..SALT_LEN + NONCE_LEN]
                .try_into()
                .expect("12 bytes");
            let len_bytes = &prefix[SALT_LEN + NONCE_LEN..];
            let len = u32::from_be_bytes(len_bytes.try_into().expect("4 bytes")) as usize;
            let sealed =
                read_in_order(cover, SEQ_PREFIX, len + TAG_LEN).ok_or(Error::Decryption)?;
            let keys = crypto::derive_keys(password, &salt)?;
            crypto::decrypt(&keys.aes, &nonce, len_bytes, &sealed)
        }
    }
}

/// The plaintext layout read with no password at all: the first 32 LSBs
/// give a length, the next `8 * length` LSBs the message. Fails when the
/// length can't fit, which is what a random-looking image gives.
fn read_plain(cover: &Cover) -> Result<Vec<u8>> {
    let len = read_in_order(cover, 0, LEN_BYTES).ok_or(Error::Decryption)?;
    let len = u32::from_be_bytes(len.try_into().expect("4 bytes")) as usize;
    read_in_order(cover, LEN_BYTES, len).ok_or(Error::Decryption)
}

/// `n` bytes from the LSBs in image order, starting at byte `start`.
fn read_in_order(cover: &Cover, start: usize, n: usize) -> Option<Vec<u8>> {
    let end = start.checked_add(n)?.checked_mul(8)?;
    let lsbs: Vec<bool> = cover
        .rgb
        .get(start * 8..end)?
        .iter()
        .map(|v| v & 1 == 1)
        .collect();
    Some(from_bits(&lsbs))
}

// ------------------------------------------------------------------ frames

/// Sends one image over `w`.
pub fn write_frame<W: Write>(w: &mut W, mode: Mode, png: &[u8]) -> std::io::Result<()> {
    w.write_all(MAGIC)?;
    w.write_all(&[mode.tag()])?;
    w.write_all(&(png.len() as u64).to_be_bytes())?;
    w.write_all(png)?;
    w.flush()
}

/// Receives one image sent with [`write_frame`].
pub fn read_frame<R: Read>(r: &mut R) -> std::io::Result<(Mode, Vec<u8>)> {
    let bad = |msg: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, msg.to_owned());
    let mut head = [0u8; 13];
    r.read_exact(&mut head)?;
    if &head[..4] != MAGIC {
        return Err(bad("no es una trama de la demo"));
    }
    let mode = Mode::from_tag(head[4]).ok_or_else(|| bad("modo desconocido"))?;
    let len = u64::from_be_bytes(head[5..].try_into().expect("8 bytes"));
    if len > MAX_FRAME {
        return Err(bad("imagen demasiado grande"));
    }
    let mut png = vec![0u8; len as usize];
    r.read_exact(&mut png)?;
    Ok((mode, png))
}

// ---------------------------------------------------------------- the spy

/// Share of the image the chi-square test looks at, from the top.
const CHI_FRACTION: f64 = 0.1;
/// Above this, chi-square says something is hidden.
pub const CHI_DETECTED: f64 = 0.5;
/// Above this share of the image, RS says something is hidden.
pub const RS_DETECTED: f64 = 0.05;
/// Share of printable bytes that counts as readable text.
const READABLE: f64 = 0.9;

/// What the eavesdropper learns from an intercepted image, without the
/// password.
#[derive(Debug)]
pub struct Report {
    /// The message, if it can be read with no key (plaintext in order).
    pub plain_text: Option<Vec<u8>>,
    /// Chi-square probability over the first tenth of the image.
    pub chi_square: f64,
    /// RS estimate of the share of the image carrying replaced bits.
    pub rs: f64,
    /// Password from the guess list that opened the message, with the mode.
    pub cracked: Option<(String, Mode, Zeroizing<Vec<u8>>)>,
    /// Passwords tried.
    pub tried: usize,
}

impl Report {
    pub fn detected(&self) -> bool {
        self.plain_text.is_some() || self.chi_square > CHI_DETECTED || self.rs > RS_DETECTED
    }
}

/// Analyses an intercepted image blindly: it does not use the mode in the
/// frame, only the pixels. Then tries every password in `guesses` against
/// both encrypted layouts (a dictionary attack).
pub fn spy(cover: &Cover, guesses: &[String]) -> Report {
    let plain_text = read_plain(cover)
        .ok()
        .filter(|m| !m.is_empty() && printable(m) >= READABLE);
    let n = (cover.rgb.len() as f64 * CHI_FRACTION) as usize;
    let chi_square = analysis::chi_square(cover.rgb[..n].iter().copied()).probability;

    let mut cracked = None;
    let mut tried = 0;
    'guess: for guess in guesses {
        tried += 1;
        for mode in [Mode::Ours, Mode::Sequential] {
            if let Ok(data) = reveal(mode, cover, guess.as_bytes()) {
                cracked = Some((guess.clone(), mode, data));
                break 'guess;
            }
        }
    }

    Report {
        plain_text,
        chi_square,
        rs: analysis::rs_estimate(cover),
        cracked,
        tried,
    }
}

/// Share of readable characters, or 0 when the bytes aren't UTF-8 text.
fn printable(bytes: &[u8]) -> f64 {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return 0.0;
    };
    let total = text.chars().count().max(1);
    let ok = text
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t' | '\r'))
        .count();
    ok as f64 / total as f64
}

/// Flips the LSB of each color value with probability `rate`: an active
/// attacker altering the image before forwarding it. Returns how many
/// values changed.
pub fn tamper<R: rand::Rng + ?Sized>(cover: &mut Cover, rate: f64, rng: &mut R) -> usize {
    use rand::RngExt;
    let mut flipped = 0;
    for v in &mut cover.rgb {
        if rng.random_bool(rate) {
            *v ^= 1;
            flipped += 1;
        }
    }
    flipped
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample;

    const TEXT: &[u8] = b"Nos vemos a las 8 en la biblioteca central.";

    fn cover() -> Cover {
        sample::scene(320, 200, 3)
    }

    #[test]
    fn every_mode_roundtrips() {
        for mode in Mode::ALL {
            let mut c = cover();
            hide(mode, &mut c, b"clave", TEXT, &mut rand::rng()).unwrap();
            assert_eq!(&reveal(mode, &c, b"clave").unwrap()[..], TEXT, "{mode:?}");
        }
    }

    #[test]
    fn wrong_password_fails_when_encrypted() {
        for mode in [Mode::Sequential, Mode::Ours] {
            let mut c = cover();
            hide(mode, &mut c, b"clave", TEXT, &mut rand::rng()).unwrap();
            assert!(reveal(mode, &c, b"otra").is_err(), "{mode:?}");
        }
    }

    #[test]
    fn the_spy_reads_plain_and_nothing_else() {
        let guesses = vec!["123456".to_owned()];
        let mut plain = cover();
        hide(Mode::Plain, &mut plain, b"", TEXT, &mut rand::rng()).unwrap();
        let report = spy(&plain, &guesses);
        assert_eq!(report.plain_text.as_deref(), Some(TEXT));
        assert!(report.detected());

        for mode in [Mode::Sequential, Mode::Ours] {
            let mut c = cover();
            hide(mode, &mut c, b"Kq7#vz!e", TEXT, &mut rand::rng()).unwrap();
            let report = spy(&c, &guesses);
            assert!(report.plain_text.is_none(), "{mode:?}");
            assert!(report.cracked.is_none(), "{mode:?}");
        }
        assert!(spy(&cover(), &guesses).plain_text.is_none());
    }

    #[test]
    fn a_weak_password_falls_to_the_dictionary() {
        let mut c = cover();
        hide(Mode::Ours, &mut c, b"123456", TEXT, &mut rand::rng()).unwrap();
        let guesses: Vec<String> = ["admin", "123456"].map(String::from).into();
        let (password, mode, data) = spy(&c, &guesses).cracked.unwrap();
        assert_eq!(
            (password.as_str(), mode, &data[..]),
            ("123456", Mode::Ours, TEXT)
        );
    }

    #[test]
    fn sequential_is_detected_and_ours_is_not() {
        // A long message: three quarters of the capacity.
        use rand::{SeedableRng, rngs::StdRng};
        let base = cover();
        let data = vec![0x5A; capacity(&base, Mode::Ours) * 3 / 4];
        for seed in 0..4 {
            let mut rng = StdRng::seed_from_u64(seed);
            let mut seq = base.clone();
            hide(Mode::Sequential, &mut seq, b"pw", &data, &mut rng).unwrap();
            let mut ours = base.clone();
            hide(Mode::Ours, &mut ours, b"pw", &data, &mut rng).unwrap();
            let (seq, ours) = (spy(&seq, &[]), spy(&ours, &[]));
            assert!(seq.detected() && seq.rs > 0.5, "{seq:?}");
            assert!(!ours.detected(), "{ours:?}");
        }
    }

    #[test]
    fn tampering_is_caught_only_with_gcm() {
        let mut rng = rand::rng();
        let mut plain = cover();
        hide(Mode::Plain, &mut plain, b"", TEXT, &mut rng).unwrap();
        let mut ours = cover();
        hide(Mode::Ours, &mut ours, b"pw", TEXT, &mut rng).unwrap();
        tamper(&mut plain, 0.05, &mut rng);
        tamper(&mut ours, 0.05, &mut rng);
        // Plain may still "decode", silently wrong; ours refuses.
        assert_ne!(
            reveal(Mode::Plain, &plain, b"")
                .ok()
                .as_deref()
                .map(|v| &v[..]),
            Some(TEXT)
        );
        assert!(matches!(
            reveal(Mode::Ours, &ours, b"pw"),
            Err(Error::Decryption)
        ));
    }

    #[test]
    fn frames_roundtrip() {
        let mut buf = Vec::new();
        write_frame(&mut buf, Mode::Sequential, b"png bytes").unwrap();
        let (mode, png) = read_frame(&mut &buf[..]).unwrap();
        assert_eq!((mode, &png[..]), (Mode::Sequential, &b"png bytes"[..]));
        assert!(read_frame(&mut &b"nope, not a frame"[..]).is_err());
    }
}
