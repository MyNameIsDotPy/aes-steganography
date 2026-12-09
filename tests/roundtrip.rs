//! End to end through PNG files, with the real Argon2 parameters.

use std::path::PathBuf;

use aes_steganography::{Cover, Error, stego};
use rand::{RngExt, SeedableRng, rngs::StdRng};

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("aes-stego-it-{}-{name}", std::process::id()))
}

fn cover(width: u32, height: u32, alpha: bool) -> Cover {
    let mut rng = StdRng::seed_from_u64(5);
    let n = (width * height) as usize;
    Cover {
        width,
        height,
        rgb: (0..n * 3).map(|_| rng.random()).collect(),
        alpha: alpha.then(|| (0..n).map(|_| rng.random()).collect()),
    }
}

#[test]
fn hide_save_load_reveal() {
    let cover_path = temp_path("cover.png");
    let stego_path = temp_path("stego.png");
    let original = cover(64, 48, false);
    original.save(&cover_path).unwrap();

    let mut image = Cover::load(&cover_path).unwrap();
    let message = b"el mensaje secreto viaja disperso por la imagen";
    let changed = stego::hide(&mut image, b"clave", message, &mut rand::rng()).unwrap();
    assert!(changed > 0);
    image.save(&stego_path).unwrap();

    let loaded = Cover::load(&stego_path).unwrap();
    assert_eq!(&stego::reveal(&loaded, b"clave").unwrap()[..], message);
    assert!(matches!(
        stego::reveal(&loaded, b"otra clave"),
        Err(Error::Decryption)
    ));
    // The cover itself holds nothing.
    assert!(matches!(
        stego::reveal(&original, b"clave"),
        Err(Error::Decryption)
    ));

    std::fs::remove_file(&cover_path).ok();
    std::fs::remove_file(&stego_path).ok();
}

#[test]
fn alpha_survives_and_carries_nothing() {
    let path = temp_path("rgba.png");
    let original = cover(32, 32, true);
    let mut image = original.clone();
    stego::hide(&mut image, b"pw", b"hola", &mut rand::rng()).unwrap();
    image.save(&path).unwrap();

    let loaded = Cover::load(&path).unwrap();
    std::fs::remove_file(&path).ok();
    assert_eq!(loaded.alpha, original.alpha);
    assert_eq!(&stego::reveal(&loaded, b"pw").unwrap()[..], b"hola");
}
