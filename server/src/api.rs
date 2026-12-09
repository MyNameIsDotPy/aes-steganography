//! The HTTP API. Every number and picture comes from the library: the
//! handlers only decode requests, call it and encode what it returns.

use std::time::Instant;

use aes_steganography::analysis::{self, BitStats};
use aes_steganography::crypto::{self, SALT_LEN};
use aes_steganography::lab::{self, Method};
use aes_steganography::perm::{KeyStream, Permutation};
use aes_steganography::visualize::{self, Channel, DiffColors};
use aes_steganography::{Cover, aes_rounds, bits, stego};
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use rand::{Rng, RngExt};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::util::*;

/// Steps in the chi-square curves.
const CURVE_STEPS: usize = 50;
/// Share of the image a naive detector checks.
const DETECTOR_FRACTION: f64 = 0.1;
/// Probability above which the chi-square attack calls it detected.
const DETECTED: f64 = 0.5;
/// Bytes the direct-read probe reads, and the printable share that flags text.
const PROBE_BYTES: usize = 4096;
const READABLE: f64 = 0.9;
/// RS estimate (share of the image) above which it is called detected.
const RS_DETECTED: f64 = 0.05;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/health", get(health))
        .route("/api/sample.png", get(sample_png))
        .route("/api/inspect", post(inspect))
        .route("/api/hide", post(hide))
        .route("/api/reveal", post(reveal))
        .route("/api/tamper", post(tamper))
        .route("/api/compare", post(compare))
        .route("/api/keys", post(keys))
        .route("/api/aes-block", post(aes_block))
        .route("/api/shuffle", post(shuffle))
        .route("/api/gcm", post(gcm))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(state)
}

async fn health() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "formatVersion": stego::VERSION,
        "overhead": stego::OVERHEAD,
    }))
}

// ---------------------------------------------------------------- images

async fn sample_png(
    State(state): State<AppState>,
    Query(spec): Query<SampleSpec>,
) -> ApiResult<impl IntoResponse> {
    let png = blocking(&state, move || Ok(sample_cover(spec).to_png()?)).await?;
    Ok((
        [
            (header::CONTENT_TYPE, "image/png"),
            // Same seed and size, same image.
            (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
        ],
        png,
    ))
}

/// Chi-square on the first tenth of the image, all channels and each one.
fn detector(cover: &Cover) -> Value {
    let n = (cover.rgb.len() as f64 * DETECTOR_FRACTION) as usize;
    let sample = &cover.rgb[..n];
    let channel =
        |c: usize| analysis::chi_square(sample.iter().skip(c).step_by(3).copied()).probability;
    json!({
        "all": analysis::chi_square(sample.iter().copied()).probability,
        "r": channel(0),
        "g": channel(1),
        "b": channel(2),
    })
}

fn lsb_picture(cover: &Cover) -> ApiResult<String> {
    png_b64(&visualize::lsb_plane_with(
        cover,
        Channel::Green,
        1,
        NAVY,
        PEARL,
    )?)
}

fn diff_picture(original: &Cover, stego: &Cover) -> ApiResult<(String, visualize::DiffStats)> {
    let colors = DiffColors {
        plus_one: PEARL,
        minus_one: OCEAN,
        other: OCEAN,
    };
    let (picture, stats) = visualize::diff_map_with(original, stego, Channel::Green, 1, colors)?;
    Ok((png_b64(&picture)?, stats))
}

#[derive(Deserialize)]
struct InspectRequest {
    cover: CoverSource,
}

async fn inspect(
    State(state): State<AppState>,
    Json(req): Json<InspectRequest>,
) -> ApiResult<Json<Value>> {
    blocking(&state, move || {
        let cover = req.cover.load()?;
        Ok(Json(json!({
            "width": cover.width,
            "height": cover.height,
            "capacityBits": cover.capacity_bits(),
            "capacityBytes": stego::capacity(&cover),
            "detector": detector(&cover),
            "curve": analysis::chi_square_curve(&cover.rgb, CURVE_STEPS),
            "lsbPng": lsb_picture(&cover)?,
        })))
    })
    .await
}

// ------------------------------------------------------------ hide/reveal

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HideRequest {
    cover: CoverSource,
    password: String,
    text: Option<String>,
    data_b64: Option<String>,
    /// Hide this many random bytes (to explore message sizes).
    random_bytes: Option<usize>,
    #[serde(default)]
    detail: bool,
    first_bits: Option<usize>,
}

async fn hide(
    State(state): State<AppState>,
    Json(req): Json<HideRequest>,
) -> ApiResult<Json<Value>> {
    check_password(&req.password)?;
    blocking(&state, move || {
        let cover = req.cover.load()?;
        let data = match (&req.text, &req.data_b64, req.random_bytes) {
            (Some(text), None, None) => text.as_bytes().to_vec(),
            (None, Some(b64), None) => from_b64(b64)?,
            (None, None, Some(n)) => {
                let n = n.min(stego::capacity(&cover));
                let mut data = vec![0u8; n];
                rand::rng().fill_bytes(&mut data);
                data
            }
            _ => {
                return Err(ApiError::bad_request(
                    "Indica exactamente uno: texto, archivo o bytes aleatorios.",
                ));
            }
        };

        let mut stego_image = cover.clone();
        let start = Instant::now();
        let trace = stego::hide_traced(
            &mut stego_image,
            req.password.as_bytes(),
            &data,
            &mut rand::rng(),
        )?;
        let hide_ms = ms(start);

        let used: Vec<usize> = trace.stage1.iter().chain(&trace.stage2).copied().collect();
        let squared: u64 = used
            .iter()
            .map(|&i| u64::from(cover.rgb[i].abs_diff(stego_image.rgb[i])).pow(2))
            .sum();
        let psnr_used = if squared == 0 {
            f64::INFINITY
        } else {
            10.0 * (255.0f64.powi(2) * used.len() as f64 / squared as f64).log10()
        };

        let mut body = json!({
            "stegoPng": png_b64(&stego_image)?,
            "width": cover.width,
            "height": cover.height,
            "capacityBits": cover.capacity_bits(),
            "capacityBytes": stego::capacity(&cover),
            "dataBytes": data.len(),
            "usedBits": trace.used_bits(),
            "changed": trace.changed,
            "psnr": finite(analysis::psnr(&cover, &stego_image)?),
            "psnrUsed": finite(psnr_used),
            "hideMs": hide_ms,
        });
        if req.detail {
            body["detail"] = hide_detail(&cover, &stego_image, &trace, req.first_bits)?;
        }
        Ok(Json(body))
    })
    .await
}

/// JSON has no infinity; an unchanged image reports `null`.
fn finite(x: f64) -> Option<f64> {
    x.is_finite().then_some(x)
}

fn hide_detail(
    cover: &Cover,
    stego_image: &Cover,
    trace: &stego::Trace,
    first_bits: Option<usize>,
) -> ApiResult<Value> {
    let first_bits = first_bits.unwrap_or(400).min(4000);
    let payload_bits = bits::to_bits(&trace.salt)
        .into_iter()
        .chain(bits::to_bits(
            &[&trace.masked_header[..], &trace.nonce, &trace.sealed].concat(),
        ))
        .collect::<Vec<_>>();
    let positions: Vec<Value> = trace
        .stage1
        .iter()
        .map(|&p| (p, 1))
        .chain(trace.stage2.iter().map(|&p| (p, 2)))
        .zip(&payload_bits)
        .take(first_bits)
        .enumerate()
        .map(|(order, ((index, stage), &bit))| {
            let (x, y, c) = locate(index, cover.width);
            json!({
                "order": order, "index": index, "x": x, "y": y, "c": c,
                "stage": stage, "bit": u8::from(bit),
                "changed": cover.rgb[index] != stego_image.rgb[index],
            })
        })
        .collect();

    let (diff_png, stats) = diff_picture(cover, stego_image)?;
    let tag_at = trace.sealed.len() - crypto::TAG_LEN;
    Ok(json!({
        "salt": hex(&trace.salt),
        "nonce": hex(&trace.nonce),
        "stage1Key": hex(&trace.stage1_key[..]),
        "kAes": hex(&trace.keys.aes[..]),
        "kPerm": hex(&trace.keys.perm[..]),
        "kHdr": hex(&trace.keys.hdr[..]),
        "header": hex(&trace.header),
        "maskedHeader": hex(&trace.masked_header),
        "ciphertextPreview": hex(&trace.sealed[..tag_at.min(48)]),
        "ciphertextBytes": tag_at,
        "tag": hex(&trace.sealed[tag_at..]),
        "layout": [
            { "name": "Salt", "bytes": SALT_LEN, "stage": 1 },
            { "name": "Encabezado", "bytes": crypto::HDR_LEN, "stage": 2 },
            { "name": "Nonce", "bytes": crypto::NONCE_LEN, "stage": 2 },
            { "name": "Texto cifrado", "bytes": tag_at, "stage": 2 },
            { "name": "Tag", "bytes": crypto::TAG_LEN, "stage": 2 },
        ],
        "positions": positions,
        "diffPng": diff_png,
        "diffStats": {
            "perChannel": stats.changed,
            "plusOne": stats.plus_one,
            "minusOne": stats.minus_one,
        },
        "lsbCoverPng": lsb_picture(cover)?,
        "lsbStegoPng": lsb_picture(stego_image)?,
        "zoom": zoom(cover, stego_image),
        "detector": { "cover": detector(cover), "stego": detector(stego_image) },
        "curve": {
            "cover": analysis::chi_square_curve(&cover.rgb, CURVE_STEPS),
            "stego": analysis::chi_square_curve(&stego_image.rgb, CURVE_STEPS),
        },
        "writtenBits": stats_json(analysis::bit_stats(
            &bits::from_bits(&payload_bits),
        )),
    }))
}

/// The 8 x 5 block of green values with the most changes, before and
/// after: the close-up in the design document.
fn zoom(cover: &Cover, stego_image: &Cover) -> Value {
    const W: usize = 8;
    const H: usize = 5;
    let (width, height) = (cover.width as usize, cover.height as usize);
    let green = |c: &Cover, x: usize, y: usize| c.rgb[(y * width + x) * 3 + 1];
    let mut best = (0, 0, 0usize);
    for ty in (0..height.saturating_sub(H - 1)).step_by(H) {
        for tx in (0..width.saturating_sub(W - 1)).step_by(W) {
            let changes = (0..H)
                .flat_map(|dy| (0..W).map(move |dx| (tx + dx, ty + dy)))
                .filter(|&(x, y)| green(cover, x, y) != green(stego_image, x, y))
                .count();
            if changes > best.2 {
                best = (tx, ty, changes);
            }
        }
    }
    let (bx, by, _) = best;
    let cells = |c: &Cover| -> Vec<u8> {
        (0..H)
            .flat_map(|dy| (0..W).map(move |dx| (bx + dx, by + dy)))
            .filter(|&(x, y)| x < width && y < height)
            .map(|(x, y)| green(c, x, y))
            .collect()
    };
    json!({ "x": bx, "y": by, "width": W, "height": H,
            "before": cells(cover), "after": cells(stego_image) })
}

fn stats_json(stats: BitStats) -> Value {
    json!({ "ones": stats.ones, "topBitZero": stats.top_bit_zero, "entropy": stats.entropy })
}

#[derive(Deserialize)]
struct RevealRequest {
    png: String,
    password: String,
}

async fn reveal(
    State(state): State<AppState>,
    Json(req): Json<RevealRequest>,
) -> ApiResult<Json<Value>> {
    check_password(&req.password)?;
    blocking(&state, move || {
        let image = decode_png(&req.png)?;
        let start = Instant::now();
        let data = stego::reveal(&image, req.password.as_bytes())?;
        Ok(Json(json!({
            "bytes": data.len(),
            "text": std::str::from_utf8(&data).ok(),
            "dataB64": to_b64(&data),
            "revealMs": ms(start),
        })))
    })
    .await
}

#[derive(Deserialize)]
struct TamperRequest {
    png: String,
    flips: usize,
}

/// Flips the LSB of random color values: a damaged image.
async fn tamper(
    State(state): State<AppState>,
    Json(req): Json<TamperRequest>,
) -> ApiResult<Json<Value>> {
    if !(1..=10_000).contains(&req.flips) {
        return Err(ApiError::bad_request("Entre 1 y 10 000 cambios."));
    }
    blocking(&state, move || {
        let mut image = decode_png(&req.png)?;
        let mut rng = rand::rng();
        let mut flipped = Vec::new();
        for _ in 0..req.flips {
            let index = rng.random_range(0..image.rgb.len());
            image.rgb[index] ^= 1;
            if flipped.len() < 200 {
                let (x, y, c) = locate(index, image.width);
                flipped.push(json!({ "x": x, "y": y, "c": c }));
            }
        }
        Ok(Json(json!({ "png": png_b64(&image)?, "flipped": flipped })))
    })
    .await
}

// --------------------------------------------------------------- compare

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CompareRequest {
    cover: CoverSource,
    password: String,
    text: String,
    /// Repeat the text until it fills this share of the capacity (1-90).
    fill_percent: Option<f64>,
}

fn method_info(method: Method) -> (&'static str, &'static str, &'static str) {
    match method {
        Method::Classic => (
            "classic",
            "LSB clásico",
            "Texto en claro, en orden, reemplazando el último bit.",
        ),
        Method::SequentialAes => (
            "sequential-aes",
            "AES en orden",
            "Cifrado con AES-256-GCM, pero escrito desde el primer píxel con reemplazo.",
        ),
        Method::DispersedReplace => (
            "dispersed-replace",
            "Disperso con reemplazo",
            "Cifrado y repartido con la clave, pero reemplazando el bit.",
        ),
        Method::DispersedPlain => (
            "dispersed-plain",
            "Disperso sin cifrar",
            "Repartido con la clave y con matching, pero el texto va en claro.",
        ),
        Method::Ours => (
            "ours",
            "Nuestro (formato v1)",
            "AES-256-GCM, permutación con AES-CTR, matching ±1 y encabezado enmascarado.",
        ),
    }
}

async fn compare(
    State(state): State<AppState>,
    Json(req): Json<CompareRequest>,
) -> ApiResult<Json<Value>> {
    check_password(&req.password)?;
    if req.text.is_empty() {
        return Err(ApiError::bad_request("Escribe un texto para esconder."));
    }
    blocking(&state, move || {
        let cover = req.cover.load()?;
        let fill = req.fill_percent.unwrap_or(15.0).clamp(0.1, 90.0);
        let target = ((stego::capacity(&cover) as f64 * fill / 100.0) as usize).max(1);
        let data: Vec<u8> = req
            .text
            .bytes()
            .cycle()
            .take(target.max(req.text.len()))
            .take(stego::capacity(&cover))
            .collect();

        let mut methods = Vec::new();
        for method in Method::ALL {
            let (id, name, summary) = method_info(method);
            let start = Instant::now();
            let out = lab::run(
                method,
                &cover,
                req.password.as_bytes(),
                &data,
                &mut rand::rng(),
            )?;
            let elapsed = ms(start);
            let used_bits = out.written.len() * 8;
            let readable = analysis::printable_share(&out.stego.rgb, PROBE_BYTES);
            let rs = analysis::rs_estimate(&out.stego);
            let chi = analysis::chi_square(
                out.stego.rgb[..(out.stego.rgb.len() as f64 * DETECTOR_FRACTION) as usize]
                    .iter()
                    .copied(),
            )
            .probability;
            methods.push(json!({
                "id": id,
                "name": name,
                "summary": summary,
                "encrypted": method.encrypted(),
                "dispersed": method.dispersed(),
                "matching": method.matching(),
                "maskedHeader": method == Method::Ours,
                "revealable": method == Method::Ours,
                "usedBits": used_bits,
                "changed": out.changed,
                "changedShare": out.changed as f64 / used_bits.max(1) as f64,
                "psnr": finite(analysis::psnr(&cover, &out.stego)?),
                "chi": chi,
                "readable": readable,
                "rs": rs,
                "rsTruth": used_bits as f64 / cover.capacity_bits() as f64,
                "detected": chi > DETECTED || readable > READABLE || rs > RS_DETECTED,
                "curve": analysis::chi_square_curve(&out.stego.rgb, CURVE_STEPS),
                "written": stats_json(analysis::bit_stats(&out.written)),
                "ms": elapsed,
                "lsbPng": lsb_picture(&out.stego)?,
            }));
        }
        Ok(Json(json!({
            "width": cover.width,
            "height": cover.height,
            "dataBytes": data.len(),
            "capacityBytes": stego::capacity(&cover),
            "coverChi": detector(&cover)["all"],
            "coverReadable": analysis::printable_share(&cover.rgb, PROBE_BYTES),
            "coverRs": analysis::rs_estimate(&cover),
            "thresholds": {
                "chi": DETECTED, "readable": READABLE, "rs": RS_DETECTED,
                "fraction": DETECTOR_FRACTION,
            },
            "coverCurve": analysis::chi_square_curve(&cover.rgb, CURVE_STEPS),
            "coverLsbPng": lsb_picture(&cover)?,
            "plainText": stats_json(analysis::bit_stats(&data)),
            "methods": methods,
        })))
    })
    .await
}

// ---------------------------------------------------------- how it works

#[derive(Deserialize)]
struct KeysRequest {
    password: String,
    salt: Option<String>,
}

async fn keys(
    State(state): State<AppState>,
    Json(req): Json<KeysRequest>,
) -> ApiResult<Json<Value>> {
    check_password(&req.password)?;
    blocking(&state, move || {
        let (salt, random) = match req.salt.as_deref().filter(|s| !s.is_empty()) {
            Some(s) => (parse_hex::<SALT_LEN>(s)?, false),
            None => {
                let mut salt = [0u8; SALT_LEN];
                rand::rng().fill_bytes(&mut salt);
                (salt, true)
            }
        };
        let start = Instant::now();
        let stage1 = crypto::stage1_key(req.password.as_bytes())?;
        let stage1_ms = ms(start);
        let start = Instant::now();
        let keys = crypto::derive_keys(req.password.as_bytes(), &salt)?;
        let derive_ms = ms(start);
        let (memory_kib, passes, lanes) = crypto::kdf_cost();
        let round_keys: Vec<String> = aes_rounds::expand_key(&keys.perm)
            .iter()
            .map(|k| hex(k))
            .collect();
        Ok(Json(json!({
            "salt": hex(&salt),
            "saltRandom": random,
            "stage1Key": hex(&stage1[..]),
            "kAes": hex(&keys.aes[..]),
            "kPerm": hex(&keys.perm[..]),
            "kHdr": hex(&keys.hdr[..]),
            "stage1Ms": stage1_ms,
            "deriveMs": derive_ms,
            "argon2": { "memoryKib": memory_kib, "passes": passes, "lanes": lanes },
            "permRoundKeys": round_keys,
        })))
    })
    .await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeySource {
    /// 32-byte key in hex; otherwise the stage-1 key of `password`.
    key_hex: Option<String>,
    password: Option<String>,
}

impl KeySource {
    fn key(&self) -> ApiResult<[u8; 32]> {
        match (&self.key_hex, &self.password) {
            (Some(k), _) if !k.is_empty() => parse_hex::<32>(k),
            (_, Some(p)) => {
                check_password(p)?;
                Ok(*crypto::stage1_key(p.as_bytes())?)
            }
            _ => Err(ApiError::bad_request("Indica una clave o una contraseña.")),
        }
    }
}

#[derive(Deserialize)]
struct AesBlockRequest {
    #[serde(flatten)]
    key: KeySource,
    #[serde(default)]
    counter: u64,
}

async fn aes_block(
    State(state): State<AppState>,
    Json(req): Json<AesBlockRequest>,
) -> ApiResult<Json<Value>> {
    if req.counter > 4096 {
        return Err(ApiError::bad_request("Contador entre 0 y 4096."));
    }
    blocking(&state, move || {
        let key = req.key.key()?;
        let round_keys = aes_rounds::expand_key(&key);
        let mut counter_block = [0u8; 16];
        counter_block[8..].copy_from_slice(&req.counter.to_be_bytes());
        let rounds = aes_rounds::encrypt_block_traced(&round_keys, &counter_block);
        let output = rounds.last().expect("15 rounds").output;

        // The same block straight from the real keystream.
        let mut stream = KeyStream::new(&key);
        for _ in 0..req.counter * 2 {
            stream.next_u64();
        }
        let mut keystream = [0u8; 16];
        keystream[..8].copy_from_slice(&stream.next_u64().to_be_bytes());
        keystream[8..].copy_from_slice(&stream.next_u64().to_be_bytes());

        let opt = |b: Option<aes_rounds::Block>| b.map(|b| hex(&b));
        Ok(Json(json!({
            "key": hex(&key),
            "counterBlock": hex(&counter_block),
            "roundKeys": round_keys.iter().map(|k| hex(k)).collect::<Vec<_>>(),
            "rounds": rounds.iter().map(|r| json!({
                "round": r.round,
                "subBytes": opt(r.after_sub_bytes),
                "shiftRows": opt(r.after_shift_rows),
                "mixColumns": opt(r.after_mix_columns),
                "roundKey": hex(&r.round_key),
                "output": hex(&r.output),
            })).collect::<Vec<_>>(),
            "output": hex(&output),
            "keystream": hex(&keystream),
            "matches": output == keystream,
        })))
    })
    .await
}

#[derive(Deserialize)]
struct ShuffleRequest {
    #[serde(flatten)]
    key: KeySource,
    len: usize,
    take: usize,
}

async fn shuffle(
    State(state): State<AppState>,
    Json(req): Json<ShuffleRequest>,
) -> ApiResult<Json<Value>> {
    if !(2..=64).contains(&req.len) || !(1..=req.len).contains(&req.take) {
        return Err(ApiError::bad_request(
            "Entre 2 y 64 posiciones, y de 1 a todas.",
        ));
    }
    blocking(&state, move || {
        let key = req.key.key()?;
        let (positions, swaps) =
            Permutation::new(req.len).take_traced(req.take, &mut KeyStream::new(&key))?;
        let mut cells: Vec<usize> = (0..req.len).collect();
        let steps: Vec<Value> = swaps
            .iter()
            .map(|&(i, j)| {
                cells.swap(i, j);
                json!({ "i": i, "j": j, "cells": cells.clone() })
            })
            .collect();
        let mut stream = KeyStream::new(&key);
        let keystream: Vec<u8> = (0..4)
            .flat_map(|_| stream.next_u64().to_be_bytes())
            .collect();
        Ok(Json(json!({
            "key": hex(&key),
            "keystream": hex(&keystream),
            "steps": steps,
            "positions": positions,
        })))
    })
    .await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GcmRequest {
    password: String,
    text: String,
    flip_bit: Option<usize>,
}

async fn gcm(State(state): State<AppState>, Json(req): Json<GcmRequest>) -> ApiResult<Json<Value>> {
    check_password(&req.password)?;
    if req.text.is_empty() || req.text.len() > 4096 {
        return Err(ApiError::bad_request("Texto de 1 a 4096 bytes."));
    }
    blocking(&state, move || {
        let mut rng = rand::rng();
        let mut salt = [0u8; SALT_LEN];
        let mut nonce = [0u8; crypto::NONCE_LEN];
        rng.fill_bytes(&mut salt);
        rng.fill_bytes(&mut nonce);
        let keys = crypto::derive_keys(req.password.as_bytes(), &salt)?;
        let aad = [stego::VERSION];
        let sealed = crypto::encrypt(&keys.aes, &nonce, &aad, req.text.as_bytes())?;
        let opened = crypto::decrypt(&keys.aes, &nonce, &aad, &sealed)?;
        let tag_at = sealed.len() - crypto::TAG_LEN;

        let flipped = match req.flip_bit {
            Some(bit) if bit < sealed.len() * 8 => {
                let mut bad = sealed.clone();
                bad[bit / 8] ^= 0x80 >> (bit % 8);
                let result = crypto::decrypt(&keys.aes, &nonce, &aad, &bad);
                Some(json!({
                    "bit": bit,
                    "inTag": bit / 8 >= tag_at,
                    "accepted": result.is_ok(),
                    "error": result.err().map(|e| ApiError::from(e).message),
                }))
            }
            Some(_) => return Err(ApiError::bad_request("Ese bit no existe.")),
            None => None,
        };
        let bit_string = |bytes: &[u8]| -> String {
            bits::to_bits(&bytes[..bytes.len().min(16)])
                .iter()
                .map(|&b| if b { '1' } else { '0' })
                .collect()
        };
        Ok(Json(json!({
            "salt": hex(&salt),
            "nonce": hex(&nonce),
            "kAes": hex(&keys.aes[..]),
            "plainHex": hex(req.text.as_bytes()),
            "ciphertext": hex(&sealed[..tag_at]),
            "tag": hex(&sealed[tag_at..]),
            "roundtrip": &opened[..] == req.text.as_bytes(),
            "plainBits": bit_string(req.text.as_bytes()),
            "cipherBits": bit_string(&sealed),
            "plainStats": stats_json(analysis::bit_stats(req.text.as_bytes())),
            "cipherStats": stats_json(analysis::bit_stats(&sealed[..tag_at])),
            "flipped": flipped,
        })))
    })
    .await
}

/// 404 for unknown API paths, as JSON.
pub async fn not_found() -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": "Ruta no encontrada." })),
    )
}
