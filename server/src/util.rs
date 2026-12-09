//! Shared helpers: errors, encodings, colors and limits.

use std::sync::Arc;

use aes_steganography::{Cover, Error, sample};
use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use tokio::sync::Semaphore;

/// Largest side of an uploaded image.
pub const MAX_SIDE: u32 = 2048;
/// Largest uploaded image, in pixels.
pub const MAX_PIXELS: u64 = 2_400_000;
/// Largest generated sample side.
pub const MAX_SAMPLE_SIDE: u32 = 1600;
/// Largest request body (base64 makes images a third bigger).
pub const MAX_BODY: usize = 16 * 1024 * 1024;

/// The interface palette, also used to draw pictures.
pub const NAVY: [u8; 3] = [11, 34, 54];
pub const OCEAN: [u8; 3] = [46, 110, 142];
pub const PEARL: [u8; 3] = [242, 239, 232];

#[derive(Clone)]
pub struct AppState {
    /// One permit per CPU: Argon2 and embedding are CPU-bound.
    pub workers: Arc<Semaphore>,
}

/// An error shown to the user, in Spanish, as `{ "error": "..." }`.
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
}

impl ApiError {
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(serde_json::json!({ "error": self.message })),
        )
            .into_response()
    }
}

impl From<Error> for ApiError {
    fn from(err: Error) -> Self {
        let (status, message) = match err {
            Error::Decryption => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "Contraseña incorrecta o imagen alterada.".to_owned(),
            ),
            Error::MessageTooLarge {
                needed_bits,
                capacity_bits,
            } => (
                StatusCode::UNPROCESSABLE_ENTITY,
                format!(
                    "El mensaje necesita {} bytes y la imagen solo tiene {} (con 49 de sobrecarga).",
                    needed_bits / 8,
                    capacity_bits / 8
                ),
            ),
            Error::Image(_) => (
                StatusCode::BAD_REQUEST,
                format!("No se pudo leer la imagen (PNG de hasta {MAX_SIDE} px por lado)."),
            ),
            other => (StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
        };
        Self { status, message }
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

/// Runs CPU-heavy work on the blocking pool, at most one job per CPU.
pub async fn blocking<T, F>(state: &AppState, job: F) -> ApiResult<T>
where
    T: Send + 'static,
    F: FnOnce() -> ApiResult<T> + Send + 'static,
{
    let _permit = state
        .workers
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| ApiError::bad_request("servidor cerrándose"))?;
    tokio::task::spawn_blocking(job)
        .await
        .map_err(|_| ApiError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: "la tarea falló".into(),
        })?
}

/// Where the cover image comes from: an uploaded PNG or the generated scene.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoverSource {
    /// Base64 PNG.
    pub png: Option<String>,
    pub sample: Option<SampleSpec>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
pub struct SampleSpec {
    pub seed: u64,
    pub width: u32,
    pub height: u32,
}

pub fn sample_cover(spec: SampleSpec) -> Cover {
    sample::scene(
        spec.width.min(MAX_SAMPLE_SIDE),
        spec.height.min(MAX_SAMPLE_SIDE),
        spec.seed,
    )
}

impl CoverSource {
    pub fn load(&self) -> ApiResult<Cover> {
        match (&self.png, self.sample) {
            (Some(png), _) => decode_png(png),
            (None, Some(spec)) => Ok(sample_cover(spec)),
            (None, None) => Err(ApiError::bad_request("Falta la imagen portadora.")),
        }
    }
}

pub fn decode_png(b64: &str) -> ApiResult<Cover> {
    let bytes = from_b64(b64)?;
    let cover = Cover::decode(&bytes, MAX_SIDE)?;
    if u64::from(cover.width) * u64::from(cover.height) > MAX_PIXELS {
        return Err(ApiError::bad_request(format!(
            "Imagen demasiado grande: máximo {} megapíxeles.",
            MAX_PIXELS as f64 / 1e6
        )));
    }
    Ok(cover)
}

pub fn from_b64(s: &str) -> ApiResult<Vec<u8>> {
    // Accept data URLs as well as bare base64.
    let data = s.split_once("base64,").map_or(s, |(_, d)| d);
    STANDARD
        .decode(data.trim())
        .map_err(|_| ApiError::bad_request("Base64 no válido."))
}

pub fn to_b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn png_b64(cover: &Cover) -> ApiResult<String> {
    Ok(to_b64(&cover.to_png()?))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn parse_hex<const N: usize>(s: &str) -> ApiResult<[u8; N]> {
    let s = s.trim();
    let bad = || ApiError::bad_request(format!("Se esperaban {N} bytes en hexadecimal."));
    if s.len() != N * 2 || !s.is_ascii() {
        return Err(bad());
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
    }
    Ok(out)
}

pub fn check_password(password: &str) -> ApiResult<()> {
    if password.is_empty() {
        return Err(ApiError::bad_request("La contraseña no puede estar vacía."));
    }
    if password.len() > 1024 {
        return Err(ApiError::bad_request("Contraseña demasiado larga."));
    }
    Ok(())
}

/// Milliseconds since `start`, with two decimals.
pub fn ms(start: std::time::Instant) -> f64 {
    (start.elapsed().as_secs_f64() * 100_000.0).round() / 100.0
}

/// Pixel coordinates of color value `index`.
pub fn locate(index: usize, width: u32) -> (usize, usize, usize) {
    let pixel = index / 3;
    let width = width.max(1) as usize;
    (pixel % width, pixel / width, index % 3)
}
