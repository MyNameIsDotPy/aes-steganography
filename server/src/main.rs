//! HTTP API over aes-steganography, for the teaching frontend.
//!
//! `stego-server` listens on `0.0.0.0:$PORT` (default 8080).
//! `stego-server healthcheck` asks a running server for `/api/health` and
//! exits 0 if it answers: the container image has no shell or curl.

mod api;
mod util;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use tokio::sync::Semaphore;
use tower_http::timeout::TimeoutLayer;

use crate::util::AppState;

fn port() -> u16 {
    std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8080)
}

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        return healthcheck();
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    match runtime.block_on(serve()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

pub fn app() -> axum::Router {
    let workers = std::thread::available_parallelism().map_or(2, |n| n.get());
    let state = AppState {
        workers: Arc::new(Semaphore::new(workers)),
    };
    api::router(state)
        .fallback(api::not_found)
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(60),
        ))
}

async fn serve() -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port())).await?;
    eprintln!("stego-server listening on {}", listener.local_addr()?);
    axum::serve(listener, app())
        .with_graceful_shutdown(shutdown())
        .await
}

async fn shutdown() {
    let ctrl_c = async {
        tokio::signal::ctrl_c().await.ok();
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut term) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            term.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

fn healthcheck() -> ExitCode {
    let check = || -> std::io::Result<bool> {
        let mut stream = TcpStream::connect(("127.0.0.1", port()))?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        stream.write_all(
            b"GET /api/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )?;
        let mut response = String::new();
        stream.read_to_string(&mut response)?;
        Ok(response.starts_with("HTTP/1.1 200"))
    };
    match check() {
        Ok(true) => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use serde_json::{Value, json};
    use tower::ServiceExt;

    async fn call(method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Vec<u8>) {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
            .unwrap();
        let response = super::app().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, bytes.to_vec())
    }

    async fn post(uri: &str, body: Value) -> (StatusCode, Value) {
        let (status, bytes) = call("POST", uri, Some(body)).await;
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    fn sample() -> Value {
        json!({ "sample": { "seed": 1, "width": 96, "height": 64 } })
    }

    #[tokio::test]
    async fn health_and_sample() {
        let (status, body) = call("GET", "/api/health", None).await;
        assert_eq!(status, StatusCode::OK);
        let health: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(health["overhead"], 49);

        let (status, png) = call("GET", "/api/sample.png?seed=1&width=40&height=30", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&png[1..4], b"PNG");
    }

    #[tokio::test]
    async fn hide_then_reveal() {
        let (status, hidden) = post(
            "/api/hide",
            json!({ "cover": sample(), "password": "clave", "text": "hola", "detail": true }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{hidden}");
        assert_eq!(hidden["usedBits"], (49 + 4) * 8);
        assert_eq!(hidden["detail"]["layout"][3]["bytes"], 4);
        let png = hidden["stegoPng"].as_str().unwrap();

        let (status, revealed) =
            post("/api/reveal", json!({ "png": png, "password": "clave" })).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(revealed["text"], "hola");

        let (status, wrong) = post("/api/reveal", json!({ "png": png, "password": "otra" })).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(wrong["error"], "Contraseña incorrecta o imagen alterada.");
    }

    #[tokio::test]
    async fn too_large_message_is_explained() {
        let (status, body) = post(
            "/api/hide",
            json!({ "cover": sample(), "password": "x", "text": "a".repeat(5000) }),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(body["error"].as_str().unwrap().contains("bytes"));
    }

    #[tokio::test]
    async fn compare_runs_every_method() {
        let (status, body) = post(
            "/api/compare",
            json!({ "cover": sample(), "password": "x", "text": "texto", "fillPercent": 20 }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["methods"].as_array().unwrap().len(), 5);
    }

    #[tokio::test]
    async fn aes_block_matches_keystream() {
        let (status, body) = post("/api/aes-block", json!({ "password": "x", "counter": 3 })).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["matches"], true);
        assert_eq!(body["roundKeys"].as_array().unwrap().len(), 15);
    }

    #[tokio::test]
    async fn shuffle_and_gcm() {
        let (status, body) = post(
            "/api/shuffle",
            json!({ "password": "x", "len": 6, "take": 3 }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["steps"].as_array().unwrap().len(), 3);

        let (status, body) = post(
            "/api/gcm",
            json!({ "password": "x", "text": "hola", "flipBit": 3 }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["roundtrip"], true);
        assert_eq!(body["flipped"]["accepted"], false);
    }

    #[tokio::test]
    async fn bad_input_is_a_clear_error() {
        let (status, body) = post("/api/reveal", json!({ "png": "!!", "password": "x" })).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body["error"].is_string());
        let (status, _) = call("GET", "/api/nope", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}
