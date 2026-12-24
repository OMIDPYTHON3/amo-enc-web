//! Embedded frontend assets and the HTTP server wiring.

use crate::api;
use crate::fs_service::AppState;
use axum::body::Body;
use axum::http::{header, HeaderValue, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use std::sync::Arc;

static WEB_DIST: include_dir::Dir = include_dir::include_dir!("$CARGO_MANIFEST_DIR/web-dist");

static CSP: &str = "default-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

fn security_headers(resp: &mut Response<Body>) {
    let h = resp.headers_mut();
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if let Ok(v) = HeaderValue::from_str(CSP) {
        h.insert(header::CONTENT_SECURITY_POLICY, v);
    }
}

/// Serve the embedded frontend. Unknown paths fall back to `index.html` so
/// the client-side router works on refresh.
async fn static_handler(req: Request<Body>) -> Response {
    let path = req.uri().path().trim_start_matches('/');
    let path = if path.is_empty() { "index.html" } else { path };
    // Never serve dotfiles or anything that looks like a source map.
    if path.contains("/.") || path.ends_with(".map") {
        return StatusCode::NOT_FOUND.into_response();
    }
    let file = WEB_DIST.get_file(path);
    let (body, mime, status) = match file {
        Some(f) => (
            f.contents().to_vec(),
            mime_guess::from_path(path)
                .first_raw()
                .unwrap_or("application/octet-stream")
                .to_string(),
            StatusCode::OK,
        ),
        None => (
            WEB_DIST
                .get_file("index.html")
                .map(|f| f.contents().to_vec())
                .unwrap_or_default(),
            "text/html; charset=utf-8".to_string(),
            StatusCode::OK,
        ),
    };
    let mut resp = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, mime)
        .header(
            header::CACHE_CONTROL,
            if path == "index.html" {
                "no-cache"
            } else {
                "public, max-age=3600"
            },
        )
        .body(Body::from(body))
        .unwrap();
    security_headers(&mut resp);
    resp
}

pub fn build_router(state: Arc<AppState>) -> Router {
    api::router(state).fallback(static_handler)
}
