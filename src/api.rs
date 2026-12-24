//! HTTP API: authentication, file browsing, in-place encryption jobs,
//! RAM-only media streaming with HTTP Range support, and uploads.

use crate::crypto::engine::{derive_master_key, SecretKey};
use crate::crypto::format::{Algorithm, ENC_EXT};
use crate::crypto::ops::{self, FileKind};
use crate::crypto::stream::{DecryptedReader, StreamError};
use crate::fs_service::{AppState, FsError};
use crate::store::NewFileRecord;
use axum::body::Body;
use axum::extract::{
    ConnectInfo, DefaultBodyLimit, Multipart, Path as AxumPath, Query, Request, State,
};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use zeroize::Zeroize;

const SESSION_COOKIE: &str = "amo_session";
/// Plaintext bytes copied per yielded frame while streaming.
const STREAM_BUF: usize = 256 * 1024;
/// Maximum entries kept in the job list.
const MAX_JOBS: usize = 200;

// ---------------------------------------------------------------------------
// Shared state
// ---------------------------------------------------------------------------

pub struct ApiState {
    pub app: Arc<AppState>,
    pub jobs: JobRegistry,
}

#[derive(Clone)]
pub struct JobRegistry {
    inner: Arc<Mutex<JobInner>>,
}

struct JobInner {
    jobs: HashMap<String, Job>,
    counter: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Job {
    pub id: String,
    pub kind: String,
    pub status: String,
    pub done: u64,
    pub total: u64,
    pub current: String,
    pub errors: Vec<String>,
    pub succeeded: u32,
    pub failed: u32,
}

impl Default for JobRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl JobRegistry {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(JobInner {
                jobs: HashMap::new(),
                counter: 0,
            })),
        }
    }

    pub fn create(&self, kind: &str, total: u64) -> String {
        let mut g = self.inner.lock().unwrap();
        g.counter += 1;
        let id = format!("job-{}", g.counter);
        g.jobs.insert(
            id.clone(),
            Job {
                id: id.clone(),
                kind: kind.to_string(),
                status: "running".into(),
                done: 0,
                total,
                current: String::new(),
                errors: Vec::new(),
                succeeded: 0,
                failed: 0,
            },
        );
        if g.jobs.len() > MAX_JOBS {
            // Drop the oldest finished jobs first.
            let finished: Vec<String> = g
                .jobs
                .values()
                .filter(|j| j.status != "running")
                .map(|j| j.id.clone())
                .collect();
            for id in finished.into_iter().take(g.jobs.len() - MAX_JOBS) {
                g.jobs.remove(&id);
            }
        }
        id
    }

    pub fn update<F: FnOnce(&mut Job)>(&self, id: &str, f: F) {
        if let Some(j) = self.inner.lock().unwrap().jobs.get_mut(id) {
            f(j);
        }
    }

    pub fn get(&self, id: &str) -> Option<Job> {
        self.inner.lock().unwrap().jobs.get(id).cloned()
    }
}

// ---------------------------------------------------------------------------
// Error type shared by handlers
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

impl From<FsError> for ApiError {
    fn from(e: FsError) -> Self {
        use crate::security::PathError as P;
        let status = match &e {
            FsError::NotFound(_) => StatusCode::NOT_FOUND,
            FsError::Path(P::NotFound) => StatusCode::NOT_FOUND,
            FsError::Path(P::Outside | P::Traversal | P::Absolute) => StatusCode::FORBIDDEN,
            FsError::Path(P::Symlink) => StatusCode::FORBIDDEN,
            FsError::Path(_) => StatusCode::BAD_REQUEST,
            FsError::Locked => StatusCode::LOCKED,
            FsError::InvalidName => StatusCode::BAD_REQUEST,
            FsError::Op(ops::OpError::DestinationExists(_)) => StatusCode::CONFLICT,
            FsError::Op(ops::OpError::NoSpace { .. }) => StatusCode::INSUFFICIENT_STORAGE,
            FsError::Op(ops::OpError::VerificationFailed(_)) => StatusCode::UNPROCESSABLE_ENTITY,
            FsError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
            FsError::Op(_) => StatusCode::BAD_REQUEST,
            FsError::Store(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        ApiError::new(status, e.to_string())
    }
}

impl From<StreamError> for ApiError {
    fn from(e: StreamError) -> Self {
        match e {
            StreamError::Decrypt => ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "decryption failed: wrong password or corrupted data",
            ),
            StreamError::Format => {
                ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid container")
            }
            StreamError::Io(e) => {
                ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, format!("i/o error: {e}"))
            }
        }
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(e: rusqlite::Error) -> Self {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("database error: {e}"),
        )
    }
}

impl From<crate::store::StoreError> for ApiError {
    fn from(e: crate::store::StoreError) -> Self {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("database error: {e}"),
        )
    }
}

impl From<crate::security::PathError> for ApiError {
    fn from(e: crate::security::PathError) -> Self {
        FsError::from(e).into()
    }
}

impl From<std::io::Error> for ApiError {
    fn from(e: std::io::Error) -> Self {
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, format!("i/o error: {e}"))
    }
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router(app: Arc<AppState>) -> Router {
    let state = Arc::new(ApiState {
        app,
        jobs: JobRegistry::new(),
    });
    let max_body = state.app.config.security.max_body_bytes as usize;
    let max_upload = state.app.config.security.max_upload_bytes as usize;
    // JSON and form endpoints share `max_body_bytes`; only the multipart
    // upload route is allowed to receive `max_upload_bytes`.
    let api = Router::new()
        .route("/api/auth/status", get(auth_status))
        .route("/api/auth/login", post(auth_login))
        .route("/api/auth/logout", post(auth_logout))
        .route("/api/auth/lock", post(auth_lock))
        .route("/api/auth/unlock", post(auth_unlock))
        .route("/api/roots", get(list_roots))
        .route("/api/list", get(list_dir))
        .route("/api/mkdir", post(mkdir))
        .route("/api/rename", post(rename))
        .route("/api/delete", post(delete))
        .route("/api/jobs", post(start_job))
        .route("/api/jobs/{id}", get(job_status))
        .route("/api/jobs/{id}/cancel", post(cancel_job))
        .route("/api/stats", get(stats))
        .route("/api/activity", get(activity))
        .route("/api/recovery", get(list_recovery))
        .route("/api/recovery/cleanup", post(recovery_cleanup))
        .route("/api/settings", get(get_settings).post(update_settings))
        .route("/api/media/{root}/{*rel}", get(media))
        .route("/api/download/{root}/{*rel}", get(download))
        .layer(DefaultBodyLimit::max(max_body));
    // Multipart framing adds a small amount of overhead on top of the file
    // bytes; the handler enforces the exact per-file `max_upload_bytes` limit.
    let upload_body_limit = max_upload.saturating_add(1024 * 1024);
    let uploads = Router::new()
        .route("/api/upload", post(upload))
        .layer(DefaultBodyLimit::max(upload_body_limit));
    api.merge(uploads)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_auth,
        ))
        .with_state(state)
}

async fn require_auth(
    State(state): State<Arc<ApiState>>,
    req: Request,
    next: axum::middleware::Next,
) -> Response {
    // CSRF protection: state-changing requests must carry the custom header
    // (which a cross-site form cannot set) and, when a browser sends Origin,
    // it must match the Host we are serving on.
    if matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        let has_header = req
            .headers()
            .get("x-requested-with")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("amo-enc-web"));
        if !has_header {
            return ApiError::new(StatusCode::FORBIDDEN, "missing X-Requested-With header")
                .into_response();
        }
        if let Some(origin) = req
            .headers()
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
        {
            let host = req
                .headers()
                .get(header::HOST)
                .and_then(|v| v.to_str().ok());
            let same = match (origin.split_once("://"), host) {
                (Some((scheme, rest)), Some(h)) => {
                    (scheme == "http" || scheme == "https") && rest == h
                }
                _ => false,
            };
            if !same {
                return ApiError::new(StatusCode::FORBIDDEN, "cross-origin request blocked")
                    .into_response();
            }
        }
    }
    // Endpoints reachable with a valid session only. Login/unlock/status are
    // the only unauthenticated routes; unlock still requires a session.
    let path = req.uri().path();
    if path == "/api/auth/status" || path == "/api/auth/login" {
        return next.run(req).await;
    }
    let token = session_token(req.headers());
    match token.filter(|t| state.app.sessions.validate(t)) {
        Some(_) => next.run(req).await,
        None => ApiError::new(StatusCode::UNAUTHORIZED, "authentication required").into_response(),
    }
}

fn session_token(headers: &HeaderMap) -> Option<String> {
    let cookie = headers.get(header::COOKIE)?.to_str().ok()?;
    cookie.split(';').find_map(|part| {
        let (k, v) = part.trim().split_once('=')?;
        (k == SESSION_COOKIE).then(|| v.to_string())
    })
}

fn session_cookie(token: &str, max_age: u64) -> String {
    format!("{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}")
}

#[derive(Deserialize)]
struct AuthLogin {
    username: String,
    password: String,
}

async fn auth_login(
    State(state): State<Arc<ApiState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(body): Json<AuthLogin>,
) -> Result<Response, ApiError> {
    let ip = addr.ip().to_string();
    if !state.app.throttle.check(&ip) {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed attempts, try again later",
        ));
    }
    let ok = body.username == state.app.config.auth.username
        && crate::store::check_password_hash(&body.password, &state.app.config.auth.password_hash);
    if !ok {
        state.app.throttle.record_failure(&ip);
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid credentials",
        ));
    }
    state.app.throttle.clear(&ip);
    let token = state.app.sessions.create();
    let cookie = session_cookie(&token, state.app.config.auth.session_minutes * 60);
    let locked = state.app.key.lock().unwrap().is_none();
    Ok((
        [(header::SET_COOKIE, cookie)],
        Json(json!({ "ok": true, "locked": locked })),
    )
        .into_response())
}

async fn auth_status(State(state): State<Arc<ApiState>>, headers: HeaderMap) -> impl IntoResponse {
    let authenticated = session_token(&headers).is_some_and(|t| state.app.sessions.validate(&t));
    Json(json!({
        "configured": true,
        "authenticated": authenticated,
        "locked": state.app.key.lock().unwrap().is_none(),
        "username": state.app.config.auth.username,
    }))
}

async fn auth_logout(State(state): State<Arc<ApiState>>, headers: HeaderMap) -> impl IntoResponse {
    if let Some(t) = session_token(&headers) {
        state.app.sessions.remove(&t);
    }
    state.app.key.lock().unwrap().take();
    (
        [(header::SET_COOKIE, session_cookie("", 0))],
        Json(json!({ "ok": true })),
    )
}

/// Forget the master key. Sessions stay valid; the user must unlock again.
async fn auth_lock(State(state): State<Arc<ApiState>>) -> impl IntoResponse {
    state.app.key.lock().unwrap().take();
    Json(json!({ "ok": true }))
}

#[derive(Deserialize)]
struct UnlockBody {
    password: String,
}

async fn auth_unlock(
    State(state): State<Arc<ApiState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(body): Json<UnlockBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ip = addr.ip().to_string();
    if !state.app.throttle.check(&ip) {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed attempts, try again later",
        ));
    }
    let cfg = &state.app.config;
    let key = derive_master_key(body.password.as_bytes(), &cfg.kdf_params())
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "key derivation failed"))?;
    // The verifier is an Argon2id hash of a value derived from the master key;
    // it never contains the password itself.
    if !crate::auth::verify_master(&key, &cfg.master_verifier) {
        drop(key);
        state.app.throttle.record_failure(&ip);
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid master password",
        ));
    }
    state.app.throttle.clear(&ip);
    state.app.key.lock().unwrap().replace(Arc::new(key));
    state
        .app
        .store
        .add_activity("unlock", "Vault unlocked", "")?;
    Ok(Json(json!({ "ok": true })))
}

// ---------------------------------------------------------------------------
// Browsing and file management
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ListQuery {
    root: Option<usize>,
    path: Option<String>,
}

async fn list_roots(State(state): State<Arc<ApiState>>) -> impl IntoResponse {
    Json(state.app.fs.roots())
}

async fn list_dir(
    State(state): State<Arc<ApiState>>,
    Query(q): Query<ListQuery>,
) -> Result<Json<crate::fs_service::Listing>, ApiError> {
    Ok(Json(state.app.fs.list(
        q.root.unwrap_or(0),
        q.path.as_deref().unwrap_or(""),
    )?))
}

#[derive(Deserialize)]
struct PathBody {
    root: usize,
    path: String,
}

#[derive(Deserialize)]
struct RenameBody {
    root: usize,
    path: String,
    new_name: String,
}

async fn mkdir(
    State(state): State<Arc<ApiState>>,
    Json(b): Json<PathBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let rel = state.app.fs.create_dir(b.root, &b.path)?;
    Ok(Json(json!({ "ok": true, "path": rel })))
}

async fn rename(
    State(state): State<Arc<ApiState>>,
    Json(b): Json<RenameBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let rel = state.app.fs.rename(b.root, &b.path, &b.new_name)?;
    Ok(Json(json!({ "ok": true, "path": rel })))
}

async fn delete(
    State(state): State<Arc<ApiState>>,
    Json(b): Json<PathBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.app.fs.delete(b.root, &b.path)?;
    Ok(Json(json!({ "ok": true })))
}

/// Turn a multipart/body-limit error into 413 when the request was too large,
/// or 400 for malformed framing.
fn multipart_error(e: axum::extract::multipart::MultipartError, context: &str) -> ApiError {
    if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
        ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "upload exceeds the configured limit",
        )
    } else {
        ApiError::new(StatusCode::BAD_REQUEST, format!("{context}: {e}"))
    }
}

#[derive(Deserialize)]
struct UploadQuery {
    root: usize,
    path: Option<String>,
}

/// Multipart upload. Each field is written as one file; existing names are
/// refused so nothing is overwritten silently.
async fn upload(
    State(state): State<Arc<ApiState>>,
    Query(q): Query<UploadQuery>,
    mut multipart: Multipart,
) -> Result<Json<serde_json::Value>, ApiError> {
    let dir = q.path.as_deref().unwrap_or("");
    let mut saved = Vec::new();
    let limit = state.app.config.security.max_upload_bytes;
    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|e| multipart_error(e, "invalid multipart body"))?
    {
        let name = field
            .file_name()
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "upload.bin".to_string());
        let target = state.app.fs.upload_target(q.root, dir, &name)?;
        // `create_new` is the authoritative no-overwrite guard; two concurrent
        // uploads of the same name race here and exactly one wins.
        let mut file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(FsError::Op(ops::OpError::DestinationExists(target)).into());
            }
            Err(e) => return Err(e.into()),
        };
        let mut written: u64 = 0;
        let mut failure: Option<ApiError> = None;
        loop {
            match field.chunk().await {
                Ok(Some(chunk)) => {
                    written += chunk.len() as u64;
                    if written > limit {
                        failure = Some(ApiError::new(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "upload exceeds the configured limit",
                        ));
                        break;
                    }
                    if let Err(e) = std::io::Write::write_all(&mut file, &chunk) {
                        failure = Some(e.into());
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    failure = Some(multipart_error(e, "upload interrupted"));
                    break;
                }
            }
        }
        drop(file);
        if let Some(e) = failure {
            let _ = std::fs::remove_file(&target);
            return Err(e);
        }
        let rel = state.app.fs.relative_of(&target).unwrap_or_default();
        state
            .app
            .store
            .add_activity("upload", format!("Uploaded {name}"), &rel)?;
        saved.push(json!({ "name": name, "path": rel, "size": written }));
    }
    if saved.is_empty() {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "no file in request"));
    }
    Ok(Json(json!({ "ok": true, "files": saved })))
}

#[derive(Debug, Default, Serialize)]
struct LiveStats {
    total: i64,
    encrypted: i64,
    plain: i64,
    incomplete: i64,
    encrypted_bytes: u64,
    plain_bytes: u64,
    total_bytes: u64,
}

fn scan_stats(dir: &Path, stats: &mut LiveStats, depth: usize) {
    if depth > 64 || stats.total > 500_000 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let p = e.path();
        if ft.is_dir() {
            scan_stats(&p, stats, depth + 1);
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        let Ok(meta) = e.metadata() else { continue };
        let size = meta.len();
        stats.total += 1;
        stats.total_bytes += size;
        match ops::inspect(&p) {
            Ok(FileKind::Encrypted) => {
                stats.encrypted += 1;
                stats.encrypted_bytes += size;
            }
            Ok(FileKind::Incomplete) => stats.incomplete += 1,
            _ => {
                stats.plain += 1;
                stats.plain_bytes += size;
            }
        }
    }
}

async fn stats(State(state): State<Arc<ApiState>>) -> impl IntoResponse {
    let roots = state.app.fs.roots();
    let root_paths: Vec<PathBuf> = state.app.fs.sandbox.roots().to_vec();
    let live = tokio::task::spawn_blocking(move || {
        let mut st = LiveStats::default();
        for r in &root_paths {
            scan_stats(r, &mut st, 0);
        }
        st
    })
    .await
    .unwrap_or_default();
    let unlocked = state.app.key.lock().unwrap().is_some();
    Json(json!({ "stats": live, "unlocked": unlocked, "roots": roots }))
}

// ---------------------------------------------------------------------------
// Recovery: leftover temporary files from interrupted operations
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct Leftover {
    root: usize,
    /// Path relative to the root.
    path: String,
    name: String,
    size: u64,
    modified: i64,
    /// "encrypt" for `<name>.amo-tmp`, "decrypt" for `<name>.dec-tmp`.
    kind: String,
    /// Name of the file the operation was working on.
    target: String,
}

fn scan_leftovers(root: usize, dir: &Path, base: &Path, depth: usize, out: &mut Vec<Leftover>) {
    if depth > 64 || out.len() > 5000 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let p = e.path();
        if ft.is_dir() {
            scan_leftovers(root, &p, base, depth + 1, out);
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        let name = e.file_name().to_string_lossy().to_string();
        let Some((kind, target)) = ops::temp_parts(&name).map(|(k, t)| (k, t.to_string())) else {
            continue;
        };
        let meta = match e.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        let rel = p
            .strip_prefix(base)
            .map(|r| r.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        out.push(Leftover {
            root,
            path: rel,
            name,
            size: meta.len(),
            modified: meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0),
            kind: kind.to_string(),
            target: target.to_string(),
        });
    }
}

async fn list_recovery(State(state): State<Arc<ApiState>>) -> Json<Vec<Leftover>> {
    let roots: Vec<PathBuf> = state.app.fs.sandbox.roots().to_vec();
    let items = tokio::task::spawn_blocking(move || {
        let mut out = Vec::new();
        for (i, r) in roots.iter().enumerate() {
            scan_leftovers(i, r, r, 0, &mut out);
        }
        out
    })
    .await
    .unwrap_or_default();
    Json(items)
}

#[derive(Deserialize)]
struct CleanupBody {
    root: usize,
    /// Relative paths to remove. When omitted/empty, every leftover in the root.
    paths: Option<Vec<String>>,
}

async fn recovery_cleanup(
    State(state): State<Arc<ApiState>>,
    Json(b): Json<CleanupBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let roots: Vec<PathBuf> = state.app.fs.sandbox.roots().to_vec();
    let root_path = roots
        .get(b.root)
        .ok_or(FsError::Path(crate::security::PathError::Outside))?
        .clone();
    let rel_paths: Vec<String> = match b.paths {
        Some(v) if !v.is_empty() => v,
        _ => {
            let root_path = root_path.clone();
            tokio::task::spawn_blocking(move || {
                let mut found = Vec::new();
                scan_leftovers(b.root, &root_path, &root_path, 0, &mut found);
                found.into_iter().map(|l| l.path).collect::<Vec<_>>()
            })
            .await
            .unwrap_or_default()
        }
    };
    let mut removed = 0u32;
    for rel in rel_paths {
        let p = state.app.fs.sandbox.resolve(b.root, &rel)?;
        let meta = std::fs::symlink_metadata(&p)?;
        if !meta.is_file() {
            continue;
        }
        if !ops::has_temp_suffix(&p) {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("refusing to remove non-temporary file: {rel}"),
            ));
        }
        std::fs::remove_file(&p)?;
        removed += 1;
    }
    if removed > 0 {
        state.app.store.add_activity(
            "recovery",
            format!("Removed {removed} leftover temporary file(s)"),
            "",
        )?;
    }
    Ok(Json(json!({ "ok": true, "removed": removed })))
}

#[derive(Deserialize)]
struct ActivityQuery {
    limit: Option<i64>,
}

async fn activity(
    State(state): State<Arc<ApiState>>,
    Query(q): Query<ActivityQuery>,
) -> impl IntoResponse {
    let limit = q.limit.unwrap_or(30).clamp(1, 200);
    match state.app.store.recent_activity(limit) {
        Ok(items) => Json(items).into_response(),
        Err(e) => ApiError::from(e).into_response(),
    }
}

// ---------------------------------------------------------------------------
// Settings (default encryption algorithm)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct AlgorithmInfo {
    id: &'static str,
    name: &'static str,
    nonce_len: usize,
    tag_len: usize,
    description: &'static str,
}

#[derive(Debug, Serialize)]
struct SettingsResponse {
    algorithm: &'static str,
    algorithms: Vec<AlgorithmInfo>,
}

#[derive(Deserialize)]
struct UpdateSettingsBody {
    algorithm: String,
}

fn settings_response(algorithm: Algorithm) -> SettingsResponse {
    let descriptions = [
        "XChaCha20-Poly1305 with a fresh random 24-byte nonce per chunk (classic .amo default).",
        "AES-256-GCM (AES-NI accelerated) with a fresh random 12-byte nonce per chunk.",
    ];
    let algorithms = Algorithm::ALL
        .iter()
        .zip(descriptions)
        .map(|(algo, description)| AlgorithmInfo {
            id: algo.id(),
            name: algo.display_name(),
            nonce_len: algo.nonce_len(),
            tag_len: algo.tag_len(),
            description,
        })
        .collect();
    SettingsResponse {
        algorithm: algorithm.id(),
        algorithms,
    }
}

async fn get_settings(State(state): State<Arc<ApiState>>) -> impl IntoResponse {
    let algorithm = *state.app.algorithm.lock().unwrap();
    Json(settings_response(algorithm))
}

async fn update_settings(
    State(state): State<Arc<ApiState>>,
    Json(body): Json<UpdateSettingsBody>,
) -> Result<Json<SettingsResponse>, ApiError> {
    let algorithm = Algorithm::from_id(body.algorithm.trim()).ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "unsupported algorithm; use xchacha20poly1305 or aes-256-gcm",
        )
    })?;
    // Persist first so a failed write leaves the running default unchanged.
    if let Some(path) = &state.app.config_path {
        let mut cfg = crate::config::Config::load(path).map_err(|e| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("could not read config.toml: {e}"),
            )
        })?;
        cfg.algorithm = algorithm.id().to_string();
        cfg.save(path).map_err(|e| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("could not write config.toml: {e}"),
            )
        })?;
    }
    *state.app.algorithm.lock().unwrap() = algorithm;
    let _ = state.app.store.add_activity(
        "settings",
        format!(
            "Default encryption algorithm set to {}",
            algorithm.display_name()
        ),
        "",
    );
    Ok(Json(settings_response(algorithm)))
}

// ---------------------------------------------------------------------------
// Encryption / decryption jobs
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct JobBody {
    /// "encrypt" or "decrypt"
    kind: String,
    root: usize,
    paths: Vec<String>,
    /// Optional per-job algorithm override for new containers.
    #[serde(default)]
    algorithm: Option<String>,
}

async fn start_job(
    State(state): State<Arc<ApiState>>,
    Json(b): Json<JobBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if b.kind != "encrypt" && b.kind != "decrypt" {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "kind must be encrypt or decrypt",
        ));
    }
    if b.paths.is_empty() {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "no paths given"));
    }
    let job_algorithm = match b.algorithm.as_deref() {
        Some(id) => Algorithm::from_id(id.trim()).ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "unsupported algorithm; use xchacha20poly1305 or aes-256-gcm",
            )
        })?,
        None if b.kind == "encrypt" => *state.app.algorithm.lock().unwrap(),
        None => Algorithm::default(),
    };
    let key = state
        .app
        .key
        .lock()
        .unwrap()
        .clone()
        .ok_or(FsError::Locked)?;

    // Expand directories recursively (without following symlinks) up front so
    // the job has an accurate total.
    let mut targets: Vec<(PathBuf, String)> = Vec::new();
    for rel in &b.paths {
        collect_targets(&state, b.root, rel, &b.kind, &mut targets)?;
    }
    if targets.is_empty() {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "nothing to process"));
    }
    targets.sort();
    targets.dedup();

    let total = targets.len();
    let job_id = state.jobs.create(&b.kind, total as u64);
    let st = state.clone();
    let kind = b.kind.clone();
    let worker_id = job_id.clone();
    tokio::task::spawn_blocking(move || run_job(st, worker_id, &kind, targets, key, job_algorithm));
    Ok(Json(json!({ "job": job_id, "total": total })))
}

fn collect_targets(
    state: &Arc<ApiState>,
    root: usize,
    rel: &str,
    kind: &str,
    out: &mut Vec<(PathBuf, String)>,
) -> Result<(), ApiError> {
    let path = state.app.fs.sandbox.resolve(root, rel)?;
    let meta = std::fs::symlink_metadata(&path).map_err(|_| FsError::NotFound(rel.to_string()))?;
    if meta.is_dir() {
        let mut children: Vec<(std::fs::DirEntry, String)> = Vec::new();
        for entry in std::fs::read_dir(&path)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            let child_rel = format!("{}/{}", rel.trim_matches('/'), name);
            children.push((entry, child_rel));
        }
        children.sort_by(|a, b| a.1.cmp(&b.1));
        for (entry, child_rel) in children {
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                continue;
            }
            collect_targets(state, root, &child_rel, kind, out)?;
        }
        return Ok(());
    }
    if !meta.is_file() {
        return Ok(());
    }
    let want_encrypted = kind == "decrypt";
    match ops::inspect(&path) {
        Ok(FileKind::Encrypted) if want_encrypted => {
            out.push((path, rel.trim_matches('/').to_string()))
        }
        Ok(FileKind::Plain) if !want_encrypted => {
            out.push((path, rel.trim_matches('/').to_string()))
        }
        Ok(FileKind::Incomplete) => {
            // Leftover temp files are never processed automatically.
        }
        _ => {}
    }
    Ok(())
}

/// Blocking worker executed on the thread pool.
fn run_job(
    state: Arc<ApiState>,
    job_id: String,
    kind: &str,
    targets: Vec<(PathBuf, String)>,
    key: Arc<SecretKey>,
    algorithm: Algorithm,
) {
    for (path, rel) in targets {
        if state
            .jobs
            .get(&job_id)
            .map(|j| j.status == "cancelled")
            .unwrap_or(true)
        {
            return;
        }
        state.jobs.update(&job_id, |j| j.current = rel.clone());
        let result = if kind == "encrypt" {
            do_encrypt(&state, &path, &rel, &key, algorithm)
        } else {
            do_decrypt(&state, &path, &rel, &key)
        };
        state.jobs.update(&job_id, |j| {
            match &result {
                Ok(()) => j.succeeded += 1,
                Err(msg) => {
                    j.failed += 1;
                    if j.errors.len() < 50 {
                        j.errors.push(format!("{rel}: {msg}"));
                    }
                }
            }
            j.done += 1;
            if j.done >= j.total {
                j.status = "finished".into();
                j.current.clear();
            }
        });
    }
    state.jobs.update(&job_id, |j| {
        if j.status == "running" {
            j.status = "finished".into();
        }
    });
}

fn do_encrypt(
    state: &Arc<ApiState>,
    path: &Path,
    rel: &str,
    key: &Arc<SecretKey>,
    algorithm: Algorithm,
) -> Result<(), String> {
    let dest = ops::encrypted_path_for(path);
    if dest.exists() {
        return Err("an encrypted file with this name already exists".into());
    }
    let cfg = ops::EncryptConfig {
        kdf: state.app.config.kdf_params(),
        chunk_size: state.app.config.chunk_size,
        algorithm,
    };
    let header =
        ops::encrypt_file(path, &dest, key, &cfg, &mut |_, _| {}).map_err(|e| e.to_string())?;
    let enc_rel = format!("{rel}.{ENC_EXT}");
    let size = std::fs::metadata(&dest).map(|m| m.len()).unwrap_or(0);
    let _ = state.app.store.upsert_file(&NewFileRecord {
        path: format!("{rel}.{ENC_EXT}"),
        original_path: rel.to_string(),
        name: format!("{}.{}", header.original_name, ENC_EXT),
        parent: parent_of(rel),
        size,
        mime: header.original_mime.clone(),
        status: "encrypted".into(),
        sha256: header.sha256.clone(),
        chunk_size: header.chunk_size as u64,
        encrypted_at: Some(header.created),
    });
    let _ = state.app.store.remove_file(rel);
    let _ = state.app.store.add_activity(
        "encrypt",
        format!("Encrypted {}", header.original_name),
        &enc_rel,
    );
    Ok(())
}

fn do_decrypt(
    state: &Arc<ApiState>,
    path: &Path,
    rel: &str,
    key: &Arc<SecretKey>,
) -> Result<(), String> {
    let dest = ops::plaintext_path_for(path);
    if dest.exists() {
        return Err("a plain file with this name already exists".into());
    }
    let header = ops::decrypt_file(path, &dest, key, &mut |_, _| {}).map_err(|e| e.to_string())?;
    let plain_rel = rel
        .strip_suffix(&format!(".{ENC_EXT}"))
        .unwrap_or(rel)
        .to_string();
    let _ = state.app.store.remove_file(rel);
    let _ = state.app.store.upsert_file(&NewFileRecord {
        path: plain_rel.clone(),
        original_path: plain_rel.clone(),
        name: header.original_name.clone(),
        parent: parent_of(&plain_rel),
        size: header.size,
        mime: header.original_mime.clone(),
        status: "plain".into(),
        sha256: header.sha256.clone(),
        chunk_size: 0,
        encrypted_at: None,
    });
    let _ = state.app.store.add_activity(
        "decrypt",
        format!("Decrypted {}", header.original_name),
        &plain_rel,
    );
    Ok(())
}

fn parent_of(rel: &str) -> String {
    match rel.rfind('/') {
        Some(i) => rel[..i].to_string(),
        None => String::new(),
    }
}

async fn job_status(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<Job>, ApiError> {
    state
        .jobs
        .get(&id)
        .map(Json)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such job"))
}

async fn cancel_job(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.jobs.update(&id, |j| {
        if j.status == "running" {
            j.status = "cancelled".into();
        }
    });
    Ok(Json(json!({ "ok": true })))
}

// ---------------------------------------------------------------------------
// Media / download streaming (RAM only)
// ---------------------------------------------------------------------------

async fn media(
    State(state): State<Arc<ApiState>>,
    AxumPath((root, rel)): AxumPath<(usize, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    serve_file(&state, root, &rel, &headers, true).await
}

async fn download(
    State(state): State<Arc<ApiState>>,
    AxumPath((root, rel)): AxumPath<(usize, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    serve_file(&state, root, &rel, &headers, false).await
}

/// Serve a plain file directly from disk, or an `.amo` file by decrypting only
/// the chunks that the requested byte range covers. The decrypted bytes are
/// held in RAM for the duration of the response and zeroized afterwards.
async fn serve_file(
    state: &Arc<ApiState>,
    root: usize,
    rel: &str,
    headers: &HeaderMap,
    inline: bool,
) -> Result<Response, ApiError> {
    let path = state.app.fs.resolve_file(root, rel)?;
    let meta = std::fs::symlink_metadata(&path)?;
    let display_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| {
            n.strip_suffix(&format!(".{ENC_EXT}"))
                .unwrap_or(n)
                .to_string()
        })
        .unwrap_or_else(|| "file".to_string());

    let is_encrypted = matches!(ops::inspect(&path), Ok(FileKind::Encrypted));
    let key = state.app.key.lock().unwrap().clone();
    let (reader, size, mime) = if is_encrypted {
        let key = key.ok_or(FsError::Locked)?;
        // `spawn_blocking`: opening authenticates chunk 0 with Argon2/HKDF
        // and file I/O that must not block the async executor.
        let p = path.clone();
        let r = tokio::task::spawn_blocking(move || DecryptedReader::open(&p, &key))
            .await
            .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "worker panicked"))??;
        let mime = if r.header.original_mime.is_empty() {
            "application/octet-stream".to_string()
        } else {
            r.header.original_mime.clone()
        };
        let size = r.header.size;
        (Some(r), size, mime)
    } else {
        let mime = mime_guess::from_path(&path)
            .first_raw()
            .unwrap_or("application/octet-stream")
            .to_string();
        (None, meta.len(), mime)
    };

    let range = match parse_range(
        headers.get(header::RANGE).and_then(|v| v.to_str().ok()),
        size,
    ) {
        None => None,
        Some(Ok(r)) => Some(r),
        Some(Err(_)) => {
            let mut resp = Response::builder()
                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                .header(header::CONTENT_RANGE, format!("bytes */{size}"))
                .body(Body::empty())
                .unwrap();
            add_common_headers(resp.headers_mut(), &display_name, &mime, inline, false);
            return Ok(resp);
        }
    };

    // Plain files are streamed straight from disk; no decryption needed.
    let Some(reader) = reader else {
        let file = tokio::fs::File::open(&path).await?;
        let stream = tokio_util_reader(file, range, size);
        let status = if range.is_some() {
            StatusCode::PARTIAL_CONTENT
        } else {
            StatusCode::OK
        };
        let length = range.map(|(s, e)| e - s + 1).unwrap_or(size);
        let mut builder = Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, mime.clone());
        add_common_headers(
            builder.headers_mut().unwrap(),
            &display_name,
            &mime,
            inline,
            true,
        );
        if let Some((s, e)) = range {
            builder = builder.header(header::CONTENT_RANGE, format!("bytes {s}-{e}/{size}"));
        }
        builder = builder.header(header::CONTENT_LENGTH, length.to_string());
        return Ok(builder.body(Body::from_stream(stream)).unwrap());
    };

    let status = if range.is_some() {
        StatusCode::PARTIAL_CONTENT
    } else {
        StatusCode::OK
    };
    let (start, length) = match range {
        Some((s, e)) => (s, e - s + 1),
        None => (0, size),
    };
    let reader = Arc::new(tokio::sync::Mutex::new(reader));
    let stream = encrypted_stream(reader, start, length);
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, mime.clone());
    add_common_headers(
        builder.headers_mut().unwrap(),
        &display_name,
        &mime,
        inline,
        true,
    );
    if let Some((s, e)) = range {
        builder = builder.header(header::CONTENT_RANGE, format!("bytes {s}-{e}/{size}"));
    }
    builder = builder.header(header::CONTENT_LENGTH, length.to_string());
    Ok(builder.body(Body::from_stream(stream)).unwrap())
}

fn add_common_headers(
    h: &mut HeaderMap,
    name: &str,
    mime: &str,
    inline: bool,
    accept_ranges: bool,
) {
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max=0"),
    );
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(mime).unwrap_or(HeaderValue::from_static("application/octet-stream")),
    );
    let disposition = format!(
        "{}; filename=\"{}\"",
        if inline { "inline" } else { "attachment" },
        sanitize_filename(name)
    );
    if let Ok(v) = HeaderValue::from_str(&disposition) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    if !accept_ranges {
        h.remove(header::ACCEPT_RANGES);
    }
}

fn sanitize_filename(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_graphic() && c != '"' && c != '\\' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Async stream over a plain `tokio::fs::File`, honouring an optional range.
fn tokio_util_reader(
    file: tokio::fs::File,
    range: Option<(u64, u64)>,
    _size: u64,
) -> impl futures::Stream<Item = std::io::Result<axum::body::Bytes>> {
    use tokio::io::AsyncReadExt;
    async_stream::stream! {
        let mut reader = file;
        if let Some((start, _)) = range {
            use tokio::io::AsyncSeekExt;
            if reader.seek(std::io::SeekFrom::Start(start)).await.is_err() {
                return;
            }
        }
        let mut remaining = range.map(|(s, e)| e - s + 1);
        let mut buf = vec![0u8; STREAM_BUF];
        loop {
            let want = match remaining {
                Some(0) => break,
                Some(r) => (r as usize).min(STREAM_BUF),
                None => STREAM_BUF,
            };
            match reader.read(&mut buf[..want]).await {
                Ok(0) => break,
                Ok(n) => {
                    if let Some(r) = remaining.as_mut() {
                        *r -= n as u64;
                    }
                    yield Ok(axum::body::Bytes::copy_from_slice(&buf[..n]));
                }
                Err(e) => {
                    yield Err(e);
                    break;
                }
            }
        }
        buf.zeroize();
    }
}

/// Async stream that decrypts only the chunks covering `[start, start+length)`.
/// The reader (and its cached plaintext) is dropped, and thereby zeroized,
/// when the stream ends or the client disconnects.
fn encrypted_stream(
    reader: Arc<tokio::sync::Mutex<DecryptedReader>>,
    start: u64,
    length: u64,
) -> impl futures::Stream<Item = std::io::Result<axum::body::Bytes>> {
    async_stream::stream! {
        let mut offset = start;
        let mut remaining = length;
        let mut buf = vec![0u8; STREAM_BUF];
        while remaining > 0 {
            let want = (remaining as usize).min(STREAM_BUF);
            let mut guard = reader.lock().await;
            let n = guard.read_at(offset, &mut buf[..want]);
            drop(guard);
            match n {
                Ok(0) => break,
                Ok(n) => {
                    yield Ok(axum::body::Bytes::copy_from_slice(&buf[..n]));
                    offset += n as u64;
                    remaining -= n as u64;
                }
                Err(StreamError::Decrypt) => {
                    yield Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "authentication failed"));
                    break;
                }
                Err(StreamError::Io(e)) => {
                    yield Err(e);
                    break;
                }
                Err(_) => {
                    yield Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "container error"));
                    break;
                }
            }
        }
        buf.zeroize();
        reader.lock().await.evict_all();
    }
}

/// Parse a single-range `Range` header against a resource of `size` bytes.
/// Returns `None` when there is no header, `Some(Err)` when unsatisfiable.
fn parse_range(raw: Option<&str>, size: u64) -> Option<Result<(u64, u64), ()>> {
    let raw = raw?;
    let rest = raw.trim().strip_prefix("bytes=")?;
    if rest.contains(',') {
        return Some(Err(()));
    }
    let (a, b) = rest.trim().split_once('-')?;
    let unsat = || Some(Err::<(u64, u64), ()>(()));
    match (a.trim().is_empty(), b.trim().is_empty()) {
        (false, false) => {
            let start: u64 = a.trim().parse().ok()?;
            let end: u64 = b.trim().parse().ok()?;
            if start >= size || end < start {
                return unsat();
            }
            Some(Ok((start, end.min(size - 1))))
        }
        (true, false) => {
            let n: u64 = b.trim().parse().ok()?;
            if n == 0 || size == 0 {
                return unsat();
            }
            let n = n.min(size);
            Some(Ok((size - n, size - 1)))
        }
        (false, true) => {
            let start: u64 = a.trim().parse().ok()?;
            if start >= size {
                return unsat();
            }
            Some(Ok((start, size - 1)))
        }
        (true, true) => unsat(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_parsing() {
        assert_eq!(parse_range(None, 100), None);
        assert_eq!(parse_range(Some("bytes=0-"), 100), Some(Ok((0, 99))));
        assert_eq!(parse_range(Some("bytes=10-19"), 100), Some(Ok((10, 19))));
        assert_eq!(parse_range(Some("bytes=10-"), 100), Some(Ok((10, 99))));
        assert_eq!(parse_range(Some("bytes=-10"), 100), Some(Ok((90, 99))));
        assert_eq!(parse_range(Some("bytes=500-"), 100), Some(Err(())));
        assert_eq!(parse_range(Some("bytes=5-2"), 100), Some(Err(())));
        assert_eq!(parse_range(Some("bytes=0-1,5-9"), 100), Some(Err(())));
        assert_eq!(parse_range(Some("bytes=-0"), 100), Some(Err(())));
        assert_eq!(parse_range(Some("bytes=0-0"), 0), Some(Err(())));
    }
}
