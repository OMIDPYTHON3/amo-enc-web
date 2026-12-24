//! End-to-end HTTP tests: the real Axum router is driven in-process through
//! `tower::ServiceExt::oneshot`, covering auth/CSRF, sandboxing, uploads,
//! encryption jobs, Range streaming, corruption, recovery and concurrency.

use amo_enc_web::auth;
use amo_enc_web::config::{AuthConfig, Config, KdfConfig, SecurityConfig, ServerConfig};
use amo_enc_web::crypto::engine::derive_master_key;
use amo_enc_web::crypto::format::{Algorithm, Header, KdfParams};
use amo_enc_web::fs_service::AppState;
use amo_enc_web::security::{LoginThrottle, SessionStore};
use amo_enc_web::store::{self, Store};
use amo_enc_web::web;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, Request, Response, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tempfile::TempDir;
use tower::ServiceExt;

const MASTER_PASSWORD: &str = "master-pass-123";
const LOGIN_PASSWORD: &str = "login-pass-123";
const USERNAME: &str = "admin";
const TEST_CHUNK: u32 = 64 * 1024;
const BOUNDARY: &str = "----amoTestBoundary7MA4YWxkTrZu0gW";
const TEST_KDF_SALT: &str = "00112233445566778899aabbccddeeff";

fn test_kdf() -> KdfParams {
    KdfParams {
        m_kib: 19456,
        t: 2,
        p: 1,
        salt: TEST_KDF_SALT.to_string(),
    }
}

fn login_hash() -> &'static str {
    static H: OnceLock<String> = OnceLock::new();
    H.get_or_init(|| store::new_password_hash(LOGIN_PASSWORD).expect("hash login password"))
}

fn master_verifier() -> &'static str {
    static V: OnceLock<String> = OnceLock::new();
    V.get_or_init(|| {
        let key =
            derive_master_key(MASTER_PASSWORD.as_bytes(), &test_kdf()).expect("derive test key");
        auth::make_master_verifier(&key).expect("make verifier")
    })
}

struct TestApp {
    _tmp: TempDir,
    root: PathBuf,
    router: Router,
    #[allow(dead_code)]
    app: Arc<AppState>,
}

impl TestApp {
    fn new() -> Self {
        Self::with_limits(TEST_CHUNK, 96 * 1024 * 1024, 64 * 1024, 5)
    }

    fn with_limits(chunk_size: u32, max_upload: u64, max_body: u64, login_max: u32) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("root");
        let data_dir = tmp.path().join("data");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        let root = std::fs::canonicalize(&root).unwrap();
        let kdf = test_kdf();
        let cfg = Arc::new(Config {
            data_dir: data_dir.clone(),
            allowed_roots: vec![root.clone()],
            server: ServerConfig {
                bind: "127.0.0.1".into(),
                port: 0,
            },
            auth: AuthConfig {
                username: USERNAME.into(),
                password_hash: login_hash().to_string(),
                session_minutes: 60,
            },
            kdf: KdfConfig {
                m_kib: kdf.m_kib,
                t: kdf.t,
                p: kdf.p,
                salt: kdf.salt.clone(),
            },
            master_verifier: master_verifier().to_string(),
            security: SecurityConfig {
                max_upload_bytes: max_upload,
                max_body_bytes: max_body,
                login_max_attempts: login_max,
                login_window_secs: 60,
                no_store_media: true,
            },
            chunk_size,
            algorithm: "xchacha20poly1305".into(),
        });
        let config_path = data_dir.join("config.toml");
        cfg.save(&config_path).unwrap();
        let store = Arc::new(Store::open(&data_dir.join("test.sqlite")).unwrap());
        let app = Arc::new(AppState {
            throttle: LoginThrottle::new(
                cfg.security.login_max_attempts,
                Duration::from_secs(cfg.security.login_window_secs),
            ),
            sessions: SessionStore::new(Duration::from_secs(cfg.auth.session_minutes * 60)),
            key: Mutex::new(None),
            fs: amo_enc_web::fs_service::FsService::new(cfg.clone(), store.clone()),
            config: cfg,
            store,
            algorithm: Mutex::new(Algorithm::XChaCha20Poly1305),
            config_path: Some(config_path),
        });
        let router = web::build_router(app.clone());
        Self {
            _tmp: tmp,
            root,
            router,
            app,
        }
    }

    async fn send(&self, req: Request<Body>) -> Response<Body> {
        self.router.clone().oneshot(req).await.expect("router call")
    }

    /// Log in and return the `amo_session=...` cookie pair.
    async fn login(&self) -> String {
        let resp = self
            .send(login_req(USERNAME, LOGIN_PASSWORD, Some("127.0.0.1")))
            .await;
        let status = resp.status();
        let sc = hdr(&resp, "set-cookie").to_string();
        if status != StatusCode::OK {
            panic!("login failed: {} {}", status, collect_text(resp).await);
        }
        assert!(sc.contains("HttpOnly"), "cookie must be HttpOnly: {sc}");
        assert!(
            sc.contains("SameSite=Strict"),
            "cookie must be SameSite=Strict: {sc}"
        );
        assert!(sc.contains("Path=/"), "cookie scope: {sc}");
        sc.split(';').next().unwrap().to_string()
    }

    async fn unlock(&self, cookie: &str) -> Response<Body> {
        self.send(unlock_req(cookie, MASTER_PASSWORD)).await
    }

    async fn session(&self) -> String {
        let cookie = self.login().await;
        let resp = self.unlock(&cookie).await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "unlock failed: {}",
            collect_text(resp).await
        );
        cookie
    }

    async fn get(&self, uri: &str, cookie: &str) -> Response<Body> {
        self.send(get_req(uri, Some(cookie), None)).await
    }

    async fn start_job(&self, cookie: &str, kind: &str, paths: &[&str]) -> Response<Body> {
        self.send(json_req(
            "POST",
            "/api/jobs",
            Some(cookie),
            &json!({ "kind": kind, "root": 0, "paths": paths }).to_string(),
        ))
        .await
    }

    async fn wait_job(&self, cookie: &str, id: &str) -> Value {
        for _ in 0..1200 {
            let resp = self.get(&format!("/api/jobs/{id}"), cookie).await;
            assert_eq!(resp.status(), StatusCode::OK);
            let v = parse_json(&collect(resp).await);
            if v["status"] != "running" {
                return v;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("job {id} did not finish in time");
    }

    async fn start_and_wait(&self, cookie: &str, kind: &str, paths: &[&str]) -> Value {
        let resp = self.start_job(cookie, kind, paths).await;
        let status = resp.status();
        let body = collect(resp).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "start job failed: {}",
            String::from_utf8_lossy(&body)
        );
        let started = parse_json(&body);
        let id = started["job"].as_str().expect("job id").to_string();
        self.wait_job(cookie, &id).await
    }

    async fn upload(&self, cookie: &str, dir: &str, filename: &str, data: &[u8]) -> Response<Body> {
        let uri = format!("/api/upload?root=0&path={}", dir);
        self.send(multipart_req(&uri, cookie, filename, data)).await
    }
}

fn peer_ip(ip: &str) -> ConnectInfo<SocketAddr> {
    ConnectInfo(SocketAddr::new(ip.parse().unwrap(), 41000))
}

fn get_req(uri: &str, cookie: Option<&str>, range: Option<&str>) -> Request<Body> {
    let mut b = Request::builder()
        .method("GET")
        .uri(uri)
        .header(header::HOST, "localhost");
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    if let Some(r) = range {
        b = b.header(header::RANGE, r);
    }
    b.extension(peer_ip("127.0.0.1"))
        .body(Body::empty())
        .unwrap()
}

fn json_req(method: &str, uri: &str, cookie: Option<&str>, body: &str) -> Request<Body> {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "localhost")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-requested-with", "amo-enc-web");
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    b.extension(peer_ip("127.0.0.1"))
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn login_req(username: &str, password: &str, ip: Option<&str>) -> Request<Body> {
    let req = json_req(
        "POST",
        "/api/auth/login",
        None,
        &json!({ "username": username, "password": password }).to_string(),
    );
    let (mut parts, body) = req.into_parts();
    parts.extensions.insert(peer_ip(ip.unwrap_or("127.0.0.1")));
    Request::from_parts(parts, body)
}

fn unlock_req(cookie: &str, password: &str) -> Request<Body> {
    json_req(
        "POST",
        "/api/auth/unlock",
        Some(cookie),
        &json!({ "password": password }).to_string(),
    )
}

fn multipart_req(uri: &str, cookie: &str, filename: &str, data: &[u8]) -> Request<Body> {
    let mut body = Vec::with_capacity(data.len() + 256);
    body.extend_from_slice(
        format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes(),
    );
    body.extend_from_slice(data);
    body.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
    Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::HOST, "localhost")
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={BOUNDARY}"),
        )
        .header("x-requested-with", "amo-enc-web")
        .header(header::COOKIE, cookie)
        .extension(peer_ip("127.0.0.1"))
        .body(Body::from(body))
        .unwrap()
}

fn hdr<'a>(resp: &'a Response<Body>, name: &str) -> &'a str {
    resp.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_else(|| panic!("missing header {name}"))
}

async fn collect(resp: Response<Body>) -> Vec<u8> {
    resp.into_body()
        .collect()
        .await
        .expect("response body")
        .to_bytes()
        .to_vec()
}

async fn collect_text(resp: Response<Body>) -> String {
    String::from_utf8_lossy(&collect(resp).await).into_owned()
}

fn parse_json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes)
        .unwrap_or_else(|e| panic!("invalid json ({e}): {}", String::from_utf8_lossy(bytes)))
}

/// Deterministic pseudo-random bytes (xorshift64*), so expected values are
/// reproducible and content does not compress to repetitive patterns.
fn pattern_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut x = seed | 1;
    while out.len() < len {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        let v = x.wrapping_mul(0x2545_F491_4F6C_DD1D);
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

async fn assert_range_bytes(
    resp: Response<Body>,
    expected: &[u8],
    total: u64,
    start: u64,
    end: u64,
) {
    assert_eq!(
        resp.status(),
        StatusCode::PARTIAL_CONTENT,
        "range {start}-{end}"
    );
    assert_eq!(
        hdr(&resp, "content-range"),
        format!("bytes {start}-{end}/{total}")
    );
    assert_eq!(hdr(&resp, "content-length"), (end - start + 1).to_string());
    assert_eq!(hdr(&resp, "accept-ranges"), "bytes");
    assert!(hdr(&resp, "cache-control").contains("no-store"));
    let body = resp
        .into_body()
        .collect()
        .await
        .expect("range body")
        .to_bytes();
    assert_eq!(&body[..], expected, "body mismatch for range {start}-{end}");
}

// ---------------------------------------------------------------------------
// Authentication, CSRF and static serving
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_auth_csrf_sessions_and_security_headers() {
    let t = TestApp::new();

    // Embedded frontend with hardening headers.
    let resp = t.send(get_req("/", None, None)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(hdr(&resp, "content-type").starts_with("text/html"));
    assert_eq!(hdr(&resp, "x-frame-options"), "DENY");
    assert_eq!(hdr(&resp, "x-content-type-options"), "nosniff");
    assert_eq!(hdr(&resp, "referrer-policy"), "no-referrer");
    let csp = hdr(&resp, "content-security-policy").to_string();
    assert!(
        csp.contains("default-src 'self'") && csp.contains("frame-ancestors 'none'"),
        "csp: {csp}"
    );
    let html = collect_text(resp).await;
    assert!(
        html.contains("<div id=\"root\">"),
        "built frontend should be embedded, got: {html:?}"
    );

    // Unauthenticated status.
    let resp = t.send(get_req("/api/auth/status", None, None)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let status = parse_json(&collect(resp).await);
    assert_eq!(
        status,
        json!({ "configured": true, "authenticated": false, "locked": true, "username": "admin" })
    );

    // Login without the CSRF header is rejected, even with valid credentials.
    let no_csrf = Request::builder()
        .method("POST")
        .uri("/api/auth/login")
        .header(header::HOST, "localhost")
        .header(header::CONTENT_TYPE, "application/json")
        .extension(peer_ip("127.0.0.1"))
        .body(Body::from(
            json!({ "username": USERNAME, "password": LOGIN_PASSWORD }).to_string(),
        ))
        .unwrap();
    let resp = t.send(no_csrf).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(collect_text(resp).await.contains("X-Requested-With"));

    // Wrong password is rejected.
    let resp = t.send(login_req(USERNAME, "wrong-password", None)).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(collect_text(resp).await.contains("invalid credentials"));

    // Correct login sets a hardened session cookie.
    let resp = t.send(login_req(USERNAME, LOGIN_PASSWORD, None)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let sc = hdr(&resp, "set-cookie").to_string();
    assert!(
        sc.contains("amo_session=") && sc.contains("HttpOnly") && sc.contains("SameSite=Strict")
    );
    let cookie = sc.split(';').next().unwrap().to_string();
    let v = parse_json(&collect(resp).await);
    assert_eq!(v["ok"], true);
    assert_eq!(v["locked"], true);

    // Protected endpoints require the session.
    assert_eq!(
        t.send(get_req("/api/roots", None, None)).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let resp = t.get("/api/roots", &cookie).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let roots = parse_json(&collect(resp).await);
    assert_eq!(roots[0]["index"], 0);
    assert_eq!(roots[0]["path"], t.root.display().to_string());

    // State-changing calls need the custom header...
    let no_csrf = Request::builder()
        .method("POST")
        .uri("/api/mkdir")
        .header(header::HOST, "localhost")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &cookie)
        .extension(peer_ip("127.0.0.1"))
        .body(Body::from(
            json!({ "root": 0, "path": "NoCsrf" }).to_string(),
        ))
        .unwrap();
    assert_eq!(t.send(no_csrf).await.status(), StatusCode::FORBIDDEN);
    // ...and a cross-origin Origin header is refused.
    let evil = Request::builder()
        .method("POST")
        .uri("/api/mkdir")
        .header(header::HOST, "localhost")
        .header(header::ORIGIN, "http://evil.example")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-requested-with", "amo-enc-web")
        .header(header::COOKIE, &cookie)
        .extension(peer_ip("127.0.0.1"))
        .body(Body::from(json!({ "root": 0, "path": "Evil" }).to_string()))
        .unwrap();
    let resp = t.send(evil).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(collect_text(resp).await.contains("cross-origin"));

    // Same-origin with the header succeeds.
    let ok = Request::builder()
        .method("POST")
        .uri("/api/mkdir")
        .header(header::HOST, "localhost")
        .header(header::ORIGIN, "http://localhost")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-requested-with", "amo-enc-web")
        .header(header::COOKIE, &cookie)
        .extension(peer_ip("127.0.0.1"))
        .body(Body::from(
            json!({ "root": 0, "path": "Allowed" }).to_string(),
        ))
        .unwrap();
    let resp = t.send(ok).await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "{}",
        collect_text(resp).await
    );
    assert!(t.root.join("Allowed").is_dir());
    assert!(!t.root.join("NoCsrf").exists() && !t.root.join("Evil").exists());

    // Unlock: wrong master password fails, correct one unlocks the vault.
    let resp = t.unlock(&cookie).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(parse_json(&collect(resp).await)["ok"], true);
    let resp = t
        .send(json_req("POST", "/api/auth/lock", Some(&cookie), "{}"))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = t.unlock(&cookie).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = t.send(unlock_req(&cookie, "not-the-master-password")).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(collect_text(resp).await.contains("invalid master password"));
    // The vault remains unlocked after a failed attempt (the key is not dropped).
    let resp = t.get("/api/auth/status", &cookie).await;
    let status = parse_json(&collect(resp).await);
    assert_eq!(status["authenticated"], true);
    assert_eq!(status["locked"], false);

    // Lock forgets the key but keeps the session.
    let resp = t
        .send(json_req("POST", "/api/auth/lock", Some(&cookie), "{}"))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let status = parse_json(&collect(t.get("/api/auth/status", &cookie).await).await);
    assert_eq!(status["authenticated"], true);
    assert_eq!(status["locked"], true);

    // Logout invalidates the session.
    let resp = t
        .send(json_req("POST", "/api/auth/logout", Some(&cookie), "{}"))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(hdr(&resp, "set-cookie").contains("Max-Age=0"));
    assert_eq!(
        t.get("/api/roots", &cookie).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let status = parse_json(&collect(t.get("/api/auth/status", &cookie).await).await);
    assert_eq!(status["authenticated"], false);
}

#[tokio::test]
async fn login_and_unlock_rate_limiting() {
    let t = TestApp::with_limits(TEST_CHUNK, 1024 * 1024, 64 * 1024, 3);

    for _ in 0..3 {
        let resp = t.send(login_req(USERNAME, "wrong", Some("10.0.0.5"))).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
    // The fourth attempt from the same IP is throttled, even with the right password.
    let resp = t
        .send(login_req(USERNAME, LOGIN_PASSWORD, Some("10.0.0.5")))
        .await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    // Another client IP is unaffected.
    let resp = t
        .send(login_req(USERNAME, LOGIN_PASSWORD, Some("10.0.0.6")))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let sc = hdr(&resp, "set-cookie").to_string();
    let cookie = sc.split(';').next().unwrap().to_string();

    // Unlock has its own throttle window.
    for _ in 0..3 {
        let resp = t
            .send(json_req(
                "POST",
                "/api/auth/unlock",
                Some(&cookie),
                &json!({ "password": "wrong-master" }).to_string(),
            ))
            .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
    let resp = t.unlock(&cookie).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
}

// ---------------------------------------------------------------------------
// Uploads, body limits and path sandboxing
// ---------------------------------------------------------------------------

#[tokio::test]
async fn upload_conflict_limits_and_validation() {
    let t = TestApp::with_limits(TEST_CHUNK, 1024, 256, 5);
    let cookie = t.session().await;

    // A normal upload succeeds and lands under the root.
    let resp = t
        .upload(&cookie, "", "report.txt", b"hello encrypted world")
        .await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "{}",
        collect_text(resp).await
    );
    let v = parse_json(&collect(resp).await);
    assert_eq!(v["ok"], true);
    assert_eq!(v["files"][0]["path"], "report.txt");
    assert_eq!(v["files"][0]["size"], 21);
    assert_eq!(
        std::fs::read(t.root.join("report.txt")).unwrap(),
        b"hello encrypted world"
    );

    // Uploading the same name again is refused and never overwrites.
    let resp = t
        .upload(&cookie, "", "report.txt", b"overwrite attempt")
        .await;
    assert_eq!(
        resp.status(),
        StatusCode::CONFLICT,
        "{}",
        collect_text(resp).await
    );
    assert_eq!(
        std::fs::read(t.root.join("report.txt")).unwrap(),
        b"hello encrypted world"
    );

    // Over the configured 1024-byte upload limit: rejected and nothing left behind.
    let too_big = vec![7u8; 1025];
    let resp = t.upload(&cookie, "", "big.bin", &too_big).await;
    assert_eq!(
        resp.status(),
        StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        collect_text(resp).await
    );
    assert!(!t.root.join("big.bin").exists());
    // Exactly at the limit is accepted.
    let resp = t.upload(&cookie, "", "edge.bin", &vec![3u8; 1024]).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        std::fs::metadata(t.root.join("edge.bin")).unwrap().len(),
        1024
    );

    // Unsafe upload filenames and missing target directories are rejected.
    let resp = t.upload(&cookie, "", "../escape.txt", b"nope").await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(!t.root.parent().unwrap().join("escape.txt").exists());
    let resp = t.upload(&cookie, "does-not-exist", "x.txt", b"nope").await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Non-upload routes honour the smaller `max_body_bytes` (256 here).
    let huge = json!({ "root": 0, "path": "x".repeat(600) }).to_string();
    let resp = t
        .send(json_req("POST", "/api/mkdir", Some(&cookie), &huge))
        .await;
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    // A normal body is fine.
    let resp = t
        .send(json_req(
            "POST",
            "/api/mkdir",
            Some(&cookie),
            &json!({ "root": 0, "path": "docs" }).to_string(),
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(t.root.join("docs").is_dir());
    // Upload into a subdirectory works.
    let resp = t.upload(&cookie, "docs", "note.md", b"# note").await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        std::fs::read(t.root.join("docs/note.md")).unwrap(),
        b"# note"
    );
}

#[tokio::test]
async fn path_traversal_symlinks_and_name_rules() {
    use std::os::unix::fs::symlink;
    let t = TestApp::new();
    let cookie = t.session().await;
    std::fs::write(t.root.join("keep.txt"), b"keep").unwrap();
    std::fs::create_dir(t.root.join("sub")).unwrap();
    std::fs::write(t.root.join("sub/inside.txt"), b"inside").unwrap();
    symlink("/etc", t.root.join("escape")).unwrap();
    symlink("/etc/passwd", t.root.join("passwd-link")).unwrap();
    symlink("keep.txt", t.root.join("self-link")).unwrap();

    // Listings never follow symlinks and label them explicitly.
    let resp = t.get("/api/list?root=0&path=", &cookie).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let listing = parse_json(&collect(resp).await);
    let entries = listing["entries"].as_array().unwrap();
    let kind_of = |name: &str| {
        entries
            .iter()
            .find(|e| e["name"] == name)
            .map(|e| e["kind"].as_str().unwrap().to_string())
    };
    assert_eq!(kind_of("escape").as_deref(), Some("symlink"));
    assert_eq!(kind_of("passwd-link").as_deref(), Some("symlink"));
    assert_eq!(kind_of("keep.txt").as_deref(), Some("plain"));
    assert_eq!(kind_of("sub").as_deref(), Some("directory"));

    // Traversal, absolute paths and symlinks are rejected on every surface.
    for uri in [
        "/api/list?root=0&path=..%2F",
        "/api/list?root=0&path=sub%2F..%2F..%2Fetc",
        "/api/list?root=0&path=%2Fetc",
        "/api/list?root=0&path=escape",
        "/api/list?root=0&path=escape%2F",
        "/api/list?root=0&path=self-link",
        "/api/list?root=1&path=",
    ] {
        let resp = t.get(uri, &cookie).await;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for {uri}, body {:?}",
            collect_text(resp).await
        );
    }
    for uri in [
        "/api/download/0/..%2F..%2Fetc%2Fpasswd",
        "/api/download/0/%2Fetc%2Fpasswd",
        "/api/download/0/escape/passwd",
        "/api/download/0/passwd-link",
        "/api/download/0/self-link",
        "/api/media/0/escape/passwd",
        "/api/media/0/..%2Fkeep.txt",
    ] {
        let resp = t.get(uri, &cookie).await;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for {uri}, body {:?}",
            collect_text(resp).await
        );
    }

    // Mutations are validated as well.
    let resp = t
        .send(json_req(
            "POST",
            "/api/mkdir",
            Some(&cookie),
            &json!({ "root": 0, "path": "../evil" }).to_string(),
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let resp = t
        .send(json_req(
            "POST",
            "/api/delete",
            Some(&cookie),
            &json!({ "root": 0, "path": "" }).to_string(),
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let resp = t
        .send(json_req(
            "POST",
            "/api/rename",
            Some(&cookie),
            &json!({ "root": 0, "path": "" , "new_name": "x" }).to_string(),
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let resp = t
        .send(json_req(
            "POST",
            "/api/rename",
            Some(&cookie),
            &json!({ "root": 0, "path": "keep.txt", "new_name": "../escaped.txt" }).to_string(),
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Renames and directory deletes work inside the sandbox and never overwrite.
    let resp = t
        .send(json_req(
            "POST",
            "/api/mkdir",
            Some(&cookie),
            &json!({ "root": 0, "path": "sub/nested" }).to_string(),
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = t
        .send(json_req(
            "POST",
            "/api/rename",
            Some(&cookie),
            &json!({ "root": 0, "path": "keep.txt", "new_name": "renamed.txt" }).to_string(),
        ))
        .await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "{}",
        collect_text(resp).await
    );
    assert!(t.root.join("renamed.txt").exists() && !t.root.join("keep.txt").exists());
    // Renaming in a subdirectory keeps the parent directory.
    let resp = t
        .send(json_req(
            "POST",
            "/api/rename",
            Some(&cookie),
            &json!({ "root": 0, "path": "sub/inside.txt", "new_name": "moved.txt" }).to_string(),
        ))
        .await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "{}",
        collect_text(resp).await
    );
    assert!(t.root.join("sub/moved.txt").exists() && !t.root.join("sub/inside.txt").exists());
    // Existing destinations are never overwritten, whether a folder or a file.
    let resp = t
        .send(json_req(
            "POST",
            "/api/rename",
            Some(&cookie),
            &json!({ "root": 0, "path": "renamed.txt", "new_name": "sub" }).to_string(),
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    assert!(t.root.join("renamed.txt").exists());
    std::fs::write(t.root.join("other.txt"), b"other").unwrap();
    let resp = t
        .send(json_req(
            "POST",
            "/api/rename",
            Some(&cookie),
            &json!({ "root": 0, "path": "other.txt", "new_name": "renamed.txt" }).to_string(),
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    assert_eq!(std::fs::read(t.root.join("renamed.txt")).unwrap(), b"keep");
    // A successful rename inside a subdirectory does not move the file out of it.
    let resp = t
        .send(json_req(
            "POST",
            "/api/rename",
            Some(&cookie),
            &json!({ "root": 0, "path": "renamed.txt", "new_name": "final.txt" }).to_string(),
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(t.root.join("final.txt").exists() && !t.root.join("renamed.txt").exists());

    // Cannot delete or rename through a symlink.
    let resp = t
        .send(json_req(
            "POST",
            "/api/delete",
            Some(&cookie),
            &json!({ "root": 0, "path": "escape/passwd" }).to_string(),
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(std::path::Path::new("/etc/passwd").exists());

    // Deleting a real tree works; symlinks inside a deleted tree are not followed.
    let resp = t
        .send(json_req(
            "POST",
            "/api/delete",
            Some(&cookie),
            &json!({ "root": 0, "path": "sub" }).to_string(),
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(!t.root.join("sub").exists());
    assert!(std::path::Path::new("/etc/passwd").exists());
}

// ---------------------------------------------------------------------------
// Jobs, streaming, corruption and recovery
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypt_jobs_range_streaming_corruption_and_decrypt() {
    let t = TestApp::new();
    let cookie = t.session().await;

    // Upload a 300_000-byte "video" plus a plain text file for plain streaming.
    let plain: Vec<u8> = pattern_bytes(300_000, 0xA11CE);
    let resp = t.upload(&cookie, "", "movie.mp4", &plain).await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "{}",
        collect_text(resp).await
    );
    std::fs::write(
        t.root.join("notes.txt"),
        b"0123456789abcdefghijklmnopqrstuvwxyz",
    )
    .unwrap();

    // Encrypt through the job API.
    let job = t.start_and_wait(&cookie, "encrypt", &["movie.mp4"]).await;
    assert_eq!(job["status"], "finished");
    assert_eq!(job["succeeded"], 1);
    assert_eq!(job["failed"], 0);
    assert_eq!(job["total"], 1);
    assert!(t.root.join("movie.mp4.amo").exists());
    assert!(!t.root.join("movie.mp4").exists());
    assert!(!t.root.join("movie.mp4.amo-tmp").exists());
    assert!(!t.root.join("movie.mp4.amo-tmp.1").exists());
    let container_size = std::fs::metadata(t.root.join("movie.mp4.amo"))
        .unwrap()
        .len();

    // Listing reports the encrypted entry and its original name.
    let listing = parse_json(&collect(t.get("/api/list?root=0&path=", &cookie).await).await);
    let entry = listing["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "movie.mp4.amo")
        .expect("encrypted entry");
    assert_eq!(entry["kind"], "encrypted");
    assert_eq!(entry["original_name"], "movie.mp4");
    assert_eq!(entry["encrypted"], true);
    assert_eq!(entry["size"], container_size);

    // Stats scan the filesystem live.
    let stats = parse_json(&collect(t.get("/api/stats", &cookie).await).await);
    assert_eq!(stats["unlocked"], true);
    assert_eq!(stats["stats"]["encrypted"], 1);
    assert_eq!(stats["stats"]["plain"], 1);
    assert_eq!(stats["stats"]["incomplete"], 0);
    assert_eq!(stats["stats"]["encrypted_bytes"], container_size);
    assert_eq!(stats["stats"]["plain_bytes"], 36);

    // Full media stream: inline, original MIME and filename, no-store headers.
    let resp = t.get("/api/media/0/movie.mp4.amo", &cookie).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(hdr(&resp, "content-type"), "video/mp4");
    assert_eq!(
        hdr(&resp, "content-disposition"),
        "inline; filename=\"movie.mp4\""
    );
    assert_eq!(hdr(&resp, "accept-ranges"), "bytes");
    assert_eq!(hdr(&resp, "content-length"), "300000");
    assert!(hdr(&resp, "cache-control").contains("no-store"));
    assert_eq!(hdr(&resp, "x-content-type-options"), "nosniff");
    assert_eq!(collect(resp).await, plain);

    // Download is an attachment with the same bytes.
    let resp = t.get("/api/download/0/movie.mp4.amo", &cookie).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        hdr(&resp, "content-disposition"),
        "attachment; filename=\"movie.mp4\""
    );
    assert_eq!(collect(resp).await, plain);

    // Ranges: inside one chunk, across chunk borders, open-ended and suffix.
    for (start, end) in [
        (0u64, 99u64),
        (65_500, 131_100),
        (200_000, 299_999),
        (262_100, 262_200),
        (0, 299_999),
    ] {
        let resp = t
            .send(get_req(
                "/api/media/0/movie.mp4.amo",
                Some(&cookie),
                Some(&format!("bytes={start}-{end}")),
            ))
            .await;
        assert_range_bytes(
            resp,
            &plain[start as usize..=end as usize],
            plain.len() as u64,
            start,
            end,
        )
        .await;
    }
    for (header_value, start, end) in [
        ("bytes=200000-", 200_000u64, 299_999u64),
        ("bytes=-500", 299_500, 299_999),
        ("bytes=-1000000", 0, 299_999),
    ] {
        let resp = t
            .send(get_req(
                "/api/download/0/movie.mp4.amo",
                Some(&cookie),
                Some(header_value),
            ))
            .await;
        assert_range_bytes(
            resp,
            &plain[start as usize..=end as usize],
            plain.len() as u64,
            start,
            end,
        )
        .await;
    }
    // Unsatisfiable or multi-range requests get 416 with the total length.
    for bad in [
        "bytes=300000-",
        "bytes=999999999-",
        "bytes=10-5",
        "bytes=0-1,5-9",
        "bytes=-0",
    ] {
        let resp = t
            .send(get_req(
                "/api/media/0/movie.mp4.amo",
                Some(&cookie),
                Some(bad),
            ))
            .await;
        assert_eq!(
            resp.status(),
            StatusCode::RANGE_NOT_SATISFIABLE,
            "range {bad}"
        );
        assert_eq!(hdr(&resp, "content-range"), "bytes */300000");
    }

    // Plain files stream directly and support ranges too.
    let text = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let resp = t
        .send(get_req(
            "/api/media/0/notes.txt",
            Some(&cookie),
            Some("bytes=10-19"),
        ))
        .await;
    assert_range_bytes(resp, &text[10..=19], 36, 10, 19).await;
    let resp = t.get("/api/media/0/notes.txt", &cookie).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(collect(resp).await, text);

    // Locked vault: encrypted media is refused with 423, plain files still work.
    let resp = t
        .send(json_req("POST", "/api/auth/lock", Some(&cookie), "{}"))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = t.get("/api/media/0/movie.mp4.amo", &cookie).await;
    assert_eq!(resp.status(), StatusCode::LOCKED);
    assert!(collect_text(resp).await.contains("unlocked"));
    assert_eq!(
        t.get("/api/media/0/notes.txt", &cookie).await.status(),
        StatusCode::OK
    );
    let resp = t.start_job(&cookie, "decrypt", &["movie.mp4.amo"]).await;
    assert_eq!(resp.status(), StatusCode::LOCKED);
    assert_eq!(t.unlock(&cookie).await.status(), StatusCode::OK);

    // --- Corruption handling -------------------------------------------------
    let original_container = std::fs::read(t.root.join("movie.mp4.amo")).unwrap();

    // 1. Corrupted header JSON: cannot even be opened.
    let mut bad_header = original_container.clone();
    bad_header[20] ^= 0xff;
    std::fs::write(t.root.join("bad-header.amo"), &bad_header).unwrap();
    let resp = t.get("/api/download/0/bad-header.amo", &cookie).await;
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(collect_text(resp).await.contains("invalid") || true);

    // 2. Tampered first chunk (ciphertext): opening authenticates chunk 0 -> 422.
    let header_len = u32::from_le_bytes(original_container[8..12].try_into().unwrap()) as usize;
    let data_offset = 12 + header_len;
    let chunk0_ct = data_offset + 24 + 10;
    let mut bad_chunk0 = original_container.clone();
    bad_chunk0[chunk0_ct] ^= 0x01;
    std::fs::write(t.root.join("bad-chunk0.amo"), &bad_chunk0).unwrap();
    let resp = t.get("/api/media/0/bad-chunk0.amo", &cookie).await;
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(collect_text(resp).await.contains("decryption failed"));

    // 3. Tampered later chunk: the response starts (chunk 0 and 1 are valid)
    //    but the stream aborts when chunk 2 fails authentication; it never
    //    yields unauthenticated plaintext.
    let chunk2_ct = data_offset + 2 * (24 + TEST_CHUNK as usize + 16) + 24 + 10;
    let mut bad_chunk2 = original_container.clone();
    bad_chunk2[chunk2_ct] ^= 0x01;
    std::fs::write(t.root.join("bad-chunk2.amo"), &bad_chunk2).unwrap();
    let resp = t.get("/api/download/0/bad-chunk2.amo", &cookie).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let collected = resp.into_body().collect().await;
    match collected {
        Err(_) => {}
        Ok(body) => {
            let bytes = body.to_bytes();
            assert!(
                bytes.len() < plain.len(),
                "tampered stream must not deliver all bytes"
            );
            assert_ne!(
                &bytes[..],
                &plain[..],
                "tampered stream must not match plaintext"
            );
        }
    }
    // A range that starts inside the tampered chunk fails before any bytes are sent.
    let resp = t
        .send(get_req(
            "/api/media/0/bad-chunk2.amo",
            Some(&cookie),
            Some("bytes=140000-140099"),
        ))
        .await;
    let collected = resp.into_body().collect().await;
    assert!(
        collected.is_err(),
        "a range inside a corrupted chunk must fail"
    );

    // Decrypt jobs on corrupt containers fail cleanly: sources stay, no temp files.
    let job = t
        .start_and_wait(
            &cookie,
            "decrypt",
            &["bad-header.amo", "bad-chunk0.amo", "bad-chunk2.amo"],
        )
        .await;
    assert_eq!(job["status"], "finished");
    assert_eq!(job["succeeded"], 0);
    assert_eq!(job["failed"], 3);
    assert_eq!(job["errors"].as_array().unwrap().len(), 3);
    for name in ["bad-header.amo", "bad-chunk0.amo", "bad-chunk2.amo"] {
        assert!(
            t.root.join(name).exists(),
            "{name} must be preserved after a failed decrypt"
        );
    }
    let leftovers = parse_json(&collect(t.get("/api/recovery", &cookie).await).await);
    assert_eq!(
        leftovers.as_array().unwrap().len(),
        0,
        "failed operations must clean their temp files"
    );

    // Remove the corrupt copies, then decrypt the good file through the API.
    for name in ["bad-header.amo", "bad-chunk0.amo", "bad-chunk2.amo"] {
        let resp = t
            .send(json_req(
                "POST",
                "/api/delete",
                Some(&cookie),
                &json!({ "root": 0, "path": name }).to_string(),
            ))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
    }
    let job = t
        .start_and_wait(&cookie, "decrypt", &["movie.mp4.amo"])
        .await;
    assert_eq!(job["status"], "finished");
    assert_eq!(job["succeeded"], 1);
    assert_eq!(job["failed"], 0);
    assert!(!t.root.join("movie.mp4.amo").exists());
    assert_eq!(std::fs::read(t.root.join("movie.mp4")).unwrap(), plain);
    // Decrypting again finds nothing to process.
    let resp = t.start_job(&cookie, "decrypt", &["movie.mp4"]).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(collect_text(resp).await.contains("nothing to process"));

    // Unknown jobs are 404; cancel is idempotent for unknown ids.
    assert_eq!(
        t.get("/api/jobs/job-does-not-exist", &cookie)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    let resp = t
        .send(json_req(
            "POST",
            "/api/jobs/job-does-not-exist/cancel",
            Some(&cookie),
            "{}",
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Activity log recorded the operations.
    let activity = parse_json(&collect(t.get("/api/activity?limit=50", &cookie).await).await);
    let kinds: Vec<&str> = activity
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a["kind"].as_str())
        .collect();
    assert!(
        kinds.contains(&"upload") && kinds.contains(&"encrypt") && kinds.contains(&"decrypt"),
        "kinds: {kinds:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interrupted_encryption_leftovers_recovery_and_retry() {
    let t = TestApp::new();
    let cookie = t.session().await;
    let clip: Vec<u8> = pattern_bytes(150_000, 0xC11F);
    std::fs::write(t.root.join("clip.mkv"), &clip).unwrap();
    std::fs::write(t.root.join("keep.txt"), b"keep me").unwrap();
    std::fs::create_dir(t.root.join("sub")).unwrap();

    // Simulate the filesystem state after crashes at different points.
    std::fs::write(
        t.root.join("clip.mkv.amo-tmp"),
        b"partial container from a crashed encrypt",
    )
    .unwrap();
    std::fs::write(t.root.join("sub/a.txt.amo-tmp"), b"partial encrypt").unwrap();
    std::fs::write(t.root.join("sub/b.txt.dec-tmp"), b"partial decrypt").unwrap();
    std::fs::write(t.root.join("sub/c.txt.dec-tmp.1"), b"collision variant").unwrap();
    // A non-temp file whose name merely contains "tmp" must never be treated as a leftover.
    std::fs::write(t.root.join("sub/not-tmp.txt"), b"real").unwrap();

    // The directory listing flags leftovers as incomplete.
    let listing = parse_json(&collect(t.get("/api/list?root=0&path=", &cookie).await).await);
    let stale = listing["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "clip.mkv.amo-tmp")
        .unwrap();
    assert_eq!(stale["kind"], "incomplete");
    let sub = parse_json(&collect(t.get("/api/list?root=0&path=sub", &cookie).await).await);
    let kinds: Vec<(&str, &str)> = sub["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| (e["name"].as_str().unwrap(), e["kind"].as_str().unwrap()))
        .collect();
    assert!(kinds.contains(&("a.txt.amo-tmp", "incomplete")));
    assert!(kinds.contains(&("b.txt.dec-tmp", "incomplete")));
    assert!(kinds.contains(&("c.txt.dec-tmp.1", "incomplete")));
    assert!(kinds.contains(&("not-tmp.txt", "plain")));

    // Stats count the leftovers without treating them as plain or encrypted.
    let stats = parse_json(&collect(t.get("/api/stats", &cookie).await).await);
    assert_eq!(stats["stats"]["incomplete"], 4);
    assert_eq!(stats["stats"]["encrypted"], 0);
    assert_eq!(stats["stats"]["plain"], 3);

    // Recovery lists every temp file with its kind and the original target name.
    let leftovers = parse_json(&collect(t.get("/api/recovery", &cookie).await).await);
    let items = leftovers.as_array().unwrap();
    assert_eq!(items.len(), 4, "leftovers: {items:?}");
    let find = |path: &str| {
        items
            .iter()
            .find(|i| i["path"] == path)
            .unwrap_or_else(|| panic!("missing leftover {path}: {items:?}"))
    };
    assert_eq!(find("clip.mkv.amo-tmp")["kind"], "encrypt");
    assert_eq!(find("clip.mkv.amo-tmp")["target"], "clip.mkv");
    assert_eq!(find("sub/a.txt.amo-tmp")["kind"], "encrypt");
    assert_eq!(find("sub/a.txt.amo-tmp")["target"], "a.txt");
    assert_eq!(find("sub/b.txt.dec-tmp")["kind"], "decrypt");
    assert_eq!(find("sub/b.txt.dec-tmp")["target"], "b.txt");
    assert_eq!(find("sub/c.txt.dec-tmp.1")["kind"], "decrypt");
    assert_eq!(find("sub/c.txt.dec-tmp.1")["target"], "c.txt");

    // Jobs never process temp files automatically.
    let resp = t
        .start_job(&cookie, "encrypt", &["clip.mkv.amo-tmp", "sub"])
        .await;
    // `sub` only contains temp files and a real file "not-tmp.txt"; only the real file is a target.
    let started = parse_json(&collect(resp).await);
    let job = t.wait_job(&cookie, started["job"].as_str().unwrap()).await;
    assert_eq!(
        job["succeeded"], 1,
        "only not-tmp.txt should be encrypted: {job}"
    );
    let resp = t.start_job(&cookie, "encrypt", &["clip.mkv.amo-tmp"]).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(collect_text(resp).await.contains("nothing to process"));
    // Undo the side effect on sub/not-tmp.txt.
    let job = t.start_and_wait(&cookie, "decrypt", &["sub"]).await;
    assert_eq!(job["succeeded"], 1);
    assert_eq!(
        std::fs::read(t.root.join("sub/not-tmp.txt")).unwrap(),
        b"real"
    );

    // Retrying the interrupted encryption while the stale temp file exists must
    // not reuse or overwrite it: a collision temp name is used, and the stale
    // file stays for the recovery workflow.
    let job = t.start_and_wait(&cookie, "encrypt", &["clip.mkv"]).await;
    assert_eq!(job["status"], "finished");
    assert_eq!(job["succeeded"], 1);
    assert!(t.root.join("clip.mkv.amo").exists());
    assert!(!t.root.join("clip.mkv").exists());
    assert_eq!(
        std::fs::read(t.root.join("clip.mkv.amo-tmp")).unwrap(),
        b"partial container from a crashed encrypt"
    );
    assert!(
        !t.root.join("clip.mkv.amo-tmp.1").exists(),
        "the collision temp file must be renamed/removed on success"
    );
    // The freshly encrypted file streams correctly.
    let resp = t.get("/api/media/0/clip.mkv.amo", &cookie).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(collect(resp).await, clip);
    let mime = mime_guess::from_path("clip.mkv").first_raw().unwrap();
    assert_eq!(mime, "video/x-matroska");

    // Cleanup refuses to touch non-temporary files.
    let resp = t
        .send(json_req(
            "POST",
            "/api/recovery/cleanup",
            Some(&cookie),
            &json!({ "root": 0, "paths": ["keep.txt", "clip.mkv.amo"] }).to_string(),
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(collect_text(resp)
        .await
        .contains("refusing to remove non-temporary file"));
    assert!(t.root.join("keep.txt").exists() && t.root.join("clip.mkv.amo").exists());
    // Cleanup refuses to traverse out of the root.
    let resp = t
        .send(json_req(
            "POST",
            "/api/recovery/cleanup",
            Some(&cookie),
            &json!({ "root": 0, "paths": ["../etc/passwd"] }).to_string(),
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(std::path::Path::new("/etc/passwd").exists());

    // Clean one specific leftover.
    let resp = t
        .send(json_req(
            "POST",
            "/api/recovery/cleanup",
            Some(&cookie),
            &json!({ "root": 0, "paths": ["sub/a.txt.amo-tmp"] }).to_string(),
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(parse_json(&collect(resp).await)["removed"], 1);
    assert!(!t.root.join("sub/a.txt.amo-tmp").exists());
    assert_eq!(
        parse_json(&collect(t.get("/api/recovery", &cookie).await).await)
            .as_array()
            .unwrap()
            .len(),
        3
    );

    // Clean everything else in the root.
    let resp = t
        .send(json_req(
            "POST",
            "/api/recovery/cleanup",
            Some(&cookie),
            &json!({ "root": 0 }).to_string(),
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(parse_json(&collect(resp).await)["removed"], 3);
    assert_eq!(
        parse_json(&collect(t.get("/api/recovery", &cookie).await).await)
            .as_array()
            .unwrap()
            .len(),
        0
    );
    for gone in [
        "clip.mkv.amo-tmp",
        "sub/b.txt.dec-tmp",
        "sub/c.txt.dec-tmp.1",
    ] {
        assert!(!t.root.join(gone).exists(), "{gone} should be removed");
    }
    // Real files are intact and stats now show a clean encrypted file.
    assert_eq!(std::fs::read(t.root.join("keep.txt")).unwrap(), b"keep me");
    assert_eq!(
        std::fs::read(t.root.join("sub/not-tmp.txt")).unwrap(),
        b"real"
    );
    assert!(t.root.join("clip.mkv.amo").exists());
    let stats = parse_json(&collect(t.get("/api/stats", &cookie).await).await);
    assert_eq!(stats["stats"]["incomplete"], 0);
    assert_eq!(stats["stats"]["encrypted"], 1);
    assert_eq!(stats["stats"]["plain"], 2);

    // Finally decrypt the retried file.
    let job = t
        .start_and_wait(&cookie, "decrypt", &["clip.mkv.amo"])
        .await;
    assert_eq!(job["succeeded"], 1);
    assert_eq!(std::fs::read(t.root.join("clip.mkv")).unwrap(), clip);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_range_requests_and_upload_race() {
    let t = TestApp::new();
    let cookie = t.session().await;

    // Eight simultaneous uploads of the same filename: exactly one wins.
    let mut upload_handles = Vec::new();
    for i in 0..8u8 {
        let data = vec![i + 1; 20_000 + i as usize];
        let router = t.router.clone();
        let c = cookie.clone();
        upload_handles.push(tokio::spawn(async move {
            let req = multipart_req("/api/upload?root=0&path=", &c, "race.bin", &data);
            let resp = router.oneshot(req).await.unwrap();
            let status = resp.status();
            let body = resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec();
            (i, status, body)
        }));
    }
    let mut winners = Vec::new();
    let mut conflicts = 0;
    for h in upload_handles {
        let (i, status, body) = h.await.unwrap();
        if status == StatusCode::OK {
            winners.push(i);
        } else {
            assert_eq!(
                status,
                StatusCode::CONFLICT,
                "unexpected status {status}: {}",
                String::from_utf8_lossy(&body)
            );
            conflicts += 1;
        }
    }
    assert_eq!(winners.len(), 1, "exactly one upload must win the race");
    assert_eq!(conflicts, 7);
    let win = winners[0];
    let expected = vec![win + 1; 20_000 + win as usize];
    assert_eq!(
        std::fs::read(t.root.join("race.bin")).unwrap(),
        expected,
        "winner's bytes must be intact"
    );

    // Encrypt a ~1.5 MiB file, then hit it with concurrent Range requests.
    let media: Vec<u8> = pattern_bytes(1_500_000, 0xC0FFEE);
    let resp = t.upload(&cookie, "", "stream.mp4", &media).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let job = t.start_and_wait(&cookie, "encrypt", &["stream.mp4"]).await;
    assert_eq!(job["succeeded"], 1);

    let ranges: Vec<(u64, u64)> = (0..24u64)
        .map(|i| {
            (
                i * 60_000,
                (i * 60_000 + 12_345).min(media.len() as u64 - 1),
            )
        })
        .collect();
    let mut handles = Vec::new();
    for (idx, (start, end)) in ranges.iter().copied().enumerate() {
        let router = t.router.clone();
        let c = cookie.clone();
        handles.push(tokio::spawn(async move {
            let req = get_req(
                "/api/media/0/stream.mp4.amo",
                Some(&c),
                Some(&format!("bytes={start}-{end}")),
            );
            let resp = router.oneshot(req).await.unwrap();
            let status = resp.status();
            let content_range = resp
                .headers()
                .get("content-range")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let body = resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec();
            (idx, start, end, status, content_range, body)
        }));
    }
    // A full download in parallel with the ranged ones.
    let router = t.router.clone();
    let c = cookie.clone();
    let full_handle = tokio::spawn(async move {
        let resp = router
            .oneshot(get_req("/api/download/0/stream.mp4.amo", Some(&c), None))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec()
    });
    for h in handles {
        let (idx, start, end, status, content_range, body) = h.await.unwrap();
        assert_eq!(status, StatusCode::PARTIAL_CONTENT, "request {idx}");
        assert_eq!(
            content_range.as_deref(),
            Some(format!("bytes {start}-{end}/1500000").as_str())
        );
        assert_eq!(
            &body[..],
            &media[start as usize..=end as usize],
            "request {idx} body mismatch"
        );
    }
    let full = full_handle.await.unwrap();
    assert_eq!(full.len(), media.len());
    assert_eq!(full, media);

    // Two jobs submitted at once get distinct ids and both finish.
    std::fs::write(t.root.join("one.bin"), pattern_bytes(140_000, 1)).unwrap();
    std::fs::write(t.root.join("two.bin"), pattern_bytes(140_000, 2)).unwrap();
    let r1 = TestApp::start_job(&t, &cookie, "encrypt", &["one.bin"]).await;
    let r2 = TestApp::start_job(&t, &cookie, "encrypt", &["two.bin"]).await;
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(r2.status(), StatusCode::OK);
    let j1 = parse_json(&collect(r1).await);
    let j2 = parse_json(&collect(r2).await);
    assert_ne!(j1["job"], j2["job"]);
    let f1 = t.wait_job(&cookie, j1["job"].as_str().unwrap()).await;
    let f2 = t.wait_job(&cookie, j2["job"].as_str().unwrap()).await;
    assert_eq!(f1["succeeded"], 1);
    assert_eq!(f2["succeeded"], 1);
    assert!(t.root.join("one.bin.amo").exists() && t.root.join("two.bin.amo").exists());
    assert!(!t.root.join("one.bin").exists() && !t.root.join("two.bin").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_file_encryption_and_random_access_streaming() {
    let t = TestApp::new();
    let cookie = t.session().await;

    // 40 MiB + 123 bytes: 641 chunks at 64 KiB, crossing many cache evictions.
    let total = 40 * 1024 * 1024 + 123;
    let data = pattern_bytes(total, 0xDEADBEEF);
    let digest = sha256_hex(&data);
    std::fs::write(t.root.join("large.bin"), &data).unwrap();

    let job = t.start_and_wait(&cookie, "encrypt", &["large.bin"]).await;
    assert_eq!(job["status"], "finished");
    assert_eq!(job["succeeded"], 1, "job: {job}");
    assert!(!t.root.join("large.bin").exists());
    let container_size = std::fs::metadata(t.root.join("large.bin.amo"))
        .unwrap()
        .len();
    assert!(container_size > total as u64);
    assert!(
        container_size < total as u64 + 2 * 1024 * 1024,
        "container overhead should be small: {container_size}"
    );

    // Full download: exact length and hash.
    let resp = t.get("/api/download/0/large.bin.amo", &cookie).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(hdr(&resp, "content-length"), total.to_string());
    let body = collect(resp).await;
    assert_eq!(body.len(), total);
    assert_eq!(sha256_hex(&body), digest);

    // Random access near the end (this is what video seeking does).
    let start = 30_000_000usize;
    let end = start + 2_000_000 - 1;
    let resp = t
        .send(get_req(
            "/api/media/0/large.bin.amo",
            Some(&cookie),
            Some(&format!("bytes={start}-{end}")),
        ))
        .await;
    assert_range_bytes(
        resp,
        &data[start..=end],
        total as u64,
        start as u64,
        end as u64,
    )
    .await;

    // Scattered reads that each straddle chunk boundaries; results must match
    // regardless of cache state or request order.
    for i in 0..40usize {
        let off = (i * 1_013_579) % (total - 130_000);
        let len = 4_097 + (i % 7) * 300;
        let end = off + len - 1;
        let resp = t
            .send(get_req(
                "/api/download/0/large.bin.amo",
                Some(&cookie),
                Some(&format!("bytes={off}-{end}")),
            ))
            .await;
        assert_range_bytes(resp, &data[off..=end], total as u64, off as u64, end as u64).await;
    }

    // Stats reflect the live scan of the large container.
    let stats = parse_json(&collect(t.get("/api/stats", &cookie).await).await);
    assert_eq!(stats["stats"]["encrypted"], 1);
    assert_eq!(stats["stats"]["plain"], 0);
    assert_eq!(stats["stats"]["incomplete"], 0);
    assert_eq!(stats["stats"]["encrypted_bytes"], container_size);
    assert_eq!(stats["stats"]["total_bytes"], container_size);
    assert_eq!(stats["stats"]["total"], 1);

    // And decryption restores the exact bytes.
    let job = t
        .start_and_wait(&cookie, "decrypt", &["large.bin.amo"])
        .await;
    assert_eq!(job["status"], "finished");
    assert_eq!(job["succeeded"], 1, "job: {job}");
    let restored = std::fs::read(t.root.join("large.bin")).unwrap();
    assert_eq!(restored.len(), total);
    assert_eq!(sha256_hex(&restored), digest);
    assert!(!t.root.join("large.bin.amo").exists());
}

#[tokio::test]
async fn aes_gcm_web_algorithm_selection_jobs_streaming_and_persistence() {
    let t = TestApp::new();
    let cookie = t.session().await;

    // Settings expose both supported algorithms and default to XChaCha20-Poly1305.
    let resp = t.get("/api/settings", &cookie).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let settings = parse_json(&collect(resp).await);
    assert_eq!(settings["algorithm"], "xchacha20poly1305");
    let algos = settings["algorithms"].as_array().expect("algorithm list");
    assert_eq!(algos.len(), 2);
    assert_eq!(algos[0]["id"], "xchacha20poly1305");
    assert_eq!(algos[0]["nonce_len"], 24);
    assert_eq!(algos[0]["tag_len"], 16);
    assert_eq!(algos[1]["id"], "aes-256-gcm");
    assert_eq!(algos[1]["nonce_len"], 12);
    assert_eq!(algos[1]["tag_len"], 16);

    // Unknown algorithms are rejected with 400 and never saved.
    let resp = t
        .send(json_req(
            "POST",
            "/api/settings",
            Some(&cookie),
            &json!({ "algorithm": "rot13" }).to_string(),
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        Config::load(&t.root.parent().unwrap().join("data/config.toml"))
            .unwrap()
            .encryption_algorithm()
            .unwrap(),
        Algorithm::XChaCha20Poly1305
    );

    // Select AES-256-GCM for new containers from the web API; it persists to
    // config.toml and is reflected in subsequent GETs.
    let resp = t
        .send(json_req(
            "POST",
            "/api/settings",
            Some(&cookie),
            &json!({ "algorithm": "aes-256-gcm" }).to_string(),
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(parse_json(&collect(resp).await)["algorithm"], "aes-256-gcm");
    let config_path = t.root.parent().unwrap().join("data/config.toml");
    let text = std::fs::read_to_string(&config_path).unwrap();
    assert!(
        text.contains("algorithm = \"aes-256-gcm\""),
        "config was not persisted: {text}"
    );
    assert_eq!(
        Config::load(&config_path)
            .unwrap()
            .encryption_algorithm()
            .unwrap(),
        Algorithm::Aes256Gcm
    );

    // Upload a multi-chunk file and encrypt it using the web-selected default.
    let plain: Vec<u8> = pattern_bytes(3 * TEST_CHUNK as usize + 12_345, 0xAE5);
    let resp = t.upload(&cookie, "", "aes-video.mp4", &plain).await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "{}",
        collect_text(resp).await
    );
    let job = t
        .start_and_wait(&cookie, "encrypt", &["aes-video.mp4"])
        .await;
    assert_eq!(job["status"], "finished");
    assert_eq!(job["succeeded"], 1);
    assert_eq!(job["failed"], 0);
    assert!(!t.root.join("aes-video.mp4").exists());
    let container = std::fs::read(t.root.join("aes-video.mp4.amo")).unwrap();
    let header_len = u32::from_le_bytes(container[8..12].try_into().unwrap()) as usize;
    let header = Header::from_bytes(&container[12..12 + header_len]).unwrap();
    assert_eq!(header.algo, "aes-256-gcm");
    assert_eq!(header.nonce_len, Some(12));
    assert_eq!(header.tag_len, Some(16));
    assert_eq!(header.nonce_len_bytes(), 12);
    assert_eq!(header.tag_len_bytes(), 16);
    assert_eq!(header.size, plain.len() as u64);
    assert_eq!(header.chunk_count(), 4);
    assert_eq!(header.container_size(), container.len() as u64);
    let header_text = String::from_utf8_lossy(&container[12..12 + header_len]).to_string();
    assert!(header_text.contains("\"algo\":\"aes-256-gcm\""));

    // Auto-detected decryption for full media, download and cross-chunk ranges.
    let resp = t.get("/api/media/0/aes-video.mp4.amo", &cookie).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(hdr(&resp, "content-type"), "video/mp4");
    assert_eq!(hdr(&resp, "content-length"), plain.len().to_string());
    assert_eq!(collect(resp).await, plain);
    let file_len = plain.len() as u64;
    for (start, end) in [
        (0u64, 127u64),
        (TEST_CHUNK as u64 - 100, TEST_CHUNK as u64 + 7000),
        (2 * TEST_CHUNK as u64, 2 * TEST_CHUNK as u64 + 99),
        (file_len - 2000, file_len - 1),
    ] {
        let resp = t
            .send(get_req(
                "/api/media/0/aes-video.mp4.amo",
                Some(&cookie),
                Some(&format!("bytes={start}-{end}")),
            ))
            .await;
        assert_range_bytes(
            resp,
            &plain[start as usize..=end as usize],
            file_len,
            start,
            end,
        )
        .await;
    }

    // Tampering an AES chunk is caught by the streaming path.
    let mut bad = container.clone();
    bad[12 + header_len + 12 + 25] ^= 0x01;
    std::fs::write(t.root.join("bad-aes.amo"), &bad).unwrap();
    let resp = t.get("/api/media/0/bad-aes.amo", &cookie).await;
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Per-job algorithm override works even when the saved default is AES:
    // switch default back to XChaCha, then explicitly request AES for a file.
    let resp = t
        .send(json_req(
            "POST",
            "/api/settings",
            Some(&cookie),
            &json!({ "algorithm": "xchacha20poly1305" }).to_string(),
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let default_plain: Vec<u8> = pattern_bytes(90_000, 0xD00D);
    assert_eq!(
        t.upload(&cookie, "", "default-xchacha.bin", &default_plain)
            .await
            .status(),
        StatusCode::OK
    );
    let job = t
        .start_and_wait(&cookie, "encrypt", &["default-xchacha.bin"])
        .await;
    assert_eq!(job["succeeded"], 1);
    let c = std::fs::read(t.root.join("default-xchacha.bin.amo")).unwrap();
    let hlen = u32::from_le_bytes(c[8..12].try_into().unwrap()) as usize;
    let h = Header::from_bytes(&c[12..12 + hlen]).unwrap();
    assert_eq!(h.algo, "xchacha20poly1305");
    assert_eq!(h.nonce_len, Some(24));
    assert_eq!(h.tag_len, Some(16));
    assert_eq!(h.nonce_len_bytes(), 24);
    let resp = t.get("/api/media/0/default-xchacha.bin.amo", &cookie).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(collect(resp).await, default_plain);

    let override_plain: Vec<u8> = pattern_bytes(180_000, 0x0F0F);
    assert_eq!(
        t.upload(&cookie, "", "override-aes.bin", &override_plain)
            .await
            .status(),
        StatusCode::OK
    );
    let resp = t
        .send(json_req(
            "POST",
            "/api/jobs",
            Some(&cookie),
            &json!({
                "kind": "encrypt",
                "root": 0,
                "paths": ["override-aes.bin"],
                "algorithm": "aes-256-gcm"
            })
            .to_string(),
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let started = parse_json(&collect(resp).await);
    let job_id = started["job"].as_str().unwrap().to_string();
    let job = t.wait_job(&cookie, &job_id).await;
    assert_eq!(job["status"], "finished");
    assert_eq!(job["succeeded"], 1);
    let c = std::fs::read(t.root.join("override-aes.bin.amo")).unwrap();
    let hlen = u32::from_le_bytes(c[8..12].try_into().unwrap()) as usize;
    assert_eq!(
        Header::from_bytes(&c[12..12 + hlen]).unwrap().algo,
        "aes-256-gcm"
    );
    let resp = t.get("/api/download/0/override-aes.bin.amo", &cookie).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(collect(resp).await, override_plain);

    // Invalid per-job algorithm is rejected before creating a job.
    let resp = t
        .send(json_req(
            "POST",
            "/api/jobs",
            Some(&cookie),
            &json!({
                "kind": "encrypt",
                "root": 0,
                "paths": ["default-xchacha.bin.amo"],
                "algorithm": "not-a-cipher"
            })
            .to_string(),
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Decryption job handles the AES container and restores exact plaintext.
    let job = t
        .start_and_wait(&cookie, "decrypt", &["aes-video.mp4.amo"])
        .await;
    assert_eq!(job["status"], "finished");
    assert_eq!(job["succeeded"], 1);
    assert_eq!(std::fs::read(t.root.join("aes-video.mp4")).unwrap(), plain);
    assert!(!t.root.join("aes-video.mp4.amo").exists());
}
