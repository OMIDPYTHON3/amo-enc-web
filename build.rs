use std::path::Path;

/// The real frontend is compiled into `web-dist/` by Vite (see
/// `frontend/` and `scripts/build.sh`) and embedded with `include_dir!`.
/// For source-only builds (`cargo check`, `cargo test` before the frontend is
/// built) `web-dist/` may not exist yet, which would make `include_dir!` fail
/// at compile time. Generate a clearly-marked placeholder page in that case;
/// running the frontend build replaces it with the real application.
fn main() {
    let manifest = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    let web_dist = Path::new(&manifest).join("web-dist");
    let index = web_dist.join("index.html");
    if !index.exists() {
        let _ = std::fs::create_dir_all(web_dist.join("assets"));
        let placeholder = "<!doctype html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\">\
<title>amo-enc-web</title></head>\n<body><h1>amo-enc-web</h1>\
<p>The web UI has not been built. Run <code>npm ci &amp;&amp; npm run build</code> \
in <code>frontend/</code> (or <code>./scripts/build.sh</code>) and rebuild the Rust binary.</p>\
</body>\n</html>\n";
        let _ = std::fs::write(&index, placeholder);
        println!(
            "cargo:warning=web-dist/ was missing; generated a placeholder page. \
             Build the frontend (cd frontend && npm ci && npm run build) to embed the real UI."
        );
    }
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=web-dist");
}
