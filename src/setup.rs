//! First-run interactive setup wizard.
//!
//! Collects: data directory, allowed roots, encryption/KDF settings, master
//! password, bind address/port, login credentials and security settings, then
//! writes `config.toml`. Only Argon2id verifiers are stored, never passwords.

use crate::config::{AuthConfig, Config, KdfConfig, SecurityConfig, ServerConfig};
use crate::crypto::format::{Algorithm, KdfParams};
use crate::store::new_password_hash;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

fn read_line(prompt: &str) -> String {
    print!("{prompt}");
    let _ = io::stdout().flush();
    let mut buf = String::new();
    let _ = io::stdin().read_line(&mut buf);
    buf.trim().to_string()
}

fn expand_tilde(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(p)
}

/// Read a password without echoing it (termios raw mode via libc).
fn read_password(prompt: &str) -> String {
    use std::os::unix::io::AsRawFd;
    print!("{prompt}");
    let _ = io::stdout().flush();
    let stdin = io::stdin();
    let fd = stdin.as_raw_fd();
    let mut saved = std::mem::MaybeUninit::<libc::termios>::uninit();
    let tty = unsafe { libc::tcgetattr(fd, saved.as_mut_ptr()) } == 0;
    if tty {
        let mut t = unsafe { saved.assume_init() };
        t.c_lflag &= !libc::ECHO;
        unsafe {
            libc::tcsetattr(fd, libc::TCSANOW, &t);
        }
    }
    let mut buf = String::new();
    let _ = stdin.read_line(&mut buf);
    if tty {
        unsafe {
            libc::tcsetattr(fd, libc::TCSANOW, saved.as_ptr());
        }
    }
    println!();
    buf.trim_end_matches(['\r', '\n']).to_string()
}

fn ask_choice(prompt: &str, options: &[&str], default: usize) -> usize {
    loop {
        let listing = options
            .iter()
            .enumerate()
            .map(|(i, o)| format!("  {}. {o}", i + 1))
            .collect::<Vec<_>>()
            .join("\n");
        let ans = read_line(&format!("{prompt}\n{listing}\nSelect [{}]: ", default + 1));
        if ans.is_empty() {
            return default;
        }
        if let Ok(n) = ans.parse::<usize>() {
            if n >= 1 && n <= options.len() {
                return n - 1;
            }
        }
        println!("Please enter a number between 1 and {}.", options.len());
    }
}

fn ask_u32(prompt: &str, default: u32, min: u32, max: u32) -> u32 {
    loop {
        let ans = read_line(&format!("{prompt} [{default}]: "));
        if ans.is_empty() {
            return default;
        }
        match ans.parse::<u32>() {
            Ok(n) if n >= min && n <= max => return n,
            _ => println!("Enter a value between {min} and {max}."),
        }
    }
}

fn ask_path(prompt: &str, default: &str) -> PathBuf {
    loop {
        let raw = read_line(&format!("{prompt} [{default}]: "));
        let raw = if raw.is_empty() {
            default.to_string()
        } else {
            raw
        };
        let p = expand_tilde(&raw);
        match std::fs::create_dir_all(&p) {
            Ok(()) => return std::fs::canonicalize(&p).unwrap_or(p),
            Err(e) => println!("Cannot create {}: {e}", p.display()),
        }
    }
}

fn ask_existing_dir(prompt: &str) -> Option<PathBuf> {
    loop {
        let raw = read_line(&format!("{prompt} (blank to finish): "));
        if raw.is_empty() {
            return None;
        }
        let p = expand_tilde(&raw);
        match std::fs::canonicalize(&p) {
            Ok(c) if c.is_dir() => return Some(c),
            Ok(_) => println!("{} is not a directory.", p.display()),
            Err(_) => println!("Directory {} does not exist.", p.display()),
        }
    }
}

/// Argon2id strength presets: (label, memory KiB, passes, parallelism).
const KDF_PROFILES: [(&str, u32, u32, u32); 3] = [
    ("Standard   (64 MiB, 3 passes) - recommended", 65536, 3, 1),
    (
        "High       (256 MiB, 3 passes) - slower, stronger",
        262144,
        3,
        1,
    ),
    (
        "Fast       (19 MiB, 2 passes) - low-memory devices",
        19456,
        2,
        1,
    ),
];

pub fn run_wizard(config_path: &Path) -> anyhow::Result<Config> {
    run_wizard_with_defaults(config_path, "127.0.0.1", 8000)
}

/// Like [`run_wizard`], but pre-fills the bind address and port prompts with
/// the values supplied on the command line (`--host`, `--p`).
pub fn run_wizard_with_defaults(
    config_path: &Path,
    default_bind: &str,
    default_port: u16,
) -> anyhow::Result<Config> {
    println!();
    println!("  ╭──────────────────────────────────────────────╮");
    println!("  │          amo-enc-web first-run setup         │");
    println!("  │   Files are encrypted in place (.amo files)   │");
    println!("  ╰──────────────────────────────────────────────╯");
    println!();

    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    let default_data = format!("{home}/.amo-enc-web");
    println!("1. Data and configuration directory");
    let data_dir = ask_path("   Directory", &default_data);

    println!();
    println!("2. Allowed root directories (the app can only access these)");
    let mut roots: Vec<PathBuf> = Vec::new();
    while let Some(r) = ask_existing_dir("   Add directory") {
        if !roots.iter().any(|e| e == &r) {
            roots.push(r);
        }
    }
    if roots.is_empty() {
        let fallback = data_dir.join("files");
        std::fs::create_dir_all(&fallback)?;
        println!("   No directory given; using {}", fallback.display());
        roots.push(std::fs::canonicalize(&fallback)?);
    }

    println!();
    println!("3. Encryption");
    println!("   Algorithm: authenticated, chunked AEAD (auto-detected per file)");
    let algorithm_idx = ask_choice(
        "   Encryption algorithm",
        &[
            "XChaCha20-Poly1305 - 24-byte nonce (recommended default)",
            "AES-256-GCM - 12-byte nonce, hardware accelerated",
        ],
        0,
    );
    let algorithm = match algorithm_idx {
        0 => Algorithm::XChaCha20Poly1305,
        _ => Algorithm::Aes256Gcm,
    };
    println!("   Selected: {}", algorithm.display_name());
    println!("   Key derivation: Argon2id");
    let kdf_idx = ask_choice(
        "   Key derivation strength",
        &KDF_PROFILES.iter().map(|p| p.0).collect::<Vec<_>>(),
        0,
    );
    let (_, m_kib, t, p) = KDF_PROFILES[kdf_idx];
    let chunk_idx = ask_choice(
        "   Chunk size",
        &[
            "1 MiB - recommended",
            "4 MiB - fewer, larger chunks",
            "256 KiB - finer random access",
        ],
        0,
    );
    let chunk_size = [1024u32 * 1024, 4 * 1024 * 1024, 256 * 1024][chunk_idx];

    println!();
    println!("4. Master password");
    let master_password = loop {
        let a = read_password("   Master password: ");
        if a.len() < 8 {
            println!("   Use at least 8 characters.");
            continue;
        }
        let b = read_password("   Confirm master password: ");
        if a != b {
            println!("   Passwords do not match.");
            continue;
        }
        break a;
    };

    println!();
    println!("5. Web server");
    let bind = {
        let raw = read_line(&format!(
            "   Bind address [{default_bind}] (0.0.0.0 = LAN access): "
        ));
        if raw.is_empty() {
            default_bind.to_string()
        } else {
            raw
        }
    };
    let bind_is_loopback = {
        let t = bind.trim().trim_start_matches('[').trim_end_matches(']');
        t.eq_ignore_ascii_case("localhost")
            || t.parse::<std::net::IpAddr>()
                .map(|ip| ip.is_loopback())
                .unwrap_or(false)
    };
    if !bind_is_loopback {
        println!("   WARNING: binding to {bind} exposes the app to the network.");
    }
    let port = ask_u32("   Port", default_port as u32, 1, 65535) as u16;

    println!();
    println!("6. Web login");
    let username = loop {
        let u = read_line("   Username [admin]: ");
        let u = if u.is_empty() { "admin".to_string() } else { u };
        if u.chars().count() >= 2 && !u.contains([':', '\n']) {
            break u;
        }
        println!("   Username must be at least 2 characters.");
    };
    let login_password = loop {
        let a = read_password("   Login password: ");
        if a.len() < 8 {
            println!("   Use at least 8 characters.");
            continue;
        }
        let b = read_password("   Confirm login password: ");
        if a != b {
            println!("   Passwords do not match.");
            continue;
        }
        break a;
    };

    println!();
    println!("7. Security settings");
    let session_minutes = ask_u32("   Session lifetime (minutes)", 24 * 60, 5, 60 * 24 * 30) as u64;
    let max_upload_gb = ask_u32("   Maximum upload size (GB)", 4, 1, 64);
    let attempts = ask_u32("   Failed login attempts before throttling", 5, 1, 100);
    let window = ask_u32("   Throttle duration (seconds)", 300, 10, 3600) as u64;

    println!();
    print!("   Deriving keys (Argon2id)... ");
    let kdf_salt = crate::crypto::engine::random_salt_hex();
    let kdf_params = KdfParams {
        m_kib,
        t,
        p,
        salt: kdf_salt.clone(),
    };
    let master = crate::crypto::engine::derive_master_key(master_password.as_bytes(), &kdf_params)?;
    let master_verifier = crate::auth::make_master_verifier(&master)?;
    drop(master);
    println!("done");
    let password_hash = new_password_hash(&login_password)?;

    let config = Config {
        data_dir: data_dir.clone(),
        allowed_roots: roots,
        server: ServerConfig { bind, port },
        auth: AuthConfig {
            username,
            password_hash,
            session_minutes,
        },
        kdf: KdfConfig {
            m_kib,
            t,
            p,
            salt: kdf_salt,
        },
        master_verifier,
        security: SecurityConfig {
            max_upload_bytes: max_upload_gb as u64 * 1024 * 1024 * 1024,
            max_body_bytes: 2 * 1024 * 1024,
            login_max_attempts: attempts,
            login_window_secs: window,
            no_store_media: true,
        },
        chunk_size,
        algorithm: algorithm.id().to_string(),
    };
    std::fs::create_dir_all(&data_dir)?;
    config.save(config_path)?;
    println!("   Configuration written to {}", config_path.display());
    Ok(config)
}
