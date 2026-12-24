//! Application configuration (`config.toml`).
//!
//! The master password is never stored. Instead the file holds an Argon2id
//! verifier (a hash of a derived key) that lets the server check a entered
//! password at unlock time without ever persisting it. Encryption keys are
//! derived on demand from the password and the stored salt.

use crate::crypto::format::{Algorithm, KdfParams};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const CONFIG_FILE: &str = "config.toml";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    /// Address to bind, defaults to 127.0.0.1. Set 0.0.0.0 for LAN access.
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default = "default_port")]
    pub port: u16,
}

fn default_bind() -> String {
    "127.0.0.1".to_string()
}

fn default_port() -> u16 {
    8000
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthConfig {
    /// Login user name.
    pub username: String,
    /// Argon2id PHC hash of the login password.
    pub password_hash: String,
    /// Minutes of inactivity before a session expires.
    #[serde(default = "default_session_minutes")]
    pub session_minutes: u64,
}

fn default_session_minutes() -> u64 {
    60 * 24
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfConfig {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
    pub salt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityConfig {
    /// Maximum accepted upload size in bytes.
    #[serde(default = "default_max_upload")]
    pub max_upload_bytes: u64,
    /// Maximum request body size for other endpoints.
    #[serde(default = "default_max_body")]
    pub max_body_bytes: u64,
    /// Failed login attempts before the IP is throttled.
    #[serde(default = "default_login_attempts")]
    pub login_max_attempts: u32,
    /// Seconds an IP stays throttled after too many failed logins.
    #[serde(default = "default_login_window")]
    pub login_window_secs: u64,
    /// Serve the media endpoints with `Cache-Control: no-store`.
    #[serde(default = "default_true")]
    pub no_store_media: bool,
}

fn default_max_upload() -> u64 {
    4 * 1024 * 1024 * 1024
}

fn default_max_body() -> u64 {
    2 * 1024 * 1024
}

fn default_login_attempts() -> u32 {
    5
}

fn default_login_window() -> u64 {
    300
}

fn default_true() -> bool {
    true
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            max_upload_bytes: default_max_upload(),
            max_body_bytes: default_max_body(),
            login_max_attempts: default_login_attempts(),
            login_window_secs: default_login_window(),
            no_store_media: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Directory holding SQLite, logs and derived data.
    pub data_dir: PathBuf,
    /// Roots the application may read and write.
    pub allowed_roots: Vec<PathBuf>,
    pub server: ServerConfig,
    pub auth: AuthConfig,
    /// Argon2id parameters for deriving the master key from the master password.
    pub kdf: KdfConfig,
    /// Argon2id verifier for the master password (never the password itself).
    pub master_verifier: String,
    #[serde(default)]
    pub security: SecurityConfig,
    /// Chunk size used for new containers.
    #[serde(default = "default_chunk_size")]
    pub chunk_size: u32,
    /// Default authenticated encryption algorithm for new containers.
    /// Existing `.amo` files carry their own algorithm id in the header.
    #[serde(default = "default_algorithm")]
    pub algorithm: String,
}

fn default_chunk_size() -> u32 {
    crate::crypto::format::DEFAULT_CHUNK_SIZE
}

fn default_algorithm() -> String {
    crate::crypto::format::ALGO_XCHACHA20_POLY1305.to_string()
}

impl Config {
    pub fn kdf_params(&self) -> KdfParams {
        KdfParams {
            m_kib: self.kdf.m_kib,
            t: self.kdf.t,
            p: self.kdf.p,
            salt: self.kdf.salt.clone(),
        }
    }

    /// Validated default encryption algorithm for new containers.
    pub fn encryption_algorithm(&self) -> anyhow::Result<Algorithm> {
        Algorithm::from_id(&self.algorithm).ok_or_else(|| {
            anyhow::anyhow!(
                "unsupported encryption algorithm in config: {}",
                self.algorithm
            )
        })
    }

    pub fn load(path: &Path) -> anyhow::Result<Config> {
        let text = std::fs::read_to_string(path)?;
        let cfg: Config = toml::from_str(&text)?;
        cfg.encryption_algorithm()?;
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let text = toml::to_string_pretty(self)?;
        atomic_write(path, text.as_bytes(), 0o600)?;
        Ok(())
    }

    /// Absolute, canonicalized form of an allowed root.
    pub fn normalize_root(root: &Path) -> PathBuf {
        std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf())
    }

    pub fn bind_addr(&self) -> String {
        let host = self.server.bind.trim();
        if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{}", self.server.port)
        } else {
            format!("{host}:{}", self.server.port)
        }
    }
}

/// Write a file atomically: write to a temp sibling, fsync, rename, fsync dir.
pub fn atomic_write(path: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    std::fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config {
            data_dir: dir.path().to_path_buf(),
            allowed_roots: vec![PathBuf::from("/data")],
            server: ServerConfig {
                bind: "127.0.0.1".into(),
                port: 8000,
            },
            auth: AuthConfig {
                username: "admin".into(),
                password_hash: "$argon2id$...".into(),
                session_minutes: 1440,
            },
            kdf: KdfConfig {
                m_kib: 65536,
                t: 3,
                p: 1,
                salt: "00".repeat(16),
            },
            master_verifier: "verifier".into(),
            security: SecurityConfig {
                max_upload_bytes: 1,
                max_body_bytes: 2,
                login_max_attempts: 5,
                login_window_secs: 300,
                no_store_media: true,
            },
            chunk_size: 1024 * 1024,
            algorithm: "xchacha20poly1305".into(),
        };
        let path = dir.path().join("config.toml");
        cfg.save(&path).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let back = Config::load(&path).unwrap();
        assert_eq!(back.allowed_roots, cfg.allowed_roots);
        assert_eq!(back.server.port, cfg.server.port);
        assert_eq!(
            back.encryption_algorithm().unwrap(),
            Algorithm::XChaCha20Poly1305
        );
    }

    #[test]
    fn bind_addr_formats_ipv6_and_ipv4() {
        let mut cfg: Config = toml::from_str(
            r#"
            data_dir = "/tmp/x"
            allowed_roots = []
            chunk_size = 1048576
            master_verifier = "v"
            [server]
            bind = "127.0.0.1"
            port = 8000
            [auth]
            username = "admin"
            password_hash = "h"
            [kdf]
            m_kib = 1024
            t = 1
            p = 1
            salt = "00"
            "#,
        )
        .unwrap();
        assert_eq!(
            cfg.encryption_algorithm().unwrap(),
            Algorithm::XChaCha20Poly1305,
            "existing configs without `algorithm` keep XChaCha as the default"
        );
        assert_eq!(cfg.bind_addr(), "127.0.0.1:8000");
        cfg.server.bind = "0.0.0.0".into();
        cfg.server.port = 8005;
        assert_eq!(cfg.bind_addr(), "0.0.0.0:8005");
        cfg.server.bind = "::".into();
        assert_eq!(cfg.bind_addr(), "[::]:8005");
        cfg.server.bind = "[::1]".into();
        assert_eq!(cfg.bind_addr(), "[::1]:8005");
        assert!("[::]:8005".parse::<std::net::SocketAddr>().is_ok());
    }
    #[test]
    fn config_accepts_aes_and_rejects_unknown_algorithm() {
        let base = r#"
            data_dir = "/tmp/x"
            allowed_roots = []
            chunk_size = 1048576
            master_verifier = "v"
            algorithm = "ALGO"
            [server]
            bind = "127.0.0.1"
            port = 8000
            [auth]
            username = "admin"
            password_hash = "h"
            [kdf]
            m_kib = 1024
            t = 1
            p = 1
            salt = "00"
            "#;
        let cfg: Config = toml::from_str(&base.replace("ALGO", "aes-256-gcm")).unwrap();
        assert_eq!(cfg.encryption_algorithm().unwrap(), Algorithm::Aes256Gcm);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        cfg.save(&path).unwrap();
        assert_eq!(
            Config::load(&path).unwrap().encryption_algorithm().unwrap(),
            Algorithm::Aes256Gcm
        );

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, base.replace("ALGO", "rot13")).unwrap();
        assert!(Config::load(&path).is_err());
    }
}
