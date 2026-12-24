//! Filesystem operations behind the API. Every path handed in by a client is
//! resolved through the [`Sandbox`]; the encryption key is only unlocked while
//! a session holds it.

use crate::config::Config;
use crate::crypto::engine::SecretKey;
use crate::crypto::format::{Algorithm, ENC_EXT};
use crate::crypto::ops::{self, FileKind};
use crate::security::{PathError, Sandbox};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, thiserror::Error)]
pub enum FsError {
    #[error("{0}")]
    Path(#[from] PathError),
    #[error("{0}")]
    Op(#[from] ops::OpError),
    #[error("name is empty or invalid")]
    InvalidName,
    #[error("operation requires the vault to be unlocked")]
    Locked,
    #[error("not found: {0}")]
    NotFound(String),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("database error: {0}")]
    Store(#[from] crate::store::StoreError),
}

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    /// Path relative to the root, `/`-separated, safe to pass back to the API.
    pub rel: String,
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub mime: String,
    pub kind: String,
    /// Basename of the original file when encrypted.
    pub original_name: Option<String>,
    pub modified: i64,
    pub encrypted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Listing {
    pub root: usize,
    pub root_name: String,
    /// Parent path relative to the root (`""` for the root itself).
    pub parent: String,
    pub rel: String,
    pub entries: Vec<Entry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RootInfo {
    pub index: usize,
    pub name: String,
    pub path: String,
}

pub struct FsService {
    pub sandbox: Arc<Sandbox>,
    pub store: Arc<crate::store::Store>,
}

impl FsService {
    pub fn new(config: Arc<Config>, store: Arc<crate::store::Store>) -> Self {
        Self {
            sandbox: Arc::new(Sandbox::new(&config.allowed_roots)),
            store,
        }
    }

    pub fn roots(&self) -> Vec<RootInfo> {
        self.sandbox
            .roots()
            .iter()
            .enumerate()
            .map(|(index, r)| RootInfo {
                index,
                name: r
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("/")
                    .to_string(),
                path: r.display().to_string(),
            })
            .collect()
    }

    /// List a directory.
    pub fn list(&self, root: usize, rel: &str) -> Result<Listing, FsError> {
        let dir = self.sandbox.resolve(root, rel)?;
        let meta =
            std::fs::symlink_metadata(&dir).map_err(|_| FsError::NotFound(rel.to_string()))?;
        if !meta.is_dir() {
            return Err(FsError::NotFound(rel.to_string()));
        }
        let root_path = self.sandbox.roots().get(root).ok_or(PathError::Outside)?;
        let root_name = root_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("/")
            .to_string();
        let rel_norm = rel.trim().trim_matches('/');
        let parent = if rel_norm.is_empty() {
            String::new()
        } else {
            match rel_norm.rfind('/') {
                Some(i) => rel_norm[..i].to_string(),
                None => String::new(),
            }
        };
        let mut entries = Vec::new();
        for e in std::fs::read_dir(&dir)? {
            let e = e?;
            let name = e.file_name().to_string_lossy().to_string();
            let full = e.path();
            let meta = e.metadata()?;
            if meta.file_type().is_symlink() {
                // Show symlinks but never follow them.
                let rel_path = format!("{}/{}", rel_norm, name);
                let rel_path = rel_path.trim_start_matches('/').to_string();
                entries.push(Entry {
                    rel: rel_path,
                    name,
                    is_dir: false,
                    size: 0,
                    mime: String::new(),
                    kind: "symlink".into(),
                    original_name: None,
                    modified: meta.modified().ok().and_then(system_time_secs).unwrap_or(0),
                    encrypted: false,
                });
                continue;
            }
            let is_dir = meta.is_dir();
            let (kind, original_name, size, mime) = if is_dir {
                ("directory", None, 0u64, String::new())
            } else {
                classify(&full, meta.len())
            };
            let rel_path = if rel_norm.is_empty() {
                name.clone()
            } else {
                format!("{}/{}", rel_norm, name)
            };
            entries.push(Entry {
                rel: rel_path,
                name,
                is_dir,
                size,
                mime: mime.to_string(),
                kind: kind.to_string(),
                original_name,
                modified: meta.modified().ok().and_then(system_time_secs).unwrap_or(0),
                encrypted: kind == "encrypted",
            });
        }
        entries.sort_by(|a, b| match (a.is_dir, b.is_dir) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            _ => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
        });
        Ok(Listing {
            root,
            root_name,
            parent,
            rel: rel_norm.to_string(),
            entries,
        })
    }

    /// Resolve a plain or encrypted file path for streaming/download.
    pub fn resolve_file(&self, root: usize, rel: &str) -> Result<PathBuf, FsError> {
        let p = self.sandbox.resolve(root, rel)?;
        match std::fs::symlink_metadata(&p) {
            Ok(m) if m.is_file() => Ok(p),
            Ok(m) if m.is_dir() => Err(PathError::IsDirectory.into()),
            _ => Err(FsError::NotFound(rel.to_string())),
        }
    }

    pub fn create_dir(&self, root: usize, rel: &str) -> Result<String, FsError> {
        let name_ok = |n: &str| {
            !n.is_empty() && n.len() <= 255 && !n.contains(['/', '\0']) && n != "." && n != ".."
        };
        let parent = parent_of_rel(rel);
        let name = base_of_rel(rel);
        if !name_ok(&name) {
            return Err(FsError::InvalidName);
        }
        let dir = self.sandbox.resolve(root, &parent)?;
        if !dir.is_dir() {
            return Err(FsError::NotFound(parent));
        }
        std::fs::create_dir(dir.join(name))?;
        self.store
            .add_activity("mkdir", format!("Created folder {rel}"), rel)?;
        Ok(rel.trim_matches('/').to_string())
    }

    pub fn rename(&self, root: usize, rel: &str, new_name: &str) -> Result<String, FsError> {
        if rel.trim_matches('/').is_empty() {
            return Err(FsError::InvalidName);
        }
        if new_name.is_empty()
            || new_name.len() > 255
            || new_name.contains(['/', '\0'])
            || new_name == "."
            || new_name == ".."
        {
            return Err(FsError::InvalidName);
        }
        let src = self.sandbox.resolve(root, rel)?;
        let parent_path = parent_of_rel(rel);
        let target_rel = if parent_path.is_empty() {
            new_name.to_string()
        } else {
            format!("{parent_path}/{new_name}")
        };
        let target = self.sandbox.resolve(root, &target_rel)?;
        if target.exists() {
            return Err(ops::OpError::DestinationExists(target.clone()).into());
        }
        std::fs::rename(&src, &target)?;
        self.sync_db_rename(&src, &target)?;
        self.store
            .add_activity("rename", format!("Renamed {rel} to {new_name}"), rel)?;
        Ok(target_rel)
    }

    fn sync_db_rename(&self, src: &Path, dst: &Path) -> Result<(), FsError> {
        if let Some(old_rel) = self.sandbox.relative(src) {
            if let Some(new_rel) = self.sandbox.relative(dst) {
                let _ = self.store.rename_file(
                    old_rel.as_str(),
                    new_rel.as_str(),
                    &base_of_rel(&new_rel),
                    &parent_of_rel(&new_rel),
                    new_rel.as_str(),
                );
            }
        }
        Ok(())
    }

    pub fn delete(&self, root: usize, rel: &str) -> Result<(), FsError> {
        if rel.trim_matches('/').is_empty() {
            return Err(FsError::InvalidName);
        }
        let p = self.sandbox.resolve(root, rel)?;
        let meta = std::fs::symlink_metadata(&p)?;
        if meta.is_dir() {
            std::fs::remove_dir_all(&p)?;
        } else {
            std::fs::remove_file(&p)?;
        }
        if let Some(r) = self.sandbox.relative(&p) {
            let _ = self.store.remove_file(r.as_str());
        }
        self.store
            .add_activity("delete", format!("Deleted {rel}"), rel)?;
        Ok(())
    }

    /// Validate an upload destination: the parent must exist and be a
    /// directory, the name must be safe, and the file must not exist yet.
    pub fn upload_target(
        &self,
        root: usize,
        dir_rel: &str,
        name: &str,
    ) -> Result<PathBuf, FsError> {
        if name.is_empty()
            || name.len() > 255
            || name.contains(['/', '\\', '\0'])
            || name == "."
            || name == ".."
        {
            return Err(FsError::InvalidName);
        }
        let dir = self.sandbox.resolve(root, dir_rel.trim_matches('/'))?;
        if !dir.is_dir() {
            return Err(FsError::NotFound(dir_rel.to_string()));
        }
        let target = dir.join(name);
        if std::fs::symlink_metadata(&target).is_ok() {
            return Err(ops::OpError::DestinationExists(target.clone()).into());
        }
        Ok(target)
    }

    /// Path of `full` relative to its root (`/`-separated).
    pub fn relative_of(&self, full: &Path) -> Option<String> {
        self.sandbox.relative(full)
    }
}

pub struct AppState {
    pub config: Arc<Config>,
    pub store: Arc<crate::store::Store>,
    pub sessions: crate::security::SessionStore,
    pub throttle: crate::security::LoginThrottle,
    pub key: std::sync::Mutex<Option<Arc<SecretKey>>>,
    pub fs: FsService,
    /// Default encryption algorithm for new containers (editable from the web UI).
    pub algorithm: std::sync::Mutex<Algorithm>,
    /// `config.toml` location when the state is attached to a real config file.
    pub config_path: Option<PathBuf>,
}

/// Classify a regular file by name and magic.
pub fn classify(path: &Path, size: u64) -> (&'static str, Option<String>, u64, String) {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if name.ends_with(&format!(".{ENC_EXT}"))
        && size >= 8
        && ops::inspect(path).ok() == Some(FileKind::Encrypted)
    {
        let orig = name
            .strip_suffix(&format!(".{ENC_EXT}"))
            .unwrap_or(name)
            .to_string();
        return (
            "encrypted",
            Some(orig),
            size,
            "application/x-amo".to_string(),
        );
    }
    if ops::has_temp_suffix(path) {
        return (
            "incomplete",
            None,
            size,
            "application/octet-stream".to_string(),
        );
    }
    let mime = mime_guess::from_path(path)
        .first_raw()
        .unwrap_or("application/octet-stream");
    ("plain", None, size, mime.to_string())
}

fn system_time_secs(t: std::time::SystemTime) -> Option<i64> {
    t.duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs() as i64)
}

fn parent_of_rel(rel: &str) -> String {
    let r = rel.trim_matches('/');
    match r.rfind('/') {
        Some(i) => r[..i].to_string(),
        None => String::new(),
    }
}

fn base_of_rel(rel: &str) -> String {
    let r = rel.trim_matches('/');
    match r.rfind('/') {
        Some(i) => r[i + 1..].to_string(),
        None => r.to_string(),
    }
}
