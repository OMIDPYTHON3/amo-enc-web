//! Path sandboxing, sessions and login throttling.

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Resolve a user-supplied relative path strictly inside `root`.
///
/// Rules: the input is treated as relative, `..` and any root prefix are
/// rejected, components must be normal, and the canonicalized result must stay
/// inside the canonical root (symlinks pointing outside are refused).
pub fn resolve_inside(root: &Path, user_path: &str) -> Result<PathBuf, PathError> {
    let user_path = user_path.trim();
    if user_path.contains('\0') {
        return Err(PathError::InvalidCharacters);
    }
    let rel = Path::new(user_path);
    if rel.is_absolute() || rel.has_root() {
        return Err(PathError::Absolute);
    }
    let mut clean = PathBuf::new();
    for c in rel.components() {
        match c {
            Component::Normal(s) => {
                if s.is_empty() || s == "." || s.to_str().map(|s| s.contains('\\')).unwrap_or(false)
                {
                    return Err(PathError::InvalidCharacters);
                }
                clean.push(s);
            }
            Component::CurDir => {}
            Component::ParentDir => return Err(PathError::Traversal),
            Component::Prefix(_) | Component::RootDir => return Err(PathError::Absolute),
        }
    }
    let candidate = root.join(&clean);
    Ok(candidate)
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PathError {
    #[error("path must be relative to the allowed directory")]
    Absolute,
    #[error("path traversal is not allowed")]
    Traversal,
    #[error("path contains invalid characters")]
    InvalidCharacters,
    #[error("path is outside the allowed directories")]
    Outside,
    #[error("path not found")]
    NotFound,
    #[error("symbolic links are not allowed")]
    Symlink,
    #[error("path is a directory, not a file")]
    IsDirectory,
    #[error("i/o error: {0}")]
    Io(String),
}

/// The sandbox: one or more canonical allowed roots.
#[derive(Debug, Clone)]
pub struct Sandbox {
    roots: Vec<PathBuf>,
}

impl Sandbox {
    pub fn new(roots: &[PathBuf]) -> Self {
        Self {
            roots: roots
                .iter()
                .map(|r| crate::config::Config::normalize_root(r))
                .collect(),
        }
    }

    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    /// Build an absolute path from a root id and a relative path, verifying
    /// that every existing component is a real directory (not a symlink).
    pub fn resolve(&self, root_index: usize, rel: &str) -> Result<PathBuf, PathError> {
        let root = self.roots.get(root_index).ok_or(PathError::Outside)?;
        let full = resolve_inside(root, rel)?;
        // Walk the existing part of the path and refuse symlinks.
        let mut cur = root.clone();
        let comps: Vec<_> = full
            .strip_prefix(root)
            .map_err(|_| PathError::Outside)?
            .components()
            .collect();
        for (i, c) in comps.iter().enumerate() {
            cur.push(c);
            let last = i + 1 == comps.len();
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) if meta.file_type().is_symlink() => return Err(PathError::Symlink),
                Ok(meta) if !last && !meta.is_dir() => return Err(PathError::NotFound),
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && last => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(PathError::NotFound)
                }
                Err(e) => return Err(PathError::Io(e.to_string())),
            }
        }
        let canonical = std::fs::canonicalize(&full).unwrap_or(full);
        if !canonical.starts_with(root) {
            return Err(PathError::Outside);
        }
        Ok(canonical)
    }

    /// Path of `full` relative to its root, using `/` separators.
    pub fn relative(&self, full: &Path) -> Option<String> {
        for r in &self.roots {
            if let Ok(rel) = full.strip_prefix(r) {
                let s = rel.to_string_lossy().replace('\\', "/");
                return Some(s.trim_start_matches('/').to_string());
            }
        }
        None
    }
}

/// Sessions are in memory only; they disappear when the server stops.
pub struct SessionStore {
    inner: Mutex<HashMap<String, Session>>,
    ttl: Duration,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub last_seen: Instant,
}

impl SessionStore {
    pub fn new(ttl: Duration) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            ttl,
        }
    }

    /// Create a session and return its opaque token.
    pub fn create(&self) -> String {
        let token =
            crate::crypto::engine::random_salt_hex() + &crate::crypto::engine::random_salt_hex();
        let now = Instant::now();
        self.inner
            .lock()
            .unwrap()
            .insert(token.clone(), Session { last_seen: now });
        token
    }

    /// Refresh and validate a token. Expired sessions are removed.
    pub fn validate(&self, token: &str) -> bool {
        let mut map = self.inner.lock().unwrap();
        let now = Instant::now();
        map.retain(|_, s| now.duration_since(s.last_seen) < self.ttl);
        match map.get_mut(token) {
            Some(s) => {
                s.last_seen = now;
                true
            }
            None => false,
        }
    }

    pub fn remove(&self, token: &str) {
        self.inner.lock().unwrap().remove(token);
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Fixed-window login throttling keyed by client IP.
pub struct LoginThrottle {
    inner: Mutex<HashMap<String, Vec<Instant>>>,
    max_attempts: u32,
    window: Duration,
}

impl LoginThrottle {
    pub fn new(max_attempts: u32, window: Duration) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            max_attempts,
            window,
        }
    }

    /// True if the client may attempt a login. Records a failure when `failed`
    /// is set; callers check first, then call again with `failed=true`.
    pub fn check(&self, ip: &str) -> bool {
        let map = self.inner.lock().unwrap();
        let now = Instant::now();
        let recent = map
            .get(ip)
            .map(|v| {
                v.iter()
                    .filter(|t| now.duration_since(**t) < self.window)
                    .count()
            })
            .unwrap_or(0);
        recent < self.max_attempts as usize
    }

    pub fn record_failure(&self, ip: &str) {
        let mut map = self.inner.lock().unwrap();
        map.entry(ip.to_string()).or_default().push(Instant::now());
    }

    pub fn clear(&self, ip: &str) {
        if let Some(v) = self.inner.lock().unwrap().get_mut(ip) {
            v.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sandbox() -> (tempfile::TempDir, Sandbox) {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("sub")).unwrap();
        std::fs::write(d.path().join("f.txt"), b"x").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc", d.path().join("link")).unwrap();
            std::os::unix::fs::symlink("f.txt", d.path().join("selflink")).unwrap();
        }
        let s = Sandbox::new(&[d.path().to_path_buf()]);
        (d, s)
    }

    #[test]
    fn rejects_traversal_and_absolute() {
        let (_d, s) = sandbox();
        assert_eq!(s.resolve(0, "../etc/passwd"), Err(PathError::Traversal));
        assert_eq!(s.resolve(0, "/etc/passwd"), Err(PathError::Absolute));
        assert_eq!(s.resolve(0, "sub/../../x"), Err(PathError::Traversal));
        assert_eq!(s.resolve(0, "a\\b"), Err(PathError::InvalidCharacters));
        assert_eq!(s.resolve(0, "nul\0"), Err(PathError::InvalidCharacters));
        assert_eq!(s.resolve(0, "f.txt"), Ok(_d.path().join("f.txt")));
    }

    #[test]
    fn rejects_symlinks() {
        let (_d, s) = sandbox();
        assert_eq!(s.resolve(0, "link"), Err(PathError::Symlink));
        assert_eq!(s.resolve(0, "link/passwd"), Err(PathError::Symlink));
        assert_eq!(s.resolve(0, "selflink"), Err(PathError::Symlink));
        assert_eq!(s.resolve(0, "sub/../f.txt"), Err(PathError::Traversal));
    }

    #[test]
    fn relative_paths() {
        let (d, s) = sandbox();
        assert_eq!(
            s.relative(&d.path().join("sub").join("a.txt")).unwrap(),
            "sub/a.txt"
        );
        assert_eq!(s.relative(&d.path().join("f.txt")).unwrap(), "f.txt");
        assert!(s.relative(Path::new("/elsewhere")).is_none());
    }

    #[test]
    fn sessions_expire() {
        let store = SessionStore::new(Duration::from_millis(20));
        let t = store.create();
        assert!(store.validate(&t));
        std::thread::sleep(Duration::from_millis(40));
        assert!(!store.validate(&t));
    }

    #[test]
    fn throttle_blocks_after_limit() {
        let t = LoginThrottle::new(2, Duration::from_secs(10));
        assert!(t.check("1.1.1.1"));
        t.record_failure("1.1.1.1");
        assert!(t.check("1.1.1.1"));
        t.record_failure("1.1.1.1");
        assert!(!t.check("1.1.1.1"));
        assert!(t.check("2.2.2.2"));
    }
}
