//! SQLite metadata store. Only metadata lives here: paths, sizes, status,
//! activity and the login credential hash. Encrypted bytes stay in the
//! filesystem and keys are never persisted.

use crate::crypto::engine::{hash_login_password, verify_login_password};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use std::sync::Mutex;

pub const SCHEMA_VERSION: i64 = 1;

#[cfg(test)]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FileRecord {
    pub id: i64,
    /// Absolute path of the on-disk file (plain or `.amo`).
    pub path: String,
    /// Absolute path of the original plaintext file.
    pub original_path: String,
    pub name: String,
    pub parent: String,
    pub size: u64,
    pub mime: String,
    pub status: String,
    pub sha256: String,
    pub chunk_size: u64,
    pub encrypted_at: Option<i64>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Activity {
    pub id: i64,
    pub ts: i64,
    pub kind: String,
    pub message: String,
    pub path: String,
}

pub struct Store {
    conn: Mutex<Connection>,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("{0}")]
    Other(String),
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl Store {
    pub fn open(path: &Path) -> Result<Store, StoreError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| StoreError::Other(format!("cannot create data directory: {e}")))?;
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS files (
                 id INTEGER PRIMARY KEY,
                 path TEXT NOT NULL UNIQUE,
                 original_path TEXT NOT NULL,
                 name TEXT NOT NULL,
                 parent TEXT NOT NULL,
                 size INTEGER NOT NULL,
                 mime TEXT NOT NULL,
                 status TEXT NOT NULL,
                 sha256 TEXT NOT NULL DEFAULT '',
                 chunk_size INTEGER NOT NULL DEFAULT 0,
                 encrypted_at INTEGER,
                 updated_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS files_parent ON files(parent);
             CREATE INDEX IF NOT EXISTS files_status ON files(status);
             CREATE TABLE IF NOT EXISTS activity (
                 id INTEGER PRIMARY KEY,
                 ts INTEGER NOT NULL,
                 kind TEXT NOT NULL,
                 message TEXT NOT NULL,
                 path TEXT NOT NULL DEFAULT ''
             );
             CREATE INDEX IF NOT EXISTS activity_ts ON activity(ts DESC);
             CREATE TABLE IF NOT EXISTS settings (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS schema (
                 version INTEGER NOT NULL
             );",
        )?;
        let mut store = Store {
            conn: Mutex::new(conn),
        };
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&mut self) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        let version: Option<i64> = conn
            .query_row("SELECT version FROM schema LIMIT 1", [], |r| r.get(0))
            .optional()?;
        match version {
            Some(v) if v == SCHEMA_VERSION => {}
            Some(v) => {
                return Err(StoreError::Other(format!(
                    "database schema version {v} is newer than supported"
                )))
            }
            None => {
                conn.execute(
                    "INSERT INTO schema(version) VALUES (?1)",
                    params![SCHEMA_VERSION],
                )?;
            }
        }
        Ok(())
    }

    // ---- files -----------------------------------------------------------

    pub fn upsert_file(&self, f: &NewFileRecord) -> Result<i64, StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO files(path, original_path, name, parent, size, mime, status, sha256, chunk_size, encrypted_at, updated_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)
             ON CONFLICT(path) DO UPDATE SET
               original_path=excluded.original_path, name=excluded.name, parent=excluded.parent,
               size=excluded.size, mime=excluded.mime, status=excluded.status, sha256=excluded.sha256,
               chunk_size=excluded.chunk_size, encrypted_at=excluded.encrypted_at, updated_at=excluded.updated_at",
            params![
                f.path, f.original_path, f.name, f.parent, f.size as i64, f.mime, f.status,
                f.sha256, f.chunk_size as i64, f.encrypted_at, now()
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    #[cfg(test)]
    pub fn file_by_path(&self, path: &str) -> Result<Option<FileRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, path, original_path, name, parent, size, mime, status, sha256, chunk_size, encrypted_at, updated_at
             FROM files WHERE path=?1",
            params![path],
            row_to_record,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn remove_file(&self, path: &str) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM files WHERE path=?1", params![path])?;
        Ok(())
    }

    pub fn rename_file(
        &self,
        old: &str,
        new: &str,
        new_name: &str,
        new_parent: &str,
        new_original: &str,
    ) -> Result<(), StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE files SET path=?1, original_path=?2, name=?3, parent=?4, updated_at=?5 WHERE path=?6",
            params![new, new_original, new_name, new_parent, now(), old],
        )?;
        // Children (for directory renames) are handled by the caller by rescanning.
        tx.commit()?;
        Ok(())
    }

    #[cfg(test)]
    pub fn stats(&self) -> Result<Stats, StoreError> {
        let conn = self.conn.lock().unwrap();
        let total: i64 = conn.query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0))?;
        let encrypted: i64 = conn.query_row(
            "SELECT COUNT(*) FROM files WHERE status='encrypted'",
            [],
            |r| r.get(0),
        )?;
        let plain: i64 =
            conn.query_row("SELECT COUNT(*) FROM files WHERE status='plain'", [], |r| {
                r.get(0)
            })?;
        let encrypted_bytes: i64 = conn.query_row(
            "SELECT COALESCE(SUM(size),0) FROM files WHERE status='encrypted'",
            [],
            |r| r.get(0),
        )?;
        let plain_bytes: i64 = conn.query_row(
            "SELECT COALESCE(SUM(size),0) FROM files WHERE status='plain'",
            [],
            |r| r.get(0),
        )?;
        Ok(Stats {
            total,
            encrypted,
            plain,
            encrypted_bytes: encrypted_bytes as u64,
            plain_bytes: plain_bytes as u64,
        })
    }

    // ---- activity --------------------------------------------------------

    pub fn add_activity(
        &self,
        kind: &str,
        message: impl Into<String>,
        path: impl Into<String>,
    ) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO activity(ts, kind, message, path) VALUES (?1,?2,?3,?4)",
            params![now(), kind, message.into(), path.into()],
        )?;
        Ok(())
    }

    pub fn recent_activity(&self, limit: i64) -> Result<Vec<Activity>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, ts, kind, message, path FROM activity ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], |r| {
            Ok(Activity {
                id: r.get(0)?,
                ts: r.get(1)?,
                kind: r.get(2)?,
                message: r.get(3)?,
                path: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }
}

#[cfg(test)]
#[derive(Debug, Clone, serde::Serialize)]
pub struct Stats {
    pub total: i64,
    pub encrypted: i64,
    pub plain: i64,
    pub encrypted_bytes: u64,
    pub plain_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct NewFileRecord {
    pub path: String,
    pub original_path: String,
    pub name: String,
    pub parent: String,
    pub size: u64,
    pub mime: String,
    pub status: String,
    pub sha256: String,
    pub chunk_size: u64,
    pub encrypted_at: Option<i64>,
}

#[cfg(test)]
fn row_to_record(r: &rusqlite::Row<'_>) -> rusqlite::Result<FileRecord> {
    Ok(FileRecord {
        id: r.get(0)?,
        path: r.get(1)?,
        original_path: r.get(2)?,
        name: r.get(3)?,
        parent: r.get(4)?,
        size: r.get::<_, i64>(5)? as u64,
        mime: r.get(6)?,
        status: r.get(7)?,
        sha256: r.get(8)?,
        chunk_size: r.get::<_, i64>(9)? as u64,
        encrypted_at: r.get(10)?,
        updated_at: r.get(11)?,
    })
}

/// Helpers used by the setup wizard and the auth service.
pub fn new_password_hash(password: &str) -> Result<String, StoreError> {
    hash_login_password(password.as_bytes())
        .map_err(|e| StoreError::Other(format!("password hashing failed: {e}")))
}

pub fn check_password_hash(password: &str, hash: &str) -> bool {
    verify_login_password(password.as_bytes(), hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("db.sqlite")).unwrap();
        store
            .upsert_file(&NewFileRecord {
                path: "/data/a.amo".into(),
                original_path: "/data/a".into(),
                name: "a.amo".into(),
                parent: "/data".into(),
                size: 10,
                mime: "text/plain".into(),
                status: "encrypted".into(),
                sha256: "x".into(),
                chunk_size: 1024,
                encrypted_at: Some(1),
            })
            .unwrap();
        let f = store.file_by_path("/data/a.amo").unwrap().unwrap();
        assert_eq!(f.status, "encrypted");
        store
            .add_activity("encrypt", "Encrypted a", "/data/a")
            .unwrap();
        assert_eq!(store.recent_activity(5).unwrap().len(), 1);
        let s = store.stats().unwrap();
        assert_eq!(s.encrypted, 1);
        store.remove_file("/data/a.amo").unwrap();
        assert!(store.file_by_path("/data/a.amo").unwrap().is_none());
    }

    #[test]
    fn password_hashes() {
        let h = new_password_hash("hunter2").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(check_password_hash("hunter2", &h));
        assert!(!check_password_hash("hunter3", &h));
    }
}
