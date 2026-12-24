//! In-place file encryption and decryption pipelines.
//!
//! Encryption writes the container into `<name>.amo-tmp` in the same
//! directory, fsyncs it, verifies it end-to-end (every chunk is decrypted and
//! the SHA-256 of the plaintext is compared with the original), and only then
//! renames it to `<name>.amo` and removes the original. If anything fails the
//! temporary file is removed and the original is left untouched.
//!
//! Decryption mirrors the process into a `<name>.dec-tmp` sibling and removes
//! the container only after the plaintext has been written, fsynced and its
//! SHA-256 verified. Media viewing never touches these functions; it uses the
//! random-access reader in `crate::crypto::stream`.

use crate::crypto::engine::*;
use crate::crypto::format::*;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

/// Progress callback: `(bytes_done, total_bytes)`.
pub type Progress<'a> = &'a mut dyn FnMut(u64, u64);

/// Suffix of the temporary plaintext written while decrypting.
pub const DEC_TMP_SUFFIX: &str = ".dec-tmp";

/// Configuration required to encrypt new files.
#[derive(Debug, Clone)]
pub struct EncryptConfig {
    pub kdf: KdfParams,
    pub chunk_size: u32,
    pub algorithm: Algorithm,
}

#[derive(Debug, thiserror::Error)]
pub enum OpError {
    #[error("{0}")]
    Crypto(#[from] CryptoError),
    #[error("destination already exists: {}", .0.display())]
    DestinationExists(PathBuf),
    #[error("not enough free space: need {needed} bytes, have {available}")]
    NoSpace { needed: u64, available: u64 },
    #[error("source file changed while it was being processed")]
    SourceChanged,
    #[error("verification failed after {0}")]
    VerificationFailed(&'static str),
    #[error("{0}")]
    Other(String),
}

impl From<std::io::Error> for OpError {
    fn from(e: std::io::Error) -> Self {
        OpError::Other(format!("io error: {e}"))
    }
}

impl From<FormatError> for OpError {
    fn from(e: FormatError) -> Self {
        OpError::Other(format!("invalid container: {e}"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Plain,
    Encrypted,
    /// A leftover `<name>.amo-tmp` or `<name>.dec-tmp` from an interrupted run.
    Incomplete,
    Directory,
    Symlink,
}

/// Classify a path. Reads at most the 8-byte magic of regular files.
pub fn inspect(path: &Path) -> std::io::Result<FileKind> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Ok(FileKind::Symlink);
    }
    if meta.is_dir() {
        return Ok(FileKind::Directory);
    }
    if !meta.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    if has_temp_suffix(path) {
        return Ok(FileKind::Incomplete);
    }
    let mut f = File::open(path)?;
    let mut magic = [0u8; 8];
    match f.read(&mut magic) {
        Ok(8) if &magic == MAGIC => Ok(FileKind::Encrypted),
        _ => Ok(FileKind::Plain),
    }
}

/// True for files produced by an interrupted operation.
///
/// Matches `<name>.amo-tmp`, `<name>.dec-tmp` and collision variants such as
/// `<name>.amo-tmp.1`.
pub fn has_temp_suffix(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    temp_parts(name).is_some()
}

/// Classify a temp filename: `Some(("encrypt" | "decrypt", original_name))`.
pub fn temp_parts(name: &str) -> Option<(&'static str, &str)> {
    let mut base = name;
    if let Some((b, n)) = name.rsplit_once('.') {
        if !n.is_empty()
            && n.chars().all(|c| c.is_ascii_digit())
            && (b.ends_with(TMP_SUFFIX) || b.ends_with(DEC_TMP_SUFFIX))
        {
            base = b;
        }
    }
    if let Some(pre) = base.strip_suffix(TMP_SUFFIX) {
        if !pre.is_empty() {
            return Some(("encrypt", pre));
        }
    }
    if let Some(pre) = base.strip_suffix(DEC_TMP_SUFFIX) {
        if !pre.is_empty() {
            return Some(("decrypt", pre));
        }
    }
    None
}

/// The `.amo` path a plain file would get.
pub fn encrypted_path_for(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".");
    s.push(ENC_EXT);
    PathBuf::from(s)
}

/// The plaintext path an `.amo` file would be restored to.
pub fn plaintext_path_for(path: &Path) -> PathBuf {
    let name = match path.file_name().and_then(|n| n.to_str()) {
        Some(n) => n,
        None => return PathBuf::from(path),
    };
    let stripped = name.strip_suffix(&format!(".{ENC_EXT}")).unwrap_or(name);
    path.with_file_name(stripped)
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn file_name_of(p: &Path) -> String {
    p.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file")
        .to_string()
}

fn mime_of(p: &Path) -> String {
    mime_guess::from_path(p)
        .first_raw()
        .unwrap_or("application/octet-stream")
        .to_string()
}

/// Free space in bytes available to the caller on the filesystem of `dir`.
fn free_space(dir: &Path) -> u64 {
    let c = match std::ffi::CString::new(dir.as_os_str().as_bytes()) {
        Ok(c) => c,
        Err(_) => return u64::MAX,
    };
    let mut st = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: statvfs writes into the buffer; it is read only on success.
    if unsafe { libc::statvfs(c.as_ptr(), st.as_mut_ptr()) } == 0 {
        let s = unsafe { st.assume_init() };
        s.f_bavail.saturating_mul(s.f_bsize)
    } else {
        u64::MAX
    }
}

/// Create a new file exclusively (O_EXCL) with mode 0o600.
fn create_exclusive(path: &Path) -> Result<File, OpError> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| {
            OpError::Other(format!(
                "cannot create temporary file {}: {e}",
                path.display()
            ))
        })
}

/// A temp path that does not exist yet: `<dest><suffix>`, then
/// `<dest><suffix>.1`, `.2`, ... Existing leftovers are never reused.
fn fresh_temp_path(dest: &Path, suffix: &str) -> PathBuf {
    let base = format!("{}{}", dest.display(), suffix);
    let mut candidate = PathBuf::from(&base);
    let mut n = 1u32;
    while candidate.exists() {
        candidate = PathBuf::from(format!("{base}.{n}"));
        n += 1;
    }
    candidate
}

fn fsync_dir(dir: &Path) -> std::io::Result<()> {
    File::open(dir)?.sync_all()
}

/// unlink() never follows symlinks.
fn remove_file(path: &Path) -> std::io::Result<()> {
    fs::remove_file(path)
}

/// Compute SHA-256 and length of a file (streamed, constant memory).
pub fn hash_file(path: &Path) -> Result<(u64, String), OpError> {
    let mut f = BufReader::new(File::open(path)?);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hex::encode(hasher.finalize())))
}

fn check_space(parent: &Path, needed: u64) -> Result<(), OpError> {
    let free = free_space(parent);
    if free < needed {
        return Err(OpError::NoSpace {
            needed,
            available: free,
        });
    }
    Ok(())
}

fn parent_of(p: &Path) -> PathBuf {
    p.parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Encrypt `src` into `dest` (usually `src.amo`).
///
/// Order of operations:
/// 1. hash the source and record size / mtime,
/// 2. stream it chunk by chunk into an exclusively created temp file,
/// 3. flush + fsync, then decrypt the temp file back and compare the hash,
/// 4. atomically rename the temp file to `dest` and fsync the directory,
/// 5. remove the original.
///
/// Any failure before step 4 leaves the original untouched.
pub fn encrypt_file(
    src: &Path,
    dest: &Path,
    master: &SecretKey,
    cfg: &EncryptConfig,
    progress: Progress,
) -> Result<Header, OpError> {
    let meta = fs::symlink_metadata(src)?;
    if !meta.is_file() {
        return Err(OpError::Other("source is not a regular file".into()));
    }
    if dest.exists() {
        return Err(OpError::DestinationExists(dest.to_path_buf()));
    }
    let parent = parent_of(dest);
    let src_mtime = meta.modified().ok();

    let (src_size, src_hash) = hash_file(src)?;
    if src_size != meta.len() {
        return Err(OpError::SourceChanged);
    }

    let header = Header::new_with_algorithm(
        cfg.algorithm,
        cfg.kdf.clone(),
        cfg.chunk_size,
        src_size,
        src_hash,
        file_name_of(src),
        mime_of(src),
        meta.permissions().mode() & 0o777,
        now_unix(),
    );
    let header_bytes = header.to_bytes()?;
    let file_key = derive_file_key(master, &header.file_salt)?;

    // The container temporarily coexists with the original; keep a margin so
    // the disk is never filled to the brim.
    check_space(&parent, header.container_size() + 8 * 1024 * 1024)?;

    // Sibling temp name as shown in the design: `movie.mkv.amo-tmp` sits
    // next to `movie.mkv` while the container is being written.
    let tmp = fresh_temp_path(src, TMP_SUFFIX);
    let mut out = create_exclusive(&tmp)?;
    let written = write_encrypted(&mut out, src, &header, &header_bytes, &file_key, progress);
    let flushed = written.and_then(|_| {
        out.flush()?;
        out.sync_all()?;
        Ok(())
    });
    if let Err(e) = flushed {
        drop(out);
        let _ = remove_file(&tmp);
        return Err(e);
    }
    drop(out);

    if let Err(e) = verify_container(&tmp, &header, &file_key) {
        let _ = remove_file(&tmp);
        return Err(e);
    }
    if let Some(mtime) = src_mtime {
        if fs::symlink_metadata(src).and_then(|m| m.modified()).ok() != Some(mtime) {
            // The original changed during encryption; keep both files.
            return Err(OpError::SourceChanged);
        }
    }

    // Point of no return: the verified container replaces the original name.
    fs::rename(&tmp, dest).map_err(|e| OpError::Other(format!("final rename failed: {e}")))?;
    let _ = fsync_dir(&parent);
    remove_file(src).map_err(|e| {
        OpError::Other(format!(
            "encrypted file was written but the original could not be removed: {e}"
        ))
    })?;
    let _ = fsync_dir(&parent);
    progress(src_size, src_size);
    Ok(header)
}

/// Stream `src` into an `.amo` container. The caller flushes and syncs.
fn write_encrypted(
    out: &mut File,
    src: &Path,
    header: &Header,
    header_bytes: &[u8],
    file_key: &SecretKey,
    progress: Progress,
) -> Result<(), OpError> {
    let mut writer = BufWriter::with_capacity(256 * 1024, out);
    write_header(&mut writer, header)?;
    let mut reader = BufReader::with_capacity(256 * 1024, File::open(src)?);
    let mut plain = vec![0u8; header.chunk_size as usize];
    let algo = header.algorithm()?;
    let mut done = 0u64;
    for index in 0..header.chunk_count() {
        let want = header.chunk_len(index) as usize;
        reader.read_exact(&mut plain[..want])?;
        let nonce = random_nonce_bytes(algo);
        let sealed = seal_chunk_with(algo, file_key, &nonce, header_bytes, index, &plain[..want])?;
        writer.write_all(&nonce)?;
        writer.write_all(&sealed)?;
        done += want as u64;
        progress(done, header.size);
    }
    // The source must not have grown while we were reading it.
    let mut probe = [0u8; 1];
    if reader.read(&mut probe)? != 0 {
        return Err(OpError::SourceChanged);
    }
    plain.zeroize();
    writer.flush()?;
    Ok(())
}

/// Decrypt every chunk of a finished container and compare the plaintext hash.
fn verify_container(path: &Path, header: &Header, file_key: &SecretKey) -> Result<(), OpError> {
    let mut reader = File::open(path)?;
    let header_bytes = header.to_bytes()?;
    let algo = header.algorithm()?;
    let mut nonce = vec![0u8; header.nonce_len_bytes()];
    let mut ct = vec![0u8; header.chunk_size as usize + header.tag_len_bytes()];
    let mut hasher = Sha256::new();
    for index in 0..header.chunk_count() {
        reader.seek(SeekFrom::Start(header.chunk_offset(index)))?;
        let clen = header.chunk_len(index) as usize + header.tag_len_bytes();
        reader.read_exact(&mut nonce)?;
        reader.read_exact(&mut ct[..clen])?;
        let mut plain = open_chunk_with(algo, file_key, &nonce, &header_bytes, index, &ct[..clen])?;
        hasher.update(&plain);
        plain.zeroize();
    }
    if hex::encode(hasher.finalize()) != header.sha256 {
        return Err(OpError::VerificationFailed("checksum mismatch"));
    }
    Ok(())
}

/// Decrypt `src` (an `.amo` container) into `dest`, verifying the plaintext
/// hash before the container is removed.
pub fn decrypt_file(
    src: &Path,
    dest: &Path,
    master: &SecretKey,
    progress: Progress,
) -> Result<Header, OpError> {
    if dest.exists() {
        return Err(OpError::DestinationExists(dest.to_path_buf()));
    }
    let opened = open_with_master_key(src, master)?;
    let parent = parent_of(dest);
    check_space(&parent, opened.header.size + 8 * 1024 * 1024)?;

    let tmp = fresh_temp_path(dest, DEC_TMP_SUFFIX);
    let mut out = create_exclusive(&tmp)?;
    let written = write_decrypted(&mut out, src, &opened, progress);
    let flushed = written.and_then(|_| {
        out.flush()?;
        out.sync_all()?;
        Ok(())
    });
    if let Err(e) = flushed {
        drop(out);
        let _ = remove_file(&tmp);
        return Err(e);
    }
    drop(out);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(opened.header.mode));
    }

    fs::rename(&tmp, dest).map_err(|e| OpError::Other(format!("final rename failed: {e}")))?;
    let _ = fsync_dir(&parent);
    remove_file(src).map_err(|e| {
        OpError::Other(format!(
            "decrypted file was written but the container could not be removed: {e}"
        ))
    })?;
    let _ = fsync_dir(&parent);
    progress(opened.header.size, opened.header.size);
    Ok(opened.header)
}

/// Stream a container into a plaintext temp file, verifying the hash.
fn write_decrypted(
    out: &mut File,
    src: &Path,
    opened: &OpenedFile,
    progress: Progress,
) -> Result<(), OpError> {
    let mut reader = File::open(src)?;
    let mut writer = BufWriter::with_capacity(256 * 1024, out);
    let algo = opened.header.algorithm()?;
    let mut nonce = vec![0u8; opened.header.nonce_len_bytes()];
    let mut ct = vec![0u8; opened.header.chunk_size as usize + opened.header.tag_len_bytes()];
    let mut hasher = Sha256::new();
    let mut done = 0u64;
    for index in 0..opened.header.chunk_count() {
        reader.seek(SeekFrom::Start(opened.header.chunk_offset(index)))?;
        let clen = opened.header.chunk_len(index) as usize + opened.header.tag_len_bytes();
        reader.read_exact(&mut nonce)?;
        reader.read_exact(&mut ct[..clen])?;
        let mut plain = open_chunk_with(
            algo,
            &opened.key,
            &nonce,
            &opened.header_bytes,
            index,
            &ct[..clen],
        )?;
        writer.write_all(&plain)?;
        hasher.update(&plain);
        done += plain.len() as u64;
        progress(done, opened.header.size);
        plain.zeroize();
    }
    if hex::encode(hasher.finalize()) != opened.header.sha256 {
        return Err(OpError::VerificationFailed("checksum mismatch"));
    }
    writer.flush()?;
    Ok(())
}
