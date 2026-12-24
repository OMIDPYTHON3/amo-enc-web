//! Random-access, RAM-only decryption for streaming.
//!
//! A [`DecryptedReader`] holds the container header and the per-file key. Each
//! read seeks to the chunk that covers the requested offset, decrypts just that
//! chunk into a heap buffer, and returns the requested slice. Buffers are
//! dropped (and zeroized) when the read completes. No plaintext is ever
//! written to disk.
//!
//! A small LRU cache of recently decrypted chunks is kept so that sequential
//! video playback, which typically issues many small range requests, does not
//! re-decrypt the same 1 MiB chunk repeatedly. The cache is bounded, zeroized
//! on eviction and dropped with the reader.

use crate::crypto::engine::*;
use crate::crypto::format::*;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

/// Maximum plaintext bytes held in the chunk cache per reader.
const CACHE_BYTES: usize = 4 * 1024 * 1024;

/// Authentication failure or container problem surfaced to HTTP handlers.
#[derive(Debug, thiserror::Error)]
pub enum StreamError {
    #[error("container is not readable: {0}")]
    Io(#[from] io::Error),
    #[error("decryption failed: wrong password or corrupted data")]
    Decrypt,
    #[error("invalid container header")]
    Format,
}

impl From<CryptoError> for StreamError {
    fn from(e: CryptoError) -> Self {
        match e {
            CryptoError::Io(io) => StreamError::Io(io),
            CryptoError::Format(_) => StreamError::Format,
            _ => StreamError::Decrypt,
        }
    }
}

pub struct DecryptedReader {
    path: PathBuf,
    pub header: Header,
    header_bytes: Vec<u8>,
    key: SecretKey,
    cache: VecDeque<(u64, Vec<u8>)>,
    cache_bytes: usize,
    cache_limit: usize,
    /// Total bytes of plaintext decrypted so far (diagnostics only).
    pub bytes_decrypted: u64,
    pub chunks_decrypted: u64,
}

impl DecryptedReader {
    /// Open a container for streaming. Authenticates chunk 0 immediately so a
    /// wrong password is reported before any data is served.
    pub fn open(path: &Path, master: &SecretKey) -> Result<Self, StreamError> {
        let opened = open_with_master_key(path, master)?;
        let cache_limit = CACHE_BYTES.min(opened.header.chunk_size as usize * 4);
        Ok(Self {
            path: path.to_path_buf(),
            header: opened.header,
            header_bytes: opened.header_bytes,
            key: opened.key,
            cache: VecDeque::new(),
            cache_bytes: 0,
            cache_limit,
            bytes_decrypted: 0,
            chunks_decrypted: 0,
        })
    }

    /// Decrypt the whole file into memory (small files only; callers check size).
    pub fn read_all(&mut self, max_bytes: usize) -> Result<Vec<u8>, StreamError> {
        if self.header.size > max_bytes as u64 {
            return Err(StreamError::Format);
        }
        let mut out = vec![0u8; self.header.size as usize];
        if self.header.size == 0 {
            return Ok(out);
        }
        let mut filled = 0usize;
        while filled < out.len() {
            let (_, offset, plain) = self.chunk_covering(filled as u64)?;
            let take = (plain.len() - offset).min(out.len() - filled);
            out[filled..filled + take].copy_from_slice(&plain[offset..offset + take]);
            filled += take;
        }
        Ok(out)
    }

    /// Read `len` plaintext bytes starting at `offset` into `buf`, which must
    /// be at least `len` bytes long. Returns the number of bytes read.
    pub fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, StreamError> {
        let len = buf.len();
        if offset >= self.header.size || len == 0 {
            return Ok(0);
        }
        let end = (offset + len as u64).min(self.header.size);
        let mut filled = 0usize;
        let mut pos = offset;
        while pos < end {
            let (chunk_index, off, plain) = self.chunk_covering(pos)?;
            let _ = chunk_index;
            let avail = plain.len() - off;
            let take = avail.min((end - pos) as usize);
            buf[filled..filled + take].copy_from_slice(&plain[off..off + take]);
            filled += take;
            pos += take as u64;
        }
        Ok(filled)
    }

    /// Return the cached chunk for `index`, decrypting it if needed.
    fn chunk(&mut self, index: u64) -> Result<Vec<u8>, StreamError> {
        if let Some(pos) = self.cache.iter().position(|(i, _)| *i == index) {
            let (_, data) = self.cache.remove(pos).unwrap();
            let out = data.clone();
            self.cache.push_back((index, data));
            return Ok(out);
        }
        let plain = self.decrypt_chunk(index)?;
        self.cache_bytes += plain.len();
        self.cache.push_back((index, plain.clone()));
        while self.cache_bytes > self.cache_limit && self.cache.len() > 1 {
            if let Some((_, mut old)) = self.cache.pop_front() {
                self.cache_bytes -= old.len();
                old.zeroize();
            }
        }
        Ok(plain)
    }

    fn decrypt_chunk(&mut self, index: u64) -> Result<Vec<u8>, StreamError> {
        let algo = self.header.algorithm().map_err(|_| StreamError::Format)?;
        let clen = self.header.chunk_len(index) as usize + self.header.tag_len_bytes();
        let mut nonce = vec![0u8; self.header.nonce_len_bytes()];
        let mut ct = vec![0u8; clen];
        let mut file = File::open(&self.path)?;
        file.seek(SeekFrom::Start(self.header.chunk_offset(index)))?;
        file.read_exact(&mut nonce)?;
        file.read_exact(&mut ct)?;
        let plain = open_chunk_with(algo, &self.key, &nonce, &self.header_bytes, index, &ct)?;
        ct.zeroize();
        nonce.zeroize();
        self.bytes_decrypted += plain.len() as u64;
        self.chunks_decrypted += 1;
        Ok(plain)
    }

    /// Chunk index, offset inside the chunk, and the plaintext of the chunk
    /// that covers `offset`.
    fn chunk_covering(&mut self, offset: u64) -> Result<(u64, usize, Vec<u8>), StreamError> {
        let cs = self.header.chunk_size as u64;
        let index = offset / cs;
        let off = (offset % cs) as usize;
        let plain = self.chunk(index)?;
        Ok((index, off, plain))
    }

    /// Drop all cached plaintext.
    pub fn evict_all(&mut self) {
        while let Some((_, mut d)) = self.cache.pop_front() {
            d.zeroize();
        }
        self.cache_bytes = 0;
    }

    /// Plaintext bytes currently held in the chunk cache (for tests/diagnostics).
    pub fn cached_bytes(&self) -> usize {
        self.cache_bytes
    }
}

impl Drop for DecryptedReader {
    fn drop(&mut self) {
        self.evict_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ops::{decrypt_file, encrypt_file, EncryptConfig};

    fn kdf() -> KdfParams {
        KdfParams {
            m_kib: 8192,
            t: 1,
            p: 1,
            salt: random_salt_hex(),
        }
    }

    #[test]
    fn random_access_matches_plaintext() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("blob.bin");
        let mut data = vec![0u8; 3 * 1024 * 1024 + 12345];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i * 7 % 251) as u8;
        }
        std::fs::write(&src, &data).unwrap();
        let master = SecretKey::random();
        let cfg = EncryptConfig {
            kdf: kdf(),
            chunk_size: 1024 * 1024,
            algorithm: Algorithm::XChaCha20Poly1305,
        };
        let dest = dir.path().join("blob.bin.amo");
        encrypt_file(&src, &dest, &master, &cfg, &mut |_, _| {}).unwrap();
        assert!(!src.exists());

        let mut r = DecryptedReader::open(&dest, &master).unwrap();
        assert_eq!(r.header.size, data.len() as u64);
        let mut buf = vec![0u8; 100];
        assert_eq!(r.read_at(1024 * 1024 - 50, &mut buf).unwrap(), 100);
        assert_eq!(&buf[..], &data[1024 * 1024 - 50..1024 * 1024 + 50]);
        assert_eq!(r.read_at(0, &mut buf).unwrap(), 100);
        assert_eq!(&buf[..], &data[..100]);
        let tail = data.len() - 10;
        assert_eq!(r.read_at(tail as u64, &mut buf).unwrap(), 10);
        assert_eq!(&buf[..10], &data[tail..]);
        assert_eq!(r.read_at(data.len() as u64 + 5, &mut buf).unwrap(), 0);
        assert!(r.chunks_decrypted <= 4);

        let all = r.read_all(usize::MAX).unwrap();
        assert_eq!(all, data);

        // restore and compare
        let mut progress = |_, _| {};
        decrypt_file(&dest, &src, &master, &mut progress).unwrap();
        assert_eq!(std::fs::read(&src).unwrap(), data);
    }

    #[test]
    fn empty_file() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("empty.txt");
        std::fs::write(&src, b"").unwrap();
        let master = SecretKey::random();
        let cfg = EncryptConfig {
            kdf: kdf(),
            chunk_size: 1024 * 1024,
            algorithm: Algorithm::XChaCha20Poly1305,
        };
        let dest = dir.path().join("empty.txt.amo");
        encrypt_file(&src, &dest, &master, &cfg, &mut |_, _| {}).unwrap();
        let mut r = DecryptedReader::open(&dest, &master).unwrap();
        assert_eq!(r.header.size, 0);
        let mut buf = [0u8; 1];
        assert_eq!(r.read_at(0, &mut buf).unwrap(), 0);
        assert!(r.read_all(10).unwrap().is_empty());
        let mut progress = |_, _| {};
        decrypt_file(&dest, &src, &master, &mut progress).unwrap();
        assert_eq!(std::fs::metadata(&src).unwrap().len(), 0);
    }
}
