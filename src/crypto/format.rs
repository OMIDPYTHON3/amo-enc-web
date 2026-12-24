//! `.amo` encrypted container format.
//!
//! Layout (all integers little-endian):
//!
//! ```text
//! magic      "AMOENC1\0"                          8 bytes
//! header_len u32                                  4 bytes
//! header     JSON (see [`Header`])                 N bytes
//! chunk 0    nonce(24) ‖ ciphertext ‖ tag(16)
//! chunk 1    nonce(24) ‖ ciphertext ‖ tag(16)
//! ...
//! ```
//!
//! Every chunk is sealed independently with the algorithm selected for the
//! file (XChaCha20-Poly1305 or AES-256-GCM) and a fresh random nonce, so a
//! reader can jump to any chunk without processing the preceding data (random
//! access for video seeking and HTTP Range). The serialized header and the
//! chunk index are bound into every tag as additional authenticated data,
//! which prevents header tampering and chunk reordering. The algorithm and its
//! nonce/tag sizes are recorded in the header, so readers auto-detect the
//! cipher without out-of-band configuration.
//!
//! The data offset is not stored: it is always `12 + header_len`, which keeps
//! the header self-contained (its own serialization cannot depend on itself).

use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::{self, Read, Write};
use std::str::FromStr;

pub const MAGIC: &[u8; 8] = b"AMOENC1\0";
pub const FORMAT_VERSION: u32 = 1;
/// Authentication tag length (both supported AEADs use a 16-byte tag).
pub const TAG_LEN: usize = 16;
/// XChaCha20-Poly1305 nonce length.
pub const XCHACHA_NONCE_LEN: usize = 24;
/// AES-256-GCM nonce length.
pub const AES_GCM_NONCE_LEN: usize = 12;
/// Backwards-compatible name for the legacy XChaCha20 nonce length.
pub const NONCE_LEN: usize = XCHACHA_NONCE_LEN;
pub const SALT_LEN: usize = 16;
/// Size of the fixed part preceding the JSON header.
pub const PREAMBLE_LEN: usize = MAGIC.len() + 4;
/// Maximum accepted header size; guards against crafted files.
pub const MAX_HEADER_LEN: u32 = 64 * 1024;
/// Default plaintext bytes per chunk (1 MiB).
pub const DEFAULT_CHUNK_SIZE: u32 = 1024 * 1024;
pub const MIN_CHUNK_SIZE: u32 = 64 * 1024;
pub const MAX_CHUNK_SIZE: u32 = 16 * 1024 * 1024;
/// File extension produced by the encryptor.
pub const ENC_EXT: &str = "amo";
/// Suffix of the temporary file written before the atomic rename.
pub const TMP_SUFFIX: &str = ".amo-tmp";

pub const ALGO_XCHACHA20_POLY1305: &str = "xchacha20poly1305";
pub const ALGO_AES_256_GCM: &str = "aes-256-gcm";
pub const KDF_ARGON2ID: &str = "argon2id";

/// Authenticated encryption algorithms supported by `.amo` containers.
///
/// The stable identifiers written to headers and `config.toml` are
/// `xchacha20poly1305` and `aes-256-gcm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Algorithm {
    #[default]
    XChaCha20Poly1305,
    Aes256Gcm,
}

impl Algorithm {
    pub const ALL: [Algorithm; 2] = [Algorithm::XChaCha20Poly1305, Algorithm::Aes256Gcm];

    pub fn id(self) -> &'static str {
        match self {
            Self::XChaCha20Poly1305 => ALGO_XCHACHA20_POLY1305,
            Self::Aes256Gcm => ALGO_AES_256_GCM,
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::XChaCha20Poly1305 => "XChaCha20-Poly1305",
            Self::Aes256Gcm => "AES-256-GCM",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        match id {
            ALGO_XCHACHA20_POLY1305 => Some(Self::XChaCha20Poly1305),
            ALGO_AES_256_GCM => Some(Self::Aes256Gcm),
            _ => None,
        }
    }

    /// Random nonce length in bytes for this algorithm.
    pub fn nonce_len(self) -> usize {
        match self {
            Self::XChaCha20Poly1305 => XCHACHA_NONCE_LEN,
            Self::Aes256Gcm => AES_GCM_NONCE_LEN,
        }
    }

    /// Authentication tag length in bytes for this algorithm.
    pub fn tag_len(self) -> usize {
        TAG_LEN
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

impl FromStr for Algorithm {
    type Err = FormatError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_id(s).ok_or_else(|| FormatError::UnsupportedAlgo(s.to_string()))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KdfParams {
    /// Argon2id memory cost in KiB.
    pub m_kib: u32,
    /// Argon2id time cost (passes).
    pub t: u32,
    /// Argon2id parallelism.
    pub p: u32,
    /// Hex-encoded 16-byte salt used for master key derivation.
    pub salt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Header {
    pub version: u32,
    /// Stable algorithm identifier (`xchacha20poly1305` or `aes-256-gcm`).
    pub algo: String,
    /// Algorithm nonce length in bytes (24 for XChaCha20-Poly1305, 12 for
    /// AES-256-GCM). New headers record it explicitly; legacy headers that
    /// predate the field leave it absent and derive it from the algorithm id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce_len: Option<u8>,
    /// Authentication tag length in bytes appended to every chunk (16 for both
    /// supported algorithms). New headers record it; legacy headers omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag_len: Option<u8>,
    /// Master-password KDF identifier. Must be `argon2id`.
    pub kdf: String,
    /// Parameters used to derive the master key from the password.
    pub master_kdf: KdfParams,
    /// Hex-encoded random per-file salt; the file key is derived from the
    /// master key and this salt with HKDF-SHA256.
    pub file_salt: String,
    /// Plaintext bytes per chunk.
    pub chunk_size: u32,
    /// Total plaintext length in bytes.
    pub size: u64,
    /// Hex SHA-256 of the complete plaintext. Verified after encryption before
    /// the original file is removed, and checked when the file is opened.
    pub sha256: String,
    /// Original file name (basename only).
    pub original_name: String,
    /// Original MIME type, best effort.
    pub original_mime: String,
    /// Original permission bits (0o777), restored on decryption.
    pub mode: u32,
    /// Unix seconds the file was encrypted.
    pub created: i64,
}

#[derive(Debug, thiserror::Error)]
pub enum FormatError {
    #[error("not an .amo container (bad magic)")]
    BadMagic,
    #[error("unsupported .amo format version: {0}")]
    UnsupportedVersion(u32),
    #[error("unsupported encryption algorithm: {0}")]
    UnsupportedAlgo(String),
    #[error("unsupported key derivation function: {0}")]
    UnsupportedKdf(String),
    #[error("invalid or corrupted .amo header")]
    InvalidHeader,
    #[error("io error: {0}")]
    Io(#[from] io::Error),
}

impl Header {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        master_kdf: KdfParams,
        chunk_size: u32,
        size: u64,
        sha256_hex: String,
        original_name: String,
        original_mime: String,
        mode: u32,
        created: i64,
    ) -> Self {
        Self::new_with_algorithm(
            Algorithm::XChaCha20Poly1305,
            master_kdf,
            chunk_size,
            size,
            sha256_hex,
            original_name,
            original_mime,
            mode,
            created,
        )
    }

    /// Build a header for an explicit AEAD algorithm and record its metadata.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_algorithm(
        algo: Algorithm,
        master_kdf: KdfParams,
        chunk_size: u32,
        size: u64,
        sha256_hex: String,
        original_name: String,
        original_mime: String,
        mode: u32,
        created: i64,
    ) -> Self {
        Self {
            version: FORMAT_VERSION,
            algo: algo.id().to_string(),
            nonce_len: Some(algo.nonce_len() as u8),
            tag_len: Some(algo.tag_len() as u8),
            kdf: KDF_ARGON2ID.to_string(),
            master_kdf,
            file_salt: crate::crypto::engine::random_salt_hex(),
            chunk_size,
            size,
            sha256: sha256_hex,
            original_name,
            original_mime,
            mode,
            created,
        }
    }

    /// Parse the supported algorithm identifier recorded in this header.
    pub fn algorithm(&self) -> Result<Algorithm, FormatError> {
        Algorithm::from_id(&self.algo)
            .ok_or_else(|| FormatError::UnsupportedAlgo(self.algo.clone()))
    }

    /// Effective nonce length in bytes (explicit metadata or algorithm default).
    pub fn nonce_len_bytes(&self) -> usize {
        self.nonce_len
            .map(usize::from)
            .or_else(|| self.algorithm().ok().map(Algorithm::nonce_len))
            .unwrap_or(XCHACHA_NONCE_LEN)
    }

    /// Effective authentication tag length in bytes.
    pub fn tag_len_bytes(&self) -> usize {
        self.tag_len
            .map(usize::from)
            .or_else(|| self.algorithm().ok().map(Algorithm::tag_len))
            .unwrap_or(TAG_LEN)
    }

    /// Serialize to the canonical JSON bytes that are written to disk and
    /// used as AAD for every chunk.
    pub fn to_bytes(&self) -> Result<Vec<u8>, FormatError> {
        serde_json::to_vec(self).map_err(|_| FormatError::InvalidHeader)
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, FormatError> {
        let h: Header = serde_json::from_slice(b).map_err(|_| FormatError::InvalidHeader)?;
        h.validate()?;
        Ok(h)
    }

    pub fn validate(&self) -> Result<(), FormatError> {
        if self.version != FORMAT_VERSION {
            return Err(FormatError::UnsupportedVersion(self.version));
        }
        let algo = self.algorithm()?;
        match algo {
            Algorithm::Aes256Gcm => {
                // AES headers must always record their nonce/tag metadata.
                if self.nonce_len != Some(algo.nonce_len() as u8)
                    || self.tag_len != Some(algo.tag_len() as u8)
                {
                    return Err(FormatError::InvalidHeader);
                }
            }
            Algorithm::XChaCha20Poly1305 => {
                // Legacy headers omit these fields (defaults are derived from
                // the algorithm id); if present they must match exactly.
                if self
                    .nonce_len
                    .is_some_and(|n| n as usize != algo.nonce_len())
                    || self.tag_len.is_some_and(|t| t as usize != algo.tag_len())
                {
                    return Err(FormatError::InvalidHeader);
                }
            }
        }
        if self.kdf != KDF_ARGON2ID {
            return Err(FormatError::UnsupportedKdf(self.kdf.clone()));
        }
        if self.master_kdf.p == 0
            || self.master_kdf.p > 8
            || self.master_kdf.t == 0
            || self.master_kdf.t > 16
        {
            return Err(FormatError::InvalidHeader);
        }
        if self.master_kdf.m_kib < 1024 || self.master_kdf.m_kib > 4 * 1024 * 1024 {
            return Err(FormatError::InvalidHeader);
        }
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&self.chunk_size) {
            return Err(FormatError::InvalidHeader);
        }
        if hex::decode(&self.master_kdf.salt).map_or(true, |s| s.len() != SALT_LEN) {
            return Err(FormatError::InvalidHeader);
        }
        if hex::decode(&self.file_salt).map_or(true, |s| s.len() != SALT_LEN) {
            return Err(FormatError::InvalidHeader);
        }
        if hex::decode(&self.sha256).map_or(true, |s| s.len() != 32) {
            return Err(FormatError::InvalidHeader);
        }
        if self.original_name.contains(['/', '\0']) {
            return Err(FormatError::InvalidHeader);
        }
        Ok(())
    }

    /// Byte offset of chunk 0 inside the container.
    pub fn data_offset(&self) -> u64 {
        (PREAMBLE_LEN + self.to_bytes().map(|b| b.len()).unwrap_or(0)) as u64
    }

    /// Number of chunks required to hold `size` plaintext bytes. An empty
    /// file still has a single (empty) authenticated chunk.
    pub fn chunk_count(&self) -> u64 {
        if self.size == 0 {
            1
        } else {
            self.size.div_ceil(self.chunk_size as u64)
        }
    }

    /// Plaintext length of chunk `index`.
    pub fn chunk_len(&self, index: u64) -> u64 {
        if self.size == 0 {
            return 0;
        }
        let cs = self.chunk_size as u64;
        let start = index * cs;
        if start >= self.size {
            0
        } else {
            (self.size - start).min(cs)
        }
    }

    /// Byte offset of the chunk record (nonce start) inside the container.
    pub fn chunk_offset(&self, index: u64) -> u64 {
        let record =
            self.nonce_len_bytes() as u64 + self.chunk_size as u64 + self.tag_len_bytes() as u64;
        self.data_offset() + index * record
    }

    /// Total container size in bytes.
    pub fn container_size(&self) -> u64 {
        self.chunk_offset(self.chunk_count().saturating_sub(1))
            + self.nonce_len_bytes() as u64
            + self.chunk_len(self.chunk_count() - 1)
            + self.tag_len_bytes() as u64
    }
}

/// Read and validate the fixed preamble from `r`; returns the header length.
pub fn read_preamble(r: &mut impl Read) -> Result<u32, FormatError> {
    let mut magic = [0u8; 8];
    r.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(FormatError::BadMagic);
    }
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len);
    if len == 0 || len > MAX_HEADER_LEN {
        return Err(FormatError::InvalidHeader);
    }
    Ok(len)
}

/// Write magic + header length + header and return the new data offset.
pub fn write_header(w: &mut impl Write, header: &Header) -> Result<u64, FormatError> {
    let bytes = header.to_bytes()?;
    w.write_all(MAGIC)?;
    w.write_all(&(bytes.len() as u32).to_le_bytes())?;
    w.write_all(&bytes)?;
    Ok((PREAMBLE_LEN + bytes.len()) as u64)
}

/// Read the header from a file on disk, given its already opened handle.
pub fn read_header_file(file: &mut std::fs::File) -> Result<(Header, Vec<u8>), FormatError> {
    use std::io::{Seek, SeekFrom};
    file.seek(SeekFrom::Start(0))?;
    let len = read_preamble(file)?;
    let mut buf = vec![0u8; len as usize];
    file.read_exact(&mut buf)?;
    let h = Header::from_bytes(&buf)?;
    Ok((h, buf))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn sample() -> Header {
        let kdf = KdfParams {
            m_kib: 65536,
            t: 3,
            p: 1,
            salt: hex::encode([7u8; SALT_LEN]),
        };
        Header::new(
            kdf,
            DEFAULT_CHUNK_SIZE,
            5_000_000,
            hex::encode([9u8; 32]),
            "movie.mkv".into(),
            "video/x-matroska".into(),
            0o644,
            1_700_000_000,
        )
    }

    #[test]
    fn roundtrip_header() {
        let h = sample();
        assert_eq!(h.algo, ALGO_XCHACHA20_POLY1305);
        assert_eq!(h.nonce_len, Some(XCHACHA_NONCE_LEN as u8));
        assert_eq!(h.tag_len, Some(TAG_LEN as u8));
        assert_eq!(h.nonce_len_bytes(), XCHACHA_NONCE_LEN);
        assert_eq!(h.tag_len_bytes(), TAG_LEN);
        assert_eq!(h.algorithm().unwrap(), Algorithm::XChaCha20Poly1305);
        let bytes = h.to_bytes().unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["algo"], ALGO_XCHACHA20_POLY1305);
        assert_eq!(json["nonce_len"], XCHACHA_NONCE_LEN);
        assert_eq!(json["tag_len"], TAG_LEN);
        let back = Header::from_bytes(&bytes).unwrap();
        assert_eq!(h, back);
        assert_eq!(h.data_offset(), (PREAMBLE_LEN + bytes.len()) as u64);
    }

    #[test]
    fn aes_header_records_algorithm_and_metadata() {
        let h = Header::new_with_algorithm(
            Algorithm::Aes256Gcm,
            sample().master_kdf,
            DEFAULT_CHUNK_SIZE,
            5_000_000,
            hex::encode([9u8; 32]),
            "movie.mkv".into(),
            "video/x-matroska".into(),
            0o644,
            1_700_000_000,
        );
        h.validate().unwrap();
        assert_eq!(h.algo, ALGO_AES_256_GCM);
        assert_eq!(h.nonce_len, Some(AES_GCM_NONCE_LEN as u8));
        assert_eq!(h.tag_len, Some(TAG_LEN as u8));
        assert_eq!(h.nonce_len_bytes(), AES_GCM_NONCE_LEN);
        assert_eq!(h.tag_len_bytes(), TAG_LEN);
        assert_eq!(h.algorithm().unwrap(), Algorithm::Aes256Gcm);
        let bytes = h.to_bytes().unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["algo"], ALGO_AES_256_GCM);
        assert_eq!(json["nonce_len"], AES_GCM_NONCE_LEN);
        assert_eq!(json["tag_len"], TAG_LEN);
        assert_eq!(Header::from_bytes(&bytes).unwrap(), h);
        // AES chunk records are 12 bytes smaller than XChaCha records.
        let cs = DEFAULT_CHUNK_SIZE as u64;
        assert_eq!(
            h.chunk_offset(1),
            h.chunk_offset(0) + AES_GCM_NONCE_LEN as u64 + cs + TAG_LEN as u64
        );
    }

    #[test]
    fn legacy_header_without_nonce_metadata_defaults_to_xchacha() {
        // The original v0.1.0 writer emitted no nonce_len/tag_len fields.
        let h = sample();
        let legacy = Header {
            nonce_len: None,
            tag_len: None,
            ..h.clone()
        };
        let legacy_bytes = legacy.to_bytes().unwrap();
        assert!(!String::from_utf8_lossy(&legacy_bytes).contains("nonce_len"));
        let parsed = Header::from_bytes(&legacy_bytes).unwrap();
        assert_eq!(parsed.algo, ALGO_XCHACHA20_POLY1305);
        assert_eq!(parsed.nonce_len, None);
        assert_eq!(parsed.tag_len, None);
        assert_eq!(parsed.nonce_len_bytes(), XCHACHA_NONCE_LEN);
        assert_eq!(parsed.tag_len_bytes(), TAG_LEN);
        // Re-serialization preserves the exact legacy bytes and chunk offsets.
        assert_eq!(parsed.to_bytes().unwrap(), legacy_bytes);
        assert_eq!(parsed.chunk_offset(1), legacy.chunk_offset(1));
        assert_eq!(parsed.nonce_len_bytes(), XCHACHA_NONCE_LEN);
        assert_ne!(parsed, h, "explicit metadata differs from legacy omission");
    }

    #[test]
    fn rejects_algorithm_metadata_mismatch() {
        let mut h = sample();
        h.nonce_len = Some(AES_GCM_NONCE_LEN as u8);
        assert!(matches!(h.validate(), Err(FormatError::InvalidHeader)));
        let mut h = Header::new_with_algorithm(
            Algorithm::Aes256Gcm,
            sample().master_kdf,
            DEFAULT_CHUNK_SIZE,
            10,
            hex::encode([9u8; 32]),
            "x.bin".into(),
            "application/octet-stream".into(),
            0o644,
            0,
        );
        h.nonce_len = Some(XCHACHA_NONCE_LEN as u8);
        assert!(matches!(h.validate(), Err(FormatError::InvalidHeader)));
        let mut h = Header::new_with_algorithm(
            Algorithm::Aes256Gcm,
            sample().master_kdf,
            DEFAULT_CHUNK_SIZE,
            10,
            hex::encode([9u8; 32]),
            "missing.bin".into(),
            "application/octet-stream".into(),
            0o644,
            0,
        );
        h.nonce_len = None;
        assert!(matches!(h.validate(), Err(FormatError::InvalidHeader)));
        let mut h = Header::new_with_algorithm(
            Algorithm::XChaCha20Poly1305,
            sample().master_kdf,
            DEFAULT_CHUNK_SIZE,
            10,
            hex::encode([9u8; 32]),
            "z.bin".into(),
            "application/octet-stream".into(),
            0o644,
            0,
        );
        h.tag_len = Some(12);
        assert!(matches!(h.validate(), Err(FormatError::InvalidHeader)));
        assert_eq!(
            "xchacha20poly1305".parse::<Algorithm>().unwrap(),
            Algorithm::XChaCha20Poly1305
        );
        assert_eq!(
            "aes-256-gcm".parse::<Algorithm>().unwrap(),
            Algorithm::Aes256Gcm
        );
        assert!("aes-gcm".parse::<Algorithm>().is_err());
    }

    #[test]
    fn chunk_math() {
        let h = sample();
        let cs = DEFAULT_CHUNK_SIZE as u64;
        assert_eq!(h.chunk_count(), 5);
        assert_eq!(h.chunk_len(0), cs);
        assert_eq!(h.chunk_len(4), 5_000_000 - 4 * cs);
        assert_eq!(h.chunk_len(5), 0);
        let rec = NONCE_LEN as u64 + cs + TAG_LEN as u64;
        let expected =
            h.data_offset() + 4 * rec + NONCE_LEN as u64 + (5_000_000 - 4 * cs) + TAG_LEN as u64;
        assert_eq!(h.container_size(), expected);
    }

    #[test]
    fn empty_file_has_one_chunk() {
        let mut h = sample();
        h.size = 0;
        assert_eq!(h.chunk_count(), 1);
        assert_eq!(h.chunk_len(0), 0);
        assert_eq!(
            h.container_size(),
            h.data_offset() + NONCE_LEN as u64 + TAG_LEN as u64
        );
    }

    #[test]
    fn rejects_bad_values() {
        let mut h = sample();
        h.algo = "rot13".into();
        assert!(matches!(h.validate(), Err(FormatError::UnsupportedAlgo(_))));
        let mut h = sample();
        h.file_salt = "zz".into();
        assert!(matches!(h.validate(), Err(FormatError::InvalidHeader)));
        let mut h = sample();
        h.original_name = "../etc/passwd".into();
        assert!(matches!(h.validate(), Err(FormatError::InvalidHeader)));
        let mut h = sample();
        h.chunk_size = 1;
        assert!(matches!(h.validate(), Err(FormatError::InvalidHeader)));
    }

    #[test]
    fn preamble_roundtrip_and_bad_magic() {
        let h = sample();
        let mut buf = Vec::new();
        write_header(&mut buf, &h).unwrap();
        let mut cur = Cursor::new(&buf);
        let len = read_preamble(&mut cur).unwrap() as usize;
        assert_eq!(len, buf.len() - PREAMBLE_LEN);
        let mut cur = Cursor::new(&buf);
        let len = read_preamble(&mut cur).unwrap() as usize;
        let mut hb = vec![0u8; len];
        cur.read_exact(&mut hb).unwrap();
        let back = Header::from_bytes(&hb).unwrap();
        assert_eq!(back, h);
        assert!(matches!(
            read_preamble(&mut Cursor::new(b"NOTAMO00\x01\x00\x00\x00")),
            Err(FormatError::BadMagic)
        ));
    }
}
