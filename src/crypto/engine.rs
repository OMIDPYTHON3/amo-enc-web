//! Chunked authenticated encryption built on XChaCha20-Poly1305 and Argon2id.
//!
//! - The master key is derived once from the master password with Argon2id
//!   (parameters and salt are stored in `config.toml` and repeated in every
//!   container header so files remain self-describing).
//! - Every file gets its own random salt; the file key is derived from the
//!   master key and that salt with HKDF-SHA256. Identical plaintexts encrypted
//!   under the same password never share key material or nonces.
//! - Every chunk is sealed with a fresh random 24-byte nonce. The serialized
//!   header bytes plus the chunk index are authenticated as AAD.

use crate::crypto::format::*;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use zeroize::Zeroize;

pub const KEY_LEN: usize = 32;

/// A 32-byte key that is zeroed when dropped.
#[derive(Clone)]
pub struct SecretKey([u8; KEY_LEN]);

impl SecretKey {
    #[cfg(test)]
    pub fn random() -> Self {
        let mut b = [0u8; KEY_LEN];
        rand::rngs::OsRng.fill_bytes(&mut b);
        Self(b)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("invalid key derivation parameters")]
    KdfParams,
    #[error("key derivation failed")]
    Kdf,
    #[error("decryption failed: wrong password or corrupted data")]
    Decrypt,
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error(transparent)]
    Format(#[from] FormatError),
}

fn argon2_for(kdf: &KdfParams) -> Result<Argon2<'static>, CryptoError> {
    let salt_len_ok = hex::decode(&kdf.salt)
        .map(|s| s.len() == SALT_LEN)
        .unwrap_or(false);
    if !salt_len_ok {
        return Err(CryptoError::KdfParams);
    }
    let params =
        Params::new(kdf.m_kib, kdf.t, kdf.p, Some(KEY_LEN)).map_err(|_| CryptoError::KdfParams)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Derive the master key from a password and the configured KDF parameters.
pub fn derive_master_key(password: &[u8], kdf: &KdfParams) -> Result<SecretKey, CryptoError> {
    let salt = hex::decode(&kdf.salt).map_err(|_| CryptoError::KdfParams)?;
    let argon = argon2_for(kdf)?;
    let mut out = [0u8; KEY_LEN];
    argon
        .hash_password_into(password, &salt, &mut out)
        .map_err(|_| CryptoError::Kdf)?;
    Ok(SecretKey(out))
}

/// Per-file key: HKDF-SHA256(master key, file_salt).
pub fn derive_file_key(master: &SecretKey, file_salt_hex: &str) -> Result<SecretKey, CryptoError> {
    let salt = hex::decode(file_salt_hex).map_err(|_| CryptoError::KdfParams)?;
    if salt.len() != SALT_LEN {
        return Err(CryptoError::KdfParams);
    }
    let mut out = [0u8; KEY_LEN];
    let hk = Hkdf::<Sha256>::from_prk(master.as_bytes()).map_err(|_| CryptoError::KdfParams)?;
    hk.expand(&salt, &mut out)
        .map_err(|_| CryptoError::KdfParams)?;
    Ok(SecretKey(out))
}

pub fn random_salt_hex() -> String {
    let mut b = [0u8; SALT_LEN];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

pub fn random_nonce() -> XNonce {
    let mut n = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut n);
    XNonce::from(n)
}

/// Additional authenticated data for a chunk: header bytes ‖ chunk index (LE u64).
fn aad_for(header_bytes: &[u8], chunk_index: u64, out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(header_bytes);
    out.extend_from_slice(&chunk_index.to_le_bytes());
}

fn cipher(key: &SecretKey) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(key.as_bytes().into())
}

/// Seal one chunk. Returns ciphertext with the 16-byte tag appended.
pub fn seal_chunk(
    key: &SecretKey,
    nonce: &XNonce,
    header_bytes: &[u8],
    chunk_index: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut aad = Vec::with_capacity(header_bytes.len() + 8);
    aad_for(header_bytes, chunk_index, &mut aad);
    cipher(key)
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::Decrypt)
}

/// Open one chunk.
pub fn open_chunk(
    key: &SecretKey,
    nonce: &XNonce,
    header_bytes: &[u8],
    chunk_index: u64,
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut aad = Vec::with_capacity(header_bytes.len() + 8);
    aad_for(header_bytes, chunk_index, &mut aad);
    cipher(key)
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::Decrypt)
}

/// Try to derive a master key and open the first chunk of `path`. Used to
/// verify the password before starting a bulk operation and by the viewer.
pub struct OpenedFile {
    pub header: Header,
    pub header_bytes: Vec<u8>,
    pub key: SecretKey,
}

/// Open a container with a master key (already derived from the password).
pub fn open_with_master_key(path: &Path, master: &SecretKey) -> Result<OpenedFile, CryptoError> {
    let mut file = File::open(path)?;
    let (header, header_bytes) = read_header_file(&mut file)?;
    let key = derive_file_key(master, &header.file_salt)?;
    // Prove the key is correct by authenticating the first chunk.
    let mut nonce = [0u8; NONCE_LEN];
    file.seek(SeekFrom::Start(header.chunk_offset(0)))?;
    file.read_exact(&mut nonce)?;
    let mut ct = vec![0u8; header.chunk_len(0) as usize + TAG_LEN];
    file.read_exact(&mut ct)?;
    open_chunk(&key, (&nonce).into(), &header_bytes, 0, &ct)?;
    Ok(OpenedFile {
        header,
        header_bytes,
        key,
    })
}

/// Hash a login password with Argon2id into a PHC string (salt + parameters
/// included). Used for the web login credential stored in SQLite.
pub fn hash_login_password(password: &[u8]) -> Result<String, CryptoError> {
    use argon2::password_hash::{PasswordHasher, SaltString};
    let salt = SaltString::encode_b64(&hex::decode(random_salt_hex()).unwrap())
        .map_err(|_| CryptoError::Kdf)?;
    let params = Params::new(65536, 3, 1, Some(KEY_LEN)).map_err(|_| CryptoError::KdfParams)?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password(password, &salt)
        .map(|h| h.to_string())
        .map_err(|_| CryptoError::Kdf)
}

/// Verify a login password against a stored Argon2id PHC string.
pub fn verify_login_password(password: &[u8], phc: &str) -> bool {
    use argon2::password_hash::{PasswordHash, PasswordVerifier};
    match PasswordHash::new(phc) {
        Ok(hash) => Argon2::default().verify_password(password, &hash).is_ok(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip() {
        let key = SecretKey::random();
        let nonce = random_nonce();
        let ct = seal_chunk(&key, &nonce, b"header", 0, b"hello world").unwrap();
        assert_eq!(ct.len(), 11 + TAG_LEN);
        assert_eq!(
            open_chunk(&key, &nonce, b"header", 0, &ct).unwrap(),
            b"hello world"
        );
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let key = SecretKey::random();
        let nonce = random_nonce();
        let mut ct = seal_chunk(&key, &nonce, b"aad", 0, b"secret").unwrap();
        ct[0] ^= 0xff;
        assert!(matches!(
            open_chunk(&key, &nonce, b"aad", 0, &ct),
            Err(CryptoError::Decrypt)
        ));
    }

    #[test]
    fn wrong_index_or_header_fails() {
        let key = SecretKey::random();
        let nonce = random_nonce();
        let ct = seal_chunk(&key, &nonce, b"aad", 0, b"secret").unwrap();
        assert!(matches!(
            open_chunk(&key, &nonce, b"aad", 1, &ct),
            Err(CryptoError::Decrypt)
        ));
        assert!(matches!(
            open_chunk(&key, &nonce, b"AAD", 0, &ct),
            Err(CryptoError::Decrypt)
        ));
    }

    fn kdf() -> KdfParams {
        KdfParams {
            m_kib: 8192,
            t: 1,
            p: 1,
            salt: random_salt_hex(),
        }
    }

    #[test]
    fn master_key_deterministic_and_password_sensitive() {
        let p = kdf();
        let a = derive_master_key(b"pw", &p).unwrap();
        let b = derive_master_key(b"pw", &p).unwrap();
        let c = derive_master_key(b"pw2", &p).unwrap();
        assert_eq!(a.as_bytes(), b.as_bytes());
        assert_ne!(a.as_bytes(), c.as_bytes());
    }

    #[test]
    fn file_keys_differ_per_salt() {
        let m = SecretKey::random();
        let a = derive_file_key(&m, &random_salt_hex()).unwrap();
        let b = derive_file_key(&m, &random_salt_hex()).unwrap();
        assert_ne!(a.as_bytes(), b.as_bytes());
    }

    #[test]
    fn login_password_hash_roundtrip() {
        let phc = hash_login_password(b"correct horse").unwrap();
        assert!(phc.starts_with("$argon2id$"));
        assert!(verify_login_password(b"correct horse", &phc));
        assert!(!verify_login_password(b"wrong", &phc));
    }
}
