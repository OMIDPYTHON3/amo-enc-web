//! Master-password verification without storing the password.
//!
//! `config.toml` holds an Argon2id hash of a value derived from the master
//! key (`make_master_verifier`). To check a password the server derives the
//! master key with the configured KDF parameters, derives the same value and
//! compares it against the stored hash. Neither the password nor the key is
//! ever persisted.

use crate::crypto::engine::SecretKey;
use sha2::{Digest, Sha256};

fn verifier_input(master: &SecretKey) -> String {
    let mut h = Sha256::new();
    h.update(b"amo-enc-web/verifier/v1");
    h.update(master.as_bytes());
    hex::encode(h.finalize())
}

pub fn make_master_verifier(master: &SecretKey) -> anyhow::Result<String> {
    let input = verifier_input(master);
    let out = crate::store::new_password_hash(&input).map_err(|e| anyhow::anyhow!("{e}"));
    // `input` is a hex string derived from the key; drop it promptly.
    drop(input);
    out
}

pub fn verify_master(master: &SecretKey, stored: &str) -> bool {
    let input = verifier_input(master);
    crate::store::check_password_hash(&input, stored)
}
