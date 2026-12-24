//! amo-enc-web: an encrypted file manager that encrypts files in place
//! (`.amo` containers), streams decrypted media from RAM with HTTP Range
//! support, and serves an embedded web UI.
//!
//! The crate is split into a library (so integration tests can build the
//! router in-process) and a thin binary in `src/main.rs`.

pub mod api;
pub mod auth;
pub mod config;
pub mod crypto;
pub mod fs_service;
pub mod security;
pub mod setup;
pub mod store;
pub mod systemd;
pub mod web;
