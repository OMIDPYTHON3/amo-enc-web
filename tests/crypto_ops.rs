//! Container-format, in-place operation and random-access reader tests that
//! exercise the crypto layer directly (below the HTTP API).

use amo_enc_web::auth;
use amo_enc_web::crypto::engine::{
    derive_file_key, derive_master_key, open_with_master_key, random_nonce, random_nonce_bytes,
    seal_chunk, CryptoError, SecretKey,
};
use amo_enc_web::crypto::format::{
    Algorithm, Header, KdfParams, ALGO_AES_256_GCM, ALGO_XCHACHA20_POLY1305, ENC_EXT, KDF_ARGON2ID,
    MAGIC, NONCE_LEN, TAG_LEN,
};
use amo_enc_web::crypto::ops::{
    decrypt_file, encrypt_file, encrypted_path_for, has_temp_suffix, inspect, plaintext_path_for,
    temp_parts, EncryptConfig, FileKind, OpError,
};
use amo_enc_web::crypto::stream::{DecryptedReader, StreamError};
use sha2::Digest;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use tempfile::tempdir;

const MASTER_PW: &str = "correct horse battery staple";
const CHUNK: u32 = 64 * 1024;

fn kdf() -> KdfParams {
    KdfParams {
        m_kib: 16384,
        t: 2,
        p: 1,
        salt: "a1b2c3d4e5f60718293a4b5c6d7e8f90".to_string(),
    }
}

fn key() -> SecretKey {
    derive_master_key(MASTER_PW.as_bytes(), &kdf()).unwrap()
}

fn encrypt_config() -> EncryptConfig {
    encrypt_config_with(Algorithm::XChaCha20Poly1305)
}

fn encrypt_config_with(algorithm: Algorithm) -> EncryptConfig {
    EncryptConfig {
        kdf: kdf(),
        chunk_size: CHUNK,
        algorithm,
    }
}

fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut x = seed | 1;
    while out.len() < len {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        out.extend_from_slice(&x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes());
    }
    out.truncate(len);
    out
}

fn no_temp_files(dir: &Path) -> bool {
    std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .all(|e| !has_temp_suffix(&e.path()))
}

#[test]
fn container_roundtrip_header_fields_and_mode() {
    let dir = tempdir().unwrap();
    let src = dir.path().join("movie.mkv");
    let plain = pattern(200_000, 0x1234); // 4 chunks at 64 KiB (65536*3 = 196608)
    std::fs::write(&src, &plain).unwrap();
    std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o640)).unwrap();

    let dest = encrypted_path_for(&src);
    assert_eq!(dest, dir.path().join("movie.mkv.amo"));
    let mut progress = Vec::new();
    let header = encrypt_file(
        &src,
        &dest,
        &key(),
        &encrypt_config(),
        &mut |done, total| progress.push((done, total)),
    )
    .unwrap();

    // In-place result: only the container remains, no temporary file.
    assert!(
        !src.exists(),
        "original must be removed after successful encryption"
    );
    assert!(dest.exists());
    assert!(no_temp_files(dir.path()));
    assert_eq!(progress.last().copied(), Some((200_000, 200_000)));

    // Header metadata.
    assert_eq!(header.version, 1);
    assert_eq!(header.algo, ALGO_XCHACHA20_POLY1305);
    assert_eq!(header.kdf, KDF_ARGON2ID);
    assert_eq!(header.chunk_size, CHUNK);
    assert_eq!(header.size, 200_000);
    assert_eq!(header.original_name, "movie.mkv");
    assert_eq!(header.original_mime, "video/x-matroska");
    assert_eq!(header.mode & 0o777, 0o640);
    assert_eq!(header.master_kdf, kdf());
    assert_eq!(header.sha256.len(), 64);
    assert_eq!(header.file_salt.len(), 32);
    assert_ne!(
        header.file_salt, header.master_kdf.salt,
        "per-file salt must differ from the KDF salt"
    );
    assert!(header.created > 0);
    header.validate().unwrap();

    // On-disk layout: magic ‖ header_len (LE u32) ‖ canonical JSON header ‖ chunk records.
    let bytes = std::fs::read(&dest).unwrap();
    let header_bytes = header.to_bytes().unwrap();
    assert_eq!(&bytes[..8], MAGIC);
    assert_eq!(
        u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize,
        header_bytes.len()
    );
    assert_eq!(&bytes[12..12 + header_bytes.len()], &header_bytes[..]);
    // Header is self-describing plaintext JSON; it must not contain key material.
    let header_text = String::from_utf8(header_bytes.clone()).unwrap();
    assert!(header_text.contains("\"algo\":\"xchacha20poly1305\""));
    assert!(!header_text.contains(MASTER_PW));
    assert_eq!(header.chunk_count(), 4);
    assert_eq!(header.chunk_len(0), CHUNK as u64);
    assert_eq!(header.chunk_len(3), 200_000 - 3 * CHUNK as u64);
    assert_eq!(header.container_size(), bytes.len() as u64);
    assert_eq!(header.data_offset(), 12 + header_bytes.len() as u64);
    let record = NONCE_LEN as u64 + CHUNK as u64 + TAG_LEN as u64;
    assert_eq!(header.chunk_offset(1), header.chunk_offset(0) + record);
    // Every chunk uses an independent random 24-byte nonce.
    let nonce_at = |i: u64| {
        &bytes[header.chunk_offset(i) as usize..header.chunk_offset(i) as usize + NONCE_LEN]
    };
    assert_ne!(nonce_at(0), nonce_at(1));
    assert_ne!(nonce_at(1), nonce_at(2));
    // Ciphertext is not the plaintext.
    let first_ct = &bytes[header.chunk_offset(0) as usize + NONCE_LEN
        ..header.chunk_offset(0) as usize + NONCE_LEN + 64];
    assert_ne!(first_ct, &plain[..64]);

    // Decrypt restores bytes, SHA-256 and permission bits, and removes the container.
    let restored = dir.path().join("restored.mkv");
    let header2 = decrypt_file(&dest, &restored, &key(), &mut |_, _| {}).unwrap();
    assert_eq!(header2.sha256, header.sha256);
    assert!(!dest.exists());
    assert_eq!(std::fs::read(&restored).unwrap(), plain);
    assert_eq!(
        std::fs::metadata(&restored).unwrap().permissions().mode() & 0o777,
        0o640
    );
    assert!(no_temp_files(dir.path()));

    // Empty files still get one authenticated (empty) chunk and round-trip.
    let empty = dir.path().join("empty.txt");
    std::fs::write(&empty, b"").unwrap();
    let empty_dest = encrypted_path_for(&empty);
    let eh = encrypt_file(
        &empty,
        &empty_dest,
        &key(),
        &encrypt_config(),
        &mut |_, _| {},
    )
    .unwrap();
    assert_eq!(eh.size, 0);
    assert_eq!(eh.chunk_count(), 1);
    assert_eq!(
        eh.container_size(),
        std::fs::metadata(&empty_dest).unwrap().len()
    );
    let empty_out = dir.path().join("empty.out");
    decrypt_file(&empty_dest, &empty_out, &key(), &mut |_, _| {}).unwrap();
    assert_eq!(std::fs::read(&empty_out).unwrap(), b"");
}

#[test]
fn encrypt_refuses_existing_destination_and_keeps_original() {
    let dir = tempdir().unwrap();
    let src = dir.path().join("a.txt");
    std::fs::write(&src, b"new plaintext").unwrap();
    let dest = encrypted_path_for(&src);
    std::fs::write(&dest, b"existing container placeholder").unwrap();
    let err = encrypt_file(&src, &dest, &key(), &encrypt_config(), &mut |_, _| {}).unwrap_err();
    assert!(matches!(err, OpError::DestinationExists(p) if p == dest));
    // Never overwritten silently; no temp written.
    assert_eq!(std::fs::read(&src).unwrap(), b"new plaintext");
    assert_eq!(
        std::fs::read(&dest).unwrap(),
        b"existing container placeholder"
    );
    assert!(no_temp_files(dir.path()));
}

#[test]
fn wrong_password_and_corruption_are_detected_without_losing_data() {
    let dir = tempdir().unwrap();
    let src = dir.path().join("secret.bin");
    let plain = pattern(200_000, 0xABCD);
    std::fs::write(&src, &plain).unwrap();
    let dest = encrypted_path_for(&src);
    let header = encrypt_file(&src, &dest, &key(), &encrypt_config(), &mut |_, _| {}).unwrap();
    let good = std::fs::read(&dest).unwrap();

    // Wrong master password: open and in-place decrypt both fail.
    let wrong = derive_master_key(b"not the master password", &kdf()).unwrap();
    assert!(matches!(
        open_with_master_key(&dest, &wrong),
        Err(CryptoError::Decrypt)
    ));
    let out = dir.path().join("wrong.bin");
    let err = decrypt_file(&dest, &out, &wrong, &mut |_, _| {}).unwrap_err();
    assert!(matches!(err, OpError::Crypto(CryptoError::Decrypt)));
    assert!(dest.exists(), "container must be kept");
    assert!(!out.exists(), "no plaintext destination may be created");
    assert!(
        no_temp_files(dir.path()),
        "failed decrypt must clean its temp file"
    );

    // Existing destination: refuse before doing any work.
    std::fs::write(&out, b"do not overwrite").unwrap();
    let err = decrypt_file(&dest, &out, &key(), &mut |_, _| {}).unwrap_err();
    assert!(matches!(err, OpError::DestinationExists(_)));
    assert_eq!(std::fs::read(&out).unwrap(), b"do not overwrite");
    assert!(dest.exists());
    std::fs::remove_file(&out).unwrap();

    // Header corruption: bad magic, truncated header, tampered JSON, tampered chunk 0.
    let header_len = 12 + header.to_bytes().unwrap().len();
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut bad_magic = good.clone();
    bad_magic[0] ^= 0xff;
    cases.push(("bad-magic", bad_magic));
    cases.push(("truncated", good[..20].to_vec()));
    let mut bad_header = good.clone();
    bad_header[15] ^= 0x01; // inside the JSON header
    cases.push(("bad-header", bad_header));
    let mut chunk0 = good.clone();
    chunk0[header_len + NONCE_LEN + 5] ^= 0x01;
    cases.push(("chunk0-ct", chunk0));
    let mut nonce0 = good.clone();
    nonce0[header_len] ^= 0x01;
    cases.push(("chunk0-nonce", nonce0));
    let mut tag0 = good.clone();
    tag0[header_len + NONCE_LEN + CHUNK as usize + TAG_LEN - 1] ^= 0x01;
    cases.push(("chunk0-tag", tag0));

    for (name, bytes) in &cases {
        let cpath = dir.path().join(format!("{name}.amo"));
        std::fs::write(&cpath, bytes).unwrap();
        // Streaming open authenticates chunk 0 before serving anything.
        match DecryptedReader::open(&cpath, &key()) {
            Ok(_) => panic!("{name}: corrupted container must not open for streaming"),
            Err(StreamError::Decrypt) | Err(StreamError::Format) | Err(StreamError::Io(_)) => {}
        }
        let cdest = dir.path().join(format!("{name}.out"));
        assert!(
            decrypt_file(&cpath, &cdest, &key(), &mut |_, _| {}).is_err(),
            "{name}: decrypt must fail"
        );
        assert!(
            cpath.exists(),
            "{name}: corrupted source must be kept for inspection"
        );
        assert!(!cdest.exists(), "{name}: no plaintext output may be left");
        assert!(
            no_temp_files(dir.path()),
            "{name}: temp plaintext must be cleaned up"
        );
    }

    // Tampering a later chunk is invisible at open time (random access) but is
    // caught when that chunk is read, and never returns unauthenticated bytes.
    let chunk_index = 2u64;
    let mut later = good.clone();
    let off = header.chunk_offset(chunk_index) as usize + NONCE_LEN + 100;
    later[off] ^= 0x01;
    let cpath = dir.path().join("later.amo");
    std::fs::write(&cpath, &later).unwrap();
    let mut reader = DecryptedReader::open(&cpath, &key()).unwrap();
    // Chunks 0 and 1 are intact and readable.
    let mut buf = vec![0u8; 1024];
    assert_eq!(reader.read_at(0, &mut buf).unwrap(), 1024);
    assert_eq!(&buf[..], &plain[..1024]);
    // Reading inside chunk 2 must fail with an authentication error.
    let mut tail = vec![0u8; 2048];
    let err = reader
        .read_at(chunk_index * CHUNK as u64 + 200, &mut tail)
        .unwrap_err();
    assert!(matches!(err, StreamError::Decrypt));
    // In-place decrypt of the tampered container fails and cleans up.
    let cdest = dir.path().join("later.out");
    assert!(decrypt_file(&cpath, &cdest, &key(), &mut |_, _| {}).is_err());
    assert!(cpath.exists() && !cdest.exists());
    assert!(no_temp_files(dir.path()));

    // Chunk reordering is caught because the chunk index is bound into the AAD:
    // copy chunk 0's encrypted record over chunk 1's record.
    let mut swapped = good.clone();
    let c0 = header.chunk_offset(0) as usize;
    let c1 = header.chunk_offset(1) as usize;
    let full_record = NONCE_LEN + CHUNK as usize + TAG_LEN;
    let record0 = swapped[c0..c0 + full_record].to_vec();
    swapped[c1..c1 + full_record].copy_from_slice(&record0);
    let spath = dir.path().join("swapped.amo");
    std::fs::write(&spath, &swapped).unwrap();
    let mut reader = DecryptedReader::open(&spath, &key()).unwrap();
    let err = reader.read_at(CHUNK as u64, &mut tail).unwrap_err();
    assert!(matches!(err, StreamError::Decrypt));

    // The untouched good container still opens and reads correctly.
    let mut reader = DecryptedReader::open(&dest, &key()).unwrap();
    assert_eq!(reader.read_all(1_000_000).unwrap(), plain);
}

#[test]
fn streaming_reader_random_access_and_cache_behavior() {
    let dir = tempdir().unwrap();
    let src = dir.path().join("video.bin");
    let plain = pattern(200_000, 0x7777);
    std::fs::write(&src, &plain).unwrap();
    let dest = encrypted_path_for(&src);
    encrypt_file(&src, &dest, &key(), &encrypt_config(), &mut |_, _| {}).unwrap();

    let mut reader = DecryptedReader::open(&dest, &key()).unwrap();
    assert_eq!(reader.header.size, plain.len() as u64);
    assert_eq!(reader.chunks_decrypted, 0);

    // A read entirely inside chunk 0 decrypts exactly one chunk; the next
    // reads inside the same chunk are cache hits.
    let mut a = vec![0u8; 5000];
    assert_eq!(reader.read_at(100, &mut a).unwrap(), 5000);
    assert_eq!(&a[..], &plain[100..5100]);
    assert_eq!(reader.chunks_decrypted, 1);
    assert_eq!(reader.bytes_decrypted, CHUNK as u64);
    let mut b = vec![0u8; 5000];
    assert_eq!(reader.read_at(60_000, &mut b).unwrap(), 5000);
    assert_eq!(&b[..], &plain[60_000..65_000]);
    assert_eq!(
        reader.chunks_decrypted, 1,
        "same chunk must be served from cache"
    );

    // A read crossing the chunk 0/1 boundary touches both chunks.
    let mut c = vec![0u8; 10_000];
    assert_eq!(reader.read_at(60_000, &mut c).unwrap(), 10_000);
    assert_eq!(&c[..], &plain[60_000..70_000]);
    assert_eq!(reader.chunks_decrypted, 2);

    // Reading beyond EOF returns only the available bytes, then 0.
    let mut tail = vec![0u8; 1000];
    let n = reader.read_at(199_500, &mut tail).unwrap();
    assert_eq!(n, 500);
    assert_eq!(&tail[..n], &plain[199_500..]);
    assert_eq!(reader.read_at(200_000, &mut tail).unwrap(), 0);
    assert_eq!(reader.read_at(0, &mut []).unwrap(), 0);

    // Scattered reads across all chunks match the source.
    for (offset, len) in [
        (0usize, 70_000usize),
        (63_000, 70_000),
        (130_000, 70_000),
        (196_000, 4_000),
        (50_000, 150_000),
    ] {
        let mut buf = vec![0u8; len];
        let n = reader.read_at(offset as u64, &mut buf).unwrap();
        assert_eq!(n, len);
        assert_eq!(
            &buf[..],
            &plain[offset..offset + len],
            "offset {offset} len {len}"
        );
    }

    // Evicting the cache forces re-decryption but not wrong results.
    reader.evict_all();
    let before = reader.chunks_decrypted;
    let mut again = vec![0u8; 100];
    assert_eq!(reader.read_at(196_608, &mut again).unwrap(), 100);
    assert_eq!(&again[..], &plain[196_608..196_708]);
    assert_eq!(
        reader.chunks_decrypted,
        before + 1,
        "evicted chunk must be decrypted again"
    );

    // Four different chunks fit in the cache; results stay correct and the
    // cached plaintext never exceeds the configured bound (4 * chunk size).
    for i in 0..4u64 {
        let off = i * CHUNK as u64;
        let end = (off + 128).min(plain.len() as u64) as usize;
        let mut buf = vec![0u8; end - off as usize];
        assert_eq!(reader.read_at(off, &mut buf).unwrap(), buf.len());
        assert_eq!(&buf[..], &plain[off as usize..end]);
    }
    assert!(reader.cached_bytes() <= 4 * CHUNK as usize);
    // A read that starts near the end is clamped to the remaining bytes.
    let mut short = vec![0u8; 100];
    assert_eq!(reader.read_at(199_950, &mut short).unwrap(), 50);
    assert_eq!(&short[..50], &plain[199_950..]);
}

#[test]
fn temp_naming_rules_and_kind_detection() {
    // Temp classification, including collision variants.
    assert_eq!(
        temp_parts("movie.mkv.amo-tmp"),
        Some(("encrypt", "movie.mkv"))
    );
    assert_eq!(
        temp_parts("movie.mkv.amo-tmp.1"),
        Some(("encrypt", "movie.mkv"))
    );
    assert_eq!(
        temp_parts("movie.mkv.amo-tmp.27"),
        Some(("encrypt", "movie.mkv"))
    );
    assert_eq!(
        temp_parts("movie.mkv.dec-tmp"),
        Some(("decrypt", "movie.mkv"))
    );
    assert_eq!(
        temp_parts("movie.mkv.dec-tmp.2"),
        Some(("decrypt", "movie.mkv"))
    );
    assert_eq!(temp_parts(".amo-tmp"), None);
    assert_eq!(temp_parts(".dec-tmp"), None);
    assert_eq!(temp_parts("movie.mkv.amo-tmpX"), None);
    assert_eq!(temp_parts("movie.mkv.amo-tmp.x"), None);
    assert_eq!(temp_parts("movie.mkv.tmp"), None);
    assert_eq!(temp_parts("movie.mkv"), None);
    assert!(has_temp_suffix(Path::new("a.amo-tmp")));
    assert!(has_temp_suffix(Path::new("a.dec-tmp.3")));
    assert!(!has_temp_suffix(Path::new("a.tmp")));

    // Path helpers.
    assert_eq!(
        encrypted_path_for(Path::new("/x/movie.mkv")),
        Path::new("/x/movie.mkv.amo")
    );
    assert_eq!(
        plaintext_path_for(Path::new("/x/movie.mkv.amo")),
        Path::new("/x/movie.mkv")
    );
    assert_eq!(ENC_EXT, "amo");

    let dir = tempdir().unwrap();
    let plain = dir.path().join("clip.bin");
    std::fs::write(&plain, pattern(140_000, 42)).unwrap();
    assert_eq!(inspect(&plain).unwrap(), FileKind::Plain);
    let sub = dir.path().join("folder");
    std::fs::create_dir(&sub).unwrap();
    assert_eq!(inspect(&sub).unwrap(), FileKind::Directory);
    let tmp = dir.path().join("clip.bin.amo-tmp");
    std::fs::write(&tmp, b"junk").unwrap();
    assert_eq!(inspect(&tmp).unwrap(), FileKind::Incomplete);
    let dt = dir.path().join("clip.bin.dec-tmp.1");
    std::fs::write(&dt, b"junk").unwrap();
    assert_eq!(inspect(&dt).unwrap(), FileKind::Incomplete);
    #[cfg(unix)]
    {
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&plain, &link).unwrap();
        assert_eq!(inspect(&link).unwrap(), FileKind::Symlink);
    }

    // A stale temp file is never reused or overwritten: encryption falls back
    // to the next collision-free suffix and leaves the stale file alone.
    let stale = dir.path().join("clip.bin.amo-tmp");
    std::fs::write(&stale, b"stale from crashed run").unwrap();
    let dest = encrypted_path_for(&plain);
    encrypt_file(&plain, &dest, &key(), &encrypt_config(), &mut |_, _| {}).unwrap();
    assert_eq!(std::fs::read(&stale).unwrap(), b"stale from crashed run");
    assert!(!dir.path().join("clip.bin.amo-tmp.1").exists());
    assert_eq!(inspect(&dest).unwrap(), FileKind::Encrypted);
    // The encrypted output is readable and matches.
    let mut reader = DecryptedReader::open(&dest, &key()).unwrap();
    assert_eq!(reader.read_all(1_000_000).unwrap(), pattern(140_000, 42));

    // A second encrypt while a clean counterpart exists still refuses to overwrite.
    std::fs::write(&plain, b"new content").unwrap();
    let err = encrypt_file(&plain, &dest, &key(), &encrypt_config(), &mut |_, _| {}).unwrap_err();
    assert!(matches!(err, OpError::DestinationExists(_)));
    assert_eq!(std::fs::read(&plain).unwrap(), b"new content");
    assert!(
        stale.exists(),
        "stale leftover must remain for the recovery workflow"
    );
}

#[test]
fn master_verifier_and_header_validation() {
    let k = key();
    let verifier = auth::make_master_verifier(&k).unwrap();
    assert!(verifier.starts_with("$argon2id$"));
    assert!(!verifier.contains(MASTER_PW));
    assert!(auth::verify_master(&k, &verifier));
    let wrong = derive_master_key(b"wrong", &kdf()).unwrap();
    assert!(!auth::verify_master(&wrong, &verifier));
    // A different salt produces a different master key and fails the verifier.
    let mut other = kdf();
    other.salt = "ffffffffffffffffffffffffffffffff".into();
    let other_key = derive_master_key(MASTER_PW.as_bytes(), &other).unwrap();
    assert_ne!(k.as_bytes(), other_key.as_bytes());
    assert!(!auth::verify_master(&other_key, &verifier));

    // Header validation rejects unsupported or malformed fields.
    let header = Header::new(
        kdf(),
        CHUNK,
        10,
        "00".repeat(32),
        "x.bin".into(),
        "application/octet-stream".into(),
        0o644,
        0,
    );
    assert!(header.validate().is_ok());
    let check = |f: &dyn Fn(&mut Header)| {
        let mut h = header.clone();
        f(&mut h);
        assert!(h.validate().is_err());
    };
    check(&|h| h.version = 2);
    check(&|h| h.algo = "aes-gcm".into());
    check(&|h| h.kdf = "scrypt".into());
    check(&|h| h.chunk_size = 1024);
    check(&|h| h.chunk_size = 64 * 1024 * 1024);
    check(&|h| h.file_salt = "zz".into());
    check(&|h| h.sha256 = "abcd".into());
    check(&|h| h.original_name = "../escape".into());
    check(&|h| h.master_kdf.p = 0);
    check(&|h| h.master_kdf.t = 0);
    // Header JSON round-trip is canonical and stable (AAD depends on it).
    let bytes = header.to_bytes().unwrap();
    let parsed = Header::from_bytes(&bytes).unwrap();
    assert_eq!(parsed, header);
    assert_eq!(parsed.to_bytes().unwrap(), bytes);
}

// ---------------------------------------------------------------------------
// AES-256-GCM and cross-algorithm coverage
// ---------------------------------------------------------------------------

#[test]
fn aes_gcm_large_file_roundtrip_random_access_and_layout() {
    let dir = tempdir().unwrap();
    let src = dir.path().join("large-aes.bin");
    // 6 MiB + tail = 97 chunks at 64 KiB, large enough to exercise streaming,
    // cache eviction and random seeks across many chunk boundaries.
    let plain = pattern(6 * 1024 * 1024 + 12_345, 0xA35);
    std::fs::write(&src, &plain).unwrap();
    std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o600)).unwrap();

    let dest = encrypted_path_for(&src);
    let header = encrypt_file(
        &src,
        &dest,
        &key(),
        &encrypt_config_with(Algorithm::Aes256Gcm),
        &mut |_, _| {},
    )
    .unwrap();
    assert!(!src.exists() && dest.exists() && no_temp_files(dir.path()));

    assert_eq!(header.version, 1);
    assert_eq!(header.algo, ALGO_AES_256_GCM);
    assert_eq!(header.nonce_len, Some(12));
    assert_eq!(header.tag_len, Some(16));
    assert_eq!(header.nonce_len_bytes(), 12);
    assert_eq!(header.tag_len_bytes(), 16);
    assert_eq!(header.algorithm().unwrap(), Algorithm::Aes256Gcm);
    assert_eq!(header.kdf, KDF_ARGON2ID);
    assert_eq!(header.master_kdf, kdf());
    assert_eq!(header.size, plain.len() as u64);
    assert_eq!(header.chunk_size, CHUNK);
    assert_eq!(header.chunk_count(), 97);
    assert_eq!(header.chunk_len(96), 12_345);
    assert_eq!(header.original_name, "large-aes.bin");
    assert_eq!(header.mode & 0o777, 0o600);
    header.validate().unwrap();

    let bytes = std::fs::read(&dest).unwrap();
    let header_bytes = header.to_bytes().unwrap();
    let header_text = String::from_utf8(header_bytes.clone()).unwrap();
    assert!(header_text.contains("\"algo\":\"aes-256-gcm\""));
    assert!(header_text.contains("\"nonce_len\":12"));
    assert!(header_text.contains("\"tag_len\":16"));
    assert!(!header_text.contains(MASTER_PW));
    assert_eq!(&bytes[..8], MAGIC);
    assert_eq!(
        u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize,
        header_bytes.len()
    );
    assert_eq!(&bytes[12..12 + header_bytes.len()], &header_bytes[..]);
    assert_eq!(header.container_size(), bytes.len() as u64);
    assert_eq!(header.data_offset(), 12 + header_bytes.len() as u64);
    let record = 12 + CHUNK as u64 + 16;
    assert_eq!(header.chunk_offset(1), header.chunk_offset(0) + record);
    assert_eq!(
        header.chunk_offset(96),
        header.chunk_offset(0) + 96 * record
    );

    // Each chunk has its own 12-byte random nonce, and ciphertext differs.
    let nonce_at = |i: u64| {
        let off = header.chunk_offset(i) as usize;
        &bytes[off..off + 12]
    };
    assert_ne!(nonce_at(0), nonce_at(1));
    assert_ne!(nonce_at(1), nonce_at(96));
    let ct_start = header.chunk_offset(0) as usize + 12;
    assert_ne!(&bytes[ct_start..ct_start + 128], &plain[..128]);

    // Streaming reader authenticates and random-accesses the AES container.
    let master = key();
    let mut reader = DecryptedReader::open(&dest, &master).unwrap();
    assert_eq!(reader.header.algo, ALGO_AES_256_GCM);
    let mut buf = vec![0u8; 4096];
    for off in [
        0usize,
        60_000,
        CHUNK as usize - 17,
        CHUNK as usize,
        2 * CHUNK as usize + 333,
        plain.len() - 4096,
    ] {
        assert_eq!(reader.read_at(off as u64, &mut buf).unwrap(), 4096);
        assert_eq!(&buf[..], &plain[off..off + 4096], "offset {off}");
    }
    assert!(
        reader.chunks_decrypted < 20,
        "random reads must not decrypt whole file"
    );
    assert!(reader.cached_bytes() <= 4 * CHUNK as usize);
    assert_eq!(reader.read_all(usize::MAX).unwrap(), plain);

    // Full decrypt restores bytes, permissions and removes the container.
    let restored = dir.path().join("restored-aes.bin");
    let restored_header = decrypt_file(&dest, &restored, &master, &mut |_, _| {}).unwrap();
    assert_eq!(restored_header.algo, ALGO_AES_256_GCM);
    assert_eq!(std::fs::read(&restored).unwrap(), plain);
    assert_eq!(
        std::fs::metadata(&restored).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!dest.exists());
    assert!(no_temp_files(dir.path()));
}

#[test]
fn aes_gcm_wrong_password_tampering_and_truncation_are_rejected() {
    let dir = tempdir().unwrap();
    let src = dir.path().join("aes-secret.bin");
    let plain = pattern(300_000, 0xBEEF); // 5 chunks
    std::fs::write(&src, &plain).unwrap();
    let dest = encrypted_path_for(&src);
    let header = encrypt_file(
        &src,
        &dest,
        &key(),
        &encrypt_config_with(Algorithm::Aes256Gcm),
        &mut |_, _| {},
    )
    .unwrap();
    let good = std::fs::read(&dest).unwrap();
    let header_len = 12 + header.to_bytes().unwrap().len();
    let master = key();

    // Wrong master password is rejected before any plaintext is written.
    let wrong = derive_master_key(b"wrong master password", &kdf()).unwrap();
    assert!(matches!(
        open_with_master_key(&dest, &wrong),
        Err(CryptoError::Decrypt)
    ));
    let out = dir.path().join("aes-wrong.out");
    assert!(decrypt_file(&dest, &out, &wrong, &mut |_, _| {}).is_err());
    assert!(dest.exists() && !out.exists() && no_temp_files(dir.path()));

    // Chunk 0 metadata/tag/ciphertext corruption must fail at open time.
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut c = good.clone();
    c[0] ^= 0xff;
    cases.push(("bad-magic", c));
    cases.push(("truncated-header", good[..20].to_vec()));
    cases.push(("truncated-chunk0", good[..good.len() - 1].to_vec()));
    let mut c = good.clone();
    c[15] ^= 0x01;
    cases.push(("bad-header-json", c));
    let mut c = good.clone();
    c[header_len] ^= 0x01; // nonce byte
    cases.push(("bad-nonce0", c));
    let mut c = good.clone();
    c[header_len + 12 + 10] ^= 0x01; // ciphertext byte
    cases.push(("bad-ct0", c));
    let mut c = good.clone();
    c[header_len + 12 + CHUNK as usize + 15] ^= 0x01; // chunk 0 tag
    cases.push(("bad-tag0", c));
    let mut c = good.clone();
    c.extend_from_slice(b"trailing");
    cases.push(("trailing-bytes", c));

    for (name, bytes) in &cases {
        let path = dir.path().join(format!("aes-{name}.amo"));
        std::fs::write(&path, bytes).unwrap();
        assert!(
            matches!(
                DecryptedReader::open(&path, &master),
                Err(StreamError::Decrypt) | Err(StreamError::Format) | Err(StreamError::Io(_))
            ),
            "{name}: corrupted AES container must not open"
        );
        let out = dir.path().join(format!("aes-{name}.out"));
        assert!(
            decrypt_file(&path, &out, &master, &mut |_, _| {}).is_err(),
            "{name}: decrypt must fail"
        );
        assert!(path.exists() && !out.exists() && no_temp_files(dir.path()));
    }

    // Corruption of a later chunk is detected when that chunk is requested;
    // previously read chunks remain unaffected and no bad bytes are returned.
    let chunk = 3u64;
    let mut late = good.clone();
    let off = header.chunk_offset(chunk) as usize + 12 + 100;
    late[off] ^= 0x01;
    let late_path = dir.path().join("aes-late.amo");
    std::fs::write(&late_path, &late).unwrap();
    let mut r = DecryptedReader::open(&late_path, &master).unwrap();
    let mut head = vec![0u8; 1024];
    assert_eq!(r.read_at(0, &mut head).unwrap(), 1024);
    assert_eq!(&head[..], &plain[..1024]);
    let mut tail = vec![0u8; 1024];
    assert!(matches!(
        r.read_at(chunk * CHUNK as u64 + 200, &mut tail),
        Err(StreamError::Decrypt)
    ));

    // Reordering chunk records is caught by index-bound AAD.
    let mut swapped = good.clone();
    let c0 = header.chunk_offset(0) as usize;
    let c1 = header.chunk_offset(1) as usize;
    let record = 12 + CHUNK as usize + 16;
    let rec0 = swapped[c0..c0 + record].to_vec();
    swapped[c1..c1 + record].copy_from_slice(&rec0);
    let swap_path = dir.path().join("aes-swap.amo");
    std::fs::write(&swap_path, &swapped).unwrap();
    let mut r = DecryptedReader::open(&swap_path, &master).unwrap();
    assert!(matches!(
        r.read_at(CHUNK as u64, &mut tail),
        Err(StreamError::Decrypt)
    ));

    // The original container still decrypts after all negative cases.
    let ok_out = dir.path().join("aes-ok.out");
    decrypt_file(&dest, &ok_out, &master, &mut |_, _| {}).unwrap();
    assert_eq!(std::fs::read(&ok_out).unwrap(), plain);
}

#[test]
fn both_algorithms_stream_large_data_and_empty_files() {
    let dir = tempdir().unwrap();
    let master = key();
    // 4 MiB + 777 bytes at 64 KiB chunks -> 65 chunks, crossing cache limits.
    let plain = pattern(4 * 1024 * 1024 + 777, 0x5151);

    for algorithm in [Algorithm::XChaCha20Poly1305, Algorithm::Aes256Gcm] {
        let tag = algorithm.id();
        let src = dir.path().join(format!("{tag}.bin"));
        std::fs::write(&src, &plain).unwrap();
        let dest = encrypted_path_for(&src);
        let header = encrypt_file(
            &src,
            &dest,
            &master,
            &encrypt_config_with(algorithm),
            &mut |_, _| {},
        )
        .unwrap();
        assert_eq!(header.algo, algorithm.id());
        assert_eq!(header.nonce_len_bytes(), algorithm.nonce_len());
        assert_eq!(header.tag_len_bytes(), algorithm.tag_len());
        assert!(header.algorithm().unwrap() == algorithm);

        // Header auto-detection: the same reader handles either algorithm.
        let mut reader = DecryptedReader::open(&dest, &master).unwrap();
        assert_eq!(reader.header.algo, tag);
        let mut piece = vec![0u8; 130_000];
        for off in [
            0usize,
            62_000,
            2 * CHUNK as usize + 17,
            plain.len() - 130_000,
        ] {
            assert_eq!(reader.read_at(off as u64, &mut piece).unwrap(), piece.len());
            assert_eq!(&piece[..], &plain[off..off + piece.len()]);
        }
        reader.evict_all();
        assert_eq!(reader.read_all(usize::MAX).unwrap(), plain);

        let out = dir.path().join(format!("{tag}.out"));
        decrypt_file(&dest, &out, &master, &mut |_, _| {}).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), plain);
        std::fs::remove_file(&out).unwrap();

        // Empty files still carry one authenticated empty chunk per algorithm.
        let empty = dir.path().join(format!("{tag}-empty.dat"));
        std::fs::write(&empty, b"").unwrap();
        let edest = encrypted_path_for(&empty);
        let eh = encrypt_file(
            &empty,
            &edest,
            &master,
            &encrypt_config_with(algorithm),
            &mut |_, _| {},
        )
        .unwrap();
        assert_eq!(eh.algo, tag);
        assert_eq!(eh.size, 0);
        assert_eq!(eh.chunk_count(), 1);
        assert_eq!(
            std::fs::metadata(&edest).unwrap().len(),
            eh.container_size()
        );
        let mut er = DecryptedReader::open(&edest, &master).unwrap();
        let mut one = [0u8; 1];
        assert_eq!(er.read_at(0, &mut one).unwrap(), 0);
        assert!(er.read_all(16).unwrap().is_empty());
        let eout = dir.path().join(format!("{tag}-empty.out"));
        decrypt_file(&edest, &eout, &master, &mut |_, _| {}).unwrap();
        assert_eq!(std::fs::read(&eout).unwrap(), b"");
        assert!(no_temp_files(dir.path()));
    }
}

#[test]
fn legacy_xchacha20_container_without_nonce_fields_still_reads() {
    // Build a container exactly like the pre-AES format: the header JSON has
    // only `algo: "xchacha20poly1305"` and no nonce_len/tag_len fields, and
    // chunks use 24-byte nonces sealed by the original XChaCha implementation.
    use std::io::Write;
    let dir = tempdir().unwrap();
    let plain = pattern(200_000, 0x1E6AC7);
    let master = key();
    let header = Header::new_with_algorithm(
        Algorithm::XChaCha20Poly1305,
        kdf(),
        CHUNK,
        plain.len() as u64,
        hex::encode(sha2::Sha256::digest(&plain)),
        "legacy.bin".into(),
        "application/octet-stream".into(),
        0o644,
        1_700_000_000,
    );
    let legacy_header = Header {
        nonce_len: None,
        tag_len: None,
        ..header.clone()
    };
    let header_bytes = legacy_header.to_bytes().unwrap();
    let header_text = String::from_utf8(header_bytes.clone()).unwrap();
    assert!(!header_text.contains("nonce_len"));
    assert!(!header_text.contains("tag_len"));
    assert!(header_text.contains("\"algo\":\"xchacha20poly1305\""));
    let file_key = derive_file_key(&master, &header.file_salt).unwrap();

    let path = dir.path().join("legacy.bin.amo");
    let mut out = std::fs::File::create(&path).unwrap();
    out.write_all(MAGIC).unwrap();
    out.write_all(&(header_bytes.len() as u32).to_le_bytes())
        .unwrap();
    out.write_all(&header_bytes).unwrap();
    for index in 0..header.chunk_count() {
        let start = index as usize * CHUNK as usize;
        let end = (start + CHUNK as usize).min(plain.len());
        let nonce = random_nonce();
        let ct = seal_chunk(&file_key, &nonce, &header_bytes, index, &plain[start..end]).unwrap();
        out.write_all(nonce.as_slice()).unwrap();
        out.write_all(&ct).unwrap();
    }
    drop(out);

    // New reader fills the missing metadata defaults from the algorithm id.
    let (parsed, stored) =
        amo_enc_web::crypto::format::read_header_file(&mut std::fs::File::open(&path).unwrap())
            .unwrap();
    assert_eq!(stored, header_bytes);
    assert_eq!(parsed.algo, ALGO_XCHACHA20_POLY1305);
    assert_eq!(parsed.nonce_len, None);
    assert_eq!(parsed.tag_len, None);
    assert_eq!(parsed.nonce_len_bytes(), NONCE_LEN);
    assert_eq!(parsed.tag_len_bytes(), TAG_LEN);
    assert_eq!(parsed.to_bytes().unwrap(), header_bytes);
    assert_eq!(parsed.tag_len_bytes(), TAG_LEN);
    assert_eq!(parsed.algorithm().unwrap(), Algorithm::XChaCha20Poly1305);

    let mut reader = DecryptedReader::open(&path, &master).unwrap();
    let mut buf = vec![0u8; 10_000];
    assert_eq!(reader.read_at(60_000, &mut buf).unwrap(), 10_000);
    assert_eq!(&buf[..], &plain[60_000..70_000]);
    assert_eq!(reader.read_all(usize::MAX).unwrap(), plain);

    let restored = dir.path().join("legacy-out.bin");
    let h = decrypt_file(&path, &restored, &master, &mut |_, _| {}).unwrap();
    assert_eq!(h.algo, ALGO_XCHACHA20_POLY1305);
    assert_eq!(std::fs::read(&restored).unwrap(), plain);

    // Ensure the AES nonce helper length matches what the header expects.
    assert_eq!(random_nonce_bytes(Algorithm::Aes256Gcm).len(), 12);
    assert_eq!(random_nonce_bytes(Algorithm::XChaCha20Poly1305).len(), 24);
    assert_eq!(ALGO_AES_256_GCM, "aes-256-gcm");
}
