# `.amo` container format (version 1)

An `.amo` file is a self-contained, chunked, authenticated-encrypted container. It is
streamable: a reader can authenticate and decrypt any chunk independently, which is what
gives the web UI instant video seeking and HTTP Range support.

All integers are little-endian. `‖` means concatenation.

```text
┌──────────────────────────── .amo container ─────────────────────────────┐
│ magic        "AMOENC1\0"                              8 bytes           │
│ header_len   u32                                     4 bytes           │
│ header       canonical JSON (UTF-8)                  header_len bytes  │
│ chunk 0      nonce(12 or 24) ‖ ciphertext(len₀) ‖ tag(16)               │
│ chunk 1      nonce(12 or 24) ‖ ciphertext(len₁) ‖ tag(16)               │
│ …                                                                       │
│ chunk N-1    nonce(12 or 24) ‖ ciphertext(lenₙ₋₁) ‖ tag(16)             │
└─────────────────────────────────────────────────────────────────────────┘
```

- **Magic** is the fixed 8-byte prefix `AMOENC1` followed by a NUL byte (`41 4d 4f 45 4e 43 31 00`).
- **`header_len`** is the byte length of the JSON header. It is stored so that a reader can
  read the header without parsing, and so that chunk offsets are computable:
  `data_offset = 12 + header_len`.
- **`header`** is `serde_json::to_vec` of the `Header` struct (field order as below, no
  whitespace). These exact bytes — not a re-serialization — are bound into every chunk's
  AAD. A reader keeps the received bytes and uses them verbatim.
- **Chunks** are fixed-size records except the last: the ciphertext of chunk *i* is `lenᵢ`
  bytes (`chunk_size` for all but the final chunk, which holds `size - i * chunk_size`).
  `chunk_offset(i) = data_offset + i * (nonce_len + chunk_size + tag_len)`. Both supported
  algorithms use a 16-byte tag; the nonce is 24 bytes for XChaCha20-Poly1305 and 12 bytes
  for AES-256-GCM. This constant record size is what makes random access O(1) without an
  index.
- **Algorithm selection** is entirely in the header: `algo` names the AEAD and
  `nonce_len`/`tag_len` record its chunk framing. Readers dispatch on those fields, so
  XChaCha20-Poly1305 and AES-256-GCM containers can coexist in the same directory and are
  decrypted automatically without out-of-band configuration.
- An **empty file** (`size = 0`) still contains one chunk (`chunk_count() == 1`) whose
  plaintext is empty; its tag authenticates the header and index 0. Truncating a non-empty
  container to just a header is therefore distinguishable from a valid empty file.

## Header fields

| Field | Type | Meaning |
|---|---|---|
| `version` | `u32` | Container format version. Must be `1`. |
| `algo` | string | Authenticated cipher id: `"xchacha20poly1305"` or `"aes-256-gcm"`. |
| `nonce_len` | `u8` (optional on legacy headers) | Per-chunk nonce length: `24` for XChaCha20-Poly1305, `12` for AES-256-GCM. Always written to new headers; mandatory for AES-256-GCM. Legacy v0.1.0 XChaCha headers omit it and readers default to `24`. |
| `tag_len` | `u8` (optional on legacy headers) | Authentication tag length appended to each chunk: must be `16`. Always written to new headers; mandatory for AES-256-GCM. Legacy XChaCha headers omit it and readers default to `16`. |
| `kdf` | string | Master-password KDF id. Must be `"argon2id"`. |
| `master_kdf` | object | `{ m_kib, t, p, salt }` — Argon2id parameters and 16-byte hex salt used to derive the master key from the master password. Copied from `config.toml` at encryption time. |
| `file_salt` | string | 32 hex chars (16 random bytes), unique per file. Input to HKDF for the per-file key. |
| `chunk_size` | `u32` | Plaintext bytes per chunk. Must be between 64 KiB and 16 MiB inclusive (typical: 1 MiB). |
| `size` | `u64` | Total plaintext length in bytes. |
| `sha256` | string | 64 hex chars: SHA-256 of the complete plaintext. Verified end-to-end before the original is removed, and after decryption. |
| `original_name` | string | Basename of the original file, including its extension (e.g. `movie.mkv`). Must not contain `/` or NUL. Never a path. |
| `original_mime` | string | Best-effort MIME type from the original filename (`mime_guess`). |
| `mode` | `u32` | Original Unix permission bits (`0o777`), restored on decryption. |
| `created` | `i64` | Unix timestamp (seconds) when the file was encrypted. |

When the file is renamed to `<original_name>.amo`, the suffix is the enctype marker. The
web UI uses `original_name` (and the `.amo` suffix) to choose MIME type, viewer and the
download filename.

### Validation on read

A header is rejected (`invalid container header` / `unsupported …`) if any of the
following holds:

- `version != 1`, `algo` is not `"xchacha20poly1305"` or `"aes-256-gcm"`,
  `kdf != "argon2id"`;
- `nonce_len`/`tag_len` do not match the algorithm (`24`/`16` for XChaCha20-Poly1305,
  `12`/`16` for AES-256-GCM), or an AES-256-GCM header omits either metadata field;
  legacy XChaCha headers without those fields are accepted with the defaults `24`/`16`;
- `master_kdf.p == 0 || > 8`, `master_kdf.t == 0 || > 16`;
- `master_kdf.m_kib < 1024 || > 4 * 1024 * 1024` (1 MiB … 4 GiB);
- `chunk_size` outside `64 KiB ..= 16 MiB`;
- `master_kdf.salt`, `file_salt` or `sha256` is not valid hex of the required length
  (16, 16 and 32 bytes respectively);
- `original_name` contains `/` or NUL;
- the header is not valid JSON or the preamble is truncated.

The container is also rejected if its actual length is inconsistent with
`size`, `chunk_size` and `data_offset`.

## Key schedule

```text
master_key  = Argon2id(password = master_password, salt = config.kdf.salt,
                        m = config.kdf.m_kib KiB, t = config.kdf.t, p = config.kdf.p)
              → 32 bytes

file_key    = HKDF-SHA256(ikm = master_key, salt = header.file_salt, info = "")
              → 32 bytes
```

- The salt in the header is informational; the **actual** master-key derivation uses the
  salt and parameters in the running server's `config.toml` (the header copies them so a
  container is self-describing and so the KDF parameters are authenticated).
- A fresh random `file_salt` per file means two files containing identical plaintext have
  unrelated file keys and unrelated ciphertexts.
- The master key exists only in server RAM while the vault is unlocked. It is never
  written to disk; `config.toml` stores only an Argon2id verifier of
  `SHA-256("amo-enc-web/verifier/v1" ‖ master_key)`.

### Chunk AAD

Every chunk is sealed with the AEAD named by the header `algo` field using a fresh random
nonce of `nonce_len` bytes (`24` for XChaCha20-Poly1305, `12` for AES-256-GCM) and

```text
AAD = header_bytes ‖ LE64(chunk_index)
```

where `header_bytes` is the exact JSON bytes from the container and `chunk_index` is the
zero-based chunk number. Binding the header prevents metadata tampering (name, MIME,
mode, SHA-256, size, chunk size); binding the index prevents chunk reordering,
duplication, insertion or removal. A chunk from one file cannot be transplanted into
another even if keys collided, because the header differs.

Nonces are stored in the clear in front of each ciphertext. The 192-bit random nonce for
XChaCha20-Poly1305 makes nonce reuse across chunks/files negligible. AES-256-GCM uses a
96-bit random nonce, which is safe here because every file gets an independent random
`file_salt`/HKDF key and each chunk uses a freshly generated nonce. Readers always decrypt
with the original stored `header_bytes`; they never re-serialize the parsed header for AAD,
so legacy files without `nonce_len`/`tag_len` keep authenticating exactly as before.

## Write (encrypt) procedure

`encrypt_file(src, dest, master_key, cfg, progress)` implements crash-safe in-place
encryption:

1. Refuse if `dest` (`<src>.amo`) already exists (`409`/`DestinationExists`); never
   overwrite.
2. Check free space on the destination filesystem: the container size plus an 8 MiB
   margin.
3. Read the source once (streaming) to compute SHA-256, size and mode, then write the
   container into a **collision-free sibling temp file**:
   `<src>.amo-tmp`, or `<src>.amo-tmp.1`, `.2`, … if a file with that name already exists
   (stale leftovers are never reused). `create_new` is used, so concurrent runs cannot
   share a temp file.
4. For each chunk: read up to `chunk_size` plaintext bytes, seal with the file key,
   the algorithm selected for the new container, a fresh random nonce and the chunk AAD,
   and write `nonce ‖ ciphertext ‖ tag`. Plaintext buffers are zeroized after use.
5. `sync_all` the temp file. If the source's size/mtime changed during the pass, abort
   (`SourceChanged`).
6. **Verify** the temp file end-to-end: parse its header, decrypt every chunk and compare
   the SHA-256 of the recovered plaintext with the original. Any mismatch aborts.
7. `rename(tmp, dest)` — atomic on the same directory/filesystem — then `sync_all` the
   containing directory.
8. Only now unlink `src`, then fsync the directory again.

On any error during steps 3–7 the temp file is removed and the original source is left
untouched. A crash at any point leaves at worst a `.amo-tmp` (or `.amo-tmp.N`) file, which
the Recovery page lists and can remove. If the crash happens after the rename but before
the unlink, both `<name>` and `<name>.amo` exist; re-encrypting is refused because `dest`
exists, so the user decrypts or removes one copy manually.

## Read (decrypt) procedure

`decrypt_file(src, dest, master_key, progress)` mirrors the procedure:

1. Parse and validate the header, detect the cipher from `algo`/metadata, derive the file
   key, and authenticate chunk 0.
2. Refuse an existing destination; check free space (`size` + 8 MiB).
3. Write plaintext into `<dest>.dec-tmp` (or `.dec-tmp.N`) — never the final name — while
   hashing it; zeroize buffers.
4. `sync_all`, compare the SHA-256 with the header, restore permission bits.
5. `rename(tmp, dest)`, fsync the directory, unlink the `.amo` source, fsync the
   directory.

Every chunk is authenticated before its plaintext is written. If any chunk fails, the
`.dec-tmp` file is deleted and the `.amo` source is preserved intact.

## Streaming reader (`DecryptedReader`)

Used by `/api/media` and `/api/download` for encrypted files; it never writes plaintext
to disk.

- `open` parses the header, derives the key and authenticates chunk 0 immediately, so a
  wrong password or corrupt header/chunk 0 is reported as HTTP `422` before a response
  body starts.
- `read_at(offset, buf)` computes the chunk index, decrypts only the chunks overlapping
  `[offset, offset + len)`, authenticates each, and copies out the requested bytes.
- Decrypted chunks live in a small in-memory LRU cache bounded by
  `min(static limit, 4 × chunk_size)` (at most a handful of MiB). Evicted/freed buffers
  are zeroized with `zeroize`.
- If a later chunk fails authentication mid-stream, the HTTP body stream is aborted; no
  unauthenticated bytes are forwarded.
- Chunks are read from the container with positioned reads (`pread`-style seek + read),
  and only the requested chunks are touched, so a Range request near the end of a large
  video decrypts only the covering chunks plus chunk 0 (for the initial authentication).

## Temp file naming and classification

| Name pattern | Meaning | Kind in listings |
|---|---|---|
| `foo.ext` (not `.amo`) | plaintext file | `plain` |
| `foo.ext.amo` | encrypted container (validated by magic) | `encrypted` |
| `foo.ext.amo-tmp`, `foo.ext.amo-tmp.N` | interrupted encryption (temp container) | `incomplete` |
| `foo.ext.dec-tmp`, `foo.ext.dec-tmp.N` | interrupted decryption (temp plaintext) | `incomplete` |
| directory | directory | `directory` |
| symlink | symlink (never followed) | `symlink` |

`N` is one or more decimal digits. `foo.amo-tmpX`, `foo.amo-tmp.x`, `foo.tmp` and
`foo.dec-tmp.bak` are **not** temp files and are never touched by Recovery. Temp files are
skipped by encrypt/decrypt jobs.

## Security properties and non-goals

- **Confidentiality & integrity** of file contents, chunk ordering and header metadata
  (AEAD + AAD).
- **Wrong-password detection** via the Argon2id verifier at unlock, plus chunk-0 tag
  verification on open.
- **Metadata visibility**: filenames, directory layout, sizes, timestamps, and the JSON
  header (original name, MIME, mode, plaintext size, SHA-256, KDF parameters/salts,
  encryption time) are stored in the clear. The SHA-256 lets someone with disk access
  confirm a guess of a known file. Filename encryption is not provided.
- **No recovery key / no key rotation** in v1: the master password plus the original
  `config.toml` (KDF salt and params) is the only way to decrypt. There is no back door.
- **No streaming AEAD mode across chunks** (STREAM): each chunk is independently sealed
  with an explicit index in AAD; truncation at a chunk boundary is detected because the
  header size determines the exact expected container length, and the final plaintext
  SHA-256 is checked on full decryption.
- **Compression and padding**: none. Ciphertext reveals the approximate plaintext size
  (rounded up to the chunk record size).
