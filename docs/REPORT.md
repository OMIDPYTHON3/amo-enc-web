# Build, test and verification report

This report records the state of `amo-enc-web` 0.1.0 as verified in the build environment
(Alpine Linux, aarch64 musl host, Rust stable, Node 22+). Everything below can be reproduced
with the commands shown.

## Release binaries

Both are raw, stripped, static (musl) ELF executables with the production frontend embedded.
No Node, Python, Docker or shared libraries are needed on the target machine.

| Artifact | Architecture | Target | Size | SHA-256 |
|---|---|---|---|---|
| `dist/amo-enc-web-linux-aarch64` | ARM64 (aarch64) | `aarch64-unknown-linux-musl` | 5,395,408 bytes (5.15 MiB) | `38941d4efe5c06a0447e27c9ea301ff3744e705cd1763b9bbcbdc1318c4ff5a9` |
| `dist/amo-enc-web-linux-x86_64` | x86-64 (amd64) | `x86_64-unknown-linux-musl` | 5,390,072 bytes (5.14 MiB) | `9209d5143feb240ba8095122ffd365cac153bb253afb680bdfdaeb9d92acf6dd` |

Build commands:

```sh
# native (aarch64 here)
SKIP_FRONTEND=1 ./scripts/build.sh aarch64-unknown-linux-musl
# cross-compiled with zig (x86_64)
SKIP_FRONTEND=1 ./scripts/build.sh x86_64-unknown-linux-musl
```

`scripts/build.sh` rebuilds `frontend/` (Vite → `web-dist/`) unless `SKIP_FRONTEND=1` is set,
runs `cargo build --release` for native targets or `cargo zigbuild --release` for cross
targets, and copies the executable to `dist/amo-enc-web-linux-<arch>`.

Release profile: `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = true`,
`panic = "abort"`.

`file` output:

```
dist/amo-enc-web-linux-aarch64: ELF 64-bit LSB executable, ARM aarch64, version 1 (SYSV),
  statically linked, BuildID[sha1]=e8803a7f5e61e51156dc9a0122274a7f8cc1313b, stripped
dist/amo-enc-web-linux-x86_64:  ELF 64-bit LSB executable, x86-64, version 1 (SYSV),
  statically linked, stripped
```

The aarch64 binary was executed and passed the full smoke test on this host. The x86_64 binary
is a statically linked x86-64 ELF and was checked structurally (embedded production `index.html`,
`assets/index-BEXavVEU.js`, `--host` flag and version strings present); it could not be executed
on the aarch64 build host without an x86-64 emulator. The GitHub Actions release workflow builds
and smoke-tests both architectures natively on matching runners.

`dist/SHA256SUMS` lists both checksums and can be verified with `cd dist && sha256sum -c SHA256SUMS`.

## Frontend

Command: `cd frontend && npm run build`, `npm run typecheck`, `npm run lint`.

- TypeScript (`tsc -b`) and Oxlint both exit 0 with no warnings.
- Production build succeeds in ~4 s:
  - `web-dist/index.html`
  - `web-dist/assets/index-BEXavVEU.js` — 531.97 kB (158.31 kB gzip)
  - `web-dist/assets/index-DxZPLuHN.css` — 78,788 bytes (~79 kB)
- Vite only warns that the single JS chunk exceeds 500 kB (expected for an app bundle; no
  code-splitting is required and there are no external CDN requests).
- The built assets are embedded into the Rust binary at compile time via `include_dir!`.
- `build.rs` writes a clearly marked placeholder page only when `web-dist/index.html` is
  absent (fresh source checkout); `scripts/build.sh` always builds the real UI first.

## Rust quality gates

| Check | Command | Result |
|---|---|---|
| Formatting | `cargo fmt --all -- --check` | pass |
| Lints | `cargo clippy --all-targets --all-features --locked -- -D warnings` | pass (0 warnings) |
| Tests | `cargo test --all-features --locked` | pass — 39 tests, 0 failed |
| Debug build | `cargo build --locked` | pass |

### Test breakdown (39 tests)

| Suite | Tests | Coverage highlights |
|---|---|---|
| `src/lib.rs` unit tests | 23 | AEAD seal/open, AAD binding, KDF determinism, header format math, zeroized LRU streaming reader, config round-trip + IPv6 bind formatting, sandbox/traversal/symlink rules, session expiry, throttling, SQLite metadata store, Range parsing |
| `src/main.rs` CLI tests | 2 | `--host`/`--bind`/`-p`/`--p`/`--port` parsing, port range validation, default absence, loopback detection (`127.0.0.1`, `localhost`, `::1`, `0.0.0.0`, LAN IP, hostnames) |
| `tests/crypto_ops.rs` | 6 | Container round-trip and header fields, empty files, mode restoration, no-overwrite refusal, wrong master password, header/nonce/tag/ciphertext/chunk-reorder tampering, cleanup on failure, cache bounds, temp naming and collision handling, master verifier |
| `tests/integration.rs` | 8 | In-process Axum router: static assets + security headers, login/logout/lock/unlock, CSRF + Origin enforcement, login/unlock throttling, upload conflicts/limits/validation, traversal/symlink/name rules, recursive encrypt/decrypt jobs, Range `206`/`416`, locked-vault `423`, corrupt/truncated container `422`, recovery listing/refusal/cleanup/retry, concurrent upload race, 24 concurrent Range reads, 40 MiB large-file encrypt/stream/decrypt |

The integration suite drives the real router with `tower::ServiceExt::oneshot`; the smoke
test below exercises the compiled binary over real TCP/HTTP.

## End-to-end smoke test

`./scripts/smoke-test.sh` starts a throwaway instance (wizard via piped stdin, temp work dir,
port 18765), drives real HTTP with `curl`, and cleans up. **71 checks pass** on both:

- debug build (`target/debug/amo-enc-web`) — 71/71 passed;
- release binary (`dist/amo-enc-web-linux-aarch64`) — 71/71 passed.

Covered flow: `--version`, `--help` (including `--setup`, `--host`, `--p`), `--config` path
resolution, full first-run wizard, verifier-not-plaintext check in `config.toml`, embedded UI
and security headers, public auth status, CSRF/Origin rejection, wrong/valid login and session
cookie, protected endpoint without session, unlock wrong/correct master password, upload,
no-overwrite conflict, mkdir/rename/delete, traversal refusal, upload into subfolders, encrypt
job completion with in-place rename and no temp leftovers, live stats, byte-exact Range reads
(including open-ended range and `416`), attachment download with original filename and matching
SHA-256, corrupt/truncated `.amo` → `422`, locked encrypted media → `423` while plain media
still streams, decrypt job restoring plaintext and deleting `.amo`, recovery listing,
non-temp cleanup refusal, cleanup of 3 leftovers (including collision variants), logout and
session invalidation.

## Configuration / CLI additions verified

- `--host ADDR` (alias `--bind`), `-p PORT` / `--p PORT` (aliases `--port`), overriding
  `server.bind` / `server.port` from `config.toml` for that run.
- `./amo-enc-web --host 0.0.0.0 --p 8005` was started and answered on `127.0.0.1:8005`; the
  non-loopback warning was printed to stderr.
- Running with `--host 127.0.0.1 --p 18768` over a config saved with `0.0.0.0:18767` bound
  loopback only and printed no warning.
- With `--setup --host 0.0.0.0 --p 18770`, the wizard prompts were pre-filled with
  `[0.0.0.0]` and `[18770]` and the saved `config.toml` contained those values.
- Defaults remain `127.0.0.1:8000` when no flags and no config override are present.

## Security model summary

- Master key: `Argon2id(master password, salt, m_kib, t, p)` → 32 bytes, memory-only while
  unlocked. `config.toml` stores only the salt/params and an Argon2id PHC verifier of
  `SHA-256("amo-enc-web/verifier/v1" ‖ master_key)`; the login password is stored only as an
  Argon2id PHC hash.
- Per-file key: `HKDF-SHA256(master key, random 16-byte file_salt)`; every chunk is sealed
  independently with XChaCha20-Poly1305 and a random 24-byte nonce; AAD binds the canonical
  header bytes and chunk index.
- Sessions are in-memory only (`HttpOnly`, `SameSite=Strict` cookie); every mutating request
  requires `X-Requested-With: amo-enc-web` and, when `Origin` is present, same-origin.
- Path sandbox canonicalizes and confines all access to configured allowed roots, rejecting
  traversal, absolute paths and symlinks. Per-file upload limits, body caps, login/unlock
  throttling, CSP and hardening headers are enforced.
- In-place encryption writes a sibling temp container, fsyncs, verifies every chunk and the
  SHA-256, renames atomically, then removes the original. Decryption streams only requested
  chunks into a bounded zeroized in-memory cache.

## Known limitations

- **RAM-only decryption is best effort**: keys and decrypted chunk cache are zeroized on drop,
  but OS swap, hibernation, core dumps or a compromised root user can still capture memory.
  Disable swap for the service if that matters.
- **Metadata is not hidden**: filenames (including the `.amo` suffix), directory structure,
  plaintext size approximately (chunk padding), timestamps, header fields (format version,
  algorithm, KDF salt/params, chunk size, original filename) and the plaintext SHA-256 in the
  header are readable from disk and API.
- **No key rotation, backup or password recovery**: losing the master password or regenerating
  `config.toml` via `--setup` makes existing `.amo` files unreadable. There is no back door.
- **No built-in TLS**: the server speaks HTTP. Non-loopback binds print a warning and the
  session cookie is not marked `Secure` (it would break on localhost HTTP). Use a trusted TLS
  reverse proxy and firewall for any network exposure.
- **Single HTTP Range per request**: multi-range requests are not supported; unsatisfiable
  ranges return `416`.
- **Subtitles**: the player accepts local `.vtt`/`.srt` files and same-folder sidecars, but
  embedded subtitle tracks inside video containers are not extracted.
- **Manual crash recovery**: interrupted operations leave `<name>.amo-tmp*` / `<name>.dec-tmp*`
  files; they are never auto-deleted or reused. Inspect them on the Recovery page and remove
  them explicitly (non-temp files are refused by the cleanup endpoint).
- **Disk space**: in-place encryption/decryption briefly needs free space roughly equal to the
  file size for the sibling temp container, plus the original until verification completes.
- **Platform**: Linux/Unix only (symlink/fsync semantics and systemd assumptions); Windows is
  not supported. Tests use Linux-specific paths.
- **Single-instance assumptions**: in-memory sessions, unlocked key and job registry are
  per-process; there is no clustering or shared session store.
- **Frontend bundle size**: a single ~532 kB JS chunk (158 kB gzip) triggers Vite's 500 kB
  advisory; no external runtime dependencies are loaded.
