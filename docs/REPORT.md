# Build, test and verification report

This report records the state of `amo-enc-web` **0.2.0** as verified in the build
environment (Alpine Linux, aarch64 musl host, Rust stable, Node 26). Everything below can
be reproduced with the commands shown.

## What changed in 0.2.0

- **AES-256-GCM support** alongside the existing XChaCha20-Poly1305 implementation, using the
  maintained RustCrypto `aes-gcm` crate (`0.10.3`) and Argon2id/HKDF-SHA256 key schedule.
- Every new `.amo` header records the algorithm id plus `nonce_len` (24 for XChaCha20,
  12 for AES-256-GCM) and `tag_len` (16). Readers auto-detect the cipher from the header.
- Legacy v0.1.0 XChaCha containers that omit `nonce_len`/`tag_len` are still read using
  their original stored header bytes for AAD and default 24/16 framing.
- Algorithm selection in the CLI `--setup` wizard, the web **Security** page
  (`GET`/`POST /api/settings`, persisted to `config.toml`) and per-job via the optional
  `algorithm` field on `POST /api/jobs`.
- Interactive hardened systemd installer/uninstaller: `--systemd-on` / `--systemd-off`.
- Mobile UI audit fixes across the app shell, file manager, viewer, media controls, dialogs,
  auth, dashboard, recovery and security pages; desktop layouts preserved.

## Release binaries

The GitHub Actions release workflow (`.github/workflows/release.yml`, triggered by a `v*`
tag) builds raw standalone GNU/Linux ELF executables on native runners and publishes:

| Asset | Architecture | Runner / Rust target |
|---|---|---|
| `amo-enc-web-linux-arm64` | ARM64 (aarch64) | `ubuntu-24.04-arm` / `aarch64-unknown-linux-gnu` |
| `amo-enc-web-linux-amd64` | AMD64 (x86-64) | `ubuntu-24.04` / `x86_64-unknown-linux-gnu` |
| `SHA256SUMS` | SHA-256 checksums | generated in the publish job |

The workflow validates that each asset is a raw ELF executable for the correct
architecture (not an archive), checks version `0.2.0`, confirms the production React
frontend is embedded, runs the binary from a directory without `web-dist`, executes the
full smoke test natively, generates `SHA256SUMS`, verifies the checksums, refuses to
overwrite an existing release, and publishes the three files above.

## Frontend

Commands: `cd frontend && npm run typecheck && npm run lint && npm run build` (all pass).

- TypeScript (`tsc -b`) and Oxlint exit 0 with no warnings.
- Production build output:
  - `web-dist/index.html`
  - `web-dist/assets/index-BItwEd0-.js` (~538 kB, ~160 kB gzip)
  - `web-dist/assets/index-DGSExMAg.css` (~83 kB)
- Vite warns only about the single >500 kB JS chunk (expected; no external CDN requests).
- The built assets are embedded into the Rust binary at compile time via `include_dir!`.
- Browser regression was exercised with Chromium/Playwright at mobile and tablet viewports
  (portrait and landscape); desktop layouts were not changed.

## Rust quality gates

| Check | Command | Result |
|---|---|---|
| Formatting | `cargo fmt --all -- --check` | pass |
| Lints | `cargo clippy --all-targets --all-features --locked -- -D warnings` | pass (0 warnings) |
| Tests | `cargo test --all-features --locked` | pass — 63 tests, 0 failed |
| Debug build | `cargo build --all-features --locked` | pass |

### Test breakdown (63 tests)

| Suite | Tests | Coverage highlights |
|---|---|---|
| `src/lib.rs` unit tests | 41 | Both AEAD algorithms (seal/open, wrong key/index/AAD, nonce/tag tampering, wrong nonce length), KDF determinism, header metadata and legacy-header defaults, config algorithm validation/round-trip, zeroized LRU streaming reader, 13 systemd unit renderer/validator/plan tests, sandbox rules, session expiry, throttling, SQLite store, Range parsing |
| `src/main.rs` CLI tests | 3 | `--host`/`--bind`/`-p`/`--p`/`--port` parsing and validation, systemd flag conflicts, loopback detection |
| `tests/crypto_ops.rs` | 10 | XChaCha20-Poly1305 and AES-256-GCM large multi-chunk files, empty files, header metadata/layout, random-access reads without full decryption, cache bounds, streaming, wrong password, header/nonce/tag/ciphertext/chunk-reorder/truncation/trailing-byte tampering, legacy headers without nonce/tag fields, temp cleanup, mode restoration, verifier checks |
| `tests/integration.rs` | 9 | In-process Axum router: static/security headers, auth/CSRF/Origin/rate limits, upload limits/conflicts, traversal/symlink/name rules, encrypt/decrypt jobs, Range `206`/`416`, locked `423`, corruption `422`/stream aborts, recovery cleanup, concurrent Range reads, 40 MiB large-file streaming, AES settings + persistence to `config.toml` + per-job override + auto-detected streaming |

## End-to-end smoke test

`./scripts/smoke-test.sh target/debug/amo-enc-web` starts a throwaway instance (setup wizard
via piped stdin, temp work dir, port 18766), drives the compiled binary over real HTTP with
`curl`, and cleans up. **88 checks pass** on the debug build. The same script runs in the
release workflow against each release binary.

Covered flow: `--version` (`0.2.0`), `--help` (including `--setup`, `--host`, `--p`,
`--systemd-on`, `--systemd-off`), `--config` resolution, first-run wizard selecting
AES-256-GCM, verifier-not-plaintext config check, embedded UI and security headers, auth /
CSRF / Origin rejection, login and unlock, `GET /api/settings` showing AES with 12-byte
nonce metadata, upload / conflicts / mkdir / rename / delete / traversal refusals, AES
in-place encrypt job (verified header metadata), byte-exact Range reads, attachment download
with SHA-256 match, corrupt/truncated container `422`, locked-vault `423` with plain media
still allowed, decrypt job restoring plaintext, web settings rejecting an unknown algorithm
and switching the default to XChaCha20-Poly1305 with persistence to `config.toml`, XChaCha
encrypt/decrypt round-trip, recovery listing/refusal/cleanup, logout and session
invalidation.

## Systemd installer verification

The installer/uninstaller is implemented in `src/systemd.rs` with unit tests for unit
rendering, syscall/privilege hardening directives, path quoting/collapsing, protected
directory refusal, traversal execute permissions, config-secret absence, rollback journal
behavior and CLI flag conflicts. CLI checks on this host covered help text, missing config
and non-live-systemd errors, `--systemd-off` no-op when not installed, and conflicting flags.

The build host is Alpine Linux without a live systemd (`systemctl`/`systemd-analyze` absent)
and without `useradd`/`userdel`, so a real service install/start/stop/uninstall cycle could
not be executed here. Runtime service installation is therefore covered by unit tests and
the documented behavior in `docs/CLI.md`; the release workflow does not claim to run
`--systemd-on` (it requires root on a live systemd host).

## Security model summary

- Master key: `Argon2id(master password, salt, m_kib, t, p)` → 32 bytes, memory-only while
  unlocked. `config.toml` stores only the salt/params and an Argon2id PHC verifier of
  `SHA-256("amo-enc-web/verifier/v1" ‖ master_key)`; the login password is stored only as an
  Argon2id PHC hash.
- Per-file key: `HKDF-SHA256(master key, random 16-byte file_salt)` → 32 bytes.
- Chunks: each chunk is sealed independently with the cipher recorded in the header —
  XChaCha20-Poly1305 with a fresh random 24-byte nonce, or AES-256-GCM with a fresh random
  12-byte nonce — with AAD = stored JSON header bytes ‖ LE64(chunk index). New headers record
  `algo`, `nonce_len` and `tag_len`; legacy headers without length fields default to 24/16.
- Sessions are in-memory only (`HttpOnly`, `SameSite=Strict` cookie); every mutating request
  requires `X-Requested-With: amo-enc-web` and, when `Origin` is present, same-origin.
- Path sandbox canonicalizes and confines all access to configured allowed roots, rejecting
  traversal, absolute paths and symlinks. Per-file upload limits, body caps, login/unlock
  throttling, CSP and hardening headers are enforced.
- In-place encryption writes a sibling temp container, fsyncs, verifies every chunk and the
  SHA-256, renames atomically, then removes the original. Decryption streams only requested
  chunks into a bounded zeroized in-memory cache.
- The systemd unit runs as the dedicated unprivileged `amo-enc-web` user with
  `ProtectSystem=strict`, `NoNewPrivileges=true`, a restricted syscall/address-family set,
  `UMask=0077`, no capabilities except `CAP_NET_BIND_SERVICE` for privileged ports, and
  `ReadWritePaths=` limited to the data directory and allowed roots.

## Known limitations

- **Systemd runtime verification**: as noted above, the build host lacks live systemd and
  account-management tools; installer runtime behavior was verified only in the documented
  unit/CLI test scope.
- **RAM-only decryption is best effort**: keys and decrypted chunk cache are zeroized on drop,
  but OS swap, hibernation, core dumps or a compromised root user can still capture memory.
  Disable swap for the service if that matters.
- **Metadata is not hidden**: filenames (including the `.amo` suffix), directory structure,
  plaintext size approximately (chunk padding), timestamps, header fields (format version,
  algorithm, nonce/tag lengths, KDF salt/params, chunk size, original filename) and the
  plaintext SHA-256 in the header are readable from disk and API.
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
