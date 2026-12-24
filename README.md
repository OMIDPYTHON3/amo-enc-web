# amo-enc-web

A single-binary, self-hosted encrypted file manager. It encrypts files **in place** into
`.amo` containers (XChaCha20-Poly1305 or AES-256-GCM, Argon2id), streams decrypted media directly from RAM
with HTTP Range support, and serves a premium dark web UI embedded in the executable.

No Node, Python, Docker or separate database server is needed in production. One executable
contains the HTTP server, the crypto engine, the SQLite metadata store and the compiled frontend.

```
┌──────────────────────────── amo-enc-web (single binary) ────────────────────────────┐
│  Embedded React UI  ──►  Axum HTTP API  ──►  in-place encrypt/decrypt (Rust)         │
│                              │                    │                                 │
│                              │                    ├─ .amo containers on disk         │
│                              │                    └─ RAM-only DecryptedReader         │
│                              ├─ SQLite (paths, sizes, activity; never keys)          │
│                              └─ config.toml (KDF salt + verifiers; never passwords)  │
└─────────────────────────────────────────────────────────────────────────────────────┘
```

## Features

- **Two authenticated ciphers** — choose **XChaCha20-Poly1305** (default, 24-byte random nonce)
  or **AES-256-GCM** (hardware accelerated, 12-byte random nonce) in the setup wizard, the web
  Security page, or per job. The algorithm and nonce/tag metadata live in every `.amo` header,
  so decryption auto-detects the cipher; existing XChaCha20-Poly1305 files remain readable.
- **In-place encryption** — `movie.mkv` becomes `movie.mkv.amo` in the same directory, then the
  plaintext is removed. The container is written to a sibling temp file, fsynced, verified
  end-to-end (all chunks decrypted, SHA-256 compared), atomically renamed, and only then is the
  original unlinked. Failures before the rename leave the original untouched.
- **Crash-safe temp naming** — visible `<name>.amo-tmp` / `<name>.dec-tmp` leftovers (plus `.N`
  collision variants) are never reused or overwritten silently and are listed on the Recovery page.
- **RAM-only media streaming** — video, audio, images, PDFs and text can be viewed directly
  from `.amo` containers. The server decrypts only the chunks covering the requested bytes and
  keeps them in a small zeroized in-memory LRU cache. HTTP Range (`206`/`416`) gives instant
  seeking without ever writing plaintext to disk.
- **Web UI** — Dashboard, two-pane file manager with grid/list views, multi-select, context menus,
  drag-and-drop uploads with progress, rename/delete/new-folder dialogs, job progress, media viewer
  with custom video controls (speed, volume, fullscreen, subtitles from `.vtt`/`.srt` or a local
  file), image zoom/pan/rotate gallery, audio player with speed control, PDF/text previews, plus
  Recovery and Security pages. All bundled — no external CDNs.
- **First-run setup wizard** — configures data/config directory, allowed roots, encryption
  algorithm, KDF strength, chunk size, master password, bind address/port, login credentials
  and security limits.
- **Hardened systemd installer** — `--systemd-on` installs the running binary, creates an
  unprivileged `amo-enc-web` service user, writes a hardened unit and enables/starts it with
  full rollback on failure; `--systemd-off` stops/disables it without ever deleting config,
  encrypted data, binary or service user.
- **Hardened defaults** — binds to `127.0.0.1:8000`; login and master-password throttling;
  HttpOnly + SameSite=Strict session cookies; CSRF header + same-origin check on every mutation;
  strict path sandbox that rejects traversal, absolute paths and symlinks; per-route body limits;
  CSP, `X-Frame-Options: DENY`, `nosniff`, `no-referrer`; media responses are `no-store`.

## Quick start

### 1. Run the setup wizard

```sh
# Linux aarch64 or x86_64 executable
./amo-enc-web --setup
```

The wizard asks for:

1. **Data/config directory** (default `~/.amo-enc-web`; created if missing)
2. **Allowed roots** — directories the app may access (blank finishes; if none are given,
   `<data>/files` is created and used). These are the *only* directories the app can touch.
3. **Encryption** — algorithm (XChaCha20-Poly1305 default, or AES-256-GCM), Argon2id strength
   (Standard 64 MiB / 3 passes, High 256 MiB / 3, Fast 19 MiB / 2) and chunk size (1 MiB,
   4 MiB, 256 KiB).
4. **Master password** (min 8 characters, entered twice) — encrypts/decrypts files. Never stored.
5. **Web server** — bind address (default `127.0.0.1`, non-loopback prints a warning) and port
   (default `8000`).
6. **Web login** — username (default `admin`) and password (min 8 characters, entered twice).
7. **Security settings** — session lifetime, maximum upload size, failed-login limit and throttle
   window.

It writes `config.toml` (mode `0600`) and starts the server immediately:

```
amo-enc-web 0.2.0
  config : /root/.amo-enc-web/config.toml
  data   : /root/.amo-enc-web
  root   : /srv/files
  web    : http://127.0.0.1:8000
  status : vault locked - log in and unlock with the master password
```

On later runs just start the binary. It uses `--data-dir DIR`, else `$AMO_DATA_DIR`, else
`$HOME/.amo-enc-web/config.toml`. To use a dedicated location:

```sh
./amo-enc-web --data-dir /srv/amo --setup   # wizard defaults to data dir /srv/amo
./amo-enc-web --data-dir /srv/amo           # subsequent starts
```

To change the listen address or port without re-running the wizard:

```sh
./amo-enc-web --host 0.0.0.0 --p 8005       # also: --host 0.0.0.0 --port 8005, -p 8005
```

Non-loopback binds print a network-exposure warning at startup; put a TLS reverse proxy in
front for any untrusted network.

#### Run as a systemd service (optional)

```sh
sudo ./amo-enc-web --data-dir /var/lib/amo-enc-web --systemd-on
```

The interactive installer requires root, a live systemd host and an existing valid config,
creates the dedicated `amo-enc-web` user, installs `/usr/local/bin/amo-enc-web` and a hardened
`/etc/systemd/system/amo-enc-web.service`, enables it at boot, starts it and verifies it is
active (rolling everything back on failure). `sudo ./amo-enc-web --data-dir /var/lib/amo-enc-web
--systemd-off` stops and disables it, optionally removes the unit, and never deletes
`config.toml`, encrypted files, app data, the binary or the service user. See
[docs/CLI.md](docs/CLI.md#installing-as-a-systemd-service) for the full installation plan,
permissions and hardening details.

Then open `http://127.0.0.1:8000`, sign in with the web login, and unlock the vault with the
master password. The master key lives only in server memory: a restart or **Lock vault** forgets
it until you unlock again.

> **Back up `config.toml` (and remember the master password).** The KDF salt and verifier in
> `config.toml` are required to derive the master key. Re-running `--setup` generates a new salt —
> existing `.amo` files encrypted under the old config become unreadable. There is no back door.

See [docs/CLI.md](docs/CLI.md) for every flag, environment variable, the full `config.toml`
reference, running under a service manager, reverse-proxy/TLS notes and `curl` API examples.

## Using the app

- **Files** — pick an allowed root, browse folders, switch grid/list, sort, search and filter.
  Select with click, Ctrl/Cmd-click, Shift-click, Ctrl/Cmd-A or the checkboxes. Right-click (or the
  `…` menu) to open/view, download, encrypt, decrypt, rename, copy path or delete. Drop files on
  the page or use **Upload**; existing names are refused with `409`, never overwritten. Encrypt or
  decrypt a folder to process its files recursively (symlinks are skipped, temp files ignored).
- **Viewer** — click a non-folder file. Plain and encrypted files both stream through
  `/api/media`; encrypted files are decrypted chunk-by-chunk in RAM. Video: play/pause, seek bar,
  ±10 s, volume, speed (0.5×–2×), fullscreen, subtitle menu (sibling `.vtt`/`.srt` files in the
  same folder or a local subtitle file; SubRip is parsed directly) and keyboard shortcuts
  (`Space`, `←`/`→`, `↑`/`↓`, `M`, `F`). Images: wheel/pinch zoom, drag pan, rotate, reset,
  double-click toggle, gallery navigation with `←`/`→`. Audio: seek, ±10 s, volume, speed.
  PDF: embedded viewer with “Open in new tab”. Text: preview up to 2 MiB. Everything else offers
  download.
- **Recovery** — lists leftover temp files from interrupted operations with their target names,
  lets you remove one or all of them; real files (including `.amo` containers) are never touched.
  After cleaning a leftover, retry the encryption/decryption from Files.
- **Security** — session/vault status, lock controls, encryption algorithm selector for new
  containers (persisted to `config.toml`) and security configuration overview.
- **Dashboard** — live filesystem scan (encrypted vs. plain vs. incomplete counts and bytes),
  recent activity and quick actions.

## Building from source

Requirements: Rust (stable, 1.80+ recommended), a C compiler for bundled SQLite, and Node.js
20+ **only for building the frontend**. The frontend is compiled into `web-dist/` and embedded
with `include_dir!`, so the resulting binary is self-contained.

```sh
# 1. Build the frontend into ../web-dist
cd frontend
npm ci
npm run build
cd ..

# 2. Debug build / tests
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check

# 3. Optimized static musl binaries
./scripts/build.sh aarch64-unknown-linux-musl
./scripts/build.sh x86_64-unknown-linux-musl
# outputs: dist/amo-enc-web-linux-<arch>
```

The repository does not track `web-dist/` or `target/`; `build.rs` writes a placeholder
page if `web-dist/index.html` is missing so `cargo check` still works on a fresh clone.
Building the frontend replaces the placeholder with the real UI, and `scripts/build.sh`
always builds the frontend before compiling the release binary.

`scripts/build.sh` builds the frontend first, then runs `cargo build --release`. Native-target
builds use plain Cargo; cross builds use `cargo zigbuild` (installed via `zig` +
`cargo-zigbuild`) and require the corresponding `rustup target`. The release profile uses
`opt-level = 3`, thin LTO, one codegen unit, `strip = true` and `panic = "abort"`.

`scripts/dev.sh` runs the backend on `:8000` and Vite on `:5173` with an `/api` proxy for UI
development. `scripts/smoke-test.sh` starts a throwaway instance and exercises login, CSRF,
upload, encryption, Range streaming, corruption handling, recovery and decryption over real HTTP.

## Testing

```sh
cargo test
```

The suite has three layers (63 tests at the time of writing):

| Layer | File | What it covers |
|---|---|---|
| Unit (44 = 41 lib + 3 CLI) | `src/**` `#[cfg(test)]` | XChaCha20-Poly1305 and AES-256-GCM seal/open + failure cases, AAD binding, KDF determinism, header metadata/algorithm dispatch and legacy-header defaults, zeroized streaming reader, config round-trip + algorithm validation + IPv6 bind formatting, systemd unit rendering/hardening/plan tests, CLI flag parsing and loopback detection, sandbox path rules, session expiry, throttle, SQLite store, Range parser |
| Crypto/ops integration (10) | `tests/crypto_ops.rs` | Both ciphers: full container round-trip and header fields/metadata, empty files, mode restoration, no-overwrite, wrong master password, header/nonce/tag/ciphertext/chunk-reorder/trailing-bytes tampering, temp cleanup, cache bounds, temp naming, legacy XChaCha headers without nonce/tag metadata, verifier checks |
| HTTP end-to-end (9) | `tests/integration.rs` | Real Axum router driven in-process: static assets + security headers, login/logout/lock/unlock, CSRF + Origin enforcement, rate limiting, upload conflicts/limits/body caps, traversal/symlink/name rules, recursive encrypt/decrypt jobs, Range `206`/`416`, locked vault `423`, header/chunk corruption (`422` and aborted streams), AES algorithm settings + persistence + per-job override + streaming, recovery listing/refusal/cleanup/retry, concurrent upload race, 24 concurrent Range reads, 40 MiB large-file encryption and random-access streaming |

Tests use fast Argon2 parameters (19 MiB, 2 passes) and temporary directories; no network or
external services are needed.

## Security model (short version)

- **Master key**: `Argon2id(master_password, config.kdf.salt, config.kdf.{m_kib,t,p})` → 32 bytes,
  kept only in process memory while unlocked. The verifier stored in `config.toml` is an
  Argon2id PHC hash of `SHA-256("amo-enc-web/verifier/v1" ‖ master_key)`.
- **Per-file key**: `HKDF-SHA256(ikm = master_key, salt = header.file_salt)` → 32 bytes. Every file
  has a fresh random 16-byte salt, so identical plaintexts never share keys or nonces.
- **Chunks**: each chunk is sealed independently with the algorithm recorded in its header —
  XChaCha20-Poly1305 with a fresh random 24-byte nonce, or AES-256-GCM with a fresh random
  12-byte nonce. AAD = canonical JSON header bytes ‖ chunk index (`u64` little-endian), binding
  both the metadata and the chunk position. Every file gets an independent HKDF-derived key;
  XChaCha uses 192-bit random nonces and AES-GCM uses 96-bit random nonces, so nonce reuse
  across chunks/files is negligible. New headers record `algo`, `nonce_len` and `tag_len`;
  legacy XChaCha headers without the length fields default to 24/16 and still decrypt.
- **Login credential**: username + Argon2id PHC hash of the login password, both in `config.toml`;
  sessions are random 256-bit tokens held in memory, cookie `amo_session` (`HttpOnly`,
  `SameSite=Strict`, `Path=/`).
- **CSRF**: every `POST`/`PUT`/`PATCH`/`DELETE` under `/api` must carry
  `X-Requested-With: amo-enc-web`; if an `Origin` header is present it must match `Host`.
  This includes `/api/auth/login`, `/api/auth/unlock` and logout.
- **Filesystem sandbox**: every client path is relative to an allowed root, normalized, checked
  component-by-component, canonicalized, and rejected if it contains `..`, is absolute, escapes
  the root, or touches a symlink. Symlinks are listed but never followed. Deletes/renames refuse
  the root itself.
- **Limits**: JSON/non-upload bodies ≤ `max_body_bytes` (default 2 MiB); multipart uploads ≤
  `max_upload_bytes` per file (default 4 GiB) with a small framing allowance; upload filenames are
  validated and `create_new` prevents overwrite races.

The full format is specified in [docs/FORMAT.md](docs/FORMAT.md).

## Documentation

- [docs/CLI.md](docs/CLI.md) — CLI flags, environment, setup wizard, `config.toml`, service/TLS
  deployment, HTTP API and `curl` recipes.
- [docs/FORMAT.md](docs/FORMAT.md) — `.amo` v1 container layout, header fields, key schedule,
  chunk AAD, validation limits, temp naming and crash-safety sequence.
- [docs/RECOVERY.md](docs/RECOVERY.md) — what happens on crashes, leftover temp files, the
  Recovery page/API, safe manual recovery and backup advice.
- [docs/REPORT.md](docs/REPORT.md) — build results, binary sizes/architectures, test results and
  known limitations.

## Important limitations

- **No master-password rotation or key backup.** Changing the master password (or re-running
  `--setup`, which regenerates the KDF salt) makes existing `.amo` files unreadable. Back up the
  original `config.toml` and master password; decrypt files first if you must rotate.
- **Metadata is not encrypted.** File names, directory layout, sizes, timestamps, and the `.amo`
  header (original name, MIME type, mode, plaintext size, SHA-256, KDF parameters, salts and
  creation time) are visible on disk. The plaintext SHA-256 in particular allows confirming
  guesses of known files.
- **RAM-only is best-effort.** Keys and decrypted cache buffers are zeroized on drop/eviction,
  and no plaintext is written by the streaming path, but the OS, swap, core dumps, allocator
  copies, browser caches and crash dumps are outside the app's control. Use full-disk encryption
  and disable swap/hibernation for stronger guarantees.
- **In-place encryption needs free space** for the temporary container (or plaintext) plus an
  8 MiB margin; it checks `statvfs` before starting and fails with `507` otherwise.
- **Leftovers are manual.** Automatically removing temp files could destroy data after an
  unexpected failure, so leftover cleanup is always explicit on the Recovery page/API.
- **No built-in TLS.** The cookie has no `Secure` flag because the default deployment is local
  HTTP. For any non-loopback bind, terminate TLS at a trusted reverse proxy and restrict access
  at the network layer. The app has a single admin login and no per-user permissions, 2FA or
  tamper-evident audit log.
- **Browser codec support** limits which video/audio formats can be previewed; anything else can
  still be downloaded and decrypted. Subtitle styling is fixed; embedded subtitle tracks and
  rich subtitle formatting are not supported.
- **Platform**: Linux (musl static binaries provided). Path handling assumes Unix semantics.
