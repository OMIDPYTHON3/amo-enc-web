# CLI, configuration and HTTP API

## Command line

```sh
amo-enc-web [OPTIONS]
```

| Flag | Description |
|---|---|
| `--setup` | Run the first-run setup wizard again and rewrite `config.toml`. With an existing config this generates a **new KDF salt and master verifier**; existing `.amo` files encrypted under the old config become unreadable (decrypt them first or back up the old `config.toml`). |
| `--config` | Print the path of `config.toml` that would be used and exit. |
| `--systemd-on` | Interactive installer for a hardened systemd service. Requires root, a live systemd host (`systemctl`), an existing valid `config.toml` (`--data-dir` selects it), and `useradd` or `adduser`. Installs the current executable to `/usr/local/bin/amo-enc-web`, creates the dedicated unprivileged `amo-enc-web` user if needed, hands the config (`0600`), data directory and allowed roots to that user, writes `/etc/systemd/system/amo-enc-web.service`, reloads systemd, enables at boot, starts it and verifies it stays active. Every step is rolled back if installation or startup fails. Never runs the service as root. |
| `--systemd-off` | Interactive uninstaller. Stops and disables `amo-enc-web.service`, optionally removes the unit after a second confirmation, and reloads systemd. Idempotent when not installed. Never deletes `config.toml`, encrypted files, app data, the installed binary or the service user. |
| `--data-dir DIR` | Directory holding `config.toml` and the SQLite database. Overrides `$AMO_DATA_DIR` and the default. During `serve`, also overrides `data_dir` from `config.toml`. |
| `--host ADDR` | Bind address for this run (alias `--bind`). Overrides `server.bind` from `config.toml`. Non-loopback addresses print a warning. With `--setup`, pre-fills the wizard's bind prompt. |
| `-p`, `--p PORT` | TCP port for this run (aliases `--port`, `-p`). Overrides `server.port` from `config.toml`. With `--setup`, pre-fills the wizard's port prompt. |
| `-h`, `--help` | Show help and exit. |
| `-V`, `--version` | Print `amo-enc-web 0.2.0` and exit. |

If no `config.toml` exists at the resolved path, the wizard runs automatically even
without `--setup`.

**Config path resolution order:** `--data-dir DIR` → `$AMO_DATA_DIR` → `$HOME/.amo-enc-web`
→ `./config.toml` (if `HOME` is unset).

### Environment variables

| Variable | Effect |
|---|---|
| `AMO_DATA_DIR` | Default data/config directory (overridden by `--data-dir`). |
| `HOME` | Used to expand `~/` in wizard prompts and compute the default data directory. |
| `RUST_LOG` | `tracing` filter for request logs (default `info`, e.g. `RUST_LOG=amo_enc_web=debug`). |

### Running

```sh
# First run (interactive wizard, then serves immediately)
./amo-enc-web --data-dir /srv/amo --setup

# Normal start
./amo-enc-web --data-dir /srv/amo

# Listen on all interfaces, port 8005 (overrides config.toml for this run)
./amo-enc-web --host 0.0.0.0 --p 8005
# Equivalent long/short forms: --host 0.0.0.0 --port 8005, --bind 0.0.0.0 -p 8005

# Print config location
./amo-enc-web --data-dir /srv/amo --config

# Version / help
./amo-enc-web --version
./amo-enc-web --help
```

Startup prints the config path, data dir, allowed roots, web URL and locked status.
`Ctrl-C` performs a graceful shutdown. In-process sessions, the derived master key and
job progress are memory-only: after a restart you log in and unlock again, and running
jobs are gone (any temp files they left are shown on Recovery).

### Installing as a systemd service

Prepare the vault with the setup wizard (or an existing config) first, then install the
service from the same binary you want installed:

```sh
sudo ./amo-enc-web --data-dir /var/lib/amo-enc-web --setup
sudo ./amo-enc-web --data-dir /var/lib/amo-enc-web --systemd-on
```

`--systemd-on` is interactive: it validates that you are root, that systemd is live, that
`systemctl` exists and that the selected `config.toml` is valid, prints the install plan
(binary, config, data directory, allowed roots, port, existing/new service user) and waits
for confirmation. It then performs the installation with rollback on any failure:

- installs the executable at `/usr/local/bin/amo-enc-web` (raw file, mode `0755`);
- creates the dedicated unprivileged system user/group `amo-enc-web` when missing;
- changes ownership of `config.toml` (mode `0600`), the data directory and each allowed
  root to `amo-enc-web` so the service can read/write its vault;
- writes a hardened unit to `/etc/systemd/system/amo-enc-web.service` using
  `User=amo-enc-web`, `WorkingDirectory=<data dir>`, `Environment="AMO_DATA_DIR=<config dir>"`,
  `ExecStart=/usr/local/bin/amo-enc-web`, `Restart=on-failure`, `NoNewPrivileges=true`,
  `ProtectSystem=strict`, a restricted syscall/address-family set, `UMask=0077`,
  `CapabilityBoundingSet=` (plus only `CAP_NET_BIND_SERVICE` when the configured port is
  below 1024), and `ReadWritePaths=` limited to the data dir and allowed roots.
  `ProtectHome=true`/`PrivateTmp=true` are relaxed only when a configured path lives there;
- runs `systemctl daemon-reload`, `systemctl enable amo-enc-web.service` and
  `systemctl start amo-enc-web.service`, then waits until `systemctl is-active` reports
  `active`. If any step fails, all changes are rolled back.

The unit contains no secrets and never runs as root. Re-running `--systemd-on` is safe and
regenerates the unit; if the service is already running from the installed binary, the
installer keeps that binary.

Manage and inspect it with normal systemd tools:

```sh
sudo systemctl status amo-enc-web
sudo systemctl restart amo-enc-web
sudo journalctl -u amo-enc-web -f
```

To uninstall:

```sh
sudo ./amo-enc-web --data-dir /var/lib/amo-enc-web --systemd-off
```

`--systemd-off` stops and disables the service, asks once to confirm, then asks separately
whether to remove `/etc/systemd/system/amo-enc-web.service` and reload systemd. It never
deletes `config.toml`, encrypted data, app data, the installed binary or the
`amo-enc-web` service user, and is a no-op if the service is not installed.

> Keep `config.toml` owned by the service user with mode `0600` (the wizard creates it that
> way, and the installer sets it). If you prefer a hand-written unit, make sure its
> `User=`, `AMO_DATA_DIR=` and `ReadWritePaths=` match your config and allowed roots.

## Setup wizard

The wizard reads from stdin (piped input works for tests/automation; password prompts
disable terminal echo when stdin is a TTY). Prompts, in order, with defaults:

1. **Data and configuration directory** — default `$HOME/.amo-enc-web`; created and
   canonicalized if missing.
2. **Allowed root directories** — one per line, blank to finish. Each must already
   exist and is canonicalized. If none are given, `<data>/files` is created and used.
3. **Encryption**
   - Algorithm: `1` XChaCha20-Poly1305 — default; `2` AES-256-GCM. Stored as
     `algorithm` in `config.toml` and used for new containers; existing `.amo` files are
     always decrypted according to the algorithm recorded in their own header.
   - Key derivation strength: `1` Standard (64 MiB, 3 passes) — default; `2` High
     (256 MiB, 3 passes); `3` Fast (19 MiB, 2 passes).
   - Chunk size: `1` 1 MiB — default; `2` 4 MiB; `3` 256 KiB.
4. **Master password** — min 8 characters, confirmed twice. Used at unlock to derive
   the master key; never stored. Only an Argon2id verifier is written.
5. **Web server** — bind address default `127.0.0.1` and port default `8000`
   (1–65535). Non-loopback values print a warning. `--host` and `--p` passed together
   with `--setup` become the prompt defaults (still overridable interactively).
6. **Web login** — username default `admin` (min 2 chars, no `:`); password min 8
   characters, confirmed twice. Stored as an Argon2id PHC hash (64 MiB, 3 passes, 1
   lane).
7. **Security settings**
   - Session lifetime in minutes (default 1440, range 5–43200).
   - Maximum upload size in GB (default 4, range 1–64) → `max_upload_bytes`.
   - Failed login/unlock attempts before throttling (default 5, range 1–100).
   - Throttle duration in seconds (default 300, range 10–3600).
8. Derives keys (prints `Deriving keys (Argon2id)... done`), writes `config.toml`
   atomically (`0600`), creates `<data>/amo-enc-web.sqlite` on startup, and starts the
   server.

`max_body_bytes` (2 MiB) and `no_store_media` (`true`) are written with their defaults
and can be adjusted by editing `config.toml`.

## `config.toml` reference

```toml
data_dir = "/root/.amo-enc-web"
allowed_roots = ["/srv/files"]

[server]
bind = "127.0.0.1"
port = 8000

[auth]
username = "admin"
# Argon2id PHC string of the login password
password_hash = "$argon2id$v=19$m=65536,t=3,p=1$..."
session_minutes = 1440

[kdf]
# Argon2id parameters + 16-byte hex salt for the master key
m_kib = 65536
t = 3
p = 1
salt = "<32 hex chars>"

# Argon2id PHC string used to verify the master password at unlock
master_verifier = "$argon2id$v=19$m=19456,t=2,p=1$..."

chunk_size = 1048576   # 1 MiB, used for new containers
algorithm = "xchacha20poly1305"  # or "aes-256-gcm"; used for new containers only

[security]
max_upload_bytes = 4294967296   # 4 GiB
max_body_bytes = 2097152        # 2 MiB, JSON/non-upload endpoints
login_max_attempts = 5
login_window_secs = 300
no_store_media = true
```

- `data_dir` — created if missing; holds `amo-enc-web.sqlite` (metadata + activity log)
  and is the default location of `config.toml`.
- `allowed_roots` — the only directories the app may touch. Symlinks are never followed
  and paths cannot escape a root. Adding a root requires editing this file and restarting.
- `server.bind` — use `0.0.0.0` for LAN access only behind a trusted network/firewall or
  reverse proxy with TLS (see below).
- `auth` / `kdf` / `master_verifier` — never store plaintext passwords or keys; only
  Argon2id PHC strings and the KDF salt. Editing `kdf.salt` or `kdf` parameters changes
  the derived master key and breaks existing containers unless done consistently with
  the verifier.
- `chunk_size` — 65536 … 16777216, power of two recommended; affects only new
  containers (existing containers carry their own chunk size in the header).
- `algorithm` — default AEAD for new containers: `xchacha20poly1305` (default when the
  field is absent, so existing configs are unchanged) or `aes-256-gcm`. Existing `.amo`
  files carry their own algorithm id and never depend on this setting. The web UI
  Security page can change this value and persists it to `config.toml`; per-job overrides
  are also available through `/api/jobs`.
- `security.max_upload_bytes` — enforced per uploaded file in the handler; the multipart
  body limit adds 1 MiB of framing allowance.
- `security.no_store_media` — when true (default), media/download responses carry
  `Cache-Control: no-store, max-age=0`.

## HTTP API

All responses are JSON unless noted; errors are `{ "error": "message" }`. The embedded
UI is served at `/` (hash routes `#/dashboard`, `#/files`, `#/view/...`, `#/recovery`,
`#/security`). Unknown non-API paths fall back to `index.html`.

### Authentication and CSRF

- `POST /api/auth/login` `{ "username", "password" }` → sets cookie `amo_session=<token>`
  (`HttpOnly`, `SameSite=Strict`, `Path=/`, no `Secure` because default is plain HTTP on
  localhost) and returns `{ "ok": true, "locked": true }`. Wrong credentials → `401`.
  Throttled by client IP after `login_max_attempts` failures within the window → `429`.
- `POST /api/auth/logout` → clears the cookie (`Max-Age=0`) and invalidates the session.
- `POST /api/auth/unlock` `{ "password": <master password> }` → `{ "ok": true }`, or
  `401` `invalid master password` (same IP throttle bucket as login). Requires a signed-in
  session.
- `POST /api/auth/lock` → drops the master key from memory; the session stays valid.
- `GET /api/auth/status` → `{ "configured", "authenticated", "locked", "username" }`
  (public; no session required).

**CSRF:** every `POST`/`PUT`/`PATCH`/`DELETE` under `/api` — including `/api/auth/login`,
`/api/auth/unlock`, `/api/auth/logout` and job cancellation — must send:

```
X-Requested-With: amo-enc-web
```

and, if an `Origin` header is present, it must match `Host` (same scheme-less
host[:port]). Missing header → `403` `missing X-Requested-With header`; mismatched origin
→ `403` `cross-origin request blocked`. The session cookie is required for everything
except `/api/auth/status` and `/api/auth/login` (missing/expired → `401`). Requests
touching encrypted data while locked → `423`.

Media/download requests may be made with `GET` and the cookie; browsers send `SameSite`
cookies on same-origin `<video>`/`<img>` requests.

### Endpoints

| Method & path | Auth | Description |
|---|---|---|
| `GET /api/settings` | session | `{ "algorithm": "xchacha20poly1305"\|"aes-256-gcm", "algorithms": [{ "id", "name", "nonce_len", "tag_len", "description" }, ...] }`. Shows the default cipher for new containers. |
| `POST /api/settings` | session | `{ "algorithm": "xchacha20poly1305"\|"aes-256-gcm" }` — validates the id, persists it to `config.toml`, updates the running default, records an activity entry and returns the same shape as `GET`. Unknown ids → `400`. Existing containers are unaffected. |
| `GET /api/roots` | session | `[{ "index": 0, "name": "files", "path": "/srv/files" }]` |
| `GET /api/list?root=0&path=sub` | session | Directory listing: `{ root, root_name, parent, rel, entries }`; each entry `{ rel, name, is_dir, size, mime, kind, original_name, modified, encrypted }`, `kind` ∈ `directory`, `plain`, `encrypted`, `incomplete`, `symlink`. |
| `POST /api/mkdir` | session | `{ root, path }` — creates a directory (and intermediate directories inside the sandbox). |
| `POST /api/rename` | session | `{ root, path, new_name }` — same parent directory; refuses existing targets (`409`). |
| `POST /api/delete` | session | `{ root, path }` — recursive for directories (symlinks inside are unlinked, not followed); refuses the root itself (`400`). |
| `POST /api/upload?root=0&path=dir` | session | `multipart/form-data`; the first part with a filename is stored. Refuses existing names (`409`), unsafe filenames (`400`), over `max_upload_bytes` (`413`). Returns `{ ok: true, files: [{ path, size }] }`. Does not overwrite. |
| `POST /api/jobs` | session (+ unlocked for encrypt/decrypt) | `{ "kind": "encrypt"\|"decrypt", "root": 0, "paths": ["a", "dir", ...], "algorithm"?: "xchacha20poly1305"\|"aes-256-gcm" }` → `{ job, total }`. Directories are expanded recursively (symlinks skipped, temp files ignored, only matching-kind files targeted). Empty target set → `400` `nothing to process`. For encryption, omitted `algorithm` uses the current default; an explicit value overrides it for that job. Decryption always detects the cipher from each `.amo` header. Unknown algorithm ids → `400`. |
| `GET /api/jobs/{id}` | session | `{ id, kind, status: "running"\|"finished"\|"cancelled", done, total, current, errors, succeeded, failed }`; unknown → `404`. |
| `POST /api/jobs/{id}/cancel` | session | Requests cooperative cancellation; unknown id is a no-op `200`. |
| `GET /api/stats` | session | `{ stats: { total, encrypted, plain, incomplete, encrypted_bytes, plain_bytes, total_bytes }, unlocked, roots }` from a live filesystem scan. |
| `GET /api/activity?limit=50` | session | Recent activity `[{ id, ts, kind, message, path }]`. |
| `GET /api/recovery` | session | Leftover temp files: `[{ root, path, name, size, modified, kind: "encrypt"\|"decrypt", target }]`. |
| `POST /api/recovery/cleanup` | session | `{ root, paths?: [...] }` — remove the listed leftovers, or all in that root when `paths` is omitted. Non-temp path → `400`; sandbox violation → `403`. Returns `{ ok, removed }`. |
| `GET /api/media/{root}/{*rel}` | session | Stream inline (`Content-Disposition: inline`) for viewing. Range supported. Encrypted: decrypted in RAM. Locked + encrypted → `423`. Corrupt header/chunk 0 → `422` JSON; later corrupt chunk aborts the stream. |
| `GET /api/download/{root}/{*rel}` | session | Same as media but `Content-Disposition: attachment`. |

### Range requests

`/api/media` and `/api/download` support single byte ranges on both plain and encrypted
files:

- `Range: bytes=START-END` → `206 Partial Content` with `Content-Range: bytes START-END/TOTAL`,
  `Content-Length: END-START+1`, `Accept-Ranges: bytes`.
- `bytes=START-`, `bytes=-SUFFIX` (last N bytes; longer than the file → whole file).
- Unsatisfiable, reversed, zero-suffix or multi-range requests → `416 Range Not
  Satisfiable` with `Content-Range: bytes */TOTAL`. (Only a single range is supported;
  browsers and media elements use single ranges for seeking.)
- Full responses use `200 OK` with `Accept-Ranges: bytes`.
- All media/download responses carry `Cache-Control: no-store, max-age=0` (when
  `no_store_media` is enabled), `X-Content-Type-Options: nosniff`, and a sanitized
  `Content-Disposition` using the original filename (`original_name` from the header for
  encrypted files, sanitized to prevent header injection).
- For encrypted files, a range near the end decrypts only the chunks covering it (plus
  chunk 0 once at open for authentication).

### Curl recipes

```sh
BASE=http://127.0.0.1:8000
JAR=/tmp/amo.cookies

# 1. Log in (CSRF header is mandatory on all POSTs)
curl -sS -c "$JAR" -H 'Content-Type: application/json' \
  -H 'X-Requested-With: amo-enc-web' \
  -d '{"username":"admin","password":"YOUR_LOGIN_PASSWORD"}' \
  "$BASE/api/auth/login"

# 2. Unlock the vault in this session
curl -sS -b "$JAR" -H 'Content-Type: application/json' \
  -H 'X-Requested-With: amo-enc-web' \
  -d '{"password":"YOUR_MASTER_PASSWORD"}' \
  "$BASE/api/auth/unlock"

# 3. Browse
curl -sS -b "$JAR" "$BASE/api/roots"
curl -sS -b "$JAR" "$BASE/api/list?root=0&path="

# 4. Upload (never overwrites)
curl -sS -b "$JAR" -H 'X-Requested-With: amo-enc-web' \
  -F 'file=@movie.mkv' "$BASE/api/upload?root=0&path="

# 5. Encrypt through a background job and poll it
JOB=$(curl -sS -b "$JAR" -H 'Content-Type: application/json' \
  -H 'X-Requested-With: amo-enc-web' \
  -d '{"kind":"encrypt","root":0,"paths":["movie.mkv"]}' \
  "$BASE/api/jobs" | sed -E 's/.*"job":"([^"]+)".*/\1/')
curl -sS -b "$JAR" "$BASE/api/jobs/$JOB"

# 6. Stream a range from the encrypted file (206, plaintext bytes)
curl -sS -b "$JAR" -D - -o /tmp/slice.bin \
  -H 'Range: bytes=1048576-1049599' \
  "$BASE/api/media/0/movie.mkv.amo"

# 7. Download the whole decrypted file (attachment)
curl -sS -b "$JAR" -o /tmp/movie.mkv "$BASE/api/download/0/movie.mkv.amo"

# 8. Recovery
curl -sS -b "$JAR" "$BASE/api/recovery"
curl -sS -b "$JAR" -H 'Content-Type: application/json' \
  -H 'X-Requested-With: amo-enc-web' \
  -d '{"root":0}' "$BASE/api/recovery/cleanup"

# 9. Wrong/missing CSRF header is rejected: try without X-Requested-With -> 403
# 10. Lock / logout
curl -sS -b "$JAR" -X POST -H 'X-Requested-With: amo-enc-web' "$BASE/api/auth/lock"
curl -sS -b "$JAR" -c "$JAR" -X POST -H 'X-Requested-With: amo-enc-web' "$BASE/api/auth/logout"
```

HTTP status summary: `200` success; `400` bad input/nothing to process/non-temp cleanup
target; `401` bad credentials, no/expired session, bad master password; `403` CSRF/Origin
failure or sandbox violation; `404` unknown job or path; `409` destination exists (upload,
rename, encrypt, decrypt); `413` body/upload too large; `416` bad Range; `422` corrupt
container (header / chunk 0) or invalid container input; `423` vault locked; `429`
throttled; `500` internal/I/O errors; `507` insufficient disk space.

## Reverse proxy / TLS

The app has no built-in TLS and sets no `Secure` cookie attribute. For access beyond
localhost, run it behind a TLS-terminating reverse proxy on the same host and keep
`server.bind = "127.0.0.1"`. Example Caddyfile:

```text
amo.example.com {
    reverse_proxy 127.0.0.1:8000
    request_body {
        max_size 5GB
    }
}
```

Notes for proxies:

- Preserve the `Host` header (or make it match the browser `Origin`) so the same-origin
  check passes; do not rewrite `Origin` independently of `Host`.
- Do not buffer or cache `/api/media`/`/api/download` responses; streaming and `Range`
  headers must pass through unchanged (`proxy_buffering off` in nginx is recommended).
- Raise the proxy body limit to at least `max_upload_bytes` plus multipart overhead.
- The login throttle keys on the TCP peer address, which is the proxy address when
  proxied; restrict access to the proxy and consider network-level protection.
- If you want `Secure` cookies, terminate TLS and add `Secure` in a proxy response rule
  (the app currently does not emit it for plain HTTP localhost).

Security headers emitted for the static UI: `Content-Security-Policy: default-src 'self';
img-src 'self' data: blob:; media-src 'self' blob:; style-src 'self' 'unsafe-inline';
script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self';
form-action 'self'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
`Referrer-Policy: no-referrer`. (`default-src 'self'` covers `frame-src`, so same-origin
PDF previews are allowed while third-party frames are blocked.)

## Development

- `frontend/` — React 19 + TypeScript + Tailwind v4 + Radix/shadcn-style components +
  Lucide icons, built with Vite into `../web-dist` (embedded with `include_dir!`).
- `scripts/dev.sh` runs the Rust server on `:8000` and Vite on `:5173` (Vite proxies
  `/api` to `http://127.0.0.1:8000`). Open `http://127.0.0.1:5173`.
- Build scripts and the final report are described in the top-level `README.md` and
  `docs/REPORT.md`.
