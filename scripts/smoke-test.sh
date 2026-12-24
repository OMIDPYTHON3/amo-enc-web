#!/bin/sh
# End-to-end smoke test against a real server process over HTTP.
#
# Usage:
#   ./scripts/smoke-test.sh [path-to-binary]
#
# Defaults to target/debug/amo-enc-web if present, else dist/amo-enc-web-linux-<arch>.
# Requires: curl, sha256sum, dd, python3 (only to build the test file / parse JSON),
# and a free TCP port (default 18765, override with PORT=...).
set -eu

cd "$(dirname "$0")/.."
ROOT=$(pwd)

PORT=${PORT:-18765}
BIN=${1:-}
if [ -z "$BIN" ]; then
  if [ -x target/debug/amo-enc-web ]; then
    BIN=target/debug/amo-enc-web
  else
    ARCH=$(uname -m)
    BIN="dist/amo-enc-web-linux-$ARCH"
  fi
fi
if [ ! -x "$BIN" ]; then
  echo "error: binary not found or not executable: $BIN" >&2
  exit 1
fi
case "$BIN" in /*) ;; *) BIN="$ROOT/$BIN" ;; esac

WORK=$(mktemp -d "${TMPDIR:-/tmp}/amo-smoke.XXXXXX")
DATA="$WORK/data"
FILES="$WORK/files"
mkdir -p "$DATA" "$FILES"
SERVER_PID=""
cleanup() {
  if [ -n "$SERVER_PID" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  if [ "${KEEP:-0}" = "1" ]; then
    echo "keeping work directory: $WORK"
  else
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT INT TERM

BASE="http://127.0.0.1:$PORT"
JAR="$WORK/cookies.txt"
LOGIN_PW="smoke-login-pass"
MASTER_PW="smoke-master-pass"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok   - $*"; }

expect_status() {
  # expect_status <expected-code> <description> <curl args...>
  # Saves the response body to $WORK/resp.body unless the caller passed -o.
  expected=$1; desc=$2; shift 2
  has_output=0
  for a in "$@"; do
    [ "$a" = "-o" ] && has_output=1
  done
  if [ "$has_output" = 1 ]; then
    code=$(curl -sS -w '%{http_code}' "$@")
  else
    code=$(curl -sS -o "$WORK/resp.body" -w '%{http_code}' "$@")
  fi
  if [ "$code" != "$expected" ]; then
    echo "--- response body ---" >&2
    head -c 400 "$WORK/resp.body" >&2 || true
    echo >&2
    fail "$desc: expected HTTP $expected, got $code"
  fi
  pass "$desc (HTTP $code)"
}

echo "==> Smoke testing $BIN on port $PORT"

# --- CLI flags -------------------------------------------------------------
VER=$("$BIN" --version)
case "$VER" in *"amo-enc-web 0.2.0"*) pass "--version prints '$VER'";; *) fail "--version output: $VER";; esac
"$BIN" --help > "$WORK/help.txt"
grep -q -- '--setup' "$WORK/help.txt" && pass "--help lists --setup" || fail "--help missing --setup"
grep -q -- '--host' "$WORK/help.txt" && pass "--help lists --host" || fail "--help missing --host"
grep -q -- '--p' "$WORK/help.txt" && pass "--help lists --p" || fail "--help missing --p"
grep -q -- '--systemd-on' "$WORK/help.txt" && pass "--help lists --systemd-on" || fail "--help missing --systemd-on"
grep -q -- '--systemd-off' "$WORK/help.txt" && pass "--help lists --systemd-off" || fail "--help missing --systemd-off"
CFG=$("$BIN" --data-dir "$DATA" --config)
[ "$CFG" = "$DATA/config.toml" ] && pass "--config resolves data-dir config path" || fail "--config output: $CFG"

# --- First-run wizard (piped stdin) -----------------------------------------
printf '%s\n' \
  "$DATA" \
  "$FILES" \
  "" \
  2 \
  3 \
  3 \
  "$MASTER_PW" \
  "$MASTER_PW" \
  127.0.0.1 \
  "$PORT" \
  admin \
  "$LOGIN_PW" \
  "$LOGIN_PW" \
  "" \
  "" \
  "" \
  "" \
  | "$BIN" --data-dir "$DATA" --setup > "$WORK/setup.log" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 100); do
  if curl -sf "$BASE/api/auth/status" > /dev/null 2>&1; then break; fi
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    cat "$WORK/setup.log" >&2
    fail "server exited during startup"
  fi
  sleep 0.2
done
curl -sf "$BASE/api/auth/status" > /dev/null || { cat "$WORK/setup.log" >&2; fail "server did not start"; }
pass "first-run wizard wrote config.toml and server is listening"

# Config contains no plaintext passwords and has expected shape.
if grep -q "$MASTER_PW\|$LOGIN_PW" "$DATA/config.toml"; then fail "config.toml contains a plaintext password"; fi
grep -q 'master_verifier' "$DATA/config.toml" && grep -q 'password_hash' "$DATA/config.toml" \
  && pass "config.toml stores verifiers, not plaintext passwords" || fail "config.toml missing verifiers"
grep -q 'algorithm = "aes-256-gcm"' "$DATA/config.toml" \
  && pass "wizard saved selected AES-256-GCM algorithm" || fail "wizard did not save algorithm"

# --- Static UI & headers -----------------------------------------------------
curl -sS -D "$WORK/headers.txt" -o "$WORK/index.html" "$BASE/"
grep -q 'id="root"' "$WORK/index.html" && pass "embedded frontend served at /" || fail "index.html not served"
grep -qi '^x-frame-options: DENY' "$WORK/headers.txt" && pass "X-Frame-Options: DENY present" || fail "missing X-Frame-Options"
grep -qi '^content-security-policy:' "$WORK/headers.txt" && pass "CSP header present" || fail "missing CSP"
grep -qi '^x-content-type-options: nosniff' "$WORK/headers.txt" && pass "nosniff header present" || fail "missing nosniff"

# --- Auth / CSRF -------------------------------------------------------------
expect_status 200 "auth status is public" "$BASE/api/auth/status"
expect_status 403 "login without CSRF header is refused" \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$LOGIN_PW\"}" "$BASE/api/auth/login"
expect_status 401 "login with wrong password is refused" \
  -H 'Content-Type: application/json' -H 'X-Requested-With: amo-enc-web' \
  -d '{"username":"admin","password":"wrong-password"}' "$BASE/api/auth/login"
expect_status 200 "login with valid credentials + CSRF header" \
  -c "$JAR" -H 'Content-Type: application/json' -H 'X-Requested-With: amo-enc-web' \
  -d "{\"username\":\"admin\",\"password\":\"$LOGIN_PW\"}" "$BASE/api/auth/login"
grep -q 'amo_session' "$JAR" && pass "session cookie stored" || fail "no session cookie"
expect_status 401 "protected endpoint without session" "$BASE/api/roots"
expect_status 200 "roots listing with session" -b "$JAR" "$BASE/api/roots"
expect_status 403 "mkdir without CSRF header is refused" -b "$JAR" \
  -H 'Content-Type: application/json' -d '{"root":0,"path":"x"}' "$BASE/api/mkdir"
expect_status 403 "cross-origin POST is refused" -b "$JAR" \
  -H 'Origin: http://evil.example' -H 'Content-Type: application/json' \
  -H 'X-Requested-With: amo-enc-web' -d '{"root":0,"path":"x"}' "$BASE/api/mkdir"
expect_status 401 "unlock with wrong master password" -b "$JAR" \
  -H 'Content-Type: application/json' -H 'X-Requested-With: amo-enc-web' \
  -d '{"password":"not-the-master"}' "$BASE/api/auth/unlock"
expect_status 200 "unlock with correct master password" -b "$JAR" \
  -H 'Content-Type: application/json' -H 'X-Requested-With: amo-enc-web' \
  -d "{\"password\":\"$MASTER_PW\"}" "$BASE/api/auth/unlock"
expect_status 200 "GET settings shows selected algorithm" -b "$JAR" "$BASE/api/settings"
grep -q '"algorithm":"aes-256-gcm"' "$WORK/resp.body" && grep -q '"nonce_len":12' "$WORK/resp.body" \
  && pass "settings API reports AES-256-GCM with 12-byte nonce metadata" || { cat "$WORK/resp.body" >&2; fail "settings response wrong"; }

# --- Files: upload, mkdir, rename, delete, traversal -------------------------
python3 - "$WORK/sample.mp4" <<'PY'
import sys
# 3.5 MB pseudo-random payload (avoid a repetitive file)
x = 0x123456789ABCDEF
out = bytearray()
while len(out) < 3_500_000:
    x ^= (x >> 12) & 0xFFFFFFFFFFFFFFFF
    x ^= (x << 25) & 0xFFFFFFFFFFFFFFFF
    x ^= (x >> 27) & 0xFFFFFFFFFFFFFFFF
    out += ((x * 0x2545F4914F6CDD1D) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
open(sys.argv[1], "wb").write(out[:3_500_000])
PY
ORIG_SHA=$(sha256sum "$WORK/sample.mp4" | cut -d' ' -f1)
expect_status 200 "upload sample.mp4" -b "$JAR" -H 'X-Requested-With: amo-enc-web' \
  -F "file=@$WORK/sample.mp4" "$BASE/api/upload?root=0&path="
[ -f "$FILES/sample.mp4" ] && pass "uploaded file exists at root" || fail "uploaded file missing"
expect_status 409 "re-uploading same name is refused (no overwrite)" -b "$JAR" \
  -H 'X-Requested-With: amo-enc-web' -F "file=@$WORK/sample.mp4" "$BASE/api/upload?root=0&path="
expect_status 200 "mkdir docs" -b "$JAR" -H 'Content-Type: application/json' \
  -H 'X-Requested-With: amo-enc-web' -d '{"root":0,"path":"docs"}' "$BASE/api/mkdir"
[ -d "$FILES/docs" ] && pass "directory created" || fail "mkdir had no effect"
expect_status 403 "traversal list request refused" -b "$JAR" "$BASE/api/list?root=0&path=..%2F..%2Fetc"
expect_status 403 "traversal download request refused" -b "$JAR" "$BASE/api/download/0/..%2F..%2Fetc%2Fpasswd"
expect_status 200 "rename docs to documentation" -b "$JAR" -H 'Content-Type: application/json' \
  -H 'X-Requested-With: amo-enc-web' -d '{"root":0,"path":"docs","new_name":"documentation"}' "$BASE/api/rename"
[ -d "$FILES/documentation" ] && pass "rename worked" || fail "rename had no effect"
expect_status 200 "delete documentation" -b "$JAR" -H 'Content-Type: application/json' \
  -H 'X-Requested-With: amo-enc-web' -d '{"root":0,"path":"documentation"}' "$BASE/api/delete"
[ ! -e "$FILES/documentation" ] && pass "delete worked" || fail "delete had no effect"
expect_status 200 "upload into new folder" -b "$JAR" -H 'Content-Type: application/json' \
  -H 'X-Requested-With: amo-enc-web' -d '{"root":0,"path":"docs"}' "$BASE/api/mkdir"
printf 'hello docs\n' > "$WORK/note.txt"
expect_status 200 "upload subdirectory file" -b "$JAR" -H 'X-Requested-With: amo-enc-web' \
  -F "file=@$WORK/note.txt" "$BASE/api/upload?root=0&path=docs"
[ -f "$FILES/docs/note.txt" ] && pass "nested upload exists" || fail "nested upload missing"

# --- Encrypt via job ----------------------------------------------------------
expect_status 200 "start encrypt job" -b "$JAR" -H 'Content-Type: application/json' \
  -H 'X-Requested-With: amo-enc-web' -d '{"kind":"encrypt","root":0,"paths":["sample.mp4"]}' "$BASE/api/jobs"
JOB=$(sed -n 's/.*"job":"\([^"]*\)".*/\1/p' "$WORK/resp.body")
[ -n "$JOB" ] || fail "no job id in response"
i=0
while [ "$i" -lt 600 ]; do
  curl -sS -b "$JAR" "$BASE/api/jobs/$JOB" > "$WORK/job.json"
  grep -q '"status":"running"' "$WORK/job.json" || break
  sleep 0.1
  i=$((i + 1))
done
grep -q '"status":"finished"' "$WORK/job.json" && grep -q '"succeeded":1' "$WORK/job.json" \
  && pass "encrypt job finished (succeeded=1)" || { cat "$WORK/job.json" >&2; fail "encrypt job failed"; }
[ -f "$FILES/sample.mp4.amo" ] && [ ! -e "$FILES/sample.mp4" ] \
  && pass "in-place encryption: .amo exists, original removed" || fail "in-place encryption state wrong"
grep -aq '"algo":"aes-256-gcm"' "$FILES/sample.mp4.amo" && grep -aq '"nonce_len":12' "$FILES/sample.mp4.amo" \
  && pass "container header records AES-256-GCM and metadata" || fail "AES header metadata missing"
ls "$FILES"/*.amo-tmp* >/dev/null 2>&1 && fail "temp files left behind after encrypt" || pass "no temp leftovers after encrypt"

curl -sS -b "$JAR" "$BASE/api/list?root=0&path=" > "$WORK/list.json"
grep -q '"name":"sample.mp4.amo","is_dir":false' "$WORK/list.json" \
  && pass "listing shows encrypted container" || { cat "$WORK/list.json" >&2; fail "listing missing .amo"; }

curl -sS -b "$JAR" "$BASE/api/stats" > "$WORK/stats.json"
grep -q '"encrypted":1' "$WORK/stats.json" && pass "stats live scan reports 1 encrypted" || { cat "$WORK/stats.json" >&2; fail "stats wrong"; }

# --- Range streaming & full download -----------------------------------------
expect_status 206 "range request on encrypted media (206)" -b "$JAR" \
  -H 'Range: bytes=2000000-2000099' -D "$WORK/range.headers" \
  -o "$WORK/slice.bin" "$BASE/api/media/0/sample.mp4.amo"
grep -qi '^content-range: bytes 2000000-2000099/3500000' "$WORK/range.headers" \
  && pass "Content-Range header correct" || fail "bad Content-Range header"
grep -qi '^cache-control:.*no-store' "$WORK/range.headers" \
  && pass "media response has Cache-Control: no-store" || fail "missing no-store"
dd if="$WORK/sample.mp4" of="$WORK/expected.bin" bs=1 skip=2000000 count=100 2>/dev/null
cmp -s "$WORK/slice.bin" "$WORK/expected.bin" && pass "range bytes are byte-exact" || fail "range bytes differ"
expect_status 206 "open-ended range" -b "$JAR" -H 'Range: bytes=3499900-' -o "$WORK/tail.bin" \
  "$BASE/api/media/0/sample.mp4.amo"
[ "$(wc -c < "$WORK/tail.bin" | tr -d ' ')" = "100" ] && pass "open-ended range length correct" || fail "tail length wrong"
expect_status 416 "unsatisfiable range → 416" -b "$JAR" -H 'Range: bytes=9999999-' \
  "$BASE/api/media/0/sample.mp4.amo"
expect_status 200 "full download of encrypted file" -b "$JAR" -D "$WORK/dl.headers" \
  -o "$WORK/downloaded.mp4" "$BASE/api/download/0/sample.mp4.amo"
grep -qi '^content-disposition: attachment; filename="sample.mp4"' "$WORK/dl.headers" \
  && pass "download uses attachment with original name" || fail "bad Content-Disposition"
DL_SHA=$(sha256sum "$WORK/downloaded.mp4" | cut -d' ' -f1)
[ "$DL_SHA" = "$ORIG_SHA" ] && pass "downloaded plaintext SHA-256 matches original" || fail "download hash mismatch"

# --- Corruption ---------------------------------------------------------------
head -c 100 "$FILES/sample.mp4.amo" > "$FILES/truncated.amo"
expect_status 422 "corrupt/truncated container → 422 on media" -b "$JAR" "$BASE/api/media/0/truncated.amo"
expect_status 200 "delete corrupt test file" -b "$JAR" -H 'Content-Type: application/json' \
  -H 'X-Requested-With: amo-enc-web' -d '{"root":0,"path":"truncated.amo"}' "$BASE/api/delete"

# --- Locked vault -------------------------------------------------------------
expect_status 200 "lock vault" -b "$JAR" -X POST -H 'X-Requested-With: amo-enc-web' "$BASE/api/auth/lock"
expect_status 423 "encrypted media while locked → 423" -b "$JAR" "$BASE/api/media/0/sample.mp4.amo"
expect_status 200 "plain media while locked still works" -b "$JAR" "$BASE/api/media/0/docs/note.txt"
expect_status 200 "unlock again" -b "$JAR" -H 'Content-Type: application/json' \
  -H 'X-Requested-With: amo-enc-web' -d "{\"password\":\"$MASTER_PW\"}" "$BASE/api/auth/unlock"

# --- Decrypt via job ----------------------------------------------------------
expect_status 200 "start decrypt job" -b "$JAR" -H 'Content-Type: application/json' \
  -H 'X-Requested-With: amo-enc-web' -d '{"kind":"decrypt","root":0,"paths":["sample.mp4.amo"]}' "$BASE/api/jobs"
JOB=$(sed -n 's/.*"job":"\([^"]*\)".*/\1/p' "$WORK/resp.body")
i=0
while [ "$i" -lt 600 ]; do
  curl -sS -b "$JAR" "$BASE/api/jobs/$JOB" > "$WORK/job.json"
  grep -q '"status":"running"' "$WORK/job.json" || break
  sleep 0.1
  i=$((i + 1))
done
grep -q '"status":"finished"' "$WORK/job.json" && grep -q '"succeeded":1' "$WORK/job.json" \
  && pass "decrypt job finished (succeeded=1)" || { cat "$WORK/job.json" >&2; fail "decrypt job failed"; }
[ -f "$FILES/sample.mp4" ] && [ ! -e "$FILES/sample.mp4.amo" ] \
  && pass "in-place decryption: original restored, .amo removed" || fail "in-place decryption state wrong"
REST_SHA=$(sha256sum "$FILES/sample.mp4" | cut -d' ' -f1)
[ "$REST_SHA" = "$ORIG_SHA" ] && pass "restored plaintext SHA-256 matches original" || fail "restored hash mismatch"

# --- Web settings: switch default algorithm to XChaCha20-Poly1305 -------------
expect_status 400 "settings rejects unknown algorithm" -b "$JAR" -H 'Content-Type: application/json' \
  -H 'X-Requested-With: amo-enc-web' -d '{"algorithm":"rot13"}' "$BASE/api/settings"
expect_status 200 "switch default algorithm to XChaCha via settings API" -b "$JAR" \
  -H 'Content-Type: application/json' -H 'X-Requested-With: amo-enc-web' \
  -d '{"algorithm":"xchacha20poly1305"}' "$BASE/api/settings"
grep -q '"algorithm":"xchacha20poly1305"' "$WORK/resp.body" \
  && pass "settings API reports XChaCha20-Poly1305" || fail "settings response wrong after switch"
grep -q 'algorithm = "xchacha20poly1305"' "$DATA/config.toml" \
  && pass "web algorithm choice persisted to config.toml" || fail "algorithm was not persisted"
printf 'algorithm switch test\n' > "$WORK/switch.txt"
expect_status 200 "upload switch test file" -b "$JAR" -H 'X-Requested-With: amo-enc-web' \
  -F "file=@$WORK/switch.txt" "$BASE/api/upload?root=0&path="
expect_status 200 "encrypt switch test file with web-selected default" -b "$JAR" \
  -H 'Content-Type: application/json' -H 'X-Requested-With: amo-enc-web' \
  -d '{"kind":"encrypt","root":0,"paths":["switch.txt"]}' "$BASE/api/jobs"
JOB=$(sed -n 's/.*"job":"\([^"]*\)".*/\1/p' "$WORK/resp.body")
i=0
while [ "$i" -lt 600 ]; do
  curl -sS -b "$JAR" "$BASE/api/jobs/$JOB" > "$WORK/job.json"
  grep -q '"status":"running"' "$WORK/job.json" || break
  sleep 0.1
  i=$((i + 1))
done
grep -q '"status":"finished"' "$WORK/job.json" && grep -q '"succeeded":1' "$WORK/job.json" \
  && pass "XChaCha encrypt job finished (succeeded=1)" || { cat "$WORK/job.json" >&2; fail "XChaCha encrypt job failed"; }
grep -aq '"algo":"xchacha20poly1305"' "$FILES/switch.txt.amo" && grep -aq '"nonce_len":24' "$FILES/switch.txt.amo" \
  && pass "container header records XChaCha20-Poly1305 and metadata" || fail "XChaCha header metadata missing"
expect_status 200 "decrypt switch test file (auto-detected)" -b "$JAR" \
  -H 'Content-Type: application/json' -H 'X-Requested-With: amo-enc-web' \
  -d '{"kind":"decrypt","root":0,"paths":["switch.txt.amo"]}' "$BASE/api/jobs"
JOB=$(sed -n 's/.*"job":"\([^"]*\)".*/\1/p' "$WORK/resp.body")
i=0
while [ "$i" -lt 600 ]; do
  curl -sS -b "$JAR" "$BASE/api/jobs/$JOB" > "$WORK/job.json"
  grep -q '"status":"running"' "$WORK/job.json" || break
  sleep 0.1
  i=$((i + 1))
done
grep -q '"status":"finished"' "$WORK/job.json" && grep -q '"succeeded":1' "$WORK/job.json" \
  && pass "XChaCha decrypt job finished (succeeded=1)" || { cat "$WORK/job.json" >&2; fail "XChaCha decrypt job failed"; }
grep -q 'algorithm switch test' "$FILES/switch.txt" && [ ! -e "$FILES/switch.txt.amo" ] \
  && pass "XChaCha file round-tripped and .amo removed" || fail "XChaCha round-trip wrong"

# --- Recovery -----------------------------------------------------------------
printf 'partial container from a crash' > "$FILES/crashed.mkv.amo-tmp"
printf 'partial plaintext from a crash' > "$FILES/docs/crashed.mkv.dec-tmp"
printf 'collision variant' > "$FILES/docs/crashed.mkv.dec-tmp.1"
printf 'real file' > "$FILES/docs/not-a-temp.txt"
curl -sS -b "$JAR" "$BASE/api/recovery" > "$WORK/recovery.json"
grep -q 'crashed.mkv.amo-tmp' "$WORK/recovery.json" && grep -q 'crashed.mkv.dec-tmp.1' "$WORK/recovery.json" \
  && pass "recovery lists leftover temp files (incl. collision variant)" || { cat "$WORK/recovery.json" >&2; fail "recovery list incomplete"; }
expect_status 400 "cleanup refuses non-temp file" -b "$JAR" -H 'Content-Type: application/json' \
  -H 'X-Requested-With: amo-enc-web' -d '{"root":0,"paths":["docs/not-a-temp.txt"]}' "$BASE/api/recovery/cleanup"
[ -f "$FILES/docs/not-a-temp.txt" ] && pass "non-temp file preserved" || fail "non-temp file was deleted"
expect_status 200 "cleanup all leftovers in root" -b "$JAR" -H 'Content-Type: application/json' \
  -H 'X-Requested-With: amo-enc-web' -d '{"root":0}' "$BASE/api/recovery/cleanup"
grep -q '"removed":3' "$WORK/resp.body" && pass "cleanup removed 3 leftovers" || { cat "$WORK/resp.body" >&2; fail "cleanup count wrong"; }
ls "$FILES"/*.amo-tmp* "$FILES/docs"/*.dec-tmp* >/dev/null 2>&1 && fail "leftovers remain after cleanup" || pass "all leftover temp files removed"
[ -f "$FILES/sample.mp4" ] && [ -f "$FILES/docs/not-a-temp.txt" ] && pass "real files intact after cleanup" || fail "cleanup damaged real files"

# --- Logout ---------------------------------------------------------------------
expect_status 200 "logout" -b "$JAR" -X POST -H 'X-Requested-With: amo-enc-web' "$BASE/api/auth/logout"
expect_status 401 "session invalid after logout" -b "$JAR" "$BASE/api/roots"

echo
echo "All smoke tests passed."
