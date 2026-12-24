#!/bin/sh
# Build a release binary for a Linux target and copy it to dist/.
#
# Usage:
#   ./scripts/build.sh [target-triple]
#
#   target-triple defaults to the host's Rust target. The frontend is rebuilt
#   into web-dist/ first (set SKIP_FRONTEND=1 to reuse an existing build).
#   Native builds use `cargo build --release`; cross builds use
#   `cargo zigbuild --release` (requires zig, cargo-zigbuild and the rustup
#   target installed).
set -eu

cd "$(dirname "$0")/.."
ROOT=$(pwd)
export PATH="$HOME/.cargo/bin:$PATH"

HOST=$(rustc -vV | sed -n 's/^host: //p')
TARGET=${1:-$HOST}

case "$TARGET" in
  aarch64-*) ARCH=aarch64 ;;
  x86_64-*)  ARCH=x86_64 ;;
  armv7-*)   ARCH=armv7 ;;
  *)         ARCH=$(printf '%s' "$TARGET" | cut -d- -f1) ;;
esac

if [ "${SKIP_FRONTEND:-0}" != "1" ]; then
  echo "==> Building frontend"
  (
    cd frontend
    if [ ! -d node_modules ]; then
      npm ci
    fi
    npm run build
  )
else
  echo "==> Skipping frontend build (SKIP_FRONTEND=1)"
  if [ ! -f web-dist/index.html ]; then
    echo "error: web-dist/index.html is missing; unset SKIP_FRONTEND" >&2
    exit 1
  fi
fi

echo "==> Building release binary for $TARGET (host $HOST)"
if [ "$TARGET" = "$HOST" ]; then
  cargo build --release --target "$TARGET"
else
  if ! command -v cargo-zigbuild >/dev/null 2>&1; then
    echo "error: cargo-zigbuild is required for cross builds (e.g. apk add zig cargo-zigbuild)" >&2
    exit 1
  fi
  cargo zigbuild --release --target "$TARGET"
fi

BIN="target/$TARGET/release/amo-enc-web"
if [ ! -f "$BIN" ]; then
  echo "error: expected binary not found at $BIN" >&2
  exit 1
fi

mkdir -p dist
OUT="dist/amo-enc-web-linux-$ARCH"
cp "$BIN" "$OUT"
chmod 755 "$OUT"
echo "==> Done: $OUT ($(wc -c < "$OUT" | tr -d ' ') bytes)"
file "$OUT" 2>/dev/null || true
