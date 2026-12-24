#!/bin/sh
# Development mode: Rust server on :8000 + Vite dev server on :5173.
#
# The Vite dev server proxies /api to http://127.0.0.1:8000, so open
# http://127.0.0.1:5173. Stop both with Ctrl-C.
#
# Usage: ./scripts/dev.sh [--data-dir DIR]
set -eu

cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"

if [ ! -f web-dist/index.html ]; then
  echo "==> Building frontend once so the embedded fallback exists"
  (cd frontend && { [ -d node_modules ] || npm ci; } && npm run build)
fi

echo "==> Starting backend on http://127.0.0.1:8000 (logs: RUST_LOG=debug)"
cargo run -- "$@" &
BACKEND=$!
trap 'kill "$BACKEND" 2>/dev/null || true' EXIT INT TERM

echo "==> Starting Vite on http://127.0.0.1:5173"
cd frontend
if [ ! -d node_modules ]; then
  npm ci
fi
exec npm run dev -- --host 127.0.0.1
