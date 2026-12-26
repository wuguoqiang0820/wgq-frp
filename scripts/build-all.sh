#!/usr/bin/env bash
set -euo pipefail

# Build self-contained cross-platform frpdeck binaries into ./dist.
# Each binary embeds official frps (linux/amd64 + linux/arm64) and slim
# frpdeck-hub Linux binaries so SSH deploys work completely offline with zero
# runtime downloads from GitHub.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-$ROOT_DIR/dist}"
mkdir -p "$OUT_DIR"

if [ "${SKIP_EMBED:-0}" != "1" ]; then
  "$ROOT_DIR/scripts/prepare-embedded.sh"
fi

cd "$ROOT_DIR"

echo "Building self-contained linux/amd64..."
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "$OUT_DIR/frpdeck-linux-amd64" ./cmd/frpdeck

echo "Building self-contained linux/arm64..."
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o "$OUT_DIR/frpdeck-linux-arm64" ./cmd/frpdeck

echo "Building self-contained windows/amd64..."
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "$OUT_DIR/frpdeck-windows-amd64.exe" ./cmd/frpdeck

echo "Generating SHA256SUMS.txt..."
(cd "$OUT_DIR" && sha256sum frpdeck-linux-amd64 frpdeck-linux-arm64 frpdeck-windows-amd64.exe > SHA256SUMS.txt)

echo "Done! Self-contained artifacts in $OUT_DIR:"
ls -lh "$OUT_DIR"
