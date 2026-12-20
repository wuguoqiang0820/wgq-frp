#!/usr/bin/env bash
set -euo pipefail

# Build cross-platform frpdeck binaries into ./dist:
# - Linux amd64 & arm64 (used both as Linux client and as remote Hub binary)
# - Windows amd64 (.exe client; place frpdeck-linux-amd64 / arm64 beside it for offline SSH deploy)
OUT_DIR="${1:-./dist}"
mkdir -p "$OUT_DIR"

echo "Building linux/amd64..."
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "$OUT_DIR/frpdeck-linux-amd64" ./cmd/frpdeck

echo "Building linux/arm64..."
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o "$OUT_DIR/frpdeck-linux-arm64" ./cmd/frpdeck

echo "Building windows/amd64..."
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "$OUT_DIR/frpdeck-windows-amd64.exe" ./cmd/frpdeck

echo "Done! Artifacts in $OUT_DIR:"
ls -lh "$OUT_DIR"
