#!/usr/bin/env bash
set -euo pipefail

# Populate internal/embedded/assets/ with:
#   1. Official frps (linux/amd64, linux/arm64), verified against frp SHA256 checksums
#   2. Slim (-tags slim) Linux frpdeck-hub binaries (linux/amd64, linux/arm64)
# All payloads are gzip-compressed so the resulting frpdeck client binary can
# deploy frps + frpdeck-hub over SSH completely offline without downloading.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ASSETS_DIR="$ROOT_DIR/internal/embedded/assets"
CACHE_DIR="${FRPDECK_CACHE_DIR:-$HOME/.frpdeck/cache}"
FRP_VERSION="${FRP_VERSION:-0.72.1}"
FRP_VERSION="${FRP_VERSION#v}"
FRP_MIRROR="${FRP_MIRROR:-}"
ARCHS="${EMBED_ARCHS:-amd64 arm64}"

mkdir -p "$ASSETS_DIR" "$CACHE_DIR"

build_url() {
  local asset="$1"
  local official="https://github.com/fatedier/frp/releases/download/v${FRP_VERSION}/${asset}"
  if [ -z "$FRP_MIRROR" ]; then
    printf '%s' "$official"
  elif [[ "$FRP_MIRROR" == *"{url}"* ]]; then
    printf '%s' "${FRP_MIRROR//\{url\}/$official}"
  else
    printf '%s/%s' "${FRP_MIRROR%/}" "$official"
  fi
}

CHECKSUMS_FILE="$CACHE_DIR/frp_${FRP_VERSION}_sha256_checksums.txt"
if [ ! -s "$CHECKSUMS_FILE" ]; then
  echo "Downloading frp v${FRP_VERSION} SHA256 checksums..."
  curl -fsSL -o "${CHECKSUMS_FILE}.tmp" "$(build_url "frp_sha256_checksums.txt")"
  mv "${CHECKSUMS_FILE}.tmp" "$CHECKSUMS_FILE"
fi

verify_sha256() {
  local file="$1"
  local asset="$2"
  local expected
  expected="$(awk -v a="$asset" '$2 == a || $2 == "*"a {print $1; exit}' "$CHECKSUMS_FILE")"
  if [ -z "$expected" ]; then
    echo "ERROR: checksum entry not found for $asset in $CHECKSUMS_FILE" >&2
    exit 1
  fi
  local actual
  actual="$(sha256sum "$file" | awk '{print $1}')"
  if [ "${actual,,}" != "${expected,,}" ]; then
    echo "ERROR: SHA256 mismatch for $asset (got $actual, want $expected)" >&2
    rm -f "$file"
    exit 1
  fi
}

TMP_DIR="$(mktemp -d /tmp/frpdeck-embed.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

for arch in $ARCHS; do
  asset="frp_${FRP_VERSION}_linux_${arch}.tar.gz"
  tarball="$CACHE_DIR/$asset"
  if [ ! -s "$tarball" ]; then
    echo "Downloading $asset..."
    curl -fsSL -o "${tarball}.tmp" "$(build_url "$asset")"
    mv "${tarball}.tmp" "$tarball"
  fi
  verify_sha256 "$tarball" "$asset"

  echo "Packing embedded frps v${FRP_VERSION} (linux/${arch})..."
  tar -xOf "$tarball" "frp_${FRP_VERSION}_linux_${arch}/frps" | gzip -9 -n > "$ASSETS_DIR/frps-linux-${arch}.gz.tmp"
  mv "$ASSETS_DIR/frps-linux-${arch}.gz.tmp" "$ASSETS_DIR/frps-linux-${arch}.gz"

  echo "Building & packing slim frpdeck-hub (linux/${arch})..."
  (
    cd "$ROOT_DIR"
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -tags slim -trimpath -ldflags="-s -w" -o "$TMP_DIR/hub-linux-${arch}" ./cmd/frpdeck
  )
  gzip -9 -n -c "$TMP_DIR/hub-linux-${arch}" > "$ASSETS_DIR/hub-linux-${arch}.gz.tmp"
  mv "$ASSETS_DIR/hub-linux-${arch}.gz.tmp" "$ASSETS_DIR/hub-linux-${arch}.gz"
done

printf '%s\n' "$FRP_VERSION" > "$ASSETS_DIR/frp-version.txt"

echo "Embedded server assets ready in $ASSETS_DIR (frp v${FRP_VERSION}):"
ls -lh "$ASSETS_DIR"
