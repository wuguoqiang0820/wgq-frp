This directory holds optional build-time compressed server binaries embedded
into frpdeck via `//go:embed assets` (ignored by git):

  - frp-version.txt            Embedded official frp version (e.g. 0.72.1)
  - frps-linux-amd64.gz        gzip-compressed official frps (linux/amd64)
  - frps-linux-arm64.gz        gzip-compressed official frps (linux/arm64)
  - hub-linux-amd64.gz         gzip-compressed slim frpdeck Hub (linux/amd64)
  - hub-linux-arm64.gz         gzip-compressed slim frpdeck Hub (linux/arm64)

Run `./scripts/build-all.sh` (or `./scripts/prepare-embedded.sh`) to populate
these assets with SHA256 verification before building self-contained binaries.
Use `-tags slim` to compile a slim binary without embedded assets.
