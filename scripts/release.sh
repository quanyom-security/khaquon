#!/usr/bin/env bash
set -euo pipefail

# Build local release artifacts and emit SHA-256 checksums (never publishes).
OUT_DIR="${1:-dist}"
mkdir -p "$OUT_DIR"

cargo build --release --workspace
for bin in khaquon caplane-scan caplane-verify caplane-bench; do
  if [ -f "target/release/${bin}" ]; then
    cp "target/release/${bin}" "$OUT_DIR/"
  elif [ -f "target/release/${bin}.exe" ]; then
    cp "target/release/${bin}.exe" "$OUT_DIR/"
  fi
done

(
  cd "$OUT_DIR"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum * > SHA256SUMS
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 * > SHA256SUMS
  fi
)
echo "Release artifacts staged locally in $OUT_DIR (no upload/publish)."
