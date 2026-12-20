#!/usr/bin/env bash
set -euo pipefail

OUT="${1:-cbom-cyclonedx-1.7.json}"
if [ -x target/release/caplane-scan ]; then
  ./target/release/caplane-scan cbom crates --format json > "$OUT"
elif [ -f target/release/caplane-scan.exe ]; then
  ./target/release/caplane-scan.exe cbom crates --format json > "$OUT"
else
  echo "Build caplane-scan in release mode first." >&2
  exit 1
fi
echo "CycloneDX 1.7 CBOM written to $OUT (static heuristic observations)."
