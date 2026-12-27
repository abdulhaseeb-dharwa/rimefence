#!/usr/bin/env bash
# Proves the line check works: 150 lines pass, 151 lines fail.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
seq 150 | sed 's/^/\/\/ /' > "$tmp/ok.rs"
"$here/check-lines.sh" "$tmp" >/dev/null || { echo "150 lines should pass"; exit 1; }
seq 151 | sed 's/^/\/\/ /' > "$tmp/long.rs"
if "$here/check-lines.sh" "$tmp" >/dev/null; then
  echo "151 lines should fail"; exit 1
fi
echo "line check ok"
