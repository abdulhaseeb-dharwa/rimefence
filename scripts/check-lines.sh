#!/usr/bin/env bash
# Fails if any hand-written file is over the line limit (default 150).
# Vendored protos, lock files and generated code are skipped.
set -euo pipefail
limit="${LINE_LIMIT:-150}"
root="${1:-.}"
fail=0
while IFS= read -r -d '' f; do
  n=$(wc -l < "$f")
  if [ "$n" -gt "$limit" ]; then
    echo "too long: $f ($n lines, limit $limit)"
    fail=1
  fi
done < <(find "$root" \
  \( -path '*/target' -o -path '*/.git' -o -path '*/proto' \) -prune -o \
  -type f \( -name '*.rs' -o -name '*.sh' -o -name '*.toml' -o -name '*.yaml' \
  -o -name '*.yml' -o -name '*.py' -o -name '*.md' \) -print0)
exit "$fail"
