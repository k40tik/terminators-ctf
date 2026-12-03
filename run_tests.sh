#!/bin/sh
# Run every OWASP API Top 10 2023 test suite from the repository root.
set -e
cd "$(dirname "$0")"
for d in api*/; do
  echo "===== $d ====="
  (cd "$d" && python -m pytest -q -p no:cacheprovider)
  echo
done
