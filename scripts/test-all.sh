#!/usr/bin/env bash
# Run every package's tests against its own PostgreSQL database, mirroring CI.
#
# One shared database makes packages pollute each other (leftover profiles,
# companies, lab scenarios, ...), which is why `go test ./...` against a single
# DB is not a meaningful signal in this repository. Each package here gets a
# throwaway database, exactly like the CI matrix.
#
#   ARTEX_PG_DSN='postgres://artex:artex@127.0.0.1:5432/artex?sslmode=disable' \
#     scripts/test-all.sh [package ...]
#
# Without package arguments every package is run.
set -uo pipefail
cd "$(dirname "$0")/.."

BASE_DSN="${ARTEX_PG_DSN:?set ARTEX_PG_DSN to a PostgreSQL DSN (the user needs CREATEDB)}"
PSQL="${PSQL:-psql}"

# dsn_for swaps the database name in the DSN.
dsn_for() {
  python3 - "$BASE_DSN" "$1" <<'PY'
import sys
from urllib.parse import urlsplit, urlunsplit
base, name = sys.argv[1], sys.argv[2]
u = urlsplit(base)
print(urlunsplit((u.scheme, u.netloc, "/" + name, u.query, "")))
PY
}

packages=()
if [ "$#" -gt 0 ]; then
  packages=("$@")
else
  while IFS= read -r pkg; do
    packages+=("$pkg")
  done < <(go list ./...)
fi

failed=()
for pkg in "${packages[@]}"; do
  rel="${pkg#github.com/Autumn-27/artex/}"
  name="artex_test_$(printf '%s' "$rel" | tr '/.' '__')_$$"
  dsn="$(dsn_for "$name")"
  if ! "$PSQL" "$BASE_DSN" -q -c "CREATE DATABASE \"$name\"" >/dev/null 2>&1; then
    echo "SKIP  $rel (cannot create $name)"
    continue
  fi
  echo "=== $rel"
  if ! ARTEX_PG_DSN="$dsn" go test "$pkg" -count=1; then
    failed+=("$rel")
  fi
  "$PSQL" "$BASE_DSN" -q -c "DROP DATABASE IF EXISTS \"$name\" WITH (FORCE)" >/dev/null 2>&1
done

if [ "${#failed[@]}" -gt 0 ]; then
  echo "FAILED: ${failed[*]}"
  exit 1
fi
echo "all packages passed"
