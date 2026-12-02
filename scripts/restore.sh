#!/usr/bin/env sh
set -eu

if [ "$#" -ne 1 ]; then
  printf 'Usage: %s FILE\n' "$0" >&2
  exit 2
fi

cd "$(dirname "$0")/.."
file="$1"
if [ ! -f "$file" ]; then
  printf 'Backup file not found: %s\n' "$file" >&2
  exit 1
fi

docker compose exec -T postgres pg_restore -U "${POSTGRES_USER:-bricklayer}" -d "${POSTGRES_DB:-bricklayer}" --clean --if-exists < "$file"
