#!/usr/bin/env sh
set -eu

cd "$(dirname "$0")/.."
mkdir -p backups
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
file="backups/bricklayer-$stamp.sql"

docker compose exec -T postgres pg_dump -U "${POSTGRES_USER:-bricklayer}" -d "${POSTGRES_DB:-bricklayer}" --format=custom > "$file"
chmod 600 "$file"
printf '%s\n' "$file"
