#!/usr/bin/env sh
set -eu

api="${BRICKLAYER_API_URL:-http://localhost:8080}"

i=0
while [ "$i" -lt 30 ]; do
  if live="$(curl -fsS "$api/api/v1/health/live" 2>/dev/null)" &&
     ready="$(curl -fsS "$api/api/v1/health/ready" 2>/dev/null)"; then
    break
  fi
  i=$((i+1))
  sleep 1
done

if [ "$i" -ge 30 ]; then
  printf 'Bricklayer did not become ready\n' >&2
  exit 1
fi

printf 'live=%s\nready=%s\n' "$live" "$ready"
