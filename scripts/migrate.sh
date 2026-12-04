#!/usr/bin/env sh
set -eu

cd "$(dirname "$0")/.."

docker compose exec -T postgres psql -v ON_ERROR_STOP=1 -U "${POSTGRES_USER:-bricklayer}" -d "${POSTGRES_DB:-bricklayer}" \
  -f /docker-entrypoint-initdb.d/002_discovery.sql \
  -f /docker-entrypoint-initdb.d/003_policies_baselines.sql \
  -f /docker-entrypoint-initdb.d/004_remediation.sql \
  -f /docker-entrypoint-initdb.d/005_agent_tasks.sql \
  -f /docker-entrypoint-initdb.d/006_ephemeral_ssh_credentials.sql \
  -f /docker-entrypoint-initdb.d/007_finding_dedup_lifecycle.sql \
  -f /docker-entrypoint-initdb.d/008_ansible_verification.sql \
  -f /docker-entrypoint-initdb.d/009_organisation_member_invites.sql
