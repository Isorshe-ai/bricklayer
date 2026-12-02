#!/usr/bin/env sh
set -eu

api="${BRICKLAYER_API_URL:-http://localhost:8080}"
owner_cookie="$(mktemp)"
approver_cookie="$(mktemp)"
trap 'rm -f "$owner_cookie" "$approver_cookie"' EXIT

curl -fsS -c "$owner_cookie" -H 'Content-Type: application/json' \
  -d '{"email":"admin@bricklayer.local","password":"bricklayer"}' \
  "$api/api/v1/auth/login" >/dev/null

token="$(curl -fsS -b "$owner_cookie" -H 'Content-Type: application/json' \
  -d '{"environment_id":"00000000-0000-0000-0000-000000000002","expires_in_seconds":3600}' \
  "$api/api/v1/agents/enrollment-tokens" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["token"])')"

enrollment="$(curl -fsS -H 'Content-Type: application/json' \
  -d '{"enrollment_token":"'"$token"'","resource_identity":{"machine_id":"integration-machine","hostname":"integration-server"}}' \
  "$api/api/v1/agents/enroll")"
resource_id="$(printf '%s' "$enrollment" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["resource_id"])')"
credential="$(printf '%s' "$enrollment" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["credential"])')"

curl -fsS -H "X-Agent-Credential: $credential" -H 'Content-Type: application/json' \
  -d '{"observations":[{"type":"security","key":"PasswordAuthentication","value":"yes"}]}' \
  "$api/api/v1/agents/observations" >/dev/null

curl -fsS -b "$owner_cookie" -H 'Content-Type: application/json' \
  -d '{"resource_id":"'"$resource_id"'","policy_id":"00000000-0000-0000-0000-000000000101"}' \
  "$api/api/v1/policies/evaluate" >/dev/null

finding_id="$(curl -fsS -b "$owner_cookie" "$api/api/v1/findings" |
  python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]; print(next(x["id"] for x in d if x["resource_id"]==sys.argv[1]))' "$resource_id")"

plan="$(curl -fsS -b "$owner_cookie" -H 'Content-Type: application/json' \
  -d '{"adapter":"native","action_type":"ssh.disable_password_authentication","parameters":{"target":"/etc/ssh/sshd_config","setting":"PasswordAuthentication","value":"no"},"expected_outcome":{"setting":"PasswordAuthentication","value":"no"}}' \
  "$api/api/v1/findings/$finding_id/remediation-plans")"
plan_id="$(printf '%s' "$plan" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["id"])')"
plan_version="$(printf '%s' "$plan" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["plan_version"])')"

if curl -sS -o /dev/null -w '%{http_code}' -b "$owner_cookie" -H 'Idempotency-Key: integration-unapproved' \
  -H 'Content-Type: application/json' -d '{"plan_version":'"$plan_version"'}' \
  "$api/api/v1/remediation-plans/$plan_id/execute" | grep -vq '^409$'; then
  printf 'unapproved execution was not blocked\n' >&2
  exit 1
fi

curl -fsS -c "$approver_cookie" -H 'Content-Type: application/json' \
  -d '{"email":"approver@bricklayer.local","password":"approver"}' \
  "$api/api/v1/auth/login" >/dev/null

curl -fsS -b "$approver_cookie" -H 'Content-Type: application/json' \
  -d '{"plan_version":'"$plan_version"',"comment":"Integration test approval"}' \
  "$api/api/v1/remediation-plans/$plan_id/approve" >/dev/null

first="$(curl -fsS -b "$approver_cookie" -H 'Idempotency-Key: integration-approved-001' \
  -H 'Content-Type: application/json' -d '{"plan_version":'"$plan_version"'}' \
  "$api/api/v1/remediation-plans/$plan_id/execute")"
second="$(curl -fsS -b "$approver_cookie" -H 'Idempotency-Key: integration-approved-001' \
  -H 'Content-Type: application/json' -d '{"plan_version":'"$plan_version"'}' \
  "$api/api/v1/remediation-plans/$plan_id/execute")"

first_identity="$(printf '%s' "$first" | python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]; print(d["id"]+":"+d["status"])')"
second_identity="$(printf '%s' "$second" | python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]; print(d["id"]+":"+d["status"])')"

if [ "$first_identity" != "$second_identity" ]; then
  printf 'idempotent execution responses differed\n' >&2
  exit 1
fi

printf 'integration vertical slice passed\n'
