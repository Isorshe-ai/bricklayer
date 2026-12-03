#!/usr/bin/env sh
set -eu

api="${BRICKLAYER_API_URL:-http://localhost:8080}"
run_id="$(date +%s)-$$"
: "${BRICKLAYER_BOOTSTRAP_EMAIL:?Set BRICKLAYER_BOOTSTRAP_EMAIL}"
: "${BRICKLAYER_BOOTSTRAP_PASSWORD:?Set BRICKLAYER_BOOTSTRAP_PASSWORD}"
: "${BRICKLAYER_APPROVER_EMAIL:?Set BRICKLAYER_APPROVER_EMAIL}"
: "${BRICKLAYER_APPROVER_PASSWORD:?Set BRICKLAYER_APPROVER_PASSWORD}"
owner_cookie="$(mktemp)"
approver_cookie="$(mktemp)"
trap 'rm -f "$owner_cookie" "$approver_cookie"' EXIT

owner_login="$(python3 -c 'import json,os; print(json.dumps({"email":os.environ["BRICKLAYER_BOOTSTRAP_EMAIL"],"password":os.environ["BRICKLAYER_BOOTSTRAP_PASSWORD"]}))')"
approver_login="$(python3 -c 'import json,os; print(json.dumps({"email":os.environ["BRICKLAYER_APPROVER_EMAIL"],"password":os.environ["BRICKLAYER_APPROVER_PASSWORD"]}))')"
curl -fsS -c "$owner_cookie" -H 'Content-Type: application/json' \
  -d "$owner_login" \
  "$api/api/v1/auth/login" >/dev/null

integration_slug="integration-$(date +%s)-$$"
integration_environment_payload="$(INTEGRATION_SLUG="$integration_slug" python3 -c 'import json,os; slug=os.environ["INTEGRATION_SLUG"]; print(json.dumps({"name":"Integration "+slug,"slug":slug,"environment_type":"development"}))')"
created_environment="$(curl -fsS -b "$owner_cookie" -H 'Content-Type: application/json' \
  -d "$integration_environment_payload" "$api/api/v1/environments")"
printf '%s' "$created_environment" | python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]; assert d["slug"].startswith("integration-") and d["environment_type"]=="development"'
integration_environment_id="$(printf '%s' "$created_environment" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["id"])')"

enrollment_payload="$(INTEGRATION_ENVIRONMENT_ID="$integration_environment_id" python3 -c 'import json,os; print(json.dumps({"environment_id":os.environ["INTEGRATION_ENVIRONMENT_ID"],"expires_in_seconds":3600}))')"
token="$(curl -fsS -b "$owner_cookie" -H 'Content-Type: application/json' \
  -d "$enrollment_payload" \
  "$api/api/v1/agents/enrollment-tokens" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["token"])')"

enrollment="$(curl -fsS -H 'Content-Type: application/json' \
  -d '{"enrollment_token":"'"$token"'","resource_identity":{"machine_id":"integration-machine","hostname":"integration-server"}}' \
  "$api/api/v1/agents/enroll")"
resource_id="$(printf '%s' "$enrollment" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["resource_id"])')"
credential="$(printf '%s' "$enrollment" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["credential"])')"

curl -fsS -H "X-Agent-Credential: $credential" -H 'Content-Type: application/json' \
  -d '{"observations":[{"type":"security","key":"PasswordAuthentication","value":"yes"},{"type":"security","key":"ClientAliveInterval","value":"30"}]}' \
  "$api/api/v1/agents/observations" >/dev/null

inventory_page="$(curl -fsS -b "$owner_cookie" \
  "$api/api/v1/resources?page=1&page_size=1&search=integration-server&environment_id=$integration_environment_id&status=healthy")"
printf '%s' "$inventory_page" | EXPECTED_RESOURCE="$resource_id" python3 -c '
import json,os,sys
page=json.load(sys.stdin)["data"]
assert page["total"] == 1 and page["page"] == 1 and page["page_size"] == 1
resource=page["items"][0]
assert resource["id"] == os.environ["EXPECTED_RESOURCE"]
assert resource["environment_name"].startswith("Integration ")
assert resource["discovery_method"] == "agent"
'
invalid_page_status="$(curl -sS -o /dev/null -w '%{http_code}' -b "$owner_cookie" "$api/api/v1/resources?page=0")"
if [ "$invalid_page_status" != "400" ]; then
  printf 'invalid resource pagination returned HTTP %s\n' "$invalid_page_status" >&2
  exit 1
fi
resource_detail="$(curl -fsS -b "$owner_cookie" "$api/api/v1/resources/$resource_id")"
printf '%s' "$resource_detail" | EXPECTED_RESOURCE="$resource_id" python3 -c 'import json,os,sys; resource=json.load(sys.stdin)["data"]; assert resource["id"]==os.environ["EXPECTED_RESOURCE"] and resource["environment_name"].startswith("Integration ")'
resource_observations="$(curl -fsS -b "$owner_cookie" "$api/api/v1/resources/$resource_id/observations")"
printf '%s' "$resource_observations" | python3 -c 'import json,sys; observations=json.load(sys.stdin)["data"]; assert any(o["key"]=="ClientAliveInterval" and o["value"]=="30" for o in observations)'
dashboard_summary="$(curl -fsS -b "$owner_cookie" "$api/api/v1/dashboard/summary")"
printf '%s' "$dashboard_summary" | EXPECTED_RESOURCE="$resource_id" python3 -c '
import json,os,sys
summary=json.load(sys.stdin)["data"]
assert summary["resources"] >= 1 and summary["online_resources"] >= 1 and summary["recently_seen_resources"] >= 1
assert any(resource["id"]==os.environ["EXPECTED_RESOURCE"] for resource in summary["recently_discovered"])
assert isinstance(summary["resources_by_environment"],list)
assert isinstance(summary["resources_by_os"],list)
assert isinstance(summary["resources_by_discovery_method"],list)
'

curl -fsS -b "$owner_cookie" -H 'Content-Type: application/json' \
  -d '{"resource_id":"'"$resource_id"'","policy_id":"00000000-0000-0000-0000-000000000101"}' \
  "$api/api/v1/policies/evaluate" >/dev/null

baseline_name="integration-baseline-$run_id"
baseline_payload="$(BASELINE_NAME="$baseline_name" BASELINE_ENVIRONMENT="$integration_environment_id" python3 -c 'import json,os; print(json.dumps({"name":os.environ["BASELINE_NAME"],"description":"Integration baseline","environment_id":os.environ["BASELINE_ENVIRONMENT"],"state":{"PasswordAuthentication":"no","ClientAliveInterval":"60"}}))')"
baseline="$(curl -fsS -b "$owner_cookie" -H 'Content-Type: application/json' \
  -d "$baseline_payload" "$api/api/v1/baselines")"
baseline_id="$(printf '%s' "$baseline" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["id"])')"
evaluation="$(curl -fsS -b "$owner_cookie" -H 'Content-Type: application/json' \
  -d '{"resource_id":"'"$resource_id"'"}' "$api/api/v1/policies/evaluate")"
printf '%s' "$evaluation" | EXPECTED_BASELINE="$baseline_id" python3 -c '
import json,os,sys
results=json.load(sys.stdin)["data"]["results"]
assert any(r.get("policy_id")=="00000000-0000-0000-0000-000000000101" and r["status"]=="finding" and r.get("policy_version_id") for r in results)
assert any(r.get("baseline_id")==os.environ["EXPECTED_BASELINE"] and r.get("setting")=="PasswordAuthentication" and r["status"]=="covered_by_policy" for r in results)
assert any(r.get("baseline_id")==os.environ["EXPECTED_BASELINE"] and r.get("setting")=="ClientAliveInterval" and r["status"]=="finding" and r.get("finding_id") for r in results)
'
baseline_finding_id="$(printf '%s' "$evaluation" | EXPECTED_BASELINE="$baseline_id" python3 -c 'import json,os,sys; results=json.load(sys.stdin)["data"]["results"]; print(next(r["finding_id"] for r in results if r.get("baseline_id")==os.environ["EXPECTED_BASELINE"] and r.get("setting")=="ClientAliveInterval"))')"

finding_id="$(curl -fsS -b "$owner_cookie" "$api/api/v1/findings" |
  python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]; print(next(x["id"] for x in d if x["resource_id"]==sys.argv[1] and x.get("evidence",{}).get("setting")=="PasswordAuthentication"))' "$resource_id")"

curl -fsS -H "X-Agent-Credential: $credential" -H 'Content-Type: application/json' \
  -d '{"observations":[{"type":"security","key":"ClientAliveInterval","value":"60"}]}' \
  "$api/api/v1/agents/observations" >/dev/null
resolved_evaluation="$(curl -fsS -b "$owner_cookie" -H 'Content-Type: application/json' \
  -d '{"resource_id":"'"$resource_id"'"}' "$api/api/v1/policies/evaluate")"
printf '%s' "$resolved_evaluation" | EXPECTED_BASELINE="$baseline_id" python3 -c 'import json,os,sys; results=json.load(sys.stdin)["data"]["results"]; assert any(r.get("baseline_id")==os.environ["EXPECTED_BASELINE"] and r.get("setting")=="ClientAliveInterval" and r["status"]=="compliant" for r in results)'
resolved_status="$(curl -fsS -b "$owner_cookie" "$api/api/v1/findings" |
  EXPECTED_FINDING="$baseline_finding_id" python3 -c 'import json,os,sys; findings=json.load(sys.stdin)["data"]; print(next(x["status"] for x in findings if x["id"]==os.environ["EXPECTED_FINDING"]))')"
if [ "$resolved_status" != "resolved" ]; then
  printf 'compliant baseline drift was reported as %s\n' "$resolved_status" >&2
  exit 1
fi

curl -fsS -H "X-Agent-Credential: $credential" -H 'Content-Type: application/json' \
  -d '{"observations":[{"type":"security","key":"ClientAliveInterval","value":"30"}]}' \
  "$api/api/v1/agents/observations" >/dev/null
reopened_evaluation="$(curl -fsS -b "$owner_cookie" -H 'Content-Type: application/json' \
  -d '{"resource_id":"'"$resource_id"'"}' "$api/api/v1/policies/evaluate")"
printf '%s' "$reopened_evaluation" | EXPECTED_BASELINE="$baseline_id" python3 -c 'import json,os,sys; results=json.load(sys.stdin)["data"]["results"]; assert any(r.get("baseline_id")==os.environ["EXPECTED_BASELINE"] and r.get("setting")=="ClientAliveInterval" and r["status"]=="finding" for r in results)'
reopened_finding_id="$(printf '%s' "$reopened_evaluation" | EXPECTED_BASELINE="$baseline_id" python3 -c 'import json,os,sys; results=json.load(sys.stdin)["data"]["results"]; print(next(r["finding_id"] for r in results if r.get("baseline_id")==os.environ["EXPECTED_BASELINE"] and r.get("setting")=="ClientAliveInterval"))')"
if [ "$reopened_finding_id" = "$baseline_finding_id" ]; then
  printf 'a new finding cycle reused the resolved finding record\n' >&2
  exit 1
fi

curl -fsS -H "X-Agent-Credential: $credential" -H 'Content-Type: application/json' \
  -d '{"observations":[{"type":"security","key":"ClientAliveInterval","value":"60"}]}' \
  "$api/api/v1/agents/observations" >/dev/null
second_resolved_evaluation="$(curl -fsS -b "$owner_cookie" -H 'Content-Type: application/json' \
  -d '{"resource_id":"'"$resource_id"'"}' "$api/api/v1/policies/evaluate")"
printf '%s' "$second_resolved_evaluation" | EXPECTED_BASELINE="$baseline_id" python3 -c 'import json,os,sys; results=json.load(sys.stdin)["data"]["results"]; assert any(r.get("baseline_id")==os.environ["EXPECTED_BASELINE"] and r.get("setting")=="ClientAliveInterval" and r["status"]=="compliant" for r in results)'
second_resolved_status="$(curl -fsS -b "$owner_cookie" "$api/api/v1/findings" |
  EXPECTED_FINDING="$reopened_finding_id" python3 -c 'import json,os,sys; findings=json.load(sys.stdin)["data"]; print(next(x["status"] for x in findings if x["id"]==os.environ["EXPECTED_FINDING"]))')"
if [ "$second_resolved_status" != "resolved" ]; then
  printf 'reopened baseline drift was reported as %s\n' "$second_resolved_status" >&2
  exit 1
fi

plan="$(curl -fsS -b "$owner_cookie" -H 'Content-Type: application/json' \
  -d '{"adapter":"native","action_type":"ssh.disable_password_authentication","parameters":{"target":"/etc/ssh/sshd_config","setting":"PasswordAuthentication","value":"no"},"expected_outcome":{"setting":"PasswordAuthentication","value":"no"}}' \
  "$api/api/v1/findings/$finding_id/remediation-plans")"
plan_id="$(printf '%s' "$plan" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["id"])')"
plan_version="$(printf '%s' "$plan" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["plan_version"])')"
plan_list="$(curl -fsS -b "$owner_cookie" "$api/api/v1/remediation-plans")"
printf '%s' "$plan_list" | EXPECTED_PLAN="$plan_id" EXPECTED_CREATOR="$BRICKLAYER_BOOTSTRAP_EMAIL" \
  python3 -c 'import json,os,sys; plans=json.load(sys.stdin)["data"]; assert any(p["id"]==os.environ["EXPECTED_PLAN"] and p["creator"]==os.environ["EXPECTED_CREATOR"] for p in plans)'

if curl -sS -o /dev/null -w '%{http_code}' -b "$owner_cookie" -H 'Idempotency-Key: integration-unapproved' \
  -H 'Content-Type: application/json' -d '{"plan_version":'"$plan_version"'}' \
  "$api/api/v1/remediation-plans/$plan_id/execute" | grep -vq '^409$'; then
  printf 'unapproved execution was not blocked\n' >&2
  exit 1
fi

if curl -sS -o /dev/null -w '%{http_code}' -b "$owner_cookie" -H 'Content-Type: application/json' \
  -d '{"plan_version":'"$plan_version"',"comment":"Self-approval must be rejected"}' \
  "$api/api/v1/remediation-plans/$plan_id/approve" | grep -vq '^403$'; then
  printf 'self-approval was not blocked\n' >&2
  exit 1
fi

curl -fsS -c "$approver_cookie" -H 'Content-Type: application/json' \
  -d "$approver_login" \
  "$api/api/v1/auth/login" >/dev/null

curl -fsS -b "$approver_cookie" -H 'Content-Type: application/json' \
  -d '{"plan_version":'"$plan_version"',"comment":"Integration test approval"}' \
  "$api/api/v1/remediation-plans/$plan_id/approve" >/dev/null

rejected_plan="$(curl -fsS -b "$owner_cookie" -H 'Content-Type: application/json' \
  -d '{"adapter":"native","action_type":"ssh.disable_password_authentication","parameters":{"target":"/etc/ssh/sshd_config","setting":"PasswordAuthentication","value":"no"},"expected_outcome":{"setting":"PasswordAuthentication","value":"no"}}' \
  "$api/api/v1/findings/$finding_id/remediation-plans")"
rejected_plan_id="$(printf '%s' "$rejected_plan" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["id"])')"
rejected_plan_version="$(printf '%s' "$rejected_plan" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["plan_version"])')"
curl -fsS -b "$approver_cookie" -H 'Content-Type: application/json' \
  -d '{"plan_version":'"$rejected_plan_version"',"comment":"Integration test rejection"}' \
  "$api/api/v1/remediation-plans/$rejected_plan_id/reject" >/dev/null
rejected_status="$(curl -fsS -b "$owner_cookie" "$api/api/v1/remediation-plans" |
  EXPECTED_PLAN="$rejected_plan_id" python3 -c 'import json,os,sys; plans=json.load(sys.stdin)["data"]; print(next(p["status"] for p in plans if p["id"]==os.environ["EXPECTED_PLAN"]))')"
if [ "$rejected_status" != "rejected" ]; then
  printf 'rejected plan was reported as %s\n' "$rejected_status" >&2
  exit 1
fi

first="$(curl -fsS -b "$approver_cookie" -H "Idempotency-Key: integration-approved-$run_id" \
  -H 'Content-Type: application/json' -d '{"plan_version":'"$plan_version"'}' \
  "$api/api/v1/remediation-plans/$plan_id/execute")"
second="$(curl -fsS -b "$approver_cookie" -H "Idempotency-Key: integration-approved-$run_id" \
  -H 'Content-Type: application/json' -d '{"plan_version":'"$plan_version"'}' \
  "$api/api/v1/remediation-plans/$plan_id/execute")"

first_identity="$(printf '%s' "$first" | python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]; print(d["id"]+":"+d["status"])')"
second_identity="$(printf '%s' "$second" | python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]; print(d["id"]+":"+d["status"])')"

if [ "$first_identity" != "$second_identity" ]; then
  printf 'idempotent execution responses differed\n' >&2
  exit 1
fi

task="$(curl -fsS -H "X-Agent-Credential: $credential" \
  "$api/api/v1/agents/tasks")"
task_id="$(printf '%s' "$task" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"][0]["id"])')"
task_type="$(printf '%s' "$task" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"][0]["task_type"])')"
if [ "$task_type" != "execute_approved_action" ]; then
  printf 'expected an allowlisted execution task, got %s\n' "$task_type" >&2
  exit 1
fi

result="$(curl -fsS -H "X-Agent-Credential: $credential" -H 'Content-Type: application/json' \
  -d '{"status":"failed","output":"Integration test does not modify the host.","observed_state":{}}' \
  "$api/api/v1/agents/tasks/$task_id/result")"
result_status="$(printf '%s' "$result" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["status"])')"
if [ "$result_status" != "failed" ]; then
  printf 'failed task was reported as %s\n' "$result_status" >&2
  exit 1
fi

agent_id="$(curl -fsS -b "$owner_cookie" "$api/api/v1/agents" |
  python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]; print(next(x["id"] for x in d if x["resource_id"]==sys.argv[1]))' "$resource_id")"
curl -fsS -b "$owner_cookie" -X POST "$api/api/v1/agents/$agent_id/revoke" >/dev/null
if curl -sS -o /dev/null -w '%{http_code}' -H "X-Agent-Credential: $credential" \
  "$api/api/v1/agents/tasks" | grep -vq '^401$'; then
  printf 'revoked agent credential remained valid\n' >&2
  exit 1
fi

printf 'integration vertical slice passed\n'
