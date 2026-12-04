# Bricklayer API Contract

## 1. Conventions

Base path: `/api/v1`  
Format: JSON  
Contract: OpenAPI 3.1  
User authentication: secure browser session cookie  
Agent authentication: dedicated agent credential  
API clients: scoped, revocable tokens where enabled

All protected endpoints must enforce authentication, organisation membership and resource-level authorisation.

## 2. Response envelope

Success:

```json
{
  "data": {},
  "meta": {
    "request_id": "uuid"
  }
}
```

Error:

```json
{
  "error": {
    "code": "RESOURCE_NOT_FOUND",
    "message": "The requested resource was not found.",
    "details": {}
  },
  "meta": {
    "request_id": "uuid"
  }
}
```

Pagination: `?page=1&page_size=25`. Resource listing defaults to 25 and enforces a maximum page size of 100.

## 3. Authentication and organisations

| Method | Path | Purpose |
|---|---|---|
| POST | `/auth/login` | Authenticate |
| POST | `/auth/logout` | End session |
| GET | `/auth/me` | Current identity |
| POST | `/organisations` | Create organisation |
| GET | `/organisations` | List organisations |
| GET | `/organisations/{id}` | Get organisation |
| PATCH | `/organisations/{id}` | Update organisation |
| GET | `/organisations/{id}/members` | List members |
| POST | `/organisations/{id}/members` | Add an existing account or issue an invitation |
| PATCH | `/organisations/{id}/members/{memberId}` | Change a member's role |
| POST | `/auth/accept-invite` | Accept a one-time invitation and establish a session |

Only owners and administrators can manage members. They can assign `administrator`, `operator`, `approver`, or `viewer`; only an owner can grant the `owner` role. A member cannot change their own role, and the final owner cannot be demoted.

Adding an email for an existing active account adds or updates its membership immediately. A new email receives a one-time, seven-day invitation token in the response. The token is stored only as a hash and should be shared out-of-band; Bricklayer does not send email. The invitee submits the token, display name, and a 16–72 byte password to `/auth/accept-invite`; a session is created on acceptance.

## 4. Environments and inventory

| Method | Path | Purpose |
|---|---|---|
| GET | `/environments` | List environments |
| POST | `/environments` | Create environment |
| GET | `/environments/{id}` | Get environment |
| PATCH | `/environments/{id}` | Update environment |
| GET | `/resources` | Search and filter resources with pagination |
| GET | `/resources/{id}` | Resource detail including environment and latest OS observation |
| POST | `/discovery/ssh` | Connect to a host and run fixed, read-only SSH discovery |
| POST | `/resources/{id}/discover` | Trigger discovery |
| GET | `/resources/{id}/observations` | Resource observations |
| GET | `/resources/{id}/relationships` | Resource relationships |

`GET /resources` accepts `search` (name, hostname, or address), `environment_id`, and `status` filters. Its `data` contains `items`, `total`, `page`, and `page_size`. Each item includes its environment, discovery method, latest observed operating system, and last discovery time.

The dashboard summary includes resource totals, healthy resources seen in the last five minutes, resources seen in the last 24 hours, unresolved findings, resources with unresolved findings, pending approvals, and resource distributions by environment, operating system, and discovery method. It also returns the five most recently discovered resources.

## 5. Agent endpoints

| Method | Path | Purpose |
|---|---|---|
| POST | `/agents/enrollment-tokens` | Create one-time token |
| POST | `/agents/enroll` | Exchange enrollment token |
| POST | `/agents/heartbeat` | Heartbeat |
| POST | `/agents/observations` | Submit observations |
| GET | `/agents/tasks` | Poll for tasks |
| POST | `/agents/tasks/{id}/result` | Submit task result |
| GET | `/agents` | List agents |

Agent endpoints use agent-specific authentication. An agent must only access tasks assigned to its identity/resource.

## 6. Policies and findings

| Method | Path | Purpose |
|---|---|---|
| GET | `/baselines` | List baselines |
| POST | `/baselines` | Create an environment-scoped or global Linux baseline |
| GET | `/policies` | List policies |
| POST | `/policies/evaluate` | Evaluate enabled stored policy versions and applicable baselines |
| GET | `/findings` | List findings |
| GET | `/findings/{id}` | Finding detail |
| PATCH | `/findings/{id}` | Update status/assignment |
| GET | `/findings/{id}/history` | Finding history |

## 7. Remediation

| Method | Path | Purpose |
|---|---|---|
| GET | `/ansible/adapters` | List organisation-scoped Ansible adapters |
| POST | `/ansible/adapters` | Register administrator-managed remediation and verifier playbooks |
| POST | `/findings/{id}/remediation-plans` | Create plan |
| GET | `/remediation-plans` | List plans |
| GET | `/remediation-plans/{id}` | Plan detail |
| POST | `/remediation-plans/{id}/approve` | Approve |
| POST | `/remediation-plans/{id}/reject` | Reject |
| POST | `/remediation-plans/{id}/execute` | Queue execution |
| GET | `/executions` | List executions |
| GET | `/executions/{id}` | Execution detail |
| GET | `/executions/{id}/verification` | Verification |

Execution requires an `Idempotency-Key` header.

Registering an Ansible adapter requires the owner or administrator role and paths to both playbooks under the configured playbook registry. The API validates the runtime and playbook files. An Ansible plan request supplies the registered `adapter_id`; the control plane snapshots the runtime and playbook digests into the plan. Execution requires approval by a different user, checks that snapshot again, resolves the target from the resource's IP or hostname, and returns only after remediation and verification complete (or time out). Raw process output is not returned or stored.

## 8. Audit and dashboard

| Method | Path | Purpose |
|---|---|---|
| GET | `/audit-events` | Query audit |
| GET | `/dashboard/summary` | Tenant-scoped inventory, freshness, findings, approval and distribution summary |
| GET | `/dashboard/activity` | Recent activity |
| GET | `/health/live` | Liveness |
| GET | `/health/ready` | Readiness |

`GET /audit-events` returns up to the 500 most recent events for the authenticated organisation, ordered newest first. Each event includes its actor, action, target, correlation ID, timestamp and metadata; secret values must not be recorded in metadata.

## 9. Example payloads

### Create environment

```json
{
  "name": "Production",
  "slug": "production",
  "environment_type": "production",
  "description": "Production infrastructure"
}
```

### Discover SSH server

```json
{
  "name": "app-server-01",
  "environment_id": "environment-uuid",
  "hostname": "app-server-01.example.internal",
  "address": "10.0.0.10",
  "port": 22,
  "username": "bricklayer-discovery",
  "password": "one-time-secret",
  "known_host_key": "ssh-ed25519 AAAA..."
}
```

Provide exactly one of `password` or `private_key`; encrypted private keys may also include `passphrase`. Bricklayer uses the credential only for this request and never stores it in the target or job record. The supplied OpenSSH public key is pinned for the connection. The request returns a completed discovery job and normalized resource observations, or a failed job identifier with an actionable error. Use HTTPS outside local development.

### Create baseline

```json
{
  "name": "Linux secure SSH",
  "description": "Required SSH daemon settings",
  "resource_type": "linux_server",
  "environment_id": "environment-uuid",
  "state": {
    "PasswordAuthentication": "no",
    "PermitRootLogin": "no"
  }
}
```

`environment_id` is optional; when omitted, the baseline applies to all environments. Baselines currently support Linux servers and up to 64 string-valued settings. Evaluation compares the latest observation for each setting. A mismatch creates an evidence-backed finding; a later compliant observation resolves it. An identical enabled policy covers the same baseline setting to avoid duplicate findings.

### Agent observations

```json
{
  "resource_identity": {
    "machine_id": "machine-id",
    "hostname": "app-server-01"
  },
  "agent_version": "0.1.0",
  "observed_at": "2026-11-14T10:00:00Z",
  "observations": [
    {
      "type": "system",
      "key": "os",
      "value": {
        "name": "Ubuntu",
        "version": "24.04"
      }
    },
    {
      "type": "hardware",
      "key": "cpu_cores",
      "value": 4
    }
  ]
}
```

### Create remediation plan

```json
{
  "adapter": "native",
  "action_type": "ssh.disable_password_authentication",
  "parameters": {
    "target": "/etc/ssh/sshd_config",
    "setting": "PasswordAuthentication",
    "value": "no"
  },
  "expected_outcome": {
    "setting": "PasswordAuthentication",
    "value": "no"
  }
}
```

The action registry must validate the action schema, OS compatibility, permitted target and required service reload procedure.

### Approve plan

```json
{
  "plan_version": 1,
  "comment": "Reviewed and approved."
}
```

### Add or invite an organisation member

```json
{
  "email": "operator@example.com",
  "role": "operator"
}
```

For an unknown email, the response includes a one-time `token` and `expires_at`; do not log or persist the plaintext token. For an existing active account, the membership is added or its role updated.

### Accept an invitation

```json
{
  "token": "one-time-token-from-the-administrator",
  "display_name": "Infrastructure Operator",
  "password": "a-unique-password-of-at-least-16-bytes"
}
```

### Register Ansible adapter

```json
{
  "name": "SSH hardening",
  "playbook_path": "/opt/bricklayer/playbooks/ssh-disable-password-auth.yml",
  "verification_playbook_path": "/opt/bricklayer/playbooks/ssh-disable-password-auth.verify.yml",
  "runtime_path": "",
  "timeout_seconds": 300
}
```

Both playbooks must be administrator-managed files in the read-only registry. The verification playbook receives the approved `expected_outcome` as the `bricklayer_expected_outcome` Ansible variable and must assert it; a zero exit status is treated as passed verification, but Bricklayer does not independently inspect the target.

Approver identity is derived from the authenticated session, never trusted from the request body.

### Execute plan

Header: `Idempotency-Key: <unique-value>`

```json
{
  "plan_version": 1
}
```

Before queueing, verify approval, plan version, approval expiry, resource state, authorisation and execution policy.

## 10. API security requirements

- Validate request bodies and query parameters.
- Apply request size limits.
- Use consistent error codes.
- Avoid leaking secrets in errors or logs.
- Enforce organisation boundaries.
- Rate-limit authentication and enrollment endpoints.
- Use CSRF protection for cookie-authenticated state-changing browser requests.
- Use idempotency for execution and enrollment operations.
- Version breaking changes under a new API version.
