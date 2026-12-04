# Bricklayer

**Product:** Bricklayer — Infrastructure Operations Intelligence Platform
**Tagline:** Discover. Understand. Secure. Remediate.
**Status:** Early MVP; not production-ready
**Version:** 0.1.0

Bricklayer is an open-source, self-hosted control plane for infrastructure inventory, security posture, and controlled operations. This repository contains an early working implementation and the product/engineering specifications.

> **Warning:** This is an early development build, not production-ready. SSH discovery supports fixed, read-only Linux inventory commands and requires a separately supplied, verified host key. Native remediation is limited to one reviewed SSH setting and requires a separately approved plan plus a recently active agent running on the managed Linux host. Optional Ansible remediation runs registered playbooks from the control-plane container and also requires separate approval. Test either remediation path in a disposable environment first.

## Run locally

```bash
cp .env.example .env
docker compose up --build
```

- Web UI: http://localhost:5173
- API: http://localhost:8080/api/v1
- PostgreSQL is not published outside the Compose network.

The sample `.env` values are for local development only. Owner and approver emails must differ, and their passwords must be distinct and at least 16 characters. Change all sample values before exposing a deployment. The API no longer starts without explicit database and bootstrap credentials.

## Current capabilities and limitations

### Agent discovery

The agent can enroll with a single-use token, collect basic Linux host facts, submit observations and heartbeats, and poll for approved tasks. Durable offline queuing and task history on the agent are not implemented.

Create a one-time agent enrollment token from the Discovery UI or:

```bash
curl -b /tmp/bricklayer-cookie -H 'Content-Type: application/json' \
  -d '{"environment_id":"<environment-uuid>","expires_in_seconds":3600}' \
  http://localhost:8080/api/v1/agents/enrollment-tokens
```

Run the agent natively on the machine to be discovered; running it in Docker reports the container, not the host:

```bash
cd agent
BRICKLAYER_CONTROL_PLANE=http://localhost:8080 \
BRICKLAYER_ENROLLMENT_TOKEN='<token>' \
go run ./cmd/bricklayer-agent
```

The agent stores its credential at `/var/lib/bricklayer/agent.credential`, submits heartbeat and observations, and polls for tasks every 60 seconds.

### SSH discovery

SSH discovery connects to the selected host, verifies the supplied OpenSSH public host key, and runs a fixed set of read-only commands for system identity, OS release, kernel, architecture, CPU and memory. When available, `sshd -T` supplies the SSH policy observations used by the policy evaluator. Discovery is bounded by connection and command timeouts, command output limits, and a 30-second request deadline. A successful discovery stores normalized observations and reconciles the resource by machine ID; failures are recorded as failed jobs and do not create healthy inventory entries.

The UI accepts either a password or private key (with an optional passphrase) for the discovery request. These credentials are not persisted by Bricklayer; only the SSH target metadata and public host key are stored. Use HTTPS for any control-plane connection that is not confined to the same host. Discovery never accepts arbitrary commands.

### Baselines and findings

Enabled policies are loaded from their latest stored policy versions and support the `equals` operator for Linux observations. The API also supports creating environment-scoped or global Linux baselines with string-valued expected settings. Resource evaluation checks the latest observation against policies and applicable baselines, creates evidence-backed findings for drift, and resolves findings when observed state becomes compliant. Baseline settings already enforced by an identical policy are reported as covered by that policy to avoid duplicate findings.

Create a baseline:

```json
{
  "name": "Linux secure SSH",
  "description": "Required SSH daemon settings",
  "resource_type": "linux_server",
  "environment_id": "<environment-uuid>",
  "state": {
    "PasswordAuthentication": "no",
    "PermitRootLogin": "no"
  }
}
```

Use `POST /api/v1/baselines` to create one; omit `environment_id` to apply it to all environments. Evaluate a resource with `POST /api/v1/policies/evaluate` and `{"resource_id":"<resource-uuid>"}`. Repeated evaluations update existing findings instead of creating duplicates. Operators can acknowledge findings through `PATCH /api/v1/findings/{id}`. Policy authoring and operators beyond `equals` are not yet supported.

### User and role management

Owners and administrators can manage organisation members from the Team access panel. Adding an existing active account updates its membership immediately; inviting a new email creates a one-time token that is shown only once and expires after seven days. Share it through a trusted channel because Bricklayer does not send email. Invitees accept it from the sign-in screen and set their own 16–72 byte password. Only an owner can grant the owner role, users cannot change their own role, and the last owner cannot be demoted.

### Remediation

The control plane provides:

- Allowlisted native SSH remediation plans
- Exact plan-version approvals
- Separate-approver enforcement
- Rejection and plan expiry
- Idempotency keys for execution
- Typed, expiring agent tasks for execution
- Execution and verification records

The only native action is `ssh.disable_password_authentication`. The agent requires Linux and root privileges, supports either a simple `sshd_config` or the standard `/etc/ssh/sshd_config.d/*.conf` include, and refuses unsupported includes, `Match` directives, or unsafe drop-ins. It backs up any existing file it edits, validates with `sshd -t`, reloads the SSH service, and verifies with `sshd -T`; failed validation/reload restores the previous file state. Unsupported systems/configurations fail without reporting success.

An optional Ansible adapter is available when the API image is built with its included `ansible-core` runtime. An owner or administrator registers separate remediation and verification playbook paths under `ansible/playbooks` in the Remediation UI. Playbooks are mounted read-only, hashed into the approved plan, and checked again before execution. If managed hosts require SSH credentials, configure the mounted `ansible/ssh` directory with a private key, `known_hosts`, and (if needed) SSH config; keep private keys untracked and restrict their file permissions. Ensure the container's `bricklayer` user can read the mounted key without making it broadly readable; ownership mapping differs between Linux and Docker Desktop. Host-key checking is enabled. Verification playbooks receive `bricklayer_expected_outcome` and must assert the expected state; a successful verifier exit is recorded as passed, but the control plane does not independently inspect the host. Ansible runs synchronously in the API request, so execution may take up to its configured timeout (300 seconds by default, at most one hour).

Do not grant the agent root access on production machines until you have reviewed its code and tested the action, backup, reload, and recovery procedure in a disposable environment. A task failure or verification failure does not resolve its finding.

## Development

```bash
cd web && npm ci && npm run dev
cd backend && go test ./...
cd agent && go test ./...
```

## Operations

Common release operations:

```bash
make up
make smoke
make test
make integration
make migrate
make backup
make restore FILE=backups/bricklayer-YYYYMMDDTHHMMSSZ.sql
```

See the [installation](docs/operations/INSTALL.md), [upgrade](docs/operations/UPGRADE.md), [backup and restore](docs/operations/BACKUP.md), and [release checklist](docs/operations/RELEASE.md) guides.

## Development commands

```bash
cd web && npm install && npm run dev
cd backend && go test ./...
cd agent && go run ./cmd/bricklayer-agent
```

## Documents

- [Product requirements](docs/product/PRD.md)
- [Primary product description and roadmap](Bricklayer-product-description.md)
- [Architecture](docs/architecture/ARCHITECTURE.md)
- [Architecture decisions](docs/architecture/DECISIONS.md)
- [Data model](docs/data/DATA_MODEL.md)
- [API contract](docs/api/API_CONTRACT.md)
- [Agent protocol](docs/agent/AGENT_PROTOCOL.md)
- [Remediation design](docs/remediation/REMEDIATION.md)
- [Security model](docs/security/SECURITY_MODEL.md)
- [Roadmap](docs/planning/ROADMAP.md)

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) to get started. Please report suspected vulnerabilities privately according to [SECURITY.md](SECURITY.md), not in a public issue.

Bricklayer is licensed under [Apache-2.0](LICENSE).
