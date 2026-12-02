# Bricklayer

**Product:** Bricklayer — Infrastructure Operations Intelligence Platform
**Tagline:** Discover. Understand. Secure. Remediate.
**Status:** Early MVP; not production-ready
**Version:** 0.1.0

Bricklayer is an open-source, self-hosted control plane for infrastructure inventory, security posture, and controlled operations. This repository contains an early working implementation and the product/engineering specifications.

> **Warning:** This is a development build. SSH discovery does not connect to hosts, and the native remediation executor is simulated: it updates control-plane observation data but does not change a managed machine. Do not rely on it for production operations.

## Run locally

```bash
docker compose up --build
```

- Web UI: http://localhost:5173
- API: http://localhost:8080/api/v1
- PostgreSQL is not published outside the Compose network.

The default bootstrap owner and approver credentials are for local development only. Set `BRICKLAYER_BOOTSTRAP_EMAIL`, `BRICKLAYER_BOOTSTRAP_PASSWORD`, and `BRICKLAYER_APPROVER_PASSWORD` before starting the stack. Do not expose this development deployment to an untrusted network.

## Current capabilities and limitations

### Agent discovery

The agent can enroll with a single-use token, collect basic Linux host facts, and submit observations and heartbeats. It does not yet poll or execute tasks, provide a durable offline queue, or run remediation.

Create a one-time agent enrollment token from the Discovery UI or:

```bash
curl -b /tmp/bricklayer-cookie -H 'Content-Type: application/json' \
  -d '{"environment_id":"<environment-uuid>","expires_in_seconds":3600}' \
  http://localhost:8080/api/v1/agents/enrollment-tokens
```

Run the Go agent with the returned token:

```bash
docker build -t bricklayer-agent ./agent
BRICKLAYER_CONTROL_PLANE=http://localhost:8080 \
BRICKLAYER_ENROLLMENT_TOKEN='<token>' \
docker run --rm -e BRICKLAYER_CONTROL_PLANE -e BRICKLAYER_ENROLLMENT_TOKEN bricklayer-agent
```

The agent stores its credential at `/var/lib/bricklayer/agent.credential` and submits heartbeat and observations every 60 seconds.

### SSH discovery

The UI currently records an SSH target and queues a job record. It does **not** connect to the target, verify its host key, collect inventory over SSH, or securely retrieve SSH credentials.

### Baselines and findings

The implementation seeds a Linux Secure SSH baseline and evaluates two hard-coded policy checks:

- SSH password authentication must be disabled.
- Direct SSH root login must be disabled.

Evaluate a resource with:

```bash
curl -b /tmp/bricklayer-cookie -H 'Content-Type: application/json' \
  -d '{"resource_id":"<resource-uuid>"}' \
  http://localhost:8080/api/v1/policies/evaluate
```

Repeated evaluations update the existing evidence-backed finding instead of creating duplicates. Operators can acknowledge findings through `PATCH /api/v1/findings/{id}`. Policy definitions are not yet evaluated generically from the database.

### Remediation

The control plane provides:

- Allowlisted native SSH remediation plans
- Exact plan-version approvals
- Separate-approver enforcement
- Rejection and plan expiry
- Idempotency keys for execution
- Execution and verification records

**Execution is simulated.** The current native path writes an observation in the database and verifies that database value; it does not change or independently inspect a host. Ansible execution is not implemented. Do not treat a successful execution record as evidence that infrastructure was changed.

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
